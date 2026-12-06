# Operaciones de seguridad: observaciones, incidentes y playbooks

Entrega local del 2026-12-03. Reutiliza identidad, permisos, activos, inventario,
priorización, análisis de exposición y auditoría existentes. No requiere un proveedor
LLM ni ejecuta cambios sobre infraestructura. La consola ofrece **Security operations**
en `#/operations`, con métricas del tenant, filtros, paginación, evidencias, timeline,
asignación, investigación y resolución gobernada.

## Empezar a usarlo

1. Arrancar el entorno de desarrollo siguiendo el README. Sus credenciales son
   deliberadamente locales; no sirven para desplegar un servicio público.
2. Importar el inventario en Priorities: revisar el preview y confirmar la importación.
   Conservar los UUID normalizados de los activos.
3. Como administrador, abrir Security operations y enviar un lote de observaciones
   estructuradas. Para una integración, usar una identidad OIDC con el rol `collector`.
4. Abrir el incidente, revisar la regla y sus eventos soporte y ejecutar **Run evidence
   triage**. El análisis de rutas es opcional y respeta el plan y metering existentes.
5. Aplicar cualquier corrección mediante el procedimiento de cambios autorizado de la
   organización. Recoger una observación posterior del mismo colector autenticado.
6. Enviar esa observación como `verification`, revisar **Review verification evidence**
   y solicitar resolución con su UUID. La resolución y el cierre exigen MFA si está
   configurado para acciones sensibles. Un conflicto de versión exige revisar el estado
   actual, sin repetir automáticamente la mutación.

Ejemplo de lote — reemplazar los UUID y la fecha por datos del inventario autorizado:

```json
{
  "events": [{
    "event_id": "c1689b8c-9848-48f5-a607-4527ba70728d",
    "asset_id": "ca8fcf38-a94f-4365-ab3a-8346e678d5c0",
    "occurred_at": "2026-12-03T12:00:00Z",
    "source": "approved-configuration-export",
    "category": "configuration",
    "control": "public_access",
    "configuration_state": "insecure",
    "severity": "high",
    "evidence_refs": ["export:configuration-check-42"]
  }]
}
```

Para verificar ese control, crear otro `event_id`, una fecha posterior al incidente,
`category: "verification"`, `outcome: "success"` y el mismo `control`, `asset_id` y
`source`; omitir `configuration_state`. Enviar desde la **misma identidad autenticada**.
Cambiar el texto de `source` no suplanta al colector original. La API deriva su identidad
de issuer y subject verificados, y rechaza campos de tenant, actor o credenciales en el lote.
Una verificación identifica un control **o** un hallazgo: un envío nuevo con ambos
calificadores se rechaza con 422. La evidencia antigua continúa legible; una prueba
positiva ambigua no habilita el cierre y las contradicciones antiguas se consideran.

La observación de verificación sigue siendo una afirmación del colector. El producto no
afirma haber verificado independientemente un arreglo de producción ni un compromiso.

## Contratos y permisos

Todas las rutas requieren el bearer token normal del producto. No se añade un bypass de
autenticación ni una clave compartida. El rol `collector` puede ingerir y no puede leer
incidentes, inventario, simulaciones o datos administrativos. No es un usuario de consola.
El IdP debe emitir el rol y tenant mediante los mappers ya configurados; aún no existe un
portal propio de emisión de API keys o provisión de colectores.

| Ruta relativa a `/api/v1` | Permiso | Resultado |
|---|---|---|
| `POST /telemetry/events` | `telemetry:ingest` | 202, IDs de incidentes, aceptados, replays y detecciones nuevas |
| `GET /telemetry/events` | `telemetry:read` | Eventos con hash, colector y fechas |
| `GET /detections` | `incident:read` | Regla versionada y eventos soporte |
| `GET /incidents` | `incident:read` | Filtro de estado, limit/offset y total real |
| `GET /incidents/{id}` | `incident:read` | Estado, versión, timeline y playbooks |
| `GET /incidents/{id}/evidence` | `incident:read` | Eventos, detecciones y candidatos de verificación |
| `GET /incidents/{id}/export` | `incident:read` | Archivo JSON del caso con evidencia completa y digest SHA-256 |
| `POST /incidents/{id}/update` | `incident:manage` | CAS, motivo obligatorio, asignación y transición válida |
| `GET /playbooks` | `playbook:read` | Catálogo fijo y modo de ejecución |
| `POST /incidents/{id}/playbooks` | `playbook:run` | Incidente actualizado con investigación ligada a su versión |
| `GET /operations/summary` | `incident:read` | Totales tenant, reglas, capacidad y durabilidad |
| `GET /operations/report` | `incident:read` | Informe JSON; indica truncamiento sobre 200 incidentes |

Viewer puede leer; operator puede investigar y gestionar; admin además puede ingerir.
El rol platform_admin conserva sus límites: no obtiene acceso global a datos tenant.
El update requiere `expected_version`, `reason` y los campos que cambian; para resolver,
también `verification_event_id`. Los playbooks requieren `expected_version`, `playbook_id`
y opcionalmente `include_attack_paths`. No admiten código, URLs, herramientas o políticas
arbitrarias como entrada.

## Detección y verificación

### Exportar y comprobar un caso

Desde la investigación, **Export verified evidence** descarga el incidente y toda su
evidencia soporte retenida; no reutiliza el informe global truncado a 200 incidentes.
También está disponible por `GET /api/v1/incidents/{id}/export`, con autorización de
lectura, cinco solicitudes/minuto por tenant, registro auditado y `Cache-Control: no-store`.
Si faltan referencias o sus vínculos no concuerdan, la descarga se rechaza.

El sobre `art-security-incident-v1` tiene `encoding: "utf-8"`, `content` (la cadena JSON
exacta) y su `sha256`. El hash cubre los bytes UTF-8 de esa cadena, sin reconstruirla
desde un objeto JSON; así no depende de cómo otro lenguaje serialice números decimales.
Incluye fecha, tenant, versión del incidente, eventos, detecciones y las limitaciones de
interpretación. El contenido tiene un presupuesto máximo de 8 MiB. La consola verifica
el hash y el ID esperado antes de descargar. Desde un checkout del repositorio:

```powershell
python scripts/verify_incident_archive.py incident-UUID.json --organization acme --incident UUID
```

Una verificación correcta comprueba integridad de bytes y contexto esperado. El hash no
es una firma digital, no autentica al emisor y no acredita que el colector dijo la verdad.
Conservar el archivo mediante los controles de acceso y retención de la organización.

### Reglas y resolución

Tres reglas deterministas conservan evidencia y versión:

| Regla | Condición | Límite de interpretación |
|---|---|---|
| `authentication.failures.v1` | Cinco eventos distintos de fallo en cinco minutos, por activo, sujeto, fuente y colector | No demuestra acceso ni compromiso |
| `configuration.insecure.v1` | Estado inseguro del control; una observación más antigua no reemplaza una más reciente | Declaración de la fuente, sin explotación |
| `vulnerability.critical.v1` | Referencia a un hallazgo crítico existente del mismo activo y tenant | No demuestra explotabilidad |

Los IDs estables permiten reintentar el mismo lote sin incrementar detecciones o incidentes.
Reutilizar un ID con otro contenido o colector produce conflicto y revierte todo el lote.
La correlación aplica un cooldown de cinco minutos. Una nueva detección posterior a una
verificación terminal puede abrir un nuevo incidente, manteniendo el historial anterior.
Un empate temporal no demuestra que el estado inseguro sea anterior: se considera
en la correlación y en la invalidación de pruebas; no se desempata por el UUID.

Estados: `open → investigating → resolved → closed`; también se permite resolver desde
open con evidencia válida. Resolved y closed conservan el UUID de verificación. El cierre
exige estar resuelto y vuelve a validar la prueba contra las contradicciones conocidas,
bajo el mismo lock y versión de la escritura. Un caso `resolved` puede renovar su
prueba con `status: "resolved"`, otro `verification_event_id` estrictamente posterior,
motivo y `expected_version`. La renovación conserva MFA y las pruebas anteriores en
el historial y la exportación. No se resuelve por comentario, ausencia de eventos, ejecución del
playbook o desaparición de un hallazgo en un export parcial.

La verificación debe ser una observación exitosa almacenada, posterior al último evento
detector, no futura, del mismo activo, fuente y colector, y con control, hallazgo o sujeto
de autenticación concordantes. Los candidatos mostrados son como máximo veinte observaciones
recientes sometidas a esas comprobaciones. Un operador autorizado toma la decisión final.
También se rechaza una verificación contradicha por una observación negativa posterior,
aunque el cooldown haya suprimido una detección nueva. Con fechas iguales no se presume
que la verificación ocurrió después de la observación negativa.

## Playbooks integrados

`incident-triage` reutiliza una única snapshot del inventario y su fingerprint para el
contexto del activo, hallazgos priorizados y, si se pide y el plan lo admite, rutas modeladas.
Conserva pasos tipados, evidencias y recomendaciones. Intel ausente, topología insuficiente
y análisis truncados se identifican; una ejecución parcial no se presenta como éxito total.

`verification-review` busca observaciones posteriores que cumplan el vínculo de evidencia.
No resuelve el incidente. Ambos conservan la versión que investigaron; un cambio concurrente
impide adjuntar un resultado a una versión distinta. Los componentes son workers deterministas,
sin llamadas LLM, shell, probes de red, edición de políticas o herramientas de ejecución externa.
Una duración no medida se guarda como desconocida, no como cero.

## Persistencia y actualización

Desarrollo usa `InMemoryDetectionStore`, compartiendo el inventario local. Declara
`durable: false` y pierde esos datos al reiniciar. Producción compone
`PostgresDetectionStore` e incluye su health check en readiness.

Actualizar el esquema con `scripts/run_migrations.py upgrade head` usando el rol owner;
el head pasa a **0010_security_detection**. Después aplicar de nuevo
`deploy/postgres/app-role.sql` con el procedimiento de provisión existente, antes de iniciar
el nuevo binario. Las tablas nuevas son `security_events`, `security_detections` y
`security_incidents`, con RLS forzada, claves compuestas por tenant e índices de consulta.
Los eventos y detecciones carecen de políticas UPDATE/DELETE; los incidentes no tienen DELETE.
El rol de aplicación no puede ser superuser ni BYPASSRLS. Readiness rechaza tablas sin RLS.

Un lock transaccional por tenant serializa snapshot, correlación y commit entre réplicas.
CAS protege versiones de incidentes y la transacción/savepoint evita lotes parcialmente
aceptados, incluso cuando se captura un error. Las claves foráneas RESTRICT y la guardia
de borrado impiden eliminar activos con evidencia retenida.

Dentro de esa transacción, inventario reutiliza explícitamente la conexión validada para
la misma tarea y tenant, con savepoints. Así no pide una segunda conexión que podría
agotar un pool pequeño. Las consultas independientes conservan su transacción y scope
propios; las snapshots normales usan repeatable-read. El flujo integrado se probó con
un pool de una única conexión, y se rechaza compartirla entre tareas o tenants.

Las variables de sesión PostgreSQL seleccionan el tenant; **no autentican** a alguien que
ya disponga de acceso SQL arbitrario o de credenciales de base de datos comprometidas.
RLS refuerza filtros del servicio, no sustituye su autenticación, consultas parametrizadas,
aislamiento de red y protección de secretos.

## Presupuestos y límites operativos

- Lotes de 1–100 eventos y body HTTP de hasta 64 KiB; fechas con timezone, antigüedad
  máxima de siete días y tolerancia de cinco minutos hacia el futuro al ingerir.
  La resolución no acepta fechas futuras.
- Cuatro operaciones admitidas por instancia, una por tenant, hasta 25 segundos; playbooks
  dos por instancia, uno por tenant, hasta 45 segundos. El inventario mantiene su propio
  presupuesto. Expirar la petición no libera una plaza mientras siga trabajando.
- Ingesta: 30 solicitudes/minuto por tenant; gestión: 30; playbooks: 10, además de los
  límites generales. Producción reutiliza el limitador compartido.
- Por tenant: 20.000 eventos, 5.000 detecciones y 5.000 incidentes; por incidente,
  100 detecciones, 500 referencias de eventos, 500 entradas de timeline y 20 playbooks.
  Al alcanzar capacidad se rechaza nuevo trabajo sin descartar evidencia o IDs de replay.
- El bus mesh local admite TTL hasta cinco minutos, ocho hops, 256 pendientes por receptor,
  8.192 IDs no expirados y 2.048 entradas de diagnóstico; no es un bus distribuido ni
  reemplaza el audit log durable.

Es un flujo acotado apto para evaluar un piloto. Las lecturas materializan snapshots
acotadas durante correlación y revisión de candidatos; listados, contadores, detalle y
evidencia/exportación de un caso usan lecturas específicas, con paginación SQL en producción.
Faltan benchmarks de EPS/latencia y almacenamiento/retención particionados para
volúmenes SIEM. No existe aún purga/exportación operada de estas tres tablas: la política
de retención histórica del producto no las elimina. Dimensionar y acordar su lifecycle
antes de una ingesta sostenida; no borrar evidencia para ocultar límites de capacidad.

Errores relevantes: `EVIDENCE_CONFLICT`, `INCIDENT_STATE_CONFLICT`, `INVALID_OBSERVATION`,
`EVIDENCE_CAPACITY`, `ANALYSIS_BUSY`, `DETECTION_STORE_UNAVAILABLE`, `MFA_REQUIRED` y
`ASSET_REFERENCED`. Un deployment sin el módulo devuelve `OPERATIONS_NOT_CONFIGURED`,
sin sustituir datos ausentes por totales de cero.

## Validación y alcance pendiente

Pruebas: `test_detection_engine.py`, `test_operations_api.py`,
`test_postgres_detection.py`, `test_mesh_safety_defaults.py`, `test_mesh_bus_limits.py`
y `OperationsPage.test.tsx`; resultados fechados en el informe del ciclo.

No implementa conectores activos EDR/cloud/SIEM, formatos OCSF/STIX, un editor genérico
SOAR, trece agentes LLM, un scheduler continuo o remediación remota. El mesh adopta
Nivel 2 por defecto mediante `allow_automatic_execution: false`; la fixture sintética
opta explícitamente por el comportamiento de ejecución LOW de laboratorio.
