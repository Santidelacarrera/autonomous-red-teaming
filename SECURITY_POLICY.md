# Política de seguridad de ejecución e integración

Revisión: 2026-12-03. Esta política amplía las reglas técnicas de operación; el canal de reporte
de vulnerabilidades y divulgación coordinada permanece en [SECURITY.md](SECURITY.md).
No acredita certificación ni sustituye la revisión del despliegue final.

Las nuevas observaciones y resoluciones conservan la identidad del colector autenticado;
no constituyen verificación independiente de su veracidad. Antes de una ingesta sostenida
se requiere lifecycle de retención/exportación para las tablas de detección. Los límites,
procedimientos y riesgos de dependencias se registran en
[operaciones](docs/detection-and-playbooks.md) y [validación del ciclo](docs/enterprise-cycle-2026-12-03.md).

## Alcance y autorización

La implementación auditada analiza inventarios aportados y simulaciones shadow. El laboratorio
BAS exige autorización escrita y solo ejercita sus activos sintéticos definidos. La solicitud
de desarrollo no autoriza evaluar objetivos externos, obtener credenciales, persistir en sistemas,
extraer datos ni interrumpir servicios. Ninguna integración puede ampliar automáticamente su scope.

La autorización de una evaluación debe identificar organización, activos/entornos permitidos,
acciones, vigencia, límites, dueño y evidencia de aprobación. Una detección, un LLM o el contenido
de un documento no pueden emitir ni modificar esa autorización.

## Controles obligatorios por contrato

| Frontera | Regla | Evidencia existente o necesaria |
|---|---|---|
| Identidad | Firma, issuer, audience, algoritmo y vigencia verificados; sin credencial no hay acceso | `security/providers/oidc.py`, tests de identidad y Keycloak |
| Tenant | Scope proviene de credencial verificada; toda referencia de activo, evento, caso, evidencia y ejecución se revalida | Filtros de aplicación, RLS y tests adversariales; cada nuevo módulo debe extenderlos |
| Permisos | Mínimo privilegio por ruta y herramienta; lectura no implica mutación, scope admin de plataforma no concede datos globales | `security/permissions.py`, pruebas de matriz de roles |
| Payloads | Tipos, tamaños, cardinalidad, fechas y formatos acotados; errores no reflejan contenido sensible | Pydantic, body limits, redaction y pruebas negativas |
| Idempotencia | Replay idéntico conserva resultado; mismo ID con contenido diferente no sobrescribe evidencia | Contratos de stores y pruebas de concurrencia/replay |
| Agentes | Identidad registrada, herramientas y rutas permitidas, límites y mensajes estructurados | `mesh/agents.py`; registrar ampliaciones reales, no nombres decorativos |
| Herramientas | Sin shell/URL/consulta arbitraria desde un hallazgo; adapters validan argumentos y destino | Validación Cypher, normalizadores y ejecución CAS |
| Política | Determinista y deny-by-default; ningún agente dispone de herramienta para editarla o aprobarse | `mesh/policy.py`, invariante de aprobación y hash |
| Evidencia | Fuente, fecha, método y relación con el resultado; dato observado, inferencia y confirmación son distintos | Modelos tipados y pruebas de interpretación |
| Ejecución | Cambio específico, reversible y validado; aprobación vinculada al artefacto exacto cuando corresponda | Hash de patch, TTL, compare-and-set y fencing |
| Verificación | No cerrar una exposición como resuelta por recomendación o simulación; comprobar estado posterior en la misma frontera | `mesh/verification.py`, comparación antes/después y rollback checked |
| Auditoría | Evento atribuible, tenant, request/correlation ID y registro durable; secretos y tokens excluidos | Hash chains, sinks y verificadores; anclaje externo pendiente por deployment |
| Recursos | Rate limit, límites de concurrencia y presupuestos de análisis; timeout de petición no libera CPU todavía activa | `inventory/workload.py`, budgets del grafo y límites de contenedor |
| Producción | Sin adapters de desarrollo, scopes falsificables, secretos de ejemplo ni fallbacks silenciosos | Composición fail-closed, readiness y pruebas de rechazo |

## Autonomía y cambios

Para nuevas capacidades se adopta **Nivel 2** como comportamiento inicial: observar, analizar,
proponer y validar en el modelo aislado. La ejecución sobre infraestructura real permanece
deshabilitada sin conector y política expresamente autorizados.

La implementación mesh exige `allow_automatic_execution: true` además del resto de gates
para ejecutar automáticamente LOW reversible y validado. El valor por defecto es `false`;
la fixture de laboratorio opta explícitamente por `true`. El único adapter es sintético. Ese comportamiento no
constituye autorización para habilitar cambios productivos. Cambios críticos, irreversibles o
potencialmente disruptivos siempre requieren aprobación humana y evidencia de preparación.

Las aprobaciones son específicas a organización, activo, entorno, artefacto y ventana temporal.
Un cambio de bytes, contexto o caducidad obliga a nueva validación/decisión. La concurrencia
no puede revivir una lease vencida ni aplicar dos veces el mismo resultado.

## Datos no confiables y modelos

Exports, logs, eventos, nombres de activos, reportes de herramientas y páginas son datos no
confiables. No pueden redefinir el objetivo del agente, su permiso o las herramientas disponibles.
La sanitización es defensa adicional; la barrera principal es un contrato estructurado y una
política determinista fuera del modelo. No se permite promover una inferencia a detección
confirmada ni una respuesta de scanner a explotación demostrada sin evidencia apropiada.

La base auditada usa reglas y generadores deterministas; no contiene una flota operativa de
trece agentes LLM. Un proveedor futuro exige evaluación de inyección, salida tipada, residencia,
coste, latencia, trazabilidad y permisos de herramienta antes de habilitarlo.

## Secretos, archivos y conectores

- Secretos solo mediante proveedores autorizados; `.env` local está ignorado y no se copia en
  artefactos. La identidad de migración y la de aplicación se mantienen separadas.
- API keys futuras deben almacenarse por hash, mostrarse una sola vez, estar restringidas por
  tenant/scopes/vigencia y permitir revocación/rotación. No existen todavía en el producto auditado.
- Cada conector precisa destino validado, autenticación segura, permisos mínimos, timeout,
  reintento acotado, trazabilidad e indicador honesto de estado. Una prueba con fixture no lo conecta.
- Cargar un archivo no autoriza ejecutar su contenido. Importaciones acotadas conservan IDs y
  validan referencias; confirmación de vista previa no reserva cuota ni evita revalidación al escribir.
- No desplegar públicamente, cobrar o alterar registros comerciales reales sin autorización
  explícita y configuración verificada. No enviar notificaciones externas durante desarrollo sin
  destino y autorización concretos.

## Supply chain y operación

Se mantienen locks y hashes de paquetes, bases y Actions fijadas por digest/SHA, SBOM y checks
de dependencias, secretos y código. `.grype.yaml` no tiene excepciones por advisory; conserva
la política histórica `only-fixed`, por lo que vulnerabilidades sin parche siguen siendo riesgos
visibles y no se anuncian como corregidas. Caddy usa módulos Go corregidos y compilación fijada.

PostgreSQL debe ejecutarse con rol de aplicación sin superuser/BYPASSRLS. TLS público, cifrado
en reposo, claves, backups, anclaje de auditoría, retención e incident response operativos dependen
del deployment. Tener scripts o checks en CI no prueba que se ejecutaron o que alguien atiende alertas.

## Marcos y afirmaciones permitidas

Los motores actuales relacionan evidencias con SOC 2, ISO/IEC 27001:2022, NIST CSF 2.0 y CIS
Controls v8 dentro del catálogo implementado. NIST SP 800-53/800-115, OWASP ASVS y Top 10 pueden
orientar requisitos; no se declara que su mapeo completo esté implementado. Solo se afirma una
capacidad, alineación o control cuya evidencia existe y cuyo alcance se explica.
