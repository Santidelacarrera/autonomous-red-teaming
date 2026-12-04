# Entrega integrada enterprise — 2026-12-03

Zona de referencia: America/Santiago. Cambios locales revisables, sin commit, publicación,
cobro real ni despliegue sobre infraestructura externa. Se preserva el trabajo anterior.
La matriz de producto completa permanece en [PROJECT_STATUS.md](../PROJECT_STATUS.md).

## A — Resultado funcional

Se añadió un flujo operativo completo sobre el inventario del tenant: ingesta de
observaciones → tres reglas explicables → incidentes versionados → investigación con
motores existentes → observación posterior → resolución y cierre gobernados.

La consola permite abrir los casos, examinar procedencia, eventos y timeline, asignar
un identificador de responsable, ejecutar dos playbooks y solicitar cambios con motivo.
Muestra datos ausentes, resultados parciales y durabilidad. Una regla no se presenta como
prueba de compromiso; el colector atestigua la verificación posterior. Los playbooks generan
investigaciones y recomendaciones sin ejecutar cambios en infraestructura.

El contrato y la guía de primer uso están en [detection-and-playbooks.md](detection-and-playbooks.md).
La entrega es útil para un piloto acotado; no termina todas las fases del master prompt.

## B — Archivos y razón de cambio

| Grupo | Archivos principales | Función |
|---|---|---|
| Detección y evidencia | `src/art_sim/detection/{models,store,service}.py` | Contratos, hashes, reglas, referencias, replay y lifecycle |
| Persistencia | `adapters/postgres_detection.py`, `migrations/versions/0010_security_detection.py`, `deploy/postgres/app-role.sql` | Tenant RLS, evidencia append-only, transacciones y CAS |
| Investigación | `playbooks/{models,service}.py`, `inventory/service.py` | Dos playbooks, motores existentes y snapshot/fingerprint compartidos |
| API y composición | `api/{operations,app,main,compose,production}.py` | Rutas, guards existentes, memoria local y PostgreSQL de producción/readiness |
| Identidad/auditoría | `security/{identity,permissions,audit}.py` | Rol collector de solo ingesta, permisos y tipos de eventos auditados |
| Autonomía | `mesh/{models,policy,agents,lab,service}.py` | Nivel 2 por defecto, rechazo de validaciones futuras y bus local acotado |
| Consola | `frontend/src/api/operations.ts`, `pages/OperationsPage.tsx`, `App.tsx`, `AppShell.tsx`, estilos | Operaciones reales, permisos, estados, paginación, conflictos y step-up |
| Pruebas | Cinco archivos unitarios nuevos, `test_postgres_detection.py`, `OperationsPage.test.tsx`; fixtures mesh/migraciones existentes | Comportamiento, rechazos, concurrencia, persistencia y UI |
| Resolución de código | `pyproject.toml` | Pytest prioriza `src`; mypy excluye artefactos locales `var/` |
| Documentación | Seis documentos raíz nuevos, CHANGELOG, README y esta guía/informe | Estado verificable, arquitectura, decisiones, política, roadmap y operación |

El listado de Git incluye además cambios de la entrega anterior: importación con preview,
summary SQL, bulkheads, cliente HTTP, economía unitaria y compilación corregida de Caddy.
No se atribuyen todos los cambios del árbol de trabajo exclusivamente a este ciclo.

## C — Arquitectura efectiva

Se mantiene el monolito modular FastAPI/Pydantic y React/TypeScript, sin frameworks,
dependencias runtime o bases alternativas nuevos. Tenant y permisos provienen de la
identidad existente. Inventario y detecciones comparten la autoridad sobre los activos.

El adapter PostgreSQL serializa el lote por tenant en una transacción que cubre snapshot,
correlación y commit. Los incidentes usan compare-and-set y las investigaciones conservan
la versión que leyeron. Las tres tablas nuevas tienen RLS forzada y referencias compuestas;
eventos y detecciones son append-only. El rol de aplicación debe reprovisionarse tras
migrar a 0010. El health check de detecciones integra la readiness de producción.

Los dos playbooks reutilizan el ranking, el grafo opcional y el metering existentes.
No se añade autenticación alternativa ni una herramienta de shell/probe/edición de políticas.
El bus mesh continúa siendo local y el worker Redis continúa siendo la vía durable de
simulaciones; no se intercambian sus garantías.

## D — Validación ejecutada

Las ejecuciones Python usan `.venv/Scripts/python.exe` y `PYTHONPATH` absoluto al `src`
de este checkout. Se detectó que el editable compartido apuntaba a otro worktree; no se
modificó esa instalación compartida. Las comprobaciones de este informe resuelven el código
de `C:/Proyectos/autonomous-red-teaming/src`, no el del worktree vecino.

| Comprobación | Resultado y alcance |
|---|---|
| Detección/API y mesh | 108 passed en la ejecución dirigida inicial; después se añadió y pasó el caso MFA de API, siete casos API en total |
| Persistencia y composición PostgreSQL | **57 passed** en la repetición final de detección, inventario, migraciones, composición y RLS; incluye once pruebas propias de detección y el flujo real con pool de una conexión |
| Frontend completo | **171 passed**, 31 archivos; `npm run build` y `npm run lint` aprobados |
| Calidad estática | Ruff aprobado; mypy strict: **333 archivos** sin errores; Bandit sin hallazgos |
| Suite backend | **1.511 aprobadas y dos omitidas, consolidadas por ID único**: ejecución completa con 1.508 aprobadas, una aserción antigua fallida y dos omisiones; después 57 pruebas PostgreSQL y 35 de guards/inventario/API aprobadas, con dos casos nuevos. No es una única ejecución completa verde |
| Migraciones tras corregir la aserción de 13 a 16 tablas RLS | **11 passed**, incluidas de nuevo en las 57 finales |
| Build de imágenes | `art-sim:enterprise-cycle` y `art-sim-console:enterprise-cycle` reconstruidas correctamente |
| Console/API sobre TLS | Verificación de certificado, SPA y headers, rechazo de rutas/accesos y 12 llamadas API comprobadas: importación, ingesta/replay, permisos, tenant ajeno, playbooks, verificación, resolución, cierre, métricas y bloqueo de borrado |
| Secretos | Gitleaks v8.18.4 sobre snapshot mantenida: **sin leaks**; datos sensibles redactados |
| Grype actual | Gate de altas/críticas **corregibles** aprobado sin excepciones por advisory. Runtime: seis Medium, dos Low y una Negligible; consola: cuatro Medium. La política `only-fixed` deja fuera 217 coincidencias del runtime, incluidas 82 High, y seis de consola, incluida una High; no equivale a cero vulnerabilidades |

La prueba TLS utilizó contenedores no root, filesystem read-only, capabilities eliminadas,
no-new-privileges y presupuestos de memoria/CPU. Expuso únicamente loopback. Usó la composición
de **desarrollo**, datos sintéticos y store de evidencia en memoria; no prueba por sí sola
el lifecycle API/OIDC/PostgreSQL de un despliegue productivo. Las garantías del adapter
PostgreSQL se ejercitaron por separado con las once pruebas propias y las regresiones
relacionadas. El flujo de servicio/investigación/verificación se probó con un pool de una
sola conexión. Inventario reutiliza explícitamente la conexión tenant/tarea de detección
dentro de su transacción y savepoints; pedir otra podía agotar un pool pequeño. Las
pruebas rechazan compartirla con otro tenant o tarea.

Los dos skips deliberados corresponden a las ramas «dependencia ausente» cuando boto3
y hvac sí están instalados. PostgreSQL, Redis y Keycloak TLS locales se habilitaron en la
ejecución completa. Tras la modificación final del adapter se repitieron las 57 pruebas
relacionadas y 35 de guards/API/inventario; los JUnit conservan tanto la ejecución original
como el consolidado, sin sumar dos veces las repeticiones.

El primer escaneo Grype falló al escribir su base en un bind mount Windows. Se repitió
con un volumen Docker propio, descargando y validando la base actual; no se deshabilitó
su verificación de antigüedad ni se cambió la política. La repetición TLS sobre el runtime
final necesitó esperar a que arrancase el upstream; después completó el flujo sin errores.

Riesgo de dependencias pendiente: `go-jose/v3 v3.0.5`, incluido transitivamente en Caddy,
tiene un advisory High sin versión corregida de la rama v3. La rama v4 tiene corrección;
no se sustituye una API mayor a ciegas ni se afirma que el parser sea inalcanzable.
[Advisory del proyecto](https://github.com/advisories/GHSA-mgcc-cww5-fp2q).
Los High del runtime incluyen paquetes que el tracker Debian no da por corregidos en
trixie; requieren seguimiento y análisis de exposición antes de producción.
[Ejemplo: estado de OpenSSL](https://security-tracker.debian.org/tracker/CVE-2026-107493).
Las cifras son coincidencias paquete/advisory, no CVE únicos ni exploits demostrados.

Los artefactos locales están en `var/enterprise-*`: logs, JUnit, informes JSON, prueba TLS
y manifest de hashes/imágenes. Están ignorados por Git. No constituyen una attestation
firmada ni una ejecución de CI hospedado. La ejecución auxiliar de integración sin variables
de servicios omitió esos casos; no se utiliza como validación de PostgreSQL/Redis/OIDC.

Comandos principales ejecutados en PowerShell, con DSNs de PostgreSQL/Redis **locales y
desechables** y la CA del Keycloak local aportados mediante variables de entorno, sin
incluir sus credenciales en este documento:

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
.venv\Scripts\python.exe -m pytest -q -ra --junitxml=var/enterprise-backend-results.xml
.venv\Scripts\python.exe -m pytest tests/integration/test_postgres_detection.py tests/integration/test_postgres_inventory.py tests/integration/test_postgres_migrations.py tests/integration/test_production_composition.py tests/integration/test_row_level_security.py -q --junitxml=var/enterprise-postgres-final.xml
.venv\Scripts\python.exe -m pytest tests/unit/test_inventory.py tests/unit/test_operations_api.py tests/unit/test_mesh_safety_defaults.py tests/unit/test_mesh_bus_limits.py -q --junitxml=var/enterprise-guards-final.xml
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m mypy .
.venv\Scripts\python.exe -m bandit -c pyproject.toml -r src -q
```

En `frontend`: `npm test -- --maxWorkers=4`, `npm run build`, `npm run lint`.
Imágenes: `docker build -t art-sim:enterprise-cycle .` y
`docker build -f Dockerfile.console -t art-sim-console:enterprise-cycle .`.
Grype v0.119.0 usa `.grype.yaml`, salida JSON, base actual en un volumen Docker propio
y el daemon local como fuente de las imágenes. `only-fixed` y `fail-on-severity: high`
mantienen el alcance del gate. El manifest conserva los IDs concretos escaneados.

## E — Seguridad mejorada y límites

- El colector tiene permiso de ingesta y carece de permisos de lectura/operación.
  El servidor deriva su ID de issuer/subject; el cuerpo no puede elegir actor o tenant.
- Un replay conflictivo rechaza todo el lote; un ID ajeno no revela el activo de otro tenant.
- La resolución liga activo, colector, fuente, control/hallazgo/sujeto y tiempo. Un comentario,
  un plan, una fuente textual suplantada o evidencia futura no bastan. MFA aplica si se configura.
- La política mesh requiere opt-in para ejecución automática. La fixture sintética lo
  explicita; no se añadió un conector de cambios productivos.
- Los mensajes tienen TTL/hops/payload/colas/replay/history acotados. El diagnóstico
  acotado del bus no sustituye la auditoría durable del producto.
- Ingesta, análisis e investigaciones tienen caps, rate limits, concurrencia y tiempos máximos;
  los límites no se presentan como benchmarks enterprise.

RLS con GUC de tenant protege filtros olvidados; no autentica a quien ya posea credenciales
SQL o pueda ejecutar SQL arbitrario. Se mantiene la necesidad de consultas parametrizadas,
identidad, secreto protegido y aislamiento de red. Un colector comprometido puede aportar
afirmaciones falsas dentro de su alcance: la resolución conserva esa procedencia.

## F — Estado de la entrega y del producto

E-001 a E-010 están implementados y revisados para el alcance de este ciclo; el código
tiene las validaciones registradas arriba, con un consolidado explícito de regresiones.
Las fases generales de telemetría, SOAR, enterprise y verificación continua permanecen
incompletas. No se afirma 100 %, superioridad frente a proveedores, seguridad absoluta,
certificación o rentabilidad. Los principios públicos citados en la matriz orientan la
implementación original; no son un benchmark comparativo de calidad ni de beneficio.

## G — Pendientes concretos

Trabajo interno posible: retención/exportación de las tablas nuevas, queries paginadas sin
snapshot completa, benchmarks de volumen, scheduler, administración de org/proyectos y
credenciales restringidas, lifecycle completo de hallazgos y conectores con contratos
específicos. Todavía no existe un editor SOAR general ni trece agentes LLM operativos.

Validación externa pendiente: instalación final, IdP y destinos reales, alcance/autorización
de conectores, respaldo/restauración y operación de esa instalación. Faltan pilotos pagados,
costes reales de soporte y adquisición, retención e ingresos. El cálculo económico existente
permite analizar supuestos; no demuestra que el servicio sea rentable.

## H — Siguiente ciclo útil

Revisar exposición y tratamiento de las dependencias High aún presentes antes del go-live.
Completar el lifecycle de evidencia de seguridad: exportación auditable con fingerprint,
política de retención por tenant, pruebas de conservación de referencias/replay y consultas
incrementales. Después, conectar una fuente de solo lectura con formato y fixtures reales,
sin equiparar JSON genérico con compatibilidad EDR/OCSF. Ese orden permite operar un piloto
sostenido antes de ampliar automatización o anunciar escala enterprise.
