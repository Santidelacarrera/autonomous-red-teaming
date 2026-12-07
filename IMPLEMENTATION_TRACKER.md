# Tracker de implementación

Preparación de cliente 2026-12-07: [entrega y comprobación](docs/customer-readiness-execution-2026-12-07.md).
Alta offline de archivos, Checkout exclusivamente test/verificación de firma, evaluador
de aceptación y exportación privada de métricas implementados. La restauración local
real pasó con esquema 0011, RLS y checksums. La PR registra las suites y el piloto.
No se declaran habilitados el cobro real, el control plane de identidades, la recepción
de alertas por el operador ni la aceptación comercial.

Segunda revisión 2026-12-07: [diez pasadas adicionales](docs/mvp-review-ten-more-2026-12-07.md).
Se corrigen cinco áreas con regresiones: exposición, escenarios económicos,
checkpoint del colector, configuración de planes y sintaxis HSTS. Las otras cinco
áreas revisadas no produjeron un defecto nuevo reproducible. La PR registra el
commit y sus comprobaciones; los pendientes de instalación y negocio siguen abiertos.

Revisión 2026-12-07: [continuación del MVP](docs/mvp-followup-2026-12-07.md).
La PR #66 se fusionó por autorización expresa sin CI alojado. Esta continuación
corrige el contexto de importación y las políticas CSP/HSTS ambiguas del checker;
los resultados locales y la validación alojada pendiente constan en la PR.

Revisión 2026-12-05: [operación del MVP](docs/mvp-operator-review.md). Se corrigen
contradicciones tardías al cerrar casos, continuidad de sesión/MFA y navegación, y se
revisa la dependencia Go pendiente. La [checklist vigente](docs/go-live-checklist.md)
identifica trabajo de producto y dependencias reales para el primer cliente. Las cifras
anteriores son evidencia histórica; consultar la PR de la nueva revisión.

Actualización 2026-12-04: [veinte ciclos del MVP](docs/mvp-20-cycle-review.md), con
guía de inicio, observaciones explícitas, colector reanudable, preflight y mantenimiento
de evidencia bajo rol separado. El registro nuevo identifica su propia validación;
las cifras del ciclo enterprise que siguen se conservan como evidencia histórica.

Ciclo: **master prompt enterprise**, iniciado 2026-12-03. Entrega acotada: **IMPLEMENTED**,
con validación **TESTED** y verificaciones locales nombradas. El producto completo sigue
**IN PROGRESS**. Se preserva el trabajo local anterior; los resultados y límites están
en [el informe del ciclo](docs/enterprise-cycle-2026-12-03.md).

## Trabajo de este ciclo

| ID | Entrega | Desarrollo | Validación | Criterio de aceptación / evidencia |
|---|---|---|---|---|
| E-001 | Auditoría estructural y matriz contra el prompt | IMPLEMENTED | Revisión documental completada | `PROJECT_STATUS.md`; código y limitaciones cotejados, referencias primarias consultadas |
| E-002 | Arquitectura y decisiones | IMPLEMENTED | Revisión de integración completada | `ARCHITECTURE.md`, `TECHNICAL_DECISIONS.md`; mantiene stack y autoridad compartida |
| E-003 | Política de seguridad y roadmap | IMPLEMENTED | Revisión documental completada | `SECURITY_POLICY.md`, `DEVELOPMENT_ROADMAP.md`; dependencias externas y límites explícitos |
| E-004 | Ingesta de eventos de seguridad | IMPLEMENTED | TESTED API; VERIFIED transporte TLS local | Contrato 1–100 eventos, identidad de colector verificada, activo existente, timestamps y replay atómico; `detection/`, `api/operations.py` |
| E-005 | Detección/correlación e incidentes | IMPLEMENTED para tres reglas y lifecycle | TESTED | Regla/eventos soporte, CAS, timeline, asignación, MFA configurado y verificación posterior; `test_detection_engine.py`, `test_operations_api.py` |
| E-006 | Playbooks y respuesta controlada | IMPLEMENTED para dos investigaciones | TESTED API/UI; VERIFIED TLS local | Contexto del inventario, prioridades, grafo opcional, fingerprint y versión; recomendaciones sin ejecución externa; `playbooks/` |
| E-007 | Persistencia y composición | IMPLEMENTED | VERIFIED PostgreSQL local: once pruebas propias, 57 relacionadas aprobadas | Migración 0010, forced RLS, append-only, advisory lock, CAS, rollback/cancel, readiness y pool de una conexión; `adapters/postgres_detection.py` |
| E-008 | Integración de consola y métricas | IMPLEMENTED | TESTED: 171 frontend; build/lint correctos | Navegación, métricas reales, permisos, filtros, evidencia, conflictos, step-up y conservación de la investigación al actualizar totales |
| E-009 | Regresiones y auditoría final | IMPLEMENTED | TESTED: 1.511 backend aprobadas consolidadas, dos skips; 171 frontend | JUnit original + repeticiones de 57 PostgreSQL y 35 guards; no se declara una única ejecución completa verde. Calidad, TLS y escaneos con límites en el informe |
| E-010 | Cierre y actualización de estados | IMPLEMENTED | Revisión documental completada | CHANGELOG, estado, decisiones, guía y reporte A–H; fases incompletas permanecen abiertas |

Las rutas, contratos y límites se describen en [operaciones de seguridad](docs/detection-and-playbooks.md).
El informe [A–H del ciclo](docs/enterprise-cycle-2026-12-03.md) registra las ejecuciones.
Estos renglones no acreditan un conector EDR/SIEM ni despliegue de producción.

## Matriz de los trece agentes runtime solicitados

Los agentes de ingeniería de este ciclo son distintos de los componentes runtime. El
catálogo existente tiene siete roles mesh deterministas, además del pipeline shadow.

| Rol pedido | Base real reutilizable | Estado respecto al agente completo pedido |
|---|---|---|
| Asset Discovery | Convertidores offline y servicio de inventario | NOT STARTED como agente de discovery remoto con identidad/herramientas propias |
| Vulnerability Detection | Hallazgos importados y reglas de configuración mesh | IN PROGRESS; no hay scanner universal propio |
| Threat Intelligence | Fetch/parsers KEV, EPSS y ATT&CK | IMPLEMENTED motor; NOT STARTED como agente independiente con su catálogo operativo |
| Attack Path Analysis | `exposure/` | IMPLEMENTED motor; no se atribuye identidad/agencia autónoma adicional |
| Risk Analysis | `attack/risk.py`, `intel/prioritization.py` | IMPLEMENTED motor determinista; no agente LLM |
| Red Team Simulation | `agents/`, `worker/workflow.py` | IMPLEMENTED para shadow y catálogo autorizado |
| Root Cause Analysis | Rol mesh `ANALYSIS` y reglas | IMPLEMENTED para configuración declarativa de laboratorio |
| Patch Generation | Rol mesh `PATCH`, renderer de propuestas | IMPLEMENTED para cambios declarativos/propuestas; no editor universal de código |
| Patch Validation | Rol mesh `VALIDATION` | IMPLEMENTED copia en memoria, no sandbox OS genérico |
| Defense Execution | Rol mesh `DEFENSE`, orquestador y adapter CAS | IMPLEMENTED laboratorio; producción BLOCKED por ausencia de conector/política autorizados |
| Continuous Monitoring | Rol mesh `MONITORING` | IMPLEMENTED operación por API; falta scheduler de producto |
| Incident Response | Incidentes observados y dos investigaciones E-005/E-006 | IMPLEMENTED como workflow determinista y gobernado; agente LLM y respuesta externa NOT STARTED |
| Compliance | `compliance/` | IMPLEMENTED motor de evidencia; no agente LLM ni certificación |

## Baseline anterior conservado

La evidencia del ciclo previo está en [docs/launch-validation.md](docs/launch-validation.md).
Se registra como historia: 1.476 resultados backend aprobados consolidados, dos omisiones
deliberadas, 163 frontend y servicios locales reales nombrados. No se cuenta como ejecución
de las nuevas capacidades de este ciclo. Los escaneos anteriores también están fechados y
limitados a su política. Nuevos cambios requieren validación pertinente.

## Prerrequisitos externos pendientes

| Dependencia | Estado de validación | Qué debe aportarse y comprobarse |
|---|---|---|
| Deployment final | BLOCKED | Dominio/hosting, IdP, secretos, stores, observabilidad, operador y ensayos en esa instalación |
| Discovery/defensa reales | BLOCKED | Conector, activos permitidos, permisos y autorización explícita; después piloto reversible |
| Integraciones de terceros | BLOCKED | Cuenta/destino/permisos y test real; código sin credenciales puede avanzarse sin fingir conexión |
| Modelos externos | BLOCKED | Proveedor/budget/residencia autorizados y evaluación de herramientas/salidas |
| Cobro y datos comerciales | BLOCKED | Configuración autorizada, reglas comerciales y pruebas; ninguna transacción real en este ciclo |
| Rentabilidad | BLOCKED por ausencia de evidencia comercial | Pilotos pagados y costes medidos; no basta un cálculo hipotético |
| Certificación formal | BLOCKED | Alcance, auditor y evidencias organizacionales; el reporte del producto no la concede |

Estos bloqueos no impiden implementar y probar localmente contratos, controles, workflows
y UX dentro de la autorización existente. No se usa la falta de credenciales para detener
trabajo independiente que todavía puede completarse.

## Registro de cierre requerido

El responsable de integración añadirá al cerrar el ciclo:

- **A — Trabajo:** funcionalidades operativas y sus fronteras, no solo documentos creados.
- **B — Archivos:** inventario de cambios con motivo, preservando cambios anteriores.
- **C — Arquitectura:** contratos, dependencias, persistencia y composición efectivas.
- **D — Pruebas:** comandos, entorno, resultados, skips y fallos corregidos.
- **E — Seguridad:** controles añadidos, amenazas cubiertas y riesgos pendientes.
- **F — Estado:** desarrollo y validación por entrega; ninguna fase cerrada sin aceptación.
- **G — Pendientes:** dependencias concretas, incluyendo ausencia de evidencia externa.
- **H — Siguiente ciclo:** siguiente flujo útil cuyas dependencias permiten continuar.
