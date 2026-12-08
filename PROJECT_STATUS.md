# Autonomous Red Teaming: estado comprobable

Fecha de corte: **2026-12-07**, America/Santiago. Documento rector de estado; los informes
históricos conservan sus fechas. Arquitectura: [ARCHITECTURE.md](ARCHITECTURE.md).
Ejecución y aceptación: [IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md).

Revisión actual: [preparación de cliente y comprobación de entrega](docs/customer-readiness-execution-2026-12-07.md),
con bundles privados de alta, pagos exclusivamente de prueba, evaluación de evidencias
por revisión/destino y métricas privadas con reglas iniciales. No equivale a alta del
IdP, cobro real, aceptación del cliente ni rentabilidad. La PR registra los ensayos.

La [revisión de diez pasadas](docs/mvp-review-ten-more-2026-12-07.md) añadió
con aislamiento de informes de exposición y costes, checkpoints y planes JSON
estrictos y cabeceras HSTS verificadas sin normalizar valores mal formados.

La [continuación anterior](docs/mvp-followup-2026-12-07.md) añadió aislamiento
del contexto de importación y rechazo de políticas de seguridad ambiguas en el checker.
La PR #66 se fusionó sin CI por autorización expresa; los jobs alojados no llegaron a
iniciarse por facturación/límite de gasto. Esta entrega no acredita esos ensayos.

La [revisión de operación del MVP](docs/mvp-operator-review.md) incorporó cierre revalidado,
renovación de evidencia, continuidad del caso al volver de MFA y caducidad local de
sesión. [Qué falta para clientes](docs/go-live-checklist.md) distingue infraestructura,
capacidades pendientes y validación comercial; no afirma que todo trabajo de código
esté concluido. La PR de esta revisión registra su validación final.

Etapa de uso: [aceptación del piloto MVP](docs/mvp-pilot-acceptance.md), con hallazgos
paginados, navegador real, ensayo aislado de la composición de producción y comprobador
de despliegue por lecturas. Los recibos de CI describen ese alcance; no acreditan una
instalación de cliente ni sus factores, dominio, backups o resultados comerciales.

Actualización MVP: [veinte ciclos de revisión](docs/mvp-20-cycle-review.md). Se añaden
primera experiencia guiada, observaciones preparadas y enviadas explícitamente,
colector offline con reanudación vinculada a identidad, preflight estático y archivo
conservador del tenant con rol de mantenimiento separado. La migración actual es
`0011`; requiere reprovisionar los permisos del rol de aplicación. Las pruebas de
código no sustituyen el ensayo del despliegue de un cliente ni demuestran ingresos.

Actualización: [revisión en tres ciclos](docs/three-pass-review.md), con protección ante
auditoría fallida/verificación obsoleta, lecturas SQL paginadas, exportación de casos con
integridad comprobable y gate de entrega en [PR #55](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/55).

## Dictamen y método

Existe una plataforma defensiva BAS/CTEM con API FastAPI, consola React, inventario multi-tenant,
análisis de exposición, simulación shadow, aprobaciones y auditoría. La implementación puede
evolucionar: no se justifica reconstruirla ni sustituir sus motores por otra biblioteca sin mediciones.
El producto completo solicitado por el master prompt **no está terminado**. Tampoco existe
evidencia de rentabilidad, superioridad competitiva, certificación o aceptación de producción.

La auditoría de este ciclo inspeccionó estructura, composición, contratos, permisos, modelos,
migraciones, workers, frontend, controles de seguridad, documentación y configuración de entrega.
Es una revisión estructural y de rutas críticas; no constituye una auditoría independiente de
cada línea ni una prueba sobre infraestructura del cliente. Los cambios locales anteriores se preservan.

Estados de desarrollo: `NOT STARTED`, `IN PROGRESS`, `IMPLEMENTED`. Estados de validación:
`TESTED` = pruebas automatizadas con alcance indicado; `VERIFIED` = comprobación integrada
con entorno y evidencia nombrados; `BLOCKED` = dependencia externa concreta. La existencia
de un archivo no completa una capacidad. Un estado sobre un subconjunto no se extiende al módulo entero.

## Evidencia del ciclo actual

Se implementó e integró el flujo **inventario → observaciones → reglas → incidentes →
playbooks → verificación posterior gobernada**, con consola y persistencia PostgreSQL.
Contratos, operación y límites: [docs/detection-and-playbooks.md](docs/detection-and-playbooks.md).
Resultados de las ejecuciones y alcance: [informe del ciclo](docs/enterprise-cycle-2026-12-03.md).
La configuración local explicita su store en memoria; la composición de producción añade
el store PostgreSQL y su readiness. El esquema actual requiere migración 0011 y reprovisión del rol.

## Evidencia histórica conservada

[docs/launch-validation.md](docs/launch-validation.md) registra el ciclo anterior: 1.476 resultados
backend aprobados consolidados, dos omisiones deliberadas y 163 pruebas frontend aprobadas.
El consolidado combina una ejecución completa con la repetición de 48 pruebas de despliegue,
después de corregir una aserción desactualizada; no representa una única ejecución completa verde.
Incluye PostgreSQL, Redis, Keycloak TLS, demo reproducible y contenedores locales.
Los escaneos finales pasaron la política de altas/críticas **corregibles**, sin excepciones por
advisory; persisten hallazgos de otras severidades y sin parche. Los artefactos `var/` son locales,
ignorados por Git y no equivalen a attestations de CI alojado.

## Matriz de capacidades frente al master prompt

| Área y requisito | Desarrollo real al inicio de este ciclo | Validación disponible | Brecha y evidencia |
|---|---|---|---|
| Plataforma unificada y dashboard | IMPLEMENTED para simulaciones, prioridades, mesh, seguridad y governance | TESTED local previo | No existen las 18 áreas completas del prompt; `frontend/src/App.tsx`, `components/AppShell.tsx` |
| Identidad y tenant compartidos | IMPLEMENTED | VERIFIED local con OIDC/RLS | Instalación final depende del IdP del operador; `security/identity.py`, `providers/oidc.py`, `migrations/versions/0003_row_level_security.py` |
| RBAC, MFA, revocación, sesiones | IMPLEMENTED | TESTED y OIDC real local | No implica que un IdP de producción esté configurado; `security/permissions.py`, `sessions.py`, `adapters/redis_token_revocation.py` |
| ABAC | IMPLEMENTED en el alcance limitado de políticas mesh: activo, entorno, clave, riesgo y caducidad | TESTED | Política ABAC transversal administrable no existe; `mesh/policy.py`, `mesh/models.py` |
| SAML nativo | NOT STARTED | Sin validación; implementación pendiente | Evaluar federación en el IdP OIDC antes de añadir otro protocolo al backend |
| API keys restringidas | NOT STARTED | Sin evidencia | Faltan emisión, hash, scopes, expiración, rotación y revocación |
| Organizaciones, usuarios, equipos y proyectos administrables | NOT STARTED como control plane del producto | Sin evidencia | Tenant verificado no equivale a CRUD de organizaciones o provisión de usuarios |
| Inventario y aislamiento | IMPLEMENTED | VERIFIED PostgreSQL local/RLS | Desarrollo usa memoria, producción PostgreSQL; `inventory/`, `adapters/postgres_inventory.py`, migración `0004` |
| Importación desde consola | IMPLEMENTED | TESTED | Preview sin escritura, UUID normalizados y commit explícito; `components/InventoryImport.tsx`, `api/app.py` |
| Normalización AWS/Kubernetes/Inspector | IMPLEMENTED para exports offline | TESTED con fixtures | No son conectores cloud activos; `inventory/importers.py`, `scripts/inventory_sync.py` |
| Descubrimiento cloud/red activo | NOT STARTED | BLOCKED: faltan conectores y alcances autorizados | No se descubre infraestructura de forma remota en el estado auditado |
| Propietario, procedencia temporal y última observación por activo | IN PROGRESS como modelo de producto | TESTED solo atributos actuales | `domain/models.py` tiene tipo, entorno, proveedor, región, tags y criticidad; no cubre todo el contexto solicitado |
| CVE, CVSS, hallazgos y evidencias | IMPLEMENTED | TESTED | `InventoryFinding` distingue detected/confirmed/inferred; falta ciclo completo de resolución/reapertura/verificación |
| EPSS y CISA KEV | IMPLEMENTED | TESTED; verificación histórica de feeds | Ficheros con frescura/procedencia; necesita operación periódica del operador; `intel/feeds.py`, `inventory/intel_source.py` |
| Catálogo MITRE ATT&CK y cobertura | IMPLEMENTED | TESTED | Catálogo versionado y provenance; no confundir presencia de técnica con cobertura demostrada; `intel/attack_catalog.py`, `coverage.py` |
| Risk Engine contextual | IMPLEMENTED | TESTED | Puntajes explicables, no probabilidades de compromiso calibradas; `attack/risk.py`, `intel/prioritization.py` |
| Attack Graph, rutas y choke points | IMPLEMENTED | TESTED | Grafo de relaciones aportadas, presupuestos y resultados parciales explícitos; `exposure/` |
| Visualización interactiva del grafo | IMPLEMENTED | TESTED frontend | Visual existente; filtrado/comparación avanzada se evalúa incrementalmente; `components/AttackGraph.tsx` |
| Validación BAS/autorización | IMPLEMENTED en laboratorio sintético | VERIFIED local previo | No es pentesting de producción; `bas/authorization.py`, `bas/runner.py`, `tests/security/` |
| Evaluación autónoma ofensiva sobre activos reales | NOT STARTED | BLOCKED: faltan conectores, alcance y validación | No habilitar exploración o explotación genérica por esta solicitud |
| Lifecycle de simulación, aprobación y recuperación | IMPLEMENTED | VERIFIED local previo | Contratos y workers durables, leases/fencing y checkpoints; `platform/`, `worker/` |
| Programación periódica de evaluaciones | IMPLEMENTED para escenarios shadow por tenant | TESTED local | PostgreSQL, leases/fencing y claves por ocurrencia; requiere procesador OIDC activo; `automation/`, migración `0014` |
| Observabilidad de la plataforma | IMPLEMENTED | VERIFIED local previo | OTLP exporta métricas/trazas del producto; no ingiere telemetría de seguridad de clientes; `adapters/otlp_telemetry.py` |
| Ingesta de eventos de seguridad | IMPLEMENTED para observaciones estructuradas | TESTED API y PostgreSQL local | `detection/`, `api/operations.py`, migración 0010; identidad de colector autenticada, replay atómico, límites explícitos; sin conectores EDR activos |
| Detección y correlación | IMPLEMENTED para tres reglas versionadas | TESTED ventanas, replays, concurrencia y aislamiento | Autenticación, configuración y hallazgos críticos; no es un SIEM/EDR general ni confirma compromiso |
| Gestión de incidentes observados | IMPLEMENTED | TESTED lifecycle, CAS, permisos y evidencia posterior | Asignación opaca, timeline, resolución ligada al colector y MFA configurado; separado del lifecycle mesh |
| Playbooks SOAR | IMPLEMENTED para dos investigaciones fijas | TESTED API/UI y append durable | Reutilizan inventario, ranking y grafo; recomendaciones sin ejecutar cambios. Editor genérico y respuesta externa NOT STARTED |
| Agentes runtime y herramientas | IMPLEMENTED para siete roles mesh deterministas y pipeline de simulación | TESTED | No hay trece agentes LLM ni acceso real a modelos Opus/Sonnet/Haiku; `mesh/agents.py`, `agents/` |
| Bus de agentes | IMPLEMENTED en proceso | TESTED límites y rutas | TTL/hops/colas/replay/history acotados; no es bus distribuido; Redis Streams procesa trabajos de simulación, `worker/` |
| RCA y generación de parches | IMPLEMENTED para reglas declarativas y propuestas shadow | TESTED | No generador universal de código/dependencias/cloud; `mesh/orchestrator.py`, `remediation/generator.py` |
| Validación aislada | IMPLEMENTED en copia de configuración y grafo | TESTED | No es un sandbox OS para ejecutar parches arbitrarios; `mesh/validation.py`, `remediation/verification.py` |
| Ejecución defensiva y rollback | IMPLEMENTED mediante adapter compare-and-set de laboratorio | TESTED | Producción no tiene conector y falla cerrado; `mesh/adapter.py`, `execution.py`, `api/compose.py` |
| Monitoreo continuo y regresiones | IMPLEMENTED para observación mesh invocada por API | TESTED | Falta scheduler; un resultado de simulación no demuestra que un fix productivo permanezca aplicado |
| Auditoría y evidencia | IMPLEMENTED | VERIFIED local previo | Hash chain es resistente a manipulación detectable, no inmutable frente al administrador; anclar cabeza fuera del escritor |
| Reporting y compliance evidence | IMPLEMENTED JSON/Markdown/PDF según módulo | TESTED | No certifica SOC 2/ISO; reporte de plataforma restringido; `compliance/`, `mesh/report.py` |
| Retención, backups y recuperación | IMPLEMENTED tooling | VERIFIED en ensayos históricos | RPO/RTO y restauración del despliegue final siguen pendientes; `retention/`, `scripts/backup_restore_drill.sh` |
| SaaS/self-hosted y despliegue | IMPLEMENTED artefactos Compose/Helm | TESTED/VERIFIED local previo | No hay servicio público de producción aprobado; `deploy/`, `Dockerfile*` |
| Planes, cuotas y metering | IMPLEMENTED | VERIFIED ledger PostgreSQL local | Derechos consultados en estado compartido, conciliación con caducidad y mapa de precios del operador; no portal contractual/fiscal completo |
| Rentabilidad y cobros | IMPLEMENTED escenarios y verificación Stripe opt-in | TESTED con proveedor simulado y PostgreSQL | Checkout sigue test-only; integración live no validada con cuenta real; sin clientes, pagos, churn o soporte medidos |
| Organizaciones, equipos e invitaciones | IMPLEMENTED | TESTED local | Membresía atenúa permisos OIDC, tokens de invitación hasheados, MFA y control de versiones; no provisiona cuentas IdP |
| Notificaciones | IMPLEMENTED bandeja durable y entrega firmada | TESTED local | Destinos del operador, deduplicación y reintentos acotados; cola explícita, falta validar receptor real |
| Integraciones GitHub/SIEM/secret managers | IMPLEMENTED contratos y adapters acotados | TESTED; algunos servicios reales/emulados locales | GitHub produce propuestas; forward de auditoría e importador ECS offline de autenticación; secrets AWS no es descubrimiento AWS |
| Jira, ServiceNow, Slack, Teams, GitLab, EDR | NOT STARTED como conectores del producto | BLOCKED: sin integración ni credenciales | No anunciar conectividad; el ciclo no autoriza enviar mensajes a terceros |
| SARIF, STIX/TAXII, OCSF, syslog | NOT STARTED como ingesta/intercambio general | Sin evidencia | Incorporar formatos por casos reales; no declarar compatibilidad por aceptar JSON |
| Seguridad del producto y supply chain | IMPLEMENTED múltiples controles | TESTED; escaneos locales previos | Revisión independiente, CI hospedado y posture del deployment pendientes; `SECURITY.md`, `.github/workflows/` |

## Deuda y riesgos prioritarios

1. Integración de datos: la telemetría, hallazgos, casos y playbooks deben reutilizar el tenant
   y los UUID de inventario. Duplicar conceptos en nuevos módulos produciría fuentes contradictorias.
2. Evidencia: `confirmed` en un export es una afirmación de su fuente, no prueba criptográfica
   de explotación. Una correlación genera una detección; no confirma automáticamente un compromiso.
3. Operación mesh: el pipeline es síncrono y su bus local no tiene las garantías del worker durable.
   La ejecución automática ahora está deshabilitada por defecto; requiere opt-in explícito
   `allow_automatic_execution`. Solo la fixture sintética lo habilita para LOW de laboratorio.
4. Escala: los límites de grafo y de CPU previenen trabajo ilimitado, pero no son benchmarks
   de escala enterprise ni aislamiento de cómputo por cliente. El inventario completo sigue siendo costoso.
5. Documentación: hay afirmaciones históricas de "solo falta infraestructura" y límites obsoletos
   sobre reports mesh. La matriz actual y las pruebas del código prevalecen sobre esas descripciones.
6. Comercial: faltan pilotos pagados, coste real de atención, contratos, operación de pagos y
   métricas de retención. El motor económico no acredita rentabilidad.

## Referencias públicas y conversión funcional original

Consultadas el 2026-12-03. Son descripciones públicas de proveedores, no validaciones de este producto
ni licencia para copiar sus interfaces, código o marcas. No se atribuyen aquí ingresos, beneficios
o liderazgo cuantificado a proveedores cuya evidencia financiera no se ha verificado.

| Referencia | Principio documentado | Aplicación al producto propio |
|---|---|---|
| [Palo Alto Networks: arquitectura Cortex XSIAM](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/learn-about-cortex-xsiam.md) | Datos de seguridad, investigación y automatización integrados | Identidades, activos, eventos y evidencias compartidos mediante contratos internos |
| [Fortinet: FortiSOAR](https://www.fortinet.com/products/fortisoar) | Playbooks y agentes bajo controles de ejecución y acceso | Pasos tipados, permisos por herramienta, límites y trazas verificables |
| [CrowdStrike: reglas de correlación](https://developer.crowdstrike.com/ngsiem/correlation-rules/) | Reglas que relacionan eventos y permiten analizar cobertura | Detecciones explicables conservando los eventos y reglas que las producen |
| [Pentera: plataforma de validación](https://pentera.io/pentera-platform/) | Validación de exposición y verificación de remediación | Separar reporte de scanner, simulación y verificación posterior; conservar alcance shadow |
| [Horizon3: tipos de evaluación](https://docs.horizon3.ai/portal/test_types/) | Pruebas repetibles, programación y comprobación de fixes | Catálogos autorizados, lifecycle durable y comparación histórica antes de añadir ejecución externa |
| [XM Cyber: exposición externa y grafo](https://xmcyber.com/platform/external-attack-surface-management/) | Conexión de exposición externa con rutas y choke points | Reutilizar el grafo existente para priorizar cambios de mayor efecto medido en el modelo |
| [Tenable: inventario de activos](https://www.tenable.com/solutions/asset-inventory) | Activos y contexto de exposición consolidados | IDs estables, procedencia y contexto empresarial reutilizados por todos los módulos |

## Próximo trabajo y evidencia requerida

El flujo integrado tiene pruebas propias y de regresión con alcance registrado en el informe.
El lifecycle conservador de retención/archivo por tenant está implementado desde la PR #56.
Antes de una ingesta sostenida faltan benchmarks representativos del despliegue y su operación.
La exportación completa de un caso y los listados/contadores SQL ya están implementados;
correlación y revisión de candidatos aún usan snapshots acotadas. La administración de
organizaciones y el scheduler shadow están implementados; quedan proyectos separados,
credenciales de automatización restringidas con renovación, conectores productivos y
validación del despliegue final. El importador ECS es offline y acotado a autenticación.
La rentabilidad exige pilotos y costes medidos. Véase [operación SaaS](docs/saas-operations.md).
Las fases completas conservan sus brechas en [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md).
