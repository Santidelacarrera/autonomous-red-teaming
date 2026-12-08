# Qué falta para empezar con clientes

Revisión: **2026-12-07**, America/Santiago. El alcance actual es un MVP defensivo
para un piloto controlado: inventario importado, observaciones atribuibles, tres
reglas deterministas, dos playbooks de investigación y simulaciones shadow gobernadas.
La aceptación de laboratorio está descrita en [el piloto MVP](mvp-pilot-acceptance.md).
No equivale a una instalación de cliente aceptada ni acredita rentabilidad.

El código puede seguir teniendo defectos y capacidades pendientes. Esta lista distingue
la preparación del primer piloto, la operación comercial y las ampliaciones de producto.
La [checklist anterior](go-live-checklist-2026-12-04.md) se conserva como historia;
sus esquemas y cifras antiguos no son instrucciones de despliegue vigentes.

## Antes del primer piloto con datos propios

| Pendiente | Trabajo y evidencia para cerrarlo |
|---|---|
| Entorno del cliente | Dominio/TLS, destino de despliegue y PostgreSQL/Redis/OTLP con recursos y almacenamiento dimensionados. El [preflight](mvp-operations-cycles.md) y el [checker de lecturas](mvp-deployment-check.md) deben pasar contra ese entorno. |
| Identidad real | Configurar issuer, audiencia, organización, roles y AMR/MFA; registrar el cliente público PKCE y sus URI exactas. Probar login, MFA, logout entre réplicas, permisos y tenant ajeno con identidades reales. |
| Migraciones y privilegios | Aplicar migraciones hasta head —actualmente `0014`— con la identidad de migración; reprovisionar `deploy/postgres/app-role.sql`. La API y los workers no reciben ese DSN ni el rol de mantenimiento. Véase [administración, pagos y automatización](saas-operations.md). |
| Datos y fuentes autorizadas | Importar un inventario propio con IDs estables y entregar observaciones por formulario o [colector](mvp-collector-cycles.md). Verificar frescura, procedencia, duplicados y cobertura de los casos de uso elegidos. Los imports offline no son discovery activo ni conectores EDR. |
| Evidencia y recuperación | Acordar capacidad y conservación, custodia/cifrado de copias y anclaje de auditoría fuera del escritor. Restaurar una copia de esa instalación y medir RPO/RTO; ensayar el [archivo gobernado](security-retention.md) con su rol separado. |
| Operación y seguridad | Asignar operador, alertas y respuesta a fallos. Revisar dependencias y exposición según [la disposición de seguridad](mvp-security-disposition.md). En Windows, comprobar ACL del almacenamiento: los modos POSIX no prueban permisos de Windows. |
| Aceptación del recorrido | Crear un caso propio, investigar, aportar verificación posterior, resolver, revisar contradicciones tardías, cerrar y descargar la evidencia. Confirmar que una verificación obsoleta bloquea el cierre y que una nueva puede renovarse con MFA/CAS. |
| Volumen de auditoría | En Helm, API, worker y retention comparten el claim: requiere `ReadWriteMany`, también con `existingClaim`. `ReadWriteOnce` puede provocar Multi-Attach; el único modo con un escritor requiere una sola API y deshabilitar worker y retention, por lo que no cubre el piloto completo. Cada escritor conserva su propio archivo de auditoría. |
| Tokens OIDC | Configurar su duración dentro de `ART_OIDC_MAX_TOKEN_LIFETIME_SECONDS` —3600 segundos por defecto— según la política del operador. La consola avisa y retira la sesión al caducar; comprobar reautenticación/MFA y retorno al caso con la duración real elegida. |

Los recibos deben identificar la revisión, el entorno, el alcance, la fecha y el
responsable de aceptación. No registrar tokens, contraseñas ni semillas MFA en ellos.
Las ejecuciones con datos ficticios sirven como regresión del producto; no cierran
los renglones de un cliente.

**BAS refuses any non-loopback DSN.** Las pruebas BAS solo aceptan bases locales
de laboratorio desechables, con la autorización exigida. No se apunta `--postgres-dsn`
a la base gestionada del cliente. El ensayo de piloto tiene su propia composición
local aislada y tampoco acepta un DSN de una instalación existente.

## Antes de venderlo como servicio operado

| Pendiente | Qué falta comprobar o implementar |
|---|---|
| Oferta y precio | Definir alcance, unidad de cobro, soporte y precio con un piloto real. El cálculo de [escenarios económicos](compliance-and-billing.md) no demuestra margen: introducir costes observados de infraestructura, almacenamiento, soporte y adquisición. |
| Cobros y suscripciones | Planes, cuotas, ledger y vistas previas, más [Checkout y verificación de firma exclusivamente de prueba](test-payment-integration.md). Faltan cuenta/transacción del operador, endpoint y deduplicación persistente de webhooks, conciliación, derechos de suscripción, devoluciones e impuestos. No hay cobro real habilitado. |
| Incorporación de clientes | El [preparador de alta](customer-onboarding.md) genera archivos privados y validados con planes del operador. No instala configuración ni provisiona el IdP. Faltan organización/usuarios/equipos/invitaciones como control plane y la aceptación de ese alta en la instalación. |
| Servicio y capacidad | Medir latencia, consumo, recuperación y concurrencia con la carga esperada del cliente; definir objetivos de servicio, alertas, soporte y responsabilidades a partir de esas mediciones. Una duración del ensayo no es un SLA. |
| Evidencia organizacional | Formalizar responsabilidades, tratamiento de datos, conservación y compromisos de servicio aplicables. Los reportes del producto no conceden certificaciones ni sustituyen una revisión independiente. |

La cuenta del proveedor, sus secretos, las decisiones comerciales y la aceptación
del operador no se inventan desde el repositorio. Implementar estos conectores con
fixtures y contratos locales es posible, pero no acredita su conexión o uso real.

El [evaluador de aceptación](customer-acceptance.md) comprueba evidencia por revisión,
destino, fecha y hash, y mantiene los renglones ausentes abiertos. La
[monitorización del piloto](mvp-monitoring.md) incluye exporter privado y reglas
iniciales; requiere conectar y ensayar la recepción de alertas del operador.

## Ampliaciones según lo que pida el piloto

Persisten capacidades de producto que requieren implementación, además de infraestructura:

- Conectores EDR/SIEM/CMDB, sincronización/discovery y evaluación de su cobertura.
- Programación de evaluaciones por organización y notificaciones con destinos autorizados.
- Reglas/playbooks adicionales y medición de falsos positivos con observaciones reales.
- Administración de organizaciones/equipos, claves de servicio y más formatos de intercambio.
- Conectores de respuesta productiva y rollback, con permisos y política expresos.

Su estado detallado está en [PROJECT_STATUS.md](../PROJECT_STATUS.md) y
[IMPLEMENTATION_TRACKER.md](../IMPLEMENTATION_TRACKER.md). No es necesario implementar
todo el master prompt para ensayar el recorrido acotado del MVP, y esas capacidades
no se anuncian como disponibles mientras estén pendientes.

## Gate de entrega del código

Antes de fusionar una revisión deben pasar, para su commit definitivo, los jobs
aplicables de `ci`, `codeql`, `scorecard`, `browser-acceptance`, `pilot-acceptance` y
`disaster-recovery-drill`. Revisar JUnit, omisiones, SARIF, recibos y política de
dependencias; un workflow terminado no demuestra por sí solo ausencia de hallazgos.
Las publicaciones/attestations omitidas por sus condiciones no cuentan como ejecutadas.
