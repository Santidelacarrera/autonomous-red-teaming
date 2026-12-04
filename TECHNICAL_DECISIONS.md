# Decisiones técnicas

Fecha inicial: 2026-12-03. Las decisiones evolucionan mediante cambios revisables y evidencia.
Una propuesta no se convierte en implementación por figurar en este documento.

## ADR-001 — Evolucionar el monolito modular

**Estado:** aceptada para este ciclo. Se mantienen Python/FastAPI, Pydantic, React/TypeScript/Vite,
PostgreSQL/asyncpg, Redis Streams y los puertos existentes. La aplicación ya separa dominio,
servicios, adapters y composición. Añadir otro ORM, framework de colas o microservicios antes de
medir la limitación agregaría contratos y operación sin resolver la brecha de integración.

Consecuencia: los módulos nuevos reutilizan identidad, inventario, stores y observabilidad.
Una separación física futura necesita una frontera de privilegios o una carga medida que la justifique.

## ADR-002 — Conservar el motor de grafos acotado

**Estado:** aceptada. `exposure/` y `attack/` implementan recorridos, presupuestos, choke points,
cuts y explicaciones con pruebas de escala. No se introduce NetworkX ni React Flow solo porque
el master prompt los mencione como alternativas. La visualización propia ya está integrada.

Consecuencia: benchmark y equivalencia de resultados preceden cualquier sustitución. Las rutas
siguen siendo inferencias sobre relaciones aportadas salvo que otra evidencia valide un paso.

## ADR-003 — Tenant e identidad como autoridad compartida

**Estado:** existente, conservada. `organization_id` se obtiene de la credencial verificada;
roles se traducen a permisos por la política local. Los bodies no eligen otra organización.
Cada servicio valida referencias y la base de datos aplica RLS cuando está soportada.

Consecuencia: un nuevo módulo no inventa otra autenticación ni un almacén global de activos.
Un administrador de tenant sigue sin poder consultar datos de otro tenant. El rol de plataforma
no convierte los endpoints de tenant en una interfaz de lectura global.

## ADR-004 — Separar observación, inferencia, validación y resolución

**Estado:** aceptada para la integración de este ciclo. Se conserva la distinción actual entre
scanner, confirmación de su fuente, simulación shadow y verificación posterior. Un motor de
correlación debe producir una detección con regla/eventos soporte, no afirmar automáticamente
que hubo compromiso o que un hallazgo quedó resuelto.

Consecuencia: UI y API exponen procedencia y limitaciones. Falta de eventos o un export parcial
no resuelve un incidente. No se asignan probabilidades de compromiso sin calibración y datos.

## ADR-005 — Telemetría de producto e ingesta de seguridad tienen contratos diferentes

**Estado:** implementada para observaciones tipadas. OTLP existente exporta trazas y métricas
de la plataforma. Esa conexión no acredita recepción de eventos EDR, syslog o cloud del cliente.

Consecuencia: cada ingesta necesita schema, permisos, tenant, idempotencia, límites y política de
retención propios. Aceptar JSON no se anuncia como OCSF/STIX/SARIF. Los conectores de formato
se incorporan con fixtures oficiales, normalización y casos negativos verificables.

## ADR-006 — Eventos y playbooks tipados, sin intérprete arbitrario

**Estado:** implementada para los dos playbooks fijos de investigación. El workflow recibe valores estructurados,
IDs y referencias acotadas. Sus pasos pertenecen a un catálogo permitido y no a Python evaluable,
shells, plantillas ejecutables o URLs arbitrarias. Todo texto externo se trata como dato.

Consecuencia: cambios de permisos, políticas, tenants, alcance o aprobaciones no son herramientas
del agente. Reintentos, estados y efectos se prueban. Un conector de salida requiere un destino
preconfigurado y autorización; no se usa una URL enviada por el evento como instrucción de acción.

## ADR-007 — Reutilizar el concepto de incidente sin confundir dominios

**Estado:** aceptada como criterio. Los incidentes mesh existentes representan un ciclo de
hardening sobre configuración. Una detección de autenticación/telemetría no tiene necesariamente
un parche CAS aplicable ni el mismo lifecycle de validación.

Consecuencia: la nueva investigación puede referenciar incidentes mesh o simulaciones por IDs,
pero no fuerza una conversión semántica que declare validado o reparado lo que solo se observó.
Los contratos implementados y sus transiciones figuran en `docs/detection-and-playbooks.md`.
Los incidentes de telemetría comparten identidad/activos pero conservan su lifecycle propio;
no existe una conversión automática entre dominios.

## ADR-008 — Nivel 2 para nuevas capacidades; ejecución externa opt-in

**Estado:** implementada como default de política mesh y de los playbooks nuevos. El modo inicial
es detectar, analizar, proponer y validar en aislamiento. `allow_automatic_execution` es `false`
por defecto y la fixture sintética opta explícitamente por `true`.
El adapter de producción mesh permanece ausente y falla cerrado. El comportamiento automático
LOW de la política de laboratorio no autoriza su activación en producción.

Consecuencia: cambios sensibles necesitan aprobación humana vinculada al hash exacto y con TTL.
Ningún LLM o contenido de herramienta puede concederla. El rollback es comprobado y la respuesta
se juzga por el estado observado dentro de la frontera en que se ejecutó.

## ADR-009 — Persistencia de producción y aislamiento son criterios de aceptación

**Estado:** existente, se extiende a cada módulo nuevo. PostgreSQL usa migraciones, rol sin
superuser/BYPASSRLS, filtros tenant y RLS forzada. Desarrollo puede usar adapters locales,
identificados como tales. Un store de memoria nunca se declara durable.

Consecuencia: si una nueva capacidad solo tiene store local, su disponibilidad productiva
queda deshabilitada o marcada explícitamente hasta existir composición, readiness, migración,
pruebas de reinicio/concurrencia y aislamiento de base de datos.

## ADR-010 — Presupuestos de recursos permanecen ligados al trabajo real

**Estado:** existente, conservada. Cancelar la petición HTTP no cancela un hilo CPU. La admisión
de `inventory/workload.py` retiene su plaza hasta que finaliza el trabajo subyacente y no crea
una cola de espera ilimitada. Los motores tienen presupuestos de exploración y resultados parciales.

Consecuencia: nuevos workflows deben añadir sus límites, timeouts, ciclo máximo y control de
reintentos. Este bulkhead por proceso no se presenta como aislamiento de CPU entre clientes
ni como sustituto de límites del orquestador o rate limiting compartido.

## ADR-011 — Identidad real de los agentes de desarrollo y del producto

**Estado:** aceptada. Este ciclo utiliza agentes Codex disponibles para arquitectura, implementación
y revisión. OPUS/SONNET/HAIKU son nombres de rol del pedido, no modelos a los que se haya acreditado
acceso. Los agentes del entorno de desarrollo tampoco son los agentes runtime del producto.

Consecuencia: el catálogo del producto enumera únicamente roles que tienen herramientas,
contratos, estado y evidencia reales. Un motor determinista no se rebautiza como LLM autónomo.
Los trece roles pedidos requieren una matriz de capacidades y aceptación separada.

## ADR-012 — Modelo comercial como escenario, no como evidencia de beneficio

**Estado:** existente, conservada. El cálculo de economía unitaria usa supuestos explícitos,
decimales, costes y resultados desconocidos cuando falta información. El metering no cobra.

Consecuencia: pilotos, ingresos, churn, soporte y coste de adquisición deben medirse fuera de
una demo. No se conectan pagos o se alteran registros reales sin configuración autorizada.

## ADR-013 — Dependencias corregidas antes de excepciones permanentes

**Estado:** implementada en el ciclo previo. Caddy 2.11.9 se compila con `compress v1.20.2`
y `x/net v0.62.0`, graph de módulos y checksums fijados, toolchain por digest y compilación offline.
La política de imagen no contiene excepciones por advisory; `only-fixed` sigue siendo su alcance.

Consecuencia: futuras actualizaciones mantienen las correcciones y se verifican con build-info,
TLS/proxy y escaneo. No se interpreta un gate verde como ausencia de vulnerabilidades sin parche.

## ADR-014 — Evidencia de prueba fechada y sin promoción automática

**Estado:** aceptada. Se distinguen test existente, test ejecutado, fixture, emulación, servicio
real local y despliegue del cliente. Se retienen fallos y razones de skips, así como las entradas
de un consolidado de resultados. La auditoría final no es una certificación externa.

Consecuencia: cada cierre registra comando, resultado, entorno y límites. Los documentos
históricos no sobreescriben la matriz actual ni son prueba de una ejecución nueva.

## ADR-015 — Evidencia append-only y correlación transaccional por tenant

**Estado:** implementada. `PostgresDetectionStore` usa la migración 0010, RLS forzada,
eventos/detecciones append-only y un lock transaccional por tenant. El mismo lock comprende
snapshot, correlación y commit; los incidentes se actualizan con CAS e historial conservado.
La verificación liga activo, colector autenticado, fuente, control/hallazgo/sujeto y fecha.

Inventario puede reutilizar explícitamente esa conexión mediante un provider validado por
tarea y tenant, sin adquirir otra del pool ni cambiar el scope del padre; usa savepoints.
El flujo con una conexión y los rechazos entre tareas/tenants tienen pruebas PostgreSQL.

Consecuencia: una lectura no adquiere privilegios de coordinador global y una mutación
no cambia parcialmente un lote. Las GUC de RLS seleccionan scope, no prueban identidad
frente a SQL arbitrario o robo de credenciales. El servicio continúa siendo la frontera
de autenticación y autorización. FK RESTRICT evita borrar activos con evidencia retenida.

## ADR-016 — Capacidad explícita antes de promesas de ingesta ilimitada

**Estado:** implementada para el piloto. Las snapshots tienen caps de 20.000 eventos,
5.000 detecciones y 5.000 incidentes por tenant; al alcanzarlos la operación falla sin
evicción silenciosa de evidencia o IDs de replay. La UI declara durabilidad y datos ausentes.

Consecuencia: la ingesta sostenida exige una entrega propia de retención/exportación,
queries paginadas y benchmarks. Las tareas de retención anteriores no purgan estas tablas.
No se presenta el límite de piloto como rendimiento SIEM demostrado.
