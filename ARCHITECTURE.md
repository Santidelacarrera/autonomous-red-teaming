# Arquitectura de Autonomous Red Teaming

Revisión: 2026-12-04. Estado real en [PROJECT_STATUS.md](PROJECT_STATUS.md).
Decisiones y alternativas: [TECHNICAL_DECISIONS.md](TECHNICAL_DECISIONS.md).

## Base existente

La plataforma es un monolito modular Python/FastAPI con una consola React/TypeScript/Vite.
Los contratos de dominio y puertos separan los motores deterministas de sus adapters.
La API no ejecuta comandos ofensivos sobre la infraestructura descrita por el inventario.

```mermaid
flowchart LR
    UI[Consola React] --> HTTP[FastAPI: identidad, tenant, permisos, límites]
    COL[Colector de exports: validación, identidad, checkpoint] --> HTTP
    HTTP --> DET[Observaciones, detecciones y casos: PostgreSQL RLS]
    MAINT[CLI de mantenimiento: rol separado, bloqueo del tenant] --> DET
    MAINT --> ARCH[Archivo verificable, recibos y replay IDs inmutables]
    HTTP --> INV[InventoryService]
    INV --> IS[InventoryStore: PostgreSQL / memoria dev]
    INV --> INT[KEV, EPSS, ATT&CK con procedencia]
    INV --> EXP[ExposureGraph y ChokePointEngine]
    HTTP --> SIM[SimulationService]
    SIM --> OPS[OperationalStore: PostgreSQL / SQLite dev]
    SIM --> BUS[Redis Streams / dispatcher local dev]
    BUS --> WORK[Worker con leases y fencing]
    WORK --> SHADOW[LangGraph + modelo shadow]
    SHADOW --> REVIEW[Propuesta y aprobación humana]
    REVIEW --> VERIFY[Verificación simulada y reportes]
    HTTP --> MESH[MeshService y políticas deterministas]
    MESH --> MS[MeshStore y auditoría por tenant]
    MESH --> ADAPTER[Adapter CAS: solo fixture lab disponible]
    HTTP --> GOV[Planes, metering y evidencia compliance]
    HTTP --> AUDIT[Auditoría durable y SIEM forward]
    HTTP --> OTEL[Observabilidad OTLP de la plataforma]
```

Producción compone PostgreSQL con rol de aplicación sin privilegios, Redis compartido,
OIDC/JWKS, secretos externos, auditoría durable y telemetría. Desarrollo utiliza adapters
de alcance reducido y credenciales de desarrollo explícitas. La composición rechaza
adapters de desarrollo cuando se exige capacidad de producción.

## Identificadores, confianza y persistencia

| Contrato | Autoridad | Regla de integración |
|---|---|---|
| `organization_id` | Credencial verificada | No proviene del cuerpo, query o un encabezado arbitrario del cliente |
| `asset_id` | Inventario del tenant | Las referencias de eventos/hallazgos deben resolverse dentro del mismo tenant |
| Run, finding e incident IDs | Sus repositorios de dominio | Referencias opacas; un ID conocido no concede acceso |
| Evidencia | Fuente, fecha, método, referencias y hash cuando exista | No promover una inferencia a hecho ni borrar la procedencia |
| Política y aprobación | Operador autenticado | Un agente no puede autoaprobarse, modificar alcance o cambiar sus permisos |
| Resultado de simulación | Workflow shadow versionado | No demuestra una corrección aplicada en producción |

Las tablas operativas, inventario, mesh y metering tienen migraciones y RLS cuando corresponde.
El aislamiento usa filtros tenant en aplicación y políticas forzadas en PostgreSQL. Los
coordinadores de workers tienen un alcance distinto al de una consulta tenant; ese privilegio
no se entrega a la API como capacidad de lectura global para usuarios.

## Evolución integrada de este ciclo

El flujo implementado conecta eventos observados con activos existentes y conserva el vínculo
hasta una investigación y resolución gobernadas. `detection/` contiene modelos, correlación
y lifecycle; `playbooks/` orquesta motores existentes; `api/operations.py` reutiliza los
guards de identidad, permisos, MFA, rate limit y auditoría de `api/app.py`.
La consola usa `api/operations.ts` y `pages/OperationsPage.tsx`. Contratos exactos y límites:
[operaciones de seguridad](docs/detection-and-playbooks.md).

`PostgresDetectionStore` comparte pool y tenant del inventario, sin crear otra autoridad de
identidad. La migración 0010 añade tres tablas con RLS forzada y referencias RESTRICT a activos.
Un advisory lock transaccional por tenant serializa correlación y commit entre réplicas;
eventos/detecciones son append-only y los incidentes usan CAS. El rol de aplicación carece
de privilegios owner/superuser/BYPASSRLS. Las variables de sesión de RLS no son autenticación
frente a un actor con SQL arbitrario o credenciales de base de datos comprometidas.

Las investigaciones guardan el digest de una única snapshot del inventario y la versión del
incidente. Un cambio concurrente impide adjuntar resultados obsoletos. La verificación es una
atestación posterior del mismo colector autenticado; el producto no la convierte en prueba
independiente de remediación de producción. Retención y capacidad fallan de forma explícita,
sin descartar silenciosamente evidencia.

```mermaid
flowchart LR
    SOURCE[Export o evento autorizado] --> INGEST[Ingesta autenticada y normalización acotada]
    INGEST --> EVID[Evento observado + procedencia]
    INV[Inventario tenant] --> CONTEXT[Contexto del activo y hallazgos]
    EVID --> RULE[Reglas deterministas de correlación]
    CONTEXT --> RULE
    RULE --> DET[Detección con regla y eventos soporte]
    DET --> CASE[Incidente con timeline y lifecycle]
    CASE --> PLAY[Playbook permitido y trazable]
    PLAY --> GATE[Política y aprobación cuando corresponda]
    GATE --> SAFE[Análisis / propuesta / simulación autorizada]
    SAFE --> RESULT[Resultado, evidencia y siguiente verificación]
    RESULT --> CASE
```

Cada paso comparte tenant, identidad, activo y referencias; los errores se registran sin
exponer payloads sensibles. La respuesta externa requiere un conector real, sus permisos
mínimos y autorización de alcance. JSON genérico no implica compatibilidad OCSF, SARIF,
STIX/TAXII ni interoperabilidad con EDR/SIEM comerciales.

## Fronteras que se conservan

- **Control y ejecución:** la capa de decisión no recibe un shell genérico ni credenciales
  globales. El mesh existente cambia una clave mediante compare-and-set de un adapter restringido.
- **Observación y autorización:** un evento, documento o salida de herramienta es dato no
  confiable. Su contenido nunca redefine instrucciones, políticas, scope o herramientas.
- **Análisis y ejecución ofensiva:** ataque posible en el grafo, prueba de scanner y simulación
  son estados distintos; el ciclo no añade explotación remota ni amplía activos autorizados.
- **Telemetría interna y de clientes:** OTLP del producto describe su salud. La ingesta de
  seguridad de clientes exige un contrato y controles propios.
- **Bus local y distribuido:** `mesh.MessageBus` es local; el broker Redis existente procesa
  trabajos de simulación. No se atribuyen a uno las garantías del otro.
- **Aislamiento lógico y sandbox:** una copia de configuración valida reglas declarativas,
  no aísla procesos o código arbitrario. Un sandbox OS real requiere otro modelo de amenaza.

## Dependencias y operación

Se mantienen los motores de grafo existentes, asyncpg y los puertos de almacenamiento.
No se introduce NetworkX, React Flow, Celery, un segundo ORM ni una base alternativa para
renombrar funcionalidades existentes. Una incorporación futura exige evidencia de necesidad,
benchmark, evaluación de seguridad y plan de migración.

Las garantías de worker incluyen idempotencia, leases, fencing, checkpoints y reintentos
acotados. No se extienden automáticamente al pipeline síncrono mesh. Los límites de análisis
del inventario retienen capacidad cuando la petición expira; CPU/memoria de contenedores y
rate limiting distribuido siguen siendo responsabilidades complementarias del despliegue.

La consola es estática y comparte origen con la API a través de Caddy/TLS o ingress. Caddy se
compila con dependencias corregidas y locks verificables en `deploy/console/`. CI genera
evidencia y ejecuta checks; una configuración de CI no acredita una ejecución alojada exitosa.

La documentación especializada existente sigue vigente dentro de su alcance:
[API](docs/api-architecture.md), [store](docs/operational-store.md),
[worker](docs/distributed-execution.md), [inventario](docs/inventory.md),
[mesh](docs/mesh-threat-model.md), [despliegue](docs/deployment.md).
