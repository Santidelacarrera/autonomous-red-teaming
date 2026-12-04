# Roadmap de implementación y aceptación

Revisión: 2026-12-03. El orden evoluciona el código existente. Las capacidades ya probadas
se conservan; cada nueva entrega debe añadir un flujo útil y verificable, no solo un nombre.
La matriz de origen está en [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Orden de trabajo

| Fase del master prompt | Estado global de desarrollo | Trabajo existente reutilizable | Próximo resultado y aceptación |
|---|---|---|---|
| 0. Auditoría y arquitectura | IMPLEMENTED para la revisión estructural; aceptación de entrega en curso | Código, pruebas e informes previos | Seis documentos raíz coherentes, matriz de brechas, decisiones y evidencias enlazadas; no atribuir nuevas pruebas a la auditoría documental |
| 1. Unified Platform Core | IN PROGRESS | Identidad tenant, RBAC, OIDC, auditoría, API y stores | Añadir capacidades transversales sin duplicar autenticación; cubrir permisos, aislamiento, errores e idempotencia en cada nueva ruta. Org/user/team/project CRUD y API keys requieren una entrega propia |
| 2. Asset Intelligence | IN PROGRESS | Inventario, normalizadores de exports AWS/K8s e importación UI | Aportar fuente, última observación y ownership cuando proceda; demostrar dedupe con datos autorizados. Discovery activo solo con conector y scope reales |
| 3. Vulnerability and Exposure Management | IN PROGRESS | CVE/CVSS, EPSS/KEV y ranking contextual | Ciclo de hallazgo con evidencia de cambio de estado, verificación, reapertura y trazabilidad; jamás resolver automáticamente por desaparición en una respuesta parcial |
| 4. Attack Path Engine | IMPLEMENTED para análisis del inventario/modelo | Motores acotados, choke points y grafo UI | Extender explicaciones/evidencias sin inventar relaciones; datasets representativos y resultados parciales explícitos. Validación en producción todavía pendiente |
| 5. Autonomous Security Validation | IN PROGRESS | BAS de laboratorio y lifecycle shadow | Reutilizar catálogo/autorización y evidencia reproducible. Evaluaciones reales necesitan scopes, conectores, autorización y pruebas específicas; ningún exploit genérico por defecto |
| 6. Security Telemetry and Detection | IN PROGRESS en este ciclo | Identidad, inventario, fuentes y auditoría | Ingesta JSON autenticada y acotada → eventos → reglas → detecciones/incidentes; conservar fuente/fechas, rechazar referencias tenant ajenas y replays conflictivos |
| 7. SOAR and Playbooks | IN PROGRESS en este ciclo | Políticas, aprobación, servicios de simulación y stores | Playbooks tipados, pasos permitidos, límites, fallos y trazas; casos verificables sobre detecciones. No ejecutar código o solicitudes arbitrarias desde datos no confiables |
| 8. Autonomous Mesh Defense | IN PROGRESS | Siete roles deterministas, patch hash, sandbox y CAS lab | Integrar contextos compartidos; separar propuestas y ejecución. Trece roles completos y modelos externos no se presumen existentes |
| 9. Continuous Verification | IN PROGRESS | Verificación mesh, rollback checked y resultados antes/después | Historial y scheduling con leases/idempotencia; datos tardíos y regresiones probados. No declarar fix productivo por éxito del modelo |
| 10. Enterprise Platform | IN PROGRESS | RLS, OIDC, cuotas, reportes, Compose/Helm y supply chain | Administración, licencias/contratos, conectores operados y pruebas del despliegue final. Pilotos, costes reales y cobro autorizado para validar comercialización |

`IMPLEMENTED` de una capacidad acotada no termina la fase completa ni sustituye la validación.
Los estados de desarrollo y validación se actualizan por separado en el tracker.

## Entrega integrada prioritaria de este ciclo

El flujo de los puntos 1–7 está implementado y tiene pruebas propias, UI y persistencia
PostgreSQL. Su alcance y validación están en [el informe del ciclo](docs/enterprise-cycle-2026-12-03.md).
Esto no completa las fases 6 y 7 del producto general: faltan conectores, volumen sostenido,
retención de seguridad y un editor de playbooks ampliable con validación de herramientas.

1. Contratos de eventos con ID estable, fecha, fuente, tipo, severidad y activo del tenant.
2. Reglas de correlación deterministas con evidencia exacta y ventanas/budgets definidos.
3. Incidentes con estados, timeline, decisiones y propietario cuando el contrato lo permita.
4. Playbooks que consuman esos incidentes y reutilicen servicios/políticas existentes.
5. API y consola con permisos, estados vacíos honestos y errores accionables.
6. Pruebas de integración: importación de activo → ingesta → detección → caso → acción
   permitida → evidencia. Añadir casos negativos de tenant, replay, autorización, límites
   y ausencia de conector. Resultado simulado y cambio real deben distinguirse en cada paso.
7. Registrar migración, store, retención, métricas y verificación del entorno efectivamente
   ejercitado. Un store de memoria no se publicita como persistencia de producción.

## Criterios que impiden dar por terminada una entrega

- Endpoint sin permisos o sin mediación tenant sobre toda referencia recibida.
- Eventos/acciones sin procedencia, evidencia o identidad de ejecución.
- Reintentos que duplican cargos, hallazgos, incidentes o cambios externos.
- "Éxito" producido por un mock presentado como conexión real.
- Integración opcional que cae silenciosamente a un adapter de desarrollo en producción.
- Workflow que amplía alcance, interpreta datos como instrucciones o cambia su política.
- Ausencia de pruebas de error/regresión o documentación distinta del comportamiento del código.

## Dependencias externas concretas

| Capacidad | Lo que falta fuera del repositorio | Evidencia necesaria para desbloquear |
|---|---|---|
| OIDC/SSO de producción | Issuer, audience, cliente público PKCE, redirect URIs y claims de tenant/roles/MFA del operador | Login real, audience/issuer erróneos rechazados y aislamiento entre dos organizaciones |
| Persistencia/recuperación productiva | PostgreSQL/Redis administrados, TLS, roles, backups y objetivos del operador | Migraciones, reinicio, caída, restauración con RLS y RPO/RTO medidos |
| Observabilidad y SIEM | Backend de monitoreo, endpoint real de SIEM, credenciales y mapping | Señal recibida, alertas atendidas, reconciliación y retención comprobadas |
| Discovery/cloud/EDR | Cuenta/conector, permisos mínimos, activos permitidos y consentimiento del dueño | Lectura autorizada con proveniencia; negativas de alcance y límites demostradas |
| Mensajería/ticketing | Workspace/proyecto, destinatarios, credenciales y autorización para enviar | Entrega de prueba autorizada, firma/verificación e idempotencia; no enviar mensajes como efecto de una auditoría |
| Ejecución defensiva real | Adapter revisado, política versionada, rollback y entorno piloto | Cambio reversible específico validado y observado, con aprobación cuando corresponda |
| Modelos LLM | Proveedor, credenciales, residencia y presupuesto; evaluación adversarial | Salidas estructuradas, herramientas limitadas, coste/latencia y resistencia a inyección medidas |
| Pagos/contratos | Proveedor, cuenta autorizada, política comercial, impuestos y registros | Cobro de prueba, webhook idempotente y conciliación; no usar datos comerciales reales sin autorización |
| Disponibilidad enterprise | Deployment elegido, equipo de operación y objetivos de servicio | Pruebas de capacidad, recuperación y atención que acrediten el SLA propuesto |

Mientras faltan esas dependencias se puede implementar contratos, migraciones, adapters con
pruebas de contrato, laboratorios y UX. Su estado permanece limitado al alcance ejercitado.
No se requiere pedir confirmación para continuar trabajo local reversible ya autorizado.

## Comparación y comercialización

Los principios públicos de los siete proveedores se traducen en requisitos propios en
[PROJECT_STATUS.md](PROJECT_STATUS.md). No se copian sus interfaces ni se extrapolan cifras
de marketing a este producto. La propuesta inicial que puede validarse es priorización
explicable y workflows de evidencia sobre inventario aportado. La comparación con productos
de pentesting real debe declarar la frontera simulation-only.

La aceptación comercial necesita clientes de pago, coste de onboarding/soporte, contribución,
retención y repetibilidad. Las hipótesis económicas del formulario no son resultados de negocio.
Ver [docs/commercial-readiness.md](docs/commercial-readiness.md).
