# MVP: del código validado al ensayo de uso

Esta revisión parte de los [veinte ciclos](mvp-20-cycle-review.md) entregados en la
[PR #56](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/56). Esa entrega
aprobó 1.748 pruebas backend, 206 frontend, CodeQL y recuperación PostgreSQL. La revisión
actual cierra brechas de uso y crea evidencia del recorrido integrado, sin dar por
completada una instalación de cliente ni inventar resultados comerciales.

## Brechas cerradas en esta revisión

| Brecha del piloto | Cambio | Evidencia que se exige |
|---|---|---|
| Para observar una vulnerabilidad había que copiar su UUID | Selector de hallazgos por activo, búsqueda literal y páginas acotadas | Pruebas de selección, cambio de activo, respuestas tardías y permisos |
| La ingesta de vulnerabilidades cargaba todo el inventario | Lookup de hasta cien IDs y páginas SQL con total consistente | Pruebas PostgreSQL con una conexión, concurrencia y tenant ajeno |
| Las pruebas de consola no ejercitaban un navegador | Playwright con frontend y API reales, datos ficticios y login de desarrollo explícito | Workflow de navegador; sin HTTP simulado, tokens ni trazas privadas en artefactos |
| El ensayo de producción antiguo podía compartir el secreto de migración | Directorios app/owner separados, nombres y recursos exclusivos por ejecución | Validación del manifiesto y ensayo con composición real |
| Compose exigía MFA sin declarar su contrato de claims | Variables AMR explícitas y prueba de construcción de SecuritySettings | Inicio real en modo producción sin relajar MFA |
| Las herramientas del MVP no viajaban en la imagen | Preflight, colector y mantenimiento incluidos en Dockerfile | Ejecución de `--help` sin red dentro de la imagen escaneada |
| Readiness no demostraba el recorrido ni la revocación compartida | Ensayo con dos réplicas, IdP TLS, OTP, Redis, PostgreSQL y worker | Recibo de aceptación del workflow `pilot-acceptance` |
| Un reenvío concurrente podía consumir el intento reservado para la aprobación y bloquear la reanudación | Reutilizar el intento de una lease vigente y separar las identidades de deduplicación por fase de aprobación | Regresión que fuerza el reenvío prematuro, consumidor continuo y ensayo real |
| Faltaba comprobar una instalación existente sin modificarla | Checker de despliegue con plan por defecto y GET explícitos | Informe acotado y redactado; no equivale a aceptar producción |

## Ensayo integrado y límites

El [ensayo de piloto](mvp-pilot-rehearsal.md) crea una instalación nueva y desechable
de la composición de producción. No admite el DSN de una instalación externa. Usa
credenciales aleatorias, un IdP de prueba con TLS validado, archivos privados, puertos
efímeros en loopback y recursos identificados por un nonce propio. Las identidades de
migración y aplicación se montan por separado. El código de producción conserva sus
controles de MFA y permisos.

El recorrido importa un activo y un hallazgo **ficticios**, valida la selección del
hallazgo, entrega observaciones con el colector real, reanuda su checkpoint, comprueba
duplicados y crea una investigación. Prueba que un viewer y otro tenant no puedan
efectuar las operaciones restringidas. Registra verificación posterior del mismo
colector, rechaza la resolución sin MFA, comprueba el conflicto de versión y exporta
la evidencia con su hash. Un worker real procesa una simulación shadow; la aprobación
la realiza el propio guion con una identidad y factores generados para este laboratorio.
Eso comprueba el protocolo de aprobación, no una revisión humana independiente.

Al final, cerrar sesión en una réplica debe invalidar el mismo token en la otra.
El recibo contiene nombres fijos de comprobación, resultados y duraciones observadas,
sin tokens, contraseñas, semillas OTP o cuerpos de respuestas. Las duraciones de una
ejecución son diagnósticos, no un benchmark de capacidad ni un SLA.

El ensayo detectó una carrera que no aparecía al ejecutar cada fase del worker por
separado: un reenvío podía consumirse sin adquirir la ejecución y dejar ocupado el
identificador de deduplicación que después necesitaba la aprobación. Se conserva el
intento de una lease vigente y se distinguen las fases de aprobación en la identidad
del mensaje, sin cambiar su esquema. La regresión fuerza ese orden y exige completar
la simulación, sin reiniciar el consumidor ni ampliar el plazo del ensayo.

La fixture MFA utiliza los [AMR de autenticadores completados de Keycloak 26.0](https://github.com/keycloak/keycloak/blob/26.0.0/services/src/main/java/org/keycloak/protocol/oidc/mappers/AmrProtocolMapper.java)
y su [modelo de credenciales OTP](https://github.com/keycloak/keycloak/blob/26.0.0/server-spi/src/main/java/org/keycloak/models/credential/OTPCredentialModel.java).
Se rechazan contraseña sola y OTP inválido para el revisor; la aplicación debe aceptar
el token obtenido con el factor válido. El generador TOTP se contrasta con los vectores
de [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238). La fixture no inserta un claim MFA
constante para evitar la validación del segundo factor.

## Uso de una instalación del operador

1. Ejecutar el [preflight](mvp-operations-cycles.md) con la configuración real y comprobar
   los archivos montados; el éxito estático no prueba conectividad.
2. Ejecutar el [checker de despliegue](mvp-deployment-check.md) con el origen y el tenant
   esperados. Su modo live solo realiza lecturas acotadas.
3. Comprobar con las identidades reales el login/PKCE, desafío MFA, permisos y aislamiento;
   configurar el cliente público, sus redirect URIs y el dominio/TLS del operador.
4. Aplicar migraciones hasta head con el propietario y reprovisionar el rol de aplicación.
   Mantener fuera de API/workers el DSN de migración y el rol de mantenimiento.
5. Ensayar backups, archivo y recuperación del entorno, con política de conservación,
   custodio, permisos, auditoría durable y objetivos RPO/RTO medidos.
6. Ejecutar un piloto autorizado con inventario y fuentes propias, y medir utilidad,
   consumo, soporte y costes. Usar las mediciones en los escenarios económicos existentes.

El entorno del cliente, su DNS/IdP, certificados, secretos, backups, aceptación y demanda
comercial dependen de hechos externos. Los workflows prueban una instalación aislada;
no los acreditan. La ampliación de conectores y reglas debe responder a casos del piloto.
El MVP sigue ofreciendo análisis defensivo, tres reglas deterministas y dos playbooks
de investigación; no se anuncia como remediación autónoma sobre infraestructura real.
