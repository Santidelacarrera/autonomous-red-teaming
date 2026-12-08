# Administración, pagos y automatización del MVP

Esta entrega incorpora almacenamiento PostgreSQL con RLS para organizaciones,
equipos, invitaciones, membresías, facturación y trabajos. Aplicar migraciones hasta
`0014` con la identidad de migración y volver a ejecutar
`deploy/postgres/app-role.sql` antes de actualizar las réplicas. Conservar un backup
verificado; una reversión de estas migraciones elimina las tablas correspondientes.
El modo de desarrollo usa memoria y la consola lo indica.

## Organizaciones e invitaciones

La vista Administration requiere `organization:manage`, incluido en el rol OIDC
`admin`. Crear el perfil inicial registra al administrador como miembro. Los equipos
agrupan miembros; no conceden permisos adicionales. Las invitaciones permiten
`viewer` u `operator`, expiran y pueden revocarse. El token se muestra solamente al
crearlo; se guarda su hash ligado a la organización. Compartirlo por un canal privado.
Quien lo acepta debe haber iniciado sesión con una identidad del mismo tenant en el
IdP. La invitación no crea una cuenta IdP ni envía correo.

Activar `enforce_membership` exige membresía activa para las acciones del tenant.
Los permisos efectivos son la intersección de la membresía y los permisos OIDC;
una invitación nunca eleva los permisos de la identidad. Deshabilitar la organización
impide sus operaciones. El administrador OIDC conserva la administración para poder
recuperar la configuración. Las escrituras exigen MFA según la política del despliegue,
se auditan y usan versiones para rechazar cambios concurrentes. Tras aceptar una
invitación, volver a iniciar sesión para actualizar los permisos de la consola.

## Verificación de pagos

Por defecto `ART_STRIPE_MODE=off`. Para probar con la cuenta del operador:

1. Configurar los archivos de planes y suscripciones ya descritos en
   [facturación](compliance-and-billing.md).
2. Establecer `ART_STRIPE_MODE=test`, `ART_STRIPE_API_KEY_SECRET_NAME` y
   `ART_STRIPE_WEBHOOK_SECRET_NAME` como referencias del proveedor externo de secretos.
   No escribir claves en la consola ni en el repositorio.
3. Configurar `ART_STRIPE_PRICE_PLAN_MAP`, objeto JSON privado del operador que
   relaciona precios existentes con planes existentes, por ejemplo
   `{"price_example":"professional"}`. Los tenants no pueden modificar este mapa.
4. Crear la suscripción en Stripe con `metadata.organization_id` igual al tenant.
   La vista Governance permite verificar y guardar sus identificadores con MFA.
   La vinculación no concede acceso hasta comprobar el pago.
5. Configurar el endpoint HTTPS
   `/api/v1/billing/stripe/webhook/{organization_id}` en Stripe y su secreto de firma.
   Esta implementación usa endpoints por tenant; cada endpoint debe tener el secreto
   configurado para esa instancia. Para múltiples endpoints con secretos distintos,
   usar instancias separadas o implementar un registro de secretos por endpoint antes
   de ofrecer alta masiva. No asignar un único secreto ficticio a endpoints distintos.

La integración fija la versión `2026-11-18.endive`, contrastada con la
[documentación de versionado de Stripe](https://docs.stripe.com/api/versioning).
Usa lecturas acotadas de suscripción, factura, pago de factura, PaymentIntent y cargo.
Solo admite una partida y un pago, moneda e intervalo coincidentes y fondos pagados;
otros modelos se suspenden para revisión. No crea precios, cargos, reembolsos ni
facturas fiscales. La vinculación también verifica pertenencia del cliente/suscripción
y el mapa de precios del servidor.

Los webhooks verifican HMAC del cuerpo original y antigüedad, conservan recibos
inmutables e idempotentes y consultan el estado actual del proveedor: un evento viejo
no vuelve a habilitar una suscripción cancelada. Reembolsos y disputas retienen el
acceso hasta revisión explícita con MFA. Los fallos del proveedor suspenden acceso;
los derechos se consultan en almacenamiento compartido y caducan a los 30 minutos
sin nueva verificación. Operar una conciliación periódica antes de ese plazo, además
de los webhooks: añadir `--reconcile-billing` al procesador descrito abajo, con un token
autorizado para lectura de facturación y administración de seguridad con MFA. Lee la
versión actual y concilia antes de cada tick; nunca elimina retenciones de revisión.

`live` requiere además `ART_STRIPE_ALLOW_LIVE=true` y claves del mismo modo. Esa
opción no acredita haber probado una cuenta real: completar primero los casos del
proveedor en sandbox, entrega/reintentos de webhooks, devoluciones y aceptación
comercial. El conector anterior de Checkout sigue restringido a pruebas.

## Programaciones y bandeja de notificaciones

Automation muestra escenarios permitidos, programaciones y próximas ejecuciones.
Cada ocurrencia persiste su clave idempotente antes del despacho; las réplicas reclaman
trabajos con leases y fencing. Se mantienen las cuotas y aprobaciones habituales.
Las ventanas perdidas avanzan al siguiente intervalo, sin generar una avalancha de
ejecuciones atrasadas. Cinco intentos fallidos deshabilitan el trabajo para revisión.

El operador ejecuta el procesador con un token OIDC de la organización, autorizado
y con MFA cuando lo exige la política. Sin `--live` no hay acceso a la red:

```sh
python scripts/run_automation.py
python scripts/run_automation.py --live --api-origin https://console.example.invalid --organization acme --loop
```

El token se inyecta mediante `ART_AUTOMATION_ACCESS_TOKEN`; no se pasa como argumento.
El bucle revisa cada 60 segundos, verifica el tenant y termina ante rechazos o expiración.
El supervisor debe alertar y renovar credenciales mediante el IdP. No desactivar MFA ni
usar tokens sin caducidad para mantenerlo vivo. La programación queda detenida si no
hay procesador autorizado activo.

Para notificaciones, montar un archivo privado como `ART_NOTIFICATION_DESTINATIONS_PATH`:

```json
{"destinations":[{"destination_id":"ops","url":"https://receiver.example.invalid/events","signing_secret":"REPLACE_WITH_PRIVATE_RANDOM_SECRET_32_OR_MORE_CHARS","organizations":["acme"]}]}
```

La API solo muestra IDs permitidos. Los usuarios no suministran URLs ni secretos.
Los mensajes contienen referencias y estados comprobados de la organización, sin
logs ni credenciales. La cola se alimenta explícitamente desde la consola o API;
no existe aún una suscripción automática a todos los cambios de incidentes.
Activar `--deliver-notifications` en el procesador para entregar pendientes o usar
la acción explícita de consola. La entrega es al menos una vez; el receptor debe
deduplicar `Idempotency-Key` y verificar `X-Art-Signature` sobre el timestamp y cuerpo
original según `automation/service.py`. Un 2xx prueba aceptación HTTP, no lectura
humana. Redirecciones, proxy de entorno y cookies no se reutilizan; los reintentos
son acotados y los rechazos permanentes quedan visibles.

## Importación SIEM limitada a ECS de autenticación

`scripts/import_ecs_events.py` convierte un export local explícito a eventos de la
plataforma. No es un recolector universal ni se conecta a Elasticsearch:

```json
{"format":"ecs-auth-v1","source":"siem-auth","assets":{"host-opaque":"00000000-0000-4000-8000-000000000001"},"events":[{"@timestamp":"2026-12-08T12:00:00Z","host.id":"host-opaque","event.id":"source-event-1","event.category":["authentication"],"event.outcome":"failure"}]}
```

```sh
python scripts/import_ecs_events.py --input /private/export.json
python scripts/import_ecs_events.py --input /private/export.json --emit-events
```

La primera llamada solo valida y cuenta. La segunda emite JSON privado para el flujo
existente de ingesta; revisar los permisos del archivo y no copiarlo a tickets públicos.
El mapeo host→UUID debe corresponder al inventario del tenant, que la ingesta vuelve
a verificar. No se adivinan activos por IP. Los IDs derivados son estables para
deduplicar reenvíos; se descartan mensajes y atributos libres.

## Pendientes externos

Instalar con dominio, TLS, IdP, secretos, destinos y cuenta de pagos del operador;
ensayar la entrega real de alertas y webhooks; medir carga y recuperación en esa
topología; validar datos, aceptación y costes de clientes. Ni la ejecución local ni
los escenarios económicos acreditan rentabilidad. El bloqueo de facturación de
GitHub Actions sigue siendo una validación alojada pendiente.
