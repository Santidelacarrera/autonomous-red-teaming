# Preparación de pagos en modo de prueba

`scripts/manage_test_payments.py` permite preparar el recorrido de cobro sin admitir
claves de producción. El comando sin opciones es un plan offline: no lee secretos,
archivos ni red. No modifica suscripciones del producto ni concede permisos.

## Crear una sesión Checkout de prueba

La cuenta Stripe del operador debe tener un precio **recurrente de prueba** creado
y revisado. El ID del precio se aporta expresamente: el programa no crea importes,
monedas, impuestos ni condiciones comerciales.

Inyectar `ART_STRIPE_TEST_SECRET_KEY` mediante el mecanismo protegido del operador.
Solo se admiten claves `sk_test_` o `rk_test_` con permisos de Checkout. No poner
la clave como argumento, en un archivo versionado ni en una captura de terminal.

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/manage_test_payments.py
.\.venv\Scripts\python.exe scripts/manage_test_payments.py --live-test `
  --organization acme --price-id price_REPLACE_WITH_TEST_PRICE `
  --intent-id REPLACE_WITH_STABLE_RANDOM_UUID `
  --success-url https://console.example.com/billing/success `
  --cancel-url https://console.example.com/billing/cancel `
  --receipt var/checkout-test-001.json
```

Reemplazar los identificadores y URLs por la configuración de prueba del operador.
Las rutas de retorno deben existir en su aplicación; esta herramienta no las crea.
La sesión utiliza `mode=subscription`, cantidad uno y referencia de organización.
La clave de idempotencia se deriva del ID de intención; mantener ese ID ante un
resultado ambiguo y no reutilizarlo para otra operación. Stripe puede eliminar las
claves después de 24 horas: comprobar la cuenta antes de repetir una intención vieja.
No hay reintentos automáticos. Una sesión creada no prueba un pago.

Solo se consulta `https://api.stripe.com/v1/checkout/sessions`, con versión API
`2026-11-18.endive`, TLS, sin proxies del entorno, cookies delegadas ni redirecciones.
La ejecución y el cuerpo tienen límites. El recibo nuevo contiene la URL de Checkout
de `checkout.stripe.com` y el ID de sesión de prueba; no se imprimen en stdout.
Abrir esa URL de manera privada para completar el ensayo en el sitio de Stripe.
El programa nunca acepta una respuesta `livemode=true` ni una sesión de otra organización.

Los archivos se publican sin sobrescritura y con permisos privados POSIX. En Windows
se heredan las ACL: usar un directorio privado y verificar sus permisos. Conservar el
recibo como material sensible. Si la publicación falla después de crear la sesión,
verificar la cuenta y reutilizar la misma intención, sin asumir que la sesión no existe.

## Verificar un evento capturado

Este verificador admite eventos **snapshot v1** de prueba, sobre los bytes exactos
capturados del cuerpo HTTP. No acepta notificaciones thin ni sobres de servicios cloud.
Inyectar `ART_STRIPE_TEST_WEBHOOK_SECRET` (el `whsec_` correspondiente a ese endpoint)
y `ART_STRIPE_TEST_SIGNATURE` (el valor completo de `Stripe-Signature`) mediante
el mecanismo protegido del operador; no pasarlos como argumentos.

```powershell
.\.venv\Scripts\python.exe scripts/manage_test_payments.py `
  --verify-webhook var/raw-test-event.json --receipt var/verified-test-event-001.json
```

El evento debe ser reciente: se exige timestamp a no más de 300 segundos del reloj,
tanto pasado como futuro. Se comprueba HMAC-SHA256 en tiempo constante sobre timestamp,
punto y cuerpo original. Se admiten varias firmas `v1` para rotación y se ignoran los
metadatos de depuración, que no autentican nada. JSON duplicado, no finito, demasiado
grande o excesivamente anidado se rechaza, incluso con firma válida.

El recibo solo registra hashes y el resultado de firma. **Firma válida no significa
factura pagada**, y una URL de éxito tampoco. El verificador no evita por sí solo
repeticiones dentro de la ventana; no procesa ni cambia derechos del producto.

## Pendiente antes de cobro real

Esta preparación local no es un sistema de cobros de producción. Faltan comprobar
la cuenta/precio y realizar una transacción de prueba real; desplegar una ruta de
webhook con bytes crudos; persistir deduplicación y reconciliación transaccional
por evento, cliente y suscripción; consultar el estado actual antes de conceder
derechos; probar eventos fuera de orden, impago, cancelación y devolución; definir
impuestos, conciliación, soporte y condiciones comerciales. Las claves live son
rechazadas deliberadamente. Las pruebas con `MockTransport` no acreditan una cuenta.

Referencias primarias:
[Checkout](https://docs.stripe.com/api/checkout/sessions/create),
[idempotencia](https://docs.stripe.com/api/idempotent_requests),
[firma y cuerpo original](https://docs.stripe.com/events/manage-webhook-endpoints#signature-errors),
[implementación oficial de la firma y tolerancia](https://github.com/stripe/stripe-python/blob/master/stripe/_webhook.py).
