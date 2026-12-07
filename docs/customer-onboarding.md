# Alta operativa de un cliente

`scripts/prepare_customer_onboarding.py` prepara la configuración de metering de una
organización usando planes y precios que ya definió el operador. Por defecto solo
valida y emite un recibo redactado: no escribe ni conecta servicios.

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/prepare_customer_onboarding.py `
  --plans ruta/planes-del-operador.json --organization customer-a `
  --plan-id plan-del-operador --period-anchor 2026-12-01T00:00:00+00:00
```

Para generar los archivos, añadir `--output-dir ruta/nuevo-bundle`. El directorio
padre debe existir y ser propiedad/control del operador. El destino debe ser nuevo:
se rechazan destinos existentes, enlaces simbólicos y junctions. La publicación
es atómica y sin reemplazo en Windows y Linux; otros sistemas se rechazan. En POSIX
el directorio usa modo `0700` y sus archivos `0600`. En Windows se debe verificar la
ACL heredada del directorio padre: los modos POSIX no prueban exclusividad de acceso.

Se generan cuatro archivos:

- `plans.json`: copia exacta del archivo de planes validado; no se inventan precios.
- `subscriptions.json`: una suscripción para la organización y plan elegidos.
- `receipt.json`: hashes y estado de preparación, sin identidad, precio ni rutas.
- `NEXT_STEPS.md`: pasos de instalación y aceptación, sin secretos.

`--discount-percent` acepta un decimal finito entre 0 y 100; `--interval` admite
`monthly` o `annual`. El ancla debe tener zona horaria y día entre 1 y 28. Las fechas
futuras se admiten y se señalan con `future_activation=true`; no habilitan funciones
antes del ancla. La validez comercial del precio, descuentos y fecha corresponde al
operador. El resultado no es una factura ni un cobro.

Si ya existen clientes, **fusionar** esta suscripción con el archivo completo existente
tras revisar duplicados. No reemplazar un archivo multicliente por este archivo de
un cliente. La herramienta nunca instala archivos en la aplicación ni cambia su
entorno. Los archivos finales se vuelven a validar con los mismos loaders de arranque.

El alta requiere además provisionar la organización y roles en el IdP OIDC real,
verificar PKCE, claims de tenant, MFA y logout, instalar ambos archivos mediante
montajes de solo lectura y reiniciar las réplicas. Aplicar migraciones con su rol
separado, reprovisionar `deploy/postgres/app-role.sql` y ejecutar el
[preflight y las operaciones](mvp-operations-cycles.md) y la
[comprobación de despliegue](mvp-deployment-check.md). Completar después el recorrido
con datos propios y restaurar una copia de esa instalación.

Esta preparación automatiza archivos y revisión inicial. No crea usuarios, equipos,
credenciales, infraestructura ni una suscripción de proveedor de pagos. No acredita
aceptación del cliente, producción ni rentabilidad; siguen aplicando los criterios de
[la checklist de cliente](go-live-checklist.md).
