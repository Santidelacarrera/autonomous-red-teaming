# Comprobación de un despliegue sin modificar datos

`scripts/check_pilot_deployment.py` genera un plan sin red por defecto. El plan no lee
credenciales del entorno ni el contenido de archivos CA. Solo `--live` habilita las
lecturas de un origen indicado por el operador. El checker nunca importa inventario,
crea incidentes, ejecuta análisis de exposición o modifica configuración.

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
.\.venv\Scripts\python.exe scripts/check_pilot_deployment.py
# Inyectar ART_PILOT_ACCESS_TOKEN mediante el mecanismo protegido del operador.
.\.venv\Scripts\python.exe scripts/check_pilot_deployment.py --live `
  --api-origin https://command.example.com --organization customer-a --surface edge
```

En un entorno Linux con el proyecto instalado, utilizar `python` con los mismos
argumentos. La imagen API también incluye este script. El token se acepta únicamente
desde `ART_PILOT_ACCESS_TOKEN`; no debe ponerse como argumento ni en la URL. La
credencial debe tener permisos de lectura de identidad, inventario y operaciones.

Se requieren HTTPS y validación de certificados. `--ca-file` permite una CA de confianza
propia, sin desactivar TLS. `--allow-loopback-http` habilita HTTP solo para un ensayo en
loopback; no permite HTTP remoto. Se rechazan URLs con credenciales, rutas, queries o
fragmentos. No se siguen redirecciones ni se usan proxies/cookies del entorno.

Las únicas rutas consultadas con GET son `/health`, `/api/v1/identity`,
`/api/v1/inventory`, `/api/v1/operations/summary` y `/readiness`. El token se envía solo
a las tres lecturas privadas. La identidad debe ser OIDC y su organización debe coincidir
con `--organization` antes de consultar datos privados. Inventario y operaciones deben
declarar persistencia durable. Se validan forma y coherencia de los contadores, headers
de seguridad y `no-store` en respuestas privadas.

Las directivas repetidas de CSP o HSTS se rechazan como `unsafe-headers`, incluso
si una copia parece restrictiva: el checker no debe aceptar una política ambigua
que el navegador interpreta de otra manera. Referencias:
[CSP, análisis de directivas](https://www.w3.org/TR/CSP3/#parse-serialized-policy) y
[HSTS, requisitos de sintaxis](https://www.rfc-editor.org/rfc/rfc6797#section-6.1).
HSTS también exige un único campo, `max-age` decimal sin comillas o con un único
par de comillas, y `includeSubDomains` sin valor. `preload` y las comillas válidas
siguen admitidos; comillas incompletas o `includeSubDomains=false` se rechazan.

`--surface edge` exige que `/readiness` permanezca privado (404); `--surface internal`
comprueba readiness y sus dependencias. Elegir la superficie que corresponda al punto
de acceso real, sin publicar la ruta interna para superar el checker.

Cada respuesta tiene un límite de 64 KiB y se exige JSON válido, sin claves repetidas,
números no finitos ni compresión. Las peticiones y la ejecución completa tienen plazos
acotados. El informe contiene hashes del destino, identificadores de comprobación,
estados y duraciones; no incorpora tokens, origen, nombres de usuario, issuer, cuerpos
de respuesta ni errores arbitrarios del proveedor.

`--samples 1..5` repite únicamente el resumen de operaciones, con un intervalo de al
menos un segundo. Es una muestra serial pequeña: no mide capacidad, percentiles de
servicio ni cumplimiento de un SLA. Por defecto se realiza una sola muestra.

Exit 0 significa plan válido o que todas las observaciones live pasaron. Exit 2 significa
que alguna comprobación o configuración falló. Todo informe mantiene
`production_ready=false`: estas lecturas no demuestran desafío MFA, aislamiento negativo
entre tenants, restauración, continuidad del worker, aceptación del cliente o rentabilidad.
El [ensayo aislado](mvp-pilot-rehearsal.md) y las verificaciones del operador cubren
esas partes por separado.
