# Comprobar evidencias de aceptación de un cliente

`scripts/check_customer_acceptance.py` es un evaluador **offline y de solo lectura**.
Revisa que las evidencias aportadas por el operador correspondan a una revisión y
destino, que no estén caducadas y que sus bytes y contratos sean coherentes. No ejecuta
pruebas, no autentica a los responsables y no acredita por sí mismo que lo declarado
ocurrió. Un hash correcto prueba coincidencia de bytes, no la verdad de una afirmación.

El informe mantiene siempre `production_ready=false` y `network_checked=false`.
`pilot_evidence_complete` y `commercial_evidence_complete` describen solamente la
completitud de la evidencia aportada bajo este contrato. No son certificaciones ni
garantías de beneficio.

## Uso

```powershell
$env:PYTHONPATH=(Resolve-Path src).Path
# Sin archivo: lista de diez comprobaciones not_run; no lee entorno, archivos ni red.
.venv\Scripts\python.exe scripts/check_customer_acceptance.py
# Inspeccionar los contratos antes de preparar evidencias.
.venv\Scripts\python.exe scripts/check_customer_acceptance.py --schema
.venv\Scripts\python.exe scripts/check_customer_acceptance.py --artifact-schema restore
# Evaluar archivos privados ya obtenidos por el operador.
.venv\Scripts\python.exe scripts/check_customer_acceptance.py --manifest var/customer/manifest.json
.venv\Scripts\python.exe scripts/check_customer_acceptance.py --manifest var/customer/manifest.json --commercial
```

Exit 0 significa plan/esquema generado, o evidencia completa para el nivel solicitado.
Exit 2 significa manifiesto inválido o alguna evidencia pendiente/fallida. Sin
`--commercial` se exigen las siete comprobaciones de piloto; con él se exigen las diez.
No se deben confundir los exit 0 del plan con una aceptación.

## Manifiesto

Crear un directorio privado propiedad del operador; no permitir escritores ajenos ni
copiar tokens, contraseñas, semillas MFA o datos personales al informe. Conservar las
evidencias originales privadas y enlazar los tickets/reportes mediante referencias.
El manifiesto y cada artefacto tienen un límite de 256 KiB; solo se admite JSON UTF-8
sin claves repetidas, constantes no finitas ni anidamiento excesivo.

La forma del manifiesto es:

```text
format: art-customer-acceptance-v1
revision: SHA Git completo de 40 caracteres hexadecimales en minúsculas
target_sha256: hash de destino emitido por check_pilot_deployment.py
evidence: lista de hasta diez registros, uno por clase
```

Cada registro exige `kind`, `scope="customer-deployment"`, `revision`,
`target_sha256`, `observed_at` con zona horaria, `responsible`, `reference`,
`artifact` y `sha256`. Revisión y destino deben coincidir con el manifiesto.
`observed_at` no puede ser futuro ni superar treinta días de antigüedad. El operador
debe volver a ejecutar y revisar las pruebas de una nueva revisión; cambiar etiquetas
o fechas no convierte una evidencia antigua en una nueva.

`artifact` es una ruta relativa con `/`, dentro del directorio del manifiesto.
No admite rutas absolutas, `..`, barras invertidas, drives ni enlaces simbólicos o
reparse points. `sha256` se calcula sobre los **bytes exactos** del archivo; al editar
un artefacto cambia su hash y debe revisarse la nueva versión. El almacenamiento debe
seguir siendo propiedad del operador: estas comprobaciones no protegen contra un
administrador que falsifica los archivos o los cambia durante su lectura.

El informe solo devuelve clase, estado y motivo fijo, más revisión y hash del destino.
No devuelve responsables, referencias, rutas, cuerpos ni mensajes de excepción.

## Qué artefacto corresponde a cada comprobación

Usar `--artifact-schema CLASE` para obtener todos los nombres y tipos exactos.
No basta con escribir `status: passed`. Los indicadores de los registros de operador
deben ser booleanos JSON `true`, no números ni cadenas; un resultado negativo deja
la aceptación incompleta y debe corregirse mediante una prueba nueva.

| Clase | Evidencia y contrato requerido |
|---|---|
| `static-config` | JSON del [preflight](mvp-operations-cycles.md), perfil production y contratos esenciales correctos. No equivale a conectividad. |
| `live-deployment` | JSON del [checker GET](mvp-deployment-check.md): live, destino coincidente, cinco etapas mínimas distintas, todas correctas, estados HTTP/duraciones y muestra de operaciones presentes. Su `generated_at` debe estar a menos de cinco minutos de `observed_at`. |
| `identity` | Atestación de OIDC, desafío MFA, tenant ajeno denegado y revocación entre réplicas. |
| `journey` | Datos propios autorizados, inventario, observación e investigación, rechazo de verificación obsoleta, renovación con MFA, cierre y exportación verificada. |
| `restore` | Restauración aislada con auditoría, RLS y replay comprobados. `rpo_seconds` y `rto_seconds` medidos deben respetar `target_rpo_seconds` y `target_rto_seconds` acordados. No se impone un SLA inventado. |
| `alerts` | Caída detectada, alerta entregada y reconocimiento del responsable. |
| `security` | Revisión independiente de esa instalación y cierre de sus hallazgos. |
| `payment` | Pago real recibido/conciliado; autenticación e idempotencia del webhook, devolución y suspensión ensayadas. Un checkout de prueba no satisface este registro. |
| `economics` | Costes observados y horas de soporte registradas; `observation_days` y un escenario de economía unitaria. Exige clientes de pago y resultado mensual positivo en ese escenario. Sigue siendo una hipótesis documentada con datos del operador, no contabilidad auditada ni garantía futura. |
| `commercial` | Piloto pagado aceptado, precio validado, responsabilidades de soporte/datos acordadas y canal de adquisición medido. |

Las atestaciones se guardan como objetos JSON con `kind` igual a su clase y los
campos exactos del esquema correspondiente. Deben acompañarse de la referencia al
reporte real y su responsable; el evaluador comprueba estructura y coherencia, no
consulta ni verifica el contenido del ticket externo.

Un recibo `isolated-compose-production-rehearsal` del laboratorio no puede reemplazar
`live-deployment`, datos propios ni aceptación del cliente. Tampoco un checkout sandbox
puede representar un pago real. Las evidencias faltantes permanecen `not_run`.

La [checklist vigente](go-live-checklist.md) conserva los requisitos de despliegue,
operación, producto y negocio; esta herramienta permite comprobar su evidencia sin
convertir en hechos los puntos aún abiertos.
