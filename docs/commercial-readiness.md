# Preparación profesional y comercial

Evaluación del 3 de diciembre de 2026. Este documento distingue software comprobado,
operación en producción y validación comercial. Las auditorías antiguas describen su fecha,
no una garantía sobre la instalación actual.

## Dictamen

El producto puede usarse para analizar inventarios aportados por una organización,
priorizar hallazgos y demostrar remediaciones en un modelo aislado. Se ha mejorado el
inicio de uso, la información ejecutiva y el control del coste de los análisis. Eso permite
preparar un piloto acotado. **Todavía no hay evidencia suficiente para declararlo un SaaS
de producción al 100 %, rentable, certificado o superior a los líderes del mercado.**

El repositorio no acredita ingresos, clientes de pago, retención ni coste real de soporte.
La ejecución de ataques contra sistemas reales no forma parte de su oferta comprobada.
El adaptador mesh de laboratorio tampoco es una integración de remediación en producción.

## Comparación con empresas de ingresos elevados

Se incluyen únicamente proveedores con cifras económicas publicadas por ellos mismos.
ARR es una tasa anualizada de ingresos recurrentes: no equivale a facturación anual
reconocida ni a beneficios. La cifra económica sirve como filtro, no como prueba de calidad.

| Referencia | Evidencia económica y fecha | Capacidad descrita por el proveedor | Brecha comprobable de este proyecto |
|---|---|---|---|
| Pentera | Más de US$100 millones de ARR; anuncio del 6 de enero de 2026 | Validación de exposición y orquestación de remediación en una plataforma comercial | Aquí la verificación se limita al modelo shadow; falta demostrar integraciones y resultados operativos con clientes |
| Horizon3 / NodeZero | Más de US$100 millones de ARR; anuncio del 20 de octubre de 2026 | Pruebas autónomas y un ciclo de identificación, corrección y verificación en entornos del cliente | Aquí no se ejecutan pentests en producción y no existe evidencia equivalente de adopción o cobertura |
| Tenable | US$999,4 millones de ingresos en 2025; resultados publicados el 4 de febrero de 2026 | Gestión de exposición empresarial y consolidación de datos de seguridad | Faltan amplitud de conectores, operación a escala demostrada y un historial comercial comparable |

Fuentes primarias: [Pentera](https://pentera.io/press-release/pentera-100m-arr-adversarial-exposure-validation-leader/),
[Horizon3](https://horizon3.ai/news/press-release/horizon3-surpasses-100-million-arr/),
[Tenable](https://investors.tenable.com/news-releases/news-release-details/tenable-announces-fourth-quarter-and-full-year-2025-financial/).
La nota de Tenable también informa una pérdida neta GAAP anual; ingresos elevados no prueban rentabilidad.

La oportunidad propuesta, todavía **hipótesis**, es un servicio de priorización explicable
y revisión de cambios para equipos de plataforma y proveedores de seguridad que ya tienen
escáneres. Su valor debe probarse reduciendo tiempo de análisis y trabajo de remediación.
Intentar igualar toda la cobertura ofensiva de estos proveedores no es una estrategia validada.

## Mejoras implementadas en esta revisión

| Mejora | Resultado observable | Evidencia de regresión |
|---|---|---|
| Importación desde la consola | Archivo o JSON → validación sin escrituras → revisión → importación explícita; conserva los UUID normalizados para reintentos | `InventoryImport.test.tsx`, `test_launch_hardening.py` |
| Métricas de toda la organización | Un agregado SQL incluye todas las simulaciones conservadas, independientemente de la paginación | `DashboardPage.test.tsx`, `test_simulation_summary.py` |
| Comparación de riesgo con denominador correcto | Solamente pares antes/después de ejecuciones terminales con verificación satisfactoria; valores ausentes siguen desconocidos y las regresiones mantienen signo negativo | `test_launch_hardening.py`, `test_simulation_summary.py` |
| Capacidad de análisis acotada | Dos trabajos por instancia y uno por organización; admisión antes de cargar snapshots; desconexiones y timeouts no liberan trabajo que sigue ejecutándose | `test_analysis_workload.py` |
| Frontera HTTP reforzada | Rechazo de cabeceras ambiguas y longitudes inválidas; errores imprevistos con respuesta genérica, correlación y cabeceras seguras | `test_launch_hardening.py` |
| Cliente HTTP de sesión | Cabeceras `Headers` y tuplas conservadas; credencial de sesión centralizada; sin redirecciones ni cookies; cancelación propagada y `Retry-After` acotado | `client.test.ts` |
| Activación comercial | Una suscripción con inicio futuro no habilita funciones antes de su fecha | `test_launch_hardening.py` |
| Economía unitaria | Precio neto, coste variable, contribución, equilibrio, CAC, LTV condicionado y sensibilidad al consumo; cifras decimales y supuestos explícitos | `test_unit_economics.py`, `UnitEconomics.test.tsx` |
| Dependencias del servidor web | Caddy compilado con versiones corregidas y verificadas de sus dos bibliotecas vulnerables; eliminadas las excepciones del escáner | `deploy/console/`, prueba local de TLS/proxy y reportes Grype |

El límite de análisis es por proceso, no una cola distribuida ni aislamiento de CPU por cliente.
Los presupuestos internos del grafo y los límites de CPU/memoria del despliegue siguen siendo necesarios.
Una vista previa no reserva cuota ni bloquea cambios concurrentes: la escritura definitiva vuelve a validar.

## Qué falta para venderlo y operarlo responsablemente

| Prioridad | Trabajo pendiente | Criterio de aceptación |
|---|---|---|
| P0 operación | Desplegar con dominio/TLS, IdP real, PostgreSQL con rol sin privilegios, Redis, secretos, auditoría y observabilidad del operador | Inicio de sesión real, prueba de aislamiento, readiness y alertas verificadas en esa instalación |
| P0 recuperación | Ejecutar restauración y prueba de caída en la infraestructura elegida | RPO/RTO medidos y restauración con RLS conservada; no basta con tener el script |
| P0 producto | Un piloto con exportaciones reales autorizadas de escáner/CMDB | Inventario estable, relaciones y crown jewels revisados; top de prioridades contrastado por el equipo del cliente |
| P0 seguridad | Revisión independiente y corrección de hallazgos sobre el despliegue final | Informe fechado, alcance definido y pruebas de cierre; los tests del autor no sustituyen una auditoría externa |
| P0 comercial | Conseguir pilotos de pago y medir coste de atención | Contratos/pagos reales, horas de onboarding y soporte registradas; no existen aún en la evidencia del repositorio |
| P1 cobro | Conectar un proveedor de pagos, conciliación, impuestos y ciclo de suscripción | Cobro de prueba, webhook verificado e idempotente, devolución y suspensión ensayados; el metering actual no cobra |
| P1 distribución | Elegir un segmento y un canal de adquisición | Coste por oportunidad y conversión de piloto a contrato medidos |
| P1 confianza | Documentar SLA, tratamiento de datos, incidentes y responsabilidades | Material aprobado y acorde con la operación real; no atribuir certificaciones al generador de evidencia |
| P2 expansión | Añadir conectores demandados y validar rendimiento con cargas representativas | Casos de cliente reproducibles, límites y costes publicados; sin ampliar autonomía sobre sistemas reales por defecto |

## Cómo evaluar rentabilidad

En **Governance → Unit economics and break-even**, un administrador puede introducir
un escenario mensual en USD. No se guardan los costes ni se cobra dinero. Todos los costes
obligatorios deben investigarse: introducir cero afirma explícitamente que no existen.

El cálculo usa:

```
precio_neto = precio_lista × (1 − descuento / 100)
coste_variable = infraestructura + ejecuciones × coste_por_ejecución
                 + horas_soporte × coste_hora + comisiones_de_pago
contribución = precio_neto − coste_variable
beneficio_operativo = clientes × contribución − costes_fijos
clientes_equilibrio = techo(costes_fijos / contribución), solo si contribución > 0
```

El precio mínimo para el margen objetivo incorpora descuentos y la comisión porcentual.
CAC/contribución aproxima el plazo de recuperación. El LTV simplificado requiere contribución
positiva y churn mensual positivo; sin churn medido se muestra desconocido. Las sensibilidades
de 0,5×/1×/2× modifican solo el consumo de ejecuciones: no modelan cambios de soporte o capacidad.
Impuestos, capital de trabajo y flujo de caja de adquisición están excluidos del beneficio mensual.

El margen objetivo inicial de 70 % del formulario es una hipótesis editable, no un resultado,
un estándar ni un precio recomendado. Antes de escalar, sustituir los supuestos por mediciones
del piloto y comprobar que la contribución sigue positiva cuando aumenta el consumo.

## Primer uso local

Con las dependencias existentes instaladas, abrir dos terminales en la raíz del repositorio:

```powershell
$env:ART_ENV = 'development'
.\.venv\Scripts\python.exe -m uvicorn art_sim.api.main:app --host 127.0.0.1 --port 8080
```

```powershell
npm --prefix frontend run dev -- --host 127.0.0.1
```

Abrir la URL que imprime Vite e iniciar sesión de desarrollo como operador o administrador.
En **Priorities**, cargar un inventario normalizado o elegir el ejemplo ficticio, validar,
revisar y confirmar. El ejemplo es un laboratorio, no evidencia de activos reales. En
**Dashboard** se consultan las métricas y en **Governance**, con rol administrador,
el consumo y el escenario económico. La composición de desarrollo mantiene el inventario
en memoria: para persistencia y operación compartida se necesita la composición PostgreSQL.

Los formatos de escáner y el flujo de sincronización existente están documentados en
[inventory.md](inventory.md). El despliegue y las dependencias externas se describen en
[deployment.md](deployment.md) y [go-live-checklist.md](go-live-checklist.md).
Los resultados de esta revisión se registran en [launch-validation.md](launch-validation.md).
