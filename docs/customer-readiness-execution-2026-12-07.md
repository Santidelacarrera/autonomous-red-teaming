# Preparación y comprobación de entrega — 2026-12-07

Se actuó sobre los seis pendientes de la checklist sin crear cuentas, identidades,
precios, pagos ni aprobaciones de cliente ficticios. Este registro distingue el código
implementado, los ensayos aislados y las dependencias externas aún no verificadas.

## Implementación

| Pendiente | Entrega | Límite |
|---|---|---|
| Validación integrada | Suites completas, servicios desechables y ensayo de piloto; resultados finales en la PR. | GitHub no pudo iniciar CI por facturación/límite de gasto; no se atribuye ejecución alojada a los tests locales. |
| Instalación real | Los scripts de alta, pagos de prueba y aceptación se incluyen en la imagen. | No hay dominio, credenciales ni instalación de cliente configurados en este entorno. |
| Datos y aceptación | Evaluador de diez categorías de evidencia, con revisión, destino, fecha, hash y contratos por tipo. | Un recibo de laboratorio no cierra evidencia de cliente. Los responsables y atestaciones no están autenticados por una firma independiente. |
| Operación | Salud HTTP del colector, exporter privado Prometheus, reglas iniciales y ensayo PostgreSQL de backup/fallo/restauración. | No se han entregado alertas a un destino del operador ni medido el RPO/RTO de una instalación del cliente. |
| Alta y cobro | Bundle privado validado de alta y conector Stripe exclusivamente test con firma del cuerpo original. | No se provisiona el IdP; faltan webhook transaccional, conciliación, derechos, devoluciones, impuestos y cuenta real de pagos. |
| Viabilidad comercial | El evaluador exige costes observados, escenario económico, pago y aceptación comercial; no convierte supuestos en ingresos. | No existen clientes/pagos/costes propios aportados para acreditar rentabilidad. |

## Recorridos disponibles

- [Preparar el alta](customer-onboarding.md) sin sustituir el archivo de otros clientes.
- [Preparar Checkout y verificar eventos de prueba](test-payment-integration.md).
- [Conectar métricas y ensayar alertas](mvp-monitoring.md).
- [Evaluar evidencia del cliente](customer-acceptance.md), con esquemas consultables.

Las credenciales se inyectan por el mecanismo protegido del operador. Los comandos
por defecto de pagos y aceptación no leen secretos ni conectan la red. Ninguno de
estos cambios habilita ataques contra activos ni concede permisos por una URL de éxito.

## Comprobación posterior

El escaneo local detectó 27 coincidencias altas corregibles en tres paquetes OpenSSL
de una capa antigua. Se exige la revisión Debian `3.5.10-1~deb13u1` o posterior,
se invalida la caché de la etapa runtime en CI y se desactiva la caché de build en
los recorridos Compose/piloto. Las instrucciones de construcción manual refrescan
esa etapa. La corrección se contrasta con
[el tracker Debian](https://security-tracker.debian.org/tracker/CVE-2026-124709);
los resultados de reconstrucción y reescaneo constan en la PR. No se añadieron
excepciones a advisories ni se redujo la severidad del gate.

El reescaneo pasó para API y consola sin altas/críticas corregibles. Permanecen
nueve coincidencias CPython de otras severidades bajo esa política; su alcance y
las publicaciones upstream se revisan en [la disposición de seguridad](mvp-security-disposition.md).
No se declara que estén corregidas ni se usa una prerelease para ocultarlas.

Los resultados locales y sus omisiones, el ensayo de restauración y el piloto se
registran en la PR de entrega. El evaluador se ejecuta también sin manifiesto:
debe devolver todas las evidencias como `not_run`, con `production_ready=false`.
Eso mantiene abierta la aceptación real; no se rellena con documentos simulados.

La instrucción expresa del usuario permite fusionar sin esperar CI. Los workflows
siguen configurados y la validación alojada pendiente no se reemplaza por la de otra
revisión. No se modificaron facturación, límites de gasto ni cuentas externas.
