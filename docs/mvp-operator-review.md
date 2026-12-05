# Revisión del MVP para operación — 2026-12-05

La revisión parte de `0db88f7` y de la [PR #59](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/59).
Esa entrega verificó 1.921 pruebas backend, 224 frontend y cuatro casos Chromium, además
del piloto de producción aislado y la recuperación. Es evidencia del punto de partida;
no se atribuye a los cambios nuevos sin volver a validarlos.

Se repitió la revisión en tres recorridos relacionados, con cambios concretos y
regresiones. Una checklist o una ejecución terminada no prueban que el producto
completo no tenga defectos.

| Recorrido | Brecha encontrada | Corrección y prueba exigida |
|---|---|---|
| Investigar → verificar → resolver → cerrar | La verificación podía quedar contradicha después de resolver y el cierre confiaba en su UUID antiguo. Observaciones empatadas podían quedar ocultas por desempates arbitrarios. | Revalidar el cierre bajo el mismo lock/CAS; permitir renovar una verificación posterior con MFA; tratar empates como evidencia ambigua; correlacionar un episodio nuevo sin modificar el historial terminal. Probar orden de llegada, empates, colector/control y PostgreSQL. |
| Sesión → MFA → volver al caso | La selección del caso era efímera, el aviso anunciaba un minuto restante después de caducar y un callback 401 antiguo podía cerrar una sesión renovada. Un filtro paginado podía quedar vacío tras cerrar el último caso. | Enlaces por UUID que sobreviven a F5 y reautenticación; caducidad local de identidad/permisos con comprobación al volver a la ventana; callbacks vinculados a su credencial; paginación ajustada al total actual. Probar con reloj controlado, respuestas tardías, tenant ajeno y navegador real. |
| Construir → auditar → preparar el piloto | Seguía entrando go-jose/v3 por la CA de Caddy; la checklist conservaba afirmaciones de completitud y migraciones históricas mezcladas con pasos actuales. | Evaluar el pin upstream revisado manteniendo los módulos de Caddy, compilar y escanear la imagen exacta; publicar una checklist que distinga infraestructura, capacidades no implementadas y evidencia comercial. |

## Alcance de los cambios

La caducidad leída de un JWT sirve para retirar la UI local, nunca para autenticar.
El backend continúa verificando firma, emisor, audiencia, organización, MFA y expiración.
Los tokens opacos siguen sujetos a la respuesta 401 del backend. Las URL de casos
contienen solo su UUID; no incluyen credenciales, motivos ni eventos de evidencia.

Renovar evidencia no cambia el estado histórico de un incidente cerrado. Un resultado
posterior de un colector sigue siendo una observación atribuible, no una certificación
independiente de infraestructura ni una remediación ejecutada por el producto.

## Validación de la entrega

El commit definitivo debe aprobar los seis workflows de aceptación, con lectura de
JUnit, SARIF, recibos y resultados de escaneo. Las pruebas locales sin Docker no se
presentan como pruebas PostgreSQL, Redis, IdP o contenedores ejecutadas. Las cifras
y enlaces se registran en la PR y sus artefactos alojados.

No se añaden excepciones por advisory ni se quitan módulos para esconder dependencias.
La cadena Go se registra en [disposición de seguridad](mvp-security-disposition.md)
y [build de la consola](../deploy/console/README.md).

## Qué falta

La [checklist vigente](go-live-checklist.md) enumera qué hace falta para un cliente:
entorno, identidad/PKCE/MFA, datos propios, custodia/recuperación, operación y aceptación.
También separa trabajo de producto pendiente —conectores, scheduler y administración—
de decisiones comerciales. No hay proveedor de pagos ni evidencia de rentabilidad;
los escenarios económicos requieren costes y resultados reales.
