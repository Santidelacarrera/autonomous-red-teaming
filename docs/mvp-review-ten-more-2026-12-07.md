# Diez pasadas adicionales del MVP — 2026-12-07

Base: `9ab18b5`, después de la PR #67. Se revisaron diez áreas concretas;
las pasadas sin defecto reproducido se registran como revisión, sin atribuirles
funcionalidades nuevas ni afirmar ausencia de otros errores.

| Pasada | Área | Resultado |
|---|---|---|
| 1 | Observaciones desde consola | Revisados IDs estables, reintentos explícitos y aislamiento del formulario; sin cambio adicional. |
| 2 | Operación de incidentes | Revisados CAS, paginación, renovación y refresco de evidencia; sin defecto nuevo reproducido. |
| 3 | Informes de exposición | Corregido: cambiar de API o ejecución reinicia la vista antes de mostrar datos y descarta respuestas anteriores. |
| 4 | Escenarios de costes | Corregido: cambiar de API elimina hipótesis privadas, resultados, errores y bloqueo; una respuesta antigua no reaparece en el contexto nuevo. |
| 5 | Entrada del colector | Revisados límites, UUID, procedencia, fingerprints y particionado; sin cambio adicional. |
| 6 | Reanudación del colector | Corregido: el checkpoint rechaza claves JSON repetidas, números no finitos y anidamiento excesivo sin sobrescribir el cursor confirmado. |
| 7 | Transporte del colector | Revisados origen fijo, TLS, redirecciones, cookies, límites y reintentos con los mismos IDs; sin defecto adicional reproducido. |
| 8 | Planes y suscripciones | Corregido: lectura acotada a 1 MiB más un byte, JSON sin claves repetidas ni constantes no estándar, campos de texto sin coerción y tiers con estructura explícita. |
| 9 | Preflight de instalación | Revisados contrato estático, metadatos de secretos, redacción y recuperación de configuración. Las pruebas existentes pasan; no sustituye el readiness de servicios reales. |
| 10 | HSTS del despliegue | Corregido: se rechazan comillas mal formadas, valores en includeSubDomains y múltiples campos HSTS. Se conservan max-age entre comillas válidas y la extensión preload. |

## Validación

Las suites locales completas dieron **1.109 pruebas backend correctas y tres
omitidas**, **260 pruebas frontend correctas** y **cuatro casos Chromium correctos**.
La PR registra calidad, escaneo local y commit definitivo.
Las regresiones específicas reproducen los defectos corregidos;
las pruebas con transportes simulados no acreditan una instalación remota.

El criterio de sintaxis HSTS se apoya en
[RFC 6797, sección 6.1](https://www.rfc-editor.org/rfc/rfc6797#section-6.1).
El checker exige el subconjunto de cabeceras documentado para este piloto y mantiene
`production_ready=false`.

La autorización del usuario para fusionar sin CI está registrada en la entrega.
Los workflows siguen configurados; las verificaciones alojadas que no se ejecuten
permanecen pendientes y no se sustituyen por resultados de revisiones anteriores.

## Qué continúa abierto

La [checklist de cliente](go-live-checklist.md) sigue requiriendo infraestructura e
identidad reales, datos autorizados, aceptación del recorrido, observabilidad y un
ensayo de restauración de esa instalación. Cobro real, alta automatizada, conectores
y validación de costes/precio siguen pendientes como producto u operación comercial.
Diez revisiones no acreditan rentabilidad, superioridad competitiva ni producción.
