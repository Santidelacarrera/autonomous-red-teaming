# Diez pasadas del MVP — 2026-12-06

Base: PR #60 (`1115079`). Se revisaron diez áreas concretas y se corrigieron los
defectos reproducidos. Una pasada sin hallazgo no cuenta como una funcionalidad nueva.

| Pasada | Área | Resultado |
|---|---|---|
| 1 | Validación de observaciones | Revisión de contratos, replays y rechazo atómico; se conservan los límites y la lectura legacy. |
| 2 | Candidatos de verificación | Corregido: observaciones de otro control o con resultado no válido podían ocupar los veinte huecos y ocultar una prueba útil. Filtrado contextual antes del límite. |
| 3 | Exportación y retención | Revisadas referencias, integridad del exportado y conservación de pruebas anteriores; sin cambios adicionales. |
| 4 | Tenant y paginación | Revisión de lecturas y vínculos; no se amplían permisos ni se añaden endpoints globales. |
| 5 | Límites y errores backend | Corregido: resolver, renovar o cerrar requiere detecciones de soporte completas y vinculadas al caso; se rechaza la corrupción sin escribir. Se conserva el presupuesto de candidatos. |
| 6 | Destinos de credenciales | Corregido: segmentos `..`, codificación de segmentos y controles no pueden escapar del namespace API antes de enviar credenciales. Las consultas válidas siguen permitidas. |
| 7 | Caducidad por 401 | Corregido: el aviso de fallo de autenticación se emite antes de esperar el cuerpo de error, incluso si éste tarda o es ilegible. |
| 8 | Contratos de respuesta | Corregido: JSON de éxito ilegible tiene error propio; campos de error con tipos o longitudes inválidas usan mensajes seguros. |
| 9 | Exportaciones | Corregido: cambiar de API o caso no conserva un bloqueo/error de una descarga anterior ni permite descargar su respuesta tardía. |
| 10 | Formularios y carreras | Revisión de iniciadores y respuestas fuera de orden; se mantienen las mutaciones explícitas y sin reintentos automáticos. |

Como refuerzo del gate, el lector SARIF rechaza claves JSON duplicadas y números no
finitos: un campo `results` repetido no puede ocultar hallazgos.

Los cambios tienen regresiones unitarias y deben pasar navegador, servicios reales,
piloto, recuperación, CodeQL y escaneos del commit final antes de fusionarse. La PR
registra los resultados alojados; esta tabla no sustituye esos artefactos.

Los pendientes de cliente y de producto siguen en la
[checklist vigente](go-live-checklist.md): instalación e identidad reales, datos propios,
operación/recuperación, cobros y altas automatizadas, conectores y validación comercial.
