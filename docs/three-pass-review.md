# Revisión en tres ciclos

Fecha de inicio: 2026-12-03, America/Santiago. Se conserva e integra la entrega anterior
con las correcciones de `origin/main` (PR #54). Se publica mediante PR y solo se fusiona
cuando los checks aplicables del commit final hayan terminado correctamente.

## Ciclo 1 — Consistencia y seguridad de las mutaciones

Estado: IMPLEMENTED / TESTED. 34 pruebas dirigidas aprobadas.

- Se integraron los cambios remotos de auditoría, autorización, billing y evidencia.
- Ingesta, gestión de incidentes y playbooks comprueban auditoría antes de modificar datos.
  Una caída conocida rechaza la operación sin cambios. Si falla el append después de un
  commit real, se devuelve su resultado verdadero y se incrementa la señal de error;
  no se inventa un fracaso que induzca a repetir una operación ya ejecutada.
- La resolución ahora revisa observaciones contradictorias posteriores, incluidas las
  suprimidas por el cooldown de detección. Una verificación anterior no basta para cerrar
  un incidente cuando la fuente ha vuelto a observar el problema.
- Se añadieron pruebas de caída antes/después y regresiones del vínculo de verificación.

Comando: `.venv/Scripts/python.exe -m pytest tests/unit/test_operations_api.py
tests/unit/test_operations_audit.py tests/unit/test_audit_fail_closed.py
tests/unit/test_detection_engine.py -q`, con `PYTHONPATH` al `src` de este checkout.

## Ciclo 2 — Lectura y exportación de evidencias

Estado: IMPLEMENTED; validación local y CI en curso.

- Listados, contadores y lectura de un incidente usan consultas específicas en PostgreSQL;
  la página y su total se obtienen bajo el mismo scope/snapshot. No se deserializan todos
  los eventos de la organización para mostrar 25 incidentes o cuatro métricas.
- La evidencia de un caso se obtiene por sus referencias. La exportación incluye el
  incidente, todos sus eventos soporte, la verificación conservada y las detecciones,
  con validación de referencias y vínculos antes de responder.
- La descarga tiene autorización tenant, rate limit, auditoría y `Cache-Control: no-store`.
  Un archivo inconsistente se rechaza; no se presenta un reporte paginado como archivo completo.
- El sobre incluye una cadena JSON UTF-8 exacta y su SHA-256. La consola comprueba el
  digest y el ID del incidente antes de crear la descarga; evita descargar respuestas
  tardías después de abandonar la vista y libera su object URL.
- `scripts/verify_incident_archive.py` permite verificar el digest y el contexto esperado
  fuera del navegador. La comprobación de integridad no es firma ni autenticación del origen.

Pruebas locales: 25 casos de motor/API/lectura/auditoría aprobados antes de añadir el
verificador CLI; 178 frontend aprobados, incluyendo descarga válida, manipulación, caso
ajeno y respuesta tardía. La prueba PostgreSQL nueva debe pasar en el CI con servicio real;
el daemon Docker local no está disponible y no se cuenta un skip como verificación real.

## Ciclo 3 — Revisión de entrega y CI

Estado: NOT STARTED. Se revisarán errores, permisos, regresiones, documentación y controles
de publicación del resultado integrado. No se sustituyen checks fallidos por excepciones
para permitir una fusión ni se usa el resultado de un commit anterior para aprobar el final.
