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

Estado: IN PROGRESS. Se revisan consultas paginadas y exportación con integridad explícita,
sin mezclar snapshots o presentar un reporte truncado como un archivo completo.

## Ciclo 3 — Revisión de entrega y CI

Estado: NOT STARTED. Se revisarán errores, permisos, regresiones, documentación y controles
de publicación del resultado integrado. No se sustituyen checks fallidos por excepciones
para permitir una fusión ni se usa el resultado de un commit anterior para aprobar el final.
