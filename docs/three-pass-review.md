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

Pruebas locales: 30 casos de motor/API/lectura/auditoría/verificador CLI aprobados;
178 frontend aprobados, incluyendo descarga válida, manipulación, caso ajeno y respuesta
tardía. La prueba PostgreSQL nueva debe pasar en el CI con servicio real;
el daemon Docker local no está disponible y no se cuenta un skip como verificación real.

## Ciclo 3 — Revisión de entrega y CI

Estado: IMPLEMENTED / TESTED local; aceptación remota en la PR enlazada abajo.

- La revisión final detectó que Scorecard declaraba permisos propios sin `contents: read`.
  El job perdía el permiso del workflow y fallaba durante checkout del repositorio privado
  con 404. Se concede únicamente esa lectura necesaria y se prueba también en pull requests.
  Publicación externa de Scorecard sigue reservada a ejecuciones apropiadas de repos públicos.
  La acción solo admite disparo manual en la rama principal. Para repos privados o una
  revisión de trabajo se usa el CLI oficial v5.7.0, con archivo verificado por SHA-256,
  `--commit` explícito y resultado JSON completo; no se simula analizar la rama principal.
  Se comprueba que el commit del resultado coincida con el seleccionado. El JSON conserva
  todos los checks; no se añade una política de formato que desactive ninguno. La acción
  de la rama pública principal conserva su salida SARIF y publicación configuradas.
  Se conservan los resultados y los permisos de lectura de metadata necesarios para los checks.
  Su consulta GraphQL de historial también incluye issues/comentarios: se concede
  `issues: read`, sin acceso de escritura, para evitar que esa consulta falle en repos privados.
- CI y CodeQL cancelan ejecuciones obsoletas de la misma referencia, conservando la
  ejecución del commit vigente; no se cancelan checks del commit final para aprobarlo.
  Los mismos workflows admiten disparo manual de una referencia, sin omitir sus gates;
  esto permite revalidar una entrega si no se generan ejecuciones automáticas.
- Un error inesperado del callback de auditoría posterior a un commit tampoco transforma
  un resultado persistido en un falso fracaso. Solo esa frontera captura errores generales,
  con métrica y diagnóstico; los errores anteriores a la escritura continúan rechazándola.
- Se corrigió la compilación del test WebCrypto sin añadir dependencias runtime.
  El verificador se prueba con SHA-256 real del entorno Node, sin sustituir el algoritmo.
- La inspección de los informes CodeQL detectó una ruta de log injection en el
  diagnóstico de auditoría. Además de la validación de IDs al entrar en la API, el
  propio sink elimina CR/LF. La prueba de la subida SARIF conserva explícitamente
  las dos restricciones: repositorio público y rama principal.
- Regresión local completa de unitarios: **718 passed**. Consola: **178 passed**,
  build/typecheck/lint correctos. Ruff, mypy strict (339 archivos) y Bandit correctos.
  `npm audit` no informa vulnerabilidades y `pip-audit -r requirements.lock` no encuentra
  vulnerabilidades conocidas en el lock al ejecutar esta revisión.

La prueba local no reemplaza PostgreSQL/Redis/OIDC ni los escaneos de imagen en CI.
El gate exige que terminen correctamente los checks aplicables del SHA final, incluidos
validación, Python 3.13, secretos, imágenes, CodeQL y Scorecard. No se sustituyen checks
fallidos por excepciones para permitir una fusión ni se usa un commit anterior para aprobarla.

## Entrega y evidencia remota

PR: [#55 — operaciones de seguridad y preparación operativa](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/55).
Los resultados canónicos de CI están en sus checks, ligados al commit evaluado. Su
descripción registra la validación final y el SHA que se autoriza a fusionar.
Los logs locales `var/three-pass-*` están ignorados por Git y no se anuncian como CI hospedado.

Permanecen abiertas las capacidades generales del roadmap: retención y archivo de la
evidencia por tenant, conectores operados, benchmarks de volumen y aceptación del despliegue.
Los avisos de imagen sin corrección en las ramas utilizadas no se ocultan ni convierten
en una garantía de seguridad absoluta; la política Grype no añade excepciones por advisory.
Rentabilidad y certificación siguen requiriendo evidencia externa.
