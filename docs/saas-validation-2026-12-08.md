# Validación local de operaciones SaaS — 2026-12-08

Código funcional: `3fa42740dc7fe627b83b0180ddbe84d1d3b249c0`.
La documentación posterior no cambia el runtime. Guía de instalación y alcance:
[operaciones SaaS](saas-operations.md).

| Comprobación | Evidencia local |
|---|---|
| Regresión de backend con PostgreSQL y Redis desechables | Corrida completa: 2.170 aprobadas, 14 omitidas y una falla de fixture Helm ya corregida; suite unitaria final repetida completa. Consolidado de ambos reportes: 2.172 aprobadas, 14 omitidas, cero fallos pendientes |
| Suite unitaria final, después de corregir los casos detectados | 1.286 aprobadas, 3 omitidas por requisitos POSIX |
| Características nuevas y migraciones dentro de Linux, PostgreSQL sin privilegios | 77 aprobadas; incluye RLS, concurrencia, replay y fencing |
| Consola | 285 pruebas aprobadas; lint, TypeScript y build aprobados |
| Navegador Chromium | 4 recorridos aprobados, incluidas navegación móvil y operaciones de incidentes |
| Piloto aislado con IdP TLS y MFA reales de laboratorio | 54 comprobaciones aprobadas, dos APIs, worker, PostgreSQL y Redis; incluye programaciones persistentes entre réplicas y rechazo de versiones antiguas |
| Backup → fallo → restauración | Esquema `0014`, registros nuevos de SaaS, checksums y políticas RLS conservados |
| Ruff, mypy, Bandit | Sin fallos; mypy comprobó 224 archivos de código fuente |
| Helm y workflows | `helm lint --strict`, proyección selectiva de secretos y actionlint aprobados |
| Búsqueda de secretos del commit | Gitleaks: cero hallazgos; las claves de pruebas son fixtures públicas ensambladas, no credenciales del proveedor |
| CLI en imagen Linux restringida y sin red | Programador e importador ECS arrancan en modo plan sin escrituras ni contactos externos |
| Escaneo Grype de API y consola reconstruidas | Ambos gates aprobados; sin altas/críticas corregibles bajo la política existente, sin nuevas exclusiones |

Las imágenes comprobadas son locales; estos resultados no acreditan publicación,
firma ni procedencia de artefactos por el pipeline alojado:

- API: `sha256:6c35e391af9f4cdabb3903717f1f423e85fc8f0787a6711daf4a0941d283212f`.
- Consola: `sha256:734e859a54dd45a5fc1df1f29a18a456165ae68ac8ab89611c08aa0997b73477`.
- Scanner Grype 0.119.0:
  `sha256:8c2c9234a345577a6d321a4753aa3ee1276d8975c8452d2344a56b57733ecad3`.
- Coincidencias retenidas en API: 6 medias, 2 bajas y 1 negligible de CPython.
  Consola: ninguna coincidencia bajo esa política. El alcance y la evaluación de
  actualización del runtime están en [la disposición de seguridad](mvp-security-disposition.md).

Se corrigieron expectativas antiguas del esquema `0011` y sus 18 tablas, la
declaración de configuración de Stripe en los manifiestos y un caso de prueba Helm
que omitía un ConfigMap previo requerido. No se redujeron controles de aislamiento
ni requisitos de MFA para obtener los resultados. Las pruebas de proveedores usan
transportes simulados; PostgreSQL/Redis, navegador, IdP del piloto y recuperación
se ejecutaron con servicios reales y desechables.

Un primer piloto falló al consultar el progreso del worker sin conservar un código
HTTP en el diagnóstico público. Se añadió ese diagnóstico acotado; dos pilotos
posteriores pasaron, el último con las programaciones nuevas. No se atribuye una
causa no demostrada ni se usa esto como benchmark de capacidad productiva.

## Validación alojada y aceptación externa

Para el commit funcional, GitHub creó los jobs de CI pero no ejecutó pasos. La
[ejecución CI](https://github.com/Santidelacarrera/autonomous-red-teaming/actions/runs/47991888343)
registró el bloqueo por pagos de cuenta fallidos o límite de gasto. No equivale a
CI aprobada. El usuario autorizó expresamente fusionar sin CI; no se modificaron
pagos, límites ni protecciones para hacerlo.

Quedan sin acreditar la cuenta real de Stripe y sus webhooks, receptores reales de
notificaciones, despliegue con identidades y secretos del operador, capacidad y
recuperación en esa infraestructura, aceptación de clientes y costes/ingresos
observados. La invitación no provisiona cuentas IdP; la ingesta ECS es un importador
offline acotado; la cola se alimenta explícitamente y el procesador requiere
credenciales autorizadas y renovación supervisada. No se declara rentabilidad ni
preparación productiva completa a partir de un laboratorio.
