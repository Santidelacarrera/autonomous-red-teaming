# MVP: veinte ciclos de revisión y entrega

Inicio: 2026-12-04, America/Santiago. Rama de trabajo: `codex/mvp-20-cycles-20261204`.
Base: PR #55 fusionada, con sus checks aprobados y 1.558 pruebas backend ejecutadas.
Este documento registra resultados por alcance: una tarea en curso no se cuenta como lista.

## Criterio de MVP

Un piloto autorizado debe poder configurar su identidad, importar un inventario, enviar
observaciones atribuibles sin escribir código, investigar y priorizar casos, conservar
evidencias y verificar su resolución. Debe poder operar con límites conocidos, archivar
datos y recuperarse de errores sin perder evidencia ni repetir efectos. Se conserva el
alcance de análisis defensivo/modelado: no se inventan conectores, agentes LLM, clientes,
ingresos, certificaciones o remediación real.

| Ciclo | Revisión/entrega | Estado | Evidencia |
|---|---|---|---|
| 1 | Criterios de aceptación y brechas reales del piloto | IMPLEMENTED | Inventario → observaciones → investigación → verificación; alcance y dependencias indicados abajo |
| 2 | Archivo verificable y consistente del tenant | IMPLEMENTED / TESTED | SHA-256 del contenido exacto, validación de referencias y cronología, publicación sin sobrescritura y reapertura verificada |
| 3 | Plan de retención conservador y límites de almacenamiento | IMPLEMENTED / TESTED | Solo casos cerrados antiguos, evidencia activa protegida, ventana mínima de ocho días y presupuesto explícito de bytes/IDs |
| 4 | Retirada archivada con preservación de replay/aislamiento | IMPLEMENTED | Migración 0011, rol separado, advisory lock por tenant, tombstones y recibos append-only; pruebas PostgreSQL en CI |
| 5 | Recuperación y pruebas de mantenimiento/errores | IMPLEMENTED / TESTED | Cierre de dependencias, versiones archivadas sin sobrescribir casos activos; atomicidad, límites y roles comprobados por suite PostgreSQL |
| 6 | Primera experiencia guiada del operador | IMPLEMENTED / TESTED | Guía contextual y estados vacíos; [revisión frontend](mvp-frontend-cycles.md) |
| 7 | Formulario de observaciones con envío explícito | IMPLEMENTED / TESTED | Preview con UUID estable, validación y reintento del mismo payload |
| 8 | Investigación y elección de evidencia de verificación | IMPLEMENTED / TESTED | Referencias completas, selección explícita y actualización de evidencia tras mutaciones |
| 9 | Sesiones, respuestas tardías, accesibilidad y errores | IMPLEMENTED / TESTED | Cambio de credencial invalida estado privado; conflictos y recargas fallidas bloquean decisiones obsoletas; uso de almacenamiento visible |
| 10 | Pruebas y build de consola | TESTED | 206 pruebas en 34 archivos, lint, TypeScript y build aprobados |
| 11 | Contrato operativo de colector | IMPLEMENTED / TESTED | Export local acotado, validación completa antes de red; [revisión collector](mvp-collector-cycles.md) |
| 12 | Transporte y credenciales del colector | IMPLEMENTED / TESTED | HTTPS o loopback local, sin redirecciones/proxy/cookies; token fuera de argumentos y diagnósticos |
| 13 | Checkpoint e identidad verificable | IMPLEMENTED / TESTED | Endpoint propio del colector; checkpoint atómico ligado a API, input, tenant y principal verificado |
| 14 | Reintentos, respuestas ambiguas y límites | IMPLEMENTED / TESTED | Retry-After y plazos acotados; confirmación perdida no duplica incidentes en prueba ASGI propia |
| 15 | Pruebas del colector y manual de operación | TESTED | 43 pruebas, Ruff, mypy y Bandit; límites de integración explícitos |
| 16 | Preflight sin mutaciones ni llamadas externas por defecto | IMPLEMENTED / TESTED | Diagnósticos estáticos y metadatos opcionales, sin secretos; [revisión operations](mvp-operations-cycles.md) |
| 17 | Contratos de despliegue y secretos montados | IMPLEMENTED / TESTED | Rotación por proyección Kubernetes dentro del mount, rechazo de escapes/no-regulares y ventanas de lectura comprobadas |
| 18 | Recuperación/CI y permisos mínimos | IMPLEMENTED / TESTED | Recursos únicos, limpieza solo por IDs creados, PostgreSQL en loopback y RLS/fingerprints dinámicos; permisos de workflow limitados al job |
| 19 | Pruebas y guía de operación | TESTED | 82 pruebas operativas relacionadas y una omisión FIFO en Windows; ensayo Docker real delegado al workflow |
| 20 | Integración, revisión final y entrega con CI | IMPLEMENTED | Suite conjunta, revisión cruzada, actualización de roles/estado y gate del commit final descrito abajo |

Los veinte ciclos representan alcances de revisión y corrección, con tres agentes de
ingeniería y una integración central. No significan veinte auditorías independientes.
La revisión cruzada añadió la conservación de referencias de la cronología y la salida
segura para datos heredados que ya superan el nuevo presupuesto de bytes.

## Validación y entrega

Cierre de la entrega anterior: [PR #56](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/56),
fuente `366e5b63ee211fb42bb6e195db98020648fd940e`, fusionada en `94c539fa151b60453594fa99aefab8682d12a119`.
La CI remota aprobó **1.748 backend y 206 frontend**, con tres omisiones justificadas;
las 23 pruebas PostgreSQL de mantenimiento se ejecutaron y pasaron. CodeQL no registró
hallazgos y el ensayo de recuperación conservó el esquema `0011`, datos y políticas RLS.
La siguiente etapa de uso se describe en [aceptación del piloto](mvp-pilot-acceptance.md).

Pruebas locales finales: **872 unitarias aprobadas y una omisión FIFO en Windows**,
**454 de seguridad aprobadas y tres omisiones de servicios/opcionales**, y **206
frontend aprobadas en 34 archivos**. Incluyen 44 casos nuevos de dominio de archivo,
43 de colector y las suites operativas indicadas en sus informes. Estos subconjuntos
se solapan y **no deben sumarse**. Ruff, mypy (359 archivos), Bandit, build/lint/typecheck
de consola y auditorías pip/npm aprobados; estos resultados conservan el alcance local.

La evidencia definitiva de integración corresponde al commit final de la PR de esta
rama: `ci` (incluidos PostgreSQL, Redis, IdP, Python 3.13 y contenedores), CodeQL,
Scorecard y `disaster-recovery-drill`. Se comprueban la revisión exacta, el resultado
de cada job aplicable y los resultados JUnit antes de fusionar. Las publicaciones que
el workflow omite en ramas privadas no se presentan como pruebas ejecutadas. Los
artefactos locales `var/` no son attestations públicas ni se incorporan al repositorio.

Docker no estaba disponible en este equipo durante la nueva revisión. Las pruebas
PostgreSQL y el ensayo completo de backup/restore requieren ejecución remota real;
una omisión local no cuenta como una aprobación. El gate remoto debe impedir el merge
si esos servicios no se ejercitan o algún check aplicable falla.

## Inicio de uso y dependencias del piloto

1. Instalar el código, aplicar `0011` con la identidad de migración y reprovisionar
   `deploy/postgres/app-role.sql` (o el provisioner específico del proveedor).
2. Configurar OIDC, roles/MFA, dominio/TLS, PostgreSQL, Redis, secretos, auditoría y
   observabilidad reales; ejecutar el preflight y las comprobaciones de readiness.
3. Importar inventario autorizado, revisar el preview y registrar observaciones por
   formulario o colector. No se exige habilitar ningún conector cloud activo.
4. Investigar un caso, registrar evidencia posterior atribuible a su colector y
   comprobar la transición gobernada. Una declaración del colector no es una
   verificación independiente de una remediación en infraestructura.
5. Definir retención, almacenamiento cifrado de backups, custodio y recuperación.
   [Mantenimiento de seguridad](security-retention.md) usa una identidad separada;
   nunca inyectarla en API, workers o colectores. La API no ofrece borrado de evidencia.

La instalación de un cliente, el IdP definitivo, las ACL de Windows/directorio de
archivos, el ensayo de recuperación de esa instalación, la revisión manual de
accesibilidad/navegadores y la aceptación del operador no se pueden acreditar desde
el código. El piloto de producto mantiene límites: tres reglas deterministas, dos
playbooks de investigación, imports offline y sin conector de remediación de producción.
No se crean ingresos, suscripciones cobradas ni clientes por ejecutar estas mejoras;
la demanda y los márgenes deben medirse con pilotos reales y costes observados.
