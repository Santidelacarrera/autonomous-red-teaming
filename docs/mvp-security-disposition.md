# Avisos de dependencias en la revisión del piloto

## Evaluación adicional 2026-12-08

Se probó el builder con Python 3.15.2, versión estable publicada según
[Python.org](https://www.python.org/downloads/release/python-3152/). El lock actual
no construye directamente en esa imagen: `zstandard==0.25.0` cae a distribución
fuente y falla por ausencia de `gcc`; también hay dependencias que necesitan
preparar metadatos de compilación. No se cambió el runtime productivo ni se atribuyen
correcciones de los avisos CPython a este experimento. La imagen de producción
exige ahora wheels con `--only-binary=:all:` para sus dependencias de runtime:
una rueda ausente detiene la construcción en vez de descargar herramientas de
build implícitas. Para actualizar Python falta resolver wheels/build reproducible,
regenerar locks donde corresponda y ejecutar regresiones y escaneo del nuevo runtime.

## Revisión 2026-12-07: imágenes reconstruidas y avisos CPython

Grype `0.119.0`, con base del 7 de diciembre, detectó 27 coincidencias altas
corregibles de OpenSSL en una capa anterior de la API. La reconstrucción instala
Debian `3.5.10-1~deb13u1`; el Dockerfile exige esa versión mínima. CI refresca la
etapa runtime y Compose/piloto no reutilizan las capas de actualización del sistema.
El [tracker Debian](https://security-tracker.debian.org/tracker/CVE-2026-124709)
identifica la versión corregida. No se añadieron excepciones a `.grype.yaml`.

El reescaneo bajo la misma política de altas/críticas corregibles pasó para API y
consola. La consola no reportó coincidencias; la API conserva nueve coincidencias
CPython: seis medias, dos bajas y una negligible. Esto no es un inventario de todas
las vulnerabilidades posibles ni una declaración de riesgo cero.

El [índice oficial](https://www.python.org/downloads/source/) sigue ofreciendo
[3.13.18](https://www.python.org/downloads/release/python-31318/), del 25 de octubre,
como última publicación estable 3.13 comprobada en esta revisión. No se encontró
3.13.19 publicada. Un commit de backport no corrige el intérprete ya instalado;
las referencias del escáner a versiones 3.16/alpha no justifican cambiar producción
a una prerelease. Se conservan los matches y el seguimiento, sin ignorarlos.

| Aviso | Triaje y pendiente |
|---|---|
| [CVE-2026-107784](https://mail.python.org/archives/list/security-announce@python.org/thread/ANUOLPP6MFFJ45RT6XG2BRGZPFHMGDAS/) | PSF describe el comportamiento de rutas de `tarfile` en Windows; el contexto de la imagen Linux difiere. Se documenta la distinción sin borrar el match. |
| [CVE-2025-15367](https://github.com/python/cpython/pull/143924) | No se declara falso positivo: el backport se retiró por compatibilidad y el código de `poplib` del tag 3.13.18 conserva el comportamiento. |
| [CVE-2026-124249](https://github.com/python/cpython/pull/161581) | Existe backport 3.13 posterior a la publicación instalada; requiere una release corregida o una revisión separada de un runtime propio. |
| [CVE-2026-116566](https://mail.python.org/archives/list/security-announce@python.org/thread/HCHE62VYTPYI6WOPJQDWUBR4CINBPSM7/) | Anuncio sobre NUL en `getaddrinfo`, posterior a la release instalada; sigue abierto. |
| [CVE-2026-115559](https://mail.python.org/archives/list/security-announce@python.org/thread/LVAGFOFG26QVXEM6VXXPRMMOZBHM4CVB/) | PSF identifica 3.14.0 como primera versión afectada y 3.13.13 como no afectada: se registra esa discrepancia de alcance frente al match amplio. |
| [CVE-2026-115791](https://mail.python.org/archives/list/security-announce@python.org/thread/ZKKA4Q7B35JEHSDIJNZ6TYKRDQJUHDAG/) | Aviso sobre CLI de compresión/archivos; no se afirma una corrección publicada para la rama instalada. |
| [CVE-2026-16052](https://mail.python.org/archives/list/security-announce@python.org/thread/IZL4QUFV7PKGT2JYSU2DCBMLTWYJDGKZ/) | Aviso de `http.cookies.Morsel`, mantenido en seguimiento. |
| [CVE-2026-103995](https://github.com/python/cpython/pull/150752) | El backport 3.13 de framing HTTP es posterior a 3.13.18; no se atribuye a la imagen una corrección no instalada. |
| [CVE-2026-19552](https://mail.python.org/archives/list/security-announce@python.org/thread/SXBD6BGHDBTGM4KSUMQEWYIQ5RO4BQ76/) | Aviso de identidad en `ssl.get_server_certificate`, mantenido en seguimiento. |

Revisar su aplicabilidad en la instalación y actualizar a una publicación estable
corregida cuando exista, o validar una migración de intérprete por separado. El
piloto aislado pasa, pero estos avisos y la revisión independiente siguen siendo
parte de la aceptación de seguridad del cliente. La PR conserva los resultados
locales; GitHub no inició los jobs alojados por facturación/límite de gasto.

## Revisión 2026-12-05: migración de JOSE en el grafo de consola

La revisión nueva mantiene Caddy `2.11.9` y sus módulos estándar, y selecciona el
commit revisado `6d5a251fbe010383c93ead1ab451a329986b80ca` de smallstep/certificates
(`v0.30.3-0.20261105213751-6d5a251fbe01`). La migración coordinada de tipos JOSE fue
aprobada e integrada en [smallstep/certificates #2848](https://github.com/smallstep/certificates/pull/2848)
y adoptada por [Caddy #8368](https://github.com/caddyserver/caddy/pull/8368). Se usan
además `go.step.sm/crypto 0.92.1` y `go-jose/v4 4.1.9`, con versiones y checksums
fijados. No se reemplaza a ciegas el módulo v3 por v4 ni se elimina el módulo PKI.

Es un pin temporal a una revisión upstream, no una versión estable nueva de
certificates. Debe sustituirse por una publicación estable que contenga esa
migración después de repetir las comprobaciones. Los tres avisos v3 que siguen
se conservan como registro de la PR #59; el resultado actual debe comprobarse con
`go mod why`, el binario, los escaneos de imagen y Scorecard de la entrega nueva.
Un cambio de grafo por sí solo no declara cero vulnerabilidades.

Validación local de esa revisión: `go mod verify` aprobó; `go mod why` no encuentra
necesidad de JOSE v3 y el binario compilado tampoco lo incluye. La compilación nativa
Windows usó Go `1.27.3`, `-mod=readonly`, `GOPROXY=off` y `CGO_ENABLED=0`. Ambos
Caddyfiles validaron, los módulos PKI/emisor interno siguen registrados y una prueba
HTTPS loopback verificó un certificado de la CA interna de la fixture sin instalar
confianza global. El resultado de imagen/Scorecard debe registrarse desde CI.

## Registro histórico: revisión anterior y PR #59

Revisión del 2026-12-04. La entrega anterior registró seis avisos en Scorecard sobre el
grafo Go de la consola. Se consultaron los registros OSV y se actualizaron los módulos
con versión corregida disponible; `go.mod` y `go.sum` conservan versiones y checksums.
El cambio se valida compilando Caddy y con los escaneos de la imagen final.

| Aviso | Dependencia y tratamiento |
|---|---|
| [GO-2026-6975](https://api.osv.dev/v1/vulns/GO-2026-6975) | OpenTelemetry baggage: pin de `go.opentelemetry.io/otel` a `1.47.0` |
| [GO-2026-6974](https://api.osv.dev/v1/vulns/GO-2026-6974) | Normalización de atributos: SDK, trace y SDK/log a `1.47.0`, con el grafo coherente |
| [GO-2026-5932](https://api.osv.dev/v1/vulns/GO-2026-5932) | OpenPGP obsoleto en `golang.org/x/crypto`: módulo a `0.59.0`, posterior a la versión corregida publicada |
| [GHSA-4w3g-jfj2-cw2q](https://api.osv.dev/v1/vulns/GHSA-4w3g-jfj2-cw2q) | go-jose/v3 `3.0.5` permanecía en el grafo transitivo de Caddy en la PR #59; sin versión v3 corregida publicada |
| [GHSA-mgcc-cww5-fp2q](https://api.osv.dev/v1/vulns/GHSA-mgcc-cww5-fp2q) | Mismo módulo v3 transitivo registrado en la PR #59; motivó la migración coordinada upstream a v4 |
| [GHSA-vvm8-gf78-28g4](https://api.osv.dev/v1/vulns/GHSA-vvm8-gf78-28g4) | Mismo módulo v3 transitivo registrado en la PR #59; no se declaró ausencia de alcanzabilidad |

La presencia de un módulo en el grafo y su alcanzabilidad desde una configuración
concreta son cuestiones distintas. Esta revisión no atribuye ausencia de exposición
a los avisos v3 por no observarlos en una prueba funcional. Las versiones v4 presentes
ya incluyen las correcciones publicadas, pero eso no elimina el módulo v3 transitivo.

No se añaden excepciones por advisory a Grype (`ignore: []`). La política existente
rechaza altas/críticas corregibles en las imágenes API y consola. Los avisos sin parche
y otras severidades siguen necesitando seguimiento; el operador del piloto debe revisar
su exposición y las actualizaciones upstream antes de una aceptación de producción.
Ni un check verde ni la puntuación Scorecard equivalen a una certificación.

El workflow CodeQL exige además informes SARIF válidos y cero resultados en cada
lenguaje. La finalización del analizador no basta para aprobar CI: cualquier hallazgo,
incluido uno sin nivel declarado o con supresión externa, hace fallar el gate. Los
artefactos se conservan también en caso de fallo para permitir su revisión.
