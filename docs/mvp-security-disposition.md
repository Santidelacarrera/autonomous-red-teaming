# Avisos de dependencias en la revisión del piloto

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
