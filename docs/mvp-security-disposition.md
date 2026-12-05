# Avisos de dependencias en la revisión del piloto

Revisión del 2026-12-04. La entrega anterior registró seis avisos en Scorecard sobre el
grafo Go de la consola. Se consultaron los registros OSV y se actualizaron los módulos
con versión corregida disponible; `go.mod` y `go.sum` conservan versiones y checksums.
El cambio se valida compilando Caddy y con los escaneos de la imagen final.

| Aviso | Dependencia y tratamiento |
|---|---|
| [GO-2026-6975](https://api.osv.dev/v1/vulns/GO-2026-6975) | OpenTelemetry baggage: pin de `go.opentelemetry.io/otel` a `1.47.0` |
| [GO-2026-6974](https://api.osv.dev/v1/vulns/GO-2026-6974) | Normalización de atributos: SDK, trace y SDK/log a `1.47.0`, con el grafo coherente |
| [GO-2026-5932](https://api.osv.dev/v1/vulns/GO-2026-5932) | OpenPGP obsoleto en `golang.org/x/crypto`: módulo a `0.59.0`, posterior a la versión corregida publicada |
| [GHSA-4w3g-jfj2-cw2q](https://api.osv.dev/v1/vulns/GHSA-4w3g-jfj2-cw2q) | go-jose/v3 `3.0.5` sigue en el grafo transitivo de Caddy; el registro no publica una versión v3 corregida |
| [GHSA-mgcc-cww5-fp2q](https://api.osv.dev/v1/vulns/GHSA-mgcc-cww5-fp2q) | Mismo módulo v3 transitivo; requiere migración upstream a v4 o sustitución evaluada |
| [GHSA-vvm8-gf78-28g4](https://api.osv.dev/v1/vulns/GHSA-vvm8-gf78-28g4) | Mismo módulo v3 transitivo; permanece visible, sin declarar que no sea alcanzable |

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
