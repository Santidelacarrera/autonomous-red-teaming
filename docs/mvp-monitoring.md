# Monitorización del piloto

La composición incluye el colector OTLP con salud HTTP en `13133` y exportación
Prometheus en `8889`, accesibles únicamente desde la red privada de Compose. No se
publican en el host ni en el ingress. La API y el worker heredan
`ART_OTLP_HEALTH_URL=http://otel-collector:13133`; la comprobación no usa proxies
del entorno, no sigue redirecciones ni descarga el cuerpo del endpoint de salud.
Un HTTP 200 acredita esa comprobación, no la entrega de todas las métricas o trazas.

Para el Prometheus que gestione el operador:

```yaml
scrape_configs:
  - job_name: art-sim-collector
    scrape_interval: 30s
    static_configs:
      - targets: ['otel-collector:8889']
rule_files:
  - /etc/prometheus/art-sim-alerts.yaml
```

Montar [las reglas](../deploy/monitoring/alerts.yaml) en esa ruta y comprobarlas con
`promtool check rules /etc/prometheus/art-sim-alerts.yaml`. Son reglas iniciales para
fallos de scrape, persistencia, broker/base de datos y jobs en cuarentena; no definen
un SLA. `increase` necesita al menos dos muestras: no sustituye el readiness ni la
supervisión externa de disponibilidad. Configurar retención, TLS/autenticación y
Alertmanager según la infraestructura del operador. No publicar el exporter a Internet.

Antes de aceptar el piloto, detener solo un recurso desechable del ensayo, comprobar
la alerta y su recuperación, y registrar responsable, fecha y evidencia de recepción.
Un YAML válido no demuestra que un destino de alertas haya recibido una notificación.
La [aceptación de cliente](customer-acceptance.md) mantiene ese requisito abierto.

La salud del colector y Prometheus no incluyen los contadores API de autenticación o
auditoría en memoria. Estos siguen en el endpoint administrativo de seguridad y en
los registros del operador; no se atribuye a estas reglas una cobertura que no tienen.

Configuración contrastada con la
[distribución oficial del colector 0.116.1](https://github.com/open-telemetry/opentelemetry-collector-releases/blob/v0.116.1/distributions/otelcol/manifest.yaml)
y [la guía de configuración](https://opentelemetry.io/docs/collector/configuration/).
