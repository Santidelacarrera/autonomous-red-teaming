# Revisión posterior del MVP — 2026-12-07

La PR [#66](https://github.com/Santidelacarrera/autonomous-red-teaming/pull/66)
se fusionó en `e6960b57183da3acabe8bddb71d9e47ee8c0c76a` con autorización
expresa del usuario de hacerlo sin CI. GitHub Actions no pudo iniciar sus jobs por
facturación o límite de gasto. Sus pruebas locales están registradas en la PR;
no sustituyen los ensayos de servicios, imágenes, CodeQL y recuperación alojados.
La excepción de esta entrega no cambia la política general de validación.

## Correcciones adicionales

- **Importación y cambio de identidad:** un preview validado con una instancia API
  seguía visible al cambiarla. El formulario ahora se remonta al cambiar el contexto:
  elimina borrador, preview, recibo, errores y bloqueo. Una respuesta antigua no puede
  actualizar el formulario nuevo ni recuperar su preview al volver al contexto anterior.
  El operador debe validar otra vez antes de confirmar una importación.
- **Comprobación de despliegue:** se aceptaban directivas CSP duplicadas o un `max-age`
  HSTS posterior que ocultaba uno anterior inválido. Ahora se rechazan duplicados sin
  distinguir mayúsculas, con `unsafe-headers`, antes de continuar las lecturas.
  El cambio evita afirmar que una configuración ambigua pasa la comprobación.

La revisión del selector de hallazgos no requirió cambios: el formulario padre ya
lo remonta con su contexto. No se añadieron conectores remotos ni acciones sobre activos.

## Validación y límites

Validación local: **1.083 pruebas unitarias backend correctas, tres omitidas**;
**255 pruebas frontend y cuatro casos Chromium correctos**. Ruff, mypy (204 archivos),
lint, tipos y compilación de producción pasaron. La PR registra los resultados
ejecutados contra su código final. Las nuevas regresiones incluyen previews
y recibos al cambiar API, retorno A → B → A y políticas contradictorias CSP/HSTS.
No se declara que los servicios reales ni el escaneo de CI se hayan ejecutado.

Los siguientes pasos siguen en la [checklist vigente](go-live-checklist.md):
instalación e identidad del cliente, datos autorizados, observabilidad y recuperación,
aceptación del operador, integración de cobros, alta de clientes y validación de precio
y costes reales. Esta revisión no acredita producción ni rentabilidad.
