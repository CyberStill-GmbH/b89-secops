# SigmaHQ en modo sombra

Este runner inventaría el catálogo fijado y ejecuta las reglas compatibles por fuente sobre el Indexer de B89. Los resultados salen como JSONL con el UUID Sigma, la ventana, el conteo y hasta cinco referencias a eventos. Las reglas Wazuh siguen en sus archivos actuales y los hallazgos de Sigma quedan fuera de la cola, el cierre y las acciones SOAR.

## Preparación

Python 3.11 o superior. Instalar en un entorno virtual separado y descargar el release oficial. El comando verifica el commit y que el catálogo esté limpio antes de leerlo.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r detections/sigma/requirements.txt
git clone --depth 1 --branch r2026-07-01 https://github.com/SigmaHQ/sigma.git /opt/b89/sigma-catalog
.venv/bin/python detections/sigma/run.py inventory --catalog /opt/b89/sigma-catalog > sigma-coverage.jsonl
```

Se conserva la referencia al release **r2026-07-01**, commit `552f3fee420ef232a8e5790c4fae591847e32347`. El catálogo original se descarga por separado bajo su [licencia de detecciones](https://github.com/SigmaHQ/Detection-Rule-License). La conversión usa el [backend OpenSearch de pySigma](https://github.com/SigmaHQ/pySigma-backend-opensearch).

## Ejecución por fuente

Configurar `B89_SIGMA_INDEXER_URL` con el origen HTTPS, `B89_SIGMA_INDEXER_USER` con una identidad de lectura, `B89_SIGMA_INDEXER_PASSWORD_FILE` con la ruta al secreto y `B89_SIGMA_INDEXER_CA_FILE` con la CA del Indexer si es privada. La identidad necesita búsqueda, búsqueda múltiple y capacidades de campos en `wazuh-alerts-*` y `b89-cloudflare-traffic-*`.

```sh
umask 077
.venv/bin/python detections/sigma/run.py scan --catalog /opt/b89/sigma-catalog --minutes 15 > sigma-shadow.jsonl
```

La ejecución recorre todos los perfiles. Repetir `--service` permite acotar una prueba, por ejemplo `--service cloudflare-http --service aws-cloudtrail`. Si se usa un programador externo, guardar un informe por ventana y serializar las ejecuciones. Los tiempos reportados son UTC y las referencias permiten comparar coincidencias entre ventanas solapadas. `--delay-minutes` da margen a la entrega de la telemetría y `--summary` reduce el informe a coincidencias, errores y totales por servicio.

El runner consulta primero si hay eventos de la fuente en la ventana. Comprueba los tipos de campo en OpenSearch y usa búsquedas acotadas por fuente y tiempo. `shadow_evaluated` indica una búsqueda real. `no_recent_telemetry`, `index_field_unavailable`, `unmapped_fields` y `source_error` explican resultados que todavía carecen de cobertura. Las reglas archivadas o marcadas como placeholders se conservan como referencia. Las correlaciones, filtros externos y detecciones de texto libre quedan pendientes de una conversión equivalente.

Los perfiles incluyen Windows, Linux, CloudTrail, M365, Entra, Azure, Cloudflare y las integraciones específicas de B89. Un perfil con campos vacíos deja visible la brecha hasta mapear su esquema real. La telemetría de Wazuh proviene del índice de alertas y la de Cloudflare puede estar muestreada. Cero coincidencias en estas fuentes tiene el alcance de los eventos que llegaron al Indexer.

## Operación en el nodo B89

El servicio `b89-sigma-shadow.service` ejecuta la imagen `b89/sigma-shadow:local` en la red privada de Compose. El timer evalúa ventanas de 15 minutos con 15 minutos de margen para la entrega de datos. El servicio usa la CA existente del Indexer y un archivo de credencial de lectura protegido en `/opt/b89/sigma/reader-password`. La imagen incluye el catálogo fijado, con su procedencia.

Las coincidencias y los totales quedan en el diario del servicio. `journalctl -u b89-sigma-shadow.service` muestra los estados de cobertura y cualquier fallo. Para detener las ejecuciones programadas usar `systemctl disable --now b89-sigma-shadow.timer`. El timer opera de forma independiente del despliegue y los reinicios de Wazuh.

## Validación local

```sh
.venv/bin/python -m unittest discover -s detections/sigma -p 'test_*.py'
```
