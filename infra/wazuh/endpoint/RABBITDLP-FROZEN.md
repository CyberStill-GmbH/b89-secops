# Copia de endpoint RabbitDLP congelada

La copia en `infra/wazuh/endpoint/ferrispector/` está congelada. El código canónico
del agente, los instaladores y el empaquetado vive en
[CyberStill-GmbH/ferrispector](https://github.com/CyberStill-GmbH/ferrispector)
(`dlp/`).

La imagen de la API descarga la release fijada `rabbitdlp-v1.3.0` y verifica
`SHA256SUMS` y las attestations. No reconstruye esos paquetes desde esta copia.

CI ejecuta `python3 scripts/ci/check-rabbitdlp-endpoint-freeze.py` y falla si el
árbol congelado cambia. El plano de control (`apps/api` DLP, persistencia y
consola) sigue en este repositorio.
