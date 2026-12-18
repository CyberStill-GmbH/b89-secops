# 34 · RabbitDLP fase 1: correo, reglas de transporte y message trace

Estado: implementado en código y fixtures. **Sin verificar en un tenant Microsoft real.**
El criterio de salida 3 de la fase 1 del roadmap RabbitDLP sigue abierto hasta esa prueba.

## Qué entra en B89

| Pieza | Dónde | Qué hace |
| --- | --- | --- |
| Identidad de solo lectura | `wazuh/provider-ingestion/mail-trace/identity.json` | Forma Entra app-only, permiso `ExchangeMessageTrace.Read.All`. Solo nombres de entorno. |
| Reglas de transporte | `wazuh/provider-ingestion/mail-trace/transport-rules.json` | Cuatro reglas hacia destinatarios externos. Modo por defecto `Audit`. |
| Collector | `wazuh/provider-ingestion/mail-trace/mail_trace.py` | Lee Graph message trace, descarta asunto/cuerpo/rutas y emite JSONL `b89_mail_dlp`. |
| Detecciones | `detections/dlp/mail-credential-external/` | 101133 auditoría de credencial, 101134 rechazo, 101135 contraseña corta. |
| Cola SOC | priorización `DATA_EXPOSURE` | Esos IDs abren alerta por el mismo camino que los hallazgos DLP de endpoint. |

## Configuración (solo nombres)

- `B89_MAIL_TRACE_TENANT_ID`
- `B89_MAIL_TRACE_CLIENT_ID`
- `B89_MAIL_TRACE_CLIENT_SECRET_FILE` (ruta a un archivo 0600; el secreto no va al repositorio)
- `B89_MAIL_TRACE_ORG_DOMAINS` (dominios internos, separados por coma)
- `B89_MAIL_TRACE_OUTPUT` (JSONL opcional)

La app no debe tener `Mail.Send`, `Mail.ReadWrite` ni `Exchange.ManageAsApp`. El collector
rechaza un token que declare esos roles.

## Pruebas locales (sin tenant)

```bash
python3 -m unittest discover -s wazuh/provider-ingestion/mail-trace/tests -p 'test_*.py' -v
python3 detections/dlp/mail-credential-external/validate-mail-fixtures.py
python3 wazuh/provider-ingestion/mail-trace/mail_trace.py --plan-rules Audit
python3 wazuh/provider-ingestion/mail-trace/mail_trace.py --fixture wazuh/provider-ingestion/mail-trace/tests/fixtures/message-traces.json
```

`--live` queda reservado a un tenant autorizado. CI no lo usa.

## Pendiente: tenant real

1. Consentir `ExchangeMessageTrace.Read.All` y aprovisionar el service principal de message trace.
2. Publicar las reglas en Audit durante el periodo acordado.
3. Enviar un correo sintético con credencial a un destinatario externo.
4. Comprobar 101133 (Audit) o 101134 (Block) en la cola SOC en menos de 15 minutos.
5. Confirmar que el documento indexado no contiene asunto, cuerpo ni ruta.

Hasta completar esos pasos, la fase 1 de correo no se declara salida.
