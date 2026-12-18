# Runbook · DLP de correo (RabbitDLP fase 1)

Reglas 101160–101162 (`detections/dlp/mail-credential-external`). El collector de message trace
usa una identidad de solo lectura (`ExchangeMessageTrace.Read.All`) y escribe JSONL con
`integration=b89_mail_dlp`. Los eventos llevan remitente, destinatario, regla, acción y huella
del Message-ID. No llevan asunto, cuerpo, adjunto ni ruta.

Las reglas de transporte nacen en **Audit**: el correo sale y el SOC recibe el hallazgo.
El modo Block solo rechaza credenciales reconocibles; las contraseñas cortas siguen en auditoría.

## Triage de 10 minutos

1. Abre la alerta y confirma destinatario externo, remitente y regla (`rule_name`).
2. 101160 (nivel 8): credencial en auditoría. Trata la credencial como expuesta: rótala.
3. 101161 (nivel 12): Exchange rechazó el envío. Rota igual; el intento ya ocurrió.
4. 101162 (nivel 8): posible contraseña corta. Confirma si es un falso positivo de redacción.
5. No pidas el cuerpo del mensaje al collector: no lo guarda. Si hace falta el original, usa el
   procedimiento de eDiscovery autorizado, no este evento.

## Criterio de salida de fase 1

Hace falta una prueba en un tenant autorizado: un correo sintético con credencial hacia un
destinatario externo debe rechazarse (cuando las reglas pasen a Block) y aparecer en la cola
SOC en menos de 15 minutos. Las fixtures de este repositorio no sustituyen esa prueba.
