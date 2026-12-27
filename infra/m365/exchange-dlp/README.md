# Correo: credenciales enviadas fuera de la empresa

`set-exchange-dlp-rules.ps1` crea cuatro reglas de transporte en Exchange Online. Revisan el asunto, el texto y los adjuntos de los correos a destinatarios externos. Usan patrones de texto y no Purview DLP, por lo que no exigen una licencia adicional.

| Licencia | RabbitDLP en el equipo | Estas reglas de correo |
| --- | --- | --- |
| Business Standard | Sí | Sí |
| Business Premium | Sí | Sí |
| E3 | Sí | Sí |
| E5 | Sí | Sí; puede convivir con Purview DLP |

## Uso

1. Instala el módulo `ExchangeOnlineManagement` y ejecuta `Connect-ExchangeOnline` con una cuenta que administre reglas de transporte.
2. Simula: `./set-exchange-dlp-rules.ps1 -Mode Audit -IncidentMailbox <buzón del SOC> -WhatIf`.
3. Activa el modo de aviso: el mismo comando sin `-WhatIf`. Los correos siguen saliendo y el SOC recibe un informe.
4. Tras una o dos semanas sin avisos falsos, cambia a `-Mode Block`. Solo se rechazan las credenciales reconocibles; las contraseñas cortas siempre quedan en aviso.

`-Mode Status` muestra las reglas y `-Mode Remove` las elimina. El script no toca reglas con otro nombre.

## Límites

- El informe llega por correo al buzón indicado. No crea una alerta P1 en la consola B89.
- El informe no incluye la credencial ni el mensaje original.
- Exchange solo revisa el comienzo del texto extraído de un adjunto grande. Un archivo con contraseña no se puede leer.
- No cubre el correo personal abierto en el navegador.

`test-exchange-dlp-rules.ps1` prueba el script sin conexión, con cmdlets simulados. Falta validarlo en un tenant real.
