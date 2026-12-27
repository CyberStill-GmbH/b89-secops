# Salida por navegador

RabbitDLP cifra lo que llega a un USB o a una carpeta. No ve lo que se sube desde el navegador: ahí el archivo
viaja cifrado por HTTPS y nunca toca el disco de destino. `set-browser-egress-block.ps1` cierra esa puerta
bloqueando los sitios más usados. Funciona con cualquier licencia de Microsoft 365, también Business Standard.

```powershell
.\set-browser-egress-block.ps1                        # Ver el estado, no cambia nada
.\set-browser-egress-block.ps1 -Mode Apply -WhatIf    # Ver qué haría
.\set-browser-egress-block.ps1 -Mode Apply            # Aplicar (como administrador)
.\set-browser-egress-block.ps1 -Mode Remove           # Quitar solo lo que puso este script
```

Por defecto bloquea `web.whatsapp.com`, `web.telegram.org`, `wetransfer.com`, `dropbox.com`, `mega.nz` y
`drive.google.com`. Cambia la lista con `-Sites`. Antes de aplicarlo en todos los equipos, confirma que ningún
área usa esos sitios para trabajar.

Qué no cubre:

- Las aplicaciones de escritorio de WhatsApp y Telegram. Se bloquean con AppLocker o WDAC, o quitándolas.
- Otros sitios que no estén en la lista, y otros navegadores (Opera, Vivaldi, portátiles).
- Los celulares y los equipos que no administra la empresa.
- Un usuario con permisos de administrador puede quitar las directivas.
- Si una directiva de dominio (GPO) ya administra estas listas, agrega los sitios en esa GPO: al actualizarse puede
  reemplazar lo que puso este script.

`test-browser-egress-block.ps1` prueba todo en una rama temporal del registro, sin tocar las directivas reales.
