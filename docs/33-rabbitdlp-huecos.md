# RabbitDLP · Huecos de la prevención de fugas

**Inventario del 17 de diciembre de 2026.** Objetivo del dueño: que un archivo sensible que sale de la máquina quede ilegible y genere una alerta P1, con Business Standard, Business Premium, E3 o E5.

## Mapa por canal

| Canal | Detecta | Impide que salga legible | Alerta |
|---|---|---|---|
| USB en Windows | Sí | Sí, cifra la copia | P1 |
| Carpeta de nube en el disco, Windows | Sí, si se configura | Sí, cifra la copia | P1 |
| USB en Linux | Sí | Sí, cifra la copia | P1 |
| USB en macOS; nube en macOS y Linux | Solo en carpetas vigiladas | **No (hueco 3)** | Hallazgo normal |
| Archivo con contraseña, RAR o 7z hacia un USB o carpeta de salida | Que salió, no qué contiene | No | 101129, para revisar |
| Navegador, WhatsApp Web, Telegram Web | No | Sí, si se aplica el bloqueo de sitios en Windows | Ninguna |
| WhatsApp y Telegram de escritorio | No | **No (hueco 5)** | Ninguna |
| Correo de la empresa | Sí, con las reglas de Exchange | Sí, en modo `Block` | **Correo al SOC, no P1 (hueco 6)** |
| Carpeta compartida de red (SMB) | No | **No (hueco 7)** | Ninguna |
| PDF escaneado o imagen | No | **No (hueco 8)** | Ninguna |
| Foto a la pantalla | No | Descartado por el dueño | — |

## Huecos y plan

| # | Hueco | Efecto | Cierre propuesto | Estado |
|---|---|---|---|---|
| 1 | El panel de hallazgos DLP no conoce las reglas 101126–101128 | La P1 existe en la cola, pero no cuenta en la pantalla DLP | Añadir las reglas a la consulta y a las etiquetas | **Cerrado.** Las salidas se cuentan aparte, con sus últimos archivos; el detalle de la alerta también las explica |
| 2 | La consola no muestra si cada equipo cifra de verdad ni por qué falla | Un equipo con error solo aparece «actualizando» | Guardar el estado del acuse y mostrarlo por equipo | **Cerrado.** Columna «Cifrado» por equipo con el motivo. Requiere la migración `20261217120000` |
| 3 | macOS y Linux no cifran | La copia a un USB sale legible | Llevar el mismo módulo Rust al agente Unix | **Cerrado en Linux** para USB. Falta macOS: hace falta una Mac para construirlo y probarlo |
| 4 | Un ZIP u Office con contraseña, un RAR o un 7z no se pueden leer | Forma sencilla de evadir la revisión | Alertar cuando un archivo así llega a un punto de salida | **Cerrado como aviso.** Regla 101129. Los ZIP anidados sí se revisan y se cifran |
| 5 | El navegador y la mensajería suben archivos sin control | Mayor hueco que queda | Directivas locales de navegador y bloqueo opcional de apps; sin licencia extra | **Cerrado en parte.** Hay un [script para Edge, Chrome, Brave y Firefox](../infra/windows/egress-channels/README.md), sin aplicar. Las apps de escritorio siguen abiertas |
| 6 | El aviso de correo no llega a la consola | El SOC lo ve en un buzón | Leer el rastreo de mensajes con una identidad de solo lectura | Requiere tenant |
| 7 | El agente no ve carpetas de red | La cuenta del sistema no tiene los permisos del usuario | Controlarlo en el servidor de archivos | Requiere decisión |
| 8 | No hay OCR en el equipo | Una captura de una clave no se detecta | Evaluar tras el piloto | Aplazado |
| 9 | La imagen con el instalador no se ha construido | Las descargas actuales no cifran | Construirla en Docker | **Cerrado.** Construida para Windows y Linux, x64 y arm64. Sin desplegar |
| 10 | Las reglas no se han probado en un gestor Wazuh real | Solo hay validación con un simulador | Ejecutar `wazuh-logtest` en un contenedor | **Cerrado.** 52 eventos correctos en un Wazuh 4.14.8 real |

## Errores encontrados al probar

- Las reglas 101114, 101116, 101118 y 101120 no disparaban en Wazuh. Agrupaban por `agent.id`, que no es un campo del
  evento. Un equipo que no recibe la política podía pasar sin alerta. Corregidas; Wazuh ya separa por agente.
- En Linux, un USB que el servicio no alcanza a ver pasaba sin aviso. Ahora genera 101128.

## Qué se probó

| Prueba | Cómo | No cubre |
|---|---|---|
| Windows | Agente real del paquete construido en Docker, sin privilegios | USB físico; instalación como administrador |
| Linux | Paquete instalado con systemd en un contenedor; unidades FAT y ext4 simuladas | USB físico; escritorio con montaje automático |
| Reglas | `wazuh-logtest` en un contenedor | Evento real que llega desde un equipo |
| Migración | PostgreSQL 18 temporal | Base de producción |
| Navegadores | Rama temporal del registro | Un navegador abierto contra un sitio real |

## Necesita a una persona

- Probar con un USB físico y con una instalación completa como administrador.
- Crear la clave, guardar la privada en la bóveda y comprobar que se recupera un archivo.
- Autorizar el despliegue y las reglas en el tenant de Exchange.
- Aceptar la matriz del corpus DLP. Es una decisión del SOC.
- Elegir qué sitios y aplicaciones se bloquean. La lista propuesta incluye Google Drive y Dropbox.
- Conseguir una Mac o un equipo de CI con macOS para el hueco 3.
- Decidir cómo se controlan las carpetas de red (hueco 7).
