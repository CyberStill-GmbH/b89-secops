# RabbitDLP (motor Ferrispector) en Windows, macOS y Linux

RabbitDLP es el producto de endpoints de B89; Ferrispector es su motor local YARA-X. Inspecciona únicamente las carpetas `WatchRoot` aprobadas en la instalación y envía eventos JSONL a un agente Wazuh existente. La política puede poner en cuarentena copias exactas de huellas SHA-256 aprobadas. Las coincidencias de contenido YARA siguen siendo alertas para reducir falsos positivos.

## Política y datos

El paquete usa la política `policy/starter-credentials.yar`: seis detectores de credenciales activos por defecto y cinco reglas avanzadas optativas. DNI/RUC requieren aprobación de privacidad; las reglas avanzadas pueden elevar falsos positivos. `policy/fingerprints.sha256` es un catálogo inicialmente vacío con una huella SHA-256 aprobada por línea. El administrador gestiona reglas activas y fingerprints desde **DLP de endpoints** en la consola. Desde la versión 1.3.1 los cambios del servidor se consultan cada 5 segundos: con la revisión ya confirmada, la API responde «sin cambios» sin reenviar el catálogo, y cada 30 segundos el agente pide la política completa (que trae también el permiso temporal y la oferta de actualización). Esa consulta es también el latido: sin ella durante 2 minutos, el equipo aparece «Sin conexión». El endpoint informa la revisión como aplicada solo después de confirmar el acuse. La regla optativa de ocho dígitos llega en `extendedEnabledRuleIds` y el agente la confirma en `extendedAppliedRuleIds`.

## Motores y reglas validadas (1.5.2)

Desde 1.5.2 (sincronizado con Ferrispector `e9e36907`) el contrato de paquete acepta dos motores:
YARA-X CLI 1.24.0 (el que descarga el Dockerfile de la API) y Ferrispector CLI 1.24.0-b89.1 (el
`yr` compilado del fork, con el módulo `dlp`, vía `RABBITDLP_ENGINE_DIR`). `policy/validated-identifiers.yar`
(tarjeta con Luhn, RUC con dígito verificador, ID de clave AWS) solo se compila con Ferrispector CLI;
el manifiesto registra `policySources` y `compiledRuleIds`. Si la consola activa una regla que el
paquete no compiló, el agente no la escanea, sigue con el resto de la política y la informa en
`unavailableRuleIds` del acuse. Con Ferrispector `main` `f9c757cf` los agentes calculan la huella
`text-v1` (`rabbitdlp-protect fingerprint --in`) solo si la política trae `fingerprintsTextV1`; la API de B89
no lo envía, así que no se ejecuta. `exact_data_match/`, `shingle/`, `ocr/` (Tesseract, `--enable`),
`update_channels.py` y `deployment/` (MSI, deb/rpm, Jamf) son herramientas con pruebas, apagadas y fuera del
agente y de los paquetes. El complemento de Outlook, el minifiltro de Windows y el agente Rust unificado de
Ferrispector no se copian.

## Instalación de un clic (1.4.0)

En **DLP de endpoints → Instalar RabbitDLP**, **Descargar RabbitDLP** entrega un instalador ya
autorizado. Para Windows es un único `.exe` que sirve para x64 y ARM64. La autorización es de un
solo uso, vence en 1–24 h y viaja en el nombre del archivo
(`RabbitDLP-Setup_<host>_<64 hex>.exe|pkg|run`), así que la firma no cambia. El equipo entra con
la política base, en modo detección, y revisa los volúmenes locales fijos con exclusiones
explícitas y límites de recursos. Al primer contacto se envía a Teams el aviso «equipo conectado»,
que no es una alerta del SOC. Contrato completo:
[docs/33](../../../../docs/33-rabbitdlp-instalacion-un-clic.md).

## Conectar un equipo desde la consola

En **DLP de endpoints → Conectar un equipo**: (1) crea la clave (un solo uso, vence en 30 minutos); (2) elige el sistema, descarga su instalador y ábrelo con doble clic; el asistente pide las carpetas aprobadas y, cuando lo indique, pega la URL de la consola y la clave que muestra la pantalla; (3) la consola detecta sola cuándo el equipo se conecta. «Cancelar y anular la clave» invalida una clave sin usar.

## Instaladores con asistente

Desde RabbitDLP 1.3.0, los equipos inscritos comprueban aproximadamente cada minuto si la API publicó una versión estable superior para su sistema y arquitectura. Windows usa la tarea `RabbitDLP Update`, Linux usa `b89-rabbitdlp-update.timer` y macOS usa `io.b89.rabbitdlp.update`. La comprobación funciona con la consola cerrada. Un equipo desconectado vuelve a intentarlo al recuperar la conexión.

Para publicar una actualización, incrementa la versión del producto y despliega la API con el catálogo y los paquetes de esa release. El equipo descarga el ZIP desde el origen HTTPS de su inscripción, contrasta su SHA-256 con el catálogo y ejecuta la actualización conservando la inscripción y las carpetas vigiladas. El catálogo se autentica mediante HTTPS. La versión instalada aparece en **DLP → Equipos** cuando el agente vuelve a comunicarse. Para incorporar equipos con versiones anteriores a 1.3.0, distribuye una vez el paquete con el actualizador mediante la herramienta corporativa de gestión de equipos.

La consola descarga siempre un instalador gráfico, nunca un ZIP ni un comando:

| Sistema | Archivo | Asistente |
| --- | --- | --- |
| Windows x64/ARM64 | `RabbitDLP-Setup-windows-<arq>.exe` | Asistente Inno Setup (`rabbitdlp-setup.iss`): Wazuh, carpetas, URL y clave, progreso por etapas, desinstalador en **Aplicaciones instaladas**. |
| macOS Intel/Apple Silicon | `RabbitDLP-Setup-macos-<arq>.pkg` | Instalador de macOS (bienvenida, léeme, licencia, resumen). Al final, `installers/macos/postinstall` pide carpetas (`choose folder`), URL y clave con diálogos nativos. |
| Linux x64/ARM64 | `RabbitDLP-Setup-linux-<arq>.run` | Asistente `installers/unix/rabbitdlp-setup-wizard.sh` con zenity (GNOME) o kdialog (KDE); en una terminal, whiptail o preguntas de texto. Eleva con pkexec o sudo. |

Los tres se construyen con `rabbitdlp_installers.py` a partir del ZIP que ya superó el contrato del paquete, y quedan registrados en `release-manifest.json` (`packages[].installer`: archivo, SHA-256, tamaño y el SHA-256 del ZIP que llevan dentro). El `.run` comprueba el SHA-256 de su contenido y la arquitectura antes de abrir el asistente. El `.pkg` no instala archivos por sí mismo (paquete sin payload): el paquete del endpoint viaja en sus scripts y lo instala `install-unix-endpoint.sh`.

Si RabbitDLP ya está instalado, los tres **actualizan** sin pedir clave y conservan carpetas, inscripción, eventos y cuarentena (Windows: deja la clave vacía; macOS y Linux: `install-unix-endpoint.sh upgrade`). La clave llega al paso con privilegios por la entrada estándar y se guarda en un archivo de root `0600` que el agente lee una vez y borra (`--enrollment-token-file`); nunca va en la línea de órdenes.

La imagen de la API compila los `.exe` con Inno Setup bajo Wine (etapa `rabbitdlp` de `apps/api/Dockerfile`, imagen fijada por digest) y falla si falta algún instalador (`RABBITDLP_REQUIRE_INSTALLERS=1`). En local:

```sh
# macOS y Linux (.pkg y .run) en cualquier sistema con Python 3; Windows (.exe) si hay Inno Setup.
RABBITDLP_ISCC='/ruta/ISCC.exe' python3 build-release-packages.py ./salida
```

Ningún instalador está firmado todavía con identidad de B89: Windows muestra «editor desconocido», macOS exige clic derecho → Abrir (sin firma de Developer ID ni notarización) y Linux pide marcar el archivo como ejecutable. El instalador Windows respeta la política de ejecución configurada; si la organización exige `AllSigned`, se necesita el paquete firmado por B89. Los registros de instalación quedan en `C:\ProgramData\B89\RabbitDLP\Logs`, `/Library/Logs/B89/rabbitdlp-setup.log` y `/var/log/b89-rabbitdlp-setup.log`.

Cada evento reporta el ID de regla, hostname, SHA-256 del archivo, extensión, tamaño, hora y hash de política. No incluye rutas ni contenido. Los registros locales de cuarentena conservan la ruta original y los permisos solo bajo SYSTEM y Administradores; la ruta no se envía al SIEM. El token de inscripción no se escribe en eventos, logs de servicio ni argumentos de proceso. Se solicita de forma oculta y se usa una sola vez. El servidor devuelve endpointCredential, una credencial exclusiva del equipo, y solo esta credencial se guarda en config.json con permisos de administrador.

## Crear paquetes para macOS o Linux

Ejecuta el builder en un equipo macOS o Linux con `curl`, `tar`, `python3`, `zip` y `shasum` o `sha256sum`. Los activos YARA-X v1.24.0 se descargan del [release oficial](https://github.com/VirusTotal/yara-x/releases/tag/v1.24.0); el builder rechaza cualquier SHA-256 que no coincida con el pin de esa plataforma y arquitectura.

```sh
./build-unix-package.sh arm64 ./RabbitDLP-macos-arm64.zip
./build-unix-package.sh x64 ./RabbitDLP-linux-x64.zip
```

El builder selecciona la plataforma donde se ejecuta. Para una compilación macOS ARM64, por ejemplo, usa `arm64`; para Linux x64, ejecuta el builder en Linux y usa `x64`. No construye paquetes cruzados.

Para Windows, compila un instalador gráfico de RabbitDLP con Inno Setup 6.4 o posterior. El instalador integra el paquete, pide elevación de administrador, presenta un asistente para Wazuh, las carpetas aprobadas y el token de B89, muestra el progreso por etapas, y registra un desinstalador en **Aplicaciones instaladas** y el menú Inicio. Si Wazuh aún no está instalado, el asistente solicita su contraseña de registro; esa contraseña y el token DLP no se pasan como argumentos ni se incluyen en el registro del instalador. El grupo inicial es default; cualquier grupo personalizado elegido debe existir previamente en Wazuh. La URL solicitada es la URL base HTTPS de la consola B89, sin una ruta de pantalla ni /api/dlp/agent/enroll; el instalador agrega la ruta de API de inscripción.

Si la instalación falla, el asistente muestra la etapa y el error concreto. RabbitDLP guarda el diagnóstico en C:\ProgramData\B89\RabbitDLP\Logs\install-last-error.txt; si el fallo ocurrió al instalar Wazuh, también guarda el registro MSI detallado en wazuh-agent-install.log. Ambos archivos quedan limitados a SYSTEM y Administradores. El instalador verifica que Wazuh haya registrado al agente antes de intentar la inscripción DLP; para un administrador público, el equipo debe poder alcanzar TCP 1515 para el registro y TCP 1514 para el tráfico del agente.

En Windows, se permiten como raíz aprobada las carpetas de Microsoft Cloud Files seleccionadas explícitamente, como Documentos dentro de OneDrive. No se siguen enlaces simbólicos o junctions genéricos ni se inspeccionan archivos con puntos de reanálisis, por lo que RabbitDLP no fuerza la descarga de archivos solo en la nube.

```powershell
.\build-rabbitdlp-installer.ps1 -Architecture x64
```

El resultado es `dist/rabbitdlp/RabbitDLP-Setup-Windows-x64-1.3.0.exe` y un `.sha256` externo. La arquitectura `arm64` también está disponible. Verifica y distribuye el hash por un canal aprobado separado del instalador.

RabbitDLP queda bajo `C:\Program Files\B89\RabbitDLP`; los datos y la credencial protegida del agente conservan la ruta compatible `C:\ProgramData\B89\Ferrispector`. La tarea programada se ejecuta como `SYSTEM` para leer únicamente las carpetas escogidas. Al desinstalar, se detiene la tarea, se quita la sección marcada de `ossec.conf`, se revierte solo la política USB local que RabbitDLP pueda verificar como propia y se eliminan la configuración, la credencial y los eventos locales. Si hay elementos en cuarentena, se preservan y se deja una herramienta de restauración en `C:\ProgramData\B89\RabbitDLP\restore-quarantined-file.ps1`; el agente Wazuh y las carpetas vigiladas permanecen. El endpoint remoto debe revocarse desde DLP de endpoints.

Para listar o restaurar archivos desde una consola PowerShell elevada:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\ProgramData\B89\RabbitDLP\restore-quarantined-file.ps1' -List
powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\ProgramData\B89\RabbitDLP\restore-quarantined-file.ps1' -Id <id-de-cuarentena>
```

La restauración verifica el SHA-256 y nunca sobrescribe la ruta original si ya existe otro archivo.

Los ejecutables se construyen sin certificado de firma de B89; Windows puede mostrar un aviso de editor desconocido hasta que se incorporen firma de código y certificado corporativo.

Antes de distribuirlo comercialmente, compila con la licencia comercial de Inno Setup que corresponda al equipo de desarrollo.

## Instalar en macOS o Linux

Requisitos: macOS o Linux x64/ARM64, Python 3, un agente Wazuh ya instalado y conectado, y privilegios de administrador. Lo habitual es abrir el `.pkg` o el `.run` descargado de la consola (ver [Instaladores con asistente](#instaladores-con-asistente)). Para despliegues desatendidos, extrae el ZIP verificado y ejecuta el instalador con la ruta o rutas concretas aprobadas:

```sh
sudo ./install-unix-endpoint.sh install \
  --watch-root /Users/investigacion/proyecto \
  --control-plane-url https://dev.security.b89.io
```

Repite `--watch-root` si hay más de una carpeta aprobada. La URL del control plane es opcional: sin ella, se usa la política local incluida y no hay cambios remotos. Con URL, el instalador pide el token de inscripción en una entrada oculta. No pegues el token como argumento de terminal. `sudo ./install-unix-endpoint.sh upgrade` sustituye motor, reglas y agente de una instalación existente sin tocar su configuración ni su inscripción.

El instalador no cambia el manager ni las credenciales de un agente Wazuh existente. En una instalación aprovisionada que incluye el alta de Wazuh, comprueba antes de modificar el equipo la conexión TCP directa al manager por los puertos 1515 (registro) y 1514 (eventos); el paquete solo se instala si la conectividad responde. El instalador agrega una entrada marcada a `ossec.conf` para que Wazuh lea `/var/lib/b89/ferrispector/events.jsonl` como JSON y respalda el archivo antes de editarlo. Un fallo intenta restaurar el release, la unidad y la configuración, y elimina solo el repositorio/clave que creó RabbitDLP si Wazuh no quedó instalado; si el rollback no puede completarse, conserva el respaldo con ruta en el error.

La prevalidación de plataforma requiere macOS 12 o posterior y Linux con `systemd` activo, `/etc/os-release` y arquitectura x64/ARM64. Linux aún no publica una matriz cerrada de distribuciones y versiones por gestor de paquetes, por lo que esta comprobación no equivale a certificar cualquier distro.

### macOS administrado (TCC, extensiones y Gatekeeper)

El `.pkg` 1.5.2 generado por el repositorio no lleva firma Developer ID ni ticket de notarización de B89. Gatekeeper o la política MDM pueden rechazarlo; no desactives Gatekeeper para continuar. El instalador valida los paquetes del agente Wazuh contra la firma de distribución Apple y el Team ID `KLZK8P68R5`. Apple documenta firma Developer ID Installer y notarización para distribución externa ([notarización de software macOS](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)).

El instalador tampoco instala una extensión de Endpoint Security ni aplica perfiles MDM de privacidad. El acceso a carpetas protegidas por TCC/Full Disk Access y la aprobación de extensiones deben prepararse en MDM con la identidad de firma y los identificadores de bundle aprobados por B89. La instalación manual de RabbitDLP no concede esos permisos por sí sola. Mientras no exista ese paquete firmado y su perfil MDM, no se debe considerar validada la cobertura de esos datos.

El servicio corre como `root` porque necesita permisos para leer las carpetas autorizadas:

- macOS: `launchd`, plist `/Library/LaunchDaemons/io.b89.ferrispector.plist`.
- Linux: `systemd`, unidad `b89-ferrispector.service`.

La instalación guarda programa y reglas bajo `/opt/b89/ferrispector`, y configuración, credencial de endpoint, estado local y eventos bajo `/var/lib/b89/ferrispector`. El script omite enlaces simbólicos y no sigue directorios enlazados. No vigila el disco entero: solo recorre `WatchRoot`.

La lectura se realiza por sondeo, cada 30 segundos. Por eso un cambio de archivo puede tardar hasta 30 segundos en detectarse; no es una notificación instantánea del sistema operativo. En el primer arranque se concilian los archivos de las rutas seleccionadas.


## Cifrado al salir en un USB (Linux, desde 1.5.0)

Se activa desde la consola, igual que en Windows. El servicio usa `fanotify` para revisar cada archivo que termina de escribirse en una unidad extraíble (`/media`, `/run/media` o cualquier disco del bus USB). Si es sensible, lo reemplaza por su versión cifrada `.rabbit`, con el mismo dueño y permisos. No toca lo que la unidad ya traía. Las carpetas de salida de la política solo se aplican en Windows. macOS todavía no cifra: informa `MACOS_UNSUPPORTED`.

Para incluir el módulo al construir un paquete suelto, pasa el binario como tercer argumento: `build-unix-package.sh x64 salida.zip protect/target/release/rabbitdlp-protect`.

## Rotación, migración y CLI interna

La inscripción invalida el token de instalación y devuelve una credencial nueva solo una vez. El servidor persiste únicamente su SHA-256 y exige esa credencial para policy y ack. Windows, macOS y Linux usan configuración v2; la configuración v1 con agent_token es incompatible.

Después de aplicar la migración, los endpoints previos quedan en versión 0 y ya no sincronizan políticas. Para volver a conectarlos, revoca el endpoint antiguo en DLP de endpoints, crea un token nuevo y reinstala RabbitDLP con las mismas rutas WatchRoot aprobadas. En macOS o Linux, ejecuta primero install-unix-endpoint.sh remove y luego install-unix-endpoint.sh install con las rutas aprobadas y el control plane. La eliminación local no revoca el endpoint remoto. En Windows, vuelve a ejecutar el instalador. No reutilices el token anterior.

La CLI interna del servicio no es un instalador: en Unix el servicio ejecuta ferrispector.py run --config <ruta>; en Windows la tarea programada ejecuta ferrispector.ps1 -Mode Watch -ConfigPath <ruta>. La operación enroll de Unix pide el token con entrada oculta y no acepta un argumento --token. No pases secretos como argumentos de proceso. Si el servidor completó el enrolamiento pero falló el guardado local, revoca el endpoint huérfano y solicita un token nuevo.
El agente registra fallas puntuales de latido con la regla informativa 101117. Diez fallas del mismo agente en diez minutos activan 101118 y generan una alerta sostenida en la consola. Las reglas 101113/115/117 son diagnósticas; 101114/116/118 son las condiciones sostenidas para atención.

## Huella del secreto (desde 1.5.1)

Cada hallazgo YARA (`event_type: match`) lleva, además de la ruta, el nombre del archivo y el extracto enmascarado, la huella de cada valor encontrado: `secret_fingerprint` (la del primer valor), `secret_fingerprints` (hasta 16 huellas distintas separadas por comas, en orden de aparición) y `secret_count` (cuántos valores distintos encontró esa regla en el archivo). La huella es HMAC-SHA256, truncada a 32 caracteres hex, del valor normalizado (sin caracteres de control, espacios colapsados y sin comillas alrededor), con una clave aleatoria propia de la instalación guardada en `secret-fingerprint.key` junto a `state.json` (carpeta de datos privada; se conserva en actualizaciones y solo se regenera si falta o está dañada). El mismo secreto en otro archivo del equipo da la misma huella, y B89 la usa para avisar una sola vez por secreto y equipo. Fuera del equipo no es reversible: un DNI no se puede recuperar probando valores. Ni la clave ni el valor en claro se emiten nunca. Las copias exactas (`B89_DLP_EXACT_FILE_FINGERPRINT`) y la segunda pasada sobre documentos no llevan huella de secreto. Pruebas: `python -m pytest -q infra/wazuh/endpoint/tests/test_ferrispector_secret_fingerprint.py` y `infra/wazuh/endpoint/tests/test-ferrispector-evidence.ps1`.

## Telemetría de escaneo y límites locales

Al final de cada ciclo, Ferrispector resume el escaneo con contadores agregados (`event_type: scan_summary`). En Unix el ciclo es cada recorrido de 30 segundos y en Windows cada pasada completa de reconciliación. El resumen incluye inicio, fin y duración, carpetas configuradas e inaccesibles, subcarpetas ilegibles, archivos revisados, omitidos por motivo (`skipped_symlink`, `skipped_reparse_point`, `skipped_not_regular`, `skipped_policy_not_ready`, `skipped_vanished`), fallidos, aciertos de caché, revisión de política usada y estado del almacenamiento. Nunca incluye rutas, nombres de archivo ni contenido. Se escribe en el SIEM al iniciar, tras un cambio de política o de estado y como mínimo cada hora (`scan_summary_interval_minutes`). La consola recibe el último ciclo en el acuse de política y lo muestra como `lastScan`.

Reglas: 101123 (resumen), 101124 (cobertura degradada según los umbrales `coverage_*` del agente) y 101125 (`storage_health` degradado: disco bajo, cuarentena llena, rotación o escritura fallidas).

`events.jsonl` rota por renombrado al llegar a `events_max_bytes` (10 MiB) y conserva `events_max_files` archivos (5). `diagnostics.log` rota igual (2 MiB, 3 archivos). La cuarentena tiene un tope de `quarantine_max_bytes` (1 GiB) y exige `min_free_bytes` (512 MiB) libres. Si no hay espacio, la acción se rechaza con `QUARANTINE_SPACE_LIMIT` y se informa. La evidencia en cuarentena nunca se borra automáticamente. Todas estas claves son opcionales en `config.json`. Pruebas locales: `python infra/wazuh/endpoint/tests/test_ferrispector_telemetry.py` y `infra/wazuh/endpoint/tests/test-ferrispector-telemetry.ps1`.

## Desinstalar RabbitDLP

```sh
sudo ./install-unix-endpoint.sh remove
```

Esto detiene y quita el servicio, elimina la sección local de RabbitDLP de `ossec.conf`, sus archivos y la credencial local. Si existe cuarentena, preserva únicamente esos archivos y una utilidad de restauración sin credenciales. Lista y restaura con privilegios de administrador usando los comandos que muestra el desinstalador. Conserva Wazuh y las carpetas vigiladas. La copia de respaldo `ossec.conf.b89-backup` queda disponible junto al archivo de configuración. Revoca también la credencial remota desde la interfaz; remove solo limpia este equipo.

Wazuh se conserva por defecto porque puede ser compartido con otros controles del SOC. Para retirar también el agente Wazuh y el repositorio Wazuh que RabbitDLP haya creado, usa esta opción explícita:

```sh
sudo env RABBITDLP_REMOVE_WAZUH=1 ./install-unix-endpoint.sh remove
```

Si la desinstalación conservó la cuarentena, puedes listarla y restaurar un archivo desde una terminal con permisos de administrador:

```sh
sudo python3 /var/lib/b89/ferrispector/quarantine-restore.py list \
  --config /var/lib/b89/ferrispector/quarantine-restore-config.json
sudo python3 /var/lib/b89/ferrispector/quarantine-restore.py restore \
  --config /var/lib/b89/ferrispector/quarantine-restore-config.json \
  --id ID_DE_CUARENTENA
```

En Windows, desinstala desde **Aplicaciones instaladas** o desde el menú Inicio. La desinstalación local no revoca el endpoint remoto; revócalo también desde DLP de endpoints.

## Permisos, firma y límites

El acceso administrativo se limita al instalador y al servicio local. Los procesos de análisis leen los archivos de las rutas autorizadas y guardan temporalmente metadatos de ruta localmente para no volver a escanear archivos sin cambios; esos metadatos no se incluyen en los eventos enviados. El catálogo fingerprint contiene hashes sin rutas ni nombres.

El SHA-256 del activo comprueba que el archivo descargado coincide con el valor fijado. Esto no equivale a una firma de B89 ni garantiza la procedencia del ZIP final si el hash del paquete no se valida por separado. YARA-X es software de terceros; se incluye su aviso BSD-3-Clause en `THIRD-PARTY-NOTICES.txt`. No se incluyen certificados de firma B89, notarización de macOS ni firma de paquetes. Aplica el control de Gatekeeper y la política de ejecución de tu organización.

El bloqueo USB de Windows usa las reglas locales de Device Control de Microsoft Defender y los SIDs de usuarios/grupos que gestiona el SOC. Requiere Microsoft Defender for Endpoint Plan 1/2 o Defender for Business y una política sin conflicto con Intune o GPO. RabbitDLP detecta esos conflictos y comunica el estado real al SOC. Consulta [configuración de Device Control](https://learn.microsoft.com/en-us/defender-endpoint/device-control-configure) y [requisitos de licencia](https://learn.microsoft.com/en-us/defender-endpoint/device-control-faq).

YARA-X detecta patrones visibles en archivos leídos; no bloquea exfiltración de red, correo, carga web, impresión ni portapapeles. Las huellas exactas no detectan documentos modificados. La cuarentena automática solo se ofrece para una huella SHA-256 exacta cargada por el SOC; una alerta de contenido no mueve el archivo. La acción requiere habilitarse en la política de B89 y puede restaurarse con privilegios de administrador.

## Canales de prevención sincronizados de Ferrispector (c38ac2dd)

Vienen en el paquete, pero ninguno se activa solo; el agente sigue funcionando igual hasta que se habiliten.

| Archivo | Canal | Reglas Wazuh |
|---|---|---|
| `linux_prewrite.py` | Linux: fanotify (`FAN_OPEN_PERM`) y USBGuard; modo `audit` por defecto, `block` u `off` | 102203–102205 |
| `macos_prewrite.py`, `macos_es/` | macOS: Endpoint Security AUTH; sin el entitlement de Apple solo detecta y, en `block`, cifra al salir | 102206–102209 |
| `smb_session.py`, `smb-channel.json` | Unidades SMB mapeadas en la sesión del usuario | 102210–102213 |
| `managed_exceptions.py` | Excepciones administradas firmadas, verificadas sin conexión | 102214–102217 |
| `protect/` (`keys.rs`) | Rotación de llaves age con control dual y superposición de destinatarios | 102218–102221 |

El navegador (102200–102202) y la pasarela ICAP/milter de Postfix (102222–102225) no se instalan en los equipos:
sus componentes viven en el repositorio de Ferrispector (`dlp/browser`, `dlp/integrations/unmanaged`). B89 solo
carga sus reglas para recibir esos eventos cuando se desplieguen. El DLP usa los rangos 101110–101139 y 102200–102249
(`detections/catalog.yaml`).
