# 33 · RabbitDLP: instalación de un clic

Estado: implementado en `codex/rabbitdlp-simple-installer` (PR #36). Sin desplegar. Producto 1.4.0.

## Qué cambia para quien administra

En **DLP de endpoints → Instalar RabbitDLP** hay una sola descarga, **Descargar RabbitDLP**. El
sistema del navegador queda preseleccionado y se puede elegir otro. Cada sistema tiene **un único
instalador** que lleva x64 y ARM64 e instala la versión nativa del equipo:
`RabbitDLP-Setup-windows.exe`, `RabbitDLP-Setup-macos.pkg` (Apple Silicon e Intel) y
`RabbitDLP-Setup-linux.run`. No hay que elegir arquitectura.

El instalador descargado ya viene autorizado. Quien lo abre en el equipo no escribe la URL de B89
ni una clave. Puede poner un alias opcional y confirma la instalación. Si el agente Wazuh ya está
inscrito y su administrador se detecta, en Windows no hay más pantallas: se pasa de la primera
página a la instalación.

Las descargas por arquitectura con clave de **Conectar un equipo** siguen disponibles en
**Otras descargas**, para despliegues manuales.

## Autorización

- Cada descarga emite una autorización de inscripción de un solo uso (32 bytes aleatorios en
  hexadecimal). Vence en 1, 8 o 24 h; por defecto, 8 h. La API solo guarda su SHA-256.
- La autorización viaja en el **nombre del archivo**, no dentro del binario, así que la firma del
  instalador no cambia:

  ```
  RabbitDLP-Setup_<host>[~<puerto>]_<64 hex>.<exe|pkg|run>
  ```

  Los navegadores renombran las copias repetidas como `… (1).exe`. Los tres instaladores lo
  aceptan. El contrato está en `apps/api/src/soc/dlp-provisioning.ts`, y el mismo patrón se
  repite en `rabbitdlp-setup.iss`, en el asistente de Linux y en el `postinstall` de macOS.
- **No es una credencial global.** Deja de servir al inscribir un equipo, al vencer o al
  cancelarla. Al inscribirse, el equipo recibe su propia credencial, revocable como hasta ahora.
- El instalador comprueba la autorización **sin consumirla** antes de tocar el equipo
  (`POST /api/dlp/agent/provisioning/check`). Si se usó, venció o se canceló, se detiene y no
  instala ni Wazuh, ni el motor, ni la tarea.
- Quien tenga el archivo puede conectar un equipo mientras la autorización siga vigente. La
  consola lo advierte al descargar y ofrece **cancela la autorización**, que usa
  `POST /api/dlp/enrollment-tokens/:id/cancel`.
- Despliegues silenciosos en Windows (Intune, GPO):
  `RabbitDLP-Setup-windows.exe /VERYSILENT /SERVER=https://host /PROVISION=<64 hex> [/ALIAS=…] [/WAZUHMANAGER=…]`.
  La autorización en la línea de órdenes es visible para otros administradores del equipo; usa
  vencimientos cortos.

| Ruta | Quién | Qué hace |
| --- | --- | --- |
| `POST /api/dlp/installers/:target/provisioned` | `dlp.configure`, CSRF e inicio de sesión reciente | Emite la autorización (`ttlHours` 1–24) y devuelve el instalador. Cabeceras: `X-Content-SHA256`, `X-RabbitDLP-Provisioning-Id`, `X-RabbitDLP-Provisioning-Expires-At`. Audita `dlp.installer.provisioned_download`. |
| `POST /api/dlp/agent/provisioning/check` | portador de la autorización | Responde `{ valid, expiresAt }` o 404. No la consume. |
| `POST /api/dlp/agent/enroll` | portador de la autorización | Ahora acepta `device` (ver abajo). Si el agente envía un `groupId`, se ignora. |

`:target` puede ser `windows`, `macos` o `linux` (el instalador único de cada sistema), o uno por
arquitectura: `windows-x64`, `windows-arm64`, `macos-x64`, `macos-arm64`, `linux-x64` o
`linux-arm64`. La API solo emite la autorización si el catálogo verificado acepta el instalador: su
SHA-256 debe coincidir con `release-manifest.json` (`bootstrappers`), y en un instalador único cada
carga útil debe ser el paquete aceptado de su arquitectura. Con
`B89_DLP_REQUIRE_SIGNED_INSTALLERS=1`, además debe estar firmado.

El servidor que se escribe en el nombre es `B89_DLP_CONTROL_PLANE_URL`, o la URL de la consola si
esa variable no existe. Tiene que ser un origen HTTPS sin ruta. Si no lo es, la API responde 503
y no emite nada.

## Solo el nombre del equipo y contención en zonas de salida (1.4.3)

**Quien instala solo escribe el nombre del equipo.** Todo lo demás llega con la autorización.

- `POST /api/dlp/agent/provisioning/check` devuelve, con una clave vigente, `wazuh: {manager,
  group, registrationPassword}`.
- Esos datos salen de `B89_DLP_WAZUH_MANAGER`, `B89_DLP_WAZUH_AGENT_GROUP` (por defecto `default`) y
  `B89_DLP_WAZUH_REGISTRATION_PASSWORD`.
- `deploy-host.sh` los escribe en `secrets/api.env` a partir de `/opt/b89/secrets/wazuh-authd.pass`.
  Sin contraseña no se ofrece nada y el instalador avisa.
- Windows: el asistente aprovisionado omite las páginas de Wazuh y de alcance.
  `install-windows-endpoint.ps1` usa los datos de la consola (`Use-RabbitDlpCloudWazuh`), o el
  administrador de un agente ya instalado.
- Linux y macOS: `install-unix-endpoint.sh` instala el agente Wazuh oficial si falta:
  - Linux: repositorio con firma GPG para apt, dnf, yum o zypper.
  - macOS: `.pkg` con la firma de Wazuh verificada por `pkgutil`.
  - Lo registra con `authd.pass` y espera a `client.keys`.
  - Si un paso posterior falla, lo desinstala.
- La versión del agente es 4.14.8, la misma que el administrador. Antes, Windows descargaba la
  4.14.11, y Wazuh rechaza agentes más nuevos que su administrador.

**Siempre todo el equipo.** No hay pregunta de alcance en ningún sistema:

- Una instalación nueva usa los discos locales fijos, con las exclusiones técnicas de siempre.
- Una reparación o actualización que estaba limitada a carpetas pasa también a todo el equipo.
  Conserva sus exclusiones y límites.
- `--watch-root` sigue disponible solo por línea de comandos, para administradores.

**Zonas de salida (`egressControl` de la política).** Se activa en «DLP de endpoints → Zonas de
salida» y está desactivada por defecto.

- **Qué vigila:**
  - Memorias y discos USB (unidades extraíbles en Windows; `/media`, `/run/media` y `/mnt` en Linux;
    `/Volumes` en macOS).
  - Carpetas sincronizadas con la nube: OneDrive, Dropbox, Google Drive, iCloud Drive, Box, y
    `~/Library/CloudStorage` en macOS.
- **Cuándo:** las zonas se recorren cada 30 s y, en Windows, también al conectar un USB.
- **Qué hace:** un archivo con hallazgo (credencial, dato sensible o huella) se retiene en la
  cuarentena local (`action: quarantine`) o solo se alerta (`alert`).
- **Qué informa:** el evento lleva `egress_zone`, `egress_action` (`quarantined`, `alerted`,
  `bypassed` o `failed`) y `file_owner`. Además lleva la ruta, la línea y el extracto enmascarado.
- **Alerta:** la regla 101132 (nivel 12, MITRE T1052.001 y T1567.002) la muestra en «Investigar» y
  en la ficha de la alerta, con la zona, la acción y el dueño.
- **Linux:** en modo de discos completos, el servicio puede escribir en `/home`, `/media`,
  `/run/media` y `/mnt` para poder mover el archivo.
- **Límite:** actúa en cuanto el archivo llega, normalmente antes de que termine la sincronización.
  Bloquear el copiar o pegar antes de que ocurra, o el portapapeles, exige un controlador de kernel y
  no está incluido. El control de USB de Windows (solo lectura o bloqueo) sigue disponible aparte.

## Instalación atómica y fin del ruido de escaneo (1.4.2)

**Windows: o se instala todo o no se instala nada.**

- El instalador PowerShell corre desde `{tmp}` en `PrepareToInstall`, antes de que Setup copie
  archivos o registre el desinstalador. Si falla, Setup termina con el motivo y no queda nada.
- El script revierte, como antes, la tarea, la configuración, `ossec.conf`, la release y los datos.
- Además desinstala el agente Wazuh si lo instaló en ese intento.
- Retira de la consola el equipo recién inscrito con `POST /api/dlp/agent/withdraw`, usando su
  propia credencial. El equipo queda revocado, se devuelve el cupo del instalador y la retirada solo
  vale en las 2 h siguientes a la inscripción.
- Se verificó con el asistente real bajo Wine, forzando el fallo con la definición de prueba
  `SimulateInstallFailure`: Setup terminó con error y no dejó ni la carpeta del programa ni el
  desinstalador.

**Archivos en uso o sin permiso.** En discos completos hay miles: Outlook, el registro del
usuario, archivos del sistema abiertos. Antes, cada uno generaba un evento `scan_error`, que acababa
en las alertas 101115 y 101116, a cientos.

- Ahora se cuentan en el resumen de cobertura con el motivo `locked`, sin evento por archivo.
- El SHA-256 se calcula con lectura compartida: `Get-FileHash` envolvía el bloqueo en
  `WriteErrorException`.
- La regla 101116 lleva `ignore="3600"`.

## Evidencia de los hallazgos e «Investigar» (1.4.2)

**Decisión del dueño (2026-12-14).** Sustituye a la regla anterior de no enviar rutas, nombres ni
coincidencias (docs/31, «sin rutas ni contenido»).

Cada evento `match` lleva ahora:

| Campo | Qué es |
| --- | --- |
| `file_path`, `file_name`, `file_directory`, `file_modified_at` | Dónde está el archivo y cuándo se modificó. |
| `match_count`, `match_pattern` | Cuántas coincidencias hubo y qué patrón de la regla saltó. |
| `match_line`, `match_offset` | Línea (si la coincidencia está en los primeros 8 MB) y posición en bytes. |
| `match_excerpt` | Extracto de la línea con la coincidencia **enmascarada** (`TOKEN=[ghp_••••••••••••AB] fin`). |

Las salvaguardas del extracto:

- En el contexto alrededor de la coincidencia también se ocultan los tokens de 16 o más
  caracteres alfanuméricos.
- El extracto se recorta a 220 caracteres.
- **Nunca se envía el archivo ni el dato en claro**, para que el SIEM, Teams y Bunny no se
  conviertan en otra copia de la fuga.
- Las copias exactas de documentos protegidos llevan la ruta y el nombre, pero no extracto.

El agente obtiene la coincidencia con `yr scan -s`.

**Consola · Investigar** (`/app/b89-dlp`, sección «Investigar»; ruta del plugin
`GET /api/b89_ops/dlp/investigate`):

- **Filtros** acotados, sin DSL del navegador: periodo (1 h a 30 días), equipo, tipo de dato,
  archivo (texto en el nombre o la ruta, sin distinguir mayúsculas), extensión, SHA-256 y carpeta.
- **Resumen:** indicadores, línea de tiempo y rankings de equipos, tipos de dato, carpetas y
  extensiones; un clic en un ranking filtra.
- **Tabla de resultados:** archivo, carpeta y extracto de cada hallazgo.
- **Panel de evidencia:** ruta copiable, línea y extracto, y pivotes: este archivo en todos los
  equipos, todo en este equipo, esta carpeta y este tipo de dato.
- **Evidencia en las alertas:** el panel de las alertas y la investigación genérica muestran el
  nombre, la ruta y el extracto, y la API los incluye en los datos que reciben Bunny y los avisos.

## Un instalador para varios equipos (1.4.1)

Cada descarga emite una **clave de instalación** (`dlp_provisioning_keys`) en lugar de una
autorización de un solo uso. Quien administra elige en la consola:

- **Equipos:** 1, 10, 50, 200 o 1000 (la API admite de 1 a 1000).
- **Vigencia:** 8 h, 1 día, 3 días o 7 días (como máximo 7 días).

El mismo archivo sirve para ese cupo. En cada equipo:

- `agent/enroll` consume un cupo y crea el equipo en una sola sentencia, así que dos
  instalaciones a la vez no pueden pasarse del cupo.
- El equipo recibe su propia credencial, revocable, y entra con la política base.

La consola lista los instaladores emitidos con su uso («3/50 equipos») y su estado (activo, cupo
completo, vencido o revocado), y permite revocarlos:

- `GET /api/dlp/provisioning-keys` devuelve la lista, sin el valor de la clave.
- `POST /api/dlp/provisioning-keys/:id/revoke` la revoca, con auditoría
  `dlp.installer.provisioning_key_revoked`. Revocar impide nuevas inscripciones; los equipos ya
  inscritos conservan su credencial.

Además:

- `agent/provisioning/check` devuelve `remaining`, el cupo que queda.
- Las claves de un solo uso de «Conectar un equipo» siguen funcionando igual.
- Migración: `20261214190000_dlp_provisioning_keys`.

**Reparación sin duplicados:** el asistente reconoce como el mismo equipo una URL guardada con barra
final o con otras mayúsculas.

## Identidad visual (B89)

**Consola.** La sección «Instalar RabbitDLP» (`dlp_install.tsx`) tiene:

- Una cabecera con la ilustración y el degradado de B89.
- Tres pasos numerados:
  1. El sistema, con su tamaño de descarga.
  2. El alcance: equipos y vigencia.
  3. Descargar.
- El resultado de la descarga y la lista de instaladores emitidos.

**Windows.** El asistente usa `WizardStyle=modern dark` y el arte por DPI generado con
`branding/make-installer-art.py` a partir de la marca de la consola:

- La bienvenida es la página del clic, con la ilustración, lo que va a pasar y el alias.
- Los textos de instalación y desinstalación son propios.
- El diagnóstico de Windows tiene tema oscuro, cabecera ilustrada, resumen de estado y tarjetas
  por comprobación.

**macOS y Linux.** El `.pkg` lleva el fondo de marca (claro y oscuro) y los diálogos de Linux usan
el icono B89.


- La consola envía `POST …/provisioned` con `delivery: 'link'` y recibe `{ provisioningId,
  expiresAt, filename, sha256, size, downloadPath }`.
- Después abre `downloadPath` (`GET /api/dlp/installers/downloads/<ticket>`) con un enlace nativo
  del mismo origen. El gestor de descargas del navegador empieza al instante y la API sirve el
  archivo en streaming desde disco (`createReadStream`, con `Content-Length`), sin cargarlo en la
  memoria de la página ni del proceso.
- El ticket es aleatorio (32 bytes), de un solo uso, ligado a la sesión que lo pidió, y vence en
  2 minutos. Vive en el proceso de la API, que es una sola réplica en el nodo.
- Las descargas por arquitectura (`GET /api/dlp/installers/:platform`) también se abren como
  enlace nativo y llegan en streaming.
- Un cliente que no envía `delivery` sigue recibiendo el archivo en la misma respuesta (también en
  streaming), por compatibilidad.

**S3 (pendiente de IAM).** Servir los instaladores desde S3 con URLs firmadas (redirección `302`
con `response-content-disposition` para conservar el nombre con la autorización) requiere que la
API tenga una identidad AWS. El nodo `i-042136f7d23a8ccf2` no tiene perfil de instancia, y
`SOC-PowerUser` no puede crear roles. Hace falta que un administrador de IAM cree un rol de
instancia con `s3:GetObject` sobre el bucket de instaladores; después basta con añadir la
redirección en `downloadTicket`.

## Política base y grupos

Un equipo inscrito con una autorización de descarga **siempre** entra sin grupo y recibe la
política base. Se refuerza en tres sitios: el código (`source: 'download'` sin `groupId`), la
restricción `dlp_endpoints_download_base_policy` y la API, que ignora cualquier grupo que envíe el
agente. Solo un administrador lo mueve de grupo después (`POST /api/dlp/groups/move`, docs/32).

La política base por defecto es de **solo detección**: cuarentena apagada y control USB apagado.
Cualquier control activo lo decide una política aprobada.

## Datos del equipo

El instalador declara, en `device`:

| Campo | Valores | Detección |
| --- | --- | --- |
| `displayName` | texto, 1–64 caracteres, sin controles ni `<>` (opcional) | Alias que escribe la persona. El `hostname` real se envía y se muestra igualmente. |
| `osFamily` | `windows`, `macos`, `linux`, `unknown` | Plataforma del instalador. |
| `osVersion` | `[A-Za-z0-9 ._()+-]{1,64}` (opcional) | `Win32_OperatingSystem.Version`, `/etc/os-release` o `sw_vers`. |
| `architecture` | `x64`, `arm64`, `x86`, `unknown` | Procesador nativo, no el del proceso emulado. |
| `chassisType` | `desktop`, `laptop`, `tablet`, `server`, `virtual`, `unknown` | Windows: `Win32_SystemEnclosure`, `PCSystemType`, fabricante y modelo. Linux: DMI (`/sys/class/dmi/id`). macOS: modelo y batería interna. Si no hay una señal concluyente, `unknown`. |

Los instaladores anteriores a esta versión no envían `device` y se siguen aceptando. Un `device`
que no cumple el contrato devuelve 422 y no consume la autorización. La consola muestra el alias,
el hostname real y una línea como «Windows 10.0.26100 · ARM64 · Portátil».

## Alcance de la inspección

| Modo | Qué revisa |
| --- | --- |
| `fixed-volumes` (por defecto en la instalación de un clic) | Volúmenes locales fijos. Windows: NTFS o ReFS que no sean extraíbles, USB/SD ni de red. Linux: sistemas de archivos de dispositivo de bloque no extraíbles. macOS: el disco de arranque. `approved_volumes` puede acotarlos. |
| `folders` (instalaciones anteriores y opción manual) | Solo las carpetas aprobadas. |

**Exclusiones explícitas** del modo `fixed-volumes`:

- **Windows:** `%SystemRoot%`, `Program Files`, `Program Files (x86)`, `ProgramData`,
  `$Recycle.Bin`, `System Volume Information`, `Recovery`, `Windows.old`, `pagefile.sys`,
  `hiberfil.sys` y `swapfile.sys`. También `Users\*\AppData`, `NTUSER.DAT*`, los perfiles
  `Default` y `All Users`, y `node_modules`, `__pycache__` y `.venv`.
- **Linux:** `/proc`, `/sys`, `/dev`, `/run`, `/boot`, `/usr`, `/etc`, `/var`, `/opt`, `/snap`,
  `/lib*`, `/bin`, `/sbin`, `/tmp`, `/media` y `/mnt`, más las cachés.
- **macOS:** `/System`, `/Library`, `/Applications`, `/private`, `/Volumes`, `~/Library` y las
  cachés.

En los dos modos se excluyen siempre los datos y la cuarentena del propio agente, y se pueden
añadir rutas con `exclude_paths`.

**Qué no se sigue ni se lee:**

- Uniones y enlaces simbólicos. En Windows, la etiqueta de reparse se lee con `FindFirstFileW`,
  porque `LinkType` de PowerShell 5.1 sale vacío en `DirectoryInfo`.
- Otro punto de montaje dentro de un volumen (en Unix).
- Marcadores de nube sin contenido local, porque leerlos forzaría la descarga (se cuentan como
  `offline`). Las carpetas de OneDrive sí se recorren.

**Límites de recursos** (`config.json`; entre paréntesis, los valores por defecto en volúmenes):

| Límite | Efecto |
| --- | --- |
| `max_file_bytes` (64 MB) | Los archivos más grandes se omiten como `tooLarge`. |
| `max_files_per_cycle` (50 000) | El ciclo se detiene al llegar al tope y lo marca `truncated`. El siguiente continúa: la caché salta lo ya visto. |
| `file_pause_ms` (5) | Pausa entre archivos examinados. |
| Prioridad | Windows: `BelowNormal`, que hereda `yr.exe`. Unix: `nice 10`. |
| Pasada completa | Cada 60 min. En Windows, además, el vigilante de cambios, que descarta en origen las rutas excluidas. |

**Cobertura.** El acuse (`scanSummary`) añade `scope { mode, volumes, exclusions,
directoriesExcluded, truncated }` y los motivos `tooLarge` y `offline`. Un ciclo truncado cuenta
como cobertura `partial` en la consola y como `degraded/cycle_limit` en el SIEM. Nunca se envían
rutas, nombres ni contenido de archivos: los eventos siguen llevando solo el hash, la extensión, el
tamaño y la regla.

**Linux con `fixed-volumes`.** El servicio solo tiene escritura en su propio directorio. La
detección funciona, pero una cuarentena aprobada informa el fallo en lugar de mover el archivo.
Para poner en cuarentena se usan carpetas aprobadas.

## Aviso de Teams «equipo conectado»

> Apagado desde 2026-12-29: a Teams solo llega P1 (`TEAMS_P1_ONLY`, [18](18-integraciones.md)).

- Se encola en el **primer contacto autenticado** con la credencial propia del equipo (latido,
  política o acuse), no al inscribirse. `recordFirstContact` fija `first_contact_at` y, en la
  misma sentencia, inserta la fila en `dlp_lifecycle_notices`. La clave primaria
  `(tenant, endpoint, kind)` deduplica entre réplicas.
- La migración rellena `first_contact_at` de los equipos ya inscritos, para que el despliegue no
  envíe un aviso por cada equipo existente.
- **No es una alerta del SIEM**: no pasa por el outbox del SOC, no crea casos ni cuenta en el
  triaje. La tarjeta dice «Aviso informativo: no es una alerta del SOC».
- Usa el canal de Teams ya configurado (`NotificationChannelRegistry`): la URL del webhook sigue
  cifrada en el servidor y respeta si el canal está desactivado.
- Contenido de la tarjeta: alias, hostname, sistema, arquitectura, tipo de equipo, versión del
  agente, política o grupo, origen de la instalación y hora del primer contacto. Nunca lleva
  credenciales, rutas, IP ni contenido.
- **Reintentos.** El despachador `DlpLifecycleNotifier` corre cada 30 s y además se activa con el
  primer contacto. Reclama los avisos con lease de 2 min y `SKIP LOCKED`, y solo puede cerrarlos
  quien tiene el lease de ese intento.
  - Un fallo transitorio, uno ambiguo o un canal sin configurar o desactivado se reintentan con
    espera exponencial: 30 s, 60 s… hasta 1 h, como máximo 12 intentos.
  - Un rechazo permanente del destino deja el aviso como `failed`.
  - Todos los intentos usan el mismo `client-request-id`, que Teams Workflows usa para no
    duplicar la tarjeta.
- La consola muestra el estado del aviso en cada equipo: enviado, pendiente con su número de
  reintento, o no entregado con el código del fallo.

## Instaladores

- **Windows** (`rabbitdlp-setup.iss`): un solo `RabbitDLP-Setup-windows.exe` con las cargas útiles
  x64 y ARM64 (`ArchitecturesAllowed=x64compatible or arm64`). En el equipo solo se extrae la
  nativa, y `install-windows-endpoint.ps1` vuelve a comprobar la arquitectura y el SHA-256.
  - Conserva la marca RabbitDLP/B89: icono, imágenes del asistente, editor y textos.
  - No pregunta la carpeta de instalación y no abre la consola al terminar.
  - Muestra el progreso en 7 pasos: verificar paquete, arquitectura y autorización; Wazuh; motor;
    inscripción con política base; telemetría; inicio; conectado.
  - **Reparar o actualizar** el mismo equipo (misma consola) conserva la conexión, el alcance, las
    exclusiones y los límites (`scopeMode: keep`), y no consume la autorización nueva.
  - Si la instalación falla, se revierte como antes: tarea, configuración, `ossec.conf`, release y
    datos.
  - La identidad de Wazuh se conserva: un agente ya inscrito no se vuelve a registrar.
- **Linux** (`RabbitDLP-Setup-linux.run`): lleva las dos cargas comprimidas, cada una con su
  SHA-256. El stub elige por `uname -m` (`x86_64` o `aarch64`), comprueba el SHA-256 y pasa su
  propio nombre al asistente.
  - Con autorización, el asistente solo pide un alias opcional y la confirmación. Sin ella,
    pregunta el alcance, la URL y la clave.
  - Si la comprobación previa o la inscripción fallan, `install-unix-endpoint.sh` deja el equipo
    como estaba.
- **macOS** (`RabbitDLP-Setup-macos.pkg`): un paquete para `x86_64,arm64`. Los scripts llevan
  `rabbitdlp-arm64/` y `rabbitdlp-x64/`, y `postinstall` elige con `hw.optional.arm64`, que es
  fiable también bajo Rosetta. Lee la autorización de `$PACKAGE_PATH` y sigue el mismo flujo.
- Los instaladores por arquitectura siguen disponibles en **Otras descargas**.

## Firma

`build-release-packages.py` llama a `RABBITDLP_SIGNING_HOOK authenticode FILE` también para cada
`.exe`, incluido el instalador único. Un instalador solo cuenta como firmado si el PE resultante
tiene tabla de certificados: si no, el build falla. Queda `signed` por instalador en
`release-manifest.json`.

`build-rabbitdlp-installer.ps1 -SignToolCommand '…'` firma localmente el instalador y su
desinstalador con la directiva `SignTool` de Inno Setup, y verifica `Get-AuthenticodeSignature`.

Este repositorio **no tiene una identidad de firma**: los artefactos de esta rama están sin firmar
(`signed: false`). Hay que configurarla antes de activar `B89_DLP_REQUIRE_SIGNED_INSTALLERS=1`.

## Base de datos

Migración `20261214120000_dlp_endpoint_provisioning`:

- Columnas nuevas en `dlp_endpoints`: `display_name`, `os_family`, `os_version`, `architecture`,
  `chassis_type`, `enrollment_source` y `first_contact_at`, con sus restricciones.
- Relleno de `first_contact_at` en los equipos ya inscritos.
- Tabla `dlp_lifecycle_notices`.
- Se verifica con `node scripts/dlp/verify-provisioning-pglite.mjs` (PostgreSQL 17 en PGlite).
- **Reversión:** la API anterior ignora las columnas nuevas y la tabla. Las columnas son nulas o
  tienen valor por defecto, así que no hace falta revertir la migración para volver a la versión
  anterior.

## 1.4.4: nada que escribir, código de desinstalación, Ctrl+C y alertas con la acción de la persona

**Ninguna pregunta al instalar.**
- La consola graba la autorización **dentro** del instalador al descargarlo: `\0RABBITDLP-PROVISION=<nombre aprovisionado>\0`, rellena a 8 bytes (`apps/api/src/soc/dlp-installer-tag.ts`).
  - En el `.exe`, si está firmado, la marca va dentro de la tabla de certificados, con la entrada de seguridad del PE y el `dwLength` agrandados. Es la técnica de etiquetado de Chrome/Omaha: la firma Authenticode sigue válida.
  - Sin firma, la marca va al final del archivo. Comprobado con Wine: el cargador de Inno acepta el `.exe` etiquetado.
  - En el `.run` de Linux va al final; el paquete se lee por `OFFSET`/`SIZE`.
  - El `.pkg` de macOS sigue solo con el nombre hasta verificar en un Mac que el Instalador acepta un xar con bytes añadidos. El `postinstall` ya lee la marca.
- Ya no hay modo manual: un instalador sin autorización (ni grabada, ni en el nombre, ni `/PROVISION=`) solo explica cómo descargar el correcto, salvo que repare un equipo ya conectado.
- El asistente de Windows no tiene páginas de Wazuh.
  - El administrador, el grupo y la contraseña de registro llegan siempre de la consola. Al reparar se consulta la autorización sin consumirla (`provisioningCheckToken`).
  - Un agente Wazuh que apunta a otro administrador se reapunta a B89 y se vuelve a registrar. Si falla, se restaura tal como estaba.

**El desinstalador quita también el agente Wazuh.**
- En Windows, el MSI por su código de producto y luego `ossec-agent`; `-KeepWazuh` lo conserva.
- En Linux y macOS, el paquete del sistema; `RABBITDLP_KEEP_WAZUH=1` lo conserva.
- En el administrador el agente queda desconectado hasta que se borre allí.

**Código de desinstalación.**
- Al revocar un equipo la consola muestra una vez un código `XXXX-XXXX-XXXX`, sin caracteres ambiguos.
- Vale 30 días y un solo uso, y se bloquea tras 10 intentos. Solo se guarda su SHA-256.
- El desinstalador lo pide en una ventana con la marca B89 (o con `/UNINSTALLCODE=` en modo silencioso). La consola lo valida en `POST /api/dlp/agent/uninstall` y lo audita.
- «Nuevo código de desinstalación» lo vuelve a emitir.

**Documentos protegidos con nombre.**
- La política guarda `fingerprintNames` (huella → nombre del archivo). La consola lista nombre y huella corta, con «Quitar» por documento.
- Las alertas de copia exacta llevan `fingerprint_name`.

**Copiar y pegar (zona `clipboard`, Windows ≥ 1.4.4).**
- La tarea «RabbitDLP Portapapeles» (grupo Usuarios, al iniciar sesión y cada 5 minutos) corre `rabbitdlp-clipboard-guard.ps1` en la sesión de cada persona.
  - Detecta credenciales en el texto copiado y archivos copiados con hallazgo o protegidos.
  - Vacía el portapapeles y avisa a la persona.
- El agente le publica `%ProgramData%\B89\RabbitDLP\Guard\state.json` sin rutas ni nombres en claro, solo huellas.
- El aviso llega por una bandeja donde los usuarios solo pueden crear archivos. El agente toma como autor al dueño NTFS del aviso.
- A Linux, macOS y Windows anteriores la API no les envía `clipboard`. Los agentes Python ignoran una zona desconocida en vez de rechazar la política.

**Alertas con la acción de la persona.**
- La regla 101132 dice «$(user_name) $(user_action_text) en $(endpoint) [$(yara_rule_id)]». Por ejemplo: «B89\ana copió «clientes.xlsx» (E:\clientes.xlsx) a la memoria USB E:».
- Campos: `user_action` (`copy_to_usb`, `sync_to_cloud`, `clipboard_copy_text`, `clipboard_copy_file`), `user_action_text`, `user_name`, `process_name`.
- MITRE T1115 añadido.

## Pendiente: no se puede acreditar desde aquí

- Instalación real en equipos piloto autorizados: Windows x64 y ARM64 con y sin Wazuh, macOS y
  Linux, más la entrega real en Teams. No se ejecutó: este trabajo no instaló nada en equipos ni
  desplegó nada.
- La firma Authenticode con una identidad de B89.
