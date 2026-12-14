#!/bin/sh
# Asistente de instalación de RabbitDLP para Linux (lo lanza el instalador .run).
#
# Corre como la persona que abrió el instalador y solo pide datos. Con la descarga de un clic
# (docs/33) el nombre del archivo trae el servidor y una autorización de un solo uso
# (RabbitDLP-Setup_<servidor>[~puerto]_<64 hex>.run): el asistente solo confirma y, si se quiere,
# pide un alias. Sin ella pide el alcance (volúmenes fijos o carpetas), la URL y la clave. La parte que modifica el equipo
# (rabbitdlp-setup-root.sh) se eleva con pkexec (diálogo gráfico de contraseña) o sudo, y recibe
# la clave por la entrada estándar: nunca en la línea de órdenes ni en un archivo del usuario.
#
# Interfaz: zenity (GNOME y similares), kdialog (KDE), whiptail/dialog en terminal o preguntas
# de texto, en ese orden. RABBITDLP_UI=zenity|kdialog|whiptail|text fuerza una.
set -eu

PAYLOAD_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
TITLE='Instalación de RabbitDLP'
VERSION="$(sed -n 's/.*"productVersion"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PAYLOAD_DIR/manifest.json" | head -n 1)"
[ -n "$VERSION" ] || VERSION='desconocida'

has() { command -v "$1" >/dev/null 2>&1; }

pick_ui() {
  if [ -n "${RABBITDLP_UI:-}" ]; then printf '%s' "$RABBITDLP_UI"; return; fi
  if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
    if has zenity; then printf zenity; return; fi
    if has kdialog; then printf kdialog; return; fi
  fi
  if [ -t 0 ] && [ -t 1 ]; then
    if has whiptail; then printf whiptail; return; fi
    if has dialog; then printf dialog; return; fi
    printf text; return
  fi
  # Sin escritorio ni terminal no hay forma de preguntar; abrir una terminal si existe.
  for term in x-terminal-emulator gnome-terminal konsole xfce4-terminal xterm; do
    if has "$term" && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then printf 'relaunch:%s' "$term"; return; fi
  done
  printf none
}

# Descarga de un clic: servidor y autorización en el nombre del instalador (mismo patrón que
# PROVISIONED_FILE_NAME de la API; admite el sufijo « (1)» de los navegadores).
PROVISION_URL=''
PROVISION_TOKEN=''
parse_installer_name() {
  name="$1"
  printf '%s' "$name" | grep -Eq '^RabbitDLP-Setup_[A-Za-z0-9.-]{1,253}(~[0-9]{1,5})?_[0-9A-Fa-f]{64}( ?\([0-9]{1,3}\))?\.run$' || return 1
  rest="${name#RabbitDLP-Setup_}"
  server="${rest%%_*}"
  rest="${rest#*_}"
  PROVISION_TOKEN="$(printf '%s' "$rest" | cut -c1-64 | tr 'A-F' 'a-f')"
  host="${server%%~*}"
  port=''
  case "$server" in *~*) port="${server#*~}" ;; esac
  host="$(printf '%s' "$host" | tr 'A-Z' 'a-z')"
  if [ -n "$port" ]; then PROVISION_URL="https://$host:$port"; else PROVISION_URL="https://$host"; fi
}
[ -z "${RABBITDLP_INSTALLER_NAME:-}" ] || parse_installer_name "$RABBITDLP_INSTALLER_NAME" || true

UI="$(pick_ui)"
# Identidad B89 en los diálogos gráficos: icono de la marca y título del producto.
ZICON=''
[ ! -f "$PAYLOAD_DIR/rabbitdlp-mark.png" ] || ZICON="--window-icon=$PAYLOAD_DIR/rabbitdlp-mark.png"
TITLE='RabbitDLP · B89'
case "$UI" in
  relaunch:*)
    term="${UI#relaunch:}"
    if [ "$term" = gnome-terminal ]; then exec gnome-terminal -- "$0" "$@"; fi
    exec "$term" -e "$0" "$@" ;;
  none) echo "RabbitDLP necesita un escritorio gráfico o una terminal para preguntar los datos de instalación." >&2; exit 1 ;;
esac

# ---------------------------------------------------------------------------- primitivas de UI

info() { # título, texto
  case "$UI" in
    zenity) zenity $ZICON --info --title="$TITLE" --width=480 --text="$2" 2>/dev/null || true ;;
    kdialog) kdialog --title "$TITLE" --msgbox "$2" 2>/dev/null || true ;;
    whiptail|dialog) "$UI" --title "$1" --msgbox "$2" 16 72 ;;
    text) printf '\n== %s ==\n%s\n\nPulsa Intro para continuar. ' "$1" "$2"; read -r _ ;;
  esac
}

fail() { # texto
  case "$UI" in
    zenity) zenity $ZICON --error --title="$TITLE" --width=520 --text="$1" 2>/dev/null || true ;;
    kdialog) kdialog --title "$TITLE" --error "$1" 2>/dev/null || true ;;
    whiptail|dialog) "$UI" --title 'Error' --msgbox "$1" 18 76 ;;
    text) printf '\nERROR: %s\n' "$1" >&2 ;;
  esac
  exit 1
}

ask_yes() { # título, texto, botón sí, botón no → 0 sí
  case "$UI" in
    zenity) zenity $ZICON --question --title="$TITLE" --width=480 --ok-label="$3" --cancel-label="$4" --text="$2" 2>/dev/null ;;
    kdialog) kdialog --title "$TITLE" --yes-label "$3" --no-label "$4" --yesno "$2" 2>/dev/null ;;
    whiptail|dialog) "$UI" --title "$1" --yes-button "$3" --no-button "$4" --yesno "$2" 16 72 2>/dev/null \
      || "$UI" --title "$1" --yes-label "$3" --no-label "$4" --yesno "$2" 16 72 ;;
    text)
      printf '\n== %s ==\n%s\n[s] %s / [n] %s: ' "$1" "$2" "$3" "$4"; read -r answer
      case "$answer" in s|S|si|sí|Si|Sí|y|Y) return 0 ;; *) return 1 ;; esac ;;
  esac
}

ask_text() { # título, texto, valor inicial → stdout; código ≠ 0 si cancela
  case "$UI" in
    zenity) zenity $ZICON --entry --title="$TITLE" --width=520 --text="$2" --entry-text="$3" 2>/dev/null ;;
    kdialog) kdialog --title "$TITLE" --inputbox "$2" "$3" 2>/dev/null ;;
    whiptail|dialog) "$UI" --title "$1" --inputbox "$2" 12 76 "$3" 3>&1 1>&2 2>&3 ;;
    text) printf '\n== %s ==\n%s\n[%s]: ' "$1" "$2" "$3" >&2; read -r value; printf '%s' "${value:-$3}" ;;
  esac
}

ask_secret() { # título, texto → stdout
  case "$UI" in
    zenity) zenity $ZICON --password --title="$2" 2>/dev/null ;;
    kdialog) kdialog --title "$TITLE" --password "$2" 2>/dev/null ;;
    whiptail|dialog) "$UI" --title "$1" --passwordbox "$2" 12 76 3>&1 1>&2 2>&3 ;;
    text)
      printf '\n== %s ==\n%s: ' "$1" "$2" >&2
      stty -echo 2>/dev/null || true; read -r value; stty echo 2>/dev/null || true; printf '\n' >&2
      printf '%s' "$value" ;;
  esac
}

ask_folder() { # texto → stdout
  case "$UI" in
    zenity) zenity $ZICON --file-selection --directory --title="$1" 2>/dev/null ;;
    kdialog) kdialog --title "$1" --getexistingdirectory "$HOME" 2>/dev/null ;;
    *) ask_text 'Carpetas protegidas' "$1 (ruta absoluta)" "${HOME:-/}" ;;
  esac
}

# ---------------------------------------------------------------------------- comprobaciones

[ "$(uname -s)" = Linux ] || fail 'Este instalador es para Linux.'
has python3 || fail 'RabbitDLP necesita Python 3. Instálalo con el gestor de paquetes de tu distribución y vuelve a abrir el instalador.'
has systemctl || fail 'RabbitDLP necesita systemd para ejecutarse como servicio.'
if ! has pkexec && ! has sudo; then
  fail 'No se encontró pkexec ni sudo para obtener permisos de administrador.'
fi
if [ ! -d /var/ossec ]; then
  fail 'No se encontró el agente Wazuh (/var/ossec). Instálalo y conéctalo al administrador antes de instalar RabbitDLP.'
fi

MODE=install
if [ -f /etc/systemd/system/b89-ferrispector.service ]; then
  if ask_yes 'RabbitDLP ya está instalado' \
    "RabbitDLP ya está instalado en este equipo.

Puedes actualizarlo a la versión $VERSION. Se conservan las carpetas aprobadas, la inscripción en B89, los eventos y la cuarentena." \
    'Actualizar' 'Cancelar'; then
    MODE=upgrade
  else
    exit 0
  fi
elif [ -n "$PROVISION_TOKEN" ]; then
  info 'Bienvenida' "Este instalador de RabbitDLP $VERSION ya viene autorizado para conectar este equipo con B89 ($PROVISION_URL).

RabbitDLP empieza en modo detección con la política base: revisa los discos locales fijos (sin sistema, programas ni cachés), no envía el contenido de los archivos y no mueve nada salvo que un administrador lo apruebe en la política.

La autorización sirve una sola vez y vence en pocas horas."
else
  info 'Bienvenida' "Este asistente instala RabbitDLP $VERSION, la protección de datos de B89 para endpoints.

Necesitarás:
• El agente Wazuh de este equipo conectado (ya detectado).
• La URL de la consola B89 y una clave de inscripción de un solo uso creada en «DLP de endpoints → Conectar un equipo».
  (Si descargas el instalador desde la consola con «Descargar RabbitDLP», no hace falta clave.)

RabbitDLP detecta contenido según la política asignada y no envía el contenido de los archivos."
fi

ROOTS_FILE="$(mktemp)"
trap 'rm -f "$ROOTS_FILE"' EXIT HUP INT TERM
CONTROL_URL=''
TOKEN=''
SCOPE=fixed-volumes
DISPLAY_NAME=''

ask_display_name() {
  while :; do
    DISPLAY_NAME="$(ask_text 'Nombre del equipo' "Alias para reconocer este equipo en la consola (opcional, hasta 64 caracteres).
El nombre real del equipo ($(hostname 2>/dev/null || echo 'este equipo')) se conserva igualmente." "$DISPLAY_NAME")" || DISPLAY_NAME=''
    DISPLAY_NAME="$(printf '%s' "$DISPLAY_NAME" | tr -d '\000-\037<>' | cut -c1-64)"
    break
  done
}

if [ "$MODE" = install ] && [ -n "$PROVISION_TOKEN" ]; then
  CONTROL_URL="$PROVISION_URL"
  TOKEN="$PROVISION_TOKEN"
  PROVISION_TOKEN=''
  ask_display_name
  ask_yes 'Resumen' "Se instalará RabbitDLP $VERSION y se conectará a $CONTROL_URL.

Alcance: discos locales fijos, en modo detección.
Alias: ${DISPLAY_NAME:-(sin alias)}

A continuación el sistema pedirá la contraseña de administrador." 'Instalar' 'Cancelar' || exit 0
elif [ "$MODE" = install ]; then
  if ! ask_yes 'Alcance' "¿Qué debe revisar RabbitDLP?

• Discos locales fijos (recomendado): todo el disco interno, sin sistema, programas, cachés ni medios extraíbles.
• Carpetas elegidas: solo las carpetas que apruebes a continuación." 'Discos locales fijos' 'Elegir carpetas'; then
    SCOPE=folders
  fi
  [ "$SCOPE" = fixed-volumes ] || while :; do
    folder="$(ask_folder 'Selecciona una carpeta local aprobada para vigilar')" || folder=''
    if [ -n "$folder" ]; then
      case "$folder" in
        /*) ;;
        *) info 'Carpetas protegidas' 'Indica una ruta absoluta, por ejemplo /home/ana/Documentos.'; continue ;;
      esac
      if [ ! -d "$folder" ] || [ -L "$folder" ]; then
        info 'Carpetas protegidas' "La carpeta no existe o es un enlace simbólico:
$folder"
        continue
      fi
      if grep -Fxq -- "$folder" "$ROOTS_FILE"; then
        info 'Carpetas protegidas' 'Esa carpeta ya está en la lista.'
      else
        printf '%s\n' "$folder" >> "$ROOTS_FILE"
      fi
    elif [ ! -s "$ROOTS_FILE" ]; then
      ask_yes 'Carpetas protegidas' 'Hace falta al menos una carpeta aprobada. ¿Quieres elegirla ahora?' 'Elegir carpeta' 'Cancelar instalación' || exit 0
      continue
    fi
    [ -s "$ROOTS_FILE" ] || continue
    ask_yes 'Carpetas protegidas' "Carpetas aprobadas:
$(sed 's/^/• /' "$ROOTS_FILE")

¿Quieres añadir otra?" 'Añadir otra' 'Continuar' || break
  done

  while :; do
    CONTROL_URL="$(ask_text 'Conectar con B89' 'URL HTTPS de la consola B89, sin ruta (por ejemplo https://security.b89.io)' "$CONTROL_URL")" || exit 0
    CONTROL_URL="$(printf '%s' "$CONTROL_URL" | tr -d '[:space:]')"
    CONTROL_URL="${CONTROL_URL%/}"
    case "$CONTROL_URL" in
      https://?*) case "$CONTROL_URL" in *@*|*\?*|*\#*) ;; *) break ;; esac ;;
    esac
    info 'Conectar con B89' 'La URL debe empezar con https:// y no llevar usuario, parámetros ni fragmentos.'
  done

  while :; do
    TOKEN="$(ask_secret 'Conectar con B89' 'Clave de inscripción de un solo uso')" || exit 0
    TOKEN="$(printf '%s' "$TOKEN" | tr -d '[:space:]')"
    [ -n "$TOKEN" ] && break
    info 'Conectar con B89' 'Pega la clave de inscripción creada en DLP de endpoints.'
  done
  ask_display_name

  if [ "$SCOPE" = fixed-volumes ]; then SCOPE_TEXT='Discos locales fijos (sin sistema, programas ni cachés)'; else SCOPE_TEXT="Carpetas aprobadas:
$(sed 's/^/• /' "$ROOTS_FILE")"; fi
  ask_yes 'Resumen' "Se instalará RabbitDLP $VERSION.

$SCOPE_TEXT
Alias: ${DISPLAY_NAME:-(sin alias)}

Consola B89: $CONTROL_URL
Clave de inscripción: se usa una vez y no se guarda.

A continuación el sistema pedirá la contraseña de administrador." 'Instalar' 'Cancelar' || exit 0
else
  ask_yes 'Resumen' "Se actualizará RabbitDLP a la versión $VERSION.

A continuación el sistema pedirá la contraseña de administrador." 'Actualizar' 'Cancelar' || exit 0
fi

# ---------------------------------------------------------------------------- ejecución con privilegios

set -- "$PAYLOAD_DIR/rabbitdlp-setup-root.sh" "$PAYLOAD_DIR" "$MODE"
if [ "$MODE" = install ]; then
  if [ "$SCOPE" = fixed-volumes ]; then
    set -- "$@" --scope fixed-volumes
  else
    while IFS= read -r root; do [ -n "$root" ] && set -- "$@" --watch-root "$root"; done < "$ROOTS_FILE"
  fi
  [ -z "$DISPLAY_NAME" ] || set -- "$@" --display-name "$DISPLAY_NAME"
  set -- "$@" --control-plane-url "$CONTROL_URL"
fi

OUTPUT="$(mktemp)"
trap 'rm -f "$ROOTS_FILE" "$OUTPUT"' EXIT HUP INT TERM
if [ "$(id -u)" -eq 0 ]; then
  ELEVATE=''
elif has pkexec && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  ELEVATE=pkexec
else
  ELEVATE=sudo
fi

run_root() {
  # La clave viaja por la entrada estándar y se borra de la memoria del shell al terminar.
  if [ -n "$ELEVATE" ]; then
    printf '%s\n' "$TOKEN" | $ELEVATE "$@"
  else
    printf '%s\n' "$TOKEN" | "$@"
  fi
}

status=0
case "$UI" in
  zenity)
    ( run_root "$@" > "$OUTPUT" 2>&1; echo $? > "$OUTPUT.status" ) &
    worker=$!
    ( while kill -0 "$worker" 2>/dev/null; do echo '#Instalando RabbitDLP… '"$(tail -n 1 "$OUTPUT" 2>/dev/null | cut -c1-90)"; sleep 1; done; echo 100 ) \
      | zenity $ZICON --progress --title="$TITLE" --width=520 --pulsate --auto-close --no-cancel --text='Instalando RabbitDLP…' 2>/dev/null || true
    wait "$worker" || true
    status="$(cat "$OUTPUT.status" 2>/dev/null || echo 1)"; rm -f "$OUTPUT.status" ;;
  kdialog)
    kdialog --title "$TITLE" --passivepopup 'Instalando RabbitDLP…' 5 2>/dev/null || true
    run_root "$@" > "$OUTPUT" 2>&1 || status=$? ;;
  *)
    printf '\nInstalando RabbitDLP…\n'
    if [ "$ELEVATE" = sudo ] && [ "$UI" != zenity ]; then sudo -v || fail 'No se obtuvieron permisos de administrador.'; fi
    run_root "$@" > "$OUTPUT" 2>&1 || status=$? ;;
esac
TOKEN=''

if [ "$status" -eq 0 ]; then
  if [ "$MODE" = upgrade ]; then
    info 'Listo' "RabbitDLP se actualizó a la versión $VERSION. El servicio b89-ferrispector ya está en marcha."
  else
    info 'Listo' "RabbitDLP $VERSION quedó instalado e inscrito en B89.

Comprueba el equipo en «DLP de endpoints» de la consola. Para quitarlo: sudo /opt/b89/ferrispector/uninstall.sh"
  fi
  exit 0
fi
case "$status" in
  126|127) fail 'No se concedieron permisos de administrador; no se modificó el equipo.' ;;
esac
fail "RabbitDLP no pudo completar la instalación (código $status).

$(tail -n 12 "$OUTPUT")

Registro completo (solo administrador): /var/log/b89-rabbitdlp-setup.log"
