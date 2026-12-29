#!/bin/sh
set -eu

ACTION="${1:-}"
[ "$ACTION" = install ] || [ "$ACTION" = upgrade ] || [ "$ACTION" = remove ] || { echo "Uso: sudo $0 install (--scope fixed-volumes | --watch-root RUTA [--watch-root RUTA...]) [--exclude-path RUTA...] [--display-name ALIAS] [--control-plane-url HTTPS_URL [--enrollment-token-file ARCHIVO]] | upgrade | remove [--uninstall-code-file ARCHIVO]" >&2; exit 2; }
shift
case "$(uname -s)" in Darwin) OS=macos ;; Linux) OS=linux ;; *) echo "Solo se admiten macOS y Linux." >&2; exit 1 ;; esac
case "$(uname -m)" in arm64|aarch64) ARCH=arm64 ;; x86_64|amd64) ARCH=x64 ;; *) echo "Arquitectura no admitida: $(uname -m)." >&2; exit 1 ;; esac
[ "$(id -u)" -eq 0 ] || { echo "Ejecuta como administrador, por ejemplo con sudo." >&2; exit 1; }
PYTHON="$(command -v python3 || true)"
[ -n "$PYTHON" ] || { echo "Se requiere Python 3 instalado." >&2; exit 1; }
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
DEST=/opt/b89/ferrispector
DATA=/var/lib/b89/ferrispector
CONFIG="$DATA/config.json"
DIAG_DESKTOP=/usr/share/applications/rabbitdlp-diagnostico.desktop
DIAG_APP="/Applications/Diagnóstico de RabbitDLP.app"
MARK_BEGIN='<!-- B89:FERRISPECTOR:BEGIN -->'
MARK_END='<!-- B89:FERRISPECTOR:END -->'

wazuh_config() {
  if [ "$OS" = macos ]; then printf '%s' /Library/Ossec/etc/ossec.conf; else printf '%s' /var/ossec/etc/ossec.conf; fi
}

restart_wazuh() {
  if [ "$OS" = macos ]; then
    /Library/Ossec/bin/wazuh-control restart
  else
    systemctl restart wazuh-agent
  fi
}

# Agente Wazuh de un clic (docs/33): con un instalador aprovisionado, la consola entrega el
# administrador y la contraseña de registro y aquí se instala el agente oficial (firma GPG o de
# Apple verificada) con la misma versión que el administrador. Si algo falla después, se desinstala.
WAZUH_AGENT_VERSION=4.14.8
WAZUH_INSTALLED_NOW=false

fetch_url() { # URL DESTINO
  "$PYTHON" -I -c 'import os, pathlib, shutil, sys, time, urllib.request
target = pathlib.Path(sys.argv[2])
partial = target.with_name(target.name + ".partial")
for attempt in range(1, 4):
    try:
        with urllib.request.urlopen(sys.argv[1], timeout=60) as response, partial.open("wb") as handle:
            shutil.copyfileobj(response, handle)
        if partial.stat().st_size == 0: raise OSError("empty response")
        os.replace(partial, target)
        break
    except Exception as error:
        if attempt == 3: raise SystemExit("No se pudo descargar tras 3 intentos: " + str(error))
        time.sleep(attempt * 2)' "$1" "$2"
}

# Huella publicada por Wazuh para su clave de firma de paquetes. Se comprueba si el equipo tiene gpg.
WAZUH_KEY_FINGERPRINT=0DCFCA5547B19D2A6099506096B3EE5F29111145
wazuh_key_is_trusted() { # ARCHIVO
  command -v gpg >/dev/null 2>&1 || return 0
  gpg --batch --show-keys --with-colons "$1" 2>/dev/null |
    awk -F: -v want="$WAZUH_KEY_FINGERPRINT" '$1 == "pub" { keys++; primary=1; next } $1 == "sub" { primary=0 } $1 == "fpr" && primary { if ($10 == want) ok=1; primary=0 } END { exit !(keys == 1 && ok) }'
}

install_wazuh_agent() { # ARCHIVO_CON_ADMINISTRADOR_GRUPO_CONTRASEÑA
  manager="$(sed -n 1p "$1")"; group="$(sed -n 2p "$1")"; password="$(sed -n 3p "$1")"
  agent_name="$(hostname -s 2>/dev/null || hostname)"
  agent_name="$(printf '%s' "$agent_name" | tr -c 'A-Za-z0-9_.-' '-' | cut -c1-128)"
  work="$(mktemp -d)"
  echo "Instalando el agente Wazuh $WAZUH_AGENT_VERSION para $manager."
  if [ "$OS" = macos ]; then
    if [ "$ARCH" = arm64 ]; then pkg_arch=arm64; else pkg_arch=intel64; fi
    pkg="$work/wazuh-agent.pkg"
    fetch_url "https://packages.wazuh.com/4.x/macos/wazuh-agent-$WAZUH_AGENT_VERSION-1.$pkg_arch.pkg" "$pkg" || { rm -rf "$work"; return 1; }
    # Firma válida y del equipo de desarrollo de Wazuh (Team ID), no solo un nombre parecido.
    signature="$(pkgutil --check-signature "$pkg" 2>&1)" && printf '%s\n' "$signature" | grep -Fq '(KLZK8P68R5)' || { rm -rf "$work"; echo "La firma del paquete de Wazuh no es válida." >&2; return 1; }
    ( umask 077; printf 'WAZUH_MANAGER=%s\nWAZUH_AGENT_GROUP=%s\nWAZUH_AGENT_NAME=%s\nWAZUH_REGISTRATION_PASSWORD=%s\n' \
        "$manager" "$group" "$agent_name" "$password" > /tmp/wazuh_envs )
    installer -pkg "$pkg" -target / || { rm -f /tmp/wazuh_envs; rm -rf "$work"; return 1; }
    rm -f /tmp/wazuh_envs
    WAZUH_INSTALLED_NOW=true
    printf '%s' "$password" > /Library/Ossec/etc/authd.pass; chmod 0640 /Library/Ossec/etc/authd.pass
    /Library/Ossec/bin/wazuh-control restart >/dev/null 2>&1 || /Library/Ossec/bin/wazuh-control start
  else
    key="$work/wazuh.key"
    fetch_url https://packages.wazuh.com/key/GPG-KEY-WAZUH "$key" || { rm -rf "$work"; return 1; }
    wazuh_key_is_trusted "$key" || { rm -rf "$work"; echo "La huella de la clave de firma de Wazuh no coincide." >&2; return 1; }
    if command -v apt-get >/dev/null 2>&1; then
      command -v gpg >/dev/null 2>&1 || { rm -rf "$work"; echo "Falta gpg para verificar el paquete de Wazuh (instala gnupg)." >&2; return 1; }
      mkdir -p /usr/share/keyrings; chmod 0755 /usr/share/keyrings
      gpg --batch --yes --dearmor -o /usr/share/keyrings/wazuh.gpg "$key"; chmod 0644 /usr/share/keyrings/wazuh.gpg
      echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
      apt-get update -o Dir::Etc::sourcelist=sources.list.d/wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        DEBIAN_FRONTEND=noninteractive apt-get install -y "wazuh-agent=$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
      rpm --import "$key"
      printf '[wazuh]\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\nname=EL-$releasever - Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\nprotect=1\n' > /etc/yum.repos.d/wazuh.repo
      if command -v dnf >/dev/null 2>&1; then manager_cmd=dnf; else manager_cmd=yum; fi
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        "$manager_cmd" -y install "wazuh-agent-$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    elif command -v zypper >/dev/null 2>&1; then
      rpm --import "$key"
      printf '[wazuh]\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\n' > /etc/zypp/repos.d/wazuh.repo
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        zypper --non-interactive install "wazuh-agent=$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    else
      rm -rf "$work"; echo "No se reconoce el gestor de paquetes de esta distribución para instalar Wazuh." >&2; return 1
    fi
    WAZUH_INSTALLED_NOW=true
    printf '%s' "$password" > /var/ossec/etc/authd.pass
    chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || true; chmod 0640 /var/ossec/etc/authd.pass
    systemctl daemon-reload; systemctl enable wazuh-agent >/dev/null 2>&1 || true; systemctl restart wazuh-agent
  fi
  password=''
  rm -rf "$work"
  # Espera al registro (client.keys con contenido) hasta 60 s.
  if [ "$OS" = macos ]; then keys=/Library/Ossec/etc/client.keys; else keys=/var/ossec/etc/client.keys; fi
  waited=0
  while [ ! -s "$keys" ] && [ "$waited" -lt 60 ]; do sleep 2; waited=$((waited + 2)); done
  # El registro de Wazuh nunca deshace RabbitDLP: el agente queda con authd.pass y servicio activo y
  # termina de registrarse solo en cuanto el administrador responda.
  [ -s "$keys" ] || echo "Aviso: Wazuh aún no registra el agente; se completará solo cuando $manager responda por TCP 1514/1515." >&2
  return 0
}

remove_wazuh_installed_now() {
  [ "$WAZUH_INSTALLED_NOW" = true ] || return 0
  [ "$ACTION" = remove ] || echo "Deshaciendo: se desinstala el agente Wazuh instalado en este intento." >&2
  if [ "$OS" = macos ]; then
    /Library/Ossec/bin/wazuh-control stop >/dev/null 2>&1 || true
    launchctl bootout system/com.wazuh.agent >/dev/null 2>&1 || true
    rm -rf /Library/Ossec /Library/LaunchDaemons/com.wazuh.agent.plist /Library/StartupItems/WAZUH
    pkgutil --forget com.wazuh.pkg.wazuh-agent >/dev/null 2>&1 || true
  elif command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get purge -y wazuh-agent >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then dnf -y remove wazuh-agent >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then yum -y remove wazuh-agent >/dev/null 2>&1 || true
  elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive remove wazuh-agent >/dev/null 2>&1 || true
  fi
  WAZUH_INSTALLED_NOW=false
}

remove_localfile() {
  cfg="$(wazuh_config)"
  [ -f "$cfg" ] || return 0
  "$PYTHON" - "$cfg" "$MARK_BEGIN" "$MARK_END" <<'PY'
import os, pathlib, re, shutil, sys, xml.etree.ElementTree as ET
path=pathlib.Path(sys.argv[1]); text=path.read_text(encoding='utf-8'); begin,end=sys.argv[2:]
updated=re.sub(re.escape(begin)+r".*?"+re.escape(end), "", text, flags=re.S)
def valid(value):
    # ossec.conf admite varios bloques <ossec_config>: no es un XML de una sola raíz.
    try: ET.fromstring("<b89>" + re.sub(r"<\?xml.*?\?>", "", value, flags=re.S) + "</b89>"); return True
    except ET.ParseError: return False
if updated != text:
    if valid(text) and not valid(updated): raise SystemExit("La edición de ossec.conf no es válida; no se modificó.")
    # Copia completa y cambio de nombre: un corte de luz no deja a Wazuh con un archivo a medias.
    temporary=path.with_name(path.name+".b89-new"); shutil.copy2(path, temporary)
    owner=path.stat(); os.chown(temporary, owner.st_uid, owner.st_gid)
    temporary.write_text(updated, encoding='utf-8'); os.replace(temporary, path)
PY
}

if [ "$ACTION" = remove ]; then
  # Código de desinstalación (docs/33): sin el código de un solo uso que la consola emite al revocar
  # el equipo, RabbitDLP no se quita. --uninstall-code-file ARCHIVO o se pregunta en la terminal.
  CODE_FILE=""
  if [ "${1:-}" = --uninstall-code-file ] && [ -n "${2:-}" ]; then CODE_FILE="$2"; fi
  if [ -f "$CONFIG" ] && [ -f "$DEST/ferrispector.py" ]; then
    if [ -z "$CODE_FILE" ] && [ -t 0 ]; then
      printf 'Código de desinstalación (lo muestra la consola B89 al revocar este equipo): ' >&2
      IFS= read -r typed_code || typed_code=''
      CODE_FILE="$(mktemp)"; printf '%s\n' "$typed_code" > "$CODE_FILE"; typed_code=''
    fi
    set -- --config "$CONFIG"
    [ -z "$CODE_FILE" ] || set -- "$@" --code-file "$CODE_FILE"
    if ! "$PYTHON" -I "$DEST/ferrispector.py" authorize-uninstall "$@"; then
      [ -z "$CODE_FILE" ] || rm -f "$CODE_FILE"
      echo "RabbitDLP no se desinstaló; el equipo sigue protegido." >&2
      exit 1
    fi
  fi
  if [ "$OS" = macos ]; then
    launchctl bootout system/io.b89.rabbitdlp.update >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/io.b89.rabbitdlp.update.plist
    launchctl bootout system/io.b89.ferrispector >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/io.b89.ferrispector.plist
  else
    systemctl disable --now b89-rabbitdlp-update.timer >/dev/null 2>&1 || true
    systemctl stop b89-rabbitdlp-update.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/b89-rabbitdlp-update.timer /etc/systemd/system/b89-rabbitdlp-update.service
    systemctl disable --now b89-ferrispector.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/b89-ferrispector.service.d/watch-roots.conf
    rmdir /etc/systemd/system/b89-ferrispector.service.d 2>/dev/null || true
    rm -f /etc/systemd/system/b89-ferrispector.service
    systemctl daemon-reload
  fi
  rm -f "$DIAG_DESKTOP"
  rm -rf "$DIAG_APP"
  # El agente Wazuh se desinstala con RabbitDLP (docs/33); RABBITDLP_KEEP_WAZUH=1 lo conserva.
  if [ "${RABBITDLP_KEEP_WAZUH:-0}" = 1 ]; then
    remove_localfile
    restart_wazuh
  else
    WAZUH_INSTALLED_NOW=true remove_wazuh_installed_now
    [ "$OS" = macos ] || rm -rf /var/ossec
  fi
  quarantine_root="$DATA/quarantine"
  has_quarantine=false
  if [ -d "$quarantine_root" ] && [ -n "$(find "$quarantine_root" -type f -print -quit)" ]; then has_quarantine=true; fi
  if [ "$has_quarantine" = true ]; then
    restore_tool="$DATA/quarantine-restore.py"
    restore_config="$DATA/quarantine-restore-config.json"
    if [ ! -f "$restore_tool" ]; then
      [ -f "$DEST/ferrispector.py" ] || { echo 'No se encontró la utilidad de RabbitDLP para preservar/restaurar la cuarentena.' >&2; exit 1; }
      install -m 0700 "$DEST/ferrispector.py" "$restore_tool"
    fi
    "$PYTHON" - "$restore_config" "$quarantine_root" <<'PY'
import json, os, pathlib, sys, tempfile
path=pathlib.Path(sys.argv[1]); path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
fd, temporary=tempfile.mkstemp(prefix=".rabbitdlp-restore-", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump({"quarantine_path": str(pathlib.Path(sys.argv[2]).resolve())}, stream)
        stream.write("\n"); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, path); os.chmod(path, 0o600)
finally:
    try: os.unlink(temporary)
    except FileNotFoundError: pass
PY
    find "$DATA" -mindepth 1 -maxdepth 1 ! -name 'quarantine' ! -name 'quarantine-restore.py' ! -name 'quarantine-restore-config.json' -exec rm -rf -- {} +
    echo 'RabbitDLP local fue eliminado; la cuarentena quedó preservada.'
    echo 'Lista elementos con permisos de administrador:'
    echo "sudo $PYTHON '$restore_tool' list --config '$restore_config'"
    echo 'Restaura un elemento con su ID:'
    echo "sudo $PYTHON '$restore_tool' restore --config '$restore_config' --id <id-de-cuarentena>"
  else
    rm -rf -- "$DATA"
    echo 'RabbitDLP local fue eliminado.'
  fi
  rm -rf -- "$DEST"
  if [ "${RABBITDLP_KEEP_WAZUH:-0}" = 1 ]; then echo 'Se conservó el agente Wazuh.'; else echo 'También se quitó el agente Wazuh.'; fi
  exit 0
fi

[ -x "$SCRIPT_DIR/bin/yr" ] || { echo "Falta el motor YARA-X del paquete. Ejecuta el instalador desde el paquete extraído." >&2; exit 1; }
[ -f "$SCRIPT_DIR/policy/dlp-rules.yarc" ] || { echo "Faltan las reglas compiladas del paquete." >&2; exit 1; }
[ -f "$SCRIPT_DIR/manifest.json" ] || { echo "Falta manifest.json; verifica que el paquete sea oficial para esta plataforma." >&2; exit 1; }
[ -f "$SCRIPT_DIR/package_contract.py" ] || { echo "Falta package_contract.py; el paquete no es un candidato vigente." >&2; exit 1; }
# Contrato compartido con los constructores (esquema b89.rabbitdlp.package-manifest/1):
# plataforma, arquitectura y hashes del motor, reglas y huellas, antes de tocar el equipo.
"$PYTHON" -I "$SCRIPT_DIR/package_contract.py" check "$SCRIPT_DIR" "$OS" "$ARCH"
# Sin agente Wazuh solo continúa una instalación aprovisionada: la consola entrega sus datos.
if [ ! -f "$(wazuh_config)" ] && [ "$ACTION" != install ]; then
  echo "Instala y conecta primero el agente Wazuh; no se modificó el equipo." >&2; exit 1
fi
command -v "$PYTHON" >/dev/null
[ -f "$SCRIPT_DIR/ferrispector.py" ] || { echo "Falta ferrispector.py." >&2; exit 1; }

install_release_files() {
  install -d -o root -g wheel -m 0755 "$DEST" 2>/dev/null || install -d -o root -g root -m 0755 "$DEST"
  install -d -o root -g wheel -m 0755 "$DEST/bin" "$DEST/policy" 2>/dev/null || install -d -o root -g root -m 0755 "$DEST/bin" "$DEST/policy"
  install -m 0755 "$SCRIPT_DIR/bin/yr" "$DEST/bin/yr"
  # Módulo de cifrado: solo en los paquetes de Linux.
  if [ -f "$SCRIPT_DIR/bin/rabbitdlp-protect" ]; then
    install -m 0755 "$SCRIPT_DIR/bin/rabbitdlp-protect" "$DEST/bin/rabbitdlp-protect"
  else
    rm -f "$DEST/bin/rabbitdlp-protect"
  fi
  install -m 0644 "$SCRIPT_DIR/policy/dlp-rules.yarc" "$DEST/policy/dlp-rules.yarc"
  install -m 0644 "$SCRIPT_DIR/policy/fingerprints.sha256" "$DEST/policy/fingerprints.sha256"
  install -m 0644 "$SCRIPT_DIR/THIRD-PARTY-NOTICES.txt" "$DEST/THIRD-PARTY-NOTICES.txt"
  install -m 0644 "$SCRIPT_DIR/manifest.json" "$DEST/manifest.json"
  install -m 0755 "$SCRIPT_DIR/ferrispector.py" "$DEST/ferrispector.py"
  if [ "$OS" = linux ] && [ -f "$SCRIPT_DIR/linux_prewrite.py" ]; then
    install -m 0755 "$SCRIPT_DIR/linux_prewrite.py" "$DEST/linux_prewrite.py"
  fi
  if [ "$OS" = macos ] && [ -f "$SCRIPT_DIR/macos_prewrite.py" ]; then
    install -m 0755 "$SCRIPT_DIR/macos_prewrite.py" "$DEST/macos_prewrite.py"
  fi
  if [ -f "$SCRIPT_DIR/diagnose-unix-endpoint.py" ]; then
    install -m 0755 "$SCRIPT_DIR/diagnose-unix-endpoint.py" "$DEST/diagnose-unix-endpoint.py"
    install_diagnostic_launcher
  fi
}

# Acceso gráfico al diagnóstico: entrada de menú en Linux y una app en /Applications en macOS.
# La ventana corre como la persona y pide permisos de administrador solo para leer el estado.
install_diagnostic_launcher() {
  if [ "$OS" = macos ]; then
    command -v osacompile >/dev/null 2>&1 || return 0
    rm -rf "$DIAG_APP"
    osacompile -o "$DIAG_APP" -e "do shell script \"'$PYTHON' '$DEST/diagnose-unix-endpoint.py' --gui >/dev/null 2>&1\"" >/dev/null 2>&1 || true
  else
    [ -d /usr/share/applications ] || return 0
    cat > "$DIAG_DESKTOP" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Diagnóstico de RabbitDLP
Comment=Comprueba si RabbitDLP protege este equipo y cómo resolver problemas
Exec=$PYTHON $DEST/diagnose-unix-endpoint.py --gui
Icon=dialog-information
Terminal=false
Categories=System;Monitor;
DESKTOP
    chmod 0644 "$DIAG_DESKTOP"
  fi
}

stop_service() {
  if [ "$OS" = macos ]; then
    launchctl bootout system/io.b89.ferrispector >/dev/null 2>&1 || true
  else
    systemctl stop b89-ferrispector.service >/dev/null 2>&1 || true
  fi
}

start_service() {
  if [ "$OS" = macos ]; then
    # bootout termina en segundo plano: bootstrap puede fallar hasta que el servicio anterior sale.
    attempt=1
    until launchctl bootstrap system /Library/LaunchDaemons/io.b89.ferrispector.plist; do
      [ "$attempt" -lt 10 ] || return 1
      attempt=$((attempt + 1)); sleep 2
    done
  else
    # The sandbox is read-only except for agent state, explicitly enrolled watch roots, removable
    # media (encryption on exit replaces a sensitive copy with its encrypted version; egress control
    # moves it to quarantine) and, in the fixed-volumes scope, the homes with cloud folders.
    dropin=/etc/systemd/system/b89-ferrispector.service.d
    install -d -m 0755 "$dropin"
    "$PYTHON" -I - "$CONFIG" "$dropin/watch-roots.conf" <<'PY'
import json, os, pathlib, sys
config = json.loads(pathlib.Path(sys.argv[1]).read_text())
roots = [] if config.get("scope_mode") == "fixed-volumes" else config.get("watch_roots") or []
lines = ["[Service]", 'ReadWritePaths="-/media" "-/run/media" "-/mnt"']
if config.get("scope_mode") == "fixed-volumes":
    # Contención en zonas de salida (docs/33): retener en cuarentena lo que llega a una carpeta
    # sincronizada con la nube exige poder mover esos archivos.
    lines.append('ReadWritePaths="-/home"')
for root in roots:
    if not os.path.isabs(root) or any(ord(char) < 32 for char in root):
        raise SystemExit("Ruta vigilada no válida para systemd.")
    escaped = root.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    lines.append('ReadWritePaths="-' + escaped + '"')
if any(os.path.commonpath([root, tmp]) in (root, tmp) for root in roots for tmp in ("/tmp", "/var/tmp")):
    lines.append("PrivateTmp=no")
path = pathlib.Path(sys.argv[2])
temporary = path.with_suffix(".tmp")
temporary.write_text("\n".join(lines) + "\n")
os.replace(temporary, path)
PY
    systemctl daemon-reload
    systemctl enable --now b89-ferrispector.service
  fi
}

# Actualización: sustituye motor, reglas y agente; conserva configuración, inscripción,
# eventos y cuarentena. No crea un equipo nuevo en la consola.
if [ "$ACTION" = upgrade ]; then
  [ "$#" -eq 0 ] || { echo "upgrade no admite opciones: conserva las carpetas y la inscripción actuales." >&2; exit 2; }
  [ -f "$CONFIG" ] || { echo "RabbitDLP no está instalado en este equipo; usa install." >&2; exit 1; }
  if [ "$OS" = macos ]; then
    [ -f /Library/LaunchDaemons/io.b89.ferrispector.plist ] || { echo "Falta el servicio de RabbitDLP; reinstala con remove e install." >&2; exit 1; }
  else
    [ -f /etc/systemd/system/b89-ferrispector.service ] || { echo "Falta el servicio de RabbitDLP; reinstala con remove e install." >&2; exit 1; }
  fi
  stop_service
  install_release_files
  start_service
  echo "RabbitDLP se actualizó; se conservaron las carpetas aprobadas y la inscripción del equipo."
  exit 0
fi

WATCH_ROOTS=""
EXCLUDES=""
SCOPE=""
DISPLAY_NAME=""
CONTROL_URL=""
TOKEN_FILE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --watch-root) [ "$#" -ge 2 ] || exit 2; WATCH_ROOTS="${WATCH_ROOTS}
$2"; shift 2 ;;
    --exclude-path) [ "$#" -ge 2 ] || exit 2; EXCLUDES="${EXCLUDES}
$2"; shift 2 ;;
    --scope) [ "$#" -ge 2 ] || exit 2; SCOPE="$2"; shift 2 ;;
    --display-name) [ "$#" -ge 2 ] || exit 2; DISPLAY_NAME="$2"; shift 2 ;;
    --control-plane-url) [ "$#" -ge 2 ] || exit 2; CONTROL_URL="$2"; shift 2 ;;
    --enrollment-token-file) [ "$#" -ge 2 ] || exit 2; TOKEN_FILE="$2"; shift 2 ;;
    *) echo "Opción no reconocida: $1" >&2; exit 2 ;;
  esac
done
# RabbitDLP inspecciona todo el equipo salvo que un administrador indique carpetas explícitas.
if [ -z "$SCOPE" ]; then
  if [ -n "$WATCH_ROOTS" ]; then SCOPE=folders; else SCOPE=fixed-volumes; fi
fi
case "$SCOPE" in
  folders) [ -n "$WATCH_ROOTS" ] || { echo "Indica al menos una carpeta aprobada con --watch-root o usa --scope fixed-volumes." >&2; exit 2; } ;;
  fixed-volumes) [ -z "$WATCH_ROOTS" ] || { echo "--watch-root no se combina con --scope fixed-volumes." >&2; exit 2; } ;;
  *) echo "Alcance no admitido: $SCOPE" >&2; exit 2 ;;
esac
if [ "$OS" = macos ]; then SERVICE_FILE=/Library/LaunchDaemons/io.b89.ferrispector.plist; else SERVICE_FILE=/etc/systemd/system/b89-ferrispector.service; fi
# Hasta 1.5.2 el instalador podía detenerse después de inscribir el equipo y antes de crear el
# servicio. Ese intento nunca protegió el equipo: con una autorización nueva se empieza de cero.
UNFINISHED=false
if [ -e "$CONFIG" ]; then
  if [ ! -e "$SERVICE_FILE" ] && [ -n "$TOKEN_FILE" ]; then UNFINISHED=true
  else echo "Ferrispector ya tiene configuración. Usa 'remove' antes de reinstalar." >&2; exit 1; fi
fi

[ -z "$TOKEN_FILE" ] || [ -n "$CONTROL_URL" ] || { echo "--enrollment-token-file requiere --control-plane-url." >&2; exit 2; }
# La autorización se comprueba (sin consumirla) antes de tocar el equipo: una autorización usada,
# vencida o cancelada no deja archivos ni servicios a medias.
WAZUH_FILE=""
if [ -n "$TOKEN_FILE" ]; then
  WAZUH_FILE="$(mktemp)"
  if ! "$PYTHON" -I "$SCRIPT_DIR/ferrispector.py" check-provisioning --url "$CONTROL_URL" --token-file "$TOKEN_FILE" --wazuh-out "$WAZUH_FILE"; then
    rm -f "$WAZUH_FILE"; exit 1
  fi
fi
if [ ! -f "$(wazuh_config)" ]; then
  if [ -z "$WAZUH_FILE" ] || [ ! -s "$WAZUH_FILE" ]; then
    rm -f "$WAZUH_FILE"
    echo "Instala y conecta primero el agente Wazuh; no se modificó el equipo." >&2; exit 1
  fi
  if ! install_wazuh_agent "$WAZUH_FILE"; then
    rm -f "$WAZUH_FILE"
    remove_wazuh_installed_now
    echo "RabbitDLP no se instaló; el equipo quedó como estaba." >&2
    exit 1
  fi
fi
rm -f "$WAZUH_FILE"
if [ "$UNFINISHED" = true ]; then
  echo "Se completa una instalación anterior de RabbitDLP que no llegó a terminar."
  rm -f "$CONFIG" "$DATA/state.json"
fi
DATA_CREATED=false
[ -d "$DATA" ] || DATA_CREATED=true
install -d -o root -g wheel -m 0700 "$DATA" 2>/dev/null || install -d -o root -g root -m 0700 "$DATA"
install_release_files
install -m 0644 /dev/null "$DATA/events.jsonl"
set -- --scope "$SCOPE"
OLD_IFS="$IFS"; IFS='
'
for root in $WATCH_ROOTS; do [ -n "$root" ] && set -- "$@" --watch-root "$root"; done
for path in $EXCLUDES; do [ -n "$path" ] && set -- "$@" --exclude-path "$path"; done
IFS="$OLD_IFS"
[ -n "$DISPLAY_NAME" ] && set -- "$@" --display-name "$DISPLAY_NAME"
[ -n "$CONTROL_URL" ] && set -- "$@" --control-plane-url "$CONTROL_URL"
[ -n "$TOKEN_FILE" ] && set -- "$@" --enrollment-token-file "$TOKEN_FILE"
if ! "$PYTHON" "$DEST/ferrispector.py" init --config "$CONFIG" --release "$DEST" --data "$DATA" "$@"; then
  # Reversión: sin inscripción no queda configuración, motor ni datos nuevos en el equipo.
  rm -f "$CONFIG"
  if [ "$DATA_CREATED" = true ]; then rm -rf -- "$DATA"; fi
  rm -rf -- "$DEST"
  rm -f "$DIAG_DESKTOP"; rm -rf "$DIAG_APP"
  remove_wazuh_installed_now
  echo "RabbitDLP no se instaló; el equipo quedó como estaba." >&2
  exit 1
fi
chmod 0600 "$CONFIG" "$DATA/fingerprints.sha256" "$DATA/events.jsonl"

CFG="$(wazuh_config)"
# Un fallo aquí no detiene la instalación: el equipo ya está inscrito y el servicio debe arrancar.
"$PYTHON" - "$CFG" "$DATA/events.jsonl" "$MARK_BEGIN" "$MARK_END" <<'PY' || echo "Aviso: Wazuh no quedó leyendo los eventos de RabbitDLP; revisa ossec.conf." >&2
import os, pathlib, re, shutil, sys, xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
path=pathlib.Path(sys.argv[1]); original=text=path.read_text(encoding='utf-8'); begin,end=sys.argv[3:]
def valid(value):
    # ossec.conf admite varios bloques <ossec_config>: no es un XML de una sola raíz.
    try: ET.fromstring("<b89>" + re.sub(r"<\?xml.*?\?>", "", value, flags=re.S) + "</b89>"); return True
    except ET.ParseError: return False
if begin not in text:
    block=f"\n  {begin}\n  <localfile><location>{escape(sys.argv[2])}</location><log_format>json</log_format></localfile>\n  {end}\n"
    if "</ossec_config>" not in text: raise SystemExit("Wazuh ossec.conf no contiene el cierre esperado.")
    text=text.replace("</ossec_config>", block+"</ossec_config>", 1)
if valid(original) and not valid(text): raise SystemExit("La edición de ossec.conf no es válida; no se modificó.")
path.with_suffix(path.suffix+".b89-backup").write_text(original, encoding='utf-8')
temporary=path.with_name(path.name+".b89-new"); shutil.copy2(path, temporary)
owner=path.stat(); os.chown(temporary, owner.st_uid, owner.st_gid)
temporary.write_text(text, encoding='utf-8'); os.replace(temporary, path)
PY

if [ "$OS" = macos ]; then
  cat > /Library/LaunchDaemons/io.b89.ferrispector.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>io.b89.ferrispector</string>
<key>ProgramArguments</key><array><string>$PYTHON</string><string>$DEST/ferrispector.py</string><string>run</string><string>--config</string><string>$CONFIG</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>30</integer>
<key>WorkingDirectory</key><string>$DATA</string>
<key>StandardOutPath</key><string>/var/log/b89-ferrispector.log</string>
<key>StandardErrorPath</key><string>/var/log/b89-ferrispector.log</string>
</dict></plist>
PLIST
  chmod 0644 /Library/LaunchDaemons/io.b89.ferrispector.plist
else
  cat > /etc/systemd/system/b89-ferrispector.service <<UNIT
[Unit]
Description=B89 RabbitDLP local endpoint DLP
After=network-online.target wazuh-agent.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=$PYTHON $DEST/ferrispector.py run --config $CONFIG
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$DATA
ReadOnlyPaths=$DEST
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
fi
start_service
restart_wazuh || echo "Aviso: no se pudo reiniciar Wazuh; reinicia el equipo para que lea los eventos." >&2
if [ "$SCOPE" = fixed-volumes ]; then
  echo "RabbitDLP está instalado en modo detección y revisa los volúmenes locales fijos, sin sistema, programas ni cachés. El servicio opera como administrador para poder leerlos."
else
  echo "RabbitDLP está instalado y vigila únicamente las carpetas aprobadas. El servicio opera como administrador para poder leerlas."
fi
