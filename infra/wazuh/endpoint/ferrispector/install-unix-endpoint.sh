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

preflight_platform() {
  log_stage preflight
  if [ "$OS" = macos ]; then
    macos_version="$(sw_vers -productVersion 2>/dev/null || true)"
    macos_major="${macos_version%%.*}"
    case "$macos_major" in ''|*[!0-9]*) echo "No se pudo leer la versión de macOS; no se modificó el equipo." >&2; return 10 ;; esac
    [ "$macos_major" -ge 12 ] || { echo "RabbitDLP requiere macOS 12 o posterior; detectado $macos_version." >&2; return 10; }
    command -v launchctl >/dev/null 2>&1 || { echo "No se encontró launchd/launchctl; RabbitDLP no puede registrarse como servicio." >&2; return 10; }
  else
    command -v systemctl >/dev/null 2>&1 || { echo "Se requiere systemd para RabbitDLP; instala en una distribución con systemd activo." >&2; return 10; }
    systemctl --version >/dev/null 2>&1 || { echo "systemd no está disponible en esta sesión; no se modificó el equipo." >&2; return 10; }
    systemctl list-units --no-legend >/dev/null 2>&1 || { echo "El gestor systemd no responde; inicia systemd y vuelve a intentar." >&2; return 10; }
    [ -r /etc/os-release ] || { echo "No se pudo identificar la distribución Linux; no se modificó el equipo." >&2; return 10; }
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = Enforcing ]; then
      command -v restorecon >/dev/null 2>&1 || { echo "SELinux está Enforcing y falta restorecon; instala policycoreutils antes de instalar RabbitDLP." >&2; return 10; }
    fi
    if command -v aa-status >/dev/null 2>&1 && aa-status --enabled >/dev/null 2>&1; then
      echo "AppArmor está activo. RabbitDLP no altera sus perfiles; revisa journalctl si el servicio queda bloqueado." >&2
    fi
  fi
  if [ -f "$(wazuh_config)" ]; then verify_wazuh_agent || return 12; fi
  year="$(date -u +%Y 2>/dev/null || true)"
  case "$year" in ''|*[!0-9]*) echo "No se pudo validar la hora UTC del sistema." >&2; return 10 ;; esac
  [ "$year" -ge 2020 ] && [ "$year" -le 2100 ] || { echo "La hora del sistema parece incorrecta ($year); corrígela antes de validar TLS." >&2; return 10; }

  if [ "$ACTION" = install ]; then
    for remnant in "$DEST" "$DATA" "$DIAG_DESKTOP" "$DIAG_APP"; do
      if [ -e "$remnant" ] || [ -L "$remnant" ]; then
        echo "Hay restos RabbitDLP en $remnant; no se sobrescribieron. Ejecuta remove o recupera el respaldo antes de reintentar." >&2
        return 11
      fi
    done
    if [ "$OS" = macos ]; then remnant=/Library/LaunchDaemons/io.b89.ferrispector.plist
    else remnant=/etc/systemd/system/b89-ferrispector.service; fi
    if [ -e "$remnant" ] || [ -L "$remnant" ]; then
      echo "Ya existe un servicio RabbitDLP en $remnant; usa upgrade o revisa el intento anterior." >&2
      return 11
    fi
  fi

  package_kb="$(du -sk "$SCRIPT_DIR" 2>/dev/null | awk 'NR==1 {print $1}')"
  existing_kb=0
  if [ "$ACTION" = upgrade ] && [ -d "$DEST" ]; then existing_kb="$(du -sk "$DEST" | awk 'NR==1 {print $1}')"; fi
  available_kb="$(df -Pk / | awk 'END {print $4}')"
  case "$package_kb" in ''|*[!0-9]*) echo "No se pudo medir el tamaño del paquete." >&2; return 10 ;; esac
  case "$existing_kb" in ''|*[!0-9]*) echo "No se pudo medir el release actual." >&2; return 10 ;; esac
  case "$available_kb" in ''|*[!0-9]*) echo "No se pudo calcular el espacio libre en disco." >&2; return 10 ;; esac
  required_kb=$((package_kb + existing_kb + 131072))
  if [ ! -f "$(wazuh_config)" ] && [ "$ACTION" = install ]; then required_kb=$((required_kb + 131072)); fi
  [ "$available_kb" -ge "$required_kb" ] || {
    echo "Espacio insuficiente: hay ${available_kb} KiB libres y se requieren al menos ${required_kb} KiB para instalar o restaurar." >&2
    return 10
  }
  return 0
}

restart_wazuh() {
  if [ "$OS" = macos ]; then
    /Library/Ossec/bin/wazuh-control restart
  else
    systemctl restart wazuh-agent
  fi
}

wazuh_service_is_active() {
  if [ "$OS" = macos ]; then launchctl print system/com.wazuh.agent >/dev/null 2>&1
  else systemctl is-active --quiet wazuh-agent; fi
}

verify_wazuh_agent() {
  if [ "$OS" = macos ]; then keys=/Library/Ossec/etc/client.keys
  else keys=/var/ossec/etc/client.keys; fi
  [ -s "$keys" ] || { echo "Wazuh no está inscrito: falta $keys. Comprueba el administrador y los puertos de registro antes de instalar RabbitDLP." >&2; return 1; }
  wazuh_service_is_active || { echo "El servicio Wazuh no está activo." >&2; return 1; }
}

# Agente Wazuh de un clic (docs/33): con un instalador aprovisionado, la consola entrega el
# administrador y la contraseña de registro y aquí se instala el agente oficial (firma GPG o de
# Apple verificada) con la misma versión que el administrador. Si algo falla después, se desinstala.
WAZUH_AGENT_VERSION=4.14.8
WAZUH_INSTALLED_NOW=false
WAZUH_INSTALL_ATTEMPTED=false
WAZUH_REPO_FILE=""
WAZUH_KEY_FILE=""
WAZUH_REPO_CREATED=false
WAZUH_KEY_CREATED=false
CURRENT_STAGE=preflight
INSTALL_TRANSACTION=false
INSTALL_COMMITTED=false
INSTALL_BACKUP=""
WAZUH_CONFIG_BACKUP=""
WAZUH_CONFIG_CHANGED=false
DEST_CREATED=false
DATA_CREATED=false
UNIT_CREATED=false
DROPIN_CREATED=false
DIAGNOSTIC_CREATED=false
SERVICE_WAS_ACTIVE=false
WAZUH_CONFIG_WAS_PRESENT=false
B89_ENROLLMENT_POSSIBLE=false

log_stage() {
  CURRENT_STAGE="$1"
  printf '%s stage=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$CURRENT_STAGE" >&2
}

fetch_url() { # URL DESTINO
  "$PYTHON" -I -c 'import os, pathlib, sys, time, urllib.request
url, destination = sys.argv[1:]
target = pathlib.Path(destination)
temporary = target.with_name(target.name + ".partial")
last = None
for attempt in range(1, 4):
    try:
        with urllib.request.urlopen(url, timeout=30) as response, temporary.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk: break
                handle.write(chunk)
        if temporary.stat().st_size == 0: raise OSError("empty response")
        os.replace(temporary, target)
        raise SystemExit(0)
    except Exception as error:
        last = error
        try: temporary.unlink()
        except FileNotFoundError: pass
        if attempt < 3: time.sleep(attempt * 2)
print("Download failed after 3 attempts: " + str(last), file=sys.stderr)
raise SystemExit(1)' "$1" "$2"
}

install_wazuh_agent() { # ARCHIVO_CON_ADMINISTRADOR_GRUPO_CONTRASEÑA
  manager="$(sed -n 1p "$1")"; group="$(sed -n 2p "$1")"; password="$(sed -n 3p "$1")"
  [ -n "$manager" ] && [ -n "$group" ] && [ -n "$password" ] || { echo "La consola devolvió datos incompletos para inscribir Wazuh." >&2; return 1; }
  agent_name="$(hostname -s 2>/dev/null || hostname)"
  agent_name="$(printf '%s' "$agent_name" | tr -c 'A-Za-z0-9_.-' '-' | cut -c1-128)"
  work="$(mktemp -d)" || return 1
  echo "Instalando el agente Wazuh $WAZUH_AGENT_VERSION para $manager."
  if [ "$OS" = macos ]; then
    if [ "$ARCH" = arm64 ]; then pkg_arch=arm64; else pkg_arch=intel64; fi
    pkg="$work/wazuh-agent.pkg"
    fetch_url "https://packages.wazuh.com/4.x/macos/wazuh-agent-$WAZUH_AGENT_VERSION-1.$pkg_arch.pkg" "$pkg"
    signature_output="$(pkgutil --check-signature "$pkg" 2>&1)" || {
      rm -rf "$work"; echo "No se pudo validar la firma del paquete de Wazuh." >&2; return 1;
    }
    printf '%s\n' "$signature_output" | grep -Fq 'signed by a developer certificate issued by Apple for distribution' &&
      printf '%s\n' "$signature_output" | grep -Fq '(KLZK8P68R5)' || {
        rm -rf "$work"; echo "El paquete Wazuh no tiene una firma de distribución válida de Wazuh, Inc. (Team ID KLZK8P68R5)." >&2; return 1;
      }
    ( umask 077; printf 'WAZUH_MANAGER=%s\nWAZUH_AGENT_GROUP=%s\nWAZUH_AGENT_NAME=%s\nWAZUH_REGISTRATION_PASSWORD=%s\n' \
        "$manager" "$group" "$agent_name" "$password" > /tmp/wazuh_envs ) || { rm -rf "$work"; return 1; }
    WAZUH_INSTALL_ATTEMPTED=true
    installer -pkg "$pkg" -target / || { rm -f /tmp/wazuh_envs; rm -rf "$work"; return 1; }
    rm -f /tmp/wazuh_envs
    WAZUH_INSTALLED_NOW=true
    printf '%s' "$password" > /Library/Ossec/etc/authd.pass; chmod 0640 /Library/Ossec/etc/authd.pass
    /Library/Ossec/bin/wazuh-control restart >/dev/null 2>&1 || /Library/Ossec/bin/wazuh-control start
  else
    key="$work/wazuh.key"
    if ! fetch_url https://packages.wazuh.com/key/GPG-KEY-WAZUH "$key"; then
      rm -rf "$work"; echo "No se pudo descargar la clave de firma Wazuh tras 3 intentos; revisa red, proxy y TLS." >&2; return 1
    fi
    if command -v apt-get >/dev/null 2>&1; then
      command -v gpg >/dev/null 2>&1 || { rm -rf "$work"; echo "Falta gpg para verificar el paquete de Wazuh (instala gnupg)." >&2; return 1; }
      fingerprint="$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1 == "pub" { count++; primary=1; next } $1 == "sub" { primary=0 } $1 == "fpr" && primary { print $10; primary=0 } END { if (count != 1) print "INVALID" }')"
      [ "$fingerprint" = 0DCFCA5547B19D2A6099506096B3EE5F29111145 ] || { rm -rf "$work"; echo "La huella de la clave de firma Wazuh no coincide." >&2; return 1; }
      WAZUH_KEY_FILE=/usr/share/keyrings/b89-rabbitdlp-wazuh.gpg
      WAZUH_REPO_FILE=/etc/apt/sources.list.d/b89-rabbitdlp-wazuh.list
      if [ -e "$WAZUH_KEY_FILE" ] || [ -L "$WAZUH_KEY_FILE" ] || [ -e "$WAZUH_REPO_FILE" ] || [ -L "$WAZUH_REPO_FILE" ]; then
        rm -rf "$work"; echo "Ya existe un repositorio RabbitDLP/Wazuh; no se sobrescribió: $WAZUH_REPO_FILE" >&2; return 1
      fi
      mkdir -p /usr/share/keyrings /etc/apt/sources.list.d || { rm -rf "$work"; return 1; }
      gpg --batch --yes --dearmor -o "$WAZUH_KEY_FILE" "$key" || { rm -f "$WAZUH_KEY_FILE"; rm -rf "$work"; return 1; }
      WAZUH_KEY_CREATED=true
      chmod 0644 "$WAZUH_KEY_FILE" || { rm -rf "$work"; return 1; }
      printf '%s\n' 'deb [signed-by=/usr/share/keyrings/b89-rabbitdlp-wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > "$WAZUH_REPO_FILE" || { rm -f "$WAZUH_REPO_FILE"; rm -rf "$work"; return 1; }
      WAZUH_REPO_CREATED=true
      apt-get update -o Dir::Etc::sourcelist=sources.list.d/b89-rabbitdlp-wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o Acquire::Retries=2 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 || { rm -rf "$work"; return 1; }
      WAZUH_INSTALL_ATTEMPTED=true
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 -y install "wazuh-agent=$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
      command -v gpg >/dev/null 2>&1 || { rm -rf "$work"; echo "Falta gpg para verificar el paquete de Wazuh." >&2; return 1; }
      fingerprint="$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1 == "pub" { count++; primary=1; next } $1 == "sub" { primary=0 } $1 == "fpr" && primary { print $10; primary=0 } END { if (count != 1) print "INVALID" }')"
      [ "$fingerprint" = 0DCFCA5547B19D2A6099506096B3EE5F29111145 ] || { rm -rf "$work"; echo "La huella de la clave de firma Wazuh no coincide." >&2; return 1; }
      WAZUH_KEY_FILE=/etc/pki/rpm-gpg/RPM-GPG-KEY-B89-WAZUH
      WAZUH_REPO_FILE=/etc/yum.repos.d/b89-rabbitdlp-wazuh.repo
      if [ -e "$WAZUH_KEY_FILE" ] || [ -L "$WAZUH_KEY_FILE" ] || [ -e "$WAZUH_REPO_FILE" ] || [ -L "$WAZUH_REPO_FILE" ]; then
        rm -rf "$work"; echo "Ya existe un repositorio RabbitDLP/Wazuh; no se sobrescribió: $WAZUH_REPO_FILE" >&2; return 1
      fi
      install -d -m 0755 /etc/pki/rpm-gpg /etc/yum.repos.d || { rm -rf "$work"; return 1; }
      install -m 0644 "$key" "$WAZUH_KEY_FILE" || { rm -f "$WAZUH_KEY_FILE"; rm -rf "$work"; return 1; }; WAZUH_KEY_CREATED=true
      printf '[wazuh]\ngpgcheck=1\ngpgkey=file://%s\nenabled=1\nname=Wazuh\nbaseurl=https://packages.wazuh.com/4.x/yum/\n' "$WAZUH_KEY_FILE" > "$WAZUH_REPO_FILE" || { rm -f "$WAZUH_REPO_FILE"; rm -rf "$work"; return 1; }
      WAZUH_REPO_CREATED=true
      if command -v dnf >/dev/null 2>&1; then manager_cmd=dnf; else manager_cmd=yum; fi
      WAZUH_INSTALL_ATTEMPTED=true
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        "$manager_cmd" -y --setopt=timeout=30 --setopt=retries=2 --setopt=lock_timeout=60 install "wazuh-agent-$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    elif command -v zypper >/dev/null 2>&1; then
      command -v gpg >/dev/null 2>&1 || { rm -rf "$work"; echo "Falta gpg para verificar el paquete de Wazuh." >&2; return 1; }
      fingerprint="$(gpg --batch --show-keys --with-colons "$key" | awk -F: '$1 == "pub" { count++; primary=1; next } $1 == "sub" { primary=0 } $1 == "fpr" && primary { print $10; primary=0 } END { if (count != 1) print "INVALID" }')"
      [ "$fingerprint" = 0DCFCA5547B19D2A6099506096B3EE5F29111145 ] || { rm -rf "$work"; echo "La huella de la clave de firma Wazuh no coincide." >&2; return 1; }
      WAZUH_KEY_FILE=/etc/pki/rpm-gpg/RPM-GPG-KEY-B89-WAZUH
      WAZUH_REPO_FILE=/etc/zypp/repos.d/b89-rabbitdlp-wazuh.repo
      if [ -e "$WAZUH_KEY_FILE" ] || [ -L "$WAZUH_KEY_FILE" ] || [ -e "$WAZUH_REPO_FILE" ] || [ -L "$WAZUH_REPO_FILE" ]; then
        rm -rf "$work"; echo "Ya existe un repositorio RabbitDLP/Wazuh; no se sobrescribió: $WAZUH_REPO_FILE" >&2; return 1
      fi
      install -d -m 0755 /etc/pki/rpm-gpg /etc/zypp/repos.d || { rm -rf "$work"; return 1; }
      install -m 0644 "$key" "$WAZUH_KEY_FILE" || { rm -f "$WAZUH_KEY_FILE"; rm -rf "$work"; return 1; }; WAZUH_KEY_CREATED=true
      printf '[wazuh]\nname=Wazuh\nenabled=1\nautorefresh=1\nbaseurl=https://packages.wazuh.com/4.x/yum/\ntype=rpm-md\ngpgcheck=1\ngpgkey=file://%s\n' "$WAZUH_KEY_FILE" > "$WAZUH_REPO_FILE" || { rm -f "$WAZUH_REPO_FILE"; rm -rf "$work"; return 1; }
      WAZUH_REPO_CREATED=true
      WAZUH_INSTALL_ATTEMPTED=true
      WAZUH_MANAGER="$manager" WAZUH_AGENT_GROUP="$group" WAZUH_AGENT_NAME="$agent_name" WAZUH_REGISTRATION_PASSWORD="$password" \
        zypper --non-interactive --lock-timeout 60 install "wazuh-agent=$WAZUH_AGENT_VERSION-1" || { rm -rf "$work"; return 1; }
    else
      rm -rf "$work"; echo "No se reconoce el gestor de paquetes de esta distribución para instalar Wazuh." >&2; return 1
    fi
    WAZUH_INSTALLED_NOW=true
    ( umask 077; printf '%s' "$password" > /var/ossec/etc/authd.pass ) || { rm -rf "$work"; return 1; }
    chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || { rm -rf "$work"; return 1; }
    chmod 0640 /var/ossec/etc/authd.pass || { rm -rf "$work"; return 1; }
    systemctl daemon-reload || { rm -rf "$work"; return 1; }
    systemctl enable wazuh-agent || { rm -rf "$work"; return 1; }
    systemctl restart wazuh-agent || { rm -rf "$work"; return 1; }
  fi
  if [ -f "$(wazuh_config)" ]; then verify_wazuh_agent || return 12; fi
  password=''
  rm -rf "$work"
  # Espera al registro (client.keys con contenido) hasta 60 s.
  if [ "$OS" = macos ]; then keys=/Library/Ossec/etc/client.keys; else keys=/var/ossec/etc/client.keys; fi
  waited=0
  while [ ! -s "$keys" ] && [ "$waited" -lt 60 ]; do sleep 2; waited=$((waited + 2)); done
  [ -s "$keys" ] || { echo "Wazuh no se registró con $manager en 60 segundos. Revisa DNS, proxy/red y TCP 1515 antes de reintentar." >&2; return 1; }
  return 0
}

check_wazuh_manager_reachability() { # HOSTNAME
  "$PYTHON" -I -c 'import socket, sys
host = sys.argv[1]
failed = []
for port in (1515, 1514):
    try:
        with socket.create_connection((host, port), timeout=5): pass
    except OSError:
        failed.append(str(port))
if failed:
    print("No hay conexión TCP directa con el administrador Wazuh " + host + " en los puertos " + ", ".join(failed) + ".")
    raise SystemExit(1)' "$1"
}

remove_wazuh_installed_now() {
  [ "$WAZUH_INSTALLED_NOW" = true ] || return 0
  [ "$ACTION" = remove ] || echo "Deshaciendo: se desinstala el agente Wazuh instalado en este intento." >&2
  if [ "$OS" = macos ]; then
    /Library/Ossec/bin/wazuh-control stop >/dev/null 2>&1 || true
    launchctl bootout system/com.wazuh.agent >/dev/null 2>&1 || true
    rm -rf /Library/Ossec /Library/LaunchDaemons/com.wazuh.agent.plist /Library/StartupItems/WAZUH || return 1
    pkgutil --forget com.wazuh.pkg.wazuh-agent >/dev/null 2>&1 || return 1
  elif command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 purge -y wazuh-agent || return 1
  elif command -v dnf >/dev/null 2>&1; then dnf -y --setopt=lock_timeout=60 remove wazuh-agent || return 1
  elif command -v yum >/dev/null 2>&1; then yum -y --setopt=lock_timeout=60 remove wazuh-agent || return 1
  elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive --lock-timeout 60 remove wazuh-agent || return 1
  else
    echo "No se encontró un gestor compatible para retirar Wazuh." >&2
    return 1
  fi
  WAZUH_INSTALLED_NOW=false
}

wazuh_package_present() {
  if [ "$OS" = macos ]; then
    pkgutil --pkg-info com.wazuh.pkg.wazuh-agent >/dev/null 2>&1
  elif command -v apt-get >/dev/null 2>&1 && command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -q 'install ok installed'
  elif command -v rpm >/dev/null 2>&1; then
    rpm -q wazuh-agent >/dev/null 2>&1
  else
    return 1
  fi
}

cleanup_wazuh_repository() {
  [ "$WAZUH_REPO_CREATED" = true ] || [ "$WAZUH_KEY_CREATED" = true ] || return 0
  if wazuh_package_present; then
    echo "Se conserva el repositorio Wazuh porque el paquete sigue instalado." >&2
    return 1
  fi
  if [ "$WAZUH_REPO_CREATED" = true ]; then rm -f -- "$WAZUH_REPO_FILE" || return 1; fi
  if [ "$WAZUH_KEY_CREATED" = true ]; then rm -f -- "$WAZUH_KEY_FILE" || return 1; fi
  WAZUH_REPO_CREATED=false
  WAZUH_KEY_CREATED=false
  return 0
}

remove_localfile() {
  cfg="$(wazuh_config)"
  [ -f "$cfg" ] || return 0
  "$PYTHON" - "$cfg" "$MARK_BEGIN" "$MARK_END" <<'PY'
import os, pathlib, re, stat, sys, xml.etree.ElementTree as ET
path=pathlib.Path(sys.argv[1]); text=path.read_text(encoding='utf-8'); begin,end=sys.argv[2:]
updated=re.sub(re.escape(begin)+r".*?"+re.escape(end), "", text, flags=re.S)
if updated != text:
    ET.fromstring(updated)
    temporary=path.with_name(path.name+f".rabbitdlp.{os.getpid()}.tmp")
    temporary.write_text(updated, encoding='utf-8')
    os.chmod(temporary, stat.S_IMODE(path.stat().st_mode))
    os.replace(temporary, path)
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
  # El agente Wazuh es compartido con el resto del SOC y se conserva por defecto.
  # Solo una petición administrativa explícita puede desinstalarlo.
  if [ "${RABBITDLP_REMOVE_WAZUH:-0}" = 1 ] && [ "${RABBITDLP_KEEP_WAZUH:-0}" != 1 ]; then
    WAZUH_INSTALLED_NOW=true
    remove_wazuh_installed_now
    if [ "$OS" = macos ]; then
      rm -f /Library/LaunchDaemons/com.wazuh.agent.plist || exit 70
    else
      rm -rf /var/ossec || exit 70
      rm -f /etc/apt/sources.list.d/b89-rabbitdlp-wazuh.list /usr/share/keyrings/b89-rabbitdlp-wazuh.gpg \
        /etc/yum.repos.d/b89-rabbitdlp-wazuh.repo /etc/zypp/repos.d/b89-rabbitdlp-wazuh.repo \
        /etc/pki/rpm-gpg/RPM-GPG-KEY-B89-WAZUH || exit 70
    fi
  else
    remove_localfile
    if wazuh_service_is_active; then restart_wazuh; fi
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
  if [ "${RABBITDLP_REMOVE_WAZUH:-0}" = 1 ] && [ "${RABBITDLP_KEEP_WAZUH:-0}" != 1 ]; then
    echo 'Se quitó el agente Wazuh porque se solicitó explícitamente.'
  else
    echo 'Se conservó el agente Wazuh.'
  fi
  exit 0
fi

[ -x "$SCRIPT_DIR/bin/yr" ] || { echo "Falta el motor YARA-X del paquete. Ejecuta el instalador desde el paquete extraído." >&2; exit 1; }
[ -f "$SCRIPT_DIR/policy/dlp-rules.yarc" ] || { echo "Faltan las reglas compiladas del paquete." >&2; exit 1; }
[ -f "$SCRIPT_DIR/manifest.json" ] || { echo "Falta manifest.json; verifica que el paquete sea oficial para esta plataforma." >&2; exit 1; }
[ -f "$SCRIPT_DIR/package_contract.py" ] || { echo "Falta package_contract.py; el paquete no es un candidato vigente." >&2; exit 1; }
# Contrato compartido con los constructores (esquema b89.rabbitdlp.package-manifest/1):
# plataforma, arquitectura y hashes del motor, reglas y huellas, antes de tocar el equipo.
"$PYTHON" -I "$SCRIPT_DIR/package_contract.py" check "$SCRIPT_DIR" "$OS" "$ARCH"
preflight_platform || exit $?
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
  install -m 0755 "$SCRIPT_DIR/install-unix-endpoint.sh" "$DEST/install-unix-endpoint.sh"
  uninstall_tmp="$DEST/.uninstall.sh.tmp.$$"
  cat > "$uninstall_tmp" <<'UNINSTALL'
#!/bin/sh
# Quita RabbitDLP local (conserva Wazuh y la cuarentena); requiere el código de desinstalación B89.
exec sh /opt/b89/ferrispector/install-unix-endpoint.sh remove
UNINSTALL
  chmod 0755 "$uninstall_tmp"
  mv -f "$uninstall_tmp" "$DEST/uninstall.sh"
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
    launchctl bootstrap system /Library/LaunchDaemons/io.b89.ferrispector.plist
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
    if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = Enforcing ]; then
      restorecon -RF "$DEST" "$DATA" /etc/systemd/system/b89-ferrispector.service /etc/systemd/system/b89-ferrispector.service.d
    fi
    systemctl daemon-reload
    systemctl enable --now b89-ferrispector.service
  fi
}

service_is_active() {
  if [ "$OS" = macos ]; then
    launchctl print system/io.b89.ferrispector 2>/dev/null | grep -Eq 'state = running|pid = [1-9][0-9]*'
  else
    systemctl is-active --quiet b89-ferrispector.service
  fi
}

stop_service_checked() {
  if [ "$OS" = macos ]; then
    launchctl print system/io.b89.ferrispector >/dev/null 2>&1 || return 0
    launchctl bootout system/io.b89.ferrispector
  else
    service_state="$(systemctl show --property=ActiveState b89-ferrispector.service 2>/dev/null)" || {
      echo "No se pudo consultar el estado de systemd durante el rollback." >&2
      return 1
    }
    case "$service_state" in
      ActiveState=active|ActiveState=activating|ActiveState=reloading|ActiveState=deactivating) systemctl stop b89-ferrispector.service ;;
      ActiveState=inactive|ActiveState=failed|ActiveState=unknown|ActiveState=not-found) return 0 ;;
      *) echo "Systemd devolvió un estado inesperado para RabbitDLP: $service_state" >&2; return 1 ;;
    esac
  fi
}

remove_service_registration() {
  if [ "$OS" = macos ]; then
    stop_service_checked || return 1
    rm -f /Library/LaunchDaemons/io.b89.ferrispector.plist
    return $?
  fi

  # `systemctl enable --now` may create the wants symlink even when starting the daemon fails.
  # Remove only the symlink owned by this unit so a failed new install cannot leave a ghost unit.
  systemctl disable b89-ferrispector.service >/dev/null 2>&1 || true
  wants=/etc/systemd/system/multi-user.target.wants/b89-ferrispector.service
  remove_service_enable_link "$wants" || return 1
  rm -f /etc/systemd/system/b89-ferrispector.service || return 1
  systemctl daemon-reload
}

remove_service_enable_link() { # SYMLINK_PATH
  wants="$1"
  if [ -L "$wants" ]; then
    wants_target="$(readlink "$wants" 2>/dev/null || true)"
    case "$wants_target" in
      ../b89-ferrispector.service|/etc/systemd/system/b89-ferrispector.service) rm -f "$wants" || return 1 ;;
      *) echo "Se conserva el enlace de systemd inesperado: $wants -> $wants_target" >&2; return 1 ;;
    esac
  elif [ -e "$wants" ]; then
    echo "Se conserva el archivo inesperado de systemd: $wants" >&2
    return 1
  fi
  return 0
}

resume_service() {
  if [ "$OS" = macos ]; then launchctl bootstrap system /Library/LaunchDaemons/io.b89.ferrispector.plist
  else systemctl start b89-ferrispector.service; fi
}

verify_service() {
  if ! service_is_active; then
    echo "RabbitDLP no quedó activo después de iniciar el servicio. Revisa el registro de instalación y el diagnóstico del servicio." >&2
    return 1
  fi
}

begin_transaction() {
  INSTALL_BACKUP="$(mktemp -d "/var/tmp/rabbitdlp-${ACTION}.XXXXXX")" || {
    echo "No se pudo crear un área de respaldo segura para la transacción." >&2
    return 12
  }
  chmod 0700 "$INSTALL_BACKUP" || { rm -rf "$INSTALL_BACKUP"; INSTALL_BACKUP=""; return 12; }
  INSTALL_TRANSACTION=true
  if [ "$ACTION" = upgrade ]; then
    log_stage backup
    if ! cp -Rp "$DEST" "$INSTALL_BACKUP/release"; then
      echo "No se pudo respaldar RabbitDLP; no se inició la actualización. Respaldo parcial: $INSTALL_BACKUP" >&2
      INSTALL_TRANSACTION=false
      return 12
    fi
    if service_is_active; then SERVICE_WAS_ACTIVE=true; fi
    if [ "$OS" = linux ] && [ -e /etc/systemd/system/b89-ferrispector.service.d ]; then
      if ! cp -Rp /etc/systemd/system/b89-ferrispector.service.d "$INSTALL_BACKUP/dropin"; then
        echo "No se pudo respaldar el drop-in de systemd; no se inició la actualización. Respaldo: $INSTALL_BACKUP" >&2
        INSTALL_TRANSACTION=false
        return 12
      fi
      DROPIN_CREATED=false
    elif [ "$OS" = linux ]; then
      DROPIN_CREATED=true
    fi
  elif [ -f "$(wazuh_config)" ]; then
    WAZUH_CONFIG_WAS_PRESENT=true
    WAZUH_CONFIG_BACKUP="$INSTALL_BACKUP/ossec.conf"
    if ! cp -p "$(wazuh_config)" "$WAZUH_CONFIG_BACKUP"; then
      echo "No se pudo respaldar la configuración Wazuh; no se inició la instalación. Respaldo: $INSTALL_BACKUP" >&2
      INSTALL_TRANSACTION=false
      return 12
    fi
  fi
  trap 'finish_transaction $?' 0
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  return 0
}

finish_transaction() {
  transaction_status="$1"
  trap - 0 INT TERM HUP
  [ "$INSTALL_TRANSACTION" = true ] || exit "$transaction_status"
  if [ "$INSTALL_COMMITTED" = true ]; then
    rm -rf -- "$INSTALL_BACKUP" || { echo "No se pudo borrar el respaldo temporal; revisa $INSTALL_BACKUP." >&2; exit 70; }
    exit "$transaction_status"
  fi
  [ "$transaction_status" -ne 0 ] || transaction_status=1
  failed_stage="$CURRENT_STAGE"
  case "$failed_stage" in
    preflight) transaction_status=10 ;;
    backup) transaction_status=12 ;;
    wazuh-install) transaction_status=30 ;;
    initialize) transaction_status=60 ;;
    stop-service|start-service|restart-wazuh|verify-service) transaction_status=50 ;;
    *) transaction_status=40 ;;
  esac
  log_stage rollback
  rollback_failed=false
  preserve_backup=false
  set +e
  echo "RabbitDLP: falló la etapa $failed_stage; comienza rollback. Respaldo: $INSTALL_BACKUP" >&2
  if [ "$ACTION" = upgrade ]; then
    stop_service_checked || rollback_failed=true
    release_restored=false
    if [ "$rollback_failed" = false ]; then
      if rm -rf -- "$DEST" && cp -Rp "$INSTALL_BACKUP/release" "$DEST"; then
        release_restored=true
      else
        rollback_failed=true
      fi
    fi
    if [ "$OS" = linux ]; then
      if [ -d "$INSTALL_BACKUP/dropin" ]; then
        rm -rf -- /etc/systemd/system/b89-ferrispector.service.d
        cp -Rp "$INSTALL_BACKUP/dropin" /etc/systemd/system/b89-ferrispector.service.d || rollback_failed=true
      elif [ "$DROPIN_CREATED" = true ]; then
        rm -rf -- /etc/systemd/system/b89-ferrispector.service.d || rollback_failed=true
      fi
    fi
    if [ "$OS" = linux ]; then systemctl daemon-reload || rollback_failed=true; fi
    if [ "$SERVICE_WAS_ACTIVE" = true ] && [ "$release_restored" = true ]; then
      resume_service || rollback_failed=true
      verify_service || rollback_failed=true
    fi
  else
    stop_service_checked || rollback_failed=true
    if [ "$OS" = macos ]; then
      if [ "$UNIT_CREATED" = true ]; then remove_service_registration || rollback_failed=true; fi
      if [ "$DIAGNOSTIC_CREATED" = true ]; then rm -rf -- "$DIAG_APP" || rollback_failed=true; fi
    else
      if [ "$UNIT_CREATED" = true ]; then remove_service_registration || rollback_failed=true; fi
      if [ "$DROPIN_CREATED" = true ]; then rm -rf -- /etc/systemd/system/b89-ferrispector.service.d || rollback_failed=true; fi
      if [ "$DIAGNOSTIC_CREATED" = true ]; then rm -f "$DIAG_DESKTOP" || rollback_failed=true; fi
      if [ "$UNIT_CREATED" != true ]; then systemctl daemon-reload || rollback_failed=true; fi
    fi
    if [ "$WAZUH_CONFIG_CHANGED" = true ]; then
      if [ "$WAZUH_CONFIG_WAS_PRESENT" = true ] && [ -f "$WAZUH_CONFIG_BACKUP" ]; then
        cp -p "$WAZUH_CONFIG_BACKUP" "$(wazuh_config)" || rollback_failed=true
      elif [ -f "$(wazuh_config)" ]; then
        remove_localfile || rollback_failed=true
      fi
      if [ "$WAZUH_CONFIG_WAS_PRESENT" = true ]; then restart_wazuh || rollback_failed=true; fi
    fi
    if [ "$B89_ENROLLMENT_POSSIBLE" = true ] && [ -d "$DATA" ]; then
      cp -Rp "$DATA" "$INSTALL_BACKUP/rabbitdlp-data" || rollback_failed=true
      preserve_backup=true
      echo "La inscripción B89 pudo completarse antes del fallo; conserva datos en $INSTALL_BACKUP/rabbitdlp-data y revoca ese endpoint desde la consola." >&2
    fi
    if [ "$WAZUH_INSTALL_ATTEMPTED" = true ] && wazuh_package_present; then
      if [ -s /var/ossec/etc/client.keys ] || [ -s /Library/Ossec/etc/client.keys ]; then
        echo "Wazuh alcanzó a registrarse y se conserva para evitar una inscripción huérfana; comprueba y revoca el endpoint si procede." >&2
        preserve_backup=true
      else
        WAZUH_INSTALLED_NOW=true
        remove_wazuh_installed_now || rollback_failed=true
      fi
    fi
    if [ "$WAZUH_INSTALLED_NOW" = false ]; then cleanup_wazuh_repository || rollback_failed=true; fi
    if [ "$DEST_CREATED" = true ]; then rm -rf -- "$DEST" || rollback_failed=true; fi
    if [ "$DATA_CREATED" = true ]; then
      if [ "$preserve_backup" = true ]; then rm -rf -- "$DATA" || rollback_failed=true
      else rm -rf -- "$DATA" || rollback_failed=true; fi
    fi
  fi
  if [ "$rollback_failed" = true ] || [ "$preserve_backup" = true ]; then
    echo "Rollback incompleto o requiere revocación remota. Se conserva el respaldo en $INSTALL_BACKUP; corrige el estado indicado antes de reintentar." >&2
    exit 70
  fi
  rm -rf -- "$INSTALL_BACKUP" || { echo "No se pudo borrar el respaldo temporal; revisa $INSTALL_BACKUP." >&2; exit 70; }
  exit "$transaction_status"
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
  begin_transaction || exit $?
  log_stage stop-service
  stop_service_checked || { echo "No se pudo detener RabbitDLP; revisa el servicio y reintenta." >&2; exit 50; }
  log_stage replace-release
  install_release_files
  log_stage start-service
  start_service || { echo "No se pudo iniciar RabbitDLP con el nuevo release; se restaurará el anterior." >&2; exit 50; }
  log_stage verify-service
  verify_service || exit 50
  INSTALL_COMMITTED=true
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
[ ! -e "$CONFIG" ] || { echo "Ferrispector ya tiene configuración. Usa 'remove' antes de reinstalar." >&2; exit 1; }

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
if [ ! -f "$(wazuh_config)" ] && [ -n "$WAZUH_FILE" ]; then
  manager_addr="$(sed -n 1p "$WAZUH_FILE")"
  check_wazuh_manager_reachability "$manager_addr" || {
    rm -f "$WAZUH_FILE"
    echo "No se modificó el equipo. Comprueba DNS, VPN/firewall y los puertos de registro Wazuh TCP 1515 y eventos TCP 1514." >&2
    exit 10
  }
fi
if begin_transaction; then :; else
  transaction_status=$?
  rm -f "$WAZUH_FILE"
  exit "$transaction_status"
fi
if [ ! -f "$(wazuh_config)" ]; then
  if [ -z "$WAZUH_FILE" ] || [ ! -s "$WAZUH_FILE" ]; then
    rm -f "$WAZUH_FILE"
    echo "Instala y conecta primero el agente Wazuh; no se modificó el equipo." >&2; exit 1
  fi
  log_stage wazuh-install
  if ! install_wazuh_agent "$WAZUH_FILE"; then
    rm -f "$WAZUH_FILE"
    echo "RabbitDLP no se instaló porque falló Wazuh. Se ejecutará rollback y se informará de cualquier inscripción remota." >&2
    exit 30
  fi
fi
rm -f "$WAZUH_FILE"
DATA_CREATED=false
[ -d "$DATA" ] || DATA_CREATED=true
log_stage create-data
install -d -o root -g wheel -m 0700 "$DATA" 2>/dev/null || install -d -o root -g root -m 0700 "$DATA"
DEST_CREATED=true
DIAGNOSTIC_CREATED=true
log_stage install-release
install_release_files
log_stage initialize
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
if [ -n "$CONTROL_URL" ] && [ -n "$TOKEN_FILE" ]; then B89_ENROLLMENT_POSSIBLE=true; fi
"$PYTHON" "$DEST/ferrispector.py" init --config "$CONFIG" --release "$DEST" --data "$DATA" "$@" || {
  echo "Falló la inicialización RabbitDLP; se ejecutará rollback. Si el alta remota llegó a completarse, se indicará cómo revocarla." >&2
  exit 60
}
chmod 0600 "$CONFIG" "$DATA/fingerprints.sha256" "$DATA/events.jsonl"

CFG="$(wazuh_config)"
log_stage configure-wazuh
WAZUH_CONFIG_CHANGED=true
"$PYTHON" - "$CFG" "$DATA/events.jsonl" "$MARK_BEGIN" "$MARK_END" <<'PY'
import os, pathlib, stat, sys, xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
path=pathlib.Path(sys.argv[1]); text=path.read_text(encoding='utf-8'); begin,end=sys.argv[3:]
if begin not in text:
    block=f"\n  {begin}\n  <localfile><location>{escape(sys.argv[2])}</location><log_format>json</log_format></localfile>\n  {end}\n"
    if "</ossec_config>" not in text: raise SystemExit("Wazuh ossec.conf no contiene el cierre esperado.")
    text=text.replace("</ossec_config>", block+"</ossec_config>", 1)
ET.fromstring(text)
backup=path.with_suffix(path.suffix+".b89-backup")
if not backup.exists():
    backup.write_text(path.read_text(encoding='utf-8'), encoding='utf-8')
    os.chmod(backup, 0o600)
temporary=path.with_name(path.name+f".rabbitdlp.{os.getpid()}.tmp")
temporary.write_text(text, encoding='utf-8')
os.chmod(temporary, stat.S_IMODE(path.stat().st_mode))
os.replace(temporary, path)
PY

if [ "$OS" = macos ]; then
  UNIT_CREATED=true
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
  chown root:wheel /Library/LaunchDaemons/io.b89.ferrispector.plist
  chmod 0644 /Library/LaunchDaemons/io.b89.ferrispector.plist
  plutil -lint /Library/LaunchDaemons/io.b89.ferrispector.plist
else
  UNIT_CREATED=true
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
log_stage start-service
if [ "$OS" = linux ]; then DROPIN_CREATED=true; fi
start_service
log_stage restart-wazuh
restart_wazuh
log_stage verify-service
verify_service || exit 50
verify_wazuh_agent || exit 50
INSTALL_COMMITTED=true
if [ "$SCOPE" = fixed-volumes ]; then
  echo "RabbitDLP está instalado en modo detección y revisa los volúmenes locales fijos, sin sistema, programas ni cachés. El servicio opera como administrador para poder leerlos."
else
  echo "RabbitDLP está instalado y vigila únicamente las carpetas aprobadas. El servicio opera como administrador para poder leerlas."
fi
