#!/bin/sh
# Paso con privilegios de los instaladores gráficos de RabbitDLP (.run de Linux y .pkg de macOS).
#
#   rabbitdlp-setup-root.sh DIRECTORIO_DEL_PAQUETE install --watch-root RUTA... --control-plane-url URL
#   rabbitdlp-setup-root.sh DIRECTORIO_DEL_PAQUETE upgrade
#
# En install la clave de inscripción llega por la entrada estándar (una línea). Se guarda en un
# archivo de root con permisos 0600 que ferrispector.py lee una sola vez y borra. Toda la salida
# queda además en un registro solo para administradores.
set -eu
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin
export PATH

[ "$(id -u)" -eq 0 ] || { echo 'Este paso necesita permisos de administrador.' >&2; exit 1; }
[ "$#" -ge 2 ] || { echo 'Uso: rabbitdlp-setup-root.sh DIRECTORIO install|upgrade [opciones]' >&2; exit 2; }
PAYLOAD_DIR="$1"; MODE="$2"; shift 2
[ -f "$PAYLOAD_DIR/install-unix-endpoint.sh" ] || { echo 'El paquete de RabbitDLP está incompleto.' >&2; exit 1; }
case "$MODE" in install|upgrade) ;; *) echo "Modo no admitido: $MODE" >&2; exit 2 ;; esac

if [ "$(uname -s)" = Darwin ]; then LOG=/Library/Logs/B89/rabbitdlp-setup.log; else LOG=/var/log/b89-rabbitdlp-setup.log; fi
mkdir -p "$(dirname "$LOG")"
if [ -f "$LOG" ] && [ "$(wc -c < "$LOG" | tr -d '[:space:]')" -gt 4194304 ]; then
  mv -f "$LOG" "$LOG.1"
  chmod 0600 "$LOG.1"
fi
: >> "$LOG"; chmod 0600 "$LOG"

WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT HUP INT TERM

run_logged() {
  stage="$1"; shift
  printf '%s stage=%s status=started\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$stage" >> "$LOG"
  # La salida va al registro y a quien llamó (el asistente la muestra si algo falla).
  { "$@" 2>&1; echo "rabbitdlp-exit:$?" ; } | tee -a "$LOG" > "$WORK/out"
  cat "$WORK/out" | grep -v '^rabbitdlp-exit:' || true
  code="$(sed -n 's/^rabbitdlp-exit://p' "$WORK/out" | tail -n 1)"
  printf '%s stage=%s status=finished exit=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$stage" "${code:-1}" >> "$LOG"
  return "${code:-1}"
}

printf '%s RabbitDLP %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$MODE" >> "$LOG"
if [ "$MODE" = upgrade ]; then
  run_logged 'RabbitDLP upgrade' sh "$PAYLOAD_DIR/install-unix-endpoint.sh" upgrade
else
  IFS= read -r TOKEN || TOKEN=''
  [ -n "$TOKEN" ] || { echo 'No se recibió la clave de inscripción.' >&2; exit 1; }
  TOKEN_FILE="$WORK/enrollment-token"
  printf '%s\n' "$TOKEN" > "$TOKEN_FILE"
  TOKEN=''
  chmod 0600 "$TOKEN_FILE"
  run_logged 'RabbitDLP install' sh "$PAYLOAD_DIR/install-unix-endpoint.sh" install "$@" --enrollment-token-file "$TOKEN_FILE"
fi
