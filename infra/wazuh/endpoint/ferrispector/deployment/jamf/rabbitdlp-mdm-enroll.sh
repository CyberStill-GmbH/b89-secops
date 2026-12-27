#!/bin/sh
# Script de plantilla para Jamf u otro MDM de macOS.
# Lee la clave desde el archivo indicado por el perfil; no la escribe en el log.
set -eu
TOKEN_FILE="${RABBITDLP_ENROLLMENT_TOKEN_FILE:-/Library/Application Support/RabbitDLP/enrollment.token}"
CONTROL_PLANE_URL="${RABBITDLP_CONTROL_PLANE_URL:-}"
WATCH_ROOT="${RABBITDLP_WATCH_ROOT:-}"
PACKAGE="${RABBITDLP_PACKAGE:-}"
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
[ -n "$CONTROL_PLANE_URL" ] || { echo "RABBITDLP_CONTROL_PLANE_URL is required" >&2; exit 2; }
[ -n "$WATCH_ROOT" ] || { echo "RABBITDLP_WATCH_ROOT is required" >&2; exit 2; }
exec /usr/bin/python3 "$HERE/../silent_install.py" \
  --token-file "$TOKEN_FILE" \
  --control-plane-url "$CONTROL_PLANE_URL" \
  --watch-root "$WATCH_ROOT" \
  ${PACKAGE:+--package "$PACKAGE"} \
  "$@"
