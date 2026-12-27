#!/bin/sh
# Instalación silenciosa de RabbitDLP para MDM en macOS y Linux.
# La clave llega por archivo o por entorno; este script no la registra ni la pasa
# como argumento. El modo --dry-run solo comprueba el contrato.
set -eu
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
PYTHON="$(command -v python3 || true)"
[ -n "$PYTHON" ] || { echo "Se requiere Python 3." >&2; exit 1; }
exec "$PYTHON" "$HERE/silent_install.py" "$@"
