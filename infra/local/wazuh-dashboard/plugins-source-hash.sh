#!/usr/bin/env bash
# Imprime la huella SHA-256 de las fuentes de los plugins B89 (b89_ops y b89_i18n) que compila
# build-plugins.sh. build-plugins.sh la guarda junto a los zips (plugins-dist/b89-plugins.source-sha256)
# y deploy-host.sh la compara antes de usar un zip enviado: un zip sin huella o compilado desde otras
# fuentes se descarta y se recompila. Así un zip viejo olvidado en plugins-dist (ignorado por git, pero
# incluido en el tar de ship.sh) no puede volver a publicar una consola antigua.
#
#   bash infra/local/wazuh-dashboard/plugins-source-hash.sh
#
# Mismas exclusiones que build-plugins.sh (node_modules, build, target). Se hashean los bytes tal como
# viajan en el tar; ship.sh solo reescribe finales de línea de *.sh/*.yml/*.conf/*.tsv/*.template y los
# plugins no tienen archivos de esos tipos (si los tuvieran, el nodo solo recompilaría de más).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGINS="$(cd "$HERE/../../../wazuh/dashboard/plugins" && pwd)"
cd "$PLUGINS"
find b89_ops b89_i18n \
  \( -name node_modules -o -name build -o -name target \) -prune -o -type f -print \
  | LC_ALL=C sort \
  | tr '\n' '\0' \
  | xargs -0 sha256sum -b \
  | sha256sum | cut -d' ' -f1
