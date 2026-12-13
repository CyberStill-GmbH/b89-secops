#!/usr/bin/env bash
# Solo para staging. No reinicia servicios.
set -euo pipefail
cd "$(dirname "$0")"
base=/var/ossec
dest=$base/etc/rules/local_rules_tuning_b89.xml
test -x "$base/bin/wazuh-analysisd"
test ! -e "$dest"
python3 - <<'PY'
import re,pathlib
ids=set()
for d in ['etc/rules','ruleset/rules']:
 for f in pathlib.Path('/var/ossec',d).rglob('*.xml'):
  ids.update(map(int,re.findall(r"""<rule\s+[^>]*?\bid\s*=\s*['"](\d+)['"]""",f.read_text())))
conflict=ids.intersection(range(110000,110100))
missing={102024,91537,102012,102014,101516,101517}-ids
if conflict or missing:raise SystemExit(f'Conflictos {conflict}, faltantes {missing}')
PY
umask 077
mkdir -p "$base/backup"
backup=$(mktemp -d "$base/backup/b89.XXXXXXXX")
echo "Respaldo en $backup"
tar -C "$base" -czf "$backup/etc.tgz" etc/rules etc/ossec.conf etc/lists
"$base/bin/wazuh-analysisd" -t
trap 'if [[ -f "$dest" ]]; then mv "$dest" "$backup/rechazado.xml"; fi' EXIT
install -o wazuh -g wazuh -m 660 local_rules_tuning_b89.xml "$dest"
"$base/bin/wazuh-analysisd" -t
trap - EXIT
echo 'Revisar advertencias y ejecutar wazuh-logtest. Sin reinicio.'
