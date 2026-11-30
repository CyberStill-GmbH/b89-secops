#!/usr/bin/env bash
# Concilia los jobs de Cloudflare Logpush (provision_logpush.py) y, la primera vez que quedan al
# día, cierra el tramo de tráfico por GraphQL para no duplicar. Idempotente.
#
# Lo llama install-b89-collectors.sh y el timer b89-cloudflare-logpush-provision (cada 15 min):
# si el token aún no tiene «Zone · Logs · Edit», sale 0 sin cambiar nada y el timer reintenta,
# así Logpush arranca solo en cuanto se agrega el permiso. Nunca imprime secretos.
set -euo pipefail
ROOT=/opt/b89/collectors
ETC=$ROOT/etc
STATE=$ROOT/state
PI=$ROOT/provider-ingestion
log() { printf '[b89-cf-logpush-provision] %s\n' "$*"; }

set +e
prov="$(/usr/bin/python3 -I "$PI/cloudflare/provision_logpush.py" --config "$ETC/cloudflare-logpush.json" 2>&1)"
rc=$?
set -e
case $rc in
  0)
    log "jobs al día: $(printf '%s' "$prov" | tr '\n' ' ')"
    if [[ ! -s $STATE/cloudflare-logpush-active-since ]]; then
      date -u +%Y-%m-%dT%H:%M:%SZ >"$STATE/cloudflare-logpush-active-since"
      log 'Logpush activo: el tráfico por GraphQL se cierra en este instante (sin duplicar)'
      /usr/bin/python3 -I - "$ETC/cloudflare-traffic.json" "$(cat "$STATE/cloudflare-logpush-active-since")" <<'PY'
import json, os, sys, tempfile
path, until = sys.argv[1:3]
config = json.load(open(path, encoding="utf-8"))
config["until"] = until
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(config, stream, indent=1)
os.chmod(tmp, os.stat(path).st_mode & 0o777)
os.replace(tmp, path)
PY
    fi
    ;;
  2) log 'el token no tiene «Zone · Logs · Edit»; sin cambios, se reintenta en el próximo ciclo' ;;
  *) log "no se pudieron conciliar los jobs ($(printf '%s' "$prov" | tail -1))"; exit 1 ;;
esac
