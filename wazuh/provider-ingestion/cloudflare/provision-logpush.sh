#!/usr/bin/env bash
# El timer concilia primero el job HTTP de la zona de contención. El corte global de
# GraphQL requiere entregas recientes de todos los jobs del colector general.
set -euo pipefail
ROOT=/opt/b89/collectors
ETC=$ROOT/etc
STATE=$ROOT/state
PI=$ROOT/provider-ingestion
log() { printf '[b89-cf-logpush-provision] %s\n' "$*"; }

# Handle the configured HTTP zone independently of zone enumeration and optional datasets.
provision=(/usr/bin/python3 -I "$PI/cloudflare/provision_logpush.py" --config "$ETC/cloudflare-logpush.json")
night_rc=0
"${provision[@]}" --night-http || night_rc=$?
set +e
prov="$("${provision[@]}" --require-delivery 2>&1)"
rc=$?
set -e
case $rc in
  0)
    log "jobs al día: $(printf '%s' "$prov" | tr '\n' ' ')"
    if [[ ! -s $STATE/cloudflare-logpush-active-since ]]; then
      until=$(date -u +%Y-%m-%dT%H:%M:%SZ)
      /usr/bin/python3 -I - "$ETC/cloudflare-traffic.json" "$until" <<'PY'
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
      printf '%s\n' "$until" >"$STATE/cloudflare-logpush-active-since.tmp"
      mv "$STATE/cloudflare-logpush-active-since.tmp" "$STATE/cloudflare-logpush-active-since"
      log 'Entregas confirmadas para todos los jobs. Se cierra el tramo de GraphQL.'
    fi
    ;;
  2) log 'Cloudflare denegó acceso al aprovisionamiento general. Se reintentará.' ;;
  3) log 'Jobs conciliados. Se espera entrega reciente de todos los datasets antes de cerrar GraphQL.' ;;
  *) log "no se pudieron conciliar los jobs ($(printf '%s' "$prov" | tail -1))"; exit 1 ;;
esac
exit "$night_rc"
