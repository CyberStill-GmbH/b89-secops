#!/usr/bin/env bash
# Explicitly enables only the Wazuh dispatch for 101517. Never called by deploy-host.sh.
# This script does not create/change Cloudflare lists or WAF rules and must not be run
# until B15's documented live acceptance gates are cleared.
#   B89_WAZUH_NIGHT_CONTAINMENT_ACTIVATE=YES SOC_HOSTNAME=... bash ...
set -Eeuo pipefail
umask 077

if [[ "${B89_WAZUH_NIGHT_CONTAINMENT_ACTIVATE:-}" != YES ]]; then
  echo 'set B89_WAZUH_NIGHT_CONTAINMENT_ACTIVATE=YES only after B15 acceptance gates pass' >&2
  exit 2
fi
: "${SOC_HOSTNAME:?SOC_HOSTNAME is required}"
if [[ $EUID -ne 0 ]]; then echo 'run as root on the EC2 host' >&2; exit 1; fi

ROOT=/opt/b89
SRC=$ROOT/src
SECRETS=$ROOT/secrets
TEMPLATE=$SRC/wazuh/manager/ossec.b89-night-containment.xml.tmpl
VALIDATOR=$SRC/wazuh/manager/integrations/validate_night_containment_config.py
MANAGER=b89-wazuh.manager-1
API=b89-api-1
BEGIN='<!-- B89:wazuh-night-containment:begin -->'
END='<!-- B89:wazuh-night-containment:end -->'
log() { printf '[b89-wazuh-night-containment] %s\n' "$*"; }
fail() { printf '[b89-wazuh-night-containment] ERROR: %s\n' "$*" >&2; exit 1; }

docker inspect "$MANAGER" >/dev/null 2>&1 || fail 'Wazuh Manager container is not running'
docker inspect "$API" >/dev/null 2>&1 || fail 'B89 API container is not running'
docker exec -u 0 "$MANAGER" test -x /var/ossec/integrations/custom-b89-night-containment \
  || fail 'night-containment wrapper is not installed; run content setup first'
docker exec -u 0 "$MANAGER" test -s /var/ossec/integrations/custom-b89-night-containment.py \
  || fail 'night-containment implementation is not installed'
docker exec -u 0 "$MANAGER" test -s /var/ossec/etc/b89-wazuh-push.secret \
  || fail 'Manager HMAC file is missing; prepare the Wazuh push secret first'
python3 "$VALIDATOR" "$TEMPLATE" "$SOC_HOSTNAME"

# The API must be fully configured and explicitly enabled. Print missing key names only;
# never expose token or secret values in shell output or logs.
required_env='B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED B89_CLOUDFLARE_RESPONSE_TOKEN B89_CLOUDFLARE_ACCOUNT_ID B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID B89_CLOUDFLARE_EXCLUSION_LIST_ID B89_CLOUDFLARE_WAF_ZONE_ID B89_CLOUDFLARE_WAF_RULE_ID B89_WAZUH_PUSH_SECRET'
stage=$(mktemp -d "$SECRETS/.activate-wazuh-night-containment.XXXXXX")
chmod 0700 "$stage"
manager_changed=0
host_changed=0
host_tmp=''
HOSTCONF=''
rollback() {
  status=$?
  if [[ $status -ne 0 ]]; then
    if [[ $host_changed == 1 && -f "$stage/old.host.ossec.conf" ]]; then
      cp -p "$stage/old.host.ossec.conf" "$HOSTCONF.rollback"
      mv -f "$HOSTCONF.rollback" "$HOSTCONF"
    fi
    if [[ $manager_changed == 1 && -f "$stage/old.manager.ossec.conf" ]]; then
      docker cp "$stage/old.manager.ossec.conf" "$MANAGER:/tmp/b89-night-containment-rollback.conf" >/dev/null
      docker exec -u 0 "$MANAGER" bash -euo pipefail -c \
        'install -o root -g wazuh -m 0660 /tmp/b89-night-containment-rollback.conf /var/ossec/etc/ossec.conf; rm -f /tmp/b89-night-containment-rollback.conf; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1' \
        >/dev/null 2>&1 || true
    fi
    log 'activation failed; previous manager configuration restored where possible'
  fi
  [[ -z "$host_tmp" ]] || rm -f "$host_tmp"
  rm -rf "$stage"
  exit "$status"
}
trap rollback EXIT
docker inspect "$API" --format '{{range .Config.Env}}{{println .}}{{end}}' | python3 -c '
import sys
env={}
for line in sys.stdin:
    key, sep, value=line.rstrip("\n").partition("=")
    if sep: env[key]=value
required="'"$required_env"'".split()
missing=[key for key in required if not env.get(key)]
if missing: raise SystemExit("missing API configuration: " + ", ".join(missing))
if env.get("B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED", "").lower() != "true":
    raise SystemExit("API night-containment gate is not explicitly true")
secret=env["B89_WAZUH_PUSH_SECRET"]
if not 32 <= len(secret) <= 512: raise SystemExit("API dispatch secret has invalid length")
sys.stdout.write(secret)
' >"$stage/api.secret"
chmod 0600 "$stage/api.secret"

docker cp "$MANAGER:/var/ossec/etc/b89-wazuh-push.secret" "$stage/manager.secret"
python3 - "$stage/api.secret" "$stage/manager.secret" <<'PY'
import hmac
import sys
from pathlib import Path
api_file, manager_file = map(Path, sys.argv[1:])
api = api_file.read_text(encoding="ascii").strip()
manager = manager_file.read_text(encoding="ascii").strip()
if not 32 <= len(api) <= 512 or not 32 <= len(manager) <= 512 or not hmac.compare_digest(api, manager):
    raise SystemExit("API runtime and Manager HMAC secrets are not synchronized")
PY

# Require the rule to be installed in Manager before adding its dispatch integration.
docker exec -u 0 "$MANAGER" sh -c "grep -R -q '<rule id=\"101517\"' /var/ossec/etc/rules" \
  || fail 'Cloudflare rule 101517 is not installed in the Manager'
HOSTCONF="$(docker inspect "$MANAGER" --format '{{range .Mounts}}{{if eq .Destination "/wazuh-config-mount/etc/ossec.conf"}}{{.Source}}{{end}}{{end}}')"
[[ -n "$HOSTCONF" && -f "$HOSTCONF" ]] || fail 'persistent ossec.conf host mount was not found'
docker cp "$MANAGER:/var/ossec/etc/ossec.conf" "$stage/old.manager.ossec.conf"
cp -p "$HOSTCONF" "$stage/old.host.ossec.conf"
python3 - "$stage/old.manager.ossec.conf" "$stage/manager.ossec.conf" "$TEMPLATE" "$SOC_HOSTNAME" "$BEGIN" "$END" <<'PY'
import re, sys, xml.etree.ElementTree as ET
from pathlib import Path
source, output, template, hostname, begin, end = sys.argv[1:]
sys.path.insert(0, "/opt/b89/src")
from wazuh.manager.integrations.validate_night_containment_config import render_and_validate
item = render_and_validate(Path(template), hostname)
existing = Path(source).read_text(encoding="utf-8")
without = re.sub(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", "", existing, flags=re.S)
if begin not in existing and re.search(r"<name>\s*custom-b89-night-containment\s*</name>", without):
    raise SystemExit("unmanaged night-containment integration exists; review ossec.conf manually")
fragment = ET.tostring(item, encoding="unicode")
block = f"{begin}\n<ossec_config>\n  {fragment}\n</ossec_config>\n{end}\n"
Path(output).write_text(without.rstrip() + "\n" + block, encoding="utf-8")
PY

backup_path="/var/ossec/etc/b89-backup-night-containment-$(date -u +%Y%m%dT%H%M%SZ)"
docker cp "$stage/manager.ossec.conf" "$MANAGER:/tmp/b89-night-containment.ossec.conf"
manager_changed=1
docker exec -u 0 "$MANAGER" bash -euo pipefail -c '
  O=/var/ossec; S=/tmp/b89-night-containment.ossec.conf; B="$1"
  mkdir -p "$B"; cp -a "$O/etc/ossec.conf" "$B/ossec.conf"
  install -o root -g wazuh -m 0660 "$S" "$O/etc/ossec.conf"
  if ! "$O/bin/wazuh-analysisd" -t >/tmp/b89-night-containment-analysisd.log 2>&1 || \
     ! "$O/bin/wazuh-integratord" -t >/tmp/b89-night-containment-integratord.log 2>&1; then
    cp -a "$B/ossec.conf" "$O/etc/ossec.conf"
    tail -20 /tmp/b89-night-containment-analysisd.log /tmp/b89-night-containment-integratord.log >&2 || true
    exit 1
  fi
  "$O/bin/wazuh-control" restart >/dev/null 2>&1
  rm -f "$S"
' bash "$backup_path"

host_tmp="$(mktemp "$HOSTCONF.b89-new.XXXXXX")"
cat "$stage/manager.ossec.conf" >"$host_tmp"
chown --reference="$HOSTCONF" "$host_tmp"
chmod --reference="$HOSTCONF" "$host_tmp"
mv -f "$host_tmp" "$HOSTCONF"
host_tmp=''
host_changed=1
log "Wazuh dispatch rule 101517 enabled; no Cloudflare resources changed; backup at $backup_path"
