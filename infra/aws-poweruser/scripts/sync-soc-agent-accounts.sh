#!/usr/bin/env bash
# Stores only scrypt hashes for the two fixed SOC agent accounts. JSON arrives on stdin.
set -euo pipefail
umask 077

ROOT=/opt/b89
SECRETS=$ROOT/secrets
FILE=$SECRETS/api.env
accounts_json=''
IFS= read -r accounts_json || { echo 'agent account hashes input missing' >&2; exit 64; }
[[ -n $accounts_json && ${#accounts_json} -le 4096 && $accounts_json != *$'\r'* ]] || {
  echo 'agent account hashes input invalid' >&2; exit 64;
}
allowed_cidrs=''
IFS= read -r allowed_cidrs || { echo 'agent account CIDRs input missing' >&2; exit 64; }
[[ -n $allowed_cidrs && $allowed_cidrs != *$'\r'* ]] || {
  echo 'agent account CIDRs input invalid' >&2; exit 64;
}

validated_config="$(printf '%s\n%s' "$accounts_json" "$allowed_cidrs" | python3 -c '
import ipaddress, json, re, sys
try:
    account_text, cidr_text = sys.stdin.read().split("\n", 1)
    rows = json.loads(account_text)
    expected = {"grok@b89.io", "duet@b89.io"}
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError
    normalized = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"username", "passwordHash"}:
            raise ValueError
        if row["username"] not in expected or not isinstance(row["passwordHash"], str):
            raise ValueError
        if not re.fullmatch(r"\$scrypt\$ln=\d+,r=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+", row["passwordHash"]):
            raise ValueError
        normalized.append({"username": row["username"], "passwordHash": row["passwordHash"]})
    if {row["username"] for row in normalized} != expected:
        raise ValueError
    cidrs = []
    for item in cidr_text.split(","):
        network = ipaddress.ip_network(item.strip(), strict=False)
        if str(network) in cidrs:
            raise ValueError
        cidrs.append(str(network))
    if not cidrs or len(cidrs) > 16:
        raise ValueError
    print(json.dumps({"accounts": normalized, "allowedCidrs": cidrs}, separators=(",", ":")))
except Exception:
    sys.exit(1)
')" || { echo 'agent account configuration failed validation' >&2; exit 64; }
canonical_accounts="$(printf '%s' "$validated_config" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["accounts"],separators=(",",":")))')"
canonical_cidrs="$(printf '%s' "$validated_config" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)["allowedCidrs"]))')"

install -d -o root -g root -m 0700 "$SECRETS"
tmp="$(mktemp "$SECRETS/.api.env.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
if [[ -f $FILE ]]; then
  grep -v -e '^B89_SOC_AGENT_ACCOUNTS=' -e '^B89_SOC_AGENT_ALLOWED_CIDRS=' "$FILE" >"$tmp" || true
fi
printf "B89_SOC_AGENT_ACCOUNTS='%s'\n" "$canonical_accounts" >>"$tmp"
printf 'B89_SOC_AGENT_ALLOWED_CIDRS=%s\n' "$canonical_cidrs" >>"$tmp"
chown root:root "$tmp"
chmod 0600 "$tmp"
mv -f -- "$tmp" "$FILE"
trap - EXIT
unset accounts_json allowed_cidrs validated_config canonical_accounts canonical_cidrs
