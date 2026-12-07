#!/usr/bin/env bash
# B89 SOC — instala en el host Docker (AWS PowerUser o local con systemd) los collectors de
# Bitdefender GravityZone, Snyk, Cloudflare, Bitbucket y Jira y el servicio de correo de alertas críticas/altas.
#
#   sudo bash wazuh/provider-ingestion/install-b89-collectors.sh
#
# Qué hace (idempotente; nunca imprime secretos):
#   1. Separa /opt/b89/secrets/services.env (formato .env) en archivos 0600 bajo
#      /opt/b89/secrets/collectors/ (solo si faltan). También acepta esos archivos ya creados.
#   2. Copia el código a /opt/b89/collectors y escribe sus configs (0600) y estado.
#   3. Los JSONL se escriben DENTRO del volumen de logs del manager (resuelto con docker inspect),
#      en /var/ossec/logs/b89-collectors/: no hace falta cambiar el compose.
#   4. Instala reglas 101400-101549 y un bloque <localfile> entre marcadores B89:collectors en el
#      ossec.conf del contenedor, valida con wazuh-analysisd -t (revierte si falla), persiste el
#      ossec.conf en el archivo montado del host (/wazuh-config-mount) y reinicia SOLO el manager.
#   5. Instala units systemd b89-collector-<proveedor>.{service,timer} y b89-alert-mail.{service,timer};
#      ejecuta cada collector una vez y muestra estado y conteo de eventos.
#   6. El timer de correo solo se activa si el token de la app tiene Mail.Send (--check).
#
# Variables: B89_WAZUH_CONTAINER (b89-wazuh.manager-1), B89_SECRETS (/opt/b89/secrets),
#   B89_ENABLE_{BITDEFENDER,SNYK,CLOUDFLARE,BITBUCKET,JIRA,ALERT_MAIL}=true|false (por defecto: según secretos).
set -Eeuo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_WAZUH="$(cd "${HERE}/.." && pwd)"
M="${B89_WAZUH_CONTAINER:-b89-wazuh.manager-1}"
SECRETS="${B89_SECRETS:-/opt/b89/secrets}"
CS="${SECRETS}/collectors"
ROOT=/opt/b89/collectors
ETC="${ROOT}/etc"
STATE="${ROOT}/state"
BEGIN='<!-- B89:collectors:begin -->'
END='<!-- B89:collectors:end -->'
log() { printf '[b89-collectors] %s\n' "$*"; }
fail() { printf '[b89-collectors] ERROR: %s\n' "$*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || fail 'ejecutar como root'
command -v python3 >/dev/null || fail 'python3 requerido'
docker inspect "$M" >/dev/null 2>&1 || fail "no existe el contenedor $M"

# ------------------------------------------------------------------ 1. secretos
install -d -m 0700 "$CS"
if [[ -s ${SECRETS}/services.env ]]; then
  python3 - "${SECRETS}/services.env" "$CS" <<'PY'
import os, pathlib, re, sys
src, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
mapping = {
    "BITDEFENDER_API_KEY": "bitdefender-api-key", "BITDEFENDER_REGION": "bitdefender-region",
    "SNYK_TOKEN": "snyk-token", "SNYK_ORG_ID": "snyk-org-id", "SNYK_API_URL": "snyk-api-url",
    "CLOUDFLARE_API_TOKEN": "cloudflare-api-token",
    # Atlassian (solo lectura). Bitbucket: usuario/correo + API token o app password; Jira: correo + API token.
    "BITBUCKET_WORKSPACE": "bitbucket-workspace", "BITBUCKET_USERNAME": "bitbucket-username",
    "BITBUCKET_EMAIL": "bitbucket-username", "BITBUCKET_USER": "bitbucket-username",
    "BITBUCKET_API_TOKEN": "bitbucket-token", "BITBUCKET_APP_PASSWORD": "bitbucket-token",
    "BITBUCKET_TOKEN": "bitbucket-token",
    "BITBUCKET_API_KEY": "bitbucket-token",
    "JIRA_BASE_URL": "jira-base-url", "JIRA_URL": "jira-base-url", "JIRA_SITE": "jira-base-url",
    "JIRA_EMAIL": "jira-email", "JIRA_USER": "jira-email", "JIRA_USERNAME": "jira-email",
    "JIRA_API_TOKEN": "jira-api-token", "JIRA_TOKEN": "jira-api-token",
    "JIRA_API_KEY": "jira-api-token",
    # Una sola cuenta Atlassian para ambos productos.
    "ATLASSIAN_EMAIL": "atlassian-email", "ATLASSIAN_API_TOKEN": "atlassian-api-token",
    "TENANT_ID": "entra-tenant-id", "CLIENT_ID": "entra-client-id", "CLIENT_SECRET": "entra-client-secret",
    "ID_APP": "entra-client-id", "ID_OBJETO": "entra-app-object-id",
    "ALERT_EMAIL_TO": "alert-email-to", "ALERT_EMAIL_FROM": "alert-email-from",
    "ALERT_INTERVAL_MIN": "alert-interval-min", "ALERT_MAIL_METHOD": "alert-mail-method",
}
values, source_keys = {}, {}
for raw in src.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    key, value = key.strip().removeprefix("export ").strip(), value.strip()
    if value[:1] in "\"'" and value[-1:] == value[:1] and len(value) > 1:
        value = value[1:-1]
    else:
        value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    name = mapping.get(key)
    if not name or not value:
        continue
    # ID_APP es el nombre explícito de la nueva app O365 y gana a CLIENT_ID si ambos aparecen.
    if name == "entra-client-id" and source_keys.get(name) == "ID_APP":
        continue
    values[name], source_keys[name] = value, key
for name, value in values.items():
    target = dest / name
    refresh = source_keys[name] in ("ID_APP", "ID_OBJETO") or (
        source_keys.get("entra-client-id") == "ID_APP"
        and name in ("entra-tenant-id", "entra-client-secret")
    )
    if target.is_symlink():
        raise RuntimeError(f"credential target is a symlink: {target.name}")
    if target.exists() and not refresh:
        continue
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(value + "\n")
PY
fi
has() { [[ -s ${CS}/$1 ]]; }
want() { local v="${!1:-}"; if [[ -n $v ]]; then [[ $v == true ]]; else shift; for f in "$@"; do has "$f" || return 1; done; fi; }
BD=false; SN=false; CF=false; AM=false; BB=false; JR=false
# Credencial Atlassian compartida: si faltan las específicas, se usan para Bitbucket y Jira.
for pair in bitbucket-username:atlassian-email bitbucket-token:atlassian-api-token jira-email:atlassian-email jira-api-token:atlassian-api-token; do
  if ! has "${pair%%:*}" && has "${pair#*:}"; then install -m 0600 "${CS}/${pair#*:}" "${CS}/${pair%%:*}"; fi
done
want B89_ENABLE_BITDEFENDER bitdefender-api-key && BD=true
want B89_ENABLE_SNYK snyk-token && SN=true
want B89_ENABLE_CLOUDFLARE cloudflare-api-token && CF=true
want B89_ENABLE_BITBUCKET bitbucket-workspace bitbucket-username bitbucket-token && BB=true
want B89_ENABLE_JIRA jira-base-url jira-email jira-api-token && JR=true
want B89_ENABLE_ALERT_MAIL entra-tenant-id entra-client-id entra-client-secret alert-email-to alert-email-from && AM=true
log "habilitados: bitdefender=$BD snyk=$SN cloudflare=$CF bitbucket=$BB jira=$JR alert-mail=$AM"
SP=false
# Sin B89_ENABLE_SHAREPOINT explícito se conserva el estado vigente: re-ejecutar el instalador por
# otro proveedor no debe apagar SharePoint (incidente 2026-11-16 21:22, auditoría sin recolectar).
if [[ -z ${B89_ENABLE_SHAREPOINT:-} ]] && systemctl is-enabled --quiet b89-collector-sharepoint-audit.timer 2>/dev/null; then
  B89_ENABLE_SHAREPOINT=true
  log 'SharePoint: ya estaba activo; se mantiene (B89_ENABLE_SHAREPOINT=false para apagarlo)'
fi
if [[ ${B89_ENABLE_SHAREPOINT:-false} == true ]]; then
  if has entra-tenant-id && has entra-client-id && has entra-client-secret; then SP=true
  else log 'SharePoint: solicitado pero apagado; faltan credenciales M365'; fi
fi
log "sharepoint=$SP (apagado por defecto)"

# ------------------------------------------------------------------ 2. código y configs
LOGVOL="$(docker inspect "$M" --format '{{range .Mounts}}{{if eq .Destination "/var/ossec/logs"}}{{.Source}}{{end}}{{end}}')"
[[ -d $LOGVOL ]] || fail 'no se encontró el volumen de /var/ossec/logs del manager'
OUT="${LOGVOL}/b89-collectors"
install -d -m 0750 "$ROOT" "$ROOT/provider-ingestion" "$ROOT/alert-mail" "$STATE" "$OUT"
install -d -m 0700 "$ETC"
for d in common bitdefender snyk cloudflare sharepoint atlassian; do
  install -d -m 0750 "$ROOT/provider-ingestion/$d"
  install -m 0640 "${HERE}/$d"/*.py "$ROOT/provider-ingestion/$d/"
done
install -m 0750 "${HERE}/cloudflare/provision-logpush.sh" "$ROOT/provider-ingestion/cloudflare/"
install -m 0640 "${REPO_WAZUH}/alert-mail/b89_alert_mail.py" "$ROOT/alert-mail/"
find "$ROOT" -name '*.py' -exec sed -i 's/\r$//' {} +
read_file() { if [[ -s ${CS}/$1 ]]; then tr -d '\r\n' <"${CS}/$1"; fi; }
# Crear los JSONL antes de reiniciar el manager: si no existen al arrancar, logcollector los abre
# más tarde desde el final y se pierde el primer lote.
for f in bitdefender-gz snyk-issues cloudflare-security cloudflare-logpush cloudflare-traffic cloudflare-backfill sharepoint-audit sharepoint-posture bitbucket-posture jira-audit; do
  [[ -e $OUT/$f.jsonl ]] || install -m 0640 /dev/null "$OUT/$f.jsonl"
done

python3 - "$ETC" "$CS" "$STATE" "$OUT" "$LOGVOL" "$(read_file bitdefender-region)" "$(read_file snyk-org-id)" \
  "$(read_file snyk-api-url)" "$(read_file alert-email-to)" "$(read_file alert-email-from)"   "$(read_file bitbucket-workspace)" "$(read_file jira-base-url)" <<'PY'
import json, os, sys
etc, cs, state, out, logvol, region, org, snyk_api, to, sender, bb_workspace, jira_url = sys.argv[1:13]
def write(name, data):
    path = os.path.join(etc, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(data, stream, indent=1)
write("bitdefender.json", {"region": region or "us", "api_key_file": f"{cs}/bitdefender-api-key",
    "state_file": f"{state}/bitdefender.json", "output_file": f"{out}/bitdefender-gz.jsonl"})
snyk = {"api_url": snyk_api or "https://api.snyk.io", "token_file": f"{cs}/snyk-token",
    "state_file": f"{state}/snyk.json", "output_file": f"{out}/snyk-issues.jsonl", "initial_lookback_hours": 24,
    # Caché KEV/EPSS de wazuh/platform-monitoring (docs/20); si falta, los eventos no se enriquecen.
    "vulnprio_dir": "/opt/b89/platform-monitoring/state/vulnprio"}
if org:
    snyk["org_id"] = org
write("snyk.json", snyk)
# Atlassian: postura de Bitbucket cada hora (cambios contra la lectura anterior) y auditoría de Jira.
write("bitbucket.json", {"workspace": bb_workspace.strip(), "username_file": f"{cs}/bitbucket-username",
    "token_file": f"{cs}/bitbucket-token", "state_file": f"{state}/bitbucket.json",
    "output_file": f"{out}/bitbucket-posture.jsonl"})
write("jira.json", {"base_url": jira_url.strip().rstrip("/"), "email_file": f"{cs}/jira-email",
    "token_file": f"{cs}/jira-api-token", "state_file": f"{state}/jira.json",
    "output_file": f"{out}/jira-audit.jsonl", "initial_lookback_hours": 168})
write("cloudflare.json", {"token_file": f"{cs}/cloudflare-api-token", "state_file": f"{state}/cloudflare.json",
    "output_file": f"{out}/cloudflare-security.jsonl", "initial_lookback_hours": 1,
    "catchup_cursor_field": "firewall_cursors", "catchup_max_batches": 4, "catchup_delay_seconds": 120,
    "firewall_logpush_active_file": f"{state}/cloudflare-logpush-active-since"})
# Tráfico HTTP/DNS por GraphQL: recupera 30 días (muestreado) y sigue en vivo hasta que Logpush
# esté activo; entonces "until" (archivo cloudflare-logpush-active-since) cierra el tramo sin duplicar.
traffic = {"token_file": f"{cs}/cloudflare-api-token", "state_file": f"{state}/cloudflare-traffic.json",
    "output_file": f"{out}/cloudflare-traffic.jsonl", "history_days": 30, "lag_minutes": 5,
    "window_minutes": 60, "max_rows_per_batch": 5000, "max_queries_per_batch": 10}
since_file = os.path.join(state, "cloudflare-logpush-active-since")
if os.path.exists(since_file):
    traffic["until"] = open(since_file, encoding="utf-8").read().strip()
try:  # tramos ya entregados a mano (carga urgente de un incidente): se conservan entre reinstalaciones
    traffic["skip_windows"] = json.load(open(os.path.join(etc, "cloudflare-traffic.json"))).get("skip_windows", [])
except (OSError, ValueError):
    pass
write("cloudflare-traffic.json", traffic)
# Índice de tráfico (hora REAL del evento) para verlo todo en el SOC: lee todas las salidas Cloudflare.
write("cloudflare-index.json", {"url": "https://127.0.0.1:9200", "server_hostname": "wazuh.indexer",
    "ca_file": "/opt/b89/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs/root-ca.pem",
    "user": "b89_traffic_writer", "password_file": f"{cs}/indexer-traffic-writer-password",
    "state_file": f"{state}/cloudflare-index.json",
    "files": [f"{out}/cloudflare-traffic.jsonl", f"{out}/cloudflare-logpush.jsonl",
              f"{out}/cloudflare-security.jsonl", f"{out}/cloudflare-backfill.jsonl"]})
# Jobs Logpush (destino HTTP del edge); el receptor y el consumidor viven en cloudflare/.
write("cloudflare-logpush.json", {"credentials_dir": cs,
    "endpoint": "https://" + (os.environ.get("SOC_HOSTNAME") or "dev.security.b89.io") + "/hooks/cloudflare-logpush"})
write("sharepoint-audit.json", {"credentials_dir": cs, "mode": "auto",
    "state_file": f"{state}/sharepoint-audit.json", "output_file": f"{out}/sharepoint-audit.jsonl",
    # Consulta más reciente; la superposición permite recuperar eventos que Microsoft publique tarde.
    "initial_lookback_hours": 24, "lag_minutes": 5, "overlap_minutes": 120})
write("sharepoint-posture.json", {"credentials_dir": cs, "state_file": f"{state}/sharepoint-posture.json",
    "output_file": f"{out}/sharepoint-posture.jsonl", "snapshot_hours": 24})
write("alert-mail.json", {"tenant_id_file": f"{cs}/entra-tenant-id", "client_id_file": f"{cs}/entra-client-id",
    "client_secret_file": f"{cs}/entra-client-secret", "from": sender,
    "to": [a.strip() for a in to.replace(";", ",").split(",") if a.strip()],
    "alerts_file": f"{logvol}/alerts/alerts.json", "state_file": f"{state}/alert-mail.json",
    "min_level": 8, "max_per_email": 50, "max_emails_per_hour": 6,
    "console_url": "https://dev.security.b89.io/app/b89-alerts"})
PY

# ------------------------------------------------------------------ 3. reglas + ossec.conf
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
cp "${HERE}"/rules/*.xml "$stage/"
sed -i 's/\r$//' "$stage"/*.xml
docker cp "$M:/var/ossec/etc/ossec.conf" "$stage/ossec.conf"
cp "$stage/ossec.conf" "$stage/ossec.conf.orig"
python3 - "$stage/ossec.conf" "$BEGIN" "$END" "$BD" "$SN" "$CF" "$SP" "$BB" "$JR" <<'PY'
import re, sys
path, begin, end, bd, sn, cf, sp, bb, jr = sys.argv[1:10]
files = [("bitdefender-gz", "bitdefender", bd), ("snyk-issues", "snyk", sn), ("cloudflare-security", "cloudflare", cf),
         ("cloudflare-logpush", "cloudflare", cf), ("cloudflare-traffic", "cloudflare", cf),
         ("cloudflare-backfill", "cloudflare", cf),
         ("sharepoint-audit", "sharepoint", sp), ("sharepoint-posture", "sharepoint", sp),
         ("bitbucket-posture", "bitbucket", bb), ("jira-audit", "jira", jr)]
blocks = [
    "<ossec_config>\n  <localfile>\n"
    f"    <location>/var/ossec/logs/b89-collectors/{name}.jsonl</location>\n"
    "    <log_format>json</log_format>\n"
    "    <label key=\"b89.channel\">provider-api</label>\n"
    "  </localfile>\n</ossec_config>"
    for name, _vendor, on in files if on == "true"
]
text = open(path, encoding="utf-8").read()
text = re.sub(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", "", text, flags=re.S)
if blocks:
    text = text.rstrip("\n") + "\n" + begin + "\n" + "\n".join(blocks) + "\n" + end + "\n"
open(path, "w", encoding="utf-8").write(text)
PY
docker cp "$stage/." "$M:/tmp/b89-collectors"
docker exec -u 0 "$M" bash -euo pipefail -c '
  O=/var/ossec; S=/tmp/b89-collectors
  bak=$O/etc/b89-backup-collectors-$(date -u +%Y%m%dT%H%M%SZ); mkdir -p "$bak"
  cp -a $O/etc/ossec.conf "$bak/"; cp -a $O/etc/rules "$bak/rules"
  install -o wazuh -g wazuh -m 0660 $S/b89_bitdefender_rules.xml $S/b89_snyk_rules.xml $S/b89_cloudflare_rules.xml $S/b89_atlassian_rules.xml $O/etc/rules/
  install -o root -g wazuh -m 0660 $S/ossec.conf $O/etc/ossec.conf
  if ! $O/bin/wazuh-analysisd -t >/tmp/b89-collectors-analysisd.log 2>&1; then
    tail -20 /tmp/b89-collectors-analysisd.log >&2
    cp -a "$bak/ossec.conf" $O/etc/ossec.conf; rm -rf $O/etc/rules; cp -a "$bak/rules" $O/etc/rules
    echo "configuración inválida: revertida a $bak" >&2; exit 1
  fi
  rm -rf $S
  $O/bin/wazuh-control restart >/dev/null 2>&1
'
log 'reglas 101400-101549 y 102030-102069 instaladas; wazuh-analysisd -t OK; manager reiniciado'
# Persistir: el contenedor copia /wazuh-config-mount/etc/ossec.conf sobre ossec.conf en cada arranque.
HOSTCONF="$(docker inspect "$M" --format '{{range .Mounts}}{{if eq .Destination "/wazuh-config-mount/etc/ossec.conf"}}{{.Source}}{{end}}{{end}}')"
if [[ -n $HOSTCONF && -f $HOSTCONF ]]; then
  cp -p "$HOSTCONF" "${HOSTCONF}.b89-bak-$(date -u +%Y%m%dT%H%M%SZ)"
  docker cp "$M:/var/ossec/etc/ossec.conf" "$stage/persist.conf"
  cat "$stage/persist.conf" >"$HOSTCONF"
  log "ossec.conf persistido en el montaje del host"
fi

# ------------------------------------------------------------------ 4. systemd
unit() { # nombre descripción comando intervalo [retardo_aleatorio] [primer_arranque] [rutas_escribibles]
  local random_delay="${5:-20s}" boot_delay="${6:-90s}" extra_write="${7:-}"
  cat >"/etc/systemd/system/$1.service" <<EOF
[Unit]
Description=$2
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
User=root
UMask=0027
ExecStart=$3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectControlGroups=true
ReadOnlyPaths=${CS} ${ETC} ${ROOT}
ReadWritePaths=${STATE} ${OUT} -${ROOT}/spool ${extra_write}
TimeoutStartSec=300
EOF
  cat >"/etc/systemd/system/$1.timer" <<EOF
[Unit]
Description=Programa $2

[Timer]
OnBootSec=$boot_delay
OnUnitInactiveSec=$4
RandomizedDelaySec=$random_delay
Persistent=true
Unit=$1.service

[Install]
WantedBy=timers.target
EOF
  chmod 0644 "/etc/systemd/system/$1.service" "/etc/systemd/system/$1.timer"
}
PI="$ROOT/provider-ingestion"
WAZUH_ETC_HOST="$(docker inspect "$M" --format '{{range .Mounts}}{{if eq .Destination "/var/ossec/etc"}}{{.Source}}{{end}}{{end}}')"
[[ -n $WAZUH_ETC_HOST && -d $WAZUH_ETC_HOST/lists ]] || fail 'no se encontró el volumen persistente de listas CDB del manager'
unit b89-collector-bitdefender 'B89 Bitdefender GravityZone collector' "/usr/bin/python3 -I $PI/bitdefender/gravityzone.py --config $ETC/bitdefender.json" 10min
unit b89-collector-snyk 'B89 Snyk issues collector' "/usr/bin/python3 -I $PI/snyk/issues.py --config $ETC/snyk.json" 15min
unit b89-collector-bitbucket 'B89 Bitbucket posture collector' "/usr/bin/python3 -I $PI/atlassian/atlassian.py bitbucket --config $ETC/bitbucket.json" 60min
unit b89-collector-jira 'B89 Jira audit collector' "/usr/bin/python3 -I $PI/atlassian/atlassian.py jira --config $ETC/jira.json" 10min
unit b89-collector-cloudflare 'B89 Cloudflare security collector' "/usr/bin/python3 -I $PI/cloudflare/security.py --config $ETC/cloudflare.json" 5min
unit b89-collector-cloudflare-traffic 'B89 Cloudflare traffic collector (GraphQL)' "/usr/bin/python3 -I $PI/cloudflare/traffic.py --config $ETC/cloudflare-traffic.json" 6min 30s 6min
unit b89-collector-cloudflare-index 'B89 Cloudflare traffic indexer' "/usr/bin/python3 -I $PI/cloudflare/traffic_index.py --config $ETC/cloudflare-index.json" 1min
unit b89-collector-cloudflare-logpush 'B89 Cloudflare Logpush spool consumer' "/usr/bin/python3 -I $PI/cloudflare/logpush_spool.py --spool $ROOT/spool/cloudflare-logpush --output $OUT/cloudflare-logpush.jsonl --ledger $STATE/cloudflare-logpush-ledger.json --heartbeat $STATE/cloudflare-logpush.json" 5s 0s 5s
# Lista blanca de la API de pagos: la API la sirve con un token propio (deploy-host.sh lo genera en
# api.env y en $CS/allowlist-feed-token). Se llega al API por el edge en la red de Docker, como el
# manager de Wazuh (extra_hosts), validando el certificado del nombre público.
unit b89-collector-cloudflare-allowlist 'B89 Cloudflare payments allowlist sync' "/usr/bin/python3 -I $PI/cloudflare/sync_allowlist.py --url https://${SOC_HOSTNAME:-dev.security.b89.io} --connect ${B89_EDGE_IP:-172.30.89.11} --token-file $CS/allowlist-feed-token --output $STATE/cloudflare-allowlist.json --cdb-output $WAZUH_ETC_HOST/lists/b89-cf-payment-approved-egress --manager-container $M" 30s 5s 20s "$WAZUH_ETC_HOST/lists /run/docker.sock"
unit b89-collector-sharepoint-audit 'B89 SharePoint audit collector' "/usr/bin/python3 -I $PI/sharepoint/sharepoint.py audit --config $ETC/sharepoint-audit.json" 5min
unit b89-collector-sharepoint-posture 'B89 SharePoint posture collector' "/usr/bin/python3 -I $PI/sharepoint/sharepoint.py posture --config $ETC/sharepoint-posture.json" 60min
INTERVAL="$(read_file alert-interval-min)"; [[ $INTERVAL =~ ^[0-9]{1,3}$ ]] || INTERVAL=5
unit b89-alert-mail 'B89 alert mail (Graph sendMail)' "/usr/bin/python3 -I $ROOT/alert-mail/b89_alert_mail.py --config $ETC/alert-mail.json" "${INTERVAL}min"
systemctl daemon-reload

SP_OK=false
if [[ $SP == true ]]; then
  CHECK_JSON="$STATE/sharepoint-access.json"
  if /usr/bin/python3 -I "$ROOT/provider-ingestion/sharepoint/check_sharepoint_access.py" --json >"$CHECK_JSON" && \
     /usr/bin/python3 - "$CHECK_JSON" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
# Falla cerrado solo si no hay ninguna vía de auditoría (módulo office365 o Purview). La postura sin
# SharePointTenantSettings.Read.All / Sites.Read.All queda "bloqueada" y lo informa la regla 101969/101970.
if report.get("audit_path") == "blocked":
    print("SharePoint bloqueado: sin ActivityFeed.Read ni AuditLogsQuery-SharePoint.Read.All")
    raise SystemExit(1)
denied = sorted(name for name, item in report.get("probes", {}).items() if item.get("status") == 403)
if denied:
    print("SharePoint: auditoría por " + report["audit_path"] + "; sin permiso (403): " + ", ".join(denied))
PY
  then SP_OK=true; else SP=false; fi
fi

for p in bitdefender snyk cloudflare bitbucket jira; do
  case $p in bitdefender) on=$BD ;; snyk) on=$SN ;; cloudflare) on=$CF ;; bitbucket) on=$BB ;; jira) on=$JR ;; esac
  if [[ $on == true ]]; then
    systemctl start "b89-collector-$p.service" || true
    systemctl enable --now "b89-collector-$p.timer" >/dev/null
    rc="$(systemctl show -p ExecMainStatus --value "b89-collector-$p.service")"
    msg="$(journalctl -u "b89-collector-$p.service" --no-pager -o cat 2>/dev/null | grep -E "^b89-$p:" | tail -1)"
    log "$p: exit=$rc · $msg · líneas JSONL=$(wc -l <"$OUT/$(case $p in bitdefender) echo bitdefender-gz ;; snyk) echo snyk-issues ;; cloudflare) echo cloudflare-security ;; bitbucket) echo bitbucket-posture ;; jira) echo jira-audit ;; esac).jsonl" 2>/dev/null || echo 0)"
  else
    systemctl disable --now "b89-collector-$p.timer" >/dev/null 2>&1 || true
  fi
done

# Cloudflare Logpush: consumidor del spool (siempre con Cloudflare activo) y jobs en Cloudflare.
if [[ $CF == true ]]; then
  bash "${HERE}/cloudflare/prepare-logpush-receiver.sh"
  systemctl enable --now b89-collector-cloudflare-logpush.timer >/dev/null
  if [[ -s $CS/allowlist-feed-token ]]; then
    systemctl enable --now b89-collector-cloudflare-allowlist.timer >/dev/null
    log 'Cloudflare: lista blanca de la API de pagos sincronizada cada 2 min (alertas 101546-101549 y 102020-102025)'
  else
    systemctl disable --now b89-collector-cloudflare-allowlist.timer >/dev/null 2>&1 || true
    log 'Cloudflare: falta allowlist-feed-token (deploy-host.sh lo genera); sin lista blanca no hay alertas 101546-101549 ni 102020-102025'
  fi
  systemctl enable --now b89-collector-cloudflare-traffic.timer >/dev/null
  if bash "${HERE}/cloudflare/setup-traffic-index.sh"; then
    systemctl enable --now b89-collector-cloudflare-index.timer >/dev/null
  else
    log 'Cloudflare: no se pudo preparar el índice de tráfico; el indexador queda apagado'
  fi
  # Jobs Logpush: ahora y cada 15 min (timer), para que arranquen solos cuando el token reciba
  # «Zone · Logs · Edit». El script es idempotente y sale 0 mientras falte el permiso.
  cat >/etc/systemd/system/b89-cloudflare-logpush-provision.service <<UNIT
[Unit]
Description=B89 Cloudflare Logpush jobs (provisión y conciliación)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=root
UMask=0027
ExecStart=/bin/bash $PI/cloudflare/provision-logpush.sh
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadOnlyPaths=${CS} ${PI}
ReadWritePaths=${STATE} ${ETC}
TimeoutStartSec=300
UNIT
  cat >/etc/systemd/system/b89-cloudflare-logpush-provision.timer <<UNIT
[Unit]
Description=Programa B89 Cloudflare Logpush jobs

[Timer]
OnBootSec=3min
OnUnitInactiveSec=15min
RandomizedDelaySec=60s

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  log "Cloudflare Logpush: $(bash "$PI/cloudflare/provision-logpush.sh" 2>&1 | tail -1 || true)"
  systemctl enable --now b89-cloudflare-logpush-provision.timer >/dev/null
else
  systemctl disable --now b89-collector-cloudflare-logpush.timer b89-collector-cloudflare-traffic.timer \
    b89-collector-cloudflare-index.timer >/dev/null 2>&1 || true
fi

if [[ $SP_OK == true ]]; then
  for p in sharepoint-audit sharepoint-posture; do
    systemctl start "b89-collector-$p.service" || true
    systemctl enable --now "b89-collector-$p.timer" >/dev/null
  done
  log 'SharePoint: vía de auditoría disponible; timers activados (la postura informa sus permisos faltantes)'
else
  systemctl disable --now b89-collector-sharepoint-audit.timer b89-collector-sharepoint-posture.timer >/dev/null 2>&1 || true
  log 'SharePoint: timers instalados pero apagados; requiere B89_ENABLE_SHAREPOINT=true y permisos comprobados'
fi

if [[ $AM == true ]]; then
  if /usr/bin/python3 -I "$ROOT/alert-mail/b89_alert_mail.py" --config "$ETC/alert-mail.json" --check; then
    systemctl enable --now b89-alert-mail.timer >/dev/null
    log "correo de alertas activo cada ${INTERVAL} min (nivel >= 10)"
    if [[ ${B89_ALERT_MAIL_TEST:-false} == true ]]; then
      /usr/bin/python3 -I "$ROOT/alert-mail/b89_alert_mail.py" --config "$ETC/alert-mail.json" --test
    fi
  else
    systemctl disable --now b89-alert-mail.timer >/dev/null 2>&1 || true
    log 'correo de alertas instalado pero APAGADO: la app Entra no tiene Mail.Send (Graph, aplicación, con consentimiento)'
  fi
fi
log 'listo'
