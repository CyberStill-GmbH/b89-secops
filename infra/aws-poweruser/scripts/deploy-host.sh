#!/usr/bin/env bash
# B89 SOC (modo PowerUser) — instala o actualiza el runtime en el nodo. Se ejecuta EN el host,
# como root, con el árbol del repo ya copiado en /opt/b89/src (ver ship.sh). Idempotente:
# los secretos se generan una sola vez en /opt/b89/secrets (0700/0600) y nunca salen del host.
#
#   sudo SOC_HOSTNAME=dev.security.b89.io bash /opt/b89/src/infra/aws-poweruser/scripts/deploy-host.sh
set -euo pipefail
# 022: los contenedores (indexer uid 1000, dashboard) leen configs del clon de wazuh-docker. Los
# secretos quedan protegidos por /opt/b89/secrets (0700) y chmod 600 explícito.
umask 022

# A single node must never run two B89 deployments at once. `ship.sh` holds this same lock while
# switching /opt/b89/src and running this script. Direct host invocations acquire it themselves.
DEPLOY_LOCK=/run/lock/b89-wazuh-deploy.lock
if [[ ${B89_DEPLOY_LOCK_HELD:-0} != 1 ]]; then
  command -v flock >/dev/null || { echo 'flock is required to serialize B89 deployments' >&2; exit 69; }
  exec 9>"$DEPLOY_LOCK"
  flock -n 9 || { echo 'another B89 deployment is active on this host' >&2; exit 75; }
fi

: "${SOC_HOSTNAME:?}"
WAZUH_DOCKER_TAG="${WAZUH_DOCKER_TAG:-v4.14.8}"
ROOT=/opt/b89
SRC=$ROOT/src
HOST_DIR=$SRC/infra/aws-poweruser/host
SECRETS=$ROOT/secrets
WD=$ROOT/wazuh-docker/single-node
log() { printf '[b89-deploy] %s\n' "$*"; }

# custom-b89 calls the edge over HTTPS from inside the Manager. All deployment entrypoints
# that include compose.b89.yaml require the same host trust bundle before doing any work.
EDGE_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
[[ -s $EDGE_CA_BUNDLE && -r $EDGE_CA_BUNDLE ]] || {
  echo "host CA bundle missing or unreadable: $EDGE_CA_BUNDLE" >&2
  exit 1
}

export DEBIAN_FRONTEND=noninteractive
command -v envsubst >/dev/null || apt-get install -y gettext-base
python3 -c 'import bcrypt, yaml' 2>/dev/null || apt-get install -y python3-bcrypt python3-yaml
command -v certbot >/dev/null || apt-get install -y certbot
install -d -m 0700 "$SECRETS"
install -d -m 0755 "$ROOT/config" /var/www/certbot

# --- 1. Secretos (una sola vez) -------------------------------------------------
# Política de la API de Wazuh: mayúscula, minúscula, dígito y símbolo de .*+?-
wpass() { printf '%sAa9.' "$(openssl rand -hex 16)"; }
if [[ ! -s $SECRETS/compose.env ]]; then
  log 'generando secretos'
  {
    echo "INDEXER_ADMIN_PASSWORD=$(wpass)"
    echo "KIBANASERVER_PASSWORD=$(wpass)"
    echo "WAZUH_API_PASSWORD=$(wpass)"
    echo "POSTGRES_ADMIN_PASSWORD=$(openssl rand -hex 24)"
    echo "B89_MIGRATOR_PASSWORD=$(openssl rand -hex 24)"
    echo "B89_RUNTIME_PASSWORD=$(openssl rand -hex 24)"
  } >"$SECRETS/compose.env"
  openssl rand -base64 18 | tr -d '/+=' | head -c 20 | sed 's/^/B89-/' >"$SECRETS/demo-admin-password.txt"
  chmod 600 "$SECRETS"/*
fi
set -a; . "$SECRETS/compose.env"; set +a

# --- 2. PKI interna de PostgreSQL ------------------------------------------------
if [[ ! -s $ROOT/pki/ca.pem ]]; then
  log 'creando CA interna y certificado de postgres'
  install -d -m 0755 "$ROOT/pki" "$ROOT/pki/postgres"
  openssl req -x509 -new -nodes -newkey rsa:3072 -sha256 -days 1825 -subj '/CN=B89 SOC dev internal CA' \
    -keyout "$SECRETS/ca.key" -out "$ROOT/pki/ca.pem"
  openssl req -new -nodes -newkey rsa:2048 -subj '/CN=postgres' \
    -keyout "$ROOT/pki/postgres/postgres.key" -out /tmp/pg.csr
  openssl x509 -req -in /tmp/pg.csr -CA "$ROOT/pki/ca.pem" -CAkey "$SECRETS/ca.key" -CAcreateserial \
    -days 825 -sha256 -extfile <(printf 'subjectAltName=DNS:postgres\nextendedKeyUsage=serverAuth\n') \
    -out "$ROOT/pki/postgres/postgres.crt"
  rm -f /tmp/pg.csr
  chmod 0644 "$ROOT/pki/ca.pem" "$ROOT/pki/postgres/postgres.crt"
  chown 999:999 "$ROOT/pki/postgres/postgres.key"; chmod 0600 "$ROOT/pki/postgres/postgres.key"
fi

# --- 3. wazuh-docker fijado + certificados + usuarios internos ---------------------
if [[ ! -d $ROOT/wazuh-docker ]]; then
  log "clonando wazuh-docker $WAZUH_DOCKER_TAG"
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$WAZUH_DOCKER_TAG" \
    https://github.com/wazuh/wazuh-docker.git "$ROOT/wazuh-docker"
fi
cd "$WD"
if [[ ! -s config/wazuh_indexer_ssl_certs/root-ca.pem ]]; then
  log 'generando certificados de Wazuh'
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
if [[ ! -f $SECRETS/.internal-users-applied ]]; then
  log 'aplicando hashes de admin y kibanaserver en internal_users.yml (antes del primer arranque)'
  python3 - config/wazuh_indexer/internal_users.yml <<'PY'
import os, sys, bcrypt, yaml
path = sys.argv[1]
data = yaml.safe_load(open(path))
for user, var in (("admin", "INDEXER_ADMIN_PASSWORD"), ("kibanaserver", "KIBANASERVER_PASSWORD")):
    data[user]["hash"] = bcrypt.hashpw(os.environ[var].encode(), bcrypt.gensalt(12)).decode()
yaml.safe_dump(data, open(path, "w"), sort_keys=False)
PY
  touch "$SECRETS/.internal-users-applied"
fi
# La app de Wazuh del dashboard lee la credencial de wazuh-wui de este archivo (el oficial trae
# la de ejemplo). Solo lo lee el uid 1000 del contenedor.
python3 - config/wazuh_dashboard/wazuh.yml <<'PY'
import os, sys, yaml
path = sys.argv[1]
data = yaml.safe_load(open(path))
for host in data["hosts"]:
    for entry in host.values():
        entry["password"] = os.environ["WAZUH_API_PASSWORD"]
        # run_as: false (como infra/local/wazuh-dashboard/wazuh.local.yml): la app habla con la API
        # del manager como wazuh-wui; con run_as la API intentaría mapear cada usuario B89 y el
        # chequeo «API connection» se queda girando.
        entry["run_as"] = False
# Los datos viven en wazuh-alerts-* (el manager no se renombra). Un `pattern`/prefijo b89-* deja
# los módulos de la app (Office 365, vulnerabilidades, SCA, FIM...) vacíos: se vuelve al default.
for key in ("pattern", "alerts.sample.prefix", "cron.prefix"):
    data.pop(key, None)
# Informes PDF de la app de Wazuh con identidad B89 (claves customization.* de 4.14; cabecera
# 3 líneas × 40, pie 2 × 50). El logo es el de assets/wazuh-app/logo_reports.png (targets.tsv).
data["customization.enabled"] = True
data["customization.reports.header"] = "B89 SOC · Operaciones de Seguridad\nsoc@b89.io\nhttps://dev.security.b89.io"
data["customization.reports.footer"] = "B89 SOC · Informe confidencial\nGenerado por B89 SecOps (motor Wazuh)"
yaml.safe_dump(data, open(path, "w"), sort_keys=False)
PY
chown 1000:1000 config/wazuh_dashboard/wazuh.yml; chmod 0600 config/wazuh_dashboard/wazuh.yml

# --- 4. Config del dashboard y del API ------------------------------------------
# Sin los plugins B89 (login b89_ops) no hay proxy auth posible: se aborta en vez de exponer el
# formulario del Security plugin.
# Si el envío no trae los zips (estación sin Docker), se compilan aquí con el Docker del nodo; el árbol
# de OSD queda en caché en el volumen b89-osd-build, así que solo la primera vez es lenta.
# Un zip enviado solo se usa si su huella (b89-plugins.source-sha256, la escribe build-plugins.sh)
# coincide con las fuentes de esta release. El 2026-12-20 un zip viejo olvidado en plugins-dist de la
# estación (ignorado por git pero incluido en el tar) publicó la consola DLP antigua sobre `main`.
PLUGINS_DIST=$SRC/infra/local/wazuh-dashboard/plugins-dist
plugins_hash="$(bash "$SRC/infra/local/wazuh-dashboard/plugins-source-hash.sh")"
if ! compgen -G "$PLUGINS_DIST/b89Ops-*.zip" >/dev/null; then
  plugins_rebuild='no vienen zips'
elif [[ "$(cat "$PLUGINS_DIST/b89-plugins.source-sha256" 2>/dev/null)" != "$plugins_hash" ]]; then
  plugins_rebuild='los zips enviados no corresponden a las fuentes de esta release'
  rm -f "$PLUGINS_DIST"/*.zip "$PLUGINS_DIST/b89-plugins.source-sha256"
else
  plugins_rebuild=''
  log 'plugins B89: zips enviados verificados contra las fuentes'
fi
if [[ -n $plugins_rebuild ]]; then
  log "compilando los plugins B89 en el nodo (build-plugins.sh): $plugins_rebuild"
  # El contenedor de compilación corre como 1000:1000 y copia los zips a /out (plugins-dist).
  install -d -o 1000 -g 1000 "$PLUGINS_DIST"
  chown 1000:1000 "$PLUGINS_DIST"
  bash "$SRC/infra/local/wazuh-dashboard/build-plugins.sh"
fi
compgen -G "$PLUGINS_DIST/b89Ops-*.zip" >/dev/null \
  || { echo 'faltan los plugins B89 en infra/local/wazuh-dashboard/plugins-dist (build-plugins.sh)' >&2; exit 1; }
[[ "$(cat "$PLUGINS_DIST/b89-plugins.source-sha256" 2>/dev/null)" == "$plugins_hash" ]] \
  || { echo 'los zips de plugins B89 no corresponden a las fuentes de esta release' >&2; exit 1; }
cp "$HOST_DIR/opensearch_dashboards.yml" "$ROOT/config/opensearch_dashboards.yml"
chmod 0644 "$ROOT/config/opensearch_dashboards.yml"

if [[ ! -s $SECRETS/api.env ]]; then
  log 'generando secretos del API'
  demo_hash="$(docker run --rm -i -v "$SRC/scripts/dev:/s:ro" node:24.21.0-trixie-slim \
    node /s/hash-demo-admin-password.mjs <"$SECRETS/demo-admin-password.txt")"
  vapid="$(openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 -w0)"
  {
    echo "B89_POSTGRES_PASSWORD=$B89_RUNTIME_PASSWORD"
    echo "B89_ENTITY_REF_KEY=$(openssl rand 48 | base64 -w0 | tr '+/' '-_' | tr -d '=')"
    echo "B89_VAPID_PRIVATE_KEY=$vapid"
    # Comillas simples: Compose interpola `$` en env_file y el hash scrypt los contiene.
    echo "B89_DEMO_ADMIN_PASSWORD_HASH='$demo_hash'"
  } >"$SECRETS/api.env"
  chmod 600 "$SECRETS/api.env"
fi
# Lista blanca de la API de pagos: un token propio para que el timer de colectores lea
# /api/cloudflare/allowlist/feed. Se genera una vez y se conserva; la misma copia va al directorio
# de credenciales de los colectores. Python escribe los archivos: el token nunca va en argumentos.
install -d -o root -g root -m 0700 "$SECRETS/collectors"
python3 - "$SECRETS/api.env" "$SECRETS/collectors/allowlist-feed-token" <<'PY'
import os, secrets, sys
from pathlib import Path
env, token_file = map(Path, sys.argv[1:])
lines = env.read_text(encoding="utf-8").splitlines()
found = [line.split("=", 1)[1].strip().strip("'\"") for line in lines if line.startswith("B89_ALLOWLIST_FEED_TOKEN=")]
value = found[-1] if found and len(found[-1]) >= 32 else secrets.token_urlsafe(48)
lines = [line for line in lines if not line.startswith("B89_ALLOWLIST_FEED_TOKEN=")] + [f"B89_ALLOWLIST_FEED_TOKEN={value}"]
NL = chr(10)
for path, text in ((env, NL.join(lines) + NL), (token_file, value + NL)):
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
PY
# Entra uses the app registration secret provisioned from the local .env into services.env.
# Never let a generated placeholder secret make production sign-in appear configured.
entra_client_secret="$(grep -s '^B89_ENTRA_CLIENT_SECRET=.' "$SECRETS/services.env" | cut -d= -f2- || true)"
if [[ -z $entra_client_secret ]]; then
  echo 'Entra: falta el client secret en /opt/b89/secrets/services.env; no se inicia el API' >&2
  exit 1
fi
sed -i '/^B89_ENTRA_CLIENT_SECRET=/d' "$SECRETS/api.env"
printf "B89_ENTRA_CLIENT_SECRET='%s'\n" "$entra_client_secret" >>"$SECRETS/api.env"
chmod 600 "$SECRETS/api.env"
unset entra_client_secret
# Cloudflare SOAR uses a dedicated account list. Keep provider credentials out of the public
# config and copy only explicitly named values from the host's root-only services.env.
sed -i '/^B89_CLOUDFLARE_/d' "$SECRETS/api.env"
cf_response_token="$(grep -s '^B89_CLOUDFLARE_RESPONSE_TOKEN=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_response_token_ref="$(grep -s '^B89_CLOUDFLARE_RESPONSE_TOKEN_REF=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_account_id="$(grep -s '^B89_CLOUDFLARE_ACCOUNT_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_auto_list="$(grep -s '^B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_night_list="$(grep -s '^B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_exclusion_list="$(grep -s '^B89_CLOUDFLARE_EXCLUSION_LIST_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_waf_zone="$(grep -s '^B89_CLOUDFLARE_WAF_ZONE_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_waf_rule="$(grep -s '^B89_CLOUDFLARE_WAF_RULE_ID=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
cf_night_enabled="$(grep -s '^B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED=' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
for cf_id in "$cf_account_id" "$cf_auto_list" "$cf_night_list" "$cf_exclusion_list" "$cf_waf_zone" "$cf_waf_rule"; do
  [[ -z $cf_id || $cf_id =~ ^[A-Za-z0-9_-]{1,128}$ ]] || {
    echo 'Cloudflare: identificador inválido en services.env; no se reescribe configuración' >&2; exit 1;
  }
done
if [[ -n $cf_waf_zone ]]; then
  printf "b89_ops.nightZoneId: '%s'\n" "$cf_waf_zone" >>"$ROOT/config/opensearch_dashboards.yml"
fi
# La lista de consola (AUTO_BLOCK) y la nocturna son listas distintas (B16): nunca se usa una como la
# otra. Token y cuenta se escriben si hay alguna de las dos; la lista de consola solo si existe.
if [[ ( -n $cf_response_token || -n $cf_response_token_ref ) && -n $cf_account_id && ( -n $cf_auto_list || -n $cf_night_list ) ]]; then
  [[ $cf_response_token != *$'\n'* && $cf_response_token != *$'\r'* ]] || {
    echo 'Cloudflare: token inválido en services.env; no se reescribe configuración' >&2; exit 1;
  }
  if [[ -n $cf_response_token ]]; then
    printf "B89_CLOUDFLARE_RESPONSE_TOKEN='%s'\n" "$cf_response_token" >>"$SECRETS/api.env"
  else
    printf "B89_CLOUDFLARE_RESPONSE_TOKEN_REF='%s'\n" "$cf_response_token_ref" >>"$SECRETS/api.env"
  fi
  printf 'B89_CLOUDFLARE_ACCOUNT_ID=%s\n' "$cf_account_id" >>"$SECRETS/api.env"
  if [[ -n $cf_auto_list ]]; then
    printf 'B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID=%s\n' "$cf_auto_list" >>"$SECRETS/api.env"
    log 'Cloudflare: lectura de bloqueos y retirada manual configuradas'
  else
    log 'Cloudflare: sin lista de consola; bloqueos manuales deshabilitados (la nocturna usa su propia lista)'
  fi
  chmod 600 "$SECRETS/api.env"
else
  log 'Cloudflare: falta token/account/list; administración de bloqueos queda deshabilitada'
fi
# Se escribe en secrets/api.env (limpiado de B89_CLOUDFLARE_* arriba): config/api.env se regenera
# desde la plantilla más abajo y borraba esta configuración antes del arranque del API.
if [[ $cf_night_enabled == true && ( -n $cf_response_token || -n $cf_response_token_ref ) && -n $cf_account_id && -n $cf_night_list && -n $cf_exclusion_list && -n $cf_waf_zone && -n $cf_waf_rule ]]; then
  printf '%s\n' \
    'B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED=true' \
    "B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID=$cf_night_list" \
    "B89_CLOUDFLARE_EXCLUSION_LIST_ID=$cf_exclusion_list" \
    "B89_CLOUDFLARE_WAF_ZONE_ID=$cf_waf_zone" \
    "B89_CLOUDFLARE_WAF_RULE_ID=$cf_waf_rule" >>"$SECRETS/api.env"
  log 'Cloudflare SOAR: configuración completa; el runtime verificará WAF, exclusiones y permisos antes de admitir acciones'
else
  printf '%s\n' 'B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED=false' >>"$SECRETS/api.env"
  log 'Cloudflare SOAR: contención nocturna deshabilitada hasta completar sus listas y regla WAF'
fi
chmod 600 "$SECRETS/api.env"
unset cf_response_token cf_response_token_ref cf_account_id cf_auto_list cf_night_list cf_exclusion_list cf_waf_zone cf_waf_rule cf_night_enabled
# RabbitDLP de un clic (docs/33): el instalador aprovisionado recibe del API el administrador Wazuh
# y la contraseña de registro (authd) solo con una clave de aprovisionamiento vigente; así quien
# instala no escribe nada salvo el nombre del equipo. La contraseña nunca sale de secrets/.
sed -i '/^B89_DLP_WAZUH_/d' "$SECRETS/api.env"
# Los agentes Wazuh (TCP 1514/1515) no pasan por el ALB de $SOC_HOSTNAME: van a la EIP, publicada
# como agents.$SOC_HOSTNAME (main.tf). Se entregan el nombre y la IP pública (separados por coma):
# el agente queda con los dos administradores y conmuta solo si el DNS o una ruta fallan.
imds_token="$(curl -s -m 3 -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' || true)"
wazuh_public_ip="$(curl -s -m 3 -H "X-aws-ec2-metadata-token: $imds_token" http://169.254.169.254/latest/meta-data/public-ipv4 || true)"
unset imds_token
[[ $wazuh_public_ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || wazuh_public_ip=''
wazuh_manager=''
getent hosts "agents.$SOC_HOSTNAME" >/dev/null 2>&1 && wazuh_manager="agents.$SOC_HOSTNAME"
if [[ -n $wazuh_public_ip ]]; then wazuh_manager="${wazuh_manager:+$wazuh_manager,}$wazuh_public_ip"; fi
[[ -n $wazuh_manager ]] || wazuh_manager="$SOC_HOSTNAME"
printf 'B89_DLP_WAZUH_MANAGER=%s\n' "$wazuh_manager" >>"$SECRETS/api.env"
if [[ -s $SECRETS/wazuh-authd.pass ]]; then
  printf "B89_DLP_WAZUH_REGISTRATION_PASSWORD='%s'\n" "$(tr -d '\r\n' <"$SECRETS/wazuh-authd.pass")" >>"$SECRETS/api.env"
else
  log 'RabbitDLP: falta wazuh-authd.pass; los instaladores pedirán la contraseña de registro de Wazuh'
fi
chmod 600 "$SECRETS/api.env"
# Cuentas demo por rol (B89_DEMO_ACCOUNTS, docs/04-identidad-y-acceso.md): la fuente es
# secrets/demo-accounts.txt (0600, una cuenta por línea: `usuario rol contraseña`; `#` comenta).
# Una línea B89_DEMO_ACCOUNTS ya presente en secrets/api.env se conserva tal cual; si falta (p. ej.
# api.env regenerado), se rehacen los hashes scrypt desde el .txt. Guarda: si el código aún no
# admite la variable (KNOWN_B89_VARIABLES), definirla tumbaría el arranque del API.
if [[ -s $SECRETS/demo-accounts.txt ]] && ! grep -q '^B89_DEMO_ACCOUNTS=' "$SECRETS/api.env"; then
  if grep -q "'B89_DEMO_ACCOUNTS'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
    log 'cuentas demo: regenerando B89_DEMO_ACCOUNTS desde secrets/demo-accounts.txt'
    demo_accounts=''
    while read -r demo_user demo_role demo_password; do
      [[ -z $demo_user || $demo_user == \#* ]] && continue
      [[ $demo_user =~ ^[a-z0-9][a-z0-9._@+-]{2,63}$ && $demo_role =~ ^b89\.(soc\.analyst|soc\.lead|auditor|platform\.admin)$ ]] \
        || { echo 'secrets/demo-accounts.txt: línea inválida' >&2; exit 1; }
      demo_account_hash="$(printf '%s' "$demo_password" | docker run --rm -i -v "$SRC/scripts/dev:/s:ro" \
        node:24.21.0-trixie-slim node /s/hash-demo-admin-password.mjs)"
      demo_accounts+="${demo_accounts:+,}{\"username\":\"$demo_user\",\"role\":\"$demo_role\",\"passwordHash\":\"$demo_account_hash\"}"
    done <"$SECRETS/demo-accounts.txt"
    # Comillas simples: Compose interpola `$` en env_file y los hashes scrypt los contienen.
    [[ -n $demo_accounts ]] && printf "B89_DEMO_ACCOUNTS='[%s]'\n" "$demo_accounts" >>"$SECRETS/api.env"
    chmod 600 "$SECRETS/api.env"
    unset demo_accounts demo_user demo_role demo_password demo_account_hash
  else
    log 'cuentas demo: el código aún no admite B89_DEMO_ACCOUNTS; solo la cuenta admin'
  fi
fi
# Entra real + cuentas demo exige el opt-in B89_DEMO_LOGIN_WITH_ENTRA (api.env.template). Si el
# código copiado no lo admite, el API no arrancaría (CONFIG_VALUE_INVALID): se aborta antes.
grep -q "'B89_DEMO_LOGIN_WITH_ENTRA'" "$SRC/platform/configuration/src/schema/environment.schema.ts"   || { echo 'el código no admite B89_DEMO_LOGIN_WITH_ENTRA; no se reescribe config/api.env' >&2; exit 1; }
# La excepción demo vence como máximo a los 30 días del arranque: se renueva en cada despliegue.
DEMO_UNTIL="$(date -u -d '+29 days' +%Y-%m-%dT%H:%M:%SZ)" SOC_HOSTNAME="$SOC_HOSTNAME" \
  envsubst '${SOC_HOSTNAME} ${DEMO_UNTIL}' <"$HOST_DIR/api.env.template" >"$ROOT/config/api.env"
# Informes de Bunny: sin el servicio desplegado (SKIP_API_BUILD=1) o con código que aún no admite
# B89_REPORTS_* (KNOWN_B89_VARIABLES), la URL tumbaría el arranque del API: se quita de la config.
if [[ ${SKIP_API_BUILD:-0} == 1 ]]   || ! grep -q "'B89_REPORTS_TOKEN'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  sed -i '/^B89_REPORTS_/d' "$ROOT/config/api.env"
fi
chmod 0644 "$ROOT/config/api.env"

# Configuración pública del correlador; el helper conserva este archivo después de crearlo.
# Emitir alertas sigue desactivado hasta revisar una canary y cambiarlo explícitamente.
[[ ! -L $ROOT/config/correlator.env ]] || { echo 'config/correlator.env no puede ser un symlink' >&2; exit 1; }
if [[ ! -e $ROOT/config/correlator.env ]]; then
  printf '%s\n' 'B89_CORRELATOR_EMIT=false' >"$ROOT/config/correlator.env"
fi
[[ -f $ROOT/config/correlator.env ]] || { echo 'config/correlator.env no es un archivo regular' >&2; exit 1; }
chown root:root "$ROOT/config/correlator.env"
chmod 0644 "$ROOT/config/correlator.env"

# Bunny (asistente IA): sin IAM no hay Bedrock, así que usa Claude por la API directa de Anthropic
# con la clave B89_CLAUDE_API de /opt/b89/secrets/services.env (nunca en el repo). Cada despliegue
# la vuelve a copiar a api.env (así una rotación se aplica). Sin clave queda apagado.
# Guarda: hasta que platform/configuration acepte las variables B89_BUNNY_* (KNOWN_B89_VARIABLES),
# activarlas tumba el arranque del API con CONFIG_VALUE_INVALID.
sed -i '/^B89_BUNNY_/d' "$SECRETS/api.env"
bunny_key="$(grep -s '^B89_CLAUDE_API=.\+' "$SECRETS/services.env" | cut -d= -f2- || true)"
if ! grep -q "'B89_BUNNY_API_KEY'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  log 'Bunny: el código aún no admite B89_BUNNY_* en la configuración; asistente apagado'
elif [[ -n $bunny_key ]]; then
  printf 'B89_BUNNY_API_KEY=%s\n' "$bunny_key" >>"$SECRETS/api.env"; chmod 600 "$SECRETS/api.env"
  log 'Bunny: clave de Anthropic presente, asistente activado (Claude)'
  printf '%s\n' 'B89_BUNNY_ENABLED=true' 'B89_BUNNY_PROVIDER=anthropic' 'B89_BUNNY_EFFORT=medium' \
    'B89_BUNNY_REDACT_PII=true' >>"$ROOT/config/api.env"
  sed -i "s/^b89_ops.bunny.enabled: .*/b89_ops.bunny.enabled: true/" "$ROOT/config/opensearch_dashboards.yml"
else
  log 'Bunny: sin B89_CLAUDE_API en secrets/services.env, asistente apagado'
fi
unset bunny_key

# Reputación de IP (AbuseIPDB) para el Analista IA y Bunny: clave ABUSEIPDB_API_KEY de
# secrets/services.env (nunca en el repo), copiada en cada despliegue (una rotación se aplica).
# Sin clave el enriquecimiento queda apagado y los expedientes lo declaran como vacío.
sed -i '/^B89_ABUSEIPDB_/d' "$SECRETS/api.env"
abuseipdb_key="$(grep -s '^ABUSEIPDB_API_KEY=.\+' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
if ! grep -q "'B89_ABUSEIPDB_API_KEY'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  log 'AbuseIPDB: el código aún no admite B89_ABUSEIPDB_API_KEY; reputación de IP apagada'
elif [[ -n $abuseipdb_key ]]; then
  printf 'B89_ABUSEIPDB_API_KEY=%s\n' "$abuseipdb_key" >>"$SECRETS/api.env"; chmod 600 "$SECRETS/api.env"
  log 'AbuseIPDB: clave presente, reputación de IP activada'
else
  log 'AbuseIPDB: sin ABUSEIPDB_API_KEY en secrets/services.env, reputación de IP apagada'
fi
unset abuseipdb_key
# VirusTotal como proveedor alternativo de reputación de IP (se usa solo si no hay AbuseIPDB).
sed -i '/^B89_VIRUSTOTAL_/d' "$SECRETS/api.env"
vt_key="$(grep -sE '^(VIRUS_TOTAL_API_KEY|VIRUSTOTAL_API_KEY)=.+' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
if [[ -n $vt_key ]] && grep -q "'B89_VIRUSTOTAL_API_KEY'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  printf 'B89_VIRUSTOTAL_API_KEY=%s\n' "$vt_key" >>"$SECRETS/api.env"; chmod 600 "$SECRETS/api.env"
  log 'VirusTotal: clave presente, reputación de IP por VirusTotal disponible'
fi
unset vt_key

# Analista IA (24/7): el proceso vive dentro del API y lo enciende B89_ANALYST_ENABLED. Por decisión
# del dueño queda ENCENDIDO por defecto; services.env puede apagarlo (B89_ANALYST_ENABLED=false) o
# cambiar el techo diario de gasto estimado (B89_ANALYST_DAILY_CEILING_USD, por defecto 2 USD).
# Sin clave de Claude no hay inferencia: el techo no se escribe y todo se resuelve por reglas.
# Lo que el admin elige en Analista IA → Configuración (modo, acciones, techo menor) se aplica
# encima de esto: la configuración solo puede restringir lo que el despliegue habilita.
if ! grep -q "'B89_ANALYST_ENABLED'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  log 'Analista IA: el código aún no admite B89_ANALYST_*; analista apagado'
else
  analyst_enabled="$(grep -s '^B89_ANALYST_ENABLED=' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
  analyst_enabled="${analyst_enabled:-true}"
  [[ $analyst_enabled == true || $analyst_enabled == false ]] || {
    echo 'B89_ANALYST_ENABLED inválido en secrets/services.env (true|false)' >&2; exit 1;
  }
  printf 'B89_ANALYST_ENABLED=%s\n' "$analyst_enabled" >>"$ROOT/config/api.env"
  if [[ $analyst_enabled == true ]] && grep -q '^B89_BUNNY_API_KEY=.' "$SECRETS/api.env"; then
    analyst_ceiling="$(grep -s '^B89_ANALYST_DAILY_CEILING_USD=' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
    analyst_ceiling="${analyst_ceiling:-2}"
    [[ $analyst_ceiling =~ ^[0-9]{1,4}(\.[0-9]{1,2})?$ ]] || {
      echo 'B89_ANALYST_DAILY_CEILING_USD inválido en secrets/services.env' >&2; exit 1;
    }
    printf 'B89_ANALYST_DAILY_CEILING_USD=%s\n' "$analyst_ceiling" >>"$ROOT/config/api.env"
    log "Analista IA: encendido; techo diario estimado ${analyst_ceiling} USD"
  elif [[ $analyst_enabled == true ]]; then
    log 'Analista IA: encendido sin clave de Claude; solo reglas deterministas (sin inferencia)'
  else
    log 'Analista IA: apagado por secrets/services.env'
  fi
  unset analyst_enabled analyst_ceiling
fi

# Autonomía L1 de agentes (N16–N18, docs/soc-learning/35–37). Apagada por defecto; services.env la
# enciende con B89_ANALYST_MODEL_VERDICT_CLOSE, B89_AGENT_TRIAGE_ENABLED y B89_AGENT_AUTOPILOT_ENABLED
# (true|false). B89_AGENT_GATEWAY_DISABLED (lista de agentes) apaga a uno en el piloto y la pasarela.
# El piloto sin analista o sin triaje se rechaza AQUÍ: el API no arrancaría (assistant.schema.ts).
if grep -q "'B89_AGENT_AUTOPILOT_ENABLED'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  analyst_now="$(grep -s '^B89_ANALYST_ENABLED=' "$ROOT/config/api.env" | tail -1 | cut -d= -f2- || true)"
  for flag in B89_ANALYST_MODEL_VERDICT_CLOSE B89_AGENT_TRIAGE_ENABLED B89_AGENT_AUTOPILOT_ENABLED; do
    value="$(grep -s "^$flag=" "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
    value="${value:-false}"
    [[ $value == true || $value == false ]] || { echo "$flag inválido en secrets/services.env (true|false)" >&2; exit 1; }
    printf '%s=%s\n' "$flag" "$value" >>"$ROOT/config/api.env"
    declare "l1_${flag}=$value"
  done
  if [[ $l1_B89_AGENT_AUTOPILOT_ENABLED == true && ( ${analyst_now:-false} != true || $l1_B89_AGENT_TRIAGE_ENABLED != true ) ]]; then
    echo 'B89_AGENT_AUTOPILOT_ENABLED=true exige B89_ANALYST_ENABLED=true y B89_AGENT_TRIAGE_ENABLED=true' >&2; exit 1
  fi
  disabled_agents="$(grep -s '^B89_AGENT_GATEWAY_DISABLED=' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
  if [[ -n $disabled_agents ]]; then
    [[ $disabled_agents =~ ^(grok|duet|dot)@b89\.io(,(grok|duet|dot)@b89\.io)*$ ]] || {
      echo 'B89_AGENT_GATEWAY_DISABLED inválido en secrets/services.env' >&2; exit 1;
    }
    printf 'B89_AGENT_GATEWAY_DISABLED=%s\n' "$disabled_agents" >>"$ROOT/config/api.env"
  fi
  log "Agentes SOC: cierre por veredicto=${l1_B89_ANALYST_MODEL_VERDICT_CLOSE} triaje=${l1_B89_AGENT_TRIAGE_ENABLED} piloto=${l1_B89_AGENT_AUTOPILOT_ENABLED} apagados=${disabled_agents:-ninguno}"
  unset analyst_now flag value disabled_agents l1_B89_ANALYST_MODEL_VERDICT_CLOSE l1_B89_AGENT_TRIAGE_ENABLED l1_B89_AGENT_AUTOPILOT_ENABLED
fi

# MFA relajado temporal para Entra (decisión del dueño, 2026-11-17): Entra no emite `amr` en el
# id_token v2, así que el MFA queda a cargo del Acceso condicional del tenant hasta la fecha que
# fije services.env (B89_ENTRA_MFA_RELAXED_UNTIL=AAAA-MM-DD, como máximo 90 días). Sin la línea,
# o con una fecha vencida, B89 vuelve a exigir el `amr` de MFA en el token.
mfa_relaxed="$(grep -s '^B89_ENTRA_MFA_RELAXED_UNTIL=.' "$SECRETS/services.env" | tail -1 | cut -d= -f2- || true)"
if [[ -n $mfa_relaxed ]]; then
  if ! grep -q "'B89_ENTRA_MFA_RELAXED_UNTIL'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
    log 'Entra: el código aún no admite B89_ENTRA_MFA_RELAXED_UNTIL; se exige MFA en el token'
  elif [[ $mfa_relaxed =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    printf 'B89_ENTRA_MFA_RELAXED_UNTIL=%s\n' "$mfa_relaxed" >>"$ROOT/config/api.env"
    log "Entra: MFA relajado hasta $mfa_relaxed (identidades con rol; el MFA lo exige Entra)"
  else
    echo 'B89_ENTRA_MFA_RELAXED_UNTIL inválido en secrets/services.env (AAAA-MM-DD)' >&2; exit 1
  fi
fi
unset mfa_relaxed

# Teams Workflow: el webhook firmado es una credencial y solo vive en services.env (0600).
# Se copia al env privado del API para activar el transporte SOC ya implementado; si no existe,
# el canal queda apagado. Nunca mostrar ni pasar la URL por argumentos o logs.
sed -i '/^B89_TEAMS_WORKFLOW_URL=/d' "$SECRETS/api.env"
teams_workflow_url="$(grep -s '^B89_TEAMS_WORKFLOW_URL=.' "$SECRETS/services.env" | cut -d= -f2- || true)"
if [[ -n $teams_workflow_url ]]; then
  [[ $teams_workflow_url != *$'\n'* && $teams_workflow_url != *$'\r'* ]] || {
    echo 'Teams Workflow URL inválida en secrets/services.env' >&2; exit 1;
  }
  printf 'B89_TEAMS_WORKFLOW_URL=%s\n' "$teams_workflow_url" >>"$SECRETS/api.env"
  chmod 600 "$SECRETS/api.env"
  log 'Teams: webhook de alertas de revisión configurado'
else
  log 'Teams: falta B89_TEAMS_WORKFLOW_URL en secrets/services.env; notificaciones apagadas'
fi
unset teams_workflow_url

# Respaldo por correo: el buzón remitente (UPN) también vive en services.env y se copia igual que
# el webhook de Teams. Sin él, el canal de correo queda «sin configurar» y el respaldo de un P1 es
# solo la bandeja. Guarda: el código debe admitir la variable (una desconocida tumba el arranque)
# y el valor debe ser una dirección de una sola línea. La dirección no se muestra en el log.
sed -i '/^B89_ALERT_MAIL_SENDER=/d' "$SECRETS/api.env"
alert_mail_sender="$(grep -s '^B89_ALERT_MAIL_SENDER=.' "$SECRETS/services.env" | cut -d= -f2- || true)"
if ! grep -q "'B89_ALERT_MAIL_SENDER'" "$SRC/platform/configuration/src/schema/environment.schema.ts"; then
  log 'Correo: el código aún no admite B89_ALERT_MAIL_SENDER; respaldo por correo apagado'
elif [[ -n $alert_mail_sender ]]; then
  [[ $alert_mail_sender =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$ ]] || {
    echo 'B89_ALERT_MAIL_SENDER inválido en secrets/services.env' >&2; exit 1;
  }
  printf 'B89_ALERT_MAIL_SENDER=%s\n' "$alert_mail_sender" >>"$SECRETS/api.env"
  chmod 600 "$SECRETS/api.env"
  log 'Correo: buzón remitente del respaldo configurado'
else
  log 'Correo: falta B89_ALERT_MAIL_SENDER en secrets/services.env; respaldo por correo sin configurar'
fi
unset alert_mail_sender

COMPOSE=(docker compose --env-file "$SECRETS/compose.env" -f "$WD/docker-compose.yml" -f "$HOST_DIR/compose.b89.yaml")
# Con B89 Respond ya desplegado (deploy-respond.sh), el proyecto incluye sus servicios.
[[ -d $ROOT/respond/frontend ]] && COMPOSE+=(-f "$HOST_DIR/compose.respond.yaml")

# --- 5. Certificado público (HTTP-01 con webroot servido por un nginx temporal) ------
if [[ ! -s /etc/letsencrypt/live/$SOC_HOSTNAME/fullchain.pem ]]; then
  log "emitiendo certificado Let's Encrypt para $SOC_HOSTNAME"
  docker rm -f b89-acme >/dev/null 2>&1 || true
  docker run -d --name b89-acme -p 80:80 -v /var/www/certbot:/usr/share/nginx/html:ro nginx:1.29.3 >/dev/null
  certbot certonly --non-interactive --agree-tos --register-unsafely-without-email \
    --webroot --webroot-path /var/www/certbot -d "$SOC_HOSTNAME"
  docker rm -f b89-acme >/dev/null
fi
SOC_HOSTNAME="$SOC_HOSTNAME" envsubst '${SOC_HOSTNAME}' <"$HOST_DIR/edge.conf.template" >"$ROOT/config/edge.conf"
chmod 0644 "$ROOT/config/edge.conf"
cat >/etc/letsencrypt/renewal-hooks/deploy/b89-edge.sh <<'EOF'
#!/bin/sh
docker exec b89-edge-1 nginx -s reload || true
EOF
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/b89-edge.sh

# --- 6. Build y arranque -----------------------------------------------------
# SKIP_API_BUILD=1: conserva las imágenes vigentes del API y del migrador (p. ej. si apps/api
# tiene trabajo en curso que aún no compila).
if [[ ${SKIP_API_BUILD:-0} == 1 ]]; then
  log 'construyendo imagen del dashboard B89 (API, migrador, correlador e informes sin cambios)'
  "${COMPOSE[@]}" build wazuh.dashboard
else
  log 'construyendo imágenes (dashboard B89, API, migrador, correlador e informes)'
  "${COMPOSE[@]}" --profile tools build wazuh.dashboard api migrator correlator reports
fi
log 'arrancando Wazuh y PostgreSQL'
"${COMPOSE[@]}" up -d wazuh.indexer wazuh.manager postgres --wait

# The aws-events receiver must not write until its JSONL target and Wazuh localfile are ready.
# The installer validates and rolls back an invalid ossec.conf before restarting only Manager.
log 'instalando localfile y reglas AWS en Wazuh'
B89_RESTART=true bash "$SRC/wazuh/aws-events/install-aws-events.sh"
log 'arrancando receptor AWS después de preparar el localfile'
"${COMPOSE[@]}" up -d --wait aws-events
# Cloudflare Logpush: spool y secreto antes del contenedor (si no, Docker montaría un directorio).
bash "$SRC/wazuh/provider-ingestion/cloudflare/prepare-logpush-receiver.sh"
log 'arrancando receptor de Cloudflare Logpush'
"${COMPOSE[@]}" up -d --force-recreate --wait cloudflare-logpush

log 'roles de base de datos'
# Las contraseñas viajan por variables de entorno del exec (\getenv), no por argumentos.
{
  printf '%s\n' '\getenv mig B89_MIG' '\getenv run B89_RUN' 'BEGIN;' \
    "SELECT set_config('b89.migrator_password', :'mig', true), set_config('b89.runtime_password', :'run', true);"
  cat "$SRC/platform/database/bootstrap/roles.sql"
  echo 'COMMIT;'
} | B89_MIG="$B89_MIGRATOR_PASSWORD" B89_RUN="$B89_RUNTIME_PASSWORD" "${COMPOSE[@]}" exec -T \
  -e B89_MIG -e B89_RUN postgres psql -v ON_ERROR_STOP=1 -U b89_admin -d b89_secops -q -f - >/dev/null
log 'migraciones'
"${COMPOSE[@]}" --profile tools run --rm migrator migrate

log 'proxy auth B89 en el indexer (solo desde la IP del dashboard)'
INDEXER_ADMIN_PASSWORD="$INDEXER_ADMIN_PASSWORD" bash "$SRC/infra/aws-poweruser/scripts/apply-indexer-security.sh"

log 'ingesta sin Entra: lector, token y gateway'
INDEXER_ADMIN_PASSWORD="$INDEXER_ADMIN_PASSWORD" bash "$SRC/infra/aws-poweruser/scripts/setup-ingestion.sh"
if [[ ${SKIP_API_BUILD:-0} != 1 ]]; then
  log 'preparando secretos del correlador privado'
  bash "$SRC/infra/aws-poweruser/scripts/bootstrap-correlator.sh"
  log 'preparando el token del servicio de informes de Bunny'
  bash "$SRC/infra/aws-poweruser/scripts/bootstrap-reports.sh"
else
  log 'SKIP_API_BUILD=1: correlador e informes omitidos para conservar el contrato API desplegado'
fi
# Informes de Bunny: el servicio debe estar sano antes de recrear el API que lo consume.
if [[ ${SKIP_API_BUILD:-0} != 1 ]]; then
  log 'arrancando el servicio de informes de Bunny'
  "${COMPOSE[@]}" up -d --wait reports
fi
"${COMPOSE[@]}" up -d --force-recreate wazuh-gateway

log 'contenido B89 del manager (reglas, grupos, integraciones sin activar)'
bash "$SRC/infra/aws-poweruser/scripts/setup-wazuh-content.sh"
log 'agente Wazuh del propio nodo'
bash "$SRC/infra/aws-poweruser/scripts/setup-host-agent.sh"

log 'arrancando dashboard, API y edge'
log 'preparando volumen compartido de logs del edge'
"${COMPOSE[@]}" exec -T wazuh.manager sh -c \
  'install -d -o wazuh -g wazuh -m 0750 /var/ossec/logs/b89-collectors/edge && touch /var/ossec/logs/b89-collectors/edge/access.json /var/ossec/logs/b89-collectors/edge/error.log && chown wazuh:wazuh /var/ossec/logs/b89-collectors/edge/access.json /var/ossec/logs/b89-collectors/edge/error.log'
# Docker puede tardar en liberar la IP fija de un contenedor recién forzado a terminar
# («failed to set up container networking: Address already in use», 2026-12-21: dejó API,
# dashboard y edge creados sin arrancar). Reintentar arranca lo ya creado sin recrearlo.
if ! "${COMPOSE[@]}" up -d --force-recreate wazuh.dashboard api edge; then
  started=0
  for attempt in 1 2 3; do
    log "dashboard/API/edge no arrancaron; reintento ${attempt}/3 en 15 s (sin recrear)"
    sleep 15
    if "${COMPOSE[@]}" up -d --no-recreate wazuh.dashboard api edge; then started=1; break; fi
  done
  [[ $started == 1 ]] || { log 'dashboard/API/edge no arrancaron tras los reintentos'; exit 1; }
fi
if [[ ${SKIP_API_BUILD:-0} != 1 ]]; then
  log 'arrancando correlador privado (emisión controlada por correlator.env)'
  "${COMPOSE[@]}" up -d --force-recreate --wait correlator
fi
bash "$SRC/infra/aws-poweruser/scripts/bootstrap-wazuh-app.sh"
bash "$SRC/infra/aws-poweruser/scripts/bootstrap-detection-content.sh"
bash "$SRC/infra/aws-poweruser/scripts/setup-verified-m365-apps.sh"
"${COMPOSE[@]}" ps --format 'table {{.Name}}\t{{.Status}}'
log 'listo'
