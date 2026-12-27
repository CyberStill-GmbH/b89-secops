#!/usr/bin/env bash
# Activates one unique staged source tree and runs the host deployment while holding the shared
# host lock. Invoked by ship.sh through SSH; stdin may carry Entra credential material and
# scrypt hashes for the two SOC agent accounts.
set -euo pipefail
umask 022

ROOT=/opt/b89
DEPLOY_LOCK=/run/lock/b89-wazuh-deploy.lock
if [[ ${B89_DEPLOY_LOCK_HELD:-0} != 1 ]]; then
  command -v flock >/dev/null || { echo 'flock is required to serialize B89 deployments' >&2; exit 69; }
  exec 9>"$DEPLOY_LOCK"
  flock -n 9 || { echo 'another B89 deployment is active on this host' >&2; exit 75; }
fi

STAGING=$ROOT/staging
RELEASES=$ROOT/releases
release_id=${1:-}
hostname=${2:-}
skip_api_build=${3:-0}
secret_present=${4:-0}
agent_accounts_present=${5:-0}

[[ $release_id =~ ^[0-9]{8}T[0-9]{6}-[a-f0-9]{4}$ ]] || {
  echo 'release id invalid' >&2
  exit 64
}
[[ $hostname =~ ^[A-Za-z0-9.-]{1,253}$ && $hostname != *..* ]] || {
  echo 'SOC_HOSTNAME invalid' >&2
  exit 64
}
[[ $skip_api_build == 0 || $skip_api_build == 1 ]] || {
  echo 'SKIP_API_BUILD invalid' >&2
  exit 64
}
[[ $secret_present == 0 || $secret_present == 1 ]] || {
  echo 'secret flag invalid' >&2
  exit 64
}
[[ $agent_accounts_present == 0 || $agent_accounts_present == 1 ]] || {
  echo 'agent accounts flag invalid' >&2
  exit 64
}

stage=$STAGING/$release_id
release=$RELEASES/$release_id
[[ -d $stage && ! -L $stage && ! -e $release ]] || {
  echo 'staged release is missing or already exists' >&2
  exit 73
}

if [[ $secret_present == 1 ]]; then
  secret_line=''
  IFS= read -r secret_line || { echo 'Entra secret input missing' >&2; exit 64; }
  [[ $secret_line == B89_ENTRA_CLIENT_SECRET=* && ${secret_line#*=} != '' && $secret_line != *$'\r'* ]] || {
    echo 'Entra secret input invalid' >&2
    exit 64
  }
fi

if [[ $agent_accounts_present == 1 ]]; then
  accounts_json=''
  allowed_cidrs=''
  IFS= read -r accounts_json || { echo 'agent account hashes input missing' >&2; exit 64; }
  IFS= read -r allowed_cidrs || { echo 'agent account CIDRs input missing' >&2; exit 64; }
fi

mkdir -p "$RELEASES"
SECRETS=$ROOT/secrets
API_ENV=$SECRETS/api.env
SERVICES_ENV=$SECRETS/services.env
api_env_backup=$SECRETS/.api.env.rollback.$release_id
services_env_backup=$SECRETS/.services.env.rollback.$release_id
api_env_existed=0
services_env_existed=0
credential_sync_started=0
previous_target=''
previous_directory=''
switched=0
rollback() {
  status=$?
  if ((status != 0 && credential_sync_started == 1)); then
    if ((api_env_existed == 1)); then
      mv -f -- "$api_env_backup" "$API_ENV" || echo 'failed to restore api.env after deploy error' >&2
    else
      rm -f -- "$API_ENV" || echo 'failed to remove api.env after deploy error' >&2
    fi
    if ((services_env_existed == 1)); then
      mv -f -- "$services_env_backup" "$SERVICES_ENV" || echo 'failed to restore services.env after deploy error' >&2
    else
      rm -f -- "$SERVICES_ENV" || echo 'failed to remove services.env after deploy error' >&2
    fi
  fi
  if ((status != 0 && switched == 1)); then
    if [[ -n $previous_target ]]; then
      ln -s "$previous_target" "$ROOT/src.rollback.$release_id"
      mv -Tf "$ROOT/src.rollback.$release_id" "$ROOT/src"
    else
      rm -f "$ROOT/src"
    fi
  fi
  rm -f -- "$api_env_backup" "$services_env_backup"
  return "$status"
}
trap rollback EXIT

# Back up the live credentials before a sync. The release's code and its credential version
# must roll back together when a deployment command or health check fails.
if ((secret_present == 1 || agent_accounts_present == 1)); then
  install -d -o root -g root -m 0700 "$SECRETS"
  if [[ -f $API_ENV ]]; then
    cp -- "$API_ENV" "$api_env_backup"
    chmod 0600 "$api_env_backup"
    api_env_existed=1
  fi
  if [[ -f $SERVICES_ENV ]]; then
    cp -- "$SERVICES_ENV" "$services_env_backup"
    chmod 0600 "$services_env_backup"
    services_env_existed=1
  fi
fi
if ((secret_present == 1 || agent_accounts_present == 1)); then
  credential_sync_started=1
fi
if [[ $secret_present == 1 ]]; then
  printf '%s\n' "$secret_line" | bash "$stage/infra/aws-poweruser/scripts/sync-entra-secret.sh"
  unset secret_line
fi
if [[ $agent_accounts_present == 1 ]]; then
  printf '%s\n%s\n' "$accounts_json" "$allowed_cidrs" \
    | bash "$stage/infra/aws-poweruser/scripts/sync-soc-agent-accounts.sh"
  unset accounts_json allowed_cidrs
fi

if [[ -L $ROOT/src ]]; then
  previous_target=$(readlink "$ROOT/src")
elif [[ -d $ROOT/src ]]; then
  previous_directory=$RELEASES/legacy-$release_id
  mv "$ROOT/src" "$previous_directory"
  previous_target=${previous_directory#"$ROOT/"}
  switched=1
elif [[ -e $ROOT/src ]]; then
  echo '/opt/b89/src is neither a directory nor symlink' >&2
  exit 73
fi

mv "$stage" "$release"
switched=1
ln -s "$release" "$ROOT/src.next.$release_id"
mv -Tf "$ROOT/src.next.$release_id" "$ROOT/src"

find -H "$ROOT/src" -type f \( -name '*.sh' -o -name '*.tsv' -o -name '*.yml' -o -name '*.yaml' -o -name '*.template' -o -name '*.conf' \) -exec sed -i 's/\r$//' {} +
B89_DEPLOY_LOCK_HELD=1 SKIP_API_BUILD=$skip_api_build SOC_HOSTNAME=$hostname \
  bash "$ROOT/src/infra/aws-poweruser/scripts/deploy-host.sh"

trap - EXIT
rm -f -- "$api_env_backup" "$services_env_backup"
echo "B89 deployment completed for release $release_id"
