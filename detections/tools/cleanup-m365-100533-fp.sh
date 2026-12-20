#!/usr/bin/env bash
# Audited bulk close for open Wazuh M365 rule 100533 alerts.
# Default is a complete read-only plan; pass --apply to execute the owner's FP decision.
set -Eeuo pipefail
ROOT=/opt/b89
SRC="$ROOT/src"
API_CONFIG="$ROOT/config/api.env"
API_SECRETS="$ROOT/secrets/api.env"
IMAGE="${B89_API_IMAGE:-b89/api:local}"

apply=0
limit=500000
while (($#)); do
  case "$1" in
    --apply) apply=1 ;;
    --limit)
      (($# >= 2)) || { echo 'falta valor para --limit' >&2; exit 64; }
      limit="$2"; shift
      [[ "$limit" =~ ^[0-9]{1,7}$ && "$limit" -ge 1 && "$limit" -le 1000000 ]] || {
        echo '--limit debe estar entre 1 y 1000000' >&2; exit 64;
      }
      ;;
    *) echo "opción no reconocida: $1" >&2; exit 64 ;;
  esac
  shift
done

[[ -r "$API_CONFIG" && -r "$API_SECRETS" ]] || {
  echo '[b89-m365-cleanup] falta config/API secrets' >&2; exit 66;
}
docker image inspect "$IMAGE" >/dev/null 2>&1 || {
  echo "[b89-m365-cleanup] imagen API no encontrada: $IMAGE" >&2; exit 69;
}
[[ -f "$SRC/detections/tools/cleanup-m365-100533-fp.mjs" && -f "$SRC/detections/tools/close-false-positives.mjs" ]] || {
  echo '[b89-m365-cleanup] scripts ausentes en la release activa' >&2; exit 66;
}

args=("--limit" "$limit")
((apply == 0)) || args+=(--apply)
docker run --rm --network b89_default \
  --env-file "$API_CONFIG" --env-file "$API_SECRETS" \
  -v "$SRC/detections/tools/cleanup-m365-100533-fp.mjs:/app/dist/cleanup-m365-100533-fp.mjs:ro" \
  -v "$SRC/detections/tools/close-false-positives.mjs:/app/dist/close-false-positives.mjs:ro" \
  "$IMAGE" /app/dist/cleanup-m365-100533-fp.mjs "${args[@]}"
