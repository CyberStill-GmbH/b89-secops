#!/usr/bin/env bash
# Audited bulk close for open Wazuh M365 rule 100533 alerts.
# Default is a complete read-only plan; pass --apply to execute the owner's FP decision.
set -Eeuo pipefail
ROOT=/opt/b89
SRC="$ROOT/src"
API_CONTAINER="${B89_API_CONTAINER:-b89-api-1}"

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

[[ -f "$SRC/detections/tools/cleanup-m365-100533-fp.mjs" && -f "$SRC/detections/tools/close-false-positives.mjs" ]] || {
  echo '[b89-m365-cleanup] scripts ausentes en la release activa' >&2; exit 66;
}
docker inspect "$API_CONTAINER" >/dev/null 2>&1 || {
  echo "[b89-m365-cleanup] contenedor API no encontrado: $API_CONTAINER" >&2; exit 69;
}
docker inspect --format '{{.State.Health.Status}}' "$API_CONTAINER" | grep -qx healthy || {
  echo '[b89-m365-cleanup] API no está healthy; no se modifican alertas' >&2; exit 69;
}

args=("--limit" "$limit")
((apply == 0)) || args+=(--apply)
cleanup_script="/tmp/b89-m365-cleanup-$$.mjs"
cleanup_support="/tmp/b89-m365-close-$$.mjs"
cleanup_container_files() {
  docker exec "$API_CONTAINER" /nodejs/bin/node -e \
    'const fs=require("node:fs"); for (const p of process.argv.slice(1)) fs.rmSync(p,{force:true})' \
    "$cleanup_script" "$cleanup_support" >/dev/null 2>&1 || true
}
trap cleanup_container_files EXIT
docker cp "$SRC/detections/tools/cleanup-m365-100533-fp.mjs" "$API_CONTAINER:$cleanup_script"
docker cp "$SRC/detections/tools/close-false-positives.mjs" "$API_CONTAINER:$cleanup_support"
docker exec -e "B89_CLOSE_FP_MODULE=$cleanup_support" \
  "$API_CONTAINER" /nodejs/bin/node "$cleanup_script" "${args[@]}"
