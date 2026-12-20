#!/usr/bin/env bash
# Install the periodic verified-mail-app allowlist synchronizer on the B89 host.
set -Eeuo pipefail
SRC=/opt/b89/src
UNITS="$SRC/detections/m365/mailbox-access-noise/systemd"

[[ -r "$SRC/detections/tools/sync-verified-m365-apps.py" ]] || {
  echo '[b89-m365-verified-apps] sync script missing from active release' >&2
  exit 1
}
install -m 0644 "$UNITS/b89-m365-verified-apps.service" /etc/systemd/system/
install -m 0644 "$UNITS/b89-m365-verified-apps.timer" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now b89-m365-verified-apps.timer
printf '[b89-m365-verified-apps] timer enabled (15-minute interval)\n'
