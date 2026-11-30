#!/var/ossec/framework/python/bin/python3
"""Minimal Wazuh dispatch for the exact Cloudflare rule 101517.

Only confirmed 15-in-120-second sensitive-path scans are dispatched. Raw paths,
queries, request bodies, full alerts and provider credentials never leave Wazuh.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

LOG = "/var/ossec/logs/integrations.log"
SECRET_FILE = "/var/ossec/etc/b89-wazuh-push.secret"
SECRET_MARKER = "B89_NIGHT_CONTAINMENT_V1"
CA_FILE_ENV = "B89_INGEST_CA_FILE"
TIMEOUT_SECONDS = 3
RULE_ID = 101517
EVIDENCE_COUNT = 15
EVIDENCE_WINDOW_SECONDS = 120
ATTACK_CLASS = "sensitive_path_scan"
ALLOWED_FIELDS = (
    "alertRef", "executionKey", "ruleId", "sourceIp", "eventTimestamp",
    "zoneRef", "pathRef", "ruleRef", "evidenceCount",
    "evidenceWindowSeconds", "attackClass",
)
DNS_LABEL = re.compile(r"^(?=.{1,63}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$", re.I)
ZONE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
REF = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def log(message: str) -> None:
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(f"{time.strftime('%Y/%m/%d %H:%M:%S')} custom-b89-night-containment: {message}\n")


def trusted_tls_context() -> ssl.SSLContext:
    path = os.environ.get(CA_FILE_ENV)
    if not path or not os.path.isfile(path) or not os.access(path, os.R_OK):
        raise OSError("configured edge CA bundle is unavailable")
    return ssl.create_default_context(cafile=path)


def valid_host(value: object) -> bool:
    if not isinstance(value, str) or len(value) > 253 or value != value.strip() or ":" in value:
        return False
    host = value.rstrip(".")
    return bool(host and all(DNS_LABEL.fullmatch(label) for label in host.split(".")))


def parse_timestamp(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    # Preserve the original Cloudflare ISO timestamp; controller verifies ISO format/freshness.
    return value if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", value) else None


def nested(mapping: object, *keys: str) -> object:
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def build_payload(alert: object) -> dict[str, object] | None:
    if not isinstance(alert, dict):
        return None
    rule = alert.get("rule")
    rule_id = rule.get("id") if isinstance(rule, dict) else None
    # Never dispatch a child event or another rule that merely shares a group.
    if str(rule_id) != str(RULE_ID):
        return None
    data = alert.get("data")
    if nested(data, "b89", "source") != "logpush":
        return None
    cloudflare = nested(data, "cloudflare")
    if nested(data, "cloudflare", "dataset") != "http_requests":
        return None
    http = nested(data, "cloudflare", "http")
    if not isinstance(http, dict):
        return None
    host = http.get("host")
    # Host is parsed and validated as evidence context, then deliberately discarded.
    if not valid_host(host):
        return None
    source_ip = http.get("client_ip")
    if not isinstance(source_ip, str):
        return None
    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        return None
    if address.version != 4 and address.version != 6:
        return None
    zone_ref = cloudflare.get("scope_id") if isinstance(cloudflare, dict) else None
    if not isinstance(zone_ref, str) or not ZONE_ID.fullmatch(zone_ref):
        return None
    event_timestamp = parse_timestamp(http.get("datetime"))
    if not event_timestamp:
        return None
    path = http.get("path")
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 2048:
        return None
    alert_id = alert.get("id")
    if isinstance(alert_id, bool) or not isinstance(alert_id, (str, int)):
        return None
    alert_ref = str(alert_id)
    if not REF.fullmatch(alert_ref):
        return None
    path_ref = "sha256:" + hashlib.sha256(path.encode("utf-8", "strict")).hexdigest()
    payload: dict[str, object] = {
        "alertRef": alert_ref,
        "executionKey": f"cf-night-101517:{alert_ref}",
        "ruleId": RULE_ID,
        "sourceIp": str(address),
        "eventTimestamp": event_timestamp,
        "zoneRef": zone_ref,
        "pathRef": path_ref,
        "ruleRef": "101516",
        "evidenceCount": EVIDENCE_COUNT,
        "evidenceWindowSeconds": EVIDENCE_WINDOW_SECONDS,
        "attackClass": ATTACK_CLASS,
    }
    if not REF.fullmatch(str(payload["executionKey"])):
        return None
    return payload


def canonical_json(payload: dict[str, object]) -> bytes:
    if tuple(payload.keys()) != ALLOWED_FIELDS:
        raise ValueError("dispatch fields/order invalid")
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[2] != SECRET_MARKER:
        log("invocación o marcador inválido")
        return 1
    alert_file, _, hook_url = argv[1], argv[2], argv[3]
    if not hook_url.startswith("https://") or not hook_url.endswith("/api/soar/cloudflare/night-containment/dispatch"):
        log("destino HTTPS no permitido")
        return 1
    try:
        with open(SECRET_FILE, encoding="ascii") as handle:
            secret = handle.read().strip()
        if not 32 <= len(secret) <= 512:
            raise ValueError("secret invalid")
        with open(alert_file, encoding="utf-8") as handle:
            alert = json.load(handle)
        payload = build_payload(alert)
        if payload is None:
            # Integrations are best effort. Non-matching/malformed alerts do not leave Wazuh.
            return 0
        body = canonical_json(payload)
        timestamp = str(int(time.time()))
        signed = b"cloudflare-night-containment-v1." + timestamp.encode("ascii") + b"." + body
        signature = hmac.new(secret.encode("ascii"), signed, hashlib.sha256).hexdigest()
        request = urllib.request.Request(
            hook_url, data=body, method="POST",
            headers={"content-type": "application/json", "x-b89-timestamp": timestamp,
                     "x-b89-signature": "sha256=" + signature},
        )
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS, context=trusted_tls_context()) as response:
            if response.status not in (200, 202):
                log(f"dispatch falló HTTP {response.status} para alerta {payload['alertRef']}")
                return 1
        return 0
    except urllib.error.HTTPError as error:
        log(f"dispatch falló HTTP {error.code}")
    except Exception as error:  # Never log request contents, secret, host or raw path.
        log(f"dispatch no disponible: {type(error).__name__}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
