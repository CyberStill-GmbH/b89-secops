#!/usr/bin/env python3
"""Create or reconcile the B89 Cloudflare Logpush jobs (HTTP destination → B89 receiver).

For every zone the token can see, one job per dataset in ``DATASETS`` named ``b89-<dataset>``:
destination ``<endpoint>/<dataset>/<zone_id>`` with the shared secret sent by Cloudflare as the
``X-B89-Logpush-Token`` header. Fields are the intersection of ``WANTED_FIELDS`` with what the
zone's plan offers (``/logpush/datasets/<dataset>/fields``). Idempotent: existing jobs with the
same name are updated in place; foreign jobs are never touched.

Firewall events arrive through Logpush when jobs are active; the API collector keeps a sampled
GraphQL fallback until then. Account audit logs continue through the API collector. Requires the token permission «Logs: Write» (zone scope).
Exit codes: 0 reconciled; 1 error; 2 access denied; 3 awaiting confirmed delivery.
Never prints the token, the shared secret or the destination string.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
from datetime import datetime, timedelta, timezone
import sys
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
from b89_collector import ProviderError, http_json, load_config, read_secret  # noqa: E402

API = "https://api.cloudflare.com/client/v4"
HEADER = "X-B89-Logpush-Token"
DATASETS = ("http_requests", "firewall_events", "dns_logs")
WANTED_FIELDS = {
    "http_requests": [
        "EdgeStartTimestamp", "RayID", "ClientIP", "ClientCountry", "ClientASN", "ClientRequestHost",
        "ClientRequestMethod", "ClientRequestPath", "ClientRequestURI", "ClientRequestProtocol",
        "ClientRequestUserAgent", "ClientRequestReferer", "ClientSSLProtocol", "EdgeResponseStatus",
        "OriginResponseStatus", "EdgeResponseBytes", "CacheCacheStatus", "SecurityAction",
        "SecuritySource", "BotScore", "WAFAttackScore",
        "WAFSQLiAttackScore", "WAFXSSAttackScore", "WAFRCEAttackScore",
        "WAFRequestSignatureCategories", "WAFRequestSignatureRefs",
        "SecurityRuleID", "SecurityRuleDescription",
    ],
    "firewall_events": [
        "Action", "Source", "Datetime", "ClientIP", "ClientCountry", "ClientASN", "ClientRequestHost",
        "ClientRequestPath", "ClientRequestMethod", "RayID", "RuleID", "Description", "UserAgent",
        "EdgeResponseStatus", "WAFAttackScore", "WAFSQLiAttackScore", "WAFXSSAttackScore", "WAFRCEAttackScore",
        "WAFRequestSignatureCategories", "WAFRequestSignatureRefs",
    ],
    "dns_logs": [
        "Timestamp", "QueryName", "QueryType", "ResponseCode", "SourceIP", "ColoCode", "EDNSSubnet",
        "ResponseCached",
    ],
}


class NoPermission(ProviderError):
    pass


class Client:
    def __init__(self, token: str, opener=None) -> None:
        self.headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        self.opener = opener

    def call(self, method: str, path: str, body: dict | None = None) -> object:
        status, payload = http_json(method, API + path, dict(self.headers), body, opener=self.opener)
        if status in (401, 403):
            raise NoPermission(f"Cloudflare {method} {path.split('?')[0]}: HTTP {status} (acceso denegado)")
        if status >= 400 or not isinstance(payload, dict) or not payload.get("success", False):
            codes = [e.get("code") for e in (payload or {}).get("errors", [])] if isinstance(payload, dict) else []
            raise ProviderError(f"Cloudflare {method} {path.split('?')[0]}: HTTP {status} {codes}")
        return payload.get("result")


def destination(endpoint: str, dataset: str, zone_id: str, secret: str) -> str:
    query = urllib.parse.urlencode({f"header_{HEADER}": secret})
    return f"{endpoint.rstrip('/')}/{dataset}/{zone_id}?{query}"


def job_body(name: str, dataset: str, dest: str, fields: list[str]) -> dict:
    return {
        "name": name,
        "dataset": dataset,
        "destination_conf": dest,
        "enabled": True,
        "max_upload_bytes": 8 * 1024 * 1024,  # uncompressed; consumer limit is 16 MiB

        "output_options": {
            "output_type": "ndjson",
            "field_names": fields,
            "timestamp_format": "rfc3339",
            "sample_rate": 1,
        },
    }


def reconcile_zone(client: Client, zone: dict, datasets: tuple, endpoint: str, secret: str,
                   dry_run: bool) -> list[dict]:
    base = f"/zones/{zone['id']}/logpush"
    jobs = client.call("GET", f"{base}/jobs")
    if not isinstance(jobs, list):
        raise ProviderError("Cloudflare returned an invalid job list")
    report = []
    for dataset in datasets:
        offered = client.call("GET", f"{base}/datasets/{dataset}/fields") or {}
        fields = [field for field in WANTED_FIELDS[dataset] if field in offered]
        if not fields or (dataset == "http_requests" and
                          not {"ClientIP", "ClientRequestHost", "ClientRequestPath", "EdgeStartTimestamp"} <= set(fields)):
            raise ProviderError(f"Cloudflare does not offer required {dataset} fields")
        name = f"b89-{dataset.replace('_', '-')}"
        matches = [job for job in jobs if job.get("name") == name]
        if len(matches) > 1 or (matches and matches[0].get("dataset") != dataset):
            raise ProviderError(f"ambiguous Cloudflare job: {name}")
        body = job_body(name, dataset, destination(endpoint, dataset, zone["id"], secret), fields)
        action, delivered = "create", False
        if not matches:
            if not dry_run:
                client.call("POST", f"{base}/jobs", body)
        else:
            current = matches[0]
            options = current.get("output_options") or {}
            same = (current.get("destination_conf") == body["destination_conf"] and current.get("enabled")
                    and current.get("max_upload_bytes") == body["max_upload_bytes"]
                    and all(options.get(k) == v for k, v in body["output_options"].items())
                    and (dataset != "http_requests" or not current.get("filter")))
            action = "ok" if same else "update"
            if not same and not dry_run:
                update = {k: v for k, v in body.items() if k not in ("name", "dataset")}
                if dataset == "http_requests" and current.get("filter"):
                    update["filter"] = ""
                client.call("PUT", f"{base}/jobs/{current['id']}", update)
            if same and not current.get("error_message"):
                try:
                    last = datetime.fromisoformat((current.get("last_complete") or "").replace("Z", "+00:00"))
                    delivered = timedelta(0) <= datetime.now(timezone.utc) - last <= timedelta(minutes=15)
                except (TypeError, ValueError):
                    pass
        report.append({"zone": zone.get("name") or zone["id"], "dataset": dataset, "fields": len(fields),
                       "action": action, "recent_delivery": delivered})
    return report


def reconcile(client: Client, endpoint: str, secret: str, dry_run: bool = False) -> list[dict]:
    report = []
    page = 1
    while True:
        zones = client.call("GET", f"/zones?per_page=50&page={page}")
        if not isinstance(zones, list) or (page == 1 and not zones):
            raise ProviderError("Cloudflare returned no visible zones")
        for zone in zones:
            report.extend(reconcile_zone(client, zone, DATASETS, endpoint, secret, dry_run))
        if len(zones) < 50:
            return report
        page += 1


def reconcile_night(config: dict, collector: Client, secret: str, dry_run: bool) -> list[dict]:
    # Read the effective gate and zone from the same root-only file as the API. Only the
    # scoped job may use the response credential. No dotenv execution or credential copies.
    api_env = pathlib.Path(config["credentials_dir"]).parent / "api.env"
    if not api_env.exists():
        return []
    settings = {}
    keys = {"B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED", "B89_CLOUDFLARE_WAF_ZONE_ID",
            "B89_CLOUDFLARE_RESPONSE_TOKEN"}
    for line in api_env.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key in keys:
            value = value.strip()
            if value[:1] in ("'", '"') and value.endswith(value[0]):
                value = value[1:-1]
            settings[key] = value
    if settings.get("B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED") != "true":
        return []
    zone_id = settings.get("B89_CLOUDFLARE_WAF_ZONE_ID", "")
    if not re.fullmatch(r"[0-9a-fA-F]{32}", zone_id):
        raise ProviderError("invalid configured night containment zone")
    args = ({"id": zone_id}, ("http_requests",), config["endpoint"], secret, dry_run)
    dedicated = pathlib.Path(config["credentials_dir"]) / "cloudflare-logpush-api-token"
    if dedicated.exists():
        return reconcile_zone(Client(read_secret(dedicated)), *args)
    try:
        return reconcile_zone(collector, *args)
    except NoPermission:
        token = settings.get("B89_CLOUDFLARE_RESPONSE_TOKEN")
        if not token or collector.headers.get("Authorization") == f"Bearer {token}":
            raise
        return reconcile_zone(Client(token), *args)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=pathlib.Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--night-http", action="store_true", help="only the configured containment zone and HTTP job")
    parser.add_argument("--require-delivery", action="store_true", help="exit 3 until all jobs report recent delivery")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        creds = pathlib.Path(config["credentials_dir"])
        client = Client(read_secret(creds / "cloudflare-api-token"))
        secret = read_secret(creds / "cloudflare-logpush-token")
        if args.night_http:
            report = reconcile_night(config, client, secret, args.dry_run)
        else:
            report = reconcile(client, config["endpoint"], secret, args.dry_run)
    except NoPermission as error:
        print(f"b89-cloudflare-logpush-provision: {error}", file=sys.stderr)
        return 2
    except (ProviderError, OSError, KeyError) as error:
        message = str(error) if isinstance(error, ProviderError) else type(error).__name__
        print(f"b89-cloudflare-logpush-provision: failed: {message}", file=sys.stderr)
        return 1
    for row in report:
        print(json.dumps(row, ensure_ascii=False))
    if args.require_delivery and (not report or not all(row["recent_delivery"] for row in report)):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
