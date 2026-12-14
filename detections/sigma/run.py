#!/usr/bin/env python3
"""Run supported SigmaHQ detections against B89 telemetry in shadow mode."""
import argparse
import base64
import collections
import datetime as dt
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaDetection, SigmaRule
from sigma.types import SigmaFieldReference, SigmaRegularExpression, SigmaString
import yaml


CATALOG_REVISION = "552f3fee420ef232a8e5790c4fae591847e32347"
ROOTS = ("rules", "rules-compliance", "rules-dfir", "rules-emerging-threats",
         "rules-threat-hunting", "rules-placeholder", "deprecated", "unsupported")
REFERENCE_ONLY = {"rules-placeholder", "deprecated", "unsupported"}
TEXT_TYPES = {"keyword", "constant_keyword", "wildcard"}
BACKEND_TYPES = TEXT_TYPES | {"ip", "boolean",
                 "byte", "short", "integer", "long", "unsigned_long", "half_float",
                 "float", "double", "scaled_float"}


def catalog_documents(catalog):
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for root in ROOTS:
        files = sorted(set((catalog / root).rglob("*.yml")) | set((catalog / root).rglob("*.yaml")))
        for path in files:
            relative = path.relative_to(catalog).as_posix()
            try:
                documents = list(yaml.load_all(path.read_text(encoding="utf-8-sig"), Loader=loader))
            except (UnicodeError, yaml.YAMLError):
                yield relative, None, "invalid_yaml"
                continue
            for document in documents:
                yield relative, document if isinstance(document, dict) else None, None


def detection_fields(collection):
    pending = list(collection.detections.values())
    names = set()
    text_names = set()
    while pending:
        for item in pending.pop().detection_items:
            if isinstance(item, SigmaDetection):
                pending.append(item)
            else:
                names.add(item.field)
                names.update(v.field for v in item.value if isinstance(v, SigmaFieldReference))
                if any(isinstance(v, SigmaRegularExpression) or
                       isinstance(v, SigmaString) and v.contains_special() for v in item.value):
                    text_names.add(item.field)
    return names, text_names


def matches_source(logsource, selector):
    return all(logsource.get(key) == selector.get(key) for key in ("product", "service", "category"))


def coverage(catalog, profiles):
    documents = list(catalog_documents(catalog))
    # A standalone Sigma filter can change the meaning of a detection file.
    filtered = set()
    for _, doc, _ in documents:
        if doc and isinstance(doc.get("filter"), dict):
            rules = doc["filter"].get("rules", [])
            if isinstance(rules, list):
                filtered.update(rule for rule in rules if isinstance(rule, str))
    for path, doc, error in documents:
        if doc is None:
            yield {"path": path, "status": error or "invalid_document"}
            continue
        rule_id = doc.get("id")
        logsource = doc.get("logsource") or {}
        record = {"path": path, "rule_id": rule_id, "logsource": logsource,
                  "sigma_status": doc.get("status"), "severity": doc.get("level")}
        if path.split("/", 1)[0] in REFERENCE_ONLY or doc.get("status") in ("deprecated", "unsupported"):
            yield dict(record, status="reference_only")
            continue
        if "filter" in doc or "correlation" in doc or not isinstance(logsource, dict):
            yield dict(record, status="unsupported_rule_type")
            continue
        if rule_id in filtered or doc.get("name") in filtered:
            yield dict(record, status="external_filter_required")
            continue
        services = [
            profile for profile in profiles
            if any(matches_source(logsource, selector) for selector in profile["logsources"])
        ]
        if not services:
            yield dict(record, status="no_matching_telemetry")
            continue
        try:
            rule = SigmaRule.from_dict(doc)
            fields, text_fields = detection_fields(rule.detection)
        except (SigmaError, KeyError, TypeError, ValueError):
            yield dict(record, status="invalid_sigma")
            continue
        for profile in services:
            entry = dict(record, service=profile["id"])
            if None in fields or not fields:
                yield dict(entry, status="unmapped_keyword")
                continue
            missing = sorted(fields - profile["fields"].keys())
            if missing:
                yield dict(entry, status="unmapped_fields", fields=missing)
                continue
            yield dict(entry, status="mapped", fields=sorted(fields), text_fields=sorted(text_fields), document=doc)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Indexer:
    def __init__(self):
        self.url = os.environ["B89_SIGMA_INDEXER_URL"].rstrip("/")
        parsed = urlsplit(self.url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("El Indexer de Sigma requiere HTTPS")
        self.headers = {}
        password_file = Path(os.environ["B89_SIGMA_INDEXER_PASSWORD_FILE"])
        credentials = os.environ["B89_SIGMA_INDEXER_USER"] + ":" + password_file.read_text().strip()
        self.headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
        context = ssl.create_default_context(cafile=os.environ.get("B89_SIGMA_INDEXER_CA_FILE"))
        self.opener = build_opener(HTTPSHandler(context=context), NoRedirect())

    def request(self, path, body, content_type="application/json"):
        request = Request(self.url + path, data=body.encode(),
                          headers={**self.headers, "Content-Type": content_type}, method="POST")
        with self.opener.open(request, timeout=30) as response:
            return json.load(response)


def searchable_mapping(capabilities, field):
    for candidate in (field + ".keyword", field):
        types = capabilities.get(candidate, {})
        if len(types) != 1:
            continue
        kind, info = next(iter(types.items()))
        if kind in BACKEND_TYPES and info.get("searchable"):
            return candidate
    return None


def compile_queries(document, mapping):
    pipeline = ProcessingPipeline.from_dict({
        "transformations": [{"type": "field_name_mapping", "mapping": mapping}],
    })
    return OpensearchLuceneBackend(pipeline).convert(SigmaCollection([SigmaRule.from_dict(document)]))


def scan_service(indexer, profile, entries, start, end):
    scoped_filters = [*profile["filters"], {"range": {
        profile["timestamp"]: {"gte": start, "lt": end},
    }}]
    scope = {"bool": {"filter": scoped_filters}}
    preflight = indexer.request(
        f'/{profile["index"]}/_search?ignore_unavailable=true',
        json.dumps({"size": 0, "track_total_hits": 1, "terminate_after": 1,
                    "timeout": "5s", "query": scope}),
    )
    if preflight.get("timed_out") or preflight.get("_shards", {}).get("failed"):
        raise ValueError("No se pudo medir la fuente")
    if preflight["hits"]["total"]["value"] == 0:
        for entry in entries:
            yield dict({key: value for key, value in entry.items() if key != "document"},
                       status="no_recent_telemetry")
        return
    targets = {profile["fields"][f] for entry in entries for f in entry["fields"]}
    fields = sorted(targets | {f + ".keyword" for f in targets})
    params = urlencode({"fields": ",".join(fields), "include_unmapped": "true",
                        "ignore_unavailable": "true"})
    caps = indexer.request(f'/{profile["index"]}/_field_caps?{params}',
                           json.dumps({"index_filter": scope}))["fields"]
    mapping = {key: searchable_mapping(caps, field) for key, field in profile["fields"].items()}
    pending = []
    for entry in entries:
        entry = entry.copy()
        document = entry.pop("document")
        unresolved = [field for field in entry["fields"] if mapping.get(field) is None]
        if unresolved:
            yield dict(entry, status="index_field_unavailable", fields=unresolved)
            continue
        non_text = [field for field in entry["text_fields"]
                    if not TEXT_TYPES.intersection(caps[mapping[field]])]
        if non_text:
            yield dict(entry, status="incompatible_field_type", fields=non_text)
            continue
        try:
            queries = compile_queries(document, {key: mapping[key] for key in entry["fields"]})
        except (SigmaError, KeyError, TypeError, ValueError, NotImplementedError):
            yield dict(entry, status="conversion_unsupported")
            continue
        if not queries or not all(isinstance(query, str) and query.strip() for query in queries):
            yield dict(entry, status="conversion_unsupported")
            continue
        matches = [{"query_string": {"query": query, "lenient": False}} for query in queries]
        pending.append((entry, {"size": 5, "_source": False, "track_total_hits": 10000, "timeout": "5s",
                                "query": {"bool": {"filter": scoped_filters, "should": matches,
                                                   "minimum_should_match": 1}}}))
    for offset in range(0, len(pending), 20):
        batch = pending[offset:offset + 20]
        body = "".join(json.dumps(record) + "\n" for _, query in batch for record in ({}, query))
        responses = indexer.request(
            f'/{profile["index"]}/_msearch?max_concurrent_searches=2&max_concurrent_shard_requests=2&ignore_unavailable=true',
            body, "application/x-ndjson")["responses"]
        if len(responses) != len(batch):
            raise ValueError("El Indexer devolvió un lote incompleto")
        for (entry, _), result in zip(batch, responses, strict=True):
            if "error" in result or result.get("timed_out") or result.get("_shards", {}).get("failed"):
                error = result.get("error") or {}
                root = error.get("root_cause") or []
                reason = root[0].get("type") if root else error.get("type")
                if not reason:
                    reason = "timeout" if result.get("timed_out") else "partial_shards"
                yield dict(entry, status="search_failed", reason=reason)
                continue
            hits = result["hits"]
            yield dict(entry, status="shadow_evaluated", window={"start": start, "end": end},
                       matches=hits["total"], examples=[
                           {"index": hit["_index"], "id": hit["_id"]} for hit in hits["hits"]
                       ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inventory", "scan"))
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--service", action="append", default=[])
    parser.add_argument("--minutes", type=int, choices=range(1, 61), metavar="1..60", default=15)
    parser.add_argument("--delay-minutes", type=int, choices=range(0, 61), metavar="0..60", default=0)
    parser.add_argument("--summary", action="store_true", help="Emitir coincidencias y totales por servicio")
    args = parser.parse_args()
    catalog = args.catalog.resolve()
    git = ["git", "-C", str(catalog)]
    if (subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != CATALOG_REVISION or
            subprocess.check_output([*git, "status", "--short", "--untracked-files=all"], text=True).strip()):
        parser.error("Se requiere el checkout SigmaHQ fijado y limpio")
    config = json.loads(Path(__file__).with_name("sources.json").read_text(encoding="utf-8"))
    profiles = config["profiles"]
    for profile in profiles:
        fields = {}
        for field_set in profile["field_sets"]:
            fields.update(config["field_sets"][field_set])
        profile["fields"] = {**fields, **profile["fields"]}
    services = {profile["id"]: profile for profile in profiles}
    if set(args.service) - services.keys():
        parser.error("Servicio desconocido")
    selected = set(args.service) or services.keys()

    totals = collections.defaultdict(collections.Counter)

    def emit(record):
        if args.summary and args.action == "scan":
            totals[record.get("service", "catalog")][record["status"]] += 1
            if (record["status"] not in {"source_error", "search_failed"}
                    and record.get("matches", {}).get("value", 0) == 0):
                return
        print(json.dumps(dict(record, catalog_revision=CATALOG_REVISION), ensure_ascii=False))

    pending = collections.defaultdict(list)
    for entry in coverage(catalog, profiles):
        if "service" in entry and entry["service"] not in selected:
            continue
        if args.action == "scan" and entry["status"] == "mapped":
            pending[entry["service"]].append(entry)
        else:
            entry.pop("document", None)
            emit(entry)
    if args.action == "inventory":
        return 0

    end = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=args.delay_minutes)).replace(
        second=0, microsecond=0,
    )
    start = (end - dt.timedelta(minutes=args.minutes)).isoformat()
    end_text = end.isoformat()
    indexer = Indexer()
    failed = False
    for profile in profiles:
        if profile["id"] not in selected:
            continue
        entries = pending[profile["id"]]
        if not entries:
            emit({"service": profile["id"], "status": "no_mapped_rules"})
            continue
        try:
            for record in scan_service(indexer, profile, entries, start, end_text):
                failed |= record["status"] == "search_failed"
                emit(record)
        except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
            failed = True
            emit({"service": profile["id"], "status": "source_error",
                  "reason": str(exc.code) if isinstance(exc, HTTPError) else type(exc).__name__})
    if totals:
        print(json.dumps({"catalog_revision": CATALOG_REVISION, "window": {"start": start, "end": end_text},
                          "by_service": totals}, ensure_ascii=False))
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"No se pudo iniciar Sigma: {type(error).__name__}")
