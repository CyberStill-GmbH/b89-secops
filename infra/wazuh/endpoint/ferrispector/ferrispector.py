#!/usr/bin/env python3
"""Ferrispector Unix runner. Reads only configured roots and emits redacted JSONL."""
import argparse
import ctypes
import getpass
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_RULES = {
    "B89_CRED_PRIVATE_KEY_PEM", "B89_CRED_GITHUB_TOKEN", "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY", "B89_CRED_AZURE_STORAGE_KEY", "B89_CRED_OPENAI_API_KEY",
}
POLICY_POLL_SECONDS = 5
EXTENDED_RULE = "B89_PII_EIGHT_DIGITS"
# Sent in its own field so that agents that do not know it keep working.
DETECT_ONLY_RULE = "B89_SECRET_SHORT_PASSWORD"
# Opt-in rules that import "dlp". Compiled only into Ferrispector CLI packages.
VALIDATED_RULES = {
    "B89_CRED_AWS_ACCESS_KEY_ID",
    "B89_PII_PAYMENT_CARD_LUHN",
    "B89_PII_PERU_RUC_VALID",
}
EXTENDED_RULES = {EXTENDED_RULE} | VALIDATED_RULES
# Synthetic id, like the exact-file fingerprint: not a YARA rule and not in the policy allow-list.
TEXT_FINGERPRINT_RULE = "B89_DLP_TEXT_FINGERPRINT"
# One second past the helper's own 10s limit, so a slow document returns timed_out instead of a kill.
TEXT_FINGERPRINT_TIMEOUT_SECONDS = 12
TEXT_FINGERPRINT_PATTERN = re.compile(r"text-v1:[a-fA-F0-9]{64}\Z")
SOFT_TEXT_FINGERPRINTS = frozenset({"no_text", "encrypted_document", "unsupported_format"})
HARD_TEXT_FINGERPRINTS = {
    "limit_exceeded": "TEXT_FINGERPRINT_LIMIT",
    "invalid_document": "TEXT_FINGERPRINT_INVALID",
    "timed_out": "TEXT_FINGERPRINT_TIMEOUT",
    "extractor_failed": "TEXT_FINGERPRINT_FAILED",
}
ALLOWED_RULES = DEFAULT_RULES | {
    "B89_CRED_AWS_ACCESS_KEY_PAIR", "B89_SECRET_DATABASE_CONNECTION",
    "B89_SECRET_CREDENTIAL_ASSIGNMENT", "B89_PII_PERU_DNI_CONTEXTUAL",
    "B89_PII_PERU_RUC_CONTEXTUAL",
}
# Packages built before policySources recorded compiled ids. They contain the starter
# policy only, so validator rules are absent until a manifest says otherwise.
LEGACY_COMPILED_RULES = ALLOWED_RULES | {EXTENDED_RULE, DETECT_ONLY_RULE}

# Local storage limits (config.json keys, all optional). Values outside [min, max] are clamped.
LIMITS = {
    "events_max_bytes": (10 * 1024 * 1024, 1024 * 1024, 1024 * 1024 * 1024),
    "events_max_files": (5, 1, 20),
    "diagnostics_max_bytes": (2 * 1024 * 1024, 256 * 1024, 100 * 1024 * 1024),
    "diagnostics_max_files": (3, 1, 10),
    "quarantine_max_bytes": (1024 * 1024 * 1024, 16 * 1024 * 1024, 1024 ** 4),
    "min_free_bytes": (512 * 1024 * 1024, 0, 1024 ** 4),
    "scan_summary_interval_minutes": (60, 0, 1440),
    "coverage_failed_files_threshold": (5, 1, 1000000),
    "coverage_inaccessible_roots_threshold": (1, 1, 256),
    "coverage_inaccessible_dirs_threshold": (1, 1, 1000000),
    # Resource limits for the inspection scope (docs/33). Files above max_file_bytes are skipped
    # and counted; a cycle stops after max_files_per_cycle newly examined files (the cache lets the
    # next cycle continue) and pauses file_pause_ms between examined files.
    "max_file_bytes": (256 * 1024 * 1024, 1024 * 1024, 4 * 1024 ** 3),
    "max_files_per_cycle": (50000, 100, 5000000),
    "file_pause_ms": (0, 0, 1000),
    "volume_rescan_minutes": (60, 5, 1440),
}
SKIP_REASONS = ("symlink", "reparse_point", "not_regular", "policy_not_ready", "vanished", "too_large", "offline",
                "locked")
SCOPE_MODES = ("folders", "fixed-volumes")
# Local fixed volumes: block-device file systems that are not removable media or network shares.
LINUX_FIXED_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "zfs", "bcachefs", "ntfs3"}
# Built-in exclusions in fixed-volumes mode: operating system, applications, package caches, the
# agent itself and removable/network mount points. Explicit `exclude_paths` add to these.
EGRESS_SECONDS = 30
UNIX_SYSTEM_EXCLUSIONS = {
    "linux": ("/proc", "/sys", "/dev", "/run", "/boot", "/usr", "/etc", "/var", "/opt", "/snap",
              "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin", "/tmp", "/lost+found",
              "/media", "/mnt", "/nix", "/efi"),
    "macos": ("/System", "/Library", "/Applications", "/private", "/usr", "/bin", "/sbin", "/opt",
              "/cores", "/dev", "/Volumes", "/Network", "/.vol", "/.fseventsd", "/.Spotlight-V100",
              "/.DocumentRevisions-V100", "/.MobileBackups", "/.Trashes", "/nix"),
}
# Directory names excluded anywhere in fixed-volumes mode (caches and dependency trees).
EXCLUDED_DIRECTORY_NAMES = {"node_modules", ".cache", ".Trash", ".npm", ".gradle", ".m2", ".rustup",
                            "__pycache__", ".venv"}
STORAGE_REPEAT_SECONDS = 3600
# In-process storage telemetry: never persisted, never contains paths.
STORAGE = {"events_write_failures": 0, "rotation_failed": False, "quarantine_blocked": None,
           "state_write_failed": False, "last_status": None, "last_code": None, "last_emitted": 0.0}


def limit(config, name):
    default, low, high = LIMITS[name]
    value = config.get(name, default)
    if not isinstance(value, int) or isinstance(value, bool):
        return default
    return max(low, min(high, value))


def rotate_file(path, max_bytes, max_files):
    """Rename-based rotation (path -> path.1 -> ... -> path.N). Wazuh's logcollector follows the
    rename and keeps reading the configured path; copy-truncate would race with it. Only rotated
    JSONL/diagnostic archives are ever deleted, never quarantine objects."""
    try:
        if os.stat(path).st_size < max_bytes:
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        for index in range(20, max_files, -1):
            try:
                os.unlink(f"{path}.{index}")
            except FileNotFoundError:
                pass
        for index in range(max_files - 1, 0, -1):
            if os.path.exists(f"{path}.{index}"):
                os.replace(f"{path}.{index}", f"{path}.{index + 1}")
        os.replace(path, f"{path}.1")
        return True
    except OSError:
        return False


APPEND_LOCK = threading.Lock()


def append_line(path, line, max_bytes, max_files):
    # The heartbeat thread also emits events: rotation and append must not interleave.
    with APPEND_LOCK:
        rotated = rotate_file(path, max_bytes, max_files)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, (line + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return rotated


def diagnostic(config, code, error=None):
    """Bounded local diagnostics for the help desk: codes and exception types only, no messages
    (they can carry paths) and no secrets."""
    record = {"at": utc_now(), "code": code}
    if error is not None:
        record["error_type"] = type(error).__name__
        if isinstance(error, urllib.error.HTTPError):
            record["http_status"] = error.code
    path = config.get("diagnostics_path") or str(Path(config["events_path"]).parent / "diagnostics.log")
    try:
        append_line(path, json.dumps(record, separators=(",", ":")), limit(config, "diagnostics_max_bytes"),
                    limit(config, "diagnostics_max_files"))
    except OSError:
        pass


def directory_bytes(path):
    total, count = 0, 0
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                if entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
                    count += 1
    except OSError:
        pass
    return total, count


def free_bytes(path):
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


def quarantine_capacity(config, incoming):
    """None if the quarantine may take `incoming` more bytes, otherwise the blocking code. Existing
    evidence is never deleted to make room: the action is refused and reported instead."""
    used, _ = directory_bytes(Path(config["quarantine_path"]) / "objects")
    if used + incoming > limit(config, "quarantine_max_bytes"):
        return "QUARANTINE_LIMIT_REACHED"
    free = free_bytes(Path(config["events_path"]).parent)
    if free is not None and free - incoming < limit(config, "min_free_bytes"):
        return "LOW_DISK_SPACE"
    return None


def storage_health(config):
    used, items = directory_bytes(Path(config["quarantine_path"]) / "objects")
    free = free_bytes(Path(config["events_path"]).parent)
    code = None
    if STORAGE["events_write_failures"]:
        code = "EVENTS_WRITE_FAILED"
    elif free is not None and free < limit(config, "min_free_bytes"):
        code = "LOW_DISK_SPACE"
    elif STORAGE["quarantine_blocked"] or used >= limit(config, "quarantine_max_bytes"):
        code = STORAGE["quarantine_blocked"] or "QUARANTINE_LIMIT_REACHED"
    elif STORAGE["state_write_failed"]:
        code = "STATE_WRITE_FAILED"
    elif STORAGE["rotation_failed"]:
        code = "EVENTS_ROTATION_FAILED"
    return {"storage_status": "degraded" if code else "ok", "storage_code": code,
            "disk_free_bytes": -1 if free is None else free, "min_free_bytes": limit(config, "min_free_bytes"),
            "quarantine_bytes": used, "quarantine_items": items,
            "quarantine_max_bytes": limit(config, "quarantine_max_bytes"),
            "events_write_failures": STORAGE["events_write_failures"]}


def report_storage(config, now=None):
    """Emit storage_health when the status changes, and hourly while degraded. Resets the
    per-period failure flags after reporting them."""
    now = time.monotonic() if now is None else now
    health = storage_health(config)
    changed = (health["storage_status"], health["storage_code"]) != (STORAGE["last_status"], STORAGE["last_code"])
    repeat = health["storage_status"] == "degraded" and now - STORAGE["last_emitted"] >= STORAGE_REPEAT_SECONDS
    if changed and STORAGE["last_status"] is None and health["storage_status"] == "ok":
        changed = False  # Healthy at startup: nothing to report.
    if changed or repeat:
        emit(config, dict(health, event_type="storage_health", endpoint=platform.node()))
        STORAGE["last_emitted"] = now
    STORAGE.update({"last_status": health["storage_status"], "last_code": health["storage_code"],
                    "events_write_failures": 0, "quarantine_blocked": None, "state_write_failed": False})
    return health


def new_scan(trigger, roots_configured, state, scope=None):
    scope = scope or {"mode": "folders", "exclusions": 0}
    return {"trigger": trigger, "started_at": utc_now(), "started": time.monotonic(),
            "roots_configured": roots_configured, "roots_inaccessible": 0, "directories_inaccessible": 0,
            "files_examined": 0, "files_failed": 0, "files_cache_hits": 0,
            "skipped": {reason: 0 for reason in SKIP_REASONS},
            "scope_mode": scope["mode"], "scope_exclusions": scope["exclusions"],
            "directories_excluded": 0, "truncated": False,
            "policy_revision": int(state.get("revision") or 0), "policy_sha256": state.get("policy_sha256") or ""}


def record_outcome(scan, outcome):
    if outcome == "examined":
        scan["files_examined"] += 1
    elif outcome == "failed":
        scan["files_failed"] += 1
    elif outcome == "cache_hit":
        scan["files_cache_hits"] += 1
    elif outcome in scan["skipped"]:
        scan["skipped"][outcome] += 1


def scan_summary_event(config, scan, storage):
    """Aggregated per-cycle summary for the SIEM (rules 101123-101124). Counts only: no paths,
    file names or content."""
    failed_limit = limit(config, "coverage_failed_files_threshold")
    reason = "none"
    if scan["roots_inaccessible"] >= limit(config, "coverage_inaccessible_roots_threshold"):
        reason = "roots_inaccessible"
    elif scan["files_failed"] >= failed_limit:
        reason = "read_failures"
    elif scan["directories_inaccessible"] >= limit(config, "coverage_inaccessible_dirs_threshold"):
        reason = "directories_inaccessible"
    event = {"event_type": "scan_summary", "endpoint": platform.node(), "scan_trigger": scan["trigger"],
             "scan_started_at": scan["started_at"], "scan_completed_at": utc_now(),
             "scan_duration_ms": int((time.monotonic() - scan["started"]) * 1000),
             "roots_configured": scan["roots_configured"], "roots_inaccessible": scan["roots_inaccessible"],
             "directories_inaccessible": scan["directories_inaccessible"],
             "files_examined": scan["files_examined"], "files_skipped": sum(scan["skipped"].values()),
             "files_failed": scan["files_failed"], "files_cache_hits": scan["files_cache_hits"],
             "policy_revision": scan["policy_revision"], "policy_sha256": scan["policy_sha256"],
             "coverage_status": "complete" if reason == "none" else "degraded", "coverage_reason": reason,
             "storage_status": storage["storage_status"], "storage_code": storage["storage_code"] or "none",
             "scope_mode": scan.get("scope_mode", "folders"), "scope_exclusions": scan.get("scope_exclusions", 0),
             "directories_excluded": scan.get("directories_excluded", 0),
             "scan_truncated": bool(scan.get("truncated"))}
    if scan.get("truncated") and reason == "none":
        event["coverage_status"] = "degraded"
        event["coverage_reason"] = "cycle_limit"
    for name, value in scan["skipped"].items():
        event["skipped_" + name] = value
    return event


def api_scan_summary(event):
    """The same cycle in the control-plane contract (POST /api/dlp/agent/ack, scanSummary)."""
    return {"trigger": event["scan_trigger"], "startedAt": event["scan_started_at"],
            "completedAt": event["scan_completed_at"], "durationMs": event["scan_duration_ms"],
            "rootsConfigured": event["roots_configured"], "rootsInaccessible": event["roots_inaccessible"],
            "directoriesInaccessible": event["directories_inaccessible"],
            "filesExamined": event["files_examined"], "filesSkipped": event["files_skipped"],
            "filesFailed": event["files_failed"], "cacheHits": event["files_cache_hits"],
            "skippedByReason": {"symlink": event["skipped_symlink"], "reparsePoint": event["skipped_reparse_point"],
                                "notRegular": event["skipped_not_regular"],
                                "policyNotReady": event["skipped_policy_not_ready"],
                                "vanished": event["skipped_vanished"],
                                "tooLarge": event.get("skipped_too_large", 0),
                                "offline": event.get("skipped_offline", 0),
                                "locked": event.get("skipped_locked", 0)},
            "policyRevision": event["policy_revision"], "storageStatus": event["storage_status"],
            "storageCode": None if event["storage_code"] == "none" else event["storage_code"],
            "scope": {"mode": event.get("scope_mode", "folders"), "volumes": event["roots_configured"],
                      "exclusions": event.get("scope_exclusions", 0),
                      "directoriesExcluded": event.get("directories_excluded", 0),
                      "truncated": bool(event.get("scan_truncated"))}}


def finish_scan(config, state, scan, last):
    """Close a cycle: report storage, keep the control-plane summary and emit the JSONL summary
    on startup, policy change, resync, status change or every scan_summary_interval_minutes."""
    storage = report_storage(config)
    event = scan_summary_event(config, scan, storage)
    state["last_scan_summary"] = api_scan_summary(event)
    now = time.monotonic()
    interval = limit(config, "scan_summary_interval_minutes") * 60
    status = (event["coverage_status"], event["storage_status"])
    if (scan["trigger"] != "periodic" or status != last.get("status") or "emitted" not in last
            or now - last["emitted"] >= interval):
        emit(config, event)
        last.update({"emitted": now, "status": status})
    return event


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_path(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(prefix=".ferrispector-", dir=str(path.parent))
    try:
        # Python 3.12 on Windows has no os.fchmod. Calling it leaves the descriptor open,
        # and Windows then refuses to delete the temporary file (WinError 32).
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = None
            json.dump(value, stream, separators=(",", ":"), ensure_ascii=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(temp, 0o600)
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass


def load_json(path):
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def read_compiled_rule_ids(manifest_path=None):
    """Rule ids this package can scan.

    ``compiledRuleIds`` in manifest.json is authoritative. A manifest without it is a
    package from before validator rules: every starter rule is present and the
    ``dlp``-module rules are not. An enabled id that is missing here is unavailable,
    not a reason to reject the rest of the policy.
    """
    path = Path(manifest_path) if manifest_path else Path(__file__).resolve().with_name("manifest.json")
    try:
        manifest = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        manifest = None
    compiled = manifest.get("compiledRuleIds") if isinstance(manifest, dict) else None
    if isinstance(compiled, list) and compiled and all(isinstance(item, str) and item for item in compiled):
        return set(compiled)
    return set(LEGACY_COMPILED_RULES)


def compiled_rule_ids():
    return read_compiled_rule_ids()


_AGENT_IDENTITY = None


def agent_identity():
    """Version and platform of the installed package (manifest.json next to this script).

    Declared to the console on every request so it can show which release each endpoint runs.
    Best effort: a missing or odd manifest never stops DLP; it only omits the headers.
    """
    global _AGENT_IDENTITY
    if _AGENT_IDENTITY is None:
        identity = {}
        try:
            manifest = load_json(Path(__file__).resolve().with_name("manifest.json"))
            version = str(manifest.get("productVersion", ""))
            platform = str(manifest.get("platform", ""))
            if re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.-]{1,32})?", version):
                identity["X-RabbitDLP-Agent-Version"] = version
                if re.fullmatch(r"(windows|macos|linux)-(x64|arm64)", platform):
                    identity["X-RabbitDLP-Platform"] = platform
        except (OSError, ValueError, AttributeError):
            pass
        _AGENT_IDENTITY = identity
    return _AGENT_IDENTITY


def request_json(url, method="GET", token=None, body=None, known_revision=None):
    data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
    # The console load balancer rejects requests without a product User-Agent (seen on Windows as
    # 403 DLP_CREDENTIAL_REJECTED); the urllib default looks like an anonymous script.
    headers = {"Accept": "application/json",
               "User-Agent": "RabbitDLP-Agent/1.2 (%s; agent)" % ("macOS" if sys.platform == "darwin" else "Linux")}
    if known_revision is not None:
        headers["X-RabbitDLP-Policy-Revision"] = str(known_revision)
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
        headers.update(agent_identity())
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read(1024 * 1024)
    return json.loads(raw.decode("utf-8"))


def read_fingerprints(path):
    result = set()
    with open(path, "r", encoding="utf-8") as stream:
        for line in stream:
            value = line.strip().lower()
            if not value or value.startswith("#"):
                continue
            if not re.fullmatch(r"[a-f0-9]{64}", value) or len(result) >= 100000:
                raise ValueError("fingerprint catalog invalid")
            result.add(value)
    return result


def text_fingerprint_catalog_path(config):
    """Sibling of the SHA-256 catalog. Absent until a policy sends fingerprintsTextV1."""
    return Path(config["fingerprints_path"]).with_name("fingerprints-text-v1.txt")


def normalize_text_fingerprint(value):
    if not isinstance(value, str) or not TEXT_FINGERPRINT_PATTERN.fullmatch(value):
        raise ValueError("text fingerprint invalid")
    return "text-v1:" + value.split(":", 1)[1].lower()


def read_text_fingerprints(path):
    """Full ``text-v1:`` strings. A missing file is an empty catalog, not an error."""
    result = set()
    target = Path(path)
    if not target.is_file():
        return result
    with target.open("r", encoding="utf-8") as stream:
        for line in stream:
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            if len(result) >= 100000:
                raise ValueError("text fingerprint catalog invalid")
            result.add(normalize_text_fingerprint(value))
    return result


def write_text_fingerprints(path, values, revision):
    body = [f"# Managed by B89 DLP policy revision {revision}", *values]
    temp_path = str(path) + ".catalog"
    with open(temp_path, "w", encoding="ascii") as stream:
        stream.write("\n".join(body) + "\n")
    os.chmod(temp_path, 0o600)
    os.replace(temp_path, path)


def parse_policy_text_fingerprints(policy):
    """None when the console omits the field, so an older policy does not wipe the catalog."""
    if "fingerprintsTextV1" not in policy:
        return None
    items = policy.get("fingerprintsTextV1")
    if not isinstance(items, list) or len(items) > 100000:
        raise ValueError("policy invalid")
    return sorted({normalize_text_fingerprint(item) for item in items})


def text_fingerprint_candidate(path):
    try:
        with open(path, "rb") as stream:
            header = stream.read(5)
    except OSError:
        return False
    return header.startswith(b"%PDF-") or header.startswith(b"PK\x03\x04")


def consider_text_fingerprint(config, path):
    """Run ``fingerprint --in`` on a file this scan already decided to classify.

    Returns ``(fingerprint, None)`` when the full ``text-v1:`` string is in the catalog,
    ``(None, error_code)`` on a hard helper failure, and ``(None, None)`` for an empty
    catalog, a non-document, or a soft miss. A miss is not a reason to encrypt or quarantine.
    """
    try:
        catalog = read_text_fingerprints(text_fingerprint_catalog_path(config))
    except (OSError, ValueError):
        catalog = None
    if catalog is not None and not catalog:
        return None, None
    if not text_fingerprint_candidate(path):
        return None, None
    if catalog is None:
        return None, "TEXT_FINGERPRINT_FAILED"
    answer = protect_tool(config, "fingerprint", "--in", str(path), timeout=TEXT_FINGERPRINT_TIMEOUT_SECONDS)
    if answer.get("status") == "fingerprinted":
        try:
            fingerprint = normalize_text_fingerprint(answer.get("fingerprint"))
        except ValueError:
            return None, "TEXT_FINGERPRINT_FAILED"
        if fingerprint in catalog:
            return fingerprint, None
        return None, None
    code = str(answer.get("code") or "")
    if code in SOFT_TEXT_FINGERPRINTS:
        return None, None
    return None, HARD_TEXT_FINGERPRINTS.get(code, "TEXT_FINGERPRINT_FAILED")


def emit(config, event):
    event.update({"integration": "b89_ferrispector", "observed_at": utc_now()})
    path = Path(config["events_path"])
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        STORAGE["rotation_failed"] = not append_line(
            str(path), json.dumps(event, separators=(",", ":"), ensure_ascii=True),
            limit(config, "events_max_bytes"), limit(config, "events_max_files"))
    except OSError:
        # A full disk must not crash the service: count it and report it in the next summary/ack.
        STORAGE["events_write_failures"] += 1


def policy_hash(config, enabled, fingerprints, version, text_fingerprints=()):
    rules_sha = hashlib.sha256(Path(config["rules_path"]).read_bytes()).hexdigest()
    parts = [rules_sha, version, *sorted(enabled), *sorted(fingerprints)]
    # Empty catalog keeps the previous canonical form, so an upgrade does not reshuffle the hash.
    if text_fingerprints:
        parts.append("text-v1")
        parts.extend(sorted(text_fingerprints))
    canonical = "\n".join(parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def quarantine_exact_file(config, path, expected_hash, info):
    root = Path(config["quarantine_path"])
    objects = root / "objects"
    records = root / "records"
    objects.mkdir(parents=True, exist_ok=True, mode=0o700)
    records.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)
    os.chmod(objects, 0o700)
    os.chmod(records, 0o700)
    item_id = uuid.uuid4().hex
    object_path = objects / (item_id + ".bin")
    record_path = records / (item_id + ".json")
    temporary = objects / ("." + item_id + ".tmp")
    source = path.resolve(strict=True)
    blocked = quarantine_capacity(config, info.st_size)
    if blocked:
        STORAGE["quarantine_blocked"] = blocked
        return {"status": "failed", "id": None, "code": "QUARANTINE_SPACE_LIMIT"}
    try:
        if sha256_path(source) != expected_hash:
            return {"status": "failed", "id": None, "code": "FILE_CHANGED"}
        digest = hashlib.sha256()
        with open(source, "rb") as original, os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as copy:
            for chunk in iter(lambda: original.read(1024 * 1024), b""):
                copy.write(chunk)
                digest.update(chunk)
            copy.flush()
            os.fsync(copy.fileno())
        if digest.hexdigest() != expected_hash:
            temporary.unlink(missing_ok=True)
            return {"status": "failed", "id": None, "code": "QUARANTINE_VERIFY_FAILED"}
        os.replace(temporary, object_path)
        manifest = {
            "id": item_id,
            "sha256": expected_hash,
            "original_path": str(source),
            "original_mode": stat.S_IMODE(info.st_mode),
            "original_uid": info.st_uid,
            "original_gid": info.st_gid,
            "file_size_bytes": info.st_size,
            "created_at": utc_now(),
            "state": "pending-delete",
        }
        atomic_json(record_path, manifest)
        current = source.lstat()
        if (sha256_path(source) != expected_hash or current.st_ino != info.st_ino or
                current.st_dev != info.st_dev or current.st_size != info.st_size or current.st_mtime_ns != info.st_mtime_ns):
            object_path.unlink(missing_ok=True)
            record_path.unlink(missing_ok=True)
            return {"status": "failed", "id": None, "code": "FILE_CHANGED"}
        try:
            source.unlink()
        except PermissionError:
            # Deletion was denied. Keep the original and avoid filling the vault on each retry.
            record_path.unlink()
            object_path.unlink()
            raise
        manifest["state"] = "quarantined"
        try:
            atomic_json(record_path, manifest)
        except OSError:
            pass  # The pending-delete manifest is already sufficient for recovery.
        return {"status": "quarantined", "id": item_id, "code": "QUARANTINED"}
    except OSError:
        temporary.unlink(missing_ok=True)
        if not record_path.exists():
            object_path.unlink(missing_ok=True)
        return {"status": "failed", "id": None, "code": "QUARANTINE_IO_FAILED"}


def restore_quarantine(config, item_id):
    if not re.fullmatch(r"[a-f0-9]{32}", item_id):
        raise ValueError("quarantine ID invalid")
    root = Path(config["quarantine_path"])
    object_path = root / "objects" / (item_id + ".bin")
    record_path = root / "records" / (item_id + ".json")
    record = load_json(record_path)
    if (record.get("id") != item_id or record.get("state") not in {"pending-delete", "quarantined"}
            or not re.fullmatch(r"[a-f0-9]{64}", str(record.get("sha256", ""))) or not object_path.is_file()):
        raise ValueError("quarantine record invalid")
    if sha256_path(object_path) != record["sha256"]:
        raise ValueError("quarantined file hash mismatch")
    destination = Path(record["original_path"])
    parent = destination.parent
    if not destination.is_absolute() or not parent.is_dir() or parent.is_symlink() or destination.exists() or destination.is_symlink():
        raise FileExistsError("original destination is missing or already occupied")
    # Reject any symlink component so a changed mount/path can't redirect the restore.
    current = parent
    while current != current.parent:
        if current.is_symlink():
            raise ValueError("original destination now traverses a symbolic link")
        current = current.parent
    temporary = parent / (".rabbitdlp-restore-" + item_id + ".tmp")
    try:
        with open(object_path, "rb") as source, os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            shutil.copyfileobj(source, output, 1024 * 1024)
            output.flush()
            os.fsync(output.fileno())
        if sha256_path(temporary) != record["sha256"]:
            raise ValueError("restored copy hash mismatch")
        os.chmod(temporary, int(record["original_mode"]) & 0o777)
        os.chown(temporary, int(record["original_uid"]), int(record["original_gid"]))
        os.link(temporary, destination, follow_symlinks=False)
        temporary.unlink()
        object_path.unlink()
        record_path.unlink()
        return str(destination)
    finally:
        temporary.unlink(missing_ok=True)


# --- Permiso temporal (bypass) -------------------------------------------------------------
# El administrador suspende la cuarentena de este equipo durante un tiempo acotado (el control USB
# no aplica fuera de Windows). El plazo se mide con time.monotonic() a partir de
# `remainingSeconds`, así un reloj del sistema desajustado no lo alarga, y vence aunque no haya
# red. Vive solo en memoria: nunca se guarda en state.json, y tras un reinicio el agente arranca
# con la cuarentena activa hasta que la consola vuelva a entregar el permiso.
BYPASS_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BYPASS = {"id": None, "controls": frozenset(), "deadline": 0.0, "granted_seconds": 0}


def bypass_active(control, now=None):
    now = time.monotonic() if now is None else now
    return bool(BYPASS["id"]) and now < BYPASS["deadline"] and control in BYPASS["controls"]


def _bypass_event(config, event_type, end_reason=None):
    event = {"event_type": event_type, "endpoint": platform.node(), "bypass_id": BYPASS["id"],
             "bypass_controls": ",".join(sorted(BYPASS["controls"]))}
    if event_type == "bypass_started":
        event["bypass_duration_seconds"] = BYPASS["granted_seconds"]
    if end_reason:
        event["bypass_end_reason"] = end_reason
    emit(config, event)


def end_bypass(config, state, reason):
    if not BYPASS["id"]:
        return
    _bypass_event(config, "bypass_ended", reason)
    if "quarantine" in BYPASS["controls"]:
        # Fail closed: lo que quedó durante el permiso se vuelve a revisar y, si coincide con una
        # huella, se pone en cuarentena.
        state["files"] = {}
    BYPASS.update({"id": None, "controls": frozenset(), "deadline": 0.0, "granted_seconds": 0})


def expire_bypass(config, state, now=None):
    now = time.monotonic() if now is None else now
    if BYPASS["id"] and now >= BYPASS["deadline"]:
        end_bypass(config, state, "expired")


def update_bypass(config, state, granted, now=None):
    now = time.monotonic() if now is None else now
    expire_bypass(config, state, now)
    if granted is None:
        end_bypass(config, state, "revoked")
        return
    controls = granted.get("controls") if isinstance(granted, dict) else None
    remaining = granted.get("remainingSeconds") if isinstance(granted, dict) else None
    bypass_id = granted.get("id") if isinstance(granted, dict) else None
    if (not isinstance(bypass_id, str) or not BYPASS_ID.fullmatch(bypass_id)
            or isinstance(remaining, bool) or not isinstance(remaining, int) or not 1 <= remaining <= 28800
            or not isinstance(controls, list) or not 1 <= len(controls) <= 2
            or any(item not in ("usb", "quarantine") for item in controls)):
        # Un permiso con formato desconocido nunca relaja controles.
        end_bypass(config, state, "revoked")
        diagnostic(config, "DLP_BYPASS_INVALID")
        return
    deadline = now + remaining
    if BYPASS["id"] == bypass_id:
        BYPASS["deadline"] = min(BYPASS["deadline"], deadline)  # nunca se alarga
        return
    end_bypass(config, state, "replaced")
    BYPASS.update({"id": bypass_id, "controls": frozenset(controls), "deadline": deadline,
                   "granted_seconds": remaining})
    _bypass_event(config, "bypass_started")


# Autoactualización (como un antivirus): la política ofrece en "update" un paquete más nuevo para esta
# plataforma. El agente lo descarga con su credencial a la carpeta de datos, verifica el SHA-256 y el
# manifiesto, y lanza "install-unix-endpoint.sh upgrade" del paquete nuevo fuera del servicio (el
# instalador detiene el servicio, valida el contrato del paquete, copia y lo vuelve a arrancar). Si el
# instalador falla, se vuelve a arrancar el servicio con la versión anterior. Reintento a las 6 horas.
UPDATE = {"retry_at": 0.0}
UPDATE_RETRY_SECONDS = 6 * 3600
UPDATE_MAX_BYTES = 512 * 1024 * 1024
UPDATE_PATH = "/api/dlp/agent/package"
SEMVER = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-([0-9A-Za-z.-]{1,32}))?")


def compare_versions(left, right):
    """>0 si left es más nueva; None si alguna no es SemVer. Una versión con sufijo (-rc) es anterior."""
    a = SEMVER.fullmatch(left or "")
    b = SEMVER.fullmatch(right or "")
    if not a or not b:
        return None
    for index in (1, 2, 3):
        difference = int(a.group(index)) - int(b.group(index))
        if difference:
            return 1 if difference > 0 else -1
    if a.group(4) == b.group(4):
        return 0
    if a.group(4) is None:
        return 1
    if b.group(4) is None:
        return -1
    return -1 if a.group(4) < b.group(4) else 1


def update_offer_valid(offer):
    identity = agent_identity()
    current = identity.get("X-RabbitDLP-Agent-Version")
    agent_platform = identity.get("X-RabbitDLP-Platform")
    if not isinstance(offer, dict) or not current or not agent_platform:
        return False
    newer = compare_versions(str(offer.get("productVersion", "")), current)
    return (isinstance(offer.get("packageSha256"), str) and re.fullmatch(r"[0-9a-fA-F]{64}", offer["packageSha256"]) is not None
            and offer.get("platform") == agent_platform and offer.get("downloadPath") == UPDATE_PATH
            and newer is not None and newer > 0)


def download_package(url, token, target, expected_sha256):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/zip",
               "User-Agent": "RabbitDLP-Agent/1.2 (%s; update)" % ("macOS" if sys.platform == "darwin" else "Linux")}
    headers.update(agent_identity())
    request = urllib.request.Request(url, headers=headers, method="GET")
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(request, timeout=60) as response, open(target, "wb") as stream:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > UPDATE_MAX_BYTES:
                raise ValueError("UPDATE_TOO_LARGE")
            digest.update(chunk)
            stream.write(chunk)
    if digest.hexdigest() != expected_sha256.lower():
        raise ValueError("UPDATE_SHA256_MISMATCH")


def extract_package(archive_path, destination):
    """Extrae sin salir de la carpeta (sin rutas absolutas, '..' ni enlaces) y conserva los permisos."""
    import zipfile
    destination = Path(destination)
    total = 0
    with zipfile.ZipFile(archive_path) as archive:
        for info in archive.infolist():
            name = info.filename
            parts = Path(name).parts
            mode = (info.external_attr >> 16) & 0o170000
            if (name.startswith("/") or "\\" in name or ".." in parts or not parts
                    or mode not in (0, stat.S_IFREG, stat.S_IFDIR)):
                raise ValueError("UPDATE_ARCHIVE_INVALID")
            total += info.file_size
            if total > UPDATE_MAX_BYTES:
                raise ValueError("UPDATE_TOO_LARGE")
            target = destination.joinpath(*parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, open(target, "wb") as stream:
                shutil.copyfileobj(source, stream)
            os.chmod(target, 0o755 if (info.external_attr >> 16) & 0o111 else 0o644)


def upgrade_command(script, log_path):
    """Instalador del paquete nuevo fuera del servicio; si falla, vuelve a arrancar el servicio anterior."""
    if sys.platform == "darwin":
        restart = "launchctl bootstrap system /Library/LaunchDaemons/io.b89.ferrispector.plist"
        prefix = []
    else:
        restart = "systemctl start b89-ferrispector.service"
        # El servicio corre aislado (ProtectSystem=strict): systemd-run lo ejecuta como unidad aparte.
        prefix = ["systemd-run", "--quiet", "--collect", "--unit", "rabbitdlp-upgrade-%d" % int(time.time())]
    return prefix + ["/bin/sh", "-c", '/bin/sh "$1" upgrade >"$2" 2>&1 || ' + restart, "rabbitdlp-upgrade",
                     str(script), str(log_path)]


def maybe_update(config, state, offer, now=None):
    """True si lanzó la actualización. Nunca lanza una excepción: el DLP sigue con la versión actual."""
    now = time.monotonic() if now is None else now
    if not update_offer_valid(offer) or now < UPDATE["retry_at"]:
        return False
    version = offer["productVersion"]
    sha = offer["packageSha256"].lower()
    current = agent_identity().get("X-RabbitDLP-Agent-Version")
    base = {"event_type": "update_started", "endpoint": platform.node(), "from_version": current,
            "to_version": version, "agent_platform": offer["platform"]}
    emit(config, dict(base))
    work = Path(config["state_path"]).parent / "updates" / sha[:16]
    UPDATE["retry_at"] = now + UPDATE_RETRY_SECONDS
    try:
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True, mode=0o700)
        archive = work / "package.zip"
        try:
            download_package(config["control_plane_url"].rstrip("/") + UPDATE_PATH, config["agent_credential"], archive, sha)
        except ValueError:
            raise
        except Exception:
            raise ValueError("UPDATE_DOWNLOAD_FAILED")
        package = work / "package"
        extract_package(archive, package)
        manifest = load_json(package / "manifest.json")
        if manifest.get("productVersion") != version or manifest.get("platform") != offer["platform"]:
            raise ValueError("UPDATE_MANIFEST_MISMATCH")
        script = package / "install-unix-endpoint.sh"
        if not script.is_file() or not (package / "ferrispector.py").is_file():
            raise ValueError("UPDATE_FILE_MISSING")
        state["update_pending"] = {"from": current, "to": version}
        atomic_json(config["state_path"], state)
        command = upgrade_command(script, work / "upgrade.log")
        if command[0] == "systemd-run":
            subprocess.run(command, check=True, timeout=60, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception as error:
        code = str(error) if re.fullmatch(r"UPDATE_[A-Z0-9_]{1,40}", str(error)) else "UPDATE_FAILED"
        diagnostic(config, code, error)
        state.pop("update_pending", None)
        shutil.rmtree(work, ignore_errors=True)
        emit(config, dict(base, event_type="update_failed", error_code=code))
        return False


def report_update(config, state):
    """Al arrancar: la versión instalada confirma (o no) la actualización pendiente y limpia la descarga."""
    pending = state.pop("update_pending", None)
    shutil.rmtree(Path(config["state_path"]).parent / "updates", ignore_errors=True)
    if not isinstance(pending, dict):
        return
    current = agent_identity().get("X-RabbitDLP-Agent-Version")
    base = {"endpoint": platform.node(), "from_version": pending.get("from"), "to_version": pending.get("to"),
            "agent_platform": agent_identity().get("X-RabbitDLP-Platform")}
    if current == pending.get("to"):
        emit(config, dict(base, event_type="update_applied"))
    else:
        emit(config, dict(base, event_type="update_failed", error_code="UPDATE_INSTALL_FAILED"))


# ---------------------------------------------------------------- encryption on removable media
# Linux only. The kernel reports every file closed after writing on a removable filesystem
# (fanotify), so only what is copied while the agent runs is encrypted: files already on the
# drive are never touched, and the drive does not have to be walked.

EGRESS = {"status": None, "code": None}
GUARD = {"thread": None, "recipient": ""}
REMOVABLE_PREFIXES = ("/media/", "/run/media/")
SYSTEM_MOUNTS = re.compile(r"/($|boot|usr|var|home|opt|etc|srv)")
RECIPIENT = re.compile(r"age1[0-9a-z]{58}")
OPAQUE_CODES = ("DOCUMENT_ENCRYPTED", "ARCHIVE_UNSUPPORTED")
FAN_CLOSE_WRITE = 0x08
FAN_EVENT = struct.Struct("=IBBHQii")


def protect_tool(config, *arguments, timeout=None):
    """Run the encryption module. Returns its JSON answer or a stable failure code; never raises."""
    try:
        result = subprocess.run([str(Path(config["yara_path"]).with_name("rabbitdlp-protect")), *arguments],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, check=False, timeout=timeout)
        answer = json.loads(result.stdout.strip().splitlines()[-1])
        if isinstance(answer, dict) and answer.get("status"):
            return answer
    except subprocess.TimeoutExpired:
        return {"status": "failed", "code": "timed_out"}
    except (OSError, ValueError, IndexError):
        pass
    return {"status": "failed", "code": "PROTECT_TOOL_FAILED"}


def removable_mounts_in(text, is_usb):
    """Mount points of removable drives in a /proc/<pid>/mounts listing."""
    found = set()
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) < 3 or not fields[0].startswith("/dev/"):
            continue
        target = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[1])
        if target.startswith(REMOVABLE_PREFIXES) or (not SYSTEM_MOUNTS.match(target) and is_usb(target)):
            found.add(target)
    return found


def on_usb_bus(mount):
    try:
        device = os.stat(mount).st_dev
        return "/usb" in os.path.realpath(f"/sys/dev/block/{os.major(device)}:{os.minor(device)}")
    except OSError:
        return False


def rule_ids_in(config, path):
    """Rule ids found in a file, or None if the engine failed."""
    result = subprocess.run([config["yara_path"], "scan", "--compiled-rules", "--output-format=ndjson",
                             "-m", "-g", config["rules_path"], str(path)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, check=False)
    if result.returncode:
        return None
    return {item["identifier"] for line in result.stdout.splitlines() if line.strip()
            for item in json.loads(line).get("rules", [])}


def protect_removable_file(config, state, path):
    """Review one file just written to a removable drive. Returns True if it should be tried again."""
    path = Path(path)
    if path.name.endswith(".rabbit") or path.name.startswith(".rabbitdlp-"):
        return False
    text = Path(config["state_path"]).parent / "extract" / (uuid.uuid4().hex + ".txt")
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return False
        file_hash = sha256_path(path)
        base = {"endpoint": platform.node(), "file_sha256": file_hash,
                "file_extension": path.suffix.lower()[:24], "file_size_bytes": info.st_size,
                "policy_sha256": state.get("policy_sha256", "")}
        found = rule_ids_in(config, path)
        if found is None:
            emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                          "file_extension": base["file_extension"], "error_code": "YARA_X_SCAN_FAILED"})
            return False
        text.parent.mkdir(mode=0o700, exist_ok=True)
        extracted = protect_tool(config, "extract-text", "--in", str(path), "--out", str(text))
        if extracted["status"] == "extracted":
            found |= rule_ids_in(config, text) or set()
        found = sorted(found & set(state["enabled_rule_ids"]))
        if file_hash in read_fingerprints(config["fingerprints_path"]):
            found.insert(0, "B89_DLP_EXACT_FILE_FINGERPRINT")
        text_fingerprint, text_error = consider_text_fingerprint(config, path)
        if text_error:
            emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                          "file_extension": base["file_extension"], "error_code": text_error})
        elif text_fingerprint:
            found.append(TEXT_FINGERPRINT_RULE)
        reasons = [rule for rule in found if rule != DETECT_ONLY_RULE]
        if reasons:
            result = protect_tool(config, "protect", "--recipient", GUARD["recipient"],
                                  "--expect-sha256", file_hash, "--wipe", "--in", str(path))
            if result.get("code") == "FILE_CHANGED":
                return True
            if result.get("code") == "FILE_VANISHED":
                return False
            emit(config, {**base, "event_type": "file_protection", "protect_status": result["status"],
                          "protect_channel": "removable", "action_code": result.get("code", ""),
                          "yara_rule_id": reasons[0], "matched_rule_ids": ",".join(reasons),
                          "protected_sha256": result.get("protected_sha256", "")})
        elif extracted.get("opaque") or extracted.get("code") in OPAQUE_CODES:
            code = "ARCHIVE_PARTLY_UNREADABLE" if extracted.get("opaque") else extracted["code"]
            emit(config, {**base, "event_type": "egress_unreadable", "protect_channel": "removable",
                          "action_code": code})
        for rule in found:
            event = {**base, "event_type": "match", "yara_rule_id": rule}
            if rule == TEXT_FINGERPRINT_RULE:
                event["text_fingerprint"] = text_fingerprint
            emit(config, event)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        emit(config, {"event_type": "scan_error", "error_code": "FILE_SCAN_FAILED"})
    finally:
        try:
            text.unlink()
        except OSError:
            pass
    return False


class RemovableGuard(threading.Thread):
    """Marks each removable filesystem and reviews the files written to it."""

    def __init__(self, config, state):
        super().__init__(name="ferrispector-removable", daemon=True)
        self.config, self.state = config, state
        self.stopping = threading.Event()
        self.marked = {}
        self.libc = ctypes.CDLL(None, use_errno=True)
        # FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE
        self.fan = self.libc.fanotify_init(0x1 | 0x2 | 0x10, os.O_RDONLY | os.O_CLOEXEC)
        if self.fan < 0:
            raise OSError(ctypes.get_errno(), "fanotify_init")
        # The system's own list, not this service's: a drive that does not reach the service's
        # mount namespace must raise an alert instead of going unnoticed.
        self.mounts = os.open("/proc/1/mounts", os.O_RDONLY | os.O_CLOEXEC)

    def mark(self, mount):
        # FAN_MARK_ADD | FAN_MARK_FILESYSTEM: also sees writes made from outside the service's
        # private mount namespace (systemd ProtectSystem).
        return os.path.ismount(mount) and self.libc.fanotify_mark(
            self.fan, 0x1 | 0x100, ctypes.c_uint64(FAN_CLOSE_WRITE), -100, os.fsencode(mount)) == 0

    def refresh(self):
        os.lseek(self.mounts, 0, os.SEEK_SET)
        chunks = []
        while chunk := os.read(self.mounts, 65536):
            chunks.append(chunk)
        current = removable_mounts_in(os.fsdecode(b"".join(chunks)), on_usb_bus)
        # Marking again is harmless and covers a different drive mounted at the same path.
        for mount in current:
            known, self.marked[mount] = mount in self.marked, self.mark(mount)
            if not known and not self.marked[mount]:
                emit(self.config, {"event_type": "protection_unavailable", "endpoint": platform.node(),
                                   "error_code": "REMOVABLE_WATCH_FAILED"})
        for mount in self.marked.keys() - current:
            del self.marked[mount]

    def written(self):
        """Descriptors of the files just written. Small batches: each one is an open file."""
        found = []
        try:
            data = os.read(self.fan, 4096)
        except BlockingIOError:
            return found
        offset = 0
        while offset + FAN_EVENT.size <= len(data):
            length, _, _, _, _, descriptor, _ = FAN_EVENT.unpack_from(data, offset)
            offset += length
            if descriptor >= 0:
                found.append(descriptor)
        return found

    def review(self, path, retries, attempt=1):
        if protect_removable_file(self.config, self.state, path) and attempt < 30:
            retries[path] = (time.monotonic() + 2, attempt + 1)

    def run(self):
        poller = select.poll()
        poller.register(self.fan, select.POLLIN)
        # The kernel flags this file the moment a drive is mounted.
        poller.register(self.mounts, select.POLLPRI)
        retries = {}
        try:
            self.refresh()
            while not self.stopping.is_set():
                ready = dict(poller.poll(1000))
                if self.mounts in ready:
                    self.refresh()
                for descriptor in self.written() if self.fan in ready else ():
                    # Many programs write a temporary file and rename it at once: the open
                    # descriptor follows the new name.
                    link, seen = f"/proc/self/fd/{descriptor}", None
                    try:
                        while (path := os.readlink(link)) != seen and not path.endswith(" (deleted)"):
                            seen = path
                            self.review(path, retries)
                    finally:
                        os.close(descriptor)
                now = time.monotonic()
                for path in [path for path, (due, _) in retries.items() if due <= now]:
                    self.review(path, retries, retries.pop(path)[1])
        except OSError as error:
            diagnostic(self.config, "REMOVABLE_WATCH_FAILED", error)
            EGRESS.update(status="error", code="REMOVABLE_WATCH_FAILED")
        finally:
            os.close(self.fan)
            os.close(self.mounts)


def apply_egress_protection(config, state):
    """Start or stop encryption to match the policy. The first public key received is pinned: later
    the console cannot replace it, so whoever takes over the console cannot encrypt with their key."""
    wanted = state.get("egress_protection") or {}
    status, code = "disabled", None
    if wanted.get("mode") == "egress" and sys.platform != "linux":
        status, code = "not-applicable", "MACOS_UNSUPPORTED"
    elif wanted.get("mode") == "egress":
        pin = Path(config["state_path"]).parent / "protect-recipient.txt"
        offered = str(wanted.get("recipient") or "")
        pinned = pin.read_text(encoding="ascii").strip() if pin.is_file() else ""
        if not pinned and RECIPIENT.fullmatch(offered):
            pin.write_text(offered, encoding="ascii")
            pinned = offered
        GUARD["recipient"] = pinned
        if not Path(config["yara_path"]).with_name("rabbitdlp-protect").is_file():
            code = "PROTECT_TOOL_MISSING"
        elif not pinned:
            code = "RECIPIENT_MISSING"
        elif protect_tool(config, "check", "--recipient", pinned)["status"] != "ok":
            code = "RECIPIENT_INVALID"
        else:
            if GUARD["thread"] is None or not GUARD["thread"].is_alive():
                try:
                    GUARD["thread"] = RemovableGuard(config, state)
                    GUARD["thread"].start()
                except (OSError, AttributeError) as error:
                    diagnostic(config, "FANOTIFY_UNAVAILABLE", error)
                    GUARD["thread"], code = None, "FANOTIFY_UNAVAILABLE"
            if not code and pinned != offered:
                code = "RECIPIENT_PIN_MISMATCH"
        status = "error" if code else "active"
    if status != "active" and code != "RECIPIENT_PIN_MISMATCH" and GUARD["thread"]:
        GUARD["thread"].stopping.set()
        GUARD["thread"].join(timeout=5)
        GUARD["thread"] = None
    if status == "error" and code != EGRESS["code"]:
        emit(config, {"event_type": "protection_unavailable", "endpoint": platform.node(), "error_code": code})
    EGRESS.update(status=status, code=code)


def sync_policy(config, state, known_revision=None):
    # Antes de cualquier llamada de red: sin conexión el permiso vence igual.
    expire_bypass(config, state)
    url = config.get("control_plane_url")
    token = config.get("agent_credential")
    if not url or not token:
        return state
    try:
        policy = request_json(url.rstrip("/") + "/api/dlp/agent/policy", token=token, known_revision=known_revision)
        if known_revision is not None and policy.get("unchanged") is True and policy.get("revision") == known_revision:
            return state
        if isinstance(policy.get("policy"), dict):
            policy = policy["policy"]
        revision = policy.get("revision")
        version = policy.get("policyVersion")
        enabled = policy.get("enabledRuleIds")
        fingerprints = policy.get("fingerprintsSha256")
        quarantine = policy.get("quarantineExactFingerprints")
        usb_control = policy.get("usbControl")
        if (not isinstance(revision, int) or revision < 0 or not isinstance(version, str) or len(version) > 64
                or not isinstance(enabled, list) or not isinstance(fingerprints, list)
                or not isinstance(quarantine, bool) or not isinstance(usb_control, dict)
                or not isinstance(usb_control.get("enabled"), bool)
                or not isinstance(usb_control.get("allowedGroups"), list)
                or len(enabled) > len(ALLOWED_RULES) or any(rule not in ALLOWED_RULES for rule in enabled)
                or len(fingerprints) > 100000 or any(not isinstance(item, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", item) for item in fingerprints)):
            raise ValueError("policy invalid")
        text_fingerprints = parse_policy_text_fingerprints(policy)
        extended = policy.get("extendedEnabledRuleIds", [])
        if not isinstance(extended, list) or any(rule not in EXTENDED_RULES for rule in extended):
            raise ValueError("unsupported extended rule")
        detect_only = policy.get("detectOnlyRuleIds", [])
        if not isinstance(detect_only, list) or any(rule != DETECT_ONLY_RULE for rule in detect_only):
            raise ValueError("unsupported detect-only rule")
        requested = sorted(set(enabled + extended + detect_only))
        compiled = compiled_rule_ids()
        # A rule enabled in the console but missing from this package (upstream engine,
        # or a manifest that predates validator rules) must not fail the sync.
        absent = [rule for rule in requested if rule not in compiled]
        enabled = [rule for rule in requested if rule in compiled]
        if absent and absent != state.get("unavailable_rule_ids"):
            diagnostic(config, "RULE_NOT_COMPILED")
        fingerprints = sorted(set(item.lower() for item in fingerprints))
        egress = parse_egress_control(policy.get("egressControl"))
        report_text = text_fingerprints is not None
        if text_fingerprints is None:
            text_fingerprints = sorted(read_text_fingerprints(text_fingerprint_catalog_path(config)))
        if "text_fingerprints" in state:
            previous_text = state["text_fingerprints"]
        elif report_text:
            previous_text = []
        else:
            previous_text = text_fingerprints
        changed = (revision != state.get("revision") or version != state.get("policy_version")
                   or enabled != state.get("enabled_rule_ids") or previous_text != text_fingerprints)
        fingerprint_file = Path(config["fingerprints_path"])
        temp_path = str(fingerprint_file) + ".catalog"
        with open(temp_path, "w", encoding="ascii") as stream:
            stream.write("\n".join(fingerprints) + ("\n" if fingerprints else ""))
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, fingerprint_file)
        if report_text:
            write_text_fingerprints(text_fingerprint_catalog_path(config), text_fingerprints, revision)
        state.update({"revision": revision, "policy_version": version, "enabled_rule_ids": enabled,
                      "unavailable_rule_ids": absent,
                      "text_fingerprints": text_fingerprints,
                      "quarantine_exact_fingerprints": quarantine, "egress_control": egress,
                      "egress_protection": policy.get("egressProtection")
                      if isinstance(policy.get("egressProtection"), dict) else {},
                      "policy_sha256": policy_hash(config, enabled, fingerprints, version, text_fingerprints)})
        if report_text:
            state["text_fingerprints_reported"] = len(text_fingerprints)
        else:
            state.pop("text_fingerprints_reported", None)
        # Rescan before acknowledging: if the ack fails, the next sync sees the same revision as
        # "unchanged", so clearing afterwards would leave files unscanned with the new policy.
        if changed:
            state["files"] = {}
        # Permiso temporal de este equipo (una API anterior no envía el campo: sin permiso).
        update_bypass(config, state, policy.get("bypass"))
        state["remote_policy_ready"] = True
        apply_egress_protection(config, state)
        request_json(url.rstrip("/") + "/api/dlp/agent/ack", method="POST", token=token,
                     body=ack_body(state, revision, version))
        # Después del acuse: una API anterior no envía "update".
        if policy.get("update"):
            maybe_update(config, state, policy.get("update"))
        return state
    except urllib.error.HTTPError as error:
        # Revoked/unknown credentials are expected after an operator revokes an endpoint;
        # RESOURCE_UNAVAILABLE is intentionally returned as 404 to avoid an existence oracle.
        diagnostic(config, "DLP_POLICY_UNAVAILABLE", error)
        if error.code != 404:
            emit(config, {"event_type": "policy_sync_error", "error_code": "DLP_POLICY_UNAVAILABLE"})
        error.close()
        return state
    except Exception as error:
        diagnostic(config, "DLP_POLICY_UNAVAILABLE", error)
        emit(config, {"event_type": "policy_sync_error", "error_code": "DLP_POLICY_UNAVAILABLE"})
        return state


def heartbeat_loop(config, stop):
    """Keep server-side liveness fresh independently of slow file scans."""
    url = config.get("control_plane_url")
    token = config.get("agent_credential")
    if not url or not token:
        return
    next_at = time.monotonic()
    while not stop.is_set():
        try:
            request_json(url.rstrip("/") + "/api/dlp/agent/heartbeat", method="POST",
                         token=token, body={})
        except urllib.error.HTTPError as error:
            if error.code != 404:
                emit(config, {"event_type": "heartbeat_error", "error_code": "DLP_HEARTBEAT_UNAVAILABLE"})
            error.close()
        except Exception:
            emit(config, {"event_type": "heartbeat_error", "error_code": "DLP_HEARTBEAT_UNAVAILABLE"})
        next_at += 30
        if stop.wait(max(0, next_at - time.monotonic())):
            break


def ack_body(state, revision, version):
    body = {"revision": revision, "policyVersion": version,
            "usbControl": {"status": "not-applicable", "code": "NOT_WINDOWS"}}
    # Optional and backward compatible: older APIs ignore unknown fields, and the
    # eight-digit acknowledgement stays a one-element list so the current API still
    # confirms it. Validator rules use their own field. Ids that were enabled but are
    # not in this package are reported as unavailable instead of applied.
    enabled_now = set(state.get("enabled_rule_ids") or [])
    if EXTENDED_RULE in enabled_now:
        body["extendedAppliedRuleIds"] = [EXTENDED_RULE]
    if DETECT_ONLY_RULE in enabled_now:
        body["detectOnlyAppliedRuleIds"] = [DETECT_ONLY_RULE]
    validated = sorted(VALIDATED_RULES & enabled_now)
    if validated:
        body["validatedAppliedRuleIds"] = validated
    unavailable = state.get("unavailable_rule_ids") or []
    if unavailable:
        body["unavailableRuleIds"] = list(unavailable)
    if "text_fingerprints_reported" in state:
        body["textFingerprintsApplied"] = state["text_fingerprints_reported"]
    if (state.get("egress_protection") or {}).get("mode") == "egress":
        body["egressProtection"] = dict(EGRESS)
    if isinstance(state.get("last_scan_summary"), dict):
        body["scanSummary"] = state["last_scan_summary"]
    if BYPASS["id"] and time.monotonic() < BYPASS["deadline"]:
        body["bypass"] = {"id": BYPASS["id"], "status": "active"}
    return body


# Evidencia del hallazgo (docs/33): ruta, nombre, línea y extracto ENMASCARADO de la coincidencia.
# Nunca el archivo ni la credencial en claro; en el contexto también se ocultan los tokens largos.
BULLET = "\u2022"
LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{16,}")


def masked(text):
    clean = re.sub(r"[\x00-\x1f\x7f]", " ", text or "")
    if len(clean) <= 6:
        return BULLET * len(clean)
    keep = min(4, len(clean) // 4)
    hidden = max(3, min(12, len(clean) - keep - 2))
    return clean[:keep] + BULLET * hidden + clean[-2:]


def protect_context(text):
    clean = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", text))
    return LONG_TOKEN.sub(lambda found: masked(found.group(0)), clean)


def match_evidence(path, strings):
    strings = [item for item in strings if isinstance(item, dict)]
    if not strings:
        return {}
    first = strings[0]
    offset = int(first.get("offset") or 0)
    match = str(first.get("match") or "")
    evidence = {"match_count": len(strings), "match_pattern": str(first.get("identifier") or "").lstrip("$"),
                "match_offset": offset}
    excerpt = "[" + masked(match) + "]"
    try:
        with open(path, "rb") as stream:
            if offset <= 8 * 1024 * 1024:
                evidence["match_line"] = stream.read(offset).count(b"\n") + 1
            before = min(48, offset)
            stream.seek(offset - before)
            window = stream.read(min(4096, before + len(match.encode("utf-8")) + 48)).decode("utf-8", "replace")
        at = window.find(match)
        if at >= 0:
            prefix = window[:at].rsplit("\n", 1)[-1]
            suffix = window[at + len(match):].split("\n", 1)[0]
            excerpt = protect_context(prefix) + excerpt + protect_context(suffix)
    except (OSError, ValueError):
        pass
    excerpt = excerpt.strip()
    evidence["match_excerpt"] = excerpt if len(excerpt) <= 220 else excerpt[:220] + "\u2026"
    return evidence


# Huella del secreto (1.5.1): HMAC-SHA256 con una clave aleatoria propia de la instalación sobre el
# valor coincidente normalizado, truncada a 32 hex. Estable en el equipo (el mismo secreto en otro
# archivo da la misma huella) y no reversible fuera de él (un DNI no se recupera probando valores).
# B89 la usa para avisar una sola vez por secreto y equipo. Ni la clave ni el valor se emiten.
SECRET_KEY_FILE = "secret-fingerprint.key"
MAX_SECRET_FINGERPRINTS = 16
_SECRET_KEYS = {}


def secret_fingerprint_key(config):
    # Junto al estado; sin state_path (configuraciones antiguas o de prueba), junto al catálogo.
    path = Path(config.get("state_path") or config["fingerprints_path"]).parent / SECRET_KEY_FILE
    cached = _SECRET_KEYS.get(str(path))
    if cached:
        return cached
    try:
        value = path.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("invalid key")
    except (OSError, ValueError):
        value = secrets.token_hex(32)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp = tempfile.mkstemp(prefix=".ferrispector-", dir=str(path.parent))
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(value + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
            os.chmod(path, 0o600)
        finally:
            try:
                os.unlink(temp)
            except FileNotFoundError:
                pass
    key = bytes.fromhex(value)
    _SECRET_KEYS[str(path)] = key
    return key


def normalize_secret(text):
    clean = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", text or "")).strip()
    return clean.strip("\"'`")


def secret_fingerprint(key, text):
    return hmac.new(key, normalize_secret(text).encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def secret_evidence(key, strings):
    """Huellas distintas de todas las coincidencias de una regla, en orden de aparición."""
    seen = []
    for item in strings:
        if not isinstance(item, dict) or not normalize_secret(str(item.get("match") or "")):
            continue
        value = secret_fingerprint(key, str(item.get("match")))
        if value not in seen:
            seen.append(value)
    if not seen:
        return {}
    return {"secret_fingerprint": seen[0], "secret_fingerprints": ",".join(seen[:MAX_SECRET_FINGERPRINTS]),
            "secret_count": len(seen)}


def file_facts(path, info):
    return {"file_path": str(path), "file_name": path.name, "file_directory": str(path.parent),
            "file_modified_at": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(timespec="seconds")}


def process_file(config, path, state):
    """Scan one file. Returns its outcome for the cycle summary: examined, failed, cache_hit or
    a skip reason from SKIP_REASONS."""
    outcome = "examined"
    try:
        info = path.lstat()
        if path.is_symlink():
            return "symlink"
        if not stat.S_ISREG(info.st_mode):
            return "not_regular"
        signature = f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}"
        key = str(path)
        if state.setdefault("files", {}).get(key) == signature:
            return "cache_hit"
        if info.st_size > limit(config, "max_file_bytes"):
            return "too_large"
        # macOS iCloud / File Provider placeholders: reading them would download the content.
        if getattr(info, "st_flags", 0) & getattr(stat, "SF_DATALESS", 0x40000000) and sys.platform == "darwin":
            return "offline"
        if config.get("control_plane_url") and not state.get("remote_policy_ready"):
            return "policy_not_ready"
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        file_hash = digest.hexdigest()
        extension = path.suffix.lower()[:24]
        fingerprint_match = file_hash in read_fingerprints(config["fingerprints_path"])
        fingerprint_event = None
        if fingerprint_match:
            fingerprint_event = {"event_type": "match", "endpoint": platform.node(),
                                 "yara_rule_id": "B89_DLP_EXACT_FILE_FINGERPRINT", "file_sha256": file_hash,
                                 "file_extension": extension, "file_size_bytes": info.st_size,
                                 "policy_sha256": state["policy_sha256"], **file_facts(path, info)}
        # yr 1.x: --compiled-rules is a flag and RULES_PATH is variadic, so every option must come
        # before the two positionals; the old order made each scan fail with "unexpected argument".
        result = subprocess.run([config["yara_path"], "scan", "--compiled-rules",
                                 "--output-format=ndjson", "-s", "-m", "-g", config["rules_path"], str(path)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, check=False)
        findings = []
        if result.returncode:
            outcome = "failed"
            emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                          "file_extension": extension, "error_code": "YARA_X_SCAN_FAILED"})
        else:
            for line in result.stdout.splitlines():
                try:
                    matched = json.loads(line)
                    rules = {item.get("identifier"): item for item in matched.get("rules", []) if isinstance(item, dict)}
                    for rule_id in sorted(set(rules) & set(state["enabled_rule_ids"])):
                        findings.append({"event_type": "match", "endpoint": platform.node(),
                                         "yara_rule_id": rule_id, "file_sha256": file_hash,
                                         "file_extension": extension, "file_size_bytes": info.st_size,
                                         "policy_sha256": state["policy_sha256"], **file_facts(path, info),
                                         **match_evidence(path, rules[rule_id].get("strings") or []),
                                         **secret_evidence(secret_fingerprint_key(config),
                                                           rules[rule_id].get("strings") or [])})
                except (ValueError, TypeError, AttributeError):
                    outcome = "failed"
                    emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                                  "file_extension": extension, "error_code": "YARA_X_OUTPUT_INVALID"})
        text_fingerprint, text_error = consider_text_fingerprint(config, path)
        if text_error:
            outcome = "failed"
            emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                          "file_extension": extension, "error_code": text_error})
        if text_fingerprint:
            # Ferrispector PR #4: solo con catálogo fingerprintsTextV1 (la API de B89 aún no lo envía).
            # En reposo no va a cuarentena; en una zona de salida sigue la acción de la contención.
            findings.append({"event_type": "match", "endpoint": platform.node(),
                             "yara_rule_id": TEXT_FINGERPRINT_RULE, "text_fingerprint": text_fingerprint,
                             "file_sha256": file_hash, "file_extension": extension,
                             "file_size_bytes": info.st_size, "policy_sha256": state["policy_sha256"],
                             **file_facts(path, info)})
        # Zonas de salida (docs/33): un hallazgo que llegó a un USB o a una carpeta sincronizada con la
        # nube se retiene en cuarentena (o solo se alerta, según la política) y cada evento lleva la
        # zona, la acción y el dueño del archivo (regla 101132).
        zone = egress_zone_of(config, state, path)
        if zone and (findings or fingerprint_event):
            control = state.get("egress_control") or {}
            facts = {"egress_zone": zone, "file_owner": file_owner(info)}
            if control.get("action") != "quarantine":
                facts["egress_action"] = "alerted"
            elif bypass_active("quarantine"):
                facts.update({"egress_action": "bypassed", "bypass_id": BYPASS["id"]})
            else:
                moved = quarantine_exact_file(config, path, file_hash, info)
                facts.update({"egress_action": moved["status"] if moved["status"] == "quarantined" else "failed",
                              "quarantine_status": moved["status"], "action_code": moved["code"]})
                if moved["id"]:
                    facts["quarantine_id"] = moved["id"]
            for event in findings + ([fingerprint_event] if fingerprint_event else []):
                event.update(facts)
                emit(config, event)
            state["files"][key] = signature
            return outcome
        for event in findings:
            emit(config, event)
        if fingerprint_event:
            if state.get("quarantine_exact_fingerprints") and bypass_active("quarantine"):
                # Permiso temporal: se detecta y se informa, pero el archivo no se mueve.
                fingerprint_event.update({"quarantine_status": "bypassed", "bypass_id": BYPASS["id"]})
            elif state.get("quarantine_exact_fingerprints"):
                result = quarantine_exact_file(config, path, file_hash, info)
                fingerprint_event.update({"quarantine_status": result["status"], "action_code": result["code"]})
                if result["id"]:
                    fingerprint_event["quarantine_id"] = result["id"]
            else:
                fingerprint_event["quarantine_status"] = "disabled"
            emit(config, fingerprint_event)
        if fingerprint_event and fingerprint_event.get("quarantine_status") == "failed":
            return "failed"
        state["files"][key] = signature
        return outcome
    except FileNotFoundError:
        return "vanished"  # Deleted or renamed between listing and reading: not a coverage gap.
    except (PermissionError, BlockingIOError):
        # Sin permiso o bloqueado: en volúmenes completos hay muchos y no son fallos del motor. Se
        # cuentan en la cobertura sin un evento por archivo (evita cientos de alertas 101115/101116).
        return "locked"
    except (OSError, ValueError, subprocess.SubprocessError):
        emit(config, {"event_type": "scan_error", "error_code": "FILE_SCAN_FAILED"})
        return "failed"


def host_os():
    return "macos" if sys.platform == "darwin" else "linux"


EGRESS_ZONES = ("cloud", "usb")
CLOUD_FOLDER = re.compile(r"^(OneDrive( - .+)?|Dropbox( \(.+\))?|Google Drive|Box|iCloud Drive|MEGA|pCloud Drive|Nextcloud|ownCloud)$", re.I)


def parse_egress_control(value):
    """`egressControl` de la política; una API anterior no lo envía y equivale a desactivado."""
    if value is None:
        return {"enabled": False, "zones": [], "action": "quarantine"}
    if (not isinstance(value, dict) or not isinstance(value.get("enabled"), bool)
            or value.get("action") not in ("quarantine", "alert") or not isinstance(value.get("zones"), list)
            or any(not isinstance(zone, str) for zone in value["zones"])):
        raise ValueError("egressControl invalid")
    # Una zona que este agente no conoce (p. ej. «clipboard») se ignora: no invalida la política.
    zones = sorted(set(zone for zone in value["zones"] if zone in EGRESS_ZONES))
    return {"enabled": value["enabled"], "zones": zones, "action": value["action"]}


def removable_mounts(mounts_path="/proc/self/mounts", system=None):
    """Mount points of removable media: USB disks on Linux, external volumes on macOS."""
    system = system or host_os()
    found = []
    if system == "macos":
        try:
            startup = os.stat("/").st_dev
            for name in os.listdir("/Volumes"):
                mount = os.path.join("/Volumes", name)
                if not os.path.islink(mount) and os.path.isdir(mount) and os.stat(mount).st_dev != startup:
                    found.append(mount)
        except OSError:
            pass
        return sorted(found)
    try:
        lines = Path(mounts_path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or not parts[0].startswith("/dev/"):
            continue
        mount = parts[1].replace("\\040", " ")
        under_media = any(mount.startswith(prefix) for prefix in ("/media/", "/run/media/", "/mnt/"))
        if (_removable(parts[0]) or under_media) and mount not in found and mount != "/":
            found.append(mount)
    return sorted(found)


def home_directories(system=None):
    system = system or host_os()
    base = "/Users" if system == "macos" else "/home"
    homes = []
    try:
        homes = [os.path.join(base, name) for name in os.listdir(base) if not name.startswith(".") and name != "Shared"]
    except OSError:
        pass
    if system != "macos" and os.path.isdir("/root"):
        homes.append("/root")
    return [home for home in homes if os.path.isdir(home) and not os.path.islink(home)]


def cloud_roots(system=None):
    """Carpetas sincronizadas con la nube de cada usuario (OneDrive, Dropbox, Google Drive, iCloud…)."""
    system = system or host_os()
    found = []
    for home in home_directories(system):
        try:
            names = os.listdir(home)
        except OSError:
            continue
        found.extend(os.path.join(home, name) for name in names if CLOUD_FOLDER.match(name))
        if system == "macos":
            storage = os.path.join(home, "Library", "CloudStorage")
            try:
                found.extend(os.path.join(storage, name) for name in os.listdir(storage))
            except OSError:
                pass
            found.append(os.path.join(home, "Library", "Mobile Documents", "com~apple~CloudDocs"))
    return sorted(set(path for path in found if os.path.isdir(path) and not os.path.islink(path)))


def egress_roots(state, system=None):
    control = state.get("egress_control") or {}
    if not control.get("enabled"):
        return []
    roots = []
    if "usb" in control.get("zones", []):
        roots.extend((root, "usb") for root in removable_mounts(system=system))
    if "cloud" in control.get("zones", []):
        roots.extend((root, "cloud") for root in cloud_roots(system))
    return roots


EGRESS_CACHE = {"at": float("-inf"), "roots": []}


def egress_zone_of(config, state, path):
    """`usb` o `cloud` si el archivo está en una zona de salida vigilada; si no, None."""
    if not (state.get("egress_control") or {}).get("enabled"):
        return None
    if time.monotonic() - EGRESS_CACHE["at"] > 10:
        EGRESS_CACHE.update({"at": time.monotonic(), "roots": egress_roots(state)})
    for root, zone in EGRESS_CACHE["roots"]:
        if excluded(path, [root]):
            return zone
    return None


def file_owner(info):
    try:
        import pwd
        return pwd.getpwuid(info.st_uid).pw_name
    except (ImportError, KeyError):
        return str(info.st_uid)


def walk_egress(config, state, tick=lambda: None):
    """Recorre las zonas de salida (cada 30 s): lo que llega a un USB o a la nube se revisa enseguida.
    La caché por archivo hace que solo se lea lo nuevo o lo modificado."""
    # /media, /run y /Volumes están excluidos como rutas de sistema en modo fixed-volumes, y ahí se montan
    # los USB: aquí solo valen las exclusiones explícitas y las carpetas del propio agente.
    exclusions = scope_exclusions({**config, "scope_mode": "folders"})
    budget = limit(config, "max_files_per_cycle")
    EGRESS_CACHE["at"] = float("-inf")
    for root, _zone in egress_roots(state):
        for directory, dirs, files in os.walk(root, topdown=True, followlinks=False):
            dirs[:] = [name for name in dirs if not (Path(directory) / name).is_symlink()
                       and name not in EXCLUDED_DIRECTORY_NAMES]
            for name in files:
                path = Path(directory) / name
                if path.is_symlink() or excluded(path, exclusions):
                    continue
                if process_file(config, path, state) in ("examined", "failed"):
                    budget -= 1
                    tick()
                    if budget <= 0:
                        return


def _removable(device):
    """True when /sys says the block device (or its parent disk) is removable media."""
    name = os.path.basename(os.path.realpath(device))
    for candidate in (name, re.sub(r"(p?\d+)$", "", name)):
        try:
            if Path("/sys/class/block", candidate, "removable").read_text().strip() == "1":
                return True
        except OSError:
            continue
    return False


def fixed_volumes(config, mounts_path="/proc/self/mounts", system=None):
    """Mount points of approved local fixed volumes. Linux: block-device file systems that are not
    removable and not under a system exclusion; macOS: the startup volume (its data volume is
    reached through the firmlinks under /). `approved_volumes` in the config narrows the list."""
    system = system or host_os()
    if system == "macos":
        found = ["/"]
    else:
        found = []
        try:
            lines = Path(mounts_path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        excluded = UNIX_SYSTEM_EXCLUSIONS["linux"]
        for line in lines:
            parts = line.split()
            if len(parts) < 3:
                continue
            device, mount, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
            if fstype not in LINUX_FIXED_FS or not device.startswith("/dev/"):
                continue
            if mount != "/" and any(mount == item or mount.startswith(item + "/") for item in excluded):
                continue
            if _removable(device) or mount in found:
                continue
            found.append(mount)
    approved = config.get("approved_volumes")
    if isinstance(approved, list) and approved:
        allowed = {str(item).rstrip("/") or "/" for item in approved}
        found = [mount for mount in found if (mount.rstrip("/") or "/") in allowed]
    return sorted(found)


def scope_exclusions(config, system=None):
    """Absolute path prefixes never inspected. Built-in system exclusions apply in fixed-volumes
    mode; `exclude_paths` (explicit, from the installer or an administrator) apply in both modes."""
    system = system or host_os()
    paths = []
    if config.get("scope_mode") == "fixed-volumes":
        paths.extend(UNIX_SYSTEM_EXCLUSIONS[system])
    for item in config.get("exclude_paths") or []:
        if isinstance(item, str) and (item.startswith("/") or os.path.isabs(item)) and not any(ord(char) < 32 for char in item):
            paths.append(item.rstrip("/" + os.sep) or "/")
    # The agent's own state, events and quarantine are never inspected.
    for key in ("events_path", "state_path"):
        if config.get(key):
            paths.append(os.path.dirname(str(config[key])))
    if config.get("quarantine_path"):
        paths.append(str(config["quarantine_path"]).rstrip("/" + os.sep))
    return sorted(set(path for path in paths if path))


def excluded(path, exclusions):
    text = str(path)
    for item in exclusions:
        if item in ("/", ""):
            continue
        base = item.rstrip("/" + os.sep)
        if text == base or text.startswith(base + "/") or text.startswith(base + os.sep):
            return True
    return False


def scope_roots(config):
    if config.get("scope_mode") == "fixed-volumes":
        return fixed_volumes(config)
    return list(config.get("watch_roots") or [])


def walk(config, state, tick=lambda: None, scan=None):
    volume_mode = config.get("scope_mode") == "fixed-volumes"
    roots = scope_roots(config)
    exclusions = scope_exclusions(config)
    if scan is None:
        scan = new_scan("periodic", len(roots), state,
                        {"mode": config.get("scope_mode", "folders"), "exclusions": len(exclusions)})
    scan["roots_configured"] = len(roots)
    budget = limit(config, "max_files_per_cycle")
    pause = limit(config, "file_pause_ms") / 1000.0

    def unreadable(_error):
        scan["directories_inaccessible"] += 1

    for root in roots:
        if Path(root).is_symlink() or not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK):
            # Unmounted volume, removed folder or lost permission: report the gap, keep running.
            scan["roots_inaccessible"] += 1
            continue
        try:
            root_device = os.stat(root).st_dev
        except OSError:
            scan["roots_inaccessible"] += 1
            continue
        for directory, dirs, files in os.walk(root, topdown=True, onerror=unreadable, followlinks=False):
            vault = config.get("quarantine_path")
            if vault and os.path.commonpath([directory, vault]) == vault:
                dirs.clear()
                continue
            linked = [name for name in dirs if (Path(directory) / name).is_symlink()]
            scan["skipped"]["symlink"] += len(linked)
            kept = []
            for name in dirs:
                if name in linked:
                    continue
                child = Path(directory) / name
                # macOS: ~/Library holds application data and caches, not user documents.
                home_library = (name == "Library" and host_os() == "macos"
                                and str(Path(directory).parent) == "/Users")
                if excluded(child, exclusions) or (volume_mode and (name in EXCLUDED_DIRECTORY_NAMES or home_library)):
                    scan["directories_excluded"] += 1
                    continue
                if volume_mode:
                    # Another mount is its own approved volume (or not approved): never cross into it.
                    try:
                        if os.stat(child, follow_symlinks=False).st_dev != root_device:
                            scan["directories_excluded"] += 1
                            continue
                    except OSError:
                        scan["directories_inaccessible"] += 1
                        continue
                kept.append(name)
            dirs[:] = kept
            for name in files:
                path = Path(directory) / name
                if exclusions and excluded(path, exclusions):
                    continue
                outcome = "symlink" if path.is_symlink() else process_file(config, path, state)
                record_outcome(scan, outcome)
                tick()
                if outcome in ("examined", "failed"):
                    budget -= 1
                    if pause:
                        time.sleep(pause)
                    if budget <= 0:
                        scan["truncated"] = True
                        return scan
    return scan


def run(config_path):
    if os.geteuid() != 0:
        raise SystemExit("Ferrispector necesita permisos de administrador para ejecutarse como servicio.")
    config = load_json(config_path)
    if config.get("schema_version") != 2:
        raise SystemExit("Configuración v1 reutiliza el token de inscripción; reinstala Ferrispector con un token nuevo.")
    mode = config.get("scope_mode", "folders")
    if mode not in SCOPE_MODES:
        raise SystemExit("El alcance configurado no es válido.")
    roots = config.get("watch_roots") or []
    if mode == "folders" and (not isinstance(roots, list) or not roots):
        raise SystemExit("No hay carpetas aprobadas configuradas.")
    for root in roots:
        if not isinstance(root, str) or not Path(root).is_absolute():
            raise SystemExit("Una carpeta aprobada no es válida.")
    if mode == "fixed-volumes":
        # Lower CPU and I/O priority: whole-volume inspection must not slow the user's work.
        try:
            os.nice(10)
        except OSError:
            pass
    # A root that is missing now (unmounted volume, removed folder) no longer stops the service:
    # each cycle counts it as inaccessible and reports degraded coverage (rule 101124).
    state_path = Path(config["state_path"])
    try:
        state = load_json(state_path)
    except (OSError, ValueError):
        state = {"files": {}, "revision": 0, "policy_version": "1.0.0",
                 "enabled_rule_ids": sorted(DEFAULT_RULES), "remote_policy_ready": not bool(config.get("control_plane_url"))}
    if not config.get("control_plane_url"):
        fingerprints = read_fingerprints(config["fingerprints_path"])
        text_fingerprints = sorted(read_text_fingerprints(text_fingerprint_catalog_path(config)))
        state["text_fingerprints"] = text_fingerprints
        state["policy_sha256"] = policy_hash(
            config, state["enabled_rule_ids"], fingerprints, state.get("policy_version", "1.0.0"), text_fingerprints)
        state["remote_policy_ready"] = True
    os.umask(0o077)
    report_update(config, state)
    # Last policy received: after a restart without network the drive stays covered.
    apply_egress_protection(config, state)
    last_sync = [float("-inf")]
    last_full = [float("-inf")]

    def tick():
        # Refresh policy as work allows. A separate heartbeat thread keeps liveness fresh while
        # a large file keeps this scanner loop busy.
        expire_bypass(config, state)
        # Cada 5 s una consulta corta (solo la revisión); cada 30 s la política completa, que
        # también trae el permiso temporal y la oferta de actualización.
        if config.get("control_plane_url") and time.monotonic() - last_sync[0] >= POLICY_POLL_SECONDS:
            full = time.monotonic() - last_full[0] >= 30
            sync_policy(config, state, None if full else state.get("revision"))
            if full:
                last_full[0] = time.monotonic()
            last_sync[0] = time.monotonic()

    heartbeat_stop = threading.Event()
    heartbeat_thread = None
    if config.get("control_plane_url") and config.get("agent_credential"):
        heartbeat_thread = threading.Thread(
            target=heartbeat_loop, args=(config, heartbeat_stop),
            name="ferrispector-heartbeat", daemon=True,
        )
        heartbeat_thread.start()
    last_summary = {}
    trigger = "startup"
    try:
        while True:
            before = state.get("revision")
            tick()
            revision = state.get("revision")
            if trigger == "periodic" and revision != before:
                trigger = "policy-change"
            scan = walk(config, state, tick, new_scan(
                trigger, len(scope_roots(config)), state,
                {"mode": mode, "exclusions": len(scope_exclusions(config))}))
            finish_scan(config, state, scan, last_summary)
            try:
                atomic_json(state_path, state)
            except OSError as error:
                STORAGE["state_write_failed"] = True
                diagnostic(config, "STATE_WRITE_FAILED", error)
            # The next cycle is a full rescan if the policy changed while this one ran.
            trigger = "policy-change" if state.get("revision") != revision else "periodic"
            # Whole volumes are walked less often (no file-system watcher on Unix); a cycle that
            # stopped at its file budget continues soon, the cache skipping what it already saw.
            wait = 30
            if mode == "fixed-volumes" and not scan.get("truncated"):
                wait = limit(config, "volume_rescan_minutes") * 60
            deadline = time.monotonic() + wait
            last_egress = time.monotonic()
            walk_egress(config, state, tick)
            while time.monotonic() < deadline:
                time.sleep(min(POLICY_POLL_SECONDS, max(0, deadline - time.monotonic())))
                tick()
                if time.monotonic() - last_egress >= EGRESS_SECONDS:
                    walk_egress(config, state, tick)
                    last_egress = time.monotonic()
                if state.get("revision") != revision:
                    trigger = "policy-change"
                    break
    except KeyboardInterrupt:
        pass
    finally:
        heartbeat_stop.set()
        if GUARD["thread"]:
            GUARD["thread"].stopping.set()
        if heartbeat_thread is not None:
            heartbeat_thread.join(timeout=21)


def read_token_file(path, consume=True):
    """One-shot key handed over by a graphical installer: read once, then removed. The pre-check
    (`check-provisioning`) reads it without removing it so the installation can still use it."""
    target = Path(path)
    try:
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise SystemExit("El archivo temporal de la clave debe pertenecer a root y tener permisos 0600.")
        return target.read_text(encoding="utf-8").strip()
    finally:
        if consume:
            try:
                target.unlink()
            except FileNotFoundError:
                pass


CHASSIS_BY_DMI = {
    # SMBIOS System Enclosure types (DSP0134 7.4.1).
    **{code: "desktop" for code in (3, 4, 5, 6, 7, 15, 16, 24, 35, 36)},
    **{code: "laptop" for code in (8, 9, 10, 12, 14, 31, 32)},
    **{code: "tablet" for code in (11, 30)},
    **{code: "server" for code in (17, 23, 25, 28, 29)},
}
VIRTUAL_VENDORS = ("vmware", "virtualbox", "qemu", "kvm", "xen", "hyper-v", "microsoft corporation virtual",
                   "parallels", "bochs", "amazon ec2", "google compute engine", "openstack")


def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def device_facts(display_name=None, system=None, dmi_root="/sys/class/dmi/id"):
    """What the installer declares about this endpoint (docs/33). Anything not detected with
    confidence is reported as 'unknown'; nothing here identifies a person or reads user files."""
    system = system or host_os()
    machine = platform.machine().lower()
    architecture = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64",
                    "i386": "x86", "i686": "x86"}.get(machine, "unknown")
    chassis = "unknown"
    version = ""
    if system == "linux":
        product = (_read(f"{dmi_root}/sys_vendor") + " " + _read(f"{dmi_root}/product_name")).lower()
        if any(vendor in product for vendor in VIRTUAL_VENDORS):
            chassis = "virtual"
        else:
            try:
                chassis = CHASSIS_BY_DMI.get(int(_read(f"{dmi_root}/chassis_type")), "unknown")
            except ValueError:
                chassis = "unknown"
        release = {}
        for line in _read("/etc/os-release").splitlines():
            key, _, value = line.partition("=")
            release[key] = value.strip().strip('"')
        version = " ".join(item for item in (release.get("ID", ""), release.get("VERSION_ID", "")) if item)
    else:
        version = platform.mac_ver()[0]
        try:
            model = subprocess.run(["/usr/sbin/sysctl", "-n", "hw.model"], capture_output=True, text=True,
                                   timeout=5, check=False).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            model = ""
        # Newer models report «MacNN,N» for every form factor: a built-in battery is the reliable
        # laptop signal; without either signal the chassis stays unknown.
        try:
            battery = "InternalBattery" in subprocess.run(["/usr/bin/pmset", "-g", "batt"], capture_output=True,
                                                          text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            battery = False
        if model.startswith(("VMware", "Parallels", "VirtualMac")):
            chassis = "virtual"
        elif model.startswith("MacBook") or battery:
            chassis = "laptop"
        elif model.startswith(("iMac", "Macmini", "MacPro")):
            chassis = "desktop"
    version = re.sub(r"[^A-Za-z0-9 ._()+-]", "", version)[:64]
    facts = {"osFamily": system, "architecture": architecture, "chassisType": chassis}
    if version:
        facts["osVersion"] = version
    name = re.sub(r"[\x00-\x1f\x7f<>]", "", (display_name or "")).strip()[:64]
    if name:
        facts["displayName"] = name
    return facts


def check_provisioning(url, token_file, wazuh_out=None):
    """Fail before changing the endpoint if the one-time authorization is unknown, used or expired."""
    url = url.rstrip("/")
    token = read_token_file(token_file, consume=False)
    if not token:
        raise SystemExit("No se proporcionó la autorización de instalación.")
    try:
        response = request_json(url + "/api/dlp/agent/provisioning/check", method="POST", token=token, body={})
    except urllib.error.HTTPError as error:
        token = ""
        if error.code in (401, 403, 404):
            raise SystemExit("La autorización de este instalador ya se usó, venció o fue cancelada. "
                             "Descarga un instalador nuevo desde «DLP de endpoints» en la consola B89.")
        raise SystemExit("La consola B89 no respondió a la comprobación de la autorización (HTTP %d)." % error.code)
    except (urllib.error.URLError, OSError, ValueError):
        token = ""
        raise SystemExit("No se pudo contactar con la consola B89 para comprobar la autorización.")
    token = ""
    if response.get("valid") is not True:
        raise SystemExit("La autorización de este instalador no es válida.")
    print("Autorización de instalación vigente hasta", response.get("expiresAt", "sin dato"))
    wazuh = response.get("wazuh")
    if wazuh_out and isinstance(wazuh, dict):
        # Instalación de un clic (docs/33): administrador Wazuh y contraseña de registro entregados por
        # la consola con la autorización. Solo root lo lee y el instalador lo borra al terminar.
        manager = str(wazuh.get("manager") or "")
        listed = [str(item) for item in (wazuh.get("managers") or []) if isinstance(item, str)]
        managers = [item for item in dict.fromkeys([manager] + listed) if re.fullmatch(r"[A-Za-z0-9.-]{1,253}", item)]
        group = str(wazuh.get("group") or "default")
        password = str(wazuh.get("registrationPassword") or "")
        if (re.fullmatch(r"[A-Za-z0-9.-]{1,253}", manager) and re.fullmatch(r"[A-Za-z0-9._,-]{1,128}", group)
                and re.fullmatch(r"[^\s'\"\\]{8,256}", password)):
            descriptor = os.open(wazuh_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write("%s\n%s\n%s\n" % (",".join(managers), group, password))
        password = ""


def authorize_uninstall(config_path, code_file=None):
    """Código de desinstalación (docs/33): un equipo conectado a B89 solo se quita con el código de un
    solo uso que la consola emite al revocarlo. Sale con 0 si se puede desinstalar; 2 código
    incorrecto, 3 bloqueado/vencido/usado, 4 equipo no revocado, 5 sin conexión."""
    try:
        config = load_json(config_path)
    except (OSError, ValueError):
        return 0  # sin configuración no hay inscripción que proteger
    url = config.get("control_plane_url")
    credential = config.get("agent_credential")
    if not url or not credential:
        return 0
    code = ""
    if code_file:
        try:
            code = Path(code_file).read_text(encoding="utf-8").strip()
        except OSError:
            code = ""
        try:
            os.unlink(code_file)
        except OSError:
            pass
    if not code:
        print("Falta el código de desinstalación. La consola B89 lo muestra al revocar este equipo.", file=sys.stderr)
        return 2
    try:
        answer = request_json(url.rstrip("/") + "/api/dlp/agent/uninstall", method="POST", token=credential, body={"code": code})
    except urllib.error.HTTPError as error:
        if error.code == 404:
            print("Este equipo todavía no fue revocado en la consola B89: pide que lo revoquen para obtener el código.", file=sys.stderr)
            return 4
        print("La consola B89 no validó el código (HTTP %d)." % error.code, file=sys.stderr)
        return 5
    except (urllib.error.URLError, OSError, ValueError):
        print("No se pudo contactar con la consola B89; no se modificó el equipo.", file=sys.stderr)
        return 5
    finally:
        code = ""
    if answer.get("authorized") is True:
        return 0
    if answer.get("reason") == "locked":
        print("El código ya se usó, venció o se bloqueó por intentos. Pide uno nuevo en la consola B89.", file=sys.stderr)
        return 3
    print("El código de desinstalación no es correcto.", file=sys.stderr)
    return 2


def enroll(config_path, url, token_file=None, display_name=None):
    if os.geteuid() != 0:
        raise SystemExit("Ejecuta la instalación como administrador.")
    url = url.rstrip("/")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SystemExit("La URL del servicio debe ser HTTPS y no incluir credenciales ni parámetros.")
    if token_file:
        token = read_token_file(token_file)
    else:
        token = getpass.getpass("Clave de instalación de RabbitDLP (entrada oculta, se usa una vez): ").strip()
    if not token:
        raise SystemExit("No se proporcionó la clave de instalación.")
    agent_id = uuid.uuid4().hex[:16]
    # The server accepts [A-Za-z0-9_.-]{1,128}; a name such as "Ana's MacBook" would be rejected.
    hostname = re.sub(r"[^A-Za-z0-9_.-]", "-", platform.node()).strip("-.")[:128] or "equipo-" + agent_id[:8]
    endpoint_credential = ""
    try:
        response = request_json(url + "/api/dlp/agent/enroll", method="POST", token=token,
                                body={"hostname": hostname, "agentId": agent_id,
                                      "device": device_facts(display_name)})
        endpoint_credential = response.get("endpointCredential")
        if (not response.get("endpointId") or not isinstance(endpoint_credential, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{40,64}", endpoint_credential)):
            raise ValueError("enrollment rejected")
        config = load_json(config_path)
        config.update({"schema_version": 2, "control_plane_url": url,
                       "agent_credential": endpoint_credential, "agent_id": agent_id})
        atomic_json(config_path, config)
    except Exception as error:
        token = ""
        endpoint_credential = ""
        if isinstance(error, urllib.error.HTTPError):
            if error.code == 404:
                raise SystemExit("La consola rechazó la clave de inscripción: es incorrecta, ya se usó o venció (dura 30 minutos), o la URL no es la de la consola B89. Crea una clave nueva en DLP de endpoints.")
            raise SystemExit("La consola B89 respondió HTTP %d y no completó la inscripción." % error.code)
        if isinstance(error, urllib.error.URLError):
            raise SystemExit("No se pudo conectar con %s. Revisa la URL, el DNS, el firewall y el certificado." % url)
        raise SystemExit("No se pudo completar la inscripción. Si el equipo aparece en la consola, revócalo; crea una clave nueva e inténtalo otra vez.")
    token = ""
    endpoint_credential = ""
    print("Equipo inscrito; credencial exclusiva guardada con permisos solo para administrador.")
def main():
    parser = argparse.ArgumentParser(description="RabbitDLP para endpoints de B89")
    sub = parser.add_subparsers(dest="action", required=True)
    initialize = sub.add_parser("init")
    initialize.add_argument("--config", required=True)
    initialize.add_argument("--release", required=True)
    initialize.add_argument("--data", required=True)
    initialize.add_argument("--watch-root", action="append", default=[])
    initialize.add_argument("--scope", choices=SCOPE_MODES, default="folders")
    initialize.add_argument("--exclude-path", action="append", default=[])
    initialize.add_argument("--display-name")
    initialize.add_argument("--control-plane-url")
    initialize.add_argument("--enrollment-token-file")
    service = sub.add_parser("run")
    service.add_argument("--config", required=True)
    enrollment = sub.add_parser("enroll")
    enrollment.add_argument("--config", required=True)
    enrollment.add_argument("--url", required=True)
    enrollment.add_argument("--enrollment-token-file")
    enrollment.add_argument("--display-name")
    uninstall = sub.add_parser("authorize-uninstall")
    uninstall.add_argument("--config", required=True)
    uninstall.add_argument("--code-file")
    precheck = sub.add_parser("check-provisioning")
    precheck.add_argument("--url", required=True)
    precheck.add_argument("--token-file", required=True)
    precheck.add_argument("--wazuh-out")
    restore = sub.add_parser("restore")
    restore.add_argument("--config", required=True)
    restore.add_argument("--id", required=True)
    listing = sub.add_parser("list")
    listing.add_argument("--config", required=True)
    args = parser.parse_args()
    if args.action == "init":
        if os.geteuid() != 0:
            raise SystemExit("Ejecuta la instalación como administrador.")
        if args.scope == "folders" and not args.watch_root:
            raise SystemExit("Indica al menos una carpeta aprobada o usa --scope fixed-volumes.")
        if args.scope == "fixed-volumes" and args.watch_root:
            raise SystemExit("--watch-root no se combina con --scope fixed-volumes.")
        excludes = []
        for value in args.exclude_path:
            if not value.startswith("/") or any(ord(char) < 32 for char in value):
                raise SystemExit("Cada exclusión debe ser una ruta absoluta.")
            excludes.append(value.rstrip("/") or "/")
        roots = []
        for value in args.watch_root:
            path = Path(value).expanduser()
            if not path.is_absolute() or path.is_symlink() or not path.is_dir():
                raise SystemExit("Cada carpeta aprobada debe existir, ser absoluta y no ser un enlace simbólico.")
            roots.append(str(path.resolve(strict=True)))
        if len(set(roots)) != len(roots):
            raise SystemExit("Hay carpetas aprobadas repetidas.")
        data = Path(args.data)
        config = {"schema_version": 2, "rules_path": str(Path(args.release) / "policy/dlp-rules.yarc"),
                  "fingerprints_path": str(data / "fingerprints.sha256"), "events_path": str(data / "events.jsonl"),
                  "state_path": str(data / "state.json"), "quarantine_path": str(data / "quarantine"),
                  "yara_path": str(Path(args.release) / "bin/yr"),
                  "watch_roots": roots, "include_subdirectories": True, "reconcile_interval_minutes": 1,
                  "scope_mode": args.scope, "exclude_paths": excludes}
        if args.scope == "fixed-volumes":
            # Detection-first defaults for whole volumes (docs/33): bounded file size and work per
            # cycle, a short pause between files and an hourly full pass.
            config.update({"max_file_bytes": 64 * 1024 * 1024, "max_files_per_cycle": 50000,
                           "file_pause_ms": 5, "volume_rescan_minutes": 60})
            if not fixed_volumes(config):
                raise SystemExit("No se encontró ningún volumen local fijo para inspeccionar.")
        import shutil
        shutil.copy2(Path(args.release, 'policy/fingerprints.sha256'), data / 'fingerprints.sha256')
        atomic_json(args.config, config)
        if args.control_plane_url:
            enroll(args.config, args.control_plane_url, args.enrollment_token_file, args.display_name)
        print("Configuración local creada.")
    elif args.action == "run":
        run(args.config)
    elif args.action == "enroll":
        enroll(args.config, args.url, args.enrollment_token_file, args.display_name)
    elif args.action == "authorize-uninstall":
        raise SystemExit(authorize_uninstall(args.config, args.code_file))
    elif args.action == "check-provisioning":
        if os.geteuid() != 0:
            raise SystemExit("Ejecuta la comprobación como administrador.")
        check_provisioning(args.url, args.token_file, args.wazuh_out)
    elif args.action == "restore":
        if os.geteuid() != 0:
            raise SystemExit("La restauración necesita permisos de administrador.")
        config = load_json(args.config)
        try:
            print("Restaurado:", restore_quarantine(config, args.id))
        except (OSError, ValueError, KeyError) as error:
            raise SystemExit("No se pudo restaurar el archivo de cuarentena: " + str(error))
    else:
        if os.geteuid() != 0:
            raise SystemExit("La lista de cuarentena requiere permisos de administrador.")
        config = load_json(args.config)
        records = Path(config["quarantine_path"]) / "records"
        if not records.is_dir():
            print("No hay elementos en cuarentena.")
            return
        found = False
        for record_path in sorted(records.glob("*.json")):
            record = load_json(record_path)
            if (not re.fullmatch(r"[a-f0-9]{32}", str(record.get("id", ""))) or
                    not re.fullmatch(r"[a-f0-9]{64}", str(record.get("sha256", "")))):
                raise SystemExit("El registro de cuarentena no es válido.")
            print("\t".join((record["id"], str(record.get("state", "desconocido")),
                             record["sha256"], str(record.get("file_size_bytes", "")),
                             str(record.get("created_at", "")))))
            found = True
        if not found:
            print("No hay elementos en cuarentena.")


if __name__ == "__main__":
    main()
