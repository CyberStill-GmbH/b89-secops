#!/usr/bin/env python3
"""Ferrispector Unix runner. Reads only configured roots and emits redacted JSONL."""
import argparse
import ctypes
import getpass
import hashlib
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
ALLOWED_RULES = DEFAULT_RULES | {
    "B89_CRED_AWS_ACCESS_KEY_PAIR", "B89_SECRET_DATABASE_CONNECTION",
    "B89_SECRET_CREDENTIAL_ASSIGNMENT", "B89_PII_PERU_DNI_CONTEXTUAL",
    "B89_PII_PERU_RUC_CONTEXTUAL",
}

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
}
SKIP_REASONS = ("symlink", "reparse_point", "not_regular", "policy_not_ready", "vanished")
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


def new_scan(trigger, roots_configured, state):
    return {"trigger": trigger, "started_at": utc_now(), "started": time.monotonic(),
            "roots_configured": roots_configured, "roots_inaccessible": 0, "directories_inaccessible": 0,
            "files_examined": 0, "files_failed": 0, "files_cache_hits": 0,
            "skipped": {reason: 0 for reason in SKIP_REASONS},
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
             "storage_status": storage["storage_status"], "storage_code": storage["storage_code"] or "none"}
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
                                "vanished": event["skipped_vanished"]},
            "policyRevision": event["policy_revision"], "storageStatus": event["storage_status"],
            "storageCode": None if event["storage_code"] == "none" else event["storage_code"]}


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
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, separators=(",", ":"), ensure_ascii=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        os.chmod(path, 0o600)
    finally:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass


def load_json(path):
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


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


def policy_hash(config, enabled, fingerprints, version):
    rules_sha = hashlib.sha256(Path(config["rules_path"]).read_bytes()).hexdigest()
    canonical = "\n".join([rules_sha, version, *sorted(enabled), *sorted(fingerprints)])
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


def protect_tool(config, *arguments):
    """Run the encryption module. Returns its JSON answer or a stable failure code; never raises."""
    try:
        result = subprocess.run([str(Path(config["yara_path"]).with_name("rabbitdlp-protect")), *arguments],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, check=False)
        answer = json.loads(result.stdout.strip().splitlines()[-1])
        if isinstance(answer, dict) and answer.get("status"):
            return answer
    except (OSError, ValueError, IndexError):
        pass
    return {"status": "failed", "code": "PROTECT_TOOL_FAILED"}


def removable_mounts(text, is_usb):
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
            emit(config, {**base, "event_type": "match", "yara_rule_id": rule})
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
        current = removable_mounts(os.fsdecode(b"".join(chunks)), on_usb_bus)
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
        extended = policy.get("extendedEnabledRuleIds", [])
        if not isinstance(extended, list) or any(rule != EXTENDED_RULE for rule in extended):
            raise ValueError("unsupported extended rule")
        detect_only = policy.get("detectOnlyRuleIds", [])
        if not isinstance(detect_only, list) or any(rule != DETECT_ONLY_RULE for rule in detect_only):
            raise ValueError("unsupported detect-only rule")
        enabled = sorted(set(enabled + extended + detect_only))
        fingerprints = sorted(set(item.lower() for item in fingerprints))
        changed = (revision != state.get("revision") or version != state.get("policy_version")
                   or enabled != state.get("enabled_rule_ids"))
        fingerprint_file = Path(config["fingerprints_path"])
        temp_path = str(fingerprint_file) + ".catalog"
        with open(temp_path, "w", encoding="ascii") as stream:
            stream.write("\n".join(fingerprints) + ("\n" if fingerprints else ""))
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, fingerprint_file)
        state.update({"revision": revision, "policy_version": version, "enabled_rule_ids": enabled,
                      "quarantine_exact_fingerprints": quarantine,
                      "egress_protection": policy.get("egressProtection")
                      if isinstance(policy.get("egressProtection"), dict) else {},
                      "policy_sha256": policy_hash(config, enabled, fingerprints, version)})
        # Rescan before acknowledging: if the ack fails, the next sync sees the same revision as
        # "unchanged", so clearing afterwards would leave files unscanned with the new policy.
        if changed:
            state["files"] = {}
        state["remote_policy_ready"] = True
        apply_egress_protection(config, state)
        request_json(url.rstrip("/") + "/api/dlp/agent/ack", method="POST", token=token,
                     body=ack_body(state, revision, version))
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
    # Optional and backward compatible: older APIs ignore it, invalid summaries never block the ack.
    if EXTENDED_RULE in state.get("enabled_rule_ids", []):
        body["extendedAppliedRuleIds"] = [EXTENDED_RULE]
    if DETECT_ONLY_RULE in state.get("enabled_rule_ids", []):
        body["detectOnlyAppliedRuleIds"] = [DETECT_ONLY_RULE]
    if (state.get("egress_protection") or {}).get("mode") == "egress":
        body["egressProtection"] = dict(EGRESS)
    if isinstance(state.get("last_scan_summary"), dict):
        body["scanSummary"] = state["last_scan_summary"]
    return body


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
                                 "policy_sha256": state["policy_sha256"]}
        # yr 1.x: --compiled-rules is a flag and RULES_PATH is variadic, so every option must come
        # before the two positionals; the old order made each scan fail with "unexpected argument".
        result = subprocess.run([config["yara_path"], "scan", "--compiled-rules",
                                 "--output-format=ndjson", "-m", "-g", config["rules_path"], str(path)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, check=False)
        if result.returncode:
            outcome = "failed"
            emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                          "file_extension": extension, "error_code": "YARA_X_SCAN_FAILED"})
        else:
            for line in result.stdout.splitlines():
                try:
                    matched = json.loads(line)
                    ids = {item.get("identifier") for item in matched.get("rules", []) if isinstance(item, dict)}
                    for rule_id in sorted(ids & set(state["enabled_rule_ids"])):
                        emit(config, {"event_type": "match", "endpoint": platform.node(),
                                      "yara_rule_id": rule_id, "file_sha256": file_hash,
                                      "file_extension": extension, "file_size_bytes": info.st_size,
                                      "policy_sha256": state["policy_sha256"]})
                except (ValueError, TypeError, AttributeError):
                    outcome = "failed"
                    emit(config, {"event_type": "scan_error", "file_sha256": file_hash,
                                  "file_extension": extension, "error_code": "YARA_X_OUTPUT_INVALID"})
        if fingerprint_event:
            if state.get("quarantine_exact_fingerprints"):
                result = quarantine_exact_file(config, path, file_hash, info)
                fingerprint_event.update({"quarantine_status": result["status"], "action_code": result["code"]})
                if result["id"]:
                    fingerprint_event["quarantine_id"] = result["id"]
            else:
                fingerprint_event["quarantine_status"] = "disabled"
            emit(config, fingerprint_event)
            if fingerprint_event.get("quarantine_status") == "failed":
                return "failed"
        state["files"][key] = signature
        return outcome
    except FileNotFoundError:
        return "vanished"  # Deleted or renamed between listing and reading: not a coverage gap.
    except (OSError, ValueError, subprocess.SubprocessError):
        emit(config, {"event_type": "scan_error", "error_code": "FILE_SCAN_FAILED"})
        return "failed"


def walk(config, state, tick=lambda: None, scan=None):
    scan = scan if scan is not None else new_scan("periodic", len(config["watch_roots"]), state)

    def unreadable(_error):
        scan["directories_inaccessible"] += 1

    for root in config["watch_roots"]:
        if Path(root).is_symlink() or not os.path.isdir(root) or not os.access(root, os.R_OK | os.X_OK):
            # Unmounted volume, removed folder or lost permission: report the gap, keep running.
            scan["roots_inaccessible"] += 1
            continue
        for directory, dirs, files in os.walk(root, topdown=True, onerror=unreadable, followlinks=False):
            vault = config.get("quarantine_path")
            if vault and os.path.commonpath([directory, vault]) == vault:
                dirs.clear()
                continue
            linked = [name for name in dirs if (Path(directory) / name).is_symlink()]
            scan["skipped"]["symlink"] += len(linked)
            dirs[:] = [name for name in dirs if name not in linked]
            for name in files:
                path = Path(directory) / name
                record_outcome(scan, "symlink" if path.is_symlink() else process_file(config, path, state))
                tick()
    return scan


def run(config_path):
    if os.geteuid() != 0:
        raise SystemExit("Ferrispector necesita permisos de administrador para ejecutarse como servicio.")
    config = load_json(config_path)
    if config.get("schema_version") != 2:
        raise SystemExit("Configuración v1 reutiliza el token de inscripción; reinstala Ferrispector con un token nuevo.")
    roots = config.get("watch_roots")
    if not isinstance(roots, list) or not roots:
        raise SystemExit("No hay carpetas aprobadas configuradas.")
    for root in roots:
        if not isinstance(root, str) or not Path(root).is_absolute():
            raise SystemExit("Una carpeta aprobada no es válida.")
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
        state["policy_sha256"] = policy_hash(config, state["enabled_rule_ids"], fingerprints, state.get("policy_version", "1.0.0"))
        state["remote_policy_ready"] = True
    os.umask(0o077)
    # Last policy received: after a restart without network the drive stays covered.
    apply_egress_protection(config, state)
    last_sync = [float("-inf")]
    last_full = [float("-inf")]

    def tick():
        # Refresh policy as work allows. A separate heartbeat thread keeps liveness fresh while
        # a large file keeps this scanner loop busy.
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
            scan = walk(config, state, tick, new_scan(trigger, len(roots), state))
            finish_scan(config, state, scan, last_summary)
            try:
                atomic_json(state_path, state)
            except OSError as error:
                STORAGE["state_write_failed"] = True
                diagnostic(config, "STATE_WRITE_FAILED", error)
            # The next cycle is a full rescan if the policy changed while this one ran.
            trigger = "policy-change" if state.get("revision") != revision else "periodic"
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                time.sleep(min(POLICY_POLL_SECONDS, max(0, deadline - time.monotonic())))
                tick()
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


def read_token_file(path):
    """One-shot key handed over by a graphical installer: read once, then removed."""
    target = Path(path)
    try:
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise SystemExit("El archivo temporal de la clave debe pertenecer a root y tener permisos 0600.")
        return target.read_text(encoding="utf-8").strip()
    finally:
        try:
            target.unlink()
        except FileNotFoundError:
            pass


def enroll(config_path, url, token_file=None):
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
                                body={"hostname": hostname, "agentId": agent_id})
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
    initialize.add_argument("--watch-root", action="append", required=True)
    initialize.add_argument("--control-plane-url")
    initialize.add_argument("--enrollment-token-file")
    service = sub.add_parser("run")
    service.add_argument("--config", required=True)
    enrollment = sub.add_parser("enroll")
    enrollment.add_argument("--config", required=True)
    enrollment.add_argument("--url", required=True)
    enrollment.add_argument("--enrollment-token-file")
    restore = sub.add_parser("restore")
    restore.add_argument("--config", required=True)
    restore.add_argument("--id", required=True)
    listing = sub.add_parser("list")
    listing.add_argument("--config", required=True)
    args = parser.parse_args()
    if args.action == "init":
        if os.geteuid() != 0:
            raise SystemExit("Ejecuta la instalación como administrador.")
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
                  "watch_roots": roots, "include_subdirectories": True, "reconcile_interval_minutes": 1}
        import shutil
        shutil.copy2(Path(args.release, 'policy/fingerprints.sha256'), data / 'fingerprints.sha256')
        atomic_json(args.config, config)
        if args.control_plane_url:
            enroll(args.config, args.control_plane_url, args.enrollment_token_file)
        print("Configuración local creada.")
    elif args.action == "run":
        run(args.config)
    elif args.action == "enroll":
        enroll(args.config, args.url, args.enrollment_token_file)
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
