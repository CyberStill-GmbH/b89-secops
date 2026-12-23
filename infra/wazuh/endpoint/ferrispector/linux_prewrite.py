#!/usr/bin/env python3
"""Linux pre-write channel: fanotify permission events and USBGuard.

This is a separate component from ferrispector.py. It does not inspect the bytes a
writer is about to store: mainline fanotify has no such event (ADR 0013). It can:

* deny open or read of a file that is already classified (FAN_OPEN_PERM, FAN_ACCESS_PERM);
* deny open of a destination on a removable or egress filesystem when the same
  process already holds a classified source;
* refuse USB mass-storage devices with USBGuard (device policy, not content);
* encrypt on close-write when the hook could not deny.

Default mode is audit. Modes: audit, block, off. Events never carry a path or content.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import select
import shutil
import stat
import struct
import subprocess
import sys
import queue
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

MODES = ("audit", "block", "off")
RESULTS = ("detected", "blocked", "allowed_by_exception", "encrypted")
DETECT_ONLY_RULE = "B89_SECRET_SHORT_PASSWORD"
DEFAULT_RULES = (
    "B89_CRED_PRIVATE_KEY_PEM", "B89_CRED_GITHUB_TOKEN", "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY", "B89_CRED_AZURE_STORAGE_KEY", "B89_CRED_OPENAI_API_KEY",
)
# Built-in shapes so the hook can classify when yr is not on the config. Same six
# credential families as the starter policy; tests also use this path.
BUILTIN_PATTERNS = (
    ("B89_CRED_PRIVATE_KEY_PEM", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("B89_CRED_GITHUB_TOKEN", re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    ("B89_CRED_SLACK_TOKEN", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,150}")),
    ("B89_CRED_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("B89_CRED_AZURE_STORAGE_KEY", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,128}", re.I)),
    ("B89_CRED_OPENAI_API_KEY", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}")),
)
MAX_CLASSIFY_BYTES = 8 * 1024 * 1024
RESPONSE_BUDGET_SECONDS = 1.5
REMOVABLE_PREFIXES = ("/media/", "/run/media/")

FAN_CLOEXEC = 0x01
FAN_NONBLOCK = 0x02
FAN_CLASS_CONTENT = 0x04
FAN_UNLIMITED_QUEUE = 0x10
FAN_CLOSE_WRITE = 0x08
FAN_OPEN_PERM = 0x00010000
FAN_ACCESS_PERM = 0x00020000
FAN_MARK_ADD = 0x01
FAN_MARK_REMOVE = 0x02
FAN_MARK_FILESYSTEM = 0x100
FAN_ALLOW = 0x01
FAN_DENY = 0x02
FAN_EVENT = struct.Struct("=IBBHQii")
FAN_RESPONSE = struct.Struct("=iI")
PERM_MASK = FAN_OPEN_PERM | FAN_ACCESS_PERM

USBGUARD_BLOCK_RULES = (
    "allow with-interface 09:00:*",
    "allow with-interface 03:*:*",
    "block with-interface 08:*:*",
)
USBGUARD_AUDIT_RULES = (
    "allow with-interface 09:00:*",
    "allow with-interface 03:*:*",
    "allow with-interface 08:*:*",
)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_path(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def builtin_rule_ids(data: bytes):
    return [rule for rule, pattern in BUILTIN_PATTERNS if pattern.search(data)]


def classify_bytes(data: bytes, enabled=None):
    enabled = set(enabled or DEFAULT_RULES)
    found = [rule for rule in builtin_rule_ids(data) if rule in enabled]
    return found


def classify_fd(descriptor, path_hint="", enabled=None):
    """Classify an already-open fanotify descriptor. Does not open the path again."""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return None
        size = min(info.st_size, MAX_CLASSIFY_BYTES)
        data = os.pread(descriptor, size, 0)
    except OSError:
        return None
    file_hash = sha256_bytes(data) if info.st_size <= MAX_CLASSIFY_BYTES else sha256_bytes(data)
    found = classify_bytes(data, enabled)
    suffix = Path(path_hint).suffix.lower()[:24] if path_hint else ""
    return {
        "sha256": file_hash,
        "size": info.st_size,
        "extension": suffix,
        "rules": found,
        "classified": bool(found),
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def classify_path(path, enabled=None, yr_path=None, rules_path=None):
    """Return (sha256, size, extension, rule_ids) or None if the file cannot be read."""
    path = Path(path)
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return None
        if info.st_size > MAX_CLASSIFY_BYTES:
            data = path.read_bytes()[:MAX_CLASSIFY_BYTES]
        else:
            data = path.read_bytes()
        file_hash = sha256_bytes(data) if info.st_size <= MAX_CLASSIFY_BYTES else sha256_path(path)
    except OSError:
        return None
    found = []
    if yr_path and rules_path and Path(yr_path).is_file() and Path(rules_path).is_file():
        result = subprocess.run(
            [str(yr_path), "scan", "--compiled-rules", "--output-format=ndjson",
             "-m", "-g", str(rules_path), str(path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, check=False)
        if result.returncode == 0:
            found = [item["identifier"] for line in result.stdout.splitlines() if line.strip()
                     for item in json.loads(line).get("rules", [])]
    if not found:
        found = classify_bytes(data, enabled)
    enabled_set = set(enabled or DEFAULT_RULES)
    found = [rule for rule in found if rule in enabled_set and rule != DETECT_ONLY_RULE]
    return {
        "sha256": file_hash,
        "size": info.st_size,
        "extension": path.suffix.lower()[:24],
        "rules": found,
        "classified": bool(found),
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def parse_expiry(value):
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def exception_allows(exceptions, file_hash, channel, now=None):
    """True when an unexpired grant covers this hash and channel. No path is consulted."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    for item in exceptions or ():
        if not isinstance(item, dict):
            continue
        if item.get("file_sha256") != file_hash:
            continue
        granted = item.get("channel") or "any"
        if granted not in ("any", channel):
            continue
        expiry = parse_expiry(item.get("expires_at"))
        if expiry is None:
            continue
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry > now:
            return True
    return False


def decide(mode, classified, exception=False, hook_can_deny=True):
    """Pure prevention decision.

    Returns (kernel_allow, prevention_result or None).
    prevention_result is one of detected, blocked, allowed_by_exception.
    Encryption is a later fallback, not a permission answer.
    """
    if mode not in MODES:
        mode = "audit"
    if mode == "off" or not classified:
        return True, None
    if exception:
        return True, "allowed_by_exception"
    if mode == "audit":
        return True, "detected"
    if mode == "block" and hook_can_deny:
        return False, "blocked"
    return True, "detected"


def event_payload(result, classification, channel, endpoint=None, policy_sha256=""):
    """Redacted event. Callers must not add a path, a name, or content."""
    event = {
        "integration": "b89_ferrispector",
        "event_type": "channel_control",
        "prevention_result": result,
        "protect_channel": channel,
        "endpoint": endpoint or platform.node(),
        "observed_at": utc_now(),
        "policy_sha256": policy_sha256,
    }
    if classification:
        event["file_sha256"] = classification.get("sha256", "")
        event["file_extension"] = classification.get("extension", "")
        event["file_size_bytes"] = classification.get("size", 0)
        rules = classification.get("rules") or []
        if rules:
            event["yara_rule_id"] = rules[0]
            event["matched_rule_ids"] = ",".join(rules)
    if result == "encrypted":
        event["event_type"] = "file_protection"
        event["protect_status"] = "encrypted"
        event["action_code"] = "ENCRYPTED"
    return event


def event_leaks(event, forbidden):
    blob = json.dumps(event, ensure_ascii=True)
    return [item for item in forbidden if item and item in blob]


def usbguard_rules(mode):
    if mode == "block":
        return list(USBGUARD_BLOCK_RULES)
    if mode == "audit":
        return list(USBGUARD_AUDIT_RULES)
    return []


class UsbGuardController:
    """Apply and roll back USBGuard mass-storage policy. USBGuard does not read files."""

    def __init__(self, binary="usbguard", runner=None):
        self.binary = binary
        self.runner = runner or self._run
        self.previous = None
        self.applied = None

    def _run(self, arguments):
        return subprocess.run(
            [self.binary, *arguments], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)

    def available(self):
        try:
            done = self.runner(["list-rules"])
        except OSError:
            return False
        return done.returncode == 0

    def snapshot(self):
        done = self.runner(["list-rules"])
        if done.returncode:
            return None
        return done.stdout

    def apply(self, mode):
        if mode == "off":
            return self.rollback()
        rules = usbguard_rules(mode)
        if self.previous is None:
            self.previous = self.snapshot()
        # Replace the live set with the channel rules. Rollback restores the snapshot.
        current = self.snapshot() or ""
        for line in current.splitlines():
            rule_id = line.split(":", 1)[0].strip()
            if rule_id.isdigit():
                self.runner(["remove-rule", rule_id])
        for rule in rules:
            done = self.runner(["append-rule", rule])
            if done.returncode:
                return False
        self.applied = mode
        return True

    def rollback(self):
        if self.previous is None:
            self.applied = "off"
            return True
        current = self.snapshot() or ""
        for line in current.splitlines():
            rule_id = line.split(":", 1)[0].strip()
            if rule_id.isdigit():
                self.runner(["remove-rule", rule_id])
        for line in self.previous.splitlines():
            rule = line.split(":", 1)[-1].strip()
            if rule:
                self.runner(["append-rule", rule])
        self.applied = "off"
        self.previous = None
        return True


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_event(path, event):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=True) + "\n")


def under_prefix(path, prefixes):
    text = os.path.abspath(path)
    for prefix in prefixes:
        root = os.path.abspath(prefix)
        if text == root or text.startswith(root.rstrip("/") + "/"):
            return True
    return False


class ClassifierCache:
    def __init__(self):
        self.by_inode = {}

    def put(self, classification):
        if classification:
            self.by_inode[(classification["dev"], classification["ino"])] = classification

    def get(self, dev, ino):
        return self.by_inode.get((dev, ino))


class LinuxPrewrite:
    def __init__(self, config):
        self.config_path = Path(config) if not isinstance(config, dict) else None
        self.config = dict(config) if isinstance(config, dict) else load_json(config, {})
        self.cache = ClassifierCache()
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fan = -1
        self.marked_files = set()
        self.marked_fs = set()
        self.removable = set()
        self.stopping = threading.Event()
        self.usb = UsbGuardController(self.config.get("usbguardPath") or "usbguard")
        self.self_pid = os.getpid()
        self._config_mtime = 0
        self._listener = None
        self._ready = threading.Event()
        self._swept = set()
        self._closed = queue.Queue()

    @property
    def mode(self):
        mode = str(self.config.get("mode") or "audit")
        return mode if mode in MODES else "audit"

    def events_path(self):
        return self.config.get("eventsPath") or "events.jsonl"

    def emit(self, event):
        write_event(self.events_path(), event)

    def reload_if_needed(self):
        if not self.config_path:
            return
        try:
            mtime = self.config_path.stat().st_mtime
        except OSError:
            return
        if mtime != self._config_mtime:
            self.config = load_json(self.config_path, self.config)
            self._config_mtime = mtime
            self.apply_usbguard()

    def enabled_rules(self):
        return self.config.get("enabledRuleIds") or list(DEFAULT_RULES)

    def classify(self, path):
        info = classify_path(
            path, self.enabled_rules(),
            self.config.get("yrPath"), self.config.get("rulesPath"))
        self.cache.put(info)
        return info

    def classify_inode(self, path, dev, ino):
        cached = self.cache.get(dev, ino)
        if cached:
            return cached
        return self.classify(path)

    def exceptions(self):
        path = self.config.get("exceptionsPath")
        if not path:
            return self.config.get("exceptions") or []
        data = load_json(path, [])
        return data if isinstance(data, list) else data.get("exceptions") or []

    def egress_prefixes(self):
        prefixes = list(self.removable)
        prefixes.extend(self.config.get("egressRoots") or [])
        prefixes.extend(self.config.get("removableMounts") or [])
        return prefixes

    def channel_for(self, path):
        if under_prefix(path, list(self.removable) + list(self.config.get("removableMounts") or [])):
            return "removable"
        if under_prefix(path, self.config.get("egressRoots") or []):
            return "egress"
        if any(str(path).startswith(prefix) for prefix in REMOVABLE_PREFIXES):
            return "removable"
        return None

    def watch_prefixes(self):
        return list(self.config.get("watchRoots") or [])

    def refresh_mounts(self):
        found = set(self.config.get("removableMounts") or [])
        try:
            text = Path("/proc/1/mounts").read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        for line in text.splitlines():
            fields = line.split(" ")
            if len(fields) < 2:
                continue
            target = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[1])
            if target.startswith(REMOVABLE_PREFIXES):
                found.add(target)
        self.removable = found
        return found

    def scan_watch_roots(self):
        for root in self.watch_prefixes():
            root_path = Path(root)
            if not root_path.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
                dirnames[:] = [name for name in dirnames if not Path(dirpath, name).is_symlink()]
                self.mark_file(dirpath)
                for name in filenames:
                    path = Path(dirpath, name)
                    if path.is_symlink():
                        continue
                    self.classify(path)
                    self.mark_file(path)

    def scan_egress_trees(self):
        for root in self.config.get("egressRoots") or []:
            root_path = Path(root)
            if not root_path.exists():
                continue
            if root_path.is_dir():
                for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
                    dirnames[:] = [name for name in dirnames if not Path(dirpath, name).is_symlink()]
                    self.mark_file(dirpath)
                    for name in filenames:
                        self.mark_file(Path(dirpath, name))
            else:
                self.mark_file(root_path)

    def permission_available(self):
        fd = self.libc.fanotify_init(
            FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_CONTENT | FAN_UNLIMITED_QUEUE,
            os.O_RDONLY | os.O_CLOEXEC)
        if fd < 0:
            return False
        os.close(fd)
        return True

    def open_fanotify(self):
        self.fan = self.libc.fanotify_init(
            FAN_CLOEXEC | FAN_NONBLOCK | FAN_CLASS_CONTENT | FAN_UNLIMITED_QUEUE,
            os.O_RDONLY | os.O_CLOEXEC)
        if self.fan < 0:
            raise OSError(ctypes.get_errno(), "fanotify_init permission group")

    def mark_file(self, path):
        if self.fan < 0:
            return False
        encoded = os.fsencode(str(path))
        ok = self.libc.fanotify_mark(
            self.fan, FAN_MARK_ADD, ctypes.c_uint64(PERM_MASK), -100, encoded) == 0
        if ok:
            self.marked_files.add(str(path))
        return ok

    def mark_filesystem(self, mount, perm=True):
        if self.fan < 0 or not os.path.ismount(mount):
            return False
        mask = FAN_CLOSE_WRITE | (PERM_MASK if perm else 0)
        ok = self.libc.fanotify_mark(
            self.fan, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, ctypes.c_uint64(mask),
            -100, os.fsencode(mount)) == 0
        if ok:
            self.marked_fs.add(mount)
        return ok

    def respond(self, descriptor, allow):
        os.write(self.fan, FAN_RESPONSE.pack(descriptor, FAN_ALLOW if allow else FAN_DENY))

    def fd_path(self, descriptor):
        try:
            return os.readlink(f"/proc/self/fd/{descriptor}")
        except OSError:
            return ""

    def process_files(self, pid):
        found = []
        try:
            names = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            return found
        for name in names:
            link = f"/proc/{pid}/fd/{name}"
            try:
                target = os.readlink(link)
                info = os.stat(link)
            except OSError:
                continue
            found.append((target, info))
        try:
            cwd = os.readlink(f"/proc/{pid}/cwd")
            found.append((cwd, os.stat(f"/proc/{pid}/cwd")))
        except OSError:
            pass
        return found

    def classified_source_held(self, pid):
        # Cache only: opening a marked file on this thread would deadlock the permission reply.
        deadline = time.monotonic() + RESPONSE_BUDGET_SECONDS
        for _target, info in self.process_files(pid):
            if time.monotonic() > deadline:
                break
            if not stat.S_ISREG(info.st_mode):
                continue
            cached = self.cache.get(info.st_dev, info.st_ino)
            if cached and cached.get("classified"):
                return cached
        return None

    def egress_held(self, pid):
        for target, _info in self.process_files(pid):
            channel = self.channel_for(target)
            if channel:
                return channel, target
        return None, None

    def apply_usbguard(self):
        usb_mode = self.config.get("usbGuard")
        if usb_mode is None:
            usb_mode = "off" if self.mode == "off" else self.mode
        if usb_mode == "off" or self.mode == "off":
            self.usb.rollback()
            return
        if not self.usb.available():
            self.emit({
                "integration": "b89_ferrispector",
                "event_type": "usb_policy_error",
                "endpoint": platform.node(),
                "error_code": "USBGUARD_UNAVAILABLE",
                "observed_at": utc_now(),
            })
            return
        self.usb.apply(usb_mode if usb_mode in MODES else "audit")

    def handle_permission(self, mask, descriptor, pid):
        path = self.fd_path(descriptor)
        if pid == self.self_pid or self.mode == "off":
            return True, None, None, None
        channel = self.channel_for(path)
        classification = None
        hook_can_deny = True
        try:
            info = os.fstat(descriptor)
        except OSError:
            return True, None, None, None

        if channel:
            # Destination open or access. Content is not on this inode yet for a new copy.
            held = self.classified_source_held(pid)
            if held:
                classification = held
            elif info.st_size > 0:
                classification = self.cache.get(info.st_dev, info.st_ino)
                if classification is None:
                    hook_can_deny = False
            else:
                # Empty destination and no classified source fd: cannot deny by content.
                hook_can_deny = False
        elif under_prefix(path, self.watch_prefixes()) or self.cache.get(info.st_dev, info.st_ino):
            classification = self.cache.get(info.st_dev, info.st_ino)
            held_channel, _held_path = self.egress_held(pid)
            if held_channel:
                channel = held_channel
            else:
                # Opening a classified file with no egress descriptor is a local read.
                return True, None, None, None
        else:
            return True, None, None, None

        if not classification or not classification.get("classified"):
            return True, None, None, None
        channel = channel or "removable"
        allowed_exception = exception_allows(
            self.exceptions(), classification["sha256"], channel)
        allow, result = decide(self.mode, True, allowed_exception, hook_can_deny)
        return allow, result, classification, channel

    def handle_close_write(self, descriptor):
        path = self.fd_path(descriptor)
        channel = self.channel_for(path)
        if not channel or self.mode == "off":
            return
        classification = classify_fd(descriptor, path, self.enabled_rules())
        self.cache.put(classification)
        if not classification or not classification.get("classified"):
            return
        if exception_allows(self.exceptions(), classification["sha256"], channel):
            self.emit(event_payload("allowed_by_exception", classification, channel,
                                    policy_sha256=self.config.get("policySha256", "")))
            return
        if self.mode == "audit":
            self.emit(event_payload("detected", classification, channel,
                                    policy_sha256=self.config.get("policySha256", "")))
        # Fallback: if the destination still holds the classified bytes, encrypt.
        if self.config.get("encryptFallback", True) and self.config.get("recipient"):
            self.encrypt_fallback(path, classification, channel)

    def drain_closed(self):
        while True:
            try:
                path, classification = self._closed.get_nowait()
            except queue.Empty:
                return
            channel = self.channel_for(path)
            if not channel or self.mode == "off":
                continue
            if not classification or not classification.get("classified"):
                continue
            if exception_allows(self.exceptions(), classification["sha256"], channel):
                self.emit(event_payload("allowed_by_exception", classification, channel,
                                        policy_sha256=self.config.get("policySha256", "")))
                continue
            if self.mode == "audit":
                self.emit(event_payload("detected", classification, channel,
                                        policy_sha256=self.config.get("policySha256", "")))
            if self.config.get("encryptFallback", True) and self.config.get("recipient"):
                self.encrypt_fallback(path, classification, channel)

    def sweep_egress(self):
        """Egress folders often sit on the root filesystem, which must not take a permission mark.

        New files there are reviewed after the write. Deny still happens on the classified
        source (OPEN_PERM / ACCESS_PERM) when the process already holds the destination.
        """
        if self.mode == "off":
            return
        for root in self.config.get("egressRoots") or []:
            root_path = Path(root)
            if not root_path.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
                dirnames[:] = [name for name in dirnames if not Path(dirpath, name).is_symlink()]
                for name in filenames:
                    path = Path(dirpath, name)
                    if path.name.endswith(".rabbit") or path.is_symlink():
                        continue
                    classification = self.classify(path)
                    self.mark_file(path)
                    if not classification or not classification.get("classified"):
                        continue
                    key = (classification["sha256"], classification["ino"])
                    if key in self._swept:
                        continue
                    self._swept.add(key)
                    if exception_allows(self.exceptions(), classification["sha256"], "egress"):
                        continue
                    if self.mode == "audit":
                        self.emit(event_payload(
                            "detected", classification, "egress",
                            policy_sha256=self.config.get("policySha256", "")))
                    if self.config.get("encryptFallback", True) and self.config.get("recipient"):
                        self.encrypt_fallback(path, classification, "egress")

    def encrypt_fallback(self, path, classification, channel):
        protect = self.config.get("protectPath")
        recipient = self.config.get("recipient")
        if not protect or not Path(protect).is_file():
            self.emit(event_payload("detected", classification, channel,
                                    policy_sha256=self.config.get("policySha256", "")))
            return
        arguments = [str(protect), "protect", "--recipient", recipient,
                     "--expect-sha256", classification["sha256"], "--in", str(path)]
        if channel == "removable":
            arguments.append("--wipe")
        result = subprocess.run(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, check=False)
        status = "failed"
        try:
            answer = json.loads(result.stdout.strip().splitlines()[-1])
            status = answer.get("status") or status
        except (ValueError, IndexError):
            answer = {}
        if status == "encrypted" or answer.get("status") == "ok":
            payload = event_payload("encrypted", classification, channel,
                                    policy_sha256=self.config.get("policySha256", ""))
            payload["protected_sha256"] = answer.get("protected_sha256", "")
            self.emit(payload)
        else:
            self.emit({
                **event_payload("detected", classification, channel,
                                policy_sha256=self.config.get("policySha256", "")),
                "event_type": "file_protection",
                "protect_status": "failed",
                "action_code": answer.get("code", "PROTECT_TOOL_FAILED"),
            })

    def read_events(self):
        try:
            data = os.read(self.fan, 8192)
        except BlockingIOError:
            return
        offset = 0
        while offset + FAN_EVENT.size <= len(data):
            length, _ver, _res, _meta, mask, descriptor, pid = FAN_EVENT.unpack_from(data, offset)
            offset += length
            if descriptor < 0:
                continue
            try:
                if mask & (FAN_OPEN_PERM | FAN_ACCESS_PERM):
                    allow, result, classification, channel = self.handle_permission(
                        mask, descriptor, pid)
                    self.respond(descriptor, allow)
                    if result:
                        self.emit(event_payload(
                            result, classification, channel or "removable",
                            policy_sha256=self.config.get("policySha256", "")))
                elif mask & FAN_CLOSE_WRITE:
                    # Classify from this fd, then hand encryption to the main thread so
                    # the listener never opens a marked file and deadlocks itself.
                    path = self.fd_path(descriptor)
                    classification = classify_fd(descriptor, path, self.enabled_rules())
                    self.cache.put(classification)
                    self._closed.put((path, classification))
            finally:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _listen(self):
        poller = select.poll()
        poller.register(self.fan, select.POLLIN)
        self._ready.set()
        while not self.stopping.is_set() and self.fan >= 0:
            ready = dict(poller.poll(200))
            if self.fan in ready:
                self.read_events()

    def start(self):
        self.reload_if_needed()
        if self.mode == "off":
            self.apply_usbguard()
            return
        # Classify before marking so the scan does not generate permission events.
        self.refresh_mounts()
        self.scan_watch_roots()
        self.open_fanotify()
        self._listener = threading.Thread(target=self._listen, name="linux-prewrite", daemon=True)
        self._listener.start()
        self._ready.wait(2)
        self.scan_watch_roots()
        self.scan_egress_trees()
        for mount in self.removable:
            self.mark_filesystem(mount, perm=True)
        self.apply_usbguard()

    def run(self):
        self.start()
        if self.fan < 0:
            while not self.stopping.is_set():
                self.reload_if_needed()
                time.sleep(0.5)
            return
        last_refresh = 0
        try:
            while not self.stopping.is_set():
                self.reload_if_needed()
                if self.mode == "off":
                    # Rollback: stop answering permission events so copies proceed.
                    break
                now = time.monotonic()
                if now - last_refresh > 1:
                    previous = set(self.removable)
                    self.refresh_mounts()
                    for mount in self.removable - previous:
                        self.mark_filesystem(mount, perm=True)
                    self.scan_watch_roots()
                    self.sweep_egress()
                    last_refresh = now
                self.drain_closed()
                time.sleep(0.2)
        finally:
            self.close()

    def close(self):
        self.stopping.set()
        if self._listener:
            self._listener.join(timeout=2)
            self._listener = None
        if self.fan >= 0:
            try:
                os.close(self.fan)
            except OSError:
                pass
            self.fan = -1
        self.usb.rollback()


def main(argv=None):
    parser = argparse.ArgumentParser(description="RabbitDLP Linux pre-write hook")
    parser.add_argument("command", choices=("run", "probe", "decide"))
    parser.add_argument("--config", help="JSON config path")
    parser.add_argument("--mode", default="audit")
    parser.add_argument("--classified", action="store_true")
    parser.add_argument("--exception", action="store_true")
    parser.add_argument("--hook-can-deny", action="store_true", default=True)
    args = parser.parse_args(argv)
    if args.command == "probe":
        hook = LinuxPrewrite({"mode": "audit"})
        print(json.dumps({
            "permission": hook.permission_available(),
            "usbguard": UsbGuardController().available(),
            "kernel": platform.release(),
        }))
        return 0
    if args.command == "decide":
        allow, result = decide(args.mode, args.classified, args.exception, args.hook_can_deny)
        print(json.dumps({"allow": allow, "result": result}))
        return 0
    if not args.config:
        parser.error("run needs --config")
    LinuxPrewrite(args.config).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
