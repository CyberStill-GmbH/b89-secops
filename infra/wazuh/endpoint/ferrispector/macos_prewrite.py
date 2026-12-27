#!/usr/bin/env python3
"""Canal macOS previo a la escritura: Endpoint Security para USB y carpetas de salida.

Componente aparte de ferrispector.py. Endpoint Security puede denegar AUTH_OPEN,
AUTH_CREATE, AUTH_COPYFILE, AUTH_CLONE, AUTH_RENAME y AUTH_TRUNCATE antes de que
el destino reciba bytes. No entrega el búfer que el proceso va a escribir: la
clasificación usa el archivo origen que ya existe (ADR 0020).

Sin el entitlement com.apple.developer.endpoint-security.client, es_new_client
falla y este proceso no puede denegar. El respaldo es cifrar al salir. El modo
por defecto es auditoría. Los eventos nunca llevan ruta ni contenido.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

MODES = ("audit", "block", "off")
RESULTS = ("detected", "blocked", "allowed_by_exception", "encrypted")
AUTH_EVENTS = (
    "AUTH_OPEN", "AUTH_CREATE", "AUTH_COPYFILE", "AUTH_CLONE",
    "AUTH_RENAME", "AUTH_TRUNCATE",
)
DETECT_ONLY_RULE = "B89_SECRET_SHORT_PASSWORD"
DEFAULT_RULES = (
    "B89_CRED_PRIVATE_KEY_PEM", "B89_CRED_GITHUB_TOKEN", "B89_CRED_SLACK_TOKEN",
    "B89_CRED_GOOGLE_API_KEY", "B89_CRED_AZURE_STORAGE_KEY", "B89_CRED_OPENAI_API_KEY",
)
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
BOOT_VOLUME_NAMES = {"", "Macintosh HD", "Macintosh HD - Data"}
ES_CLIENT_NAME = "rabbitdlp-es-client"
EVENT_TYPE = "macos_channel_control"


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
    return [rule for rule in builtin_rule_ids(data) if rule in enabled]


def classify_path(path, enabled=None, yr_path=None, rules_path=None):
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
    """Una concesión vigente cubre hash y canal. No se consulta ninguna ruta."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    for item in exceptions or ():
        if not isinstance(item, dict):
            continue
        if item.get("file_sha256") != file_hash:
            continue
        granted = item.get("channel") or "any"
        aliases = {
            "macos_usb": {"macos_usb", "removable", "usb"},
            "macos_egress": {"macos_egress", "egress"},
        }
        accepted = aliases.get(channel, {channel}) | {"any"}
        if granted not in accepted:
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
    """Decisión pura. Devuelve (allow, prevention_result o None).

    El cifrado es un respaldo posterior, no una respuesta AUTH.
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
    """Evento redactado. Quien llama no debe añadir ruta, nombre ni contenido."""
    event = {
        "integration": "b89_ferrispector",
        "event_type": EVENT_TYPE,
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
    return event


def event_leaks(event, forbidden):
    blob = json.dumps(event, ensure_ascii=True)
    return [item for item in forbidden if item and item in blob]


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def write_event(path, event):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with open(path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=True) + "\n")


def under_prefix(path, prefixes):
    """Compara prefijos con el separador del sistema. Un corte solo por '/'
    deja USB y carpetas de salida sin canal en Windows, y el simulador no
    deniega ni cifra."""
    def normalized(value):
        text = os.path.normcase(os.path.abspath(value))
        if os.altsep:
            text = text.replace(os.altsep, os.sep)
        trimmed = text.rstrip(os.sep)
        return trimmed or text

    text = normalized(path)
    for prefix in prefixes:
        root = normalized(prefix)
        if text == root or text.startswith(root + os.sep):
            return True
    return False


def default_removable_mounts(volumes_root="/Volumes"):
    root = Path(volumes_root)
    if not root.is_dir():
        return []
    found = []
    for child in root.iterdir():
        if child.name in BOOT_VOLUME_NAMES or child.is_symlink():
            continue
        if child.is_dir():
            found.append(str(child))
    return found


def probe_endpoint_security(client_path=None):
    """Estado del cliente ES. En este runner suele ser PLATFORM_NOT_DARWIN."""
    if sys.platform != "darwin":
        return {"available": False, "code": "PLATFORM_NOT_DARWIN", "hook_can_deny": False}
    library = Path("/usr/lib/libEndpointSecurity.dylib")
    if not library.exists() and not Path("/System/Library/Frameworks/EndpointSecurity.framework").exists():
        return {"available": False, "code": "ES_LIBRARY_MISSING", "hook_can_deny": False}
    binary = Path(client_path) if client_path else None
    if binary is None or not binary.is_file():
        return {"available": False, "code": "ES_CLIENT_MISSING", "hook_can_deny": False}
    try:
        done = subprocess.run(
            [str(binary), "probe"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return {"available": False, "code": "ES_PROBE_FAILED", "hook_can_deny": False}
    line = (done.stdout or "").strip().splitlines()
    payload = {}
    if line:
        try:
            payload = json.loads(line[-1])
        except ValueError:
            payload = {}
    code = payload.get("code") or ("ES_OK" if done.returncode == 0 else "ES_NOT_ENTITLED")
    available = bool(payload.get("available")) and done.returncode == 0
    return {"available": available, "code": code, "hook_can_deny": available}


class MacPrewrite:
    def __init__(self, config):
        self.config_path = Path(config) if not isinstance(config, dict) else None
        self.config = dict(config) if isinstance(config, dict) else load_json(config, {})
        self.pid_sources = {}
        self._config_mtime = 0

    @property
    def mode(self):
        mode = str(self.config.get("mode") or "audit")
        return mode if mode in MODES else "audit"

    def events_path(self):
        return self.config.get("eventsPath") or "events.jsonl"

    def emit(self, event):
        write_event(self.events_path(), event)

    def enabled_rules(self):
        return self.config.get("enabledRuleIds") or list(DEFAULT_RULES)

    def classify(self, path):
        return classify_path(
            path, self.enabled_rules(),
            self.config.get("yrPath"), self.config.get("rulesPath"))

    def exceptions(self):
        path = self.config.get("exceptionsPath")
        if not path:
            return self.config.get("exceptions") or []
        data = load_json(path, [])
        return data if isinstance(data, list) else data.get("exceptions") or []

    def removable_mounts(self):
        configured = list(self.config.get("removableMounts") or [])
        if configured:
            return configured
        if self.config.get("discoverVolumes"):
            return default_removable_mounts(self.config.get("volumesRoot") or "/Volumes")
        return []

    def egress_roots(self):
        return list(self.config.get("egressRoots") or [])

    def watch_roots(self):
        return list(self.config.get("watchRoots") or [])

    def channel_for(self, path):
        if not path:
            return None
        if under_prefix(path, self.removable_mounts()):
            return "macos_usb"
        if under_prefix(path, self.egress_roots()):
            return "macos_egress"
        return None

    def hook_can_deny(self):
        if "esAvailable" in self.config:
            return bool(self.config.get("esAvailable"))
        probe = probe_endpoint_security(self.config.get("esClientPath"))
        return bool(probe.get("hook_can_deny"))

    def encrypt_fallback_enabled(self):
        return bool(self.config.get("encryptFallback", True))

    def protect_tool(self):
        configured = self.config.get("protectPath")
        if configured:
            return Path(configured)
        return Path(__file__).resolve().parent / "bin" / "rabbitdlp-protect"

    def recipient(self):
        return str(self.config.get("recipient") or "")

    def remember_source(self, pid, classification):
        if pid is None or not classification:
            return
        self.pid_sources[int(pid)] = classification

    def source_for_pid(self, pid):
        if pid is None:
            return None
        return self.pid_sources.get(int(pid))

    def handle_auth(self, event):
        """Atiende un evento AUTH modelado. No escribe rutas en el evento SIEM."""
        kind = str(event.get("type") or "")
        if kind not in AUTH_EVENTS:
            return True, None
        source = event.get("source") or ""
        dest = event.get("dest") or event.get("path") or ""
        pid = event.get("pid")
        classification = None
        if source and Path(source).is_file():
            classification = self.classify(source)
            if classification and classification.get("classified"):
                self.remember_source(pid, classification)
        if classification is None and dest and Path(dest).is_file():
            classification = self.classify(dest)
        if classification is None:
            classification = self.source_for_pid(pid)
        channel = self.channel_for(dest) or self.channel_for(source)
        if kind == "AUTH_OPEN" and source and under_prefix(source, self.watch_roots()):
            opened = classification or self.classify(source)
            if opened and opened.get("classified"):
                self.remember_source(pid, opened)
            # Abrir el origen no es todavía una salida.
            if not channel:
                return True, None
        if not channel:
            return True, None
        classified = bool(classification and classification.get("classified"))
        allowed_exception = bool(
            classified and exception_allows(
                self.exceptions(), classification.get("sha256"), channel))
        allow, result = decide(
            self.mode, classified, exception=allowed_exception,
            hook_can_deny=self.hook_can_deny())
        if result:
            self.emit(event_payload(
                result, classification, channel,
                endpoint=self.config.get("endpoint"),
                policy_sha256=self.config.get("policySha256") or ""))
        return allow, result

    def apply_copy(self, source, dest, pid=None):
        """Simula AUTH_COPYFILE y, si se permite, copia. En bloqueo denegado el destino no recibe bytes."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        allow, result = self.handle_auth({
            "type": "AUTH_COPYFILE",
            "source": str(source),
            "dest": str(dest),
            "pid": pid if pid is not None else os.getpid(),
        })
        if not allow:
            if dest.exists():
                dest.unlink()
            return False, result
        shutil.copy2(source, dest)
        if result == "detected" and self.mode == "block" and not self.hook_can_deny():
            encrypted = self.encrypt_destination(dest)
            if encrypted:
                classification = self.classify(source) or self.classify(dest)
                channel = self.channel_for(str(dest)) or "macos_usb"
                self.emit(event_payload(
                    "encrypted", classification, channel,
                    endpoint=self.config.get("endpoint"),
                    policy_sha256=self.config.get("policySha256") or ""))
                return True, "encrypted"
        return True, result

    def apply_create(self, dest, content, pid=None, source=None):
        """Simula AUTH_CREATE + escritura (Guardar como)."""
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        allow, result = self.handle_auth({
            "type": "AUTH_CREATE",
            "source": str(source) if source else "",
            "dest": str(dest),
            "pid": pid if pid is not None else os.getpid(),
        })
        if not allow:
            if dest.exists():
                dest.unlink()
            return False, result
        dest.write_bytes(content if isinstance(content, bytes) else str(content).encode())
        if result == "detected" and self.mode == "block" and not self.hook_can_deny():
            encrypted = self.encrypt_destination(dest)
            if encrypted:
                classification = self.classify(dest) if dest.exists() else None
                if classification is None and source:
                    classification = self.classify(source)
                channel = self.channel_for(str(dest)) or "macos_egress"
                self.emit(event_payload(
                    "encrypted", classification, channel,
                    endpoint=self.config.get("endpoint"),
                    policy_sha256=self.config.get("policySha256") or ""))
                return True, "encrypted"
        return True, result

    def encrypt_destination(self, path):
        path = Path(path)
        if not path.is_file() or not self.encrypt_fallback_enabled():
            return False
        tool = self.protect_tool()
        recipient = self.recipient()
        if tool.is_file() and recipient.startswith("age1"):
            digest = sha256_path(path)
            done = subprocess.run(
                [str(tool), "protect", "--recipient", recipient,
                 "--expect-sha256", digest, "--wipe", "--in", str(path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, check=False)
            return done.returncode == 0 and not path.exists()
        # Sin el helper no se finge un contenedor age: se sustituye el claro por un
        # marcador local de prueba solo cuando el llamador lo pide.
        if self.config.get("testEncryptMarker"):
            marker = path.with_name(path.name + ".rabbit")
            marker.write_bytes(b"RABBITDLP-ENCRYPTED-FALLBACK")
            path.unlink()
            return True
        return False

    def scan_fallback(self):
        """Sin ES no hay AUTH. Recorre destinos ya escritos y cifra el claro sensible."""
        if self.mode == "off" or self.hook_can_deny():
            return []
        seen = []
        roots = [(root, "macos_usb") for root in self.removable_mounts()]
        roots.extend((root, "macos_egress") for root in self.egress_roots())
        for root, channel in roots:
            base = Path(root)
            if not base.is_dir():
                continue
            for path in base.rglob("*"):
                if not path.is_file() or path.name.endswith(".rabbit"):
                    continue
                classification = self.classify(path)
                if not classification or not classification.get("classified"):
                    continue
                if exception_allows(self.exceptions(), classification.get("sha256"), channel):
                    self.emit(event_payload(
                        "allowed_by_exception", classification, channel,
                        endpoint=self.config.get("endpoint")))
                    seen.append("allowed_by_exception")
                    continue
                if self.mode == "audit":
                    self.emit(event_payload(
                        "detected", classification, channel,
                        endpoint=self.config.get("endpoint")))
                    seen.append("detected")
                    continue
                if self.mode == "block" and self.encrypt_destination(path):
                    self.emit(event_payload(
                        "detected", classification, channel,
                        endpoint=self.config.get("endpoint")))
                    self.emit(event_payload(
                        "encrypted", classification, channel,
                        endpoint=self.config.get("endpoint")))
                    seen.append("encrypted")
        return seen


def state_paths(config):
    data = Path(config.get("stateDir") or Path(config.get("eventsPath") or ".").parent)
    return data / "macos-prewrite-state.json"


def set_mode(config_path, mode):
    if mode not in MODES:
        raise ValueError("mode must be audit, block, or off")
    config = load_json(config_path, {})
    previous = config.get("mode") or "audit"
    state_file = state_paths(config)
    state = load_json(state_file, {})
    state["previous_mode"] = previous
    state["mode"] = mode
    state["changed_at"] = utc_now()
    write_json(state_file, state)
    config["mode"] = mode
    write_json(config_path, config)
    return previous, mode


def rollback(config_path):
    """Vuelve al modo anterior. Si no hay historial, vuelve a auditoría."""
    config = load_json(config_path, {})
    state_file = state_paths(config)
    state = load_json(state_file, {})
    target = state.get("previous_mode") or "audit"
    if target not in MODES:
        target = "audit"
    current = config.get("mode") or "audit"
    config["mode"] = target
    write_json(config_path, config)
    state["previous_mode"] = current
    state["mode"] = target
    state["rolled_back_at"] = utc_now()
    write_json(state_file, state)
    return current, target


def status_payload(config):
    probe = probe_endpoint_security(config.get("esClientPath"))
    return {
        "mode": config.get("mode") or "audit",
        "endpoint_security": probe,
        "hook_can_deny": bool(config["esAvailable"]) if "esAvailable" in config else probe["hook_can_deny"],
        "encrypt_fallback": bool(config.get("encryptFallback", True)),
        "default_mode": "audit",
    }


def run_loop(config_path):
    controller = MacPrewrite(config_path)
    probe = probe_endpoint_security(controller.config.get("esClientPath"))
    # Sin cliente ES el proceso no finge un deny: observa destinos y cifra si el modo es block.
    while True:
        controller.config = load_json(config_path, controller.config)
        if controller.mode != "off" and not controller.hook_can_deny():
            controller.scan_fallback()
        time.sleep(float(controller.config.get("pollSeconds") or 2))
        if probe.get("available"):
            # El cliente C vive en un proceso aparte; este bucle no abre es_new_client.
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="RabbitDLP macOS pre-write channel")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--config", required=True)
    status = sub.add_parser("status")
    status.add_argument("--config", required=True)
    mode = sub.add_parser("set-mode")
    mode.add_argument("--config", required=True)
    mode.add_argument("--mode", required=True, choices=MODES)
    back = sub.add_parser("rollback")
    back.add_argument("--config", required=True)
    copy = sub.add_parser("simulate-copy")
    copy.add_argument("--config", required=True)
    copy.add_argument("--source", required=True)
    copy.add_argument("--dest", required=True)
    probe = sub.add_parser("probe")
    probe.add_argument("--client", default="")
    args = parser.parse_args(argv)
    if args.command == "probe":
        print(json.dumps(probe_endpoint_security(args.client or None), separators=(",", ":")))
        return 0
    if args.command == "status":
        print(json.dumps(status_payload(load_json(args.config, {})), separators=(",", ":")))
        return 0
    if args.command == "set-mode":
        previous, current = set_mode(args.config, args.mode)
        print(json.dumps({"previous": previous, "mode": current}, separators=(",", ":")))
        return 0
    if args.command == "rollback":
        previous, current = rollback(args.config)
        print(json.dumps({"previous": previous, "mode": current}, separators=(",", ":")))
        return 0
    if args.command == "simulate-copy":
        controller = MacPrewrite(args.config)
        allow, result = controller.apply_copy(args.source, args.dest)
        print(json.dumps({"allow": allow, "result": result}, separators=(",", ":")))
        return 0 if allow else 1
    if args.command == "run":
        run_loop(args.config)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
