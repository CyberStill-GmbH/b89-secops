#!/usr/bin/env python3
"""Ayudante de sesión de usuario para copias hacia recursos SMB.

El agente SYSTEM no ve las unidades de red mapeadas por cada usuario. Este
proceso corre en la sesión interactiva, enumera destinos CIFS/SMB y UNC, y
clasifica el archivo de origen antes de escribir. El modo por defecto es
``audit``. ``block`` niega la transferencia y el destino queda sin bytes.
``off`` y el rollback restauran el modo anterior.

Las pantallas de archivo en el servidor quedan como opción posterior: no
cubren todos los sitios y el endpoint ya clasifica. Los eventos no llevan
rutas, nombres ni contenido.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

SCHEMA = "b89.rabbitdlp.smb-channel/1"
INTEGRATION = "b89_ferrispector"
CHANNEL = "smb"
DEFAULT_MODE = "audit"
MODES = ("audit", "block", "off")
DISPOSITIONS = ("detected", "blocked", "allowed_by_exception", "encrypted")
MAX_CLASSIFY_BYTES = 8 * 1024 * 1024
SMB_FS_TYPES = frozenset({"cifs", "smb3", "smb2", "smbfs"})
DRIVE_REMOTE = 4

# Mismas seis familias de credenciales que starter-credentials.yar.
CREDENTIAL_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("B89_CRED_PRIVATE_KEY_PEM", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("B89_CRED_GITHUB_TOKEN", re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    ("B89_CRED_SLACK_TOKEN", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,150}")),
    ("B89_CRED_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("B89_CRED_AZURE_STORAGE_KEY", re.compile(rb"AccountKey=[A-Za-z0-9+/=]{40,128}", re.IGNORECASE)),
    ("B89_CRED_OPENAI_API_KEY", re.compile(rb"sk-proj-[A-Za-z0-9_-]{20,256}|sk-[A-Za-z0-9]{32,256}")),
)

FORBIDDEN_EVENT_KEYS = {
    "path", "file_path", "file_name", "filename", "content", "unc",
    "share", "mapped_drive", "original_path", "matched", "secret",
}

HERE = Path(__file__).resolve().parent
DEFAULT_POLICY_PATH = HERE / "smb-channel.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_policy() -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "mode": DEFAULT_MODE,
        "previousMode": None,
        "channel": CHANNEL,
        "protectOnAllow": False,
        "simulatedDestinations": [],
        "exceptions": [],
        "protectPath": "",
        "recipient": "",
    }


def normalize_exception(item: Mapping[str, Any]) -> dict[str, Any]:
    digest = str(item.get("file_sha256") or "").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("SMB_EXCEPTION_HASH_INVALID")
    channel = str(item.get("channel") or CHANNEL)
    if channel != CHANNEL:
        raise ValueError("SMB_EXCEPTION_CHANNEL_INVALID")
    expires = str(item.get("expires_at") or "")
    if not expires:
        raise ValueError("SMB_EXCEPTION_EXPIRY_INVALID")
    rule_id = item.get("rule_id")
    return {
        "file_sha256": digest,
        "channel": channel,
        "expires_at": expires,
        "rule_id": str(rule_id) if rule_id else None,
    }


def normalize_policy(data: Mapping[str, Any]) -> dict[str, Any]:
    policy = default_policy()
    mode = str(data.get("mode") or DEFAULT_MODE)
    if mode not in MODES:
        raise ValueError("SMB_MODE_INVALID")
    previous = data.get("previousMode")
    if previous is not None and previous not in MODES:
        raise ValueError("SMB_MODE_INVALID")
    destinations = data.get("simulatedDestinations") or []
    if not isinstance(destinations, list):
        raise ValueError("SMB_DESTINATIONS_INVALID")
    exceptions = data.get("exceptions") or []
    if not isinstance(exceptions, list):
        raise ValueError("SMB_EXCEPTIONS_INVALID")
    policy["mode"] = mode
    policy["previousMode"] = previous
    policy["protectOnAllow"] = bool(data.get("protectOnAllow"))
    policy["simulatedDestinations"] = [str(item) for item in destinations]
    policy["exceptions"] = [normalize_exception(item) for item in exceptions]
    policy["protectPath"] = str(data.get("protectPath") or "")
    policy["recipient"] = str(data.get("recipient") or "")
    return policy


def load_policy(path: Path | str | None = None) -> dict[str, Any]:
    policy_path = Path(path) if path else DEFAULT_POLICY_PATH
    if not policy_path.is_file():
        return default_policy()
    return normalize_policy(json.loads(policy_path.read_text(encoding="utf-8")))


def save_policy(policy: Mapping[str, Any], path: Path | str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(dict(policy), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)


def set_mode(policy: dict[str, Any], mode: str) -> dict[str, Any]:
    if mode not in MODES:
        raise ValueError("SMB_MODE_INVALID")
    updated = dict(policy)
    if updated.get("mode") != mode:
        updated["previousMode"] = updated.get("mode")
        updated["mode"] = mode
    return updated


def rollback_mode(policy: dict[str, Any]) -> dict[str, Any]:
    """Restaura el modo anterior. Si no hay uno guardado, vuelve a audit."""
    updated = dict(policy)
    previous = updated.get("previousMode") or DEFAULT_MODE
    if previous not in MODES:
        previous = DEFAULT_MODE
    updated["previousMode"] = updated.get("mode")
    updated["mode"] = previous
    return updated


def classify(content: bytes) -> list[str]:
    found: list[str] = []
    sample = content[:MAX_CLASSIFY_BYTES]
    for rule_id, pattern in CREDENTIAL_RULES:
        if pattern.search(sample):
            found.append(rule_id)
    return found


def extension_of(path: Path | str) -> str:
    suffix = Path(str(path).replace("\\", "/")).suffix.lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,16}", suffix or ""):
        return ""
    return suffix[:24]


def parse_expiry(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def matching_exception(
    exceptions: Iterable[Mapping[str, Any]],
    file_sha256: str,
    rule_ids: Iterable[str],
    now: datetime | None = None,
) -> Mapping[str, Any] | None:
    current = now or datetime.now(timezone.utc)
    rules = set(rule_ids)
    for item in exceptions:
        if item.get("file_sha256") != file_sha256:
            continue
        if item.get("channel") != CHANNEL:
            continue
        rule_id = item.get("rule_id")
        if rule_id and rule_id not in rules:
            continue
        try:
            if parse_expiry(str(item.get("expires_at"))) <= current:
                continue
        except ValueError:
            continue
        return item
    return None


def _linux_mounts() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for candidate in (Path("/proc/self/mounts"), Path("/proc/mounts")):
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            fields = line.split(" ")
            if len(fields) < 3:
                continue
            target = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[1])
            found.append((target, fields[2]))
        if found:
            break
    return found


def discover_mapped_roots() -> list[str]:
    """Unidades y montajes SMB visibles en esta sesión, no en el contexto SYSTEM."""
    roots: list[str] = []
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            mask = kernel32.GetLogicalDrives()
            for index in range(26):
                if not mask & (1 << index):
                    continue
                letter = f"{chr(ord('A') + index)}:\\"
                if kernel32.GetDriveTypeW(letter) == DRIVE_REMOTE:
                    roots.append(letter)
        except (AttributeError, OSError, ValueError):
            pass
        return roots

    for target, fstype in _linux_mounts():
        if fstype.lower() in SMB_FS_TYPES:
            roots.append(target)
    gvfs = Path(f"/run/user/{os.getuid()}/gvfs")
    if gvfs.is_dir():
        for child in gvfs.iterdir():
            if child.name.startswith("smb-share:"):
                roots.append(str(child))
    unique: list[str] = []
    seen: set[str] = set()
    for item in roots:
        key = os.path.abspath(item)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def is_unc_path(value: str) -> bool:
    text = str(value).replace("/", "\\")
    return text.startswith("\\\\") and not text.startswith("\\\\?\\")


def under_root(path: Path | str, root: Path | str) -> bool:
    try:
        resolved = Path(path).expanduser().resolve()
        base = Path(root).expanduser().resolve()
    except OSError:
        resolved = Path(os.path.abspath(str(path)))
        base = Path(os.path.abspath(str(root)))
    return resolved == base or base in resolved.parents


def destination_kind(
    destination: Path | str,
    mapped_roots: Iterable[str] | None = None,
    simulated: Iterable[str] | None = None,
) -> str | None:
    text = str(destination)
    if is_unc_path(text):
        return "unc"
    for root in simulated or ():
        if under_root(destination, root):
            return "simulated"
    for root in mapped_roots if mapped_roots is not None else discover_mapped_roots():
        if under_root(destination, root):
            return "mapped"
    return None


def decide(
    *,
    mode: str,
    content: bytes,
    destination: Path | str,
    mapped_roots: Iterable[str] | None = None,
    simulated: Iterable[str] | None = None,
    exceptions: Iterable[Mapping[str, Any]] | None = None,
    protect_on_allow: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Veredicto de una copia hacia SMB.

    ``allow`` indica si el destino puede recibir los bytes. ``disposition`` es
    detected, blocked, allowed_by_exception, encrypted, o None.
    """
    if mode not in MODES:
        raise ValueError("SMB_MODE_INVALID")
    kind = destination_kind(destination, mapped_roots=mapped_roots, simulated=simulated)
    digest = sha256_bytes(content)
    base = {
        "allow": True,
        "disposition": None,
        "mode": mode,
        "destination_kind": kind,
        "file_sha256": digest,
        "file_extension": extension_of(destination),
        "file_size_bytes": len(content),
        "rule_ids": [],
        "error_code": None,
    }
    if mode == "off" or kind is None:
        return base
    rule_ids = classify(content)
    base["rule_ids"] = rule_ids
    if not rule_ids:
        return base
    granted = matching_exception(exceptions or [], digest, rule_ids, now=now)
    if granted is not None:
        base["disposition"] = "allowed_by_exception"
        return base
    if mode == "block":
        base["allow"] = False
        base["disposition"] = "blocked"
        return base
    if protect_on_allow:
        base["disposition"] = "encrypted"
        return base
    base["disposition"] = "detected"
    return base


def event_from_verdict(verdict: Mapping[str, Any], *, endpoint: str | None = None) -> dict[str, Any] | None:
    disposition = verdict.get("disposition")
    if disposition not in DISPOSITIONS:
        return None
    rule_ids = list(verdict.get("rule_ids") or [])
    event = {
        "integration": INTEGRATION,
        "event_type": "smb_channel",
        "disposition": disposition,
        "channel": CHANNEL,
        "destination_kind": verdict.get("destination_kind"),
        "endpoint": endpoint or platform.node(),
        "file_sha256": verdict.get("file_sha256"),
        "file_extension": verdict.get("file_extension") or "",
        "file_size_bytes": verdict.get("file_size_bytes"),
        "yara_rule_id": rule_ids[0] if rule_ids else "",
        "matched_rule_ids": ",".join(rule_ids),
        "observed_at": utc_now(),
    }
    if disposition == "encrypted":
        event["protect_status"] = "encrypted"
        event["protect_channel"] = CHANNEL
    assert_event_private(event)
    return event


def assert_event_private(event: Mapping[str, Any], banned: Iterable[str] = ()) -> None:
    lowered = {str(key).lower() for key in event}
    leaked = sorted(lowered & FORBIDDEN_EVENT_KEYS)
    if leaked:
        raise ValueError("EVENT_FORBIDDEN_FIELD:" + ",".join(leaked))
    blob = json.dumps(event, ensure_ascii=True)
    for token in banned:
        if token and token in blob:
            raise ValueError("EVENT_LEAKED_VALUE")
    if event.get("integration") != INTEGRATION:
        raise ValueError("EVENT_INTEGRATION_INVALID")


def append_event(path: Path | str, event: Mapping[str, Any]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":"), ensure_ascii=True) + "\n")


def destination_bytes(path: Path) -> int:
    if not path.exists() or not path.is_file():
        return 0
    return path.stat().st_size


def clear_destination(path: Path) -> None:
    if path.is_file() or path.is_symlink():
        path.unlink()
    rabbit = path.with_name(path.name + ".rabbit")
    if rabbit.is_file():
        rabbit.unlink()


def find_protect(explicit: str | None = None) -> Path | None:
    candidates = [
        explicit,
        os.environ.get("RABBITDLP_PROTECT"),
        str(HERE.parent / "protect" / "target" / "release" / "rabbitdlp-protect"),
        str(HERE.parent / "protect" / "target" / "debug" / "rabbitdlp-protect"),
        shutil.which("rabbitdlp-protect"),
    ]
    for item in candidates:
        if not item:
            continue
        path = Path(item)
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def encrypt_destination(path: Path, digest: str, protect_path: str, recipient: str) -> bool:
    helper = find_protect(protect_path or None)
    if helper is None or not recipient:
        return False
    result = subprocess.run(
        [
            str(helper), "protect", "--recipient", recipient,
            "--expect-sha256", digest, "--in", str(path),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    try:
        answer = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return False
    return answer.get("status") in {"encrypted", "ok"} and not path.exists()


def apply_transfer(destination: Path, content: bytes, verdict: Mapping[str, Any]) -> int:
    """Escribe solo si el veredicto lo permite. En bloqueo el destino queda vacío."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if verdict.get("allow"):
        destination.write_bytes(content)
        return destination_bytes(destination)
    clear_destination(destination)
    return destination_bytes(destination)


class SmbSession:
    """Estado del ayudante: política, eventos redactados y transferencias."""

    def __init__(
        self,
        *,
        policy_path: Path | str,
        events_path: Path | str,
        endpoint: str | None = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.events_path = Path(events_path)
        self.endpoint = endpoint or platform.node()
        if self.policy_path.is_file():
            self.policy = load_policy(self.policy_path)
        else:
            self.policy = default_policy()
            save_policy(self.policy, self.policy_path)

    def reload(self) -> None:
        self.policy = load_policy(self.policy_path)

    def persist(self) -> None:
        save_policy(self.policy, self.policy_path)

    def set_mode(self, mode: str) -> dict[str, Any]:
        self.policy = set_mode(self.policy, mode)
        self.persist()
        return {"mode": self.policy["mode"], "previousMode": self.policy.get("previousMode")}

    def rollback(self) -> dict[str, Any]:
        self.policy = rollback_mode(self.policy)
        self.persist()
        return {"mode": self.policy["mode"], "previousMode": self.policy.get("previousMode")}

    def visible_roots(self) -> dict[str, list[str]]:
        self.reload()
        return {
            "mapped": discover_mapped_roots(),
            "simulated": list(self.policy.get("simulatedDestinations") or []),
        }

    def emit(self, verdict: Mapping[str, Any], banned: Iterable[str] = ()) -> dict[str, Any] | None:
        event = event_from_verdict(verdict, endpoint=self.endpoint)
        if event is None:
            return None
        assert_event_private(event, banned=banned)
        append_event(self.events_path, event)
        return event

    def transfer(self, source: Path | str, destination: Path | str) -> dict[str, Any]:
        """Copia de sesión: clasifica el origen y decide antes de escribir."""
        self.reload()
        source_path = Path(source)
        dest_path = Path(destination)
        content = source_path.read_bytes()
        mapped = discover_mapped_roots()
        simulated = list(self.policy.get("simulatedDestinations") or [])
        verdict = decide(
            mode=self.policy["mode"],
            content=content,
            destination=dest_path,
            mapped_roots=mapped,
            simulated=simulated,
            exceptions=self.policy.get("exceptions") or [],
            protect_on_allow=bool(self.policy.get("protectOnAllow")),
        )
        written = apply_transfer(dest_path, content, verdict)
        if verdict.get("disposition") == "encrypted" and dest_path.exists():
            sealed = encrypt_destination(
                dest_path,
                str(verdict.get("file_sha256") or ""),
                str(self.policy.get("protectPath") or ""),
                str(self.policy.get("recipient") or ""),
            )
            if not sealed:
                # Sin cifrado el destino no puede conservar el texto claro.
                clear_destination(dest_path)
                verdict = dict(verdict)
                verdict["allow"] = False
                verdict["disposition"] = "blocked"
                verdict["error_code"] = "PROTECT_TOOL_FAILED"
                written = 0
            else:
                written = 0
                rabbit = dest_path.with_name(dest_path.name + ".rabbit")
                if rabbit.is_file() and content in rabbit.read_bytes():
                    clear_destination(dest_path)
                    verdict = dict(verdict)
                    verdict["allow"] = False
                    verdict["disposition"] = "blocked"
                    written = 0
        banned = [
            item for item in (str(source_path), str(dest_path), source_path.name, dest_path.name)
            if len(item) >= 4
        ]
        try:
            text = content.decode("utf-8")
            if len(text) >= 8:
                banned.append(text)
        except UnicodeDecodeError:
            pass
        self.emit(verdict, banned=banned)
        held = 0
        if dest_path.exists() and dest_path.is_file():
            held = dest_path.stat().st_size
        return {
            "allow": bool(verdict["allow"]),
            "disposition": verdict["disposition"],
            "mode": verdict["mode"],
            "destination_kind": verdict["destination_kind"],
            "rule_ids": verdict["rule_ids"],
            "file_sha256": verdict["file_sha256"],
            "destination_bytes": held if verdict.get("disposition") != "encrypted" else 0,
            "error_code": verdict.get("error_code"),
        }

    def remediate_landed(self, destination: Path | str) -> dict[str, Any]:
        """Si una copia ajena ya aterrizó, en block se borra para no dejar bytes."""
        self.reload()
        dest_path = Path(destination)
        if not dest_path.is_file():
            return {"allow": True, "disposition": None, "destination_bytes": 0}
        content = dest_path.read_bytes()
        verdict = decide(
            mode=self.policy["mode"],
            content=content,
            destination=dest_path,
            mapped_roots=discover_mapped_roots(),
            simulated=list(self.policy.get("simulatedDestinations") or []),
            exceptions=self.policy.get("exceptions") or [],
            protect_on_allow=bool(self.policy.get("protectOnAllow")),
        )
        if not verdict.get("allow"):
            clear_destination(dest_path)
        elif verdict.get("disposition") == "encrypted":
            sealed = encrypt_destination(
                dest_path,
                str(verdict.get("file_sha256") or ""),
                str(self.policy.get("protectPath") or ""),
                str(self.policy.get("recipient") or ""),
            )
            if not sealed:
                clear_destination(dest_path)
                verdict = dict(verdict)
                verdict["allow"] = False
                verdict["disposition"] = "blocked"
        banned = [str(dest_path), dest_path.name]
        self.emit(verdict, banned=banned)
        held = dest_path.stat().st_size if dest_path.exists() else 0
        return {
            "allow": bool(verdict["allow"]),
            "disposition": verdict["disposition"],
            "destination_bytes": held,
        }


def default_data_dir() -> Path:
    override = os.environ.get("RABBITDLP_SMB_DATA")
    if override:
        return Path(override)
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return root / "B89" / "RabbitDLP" / "smb"
    return Path.home() / ".local" / "share" / "b89" / "rabbitdlp" / "smb"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="RabbitDLP SMB user-session helper")
    parser.add_argument("--policy", default="")
    parser.add_argument("--events", default="")
    parser.add_argument("--endpoint", default="")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list-mapped")
    sub.add_parser("get-mode")
    mode = sub.add_parser("set-mode")
    mode.add_argument("mode", choices=MODES)
    sub.add_parser("rollback")
    transfer = sub.add_parser("transfer")
    transfer.add_argument("--source", required=True)
    transfer.add_argument("--dest", required=True)
    landed = sub.add_parser("remediate")
    landed.add_argument("--dest", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    data = default_data_dir()
    policy = Path(args.policy) if args.policy else data / "smb-channel.json"
    events = Path(args.events) if args.events else data / "events.jsonl"
    session = SmbSession(policy_path=policy, events_path=events, endpoint=args.endpoint or None)
    if args.command == "list-mapped":
        print(json.dumps(session.visible_roots(), indent=2))
        return 0
    if args.command == "get-mode":
        print(json.dumps({"mode": session.policy["mode"], "previousMode": session.policy.get("previousMode")}))
        return 0
    if args.command == "set-mode":
        print(json.dumps(session.set_mode(args.mode)))
        return 0
    if args.command == "rollback":
        print(json.dumps(session.rollback()))
        return 0
    if args.command == "transfer":
        result = session.transfer(args.source, args.dest)
        print(json.dumps(result))
        return 0 if result["allow"] else 2
    if args.command == "remediate":
        print(json.dumps(session.remediate_landed(args.dest)))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
