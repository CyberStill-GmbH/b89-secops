#!/usr/bin/env python3
"""Normalize staged ALB access logs and VPC Flow Logs into B89 JSONL.

The caller must stage complete, immutable S3 objects locally. This module does not
list buckets or access AWS credentials. It accepts AWS's text/gzip log formats.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import io
import json
import os
import pathlib
import re
import shlex
import sys
import urllib.parse
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
from b89_collector import ProviderError, commit_batch, iso, read_state, recover_pending, rotate_if_needed, utc_now

MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_OUTPUT_EVENT_BYTES = 16 * 1024
MAX_TARGET_CHARS = 4096
MAX_PATH_CHARS = 2048
MAX_LEDGER = 20_000
ROTATE_BYTES = 512 * 1024 * 1024

ATTACK_PATTERNS = {
    "sql_injection": re.compile(
        r"(?:\bunion\b[\s/*+()]+(?:all[\s/*+]+)?select\b|"
        r"\bselect\b.{1,80}\bfrom\b.{1,80}\b(?:information_schema|pg_catalog|sysobjects|mysql\.user)\b|"
        r"'\s*(?:or|and)\s+'?\d+'?\s*=\s*'?\d+|"
        r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b|\bxp_cmdshell\b)", re.I),
    "xss": re.compile(
        r"(?:<\s*/?\s*script\b|<\s*(?:img|svg|iframe|body|details)\b[^>]*\bon[a-z]+\s*=|"
        r"javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=|document\.(?:cookie|domain|location))", re.I),
    "path_traversal": re.compile(
        r"(?:\.\./|\.\.\\|/etc/(?:passwd|shadow|hosts|group)\b|"
        r"\b(?:php|file|expect|zip|phar|data|glob)://|/proc/self/|\bweb-inf/web\.xml\b)", re.I),
    "command_injection": re.compile(
        r"(?:[;|`]\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|ping|powershell)\b|"
        r"\$\(\s*(?:cat|id|whoami|wget|curl|sleep|uname)\b|"
        r"&&\s*(?:id|whoami|cat|wget|curl|uname)\b|/bin/(?:ba)?sh\b)", re.I),
    "ssrf": re.compile(
        r"(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
        r"/latest/meta-data/|/computemetadata/v1|=\s*(?:gopher|dict|ldap|tftp)://|=\s*file:///)", re.I),
    "template_injection": re.compile(
        r"(?:\$\{\s*(?:jndi\s*:|::-|(?:lower|upper|env|sys)\s*:)|"
        r"\{\{\s*\d+\s*\*\s*\d+\s*\}\}|__class__|__globals__|__builtins__|__subclasses__)", re.I),
}
SCANNER_USER_AGENT = re.compile(
    r"(?:\$\{\s*jndi|sqlmap|nikto|nuclei|acunetix|nessus|openvas|wpscan|dirbuster|"
    r"gobuster|\bffuf\b|feroxbuster|masscan|zgrab|\bnmap\b|w3af|arachni|whatweb|"
    r"joomscan|wfuzz|appscan|netsparker|commix|dirsearch|\bhydra\b)", re.I)
SENSITIVE_PATH = re.compile(
    r"(?:^|/)(?:\.env(?:\.|/|$)|\.git(?:/|$)|\.aws(?:/|$)|\.ssh(?:/|$)|"
    r"wp-login\.php|xmlrpc\.php|phpmyadmin|actuator(?:/|$)|server-status|cgi-bin|"
    r"config\.json|backup(?:/|$)|\.sql$|\.bak$|\.DS_Store$|etc/(?:passwd|shadow|hosts|group))", re.I)


def _read_object(path: pathlib.Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ProviderError("AWS log input must be a regular file")
    with path.open("rb") as source:
        payload = source.read(MAX_INPUT_BYTES + 1)
    if len(payload) > MAX_INPUT_BYTES:
        raise ProviderError("AWS log object exceeds input limit; split upstream")
    if payload.startswith(b"\x1f\x8b"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as source:
                payload = source.read(MAX_INPUT_BYTES + 1)
        except (OSError, EOFError) as error:
            raise ProviderError("AWS log gzip object is invalid") from error
    if len(payload) > MAX_INPUT_BYTES:
        raise ProviderError("AWS log expanded object exceeds input limit; split upstream")
    return payload


def _timestamp(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ProviderError("ALB timestamp is invalid") from error
    if parsed.tzinfo is None:
        raise ProviderError("ALB timestamp has no timezone")
    return iso(parsed.astimezone(timezone.utc))


def _client_endpoint(value: str) -> tuple[str | None, str | None]:
    if value == "-":
        return None, None
    try:
        if value.startswith("["):
            close = value.find("]")
            address = value[1:close]
            port = value[close + 2:] if value[close + 1:close + 2] == ":" else ""
        else:
            address, separator, port = value.rpartition(":")
            if not separator:
                address, port = value, ""
        parsed = str(ipaddress.ip_address(address))
    except (ValueError, IndexError):
        raise ProviderError("ALB client endpoint is invalid") from None
    return parsed, port if port.isdigit() and int(port) <= 65535 else None


def _decoded_target(value: str) -> str:
    target = value[: MAX_TARGET_CHARS * 3]
    for _ in range(2):
        decoded = urllib.parse.unquote_plus(target)
        if decoded == target:
            break
        target = decoded
    target = re.sub(r"[\x00-\x1f\x7f]+", " ", target)
    return target[:MAX_TARGET_CHARS].lower()


def _int_or_none(value: str) -> int | None:
    try:
        return int(value) if value != "-" else None
    except ValueError:
        return None


def normalize_alb_line(line: str, scope: str, collected_at: str) -> dict:
    try:
        fields = shlex.split(line, posix=True)
    except ValueError as error:
        raise ProviderError("ALB log entry has invalid quoting") from error
    if len(fields) < 14:
        raise ProviderError("ALB log entry is missing required fields")

    log_type, event_time, load_balancer = fields[0], _timestamp(fields[1]), fields[2]
    if log_type not in {"http", "https", "h2", "grpcs", "ws", "wss"}:
        raise ProviderError("ALB log entry has an unsupported request type")
    client_ip, client_port = _client_endpoint(fields[3])
    request_parts = fields[12].split()
    if len(request_parts) < 3:
        raise ProviderError("ALB request line is invalid")
    method = request_parts[0].upper()
    request_url = " ".join(request_parts[1:-1])
    try:
        parsed_url = urllib.parse.urlsplit(request_url)
    except ValueError as error:
        raise ProviderError("ALB request URL is invalid") from error
    if not method.isascii() or not re.fullmatch(r"[A-Z!#$%&'*+.^_`|~-]{1,32}", method):
        raise ProviderError("ALB request method is invalid")
    path = parsed_url.path or "/"
    target = _decoded_target(request_url)
    categories = [name for name, pattern in ATTACK_PATTERNS.items() if pattern.search(target)]
    user_agent = fields[13][:1024]
    if SCANNER_USER_AGENT.search(user_agent):
        categories.append("scanner_user_agent")
    if SENSITIVE_PATH.search(urllib.parse.unquote(path).lower()):
        categories.append("sensitive_path")

    target_status = _int_or_none(fields[9])
    elb_status = _int_or_none(fields[8])
    actions = fields[22].lower() if len(fields) > 22 else "-"
    edge_action = "waf_block" if "waf" in actions.split(",") and fields[4] == "-" else "none"
    edge_rejected = target_status is None and elb_status is not None and 400 <= elb_status < 500
    event = {
        "b89": {
            "vendor": "aws", "source": "remittance-alb-s3", "event_type": "alb_http",
            "collected_at": collected_at,
        },
        "aws": {
            "scope": scope,
            "alb": {
                "event_time": event_time,
                "request_time": _timestamp(fields[21]) if len(fields) > 21 and fields[21] != "-" else event_time,
                "load_balancer": load_balancer[:256],
                "client_ip": client_ip,
                "client_port": _int_or_none(client_port or "-"),
                "host": (parsed_url.hostname or "")[:253].lower(),
                "method": method,
                "path": path[:MAX_PATH_CHARS],
                "user_agent": user_agent,
                "elb_status_code": elb_status,
                "target_status_code": target_status,
                "edge_rejected": edge_rejected,
                "edge_action": edge_action,
                "trace_id": fields[17][:256] if len(fields) > 17 and fields[17] != "-" else None,
                "attack_categories": ",".join(sorted(set(categories))),
            },
        },
    }
    if len(json.dumps(event, ensure_ascii=False).encode("utf-8")) > MAX_OUTPUT_EVENT_BYTES:
        raise ProviderError("normalized ALB event exceeds output limit")
    return event


def normalize_flow_line(line: str, scope: str, collected_at: str) -> dict | None:
    fields = line.split()
    if len(fields) < 14:
        raise ProviderError("VPC Flow Log entry is missing required fields")
    version, account, interface, source, destination, src_port, dst_port, protocol, packets, byte_count, start, end, action, status = fields[:14]
    if not version.isdigit() or int(version) < 2:
        raise ProviderError("VPC Flow Log version is invalid")
    if status == "SKIPDATA":
        return {
            "b89": {"vendor": "aws", "source": "remittance-vpc-s3", "event_type": "flow_status",
                    "collected_at": collected_at},
            "aws": {"scope": scope, "flow": {"account": account, "interface_id": interface,
                    "log_status": status, "action": action}},
        }
    if status != "OK" or action != "REJECT":
        return None
    try:
        source_ip = str(ipaddress.ip_address(source))
        destination_ip = str(ipaddress.ip_address(destination))
        start_time = datetime.fromtimestamp(int(start), tz=timezone.utc)
        end_time = datetime.fromtimestamp(int(end), tz=timezone.utc)
        ports = [int(src_port), int(dst_port)]
    except (ValueError, OverflowError, OSError) as error:
        raise ProviderError("VPC Flow Log record has invalid address, port or time") from error
    if any(port < 0 or port > 65535 for port in ports):
        raise ProviderError("VPC Flow Log port is outside the valid range")
    event = {
        "b89": {"vendor": "aws", "source": "remittance-vpc-s3", "event_type": "flow_reject",
                "collected_at": collected_at},
        "aws": {"scope": scope, "flow": {
            "account": account, "interface_id": interface, "source_ip": source_ip,
            "destination_ip": destination_ip, "source_port": ports[0], "destination_port": ports[1],
            "protocol": protocol, "packets": _int_or_none(packets), "bytes": _int_or_none(byte_count),
            "start_time": iso(start_time), "end_time": iso(end_time), "action": action,
            "log_status": status,
        }},
    }
    if len(json.dumps(event, ensure_ascii=False).encode("utf-8")) > MAX_OUTPUT_EVENT_BYTES:
        raise ProviderError("normalized VPC Flow Log event exceeds output limit")
    return event


def normalize_batch(path: pathlib.Path, source: str, scope: str, collected_at: str) -> tuple[str, list[dict]]:
    if source not in {"alb", "flow"} or not re.fullmatch(r"[A-Za-z0-9._:-]{1,160}", scope):
        raise ProviderError("AWS log source or scope is invalid")
    payload = _read_object(path)
    digest = hashlib.sha256(payload).hexdigest()
    try:
        lines = payload.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise ProviderError("AWS log object is not UTF-8 text") from error
    events = []
    parser = normalize_alb_line if source == "alb" else normalize_flow_line
    for line in lines:
        if not line.strip():
            continue
        event = parser(line, scope, collected_at)
        if event:
            events.append(event)
    return digest, events


def ingest(path: pathlib.Path, output: pathlib.Path, state_path: pathlib.Path,
           source: str, scope: str) -> int:
    if path.resolve() in {output.resolve(), state_path.resolve()} or output.resolve() == state_path.resolve():
        raise ProviderError("AWS log input, output and state must be distinct")
    lock = output.with_name(output.name + ".lock")
    if lock.is_symlink():
        raise ProviderError("AWS log output lock is invalid")
    with lock.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt
            stream.seek(0, 2)
            if stream.tell() == 0:
                stream.write(b"0")
                stream.flush()
            stream.seek(0)
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise ProviderError("AWS log output writer is busy; retry object") from error
        else:
            import fcntl
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                raise ProviderError("AWS log output writer is busy; retry object") from error
        try:
            digest, events = normalize_batch(path, source, scope, iso(utc_now()))
            binding = str(output.resolve())
            state = read_state(state_path)
            if state.get("output", binding) != binding:
                raise ProviderError("AWS log state belongs to another output")
            state, _ = recover_pending(output, state_path, state)
            batches = state.get("batches", [])
            if not isinstance(batches, list) or any(not isinstance(item, str) for item in batches):
                raise ProviderError("AWS log batch ledger is invalid")
            key = f"{source}:{scope}:{digest}"
            if key in batches:
                return 0
            count = commit_batch(output, state_path, state, events, {
                "output": binding, "batches": (batches + [key])[-MAX_LEDGER:],
                "last_success": iso(utc_now()),
            })
            rotate_if_needed(output, ROTATE_BYTES)
            return count
        finally:
            if os.name == "nt":
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--state", required=True, type=pathlib.Path)
    parser.add_argument("--source", required=True, choices=("alb", "flow"))
    parser.add_argument("--scope", required=True, help="Stable account/region/log source label")
    args = parser.parse_args()
    try:
        count = ingest(args.input, args.output, args.state, args.source, args.scope)
    except (ProviderError, OSError) as error:
        message = str(error) if isinstance(error, ProviderError) else type(error).__name__
        print(f"b89-aws-remittance-edge: failed: {message}", file=sys.stderr)
        return 1
    print(f"b89-aws-remittance-edge: ok events={count}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
