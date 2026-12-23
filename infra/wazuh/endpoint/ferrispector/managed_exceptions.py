#!/usr/bin/env python3
"""Excepciones administradas de RabbitDLP: firmadas, acotadas y verificables sin red.

La consola (rol b89.platform.admin) es el único emisor. El endpoint solo guarda la
clave pública fijada, comprueba firma, equipo, alcance, canal y vigencia, y sigue
aplicando la política si el objeto falta, caducó o no es válido. No hay interfaz
local que conceda una excepción. Los eventos no llevan ruta ni contenido.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any, Iterable, Mapping

SCHEMA = "b89.rabbitdlp.exception/1"
PLATFORM_ADMIN_ROLE = "b89.platform.admin"
DEFAULT_LIFETIME_SECONDS = 300
MAX_LIFETIME_SECONDS = 86400
PUBLIC_KEY_HEX = re.compile(r"^[0-9a-f]{64}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
RULE_ID = re.compile(r"^B89_[A-Z0-9_]+$")
DEVICE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
EXCEPTION_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
ACTOR_ID = re.compile(r"^[A-Za-z0-9._:@-]{1,128}$")
CHANNELS = frozenset({
    "usb",
    "smb",
    "sync",
    "mail",
    "browser",
    "outlook",
    "print",
    "clipboard",
})
SIGNED_FIELDS = (
    "schema",
    "exception_id",
    "issuer_role",
    "actor",
    "device_id",
    "document_sha256",
    "rule_id",
    "channel",
    "not_before",
    "not_after",
    "revoked",
)

# --- Ed25519 (RFC 8032). Solo biblioteca estándar: el trabajo de CI no instala cryptography. ---

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _inv(value: int) -> int:
    return pow(value, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P)


def _edwards_add(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    denom_x = _inv(1 + _D * x1 * x2 * y1 * y2)
    denom_y = _inv(1 - _D * x1 * x2 * y1 * y2)
    x3 = (x1 * y2 + x2 * y1) * denom_x
    y3 = (y1 * y2 + x1 * x2) * denom_y
    return (x3 % _P, y3 % _P)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    q = (0, 1)
    while e > 0:
        if e & 1:
            q = _edwards_add(q, p)
        p = _edwards_add(p, p)
        e >>= 1
    return q


def _encode_point(p: tuple[int, int]) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes) -> tuple[int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _xrecover(y)
    if (x & 1) != ((data[31] >> 7) & 1):
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return (x, y)


def _hint(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little")


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    digest = _sha512(seed)
    scalar = 2**254 + sum(2**i * ((digest[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encode_point(_scalarmult(_B, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    digest = _sha512(seed)
    scalar = 2**254 + sum(2**i * ((digest[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    public = _encode_point(_scalarmult(_B, scalar))
    nonce = _hint(digest[32:] + message) % _L
    encoded_r = _encode_point(_scalarmult(_B, nonce))
    challenge = _hint(encoded_r + public + message) % _L
    s = (nonce + challenge * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    point_a = _decode_point(public_key)
    point_r = _decode_point(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    challenge = _hint(signature[:32] + public_key + message) % _L
    left = _scalarmult(_B, s)
    right = _edwards_add(point_r, _scalarmult(point_a, challenge))
    return left == right


def canonical_payload(grant: Mapping[str, Any]) -> bytes:
    """Bytes firmados: JSON canónico sin el campo signature."""
    payload = {field: grant[field] for field in SIGNED_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _hex_key(value: str) -> bytes | None:
    if not isinstance(value, str) or not PUBLIC_KEY_HEX.fullmatch(value.lower()):
        return None
    return bytes.fromhex(value.lower())


def pin_public_key(pinned: str | None, presented: str) -> str:
    """La primera clave bien formada queda fijada; otra distinta se rechaza."""
    key = presented.lower() if isinstance(presented, str) else ""
    if _hex_key(key) is None:
        raise ValueError("EXCEPTION_KEY_INVALID")
    if pinned is None:
        return key
    if pinned.lower() != key:
        raise ValueError("EXCEPTION_KEY_PIN_MISMATCH")
    return pinned.lower()


def issue_grant(
    *,
    seed: bytes,
    exception_id: str,
    actor: str,
    device_id: str,
    channel: str,
    document_sha256: str | None = None,
    rule_id: str | None = None,
    lifetime_seconds: int = DEFAULT_LIFETIME_SECONDS,
    now: int | None = None,
    issuer_role: str = PLATFORM_ADMIN_ROLE,
    revoked: bool = False,
) -> dict[str, Any]:
    """Emite un objeto firmado. En producción solo lo llama la consola de plataforma."""
    issued_at = int(time.time() if now is None else now)
    grant = {
        "schema": SCHEMA,
        "exception_id": exception_id,
        "issuer_role": issuer_role,
        "actor": actor,
        "device_id": device_id,
        "document_sha256": document_sha256.lower() if isinstance(document_sha256, str) else None,
        "rule_id": rule_id,
        "channel": channel,
        "not_before": issued_at,
        "not_after": issued_at + int(lifetime_seconds),
        "revoked": bool(revoked),
    }
    grant["signature"] = ed25519_sign(seed, canonical_payload(grant)).hex()
    return grant


def _shape_ok(grant: Mapping[str, Any]) -> bool:
    if not isinstance(grant, Mapping):
        return False
    if grant.get("schema") != SCHEMA:
        return False
    if not isinstance(grant.get("exception_id"), str) or not EXCEPTION_ID.fullmatch(grant["exception_id"]):
        return False
    if not isinstance(grant.get("actor"), str) or not ACTOR_ID.fullmatch(grant["actor"]):
        return False
    if not isinstance(grant.get("device_id"), str) or not DEVICE_ID.fullmatch(grant["device_id"]):
        return False
    if grant.get("device_id") in {"*", "all", "ALL"}:
        return False
    document = grant.get("document_sha256")
    rule = grant.get("rule_id")
    if document is None and rule is None:
        return False
    if document is not None and (not isinstance(document, str) or not SHA256_HEX.fullmatch(document)):
        return False
    if rule is not None and (not isinstance(rule, str) or not RULE_ID.fullmatch(rule)):
        return False
    if grant.get("channel") not in CHANNELS:
        return False
    if not isinstance(grant.get("not_before"), int) or not isinstance(grant.get("not_after"), int):
        return False
    if grant["not_after"] <= grant["not_before"]:
        return False
    if grant["not_after"] - grant["not_before"] > MAX_LIFETIME_SECONDS:
        return False
    if not isinstance(grant.get("revoked"), bool):
        return False
    signature = grant.get("signature")
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{128}", signature):
        return False
    extra = set(grant) - set(SIGNED_FIELDS) - {"signature"}
    return not extra


def evaluate_grant(
    grant: Mapping[str, Any] | None,
    *,
    pinned_public_key: str | None,
    device_id: str,
    channel: str,
    document_sha256: str | None = None,
    rule_id: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Decide si un objeto permite saltarse la política. El valor por defecto es aplicar."""
    clock = int(time.time() if now is None else now)
    decision = {
        "action": "enforce",
        "reason": "NO_EXCEPTION",
        "exception_id": None,
        "event_type": None,
        "wazuh_rule_id": None,
    }
    if grant is None:
        return decision
    if not isinstance(grant, Mapping) or not _shape_ok(grant):
        decision.update({"reason": "MALFORMED", "event_type": "exception_bad_signature", "wazuh_rule_id": "102216"})
        return decision
    decision["exception_id"] = grant["exception_id"]
    public = _hex_key(pinned_public_key or "")
    if public is None:
        decision.update({"reason": "KEY_NOT_PINNED", "event_type": "exception_bad_signature", "wazuh_rule_id": "102216"})
        return decision
    try:
        signature = bytes.fromhex(grant["signature"])
        payload = canonical_payload(grant)
    except (KeyError, TypeError, ValueError):
        decision.update({"reason": "BAD_SIGNATURE", "event_type": "exception_bad_signature", "wazuh_rule_id": "102216"})
        return decision
    if not ed25519_verify(public, payload, signature):
        decision.update({"reason": "BAD_SIGNATURE", "event_type": "exception_bad_signature", "wazuh_rule_id": "102216"})
        return decision
    # Tras una firma válida, el emisor tiene que ser el administrador de plataforma.
    if grant.get("issuer_role") != PLATFORM_ADMIN_ROLE:
        decision.update({"reason": "ISSUER_NOT_PLATFORM_ADMIN", "event_type": "exception_bad_signature", "wazuh_rule_id": "102216"})
        return decision
    if grant["revoked"]:
        decision.update({"reason": "REVOKED", "event_type": "exception_expired", "wazuh_rule_id": "102215"})
        return decision
    if clock < grant["not_before"] or clock >= grant["not_after"]:
        decision.update({"reason": "EXPIRED", "event_type": "exception_expired", "wazuh_rule_id": "102215"})
        return decision
    document = document_sha256.lower() if isinstance(document_sha256, str) else None
    scope_ok = grant["device_id"] == device_id and grant["channel"] == channel
    if grant["document_sha256"] is not None and grant["document_sha256"] != document:
        scope_ok = False
    if grant["rule_id"] is not None and grant["rule_id"] != rule_id:
        scope_ok = False
    if not scope_ok:
        decision.update({"reason": "WRONG_SCOPE", "event_type": "exception_wrong_scope", "wazuh_rule_id": "102217"})
        return decision
    decision.update({
        "action": "allow",
        "reason": "ACCEPTED",
        "event_type": "allowed_by_exception",
        "wazuh_rule_id": "102214",
    })
    return decision


def decide(
    grants: Iterable[Mapping[str, Any]] | None,
    *,
    pinned_public_key: str | None,
    device_id: str,
    channel: str,
    document_sha256: str | None = None,
    rule_id: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Sin concesión vigente se aplica la política. Una concesión válida basta para permitir."""
    last_failure = evaluate_grant(
        None,
        pinned_public_key=pinned_public_key,
        device_id=device_id,
        channel=channel,
        document_sha256=document_sha256,
        rule_id=rule_id,
        now=now,
    )
    if not grants:
        return last_failure
    for grant in grants:
        decision = evaluate_grant(
            grant,
            pinned_public_key=pinned_public_key,
            device_id=device_id,
            channel=channel,
            document_sha256=document_sha256,
            rule_id=rule_id,
            now=now,
        )
        if decision["action"] == "allow":
            return decision
        last_failure = decision
    last_failure["action"] = "enforce"
    return last_failure


def audit_event(decision: Mapping[str, Any], *, endpoint: str, channel: str,
                document_sha256: str | None = None, rule_id: str | None = None) -> dict[str, Any]:
    """Evento para el SIEM. Sin ruta, nombre ni cuerpo del documento."""
    event = {
        "integration": "b89_ferrispector",
        "event_type": decision.get("event_type") or "exception_bad_signature",
        "endpoint": endpoint,
        "exception_id": decision.get("exception_id"),
        "exception_reason": decision.get("reason"),
        "protect_channel": channel,
        "action_code": "ALLOWED_BY_EXCEPTION" if decision.get("action") == "allow" else "ENFORCE",
    }
    if document_sha256:
        event["file_sha256"] = document_sha256.lower()
    if rule_id:
        event["yara_rule_id"] = rule_id
    return event
