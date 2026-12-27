"""Exact data match of customer identifiers as salted hashes.

The catalog holds a salt and `edm-v1:` digests. A match result names those
digests only. The identifier itself is not returned. See
Ferrispector docs/dlp/adr/0017-exact-data-match.md.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path

SCHEME = "edm-v1"
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TEXT_CHARS = 512_000
MAX_HASHES = 100_000
MIN_TOKEN = 4
MAX_TOKEN = 64
SALT_HEX = re.compile(r"^[0-9a-f]{64}$")
HASH_VALUE = re.compile(r"^edm-v1:[0-9a-f]{64}$")


class EdmError(Exception):
    """Stable code. The message is the code and carries no identifier."""


def normalize_identifier(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def hash_identifier(salt_hex: str, identifier: str) -> str:
    if not SALT_HEX.fullmatch(salt_hex):
        raise EdmError("invalid_catalog")
    normalized = normalize_identifier(identifier)
    if not MIN_TOKEN <= len(normalized) <= MAX_TOKEN:
        raise EdmError("invalid_identifier")
    digest = hashlib.sha256()
    digest.update(SCHEME.encode("ascii"))
    digest.update(b"\0")
    digest.update(bytes.fromhex(salt_hex))
    digest.update(b"\0")
    digest.update(normalized.encode("utf-8"))
    return f"{SCHEME}:{digest.hexdigest()}"


def load_catalog(raw: bytes) -> dict:
    try:
        catalog = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise EdmError("invalid_catalog") from None
    if not isinstance(catalog, dict) or catalog.get("scheme") != SCHEME:
        raise EdmError("invalid_catalog")
    enabled = catalog.get("enabled")
    salt = catalog.get("salt")
    hashes = catalog.get("hashes")
    if enabled is not True and enabled is not False:
        raise EdmError("invalid_catalog")
    if not isinstance(salt, str) or not SALT_HEX.fullmatch(salt):
        raise EdmError("invalid_catalog")
    if not isinstance(hashes, list) or len(hashes) > MAX_HASHES:
        raise EdmError("invalid_catalog")
    cleaned = []
    for item in hashes:
        if not isinstance(item, str) or not HASH_VALUE.fullmatch(item):
            raise EdmError("invalid_catalog")
        cleaned.append(item)
    return {"enabled": enabled, "salt": salt, "hashes": sorted(set(cleaned))}


def _token_char(character: str) -> bool:
    return character.isalnum() or character in "-_"


def candidates(text: str) -> list[str]:
    found = []
    token = []
    for character in text:
        if _token_char(character):
            token.append(character)
        elif token:
            found.append("".join(token).strip("-_"))
            token = []
    if token:
        found.append("".join(token).strip("-_"))

    compacted = []
    run = []
    for character in text:
        if character.isascii() and (character.isdigit() or character == "-"):
            run.append(character)
        elif run:
            compacted.append("".join(run))
            run = []
    if run:
        compacted.append("".join(run))
    for item in compacted:
        digits = item.replace("-", "")
        if digits.isdigit() and digits:
            found.append(digits)
    return found


def match_text(text: str, catalog: dict) -> dict:
    if catalog["enabled"] is not True or not catalog["hashes"]:
        return {"status": "disabled", "match_count": 0, "matches": []}
    if len(text) > MAX_TEXT_CHARS:
        raise EdmError("limit_exceeded")
    wanted = set(catalog["hashes"])
    hits = set()
    for candidate in candidates(text):
        normalized = normalize_identifier(candidate)
        if not MIN_TOKEN <= len(normalized) <= MAX_TOKEN:
            continue
        digest = hash_identifier(catalog["salt"], normalized)
        if digest in wanted:
            hits.add(digest)
    matches = sorted(hits)
    return {
        "status": "matched" if matches else "clean",
        "match_count": len(matches),
        "matches": matches,
    }


def match_file(document: Path, catalog_path: Path) -> dict:
    try:
        catalog_bytes = catalog_path.read_bytes()
    except OSError:
        raise EdmError("invalid_catalog") from None
    catalog = load_catalog(catalog_bytes)
    if catalog["enabled"] is not True or not catalog["hashes"]:
        return {"status": "disabled", "match_count": 0, "matches": []}
    try:
        with document.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise EdmError("unreadable_document") from None
    if len(raw) > MAX_FILE_BYTES:
        raise EdmError("limit_exceeded")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise EdmError("invalid_document") from None
    return match_text(text, catalog)
