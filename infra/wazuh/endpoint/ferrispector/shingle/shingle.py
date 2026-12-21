"""Partial-document similarity by word shingles. This is not text-v1.

Comparison stays off unless the caller sets the feature flag. See
Ferrispector docs/dlp/adr/0018-shingle-similarity.md.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path

SCHEME = "shingle-v1"
WIDTH = 5
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TEXT_CHARS = 512_000
MAX_SHINGLES = 4096
THRESHOLD_BP = 8000
HASH_HEX = re.compile(r"^[0-9a-f]{64}$")


class ShingleError(Exception):
    """Stable code. The message is the code and carries no document text."""


def normalize_text(text: str) -> str:
    compatible = unicodedata.normalize("NFKC", text)
    return " ".join(compatible.casefold().split())


def shingle_hashes(text: str) -> list[str]:
    if len(text) > MAX_TEXT_CHARS:
        raise ShingleError("limit_exceeded")
    words = normalize_text(text).split()
    if len(words) < WIDTH:
        raise ShingleError("too_short")
    hashes = set()
    for index in range(len(words) - WIDTH + 1):
        window = " ".join(words[index:index + WIDTH])
        digest = hashlib.sha256()
        digest.update(SCHEME.encode("ascii"))
        digest.update(b"\0")
        digest.update(window.encode("utf-8"))
        hashes.add(digest.hexdigest())
        if len(hashes) > MAX_SHINGLES:
            raise ShingleError("limit_exceeded")
    return sorted(hashes)


def signature_of_text(text: str) -> dict:
    return {"scheme": SCHEME, "shingles": shingle_hashes(text)}


def load_signature(raw: bytes) -> list[str]:
    try:
        signature = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ShingleError("invalid_catalog") from None
    if not isinstance(signature, dict) or signature.get("scheme") != SCHEME:
        raise ShingleError("invalid_catalog")
    shingles = signature.get("shingles")
    if not isinstance(shingles, list) or not shingles or len(shingles) > MAX_SHINGLES:
        raise ShingleError("invalid_catalog")
    cleaned = []
    for item in shingles:
        if not isinstance(item, str) or not HASH_HEX.fullmatch(item):
            raise ShingleError("invalid_catalog")
        cleaned.append(item)
    return sorted(set(cleaned))


def score_bp(left: list[str], right: list[str]) -> int:
    first = set(left)
    second = set(right)
    union = len(first | second)
    if union == 0:
        raise ShingleError("invalid_catalog")
    return (len(first & second) * 10000) // union


def compare_text(text: str, signature: list[str], enabled: bool) -> dict:
    if not enabled:
        raise ShingleError("feature_disabled")
    current = shingle_hashes(text)
    score = score_bp(current, signature)
    return {
        "status": "compared",
        "similar": score >= THRESHOLD_BP,
        "score_bp": score,
    }


def read_utf8(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise ShingleError("unreadable_document") from None
    if len(raw) > MAX_FILE_BYTES:
        raise ShingleError("limit_exceeded")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ShingleError("invalid_document") from None


def signature_file(path: Path) -> dict:
    return signature_of_text(read_utf8(path))


def compare_file(document: Path, catalog: Path, enabled: bool) -> dict:
    if not enabled:
        raise ShingleError("feature_disabled")
    try:
        raw = catalog.read_bytes()
    except OSError:
        raise ShingleError("invalid_catalog") from None
    return compare_text(read_utf8(document), load_signature(raw), True)
