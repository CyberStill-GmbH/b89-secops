"""Optional OCR with a local Tesseract binary. Off unless the caller enables it.

When Tesseract is missing the result is ocr_unavailable. Recognized text is
scanned with yr and is not returned. See Ferrispector docs/dlp/adr/0046-ocr-tesseract.md.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TEXT_CHARS = 512_000
MAX_PDF_PAGES = 5
OCR_TIMEOUT = 30
SCAN_TIMEOUT = 30


class OcrError(Exception):
    """Stable code. The message is the code and carries no document text."""


def recognize(
    path: Path,
    enabled: bool,
    rules: Path | None = None,
    engine: Path | None = None,
) -> dict:
    if not enabled:
        raise OcrError("ocr_disabled")
    if rules is None:
        raise OcrError("USAGE")
    try:
        if not path.is_file():
            raise OcrError("unreadable_document")
        size = path.stat().st_size
    except OSError:
        raise OcrError("unreadable_document") from None
    if size > MAX_FILE_BYTES:
        raise OcrError("limit_exceeded")
    if not Path(rules).is_file():
        raise OcrError("invalid_rules")

    tesseract = _locate_tesseract()
    if tesseract is None:
        raise OcrError("ocr_unavailable")
    text = _extract_text(path, tesseract)
    if len(text) > MAX_TEXT_CHARS:
        raise OcrError("limit_exceeded")

    yr = _locate_engine(engine)
    if yr is None:
        raise OcrError("scan_unavailable")
    return _scan_text(yr, Path(rules), text)


def _extract_text(path: Path, tesseract: str) -> str:
    try:
        magic = path.read_bytes()[:5]
    except OSError:
        raise OcrError("unreadable_document") from None
    if magic == b"%PDF-":
        return _extract_pdf(path, tesseract)
    return _ocr_image(tesseract, path)


def _extract_pdf(path: Path, tesseract: str) -> str:
    # Tesseract does not rasterize PDF pages. Without pdftoppm the scan stays unread.
    pdftoppm = shutil.which("pdftoppm")
    if pdftoppm is None:
        raise OcrError("ocr_unavailable")
    with tempfile.TemporaryDirectory(prefix="rabbitdlp-ocr-") as folder:
        prefix = str(Path(folder) / "page")
        try:
            completed = subprocess.run(
                [
                    pdftoppm,
                    "-png",
                    "-r",
                    "200",
                    "-f",
                    "1",
                    "-l",
                    str(MAX_PDF_PAGES),
                    str(path),
                    prefix,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=OCR_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise OcrError("ocr_failed") from None
        if completed.returncode:
            raise OcrError("ocr_failed")
        pages = sorted(Path(folder).glob("page*.png"))
        if not pages:
            raise OcrError("ocr_failed")
        return "\n".join(_ocr_image(tesseract, page) for page in pages)


def _ocr_image(tesseract: str, image: Path) -> str:
    try:
        completed = subprocess.run(
            [tesseract, str(image), "stdout", "-l", "eng", "--psm", "6"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=OCR_TIMEOUT,
            check=False,
        )
    except FileNotFoundError:
        raise OcrError("ocr_unavailable") from None
    except (OSError, subprocess.TimeoutExpired):
        raise OcrError("ocr_failed") from None
    if completed.returncode:
        raise OcrError("ocr_failed")
    try:
        return completed.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise OcrError("ocr_failed") from None


def _scan_text(yr: str, rules: Path, text: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="rabbitdlp-ocr-") as folder:
        extracted = Path(folder) / "ocr.txt"
        extracted.write_text(text, encoding="utf-8")
        try:
            completed = subprocess.run(
                [yr, "scan", "--output-format=ndjson", str(rules), str(extracted)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=SCAN_TIMEOUT,
                check=False,
            )
        except FileNotFoundError:
            raise OcrError("scan_unavailable") from None
        except (OSError, subprocess.TimeoutExpired):
            raise OcrError("scan_failed") from None
        if completed.returncode:
            raise OcrError("scan_failed")
        matches: list[str] = []
        try:
            lines = completed.stdout.decode("utf-8").splitlines()
            for line in lines:
                if not line.strip():
                    continue
                payload = json.loads(line)
                for rule in payload.get("rules", []):
                    identifier = rule.get("identifier")
                    if identifier and identifier not in matches:
                        matches.append(identifier)
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            raise OcrError("scan_failed") from None
        matches.sort()
        status = "clean" if not matches else "scanned"
        return {"status": status, "match_count": len(matches), "matches": matches}


def _locate_tesseract() -> str | None:
    configured = os.environ.get("RABBITDLP_TESSERACT")
    if configured is not None:
        return configured if _is_executable(configured) else None
    return shutil.which("tesseract")


def _locate_engine(explicit: Path | None) -> str | None:
    if explicit is not None:
        text = str(explicit)
        return text if _is_executable(text) else None
    for key in ("RABBITDLP_YR", "B89_YR", "RABBITDLP_FORK_YR"):
        configured = os.environ.get(key)
        if configured is not None:
            return configured if _is_executable(configured) else None
    return shutil.which("yr")


def _is_executable(path: str) -> bool:
    candidate = Path(path)
    return candidate.is_file() and os.access(candidate, os.X_OK)
