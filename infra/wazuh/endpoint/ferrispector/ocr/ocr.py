"""Optional OCR gate. No recognition engine is wired.

The flag defaults to off. When the flag is on, the command still refuses,
because this repository has no OCR engine that CI can run. See
Ferrispector docs/dlp/adr/0019-ocr-optional.md.
"""

from __future__ import annotations

from pathlib import Path


class OcrError(Exception):
    """Stable code. The message is the code and carries no document text."""


def recognize(path: Path, enabled: bool) -> dict:
    if not enabled:
        raise OcrError("ocr_disabled")
    try:
        if not path.is_file():
            raise OcrError("unreadable_document")
    except OSError:
        raise OcrError("unreadable_document") from None
    # No engine is linked. Do not open the file and do not claim text.
    raise OcrError("ocr_unavailable")
