"""Generate a versioned local content fingerprint for textual PDF and DOCX."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_XML_BYTES = 2 * 1024 * 1024
MAX_PDF_PAGES = 100
MAX_TEXT_CHARS = 512_000
MAX_ZIP_ENTRIES = 2_000
TIMEOUT_SECONDS = 10
SCHEME = "text-v1"
WORD_NAMESPACES = (
    "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}",
    "{http://purl.oclc.org/ooxml/wordprocessingml/main}",
)


class Unfingerprintable(Exception):
    """The argument is a stable code and contains no document data."""


class NoDocumentType(ET.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise Unfingerprintable("invalid_document")


def docx_text(document: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(document)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            raise Unfingerprintable("limit_exceeded")
        bodies = [entry for entry in entries if entry.filename == "word/document.xml"]
        if len(bodies) != 1 or "[Content_Types].xml" not in archive.namelist():
            raise Unfingerprintable("unsupported_format")
        entry = bodies[0]
        if entry.flag_bits & 1:
            raise Unfingerprintable("encrypted_document")
        if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise Unfingerprintable("unsupported_format")
        if entry.file_size > MAX_XML_BYTES:
            raise Unfingerprintable("limit_exceeded")
        with archive.open(entry) as stream:
            markup = stream.read(MAX_XML_BYTES + 1)
        if len(markup) > MAX_XML_BYTES:
            raise Unfingerprintable("limit_exceeded")

    root = ET.fromstring(markup, parser=ET.XMLParser(target=NoDocumentType()))
    for namespace in WORD_NAMESPACES:
        if root.tag == namespace + "document":
            break
    else:
        raise Unfingerprintable("unsupported_format")
    body = root.find(namespace + "body")
    if body is None:
        raise Unfingerprintable("invalid_document")
    text_tag = namespace + "t"
    separators = {namespace + item for item in ("p", "tab", "br", "cr")}
    return "".join(
        (node.text or "") if node.tag == text_tag else " "
        for node in body.iter()
        if node.tag == text_tag or node.tag in separators
    )


def pdf_text(document: bytes) -> str:
    try:
        from pypdf import PdfReader, apply_configuration
        from pypdf.errors import FileNotDecryptedError, LimitReachedError, PyPdfError
    except ImportError:
        raise Unfingerprintable("extractor_unavailable") from None

    limits = {
        "maximum_declared_stream_length": MAX_FILE_BYTES,
        "array_based_stream_maximum_output_length": MAX_XML_BYTES,
        "zlib_maximum_output_length": MAX_XML_BYTES,
        "run_length_maximum_output_length": MAX_XML_BYTES,
        "lzw_maximum_output_length": MAX_XML_BYTES,
        "stream_decoding_work_maximum_length": MAX_FILE_BYTES,
        "stream_parsing_work_maximum_count": 100_000,
        "page_tree_maximum_entries": 500,
        "page_tree_maximum_page_entries": 500,
        "xform_maximum_invocations_per_extraction": 100,
    }
    try:
        with apply_configuration(**limits):
            reader = PdfReader(io.BytesIO(document), strict=True, xref_stream_maximum_entries=50_000)
            if reader.is_encrypted:
                raise Unfingerprintable("encrypted_document")
            if len(reader.pages) > MAX_PDF_PAGES:
                raise Unfingerprintable("limit_exceeded")
            return join_pages([page.extract_text() for page in reader.pages])
    except FileNotDecryptedError:
        raise Unfingerprintable("encrypted_document") from None
    except LimitReachedError:
        raise Unfingerprintable("limit_exceeded") from None
    except PyPdfError:
        raise Unfingerprintable("invalid_document") from None


def join_pages(pages: list[str]) -> str:
    """Join per-page text the way ``pdf_text`` accounts for the character budget.

    Each page contributes its length plus one, including the newline that
    ``str.join`` inserts. A single page of exactly ``MAX_TEXT_CHARS`` therefore
    exceeds the budget.
    """
    chars = 0
    for text in pages:
        chars += len(text) + 1
        if chars > MAX_TEXT_CHARS:
            raise Unfingerprintable("limit_exceeded")
    return "\n".join(pages)


def normalize_text(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def fingerprint_text(text: str) -> str:
    """Hash already extracted text. Raises ``no_text`` when normalization is empty."""
    normalized = normalize_text(text)
    if not normalized:
        raise Unfingerprintable("no_text")
    encoded = (SCHEME + "\0" + normalized).encode("utf-8")
    return f"{SCHEME}:{hashlib.sha256(encoded).hexdigest()}"


def content_fingerprint(path: Path) -> str:
    # Bound the actual read even if the input grows after the initial stat.
    if not path.is_file():
        raise Unfingerprintable("unreadable_document")
    with path.open("rb") as stream:
        document = stream.read(MAX_FILE_BYTES + 1)
    if len(document) > MAX_FILE_BYTES:
        raise Unfingerprintable("limit_exceeded")
    if document.startswith(b"%PDF-"):
        text = pdf_text(document)
    elif document.startswith(b"PK\x03\x04"):
        text = docx_text(document)
    else:
        raise Unfingerprintable("unsupported_format")
    if len(text) > MAX_TEXT_CHARS:
        raise Unfingerprintable("limit_exceeded")
    return fingerprint_text(text)


def _worker(path: Path) -> dict[str, str]:
    try:
        return {"fingerprint": content_fingerprint(path)}
    except Unfingerprintable as error:
        return {"error": str(error)}
    except OSError:
        return {"error": "unreadable_document"}
    except (ET.ParseError, zipfile.BadZipFile, ValueError):
        return {"error": "invalid_document"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        result = _worker(args.document)
    else:
        try:
            # Parser diagnostics can contain document data. Keep them out of agent logs.
            execution = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--worker", "--", str(args.document)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=TIMEOUT_SECONDS,
                check=True,
            )
            result = json.loads(execution.stdout)
        except subprocess.TimeoutExpired:
            result = {"error": "timed_out"}
        except (OSError, ValueError, subprocess.CalledProcessError):
            result = {"error": "extractor_failed"}
    print(json.dumps(result))
    return 0 if args.worker or "fingerprint" in result else 1


if __name__ == "__main__":
    sys.exit(main())
