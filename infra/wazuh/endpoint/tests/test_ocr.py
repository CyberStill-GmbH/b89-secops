"""OCR apagado por defecto, rechazo si falta el motor, y escaneo si Tesseract está presente."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "ferrispector" / "ocr"))
import ocr  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "dlp-corpus" / "detection-depth.json"
FIXTURE = Path(__file__).resolve().parent / "dlp-corpus" / "ocr-scan.png"
PDF_FIXTURE = Path(__file__).resolve().parent / "dlp-corpus" / "ocr-scan.pdf"
RULES = Path(__file__).resolve().parent / "dlp-corpus" / "ocr-scan.yar"
MARK = "RABBITDLPOCRMARK"


def _yr() -> Path | None:
    for key in ("RABBITDLP_YR", "B89_YR", "RABBITDLP_FORK_YR"):
        value = os.environ.get(key)
        if value and Path(value).is_file():
            return Path(value)
    built = REPO / "target" / "release" / "yr"
    if built.is_file():
        return built
    found = shutil.which("yr")
    return Path(found) if found else None


def _tesseract() -> str | None:
    configured = os.environ.get("RABBITDLP_TESSERACT")
    if configured:
        return configured if Path(configured).is_file() else None
    return shutil.which("tesseract")


class OcrTests(unittest.TestCase):
    def test_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            scan = Path(folder) / "scan.png"
            scan.write_bytes(b"\x89PNG\r\n\x1a\nnot-a-real-scan")
            with self.assertRaises(ocr.OcrError) as raised:
                ocr.recognize(scan, False)
            self.assertEqual(str(raised.exception), "ocr_disabled")

    def test_enabled_without_engine_is_unavailable(self):
        previous = os.environ.get("RABBITDLP_TESSERACT")
        os.environ["RABBITDLP_TESSERACT"] = str(Path(tempfile.gettempdir()) / "missing-tesseract")
        try:
            with tempfile.TemporaryDirectory() as folder:
                scan = Path(folder) / "scan.png"
                scan.write_bytes(FIXTURE.read_bytes())
                with self.assertRaises(ocr.OcrError) as raised:
                    ocr.recognize(scan, True, RULES, _yr())
                self.assertEqual(str(raised.exception), "ocr_unavailable")
        finally:
            if previous is None:
                os.environ.pop("RABBITDLP_TESSERACT", None)
            else:
                os.environ["RABBITDLP_TESSERACT"] = previous

    def test_corpus_refusals_hide_the_engine(self):
        previous = os.environ.get("RABBITDLP_TESSERACT")
        os.environ["RABBITDLP_TESSERACT"] = str(Path(tempfile.gettempdir()) / "missing-tesseract")
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        try:
            with tempfile.TemporaryDirectory() as folder:
                scan = Path(folder) / "scan.pdf"
                scan.write_bytes(b"%PDF-1.4 scanned image placeholder")
                for case in corpus["cases"]:
                    if case["detector"] != "ocr":
                        continue
                    with self.subTest(case["id"]):
                        with self.assertRaises(ocr.OcrError) as raised:
                            ocr.recognize(scan, case["enabled"], RULES, _yr())
                        self.assertEqual(str(raised.exception), case["expect"])
        finally:
            if previous is None:
                os.environ.pop("RABBITDLP_TESSERACT", None)
            else:
                os.environ["RABBITDLP_TESSERACT"] = previous

    def test_stub_engine_scan_hides_text_and_path(self):
        yr = _yr()
        if yr is None:
            self.skipTest("yr is not built")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            if os.name == "nt":
                stub = root / "tesseract.bat"
                stub.write_text("@echo off\r\necho RABBITDLPOCRMARK\r\n", encoding="utf-8")
            else:
                stub = root / "tesseract"
                stub.write_text("#!/bin/sh\nprintf '%s\\n' 'RABBITDLPOCRMARK'\n", encoding="utf-8")
                stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
            scan = root / "cliente-secreto.png"
            scan.write_bytes(FIXTURE.read_bytes())
            previous = os.environ.get("RABBITDLP_TESSERACT")
            os.environ["RABBITDLP_TESSERACT"] = str(stub)
            try:
                result = ocr.recognize(scan, True, RULES, yr)
            finally:
                if previous is None:
                    os.environ.pop("RABBITDLP_TESSERACT", None)
                else:
                    os.environ["RABBITDLP_TESSERACT"] = previous
            rendered = json.dumps(result)
            self.assertEqual(result["status"], "scanned")
            self.assertEqual(result["matches"], ["B89_OCR_FIXTURE"])
            self.assertNotIn(MARK, rendered)
            self.assertNotIn("cliente-secreto", rendered)
            self.assertNotIn(str(scan), rendered)
            self.assertNotIn("text", result)

    def test_live_ocr_when_tesseract_is_present(self):
        if _tesseract() is None:
            self.skipTest("tesseract is not installed")
        yr = _yr()
        if yr is None:
            self.skipTest("yr is not built")
        result = ocr.recognize(FIXTURE, True, RULES, yr)
        rendered = json.dumps(result)
        self.assertEqual(result["status"], "scanned")
        self.assertIn("B89_OCR_FIXTURE", result["matches"])
        self.assertNotIn(MARK, rendered)
        self.assertNotIn("ocr-scan", rendered)
        self.assertNotIn("text", result)

    def test_live_pdf_when_tesseract_is_present(self):
        if _tesseract() is None or shutil.which("pdftoppm") is None:
            self.skipTest("tesseract or pdftoppm is not installed")
        yr = _yr()
        if yr is None:
            self.skipTest("yr is not built")
        result = ocr.recognize(PDF_FIXTURE, True, RULES, yr)
        rendered = json.dumps(result)
        self.assertEqual(result["status"], "scanned")
        self.assertIn("B89_OCR_FIXTURE", result["matches"])
        self.assertNotIn(MARK, rendered)
        self.assertNotIn("text", result)

    def test_agents_do_not_enable_ocr(self):
        python_agent = (REPO / "ferrispector" / "ferrispector.py").read_text(encoding="utf-8")
        windows_agent = (REPO / "ferrispector" / "ferrispector.ps1").read_text(encoding="utf-8-sig")
        self.assertNotIn("ocr_unavailable", python_agent)
        self.assertNotIn("ocrEnabled", python_agent)
        self.assertNotIn("ocr_unavailable", windows_agent)
        self.assertNotIn("ocrEnabled", windows_agent)


if __name__ == "__main__":
    unittest.main()
