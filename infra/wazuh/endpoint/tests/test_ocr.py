"""OCR stays off, and an enabled request is refused because no engine is wired."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "ferrispector" / "ocr"))
import ocr  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "dlp-corpus" / "detection-depth.json"


class OcrTests(unittest.TestCase):
    def test_disabled_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            scan = Path(folder) / "scan.png"
            scan.write_bytes(b"\x89PNG\r\n\x1a\nnot-a-real-scan")
            with self.assertRaises(ocr.OcrError) as raised:
                ocr.recognize(scan, False)
            self.assertEqual(str(raised.exception), "ocr_disabled")

    def test_enabled_request_does_not_claim_text(self):
        with tempfile.TemporaryDirectory() as folder:
            scan = Path(folder) / "scan.png"
            scan.write_bytes(b"\x89PNG\r\n\x1a\nnot-a-real-scan")
            with self.assertRaises(ocr.OcrError) as raised:
                ocr.recognize(scan, True)
            self.assertEqual(str(raised.exception), "ocr_unavailable")

    def test_corpus_cases(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as folder:
            scan = Path(folder) / "scan.pdf"
            scan.write_bytes(b"%PDF-1.4 scanned image placeholder")
            for case in corpus["cases"]:
                if case["detector"] != "ocr":
                    continue
                with self.subTest(case["id"]):
                    with self.assertRaises(ocr.OcrError) as raised:
                        ocr.recognize(scan, case["enabled"])
                    self.assertEqual(str(raised.exception), case["expect"])

    def test_agents_do_not_enable_ocr(self):
        python_agent = (REPO / "ferrispector" / "ferrispector.py").read_text(encoding="utf-8")
        self.assertNotIn("ocr_unavailable", python_agent)
        self.assertNotIn("ocrEnabled", python_agent)


if __name__ == "__main__":
    unittest.main()
