"""Shingle similarity is not text-v1 and stays behind a feature flag."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "ferrispector" / "shingle"))
sys.path.insert(0, str(REPO / "ferrispector" / "document_fingerprint"))
import shingle  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "dlp-corpus" / "detection-depth.json"
REGISTERED = " ".join(f"termino{index:03d}" for index in range(60))


class ShingleTests(unittest.TestCase):
    def test_scheme_is_not_text_v1(self):
        signature = shingle.signature_of_text(REGISTERED)
        self.assertEqual(signature["scheme"], "shingle-v1")
        self.assertNotEqual(signature["scheme"], "text-v1")
        rendered = json.dumps(signature)
        self.assertNotIn("termino000", rendered)
        self.assertTrue(signature["shingles"])
        self.assertTrue(all(len(item) == 64 for item in signature["shingles"]))

    def test_compare_requires_the_feature_flag(self):
        signature = shingle.shingle_hashes(REGISTERED)
        with self.assertRaises(shingle.ShingleError) as raised:
            shingle.compare_text(REGISTERED, signature, False)
        self.assertEqual(str(raised.exception), "feature_disabled")

    def test_edited_copy_is_similar_and_unrelated_text_is_not(self):
        signature = shingle.shingle_hashes(REGISTERED)
        words = REGISTERED.split()
        words[40] = "cambiado"
        edited = " ".join(words)
        close = shingle.compare_text(edited, signature, True)
        far = shingle.compare_text(
            " ".join(f"otro{index:03d}" for index in range(60)),
            signature,
            True,
        )
        self.assertTrue(close["similar"])
        self.assertGreaterEqual(close["score_bp"], shingle.THRESHOLD_BP)
        self.assertFalse(far["similar"])
        self.assertLess(far["score_bp"], shingle.THRESHOLD_BP)
        self.assertNotIn("termino000", json.dumps(close))
        self.assertNotIn("cambiado", json.dumps(close))

    def test_short_text_is_rejected(self):
        with self.assertRaises(shingle.ShingleError) as raised:
            shingle.shingle_hashes("cuatro palabras nada mas")
        self.assertEqual(str(raised.exception), "too_short")

    def test_corpus_cases(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        for case in corpus["cases"]:
            if case["detector"] != "shingle":
                continue
            with self.subTest(case["id"]):
                signature = shingle.shingle_hashes(case["registered"])
                if case["expect"] == "feature_disabled":
                    with self.assertRaises(shingle.ShingleError) as raised:
                        shingle.compare_text(case["text"], signature, case["enabled"])
                    self.assertEqual(str(raised.exception), "feature_disabled")
                    continue
                result = shingle.compare_text(case["text"], signature, case["enabled"])
                if case["expect"] == "similar":
                    self.assertTrue(result["similar"])
                else:
                    self.assertFalse(result["similar"])
                self.assertNotIn(case["text"].split()[0], json.dumps(result))


if __name__ == "__main__":
    unittest.main()
