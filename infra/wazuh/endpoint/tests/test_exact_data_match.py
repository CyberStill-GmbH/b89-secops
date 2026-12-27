"""Salted exact data match stays off by default and never returns the identifier."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "ferrispector" / "exact_data_match"))
import edm  # noqa: E402

CORPUS = Path(__file__).resolve().parent / "dlp-corpus" / "detection-depth.json"
SALT = "11" * 32
IDENTIFIER = "CUST-9f3a"


class ExactDataMatchTests(unittest.TestCase):
    def catalog(self, enabled, identifiers):
        return {
            "scheme": "edm-v1",
            "enabled": enabled,
            "salt": SALT,
            "hashes": [edm.hash_identifier(SALT, item) for item in identifiers],
        }

    def test_hash_is_stable_and_salt_changes_it(self):
        first = edm.hash_identifier(SALT, IDENTIFIER)
        self.assertEqual(first, edm.hash_identifier(SALT, "cust-9F3A"))
        self.assertRegex(first, r"^edm-v1:[0-9a-f]{64}$")
        other = edm.hash_identifier("22" * 32, IDENTIFIER)
        self.assertNotEqual(first, other)

    def test_match_returns_hashes_and_hides_the_identifier(self):
        catalog = self.catalog(True, [IDENTIFIER])
        result = edm.match_text(f"cliente {IDENTIFIER} en el lote", catalog)
        rendered = json.dumps(result)
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["matches"], [edm.hash_identifier(SALT, IDENTIFIER)])
        self.assertNotIn(IDENTIFIER, rendered)
        self.assertNotIn(IDENTIFIER.casefold(), rendered)

    def test_disabled_catalog_does_not_match(self):
        result = edm.match_text(f"cliente {IDENTIFIER}", self.catalog(False, [IDENTIFIER]))
        self.assertEqual(result, {"status": "disabled", "match_count": 0, "matches": []})

    def test_empty_hash_list_stays_disabled(self):
        catalog = self.catalog(True, [])
        result = edm.match_text(f"cliente {IDENTIFIER}", catalog)
        self.assertEqual(result["status"], "disabled")

    def test_corpus_cases(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        for case in corpus["cases"]:
            if case["detector"] != "edm":
                continue
            with self.subTest(case["id"]):
                catalog = {
                    "scheme": "edm-v1",
                    "enabled": case["enabled"],
                    "salt": corpus["salt"],
                    "hashes": [
                        edm.hash_identifier(corpus["salt"], item)
                        for item in case["identifiers"]
                    ],
                }
                result = edm.match_text(case["text"], catalog)
                self.assertEqual(result["status"], case["expect"])
                blob = json.dumps(result)
                for identifier in case["identifiers"]:
                    self.assertNotIn(identifier, blob)

    def test_file_match_omits_path_and_identifier(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            document = root / "cliente-secreto.txt"
            catalog_path = root / "catalog.json"
            document.write_text(f"fila {IDENTIFIER}\n", encoding="utf-8")
            catalog_path.write_text(json.dumps(self.catalog(True, [IDENTIFIER])), encoding="utf-8")
            result = edm.match_file(document, catalog_path)
            rendered = json.dumps(result)
            self.assertEqual(result["status"], "matched")
            self.assertNotIn("cliente-secreto", rendered)
            self.assertNotIn(IDENTIFIER, rendered)

    def test_agents_do_not_gain_a_default_edm_rule(self):
        python_agent = (REPO / "ferrispector" / "ferrispector.py").read_text(encoding="utf-8")
        windows_agent = (REPO / "ferrispector" / "ferrispector.ps1").read_text(encoding="utf-8-sig")
        self.assertNotIn("edm-v1", python_agent)
        self.assertNotIn("edm-v1", windows_agent)
        self.assertNotIn("B89_DLP_EXACT_DATA_MATCH", python_agent)


if __name__ == "__main__":
    unittest.main()
