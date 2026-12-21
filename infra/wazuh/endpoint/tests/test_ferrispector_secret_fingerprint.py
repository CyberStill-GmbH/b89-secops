#!/usr/bin/env python3
"""Huella del secreto de Ferrispector 1.5.1 (sin YARA-X ni root): estable por equipo, distinta por
valor, clave persistida y nunca el valor en claro en el evento.

Run: python -m pytest -q infra/wazuh/endpoint/tests/test_ferrispector_secret_fingerprint.py
"""

import hashlib
import hmac
import importlib.util
import json
import re
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ferrispector_secret", HERE.parent / "ferrispector" / "ferrispector.py")
ferrispector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ferrispector)

SECRET = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"
OTHER = "ghp_ZYXWVUTSRQPONMLKJIHGFEDCBA0987654321zz"


def events(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


class SecretFingerprintTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.watch = self.root / "proyecto"
        self.watch.mkdir()
        (self.data / "fingerprints.sha256").write_text("", encoding="utf-8")
        self.config = {
            "events_path": str(self.data / "events.jsonl"),
            "state_path": str(self.data / "state.json"),
            "fingerprints_path": str(self.data / "fingerprints.sha256"),
            "quarantine_path": str(self.data / "quarantine"),
            "rules_path": str(self.data / "rules.yarc"),
            "yara_path": "yr",
            "watch_roots": [str(self.watch)],
        }
        self.state = {"files": {}, "revision": 1, "policy_sha256": "f" * 64, "remote_policy_ready": True,
                      "enabled_rule_ids": ["B89_CRED_GITHUB_TOKEN"], "policy_version": "1.0.0"}
        ferrispector._SECRET_KEYS.clear()
        self.original_run = ferrispector.subprocess.run

    def tearDown(self):
        ferrispector.subprocess.run = self.original_run
        ferrispector._SECRET_KEYS.clear()
        self.temp.cleanup()

    def scan(self, name, *matches):
        """Escanea un archivo con una salida de yr simulada que reporta `matches`."""
        content = "\n".join(f"TOKEN={value}" for value in matches) + "\n"
        path = self.watch / name
        path.write_text(content, encoding="utf-8")
        strings = [{"identifier": "$classic", "offset": content.index(value), "match": value} for value in matches]
        line = json.dumps({"path": str(path), "rules": [{"identifier": "B89_CRED_GITHUB_TOKEN", "strings": strings}]})
        ferrispector.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=0, stdout=line)
        self.assertEqual(ferrispector.process_file(self.config, path, self.state), "examined")
        return [event for event in events(self.config["events_path"]) if event.get("file_name") == name][-1]

    def test_same_secret_in_two_files_has_the_same_fingerprint(self):
        first = self.scan("a.env", SECRET)
        second = self.scan("notas.txt", SECRET)
        self.assertRegex(first["secret_fingerprint"], r"^[0-9a-f]{32}$")
        self.assertEqual(first["secret_fingerprint"], second["secret_fingerprint"])
        self.assertEqual(first["secret_count"], 1)
        self.assertEqual(first["secret_fingerprints"], first["secret_fingerprint"])

    def test_different_secrets_have_different_fingerprints_and_all_are_listed(self):
        single = self.scan("a.env", SECRET)
        both = self.scan("b.env", OTHER, SECRET, OTHER)
        self.assertNotEqual(single["secret_fingerprint"], both["secret_fingerprint"])
        self.assertEqual(both["secret_count"], 2)
        self.assertEqual(both["secret_fingerprints"].split(","), [both["secret_fingerprint"], single["secret_fingerprint"]])

    def test_no_plaintext_in_the_emitted_events(self):
        self.scan("a.env", SECRET, OTHER)
        raw = Path(self.config["events_path"]).read_text(encoding="utf-8")
        self.assertNotIn(SECRET, raw)
        self.assertNotIn(OTHER, raw)
        self.assertNotIn((self.data / ferrispector.SECRET_KEY_FILE).read_text(encoding="ascii").strip(), raw)

    def test_key_is_persisted_reused_and_regenerated_only_when_invalid(self):
        key = ferrispector.secret_fingerprint_key(self.config)
        stored = (self.data / ferrispector.SECRET_KEY_FILE).read_text(encoding="ascii").strip()
        self.assertRegex(stored, r"^[0-9a-f]{64}$")
        self.assertEqual(bytes.fromhex(stored), key)
        ferrispector._SECRET_KEYS.clear()
        self.assertEqual(ferrispector.secret_fingerprint_key(self.config), key)
        (self.data / ferrispector.SECRET_KEY_FILE).write_text("dañada\n", encoding="utf-8")
        ferrispector._SECRET_KEYS.clear()
        self.assertNotEqual(ferrispector.secret_fingerprint_key(self.config), key)

    def test_separate_installations_produce_different_fingerprints(self):
        self.assertNotEqual(ferrispector.secret_fingerprint(b"\x01" * 32, SECRET),
                            ferrispector.secret_fingerprint(b"\x02" * 32, SECRET))

    def test_normalization_and_parity_with_the_windows_agent(self):
        key = bytes(32)
        self.assertEqual(ferrispector.secret_fingerprint(key, f'  "{SECRET}"\t'),
                         ferrispector.secret_fingerprint(key, SECRET))
        self.assertEqual(ferrispector.normalize_secret("a\x00 \n b"), "a b")
        # Mismo valor de referencia que test-ferrispector-evidence.ps1.
        self.assertEqual(ferrispector.secret_fingerprint(key, "TOKEN=ghp_x"), "37a1b687279997c6174a5d692680999f")
        expected = hmac.new(key, b"TOKEN=ghp_x", hashlib.sha256).hexdigest()[:32]
        self.assertEqual(ferrispector.secret_fingerprint(key, "TOKEN=ghp_x"), expected)
        self.assertEqual(ferrispector.secret_evidence(key, [{"match": "  "}, {"match": ""}]), {})

    def test_fingerprint_list_is_capped(self):
        values = [{"match": f"secreto-{index}"} for index in range(40)]
        evidence = ferrispector.secret_evidence(bytes(32), values)
        self.assertEqual(evidence["secret_count"], 40)
        self.assertEqual(len(evidence["secret_fingerprints"].split(",")), ferrispector.MAX_SECRET_FINGERPRINTS)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{32}", item) for item in evidence["secret_fingerprints"].split(",")))


if __name__ == "__main__":
    unittest.main()
