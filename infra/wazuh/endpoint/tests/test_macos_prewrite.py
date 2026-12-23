"""Canal macOS previo a la escritura: decisión, eventos redactados, modos y rollback.

No carga una extensión del sistema firmada. El simulador AUTH cubre deny y
auditoría. El sondeo de Endpoint Security debe fallar cerrado en este runner.

  python3 -m unittest test_macos_prewrite -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "macos_prewrite", HERE.parent / "ferrispector" / "macos_prewrite.py")
hook = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hook)

TOKEN = "ghp_" + "Ab3" * 12
FORBIDDEN_NAME = "clientes-secretos.txt"


class DecisionTests(unittest.TestCase):
    def test_default_audit_records_and_allows(self):
        allow, result = hook.decide("audit", classified=True)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")

    def test_block_denies_when_the_hook_can(self):
        allow, result = hook.decide("block", classified=True, hook_can_deny=True)
        self.assertFalse(allow)
        self.assertEqual(result, "blocked")

    def test_block_falls_back_when_the_hook_cannot_deny(self):
        allow, result = hook.decide("block", classified=True, hook_can_deny=False)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")

    def test_off_allows_without_a_prevention_result(self):
        allow, result = hook.decide("off", classified=True)
        self.assertTrue(allow)
        self.assertIsNone(result)

    def test_exception_allows_and_is_named(self):
        allow, result = hook.decide("block", classified=True, exception=True)
        self.assertTrue(allow)
        self.assertEqual(result, "allowed_by_exception")

    def test_clean_file_is_left_alone(self):
        allow, result = hook.decide("block", classified=False)
        self.assertTrue(allow)
        self.assertIsNone(result)

    def test_expired_exception_does_not_allow(self):
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        future = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        digest = "ab" * 32
        self.assertFalse(hook.exception_allows(
            [{"file_sha256": digest, "channel": "macos_usb", "expires_at": past}],
            digest, "macos_usb"))
        self.assertTrue(hook.exception_allows(
            [{"file_sha256": digest, "channel": "macos_usb", "expires_at": future}],
            digest, "macos_usb"))

    def test_events_distinguish_the_four_results_and_carry_no_path_or_content(self):
        classification = {
            "sha256": "cd" * 32, "extension": ".txt", "size": 40,
            "rules": ["B89_CRED_GITHUB_TOKEN"],
        }
        events = [
            hook.event_payload("detected", classification, "macos_usb", endpoint="host"),
            hook.event_payload("blocked", classification, "macos_egress", endpoint="host"),
            hook.event_payload("allowed_by_exception", classification, "macos_usb", endpoint="host"),
            hook.event_payload("encrypted", classification, "macos_usb", endpoint="host"),
        ]
        self.assertEqual([event["prevention_result"] for event in events], list(hook.RESULTS))
        blob = json.dumps(events)
        for leak in (FORBIDDEN_NAME, TOKEN, "/Volumes/", "/Users/", "watch/"):
            self.assertNotIn(leak, blob)
        for event in events:
            self.assertEqual(event["integration"], "b89_ferrispector")
            self.assertEqual(event["event_type"], "macos_channel_control")
            self.assertNotIn("path", event)
            self.assertNotIn("file_name", event)
            self.assertNotIn("content", event)

    def test_builtin_classifier_finds_the_synthetic_token(self):
        found = hook.classify_bytes(("token " + TOKEN).encode())
        self.assertIn("B89_CRED_GITHUB_TOKEN", found)
        self.assertEqual(hook.classify_bytes(b"lista de compras"), [])

    def test_under_prefix_matches_the_os_separator(self):
        root = os.path.join("tmp", "Volumes", "USB")
        child = os.path.join(root, "copia.txt")
        sibling = os.path.join("tmp", "Volumes", "USB-other", "copia.txt")
        self.assertTrue(hook.under_prefix(child, [root]))
        self.assertFalse(hook.under_prefix(sibling, [root]))

    def test_probe_cannot_deny_without_endpoint_security(self):
        probe = hook.probe_endpoint_security()
        self.assertFalse(probe["hook_can_deny"])
        if sys.platform != "darwin":
            self.assertEqual(probe["code"], "PLATFORM_NOT_DARWIN")
        status = hook.status_payload({"mode": "audit"})
        self.assertEqual(status["default_mode"], "audit")
        self.assertFalse(status["hook_can_deny"])


class SimulatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = pathlib.Path(tempfile.mkdtemp())
        self.watch = self.temp / "watch"
        self.usb = self.temp / "Volumes" / "USB"
        self.egress = self.temp / "egress"
        self.watch.mkdir()
        self.usb.mkdir(parents=True)
        self.egress.mkdir()
        self.events = self.temp / "events.jsonl"
        self.source = self.watch / FORBIDDEN_NAME
        self.source.write_text("token " + TOKEN)
        self.config_path = self.temp / "config.json"

    def tearDown(self):
        shutil.rmtree(self.temp, ignore_errors=True)

    def controller(self, mode, es_available=True, exceptions=None, encrypt=False):
        payload = {
            "mode": mode,
            "watchRoots": [str(self.watch)],
            "egressRoots": [str(self.egress)],
            "removableMounts": [str(self.usb)],
            "eventsPath": str(self.events),
            "enabledRuleIds": ["B89_CRED_GITHUB_TOKEN"],
            "esAvailable": es_available,
            "encryptFallback": encrypt,
            "testEncryptMarker": encrypt,
            "exceptions": exceptions or [],
            "endpoint": "mac-prueba",
            "stateDir": str(self.temp),
        }
        self.config_path.write_text(json.dumps(payload), encoding="utf-8")
        return hook.MacPrewrite(payload)

    def dest_holds_token(self, path):
        path = pathlib.Path(path)
        if not path.exists():
            return False
        return TOKEN.encode() in path.read_bytes()

    def results(self):
        if not self.events.exists():
            return []
        return [json.loads(line)["prevention_result"] for line in self.events.read_text().splitlines()]

    def assert_events_clean(self):
        text = self.events.read_text() if self.events.exists() else ""
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(FORBIDDEN_NAME, text)
        self.assertNotIn(str(self.watch), text)
        self.assertNotIn(str(self.usb), text)
        self.assertNotIn(str(self.egress), text)
        self.assertNotIn("/Volumes/", text)

    def test_audit_records_a_copy_and_block_denies_with_no_bytes_on_dest(self):
        audit = self.controller("audit")
        dest = self.usb / "copia.txt"
        allow, result = audit.apply_copy(self.source, dest)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")
        self.assertTrue(self.dest_holds_token(dest))
        self.assertIn("detected", self.results())
        self.assert_events_clean()

        dest.unlink()
        blocked = self.controller("block", es_available=True)
        allow, result = blocked.apply_copy(self.source, dest)
        self.assertFalse(allow)
        self.assertEqual(result, "blocked")
        self.assertFalse(dest.exists())
        self.assertFalse(self.dest_holds_token(dest))
        self.assertIn("blocked", self.results())
        self.assert_events_clean()

        egress_dest = self.egress / "salida.txt"
        allow, result = blocked.apply_copy(self.source, egress_dest)
        self.assertFalse(allow)
        self.assertFalse(egress_dest.exists())

        rolled = self.controller("audit")
        allow, result = rolled.apply_copy(self.source, dest)
        self.assertTrue(allow)
        self.assertTrue(self.dest_holds_token(dest))

        off = self.controller("off")
        off_dest = self.usb / "off.txt"
        allow, result = off.apply_copy(self.source, off_dest)
        self.assertTrue(allow)
        self.assertIsNone(result)
        self.assertTrue(self.dest_holds_token(off_dest))

    def test_create_on_egress_is_denied_before_bytes_land(self):
        blocked = self.controller("block", es_available=True)
        dest = self.egress / "guardado.txt"
        allow, result = blocked.apply_create(
            dest, ("token " + TOKEN).encode(), source=self.source)
        self.assertFalse(allow)
        self.assertEqual(result, "blocked")
        self.assertFalse(dest.exists())

    def test_exception_allows_the_copy_in_block_mode(self):
        digest = hook.sha256_path(self.source)
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        controller = self.controller("block", exceptions=[{
            "file_sha256": digest, "channel": "macos_usb", "expires_at": future,
        }])
        dest = self.usb / "concedido.txt"
        allow, result = controller.apply_copy(self.source, dest)
        self.assertTrue(allow)
        self.assertEqual(result, "allowed_by_exception")
        self.assertTrue(self.dest_holds_token(dest))
        self.assert_events_clean()

    def test_clean_file_is_not_denied_in_block_mode(self):
        clean = self.watch / "nota.txt"
        clean.write_text("lista de compras")
        controller = self.controller("block")
        dest = self.usb / "nota.txt"
        allow, result = controller.apply_copy(clean, dest)
        self.assertTrue(allow)
        self.assertIsNone(result)
        self.assertEqual(dest.read_text(), "lista de compras")

    def test_without_es_block_falls_back_to_encrypt(self):
        controller = self.controller("block", es_available=False, encrypt=True)
        dest = self.usb / "cae.txt"
        allow, result = controller.apply_copy(self.source, dest)
        self.assertTrue(allow)
        self.assertEqual(result, "encrypted")
        self.assertFalse(dest.exists())
        self.assertTrue((self.usb / "cae.txt.rabbit").is_file())
        self.assertNotIn(TOKEN.encode(), (self.usb / "cae.txt.rabbit").read_bytes())
        self.assertIn("detected", self.results())
        self.assertIn("encrypted", self.results())
        self.assert_events_clean()

    def test_fallback_scan_encrypts_a_file_already_on_usb_when_es_is_absent(self):
        dest = self.usb / "ya-escrito.txt"
        dest.write_text("token " + TOKEN)
        controller = self.controller("block", es_available=False, encrypt=True)
        seen = controller.scan_fallback()
        self.assertIn("encrypted", seen)
        self.assertFalse(dest.exists())
        self.assert_events_clean()

    def test_mode_rollback_from_block_to_audit(self):
        self.controller("block")
        previous, current = hook.set_mode(self.config_path, "block")
        self.assertEqual(current, "block")
        hook.set_mode(self.config_path, "audit")
        previous, current = hook.rollback(self.config_path)
        self.assertEqual(current, "block")
        previous, current = hook.rollback(self.config_path)
        self.assertEqual(current, "audit")
        restored = json.loads(self.config_path.read_text())
        self.assertEqual(restored["mode"], "audit")
        allow, result = hook.decide(restored["mode"], True)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")


if __name__ == "__main__":
    unittest.main()
