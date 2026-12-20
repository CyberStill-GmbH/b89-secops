#!/usr/bin/env python3
"""Permiso temporal (bypass) del agente Unix: inicio, vencimiento monotónico, retirada, reemplazo
y formato desconocido. Sin YARA-X ni root.

Run: python infra/wazuh/endpoint/tests/test_ferrispector_bypass.py
"""

import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ferrispector_bypass", HERE.parent / "ferrispector" / "ferrispector.py")
ferrispector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ferrispector)

ID1 = "11111111-1111-4111-8111-111111111111"
ID2 = "22222222-2222-4222-8222-222222222222"


class BypassTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        data = Path(self.temp.name)
        self.events = data / "events.jsonl"
        self.config = {"events_path": str(self.events), "diagnostics_path": str(data / "diagnostics.log")}
        self.state = {"files": {"/x": "1:1"}}
        ferrispector.BYPASS.update({"id": None, "controls": frozenset(), "deadline": 0.0, "granted_seconds": 0})

    def tearDown(self):
        self.temp.cleanup()

    def last_event(self):
        lines = [line for line in self.events.read_text(encoding="utf-8").splitlines() if line.strip()]
        return json.loads(lines[-1])

    def test_starts_expires_and_rescans(self):
        t0 = time.monotonic()
        ferrispector.update_bypass(self.config, self.state,
                                   {"id": ID1, "controls": ["quarantine"], "remainingSeconds": 300}, now=t0)
        self.assertTrue(ferrispector.bypass_active("quarantine", now=t0 + 10))
        self.assertFalse(ferrispector.bypass_active("usb", now=t0 + 10))
        self.assertEqual(self.last_event()["event_type"], "bypass_started")
        self.assertEqual(ferrispector.ack_body(self.state, 1, "1.0.0")["bypass"], {"id": ID1, "status": "active"})
        # La misma concesión nunca alarga el plazo.
        ferrispector.update_bypass(self.config, self.state,
                                   {"id": ID1, "controls": ["quarantine"], "remainingSeconds": 28800}, now=t0 + 100)
        self.assertEqual(ferrispector.BYPASS["deadline"], t0 + 300)
        ferrispector.expire_bypass(self.config, self.state, now=t0 + 300)
        self.assertIsNone(ferrispector.BYPASS["id"])
        self.assertEqual(self.last_event()["bypass_end_reason"], "expired")
        self.assertEqual(self.state["files"], {})
        self.assertNotIn("bypass", ferrispector.ack_body(self.state, 1, "1.0.0"))

    def test_revoked_and_replaced(self):
        ferrispector.update_bypass(self.config, self.state,
                                   {"id": ID1, "controls": ["usb"], "remainingSeconds": 60}, now=0.0)
        ferrispector.update_bypass(self.config, self.state,
                                   {"id": ID2, "controls": ["usb", "quarantine"], "remainingSeconds": 60}, now=1.0)
        self.assertEqual(ferrispector.BYPASS["id"], ID2)
        ferrispector.update_bypass(self.config, self.state, None, now=2.0)
        self.assertIsNone(ferrispector.BYPASS["id"])
        self.assertEqual(self.last_event()["bypass_end_reason"], "revoked")

    def test_invalid_grant_never_relaxes_controls(self):
        for bad in ({"id": "x", "controls": ["quarantine"], "remainingSeconds": 60},
                    {"id": ID1, "controls": ["camera"], "remainingSeconds": 60},
                    {"id": ID1, "controls": ["quarantine"], "remainingSeconds": 999999},
                    {"id": ID1, "controls": ["quarantine"], "remainingSeconds": True},
                    {"id": ID1, "controls": [], "remainingSeconds": 60}, "nope"):
            ferrispector.update_bypass(self.config, self.state, bad, now=0.0)
            self.assertIsNone(ferrispector.BYPASS["id"], bad)


if __name__ == "__main__":
    unittest.main()
