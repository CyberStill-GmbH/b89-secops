#!/usr/bin/env python3
"""Scan synthetic cases with YARA-X 1.24.0, the version used by Ferrispector packages."""

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import yara_x

FERRISPECTOR = Path(__file__).resolve().parents[1] / "ferrispector"
RULE_ID = "B89_PII_EIGHT_DIGITS"
CONTEXTUAL_RULE_ID = "B89_PII_PERU_DNI_CONTEXTUAL"
spec = importlib.util.spec_from_file_location("ferrispector", FERRISPECTOR / "ferrispector.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


class EightDigitsRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        policy = (FERRISPECTOR / "policy" / "starter-credentials.yar").read_text(encoding="utf-8")
        cls.rules = yara_x.compile(policy)

    def test_matches_only_runs_of_exactly_eight_ascii_digits(self):
        cases = [
            ("whole file, leading zero", b"00123456", True),
            ("start of file", b"00123456; sintetico", True),
            ("end of file", b"sintetico: 00123456", True),
            ("bounded by letters", b"a00123456b", True),
            ("long run plus short run", b"100123456 0123456", False),
            ("ends in long run", b"folio: 001234567", False),
            ("starts with long run", b"001234567; sintetico", False),
            ("long run plus target", b"100123456 00123456", True),
            ("split by punctuation", b"0012-3456", False),
            ("full width digits", "００１２３４５６".encode(), False),
        ]
        for description, data, matches in cases:
            with self.subTest(description):
                rule_ids = {rule.identifier for rule in self.rules.scan(data).matching_rules}
                self.assertEqual(RULE_ID in rule_ids, matches)
                self.assertNotIn(CONTEXTUAL_RULE_ID, rule_ids)

    def test_preserves_contextual_rule(self):
        rule_ids = {rule.identifier for rule in self.rules.scan(b"DNI: 00123456").matching_rules}
        self.assertIn(RULE_ID, rule_ids)
        self.assertIn(CONTEXTUAL_RULE_ID, rule_ids)

    def test_remains_disabled_in_the_default_policy(self):
        self.assertNotIn(RULE_ID, agent.DEFAULT_RULES)


class ExtendedPolicyTests(unittest.TestCase):
    def test_applies_optional_rule_and_acknowledges_it_after_installing_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {
                "control_plane_url": "https://console.example.test",
                "agent_credential": "synthetic-token",
                "fingerprints_path": str(Path(directory) / "fingerprints.sha256"),
                "rules_path": str(FERRISPECTOR / "policy" / "starter-credentials.yar"),
            }
            response = {
                "revision": 3,
                "policyVersion": "1.1.0",
                "enabledRuleIds": [],
                "extendedEnabledRuleIds": [RULE_ID],
                "fingerprintsSha256": [],
                "quarantineExactFingerprints": False,
                "usbControl": {"enabled": False, "allowedGroups": []},
            }
            state = {"revision": 3, "policy_version": "1.1.0", "enabled_rule_ids": [], "files": {"report.txt": "old"}}
            request = Mock(side_effect=[response, {}])
            with patch.object(agent, "request_json", request):
                agent.sync_policy(config, state)
            self.assertEqual(state["enabled_rule_ids"], [RULE_ID])
            self.assertEqual(state["files"], {})
            self.assertEqual(request.call_args.kwargs["body"], {
                "revision": 3,
                "policyVersion": "1.1.0",
                "extendedAppliedRuleIds": [RULE_ID],
                "usbControl": {"status": "not-applicable", "code": "NOT_WINDOWS"},
            })


if __name__ == "__main__":
    unittest.main()

