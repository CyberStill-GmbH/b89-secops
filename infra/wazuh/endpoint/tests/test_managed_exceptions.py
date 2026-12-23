#!/usr/bin/env python3
"""Pruebas de excepciones administradas: aceptar, caducar, firma inválida y alcance.

Sin red, sin agentes PowerShell/Python y con datos sintéticos.

    python3 -m unittest dlp.tests.test_managed_exceptions -v
"""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "managed_exceptions", HERE.parent / "ferrispector" / "managed_exceptions.py"
)
mx = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mx)

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = mx.ed25519_public_key(SEED).hex()
OTHER_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
DEVICE = "endpoint-fin-01"
DOCUMENT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OTHER_DOCUMENT = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
RULE = "B89_CRED_GITHUB_TOKEN"
OTHER_RULE = "B89_CRED_SLACK_TOKEN"
CHANNEL = "usb"
NOW = 1_700_000_000


def grant(**overrides):
    issued = mx.issue_grant(
        seed=SEED,
        exception_id="exc-001",
        actor="platform-admin-1",
        device_id=DEVICE,
        channel=CHANNEL,
        document_sha256=DOCUMENT,
        rule_id=RULE,
        lifetime_seconds=300,
        now=NOW,
    )
    issued.update(overrides)
    return issued


def decide(item, **context):
    params = {
        "pinned_public_key": PUBLIC,
        "device_id": DEVICE,
        "channel": CHANNEL,
        "document_sha256": DOCUMENT,
        "rule_id": RULE,
        "now": NOW + 10,
    }
    params.update(context)
    grants = item if isinstance(item, list) else [item]
    return mx.decide(grants, **params)


class ManagedExceptionTests(unittest.TestCase):
    def test_rfc8032_empty_message_vector(self):
        signature = mx.ed25519_sign(SEED, b"")
        self.assertEqual(
            signature.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
            "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(mx.ed25519_verify(bytes.fromhex(PUBLIC), b"", signature))

    def test_default_is_enforcement_when_no_grant_exists(self):
        decision = mx.decide(
            [],
            pinned_public_key=PUBLIC,
            device_id=DEVICE,
            channel=CHANNEL,
            document_sha256=DOCUMENT,
            rule_id=RULE,
            now=NOW,
        )
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "NO_EXCEPTION")

    def test_valid_grant_is_accepted_offline(self):
        decision = decide(grant())
        self.assertEqual(decision["action"], "allow")
        self.assertEqual(decision["reason"], "ACCEPTED")
        self.assertEqual(decision["wazuh_rule_id"], "102214")
        event = mx.audit_event(decision, endpoint=DEVICE, channel=CHANNEL,
                               document_sha256=DOCUMENT, rule_id=RULE)
        self.assertEqual(event["event_type"], "allowed_by_exception")
        self.assertNotIn("path", event)
        self.assertNotIn("file_name", event)
        self.assertNotIn("content", event)

    def test_expired_grant_fails_closed(self):
        decision = decide(grant(), now=NOW + 300)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "EXPIRED")
        self.assertEqual(decision["wazuh_rule_id"], "102215")

    def test_not_yet_valid_grant_fails_closed(self):
        decision = decide(grant(), now=NOW - 1)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "EXPIRED")

    def test_bad_signature_fails_closed(self):
        tampered = grant()
        tampered["signature"] = "00" * 64
        decision = decide(tampered)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "BAD_SIGNATURE")
        self.assertEqual(decision["wazuh_rule_id"], "102216")

    def test_grant_signed_by_another_key_fails_closed(self):
        foreign = mx.issue_grant(
            seed=OTHER_SEED,
            exception_id="exc-foreign",
            actor="platform-admin-1",
            device_id=DEVICE,
            channel=CHANNEL,
            document_sha256=DOCUMENT,
            rule_id=RULE,
            now=NOW,
        )
        decision = decide(foreign)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "BAD_SIGNATURE")

    def test_tampered_scope_breaks_the_signature(self):
        tampered = grant()
        tampered["device_id"] = "endpoint-other"
        decision = decide(tampered)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "BAD_SIGNATURE")

    def test_wrong_device_fails_closed(self):
        decision = decide(grant(), device_id="endpoint-other")
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "WRONG_SCOPE")
        self.assertEqual(decision["wazuh_rule_id"], "102217")

    def test_wrong_document_fails_closed(self):
        decision = decide(grant(), document_sha256=OTHER_DOCUMENT)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "WRONG_SCOPE")

    def test_wrong_rule_fails_closed(self):
        decision = decide(grant(), rule_id=OTHER_RULE)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "WRONG_SCOPE")

    def test_wrong_channel_fails_closed(self):
        decision = decide(grant(), channel="smb")
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "WRONG_SCOPE")

    def test_rule_only_scope_does_not_cover_another_rule(self):
        issued = mx.issue_grant(
            seed=SEED,
            exception_id="exc-rule",
            actor="platform-admin-1",
            device_id=DEVICE,
            channel=CHANNEL,
            rule_id=RULE,
            now=NOW,
        )
        allowed = decide(issued, document_sha256=OTHER_DOCUMENT)
        self.assertEqual(allowed["action"], "allow")
        denied = decide(issued, rule_id=OTHER_RULE)
        self.assertEqual(denied["action"], "enforce")
        self.assertEqual(denied["reason"], "WRONG_SCOPE")

    def test_non_admin_issuer_fails_closed_even_with_valid_signature(self):
        issued = mx.issue_grant(
            seed=SEED,
            exception_id="exc-soc",
            actor="soc-lead-1",
            device_id=DEVICE,
            channel=CHANNEL,
            document_sha256=DOCUMENT,
            rule_id=RULE,
            now=NOW,
            issuer_role="b89.soc.lead",
        )
        decision = decide(issued)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "ISSUER_NOT_PLATFORM_ADMIN")

    def test_revoked_grant_fails_closed(self):
        issued = mx.issue_grant(
            seed=SEED,
            exception_id="exc-revoked",
            actor="platform-admin-1",
            device_id=DEVICE,
            channel=CHANNEL,
            document_sha256=DOCUMENT,
            rule_id=RULE,
            now=NOW,
            revoked=True,
        )
        decision = decide(issued)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "REVOKED")

    def test_missing_pinned_key_fails_closed(self):
        decision = decide(grant(), pinned_public_key=None)
        self.assertEqual(decision["action"], "enforce")
        self.assertEqual(decision["reason"], "KEY_NOT_PINNED")

    def test_public_key_pin_rejects_a_second_key(self):
        pinned = mx.pin_public_key(None, PUBLIC)
        self.assertEqual(pinned, PUBLIC)
        with self.assertRaises(ValueError):
            mx.pin_public_key(pinned, mx.ed25519_public_key(OTHER_SEED).hex())

    def test_wildcard_device_is_rejected(self):
        issued = grant()
        issued["device_id"] = "*"
        decision = decide(issued)
        self.assertEqual(decision["action"], "enforce")


if __name__ == "__main__":
    unittest.main()
