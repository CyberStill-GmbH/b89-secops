#!/usr/bin/env python3
"""Pruebas de la ingesta de message trace y de las reglas de transporte, sin tenant real."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
PKG = HERE.parent
sys.path.insert(0, str(PKG))
import mail_trace as mt  # noqa: E402

FIXTURE = HERE / "fixtures" / "message-traces.json"


def token(roles: list[str]) -> str:
    claims = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode().rstrip("=")
    return f"h.{claims}.s"


class IdentityAndRulesTests(unittest.TestCase):
    def test_identity_is_read_only_and_names_env_only(self):
        shape = mt.identity_shape()
        self.assertTrue(shape["read_only"])
        self.assertEqual(shape["permission"], "ExchangeMessageTrace.Read.All")
        self.assertEqual(shape["env"]["tenant_id"], "B89_MAIL_TRACE_TENANT_ID")
        blob = json.dumps(shape)
        self.assertNotIn("client_secret\":", blob.replace("client_secret_file", "secret_file_name"))
        self.assertNotRegex(blob, r"[0-9a-f]{8}-[0-9a-f]{4}-")

    def test_transport_rules_are_audit_first_and_external_only(self):
        planned = mt.planned_rules("Audit")
        self.assertEqual(len(planned), 4)
        self.assertTrue(all(rule["Mode"] == "Audit" for rule in planned))
        self.assertTrue(all(rule["SentToScope"] == "NotInOrganization" for rule in planned))
        for rule in planned:
            self.assertNotIn("IdMatch", rule["IncidentReportContent"])
            self.assertNotIn("AttachOriginalMail", rule["IncidentReportContent"])

    def test_block_mode_only_enforces_recognizable_credentials(self):
        planned = mt.planned_rules("Block")
        enforced = [rule for rule in planned if rule["Mode"] == "Enforce"]
        self.assertEqual(len(enforced), 2)
        self.assertTrue(all("Credenciales" in rule["Name"] for rule in enforced))


class MappingTests(unittest.TestCase):
    def setUp(self):
        self.payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.events = mt.events_from_fixture(self.payload, self.payload["org_domains"])

    def test_maps_audit_block_and_short_password_and_skips_internal_and_benign(self):
        kinds = {(event["rule_kind"], event["mail_action"], event["trace_id"][:8]) for event in self.events}
        self.assertEqual(len(self.events), 3)
        self.assertIn(("credential", "audit", "11111111"), kinds)
        self.assertIn(("credential", "blocked", "22222222"), kinds)
        self.assertIn(("short_password", "audit", "33333333"), kinds)

    def test_stored_events_drop_subject_body_paths_and_detail_data(self):
        dumped = json.dumps(self.events)
        for needle in (
            "clave sintetica", "ghp_SYNTHETIC", "PRIVATE KEY", "secrets.txt",
            "adjunto.txt", "password: Sintetica1", "Message Body", "IdMatch",
        ):
            self.assertNotIn(needle, dumped)
        for event in self.events:
            mt.assert_redacted(event)
            self.assertEqual(event["integration"], "b89_mail_dlp")
            self.assertEqual(event["recipient_scope"], "external")
            self.assertTrue(event["message_id_sha256"])
            self.assertNotIn("subject", event)
            self.assertNotIn("body", event)
            # Wazuh trata action/status/data/id como campos estáticos: el JSON no puede usarlos.
            for static_name in ("action", "status", "data", "id"):
                self.assertNotIn(static_name, event)


class RuntimeConfigTests(unittest.TestCase):
    def test_config_reads_environment_names_and_secret_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = pathlib.Path(tmp) / "mail-trace-secret"
            secret.write_text("synthetic-secret-value\n", encoding="utf-8")
            os.chmod(secret, stat.S_IRUSR | stat.S_IWUSR)
            env = {
                "B89_MAIL_TRACE_TENANT_ID": "00000000-0000-4000-8000-000000000001",
                "B89_MAIL_TRACE_CLIENT_ID": "00000000-0000-4000-8000-000000000002",
                "B89_MAIL_TRACE_CLIENT_SECRET_FILE": str(secret),
                "B89_MAIL_TRACE_ORG_DOMAINS": "empresa.example",
            }
            config = mt.load_runtime_config(env)
            self.assertEqual(config["org_domains"], ["empresa.example"])
            self.assertEqual(mt.read_secret_file(secret), "synthetic-secret-value")

    def test_missing_env_fails_closed(self):
        with self.assertRaises(mt.MailTraceError):
            mt.load_runtime_config({})

    def test_write_roles_are_rejected(self):
        with self.assertRaises(mt.MailTraceError):
            mt.assert_read_only_roles(
                ["ExchangeMessageTrace.Read.All", "Mail.Send"],
                "ExchangeMessageTrace.Read.All",
            )


class FixtureClientTests(unittest.TestCase):
    def test_live_collect_uses_injected_transport_and_redacts(self):
        payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
        calls = []

        def transport(method, url, headers, body=None):
            calls.append(url)
            if "oauth2/v2.0/token" in url:
                return 200, {"access_token": token(["ExchangeMessageTrace.Read.All"])}
            if url.endswith("/messageTraces") or "messageTraces?" in url:
                public = []
                for trace in payload["traces"]:
                    public.append({k: v for k, v in trace.items() if k not in ("body", "attachmentPath")})
                return 200, {"value": public}
            for trace_id, details in payload["details"].items():
                if trace_id in url:
                    return 200, {"value": details}
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            secret = pathlib.Path(tmp) / "mail-trace-secret"
            secret.write_text("synthetic-secret-value\n", encoding="utf-8")
            os.chmod(secret, 0o600)
            config = {
                "tenant_id": "00000000-0000-4000-8000-000000000001",
                "client_id": "00000000-0000-4000-8000-000000000002",
                "client_secret_file": secret,
                "org_domains": ["empresa.example"],
                "permission": "ExchangeMessageTrace.Read.All",
            }
            events = mt.collect_live(
                config, mt.GraphClient(transport=transport),
                "2026-12-18T00:00:00Z", "2026-12-18T23:59:59Z",
            )
        self.assertEqual(len(events), 3)
        self.assertTrue(all("graph.microsoft.com" in url or "login.microsoftonline.com" in url for url in calls))
        dumped = json.dumps(events)
        self.assertNotIn("Message Body", dumped)
        self.assertNotIn("ghp_SYNTHETIC", dumped)

    def test_cli_fixture_does_not_open_network(self):
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network")):
            with mock.patch("sys.stdout"):
                code = mt.main(["--fixture", str(FIXTURE), "--org-domains", "empresa.example"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
