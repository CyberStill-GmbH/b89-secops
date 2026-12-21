#!/usr/bin/env python3
"""text-v1 fingerprint wiring in the Unix agent. No YARA-X binary and no root.

Run: python infra/wazuh/endpoint/tests/test_text_fingerprint_agent.py
"""

import hashlib
import importlib.util
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ferrispector", HERE.parent / "ferrispector" / "ferrispector.py")
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)

FP = "text-v1:" + "ab" * 32
OTHER = "text-v1:" + "cd" * 32
SECRET = "clausula reservada 88421"
PDF = b"%PDF-1.4\n" + SECRET.encode("utf-8") + b"\n"


def events(path):
    target = Path(path)
    if not target.is_file():
        return []
    return [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]


def answer(payload, code=0):
    return types.SimpleNamespace(returncode=code, stdout=json.dumps(payload) + "\n", stderr="")


class TextFingerprintAgentTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.secret_dir = self.root / "carpeta-secreta-dlp"
        self.secret_dir.mkdir()
        (self.data / "fingerprints.sha256").write_text("", encoding="utf-8")
        (self.data / "rules.yarc").write_bytes(b"rules")
        self.config = {
            "events_path": str(self.data / "events.jsonl"),
            "fingerprints_path": str(self.data / "fingerprints.sha256"),
            "quarantine_path": str(self.data / "quarantine"),
            "rules_path": str(self.data / "rules.yarc"),
            "yara_path": str(self.data / "yr"),
            "state_path": str(self.data / "state.json"),
            "watch_roots": [str(self.secret_dir)],
        }
        self.state = {
            "files": {}, "revision": 7, "policy_sha256": "f" * 64, "remote_policy_ready": True,
            "enabled_rule_ids": [], "policy_version": "1.0.0", "quarantine_exact_fingerprints": False,
        }
        self.calls = []
        self.original_run = agent.subprocess.run
        self.fingerprint_payload = {"status": "fingerprinted", "fingerprint": FP}
        agent.subprocess.run = self.run_tool
        self.recipient = agent.GUARD["recipient"]
        agent.GUARD["recipient"] = "age1" + "a" * 58

    def tearDown(self):
        agent.subprocess.run = self.original_run
        agent.GUARD["recipient"] = self.recipient
        self.temp.cleanup()

    def run_tool(self, argv, **kwargs):
        command = list(argv)
        self.calls.append((command, kwargs.get("timeout")))
        if len(command) > 1 and command[1] == "fingerprint":
            self.assertEqual(kwargs.get("timeout"), agent.TEXT_FINGERPRINT_TIMEOUT_SECONDS)
            self.assertNotIn("--identity", command)
            self.assertTrue(Path(command[command.index("--in") + 1]).is_file())
            if isinstance(self.fingerprint_payload, BaseException):
                raise self.fingerprint_payload
            return answer(self.fingerprint_payload)
        if len(command) > 1 and command[1] == "protect":
            return answer({"status": "encrypted", "code": "ENCRYPTED", "protected_sha256": "ab" * 32})
        if len(command) > 1 and command[1] == "extract-text":
            return answer({"status": "skipped"})
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def write_pdf(self, name="acuerdo-interno.pdf", body=PDF):
        path = self.secret_dir / name
        path.write_bytes(body)
        return path

    def catalog(self, *values):
        target = agent.text_fingerprint_catalog_path(self.config)
        lines = ["# catalog", *values]
        target.write_text("\n".join(lines) + "\n", encoding="ascii")
        return target

    def assert_redacted(self):
        # B89: los hallazgos llevan file_path/file_name a propósito (evidencia del archivo, 1.4.x);
        # lo que nunca debe salir es el contenido del documento.
        written = Path(self.config["events_path"]).read_text(encoding="utf-8")
        self.assertNotIn(SECRET, written)

    def fingerprint_calls(self):
        return [command for command, _timeout in self.calls if len(command) > 1 and command[1] == "fingerprint"]

    def test_empty_catalog_does_not_start_the_helper(self):
        self.write_pdf()
        self.assertEqual(agent.process_file(self.config, self.write_pdf(), self.state), "examined")
        self.assertEqual(self.fingerprint_calls(), [])
        self.assertEqual(events(self.config["events_path"]), [])

    def test_match_alerts_without_quarantine_or_leaking_the_document(self):
        path = self.write_pdf()
        self.catalog(FP)
        self.state["quarantine_exact_fingerprints"] = True
        self.assertEqual(agent.process_file(self.config, path, self.state), "examined")
        found = events(self.config["events_path"])
        self.assertEqual([event["event_type"] for event in found], ["match"])
        self.assertEqual(found[0]["yara_rule_id"], agent.TEXT_FINGERPRINT_RULE)
        self.assertEqual(found[0]["text_fingerprint"], FP)
        self.assertNotIn("quarantine_status", found[0])
        self.assertTrue(path.is_file())
        self.assert_redacted()
        self.assertEqual(agent.process_file(self.config, path, self.state), "cache_hit")
        self.assertEqual(len(self.fingerprint_calls()), 1)

    def test_non_document_is_not_fingerprinted(self):
        self.catalog(FP)
        plain = self.secret_dir / "notas.txt"
        plain.write_text(SECRET, encoding="utf-8")
        self.assertEqual(agent.process_file(self.config, plain, self.state), "examined")
        self.assertEqual(self.fingerprint_calls(), [])
        self.assertEqual(events(self.config["events_path"]), [])

    def test_quarantine_works_when_fchmod_is_missing(self):
        # Windows Python 3.12 has no os.fchmod. Quarantine writes its record with atomic_json.
        path = self.write_pdf()
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.data / "fingerprints.sha256").write_text(file_hash + "\n", encoding="ascii")
        self.catalog(FP)
        self.fingerprint_payload = {"status": "failed", "code": "no_text"}
        self.state["quarantine_exact_fingerprints"] = True
        # Windows Python 3.12 has no os.fchmod, so the test must not read it first.
        had_fchmod = hasattr(agent.os, "fchmod")
        saved = getattr(agent.os, "fchmod", None)
        try:
            if had_fchmod:
                del agent.os.fchmod
            self.assertFalse(hasattr(agent.os, "fchmod"))
            self.assertEqual(agent.process_file(self.config, path, self.state), "examined")
        finally:
            if had_fchmod:
                agent.os.fchmod = saved
        found = events(self.config["events_path"])
        self.assertEqual([event["yara_rule_id"] for event in found], ["B89_DLP_EXACT_FILE_FINGERPRINT"])
        self.assertEqual(found[0]["quarantine_status"], "quarantined")
        self.assertFalse(path.exists())
        records = Path(self.config["quarantine_path"]) / "records"
        self.assertEqual(list(records.glob(".ferrispector-*")), [])

    def test_soft_miss_keeps_the_exact_sha256_catalog(self):
        path = self.write_pdf()
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.data / "fingerprints.sha256").write_text(file_hash + "\n", encoding="ascii")
        self.catalog(FP)
        self.fingerprint_payload = {"status": "failed", "code": "no_text"}
        self.state["quarantine_exact_fingerprints"] = True
        for code in ("no_text", "encrypted_document", "unsupported_format"):
            with self.subTest(code=code):
                self.fingerprint_payload = {"status": "failed", "code": code}
                if path.exists():
                    path.write_bytes(PDF)
                else:
                    path = self.write_pdf()
                    file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                    (self.data / "fingerprints.sha256").write_text(file_hash + "\n", encoding="ascii")
                self.state["files"] = {}
                Path(self.config["events_path"]).write_text("", encoding="utf-8")
                agent.process_file(self.config, path, self.state)
                found = events(self.config["events_path"])
                self.assertEqual([event["yara_rule_id"] for event in found], ["B89_DLP_EXACT_FILE_FINGERPRINT"])
                self.assertEqual(found[0]["quarantine_status"], "quarantined")
                self.assertFalse(any(event["event_type"] == "scan_error" for event in found))
                self.assertFalse(path.exists())

    def test_hard_failure_does_not_encrypt_or_quarantine_by_itself(self):
        path = self.write_pdf()
        self.catalog(FP)
        self.state["quarantine_exact_fingerprints"] = True
        cases = {
            "limit_exceeded": "TEXT_FINGERPRINT_LIMIT",
            "invalid_document": "TEXT_FINGERPRINT_INVALID",
            "timed_out": "TEXT_FINGERPRINT_TIMEOUT",
            "extractor_failed": "TEXT_FINGERPRINT_FAILED",
            "unreadable_document": "TEXT_FINGERPRINT_FAILED",
            "USAGE": "TEXT_FINGERPRINT_FAILED",
        }
        for tool_code, error_code in cases.items():
            with self.subTest(tool_code=tool_code):
                self.fingerprint_payload = {"status": "failed", "code": tool_code}
                self.state["files"] = {}
                self.calls.clear()
                Path(self.config["events_path"]).write_text("", encoding="utf-8")
                self.assertEqual(agent.process_file(self.config, path, self.state), "failed")
                found = events(self.config["events_path"])
                self.assertEqual([(event["event_type"], event.get("error_code"), event.get("yara_rule_id")) for event in found],
                                 [("scan_error", error_code, None)])
                self.assertTrue(path.is_file())
                self.assertFalse(any(command[1] == "protect" for command, _timeout in self.calls if len(command) > 1))

    def test_timeout_uses_the_scan_error_path(self):
        path = self.write_pdf()
        self.catalog(FP)
        self.fingerprint_payload = agent.subprocess.TimeoutExpired(["rabbitdlp-protect"], 12)
        self.assertEqual(agent.process_file(self.config, path, self.state), "failed")
        found = events(self.config["events_path"])
        self.assertEqual(found[0]["error_code"], "TEXT_FINGERPRINT_TIMEOUT")
        self.assertTrue(path.is_file())

    def test_corrupt_catalog_fails_a_document_and_not_a_plain_file(self):
        self.catalog("not-a-fingerprint")
        pdf = self.write_pdf()
        plain = self.secret_dir / "notas.txt"
        plain.write_text("hola", encoding="utf-8")
        self.assertEqual(agent.process_file(self.config, plain, self.state), "examined")
        self.assertEqual(events(self.config["events_path"]), [])
        self.state["files"] = {}
        self.assertEqual(agent.process_file(self.config, pdf, self.state), "failed")
        self.assertEqual(events(self.config["events_path"])[0]["error_code"], "TEXT_FINGERPRINT_FAILED")

    def test_removable_match_encrypts_and_a_failure_does_not(self):
        path = self.write_pdf()
        self.catalog(FP)
        agent.protect_removable_file(self.config, self.state, path)
        found = events(self.config["events_path"])
        self.assertIn("file_protection", [event["event_type"] for event in found])
        match = next(event for event in found if event["event_type"] == "match")
        self.assertEqual(match["text_fingerprint"], FP)
        protection = next(event for event in found if event["event_type"] == "file_protection")
        self.assertEqual(protection["yara_rule_id"], agent.TEXT_FINGERPRINT_RULE)
        self.assertTrue(any(len(command) > 1 and command[1] == "protect" for command, _timeout in self.calls))
        self.assert_redacted()

        self.calls.clear()
        Path(self.config["events_path"]).write_text("", encoding="utf-8")
        self.fingerprint_payload = {"status": "failed", "code": "invalid_document"}
        agent.protect_removable_file(self.config, self.state, path)
        found = events(self.config["events_path"])
        self.assertEqual([event["event_type"] for event in found], ["scan_error"])
        self.assertFalse(any(len(command) > 1 and command[1] == "protect" for command, _timeout in self.calls))
        self.assertTrue(path.is_file())

    def test_catalog_miss_is_silent(self):
        path = self.write_pdf()
        self.catalog(OTHER)
        self.assertEqual(agent.process_file(self.config, path, self.state), "examined")
        self.assertEqual(events(self.config["events_path"]), [])
        self.assertEqual(len(self.fingerprint_calls()), 1)


class TextFingerprintPolicyTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        rules = HERE.parent / "ferrispector" / "policy" / "starter-credentials.yar"
        self.config = {
            "control_plane_url": "https://console.example.test",
            "agent_credential": "synthetic-token",
            "fingerprints_path": str(self.root / "fingerprints.sha256"),
            "rules_path": str(rules),
            "events_path": str(self.root / "events.jsonl"),
        }
        (self.root / "fingerprints.sha256").write_text("aa" * 32 + "\n", encoding="ascii")

    def tearDown(self):
        self.temp.cleanup()

    def policy(self, **extra):
        body = {
            "revision": 4,
            "policyVersion": "1.3.0",
            "enabledRuleIds": [],
            "fingerprintsSha256": [],
            "quarantineExactFingerprints": False,
            "usbControl": {"enabled": False, "allowedGroups": []},
        }
        body.update(extra)
        return body

    def sync(self, body, state=None):
        state = state if state is not None else {
            "revision": 4, "policy_version": "1.3.0", "enabled_rule_ids": [], "files": {"a.txt": "old"},
        }
        request = Mock(side_effect=[body, {}])
        with patch.object(agent, "request_json", request):
            agent.sync_policy(self.config, state)
        return state, request

    def test_policy_hash_is_unchanged_until_a_text_catalog_exists(self):
        empty = agent.policy_hash(self.config, ["B89_CRED_GITHUB_TOKEN"], ["ab" * 32], "1.0.0")
        same = agent.policy_hash(self.config, ["B89_CRED_GITHUB_TOKEN"], ["ab" * 32], "1.0.0", ())
        changed = agent.policy_hash(self.config, ["B89_CRED_GITHUB_TOKEN"], ["ab" * 32], "1.0.0", [FP])
        self.assertEqual(empty, same)
        self.assertNotEqual(empty, changed)

    def test_present_catalog_is_normalized_acknowledged_and_rescans(self):
        state, request = self.sync(self.policy(fingerprintsTextV1=["text-v1:" + "AB" * 32, FP]))
        stored = agent.text_fingerprint_catalog_path(self.config).read_text(encoding="ascii")
        self.assertIn(FP + "\n", stored)
        self.assertNotIn("AB", stored)
        self.assertEqual(state["text_fingerprints"], [FP])
        self.assertEqual(state["files"], {})
        self.assertEqual(request.call_args.kwargs["body"]["textFingerprintsApplied"], 1)

    def test_omitted_field_keeps_the_local_catalog(self):
        target = agent.text_fingerprint_catalog_path(self.config)
        target.write_text(FP + "\n", encoding="ascii")
        state, request = self.sync(self.policy(), state={
            "revision": 4, "policy_version": "1.3.0", "enabled_rule_ids": [], "files": {"a.txt": "old"},
            "text_fingerprints": [FP],
        })
        self.assertEqual(target.read_text(encoding="ascii"), FP + "\n")
        self.assertEqual(state["files"], {"a.txt": "old"})
        self.assertNotIn("textFingerprintsApplied", request.call_args.kwargs["body"])

    def test_empty_list_clears_the_catalog(self):
        target = agent.text_fingerprint_catalog_path(self.config)
        target.write_text(FP + "\n", encoding="ascii")
        state, request = self.sync(self.policy(fingerprintsTextV1=[]), state={
            "revision": 4, "policy_version": "1.3.0", "enabled_rule_ids": [], "files": {},
            "text_fingerprints": [FP],
        })
        self.assertEqual(state["text_fingerprints"], [])
        self.assertNotIn(FP, target.read_text(encoding="ascii"))
        self.assertEqual(request.call_args.kwargs["body"]["textFingerprintsApplied"], 0)

    def test_invalid_catalog_is_not_applied(self):
        before = (self.root / "fingerprints.sha256").read_text(encoding="ascii")
        cases = [
            {"fingerprintsTextV1": None},
            {"fingerprintsTextV1": "text-v1:" + "ab" * 32},
            {"fingerprintsTextV1": ["nope"]},
            {"fingerprintsTextV1": ["text-v1:" + "ab" * 32] * 100001},
        ]
        for extra in cases:
            with self.subTest(extra=list(extra)[0] if False else extra["fingerprintsTextV1"].__class__.__name__):
                state, _request = self.sync(self.policy(**extra), state={
                    "revision": 1, "policy_version": "1.0.0", "enabled_rule_ids": ["B89_CRED_GITHUB_TOKEN"],
                    "files": {"a.txt": "old"},
                })
                self.assertEqual(state["revision"], 1)
                self.assertEqual(state["files"], {"a.txt": "old"})
                self.assertFalse(agent.text_fingerprint_catalog_path(self.config).exists())
                self.assertEqual((self.root / "fingerprints.sha256").read_text(encoding="ascii"), before)
                found = events(self.config["events_path"])
                self.assertTrue(any(event["event_type"] == "policy_sync_error" for event in found))
                Path(self.config["events_path"]).write_text("", encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
