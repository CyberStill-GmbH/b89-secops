#!/usr/bin/env python3
"""Autoactualización del agente Unix: oferta válida o no, descarga verificada, extracción segura,
lanzamiento del instalador fuera del servicio y confirmación al arrancar. Sin red, root ni systemd.

Run: python infra/wazuh/endpoint/tests/test_ferrispector_update.py
"""

import hashlib
import importlib.util
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ferrispector_update", HERE.parent / "ferrispector" / "ferrispector.py")
ferrispector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ferrispector)

IDENTITY = {"X-RabbitDLP-Agent-Version": "1.2.0", "X-RabbitDLP-Platform": "linux-x64"}


def package(version="1.3.0", platform="linux-x64", extra=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data, mode in [("manifest.json", json.dumps({"productVersion": version, "platform": platform}), 0o644),
                                 ("install-unix-endpoint.sh", "#!/bin/sh\n", 0o755),
                                 ("ferrispector.py", "# agent\n", 0o755), *extra]:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        data = Path(self.temp.name)
        self.events = data / "events.jsonl"
        self.config = {"events_path": str(self.events), "diagnostics_path": str(data / "diagnostics.log"),
                       "state_path": str(data / "state.json"), "control_plane_url": "https://soc.example.test",
                       "agent_credential": "x" * 43}
        self.state = {"files": {}}
        ferrispector.UPDATE["retry_at"] = 0.0
        ferrispector._AGENT_IDENTITY = dict(IDENTITY)

    def tearDown(self):
        ferrispector._AGENT_IDENTITY = None
        self.temp.cleanup()

    def events_of(self):
        if not self.events.exists():
            return []
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines() if line.strip()]

    def offer(self, body, **overrides):
        value = {"productVersion": "1.3.0", "platform": "linux-x64", "downloadPath": "/api/dlp/agent/package",
                 "packageSha256": hashlib.sha256(body).hexdigest()}
        value.update(overrides)
        return value

    def run_update(self, served, offer, platform="linux"):
        calls = []
        with mock.patch.object(ferrispector.urllib.request, "urlopen", lambda request, timeout: FakeResponse(served)), \
                mock.patch.object(ferrispector.sys, "platform", platform), \
                mock.patch.object(ferrispector.subprocess, "run", lambda command, **kw: calls.append(command)), \
                mock.patch.object(ferrispector.subprocess, "Popen", lambda command, **kw: calls.append(command)):
            result = ferrispector.maybe_update(self.config, self.state, offer, now=1000.0)
        return result, calls

    def test_rejects_same_older_other_platform_and_foreign_url(self):
        body = package()
        for offer in (self.offer(body, productVersion="1.2.0"), self.offer(body, productVersion="1.1.0"),
                      self.offer(body, platform="macos-arm64"), self.offer(body, downloadPath="https://evil.test/p"),
                      self.offer(body, packageSha256="zz")):
            self.assertFalse(ferrispector.update_offer_valid(offer), offer)
        self.assertGreater(ferrispector.compare_versions("1.10.0", "1.9.0"), 0)
        self.assertLess(ferrispector.compare_versions("1.3.0-rc.1", "1.3.0"), 0)
        self.assertIsNone(ferrispector.compare_versions("1.3", "1.3.0"))

    def test_linux_downloads_verifies_and_launches_upgrade_outside_the_sandbox(self):
        body = package()
        result, calls = self.run_update(body, self.offer(body))
        self.assertTrue(result)
        command = calls[0]
        self.assertEqual(command[:2], ["systemd-run", "--quiet"])
        self.assertIn("systemctl start b89-ferrispector.service", command[command.index("-c") + 1])
        script = Path(command[-2])
        self.assertEqual(script.name, "install-unix-endpoint.sh")
        self.assertTrue(script.is_file())
        if hasattr(script.stat(), "st_mode") and ferrispector.os.name == "posix":
            self.assertTrue(script.stat().st_mode & 0o100)
        self.assertEqual(self.state["update_pending"], {"from": "1.2.0", "to": "1.3.0"})
        self.assertEqual([event["event_type"] for event in self.events_of()], ["update_started"])
        # Nuevo arranque con la versión 1.3.0: confirma y limpia la descarga.
        ferrispector._AGENT_IDENTITY = {"X-RabbitDLP-Agent-Version": "1.3.0", "X-RabbitDLP-Platform": "linux-x64"}
        ferrispector.report_update(self.config, self.state)
        applied = self.events_of()[-1]
        self.assertEqual((applied["event_type"], applied["from_version"], applied["to_version"]),
                         ("update_applied", "1.2.0", "1.3.0"))
        self.assertNotIn("update_pending", self.state)
        self.assertFalse((Path(self.config["state_path"]).parent / "updates").exists())

    def test_macos_launches_in_its_own_session(self):
        body = package(platform="linux-x64")
        result, calls = self.run_update(body, self.offer(body), platform="darwin")
        self.assertTrue(result)
        self.assertEqual(calls[0][0], "/bin/sh")
        self.assertIn("launchctl bootstrap system", calls[0][2])

    def test_sha_mismatch_fails_and_waits_before_retrying(self):
        body = package()
        result, calls = self.run_update(b"tampered", self.offer(body))
        self.assertFalse(result)
        self.assertEqual(calls, [])
        failed = self.events_of()[-1]
        self.assertEqual((failed["event_type"], failed["error_code"]), ("update_failed", "UPDATE_SHA256_MISMATCH"))
        self.assertNotIn("update_pending", self.state)
        count = len(self.events_of())
        result, calls = self.run_update(body, self.offer(body))
        self.assertFalse(result)
        self.assertEqual(len(self.events_of()), count, "durante la espera no se reintenta")

    def test_manifest_mismatch_and_path_traversal_are_rejected(self):
        body = package(version="1.4.0")
        _, calls = self.run_update(body, self.offer(body))
        self.assertEqual(calls, [])
        self.assertEqual(self.events_of()[-1]["error_code"], "UPDATE_MANIFEST_MISMATCH")
        ferrispector.UPDATE["retry_at"] = 0.0
        evil = package(extra=[("../escape.sh", "x", 0o755)])
        _, calls = self.run_update(evil, self.offer(evil))
        self.assertEqual(calls, [])
        self.assertEqual(self.events_of()[-1]["error_code"], "UPDATE_ARCHIVE_INVALID")
        self.assertFalse((Path(self.temp.name) / "updates" / "escape.sh").exists())

    def test_failed_install_is_reported_at_startup(self):
        self.state["update_pending"] = {"from": "1.2.0", "to": "1.3.0"}
        ferrispector.report_update(self.config, self.state)
        failed = self.events_of()[-1]
        self.assertEqual((failed["event_type"], failed["error_code"]), ("update_failed", "UPDATE_INSTALL_FAILED"))


if __name__ == "__main__":
    unittest.main()
