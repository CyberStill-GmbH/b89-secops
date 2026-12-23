"""Linux pre-write channel: decision logic, redacted events, modes, rollback.

Kernel permission checks run only as root with fanotify permission events.
USBGuard device checks run only when the daemon can list rules. Otherwise those
cases skip and the decision tests still run.

  python3 -m unittest test_linux_prewrite -v
  sudo python3 -m unittest test_linux_prewrite -v
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "linux_prewrite", HERE.parent / "ferrispector" / "linux_prewrite.py")
hook = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hook)

TOKEN = "ghp_" + "Ab3" * 12
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
FORBIDDEN_NAME = "clientes-secretos.txt"


def permission_kernel():
    if sys.platform != "linux" or not ROOT:
        return False
    probe = hook.LinuxPrewrite({"mode": "audit"})
    return probe.permission_available()


def usbguard_daemon():
    return hook.UsbGuardController().available()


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
            [{"file_sha256": digest, "channel": "removable", "expires_at": past}],
            digest, "removable"))
        self.assertTrue(hook.exception_allows(
            [{"file_sha256": digest, "channel": "removable", "expires_at": future}],
            digest, "removable"))

    def test_events_distinguish_the_four_results_and_carry_no_path_or_content(self):
        classification = {
            "sha256": "cd" * 32, "extension": ".txt", "size": 40,
            "rules": ["B89_CRED_GITHUB_TOKEN"],
        }
        events = [
            hook.event_payload("detected", classification, "removable", endpoint="host"),
            hook.event_payload("blocked", classification, "egress", endpoint="host"),
            hook.event_payload("allowed_by_exception", classification, "removable", endpoint="host"),
            hook.event_payload("encrypted", classification, "removable", endpoint="host"),
        ]
        self.assertEqual([event["prevention_result"] for event in events], list(hook.RESULTS))
        blob = json.dumps(events)
        for leak in (FORBIDDEN_NAME, TOKEN, "/media/", "/home/", "watch/"):
            self.assertNotIn(leak, blob)
        for event in events:
            self.assertEqual(event["integration"], "b89_ferrispector")
            self.assertNotIn("path", event)
            self.assertNotIn("file_name", event)
            self.assertNotIn("content", event)

    def test_builtin_classifier_finds_the_synthetic_token(self):
        found = hook.classify_bytes(("token " + TOKEN).encode())
        self.assertIn("B89_CRED_GITHUB_TOKEN", found)
        self.assertEqual(hook.classify_bytes(b"lista de compras"), [])

    def test_usbguard_rules_block_storage_only_in_block_mode(self):
        self.assertIn("block with-interface 08:*:*", hook.usbguard_rules("block"))
        self.assertNotIn("block with-interface 08:*:*", hook.usbguard_rules("audit"))
        self.assertEqual(hook.usbguard_rules("off"), [])

    def test_usbguard_apply_and_rollback_restore_the_previous_rules(self):
        state = {"rules": ["1: allow"]}

        def runner(arguments):
            done = mock.Mock(returncode=0, stdout="", stderr="")
            if arguments[0] == "list-rules":
                done.stdout = "\n".join(state["rules"]) + ("\n" if state["rules"] else "")
            elif arguments[0] == "remove-rule":
                state["rules"] = [line for line in state["rules"]
                                  if not line.startswith(arguments[1] + ":")]
            elif arguments[0] == "append-rule":
                state["rules"].append(f"{len(state['rules']) + 1}: {arguments[1]}")
            return done

        controller = hook.UsbGuardController(runner=runner)
        self.assertTrue(controller.apply("block"))
        self.assertTrue(any("block with-interface 08:*:*" in line for line in state["rules"]))
        self.assertTrue(controller.rollback())
        self.assertTrue(any(line.endswith(": allow") or line.endswith(" allow") for line in state["rules"]))
        self.assertFalse(any("block with-interface 08:*:*" in line for line in state["rules"]))

    def test_mode_rollback_from_block_to_audit_allows(self):
        allow, result = hook.decide("block", True)
        self.assertFalse(allow)
        allow, result = hook.decide("audit", True)
        self.assertTrue(allow)
        self.assertEqual(result, "detected")
        allow, result = hook.decide("off", True)
        self.assertTrue(allow)
        self.assertIsNone(result)


@unittest.skipUnless(permission_kernel(), "needs root and fanotify permission events")
class KernelPermissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = pathlib.Path(tempfile.mkdtemp())
        self.watch = self.temp / "watch"
        self.egress = self.temp / "egress"
        self.watch.mkdir()
        self.egress.mkdir()
        self.events = self.temp / "events.jsonl"
        self.config = self.temp / "config.json"
        self.source = self.watch / FORBIDDEN_NAME
        self.source.write_text("token " + TOKEN)
        self.hook = None
        self.drives = []

    def tearDown(self):
        self.stop()
        for mount in self.drives:
            subprocess.run(["umount", str(mount)], check=False)
        shutil.rmtree(self.temp, ignore_errors=True)

    def write_config(self, mode, exceptions=None):
        payload = {
            "mode": mode,
            "watchRoots": [str(self.watch)],
            "egressRoots": [str(self.egress)],
            "eventsPath": str(self.events),
            "enabledRuleIds": ["B89_CRED_GITHUB_TOKEN"],
            "encryptFallback": False,
            "usbGuard": "off",
            "exceptions": exceptions or [],
        }
        self.config.write_text(json.dumps(payload), encoding="utf-8")

    def start(self, mode, exceptions=None):
        self.write_config(mode, exceptions)
        self.hook = subprocess.Popen(
            [sys.executable, str(HERE.parent / "ferrispector" / "linux_prewrite.py"),
             "run", "--config", str(self.config)])
        time.sleep(1.2)

    def stop(self):
        if self.hook:
            self.hook.terminate()
            try:
                self.hook.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.hook.kill()
                self.hook.wait()
            self.hook = None

    def drive(self):
        image = self.temp / "usb.img"
        with open(image, "wb") as stream:
            stream.truncate(16 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-F", str(image)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        mount = pathlib.Path("/media/rabbitdlp-prewrite")
        mount.mkdir(parents=True, exist_ok=True)
        subprocess.run(["mount", "-o", "loop", str(image), str(mount)], check=True)
        self.drives.append(mount)
        return mount

    def wait_result(self, result, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.events.exists():
                found = [json.loads(line) for line in self.events.read_text().splitlines()
                         if json.loads(line).get("prevention_result") == result]
                if found:
                    return found
            time.sleep(0.1)
        self.fail(f"no {result}: {self.events.read_text() if self.events.exists() else 'no events'}")

    def dest_holds_token(self, path):
        path = pathlib.Path(path)
        if not path.exists():
            return False
        return TOKEN.encode() in path.read_bytes()

    def assert_events_clean(self):
        text = self.events.read_text() if self.events.exists() else ""
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(FORBIDDEN_NAME, text)
        self.assertNotIn(str(self.watch), text)
        self.assertNotIn(str(self.egress), text)
        self.assertNotIn("/media/", text)

    def test_audit_records_a_copy_and_block_denies_with_no_bytes_on_dest(self):
        mount = self.drive()
        self.start("audit")
        dest = mount / "copia.txt"
        copied = subprocess.run(["cp", str(self.source), str(dest)])
        self.assertEqual(copied.returncode, 0)
        self.assertTrue(self.dest_holds_token(dest))
        self.wait_result("detected")
        self.assert_events_clean()
        self.stop()

        dest.unlink()
        self.start("block")
        blocked = subprocess.run(["cp", str(self.source), str(dest)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertFalse(self.dest_holds_token(dest))
        self.wait_result("blocked")
        self.assert_events_clean()

        egress_dest = self.egress / "salida.txt"
        blocked_egress = subprocess.run(["cp", str(self.source), str(egress_dest)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertNotEqual(blocked_egress.returncode, 0)
        self.assertFalse(self.dest_holds_token(egress_dest))
        self.stop()

        # Rollback to audit: the same copy is allowed again.
        self.start("audit")
        rolled = subprocess.run(["cp", str(self.source), str(dest)])
        self.assertEqual(rolled.returncode, 0)
        self.assertTrue(self.dest_holds_token(dest))
        self.wait_result("detected")
        self.stop()

        self.start("off")
        off_dest = mount / "off.txt"
        off = subprocess.run(["cp", str(self.source), str(off_dest)])
        self.assertEqual(off.returncode, 0)
        self.assertTrue(self.dest_holds_token(off_dest))

    def test_exception_allows_the_copy_in_block_mode(self):
        mount = self.drive()
        digest = hook.sha256_path(self.source)
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.start("block", exceptions=[{
            "file_sha256": digest, "channel": "removable", "expires_at": future,
        }])
        dest = mount / "concedido.txt"
        copied = subprocess.run(["cp", str(self.source), str(dest)])
        self.assertEqual(copied.returncode, 0)
        self.assertTrue(self.dest_holds_token(dest))
        self.wait_result("allowed_by_exception")
        self.assert_events_clean()

    def test_clean_file_is_not_denied_in_block_mode(self):
        mount = self.drive()
        clean = self.watch / "nota.txt"
        clean.write_text("lista de compras")
        self.start("block")
        dest = mount / "nota.txt"
        copied = subprocess.run(["cp", str(clean), str(dest)])
        self.assertEqual(copied.returncode, 0)
        self.assertEqual(dest.read_text(), "lista de compras")


@unittest.skipUnless(usbguard_daemon(), "USBGuard daemon cannot list rules on this host")
class UsbGuardLiveTests(unittest.TestCase):
    def test_block_then_rollback(self):
        controller = hook.UsbGuardController()
        before = controller.snapshot()
        self.assertTrue(controller.apply("block"))
        rules = controller.snapshot() or ""
        self.assertIn("08:", rules)
        self.assertTrue(controller.rollback())
        self.assertEqual(controller.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
