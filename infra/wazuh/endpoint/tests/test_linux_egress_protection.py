"""Encrypts for real what is copied to a removable drive on Linux.

Needs root, loop devices and an extracted linux package:
  RABBITDLP_PACKAGE=/package python3 -m unittest test_linux_egress_protection -v
Without them only the unit tests run.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ferrispector_egress", HERE.parent / "ferrispector" / "ferrispector.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

PACKAGE = os.environ.get("RABBITDLP_PACKAGE")
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
# Built in parts so the repository never holds something shaped like a real credential.
TOKEN = "ghp_" + "Ab3" * 12
KEY = "age1" + "q" * 58


class UnitTests(unittest.TestCase):
    def test_removable_mounts(self):
        text = ("/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/ana/MI\\040USB vfat rw 0 0\n"
                "/dev/sdc1 /mnt/externo ext4 rw 0 0\n/dev/sdd1 /mnt/interno ext4 rw 0 0\n"
                "/dev/sde1 /home/ana ext4 rw 0 0\ntmpfs /run/media/x tmpfs rw 0 0\n")
        self.assertEqual(agent.removable_mounts_in(text, lambda mount: mount != "/mnt/interno"),
                         {"/media/ana/MI USB", "/mnt/externo"})

    def test_first_key_is_pinned_and_status_is_acknowledged(self):
        with tempfile.TemporaryDirectory() as folder:
            data = pathlib.Path(folder)
            (data / "rabbitdlp-protect").write_text("")
            config = {"state_path": str(data / "state.json"), "yara_path": str(data / "yr")}
            events = []
            guard = mock.Mock(is_alive=lambda: True)
            with mock.patch.object(agent.sys, "platform", "linux"), \
                    mock.patch.object(agent, "emit", lambda _config, event: events.append(event)), \
                    mock.patch.object(agent, "protect_tool", lambda *_: {"status": "ok"}), \
                    mock.patch.object(agent, "RemovableGuard", lambda *_: guard), \
                    mock.patch.dict(agent.GUARD, {"thread": None}), mock.patch.dict(agent.EGRESS):
                state = {"egress_protection": {"mode": "egress", "recipient": KEY}}
                agent.apply_egress_protection(config, state)
                self.assertEqual(agent.ack_body(state, 1, "1.0.0")["egressProtection"],
                                 {"status": "active", "code": None})
                # Another key from the console: keeps encrypting with the first one and says so.
                state = {"egress_protection": {"mode": "egress", "recipient": KEY[:-1] + "p"}}
                agent.apply_egress_protection(config, state)
                self.assertEqual(agent.GUARD["recipient"], KEY)
                self.assertIs(agent.GUARD["thread"], guard)
                self.assertEqual(agent.ack_body(state, 2, "1.0.0")["egressProtection"],
                                 {"status": "error", "code": "RECIPIENT_PIN_MISMATCH"})
                agent.apply_egress_protection(config, state)
                self.assertEqual([event["error_code"] for event in events], ["RECIPIENT_PIN_MISMATCH"])
                agent.apply_egress_protection(config, {"egress_protection": {"mode": "off"}})
                self.assertIsNone(agent.GUARD["thread"])
                self.assertNotIn("egressProtection", agent.ack_body({}, 3, "1.0.0"))

    def test_macos_says_it_does_not_encrypt(self):
        with mock.patch.object(agent.sys, "platform", "darwin"), mock.patch.dict(agent.EGRESS):
            agent.apply_egress_protection({}, {"egress_protection": {"mode": "egress", "recipient": KEY}})
            self.assertEqual(agent.EGRESS, {"status": "not-applicable", "code": "MACOS_UNSUPPORTED"})


@unittest.skipUnless(PACKAGE and ROOT and sys.platform == "linux", "needs root and RABBITDLP_PACKAGE")
class RealDriveTests(unittest.TestCase):
    def run_tool(self, *arguments):
        done = subprocess.run([str(self.tool), *arguments], stdout=subprocess.PIPE, text=True)
        return json.loads(done.stdout.strip().splitlines()[-1])

    def setUp(self):
        self.temp = pathlib.Path(tempfile.mkdtemp())
        self.tool = pathlib.Path(PACKAGE, "bin/rabbitdlp-protect")
        self.drives = []
        self.service = None
        watched = self.temp / "watched"
        watched.mkdir()
        (self.temp / "data").mkdir()
        self.events = self.temp / "data/events.jsonl"
        self.key = self.temp / "key.txt"
        self.recipient = re.search(r"age1[0-9a-z]{58}", json.dumps(
            self.run_tool("keygen", "--out", str(self.key)))).group()
        self.config = self.temp / "config.json"
        subprocess.run([sys.executable, str(HERE.parent / "ferrispector/ferrispector.py"), "init", "--config",
                        str(self.config), "--release", PACKAGE, "--data", str(self.temp / "data"),
                        "--watch-root", str(watched)], check=True, stdout=subprocess.DEVNULL)
        # The last policy received from the console, as it stays on disk after a restart.
        (self.temp / "data/state.json").write_text(json.dumps({
            "files": {}, "revision": 1, "policy_version": "1.0.0", "remote_policy_ready": True,
            "enabled_rule_ids": ["B89_CRED_GITHUB_TOKEN", "B89_SECRET_SHORT_PASSWORD"],
            "egress_protection": {"mode": "egress", "recipient": self.recipient, "egressRoots": []}}))

    def tearDown(self):
        self.stop()
        for mount in self.drives:
            subprocess.run(["umount", str(mount)])
        shutil.rmtree(self.temp, ignore_errors=True)

    def drive(self, kind):
        image = self.temp / (kind + ".img")
        with open(image, "wb") as stream:
            stream.truncate(32 * 1024 * 1024)
        subprocess.run(["mkfs." + kind, str(image)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        mount = pathlib.Path("/media/prueba " + kind)
        mount.mkdir(parents=True, exist_ok=True)
        subprocess.run(["mount", "-o", "loop", str(image), str(mount)], check=True)
        self.drives.append(mount)
        return mount

    def start(self, propagation="slave"):
        # Own mount namespace, as systemd gives the real service.
        self.service = subprocess.Popen(["unshare", "-m", "--propagation", propagation, sys.executable,
                                         str(HERE.parent / "ferrispector/ferrispector.py"), "run",
                                         "--config", str(self.config)])
        time.sleep(2)

    def stop(self):
        if self.service:
            self.service.terminate()
            self.service.wait()
            self.service = None

    def wait_event(self, kind, count=1):
        deadline = time.time() + 20
        while time.time() < deadline:
            found = [event for event in map(json.loads, self.events.read_text().splitlines())
                     if event["event_type"] == kind] if self.events.exists() else []
            if len(found) >= count:
                return found
            time.sleep(0.2)
        self.fail(f"no {kind}: {self.events.read_text() if self.events.exists() else 'no events'}")

    def test_copy_to_drive_is_encrypted(self):
        before = self.drive("ext4")
        (before / "ya-estaba.txt").write_text(TOKEN)
        self.start()
        after = self.drive("vfat")  # Plugged in with the service already running.
        time.sleep(1.5)
        for mount in (before, after):
            secret = mount / "clientes secretos.txt"
            secret.write_text("token " + TOKEN)
            if mount == before:
                os.chown(secret, 1234, 1234)
        events = self.wait_event("file_protection", 2)
        for event in events:
            self.assertEqual((event["protect_status"], event["protect_channel"], event["yara_rule_id"]),
                             ("encrypted", "removable", "B89_CRED_GITHUB_TOKEN"), event)
        for mount in (before, after):
            self.assertFalse((mount / "clientes secretos.txt").exists())
            (locked,) = mount.glob("*.rabbit")
            self.assertNotIn(TOKEN.encode(), locked.read_bytes())
            opened = self.temp / ("opened-" + mount.name)
            answer = self.run_tool("open", "--identity", str(self.key), "--in", str(locked), "--out", str(opened))
            self.assertTrue(opened.is_file(), answer)
            self.assertEqual(opened.read_text(), "token " + TOKEN)
        self.assertEqual((before / "ya-estaba.txt").read_text(), TOKEN)
        self.assertTrue(self.wait_event("match", 2))

        # Temporary file renamed at once, as browsers and office suites do.
        temporary = before / ".tmp-1"
        temporary.write_text("otro " + TOKEN)
        temporary.rename(before / "renombrado.txt")
        self.wait_event("file_protection", 3)
        self.assertFalse((before / "renombrado.txt").exists())
        self.assertFalse(temporary.exists())

        # Nothing sensitive, or only a possible short password: stays readable.
        (before / "nota.txt").write_text("lista de compras")
        (before / "corta.txt").write_text("password" + ": Ab3xYz9")
        # A protected archive cannot be reviewed: alert, untouched.
        (before / "respaldo.7z").write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 64)
        self.assertEqual(self.wait_event("egress_unreadable")[0]["action_code"], "ARCHIVE_UNSUPPORTED")
        time.sleep(1)
        for name in ("nota.txt", "corta.txt", "respaldo.7z"):
            self.assertTrue((before / name).exists(), name)
        self.assertEqual(len(self.wait_event("file_protection", 3)), 3)
        self.assertEqual([p for p in (self.temp / "data/extract").glob("*")], [])

    def test_unreachable_drive_raises_an_alert(self):
        self.start(propagation="private")
        self.drive("vfat")
        self.assertEqual(self.wait_event("protection_unavailable")[0]["error_code"], "REMOVABLE_WATCH_FAILED")

    def test_owner_and_mode_are_kept(self):
        mount = self.drive("ext4")
        self.start()
        outside = self.temp / "origen.txt"
        outside.write_text(TOKEN)
        os.chown(outside, 1234, 1234)
        os.chmod(outside, 0o640)
        subprocess.run(["cp", "-p", str(outside), str(mount / "copia.txt")], check=True)
        self.wait_event("file_protection")
        (locked,) = mount.glob("*.rabbit")
        info = locked.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (1234, 1234, 0o640))


if __name__ == "__main__":
    unittest.main()
