#!/usr/bin/env python3
"""Canal SMB: ayudante de sesión, modos, rollback, cifrado y privacidad.

    python -m unittest discover -s dlp/tests -p "test_smb_session.py" -v
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HELPER = REPO / "ferrispector" / "smb_session.py"
SPEC = importlib.util.spec_from_file_location("smb_session", HELPER)
smb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smb)

TOKEN = "ghp_" + ("A" * 36)
SECRET_NAME = "nomina-smb-secreta.txt"
BENIGN = b"lista de compras\n"
CREDENTIAL = f"token {TOKEN}\n".encode("ascii")
PROTECT = smb.find_protect()


def events(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def assert_private(test: unittest.TestCase, path: Path, extra: tuple[str, ...] = ()) -> None:
    blob = path.read_text(encoding="utf-8") if path.is_file() else ""
    for leak in (TOKEN, SECRET_NAME, CREDENTIAL.decode(), "/tmp/", "mapped-share") + extra:
        test.assertNotIn(leak, blob)


class DecisionTests(unittest.TestCase):
    def test_default_policy_is_audit(self):
        policy = smb.load_policy(REPO / "ferrispector" / "smb-channel.json")
        self.assertEqual(policy["mode"], "audit")

    def test_unc_and_simulated_destinations_are_in_scope(self):
        self.assertEqual(smb.destination_kind(r"\\fileserver\finance\copia.txt"), "unc")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "mapped-share"
            root.mkdir()
            dest = root / SECRET_NAME
            self.assertEqual(
                smb.destination_kind(dest, mapped_roots=[], simulated=[str(root)]),
                "simulated",
            )
            self.assertIsNone(smb.destination_kind(Path(tmp) / "local.txt", mapped_roots=[], simulated=[str(root)]))

    def test_audit_detects_and_block_denies_without_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            share = Path(tmp) / "mapped-share"
            share.mkdir()
            dest_audit = share / "audit.txt"
            verdict = smb.decide(
                mode="audit",
                content=CREDENTIAL,
                destination=dest_audit,
                mapped_roots=[],
                simulated=[str(share)],
            )
            self.assertTrue(verdict["allow"])
            self.assertEqual(verdict["disposition"], "detected")
            self.assertEqual(smb.apply_transfer(dest_audit, CREDENTIAL, verdict), len(CREDENTIAL))

            dest_block = share / "block.txt"
            dest_block.write_bytes(b"stale")
            blocked = smb.decide(
                mode="block",
                content=CREDENTIAL,
                destination=dest_block,
                mapped_roots=[],
                simulated=[str(share)],
            )
            self.assertFalse(blocked["allow"])
            self.assertEqual(blocked["disposition"], "blocked")
            self.assertEqual(smb.apply_transfer(dest_block, CREDENTIAL, blocked), 0)
            self.assertFalse(dest_block.exists())

    def test_off_allows_without_disposition(self):
        verdict = smb.decide(
            mode="off",
            content=CREDENTIAL,
            destination=r"\\fileserver\share\a.txt",
        )
        self.assertTrue(verdict["allow"])
        self.assertIsNone(verdict["disposition"])

    def test_benign_copy_is_allowed_in_block(self):
        verdict = smb.decide(
            mode="block",
            content=BENIGN,
            destination=r"\\fileserver\share\nota.txt",
        )
        self.assertTrue(verdict["allow"])
        self.assertIsNone(verdict["disposition"])

    def test_exception_allows_until_expiry(self):
        digest = smb.sha256_bytes(CREDENTIAL)
        future = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        allowed = smb.decide(
            mode="block",
            content=CREDENTIAL,
            destination=r"\\fileserver\share\a.txt",
            exceptions=[{"file_sha256": digest, "channel": "smb", "expires_at": future}],
        )
        self.assertTrue(allowed["allow"])
        self.assertEqual(allowed["disposition"], "allowed_by_exception")
        expired = smb.decide(
            mode="block",
            content=CREDENTIAL,
            destination=r"\\fileserver\share\a.txt",
            exceptions=[{"file_sha256": digest, "channel": "smb", "expires_at": past}],
        )
        self.assertFalse(expired["allow"])
        self.assertEqual(expired["disposition"], "blocked")

    def test_rollback_restores_audit_after_block(self):
        policy = smb.default_policy()
        policy = smb.set_mode(policy, "block")
        self.assertEqual(policy["mode"], "block")
        policy = smb.rollback_mode(policy)
        self.assertEqual(policy["mode"], "audit")

    def test_events_distinguish_four_dispositions_without_paths_or_content(self):
        samples = [
            smb.decide(mode="audit", content=CREDENTIAL, destination=r"\\fs\share\a.txt"),
            smb.decide(mode="block", content=CREDENTIAL, destination=r"\\fs\share\a.txt"),
            smb.decide(
                mode="block",
                content=CREDENTIAL,
                destination=r"\\fs\share\a.txt",
                exceptions=[{
                    "file_sha256": smb.sha256_bytes(CREDENTIAL),
                    "channel": "smb",
                    "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }],
            ),
            smb.decide(
                mode="audit",
                content=CREDENTIAL,
                destination=r"\\fs\share\a.txt",
                protect_on_allow=True,
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            dispositions = []
            for verdict in samples:
                event = smb.event_from_verdict(verdict, endpoint="PC-TEST")
                smb.append_event(path, event)
                dispositions.append(event["disposition"])
            self.assertEqual(dispositions, ["detected", "blocked", "allowed_by_exception", "encrypted"])
            assert_private(self, path, extra=(r"\\fs\share",))
            for event in events(path):
                self.assertEqual(event["integration"], "b89_ferrispector")
                self.assertEqual(event["event_type"], "smb_channel")
                self.assertNotIn("path", event)
                self.assertNotIn("file_name", event)
                self.assertEqual(event["file_sha256"], hashlib.sha256(CREDENTIAL).hexdigest())


class SessionTransferTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.share = self.root / "mapped-share"
        self.share.mkdir()
        self.source = self.root / SECRET_NAME
        self.source.write_bytes(CREDENTIAL)
        self.policy = self.root / "smb-channel.json"
        self.events = self.root / "events.jsonl"
        policy = smb.default_policy()
        policy["simulatedDestinations"] = [str(self.share)]
        smb.save_policy(policy, self.policy)
        self.session = smb.SmbSession(
            policy_path=self.policy,
            events_path=self.events,
            endpoint="PC-TEST",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_synthetic_block_leaves_destination_empty(self):
        dest = self.share / "copia.txt"
        audit = self.session.transfer(self.source, dest)
        self.assertTrue(audit["allow"])
        self.assertEqual(audit["disposition"], "detected")
        self.assertEqual(dest.read_bytes(), CREDENTIAL)

        self.session.set_mode("block")
        blocked_dest = self.share / "bloqueada.txt"
        blocked_dest.write_bytes(b"stale-bytes")
        blocked = self.session.transfer(self.source, blocked_dest)
        self.assertFalse(blocked["allow"])
        self.assertEqual(blocked["disposition"], "blocked")
        self.assertEqual(blocked["destination_bytes"], 0)
        self.assertFalse(blocked_dest.exists())
        recorded = events(self.events)
        self.assertEqual(recorded[-1]["disposition"], "blocked")
        assert_private(self, self.events, extra=(str(self.share), str(self.source)))

    def test_rollback_from_block_to_audit_allows_again(self):
        self.session.set_mode("block")
        denied = self.session.transfer(self.source, self.share / "no.txt")
        self.assertFalse(denied["allow"])
        rolled = self.session.rollback()
        self.assertEqual(rolled["mode"], "audit")
        dest = self.share / "si.txt"
        allowed = self.session.transfer(self.source, dest)
        self.assertTrue(allowed["allow"])
        self.assertEqual(allowed["disposition"], "detected")
        self.assertEqual(dest.read_bytes(), CREDENTIAL)

    def test_off_stops_inspection_and_rollback_returns_to_audit(self):
        self.session.set_mode("off")
        dest = self.share / "off.txt"
        result = self.session.transfer(self.source, dest)
        self.assertTrue(result["allow"])
        self.assertIsNone(result["disposition"])
        self.assertEqual(dest.read_bytes(), CREDENTIAL)
        self.assertEqual(events(self.events), [])
        self.assertEqual(self.session.rollback()["mode"], "audit")

    def test_landed_copy_is_removed_in_block(self):
        dest = self.share / "explorer.txt"
        dest.write_bytes(CREDENTIAL)
        self.session.set_mode("block")
        result = self.session.remediate_landed(dest)
        self.assertFalse(result["allow"])
        self.assertEqual(result["disposition"], "blocked")
        self.assertEqual(result["destination_bytes"], 0)
        self.assertFalse(dest.exists())

    def test_cli_block_exits_nonzero_and_writes_nothing(self):
        self.session.set_mode("block")
        dest = self.share / "cli.txt"
        done = subprocess.run(
            [
                sys.executable, str(HELPER),
                "--policy", str(self.policy),
                "--events", str(self.events),
                "--endpoint", "PC-TEST",
                "transfer", "--source", str(self.source), "--dest", str(dest),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(done.returncode, 2)
        self.assertFalse(dest.exists())
        payload = json.loads(done.stdout)
        self.assertEqual(payload["disposition"], "blocked")


@unittest.skipUnless(PROTECT, "rabbitdlp-protect is not built")
class EncryptedTransferTests(unittest.TestCase):
    def test_protect_on_allow_leaves_ciphertext_not_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            share = root / "mapped-share"
            share.mkdir()
            source = root / SECRET_NAME
            source.write_bytes(CREDENTIAL)
            identity = root / "identity.txt"
            keyed = subprocess.run(
                [str(PROTECT), "keygen", "--out", str(identity)],
                capture_output=True,
                text=True,
                check=True,
            )
            recipient = json.loads(keyed.stdout)["recipient"]
            policy = smb.default_policy()
            policy["simulatedDestinations"] = [str(share)]
            policy["protectOnAllow"] = True
            policy["protectPath"] = str(PROTECT)
            policy["recipient"] = recipient
            policy_path = root / "smb-channel.json"
            events_path = root / "events.jsonl"
            smb.save_policy(policy, policy_path)
            session = smb.SmbSession(policy_path=policy_path, events_path=events_path, endpoint="PC-TEST")
            dest = share / "cifrado.txt"
            result = session.transfer(source, dest)
            self.assertTrue(result["allow"])
            self.assertEqual(result["disposition"], "encrypted")
            self.assertFalse(dest.exists())
            sealed = dest.with_name(dest.name + ".rabbit")
            self.assertTrue(sealed.is_file())
            self.assertNotIn(TOKEN.encode("ascii"), sealed.read_bytes())
            recorded = events(events_path)
            self.assertEqual(recorded[-1]["disposition"], "encrypted")
            assert_private(self, events_path, extra=(str(share), str(source), recipient))


if __name__ == "__main__":
    unittest.main()
