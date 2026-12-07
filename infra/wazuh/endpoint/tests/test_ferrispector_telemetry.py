#!/usr/bin/env python3
"""Unit tests for Ferrispector's scan summary, storage limits and rotation (no YARA-X, no root).

Run: python infra/wazuh/endpoint/tests/test_ferrispector_telemetry.py
"""

import importlib.util
import json
import os
import subprocess
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ferrispector", HERE.parent / "ferrispector" / "ferrispector.py")
ferrispector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ferrispector)


def events(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


class TelemetryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.watch = self.root / "carpeta-aprobada-secreta"
        self.watch.mkdir()
        (self.data / "fingerprints.sha256").write_text("", encoding="utf-8")
        self.config = {
            "events_path": str(self.data / "events.jsonl"),
            "fingerprints_path": str(self.data / "fingerprints.sha256"),
            "quarantine_path": str(self.data / "quarantine"),
            "rules_path": str(self.data / "rules.yarc"),
            "yara_path": "yr",
            "watch_roots": [str(self.watch), str(self.root / "volumen-desmontado")],
        }
        self.state = {"files": {}, "revision": 7, "policy_sha256": "f" * 64, "remote_policy_ready": True,
                      "enabled_rule_ids": [], "policy_version": "1.0.0"}
        ferrispector.STORAGE.update({"events_write_failures": 0, "rotation_failed": False,
                                     "quarantine_blocked": None, "state_write_failed": False,
                                     "last_status": None, "last_code": None, "last_emitted": 0.0})
        self.original_run = ferrispector.subprocess.run
        ferrispector.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=0, stdout="")

    def tearDown(self):
        ferrispector.subprocess.run = self.original_run
        self.temp.cleanup()

    def test_cycle_counts_examined_cached_and_inaccessible_roots_without_paths(self):
        for index in range(3):
            (self.watch / f"documento-{index}.txt").write_text("hola", encoding="utf-8")
        scan = ferrispector.walk(self.config, self.state, scan=ferrispector.new_scan("startup", 2, self.state))
        self.assertEqual((scan["files_examined"], scan["files_cache_hits"], scan["roots_inaccessible"]), (3, 0, 1))

        again = ferrispector.walk(self.config, self.state, scan=ferrispector.new_scan("periodic", 2, self.state))
        self.assertEqual((again["files_examined"], again["files_cache_hits"]), (0, 3))

        last = {}
        event = ferrispector.finish_scan(self.config, self.state, again, last)
        self.assertEqual(event["event_type"], "scan_summary")
        self.assertEqual((event["coverage_status"], event["coverage_reason"]), ("degraded", "roots_inaccessible"))
        self.assertEqual(event["policy_revision"], 7)
        summary = self.state["last_scan_summary"]
        self.assertEqual(summary["rootsInaccessible"], 1)
        self.assertEqual(summary["cacheHits"], 3)
        self.assertIsNone(summary["storageCode"])
        written = Path(self.config["events_path"]).read_text(encoding="utf-8")
        for secret in ("carpeta-aprobada-secreta", "documento-", "volumen-desmontado", self.temp.name):
            self.assertNotIn(secret, written)
            self.assertNotIn(secret, json.dumps(summary))

    def test_failures_and_vanished_files(self):
        (self.watch / "a.txt").write_text("x", encoding="utf-8")
        ferrispector.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=2, stdout="")
        scan = ferrispector.walk(self.config, self.state, scan=ferrispector.new_scan("periodic", 2, self.state))
        self.assertEqual(scan["files_failed"], 1)
        self.assertEqual(ferrispector.process_file(self.config, self.watch / "no-existe.txt", self.state), "vanished")
        self.state["remote_policy_ready"] = False
        self.config["control_plane_url"] = "https://b89.invalid"
        (self.watch / "b.txt").write_text("y", encoding="utf-8")
        self.assertEqual(ferrispector.process_file(self.config, self.watch / "b.txt", self.state), "policy_not_ready")

    def test_read_failures_over_threshold_degrade_coverage(self):
        self.config["watch_roots"] = [str(self.watch)]
        scan = ferrispector.new_scan("periodic", 1, self.state)
        scan["files_failed"] = 4
        self.assertEqual(ferrispector.scan_summary_event(self.config, scan, ferrispector.storage_health(self.config))["coverage_status"], "complete")
        scan["files_failed"] = 5
        event = ferrispector.scan_summary_event(self.config, scan, ferrispector.storage_health(self.config))
        self.assertEqual((event["coverage_status"], event["coverage_reason"]), ("degraded", "read_failures"))
        self.config["coverage_failed_files_threshold"] = 50
        self.assertEqual(ferrispector.scan_summary_event(self.config, scan, ferrispector.storage_health(self.config))["coverage_status"], "complete")

    def test_summary_is_throttled_for_periodic_cycles(self):
        self.config["watch_roots"] = [str(self.watch)]
        last = {}
        ferrispector.finish_scan(self.config, self.state, ferrispector.new_scan("startup", 1, self.state), last)
        ferrispector.finish_scan(self.config, self.state, ferrispector.new_scan("periodic", 1, self.state), last)
        ferrispector.finish_scan(self.config, self.state, ferrispector.new_scan("policy-change", 1, self.state), last)
        degraded = ferrispector.new_scan("periodic", 1, self.state)
        degraded["roots_inaccessible"] = 1
        ferrispector.finish_scan(self.config, self.state, degraded, last)
        triggers = [event["scan_trigger"] for event in events(self.config["events_path"]) if event["event_type"] == "scan_summary"]
        self.assertEqual(triggers, ["startup", "policy-change", "periodic"])
        # The control plane always receives the latest cycle, emitted or not.
        self.assertEqual(self.state["last_scan_summary"]["rootsInaccessible"], 1)

    def test_rotation_keeps_bounded_archives_and_the_configured_path(self):
        path = str(self.data / "events.jsonl")
        for _ in range(8):
            Path(path).write_bytes(b"x" * 2048)
            self.assertTrue(ferrispector.rotate_file(path, 1024, 3))
        Path(path).write_bytes(b"x" * 10)
        self.assertTrue(ferrispector.rotate_file(path, 1024, 3))
        names = sorted(name for name in os.listdir(self.data) if name.startswith("events.jsonl"))
        self.assertEqual(names, ["events.jsonl", "events.jsonl.1", "events.jsonl.2", "events.jsonl.3"])
        self.assertEqual(Path(path).stat().st_size, 10)

    def test_emit_rotates_at_the_configured_size(self):
        self.config["events_max_bytes"] = 1  # clamped to the 1 MiB minimum
        Path(self.config["events_path"]).write_bytes(b"{}\n" * (1024 * 1024 // 3 + 1))
        ferrispector.emit(self.config, {"event_type": "scan_error", "error_code": "FILE_SCAN_FAILED"})
        self.assertTrue(Path(self.config["events_path"] + ".1").exists())
        self.assertEqual(len(events(self.config["events_path"])), 1)

    def test_write_failure_is_counted_not_raised(self):
        self.config["events_path"] = str(self.data)  # a directory: every append fails
        ferrispector.emit(self.config, {"event_type": "scan_error"})
        self.assertEqual(ferrispector.STORAGE["events_write_failures"], 1)
        self.assertEqual(ferrispector.storage_health(self.config)["storage_code"], "EVENTS_WRITE_FAILED")

    def test_quarantine_guard_refuses_instead_of_deleting_evidence(self):
        objects = Path(self.config["quarantine_path"]) / "objects"
        objects.mkdir(parents=True)
        evidence = objects / "previo.bin"
        evidence.write_bytes(b"evidencia")
        self.config["quarantine_max_bytes"] = 1  # clamped to the 16 MiB minimum
        self.assertIsNone(ferrispector.quarantine_capacity(self.config, 1024))
        self.assertEqual(ferrispector.quarantine_capacity(self.config, 17 * 1024 * 1024), "QUARANTINE_LIMIT_REACHED")
        free = ferrispector.free_bytes(self.data)
        self.config["quarantine_max_bytes"] = 1024 ** 4
        self.assertEqual(ferrispector.quarantine_capacity(self.config, free), "LOW_DISK_SPACE")
        self.assertTrue(evidence.exists())

    def test_storage_health_is_reported_on_change_and_recovery(self):
        ferrispector.report_storage(self.config, now=0)
        self.assertFalse(Path(self.config["events_path"]).exists())  # healthy start: silent
        self.config["min_free_bytes"] = 1024 ** 4
        if ferrispector.free_bytes(self.data) >= 1024 ** 4:
            self.skipTest("more than 1 TiB free")
        ferrispector.report_storage(self.config, now=10)
        ferrispector.report_storage(self.config, now=20)  # same state, within the hour
        ferrispector.report_storage(self.config, now=4000)  # hourly reminder
        self.config["min_free_bytes"] = 0
        ferrispector.report_storage(self.config, now=4010)
        health = [(e["storage_status"], e["storage_code"]) for e in events(self.config["events_path"])]
        self.assertEqual(health, [("degraded", "LOW_DISK_SPACE"), ("degraded", "LOW_DISK_SPACE"), ("ok", None)])

    def test_ack_body_carries_the_summary_only_when_present(self):
        self.assertNotIn("scanSummary", ferrispector.ack_body({}, 3, "1.0.0"))
        body = ferrispector.ack_body({"last_scan_summary": {"trigger": "periodic"}}, 3, "1.0.0")
        self.assertEqual(body["scanSummary"], {"trigger": "periodic"})


if __name__ == "__main__":
    unittest.main(verbosity=1)
