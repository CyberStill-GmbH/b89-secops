"""Canales de actualización: anillo, porcentaje de despliegue y disparo de rollback.

    python3 -m unittest dlp.tests.test_update_channels -v
"""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ENDPOINT = Path(__file__).resolve().parents[1] / "ferrispector"
_channels = importlib.util.spec_from_file_location("update_channels", ENDPOINT / "update_channels.py")
assert _channels and _channels.loader
channels = importlib.util.module_from_spec(_channels)
_channels.loader.exec_module(channels)

_updater = importlib.util.spec_from_file_location("rabbitdlp_update", ENDPOINT / "update-unix-endpoint.py")
assert _updater and _updater.loader
updater = importlib.util.module_from_spec(_updater)
_updater.loader.exec_module(updater)

STABLE_OLD = {"version": "1.3.0", "sha256": "a" * 64, "accepted": True, "channel": "stable"}
STABLE_NEW = {"version": "1.4.0", "sha256": "b" * 64, "accepted": True, "channel": "stable"}
BETA_NEW = {"version": "1.5.0", "sha256": "c" * 64, "accepted": True, "channel": "beta"}


def catalog(**rings):
    body = {"schema": channels.SCHEMA, "rings": {}}
    body["rings"].update(rings)
    return body


class RingSelectionTest(unittest.TestCase):
    def test_missing_or_unknown_ring_stays_stable(self):
        self.assertEqual(channels.select_ring({}), "stable")
        self.assertEqual(channels.select_ring({"update_ring": "nightly"}), "stable")
        self.assertEqual(channels.select_ring({"update_ring": "BETA"}), "beta")

    def test_stable_endpoint_does_not_receive_beta_package(self):
        offer = channels.select_release(
            catalog(
                stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 100},
                beta={"current": BETA_NEW, "previous": STABLE_NEW, "rolloutPercent": 100},
            ),
            endpoint_id="endpoint-stable",
            ring="stable",
            installed_version="1.3.0",
        )
        self.assertEqual(offer["version"], "1.4.0")
        self.assertEqual(offer["channel"], "stable")

    def test_beta_endpoint_receives_beta_package(self):
        offer = channels.select_release(
            catalog(
                stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 100},
                beta={"current": BETA_NEW, "previous": STABLE_NEW, "rolloutPercent": 100},
            ),
            endpoint_id="endpoint-beta",
            ring="beta",
            installed_version="1.4.0",
        )
        self.assertEqual(offer["version"], "1.5.0")
        self.assertEqual(offer["channel"], "beta")

    def test_beta_without_package_falls_back_to_stable(self):
        offer = channels.select_release(
            catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 100}),
            endpoint_id="endpoint-beta",
            ring="beta",
            installed_version="1.3.0",
        )
        self.assertEqual(offer["version"], "1.4.0")
        self.assertEqual(offer["channel"], "stable")


class PercentageRolloutTest(unittest.TestCase):
    def test_zero_percent_keeps_previous_package(self):
        offer = channels.select_release(
            catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 0}),
            endpoint_id="endpoint-a",
            ring="stable",
            installed_version="1.3.0",
        )
        self.assertIsNone(offer)

    def test_hundred_percent_offers_current_package(self):
        offer = channels.select_release(
            catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 100}),
            endpoint_id="endpoint-a",
            ring="stable",
            installed_version="1.3.0",
        )
        self.assertEqual(offer["sha256"], STABLE_NEW["sha256"])

    def test_partial_rollout_is_deterministic_and_splits_the_fleet(self):
        ring_catalog = catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 25})
        selected = []
        held = []
        for index in range(200):
            endpoint_id = f"endpoint-{index:03d}"
            first = channels.select_release(
                ring_catalog, endpoint_id=endpoint_id, ring="stable", installed_version="1.3.0"
            )
            second = channels.select_release(
                ring_catalog, endpoint_id=endpoint_id, ring="stable", installed_version="1.3.0"
            )
            self.assertEqual(first, second)
            if first and first["version"] == "1.4.0":
                selected.append(endpoint_id)
            else:
                held.append(endpoint_id)
        self.assertGreater(len(selected), 0)
        self.assertGreater(len(held), 0)
        self.assertLess(len(selected), 100)
        self.assertTrue(all(channels.rollout_bucket(item, "1.4.0", "stable") < 25 for item in selected))
        self.assertTrue(all(channels.rollout_bucket(item, "1.4.0", "stable") >= 25 for item in held))

    def test_raising_percent_only_adds_endpoints(self):
        low = catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 10})
        high = catalog(stable={"current": STABLE_NEW, "previous": STABLE_OLD, "rolloutPercent": 40})
        for index in range(80):
            endpoint_id = f"host-{index}"
            early = channels.select_release(low, endpoint_id=endpoint_id, ring="stable", installed_version="1.3.0")
            later = channels.select_release(high, endpoint_id=endpoint_id, ring="stable", installed_version="1.3.0")
            if early and early["version"] == "1.4.0":
                self.assertEqual(later["version"], "1.4.0")


class RollbackTriggerTest(unittest.TestCase):
    def healthy(self):
        return {"heartbeatOk": 98, "heartbeatTotal": 100, "ackOk": 97, "ackTotal": 100}

    def test_rates_above_threshold_do_not_roll_back(self):
        self.assertFalse(channels.should_rollback(self.healthy(), 0.90, 0.90))
        updated = channels.apply_health(
            catalog(stable={
                "current": STABLE_NEW,
                "previous": STABLE_OLD,
                "rolloutPercent": 50,
                "health": {"heartbeatRateMin": 0.90, "ackRateMin": 0.90},
            }),
            "stable",
            self.healthy(),
        )
        self.assertFalse(updated["rings"]["stable"].get("rolledBack"))

    def test_heartbeat_drop_triggers_rollback(self):
        observation = {"heartbeatOk": 70, "heartbeatTotal": 100, "ackOk": 99, "ackTotal": 100}
        self.assertTrue(channels.should_rollback(observation, 0.90, 0.90))
        updated = channels.apply_health(
            catalog(stable={
                "current": STABLE_NEW,
                "previous": STABLE_OLD,
                "rolloutPercent": 50,
                "health": {"heartbeatRateMin": 0.90, "ackRateMin": 0.90},
            }),
            "stable",
            observation,
        )
        self.assertTrue(updated["rings"]["stable"]["rolledBack"])
        offer = channels.select_release(
            updated, endpoint_id="endpoint-a", ring="stable", installed_version="1.4.0"
        )
        self.assertEqual(offer["version"], "1.3.0")
        self.assertTrue(offer["rollback"])

    def test_ack_drop_triggers_rollback(self):
        observation = {"heartbeatOk": 99, "heartbeatTotal": 100, "ackOk": 50, "ackTotal": 100}
        self.assertTrue(channels.should_rollback(observation, 0.95, 0.80))
        updated = channels.apply_health(
            catalog(stable={
                "current": STABLE_NEW,
                "previous": STABLE_OLD,
                "rolloutPercent": 100,
                "health": {"heartbeatRateMin": 0.95, "ackRateMin": 0.80},
            }),
            "stable",
            observation,
        )
        offer = channels.select_release(
            updated, endpoint_id="endpoint-b", ring="stable", installed_version="1.4.0"
        )
        self.assertEqual(offer["version"], "1.3.0")
        self.assertEqual(offer["sha256"], STABLE_OLD["sha256"])

    def test_empty_window_does_not_roll_back(self):
        self.assertFalse(channels.should_rollback({"heartbeatOk": 0, "heartbeatTotal": 0}, 0.90, 0.90))

    def test_rollback_requires_accepted_previous_package(self):
        updated = channels.apply_health(
            catalog(stable={
                "current": STABLE_NEW,
                "previous": dict(STABLE_OLD, accepted=False),
                "rolloutPercent": 100,
                "health": {"heartbeatRateMin": 0.90, "ackRateMin": 0.90},
            }),
            "stable",
            {"heartbeatOk": 1, "heartbeatTotal": 100, "ackOk": 1, "ackTotal": 100},
        )
        self.assertFalse(updated["rings"]["stable"].get("rolledBack"))

    def test_endpoint_installs_rollback_and_refuses_silent_downgrade(self):
        self.assertTrue(channels.endpoint_may_install("1.4.0", dict(STABLE_OLD, rollback=True)))
        self.assertFalse(channels.endpoint_may_install("1.4.0", STABLE_OLD))
        self.assertTrue(channels.endpoint_may_install("1.3.0", STABLE_NEW))


class UpdaterChannelHeadersTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dest = self.root / "agent"
        self.dest.mkdir()
        self.installed = {"platform": "linux-x64", "productVersion": "1.4.0"}
        (self.dest / "manifest.json").write_text(json.dumps(self.installed))
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({
            "agent_credential": "test",
            "control_plane_url": "https://dlp.example",
            "agent_id": "endpoint-a",
            "update_ring": "beta",
        }))

    def test_rollback_catalog_reaches_installer(self):
        import hashlib
        import zipfile

        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as archive:
            archive.writestr("manifest.json", json.dumps(dict(self.installed, productVersion="1.3.0")))
            archive.writestr("bin/yr", "test")
            archive.writestr("install-unix-endpoint.sh", "test")
        data = blob.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        catalog_bytes = json.dumps({"release": {"version": "1.3.0", "sha256": digest, "rollback": True}}).encode()
        with patch.object(updater.urllib.request, "build_opener") as opener, patch.object(updater.subprocess, "run") as run:
            fetch = opener.return_value.open
            fetch.side_effect = [io.BytesIO(catalog_bytes), io.BytesIO(data)]
            updater.update(self.dest, self.config)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(run.call_args.args[0][-1], "upgrade")
            headers = fetch.call_args_list[0].args[0].headers
            self.assertEqual(headers.get("X-rabbitdlp-update-ring"), "beta")
            self.assertEqual(headers.get("X-rabbitdlp-agent-id"), "endpoint-a")
