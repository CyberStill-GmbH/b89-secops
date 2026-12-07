"""Source-health heartbeat and auth probes of the B89 collectors (no network, temp dirs only)."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
sys.path.insert(0, str(ROOT / "sharepoint"))


def load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COMMON = load("b89_collector_hb", "common/b89_collector.py")
GZ = load("b89_gravityzone_hb", "bitdefender/gravityzone.py")
SNYK = load("b89_snyk_hb", "snyk/issues.py")
CF = load("b89_cloudflare_hb", "cloudflare/security.py")
MG = load("b89_m365_graph_hb", "sharepoint/m365_graph.py")

ALLOWED = {
    "schema", "source_id", "run_id", "started_at", "finished_at", "outcome", "auth", "http_status_class",
    "items_fetched", "cursor_advanced", "collector_version", "cursor_position", "provider_lag_seconds",
    "error_code",
}


class Response(io.BytesIO):
    def __init__(self, payload: object, status: int = 200) -> None:
        super().__init__(json.dumps(payload).encode())
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


def opener_for(routes):
    """Fake urlopen: first route whose substring is in the URL answers (status, payload)."""
    def opener(request, timeout=0):
        for needle, status, payload in routes:
            if needle in request.full_url:
                if status >= 400:
                    raise urllib.error.HTTPError(request.full_url, status, "x", {}, io.BytesIO(json.dumps(payload).encode()))
                return Response(payload, status)
        raise AssertionError(f"unexpected request {request.full_url}")
    return opener


def run(base: pathlib.Path, collect, **kwargs) -> tuple[int, list[dict], str]:
    config = base / "c.json"
    config.write_text(json.dumps({"output_file": str(base / "o.jsonl"), "state_file": str(base / "s.json")}))
    with patch("sys.stderr", new=io.StringIO()) as stderr:
        code = COMMON.run_collector("b89-test", config, collect, source_id="test", vendor="test", **kwargs)
    lines = [json.loads(line) for line in (base / "o.jsonl").read_text().splitlines()]
    return code, lines, stderr.getvalue()


class HeartbeatTests(unittest.TestCase):
    def test_ok_run_appends_data_then_one_allowlisted_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            code, lines, _ = run(base, lambda c, s: ([{"b89": {"event_type": "x"}}], {"cursors": {"a": "2026-11-17T10:00:00Z"}}),
                                 watermark=COMMON.oldest_cursor("cursors"))
            self.assertEqual(code, 0)
            self.assertEqual(len(lines), 2)
            event = lines[-1]["b89"]
            self.assertEqual((event["vendor"], event["event_type"]), ("test", "source_heartbeat"))
            beat = event["heartbeat"]
            self.assertTrue(set(beat) <= ALLOWED, set(beat) - ALLOWED)
            self.assertEqual((beat["outcome"], beat["auth"], beat["items_fetched"]), ("ok", "ok", 1))
            self.assertTrue(beat["cursor_advanced"])
            self.assertEqual(beat["cursor_position"], "2026-11-17T10:00:00Z")
            self.assertEqual(beat["collector_version"], COMMON.COLLECTOR_VERSION)
            self.assertNotIn("error_code", beat)

    def test_quiet_run_still_emits_heartbeat_without_cursor_move(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            COMMON.save_state(base / "s.json", {"cursors": {"a": "2026-11-17T10:00:00Z"}})
            code, lines, _ = run(base, lambda c, s: ([], {"cursors": {"a": "2026-11-17T10:00:00Z"}}))
            self.assertEqual(code, 0)
            self.assertEqual(len(lines), 1)
            beat = lines[0]["b89"]["heartbeat"]
            self.assertEqual((beat["outcome"], beat["items_fetched"], beat["cursor_advanced"]), ("ok", 0, False))

    def test_probe_denial_skips_collect_and_reports_auth(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            called = []

            def probe(_config):
                raise COMMON.ProviderError("refused", 401, auth="expired")

            code, lines, stderr = run(base, lambda c, s: called.append(1) or ([], {}), probe=probe)
            self.assertEqual(code, 1)
            self.assertEqual(called, [])
            beat = lines[0]["b89"]["heartbeat"]
            self.assertEqual((beat["outcome"], beat["auth"], beat["error_code"]), ("failed", "expired", "auth_expired"))
            self.assertIn("HTTP 401", stderr)

    def test_network_failure_is_not_an_auth_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)

            def collect(_c, _s):
                raise COMMON.ProviderError("provider request failed (network)", code="network")

            code, lines, _ = run(base, collect, probe=lambda c: None)
            beat = lines[0]["b89"]["heartbeat"]
            self.assertEqual(code, 1)
            # The probe succeeded before the network fault: the credential is known good.
            self.assertEqual((beat["auth"], beat["error_code"], beat["http_status_class"]), ("ok", "network", "none"))

    def test_server_error_and_rate_limit_codes(self) -> None:
        self.assertEqual(COMMON.classify_failure(COMMON.ProviderError("x", 503)), ("unknown", "provider_server_error"))
        self.assertEqual(COMMON.classify_failure(COMMON.ProviderError("x", 429)), ("unknown", "rate_limited"))
        self.assertEqual(COMMON.classify_failure(COMMON.ProviderError("x", 403)), ("denied", "auth_denied"))
        self.assertEqual(COMMON.classify_failure(COMMON.ProviderError("secret file is missing")), ("unknown", "secret_unavailable"))
        self.assertEqual(COMMON.http_status_class(204), "2xx")
        self.assertEqual(COMMON.http_status_class(None), "none")

    def test_heartbeat_is_not_written_over_a_pending_batch(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            pending = {"offset": 0, "length": 5, "sha256": "0" * 64, "next": {}}
            COMMON.save_state(base / "s.json", {"pending": pending})
            config = {"output_file": str(base / "o.jsonl"), "state_file": str(base / "s.json")}
            with patch("sys.stderr", new=io.StringIO()):
                self.assertFalse(COMMON.emit_heartbeat(config, {"b89": {}}, "t"))
            self.assertFalse((base / "o.jsonl").exists())

    def test_partial_when_catchup_leaves_backlog(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = pathlib.Path(temp)
            config = base / "c.json"
            config.write_text(json.dumps({"output_file": str(base / "o.jsonl"), "state_file": str(base / "s.json"),
                                          "catchup_cursor_field": "cursors", "catchup_max_batches": 1,
                                          "catchup_delay_seconds": 0}))
            with patch("sys.stderr", new=io.StringIO()):
                COMMON.run_collector("b89-t", config, lambda c, s: ([{}], {"cursors": {"z": "2026-01-01T00:00:00Z"}}))
            beat = json.loads((base / "o.jsonl").read_text().splitlines()[-1])["b89"]["heartbeat"]
            self.assertEqual(beat["outcome"], "partial")
            self.assertGreater(beat["provider_lag_seconds"], 0)


class ProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.secret = pathlib.Path(self.temp.name) / "token"
        self.secret.write_text("synthetic-token")
        self.secret.chmod(0o600)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_cloudflare_expired_token_is_expired(self) -> None:
        opener = opener_for([("/user/tokens/verify", 200, {"success": True, "result": {"status": "expired"}})])
        with self.assertRaises(CF.ProviderError) as caught:
            CF.probe({"token_file": str(self.secret)}, opener=opener)
        self.assertEqual(caught.exception.auth, "expired")

    def test_cloudflare_account_token_falls_back_to_account_listing(self) -> None:
        opener = opener_for([("/user/tokens/verify", 401, {"success": False}),
                             ("/accounts?per_page=1", 200, {"success": True, "result": []})])
        CF.probe({"token_file": str(self.secret)}, opener=opener)

    def test_cloudflare_refused_token_is_denied(self) -> None:
        opener = opener_for([("/user/tokens/verify", 401, {}), ("/accounts", 403, {})])
        with self.assertRaises(CF.ProviderError) as caught:
            CF.probe({"token_file": str(self.secret)}, opener=opener)
        self.assertEqual(caught.exception.auth, "denied")

    def test_snyk_self_ok_and_denied(self) -> None:
        SNYK.probe({"token_file": str(self.secret)}, opener=opener_for([("/rest/self", 200, {"data": {"id": "u"}})]))
        with self.assertRaises(SNYK.ProviderError) as caught:
            SNYK.probe({"token_file": str(self.secret)}, opener=opener_for([("/rest/self", 401, {})]))
        self.assertEqual(caught.exception.auth, "denied")

    def test_bitdefender_key_without_network_api_is_denied(self) -> None:
        class Client:
            def call(self, service, method, params):
                assert (service, method) == ("general", "getApiKeyDetails")
                return {"enabledApis": ["Companies", "Reports"]}
        with self.assertRaises(GZ.ProviderError) as caught:
            GZ.probe({}, client=Client())
        self.assertEqual(caught.exception.auth, "denied")

        class Granted:
            def call(self, service, method, params):
                return {"enabledApis": ["Network", "Quarantine"]}
        GZ.probe({}, client=Granted())

    def test_entra_expired_secret_code_is_expired(self) -> None:
        error = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(json.dumps({"error_codes": [7000222]}).encode()))
        self.assertEqual(MG.token_rejection(401, error).auth, "expired")
        other = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(json.dumps({"error_codes": [7000215]}).encode()))
        self.assertEqual(MG.token_rejection(401, other).auth, "denied")


TP = load("b89_third_party_hb", "third_party.py")


class M365HealthTests(unittest.TestCase):
    NOW = TP.dt.datetime(2026, 11, 17, 12, 0, tzinfo=TP.dt.timezone.utc)

    def test_coverage_reports_enabled_types_and_newest_blob(self) -> None:
        calls = []

        def fetch(url, headers):
            calls.append(url)
            if url.endswith("/subscriptions/list"):
                return [{"contentType": "Audit.AzureActiveDirectory", "status": "enabled"},
                        {"contentType": "Audit.Exchange", "status": "disabled"}], None
            if "Audit.AzureActiveDirectory" in url and "page=2" not in url:
                return [{"contentCreated": "2026-11-17T11:10:00.000Z"}], "https://manage.office.com/x?page=2"
            return [{"contentCreated": "2026-11-17T11:40:00Z"}], None

        content = TP.m365_coverage("tenant", "token", self.NOW, fetch=fetch)
        self.assertEqual(content["aad"], {"enabled": True, "last_blob_at": "2026-11-17T11:40:00Z"})
        self.assertEqual(content["exchange"], {"enabled": False})
        beat = TP.m365_heartbeat(self.NOW, self.NOW, "ok", "ok", 200, content, None)["b89"]["heartbeat"]
        self.assertEqual(beat["provider_lag_seconds"], 1200)
        self.assertNotIn("token", json.dumps(beat))

    def test_pagination_cannot_leave_the_management_host(self) -> None:
        def fetch(url, headers):
            if url.endswith("/subscriptions/list"):
                return [{"contentType": "Audit.General", "status": "enabled"}], None
            return [], "https://evil.example/next"
        with self.assertRaises(TP.ProviderError):
            TP.m365_coverage("tenant", "token", self.NOW, fetch=fetch)

    def test_error_mapping_distinguishes_expired_denied_and_network(self) -> None:
        self.assertEqual(TP.m365_error_code(TP.ProviderError(401, "oauth_expired")), ("expired", "auth_expired"))
        self.assertEqual(TP.m365_error_code(TP.ProviderError(403, "http_error")), ("denied", "auth_denied"))
        self.assertEqual(TP.m365_error_code(TP.ProviderError(None, "connection_or_response_error")), ("unknown", "network"))
        error = urllib.error.HTTPError("u", 401, "x", {}, io.BytesIO(json.dumps({"error_codes": [7000222]}).encode()))
        self.assertTrue(TP.token_expired(error))


if __name__ == "__main__":
    unittest.main()
