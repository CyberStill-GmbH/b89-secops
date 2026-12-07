"""Logpush job reconciliation: create, keep, update, never touch foreign jobs, no permission."""
import importlib.util
import pathlib
import unittest
import tempfile
from unittest.mock import patch
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cloudflare_provision", ROOT / "cloudflare/provision_logpush.py")
PV = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PV)

ENDPOINT = "https://soc.example.test/hooks/cloudflare-logpush"
SECRET = "s" * 48


HTTP_FIELDS = ["EdgeStartTimestamp", "ClientIP", "ClientRequestHost", "ClientRequestPath", "EdgeResponseStatus"]


class FakeClient:
    def __init__(self, jobs=None, deny=False):
        self.headers = {}
        self.jobs = jobs or {}
        self.deny = deny
        self.calls = []

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.startswith("/zones?"):
            return [{"id": "z1", "name": "example.test"}]
        if self.deny and "/logpush/jobs" in path:
            raise PV.NoPermission("HTTP 403")
        if path.endswith("/logpush/jobs") and method == "GET":
            return list(self.jobs.values())
        if "/fields" in path:
            return dict.fromkeys(HTTP_FIELDS + ["QueryName", "NotWanted"], "")
        return {}


class ProvisionTests(unittest.TestCase):
    def test_creates_one_job_per_dataset_with_header_secret_and_plan_fields(self):
        client = FakeClient()
        report = PV.reconcile(client, ENDPOINT, SECRET)
        # DATASETS = http_requests, firewall_events (a1c6ebc3), dns_logs.
        self.assertEqual([r["action"] for r in report], ["create", "create", "create"])
        posts = [c for c in client.calls if c[0] == "POST"]
        self.assertEqual(len(posts), 3)
        body = posts[0][2]
        self.assertEqual(body["name"], "b89-http-requests")
        self.assertEqual(body["output_options"]["field_names"], HTTP_FIELDS)
        url = urllib.parse.urlsplit(body["destination_conf"])
        self.assertEqual(url.path, "/hooks/cloudflare-logpush/http_requests/z1")
        self.assertEqual(urllib.parse.parse_qs(url.query), {"header_X-B89-Logpush-Token": [SECRET]})
        self.assertNotIn(SECRET, repr(report))

    def test_existing_identical_job_is_left_alone_and_drift_is_updated(self):
        dest = PV.destination(ENDPOINT, "http_requests", "z1", SECRET)
        jobs = {
            "b89-http-requests": {"id": 7, **PV.job_body("b89-http-requests", "http_requests", dest, HTTP_FIELDS)},
            "b89-dns-logs": {"id": 8, "dataset": "dns_logs", "name": "b89-dns-logs", "destination_conf": "https://old", "enabled": True},
            "someone-else": {"id": 9, "name": "someone-else"},
        }
        client = FakeClient(jobs)
        report = PV.reconcile(client, ENDPOINT, SECRET)
        self.assertEqual([r["action"] for r in report], ["ok", "create", "update"])
        writes = [c for c in client.calls if c[0] in ("POST", "PUT", "DELETE")]
        self.assertEqual([(m, p) for m, p, _ in writes],
                         [("POST", "/zones/z1/logpush/jobs"), ("PUT", "/zones/z1/logpush/jobs/8")])

    def test_night_http_only_uses_configured_zone_and_token_with_permission(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            config = {"credentials_dir": str(root / "collectors"), "endpoint": ENDPOINT}
            zone = "a" * 32
            (root / "api.env").write_text(f"B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED=true\n"
                f"B89_CLOUDFLARE_WAF_ZONE_ID={zone}\nB89_CLOUDFLARE_RESPONSE_TOKEN='response'\n")
            permitted = FakeClient()
            with patch.object(PV, "Client", return_value=permitted) as alternative:
                report = PV.reconcile_night(config, FakeClient(deny=True), SECRET, False)
            alternative.assert_called_once_with("response")
            self.assertEqual([item["dataset"] for item in report], ["http_requests"])
            self.assertTrue(all(path.startswith(f"/zones/{zone}/logpush/") for _, path, _ in permitted.calls))
            self.assertFalse(report[0]["recent_delivery"])

    def test_rejects_empty_zone_list_and_missing_fields(self):
        with self.assertRaises(PV.ProviderError):
            PV.reconcile(unittest.mock.Mock(call=lambda *args: []), ENDPOINT, SECRET)
        client = unittest.mock.Mock(call=lambda method, path: [] if path.endswith("/jobs") else {"ClientIP": ""})
        with self.assertRaises(PV.ProviderError):
            PV.reconcile_zone(client, {"id": "z"}, ("http_requests",), ENDPOINT, SECRET, False)

    def test_dry_run_never_writes(self):
        client = FakeClient()
        PV.reconcile(client, ENDPOINT, SECRET, dry_run=True)
        self.assertFalse([c for c in client.calls if c[0] != "GET"])

    def test_missing_permission_is_reported_as_such(self):
        with self.assertRaises(PV.NoPermission):
            PV.reconcile(FakeClient(deny=True), ENDPOINT, SECRET)


if __name__ == "__main__":
    unittest.main()
