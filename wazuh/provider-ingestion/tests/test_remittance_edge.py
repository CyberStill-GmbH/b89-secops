"""Offline parser and durability checks for staged AWS edge log objects."""
import gzip
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "remittance_edge", ROOT / "aws/remittance_edge.py")
EDGE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(EDGE)


class RemittanceEdgeTests(unittest.TestCase):
    def test_alb_normalization_detects_attack_without_persisting_query(self):
        record = (
            'https 2026-12-19T13:00:00.000000Z app/remittance/abc '
            '203.0.113.8:45000 - 0.001 0.002 0.003 403 - 78 21 '
            '"GET https://api.example.test/search?q=1%27%20union%20select%20secret%20from%20users HTTP/1.1" '
            '"Mozilla/5.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.3 '
            'arn:aws:elasticloadbalancing:us-east-1:513051816730:targetgroup/remittance/abc '
            '"Root=1-example" "api.example.test" "-" 1 '
            '2026-12-19T12:59:59.000000Z "waf" "-" "-" "-" "-" "-" "-" "-"'
        )

        event = EDGE.normalize_alb_line(record, "513051816730:us-east-1:alb", "2026-12-19T13:01:00Z")
        alb = event["aws"]["alb"]
        serialized = json.dumps(event)

        self.assertEqual(event["b89"]["source"], "remittance-alb-s3")
        self.assertEqual(alb["client_ip"], "203.0.113.8")
        self.assertEqual(alb["host"], "api.example.test")
        self.assertEqual(alb["path"], "/search")
        self.assertEqual(alb["attack_categories"], "sql_injection")
        self.assertEqual(alb["edge_action"], "waf_block")
        self.assertTrue(alb["edge_rejected"])
        self.assertNotIn("secret", serialized)
        self.assertNotIn("union select", serialized)

    def test_alb_decodes_sensitive_paths_and_handles_old_entries(self):
        record = (
            'http 2026-12-19T13:00:00Z app/remittance/abc 203.0.113.9:45001 '
            '10.0.1.20:8080 0.001 0.002 0.003 404 404 40 100 '
            '"GET http://api.example.test/%252e%252e/%252e%252e/etc/passwd HTTP/1.1" '
            '"browser/1.0" - -'
        )

        event = EDGE.normalize_alb_line(record, "account:region:alb", "now")
        self.assertEqual(event["aws"]["alb"]["attack_categories"], "path_traversal,sensitive_path")
        self.assertEqual(event["aws"]["alb"]["target_status_code"], 404)
        self.assertEqual(event["aws"]["alb"]["edge_action"], "none")

    def test_flow_logs_keep_only_rejects_and_surface_skipdata(self):
        reject = "2 513051816730 eni-abc 203.0.113.8 10.0.1.20 45000 22 6 1 60 1766152200 1766152201 REJECT OK"
        accepted = "2 513051816730 eni-abc 203.0.113.8 10.0.1.20 45000 443 6 3 180 1766152200 1766152201 ACCEPT OK"
        skipped = "2 513051816730 eni-abc - - - - - - - 1766152200 1766152201 - SKIPDATA"

        event = EDGE.normalize_flow_line(reject, "account:region:flow", "now")
        self.assertEqual(event["aws"]["flow"]["source_ip"], "203.0.113.8")
        self.assertEqual(event["aws"]["flow"]["destination_port"], 22)
        self.assertEqual(EDGE.normalize_flow_line(accepted, "account:region:flow", "now"), None)
        degraded = EDGE.normalize_flow_line(skipped, "account:region:flow", "now")
        self.assertEqual(degraded["b89"]["event_type"], "flow_status")
        self.assertEqual(degraded["aws"]["flow"]["log_status"], "SKIPDATA")

    def test_replayed_compressed_object_does_not_append_twice(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temp:
            base = pathlib.Path(temp)
            source = base / "alb.log.gz"
            output = base / "events.jsonl"
            state = base / "state.json"
            line = (
                'https 2026-12-19T13:00:00Z app/remittance/abc 203.0.113.8:45000 '
                '10.0.1.20:8080 0.001 0.002 0.003 403 - 78 21 '
                '"GET https://api.example.test/search?q=1%27%20union%20select HTTP/1.1" '
                '"Mozilla/5.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.3 '
                'arn:aws:elasticloadbalancing:us-east-1:513051816730:targetgroup/remittance/abc '
                '"Root=1-example" "api.example.test" "-" 1 2026-12-19T12:59:59Z "forward" "-" "-" "-"'
            )
            source.write_bytes(gzip.compress((line + "\n").encode()))

            self.assertEqual(EDGE.ingest(source, output, state, "alb", "account:region"), 1)
            original = output.read_bytes()
            self.assertEqual(EDGE.ingest(source, output, state, "alb", "account:region"), 0)
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(len(output.read_text().splitlines()), 1)

    def test_invalid_batch_never_partially_commits(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as temp:
            base = pathlib.Path(temp)
            source = base / "flow.log"
            output = base / "events.jsonl"
            state = base / "state.json"
            valid = "2 513051816730 eni-abc 203.0.113.8 10.0.1.20 45000 22 6 1 60 1766152200 1766152201 REJECT OK"
            source.write_text(valid + "\nnot-a-flow-record\n")

            with self.assertRaises(EDGE.ProviderError):
                EDGE.ingest(source, output, state, "flow", "account:region")
            self.assertFalse(output.exists())
            self.assertFalse(state.exists())


if __name__ == "__main__":
    unittest.main()
