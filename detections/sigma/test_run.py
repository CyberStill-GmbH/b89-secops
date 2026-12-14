import json
from pathlib import Path
import tempfile
import unittest

from run import coverage, scan_service, searchable_mapping


RULE = r"""title: Synthetic Sigma test
id: 3f83ea4d-78da-407d-925a-998b0b31fc2d
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        Image|endswith: '\sample.exe'
    condition: selection
"""
PROFILE = {
    "id": "windows-test", "index": "wazuh-alerts-*", "timestamp": "timestamp",
    "logsources": [{"product": "windows", "category": "process_creation"}],
    "filters": [{"term": {"data.win.system.eventID": "1"}}],
    "fields": {"Image": "data.win.eventdata.image"},
}


class FakeIndexer:
    def __init__(self, *, recent=True, error=False):
        self.recent = recent
        self.error = error
        self.requests = []

    def request(self, path, body, content_type="application/json"):
        self.requests.append((path, body, content_type))
        if "/_search?" in path:
            return {"hits": {"total": {"value": int(self.recent)}}}
        if "/_field_caps?" in path:
            return {"fields": {"data.win.eventdata.image.keyword": {
                "keyword": {"searchable": True},
            }}}
        if self.error:
            return {"responses": [{"error": {"type": "test_error"}}]}
        return {"responses": [{"hits": {"total": {"value": 1, "relation": "eq"},
                                        "hits": [{"_index": "wazuh-alerts-test", "_id": "1"}]}}]}


class SigmaCoverageTests(unittest.TestCase):
    def entries(self, *, rule=RULE, root="rules", profiles=(PROFILE,)):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / root
            target.mkdir()
            (target / "test.yml").write_text(rule, encoding="utf-8")
            return list(coverage(Path(tmp), profiles))

    def scan(self, indexer, entries):
        return list(scan_service(indexer, PROFILE, entries,
                                 "2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z"))

    def test_only_expected_source_and_fields_are_eligible(self):
        self.assertEqual(self.entries()[0]["status"], "mapped")
        self.assertEqual(self.entries(rule=RULE.replace("Image|", "Other|"))[0]["status"],
                         "unmapped_fields")
        self.assertEqual(self.entries(rule=RULE.replace("windows", "linux"))[0]["status"],
                         "no_matching_telemetry")
        self.assertEqual(self.entries(root="deprecated")[0]["status"], "reference_only")

    def test_uses_keyword_and_scope_without_reading_raw_events(self):
        indexer = FakeIndexer()
        entries = self.entries()
        results = self.scan(indexer, entries)
        self.assertIn("document", entries[0])
        self.assertEqual(results[0]["status"], "shadow_evaluated")
        self.assertEqual(results[0]["examples"], [{"index": "wazuh-alerts-test", "id": "1"}])
        _, body, content_type = indexer.requests[-1]
        self.assertEqual(content_type, "application/x-ndjson")
        query = json.loads(body.splitlines()[1])
        self.assertFalse(query["_source"])
        conditions = query["query"]["bool"]
        self.assertIn(PROFILE["filters"][0], conditions["filter"])
        self.assertEqual(conditions["minimum_should_match"], 1)
        self.assertIn("data.win.eventdata.image.keyword", conditions["should"][0]["query_string"]["query"])

    def test_missing_telemetry_and_query_errors_are_not_reported_as_zero_hits(self):
        indexer = FakeIndexer(recent=False)
        self.assertEqual(self.scan(indexer, self.entries())[0]["status"], "no_recent_telemetry")
        self.assertEqual(len(indexer.requests), 1)
        self.assertEqual(self.scan(FakeIndexer(error=True), self.entries())[0]["status"], "search_failed")

    def test_wildcard_on_integer_field_is_reported_without_running_a_query(self):
        class IntegerIndexer(FakeIndexer):
            def request(self, path, body, content_type="application/json"):
                if "/_field_caps?" in path:
                    return {"fields": {"data.win.eventdata.image": {
                        "integer": {"searchable": True},
                    }}}
                return super().request(path, body, content_type)

        indexer = IntegerIndexer()
        self.assertEqual(self.scan(indexer, self.entries())[0]["status"],
                         "incompatible_field_type")
        self.assertEqual(len(indexer.requests), 1)

    def test_rejects_conflicting_field_mappings(self):
        key = "sample"
        self.assertIsNone(searchable_mapping({key: {"keyword": {"searchable": True},
                                                   "unmapped": {"searchable": False}}}, key))
