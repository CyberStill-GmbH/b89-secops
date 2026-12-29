"""GraphQL traffic collector: 31-day backfill, live edge, window splitting, Logpush-shaped events."""
import importlib.util
import pathlib
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cloudflare"))
sys.path.insert(0, str(ROOT / "common"))
spec = importlib.util.spec_from_file_location("cloudflare_traffic", ROOT / "cloudflare/traffic.py")
TR = importlib.util.module_from_spec(spec)
spec.loader.exec_module(TR)

NOW = datetime(2026, 11, 18, 16, 0, tzinfo=timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeClient:
    """One HTTP row every 30 min, one DNS row every hour; optional dense minute."""

    def __init__(self, dense_at=None):
        self.queries = []
        self.dense_at = dense_at

    def graphql(self, query, variables):
        since = datetime.strptime(variables["since"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        until = datetime.strptime(variables["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.queries.append((since, until))
        http = "httpRequestsAdaptive" in query
        rows = []
        if self.dense_at and since <= self.dense_at < until and http:
            rows = [{"datetime": iso(self.dense_at), "clientIP": "192.0.2.9"}] * variables["limit"]
            return {"viewer": {"zones": [{"httpRequestsAdaptive": rows}]}}
        step = timedelta(minutes=30 if http else 60)
        t = since.replace(minute=0, second=0)
        while t < until:
            if t >= since:
                rows.append({"datetime": iso(t), "clientIP": "192.0.2.1", "clientRequestPath": "/a",
                             "clientRequestQuery": "?x=1", "edgeResponseStatus": 200} if http else
                            {"datetime": iso(t), "queryName": "b89.io", "queryType": "A", "responseCode": "NOERROR",
                             "sampleInterval": 1})
            t += step
        return {"viewer": {"zones": [{("httpRequestsAdaptive" if http else "dnsAnalyticsAdaptive"): rows}]}}


def run(config, state, client):
    with patch.object(TR, "utc_now", return_value=NOW), \
         patch.object(TR, "discover", return_value=[{"id": "z1", "name": "example.test"}]):
        return TR.collect(config, state, client)


class TrafficTests(unittest.TestCase):
    def test_first_run_starts_30_days_back_and_is_budgeted(self):
        client = FakeClient()
        # Sin el tope de consultas por lote para medir el tope de filas.
        # El tope de consultas por lote es como máximo 50: el de filas (40) es el que corta aquí.
        events, state = run({"max_rows_per_batch": 40, "max_queries_per_batch": 50}, {}, client)
        self.assertGreaterEqual(len(events), 40)
        self.assertLess(len(events), 50)
        self.assertIsNone(state["query_deferred_reason"])
        self.assertEqual(client.queries[0][0], NOW - timedelta(days=30))
        self.assertTrue(state["catching_up"])
        first = events[0]
        self.assertEqual(first["b89"]["source"], "graphql-history")
        self.assertTrue(first["b89"]["sampled"])
        self.assertEqual(first["b89"]["event_type"], "http")
        self.assertEqual(first["cloudflare"]["http"]["uri"], "/a?x=1")
        self.assertEqual(first["cloudflare"]["zone_name"], "example.test")

    def test_resumes_from_cursor_until_live_edge_without_gaps(self):
        client = FakeClient()
        state = {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=3)),
                                    "dns_logs": iso(NOW - timedelta(hours=3))}}}
        events, state = run({"lag_minutes": 5}, state, client)
        edge = iso(NOW - timedelta(minutes=5))
        self.assertEqual(state["cursors"]["z1"], {"http_requests": edge, "dns_logs": edge})
        self.assertFalse(state["catching_up"])
        http = [e for e in events if e["b89"]["event_type"] == "http"]
        self.assertEqual(len(http), 6)  # 3 h, una cada 30 min
        self.assertEqual({e["b89"]["source"] for e in http}, {"graphql-history", "graphql-live"})
        windows = sorted(q for q in client.queries)
        self.assertEqual(windows[0][0], NOW - timedelta(hours=3))

    def test_full_page_is_split_and_full_minute_is_reported(self):
        dense = NOW - timedelta(minutes=30)
        client = FakeClient(dense_at=dense)
        state = {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=1)),
                                    "dns_logs": iso(NOW - timedelta(minutes=5))}}}
        events, state = run({"max_rows_per_batch": 10**6, "max_queries_per_batch": 50}, state, client)
        self.assertEqual(state["truncated_windows"], 1)
        self.assertTrue(any(until - since <= TR.MIN_WINDOW for since, until in client.queries))

    def test_query_budget_defers_without_skipping_windows(self):
        client = FakeClient()
        start = NOW - timedelta(days=30)
        events, state = run({"max_rows_per_batch": 10**6, "max_queries_per_batch": 3}, {}, client)
        self.assertEqual(state["query_budget_used"], 3)
        self.assertEqual(state["query_deferred_reason"], "query_budget")
        self.assertEqual(len(client.queries), 3)
        # El cursor solo avanza hasta lo consultado: la siguiente ronda sigue donde quedó.
        for cursor in state["cursors"]["z1"].values():
            self.assertLessEqual(cursor, iso(NOW))
        self.assertEqual(client.queries[0][0], start)

    def test_never_older_than_retention(self):
        client = FakeClient()
        run({"history_days": 90, "max_rows_per_batch": 1}, {}, client)
        self.assertGreaterEqual(client.queries[0][0], NOW - timedelta(days=31))

    def test_until_closes_the_range_when_logpush_takes_over(self):
        client = FakeClient()
        stop = NOW - timedelta(hours=2)
        state = {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=3)),
                                    "dns_logs": iso(NOW - timedelta(hours=3))}}}
        _, state = run({"until": iso(stop)}, state, client)
        self.assertEqual(state["cursors"]["z1"]["http_requests"], iso(stop))
        self.assertTrue(all(until <= stop for _, until in client.queries))

    def test_field_denied_by_plan_is_dropped_and_remembered(self):
        class Denying(FakeClient):
            def graphql(self, query, variables):
                if "coloCode" in query:
                    return None
                return super().graphql(query, variables)
        with patch.object(TR, "graphql", side_effect=lambda c, q, v: (None, ["zone 'z1' does not have access to the field 'colocode' from the path"]) if "coloCode" in q else (c.graphql(q, v), [])):
            events, state = run({}, {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=2)),
                                                        "dns_logs": iso(NOW - timedelta(minutes=5))}}}, Denying())
        self.assertTrue(events)
        self.assertEqual(state["denied_fields"], {"z1": ["colocode"]})

    def test_skip_windows_are_never_requested(self):
        client = FakeClient()
        gap_from, gap_to = NOW - timedelta(hours=3), NOW - timedelta(hours=2)
        state = {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=4)),
                                    "dns_logs": iso(NOW - timedelta(hours=4))}}}
        run({"skip_windows": [[iso(gap_from), iso(gap_to)]]}, state, client)
        self.assertFalse([q for q in client.queries if q[0] < gap_to and q[1] > gap_from])

    def test_late_records_are_recovered_once_without_duplicates(self):
        class Late(FakeClient):
            """One request per minute; some minutes are published late."""
            hidden: set = set()

            def graphql(self, query, variables):
                if "httpRequestsAdaptive" not in query:
                    return super().graphql(query, variables)
                since, until = (datetime.strptime(variables[k], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                                for k in ("since", "until"))
                self.queries.append((since, until))
                rows, t = [], since.replace(second=0)
                while t < until:
                    if t >= since and t not in self.hidden:
                        rows.append({"datetime": iso(t), "rayName": f"ray{int(t.timestamp())}",
                                     "clientIP": "192.0.2.1", "clientRequestPath": "/a"})
                    t += timedelta(minutes=1)
                return {"viewer": {"zones": [{"httpRequestsAdaptive": rows}]}}

        client = Late()
        start = NOW - timedelta(minutes=11)
        client.hidden = {NOW + timedelta(minutes=m) for m in range(3, 8)}
        state = {"cursors": {"z1": {"http_requests": iso(start), "dns_logs": iso(start)}}}
        got = []
        for minute in range(0, 91, 6):
            at = NOW + timedelta(minutes=minute, microseconds=250_000)
            if minute >= 30:
                client.hidden = set()  # Cloudflare publica el tramo atrasado
            client.queries.clear()
            with patch.object(TR, "utc_now", return_value=at), \
                 patch.object(TR, "discover", return_value=[{"id": "z1", "name": "example.test"}]):
                events, state = TR.collect({}, state, client)
            self.assertLessEqual(state["query_budget_used"], 3)  # HTTP, DNS y segunda lectura
            self.assertIsNone(state["query_deferred_reason"])
            got += [e for e in events if e["b89"]["event_type"] == "http"]
        rays = [e["cloudflare"]["http"]["ray"] for e in got]
        expected = {f"ray{int((start + timedelta(minutes=m)).timestamp())}" for m in range(0, 96)}
        self.assertEqual(len(rays), len(set(rays)))
        self.assertEqual(set(rays), expected)
        self.assertEqual(state["reconciled_total"], 5)
        self.assertEqual({e["b89"]["source"] for e in got}, {"graphql-live"})
        self.assertLess(len(state["seen_rays"]["z1"]), 60)

    def test_payments_allowlist_history_never_opens_alerts_and_live_dedups(self):
        """Revisión 2 de la lista blanca: la recuperación histórica no abre alertas críticas."""
        import json
        import os
        import tempfile

        class Payments(FakeClient):
            def graphql(self, query, variables):
                data = super().graphql(query, variables)
                for row in data["viewer"]["zones"][0].get("httpRequestsAdaptive", []):
                    row.update({"clientRequestHTTPHost": "apipayments.b89.io", "clientRequestHTTPMethodName": "POST",
                                "clientRequestPath": "/auth/login", "clientRequestQuery": ""})
                return data

        feed = {"revision": 1, "entries": [{"id": "x", "name": "X", "status": "with_ip", "ips": ["203.0.113.1"]}]}
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "allowlist.json"
            path.write_text(json.dumps(feed), encoding="utf-8")
            state = {"cursors": {"z1": {"http_requests": iso(NOW - timedelta(hours=4)),
                                        "dns_logs": iso(NOW - timedelta(hours=4))}}}
            with patch.dict(os.environ, {"B89_CF_ALLOWLIST_FILE": str(path)}):
                events, next_state = run({"datasets": ["http_requests"]}, state, Payments())
        flags = [(e["b89"]["source"], e["cloudflare"]["http"]["allowlist_first"]) for e in events]
        history = [first for source, first in flags if source == "graphql-history"]
        live = [first for source, first in flags if source == "graphql-live"]
        self.assertTrue(history)
        self.assertEqual(set(history), {"false"})
        self.assertEqual(live[:1], ["true"])
        self.assertEqual(set(live[1:]), {"false"} if live[1:] else set())
        self.assertIn("allowlist_seen", next_state)


if __name__ == "__main__":
    unittest.main()
