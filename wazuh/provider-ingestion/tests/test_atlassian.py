"""Unit tests for the B89 Bitbucket posture and Jira audit collector (no network)."""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys
import unittest
import urllib.error
from datetime import timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
spec = importlib.util.spec_from_file_location("b89_atlassian", ROOT / "atlassian" / "atlassian.py")
assert spec and spec.loader
AT = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AT)


class Response(io.BytesIO):
    def __init__(self, payload: object, status: int = 200) -> None:
        super().__init__(json.dumps(payload).encode())
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


class Fake:
    """Fake urlopen routed by URL substring; ``403`` values raise HTTPError like urllib does."""

    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.urls: list[str] = []

    def __call__(self, request, timeout=0):
        self.urls.append(request.full_url)
        for needle, payload in self.routes.items():
            if needle in request.full_url:
                if isinstance(payload, int):
                    raise urllib.error.HTTPError(request.full_url, payload, "denied", {}, io.BytesIO(b"{}"))
                return Response(payload)
        raise AssertionError(f"unexpected request {request.full_url}")


def workspace(public_api: bool = False, protections=("push",), hooks=(), keys=(), admins=("u1|Ana",)):
    return {
        "/repositories/acme?": {"values": [
            {"slug": "payments", "name": "Payments", "is_private": True, "mainbranch": {"name": "main"},
             "project": {"key": "PAY"}},
            {"slug": "public-api", "name": "Public API", "is_private": not public_api,
             "mainbranch": {"name": "master"}, "project": {"key": "API"}},
        ]},
        "/repositories/acme/payments/branch-restrictions": {"values": [
            {"kind": kind, "branch_match_kind": "glob", "pattern": "main"} for kind in protections
        ]},
        "/repositories/acme/public-api/branch-restrictions": {"values": [
            {"kind": "restrict_merges", "branch_match_kind": "branching_model", "branch_type": "production"},
        ]},
        "/repositories/acme/payments/hooks": {"values": [
            {"uuid": uid, "url": f"https://{host}/hook?secret=x"} for uid, host in hooks
        ]},
        "/repositories/acme/public-api/hooks": {"values": []},
        "/repositories/acme/payments/deploy-keys": {"values": [{"id": i, "label": label} for i, label in keys]},
        "/repositories/acme/public-api/deploy-keys": {"values": []},
        "/workspaces/acme/permissions": {"values": [
            {"permission": "owner", "user": {"account_id": a.split("|")[0], "display_name": a.split("|")[1]}}
            for a in admins
        ] + [{"permission": "collaborator", "user": {"account_id": "x9", "display_name": "Dev"}}]},
    }


def client(routes: dict, base: str = AT.BITBUCKET_API, product: str = "Bitbucket"):
    return AT.Atlassian(base, "user", "token", product, opener=Fake(routes))


CONFIG = {"workspace": "acme", "username_file": "-", "token_file": "-"}


class BitbucketTests(unittest.TestCase):
    def test_first_run_is_baseline_without_change_events(self) -> None:
        events, state = AT.collect_bitbucket(CONFIG, {}, client(workspace()))
        types = [e["b89"]["event_type"] for e in events]
        self.assertEqual(types, ["posture_summary"])
        summary = events[-1]["bitbucket"]["posture"]
        self.assertEqual(summary["repos"], 2)
        self.assertEqual(summary["main_protected"], 2)
        self.assertEqual(summary["admins"], 1)
        self.assertIn("snapshot", state)

    def test_changes_against_previous_snapshot(self) -> None:
        _, state = AT.collect_bitbucket(CONFIG, {}, client(workspace()))
        changed = workspace(public_api=True, protections=(), hooks=[("{h1}", "evil.example.net")],
                            keys=[(7, "ci")], admins=("u1|Ana", "u2|Mallory"))
        events, _ = AT.collect_bitbucket(CONFIG, state, client(changed))
        types = sorted(e["b89"]["event_type"] for e in events)
        self.assertEqual(types, sorted([
            "repo_made_public", "branch_protection_removed", "main_unprotected", "webhook_added",
            "deploy_key_added", "workspace_admin_added", "posture_summary",
        ]))
        hook = next(e for e in events if e["b89"]["event_type"] == "webhook_added")["bitbucket"]
        # Only the host of the webhook leaves the collector (the query carried a secret).
        self.assertEqual(hook["change"]["target"], "evil.example.net")
        self.assertNotIn("secret", json.dumps(events))

    def test_repo_deleted_and_admin_removed(self) -> None:
        _, state = AT.collect_bitbucket(CONFIG, {}, client(workspace(admins=("u1|Ana", "u2|Bob"))))
        routes = workspace(admins=("u1|Ana",))
        routes["/repositories/acme?"] = {"values": routes["/repositories/acme?"]["values"][:1]}
        events, _ = AT.collect_bitbucket(CONFIG, state, client(routes))
        types = {e["b89"]["event_type"] for e in events}
        self.assertTrue({"repo_deleted", "workspace_admin_removed"} <= types)

    def test_forbidden_optional_endpoint_is_a_coverage_gap(self) -> None:
        routes = workspace()
        routes["/workspaces/acme/permissions"] = 403
        events, state = AT.collect_bitbucket(CONFIG, {}, client(routes))
        gaps = [e["bitbucket"]["gap"] for e in events if e["b89"]["event_type"] == "coverage_gap"]
        self.assertEqual(gaps, ["workspace_permissions"])
        self.assertIsNone(state["snapshot"]["admins"])
        self.assertIsNone(events[-1]["bitbucket"]["posture"]["admins"])

    def test_unprotected_main_is_reported_once_a_day(self) -> None:
        routes = workspace(protections=())
        events, state = AT.collect_bitbucket(CONFIG, {}, client(routes))
        self.assertEqual(sum(e["b89"]["event_type"] == "main_unprotected" for e in events), 1)
        events, _ = AT.collect_bitbucket(CONFIG, state, client(routes))
        self.assertEqual(sum(e["b89"]["event_type"] == "main_unprotected" for e in events), 0)

    def test_glob_and_branching_model_cover_main(self) -> None:
        self.assertTrue(AT.covers_main({"pattern": "ma*"}, "main"))
        self.assertFalse(AT.covers_main({"pattern": "release/*"}, "main"))
        self.assertTrue(AT.covers_main({"branch_match_kind": "branching_model", "branch_type": "production"}, "main"))
        self.assertFalse(AT.covers_main({"pattern": "main"}, ""))

    def test_invalid_workspace_fails_closed(self) -> None:
        with self.assertRaises(AT.ProviderError):
            AT.collect_bitbucket({**CONFIG, "workspace": "../etc"}, {}, client({}))

    def test_pagination_cannot_leave_the_api_host(self) -> None:
        routes = {"/repositories/acme?": {"values": [], "next": "https://evil.example/2.0/x"}}
        with self.assertRaises(AT.ProviderError):
            AT.collect_bitbucket(CONFIG, {}, client(routes))


JIRA = "https://acme.atlassian.net"


def record(rid: int, summary: str, created: str = "2026-12-04T10:00:00.000+0000", **extra) -> dict:
    return {"id": rid, "summary": summary, "created": created, "category": "user management",
            "authorAccountId": "acc-1", "remoteAddress": "203.0.113.7", **extra}


class JiraTests(unittest.TestCase):
    def jira(self, records, total=None):
        return client({"/auditing/record": {"records": records, "total": len(records) if total is None else total}},
                      base=JIRA + "/rest/api/3", product="Jira")

    def test_kinds_and_admin_group(self) -> None:
        records = [
            record(1, "User added to group", objectItem={"name": "ana", "typeName": "USER"},
                   associatedItems=[{"name": "jira-administrators"}]),
            record(2, "User added to group", associatedItems=[{"name": "jira-software-users"}]),
            record(3, "Permission scheme updated"),
            record(4, "Global permission added", associatedItems=[{"name": "site-admins"}]),
            record(5, "Project deleted"),
            record(6, "Workflow updated"),
            record(7, "Something new"),
        ]
        events, state = AT.collect_jira({"base_url": JIRA}, {}, self.jira(records))
        audits = [e["jira"]["audit"] for e in events]
        self.assertEqual([a["kind"] for a in audits], [
            "group_member_added", "group_member_added", "permission_scheme_changed",
            "global_permission_changed", "project_deleted", "workflow_changed", "other"])
        self.assertEqual([a["admin_group"] for a in audits][:4], ["true", "false", "false", "true"])
        self.assertEqual(audits[0]["remote_ip"], "203.0.113.7")
        self.assertEqual(events[0]["jira"]["site"], "acme.atlassian.net")
        self.assertEqual(len(state["seen"]), 7)

    def test_dedupe_across_runs_with_overlap(self) -> None:
        _, state = AT.collect_jira({"base_url": JIRA}, {}, self.jira([record(1, "Project deleted")]))
        events, _ = AT.collect_jira({"base_url": JIRA}, state, self.jira([record(1, "Project deleted"),
                                                                         record(2, "Workflow updated")]))
        self.assertEqual([e["jira"]["audit"]["id"] for e in events], ["2"])

    def test_cursor_uses_overlap(self) -> None:
        fake = Fake({"/auditing/record": {"records": [], "total": 0}})
        api = AT.Atlassian(JIRA + "/rest/api/3", "u", "t", "Jira", opener=fake)
        AT.collect_jira({"base_url": JIRA}, {"cursor": "2026-12-04T10:00:00Z"}, api)
        self.assertIn("from=2026-12-04T09%3A45%3A00Z", fake.urls[0])

    def test_non_atlassian_host_is_refused(self) -> None:
        with self.assertRaises(AT.ProviderError):
            AT.collect_jira({"base_url": "https://acme.example.com"}, {}, self.jira([]))

    def test_bad_remote_address_is_dropped(self) -> None:
        events, _ = AT.collect_jira({"base_url": JIRA}, {},
                                    self.jira([record(1, "Project deleted", remoteAddress="<script>")]))
        self.assertEqual(events[0]["jira"]["audit"]["remote_ip"], "")

    def test_unauthorized_raises_auth_denied(self) -> None:
        api = AT.Atlassian(JIRA + "/rest/api/3", "u", "t", "Jira", opener=Fake({"/auditing/record": 401}))
        with self.assertRaises(AT.ProviderError) as caught:
            AT.collect_jira({"base_url": JIRA}, {}, api)
        self.assertEqual(caught.exception.auth, "denied")


class SummaryShapeTests(unittest.TestCase):
    def test_finding_window(self) -> None:
        self.assertEqual(AT.FINDING_EVERY, timedelta(hours=24))


if __name__ == "__main__":
    unittest.main()
