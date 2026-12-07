#!/usr/bin/env python3
"""Bitbucket Cloud posture and Jira Cloud audit → JSONL for Wazuh. Read-only.

Two modes, one module (shared auth, pagination and event shape):

``bitbucket``
    Polls the workspace posture (repositories, visibility, branch restrictions on the main
    branch, webhooks, deploy keys and workspace administrators) and emits one event per *change*
    against the previous snapshot kept in the state file: a repository that became public, a
    branch protection removed from the main branch, a new admin, webhook or deploy key, a deleted
    repository. The first run only records the baseline (no change events) so an install does not
    flood the SOC. Every run also emits one ``posture_summary`` event (counts) that the B89
    console uses for its metrics, plus ``main_unprotected`` findings at most once a day per repo.

``jira``
    Reads ``GET /rest/api/3/auditing/record`` (Jira administrators) from a cursor with overlap,
    deduplicated by record id, and normalizes each record into ``jira.audit.kind`` so the rules
    match a stable vocabulary instead of free-text summaries.

Secrets are files (0600) named in the config; values never reach logs or events. Webhook URLs are
reduced to their host. HTTP 403 on an optional endpoint becomes a ``coverage_gap`` event instead of
failing the whole run.
"""

from __future__ import annotations

import argparse
import base64
import pathlib
import re
import sys
import urllib.parse
from datetime import timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "common"))
from b89_collector import (  # noqa: E402
    ProviderError,
    bounded_ids,
    http_json,
    iso,
    parse_iso,
    read_secret,
    run_collector,
    utc_now,
)

BITBUCKET_API = "https://api.bitbucket.org/2.0"
JIRA_HOST = re.compile(r"https://[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net")
WORKSPACE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,99}", re.I)
MAX_PAGES = 50
MAX_REPOS = 500
JIRA_PAGE = 1000
JIRA_OVERLAP = timedelta(minutes=15)
FINDING_EVERY = timedelta(hours=24)
ADMIN_GROUP = re.compile(r"(^|[-_ ])(admins?|administrators?|site-admins|org-admins|system-administrators)($|[-_ ])", re.I)

# Jira audit summaries (English, as returned by Jira Cloud) → stable kind. First match wins.
JIRA_KINDS: tuple[tuple[str, re.Pattern], ...] = (
    ("group_member_added", re.compile(r"user added to group", re.I)),
    ("group_member_removed", re.compile(r"user removed from group", re.I)),
    ("global_permission_changed", re.compile(r"global permission", re.I)),
    ("permission_scheme_changed", re.compile(r"permission scheme", re.I)),
    ("security_scheme_changed", re.compile(r"(issue )?security (scheme|level)", re.I)),
    ("project_deleted", re.compile(r"project (was )?(deleted|moved to trash|archived)", re.I)),
    ("project_created", re.compile(r"project (was )?created", re.I)),
    ("user_created", re.compile(r"user (was )?created|user invited", re.I)),
    ("user_deactivated", re.compile(r"user (was )?(deactivated|deleted|removed)", re.I)),
    ("workflow_changed", re.compile(r"workflow", re.I)),
    ("api_token_or_app", re.compile(r"(app|add-on|connect|forge).*(installed|uninstalled|enabled|disabled)", re.I)),
)


def _auth_header(user: str, token: str) -> dict:
    raw = f"{user}:{token}".encode("utf-8")
    return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}


class Atlassian:
    """Minimal read-only HTTPS client bound to one API base (no redirects to other hosts)."""

    def __init__(self, base: str, user: str, token: str, product: str, opener=None) -> None:
        self.base = base.rstrip("/")
        self.headers = _auth_header(user, token)
        self.product = product
        self.opener = opener
        self.gaps: list[str] = []

    def get(self, path_or_url: str, *, optional: str | None = None) -> dict | None:
        url = path_or_url if path_or_url.startswith("https://") else self.base + path_or_url
        if not url.startswith(self.base + "/"):
            raise ProviderError(f"{self.product} pagination left the API host")
        status, payload = http_json("GET", url, self.headers, opener=self.opener)
        if status in (401,):
            raise ProviderError(f"{self.product} refused the credential", status, auth="denied")
        if status == 403 and optional:
            self.gaps.append(optional)
            return None
        if status == 403:
            raise ProviderError(f"{self.product} denied the request", status, auth="denied")
        if status == 404 and optional:
            return None
        if status != 200 or not isinstance(payload, dict):
            raise ProviderError(f"{self.product} request failed", status)
        return payload

    def paged(self, path: str, *, optional: str | None = None) -> list[dict] | None:
        """Bitbucket 2.0 pagination (``values`` + ``next``)."""
        items: list[dict] = []
        url: str | None = path
        for _ in range(MAX_PAGES):
            if not url:
                break
            payload = self.get(url, optional=optional)
            if payload is None:
                return None if not items else items
            items.extend(item for item in payload.get("values") or [] if isinstance(item, dict))
            url = payload.get("next") if isinstance(payload.get("next"), str) else None
        return items


def _event(vendor: str, event_type: str, now: str, body: dict) -> dict:
    return {"b89": {"vendor": vendor, "source": "audit" if vendor == "jira" else "posture",
                    "event_type": event_type, "collected_at": now}, vendor: body}


def _host(url: object) -> str:
    try:
        return (urllib.parse.urlparse(str(url)).hostname or "")[:253]
    except ValueError:
        return ""



def covers_main(restriction: dict, main: str) -> bool:
    """A branch restriction applies to the main branch (exact/glob pattern or branching model)."""
    if not main:
        return False
    if str(restriction.get("branch_match_kind") or "") == "branching_model":
        return str(restriction.get("branch_type") or "") in ("production", "development")
    pattern = str(restriction.get("pattern") or "")
    if not pattern:
        return False
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(regex, main) is not None


def main_is_protected(protections: list[str]) -> bool:
    return bool({"push", "restrict_merges", "require_approvals_to_merge"} & set(protections))


# ------------------------------------------------------------------------------------- Bitbucket


def bitbucket_snapshot(client: Atlassian, workspace: str) -> dict:
    """Read the workspace posture. Returns ``{"repos": {...}, "admins": [...] | None}``."""
    repos: dict[str, dict] = {}
    listing = client.paged(f"/repositories/{workspace}?pagelen=100&fields=next,values.slug,values.name,"
                           "values.is_private,values.mainbranch.name,values.updated_on,values.project.key")
    for repo in (listing or [])[:MAX_REPOS]:
        slug = str(repo.get("slug") or "")
        if not slug:
            continue
        main = str(((repo.get("mainbranch") or {}).get("name")) or "") if isinstance(repo.get("mainbranch"), dict) else ""
        restrictions = client.paged(
            f"/repositories/{workspace}/{urllib.parse.quote(slug)}/branch-restrictions?pagelen=100",
            optional="branch_restrictions",
        )
        protected = sorted({
            str(item.get("kind") or "") for item in restrictions or [] if covers_main(item, main)
        } - {""})
        hooks = client.paged(f"/repositories/{workspace}/{urllib.parse.quote(slug)}/hooks?pagelen=100",
                             optional="webhooks")
        keys = client.paged(f"/repositories/{workspace}/{urllib.parse.quote(slug)}/deploy-keys?pagelen=100",
                            optional="deploy_keys")
        repos[slug] = {
            "name": str(repo.get("name") or slug)[:200],
            "project": str(((repo.get("project") or {}).get("key")) or "")[:50] if isinstance(repo.get("project"), dict) else "",
            "private": repo.get("is_private") is not False,
            "main": main[:200],
            "protections": protected if restrictions is not None else None,
            "webhooks": sorted({f"{h.get('uuid')}|{_host(h.get('url'))}" for h in hooks or []}) if hooks is not None else None,
            "deploy_keys": sorted({f"{k.get('id')}|{str(k.get('label') or '')[:80]}" for k in keys or []}) if keys is not None else None,
        }
    admins = client.paged(f"/workspaces/{workspace}/permissions?pagelen=100", optional="workspace_permissions")
    admin_ids = None
    if admins is not None:
        admin_ids = sorted({
            f"{(m.get('user') or {}).get('account_id') or (m.get('user') or {}).get('uuid')}|"
            f"{str((m.get('user') or {}).get('display_name') or '')[:120]}"
            for m in admins
            if isinstance(m.get("user"), dict) and str(m.get("permission") or "") == "owner"
        })
    return {"repos": repos, "admins": admin_ids}


def _repo_body(workspace: str, slug: str, repo: dict, **extra) -> dict:
    return {"workspace": workspace,
            "repo": {"slug": slug, "name": repo.get("name", slug), "project": repo.get("project", ""),
                     "private": "true" if repo.get("private") else "false", "main_branch": repo.get("main", "")},
            **extra}


def bitbucket_diff(workspace: str, before: dict, after: dict, now: str) -> list[dict]:
    events: list[dict] = []
    old_repos, new_repos = before.get("repos") or {}, after.get("repos") or {}
    for slug, repo in new_repos.items():
        old = old_repos.get(slug)
        if old is None:
            if not repo["private"]:
                events.append(_event("bitbucket", "repo_created_public", now, _repo_body(workspace, slug, repo)))
            continue
        if old.get("private") and not repo["private"]:
            events.append(_event("bitbucket", "repo_made_public", now, _repo_body(workspace, slug, repo)))
        if old.get("protections") is not None and repo.get("protections") is not None:
            removed = sorted(set(old["protections"]) - set(repo["protections"]))
            added = sorted(set(repo["protections"]) - set(old["protections"]))
            if removed:
                events.append(_event("bitbucket", "branch_protection_removed", now,
                                     _repo_body(workspace, slug, repo, change={"kinds": removed})))
            if added:
                events.append(_event("bitbucket", "branch_protection_added", now,
                                     _repo_body(workspace, slug, repo, change={"kinds": added})))
        for field, add_type, remove_type in (("webhooks", "webhook_added", "webhook_removed"),
                                             ("deploy_keys", "deploy_key_added", "deploy_key_removed")):
            if old.get(field) is None or repo.get(field) is None:
                continue
            for entry in sorted(set(repo[field]) - set(old[field])):
                ident, _, label = entry.partition("|")
                events.append(_event("bitbucket", add_type, now,
                                     _repo_body(workspace, slug, repo, change={"id": ident[:80], "target": label})))
            for entry in sorted(set(old[field]) - set(repo[field])):
                ident, _, label = entry.partition("|")
                events.append(_event("bitbucket", remove_type, now,
                                     _repo_body(workspace, slug, repo, change={"id": ident[:80], "target": label})))
    for slug in sorted(set(old_repos) - set(new_repos)):
        events.append(_event("bitbucket", "repo_deleted", now, _repo_body(workspace, slug, old_repos[slug])))
    if before.get("admins") is not None and after.get("admins") is not None:
        for change, entries in (("workspace_admin_added", set(after["admins"]) - set(before["admins"])),
                                ("workspace_admin_removed", set(before["admins"]) - set(after["admins"]))):
            for entry in sorted(entries):
                ident, _, name = entry.partition("|")
                events.append(_event("bitbucket", change, now,
                                     {"workspace": workspace, "member": {"id": ident[:128], "name": name}}))
    return events


def bitbucket_findings(workspace: str, snapshot: dict, reported: dict, now_dt, now: str) -> tuple[list[dict], dict]:
    """Posture findings repeated at most once per day per repository."""
    events, next_reported = [], {}
    for slug, repo in snapshot["repos"].items():
        if repo.get("protections") is None or not repo.get("main"):
            continue
        if main_is_protected(repo["protections"]):
            continue
        last = reported.get(slug)
        if last and now_dt - parse_iso(last) < FINDING_EVERY:
            next_reported[slug] = last
            continue
        events.append(_event("bitbucket", "main_unprotected", now, _repo_body(workspace, slug, repo)))
        next_reported[slug] = now
    return events, next_reported


def bitbucket_summary(workspace: str, snapshot: dict, gaps: list[str], now: str) -> dict:
    repos = snapshot["repos"].values()
    measurable = [r for r in repos if r.get("protections") is not None and r.get("main")]
    unprotected = [r for r in measurable if not main_is_protected(r["protections"])]
    return _event("bitbucket", "posture_summary", now, {
        "workspace": workspace,
        "posture": {
            "repos": len(snapshot["repos"]),
            "public_repos": sum(1 for r in repos if not r.get("private")),
            "main_protected": len(measurable) - len(unprotected),
            "main_unprotected": len(unprotected),
            "webhooks": sum(len(r.get("webhooks") or []) for r in repos),
            "deploy_keys": sum(len(r.get("deploy_keys") or []) for r in repos),
            "admins": len(snapshot["admins"]) if snapshot.get("admins") is not None else None,
            "coverage_gaps": sorted(set(gaps)),
        },
    })


def collect_bitbucket(config: dict, state: dict, client: Atlassian | None = None) -> tuple[list[dict], dict]:
    workspace = str(config.get("workspace") or "")
    if not WORKSPACE.fullmatch(workspace):
        raise ProviderError("Bitbucket workspace is missing or invalid", code="config_invalid")
    if client is None:
        client = Atlassian(BITBUCKET_API, read_secret(pathlib.Path(config["username_file"])),
                           read_secret(pathlib.Path(config["token_file"])), "Bitbucket")
    now_dt = utc_now()
    now = iso(now_dt)
    snapshot = bitbucket_snapshot(client, workspace)
    previous = state.get("snapshot")
    events = bitbucket_diff(workspace, previous, snapshot, now) if isinstance(previous, dict) else []
    findings, reported = bitbucket_findings(workspace, snapshot, dict(state.get("reported") or {}), now_dt, now)
    events.extend(findings)
    for gap in sorted(set(client.gaps)):
        events.append(_event("bitbucket", "coverage_gap", now, {"workspace": workspace, "gap": gap}))
    events.append(bitbucket_summary(workspace, snapshot, client.gaps, now))
    return events, {"snapshot": snapshot, "reported": reported, "cursor": now}


def probe_bitbucket(config: dict, opener=None) -> None:
    client = Atlassian(BITBUCKET_API, read_secret(pathlib.Path(config["username_file"])),
                       read_secret(pathlib.Path(config["token_file"])), "Bitbucket", opener=opener)
    client.get(f"/workspaces/{config.get('workspace')}")


# ------------------------------------------------------------------------------------------ Jira


def jira_kind(summary: str) -> str:
    for kind, pattern in JIRA_KINDS:
        if pattern.search(summary):
            return kind
    return "other"


def jira_event(record: dict, site: str, now: str) -> dict:
    summary = str(record.get("summary") or "")[:300]
    item = record.get("objectItem") if isinstance(record.get("objectItem"), dict) else {}
    associated = [a for a in record.get("associatedItems") or [] if isinstance(a, dict)]
    names = [str(item.get("name") or "")] + [str(a.get("name") or "") for a in associated]
    kind = jira_kind(summary)
    admin_group = kind in ("group_member_added", "group_member_removed", "global_permission_changed") and any(
        ADMIN_GROUP.search(name) for name in names if name
    )
    changed = [c for c in record.get("changedValues") or [] if isinstance(c, dict)]
    remote = str(record.get("remoteAddress") or "")
    return _event("jira", "audit", now, {
        "site": site,
        "audit": {
            "id": str(record.get("id") or ""),
            "created": str(record.get("created") or ""),
            "summary": summary,
            "category": str(record.get("category") or "")[:100],
            "event_source": str(record.get("eventSource") or "")[:100],
            "kind": kind,
            "admin_group": "true" if admin_group else "false",
            "author_id": str(record.get("authorAccountId") or record.get("authorKey") or "")[:128],
            "remote_ip": remote[:45] if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", remote) else "",
            "object": {"name": str(item.get("name") or "")[:200], "type": str(item.get("typeName") or "")[:64]},
            "associated": [n[:120] for n in names[1:] if n][:10],
            "changes": [str(c.get("fieldName") or "")[:80] for c in changed][:10],
        },
    })


CLOUD_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def jira_api_base(base: str, config: dict, opener=None) -> str:
    """REST base for the site. Scoped API tokens only authenticate through the platform gateway
    (api.atlassian.com/ex/jira/<cloudId>), which classic tokens also accept; the site URL stays as
    the fallback when the cloud id cannot be resolved."""
    cloud_id = str(config.get("cloud_id") or "").strip().lower()
    if not CLOUD_ID.fullmatch(cloud_id):
        try:
            status, payload = http_json("GET", base + "/_edge/tenant_info", {}, opener=opener)
        except Exception:  # noqa: BLE001 - discovery is best effort
            status, payload = 0, None
        cloud_id = str((payload or {}).get("cloudId") or "").lower() if status == 200 and isinstance(payload, dict) else ""
    if CLOUD_ID.fullmatch(cloud_id):
        return f"https://api.atlassian.com/ex/jira/{cloud_id}/rest/api/3"
    return base + "/rest/api/3"


def collect_jira(config: dict, state: dict, client: Atlassian | None = None) -> tuple[list[dict], dict]:
    base = str(config.get("base_url") or "").rstrip("/")
    if not JIRA_HOST.fullmatch(base):
        raise ProviderError("Jira URL must be https://<site>.atlassian.net", code="config_invalid")
    if client is None:
        client = Atlassian(jira_api_base(base, config), read_secret(pathlib.Path(config["email_file"])),
                           read_secret(pathlib.Path(config["token_file"])), "Jira")
    site = urllib.parse.urlparse(base).hostname or ""
    now_dt = utc_now()
    now = iso(now_dt)
    cursor = state.get("cursor")
    since = parse_iso(cursor) - JIRA_OVERLAP if cursor else now_dt - timedelta(hours=int(config.get("initial_lookback_hours", 24)))
    seen = list(state.get("seen") or [])
    seen_set = set(seen)
    events: list[dict] = []
    newest = parse_iso(cursor) if cursor else since
    offset = 0
    for _ in range(MAX_PAGES):
        query = urllib.parse.urlencode({"from": iso(since), "to": now, "offset": offset, "limit": JIRA_PAGE})
        payload = client.get(f"/auditing/record?{query}")
        records = [r for r in (payload or {}).get("records") or [] if isinstance(r, dict)]
        for record in records:
            event = jira_event(record, site, now)
            audit = event["jira"]["audit"]
            if not audit["id"] or audit["id"] in seen_set:
                continue
            seen.append(audit["id"])
            seen_set.add(audit["id"])
            events.append(event)
            try:
                newest = max(newest, parse_iso(audit["created"]))
            except ValueError:
                pass
        total = (payload or {}).get("total")
        offset += len(records)
        if not records or (isinstance(total, int) and offset >= total):
            break
    return events, {"cursor": iso(newest), "seen": bounded_ids(seen, 20000)}


def probe_jira(config: dict, opener=None) -> None:
    base = str(config.get("base_url") or "").rstrip("/")
    if not JIRA_HOST.fullmatch(base):
        raise ProviderError("Jira URL must be https://<site>.atlassian.net", code="config_invalid")
    client = Atlassian(jira_api_base(base, config, opener), read_secret(pathlib.Path(config["email_file"])),
                       read_secret(pathlib.Path(config["token_file"])), "Jira", opener=opener)
    # The audit log is what the collector reads (Jira admin); /myself needs a scope it never uses.
    client.get("/auditing/record?limit=1")


def scalar_cursor(state: dict) -> str | None:
    cursor = state.get("cursor")
    return cursor if isinstance(cursor, str) and cursor else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("bitbucket", "jira"))
    parser.add_argument("--config", required=True, type=pathlib.Path)
    args = parser.parse_args()
    if args.mode == "bitbucket":
        return run_collector("b89-bitbucket", args.config, collect_bitbucket, source_id="bitbucket",
                             vendor="bitbucket", source="posture", probe=probe_bitbucket,
                             watermark=scalar_cursor)
    return run_collector("b89-jira", args.config, collect_jira, source_id="jira", vendor="jira",
                         source="audit", probe=probe_jira, watermark=scalar_cursor)


if __name__ == "__main__":
    raise SystemExit(main())
