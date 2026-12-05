# Cloudflare night containment runtime contract

Status (2026-11-30): **enabled by owner decision before the live acceptance test** (B14/B15 gate waived by the owner). API flag on, Wazuh dispatch for 101517 active, WAF rule and both lists in place. The 15-minute provisioning timer reconciles the configured zone's HTTP job directly. It uses the collector credential, with the configured response token as a fallback for a denied request. An explicitly installed root-only `/opt/b89/secrets/collectors/cloudflare-logpush-api-token` takes precedence for this job. The token needs zone Logs Write for b89.io. The global GraphQL fallback closes only after all monitored jobs report recent delivery. The dashboard verifies HTTP Logpush events in the configured zone's traffic index. “Vigilando” requires a request within 15 minutes and successful WAF and exclusion checks. Missing configuration or any Cloudflare read failure still returns a blocked outcome and does not mutate the provider.

## Required wiring and environment

The composition root should construct `CloudflareNightProvider` and `CloudflareNightContainmentService`, inject `CloudflareNightContainmentStore`, register `CloudflareNightContainmentController`, and call `service.reconcile()` on a short recurring schedule (recommended every 30 seconds). `store.ready()` must complete before the route is registered. The main app's capability/session middleware does not apply to this signed machine-to-machine route; its HMAC is the caller authentication.

Required values:

- Existing `B89_CLOUDFLARE_RESPONSE_TOKEN` and `B89_CLOUDFLARE_ACCOUNT_ID`.
- `B89_CLOUDFLARE_NIGHT_CONTAINMENT_ENABLED=true` as an explicit release gate.
- `B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID`: dedicated temporary IP list, never the manual/admin block list. It must differ from
  `B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID` (console) and `B89_CLOUDFLARE_EXCLUSION_LIST_ID`; otherwise the API refuses to start
  (`overlappingCloudflareLists`). The executor owns this list through leases, so the console must never delete from it.
  The console list is optional: token and account alone are enough for the night executor (`cloudflareBlockConfigError`),
  and `deploy-host.sh` no longer substitutes the night list when `B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID` is absent.
- `B89_CLOUDFLARE_EXCLUSION_LIST_ID`: dedicated IP list with all B89 customer, payment, provider, admin and authorized-scanner networks.
- `B89_CLOUDFLARE_WAF_ZONE_ID` and `B89_CLOUDFLARE_WAF_RULE_ID`.
- Existing `B89_WAZUH_PUSH_SECRET`, shared with the trusted Wazuh Manager. The dispatch uses its own HMAC domain (`cloudflare-night-containment-v1`) so signatures cannot be replayed as generic ingestion pushes.
- PostgreSQL migration `20261130140000_cloudflare_night_containment`.

The Cloudflare token needs Account Filter Lists Edit (which also permits list reads) and Zone WAF Read for the configured zone. It does not need permission to write WAF rules. The runtime also requires a live callback over the durable B89 payments/business allowlist; if that database read is unavailable, it blocks. It does not use seed data as proof. The runtime checks both Cloudflare IP lists, requires the exclusion categories `customer`, `provider` and `admin` to be represented by item comments such as `category=customer` (owner decision 2026-11-30: the durable allowlist only classifies client/provider networks and there are no authorized scanners; `category=payment` and `category=scanner` are accepted but optional), and verifies that the configured enabled WAF rule has action `block` and references the dedicated block list while excluding the approved list. Missing categories, an empty/invalid list, a missing rule, or an API error blocks the response.

## Signed dispatch

The only current eligible source is Wazuh rule **101517** in `wazuh/provider-ingestion/rules/b89_cloudflare_rules.xml`.
It counts at least 15 events from rule 101516 over 120 seconds for the same
`cloudflare.http.client_ip`, with `b89.source=logpush`. Rule 101516 matches sensitive-path probes in the
`http_requests` dataset. This rule does not establish SQL injection, exploit, or WAF-signature activity;
those classes must not be inferred or dispatched under 101517.

The dedicated `custom-b89-night-containment` wrapper checks exact alert rule ID, source, dataset, and
required host/zone/IP/path/timestamp fields. Host must be a valid DNS hostname; `cloudflare.scope_id`
must be a valid zone reference, which the API then requires to equal the configured zone ID. Source IP
is parsed as an IP (the API enforces public exact-IP policy). Host and path are not sent: `pathRef` is
SHA-256 of the observed path. The wrapper sends the Wazuh alert ID as `alertRef`, `ruleRef=101516`,
`evidenceCount=15`, `evidenceWindowSeconds=120`, and `attackClass=sensitive_path_scan`. Event time comes
from `cloudflare.http.datetime`, zone from `cloudflare.scope_id`. Query strings, request bodies, user
agents, complete events, and provider tokens are excluded.

The XML template is `wazuh/manager/ossec.b89-night-containment.xml.tmpl`; setup installs the wrapper
without enabling its integration. `infra/aws-poweruser/scripts/activate-wazuh-night-containment.sh`
requires `B89_WAZUH_NIGHT_CONTAINMENT_ACTIVATE=YES`, explicit API enablement, configured Cloudflare
list/WAF IDs, a synchronized HMAC secret, and rule 101517 installed in Wazuh. It adds only this one
integration and validates Manager configuration. It never provisions or changes Cloudflare resources
and must not run until B15's live acceptance gates pass.

`POST /api/soar/cloudflare/night-containment/dispatch` accepts only the following fields (unknown fields are rejected):

```json
{
  "alertRef": "1764520320.101517",
  "executionKey": "1764520320.101517:window-key",
  "ruleId": 101517,
  "sourceIp": "203.0.113.7",
  "eventTimestamp": "2026-11-30T23:12:00Z",
  "zoneRef": "configured-zone-id",
  "pathRef": "sha256:…",
  "ruleRef": "101516",
  "evidenceCount": 15,
  "evidenceWindowSeconds": 120,
  "attackClass": "sensitive_path_scan"
}
```

For the sample, `203.0.113.7` is documentation-only and will be rejected; production dispatches must carry the observed exact public IP. The only accepted `attackClass` is `sensitive_path_scan`. Rule ID must be exactly 101517, evidence count at least 15, window exactly 120 seconds, and timestamp no older than 20 minutes or more than 30 seconds in the future. Execution time in `America/Lima` must be in `[20:00, 08:00)`.

Authentication headers are `X-B89-Timestamp` (Unix seconds) and `X-B89-Signature: sha256=<lowercase hex>`. The signature is HMAC-SHA256 with `B89_WAZUH_PUSH_SECRET` over:

```text
cloudflare-night-containment-v1.<timestamp>.<canonical-json>
```

`canonical-json` is compact JSON with properties in this exact order: `alertRef`, `executionKey`, `ruleId`, `sourceIp`, `eventTimestamp`, `zoneRef`, `pathRef`, `ruleRef`, `evidenceCount`, `evidenceWindowSeconds`, `attackClass`. The signature timestamp may differ from API time by at most 300 seconds. Secrets and full event logs must never be included in the body or logs.

## State and provider effects

PostgreSQL deduplicates each signed `executionKey` and fences per-IP leases. Each new lease starts at 60 minutes and may be extended by another valid in-window alert up to four hours from its initial start. Only an exact IP is added to the dedicated temporary list. Its comment stores a compact, base64url-encoded B89 marker with alert/execution references and initial expiry metadata; PostgreSQL lease timestamps remain authoritative, including any extension.

Cloudflare list writes are asynchronous and Cloudflare allows only one pending bulk list operation per account. A durable account mutation lock serializes add/remove operations across API replicas. The worker polls known operation IDs and releases the lock only after a terminal Cloudflare state. If a request times out or the process loses the operation ID, the lease and account lock become `unknown`; the system does not retry the mutation blindly. An operator must inspect Cloudflare and reconcile the durable state.

The worker removes only the item with the exact stored marker after the 60-minute lease expires (or at the four-hour hard cap). It does not delete other items, alter WAF configuration, close the alert, or retry an ambiguous removal. The append-only audit callback records request/submission, confirmed addition, failed or unknown outcomes, lease-extension request, cleanup request, and confirmed removal with IP, alert/execution references, lease start/expiry/hard cap and safe Cloudflare operation ID (never tokens). Keep the reconciler alive and monitored: Cloudflare IP list items do not have a native per-item expiration in the create contract, so expiry depends on this durable worker. A stalled worker can leave a temporary list entry in place; alert on worker heartbeat and cleanup-pending/unknown leases.

Dispatch outcomes include `not_actioned_outside_window`, `not_actioned_allowlisted`, `blocked_*`, `duplicate`, `pending_cloudflare_add`, `active_lease_extended`, and `unknown_*`. `202` means the signed dispatch was accepted for policy processing; only a reconciled `active` lease means the list addition completed. This route does not claim deployment or activation merely from code being present.

## Wazuh rule behaviour verified with `wazuh-logtest` (4.14.8, 2026-11-30)

`b89_cloudflare_rules.xml` did not load at all before this date: with `<var>` in the file, Wazuh expands variables in the
whole XML and reads a `$` anchor followed by `)` or `|` as a variable (`Unknown variable: ')'`). Anchors now use `\z`.
Production kept running an older file. The following behaviours shaped the fixes and must guide new rules:

1. Sibling rules are tried by **descending level**, not by file order. Exclusions are explicit (`negate`, lists): for
   example 101531/101532/101537 exclude `stg`/`uat` hosts so staging from cloud stays at 101536 (level 3).
2. Only the **final** rule of an event feeds `if_matched_sid`/`if_matched_group`. 101513 and 101740 count the group
   `b89_cf_enforced` (101510, 101539, 101541) so a blocked SQLi still counts as a block.
3. Events whose final rule is **level 0 are never counted**. 101518, 101520, 101527 and 102000 are level 1 (still below
   the alert threshold); before, 101519, 101521, 101528 and 102014 could never fire.
4. A rule with several `if_sid` parents is registered once per parent in **group** lists, so `if_matched_group`
   counts its events several times (SID lists are not affected: 101517 fires exactly on the 15th 101516).
   102011/102012 count the OWASP detectors 102001–102007, which keep six parents on purpose (one parent would let
   an injection hide the backoffice or payments-allowlist branch). Measured multiplicity is exactly 6, so 102011
   uses `frequency="20"` (fires on the 5th attack: 4 × 6 + 1 ≥ 20 > 3 × 6 + 1) and 102012 keeps `frequency="2"`
   (2nd attack). `web-attacks-owasp` cases 16–20 pin this; recompute if the detectors' parents change.
5. A correlation that counts a group only sees sources loaded before it: 101513 is defined after 101539/101541.
6. With three `<list>` elements in one rule, Wazuh ignored one; use at most two per rule.

Regression cases: `wazuh/provider-ingestion/tests/collector-cases.jsonl` now covers 101517 (15 Logpush probes) and
101519 (60 Logpush 4xx).

## Console view and early release

`GET /api/cloudflare/night-containment` (capability `cloudflare.block.read`) lists open leases and those removed in the last 72 hours, with alert reference, start, expiry and hard cap; when the executor is not configured it returns `enabled: false` instead of an error. The b89_ops *Integraciones* view shows it as **Contención nocturna (Cloudflare)**.

`POST /api/cloudflare/night-containment/:ip/release` (capability `cloudflare.block.manage`, recent sign-in, justification of 8+ characters, `expectedRevision`) is the operator early release. It never deletes from Cloudflare itself: it moves the active lease's expiry to now under revision fencing, audits `cloudflare.night_containment.release_requested` with the user, and lets the reconciler remove the exact item it owns. A released IP can be blocked again by a new valid alert; to exclude it permanently, add it to the exclusion list.
