import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { matchesCidr, parseAddress } from '@b89/access';

export const NIGHT_CONTAINMENT_RULE_ID = 101517;
export const NIGHT_CONTAINMENT_EVENT_MAX_AGE_MS = 20 * 60_000;
export const NIGHT_CONTAINMENT_INITIAL_LEASE_MS = 60 * 60_000;
export const NIGHT_CONTAINMENT_MAX_LEASE_MS = 4 * 60 * 60_000;
const LIMA_TIME_ZONE = 'America/Lima';
// Owner decision 2026-11-30: B89's durable allowlist classifies networks only as client/provider, and
// there are no authorized scanners. customer/provider/admin must be present; payment and scanner are
// accepted when an operator adds them but are not required to start containment.
const REQUIRED_EXCLUSION_CATEGORIES = ['customer', 'provider', 'admin'] as const;

export interface NightContainmentDispatch {
  readonly alertRef: string;
  readonly executionKey: string;
  readonly ruleId: number;
  readonly sourceIp: string;
  readonly eventTimestamp: string;
  readonly zoneRef: string;
  readonly pathRef: string;
  readonly ruleRef: string;
  readonly evidenceCount: number;
  readonly evidenceWindowSeconds: number;
  readonly attackClass: 'sensitive_path_scan';
}

export type NightLeaseStatus =
  | 'claiming'
  | 'adding'
  | 'active'
  | 'unknown'
  | 'cleanup_pending'
  | 'removing'
  | 'removed'
  | 'failed';

export interface NightContainmentLease {
  readonly tenantId: string;
  readonly ip: string;
  readonly executionKey: string;
  readonly comment: string;
  readonly itemId: string | null;
  readonly addOperationId: string | null;
  readonly removeOperationId: string | null;
  readonly status: NightLeaseStatus;
  readonly revision: number;
  readonly startedAt: Date;
  readonly expiresAt: Date;
  readonly hardExpiresAt: Date;
  readonly updatedAt: Date;
}

export interface NightContainmentStore {
  ready(): Promise<void>;
  acceptDispatch(input: {
    tenantId: string;
    executionKey: string;
    alertRef: string;
    ip: string;
    at: Date;
  }): Promise<boolean>;
  updateDispatch(input: {
    tenantId: string;
    executionKey: string;
    status: string;
    at: Date;
  }): Promise<void>;
  acquireProviderMutation(input: { tenantId: string; at: Date }): Promise<boolean>;
  setProviderMutation(input: {
    tenantId: string;
    operationId: string | null;
    state: 'pending' | 'unknown';
    at: Date;
  }): Promise<void>;
  releaseProviderMutation(input: {
    tenantId: string;
    operationId: string;
    at: Date;
  }): Promise<void>;
  lease(tenantId: string, ip: string): Promise<NightContainmentLease | undefined>;
  claimLease(input: NightContainmentLease): Promise<NightContainmentLease | undefined>;
  extendLease(input: {
    tenantId: string;
    ip: string;
    expectedRevision: number;
    expiresAt: Date;
    at: Date;
  }): Promise<NightContainmentLease | undefined>;
  updateLease(input: {
    tenantId: string;
    ip: string;
    expectedRevision: number;
    status: NightLeaseStatus;
    itemId: string | null;
    addOperationId: string | null;
    removeOperationId: string | null;
    expiresAt: Date;
    at: Date;
  }): Promise<NightContainmentLease | undefined>;
  leasesToReconcile(
    tenantId: string,
    at: Date,
    limit: number,
  ): Promise<readonly NightContainmentLease[]>;
  /** Console read model: open leases plus those removed since `since`, newest first. */
  recentLeases?(
    tenantId: string,
    since: Date,
    limit: number,
  ): Promise<readonly (NightContainmentLease & { readonly alertRef: string | null })[]>;
}

export type NightReleaseOutcome = 'release_scheduled' | 'not_active' | 'conflict';

interface CfList {
  readonly id: string;
  readonly name: string;
  readonly kind: string;
}
interface CfItem {
  readonly id: string;
  readonly ip: string;
  readonly comment?: string | null;
}
interface CfBulkOperation {
  readonly id: string;
  readonly status: 'pending' | 'running' | 'completed' | 'failed';
  readonly error?: string;
}
interface CfRule {
  readonly id: string;
  readonly action: string;
  readonly enabled: boolean;
  readonly expression: string;
}

/** Small API adapter. All mutations target only the configured dedicated temporary IP list. */
export class CloudflareNightProvider {
  public constructor(
    private readonly options: {
      readonly token: string;
      readonly accountId: string;
      readonly zoneId: string;
      readonly temporaryListId: string;
      readonly exclusionListId: string;
      readonly wafRuleId: string;
      readonly fetcher?: typeof fetch;
    },
  ) {}

  private async envelope<T>(
    path: string,
    init?: RequestInit,
  ): Promise<{ readonly result: T; readonly after: string | undefined }> {
    const response = await (this.options.fetcher ?? fetch)(
      `https://api.cloudflare.com/client/v4${path}`,
      {
        ...init,
        headers: {
          Authorization: `Bearer ${this.options.token}`,
          'Content-Type': 'application/json',
          ...(init?.headers ?? {}),
        },
        signal: AbortSignal.timeout(10_000),
      },
    );
    // Provider error bodies are neither logged nor forwarded: they may echo request data.
    const body = (await response.json().catch(() => ({}))) as {
      success?: boolean;
      result?: T;
      result_info?: { cursors?: { after?: string | null } | null } | null;
    };
    if (!response.ok || body.success !== true || body.result === undefined)
      throw new Error('CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR');
    return { result: body.result, after: body.result_info?.cursors?.after ?? undefined };
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    return (await this.envelope<T>(path, init)).result;
  }

  private async list(id: string): Promise<CfList> {
    return this.request<CfList>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(id)}`,
    );
  }

  /**
   * List items are paginated with an opaque cursor (`result_info.cursors.after`) and at most 500 per page;
   * Cloudflare has no `page` parameter here. https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/list/
   */
  private async items(id: string): Promise<readonly CfItem[]> {
    const all: CfItem[] = [];
    let cursor: string | undefined;
    for (let page = 1; page <= 100; page++) {
      const query = new URLSearchParams({ per_page: '500' });
      if (cursor) query.set('cursor', cursor);
      const { result: batch, after } = await this.envelope<CfItem[]>(
        `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(id)}/items?${query.toString()}`,
      );
      if (!Array.isArray(batch)) throw new Error('CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR');
      all.push(...batch);
      if (!after || batch.length === 0) return all;
      if (after === cursor) throw new Error('CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR');
      cursor = after;
    }
    throw new Error('CLOUDFLARE_CONTAINMENT_LIST_LIMIT');
  }

  /** Validate both lists, all five exclusion classes, and the exact enabled WAF rule. */
  public async readiness(): Promise<{
    readonly ready: boolean;
    readonly exclusionItems: readonly CfItem[];
    readonly temporaryItems: readonly CfItem[];
  }> {
    const [temporary, exclusion, ruleset] = await Promise.all([
      this.list(this.options.temporaryListId),
      this.list(this.options.exclusionListId),
      this.request<{ rules?: CfRule[] }>(
        `/zones/${encodeURIComponent(this.options.zoneId)}/rulesets/phases/http_request_firewall_custom/entrypoint`,
      ),
    ]);
    if (
      temporary.id !== this.options.temporaryListId ||
      temporary.kind !== 'ip' ||
      exclusion.id !== this.options.exclusionListId ||
      exclusion.kind !== 'ip'
    ) {
      throw new Error('CLOUDFLARE_CONTAINMENT_LIST_INVALID');
    }
    const [exclusionItems, temporaryItems] = await Promise.all([
      this.items(this.options.exclusionListId),
      this.items(this.options.temporaryListId),
    ]);
    if (exclusionItems.length === 0 || exclusionItems.some((item) => !validNetwork(item.ip))) {
      throw new Error('CLOUDFLARE_CONTAINMENT_EXCLUSIONS_INVALID');
    }
    const represented = new Set<string>();
    for (const item of exclusionItems) {
      const match =
        /(?:^|[;\s])category=(customer|payment|provider|admin|scanner)(?:[;\s]|$)/u.exec(
          item.comment ?? '',
        );
      if (match?.[1]) represented.add(match[1]);
    }
    if (REQUIRED_EXCLUSION_CATEGORIES.some((category) => !represented.has(category))) {
      throw new Error('CLOUDFLARE_CONTAINMENT_EXCLUSION_CATEGORIES_INCOMPLETE');
    }
    const rule = ruleset.rules?.find((candidate) => candidate.id === this.options.wafRuleId);
    const expression = rule?.expression.toLowerCase().replace(/\s+/gu, ' ') ?? '';
    const temporaryName = `$${temporary.name}`.toLowerCase();
    const exclusionName = `$${exclusion.name}`.toLowerCase();
    if (
      !rule ||
      !rule.enabled ||
      rule.action !== 'block' ||
      !expression.includes(`ip.src in ${temporaryName}`) ||
      !expression.includes(`not ip.src in ${exclusionName}`)
    ) {
      throw new Error('CLOUDFLARE_CONTAINMENT_WAF_NOT_READY');
    }
    if (temporaryItems.some((item) => !validNetwork(item.ip)))
      throw new Error('CLOUDFLARE_CONTAINMENT_TEMP_LIST_INVALID');
    return { ready: true, exclusionItems, temporaryItems };
  }

  public async isAllowlisted(ip: string, exclusionItems?: readonly CfItem[]): Promise<boolean> {
    const items = exclusionItems ?? (await this.items(this.options.exclusionListId));
    return items.some((item) => containsNetwork(ip, item.ip));
  }

  public async add(ip: string, comment: string): Promise<string> {
    const result = await this.request<{ operation_id?: string }>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(this.options.temporaryListId)}/items`,
      { method: 'POST', body: JSON.stringify([{ ip, comment }]) },
    );
    if (!result.operation_id) throw new Error('CLOUDFLARE_CONTAINMENT_OPERATION_ID_MISSING');
    return result.operation_id;
  }

  public async remove(itemId: string): Promise<string> {
    const result = await this.request<{ operation_id?: string }>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(this.options.temporaryListId)}/items`,
      // Delete takes `{ items: [{ id }] }` (create, above, takes a bare array).
      { method: 'DELETE', body: JSON.stringify({ items: [{ id: itemId }] }) },
    );
    if (!result.operation_id) throw new Error('CLOUDFLARE_CONTAINMENT_OPERATION_ID_MISSING');
    return result.operation_id;
  }

  public async operation(id: string): Promise<CfBulkOperation['status']> {
    const result = await this.request<CfBulkOperation>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/bulk_operations/${encodeURIComponent(id)}`,
    );
    return result.status;
  }

  public async findByComment(comment: string): Promise<readonly CfItem[]> {
    return (await this.items(this.options.temporaryListId)).filter(
      (item) => item.comment === comment,
    );
  }
}

function validNetwork(value: string): boolean {
  const [address, prefixText] = value.split('/');
  if (!address || !parseAddress(address)) return false;
  if (prefixText === undefined) return true;
  const prefix = Number(prefixText);
  const parsed = parseAddress(address);
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= (parsed?.bits ?? 0);
}

function containsNetwork(ip: string, network: string): boolean {
  const [address, prefixText] = network.split('/');
  if (!address) return false;
  if (prefixText === undefined) {
    const parsed = parseAddress(address);
    if (!parsed) return false;
    return matchesCidr(ip, `${address}/${parsed.bits}`);
  }
  return matchesCidr(ip, network);
}

/** Only global unicast IPs are eligible. Special-use, documentation and transition ranges fail closed. */
export function isPublicExactIp(value: string): boolean {
  if (value.includes('/') || isIP(value) === 0) return false;
  const parsed = parseAddress(value);
  if (!parsed) return false;
  if (parsed.bits === 32) {
    const special = [
      '0.0.0.0/8',
      '10.0.0.0/8',
      '100.64.0.0/10',
      '127.0.0.0/8',
      '169.254.0.0/16',
      '172.16.0.0/12',
      '192.0.0.0/24',
      '192.0.2.0/24',
      '192.88.99.0/24',
      '192.168.0.0/16',
      '198.18.0.0/15',
      '198.51.100.0/24',
      '203.0.113.0/24',
      '224.0.0.0/4',
      '240.0.0.0/4',
      '192.31.196.0/24',
      '192.52.193.0/24',
      '192.175.48.0/24',
    ];
    return !value.includes(':') && !special.some((cidr) => matchesCidr(value, cidr));
  }
  return (
    matchesCidr(value, '2000::/3') &&
    !['2001:db8::/32', '2001::/23', '2002::/16', '3fff::/20', '5f00::/16'].some((cidr) =>
      matchesCidr(value, cidr),
    )
  );
}

/**
 * The night executor owns its temporary list through durable leases; the console (docs/30) owns the
 * SOAR block list and may delete from it. Sharing a list would let the console remove items under an
 * active lease, and blocking from the exclusion list would be self-defeating. Configured IDs must be
 * pairwise distinct; returns the offending variable names, or undefined when the set is valid.
 */
export function overlappingCloudflareLists(
  environment: Readonly<Record<string, string | undefined>>,
): string | undefined {
  const names = [
    'B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID',
    'B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID',
    'B89_CLOUDFLARE_EXCLUSION_LIST_ID',
  ] as const;
  const seen = new Map<string, string>();
  for (const name of names) {
    const value = environment[name]?.trim().toLowerCase();
    if (!value) continue;
    const previous = seen.get(value);
    if (previous) return `${previous}/${name}`;
    seen.set(value, name);
  }
  return undefined;
}

/**
 * The response token and account are shared by the console block list and the night executor; the
 * console list is optional. Only a configured console list requires the token and account, so the
 * night executor can run without borrowing its own list as the console list.
 */
export function cloudflareBlockConfigError(
  environment: Readonly<Record<string, string | undefined>>,
): string | undefined {
  if (
    environment['B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID'] &&
    (!environment['B89_CLOUDFLARE_RESPONSE_TOKEN'] || !environment['B89_CLOUDFLARE_ACCOUNT_ID'])
  ) {
    return 'CONFIG_REQUIRED_VALUE_MISSING: B89_CLOUDFLARE_RESPONSE_TOKEN/B89_CLOUDFLARE_ACCOUNT_ID/B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID';
  }
  return undefined;
}

export function isLimaContainmentWindow(at: Date): boolean {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: LIMA_TIME_ZONE,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(at);
  const hour = Number(parts.find((part) => part.type === 'hour')?.value);
  return hour >= 20 || hour < 8;
}

export function validateNightDispatch(
  input: NightContainmentDispatch,
  now: Date,
  expectedZoneId: string,
): string | undefined {
  if (
    input.ruleId !== NIGHT_CONTAINMENT_RULE_ID ||
    !Number.isSafeInteger(input.evidenceCount) ||
    input.evidenceCount < 15 ||
    input.evidenceWindowSeconds !== 120 ||
    input.attackClass !== 'sensitive_path_scan'
  )
    return 'rule_or_evidence_mismatch';
  if (input.ruleRef !== '101516' || !/^sha256:[a-f0-9]{64}$/u.test(input.pathRef))
    return 'evidence_reference_invalid';
  if (input.zoneRef !== expectedZoneId || !isPublicExactIp(input.sourceIp))
    return 'zone_or_ip_invalid';
  if (
    ![input.alertRef, input.executionKey, input.pathRef, input.ruleRef].every(
      (value) =>
        typeof value === 'string' &&
        value.trim() === value &&
        value.length > 0 &&
        value.length <= 256 &&
        !/[\u0000-\u001f\u007f]/u.test(value),
    )
  )
    return 'reference_invalid';
  const occurredAt = Date.parse(input.eventTimestamp);
  if (
    !Number.isFinite(occurredAt) ||
    occurredAt > now.getTime() + 30_000 ||
    now.getTime() - occurredAt > NIGHT_CONTAINMENT_EVENT_MAX_AGE_MS
  )
    return 'event_stale';
  return undefined;
}

export function commentForDispatch(input: NightContainmentDispatch, startedAt: Date): string {
  const payload = Buffer.from(
    JSON.stringify({
      alertRef: input.alertRef,
      executionKey: input.executionKey,
      reason: input.attackClass,
      startedAt: startedAt.toISOString(),
      expiresAt: new Date(startedAt.getTime() + NIGHT_CONTAINMENT_INITIAL_LEASE_MS).toISOString(),
      hardExpiresAt: new Date(startedAt.getTime() + NIGHT_CONTAINMENT_MAX_LEASE_MS).toISOString(),
    }),
    'utf8',
  ).toString('base64url');
  return `b89-night-soar:v1:${payload}`;
}

export function dispatchIdempotencyHash(executionKey: string): string {
  return createHash('sha256').update(executionKey, 'utf8').digest('hex');
}

export interface NightContainmentServiceOptions {
  readonly tenantId: string;
  readonly zoneId: string;
  readonly provider: CloudflareNightProvider;
  readonly store: NightContainmentStore;
  /** Reads the live durable B89 payments/customer/provider/admin/scanner allowlist. */
  readonly isBusinessIpExcluded?: (ip: string) => Promise<boolean>;
  readonly clock?: () => Date;
  readonly audit?: (input: {
    readonly action: string;
    readonly ip: string;
    readonly alertRef: string;
    readonly executionKey: string;
    readonly status: string;
    readonly at: Date;
    readonly leaseStartedAt: Date;
    readonly expiresAt: Date;
    readonly hardExpiresAt: Date;
    readonly operationId?: string;
  }) => Promise<void>;
}

function alertRefFromComment(comment: string): string {
  try {
    const prefix = 'b89-night-soar:v1:';
    const value = JSON.parse(
      Buffer.from(comment.slice(prefix.length), 'base64url').toString('utf8'),
    ) as { alertRef?: unknown };
    return typeof value.alertRef === 'string' ? value.alertRef : 'unknown';
  } catch {
    return 'unknown';
  }
}

/** State machine for the durable, reversible nightly IP-list action. */
export class CloudflareNightContainmentService {
  private readonly clock: () => Date;
  public constructor(private readonly options: NightContainmentServiceOptions) {
    this.clock = options.clock ?? (() => new Date());
  }

  private auditLease(
    lease: NightContainmentLease,
    action: string,
    status: string,
    at: Date,
    operationId?: string,
  ): Promise<void> {
    if (!this.options.audit)
      return Promise.reject(new Error('NIGHT_CONTAINMENT_AUDIT_UNAVAILABLE'));
    return this.options.audit({
      action,
      ip: lease.ip,
      alertRef: alertRefFromComment(lease.comment),
      executionKey: lease.executionKey,
      status,
      at,
      leaseStartedAt: lease.startedAt,
      expiresAt: lease.expiresAt,
      hardExpiresAt: lease.hardExpiresAt,
      ...(operationId ? { operationId } : {}),
    });
  }

  /**
   * Console view of the same readiness the executor enforces before acting: WAF rule, both lists
   * and exclusion categories. Returns the failing check code instead of throwing.
   */
  public async checks(): Promise<{
    readonly ready: boolean;
    readonly problem: string | null;
    readonly exclusionsByCategory: Readonly<Record<string, number>>;
    readonly listedNow: number;
  }> {
    try {
      const { exclusionItems, temporaryItems } = await this.options.provider.readiness();
      const exclusionsByCategory: Record<string, number> = {};
      for (const item of exclusionItems) {
        const category =
          /(?:^|[;\s])category=(customer|payment|provider|admin|scanner)(?:[;\s]|$)/u.exec(
            item.comment ?? '',
          )?.[1] ?? 'other';
        exclusionsByCategory[category] = (exclusionsByCategory[category] ?? 0) + 1;
      }
      return { ready: true, problem: null, exclusionsByCategory, listedNow: temporaryItems.length };
    } catch (error) {
      const code = error instanceof Error && /^[A-Z_]{3,80}$/u.test(error.message) ? error.message : 'CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR';
      return { ready: false, problem: code, exclusionsByCategory: {}, listedNow: 0 };
    }
  }

  /** Console read model: open leases and those removed in the last `sinceHours` hours. */
  public async leases(sinceHours = 72, limit = 200) {
    if (!this.options.store.recentLeases) throw new Error('NIGHT_CONTAINMENT_READ_MODEL_UNAVAILABLE');
    const since = new Date(this.clock().getTime() - sinceHours * 60 * 60_000);
    const rows = await this.options.store.recentLeases(this.options.tenantId, since, limit);
    return rows.map((lease) => ({
      ...lease,
      alertRef: lease.alertRef ?? alertRefFromComment(lease.comment),
    }));
  }

  /**
   * Operator early release: moves an active lease's expiry to now under revision fencing and lets the
   * normal reconciler remove the exact item. It never deletes from Cloudflare directly, so an operator
   * cannot race the executor or remove an item it does not own.
   */
  public async requestRelease(ip: string, expectedRevision: number): Promise<NightReleaseOutcome> {
    const lease = await this.options.store.lease(this.options.tenantId, ip);
    if (!lease || lease.status !== 'active') return 'not_active';
    if (lease.revision !== expectedRevision) return 'conflict';
    const at = this.clock();
    await this.auditLease(lease, 'cloudflare.night_containment.release_requested', 'operator_release', at);
    const saved = await this.updateStatus(
      lease,
      'active',
      lease.itemId,
      lease.addOperationId,
      lease.removeOperationId,
      at,
      at,
    );
    if (!saved) return 'conflict';
    // Best effort: start removal now; the scheduled reconciler retries otherwise.
    await this.reconcile(10).catch(() => 0);
    return 'release_scheduled';
  }

  public async dispatch(input: NightContainmentDispatch): Promise<{
    readonly status: string;
    readonly duplicate?: boolean;
    readonly expiresAt?: string;
  }> {
    const now = this.clock();
    const invalid = validateNightDispatch(input, now, this.options.zoneId);
    if (invalid) return { status: `blocked_${invalid}` };
    if (!isLimaContainmentWindow(now)) return { status: 'not_actioned_outside_window' };
    if (!this.options.audit) return { status: 'blocked_audit_unavailable' };
    try {
      await this.options.store.ready();
    } catch {
      return { status: 'blocked_durable_store_unavailable' };
    }
    if (!this.options.isBusinessIpExcluded) return { status: 'blocked_allowlist_unavailable' };
    try {
      if (await this.options.isBusinessIpExcluded(input.sourceIp))
        return { status: 'not_actioned_business_allowlisted' };
    } catch {
      return { status: 'blocked_allowlist_unavailable' };
    }
    const readiness = await this.options.provider.readiness().catch(() => undefined);
    if (!readiness?.ready) return { status: 'blocked_cloudflare_readiness' };
    if (
      await this.options.provider
        .isAllowlisted(input.sourceIp, readiness.exclusionItems)
        .catch(() => true)
    ) {
      return { status: 'not_actioned_allowlisted' };
    }
    const accepted = await this.options.store.acceptDispatch({
      tenantId: this.options.tenantId,
      executionKey: input.executionKey,
      alertRef: input.alertRef,
      ip: input.sourceIp,
      at: now,
    });
    if (!accepted) return { status: 'duplicate', duplicate: true };

    const existing = await this.options.store.lease(this.options.tenantId, input.sourceIp);
    if (existing && existing.status === 'active' && now < existing.hardExpiresAt) {
      const ownedItem = readiness.temporaryItems.find(
        (item) => item.ip === input.sourceIp && item.comment === existing.comment,
      );
      if (!ownedItem) {
        await this.options.store.updateLease({
          tenantId: this.options.tenantId,
          ip: input.sourceIp,
          expectedRevision: existing.revision,
          status: 'unknown',
          itemId: existing.itemId,
          addOperationId: existing.addOperationId,
          removeOperationId: existing.removeOperationId,
          expiresAt: existing.expiresAt,
          at: now,
        });
        await this.options.store.updateDispatch({
          tenantId: this.options.tenantId,
          executionKey: input.executionKey,
          status: 'unknown_missing_owned_list_item',
          at: now,
        });
        return { status: 'blocked_lease_item_missing' };
      }
      const expiresAt = new Date(
        Math.min(
          existing.hardExpiresAt.getTime(),
          Math.max(
            existing.expiresAt.getTime(),
            now.getTime() + NIGHT_CONTAINMENT_INITIAL_LEASE_MS,
          ),
        ),
      );
      await this.options.audit({
        action: 'cloudflare.night_containment.lease_extension_requested',
        ip: input.sourceIp,
        alertRef: input.alertRef,
        executionKey: input.executionKey,
        status: 'requested',
        at: now,
        leaseStartedAt: existing.startedAt,
        expiresAt,
        hardExpiresAt: existing.hardExpiresAt,
      });
      const renewed = await this.options.store.extendLease({
        tenantId: this.options.tenantId,
        ip: input.sourceIp,
        expectedRevision: existing.revision,
        expiresAt,
        at: now,
      });
      if (!renewed) return { status: 'blocked_lease_conflict' };
      await this.options.store.updateDispatch({
        tenantId: this.options.tenantId,
        executionKey: input.executionKey,
        status: 'active_lease_extended',
        at: now,
      });
      return { status: 'active_lease_extended', expiresAt: renewed.expiresAt.toISOString() };
    }
    if (readiness.temporaryItems.some((item) => containsNetwork(input.sourceIp, item.ip))) {
      await this.options.store.updateDispatch({
        tenantId: this.options.tenantId,
        executionKey: input.executionKey,
        status: 'blocked_existing_temporary_list_entry',
        at: now,
      });
      return { status: 'blocked_existing_temporary_list_entry' };
    }
    if (existing && !['removed', 'failed'].includes(existing.status) && now < existing.expiresAt) {
      return { status: 'blocked_existing_lease_unresolved' };
    }

    const comment = commentForDispatch(input, now);
    const lease: NightContainmentLease = {
      tenantId: this.options.tenantId,
      ip: input.sourceIp,
      executionKey: input.executionKey,
      comment,
      itemId: null,
      addOperationId: null,
      removeOperationId: null,
      status: 'claiming',
      revision: 0,
      startedAt: now,
      expiresAt: new Date(now.getTime() + NIGHT_CONTAINMENT_INITIAL_LEASE_MS),
      hardExpiresAt: new Date(now.getTime() + NIGHT_CONTAINMENT_MAX_LEASE_MS),
      updatedAt: now,
    };
    const claimed = await this.options.store.claimLease(lease);
    if (!claimed) return { status: 'blocked_lease_conflict' };
    await this.options.store.updateDispatch({
      tenantId: this.options.tenantId,
      executionKey: input.executionKey,
      status: 'claiming',
      at: now,
    });
    try {
      await this.options.audit({
        action: 'cloudflare.night_containment.requested',
        ip: input.sourceIp,
        alertRef: input.alertRef,
        executionKey: input.executionKey,
        status: 'claiming',
        at: now,
        leaseStartedAt: claimed.startedAt,
        expiresAt: claimed.expiresAt,
        hardExpiresAt: claimed.hardExpiresAt,
      });
    } catch {
      await this.options.store.updateLease({
        tenantId: this.options.tenantId,
        ip: input.sourceIp,
        expectedRevision: claimed.revision,
        status: 'failed',
        itemId: null,
        addOperationId: null,
        removeOperationId: null,
        expiresAt: claimed.expiresAt,
        at: this.clock(),
      });
      await this.options.store.updateDispatch({
        tenantId: this.options.tenantId,
        executionKey: input.executionKey,
        status: 'blocked_audit_unavailable',
        at: this.clock(),
      });
      return { status: 'blocked_audit_unavailable' };
    }
    if (
      !(await this.options.store.acquireProviderMutation({
        tenantId: this.options.tenantId,
        at: now,
      }))
    ) {
      await this.auditLease(
        claimed,
        'cloudflare.night_containment.add_blocked',
        'provider_mutation_pending',
        now,
      );
      await this.options.store.updateLease({
        tenantId: this.options.tenantId,
        ip: input.sourceIp,
        expectedRevision: claimed.revision,
        status: 'failed',
        itemId: null,
        addOperationId: null,
        removeOperationId: null,
        expiresAt: claimed.expiresAt,
        at: now,
      });
      return { status: 'blocked_cloudflare_mutation_pending' };
    }
    let operationId: string;
    try {
      operationId = await this.options.provider.add(input.sourceIp, comment);
    } catch {
      await this.auditLease(
        claimed,
        'cloudflare.night_containment.add_outcome_unknown',
        'provider_request_ambiguous',
        this.clock(),
      );
      await this.options.store
        .setProviderMutation({
          tenantId: this.options.tenantId,
          operationId: null,
          state: 'unknown',
          at: this.clock(),
        })
        .catch(() => undefined);
      await this.options.store.updateLease({
        tenantId: this.options.tenantId,
        ip: input.sourceIp,
        expectedRevision: claimed.revision,
        status: 'unknown',
        itemId: null,
        addOperationId: null,
        removeOperationId: null,
        expiresAt: claimed.expiresAt,
        at: this.clock(),
      });
      return { status: 'unknown_cloudflare_add' };
    }
    const saved = await this.options.store.updateLease({
      tenantId: this.options.tenantId,
      ip: input.sourceIp,
      expectedRevision: claimed.revision,
      status: 'adding',
      itemId: null,
      addOperationId: operationId,
      removeOperationId: null,
      expiresAt: claimed.expiresAt,
      at: this.clock(),
    });
    if (!saved) {
      await this.auditLease(
        claimed,
        'cloudflare.night_containment.add_outcome_unknown',
        'lease_write_conflict_after_provider_acceptance',
        this.clock(),
        operationId,
      );
      await this.options.store
        .setProviderMutation({
          tenantId: this.options.tenantId,
          operationId,
          state: 'pending',
          at: this.clock(),
        })
        .catch(() => undefined);
      return { status: 'unknown_lease_write_conflict' };
    }
    await this.options.audit({
      action: 'cloudflare.night_containment.add_submitted',
      ip: input.sourceIp,
      alertRef: input.alertRef,
      executionKey: input.executionKey,
      status: 'adding',
      at: this.clock(),
      leaseStartedAt: saved.startedAt,
      expiresAt: saved.expiresAt,
      hardExpiresAt: saved.hardExpiresAt,
      operationId,
    });
    await this.options.store.setProviderMutation({
      tenantId: this.options.tenantId,
      operationId,
      state: 'pending',
      at: this.clock(),
    });
    return { status: 'pending_cloudflare_add', expiresAt: saved.expiresAt.toISOString() };
  }

  /** Scheduler integration: call frequently (e.g. every 30 s); no ambiguous write is retried. */
  public async reconcile(limit = 100): Promise<number> {
    const at = this.clock();
    const leases = await this.options.store.leasesToReconcile(this.options.tenantId, at, limit);
    let progressed = 0;
    for (const lease of leases) {
      try {
        if (lease.status === 'adding' && lease.addOperationId) {
          const status = await this.options.provider.operation(lease.addOperationId);
          if (status === 'failed') {
            const items = await this.options.provider.findByComment(lease.comment);
            if (items.length === 1 && items[0]!.ip === lease.ip) {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.add_outcome_unknown',
                'unknown_item_present_after_provider_failure',
                at,
                lease.addOperationId,
              );
              await this.updateStatus(
                lease,
                'unknown',
                items[0]!.id,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
            } else if (items.length === 0) {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.add_failed',
                'failed',
                at,
                lease.addOperationId,
              );
              await this.updateStatus(
                lease,
                'failed',
                null,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
            } else {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.add_outcome_unknown',
                'duplicate_or_mismatched_item',
                at,
                lease.addOperationId,
              );
              await this.updateStatus(
                lease,
                'unknown',
                null,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
            }
            await this.options.store.releaseProviderMutation({
              tenantId: this.options.tenantId,
              operationId: lease.addOperationId,
              at,
            });
            progressed++;
          } else if (status === 'completed') {
            const items = await this.options.provider.findByComment(lease.comment);
            if (items.length !== 1 || items[0]!.ip !== lease.ip) {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.add_outcome_unknown',
                'completed_but_item_mismatch',
                at,
                lease.addOperationId,
              );
              await this.updateStatus(
                lease,
                'unknown',
                null,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
              await this.options.store.releaseProviderMutation({
                tenantId: this.options.tenantId,
                operationId: lease.addOperationId,
                at,
              });
              progressed++;
              continue;
            }
            await this.auditLease(
              lease,
              'cloudflare.night_containment.add_confirmed',
              'active',
              at,
              lease.addOperationId,
            );
            await this.updateStatus(
              lease,
              'active',
              items[0]!.id,
              lease.addOperationId,
              null,
              lease.expiresAt,
              at,
            );
            progressed++;
            await this.options.store.releaseProviderMutation({
              tenantId: this.options.tenantId,
              operationId: lease.addOperationId,
              at,
            });
          }
          continue;
        }
        if (lease.status === 'claiming' || (lease.status === 'unknown' && at >= lease.expiresAt)) {
          const items = await this.options.provider.findByComment(lease.comment);
          if (items.length > 1 || items.some((item) => item.ip !== lease.ip)) {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.add_outcome_unknown',
              'duplicate_or_mismatched_item',
              at,
              lease.addOperationId ?? undefined,
            );
            await this.updateStatus(
              lease,
              'unknown',
              lease.itemId,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
            progressed++;
          } else if (items.length === 1) {
            const found = items[0]!;
            if (at >= lease.expiresAt || lease.status === 'unknown') {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.cleanup_requested',
                'expired_lease_reconcile',
                at,
                lease.addOperationId ?? undefined,
              );
              const fenced = await this.updateStatus(
                lease,
                'cleanup_pending',
                found.id,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
              if (!fenced) continue;
              try {
                if (
                  !(await this.options.store.acquireProviderMutation({
                    tenantId: this.options.tenantId,
                    at,
                  }))
                ) {
                  await this.updateStatus(
                    fenced,
                    'unknown',
                    found.id,
                    lease.addOperationId,
                    null,
                    lease.expiresAt,
                    at,
                  );
                  progressed++;
                  continue;
                }
                const operationId = await this.options.provider.remove(found.id);
                const saved = await this.updateStatus(
                  fenced,
                  'removing',
                  found.id,
                  lease.addOperationId,
                  operationId,
                  lease.expiresAt,
                  this.clock(),
                );
                await this.options.store.setProviderMutation({
                  tenantId: this.options.tenantId,
                  operationId,
                  state: 'pending',
                  at: this.clock(),
                });
                if (!saved) progressed++;
              } catch {
                await this.options.store
                  .setProviderMutation({
                    tenantId: this.options.tenantId,
                    operationId: null,
                    state: 'unknown',
                    at: this.clock(),
                  })
                  .catch(() => undefined);
                await this.updateStatus(
                  fenced,
                  'unknown',
                  found.id,
                  lease.addOperationId,
                  null,
                  lease.expiresAt,
                  this.clock(),
                );
              }
              progressed++;
            } else {
              await this.auditLease(
                lease,
                'cloudflare.night_containment.add_outcome_unknown',
                'item_found_without_known_operation',
                at,
              );
              await this.options.store
                .setProviderMutation({
                  tenantId: this.options.tenantId,
                  operationId: null,
                  state: 'unknown',
                  at,
                })
                .catch(() => undefined);
              await this.updateStatus(
                lease,
                'unknown',
                found.id,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
              progressed++;
            }
          } else if (at >= lease.expiresAt && lease.status === 'claiming') {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.add_outcome_unknown',
              'not_observed_by_lease_expiry',
              at,
            );
            await this.updateStatus(
              lease,
              'unknown',
              null,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
            progressed++;
          }
          continue;
        }
        if (lease.status === 'cleanup_pending') {
          const items = await this.options.provider.findByComment(lease.comment);
          await this.options.store
            .setProviderMutation({
              tenantId: this.options.tenantId,
              operationId: null,
              state: 'unknown',
              at,
            })
            .catch(() => undefined);
          if (items.length === 0) {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.removal_confirmed',
              'removed_after_reconcile',
              at,
              lease.removeOperationId ?? undefined,
            );
            await this.updateStatus(
              lease,
              'removed',
              lease.itemId,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
          } else {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.removal_outcome_unknown',
              'item_still_present_after_ambiguous_remove',
              at,
              lease.removeOperationId ?? undefined,
            );
            await this.updateStatus(
              lease,
              'unknown',
              lease.itemId,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
          }
          progressed++;
          continue;
        }
        if (lease.status === 'active' && (at >= lease.expiresAt || at >= lease.hardExpiresAt)) {
          // Fence before provider call. If the response is lost, the state is UNKNOWN; never issue a blind delete retry.
          await this.auditLease(
            lease,
            'cloudflare.night_containment.cleanup_requested',
            'lease_expired',
            at,
            lease.addOperationId ?? undefined,
          );
          const fenced = await this.updateStatus(
            lease,
            'cleanup_pending',
            lease.itemId,
            lease.addOperationId,
            null,
            lease.expiresAt,
            at,
          );
          if (!fenced) continue;
          if (!lease.itemId) {
            await this.auditLease(
              fenced,
              'cloudflare.night_containment.removal_outcome_unknown',
              'expired_lease_without_item_id',
              at,
            );
            await this.updateStatus(
              fenced,
              'unknown',
              null,
              lease.addOperationId,
              null,
              lease.expiresAt,
              at,
            );
            progressed++;
            continue;
          }
          try {
            if (
              !(await this.options.store.acquireProviderMutation({
                tenantId: this.options.tenantId,
                at,
              }))
            ) {
              await this.auditLease(
                fenced,
                'cloudflare.night_containment.removal_outcome_unknown',
                'provider_mutation_lock_unavailable',
                at,
              );
              await this.updateStatus(
                fenced,
                'unknown',
                lease.itemId,
                lease.addOperationId,
                null,
                lease.expiresAt,
                at,
              );
              progressed++;
              continue;
            }
            const operationId = await this.options.provider.remove(lease.itemId);
            const saved = await this.updateStatus(
              fenced,
              'removing',
              lease.itemId,
              lease.addOperationId,
              operationId,
              lease.expiresAt,
              this.clock(),
            );
            await this.options.store.setProviderMutation({
              tenantId: this.options.tenantId,
              operationId,
              state: 'pending',
              at: this.clock(),
            });
            if (!saved) progressed++;
          } catch {
            await this.auditLease(
              fenced,
              'cloudflare.night_containment.removal_outcome_unknown',
              'provider_request_ambiguous',
              this.clock(),
            );
            await this.options.store
              .setProviderMutation({
                tenantId: this.options.tenantId,
                operationId: null,
                state: 'unknown',
                at: this.clock(),
              })
              .catch(() => undefined);
            await this.updateStatus(
              fenced,
              'unknown',
              lease.itemId,
              lease.addOperationId,
              null,
              lease.expiresAt,
              this.clock(),
            );
          }
          progressed++;
          continue;
        }
        if (lease.status === 'removing' && lease.removeOperationId) {
          const status = await this.options.provider.operation(lease.removeOperationId);
          if (status === 'completed') {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.removal_confirmed',
              'removed',
              at,
              lease.removeOperationId,
            );
            await this.updateStatus(
              lease,
              'removed',
              lease.itemId,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
            await this.options.store.releaseProviderMutation({
              tenantId: this.options.tenantId,
              operationId: lease.removeOperationId,
              at,
            });
            progressed++;
          } else if (status === 'failed') {
            await this.auditLease(
              lease,
              'cloudflare.night_containment.removal_outcome_unknown',
              'provider_operation_failed',
              at,
              lease.removeOperationId,
            );
            await this.updateStatus(
              lease,
              'unknown',
              lease.itemId,
              lease.addOperationId,
              lease.removeOperationId,
              lease.expiresAt,
              at,
            );
            await this.options.store.releaseProviderMutation({
              tenantId: this.options.tenantId,
              operationId: lease.removeOperationId,
              at,
            });
            progressed++;
          }
        }
      } catch {
        /* provider or DB failure: leave durable state for the next reconciliation */
      }
    }
    return progressed;
  }

  private updateStatus(
    lease: NightContainmentLease,
    status: NightLeaseStatus,
    itemId: string | null,
    addOperationId: string | null,
    removeOperationId: string | null,
    expiresAt: Date,
    at: Date,
  ) {
    return this.options.store.updateLease({
      tenantId: lease.tenantId,
      ip: lease.ip,
      expectedRevision: lease.revision,
      status,
      itemId,
      addOperationId,
      removeOperationId,
      expiresAt,
      at,
    });
  }
}

export function newNightLeaseId(): string {
  return randomUUID();
}
