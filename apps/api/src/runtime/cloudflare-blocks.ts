import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

export interface CloudflareBlockItem {
  readonly id: string;
  readonly ip: string;
  readonly comment: string;
  readonly createdAt: Date;
  readonly expiresAt: Date | null;
}

export interface CloudflareBlockOperation {
  readonly tenantId: string;
  readonly itemId: string;
  readonly revision: number;
  readonly status: 'unblocking' | 'unblocked' | 'failed';
  readonly operationId: string | null;
  readonly item: CloudflareBlockItem;
  readonly actorId: string;
  readonly justification: string;
  readonly mode: 'once' | 'false_positive';
  readonly exclusionHours: number | null;
  readonly exclusionStatus: 'applied' | 'pending' | 'failed' | 'not_requested';
  readonly requestedAt: Date;
  readonly updatedAt: Date;
}

export interface CloudflareBlockExclusion {
  readonly tenantId: string;
  readonly ip: string;
  readonly justification: string;
  readonly actorId: string;
  readonly createdAt: Date;
  readonly expiresAt: Date;
}

export interface CloudflareBlockStore {
  ready(): Promise<void>;
  close(): Promise<void>;
  operations(tenantId: string): Promise<readonly CloudflareBlockOperation[]>;
  operation(tenantId: string, itemId: string): Promise<CloudflareBlockOperation | undefined>;
  beginOperation(
    input: Omit<
      CloudflareBlockOperation,
      'revision' | 'status' | 'operationId' | 'exclusionStatus' | 'updatedAt'
    > & {
      readonly expectedRevision: number;
      readonly status: 'unblocking';
      readonly exclusionStatus: 'pending' | 'not_requested';
    },
  ): Promise<CloudflareBlockOperation | undefined>;
  updateOperation(input: {
    readonly tenantId: string;
    readonly itemId: string;
    readonly expectedRevision: number;
    readonly status: CloudflareBlockOperation['status'];
    readonly operationId: string | null;
    readonly exclusionStatus: CloudflareBlockOperation['exclusionStatus'];
    readonly at: Date;
  }): Promise<CloudflareBlockOperation | undefined>;
  createExclusion(input: CloudflareBlockExclusion): Promise<void>;
  isIpExcluded(tenantId: string, ip: string, at: Date): Promise<boolean>;
}

interface CloudflareListItem {
  id: string;
  ip: string;
  comment?: string | null;
  created_on?: string;
  expires_on?: string | null;
}

interface BulkOperation {
  id?: string;
  status?: string;
  error?: string;
}

interface CloudflareEnvelope<T> {
  success?: boolean;
  result?: T;
  errors?: unknown[];
  result_info?: { cursors?: { after?: string | null } | null } | null;
}

/** Cloudflare caps list-item pages at 500 and paginates with an opaque cursor (`result_info.cursors.after`). */
const LIST_PAGE_SIZE = 500;
/** 100 × 500 items. The dedicated B89 list should hold a few hundred temporary entries at most. */
const MAX_LIST_PAGES = 100;

/**
 * Cloudflare API adapter scoped to a dedicated B89-managed account IP list.
 * API reference: https://developers.cloudflare.com/api/resources/rules/subresources/lists/
 */
export class CloudflareBlocksProvider {
  public constructor(
    private readonly options: {
      readonly accountId: string;
      readonly listId: string;
      readonly token: string;
      readonly fetcher?: typeof fetch;
    },
  ) {}

  private listPath(suffix = ''): string {
    return `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(this.options.listId)}${suffix}`;
  }

  private async request<T>(
    path: string,
    init?: RequestInit,
  ): Promise<CloudflareEnvelope<T> & { result: T }> {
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
    // Provider error bodies are not logged or forwarded: they may echo request data.
    const payload = (await response.json().catch(() => ({}))) as CloudflareEnvelope<T>;
    if (!response.ok || payload.success !== true || payload.result === undefined) {
      throw new Error('CLOUDFLARE_BLOCK_PROVIDER_FAILED');
    }
    return payload as CloudflareEnvelope<T> & { result: T };
  }

  public async list(): Promise<readonly CloudflareBlockItem[]> {
    const all: CloudflareListItem[] = [];
    let cursor: string | undefined;
    for (let page = 1; ; page++) {
      if (page > MAX_LIST_PAGES) throw new Error('CLOUDFLARE_BLOCK_LIST_TOO_LARGE');
      const query = new URLSearchParams({ per_page: String(LIST_PAGE_SIZE) });
      if (cursor) query.set('cursor', cursor);
      const payload = await this.request<CloudflareListItem[]>(
        this.listPath(`/items?${query.toString()}`),
      );
      if (!Array.isArray(payload.result)) throw new Error('CLOUDFLARE_BLOCK_PROVIDER_FAILED');
      all.push(...payload.result);
      const next = payload.result_info?.cursors?.after;
      if (!next || payload.result.length === 0) break;
      if (next === cursor) throw new Error('CLOUDFLARE_BLOCK_PROVIDER_FAILED');
      cursor = next;
    }
    return all.flatMap((row) => {
      if (!row.id || !row.ip || !row.comment?.startsWith('b89-soar:v1:')) return [];
      return [
        {
          id: row.id,
          ip: row.ip,
          comment: row.comment,
          createdAt:
            row.created_on && Number.isFinite(Date.parse(row.created_on))
              ? new Date(row.created_on)
              : new Date(0),
          expiresAt:
            row.expires_on && Number.isFinite(Date.parse(row.expires_on))
              ? new Date(row.expires_on)
              : null,
        },
      ];
    });
  }

  /**
   * Queues deletion of one item. Cloudflare expects `{ "items": [{ "id": … }] }`, answers with an
   * asynchronous `operation_id` and rejects the request while another bulk operation of the account
   * is pending; the caller keeps the durable ledger and reconciles.
   */
  public async removeItem(itemId: string): Promise<string> {
    const { result } = await this.request<{ operation_id?: string }>(this.listPath('/items'), {
      method: 'DELETE',
      body: JSON.stringify({ items: [{ id: itemId }] }),
    });
    if (!result.operation_id) throw new Error('CLOUDFLARE_OPERATION_ID_MISSING');
    return result.operation_id;
  }

  /** Bulk operation states are `pending`, `running`, `completed` and `failed`. */
  public async operation(operationId: string): Promise<'pending' | 'complete' | 'failed'> {
    const { result } = await this.request<BulkOperation>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/bulk_operations/${encodeURIComponent(operationId)}`,
    );
    const status = result.status?.toLowerCase();
    if (status === 'completed') return 'complete';
    if (status === 'failed') return 'failed';
    return 'pending';
  }
}

/**
 * Without an `operation_id` the delete request was rejected or its answer was lost. Once this grace
 * period passes and the item is still listed, the attempt is marked `failed` so an operator can retry
 * (deleting an item by ID is idempotent). Before it passes, the result stays pending.
 */
export const UNCONFIRMED_DELETE_GRACE_MS = 5 * 60_000;

export type BlockReconciliation = 'unblocked' | 'failed' | undefined;

/**
 * Decides the next ledger state of an `unblocking` operation. It never infers success from a provider
 * error: `providerState` is undefined when there is no operation ID or Cloudflare could not be read.
 */
export function reconcileUnblock(input: {
  readonly operationId: string | null;
  readonly providerState: 'pending' | 'complete' | 'failed' | undefined;
  readonly itemStillListed: boolean;
  readonly updatedAt: Date;
  readonly now: Date;
}): BlockReconciliation {
  if (input.operationId) {
    if (input.providerState === 'complete') return 'unblocked';
    if (input.providerState === 'failed') return 'failed';
    return undefined;
  }
  if (!input.itemStillListed) return 'unblocked';
  return input.now.getTime() - input.updatedAt.getTime() >= UNCONFIRMED_DELETE_GRACE_MS
    ? 'failed'
    : undefined;
}

export interface ParsedBlockMetadata {
  readonly reason: string;
  readonly source: string;
  readonly zoneName: string | null;
  readonly alertId: string | null;
}

/** Item comments are a producer contract: only B89-tagged list entries are shown/actionable. */
export function parseBlockMetadata(comment: string): ParsedBlockMetadata | undefined {
  if (!comment.startsWith('b89-soar:v1:')) return undefined;
  try {
    const encoded = comment.slice('b89-soar:v1:'.length);
    const parsed: unknown = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    const value = parsed as Record<string, unknown>;
    const reason =
      typeof value.reason === 'string'
        ? value.reason.slice(0, 500)
        : 'Bloqueo automatizado por B89 SOAR';
    const source = typeof value.source === 'string' ? value.source.slice(0, 120) : 'SOAR';
    const zoneName = typeof value.zoneName === 'string' ? value.zoneName.slice(0, 253) : null;
    const alertId =
      typeof value.alertId === 'string' && /^[A-Za-z0-9._:-]{1,128}$/u.test(value.alertId)
        ? value.alertId
        : null;
    return { reason, source, zoneName, alertId };
  } catch {
    return undefined;
  }
}

export function cloudflareListRevision(
  items: readonly CloudflareBlockItem[],
  operations: readonly CloudflareBlockOperation[],
): string {
  const stable = [...items]
    .map((item) => `${item.id}:${item.ip}:${item.comment}:${item.expiresAt?.toISOString() ?? ''}`)
    .sort();
  const state = [...operations]
    .map(
      (operation) =>
        `${operation.itemId}:${operation.revision}:${operation.status}:${operation.operationId ?? ''}`,
    )
    .sort();
  return createHash('sha256')
    .update([...stable, ...state].join('\n'))
    .digest('hex');
}

export function isValidBlockIp(value: string): boolean {
  return isIP(value) !== 0;
}
