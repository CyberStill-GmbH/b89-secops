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
  beginOperation(input: Omit<CloudflareBlockOperation, 'revision' | 'status' | 'operationId' | 'exclusionStatus' | 'updatedAt'> & {
    readonly expectedRevision: number;
    readonly status: 'unblocking'; readonly exclusionStatus: 'pending' | 'not_requested';
  }): Promise<CloudflareBlockOperation | undefined>;
  updateOperation(input: {
    readonly tenantId: string; readonly itemId: string; readonly expectedRevision: number;
    readonly status: CloudflareBlockOperation['status']; readonly operationId: string | null;
    readonly exclusionStatus: CloudflareBlockOperation['exclusionStatus']; readonly at: Date;
  }): Promise<CloudflareBlockOperation | undefined>;
  createExclusion(input: CloudflareBlockExclusion): Promise<void>;
  isIpExcluded(tenantId: string, ip: string, at: Date): Promise<boolean>;
}

interface CloudflareListItem {
  id: string; ip: string; comment?: string | null; created_on?: string; expires_on?: string | null;
}

interface BulkOperation {
  id?: string; status?: string; error?: string;
}

/** Cloudflare API adapter scoped to a dedicated B89-managed account IP list. */
export class CloudflareBlocksProvider {
  public constructor(private readonly options: {
    readonly accountId: string; readonly listId: string; readonly token: string;
    readonly fetcher?: typeof fetch;
  }) {}

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const response = await (this.options.fetcher ?? fetch)(`https://api.cloudflare.com/client/v4${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.options.token}`,
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
      signal: AbortSignal.timeout(10_000),
    });
    const payload = await response.json() as { success?: boolean; result?: T; errors?: unknown[] };
    if (!response.ok || payload.success !== true || payload.result === undefined) {
      throw new Error('CLOUDFLARE_BLOCK_PROVIDER_FAILED');
    }
    return payload.result;
  }

  public async list(): Promise<readonly CloudflareBlockItem[]> {
    const all: CloudflareListItem[] = [];
    for (let page = 1; page <= 100; page++) {
      const result = await this.request<CloudflareListItem[]>(
        `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(this.options.listId)}/items?page=${page}&per_page=1000`,
      );
      all.push(...result);
      if (result.length < 1000) break;
      if (page === 100) throw new Error('CLOUDFLARE_BLOCK_LIST_TOO_LARGE');
    }
    return all.flatMap((row) => {
      if (!row.id || !row.ip || !row.comment?.startsWith('b89-soar:v1:')) return [];
      return [{
        id: row.id,
        ip: row.ip,
        comment: row.comment,
        createdAt: row.created_on && Number.isFinite(Date.parse(row.created_on)) ? new Date(row.created_on) : new Date(0),
        expiresAt: row.expires_on && Number.isFinite(Date.parse(row.expires_on)) ? new Date(row.expires_on) : null,
      }];
    });
  }

  public async removeItem(itemId: string): Promise<string> {
    const result = await this.request<{ operation_id?: string }>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/${encodeURIComponent(this.options.listId)}/items`,
      { method: 'DELETE', body: JSON.stringify([{ id: itemId }]) },
    );
    if (!result.operation_id) throw new Error('CLOUDFLARE_OPERATION_ID_MISSING');
    return result.operation_id;
  }

  public async operation(operationId: string): Promise<'pending' | 'complete' | 'failed'> {
    const result = await this.request<BulkOperation>(
      `/accounts/${encodeURIComponent(this.options.accountId)}/rules/lists/bulk_operations/${encodeURIComponent(operationId)}`,
    );
    const status = result.status?.toLowerCase();
    if (status === 'completed' || status === 'complete') return 'complete';
    if (status === 'failed' || status === 'canceled' || status === 'cancelled') return 'failed';
    return 'pending';
  }
}

export interface ParsedBlockMetadata {
  readonly reason: string; readonly source: string; readonly zoneName: string | null; readonly alertId: string | null;
}

/** Item comments are a producer contract: only B89-tagged list entries are shown/actionable. */
export function parseBlockMetadata(comment: string): ParsedBlockMetadata | undefined {
  if (!comment.startsWith('b89-soar:v1:')) return undefined;
  try {
    const encoded = comment.slice('b89-soar:v1:'.length);
    const parsed: unknown = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    const value = parsed as Record<string, unknown>;
    const reason = typeof value.reason === 'string' ? value.reason.slice(0, 500) : 'Bloqueo automatizado por B89 SOAR';
    const source = typeof value.source === 'string' ? value.source.slice(0, 120) : 'SOAR';
    const zoneName = typeof value.zoneName === 'string' ? value.zoneName.slice(0, 253) : null;
    const alertId = typeof value.alertId === 'string' && /^[A-Za-z0-9._:-]{1,128}$/u.test(value.alertId) ? value.alertId : null;
    return { reason, source, zoneName, alertId };
  } catch {
    return undefined;
  }
}

export function cloudflareListRevision(items: readonly CloudflareBlockItem[], operations: readonly CloudflareBlockOperation[]): string {
  const stable = [...items].map((item) => `${item.id}:${item.ip}:${item.comment}:${item.expiresAt?.toISOString() ?? ''}`).sort();
  const state = [...operations].map((operation) => `${operation.itemId}:${operation.revision}:${operation.status}:${operation.operationId ?? ''}`).sort();
  return createHash('sha256').update([...stable, ...state].join('\n')).digest('hex');
}

export function isValidBlockIp(value: string): boolean { return isIP(value) !== 0; }
