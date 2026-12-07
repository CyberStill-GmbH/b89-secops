export const CLOUDFLARE_IP_REVIEW_STATES = [
  'legitimate',
  'investigating',
  'suspicious',
] as const;
export type CloudflareIpReviewState = (typeof CLOUDFLARE_IP_REVIEW_STATES)[number];

export interface CloudflareIpReviewRecord {
  readonly tenantId: string;
  readonly ip: string;
  readonly state: CloudflareIpReviewState;
  readonly comment: string;
  readonly revision: number;
  readonly updatedBy: string;
  readonly updatedAt: Date;
  readonly expiresAt: Date;
}

export interface CloudflareIpReviewStore {
  list(tenantId: string, limit: number): Promise<readonly CloudflareIpReviewRecord[]>;
  put(
    record: CloudflareIpReviewRecord,
    expectedRevision: number,
  ): Promise<boolean>;
}

/** In-memory adapter for development and API specs; production uses the PostgreSQL adapter. */
export class InMemoryCloudflareIpReviewStore implements CloudflareIpReviewStore {
  private readonly rows = new Map<string, CloudflareIpReviewRecord>();

  public async list(tenantId: string, limit: number): Promise<readonly CloudflareIpReviewRecord[]> {
    return [...this.rows.values()]
      .filter((row) => row.tenantId === tenantId)
      .sort((left, right) => right.updatedAt.getTime() - left.updatedAt.getTime())
      .slice(0, limit);
  }

  public async put(record: CloudflareIpReviewRecord, expectedRevision: number): Promise<boolean> {
    const key = `${record.tenantId}\u0000${record.ip}`;
    const current = this.rows.get(key)?.revision ?? 0;
    if (current !== expectedRevision) return false;
    this.rows.set(key, { ...record, revision: current + 1 });
    return true;
  }
}
