import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

export interface CloudflareIpReviewRow {
  readonly tenantId: string;
  readonly ip: string;
  readonly state: 'legitimate' | 'investigating' | 'suspicious';
  readonly comment: string;
  readonly revision: number;
  readonly updatedBy: string;
  readonly updatedAt: Date;
  readonly expiresAt: Date;
}

/** CAS-backed current IP review state; edits are additionally preserved in the append-only audit chain. */
export class PrismaCloudflareIpReviewStore {
  private constructor(private readonly client: PrismaClient) {}

  public static connect(options: DatabaseConnectionOptions): PrismaCloudflareIpReviewStore {
    return new PrismaCloudflareIpReviewStore(createDatabaseClient(options));
  }

  public async ready(): Promise<void> {
    await this.client.$queryRaw`SELECT "tenant_id" FROM "cloudflare_ip_reviews" LIMIT 0`;
  }

  public close(): Promise<void> {
    return this.client.$disconnect();
  }

  public async list(tenantId: string, requestedLimit: number): Promise<readonly CloudflareIpReviewRow[]> {
    const limit = Math.max(1, Math.min(1_000, Math.trunc(requestedLimit)));
    return this.client.$queryRaw<CloudflareIpReviewRow[]>`
      SELECT "tenant_id" AS "tenantId", host("ip") AS "ip", "state", "comment",
             "revision", "updated_by" AS "updatedBy", "updated_at" AS "updatedAt",
             "expires_at" AS "expiresAt"
        FROM "cloudflare_ip_reviews"
       WHERE "tenant_id" = ${tenantId}
       ORDER BY "updated_at" DESC, host("ip") ASC
       LIMIT ${limit}`;
  }

  public async put(
    row: CloudflareIpReviewRow,
    expectedRevision: number,
  ): Promise<boolean> {
    const count = expectedRevision === 0
      ? await this.client.$executeRaw`
          INSERT INTO "cloudflare_ip_reviews"
            ("tenant_id", "ip", "state", "comment", "revision", "updated_by", "updated_at", "expires_at")
          VALUES
            (${row.tenantId}, ${row.ip}::inet, ${row.state}, ${row.comment}, 1,
             ${row.updatedBy}, ${row.updatedAt}, ${row.expiresAt})
          ON CONFLICT ("tenant_id", "ip") DO NOTHING`
      : await this.client.$executeRaw`
          UPDATE "cloudflare_ip_reviews"
             SET "state" = ${row.state}, "comment" = ${row.comment},
                 "revision" = "revision" + 1, "updated_by" = ${row.updatedBy},
                 "updated_at" = ${row.updatedAt}, "expires_at" = ${row.expiresAt}
           WHERE "tenant_id" = ${row.tenantId} AND "ip" = ${row.ip}::inet
             AND "revision" = ${expectedRevision}::int`;
    return count === 1;
  }
}
