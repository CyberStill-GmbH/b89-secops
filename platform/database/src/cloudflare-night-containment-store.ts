import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

export type NightLeaseStatus = 'claiming' | 'adding' | 'active' | 'unknown' | 'cleanup_pending' | 'removing' | 'removed' | 'failed';
export interface NightLeaseRow {
  readonly tenantId: string; readonly ip: string; readonly executionKey: string; readonly comment: string;
  readonly itemId: string | null; readonly addOperationId: string | null; readonly removeOperationId: string | null;
  readonly status: NightLeaseStatus; readonly revision: number; readonly startedAt: Date;
  readonly expiresAt: Date; readonly hardExpiresAt: Date; readonly updatedAt: Date;
}

function dates(row: NightLeaseRow): NightLeaseRow {
  return { ...row, startedAt: new Date(row.startedAt), expiresAt: new Date(row.expiresAt), hardExpiresAt: new Date(row.hardExpiresAt), updatedAt: new Date(row.updatedAt) };
}

/** PostgreSQL lease fencing and execution-key idempotency for Cloudflare night containment. */
export class PrismaCloudflareNightContainmentStore {
  private constructor(private readonly client: PrismaClient) {}
  public static connect(options: DatabaseConnectionOptions): PrismaCloudflareNightContainmentStore {
    return new PrismaCloudflareNightContainmentStore(createDatabaseClient(options));
  }
  public async ready(): Promise<void> {
    await this.client.$queryRaw`SELECT 1`;
    await this.client.$queryRaw`SELECT "execution_key" FROM "cloudflare_night_dispatches" LIMIT 0`;
    await this.client.$queryRaw`SELECT "tenant_id" FROM "cloudflare_night_leases" LIMIT 0`;
    await this.client.$queryRaw`SELECT "tenant_id" FROM "cloudflare_night_provider_mutations" LIMIT 0`;
  }
  public close(): Promise<void> { return this.client.$disconnect(); }

  public async acceptDispatch(input: { tenantId: string; executionKey: string; alertRef: string; ip: string; at: Date }): Promise<boolean> {
    const rows = await this.client.$queryRaw<{ executionKey: string }[]>`
      INSERT INTO "cloudflare_night_dispatches" ("tenant_id", "execution_key", "alert_ref", "ip", "status", "received_at", "updated_at")
      VALUES (${input.tenantId}, ${input.executionKey}, ${input.alertRef}, ${input.ip}::inet, 'accepted', ${input.at}, ${input.at})
      ON CONFLICT ("tenant_id", "execution_key") DO NOTHING
      RETURNING "execution_key" AS "executionKey"`;
    return rows.length === 1;
  }

  public async updateDispatch(input: { tenantId: string; executionKey: string; status: string; at: Date }): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "cloudflare_night_dispatches" SET "status" = ${input.status}, "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "execution_key" = ${input.executionKey}`;
  }

  public async acquireProviderMutation(input: { tenantId: string; at: Date }): Promise<boolean> {
    const rows = await this.client.$queryRaw<{ tenantId: string }[]>`
      INSERT INTO "cloudflare_night_provider_mutations" ("tenant_id", "state", "operation_id", "claimed_at", "updated_at")
      VALUES (${input.tenantId}, 'claimed', NULL, ${input.at}, ${input.at})
      ON CONFLICT ("tenant_id") DO UPDATE
        SET "state" = 'claimed', "operation_id" = NULL, "claimed_at" = EXCLUDED."claimed_at", "updated_at" = EXCLUDED."updated_at"
        WHERE "cloudflare_night_provider_mutations"."state" = 'idle'
      RETURNING "tenant_id" AS "tenantId"`;
    return rows.length === 1;
  }

  public async setProviderMutation(input: { tenantId: string; operationId: string | null; state: 'pending' | 'unknown'; at: Date }): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "cloudflare_night_provider_mutations" SET "state" = ${input.state}, "operation_id" = ${input.operationId}, "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "state" IN ('claimed', 'unknown')`;
  }

  public async releaseProviderMutation(input: { tenantId: string; operationId: string; at: Date }): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "cloudflare_night_provider_mutations" SET "state" = 'idle', "operation_id" = NULL, "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND (
         ("state" = 'pending' AND "operation_id" = ${input.operationId}) OR
         ("state" = 'claimed' AND "operation_id" IS NULL)
       )`;
  }

  public async lease(tenantId: string, ip: string): Promise<NightLeaseRow | undefined> {
    const rows = await this.client.$queryRaw<NightLeaseRow[]>`
      SELECT "tenant_id" AS "tenantId", "ip"::text AS "ip", "execution_key" AS "executionKey", "item_comment" AS "comment",
             "item_id" AS "itemId", "add_operation_id" AS "addOperationId", "remove_operation_id" AS "removeOperationId",
             "status", "revision", "started_at" AS "startedAt", "expires_at" AS "expiresAt",
             "hard_expires_at" AS "hardExpiresAt", "updated_at" AS "updatedAt"
        FROM "cloudflare_night_leases" WHERE "tenant_id" = ${tenantId} AND "ip" = ${ip}::inet`;
    return rows[0] ? dates(rows[0]) : undefined;
  }

  public async claimLease(input: NightLeaseRow): Promise<NightLeaseRow | undefined> {
    const rows = await this.client.$queryRaw<NightLeaseRow[]>`
      INSERT INTO "cloudflare_night_leases"
        ("tenant_id", "ip", "execution_key", "item_comment", "item_id", "add_operation_id", "remove_operation_id",
         "status", "revision", "started_at", "expires_at", "hard_expires_at", "updated_at")
      VALUES (${input.tenantId}, ${input.ip}::inet, ${input.executionKey}, ${input.comment}, NULL, NULL, NULL,
              'claiming', 1, ${input.startedAt}, ${input.expiresAt}, ${input.hardExpiresAt}, ${input.updatedAt})
      ON CONFLICT ("tenant_id", "ip") DO UPDATE
        SET "execution_key" = EXCLUDED."execution_key", "item_comment" = EXCLUDED."item_comment",
            "item_id" = NULL, "add_operation_id" = NULL, "remove_operation_id" = NULL,
            "status" = 'claiming', "revision" = "cloudflare_night_leases"."revision" + 1,
            "started_at" = EXCLUDED."started_at", "expires_at" = EXCLUDED."expires_at",
            "hard_expires_at" = EXCLUDED."hard_expires_at", "updated_at" = EXCLUDED."updated_at"
        WHERE "cloudflare_night_leases"."status" IN ('removed', 'failed')
      RETURNING "tenant_id" AS "tenantId", "ip"::text AS "ip", "execution_key" AS "executionKey", "item_comment" AS "comment",
                "item_id" AS "itemId", "add_operation_id" AS "addOperationId", "remove_operation_id" AS "removeOperationId",
                "status", "revision", "started_at" AS "startedAt", "expires_at" AS "expiresAt",
                "hard_expires_at" AS "hardExpiresAt", "updated_at" AS "updatedAt"`;
    return rows[0] ? dates(rows[0]) : undefined;
  }

  public async extendLease(input: { tenantId: string; ip: string; expectedRevision: number; expiresAt: Date; at: Date }): Promise<NightLeaseRow | undefined> {
    const rows = await this.client.$queryRaw<NightLeaseRow[]>`
      UPDATE "cloudflare_night_leases"
         SET "expires_at" = LEAST("hard_expires_at", GREATEST("expires_at", ${input.expiresAt})),
             "revision" = "revision" + 1, "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "ip" = ${input.ip}::inet
         AND "revision" = ${input.expectedRevision} AND "status" = 'active'
      RETURNING "tenant_id" AS "tenantId", "ip"::text AS "ip", "execution_key" AS "executionKey", "item_comment" AS "comment",
                "item_id" AS "itemId", "add_operation_id" AS "addOperationId", "remove_operation_id" AS "removeOperationId",
                "status", "revision", "started_at" AS "startedAt", "expires_at" AS "expiresAt",
                "hard_expires_at" AS "hardExpiresAt", "updated_at" AS "updatedAt"`;
    return rows[0] ? dates(rows[0]) : undefined;
  }

  public async updateLease(input: {
    tenantId: string; ip: string; expectedRevision: number; status: NightLeaseStatus;
    itemId: string | null; addOperationId: string | null; removeOperationId: string | null; expiresAt: Date; at: Date;
  }): Promise<NightLeaseRow | undefined> {
    const rows = await this.client.$queryRaw<NightLeaseRow[]>`
      UPDATE "cloudflare_night_leases"
         SET "status" = ${input.status}, "item_id" = ${input.itemId}, "add_operation_id" = ${input.addOperationId},
             "remove_operation_id" = ${input.removeOperationId}, "expires_at" = ${input.expiresAt},
             "revision" = "revision" + 1, "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "ip" = ${input.ip}::inet AND "revision" = ${input.expectedRevision}
      RETURNING "tenant_id" AS "tenantId", "ip"::text AS "ip", "execution_key" AS "executionKey", "item_comment" AS "comment",
                "item_id" AS "itemId", "add_operation_id" AS "addOperationId", "remove_operation_id" AS "removeOperationId",
                "status", "revision", "started_at" AS "startedAt", "expires_at" AS "expiresAt",
                "hard_expires_at" AS "hardExpiresAt", "updated_at" AS "updatedAt"`;
    return rows[0] ? dates(rows[0]) : undefined;
  }

  /** Read model for the console: leases touched since `since`, newest first, with their alert reference. */
  public async recentLeases(tenantId: string, since: Date, limit: number): Promise<readonly (NightLeaseRow & { alertRef: string | null })[]> {
    const rows = await this.client.$queryRaw<(NightLeaseRow & { alertRef: string | null })[]>`
      SELECT l."tenant_id" AS "tenantId", l."ip"::text AS "ip", l."execution_key" AS "executionKey", l."item_comment" AS "comment",
             l."item_id" AS "itemId", l."add_operation_id" AS "addOperationId", l."remove_operation_id" AS "removeOperationId",
             l."status", l."revision", l."started_at" AS "startedAt", l."expires_at" AS "expiresAt",
             l."hard_expires_at" AS "hardExpiresAt", l."updated_at" AS "updatedAt", d."alert_ref" AS "alertRef"
        FROM "cloudflare_night_leases" l
        LEFT JOIN "cloudflare_night_dispatches" d
          ON d."tenant_id" = l."tenant_id" AND d."execution_key" = l."execution_key"
       WHERE l."tenant_id" = ${tenantId} AND (l."status" <> 'removed' OR l."updated_at" >= ${since})
       ORDER BY CASE WHEN l."status" = 'removed' THEN 1 ELSE 0 END, l."updated_at" DESC LIMIT ${limit}`;
    return rows.map((row) => ({ ...dates(row), alertRef: row.alertRef ?? null }));
  }

  public async leasesToReconcile(tenantId: string, at: Date, limit: number): Promise<readonly NightLeaseRow[]> {
    const rows = await this.client.$queryRaw<NightLeaseRow[]>`
      SELECT "tenant_id" AS "tenantId", "ip"::text AS "ip", "execution_key" AS "executionKey", "item_comment" AS "comment",
             "item_id" AS "itemId", "add_operation_id" AS "addOperationId", "remove_operation_id" AS "removeOperationId",
             "status", "revision", "started_at" AS "startedAt", "expires_at" AS "expiresAt",
             "hard_expires_at" AS "hardExpiresAt", "updated_at" AS "updatedAt"
        FROM "cloudflare_night_leases"
       WHERE "tenant_id" = ${tenantId} AND (
         "status" IN ('claiming', 'adding', 'unknown', 'cleanup_pending', 'removing') OR
         ("status" = 'active' AND ("expires_at" <= ${at} OR "hard_expires_at" <= ${at}))
       )
       ORDER BY CASE WHEN "expires_at" <= ${at} OR "hard_expires_at" <= ${at} THEN 0 ELSE 1 END,
                "updated_at" ASC LIMIT ${limit}`;
    return rows.map(dates);
  }
}
