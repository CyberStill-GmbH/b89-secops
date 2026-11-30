import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';
interface BlockItem { readonly id: string; readonly ip: string; readonly comment: string; readonly createdAt: Date; readonly expiresAt: Date | null; }
interface BlockOperation {
  readonly tenantId: string; readonly itemId: string; readonly revision: number;
  readonly status: 'unblocking' | 'unblocked' | 'failed'; readonly operationId: string | null;
  readonly item: BlockItem; readonly actorId: string; readonly justification: string;
  readonly mode: 'once' | 'false_positive'; readonly exclusionHours: number | null;
  readonly exclusionStatus: 'applied' | 'pending' | 'failed' | 'not_requested';
  readonly requestedAt: Date; readonly updatedAt: Date;
}
interface BlockExclusion { readonly tenantId: string; readonly ip: string; readonly justification: string; readonly actorId: string; readonly createdAt: Date; readonly expiresAt: Date; }

function normalizeOperation(row: BlockOperation): BlockOperation {
  const item = row.item as BlockOperation['item'] & { readonly createdAt: Date | string; readonly expiresAt: Date | string | null };
  return {
    ...row,
    requestedAt: new Date(row.requestedAt),
    updatedAt: new Date(row.updatedAt),
    item: {
      ...item,
      createdAt: new Date(item.createdAt),
      expiresAt: item.expiresAt ? new Date(item.expiresAt) : null,
    },
  };
}

/** Durable Cloudflare SOAR operation ledger and append-only false-positive exclusions. */
export class PrismaCloudflareBlockStore {
  private constructor(private readonly client: PrismaClient) {}

  public static connect(options: DatabaseConnectionOptions): PrismaCloudflareBlockStore {
    return new PrismaCloudflareBlockStore(createDatabaseClient(options));
  }

  public async ready(): Promise<void> {
    await this.client.$queryRaw`SELECT 1`;
    await this.client.$queryRaw`SELECT "tenant_id" FROM "cloudflare_block_operations" LIMIT 0`;
    await this.client.$queryRaw`SELECT "tenant_id" FROM "cloudflare_ip_exclusions" LIMIT 0`;
  }

  public close(): Promise<void> { return this.client.$disconnect(); }

  public operations(tenantId: string): Promise<readonly BlockOperation[]> {
    return this.client.$queryRaw<BlockOperation[]>`
      SELECT "tenant_id" AS "tenantId", "item_id" AS "itemId", "revision", "status",
             "operation_id" AS "operationId", "item_document" AS "item", "actor_id" AS "actorId",
             "justification", "mode", "exclusion_hours" AS "exclusionHours",
             "exclusion_status" AS "exclusionStatus", "requested_at" AS "requestedAt",
             "updated_at" AS "updatedAt"
        FROM "cloudflare_block_operations" WHERE "tenant_id" = ${tenantId}
       ORDER BY "updated_at" DESC LIMIT 2000`.then((rows) => rows.map(normalizeOperation));
  }

  public async operation(tenantId: string, itemId: string): Promise<BlockOperation | undefined> {
    const rows = await this.client.$queryRaw<BlockOperation[]>`
      SELECT "tenant_id" AS "tenantId", "item_id" AS "itemId", "revision", "status",
             "operation_id" AS "operationId", "item_document" AS "item", "actor_id" AS "actorId",
             "justification", "mode", "exclusion_hours" AS "exclusionHours",
             "exclusion_status" AS "exclusionStatus", "requested_at" AS "requestedAt",
             "updated_at" AS "updatedAt"
        FROM "cloudflare_block_operations" WHERE "tenant_id" = ${tenantId} AND "item_id" = ${itemId}`;
    return rows[0] ? normalizeOperation(rows[0]) : undefined;
  }

  public async beginOperation(input: Omit<BlockOperation, 'revision' | 'status' | 'operationId' | 'exclusionStatus' | 'updatedAt'> & { readonly expectedRevision: number; readonly status: 'unblocking'; readonly exclusionStatus: 'pending' | 'not_requested' }): Promise<BlockOperation | undefined> {
    const itemDocument = JSON.stringify(input.item);
    const inserted = await this.client.$queryRaw<BlockOperation[]>`
      INSERT INTO "cloudflare_block_operations"
        ("tenant_id", "item_id", "revision", "status", "operation_id", "item_document",
         "actor_id", "justification", "mode", "exclusion_hours", "exclusion_status", "requested_at", "updated_at")
      VALUES (${input.tenantId}, ${input.itemId}, 1, 'unblocking', NULL, ${itemDocument}::jsonb,
              ${input.actorId}, ${input.justification}, ${input.mode}, ${input.exclusionHours},
              ${input.exclusionStatus}, ${input.requestedAt}, ${input.requestedAt})
      ON CONFLICT ("tenant_id", "item_id") DO UPDATE
        SET "revision" = "cloudflare_block_operations"."revision" + 1,
            "status" = 'unblocking', "operation_id" = NULL, "item_document" = EXCLUDED."item_document",
            "actor_id" = EXCLUDED."actor_id", "justification" = EXCLUDED."justification",
            "mode" = EXCLUDED."mode", "exclusion_hours" = EXCLUDED."exclusion_hours",
            "exclusion_status" = EXCLUDED."exclusion_status", "requested_at" = EXCLUDED."requested_at",
            "updated_at" = EXCLUDED."updated_at"
        WHERE "cloudflare_block_operations"."revision" = ${input.expectedRevision}
          AND "cloudflare_block_operations"."status" = 'failed'
      RETURNING "tenant_id" AS "tenantId", "item_id" AS "itemId", "revision", "status",
                "operation_id" AS "operationId", "item_document" AS "item", "actor_id" AS "actorId",
                "justification", "mode", "exclusion_hours" AS "exclusionHours",
                "exclusion_status" AS "exclusionStatus", "requested_at" AS "requestedAt",
                "updated_at" AS "updatedAt"
      `;
    return inserted[0] ? normalizeOperation(inserted[0]) : undefined;
  }

  public async updateOperation(input: { readonly tenantId: string; readonly itemId: string; readonly expectedRevision: number; readonly status: BlockOperation['status']; readonly operationId: string | null; readonly exclusionStatus: BlockOperation['exclusionStatus']; readonly at: Date }): Promise<BlockOperation | undefined> {
    const rows = await this.client.$queryRaw<BlockOperation[]>`
      UPDATE "cloudflare_block_operations"
         SET "revision" = "revision" + 1, "status" = ${input.status},
             "operation_id" = ${input.operationId}, "exclusion_status" = ${input.exclusionStatus},
             "updated_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "item_id" = ${input.itemId}
         AND "revision" = ${input.expectedRevision} AND "status" = 'unblocking'
      RETURNING "tenant_id" AS "tenantId", "item_id" AS "itemId", "revision", "status",
                "operation_id" AS "operationId", "item_document" AS "item", "actor_id" AS "actorId",
                "justification", "mode", "exclusion_hours" AS "exclusionHours",
                "exclusion_status" AS "exclusionStatus", "requested_at" AS "requestedAt",
                "updated_at" AS "updatedAt"`;
    return rows[0] ? normalizeOperation(rows[0]) : undefined;
  }

  public async createExclusion(input: BlockExclusion): Promise<void> {
    await this.client.$executeRaw`
      INSERT INTO "cloudflare_ip_exclusions" ("tenant_id", "ip", "justification", "actor_id", "created_at", "expires_at")
      VALUES (${input.tenantId}, ${input.ip}, ${input.justification}, ${input.actorId}, ${input.createdAt}, ${input.expiresAt})`;
  }

  public async isIpExcluded(tenantId: string, ip: string, at: Date): Promise<boolean> {
    const rows = await this.client.$queryRaw<{ excluded: boolean }[]>`
      SELECT EXISTS(SELECT 1 FROM "cloudflare_ip_exclusions"
      WHERE "tenant_id" = ${tenantId} AND "ip" = ${ip}::inet AND "expires_at" > ${at}) AS "excluded"`;
    return rows[0]?.excluded ?? false;
  }
}
