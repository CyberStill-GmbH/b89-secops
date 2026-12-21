import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

/**
 * Fila del registro de cuentas de agente (N21). Nunca contiene el secreto: solo su hash scrypt y,
 * durante la ventana de gracia de una rotación, el hash anterior.
 */
export interface AgentAccountRow {
  readonly agentId: string;
  readonly displayName: string;
  readonly lane: string;
  readonly enabled: boolean;
  readonly source: 'env' | 'console';
  readonly secretHash: string;
  readonly previousSecretHash: string | null;
  readonly previousSecretValidUntil: Date | null;
  readonly secretCreatedAt: Date;
  readonly secretRotatedAt: Date;
  readonly secretName: string | null;
  readonly secretArn: string | null;
  readonly rotationDays: number | null;
  readonly lastUsedAt: Date | null;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly deletedAt: Date | null;
  readonly revision: number;
}

interface RawRow {
  agent_id: string;
  display_name: string;
  lane: string;
  enabled: boolean;
  source: string;
  secret_hash: string;
  previous_secret_hash: string | null;
  previous_secret_valid_until: Date | null;
  secret_created_at: Date;
  secret_rotated_at: Date;
  secret_name: string | null;
  secret_arn: string | null;
  rotation_days: number | null;
  last_used_at: Date | null;
  created_by: string;
  created_at: Date;
  updated_at: Date;
  deleted_at: Date | null;
  revision: number;
}

function rowOf(raw: RawRow): AgentAccountRow {
  return {
    agentId: raw.agent_id,
    displayName: raw.display_name,
    lane: raw.lane,
    enabled: raw.enabled,
    source: raw.source === 'env' ? 'env' : 'console',
    secretHash: raw.secret_hash,
    previousSecretHash: raw.previous_secret_hash,
    previousSecretValidUntil: raw.previous_secret_valid_until,
    secretCreatedAt: raw.secret_created_at,
    secretRotatedAt: raw.secret_rotated_at,
    secretName: raw.secret_name,
    secretArn: raw.secret_arn,
    rotationDays: raw.rotation_days === null ? null : Number(raw.rotation_days),
    lastUsedAt: raw.last_used_at,
    createdBy: raw.created_by,
    createdAt: raw.created_at,
    updatedAt: raw.updated_at,
    deletedAt: raw.deleted_at,
    revision: Number(raw.revision),
  };
}

const COLUMNS = `"agent_id", "display_name", "lane", "enabled", "source", "secret_hash",
  "previous_secret_hash", "previous_secret_valid_until", "secret_created_at", "secret_rotated_at",
  "secret_name", "secret_arn", "rotation_days", "last_used_at", "created_by", "created_at",
  "updated_at", "deleted_at", "revision"`;

/**
 * Registro de cuentas de agente en PostgreSQL. Escrituras con CAS por `revision` (dos consolas no
 * se pisan); `touch` y el arriendo de rotación no cambian la revisión (no invalidan la vista).
 */
export class PrismaAgentAccountStore {
  public constructor(private readonly client: PrismaClient) {}

  public static connect(options: DatabaseConnectionOptions): PrismaAgentAccountStore {
    return new PrismaAgentAccountStore(createDatabaseClient(options));
  }

  public close(): Promise<void> {
    return this.client.$disconnect();
  }

  public async list(): Promise<readonly AgentAccountRow[]> {
    const rows = await this.client.$queryRawUnsafe<RawRow[]>(
      `SELECT ${COLUMNS} FROM "agent_accounts" ORDER BY "created_at", "agent_id"`,
    );
    return rows.map(rowOf);
  }

  /** Inserta si el id no existe; `false` si ya existía (incluida una cuenta borrada). */
  public async insert(row: AgentAccountRow): Promise<boolean> {
    const count = await this.client.$executeRaw`
      INSERT INTO "agent_accounts" ("agent_id", "display_name", "lane", "enabled", "source",
        "secret_hash", "previous_secret_hash", "previous_secret_valid_until", "secret_created_at",
        "secret_rotated_at", "secret_name", "secret_arn", "rotation_days", "last_used_at",
        "created_by", "created_at", "updated_at", "deleted_at", "revision")
      VALUES (${row.agentId}, ${row.displayName}, ${row.lane}, ${row.enabled}, ${row.source},
        ${row.secretHash}, ${row.previousSecretHash}, ${row.previousSecretValidUntil},
        ${row.secretCreatedAt}, ${row.secretRotatedAt}, ${row.secretName}, ${row.secretArn},
        ${row.rotationDays}, ${row.lastUsedAt}, ${row.createdBy}, ${row.createdAt},
        ${row.updatedAt}, ${row.deletedAt}, ${row.revision})
      ON CONFLICT ("agent_id") DO NOTHING`;
    return count === 1;
  }

  /** Reemplaza la fila si su revisión sigue siendo `expectedRevision`; la nueva es +1. */
  public async update(row: AgentAccountRow, expectedRevision: number): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "agent_accounts" SET
        "display_name" = ${row.displayName}, "lane" = ${row.lane}, "enabled" = ${row.enabled},
        "source" = ${row.source}, "secret_hash" = ${row.secretHash},
        "previous_secret_hash" = ${row.previousSecretHash},
        "previous_secret_valid_until" = ${row.previousSecretValidUntil},
        "secret_created_at" = ${row.secretCreatedAt}, "secret_rotated_at" = ${row.secretRotatedAt},
        "secret_name" = ${row.secretName}, "secret_arn" = ${row.secretArn},
        "rotation_days" = ${row.rotationDays}, "updated_at" = ${row.updatedAt},
        "deleted_at" = ${row.deletedAt}, "revision" = ${expectedRevision + 1}
      WHERE "agent_id" = ${row.agentId} AND "revision" = ${expectedRevision}`;
    return count === 1;
  }

  /** Último uso (emisión de token). No cambia la revisión. */
  public async touch(agentId: string, at: Date): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "agent_accounts" SET "last_used_at" = ${at}
       WHERE "agent_id" = ${agentId} AND ("last_used_at" IS NULL OR "last_used_at" < ${at})`;
  }

  /** Arriendo de rotación: un solo proceso rota un agente a la vez. */
  public async claimRotation(agentId: string, owner: string, until: Date, now: Date): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "agent_accounts" SET "rotation_lease_owner" = ${owner}, "rotation_lease_until" = ${until}
       WHERE "agent_id" = ${agentId}
         AND ("rotation_lease_until" IS NULL OR "rotation_lease_until" < ${now}
              OR "rotation_lease_owner" = ${owner})`;
    return count === 1;
  }

  public async releaseRotation(agentId: string, owner: string): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "agent_accounts" SET "rotation_lease_owner" = NULL, "rotation_lease_until" = NULL
       WHERE "agent_id" = ${agentId} AND "rotation_lease_owner" = ${owner}`;
  }
}
