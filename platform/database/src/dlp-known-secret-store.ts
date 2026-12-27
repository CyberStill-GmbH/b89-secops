import type { PrismaClient } from '../generated/client/client.js';

/**
 * Secretos conocidos de RabbitDLP (docs/10 · N22) en PostgreSQL: durables y compartidos por todos
 * los procesos del API. `claim` es atómico (`INSERT … ON CONFLICT DO NOTHING RETURNING`): si dos
 * eventos con el mismo secreto nuevo llegan a la vez, solo uno lo reclama y solo ese alerta.
 */
export class PrismaDlpKnownSecretStore {
  public constructor(private readonly client: PrismaClient) {}

  /** Las claves de `keys` que el tenant ya conoce. */
  public async known(tenantId: string, keys: readonly string[]): Promise<readonly string[]> {
    if (keys.length === 0) return [];
    const rows = await this.client.dlpKnownSecret.findMany({
      where: { tenantId, secretKey: { in: [...keys] } },
      select: { secretKey: true },
    });
    return rows.map((row) => row.secretKey);
  }

  /** Registra las claves nuevas y devuelve solo las que esta llamada insertó. */
  public async claim(
    tenantId: string,
    keys: readonly string[],
    at: Date,
    eventRecordId: string | null,
  ): Promise<readonly string[]> {
    if (keys.length === 0) return [];
    const rows = await this.client.$queryRaw<{ secret_key: string }[]>`
      INSERT INTO "dlp_known_secrets" ("tenant_id", "secret_key", "first_seen_at", "first_event_record_id")
      SELECT ${tenantId}, k, ${at}, ${eventRecordId}
        FROM unnest(${[...keys]}::text[]) AS k
      ON CONFLICT ("tenant_id", "secret_key") DO NOTHING
      RETURNING "secret_key"`;
    return rows.map((row) => row.secret_key);
  }

  /** Deshace un `claim` cuya alerta no se pudo guardar: el reintento debe poder alertar. */
  public async release(tenantId: string, keys: readonly string[], eventRecordId: string): Promise<void> {
    if (keys.length === 0) return;
    await this.client.dlpKnownSecret.deleteMany({
      where: { tenantId, secretKey: { in: [...keys] }, firstEventRecordId: eventRecordId },
    });
  }
}
