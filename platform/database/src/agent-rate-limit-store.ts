import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

/** Un cargo a un contador de ventana fija. `limit` es el tope de la ventana (≥ 1). */
export interface RateCounterCharge {
  readonly key: string;
  readonly windowStart: Date;
  readonly windowMs: number;
  readonly limit: number;
}

export type RateCounterResult =
  | { readonly allowed: true; readonly counts: readonly number[] }
  | { readonly allowed: false; readonly tripped: number };

/** Señal interna para deshacer la transacción cuando un contador ya está lleno. */
class CounterFull extends Error {
  public constructor(public readonly index: number) {
    super('AGENT_RATE_LIMIT_FULL');
  }
}

/**
 * Cupos de la pasarela de agentes en PostgreSQL (N17): ventana fija por clave, compartida por todos
 * los procesos del API y persistente entre reinicios.
 *
 * `consume` es todo o nada: en una transacción incrementa cada contador con un upsert condicional
 * (`ON CONFLICT … DO UPDATE … WHERE hits < limit RETURNING hits`); si alguno ya está lleno, la
 * transacción se deshace y ningún contador cambia. El orden de los cargos lo fija quien llama
 * (cupos del agente y después el techo global), siempre el mismo: no hay interbloqueos.
 */
export class PrismaAgentRateLimitStore {
  public constructor(private readonly client: PrismaClient) {}

  public static connect(options: DatabaseConnectionOptions): PrismaAgentRateLimitStore {
    return new PrismaAgentRateLimitStore(createDatabaseClient(options));
  }

  public async ready(): Promise<void> {
    await this.client.$queryRaw`SELECT "bucket_key" FROM "agent_rate_limit_counters" LIMIT 0`;
  }

  public close(): Promise<void> {
    return this.client.$disconnect();
  }

  public async consume(charges: readonly RateCounterCharge[]): Promise<RateCounterResult> {
    if (charges.length === 0) return { allowed: true, counts: [] };
    try {
      const counts = await this.client.$transaction(async (tx) => {
        const seen: number[] = [];
        for (const [index, charge] of charges.entries()) {
          const expiresAt = new Date(charge.windowStart.getTime() + charge.windowMs);
          const rows = await tx.$queryRaw<{ hits: number }[]>`
            INSERT INTO "agent_rate_limit_counters" AS c
                   ("bucket_key", "window_start", "hits", "expires_at")
            VALUES (${charge.key}, ${charge.windowStart}, 1, ${expiresAt})
            ON CONFLICT ("bucket_key", "window_start")
            DO UPDATE SET "hits" = c."hits" + 1
             WHERE c."hits" < ${charge.limit}::int
            RETURNING c."hits" AS "hits"`;
          const hits = rows[0]?.hits;
          if (hits === undefined) throw new CounterFull(index);
          seen.push(Number(hits));
        }
        return seen;
      });
      return { allowed: true, counts };
    } catch (error) {
      if (error instanceof CounterFull) return { allowed: false, tripped: error.index };
      throw error;
    }
  }

  /** Conteo actual de cada contador (0 si su ventana aún no existe). */
  public async peek(charges: readonly RateCounterCharge[]): Promise<readonly number[]> {
    const counts: number[] = [];
    for (const charge of charges) {
      const rows = await this.client.$queryRaw<{ hits: number }[]>`
        SELECT "hits" FROM "agent_rate_limit_counters"
         WHERE "bucket_key" = ${charge.key} AND "window_start" = ${charge.windowStart}`;
      counts.push(Number(rows[0]?.hits ?? 0));
    }
    return counts;
  }

  /** Incremento sin tope (intentos fallidos): solo se cuenta, el corte lo decide `peek`. */
  public async add(charge: RateCounterCharge): Promise<number> {
    const expiresAt = new Date(charge.windowStart.getTime() + charge.windowMs);
    const rows = await this.client.$queryRaw<{ hits: number }[]>`
      INSERT INTO "agent_rate_limit_counters" AS c
             ("bucket_key", "window_start", "hits", "expires_at")
      VALUES (${charge.key}, ${charge.windowStart}, 1, ${expiresAt})
      ON CONFLICT ("bucket_key", "window_start")
      DO UPDATE SET "hits" = LEAST(c."hits" + 1, 2147483647)
      RETURNING c."hits" AS "hits"`;
    return Number(rows[0]?.hits ?? 0);
  }

  /** Borra ventanas vencidas; se llama de forma oportunista. */
  public async prune(now: Date): Promise<number> {
    return this.client.$executeRaw`
      DELETE FROM "agent_rate_limit_counters" WHERE "expires_at" < ${now}`;
  }
}
