/**
 * Cupos de la pasarela MCP de agentes (N17, docs/soc-learning/36 §Cupos; decisión N19).
 *
 * Con la red de agentes abierta a cualquier origen, el cupo por credencial y por origen es el
 * control principal contra abuso. Los contadores viven en PostgreSQL (ventana fija, upsert atómico
 * condicional): sobreviven a reinicios y redeploys y los comparten todos los procesos del API, de
 * modo que un reinicio ya no regala un cupo nuevo. Cupos por agente salvo que se indique:
 *
 * | Cupo                       | Defecto | Ventana |
 * |----------------------------|---------|---------|
 * | `reads_per_minute`         | 120     | 1 min   | llamadas a herramientas (toda llamada)
 * | `writes_per_minute`        | 30      | 1 min   | ráfaga de escrituras
 * | `writes_per_hour`          | 300     | 1 h     | escrituras (cierres, reaperturas, escaladas, notas)
 * | `writes_per_day`           | 3000    | 24 h    | escrituras
 * | `gateway_writes_per_hour`  | 1500    | 1 h     | techo global de escrituras (todos los agentes)
 * | `tokens_per_minute`        | 30      | 1 min   | emisión de token por agente
 * | `failed_auth_per_minute`   | 10      | 1 min   | intentos fallidos por IP (token o bearer)
 *
 * `B89_AGENT_GATEWAY_RATE_LIMITS` cambia cualquiera con `clave=valor` separados por coma; una clave
 * desconocida, repetida o un valor que no sea entero positivo detiene el arranque.
 *
 * Modo degradado: si PostgreSQL falla o tarda, el limitador usa los mismos topes en memoria del
 * proceso (nunca sin límite) y lo registra una vez (`agent.rate_limit.degraded`).
 */

import { AgentGatewayConfigError } from './agent-gateway-config.js';

export const AGENT_RATE_LIMIT_VARIABLE = 'B89_AGENT_GATEWAY_RATE_LIMITS';

export const RATE_BUCKETS = [
  'reads_per_minute',
  'writes_per_minute',
  'writes_per_hour',
  'writes_per_day',
  'gateway_writes_per_hour',
  'tokens_per_minute',
  'failed_auth_per_minute',
] as const;
export type RateBucket = (typeof RATE_BUCKETS)[number];
export type AgentRateLimits = Readonly<Record<RateBucket, number>>;

export const AGENT_RATE_LIMIT_DEFAULTS: AgentRateLimits = Object.freeze({
  reads_per_minute: 120,
  writes_per_minute: 30,
  writes_per_hour: 300,
  writes_per_day: 3_000,
  gateway_writes_per_hour: 1_500,
  tokens_per_minute: 30,
  failed_auth_per_minute: 10,
});

const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

export const RATE_BUCKET_WINDOW_MS: Readonly<Record<RateBucket, number>> = Object.freeze({
  reads_per_minute: MINUTE_MS,
  writes_per_minute: MINUTE_MS,
  writes_per_hour: HOUR_MS,
  writes_per_day: DAY_MS,
  gateway_writes_per_hour: HOUR_MS,
  tokens_per_minute: MINUTE_MS,
  failed_auth_per_minute: MINUTE_MS,
});

const MAX_LIMIT = 1_000_000;

type Environment = Readonly<Record<string, string | undefined>>;

/** Lee `B89_AGENT_GATEWAY_RATE_LIMITS`; sin valor, los topes por defecto. Fail-closed. */
export function loadAgentRateLimits(environment: Environment): AgentRateLimits {
  const raw = environment[AGENT_RATE_LIMIT_VARIABLE]?.trim();
  if (!raw) return AGENT_RATE_LIMIT_DEFAULTS;
  const limits: Record<RateBucket, number> = { ...AGENT_RATE_LIMIT_DEFAULTS };
  const seen = new Set<string>();
  for (const part of raw.split(',')) {
    const entry = part.trim();
    if (!entry) continue;
    const match = /^([a-z_]+)\s*=\s*(\d{1,7})$/u.exec(entry);
    const key = match?.[1];
    if (!match || !key || !(RATE_BUCKETS as readonly string[]).includes(key) || seen.has(key)) {
      throw new AgentGatewayConfigError(AGENT_RATE_LIMIT_VARIABLE);
    }
    const value = Number(match[2]);
    if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_LIMIT) {
      throw new AgentGatewayConfigError(AGENT_RATE_LIMIT_VARIABLE);
    }
    seen.add(key);
    limits[key as RateBucket] = value;
  }
  if (seen.size === 0) throw new AgentGatewayConfigError(AGENT_RATE_LIMIT_VARIABLE);
  return Object.freeze(limits);
}

// ── Almacén de contadores ──────────────────────────────────────────────────────────────────

export interface RateCounterCharge {
  readonly key: string;
  readonly windowStart: Date;
  readonly windowMs: number;
  readonly limit: number;
}

export type RateCounterResult =
  | { readonly allowed: true; readonly counts: readonly number[] }
  | { readonly allowed: false; readonly tripped: number };

/** Contrato que cumplen `PrismaAgentRateLimitStore` (durable) y `MemoryRateCounterStore`. */
export interface RateCounterStore {
  /** Todo o nada: incrementa cada contador si todos tienen cupo; si no, no cambia ninguno. */
  consume(charges: readonly RateCounterCharge[]): Promise<RateCounterResult>;
  peek(charges: readonly RateCounterCharge[]): Promise<readonly number[]>;
  add(charge: RateCounterCharge): Promise<number>;
  prune(now: Date): Promise<number>;
}

/** Contadores en memoria del proceso: pruebas, desarrollo y modo degradado. */
export class MemoryRateCounterStore implements RateCounterStore {
  private readonly counters = new Map<string, { hits: number; expiresAt: number }>();

  private static id(charge: RateCounterCharge): string {
    return `${charge.key}@${charge.windowStart.getTime()}`;
  }

  public consume(charges: readonly RateCounterCharge[]): Promise<RateCounterResult> {
    for (const [index, charge] of charges.entries()) {
      const hits = this.counters.get(MemoryRateCounterStore.id(charge))?.hits ?? 0;
      if (hits >= charge.limit) return Promise.resolve({ allowed: false, tripped: index });
    }
    return Promise.resolve({
      allowed: true,
      counts: charges.map((charge) => this.increment(charge)),
    });
  }

  public peek(charges: readonly RateCounterCharge[]): Promise<readonly number[]> {
    return Promise.resolve(
      charges.map((charge) => this.counters.get(MemoryRateCounterStore.id(charge))?.hits ?? 0),
    );
  }

  public add(charge: RateCounterCharge): Promise<number> {
    return Promise.resolve(this.increment(charge));
  }

  public prune(now: Date): Promise<number> {
    let removed = 0;
    for (const [id, counter] of this.counters) {
      if (counter.expiresAt < now.getTime()) {
        this.counters.delete(id);
        removed += 1;
      }
    }
    return Promise.resolve(removed);
  }

  private increment(charge: RateCounterCharge): number {
    const id = MemoryRateCounterStore.id(charge);
    const current = this.counters.get(id);
    const hits = (current?.hits ?? 0) + 1;
    this.counters.set(id, {
      hits,
      expiresAt: charge.windowStart.getTime() + charge.windowMs,
    });
    return hits;
  }
}

// ── Decisiones ─────────────────────────────────────────────────────────────────────────────

export interface BucketState {
  readonly bucket: RateBucket;
  readonly limit: number;
  readonly windowSeconds: number;
  readonly remaining: number;
  /** Segundos hasta que la ventana se renueva. */
  readonly resetSeconds: number;
}

export type RateDecision =
  | {
      readonly ok: true;
      readonly states: readonly BucketState[];
      readonly degraded: boolean;
    }
  | {
      readonly ok: false;
      readonly bucket: RateBucket;
      readonly limit: number;
      readonly windowSeconds: number;
      readonly retryAfterSeconds: number;
      readonly states: readonly BucketState[];
      readonly degraded: boolean;
    };

export type RateLimitLog = (
  event: string,
  detail: Readonly<Record<string, string | number | boolean>>,
) => void;

const defaultLog: RateLimitLog = (event, detail) => {
  console.warn(JSON.stringify({ event, ...detail }));
};

export interface AgentRateLimiterOptions {
  readonly limits?: AgentRateLimits;
  /** Contadores durables (PostgreSQL). Sin él, solo memoria del proceso. */
  readonly durable?: RateCounterStore;
  readonly log?: RateLimitLog;
  /** Tiempo máximo de una operación durable antes de pasar a memoria. */
  readonly durableTimeoutMs?: number;
  /** Cada cuánto se purgan ventanas vencidas, como mucho. */
  readonly pruneEveryMs?: number;
}

const windowStartOf = (nowMs: number, windowMs: number): number =>
  Math.floor(nowMs / windowMs) * windowMs;

const resetSecondsOf = (nowMs: number, windowMs: number): number =>
  Math.max(1, Math.ceil((windowStartOf(nowMs, windowMs) + windowMs - nowMs) / 1000));

class DurableTimeout extends Error {
  public constructor() {
    super('AGENT_RATE_LIMIT_STORE_TIMEOUT');
  }
}

/**
 * Limitador de la pasarela. Una instancia por proceso (`sharedAgentRateLimiter`), usada por la
 * pasarela MCP y por el piloto autónomo; los contadores durables son además comunes a todos los
 * procesos.
 */
export class AgentRateLimiter {
  public readonly limits: AgentRateLimits;
  private readonly durable: RateCounterStore | undefined;
  private readonly memory = new MemoryRateCounterStore();
  private readonly log: RateLimitLog;
  private readonly durableTimeoutMs: number;
  private readonly pruneEveryMs: number;
  private degradedSince: number | undefined;
  private lastPruneMs = 0;

  public constructor(options: AgentRateLimiterOptions = {}) {
    this.limits = options.limits ?? AGENT_RATE_LIMIT_DEFAULTS;
    this.durable = options.durable;
    this.log = options.log ?? defaultLog;
    this.durableTimeoutMs = options.durableTimeoutMs ?? 2_000;
    this.pruneEveryMs = options.pruneEveryMs ?? 10 * MINUTE_MS;
  }

  /** `true` mientras los contadores durables no responden y se usa la memoria del proceso. */
  public get degraded(): boolean {
    return this.degradedSince !== undefined;
  }

  /** Una llamada a herramienta (lectura o escritura) del agente. */
  public reads(subjectId: string, nowMs: number): Promise<RateDecision> {
    return this.consume(subjectId, ['reads_per_minute'], [], nowMs);
  }

  /** Una escritura del agente: ráfaga, hora y día del agente más el techo global. */
  public writes(subjectId: string, nowMs: number): Promise<RateDecision> {
    return this.consume(
      subjectId,
      ['writes_per_minute', 'writes_per_hour', 'writes_per_day'],
      ['gateway_writes_per_hour'],
      nowMs,
    );
  }

  /** Emisión de un token para el agente. */
  public tokens(subjectId: string, nowMs: number): Promise<RateDecision> {
    return this.consume(subjectId, ['tokens_per_minute'], [], nowMs);
  }

  /** ¿Este origen ya agotó sus intentos fallidos del minuto? No consume. */
  public async failedAuth(ip: string, nowMs: number): Promise<RateDecision> {
    const bucket: RateBucket = 'failed_auth_per_minute';
    const charge = this.charge(`ip:${ip}`, bucket, nowMs);
    const [count = 0] = await this.run('peek', (store) => store.peek([charge]), nowMs);
    const state = this.state(bucket, nowMs, count);
    if (count < charge.limit) return { ok: true, states: [state], degraded: this.degraded };
    return this.deny(`ip:${ip}`, bucket, nowMs, [state]);
  }

  /** Cuenta un intento fallido del origen (secreto erróneo o bearer inválido). */
  public async recordFailedAuth(ip: string, nowMs: number): Promise<void> {
    const charge = this.charge(`ip:${ip}`, 'failed_auth_per_minute', nowMs);
    await this.run('add', (store) => store.add(charge), nowMs);
  }

  private charge(scope: string, bucket: RateBucket, nowMs: number): RateCounterCharge {
    const windowMs = RATE_BUCKET_WINDOW_MS[bucket];
    return {
      key: `${scope}:${bucket}`,
      windowStart: new Date(windowStartOf(nowMs, windowMs)),
      windowMs,
      limit: this.limits[bucket],
    };
  }

  private state(bucket: RateBucket, nowMs: number, count: number): BucketState {
    const windowMs = RATE_BUCKET_WINDOW_MS[bucket];
    return {
      bucket,
      limit: this.limits[bucket],
      windowSeconds: windowMs / 1000,
      remaining: Math.max(0, this.limits[bucket] - count),
      resetSeconds: resetSecondsOf(nowMs, windowMs),
    };
  }

  private async consume(
    subjectId: string,
    agentBuckets: readonly RateBucket[],
    globalBuckets: readonly RateBucket[],
    nowMs: number,
  ): Promise<RateDecision> {
    const scoped = [
      ...agentBuckets.map((bucket) => ({ bucket, scope: `agent:${subjectId}` })),
      ...globalBuckets.map((bucket) => ({ bucket, scope: 'gateway' })),
    ];
    // Un tope no positivo (solo posible en pruebas) niega sin tocar contadores.
    const closed = scoped.find(({ bucket }) => this.limits[bucket] <= 0);
    if (closed) {
      return this.deny(`${closed.scope}`, closed.bucket, nowMs, [
        this.state(closed.bucket, nowMs, 0),
      ]);
    }
    const charges = scoped.map(({ bucket, scope }) => this.charge(scope, bucket, nowMs));
    const result = await this.run('consume', (store) => store.consume(charges), nowMs);
    if (result.allowed) {
      return {
        ok: true,
        states: scoped.map(({ bucket }, index) =>
          this.state(bucket, nowMs, result.counts[index] ?? 0),
        ),
        degraded: this.degraded,
      };
    }
    const tripped = scoped[result.tripped] ?? scoped[0]!;
    return this.deny(tripped.scope, tripped.bucket, nowMs, [
      this.state(tripped.bucket, nowMs, this.limits[tripped.bucket]),
    ]);
  }

  private deny(
    scope: string,
    bucket: RateBucket,
    nowMs: number,
    states: readonly BucketState[],
  ): RateDecision {
    const windowMs = RATE_BUCKET_WINDOW_MS[bucket];
    const retryAfterSeconds = resetSecondsOf(nowMs, windowMs);
    const degraded = this.degraded;
    // Sin secretos ni tokens: sujeto (o IP), cupo, tope y ventana.
    this.log('agent.rate_limited', {
      scope,
      bucket,
      limit: this.limits[bucket],
      windowSeconds: windowMs / 1000,
      retryAfterSeconds,
      degraded,
    });
    return {
      ok: false,
      bucket,
      limit: this.limits[bucket],
      windowSeconds: windowMs / 1000,
      retryAfterSeconds,
      states,
      degraded,
    };
  }

  /** Ejecuta en el almacén durable; ante error o demora usa la memoria del proceso. */
  private async run<T>(
    operation: string,
    work: (store: RateCounterStore) => Promise<T>,
    nowMs: number,
  ): Promise<T> {
    if (!this.durable) {
      this.maybePrune(nowMs);
      return work(this.memory);
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const value = await Promise.race([
        work(this.durable),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new DurableTimeout()), this.durableTimeoutMs);
        }),
      ]);
      if (this.degradedSince !== undefined) {
        this.log('agent.rate_limit.recovered', {
          degradedSeconds: Math.max(0, Math.round((nowMs - this.degradedSince) / 1000)),
        });
        this.degradedSince = undefined;
      }
      this.maybePrune(nowMs);
      return value;
    } catch (error) {
      if (this.degradedSince === undefined) {
        this.degradedSince = nowMs;
        this.log('agent.rate_limit.degraded', {
          operation,
          code: error instanceof DurableTimeout ? 'STORE_TIMEOUT' : 'STORE_UNAVAILABLE',
          fallback: 'memory',
        });
      }
      return work(this.memory);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  private maybePrune(nowMs: number): void {
    if (nowMs - this.lastPruneMs < this.pruneEveryMs) return;
    this.lastPruneMs = nowMs;
    void this.durable?.prune(new Date(nowMs)).catch(() => undefined);
    void this.memory.prune(new Date(nowMs));
  }
}

let SHARED_LIMITER = new AgentRateLimiter();

/** Limitador del proceso: el que comparten la pasarela MCP, el triaje L1 y el piloto autónomo. */
export function sharedAgentRateLimiter(): AgentRateLimiter {
  return SHARED_LIMITER;
}

/** El arranque instala el limitador con la configuración y el almacén durable del despliegue. */
export function installAgentRateLimiter(limiter: AgentRateLimiter): void {
  SHARED_LIMITER = limiter;
}

// ── Cabeceras HTTP (draft-ietf-httpapi-ratelimit-headers) ──────────────────────────────────

/**
 * Recoge las decisiones de cupo de una request de la pasarela para responder con
 * `RateLimit-Policy`/`RateLimit` y, si algo se negó, 429 con `Retry-After`.
 */
export class RateMeter {
  private readonly states = new Map<RateBucket, BucketState>();
  private denial: Extract<RateDecision, { ok: false }> | undefined;

  public record(decision: RateDecision): void {
    for (const state of decision.states) {
      const previous = this.states.get(state.bucket);
      if (!previous || state.remaining <= previous.remaining) this.states.set(state.bucket, state);
    }
    if (
      !decision.ok &&
      (!this.denial || decision.retryAfterSeconds > this.denial.retryAfterSeconds)
    )
      this.denial = decision;
  }

  public get denied(): Extract<RateDecision, { ok: false }> | undefined {
    return this.denial;
  }

  /** Cabeceras para la respuesta; `policies` declara los cupos aunque no se hayan tocado. */
  public headers(
    limits: AgentRateLimits,
    policies: readonly RateBucket[],
  ): Readonly<Record<string, string>> {
    const buckets = [...new Set([...policies, ...this.states.keys()])];
    const headers: Record<string, string> = {
      'ratelimit-policy': buckets
        .map(
          (bucket) => `"${bucket}";q=${limits[bucket]};w=${RATE_BUCKET_WINDOW_MS[bucket] / 1000}`,
        )
        .join(', '),
    };
    const observed = [...this.states.values()];
    if (observed.length > 0) {
      headers['ratelimit'] = observed
        .map((state) => `"${state.bucket}";r=${state.remaining};t=${state.resetSeconds}`)
        .join(', ');
    }
    if (this.denial) headers['retry-after'] = String(this.denial.retryAfterSeconds);
    return headers;
  }
}

/** Sufijo estable para el agente: qué cupo se agotó y cuándo reintentar. */
export function rateDetail(decision: Extract<RateDecision, { ok: false }>): string {
  return `(bucket=${decision.bucket}, limit=${decision.limit}, windowSeconds=${decision.windowSeconds}, retryAfterSeconds=${decision.retryAfterSeconds})`;
}
