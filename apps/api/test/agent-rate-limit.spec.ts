/**
 * Cupos de la pasarela MCP de agentes (N19, docs/soc-learning/36 §Cupos): configuración, topes por
 * cupo, atomicidad, persistencia entre reinicios, cupo compartido con el piloto, modo degradado y
 * respuestas HTTP 429 con cabeceras RateLimit.
 */

import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import { InMemorySessionStore } from '@b89/access';
import { InMemoryAuditStore } from '@b89/audit';
import { KNOWN_B89_VARIABLES } from '@b89/configuration';

import { hashDemoAdminPassword } from '../src/access/demo-admin-credentials.js';
import { AgentGateway, agentSubjectOf } from '../src/agents/agent-gateway.js';
import {
  AGENT_GATEWAY_VARIABLES,
  AgentGatewayConfigError,
  loadAgentGatewayConfig,
} from '../src/agents/agent-gateway-config.js';
import { AgentMcpController } from '../src/agents/agent-mcp.controller.js';
import {
  AGENT_RATE_LIMIT_DEFAULTS,
  AgentRateLimiter,
  installAgentRateLimiter,
  loadAgentRateLimits,
  MemoryRateCounterStore,
  RateMeter,
  sharedAgentRateLimiter,
  type AgentRateLimits,
  type RateCounterCharge,
  type RateCounterResult,
  type RateCounterStore,
} from '../src/agents/agent-rate-limit.js';
import { AgentActionBudget, sharedAgentBudget } from '../src/assistant/agent-triage.js';

const NOW = new Date('2026-12-20T12:00:30Z');
const nowMs = NOW.getTime();
const GROK = agentSubjectOf('grok@b89.io');
const DUET = agentSubjectOf('duet@b89.io');
const DOT = agentSubjectOf('dot@b89.io');
const AGENT_IP = '198.51.100.7';
const SECRET = 'grok-machine-secret-0123456789abcdef';
const silent = () => undefined;

const limiter = (limits: Partial<AgentRateLimits> = {}, durable?: RateCounterStore) =>
  new AgentRateLimiter({
    limits: { ...AGENT_RATE_LIMIT_DEFAULTS, ...limits },
    ...(durable ? { durable } : {}),
    log: silent,
  });

describe('Cupos · B89_AGENT_GATEWAY_RATE_LIMITS', () => {
  it('sin valor usa los topes por defecto', () => {
    expect(loadAgentRateLimits({})).toEqual({
      reads_per_minute: 120,
      writes_per_minute: 30,
      writes_per_hour: 300,
      writes_per_day: 3000,
      gateway_writes_per_hour: 1500,
      tokens_per_minute: 30,
      failed_auth_per_minute: 10,
    });
    expect(loadAgentRateLimits({ B89_AGENT_GATEWAY_RATE_LIMITS: '  ' })).toBe(
      AGENT_RATE_LIMIT_DEFAULTS,
    );
  });

  it('cambia solo las claves indicadas', () => {
    expect(
      loadAgentRateLimits({
        B89_AGENT_GATEWAY_RATE_LIMITS: 'writes_per_hour=120, gateway_writes_per_hour = 600',
      }),
    ).toEqual({ ...AGENT_RATE_LIMIT_DEFAULTS, writes_per_hour: 120, gateway_writes_per_hour: 600 });
  });

  it.each([
    'writes_per_week=10',
    'writes_per_hour=0',
    'writes_per_hour=-5',
    'writes_per_hour=1.5',
    'writes_per_hour=abc',
    'writes_per_hour=',
    'writes_per_hour=10,writes_per_hour=20',
    'writes_per_hour=2000000',
    'WRITES_PER_HOUR=10',
    '{"writes_per_hour":10}',
    ',',
  ])('rechaza %j y detiene el arranque', (value) => {
    expect(() => loadAgentRateLimits({ B89_AGENT_GATEWAY_RATE_LIMITS: value })).toThrow(
      new AgentGatewayConfigError('B89_AGENT_GATEWAY_RATE_LIMITS'),
    );
  });

  it('la variable está en la lista de variables conocidas (si no, el API no arranca)', () => {
    expect(KNOWN_B89_VARIABLES.has('B89_AGENT_GATEWAY_RATE_LIMITS')).toBe(true);
    for (const name of AGENT_GATEWAY_VARIABLES) expect(KNOWN_B89_VARIABLES.has(name)).toBe(true);
  });
});

describe('Cupos · topes por cupo', () => {
  it('lecturas: 120 por minuto por agente, independiente entre agentes', async () => {
    const rate = limiter();
    for (let call = 0; call < 120; call += 1) expect((await rate.reads(GROK, nowMs)).ok).toBe(true);
    const denied = await rate.reads(GROK, nowMs);
    expect(denied).toMatchObject({
      ok: false,
      bucket: 'reads_per_minute',
      limit: 120,
      windowSeconds: 60,
      retryAfterSeconds: 30,
    });
    expect((await rate.reads(DUET, nowMs)).ok).toBe(true);
    expect((await rate.reads(GROK, nowMs + 30_000)).ok).toBe(true);
  });

  it('escrituras: ráfaga de 30 por minuto', async () => {
    const rate = limiter();
    for (let call = 0; call < 30; call += 1) expect((await rate.writes(GROK, nowMs)).ok).toBe(true);
    expect(await rate.writes(GROK, nowMs)).toMatchObject({
      ok: false,
      bucket: 'writes_per_minute',
      retryAfterSeconds: 30,
    });
  });

  it('escrituras: 300 por hora y 3000 por día por agente', async () => {
    const hourly = limiter({ writes_per_minute: 1_000 });
    for (let call = 0; call < 300; call += 1) await hourly.writes(GROK, nowMs);
    expect(await hourly.writes(GROK, nowMs)).toMatchObject({
      ok: false,
      bucket: 'writes_per_hour',
      windowSeconds: 3600,
    });
    const daily = limiter({
      writes_per_minute: 10_000,
      writes_per_hour: 10_000,
      gateway_writes_per_hour: 100_000,
    });
    for (let call = 0; call < 3_000; call += 1) await daily.writes(GROK, nowMs);
    expect(await daily.writes(GROK, nowMs)).toMatchObject({ ok: false, bucket: 'writes_per_day' });
  });

  it('techo global de escrituras: corta a todos los agentes juntos', async () => {
    const rate = limiter({ gateway_writes_per_hour: 5 });
    for (const subject of [GROK, GROK, DUET, DUET, DOT]) {
      expect((await rate.writes(subject, nowMs)).ok).toBe(true);
    }
    for (const subject of [GROK, DUET, DOT]) {
      expect(await rate.writes(subject, nowMs)).toMatchObject({
        ok: false,
        bucket: 'gateway_writes_per_hour',
      });
    }
  });

  it('todo o nada: una escritura negada no consume las demás ventanas', async () => {
    const rate = limiter({ gateway_writes_per_hour: 2, writes_per_minute: 5 });
    await rate.writes(GROK, nowMs);
    await rate.writes(DUET, nowMs);
    // El techo global niega; la ráfaga de Grok no debe haberse gastado.
    for (let call = 0; call < 10; call += 1) await rate.writes(GROK, nowMs);
    const peek = await rate.writes(GROK, nowMs + 3_600_000);
    expect(peek).toMatchObject({ ok: true });
    if (peek.ok) {
      expect(peek.states.find((state) => state.bucket === 'writes_per_minute')?.remaining).toBe(4);
    }
  });

  it('concurrencia: 100 escrituras simultáneas, exactamente 30 pasan', async () => {
    const rate = limiter();
    const results = await Promise.all(Array.from({ length: 100 }, () => rate.writes(GROK, nowMs)));
    expect(results.filter((result) => result.ok)).toHaveLength(30);
  });

  it('tokens: 30 por minuto por agente', async () => {
    const rate = limiter();
    for (let call = 0; call < 30; call += 1) expect((await rate.tokens(GROK, nowMs)).ok).toBe(true);
    expect(await rate.tokens(GROK, nowMs)).toMatchObject({
      ok: false,
      bucket: 'tokens_per_minute',
    });
  });

  it('intentos fallidos: 10 por minuto por IP; consultar no consume', async () => {
    const rate = limiter();
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect((await rate.failedAuth(AGENT_IP, nowMs)).ok).toBe(true);
      await rate.recordFailedAuth(AGENT_IP, nowMs);
    }
    expect(await rate.failedAuth(AGENT_IP, nowMs)).toMatchObject({
      ok: false,
      bucket: 'failed_auth_per_minute',
    });
    expect((await rate.failedAuth('198.51.100.8', nowMs)).ok).toBe(true);
  });

  it('registra agent.rate_limited sin secretos', async () => {
    const events: { event: string; detail: Record<string, unknown> }[] = [];
    const rate = new AgentRateLimiter({
      limits: { ...AGENT_RATE_LIMIT_DEFAULTS, writes_per_minute: 1 },
      log: (event, detail) => events.push({ event, detail }),
    });
    await rate.writes(GROK, nowMs);
    await rate.writes(GROK, nowMs);
    expect(events).toEqual([
      {
        event: 'agent.rate_limited',
        detail: {
          scope: `agent:${GROK}`,
          bucket: 'writes_per_minute',
          limit: 1,
          windowSeconds: 60,
          retryAfterSeconds: 30,
          degraded: false,
        },
      },
    ]);
  });
});

describe('Cupos · persistencia y procesos', () => {
  it('un limitador nuevo (reinicio o segundo proceso) ve los conteos del almacén durable', async () => {
    const durable = new MemoryRateCounterStore();
    const before = limiter({ writes_per_hour: 3, writes_per_minute: 100 }, durable);
    for (let call = 0; call < 3; call += 1)
      expect((await before.writes(GROK, nowMs)).ok).toBe(true);
    const afterRestart = limiter({ writes_per_hour: 3, writes_per_minute: 100 }, durable);
    expect(await afterRestart.writes(GROK, nowMs + 5 * 60_000)).toMatchObject({
      ok: false,
      bucket: 'writes_per_hour',
    });
    // Otro proceso a la vez: mismo almacén, mismo cupo.
    const otherProcess = limiter({ writes_per_hour: 3, writes_per_minute: 100 }, durable);
    expect((await otherProcess.writes(GROK, nowMs)).ok).toBe(false);
  });

  it('purga las ventanas vencidas de forma oportunista', async () => {
    const durable = new MemoryRateCounterStore();
    const rate = new AgentRateLimiter({ durable, log: silent, pruneEveryMs: 0 });
    await rate.reads(GROK, nowMs);
    expect(await durable.peek([charge(`agent:${GROK}:reads_per_minute`, nowMs)])).toEqual([1]);
    await rate.reads(DUET, nowMs + 2 * 60_000);
    await rate.reads(DUET, nowMs + 2 * 60_000);
    expect(await durable.peek([charge(`agent:${GROK}:reads_per_minute`, nowMs)])).toEqual([0]);
  });
});

function charge(key: string, at: number, limit = 120): RateCounterCharge {
  return { key, windowStart: new Date(Math.floor(at / 60_000) * 60_000), windowMs: 60_000, limit };
}

describe('Cupos · piloto autónomo y MCP comparten el cupo de escrituras', () => {
  const original = sharedAgentRateLimiter();
  afterEach(() => installAgentRateLimiter(original));

  it('el cupo del piloto (sharedAgentBudget) y el de la pasarela son el mismo', async () => {
    installAgentRateLimiter(limiter({ writes_per_minute: 3 }));
    const autopilot = sharedAgentBudget();
    expect((await autopilot.take(GROK, nowMs)).ok).toBe(true);
    expect((await autopilot.take(GROK, nowMs)).ok).toBe(true);
    // La pasarela se construye sin limitador explícito, como en soc.module.
    const gateway = new AgentGateway(
      loadAgentGatewayConfig({
        B89_AGENT_GATEWAY_ENABLED: 'true',
        B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
          clients: [
            { agent: 'grok@b89.io', secretHash: await hashDemoAdminPassword(SECRET, { logN: 15 }) },
          ],
        }),
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
      }),
      {} as never,
    );
    const mcp = new AgentActionBudget(gateway.limiter).metered(new RateMeter());
    expect((await mcp.take(GROK, nowMs)).ok).toBe(true);
    expect(await autopilot.take(GROK, nowMs)).toMatchObject({
      ok: false,
      bucket: 'writes_per_minute',
    });
    expect(await mcp.take(GROK, nowMs)).toMatchObject({ ok: false, bucket: 'writes_per_minute' });
  });

  it('el arranque instala el limitador y los cupos ya construidos lo usan', async () => {
    const budget = sharedAgentBudget();
    installAgentRateLimiter(limiter({ writes_per_minute: 1 }));
    expect((await budget.take(DOT, nowMs)).ok).toBe(true);
    expect((await budget.take(DOT, nowMs)).ok).toBe(false);
  });
});

/** Almacén durable que falla o tarda a voluntad. */
class FlakyStore implements RateCounterStore {
  public mode: 'ok' | 'error' | 'hang' = 'ok';
  private readonly inner = new MemoryRateCounterStore();

  private gate<T>(work: () => Promise<T>): Promise<T> {
    if (this.mode === 'error') return Promise.reject(new Error('ECONNREFUSED'));
    if (this.mode === 'hang') return new Promise<T>(() => undefined);
    return work();
  }

  public consume(charges: readonly RateCounterCharge[]): Promise<RateCounterResult> {
    return this.gate(() => this.inner.consume(charges));
  }

  public peek(charges: readonly RateCounterCharge[]): Promise<readonly number[]> {
    return this.gate(() => this.inner.peek(charges));
  }

  public add(entry: RateCounterCharge): Promise<number> {
    return this.gate(() => this.inner.add(entry));
  }

  public prune(now: Date): Promise<number> {
    return this.gate(() => this.inner.prune(now));
  }
}

describe('Cupos · modo degradado', () => {
  it('sin PostgreSQL las escrituras siguen limitadas en memoria (nunca sin límite)', async () => {
    const events: string[] = [];
    const store = new FlakyStore();
    store.mode = 'error';
    const rate = new AgentRateLimiter({
      limits: { ...AGENT_RATE_LIMIT_DEFAULTS, writes_per_minute: 2 },
      durable: store,
      log: (event) => events.push(event),
    });
    expect((await rate.writes(GROK, nowMs)).ok).toBe(true);
    expect(rate.degraded).toBe(true);
    expect((await rate.writes(GROK, nowMs)).ok).toBe(true);
    expect(await rate.writes(GROK, nowMs)).toMatchObject({
      ok: false,
      bucket: 'writes_per_minute',
      degraded: true,
    });
    // Un solo aviso de degradación, no uno por llamada.
    expect(events.filter((event) => event === 'agent.rate_limit.degraded')).toHaveLength(1);
    store.mode = 'ok';
    expect((await rate.writes(GROK, nowMs + 60_000)).ok).toBe(true);
    expect(rate.degraded).toBe(false);
    expect(events).toContain('agent.rate_limit.recovered');
  });

  it('una base que no responde no bloquea al agente: pasa a memoria tras el tiempo máximo', async () => {
    const store = new FlakyStore();
    store.mode = 'hang';
    const rate = new AgentRateLimiter({
      limits: { ...AGENT_RATE_LIMIT_DEFAULTS, reads_per_minute: 1 },
      durable: store,
      log: silent,
      durableTimeoutMs: 20,
    });
    expect((await rate.reads(GROK, nowMs)).ok).toBe(true);
    expect(await rate.reads(GROK, nowMs)).toMatchObject({ ok: false, degraded: true });
  });
});

// ── HTTP: 429, Retry-After y cabeceras RateLimit ───────────────────────────────────────────

interface FakeReply {
  statusCode: number;
  headers: Record<string, string>;
  body: unknown;
  status(code: number): FakeReply;
  header(name: string, value: string | readonly string[]): FakeReply;
  send(body?: unknown): FakeReply;
}

function reply(): FakeReply {
  const response: FakeReply = {
    statusCode: 200,
    headers: {},
    body: undefined,
    status(code) {
      response.statusCode = code;
      return response;
    },
    header(name, value) {
      response.headers[name.toLowerCase()] = String(value);
      return response;
    },
    send(body) {
      response.body = body;
      return response;
    },
  };
  return response;
}

describe('Cupos · respuestas HTTP de la pasarela', () => {
  let secretHash: string;
  beforeAll(async () => {
    secretHash = await hashDemoAdminPassword(SECRET, { logN: 15 });
  });

  function controller(limits: Partial<AgentRateLimits>) {
    const sessions = new InMemorySessionStore();
    const audit = new InMemoryAuditStore();
    const runtime = {
      tenantId: 't1',
      sessions,
      audit,
      networkPolicy: { allowedCidrs: ['10.0.0.0/8'], trustedProxyCidrs: [] },
      now: () => NOW,
      consoleBaseUrl: 'https://console.example',
      governedAssistant: false,
      assistant: {},
      internalServer: {
        inject: () => Promise.resolve({ statusCode: 503, body: '{}', headers: {} }),
      },
      async resolveActor(sessionId: string | undefined) {
        const session = sessionId ? await sessions.byId(sessionId) : undefined;
        if (!session) return { ok: false as const, reason: 'AUTH_REQUIRED' as const };
        return {
          ok: true as const,
          session,
          actor: {
            subjectId: session.subjectId,
            tenantId: session.tenantId,
            sessionId: session.id,
            capabilities: session.capabilities,
            roles: session.roles,
          },
        };
      },
    };
    const gateway = new AgentGateway(
      loadAgentGatewayConfig({
        B89_AGENT_GATEWAY_ENABLED: 'true',
        B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
          clients: [{ agent: 'grok@b89.io', secretHash }],
        }),
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
      }),
      runtime as never,
      limiter(limits),
    );
    return { gateway, controller: new AgentMcpController(runtime as never, gateway), audit };
  }

  const request = (headers: Record<string, string> = {}) => ({ ip: AGENT_IP, headers });
  const tokenBody = {
    grant_type: 'client_credentials',
    client_id: 'grok@b89.io',
    client_secret: SECRET,
  };

  it('token: cabeceras RateLimit y 429 + Retry-After + slow_down al agotar el cupo', async () => {
    const { controller: api, audit } = controller({ tokens_per_minute: 1 });
    const first = reply();
    await api.token(request() as never, tokenBody, first as never);
    expect(first.statusCode).toBe(200);
    expect(first.headers['ratelimit-policy']).toBe(
      '"tokens_per_minute";q=1;w=60, "failed_auth_per_minute";q=10;w=60',
    );
    expect(first.headers['ratelimit']).toBe('"tokens_per_minute";r=0;t=30');
    expect(first.headers['retry-after']).toBeUndefined();

    const second = reply();
    await api.token(request() as never, tokenBody, second as never);
    expect(second.statusCode).toBe(429);
    expect(second.headers['retry-after']).toBe('30');
    expect(second.body).toMatchObject({ error: 'slow_down', retry_after_seconds: 30 });
    expect(JSON.stringify(second.body)).not.toContain(SECRET);
    const events = await audit.range('t1', 0n, 50);
    expect(events.at(-1)).toMatchObject({
      action: 'agent.gateway.token',
      outcome: 'denied',
      metadata: { reason: 'RATE_LIMITED', bucket: 'tokens_per_minute', retryAfterSeconds: 30 },
    });
  });

  it('token: el origen que agota los intentos fallidos recibe 429 con Retry-After', async () => {
    const { controller: api } = controller({ failed_auth_per_minute: 2 });
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const bad = reply();
      await api.token(
        request() as never,
        { ...tokenBody, client_secret: `bad-${attempt}` },
        bad as never,
      );
      expect(bad.statusCode).toBe(401);
    }
    const blocked = reply();
    await api.token(request() as never, tokenBody, blocked as never);
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('30');
  });

  it('bearer: adivinar tokens agota el mismo cupo por IP', async () => {
    const { controller: api } = controller({ failed_auth_per_minute: 2 });
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const bad = reply();
      await api.mcp(
        request({ authorization: `Bearer ${'x'.repeat(30)}${attempt}` }) as never,
        {},
        bad as never,
      );
      expect(bad.statusCode).toBe(401);
    }
    const blocked = reply();
    await api.mcp(
      request({ authorization: `Bearer ${'y'.repeat(30)}` }) as never,
      {},
      blocked as never,
    );
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('30');
    expect(blocked.body).toMatchObject({ error: 'RATE_LIMITED', bucket: 'failed_auth_per_minute' });
  });

  it('MCP: cabeceras RateLimit en cada respuesta y 429 con el código RATE_LIMITED en el resultado', async () => {
    const { controller: api } = controller({ reads_per_minute: 1 });
    const tokenReply = reply();
    await api.token(request() as never, tokenBody, tokenReply as never);
    const accessToken = (tokenReply.body as { access_token: string }).access_token;
    const call = (id: number) => ({
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name: 'whoami', arguments: {} },
    });

    const list = reply();
    await api.mcp(
      request({ authorization: `Bearer ${accessToken}` }) as never,
      { jsonrpc: '2.0', id: 1, method: 'tools/list' },
      list as never,
    );
    expect(list.statusCode).toBe(200);
    expect(list.headers['ratelimit-policy']).toContain('"reads_per_minute";q=1;w=60');
    expect(list.headers['ratelimit-policy']).toContain('"gateway_writes_per_hour";q=1500;w=3600');

    const first = reply();
    await api.mcp(
      request({ authorization: `Bearer ${accessToken}` }) as never,
      call(2),
      first as never,
    );
    expect(first.statusCode).toBe(200);
    expect(first.headers['ratelimit']).toBe('"reads_per_minute";r=0;t=30');

    const second = reply();
    await api.mcp(
      request({ authorization: `Bearer ${accessToken}` }) as never,
      call(3),
      second as never,
    );
    expect(second.statusCode).toBe(429);
    expect(second.headers['retry-after']).toBe('30');
    const text = JSON.stringify(second.body);
    expect(text).toContain('RATE_LIMITED');
    expect(text).toContain('bucket=reads_per_minute');
    expect(text).toContain('retryAfterSeconds=30');
    expect(text).not.toContain(accessToken);
  });
});
