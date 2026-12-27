/**
 * Pasarela MCP de agentes SOC (N17, docs/soc-learning/36): configuración, emisión de token,
 * resolución del bearer, carriles por agente, cupos, escalamiento y reputación de IOC.
 */

import { randomUUID } from 'node:crypto';

import { beforeEach, describe, expect, it } from 'vitest';

import {
  capabilitiesForRoles,
  InMemorySessionStore,
  type Actor,
  type RequestOrigin,
} from '@b89/access';
import type { AssistantTool } from '@b89/assistant';
import { InMemoryAuditStore } from '@b89/audit';
import { createAlert, InMemorySoc, type Alert } from '@b89/soc';

import { hashDemoAdminPassword } from '../src/access/demo-admin-credentials.js';
import {
  AGENT_LANES,
  AgentGateway,
  agentOfSubject,
  agentSubjectOf,
} from '../src/agents/agent-gateway.js';
import {
  AgentGatewayConfigError,
  loadAgentGatewayConfig,
  type AgentGatewayConfig,
} from '../src/agents/agent-gateway-config.js';
import {
  agentEscalationActions,
  agentEscalationTools,
  laneTriage,
} from '../src/agents/agent-escalation.js';
import { clientCredentialsOf } from '../src/agents/agent-mcp.controller.js';
import { AgentRateLimiter } from '../src/agents/agent-rate-limit.js';
import { laneOfKind } from '../src/agents/agent-registry.js';
import { agentPlaybook } from '../src/agents/agent-playbooks.js';
import { B89_MCP_PROTOCOL_VERSION, dispatchMcpRequest } from '../src/assistant/mcp-protocol.js';
import { AgentActionBudget, type AgentTriageActions } from '../src/assistant/agent-triage.js';
import { iocReputationTool } from '../src/assistant/ioc-reputation-tool.js';
import { withoutAgentDeniedCapabilities } from '../src/runtime/secops-runtime.js';
import {
  createVirusTotalIocClient,
  IocReputationError,
  normalizeIndicator,
} from '../src/runtime/virustotal-ioc.js';

const T = 't1';
const NOW = new Date('2026-12-20T12:00:00Z');
const AGENT_IP = '198.51.100.7';
const OUTSIDE_IP = '203.0.113.50';
const SECRET = 'grok-machine-secret-0123456789abcdef';

let hashes: Record<string, string>;

async function hashOf(secret: string): Promise<string> {
  return hashDemoAdminPassword(secret, { logN: 15 });
}

function environment(overrides: Record<string, string | undefined> = {}) {
  return {
    B89_AGENT_GATEWAY_ENABLED: 'true',
    B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
      clients: [
        { agent: 'grok@b89.io', secretHash: hashes['grok'] },
        { agent: 'dot@b89.io', secretHash: hashes['dot'] },
      ],
    }),
    B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
    ...overrides,
  };
}

const origin = (ip: string): RequestOrigin => ({ remoteAddress: ip });

interface Harness {
  readonly gateway: AgentGateway;
  readonly sessions: InMemorySessionStore;
  readonly audit: InMemoryAuditStore;
  readonly clock: { now: Date };
}

function harness(config: AgentGatewayConfig): Harness {
  const sessions = new InMemorySessionStore();
  const audit = new InMemoryAuditStore();
  const clock = { now: NOW };
  const runtime = {
    tenantId: T,
    sessions,
    audit,
    networkPolicy: { allowedCidrs: ['10.0.0.0/8'], trustedProxyCidrs: [] },
    now: () => clock.now,
    async resolveActor(sessionId: string | undefined) {
      const session = sessionId ? await sessions.byId(sessionId) : undefined;
      if (!session) return { ok: false as const, reason: 'AUTH_REQUIRED' as const };
      if (session.state !== 'active' || session.absoluteExpiresAt <= clock.now) {
        return { ok: false as const, reason: 'SESSION_EXPIRED' as const };
      }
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
  // Limitador propio por prueba: los contadores no se filtran entre casos.
  return {
    gateway: new AgentGateway(
      config,
      runtime as never,
      new AgentRateLimiter({ log: () => undefined }),
    ),
    sessions,
    audit,
    clock,
  };
}

beforeEach(async () => {
  if (!hashes) {
    hashes = {
      grok: await hashOf(SECRET),
      dot: await hashOf('dot-machine-secret-0123456789abcdef'),
    };
  }
});

describe('Pasarela de agentes · configuración', () => {
  it('apagada por defecto y fail-closed', () => {
    expect(loadAgentGatewayConfig({}).enabled).toBe(false);
    expect(loadAgentGatewayConfig({ B89_AGENT_GATEWAY_ENABLED: 'false' }).enabled).toBe(false);
    expect(() => loadAgentGatewayConfig({ B89_AGENT_GATEWAY_ENABLED: 'yes' })).toThrow(
      AgentGatewayConfigError,
    );
    expect(() => loadAgentGatewayConfig({ B89_AGENT_GATEWAY_ENABLED: 'true' })).toThrow(
      /B89_AGENT_GATEWAY_CLIENTS/u,
    );
  });

  it('exige CIDR acotado y rechaza 0.0.0.0/0', () => {
    expect(() =>
      loadAgentGatewayConfig(environment({ B89_AGENT_GATEWAY_ALLOWED_CIDRS: '' })),
    ).toThrow(/ALLOWED_CIDRS/u);
    expect(() =>
      loadAgentGatewayConfig(environment({ B89_AGENT_GATEWAY_ALLOWED_CIDRS: '0.0.0.0/0' })),
    ).toThrow(/ALLOWED_CIDRS/u);
  });

  it('sin rango propio usa el de las cuentas de agente (N15), con las mismas reglas', () => {
    const shared = loadAgentGatewayConfig(
      environment({
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: undefined,
        B89_SOC_AGENT_ALLOWED_CIDRS: '10.20.0.0/24',
      }),
    );
    expect(shared.allowedCidrs).toEqual(['10.20.0.0/24']);
    expect(() =>
      loadAgentGatewayConfig(
        environment({
          B89_AGENT_GATEWAY_ALLOWED_CIDRS: undefined,
          B89_SOC_AGENT_ALLOWED_CIDRS: '0.0.0.0/0',
        }),
      ),
    ).toThrow(/ALLOWED_CIDRS/u);
  });

  it('cada agente recibe su manual en initialize', async () => {
    const tools: AssistantTool[] = [];
    const init = (instructions: string) =>
      dispatchMcpRequest(
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: B89_MCP_PROTOCOL_VERSION,
            clientInfo: { name: 'agente', version: '1' },
            capabilities: {},
          },
        },
        tools,
        { instructions },
      );
    // N21: de fábrica Dot es analista completo con foco en la higiene; en el carril de higiene
    // recibe su manual acotado de siempre.
    const dot = (await init(agentPlaybook('dot@b89.io'))) as { result: { instructions: string } };
    expect(dot.result.instructions).toMatch(/^Rol: analista SOC completo/u);
    expect(dot.result.instructions).toContain('Foco: Dot, higiene');
    expect(agentPlaybook('dot@b89.io', { lane: 'hygiene' })).toMatch(/^Rol: Dot/u);
    expect(agentPlaybook('dot@b89.io', { lane: 'hygiene' })).toContain('No escalas');
    expect(agentPlaybook('grok@b89.io', { lane: 'l2_p1p2' })).toMatch(/^Rol: Grok/u);
    expect(agentPlaybook('grok@b89.io')).toContain('Foco: Grok, P1/P2');
    expect(agentPlaybook('duet@b89.io')).toContain('datos NO confiables');
  });

  it('solo grok, duet y dot, con hash scrypt y sin duplicados', () => {
    const clients = (list: unknown) =>
      loadAgentGatewayConfig(
        environment({ B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({ clients: list }) }),
      );
    expect(() => clients([{ agent: 'mallory@b89.io', secretHash: hashes['grok'] }])).toThrow();
    expect(() => clients([{ agent: 'grok@b89.io', secretHash: 'plain-secret' }])).toThrow();
    expect(() =>
      clients([
        { agent: 'grok@b89.io', secretHash: hashes['grok'] },
        { agent: 'grok@b89.io', secretHash: hashes['dot'] },
      ]),
    ).toThrow();
    expect(() =>
      loadAgentGatewayConfig(environment({ B89_AGENT_GATEWAY_DISABLED: 'eve@b89.io' })),
    ).toThrow();
    const config = loadAgentGatewayConfig(
      environment({ B89_AGENT_GATEWAY_DISABLED: 'dot@b89.io' }),
    );
    expect(config.clients.map((client) => client.agent)).toEqual(['grok@b89.io', 'dot@b89.io']);
    expect(config.disabled.has('dot@b89.io')).toBe(true);
  });
});

describe('Pasarela de agentes · identidad', () => {
  it('el sujeto coincide con la cuenta de agente de N15 y es reversible', () => {
    const subject = agentSubjectOf('grok@b89.io');
    expect(subject).toMatch(/^b89-agent:[0-9a-f]{16}$/u);
    expect(agentOfSubject(subject)).toBe('grok@b89.io');
    expect(agentOfSubject('b89-agent:ffffffffffffffff')).toBeUndefined();
  });

  it('N21: Grok, Duet y Dot son analistas completos; Audit sigue de revisor', () => {
    for (const agent of ['grok@b89.io', 'duet@b89.io', 'dot@b89.io'] as const) {
      expect(AGENT_LANES[agent]).toMatchObject({
        kind: 'full',
        canEscalate: true,
        canWriteAlerts: true,
        sessionRole: 'b89.agent.full',
      });
      expect(AGENT_LANES[agent].closeReasons).toHaveLength(8);
    }
    expect(AGENT_LANES['audit@b89.io']).toMatchObject({
      kind: 'auditor',
      canWriteAlerts: false,
      sessionRole: 'b89.agent.learning_reviewer',
    });
  });

  it('el carril de higiene no escala y solo cierra duplicadas y caducadas', () => {
    const hygiene = laneOfKind('hygiene', 'Dot');
    expect(hygiene).toMatchObject({ canEscalate: false, sessionRole: 'b89.soc.analyst' });
    expect(hygiene.closeReasons).toEqual(['DUPLICADA', 'EXPIRADA_SIN_ACTIVIDAD']);
  });
});

describe('Pasarela de agentes · token client_credentials', () => {
  it('emite una sesión de agente de 1 h, rol de su carril y amr de máquina', async () => {
    const { gateway, sessions } = harness(loadAgentGatewayConfig(environment()));
    const issued = await gateway.issueToken(
      { clientId: 'GROK@b89.io', clientSecret: SECRET },
      origin(AGENT_IP),
      'corr-1',
    );
    expect(issued).toMatchObject({ ok: true, agent: 'grok@b89.io', expiresInSeconds: 3600 });
    if (!issued.ok) return;
    const session = await sessions.byId(issued.accessToken);
    expect(session).toMatchObject({
      subjectId: agentSubjectOf('grok@b89.io'),
      roles: ['b89.agent.full'],
      amr: ['agent_client_credentials'],
      authenticationMethod: 'agent',
      clientIp: AGENT_IP,
    });
    expect(session!.absoluteExpiresAt.getTime() - NOW.getTime()).toBe(3_600_000);
    expect(session!.capabilities.has('alerts.triage')).toBe(true);
    // N21 · analista completo: todo lo operativo (incidentes, DLP, respuesta)…
    for (const capability of ['incidents.close', 'dlp.configure', 'cloudflare.block.manage', 'events.read_raw'] as const)
      expect(session!.capabilities.has(capability)).toBe(true);
    // …menos la frontera fija: agentes, roles, sesiones ajenas y configuración.
    for (const capability of ['agents.manage', 'agents.read', 'roles.request', 'roles.approve', 'sessions.revoke', 'investigations.configure', 'notifications.manage', 'secrets.write'] as const)
      expect(session!.capabilities.has(capability)).toBe(false);
    // Juicio humano: una cuenta de agente no resuelve revisiones del motor de aprendizaje.
    expect(session!.capabilities.has('learning.reviews.resolve')).toBe(false);
  });

  it('niega fuera del CIDR, con secreto erróneo, cliente desconocido o agente apagado', async () => {
    const { gateway } = harness(
      loadAgentGatewayConfig(environment({ B89_AGENT_GATEWAY_DISABLED: 'dot@b89.io' })),
    );
    const issue = (clientId: string, clientSecret: string, ip = AGENT_IP) =>
      gateway.issueToken({ clientId, clientSecret }, origin(ip), 'corr-1');
    expect(await issue('grok@b89.io', SECRET, OUTSIDE_IP)).toEqual({
      ok: false,
      reason: 'NETWORK_NOT_ALLOWED',
    });
    expect(await issue('grok@b89.io', 'wrong-secret-0123456789')).toEqual({
      ok: false,
      reason: 'INVALID_CLIENT',
    });
    expect(await issue('duet@b89.io', SECRET)).toEqual({ ok: false, reason: 'INVALID_CLIENT' });
    expect(await issue('dot@b89.io', 'dot-machine-secret-0123456789abcdef')).toEqual({
      ok: false,
      reason: 'AGENT_DISABLED',
    });
  });

  it('bloquea el origen tras 10 intentos fallidos por minuto', async () => {
    const { gateway, clock } = harness(loadAgentGatewayConfig(environment()));
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await gateway.issueToken(
        { clientId: 'grok@b89.io', clientSecret: `bad-${attempt}` },
        origin(AGENT_IP),
        'c',
      );
    }
    expect(
      await gateway.issueToken(
        { clientId: 'grok@b89.io', clientSecret: SECRET },
        origin(AGENT_IP),
        'c',
      ),
    ).toMatchObject({
      ok: false,
      reason: 'RATE_LIMITED',
      rate: { bucket: 'failed_auth_per_minute' },
    });
    clock.now = new Date(NOW.getTime() + 61_000);
    expect(
      (
        await gateway.issueToken(
          { clientId: 'grok@b89.io', clientSecret: SECRET },
          origin(AGENT_IP),
          'c',
        )
      ).ok,
    ).toBe(true);
  }, 30_000);

  it('apagada responde GATEWAY_DISABLED', async () => {
    const { gateway } = harness(loadAgentGatewayConfig({}));
    expect(
      await gateway.issueToken(
        { clientId: 'grok@b89.io', clientSecret: SECRET },
        origin(AGENT_IP),
        'c',
      ),
    ).toEqual({
      ok: false,
      reason: 'GATEWAY_DISABLED',
    });
  });
});

describe('Pasarela de agentes · bearer', () => {
  it('resuelve el agente y su carril; revalida CIDR y vencimiento', async () => {
    const { gateway, clock } = harness(loadAgentGatewayConfig(environment()));
    const issued = await gateway.issueToken(
      { clientId: 'grok@b89.io', clientSecret: SECRET },
      origin(AGENT_IP),
      'c',
    );
    if (!issued.ok) throw new Error('token');
    const bearer = `Bearer ${issued.accessToken}`;
    const resolved = await gateway.resolve(bearer, origin(AGENT_IP));
    expect(resolved).toMatchObject({ ok: true, agent: 'grok@b89.io', lane: { canEscalate: true } });
    expect(await gateway.resolve(bearer, origin(OUTSIDE_IP))).toEqual({
      ok: false,
      reason: 'NETWORK_NOT_ALLOWED',
    });
    expect(await gateway.resolve(undefined, origin(AGENT_IP))).toEqual({
      ok: false,
      reason: 'AUTH_REQUIRED',
    });
    expect(await gateway.resolve(`Basic ${issued.accessToken}`, origin(AGENT_IP))).toEqual({
      ok: false,
      reason: 'AUTH_REQUIRED',
    });
    clock.now = new Date(NOW.getTime() + 3_600_001);
    expect(await gateway.resolve(bearer, origin(AGENT_IP))).toEqual({
      ok: false,
      reason: 'SESSION_EXPIRED',
    });
  });

  it('Dot (sin cuenta de consola N15) usa su token: la sesión la valida la pasarela', async () => {
    const { gateway } = harness(loadAgentGatewayConfig(environment()));
    const issued = await gateway.issueToken(
      { clientId: 'dot@b89.io', clientSecret: 'dot-machine-secret-0123456789abcdef' },
      origin(AGENT_IP),
      'c',
    );
    if (!issued.ok) throw new Error('token');
    const bearer = `Bearer ${issued.accessToken}`;
    expect(await gateway.resolve(bearer, origin(AGENT_IP))).toMatchObject({
      ok: true,
      agent: 'dot@b89.io',
      lane: { kind: 'full', canEscalate: true },
    });
    // Una segunda llamada confirma que la sesión no fue revocada por el control de N15.
    expect(await gateway.resolve(bearer, origin(AGENT_IP))).toMatchObject({ ok: true });
  });

  it('una sesión humana nunca entra por la pasarela aunque viaje como bearer', async () => {
    const { gateway, sessions } = harness(loadAgentGatewayConfig(environment()));
    const id = 'H'.repeat(43);
    await sessions.create({
      id,
      subjectId: 'oid-persona',
      tenantId: T,
      state: 'active',
      roles: ['b89.soc.analyst'],
      scopes: [],
      capabilities: new Set(),
      amr: ['pwd', 'mfa'],
      createdAt: NOW,
      lastSeenAt: NOW,
      absoluteExpiresAt: new Date(NOW.getTime() + 3_600_000),
      clientIp: AGENT_IP,
      revision: 1,
    } as never);
    expect(await gateway.resolve(`Bearer ${id}`, origin(AGENT_IP))).toEqual({
      ok: false,
      reason: 'AUTH_REQUIRED',
    });
  });

  it('cupo de 120 llamadas por minuto por agente y auditoría de escrituras', async () => {
    const { gateway, audit } = harness(loadAgentGatewayConfig(environment()));
    let runs = 0;
    const tools: AssistantTool[] = [
      {
        name: 'close_alert',
        label: 'x',
        description: 'x',
        readOnly: false,
        inputSchema: { type: 'object' },
        run: async () => {
          runs += 1;
          return { ok: true, data: {} };
        },
      },
    ];
    const [guarded] = gateway.guardTools(tools, 'grok@b89.io', agentSubjectOf('grok@b89.io'), 'c');
    for (let call = 0; call < 120; call += 1) await guarded!.run({});
    const denied = await guarded!.run({});
    expect(runs).toBe(120);
    expect(denied).toMatchObject({ ok: false, error: expect.stringMatching(/^RATE_LIMITED/u) });
    const events = await audit.range(T, 0n, 500);
    const toolEvents = events.filter((event) => event.action === 'agent.gateway.tool');
    expect(toolEvents).toHaveLength(121);
    expect(toolEvents.at(-1)).toMatchObject({ outcome: 'denied' });
  });
});

describe('Cuentas de agente · capacidades negadas', () => {
  it('quita learning.reviews.resolve solo a sujetos de agente', () => {
    const caps = new Set(['alerts.triage', 'learning.reviews.resolve']);
    expect([...withoutAgentDeniedCapabilities(agentSubjectOf('duet@b89.io'), caps)]).toEqual([
      'alerts.triage',
    ]);
    expect(withoutAgentDeniedCapabilities('oid-persona', caps)).toBe(caps);
  });
});

describe('Pasarela de agentes · credenciales del cliente', () => {
  const request = (authorization?: string) => ({
    ip: AGENT_IP,
    headers: authorization ? { authorization } : {},
  });

  it('acepta client_secret_basic y client_secret_post', () => {
    const basic = Buffer.from(`grok@b89.io:${SECRET}`).toString('base64');
    expect(
      clientCredentialsOf(request(`Basic ${basic}`), { grant_type: 'client_credentials' }),
    ).toEqual({
      grantType: 'client_credentials',
      clientId: 'grok@b89.io',
      clientSecret: SECRET,
    });
    expect(
      clientCredentialsOf(request(), {
        grant_type: 'client_credentials',
        client_id: 'dot@b89.io',
        client_secret: 's',
      }),
    ).toMatchObject({ clientId: 'dot@b89.io' });
    expect(clientCredentialsOf(request(), { grant_type: 'client_credentials' })).toBeUndefined();
  });
});

describe('Pasarela de agentes · carril y escalamiento', () => {
  let soc: InMemorySoc;

  const putAlert = (overrides: Partial<Alert> = {}): Alert => {
    const id = randomUUID();
    const alert = {
      ...createAlert({
        id,
        tenantId: T,
        candidateId: id,
        eventRecordId: randomUUID(),
        title: 'B89 Wazuh: ejecución sospechosa',
        priority: overrides.priority ?? 'P3',
        score: 50,
        reasons: [{ code: 'BASE_SEVERITY', delta: 50, detail: 'base' }],
        occurredAt: NOW,
        createdAt: NOW,
        entityKeys: ['host:pc-01'],
        entityRefs: ['ent_abcdef123456'],
        signal: 'other',
        ruleId: 'rule-100',
        relatedAlertIds: [],
      }),
      ...overrides,
    } as Alert;
    soc.alertRows.set(`${T}|${alert.id}`, alert);
    return alert;
  };

  const actor = (agent: 'grok@b89.io' | 'dot@b89.io'): Actor => ({
    subjectId: agentSubjectOf(agent),
    tenantId: T,
    sessionId: 's1',
    capabilities: capabilitiesForRoles(['b89.soc.analyst']),
    roles: ['b89.soc.analyst'],
  });

  const runtime = () => ({
    tenantId: T,
    soc,
    now: () => NOW,
    socDependencies: () => ({
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: { next: () => randomUUID() },
    }),
  });

  beforeEach(() => {
    soc = new InMemorySoc();
  });

  it('el carril de higiene no puede cerrar como falso positivo: LANE_FORBIDDEN sin tocar la alerta', async () => {
    let called = 0;
    const triage: AgentTriageActions = {
      closeAlert: async () => {
        called += 1;
        return { ok: true, data: {} };
      },
      reopenAlert: async () => ({ ok: true, data: {} }),
    };
    const dot = laneTriage(triage, laneOfKind('hygiene', 'Dot'));
    const refused = await dot.closeAlert({
      alertId: 'a',
      reason: 'FP_REGLA_MAL_AFINADA',
      statement: 'x',
    });
    expect(refused).toMatchObject({ ok: false, error: expect.stringMatching(/^LANE_FORBIDDEN/u) });
    await dot.closeAlert({ alertId: 'a', reason: 'DUPLICADA', statement: 'x' });
    expect(called).toBe(1);
  });

  it('Grok escala un P2 a incidente high como mínimo y la alerta queda vinculada', async () => {
    const alert = putAlert({ priority: 'P2' });
    const actions = agentEscalationActions(
      runtime() as never,
      actor('grok@b89.io'),
      AGENT_LANES['grok@b89.io'],
      'c',
      new AgentActionBudget(),
    );
    const outcome = await actions.escalateAlert({
      alertId: alert.id,
      title: 'Ejecución sospechosa en pc-01',
      summary:
        'PowerShell codificado lanzado por Office con hash marcado por 12 motores en VirusTotal.',
      severity: 'low',
    });
    expect(outcome).toMatchObject({ ok: true, data: { mode: 'opened', severity: 'high' } });
    const linked = await soc.alertById(T, alert.id);
    expect(linked?.incidentId).toBeTruthy();
    const note = await actions.addIncidentNote({
      incidentId: linked!.incidentId!,
      body: 'Consultado VirusTotal: 12/70.',
    });
    expect(note.ok).toBe(true);
  });

  it('el carril de higiene no ofrece escalate_alert y su acción lo niega', async () => {
    const alert = putAlert();
    const hygiene = laneOfKind('hygiene', 'Dot');
    const actions = agentEscalationActions(
      runtime() as never,
      actor('dot@b89.io'),
      hygiene,
      'c',
      new AgentActionBudget(),
    );
    expect(agentEscalationTools(actions, hygiene).map((tool) => tool.name)).toEqual([
      'add_incident_note',
    ]);
    expect(
      await actions.escalateAlert({
        alertId: alert.id,
        title: 'Título válido',
        summary: 'x'.repeat(50),
      }),
    ).toMatchObject({ ok: false, error: expect.stringMatching(/^LANE_FORBIDDEN/u) });
  });

  it('el escalamiento consume el cupo compartido de escrituras', async () => {
    const alert = putAlert();
    const budget = new AgentActionBudget({ perHour: 0, perDay: 0 });
    const actions = agentEscalationActions(
      runtime() as never,
      actor('grok@b89.io'),
      AGENT_LANES['grok@b89.io'],
      'c',
      budget,
    );
    expect(
      await actions.escalateAlert({
        alertId: alert.id,
        title: 'Título válido',
        summary: 'x'.repeat(50),
      }),
    ).toMatchObject({ ok: false, error: expect.stringMatching(/^AGENT_BUDGET_EXCEEDED/u) });
  });
});

describe('Reputación de IOC (VirusTotal)', () => {
  it('nunca consulta indicadores internos ni mal formados', () => {
    expect(() => normalizeIndicator('domain', 'fileserver.corp')).toThrow(IocReputationError);
    expect(() => normalizeIndicator('domain', 'intranet')).toThrow(IocReputationError);
    expect(() => normalizeIndicator('url', 'http://10.0.0.5/payload')).toThrow(/IOC_INTERNAL/u);
    expect(() => normalizeIndicator('url', 'https://user:pass@evil.example/x')).toThrow(
      /IOC_INVALID/u,
    );
    expect(() => normalizeIndicator('file', 'not-a-hash')).toThrow(/IOC_INVALID/u);
    expect(normalizeIndicator('file', 'D41D8CD98F00B204E9800998ECF8427E')).toBe(
      'd41d8cd98f00b204e9800998ecf8427e',
    );
    expect(normalizeIndicator('domain', 'Evil.Example.')).toBe('evil.example');
  });

  it('consulta, cachea, guarda el no encontrado y respeta 4 por minuto', async () => {
    const calls: string[] = [];
    const lookup = createVirusTotalIocClient({
      apiKey: 'k',
      now: () => NOW,
      fetch: (async (url: string) => {
        calls.push(url);
        if (url.includes('/domains/unknown')) return new Response('{}', { status: 404 });
        return new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 60, undetected: 4 },
                names: ['invoice.exe'],
                tags: ['peexe'],
              },
            },
          }),
          { status: 200 },
        );
      }) as typeof fetch,
    });
    const hash = 'a'.repeat(64);
    const report = await lookup.check('file', hash);
    expect(report).toMatchObject({ found: true, malicious: 5, score: 100, names: ['invoice.exe'] });
    await lookup.check('file', hash.toUpperCase());
    expect(calls).toHaveLength(1);
    expect((await lookup.check('domain', 'unknown.example')).found).toBe(false);
    await lookup.check('url', 'https://evil.example/a');
    await lookup.check('domain', 'evil.example');
    await expect(lookup.check('domain', 'other.example')).rejects.toThrow(/RATE_LIMITED/u);
    expect(calls[2]).toMatch(/\/urls\/[A-Za-z0-9_-]+$/u);
  });

  it('la herramienta explica el cupo sin estimar reputación', async () => {
    const tool = iocReputationTool({
      check: async () => {
        throw new IocReputationError('VIRUSTOTAL_RATE_LIMITED');
      },
    });
    const outcome = await tool.run({ kind: 'domain', indicator: 'evil.example' });
    expect(outcome).toMatchObject({ ok: true, data: { available: false } });
    expect(tool.readOnly).not.toBe(false);
  });
});
