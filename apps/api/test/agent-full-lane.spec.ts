/**
 * N21 · carril «Analista completo» (`full`) y revisor de solo aprendizaje (`auditor`).
 *
 * - `full`: todo lo operativo del SOC (cualquier motivo en P1–P4, incidentes, DLP, respuesta,
 *   aprendizaje) menos la frontera fija: administrar agentes, roles, sesiones ajenas y config.
 * - `auditor`: el MCP solo expone `whoami` y las herramientas de aprendizaje; la sesión, solo
 *   `learning.read`.
 * - Los roles de agente no existen para personas (deny por defecto).
 */

import { randomUUID } from 'node:crypto';

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  AGENT_EXCLUDED_CAPABILITIES,
  CAPABILITIES,
  effectiveCapabilities,
  InMemorySessionStore,
  type Actor,
} from '@b89/access';
import { InMemoryAuditStore } from '@b89/audit';
import { createAlert, InMemorySoc, type Alert } from '@b89/soc';

import { hashDemoAdminPassword } from '../src/access/demo-admin-credentials.js';
import { agentEscalationActions, laneTriage } from '../src/agents/agent-escalation.js';
import { AgentGateway, agentSubjectOf } from '../src/agents/agent-gateway.js';
import { loadAgentGatewayConfig } from '../src/agents/agent-gateway-config.js';
import { LEARNING_REVIEWER_TOOLS } from '../src/agents/agent-lanes.js';
import { AgentMcpController } from '../src/agents/agent-mcp.controller.js';
import { AGENT_RATE_LIMIT_DEFAULTS, AgentRateLimiter } from '../src/agents/agent-rate-limit.js';
import { AgentRegistry, InMemoryAgentAccountStore, laneOfKind } from '../src/agents/agent-registry.js';
import { AgentActionBudget, type AgentTriageActions } from '../src/assistant/agent-triage.js';
import { rolesFromIdToken } from '../src/runtime/role-grants.js';
import { buildApi } from '../src/bootstrap.js';
import { sessionCapabilities } from '../src/runtime/secops-runtime.js';

const T = 't1';
const NOW = new Date('2026-12-21T12:00:00Z');
const AGENT_IP = '198.51.100.7';
const GROK = agentSubjectOf('grok@b89.io');
const AUDIT = agentSubjectOf('audit@b89.io');

describe('N21 · capacidades de la sesión de agente', () => {
  it('analista completo: todo lo operativo, nada de la frontera fija', () => {
    const full = sessionCapabilities(GROK, ['b89.agent.full']);
    for (const capability of [
      'alerts.triage',
      'incidents.write',
      'incidents.close',
      'incidents.tasks.write',
      'investigations.run',
      'dlp.configure',
      'cloudflare.block.manage',
      'allowlist.manage',
      'learning.patterns.approve',
      'events.read_raw',
      'audit.read',
    ] as const) {
      expect(full.has(capability), capability).toBe(true);
    }
    for (const capability of AGENT_EXCLUDED_CAPABILITIES) {
      expect(full.has(capability), capability).toBe(false);
    }
    // N16 se mantiene: un agente no resuelve revisiones del motor (no entrena al motor).
    expect(full.has('learning.reviews.resolve')).toBe(false);
  });

  it('la lista del analista completo es exactamente el catálogo menos la frontera (decisión explícita)', () => {
    const full = sessionCapabilities(GROK, ['b89.agent.full']);
    const expected = CAPABILITIES.filter(
      (capability) =>
        !AGENT_EXCLUDED_CAPABILITIES.includes(capability) &&
        capability !== 'learning.reviews.resolve',
    );
    // Una capability nueva en el catálogo rompe esta prueba: hay que decidir si un agente la tiene.
    expect([...full].sort()).toEqual([...expected].sort());
  });

  it('revisor: solo lectura de aprendizaje', () => {
    expect([...sessionCapabilities(AUDIT, ['b89.agent.learning_reviewer'])]).toEqual([
      'learning.read',
    ]);
  });

  it('una persona con un rol de agente no gana nada (Entra, bindings o grants)', () => {
    expect(rolesFromIdToken(['b89.agent.full', 'b89.soc.analyst'])).toEqual(['b89.soc.analyst']);
    expect(sessionCapabilities('oid-persona', ['b89.agent.full']).size).toBe(0);
    expect(effectiveCapabilities(['b89.agent.learning_reviewer'], ['soc.read', 'soc.write']).size).toBe(0);
  });

  it('los carriles acotados conservan el rol analista de N15', () => {
    expect(laneOfKind('l2_p1p2', 'Grok').sessionRole).toBe('b89.soc.analyst');
    expect(laneOfKind('full', 'Grok').sessionRole).toBe('b89.agent.full');
    expect(laneOfKind('auditor', 'Audit').sessionRole).toBe('b89.agent.learning_reviewer');
  });
});

describe('N21 · el analista completo trabaja la cola entera', () => {
  let soc: InMemorySoc;
  beforeEach(() => {
    soc = new InMemorySoc();
  });

  const putAlert = (priority: Alert['priority']): Alert => {
    const id = randomUUID();
    const alert = createAlert({
      id,
      tenantId: T,
      candidateId: id,
      eventRecordId: randomUUID(),
      title: 'B89 Wazuh: ejecución sospechosa',
      priority,
      score: 90,
      reasons: [{ code: 'BASE_SEVERITY', delta: 90, detail: 'base' }],
      occurredAt: NOW,
      createdAt: NOW,
      entityKeys: ['host:pc-01'],
      entityRefs: ['ent_abcdef123456'],
      signal: 'other',
      ruleId: 'rule-100',
      relatedAlertIds: [],
    });
    soc.alertRows.set(`${T}|${alert.id}`, alert);
    return alert;
  };

  const fullActor = (): Actor => ({
    subjectId: GROK,
    tenantId: T,
    sessionId: 's1',
    roles: ['b89.agent.full'],
    capabilities: sessionCapabilities(GROK, ['b89.agent.full']),
  });

  it('cierra un P1 con cualquier motivo del catálogo (el carril no lo frena)', async () => {
    const seen: string[] = [];
    const triage: AgentTriageActions = {
      closeAlert: async (input) => {
        seen.push(input.reason);
        return { ok: true, data: {} };
      },
      reopenAlert: async () => ({ ok: true, data: {} }),
    };
    const full = laneTriage(triage, laneOfKind('full', 'Grok'));
    for (const reason of [
      'FP_ACTIVIDAD_LEGITIMA_CONOCIDA',
      'FP_REGLA_MAL_AFINADA',
      'FP_DATOS_ERRONEOS',
      'DUPLICADA',
      'EXPIRADA_SIN_ACTIVIDAD',
    ] as const) {
      expect(await full.closeAlert({ alertId: 'p1', reason, statement: 'x' })).toMatchObject({
        ok: true,
      });
    }
    expect(seen).toHaveLength(5);
  });

  it('escala un P1 y abre el incidente crítico', async () => {
    const alert = putAlert('P1');
    const actions = agentEscalationActions(
      {
        tenantId: T,
        soc,
        now: () => NOW,
        socDependencies: () => ({
          unitOfWork: soc,
          clock: { now: () => NOW },
          ids: { next: () => randomUUID() },
        }),
      } as never,
      fullActor(),
      laneOfKind('full', 'Dot'),
      'c',
      new AgentActionBudget(),
    );
    const outcome = await actions.escalateAlert({
      alertId: alert.id,
      title: 'Ejecución sospechosa en pc-01',
      summary: 'PowerShell codificado lanzado por Office con hash marcado por 12 motores.',
    });
    expect(outcome).toMatchObject({ ok: true, data: { mode: 'opened', severity: 'critical' } });
    expect((await soc.alertById(T, alert.id))?.incidentId).toBeTruthy();
  });
});

describe('N21 · MCP por carril', () => {
  const SECRETS = {
    grok: 'grok-machine-secret-0123456789abcdef',
    audit: 'audit-machine-secret-0123456789abcdef',
    consulta: 'consulta-machine-secret-0123456789abcdef',
  };
  let hashes: Record<string, string>;
  beforeAll(async () => {
    hashes = {
      grok: await hashDemoAdminPassword(SECRETS.grok, { logN: 15 }),
      audit: await hashDemoAdminPassword(SECRETS.audit, { logN: 15 }),
      consulta: await hashDemoAdminPassword(SECRETS.consulta, { logN: 15 }),
    };
  });

  function controller() {
    const sessions = new InMemorySessionStore();
    const runtime = {
      tenantId: T,
      sessions,
      audit: new InMemoryAuditStore(),
      networkPolicy: { allowedCidrs: ['10.0.0.0/8'], trustedProxyCidrs: [] },
      now: () => NOW,
      consoleBaseUrl: 'https://console.example',
      governedAssistant: false,
      assistant: {},
      soc: new InMemorySoc(),
      learningEnabled: true,
      learningAgentAnalysts: true,
      learningApprovers: [],
      learningAgentApprovers: [AUDIT, GROK],
      learningAgentGuards: () => ({ killSwitch: false, protectedRules: [] }),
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
    const config = loadAgentGatewayConfig({
      B89_AGENT_GATEWAY_ENABLED: 'true',
      B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
        clients: [
          { agent: 'grok@b89.io', secretHash: hashes['grok'] },
          { agent: 'audit@b89.io', secretHash: hashes['audit'] },
        ],
      }),
      B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
    });
    // Un agente del registro en carril «Lectura» (importado de `managed_soc_agents`, nivel Lectura).
    const store = new InMemoryAgentAccountStore();
    void store.insert({
      agentId: 'consulta@b89.io',
      displayName: 'Consulta',
      lane: 'lectura',
      enabled: true,
      source: 'console',
      secretHash: hashes['consulta']!,
      previousSecretHash: null,
      previousSecretValidUntil: null,
      secretCreatedAt: NOW,
      secretRotatedAt: NOW,
      secretName: null,
      secretArn: null,
      rotationDays: null,
      lastUsedAt: null,
      createdBy: 'migration:managed_soc_agents',
      createdAt: NOW,
      updatedAt: NOW,
      deletedAt: null,
      revision: 0,
    });
    (runtime as Record<string, unknown>)['agentRegistry'] = new AgentRegistry({ config, store, now: () => NOW });
    const gateway = new AgentGateway(
      loadAgentGatewayConfig({
        B89_AGENT_GATEWAY_ENABLED: 'true',
        B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
          clients: [
            { agent: 'grok@b89.io', secretHash: hashes['grok'] },
            { agent: 'audit@b89.io', secretHash: hashes['audit'] },
          ],
        }),
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
      }),
      runtime as never,
      new AgentRateLimiter({ limits: AGENT_RATE_LIMIT_DEFAULTS, log: () => undefined }),
    );
    return {
      api: new AgentMcpController(runtime as never, gateway),
      sessions,
      registry: (runtime as Record<string, unknown>)['agentRegistry'] as AgentRegistry,
    };
  }

  function reply() {
    const response = {
      statusCode: 200,
      headers: {} as Record<string, string>,
      body: undefined as unknown,
      status(code: number) {
        response.statusCode = code;
        return response;
      },
      header(name: string, value: unknown) {
        response.headers[name.toLowerCase()] = String(value);
        return response;
      },
      send(body: unknown) {
        response.body = body;
        return response;
      },
    };
    return response;
  }

  async function toolsOf(agent: 'grok' | 'audit' | 'consulta') {
    const { api, sessions, registry } = controller();
    await registry.refresh();
    const request = (headers: Record<string, string> = {}) => ({ ip: AGENT_IP, headers });
    const token = reply();
    await api.token(
      request() as never,
      {
        grant_type: 'client_credentials',
        client_id: `${agent}@b89.io`,
        client_secret: SECRETS[agent],
      },
      token as never,
    );
    const accessToken = (token.body as { access_token: string }).access_token;
    const session = await sessions.byId(accessToken);
    const call = async (body: unknown) => {
      const out = reply();
      await api.mcp(
        request({ authorization: `Bearer ${accessToken}` }) as never,
        body,
        out as never,
      );
      return (typeof out.body === "string" ? JSON.parse(out.body) : out.body) as Record<string, unknown>;
    };
    const listed = (await call({ jsonrpc: '2.0', id: 1, method: 'tools/list' })) as {
      result: { tools: { name: string }[] };
    };
    return { names: listed.result.tools.map((tool) => tool.name), session, call };
  }

  it('Audit solo ve whoami y las herramientas de aprendizaje; nada de la cola', async () => {
    const { names, session, call } = await toolsOf('audit');
    expect(session?.roles).toEqual(['b89.agent.learning_reviewer']);
    expect([...(session?.capabilities ?? [])]).toEqual(['learning.read']);
    expect(names.length).toBeGreaterThan(1);
    for (const name of names) expect(LEARNING_REVIEWER_TOOLS).toContain(name);
    expect(names).toEqual(
      expect.arrayContaining(['whoami', 'list_learning_patterns', 'approve_learning_pattern']),
    );
    for (const name of ['find_alerts', 'get_alert_context', 'search_events', 'close_alert', 'escalate_alert', 'add_incident_note', 'list_incidents', 'dlp_policy']) {
      expect(names).not.toContain(name);
    }
    const refused = await call({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'find_alerts', arguments: {} },
    });
    expect(JSON.stringify(refused)).not.toContain('"isError":false');
    expect(JSON.stringify(refused)).toMatch(/find_alerts|Unknown|desconocid|no existe|not found/iu);
  });

  it('«Lectura» (nivel Lectura del registro anterior): solo herramientas de lectura y sus skills', async () => {
    const { names, session, call } = await toolsOf('consulta');
    expect(session?.roles).toEqual(['b89.agent.read']);
    expect([...(session?.capabilities ?? [])].every((capability) => capability.endsWith('.read'))).toBe(true);
    expect(names).toEqual(expect.arrayContaining(['whoami', 'find_alerts', 'list_investigation_skills']));
    for (const name of ['close_alert', 'escalate_alert', 'add_incident_note', 'start_investigation', 'generate_report'])
      expect(names).not.toContain(name);
    const skill = await call({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'get_investigation_skill', arguments: { id: 'alcance-del-incidente' } },
    });
    expect(JSON.stringify(skill)).toContain('Skill no disponible');
  });

  it('Grok (analista completo) ve la cola, sus lecturas y el aprendizaje', async () => {
    const { names, session } = await toolsOf('grok');
    expect(session?.roles).toEqual(['b89.agent.full']);
    expect(session?.capabilities.has('agents.manage')).toBe(false);
    expect(names).toEqual(
      expect.arrayContaining(['whoami', 'find_alerts', 'list_incidents', 'list_learning_patterns', 'list_investigation_skills', 'get_investigation_skill']),
    );
    expect(names.length).toBeGreaterThan(LEARNING_REVIEWER_TOOLS.length);
  });
});

describe('N21 · sesión real del runtime con el rol del carril', () => {
  it('el token de Grok (b89.agent.full) y el de Audit (revisor) pasan la validación del runtime', async () => {
    const secret = 'grok-machine-secret-0123456789abcdef';
    const auditSecret = 'audit-machine-secret-0123456789abcdef';
    const built = await buildApi(
      {
        B89_PROFILE: 'test',
        B89_AGENT_GATEWAY_ENABLED: 'true',
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
        B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({
          clients: [
            { agent: 'grok@b89.io', secretHash: await hashDemoAdminPassword(secret, { logN: 15 }) },
            { agent: 'audit@b89.io', secretHash: await hashDemoAdminPassword(auditSecret, { logN: 15 }) },
          ],
        }),
      },
      () => {},
    );
    await built.application.init();
    const server = built.application.getHttpAdapter().getInstance();
    await server.ready();
    try {
      for (const [clientId, clientSecret, role] of [
        ['grok@b89.io', secret, 'b89.agent.full'],
        ['audit@b89.io', auditSecret, 'b89.agent.learning_reviewer'],
      ] as const) {
        const token = await server.inject({
          method: 'POST',
          url: '/api/agents/oauth/token',
          remoteAddress: AGENT_IP,
          headers: { 'content-type': 'application/json' },
          payload: { grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret },
        });
        expect(token.statusCode, clientId).toBe(200);
        const accessToken = (token.json() as { access_token: string }).access_token;
        const resolved = await built.runtime.resolveActor(accessToken, { remoteAddress: AGENT_IP });
        expect(resolved.ok, clientId).toBe(true);
        if (!resolved.ok) continue;
        expect(resolved.actor.roles).toEqual([role]);
        expect(resolved.actor.capabilities.has('agents.manage')).toBe(false);
        expect(resolved.actor.capabilities.has('alerts.triage')).toBe(role === 'b89.agent.full');
      }
    } finally {
      await built.application.close();
    }
  });
});
