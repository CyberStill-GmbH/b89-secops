/**
 * Decisión N20 — Grok y Duet firman patrones de aprendizaje por la pasarela MCP y el piloto; Dot
 * solo los lee. Guardas: nunca suprimir, alto impacto, TP_REAL (también en vivo), kill switch,
 * separación de funciones, cupo de escrituras compartido (N19).
 */

import { randomUUID } from 'node:crypto';

import { beforeEach, describe, expect, it } from 'vitest';

import { capabilitiesForRoles, type Actor } from '@b89/access';
import { InMemoryAuditStore } from '@b89/audit';
import {
  createAlert,
  InMemorySoc,
  LEARNING_SERVICE_ACTOR,
  type Alert,
  type LearningPattern,
} from '@b89/soc';

import { AgentAutopilot } from '../src/agents/agent-autopilot.js';
import { AGENT_LANES, agentSubjectOf } from '../src/agents/agent-gateway.js';
import type { GatewayAgent } from '../src/agents/agent-gateway-config.js';
import {
  agentLearningActions,
  agentLearningTools,
  type AgentLearningRuntime,
} from '../src/agents/agent-learning.js';
import { agentPlaybook } from '../src/agents/agent-playbooks.js';
import { AgentActionBudget } from '../src/assistant/agent-triage.js';

const T = 't1';
const NOW = new Date('2026-12-21T12:00:00Z');
const DAY = 86_400_000;
const FP = `fp1_${'c'.repeat(64)}`;
const RULE = 'linux-process:100200';
const GROK = agentSubjectOf('grok@b89.io');
const DUET = agentSubjectOf('duet@b89.io');
const DOT = agentSubjectOf('dot@b89.io');
const AUDIT = agentSubjectOf('audit@b89.io');
const COMMENT = 'Mismo job de respaldo nocturno en 3 días, sin TP ni IOC malos.';

let soc: InMemorySoc;
let audit: InMemoryAuditStore;
let settings: {
  learningEnabled: boolean;
  learningAgentAnalysts: boolean;
  learningAgentApprovers: string[];
  killSwitch: boolean;
  protectedRules: Set<string>;
};

function runtime(): AgentLearningRuntime & Record<string, unknown> {
  return {
    tenantId: T,
    soc,
    audit,
    governedAssistant: false,
    now: () => NOW,
    socDependencies: () => ({
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: { next: () => randomUUID() },
    }),
    get learningEnabled() {
      return settings.learningEnabled;
    },
    get learningAgentAnalysts() {
      return settings.learningAgentAnalysts;
    },
    learningApprovers: [],
    get learningAgentApprovers() {
      return settings.learningAgentApprovers;
    },
    learningAgentGuards: () => ({
      killSwitch: settings.killSwitch,
      protectedRules: settings.protectedRules,
    }),
  } as never;
}

function actor(agent: GatewayAgent): Actor {
  return {
    subjectId: agentSubjectOf(agent),
    tenantId: T,
    sessionId: `s-${agent}`,
    roles: ['b89.soc.analyst'],
    capabilities: capabilitiesForRoles(['b89.soc.analyst']),
  };
}

function putPattern(overrides: Partial<LearningPattern> = {}): LearningPattern {
  const value: LearningPattern = {
    id: randomUUID(),
    tenantId: T,
    ruleKey: RULE,
    fingerprint: FP,
    normalizerVersion: '2',
    level: 'fine',
    maxAction: 'auto_close',
    closureReason: 'FP_REGLA_MAL_AFINADA',
    status: 'candidate',
    proposedBy: LEARNING_SERVICE_ACTOR,
    ownerId: null,
    originAlertIds: ['a1', 'a2'],
    originClosers: ['ana', 'beto', 'caro'],
    confirmations: 6,
    distinctAlerts: 6,
    distinctDays: 3,
    distinctAnalysts: 3,
    truePositiveSeen: 0,
    priorityCeiling: 'P4',
    readinessBlockers: [],
    createdAt: NOW,
    updatedAt: NOW,
    activatedAt: null,
    expiresAt: null,
    renewalCount: 0,
    revision: 1,
    ...overrides,
  };
  soc.patternRows.set(`${T}|${value.id}`, value);
  return value;
}

/** TP_REAL vigente en la huella (cualquier origen). */
function seedTruePositive(): void {
  const id = randomUUID();
  const alert: Alert = {
    ...createAlert({
      id,
      tenantId: T,
      candidateId: id,
      eventRecordId: randomUUID(),
      title: 'real',
      priority: 'P4',
      score: 20,
      reasons: [],
      occurredAt: NOW,
      createdAt: NOW,
    }),
    status: 'closed',
    closureReason: 'TP_REAL',
    closureOrigin: 'human',
  };
  soc.alertRows.set(`${T}|${id}`, alert);
  soc.fingerprintRows.set(`${T}|${id}`, {
    alertId: id,
    tenantId: T,
    fingerprint: FP,
    level: 'fine',
    version: '1',
    normalizerVersion: '2',
    ruleKey: RULE,
    components: {},
    computedAt: NOW,
  });
  soc.closureRows.push({
    id: randomUUID(),
    tenantId: T,
    alertId: id,
    kind: 'close',
    verdict: 'true_positive',
    closureReason: 'TP_REAL',
    origin: 'human',
    actorId: 'ana',
    justification: null,
    evidenceRefs: [{ kind: 'ticket', ref: 'INC-1' }],
    decisionGroupId: null,
    correlationId: 'c',
    at: new Date(NOW.getTime() - DAY),
  });
}

function actionsFor(agent: GatewayAgent, budget = new AgentActionBudget()) {
  return agentLearningActions(runtime(), actor(agent), AGENT_LANES[agent], 'corr', budget);
}

const errorOf = (outcome: { ok: boolean; error?: string }) =>
  /^([A-Z_]+):/u.exec(outcome.error ?? '')?.[1];

beforeEach(() => {
  soc = new InMemorySoc();
  audit = new InMemoryAuditStore();
  settings = {
    learningEnabled: true,
    learningAgentAnalysts: true,
    learningAgentApprovers: [GROK, DUET, DOT, AUDIT],
    killSwitch: false,
    protectedRules: new Set(),
  };
});

describe('N20 · herramientas MCP de aprendizaje por carril', () => {
  it('sin aprendizaje o sin N20 no hay herramientas', () => {
    settings.learningAgentAnalysts = false;
    expect(actionsFor('grok@b89.io')).toBeUndefined();
    settings.learningAgentAnalysts = true;
    settings.learningEnabled = false;
    expect(actionsFor('grok@b89.io')).toBeUndefined();
  });

  it('los cuatro agentes designados leen y firman patrones y habilitaciones', () => {
    const names = (agent: GatewayAgent) =>
      agentLearningTools(actionsFor(agent)!).map((tool) => tool.name);
    const full = [
      'list_learning_patterns',
      'approve_learning_pattern',
      'reject_learning_pattern',
      'revoke_learning_pattern',
      'list_rule_enablements',
      'request_rule_enablement',
      'approve_rule_enablement',
      'revoke_rule_enablement',
    ];
    for (const agent of ['grok@b89.io', 'duet@b89.io', 'dot@b89.io', 'audit@b89.io'] as const) {
      expect(names(agent)).toEqual(full);
    }
    settings.learningAgentApprovers = [GROK];
    expect(names('dot@b89.io')).toEqual(['list_learning_patterns', 'list_rule_enablements']);
  });

  it('el revisor Audit no escribe en la cola: sin cierres, reaperturas, escaladas ni notas', () => {
    expect(AGENT_LANES['audit@b89.io']).toMatchObject({
      closeReasons: [],
      canEscalate: false,
      canWriteAlerts: false,
      canApproveLearning: true,
    });
    for (const agent of ['grok@b89.io', 'duet@b89.io', 'dot@b89.io'] as const) {
      expect(AGENT_LANES[agent].canWriteAlerts).toBe(true);
    }
    expect(agentPlaybook('audit@b89.io')).toMatch(/^Rol: Audit/u);
  });

  it('un agente fuera de B89_LEARNING_AGENT_APPROVERS solo lee', () => {
    settings.learningAgentApprovers = [DUET];
    expect(actionsFor('grok@b89.io')!.canSign).toBe(false);
    expect(actionsFor('duet@b89.io')!.canSign).toBe(true);
  });

  it('un agente fuera de la lista designada no firma aunque se le pida por la acción', async () => {
    settings.learningAgentApprovers = [GROK, DUET];
    const pattern = putPattern();
    const outcome = await actionsFor('dot@b89.io')!.approve({
      patternId: pattern.id,
      expectedRevision: 1,
      comment: COMMENT,
    });
    expect(errorOf(outcome)).toBe('LANE_FORBIDDEN');
    expect(soc.approvalRows).toEqual([]);
  });

  it('N20 revisor: 4 confirmaciones bastan; 3 no', async () => {
    const ok = putPattern({ confirmations: 4, fingerprint: 'fp-4' });
    const short = putPattern({ confirmations: 3, fingerprint: 'fp-3' });
    const sign = async (pattern: LearningPattern) =>
      actionsFor('audit@b89.io')!.approve({
        patternId: pattern.id,
        expectedRevision: 1,
        comment: COMMENT,
      });
    expect(await sign(ok)).toMatchObject({ ok: true });
    expect(errorOf(await sign(short))).toBe('POLICY_NOT_MET');
  });

  it('la lectura muestra por qué no puede firmar', async () => {
    putPattern({ originClosers: ['ana', GROK] });
    const outcome = await actionsFor('grok@b89.io')!.list({ status: 'candidate' });
    expect(outcome).toMatchObject({
      ok: true,
      data: {
        canSign: true,
        items: [{ youClosedOriginAlerts: true, youCannotSign: 'APPROVER_CLOSED_ORIGIN_ALERTS' }],
      },
    });
  });

  it('el manual de firmas solo llega a quien firma', () => {
    expect(agentPlaybook('grok@b89.io', { learning: true })).toContain('approve_learning_pattern');
    expect(agentPlaybook('grok@b89.io')).not.toContain('approve_learning_pattern');
    expect(agentPlaybook('dot@b89.io')).not.toContain('approve_learning_pattern');
  });
});

describe('N20 · firmas de agentes', () => {
  it('Duet firma la primera, Grok la segunda: aprobado y auditado', async () => {
    const pattern = putPattern();
    const first = await actionsFor('duet@b89.io')!.approve({
      patternId: pattern.id,
      expectedRevision: 1,
      comment: COMMENT,
    });
    expect(first).toMatchObject({ ok: true, data: { status: 'pending_second_approval' } });
    const again = await actionsFor('duet@b89.io')!.approve({
      patternId: pattern.id,
      expectedRevision: 2,
      comment: COMMENT,
    });
    expect(errorOf(again)).toBe('SAME_APPROVER_TWICE');
    const second = await actionsFor('grok@b89.io')!.approve({
      patternId: pattern.id,
      expectedRevision: 2,
      comment: COMMENT,
    });
    expect(second).toMatchObject({ ok: true, data: { status: 'approved' } });
    expect(soc.approvalRows.map((row) => [row.stage, row.approverId])).toEqual([
      ['first', DUET],
      ['second', GROK],
    ]);
    expect(soc.approvalRows[0]!.comment).toMatch(/^\[Duet \(agente B89\)\]/u);
  });

  it('separación de funciones: quien cerró alertas de origen no firma', async () => {
    const pattern = putPattern({ originClosers: ['ana', GROK, DUET] });
    for (const agent of ['grok@b89.io', 'duet@b89.io'] as const) {
      const outcome = await actionsFor(agent)!.approve({
        patternId: pattern.id,
        expectedRevision: 1,
        comment: COMMENT,
      });
      expect(errorOf(outcome)).toBe('APPROVER_CLOSED_ORIGIN_ALERTS');
    }
    expect(soc.approvalRows).toEqual([]);
  });

  it('vetos: nunca suprimir, alto impacto, TP visto, TP en vivo, kill switch y política', async () => {
    const sign = async (pattern: LearningPattern) =>
      errorOf(
        await actionsFor('duet@b89.io')!.approve({
          patternId: pattern.id,
          expectedRevision: pattern.revision,
          comment: COMMENT,
        }),
      );
    settings.protectedRules = new Set(['cloudflare:waf-scan']);
    expect(await sign(putPattern({ ruleKey: 'cloudflare:waf-scan', fingerprint: 'fp-a' }))).toBe(
      'PROTECTED_RULE',
    );
    expect(await sign(putPattern({ ruleKey: 'wazuh:100502', fingerprint: 'fp-b' }))).toBe(
      'HIGH_IMPACT_RULE',
    );
    expect(await sign(putPattern({ truePositiveSeen: 1, fingerprint: 'fp-c' }))).toBe(
      'TRUE_POSITIVE_SEEN',
    );
    expect(await sign(putPattern({ distinctDays: 2, fingerprint: 'fp-d' }))).toBe('POLICY_NOT_MET');
    seedTruePositive();
    expect(await sign(putPattern())).toBe('TRUE_POSITIVE_SEEN');
    settings.killSwitch = true;
    expect(await sign(putPattern({ fingerprint: 'fp-e' }))).toBe('KILL_SWITCH');
    expect(soc.approvalRows).toEqual([]);
  });

  it('revocar consume el cupo compartido de escrituras', async () => {
    const budget = new AgentActionBudget({ perMinute: 1 });
    const a = putPattern({ fingerprint: 'fp-1' });
    const b = putPattern({ fingerprint: 'fp-2' });
    const actions = actionsFor('grok@b89.io', budget)!;
    const revoked = await actions.revoke({
      patternId: a.id,
      expectedRevision: 1,
      comment: COMMENT,
    });
    expect(revoked).toMatchObject({ ok: true, data: { status: 'revoked' } });
    const blocked = await actions.revoke({
      patternId: b.id,
      expectedRevision: 1,
      comment: COMMENT,
    });
    expect(errorOf(blocked)).toBe('AGENT_BUDGET_EXCEEDED');
  });

  it('comentario corto se rechaza sin gastar cupo', async () => {
    const pattern = putPattern();
    const outcome = await actionsFor('grok@b89.io')!.reject({
      patternId: pattern.id,
      expectedRevision: 1,
      comment: 'corto',
    });
    expect(errorOf(outcome)).toBe('COMMENT_INVALID');
  });
});

describe('N20 · piloto: firmas automáticas', () => {
  const pilot = () =>
    new AgentAutopilot(
      runtime() as never,
      { enabled: true, disabled: new Set() },
      {
        budget: new AgentActionBudget(),
      },
    );

  it('apagado sin N20', async () => {
    settings.learningAgentAnalysts = false;
    expect(await pilot().learningPass()).toMatchObject({ stopped: 'LEARNING_AGENTS_OFF' });
  });

  it('una firma por patrón y pasada; omite protegidos y huellas con TP', async () => {
    settings.protectedRules = new Set(['cloudflare:waf-scan']);
    const good = putPattern({ fingerprint: 'fp-ok' });
    const scan = putPattern({ ruleKey: 'cloudflare:waf-scan', fingerprint: 'fp-scan' });
    const tp = putPattern({ truePositiveSeen: 2, fingerprint: 'fp-tp' });
    const autopilot = pilot();

    const first = await autopilot.learningPass();
    expect(first).toMatchObject({ pass: 'learning', scanned: 3, acted: 1 });
    expect(first.outcomes).toMatchObject({
      'APPROVE:DONE': 1,
      'SKIP:PROTECTED_RULE': 1,
      'SKIP:TRUE_POSITIVE_SEEN': 1,
    });
    // El revisor firma primero; luego el de Grok/Duet que corresponde (P4: Duet).
    expect(soc.approvalRows.map((row) => row.approverId)).toEqual([AUDIT]);

    const second = await autopilot.learningPass();
    expect(second.acted).toBe(1);
    expect(soc.patternRows.get(`${T}|${good.id}`)?.status).toBe('approved');
    expect(soc.approvalRows.map((row) => row.approverId)).toEqual([AUDIT, DUET]);
    expect(soc.patternRows.get(`${T}|${scan.id}`)?.status).toBe('candidate');
    expect(soc.patternRows.get(`${T}|${tp.id}`)?.status).toBe('candidate');
    const events = await audit.range(T, 0n, 50);
    expect(events.some((row) => row.action === 'agent.autopilot.learning')).toBe(true);
  });

  it('si Grok y Duet cerraron alertas de origen, firman Audit + Dot', async () => {
    const both = putPattern({ originClosers: [GROK, DUET] });
    const autopilot = pilot();
    await autopilot.learningPass();
    await autopilot.learningPass();
    expect(soc.patternRows.get(`${T}|${both.id}`)?.status).toBe('approved');
    expect(soc.approvalRows.map((row) => row.approverId)).toEqual([AUDIT, DOT]);
  });

  it('sin firmantes que no hayan cerrado, nadie firma (separación de funciones)', async () => {
    settings.learningAgentApprovers = [GROK, DUET];
    putPattern({ originClosers: [GROK, DUET, 'ana'] });
    const report = await pilot().learningPass();
    expect(report).toMatchObject({
      acted: 0,
      outcomes: { 'SKIP:APPROVER_CLOSED_ORIGIN_ALERTS': 1 },
    });
  });

  it('capa 2: Audit pide la habilitación de una regla con patrones activos y otro firmante la aprueba', async () => {
    putPattern({
      status: 'active',
      originClosers: [GROK, DUET],
      expiresAt: new Date(NOW.getTime() + 30 * DAY),
    });
    const autopilot = pilot();
    const first = await autopilot.learningPass();
    expect(first.outcomes).toMatchObject({ 'ENABLEMENT_REQUEST:DONE': 1 });
    let rows = [...soc.enablementRows.values()];
    expect(rows).toMatchObject([
      { ruleKey: RULE, mode: 'active', status: 'pending', requestedBy: AUDIT },
    ]);
    // Primera habilitación: 30 días.
    expect(rows[0]!.expiresAt.getTime()).toBe(NOW.getTime() + 30 * DAY);
    const second = await autopilot.learningPass();
    expect(second.outcomes).toMatchObject({ 'ENABLEMENT_APPROVE:DONE': 1 });
    rows = [...soc.enablementRows.values()];
    // Grok y Duet cerraron: aprueba Dot (nunca quien pidió).
    expect(rows).toMatchObject([{ status: 'approved', approvedBy: DOT }]);
    const third = await autopilot.learningPass();
    expect(third.outcomes).toMatchObject({ 'ENABLEMENT:VIGENTE': 1 });
  });

  it('capa 2: nunca reglas protegidas, de alto impacto ni con TP', async () => {
    settings.protectedRules = new Set(['cloudflare:waf-scan']);
    const active = {
      status: 'active' as const,
      expiresAt: new Date(NOW.getTime() + 30 * DAY),
    };
    putPattern({ ...active, ruleKey: 'cloudflare:waf-scan', fingerprint: 'fp-cf' });
    putPattern({ ...active, ruleKey: 'wazuh:100502', fingerprint: 'fp-hi' });
    putPattern({ ...active, truePositiveSeen: 1 });
    const report = await pilot().learningPass();
    expect(report.outcomes).toMatchObject({
      'ENABLEMENT_SKIP:PROTECTED_RULE': 1,
      'ENABLEMENT_SKIP:HIGH_IMPACT_RULE': 1,
      'ENABLEMENT_SKIP:TRUE_POSITIVE_SEEN': 1,
    });
    expect(soc.enablementRows.size).toBe(0);
    // Por MCP también se niega.
    const outcome = await actionsFor('audit@b89.io')!.requestEnablement({
      ruleKey: 'cloudflare:waf-scan',
      mode: 'active',
      reason: 'Intento de habilitar una regla protegida.',
    });
    expect(errorOf(outcome)).toBe('PROTECTED_RULE');
  });

  it('capa 2: quien pidió no aprueba la misma habilitación', async () => {
    putPattern({ status: 'active', expiresAt: new Date(NOW.getTime() + 30 * DAY) });
    const audit = actionsFor('audit@b89.io')!;
    const asked = await audit.requestEnablement({
      ruleKey: RULE,
      mode: 'dry_run',
      reason: 'Patrones activos que cumplen la política.',
    });
    expect(asked).toMatchObject({ ok: true, data: { status: 'pending' } });
    const id = (asked as { data: { enablementId: string } }).data.enablementId;
    expect(errorOf(await audit.approveEnablement({ enablementId: id, expectedRevision: 1 }))).toBe(
      'SAME_APPROVER_TWICE',
    );
    expect(
      await actionsFor('grok@b89.io')!.approveEnablement({ enablementId: id, expectedRevision: 1 }),
    ).toMatchObject({ ok: true, data: { status: 'approved' } });
  });

  it('kill switch detiene la pasada', async () => {
    putPattern();
    settings.killSwitch = true;
    expect(await pilot().learningPass()).toMatchObject({ stopped: 'KILL_SWITCH', acted: 0 });
  });
});
