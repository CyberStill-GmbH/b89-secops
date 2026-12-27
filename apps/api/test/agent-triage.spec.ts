/**
 * Autonomía L1 de los agentes SOC por MCP (docs/soc-learning/35, N16): guardas del servidor.
 */

import { randomUUID } from 'node:crypto';

import { beforeEach, describe, expect, it } from 'vitest';

import { capabilitiesForRoles, type Actor } from '@b89/access';
import type { InvestigationJob } from '@b89/assistant';
import { createAlert, InMemorySoc, type Alert } from '@b89/soc';

import {
  AgentActionBudget,
  agentTriageActions,
  type AgentTriageActions,
} from '../src/assistant/agent-triage.js';

const T = 't1';
const NOW = new Date('2026-12-20T12:00:00Z');
const DAY = 86_400_000;
const RULE = 'rule-100';
const ENTITY = 'ent_abcdef123456';
const AGENT = 'b89-agent:0123456789abcdef';

let soc: InMemorySoc;
let analystJob: Partial<InvestigationJob> | null;
let enqueued: string[];

function putAlert(overrides: Partial<Alert> = {}): Alert {
  const id = overrides.id ?? randomUUID();
  const base = createAlert({
    id,
    tenantId: T,
    candidateId: id,
    eventRecordId: randomUUID(),
    title: 'B89 Wazuh: inicio de sesión fallido',
    priority: overrides.priority ?? 'P4',
    score: 20,
    reasons: [{ code: 'BASE_SEVERITY', delta: 20, detail: 'base' }],
    occurredAt: overrides.occurredAt ?? NOW,
    createdAt: overrides.createdAt ?? NOW,
    entityKeys: ['user:jperez@b89.example'],
    entityRefs: [ENTITY],
    signal: 'other',
    ruleId: overrides.ruleId === undefined ? RULE : overrides.ruleId,
    relatedAlertIds: [],
  });
  const alert = { ...base, ...overrides, id } as Alert;
  soc.alertRows.set(`${T}|${alert.id}`, alert);
  return alert;
}

function actorOf(subjectId = AGENT): Actor {
  return {
    subjectId,
    tenantId: T,
    sessionId: 'session-1',
    capabilities: capabilitiesForRoles(['b89.soc.analyst']),
    roles: ['b89.soc.analyst'],
  };
}

function actions(
  options: {
    agentTriage?: boolean;
    subjectId?: string;
    budget?: AgentActionBudget;
    analystEnabled?: boolean;
    agentCrossConfirmation?: boolean;
  } = {},
): AgentTriageActions | undefined {
  const runtime = {
    tenantId: T,
    soc,
    governedAssistant: false,
    now: () => NOW,
    socDependencies: () => ({
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: { next: () => randomUUID() },
    }),
    analyst: {
      enabled: options.analystEnabled ?? true,
      config: {
        agentTriage: options.agentTriage ?? true,
        ...(options.agentCrossConfirmation === undefined
          ? {}
          : { agentCrossConfirmation: options.agentCrossConfirmation }),
      },
      async enqueueAlert(alert: Alert) {
        enqueued.push(alert.id);
        return {
          job: {
            id: 'job-1',
            status: 'queued',
            result: null,
            inference: null,
            ...analystJob,
          } as InvestigationJob,
          created: analystJob === null,
        };
      },
    },
  };
  return agentTriageActions(
    runtime as never,
    actorOf(options.subjectId),
    'corr-1',
    options.budget ?? new AgentActionBudget(),
  );
}

const STATEMENT =
  'Tarea programada del equipo de TI con el mismo binario firmado desde hace 60 días.';

beforeEach(() => {
  soc = new InMemorySoc();
  analystJob = null;
  enqueued = [];
});

describe('L1 de agentes · habilitación', () => {
  it('apagado por defecto, solo cuentas de agente', () => {
    expect(actions({ agentTriage: false })).toBeUndefined();
    expect(actions({ subjectId: 'persona-1' })).toBeUndefined();
    expect(actions()).toBeDefined();
  });
});

describe('L1 de agentes · cierre', () => {
  it('cierra un P3 como falso positivo con origen no humano', async () => {
    const alert = putAlert({ priority: 'P3' });
    const outcome = await actions()!.closeAlert({
      alertId: alert.id,
      reason: 'FP_REGLA_MAL_AFINADA',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'alert', ref: alert.id }],
    });
    expect(outcome.ok).toBe(true);
    expect(await soc.alertById(T, alert.id)).toMatchObject({
      status: 'closed',
      verdict: 'false_positive',
      closureReason: 'FP_REGLA_MAL_AFINADA',
      closureOrigin: 'agent',
    });
  });

  it('asume una alerta del Analista IA, pero nunca la de una persona u otro agente', async () => {
    const fromAnalyst = putAlert({
      priority: 'P3',
      status: 'acknowledged',
      assigneeId: 'svc:b89-ai-analyst',
    });
    const outcome = await actions()!.closeAlert({
      alertId: fromAnalyst.id,
      reason: 'FP_REGLA_MAL_AFINADA',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'alert', ref: fromAnalyst.id }],
    });
    expect(outcome.ok).toBe(true);
    expect(await soc.alertById(T, fromAnalyst.id)).toMatchObject({
      status: 'closed',
      assigneeId: AGENT,
      verdict: 'false_positive',
    });
    for (const owner of ['entra:persona-1', 'b89-agent:fedcba9876543210']) {
      const owned = putAlert({ priority: 'P3', status: 'acknowledged', assigneeId: owner });
      const refused = await actions()!.closeAlert({
        alertId: owned.id,
        reason: 'FP_REGLA_MAL_AFINADA',
        statement: STATEMENT,
        evidenceRefs: [{ kind: 'alert', ref: owned.id }],
      });
      expect(refused).toMatchObject({
        ok: false,
        error: expect.stringMatching(/^ALREADY_HANDLED/u),
      });
    }
  });

  it('sin confirmación cruzada (B89_AGENT_P1P2_CROSS_CONFIRMATION=false) un P2 se cierra con su evidencia', async () => {
    const alert = putAlert({ priority: 'P2' });
    const closed = await actions({ agentCrossConfirmation: false })!.closeAlert({
      alertId: alert.id,
      reason: 'FP_REGLA_MAL_AFINADA',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'ticket', ref: 'docs/detection-engineering/07-ajuste-falsos-positivos.md' }],
    } as never);
    expect(closed).toMatchObject({ ok: true });
    expect(enqueued).toEqual([]);
    expect((await soc.alertById(T, alert.id))?.status).toBe('closed');
  });

  it('cierra como verdadero positivo: TP_REAL (true_positive) y TP_RIESGO_ACEPTADO con ticket (benign)', async () => {
    const real = putAlert({ priority: 'P1' });
    const closed = await actions()!.closeAlert({
      alertId: real.id,
      reason: 'TP_REAL',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'ticket', ref: 'INC-1' }],
    } as never);
    expect(closed).toMatchObject({ ok: true });
    expect(enqueued).toEqual([]);
    const after = await soc.alertById(T, real.id);
    expect(after?.status).toBe('closed');
    expect(after?.verdict).toBe('true_positive');

    const accepted = putAlert({ priority: 'P3' });
    const ok = await actions()!.closeAlert({
      alertId: accepted.id,
      reason: 'TP_RIESGO_ACEPTADO',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'ticket', ref: 'RISK-7' }],
    } as never);
    expect(ok).toMatchObject({ ok: true });
    expect((await soc.alertById(T, accepted.id))?.verdict).toBe('benign');
  });

  it('P2 como falso positivo exige confirmación cruzada del Analista IA', async () => {
    const alert = putAlert({ priority: 'P2' });
    const close = () =>
      actions()!.closeAlert({
        alertId: alert.id,
        reason: 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA',
        statement: STATEMENT,
        legitimacyField: 'process.sha256',
      });
    const pending = await close();
    expect(pending).toMatchObject({ ok: false });
    expect(pending.ok ? '' : pending.error).toContain('CROSS_CONFIRMATION_PENDING');
    expect(enqueued).toEqual([alert.id]);

    analystJob = {
      status: 'completed',
      inference: 'economy',
      result: {
        verdict: 'likely_true_positive',
        confidence: 'high',
        verified: true,
        deterministic: { reasons: [] },
      } as never,
    };
    const disagrees = await close();
    expect(disagrees.ok ? '' : disagrees.error).toContain('CROSS_CONFIRMATION_DISAGREES');
    expect((await soc.alertById(T, alert.id))?.status).toBe('new');

    analystJob = {
      status: 'completed',
      inference: 'advanced',
      result: {
        verdict: 'likely_false_positive',
        confidence: 'high',
        verified: true,
        deterministic: { reasons: [] },
      } as never,
    };
    expect((await close()).ok).toBe(true);
    expect((await soc.alertById(T, alert.id))?.status).toBe('closed');
  });

  it('nunca cierra una alerta con incidente, de una persona ni de una regla protegida', async () => {
    const linked = putAlert({ priority: 'P4', incidentId: randomUUID() });
    const owned = putAlert({ priority: 'P4', status: 'acknowledged', assigneeId: 'persona-1' });
    const protectedRule = putAlert({ priority: 'P4', ruleId: '102071' });
    for (const [alert, code] of [
      [linked, 'ALERT_LINKED'],
      [owned, 'ALREADY_HANDLED'],
      [protectedRule, 'PROTECTED_RULE'],
    ] as const) {
      const outcome = await actions()!.closeAlert({
        alertId: alert.id,
        reason: 'FP_REGLA_MAL_AFINADA',
        statement: STATEMENT,
        evidenceRefs: [{ kind: 'alert', ref: alert.id }],
      });
      expect(outcome.ok ? '' : outcome.error).toContain(code);
    }
  });

  it('DUPLICADA exige la original con la misma huella y nunca más grave que ella', async () => {
    const original = putAlert({ priority: 'P2' });
    const repeat = putAlert({ priority: 'P2' });
    const graver = putAlert({ priority: 'P1' });
    const otherRule = putAlert({ priority: 'P2', ruleId: 'rule-999' });
    const close = (alertId: string, duplicateOf?: string) =>
      actions()!.closeAlert({
        alertId,
        reason: 'DUPLICADA',
        statement: STATEMENT,
        ...(duplicateOf ? { duplicateOf } : {}),
      });
    expect((await close(repeat.id)).ok).toBe(false);
    expect(await close(graver.id, original.id)).toMatchObject({ ok: false });
    expect(await close(otherRule.id, original.id)).toMatchObject({ ok: false });
    expect((await close(repeat.id, original.id)).ok).toBe(true);
    expect(await soc.alertById(T, repeat.id)).toMatchObject({
      verdict: 'duplicate',
      closureReason: 'DUPLICADA',
    });
  });

  it('caducidad solo P3/P4 viejas y sin repeticiones recientes', async () => {
    const old = putAlert({
      priority: 'P3',
      createdAt: new Date(NOW.getTime() - 40 * DAY),
      occurredAt: new Date(NOW.getTime() - 40 * DAY),
    });
    const recent = putAlert({ priority: 'P3', createdAt: new Date(NOW.getTime() - 5 * DAY) });
    const p2 = putAlert({
      priority: 'P2',
      createdAt: new Date(NOW.getTime() - 90 * DAY),
      occurredAt: new Date(NOW.getTime() - 90 * DAY),
    });
    const expire = (alertId: string) =>
      actions()!.closeAlert({ alertId, reason: 'EXPIRADA_SIN_ACTIVIDAD', statement: STATEMENT });
    expect((await expire(recent.id)).ok).toBe(false);
    expect((await expire(p2.id)).ok).toBe(false);
    expect((await expire(old.id)).ok).toBe(true);
    expect(await soc.alertById(T, old.id)).toMatchObject({
      verdict: null,
      closureReason: 'EXPIRADA_SIN_ACTIVIDAD',
    });
  });

  it('respeta el tope de cambios por cuenta', async () => {
    const budget = new AgentActionBudget({
      ...(await import('../src/assistant/agent-triage.js')).AGENT_TRIAGE_LIMITS,
      perHour: 1,
    });
    const first = putAlert({ priority: 'P4' });
    const second = putAlert({ priority: 'P4' });
    const close = (alertId: string) =>
      actions({ budget })!.closeAlert({
        alertId,
        reason: 'FP_REGLA_MAL_AFINADA',
        statement: STATEMENT,
        evidenceRefs: [{ kind: 'alert', ref: alertId }],
      });
    expect((await close(first.id)).ok).toBe(true);
    const blocked = await close(second.id);
    expect(blocked.ok ? '' : blocked.error).toContain('AGENT_BUDGET_EXCEEDED');
  });

  it('reabre una alerta cerrada con un elemento nuevo', async () => {
    const alert = putAlert({ priority: 'P3' });
    await actions()!.closeAlert({
      alertId: alert.id,
      reason: 'FP_REGLA_MAL_AFINADA',
      statement: STATEMENT,
      evidenceRefs: [{ kind: 'alert', ref: alert.id }],
    });
    const reopened = await actions()!.reopenAlert({
      alertId: alert.id,
      statement: 'Reapareció desde una IP pública con reputación maliciosa en AbuseIPDB.',
    });
    expect(reopened.ok).toBe(true);
    expect((await soc.alertById(T, alert.id))?.status).not.toBe('closed');
  });
});
