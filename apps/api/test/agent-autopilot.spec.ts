/**
 * Piloto autónomo de los agentes SOC (N18, docs/soc-learning/37): Dot limpia el atraso solo y
 * Grok/Duet resuelven la cola de revisión del Analista IA, con las guardas de N16/N17.
 */

import { randomUUID } from 'node:crypto';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InvestigationAction, InvestigationJob } from '@b89/assistant';
import { InMemoryAuditStore } from '@b89/audit';
import { createAlert, InMemorySoc, type Alert, type AlertGroup } from '@b89/soc';

import {
  AgentAutopilot,
  autopilotActor,
  loadAgentAutopilotConfig,
  type AgentAutopilotConfig,
  type AutopilotRoster,
} from '../src/agents/agent-autopilot.js';
import { AgentGatewayConfigError } from '../src/agents/agent-gateway-config.js';
import { agentSubjectOf } from '../src/agents/agent-gateway.js';
import { laneOfKind } from '../src/agents/agent-registry.js';
import { AgentActionBudget } from '../src/assistant/agent-triage.js';

const T = 't1';
const NOW = new Date('2026-12-20T12:00:00Z');
const DAY = 86_400_000;
const RULE = 'rule-100';
const ANALYST = 'svc:b89-ai-analyst';

let soc: InMemorySoc;
let audit: InMemoryAuditStore;
let reviewActions: InvestigationAction[];
let jobs: Map<string, Partial<InvestigationJob>>;
let enqueued: { alertId: string; key: string | undefined; created: boolean }[];
let analystEnabled: boolean;
let agentTriage: boolean;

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
    entityRefs: ['ent_abcdef123456'],
    signal: 'other',
    ruleId: overrides.ruleId === undefined ? RULE : overrides.ruleId,
    relatedAlertIds: [],
  });
  const alert = { ...base, ...overrides, id } as Alert;
  soc.alertRows.set(`${T}|${alert.id}`, alert);
  return alert;
}

function putGroup(members: readonly Alert[], level: 'fine' | 'coarse' = 'fine'): AlertGroup {
  const group: AlertGroup = {
    id: randomUUID(),
    tenantId: T,
    fingerprint: `fp-${randomUUID()}`,
    ruleKey: RULE,
    level,
    status: 'open',
    firstSeenAt: members[0]!.occurredAt,
    lastSeenAt: members.at(-1)!.occurredAt,
    alertCount: members.length,
    primaryAlertId: members[0]!.id,
    highestPriority: 'P3',
    revision: 1,
  } as AlertGroup;
  soc.groupRows.set(`${T}|${group.id}`, group);
  for (const member of members) {
    soc.groupMemberRows.set(`${T}|${member.id}`, {
      tenantId: T,
      groupId: group.id,
      alertId: member.id,
      joinedAt: member.occurredAt,
    });
  }
  return group;
}

function review(
  alert: Alert,
  reason: string,
  options: { at?: Date; finishedAt?: Date; idempotencyKey?: string } = {},
) {
  const jobId = randomUUID();
  jobs.set(jobId, {
    id: jobId,
    idempotencyKey: options.idempotencyKey ?? `alert:${alert.id}:policy`,
    subject: { kind: 'alert', id: alert.id, title: alert.title, ruleId: alert.ruleId },
    alertIds: [alert.id],
    finishedAt: options.finishedAt ?? NOW,
    result: {
      summary: 'Inicio de sesión desde un país nuevo seguido de creación de regla de reenvío.',
    } as InvestigationJob['result'],
  });
  reviewActions.push({
    id: randomUUID(),
    jobId,
    tenantId: T,
    kind: 'request_review',
    state: 'executed',
    reason,
    urgency: 'immediate',
    groupKey: null,
    at: options.at ?? NOW,
    executedAt: NOW,
    ref: null,
    errorCode: null,
  } as InvestigationAction);
  return jobId;
}

const ON: AgentAutopilotConfig = { enabled: true, disabled: new Set() };

function autopilot(
  config: AgentAutopilotConfig = ON,
  budget: AgentActionBudget = new AgentActionBudget(),
  roster?: AutopilotRoster,
): AgentAutopilot {
  const keys = new Set<string>();
  const runtime = {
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
    analyst: {
      get enabled() {
        return analystEnabled;
      },
      config: { agentTriage },
      store: {
        actionsBetween: async () => reviewActions,
        byId: async (_tenant: string, id: string) => jobs.get(id) as InvestigationJob | undefined,
      },
      async enqueueAlert(alert: Alert, input: { idempotencyKey?: string }) {
        const key = input.idempotencyKey;
        const created = key === undefined || !keys.has(key);
        if (key) keys.add(key);
        enqueued.push({ alertId: alert.id, key, created });
        return {
          job: { id: 'job-x', status: 'queued', result: null } as InvestigationJob,
          created,
        };
      },
    },
  };
  return new AgentAutopilot(runtime as never, config, { budget, ...(roster ? { roster } : {}) });
}

beforeEach(() => {
  soc = new InMemorySoc();
  audit = new InMemoryAuditStore();
  reviewActions = [];
  jobs = new Map();
  enqueued = [];
  analystEnabled = true;
  agentTriage = true;
});

describe('Piloto autónomo · configuración e identidad', () => {
  it('apagado por defecto; respeta el interruptor por agente; fail-closed', () => {
    expect(loadAgentAutopilotConfig({}).enabled).toBe(false);
    expect(loadAgentAutopilotConfig({ B89_AGENT_AUTOPILOT_ENABLED: 'false' }).enabled).toBe(false);
    const config = loadAgentAutopilotConfig({
      B89_AGENT_AUTOPILOT_ENABLED: 'true',
      B89_AGENT_GATEWAY_DISABLED: 'dot@b89.io',
    });
    expect(config.enabled).toBe(true);
    expect([...config.disabled]).toEqual(['dot@b89.io']);
    expect(() => loadAgentAutopilotConfig({ B89_AGENT_AUTOPILOT_ENABLED: 'yes' })).toThrow(
      AgentGatewayConfigError,
    );
    expect(() =>
      loadAgentAutopilotConfig({
        B89_AGENT_AUTOPILOT_ENABLED: 'true',
        B89_AGENT_GATEWAY_DISABLED: 'eve@b89.io',
      }),
    ).toThrow(AgentGatewayConfigError);
  });

  it('el actor es el mismo sujeto de la pasarela, rol analista, sin resolver aprendizaje', () => {
    const actor = autopilotActor('dot@b89.io', T);
    expect(actor.subjectId).toBe(agentSubjectOf('dot@b89.io'));
    expect(actor.roles).toEqual(['b89.soc.analyst']);
    expect(actor.capabilities.has('alerts.triage')).toBe(true);
    expect(actor.capabilities.has('learning.reviews.resolve' as never)).toBe(false);
  });
});

describe('Piloto autónomo · Dot limpia el atraso', () => {
  it('caduca P3/P4 viejas y quietas, también las que tenía el Analista IA', async () => {
    const old = new Date(NOW.getTime() - 40 * DAY);
    const stale = putAlert({ priority: 'P4', occurredAt: old, createdAt: old });
    const taken = putAlert({
      priority: 'P3',
      occurredAt: old,
      createdAt: old,
      status: 'acknowledged',
      assigneeId: ANALYST,
    });
    const recent = putAlert({ priority: 'P4' });
    const report = await autopilot().hygienePass();
    expect(report.acted).toBe(2);
    for (const alert of [stale, taken]) {
      expect(await soc.alertById(T, alert.id)).toMatchObject({
        status: 'closed',
        closureReason: 'EXPIRADA_SIN_ACTIVIDAD',
        closureOrigin: 'agent',
        assigneeId: agentSubjectOf('dot@b89.io'),
      });
    }
    expect((await soc.alertById(T, recent.id))?.status).toBe('new');
  });

  it('cierra repetidas de huella fina y deja abierta la representante', async () => {
    const at = (minutes: number) => new Date(NOW.getTime() - minutes * 60_000);
    const first = putAlert({ priority: 'P3', occurredAt: at(30) });
    const second = putAlert({ priority: 'P3', occurredAt: at(20) });
    const representative = putAlert({ priority: 'P3', occurredAt: at(10) });
    putGroup([first, second, representative]);
    const report = await autopilot().hygienePass();
    expect(report.acted).toBe(2);
    for (const alert of [first, second]) {
      expect(await soc.alertById(T, alert.id)).toMatchObject({
        status: 'closed',
        closureReason: 'DUPLICADA',
      });
    }
    expect((await soc.alertById(T, representative.id))?.status).toBe('new');
  });

  it('nunca toca P1, incidentes, dueños humanos, verdaderos positivos ni reglas protegidas', async () => {
    const old = new Date(NOW.getTime() - 40 * DAY);
    const base = { occurredAt: old, createdAt: old };
    const untouchable = [
      putAlert({ ...base, priority: 'P1' }),
      putAlert({ ...base, priority: 'P4', incidentId: 'inc-1' }),
      putAlert({ ...base, priority: 'P4', status: 'acknowledged', assigneeId: 'entra:persona-1' }),
      putAlert({ ...base, priority: 'P4', status: 'triaged', verdict: 'true_positive' }),
      putAlert({ ...base, priority: 'P4', ruleId: '102071' }),
    ];
    // Duplicadas de P1 tampoco: P1 nunca la cierra Dot.
    const p1a = putAlert({ priority: 'P1', occurredAt: new Date(NOW.getTime() - 60_000) });
    const p1b = putAlert({ priority: 'P1' });
    putGroup([p1a, p1b]);
    const report = await autopilot().hygienePass();
    expect(report.acted).toBe(0);
    for (const alert of [...untouchable, p1a, p1b]) {
      expect((await soc.alertById(T, alert.id))?.status).not.toBe('closed');
    }
  });

  it('se detiene al agotar el cupo de la cuenta y deja constancia en la auditoría', async () => {
    const old = new Date(NOW.getTime() - 40 * DAY);
    for (let index = 0; index < 3; index += 1) {
      putAlert({ priority: 'P4', occurredAt: new Date(old.getTime() + index), createdAt: old });
    }
    const budget = new AgentActionBudget({ perHour: 1, perDay: 10 });
    const report = await autopilot(ON, budget).hygienePass();
    expect(report).toMatchObject({ acted: 1, stopped: 'AGENT_BUDGET_EXCEEDED' });
    const events = await audit.range(T, 0n, 50);
    expect(events.some((event) => event.action === 'agent.autopilot.hygiene')).toBe(true);
  });

  it('Dot apagado o triaje L1 apagado: no actúa', async () => {
    const old = new Date(NOW.getTime() - 40 * DAY);
    putAlert({ priority: 'P4', occurredAt: old, createdAt: old });
    const off = await autopilot({ enabled: true, disabled: new Set(['dot@b89.io']) }).hygienePass();
    expect(off).toMatchObject({ acted: 0, stopped: 'AGENT_DISABLED' });
    agentTriage = false;
    expect(await autopilot().hygienePass()).toMatchObject({
      acted: 0,
      stopped: 'AGENT_TRIAGE_OFF',
    });
  });
});

describe('Piloto autónomo · Grok y Duet resuelven la cola de revisión', () => {
  it('Grok abre el incidente de un P1 con escalada recomendada (el aviso a la persona)', async () => {
    const alert = putAlert({ priority: 'P1' });
    review(alert, 'REVIEW_ESCALATION_NOT_VERIFIED');
    const report = await autopilot().reviewPass();
    expect(report.acted).toBe(1);
    const linked = await soc.alertById(T, alert.id);
    expect(linked?.incidentId).toBeTruthy();
    const incident = await soc.incidentById(T, linked!.incidentId!);
    expect(incident?.severity).toBe('critical');
    // Segunda pasada: ya está vinculada, no duplica.
    expect((await autopilot().reviewPass()).acted).toBe(0);
  });

  it('con Grok apagado, Duet cubre la escalada', async () => {
    const alert = putAlert({ priority: 'P2' });
    review(alert, 'REVIEW_ESCALATION_RECOMMENDED');
    await autopilot({ enabled: true, disabled: new Set(['grok@b89.io']) }).reviewPass();
    expect((await soc.alertById(T, alert.id))?.incidentId).toBeTruthy();
  });

  it('una P3 con evidencia parcial se reinvestiga una sola vez por revisión', async () => {
    const alert = putAlert({ priority: 'P3' });
    review(alert, 'REVIEW_PARTIAL');
    const pilot = autopilot();
    expect((await pilot.reviewPass()).acted).toBe(1);
    expect(enqueued).toEqual([
      { alertId: alert.id, key: `agent-retry:${alert.id}:${alert.revision}`, created: true },
    ]);
    const again = await pilot.reviewPass();
    expect(again.acted).toBe(0);
    expect(again.outcomes['REINVESTIGATE:ALREADY_TRIED']).toBe(1);
    expect((await soc.alertById(T, alert.id))?.incidentId).toBeNull();
  });

  it('P3 con escalada recomendada: primero una segunda opinión; si la confirma, Duet escala', async () => {
    const alert = putAlert({ priority: 'P3' });
    review(alert, 'REVIEW_ESCALATION_RECOMMENDED');
    const pilot = autopilot();
    await pilot.reviewPass();
    expect(enqueued.map((entry) => entry.key)).toEqual([
      `agent-retry:${alert.id}:${alert.revision}`,
    ]);
    expect((await soc.alertById(T, alert.id))?.incidentId).toBeNull();

    review(alert, 'REVIEW_ESCALATION_RECOMMENDED', {
      at: new Date(NOW.getTime() + 1),
      idempotencyKey: `agent-retry:${alert.id}:${alert.revision}`,
    });
    const second = await pilot.reviewPass();
    expect(second.outcomes['ESCALATE:DONE']).toBe(1);
    const linked = await soc.alertById(T, alert.id);
    expect((await soc.incidentById(T, linked!.incidentId!))?.severity).toBe('medium');
  });

  it('una segunda opinión parcial ya no se reinvestiga: queda para la persona', async () => {
    const alert = putAlert({ priority: 'P4' });
    review(alert, 'REVIEW_PARTIAL', {
      idempotencyKey: `agent-retry:${alert.id}:${alert.revision}`,
    });
    const report = await autopilot().reviewPass();
    expect(report.acted).toBe(0);
    expect(enqueued).toEqual([]);
  });

  it('presupuesto agotado: espera al día nuevo', async () => {
    const today = putAlert({ priority: 'P3' });
    review(today, 'REVIEW_BUDGET_EXHAUSTED', { finishedAt: new Date(NOW.getTime() - 3_600_000) });
    const yesterday = putAlert({ priority: 'P3' });
    review(yesterday, 'REVIEW_BUDGET_EXHAUSTED', { finishedAt: new Date(NOW.getTime() - DAY) });
    const report = await autopilot().reviewPass();
    expect(report.outcomes['WAIT_BUDGET_RESET']).toBe(1);
    expect(enqueued.map((entry) => entry.alertId)).toEqual([yesterday.id]);
  });

  it('control de calidad y revisión requerida quedan para la persona', async () => {
    const qa = putAlert({ priority: 'P2' });
    review(qa, 'REVIEW_AUTOCLOSE_QA');
    const unclear = putAlert({ priority: 'P1' });
    review(unclear, 'REVIEW_REQUIRES_REVIEW');
    const loadJob = vi.spyOn(jobs, 'get');
    const loadAlert = vi.spyOn(soc, 'alertById');
    const report = await autopilot().reviewPass();
    expect(loadJob).not.toHaveBeenCalled();
    expect(loadAlert).not.toHaveBeenCalled();
    expect(report.acted).toBe(0);
    expect(enqueued).toEqual([]);
    expect((await soc.alertById(T, unclear.id))?.incidentId).toBeNull();
  });

  it('respeta la asignación a otro agente antes de pedir una segunda opinión', async () => {
    const alert = putAlert({ priority: 'P3', assigneeId: agentSubjectOf('dot@b89.io') });
    review(alert, 'REVIEW_PARTIAL');
    expect((await autopilot().reviewPass()).outcomes['SKIP_AGENT_OWNER']).toBe(1);
    expect(enqueued).toEqual([]);
  });

  it('atribuye la segunda investigación de P2 al revisor L2 del registro', async () => {
    const alert = putAlert({ priority: 'P2' });
    review(alert, 'REVIEW_PARTIAL');
    const email = 'reviewer@b89.io';
    const pick = vi.fn((kinds: readonly string[]) => (kinds.includes('l2_p1p2') ? email : undefined));
    const roster: AutopilotRoster = {
      pick,
      laneOf: (agent) => (agent === email ? laneOfKind('l2_p1p2', 'Revisor') : undefined),
      isActive: (agent) => agent === email,
    };
    const pilot = autopilot(ON, undefined, roster);
    expect((await pilot.reviewPass()).acted).toBe(1);
    expect(pick).toHaveBeenCalledWith(['l2_p1p2', 'l1_p3p4']);
    const events = await audit.range(T,0n,50);
    expect(events.find(event=>event.action === 'agent.autopilot.reinvestigate')?.actor.id).toBe(agentSubjectOf(email));
  });

  it('sin Analista IA no hay cola que resolver', async () => {
    analystEnabled = false;
    expect(await autopilot().reviewPass()).toMatchObject({ acted: 0, stopped: 'ANALYST_OFF' });
  });
});
