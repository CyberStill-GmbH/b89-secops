/**
 * Decisión N20 — los agentes SOC (Grok, Duet, Dot) actúan como analistas del aprendizaje.
 *
 * Lo que se fija aquí: los cierres de agentes (origen `agent`) solo cuentan con la opción del
 * despliegue; cada agente es un analista distinto; los cierres en bloque y de servicio nunca
 * cuentan; un agente designado firma patrones con la misma separación de funciones que una
 * persona, y nunca sobre reglas protegidas, de alto impacto ni con TP_REAL.
 */

import { beforeEach, describe, expect, it } from 'vitest';

import { capabilitiesForRoles, type Actor, type Capability } from '@b89/access';

import { createAlert, type Alert } from '../src/alert.js';
import type { AlertClosureRecord, ClosureOrigin, ClosureReason } from '../src/closure.js';
import {
  agentApprovalVeto,
  candidatePolicyFor,
  checkApproval,
  DEFAULT_CANDIDATE_POLICY,
  evaluateEligibility,
  readinessSnapshotFrom,
  type LearningPattern,
  type ReadinessSnapshot,
} from '../src/learning-pattern.js';
import {
  approveLearningPattern,
  LEARNING_SERVICE_ACTOR,
  refreshLearningPatterns,
} from '../src/learning-use-cases.js';
import {
  agentEnablementVeto,
  approveRuleEnablement,
  requestRuleEnablement,
} from '../src/learning-governance.js';
import { InMemorySoc } from '../src/memory-unit-of-work.js';
import type { SocDependencies } from '../src/use-cases.js';

const TENANT = 'tenant-1';
const NOW = new Date('2026-12-21T15:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const FP = `fp1_${'b'.repeat(64)}`;
const RULE = 'linux-process:100200';
const GROK = 'b89-agent:aaaaaaaaaaaaaaaa';
const DUET = 'b89-agent:bbbbbbbbbbbbbbbb';
const DOT = 'b89-agent:cccccccccccccccc';
const HUMANS = ['lead-a', 'lead-b'];

function daysAgo(days: number): Date {
  return new Date(NOW.getTime() - days * DAY);
}

function readySnapshot(): ReadinessSnapshot {
  return {
    closureReasonRequired: true,
    designatedApprovers: 3,
    closedAlertsWithoutOrigin: 0,
    sourceCoverage: new Map([['linux-process', { fine: 900, total: 1000 }]]),
    collidingRuleKeys: new Set(),
    currentNormalizerVersion: '2',
  };
}

/** Actor de agente con la capacidad de firmar (la API la concede solo dentro de sus acciones). */
function agent(subjectId: string): Actor {
  const capabilities = new Set<Capability>([
    ...capabilitiesForRoles(['b89.soc.analyst']),
    'learning.patterns.approve',
  ]);
  return {
    subjectId,
    tenantId: TENANT,
    sessionId: `sess-${subjectId}`,
    roles: ['b89.soc.analyst'],
    capabilities,
  };
}

function seedClosure(
  soc: InMemorySoc,
  alertId: string,
  actorId: string,
  at: Date,
  origin: ClosureOrigin,
  reason: ClosureReason = 'FP_REGLA_MAL_AFINADA',
  decisionGroupId: string | null = null,
): void {
  const alert: Alert = {
    ...createAlert({
      id: alertId,
      tenantId: TENANT,
      candidateId: `cand-${alertId}`,
      eventRecordId: `rec-${alertId}`,
      title: 'Tarea programada',
      priority: 'P4',
      score: 20,
      reasons: [],
      occurredAt: at,
      createdAt: at,
    }),
    status: 'closed',
    closureReason: reason,
    closureOrigin: origin,
    closedBy: actorId,
    closedAt: at,
  };
  soc.alertRows.set(`${TENANT}|${alertId}`, alert);
  soc.fingerprintRows.set(`${TENANT}|${alertId}`, {
    alertId,
    tenantId: TENANT,
    fingerprint: FP,
    level: 'fine',
    version: '1',
    normalizerVersion: '2',
    ruleKey: RULE,
    components: {},
    computedAt: at,
  });
  const record: AlertClosureRecord = {
    id: `close-${alertId}`,
    tenantId: TENANT,
    alertId,
    kind: 'close',
    verdict: reason === 'TP_REAL' ? 'true_positive' : 'false_positive',
    closureReason: reason,
    origin,
    actorId,
    justification: null,
    evidenceRefs: [{ kind: 'investigation', ref: `inv-${alertId}` }],
    decisionGroupId,
    correlationId: 'corr',
    at,
  };
  soc.closureRows.push(record);
}

/** Grok y Duet cierran como FP la misma huella: 6 decisiones, 2 analistas, 3 días. */
function seedAgentEvidence(soc: InMemorySoc): void {
  seedClosure(soc, 'g1', GROK, daysAgo(1), 'agent');
  seedClosure(soc, 'g2', GROK, daysAgo(2), 'agent');
  seedClosure(soc, 'g3', GROK, daysAgo(3), 'agent');
  seedClosure(soc, 'd1', DUET, daysAgo(1), 'agent');
  seedClosure(soc, 'd2', DUET, daysAgo(2), 'agent');
  seedClosure(soc, 'd3', DUET, daysAgo(3), 'agent');
}

function pattern(overrides: Partial<LearningPattern> = {}): LearningPattern {
  return {
    id: 'p-1',
    tenantId: TENANT,
    ruleKey: RULE,
    fingerprint: FP,
    normalizerVersion: '2',
    level: 'fine',
    maxAction: 'auto_close',
    closureReason: 'FP_REGLA_MAL_AFINADA',
    status: 'candidate',
    proposedBy: LEARNING_SERVICE_ACTOR,
    ownerId: null,
    originAlertIds: ['a1'],
    originClosers: ['ana', GROK],
    confirmations: 6,
    distinctAlerts: 6,
    distinctDays: 3,
    distinctAnalysts: 2,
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
}

describe('N20 · evidencia de agentes', () => {
  let soc: InMemorySoc;
  let deps: SocDependencies;

  beforeEach(() => {
    soc = new InMemorySoc();
    let sequence = 0;
    deps = {
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: {
        next: () => {
          sequence += 1;
          return `0199bf22-0000-7000-8000-${sequence.toString().padStart(12, '0')}`;
        },
      },
    };
  });

  const refresh = (agentAnalysts: boolean | undefined, unitOfWork: InMemorySoc = soc) =>
    refreshLearningPatterns({ ...deps, unitOfWork }, unitOfWork, {
      tenantId: TENANT,
      readiness: readySnapshot(),
      correlationId: 'corr',
      ...(agentAnalysts === undefined ? {} : { agentAnalysts }),
    });

  it('learningEvidence incluye cierres de agente solo con la opción', async () => {
    seedAgentEvidence(soc);
    seedClosure(soc, 'h1', 'ana', daysAgo(1), 'human');
    const since = daysAgo(30);
    const off = await soc.learningEvidence(TENANT, since);
    expect(off.closures.map((row) => row.alertId)).toEqual(['h1']);
    const on = await soc.learningEvidence(TENANT, since, { agentAnalysts: true });
    expect(on.closures.map((row) => row.alertId).sort()).toEqual(
      ['d1', 'd2', 'd3', 'g1', 'g2', 'g3', 'h1'].sort(),
    );
  });

  it('nunca cuenta cierres en bloque, de servicio ni históricos service_other', async () => {
    seedClosure(soc, 'b1', 'svc:b89-detection-engineering', daysAgo(1), 'bulk_script');
    seedClosure(soc, 'b2', 'svc:b89-ai-analyst', daysAgo(1), 'ai_analyst');
    seedClosure(soc, 'b3', 'svc:b89-soc-learning', daysAgo(1), 'learning_engine');
    seedClosure(soc, 'b4', GROK, daysAgo(1), 'service_other');
    const on = await soc.learningEvidence(TENANT, daysAgo(30), { agentAnalysts: true });
    expect(on.closures).toEqual([]);
  });

  it('TP_REAL de un agente cuenta siempre en contra de la huella', async () => {
    seedClosure(soc, 't1', GROK, daysAgo(1), 'agent', 'TP_REAL');
    const off = await soc.learningEvidence(TENANT, daysAgo(30));
    expect(off.truePositivesByFingerprint.get(FP)).toBe(1);
  });

  it('sin la opción, los cierres de agentes no proponen nada; con ella sí', async () => {
    seedAgentEvidence(soc);
    seedClosure(soc, 'h1', 'ana', daysAgo(2), 'human');
    expect(await refresh(undefined)).toMatchObject({ ok: true, value: { candidatesCreated: 0 } });
    expect(await refresh(false)).toMatchObject({ ok: true, value: { candidatesCreated: 0 } });
    expect(await refresh(true)).toMatchObject({ ok: true, value: { candidatesCreated: 1 } });
    const [created] = [...soc.patternRows.values()];
    expect(created).toMatchObject({
      status: 'candidate',
      distinctAnalysts: 3,
      // Tope por analista: 2 (Grok) + 2 (Duet) + 1 (Ana).
      confirmations: 5,
      originClosers: ['ana', GROK, DUET].sort(),
    });
  });

  it('política por defecto: Grok y Duet solos suman 4 < 5 confirmaciones', async () => {
    seedAgentEvidence(soc);
    expect(await refresh(true)).toMatchObject({ ok: true, value: { candidatesCreated: 0 } });
  });

  it('N20 revisor: con la política de agentes (4) Grok y Duet solos proponen', async () => {
    seedAgentEvidence(soc);
    expect(candidatePolicyFor(false)).toBe(DEFAULT_CANDIDATE_POLICY);
    expect(candidatePolicyFor(true)).toMatchObject({
      minConfirmations: 4,
      maxConfirmationsPerAnalyst: 2,
      minDistinctDays: 3,
      minDistinctAnalysts: 2,
      evidenceWindowDays: 30,
    });
    const result = await refreshLearningPatterns(deps, soc, {
      tenantId: TENANT,
      readiness: readySnapshot(),
      agentAnalysts: true,
      candidatePolicy: candidatePolicyFor(true),
      correlationId: 'corr',
    });
    expect(result).toMatchObject({ ok: true, value: { candidatesCreated: 1 } });
    expect([...soc.patternRows.values()][0]).toMatchObject({
      confirmations: 4,
      distinctAnalysts: 2,
      originClosers: [GROK, DUET].sort(),
    });
  });

  it('cada agente es un analista distinto; un solo agente no alcanza', () => {
    const single = [1, 2, 3, 4, 5, 6].map((n) => ({
      alertId: `g${n}`,
      actorId: GROK,
      at: daysAgo(n % 3),
      closureReason: 'FP_REGLA_MAL_AFINADA' as const,
      decisionGroupId: null,
      priority: 'P4' as const,
      ruleKey: RULE,
      fingerprint: FP,
      level: 'fine' as const,
      normalizerVersion: '2',
      components: {},
    }));
    const alone = evaluateEligibility(single, 0, NOW);
    expect(alone.eligible).toBe(false);
    expect(alone.missing).toEqual(expect.arrayContaining(['DISTINCT_ANALYSTS', 'CONFIRMATIONS']));
    const mixed = [
      ...single.slice(0, 3),
      ...single.slice(3).map((row) => ({ ...row, actorId: DUET })),
      { ...single[0]!, alertId: 'h1', actorId: 'ana', at: daysAgo(2) },
    ];
    const eligibility = evaluateEligibility(mixed, 0, NOW);
    expect(eligibility).toMatchObject({ eligible: true, distinctAnalysts: 3, confirmations: 5 });
    expect(evaluateEligibility(mixed, 1, NOW).missing).toContain('TRUE_POSITIVE_SEEN');
  });

  it('los motivos no aprendibles de agente (duplicada, caducada, datos erróneos) no cuentan', async () => {
    for (const [index, reason] of (
      ['DUPLICADA', 'EXPIRADA_SIN_ACTIVIDAD', 'FP_DATOS_ERRONEOS'] as const
    ).entries()) {
      for (let n = 0; n < 3; n += 1) {
        seedClosure(soc, `x${index}-${n}`, n % 2 ? GROK : DOT, daysAgo(n + 1), 'agent', reason);
      }
    }
    expect(await refresh(true)).toMatchObject({ ok: true, value: { candidatesCreated: 0 } });
  });
});

describe('N20 · firmas de agentes', () => {
  const PROTECTED = new Set(['cloudflare:waf-scan']);

  it('un agente designado firma con la separación de funciones de una persona', () => {
    const designated = [...HUMANS, GROK, DUET];
    // Grok cerró alertas de origen: no firma.
    expect(checkApproval(pattern(), GROK, designated, null)).toEqual({
      ok: false,
      code: 'APPROVER_CLOSED_ORIGIN_ALERTS',
    });
    expect(checkApproval(pattern(), DUET, designated, null)).toMatchObject({
      ok: true,
      stage: 'first',
      next: 'pending_second_approval',
    });
    const pending = pattern({ status: 'pending_second_approval', originClosers: ['ana'] });
    expect(checkApproval(pending, DUET, designated, DUET)).toEqual({
      ok: false,
      code: 'SAME_APPROVER_TWICE',
    });
    expect(checkApproval(pending, GROK, designated, DUET)).toMatchObject({
      ok: true,
      stage: 'second',
      next: 'approved',
    });
  });

  it('Dot (no designado) nunca firma', () => {
    expect(checkApproval(pattern(), DOT, [...HUMANS, GROK, DUET], null)).toEqual({
      ok: false,
      code: 'NOT_A_DESIGNATED_APPROVER',
    });
  });

  it('vetos de agente: alto impacto, nunca suprimir y TP visto; las personas no cambian', () => {
    const designated = [...HUMANS, DUET];
    const highImpact = pattern({ ruleKey: 'm365:100502' });
    expect(agentApprovalVeto(highImpact, DUET, undefined)).toBe('HIGH_IMPACT_RULE');
    expect(checkApproval(highImpact, DUET, designated, null)).toEqual({
      ok: false,
      code: 'HIGH_IMPACT_RULE',
    });
    const scan = pattern({ ruleKey: 'cloudflare:waf-scan' });
    expect(checkApproval(scan, DUET, designated, null, { protectedRules: PROTECTED })).toEqual({
      ok: false,
      code: 'PROTECTED_RULE',
    });
    expect(
      checkApproval(pattern({ truePositiveSeen: 1 }), DUET, designated, null, {
        protectedRules: PROTECTED,
      }),
    ).toEqual({ ok: false, code: 'TRUE_POSITIVE_SEEN' });
    // Una persona designada conserva el comportamiento anterior.
    expect(
      checkApproval(scan, 'lead-a', designated, null, { protectedRules: PROTECTED }),
    ).toMatchObject({ ok: true });
    expect(agentApprovalVeto(scan, 'lead-a', PROTECTED)).toBeUndefined();
  });

  it('los agentes designados cuentan para la compuerta de aprobadores', () => {
    const snapshot = readinessSnapshotFrom({
      closureReasonRequired: true,
      approvers: [GROK, DUET],
      closedAlertsWithoutOrigin: 0,
      sourceCoverage: new Map(),
      collidingRuleKeys: new Set(),
      currentNormalizerVersion: '2',
    });
    expect(snapshot.designatedApprovers).toBe(2);
  });

  it('ciclo completo: evidencia humana + Grok, firmas de Duet y otra persona; veto auditado', async () => {
    const soc = new InMemorySoc();
    let sequence = 0;
    const deps: SocDependencies = {
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: {
        next: () => {
          sequence += 1;
          return `0199bf22-0000-7000-8000-${sequence.toString().padStart(12, '0')}`;
        },
      },
    };
    seedClosure(soc, 'g1', GROK, daysAgo(1), 'agent');
    seedClosure(soc, 'g2', GROK, daysAgo(2), 'agent');
    seedClosure(soc, 'h1', 'ana', daysAgo(1), 'human');
    seedClosure(soc, 'h2', 'ana', daysAgo(3), 'human');
    seedClosure(soc, 'h3', 'beto', daysAgo(3), 'human');
    const refreshed = await refreshLearningPatterns(deps, soc, {
      tenantId: TENANT,
      readiness: readySnapshot(),
      agentAnalysts: true,
      correlationId: 'corr',
    });
    expect(refreshed).toMatchObject({ ok: true, value: { candidatesCreated: 1 } });
    const designated = [...HUMANS, GROK, DUET];
    const sign = async (actor: Actor, protectedRules?: ReadonlySet<string>) => {
      const current = [...soc.patternRows.values()][0]!;
      return approveLearningPattern(deps, {
        actor,
        patternId: current.id,
        expectedRevision: current.revision,
        comment: 'Evidencia consistente: mismo job de respaldo documentado.',
        designatedApprovers: designated,
        ...(protectedRules ? { protectedRules } : {}),
        correlationId: 'corr-sign',
      });
    };
    expect(await sign(agent(GROK))).toMatchObject({
      ok: false,
      reason: 'APPROVER_CLOSED_ORIGIN_ALERTS',
    });
    expect(await sign(agent(DUET), new Set([RULE]))).toMatchObject({
      ok: false,
      reason: 'PROTECTED_RULE',
    });
    expect(await sign(agent(DUET))).toMatchObject({
      ok: true,
      value: { status: 'pending_second_approval' },
    });
    const lead: Actor = {
      subjectId: 'lead-a',
      tenantId: TENANT,
      sessionId: 'sess-lead',
      roles: ['b89.soc.lead'],
      capabilities: capabilitiesForRoles(['b89.soc.lead']),
    };
    expect(await sign(lead)).toMatchObject({ ok: true, value: { status: 'approved' } });
    expect(soc.approvalRows.map((row) => [row.stage, row.approverId])).toEqual([
      ['first', DUET],
      ['second', 'lead-a'],
    ]);
  });
});

describe('N20 · habilitación por regla por agentes', () => {
  it('vetos de agente en la capa 2; personas sin cambios', () => {
    const protectedRules = new Set(['cloudflare:waf-scan']);
    expect(agentEnablementVeto(DUET, 'm365:100502', protectedRules)).toBe('HIGH_IMPACT_RULE');
    expect(agentEnablementVeto(DUET, 'cloudflare:waf-scan', protectedRules)).toBe('PROTECTED_RULE');
    expect(agentEnablementVeto(DUET, RULE, protectedRules)).toBeUndefined();
    expect(agentEnablementVeto('lead-a', 'cloudflare:waf-scan', protectedRules)).toBeUndefined();
  });

  it('pedir y aprobar: dos firmantes distintos; un agente no pide una regla protegida', async () => {
    const soc = new InMemorySoc();
    let sequence = 0;
    const deps: SocDependencies = {
      unitOfWork: soc,
      clock: { now: () => NOW },
      ids: {
        next: () => {
          sequence += 1;
          return `0199bf22-0000-7000-8000-${sequence.toString().padStart(12, '0')}`;
        },
      },
    };
    const designated = [GROK, DUET, DOT];
    const governed = (subject: string) => ({
      actor: agent(subject),
      designatedApprovers: designated,
      protectedRules: new Set(['cloudflare:waf-scan']),
      correlationId: 'corr',
    });
    expect(
      await requestRuleEnablement(deps, {
        ...governed(DOT),
        ruleKey: 'cloudflare:waf-scan',
        mode: 'active',
        reason: 'Regla protegida: debe negarse.',
        expiresInDays: 30,
      }),
    ).toMatchObject({ ok: false, reason: 'PROTECTED_RULE' });
    const asked = await requestRuleEnablement(deps, {
      ...governed(DOT),
      ruleKey: RULE,
      mode: 'active',
      reason: 'Patrones activos que cumplen la política.',
      expiresInDays: 30,
    });
    if (!asked.ok) throw new Error(asked.reason);
    expect(
      await approveRuleEnablement(deps, {
        ...governed(DOT),
        id: asked.value.id,
        expectedRevision: asked.value.revision,
      }),
    ).toMatchObject({ ok: false, reason: 'SAME_APPROVER_TWICE' });
    expect(
      await approveRuleEnablement(deps, {
        ...governed(GROK),
        id: asked.value.id,
        expectedRevision: asked.value.revision,
      }),
    ).toMatchObject({ ok: true, value: { status: 'approved', approvedBy: GROK } });
  });
});
