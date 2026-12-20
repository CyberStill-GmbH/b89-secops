/**
 * Autonomía L1 (docs/soc-learning/35, decisión N16): cierre por veredicto verificado del modelo,
 * confirmación cruzada para P1/P2, reglas protegidas y control de calidad de cierres automáticos.
 */

import { describe, expect, it } from 'vitest';

import {
  ACTION_HARD_GUARDS,
  autoCloseNeedsQa,
  closeBenignNote,
  closeBenignPath,
  planActions,
  POLICY_VERSION,
  qaBucket,
  type ActionPlanContext,
  type AnalystSettings,
  type EvidenceBundle,
  type InvestigationJob,
  type InvestigationPriority,
  type InvestigationResult,
} from '../src/investigations/index.js';
import { alert, AUTONOMOUS, BASE, bundle, TENANT } from './investigations-fixtures.js';

const OPEN: AnalystSettings = { ...AUTONOMOUS, closeBenign: { maxPriority: 'P1', minHistory: 5 } };
const BENIGN_HISTORY = { total: 25, falsePositive: 25, truePositive: 0, open: 0 };

function jobOf(
  priority: InvestigationPriority,
  id = '00000000-0000-4000-8000-00000000a001',
): InvestigationJob {
  return {
    id,
    tenantId: TENANT,
    subject: { kind: 'alert', id: 'alert-1', title: 'Repetición habitual', ruleId: 'rule-100' },
    alertIds: ['alert-1'],
    priority,
    trigger: 'system',
    source: 'backlog',
    initiatedBy: null,
    idempotencyKey: 'k',
    fingerprint: 'f'.repeat(64),
    policyVersion: POLICY_VERSION,
    status: 'running',
    stage: 'writing',
    inference: null,
    attempt: 1,
    availableAt: new Date(BASE),
    leaseUntil: new Date(BASE + 60_000),
    fencingToken: 1,
    cancelRequested: false,
    lastErrorCode: null,
    result: null,
    plannedStatus: null,
    evidence: null,
    createdAt: new Date(BASE),
    updatedAt: new Date(BASE),
    startedAt: new Date(BASE),
    finishedAt: null,
    revision: 2,
  };
}

function falsePositive(overrides: Partial<InvestigationResult> = {}): InvestigationResult {
  return {
    summary: 'Tarea programada conocida del equipo de TI.',
    verdict: 'likely_false_positive',
    confidence: 'high',
    recommendedPriority: 'P4',
    facts: [{ text: 'Hecho', citations: ['alert-1'] }],
    inferences: [],
    gaps: [],
    nextSteps: [],
    citations: [{ kind: 'alert', id: 'alert-1', label: 'Alerta' }],
    verified: true,
    deterministic: { reasons: ['P2_ROUTINE'] },
    ...overrides,
  };
}

function evidenceOf(
  priority: InvestigationPriority,
  extra: Partial<EvidenceBundle> = {},
): EvidenceBundle {
  return bundle({ alerts: [alert({ priority })], history: BENIGN_HISTORY, ...extra });
}

const MODEL_ON = (inference: 'economy' | 'advanced'): ActionPlanContext => ({
  status: 'completed',
  inference,
  modelVerdictClose: true,
});

describe('autonomía L1 · cierre por veredicto del modelo', () => {
  it('sin el interruptor del despliegue, un veredicto del modelo nunca cierra', () => {
    const context: ActionPlanContext = { status: 'completed', inference: 'advanced' };
    for (const priority of ['P1', 'P2', 'P3', 'P4'] as const) {
      expect(
        closeBenignPath(jobOf(priority), falsePositive(), evidenceOf(priority), OPEN, context),
      ).toBeNull();
    }
  });

  it('P2 se cierra con confirmación cruzada (modelo + valoración por reglas)', () => {
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), evidenceOf('P2'), OPEN, MODEL_ON('economy')),
    ).toBe('CLOSE_CROSS_CONFIRMED');
  });

  it('P2 sin historial benigno: la valoración por reglas no confirma y no se cierra', () => {
    const fresh = evidenceOf('P2', {
      history: { total: 0, falsePositive: 0, truePositive: 0, open: 0 },
    });
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), fresh, OPEN, MODEL_ON('economy')),
    ).toBeNull();
  });

  it('P1 exige el nivel avanzado del modelo además de la confirmación cruzada', () => {
    expect(
      closeBenignPath(jobOf('P1'), falsePositive(), evidenceOf('P1'), OPEN, MODEL_ON('economy')),
    ).toBeNull();
    expect(
      closeBenignPath(jobOf('P1'), falsePositive(), evidenceOf('P1'), OPEN, MODEL_ON('advanced')),
    ).toBe('CLOSE_CROSS_CONFIRMED');
  });

  it('confianza insuficiente o salida no verificada no cierran', () => {
    const job = jobOf('P2');
    const evidence = evidenceOf('P2');
    expect(
      closeBenignPath(
        job,
        falsePositive({ confidence: 'medium' }),
        evidence,
        OPEN,
        MODEL_ON('advanced'),
      ),
    ).toBeNull();
    expect(
      closeBenignPath(
        job,
        falsePositive({ verified: false }),
        evidence,
        OPEN,
        MODEL_ON('advanced'),
      ),
    ).toBeNull();
    expect(
      closeBenignPath(
        jobOf('P4'),
        falsePositive({ confidence: 'medium' }),
        evidenceOf('P4'),
        OPEN,
        MODEL_ON('economy'),
      ),
    ).toBe('CLOSE_MODEL_VERIFIED');
  });

  it('cualquier verdadero positivo previo impide cerrar', () => {
    const withTp = evidenceOf('P2', { history: { ...BENIGN_HISTORY, truePositive: 1 } });
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), withTp, OPEN, MODEL_ON('advanced')),
    ).toBeNull();
  });

  it('respeta la prioridad máxima configurada', () => {
    const onlyP3 = { ...OPEN, closeBenign: { maxPriority: 'P3' as const, minHistory: 5 } };
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), evidenceOf('P2'), onlyP3, MODEL_ON('advanced')),
    ).toBeNull();
  });

  it('las reglas protegidas (remittance por llamada, salida de archivo sensible) nunca se cierran', () => {
    for (const ruleId of ACTION_HARD_GUARDS.neverAutoCloseRuleIds) {
      const evidence = evidenceOf('P1', { alerts: [alert({ priority: 'P1', ruleId })] });
      expect(
        closeBenignPath(jobOf('P1'), falsePositive(), evidence, OPEN, MODEL_ON('advanced')),
      ).toBeNull();
    }
  });

  it('un intento de manipulación dentro de la evidencia impide cerrar', () => {
    const injected = evidenceOf('P2', { promptInjection: true });
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), injected, OPEN, MODEL_ON('advanced')),
    ).toBeNull();
  });

  it('evidencia incompleta o alerta con incidente: no se cierra', () => {
    const incomplete = evidenceOf('P2', {
      completeness: { ...evidenceOf('P2').completeness, complete: false },
    });
    const linked = evidenceOf('P2', { alerts: [alert({ priority: 'P2', incidentId: 'inc-1' })] });
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), incomplete, OPEN, MODEL_ON('advanced')),
    ).toBeNull();
    expect(
      closeBenignPath(jobOf('P2'), falsePositive(), linked, OPEN, MODEL_ON('advanced')),
    ).toBeNull();
  });

  it('la vía determinista sigue limitada a P3/P4', () => {
    expect(ACTION_HARD_GUARDS.closeablePriorities).toEqual(['P3', 'P4']);
    const deterministic = falsePositive({
      confidence: 'medium',
      deterministic: { reasons: ['KNOWN_BENIGN_PATTERN'] },
    });
    expect(
      closeBenignPath(jobOf('P2'), deterministic, evidenceOf('P2'), OPEN, {
        status: 'completed',
        inference: 'none',
      }),
    ).toBeNull();
  });
});

describe('autonomía L1 · plan y control de calidad', () => {
  it('cerrar un P1 avisa de inmediato a una persona', () => {
    const plan = planActions(
      jobOf('P1'),
      falsePositive(),
      evidenceOf('P1'),
      OPEN,
      MODEL_ON('advanced'),
    );
    expect(plan.map((action) => action.kind)).toEqual(['close_benign', 'report', 'request_review']);
    expect(plan[0]).toMatchObject({ reason: 'CLOSE_CROSS_CONFIRMED' });
    expect(plan.at(-1)).toMatchObject({ reason: 'REVIEW_AUTOCLOSE_QA', urgency: 'immediate' });
  });

  it('cerrar un P2 siempre deja revisión de calidad en el resumen, no de inmediato', () => {
    const plan = planActions(
      jobOf('P2'),
      falsePositive(),
      evidenceOf('P2'),
      OPEN,
      MODEL_ON('economy'),
    );
    expect(plan.at(-1)).toMatchObject({ reason: 'REVIEW_AUTOCLOSE_QA', urgency: 'digest' });
  });

  it('P4 nunca pide revisión de calidad y P3 cae en una muestra estable del 5 %', () => {
    expect(autoCloseNeedsQa(jobOf('P4'))).toBe(false);
    let sampled = 0;
    for (let index = 0; index < 2_000; index += 1) {
      const id = `00000000-0000-4000-8000-${index.toString(16).padStart(12, '0')}`;
      if (autoCloseNeedsQa(jobOf('P3', id))) sampled += 1;
      expect(qaBucket(id)).toBe(qaBucket(id));
    }
    expect(sampled).toBeGreaterThan(40);
    expect(sampled).toBeLessThan(170);
  });

  it('la nota del cierre explica la vía sin texto de la alerta', () => {
    const job = { ...jobOf('P2'), result: falsePositive() };
    const note = closeBenignNote(job, 'CLOSE_CROSS_CONFIRMED');
    expect(note).toContain('Confirmación cruzada');
    expect(note).toContain(job.id);
    expect(note.length).toBeLessThanOrEqual(2000);
  });
});
