/**
 * Autonomía L1 de los agentes SOC por MCP (docs/soc-learning/35, decisión N16).
 *
 * Grok, Duet y Dot inician sesión con su cuenta persistente (N15) y operan como un L1: cierran y
 * reabren alertas sin consola. Todo lo que se puede deshacer lo hacen solos; la contención sigue
 * en B89 Respond con aprobación humana. Las guardas viven AQUÍ, en el servidor, no en el prompt:
 *
 * - Interruptor del despliegue `B89_AGENT_TRIAGE_ENABLED` (apagado por defecto) y capacidad
 *   `alerts.triage`. Solo cuentas de agente (`b89-agent:`): una persona usa la consola.
 * - Motivo de catálogo, justificación ≥ 20 caracteres y referencia a evidencia en cada cierre.
 * - Nunca una alerta vinculada a un incidente ni asignada a una persona u otro agente (la de una
 *   cuenta de servicio, como el Analista IA, se asume); nunca las reglas
 *   protegidas (`ACTION_HARD_GUARDS.neverAutoCloseRuleIds`).
 * - P1/P2 como falso positivo solo con CONFIRMACIÓN CRUZADA: el Analista IA investigó la misma
 *   alerta por su cuenta y concluyó falso positivo verificado, con modelo y confianza alta. Si aún
 *   no hay veredicto, se encola la investigación y el agente reintenta después.
 * - `DUPLICADA` exige la original: misma regla y mismo grupo de huella fina (o misma entidad), y
 *   nunca una duplicada de prioridad más alta que su original.
 * - `EXPIRADA_SIN_ACTIVIDAD` solo P3/P4, con 30 días de antigüedad y 7 sin repeticiones.
 * - Cupo de escrituras por cuenta (N19): 30 por minuto, 300 por hora y 3000 por día, más un techo
 *   global de la pasarela; contadores en PostgreSQL compartidos entre procesos y reinicios.
 * - Auditoría append-only por los casos de uso del SOC; origen `agent` (closure.ts): alimenta el
 *   motor de aprendizaje solo con `B89_LEARNING_AGENT_ANALYSTS=true` (decisión N20).
 */

import type { Actor } from '@b89/access';
import { ACTION_HARD_GUARDS, type ToolOutcome } from '@b89/assistant';
import {
  executeAlertCommand,
  isAgentSubject,
  type Alert,
  type ClosureReason,
  type EvidenceRef,
} from '@b89/soc';

import {
  AGENT_RATE_LIMIT_DEFAULTS,
  AgentRateLimiter,
  rateDetail,
  sharedAgentRateLimiter,
  type RateDecision,
  type RateMeter,
} from '../agents/agent-rate-limit.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';

export const AGENT_CLOSE_REASONS = [
  'FP_ACTIVIDAD_LEGITIMA_CONOCIDA',
  'FP_REGLA_MAL_AFINADA',
  'FP_DATOS_ERRONEOS',
  'DUPLICADA',
  'EXPIRADA_SIN_ACTIVIDAD',
  'TP_REAL',
  'TP_BENIGNO_PRUEBA_O_PENTEST',
  'TP_RIESGO_ACEPTADO',
] as const satisfies readonly ClosureReason[];
export type AgentCloseReason = (typeof AGENT_CLOSE_REASONS)[number];

export const AGENT_TRIAGE_LIMITS = Object.freeze({
  /** Referencia; los topes efectivos los fija `B89_AGENT_GATEWAY_RATE_LIMITS` (agent-rate-limit). */
  perHour: AGENT_RATE_LIMIT_DEFAULTS.writes_per_hour,
  perDay: AGENT_RATE_LIMIT_DEFAULTS.writes_per_day,
  expiredMinAgeDays: 30,
  expiredQuietDays: 7,
  statementMin: 20,
  statementMax: 2_000,
  evidenceRefsMax: 8,
});

const DAY_MS = 86_400_000;
const PRIORITY_RANK: Readonly<Record<string, number>> = { P1: 1, P2: 2, P3: 3, P4: 4 };
const EVIDENCE_KINDS = new Set<EvidenceRef['kind']>([
  'alert',
  'incident',
  'investigation',
  'url',
  'ticket',
]);

/**
 * Cupo de escrituras de los agentes (N19): ráfaga por minuto, hora y día por cuenta y techo global
 * de la pasarela. Los contadores los lleva `AgentRateLimiter` (PostgreSQL compartido entre procesos
 * y reinicios; memoria del proceso solo en pruebas o en modo degradado).
 */
export class AgentActionBudget {
  private readonly source: () => AgentRateLimiter;

  /**
   * `sharedAgentRateLimiter` (o cualquier fuente): el limitador del proceso, resuelto en cada uso.
   * Un `AgentRateLimiter`: ese. Sin argumento o con topes (`perMinute`, `perHour`, `perDay`,
   * `gatewayPerHour`): un limitador propio en memoria (pruebas).
   */
  public constructor(
    limits?:
      | AgentRateLimiter
      | (() => AgentRateLimiter)
      | Partial<{
          readonly perMinute: number;
          readonly perHour: number;
          readonly perDay: number;
          readonly gatewayPerHour: number;
        }>,
    private readonly meter?: RateMeter,
  ) {
    if (limits instanceof AgentRateLimiter) {
      this.source = () => limits;
    } else if (typeof limits === 'function') {
      this.source = limits;
    } else {
      const own = new AgentRateLimiter({
        limits: {
          ...AGENT_RATE_LIMIT_DEFAULTS,
          writes_per_minute: limits?.perMinute ?? AGENT_RATE_LIMIT_DEFAULTS.writes_per_minute,
          writes_per_hour: limits?.perHour ?? AGENT_RATE_LIMIT_DEFAULTS.writes_per_hour,
          writes_per_day: limits?.perDay ?? AGENT_RATE_LIMIT_DEFAULTS.writes_per_day,
          gateway_writes_per_hour:
            limits?.gatewayPerHour ?? AGENT_RATE_LIMIT_DEFAULTS.gateway_writes_per_hour,
        },
        log: () => undefined,
      });
      this.source = () => own;
    }
  }

  /** El mismo cupo, anotando cada decisión en `meter` (cabeceras de la respuesta HTTP). */
  public metered(meter: RateMeter): AgentActionBudget {
    return new AgentActionBudget(this.source(), meter);
  }

  /** Consume una escritura si hay cupo en todas las ventanas; si no, dice cuál se agotó. */
  public async take(subjectId: string, nowMs: number): Promise<RateDecision> {
    const decision = await this.source().writes(subjectId, nowMs);
    this.meter?.record(decision);
    return decision;
  }
}

/** Negativa estándar al agotar el cupo de escrituras: código, cupo y cuándo reintentar. */
export function budgetRefusal(decision: Extract<RateDecision, { ok: false }>): ToolOutcome {
  return {
    ok: false,
    error: `AGENT_BUDGET_EXCEEDED: se alcanzó el cupo de cambios de esta cuenta (${decision.bucket}); detente y reintenta después de ${decision.retryAfterSeconds} s. ${rateDetail(decision)}`,
  };
}

const SHARED_BUDGET = new AgentActionBudget(sharedAgentRateLimiter);

/** Cupo compartido por todas las escrituras de un agente (cierres, reaperturas, escalamientos). */
export function sharedAgentBudget(): AgentActionBudget {
  return SHARED_BUDGET;
}

export interface AgentCloseInput {
  readonly alertId: string;
  readonly reason: AgentCloseReason;
  readonly statement: string;
  readonly duplicateOf?: string;
  readonly evidenceRefs?: readonly EvidenceRef[];
  /** Dato que prueba la legitimidad (p. ej. `process.sha256`); exigido por el dominio en FP conocido. */
  readonly legitimacyField?: string;
}

export interface AgentTriageActions {
  closeAlert(input: AgentCloseInput): Promise<ToolOutcome>;
  reopenAlert(input: {
    readonly alertId: string;
    readonly statement: string;
  }): Promise<ToolOutcome>;
}

/**
 * Asignación que un agente puede asumir: la de una cuenta de servicio (`svc:`, p. ej. el Analista
 * IA). Nunca la de una persona ni la de otro agente.
 */
export function isServiceAssignee(assigneeId: string): boolean {
  return assigneeId.startsWith('svc:');
}

const refuse = (code: string, error: string): ToolOutcome => ({
  ok: false,
  error: `${code}: ${error}`,
});

/** Acciones de triage del agente, o `undefined` si esta sesión no puede usarlas. */
export function agentTriageActions(
  runtime: Pick<
    SecOpsRuntime,
    'tenantId' | 'soc' | 'analyst' | 'governedAssistant' | 'socDependencies' | 'now'
  >,
  actor: Actor,
  correlationId: string,
  budget: AgentActionBudget = SHARED_BUDGET,
): AgentTriageActions | undefined {
  const host = runtime.analyst;
  if (
    runtime.governedAssistant ||
    !host ||
    host.config.agentTriage !== true ||
    !isAgentSubject(actor.subjectId) ||
    !actor.capabilities.has('alerts.triage') ||
    actor.tenantId !== runtime.tenantId
  ) {
    return undefined;
  }
  const tenantId = runtime.tenantId;

  const load = async (alertId: string): Promise<Alert | undefined> => {
    const alert = await runtime.soc.alertById(tenantId, alertId);
    return alert && alert.tenantId === tenantId ? alert : undefined;
  };

  const run = async (alert: Alert, command: Parameters<typeof executeAlertCommand>[1]['command']) =>
    executeAlertCommand(runtime.socDependencies(), {
      actor,
      alertId: alert.id,
      correlationId,
      command,
    });

  /** Confirmación cruzada de un P1/P2: veredicto propio del Analista IA sobre la misma alerta. */
  const crossConfirmation = async (
    alert: Alert,
  ): Promise<
    | { readonly ok: true; readonly investigationId: string }
    | { readonly ok: false; readonly outcome: ToolOutcome }
  > => {
    if (!host.enabled) {
      return {
        ok: false,
        outcome: refuse(
          'CROSS_CONFIRMATION_UNAVAILABLE',
          'el Analista IA está apagado; un P1/P2 no se cierra sin un segundo veredicto.',
        ),
      };
    }
    const { job } = await host.enqueueAlert(alert, { source: 'backlog' });
    const result = job.result;
    if (job.status === 'queued' || job.status === 'running') {
      return {
        ok: false,
        outcome: refuse(
          'CROSS_CONFIRMATION_PENDING',
          `el Analista IA está investigando esta alerta (expediente ${job.id}); reintenta cuando termine.`,
        ),
      };
    }
    const confirmed =
      result !== null &&
      result.verified &&
      result.verdict === 'likely_false_positive' &&
      result.confidence === 'high' &&
      job.inference !== null &&
      job.inference !== 'none' &&
      !result.deterministic.reasons.includes('RULE_ASSESSMENT_RISK');
    if (!confirmed) {
      return {
        ok: false,
        outcome: refuse(
          'CROSS_CONFIRMATION_DISAGREES',
          `el Analista IA no confirma falso positivo con confianza alta (expediente ${job.id}); el caso pasa a una persona.`,
        ),
      };
    }
    return { ok: true, investigationId: job.id };
  };

  const sameFineGroup = async (left: Alert, right: Alert): Promise<boolean> => {
    if (left.ruleId === null || left.ruleId !== right.ruleId) return false;
    const groupOf = runtime.soc.alertGroupOf?.bind(runtime.soc);
    if (groupOf) {
      const [a, b] = await Promise.all([groupOf(tenantId, left.id), groupOf(tenantId, right.id)]);
      if (a && b) return a.id === b.id && a.level === 'fine';
    }
    const entity = (alert: Alert) => [...alert.entityRefs].sort().join('|');
    return left.entityRefs.length > 0 && entity(left) === entity(right);
  };

  return {
    async closeAlert(input) {
      const alert = await load(input.alertId);
      if (!alert) return refuse('NOT_FOUND', 'la alerta no existe en este tenant.');
      if (alert.status === 'closed')
        return { ok: true, data: { alertId: alert.id, status: 'closed', changed: false } };
      if (alert.incidentId)
        return refuse('ALERT_LINKED', 'la alerta pertenece a un incidente: se trabaja allí.');
      if (
        alert.assigneeId &&
        alert.assigneeId !== actor.subjectId &&
        !isServiceAssignee(alert.assigneeId)
      ) {
        return refuse('ALREADY_HANDLED', 'la alerta está asignada a otra persona o agente.');
      }
      if (
        alert.ruleId !== null &&
        ACTION_HARD_GUARDS.neverAutoCloseRuleIds.includes(alert.ruleId)
      ) {
        return refuse('PROTECTED_RULE', 'esta regla exige decisión humana por política del dueño.');
      }
      const statement = input.statement.trim();
      if (
        statement.length < AGENT_TRIAGE_LIMITS.statementMin ||
        statement.length > AGENT_TRIAGE_LIMITS.statementMax
      ) {
        return refuse(
          'STATEMENT_INVALID',
          `la justificación debe tener entre ${AGENT_TRIAGE_LIMITS.statementMin} y ${AGENT_TRIAGE_LIMITS.statementMax} caracteres.`,
        );
      }
      const refs: EvidenceRef[] = (input.evidenceRefs ?? [])
        .filter((ref) => EVIDENCE_KINDS.has(ref.kind))
        .slice(0, AGENT_TRIAGE_LIMITS.evidenceRefsMax);

      const nowMs = runtime.now().getTime();
      const fpReason =
        input.reason === 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA' ||
        input.reason === 'FP_REGLA_MAL_AFINADA' ||
        input.reason === 'FP_DATOS_ERRONEOS';

      if (input.reason === 'DUPLICADA') {
        if (!input.duplicateOf || input.duplicateOf === alert.id) {
          return refuse('DUPLICATE_OF_REQUIRED', 'indica la alerta original en duplicateOf.');
        }
        const original = await load(input.duplicateOf);
        if (!original) return refuse('DUPLICATE_OF_NOT_FOUND', 'la alerta original no existe.');
        if ((PRIORITY_RANK[alert.priority] ?? 0) < (PRIORITY_RANK[original.priority] ?? 5)) {
          return refuse(
            'DUPLICATE_HIGHER_PRIORITY',
            'una duplicada no puede ser más grave que su original.',
          );
        }
        if (!(await sameFineGroup(alert, original))) {
          return refuse(
            'DUPLICATE_NOT_SAME_FINGERPRINT',
            'la original no comparte regla y huella fina.',
          );
        }
        refs.unshift({ kind: 'alert', ref: original.id });
      } else if (input.reason === 'EXPIRADA_SIN_ACTIVIDAD') {
        if (alert.priority !== 'P3' && alert.priority !== 'P4') {
          return refuse('EXPIRY_PRIORITY', 'solo caducan P3 y P4.');
        }
        const group = await runtime.soc.alertGroupOf?.(tenantId, alert.id);
        const lastSeen = Math.max(alert.occurredAt.getTime(), group?.lastSeenAt.getTime() ?? 0);
        if (nowMs - alert.createdAt.getTime() < AGENT_TRIAGE_LIMITS.expiredMinAgeDays * DAY_MS) {
          return refuse(
            'EXPIRY_TOO_RECENT',
            `la alerta tiene menos de ${AGENT_TRIAGE_LIMITS.expiredMinAgeDays} días.`,
          );
        }
        if (nowMs - lastSeen < AGENT_TRIAGE_LIMITS.expiredQuietDays * DAY_MS) {
          return refuse(
            'EXPIRY_STILL_ACTIVE',
            `hubo repeticiones en los últimos ${AGENT_TRIAGE_LIMITS.expiredQuietDays} días.`,
          );
        }
        refs.unshift({ kind: 'alert', ref: alert.id });
      } else if (
        fpReason &&
        (alert.priority === 'P1' || alert.priority === 'P2') &&
        host.config.agentCrossConfirmation !== false
      ) {
        const confirmation = await crossConfirmation(alert);
        if (!confirmation.ok) return confirmation.outcome;
        refs.unshift({ kind: 'investigation', ref: confirmation.investigationId });
      }
      if (refs.length === 0)
        return refuse('EVIDENCE_REQUIRED', 'el cierre exige al menos una referencia a evidencia.');
      const spent = await budget.take(actor.subjectId, nowMs);
      if (!spent.ok) return budgetRefusal(spent);

      let current = alert;
      if (current.assigneeId !== null && current.assigneeId !== actor.subjectId) {
        // Tomada por una cuenta de servicio (p. ej. el Analista IA): el agente la asume antes de
        // clasificarla, porque el triaje exige ser quien la tiene asignada.
        const taken = await run(current, {
          name: 'assign',
          assigneeId: actor.subjectId,
          expectedRevision: current.revision,
        });
        if (!taken.ok) return refuse(taken.reason, 'no se pudo tomar la alerta.');
        current = taken.value;
      } else if (current.status === 'new') {
        const acknowledged = await run(current, {
          name: 'acknowledge',
          expectedRevision: current.revision,
        });
        if (!acknowledged.ok) return refuse(acknowledged.reason, 'no se pudo tomar la alerta.');
        current = acknowledged.value;
      }
      // Verdadero positivo (N21, dueño SOC 2026-12-21): TP_REAL con veredicto true_positive; prueba
      // autorizada o riesgo aceptado con benign (exigen ticket o URL que lo autorice).
      const tpVerdict =
        input.reason === 'TP_REAL'
          ? ('true_positive' as const)
          : input.reason === 'TP_BENIGNO_PRUEBA_O_PENTEST' || input.reason === 'TP_RIESGO_ACEPTADO'
            ? ('benign' as const)
            : undefined;
      if (tpVerdict && current.status === 'acknowledged') {
        const triaged = await run(current, {
          name: 'triage',
          verdict: tpVerdict,
          note: statement,
          expectedRevision: current.revision,
        });
        if (!triaged.ok) return refuse(triaged.reason, 'no se pudo clasificar la alerta.');
        current = triaged.value;
      }
      if (fpReason && current.status === 'acknowledged') {
        const triaged = await run(current, {
          name: 'triage',
          verdict: 'false_positive',
          note: statement,
          expectedRevision: current.revision,
        });
        if (!triaged.ok) return refuse(triaged.reason, 'no se pudo clasificar la alerta.');
        current = triaged.value;
      }
      const closed = await run(current, {
        name: 'close',
        note: statement,
        expectedRevision: current.revision,
        closure: {
          reason: input.reason,
          justification: {
            evidenceType: 'log_correlation',
            statement,
            ...(input.reason === 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA'
              ? { legitimacyField: input.legitimacyField ?? 'agent.investigation' }
              : {}),
          },
          evidenceRefs: refs.filter(
            (ref, index) =>
              refs.findIndex((other) => other.kind === ref.kind && other.ref === ref.ref) === index,
          ),
        },
      });
      if (!closed.ok) return refuse(closed.reason, 'el dominio rechazó el cierre.');
      return {
        ok: true,
        data: {
          alertId: closed.value.id,
          status: closed.value.status,
          reason: input.reason,
          changed: true,
        },
        citations: [{ kind: 'alert', id: closed.value.id, label: `Alerta ${closed.value.id}` }],
      };
    },

    async reopenAlert(input) {
      const alert = await load(input.alertId);
      if (!alert) return refuse('NOT_FOUND', 'la alerta no existe en este tenant.');
      if (alert.status !== 'closed')
        return { ok: true, data: { alertId: alert.id, status: alert.status, changed: false } };
      const statement = input.statement.trim();
      if (
        statement.length < AGENT_TRIAGE_LIMITS.statementMin ||
        statement.length > AGENT_TRIAGE_LIMITS.statementMax
      ) {
        return refuse(
          'STATEMENT_INVALID',
          'explica qué elemento nuevo justifica reabrir (20 a 2000 caracteres).',
        );
      }
      const spent = await budget.take(actor.subjectId, runtime.now().getTime());
      if (!spent.ok) return budgetRefusal(spent);
      const reopened = await run(alert, {
        name: 'reopen',
        expectedRevision: alert.revision,
        note: statement,
      });
      if (!reopened.ok) return refuse(reopened.reason, 'el dominio rechazó la reapertura.');
      return {
        ok: true,
        data: { alertId: reopened.value.id, status: reopened.value.status, changed: true },
        citations: [{ kind: 'alert', id: reopened.value.id, label: `Alerta ${reopened.value.id}` }],
      };
    },
  };
}
