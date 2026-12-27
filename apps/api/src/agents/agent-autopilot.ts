/**
 * Piloto autónomo de los agentes SOC (docs/soc-learning/37, decisión N18).
 *
 * La pasarela MCP (N17) deja que Grok, Duet y Dot trabajen si un cliente externo los conecta. Sin
 * ese cliente no hacían nada. El piloto los pone a trabajar DENTRO del API, solos y 24/7, con la
 * misma identidad (`b89-agent:`), el mismo carril, el mismo cupo de cambios y las mismas guardas
 * del servidor que usan por MCP. No hay una segunda vía de escritura: todo pasa por
 * `agentTriageActions` y `agentEscalationActions`, que llaman a los casos de uso del SOC.
 *
 * - **Dot · higiene** (determinista, sin modelo, sin costo de inferencia). Recorre el atraso
 *   abierto de la más antigua a la más reciente y cierra solo:
 *   - `DUPLICADA`: repetida de un grupo de huella fina cuya representante (la más reciente abierta)
 *     sigue abierta con el caso. Nunca más grave que la representante.
 *   - `EXPIRADA_SIN_ACTIVIDAD`: P3/P4 con 30 días abiertos y 7 sin repeticiones.
 *   Nunca toca P1, alertas con incidente, asignadas a una persona u otro agente, triadas como
 *   verdadero positivo ni las reglas protegidas.
 * - **Grok (P1/P2) y Duet (P3/P4) · cola de revisión**. Lo que el Analista IA no pudo resolver
 *   quedaba esperando a una persona. Ahora:
 *   - Escalada recomendada en P1/P2 → el agente abre el incidente. Ese es el aviso a la persona
 *     responsable: solo lo crítico llega a alguien.
 *   - Evidencia parcial, falla, presupuesto agotado (al día siguiente) o escalada recomendada en
 *     P3/P4 → una segunda investigación, una sola vez por revisión de la alerta. Si esa segunda
 *     investigación vuelve a recomendar escalar, dos análisis coinciden y el agente escala.
 *   - Muestra de control de calidad, uso sin conciliar, revisión requerida o benigna no cerrable →
 *     se deja a la persona (y, si es P3/P4 y nadie la toca, Dot la caduca después).
 *
 * - **Firmas de aprendizaje** (decisión N20, determinista, sin modelo): Audit (revisor), Grok, Duet
 *   y Dot. Con `B89_LEARNING_AGENT_ANALYSTS=true`, cada `learningIntervalMs` revisan los patrones `candidate` y
 *   `pending_second_approval` y firman los que cumplen la política: nunca reglas protegidas o de alto
 *   impacto, nunca huellas con TP_REAL (también en vivo), nunca con el kill switch, y con la
 *   separación de funciones del dominio (quien cerró alertas de origen no firma; dos firmantes
 *   distintos). Una firma por patrón y pasada: la segunda llega como pronto en la pasada siguiente.
 *   Después, la capa 2: piden y aprueban (otro firmante) la habilitación de las reglas con patrones
 *   activos que cumplen la política.
 *
 * Apagado por defecto (`B89_AGENT_AUTOPILOT_ENABLED`). Requiere además la autonomía L1
 * (`B89_AGENT_TRIAGE_ENABLED`) y el Analista IA. Un agente en `B89_AGENT_GATEWAY_DISABLED` no
 * trabaja aquí ni en la pasarela.
 */

import { randomUUID } from 'node:crypto';

import type { Actor } from '@b89/access';
import {
  ACTION_HARD_GUARDS,
  utcDayStart,
  type InvestigationAction,
  type ToolOutcome,
} from '@b89/assistant';
import { recordAudit } from '@b89/audit';
import { isAgentSubject, type Alert, type AlertGroup, type LearningPattern } from '@b89/soc';

import {
  AGENT_TRIAGE_LIMITS,
  agentTriageActions,
  isServiceAssignee,
  sharedAgentBudget,
  type AgentActionBudget,
} from '../assistant/agent-triage.js';
import { NotificationDispatcher } from '../runtime/notification-dispatcher.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { sessionCapabilities } from '../runtime/secops-runtime.js';
import { agentEscalationActions, laneTriage } from './agent-escalation.js';
import {
  AgentGatewayConfigError,
  parseDisabledAgents,
  type GatewayAgent,
} from './agent-gateway-config.js';
import {
  AGENT_GATEWAY_ROLE,
  AGENT_LANES,
  agentSubjectOf,
  type AgentLane,
} from './agent-gateway.js';
import { BUILTIN_AGENT_FOCUS, BUILTIN_AGENT_LANES, type AgentLaneKind } from './agent-lanes.js';

import {
  activePatterns,
  agentApprovalProblem,
  agentEnablementProblem,
  agentLearningActions,
  firstApproverOf,
  liveTruePositives,
  type AgentLearningRuntime,
} from './agent-learning.js';

/** N20: agentes que pueden firmar en el piloto (si están designados y encendidos). */
const LEARNING_SIGNERS: readonly GatewayAgent[] = [
  'audit@b89.io',
  'grok@b89.io',
  'duet@b89.io',
  'dot@b89.io',
];

/**
 * Orden de preferencia de firmantes (N20, agente revisor): primero Audit, luego el de Grok/Duet que
 * corresponde a la prioridad (Grok P1/P2, Duet el resto), luego el otro, y Dot al final. Así el
 * ciclo queda en Audit + el que no cerró de Grok/Duet; si ambos cerraron, Audit + Dot.
 */
export function signerPreference(
  signers: readonly GatewayAgent[],
  severe: boolean,
): GatewayAgent[] {
  const order: GatewayAgent[] = severe
    ? ['audit@b89.io', 'grok@b89.io', 'duet@b89.io', 'dot@b89.io']
    : ['audit@b89.io', 'duet@b89.io', 'grok@b89.io', 'dot@b89.io'];
  return order.filter((agent) => signers.includes(agent));
}

/**
 * Quién trabaja en el piloto (N21): el primer agente activo del carril pedido. En producción es el
 * registro de agentes (`AgentRegistry`); sin él, los tres agentes de fábrica con su carril fijo.
 */
export interface AutopilotRoster {
  pick(kinds: readonly AgentLaneKind[]): GatewayAgent | undefined;
  laneOf(agent: GatewayAgent): AgentLane | undefined;
  /** Habilitado (registro) y sin el interruptor del host. */
  isActive(agent: GatewayAgent): boolean;
}

export function builtinAutopilotRoster(disabled: ReadonlySet<GatewayAgent>): AutopilotRoster {
  const agents = Object.keys(AGENT_LANES) as (keyof typeof AGENT_LANES)[];
  return {
    pick: (kinds) => {
      for (const kind of kinds) {
        const found =
          agents.find((agent) => BUILTIN_AGENT_LANES[agent] === kind && !disabled.has(agent)) ??
          agents.find(
            (agent) =>
              BUILTIN_AGENT_LANES[agent] === 'full' &&
              BUILTIN_AGENT_FOCUS[agent] === kind &&
              !disabled.has(agent),
          );
        if (found) return found;
      }
      return undefined;
    },
    laneOf: (agent) => (agent in AGENT_LANES ? AGENT_LANES[agent as keyof typeof AGENT_LANES] : undefined),
    isActive: (agent) => agent in AGENT_LANES && !disabled.has(agent),
  };
}

export const AGENT_AUTOPILOT_DEFAULTS = Object.freeze({
  hygieneIntervalMs: 10 * 60_000,
  reviewIntervalMs: 5 * 60_000,
  errorIntervalMs: 5 * 60_000,
  /** Alertas revisadas por pasada de Dot (el cursor sigue en la próxima). */
  hygieneScanPerPass: 5_000,
  /** Cierres por pasada de Dot; el cupo por hora (300) los limita igual. */
  hygieneClosesPerPass: 250,
  /** Ventana de pedidos de revisión del Analista IA que miran Grok y Duet. */
  reviewLookbackMs: 72 * 3_600_000,
  reviewItemsPerPass: 50,
  /** Miembros leídos para elegir la representante de un grupo. */
  groupMembersScan: 101,
  /** N20: cada cuánto Grok y Duet revisan patrones de aprendizaje, y cuántos por pasada. */
  learningIntervalMs: 30 * 60_000,
  learningPatternsPerPass: 20,
});

const DAY_MS = 86_400_000;
const RANK: Readonly<Record<string, number>> = { P1: 1, P2: 2, P3: 3, P4: 4 };
const PROTECTED: ReadonlySet<string> = new Set(ACTION_HARD_GUARDS.neverAutoCloseRuleIds);

/** Revisión que el agente resuelve abriendo el incidente (solo P1/P2). */
const ESCALATION_REVIEWS: ReadonlySet<string> = new Set([
  'REVIEW_ESCALATION_RECOMMENDED',
  'REVIEW_ESCALATION_NOT_VERIFIED',
]);
/** Revisión que el agente resuelve con una segunda investigación (una vez por revisión). */
const REINVESTIGATE_REVIEWS: ReadonlySet<string> = new Set([
  'REVIEW_PARTIAL',
  'REVIEW_FAILED',
  'REVIEW_BUDGET_EXHAUSTED',
]);

export const AUTOPILOT_REVIEW_ROUTES = Object.freeze({
  escalate: [...ESCALATION_REVIEWS],
  reinvestigate: [...REINVESTIGATE_REVIEWS, 'REVIEW_ESCALATION_* (P3/P4, primera vez)'],
  escalateOnSecondOpinion: ['REVIEW_ESCALATION_* (P3/P4, la reinvestigación lo confirma)'],
  human: [
    'REVIEW_AUTOCLOSE_QA',
    'REVIEW_USAGE_UNRECONCILED',
    'REVIEW_REQUIRES_REVIEW',
    'REVIEW_BENIGN_NOT_CLOSEABLE',
    'REVIEW_STATE_CHANGE_NOTICE',
  ],
});

export interface AgentAutopilotConfig {
  readonly enabled: boolean;
  readonly disabled: ReadonlySet<GatewayAgent>;
}

export const DISABLED_AGENT_AUTOPILOT: AgentAutopilotConfig = Object.freeze({
  enabled: false,
  disabled: new Set<GatewayAgent>(),
});

type Environment = Readonly<Record<string, string | undefined>>;

export function loadAgentAutopilotConfig(environment: Environment): AgentAutopilotConfig {
  const flag = environment['B89_AGENT_AUTOPILOT_ENABLED']?.trim();
  if (flag === undefined || flag === '' || flag === 'false') return DISABLED_AGENT_AUTOPILOT;
  if (flag !== 'true') throw new AgentGatewayConfigError('B89_AGENT_AUTOPILOT_ENABLED');
  return Object.freeze({ enabled: true, disabled: parseDisabledAgents(environment) });
}

/** Actor del agente en el piloto: mismo sujeto, rol y capacidades que su token de la pasarela. */
export function autopilotActor(
  agent: GatewayAgent,
  tenantId: string,
  lane?: Pick<AgentLane, 'sessionRole'>,
): Actor {
  const subjectId = agentSubjectOf(agent);
  // N21: el rol sale del carril (analista completo, analista o revisor), igual que en el token.
  const roles = [lane?.sessionRole ?? AGENT_GATEWAY_ROLE];
  return {
    subjectId,
    tenantId,
    sessionId: `autopilot:${agent}`,
    roles,
    capabilities: sessionCapabilities(subjectId, roles),
  };
}

export type AutopilotRuntime = Pick<
  SecOpsRuntime,
  'tenantId' | 'soc' | 'analyst' | 'governedAssistant' | 'socDependencies' | 'now' | 'audit'
> &
  AgentLearningRuntime;

export interface AgentAutopilotOptions {
  readonly budget?: AgentActionBudget;
  /** Registro de agentes (N21); sin él, Grok, Duet y Dot con su carril de fábrica. */
  readonly roster?: AutopilotRoster;
  readonly log?: (
    event: string,
    detail: Readonly<Record<string, string | number | boolean>>,
  ) => void;
  readonly intervals?: Partial<
    Pick<
      typeof AGENT_AUTOPILOT_DEFAULTS,
      'hygieneIntervalMs' | 'reviewIntervalMs' | 'learningIntervalMs'
    >
  >;
}

export interface AutopilotPassReport {
  readonly agent: GatewayAgent | 'review' | 'grok+duet';
  readonly pass?: 'learning';
  readonly scanned: number;
  readonly acted: number;
  readonly outcomes: Readonly<Record<string, number>>;
  readonly stopped?: string;
}

type Decision =
  | { readonly reason: 'DUPLICADA'; readonly original: Alert }
  | { readonly reason: 'EXPIRADA_SIN_ACTIVIDAD' };

/** Una persona (o un agente) es dueña de la alerta: el piloto no la toca. */
function ownedBySomeoneElse(alert: Alert, subjectId: string): boolean {
  return (
    alert.assigneeId !== null &&
    alert.assigneeId !== subjectId &&
    !isServiceAssignee(alert.assigneeId)
  );
}

function codeOf(outcome: ToolOutcome): string {
  if (outcome.ok)
    return (outcome.data as { changed?: boolean } | undefined)?.changed === false
      ? 'UNCHANGED'
      : 'DONE';
  return /^([A-Z_]+):/u.exec(outcome.error)?.[1] ?? 'REFUSED';
}

export class AgentAutopilot {
  private readonly budget: AgentActionBudget;
  private readonly hygiene: NotificationDispatcher | undefined;
  private readonly review: NotificationDispatcher | undefined;
  private readonly learning: NotificationDispatcher | undefined;
  private cursor: { readonly occurredAt: Date; readonly id: string } | undefined;
  private readonly lastReports = new Map<string, AutopilotPassReport>();
  private readonly roster: AutopilotRoster;

  public constructor(
    private readonly runtime: AutopilotRuntime,
    private readonly config: AgentAutopilotConfig,
    private readonly options: AgentAutopilotOptions = {},
  ) {
    this.budget = options.budget ?? sharedAgentBudget();
    this.roster = options.roster ?? builtinAutopilotRoster(config.disabled);
    const intervals = { ...AGENT_AUTOPILOT_DEFAULTS, ...options.intervals };
    if (!config.enabled) return;
    this.hygiene = new NotificationDispatcher({
      drain: async () => (await this.hygienePass()).acted,
      intervalMs: intervals.hygieneIntervalMs,
      errorIntervalMs: AGENT_AUTOPILOT_DEFAULTS.errorIntervalMs,
      onError: () => this.log('agent.autopilot.hygiene.failed', { code: 'HYGIENE_FAILED' }),
    });
    this.review = new NotificationDispatcher({
      drain: async () => (await this.reviewPass()).acted,
      intervalMs: intervals.reviewIntervalMs,
      errorIntervalMs: AGENT_AUTOPILOT_DEFAULTS.errorIntervalMs,
      onError: () => this.log('agent.autopilot.review.failed', { code: 'REVIEW_FAILED' }),
    });
    this.learning = new NotificationDispatcher({
      drain: async () => (await this.learningPass()).acted,
      intervalMs: intervals.learningIntervalMs,
      errorIntervalMs: AGENT_AUTOPILOT_DEFAULTS.errorIntervalMs,
      onError: () => this.log('agent.autopilot.learning.failed', { code: 'LEARNING_FAILED' }),
    });
  }

  public get enabled(): boolean {
    return this.config.enabled;
  }

  /** Último informe de cada pasada (para salud y pruebas); solo conteos. */
  public reports(): readonly AutopilotPassReport[] {
    return [...this.lastReports.values()];
  }

  public start(): void {
    if (!this.config.enabled) return;
    this.hygiene?.start();
    this.review?.start();
    this.learning?.start();
    this.log('agent.autopilot.started', {
      dot: !this.config.disabled.has('dot@b89.io'),
      grok: !this.config.disabled.has('grok@b89.io'),
      duet: !this.config.disabled.has('duet@b89.io'),
      audit: !this.config.disabled.has('audit@b89.io'),
    });
  }

  public async stop(): Promise<void> {
    await Promise.all([this.hygiene?.stop(), this.review?.stop(), this.learning?.stop()]);
  }

  // ── Dot · higiene del atraso ─────────────────────────────────────────────────────────────

  public async hygienePass(): Promise<AutopilotPassReport> {
    // Carril de higiene: Dot de fábrica, o el agente que la consola puso en ese carril.
    const picked = this.config.enabled ? this.roster.pick(['hygiene']) : undefined;
    const agent: GatewayAgent = picked ?? 'dot@b89.io';
    const lane = picked ? this.roster.laneOf(picked) : undefined;
    const outcomes: Record<string, number> = {};
    const report = (scanned: number, acted: number, stopped?: string): AutopilotPassReport => {
      const value = { agent, scanned, acted, outcomes, ...(stopped ? { stopped } : {}) };
      this.lastReports.set(agent, value);
      return value;
    };
    if (!this.config.enabled || !lane || this.config.disabled.has(agent))
      return report(0, 0, 'AGENT_DISABLED');
    const actor = this.actorOf(agent);
    const correlationId = `autopilot-dot-${randomUUID()}`;
    const raw = agentTriageActions(this.runtime, actor, correlationId, this.budget);
    if (!raw) return report(0, 0, 'AGENT_TRIAGE_OFF');
    const triage = laneTriage(raw, lane);

    const tenantId = this.runtime.tenantId;
    const nowMs = this.runtime.now().getTime();
    const representatives = new Map<string, Alert | null>();
    let scanned = 0;
    let acted = 0;
    let stopped: string | undefined;

    while (scanned < AGENT_AUTOPILOT_DEFAULTS.hygieneScanPerPass && !stopped) {
      const page = await this.runtime.soc.listAlerts({
        tenantId,
        status: 'open',
        order: 'oldest',
        ...(this.cursor ? { after: this.cursor } : {}),
      });
      if (page.items.length === 0) {
        this.cursor = undefined; // fin del atraso: la próxima pasada empieza de nuevo
        break;
      }
      const groups =
        (await this.runtime.soc.alertGroupsOf?.(
          tenantId,
          page.items.map((alert) => alert.id),
        )) ?? new Map<string, AlertGroup>();
      for (const alert of page.items) {
        scanned += 1;
        this.cursor = { occurredAt: alert.occurredAt, id: alert.id };
        const decision = await this.decide(
          alert,
          groups.get(alert.id),
          actor.subjectId,
          nowMs,
          representatives,
        );
        if (!decision) continue;
        const statement =
          decision.reason === 'DUPLICADA'
            ? `Dot: repetida de la misma regla y huella fina que ${decision.original.id}, que sigue abierta con el caso. Cierre automático de higiene ${correlationId}.`
            : `Dot: más de ${AGENT_TRIAGE_LIMITS.expiredMinAgeDays} días abierta y sin repeticiones en ${AGENT_TRIAGE_LIMITS.expiredQuietDays} días, sin incidente ni triaje de verdadero positivo. Caducada por higiene ${correlationId}.`;
        const outcome = await triage.closeAlert({
          alertId: alert.id,
          reason: decision.reason,
          statement,
          ...(decision.reason === 'DUPLICADA' ? { duplicateOf: decision.original.id } : {}),
        });
        const code = codeOf(outcome);
        outcomes[`${decision.reason}:${code}`] = (outcomes[`${decision.reason}:${code}`] ?? 0) + 1;
        if (code === 'DONE') acted += 1;
        if (code === 'AGENT_BUDGET_EXCEEDED') stopped = code;
        if (acted >= AGENT_AUTOPILOT_DEFAULTS.hygieneClosesPerPass) stopped ??= 'PASS_LIMIT';
        if (stopped || scanned >= AGENT_AUTOPILOT_DEFAULTS.hygieneScanPerPass) break;
      }
    }
    await this.auditPass(actor, correlationId, 'hygiene', scanned, acted, outcomes, stopped);
    return report(scanned, acted, stopped);
  }

  private async decide(
    alert: Alert,
    group: AlertGroup | undefined,
    subjectId: string,
    nowMs: number,
    representatives: Map<string, Alert | null>,
  ): Promise<Decision | null> {
    if (
      alert.priority === 'P1' ||
      alert.incidentId !== null ||
      ownedBySomeoneElse(alert, subjectId) ||
      alert.verdict === 'true_positive' ||
      (alert.ruleId !== null && PROTECTED.has(alert.ruleId))
    ) {
      return null;
    }
    if (group && group.level === 'fine' && group.tenantId === this.runtime.tenantId) {
      const rep = await this.representativeOf(group, representatives);
      if (
        rep &&
        rep.id !== alert.id &&
        rep.ruleId === alert.ruleId &&
        (RANK[alert.priority] ?? 0) >= (RANK[rep.priority] ?? 5)
      ) {
        return { reason: 'DUPLICADA', original: rep };
      }
    }
    if (alert.priority === 'P3' || alert.priority === 'P4') {
      const lastSeen = Math.max(alert.occurredAt.getTime(), group?.lastSeenAt.getTime() ?? 0);
      const verdictOk =
        alert.verdict === null || alert.verdict === 'false_positive' || alert.verdict === 'benign';
      if (
        verdictOk &&
        nowMs - alert.createdAt.getTime() >= AGENT_TRIAGE_LIMITS.expiredMinAgeDays * DAY_MS &&
        nowMs - lastSeen >= AGENT_TRIAGE_LIMITS.expiredQuietDays * DAY_MS
      ) {
        return { reason: 'EXPIRADA_SIN_ACTIVIDAD' };
      }
    }
    return null;
  }

  /** La más reciente ABIERTA del grupo (o `null`); una lectura por grupo y pasada. */
  private async representativeOf(
    group: AlertGroup,
    cache: Map<string, Alert | null>,
  ): Promise<Alert | null> {
    if (cache.has(group.id)) return cache.get(group.id) ?? null;
    const tenantId = this.runtime.tenantId;
    const ids =
      (await this.runtime.soc.alertGroupMembers?.(
        tenantId,
        group.id,
        AGENT_AUTOPILOT_DEFAULTS.groupMembersScan,
      )) ?? [];
    let best: Alert | null = null;
    for (const id of ids) {
      const member = await this.runtime.soc.alertById(tenantId, id);
      if (!member || member.tenantId !== tenantId || member.status === 'closed') continue;
      if (
        !best ||
        member.occurredAt > best.occurredAt ||
        (member.occurredAt.getTime() === best.occurredAt.getTime() && member.id > best.id)
      ) {
        best = member;
      }
    }
    cache.set(group.id, best);
    return best;
  }

  // ── Grok y Duet · cola de revisión del Analista IA ───────────────────────────────────────

  public async reviewPass(): Promise<AutopilotPassReport> {
    const outcomes: Record<string, number> = {};
    const report = (scanned: number, acted: number, stopped?: string): AutopilotPassReport => {
      const value = {
        agent: 'review' as const,
        scanned,
        acted,
        outcomes,
        ...(stopped ? { stopped } : {}),
      };
      this.lastReports.set('review', value);
      return value;
    };
    const host = this.runtime.analyst;
    if (!this.config.enabled) return report(0, 0, 'AUTOPILOT_OFF');
    if (!host || !host.enabled) return report(0, 0, 'ANALYST_OFF');
    if (this.runtime.governedAssistant) return report(0, 0, 'GOVERNED');
    if (!this.reviewerFor(true)) return report(0, 0, 'AGENT_DISABLED');

    const tenantId = this.runtime.tenantId;
    const now = this.runtime.now();
    const actions = await host.store.actionsBetween(
      tenantId,
      new Date(now.getTime() - AGENT_AUTOPILOT_DEFAULTS.reviewLookbackMs),
      now,
    );
    // Un pedido por trabajo, el más reciente primero.
    const reviews = new Map<string, InvestigationAction>();
    for (const action of actions) {
      if (action.kind !== 'request_review') continue;
      const previous = reviews.get(action.jobId);
      if (!previous || action.at > previous.at) reviews.set(action.jobId, action);
    }

    const correlationId = `autopilot-review-${randomUUID()}`;
    let scanned = 0;
    let acted = 0;
    let stopped: string | undefined;
    const count = (key: string) => {
      outcomes[key] = (outcomes[key] ?? 0) + 1;
    };
    const latest = [...reviews.values()].sort((a, b) => b.at.getTime() - a.at.getTime());
    for (const action of latest) {
      if (acted >= AGENT_AUTOPILOT_DEFAULTS.reviewItemsPerPass) {
        stopped = 'PASS_LIMIT';
        break;
      }
      scanned += 1;
      if (!ESCALATION_REVIEWS.has(action.reason) && !REINVESTIGATE_REVIEWS.has(action.reason)) {
        count(`HUMAN:${action.reason}`);
        continue;
      }
      const job = await host.store.byId(tenantId, action.jobId);
      const alertId = job?.subject.kind === 'alert' ? job.subject.id : job?.alertIds[0];
      if (!job || !alertId) continue;
      const alert = await this.runtime.soc.alertById(tenantId, alertId);
      if (
        !alert ||
        alert.tenantId !== tenantId ||
        alert.status === 'closed' ||
        alert.incidentId !== null
      ) {
        count('SKIP_RESOLVED');
        continue;
      }
      const severe = alert.priority === 'P1' || alert.priority === 'P2';
      if (alert.assigneeId && !isAgentSubject(alert.assigneeId) && !isServiceAssignee(alert.assigneeId)) {
        count('SKIP_HUMAN_OWNER');
        continue;
      }
      const agent = this.reviewerFor(severe);
      const agentLane = agent ? this.roster.laneOf(agent) : undefined;
      if (!agent || !agentLane) {
        count('SKIP_AGENT_DISABLED');
        continue;
      }
      const actor = this.actorOf(agent);
      if (ownedBySomeoneElse(alert, actor.subjectId)) {
        count('SKIP_AGENT_OWNER');
        continue;
      }

      // Segunda opinión: el expediente es la reinvestigación que pidió un agente. Si vuelve a
      // recomendar escalar, dos análisis independientes coinciden y el agente escala también P3/P4
      // (incidente medium/low: queda en la cola, sin aviso inmediato).
      const secondOpinion = job.idempotencyKey?.startsWith('agent-retry:') === true;
      if (ESCALATION_REVIEWS.has(action.reason) && (severe || secondOpinion)) {
        const escalation = agentEscalationActions(
          this.runtime,
          actor,
          agentLane,
          correlationId,
          this.budget,
        );
        const verified = action.reason === 'REVIEW_ESCALATION_RECOMMENDED';
        const analystSummary = (job.result?.summary ?? '')
          .replace(/\s+/gu, ' ')
          .trim()
          .slice(0, 2_400);
        const summary = [
          `${agentLane.label} escala la alerta ${alert.id} (${alert.priority}): el Analista IA recomienda escalar en el expediente ${job.id}${secondOpinion ? ' (segunda investigación pedida por un agente, que confirma la primera)' : ''}${verified ? '' : ', aunque sus citas no se pudieron verificar del todo'}.`,
          analystSummary
            ? `Resumen del analista${verified ? '' : ' (sin verificar)'}: ${analystSummary}`
            : 'El analista no dejó resumen; revisa el expediente.',
        ].join(' ');
        const outcome = await escalation.escalateAlert({
          alertId: alert.id,
          title: `${alert.priority} · ${alert.title}`.slice(0, 160),
          summary,
        });
        const code = codeOf(outcome);
        count(`ESCALATE:${code}`);
        if (code === 'DONE') acted += 1;
        if (code === 'AGENT_BUDGET_EXCEEDED') {
          stopped = code;
          break;
        }
        continue;
      }

      const reinvestigate =
        (REINVESTIGATE_REVIEWS.has(action.reason) && !secondOpinion) ||
        (ESCALATION_REVIEWS.has(action.reason) && !severe);
      if (reinvestigate) {
        // Presupuesto agotado: solo con el día nuevo (el cupo diario se renueva a las 00:00 UTC).
        if (
          action.reason === 'REVIEW_BUDGET_EXHAUSTED' &&
          (job.finishedAt ?? action.at).getTime() >= utcDayStart(now).getTime()
        ) {
          count('WAIT_BUDGET_RESET');
          continue;
        }
        const { created } = await host.enqueueAlert(alert, {
          source: 'backlog',
          // Una sola segunda investigación por revisión de la alerta: si vuelve a la cola de
          // revisión con la misma revisión, queda para la persona (sin bucles).
          idempotencyKey: `agent-retry:${alert.id}:${alert.revision}`,
        });
        count(created ? 'REINVESTIGATE:QUEUED' : 'REINVESTIGATE:ALREADY_TRIED');
        if (created) {
          acted += 1;
          await recordAudit(this.runtime.audit, {
            id: randomUUID(),
            tenantId,
            occurredAt: now,
            actor: { id: actor.subjectId, type: 'service', sessionId: actor.sessionId },
            action: 'agent.autopilot.reinvestigate',
            resource: { type: 'alert', id: alert.id },
            outcome: 'succeeded',
            correlationId,
            metadata: { agent, jobId: job.id, reason: action.reason, priority: alert.priority },
          });
        }
        continue;
      }
      count(`HUMAN:${action.reason}`);
    }
    const auditActor = this.actorOf(this.reviewerFor(true) ?? 'grok@b89.io');
    await this.auditPass(auditActor, correlationId, 'review', scanned, acted, outcomes, stopped);
    return report(scanned, acted, stopped);
  }

  // ── Grok y Duet · firmas de patrones de aprendizaje (N20) ──────────────────────────────────

  public async learningPass(): Promise<AutopilotPassReport> {
    const outcomes: Record<string, number> = {};
    const report = (scanned: number, acted: number, stopped?: string): AutopilotPassReport => {
      const value = {
        agent: 'grok+duet' as const,
        pass: 'learning' as const,
        scanned,
        acted,
        outcomes,
        ...(stopped ? { stopped } : {}),
      };
      this.lastReports.set('learning', value);
      return value;
    };
    const runtime = this.runtime;
    if (!this.config.enabled) return report(0, 0, 'AUTOPILOT_OFF');
    if (runtime.learningEnabled !== true || runtime.learningAgentAnalysts !== true) {
      return report(0, 0, 'LEARNING_AGENTS_OFF');
    }
    const tenantId = runtime.tenantId;
    const signers = LEARNING_SIGNERS.filter(
      (agent) =>
        !this.config.disabled.has(agent) &&
        this.roster.isActive(agent) &&
        this.roster.laneOf(agent)?.canApproveLearning === true &&
        runtime.learningAgentApprovers.includes(agentSubjectOf(agent)),
    );
    if (signers.length === 0) return report(0, 0, 'NO_AGENT_APPROVERS');
    const guards = runtime.learningAgentGuards();
    if (guards.killSwitch) return report(0, 0, 'KILL_SWITCH');
    if (!runtime.soc.listLearningPatterns) return report(0, 0, 'PATTERNS_UNAVAILABLE');

    const limit = AGENT_AUTOPILOT_DEFAULTS.learningPatternsPerPass;
    const waiting: LearningPattern[] = [];
    for (const status of ['pending_second_approval', 'candidate'] as const) {
      const page = await runtime.soc.listLearningPatterns({ tenantId, status, limit });
      waiting.push(...page.items.filter((pattern) => pattern.tenantId === tenantId));
    }
    const truePositives = await liveTruePositives(runtime);
    const correlationId = `autopilot-learning-${randomUUID()}`;
    let scanned = 0;
    let acted = 0;
    let stopped: string | undefined;
    const count = (key: string) => {
      outcomes[key] = (outcomes[key] ?? 0) + 1;
    };
    for (const pattern of waiting.slice(0, limit)) {
      scanned += 1;
      const firstApproverId = await firstApproverOf(runtime, pattern);
      const severe = pattern.priorityCeiling === 'P1' || pattern.priorityCeiling === 'P2';
      const ordered = signerPreference(signers, severe);
      let chosen: GatewayAgent | undefined;
      let firstProblem: string | undefined;
      for (const agent of ordered) {
        const problem = agentApprovalProblem(pattern, {
          subjectId: agentSubjectOf(agent),
          agentApprovers: runtime.learningAgentApprovers,
          killSwitch: guards.killSwitch,
          protectedRules: guards.protectedRules,
          firstApproverId,
          liveTruePositives: truePositives?.get(pattern.fingerprint) ?? 0,
        });
        if (!problem) {
          chosen = agent;
          break;
        }
        firstProblem ??= problem;
      }
      if (!chosen) {
        count(`SKIP:${firstProblem ?? 'NO_SIGNER'}`);
        continue;
      }
      const actor = this.actorOf(chosen);
      const actions = agentLearningActions(
        runtime,
        actor,
        this.roster.laneOf(chosen)!,
        correlationId,
        this.budget,
      );
      if (!actions) {
        stopped = 'LEARNING_AGENTS_OFF';
        break;
      }
      const stage = pattern.status === 'candidate' ? 'primera' : 'segunda';
      const outcome = await actions.approve({
        patternId: pattern.id,
        expectedRevision: pattern.revision,
        comment: `Firma automática (${stage}) del piloto: ${pattern.confirmations} confirmaciones, ${pattern.distinctAlerts} alertas, ${pattern.distinctDays} días y ${pattern.distinctAnalysts} analistas distintos con motivo ${pattern.closureReason}; sin TP_REAL en la huella; regla ${pattern.ruleKey} fuera de las protegidas y de alto impacto. ${correlationId}`,
      });
      const code = codeOf(outcome);
      count(`APPROVE:${code}`);
      if (code === 'DONE') acted += 1;
      if (code === 'AGENT_BUDGET_EXCEEDED') {
        stopped = code;
        break;
      }
    }
    if (!stopped) {
      stopped = await this.enablementStep(signers, guards, correlationId, count, () => {
        acted += 1;
      });
    }
    const auditActor = this.actorOf(signers[0]!);
    await this.auditPass(auditActor, correlationId, 'learning', scanned, acted, outcomes, stopped);
    return report(scanned, acted, stopped);
  }

  /**
   * Capa 2 (N20): para cada regla con patrones activos que cumplen la política, sin habilitación
   * vigente, un firmante pide la habilitación (`active`; el techo del entorno manda) y, en una
   * pasada posterior, otro firmante distinto la aprueba. Una firma por regla y pasada.
   */
  private async enablementStep(
    signers: readonly GatewayAgent[],
    guards: { readonly killSwitch: boolean; readonly protectedRules: ReadonlySet<string> },
    correlationId: string,
    count: (key: string) => void,
    acted: () => void,
  ): Promise<string | undefined> {
    const runtime = this.runtime;
    const tenantId = runtime.tenantId;
    if (!runtime.soc.listRuleEnablements) return undefined;
    const actives = await activePatterns(runtime);
    if (actives.length === 0) return undefined;
    const enablements = await runtime.soc.listRuleEnablements(tenantId);
    const truePositives = await liveTruePositives(runtime);
    const nowMs = runtime.now().getTime();
    const rules = [...new Set(actives.map((pattern) => pattern.ruleKey))].slice(
      0,
      AGENT_AUTOPILOT_DEFAULTS.learningPatternsPerPass,
    );
    for (const ruleKey of rules) {
      const open = enablements.filter(
        (row) =>
          row.ruleKey === ruleKey &&
          row.tenantId === tenantId &&
          row.status !== 'revoked' &&
          row.expiresAt.getTime() > nowMs,
      );
      if (open.some((row) => row.status === 'approved')) {
        count('ENABLEMENT:VIGENTE');
        continue;
      }
      const pending = open.find((row) => row.status === 'pending');
      const severe = actives.some(
        (pattern) =>
          pattern.ruleKey === ruleKey &&
          (pattern.priorityCeiling === 'P1' || pattern.priorityCeiling === 'P2'),
      );
      let chosen: GatewayAgent | undefined;
      let firstProblem: string | undefined;
      for (const agent of signerPreference(signers, severe)) {
        const problem = agentEnablementProblem(ruleKey, {
          subjectId: agentSubjectOf(agent),
          agentApprovers: runtime.learningAgentApprovers,
          killSwitch: guards.killSwitch,
          protectedRules: guards.protectedRules,
          activePatterns: actives,
          requestedBy: pending?.requestedBy ?? null,
          liveTruePositives: truePositives,
        });
        if (!problem) {
          chosen = agent;
          break;
        }
        firstProblem ??= problem;
      }
      if (!chosen) {
        count(`ENABLEMENT_SKIP:${firstProblem ?? 'NO_SIGNER'}`);
        continue;
      }
      const actions = agentLearningActions(
        runtime,
        this.actorOf(chosen),
        this.roster.laneOf(chosen)!,
        correlationId,
        this.budget,
      );
      if (!actions) return 'LEARNING_AGENTS_OFF';
      const outcome = pending
        ? await actions.approveEnablement({
            enablementId: pending.id,
            expectedRevision: pending.revision,
          })
        : await actions.requestEnablement({
            ruleKey,
            mode: 'active',
            reason: `Piloto: la regla tiene patrones activos que cumplen la política, sin TP_REAL, fuera de las reglas protegidas y de alto impacto. ${correlationId}`,
          });
      const code = codeOf(outcome);
      count(`ENABLEMENT_${pending ? 'APPROVE' : 'REQUEST'}:${code}`);
      if (code === 'DONE') acted();
      if (code === 'AGENT_BUDGET_EXCEEDED') return code;
    }
    return undefined;
  }

  /** Actor del piloto con el rol de sesión de su carril (N21). */
  private actorOf(agent: GatewayAgent): Actor {
    return autopilotActor(agent, this.runtime.tenantId, this.roster.laneOf(agent));
  }

  /** Grok atiende P1/P2 y Duet P3/P4; si uno está apagado, lo cubre el otro. */
  private reviewerFor(severe: boolean): GatewayAgent | undefined {
    const kinds: AgentLaneKind[] = severe ? ['l2_p1p2', 'l1_p3p4'] : ['l1_p3p4', 'l2_p1p2'];
    const agent = this.roster.pick(kinds);
    return agent && !this.config.disabled.has(agent) ? agent : undefined;
  }

  private async auditPass(
    actor: Pick<Actor,'subjectId'|'sessionId'|'tenantId'>,
    correlationId: string,
    pass: 'hygiene' | 'review' | 'learning',
    scanned: number,
    acted: number,
    outcomes: Readonly<Record<string, number>>,
    stopped: string | undefined,
  ): Promise<void> {
    this.log(`agent.autopilot.${pass}.completed`, {
      scanned,
      acted,
      ...(stopped ? { stopped } : {}),
    });
    if (scanned === 0 && acted === 0) return;
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: this.runtime.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: actor.subjectId, type: 'service', sessionId: actor.sessionId },
      action: `agent.autopilot.${pass}`,
      resource: { type: 'agent_autopilot', id: pass },
      outcome: 'succeeded',
      correlationId,
      metadata: {
        scanned,
        acted,
        ...(stopped ? { stopped } : {}),
        ...Object.fromEntries(Object.entries(outcomes).slice(0, 20)),
      },
    });
  }

  private log(event: string, detail: Readonly<Record<string, string | number | boolean>>): void {
    this.options.log?.(event, detail);
  }
}
