/**
 * Agentes SOC como analistas del motor de aprendizaje (decisión N20, docs/soc-learning/38).
 *
 * Decisión del dueño del SOC: no hay aprobadores humanos; Grok, Duet y Dot actúan como analistas y
 * el aprendizaje aprende de ellos para que los falsos positivos recurrentes dejen de llegar a la
 * cola. Con `B89_LEARNING_AGENT_ANALYSTS=true`:
 *
 * - Sus cierres (origen `agent`) con motivo aprendible cuentan como evidencia (cada agente es un
 *   analista distinto). Eso lo hace el refresco de patrones; aquí no se toca.
 * - Los agentes designados (`B89_LEARNING_AGENT_APPROVERS`: Grok, Duet, Dot y el revisor Audit)
 *   firman, rechazan y revocan patrones y habilitaciones por regla (capa 2) por esta vía, siempre con
 *   dos firmantes distintos que no cerraron las alertas de origen. La capacidad
 *   `learning.patterns.approve` NO se concede a la sesión del agente: solo existe dentro de estas
 *   acciones, que aplican antes las guardas propias del agente. Por la consola (REST) un agente
 *   sigue sin poder firmar.
 * - Guardas de una firma de agente: kill switch global, regla en «nunca suprimir» o apagada, regla de
 *   alto impacto, cualquier TP_REAL en la huella (también el visto en vivo), política de candidatos
 *   (confirmaciones, alertas, días, analistas distintos) y la separación de funciones del dominio
 *   (quien cerró alertas de origen no firma; dos firmantes distintos por ciclo).
 * - Toda escritura consume el mismo cupo de cambios por cuenta (N19) y queda auditada por el caso
 *   de uso del dominio y por la pasarela.
 */

import type { Actor, Capability } from '@b89/access';
import type { AssistantTool, ToolOutcome } from '@b89/assistant';
import {
  AGENT_ANALYST_CANDIDATE_POLICY,
  agentApprovalVeto,
  agentEnablementVeto,
  approveLearningPattern,
  approveRuleEnablement,
  DEFAULT_CANDIDATE_POLICY,
  ENABLEMENT_MODES,
  FIRST_ACTIVATION_DAYS,
  PATTERN_STATUSES,
  rejectLearningPattern,
  RENEWAL_DAYS,
  requestRuleEnablement,
  revokeLearningPattern,
  revokeRuleEnablement,
  type EnablementMode,
  type LearningPattern,
  type PatternDecisionRequest,
  type PatternStatus,
  type RuleEnablement,
  type SocResult,
} from '@b89/soc';

import { budgetRefusal, type AgentActionBudget } from '../assistant/agent-triage.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import type { AgentLane } from './agent-gateway.js';

const DAY_MS = 86_400_000;
const APPROVE: Capability = 'learning.patterns.approve';

export const AGENT_LEARNING_LIMITS = Object.freeze({
  listMax: 50,
  /** Alertas de origen resumidas por patrón en espera de firma (N21, revisor). */
  evidenceAlerts: 3,
  commentMin: 20,
  commentMax: 1_000,
  /** Ventana de TP en vivo: la misma que la política de candidatos. */
  tpLookbackDays: DEFAULT_CANDIDATE_POLICY.tpLookbackDays,
});

export type AgentLearningRuntime = Pick<
  SecOpsRuntime,
  | 'tenantId'
  | 'soc'
  | 'socDependencies'
  | 'now'
  | 'learningEnabled'
  | 'learningAgentAnalysts'
  | 'learningApprovers'
  | 'learningAgentApprovers'
  | 'learningAgentGuards'
>;

/** Motivo por el que un agente no firma este patrón ahora (o `undefined` si puede). */
export type AgentApprovalProblem =
  | 'NOT_A_DESIGNATED_APPROVER'
  | 'KILL_SWITCH'
  | 'NOT_AWAITING_APPROVAL'
  | 'APPROVER_CLOSED_ORIGIN_ALERTS'
  | 'SAME_APPROVER_TWICE'
  | 'PROTECTED_RULE'
  | 'HIGH_IMPACT_RULE'
  | 'TRUE_POSITIVE_SEEN'
  | 'POLICY_NOT_MET';

/**
 * Pre-chequeo de una firma de agente, sin escribir. El dominio vuelve a validar al firmar; esto es
 * lo que el piloto usa para elegir y lo que la herramienta de lectura muestra al agente.
 */
export function agentApprovalProblem(
  pattern: LearningPattern,
  input: {
    readonly subjectId: string;
    readonly agentApprovers: readonly string[];
    readonly killSwitch: boolean;
    readonly protectedRules: ReadonlySet<string>;
    /** Firmante de la primera etapa del ciclo vigente (si la hubo). */
    readonly firstApproverId: string | null;
    /** TP_REAL vigentes en la huella según la evidencia en vivo. */
    readonly liveTruePositives: number;
  },
): AgentApprovalProblem | undefined {
  if (!input.agentApprovers.includes(input.subjectId)) return 'NOT_A_DESIGNATED_APPROVER';
  if (input.killSwitch) return 'KILL_SWITCH';
  if (pattern.status !== 'candidate' && pattern.status !== 'pending_second_approval') {
    return 'NOT_AWAITING_APPROVAL';
  }
  if (pattern.originClosers.includes(input.subjectId)) return 'APPROVER_CLOSED_ORIGIN_ALERTS';
  if (pattern.status === 'pending_second_approval' && input.firstApproverId === input.subjectId) {
    return 'SAME_APPROVER_TWICE';
  }
  const veto = agentApprovalVeto(
    {
      ruleKey: pattern.ruleKey,
      truePositiveSeen: Math.max(pattern.truePositiveSeen, input.liveTruePositives),
    },
    input.subjectId,
    input.protectedRules,
  );
  if (veto) return veto;
  if (!meetsAgentPolicy(pattern)) return 'POLICY_NOT_MET';
  return undefined;
}

/** Política de candidatos con N20 (4 confirmaciones; el resto igual). */
export function meetsAgentPolicy(pattern: LearningPattern): boolean {
  const policy = AGENT_ANALYST_CANDIDATE_POLICY;
  return (
    pattern.confirmations >= policy.minConfirmations &&
    pattern.distinctAlerts >= policy.minDistinctAlerts &&
    pattern.distinctDays >= policy.minDistinctDays &&
    pattern.distinctAnalysts >= policy.minDistinctAnalysts
  );
}

export type AgentEnablementProblem =
  | 'NOT_A_DESIGNATED_APPROVER'
  | 'KILL_SWITCH'
  | 'HIGH_IMPACT_RULE'
  | 'PROTECTED_RULE'
  | 'NO_ACTIVE_PATTERN'
  | 'TRUE_POSITIVE_SEEN'
  | 'POLICY_NOT_MET'
  | 'APPROVER_CLOSED_ORIGIN_ALERTS'
  | 'SAME_APPROVER_TWICE';

/**
 * Pre-chequeo de una firma de agente sobre la habilitación de una regla (capa 2). La regla debe
 * tener patrones activos; todos cumplen la política y ninguno tiene TP_REAL. Separación de funciones:
 * quien cerró alertas de origen de esos patrones no firma, y quien pidió no aprueba.
 */
export function agentEnablementProblem(
  ruleKey: string,
  input: {
    readonly subjectId: string;
    readonly agentApprovers: readonly string[];
    readonly killSwitch: boolean;
    readonly protectedRules: ReadonlySet<string>;
    /** Patrones `active` de la regla. */
    readonly activePatterns: readonly LearningPattern[];
    /** Quién pidió la habilitación pendiente (`null` si se va a pedir). */
    readonly requestedBy: string | null;
    readonly liveTruePositives: ReadonlyMap<string, number> | undefined;
  },
): AgentEnablementProblem | undefined {
  if (!input.agentApprovers.includes(input.subjectId)) return 'NOT_A_DESIGNATED_APPROVER';
  if (input.killSwitch) return 'KILL_SWITCH';
  const veto = agentEnablementVeto(input.subjectId, ruleKey, input.protectedRules);
  if (veto) return veto;
  const patterns = input.activePatterns.filter((pattern) => pattern.ruleKey === ruleKey);
  if (patterns.length === 0) return 'NO_ACTIVE_PATTERN';
  if (
    patterns.some(
      (pattern) =>
        pattern.truePositiveSeen > 0 ||
        (input.liveTruePositives?.get(pattern.fingerprint) ?? 0) > 0,
    )
  ) {
    return 'TRUE_POSITIVE_SEEN';
  }
  if (!patterns.every(meetsAgentPolicy)) return 'POLICY_NOT_MET';
  if (patterns.some((pattern) => pattern.originClosers.includes(input.subjectId))) {
    return 'APPROVER_CLOSED_ORIGIN_ALERTS';
  }
  if (input.requestedBy === input.subjectId) return 'SAME_APPROVER_TWICE';
  return undefined;
}

/** Patrones activos del tenant (para la capa 2). */
export async function activePatterns(
  runtime: Pick<AgentLearningRuntime, 'soc' | 'tenantId'>,
): Promise<readonly LearningPattern[]> {
  const page = await runtime.soc.listLearningPatterns?.({
    tenantId: runtime.tenantId,
    status: 'active',
    limit: 500,
  });
  return (page?.items ?? []).filter((pattern) => pattern.tenantId === runtime.tenantId);
}

/** Vigencia de una habilitación pedida por un agente: 30 días la primera vez, 90 al renovar. */
export function enablementDaysFor(ruleKey: string, enablements: readonly RuleEnablement[]): number {
  const renewed = enablements.some((row) => row.ruleKey === ruleKey && row.approvedAt !== null);
  return renewed ? RENEWAL_DAYS : FIRST_ACTIVATION_DAYS;
}

/** Primera firma del ciclo vigente (misma regla que `approveLearningPattern`). */
export async function firstApproverOf(
  runtime: Pick<AgentLearningRuntime, 'soc'>,
  pattern: LearningPattern,
): Promise<string | null> {
  if (pattern.status !== 'pending_second_approval') return null;
  const history = await runtime.soc.learningPatternHistory?.(pattern.tenantId, pattern.id);
  const first = (history?.approvals ?? []).findLast(
    (row) =>
      row.decision === 'approve' &&
      row.stage === 'first' &&
      row.patternRevision === pattern.revision - 1,
  );
  return first?.approverId ?? null;
}

/** TP_REAL vigentes por huella (cualquier origen) en la ventana de la política. */
export async function liveTruePositives(
  runtime: Pick<AgentLearningRuntime, 'soc' | 'tenantId' | 'now'>,
): Promise<ReadonlyMap<string, number> | undefined> {
  if (!runtime.soc.learningEvidence) return undefined;
  const since = new Date(runtime.now().getTime() - AGENT_LEARNING_LIMITS.tpLookbackDays * DAY_MS);
  return (await runtime.soc.learningEvidence(runtime.tenantId, since)).truePositivesByFingerprint;
}

export interface AgentLearningDecision {
  readonly patternId: string;
  readonly expectedRevision: number;
  readonly comment: string;
}

export interface AgentEnablementRequest {
  readonly ruleKey: string;
  readonly mode: EnablementMode;
  readonly reason: string;
  /** Por defecto 30 días la primera vez y 90 al renovar. */
  readonly expiresInDays?: number;
}

export interface AgentEnablementDecision {
  readonly enablementId: string;
  readonly expectedRevision: number;
}

export interface AgentLearningActions {
  readonly canSign: boolean;
  list(input: { readonly status?: PatternStatus }): Promise<ToolOutcome>;
  approve(input: AgentLearningDecision): Promise<ToolOutcome>;
  reject(input: AgentLearningDecision): Promise<ToolOutcome>;
  revoke(input: AgentLearningDecision): Promise<ToolOutcome>;
  listEnablements(): Promise<ToolOutcome>;
  requestEnablement(input: AgentEnablementRequest): Promise<ToolOutcome>;
  approveEnablement(input: AgentEnablementDecision): Promise<ToolOutcome>;
  revokeEnablement(input: AgentEnablementDecision): Promise<ToolOutcome>;
}

const refuse = (code: string, error: string): ToolOutcome => ({
  ok: false,
  error: `${code}: ${error}`,
});

const PROBLEM_TEXT: Readonly<Record<AgentApprovalProblem, string>> = {
  NOT_A_DESIGNATED_APPROVER: 'tu cuenta no está designada para firmar patrones.',
  KILL_SWITCH: 'el motor de aprendizaje está detenido (kill switch); no se firma nada.',
  NOT_AWAITING_APPROVAL: 'el patrón no espera firma.',
  APPROVER_CLOSED_ORIGIN_ALERTS:
    'cerraste alertas de origen de este patrón: lo firma otro analista (separación de funciones).',
  SAME_APPROVER_TWICE: 'ya firmaste la primera etapa; la segunda la firma otro analista.',
  PROTECTED_RULE: 'la regla está en «nunca suprimir» o apagada: un agente no la firma.',
  HIGH_IMPACT_RULE: 'regla de alto impacto: un agente no la firma.',
  TRUE_POSITIVE_SEEN: 'la huella tuvo un TP_REAL: no se aprende como falso positivo.',
  POLICY_NOT_MET: 'la evidencia ya no cumple la política de candidatos.',
};

const ENABLEMENT_TEXT: Readonly<Record<AgentEnablementProblem, string>> = {
  ...PROBLEM_TEXT,
  NO_ACTIVE_PATTERN: 'la regla no tiene patrones activos: no hay nada que habilitar.',
  APPROVER_CLOSED_ORIGIN_ALERTS:
    'cerraste alertas de origen de los patrones de esta regla: la firma otro analista.',
  SAME_APPROVER_TWICE: 'pediste esta habilitación: la aprueba otro firmante.',
};

function view(pattern: LearningPattern, subjectId: string, problem: string | undefined) {
  return {
    id: pattern.id,
    revision: pattern.revision,
    status: pattern.status,
    ruleKey: pattern.ruleKey,
    level: pattern.level,
    maxAction: pattern.maxAction,
    closureReason: pattern.closureReason,
    priorityCeiling: pattern.priorityCeiling,
    confirmations: pattern.confirmations,
    distinctAlerts: pattern.distinctAlerts,
    distinctDays: pattern.distinctDays,
    distinctAnalysts: pattern.distinctAnalysts,
    truePositiveSeen: pattern.truePositiveSeen,
    originAlertIds: pattern.originAlertIds.slice(0, 10),
    youClosedOriginAlerts: pattern.originClosers.includes(subjectId),
    readinessBlockers: pattern.readinessBlockers,
    expiresAt: pattern.expiresAt?.toISOString() ?? null,
    /** `null`: puedes firmarlo; si no, el motivo (las mismas reglas que aplica el servidor). */
    youCannotSign: problem ?? null,
  };
}

/**
 * Evidencia de un patrón para quien firma sin leer la cola (N21, revisor): cerradores distintos,
 * verdaderos positivos vistos (también los vivos) y un resumen de las primeras alertas de origen.
 * Solo para patrones que esperan firma; los demás no se firman.
 */
async function evidenceOf(
  runtime: AgentLearningRuntime,
  pattern: LearningPattern,
  truePositives: ReadonlyMap<string, number> | undefined,
) {
  const awaiting = pattern.status === 'candidate' || pattern.status === 'pending_second_approval';
  const originAlerts = [];
  if (awaiting) {
    for (const alertId of pattern.originAlertIds.slice(0, AGENT_LEARNING_LIMITS.evidenceAlerts)) {
      const alert = await runtime.soc.alertById(runtime.tenantId, alertId);
      if (!alert || alert.tenantId !== runtime.tenantId) continue;
      originAlerts.push({
        id: alert.id,
        title: alert.title.slice(0, 200),
        priority: alert.priority,
        status: alert.status,
        ruleId: alert.ruleId,
        closureReason: alert.closureReason,
        closureOrigin: alert.closureOrigin,
        closedAt: alert.closedAt?.toISOString() ?? null,
      });
    }
  }
  return {
    distinctClosers: pattern.originClosers.length,
    closureReason: pattern.closureReason,
    truePositiveSeen: pattern.truePositiveSeen,
    liveTruePositives: truePositives?.get(pattern.fingerprint) ?? null,
    originAlerts,
  };
}

/** La capacidad de firmar existe solo dentro de estas acciones, nunca en la sesión del agente. */
function signer(actor: Actor): Actor {
  return { ...actor, capabilities: new Set<Capability>([...actor.capabilities, APPROVE]) };
}

/**
 * Acciones de aprendizaje de un agente. `undefined` si el aprendizaje o N20 están apagados.
 * `canSign` es falso para Dot y para un agente no designado: solo puede leer.
 */
export function agentLearningActions(
  runtime: AgentLearningRuntime,
  actor: Actor,
  lane: AgentLane,
  correlationId: string,
  budget: AgentActionBudget,
): AgentLearningActions | undefined {
  if (!runtime.learningEnabled || !runtime.learningAgentAnalysts) return undefined;
  const tenantId = runtime.tenantId;
  const subjectId = actor.subjectId;
  const agentApprovers = runtime.learningAgentApprovers;
  const canSign = lane.canApproveLearning && agentApprovers.includes(subjectId);
  const designated = [...runtime.learningApprovers, ...agentApprovers];

  const problemFor = async (
    pattern: LearningPattern,
    truePositives?: ReadonlyMap<string, number>,
  ): Promise<AgentApprovalProblem | undefined> => {
    const guards = runtime.learningAgentGuards();
    return agentApprovalProblem(pattern, {
      subjectId,
      agentApprovers: canSign ? agentApprovers : [],
      killSwitch: guards.killSwitch,
      protectedRules: guards.protectedRules,
      firstApproverId: await firstApproverOf(runtime, pattern),
      liveTruePositives: truePositives?.get(pattern.fingerprint) ?? 0,
    });
  };

  const decide = async (
    input: AgentLearningDecision,
    kind: 'approve' | 'reject' | 'revoke',
  ): Promise<ToolOutcome> => {
    if (!canSign) {
      return refuse(
        'LANE_FORBIDDEN',
        `${lane.label} no firma, rechaza ni revoca patrones: solo los lee.`,
      );
    }
    const comment = input.comment.trim();
    if (
      comment.length < AGENT_LEARNING_LIMITS.commentMin ||
      comment.length > AGENT_LEARNING_LIMITS.commentMax
    ) {
      return refuse(
        'COMMENT_INVALID',
        `el comentario debe tener entre ${AGENT_LEARNING_LIMITS.commentMin} y ${AGENT_LEARNING_LIMITS.commentMax} caracteres: por qué la evidencia sostiene (o no) el patrón.`,
      );
    }
    const pattern = await runtime.soc.learningPatternById?.(tenantId, input.patternId);
    if (!pattern || pattern.tenantId !== tenantId) {
      return refuse('NOT_FOUND', 'el patrón no existe en este tenant.');
    }
    if (kind === 'approve') {
      const problem = await problemFor(pattern, await liveTruePositives(runtime));
      if (problem) return refuse(problem, PROBLEM_TEXT[problem]);
    }
    const spent = await budget.take(subjectId, runtime.now().getTime());
    if (!spent.ok) return budgetRefusal(spent);
    const guards = runtime.learningAgentGuards();
    const request: PatternDecisionRequest = {
      actor: signer(actor),
      patternId: pattern.id,
      expectedRevision: input.expectedRevision,
      comment: `[${lane.label}] ${comment}`,
      designatedApprovers: designated,
      protectedRules: guards.protectedRules,
      correlationId,
    };
    const dependencies = runtime.socDependencies();
    const result: SocResult<LearningPattern> =
      kind === 'approve'
        ? await approveLearningPattern(dependencies, request)
        : kind === 'reject'
          ? await rejectLearningPattern(dependencies, request)
          : await revokeLearningPattern(dependencies, request);
    if (!result.ok) return refuse(result.reason, result.detail);
    return {
      ok: true,
      data: {
        patternId: result.value.id,
        status: result.value.status,
        revision: result.value.revision,
        changed: true,
      },
    };
  };

  return {
    canSign,
    async list(input) {
      const result = (await runtime.soc.listLearningPatterns?.({
        tenantId,
        ...(input.status ? { status: input.status } : {}),
        limit: AGENT_LEARNING_LIMITS.listMax,
      })) ?? { items: [], total: 0 };
      const truePositives = canSign ? await liveTruePositives(runtime) : undefined;
      const items = [];
      for (const pattern of result.items) {
        const problem = canSign
          ? await problemFor(pattern, truePositives)
          : 'NOT_A_DESIGNATED_APPROVER';
        items.push({
          ...view(pattern, subjectId, problem),
          evidence: await evidenceOf(runtime, pattern, truePositives),
        });
      }
      return { ok: true, data: { total: result.total, items, canSign } };
    },
    approve: (input) => decide(input, 'approve'),
    reject: (input) => decide(input, 'reject'),
    revoke: (input) => decide(input, 'revoke'),

    async listEnablements() {
      const rows = (await runtime.soc.listRuleEnablements?.(tenantId)) ?? [];
      const now = runtime.now().getTime();
      const actives = await activePatterns(runtime);
      const items = rows.slice(0, AGENT_LEARNING_LIMITS.listMax).map((row) => ({
        id: row.id,
        revision: row.revision,
        ruleKey: row.ruleKey,
        mode: row.mode,
        status: row.status,
        expiresAt: row.expiresAt.toISOString(),
        vigente: row.status === 'approved' && row.expiresAt.getTime() > now,
        youRequested: row.requestedBy === subjectId,
      }));
      const rulesWithActivePatterns = [...new Set(actives.map((pattern) => pattern.ruleKey))];
      return { ok: true, data: { items, rulesWithActivePatterns, canSign } };
    },

    async requestEnablement(input) {
      const blocked = await enablementGate(input.ruleKey, null);
      if (blocked) return blocked;
      const reason = input.reason.trim();
      if (reason.length < AGENT_LEARNING_LIMITS.commentMin) {
        return refuse('COMMENT_INVALID', 'el motivo debe tener al menos 20 caracteres.');
      }
      const enablements = (await runtime.soc.listRuleEnablements?.(tenantId)) ?? [];
      const spent = await budget.take(subjectId, runtime.now().getTime());
      if (!spent.ok) return budgetRefusal(spent);
      const result = await requestRuleEnablement(runtime.socDependencies(), {
        ...governed(),
        ruleKey: input.ruleKey,
        mode: input.mode,
        reason: `[${lane.label}] ${reason}`,
        expiresInDays: input.expiresInDays ?? enablementDaysFor(input.ruleKey, enablements),
      });
      return enablementOutcome(result);
    },

    async approveEnablement(input) {
      const row = await enablementById(input.enablementId);
      if (!row) return refuse('NOT_FOUND', 'la habilitación no existe en este tenant.');
      const blocked = await enablementGate(row.ruleKey, row.requestedBy);
      if (blocked) return blocked;
      const spent = await budget.take(subjectId, runtime.now().getTime());
      if (!spent.ok) return budgetRefusal(spent);
      const result = await approveRuleEnablement(runtime.socDependencies(), {
        ...governed(),
        id: row.id,
        expectedRevision: input.expectedRevision,
      });
      return enablementOutcome(result);
    },

    async revokeEnablement(input) {
      if (!canSign) {
        return refuse('LANE_FORBIDDEN', `${lane.label} no revoca habilitaciones: solo las lee.`);
      }
      const row = await enablementById(input.enablementId);
      if (!row) return refuse('NOT_FOUND', 'la habilitación no existe en este tenant.');
      const spent = await budget.take(subjectId, runtime.now().getTime());
      if (!spent.ok) return budgetRefusal(spent);
      const result = await revokeRuleEnablement(runtime.socDependencies(), {
        ...governed(),
        id: row.id,
        expectedRevision: input.expectedRevision,
      });
      return enablementOutcome(result);
    },
  };

  function governed() {
    return {
      actor: signer(actor),
      designatedApprovers: designated,
      protectedRules: runtime.learningAgentGuards().protectedRules,
      correlationId,
    };
  }

  async function enablementById(id: string): Promise<RuleEnablement | undefined> {
    const rows = (await runtime.soc.listRuleEnablements?.(tenantId)) ?? [];
    return rows.find((row) => row.id === id && row.tenantId === tenantId);
  }

  /** Guardas de agente para pedir (`requestedBy = null`) o aprobar una habilitación. */
  async function enablementGate(
    ruleKey: string,
    requestedBy: string | null,
  ): Promise<ToolOutcome | undefined> {
    if (!canSign) {
      return refuse('LANE_FORBIDDEN', `${lane.label} no firma habilitaciones: solo las lee.`);
    }
    const guards = runtime.learningAgentGuards();
    const problem = agentEnablementProblem(ruleKey, {
      subjectId,
      agentApprovers,
      killSwitch: guards.killSwitch,
      protectedRules: guards.protectedRules,
      activePatterns: await activePatterns(runtime),
      requestedBy,
      liveTruePositives: await liveTruePositives(runtime),
    });
    return problem ? refuse(problem, ENABLEMENT_TEXT[problem]) : undefined;
  }

  function enablementOutcome(result: SocResult<RuleEnablement>): ToolOutcome {
    if (!result.ok) return refuse(result.reason, result.detail);
    return {
      ok: true,
      data: {
        enablementId: result.value.id,
        ruleKey: result.value.ruleKey,
        status: result.value.status,
        revision: result.value.revision,
        changed: true,
      },
    };
  }
}

const ID = /^[A-Za-z0-9_.:-]{1,128}$/u;

function decisionOf(input: Readonly<Record<string, unknown>>): AgentLearningDecision | string {
  const patternId = input['patternId'];
  const revision = input['expectedRevision'];
  const comment = input['comment'];
  if (typeof patternId !== 'string' || !ID.test(patternId))
    return 'El parámetro «patternId» no es válido.';
  if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1)
    return 'El parámetro «expectedRevision» no es válido.';
  if (typeof comment !== 'string') return 'Falta el parámetro «comment».';
  return { patternId, expectedRevision: revision, comment };
}

const DECISION_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    patternId: { type: 'string' },
    expectedRevision: {
      type: 'integer',
      description: 'Revisión del patrón que leíste (list_learning_patterns).',
    },
    comment: {
      type: 'string',
      description: 'Por qué: evidencia y criterio (20–1000 caracteres). Queda en la auditoría.',
    },
  },
  required: ['patternId', 'expectedRevision', 'comment'],
} as const;

/**
 * Herramientas MCP de aprendizaje. Todos los agentes leen; solo los designados firman, rechazan y
 * revocan patrones y habilitaciones por regla.
 */
export function agentLearningTools(actions: AgentLearningActions): AssistantTool[] {
  const list: AssistantTool = {
    name: 'list_learning_patterns',
    label: 'Revisando patrones de falso positivo',
    readOnly: true,
    description:
      'Lista los patrones de falso positivo del motor de aprendizaje (huellas que analistas y agentes cerraron como FP recurrente), con su evidencia, su estado y `youCannotSign` (null si puedes firmarlo; si no, el motivo). Filtra por estado: candidate y pending_second_approval esperan firma.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: { status: { type: 'string', enum: [...PATTERN_STATUSES] } },
    },
    async run(input): Promise<ToolOutcome> {
      const status = input['status'];
      if (status !== undefined && !(PATTERN_STATUSES as readonly unknown[]).includes(status)) {
        return { ok: false, error: 'Estado fuera del catálogo.' };
      }
      return actions.list(status === undefined ? {} : { status: status as PatternStatus });
    },
  };
  const listEnablements: AssistantTool = {
    name: 'list_rule_enablements',
    label: 'Revisando habilitaciones por regla',
    readOnly: true,
    description:
      'Lista las habilitaciones por regla (capa 2: qué reglas pueden salir de sombra, en qué modo y hasta cuándo) y las reglas con patrones activos. El techo global lo fija el entorno (B89_LEARNING_MAX_MODE y B89_LEARNING_ACTIVE_RULES).',
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    run: () => actions.listEnablements(),
  };
  if (!actions.canSign) return [list, listEnablements];
  const decision = (
    name: string,
    label: string,
    description: string,
    run: (input: AgentLearningDecision) => Promise<ToolOutcome>,
  ): AssistantTool => ({
    name,
    label,
    readOnly: false,
    description,
    inputSchema: DECISION_SCHEMA,
    async run(input): Promise<ToolOutcome> {
      const parsed = decisionOf(input);
      if (typeof parsed === 'string') return { ok: false, error: parsed };
      return run(parsed);
    },
  });
  return [
    list,
    decision(
      'approve_learning_pattern',
      'Firmando un patrón de falso positivo',
      'ACCIÓN: firma UN patrón (primera o segunda firma del ciclo; hacen falta dos analistas distintos que no hayan cerrado sus alertas de origen). Firma solo si la evidencia muestra el mismo falso positivo recurrente y legítimo. El servidor rechaza reglas protegidas o de alto impacto y cualquier huella con TP_REAL. Un patrón firmado empieza en sombra: no cierra nada hasta que el operador lo habilita por regla.',
      actions.approve,
    ),
    decision(
      'reject_learning_pattern',
      'Rechazando un patrón de falso positivo',
      'ACCIÓN: rechaza UN patrón candidato, pendiente o aprobado que no debe aprenderse (evidencia débil, actividad que podría ser real, regla sensible). Queda revocado.',
      actions.reject,
    ),
    decision(
      'revoke_learning_pattern',
      'Revocando un patrón de falso positivo',
      'ACCIÓN: revoca (apaga) UN patrón abierto, también activo. Úsalo apenas veas que el patrón suprime algo real: un TP, un IOC con mala reputación o una alerta que se reabrió con evidencia nueva.',
      actions.revoke,
    ),
    listEnablements,
    {
      name: 'request_rule_enablement',
      label: 'Pidiendo la habilitación de una regla',
      readOnly: false,
      description:
        'ACCIÓN: pide que UNA regla con patrones activos salga de sombra (primera firma; otro firmante distinto la aprueba). Solo si todos sus patrones activos cumplen la política y no tienen TP_REAL. Nunca reglas protegidas, apagadas o de alto impacto. Vigencia por defecto: 30 días la primera vez, 90 al renovar.',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          ruleKey: { type: 'string' },
          mode: { type: 'string', enum: [...ENABLEMENT_MODES] },
          reason: { type: 'string', description: 'Por qué (20–1000 caracteres).' },
          expiresInDays: { type: 'integer', description: '1–90; por defecto 30 o 90.' },
        },
        required: ['ruleKey', 'mode', 'reason'],
      },
      async run(input): Promise<ToolOutcome> {
        const ruleKey = input['ruleKey'];
        const mode = input['mode'];
        const reason = input['reason'];
        const days = input['expiresInDays'];
        if (typeof ruleKey !== 'string' || !RULE_KEY.test(ruleKey))
          return { ok: false, error: 'El parámetro «ruleKey» no es válido.' };
        if (!(ENABLEMENT_MODES as readonly unknown[]).includes(mode))
          return { ok: false, error: 'Modo fuera del catálogo.' };
        if (typeof reason !== 'string' || reason.length > AGENT_LEARNING_LIMITS.commentMax)
          return { ok: false, error: 'El parámetro «reason» no es válido.' };
        if (days !== undefined && (typeof days !== 'number' || !Number.isSafeInteger(days)))
          return { ok: false, error: 'El parámetro «expiresInDays» no es válido.' };
        return actions.requestEnablement({
          ruleKey,
          mode: mode as EnablementMode,
          reason,
          ...(typeof days === 'number' ? { expiresInDays: days } : {}),
        });
      },
    },
    enablementDecision(
      'approve_rule_enablement',
      'Aprobando la habilitación de una regla',
      'ACCIÓN: aprueba (segunda firma) UNA habilitación pendiente que pidió otro firmante. Mismas guardas que al pedir.',
      actions.approveEnablement,
    ),
    enablementDecision(
      'revoke_rule_enablement',
      'Revocando la habilitación de una regla',
      'ACCIÓN: revoca UNA habilitación: la regla vuelve a sombra. Úsalo ante cualquier duda.',
      actions.revokeEnablement,
    ),
  ];
}

const RULE_KEY = /^[a-z][a-z0-9-]*:[A-Za-z0-9._:-]{1,128}$/u;

function enablementDecision(
  name: string,
  label: string,
  description: string,
  run: (input: AgentEnablementDecision) => Promise<ToolOutcome>,
): AssistantTool {
  return {
    name,
    label,
    readOnly: false,
    description,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        enablementId: { type: 'string' },
        expectedRevision: { type: 'integer' },
      },
      required: ['enablementId', 'expectedRevision'],
    },
    async run(input): Promise<ToolOutcome> {
      const id = input['enablementId'];
      const revision = input['expectedRevision'];
      if (typeof id !== 'string' || !ID.test(id))
        return { ok: false, error: 'El parámetro «enablementId» no es válido.' };
      if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1)
        return { ok: false, error: 'El parámetro «expectedRevision» no es válido.' };
      return run({ enablementId: id, expectedRevision: revision });
    },
  };
}
