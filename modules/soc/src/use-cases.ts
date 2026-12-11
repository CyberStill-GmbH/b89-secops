/**
 * C-17 — casos de uso del SOC.
 *
 * Cada caso de uso hace lo mismo y en el mismo orden: autoriza, transiciona el estado,
 * sella auditoría y encola el hecho; todo dentro de una transacción. El orden importa.
 * Autorizar al final permitiría que una denegación dejara trabajo a medias, y auditar
 * fuera de la transacción produciría dos verdades distintas sobre lo que pasó.
 *
 * La denegación también se audita. Un intento rechazado es justamente lo que un
 * auditor necesita ver.
 */

import { authorize, type Actor } from '@b89/access';
import { recordAudit, type AuditEventDraft } from '@b89/audit';
import type { DetectionCandidate } from '@b89/detection';

import {
  applyAlertCommand,
  createAlert,
  linkAlertToIncident,
  type Alert,
  type AlertCommand,
  type AlertErrorCode,
  type AlertStatus,
  type TriageVerdict,
  TRIAGE_VERDICTS,
} from './alert.js';
import { assignToGroup, isCollapsible, type AlertGroupingPolicy } from './alert-group.js';
import {
  CLOSURE_REASON_VERDICTS,
  closureOriginFor,
  validateClosure,
  type ClosureInput,
} from './closure.js';
import { recordManualReopen } from './learning-reversal.js';
import {
  applyIncidentCommand,
  openIncident,
  type Incident,
  type IncidentCommand,
  type IncidentErrorCode,
  type IncidentSeverity,
} from './incident.js';
import {
  applyTaskCommand,
  blocksClosure,
  createNote,
  createTask,
  type IncidentNote,
  type IncidentTask,
  type TaskCommand,
  type TaskErrorCode,
} from './incident-work.js';
import { alertEvent, incidentEvent, toOutboxMessage, type SocDomainEvent } from './events.js';
import type { SocTransactionContext, SocUnitOfWork } from './ports.js';

export const SOC_FAILURE_CODES = ['FORBIDDEN', 'NOT_FOUND', 'CONFLICT', 'INVALID_COMMAND'] as const;
export type SocFailureCode = (typeof SOC_FAILURE_CODES)[number];

export type SocResult<T> =
  | { readonly ok: true; readonly value: T }
  | {
      readonly ok: false;
      readonly code: SocFailureCode;
      readonly reason: string;
      readonly detail: string;
    };

export interface SocClock {
  now(): Date;
}

export interface IdFactory {
  next(): string;
}

function failure(code: SocFailureCode, reason: string, detail: string): SocResult<never> {
  return { ok: false, code, reason, detail };
}

function mapTransitionCode(
  code: AlertErrorCode | IncidentErrorCode | TaskErrorCode,
): SocFailureCode {
  return code === 'REVISION_STALE' ? 'CONFLICT' : 'INVALID_COMMAND';
}

interface AuditInput {
  readonly actor: Actor;
  readonly action: string;
  readonly resource: { readonly type: string; readonly id: string };
  readonly outcome: AuditEventDraft['outcome'];
  readonly correlationId: string;
  readonly at: Date;
  readonly id: string;
  readonly reason?: string;
  readonly metadata?: AuditEventDraft['metadata'];
}

function auditDraft(input: AuditInput): AuditEventDraft {
  return {
    id: input.id,
    tenantId: input.actor.tenantId,
    occurredAt: input.at,
    // Identidades de servicio (`svc:…`, p. ej. el Analista IA) se auditan como servicio.
    actor: input.actor.subjectId.startsWith('svc:')
      ? { id: input.actor.subjectId, type: 'service' }
      : { id: input.actor.subjectId, type: 'user', sessionId: input.actor.sessionId },
    action: input.action,
    resource: input.resource,
    outcome: input.outcome,
    correlationId: input.correlationId,
    ...(input.reason === undefined ? {} : { reason: input.reason }),
    ...(input.metadata === undefined ? {} : { metadata: input.metadata }),
  };
}

async function publish(
  context: SocTransactionContext,
  events: readonly SocDomainEvent[],
  ids: IdFactory,
): Promise<void> {
  for (const event of events) {
    await context.outbox.enqueueIfAbsent(toOutboxMessage(event, ids.next()));
  }
}

/**
 * Deriva la referencia opaca de una clave de entidad (D-10b). La implementa el composition
 * root con un HMAC por tenant; el dominio no conoce la clave.
 */
export type EntityRefFactory = (tenantId: string, entityKey: string) => string;

export interface SocDependencies {
  readonly unitOfWork: SocUnitOfWork;
  readonly clock: SocClock;
  readonly ids: IdFactory;
  /** Sin factory, la alerta no tiene referencias y no se puede pivotar por entidad. */
  readonly entityRefs?: EntityRefFactory;
  /**
   * Aprendizaje SOC · etapa A (`B89_SOC_CLOSURE_REASON_REQUIRED`). Sin política, el cierre sin
   * motivo se acepta como heredado: es el comportamiento anterior.
   */
  readonly closurePolicy?: { readonly reasonRequired: boolean };
  /**
   * Aprendizaje SOC · etapa C. Sin política no se agrupa (comportamiento anterior). Agrupar no
   * cambia estado ni prioridad de ninguna alerta.
   */
  readonly groupingPolicy?: AlertGroupingPolicy;
  /**
   * Aprendizaje SOC · fase 2: encola la evaluación del motor en la MISMA transacción que la alerta
   * (la consume el worker fuera de la ingesta). Sin la bandera no se encola nada.
   */
  readonly learningEnqueue?: boolean;
}

type GroupingOutcome =
  | { readonly groupId: string; readonly kind: 'join' | 'open' }
  | { readonly groupId: null; readonly kind: 'none' | 'conflict' };

/**
 * Suma la alerta recién creada a su grupo. Si otro proceso movió el grupo entre la lectura y la
 * escritura, la alerta queda sin grupo en vez de fallar: una alerta sin grupo sigue visible, y
 * perder la alerta por un contador sería peor.
 */
async function groupAlert(
  context: SocTransactionContext,
  dependencies: SocDependencies,
  alert: Alert,
  fingerprint: NonNullable<DetectionCandidate['fingerprint']>,
  at: Date,
): Promise<GroupingOutcome> {
  const policy = dependencies.groupingPolicy;
  if (!policy) return { groupId: null, kind: 'none' };
  const groupable = {
    id: alert.id,
    tenantId: alert.tenantId,
    priority: alert.priority,
    occurredAt: alert.occurredAt,
    fingerprint: fingerprint.fingerprint,
    ruleKey: fingerprint.ruleKey,
    level: fingerprint.level,
  };
  // El store bloquea el grupo abierto al leerlo; el único conflicto esperable es que otra
  // ingesta abra el grupo entre nuestra lectura (vacía) y nuestra inserción. Se relee una vez:
  // la segunda lectura ya ve el grupo confirmado y se une a él.
  for (let attempt = 0; attempt < GROUPING_ATTEMPTS; attempt += 1) {
    const open = await context.groups.openByFingerprint(alert.tenantId, fingerprint.fingerprint);
    const assignment = assignToGroup(groupable, open, policy, dependencies.ids.next());
    if (assignment.kind === 'none') return { groupId: null, kind: 'none' };
    if (assignment.kind === 'join') {
      if (!(await context.groups.update(assignment.group, assignment.expectedRevision))) continue;
    } else {
      if (
        assignment.seal &&
        !(await context.groups.update(assignment.seal.group, assignment.seal.expectedRevision))
      ) {
        continue;
      }
      if (!(await context.groups.insertIfAbsent(assignment.group))) continue;
    }
    await context.groups.addMember({
      tenantId: alert.tenantId,
      groupId: assignment.group.id,
      alertId: alert.id,
      joinedAt: at,
    });
    return { groupId: assignment.group.id, kind: assignment.kind };
  }
  return { groupId: null, kind: 'conflict' };
}

/** Intentos de agrupar ante una carrera al abrir el grupo (ver `groupAlert`). */
const GROUPING_ATTEMPTS = 3;

/** Materializa un candidato de C-16 como alerta. Repetirlo no crea una segunda. */
export async function ingestCandidate(
  dependencies: SocDependencies,
  candidate: DetectionCandidate,
  systemActorId = 'system:detection',
): Promise<SocResult<{ readonly alert: Alert; readonly created: boolean }>> {
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    // El candidato se persiste primero: es la evidencia de por qué existe la alerta y su
    // unicidad por clave de idempotencia es la segunda barrera contra duplicados.
    await context.candidates.insertIfAbsent(candidate);
    const alert = createAlert({
      id: candidate.id,
      tenantId: candidate.tenantId,
      candidateId: candidate.id,
      eventRecordId: candidate.eventRecordId,
      title: candidate.title,
      priority: candidate.priority,
      score: candidate.score,
      reasons: candidate.reasons,
      occurredAt: candidate.occurredAt,
      createdAt: at,
      entityKeys: candidate.entityKeys,
      entityRefs: dependencies.entityRefs
        ? candidate.entityKeys.map((key) => dependencies.entityRefs!(candidate.tenantId, key))
        : [],
      signal: candidate.signal,
      ruleId: candidate.ruleId,
      relatedAlertIds: candidate.relatedAlertIds,
    });
    const created = await context.alerts.insertIfAbsent(alert);
    if (!created) {
      const existing = await context.alerts.byId(candidate.tenantId, candidate.id);
      return existing
        ? { ok: true as const, value: { alert: existing, created: false } }
        : failure('CONFLICT', 'ALERT_RACE', 'La alerta existía y dejó de estar disponible.');
    }
    // Aprendizaje SOC · etapas B y C: huella y grupo entran en la misma transacción que la alerta.
    let grouping: GroupingOutcome = { groupId: null, kind: 'none' };
    if (candidate.fingerprint) {
      await context.fingerprints.insertIfAbsent({
        ...candidate.fingerprint,
        alertId: alert.id,
        tenantId: alert.tenantId,
        computedAt: at,
      });
      grouping = await groupAlert(context, dependencies, alert, candidate.fingerprint, at);
    }
    if (dependencies.learningEnqueue === true && candidate.fingerprint) {
      await context.learningJobs.enqueue({
        alertId: alert.id,
        tenantId: alert.tenantId,
        fingerprint: candidate.fingerprint,
        signals: candidate.guardSignals ?? null,
        status: 'pending',
        attempts: 0,
        availableAt: at,
        leaseUntil: null,
        claimId: null,
        lastError: null,
        enqueuedAt: at,
        finishedAt: null,
      });
    }
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: {
          subjectId: systemActorId,
          tenantId: candidate.tenantId,
          sessionId: 'system',
          capabilities: new Set(),
          roles: [],
        },
        action: 'soc.alert.created',
        resource: { type: 'alert', id: alert.id },
        outcome: 'succeeded',
        correlationId: candidate.idempotencyKey,
        at,
        metadata: {
          priority: alert.priority,
          score: alert.score,
          signal: alert.signal,
          relatedAlerts: alert.relatedAlertIds.length,
          ...(grouping.kind === 'none'
            ? {}
            : { groupId: grouping.groupId, grouping: grouping.kind }),
        },
      }),
    );
    await publish(
      context,
      [
        alertEvent({
          type: 'soc.alert.created',
          tenantId: alert.tenantId,
          alertId: alert.id,
          actorId: systemActorId,
          at,
          priority: alert.priority,
          status: alert.status,
          title: alert.title,
          score: alert.score,
          signal: alert.signal,
          ruleId: alert.ruleId,
          reasonCodes: alert.reasons.map((reason) => reason.code).join(', '),
          relatedAlertCount: alert.relatedAlertIds.length,
        }),
      ],
      dependencies.ids,
    );
    return { ok: true as const, value: { alert, created: true } };
  });
}

export interface AlertCommandRequest {
  readonly actor: Actor;
  readonly alertId: string;
  readonly correlationId: string;
  readonly command: Omit<AlertCommand, 'actorId' | 'at' | 'closureReasonRequired'>;
  /** Cierres en bloque (grupo o selección) comparten este id: cuentan como una decisión. */
  readonly decisionGroupId?: string;
}

const COMMAND_CAPABILITY = {
  acknowledge: 'alerts.triage',
  assign: 'alerts.assign',
  triage: 'alerts.triage',
  escalate: 'alerts.triage',
  close: 'alerts.triage',
  reopen: 'alerts.triage',
} as const;

export async function executeAlertCommand(
  dependencies: SocDependencies,
  request: AlertCommandRequest,
): Promise<SocResult<Alert>> {
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    const alert = await context.alerts.byId(request.actor.tenantId, request.alertId);
    const decision = authorize({
      actor: request.actor,
      capability: COMMAND_CAPABILITY[request.command.name],
      resource: {
        type: 'alert',
        id: request.alertId,
        // Un recurso ausente se evalúa con el tenant del actor: así una denegación por
        // permisos y una por inexistencia no se distinguen desde fuera.
        tenantId: alert?.tenantId ?? request.actor.tenantId,
        assigneeId: alert?.assigneeId ?? null,
        closed: alert?.status === 'closed',
      },
      requiresAssignment: request.command.name === 'triage',
    });
    if (!decision.allowed) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: `soc.alert.${request.command.name}`,
          resource: { type: 'alert', id: request.alertId },
          outcome: 'denied',
          correlationId: request.correlationId,
          at,
          reason: decision.reason,
          metadata: { detail: decision.detail },
        }),
      );
      return failure('FORBIDDEN', decision.reason, decision.detail);
    }
    if (!alert) return failure('NOT_FOUND', 'ALERT_NOT_FOUND', 'La alerta no existe.');

    const transition = applyAlertCommand(alert, {
      ...request.command,
      actorId: request.actor.subjectId,
      at,
      closureReasonRequired: dependencies.closurePolicy?.reasonRequired === true,
    });
    if (!transition.ok) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: `soc.alert.${request.command.name}`,
          resource: { type: 'alert', id: alert.id },
          outcome: 'failed',
          correlationId: request.correlationId,
          at,
          reason: transition.code,
          metadata: { detail: transition.detail, status: alert.status },
        }),
      );
      return failure(mapTransitionCode(transition.code), transition.code, transition.detail);
    }
    if (!(await context.alerts.update(transition.alert, alert.revision))) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó la alerta.');
    }
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action: `soc.alert.${request.command.name}`,
        resource: { type: 'alert', id: alert.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: {
          from: transition.from,
          to: transition.alert.status,
          verdict: transition.alert.verdict,
          ...(request.command.name === 'close'
            ? {
                closureReason: transition.alert.closureReason,
                closureOrigin: transition.alert.closureOrigin,
                evidenceRefs: request.command.closure?.evidenceRefs.length ?? 0,
              }
            : {}),
        },
      }),
    );
    // Aprendizaje SOC · etapa E: reabrir un cierre del motor es un desacuerdo con él (reversión y
    // pausa del patrón), por cualquier vía que se reabra.
    if (request.command.name === 'reopen' && alert.closureOrigin === 'learning_engine') {
      await recordManualReopen(context, dependencies.ids, auditDraft, {
        tenantId: alert.tenantId,
        alertId: alert.id,
        actor: request.actor,
        note: request.command.note,
        correlationId: request.correlationId,
        at,
      });
    }
    if (request.command.name === 'close' || request.command.name === 'reopen') {
      const closed = request.command.name === 'close';
      await context.closures.append({
        id: dependencies.ids.next(),
        tenantId: alert.tenantId,
        alertId: alert.id,
        kind: closed ? 'close' : 'reopen',
        verdict: transition.alert.verdict,
        closureReason: closed ? transition.alert.closureReason : null,
        origin: closureOriginFor(request.actor.subjectId),
        actorId: request.actor.subjectId,
        justification: closed ? (request.command.closure?.justification ?? null) : null,
        evidenceRefs: closed ? (request.command.closure?.evidenceRefs ?? []) : [],
        decisionGroupId: request.decisionGroupId ?? null,
        correlationId: request.correlationId,
        at,
      });
    }
    const type =
      request.command.name === 'triage'
        ? 'soc.alert.triaged'
        : request.command.name === 'escalate'
          ? 'soc.alert.escalated'
          : request.command.name === 'close'
            ? 'soc.alert.closed'
            : undefined;
    if (type) {
      await publish(
        context,
        [
          alertEvent({
            type,
            tenantId: alert.tenantId,
            alertId: alert.id,
            actorId: request.actor.subjectId,
            at,
            priority: transition.alert.priority,
            status: transition.alert.status,
            title: transition.alert.title,
            score: transition.alert.score,
            signal: transition.alert.signal,
            ruleId: transition.alert.ruleId,
            reasonCodes: transition.alert.reasons.map((reason) => reason.code).join(', '),
            relatedAlertCount: transition.alert.relatedAlertIds.length,
            verdict: transition.alert.verdict,
            incidentId: transition.alert.incidentId,
          }),
        ],
        dependencies.ids,
      );
    }
    return { ok: true as const, value: transition.alert };
  });
}

/** El cierre de grupos queda acotado para que una sola transacción y su auditoría sean previsibles. */
export const ALERT_GROUP_CLOSE_LIMIT = 100;

export const ALERT_GROUP_CLOSE_SKIP_REASONS = [
  'P1_P2',
  'INCIDENT_LINKED',
  'ALREADY_CLOSED',
  'ASSIGNED_TO_OTHER',
  'NOT_ASSIGNED',
  'VERDICT_MISMATCH',
  'UNSUPPORTED_STATUS',
] as const;
export type AlertGroupCloseSkipReason = (typeof ALERT_GROUP_CLOSE_SKIP_REASONS)[number];

export interface CloseAlertGroupRequest {
  readonly actor: Actor;
  /** Alerta usada para localizar el grupo; el caso de uso verifica su pertenencia bajo bloqueo. */
  readonly alertId: string;
  readonly groupId: string;
  readonly correlationId: string;
  readonly expectedAlertCount: number;
  readonly verdict: TriageVerdict;
  readonly closure: unknown;
  /** Obligatorio para grupos de huella gruesa. */
  readonly confirmCoarse?: boolean;
}

export interface CloseAlertGroupResult {
  readonly groupId: string;
  readonly decisionGroupId: string | null;
  readonly closed: number;
  readonly closedAlertIds: readonly string[];
  readonly skipped: readonly {
    readonly alertId: string;
    readonly reason: AlertGroupCloseSkipReason;
  }[];
}

interface PlannedGroupAlert {
  readonly original: Alert;
  readonly final: Alert;
  readonly transitions: readonly {
    readonly name: 'acknowledge' | 'triage' | 'close';
    readonly from: AlertStatus;
    readonly alert: Alert;
  }[];
}

/** Señal privada para forzar rollback si falla un CAS después de empezar a escribir. */
class AlertGroupCloseConflict extends Error {}

/**
 * Cierra las alertas elegibles de un grupo como una sola decisión humana. El grupo y sus
 * miembros se leen dentro de la transacción bajo bloqueo; toda escritura, cierre, evento y
 * auditoría se confirma junta o se revierte junta.
 */
export async function closeAlertGroup(
  dependencies: SocDependencies,
  request: CloseAlertGroupRequest,
): Promise<SocResult<CloseAlertGroupResult>> {
  if (
    !Number.isSafeInteger(request.expectedAlertCount) ||
    request.expectedAlertCount < 2 ||
    request.expectedAlertCount > ALERT_GROUP_CLOSE_LIMIT
  ) {
    return failure('INVALID_COMMAND', 'GROUP_COUNT_INVALID', 'El conteo esperado del grupo no es válido.');
  }
  if (!(TRIAGE_VERDICTS as readonly string[]).includes(request.verdict)) {
    return failure('INVALID_COMMAND', 'GROUP_VERDICT_INVALID', 'El veredicto no es válido.');
  }
  const closureValidation = validateClosure(request.closure);
  if (!closureValidation.ok) {
    return failure('INVALID_COMMAND', closureValidation.code, closureValidation.detail);
  }
  const closure: ClosureInput = closureValidation.closure;
  if (!CLOSURE_REASON_VERDICTS[closure.reason].includes(request.verdict)) {
    return failure(
      'INVALID_COMMAND',
      'CLOSURE_VERDICT_MISMATCH',
      `El motivo ${closure.reason} no corresponde al veredicto ${request.verdict}.`,
    );
  }

  const at = dependencies.clock.now();
  try {
    return await dependencies.unitOfWork.run(async (context) => {
      const group = await context.groups.byIdForUpdate(request.actor.tenantId, request.groupId);
      if (!group) return failure('NOT_FOUND', 'GROUP_NOT_FOUND', 'El grupo no existe.');
      for (const capability of ['alerts.read', 'alerts.triage'] as const) {
        const decision = authorize({
          actor: request.actor,
          capability,
          resource: { type: 'alert_group', id: group.id, tenantId: group.tenantId },
        });
        if (!decision.allowed) {
          await recordAudit(
            context.audit,
            auditDraft({
              id: dependencies.ids.next(),
              actor: request.actor,
              action: 'soc.alert_group.close',
              resource: { type: 'alert_group', id: group.id },
              outcome: 'denied',
              correlationId: request.correlationId,
              at,
              reason: decision.reason,
              metadata: { capability, detail: decision.detail },
            }),
          );
          return failure('FORBIDDEN', decision.reason, decision.detail);
        }
      }
      if (
        closureOriginFor(request.actor.subjectId) !== 'human' ||
        request.actor.subjectId.startsWith('system:') ||
        request.actor.sessionId === 'system'
      ) {
        await recordAudit(
          context.audit,
          auditDraft({
            id: dependencies.ids.next(),
            actor: request.actor,
            action: 'soc.alert_group.close',
            resource: { type: 'alert_group', id: group.id },
            outcome: 'denied',
            correlationId: request.correlationId,
            at,
            reason: 'HUMAN_ACTOR_REQUIRED',
          }),
        );
        return failure('FORBIDDEN', 'HUMAN_ACTOR_REQUIRED', 'El cierre grupal requiere una sesión humana.');
      }
      if (group.level === 'coarse' && request.confirmCoarse !== true) {
        await recordAudit(
          context.audit,
          auditDraft({
            id: dependencies.ids.next(),
            actor: request.actor,
            action: 'soc.alert_group.close',
            resource: { type: 'alert_group', id: group.id },
            outcome: 'failed',
            correlationId: request.correlationId,
            at,
            reason: 'GROUP_COARSE_CONFIRMATION_REQUIRED',
            metadata: { level: group.level },
          }),
        );
        return failure(
          'INVALID_COMMAND',
          'GROUP_COARSE_CONFIRMATION_REQUIRED',
          'Confirma explícitamente el cierre de un grupo de coincidencia amplia.',
        );
      }
      if (group.alertCount > ALERT_GROUP_CLOSE_LIMIT) {
        await recordAudit(
          context.audit,
          auditDraft({
            id: dependencies.ids.next(),
            actor: request.actor,
            action: 'soc.alert_group.close',
            resource: { type: 'alert_group', id: group.id },
            outcome: 'failed',
            correlationId: request.correlationId,
            at,
            reason: 'GROUP_TOO_LARGE',
            metadata: { alertCount: group.alertCount, maximum: ALERT_GROUP_CLOSE_LIMIT },
          }),
        );
        return failure(
          'INVALID_COMMAND',
          'GROUP_TOO_LARGE',
          `El grupo supera el máximo de ${ALERT_GROUP_CLOSE_LIMIT} alertas por operación.`,
        );
      }
      const memberIds = await context.groups.membersByGroup(
        request.actor.tenantId,
        group.id,
        ALERT_GROUP_CLOSE_LIMIT + 1,
      );
      if (
        group.alertCount !== request.expectedAlertCount ||
        memberIds.length !== request.expectedAlertCount ||
        new Set(memberIds).size !== memberIds.length ||
        !memberIds.includes(request.alertId)
      ) {
        await recordAudit(
          context.audit,
          auditDraft({
            id: dependencies.ids.next(),
            actor: request.actor,
            action: 'soc.alert_group.close',
            resource: { type: 'alert_group', id: group.id },
            outcome: 'failed',
            correlationId: request.correlationId,
            at,
            reason: 'GROUP_MEMBERS_CHANGED',
            metadata: {
              expectedAlertCount: request.expectedAlertCount,
              actualAlertCount: group.alertCount,
              memberCount: memberIds.length,
            },
          }),
        );
        return failure('CONFLICT', 'GROUP_MEMBERS_CHANGED', 'El grupo cambió; vuelve a cargarlo.');
      }

      const planned: PlannedGroupAlert[] = [];
      const skipped: Array<{ alertId: string; reason: AlertGroupCloseSkipReason }> = [];
      const appendSkip = (alertId: string, reason: AlertGroupCloseSkipReason) => {
        skipped.push({ alertId, reason });
      };

      for (const alertId of memberIds) {
        const alert = await context.alerts.byId(request.actor.tenantId, alertId);
        if (!alert) {
          // Una pertenencia sin alerta es una inconsistencia: aborta la operación completa.
          throw new AlertGroupCloseConflict();
        }
        if (!isCollapsible(alert.priority, group.level)) {
          appendSkip(alert.id, 'P1_P2');
          continue;
        }
        if (alert.incidentId) {
          appendSkip(alert.id, 'INCIDENT_LINKED');
          continue;
        }
        if (alert.status === 'closed') {
          appendSkip(alert.id, 'ALREADY_CLOSED');
          continue;
        }

        const transitions: Array<{
          name: 'acknowledge' | 'triage' | 'close';
          from: AlertStatus;
          alert: Alert;
        }> = [];
        let current = alert;
        const apply = (
          name: 'acknowledge' | 'triage' | 'close',
          command: Omit<AlertCommand, 'actorId' | 'at' | 'closureReasonRequired'>,
        ): boolean => {
          const transition = applyAlertCommand(current, {
            ...command,
            actorId: request.actor.subjectId,
            at,
            closureReasonRequired: true,
          });
          if (!transition.ok) return false;
          transitions.push({ name, from: transition.from, alert: transition.alert });
          current = transition.alert;
          return true;
        };

        if (alert.status === 'new') {
          if (alert.assigneeId && alert.assigneeId !== request.actor.subjectId) {
            appendSkip(alert.id, 'ASSIGNED_TO_OTHER');
            continue;
          }
          if (!apply('acknowledge', { name: 'acknowledge', expectedRevision: current.revision })) {
            appendSkip(alert.id, 'UNSUPPORTED_STATUS');
            continue;
          }
          if (
            !apply('triage', {
              name: 'triage',
              expectedRevision: current.revision,
              verdict: request.verdict,
              note: closure.justification.statement,
            })
          ) {
            appendSkip(alert.id, 'UNSUPPORTED_STATUS');
            continue;
          }
        } else if (alert.status === 'acknowledged') {
          if (alert.assigneeId !== request.actor.subjectId) {
            appendSkip(alert.id, alert.assigneeId ? 'ASSIGNED_TO_OTHER' : 'NOT_ASSIGNED');
            continue;
          }
          if (
            !apply('triage', {
              name: 'triage',
              expectedRevision: current.revision,
              verdict: request.verdict,
              note: closure.justification.statement,
            })
          ) {
            appendSkip(alert.id, 'UNSUPPORTED_STATUS');
            continue;
          }
        } else if (alert.status === 'triaged' || alert.status === 'escalated') {
          if (alert.assigneeId !== request.actor.subjectId) {
            appendSkip(alert.id, alert.assigneeId ? 'ASSIGNED_TO_OTHER' : 'NOT_ASSIGNED');
            continue;
          }
          if (alert.verdict !== request.verdict) {
            appendSkip(alert.id, 'VERDICT_MISMATCH');
            continue;
          }
        } else {
          appendSkip(alert.id, 'UNSUPPORTED_STATUS');
          continue;
        }

        if (
          !apply('close', {
            name: 'close',
            expectedRevision: current.revision,
            note: closure.justification.statement,
            closure,
          })
        ) {
          appendSkip(alert.id, 'UNSUPPORTED_STATUS');
          continue;
        }
        planned.push({ original: alert, final: current, transitions });
      }

      const decisionGroupId = planned.length > 0 ? dependencies.ids.next() : null;
      const closedAlertIds: string[] = [];
      for (const item of planned) {
        let eventSequence = 0;
        if (!(await context.alerts.update(item.final, item.original.revision))) {
          // Lanzar, no devolver un error: así PostgreSQL y memoria revierten los miembros previos.
          throw new AlertGroupCloseConflict();
        }
        closedAlertIds.push(item.final.id);
        for (const transition of item.transitions) {
          await recordAudit(
            context.audit,
            auditDraft({
              id: dependencies.ids.next(),
              actor: request.actor,
              action: `soc.alert.${transition.name}`,
              resource: { type: 'alert', id: item.original.id },
              outcome: 'succeeded',
              correlationId: request.correlationId,
              at,
              metadata: {
                from: transition.from,
                to: transition.alert.status,
                verdict: transition.alert.verdict,
                groupId: group.id,
                decisionGroupId,
                ...(transition.name === 'close'
                  ? {
                      closureReason: transition.alert.closureReason,
                      closureOrigin: transition.alert.closureOrigin,
                      evidenceRefs: closure.evidenceRefs.length,
                    }
                  : {}),
              },
            }),
          );
          if (transition.name === 'close') {
            await context.closures.append({
              id: dependencies.ids.next(),
              tenantId: item.original.tenantId,
              alertId: item.original.id,
              kind: 'close',
              verdict: transition.alert.verdict,
              closureReason: transition.alert.closureReason,
              origin: closureOriginFor(request.actor.subjectId),
              actorId: request.actor.subjectId,
              justification: closure.justification,
              evidenceRefs: closure.evidenceRefs,
              decisionGroupId,
              correlationId: request.correlationId,
              at,
            });
          }
          if (transition.name === 'triage' || transition.name === 'close') {
            // Orden estable dentro del mismo agregado: el evento de cierre no puede adelantar
            // al de triaje cuando el outbox desempata mensajes por `availableAt`.
            const eventAt = new Date(at.getTime() + eventSequence);
            eventSequence += 1;
            await publish(
              context,
              [
                alertEvent({
                  type: transition.name === 'triage' ? 'soc.alert.triaged' : 'soc.alert.closed',
                  tenantId: item.original.tenantId,
                  alertId: item.original.id,
                  actorId: request.actor.subjectId,
                  at: eventAt,
                  priority: transition.alert.priority,
                  status: transition.alert.status,
                  title: transition.alert.title,
                  score: transition.alert.score,
                  signal: transition.alert.signal,
                  ruleId: transition.alert.ruleId,
                  reasonCodes: transition.alert.reasons.map((reason) => reason.code).join(', '),
                  relatedAlertCount: transition.alert.relatedAlertIds.length,
                  verdict: transition.alert.verdict,
                  incidentId: transition.alert.incidentId,
                }),
              ],
              dependencies.ids,
            );
          }
        }
      }

      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: 'soc.alert_group.close',
          resource: { type: 'alert_group', id: group.id },
          outcome: planned.length > 0 ? 'succeeded' : 'failed',
          correlationId: request.correlationId,
          at,
          ...(planned.length === 0 ? { reason: 'NO_ELIGIBLE_ALERTS' } : {}),
          metadata: {
            decisionGroupId,
            expectedAlertCount: request.expectedAlertCount,
            closed: planned.length,
            skipped: skipped.length,
            skippedP1P2: skipped.filter((item) => item.reason === 'P1_P2').length,
            skippedIncidentLinked: skipped.filter((item) => item.reason === 'INCIDENT_LINKED').length,
            skippedAssignedElsewhere: skipped.filter((item) => item.reason === 'ASSIGNED_TO_OTHER').length,
            skippedVerdictMismatch: skipped.filter((item) => item.reason === 'VERDICT_MISMATCH').length,
            verdict: request.verdict,
            closureReason: closure.reason,
            level: group.level,
          },
        }),
      );

      return {
        ok: true as const,
        value: {
          groupId: group.id,
          decisionGroupId,
          closed: planned.length,
          closedAlertIds,
          skipped,
        },
      };
    });
  } catch (error) {
    if (error instanceof AlertGroupCloseConflict) {
      return failure('CONFLICT', 'GROUP_WRITE_CONFLICT', 'El grupo cambió durante la operación.');
    }
    throw error;
  }
}

export interface AlertReviewRequest {
  readonly actor: Actor;
  readonly alertId: string;
  readonly correlationId: string;
  /** Investigación del Analista IA que pide la revisión (clave de idempotencia del aviso). */
  readonly investigationId: string;
  /** `immediate`: aviso propio; `digest`: va al resumen de lo suprimido (un mensaje por ventana). */
  readonly urgency: 'immediate' | 'digest';
  /** Agrupa pedidos del mismo caso (regla + entidad opaca, candidato o trabajo). */
  readonly groupKey: string;
  /** Código `UPPER_SNAKE` del motivo; nunca texto libre ni texto de un modelo. */
  readonly reason: string;
}

const REVIEW_CODE = /^[A-Z][A-Z0-9_]{2,63}$/u;
const REVIEW_GROUP = /^[A-Za-z0-9_:|.-]{1,200}$/u;

/**
 * Pide revisión humana de una alerta por la vía de notificación existente: encola el hecho
 * `soc.alert.review_requested` en el outbox (misma transacción que la auditoría), y el despacho
 * aplica ruteo por rol, agrupación, ventanas silenciosas, topes y resumen. No cambia la alerta.
 * Idempotente por investigación: repetirlo no encola un segundo aviso.
 */
export async function requestAlertReview(
  dependencies: SocDependencies,
  request: AlertReviewRequest,
): Promise<SocResult<{ readonly enqueued: boolean; readonly idempotencyKey: string }>> {
  if (
    !REVIEW_CODE.test(request.reason) ||
    !REVIEW_GROUP.test(request.groupKey) ||
    request.investigationId.length < 1 ||
    request.investigationId.length > 128
  ) {
    return failure('INVALID_COMMAND', 'REVIEW_REQUEST_INVALID', 'Pedido de revisión no válido.');
  }
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    const alert = await context.alerts.byId(request.actor.tenantId, request.alertId);
    const decision = authorize({
      actor: request.actor,
      capability: 'alerts.read',
      resource: {
        type: 'alert',
        id: request.alertId,
        tenantId: alert?.tenantId ?? request.actor.tenantId,
      },
    });
    if (!decision.allowed) return failure('FORBIDDEN', decision.reason, decision.detail);
    if (!alert) return failure('NOT_FOUND', 'ALERT_NOT_FOUND', 'La alerta no existe.');
    const event: SocDomainEvent = {
      type: 'soc.alert.review_requested',
      tenantId: alert.tenantId,
      aggregateType: 'alert',
      aggregateId: alert.id,
      occurredAt: at,
      actorId: request.actor.subjectId,
      payload: {
        title: `Revisión pedida por el Analista IA · ${alert.title}`.slice(0, 300),
        priority: alert.priority,
        status: alert.status,
        score: alert.score,
        signal: alert.signal,
        ruleId: alert.ruleId,
        reasonCodes: request.reason,
        relatedAlertCount: alert.relatedAlertIds.length,
        incidentId: alert.incidentId,
        urgency: request.urgency,
        groupKey: request.groupKey,
        investigationId: request.investigationId,
      },
    };
    const message = toOutboxMessage(event, dependencies.ids.next());
    const enqueued = await context.outbox.enqueueIfAbsent(message);
    if (enqueued) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: 'soc.alert.review_requested',
          resource: { type: 'alert', id: alert.id },
          outcome: 'succeeded',
          correlationId: request.correlationId,
          at,
          reason: request.reason,
          metadata: {
            urgency: request.urgency,
            investigationId: request.investigationId,
            priority: alert.priority,
          },
        }),
      );
    }
    return {
      ok: true as const,
      value: { enqueued, idempotencyKey: message.idempotencyKey },
    };
  });
}

export interface OpenIncidentRequest {
  readonly actor: Actor;
  readonly alertId: string;
  readonly title: string;
  readonly severity: IncidentSeverity;
  readonly summary: string;
  readonly correlationId: string;
  readonly expectedAlertRevision: number;
}

export async function openIncidentFromAlert(
  dependencies: SocDependencies,
  request: OpenIncidentRequest,
): Promise<SocResult<Incident>> {
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    const alert = await context.alerts.byId(request.actor.tenantId, request.alertId);
    const decision = authorize({
      actor: request.actor,
      capability: 'incidents.write',
      resource: {
        type: 'alert',
        id: request.alertId,
        tenantId: alert?.tenantId ?? request.actor.tenantId,
      },
    });
    if (!decision.allowed) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: 'soc.incident.open',
          resource: { type: 'alert', id: request.alertId },
          outcome: 'denied',
          correlationId: request.correlationId,
          at,
          reason: decision.reason,
        }),
      );
      return failure('FORBIDDEN', decision.reason, decision.detail);
    }
    if (!alert) return failure('NOT_FOUND', 'ALERT_NOT_FOUND', 'La alerta no existe.');
    if (alert.revision !== request.expectedAlertRevision) {
      return failure('CONFLICT', 'REVISION_STALE', 'La alerta cambió mientras se abría el caso.');
    }
    if (alert.incidentId) {
      return failure('CONFLICT', 'ALERT_ALREADY_LINKED', 'La alerta ya pertenece a un caso.');
    }
    const incident = openIncident({
      id: dependencies.ids.next(),
      tenantId: alert.tenantId,
      title: request.title,
      severity: request.severity,
      ownerId: request.actor.subjectId,
      summary: request.summary,
      alertIds: [alert.id],
      openedAt: at,
    });
    await context.incidents.insert(incident);
    if (
      !(await context.alerts.update(linkAlertToIncident(alert, incident.id, at), alert.revision))
    ) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó la alerta.');
    }
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action: 'soc.incident.open',
        resource: { type: 'incident', id: incident.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: { severity: incident.severity, alertId: alert.id },
      }),
    );
    await publish(
      context,
      [
        incidentEvent({
          type: 'soc.incident.opened',
          tenantId: incident.tenantId,
          incidentId: incident.id,
          actorId: request.actor.subjectId,
          at,
          severity: incident.severity,
          status: incident.status,
          title: incident.title,
          alertCount: incident.alertIds.length,
        }),
      ],
      dependencies.ids,
    );
    return { ok: true as const, value: incident };
  });
}

export interface AttachAlertRequest {
  readonly actor: Actor;
  readonly alertId: string;
  readonly incidentId: string;
  readonly correlationId: string;
  readonly expectedAlertRevision: number;
}

/**
 * Asocia una alerta a un incidente abierto en una sola transacción: el incidente suma la alerta
 * (`attach_alert`) y la alerta queda vinculada (`incidentId`). Auditado como
 * `soc.incident.attach_alert`. No cambia el estado del incidente.
 */
export async function attachAlertToIncident(
  dependencies: SocDependencies,
  request: AttachAlertRequest,
): Promise<SocResult<Incident>> {
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    const incident = await context.incidents.byId(request.actor.tenantId, request.incidentId);
    const decision = authorize({
      actor: request.actor,
      capability: 'incidents.write',
      resource: {
        type: 'incident',
        id: request.incidentId,
        tenantId: incident?.tenantId ?? request.actor.tenantId,
        closed: incident?.status === 'closed',
      },
      rejectWhenClosed: true,
    });
    if (!decision.allowed) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: 'soc.incident.attach_alert',
          resource: { type: 'incident', id: request.incidentId },
          outcome: 'denied',
          correlationId: request.correlationId,
          at,
          reason: decision.reason,
        }),
      );
      return failure('FORBIDDEN', decision.reason, decision.detail);
    }
    if (!incident) return failure('NOT_FOUND', 'INCIDENT_NOT_FOUND', 'El caso no existe.');
    const alert = await context.alerts.byId(request.actor.tenantId, request.alertId);
    if (!alert) return failure('NOT_FOUND', 'ALERT_NOT_FOUND', 'La alerta no existe.');
    if (alert.revision !== request.expectedAlertRevision) {
      return failure('CONFLICT', 'REVISION_STALE', 'La alerta cambió mientras se asociaba.');
    }
    if (alert.incidentId) {
      return failure('CONFLICT', 'ALERT_ALREADY_LINKED', 'La alerta ya pertenece a un caso.');
    }
    const transition = applyIncidentCommand(incident, {
      name: 'attach_alert',
      actorId: request.actor.subjectId,
      at,
      expectedRevision: incident.revision,
      alert: { id: alert.id, tenantId: alert.tenantId, triaged: alert.verdict !== null },
    });
    if (!transition.ok) {
      return failure(mapTransitionCode(transition.code), transition.code, transition.detail);
    }
    if (!(await context.incidents.update(transition.incident, incident.revision))) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó el caso.');
    }
    if (
      !(await context.alerts.update(linkAlertToIncident(alert, incident.id, at), alert.revision))
    ) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó la alerta.');
    }
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action: 'soc.incident.attach_alert',
        resource: { type: 'incident', id: incident.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: { alertId: alert.id, alertCount: transition.incident.alertIds.length },
      }),
    );
    return { ok: true as const, value: transition.incident };
  });
}

export interface IncidentCommandRequest {
  readonly actor: Actor;
  readonly incidentId: string;
  readonly correlationId: string;
  readonly command: Omit<
    IncidentCommand,
    'actorId' | 'at' | 'untriagedAlertIds' | 'openRequiredTaskIds'
  >;
}

export async function executeIncidentCommand(
  dependencies: SocDependencies,
  request: IncidentCommandRequest,
): Promise<SocResult<Incident>> {
  const at = dependencies.clock.now();
  return dependencies.unitOfWork.run(async (context) => {
    const incident = await context.incidents.byId(request.actor.tenantId, request.incidentId);
    const decision = authorize({
      actor: request.actor,
      capability: request.command.name === 'close' ? 'incidents.close' : 'incidents.write',
      resource: {
        type: 'incident',
        id: request.incidentId,
        tenantId: incident?.tenantId ?? request.actor.tenantId,
        closed: incident?.status === 'closed',
      },
      rejectWhenClosed: request.command.name !== 'reopen',
    });
    if (!decision.allowed) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: `soc.incident.${request.command.name}`,
          resource: { type: 'incident', id: request.incidentId },
          outcome: 'denied',
          correlationId: request.correlationId,
          at,
          reason: decision.reason,
        }),
      );
      return failure('FORBIDDEN', decision.reason, decision.detail);
    }
    if (!incident) return failure('NOT_FOUND', 'INCIDENT_NOT_FOUND', 'El caso no existe.');

    const linked = await context.alerts.byIncident(incident.tenantId, incident.id);
    const tasks =
      request.command.name === 'close'
        ? await context.tasks.byIncident(incident.tenantId, incident.id)
        : [];
    const transition = applyIncidentCommand(incident, {
      ...request.command,
      actorId: request.actor.subjectId,
      at,
      untriagedAlertIds: linked.filter((alert) => alert.verdict === null).map((alert) => alert.id),
      openRequiredTaskIds: tasks.filter(blocksClosure).map((task) => task.id),
    });
    if (!transition.ok) {
      await recordAudit(
        context.audit,
        auditDraft({
          id: dependencies.ids.next(),
          actor: request.actor,
          action: `soc.incident.${request.command.name}`,
          resource: { type: 'incident', id: incident.id },
          outcome: 'failed',
          correlationId: request.correlationId,
          at,
          reason: transition.code,
          metadata: { detail: transition.detail },
        }),
      );
      return failure(mapTransitionCode(transition.code), transition.code, transition.detail);
    }
    if (!(await context.incidents.update(transition.incident, incident.revision))) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó el caso.');
    }
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action: `soc.incident.${request.command.name}`,
        resource: { type: 'incident', id: incident.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: { from: transition.from, to: transition.incident.status },
      }),
    );
    await publish(
      context,
      [
        incidentEvent({
          type:
            request.command.name === 'close'
              ? 'soc.incident.closed'
              : 'soc.incident.status_changed',
          tenantId: incident.tenantId,
          incidentId: incident.id,
          actorId: request.actor.subjectId,
          at,
          severity: transition.incident.severity,
          status: transition.incident.status,
          title: transition.incident.title,
          alertCount: transition.incident.alertIds.length,
        }),
      ],
      dependencies.ids,
    );
    return { ok: true as const, value: transition.incident };
  });
}

export type { TriageVerdict };

/* ------------------------------------------------- Trabajo del incidente (S5-D8) */

interface IncidentWorkScope {
  readonly actor: Actor;
  readonly incidentId: string;
  readonly correlationId: string;
}

/**
 * Autoriza y carga el incidente para una operación de tareas o notas. Un incidente cerrado
 * no admite trabajo nuevo: primero se reabre, y eso queda auditado. El rechazo por permiso
 * se audita como `denied`; hacia afuera, el inexistente responde igual.
 */
async function incidentForWork(
  dependencies: SocDependencies,
  context: SocTransactionContext,
  scope: IncidentWorkScope,
  capability: 'incidents.tasks.write' | 'incidents.notes.write',
  action: string,
  at: Date,
): Promise<SocResult<Incident>> {
  const incident = await context.incidents.byId(scope.actor.tenantId, scope.incidentId);
  const decision = authorize({
    actor: scope.actor,
    capability,
    resource: {
      type: 'incident',
      id: scope.incidentId,
      tenantId: incident?.tenantId ?? scope.actor.tenantId,
      closed: incident?.status === 'closed',
    },
    rejectWhenClosed: true,
  });
  if (!decision.allowed) {
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: scope.actor,
        action,
        resource: { type: 'incident', id: scope.incidentId },
        outcome: 'denied',
        correlationId: scope.correlationId,
        at,
        reason: decision.reason,
      }),
    );
    return failure('FORBIDDEN', decision.reason, decision.detail);
  }
  if (!incident) return failure('NOT_FOUND', 'INCIDENT_NOT_FOUND', 'El caso no existe.');
  return { ok: true, value: incident };
}

async function auditWorkFailure(
  dependencies: SocDependencies,
  context: SocTransactionContext,
  scope: IncidentWorkScope,
  action: string,
  resource: { readonly type: string; readonly id: string },
  at: Date,
  code: TaskErrorCode,
  detail: string,
): Promise<SocResult<never>> {
  await recordAudit(
    context.audit,
    auditDraft({
      id: dependencies.ids.next(),
      actor: scope.actor,
      action,
      resource,
      outcome: 'failed',
      correlationId: scope.correlationId,
      at,
      reason: code,
      metadata: { detail, incidentId: scope.incidentId },
    }),
  );
  return failure(mapTransitionCode(code), code, detail);
}

export interface CreateTaskRequest extends IncidentWorkScope {
  readonly title: string;
  readonly description?: string;
  readonly required: boolean;
  readonly assigneeId?: string | null;
  readonly dueAt?: Date | null;
}

export async function createIncidentTask(
  dependencies: SocDependencies,
  request: CreateTaskRequest,
): Promise<SocResult<IncidentTask>> {
  const at = dependencies.clock.now();
  const action = 'soc.incident.task.created';
  return dependencies.unitOfWork.run(async (context) => {
    const loaded = await incidentForWork(
      dependencies,
      context,
      request,
      'incidents.tasks.write',
      action,
      at,
    );
    if (!loaded.ok) return loaded;
    const created = createTask({
      id: dependencies.ids.next(),
      tenantId: loaded.value.tenantId,
      incidentId: loaded.value.id,
      title: request.title,
      ...(request.description === undefined ? {} : { description: request.description }),
      required: request.required,
      ...(request.assigneeId === undefined ? {} : { assigneeId: request.assigneeId }),
      ...(request.dueAt === undefined ? {} : { dueAt: request.dueAt }),
      createdBy: request.actor.subjectId,
      at,
    });
    if (!created.ok) {
      return auditWorkFailure(
        dependencies,
        context,
        request,
        action,
        { type: 'incident', id: loaded.value.id },
        at,
        created.code,
        created.detail,
      );
    }
    await context.tasks.insert(created.value);
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action,
        resource: { type: 'incident_task', id: created.value.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: { incidentId: loaded.value.id, required: created.value.required },
      }),
    );
    return { ok: true as const, value: created.value };
  });
}

export interface TaskCommandRequest extends IncidentWorkScope {
  readonly taskId: string;
  readonly command: Omit<TaskCommand, 'at'>;
}

export async function executeTaskCommand(
  dependencies: SocDependencies,
  request: TaskCommandRequest,
): Promise<SocResult<IncidentTask>> {
  const at = dependencies.clock.now();
  const action = `soc.incident.task.${request.command.name}`;
  return dependencies.unitOfWork.run(async (context) => {
    const loaded = await incidentForWork(
      dependencies,
      context,
      request,
      'incidents.tasks.write',
      action,
      at,
    );
    if (!loaded.ok) return loaded;
    const task = await context.tasks.byId(loaded.value.tenantId, request.taskId);
    if (!task || task.incidentId !== loaded.value.id) {
      return failure('NOT_FOUND', 'TASK_NOT_FOUND', 'La tarea no existe en este caso.');
    }
    const transition = applyTaskCommand(task, { ...request.command, at });
    if (!transition.ok) {
      return auditWorkFailure(
        dependencies,
        context,
        request,
        action,
        { type: 'incident_task', id: task.id },
        at,
        transition.code,
        transition.detail,
      );
    }
    if (!(await context.tasks.update(transition.value, task.revision))) {
      return failure('CONFLICT', 'REVISION_STALE', 'Otra escritura modificó la tarea.');
    }
    const reason = request.command.reason?.trim();
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action,
        resource: { type: 'incident_task', id: task.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        ...(reason ? { reason } : {}),
        metadata: { incidentId: loaded.value.id, from: task.status, to: transition.value.status },
      }),
    );
    return { ok: true as const, value: transition.value };
  });
}

export interface AddNoteRequest extends IncidentWorkScope {
  readonly body: string;
  readonly correctsNoteId?: string | null;
}

export async function addIncidentNote(
  dependencies: SocDependencies,
  request: AddNoteRequest,
): Promise<SocResult<IncidentNote>> {
  const at = dependencies.clock.now();
  const action = 'soc.incident.note.added';
  return dependencies.unitOfWork.run(async (context) => {
    const loaded = await incidentForWork(
      dependencies,
      context,
      request,
      'incidents.notes.write',
      action,
      at,
    );
    if (!loaded.ok) return loaded;
    if (request.correctsNoteId) {
      const corrected = await context.notes.byId(loaded.value.tenantId, request.correctsNoteId);
      if (!corrected || corrected.incidentId !== loaded.value.id) {
        return failure('NOT_FOUND', 'NOTE_NOT_FOUND', 'La nota a corregir no existe en este caso.');
      }
    }
    const created = createNote({
      id: dependencies.ids.next(),
      tenantId: loaded.value.tenantId,
      incidentId: loaded.value.id,
      authorId: request.actor.subjectId,
      body: request.body,
      correctsNoteId: request.correctsNoteId ?? null,
      at,
    });
    if (!created.ok) {
      return auditWorkFailure(
        dependencies,
        context,
        request,
        action,
        { type: 'incident', id: loaded.value.id },
        at,
        created.code,
        created.detail,
      );
    }
    await context.notes.insert(created.value);
    // La auditoría registra que hubo nota y qué corrige; el cuerpo vive solo en la bitácora.
    await recordAudit(
      context.audit,
      auditDraft({
        id: dependencies.ids.next(),
        actor: request.actor,
        action,
        resource: { type: 'incident_note', id: created.value.id },
        outcome: 'succeeded',
        correlationId: request.correlationId,
        at,
        metadata: {
          incidentId: loaded.value.id,
          ...(created.value.correctsNoteId ? { correctsNoteId: created.value.correctsNoteId } : {}),
        },
      }),
    );
    return { ok: true as const, value: created.value };
  });
}

/** Uso interno del módulo (casos de uso de aprendizaje); no se reexporta en `index.ts`. */
export { auditDraft as socAuditDraft, failure as socFailure, publish as socPublish };
