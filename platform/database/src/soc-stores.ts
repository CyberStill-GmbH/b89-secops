/**
 * Adaptadores PostgreSQL de C-17, C-19 y C-20.
 *
 * Todo el trabajo de un caso de uso —estado, AuditEvent y mensaje de outbox— ocurre en
 * una sola transacción (`PrismaSocUnitOfWork`). Esa es la única forma de que la promesa
 * del dominio se cumpla: si el commit falla, no queda ni alerta huérfana, ni auditoría
 * de algo que no pasó, ni notificación de un hecho que se deshizo.
 *
 * Los `update` usan compare-and-set sobre `revision` y devuelven `false` en lugar de
 * lanzar: el conflicto por concurrencia es un resultado esperado del negocio, no un
 * error de infraestructura.
 *
 * Además del lado de escritura, este archivo expone `PrismaSocQueries`: lecturas fuera de
 * transacción para los listados del BFF, la ventana de correlación de C-16 y el relay del
 * outbox. Los tipos son filas planas; la traducción al dominio vive en el adapter del
 * módulo SOC, de modo que `platform` no depende de `modules`.
 */

import { Prisma, type PrismaClient } from '../generated/client/client.js';
import { PrismaIncidentNoteStore, PrismaIncidentTaskStore } from './incident-work-stores.js';
import { runDatabaseTransaction } from './transaction.js';

type Tx = Prisma.TransactionClient;

/* ------------------------------------------------------------------ Auditoría */

export interface SealedAuditRow {
  readonly id: string;
  readonly tenantId: string;
  readonly sequence: bigint;
  readonly occurredAt: Date;
  readonly actor: {
    readonly id: string;
    readonly type: 'user' | 'service' | 'system';
    readonly sessionId?: string;
    readonly ip?: string;
  };
  readonly action: string;
  readonly resource: { readonly type: string; readonly id: string };
  readonly outcome: 'allowed' | 'denied' | 'succeeded' | 'failed';
  readonly correlationId: string;
  readonly reason?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly previousHash: string;
  readonly hash: string;
}

interface AuditQueryShape {
  readonly tenantId: string;
  readonly from: Date;
  readonly to: Date;
  readonly pageSize: number;
  readonly cursor: string | null;
  readonly action: string | null;
  readonly actorId: string | null;
  readonly resourceType: string | null;
  readonly resourceId: string | null;
  readonly outcome: readonly string[];
}

function toAuditRow(row: {
  id: string;
  tenantId: string;
  sequence: bigint;
  occurredAt: Date;
  actorId: string;
  actorType: string;
  actorSession: string | null;
  actorIp: string | null;
  action: string;
  resourceType: string;
  resourceId: string;
  outcome: string;
  correlationId: string;
  reason: string | null;
  metadata: unknown;
  previousHash: string;
  hash: string;
}): SealedAuditRow {
  return {
    id: row.id,
    tenantId: row.tenantId,
    sequence: row.sequence,
    occurredAt: row.occurredAt,
    actor: {
      id: row.actorId,
      type: row.actorType as 'user' | 'service' | 'system',
      ...(row.actorSession === null ? {} : { sessionId: row.actorSession }),
      ...(row.actorIp === null ? {} : { ip: row.actorIp }),
    },
    action: row.action,
    resource: { type: row.resourceType, id: row.resourceId },
    outcome: row.outcome as SealedAuditRow['outcome'],
    correlationId: row.correlationId,
    ...(row.reason === null ? {} : { reason: row.reason }),
    ...(row.metadata === null || row.metadata === undefined
      ? {}
      : { metadata: row.metadata as Record<string, unknown> }),
    previousHash: row.previousHash,
    hash: row.hash,
  };
}

export class PrismaAuditStore {
  public constructor(private readonly tx: Tx) {}

  public async head(
    tenantId: string,
  ): Promise<{ readonly sequence: bigint; readonly hash: string } | undefined> {
    // Dentro de una transacción, una violación de unicidad aborta la transacción completa
    // y el reintento de `recordAudit` ya no puede ejecutarse. Por eso la cabeza se lee
    // bajo un advisory lock por tenant: los escritores concurrentes de la misma cadena se
    // serializan hasta el commit y la unicidad `(tenant, sequence)` queda como red final.
    await this.tx
      .$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`audit:${tenantId}`}, 0))`;
    const last = await this.tx.auditEvent.findFirst({
      where: { tenantId },
      orderBy: { sequence: 'desc' },
      select: { sequence: true, hash: true },
    });
    return last ?? undefined;
  }

  public async append(event: SealedAuditRow): Promise<void> {
    await this.tx.auditEvent.create({
      data: {
        id: event.id,
        tenantId: event.tenantId,
        sequence: event.sequence,
        occurredAt: event.occurredAt,
        actorId: event.actor.id,
        actorType: event.actor.type,
        actorSession: event.actor.sessionId ?? null,
        actorIp: event.actor.ip ?? null,
        action: event.action,
        resourceType: event.resource.type,
        resourceId: event.resource.id,
        outcome: event.outcome,
        correlationId: event.correlationId,
        reason: event.reason ?? null,
        metadata: (event.metadata ?? null) as Prisma.InputJsonValue,
        previousHash: event.previousHash,
        hash: event.hash,
      },
    });
  }

  public async read(query: AuditQueryShape): Promise<{
    readonly events: readonly SealedAuditRow[];
    readonly nextCursor: string | null;
  }> {
    const rows = await this.tx.auditEvent.findMany({
      where: {
        tenantId: query.tenantId,
        occurredAt: { gte: query.from, lte: query.to },
        ...(query.cursor ? { sequence: { gt: BigInt(query.cursor) } } : {}),
        ...(query.action ? { action: query.action } : {}),
        ...(query.actorId ? { actorId: query.actorId } : {}),
        ...(query.resourceType ? { resourceType: query.resourceType } : {}),
        ...(query.resourceId ? { resourceId: query.resourceId } : {}),
        ...(query.outcome.length > 0 ? { outcome: { in: [...query.outcome] } } : {}),
      },
      orderBy: { sequence: 'asc' },
      take: query.pageSize + 1,
    });
    const page = rows.slice(0, query.pageSize).map(toAuditRow);
    const last = page.at(-1);
    return {
      events: page,
      nextCursor: rows.length > page.length && last ? last.sequence.toString() : null,
    };
  }

  public async range(
    tenantId: string,
    fromSequence: bigint,
    limit: number,
  ): Promise<readonly SealedAuditRow[]> {
    const rows = await this.tx.auditEvent.findMany({
      where: { tenantId, sequence: { gte: fromSequence } },
      orderBy: { sequence: 'asc' },
      take: limit,
    });
    return rows.map(toAuditRow);
  }
}

/* ----------------------------------------------------------------- Alertas */

export interface AlertRow {
  readonly id: string;
  readonly tenantId: string;
  readonly candidateId: string;
  readonly eventRecordId: string;
  readonly title: string;
  readonly priority: string;
  readonly score: number;
  readonly reasons: readonly {
    readonly code: string;
    readonly delta: number;
    readonly detail: string;
  }[];
  readonly status: string;
  readonly assigneeId: string | null;
  readonly verdict: string | null;
  readonly triageNote: string | null;
  readonly incidentId: string | null;
  readonly occurredAt: Date;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly revision: number;
  readonly entityKeys: readonly string[];
  readonly entityRefs: readonly string[];
  readonly signal: string | null;
  readonly ruleId: string | null;
  readonly relatedAlertIds: readonly string[];
  readonly closureReason: string | null;
  readonly closureOrigin: string | null;
  readonly closedBy: string | null;
  readonly closedAt: Date | null;
  readonly effectivePriority?: string | null;
  readonly demotedBy?: string | null;
}

export class PrismaAlertStore {
  public constructor(private readonly tx: Tx) {}

  public async byId(tenantId: string, alertId: string): Promise<AlertRow | undefined> {
    const row = await this.tx.socAlert.findFirst({ where: { id: alertId, tenantId } });
    return row ? (row as unknown as AlertRow) : undefined;
  }

  public async insertIfAbsent(alert: AlertRow): Promise<boolean> {
    const created = await this.tx.socAlert.createMany({
      data: [
        {
          id: alert.id,
          tenantId: alert.tenantId,
          candidateId: alert.candidateId,
          eventRecordId: alert.eventRecordId,
          title: alert.title,
          priority: alert.priority,
          score: alert.score,
          reasons: alert.reasons as unknown as Prisma.InputJsonValue,
          status: alert.status,
          assigneeId: alert.assigneeId,
          verdict: alert.verdict,
          triageNote: alert.triageNote,
          incidentId: alert.incidentId,
          occurredAt: alert.occurredAt,
          createdAt: alert.createdAt,
          updatedAt: alert.updatedAt,
          revision: alert.revision,
          entityKeys: [...alert.entityKeys],
          entityRefs: [...alert.entityRefs],
          signal: alert.signal,
          ruleId: alert.ruleId,
          relatedAlertIds: [...alert.relatedAlertIds],
          closureReason: alert.closureReason,
          closureOrigin: alert.closureOrigin,
          closedBy: alert.closedBy,
          closedAt: alert.closedAt,
          effectivePriority: alert.effectivePriority ?? null,
          demotedBy: alert.demotedBy ?? null,
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }

  public async update(alert: AlertRow, expectedRevision: number): Promise<boolean> {
    const updated = await this.tx.socAlert.updateMany({
      where: { id: alert.id, tenantId: alert.tenantId, revision: expectedRevision },
      data: {
        status: alert.status,
        assigneeId: alert.assigneeId,
        verdict: alert.verdict,
        triageNote: alert.triageNote,
        incidentId: alert.incidentId,
        updatedAt: alert.updatedAt,
        revision: alert.revision,
        closureReason: alert.closureReason,
        closureOrigin: alert.closureOrigin,
        closedBy: alert.closedBy,
        closedAt: alert.closedAt,
        effectivePriority: alert.effectivePriority ?? null,
        demotedBy: alert.demotedBy ?? null,
      },
    });
    return updated.count === 1;
  }

  public async byIncident(tenantId: string, incidentId: string): Promise<readonly AlertRow[]> {
    const rows = await this.tx.socAlert.findMany({ where: { tenantId, incidentId } });
    return rows as unknown as readonly AlertRow[];
  }
}

/* ----------------------------------------------------- Cierres (aprendizaje SOC) */

export interface AlertClosureRow {
  readonly id: string;
  readonly tenantId: string;
  readonly alertId: string;
  readonly kind: string;
  readonly verdict: string | null;
  readonly closureReason: string | null;
  readonly origin: string;
  readonly actorId: string;
  readonly justification: unknown;
  readonly evidenceRefs: readonly unknown[];
  readonly decisionGroupId: string | null;
  readonly correlationId: string;
  readonly at: Date;
}

/** Solo inserta: la tabla es append-only también en SQL (triggers). */
export class PrismaAlertClosureStore {
  public constructor(private readonly tx: Tx) {}

  public async append(row: AlertClosureRow): Promise<void> {
    await this.tx.socAlertClosure.create({
      data: {
        id: row.id,
        tenantId: row.tenantId,
        alertId: row.alertId,
        kind: row.kind,
        verdict: row.verdict,
        closureReason: row.closureReason,
        origin: row.origin,
        actorId: row.actorId,
        justification:
          row.justification === null ? Prisma.DbNull : (row.justification as Prisma.InputJsonValue),
        evidenceRefs: row.evidenceRefs as unknown as Prisma.InputJsonValue,
        decisionGroupId: row.decisionGroupId,
        correlationId: row.correlationId,
        at: row.at,
      },
    });
  }
}

/* ------------------------------------------------- Huellas (aprendizaje SOC) */

export interface AlertFingerprintRow {
  readonly alertId: string;
  readonly tenantId: string;
  readonly ruleKey: string | null;
  readonly fingerprint: string;
  readonly level: string;
  readonly version: string;
  readonly normalizerVersion: string;
  readonly components: Readonly<Record<string, string | null>>;
  readonly computedAt: Date;
}

/** Una huella por alerta: `false` si ya existía (la ingesta se repite sin reescribir). */
export class PrismaAlertFingerprintStore {
  public constructor(private readonly tx: Tx) {}

  public async insertIfAbsent(row: AlertFingerprintRow): Promise<boolean> {
    const created = await this.tx.socAlertFingerprint.createMany({
      data: [
        {
          alertId: row.alertId,
          tenantId: row.tenantId,
          ruleKey: row.ruleKey,
          fingerprint: row.fingerprint,
          level: row.level,
          version: row.version,
          normalizerVersion: row.normalizerVersion,
          components: row.components as Prisma.InputJsonValue,
          computedAt: row.computedAt,
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }
}

/* -------------------------------------------------- Grupos (aprendizaje SOC) */

export interface AlertGroupRow {
  readonly id: string;
  readonly tenantId: string;
  readonly fingerprint: string;
  readonly ruleKey: string | null;
  readonly level: string;
  readonly status: string;
  readonly firstSeenAt: Date;
  readonly lastSeenAt: Date;
  readonly alertCount: number;
  readonly primaryAlertId: string;
  readonly highestPriority: string;
  readonly revision: number;
}

export class PrismaAlertGroupStore {
  public constructor(private readonly tx: Tx) {}

  /** Lee por ID y mantiene el bloqueo de la fila para serializar cierres e ingestas. */
  public async byIdForUpdate(
    tenantId: string,
    groupId: string,
  ): Promise<AlertGroupRow | undefined> {
    if (!UUID_PATTERN.test(groupId)) return undefined;
    const rows = await this.tx.$queryRaw<AlertGroupRow[]>`
      SELECT id, tenant_id AS "tenantId", fingerprint, rule_key AS "ruleKey", level, status,
             first_seen_at AS "firstSeenAt", last_seen_at AS "lastSeenAt",
             alert_count AS "alertCount", primary_alert_id AS "primaryAlertId",
             highest_priority AS "highestPriority", revision
        FROM soc_alert_groups
       WHERE tenant_id = ${tenantId} AND id = ${groupId}
       FOR UPDATE`;
    return rows[0];
  }

  /** Lee miembros bajo el bloqueo del grupo que mantiene la unidad de trabajo. */
  public async membersByGroup(
    tenantId: string,
    groupId: string,
    limit: number,
  ): Promise<readonly string[]> {
    if (!UUID_PATTERN.test(groupId)) return [];
    const rows = await this.tx.socAlertGroupMember.findMany({
      where: { tenantId, groupId },
      orderBy: [{ joinedAt: 'desc' }, { alertId: 'desc' }],
      take: Math.min(Math.max(limit, 1), SOC_QUERY_LIMITS.maximumListRows),
      select: { alertId: true },
    });
    return rows.map((row) => row.alertId);
  }

  /**
   * Lee el grupo abierto **bloqueando su fila** hasta el fin de la transacción. En READ COMMITTED,
   * dos ingestas que lo leyeran sin bloqueo harían fallar el CAS de la segunda y su alerta quedaría
   * sin grupo; con el bloqueo esperan su turno y la segunda lee el contador ya actualizado.
   */
  public async openByFingerprint(
    tenantId: string,
    fingerprint: string,
  ): Promise<AlertGroupRow | undefined> {
    const rows = await this.tx.$queryRaw<AlertGroupRow[]>`
      SELECT id, tenant_id AS "tenantId", fingerprint, rule_key AS "ruleKey", level, status,
             first_seen_at AS "firstSeenAt", last_seen_at AS "lastSeenAt",
             alert_count AS "alertCount", primary_alert_id AS "primaryAlertId",
             highest_priority AS "highestPriority", revision
        FROM soc_alert_groups
       WHERE tenant_id = ${tenantId} AND fingerprint = ${fingerprint} AND status = 'open'
       FOR UPDATE`;
    return rows[0];
  }

  /** `false` si ya había un grupo abierto para la huella (índice único parcial). */
  public async insertIfAbsent(group: AlertGroupRow): Promise<boolean> {
    const created = await this.tx.socAlertGroup.createMany({
      data: [{ ...group }],
      skipDuplicates: true,
    });
    return created.count === 1;
  }

  public async update(group: AlertGroupRow, expectedRevision: number): Promise<boolean> {
    const updated = await this.tx.socAlertGroup.updateMany({
      where: { id: group.id, tenantId: group.tenantId, revision: expectedRevision },
      data: {
        status: group.status,
        firstSeenAt: group.firstSeenAt,
        lastSeenAt: group.lastSeenAt,
        alertCount: group.alertCount,
        highestPriority: group.highestPriority,
        revision: group.revision,
      },
    });
    return updated.count === 1;
  }

  public async addMember(member: {
    readonly tenantId: string;
    readonly groupId: string;
    readonly alertId: string;
    readonly joinedAt: Date;
  }): Promise<void> {
    await this.tx.socAlertGroupMember.createMany({ data: [{ ...member }], skipDuplicates: true });
  }
}

/* ------------------------------------------- Patrones de FP (aprendizaje SOC · D) */

export interface LearningPatternRow {
  readonly id: string;
  readonly tenantId: string;
  readonly ruleKey: string;
  readonly fingerprint: string;
  readonly normalizerVersion: string;
  readonly level: string;
  readonly components: Readonly<Record<string, string | null>>;
  readonly maxAction: string;
  readonly closureReason: string;
  readonly status: string;
  readonly proposedBy: string;
  readonly ownerId: string | null;
  readonly originAlertIds: readonly string[];
  readonly originClosers: readonly string[];
  readonly confirmations: number;
  readonly distinctAlerts: number;
  readonly distinctDays: number;
  readonly distinctAnalysts: number;
  readonly truePositiveSeen: number;
  readonly priorityCeiling: string;
  readonly readinessBlockers: readonly string[];
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly activatedAt: Date | null;
  readonly expiresAt: Date | null;
  readonly renewalCount: number;
  readonly revision: number;
}

export interface PatternApprovalRow {
  readonly id: string;
  readonly tenantId: string;
  readonly patternId: string;
  readonly patternRevision: number;
  readonly stage: string;
  readonly approverId: string;
  readonly decision: string;
  readonly comment: string;
  readonly at: Date;
}

export interface PatternEventRow {
  readonly id: string;
  readonly tenantId: string;
  readonly patternId: string;
  readonly fromStatus: string | null;
  readonly toStatus: string;
  readonly reason: string;
  readonly actorId: string;
  readonly at: Date;
}

/** Estados abiertos: espejo del índice único parcial `soc_learning_patterns_open_fingerprint_key`. */
const OPEN_PATTERN_STATUSES = [
  'candidate',
  'pending_second_approval',
  'approved',
  'active',
  'paused',
];

function patternData(row: LearningPatternRow) {
  return {
    ...row,
    components: row.components as Prisma.InputJsonValue,
    originAlertIds: [...row.originAlertIds],
    originClosers: [...row.originClosers],
    readinessBlockers: [...row.readinessBlockers],
  };
}

export class PrismaLearningPatternStore {
  public constructor(private readonly tx: Tx) {}

  public async byId(tenantId: string, patternId: string): Promise<LearningPatternRow | undefined> {
    if (!UUID_PATTERN.test(patternId)) return undefined;
    const row = await this.tx.socLearningPattern.findFirst({ where: { id: patternId, tenantId } });
    return (row as LearningPatternRow | null) ?? undefined;
  }

  /** Lee el patrón abierto de la huella bloqueando su fila hasta el fin de la transacción. */
  public async openByFingerprint(
    tenantId: string,
    fingerprint: string,
  ): Promise<LearningPatternRow | undefined> {
    const rows = await this.tx.$queryRaw<{ id: string }[]>`
      SELECT id FROM soc_learning_patterns
       WHERE tenant_id = ${tenantId} AND fingerprint = ${fingerprint}
         AND status IN ('candidate', 'pending_second_approval', 'approved', 'active', 'paused')
       FOR UPDATE`;
    const id = rows[0]?.id;
    if (!id) return undefined;
    const row = await this.tx.socLearningPattern.findFirst({ where: { id, tenantId } });
    return (row as LearningPatternRow | null) ?? undefined;
  }

  public activeByRule(tenantId: string, ruleKey: string): Promise<readonly LearningPatternRow[]> {
    return this.tx.socLearningPattern.findMany({
      where: { tenantId, ruleKey, status: 'active' },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: 200,
    }) as Promise<LearningPatternRow[]>;
  }

  public listOpen(tenantId: string): Promise<readonly LearningPatternRow[]> {
    return this.tx.socLearningPattern.findMany({
      where: { tenantId, status: { in: OPEN_PATTERN_STATUSES } },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      take: SOC_QUERY_LIMITS.maximumListRows,
    }) as Promise<LearningPatternRow[]>;
  }

  /** `false` si ya había un patrón abierto para la huella (índice único parcial). */
  public async insertIfAbsent(row: LearningPatternRow): Promise<boolean> {
    const created = await this.tx.socLearningPattern.createMany({
      data: [patternData(row)],
      skipDuplicates: true,
    });
    return created.count === 1;
  }

  public async update(row: LearningPatternRow, expectedRevision: number): Promise<boolean> {
    const { id, tenantId, createdAt: _createdAt, ...data } = patternData(row);
    const updated = await this.tx.socLearningPattern.updateMany({
      where: { id, tenantId, revision: expectedRevision },
      data,
    });
    return updated.count === 1;
  }

  public approvals(tenantId: string, patternId: string): Promise<readonly PatternApprovalRow[]> {
    return this.tx.socLearningPatternApproval.findMany({
      where: { tenantId, patternId },
      orderBy: [{ at: 'asc' }, { id: 'asc' }],
    });
  }

  public async appendApproval(row: PatternApprovalRow): Promise<void> {
    await this.tx.socLearningPatternApproval.create({ data: { ...row } });
  }

  public async appendEvent(row: PatternEventRow): Promise<void> {
    await this.tx.socLearningPatternEvent.create({ data: { ...row } });
  }
}

/* ----------------------------------------- Registro del motor (aprendizaje SOC · E) */

export interface LearningDecisionRow {
  readonly id: string;
  readonly tenantId: string;
  readonly alertId: string;
  readonly mode: string;
  readonly engineVersion: string;
  readonly fingerprint: string;
  readonly level: string;
  readonly ruleKey: string | null;
  readonly patternId: string | null;
  readonly proposedAction: string;
  readonly appliedAction: string;
  readonly escalateReason: string | null;
  readonly confidence: string;
  readonly checks: unknown;
  readonly drift: unknown;
  readonly sampled: boolean;
  readonly samplingKeyVersion?: string | null;
  readonly at: Date;
}

export interface LearningReviewRow {
  readonly id: string;
  readonly tenantId: string;
  readonly decisionId: string;
  readonly alertId: string;
  readonly patternId: string | null;
  readonly kind: string;
  readonly status: string;
  readonly reviewerId: string | null;
  readonly truePositive: boolean | null;
  readonly comment: string | null;
  readonly at: Date;
  readonly resolvedAt: Date | null;
  readonly revision: number;
}

export interface LearningReversalRow {
  readonly id: string;
  readonly tenantId: string;
  readonly decisionId: string;
  readonly alertId: string;
  readonly patternId: string | null;
  readonly actorId: string;
  readonly reason: string;
  readonly reopened: boolean;
  readonly at: Date;
}

export interface LearningCountersRow {
  readonly autoClosedLastHour: number;
  readonly autoClosedToday: number;
  readonly autoClosedSinceReview: number;
  readonly agreedSamplesLast30Days: number;
}

export class PrismaLearningRecordStore {
  public constructor(private readonly tx: Tx) {}

  /** `false` si la alerta ya tenía decisión (restricción única sobre `alert_id`). */
  public async appendDecision(row: LearningDecisionRow): Promise<boolean> {
    const created = await this.tx.socLearningDecision.createMany({
      data: [
        {
          ...row,
          checks: row.checks as Prisma.InputJsonValue,
          drift: row.drift === null ? Prisma.DbNull : (row.drift as Prisma.InputJsonValue),
          samplingKeyVersion: row.samplingKeyVersion ?? null,
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }

  public async decisionById(
    tenantId: string,
    id: string,
  ): Promise<LearningDecisionRow | undefined> {
    if (!UUID_PATTERN.test(id)) return undefined;
    const row = await this.tx.socLearningDecision.findFirst({ where: { id, tenantId } });
    return row ?? undefined;
  }

  public async decisionByAlert(
    tenantId: string,
    alertId: string,
  ): Promise<LearningDecisionRow | undefined> {
    if (!UUID_PATTERN.test(alertId)) return undefined;
    const row = await this.tx.socLearningDecision.findFirst({ where: { alertId, tenantId } });
    return row ?? undefined;
  }

  /**
   * Cierres propuestos fuera de sombra desde `since` (activación del patrón): última hora, día de
   * Lima en curso y desde la última revisión resuelta; y muestras acordadas en 30 días.
   */
  public async counters(
    tenantId: string,
    patternId: string,
    now: Date,
    since: Date,
    dayStart: Date,
  ): Promise<LearningCountersRow> {
    const hourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const monthAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
    const rows = await this.tx.$queryRaw<
      { hour: bigint; today: bigint; since_review: bigint; agreed: bigint }[]
    >`
      WITH last_review AS (
        SELECT max(resolved_at) AS at FROM soc_learning_reviews
         WHERE tenant_id = ${tenantId} AND pattern_id = ${patternId}::uuid AND resolved_at IS NOT NULL
      ), closes AS (
        SELECT at FROM soc_learning_decisions
         WHERE tenant_id = ${tenantId} AND pattern_id = ${patternId}::uuid
           AND proposed_action = 'AUTO_CLOSE' AND mode <> 'shadow' AND at >= ${since}
      )
      SELECT
        (SELECT count(*) FROM closes WHERE at > ${hourAgo}) AS hour,
        (SELECT count(*) FROM closes WHERE at >= ${dayStart}) AS today,
        (SELECT count(*) FROM closes, last_review
          WHERE last_review.at IS NULL OR closes.at > last_review.at) AS since_review,
        (SELECT count(*) FROM soc_learning_reviews
          WHERE tenant_id = ${tenantId} AND pattern_id = ${patternId}::uuid
            AND kind = 'quality_sample' AND status = 'agreed' AND resolved_at > ${monthAgo}) AS agreed`;
    const row = rows[0];
    return {
      autoClosedLastHour: Number(row?.hour ?? 0),
      autoClosedToday: Number(row?.today ?? 0),
      autoClosedSinceReview: Number(row?.since_review ?? 0),
      agreedSamplesLast30Days: Number(row?.agreed ?? 0),
    };
  }

  public async insertReview(row: LearningReviewRow): Promise<void> {
    await this.tx.socLearningReview.create({ data: { ...row } });
  }

  public async reviewById(tenantId: string, id: string): Promise<LearningReviewRow | undefined> {
    if (!UUID_PATTERN.test(id)) return undefined;
    const row = await this.tx.socLearningReview.findFirst({ where: { id, tenantId } });
    return row ?? undefined;
  }

  public async updateReview(row: LearningReviewRow, expectedRevision: number): Promise<boolean> {
    const updated = await this.tx.socLearningReview.updateMany({
      where: { id: row.id, tenantId: row.tenantId, revision: expectedRevision },
      data: {
        status: row.status,
        reviewerId: row.reviewerId,
        truePositive: row.truePositive,
        comment: row.comment,
        resolvedAt: row.resolvedAt,
        revision: row.revision,
      },
    });
    return updated.count === 1;
  }

  public async appendReversal(row: LearningReversalRow): Promise<void> {
    await this.tx.socLearningReversal.create({ data: { ...row } });
  }
}

/* ------------------------------------------- Cola del motor (aprendizaje SOC · fase 2) */

export interface LearningJobRow {
  readonly alertId: string;
  readonly tenantId: string;
  readonly fingerprint: unknown;
  readonly signals: unknown;
  readonly status: string;
  readonly attempts: number;
  readonly availableAt: Date;
  readonly leaseUntil: Date | null;
  readonly claimId: string | null;
  readonly lastError: string | null;
  readonly enqueuedAt: Date;
  readonly finishedAt: Date | null;
}

export interface LearningEngineStateRow {
  readonly tenantId: string;
  readonly paused: boolean;
  readonly reason: string | null;
  readonly since: Date | null;
  readonly revision: number;
}

export interface RuleEnablementRow {
  readonly id: string;
  readonly tenantId: string;
  readonly ruleKey: string;
  readonly mode: string;
  readonly status: string;
  readonly reason: string;
  readonly requestedBy: string;
  readonly requestedAt: Date;
  readonly approvedBy: string | null;
  readonly approvedAt: Date | null;
  readonly expiresAt: Date;
  readonly revokedBy: string | null;
  readonly revokedAt: Date | null;
  readonly revision: number;
}

export interface ContextEntryRow {
  readonly id: string;
  readonly tenantId: string;
  readonly kind: string;
  readonly value: string;
  readonly reason: string;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly expiresAt: Date;
  readonly revokedBy: string | null;
  readonly revokedAt: Date | null;
  readonly revision: number;
}

/** Habilitaciones y contexto: inserción única por regla abierta y CAS por `revision`. */
export class PrismaLearningGovernanceStore {
  public constructor(private readonly tx: Tx) {}

  public async enablementById(
    tenantId: string,
    id: string,
  ): Promise<RuleEnablementRow | undefined> {
    if (!UUID_PATTERN.test(id)) return undefined;
    return (
      (await this.tx.socLearningRuleEnablement.findFirst({ where: { id, tenantId } })) ?? undefined
    );
  }

  public async insertEnablement(row: RuleEnablementRow): Promise<boolean> {
    const created = await this.tx.socLearningRuleEnablement.createMany({
      data: [{ ...row }],
      skipDuplicates: true,
    });
    return created.count === 1;
  }

  public async updateEnablement(
    row: RuleEnablementRow,
    expectedRevision: number,
  ): Promise<boolean> {
    const { id, tenantId, ...data } = row;
    const updated = await this.tx.socLearningRuleEnablement.updateMany({
      where: { id, tenantId, revision: expectedRevision },
      data,
    });
    return updated.count === 1;
  }

  public async contextById(tenantId: string, id: string): Promise<ContextEntryRow | undefined> {
    if (!UUID_PATTERN.test(id)) return undefined;
    return (
      (await this.tx.socLearningContextEntry.findFirst({ where: { id, tenantId } })) ?? undefined
    );
  }

  public async insertContext(row: ContextEntryRow): Promise<void> {
    await this.tx.socLearningContextEntry.create({ data: { ...row } });
  }

  public async updateContext(row: ContextEntryRow, expectedRevision: number): Promise<boolean> {
    const { id, tenantId, ...data } = row;
    const updated = await this.tx.socLearningContextEntry.updateMany({
      where: { id, tenantId, revision: expectedRevision },
      data,
    });
    return updated.count === 1;
  }
}

/** Estado del motor: CAS por `revision` (`null` = primera fila). */
export class PrismaLearningEngineStateStore {
  public constructor(private readonly tx: Tx) {}

  public async get(tenantId: string): Promise<LearningEngineStateRow | undefined> {
    const row = await this.tx.socLearningEngineState.findUnique({ where: { tenantId } });
    return row ?? undefined;
  }

  public async save(
    row: LearningEngineStateRow,
    expectedRevision: number | null,
  ): Promise<boolean> {
    if (expectedRevision === null) {
      const created = await this.tx.socLearningEngineState.createMany({
        data: [{ ...row }],
        skipDuplicates: true,
      });
      return created.count === 1;
    }
    const updated = await this.tx.socLearningEngineState.updateMany({
      where: { tenantId: row.tenantId, revision: expectedRevision },
      data: { paused: row.paused, reason: row.reason, since: row.since, revision: row.revision },
    });
    return updated.count === 1;
  }
}

/** Dentro de la transacción de la ingesta. */
export class PrismaLearningJobStore {
  public constructor(private readonly tx: Tx) {}

  public async enqueue(row: LearningJobRow): Promise<boolean> {
    const created = await this.tx.socLearningJob.createMany({
      data: [
        {
          ...row,
          fingerprint: row.fingerprint as Prisma.InputJsonValue,
          signals: row.signals === null ? Prisma.DbNull : (row.signals as Prisma.InputJsonValue),
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }
}

/** Fuera de transacción: lo usa el worker. */
export class PrismaLearningJobQueue {
  public constructor(private readonly client: PrismaClient) {}

  /** Reclama pendientes vencidos y leases caducados sin bloquear a otros workers. */
  public claim(input: {
    readonly limit: number;
    readonly leaseMs: number;
    readonly now: Date;
    readonly claimId: string;
  }): Promise<readonly LearningJobRow[]> {
    const leaseUntil = new Date(input.now.getTime() + input.leaseMs);
    return this.client.$queryRaw<LearningJobRow[]>`
      WITH picked AS (
        SELECT alert_id FROM soc_learning_jobs
         WHERE (status = 'pending' AND available_at <= ${input.now})
            OR (status = 'leased' AND lease_until < ${input.now})
         ORDER BY available_at
         LIMIT ${input.limit}
         FOR UPDATE SKIP LOCKED
      )
      UPDATE soc_learning_jobs j
         SET status = 'leased', lease_until = ${leaseUntil}, claim_id = ${input.claimId}::uuid,
             attempts = j.attempts + 1
        FROM picked
       WHERE j.alert_id = picked.alert_id
      RETURNING j.alert_id AS "alertId", j.tenant_id AS "tenantId", j.fingerprint, j.signals, j.status,
                j.attempts, j.available_at AS "availableAt", j.lease_until AS "leaseUntil",
                j.claim_id AS "claimId", j.last_error AS "lastError", j.enqueued_at AS "enqueuedAt",
                j.finished_at AS "finishedAt"`;
  }

  public async complete(alertId: string, claimId: string, now: Date): Promise<boolean> {
    const updated = await this.client.socLearningJob.updateMany({
      where: { alertId, claimId, status: 'leased' },
      data: { status: 'done', finishedAt: now, leaseUntil: null, claimId: null, lastError: null },
    });
    return updated.count === 1;
  }

  public async fail(
    alertId: string,
    claimId: string,
    error: string,
    now: Date,
    retryAt: Date | null,
  ): Promise<boolean> {
    const updated = await this.client.socLearningJob.updateMany({
      where: { alertId, claimId, status: 'leased' },
      data:
        retryAt === null
          ? { status: 'dead', finishedAt: now, leaseUntil: null, claimId: null, lastError: error }
          : {
              status: 'pending',
              availableAt: retryAt,
              leaseUntil: null,
              claimId: null,
              lastError: error,
            },
    });
    return updated.count === 1;
  }

  public async heartbeat(beat: {
    readonly workerId: string;
    readonly tenantId: string;
    readonly at: Date;
    readonly claimed: number;
    readonly failed: number;
  }): Promise<void> {
    await this.client.socLearningWorkerHeartbeat.upsert({
      where: { workerId: beat.workerId },
      create: {
        workerId: beat.workerId,
        tenantId: beat.tenantId,
        beatAt: beat.at,
        claimed: beat.claimed,
        failed: beat.failed,
      },
      update: {
        tenantId: beat.tenantId,
        beatAt: beat.at,
        claimed: beat.claimed,
        failed: beat.failed,
      },
    });
  }

  public async recordConfig(event: {
    readonly id: string;
    readonly tenantId: string;
    readonly configHash: string;
    readonly maxMode: string;
    readonly activeRules: number;
    readonly killSwitch: boolean;
    readonly samplingKeyVersion: string | null;
    readonly at: Date;
  }): Promise<void> {
    await this.client.socLearningConfigEvent.create({ data: { ...event } });
  }
}

/** Último cierre vigente de una alerta con su huella (evidencia de la etapa D). */
export interface LearningClosureRow {
  readonly alertId: string;
  readonly actorId: string;
  readonly at: Date;
  readonly closureReason: string | null;
  readonly origin: string;
  readonly decisionGroupId: string | null;
  readonly priority: string;
  readonly ruleKey: string | null;
  readonly fingerprint: string;
  readonly level: string;
  readonly normalizerVersion: string;
  readonly components: Readonly<Record<string, string | null>>;
}

export interface SourceCoverageRow {
  readonly source: string;
  readonly fine: number;
  readonly total: number;
}

/* --------------------------------------------------------------- Incidentes */

export interface IncidentRow {
  readonly id: string;
  readonly tenantId: string;
  readonly title: string;
  readonly severity: string;
  readonly status: string;
  readonly ownerId: string;
  readonly summary: string;
  readonly openedAt: Date;
  readonly updatedAt: Date;
  readonly closedAt: Date | null;
  readonly closureReason: string | null;
  readonly revision: number;
}

export class PrismaIncidentStore {
  public constructor(private readonly tx: Tx) {}

  public async byId(tenantId: string, incidentId: string): Promise<IncidentRow | undefined> {
    const row = await this.tx.socIncident.findFirst({ where: { id: incidentId, tenantId } });
    return row ?? undefined;
  }

  public async insert(incident: IncidentRow): Promise<void> {
    await this.tx.socIncident.create({ data: { ...incident } });
  }

  public async update(incident: IncidentRow, expectedRevision: number): Promise<boolean> {
    const updated = await this.tx.socIncident.updateMany({
      where: { id: incident.id, tenantId: incident.tenantId, revision: expectedRevision },
      data: {
        title: incident.title,
        severity: incident.severity,
        status: incident.status,
        ownerId: incident.ownerId,
        summary: incident.summary,
        updatedAt: incident.updatedAt,
        closedAt: incident.closedAt,
        closureReason: incident.closureReason,
        revision: incident.revision,
      },
    });
    return updated.count === 1;
  }
}

/* -------------------------------------------------------------- Unidad de trabajo */

/* --------------------------------------------------------------- Candidatos */

export interface CandidateRow {
  readonly id: string;
  readonly tenantId: string;
  readonly eventRecordId: string;
  readonly eventUid: string;
  readonly idempotencyKey: string;
  readonly priority: string;
  readonly score: number;
  readonly reasons: readonly {
    readonly code: string;
    readonly delta: number;
    readonly detail: string;
  }[];
  readonly rulesetId: string;
  readonly rulesetVersion: string;
  readonly occurredAt: Date;
  readonly createdAt: Date;
  readonly title: string;
  readonly entityKeys: readonly string[];
  readonly signal: string | null;
  readonly ruleId: string | null;
  readonly relatedAlertIds: readonly string[];
}

export class PrismaCandidateStore {
  public constructor(private readonly tx: Tx) {}

  public async byIdempotencyKey(tenantId: string, key: string): Promise<CandidateRow | undefined> {
    const row = await this.tx.detectionCandidate.findUnique({
      where: { tenantId_idempotencyKey: { tenantId, idempotencyKey: key } },
    });
    return row ? (row as unknown as CandidateRow) : undefined;
  }

  /** La unicidad `(tenant, idempotency_key)` resuelve la carrera entre dos promotores. */
  public async insertIfAbsent(candidate: CandidateRow): Promise<boolean> {
    const created = await this.tx.detectionCandidate.createMany({
      data: [
        {
          id: candidate.id,
          tenantId: candidate.tenantId,
          eventRecordId: candidate.eventRecordId,
          eventUid: candidate.eventUid,
          idempotencyKey: candidate.idempotencyKey,
          priority: candidate.priority,
          score: candidate.score,
          reasons: candidate.reasons as unknown as Prisma.InputJsonValue,
          rulesetId: candidate.rulesetId,
          rulesetVersion: candidate.rulesetVersion,
          title: candidate.title,
          occurredAt: candidate.occurredAt,
          createdAt: candidate.createdAt,
          entityKeys: [...candidate.entityKeys],
          signal: candidate.signal,
          ruleId: candidate.ruleId,
          relatedAlertIds: [...candidate.relatedAlertIds],
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }
}

/* ------------------------------------------------------------- Outbox SOC */

/** Mensaje reclamado: el token identifica este claim y solo él puede cerrarlo. */
export interface ClaimedSocOutboxRow extends SocOutboxRow {
  readonly claimToken: string;
}

export interface SocOutboxRow {
  readonly messageId: string;
  readonly tenantId: string;
  readonly aggregateType: 'alert' | 'incident';
  readonly aggregateId: string;
  readonly messageType: string;
  readonly schemaVersion: string;
  readonly idempotencyKey: string;
  readonly payload: Readonly<Record<string, string | number | boolean | null>>;
  readonly availableAt: Date;
}

export class PrismaSocOutboxStore {
  public constructor(private readonly tx: Tx) {}

  /** `false` si el hecho ya estaba publicado: la unicidad de la clave lo decide. */
  public async enqueueIfAbsent(message: SocOutboxRow): Promise<boolean> {
    const created = await this.tx.socOutboxMessage.createMany({
      data: [
        {
          messageId: message.messageId,
          tenantId: message.tenantId,
          aggregateType: message.aggregateType,
          aggregateId: message.aggregateId,
          messageType: message.messageType,
          schemaVersion: message.schemaVersion,
          idempotencyKey: message.idempotencyKey,
          payload: message.payload as Prisma.InputJsonValue,
          availableAt: message.availableAt,
        },
      ],
      skipDuplicates: true,
    });
    return created.count === 1;
  }
}

/* -------------------------------------------------------------- Unidad de trabajo */

export interface SocStores {
  readonly alerts: PrismaAlertStore;
  readonly closures: PrismaAlertClosureStore;
  readonly fingerprints: PrismaAlertFingerprintStore;
  readonly groups: PrismaAlertGroupStore;
  readonly patterns: PrismaLearningPatternStore;
  readonly learning: PrismaLearningRecordStore;
  readonly learningJobs: PrismaLearningJobStore;
  readonly learningState: PrismaLearningEngineStateStore;
  readonly learningGovernance: PrismaLearningGovernanceStore;
  readonly incidents: PrismaIncidentStore;
  readonly tasks: PrismaIncidentTaskStore;
  readonly notes: PrismaIncidentNoteStore;
  readonly audit: PrismaAuditStore;
  readonly candidates: PrismaCandidateStore;
  readonly outbox: PrismaSocOutboxStore;
  readonly tx: Tx;
}

export class PrismaSocUnitOfWork {
  public constructor(private readonly client: PrismaClient) {}

  public run<T>(work: (stores: SocStores) => Promise<T>): Promise<T> {
    return runDatabaseTransaction(this.client, (tx) =>
      work({
        alerts: new PrismaAlertStore(tx),
        closures: new PrismaAlertClosureStore(tx),
        fingerprints: new PrismaAlertFingerprintStore(tx),
        groups: new PrismaAlertGroupStore(tx),
        patterns: new PrismaLearningPatternStore(tx),
        learning: new PrismaLearningRecordStore(tx),
        learningJobs: new PrismaLearningJobStore(tx),
        learningState: new PrismaLearningEngineStateStore(tx),
        learningGovernance: new PrismaLearningGovernanceStore(tx),
        incidents: new PrismaIncidentStore(tx),
        tasks: new PrismaIncidentTaskStore(tx),
        notes: new PrismaIncidentNoteStore(tx),
        audit: new PrismaAuditStore(tx),
        candidates: new PrismaCandidateStore(tx),
        outbox: new PrismaSocOutboxStore(tx),
        tx,
      }),
    );
  }
}

/* ------------------------------------------------------------------ Lecturas */

/**
 * Tope de filas por listado. Los listados del BFF paginan por cursor sobre el resultado
 * filtrado; este tope acota memoria y tiempo frente a un tenant con volumen anómalo. El
 * total (`count`) sí es exacto. Si el volumen medido lo exige, la paginación pasa a
 * keyset en SQL sin cambiar el contrato HTTP.
 */
export const SOC_QUERY_LIMITS = Object.freeze({
  maximumListRows: 2_000,
  maximumCorrelationRows: 500,
  maximumOutboxBatch: 200,
  /** Cierres leídos por refresco de patrones (etapa D): los más recientes. */
  maximumLearningRows: 20_000,
});

export interface AlertListFilter {
  readonly tenantId: string;
  readonly ruleId?: string;
  /** `open` = todo lo no cerrado; un estado concreto filtra por igualdad. */
  readonly status?: string;
  readonly priority?: string;
  /** Texto ya normalizado a minúsculas por el llamador. */
  readonly search?: string;
  /** Referencia opaca `ent_…` (D-10b) para ver todas las alertas de una entidad. */
  readonly entityRef?: string;
  /** `oldest`: ascendente por (occurredAt, id). `after` es el cursor exclusivo en ese sentido. */
  readonly order?: 'newest' | 'oldest';
  readonly after?: { readonly occurredAt: Date; readonly id: string };
}

export interface IncidentListFilter {
  readonly tenantId: string;
  readonly statuses?: readonly string[];
  readonly search?: string;
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;

function alertWhere(filter: AlertListFilter): Prisma.SocAlertWhereInput {
  const search = filter.search?.trim();
  const and: Prisma.SocAlertWhereInput[] = [];
  if (search) {
    and.push({
      OR: [
        { title: { contains: search, mode: 'insensitive' } },
        { assigneeId: { contains: search, mode: 'insensitive' } },
        ...(UUID_PATTERN.test(search) ? [{ id: search }] : []),
      ],
    });
  }
  if (filter.after) {
    const op = filter.order === 'oldest' ? 'gt' : 'lt';
    and.push({
      OR: [
        { occurredAt: { [op]: filter.after.occurredAt } },
        { occurredAt: filter.after.occurredAt, id: { [op]: filter.after.id } },
      ],
    });
  }
  return {
    tenantId: filter.tenantId,
    ...(filter.ruleId ? { ruleId: filter.ruleId } : {}),
    ...(filter.status === 'open'
      ? { status: { not: 'closed' } }
      : filter.status
        ? { status: filter.status }
        : {}),
    ...(filter.priority ? { priority: filter.priority } : {}),
    ...(filter.entityRef ? { entityRefs: { has: filter.entityRef } } : {}),
    ...(and.length ? { AND: and } : {}),
  };
}

export interface IncidentWithAlertsRow extends IncidentRow {
  readonly alertIds: readonly string[];
}

interface ClosureMemoryRow {
  readonly closureId: string;
  readonly alertId: string;
  readonly decisionId: string;
  readonly revision: number;
  readonly origin: 'human';
  readonly reason: string;
  readonly closedAt: Date;
  readonly expiresAt: Date;
  readonly evidenceRefCount: number;
}

const closureProjection = Prisma.sql`
  closure_id AS "closureId", alert_id AS "alertId", decision_id AS "decisionId",
  revision, origin, closure_reason AS reason, closed_at AS "closedAt",
  closed_at + interval '720 hours' AS "expiresAt", evidence_ref_count AS "evidenceRefCount"`;

function currentClosures(tenantId: string, now: Date) {
  return Prisma.sql`FROM soc_learnable_closures WHERE tenant_id = ${tenantId}
    AND closed_at <= ${now} AND closed_at > ${new Date(now.getTime() - 30 * 86_400_000)}`;
}

export class PrismaSocQueries {
  public constructor(private readonly client: PrismaClient) {}

  public async currentClosureEvidence(tenantId: string, alertIds: readonly string[], now: Date) {
    const ids = alertIds.filter((id) => UUID_PATTERN.test(id));
    if (ids.length === 0) return [];
    return this.client.$queryRaw<ClosureMemoryRow[]>`
      SELECT ${closureProjection} ${currentClosures(tenantId, now)}
        AND alert_id = ANY(${ids}::uuid[])`;
  }

  public async listClosureMemory(filter: {
    readonly tenantId: string;
    readonly ruleId: string;
    readonly entityRef: string;
    readonly now: Date;
    readonly excludeIds?: readonly string[];
  }) {
    const excluded = (filter.excludeIds ?? []).filter((id) => UUID_PATTERN.test(id));
    return this.client.$queryRaw<ClosureMemoryRow[]>`
      SELECT * FROM (
        SELECT DISTINCT ON (decision_id) ${closureProjection} ${currentClosures(filter.tenantId, filter.now)}
          AND rule_id = ${filter.ruleId} AND entity_refs @> ARRAY[${filter.entityRef}]::text[]
          AND alert_id <> ALL(${excluded}::uuid[])
        ORDER BY decision_id, closed_at DESC, closure_id DESC
      ) decisions ORDER BY "closedAt" DESC, "closureId" DESC LIMIT 8`;
  }

  public async alertById(tenantId: string, alertId: string): Promise<AlertRow | undefined> {
    if (!UUID_PATTERN.test(alertId)) return undefined;
    const row = await this.client.socAlert.findFirst({ where: { id: alertId, tenantId } });
    return row ? (row as unknown as AlertRow) : undefined;
  }

  /**
   * Etapa D. Último registro de cierre por alerta (una reapertura posterior lo anula) cerrado
   * desde `since`, con su huella y prioridad. Acotado a `maximumLearningRows`.
   */
  public learningClosures(tenantId: string, since: Date): Promise<readonly LearningClosureRow[]> {
    return this.client.$queryRaw<LearningClosureRow[]>`
      SELECT c.alert_id AS "alertId", c.actor_id AS "actorId", c.at,
             c.closure_reason AS "closureReason", c.origin, c.decision_group_id AS "decisionGroupId",
             a.priority, f.rule_key AS "ruleKey", f.fingerprint, f.level,
             f.normalizer_version AS "normalizerVersion", f.components
        FROM (
          SELECT DISTINCT ON (alert_id)
                 alert_id, kind, actor_id, at, closure_reason, origin, decision_group_id
            FROM soc_alert_closures
           WHERE tenant_id = ${tenantId}
           ORDER BY alert_id, alert_revision DESC NULLS LAST, at DESC, recorded_at DESC
        ) c
        JOIN soc_alert_fingerprints f ON f.alert_id = c.alert_id AND f.tenant_id = ${tenantId}
        JOIN soc_alerts a ON a.id = c.alert_id AND a.tenant_id = ${tenantId}
       WHERE c.kind = 'close' AND c.at >= ${since}
       ORDER BY c.at DESC
       LIMIT ${SOC_QUERY_LIMITS.maximumLearningRows}`;
  }

  /** Etapa D/E · lecturas de la consola. */
  public async listLearningPatterns(filter: {
    readonly tenantId: string;
    readonly status?: string;
    readonly limit: number;
  }): Promise<{ readonly items: readonly LearningPatternRow[]; readonly total: number }> {
    const where = {
      tenantId: filter.tenantId,
      ...(filter.status ? { status: filter.status } : {}),
    };
    const [items, total] = await Promise.all([
      this.client.socLearningPattern.findMany({
        where,
        orderBy: [{ updatedAt: 'desc' }, { id: 'asc' }],
        take: Math.min(filter.limit, SOC_QUERY_LIMITS.maximumListRows),
      }),
      this.client.socLearningPattern.count({ where }),
    ]);
    return { items: items as LearningPatternRow[], total };
  }

  public async learningPatternById(
    tenantId: string,
    patternId: string,
  ): Promise<LearningPatternRow | undefined> {
    if (!UUID_PATTERN.test(patternId)) return undefined;
    const row = await this.client.socLearningPattern.findFirst({
      where: { id: patternId, tenantId },
    });
    return (row as LearningPatternRow | null) ?? undefined;
  }

  public async learningPatternHistory(
    tenantId: string,
    patternId: string,
  ): Promise<{
    readonly approvals: readonly PatternApprovalRow[];
    readonly events: readonly PatternEventRow[];
  }> {
    if (!UUID_PATTERN.test(patternId)) return { approvals: [], events: [] };
    const [approvals, events] = await Promise.all([
      this.client.socLearningPatternApproval.findMany({
        where: { tenantId, patternId },
        orderBy: [{ at: 'asc' }, { id: 'asc' }],
      }),
      this.client.socLearningPatternEvent.findMany({
        where: { tenantId, patternId },
        orderBy: [{ at: 'asc' }, { id: 'asc' }],
        take: SOC_QUERY_LIMITS.maximumListRows,
      }),
    ]);
    return { approvals, events };
  }

  public async listLearningDecisions(filter: {
    readonly tenantId: string;
    readonly alertId?: string;
    readonly patternId?: string;
    readonly limit: number;
  }): Promise<{ readonly items: readonly LearningDecisionRow[]; readonly total: number }> {
    if (
      (filter.alertId && !UUID_PATTERN.test(filter.alertId)) ||
      (filter.patternId && !UUID_PATTERN.test(filter.patternId))
    ) {
      return { items: [], total: 0 };
    }
    const where = {
      tenantId: filter.tenantId,
      ...(filter.alertId ? { alertId: filter.alertId } : {}),
      ...(filter.patternId ? { patternId: filter.patternId } : {}),
    };
    const [items, total] = await Promise.all([
      this.client.socLearningDecision.findMany({
        where,
        orderBy: [{ at: 'desc' }, { id: 'asc' }],
        take: Math.min(filter.limit, SOC_QUERY_LIMITS.maximumListRows),
      }),
      this.client.socLearningDecision.count({ where }),
    ]);
    return { items, total };
  }

  public async listLearningReviews(filter: {
    readonly tenantId: string;
    readonly status?: string;
    readonly limit: number;
  }): Promise<{ readonly items: readonly LearningReviewRow[]; readonly total: number }> {
    const where = {
      tenantId: filter.tenantId,
      ...(filter.status ? { status: filter.status } : {}),
    };
    const [items, total] = await Promise.all([
      this.client.socLearningReview.findMany({
        where,
        orderBy: [{ at: 'desc' }, { id: 'asc' }],
        take: Math.min(filter.limit, SOC_QUERY_LIMITS.maximumListRows),
      }),
      this.client.socLearningReview.count({ where }),
    ]);
    return { items, total };
  }

  /** Fase 3 · avisos del motor sin publicar pasado su plazo (HOT 2 min, WARM 15 min). */
  public async learningUndeliveredNotices(tenantId: string, now: Date) {
    const hot = new Date(now.getTime() - 2 * 60_000);
    const warm = new Date(now.getTime() - 15 * 60_000);
    const [row] = await this.client.$queryRaw<{ hot: bigint; warm: bigint }[]>`
      SELECT count(*) FILTER (WHERE payload->>'urgency' = 'immediate' AND available_at < ${hot}) AS hot,
             count(*) FILTER (WHERE payload->>'urgency' <> 'immediate' AND available_at < ${warm}) AS warm
        FROM soc_outbox_messages
       WHERE tenant_id = ${tenantId} AND message_type = 'soc.alert.review_requested'
         AND status <> 'published' AND payload->>'reasonCodes' LIKE 'LEARNING%'`;
    return { hot: Number(row?.hot ?? 0), warm: Number(row?.warm ?? 0) };
  }

  public listRuleEnablements(tenantId: string): Promise<readonly RuleEnablementRow[]> {
    return this.client.socLearningRuleEnablement.findMany({
      where: { tenantId },
      orderBy: [{ requestedAt: 'desc' }, { id: 'asc' }],
      take: SOC_QUERY_LIMITS.maximumListRows,
    });
  }

  public listContextEntries(tenantId: string): Promise<readonly ContextEntryRow[]> {
    return this.client.socLearningContextEntry.findMany({
      where: { tenantId },
      orderBy: [{ createdAt: 'desc' }, { id: 'asc' }],
      take: SOC_QUERY_LIMITS.maximumListRows,
    });
  }

  public async learningEngineState(tenantId: string): Promise<LearningEngineStateRow | undefined> {
    const row = await this.client.socLearningEngineState.findUnique({ where: { tenantId } });
    return row ?? undefined;
  }

  /** Fase 2 · informe de sombra: decisiones del período con el estado actual de su alerta. */
  public learningShadowRows(tenantId: string, from: Date, to: Date) {
    return this.client.$queryRaw<
      {
        ruleKey: string | null;
        patternId: string | null;
        mode: string;
        proposedAction: string;
        appliedAction: string;
        escalateReason: string | null;
        alertStatus: string;
        closureOrigin: string | null;
        closureReason: string | null;
        verdict: string | null;
        incidentLinked: boolean;
      }[]
    >`
      SELECT d.rule_key AS "ruleKey", d.pattern_id AS "patternId", d.mode,
             d.proposed_action AS "proposedAction", d.applied_action AS "appliedAction",
             d.escalate_reason AS "escalateReason", a.status AS "alertStatus",
             a.closure_origin AS "closureOrigin", a.closure_reason AS "closureReason", a.verdict,
             a.incident_id IS NOT NULL AS "incidentLinked"
        FROM soc_learning_decisions d
        JOIN soc_alerts a ON a.id = d.alert_id AND a.tenant_id = d.tenant_id
       WHERE d.tenant_id = ${tenantId} AND d.at >= ${from} AND d.at < ${to}
       ORDER BY d.at
       LIMIT 50000`;
  }

  /** Fase 2 · agregados de salud del motor. Sin PII: solo conteos, fechas y códigos. */
  public async learningHealthCounts(tenantId: string, now: Date) {
    const hourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const dayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    const [jobs] = await this.client.$queryRaw<
      {
        pending: bigint;
        expired: bigint;
        oldest: Date | null;
        dead: bigint;
        finished: bigint;
        retried: bigint;
        p95: number | null;
      }[]
    >`
      SELECT count(*) FILTER (WHERE status = 'pending') AS pending,
             count(*) FILTER (WHERE status = 'leased' AND lease_until < ${now}) AS expired,
             min(enqueued_at) FILTER (WHERE status = 'pending') AS oldest,
             count(*) FILTER (WHERE status = 'dead' AND finished_at > ${dayAgo}) AS dead,
             count(*) FILTER (WHERE status = 'done' AND finished_at > ${hourAgo}) AS finished,
             count(*) FILTER (WHERE (status = 'pending' AND last_error IS NOT NULL)
                                 OR (status = 'done' AND finished_at > ${hourAgo} AND attempts > 1)) AS retried,
             percentile_disc(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM finished_at - enqueued_at) * 1000)
               FILTER (WHERE status = 'done' AND finished_at > ${hourAgo}) AS p95
        FROM soc_learning_jobs
       WHERE tenant_id = ${tenantId}`;
    const decisions = await this.client.$queryRaw<
      { applied: string; reason: string | null; proposed: string; n: bigint }[]
    >`
      SELECT applied_action AS applied, escalate_reason AS reason, proposed_action AS proposed, count(*) AS n
        FROM soc_learning_decisions
       WHERE tenant_id = ${tenantId} AND at > ${hourAgo}
       GROUP BY 1, 2, 3`;
    const [beat] = await this.client.$queryRaw<{ at: Date | null }[]>`
      SELECT max(beat_at) AS at FROM soc_learning_worker_heartbeats WHERE tenant_id = ${tenantId}`;
    const [day] = await this.client.$queryRaw<
      { pauses: bigint; reversals: bigint; disagreements: bigint }[]
    >`
      SELECT (SELECT count(*) FROM soc_learning_pattern_events
               WHERE tenant_id = ${tenantId} AND to_status = 'paused' AND at > ${dayAgo}) AS pauses,
             (SELECT count(*) FROM soc_learning_reversals
               WHERE tenant_id = ${tenantId} AND at > ${dayAgo}) AS reversals,
             (SELECT count(*) FROM soc_learning_reviews
               WHERE tenant_id = ${tenantId} AND status = 'disagreed' AND resolved_at > ${dayAgo}) AS disagreements`;
    const [config] = await this.client.$queryRaw<{ changes: bigint; raised: boolean | null }[]>`
      WITH ordered AS (
        SELECT at, config_hash, max_mode,
               lag(config_hash) OVER (ORDER BY at) AS previous_hash,
               lag(max_mode) OVER (ORDER BY at) AS previous_mode
          FROM soc_learning_config_events WHERE tenant_id = ${tenantId}
      ), ranked AS (
        SELECT *, array_position(ARRAY['off','shadow','dry_run','active'], max_mode) AS rank_now,
                  array_position(ARRAY['off','shadow','dry_run','active'], previous_mode) AS rank_before
          FROM ordered WHERE previous_hash IS NOT NULL AND at > ${dayAgo}
      )
      SELECT count(*) FILTER (WHERE config_hash <> previous_hash) AS changes,
             bool_or(rank_now > rank_before) AS raised
        FROM ranked`;
    const byApplied: Record<string, number> = {};
    const byEscalateReason: Record<string, number> = {};
    let total = 0;
    let hypothetical = 0;
    for (const row of decisions) {
      const n = Number(row.n);
      total += n;
      byApplied[row.applied] = (byApplied[row.applied] ?? 0) + n;
      if (row.reason) byEscalateReason[row.reason] = (byEscalateReason[row.reason] ?? 0) + n;
      if (row.proposed === 'AUTO_CLOSE' && row.applied !== 'AUTO_CLOSE') hypothetical += n;
    }
    return {
      heartbeatAt: beat?.at ?? null,
      backlog: {
        pending: Number(jobs?.pending ?? 0),
        expiredLeases: Number(jobs?.expired ?? 0),
        oldestPendingAt: jobs?.oldest ?? null,
      },
      deadLast24h: Number(jobs?.dead ?? 0),
      lastHour: {
        jobsFinished: Number(jobs?.finished ?? 0),
        jobsRetried: Number(jobs?.retried ?? 0),
        latencyP95Ms: jobs?.p95 === null || jobs?.p95 === undefined ? null : Number(jobs.p95),
        decisions: total,
        byApplied,
        byEscalateReason,
        hypotheticalCloses: hypothetical,
      },
      last24h: {
        pauses: Number(day?.pauses ?? 0),
        reversals: Number(day?.reversals ?? 0),
        disagreements: Number(day?.disagreements ?? 0),
        configChanges: Number(config?.changes ?? 0),
        modeRaised: config?.raised === true,
      },
    };
  }

  /** Etapa D. Alertas cerradas sin `closure_origin` (etiquetado retroactivo pendiente). */
  public closedAlertsWithoutOrigin(tenantId: string): Promise<number> {
    return this.client.socAlert.count({
      where: { tenantId, status: 'closed', closureOrigin: null },
    });
  }

  /** Etapa D. Huellas finas / totales por fuente (prefijo de `rule_key`) desde `since`. */
  public async sourceCoverage(
    tenantId: string,
    since: Date,
  ): Promise<readonly SourceCoverageRow[]> {
    const rows = await this.client.$queryRaw<{ source: string; fine: bigint; total: bigint }[]>`
      SELECT split_part(rule_key, ':', 1) AS source,
             count(*) FILTER (WHERE level = 'fine') AS fine,
             count(*) AS total
        FROM soc_alert_fingerprints
       WHERE tenant_id = ${tenantId} AND computed_at >= ${since} AND rule_key IS NOT NULL
       GROUP BY 1`;
    return rows.map((row) => ({
      source: row.source,
      fine: Number(row.fine),
      total: Number(row.total),
    }));
  }

  public async alertGroupById(
    tenantId: string,
    groupId: string,
  ): Promise<AlertGroupRow | undefined> {
    if (!UUID_PATTERN.test(groupId)) return undefined;
    const row = await this.client.socAlertGroup.findFirst({ where: { id: groupId, tenantId } });
    return row ?? undefined;
  }

  public async alertGroupOf(tenantId: string, alertId: string): Promise<AlertGroupRow | undefined> {
    if (!UUID_PATTERN.test(alertId)) return undefined;
    const member = await this.client.socAlertGroupMember.findFirst({
      where: { alertId, tenantId },
      include: { group: true },
    });
    return member?.group ?? undefined;
  }

  /** Grupo de cada alerta, en una sola consulta; las ids inválidas se ignoran. */
  public async alertGroupsOf(
    tenantId: string,
    alertIds: readonly string[],
  ): Promise<ReadonlyMap<string, AlertGroupRow>> {
    const ids = alertIds.filter((id) => UUID_PATTERN.test(id));
    if (ids.length === 0) return new Map();
    const members = await this.client.socAlertGroupMember.findMany({
      where: { tenantId, alertId: { in: ids } },
      include: { group: true },
    });
    return new Map(members.map((member) => [member.alertId, member.group]));
  }

  public async listAlertGroups(filter: {
    readonly tenantId: string;
    readonly status?: string;
    readonly limit: number;
  }): Promise<{ readonly items: readonly AlertGroupRow[]; readonly total: number }> {
    const where = {
      tenantId: filter.tenantId,
      ...(filter.status ? { status: filter.status } : {}),
    };
    const [items, total] = await Promise.all([
      this.client.socAlertGroup.findMany({
        where,
        orderBy: [{ lastSeenAt: 'desc' }, { id: 'asc' }],
        take: Math.min(filter.limit, SOC_QUERY_LIMITS.maximumListRows),
      }),
      this.client.socAlertGroup.count({ where }),
    ]);
    return { items, total };
  }

  public async alertGroupMembers(
    tenantId: string,
    groupId: string,
    limit: number,
  ): Promise<readonly string[]> {
    if (!UUID_PATTERN.test(groupId)) return [];
    const rows = await this.client.socAlertGroupMember.findMany({
      where: { tenantId, groupId },
      orderBy: [{ joinedAt: 'desc' }, { alertId: 'desc' }],
      take: Math.min(limit, SOC_QUERY_LIMITS.maximumListRows),
      select: { alertId: true },
    });
    return rows.map((row) => row.alertId);
  }

  /**
   * Alertas vinculadas a un incidente en una sola consulta: las `limit` más recientes y el
   * total real de vínculos, para que el llamador sepa si recortó.
   */
  public async alertsByIncident(
    tenantId: string,
    incidentId: string,
    limit: number,
  ): Promise<{ readonly rows: readonly AlertRow[]; readonly total: number }> {
    if (!UUID_PATTERN.test(incidentId)) return { rows: [], total: 0 };
    const where = { tenantId, incidentId };
    const [rows, total] = await Promise.all([
      this.client.socAlert.findMany({
        where,
        orderBy: [{ priority: 'asc' }, { occurredAt: 'desc' }, { id: 'desc' }],
        take: Math.min(Math.max(limit, 1), SOC_QUERY_LIMITS.maximumListRows),
      }),
      this.client.socAlert.count({ where }),
    ]);
    return { rows: rows as unknown as readonly AlertRow[], total };
  }

  public async alertByEventRecordId(
    tenantId: string,
    eventRecordId: string,
  ): Promise<AlertRow | undefined> {
    if (!UUID_PATTERN.test(eventRecordId)) return undefined;
    const row = await this.client.socAlert.findFirst({
      where: { tenantId, eventRecordId },
      orderBy: { createdAt: 'asc' },
    });
    return row ? (row as unknown as AlertRow) : undefined;
  }

  public async listAlerts(
    filter: AlertListFilter,
  ): Promise<{ readonly rows: readonly AlertRow[]; readonly total: number }> {
    const where = alertWhere(filter);
    const oldest = filter.order === 'oldest';
    const [rows, total] = await Promise.all([
      this.client.socAlert.findMany({
        where,
        orderBy: oldest
          ? [{ occurredAt: 'asc' }, { id: 'asc' }]
          : [{ occurredAt: 'desc' }, { id: 'desc' }],
        take: SOC_QUERY_LIMITS.maximumListRows,
      }),
      this.client.socAlert.count({ where }),
    ]);
    return { rows: rows as unknown as readonly AlertRow[], total };
  }

  /**
   * Conteos exactos de las alertas de una entidad (índice GIN de `entity_refs`), sin el tope
   * de filas del listado: historial y actividad del Analista IA.
   */
  public async alertStats(filter: {
    readonly now?: Date;
    readonly tenantId: string;
    readonly entityRef: string;
    readonly ruleId?: string;
    readonly since?: Date;
    readonly excludeIds?: readonly string[];
    /** Orígenes de cierre que cuentan como FP; por defecto solo `human`. */
    readonly falsePositiveOrigins?: readonly string[];
  }): Promise<{
    readonly total: number;
    readonly falsePositive: number;
    readonly truePositive: number;
    readonly open: number;
    readonly incidentIds: readonly string[];
  }> {
    const excluded = (filter.excludeIds ?? []).filter((id) => UUID_PATTERN.test(id));
    const where: Prisma.SocAlertWhereInput = {
      tenantId: filter.tenantId,
      entityRefs: { has: filter.entityRef },
      ...(filter.ruleId ? { ruleId: filter.ruleId } : {}),
      ...(filter.since ? { createdAt: { gte: filter.since } } : {}),
      ...(excluded.length > 0 ? { id: { notIn: excluded } } : {}),
    };
    const [total, falsePositive, truePositive, open, incidents] = await Promise.all([
      this.client.socAlert.count({ where }),
      this.client.$queryRaw<{ count: number }[]>`
        SELECT count(DISTINCT decision_id)::int AS count ${currentClosures(filter.tenantId, filter.now ?? new Date())}
          AND ${filter.falsePositiveOrigins?.includes('human') ?? true}
          AND entity_refs @> ARRAY[${filter.entityRef}]::text[]
          ${filter.ruleId ? Prisma.sql`AND rule_id = ${filter.ruleId}` : Prisma.empty}
          ${filter.since ? Prisma.sql`AND created_at >= ${filter.since}` : Prisma.empty}
          AND alert_id <> ALL(${excluded}::uuid[])`,
      this.client.socAlert.count({ where: { ...where, verdict: 'true_positive' } }),
      this.client.socAlert.count({ where: { ...where, status: { not: 'closed' } } }),
      this.client.socAlert.findMany({
        where: { ...where, incidentId: { not: null } },
        distinct: ['incidentId'],
        select: { incidentId: true },
        take: SOC_QUERY_LIMITS.maximumListRows,
      }),
    ]);
    return {
      total,
      falsePositive: falsePositive[0]!.count,
      truePositive,
      open,
      incidentIds: incidents
        .map((row) => row.incidentId)
        .filter((id): id is string => typeof id === 'string'),
    };
  }

  public async incidentById(
    tenantId: string,
    incidentId: string,
  ): Promise<IncidentWithAlertsRow | undefined> {
    if (!UUID_PATTERN.test(incidentId)) return undefined;
    const row = await this.client.socIncident.findFirst({
      where: { id: incidentId, tenantId },
      include: { alerts: { select: { id: true }, orderBy: { occurredAt: 'asc' } } },
    });
    if (!row) return undefined;
    const { alerts, ...incident } = row;
    return { ...incident, alertIds: alerts.map((alert) => alert.id) };
  }

  public async listIncidents(
    filter: IncidentListFilter,
  ): Promise<{ readonly rows: readonly IncidentWithAlertsRow[]; readonly total: number }> {
    const search = filter.search?.trim();
    const where: Prisma.SocIncidentWhereInput = {
      tenantId: filter.tenantId,
      ...(filter.statuses && filter.statuses.length > 0
        ? { status: { in: [...filter.statuses] } }
        : {}),
      ...(search
        ? {
            OR: [
              { title: { contains: search, mode: 'insensitive' } },
              { ownerId: { contains: search, mode: 'insensitive' } },
              { summary: { contains: search, mode: 'insensitive' } },
              ...(UUID_PATTERN.test(search) ? [{ id: search }] : []),
            ],
          }
        : {}),
    };
    const [rows, total] = await Promise.all([
      this.client.socIncident.findMany({
        where,
        include: { alerts: { select: { id: true }, orderBy: { occurredAt: 'asc' } } },
        orderBy: [{ openedAt: 'desc' }, { id: 'desc' }],
        take: SOC_QUERY_LIMITS.maximumListRows,
      }),
      this.client.socIncident.count({ where }),
    ]);
    return {
      rows: rows.map(({ alerts, ...incident }) => ({
        ...incident,
        alertIds: alerts.map((alert) => alert.id),
      })),
      total,
    };
  }

  /**
   * Ventana de correlación de C-16: alertas del tenant que comparten alguna clave de
   * entidad y ocurrieron desde `since`. Usa el índice GIN sobre `entity_keys`.
   */
  public async recentByEntities(
    tenantId: string,
    entityKeys: readonly string[],
    since: Date,
    limit: number,
  ): Promise<
    readonly {
      readonly id: string;
      readonly occurredAt: Date;
      readonly entityKeys: readonly string[];
      readonly signal: string | null;
      readonly ruleId: string | null;
    }[]
  > {
    if (entityKeys.length === 0) return [];
    return this.client.socAlert.findMany({
      where: { tenantId, occurredAt: { gte: since }, entityKeys: { hasSome: [...entityKeys] } },
      select: { id: true, occurredAt: true, entityKeys: true, signal: true, ruleId: true },
      orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
      take: Math.min(Math.max(limit, 1), SOC_QUERY_LIMITS.maximumCorrelationRows),
    });
  }

  /** Instante de la alerta más reciente del tenant (índice `soc_alerts_tenant_time_idx`). */
  public async lastAlertAt(tenantId: string): Promise<Date | null> {
    const row = await this.client.socAlert.findFirst({
      where: { tenantId },
      orderBy: [{ occurredAt: 'desc' }, { id: 'desc' }],
      select: { occurredAt: true },
    });
    return row?.occurredAt ?? null;
  }

  /** Conteos consistentes de la cola del tenant y el lease vencido más antiguo. */
  public async outboxHealth(
    tenantId: string,
    at: Date,
  ): Promise<{
    readonly pending: number;
    readonly processing: number;
    readonly oldestPendingAt: Date | null;
    readonly expiredProcessing: number;
    readonly oldestExpiredProcessingLeaseUntil: Date | null;
  }> {
    const [row] = await this.client.$queryRaw<
      readonly {
        readonly pending: bigint;
        readonly processing: bigint;
        readonly oldest_pending_at: Date | null;
        readonly expired_processing: bigint;
        readonly oldest_expired_processing_lease_until: Date | null;
      }[]
    >`
      SELECT
        (SELECT COUNT(*) FROM "soc_outbox_messages"
          WHERE "tenant_id" = ${tenantId} AND "status" = 'pending') AS pending,
        (SELECT COUNT(*) FROM "soc_outbox_messages"
          WHERE "tenant_id" = ${tenantId} AND "status" = 'processing') AS processing,
        (SELECT MIN("available_at") FROM "soc_outbox_messages"
          WHERE "tenant_id" = ${tenantId} AND "status" = 'pending') AS oldest_pending_at,
        (SELECT COUNT(*) FROM "soc_outbox_messages"
          WHERE "tenant_id" = ${tenantId} AND "status" = 'processing'
            AND "lease_until" < ${at}) AS expired_processing,
        (SELECT MIN("lease_until") FROM "soc_outbox_messages"
          WHERE "tenant_id" = ${tenantId} AND "status" = 'processing'
            AND "lease_until" < ${at}) AS oldest_expired_processing_lease_until
    `;
    return {
      pending: Number(row?.pending ?? 0n),
      processing: Number(row?.processing ?? 0n),
      oldestPendingAt: row?.oldest_pending_at ?? null,
      expiredProcessing: Number(row?.expired_processing ?? 0n),
      oldestExpiredProcessingLeaseUntil: row?.oldest_expired_processing_lease_until ?? null,
    };
  }

  /**
   * Reclama un lote del outbox SOC con lease (C-20). Una sola sentencia atómica:
   *
   * - candidatos: `pending` ya disponibles, o `processing` cuyo lease venció (el
   *   despachador anterior murió a mitad de envío);
   * - `FOR UPDATE SKIP LOCKED` evita que dos réplicas reclamen la misma fila en el mismo
   *   instante; la exclusión durante el envío la da `lease_until`, que queda persistido en
   *   la fila y sobrevive al fin de la transacción.
   *
   * Entrega al menos una vez: tras un lease vencido el mensaje puede despacharse de nuevo y
   * la idempotencia del intento (C-20) evita la segunda notificación.
   *
   * Cada claim genera un `claim_id` nuevo (fencing): publicar o reprogramar exige ese
   * token, de modo que el despachador anterior, si revive, ya no puede cerrar el mensaje.
   */
  public async claimOutbox(
    at: Date,
    limit: number,
    leaseMs: number,
    lane: 'all' | 'urgent' | 'normal' = 'all',
  ): Promise<readonly ClaimedSocOutboxRow[]> {
    const take = Math.min(Math.max(limit, 1), SOC_QUERY_LIMITS.maximumOutboxBatch);
    const leaseUntil = new Date(at.getTime() + Math.max(leaseMs, 1_000));
    type RawClaimedRow = {
      message_id: string;
      tenant_id: string;
      aggregate_type: 'alert' | 'incident';
      aggregate_id: string;
      message_type: string;
      schema_version: string;
      idempotency_key: string;
      payload: Readonly<Record<string, string | number | boolean | null>>;
      available_at: Date;
      claim_id: string;
    };
    const rows =
      lane === 'urgent'
        ? await this.client.$queryRaw<RawClaimedRow[]>`
      UPDATE "soc_outbox_messages" AS target
         SET "status" = 'processing',
             "lease_until" = ${leaseUntil},
             "claim_id" = gen_random_uuid(),
             "attempt_count" = target."attempt_count" + 1
       WHERE target."message_id" IN (
         SELECT candidate."message_id"
           FROM "soc_outbox_messages" AS candidate
          WHERE (
                (candidate."status" = 'pending' AND candidate."available_at" <= ${at})
                OR (candidate."status" = 'processing' AND candidate."lease_until" < ${at})
              )
            AND candidate."status" <> 'published'
            AND COALESCE((
                (candidate."aggregate_type" = 'alert'
                  AND candidate."message_type" IN ('soc.alert.created', 'soc.alert.escalated')
                  AND candidate."payload"->>'priority' = 'P1')
                OR (candidate."aggregate_type" = 'incident'
                  AND candidate."message_type" = 'soc.incident.opened'
                  AND candidate."payload"->>'severity' = 'critical')
              ), false)
          ORDER BY candidate."available_at", candidate."message_id"
          LIMIT ${take}
          FOR UPDATE SKIP LOCKED
       )
      RETURNING target."message_id", target."tenant_id", target."aggregate_type",
                target."aggregate_id", target."message_type", target."schema_version",
                target."idempotency_key", target."payload", target."available_at",
                target."claim_id"`
        : await this.client.$queryRaw<RawClaimedRow[]>`
      UPDATE "soc_outbox_messages" AS target
         SET "status" = 'processing',
             "lease_until" = ${leaseUntil},
             "claim_id" = gen_random_uuid(),
             "attempt_count" = target."attempt_count" + 1
       WHERE target."message_id" IN (
         SELECT candidate."message_id"
           FROM "soc_outbox_messages" AS candidate
          WHERE (
                (candidate."status" = 'pending' AND candidate."available_at" <= ${at})
                OR (candidate."status" = 'processing' AND candidate."lease_until" < ${at})
              )
            AND (
              ${lane} = 'all'
              OR NOT COALESCE((
                (candidate."aggregate_type" = 'alert'
                  AND candidate."message_type" IN ('soc.alert.created', 'soc.alert.escalated')
                  AND candidate."payload"->>'priority' = 'P1')
                OR (candidate."aggregate_type" = 'incident'
                  AND candidate."message_type" = 'soc.incident.opened'
                  AND candidate."payload"->>'severity' = 'critical')
              ), false)
            )
          ORDER BY candidate."available_at", candidate."message_id"
          LIMIT ${take}
          FOR UPDATE SKIP LOCKED
       )
      RETURNING target."message_id", target."tenant_id", target."aggregate_type",
                target."aggregate_id", target."message_type", target."schema_version",
                target."idempotency_key", target."payload", target."available_at",
                target."claim_id"`;
    return rows
      .map((row) => ({
        messageId: row.message_id,
        tenantId: row.tenant_id,
        aggregateType: row.aggregate_type,
        aggregateId: row.aggregate_id,
        messageType: row.message_type,
        schemaVersion: row.schema_version,
        idempotencyKey: row.idempotency_key,
        payload: row.payload,
        availableAt: row.available_at,
        claimToken: row.claim_id,
      }))
      .sort(
        (left, right) =>
          left.availableAt.getTime() - right.availableAt.getTime() ||
          left.messageId.localeCompare(right.messageId),
      );
  }

  /**
   * Cierra el mensaje. Solo actúa sobre el claim vigente (`processing` + token): repetir la
   * marca o llegar con un token viejo no tiene efecto y devuelve `false`.
   */
  public async markOutboxPublished(
    messageId: string,
    claimToken: string,
    at: Date,
  ): Promise<boolean> {
    const updated = await this.client.socOutboxMessage.updateMany({
      where: { messageId, status: 'processing', claimId: claimToken },
      data: {
        status: 'published',
        publishedAt: at,
        leaseUntil: null,
        claimId: null,
        lastErrorCode: null,
      },
    });
    return updated.count === 1;
  }

  /** Devuelve el mensaje a la cola con nuevo instante de disponibilidad y la causa. */
  public async scheduleOutboxRetry(
    messageId: string,
    claimToken: string,
    availableAt: Date,
    errorCode: string,
  ): Promise<boolean> {
    const updated = await this.client.socOutboxMessage.updateMany({
      where: { messageId, status: 'processing', claimId: claimToken },
      data: {
        status: 'pending',
        availableAt,
        leaseUntil: null,
        claimId: null,
        lastErrorCode: errorCode.slice(0, 128),
      },
    });
    return updated.count === 1;
  }
}

/* --------------------------------------------- Auditoría fuera de transacción */

/**
 * Store de auditoría para escritores que no participan de una unidad de trabajo SOC:
 * inicio de sesión (C-18) y despacho de notificaciones (C-20). Cumple el mismo puerto
 * que `PrismaAuditStore`, pero cada operación es su propia transacción.
 *
 * `head()` lee sin bloquear; `append()` toma el lock del tenant y verifica que la cabeza
 * siga siendo la que se usó para sellar. Si otro escritor avanzó la cadena, lanza un
 * conflicto con el nombre que `recordAudit` reconoce y el evento se vuelve a sellar sobre
 * la cabeza nueva. Así no hay huecos ni bifurcaciones en la cadena de hash.
 */
export class PrismaStandaloneAuditStore {
  public constructor(private readonly client: PrismaClient) {}

  public head(
    tenantId: string,
  ): Promise<{ readonly sequence: bigint; readonly hash: string } | undefined> {
    return this.client.auditEvent
      .findFirst({
        where: { tenantId },
        orderBy: { sequence: 'desc' },
        select: { sequence: true, hash: true },
      })
      .then((row) => row ?? undefined);
  }

  public append(event: SealedAuditRow): Promise<void> {
    return runDatabaseTransaction(this.client, async (tx) => {
      const store = new PrismaAuditStore(tx);
      const current = await store.head(event.tenantId);
      const expectedSequence = (current?.sequence ?? 0n) + 1n;
      if (event.sequence !== expectedSequence || (current && current.hash !== event.previousHash)) {
        const conflict = new Error('La cabeza de la cadena de auditoría cambió.');
        conflict.name = 'AuditAppendConflictError';
        throw conflict;
      }
      await store.append(event);
    });
  }

  public read(
    query: AuditQueryShape,
  ): Promise<{ readonly events: readonly SealedAuditRow[]; readonly nextCursor: string | null }> {
    return runDatabaseTransaction(this.client, (tx) => new PrismaAuditStore(tx).read(query));
  }

  public range(
    tenantId: string,
    fromSequence: bigint,
    limit: number,
  ): Promise<readonly SealedAuditRow[]> {
    return runDatabaseTransaction(this.client, (tx) =>
      new PrismaAuditStore(tx).range(tenantId, fromSequence, limit),
    );
  }
}
