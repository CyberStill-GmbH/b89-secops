/**
 * Lector de evidencia del Analista IA (puerto `EvidenceReader` de docs/27).
 *
 * Reúne de forma determinista, sin cookie humana y sin llamadas a modelos, el mismo alcance que
 * Bunny consulta por herramientas: alerta y regla (MITRE, runbook, falsos positivos conocidos),
 * relacionadas, historial de 30 días de la misma regla y entidad, incidentes abiertos de la entidad
 * (conteos y títulos, nunca notas), candidato y riesgo de la entidad del correlador, eventos de
 * origen ±15 min y actividad de la entidad (alertas 7 d / eventos 24 h) con el lector del servidor,
 * salud de cada fuente involucrada, estado de los avisos de la alerta y auditoría reciente sobre la
 * alerta o su incidente. Todo va después en UNA sola llamada al modelo. Reglas:
 *
 * - Toda lectura usa el tenant del runtime; una alerta de otro tenant no existe para el lector.
 * - Se leen las alertas asignadas, sus relaciones explícitas y las páginas del expediente.
 *   Si el historial de la entidad supera el límite del adaptador, se marca `truncated`.
 * - Completitud honesta: una lectura que falla deja `complete: false` y su vacío; una lectura que
 *   no existe en el servidor (muestra de eventos por entidad) se declara como vacío informativo.
 * - Solo referencias opacas `ent_…` salen del API; nunca claves `user:`/`ip:`.
 */

import { createHash } from 'node:crypto';
import { entityKeysOf } from '@b89/detection';
import { findEmittingCandidate, readCandidateMembers } from './candidate-members.js';

import type {
  EvidenceAlert,
  EvidenceBundle,
  EvidenceCandidate,
  EvidenceHistory,
  EvidenceReader,
  EvidenceSourceHealth,
  InvestigationJob,
  InvestigationPriority,
} from '@b89/assistant';
import type { AuditStore } from '@b89/audit';
import type {
  EvidenceActivity,
  EvidenceAuditAction,
  EvidenceContext,
  EvidenceEntityRisk,
  EvidenceEvent,
  EvidenceIncident,
  EvidenceIpReputation,
  EvidenceNotification,
  EvidenceRule,
} from '@b89/assistant';
import type { Alert, SocReadModel } from '@b89/soc';
import { maskText, type AttemptStore } from '@b89/soar';
import type { SecurityEvent } from '@b89/contracts';

import { AbuseIpdbError, publicIp, type IpReputationLookup } from '../runtime/abuseipdb.js';
import type { EventsReader } from '../runtime/events-reader.js';
import { providerOf } from './investigation-tools.js';
import { ruleForTitle, ruleView, type SocKnowledge } from './soc-knowledge.js';

export const EVIDENCE_LIMITS = Object.freeze({
  maxRelatedAlerts: 20,
  historyDays: 30,
  maxIncidents: 5,
  sourceWindowMs: 15 * 60_000,
  sourceEventPages: 2,
  activityAlertDays: 7,
  activityEventPages: 3,
  eventPageSize: 200,
  maxEvents: 8,
  notificationScan: 200,
  auditActions: 10,
  maxIpReputation: 3,
});

/** Proveedores que pueden originar una alerta; los no medidos se nombran como vacío. */
const PROVIDER_LABEL: Readonly<Record<string, string>> = {
  wazuh: 'Wazuh',
  m365: 'Microsoft 365 / Entra / SharePoint',
  aws: 'AWS',
  cloudflare: 'Cloudflare',
  bitdefender: 'Bitdefender GravityZone',
  snyk: 'Snyk',
};

export interface AnalystEvidenceSources {
  readonly tenantId: string;
  readonly soc: Pick<SocReadModel, 'alertById' | 'listAlerts'> &
    Partial<Pick<SocReadModel, 'incidentById' | 'listIncidentTasks' | 'listIncidentNotes'>>;
  /** Conocimiento SOC versionado (reglas, MITRE, runbooks). */
  readonly knowledge?: SocKnowledge;
  /** Lector de eventos del servidor (el del explorador y de Bunny); ausente si no hay ingesta. */
  readonly events?: EventsReader;
  /** Auditoría append-only (solo lectura de acciones recientes). */
  readonly audit?: Pick<AuditStore, 'read'>;
  /** Intentos de notificación (estado de los avisos de la alerta). */
  readonly notifications?: Pick<AttemptStore, 'listByTenant'>;
  /** GET al correlador privado (`/v1/...`); ausente si no está configurado. */
  readonly correlator?: (pathWithQuery: string) => Promise<{ status: number; body: unknown }>;
  /** Salud de fuentes del tenant; ausente si el despliegue no la mide. */
  readonly sourceHealth?: () => Promise<readonly EvidenceSourceHealth[]>;
  /** Reputación externa de IP públicas (AbuseIPDB); ausente si no hay clave configurada. */
  readonly ipReputation?: IpReputationLookup;
  readonly now: () => Date;
}

const ENTITY_REF = /^ent_[A-Za-z0-9_-]{4,128}$/u;
const PRIORITIES: readonly InvestigationPriority[] = ['P1', 'P2', 'P3', 'P4'];

function abortIf(signal: AbortSignal): void {
  if (signal.aborted) throw new Error('EVIDENCE_ABORTED');
}

export function toEvidenceAlert(alert: Alert): EvidenceAlert {
  return {
    id: alert.id,
    title: alert.title,
    priority: PRIORITIES.includes(alert.priority as InvestigationPriority)
      ? (alert.priority as InvestigationPriority)
      : 'P4',
    status: alert.status,
    ruleId: alert.ruleId,
    signal: alert.signal,
    score: alert.score,
    reasonCodes: alert.reasons.map((reason) => reason.code),
    occurredAt: alert.occurredAt.toISOString(),
    // Solo referencias opacas; las claves internas nunca salen del API.
    entityRefs: alert.entityRefs.filter((ref) => ENTITY_REF.test(ref)),
    verdict: alert.verdict,
    relatedAlertIds: alert.relatedAlertIds,
    incidentId: alert.incidentId,
    source: providerOf(alert.title),
  };
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function strings(value: unknown, max: number): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string').slice(0, max)
    : [];
}

function finite(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

export class RuntimeEvidenceReader implements EvidenceReader {
  public constructor(private readonly sources: AnalystEvidenceSources) {}

  public async collect(job: InvestigationJob, signal: AbortSignal): Promise<EvidenceBundle> {
    const { tenantId, soc } = this.sources;
    // Un trabajo de otro tenant no se lee (defensa en profundidad: el store ya filtra).
    if (job.tenantId !== tenantId) throw new Error('EVIDENCE_TENANT_MISMATCH');
    const gaps: string[] = [];
    let complete = true;
    let truncated = false;
    let alertsScanned = 0;

    // ── Alertas del trabajo ────────────────────────────────────────────────────────────────
    const alerts: Alert[] = [];
    for (const alertId of new Set(job.alertIds)) {
      abortIf(signal);
      const alert = await soc.alertById(tenantId, alertId);
      alertsScanned += 1;
      if (alert && alert.tenantId === tenantId) alerts.push(alert);
      else {
        complete = false;
        gaps.push(`Alerta ${alertId.slice(0, 64)} no disponible`);
      }
    }
    const primary = alerts[0];

    // ── Relacionadas (correlación de C-16) ─────────────────────────────────────────────────
    const ownIds = new Set(alerts.map((alert) => alert.id));
    const relatedIds = [
      ...new Set(alerts.flatMap((alert) => alert.relatedAlertIds).filter((id) => !ownIds.has(id))),
    ];
    const relatedAlerts: Alert[] = [];
    for (const relatedId of relatedIds) {
      abortIf(signal);
      const related = await soc.alertById(tenantId, relatedId);
      alertsScanned += 1;
      if (related && related.tenantId === tenantId) relatedAlerts.push(related);
      else {
        complete = false;
        gaps.push(`Alerta relacionada ${relatedId.slice(0, 64)} no disponible`);
      }
    }

    // ── Historial: misma regla y entidad, 30 días ──────────────────────────────────────────
    let history: EvidenceHistory = { total: 0, falsePositive: 0, truePositive: 0, open: 0 };
    const entityRef = primary?.entityRefs.find((ref) => ENTITY_REF.test(ref));
    if (primary && entityRef && primary.ruleId) {
      abortIf(signal);
      const since = this.sources.now().getTime() - EVIDENCE_LIMITS.historyDays * 86_400_000;
      try {
        const result = await soc.listAlerts({ tenantId, entityRef });
        alertsScanned += result.items.length;
        if (result.total > result.items.length) {
          // No se vio todo el historial: podría haber verdaderos positivos sin contar.
          truncated = true;
          gaps.push(
            `Historial truncado: ${result.items.length} de ${result.total} alertas de la entidad`,
          );
        }
        const same = result.items.filter(
          (alert) =>
            alert.tenantId === tenantId &&
            !ownIds.has(alert.id) &&
            alert.ruleId === primary.ruleId &&
            alert.createdAt.getTime() >= since,
        );
        history = {
          total: same.length,
          // Estricto: solo cierres con veredicto «falso positivo» cuentan como benignos.
          falsePositive: same.filter((alert) => alert.verdict === 'false_positive').length,
          truePositive: same.filter((alert) => alert.verdict === 'true_positive').length,
          open: same.filter((alert) => alert.status !== 'closed').length,
        };
      } catch {
        complete = false;
        gaps.push('Historial de la regla y entidad no disponible');
      }
    } else if (primary) {
      gaps.push('Sin regla o referencia de entidad: historial de 30 días no evaluado');
    }

    // ── Correlador (solo alertas que nacieron de él) ──────────────────────────────────────
    let candidate: EvidenceCandidate | null = null;
    if (primary?.ruleId?.startsWith('b89-correlator:')) {
      abortIf(signal);
      if (!this.sources.correlator) {
        complete = false;
        gaps.push('Correlador no configurado: sin detalle del candidato');
      } else {
        try {
          const match = await findEmittingCandidate(
            this.sources.correlator, primary,
          );
          if (match) {
            const explanation = record(match['explanation']);
            const label =
              typeof explanation['patternTitle'] === 'string'
                ? explanation['patternTitle']
                : typeof match['title'] === 'string'
                  ? match['title']
                  : '';
            candidate = {
              id: String(match['id'] ?? '').slice(0, 128),
              patternId: String(match['patternId'] ?? '').slice(0, 100),
              score: finite(match['score']),
              riskScore: finite(match['riskScore']),
              memberCount: finite(match['memberCount']),
              sources: strings(match['sources'], 10),
              tactics: strings(match['tactics'], 10),
              stages: strings(match['stages'], 10),
              // Sin narrativa ni claves de entidad: solo el rótulo del patrón, enmascarado.
              explanation: maskText(label).slice(0, 300),
            };
            const known = new Set([...ownIds, ...relatedAlerts.map((alert) => alert.id)]);
            for (const member of await readCandidateMembers(this.sources.correlator, candidate.id, signal)) {
              if (known.has(member)) continue;
              abortIf(signal);
              const related = await soc.alertById(tenantId, member);
              alertsScanned++;
              if (related?.tenantId === tenantId) relatedAlerts.push(related);
              else {
                complete = false;
                gaps.push('Miembro correlacionado no disponible en este tenant');
              }
            }
          } else {
            complete = false;
            gaps.push('El correlador no devolvió el candidato de esta alerta');
          }
        } catch {
          complete = false;
          gaps.push('Correlador no disponible');
        }
      }
    }

    // ── Salud de fuentes ──────────────────────────────────────────────────────────────────
    let sourceHealth: readonly EvidenceSourceHealth[] = [];
    if (this.sources.sourceHealth) {
      abortIf(signal);
      try {
        sourceHealth = await this.sources.sourceHealth();
      } catch {
        complete = false;
        gaps.push('Salud de fuentes no disponible');
      }
    } else {
      gaps.push('Salud de fuentes no medida en este despliegue');
    }

    // ── Contexto ampliado (mismo alcance que Bunny, sin modelo) ───────────────────────────
    const extra = primary
      ? await this.context(primary, entityRef, alerts, signal, gaps)
      : {
          context: null,
          events: [] as EvidenceEvent[],
          eventsScanned: 0,
          incomplete: false,
          providers: [] as string[],
        };
    if (extra.incomplete) complete = false;
    // Solo cuentan las fuentes de las alertas (y la ingesta Wazuh). Por proveedor, si alguna fuente
    // está medida se descartan las `unknown` hermanas (p. ej. un collector opcional no desplegado);
    // si ninguna lo está, queda el vacío nombrado.
    const involved = new Set(['wazuh', ...extra.providers]);
    const relevant = sourceHealth.filter((item) => !item.provider || involved.has(item.provider));
    const measuredProviders = new Set(
      relevant
        .filter((item) => item.provider && item.verdict !== 'unknown')
        .map((item) => item.provider),
    );
    sourceHealth = relevant.filter(
      (item) =>
        !item.provider || item.verdict !== 'unknown' || !measuredProviders.has(item.provider),
    );
    for (const provider of extra.providers) {
      if (!measuredProviders.has(provider)) {
        gaps.push(`Salud de la fuente ${PROVIDER_LABEL[provider] ?? provider} no medida por B89`);
      }
    }

    const watermark = createHash('sha256')
      .update(
        JSON.stringify([
          alerts.map((alert) => [alert.id, alert.revision, alert.status, alert.incidentId]),
          relatedAlerts.map((alert) => [alert.id, alert.revision]),
          history,
          candidate ? [candidate.id, candidate.score, candidate.memberCount] : null,
          sourceHealth.map((source) => [source.id, source.state, source.fresh]),
          extra.context
            ? [
                extra.context.incidents.map((incident) => [
                  incident.id,
                  incident.status,
                  incident.noteCount,
                ]),
                extra.context.entityRisk?.score ?? null,
                extra.context.activity?.alerts7d ?? null,
              ]
            : null,
          extra.events.map((event) => event.id),
          // Bandas de reputación (no el puntaje exacto): un cambio menor no invalida la huella.
          (extra.context?.ipReputation ?? []).map((entry) => [
            entry.entityRef,
            Math.floor(entry.abuseConfidenceScore / 25),
          ]),
          complete,
          truncated,
        ]),
        'utf8',
      )
      .digest('hex');
    return {
      alerts: alerts.map(toEvidenceAlert),
      relatedAlerts: relatedAlerts.map(toEvidenceAlert),
      candidate,
      history,
      events: extra.events,
      sourceHealth,
      context: extra.context,
      completeness: {
        complete,
        truncated,
        alertsScanned,
        eventsScanned: extra.eventsScanned,
        gaps,
      },
      watermark: `w1:${watermark.slice(0, 48)}`,
    };
  }

  /** Lecturas de contexto; cada una que falla deja su vacío nombrado y nunca se omite en silencio. */
  private async context(
    primary: Alert,
    entityRef: string | undefined,
    alerts: readonly Alert[],
    signal: AbortSignal,
    gaps: string[],
  ): Promise<{
    readonly context: EvidenceContext;
    readonly events: EvidenceEvent[];
    readonly eventsScanned: number;
    readonly incomplete: boolean;
    /** Proveedores de las alertas, salvo Wazuh (ids de `providerOf`). */
    readonly providers: string[];
  }> {
    const { tenantId, soc } = this.sources;
    const now = this.sources.now();
    let incomplete = false;

    // Regla y conocimiento SOC.
    let rule: EvidenceRule | null = null;
    if (this.sources.knowledge) {
      const known = ruleForTitle(this.sources.knowledge, primary.title);
      if (known) {
        const view = ruleView(this.sources.knowledge, known);
        rule = {
          id: view.ruleId,
          level: typeof view.level === 'number' ? view.level : null,
          description: view.description,
          mitre: view.mitre.map((technique) => ({
            id: technique.id,
            name: technique.name ?? technique.id,
            tactics: technique.tactics.map((tactic) => tactic.name ?? tactic.id),
          })),
          runbooks: view.runbooks.map((runbook) => runbook.title),
          knownFalsePositives: view.useCases
            .flatMap((useCase) => [...useCase.falsePositives])
            .slice(0, 10),
        };
      } else {
        gaps.push('La regla de la alerta no figura en el conocimiento SOC versionado');
      }
    } else {
      gaps.push('Conocimiento SOC (MITRE/runbooks) no disponible');
    }

    // Alertas de la entidad: actividad de 7 días e incidentes abiertos vinculados.
    let entityAlerts: readonly Alert[] = [];
    let activity: EvidenceActivity | null = null;
    if (entityRef) {
      abortIf(signal);
      try {
        const result = await soc.listAlerts({ tenantId, entityRef });
        entityAlerts = result.items.filter((alert) => alert.tenantId === tenantId);
        const since = now.getTime() - EVIDENCE_LIMITS.activityAlertDays * 86_400_000;
        activity = {
          entityRef,
          alerts7d: entityAlerts.filter((alert) => alert.createdAt.getTime() >= since).length,
          events24h: null,
          eventsScanned: 0,
          complete: result.total <= result.items.length,
        };
      } catch {
        incomplete = true;
        gaps.push('Alertas de la entidad no disponibles');
      }
    } else {
      gaps.push(
        'Sin referencia de entidad: actividad, incidentes y riesgo de la entidad no evaluados',
      );
    }

    const incidents: EvidenceIncident[] = [];
    const incidentIds = [
      ...new Set(
        [...alerts, ...entityAlerts]
          .map((alert) => alert.incidentId)
          .filter((id): id is string => typeof id === 'string'),
      ),
    ];
    if (incidentIds.length > 0 && soc.incidentById) {
      if (incidentIds.length > EVIDENCE_LIMITS.maxIncidents) {
        gaps.push(
          `Se leyeron ${EVIDENCE_LIMITS.maxIncidents} de ${incidentIds.length} incidentes de la entidad`,
        );
      }
      for (const incidentId of incidentIds.slice(0, EVIDENCE_LIMITS.maxIncidents)) {
        abortIf(signal);
        try {
          const incident = await soc.incidentById(tenantId, incidentId);
          if (!incident || incident.tenantId !== tenantId || incident.status === 'closed') continue;
          const [tasks, notes] = await Promise.all([
            soc.listIncidentTasks
              ? soc.listIncidentTasks(tenantId, incidentId)
              : Promise.resolve([]),
            soc.listIncidentNotes
              ? soc.listIncidentNotes(tenantId, incidentId)
              : Promise.resolve([]),
          ]);
          incidents.push({
            id: incident.id,
            title: maskText(incident.title),
            status: incident.status,
            severity: incident.severity,
            alertCount: incident.alertIds.length,
            taskCount: tasks.length,
            // Solo el conteo: el texto de las notas nunca entra al paquete.
            noteCount: notes.length,
            openedAt: incident.openedAt.toISOString(),
          });
        } catch {
          incomplete = true;
          gaps.push(`Incidente ${incidentId.slice(0, 64)} no disponible`);
        }
      }
    } else if (incidentIds.length > 0) {
      gaps.push('Lectura de incidentes no disponible');
    }

    // Riesgo de la entidad (correlador privado; la clave interna solo viaja a él).
    let entityRisk: EvidenceEntityRisk | null = null;
    const entityKey = primary.entityKeys[0];
    if (this.sources.correlator && entityKey && entityRef) {
      abortIf(signal);
      try {
        const response = await this.sources.correlator(
          `/v1/entity?key=${encodeURIComponent(entityKey)}`,
        );
        if (response.status === 200) {
          const detail = record(record(response.body)['entity']);
          entityRisk = {
            entityRef,
            score: finite(detail['score']),
            peak: finite(detail['peak']),
            observations: finite(detail['observations']),
            tactics: strings(detail['tactics'], 10),
            sources: strings(detail['sources'], 10),
          };
        } else if (response.status === 404) {
          gaps.push('El correlador no registra riesgo para la entidad');
        } else {
          throw new Error('CORRELATOR_UNAVAILABLE');
        }
      } catch {
        incomplete = true;
        gaps.push('Riesgo de la entidad no disponible (correlador)');
      }
    } else if (!this.sources.correlator) {
      gaps.push('Correlador no configurado: sin riesgo de la entidad');
    }

    // Eventos de origen ±15 min y actividad de 24 h con el lector del servidor (sin crudo).
    const events: EvidenceEvent[] = [];
    let eventsScanned = 0;
    const reader = this.sources.events;
    // Valores de entidad solo para comparar dentro del proceso; hacia afuera van referencias `ent_…`.
    const primaryKeys = new Set(primary.entityKeys);
    const matchesEntity = (event: SecurityEvent) =>
      entityKeysOf(event).some((key) => primaryKeys.has(key));
    const refFor = (event: SecurityEvent): string[] => {
      const matched = new Set(entityKeysOf(event));
      return primary.entityRefs.filter((ref, index) =>
        matched.has(primary.entityKeys[index] ?? '') && ENTITY_REF.test(ref));
    };
    const scan = async (from: Date, to: Date, pages: number) => {
      const read: SecurityEvent[] = [];
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      let parsedAll = true;
      for (let page = 0; page < pages; page += 1) {
        abortIf(signal);
        const result = await reader!.read({
          from,
          to,
          filters: {},
          pageSize: EVIDENCE_LIMITS.eventPageSize,
          ...(cursor ? { cursor } : {}),
        });
        if (result.unparsedCount > 0) parsedAll = false;
        read.push(...result.items.map((item) => item.event));
        if (!result.nextCursor) return { read, complete: parsedAll };
        if (seenCursors.has(result.nextCursor)) return { read, complete: false };
        seenCursors.add(result.nextCursor);
        cursor = result.nextCursor;
      }
      return { read, complete: false };
    };
    if (reader) {
      try {
        const at = primary.occurredAt.getTime();
        const window = await scan(
          new Date(at - EVIDENCE_LIMITS.sourceWindowMs),
          new Date(at + EVIDENCE_LIMITS.sourceWindowMs),
          EVIDENCE_LIMITS.sourceEventPages,
        );
        eventsScanned += window.read.length;
        if (!window.complete) gaps.push('Ventana de eventos ±15 min truncada');
        const matching = window.read.filter(
          (event) =>
            event.recordId === primary.eventRecordId ||
            matchesEntity(event),
        );
        if (matching.length > EVIDENCE_LIMITS.maxEvents) {
          incomplete = true;
          gaps.push(
            `Muestra de eventos limitada: ${EVIDENCE_LIMITS.maxEvents} de ${matching.length} coincidencias`,
          );
        }
        for (const event of matching.slice(0, EVIDENCE_LIMITS.maxEvents)) {
          events.push({
            id: event.recordId,
            occurredAt: event.occurredAt,
            source: event.source.product ?? event.source.vendor ?? 'desconocida',
            category: event.category[0] ?? null,
            action: event.action ?? null,
            outcome: event.outcome ?? null,
            entityRefs: refFor(event),
          });
        }
        if (activity) {
          const day = await scan(
            new Date(now.getTime() - 86_400_000),
            now,
            EVIDENCE_LIMITS.activityEventPages,
          );
          eventsScanned += day.read.length;
          const hits = day.read.filter(matchesEntity);
          activity = {
            ...activity,
            events24h: hits.length,
            eventsScanned: day.read.length,
            complete: activity.complete && day.complete,
          };
          if (!day.complete) {
            incomplete = true;
            gaps.push('Actividad de 24 h de la entidad incompleta');
          }
        }
      } catch {
        incomplete = true;
        gaps.push('Lector de eventos no disponible');
      }
    } else {
      gaps.push('Lector de eventos no configurado: sin eventos de origen ni actividad de 24 h');
    }

    // Estado de los avisos de la alerta (sin destinos ni contenido).
    const notifications: EvidenceNotification[] = [];
    if (this.sources.notifications) {
      abortIf(signal);
      try {
        const attempts = await this.sources.notifications.listByTenant(
          tenantId,
          EVIDENCE_LIMITS.notificationScan,
        );
        for (const attempt of attempts) {
          const context = attempt.context as Record<string, unknown> | null | undefined;
          if (context?.['alertId'] !== primary.id) continue;
          notifications.push({
            status: attempt.status,
            channel: attempt.channel,
            at: attempt.updatedAt.toISOString(),
          });
        }
        if (attempts.length >= EVIDENCE_LIMITS.notificationScan && notifications.length === 0) {
          gaps.push('Avisos: solo se revisaron los más recientes del tenant');
        }
      } catch {
        incomplete = true;
        gaps.push('Estado de los avisos no disponible');
      }
    } else {
      gaps.push('Estado de los avisos no disponible en este despliegue');
    }

    // Acciones auditadas recientes sobre la alerta y su incidente (solo acción, resultado y tipo).
    const audit: EvidenceAuditAction[] = [];
    if (this.sources.audit) {
      const resources: { type: string; id: string }[] = [
        { type: 'alert', id: primary.id },
        ...(primary.incidentId ? [{ type: 'incident', id: primary.incidentId }] : []),
      ];
      for (const resource of resources) {
        abortIf(signal);
        try {
          const page = await this.sources.audit.read({
            tenantId,
            from: new Date(primary.createdAt.getTime() - 60_000),
            to: now,
            pageSize: EVIDENCE_LIMITS.auditActions,
            cursor: null,
            action: null,
            actorId: null,
            resourceType: resource.type,
            resourceId: resource.id,
            outcome: [],
            includeSensitive: false,
          });
          for (const event of page.events) {
            audit.push({
              action: event.action,
              outcome: event.outcome,
              actorType: event.actor.type,
              at: event.occurredAt.toISOString(),
            });
          }
        } catch {
          incomplete = true;
          gaps.push('Auditoría reciente no disponible');
        }
      }
    } else {
      gaps.push('Auditoría reciente no disponible en este despliegue');
    }

    // Reputación de IP públicas de la alerta (AbuseIPDB). La IP solo viaja al proveedor; hacia el
    // paquete va la referencia opaca `ent_…` de la misma posición.
    const ipReputation: EvidenceIpReputation[] = [];
    const ipTargets = primary.entityKeys
      .map((key, index) => ({ key, ref: primary.entityRefs[index] }))
      .filter(
        (item): item is { key: string; ref: string } =>
          item.key.startsWith('ip:') && typeof item.ref === 'string' && ENTITY_REF.test(item.ref),
      )
      .map((item) => ({ ip: publicIp(item.key.slice(3)), ref: item.ref }))
      .filter((item): item is { ip: string; ref: string } => item.ip !== null);
    if (ipTargets.length > 0 && !this.sources.ipReputation) {
      gaps.push('Reputación de IP (AbuseIPDB) no configurada en este despliegue');
    } else if (ipTargets.length > 0 && this.sources.ipReputation) {
      if (ipTargets.length > EVIDENCE_LIMITS.maxIpReputation) {
        gaps.push(
          `Reputación consultada para ${EVIDENCE_LIMITS.maxIpReputation} de ${ipTargets.length} IP públicas`,
        );
      }
      for (const target of ipTargets.slice(0, EVIDENCE_LIMITS.maxIpReputation)) {
        abortIf(signal);
        try {
          const report = await this.sources.ipReputation.check(target.ip, signal);
          if (!report) continue;
          ipReputation.push({
            entityRef: target.ref,
            provider: 'abuseipdb',
            abuseConfidenceScore: report.abuseConfidenceScore,
            totalReports: report.totalReports,
            distinctUsers: report.distinctUsers,
            lastReportedAt: report.lastReportedAt,
            countryCode: report.countryCode,
            usageType: report.usageType,
            isp: report.isp ? maskText(report.isp).slice(0, 120) : null,
            isTor: report.isTor,
            isWhitelisted: report.isWhitelisted,
            checkedAt: report.checkedAt,
          });
        } catch (error) {
          abortIf(signal);
          // Fuente externa de enriquecimiento: su falla se declara, pero no vuelve parcial la
          // evidencia interna del SOC (no debe bloquear el análisis por un límite del proveedor).
          gaps.push(
            error instanceof AbuseIpdbError && error.code === 'ABUSEIPDB_RATE_LIMITED'
              ? 'Reputación de IP no disponible: límite de consultas de AbuseIPDB'
              : 'Reputación de IP (AbuseIPDB) no disponible',
          );
          break;
        }
      }
    }

    // Proveedores involucrados: su salud se cruza con las fuentes medidas en `read`.
    const providers = [
      ...new Set(alerts.map((alert) => providerOf(alert.title)).filter((id) => id !== 'wazuh')),
    ];

    return {
      context: {
        rule,
        incidents,
        entityRisk,
        activity,
        notifications: notifications.slice(0, 10),
        audit: audit.slice(0, 20),
        ...(this.sources.ipReputation ? { ipReputation } : {}),
      },
      events,
      eventsScanned,
      incomplete,
      providers,
    };
  }
}
