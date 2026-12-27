/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Contrato de la API de B89 SecOps tal como la proyecta el BFF (b89-secops,
 * `apps/api/src/soc/*.controller.ts`). Sin sobre `{data}`: cada respuesta es plana e incluye
 * `correlationId`. La autorización vive en el backend; la UI solo omite lo que no aplica.
 */

export const ALERT_STATUSES = ['new', 'acknowledged', 'triaged', 'escalated', 'closed'] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

export const ALERT_VERDICTS = ['true_positive', 'false_positive', 'benign', 'duplicate'] as const;
export type AlertVerdict = (typeof ALERT_VERDICTS)[number];

export const PRIORITIES = ['P1', 'P2', 'P3', 'P4'] as const;
export type Priority = (typeof PRIORITIES)[number];

export type AlertCommandName =
  'acknowledge' | 'assign' | 'triage' | 'escalate' | 'close' | 'reopen';

export interface AlertEntity {
  readonly ref: string | null;
  readonly kind: string;
  readonly label: string;
}

export interface Alert {
  readonly id: string;
  readonly title: string;
  readonly priority: Priority;
  readonly score: number;
  readonly status: AlertStatus;
  readonly assigneeId: string | null;
  readonly verdict: AlertVerdict | null;
  readonly incidentId: string | null;
  readonly occurredAt: string;
  readonly revision: number;
  readonly reasons: ReadonlyArray<{ readonly code: string; readonly detail: string }>;
  readonly entities: readonly AlertEntity[];
  readonly signal?: unknown;
  readonly relatedAlertIds?: readonly string[];
  /** Metadatos de agrupación para reducir ruido visual. P1/P2 llegan con `collapsible: false`. */
  readonly group?: {
    readonly id: string;
    readonly alertCount: number;
    readonly coarse: boolean;
    readonly collapsible: boolean;
  } | null;
  readonly rawRef?: string;
  /** Regla del SIEM (APIs anteriores la dejaban solo en el título como «(wazuh N)»). */
  readonly ruleId?: string | null;
  /** Solo en `GET /alerts/:id`: lo que el catálogo de detección sabe de la regla. */
  readonly explanation?: AlertExplanation | null;
}

/** `apps/api/src/soc/alert-explanation.ts`. */
export interface AlertExplanation {
  readonly useCase: string | null;
  readonly level: number | null;
  readonly falsePositives: readonly string[];
  readonly escalateWhen: readonly string[];
  readonly mitre: ReadonlyArray<{ readonly id: string; readonly name: string | null }>;
  readonly runbook: {
    readonly title: string;
    readonly path: string;
    readonly firstStep: string | null;
  } | null;
}

export const INCIDENT_STATUSES = ['open', 'contained', 'eradicated', 'resolved', 'closed'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const INCIDENT_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
export type IncidentSeverity = (typeof INCIDENT_SEVERITIES)[number];

export type IncidentCommandName =
  'contain' | 'eradicate' | 'resolve' | 'close' | 'reopen' | 'reassign';

export interface Incident {
  readonly id: string;
  readonly title: string;
  readonly severity: IncidentSeverity;
  readonly status: IncidentStatus;
  readonly ownerId: string | null;
  readonly alertIds: readonly string[];
  readonly summary: string;
  readonly openedAt: string;
  readonly closedAt: string | null;
  /** Motivo y conclusión del cierre (APIs anteriores no lo envían). */
  readonly closureReason?: string | null;
  readonly revision: number;
}

export const TASK_STATUSES = ['open', 'in_progress', 'done', 'cancelled'] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];
export type TaskCommandName = 'start' | 'complete' | 'reopen' | 'cancel' | 'assign';

export interface IncidentTask {
  readonly id: string;
  readonly incidentId: string;
  readonly title: string;
  readonly description: string | null;
  readonly status: TaskStatus;
  readonly required: boolean;
  readonly assigneeId: string | null;
  readonly dueAt: string | null;
  readonly createdBy: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly completedAt: string | null;
  readonly cancellationReason: string | null;
  readonly revision: number;
}

export interface IncidentNote {
  readonly id: string;
  readonly incidentId: string;
  readonly authorId: string;
  readonly body: string;
  readonly createdAt: string;
  readonly correctsNoteId: string | null;
}

export type TimelineKind =
  | 'incident.opened'
  | 'incident.transition'
  | 'incident.closed'
  | 'alert.linked'
  | 'task.created'
  | 'task.completed'
  | 'task.cancelled'
  | 'note.added';

export interface TimelineEntry {
  readonly id: string;
  readonly kind: TimelineKind;
  readonly at: string;
  readonly timeSource: 'provider' | 'recorded';
  readonly recordedAt?: string;
  readonly actorId: string | null;
  readonly summary: string;
  readonly ref: { readonly type: string; readonly id: string };
}

export interface Timeline {
  readonly transitions: 'included' | 'partial' | 'requires_audit_read';
  readonly items: readonly TimelineEntry[];
  readonly nextCursor: string | null;
}

export const SOURCE_STATES = ['unknown', 'healthy', 'degraded', 'failed', 'disabled'] as const;
export type SourceState = (typeof SOURCE_STATES)[number];

export interface SourceHealth {
  readonly sourceId: string;
  readonly dataset: string;
  readonly displayName: string;
  readonly enabled: boolean;
  readonly state: SourceState;
  readonly verdict?: string;
  readonly reason: string;
  readonly lastAttemptAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly lastEventAt: string | null;
  readonly eventLag: {
    readonly sampleWindow: number;
    readonly sampleCount: number;
    readonly clockSkewSamples: number;
    readonly measuredAt: string | null;
    readonly p50Ms: number | null;
    readonly p95Ms: number | null;
    readonly p99Ms: number | null;
  };
  readonly processing: {
    readonly attemptedAt: string;
    readonly completedAt: string;
    readonly outcome: 'success' | 'retryable_error' | 'permanent_error';
    readonly recordsSeen: number;
    /** Null for historic rows predating this counter. */
    readonly normalized: number | null;
    readonly quarantined: number;
    readonly promoted: number;
    /** Null for historic rows predating these counters. */
    readonly duplicates: number | null;
    /** Null for historic rows predating these counters. */
    readonly notPromoted: number | null;
    /** Subset of notPromoted below the B89 promotion score threshold. */
    readonly belowThreshold: number | null;
    /** Subset of notPromoted suppressed by a benign rule or maintenance window. */
    readonly suppressed: number | null;
    readonly errorClass: string | null;
  } | null;
  readonly consecutiveFailures: number;
  readonly lastErrorClass: string | null;
  readonly policy: {
    readonly intervalMs: number;
    readonly degradeAfterMs: number;
    readonly failAfterMs: number;
  };
  readonly subscriptions: {
    readonly measuredAt: string;
    readonly windowHours: number;
    readonly items: ReadonlyArray<{
      readonly stream: string;
      readonly lastEventAt: string | null;
      readonly eventsInWindow: number;
    }>;
  } | null;
  readonly transitions: ReadonlyArray<{
    readonly id: string;
    readonly fromState: SourceState;
    readonly toState: SourceState;
    readonly reason: string;
    readonly at: string;
  }>;
}

export type AuditOutcome = 'allowed' | 'denied' | 'succeeded' | 'failed';

export interface AuditEvent {
  readonly id: string;
  readonly sequence: string;
  readonly occurredAt: string;
  readonly actor: {
    readonly id: string;
    readonly type: string;
    readonly sessionId?: string;
    readonly ip?: string;
  };
  readonly action: string;
  readonly resource: { readonly type: string; readonly id: string };
  readonly outcome: AuditOutcome;
  readonly correlationId: string;
  readonly reason?: string;
  readonly hash: string;
  readonly previousHash: string;
}

export interface AuditVerification {
  readonly ok: boolean;
  readonly checked: number;
  readonly headSequence: string;
  readonly violations: ReadonlyArray<{
    readonly code: 'TAMPERED' | 'FORKED' | 'GAP' | 'OUT_OF_ORDER';
    readonly sequence: string;
    readonly detail: string;
  }>;
}

export const SESSION_STATES = ['active', 'expired', 'revoked', 'superseded'] as const;
export type SessionState = (typeof SESSION_STATES)[number];

export interface AdminSession {
  readonly ref: string;
  readonly current: boolean;
  readonly subjectId: string;
  readonly displayName: string | null;
  readonly email: string | null;
  readonly state: SessionState;
  readonly roles: readonly string[];
  readonly amr: readonly string[];
  readonly authenticationMethod: 'entra' | 'password' | 'local' | 'agent' | 'unknown';
  readonly clientIp: string | null;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly absoluteExpiresAt: string;
  readonly revokedAt: string | null;
  readonly revocationReason: string | null;
  readonly revision: number;
}

/** Origen del rol (apps/api/src/runtime/role-grants.ts). */
export type RoleOrigin =
  'group_owner' | 'admin_group' | 'b89_assignment' | 'deploy_binding' | 'entra_app_role' | 'none';

export type RequestableRole =
  'b89.auditor' | 'b89.platform.admin' | 'b89.soc.analyst' | 'b89.soc.lead';
export type RoleRequestAction = 'grant' | 'revoke';
export type RoleRequestStatus =
  'pending_access' | 'pending_security' | 'approved' | 'rejected' | 'cancelled';

export interface RoleGrantView {
  readonly correlationId: string;
  readonly oid: string;
  readonly eligible: boolean;
  readonly grant: {
    readonly roles: readonly RequestableRole[];
    readonly revision: number;
    readonly updatedAt: string | null;
    readonly updatedBy: string | null;
  };
  readonly deployRoles: readonly string[];
  readonly groupOwnerRoles: readonly string[];
  readonly assignableRoles: readonly RequestableRole[];
  /** `true` si quien mira concede directamente (dueño del grupo o admin de plataforma). */
  readonly directGrant?: boolean;
}

export interface RoleRequestView {
  readonly id: string;
  readonly targetOid: string;
  readonly action: RoleRequestAction;
  readonly role: RequestableRole;
  readonly reason: string;
  readonly ticket: string | null;
  readonly status: RoleRequestStatus;
  readonly approvalStage: 'access' | 'security' | null;
  readonly requesterOid: string;
  readonly priorApproverOid: string | null;
  readonly securityApproverOid: string | null;
  readonly closure: { readonly at: string; readonly reason: string } | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly revision: number;
}

/** Estado del padrón cuando todavía no hay solicitudes posibles (sin grupo resuelto). */
export interface DirectoryDiagnostic {
  readonly status: number;
  readonly errorCode: string | null;
  readonly requestId: string | null;
  readonly operation: 'resolveGroupId' | 'memberDelta' | 'owners' | 'userProfile';
}

export interface RoleRequestDirectoryState {
  readonly status: 'pending' | 'disabled';
  readonly lastErrorClass: string | null;
  /** Falta `GroupMember.Read.All` (consentimiento de administrador) en la app de Entra. */
  readonly permissionMissing: boolean;
  readonly diagnostic?: DirectoryDiagnostic | null;
  readonly nextAttemptAt: string | null;
}

export interface RoleRequestPage {
  readonly correlationId: string;
  readonly items: readonly RoleRequestView[];
  readonly nextCursor: string | null;
  readonly directory?: RoleRequestDirectoryState;
}

export type RoleRequestListResponse = RoleRequestPage;

export interface DirectoryUser {
  readonly oid: string;
  readonly displayName: string | null;
  readonly upn: string | null;
  readonly accountEnabled: boolean | null;
  readonly membership: 'member' | 'removed' | null;
  readonly isOwner: boolean;
  readonly roles: readonly string[];
  readonly roleOrigin: RoleOrigin | string;
  readonly lastSeenAt: string | null;
  readonly activeSessions: number;
}

/** `GET /api/admin/users/:oid`. */
export interface DirectoryUserDetail {
  readonly user: DirectoryUser;
  readonly sessions: ReadonlyArray<{
    readonly ref: string;
    readonly current: boolean;
    readonly state: SessionState;
    readonly createdAt: string;
    readonly lastSeenAt: string;
    readonly revocationReason: string | null;
    readonly amr: readonly string[];
    readonly revision: number;
  }>;
}

export interface DirectorySync {
  /** `disabled`: sin Graph; solo se listan dueños y asignaciones del despliegue. */
  readonly mode: 'graph' | 'disabled' | string;
  readonly status: 'never' | 'ok' | 'failed' | null;
  readonly lastAttemptAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly lastErrorClass: string | null;
  readonly diagnostic?: DirectoryDiagnostic | null;
  readonly stale: boolean;
  /** `false` mientras el grupo Accesos_SOC no se ha podido resolver en Graph. */
  readonly groupResolved?: boolean;
  /** Falta `GroupMember.Read.All` (consentimiento de administrador) en la app de Entra. */
  readonly permissionMissing?: boolean;
  /** Próximo reintento automático de resolver el grupo. */
  readonly nextAttemptAt?: string | null;
}

export interface SessionInfo {
  readonly subjectId: string;
  readonly displayName: string | null;
  readonly email: string | null;
  readonly tenantId: string;
  readonly roles: readonly string[];
  readonly capabilities: readonly string[];
  readonly amr: readonly string[];
  readonly csrfToken: string;
  readonly correlationId: string;
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor: string | null;
  readonly totalCount?: number;
}

export const NOTIFICATION_STATUSES = [
  'pending',
  'sending',
  'sent',
  'indeterminate',
  'failed',
  'fallback',
  'acknowledged',
  'suppressed',
  'superseded',
] as const;
export type NotificationStatus = (typeof NOTIFICATION_STATUSES)[number];
export type NotificationChannel = 'teams' | 'fallback_email' | 'manual_console';
export type NotificationDeliveryChannel = NotificationChannel | 'email' | 'console' | 'push';

/** Estados en los que una persona puede acusar recibo (modules/soar/src/notification.ts). */
export const ACKNOWLEDGEABLE: readonly NotificationStatus[] = ['sent', 'indeterminate', 'fallback'];

export interface NotificationAttempt {
  readonly id: string;
  readonly status: NotificationStatus;
  readonly channel: NotificationChannel;
  readonly attemptCount: number;
  readonly sentAt: string | null;
  readonly acknowledgedAt: string | null;
  readonly acknowledgedBy: string | null;
  readonly lastFailureClass: string | null;
  /** Campos que el API ya entrega en el nivel superior del DTO. */
  readonly statusLabel?: string;
  readonly deliveryState?: string;
  readonly createdAt?: string;
  /** Nombre del destinatario SOC para páginas individuales; nunca incluye el UPN. */
  readonly recipientDisplayName?: string | null;
  /** Esta fila representa una página separada para una persona concreta. */
  readonly individualPage?: boolean;
  /** El API lo calcula con la sesión actual; el servidor vuelve a validar al acusar recibo. */
  readonly canAcknowledge?: boolean;
  readonly title?: string | null;
  readonly priority?: Priority | null;
  readonly severity?: string | null;
  readonly source?: string | null;
  readonly sourceId?: string | null;
  readonly entity?: string | { readonly kind?: string; readonly display?: string } | null;
  readonly ruleId?: string | null;
  readonly summary?: string | null;
  readonly whyItMatters?: string | null;
  readonly nextStep?: string | null;
  readonly occurredAt?: string | null;
  readonly kind?: string | null;
  readonly occurrences?: number;
  readonly suppressionReason?: string | null;
  readonly coveredBy?: string | null;
  readonly digestId?: string | null;
  readonly deepLink?: string | null;
  readonly links?: Readonly<Record<string, string | null>> | null;
  /*
   * Campos opcionales pedidos al dispatcher (coordinación con el agente de notificaciones,
   * COORDINACION-CLAUDE-CODEX.md). La bandeja funciona sin ellos y los usa en cuanto llegan.
   */
  /** Mensaje lógico: varios intentos del mismo aviso comparten `messageId`. */
  readonly messageId?: string;
  /** Alerta B89 que originó el aviso (si la hay). */
  readonly alertId?: string | null;
  readonly incidentId?: string | null;
  /** Resumen ya proyectado y con la entidad enmascarada (sin datos personales en claro). */
  readonly subject?: NotificationSubject | null;
  /** Historial de entrega por canal e intento. */
  readonly deliveries?: readonly NotificationDelivery[];
  /** Nombre que usa el DTO actual de OperationsController. */
  readonly delivery?: readonly NotificationDelivery[];
  /** Enlace al mensaje en Teams («Ver en Teams»), si el canal lo devuelve. */
  readonly link?: string | null;
  readonly lastFailureReason?: string | null;
}

export interface NotificationSubject {
  readonly title: string;
  readonly priority?: Priority | null;
  readonly ruleId?: string | null;
  /** `wazuh | office365 | bitdefender | snyk | cloudflare | aws | sharepoint`. */
  readonly source?: string | null;
  /** Entidad afectada YA enmascarada por la API (p. ej. `is***@b89.io`). */
  readonly entity?: string | null;
}

/**
 * Canales de notificación (`GET /api/notifications/channels`, propuesta acordada con el agente
 * de notificaciones; ver COORDINACION-CLAUDE-CODEX.md). El secreto nunca viaja completo:
 * `target` es el webhook o buzón ya enmascarado por la API.
 */
export type NotificationChannelState =
  'active' | 'inactive' | 'failing' | 'unconfigured' | 'unknown';

export interface NotificationChannelView {
  readonly id: NotificationChannel;
  /** ID wire del API (por compatibilidad con los nombres visibles de la UI). */
  readonly apiId?: 'teams' | 'email' | 'push';
  readonly enabled: boolean;
  readonly configured: boolean;
  readonly state: NotificationChannelState;
  readonly target: string | null;
  readonly lastDelivery: {
    readonly ok: boolean;
    readonly at: string;
    readonly reason?: string | null;
  } | null;
  readonly updatedAt?: string | null;
  readonly updatedBy?: string | null;
  /** Revisión de la configuración; se devuelve como `expectedRevision` en cada cambio. */
  readonly revision?: number;
  /** El API indica que el canal aún no demostró que puede entregar (falta configurar, activar o probar). */
  readonly needsSetup?: boolean;
}

export interface NotificationChannelsResponse {
  readonly channels: readonly NotificationChannelView[];
}

export interface NotificationChannelTest {
  readonly ok: boolean;
  /** El proveedor aceptó la solicitud; no demuestra entrega o lectura humana. */
  readonly accepted: boolean;
  readonly at: string;
  readonly reason?: string | null;
  readonly latencyMs?: number | null;
}

export type NotificationDeliveryOutcome = 'sent' | 'delivered' | 'failed' | 'acknowledged';

export interface NotificationDelivery {
  /** Presente en el formato histórico `deliveries`; `delivery` del DTO actual lo omite. */
  readonly attempt?: number;
  readonly channel: NotificationDeliveryChannel;
  /** accepted = el proveedor aceptó la solicitud; no demuestra lectura humana. */
  readonly outcome: NotificationDeliveryOutcome | 'accepted' | 'indeterminate';
  readonly at: string;
  readonly responseAt?: string;
  readonly httpStatus?: number | null;
  readonly providerMessageId?: string | null;
  readonly providerLink?: string | null;
  readonly reason?: string | null;
  /** Quién reconoció (solo `acknowledged`). */
  readonly actor?: string | null;
  readonly link?: string | null;
}

/** `GET /api/changes`: qué cambió (tipo, id), nunca el contenido. */
export interface ChangeEvent {
  readonly seq: string;
  readonly resource: { readonly type: string; readonly id: string };
  readonly kind: 'created' | 'updated';
  readonly at: string;
}

export interface ChangesResponse {
  readonly cursor: string;
  readonly changes: readonly ChangeEvent[];
  readonly resync: boolean;
}

export type OperationsStatus = 'OK' | 'NO_DATA' | 'STALE' | 'DEGRADED';

export type CorrelatorFeedbackStatus =
  'ready' | 'pending' | 'failed' | 'stale' | 'unavailable' | 'unconfigured';

export type SourceCoverageState = 'complete' | 'incomplete' | 'unknown';

export type SourceCoverageReason =
  | 'no_collector_heartbeat'
  | 'collector_run_partial'
  | 'collector_run_failed'
  | 'collector_heartbeat_stale'
  | 'collector_behind_provider'
  | 'correlator_backfilling'
  | 'correlator_read_failed'
  | 'correlator_catching_up';

/** `unknown` = sin evidencia de cobertura (ningún latido); nunca significa «sin actividad». */
export interface CorrelatorSourceCoverage {
  readonly source: string;
  readonly state: SourceCoverageState;
  readonly reason: SourceCoverageReason | null;
  readonly providerLagSeconds: number | null;
  readonly lastEventAgeSeconds: number | null;
}

export interface CorrelatorCoverage {
  readonly complete: boolean;
  readonly sources: readonly CorrelatorSourceCoverage[];
}

export interface SocCorrelatorHealth {
  readonly status: OperationsStatus;
  readonly ready: boolean | null;
  readonly feedbackStatus: CorrelatorFeedbackStatus;
  readonly feedbackAgeSeconds: number | null;
  readonly lastFeedbackSuccess: string | null;
  /** Ausente con correladores anteriores a la cobertura por fuente. */
  readonly coverage?: CorrelatorCoverage;
}

export interface OperationsHealth {
  readonly generatedAt: string;
  readonly status: OperationsStatus;
  readonly sections: {
    readonly summary: {
      readonly status: OperationsStatus;
      readonly lastAlertAt: string | null;
      readonly alertFreshnessSeconds: number | null;
      readonly sourceCoverage: string;
    };
    readonly soc?: {
      readonly status: OperationsStatus;
      readonly degradedReasons: readonly string[];
      readonly persistence: 'memory' | 'postgres';
      readonly dispatcherRunning: boolean;
      readonly outbox: {
        readonly pending: number;
        readonly processing: number;
        readonly oldestPendingAgeSeconds: number | null;
        readonly expiredProcessing: number;
        readonly oldestExpiredLeaseAgeSeconds: number | null;
      };
      readonly notifications: {
        readonly windowHours: number;
        readonly byStatus: Readonly<Record<string, number>>;
      };
      /** Optional while older API deployments do not yet return correlator readiness. */
      readonly correlator?: SocCorrelatorHealth | null;
      /** Outbox creation to first external provider HTTP 2xx; accepted does not mean read. */
      readonly outboxToProviderAcceptanceMs: {
        readonly status: OperationsStatus;
        readonly windowHours: 24;
        readonly sampleCount: number;
        readonly excludedClockSkewCount: number;
        readonly sampleCapReached: boolean;
        readonly p50: number | null;
        readonly p95: number | null;
        readonly p99: number | null;
        readonly acceptanceMeans: string;
      };
      readonly wazuhPushInbox: {
        readonly counts: Readonly<
          Record<'pending' | 'processing' | 'processed' | 'failed-terminal', number>
        >;
        readonly oldestPendingAgeSeconds: number | null;
        readonly oldestProcessingAgeSeconds: number | null;
        readonly oldestUnresolvedAgeSeconds: number | null;
        readonly oldestTerminalAgeSeconds: number | null;
        readonly lastProcessedAt: string | null;
        readonly expiredProcessing: number;
        readonly terminalFailuresRecent: number;
        readonly terminalWindowHours: 24;
        readonly sourceToReceiptMs: {
          readonly windowHours: 24;
          readonly sampleCount: number;
          readonly clockSkewSamples: number;
          readonly sampleCapReached: boolean;
          readonly p50: number | null;
          readonly p95: number | null;
          readonly p99: number | null;
        };
        readonly receiptToHandlerMs: {
          readonly windowHours: 24;
          readonly sampleCount: number;
          readonly p50: number | null;
          readonly p95: number | null;
          readonly p99: number | null;
        };
      } | null;
    };
    readonly platform?: {
      readonly status: OperationsStatus;
      readonly degradedReasons: readonly string[];
      readonly uptimeSeconds: number | null;
      readonly memoryRssMb: number | null;
      readonly databaseLatencyMs: number | null;
      readonly nodeVersion: string | null;
    };
    readonly sources?: {
      readonly status: OperationsStatus;
      readonly degradedReasons: readonly string[];
      readonly modelVersion: string;
      readonly measuredAt: string | null;
      readonly counts: Readonly<Record<string, number>>;
      readonly issues: readonly { readonly code: string; readonly sourceId: string }[];
      readonly sources: readonly {
        readonly id: string;
        readonly verdict: string;
        readonly reasons: readonly string[];
      }[];
    };
  };
}

export interface LinkedAlerts {
  readonly incidentId: string;
  readonly items: readonly Alert[];
  readonly nextCursor: string | null;
  readonly totalCount: number;
  readonly unavailableCount: number;
  readonly truncated: boolean;
}

export const API_ERROR_CODES = [
  'AUTH_REQUIRED',
  'AUTH_FAILED',
  'SESSION_EXPIRED',
  'PASSKEY_REQUIRED',
  'STEP_UP_REQUIRED',
  'NETWORK_NOT_ALLOWED',
  'REQUEST_NOT_VERIFIED',
  'RATE_LIMITED',
  'RESOURCE_UNAVAILABLE',
  'STATE_CONFLICT',
  'VALIDATION_FAILED',
  'DEPENDENCY_DEGRADED',
  'INTERNAL_ERROR',
] as const;
export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

/** Cuerpo de error del catálogo (plano, sin envoltorio). */
export interface ApiErrorBody {
  readonly code: ApiErrorCode;
  readonly message: string;
  readonly action: string;
  readonly helpRef: string;
  readonly retriable: boolean;
  readonly correlationId: string;
  readonly fields?: readonly string[];
}

/** Capacidades que la UI consulta para decidir qué acciones renderizar (no autoriza). */
export const CAPABILITIES = {
  alertsRead: 'alerts.read',
  alertsTriage: 'alerts.triage',
  alertsAssign: 'alerts.assign',
  incidentsRead: 'incidents.read',
  incidentsWrite: 'incidents.write',
  incidentsClose: 'incidents.close',
  tasksWrite: 'incidents.tasks.write',
  notesWrite: 'incidents.notes.write',
  sourcesRead: 'sources.health.read',
  auditRead: 'audit.read',
  auditVerify: 'audit.verify',
  usersRead: 'users.read',
  rolesRequest: 'roles.request',
  rolesApprove: 'roles.approve',
  rolesApprovePrivileged: 'roles.approve.privileged',
  sessionsRead: 'sessions.read',
  sessionsRevoke: 'sessions.revoke',
  /** Cuentas de agente de la pasarela MCP (N21): ver / crear, rotar y administrar. */
  agentsRead: 'agents.read',
  agentsManage: 'agents.manage',
  notificationsRead: 'notifications.read',
  notificationsManage: 'notifications.manage',
  observabilitySoc: 'observability.read_soc',
  observabilityPlatform: 'observability.read_platform',
  /** Analista IA: ver investigaciones / iniciar, detener y reintentar / configurar (admin). */
  investigationsRead: 'investigations.read',
  investigationsRun: 'investigations.run',
  investigationsConfigure: 'investigations.configure',
  dlpRead: 'dlp.read',
  dlpConfigure: 'dlp.configure',
  allowlistRead: 'allowlist.read',
  allowlistManage: 'allowlist.manage',
} as const;
