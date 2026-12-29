/**
 * Composición del BFF: C-16, C-17, C-18, C-19, C-20 y C-25 en un solo objeto de runtime.
 *
 * El estado SOC (candidatos, alertas, incidentes, auditoría y outbox) vive detrás de
 * `SocPersistence`. El composition root elige el adapter: PostgreSQL donde el estado debe
 * sobrevivir a un reinicio, memoria para specs y desarrollo. Los controladores solo ven
 * el puerto, así que el cambio de adapter no los toca.
 *
 * El despacho de C-20 consume directamente la cola durable del outbox SOC (claim con
 * lease) y guarda sus intentos en el `AttemptStore` inyectado; con PostgreSQL ambos
 * sobreviven a un reinicio. Un bucle (`NotificationDispatcher`) despacha sin intervención.
 *
 * Siguen en memoria, y así lo declara la matriz de C-22: sesiones, handshakes OIDC y
 * contadores de lockout/rate limit. Un reinicio cierra sesiones, pero no borra alertas,
 * veredictos, incidentes, auditoría ni notificaciones pendientes.
 */

import type { CloudflareTrafficSearch } from './cloudflare-traffic.js';
import type { CloudflareBlocksProvider, CloudflareBlockStore } from './cloudflare-blocks.js';
import type { CloudflareNightContainmentService } from './cloudflare-night-containment.js';
import { createHash, randomBytes, randomUUID } from 'node:crypto';

import {
  beginAuthorization,
  constantTimeEquals,
  capabilitiesForRoles,
  decideSignIn,
  effectiveAgentCapabilities,
  effectiveCapabilities,
  emptyCounter,
  evaluateLockout,
  evaluateNetwork,
  evaluateSession,
  consumeRateLimit,
  HANDSHAKE_LIMITS,
  InMemoryAttemptStore,
  InMemoryHandshakeStore,
  InMemoryRateLimitStore,
  InMemorySessionStore,
  openSession,
  matchesCidr,
  policyForNetwork,
  registerFailure,
  registerSuccess,
  resolveCallback,
  revokeSession,
  validateIdToken,
  type Actor,
  type Capability,
  type JwksProvider,
  type NetworkPolicy,
  type RequestOrigin,
  type Session,
  type SessionAuthenticationMethod,
  type SessionStore,
  type SignInDenialReason,
  type TokenExchange,
} from '@b89/access';
import { recordAudit, type AuditEventDraft, type AuditStore } from '@b89/audit';
import type { AccessConfig } from '@b89/configuration';
import {
  correlate,
  correlationHorizon,
  decidePromotion,
  DEFAULT_CORRELATION_POLICY,
  entityKeysOf,
  PRIORITIZATION_RULESET_ID,
  PRIORITIZATION_RULESET_VERSION,
  collidingRuleKeys,
  promotionKey,
  DLP_FILE_MERGE_WINDOW_MS,
  dlpDedupePlan,
  isDlpRepeat,
  type CorrelationPolicy,
  type DetectionCandidate,
  type PrioritizationContext,
  type SignalCatalog,
} from '@b89/detection';
import { OBSERVABLES_NORMALIZER_VERSION } from '@b89/contracts';
import {
  capForEngineState,
  liveContextFrom,
  ruleModesFrom,
  type LiveContext,
  checkLearningNoticeDelivery,
  drainLearningQueue,
  evaluateLearningHealth,
  InMemorySoc,
  ingestCandidate,
  readinessSnapshotFrom,
  candidatePolicyFor,
  refreshLearningPatterns,
  type EngineContext,
  type EngineSettings,
  type LearningHealthMetrics,
  type LearningHealthReport,
  type LearningWorkerPolicy,
  type ReadinessSnapshot,
  type EntityRefFactory,
  type OutboxLane,
  type SocDependencies,
  type SocPersistence,
  type WazuhPushHint,
  type WazuhPushInboxStore,
  isAgentSubject,
} from '@b89/soc';
import {
  ConsoleFallbackChannel,
  drainOutbox,
  InMemoryAttemptStore as InMemoryNotificationStore,
  RETRY_POLICY,
  TeamsWorkflowTransport,
  type AttemptStore,
  type DispatchDependencies,
  type NotificationTransport,
  type OutboxReader,
} from '@b89/soar';
import type { SecurityEvent } from '@b89/contracts';

import {
  EntraJwksProvider,
  EntraTokenExchange,
  LocalJwksProvider,
  LocalTokenExchange,
} from '../access/identity-provider.js';
import { LocalDevelopmentIssuer, LOCAL_PRINCIPALS } from '../access/local-issuer.js';
import {
  DEMO_ADMIN_SESSION_MAX_MS,
  DemoAdminJwksProvider,
  DemoAdminTokenExchange,
  isDemoAdminSubject,
  type DemoAccount,
  type DemoAdminLogin,
} from '../access/demo-admin-credentials.js';
import {
  SOC_AGENT_ROLE,
  SOC_AGENT_SUBJECT_PREFIX,
  SocAgentAccountLogin,
  type SocAgentAccount,
} from '../access/soc-agent-credentials.js';
import type { AssistantService } from '../assistant/assistant-service.js';
import { rolesFromIdToken } from './role-grants.js';
import type { AnalystHost } from './analyst-host.js';
import type { InjectingServer } from '../assistant/internal-client.js';
import { csrfTokenFor } from '../http/csrf.js';
import { DEFAULT_RETURN_TO } from '../http/return-to.js';
import type { ProcessInfo } from '../soc/operations-health.js';
import type { EventsReader } from './events-reader.js';
import { evaluateMonitor, type SourceHealthMonitor } from './source-health.js';
import type { DlpPolicyStore } from './dlp-policy-store.js';
import { InMemoryAllowlistStore, type AllowlistStore } from './allowlist-store.js';
import {
  InMemoryCloudflareIpReviewStore,
  type CloudflareIpReviewStore,
} from './cloudflare-ip-review-store.js';
import type { SourceSignalsService } from './source-signals.js';
import type { RoleGrantsConfig } from '@b89/configuration';
import type { DirectoryDiagnostic, DirectoryStore, RoleAdministration } from '@b89/access';
import {
  notifyDevices,
  type FallbackChannel,
  type PushSender,
  type PushSubscriptionStore,
  type RecipientDirectory,
} from '@b89/soar';

/** Padrón disponible para la administración. */
export type RuntimeDirectory =
  | { readonly mode: 'disabled' }
  /**
   * Padrón por Graph configurado pero grupo aún sin resolver (p. ej. falta el permiso
   * `GroupMember.Read.All`). Se reintenta solo; la consola muestra el motivo.
   */
  | {
      readonly mode: 'pending';
      readonly intervalMs: number;
      readonly lastErrorCode: string | null;
      readonly diagnostic: DirectoryDiagnostic | null;
      readonly lastAttemptAt: Date | null;
      readonly nextAttemptAt: Date | null;
    }
  | {
      readonly mode: 'graph';
      readonly groupId: string;
      readonly intervalMs: number;
      readonly store: DirectoryStore;
    };
import { NotificationDispatcher } from './notification-dispatcher.js';
import type { NotificationChannelRegistry } from './notification-channels.js';
import { DLP_LIFECYCLE_POLICY, DlpLifecycleNotifier } from './dlp-lifecycle-notifier.js';
import {
  runAnalystDigest,
  runLowPriorityDigest,
  runSuppressedDigest,
  TEAMS_P1_ONLY,
  type AnalystDigestInput,
  type MailChannel,
  type NotificationEnricher,
  type NotificationPolicyConfig,
} from '@b89/soar';
import { CONNECTED_SOURCE_SIGNAL_CATALOG } from './signal-catalog.js';
import { ANOMALY_DETECTION_PROVIDER } from './opensearch-anomaly-ingestion.js';
import type { IpReputationLookup } from './abuseipdb.js';
import type { IocReputationLookup } from './virustotal-ioc.js';
import { DISABLED_AGENT_GATEWAY, type AgentGatewayConfig } from '../agents/agent-gateway-config.js';
import { environmentAgentRegistry, type AgentRegistry } from '../agents/agent-registry.js';
import type { AgentAccountAdministration } from '../agents/agent-accounts.js';

/** C-23: el vocabulario de proveedor entra a la promoción por el borde, no desde el dominio. */
const PROMOTION_OPTIONS = Object.freeze({
  bareTitleProviders: new Set([ANOMALY_DETECTION_PROVIDER]),
});

/**
 * Diagnóstico de un inicio de sesión rechazado. Solo códigos: ni tokens, ni claims, ni texto
 * del proveedor. `stage` dice dónde se cortó y `code` el motivo técnico (p. ej. el AADSTS del
 * intercambio o la validación del ID token que falló).
 */
/** Identificadores del handshake interno de un acceso con contraseña (para limpiar su cookie). */
export interface PasswordFlow {
  readonly state: string;
  readonly browserBinding: string;
  readonly returnTo: string;
}

export interface SignInDiagnostic {
  readonly reason: SignInDenialReason;
  readonly stage:
    'rate_limit' | 'callback' | 'network' | 'token_exchange' | 'jwks' | 'decision' | 'password';
  readonly code?: string;
  readonly correlationId: string;
}

const DIAGNOSTIC_CODE = /^[A-Za-z0-9_.,-]{1,80}$/u;

/** Tope de vigencia de `B89_ENTRA_MFA_RELAXED_UNTIL`: no puede volverse permanente. */
export const MFA_RELAXED_MAX_DAYS = 90;

/**
 * ¿Admite el MFA relajado esta denegación? Solo reemplaza una denegación por MFA/passkey de una
 * identidad Entra real (no demo) con token válido, sin bloqueo y con al menos una capacidad
 * (rol del dueño del grupo, asignación o grant), dentro de una ventana vigente de ≤ 90 días.
 */
export function relaxedMfaAdmits(input: {
  readonly demo: boolean;
  readonly denialReason: string | null;
  readonly tokenValid: boolean;
  readonly notLocked: boolean;
  readonly capabilities: number;
  readonly until: Date | undefined;
  readonly at: Date;
}): boolean {
  const until = input.until?.getTime() ?? Number.NaN;
  return (
    !input.demo &&
    (input.denialReason === 'MFA_REQUIRED' || input.denialReason === 'PASSKEY_REQUIRED') &&
    input.tokenValid &&
    input.notLocked &&
    input.capabilities > 0 &&
    Number.isFinite(until) &&
    until <= input.at.getTime() + MFA_RELAXED_MAX_DAYS * 86_400_000 &&
    input.at.getTime() < until
  );
}

function diagnosticCode(value: unknown): string | undefined {
  return typeof value === 'string' && DIAGNOSTIC_CODE.test(value) ? value : undefined;
}

/** Código técnico de un rechazo por decisión: qué faltó en el token o en los roles. */
function decisionDiagnostic(
  reason: SignInDenialReason,
  validation: ReturnType<typeof validateIdToken>,
): string {
  if (reason === 'LOCKED_OUT') return reason;
  if (!validation.ok) {
    return validation.code === 'AMR_NOT_ACCEPTED' && diagnosticCode(validation.detail)
      ? `AMR_NOT_ACCEPTED:${validation.detail}`
      : validation.code;
  }
  if (reason === 'MFA_REQUIRED' || reason === 'PASSKEY_REQUIRED') {
    return `amr:${(validation.claims.amr ?? []).join(',') || 'none'}`;
  }
  if (reason === 'NO_ROLE_ASSIGNED') {
    // Sin claim `groups`, la pertenencia al grupo admin solo puede salir del padrón de Graph.
    return `groups_claim:${validation.claims.groups === undefined ? 'absent' : 'present'}`;
  }
  return reason;
}

/** Aprendizaje SOC · etapas D y E. Sin estas opciones no se refresca ni se evalúa nada. */
export interface LearningRuntimeOptions {
  readonly settings: EngineSettings;
  readonly samplingKey: Buffer | null;
  readonly samplingKeyVersion?: string | null;
  readonly samplingKeyIssuedAt?: Date | null;
  readonly changeCalendarAckUntil: Date | null;
  readonly refreshMs: number;
  /** Aprobadores designados (`B89_SOC_LEARNING_APPROVERS`). */
  readonly approvers: readonly string[];
  /** Decisión N20 (`B89_LEARNING_AGENT_ANALYSTS`): los cierres de agentes alimentan patrones. */
  readonly agentAnalysts?: boolean;
  /** Sujetos `b89-agent:` que firman patrones (`B89_LEARNING_AGENT_APPROVERS`; nunca Dot). */
  readonly agentApprovers?: readonly string[];
  /** Worker de la cola del motor (fase 2); por defecto `DEFAULT_LEARNING_WORKER_POLICY`. */
  readonly worker?: LearningWorkerPolicy;
  readonly workerIntervalMs?: number;
  /** Fase 3: se pidió dry_run/activo sin canal de notificación y el techo quedó en sombra. */
  readonly channelMissing?: boolean;
}

/** Huella de la configuración del motor de cada arranque (también con el motor apagado). */
export interface LearningConfigFingerprint {
  readonly hash: string;
  readonly maxMode: 'off' | 'shadow' | 'dry_run' | 'active';
  readonly activeRules: number;
  readonly killSwitch: boolean;
  readonly samplingKeyVersion: string | null;
}

/** Ventana de evidencia para la cobertura de huella fina por fuente (compuerta 4). */
const LEARNING_COVERAGE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

export interface RuntimeOptions {
  /** Entorno ya resuelto por `buildApi`. Los controladores no leen `process`. */
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly caseFieldReveal?: boolean;
  readonly access: AccessConfig;
  /** Clave CSRF compartida entre réplicas; solo efímera en perfiles de memoria/tests. */
  readonly csrfKey?: Buffer;
  readonly demoMfaExceptionUntil?: Date;
  /**
   * MFA relajado para Entra real (decisión del dueño, 2026-11-17, temporal): hasta esta fecha,
   * una identidad YA AUTORIZADA (rol de dueño del grupo, asignación o grant: al menos una
   * capacidad) entra aunque el `id_token` no traiga `amr` de MFA. Entra no emite `amr` en el
   * id_token v2; el MFA queda a cargo del Acceso condicional del tenant. Token, red, bloqueo y
   * rol se siguen exigiendo; no se inventa evidencia de AMR. Configuración:
   * `B89_ENTRA_MFA_RELAXED_UNTIL` (ISO 8601, como máximo 90 días). Cada admisión se audita.
   */
  readonly mfaRelaxedUntil?: Date;
  /**
   * Excepción demo de contraseña del administrador (temporal). Solo existe si la configuración
   * la habilitó y validó; su vigencia la decide `activeAt` en cada intento y en cada request.
   */
  readonly demoAdminLogin?: DemoAdminLogin;
  readonly socAgentAccountLogin?: SocAgentAccountLogin;
  readonly socAgentAllowedCidrs?: readonly string[];
  readonly profile: string;
  readonly clientSecret?: string;
  /** Service credential for the private deterministic correlator; absent disables its API. */
  readonly correlatorServiceToken?: string;
  /**
   * Read link API → correlator (`/v1/*` on the private Docker network) for `/api/risk/*`.
   * Absent: the risk endpoints answer DEPENDENCY_DEGRADED.
   */
  readonly correlatorRead?: { readonly baseUrl: string; readonly token: string };
  /** Reputación externa de IP (AbuseIPDB). Ausente: el enriquecimiento queda apagado. */
  readonly ipReputation?: IpReputationLookup;
  /** VirusTotal para hash, dominio y URL (herramienta `ioc_reputation`); ausente sin clave. */
  readonly iocReputation?: IocReputationLookup;
  /** Pasarela MCP de agentes SOC (N17); apagada si falta. */
  readonly agentGateway?: AgentGatewayConfig;
  /** Registro de cuentas de agente (N21). Sin él, solo los agentes del entorno, en memoria. */
  readonly agentRegistry?: AgentRegistry;
  /** Administración de cuentas de agente desde la consola (N21). Sin ella, solo lectura. */
  readonly agentAccounts?: AgentAccountAdministration;
  /** Búsqueda en el tráfico de Cloudflare vía gateway (Bunny/MCP). */
  readonly cloudflareTraffic?: CloudflareTrafficSearch;
  readonly teamsWorkflowUrl?: string;
  readonly transport?: NotificationTransport;
  readonly clock?: () => Date;
  /** Adapter de estado SOC. Sin él, memoria: válido para specs y desarrollo. */
  readonly soc?: SocPersistence;
  /** Contexto de negocio de C-16 cargado desde configuración. */
  readonly detectionContext?: PrioritizationContext;
  readonly correlationPolicy?: CorrelationPolicy;
  /** Catálogo acción → señal de las fuentes conectadas; por defecto, el del MVP. */
  readonly signalCatalog?: SignalCatalog;
  /** Referencias opacas de entidad (D-10b). Sin ella, las alertas no se pueden pivotar. */
  readonly entityRefs?: EntityRefFactory;
  /** Aprendizaje SOC · etapa A: `true` exige motivo estructurado al cerrar alertas. */
  readonly closureReasonRequired?: boolean;
  /** Aprendizaje SOC · etapas D y E: refresco de patrones y motor de decisión. */
  readonly learning?: LearningRuntimeOptions;
  readonly learningConfig?: LearningConfigFingerprint;
  readonly governedAssistant?: boolean;
  /** Aprendizaje SOC · etapa C: ventana y tramo de la agrupación por huella; sin ella no se agrupa. */
  readonly alertGrouping?: {
    readonly windowMs: number;
    readonly maxSpanMs: number;
    readonly maxAlerts?: number;
  };
  /** Sesiones del BFF (C-18). Sin él, memoria: un reinicio cierra todas las sesiones. */
  readonly sessions?: SessionStore;
  /** Intentos de notificación de C-20. Sin él, memoria. */
  readonly notifications?: AttemptStore;
  /** Intervalo del bucle de despacho; el bucle solo corre tras `startDispatcher()`. */
  readonly dispatchIntervalMs?: number;
  /** Reporte de fallos del bucle de despacho, sin datos del mensaje. */
  readonly onDispatchError?: (error: unknown) => void;
  /** Motivo técnico de cada inicio de sesión rechazado, para el log del proceso. */
  readonly onSignInDenied?: (diagnostic: SignInDiagnostic) => void;
  /** Métricas del proceso; las inyecta el entrypoint, único que puede leer `process`. */
  readonly processInfo?: () => ProcessInfo;
  /**
   * Roles concedidos por B89 (asignaciones del deploy y dueños del grupo). Se suman a los
   * app roles del token; sin resolvedor, solo cuentan el token y la asignación temporal.
   */
  readonly roleGrants?: (
    oid: string | undefined,
    groups?: readonly string[],
  ) => Promise<readonly string[]>;
  /** Explorador de eventos (fase 1). Sin lector, la fuente de eventos está deshabilitada. */
  readonly events?: EventsReader;
  /** HMAC credential for Wazuh manager push wake-ups. Never serialized or logged. */
  readonly wazuhPushSecret?: string;
  /** PostgreSQL-backed accepted Wazuh hints; absent means push ingestion is disabled. */
  readonly wazuhPushInbox?: WazuhPushInboxStore;
  /** Fuente vigilada por la salud por fuente (fase 2); existe aunque esté deshabilitada. */
  readonly sourceHealth?: SourceHealthMonitor;
  /** Salud multiseñal por fuente (latido, autenticación, volumen y retraso). */
  readonly sourceSignals?: SourceSignalsService;
  readonly dlpPolicyStore?: DlpPolicyStore;
  /** Lista blanca de la API de pagos; sin PostgreSQL se usa una en memoria. */
  readonly allowlistStore?: AllowlistStore;
  /** Revisión manual de IPs Cloudflare, separada de la whitelist. */
  readonly cloudflareIpReviewStore?: CloudflareIpReviewStore;
  /** Token con el que el sincronizador del colector de Cloudflare lee la lista (`B89_ALLOWLIST_FEED_TOKEN`). */
  readonly allowlistFeedToken?: string;
  readonly cloudflareBlocks?: CloudflareBlocksProvider;
  readonly cloudflareBlockStore?: CloudflareBlockStore;
  readonly cloudflareNightContainment?: {
    readonly service?: CloudflareNightContainmentService;
    readonly dispatchSecret: string;
    readonly now: () => Date;
    readonly blockedStatus?: string;
  };
  /** Padrón del grupo de admisión (fase 3); sin él, la sincronización está deshabilitada. */
  /** Una función si el padrón puede activarse después del arranque (grupo resuelto tarde). */
  readonly directory?: RuntimeDirectory | (() => RuntimeDirectory);
  /** Roles concedidos por el deploy, para explicar el origen de cada rol en la administración. */
  readonly roleGrantsConfig?: RoleGrantsConfig;
  /**
   * Administración de roles: grants dinámicos y solicitudes, con la unidad de trabajo que los
   * confirma junto a su AuditEvent. Sin ella no se pueden pedir ni aprobar roles desde la consola;
   * para que los grants cuenten al iniciar sesión, el composition root los suma en `roleGrants`.
   */
  readonly roleAdministration?: RoleAdministration;
  /** Destinatarios de Teams por rol (Sprint 5); sin él, la tarjeta sale sin menciones. */
  readonly recipients?: RecipientDirectory;
  /**
   * Respaldo cuando Teams no confirma la entrega (Sprint 5: correo). Recibe la bandeja de la
   * consola como siguiente eslabón; sin él, el respaldo es solo la consola.
   */
  readonly fallbackChain?: (consoleFallback: FallbackChannel) => FallbackChannel;
  /** Canales administrables (Teams/correo/push); su transporte de Teams sustituye al fijo. */
  readonly channels?: NotificationChannelRegistry;
  /** Contexto explicativo de los avisos (alerta, catálogo, correlador). */
  readonly notificationEnricher?: NotificationEnricher;
  /** Copia por correo de P1/incidentes críticos y de los resúmenes. */
  readonly mail?: MailChannel;
  readonly notificationPolicy?: NotificationPolicyConfig;
  /** Avisos al dispositivo (Web Push, Sprint 5); sin él la consola los muestra deshabilitados. */
  readonly push?: { readonly store: PushSubscriptionStore; readonly sender: PushSender };
}

/** Tope de alertas que la correlación lee por evento; protege frente a entidades ruidosas. */
const CORRELATION_READ_LIMIT = 500;
/** Alertas previas que se leen para decidir si un hallazgo DLP repite secretos ya alertados. */
const DLP_DEDUPE_READ_LIMIT = 200;

/** «2 secretos en el archivo (1 nuevo)»: cuántos trae el archivo y cuántos no conocía el equipo. */
export function dlpSecretSummary(total: number, fresh: number): string {
  const secrets = total === 1 ? '1 secreto en el archivo' : `${total} secretos en el archivo`;
  const news =
    fresh === total
      ? total === 1
        ? 'nuevo'
        : 'todos nuevos'
      : fresh === 1
        ? '1 nuevo'
        : `${fresh} nuevos`;
  return `${secrets} (${news})`;
}
/**
 * Lote que el despacho reclama por pasada. Los envíos del lote son secuenciales: el peor caso
 * de una pasada es `DISPATCH_BATCH × timeout del transporte` (5 × 10 s = 50 s).
 */
const DISPATCH_BATCH = 5;
/**
 * Lease del claim del outbox: al menos el doble del peor caso de una pasada, para que un
 * despachador sano nunca pierda su claim a mitad de lote. Si el proceso muere, el lease
 * vence, otro despachador reclama con un token nuevo (fencing) y el anterior ya no puede
 * cerrar el mensaje.
 */
const OUTBOX_LEASE_MS = Math.max(120_000, 2 * DISPATCH_BATCH * RETRY_POLICY.requestTimeoutMs);
const DEFAULT_DISPATCH_INTERVAL_MS = 5_000;
const DIGEST_INTERVAL_MS = 5 * 60_000;
/** Tope de alertas P3/P4 que lee un resumen (el total real viene aparte). */
const DIGEST_ALERT_LIMIT = 500;
/** Pasadas de revocación tras un cambio de roles; cada una relee las sesiones activas. */
const ROLE_CHANGE_REVOCATION_ATTEMPTS = 3;

/**
 * Scopes que el BFF, como cliente confidencial, siempre solicita. El recorte real lo
 * hace el rol de la persona: la intersección vive en `effectiveCapabilities`.
 */
export const BFF_SCOPES = ['soc.read', 'soc.write', 'audit.read'] as const;

export type SignInFailure = { readonly reason: SignInDenialReason; readonly message: string };

/**
 * Quién emitió el `id_token` que se valida. `directory` es Entra (o el emisor local de
 * desarrollo); `demo-admin` es el emisor en memoria de la excepción demo. Las claves, el emisor
 * esperado y el canje nunca se mezclan: un token de un emisor no valida contra el otro.
 */
type IdentitySource =
  | {
      readonly kind: 'directory';
      readonly authenticationMethod: SessionAuthenticationMethod;
    }
  | {
      readonly kind: 'demo-admin';
      readonly authenticationMethod: 'password';
      readonly login: DemoAdminLogin;
      /** Cuenta demo cuya contraseña se verificó: fija el único `sub` y el único rol admitidos. */
      readonly account: DemoAccount;
    };

/** Motivos de auditoría de la excepción demo de contraseña (`access.sign_in`). */
const DEMO_ADMIN_AUDIT = Object.freeze({
  admitted: 'demo_admin_password_login',
  denied: 'demo_admin_denied',
});

export interface SignInSuccess {
  readonly session: Session;
  readonly supersededSessions: readonly string[];
}

/**
 * Capacidades que una cuenta de agente (N15/N17) nunca ejerce aunque su rol las tenga: resolver
 * revisiones del motor de aprendizaje es juicio humano, y una aprobación de agente no debe entrenar
 * al motor (N16). Se aplica en cada petición, por cookie o por la pasarela. La firma de patrones de
 * N20 tampoco vive en la sesión: solo dentro de las acciones de `agents/agent-learning.ts`.
 */
export const AGENT_DENIED_CAPABILITIES = Object.freeze(['learning.reviews.resolve'] as const);

export function withoutAgentDeniedCapabilities<T extends string>(
  subjectId: string,
  capabilities: ReadonlySet<T>,
): ReadonlySet<T> {
  if (!isAgentSubject(subjectId)) return capabilities;
  const denied: readonly string[] = AGENT_DENIED_CAPABILITIES;
  return new Set([...capabilities].filter((capability) => !denied.includes(capability)));
}

/**
 * Capacidades de una sesión a partir de sus roles (N21): un sujeto `b89-agent:` lee los roles de
 * agente (`b89.agent.full`, `b89.agent.learning_reviewer`) y nunca la frontera fija
 * (`AGENT_EXCLUDED_CAPABILITIES`); una persona, solo `ROLE_CAPABILITIES`.
 */
export function sessionCapabilities(
  subjectId: string,
  roles: readonly string[],
): ReadonlySet<Capability> {
  if (!isAgentSubject(subjectId)) return effectiveCapabilities(roles, BFF_SCOPES);
  return withoutAgentDeniedCapabilities(subjectId, effectiveAgentCapabilities(roles, BFF_SCOPES));
}

export class SecOpsRuntime {
  public readonly handshakes = new InMemoryHandshakeStore();
  public readonly sessions: SessionStore;
  public readonly attempts = new InMemoryAttemptStore();
  public readonly rateLimits = new InMemoryRateLimitStore();
  public readonly soc: SocPersistence;
  public get governedAssistant(): boolean {
    return this.options.governedAssistant === true;
  }
  public readonly notifications: AttemptStore;
  public readonly dispatcher: NotificationDispatcher;
  private readonly urgentDispatcher: NotificationDispatcher;
  public readonly wazuhPushSecret: string | undefined;
  private readonly wazuhPushInbox: WazuhPushInboxStore | undefined;
  private wazuhPushInboxDispatcher: NotificationDispatcher | undefined;
  private wazuhIngestionWakeup: (() => void) | undefined;
  private readonly digests: NotificationDispatcher;
  /** Aprendizaje SOC · refresco periódico de patrones (solo con `learning`). */
  private readonly learningLoop: NotificationDispatcher | undefined;
  /** Fase 2 · worker de la cola del motor, fuera del camino de la ingesta. */
  private readonly learningWorker: NotificationDispatcher | undefined;
  /** Último estado medido de la fuente de ingesta, para la guarda `GUARD_SOURCE`. */
  private learningSourceState: { readonly state: string; readonly at: Date } | undefined;
  public readonly correlatorServiceToken: string | undefined;
  public readonly correlatorRead: { readonly baseUrl: string; readonly token: string } | undefined;
  public readonly ipReputation: IpReputationLookup | undefined;
  public readonly iocReputation: IocReputationLookup | undefined;
  public readonly agentGateway: AgentGatewayConfig;
  public readonly agentRegistry: AgentRegistry;
  /** Se asigna al componer (bootstrap), cuando ya existe el runtime del que depende. */
  public agentAccounts: AgentAccountAdministration | undefined;
  public readonly cloudflareTraffic: CloudflareTrafficSearch | undefined;
  public readonly cloudflareBlocks: CloudflareBlocksProvider | undefined;
  public readonly cloudflareBlockStore: CloudflareBlockStore | undefined;
  public readonly cloudflareNightContainment: RuntimeOptions['cloudflareNightContainment'];
  /** Bandeja de la consola: último eslabón del respaldo, siempre presente. */
  public readonly consoleFallback = new ConsoleFallbackChannel();

  /** Cadena de respaldo efectiva: correo → consola, o solo consola. */
  public get fallback(): FallbackChannel {
    this.#fallback ??= this.options.fallbackChain
      ? this.options.fallbackChain(this.consoleFallback)
      : this.consoleFallback;
    return this.#fallback;
  }

  #fallback: FallbackChannel | undefined;
  public readonly localIssuer: LocalDevelopmentIssuer | undefined;
  /** Bunny (asistente de IA); `undefined` si `B89_BUNNY_ENABLED` no está activo. */
  public assistant: AssistantService | undefined;
  /**
   * Analista IA (docs/27): lista, ajustes y presupuesto siempre; bucle solo con
   * `B89_ANALYST_ENABLED=true`. `undefined` si su almacén no está disponible.
   */
  public analyst: AnalystHost | undefined;
  /** Servidor HTTP para las lecturas internas de Bunny (lo asigna el arranque; ver bootstrap). */
  public internalServer: InjectingServer | undefined;
  public readonly networkPolicy: NetworkPolicy;
  private readonly jwks: JwksProvider;
  private readonly tokens: TokenExchange;
  /** Emisor de la excepción demo; ausentes si no está configurada. */
  private readonly demoJwks: JwksProvider | undefined;
  private readonly demoTokens: TokenExchange | undefined;
  private readonly transport: NotificationTransport;
  /** Avisos de ciclo de vida de RabbitDLP (docs/33), fuera del outbox del SOC. */
  private readonly dlpLifecycle: NotificationDispatcher | undefined;
  private readonly clock: () => Date;
  /** Clave estable entre réplicas cuando el BFF usa persistencia compartida. */
  private readonly csrfKey: Buffer;
  /**
   * Contexto de priorización de C-16. Viene de configuración (`B89_DETECTION_*`); sin
   * ella, listas vacías y la prioridad depende solo de severidad y correlación.
   */
  public detectionContext: PrioritizationContext;
  /** Contexto del entorno (capa fija); el de base se suma encima en cada refresco (fase 3). */
  private detectionContextBase: PrioritizationContext | undefined;
  /** Contexto vivo de la base (activos, identidades, calendario, never-suppress). */
  private learningLiveContext: LiveContext | undefined;
  private readonly correlationPolicy: CorrelationPolicy;
  private readonly signalCatalog: SignalCatalog;

  public constructor(private readonly options: RuntimeOptions) {
    this.cloudflareBlocks = options.cloudflareBlocks;
    this.cloudflareBlockStore = options.cloudflareBlockStore;
    this.cloudflareNightContainment = options.cloudflareNightContainment;
    this.wazuhPushSecret = options.wazuhPushSecret;
    this.wazuhPushInbox = options.wazuhPushInbox;
    this.correlatorServiceToken = options.correlatorServiceToken;
    this.correlatorRead = options.correlatorRead;
    this.ipReputation = options.ipReputation;
    this.iocReputation = options.iocReputation;
    this.agentGateway = options.agentGateway ?? DISABLED_AGENT_GATEWAY;
    this.agentRegistry =
      options.agentRegistry ?? environmentAgentRegistry(this.agentGateway, () => this.now());
    this.agentAccounts = options.agentAccounts;
    this.cloudflareTraffic = options.cloudflareTraffic;
    this.clock = options.clock ?? (() => new Date());
    this.csrfKey = options.csrfKey ?? randomBytes(32);
    this.soc = options.soc ?? new InMemorySoc();
    this.sessions = options.sessions ?? new InMemorySessionStore();
    this.notifications = options.notifications ?? new InMemoryNotificationStore();
    this.urgentDispatcher = new NotificationDispatcher({
      drain: async () =>
        (await drainOutbox(this.dispatchDependencies('urgent'), DISPATCH_BATCH, DISPATCH_BATCH))
          .length,
      intervalMs: options.dispatchIntervalMs ?? DEFAULT_DISPATCH_INTERVAL_MS,
      onError: options.onDispatchError ?? (() => undefined),
    });
    this.dispatcher = new NotificationDispatcher({
      drain: async () =>
        (await drainOutbox(this.dispatchDependencies('normal'), DISPATCH_BATCH, DISPATCH_BATCH))
          .length,
      intervalMs: options.dispatchIntervalMs ?? DEFAULT_DISPATCH_INTERVAL_MS,
      onError: options.onDispatchError ?? (() => undefined),
      onKick: () => this.urgentDispatcher.kick(),
    });
    // Resúmenes (suprimidas y P3/P4): una pasada cada 5 min, en el mismo proceso.
    this.digests = new NotificationDispatcher({
      drain: async () => {
        await this.runDigests();
        return 0;
      },
      intervalMs: DIGEST_INTERVAL_MS,
      onError: options.onDispatchError ?? (() => undefined),
    });
    this.learningLoop = options.learning
      ? new NotificationDispatcher({
          drain: async () => {
            await this.refreshLearning();
            return 0;
          },
          intervalMs: options.learning.refreshMs,
          onError: options.onDispatchError ?? (() => undefined),
        })
      : undefined;
    this.learningWorker =
      options.learning && this.soc.learningQueue
        ? new NotificationDispatcher({
            drain: async () => (await this.drainLearning()).claimed,
            intervalMs: options.learning.workerIntervalMs ?? 5_000,
            onError: options.onDispatchError ?? (() => undefined),
          })
        : undefined;
    this.detectionContext = options.detectionContext ?? {
      privilegedIdentities: new Set(),
      criticalAssets: new Set(),
    };
    this.correlationPolicy = options.correlationPolicy ?? DEFAULT_CORRELATION_POLICY;
    this.signalCatalog = options.signalCatalog ?? CONNECTED_SOURCE_SIGNAL_CATALOG;
    this.networkPolicy = {
      allowedCidrs: options.access.allowedCidrs,
      trustedProxyCidrs: options.access.trustedProxyCidrs,
    };
    if (options.access.identityMode === 'local-development') {
      this.localIssuer = new LocalDevelopmentIssuer({
        issuer: options.access.issuer,
        audience: options.access.clientId,
        tenantId: options.access.tenantId,
        profile: options.profile,
      });
      this.jwks = new LocalJwksProvider(this.localIssuer);
      this.tokens = new LocalTokenExchange(this.localIssuer, this.clock);
    } else {
      this.jwks = new EntraJwksProvider(options.access.jwksUri);
      this.tokens = new EntraTokenExchange({
        tokenEndpoint: options.access.tokenEndpoint,
        clientId: options.access.clientId,
        clientSecret: options.clientSecret ?? '',
        scopes: options.access.scopes,
      });
    }
    if (options.demoAdminLogin) {
      this.demoJwks = new DemoAdminJwksProvider(options.demoAdminLogin);
      this.demoTokens = new DemoAdminTokenExchange(options.demoAdminLogin, this.clock);
    }
    this.transport =
      options.transport ??
      options.channels?.teamsTransport ??
      new TeamsWorkflowTransport({
        workflowUrl: options.teamsWorkflowUrl ?? 'https://localhost/teams-not-configured',
        destinationRef: 'teams:canal-soc',
      });
    const dlpStore = options.dlpPolicyStore;
    if (dlpStore && !TEAMS_P1_ONLY) {
      const notifier = new DlpLifecycleNotifier({
        store: dlpStore,
        transport: this.transport,
        clock: this.clock,
        consoleBaseUrl: options.access.consoleBaseUrl,
      });
      this.dlpLifecycle = new NotificationDispatcher({
        drain: () => notifier.drain(),
        intervalMs: DLP_LIFECYCLE_POLICY.intervalMs,
        onError: options.onDispatchError ?? (() => undefined),
      });
    }
  }

  /** Pide una pasada de avisos de RabbitDLP (primer contacto de un equipo). */
  public kickDlpLifecycleNotices(): void {
    this.dlpLifecycle?.kick();
  }

  /** Attach the source poller after composition for independent pull reconciliation. */
  public setWazuhIngestionWakeup(wakeup: (() => void) | undefined): void {
    this.wazuhIngestionWakeup = wakeup;
  }

  public wakeWazuhIngestion(): boolean {
    if (!this.wazuhPushSecret || !this.wazuhIngestionWakeup) return false;
    this.wazuhIngestionWakeup();
    return true;
  }

  /** Installs the durable hint consumer after the Indexer provider is composed. */
  public setWazuhPushInboxProcessor(drain: () => Promise<number>): void {
    if (!this.wazuhPushInbox) throw new Error('WAZUH_PUSH_INBOX_NOT_CONFIGURED');
    if (this.wazuhPushInboxDispatcher) throw new Error('WAZUH_PUSH_INBOX_PROCESSOR_ALREADY_SET');
    this.wazuhPushInboxDispatcher = new NotificationDispatcher({
      drain,
      intervalMs: 250,
      errorIntervalMs: 5_000,
      onError: this.options.onDispatchError ?? (() => undefined),
    });
  }

  public get canAcceptWazuhPush(): boolean {
    return Boolean(this.wazuhPushSecret && this.wazuhPushInbox && this.wazuhPushInboxDispatcher);
  }

  public async acceptWazuhPushHint(
    hint: WazuhPushHint,
  ): Promise<'inserted' | 'duplicate' | 'reopened-terminal'> {
    const inbox = this.wazuhPushInbox;
    const dispatcher = this.wazuhPushInboxDispatcher;
    if (!this.wazuhPushSecret || !inbox || !dispatcher) {
      throw new Error('WAZUH_PUSH_INBOX_NOT_CONFIGURED');
    }
    const accepted = await inbox.enqueue(hint);
    dispatcher.kick();
    // The durable worker handles the hinted event; this also advances the regular reconciler.
    this.wakeWazuhIngestion();
    return accepted;
  }

  public now(): Date {
    return this.clock();
  }

  /**
   * Cadena de auditoría única: la escriben los casos de uso SOC, el inicio de sesión y el
   * despacho, y la lee C-19. Se resuelve en cada acceso porque el adapter en memoria
   * reemplaza su store al deshacer una transacción.
   */
  public get audit(): AuditStore {
    return this.soc.audit;
  }

  /** La cookie solo se marca `Secure` donde el transporte lo es: si no, no viajaría. */
  public get secureCookies(): boolean {
    return this.options.profile === 'production';
  }

  public get directory(): RuntimeDirectory | undefined {
    const directory = this.options.directory;
    return typeof directory === 'function' ? directory() : directory;
  }

  public get roleGrantsConfig(): RoleGrantsConfig | undefined {
    return this.options.roleGrantsConfig;
  }

  public get roleAdministration(): RoleAdministration | undefined {
    return this.options.roleAdministration;
  }

  /** Tenant del padrón: el del app registration (instalación de un solo tenant). */
  public get tenantIdForDirectory(): string {
    return this.options.access.tenantId;
  }

  /** Fuente vigilada por la salud por fuente; `undefined` solo en specs que no la declaran. */
  public get sourceHealth(): SourceHealthMonitor | undefined {
    return this.options.sourceHealth;
  }

  public get sourceSignals(): SourceSignalsService | undefined {
    return this.options.sourceSignals;
  }

  public wazuhPushInboxMetrics(at = this.now()) {
    return this.wazuhPushInbox?.metrics(at) ?? Promise.resolve(null);
  }

  public get push(): RuntimeOptions['push'] {
    return this.options.push;
  }
  private fallbackAllowlist: AllowlistStore | undefined;

  public get allowlistStore(): AllowlistStore {
    if (this.options.allowlistStore) return this.options.allowlistStore;
    this.fallbackAllowlist ??= new InMemoryAllowlistStore();
    return this.fallbackAllowlist;
  }

  private fallbackCloudflareIpReviewStore: CloudflareIpReviewStore | undefined;

  public get cloudflareIpReviewStore(): CloudflareIpReviewStore {
    if (this.options.cloudflareIpReviewStore) return this.options.cloudflareIpReviewStore;
    this.fallbackCloudflareIpReviewStore ??= new InMemoryCloudflareIpReviewStore();
    return this.fallbackCloudflareIpReviewStore;
  }

  public get allowlistFeedToken(): string | undefined {
    return this.options.allowlistFeedToken;
  }

  /** Equipos (agentId y hostname en minúsculas) de grupos DLP de desarrollo, por tenant; 60 s. */
  private readonly dlpDeveloperEndpoints = new Map<
    string,
    { at: number; ids: Promise<ReadonlySet<string>> }
  >();

  /**
   * `true` si el equipo pertenece a un grupo DLP de desarrollo (docs/10 · N22): su código fuente
   * se inventaría sin alertar. Sin store o ante un error, `false` (alerta: falla cerrado).
   */
  private async isDlpDeveloperEndpoint(
    tenantId: string,
    endpointIds: readonly string[],
  ): Promise<boolean> {
    const store = this.options.dlpPolicyStore;
    if (!store) return false;
    const now = Date.now();
    let entry = this.dlpDeveloperEndpoints.get(tenantId);
    if (!entry || now - entry.at > 60_000) {
      const ids = (async (): Promise<ReadonlySet<string>> => {
        const groups = await store.groups(tenantId);
        const developer = new Set(
          groups.filter((group) => isDlpDeveloperGroupName(group.name)).map((group) => group.id),
        );
        const out = new Set<string>();
        if (developer.size === 0) return out;
        for (const record of await store.endpoints(tenantId)) {
          if (!record.groupId || !developer.has(record.groupId)) continue;
          if (record.agentId) out.add(record.agentId.toLowerCase());
          if (record.hostname) out.add(record.hostname.toLowerCase());
        }
        return out;
      })();
      entry = { at: now, ids };
      this.dlpDeveloperEndpoints.set(tenantId, entry);
    }
    try {
      const ids = await entry.ids;
      return endpointIds.some((id) => ids.has(id.toLowerCase()));
    } catch {
      this.dlpDeveloperEndpoints.delete(tenantId);
      return false;
    }
  }

  public get dlpPolicyStore(): DlpPolicyStore | undefined {
    return this.options.dlpPolicyStore;
  }

  public get access(): AccessConfig {
    return this.options.access;
  }

  /** Lector del explorador de eventos; `undefined` si no hay fuente configurada. */
  public get events(): EventsReader | undefined {
    return this.options.events;
  }

  /** Vencimiento de la excepción demo de contraseña, si está configurada (para el log de arranque). */
  public get demoAdminLoginUntil(): Date | undefined {
    return this.options.demoAdminLogin?.until;
  }

  /** Una sesión de la cuenta sintética demo recibe una cookie más estricta (ver auth.controller). */
  public isDemoAdminSubject(subjectId: string): boolean {
    return isDemoAdminSubject(subjectId);
  }

  /**
   * Una sesión `demo-admin:*` solo vale mientras la excepción esté configurada, vigente y sea de
   * uno de sus sujetos configurados con exactamente el rol de esa cuenta. Cubre el vencimiento
   * sin reinicio, un reinicio con la excepción apagada o con la cuenta retirada o cambiada de rol
   * (sesiones durables en PostgreSQL).
   */
  private demoAdminSessionAllowed(subjectId: string, roles: readonly string[], now: Date): boolean {
    const login = this.options.demoAdminLogin;
    const account = login?.accountForSubject(subjectId);
    return (
      login !== undefined &&
      account !== undefined &&
      login.activeAt(now) &&
      roles.length === 1 &&
      roles[0] === account.role
    );
  }

  private socAgentAccountSessionAllowed(
    subjectId: string,
    roles: readonly string[],
    authenticationMethod: string | undefined,
  ): boolean {
    // Sesión emitida por la pasarela MCP (N17): la valida la configuración de la pasarela, no las
    // cuentas de consola de N15 (Dot no tiene login de consola por diseño).
    if (authenticationMethod === 'agent') {
      // N21: el registro decide si el agente existe y está habilitado (cambia sin redeploy), y su
      // carril fija el único rol admitido: cambiar el carril invalida los tokens ya emitidos.
      const agent = this.agentRegistry.agentOfSubject(subjectId);
      const lane = agent === undefined ? undefined : this.agentRegistry.laneOf(agent);
      return (
        this.agentGateway.enabled &&
        agent !== undefined &&
        lane !== undefined &&
        this.agentRegistry.isActive(agent) &&
        roles.length === 1 &&
        roles[0] === lane.sessionRole
      );
    }
    // Un agente deshabilitado o borrado en el registro tampoco entra por la consola (N15).
    if (this.agentRegistry.subjectBlocked(subjectId)) return false;
    const account = this.options.socAgentAccountLogin?.accountForSubject(subjectId);
    return account !== undefined && roles.length === 1 && roles[0] === account.role;
  }

  private socAgentAllowedCidrsFor(authenticationMethod: string | undefined): readonly string[] {
    return authenticationMethod === 'agent'
      ? this.agentGateway.allowedCidrs
      : (this.options.socAgentAllowedCidrs ?? []);
  }

  public get isLocalIdentity(): boolean {
    return this.options.access.identityMode === 'local-development';
  }

  public get redirectUri(): string {
    return this.options.access.redirectUri;
  }

  public get tenantId(): string {
    return this.options.access.tenantId;
  }

  public get caseFieldReveal(): boolean {
    return this.options.caseFieldReveal === true;
  }

  public socDependencies(): SocDependencies {
    return {
      unitOfWork: this.soc,
      clock: { now: () => this.now() },
      ids: { next: () => randomUUID() },
      ...(this.options.entityRefs ? { entityRefs: this.options.entityRefs } : {}),
      closurePolicy: { reasonRequired: this.options.closureReasonRequired === true },
      ...(this.options.alertGrouping ? { groupingPolicy: this.options.alertGrouping } : {}),
      // Fase 2: con el motor encendido, la ingesta solo encola su trabajo.
      ...(this.options.learning && this.soc.learningQueue ? { learningEnqueue: true } : {}),
    };
  }

  /** Referencia opaca de una clave de entidad, o `undefined` sin factory configurada. */
  public entityRefOf(tenantId: string, entityKey: string): string | undefined {
    return this.options.entityRefs?.(tenantId, entityKey);
  }

  /**
   * Puerto `OutboxReader` de C-20 sobre la cola durable del SOC. No hay copia intermedia:
   * lo que el despacho no publicó sigue en la cola y vuelve a ser reclamable al vencer el
   * lease.
   */
  private outboxReader(lane: OutboxLane): OutboxReader {
    return {
      claimPending: async (limit, now) => {
        const claimed = await this.soc.claimOutbox(now, limit, OUTBOX_LEASE_MS, lane);
        for (const message of claimed) this.claimTokens.set(message.messageId, message.claimToken);
        return claimed;
      },
      // Sin token propio no hay nada que cerrar: el claim lo tiene otro despachador.
      markPublished: async (messageId, at) => {
        const token = this.claimTokens.get(messageId);
        this.claimTokens.delete(messageId);
        if (token) await this.soc.markOutboxPublished(messageId, token, at);
      },
      scheduleRetry: async (messageId, availableAt, errorCode) => {
        const token = this.claimTokens.get(messageId);
        this.claimTokens.delete(messageId);
        if (token) await this.soc.scheduleOutboxRetry(messageId, token, availableAt, errorCode);
      },
    };
  }

  /**
   * Tokens de los claims vivos de este proceso, por `messageId`. Es memoria de trabajo: si
   * el proceso muere, los claims vencen solos y otro despachador los toma con token nuevo.
   */
  private readonly claimTokens = new Map<string, string>();

  /** El canal push apagado desde la consola no avisa a ningún dispositivo. */
  private pushGate(
    inner: NonNullable<DispatchDependencies['devices']>,
  ): NonNullable<DispatchDependencies['devices']> {
    return this.options.channels ? this.options.channels.devices(inner) : inner;
  }

  public dispatchDependencies(lane: OutboxLane = 'all'): DispatchDependencies {
    return {
      outbox: this.outboxReader(lane),
      attempts: this.notifications,
      transport: this.transport,
      fallback: this.fallback,
      audit: this.soc.audit,
      clock: { now: () => this.now() },
      ids: { next: () => randomUUID() },
      consoleBaseUrl: this.options.access.consoleBaseUrl,
      ...(this.options.recipients ? { recipients: this.options.recipients } : {}),
      ...(this.options.notificationEnricher ? { enricher: this.options.notificationEnricher } : {}),
      ...(this.options.mail ? { mail: this.options.mail } : {}),
      ...(this.options.notificationPolicy ? { policy: this.options.notificationPolicy } : {}),
      ...(this.options.push
        ? {
            devices: this.pushGate({
              notify: (tenantId: string, subjectKeys: readonly string[]) =>
                notifyDevices({
                  store: this.options.push!.store,
                  sender: this.options.push!.sender,
                  tenantId,
                  subjectKeys,
                  now: () => this.now(),
                }),
            }),
          }
        : {}),
    };
  }

  /**
   * Puente C-16 → C-17: correlaciona, prioriza y materializa la alerta si corresponde.
   *
   * Orden deliberado:
   * 1. Idempotencia por evento: si ya hay alerta para este `recordId`, es `duplicate`
   *    aunque el ruleset haya cambiado de versión. Una alerta por evento es la regla del
   *    runtime; reevaluar con otra versión es un replay explícito, no un efecto lateral.
   * 2. Correlación sobre la ventana de alertas previas de las mismas entidades, excluida
   *    la propia alerta del evento si existiera.
   * 3. Priorización con contexto de negocio + correlación, y promoción.
   */
  public async promoteEvent(
    event: SecurityEvent,
  ): Promise<'promoted' | 'duplicate' | 'not_promoted' | 'below_threshold' | 'suppressed'> {
    const tenantId = event.tenant.id;
    const key = promotionKey(tenantId, event.recordId, PRIORITIZATION_RULESET_VERSION);
    const existingAlert = await this.soc.alertByEventRecordId(tenantId, event.recordId);
    const existing = existingAlert
      ? {
          id: existingAlert.id,
          tenantId: existingAlert.tenantId,
          eventRecordId: existingAlert.eventRecordId,
          eventUid: event.eventUid,
          idempotencyKey: key,
          priority: existingAlert.priority,
          score: existingAlert.score,
          reasons: existingAlert.reasons,
          rulesetId: PRIORITIZATION_RULESET_ID,
          rulesetVersion: PRIORITIZATION_RULESET_VERSION,
          occurredAt: existingAlert.occurredAt,
          createdAt: existingAlert.createdAt,
          title: existingAlert.title,
          entityKeys: existingAlert.entityKeys,
          signal: existingAlert.signal ?? 'other',
          ruleId: existingAlert.ruleId,
          relatedAlertIds: existingAlert.relatedAlertIds,
        }
      : undefined;
    // Hallazgo RabbitDLP (docs/10 · N22): en reposo alerta solo un archivo con algún secreto que el
    // equipo aún no conocía, una vez por archivo; los archivos de entorno solo se inventarían; la
    // salida, una por secreto y canal en la ventana corta (@b89/detection · dlp-dedupe.ts). El
    // evento descartado sigue en Wazuh y en «Secretos encontrados».
    const dlpPlan = existing ? undefined : dlpDedupePlan(event);
    const knownStore = this.soc.dlpKnownSecrets;
    let dlpNewKeys: readonly string[] = [];
    if (dlpPlan?.mode === 'inventory_only') return 'suppressed';
    // Código fuente en un equipo de un grupo DLP de desarrollo: inventario, sin alerta (N22).
    if (
      dlpPlan?.codeFile &&
      (await this.isDlpDeveloperEndpoint(tenantId, dlpPlan.endpointIds ?? []))
    ) {
      return 'suppressed';
    }
    if (dlpPlan?.mode === 'at_rest' && knownStore) {
      const known = new Set(await knownStore.known(tenantId, dlpPlan.keys));
      dlpNewKeys = dlpPlan.keys.filter((key) => !known.has(key));
      if (dlpNewKeys.length === 0) return 'duplicate';
      if (dlpPlan.fileKey) {
        // Otra regla del mismo escaneo ya abrió la alerta de este archivo: sus secretos nuevos se
        // suman a lo conocido sin abrir otra alerta.
        const sameFile = await this.soc.recentByEntities(
          tenantId,
          [dlpPlan.fileKey],
          new Date(new Date(event.occurredAt).getTime() - DLP_FILE_MERGE_WINDOW_MS),
          1,
        );
        if (sameFile.length > 0) {
          await knownStore.claim(tenantId, dlpNewKeys, new Date(event.occurredAt), event.recordId);
          return 'duplicate';
        }
      }
    } else if (dlpPlan) {
      const previous = await this.soc.recentByEntities(
        tenantId,
        dlpPlan.keys,
        new Date(new Date(event.occurredAt).getTime() - dlpPlan.horizonMs),
        DLP_DEDUPE_READ_LIMIT,
      );
      if (isDlpRepeat(dlpPlan, previous)) return 'duplicate';
    }
    const recent = existing
      ? []
      : await this.soc.recentByEntities(
          tenantId,
          entityKeysOf(event),
          correlationHorizon(event, this.correlationPolicy),
          CORRELATION_READ_LIMIT,
        );
    const correlation = correlate(event, recent, this.correlationPolicy, this.signalCatalog);
    const decision = decidePromotion(
      event,
      { ...this.detectionContext, correlation },
      existing,
      this.now(),
      PROMOTION_OPTIONS,
    );
    if (decision.outcome === 'duplicate') return 'duplicate';
    if (decision.outcome === 'not_promoted') {
      return decision.reasonCode === 'SUPPRESSED' ? 'suppressed' : 'below_threshold';
    }
    // Reclamo atómico de los secretos nuevos: si otro evento los reclamó primero, ese alerta.
    let dlpClaimed: readonly string[] = [];
    if (dlpPlan?.mode === 'at_rest' && knownStore) {
      dlpClaimed = await knownStore.claim(
        tenantId,
        dlpNewKeys,
        new Date(event.occurredAt),
        event.recordId,
      );
      if (dlpClaimed.length === 0) return 'duplicate';
    }
    const candidate = dlpPlan
      ? {
          ...decision.candidate,
          title:
            knownStore && dlpPlan.mode === 'at_rest' && dlpPlan.basis === 'fingerprint'
              ? `${decision.candidate.title} · ${dlpSecretSummary(dlpPlan.keys.length, dlpClaimed.length)}`
              : decision.candidate.title,
          entityKeys: [
            ...new Set([
              ...decision.candidate.entityKeys,
              ...dlpPlan.keys,
              ...(dlpPlan.fileKey ? [dlpPlan.fileKey] : []),
            ]),
          ].sort(),
        }
      : decision.candidate;
    let ingested: Awaited<ReturnType<typeof ingestCandidate>>;
    try {
      ingested = await ingestCandidate(this.socDependencies(), candidate);
    } catch (error) {
      if (knownStore) await knownStore.release(tenantId, dlpClaimed, event.recordId);
      throw error;
    }
    if (!ingested.ok) {
      if (knownStore) await knownStore.release(tenantId, dlpClaimed, event.recordId);
      // Do not let the pull cursor advance as if an alert/outbox row had been created.
      // The poller records a retryable error and the next pass replays this event.
      throw Object.assign(new Error('SOC_ALERT_INGESTION_FAILED'), {
        code: 'SOC_ALERT_INGESTION_FAILED',
        retryable: true,
      });
    }
    if (!ingested.value.created) return 'duplicate';
    // El trabajo del motor ya quedó en la cola con la alerta; el worker lo toma fuera de la ingesta.
    this.learningWorker?.kick();
    this.dispatcher.kick();
    // Después del commit, nunca dentro de la transacción: un fallo del analista solo se registra.
    this.analyst?.alertCreated(ingested.value.alert);
    return 'promoted';
  }

  /** Referencia `h:<sha256>` de una sesión: la forma en que la administración la nombra. */
  /**
   * Sprint 5 · fase 3 — revoca las sesiones activas de personas que perdieron acceso por un cambio
   * en el padrón (baja del grupo o pérdida de la propiedad). Idempotente: sin sesiones activas no
   * hace nada, así puede correr en cada ciclo de sincronización. Cada revocación queda auditada
   * con el motivo; un conflicto de revisión (la sesión cambió en paralelo) se reintenta en el
   * ciclo siguiente.
   */
  public async revokeSessionsByOid(
    oids: readonly string[],
    reason: 'membership_removed' | 'ownership_removed',
  ): Promise<number> {
    let revoked = 0;
    for (const oid of new Set(oids.map((value) => value.toLowerCase()))) {
      revoked += await this.revokeActiveSessionsOf(
        oid,
        reason,
        { id: 'system:directory-sync', type: 'service' },
        randomUUID(),
      );
    }
    return revoked;
  }

  /**
   * Cambio de roles desde la administración: revoca las sesiones activas de la persona para que
   * ninguna siga con los roles anteriores. A diferencia del padrón, no hay un ciclo siguiente que
   * reintente, así que un conflicto de revisión (la sesión justo registró actividad) se relee y
   * se reintenta aquí. `remaining` > 0 significa que alguna sigue activa tras los reintentos.
   */
  public async revokeSessionsForRoleChange(
    oid: string,
    actor: { readonly id: string; readonly sessionId: string },
    correlationId: string,
  ): Promise<{ readonly revoked: number; readonly remaining: number }> {
    const key = oid.toLowerCase();
    let revoked = 0;
    for (let attempt = 0; attempt < ROLE_CHANGE_REVOCATION_ATTEMPTS; attempt += 1) {
      revoked += await this.revokeActiveSessionsOf(
        key,
        'roles_changed',
        { id: actor.id, type: 'user', sessionId: actor.sessionId },
        correlationId,
      );
      if ((await this.sessions.activeByOid(this.tenantId, key)).length === 0) {
        return { revoked, remaining: 0 };
      }
    }
    return { revoked, remaining: (await this.sessions.activeByOid(this.tenantId, key)).length };
  }

  /** Una pasada sobre las sesiones activas de un OID; cada revocación queda auditada. */
  private async revokeActiveSessionsOf(
    oid: string,
    reason: 'membership_removed' | 'ownership_removed' | 'roles_changed',
    actor: AuditEventDraft['actor'],
    correlationId: string,
  ): Promise<number> {
    let revoked = 0;
    for (const session of await this.sessions.activeByOid(this.tenantId, oid)) {
      const at = this.now();
      if (!(await this.sessions.update(revokeSession(session, reason, at), session.revision))) {
        continue;
      }
      revoked += 1;
      await recordAudit(this.audit, {
        id: randomUUID(),
        tenantId: this.tenantId,
        occurredAt: at,
        actor,
        action: 'access.session.revoked',
        resource: { type: 'session', id: session.subjectId },
        outcome: 'succeeded',
        correlationId,
        reason,
        metadata: { reference: session.id },
      });
    }
    return revoked;
  }

  public sessionReferenceOf(sessionId: string): string {
    return `h:${createHash('sha256').update(sessionId, 'utf8').digest('hex')}`;
  }

  public processInfo(): ProcessInfo | null {
    return this.options.processInfo?.() ?? null;
  }

  /* ------------------------------------------------ Aprendizaje SOC (D y E) */

  public get learningEnabled(): boolean {
    return this.options.learning !== undefined;
  }

  public get learningApprovers(): readonly string[] {
    return this.options.learning?.approvers ?? [];
  }

  /** N20: los cierres de los agentes SOC cuentan como evidencia de aprendizaje. */
  public get learningAgentAnalysts(): boolean {
    return this.options.learning?.agentAnalysts === true;
  }

  /** N20: agentes designados para firmar patrones (vacío si N20 está apagado). */
  public get learningAgentApprovers(): readonly string[] {
    const learning = this.options.learning;
    return learning?.agentAnalysts === true ? (learning.agentApprovers ?? []) : [];
  }

  /**
   * N20: lo que un agente nunca firma. Kill switch global y reglas protegidas: nunca suprimir
   * (entorno y contexto vigente en base) y apagadas por regla.
   */
  public learningAgentGuards(): {
    readonly killSwitch: boolean;
    readonly protectedRules: ReadonlySet<string>;
  } {
    const settings = this.options.learning?.settings;
    return {
      killSwitch: settings?.killSwitch ?? true,
      protectedRules: new Set([
        ...(settings?.neverSuppressRules ?? []),
        ...(settings?.killedRules ?? []),
        ...(this.learningLiveContext?.neverSuppressRules ?? []),
      ]),
    };
  }

  /** Contexto vigente del motor (§6.2). El estado de la fuente vence a los dos refrescos. */
  public learningEngineContext(): EngineContext {
    const learning = this.options.learning;
    const now = this.now();
    const measured = this.learningSourceState;
    const fresh =
      measured !== undefined &&
      learning !== undefined &&
      now.getTime() - measured.at.getTime() <= 2 * learning.refreshMs;
    return {
      criticalAssets: this.detectionContext.criticalAssets.size,
      privilegedIdentities: this.detectionContext.privilegedIdentities.size,
      changeCalendarAckUntil: this.latestAck(
        learning?.changeCalendarAckUntil ?? null,
        this.learningLiveContext?.changeCalendarAckUntil ?? null,
      ),
      sourceState: fresh ? measured.state : null,
      samplingKey: learning?.samplingKey ?? null,
      samplingKeyVersion: learning?.samplingKeyVersion ?? null,
    };
  }

  /** Foto de las compuertas de preparación (precondiciones de la etapa D) en este momento. */
  public async learningReadiness(): Promise<ReadinessSnapshot> {
    const now = this.now();
    const metrics = this.soc.readinessMetrics
      ? await this.soc.readinessMetrics(
          this.tenantId,
          new Date(now.getTime() - LEARNING_COVERAGE_WINDOW_MS),
        )
      : { closedAlertsWithoutOrigin: Number.MAX_SAFE_INTEGER, sourceCoverage: new Map() };
    return readinessSnapshotFrom({
      closureReasonRequired: this.options.closureReasonRequired === true,
      approvers: [...this.learningApprovers, ...this.learningAgentApprovers],
      closedAlertsWithoutOrigin: metrics.closedAlertsWithoutOrigin,
      sourceCoverage: metrics.sourceCoverage,
      collidingRuleKeys: collidingRuleKeys(),
      currentNormalizerVersion: OBSERVABLES_NORMALIZER_VERSION,
    });
  }

  /** Una pasada: mide la fuente y refresca patrones (candidatos, activación por compuertas, vencimientos). */
  public async refreshLearning(): Promise<void> {
    if (!this.options.learning) return;
    const monitor = this.options.sourceHealth;
    if (monitor && monitor.key.tenantId === this.tenantId) {
      const evaluation = await evaluateMonitor(monitor, this.soc.ingestion, this.now());
      this.learningSourceState = { state: evaluation.state, at: this.now() };
    }
    await this.applyLearningContext();
    const result = await refreshLearningPatterns(this.socDependencies(), this.soc, {
      tenantId: this.tenantId,
      readiness: await this.learningReadiness(),
      agentAnalysts: this.learningAgentAnalysts,
      candidatePolicy: candidatePolicyFor(this.learningAgentAnalysts),
      correlationId: `learning-refresh:${randomUUID()}`,
    });
    if (!result.ok) {
      throw Object.assign(new Error(`LEARNING_REFRESH_FAILED:${result.reason}`), {
        code: result.code,
      });
    }
  }

  private latestAck(left: Date | null, right: Date | null): Date | null {
    if (left === null) return right;
    if (right === null) return left;
    return left > right ? left : right;
  }

  /**
   * Fase 3 · suma el contexto vigente de la base al del entorno (unión, nunca reemplazo). Lo usa
   * la priorización (razones CRITICAL_ASSET, PRIVILEGED_IDENTITY, BREAK_GLASS) y el motor (contexto
   * vigente). Si la lectura falla, se conserva el último contexto conocido.
   */
  private async applyLearningContext(): Promise<void> {
    if (!this.options.learning || !this.soc.listContextEntries) return;
    const entries = await this.soc.listContextEntries(this.tenantId);
    const live = liveContextFrom(entries, this.now());
    this.learningLiveContext = live;
    this.detectionContextBase ??= this.detectionContext;
    const base = this.detectionContextBase;
    this.detectionContext = {
      ...base,
      criticalAssets: new Set([...base.criticalAssets, ...live.criticalAssets]),
      privilegedIdentities: new Set([...base.privilegedIdentities, ...live.privilegedIdentities]),
      breakGlassIdentities: new Set([...(base.breakGlassIdentities ?? []), ...live.breakGlass]),
    };
  }

  /** Una pasada del worker de la cola del motor. */
  public async drainLearning() {
    const learning = this.options.learning;
    const queue = this.soc.learningQueue;
    if (!learning || !queue) return { claimed: 0, done: 0, retried: 0, dead: 0 };
    // AttentionPort: si un aviso del motor venció sin entregarse, el motor se pausa (a sombra).
    await checkLearningNoticeDelivery(this.socDependencies(), this.soc, this.tenantId);
    const state = await this.soc.learningEngineState?.(this.tenantId);
    await this.applyLearningContext();
    // Capa 2: solo las reglas con habilitación aprobada por dos personas y vigente pasan de sombra.
    const enablements = (await this.soc.listRuleEnablements?.(this.tenantId)) ?? [];
    const layered = {
      ...capForEngineState(learning.settings, state),
      ruleModes: ruleModesFrom(enablements, this.now()),
      neverSuppressRules: new Set([
        ...learning.settings.neverSuppressRules,
        ...(this.learningLiveContext?.neverSuppressRules ?? []),
      ]),
    };
    return drainLearningQueue({
      dependencies: this.socDependencies(),
      queue,
      engine: {
        settings: layered,
        context: () => this.learningEngineContext(),
      },
      ...(learning.worker ? { policy: learning.worker } : {}),
      // Unique per API process (container PIDs repeat); `process` is read only at the entrypoint.
      workerId: `api-${randomUUID()}`,
      tenantId: this.tenantId,
    });
  }

  /** Configuración efectiva del motor en este arranque (huella, sin claves): alerta de cambios. */
  private async recordLearningConfig(): Promise<void> {
    const config = this.options.learningConfig;
    const queue = this.soc.learningQueue;
    if (!config || !queue) return;
    await queue.recordConfig({
      id: randomUUID(),
      tenantId: this.tenantId,
      configHash: config.hash,
      maxMode: config.maxMode,
      activeRules: config.activeRules,
      killSwitch: config.killSwitch,
      samplingKeyVersion: config.samplingKeyVersion,
      at: this.now(),
    });
  }

  /** Salud del motor (meta-monitoreo): agregados de la base + modo, kill switch y fuente. */
  public async learningHealth(): Promise<{
    readonly report: LearningHealthReport;
    readonly metrics: LearningHealthMetrics;
  }> {
    const now = this.now();
    const counts = this.soc.learningHealthCounts
      ? await this.soc.learningHealthCounts(this.tenantId, now)
      : undefined;
    const learning = this.options.learning;
    const metrics: LearningHealthMetrics = {
      ...(counts ?? {
        heartbeatAt: null,
        backlog: { pending: 0, expiredLeases: 0, oldestPendingAt: null },
        deadLast24h: 0,
        lastHour: {
          jobsFinished: 0,
          jobsRetried: 0,
          latencyP95Ms: null,
          decisions: 0,
          byApplied: {},
          byEscalateReason: {},
          hypotheticalCloses: 0,
        },
        last24h: { pauses: 0, reversals: 0, disagreements: 0, configChanges: 0, modeRaised: false },
      }),
      enabled: learning !== undefined,
      enginePaused: (await this.soc.learningEngineState?.(this.tenantId))?.paused === true,
      channelMissing: learning?.channelMissing === true,
      ...(learning?.samplingKey
        ? {
            samplingKeyAgeDays: learning.samplingKeyIssuedAt
              ? Math.floor((now.getTime() - learning.samplingKeyIssuedAt.getTime()) / 86_400_000)
              : null,
          }
        : {}),
      maxMode: learning?.settings.maxMode ?? 'off',
      killSwitch: learning?.settings.killSwitch ?? false,
      sourceState: this.learningEngineContext().sourceState,
    };
    return { report: evaluateLearningHealth(metrics, now), metrics };
  }

  /** Arranca el despacho continuo. Lo llama el entrypoint, no las specs. */
  public startDispatcher(): void {
    this.urgentDispatcher.start();
    this.dispatcher.start();
    this.digests.start();
    this.learningLoop?.start();
    this.learningWorker?.start();
    void this.recordLearningConfig().catch((error: unknown) =>
      this.options.onDispatchError?.(error),
    );
    this.wazuhPushInboxDispatcher?.start();
    this.dlpLifecycle?.start();
    this.options.channels?.start();
  }

  public async stopDispatcher(): Promise<void> {
    this.options.channels?.stop();
    await Promise.all([
      this.urgentDispatcher.stop(),
      this.dispatcher.stop(),
      this.digests.stop(),
      this.learningLoop?.stop(),
      this.learningWorker?.stop(),
      this.wazuhPushInboxDispatcher?.stop(),
      this.dlpLifecycle?.stop(),
    ]);
  }

  public get channels(): NotificationChannelRegistry | undefined {
    return this.options.channels;
  }

  public get consoleBaseUrl(): string {
    return this.options.access.consoleBaseUrl;
  }

  public get environment(): Readonly<Record<string, string | undefined>> {
    return this.options.environment ?? {};
  }

  public get mailChannel(): MailChannel | undefined {
    return this.options.mail;
  }

  /** Prueba de Web Push a los dispositivos de una persona; devuelve cuántos aceptaron. */
  public async testPush(tenantId: string, subjectKey: string): Promise<number> {
    if (!this.options.push) return 0;
    return notifyDevices({
      store: this.options.push.store,
      sender: this.options.push.sender,
      tenantId,
      subjectKeys: [subjectKey.toLowerCase()],
      now: () => this.now(),
    });
  }

  /** Resúmenes de avisos: suprimidas (agrupadas/atraso/tope) y P3/P4 periódico. */
  public async runDigests(): Promise<void> {
    const recipients = this.options.recipients;
    const dependencies = {
      tenantId: this.tenantId,
      attempts: this.notifications,
      transport: this.transport,
      audit: this.soc.audit,
      clock: { now: () => this.now() },
      consoleBaseUrl: this.options.access.consoleBaseUrl,
      ...(this.options.notificationPolicy ? { policy: this.options.notificationPolicy } : {}),
      ...(recipients ? { recipients } : {}),
      ...(this.options.mail ? { mail: this.options.mail } : {}),
      lowPriorityAlerts: async (since: Date) => {
        const items = [];
        let total = 0;
        for (const priority of ['P3', 'P4'] as const) {
          const result = await this.soc.listAlerts({
            tenantId: this.tenantId,
            priority,
            status: 'open',
          });
          const recent = result.items.filter((alert) => alert.createdAt >= since);
          total += recent.length;
          items.push(
            ...recent.slice(0, DIGEST_ALERT_LIMIT).map((alert) => ({
              alertId: alert.id,
              title: alert.title,
              priority,
              ruleId: alert.ruleId,
              occurredAt: alert.occurredAt,
            })),
          );
        }
        return { items, total };
      },
    };
    await runSuppressedDigest(dependencies);
    if (!TEAMS_P1_ONLY) await runLowPriorityDigest(dependencies);
  }

  /** Resumen diario del Analista IA por el mismo canal y evidencia que los demás resúmenes. */
  public async sendAnalystDigest(input: AnalystDigestInput): Promise<void> {
    if (TEAMS_P1_ONLY) return;
    await runAnalystDigest(
      {
        tenantId: this.tenantId,
        attempts: this.notifications,
        transport: this.transport,
        audit: this.soc.audit,
        clock: { now: () => this.now() },
        consoleBaseUrl: this.options.access.consoleBaseUrl,
        ...(this.options.notificationPolicy ? { policy: this.options.notificationPolicy } : {}),
        ...(this.options.recipients ? { recipients: this.options.recipients } : {}),
        ...(this.options.mail ? { mail: this.options.mail } : {}),
      },
      input,
    );
  }

  /** Token CSRF de la sesión: se entrega en `GET /api/auth/session` y se exige al mutar. */
  public csrfTokenFor(sessionId: string): string {
    return csrfTokenFor(this.csrfKey, sessionId);
  }

  public async beginSignIn(
    origin: RequestOrigin,
    returnTo: string = DEFAULT_RETURN_TO,
  ): Promise<{
    readonly url: string;
    readonly state: string;
    readonly browserBinding: string;
    readonly network: ReturnType<typeof evaluateNetwork>;
  }> {
    const { request, network } = await this.openHandshake(origin, returnTo);
    return {
      url: request.authorizationUrl,
      state: request.state,
      browserBinding: request.browserBinding,
      network,
    };
  }

  /** Abre y guarda el handshake; el `code_verifier` solo sale de aquí hacia emisores internos. */
  private async openHandshake(
    origin: RequestOrigin,
    returnTo: string,
  ): Promise<{
    readonly request: ReturnType<typeof beginAuthorization>;
    readonly network: ReturnType<typeof evaluateNetwork>;
  }> {
    const request = beginAuthorization(
      {
        tenantId: this.options.access.tenantId,
        clientId: this.options.access.clientId,
        authorizationEndpoint: this.options.access.authorizationEndpoint,
        redirectUri: this.options.access.redirectUri,
        allowedRedirectUris: this.options.access.allowedRedirectUris,
        scopes: this.options.access.scopes,
      },
      this.now(),
    );
    this.prunePendingFlows(this.now());
    this.rememberNonce(request.state, request.nonce, request.expiresAt);
    this.pendingReturnTo.set(request.state, {
      returnTo,
      browserBinding: request.browserBinding,
      expiresAt: request.expiresAt,
    });
    await this.handshakes.save({
      state: request.state,
      nonce: request.nonce,
      codeVerifier: request.codeVerifier,
      browserBinding: request.browserBinding,
      redirectUri: this.options.access.redirectUri,
      createdAt: this.now(),
      expiresAt: request.expiresAt,
    });
    return { request, network: evaluateNetwork(origin, this.networkPolicy) };
  }

  /** Atajo del emisor local: entrega el código que Entra devolvería tras autenticar. */
  public localAuthorize(username: string, state: string): string {
    if (!this.localIssuer) throw new Error('LOCAL_ISSUER_NOT_ENABLED');
    const pending = this.handshakePeek(state);
    if (!pending) throw new Error('STATE_UNKNOWN');
    return this.localIssuer.issueCode(username, pending.nonce, this.now());
  }

  /**
   * Acceso con usuario y contraseña. No es un camino paralelo: tras comprobar la credencial
   * se entra por el mismo `completeSignIn` que usa Entra, de modo que límite de tasa, bloqueo,
   * política de red (MFA dentro, passkey fuera), roles, sesión única y auditoría son idénticos.
   *
   * Verificadores: el del emisor local (desarrollo y pruebas) y, si está configurada y vigente,
   * la excepción demo de contraseña del administrador (una sola cuenta sintética). Sin ninguno,
   * el acceso se rechaza sin distinguir el motivo; vencida la excepción, la ruta se comporta
   * exactamente como si no existiera.
   */
  public async passwordSignIn(
    input: { readonly username: string; readonly password: string; readonly returnTo: string },
    origin: RequestOrigin,
    correlationId: string,
  ): Promise<
    | { readonly ok: true; readonly value: SignInSuccess; readonly flow: PasswordFlow }
    | { readonly ok: false; readonly failure: SignInFailure; readonly flow?: PasswordFlow }
  > {
    const at = this.now();
    const network = evaluateNetwork(origin, this.networkPolicy);
    const originKey = network.clientIp ?? 'unknown';
    const issuer = this.localIssuer;
    const socAgentAccountLogin = this.options.socAgentAccountLogin;
    const demo = this.options.demoAdminLogin?.activeAt(at)
      ? this.options.demoAdminLogin
      : undefined;
    // Con la excepción vigente, todo intento de la ruta se audita con su motivo propio.
    const auditReason = demo ? DEMO_ADMIN_AUDIT.denied : undefined;
    const deny = (
      reason: SignInDenialReason,
      diagnostic: Pick<SignInDiagnostic, 'stage' | 'code'>,
    ) =>
      this.denied(reason, originKey, correlationId, at, network.clientIp, diagnostic, auditReason);
    if (!issuer && !demo && !socAgentAccountLogin) {
      return deny('TOKEN_INVALID', { stage: 'password', code: 'PASSWORD_LOGIN_UNAVAILABLE' });
    }
    // Mismo cupo por origen que el callback de Entra: un script no puede probar contraseñas
    // más rápido que un atacante contra el flujo OIDC (a cambio, un acceso consume dos).
    const rate = consumeRateLimit(
      await this.rateLimits.get(`auth:${originKey}`),
      `auth:${originKey}`,
      at,
    );
    await this.rateLimits.save(rate.state);
    if (!rate.allowed) return deny('RATE_LIMITED', { stage: 'rate_limit' });
    // Tope propio de la excepción demo: más estricto que el límite general de autenticación.
    if (demo && !demo.consumeAttempt(originKey, at)) {
      return deny('RATE_LIMITED', { stage: 'rate_limit', code: 'DEMO_ADMIN_ATTEMPTS' });
    }
    const username = input.username.trim().toLowerCase().slice(0, 254);
    const password = input.password.slice(0, 256);
    const subjectKey = `password:${username}`;
    const counter =
      (await this.attempts.get(subjectKey, originKey)) ?? emptyCounter(subjectKey, originKey, at);
    // El scrypt se calcula antes de mirar el bloqueo: un origen bloqueado tarda lo mismo que un
    // fallo y el tiempo no revela el estado de la cuenta.
    const demoVerification = demo
      ? await demo.authenticate(username, password)
      : ({ result: 'mismatch' } as const);
    if (demoVerification.result === 'busy') {
      return deny('RATE_LIMITED', { stage: 'rate_limit', code: 'DEMO_ADMIN_BUSY' });
    }
    if (!evaluateLockout(counter, at).allowed) {
      return deny('LOCKED_OUT', { stage: 'password', code: 'LOCKED_OUT' });
    }
    if (demo && demoVerification.result === 'match') {
      const account = demoVerification.account;
      const { request } = await this.openHandshake(origin, input.returnTo);
      const flow: PasswordFlow = {
        state: request.state,
        browserBinding: request.browserBinding,
        returnTo: this.takeReturnTo(request.state, request.browserBinding),
      };
      // El código queda ligado al `nonce` y al `code_verifier` de este handshake.
      const code = demo.issueCode(request.nonce, request.codeVerifier, at, account);
      const result = await this.completeSignInWith(
        { state: request.state, code, browserBinding: request.browserBinding },
        origin,
        correlationId,
        { kind: 'demo-admin', authenticationMethod: 'password', login: demo, account },
      );
      if (result.ok) await this.attempts.save(registerSuccess(counter, at));
      return { ...result, flow };
    }
    const agentVerification = socAgentAccountLogin
      ? await socAgentAccountLogin.authenticate(username, password)
      : undefined;
    if (agentVerification?.result === 'busy') {
      return deny('RATE_LIMITED', { stage: 'rate_limit', code: 'SOC_AGENT_BUSY' });
    }
    if (agentVerification?.result === 'match') {
      const allowedCidrs = this.options.socAgentAllowedCidrs ?? [];
      const sourceAllowed =
        network.decision !== 'untrusted_chain' &&
        network.clientIp !== null &&
        allowedCidrs.some((cidr) => matchesCidr(network.clientIp!, cidr));
      if (!sourceAllowed) {
        await this.attempts.save(registerFailure(counter, at));
        return deny('TOKEN_INVALID', { stage: 'password', code: 'SOC_AGENT_SOURCE_DENIED' });
      }
      const result = await this.openSocAgentSession(
        agentVerification.account,
        origin,
        correlationId,
        input.returnTo,
        at,
        network.clientIp,
      );
      if (result.ok) await this.attempts.save(registerSuccess(counter, at));
      return result;
    }
    const principal = issuer?.verifyPassword(username, password);
    if (!issuer || !principal) {
      await this.attempts.save(registerFailure(counter, at));
      return deny('TOKEN_INVALID', { stage: 'password', code: 'BAD_CREDENTIALS' });
    }
    const begun = await this.beginSignIn(origin, input.returnTo);
    const flow: PasswordFlow = {
      state: begun.state,
      browserBinding: begun.browserBinding,
      returnTo: this.takeReturnTo(begun.state, begun.browserBinding),
    };
    const code = this.localAuthorize(principal.username, begun.state);
    const result = await this.completeSignIn(
      { state: begun.state, code, browserBinding: begun.browserBinding },
      origin,
      correlationId,
      'password',
    );
    if (result.ok) await this.attempts.save(registerSuccess(counter, at));
    return { ...result, flow };
  }

  private async openSocAgentSession(
    account: SocAgentAccount,
    origin: RequestOrigin,
    correlationId: string,
    returnTo: string,
    at: Date,
    clientIp: string | null,
  ): Promise<
    | { readonly ok: true; readonly value: SignInSuccess; readonly flow: PasswordFlow }
    | { readonly ok: false; readonly failure: SignInFailure }
  > {
    const { request } = await this.openHandshake(origin, returnTo);
    const flow: PasswordFlow = {
      state: request.state,
      browserBinding: request.browserBinding,
      returnTo: this.takeReturnTo(request.state, request.browserBinding),
    };
    // This direct session path does not exchange an OIDC code. The controller expires the
    // browser flow cookie, so no nonce remains necessary after the redirect target is captured.
    this.pendingNonces.delete(request.state);
    this.pendingReturnTo.delete(request.state);
    const existing = await this.sessions.activeBySubject(this.tenantId, account.subjectId);
    const roles = [SOC_AGENT_ROLE];
    const capabilities = effectiveCapabilities(roles, BFF_SCOPES);
    const plan = openSession(
      {
        subjectId: account.subjectId,
        displayName: account.displayName,
        email: account.username,
        tenantId: this.tenantId,
        roles,
        scopes: [...this.options.access.scopes],
        capabilities: capabilities as ReadonlySet<Capability>,
        amr: ['pwd'],
        authenticationMethod: 'password',
        clientIp: clientIp ?? 'unknown',
      },
      existing,
      at,
    );
    for (const id of plan.supersedes) {
      const previous = existing.find((candidate) => candidate.id === id);
      if (previous) {
        await this.sessions.update(revokeSession(previous, 'superseded', at), previous.revision);
      }
    }
    await this.sessions.create(plan.session);
    await this.auditSignIn(
      'succeeded',
      account.subjectId,
      correlationId,
      at,
      clientIp,
      'soc_agent_password_login',
    );
    return {
      ok: true,
      value: { session: plan.session, supersededSessions: plan.supersedes },
      flow,
    };
  }

  private readonly pendingNonces = new Map<string, { nonce: string; expiresAt: Date }>();
  /** Destino ya validado por `safeReturnTo`, atado al `state` del handshake (B-03). */
  private readonly pendingReturnTo = new Map<
    string,
    { readonly returnTo: string; readonly browserBinding: string; readonly expiresAt: Date }
  >();

  /**
   * `/api/auth/start` es anónimo: el estado auxiliar del flujo (nonce y destino) caduca con su
   * handshake y tiene el mismo tope que el store, o un script agotaría la memoria del proceso.
   */
  private prunePendingFlows(at: Date): void {
    for (const pending of [this.pendingNonces, this.pendingReturnTo] as Map<
      string,
      { readonly expiresAt: Date }
    >[]) {
      for (const [state, entry] of pending) {
        if (entry.expiresAt.getTime() > at.getTime()) break;
        pending.delete(state);
      }
      while (pending.size >= HANDSHAKE_LIMITS.maxPending) {
        const oldest = pending.keys().next();
        if (oldest.done) break;
        pending.delete(oldest.value);
      }
    }
  }

  /** Flujos pendientes retenidos en memoria (diagnóstico y pruebas). */
  public get pendingFlowCount(): { readonly nonces: number; readonly returnTo: number } {
    return { nonces: this.pendingNonces.size, returnTo: this.pendingReturnTo.size };
  }

  /** Se consume una sola vez, igual que el `state` al que pertenece. */
  public takeReturnTo(state: string | undefined, browserBinding: string | undefined): string {
    if (!state) return DEFAULT_RETURN_TO;
    const pending = this.pendingReturnTo.get(state);
    if (
      !pending ||
      !browserBinding ||
      !constantTimeEquals(browserBinding, pending.browserBinding) ||
      pending.expiresAt.getTime() <= this.now().getTime()
    ) {
      return DEFAULT_RETURN_TO;
    }
    this.pendingReturnTo.delete(state);
    return pending.returnTo;
  }

  public rememberNonce(
    state: string,
    nonce: string,
    expiresAt: Date = new Date(this.now().getTime() + HANDSHAKE_LIMITS.stateTtlMs),
  ): void {
    this.pendingNonces.set(state, { nonce, expiresAt });
  }

  public handshakePeek(state: string): { readonly nonce: string } | undefined {
    return this.pendingNonces.get(state);
  }

  /** Callback de Entra (o del emisor local). Nunca canjea códigos del emisor demo. */
  public async completeSignIn(
    input: {
      readonly state?: string;
      readonly code?: string;
      readonly error?: string;
      readonly errorDescription?: string;
      readonly browserBinding?: string;
    },
    origin: RequestOrigin,
    correlationId: string,
    authenticationMethod?: SessionAuthenticationMethod,
  ): Promise<
    | { readonly ok: true; readonly value: SignInSuccess }
    | { readonly ok: false; readonly failure: SignInFailure }
  > {
    return this.completeSignInWith(input, origin, correlationId, {
      kind: 'directory',
      authenticationMethod: authenticationMethod ?? (this.localIssuer ? 'local' : 'entra'),
    });
  }

  /**
   * Un único pipeline de admisión para todos los emisores: handshake (`state`, `nonce`, PKCE,
   * vínculo con el navegador), red, canje, `validateIdToken`, bloqueo, roles, decisión, sesión
   * única y auditoría. Lo único que cambia con `source` es quién firma y qué emisor se espera.
   */
  private async completeSignInWith(
    input: {
      readonly state?: string;
      readonly code?: string;
      readonly error?: string;
      readonly errorDescription?: string;
      readonly browserBinding?: string;
    },
    origin: RequestOrigin,
    correlationId: string,
    source: IdentitySource,
  ): Promise<
    | { readonly ok: true; readonly value: SignInSuccess }
    | { readonly ok: false; readonly failure: SignInFailure }
  > {
    const at = this.now();
    const network = evaluateNetwork(origin, this.networkPolicy);
    const originKey = network.clientIp ?? 'unknown';
    const demo = source.kind === 'demo-admin' ? source.login : undefined;
    const demoAccount = source.kind === 'demo-admin' ? source.account : undefined;
    const auditReason = demo ? DEMO_ADMIN_AUDIT.denied : undefined;
    const deny = (
      reason: SignInDenialReason,
      diagnostic: Pick<SignInDiagnostic, 'stage' | 'code'>,
    ) =>
      this.denied(reason, originKey, correlationId, at, network.clientIp, diagnostic, auditReason);
    const tokens = demo ? this.demoTokens : this.tokens;
    const jwks = demo ? this.demoJwks : this.jwks;
    if (!tokens || !jwks || (demo && !demo.activeAt(at))) {
      return deny('TOKEN_INVALID', { stage: 'password', code: 'PASSWORD_LOGIN_UNAVAILABLE' });
    }
    const rate = consumeRateLimit(
      await this.rateLimits.get(`auth:${originKey}`),
      `auth:${originKey}`,
      at,
    );
    await this.rateLimits.save(rate.state);
    if (!rate.allowed) {
      return deny('RATE_LIMITED', { stage: 'rate_limit' });
    }
    const stored = input.state
      ? await this.handshakes.consume(input.state, input.browserBinding, at)
      : undefined;
    const callback = resolveCallback(input, stored, at);
    if (!callback.ok) {
      return deny('TOKEN_INVALID', {
        stage: 'callback',
        code:
          callback.code === 'PROVIDER_ERROR' && diagnosticCode(callback.detail)
            ? `PROVIDER_ERROR:${callback.detail}`
            : callback.code,
      });
    }
    const policy = policyForNetwork(network.decision);
    if (!policy) {
      return deny('NETWORK_UNTRUSTED', { stage: 'network', code: network.decision });
    }
    let idToken: string;
    try {
      idToken = (
        await tokens.exchange({
          code: callback.code,
          codeVerifier: callback.handshake.codeVerifier,
          redirectUri: callback.handshake.redirectUri,
        })
      ).idToken;
    } catch (error) {
      return deny('TOKEN_INVALID', {
        stage: 'token_exchange',
        code: diagnosticCode(error instanceof Error ? error.message : undefined) ?? 'UNKNOWN',
      });
    }
    let signingKeys: Awaited<ReturnType<JwksProvider['keys']>>;
    try {
      signingKeys = await jwks.keys();
    } catch (error) {
      return deny('TOKEN_INVALID', {
        stage: 'jwks',
        code: diagnosticCode(error instanceof Error ? error.message : undefined) ?? 'UNKNOWN',
      });
    }
    const tokenPolicy = {
      issuer: demo ? demo.issuer : this.options.access.issuer,
      audience: this.options.access.clientId,
      tenantId: this.options.access.tenantId,
    };
    let verified = validateIdToken(idToken, signingKeys, tokenPolicy, callback.handshake.nonce, at);
    // `kid` desconocido = Microsoft rotó sus claves después de la última lectura del JWKS. El
    // código ya se canjeó (es de un solo uso): se refresca el JWKS una vez y se revalida el mismo
    // token, en vez de rechazar todos los accesos hasta que venza la caché.
    if (!verified.ok && verified.code === 'KEY_UNKNOWN') {
      try {
        const refreshed = await jwks.keys({ forceRefresh: true });
        if (refreshed !== signingKeys) {
          verified = validateIdToken(idToken, refreshed, tokenPolicy, callback.handshake.nonce, at);
        }
      } catch {
        // Sin JWKS fresco se mantiene el rechazo original (`KEY_UNKNOWN`).
      }
    }
    // El prefijo `demo-admin:` es exclusivo del emisor demo, y ese emisor solo firma al sujeto de
    // la cuenta verificada: ningún otro token abre una sesión con identidad de la excepción ni al
    // revés, y una cuenta demo no puede obtener la sesión de otra.
    const validation: typeof verified =
      verified.ok &&
      (demoAccount
        ? verified.claims.sub !== demoAccount.subjectId
        : isDemoAdminSubject(verified.claims.sub))
        ? { ok: false, code: 'CLAIMS_MALFORMED' }
        : verified;
    const subjectKey = validation.ok ? validation.claims.sub : `unknown:${originKey}`;
    const counter =
      (await this.attempts.get(subjectKey, originKey)) ?? emptyCounter(subjectKey, originKey, at);
    const lockout = evaluateLockout(counter, at);
    // La persona sintética no hereda asignaciones del deploy ni grants: su único rol es el de su
    // cuenta (uno de los cuatro roles runtime; nunca un rol aprobador).
    const backendBinding = demo ? undefined : this.options.access.mvpRoleBinding;
    const backendRole =
      validation.ok &&
      backendBinding &&
      validation.claims.oid?.toLowerCase() === backendBinding.oid &&
      at.getTime() < backendBinding.expiresAt.getTime()
        ? backendBinding.role
        : undefined;
    const granted =
      validation.ok && !demo && this.options.roleGrants
        ? await this.options.roleGrants(validation.claims.oid, validation.claims.groups)
        : [];
    const roles = !validation.ok
      ? []
      : demoAccount
        ? (validation.claims.roles ?? []).filter((role) => role === demoAccount.role).slice(0, 1)
        : [
            ...new Set([
              ...rolesFromIdToken(validation.claims.roles),
              ...(backendRole ? [backendRole] : []),
              ...granted,
            ]),
          ];
    const capabilities = effectiveCapabilities(roles, BFF_SCOPES);
    let decision = decideSignIn({
      network: network.decision,
      locked: !lockout.allowed,
      rateLimited: false,
      ...(validation.ok ? { claims: validation.claims } : {}),
      roles,
      capabilities: capabilities as ReadonlySet<string>,
    });
    // Excepción temporal, solo para el demo: una identidad que B89 ya autorizó (tiene al
    // menos una capacidad: dueño o miembro del grupo de admisión, o asignación del deploy)
    // entra aunque el `amr` del token no pruebe MFA/passkey. Nunca inventa evidencia de AMR
    // ni salta las comprobaciones de token, red, bloqueo o rol: la pertenencia a Accesos_SOC
    // es el control de admisión. Acotada a este despliegue (tenant/client/redirect fijos) y
    // con vencimiento obligatorio, con tope de 30 días para que no se vuelva permanente.
    const exceptionUntil = this.options.demoMfaExceptionUntil?.getTime() ?? Number.NaN;
    const demoMfaException =
      !demo &&
      !decision.admitted &&
      (decision.reason === 'MFA_REQUIRED' || decision.reason === 'PASSKEY_REQUIRED') &&
      validation.ok &&
      capabilities.size > 0 &&
      this.options.access.redirectUri === 'https://app.b89.example/api/auth/callback' &&
      this.options.access.tenantId === '11111111-1111-4111-8111-111111111111' &&
      this.options.access.clientId === '22222222-2222-4222-8222-222222222222' &&
      Number.isFinite(exceptionUntil) &&
      exceptionUntil <= at.getTime() + 30 * 86_400_000 &&
      at.getTime() < exceptionUntil;
    if (demoMfaException) {
      decision = { admitted: true, requiredAmr: [] };
    }
    // MFA relajado (temporal, Entra real): misma idea que la excepción demo pero para el tenant
    // configurado. Solo identidades autorizadas (capacidades > 0) con token válido.
    const mfaRelaxed = relaxedMfaAdmits({
      demo: demo !== undefined,
      denialReason: decision.admitted ? null : decision.reason,
      tokenValid: validation.ok,
      notLocked: lockout.allowed,
      capabilities: capabilities.size,
      until: this.options.mfaRelaxedUntil,
      at,
    });
    if (mfaRelaxed) {
      decision = { admitted: true, requiredAmr: [] };
    }
    // Excepción demo de contraseña: decisión explícita y separada. Solo para el sujeto del
    // emisor demo, con la excepción vigente, desde la red permitida (`inside`), sin bloqueo y
    // con exactamente el rol de la cuenta verificada. Admite una sesión con `amr: ['pwd']`: no
    // inventa MFA.
    // Fuera de la red, con cadena de proxies no confiable o bloqueada, la denegación se mantiene.
    const demoPasswordException =
      demo !== undefined &&
      demoAccount !== undefined &&
      !decision.admitted &&
      decision.reason === 'MFA_REQUIRED' &&
      network.decision === 'inside' &&
      lockout.allowed &&
      validation.ok &&
      validation.claims.sub === demoAccount.subjectId &&
      demo.activeAt(at) &&
      roles.length === 1 &&
      roles[0] === demoAccount.role &&
      capabilities.size > 0;
    if (demoPasswordException) {
      decision = { admitted: true, requiredAmr: [] };
    }
    if (!decision.admitted) {
      await this.attempts.save(registerFailure(counter, at));
      await this.auditSignIn(
        'denied',
        subjectKey,
        correlationId,
        at,
        network.clientIp,
        demo ? DEMO_ADMIN_AUDIT.denied : decision.reason,
        demo ? { denial: decision.reason } : undefined,
      );
      this.options.onSignInDenied?.({
        reason: decision.reason,
        stage: 'decision',
        correlationId,
        code: decisionDiagnostic(decision.reason, validation),
      });
      return { ok: false, failure: { reason: decision.reason, message: decision.publicMessage } };
    }
    await this.attempts.save(registerSuccess(counter, at));
    const claims = validation.ok ? validation.claims : undefined;
    const existing = await this.sessions.activeBySubject(this.tenantId, claims!.sub);
    const plan = openSession(
      {
        subjectId: claims!.sub,
        ...(claims!.oid ? { oid: claims!.oid } : {}),
        ...(claims!.name ? { displayName: claims!.name } : {}),
        ...(claims!.preferred_username ? { email: claims!.preferred_username } : {}),
        tenantId: this.tenantId,
        roles,
        scopes: [...this.options.access.scopes],
        capabilities: capabilities as ReadonlySet<Capability>,
        amr: claims!.amr ?? [],
        authenticationMethod: source.authenticationMethod,
        clientIp: network.clientIp ?? 'unknown',
        ...(claims!.sid ? { idpSessionId: claims!.sid } : {}),
      },
      existing,
      at,
    );
    // La sesión abierta con un rol temporal no debe sobrevivir al vencimiento de la asignación.
    let session = backendRole
      ? {
          ...plan.session,
          absoluteExpiresAt: new Date(
            Math.min(plan.session.absoluteExpiresAt.getTime(), backendBinding!.expiresAt.getTime()),
          ),
        }
      : plan.session;
    if (demoMfaException) {
      session = {
        ...session,
        absoluteExpiresAt: new Date(Math.min(session.absoluteExpiresAt.getTime(), exceptionUntil)),
      };
    }
    // Sesión de la excepción demo: vida absoluta ≤ 8 h y nunca más allá del vencimiento.
    if (demoPasswordException) {
      session = {
        ...session,
        absoluteExpiresAt: new Date(
          Math.min(
            session.absoluteExpiresAt.getTime(),
            at.getTime() + DEMO_ADMIN_SESSION_MAX_MS,
            demo.until.getTime(),
          ),
        ),
      };
    }
    // Se revoca con la sesión que ya devolvió `activeBySubject`, no releyendo por id: el
    // store durable no conoce los ids originales (solo su hash) y `byId` solo acepta cookies.
    for (const id of plan.supersedes) {
      const previous = existing.find((candidate) => candidate.id === id);
      if (previous) {
        await this.sessions.update(revokeSession(previous, 'superseded', at), previous.revision);
      }
    }
    await this.sessions.create(session);
    await this.auditSignIn(
      'succeeded',
      claims!.sub,
      correlationId,
      at,
      network.clientIp,
      demoPasswordException
        ? DEMO_ADMIN_AUDIT.admitted
        : demoMfaException
          ? 'temporary_demo_mfa_exception'
          : mfaRelaxed
            ? 'temporary_mfa_relaxed'
            : backendRole
              ? 'backend_mvp_role_binding'
              : undefined,
      mfaRelaxed ? { mfa: 'relaxed' } : undefined,
    );
    return { ok: true, value: { session, supersededSessions: plan.supersedes } };
  }

  private async denied(
    reason: SignInDenialReason,
    originKey: string,
    correlationId: string,
    at: Date,
    clientIp: string | null,
    diagnostic: Pick<SignInDiagnostic, 'stage' | 'code'>,
    /** Motivo de auditoría propio (excepción demo); por defecto, el motivo de la denegación. */
    auditReason?: string,
  ): Promise<{ readonly ok: false; readonly failure: SignInFailure }> {
    this.options.onSignInDenied?.({ reason, correlationId, ...diagnostic });
    const decision = decideSignIn({
      network: reason === 'NETWORK_UNTRUSTED' ? 'untrusted_chain' : 'inside',
      locked: reason === 'LOCKED_OUT',
      rateLimited: reason === 'RATE_LIMITED',
      roles: [],
      capabilities: new Set(),
    });
    await this.auditSignIn(
      'denied',
      `unknown:${originKey}`,
      correlationId,
      at,
      clientIp,
      auditReason ?? reason,
      auditReason === undefined ? undefined : { denial: reason },
    );
    return {
      ok: false,
      failure: {
        reason,
        message: decision.admitted ? 'No fue posible iniciar sesión.' : decision.publicMessage,
      },
    };
  }

  private async auditSignIn(
    outcome: AuditEventDraft['outcome'],
    subjectId: string,
    correlationId: string,
    at: Date,
    clientIp: string | null,
    reason?: string,
    /** Solo códigos (p. ej. el motivo técnico de una denegación demo); nunca credenciales. */
    metadata?: Readonly<Record<string, string>>,
  ): Promise<void> {
    await recordAudit(this.audit, {
      id: randomUUID(),
      tenantId: this.tenantId,
      occurredAt: at,
      actor: { id: subjectId, type: 'user', ...(clientIp ? { ip: clientIp } : {}) },
      action: 'access.sign_in',
      resource: { type: 'session', id: subjectId },
      outcome,
      correlationId,
      ...(reason === undefined ? {} : { reason }),
      ...(metadata === undefined ? {} : { metadata }),
    });
  }

  /** Auditoría de una pregunta a Bunny: quién, resultado y herramientas usadas; sin el texto. */
  public async auditAssistant(
    subjectId: string,
    correlationId: string,
    outcome: AuditEventDraft['outcome'],
    tools: readonly string[],
    usage?: {
      readonly provider: string;
      readonly securityCode?: 'PROMPT_INJECTION' | 'PROMPT_LEAK';
      readonly model: string;
      readonly usage: {
        readonly inputTokens: number;
        readonly outputTokens: number;
        readonly cacheReadTokens: number;
        readonly cacheWriteTokens: number;
      };
    },
  ): Promise<void> {
    await recordAudit(this.audit, {
      id: randomUUID(),
      tenantId: this.tenantId,
      occurredAt: this.now(),
      actor: { id: subjectId, type: 'user' },
      action: 'assistant.ask',
      resource: { type: 'assistant', id: correlationId },
      outcome,
      correlationId,
      ...(tools.length > 0 ? { reason: `tools:${tools.join(',')}`.slice(0, 200) } : {}),
      ...(usage
        ? {
            metadata: {
              provider: usage.provider,
              ...(usage.securityCode ? { securityCode: usage.securityCode } : {}),
              model: usage.model,
              usage: {
                inputTokens: usage.usage.inputTokens,
                outputTokens: usage.usage.outputTokens,
                cacheReadTokens: usage.usage.cacheReadTokens,
                cacheWriteTokens: usage.usage.cacheWriteTokens,
              },
            },
          }
        : {}),
    });
  }

  public async resolveActor(
    sessionId: string | undefined,
    origin: RequestOrigin,
  ): Promise<
    | { readonly ok: true; readonly actor: Actor; readonly session: Session }
    | {
        readonly ok: false;
        readonly reason: 'AUTH_REQUIRED' | 'SESSION_EXPIRED' | 'NETWORK_NOT_ALLOWED';
      }
  > {
    if (!sessionId) return { ok: false, reason: 'AUTH_REQUIRED' };
    const network = evaluateNetwork(origin, this.networkPolicy);
    if (network.decision === 'untrusted_chain') {
      return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
    }
    const now = this.now();
    const stored = await this.sessions.byId(sessionId);
    const evaluation = evaluateSession(stored, now);
    if (!evaluation.valid) {
      return { ok: false, reason: stored ? 'SESSION_EXPIRED' : 'AUTH_REQUIRED' };
    }
    if (evaluation.session.subjectId.startsWith(SOC_AGENT_SUBJECT_PREFIX)) {
      const sourceAllowed =
        network.clientIp !== null &&
        this.socAgentAllowedCidrsFor(evaluation.session.authenticationMethod).some((cidr) =>
          matchesCidr(network.clientIp!, cidr),
        );
      if (!sourceAllowed) return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
    }
    // Excepción demo vencida, apagada o de otro sujeto: la sesión deja de valer en el acto.
    if (
      isDemoAdminSubject(evaluation.session.subjectId) &&
      !this.demoAdminSessionAllowed(evaluation.session.subjectId, evaluation.session.roles, now)
    ) {
      await this.sessions.update(revokeSession(stored!, 'identity_revoked', now), stored!.revision);
      return { ok: false, reason: 'SESSION_EXPIRED' };
    }
    if (evaluation.session.subjectId.startsWith(SOC_AGENT_SUBJECT_PREFIX)) {
      await this.agentRegistry.ensureFresh();
    }
    if (
      evaluation.session.subjectId.startsWith(SOC_AGENT_SUBJECT_PREFIX) &&
      !this.socAgentAccountSessionAllowed(
        evaluation.session.subjectId,
        evaluation.session.roles,
        evaluation.session.authenticationMethod,
      )
    ) {
      await this.sessions.update(revokeSession(stored!, 'identity_revoked', now), stored!.revision);
      return { ok: false, reason: 'SESSION_EXPIRED' };
    }
    // Capabilities are a projection of the session's already-approved roles and the BFF's
    // fixed scope ceiling. Recompute that projection on each request so newly deployed
    // capability mappings (for example, DLP read access for SOC analysts) take effect
    // without asking every active user to sign out. This does not add roles or scopes.
    const capabilities = sessionCapabilities(
      evaluation.session.subjectId,
      evaluation.session.roles,
    );
    const session = { ...evaluation.session, capabilities };
    await this.sessions.update(session, stored!.revision);
    return {
      ok: true,
      session,
      actor: {
        subjectId: session.subjectId,
        tenantId: session.tenantId,
        sessionId: session.id,
        capabilities: session.capabilities,
        roles: session.roles,
      },
    };
  }

  public async signOut(sessionId: string): Promise<void> {
    const session = await this.sessions.byId(sessionId);
    if (!session) return;
    await this.sessions.update(revokeSession(session, 'logout', this.now()), session.revision);
  }

  public static capabilitiesOf(roles: readonly string[]): ReadonlySet<Capability> {
    return capabilitiesForRoles(roles);
  }

  public static get localPrincipals(): typeof LOCAL_PRINCIPALS {
    return LOCAL_PRINCIPALS;
  }
}

/**
 * Grupo DLP cuyos equipos escriben código (N22): desarrollo/developers/devs, los grupos de TI
 * (TI, IT, Tecnología, Sistemas, Infraestructura, Soporte, DevOps, QA) y, por decisión del dueño SOC
 * del 2026-12-21, «Seguridad y Riesgos».
 */
export function isDlpDeveloperGroupName(name: string): boolean {
  return /desarroll|developer|\bdevs?\b|devops|\bti\b|\bit\b|tecnolog|sistemas|infraestructura|soporte|\bqa\b|seguridad y riesgos/iu.test(
    name,
  );
}
