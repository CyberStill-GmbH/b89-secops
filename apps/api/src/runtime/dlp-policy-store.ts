export interface DlpPolicyRecord {
  readonly tenantId: string;
  readonly document: unknown;
  readonly revision: number;
  readonly updatedAt: Date;
  readonly updatedBy: string;
}

export interface DlpEndpointRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly hostname: string | null;
  readonly agentId: string | null;
  readonly enrolledAt: Date | null;
  readonly lastSeenAt: Date | null;
  readonly revokedAt: Date | null;
  readonly appliedRevision: number;
  readonly credentialVersion: number;
  readonly policyVersion: string | null;
  readonly usbControlStatus: string | null;
  readonly usbControlCode: string | null;
  readonly usbControlCheckedAt: Date | null;
  /**
   * Último resumen de escaneo que envió el agente, ya normalizado por la API (solo contadores y
   * horas). Opcional para stores anteriores; la API lo revalida antes de exponerlo.
   */
  readonly lastScan?: unknown;
  /** Hora del servidor en que el agente informó `lastScan`. */
  readonly lastScanReportedAt?: Date | null;
  /**
   * Versión (`productVersion` del manifest.json instalado) y plataforma (`windows-x64`, ...) que
   * el agente declaró en su última petición. Opcionales para stores anteriores.
   */
  readonly agentVersion?: string | null;
  readonly agentPlatform?: string | null;
  readonly agentVersionReportedAt?: Date | null;
  /** Permiso temporal vigente o el último concedido (opcional para stores anteriores). */
  readonly bypass?: DlpBypassRecord | null;
  readonly enrollmentExpiresAt: Date;
}

/** Controles que un permiso temporal puede suspender en un equipo. */
export const DLP_BYPASS_CONTROLS = Object.freeze(['usb', 'quarantine'] as const);
export type DlpBypassControl = (typeof DLP_BYPASS_CONTROLS)[number];

/**
 * Permiso temporal (bypass) de un equipo. Solo hay uno por equipo: conceder otro lo reemplaza.
 * `endedAt` marca una retirada manual antes de vencer; `acknowledgedAt`, el acuse del agente.
 */
export interface DlpBypassRecord {
  readonly id: string;
  readonly controls: readonly DlpBypassControl[];
  readonly reason: string;
  readonly grantedBy: string;
  readonly grantedAt: Date;
  readonly expiresAt: Date;
  readonly endedAt: Date | null;
  readonly acknowledgedAt: Date | null;
}

/**
 * Resumen agregado de un ciclo de escaneo del endpoint. Contrato del acuse (`POST
 * /api/dlp/agent/ack`, campo opcional `scanSummary`). Nunca lleva rutas, nombres ni contenido.
 */
export interface DlpScanSummary {
  readonly trigger: 'startup' | 'periodic' | 'policy-change' | 'watcher-resync';
  readonly startedAt: string;
  readonly completedAt: string;
  readonly durationMs: number;
  readonly rootsConfigured: number;
  readonly rootsInaccessible: number;
  readonly directoriesInaccessible: number;
  readonly filesExamined: number;
  readonly filesSkipped: number;
  readonly filesFailed: number;
  readonly cacheHits: number;
  readonly skippedByReason: Readonly<Record<DlpScanSkipReason, number>>;
  readonly policyRevision: number;
  readonly storageStatus: 'ok' | 'degraded' | 'unknown';
  readonly storageCode: DlpStorageCode | null;
}

export const DLP_SCAN_SKIP_REASONS = Object.freeze([
  'symlink',
  'reparsePoint',
  'notRegular',
  'policyNotReady',
  'vanished',
] as const);
export type DlpScanSkipReason = (typeof DLP_SCAN_SKIP_REASONS)[number];

export const DLP_STORAGE_CODES = Object.freeze([
  'LOW_DISK_SPACE',
  'QUARANTINE_LIMIT_REACHED',
  'EVENTS_ROTATION_FAILED',
  'EVENTS_WRITE_FAILED',
  'STATE_WRITE_FAILED',
] as const);
export type DlpStorageCode = (typeof DLP_STORAGE_CODES)[number];

export interface DlpPolicyStore {
  policy(tenantId: string): Promise<DlpPolicyRecord | undefined>;
  putPolicy(
    tenantId: string,
    document: unknown,
    expectedRevision: number,
    updatedBy: string,
    updatedAt: Date,
  ): Promise<boolean>;
  issueEnrollmentToken(input: {
    id: string;
    tenantId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
  }): Promise<boolean>;
  enrollEndpoint(input: {
    tenantId: string;
    tokenHash: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    at: Date;
  }): Promise<DlpEndpointRecord | undefined>;
  /** Pending or used enrollment by its id (the endpoint row id), for the connection wizard. */
  enrollment(input: { tenantId: string; id: string }): Promise<DlpEndpointRecord | undefined>;
  /** Deletes an enrollment token that has not been used yet. */
  cancelEnrollment(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
  endpointByToken(input: {
    tenantId: string;
    tokenHash: string;
    at: Date;
    /** Validados por la API. Sin versión se conserva la última conocida (agentes antiguos). */
    agentVersion?: string | undefined;
    agentPlatform?: string | undefined;
  }): Promise<DlpEndpointRecord | undefined>;
  acknowledgePolicy(input: {
    endpointId: string;
    tenantId: string;
    revision: number;
    policyVersion: string;
    usbControlStatus: string;
    usbControlCode: string | null;
    /** Resumen validado del último escaneo; `undefined` conserva el anterior. */
    scanSummary?: DlpScanSummary;
    /** Permiso temporal que el agente declara aplicado; solo se registra si es el vigente. */
    bypassId?: string;
    at: Date;
  }): Promise<boolean>;
  endpoints(tenantId: string): Promise<readonly DlpEndpointRecord[]>;
  revokeEndpoint(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
  /**
   * Concede (o reemplaza) el permiso temporal de un equipo inscrito y no revocado. Devuelve
   * `false` si el equipo no existe en el tenant, no está inscrito o está revocado.
   */
  grantBypass(input: {
    tenantId: string;
    endpointId: string;
    bypass: Omit<DlpBypassRecord, 'endedAt' | 'acknowledgedAt'>;
  }): Promise<boolean>;
  /** Termina antes de tiempo el permiso `bypassId` si sigue vigente en `at`. */
  endBypass(input: { tenantId: string; endpointId: string; bypassId: string; at: Date }): Promise<boolean>;
}
