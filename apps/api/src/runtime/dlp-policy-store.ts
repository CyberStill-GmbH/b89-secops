export interface DlpPolicyRecord {
  readonly tenantId: string;
  readonly document: unknown;
  readonly revision: number;
  readonly updatedAt: Date;
  readonly updatedBy: string;
}

export interface DlpEndpointRecord {
  readonly groupId?: string | null;
  readonly inheritsBase?: boolean;
  readonly desiredRevision?: number;
  readonly assignmentRevision?: number;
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
  /** Cifrado al salir que informó el agente. Opcionales para stores anteriores. */
  readonly egressProtectionStatus?: string | null;
  readonly egressProtectionCode?: string | null;
  readonly egressProtectionCheckedAt?: Date | null;
  readonly enrollmentExpiresAt: Date;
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
  desiredRevision?(tenantId: string, endpointId: string): Promise<number | undefined>;
  groups?(tenantId: string): Promise<{ id: string; name: string; inherited: boolean }[]>;
  createGroup?(tenantId:string,id:string,name:string,actor:string,options?: {
    source:string|null; expectedRevision:number; fallback:unknown; members:{id:string;revision:number}[];
  }):Promise<boolean>;
  editGroup?(
    tenant: string,
    id: string,
    name: string,
    archive: boolean,
    expected: number,
  ): Promise<boolean>;
  publication?(
    tenant: string,
    id: string,
    revision: number,
  ): Promise<{ document: unknown } | undefined>;
  moveMembers?(
    tenant: string,
    group: string | null,
    members: { id: string; revision: number }[],
  ): Promise<boolean>;
  moveEndpoint?(
    tenantId: string,
    id: string,
    groupId: string | null,
    expected: number,
  ): Promise<boolean>;
  groupPolicy?(tenantId: string, id: string): Promise<DlpPolicyRecord | undefined>;
  groupDetail?(
    tenant: string,
    id: string,
  ): Promise<
    { draft: unknown; draftRevision: number; scope: string; inherited: boolean } | undefined
  >;
  saveGroupDraft?(
    tenant: string,
    id: string,
    document: unknown,
    expected: number,
  ): Promise<boolean>;
  groupHistory?(
    tenant: string,
    id: string,
  ): Promise<{ generation: number; publishedAt: Date; publishedBy: string; inherited: boolean }[]>;
  publishGroup?(
    tenantId: string,
    id: string,
    document: unknown,
    expected: number,
    actor: string,
    scope: string,
    draftRevision: number,
  ): Promise<boolean>;
  effectivePolicy?(tenantId: string, id: string): Promise<DlpPolicyRecord | undefined>;
  policy(tenantId: string): Promise<DlpPolicyRecord | undefined>;
  putPolicy(
    tenantId: string,
    document: unknown,
    expectedRevision: number,
    updatedBy: string,
    updatedAt: Date,
  ): Promise<boolean>;
  issueEnrollmentToken(input: {
    groupId?: string;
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
    recordHeartbeat?: boolean;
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
    at: Date;
  }): Promise<boolean>;
  recordEgressProtection?(input: {
    endpointId: string;
    tenantId: string;
    status: string;
    code: string | null;
    at: Date;
  }): Promise<void>;
  endpoints(tenantId: string): Promise<readonly DlpEndpointRecord[]>;
  revokeEndpoint(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
}
