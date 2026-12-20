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
  /** Grupo de política (docs/32); `null` = «Sin asignar», recibe la política base. */
  readonly groupId?: string | null;
  /** Revisión del traslado: el control optimista al mover el equipo de grupo. */
  readonly assignmentRevision?: number;
  /** El grupo del equipo no tiene publicación propia (o no tiene grupo): recibe la base. */
  readonly inheritsBase?: boolean;
  /** Revisión de entrega que le corresponde ahora (crece por equipo; ver `effectivePolicy`). */
  readonly desiredRevision?: number;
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
  /** Cifrado al salir que informó el agente. Opcionales para stores anteriores. */
  readonly egressProtectionStatus?: string | null;
  readonly egressProtectionCode?: string | null;
  readonly egressProtectionCheckedAt?: Date | null;
  readonly enrollmentExpiresAt: Date;
  /**
   * Datos del equipo que declaró el instalador al inscribirse (docs/33). Alias visible separado del
   * hostname real; sistema, arquitectura y tipo de chasis (`unknown` si la detección no fue
   * concluyente). `null` en equipos inscritos antes de este contrato.
   */
  readonly displayName?: string | null;
  readonly osFamily?: DlpOsFamily | null;
  readonly osVersion?: string | null;
  readonly architecture?: DlpArchitecture | null;
  readonly chassisType?: DlpChassisType | null;
  /** `console`: clave de la consola; `download`: autorización de un solo uso en la descarga. */
  readonly enrollmentSource?: DlpEnrollmentSource;
  /** Primer contacto autenticado con la credencial propia del equipo (no la inscripción). */
  readonly firstContactAt?: Date | null;
  /** Clave de instalación para varios equipos con la que se inscribió, si la hubo. */
  readonly provisioningKeyId?: string | null;
  /** Aviso de Teams «equipo conectado», si existe. */
  readonly connectionNotice?: DlpLifecycleNoticeState | null;
}

export const DLP_OS_FAMILIES = Object.freeze(['windows', 'macos', 'linux', 'unknown'] as const);
export type DlpOsFamily = (typeof DLP_OS_FAMILIES)[number];
export const DLP_ARCHITECTURES = Object.freeze(['x64', 'arm64', 'x86', 'unknown'] as const);
export type DlpArchitecture = (typeof DLP_ARCHITECTURES)[number];
export const DLP_CHASSIS_TYPES = Object.freeze([
  'desktop',
  'laptop',
  'tablet',
  'server',
  'virtual',
  'unknown',
] as const);
export type DlpChassisType = (typeof DLP_CHASSIS_TYPES)[number];
export const DLP_ENROLLMENT_SOURCES = Object.freeze(['console', 'download'] as const);
export type DlpEnrollmentSource = (typeof DLP_ENROLLMENT_SOURCES)[number];

/** Lo que el instalador declara del equipo al inscribirlo; la API ya lo validó. */
export interface DlpDeviceFacts {
  readonly displayName: string | null;
  readonly osFamily: DlpOsFamily;
  readonly osVersion: string | null;
  readonly architecture: DlpArchitecture;
  readonly chassisType: DlpChassisType;
}

/**
 * Aviso de ciclo de vida (no es una alerta del SIEM): hoy solo `endpoint-connected`, el primer
 * contacto autenticado de un equipo. Uno por equipo y tipo (clave primaria), reintentable.
 */
export const DLP_LIFECYCLE_NOTICE_KINDS = Object.freeze(['endpoint-connected'] as const);
export type DlpLifecycleNoticeKind = (typeof DLP_LIFECYCLE_NOTICE_KINDS)[number];

export interface DlpLifecycleNoticeState {
  readonly state: 'pending' | 'sent' | 'failed';
  readonly attempts: number;
  readonly sentAt: Date | null;
  readonly lastError: string | null;
}

/** Aviso reclamado por un despachador, con los datos del equipo para redactarlo. */
export interface DlpLifecycleNoticeClaim {
  readonly tenantId: string;
  readonly endpointId: string;
  readonly kind: DlpLifecycleNoticeKind;
  /** Intento que este reclamo representa (1 = primero); cerrar exige el mismo número. */
  readonly attempt: number;
  readonly createdAt: Date;
  readonly hostname: string | null;
  readonly displayName: string | null;
  readonly osFamily: DlpOsFamily | null;
  readonly osVersion: string | null;
  readonly architecture: DlpArchitecture | null;
  readonly chassisType: DlpChassisType | null;
  readonly agentVersion: string | null;
  readonly groupName: string | null;
  readonly enrollmentSource: DlpEnrollmentSource;
  readonly firstContactAt: Date | null;
}

/** Clave de instalación para varios equipos (docs/33). Solo se guarda su SHA-256. */
export interface DlpProvisioningKeyRecord {
  readonly id: string;
  readonly target: string;
  readonly maxEnrollments: number;
  readonly enrollments: number;
  readonly expiresAt: Date;
  readonly revokedAt: Date | null;
  readonly createdBy: string;
  readonly createdAt: Date;
}

/** Tope de claves de instalación vigentes por tenant. */
export const DLP_PROVISIONING_KEYS_MAXIMUM = 100;

export type DlpLifecycleNoticeResult =
  | { readonly state: 'sent'; readonly at: Date }
  | { readonly state: 'retry'; readonly nextAttemptAt: Date; readonly error: string }
  | { readonly state: 'failed'; readonly error: string };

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
  /**
   * Alcance del ciclo (agentes ≥ 1.4): `folders` = carpetas aprobadas; `fixed-volumes` = volúmenes
   * locales fijos aprobados menos las exclusiones explícitas. `truncated` indica que el ciclo se
   * detuvo en el límite de archivos por ciclo (cobertura parcial). Ausente en agentes anteriores.
   */
  readonly scope?: DlpScanScope;
}

export interface DlpScanScope {
  readonly mode: 'folders' | 'fixed-volumes';
  readonly volumes: number;
  readonly exclusions: number;
  readonly directoriesExcluded: number;
  readonly truncated: boolean;
}

export const DLP_SCAN_SKIP_REASONS = Object.freeze([
  'symlink',
  'reparsePoint',
  'notRegular',
  'policyNotReady',
  'vanished',
  /** Mayor que `max_file_bytes` (límite de recursos). */
  'tooLarge',
  /** Marcador de nube sin contenido local: leerlo forzaría la descarga. */
  'offline',
  /** En uso por otro programa o sin permiso de lectura (habitual en discos completos). */
  'locked',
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

/** Grupo de política DLP (docs/32). Un equipo pertenece como máximo a uno. */
export interface DlpGroupRecord {
  readonly id: string;
  readonly name: string;
  /** Sin publicación propia: sus equipos reciben la política base. */
  readonly inherited: boolean;
  /** Control optimista de nombre y archivo. */
  readonly metadataRevision: number;
  /** Política propia publicada (JSON almacenado); `null` = hereda la base. */
  readonly document: unknown;
}

export interface DlpGroupDetail {
  readonly name: string;
  readonly inherited: boolean;
  readonly draft: unknown;
  readonly draftRevision: number;
  /**
   * Huella de la membresía (ids y revisiones de asignación). Publicar exige la misma huella que
   * vio la vista previa: si alguien movió equipos entretanto, el alcance confirmado ya no vale.
   */
  readonly scope: string;
}

export interface DlpGroupPublicationRecord {
  readonly generation: number;
  readonly publishedAt: Date;
  readonly publishedBy: string;
  /** Publicación que devolvió el grupo a la política base. */
  readonly inherited: boolean;
}

/** Tope de grupos activos por tenant: la consola los lista completos. */
export const DLP_GROUPS_MAXIMUM = 200;
/** Tope de equipos por traslado (selección explícita, todo o nada). */
export const DLP_GROUP_MOVE_MAXIMUM = 100;

export interface DlpPolicyStore {
  groups(tenantId: string): Promise<readonly DlpGroupRecord[]>;
  /** `false` si el nombre ya existe entre los activos o se alcanzó `DLP_GROUPS_MAXIMUM`. */
  createGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly name: string;
    readonly actor: string;
    readonly at: Date;
  }): Promise<boolean>;
  /** Renombra o archiva. Archivar exige el grupo sin equipos ni claves de enrolamiento vigentes. */
  editGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly name: string;
    readonly archive: boolean;
    readonly expectedRevision: number;
  }): Promise<boolean>;
  /** Mueve todos los equipos indicados o ninguno (revisión de asignación desactualizada). */
  moveMembers(input: {
    readonly tenantId: string;
    readonly groupId: string | null;
    readonly members: readonly { readonly id: string; readonly revision: number }[];
  }): Promise<boolean>;
  /** Política vigente del grupo: la propia o, si hereda, la base con la revisión que corresponde. */
  groupPolicy(tenantId: string, id: string): Promise<DlpPolicyRecord | undefined>;
  groupDetail(tenantId: string, id: string): Promise<DlpGroupDetail | undefined>;
  saveGroupDraft(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly document: unknown;
    readonly expectedDraftRevision: number;
  }): Promise<boolean>;
  groupHistory(tenantId: string, id: string): Promise<readonly DlpGroupPublicationRecord[]>;
  groupPublication(
    tenantId: string,
    id: string,
    generation: number,
  ): Promise<{ readonly document: unknown } | undefined>;
  /**
   * Publica `document` (o vuelve a heredar con `null`). Falla si cambió la revisión publicada,
   * el borrador o la membresía (`scope`) desde la vista previa.
   */
  publishGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly document: unknown;
    readonly expectedRevision: number;
    readonly expectedDraftRevision: number;
    readonly scope: string;
    readonly actor: string;
    readonly at: Date;
  }): Promise<boolean>;
  /** Lo que recibe el agente: política de su grupo (o la base) con su revisión de entrega. */
  effectivePolicy(tenantId: string, endpointId: string): Promise<DlpPolicyRecord | undefined>;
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
    /** Por defecto `console`. Una autorización `download` nunca lleva grupo: recibe la base. */
    source?: DlpEnrollmentSource;
  }): Promise<boolean>;
  /**
   * Autorización vigente por su hash, sin consumirla: una clave de un solo uso de la consola o una
   * clave de instalación con cupo. `remaining` es el cupo que le queda (1 en una de un solo uso).
   */
  pendingEnrollment(input: {
    tenantId: string;
    tokenHash: string;
    at: Date;
  }): Promise<
    { readonly id: string; readonly expiresAt: Date; readonly remaining: number } | undefined
  >;
  /** Crea una clave de instalación; `false` si ya hay `DLP_PROVISIONING_KEYS_MAXIMUM` vigentes. */
  issueProvisioningKey(input: {
    tenantId: string;
    id: string;
    tokenHash: string;
    target: string;
    maxEnrollments: number;
    expiresAt: Date;
    createdBy: string;
    now: Date;
  }): Promise<boolean>;
  /** Claves recientes (vigentes y las vencidas o revocadas de los últimos 7 días). */
  provisioningKeys(tenantId: string, now: Date): Promise<readonly DlpProvisioningKeyRecord[]>;
  revokeProvisioningKey(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
  /**
   * Una instalación que falló después de inscribir el equipo lo retira: queda revocado y, si usó
   * una clave de instalación, se devuelve su cupo. Solo dentro de las 2 h siguientes a inscribirse.
   */
  withdrawEndpoint(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
  /**
   * Inscribe un equipo nuevo con una clave de instalación: consume un cupo y crea el equipo (política
   * base, sin grupo) en una sola sentencia. `undefined` si la clave no existe, venció, se revocó o
   * agotó su cupo.
   */
  enrollWithProvisioningKey(input: {
    tenantId: string;
    tokenHash: string;
    endpointId: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    device?: DlpDeviceFacts;
    at: Date;
  }): Promise<DlpEndpointRecord | undefined>;
  enrollEndpoint(input: {
    tenantId: string;
    tokenHash: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    /** Datos del equipo (instaladores ≥ 1.4); `undefined` en instaladores anteriores. */
    device?: DlpDeviceFacts;
    at: Date;
  }): Promise<DlpEndpointRecord | undefined>;
  /**
   * Marca el primer contacto autenticado del equipo y, en la misma sentencia, encola el aviso
   * `endpoint-connected`. Devuelve `true` solo la primera vez (deduplicación en la base).
   */
  recordFirstContact(input: { tenantId: string; endpointId: string; at: Date }): Promise<boolean>;
  /** Reclama con lease avisos vencidos (pendientes o con lease caducado) para `owner`. */
  claimLifecycleNotices(input: {
    owner: string;
    at: Date;
    leaseMs: number;
    limit: number;
    /** Un aviso con estos intentos ya no se reclama (cierre ausente tras caídas repetidas). */
    maxAttempts: number;
  }): Promise<readonly DlpLifecycleNoticeClaim[]>;
  /** Cierra un intento; no hace nada si otro despachador tomó el aviso (fencing por intento). */
  finishLifecycleNotice(input: {
    tenantId: string;
    endpointId: string;
    kind: DlpLifecycleNoticeKind;
    owner: string;
    attempt: number;
    result: DlpLifecycleNoticeResult;
  }): Promise<boolean>;
  /** Pending or used enrollment by its id (the endpoint row id), for the connection wizard. */
  enrollment(input: { tenantId: string; id: string }): Promise<DlpEndpointRecord | undefined>;
  /** Deletes an enrollment token that has not been used yet. */
  cancelEnrollment(input: { tenantId: string; id: string; at: Date }): Promise<boolean>;
  endpointByToken(input: {
    tenantId: string;
    tokenHash: string;
    at: Date;
    /** `false`: autentica sin contar como latido (consulta de actualización). */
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
    /** Permiso temporal que el agente declara aplicado; solo se registra si es el vigente. */
    bypassId?: string;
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
  /**
   * Revoca la credencial. Con `uninstallCodeHash` deja además el código de desinstalación de un solo
   * uso (docs/33): sin él el desinstalador del equipo no quita RabbitDLP.
   */
  revokeEndpoint(input: {
    tenantId: string;
    id: string;
    at: Date;
    uninstallCodeHash?: string;
    uninstallCodeExpiresAt?: Date;
  }): Promise<boolean>;
  /** Emite un código nuevo para un equipo ya revocado (reemplaza al anterior y reinicia intentos). */
  issueUninstallCode?(input: {
    tenantId: string;
    id: string;
    codeHash: string;
    expiresAt: Date;
  }): Promise<boolean>;
  /**
   * El desinstalador presenta la credencial del equipo y el código. `ok` lo consume; `invalid`
   * cuenta un intento; `locked` tras `maxAttempts` fallos, código vencido o ya usado; `unknown` si la
   * credencial no es de un equipo revocado con código.
   */
  redeemUninstallCode?(input: {
    tenantId: string;
    tokenHash: string;
    codeHash: string;
    at: Date;
    maxAttempts: number;
  }): Promise<{ status: 'ok' | 'invalid' | 'locked' | 'unknown'; endpointId?: string; hostname?: string }>;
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
  endBypass(input: {
    tenantId: string;
    endpointId: string;
    bypassId: string;
    at: Date;
  }): Promise<boolean>;
}
