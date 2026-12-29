/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import type { B89ApiClient } from './client';
import { DLP_FINDINGS_ROUTE, emptyDlpFindings, normalizeDlpScope } from '../../common/dlp_findings';
import { DLP_INVESTIGATE_ROUTE, emptyDlpInvestigation } from '../../common/dlp_investigate';
import type { DlpInvestigateFilters, DlpInvestigation } from '../../common/dlp_investigate';
import { DLP_SECRETS_ROUTE, emptyDlpSecretInventory } from '../../common/dlp_secrets';
import type { DlpSecretInventory, DlpSecretsFilters } from '../../common/dlp_secrets';
import type { DlpFindings, DlpWindow } from '../../common/dlp_findings';

export interface DlpPolicy {
  readonly revision: number;
  readonly policyVersion: string;
  readonly enabledRuleIds: readonly string[];
  readonly fingerprintsSha256: readonly string[];
  readonly quarantineExactFingerprints: boolean;
  readonly usbControl: DlpUsbControlPolicy;
  /** RabbitDLP ≥ 1.4.3. APIs anteriores no lo envían: equivale a desactivado. */
  readonly egressControl?: DlpEgressControl;
  /** SHA-256 → nombre del documento protegido. APIs anteriores no lo envían. */
  readonly fingerprintNames?: Readonly<Record<string, string>>;
  /** Cifrado al salir. Servidores anteriores no lo envían: equivale a apagado. */
  readonly egressProtection?: DlpEgressProtection;
  /** EDM, shingling y OCR. APIs anteriores no lo envían: equivale a los tres apagados. */
  readonly detectionDepth?: {
    readonly edm: { readonly enabled: boolean };
    readonly shingling: { readonly enabled: boolean };
    readonly ocr: { readonly enabled: boolean };
  };
  /**
   * Huellas `text-v1:` (mismo texto en PDF y Word). Ausente en políticas anteriores.
   * La consola siempre la envía al guardar, aunque sea `[]`, para que el equipo reemplace su catálogo.
   */
  readonly fingerprintsTextV1?: readonly string[];
  /** `text-v1:…` → nombre del archivo registrado. */
  readonly fingerprintTextNames?: Readonly<Record<string, string>>;
  readonly updatedAt: string | null;
}

/** `clipboard`: copiar (Ctrl+C) credenciales o archivos con hallazgos. */
export type DlpEgressZone = 'clipboard' | 'cloud' | 'usb';
/**
 * Zonas de salida (docs/33): cuando un archivo con hallazgo aparece en una memoria USB o en una
 * carpeta sincronizada con la nube (OneDrive, Dropbox, Google Drive, iCloud), el agente lo retiene
 * en cuarentena (`quarantine`) o solo alerta (`alert`). Actúa al llegar, no antes de copiar.
 */
export interface DlpEgressControl {
  readonly enabled: boolean;
  readonly zones: readonly DlpEgressZone[];
  readonly action: 'quarantine' | 'alert';
}

export const DISABLED_EGRESS_CONTROL: DlpEgressControl = {
  enabled: false,
  zones: ['cloud', 'usb'],
  action: 'quarantine',
};

/** Cifrado de archivos sensibles al salir por USB o por `egressRoots`. Solo Windows. */
export interface DlpEgressProtection {
  readonly mode: 'off' | 'egress';
  /** Clave pública `age1…`; la privada la guarda la empresa, fuera de B89. */
  readonly recipient: string | null;
  readonly egressRoots: readonly string[];
}

export interface DlpUsbControlGroup {
  readonly id: string;
  readonly name: string;
  /** Windows SID for local/AD identities, or Entra object ID for cloud identities. */
  readonly identities: readonly string[];
}

/**
 * `windows-local`: directiva local «Acceso a almacenamiento extraíble» de Windows; no necesita
 * Active Directory, SIDs ni licencia de Defender y aplica a todas las cuentas del equipo.
 * `defender`: Device Control de Microsoft Defender por SID (modo heredado; requiere MDE P1/P2).
 */
export type DlpUsbEngine = 'windows-local' | 'defender';
export type DlpUsbAccess = 'read-only' | 'block';

export interface DlpUsbControlPolicy {
  readonly enabled: boolean;
  /** Servidores anteriores no lo envían: equivale a `defender`. */
  readonly engine?: DlpUsbEngine;
  /** Solo `windows-local`. Servidores anteriores no lo envían: equivale a `block`. */
  readonly access?: DlpUsbAccess;
  readonly supportedPlanConfirmed: boolean;
  readonly allowedGroups: readonly DlpUsbControlGroup[];
}

export type DlpUsbControlStatus =
  | 'unknown'
  | 'disabled'
  | 'active'
  | 'pending'
  | 'unsupported'
  | 'conflict'
  | 'error'
  | 'not-applicable';

export type DlpEndpointStatus =
  'current' | 'offline' | 'updating' | 're-enrollment-required' | 'revoked';

/** Paquete RabbitDLP que el agente declaró en su última petición (manifest.json instalado). */
export interface DlpAgentVersion {
  readonly version: string;
  readonly platform: string | null;
  readonly reportedAt: string;
}

export interface DlpEndpoint {
  /** Grupo de política (docs/32); `null` = «Sin asignar». Ausente en APIs anteriores. */
  readonly groupId?: string | null;
  /** Revisión del traslado (control optimista al moverlo de grupo). */
  readonly assignmentRevision?: number;
  /** Recibe la política base (sin grupo, o su grupo la hereda). */
  readonly inheritsBase?: boolean;
  /** Revisión que le corresponde ahora; `currentRevision` menor = pendiente de aplicar. */
  readonly desiredRevision?: number;
  readonly id: string;
  readonly hostname: string;
  readonly agentId: string | null;
  readonly status: DlpEndpointStatus;
  readonly enrolledAt?: string | null;
  readonly lastSeenAt: string | null;
  readonly currentRevision: number | null;
  readonly currentPolicyVersion: string | null;
  readonly usbControlStatus?: DlpUsbControlStatus;
  readonly usbControlCode?: string | null;
  readonly usbControlCheckedAt?: string | null;
  /** Cifrado al salir según el agente; null u omitido si nunca lo informó. */
  readonly egressProtection?: {
    readonly status: string;
    readonly code: string | null;
    readonly checkedAt: string | null;
  } | null;
  readonly revokedAt?: string | null;
  /** null u omitido: el agente aún no informó su versión (agentes anteriores a 1.2.0). */
  readonly agent?: DlpAgentVersion | null;
  /** Permiso temporal vigente o el último concedido (null u omitido si nunca hubo). */
  readonly bypass?: DlpBypass | null;
  /** Alias visible que se dio al instalar (docs/33); el hostname real sigue en `hostname`. */
  readonly displayName?: string | null;
  /** Datos que declaró el instalador; `null` en equipos inscritos antes de RabbitDLP 1.4. */
  readonly device?: DlpDeviceFacts | null;
  readonly enrollmentSource?: 'console' | 'download';
  /** Primer contacto autenticado con la credencial del equipo. */
  readonly firstContactAt?: string | null;
  /** Aviso de Teams «equipo conectado» (no es una alerta del SOC). */
  readonly connectionNotice?: DlpConnectionNotice | null;
}

export interface DlpDeviceFacts {
  readonly osFamily: 'windows' | 'macos' | 'linux' | 'unknown' | null;
  readonly osVersion: string | null;
  readonly architecture: 'x64' | 'arm64' | 'x86' | 'unknown' | null;
  readonly chassisType: 'desktop' | 'laptop' | 'tablet' | 'server' | 'virtual' | 'unknown' | null;
}

export interface DlpConnectionNotice {
  readonly state: 'pending' | 'sent' | 'failed';
  readonly attempts: number;
  readonly sentAt: string | null;
  readonly lastError: string | null;
}

/** Destinos de la descarga de un clic: `windows`, `macos` y `linux` son el instalador único x64 + ARM64. */
export type DlpProvisioningTarget =
  | 'windows'
  | 'macos'
  | 'linux'
  | 'windows-x64'
  | 'windows-arm64'
  | 'macos-x64'
  | 'macos-arm64'
  | 'linux-x64'
  | 'linux-arm64';

/** Respuesta de `delivery: 'link'`: el navegador descarga `downloadPath` en streaming. */
export interface DlpProvisionedDownload {
  readonly provisioningId: string;
  readonly expiresAt: string;
  /** Cuántos equipos puede inscribir este instalador. */
  readonly maxEnrollments: number;
  readonly filename: string;
  readonly sha256: string;
  readonly size: number;
  /** Ruta relativa a la API, de un solo uso y válida 2 minutos. */
  readonly downloadPath: string;
}

/**
 * Instalador con autorización de un solo uso (vence en `ttlHours`, 1–24) y política base.
 * Exige `dlp.configure` y un inicio de sesión reciente. Devuelve un enlace de descarga: abrirlo
 * con `startBrowserDownload` hace que el gestor de descargas del navegador empiece al instante.
 */
export async function downloadDlpProvisionedInstaller(
  api: B89ApiClient,
  target: DlpProvisioningTarget,
  ttlHours: number,
  maxEnrollments: number,
): Promise<DlpProvisionedDownload> {
  const result = await api.post<DlpProvisionedDownload>(`/dlp/installers/${target}/provisioned`, {
    ttlHours,
    maxEnrollments,
    delivery: 'link',
  });
  if (!/^\/dlp\/installers\/downloads\/[0-9a-f]{64}$/u.test(result.downloadPath)) {
    throw new Error('DLP_DOWNLOAD_LINK_INVALID');
  }
  return result;
}

/**
 * Descarga nativa: un enlace del mismo origen (lleva la cookie de sesión) con `download`. El
 * navegador muestra la descarga en curso de inmediato y la recibe en streaming, sin cargar el
 * instalador en la memoria de la página.
 */
export function startBrowserDownload(api: B89ApiClient, path: string, filename?: string): void {
  const link = document.createElement('a');
  link.href = `${api.apiPrefix}${path}`;
  if (filename) link.download = filename;
  link.rel = 'noopener';
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
}

/** Controles que un permiso temporal puede suspender en un equipo. */
export type DlpBypassControl = 'usb' | 'quarantine';

/**
 * Permiso temporal (bypass) de un equipo, tal como lo devuelve `GET /api/dlp/endpoints`.
 * `applied` es el acuse del agente: un agente anterior a esta función nunca lo envía.
 */
export interface DlpBypass {
  readonly id: string;
  readonly controls: readonly DlpBypassControl[];
  readonly reason: string;
  readonly grantedBy: string;
  readonly grantedAt: string;
  readonly expiresAt: string;
  readonly endedAt: string | null;
  readonly state: 'active' | 'expired' | 'ended';
  readonly applied: boolean;
  readonly acknowledgedAt: string | null;
  readonly remainingSeconds: number;
}

export interface DlpBypassGrant {
  readonly controls: readonly DlpBypassControl[];
  readonly durationMinutes: number;
  readonly reason: string;
}

export interface DlpEndpointsResponse {
  readonly policyRevision?: number;
  readonly onlineWindowSeconds?: number;
  readonly items: readonly DlpEndpoint[];
}

export interface DlpEnrollmentToken {
  /** Id de la fila: es también el id que tendrá el equipo al conectarse. */
  readonly id: string;
  readonly token: string;
  readonly expiresAt: string;
}

export interface DlpEnrollmentStatus {
  readonly id: string;
  readonly state: 'waiting' | 'connected' | 'expired' | 'revoked';
  readonly expiresAt: string;
  readonly endpoint: {
    readonly id: string;
    readonly hostname: string;
    readonly enrolledAt: string;
    readonly lastSeenAt: string | null;
  } | null;
}

/** Sin `groupId`: la política base. Con él: la vigente del grupo (`GET /dlp/groups/:id/policy`). */
export async function getDlpPolicy(api: B89ApiClient, groupId?: string): Promise<DlpPolicy> {
  return api.get<DlpPolicy>(
    groupId ? `/dlp/groups/${encodeURIComponent(groupId)}/policy` : '/dlp/policy',
  );
}

export async function saveDlpPolicy(
  api: B89ApiClient,
  input: {
    readonly expectedRevision: number;
    readonly policyVersion: string;
    readonly enabledRuleIds: readonly string[];
    readonly fingerprintsSha256: readonly string[];
    readonly quarantineExactFingerprints: boolean;
    readonly usbControl: DlpUsbControlPolicy;
    readonly egressControl?: DlpEgressControl;
    readonly fingerprintNames?: Readonly<Record<string, string>>;
    /** Sin él la API conserva el cifrado publicado (consolas anteriores no lo envían). */
    readonly egressProtection?: DlpEgressProtection;
    readonly detectionDepth?: DlpPolicy['detectionDepth'];
    readonly fingerprintsTextV1?: readonly string[];
    readonly fingerprintTextNames?: Readonly<Record<string, string>>;
  },
): Promise<DlpPolicy> {
  return api.put<DlpPolicy>('/dlp/policy', input);
}

export type DlpTextFingerprintResult =
  | { readonly status: 'fingerprinted'; readonly fingerprint: string }
  | { readonly status: 'failed'; readonly code: string };

/** El servidor calcula la huella con `rabbitdlp-protect fingerprint`. El archivo no se guarda. */
export async function registerDlpTextFingerprint(
  api: B89ApiClient,
  bytes: Uint8Array,
): Promise<DlpTextFingerprintResult> {
  return api.postOctet<DlpTextFingerprintResult>('/dlp/policy/text-fingerprint', bytes);
}

export async function getDlpEndpoints(api: B89ApiClient): Promise<DlpEndpointsResponse> {
  return api.get<DlpEndpointsResponse>('/dlp/endpoints');
}

/** `groupId`: grupo de política del equipo al conectarse; sin él queda «Sin asignar». */
export async function createDlpEnrollmentToken(
  api: B89ApiClient,
  groupId?: string | null,
): Promise<DlpEnrollmentToken> {
  return api.post<DlpEnrollmentToken>('/dlp/enrollment-tokens', groupId ? { groupId } : {});
}

export async function getDlpEnrollmentStatus(
  api: B89ApiClient,
  id: string,
): Promise<DlpEnrollmentStatus> {
  return api.get<DlpEnrollmentStatus>(`/dlp/enrollment-tokens/${encodeURIComponent(id)}`);
}

export async function cancelDlpEnrollmentToken(api: B89ApiClient, id: string): Promise<void> {
  await api.post(`/dlp/enrollment-tokens/${encodeURIComponent(id)}/cancel`, {});
}

/**
 * `confirmHostname` es el nombre que la persona escribió en la confirmación; la API lo compara con
 * el del equipo y rechaza la revocación si no coincide (p. ej., la fila cambió mientras escribía).
 */
/**
 * Código de desinstalación (docs/33): lo emite la API al revocar y se muestra una sola vez. Sin él
 * RabbitDLP no se puede quitar del equipo. APIs anteriores no lo envían.
 */
export interface DlpUninstallCode {
  readonly uninstallCode: string;
  readonly uninstallCodeExpiresAt: string;
}

export async function revokeDlpEndpoint(
  api: B89ApiClient,
  id: string,
  confirmHostname: string,
): Promise<DlpUninstallCode | null> {
  const answer = await api.post<Partial<DlpUninstallCode>>(
    `/dlp/endpoints/${encodeURIComponent(id)}/revoke`,
    {
      confirmHostname,
    },
  );
  return answer?.uninstallCode && answer.uninstallCodeExpiresAt
    ? { uninstallCode: answer.uninstallCode, uninstallCodeExpiresAt: answer.uninstallCodeExpiresAt }
    : null;
}

/** Código nuevo para un equipo ya revocado: el anterior deja de valer. */
export async function reissueDlpUninstallCode(
  api: B89ApiClient,
  id: string,
): Promise<DlpUninstallCode> {
  return api.post<DlpUninstallCode>(`/dlp/endpoints/${encodeURIComponent(id)}/uninstall-code`, {});
}

/**
 * Concede (o reemplaza) el permiso temporal de un equipo. Exige `dlp.configure` e inicio de sesión
 * reciente; `confirmHostname` protege de una fila vieja (la API compara el nombre registrado).
 */
export async function grantDlpBypass(
  api: B89ApiClient,
  id: string,
  confirmHostname: string,
  grant: DlpBypassGrant,
): Promise<{ readonly bypass: DlpBypass }> {
  return api.post<{ readonly bypass: DlpBypass }>(
    `/dlp/endpoints/${encodeURIComponent(id)}/bypass`,
    {
      controls: [...grant.controls],
      durationMinutes: grant.durationMinutes,
      reason: grant.reason,
      confirmHostname,
    },
  );
}

/** Termina antes de tiempo el permiso temporal `bypassId` del equipo. */
export async function endDlpBypass(api: B89ApiClient, id: string, bypassId: string): Promise<void> {
  await api.post(`/dlp/endpoints/${encodeURIComponent(id)}/bypass/end`, { bypassId });
}

/**
 * Hallazgos de Ferrispector en el SIEM (ruta del servidor del plugin, identidad de quien mira).
 * Nunca lanza: un fallo de red se devuelve como `readable: 'error'`.
 */
export async function getDlpFindings(
  basePath: string,
  window: DlpWindow,
  fetchImpl: typeof fetch = (...args) => window_fetch(...args),
  enrolledEndpoints: readonly DlpEndpoint[] = [],
): Promise<DlpFindings> {
  try {
    const params = new URLSearchParams({ window });
    // Preserve FIM history for revoked enrollments during the selected lookback window.
    const scope = normalizeDlpScope(
      enrolledEndpoints
        .filter((endpoint) => !endpoint.agentId)
        .map((endpoint) => endpoint.hostname),
      enrolledEndpoints.map((endpoint) => endpoint.agentId).filter(Boolean),
    );
    if (scope.hosts.length) params.set('hosts', scope.hosts.join(','));
    if (scope.agentIds.length) params.set('agents', scope.agentIds.join(','));
    const response = await fetchImpl(`${basePath}${DLP_FINDINGS_ROUTE}?${params.toString()}`, {
      credentials: 'same-origin',
      headers: { accept: 'application/json' },
      cache: 'no-store',
    });
    if (!response.ok || !(response.headers.get('content-type') ?? '').includes('json')) {
      return emptyDlpFindings(window, 'error');
    }
    return (await response.json()) as DlpFindings;
  } catch {
    return emptyDlpFindings(window, 'error');
  }
}

/** «Investigar»: hallazgos con filtros; nunca lanza (`readable` dice si se pudo leer). */
export async function getDlpInvestigation(
  basePath: string,
  filters: DlpInvestigateFilters,
  fetchImpl: typeof fetch = (...args) => window_fetch(...args),
): Promise<DlpInvestigation> {
  const params = new URLSearchParams({ window: filters.window, page: String(filters.page) });
  for (const key of ['host', 'detector', 'file', 'extension', 'sha256', 'directory'] as const) {
    const value = filters[key];
    if (value) params.set(key, value);
  }
  try {
    const response = await fetchImpl(`${basePath}${DLP_INVESTIGATE_ROUTE}?${params.toString()}`, {
      credentials: 'same-origin',
      headers: { accept: 'application/json' },
      cache: 'no-store',
    });
    if (!response.ok || !(response.headers.get('content-type') ?? '').includes('json')) {
      return emptyDlpInvestigation(filters, 'error');
    }
    return (await response.json()) as DlpInvestigation;
  } catch {
    return emptyDlpInvestigation(filters, 'error');
  }
}

function window_fetch(...args: Parameters<typeof fetch>): ReturnType<typeof fetch> {
  return globalThis.fetch(...args);
}

// ------------------------------------------------------------- grupos de política (docs/32)

export interface DlpGroup {
  readonly id: string;
  readonly name: string;
  /** Sin publicación propia: sus equipos reciben la política base. */
  readonly inherited: boolean;
  readonly metadataRevision: number;
  /** Qué incluye su política propia; `null` si hereda (ver `DlpGroupList.base`). */
  readonly policy?: DlpPolicyMap | null;
}

/** Qué incluye una política, sin huellas ni SIDs: lo que muestra el mapa de grupos. */
export interface DlpPolicyMap {
  readonly policyVersion: string;
  readonly enabledRuleIds: readonly string[];
  readonly fingerprintCount: number;
  /** Documentos registrados por contenido (`text-v1`). Ausente en APIs anteriores: cero. */
  readonly textFingerprintCount?: number;
  readonly quarantineExactFingerprints: boolean;
  readonly usbControl: Pick<DlpUsbControlPolicy, 'enabled' | 'engine' | 'access'>;
}

export interface DlpGroupList {
  readonly items: readonly DlpGroup[];
  /** Política base. APIs anteriores no la envían: la consola usa la base que ya cargó. */
  readonly base?: DlpPolicyMap;
}

export type DlpPolicyDocument = Pick<
  DlpPolicy,
  | 'policyVersion'
  | 'enabledRuleIds'
  | 'fingerprintsSha256'
  | 'quarantineExactFingerprints'
  | 'usbControl'
  | 'egressControl'
  | 'fingerprintNames'
  | 'egressProtection'
  | 'detectionDepth'
  | 'fingerprintsTextV1'
  | 'fingerprintTextNames'
>;

export interface DlpGroupPublication {
  readonly generation: number;
  readonly publishedAt: string;
  readonly publishedBy: string;
  readonly inherited: boolean;
}

export interface DlpGroupPolicy extends DlpPolicy {
  readonly group: { readonly id: string; readonly name: string };
  readonly inherited: boolean;
  /** Huella de la membresía: publicar exige la misma que vio la vista previa. */
  readonly scope: string;
  readonly draft: DlpPolicyDocument | null;
  readonly draftRevision: number;
  readonly history: readonly DlpGroupPublication[];
  readonly canManage: boolean;
  readonly endpointCount: number;
}

export interface DlpGroupPreview {
  readonly scope: string;
  readonly stale: boolean;
  readonly impact: {
    readonly enrolledEndpoints: number;
    readonly online: number;
    readonly offline: number;
  };
}

const groupPath = (id: string) => `/dlp/groups/${encodeURIComponent(id)}`;

export async function listDlpGroups(api: B89ApiClient): Promise<DlpGroupList> {
  const { items, base } = await api.get<DlpGroupList>('/dlp/groups');
  return { items, base };
}

/** Crea el grupo; con `policy` lo publica en el acto (sin ella nace heredando la base). */
export async function createDlpGroup(
  api: B89ApiClient,
  name: string,
  policy: DlpPolicyDocument | null = null,
): Promise<{ id: string; name: string; inherited: boolean }> {
  return api.post('/dlp/groups', policy ? { name, policy } : { name });
}

/** Renombra (`archive: false`) o archiva un grupo vacío. */
export async function editDlpGroup(
  api: B89ApiClient,
  group: DlpGroup,
  change: { readonly name: string; readonly archive: boolean },
): Promise<void> {
  await api.put(groupPath(group.id), { ...change, expectedRevision: group.metadataRevision });
}

/** Traslado todo o nada; `groupId: null` devuelve los equipos a «Sin asignar». */
export async function moveDlpEndpoints(
  api: B89ApiClient,
  groupId: string | null,
  endpoints: readonly DlpEndpoint[],
): Promise<void> {
  await api.post('/dlp/groups/move', {
    groupId,
    members: endpoints.map((endpoint) => ({
      id: endpoint.id,
      expectedRevision: endpoint.assignmentRevision ?? 0,
    })),
  });
}

export async function getDlpGroupPolicy(api: B89ApiClient, id: string): Promise<DlpGroupPolicy> {
  return api.get<DlpGroupPolicy>(`${groupPath(id)}/policy`);
}

export async function previewDlpGroupPolicy(
  api: B89ApiClient,
  id: string,
  document: DlpPolicyDocument & { readonly expectedRevision: number },
): Promise<DlpGroupPreview> {
  return api.post<DlpGroupPreview>(`${groupPath(id)}/policy/preview`, document);
}

export async function saveDlpGroupDraft(
  api: B89ApiClient,
  id: string,
  document: DlpPolicyDocument & { readonly draftRevision: number },
): Promise<{ draftRevision: number }> {
  return api.put(`${groupPath(id)}/draft`, document);
}

/** Publica `document`, o con `inherit` devuelve el grupo a la política base. */
export async function publishDlpGroupPolicy(
  api: B89ApiClient,
  policy: DlpGroupPolicy,
  scope: string,
  document: DlpPolicyDocument | { readonly inherit: true },
): Promise<DlpGroupPolicy> {
  return api.put<DlpGroupPolicy>(`${groupPath(policy.group.id)}/policy`, {
    ...document,
    expectedRevision: policy.revision,
    draftRevision: policy.draftRevision,
    scope,
  });
}

export async function getDlpGroupPublication(
  api: B89ApiClient,
  id: string,
  generation: number,
): Promise<(DlpPolicyDocument & { readonly inherited: false }) | { readonly inherited: true }> {
  return api.get(`${groupPath(id)}/publications/${generation}`);
}

// --------------------------------------------------------- claves de instalación (docs/33)

/** Clave de instalación emitida por una descarga: sirve para varios equipos hasta su cupo. */
export interface DlpProvisioningKey {
  readonly id: string;
  readonly target: string;
  readonly maxEnrollments: number;
  readonly enrollments: number;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly createdBy: string;
  readonly createdAt: string;
  readonly state: 'active' | 'exhausted' | 'expired' | 'revoked';
}

export async function listDlpProvisioningKeys(
  api: B89ApiClient,
): Promise<readonly DlpProvisioningKey[]> {
  return (await api.get<{ items: readonly DlpProvisioningKey[] }>('/dlp/provisioning-keys')).items;
}

export async function revokeDlpProvisioningKey(api: B89ApiClient, id: string): Promise<void> {
  await api.post(`/dlp/provisioning-keys/${encodeURIComponent(id)}/revoke`, {});
}

/** Instaladores aprovisionables del catálogo verificado (tamaño y disponibilidad por sistema). */
export interface DlpInstallerArtifact {
  readonly target: string;
  readonly os: 'windows' | 'macos' | 'linux';
  readonly architectures: readonly string[];
  readonly installer: 'exe' | 'pkg' | 'run';
  readonly size: number | null;
  readonly signed: boolean;
  readonly accepted: boolean;
}

export async function getDlpInstallerArtifacts(
  api: B89ApiClient,
): Promise<{ readonly version: string | null; readonly items: readonly DlpInstallerArtifact[] }> {
  const catalog = await api.get<{
    release: { productVersion: string } | null;
    provisioning?: readonly DlpInstallerArtifact[];
  }>('/dlp/packages');
  return { version: catalog.release?.productVersion ?? null, items: catalog.provisioning ?? [] };
}

/** Secretos distintos de un equipo (huella del agente, nunca el valor). Nunca lanza. */
export async function getDlpSecretInventory(
  basePath: string,
  filters: DlpSecretsFilters,
  fetchImpl: typeof fetch = (...args) => window_fetch(...args),
): Promise<DlpSecretInventory> {
  if (!filters.host) return emptyDlpSecretInventory(filters, 'ok');
  const params = new URLSearchParams({ window: filters.window, host: filters.host });
  try {
    const response = await fetchImpl(`${basePath}${DLP_SECRETS_ROUTE}?${params.toString()}`, {
      credentials: 'same-origin',
      headers: { accept: 'application/json' },
      cache: 'no-store',
    });
    if (!response.ok || !(response.headers.get('content-type') ?? '').includes('json')) {
      return emptyDlpSecretInventory(filters, 'error');
    }
    const body = (await response.json()) as DlpSecretInventory;
    // Un servidor anterior a la vista por archivo no envía `files`.
    return { ...body, files: body.files ?? [], fileTotal: body.fileTotal ?? 0 };
  } catch {
    return emptyDlpSecretInventory(filters, 'error');
  }
}
