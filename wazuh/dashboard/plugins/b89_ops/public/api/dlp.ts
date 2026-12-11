/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import type { B89ApiClient } from './client';
import { DLP_FINDINGS_ROUTE, emptyDlpFindings, normalizeDlpScope } from '../../common/dlp_findings';
import type { DlpFindings, DlpWindow } from '../../common/dlp_findings';

export interface DlpPolicy {
  readonly revision: number;
  readonly policyVersion: string;
  readonly enabledRuleIds: readonly string[];
  readonly fingerprintsSha256: readonly string[];
  readonly quarantineExactFingerprints: boolean;
  readonly usbControl: DlpUsbControlPolicy;
  readonly updatedAt: string | null;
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
  | 'unknown' | 'disabled' | 'active' | 'pending' | 'unsupported' | 'conflict' | 'error' | 'not-applicable';

export type DlpEndpointStatus = 'current' | 'offline' | 'updating' | 're-enrollment-required' | 'revoked';

/** Paquete RabbitDLP que el agente declaró en su última petición (manifest.json instalado). */
export interface DlpAgentVersion {
  readonly version: string;
  readonly platform: string | null;
  readonly reportedAt: string;
}

export interface DlpEndpoint {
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
  readonly revokedAt?: string | null;
  /** null u omitido: el agente aún no informó su versión (agentes anteriores a 1.2.0). */
  readonly agent?: DlpAgentVersion | null;
  /** Permiso temporal vigente o el último concedido (null u omitido si nunca hubo). */
  readonly bypass?: DlpBypass | null;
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

export async function getDlpPolicy(api: B89ApiClient): Promise<DlpPolicy> {
  return api.get<DlpPolicy>('/dlp/policy');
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
  },
): Promise<DlpPolicy> {
  return api.put<DlpPolicy>('/dlp/policy', input);
}

export async function getDlpEndpoints(api: B89ApiClient): Promise<DlpEndpointsResponse> {
  return api.get<DlpEndpointsResponse>('/dlp/endpoints');
}

export async function createDlpEnrollmentToken(api: B89ApiClient): Promise<DlpEnrollmentToken> {
  return api.post<DlpEnrollmentToken>('/dlp/enrollment-tokens', {});
}

export async function getDlpEnrollmentStatus(api: B89ApiClient, id: string): Promise<DlpEnrollmentStatus> {
  return api.get<DlpEnrollmentStatus>(`/dlp/enrollment-tokens/${encodeURIComponent(id)}`);
}

export async function cancelDlpEnrollmentToken(api: B89ApiClient, id: string): Promise<void> {
  await api.post(`/dlp/enrollment-tokens/${encodeURIComponent(id)}/cancel`, {});
}

/**
 * `confirmHostname` es el nombre que la persona escribió en la confirmación; la API lo compara con
 * el del equipo y rechaza la revocación si no coincide (p. ej., la fila cambió mientras escribía).
 */
export async function revokeDlpEndpoint(
  api: B89ApiClient,
  id: string,
  confirmHostname: string,
): Promise<void> {
  await api.post(`/dlp/endpoints/${encodeURIComponent(id)}/revoke`, { confirmHostname });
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
  return api.post<{ readonly bypass: DlpBypass }>(`/dlp/endpoints/${encodeURIComponent(id)}/bypass`, {
    controls: [...grant.controls],
    durationMinutes: grant.durationMinutes,
    reason: grant.reason,
    confirmHostname,
  });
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
      enrolledEndpoints.filter((endpoint) => !endpoint.agentId).map((endpoint) => endpoint.hostname),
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

function window_fetch(...args: Parameters<typeof fetch>): ReturnType<typeof fetch> {
  return globalThis.fetch(...args);
}
