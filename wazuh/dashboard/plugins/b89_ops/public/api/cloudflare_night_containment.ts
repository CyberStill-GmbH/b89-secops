/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { NIGHT_ACTIVITY_ROUTE, NightActivity } from '../../common';
import { B89ApiError } from './client';
import type { B89ApiClient } from './client';

export type NightLeaseStatus =
  | 'claiming'
  | 'adding'
  | 'active'
  | 'unknown'
  | 'cleanup_pending'
  | 'removing'
  | 'removed'
  | 'failed';

export interface NightLease {
  readonly ip: string;
  readonly status: NightLeaseStatus;
  readonly revision: number;
  readonly alertRef: string;
  readonly startedAt: string;
  readonly expiresAt: string;
  readonly hardExpiresAt: string;
  readonly updatedAt: string;
  readonly canRelease: boolean;
}

export interface NightContainmentChecks {
  readonly ready: boolean;
  /** Código del primer control que falla (WAF, listas, categorías) o null. */
  readonly problem: string | null;
  readonly exclusionsByCategory: Readonly<Record<string, number>>;
  readonly listedNow: number;
}

export interface NightContainmentResponse {
  readonly correlationId: string;
  readonly enabled: boolean;
  readonly reason: string | null;
  readonly canManage: boolean;
  readonly checks: NightContainmentChecks | null;
  readonly leases: readonly NightLease[];
}

export async function getNightContainment(api: B89ApiClient): Promise<NightContainmentResponse> {
  return api.get<NightContainmentResponse>('/cloudflare/night-containment');
}

export async function releaseNightLease(
  api: B89ApiClient,
  lease: NightLease,
  justification: string,
): Promise<{ readonly correlationId: string; readonly releaseStatus: 'pending' }> {
  return api.post(`/cloudflare/night-containment/${encodeURIComponent(lease.ip)}/release`, {
    expectedRevision: lease.revision,
    justification: justification.trim(),
  });
}

/** Actividad de ataque (ruta del propio plugin, con la identidad de quien mira). */
export async function fetchNightActivity(
  basePath: string,
  fetchImpl: typeof fetch = (...args) => window.fetch(...args),
): Promise<NightActivity> {
  let response: Response;
  try {
    response = await fetchImpl(`${basePath}${NIGHT_ACTIVITY_ROUTE}`, {
      credentials: 'same-origin',
      headers: { accept: 'application/json', 'osd-xsrf': 'true' },
      cache: 'no-store',
    });
  } catch {
    throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
  }
  if (!response.ok) {
    throw new B89ApiError(
      response.status === 401 ? 'AUTH_REQUIRED' : 'DEPENDENCY_DEGRADED',
      response.status,
      null,
    );
  }
  return (await response.json()) as NightActivity;
}
