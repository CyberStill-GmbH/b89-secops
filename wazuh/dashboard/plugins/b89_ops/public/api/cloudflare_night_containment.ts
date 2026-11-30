/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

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

export interface NightContainmentResponse {
  readonly correlationId: string;
  readonly enabled: boolean;
  readonly reason: string | null;
  readonly canManage: boolean;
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
