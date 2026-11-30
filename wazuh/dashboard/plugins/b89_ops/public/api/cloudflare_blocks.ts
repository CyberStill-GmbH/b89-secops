/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import type { B89ApiClient } from './client';

export type CloudflareBlockStatus = 'blocked' | 'active' | 'unblocking' | 'unblocked' | 'expired' | 'failed';

export interface CloudflareBlock {
  readonly id: string;
  readonly revision: number;
  readonly ip: string;
  readonly reason: string;
  readonly source: string | null;
  readonly firstSeenAt: string;
  readonly expiresAt: string | null;
  readonly status: CloudflareBlockStatus;
  readonly zoneName: string | null;
  readonly alertId: string | null;
  readonly canUnblock: boolean;
}

export interface CloudflareBlocksResponse {
  readonly correlationId: string;
  /** false when no console block list is configured; the panel is then hidden. */
  readonly configured?: boolean;
  readonly canManage: boolean;
  readonly revision: number | string;
  readonly items: readonly CloudflareBlock[];
}

export interface CloudflareUnblockResult {
  readonly correlationId: string;
  readonly blockStatus: 'unblocking' | 'unblocked' | 'failed';
  readonly unblockStatus: 'pending' | 'applied' | 'failed';
  readonly exclusionStatus: 'applied' | 'pending' | 'failed' | 'not_requested';
  readonly exclusionExpiresAt?: string | null;
}

export async function getCloudflareBlocks(api: B89ApiClient): Promise<CloudflareBlocksResponse> {
  return api.get<CloudflareBlocksResponse>('/cloudflare/blocks');
}

export async function unblockCloudflareIp(
  api: B89ApiClient,
  block: CloudflareBlock,
  justification: string,
  mode: 'once' | 'false_positive',
  exclusionHours?: 24 | 168,
): Promise<CloudflareUnblockResult> {
  return api.post<CloudflareUnblockResult>(
    `/cloudflare/blocks/${encodeURIComponent(block.id)}/unblock`,
    {
      expectedRevision: block.revision,
      justification: justification.trim(),
      mode,
      ...(mode === 'false_positive' && exclusionHours ? { exclusionHours } : {}),
    },
  );
}
