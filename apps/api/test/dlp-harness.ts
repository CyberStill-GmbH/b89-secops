/**
 * Arnés compartido por las pruebas DLP: store en memoria con las mismas reglas que
 * `PrismaDlpPolicyStore` y un runtime mínimo para `DlpPolicyController`.
 */

import { HttpException } from '@nestjs/common';
import { expect } from 'vitest';

import { InMemoryAuditStore } from '@b89/audit';

import type { IncomingRequest } from '../src/http/http-contracts.js';
import type {
  DlpBypassRecord,
  DlpEndpointRecord,
  DlpPolicyRecord,
  DlpPolicyStore,
  DlpScanSummary,
} from '../src/runtime/dlp-policy-store.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';
import { DlpPolicyController } from '../src/soc/dlp-policy.controller.js';

export const TENANT = 'tenant-b89';
const CSRF = 'csrf-token-for-session';

type Row = {
  -readonly [K in keyof DlpEndpointRecord]: DlpEndpointRecord[K];
} & { tokenHash: string };

/** Mismas reglas que `PrismaDlpPolicyStore`, sin PostgreSQL. */
export class MemoryDlpStore implements DlpPolicyStore {
  public row: DlpPolicyRecord | undefined;
  public readonly rows = new Map<string, Row>();

  public async policy() {
    return this.row;
  }

  public async putPolicy(
    tenantId: string,
    document: unknown,
    expectedRevision: number,
    updatedBy: string,
    updatedAt: Date,
  ) {
    if ((this.row?.revision ?? 0) !== expectedRevision) return false;
    this.row = { tenantId, document, revision: expectedRevision + 1, updatedAt, updatedBy };
    return true;
  }

  public async issueEnrollmentToken(input: {
    id: string;
    tenantId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
  }) {
    for (const [id, row] of this.rows) {
      if (!row.enrolledAt && row.enrollmentExpiresAt <= input.now) this.rows.delete(id);
    }
    this.rows.set(input.id, {
      id: input.id,
      tenantId: input.tenantId,
      tokenHash: input.tokenHash,
      hostname: null,
      agentId: null,
      enrolledAt: null,
      lastSeenAt: null,
      revokedAt: null,
      appliedRevision: 0,
      credentialVersion: 0,
      policyVersion: null,
      usbControlStatus: null,
      usbControlCode: null,
      usbControlCheckedAt: null,
      enrollmentExpiresAt: input.expiresAt,
    });
    return true;
  }

  public async enrollEndpoint(input: {
    tenantId: string;
    tokenHash: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    at: Date;
  }) {
    const row = [...this.rows.values()].find(
      (candidate) => candidate.tokenHash === input.tokenHash,
    );
    if (
      !row ||
      row.enrolledAt ||
      row.credentialVersion !== 0 ||
      row.enrollmentExpiresAt <= input.at
    )
      return undefined;
    Object.assign(row, {
      tokenHash: input.credentialHash,
      credentialVersion: 1,
      hostname: input.hostname,
      agentId: input.agentId,
      enrolledAt: input.at,
      lastSeenAt: input.at,
      enrollmentExpiresAt: input.at,
    });
    return { ...row };
  }

  public async enrollment(input: { tenantId: string; id: string }) {
    const row = this.rows.get(input.id);
    return row && row.tenantId === input.tenantId ? { ...row } : undefined;
  }

  public async cancelEnrollment(input: { tenantId: string; id: string }) {
    const row = this.rows.get(input.id);
    if (!row || row.tenantId !== input.tenantId || row.enrolledAt) return false;
    this.rows.delete(input.id);
    return true;
  }

  public async endpointByToken(input: {
    tenantId: string;
    tokenHash: string;
    at: Date;
    agentVersion?: string | undefined;
    agentPlatform?: string | undefined;
  }) {
    const row = [...this.rows.values()].find(
      (candidate) => candidate.tokenHash === input.tokenHash,
    );
    if (!row || !row.enrolledAt || row.credentialVersion !== 1 || row.revokedAt) return undefined;
    row.lastSeenAt = input.at;
    if (input.agentVersion !== undefined) {
      Object.assign(row, {
        agentVersion: input.agentVersion,
        agentPlatform: input.agentPlatform ?? null,
        agentVersionReportedAt: input.at,
      });
    }
    return { ...row };
  }

  public async acknowledgePolicy(input: {
    endpointId: string;
    tenantId: string;
    revision: number;
    policyVersion: string;
    usbControlStatus: string;
    usbControlCode: string | null;
    scanSummary?: DlpScanSummary;
    bypassId?: string;
    at: Date;
  }) {
    const row = this.rows.get(input.endpointId);
    if (!row || row.revokedAt) return false;
    Object.assign(row, {
      appliedRevision: input.revision,
      policyVersion: input.policyVersion,
      usbControlStatus: input.usbControlStatus,
      usbControlCode: input.usbControlCode,
      usbControlCheckedAt: input.at,
      lastSeenAt: input.at,
    });
    // Igual que el COALESCE de PostgreSQL: sin resumen nuevo se conserva el anterior.
    if (input.scanSummary !== undefined) {
      row.lastScan = JSON.parse(JSON.stringify(input.scanSummary));
      row.lastScanReportedAt = input.at;
    }
    if (input.bypassId && row.bypass?.id === input.bypassId && !row.bypass.acknowledgedAt) {
      row.bypass = { ...row.bypass, acknowledgedAt: input.at };
    }
    return true;
  }

  public async grantBypass(input: {
    tenantId: string;
    endpointId: string;
    bypass: Omit<DlpBypassRecord, 'endedAt' | 'acknowledgedAt'>;
  }) {
    const row = this.rows.get(input.endpointId);
    if (!row || row.tenantId !== input.tenantId || !row.enrolledAt || row.revokedAt) return false;
    row.bypass = {
      ...input.bypass,
      controls: [...input.bypass.controls],
      endedAt: null,
      acknowledgedAt: null,
    };
    return true;
  }

  public async endBypass(input: {
    tenantId: string;
    endpointId: string;
    bypassId: string;
    at: Date;
  }) {
    const row = this.rows.get(input.endpointId);
    const bypass = row?.bypass;
    if (
      !row ||
      row.tenantId !== input.tenantId ||
      !bypass ||
      bypass.id !== input.bypassId ||
      bypass.endedAt ||
      bypass.expiresAt.getTime() <= input.at.getTime()
    ) {
      return false;
    }
    row.bypass = { ...bypass, endedAt: input.at };
    return true;
  }

  public async endpoints() {
    return [...this.rows.values()].filter((row) => row.enrolledAt).map((row) => ({ ...row }));
  }

  public async revokeEndpoint(input: { id: string; at: Date }) {
    const row = this.rows.get(input.id);
    if (!row || !row.enrolledAt || row.revokedAt) return false;
    row.revokedAt = input.at;
    return true;
  }
}

export function harness(
  options: {
    capabilities?: readonly string[];
    sessionAgeMs?: number;
    roles?: readonly string[];
    packagesDirectory?: string;
  } = {},
) {
  let now = new Date('2026-11-22T15:00:00.000Z');
  const sessionCreatedAt = new Date(now.getTime() - (options.sessionAgeMs ?? 60_000));
  const store = new MemoryDlpStore();
  const audit = new InMemoryAuditStore();
  const auditActions: string[] = [];
  const append = audit.append.bind(audit);
  audit.append = (event) => {
    auditActions.push(event.action);
    return append(event);
  };
  const runtime = {
    tenantId: TENANT,
    dlpPolicyStore: store,
    audit,
    now: () => now,
    csrfTokenFor: () => CSRF,
    resolveActor: async () => ({
      ok: true,
      actor: {
        tenantId: TENANT,
        subjectId: 'user-admin',
        sessionId: 'session-1',
        roles: options.roles ?? ['b89.platform.admin'],
        capabilities: new Set(options.capabilities ?? ['dlp.read', 'dlp.configure']),
      },
      session: { id: 'session-1', createdAt: sessionCreatedAt },
    }),
  } as unknown as SecOpsRuntime;
  return {
    controller: new DlpPolicyController(
      runtime,
      options.packagesDirectory ?? '/nonexistent-b89-packages',
    ),
    store,
    auditActions,
    advance: (ms: number) => {
      now = new Date(now.getTime() + ms);
    },
  };
}

export const console = (): IncomingRequest => ({
  headers: { cookie: 'b89_session=session-1', 'x-csrf-token': CSRF },
  ip: '127.0.0.1',
});
export const agent = (token: string): IncomingRequest => ({
  headers: { authorization: `Bearer ${token}` },
  ip: '10.0.0.8',
});

export async function failure(action: () => Promise<unknown>): Promise<number> {
  try {
    await action();
  } catch (error) {
    expect(error).toBeInstanceOf(HttpException);
    return (error as HttpException).getStatus();
  }
  throw new Error('se esperaba un error');
}
