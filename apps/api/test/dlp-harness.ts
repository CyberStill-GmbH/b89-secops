/**
 * Arnés compartido por las pruebas DLP: store en memoria con las mismas reglas que
 * `PrismaDlpPolicyStore` y un runtime mínimo para `DlpPolicyController`.
 */

import { createHash } from 'node:crypto';

import { HttpException } from '@nestjs/common';
import { expect } from 'vitest';

import { InMemoryAuditStore } from '@b89/audit';

import type { IncomingRequest } from '../src/http/http-contracts.js';
import {
  DLP_GROUPS_MAXIMUM,
  type DlpBypassRecord,
  type DlpDeviceFacts,
  type DlpEndpointRecord,
  type DlpEnrollmentSource,
  type DlpLifecycleNoticeClaim,
  type DlpLifecycleNoticeResult,
  type DlpProvisioningKeyRecord,
  type DlpGroupPublicationRecord,
  type DlpPolicyRecord,
  type DlpPolicyStore,
  type DlpScanSummary,
} from '../src/runtime/dlp-policy-store.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';
import { DlpPolicyController } from '../src/soc/dlp-policy.controller.js';

export const TENANT = 'tenant-b89';
const CSRF = 'csrf-token-for-session';

type Row = {
  -readonly [K in keyof DlpEndpointRecord]: DlpEndpointRecord[K];
} & { tokenHash: string };

type GroupRow = {
  id: string;
  name: string;
  archived: boolean;
  metadataRevision: number;
  document: unknown;
  generation: number;
  draft: unknown;
  draftRevision: number;
  updatedAt: Date;
  updatedBy: string;
  publications: (DlpGroupPublicationRecord & { document: unknown })[];
};

type NoticeRow = {
  tenantId: string;
  endpointId: string;
  kind: 'endpoint-connected';
  state: 'pending' | 'sent' | 'failed';
  attempts: number;
  nextAttemptAt: Date;
  leaseOwner: string | null;
  leaseUntil: Date | null;
  sentAt: Date | null;
  lastError: string | null;
  createdAt: Date;
};

/** Mismas reglas que `PrismaDlpPolicyStore` (y la migración `dlp_groups`), sin PostgreSQL. */
export class MemoryDlpStore implements DlpPolicyStore {
  public row: DlpPolicyRecord | undefined;
  public readonly rows = new Map<string, Row>();
  /** `dlp_provisioning_keys` (con el hash, que la API nunca devuelve). */
  public readonly keys = new Map<string, DlpProvisioningKeyRecord & { tokenHash: string }>();
  /** `dlp_lifecycle_notices`: clave «endpointId:kind». */
  public readonly notices = new Map<string, NoticeRow>();
  public readonly groupRows = new Map<string, GroupRow>();
  /** Secuencia `dlp_generation`: numera publicaciones y traslados. */
  private sequence = 0;
  private baseGeneration = 0;

  private nextGeneration() {
    this.sequence += 1;
    return this.sequence;
  }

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
    this.baseGeneration = this.nextGeneration();
    return true;
  }

  private groupRevision(group: GroupRow) {
    return Math.max(group.generation, group.document === null ? this.baseGeneration : 0);
  }

  /** Igual que `dlp_group_scope`: md5 de «id:revisión» ordenados. */
  private scope(id: string) {
    const members = [...this.rows.values()]
      .filter((row) => row.groupId === id && !row.revokedAt)
      .map((row) => `${row.id}:${row.assignmentRevision ?? 0}`)
      .sort()
      .join(',');
    return createHash('md5').update(members).digest('hex');
  }

  private effective(row: Row): DlpPolicyRecord {
    const group = row.groupId ? this.groupRows.get(row.groupId) : undefined;
    const own = group && group.document !== null ? group : undefined;
    return {
      tenantId: row.tenantId,
      document: own ? own.document : (this.row?.document ?? null),
      revision: Math.max(
        row.assignmentRevision ?? 0,
        group?.generation ?? 0,
        own ? own.generation : this.baseGeneration,
      ),
      updatedAt: own ? own.updatedAt : (this.row?.updatedAt ?? new Date(0)),
      updatedBy: own ? own.updatedBy : (this.row?.updatedBy ?? ''),
    };
  }

  public async groups() {
    return [...this.groupRows.values()]
      .filter((group) => !group.archived)
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()))
      .map((group) => ({
        id: group.id,
        name: group.name,
        inherited: group.document === null,
        metadataRevision: group.metadataRevision,
        document: group.document,
      }));
  }

  private nameTaken(name: string, except?: string) {
    return [...this.groupRows.values()].some(
      (group) =>
        !group.archived && group.id !== except && group.name.toLowerCase() === name.toLowerCase(),
    );
  }

  public async createGroup(input: { id: string; name: string; actor: string; at: Date }) {
    const active = [...this.groupRows.values()].filter((group) => !group.archived).length;
    if (this.nameTaken(input.name) || active >= DLP_GROUPS_MAXIMUM) return false;
    this.groupRows.set(input.id, {
      id: input.id,
      name: input.name,
      archived: false,
      metadataRevision: 0,
      document: null,
      generation: 0,
      draft: null,
      draftRevision: 0,
      updatedAt: input.at,
      updatedBy: input.actor,
      publications: [],
    });
    return true;
  }

  public async editGroup(input: {
    id: string;
    name: string;
    archive: boolean;
    expectedRevision: number;
  }) {
    const group = this.groupRows.get(input.id);
    if (!group || group.archived || group.metadataRevision !== input.expectedRevision) return false;
    if (this.nameTaken(input.name, input.id)) return false;
    if (
      input.archive &&
      [...this.rows.values()].some(
        (row) =>
          row.groupId === input.id &&
          !row.revokedAt &&
          (row.enrolledAt || row.enrollmentExpiresAt > new Date()),
      )
    ) {
      return false;
    }
    Object.assign(group, {
      name: input.name,
      archived: input.archive,
      metadataRevision: group.metadataRevision + 1,
    });
    return true;
  }

  public async moveMembers(input: {
    groupId: string | null;
    members: readonly { id: string; revision: number }[];
  }) {
    if (input.groupId !== null) {
      const target = this.groupRows.get(input.groupId);
      if (!target || target.archived) return false;
    }
    const rows = input.members.map((member) => this.rows.get(member.id));
    const valid = rows.every(
      (row, index) =>
        row &&
        row.enrolledAt &&
        !row.revokedAt &&
        (row.assignmentRevision ?? 0) === input.members[index]?.revision,
    );
    if (!valid) return false;
    for (const row of rows as Row[]) {
      row.groupId = input.groupId;
      row.assignmentRevision = this.nextGeneration();
    }
    return true;
  }

  public async groupPolicy(_tenantId: string, id: string) {
    const group = this.groupRows.get(id);
    if (!group || group.archived) return undefined;
    return {
      tenantId: TENANT,
      document: group.document ?? this.row?.document ?? null,
      revision: this.groupRevision(group),
      updatedAt: group.updatedAt,
      updatedBy: group.updatedBy,
    };
  }

  public async groupDetail(_tenantId: string, id: string) {
    const group = this.groupRows.get(id);
    if (!group || group.archived) return undefined;
    return {
      name: group.name,
      inherited: group.document === null,
      draft: group.draft,
      draftRevision: group.draftRevision,
      scope: this.scope(id),
    };
  }

  public async saveGroupDraft(input: {
    id: string;
    document: unknown;
    expectedDraftRevision: number;
  }) {
    const group = this.groupRows.get(input.id);
    if (!group || group.archived || group.draftRevision !== input.expectedDraftRevision)
      return false;
    group.draft = JSON.parse(JSON.stringify(input.document));
    group.draftRevision += 1;
    return true;
  }

  public async groupHistory(_tenantId: string, id: string) {
    return [...(this.groupRows.get(id)?.publications ?? [])]
      .sort((a, b) => b.generation - a.generation)
      .map(({ document: _document, ...entry }) => entry);
  }

  public async groupPublication(_tenantId: string, id: string, generation: number) {
    const entry = this.groupRows
      .get(id)
      ?.publications.find((item) => item.generation === generation);
    return entry ? { document: entry.document } : undefined;
  }

  public async publishGroup(input: {
    id: string;
    document: unknown;
    expectedRevision: number;
    expectedDraftRevision: number;
    scope: string;
    actor: string;
    at: Date;
  }) {
    const group = this.groupRows.get(input.id);
    if (
      !group ||
      group.archived ||
      group.draftRevision !== input.expectedDraftRevision ||
      this.scope(input.id) !== input.scope ||
      this.groupRevision(group) !== input.expectedRevision
    ) {
      return false;
    }
    const document = input.document === null ? null : JSON.parse(JSON.stringify(input.document));
    Object.assign(group, {
      document,
      draft: null,
      draftRevision: group.draftRevision + 1,
      generation: this.nextGeneration(),
      updatedAt: input.at,
      updatedBy: input.actor,
    });
    group.publications.push({
      generation: group.generation,
      publishedAt: input.at,
      publishedBy: input.actor,
      inherited: document === null,
      document,
    });
    return true;
  }

  public async effectivePolicy(_tenantId: string, endpointId: string) {
    const row = this.rows.get(endpointId);
    return row ? this.effective(row) : undefined;
  }

  public async issueEnrollmentToken(input: {
    groupId?: string;
    id: string;
    tenantId: string;
    tokenHash: string;
    expiresAt: Date;
    now: Date;
    source?: DlpEnrollmentSource;
  }) {
    if (input.source === 'download' && input.groupId) return false;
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
      groupId: input.groupId ?? null,
      assignmentRevision: 0,
      enrollmentSource: input.source ?? 'console',
      firstContactAt: null,
    });
    return true;
  }

  public async pendingEnrollment(input: { tenantId: string; tokenHash: string; at: Date }) {
    const row = [...this.rows.values()].find(
      (candidate) =>
        candidate.tenantId === input.tenantId &&
        candidate.tokenHash === input.tokenHash &&
        !candidate.enrolledAt &&
        candidate.credentialVersion === 0 &&
        candidate.enrollmentExpiresAt > input.at,
    );
    if (row) return { id: row.id, expiresAt: row.enrollmentExpiresAt, remaining: 1 };
    const key = this.activeKey(input.tokenHash, input.at);
    return key
      ? { id: key.id, expiresAt: key.expiresAt, remaining: key.maxEnrollments - key.enrollments }
      : undefined;
  }

  private activeKey(tokenHash: string, at: Date) {
    return [...this.keys.values()].find(
      (key) =>
        key.tokenHash === tokenHash &&
        !key.revokedAt &&
        key.expiresAt > at &&
        key.enrollments < key.maxEnrollments,
    );
  }

  public async issueProvisioningKey(input: {
    tenantId: string;
    id: string;
    tokenHash: string;
    target: string;
    maxEnrollments: number;
    expiresAt: Date;
    createdBy: string;
    now: Date;
  }) {
    const active = [...this.keys.values()].filter(
      (key) => !key.revokedAt && key.expiresAt > input.now,
    );
    if (active.length >= 100) return false;
    this.keys.set(input.id, {
      id: input.id,
      tokenHash: input.tokenHash,
      target: input.target,
      maxEnrollments: input.maxEnrollments,
      enrollments: 0,
      expiresAt: input.expiresAt,
      revokedAt: null,
      createdBy: input.createdBy,
      createdAt: input.now,
    });
    return true;
  }

  public async provisioningKeys(_tenantId: string, now: Date) {
    const since = now.getTime() - 7 * 24 * 3_600_000;
    return [...this.keys.values()]
      .filter((key) => key.expiresAt.getTime() > since)
      .map(({ tokenHash: _hash, ...key }) => ({ ...key }));
  }

  public async revokeProvisioningKey(input: { tenantId: string; id: string; at: Date }) {
    const key = this.keys.get(input.id);
    if (!key || key.revokedAt) return false;
    this.keys.set(input.id, { ...key, revokedAt: input.at });
    return true;
  }

  public async withdrawEndpoint(input: { tenantId: string; id: string; at: Date }) {
    const row = this.rows.get(input.id);
    if (
      !row ||
      row.tenantId !== input.tenantId ||
      row.revokedAt ||
      !row.enrolledAt ||
      input.at.getTime() - row.enrolledAt.getTime() >= 2 * 3_600_000
    ) {
      return false;
    }
    row.revokedAt = input.at;
    const keyId = row.provisioningKeyId;
    const key = keyId ? this.keys.get(keyId) : undefined;
    if (key && key.enrollments > 0)
      this.keys.set(key.id, { ...key, enrollments: key.enrollments - 1 });
    return true;
  }

  public async enrollWithProvisioningKey(input: {
    tenantId: string;
    tokenHash: string;
    endpointId: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    device?: DlpDeviceFacts;
    at: Date;
  }) {
    const key = this.activeKey(input.tokenHash, input.at);
    if (!key) return undefined;
    this.keys.set(key.id, { ...key, enrollments: key.enrollments + 1 });
    const row: Row = {
      id: input.endpointId,
      tenantId: input.tenantId,
      tokenHash: input.credentialHash,
      hostname: input.hostname,
      agentId: input.agentId,
      enrolledAt: input.at,
      lastSeenAt: input.at,
      revokedAt: null,
      appliedRevision: 0,
      credentialVersion: 1,
      policyVersion: null,
      usbControlStatus: null,
      usbControlCode: null,
      usbControlCheckedAt: null,
      enrollmentExpiresAt: input.at,
      groupId: null,
      assignmentRevision: 0,
      enrollmentSource: 'download',
      firstContactAt: null,
      provisioningKeyId: key.id,
      displayName: input.device?.displayName ?? null,
      osFamily: input.device?.osFamily ?? null,
      osVersion: input.device?.osVersion ?? null,
      architecture: input.device?.architecture ?? null,
      chassisType: input.device?.chassisType ?? null,
    };
    this.rows.set(row.id, row);
    return { ...row };
  }

  public async recordFirstContact(input: { tenantId: string; endpointId: string; at: Date }) {
    const row = this.rows.get(input.endpointId);
    if (
      !row ||
      row.tenantId !== input.tenantId ||
      row.firstContactAt ||
      !row.enrolledAt ||
      row.revokedAt
    ) {
      return false;
    }
    row.firstContactAt = input.at;
    const key = `${row.id}:endpoint-connected`;
    if (this.notices.has(key)) return false;
    this.notices.set(key, {
      tenantId: row.tenantId,
      endpointId: row.id,
      kind: 'endpoint-connected',
      state: 'pending',
      attempts: 0,
      nextAttemptAt: input.at,
      leaseOwner: null,
      leaseUntil: null,
      sentAt: null,
      lastError: null,
      createdAt: input.at,
    });
    return true;
  }

  public async claimLifecycleNotices(input: {
    owner: string;
    at: Date;
    leaseMs: number;
    limit: number;
    maxAttempts: number;
  }) {
    const claims: DlpLifecycleNoticeClaim[] = [];
    const due = [...this.notices.values()]
      .filter(
        (notice) =>
          notice.state === 'pending' &&
          notice.nextAttemptAt <= input.at &&
          (!notice.leaseUntil || notice.leaseUntil <= input.at) &&
          notice.attempts < input.maxAttempts,
      )
      .sort((a, b) => a.nextAttemptAt.getTime() - b.nextAttemptAt.getTime())
      .slice(0, input.limit);
    for (const notice of due) {
      const row = this.rows.get(notice.endpointId);
      if (!row) continue;
      notice.attempts += 1;
      notice.leaseOwner = input.owner;
      notice.leaseUntil = new Date(input.at.getTime() + input.leaseMs);
      claims.push({
        tenantId: notice.tenantId,
        endpointId: notice.endpointId,
        kind: notice.kind,
        attempt: notice.attempts,
        createdAt: notice.createdAt,
        hostname: row.hostname,
        displayName: row.displayName ?? null,
        osFamily: row.osFamily ?? null,
        osVersion: row.osVersion ?? null,
        architecture: row.architecture ?? null,
        chassisType: row.chassisType ?? null,
        agentVersion: row.agentVersion ?? null,
        groupName: row.groupId ? (this.groupRows.get(row.groupId)?.name ?? null) : null,
        enrollmentSource: row.enrollmentSource ?? 'console',
        firstContactAt: row.firstContactAt ?? null,
      });
    }
    return claims;
  }

  public async finishLifecycleNotice(input: {
    tenantId: string;
    endpointId: string;
    kind: 'endpoint-connected';
    owner: string;
    attempt: number;
    result: DlpLifecycleNoticeResult;
  }) {
    const notice = this.notices.get(`${input.endpointId}:${input.kind}`);
    if (
      !notice ||
      notice.tenantId !== input.tenantId ||
      notice.state !== 'pending' ||
      notice.leaseOwner !== input.owner ||
      notice.attempts !== input.attempt
    ) {
      return false;
    }
    const result = input.result;
    notice.state = result.state === 'retry' ? 'pending' : result.state;
    notice.sentAt = result.state === 'sent' ? result.at : null;
    if (result.state === 'retry') notice.nextAttemptAt = result.nextAttemptAt;
    notice.lastError = result.state === 'sent' ? null : result.error.slice(0, 64);
    notice.leaseOwner = null;
    notice.leaseUntil = null;
    return true;
  }

  public async enrollEndpoint(input: {
    tenantId: string;
    tokenHash: string;
    credentialHash: string;
    hostname: string;
    agentId: string;
    device?: DlpDeviceFacts;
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
      displayName: input.device?.displayName ?? null,
      osFamily: input.device?.osFamily ?? null,
      osVersion: input.device?.osVersion ?? null,
      architecture: input.device?.architecture ?? null,
      chassisType: input.device?.chassisType ?? null,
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
    recordHeartbeat?: boolean;
    agentVersion?: string | undefined;
    agentPlatform?: string | undefined;
  }) {
    const row = [...this.rows.values()].find(
      (candidate) => candidate.tokenHash === input.tokenHash,
    );
    if (!row || !row.enrolledAt || row.credentialVersion !== 1 || row.revokedAt) return undefined;
    if (input.recordHeartbeat !== false) row.lastSeenAt = input.at;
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
    if (!row || row.revokedAt || this.effective(row).revision !== input.revision) return false;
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

  public async recordEgressProtection(input: {
    endpointId: string;
    status: string;
    code: string | null;
    at: Date;
  }) {
    const row = this.rows.get(input.endpointId);
    if (!row || row.revokedAt) return;
    Object.assign(row, {
      egressProtectionStatus: input.status,
      egressProtectionCode: input.code,
      egressProtectionCheckedAt: input.at,
    });
  }

  public async endpoints() {
    return [...this.rows.values()]
      .filter((row) => row.enrolledAt)
      .map((row) => {
        const group = row.groupId ? this.groupRows.get(row.groupId) : undefined;
        const notice = this.notices.get(`${row.id}:endpoint-connected`);
        return {
          ...row,
          inheritsBase: !group || group.document === null,
          desiredRevision: this.effective(row).revision,
          connectionNotice: notice
            ? {
                state: notice.state,
                attempts: notice.attempts,
                sentAt: notice.sentAt,
                lastError: notice.lastError,
              }
            : null,
        };
      });
  }

  public readonly uninstallCodes = new Map<
    string,
    { hash: string; expiresAt: Date; usedAt: Date | null; attempts: number }
  >();

  public async revokeEndpoint(input: {
    id: string;
    at: Date;
    uninstallCodeHash?: string;
    uninstallCodeExpiresAt?: Date;
  }) {
    const row = this.rows.get(input.id);
    if (!row || !row.enrolledAt || row.revokedAt) return false;
    row.revokedAt = input.at;
    if (input.uninstallCodeHash && input.uninstallCodeExpiresAt) {
      this.uninstallCodes.set(input.id, {
        hash: input.uninstallCodeHash,
        expiresAt: input.uninstallCodeExpiresAt,
        usedAt: null,
        attempts: 0,
      });
    }
    return true;
  }

  public async issueUninstallCode(input: {
    tenantId: string;
    id: string;
    codeHash: string;
    expiresAt: Date;
  }) {
    const row = this.rows.get(input.id);
    if (!row || row.tenantId !== input.tenantId || !row.enrolledAt || !row.revokedAt) return false;
    this.uninstallCodes.set(input.id, {
      hash: input.codeHash,
      expiresAt: input.expiresAt,
      usedAt: null,
      attempts: 0,
    });
    return true;
  }

  public async redeemUninstallCode(input: {
    tenantId: string;
    tokenHash: string;
    codeHash: string;
    at: Date;
    maxAttempts: number;
  }): Promise<{
    status: 'ok' | 'invalid' | 'locked' | 'unknown';
    endpointId?: string;
    hostname?: string;
  }> {
    const row = [...this.rows.values()].find(
      (candidate) =>
        candidate.tokenHash === input.tokenHash && candidate.tenantId === input.tenantId,
    );
    const code = row && this.uninstallCodes.get(row.id);
    if (!row || !row.enrolledAt || !row.revokedAt || !code) return { status: 'unknown' };
    if (code.usedAt || code.expiresAt <= input.at || code.attempts >= input.maxAttempts)
      return { status: 'locked' };
    if (code.hash !== input.codeHash) {
      code.attempts += 1;
      return { status: 'invalid' };
    }
    code.usedAt = input.at;
    return { status: 'ok', endpointId: row.id, hostname: row.hostname };
  }
}

export function harness(
  options: {
    capabilities?: readonly string[];
    sessionAgeMs?: number;
    roles?: readonly string[];
    packagesDirectory?: string;
    textFingerprintCommand?: string;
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
  const lifecycleKicks = { count: 0 };
  const runtime = {
    tenantId: TENANT,
    environment: process.env,
    consoleBaseUrl: 'https://b89.example.test',
    kickDlpLifecycleNotices: () => {
      lifecycleKicks.count += 1;
    },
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
      options.textFingerprintCommand,
    ),
    store,
    audit,
    auditActions,
    lifecycleKicks,
    now: () => now,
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
