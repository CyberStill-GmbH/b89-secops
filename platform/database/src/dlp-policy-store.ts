import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

export interface DlpPolicyRow {
  readonly tenantId: string;
  readonly document: unknown;
  readonly revision: number;
  readonly updatedAt: Date;
  readonly updatedBy: string;
}

export interface DlpEndpointRow {
  readonly assignmentRevision?:number;
  readonly groupId?:string|null;
  readonly inheritsBase?:boolean;
  readonly desiredRevision?:number;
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
  /** Último resumen de escaneo normalizado por la API (contadores y horas, sin rutas). */
  readonly lastScan: unknown;
  readonly lastScanReportedAt: Date | null;
  /** Versión y plataforma que el agente declaró en su última petición (null si nunca lo hizo). */
  readonly agentVersion: string | null;
  readonly agentPlatform: string | null;
  readonly agentVersionReportedAt: Date | null;
  /** Cifrado al salir que informó el agente; null si nunca lo informó. */
  readonly egressProtectionStatus: string | null;
  readonly egressProtectionCode: string | null;
  readonly egressProtectionCheckedAt: Date | null;
  readonly enrollmentExpiresAt: Date;
}

/** PostgreSQL state for the active DLP policy and endpoint credentials. Tokens are stored hashed. */
export class PrismaDlpPolicyStore {
  private constructor(private readonly client: PrismaClient) {}

  public static connect(options: DatabaseConnectionOptions): PrismaDlpPolicyStore {
    return new PrismaDlpPolicyStore(createDatabaseClient(options));
  }

  public async ready(): Promise<void> {
    await this.client.$queryRaw`SELECT 1`;
    await this.client.$queryRaw`SELECT "tenant_id" FROM "dlp_policies" LIMIT 0`;
    await this.client.$queryRaw`SELECT revision FROM dlp_effective_policy LIMIT 0`;
    await this.client.$queryRaw`SELECT "token_hash" FROM "dlp_endpoints" LIMIT 0`;
  }

  public close(): Promise<void> {
    return this.client.$disconnect();
  }

  public groups(tenant: string) {
    return this.client.$queryRaw<{ id: string; name: string; inherited: boolean }[]>`
      SELECT id,name,metadata_revision AS "metadataRevision",document IS NULL AS inherited FROM dlp_groups WHERE NOT archived AND tenant_id=${tenant} ORDER BY lower(name)`;
  }

  public async createGroup(
    tenant: string,
    id: string,
    name: string,
    actor: string,
    options?: {
      source: string | null;
      expectedRevision: number;
      fallback: unknown;
      members: { id: string; revision: number }[];
    },
  ) {
    return this.client.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(174641,1)`;
      const members = options?.members ?? [];
      const payload = JSON.stringify(members);
      const matched = await tx.$queryRaw<{ id: string }[]>`SELECT e.id FROM dlp_endpoints e
        JOIN jsonb_to_recordset(${payload}::jsonb) m(id text,revision integer) ON e.id=m.id
        WHERE e.tenant_id=${tenant} AND e.enrolled_at IS NOT NULL AND e.revoked_at IS NULL
        AND m.revision=e.assignment_revision ORDER BY e.id FOR UPDATE OF e`;
      if (matched.length !== members.length) return false;
      let snapshot: unknown = null;
      if (options?.source) {
        const rows =
          options.source === 'base'
            ? await tx.$queryRaw<
                { document: unknown; revision: number }[]
              >`SELECT document,revision FROM dlp_policies WHERE tenant_id=${tenant}`
            : await tx.$queryRaw<
                { document: unknown; revision: number }[]
              >`SELECT coalesce(g.document,p.document) AS document,
            greatest(g.generation,CASE WHEN g.document IS NULL THEN coalesce(p.generation,0) ELSE 0 END) AS revision
            FROM dlp_groups g LEFT JOIN dlp_policies p ON g.tenant_id=p.tenant_id
            WHERE NOT g.archived AND g.tenant_id=${tenant} AND g.id=${options.source}`;
        if (
          (!rows.length && options.source !== 'base') ||
          (rows[0]?.revision ?? 0) !== options.expectedRevision
        )
          return false;
        snapshot = rows[0]?.document ?? options.fallback;
      }
      const count = await tx.$executeRaw`INSERT INTO dlp_groups(tenant_id,id,name,updated_by)
        VALUES (${tenant},${id},${name},${actor}) ON CONFLICT DO NOTHING`;
      if (!count) return false;
      if (snapshot)
        await tx.$executeRaw`UPDATE dlp_groups SET document=${JSON.stringify(snapshot)}::jsonb,
        generation=nextval('dlp_generation') WHERE tenant_id=${tenant} AND id=${id}`;
      if (members.length)
        await tx.$executeRaw`UPDATE dlp_endpoints SET group_id=${id},assignment_revision=nextval('dlp_generation')
        WHERE tenant_id=${tenant} AND id IN (SELECT m.id FROM jsonb_to_recordset(${payload}::jsonb) m(id text))`;
      return true;
    });
  }

  public async publication(tenant: string, id: string, revision: number) {
    const rows = await this.client.$queryRaw<
      { document: unknown }[]
    >`SELECT document FROM dlp_group_publications
      WHERE tenant_id=${tenant} AND group_id=${id} AND generation=${revision}`;
    return rows[0];
  }
  public async editGroup(
    tenant: string,
    id: string,
    name: string,
    archive: boolean,
    expected: number,
  ) {
    return (
      (await this.client.$executeRaw`UPDATE dlp_groups g SET name=${name},archived=${archive},
      metadata_revision=metadata_revision+1 WHERE tenant_id=${tenant} AND id=${id} AND NOT archived
      AND metadata_revision=${expected} AND NOT EXISTS (SELECT 1 FROM dlp_groups other WHERE
      other.tenant_id=g.tenant_id AND other.id<>g.id AND NOT other.archived AND lower(other.name)=lower(${name}))
      AND (NOT ${archive} OR NOT EXISTS(SELECT 1 FROM dlp_endpoints e WHERE e.tenant_id=g.tenant_id
        AND e.group_id=g.id AND e.revoked_at IS NULL AND (e.enrolled_at IS NOT NULL OR e.enrollment_expires_at>now())))`) ===
      1
    );
  }

  public async moveMembers(
    tenant: string,
    group: string | null,
    members: { id: string; revision: number }[],
  ) {
    const payload = JSON.stringify(members);
    return this.client.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(174641,1)`;
      const targets = await tx.$queryRaw<{ id: string }[]>`SELECT e.id FROM dlp_endpoints e
        JOIN jsonb_to_recordset(${payload}::jsonb) AS m(id text,revision integer) ON e.id=m.id
        WHERE e.tenant_id=${tenant} AND e.assignment_revision=m.revision AND e.revoked_at IS NULL
        AND e.enrolled_at IS NOT NULL AND (${group}::text IS NULL OR EXISTS
        (SELECT 1 FROM dlp_groups WHERE NOT archived AND tenant_id=${tenant} AND id=${group}))
        ORDER BY e.id FOR UPDATE OF e`;
      if (targets.length !== members.length) return false;
      await tx.$executeRaw`UPDATE dlp_endpoints SET group_id=${group},assignment_revision=nextval('dlp_generation')
        WHERE tenant_id=${tenant} AND id IN (SELECT m.id FROM jsonb_to_recordset(${payload}::jsonb) AS m(id text))`;
      return true;
    });
  }

  public async moveEndpoint(tenant: string, id: string, groupId: string | null, expected: number) {
    return (
      (await this.client.$executeRaw`UPDATE dlp_endpoints SET group_id=${groupId},
      assignment_revision=nextval('dlp_generation') WHERE tenant_id=${tenant} AND id=${id}
      AND assignment_revision=${expected} AND revoked_at IS NULL
      AND (${groupId}::text IS NULL OR EXISTS (SELECT 1 FROM dlp_groups WHERE NOT archived AND tenant_id=${tenant} AND id=${groupId}))`) ===
      1
    );
  }

  public async groupPolicy(tenant: string, id: string) {
    const rows = await this.client.$queryRaw<DlpPolicyRow[]>`SELECT g.tenant_id AS "tenantId",
      coalesce(g.document,p.document) AS document, greatest(g.generation,CASE WHEN g.document IS NULL THEN coalesce(p.generation,0) ELSE 0 END) AS revision,
      g.updated_at AS "updatedAt", g.updated_by AS "updatedBy" FROM dlp_groups g
      LEFT JOIN dlp_policies p ON p.tenant_id=g.tenant_id WHERE NOT g.archived AND g.tenant_id=${tenant} AND g.id=${id}`;
    return rows[0];
  }

  public async groupDetail(tenant: string, id: string) {
    const rows = await this.client.$queryRaw<
      { draft: unknown; draftRevision: number; scope: string; inherited: boolean }[]
    >`
      SELECT draft,draft_revision AS "draftRevision",dlp_group_scope(tenant_id,id) AS scope,document IS NULL AS inherited
      FROM dlp_groups WHERE tenant_id=${tenant} AND id=${id}`;
    return rows[0];
  }
  public async saveGroupDraft(tenant: string, id: string, document: unknown, expected: number) {
    return (
      (await this.client
        .$executeRaw`UPDATE dlp_groups SET draft=${JSON.stringify(document)}::jsonb,draft_revision=draft_revision+1
      WHERE tenant_id=${tenant} AND id=${id} AND NOT archived AND draft_revision=${expected}`) === 1
    );
  }
  public groupHistory(tenant: string, id: string) {
    return this.client.$queryRaw<
      { generation: number; publishedAt: Date; publishedBy: string; inherited: boolean }[]
    >`
      SELECT generation,published_at AS "publishedAt",published_by AS "publishedBy",document IS NULL AS inherited
      FROM dlp_group_publications WHERE tenant_id=${tenant} AND group_id=${id} ORDER BY generation DESC LIMIT 50`;
  }
  public async publishGroup(
    tenant: string,
    id: string,
    document: unknown,
    expected: number,
    actor: string,
    scope: string,
    draftRevision: number,
  ) {
    return (
      (await this.client
        .$executeRaw`UPDATE dlp_groups g SET document=${document === null ? null : JSON.stringify(document)}::jsonb,
      draft=NULL,draft_revision=draft_revision+1,generation=nextval('dlp_generation'),updated_by=${actor},updated_at=now()
      WHERE tenant_id=${tenant} AND id=${id} AND NOT archived AND draft_revision=${draftRevision} AND dlp_group_scope(tenant_id,id)=${scope} AND greatest(g.generation,CASE WHEN document IS NULL THEN
      coalesce((SELECT generation FROM dlp_policies WHERE tenant_id=${tenant}),0) ELSE 0 END)=${expected}`) ===
      1
    );
  }

  public async desiredRevision(tenantId: string, endpointId: string) {
    const rows = await this.client.$queryRaw<{revision:number}[]>`
      SELECT revision FROM dlp_effective_policy WHERE tenant_id=${tenantId} AND id=${endpointId}`;
    return rows[0]?.revision;
  }

  public async effectivePolicy(tenant: string, id: string) {
    const rows = await this.client.$queryRaw<
      DlpPolicyRow[]
    >`SELECT document,revision,updated_at AS "updatedAt",
      tenant_id AS "tenantId" FROM dlp_effective_policy WHERE tenant_id=${tenant} AND id=${id}`;
    return rows[0];
  }

  public async policy(tenantId: string): Promise<DlpPolicyRow | undefined> {
    const rows = await this.client.$queryRaw<DlpPolicyRow[]>`
      SELECT "tenant_id" AS "tenantId", "document", "revision",
             "updated_at" AS "updatedAt", "updated_by" AS "updatedBy"
        FROM "dlp_policies" WHERE "tenant_id" = ${tenantId}`;
    return rows[0];
  }

  /** Compare-and-set: expected revision 0 creates the first policy; any stale update is rejected. */
  public async putPolicy(
    tenantId: string,
    document: unknown,
    expectedRevision: number,
    updatedBy: string,
    updatedAt: Date,
  ): Promise<boolean> {
    const encoded = JSON.stringify(document);
    const count =
      expectedRevision === 0
        ? await this.client.$executeRaw`
          INSERT INTO "dlp_policies" ("tenant_id", "document", "revision", "updated_at", "updated_by")
          VALUES (${tenantId}, ${encoded}::jsonb, 1, ${updatedAt}, ${updatedBy})
          ON CONFLICT ("tenant_id") DO NOTHING`
        : await this.client.$executeRaw`
          UPDATE "dlp_policies"
             SET "document" = ${encoded}::jsonb, "revision" = "revision" + 1,
                 "updated_at" = ${updatedAt}, "updated_by" = ${updatedBy}
           WHERE "tenant_id" = ${tenantId} AND "revision" = ${expectedRevision}::int`;
    return count === 1;
  }

  public async issueEnrollmentToken(input: {
    readonly groupId?: string;
    readonly id: string;
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly expiresAt: Date;
    readonly now: Date;
  }): Promise<boolean> {
    // Runtime DB role deliberately has no table-wide DELETE permission. The narrowly scoped
    // SECURITY DEFINER function removes only expired, unclaimed enrollment tokens for this tenant.
    await this.client.$queryRaw`
      SELECT public.dlp_cleanup_expired_enrollment_tokens(${input.tenantId})`;
    const inserted = await this.client.$queryRaw<{ id: string }[]>`
      INSERT INTO "dlp_endpoints" ("id", "tenant_id", "token_hash", "enrollment_expires_at", "group_id")
      SELECT ${input.id}, ${input.tenantId}, ${input.tokenHash}, ${input.expiresAt}, ${input.groupId ?? null}
       WHERE (${input.groupId ?? null}::text IS NULL OR EXISTS(SELECT 1 FROM dlp_groups WHERE NOT archived AND tenant_id=${input.tenantId} AND id=${input.groupId ?? null})) AND (SELECT COUNT(*) FROM "dlp_endpoints" WHERE "tenant_id" = ${input.tenantId}) < 5000
      RETURNING "id"`;
    return inserted.length === 1;
  }

  public async enrollEndpoint(input: {
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly credentialHash: string;
    readonly hostname: string;
    readonly agentId: string;
    readonly at: Date;
  }): Promise<DlpEndpointRow | undefined> {
    const rows = await this.client.$queryRaw<DlpEndpointRow[]>`
      UPDATE "dlp_endpoints"
         SET "token_hash" = ${input.credentialHash}, "credential_version" = 1,
             "hostname" = ${input.hostname}, "agent_id" = ${input.agentId},
             "enrolled_at" = ${input.at}, "last_seen_at" = ${input.at},
             "enrollment_expires_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
         AND "enrolled_at" IS NULL AND "credential_version" = 0 AND "enrollment_expires_at" > ${input.at}
      RETURNING "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
                 "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
                 "revoked_at" AS "revokedAt",
                 "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
                 "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
                 "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt",
                 "egress_protection_status" AS "egressProtectionStatus", "egress_protection_code" AS "egressProtectionCode",
                 "egress_protection_checked_at" AS "egressProtectionCheckedAt",
                 "enrollment_expires_at" AS "enrollmentExpiresAt"`;
    return rows[0];
  }

  public async enrollment(input: {
    readonly tenantId: string;
    readonly id: string;
  }): Promise<DlpEndpointRow | undefined> {
    const rows = await this.client.$queryRaw<DlpEndpointRow[]>`
      SELECT "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
             "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
             "revoked_at" AS "revokedAt",
             "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
             "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
             "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt",
                 "egress_protection_status" AS "egressProtectionStatus", "egress_protection_code" AS "egressProtectionCode",
                 "egress_protection_checked_at" AS "egressProtectionCheckedAt",
             "enrollment_expires_at" AS "enrollmentExpiresAt"
        FROM "dlp_endpoints" WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}`;
    return rows[0];
  }

  /** Only an unused token can be cancelled; an enrolled endpoint is revoked instead. */
  public async cancelEnrollment(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly at: Date;
  }): Promise<boolean> {
    const rows = await this.client.$queryRaw<{ cancelled: boolean }[]>`
      SELECT public.dlp_cancel_enrollment_token(${input.tenantId}, ${input.id}) AS cancelled`;
    return rows[0]?.cancelled ?? false;
  }

  public async endpointByToken(input: {
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly at: Date;
    readonly recordHeartbeat?: boolean;
    /** Ya validados por la API; si faltan se conserva el último valor conocido. */
    readonly agentVersion?: string | undefined;
    readonly agentPlatform?: string | undefined;
  }): Promise<DlpEndpointRow | undefined> {
    const version = input.agentVersion ?? null;
    const platform = version === null ? null : (input.agentPlatform ?? null);
    const rows = await this.client.$queryRaw<DlpEndpointRow[]>`
      UPDATE "dlp_endpoints" SET "last_seen_at" = CASE WHEN ${input.recordHeartbeat !== false} THEN ${input.at} ELSE "last_seen_at" END,
             "agent_version" = COALESCE(${version}::varchar, "agent_version"),
             "agent_platform" = CASE WHEN ${version}::varchar IS NULL THEN "agent_platform" ELSE ${platform}::varchar END,
             "agent_version_reported_at" = CASE WHEN ${version}::varchar IS NULL THEN "agent_version_reported_at" ELSE ${input.at} END
       WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
         AND "enrolled_at" IS NOT NULL AND "credential_version" = 1 AND "revoked_at" IS NULL
       RETURNING "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
                 "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
                 "revoked_at" AS "revokedAt",
                 "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
                 "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
                 "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt",
                 "egress_protection_status" AS "egressProtectionStatus", "egress_protection_code" AS "egressProtectionCode",
                 "egress_protection_checked_at" AS "egressProtectionCheckedAt",
                 "enrollment_expires_at" AS "enrollmentExpiresAt"`;
    return rows[0];
  }

  public async revokeEndpoint(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly at: Date;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints" SET "revoked_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}
         AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL`;
    return count === 1;
  }

  public async acknowledgePolicy(input: {
    readonly endpointId: string;
    readonly tenantId: string;
    readonly revision: number;
    readonly policyVersion: string;
    readonly usbControlStatus: string;
    readonly usbControlCode: string | null;
    /** Resumen ya validado; `undefined` conserva el último recibido (agentes que no lo envían). */
    readonly scanSummary?: unknown;
    readonly at: Date;
  }): Promise<boolean> {
    const scan = input.scanSummary === undefined ? null : JSON.stringify(input.scanSummary);
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints"
         SET "applied_revision" = ${input.revision}, "policy_version" = ${input.policyVersion},
             "usb_control_status" = ${input.usbControlStatus}, "usb_control_code" = ${input.usbControlCode},
             "usb_control_checked_at" = ${input.at},
             "last_scan" = COALESCE(${scan}::jsonb, "last_scan"),
             "last_scan_reported_at" = CASE WHEN ${scan}::jsonb IS NULL THEN "last_scan_reported_at" ELSE ${input.at} END,
             "last_seen_at" = ${input.at}
       WHERE "id" = ${input.endpointId} AND "tenant_id" = ${input.tenantId}
         AND "revoked_at" IS NULL AND ${input.revision} = (SELECT revision FROM dlp_effective_policy WHERE id=${input.endpointId} AND tenant_id=${input.tenantId})`;
    return count === 1;
  }

  /** Va aparte del acuse: un equipo que no logra cifrar no confirma la política, pero sí dice por qué. */
  public async recordEgressProtection(input: {
    readonly endpointId: string;
    readonly tenantId: string;
    readonly status: string;
    readonly code: string | null;
    readonly at: Date;
  }): Promise<void> {
    await this.client.$executeRaw`
      UPDATE "dlp_endpoints"
         SET "egress_protection_status" = ${input.status}, "egress_protection_code" = ${input.code},
             "egress_protection_checked_at" = ${input.at}
       WHERE "id" = ${input.endpointId} AND "tenant_id" = ${input.tenantId} AND "revoked_at" IS NULL`;
  }

  public async endpoints(tenantId: string): Promise<readonly DlpEndpointRow[]> {
    return this.client.$queryRaw<DlpEndpointRow[]>`
      SELECT NOT EXISTS(SELECT 1 FROM dlp_groups g WHERE g.tenant_id=dlp_endpoints.tenant_id AND g.id=dlp_endpoints.group_id AND g.document IS NOT NULL) AS "inheritsBase", group_id AS "groupId", assignment_revision AS "assignmentRevision",
             (SELECT revision FROM dlp_effective_policy v WHERE v.id=dlp_endpoints.id) AS "desiredRevision", "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
             "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
             "revoked_at" AS "revokedAt",
             "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
             "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
             "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt",
                 "egress_protection_status" AS "egressProtectionStatus", "egress_protection_code" AS "egressProtectionCode",
                 "egress_protection_checked_at" AS "egressProtectionCheckedAt",
             "enrollment_expires_at" AS "enrollmentExpiresAt"
        FROM "dlp_endpoints" WHERE "tenant_id" = ${tenantId} AND "enrolled_at" IS NOT NULL
       ORDER BY "hostname" ASC LIMIT 5000`;
  }
}
