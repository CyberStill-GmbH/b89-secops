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
  /** Permiso temporal vigente o el último concedido (null si nunca hubo). */
  readonly bypass: DlpBypassRow | null;
  readonly enrollmentExpiresAt: Date;
}

export interface DlpBypassRow {
  readonly id: string;
  readonly controls: readonly ('usb' | 'quarantine')[];
  readonly reason: string;
  readonly grantedBy: string;
  readonly grantedAt: Date;
  readonly expiresAt: Date;
  readonly endedAt: Date | null;
  readonly acknowledgedAt: Date | null;
}

type RawEndpointRow = Omit<DlpEndpointRow, 'bypass'> & { readonly bypass: unknown };

function dateOf(value: unknown): Date | null {
  if (typeof value !== 'string' && !(value instanceof Date)) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** `jsonb_build_object` devuelve las horas como texto: se convierten a Date aquí. */
function bypassOf(value: unknown): DlpBypassRow | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const grantedAt = dateOf(raw['grantedAt']);
  const expiresAt = dateOf(raw['expiresAt']);
  if (typeof raw['id'] !== 'string' || !Array.isArray(raw['controls']) || !grantedAt || !expiresAt) return null;
  return {
    id: raw['id'],
    controls: raw['controls'].filter((c): c is 'usb' | 'quarantine' => c === 'usb' || c === 'quarantine'),
    reason: typeof raw['reason'] === 'string' ? raw['reason'] : '',
    grantedBy: typeof raw['grantedBy'] === 'string' ? raw['grantedBy'] : '',
    grantedAt,
    expiresAt,
    endedAt: dateOf(raw['endedAt']),
    acknowledgedAt: dateOf(raw['acknowledgedAt']),
  };
}

function endpointRow(row: RawEndpointRow): DlpEndpointRow {
  return { ...row, bypass: bypassOf(row.bypass) };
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
    await this.client.$queryRaw`SELECT "token_hash" FROM "dlp_endpoints" LIMIT 0`;
  }

  public close(): Promise<void> {
    return this.client.$disconnect();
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
    const count = expectedRevision === 0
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
      INSERT INTO "dlp_endpoints" ("id", "tenant_id", "token_hash", "enrollment_expires_at")
      SELECT ${input.id}, ${input.tenantId}, ${input.tokenHash}, ${input.expiresAt}
       WHERE (SELECT COUNT(*) FROM "dlp_endpoints" WHERE "tenant_id" = ${input.tenantId}) < 5000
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
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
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
                 "agent_version_reported_at" AS "agentVersionReportedAt", CASE WHEN "bypass_id" IS NULL THEN NULL ELSE jsonb_build_object(
                   'id', "bypass_id", 'controls', to_jsonb("bypass_controls"), 'reason', "bypass_reason",
                   'grantedBy', "bypass_granted_by", 'grantedAt', "bypass_granted_at",
                   'expiresAt', "bypass_expires_at", 'endedAt', "bypass_ended_at",
                   'acknowledgedAt', "bypass_acknowledged_at") END AS "bypass",
                 "enrollment_expires_at" AS "enrollmentExpiresAt"`;
    return rows[0] && endpointRow(rows[0]);
  }

  public async enrollment(input: {
    readonly tenantId: string;
    readonly id: string;
  }): Promise<DlpEndpointRow | undefined> {
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      SELECT "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
             "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
             "revoked_at" AS "revokedAt",
             "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
             "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
             "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt", CASE WHEN "bypass_id" IS NULL THEN NULL ELSE jsonb_build_object(
                   'id', "bypass_id", 'controls', to_jsonb("bypass_controls"), 'reason', "bypass_reason",
                   'grantedBy', "bypass_granted_by", 'grantedAt', "bypass_granted_at",
                   'expiresAt', "bypass_expires_at", 'endedAt', "bypass_ended_at",
                   'acknowledgedAt', "bypass_acknowledged_at") END AS "bypass",
             "enrollment_expires_at" AS "enrollmentExpiresAt"
        FROM "dlp_endpoints" WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}`;
    return rows[0] && endpointRow(rows[0]);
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
    /** Ya validados por la API; si faltan se conserva el último valor conocido. */
    readonly agentVersion?: string | undefined;
    readonly agentPlatform?: string | undefined;
  }): Promise<DlpEndpointRow | undefined> {
    const version = input.agentVersion ?? null;
    const platform = version === null ? null : (input.agentPlatform ?? null);
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      UPDATE "dlp_endpoints" SET "last_seen_at" = ${input.at},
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
                 "agent_version_reported_at" AS "agentVersionReportedAt", CASE WHEN "bypass_id" IS NULL THEN NULL ELSE jsonb_build_object(
                   'id', "bypass_id", 'controls', to_jsonb("bypass_controls"), 'reason', "bypass_reason",
                   'grantedBy', "bypass_granted_by", 'grantedAt', "bypass_granted_at",
                   'expiresAt', "bypass_expires_at", 'endedAt', "bypass_ended_at",
                   'acknowledgedAt', "bypass_acknowledged_at") END AS "bypass",
                 "enrollment_expires_at" AS "enrollmentExpiresAt"`;
    return rows[0] && endpointRow(rows[0]);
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
    /** Permiso temporal que el agente declara aplicado; solo cuenta si es el vigente. */
    readonly bypassId?: string;
    readonly at: Date;
  }): Promise<boolean> {
    const scan = input.scanSummary === undefined ? null : JSON.stringify(input.scanSummary);
    const bypassId = input.bypassId ?? null;
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints"
         SET "applied_revision" = ${input.revision}, "policy_version" = ${input.policyVersion},
             "usb_control_status" = ${input.usbControlStatus}, "usb_control_code" = ${input.usbControlCode},
             "usb_control_checked_at" = ${input.at},
             "last_scan" = COALESCE(${scan}::jsonb, "last_scan"),
             "last_scan_reported_at" = CASE WHEN ${scan}::jsonb IS NULL THEN "last_scan_reported_at" ELSE ${input.at} END,
             "bypass_acknowledged_at" = CASE
               WHEN ${bypassId}::text IS NOT NULL AND "bypass_id" = ${bypassId}::text
                    AND "bypass_acknowledged_at" IS NULL THEN ${input.at}
               ELSE "bypass_acknowledged_at" END,
             "last_seen_at" = ${input.at}
       WHERE "id" = ${input.endpointId} AND "tenant_id" = ${input.tenantId}
         AND "revoked_at" IS NULL`;
    return count === 1;
  }

  /** Concede o reemplaza el permiso temporal de un equipo inscrito y no revocado. */
  public async grantBypass(input: {
    readonly tenantId: string;
    readonly endpointId: string;
    readonly bypass: Omit<DlpBypassRow, 'endedAt' | 'acknowledgedAt'>;
  }): Promise<boolean> {
    const { bypass } = input;
    const controls = [...bypass.controls];
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints"
         SET "bypass_id" = ${bypass.id}, "bypass_controls" = ${controls}::text[],
             "bypass_reason" = ${bypass.reason}, "bypass_granted_by" = ${bypass.grantedBy},
             "bypass_granted_at" = ${bypass.grantedAt}, "bypass_expires_at" = ${bypass.expiresAt},
             "bypass_ended_at" = NULL, "bypass_acknowledged_at" = NULL
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.endpointId}
         AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL`;
    return count === 1;
  }

  /** Termina antes de tiempo el permiso `bypassId` si sigue vigente. */
  public async endBypass(input: {
    readonly tenantId: string;
    readonly endpointId: string;
    readonly bypassId: string;
    readonly at: Date;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints" SET "bypass_ended_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.endpointId}
         AND "bypass_id" = ${input.bypassId} AND "bypass_ended_at" IS NULL
         AND "bypass_expires_at" > ${input.at}`;
    return count === 1;
  }

  public async endpoints(tenantId: string): Promise<readonly DlpEndpointRow[]> {
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      SELECT "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
             "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
             "revoked_at" AS "revokedAt",
             "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
             "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
             "usb_control_checked_at" AS "usbControlCheckedAt",
                 "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                 "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                 "agent_version_reported_at" AS "agentVersionReportedAt", CASE WHEN "bypass_id" IS NULL THEN NULL ELSE jsonb_build_object(
                   'id', "bypass_id", 'controls', to_jsonb("bypass_controls"), 'reason', "bypass_reason",
                   'grantedBy', "bypass_granted_by", 'grantedAt', "bypass_granted_at",
                   'expiresAt', "bypass_expires_at", 'endedAt', "bypass_ended_at",
                   'acknowledgedAt', "bypass_acknowledged_at") END AS "bypass",
             "enrollment_expires_at" AS "enrollmentExpiresAt"
        FROM "dlp_endpoints" WHERE "tenant_id" = ${tenantId} AND "enrolled_at" IS NOT NULL
       ORDER BY "hostname" ASC LIMIT 5000`;
    return rows.map(endpointRow);
  }
}
