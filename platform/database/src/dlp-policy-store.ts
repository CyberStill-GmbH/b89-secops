import { Prisma, type PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

export interface DlpPolicyRow {
  readonly tenantId: string;
  readonly document: unknown;
  readonly revision: number;
  readonly updatedAt: Date;
  readonly updatedBy: string;
}

export interface DlpGroupRow {
  readonly id: string;
  readonly name: string;
  readonly inherited: boolean;
  readonly metadataRevision: number;
  /** Política propia publicada; `null` = hereda la base. */
  readonly document: unknown;
}

export interface DlpGroupDetailRow {
  readonly name: string;
  readonly inherited: boolean;
  readonly draft: unknown;
  readonly draftRevision: number;
  readonly scope: string;
}

export interface DlpGroupPublicationRow {
  readonly generation: number;
  readonly publishedAt: Date;
  readonly publishedBy: string;
  readonly inherited: boolean;
}

export const DLP_GROUPS_MAXIMUM = 200;

/**
 * Revisión publicada de un grupo (alias `g` y base `p`): la propia o, si hereda, la mayor entre
 * la suya y la de la base. Debe coincidir con `dlp_effective_policy`.
 */
const GROUP_REVISION = Prisma.sql`greatest(g."generation",
  CASE WHEN g."document" IS NULL THEN coalesce(p."generation", 0) ELSE 0 END)`;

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
  /** Cifrado al salir que informó el agente en su último acuse (null si nunca lo informó). */
  readonly egressProtectionStatus: string | null;
  readonly egressProtectionCode: string | null;
  readonly egressProtectionCheckedAt: Date | null;
  readonly enrollmentExpiresAt: Date;
  /** Datos del equipo declarados por el instalador (docs/33); null en equipos anteriores. */
  readonly displayName: string | null;
  readonly osFamily: 'windows' | 'macos' | 'linux' | 'unknown' | null;
  readonly osVersion: string | null;
  readonly architecture: 'x64' | 'arm64' | 'x86' | 'unknown' | null;
  readonly chassisType: 'desktop' | 'laptop' | 'tablet' | 'server' | 'virtual' | 'unknown' | null;
  readonly enrollmentSource: 'console' | 'download';
  readonly firstContactAt: Date | null;
  /** Aviso «equipo conectado» (solo en `endpoints`). */
  readonly connectionNotice?: DlpLifecycleNoticeStateRow | null;
}

export interface DlpProvisioningKeyRow {
  readonly id: string;
  readonly target: string;
  readonly maxEnrollments: number;
  readonly enrollments: number;
  readonly expiresAt: Date;
  readonly revokedAt: Date | null;
  readonly createdBy: string;
  readonly createdAt: Date;
}

export interface DlpLifecycleNoticeStateRow {
  readonly state: 'pending' | 'sent' | 'failed';
  readonly attempts: number;
  readonly sentAt: Date | null;
  readonly lastError: string | null;
}

export interface DlpDeviceFactsInput {
  readonly displayName: string | null;
  readonly osFamily: 'windows' | 'macos' | 'linux' | 'unknown';
  readonly osVersion: string | null;
  readonly architecture: 'x64' | 'arm64' | 'x86' | 'unknown';
  readonly chassisType: 'desktop' | 'laptop' | 'tablet' | 'server' | 'virtual' | 'unknown';
}

export interface DlpLifecycleNoticeClaimRow {
  readonly tenantId: string;
  readonly endpointId: string;
  readonly kind: 'endpoint-connected';
  readonly attempt: number;
  readonly createdAt: Date;
  readonly hostname: string | null;
  readonly displayName: string | null;
  readonly osFamily: DlpDeviceFactsInput['osFamily'] | null;
  readonly osVersion: string | null;
  readonly architecture: DlpDeviceFactsInput['architecture'] | null;
  readonly chassisType: DlpDeviceFactsInput['chassisType'] | null;
  readonly agentVersion: string | null;
  readonly groupName: string | null;
  readonly enrollmentSource: 'console' | 'download';
  readonly firstContactAt: Date | null;
}

export type DlpLifecycleNoticeResultInput =
  | { readonly state: 'sent'; readonly at: Date }
  | { readonly state: 'retry'; readonly nextAttemptAt: Date; readonly error: string }
  | { readonly state: 'failed'; readonly error: string };

/**
 * Columnas de equipo comunes a todas las lecturas de `dlp_endpoints` (sin alias de tabla),
 * incluido el estado del cifrado al salir (migración 20261217120000).
 */
const DEVICE_COLUMNS = Prisma.raw(`"display_name" AS "displayName", "os_family" AS "osFamily",
             "os_version" AS "osVersion", "architecture", "chassis_type" AS "chassisType",
             "enrollment_source" AS "enrollmentSource", "first_contact_at" AS "firstContactAt",
             "egress_protection_status" AS "egressProtectionStatus",
             "egress_protection_code" AS "egressProtectionCode",
             "egress_protection_checked_at" AS "egressProtectionCheckedAt"`);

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

type RawEndpointRow = Omit<DlpEndpointRow, 'bypass' | 'connectionNotice'> & {
  readonly bypass: unknown;
  readonly connectionNotice?: unknown;
};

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
  if (typeof raw['id'] !== 'string' || !Array.isArray(raw['controls']) || !grantedAt || !expiresAt)
    return null;
  return {
    id: raw['id'],
    controls: raw['controls'].filter(
      (c): c is 'usb' | 'quarantine' => c === 'usb' || c === 'quarantine',
    ),
    reason: typeof raw['reason'] === 'string' ? raw['reason'] : '',
    grantedBy: typeof raw['grantedBy'] === 'string' ? raw['grantedBy'] : '',
    grantedAt,
    expiresAt,
    endedAt: dateOf(raw['endedAt']),
    acknowledgedAt: dateOf(raw['acknowledgedAt']),
  };
}

function noticeOf(value: unknown): DlpLifecycleNoticeStateRow | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const state = raw['state'];
  if (state !== 'pending' && state !== 'sent' && state !== 'failed') return null;
  return {
    state,
    attempts: typeof raw['attempts'] === 'number' ? raw['attempts'] : 0,
    sentAt: dateOf(raw['sentAt']),
    lastError: typeof raw['lastError'] === 'string' ? raw['lastError'] : null,
  };
}

function endpointRow(row: RawEndpointRow): DlpEndpointRow {
  const { connectionNotice, ...rest } = row;
  return {
    ...rest,
    bypass: bypassOf(row.bypass),
    ...(connectionNotice === undefined ? {} : { connectionNotice: noticeOf(connectionNotice) }),
  };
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

  // ---------------------------------------------------------------- grupos de política (docs/32)
  // Revisión de entrega: `dlp_generation` numera publicaciones (base y grupos) y traslados, así la
  // revisión que recibe cada equipo (`dlp_effective_policy`) solo crece aunque cambie de grupo.

  public async groups(tenantId: string): Promise<readonly DlpGroupRow[]> {
    return this.client.$queryRaw<DlpGroupRow[]>`
      SELECT "id", "name", "metadata_revision" AS "metadataRevision",
             "document" IS NULL AS "inherited", "document"
        FROM "dlp_groups" WHERE "tenant_id" = ${tenantId} AND NOT "archived"
       ORDER BY lower("name"), "id"`;
  }

  public async createGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly name: string;
    readonly actor: string;
    readonly at: Date;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      INSERT INTO "dlp_groups" ("tenant_id", "id", "name", "updated_by", "updated_at")
      SELECT ${input.tenantId}, ${input.id}, ${input.name}, ${input.actor}, ${input.at}
       WHERE (SELECT COUNT(*) FROM "dlp_groups"
               WHERE "tenant_id" = ${input.tenantId} AND NOT "archived") < ${DLP_GROUPS_MAXIMUM}
      ON CONFLICT DO NOTHING`;
    return count === 1;
  }

  public async editGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly name: string;
    readonly archive: boolean;
    readonly expectedRevision: number;
  }): Promise<boolean> {
    // Archivar exige el grupo vacío y sin claves de enrolamiento vigentes que lo nombren.
    const count = await this.client.$executeRaw`
      UPDATE "dlp_groups" g
         SET "name" = ${input.name}, "archived" = ${input.archive},
             "metadata_revision" = g."metadata_revision" + 1
       WHERE g."tenant_id" = ${input.tenantId} AND g."id" = ${input.id} AND NOT g."archived"
         AND g."metadata_revision" = ${input.expectedRevision}
         AND NOT EXISTS (
           SELECT 1 FROM "dlp_groups" other
            WHERE other."tenant_id" = g."tenant_id" AND other."id" <> g."id" AND NOT other."archived"
              AND lower(other."name") = lower(${input.name}))
         AND (NOT ${input.archive} OR NOT EXISTS (
           SELECT 1 FROM "dlp_endpoints" e
            WHERE e."tenant_id" = g."tenant_id" AND e."group_id" = g."id" AND e."revoked_at" IS NULL
              AND (e."enrolled_at" IS NOT NULL OR e."enrollment_expires_at" > now())))`;
    return count === 1;
  }

  public async moveMembers(input: {
    readonly tenantId: string;
    readonly groupId: string | null;
    readonly members: readonly { readonly id: string; readonly revision: number }[];
  }): Promise<boolean> {
    const payload = JSON.stringify(input.members);
    return this.client.$transaction(async (tx) => {
      // Mismo candado que publicar: un traslado y una publicación nunca se cruzan.
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(174641, 1)`;
      const locked = await tx.$queryRaw<{ id: string }[]>`
        SELECT e."id" FROM "dlp_endpoints" e
          JOIN jsonb_to_recordset(${payload}::jsonb) AS m("id" text, "revision" integer)
            ON e."id" = m."id"
         WHERE e."tenant_id" = ${input.tenantId} AND e."assignment_revision" = m."revision"
           AND e."revoked_at" IS NULL AND e."enrolled_at" IS NOT NULL
           AND (${input.groupId}::text IS NULL OR EXISTS (
             SELECT 1 FROM "dlp_groups" g
              WHERE g."tenant_id" = ${input.tenantId} AND g."id" = ${input.groupId} AND NOT g."archived"))
         ORDER BY e."id" FOR UPDATE OF e`;
      if (locked.length !== input.members.length) return false;
      await tx.$executeRaw`
        UPDATE "dlp_endpoints"
           SET "group_id" = ${input.groupId}, "assignment_revision" = nextval('dlp_generation')
         WHERE "tenant_id" = ${input.tenantId}
           AND "id" IN (SELECT m."id" FROM jsonb_to_recordset(${payload}::jsonb) AS m("id" text))`;
      return true;
    });
  }

  public async groupPolicy(tenantId: string, id: string): Promise<DlpPolicyRow | undefined> {
    const rows = await this.client.$queryRaw<DlpPolicyRow[]>`
      SELECT g."tenant_id" AS "tenantId", coalesce(g."document", p."document") AS "document",
             ${GROUP_REVISION} AS "revision",
             g."updated_at" AS "updatedAt", g."updated_by" AS "updatedBy"
        FROM "dlp_groups" g LEFT JOIN "dlp_policies" p ON p."tenant_id" = g."tenant_id"
       WHERE g."tenant_id" = ${tenantId} AND g."id" = ${id} AND NOT g."archived"`;
    return rows[0];
  }

  public async groupDetail(tenantId: string, id: string): Promise<DlpGroupDetailRow | undefined> {
    const rows = await this.client.$queryRaw<DlpGroupDetailRow[]>`
      SELECT "name", "document" IS NULL AS "inherited", "draft", "draft_revision" AS "draftRevision",
             dlp_group_scope("tenant_id", "id") AS "scope"
        FROM "dlp_groups" WHERE "tenant_id" = ${tenantId} AND "id" = ${id} AND NOT "archived"`;
    return rows[0];
  }

  public async saveGroupDraft(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly document: unknown;
    readonly expectedDraftRevision: number;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "dlp_groups"
         SET "draft" = ${JSON.stringify(input.document)}::jsonb, "draft_revision" = "draft_revision" + 1
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id} AND NOT "archived"
         AND "draft_revision" = ${input.expectedDraftRevision}`;
    return count === 1;
  }

  public async groupHistory(
    tenantId: string,
    id: string,
  ): Promise<readonly DlpGroupPublicationRow[]> {
    return this.client.$queryRaw<DlpGroupPublicationRow[]>`
      SELECT "generation", "published_at" AS "publishedAt", "published_by" AS "publishedBy",
             "document" IS NULL AS "inherited"
        FROM "dlp_group_publications" WHERE "tenant_id" = ${tenantId} AND "group_id" = ${id}
       ORDER BY "generation" DESC LIMIT 50`;
  }

  public async groupPublication(
    tenantId: string,
    id: string,
    generation: number,
  ): Promise<{ readonly document: unknown } | undefined> {
    const rows = await this.client.$queryRaw<{ document: unknown }[]>`
      SELECT "document" FROM "dlp_group_publications"
       WHERE "tenant_id" = ${tenantId} AND "group_id" = ${id} AND "generation" = ${generation}`;
    return rows[0];
  }

  public async publishGroup(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly document: unknown;
    readonly expectedRevision: number;
    readonly expectedDraftRevision: number;
    readonly scope: string;
    readonly actor: string;
    readonly at: Date;
  }): Promise<boolean> {
    const encoded = input.document === null ? null : JSON.stringify(input.document);
    // El trigger `group_publication` deja la fila inmutable en `dlp_group_publications`.
    const count = await this.client.$executeRaw`
      UPDATE "dlp_groups" g
         SET "document" = ${encoded}::jsonb, "draft" = NULL, "draft_revision" = g."draft_revision" + 1,
             "generation" = nextval('dlp_generation'), "updated_by" = ${input.actor},
             "updated_at" = ${input.at}
        FROM (SELECT ${input.tenantId}::text AS "tenant_id") t
        LEFT JOIN "dlp_policies" p ON p."tenant_id" = t."tenant_id"
       WHERE g."tenant_id" = ${input.tenantId} AND g."id" = ${input.id} AND NOT g."archived"
         AND g."draft_revision" = ${input.expectedDraftRevision}
         AND dlp_group_scope(g."tenant_id", g."id") = ${input.scope}
         AND ${GROUP_REVISION} = ${input.expectedRevision}`;
    return count === 1;
  }

  public async effectivePolicy(
    tenantId: string,
    endpointId: string,
  ): Promise<DlpPolicyRow | undefined> {
    const rows = await this.client.$queryRaw<DlpPolicyRow[]>`
      SELECT "tenant_id" AS "tenantId", "document", "revision", "updated_at" AS "updatedAt",
             "updated_by" AS "updatedBy"
        FROM "dlp_effective_policy" WHERE "tenant_id" = ${tenantId} AND "id" = ${endpointId}`;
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
    readonly source?: 'console' | 'download';
  }): Promise<boolean> {
    const source = input.source ?? 'console';
    // Una autorización de descarga siempre deja el equipo en la política base (docs/33).
    if (source === 'download' && input.groupId) return false;
    // Runtime DB role deliberately has no table-wide DELETE permission. The narrowly scoped
    // SECURITY DEFINER function removes only expired, unclaimed enrollment tokens for this tenant.
    await this.client.$queryRaw`
      SELECT public.dlp_cleanup_expired_enrollment_tokens(${input.tenantId})`;
    const inserted = await this.client.$queryRaw<{ id: string }[]>`
      INSERT INTO "dlp_endpoints" ("id", "tenant_id", "token_hash", "enrollment_expires_at", "group_id", "enrollment_source")
      SELECT ${input.id}, ${input.tenantId}, ${input.tokenHash}, ${input.expiresAt}, ${input.groupId ?? null}, ${source}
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
    readonly device?: DlpDeviceFactsInput;
    readonly at: Date;
  }): Promise<DlpEndpointRow | undefined> {
    const device = input.device;
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      UPDATE "dlp_endpoints"
         SET "token_hash" = ${input.credentialHash}, "credential_version" = 1,
             "hostname" = ${input.hostname}, "agent_id" = ${input.agentId},
             "display_name" = ${device?.displayName ?? null}, "os_family" = ${device?.osFamily ?? null},
             "os_version" = ${device?.osVersion ?? null}, "architecture" = ${device?.architecture ?? null},
             "chassis_type" = ${device?.chassisType ?? null},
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
                 "enrollment_expires_at" AS "enrollmentExpiresAt", ${DEVICE_COLUMNS}`;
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
             "enrollment_expires_at" AS "enrollmentExpiresAt", ${DEVICE_COLUMNS}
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
    /** `false`: autentica sin contar como latido (consulta de actualización del agente). */
    readonly recordHeartbeat?: boolean;
    /** Ya validados por la API; si faltan se conserva el último valor conocido. */
    readonly agentVersion?: string | undefined;
    readonly agentPlatform?: string | undefined;
  }): Promise<DlpEndpointRow | undefined> {
    const version = input.agentVersion ?? null;
    const platform = version === null ? null : (input.agentPlatform ?? null);
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      UPDATE "dlp_endpoints"
         SET "last_seen_at" = CASE WHEN ${input.recordHeartbeat !== false} THEN ${input.at} ELSE "last_seen_at" END,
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
                 "enrollment_expires_at" AS "enrollmentExpiresAt", ${DEVICE_COLUMNS}`;
    return rows[0] && endpointRow(rows[0]);
  }

  public async revokeEndpoint(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly at: Date;
    readonly uninstallCodeHash?: string;
    readonly uninstallCodeExpiresAt?: Date;
  }): Promise<boolean> {
    const hash = input.uninstallCodeHash ?? null;
    const expires = input.uninstallCodeExpiresAt ?? null;
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints" SET "revoked_at" = ${input.at},
             "uninstall_code_hash" = ${hash}::char(64), "uninstall_code_expires_at" = ${expires}::timestamptz,
             "uninstall_code_used_at" = NULL, "uninstall_code_attempts" = 0
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}
         AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL`;
    return count === 1;
  }

  public async issueUninstallCode(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly codeHash: string;
    readonly expiresAt: Date;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "dlp_endpoints" SET "uninstall_code_hash" = ${input.codeHash}::char(64),
             "uninstall_code_expires_at" = ${input.expiresAt}, "uninstall_code_used_at" = NULL,
             "uninstall_code_attempts" = 0
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}
         AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NOT NULL`;
    return count === 1;
  }

  public async redeemUninstallCode(input: {
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly codeHash: string;
    readonly at: Date;
    readonly maxAttempts: number;
  }): Promise<{ status: 'ok' | 'invalid' | 'locked' | 'unknown'; endpointId?: string; hostname?: string }> {
    // Una sola sentencia: el bloqueo de fila serializa intentos concurrentes con el mismo código.
    const rows = await this.client.$queryRaw<{ id: string; hostname: string; status: string }[]>`
      WITH target AS (
        SELECT "id", "hostname",
               CASE
                 WHEN "uninstall_code_hash" IS NULL THEN 'unknown'
                 WHEN "uninstall_code_used_at" IS NOT NULL OR "uninstall_code_expires_at" <= ${input.at}
                      OR "uninstall_code_attempts" >= ${input.maxAttempts} THEN 'locked'
                 WHEN "uninstall_code_hash" = ${input.codeHash}::char(64) THEN 'ok'
                 ELSE 'invalid' END AS "status"
          FROM "dlp_endpoints"
         WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
           AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NOT NULL
         FOR UPDATE
      ), updated AS (
        UPDATE "dlp_endpoints" e
           SET "uninstall_code_used_at" = CASE WHEN t."status" = 'ok' THEN ${input.at} ELSE e."uninstall_code_used_at" END,
               "uninstall_code_attempts" = CASE WHEN t."status" = 'invalid' THEN e."uninstall_code_attempts" + 1
                                                ELSE e."uninstall_code_attempts" END
          FROM target t WHERE e."id" = t."id"
        RETURNING e."id"
      )
      SELECT t."id", t."hostname", t."status" FROM target t`;
    const row = rows[0];
    if (!row) return { status: 'unknown' };
    const status = row.status as 'ok' | 'invalid' | 'locked' | 'unknown';
    return status === 'ok' ? { status, endpointId: row.id, hostname: row.hostname } : { status };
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
         AND "revoked_at" IS NULL
         -- Un acuse tardío (de antes de un traslado o publicación) no marca la nueva como aplicada.
         AND ${input.revision} = (SELECT v."revision" FROM "dlp_effective_policy" v
                                   WHERE v."id" = ${input.endpointId} AND v."tenant_id" = ${input.tenantId})`;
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

  /** Autorización de inscripción pendiente, sin consumirla (comprobación previa del instalador). */
  public async pendingEnrollment(input: {
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly at: Date;
  }): Promise<{ readonly id: string; readonly expiresAt: Date; readonly remaining: number } | undefined> {
    const rows = await this.client.$queryRaw<{ id: string; expiresAt: Date; remaining: number }[]>`
      SELECT "id", "enrollment_expires_at" AS "expiresAt", 1 AS "remaining" FROM "dlp_endpoints"
       WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
         AND "enrolled_at" IS NULL AND "credential_version" = 0
         AND "enrollment_expires_at" > ${input.at}
      UNION ALL
      SELECT "id", "expires_at", "max_enrollments" - "enrollments" FROM "dlp_provisioning_keys"
       WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
         AND "revoked_at" IS NULL AND "expires_at" > ${input.at}
         AND "enrollments" < "max_enrollments"
      LIMIT 1`;
    const row = rows[0];
    return row && { id: row.id, expiresAt: row.expiresAt, remaining: Number(row.remaining) };
  }

  public async issueProvisioningKey(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly tokenHash: string;
    readonly target: string;
    readonly maxEnrollments: number;
    readonly expiresAt: Date;
    readonly createdBy: string;
    readonly now: Date;
  }): Promise<boolean> {
    const inserted = await this.client.$queryRaw<{ id: string }[]>`
      INSERT INTO "dlp_provisioning_keys"
             ("tenant_id", "id", "token_hash", "target", "max_enrollments", "expires_at", "created_by", "created_at")
      SELECT ${input.tenantId}, ${input.id}, ${input.tokenHash}, ${input.target}, ${input.maxEnrollments},
             ${input.expiresAt}, ${input.createdBy}, ${input.now}
       WHERE (SELECT COUNT(*) FROM "dlp_provisioning_keys"
               WHERE "tenant_id" = ${input.tenantId} AND "revoked_at" IS NULL
                 AND "expires_at" > ${input.now}) < 100
      RETURNING "id"`;
    return inserted.length === 1;
  }

  public async provisioningKeys(tenantId: string, now: Date): Promise<readonly DlpProvisioningKeyRow[]> {
    const since = new Date(now.getTime() - 7 * 24 * 60 * 60_000);
    return this.client.$queryRaw<DlpProvisioningKeyRow[]>`
      SELECT "id", "target", "max_enrollments" AS "maxEnrollments", "enrollments",
             "expires_at" AS "expiresAt", "revoked_at" AS "revokedAt",
             "created_by" AS "createdBy", "created_at" AS "createdAt"
        FROM "dlp_provisioning_keys"
       WHERE "tenant_id" = ${tenantId} AND ("expires_at" > ${since})
       ORDER BY "created_at" DESC LIMIT 100`;
  }

  public async revokeProvisioningKey(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly at: Date;
  }): Promise<boolean> {
    const count = await this.client.$executeRaw`
      UPDATE "dlp_provisioning_keys" SET "revoked_at" = ${input.at}
       WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id} AND "revoked_at" IS NULL`;
    return count === 1;
  }

  public async withdrawEndpoint(input: {
    readonly tenantId: string;
    readonly id: string;
    readonly at: Date;
  }): Promise<boolean> {
    const since = new Date(input.at.getTime() - 2 * 60 * 60_000);
    const rows = await this.client.$queryRaw<{ n: number }[]>`
      WITH ep AS (
        UPDATE "dlp_endpoints" SET "revoked_at" = ${input.at}
         WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.id}
           AND "revoked_at" IS NULL AND "enrolled_at" IS NOT NULL AND "enrolled_at" > ${since}
        RETURNING "provisioning_key_id"),
      quota AS (
        UPDATE "dlp_provisioning_keys" k SET "enrollments" = k."enrollments" - 1
          FROM ep
         WHERE k."tenant_id" = ${input.tenantId} AND k."id" = ep."provisioning_key_id" AND k."enrollments" > 0
        RETURNING k."id")
      SELECT COUNT(*)::int AS "n" FROM ep`;
    return Number(rows[0]?.n ?? 0) === 1;
  }

  /** Consume un cupo y crea el equipo en la misma sentencia (sin carrera entre dos instalaciones). */
  public async enrollWithProvisioningKey(input: {
    readonly tenantId: string;
    readonly tokenHash: string;
    readonly endpointId: string;
    readonly credentialHash: string;
    readonly hostname: string;
    readonly agentId: string;
    readonly device?: DlpDeviceFactsInput;
    readonly at: Date;
  }): Promise<DlpEndpointRow | undefined> {
    const device = input.device;
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      WITH key AS (
        UPDATE "dlp_provisioning_keys" SET "enrollments" = "enrollments" + 1
         WHERE "tenant_id" = ${input.tenantId} AND "token_hash" = ${input.tokenHash}
           AND "revoked_at" IS NULL AND "expires_at" > ${input.at}
           AND "enrollments" < "max_enrollments"
           AND (SELECT COUNT(*) FROM "dlp_endpoints" WHERE "tenant_id" = ${input.tenantId}) < 5000
        RETURNING "id")
      INSERT INTO "dlp_endpoints"
             ("id", "tenant_id", "token_hash", "enrollment_expires_at", "credential_version",
              "hostname", "agent_id", "enrolled_at", "last_seen_at", "enrollment_source",
              "provisioning_key_id", "display_name", "os_family", "os_version", "architecture", "chassis_type")
      SELECT ${input.endpointId}, ${input.tenantId}, ${input.credentialHash}, ${input.at}, 1,
             ${input.hostname}, ${input.agentId}, ${input.at}, ${input.at}, 'download',
             key."id", ${device?.displayName ?? null}, ${device?.osFamily ?? null}, ${device?.osVersion ?? null},
             ${device?.architecture ?? null}, ${device?.chassisType ?? null}
        FROM key
      RETURNING "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
                "enrolled_at" AS "enrolledAt", "last_seen_at" AS "lastSeenAt",
                "revoked_at" AS "revokedAt",
                "applied_revision" AS "appliedRevision", "credential_version" AS "credentialVersion", "policy_version" AS "policyVersion",
                "usb_control_status" AS "usbControlStatus", "usb_control_code" AS "usbControlCode",
                "usb_control_checked_at" AS "usbControlCheckedAt",
                "last_scan" AS "lastScan", "last_scan_reported_at" AS "lastScanReportedAt",
                "agent_version" AS "agentVersion", "agent_platform" AS "agentPlatform",
                "agent_version_reported_at" AS "agentVersionReportedAt", NULL::jsonb AS "bypass",
                "enrollment_expires_at" AS "enrollmentExpiresAt", ${DEVICE_COLUMNS}`;
    return rows[0] && endpointRow(rows[0]);
  }

  /**
   * Primer contacto autenticado: fija `first_contact_at` y encola el aviso en la misma sentencia.
   * La condición `first_contact_at IS NULL` y la clave primaria del aviso lo deduplican aunque dos
   * réplicas atiendan a la vez el primer latido y la primera consulta de política.
   */
  public async recordFirstContact(input: {
    readonly tenantId: string;
    readonly endpointId: string;
    readonly at: Date;
  }): Promise<boolean> {
    const rows = await this.client.$queryRaw<{ endpointId: string }[]>`
      WITH first AS (
        UPDATE "dlp_endpoints" SET "first_contact_at" = ${input.at}
         WHERE "tenant_id" = ${input.tenantId} AND "id" = ${input.endpointId}
           AND "first_contact_at" IS NULL AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL
        RETURNING "tenant_id", "id")
      INSERT INTO "dlp_lifecycle_notices"
             ("tenant_id", "endpoint_id", "kind", "state", "attempts", "next_attempt_at", "created_at")
      SELECT "tenant_id", "id", 'endpoint-connected', 'pending', 0, ${input.at}, ${input.at} FROM first
      ON CONFLICT DO NOTHING
      RETURNING "endpoint_id" AS "endpointId"`;
    return rows.length === 1;
  }

  /** Reclama avisos vencidos con lease; `SKIP LOCKED` reparte el trabajo entre réplicas. */
  public async claimLifecycleNotices(input: {
    readonly owner: string;
    readonly at: Date;
    readonly leaseMs: number;
    readonly limit: number;
    readonly maxAttempts: number;
  }): Promise<readonly DlpLifecycleNoticeClaimRow[]> {
    const leaseUntil = new Date(input.at.getTime() + input.leaseMs);
    return this.client.$queryRaw<DlpLifecycleNoticeClaimRow[]>`
      WITH due AS (
        SELECT n."tenant_id", n."endpoint_id", n."kind" FROM "dlp_lifecycle_notices" n
         WHERE n."state" = 'pending' AND n."next_attempt_at" <= ${input.at}
           AND (n."lease_until" IS NULL OR n."lease_until" <= ${input.at})
           AND n."attempts" < ${input.maxAttempts}
         ORDER BY n."next_attempt_at" ASC
         LIMIT ${input.limit}
         FOR UPDATE SKIP LOCKED)
      UPDATE "dlp_lifecycle_notices" n
         SET "attempts" = n."attempts" + 1, "lease_owner" = ${input.owner}, "lease_until" = ${leaseUntil}
        FROM due
        JOIN "dlp_endpoints" e ON e."tenant_id" = due."tenant_id" AND e."id" = due."endpoint_id"
        LEFT JOIN "dlp_groups" g ON g."tenant_id" = e."tenant_id" AND g."id" = e."group_id"
       WHERE n."tenant_id" = due."tenant_id" AND n."endpoint_id" = due."endpoint_id" AND n."kind" = due."kind"
      RETURNING n."tenant_id" AS "tenantId", n."endpoint_id" AS "endpointId", n."kind" AS "kind",
                n."attempts" AS "attempt", n."created_at" AS "createdAt",
                e."hostname" AS "hostname", e."display_name" AS "displayName",
                e."os_family" AS "osFamily", e."os_version" AS "osVersion",
                e."architecture" AS "architecture", e."chassis_type" AS "chassisType",
                e."agent_version" AS "agentVersion", g."name" AS "groupName",
                e."enrollment_source" AS "enrollmentSource", e."first_contact_at" AS "firstContactAt"`;
  }

  /** Cierra un intento solo si este despachador conserva el lease de ese intento. */
  public async finishLifecycleNotice(input: {
    readonly tenantId: string;
    readonly endpointId: string;
    readonly kind: 'endpoint-connected';
    readonly owner: string;
    readonly attempt: number;
    readonly result: DlpLifecycleNoticeResultInput;
  }): Promise<boolean> {
    const result = input.result;
    const state = result.state === 'retry' ? 'pending' : result.state;
    const sentAt = result.state === 'sent' ? result.at : null;
    const nextAttemptAt = result.state === 'retry' ? result.nextAttemptAt : null;
    const error = result.state === 'sent' ? null : result.error.slice(0, 64);
    const count = await this.client.$executeRaw`
      UPDATE "dlp_lifecycle_notices"
         SET "state" = ${state}, "sent_at" = ${sentAt},
             "next_attempt_at" = COALESCE(${nextAttemptAt}::timestamptz, "next_attempt_at"),
             "last_error" = ${error}, "lease_owner" = NULL, "lease_until" = NULL
       WHERE "tenant_id" = ${input.tenantId} AND "endpoint_id" = ${input.endpointId}
         AND "kind" = ${input.kind} AND "state" = 'pending'
         AND "lease_owner" = ${input.owner} AND "attempts" = ${input.attempt}`;
    return count === 1;
  }

  /** Estado del cifrado al salir que informó el agente en su acuse (`egressProtection`). */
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
    const rows = await this.client.$queryRaw<RawEndpointRow[]>`
      SELECT NOT EXISTS (SELECT 1 FROM "dlp_groups" g WHERE g."tenant_id" = e."tenant_id"
                            AND g."id" = e."group_id" AND g."document" IS NOT NULL) AS "inheritsBase",
             e."group_id" AS "groupId", e."assignment_revision" AS "assignmentRevision",
             (SELECT v."revision" FROM "dlp_effective_policy" v WHERE v."id" = e."id") AS "desiredRevision",
             (SELECT jsonb_build_object('state', n."state", 'attempts', n."attempts",
                       'sentAt', n."sent_at", 'lastError', n."last_error")
                FROM "dlp_lifecycle_notices" n
               WHERE n."tenant_id" = e."tenant_id" AND n."endpoint_id" = e."id"
                 AND n."kind" = 'endpoint-connected') AS "connectionNotice",
             "id", "tenant_id" AS "tenantId", "hostname", "agent_id" AS "agentId",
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
             "enrollment_expires_at" AS "enrollmentExpiresAt", ${DEVICE_COLUMNS}
        FROM "dlp_endpoints" e WHERE "tenant_id" = ${tenantId} AND "enrolled_at" IS NOT NULL
       ORDER BY "hostname" ASC LIMIT 5000`;
    return rows.map(endpointRow);
  }
}
