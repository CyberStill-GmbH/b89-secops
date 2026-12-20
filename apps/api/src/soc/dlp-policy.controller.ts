import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  Body,
  Controller,
  Get,
  Header,
  HttpException,
  Inject,
  Param,
  Post,
  Put,
  Req,
  Res,
  StreamableFile,
} from '@nestjs/common';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

import { recordAudit } from '@b89/audit';
import { API_ERROR_CATALOG, apiError } from '@b89/contracts';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import { ApiError } from '../http/api-error.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import type { DlpEndpointRecord } from '../runtime/dlp-policy-store.js';
import { correlationIdOf } from '../http/request-context.js';
import {
  endpointImpact,
  policyDiff,
  recoveryPlan,
  type DlpPolicyDocument,
} from './dlp-policy-preview.js';
import {
  DEFAULT_DLP_PACKAGES_DIRECTORY,
  DLP_INSTALLER_MEDIA_TYPE,
  DLP_PACKAGE_PLATFORMS,
  type DlpPackagePlatform,
  dlpInstallerFileName,
  dlpInstallerKind,
  readDlpPackageCatalog,
} from './dlp-packages.controller.js';
import { agentVersionView, reportedAgentVersion } from './dlp-agent-version.js';
import { lastScanView, scanSummaryOf } from './dlp-scan-summary.js';
import { needsRecentAuth } from './notification-channels.controller.js';
import { mutatingActor, readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';

const DLP_EIGHT_DIGITS_RULE_ID = 'B89_PII_EIGHT_DIGITS';
/** Solo alerta: el agente nunca cifra un archivo únicamente por esta regla. */
const DLP_SHORT_PASSWORD_RULE_ID = 'B89_SECRET_SHORT_PASSWORD';

export const DLP_RULE_IDS = Object.freeze([
  'B89_CRED_PRIVATE_KEY_PEM',
  'B89_CRED_GITHUB_TOKEN',
  'B89_CRED_SLACK_TOKEN',
  'B89_CRED_GOOGLE_API_KEY',
  'B89_CRED_AZURE_STORAGE_KEY',
  'B89_CRED_OPENAI_API_KEY',
  'B89_CRED_AWS_ACCESS_KEY_PAIR',
  'B89_SECRET_DATABASE_CONNECTION',
  'B89_SECRET_CREDENTIAL_ASSIGNMENT',
  'B89_PII_PERU_DNI_CONTEXTUAL',
  'B89_PII_PERU_RUC_CONTEXTUAL',
  DLP_EIGHT_DIGITS_RULE_ID,
  DLP_SHORT_PASSWORD_RULE_ID,
] as const);

/** This rule is always applied by the endpoint and is deliberately not user-toggleable. */
export const DLP_ALWAYS_ON_RULE_IDS = Object.freeze(['B89_DLP_EXACT_FILE_FINGERPRINT'] as const);
const DEFAULT_ENABLED_RULE_IDS = DLP_RULE_IDS.slice(0, 6);
const DEFAULT_POLICY_VERSION = '1.0.0';
const ENROLLMENT_TTL_MS = 30 * 60_000;
/** The agent polls every 30 s; two missed polls plus a long scan still count as online. */
export const DLP_ONLINE_WINDOW_MS = 2 * 60_000;
const ENDPOINT_ID = /^[0-9a-f-]{36}$/iu;
const MAX_FINGERPRINTS = 10_000;
const MAX_USB_GROUPS = 100;
const MAX_USB_IDENTITIES = 1_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const WINDOWS_SID = /^S-1-(?:\d+-){1,14}\d+$/iu;
const MAX_HOSTNAME = /^[A-Za-z0-9_.-]{1,128}$/u;
const AGENT_ID = /^[A-Za-z0-9_.-]{1,16}$/u;
const POLICY_VERSION = /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]{1,32})?$/u;
const INSTALLER_PLATFORMS = new Set<string>(DLP_PACKAGE_PLATFORMS);
const INSTALLER_DIR = DEFAULT_DLP_PACKAGES_DIRECTORY;
const USB_ENGINES = ['windows-local', 'defender'] as const;
const USB_ACCESS_MODES = ['read-only', 'block'] as const;
type DlpUsbEngine = (typeof USB_ENGINES)[number];
type DlpUsbAccess = (typeof USB_ACCESS_MODES)[number];
const DISABLED_USB_CONTROL = Object.freeze({
  enabled: false,
  engine: 'windows-local' as DlpUsbEngine,
  access: 'read-only' as DlpUsbAccess,
  supportedPlanConfirmed: false,
  allowedGroups: [] as const,
});

const DISABLED_EGRESS_PROTECTION = Object.freeze({
  mode: 'off' as const,
  recipient: null,
  egressRoots: [] as const,
});
const AGE_RECIPIENT = /^age1[0-9a-z]{58}$/u;
const MAX_EGRESS_ROOTS = 20;
const SYSTEM_FOLDERS = new Set([
  'windows',
  'program files',
  'program files (x86)',
  'programdata',
  '$recycle.bin',
  'system volume information',
]);

/**
 * Carpeta local de Windows cuyo contenido sale del equipo; `*` sirve dentro de un nombre
 * (`C:\\Users\\*\\OneDrive`). Devuelve null para unidades enteras, perfiles completos o carpetas
 * del sistema. El agente repite la comprobación sobre la ruta ya resuelta.
 */
function egressRootOf(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const root = value.trim().replace(/\\+$/u, '');
  // eslint-disable-next-line no-control-regex
  if (root.length > 240 || !/^[A-Za-z]:\\[^<>:"/|?\u0000-\u001f]+$/u.test(root)) return null;
  const segments = root.slice(3).split('\\');
  const first = segments[0]!.toLowerCase();
  if (
    segments.some(
      (segment) =>
        !segment.trim() ||
        /^\.+$/u.test(segment) ||
        /~\d/u.test(segment) ||
        segment.toLowerCase() === 'appdata',
    ) ||
    first.includes('*') ||
    SYSTEM_FOLDERS.has(first) ||
    (first === 'users' && segments.length < 3) ||
    segments.at(-1)!.replaceAll('*', '').length < 2
  ) {
    return null;
  }
  return root;
}

function egressProtectionOf(value: unknown): DlpPolicyDocument['egressProtection'] | null {
  if (!isRecord(value)) return null;
  const { mode, recipient, egressRoots } = value;
  if (
    (mode !== 'off' && mode !== 'egress') ||
    !(recipient === null || (typeof recipient === 'string' && AGE_RECIPIENT.test(recipient))) ||
    (mode === 'egress' && recipient === null) ||
    !Array.isArray(egressRoots) ||
    egressRoots.length > MAX_EGRESS_ROOTS
  ) {
    return null;
  }
  const roots = new Map<string, string>();
  for (const item of egressRoots) {
    const root = egressRootOf(item);
    if (root === null) return null;
    roots.set(root.toLowerCase(), root);
  }
  return { mode, recipient, egressRoots: [...roots.values()].sort((a, b) => a.localeCompare(b)) };
}

/**
 * Una consola anterior no conoce el cifrado y no lo envía. Se conserva lo publicado: guardar otra
 * parte de la política no puede apagarlo sin que nadie lo vea.
 */
async function withPublishedProtection(
  body: unknown,
  correlationId: string,
  published: () => Promise<Parameters<typeof currentPolicy>[0]>,
): Promise<unknown> {
  if (!isRecord(body) || body['egressProtection'] !== undefined) return body;
  return {
    ...body,
    egressProtection: currentPolicy(await published(), correlationId).egressProtection,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function expectedRevisionOf(body: unknown, correlationId: string): number {
  const value = isRecord(body) ? body['expectedRevision'] : undefined;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 2_000_000_000) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['expectedRevision']);
  }
  return value;
}

function documentOf(value: unknown, correlationId: string, updating = false): DlpPolicyDocument {
  const invalid = (field: string): never => {
    throw updating
      ? new ApiError('VALIDATION_FAILED', correlationId, [field])
      : new ApiError('DEPENDENCY_DEGRADED', correlationId);
  };
  if (!isRecord(value)) return invalid('policy');
  const policyVersion = value['policyVersion'];
  const enabledRuleIds = value['enabledRuleIds'];
  const fingerprintsSha256 = value['fingerprintsSha256'];
  const quarantineExactFingerprints =
    value['quarantineExactFingerprints'] ?? (updating ? undefined : false);
  const usbControl = value['usbControl'] ?? (updating ? undefined : DISABLED_USB_CONTROL);
  if (typeof policyVersion !== 'string' || !POLICY_VERSION.test(policyVersion)) {
    return invalid('policyVersion');
  }
  if (!Array.isArray(enabledRuleIds) || enabledRuleIds.length > DLP_RULE_IDS.length) {
    return invalid('enabledRuleIds');
  }
  const rules = new Set<string>();
  for (const id of enabledRuleIds) {
    if (
      typeof id !== 'string' ||
      !(DLP_RULE_IDS as readonly string[]).includes(id) ||
      rules.has(id)
    ) {
      return invalid('enabledRuleIds');
    }
    rules.add(id);
  }
  if (!Array.isArray(fingerprintsSha256) || fingerprintsSha256.length > MAX_FINGERPRINTS) {
    return invalid('fingerprintsSha256');
  }
  const fingerprints = new Set<string>();
  for (const fingerprint of fingerprintsSha256) {
    if (
      typeof fingerprint !== 'string' ||
      !/^[0-9a-f]{64}$/u.test(fingerprint) ||
      fingerprints.has(fingerprint)
    ) {
      return invalid('fingerprintsSha256');
    }
    fingerprints.add(fingerprint);
  }
  if (typeof quarantineExactFingerprints !== 'boolean')
    return invalid('quarantineExactFingerprints');
  if (quarantineExactFingerprints && fingerprints.size === 0)
    return invalid('quarantineExactFingerprints');
  if (
    !isRecord(usbControl) ||
    typeof usbControl['enabled'] !== 'boolean' ||
    typeof usbControl['supportedPlanConfirmed'] !== 'boolean' ||
    !Array.isArray(usbControl['allowedGroups']) ||
    usbControl['allowedGroups'].length > MAX_USB_GROUPS
  ) {
    return invalid('usbControl');
  }
  // Documents saved before the local engine existed were Defender allow-lists: keep that meaning.
  const engine = usbControl['engine'] ?? 'defender';
  const access = usbControl['access'] ?? 'block';
  if (
    typeof engine !== 'string' ||
    !(USB_ENGINES as readonly string[]).includes(engine) ||
    typeof access !== 'string' ||
    !(USB_ACCESS_MODES as readonly string[]).includes(access)
  ) {
    return invalid('usbControl');
  }
  const groupIds = new Set<string>();
  let identityCount = 0;
  const allowedGroups: { id: string; name: string; identities: string[] }[] = [];
  for (const candidate of usbControl['allowedGroups']) {
    if (
      !isRecord(candidate) ||
      typeof candidate['id'] !== 'string' ||
      !UUID.test(candidate['id']) ||
      groupIds.has(candidate['id'].toLowerCase()) ||
      typeof candidate['name'] !== 'string' ||
      candidate['name'].trim().length < 1 ||
      candidate['name'].trim().length > 64 ||
      !Array.isArray(candidate['identities']) ||
      candidate['identities'].length > MAX_USB_IDENTITIES
    ) {
      return invalid('usbControl.allowedGroups');
    }
    const identities = new Set<string>();
    for (const identity of candidate['identities']) {
      if (
        typeof identity !== 'string' ||
        identity.length > 184 ||
        !WINDOWS_SID.test(identity) ||
        identities.has(identity.toLowerCase())
      ) {
        return invalid('usbControl.allowedGroups.identities');
      }
      identities.add(identity);
      identityCount += 1;
      if (identityCount > MAX_USB_IDENTITIES) return invalid('usbControl.allowedGroups.identities');
    }
    groupIds.add(candidate['id'].toLowerCase());
    allowedGroups.push({
      id: candidate['id'].toLowerCase(),
      name: candidate['name'].trim(),
      identities: [...identities].sort((a, b) => a.localeCompare(b)),
    });
  }
  // Only the Defender allow-list needs identities and a license confirmation; blocking every
  // identity by mistake is what those checks prevent. The local policy is machine-wide by design.
  if (
    usbControl['enabled'] &&
    engine === 'defender' &&
    (!usbControl['supportedPlanConfirmed'] ||
      allowedGroups.length === 0 ||
      allowedGroups.some((group) => group.identities.length === 0))
  ) {
    return invalid('usbControl');
  }
  const egressProtection = egressProtectionOf(
    value['egressProtection'] ?? DISABLED_EGRESS_PROTECTION,
  );
  if (!egressProtection) return invalid('egressProtection');
  return {
    policyVersion,
    enabledRuleIds: [...rules].sort(),
    fingerprintsSha256: [...fingerprints].sort(),
    quarantineExactFingerprints,
    usbControl: {
      enabled: usbControl['enabled'],
      engine: engine as DlpUsbEngine,
      access: access as DlpUsbAccess,
      supportedPlanConfirmed: usbControl['supportedPlanConfirmed'],
      allowedGroups: allowedGroups.sort((a, b) => a.name.localeCompare(b.name)),
    },
    egressProtection,
  };
}

function parsePolicyUpdate(
  body: unknown,
  correlationId: string,
): {
  readonly expectedRevision: number;
  readonly document: DlpPolicyDocument;
} {
  if (!isRecord(body)) throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
  const expectedRevision = expectedRevisionOf(body, correlationId);
  const parsed = documentOf(
    {
      policyVersion: body['policyVersion'],
      enabledRuleIds: body['enabledRuleIds'],
      fingerprintsSha256: body['fingerprintsSha256'],
      quarantineExactFingerprints: body['quarantineExactFingerprints'],
      usbControl: body['usbControl'],
      egressProtection: body['egressProtection'],
    },
    correlationId,
    true,
  );
  return { expectedRevision, document: parsed };
}

/** Borrador para la vista previa: mismo contrato que `PUT`, con `expectedRevision` opcional. */
function parsePolicyDraft(
  body: unknown,
  correlationId: string,
): { readonly basedOnRevision: number | null; readonly document: DlpPolicyDocument } {
  if (!isRecord(body)) throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
  const basedOnRevision =
    body['expectedRevision'] === undefined ? null : expectedRevisionOf(body, correlationId);
  return {
    basedOnRevision,
    document: parsePolicyUpdate({ ...body, expectedRevision: 0 }, correlationId).document,
  };
}

/**
 * 409 de `PUT /dlp/policy` con la revisión publicada vigente. Quien edita conserva su borrador,
 * lo compara con lo publicado y vuelve a guardar con `expectedRevision = publishedRevision`.
 * Solo se envía a quien ya tiene `dlp.configure` (puede leer esa política igualmente).
 */
function policyConflict(correlationId: string, published: ReturnType<typeof currentPolicy>) {
  return new HttpException(
    {
      ...apiError('STATE_CONFLICT', correlationId),
      publishedRevision: published.revision,
      published,
    },
    API_ERROR_CATALOG.STATE_CONFLICT.httpStatus,
  );
}

function defaultPolicy(): DlpPolicyDocument {
  return {
    policyVersion: DEFAULT_POLICY_VERSION,
    enabledRuleIds: [...DEFAULT_ENABLED_RULE_IDS],
    fingerprintsSha256: [],
    quarantineExactFingerprints: false,
    usbControl: { ...DISABLED_USB_CONTROL, allowedGroups: [] },
    egressProtection: { ...DISABLED_EGRESS_PROTECTION, egressRoots: [] },
  };
}

function currentPolicy(
  row:
    { readonly revision: number; readonly document: unknown; readonly updatedAt: Date } | undefined,
  correlationId: string,
) {
  const policy = row?.document != null ? documentOf(row.document, correlationId) : defaultPolicy();
  return {
    revision: row?.revision ?? 0,
    ...policy,
    alwaysOnRuleIds: DLP_ALWAYS_ON_RULE_IDS,
    updatedAt: row?.updatedAt.toISOString() ?? null,
  };
}

const EGRESS_PROTECTION_STATUSES = ['disabled', 'active', 'error', 'not-applicable'] as const;
const EGRESS_PROTECTION_CODE = /^[A-Z][A-Z0-9_]{2,47}$/u;

function bearer(request: IncomingRequest): string | undefined {
  const value = request.headers.authorization;
  if (typeof value !== 'string') return undefined;
  const match = /^Bearer ([A-Za-z0-9_-]{40,64})$/u.exec(value);
  return match?.[1];
}

function endpointView(endpoint: DlpEndpointRecord, currentRevision: number, now: Date) {
  const status = endpoint.revokedAt
    ? 'revoked'
    : endpoint.enrolledAt && endpoint.credentialVersion !== 1
      ? 're-enrollment-required'
      : !endpoint.lastSeenAt || now.getTime() - endpoint.lastSeenAt.getTime() > DLP_ONLINE_WINDOW_MS
        ? 'offline'
        : endpoint.appliedRevision < currentRevision
          ? 'updating'
          : 'current';
  return {
    id: endpoint.id,
    hostname: endpoint.hostname,
    agentId: endpoint.agentId,
    enrolledAt: endpoint.enrolledAt?.toISOString() ?? null,
    lastSeenAt: endpoint.lastSeenAt?.toISOString() ?? null,
    appliedRevision: endpoint.appliedRevision,
    policyVersion: endpoint.policyVersion,
    usbControlStatus: endpoint.usbControlStatus ?? 'unknown',
    usbControlCode: endpoint.usbControlCode,
    usbControlCheckedAt: endpoint.usbControlCheckedAt?.toISOString() ?? null,
    status,
    revokedAt: endpoint.revokedAt?.toISOString() ?? null,
  };
}

@Controller('api/dlp')
export class DlpPolicyController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  private store(correlationId: string) {
    const store = this.runtime.dlpPolicyStore;
    // Authorization is checked before the store is accessed, so an authorized operator
    // can distinguish a missing DLP service from an account that cannot use the module.
    if (!store) throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    return store;
  }

  private async authorized(
    request: IncomingRequest,
    capability: 'dlp.read' | 'dlp.configure',
    mutate = false,
    recentAuth = mutate,
  ) {
    const resolved = mutate
      ? await mutatingActor(this.runtime, request)
      : await readingActor(this.runtime, request);
    if (
      !resolved.actor.capabilities.has(capability) ||
      resolved.actor.tenantId !== this.runtime.tenantId
    ) {
      throw new ApiError('RESOURCE_UNAVAILABLE', resolved.correlationId);
    }
    // Misma regla que canales (decisión del dueño): la administración de plataforma usa su sesión
    // vigente; el resto de roles con dlp.configure necesita un inicio de sesión de < 30 min.
    if (recentAuth && needsRecentAuth(resolved.actor, resolved.session, this.runtime.now())) {
      throw new ApiError('STEP_UP_REQUIRED', resolved.correlationId);
    }
    return resolved;
  }

  private async agent(request: IncomingRequest, recordHeartbeat = true) {
    const correlationId = correlationIdOf(request);
    const token = bearer(request);
    if (!token) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    // Heartbeat, política y acuse declaran la versión instalada; un agente antiguo no la envía.
    const reported = recordHeartbeat && reportedAgentVersion(request);
    const endpoint = await this.store(correlationId).endpointByToken({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      recordHeartbeat,
      at: this.runtime.now(),
      ...(reported
        ? { agentVersion: reported.agentVersion, agentPlatform: reported.agentPlatform }
        : {}),
    });
    if (!endpoint) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return { correlationId, endpoint };
  }

  private async audit(
    actor: { readonly subjectId: string; readonly sessionId: string; readonly tenantId: string },
    correlationId: string,
    action: string,
    resource: { readonly type: string; readonly id: string },
    metadata: Readonly<Record<string, string | number | boolean | null>>,
  ) {
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: actor.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
      action,
      resource,
      outcome: 'succeeded',
      correlationId,
      metadata,
    });
  }

  @Get('groups')
  public async groups(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const store = this.store(correlationId);
    if (!store.groups) throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    return { items: await store.groups(actor.tenantId) };
  }

  @Post('groups')
  public async createGroup(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const name = isRecord(body) && typeof body['name'] === 'string' ? body['name'].trim() : '';
    if (!name || name.length > 80) throw new ApiError('VALIDATION_FAILED', correlationId, ['name']);
    if (!isRecord(body)) throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
    const source = body['source'] ?? null;
    const rawMembers = body['members'] ?? [];
    if (
      (source !== null && (typeof source !== 'string' || !source)) ||
      !Array.isArray(rawMembers) ||
      rawMembers.length > 100
    )
      throw new ApiError('VALIDATION_FAILED', correlationId, ['source', 'members']);
    const members = rawMembers.map((m: unknown) => {
      if (!isRecord(m) || typeof m['id'] !== 'string')
        throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
      return { id: m['id'], revision: expectedRevisionOf(m, correlationId) };
    });
    if (new Set(members.map((m) => m.id)).size !== members.length)
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    const id = randomUUID();
    if (
      !(await this.store(correlationId).createGroup?.(actor.tenantId, id, name, actor.subjectId, {
        source,
        expectedRevision: source ? expectedRevisionOf(body, correlationId) : 0,
        fallback: defaultPolicy(),
        members,
      }))
    )
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.created',
      { type: 'dlp_group', id },
      { source, memberCount: members.length },
    );
    return { id, name };
  }

  @Put('groups/:id')
  public async editGroup(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (
      !isRecord(body) ||
      typeof body['name'] !== 'string' ||
      !body['name'].trim() ||
      body['name'].trim().length > 80 ||
      typeof body['archive'] !== 'boolean'
    )
      throw new ApiError('VALIDATION_FAILED', correlationId, ['name', 'archive']);
    if (
      !(await this.store(correlationId).editGroup?.(
        actor.tenantId,
        id,
        body['name'].trim(),
        body['archive'],
        expectedRevisionOf(body, correlationId),
      ))
    )
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.updated',
      { type: 'dlp_group', id },
      { archived: body['archive'] },
    );
    return { id };
  }

  @Get('groups/:id/publications/:revision')
  public async publication(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Param('revision') revision: string,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const result = await this.store(correlationId).publication?.(
      actor.tenantId,
      id,
      Number(revision),
    );
    if (!result) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return result;
  }

  @Post('groups/move')
  public async moveMembers(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (
      !isRecord(body) ||
      !(body['groupId'] === null || typeof body['groupId'] === 'string') ||
      !Array.isArray(body['members']) ||
      !body['members'].length ||
      body['members'].length > 100
    )
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    const members = body['members'].map((item: unknown) => {
      if (!isRecord(item) || typeof item['id'] !== 'string')
        throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
      return { id: item['id'], revision: expectedRevisionOf(item, correlationId) };
    });
    if (new Set(members.map((m) => m.id)).size !== members.length)
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    if (!(await this.store(correlationId).moveMembers?.(actor.tenantId, body['groupId'], members)))
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.members.moved',
      { type: 'dlp_group', id: body['groupId'] ?? 'base' },
      { count: members.length },
    );
    return { moved: members.length };
  }

  @Post('endpoints/:id/group')
  public async moveEndpoint(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!isRecord(body) || !(body['groupId'] === null || typeof body['groupId'] === 'string'))
      throw new ApiError('VALIDATION_FAILED', correlationId, ['groupId']);
    const groupId = body['groupId'];
    if (
      !(await this.store(correlationId).moveEndpoint?.(
        actor.tenantId,
        id,
        groupId,
        expectedRevisionOf(body, correlationId),
      ))
    )
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.group_changed',
      { type: 'dlp_endpoint', id },
      { groupId },
    );
    return { id, groupId };
  }

  @Get('groups/:id/policy')
  public async readGroupPolicy(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const store = this.store(correlationId);
    const row = await store.groupPolicy?.(actor.tenantId, id);
    if (!row) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const endpoints = await store.endpoints(actor.tenantId);
    return {
      ...currentPolicy(row, correlationId),
      ...(await store.groupDetail?.(actor.tenantId, id)),
      history: await store.groupHistory?.(actor.tenantId, id),
      canManage: actor.capabilities.has('dlp.configure'),
      endpointCount: endpoints.filter((e) => e.groupId === id && !e.revokedAt).length,
    };
  }

  @Post('groups/:id/policy/preview')
  public async previewGroupPolicy(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    const store = this.store(correlationId);
    const [row, detail, endpoints] = await Promise.all([
      store.groupPolicy?.(actor.tenantId, id),
      store.groupDetail?.(actor.tenantId, id),
      store.endpoints(actor.tenantId),
    ]);
    if (!row || !detail) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const draft = parsePolicyUpdate(
      await withPublishedProtection(body, correlationId, async () => row),
      correlationId,
    );
    if (draft.expectedRevision !== row.revision)
      throw new ApiError('STATE_CONFLICT', correlationId);
    return {
      scope: detail.scope,
      ...policyDiff(currentPolicy(row, correlationId), draft.document),
      impact: endpointImpact(
        endpoints.filter((e) => e.groupId === id),
        row.revision,
        this.runtime.now(),
        DLP_ONLINE_WINDOW_MS,
      ),
    };
  }

  @Put('groups/:id/draft')
  public async saveGroupDraft(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const store = this.store(correlationId);
    const { document, expectedRevision } = parsePolicyUpdate(
      await withPublishedProtection(body, correlationId, async () =>
        store.groupPolicy?.(actor.tenantId, id),
      ),
      correlationId,
    );
    if (
      !(await store.saveGroupDraft?.(
        actor.tenantId,
        id,
        document,
        expectedRevision,
      ))
    )
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(actor, correlationId, 'dlp.group.draft_saved', { type: 'dlp_group', id }, {});
    return { draftRevision: expectedRevision + 1 };
  }

  @Put('groups/:id/policy')
  public async updateGroupPolicy(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const store = this.store(correlationId);
    if (
      !isRecord(body) ||
      typeof body['scope'] !== 'string' ||
      typeof body['draftRevision'] !== 'number'
    )
      throw new ApiError('VALIDATION_FAILED', correlationId, ['scope', 'draftRevision']);
    const inherit = isRecord(body) && body['inherit'] === true;
    const document = inherit
      ? null
      : parsePolicyUpdate(
          await withPublishedProtection(body, correlationId, async () =>
            store.groupPolicy?.(actor.tenantId, id),
          ),
          correlationId,
        ).document;
    if (
      !(await store.publishGroup?.(
        actor.tenantId,
        id,
        document,
        expectedRevisionOf(body, correlationId),
        actor.subjectId,
        body['scope'],
        body['draftRevision'],
      ))
    )
      throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.policy_updated',
      { type: 'dlp_group', id },
      { inherit },
    );
    return this.readGroupPolicy(request, id);
  }

  @Get('policy')
  @Header('Cache-Control', 'no-store')
  public async getPolicy(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const store = this.store(correlationId);
    const [row, endpoints] = await Promise.all([
      store.policy(actor.tenantId),
      store.endpoints(actor.tenantId),
    ]);
    const policy = currentPolicy(row, correlationId);
    return {
      correlationId,
      ...policy,
      canManage: actor.capabilities.has('dlp.configure'),
      endpointCount: endpoints.filter(
        (endpoint) => endpoint.revokedAt === null && endpoint.inheritsBase !== false,
      ).length,
    };
  }

  @Put('policy')
  public async putPolicy(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const store = this.store(correlationId);
    let update: ReturnType<typeof parsePolicyUpdate>;
    try {
      update = parsePolicyUpdate(
        await withPublishedProtection(body, correlationId, () => store.policy(actor.tenantId)),
        correlationId,
      );
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError('VALIDATION_FAILED', correlationId, ['policy']);
    }
    const saved = await store.putPolicy(
      actor.tenantId,
      update.document,
      update.expectedRevision,
      actor.subjectId,
      this.runtime.now(),
    );
    if (!saved) {
      throw policyConflict(
        correlationId,
        currentPolicy(await store.policy(actor.tenantId), correlationId),
      );
    }
    const row = await store.policy(actor.tenantId);
    const policy = currentPolicy(row, correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.policy.updated',
      { type: 'dlp_policy', id: actor.tenantId },
      {
        revision: policy.revision,
        policyVersion: policy.policyVersion,
        enabledRuleIds: policy.enabledRuleIds.join(',').slice(0, 1_000),
        enabledRuleCount: policy.enabledRuleIds.length,
        fingerprintCount: policy.fingerprintsSha256.length,
        quarantineExactFingerprints: policy.quarantineExactFingerprints,
        usbControlEnabled: policy.usbControl.enabled,
        usbControlEngine: policy.usbControl.engine,
        usbControlAccess: policy.usbControl.access,
        usbAllowedGroupCount: policy.usbControl.allowedGroups.length,
        egressProtectionMode: policy.egressProtection.mode,
        egressProtectionRecipient: policy.egressProtection.recipient,
        egressRootCount: policy.egressProtection.egressRoots.length,
      },
    );
    return { correlationId, ...policy, propagationIntervalSeconds: 5 };
  }

  /**
   * Revisión de impacto de un borrador, sin efectos: no guarda, no audita y no cambia la revisión.
   * Compara con la publicada, cuenta los equipos que la recibirían y su última revisión confirmada,
   * y describe cómo recuperar la configuración anterior.
   */
  @Post('policy/preview')
  @Header('Cache-Control', 'no-store')
  public async previewPolicy(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    const store = this.store(correlationId);
    let draft: ReturnType<typeof parsePolicyDraft>;
    try {
      draft = parsePolicyDraft(
        await withPublishedProtection(body, correlationId, () => store.policy(actor.tenantId)),
        correlationId,
      );
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError('VALIDATION_FAILED', correlationId, ['policy']);
    }
    const [row, endpoints] = await Promise.all([
      store.policy(actor.tenantId),
      store.endpoints(actor.tenantId),
    ]);
    const published = currentPolicy(row, correlationId);
    const changes = policyDiff(published, draft.document);
    return {
      correlationId,
      published: {
        revision: published.revision,
        policyVersion: published.policyVersion,
        updatedAt: published.updatedAt,
      },
      basedOnRevision: draft.basedOnRevision,
      stale: draft.basedOnRevision !== null && draft.basedOnRevision !== published.revision,
      ...changes,
      impact: endpointImpact(
        endpoints.filter((endpoint) => endpoint.inheritsBase !== false),
        published.revision,
        this.runtime.now(),
        DLP_ONLINE_WINDOW_MS,
      ),
      recovery: recoveryPlan(published.revision, changes.operations),
    };
  }

  @Get('endpoints')
  @Header('Cache-Control', 'no-store')
  public async listEndpoints(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const store = this.store(correlationId);
    const [row, endpoints] = await Promise.all([
      store.policy(actor.tenantId),
      store.endpoints(actor.tenantId),
    ]);
    const policy = currentPolicy(row, correlationId);
    const now = this.runtime.now();
    return {
      correlationId,
      policyRevision: policy.revision,
      onlineWindowSeconds: DLP_ONLINE_WINDOW_MS / 1_000,
      items: endpoints.map((endpoint) => {
        const view = endpointView(endpoint, endpoint.desiredRevision ?? policy.revision, now);
        return {
          groupId: endpoint.groupId ?? null,
          assignmentRevision: endpoint.assignmentRevision ?? 0,
          inheritsBase: endpoint.inheritsBase ?? true,
          desiredRevision: endpoint.desiredRevision ?? policy.revision,
          id: view.id,
          hostname: view.hostname,
          agentId: view.agentId,
          enrolledAt: view.enrolledAt,
          lastSeenAt: view.lastSeenAt,
          currentRevision: view.appliedRevision,
          currentPolicyVersion: view.policyVersion,
          status: view.status,
          usbControlStatus: view.usbControlStatus,
          usbControlCode: view.usbControlCode,
          usbControlCheckedAt: view.usbControlCheckedAt,
          // Cifrado al salir informado por el agente (null si nunca lo informó).
          egressProtection: endpoint.egressProtectionStatus
            ? {
                status: endpoint.egressProtectionStatus,
                code: endpoint.egressProtectionCode ?? null,
                checkedAt: endpoint.egressProtectionCheckedAt?.toISOString() ?? null,
              }
            : null,
          revokedAt: view.revokedAt,
          // Cobertura del último ciclo de escaneo, con fuente y hora propias (null si el agente
          // aún no envió resumen). No interviene en `status`, que solo describe política y contacto.
          lastScan: lastScanView(endpoint),
          // Versión del agente instalado (null hasta que un agente que la informa contacte).
          agent: agentVersionView(endpoint),
        };
      }),
    };
  }

  @Post('enrollment-tokens')
  @Header('Cache-Control', 'no-store')
  public async createEnrollmentToken(@Req() request: IncomingRequest, @Body() body?: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const groupId = isRecord(body) ? body['groupId'] : undefined;
    if (groupId !== undefined && typeof groupId !== 'string')
      throw new ApiError('VALIDATION_FAILED', correlationId, ['groupId']);
    const token = randomBytes(32).toString('base64url');
    const id = randomUUID();
    const now = this.runtime.now();
    const expiresAt = new Date(now.getTime() + ENROLLMENT_TTL_MS);
    const store = this.store(correlationId);
    let created: boolean;
    try {
      created = await store.issueEnrollmentToken({
        ...(groupId ? { groupId } : {}),
        id,
        tenantId: actor.tenantId,
        tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
        expiresAt,
        now,
      });
    } catch {
      // Keep database details private while returning a useful, correlatable service error.
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    if (!created) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    try {
      await this.audit(
        actor,
        correlationId,
        'dlp.endpoint.enrollment_token_created',
        { type: 'dlp_endpoint', id },
        {
          expiresAt: expiresAt.toISOString(),
        },
      );
    } catch {
      // Do not leave a valid, untracked enrollment secret if durable audit is unavailable.
      await store
        .cancelEnrollment({ tenantId: actor.tenantId, id, at: this.runtime.now() })
        .catch(() => false);
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    return { correlationId, id, token, expiresAt: expiresAt.toISOString() };
  }

  @Get('installers/:platform')
  @Header('Cache-Control', 'private, no-store')
  public async downloadInstaller(
    @Req() request: IncomingRequest,
    @Param('platform') platform: string,
    @Res({ passthrough: true }) reply: OutgoingReply,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure');
    if (!INSTALLER_PLATFORMS.has(platform))
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    // Siempre el instalador gráfico (.exe, .pkg o .run), nunca el ZIP del paquete.
    const filename = dlpInstallerFileName(platform as DlpPackagePlatform);
    let bytes: Buffer;
    try {
      bytes = await readFile(join(INSTALLER_DIR, filename));
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    reply.header('X-Content-SHA256', createHash('sha256').update(bytes).digest('hex'));
    await this.audit(
      actor,
      correlationId,
      'dlp.installer.requested',
      { type: 'dlp_installer', id: platform },
      {
        filename,
        bytes: bytes.byteLength,
      },
    );
    return new StreamableFile(bytes, {
      type: DLP_INSTALLER_MEDIA_TYPE[dlpInstallerKind(platform as DlpPackagePlatform)],
      disposition: `attachment; filename="${filename}"`,
      length: bytes.byteLength,
    });
  }

  /**
   * Lets the connection wizard detect the endpoint without exposing other tokens. The row id is
   * shared by the token and the endpoint it becomes, so `connected` names the new endpoint.
   */
  @Get('enrollment-tokens/:id')
  @Header('Cache-Control', 'no-store')
  public async enrollmentStatus(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure');
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const row = await this.store(correlationId).enrollment({ tenantId: actor.tenantId, id });
    if (!row) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const now = this.runtime.now();
    if (row.enrolledAt) {
      return {
        correlationId,
        id,
        state: row.revokedAt ? 'revoked' : 'connected',
        expiresAt: row.enrollmentExpiresAt.toISOString(),
        endpoint: {
          id: row.id,
          hostname: row.hostname,
          enrolledAt: row.enrolledAt.toISOString(),
          lastSeenAt: row.lastSeenAt?.toISOString() ?? null,
        },
      };
    }
    return {
      correlationId,
      id,
      state: row.enrollmentExpiresAt.getTime() <= now.getTime() ? 'expired' : 'waiting',
      expiresAt: row.enrollmentExpiresAt.toISOString(),
      endpoint: null,
    };
  }

  /**
   * Withdraws an unused installation key. No recent sign-in is required: cancelling only reduces
   * access, and blocking it would leave a valid key alive for up to 30 minutes.
   */
  @Post('enrollment-tokens/:id/cancel')
  public async cancelEnrollmentToken(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const cancelled = await this.store(correlationId).cancelEnrollment({
      tenantId: actor.tenantId,
      id,
      at: this.runtime.now(),
    });
    if (!cancelled) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.enrollment_token_cancelled',
      { type: 'dlp_endpoint', id },
      {},
    );
    return { correlationId, id, cancelled: true };
  }

  /**
   * Revokes an endpoint credential. `confirmHostname` (optional) is the hostname the admin typed in
   * the console's confirmation dialog: when present it must equal the stored hostname exactly, so a
   * stale row or a mistyped id cannot revoke a different machine. It stays optional so an older
   * dashboard plugin (deployed separately from the API) and scripted callers keep working during a
   * rolling upgrade; the audit records whether the hostname was confirmed.
   */
  @Post('endpoints/:id/revoke')
  public async revokeEndpoint(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body?: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const confirmHostname = isRecord(body) ? body['confirmHostname'] : undefined;
    if (confirmHostname !== undefined) {
      if (typeof confirmHostname !== 'string' || !MAX_HOSTNAME.test(confirmHostname)) {
        throw new ApiError('VALIDATION_FAILED', correlationId, ['confirmHostname']);
      }
      const row = await this.store(correlationId).enrollment({ tenantId: actor.tenantId, id });
      if (!row || !row.enrolledAt || row.revokedAt)
        throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
      if (row.hostname !== confirmHostname) {
        throw new ApiError('VALIDATION_FAILED', correlationId, ['confirmHostname']);
      }
    }
    const revoked = await this.store(correlationId).revokeEndpoint({
      tenantId: actor.tenantId,
      id,
      at: this.runtime.now(),
    });
    if (!revoked) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.revoked',
      { type: 'dlp_endpoint', id },
      { hostnameConfirmed: confirmHostname !== undefined },
    );
    return { correlationId, id, revoked: true };
  }

  @Post('agent/enroll')
  public async enrollAgent(@Req() request: IncomingRequest, @Body() body: unknown) {
    const correlationId = correlationIdOf(request);
    const token = bearer(request);
    if (!token || !isRecord(body)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const hostname = body['hostname'];
    const agentId = body['agentId'];
    if (
      typeof hostname !== 'string' ||
      !MAX_HOSTNAME.test(hostname) ||
      typeof agentId !== 'string' ||
      !AGENT_ID.test(agentId)
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['hostname', 'agentId']);
    }
    const endpointCredential = randomBytes(32).toString('base64url');
    const endpoint = await this.store(correlationId).enrollEndpoint({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      credentialHash: createHash('sha256').update(endpointCredential, 'utf8').digest('hex'),
      hostname,
      agentId,
      at: this.runtime.now(),
    });
    if (!endpoint) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: this.runtime.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: 'system:ferrispector-agent', type: 'service' },
      action: 'dlp.endpoint.enrolled',
      resource: { type: 'dlp_endpoint', id: endpoint.id },
      outcome: 'succeeded',
      correlationId,
      metadata: { hostname, agentId },
    });
    return {
      correlationId,
      endpointId: endpoint.id,
      endpointCredential,
      enrolledAt: endpoint.enrolledAt?.toISOString(),
    };
  }

  private async agentRelease(request: IncomingRequest) {
    const { correlationId } = await this.agent(request, false);
    const platform = reportedAgentVersion(request)?.agentPlatform;
    if (!platform) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const catalog = await readDlpPackageCatalog(INSTALLER_DIR);
    const item = catalog.items.find(entry => entry.platform === platform && entry.accepted);
    return { item, correlationId };
  }

  @Get('agent/update')
  @Header('Cache-Control', 'no-store')
  public async agentUpdate(@Req() request: IncomingRequest) {
    const { item } = await this.agentRelease(request);
    return { release: item ? { version: item.productVersion, sha256: item.packageSha256 } : null };
  }

  @Get('agent/update/:digest')
  @Header('Cache-Control', 'no-store')
  public async agentUpdatePackage(@Req() request: IncomingRequest, @Param('digest') digest: string) {
    const { item, correlationId } = await this.agentRelease(request);
    if (!item || digest !== item.packageSha256) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const bytes = await readFile(join(INSTALLER_DIR, `RabbitDLP-${item.platform}.zip`));
    if (createHash('sha256').update(bytes).digest('hex') !== digest) {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    return new StreamableFile(bytes, { type: 'application/zip', length: bytes.length });
  }

  @Get('agent/policy')
  @Header('Cache-Control', 'no-store')
  public async getAgentPolicy(@Req() request: IncomingRequest) {
    const { correlationId, endpoint } = await this.agent(request);
    const store = this.store(correlationId);
    const known = request.headers['x-rabbitdlp-policy-revision'];
    if (known === String(endpoint.appliedRevision) && endpoint.policyVersion && store.desiredRevision) {
      const desired = await store.desiredRevision(endpoint.tenantId, endpoint.id);
      if (desired === endpoint.appliedRevision) return { correlationId, revision: desired, unchanged: true };
    }
    const row = store.effectivePolicy
      ? await store.effectivePolicy(endpoint.tenantId, endpoint.id)
      : await store.policy(endpoint.tenantId);
    const policy = currentPolicy(row, correlationId);
    // Agents issued before these rules were introduced reject any unknown ID in enabledRuleIds.
    const enabledRuleIds = policy.enabledRuleIds.filter(
      (id) => id !== DLP_EIGHT_DIGITS_RULE_ID && id !== DLP_SHORT_PASSWORD_RULE_ID,
    );
    return {
      correlationId,
      ...policy,
      enabledRuleIds,
      extendedEnabledRuleIds: policy.enabledRuleIds.filter((id) => id === DLP_EIGHT_DIGITS_RULE_ID),
      detectOnlyRuleIds: policy.enabledRuleIds.filter((id) => id === DLP_SHORT_PASSWORD_RULE_ID),
    };
  }

  /**
   * Lightweight liveness signal for long scans. Policy reads and acknowledgements also refresh
   * lastSeenAt, but they run in the scanner's work loop and cannot guarantee a heartbeat while a
   * single large file is being inspected.
   */
  @Post('agent/heartbeat')
  @Header('Cache-Control', 'no-store')
  public async heartbeatAgent(@Req() request: IncomingRequest) {
    const { correlationId, endpoint } = await this.agent(request);
    return {
      correlationId,
      endpointId: endpoint.id,
      receivedAt: this.runtime.now().toISOString(),
    };
  }

  @Post('agent/ack')
  public async acknowledgePolicy(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { correlationId, endpoint } = await this.agent(request);
    const usb = isRecord(body) && isRecord(body['usbControl']) ? body['usbControl'] : undefined;
    const allowedUsbStatuses = [
      'disabled',
      'active',
      'pending',
      'unsupported',
      'conflict',
      'error',
      'not-applicable',
    ] as const;
    const allowedUsbCodes = [
      'POLICY_DISABLED',
      'POLICY_ACTIVE',
      'POLICY_PENDING',
      'WINDOWS_UNSUPPORTED',
      'DEFENDER_UNAVAILABLE',
      'DEFENDER_POLICY_CONFLICT',
      'DEFENDER_APPLY_FAILED',
      'LOCAL_POLICY_ACTIVE',
      'LOCAL_POLICY_CONFLICT',
      'LOCAL_APPLY_FAILED',
      'NOT_WINDOWS',
    ] as const;
    if (
      !isRecord(body) ||
      typeof body['revision'] !== 'number' ||
      !Number.isInteger(body['revision']) ||
      body['revision'] < 0 ||
      typeof body['policyVersion'] !== 'string' ||
      !POLICY_VERSION.test(body['policyVersion']) ||
      !usb ||
      typeof usb['status'] !== 'string' ||
      !(allowedUsbStatuses as readonly string[]).includes(usb['status']) ||
      !(
        usb['code'] === null ||
        (typeof usb['code'] === 'string' &&
          (allowedUsbCodes as readonly string[]).includes(usb['code']))
      )
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, [
        'revision',
        'policyVersion',
        'usbControl',
      ]);
    }
    // Resumen de escaneo opcional (agentes anteriores no lo envían). Si no cumple el contrato se
    // descarta y el acuse sigue: rechazarlo dejaría al equipo sin confirmar la política.
    const rawScan = body['scanSummary'];
    const scanSummary =
      rawScan === undefined || rawScan === null
        ? undefined
        : scanSummaryOf(rawScan, this.runtime.now());
    const scanSummaryResult =
      rawScan === undefined || rawScan === null ? 'absent' : scanSummary ? 'accepted' : 'rejected';
    const store = this.store(correlationId);
    const policy = currentPolicy(
      store.effectivePolicy
        ? await store.effectivePolicy(endpoint.tenantId, endpoint.id)
        : await store.policy(endpoint.tenantId),
      correlationId,
    );
    if (body['revision'] !== policy.revision || body['policyVersion'] !== policy.policyVersion) {
      throw new ApiError('STATE_CONFLICT', correlationId);
    }
    // Un equipo con un agente anterior, o que no pudo activar el cifrado, sigue «pendiente».
    const pendingRuleIds = (
      [
        [DLP_EIGHT_DIGITS_RULE_ID, 'extendedAppliedRuleIds'],
        [DLP_SHORT_PASSWORD_RULE_ID, 'detectOnlyAppliedRuleIds'],
      ] as const
    ).flatMap(([id, field]) => {
      const applied = body[field];
      const confirmed = Array.isArray(applied) && applied.length === 1 && applied[0] === id;
      return policy.enabledRuleIds.includes(id) && !confirmed ? [id] : [];
    });
    const protection = isRecord(body['egressProtection']) ? body['egressProtection'] : {};
    const protectionStatus = protection['status'];
    const protectionCode = protection['code'];
    if (
      typeof protectionStatus === 'string' &&
      (EGRESS_PROTECTION_STATUSES as readonly string[]).includes(protectionStatus)
    ) {
      await store.recordEgressProtection?.({
        endpointId: endpoint.id,
        tenantId: endpoint.tenantId,
        status: protectionStatus,
        code:
          typeof protectionCode === 'string' && EGRESS_PROTECTION_CODE.test(protectionCode)
            ? protectionCode
            : null,
        at: this.runtime.now(),
      });
    }
    const protectionPending =
      policy.egressProtection.mode === 'egress' &&
      protection['status'] !== 'active' &&
      protection['status'] !== 'not-applicable';
    if (pendingRuleIds.length || protectionPending) {
      return {
        correlationId,
        appliedRevision: endpoint.appliedRevision,
        policyVersion: endpoint.policyVersion,
        ...(pendingRuleIds.length ? { pendingRuleIds } : {}),
        ...(protectionPending ? { pendingEgressProtection: true } : {}),
      };
    }
    const saved = await this.store(correlationId).acknowledgePolicy({
      endpointId: endpoint.id,
      tenantId: this.runtime.tenantId,
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControlStatus: usb['status'] as (typeof allowedUsbStatuses)[number],
      usbControlCode: usb['code'] as string | null,
      ...(scanSummary ? { scanSummary } : {}),
      at: this.runtime.now(),
    });
    if (!saved) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return {
      correlationId,
      appliedRevision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControlStatus: usb['status'],
      scanSummary: scanSummaryResult,
    };
  }
}
