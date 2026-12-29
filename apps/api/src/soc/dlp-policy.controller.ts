import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';
import {
  Body,
  Controller,
  Get,
  Header,
  HttpException,
  Inject,
  Optional,
  Param,
  Post,
  Put,
  Req,
  Res,
  StreamableFile,
} from '@nestjs/common';
import { createReadStream } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';

import { recordAudit } from '@b89/audit';
import { API_ERROR_CATALOG, apiError } from '@b89/contracts';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import { ApiError } from '../http/api-error.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import {
  DLP_ARCHITECTURES,
  DLP_BYPASS_CONTROLS,
  DLP_CHASSIS_TYPES,
  DLP_GROUP_MOVE_MAXIMUM,
  DLP_GROUPS_MAXIMUM,
  DLP_OS_FAMILIES,
  type DlpArchitecture,
  type DlpBypassControl,
  type DlpBypassRecord,
  type DlpChassisType,
  type DlpDeviceFacts,
  type DlpEndpointRecord,
  type DlpOsFamily,
} from '../runtime/dlp-policy-store.js';
import { correlationIdOf } from '../http/request-context.js';
import {
  DISABLED_EGRESS_CONTROL,
  endpointImpact,
  policyDiff,
  recoveryPlan,
  type DlpEgressControl,
  type DlpPolicyDocument,
} from './dlp-policy-preview.js';
import { DISABLED_DETECTION_DEPTH, parseDetectionDepth } from './dlp-detection-depth.js';
import {
  AGENT_PACKAGE_MEDIA_TYPE,
  AgentPackageSource,
  agentUpdateSettings,
  compareAgentVersions,
} from './dlp-agent-update.js';
import {
  DEFAULT_DLP_PACKAGES_DIRECTORY,
  DLP_PACKAGES_DIRECTORY,
  DLP_INSTALLER_MEDIA_TYPE,
  DLP_PACKAGE_PLATFORMS,
  type DlpPackagePlatform,
  dlpInstallerFileName,
  dlpInstallerKind,
  fileDigest,
  readDlpPackageCatalog,
} from './dlp-packages.controller.js';
import {
  DLP_PROVISIONING_TARGETS,
  controlPlaneOrigin,
  provisionedInstallerFileName,
} from './dlp-provisioning.js';
import { agentVersionView, reportedAgentVersion } from './dlp-agent-version.js';
import {
  planTaggedInstaller,
  taggedInstallerStream,
  type TaggedInstallerPlan,
} from './dlp-installer-tag.js';
import { lastScanView, scanSummaryOf } from './dlp-scan-summary.js';
import { needsRecentAuth } from './notification-channels.controller.js';
import { mutatingActor, readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';
import {
  DLP_TEXT_FINGERPRINT_COMMAND,
  fingerprintWithProtect,
  textCatalogOf,
} from './dlp-text-fingerprint.js';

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
/**
 * Autorización de un solo uso que viaja en el nombre del instalador descargado (docs/33). Vence
 * antes que cualquier credencial: por defecto 8 h, como máximo 24 h, y se consume al inscribir.
 */
const PROVISIONING_TTL_DEFAULT_HOURS = 24;
/** Un instalador sirve para varios equipos durante, como máximo, 7 días. */
const PROVISIONING_TTL_MAX_HOURS = 7 * 24;
const PROVISIONING_ENROLLMENTS_DEFAULT = 50;
const PROVISIONING_ENROLLMENTS_MAX = 1_000;
const DISPLAY_NAME_MAX = 64;
/**
 * Ticket de descarga de un clic: el navegador abre la URL y su gestor de descargas recibe el
 * instalador en streaming de inmediato, sin cargarlo antes en la memoria de la página. Un solo uso,
 * ligado a la sesión que lo pidió, y vence en 2 minutos. Vive en el proceso (el nodo corre una
 * réplica de la API); un ticket desconocido o vencido responde 404.
 */
const DOWNLOAD_TICKET_TTL_MS = 2 * 60_000;
const DOWNLOAD_TICKET_MAXIMUM = 200;
const DOWNLOAD_TICKET = /^[0-9a-f]{64}$/u;

interface DownloadTicket {
  readonly sessionId: string;
  readonly path: string;
  readonly filename: string;
  readonly sha256: string;
  readonly size: number;
  readonly mediaType: string;
  readonly expiresAt: number;
  /** Instalador de Windows con la autorización grabada dentro (docs/33). */
  readonly tag?: TaggedInstallerPlan | undefined;
}
const OS_VERSION = /^[A-Za-z0-9 ._()+-]{1,64}$/u;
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
/** Permiso temporal: de 1 minuto a 8 horas (la base de datos impone el mismo tope). */
export const DLP_BYPASS_MAX_MINUTES = 480;
const BYPASS_REASON_MIN = 5;
const BYPASS_REASON_MAX = 500;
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

/** Revisión del borrador de grupo (`draftRevision`), mismo rango que `expectedRevision`. */
function draftRevisionOf(body: unknown, correlationId: string): number {
  const value = isRecord(body) ? body['draftRevision'] : undefined;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 2_000_000_000) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['draftRevision']);
  }
  return value;
}

/** Un id de grupo que no es un UUID no puede existir: se trata como recurso inaccesible. */
function groupIdOf(value: string, correlationId: string): string {
  if (!UUID.test(value)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
  return value.toLowerCase();
}

function groupNameOf(body: unknown, correlationId: string): string {
  const raw = isRecord(body) ? body['name'] : undefined;
  const name = typeof raw === 'string' ? raw.trim().replace(/\s+/gu, ' ') : '';
  // Sin caracteres de control: el nombre se muestra en la consola y en la auditoría.
  if (!name || name.length > 80 || /[\u0000-\u001f\u007f]/u.test(name)) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['name']);
  }
  return name;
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
  // EDM, shingling y OCR: ausente = apagados. Un catálogo o una ruta invalidan el documento.
  const detectionDepth = parseDetectionDepth(value['detectionDepth']);
  if (!detectionDepth) return invalid('detectionDepth');
  // Contención en zonas de salida (docs/33). Ausente = apagada (documentos anteriores).
  const rawEgress = value['egressControl'];
  let egressControl: DlpEgressControl = DISABLED_EGRESS_CONTROL;
  if (rawEgress !== undefined && rawEgress !== null) {
    if (
      !isRecord(rawEgress) ||
      typeof rawEgress['enabled'] !== 'boolean' ||
      !Array.isArray(rawEgress['zones']) ||
      rawEgress['zones'].length < 1 ||
      rawEgress['zones'].length > 3 ||
      rawEgress['zones'].some(
        (zone) => zone !== 'usb' && zone !== 'cloud' && zone !== 'clipboard',
      ) ||
      new Set(rawEgress['zones']).size !== rawEgress['zones'].length ||
      (rawEgress['action'] !== 'quarantine' && rawEgress['action'] !== 'alert')
    ) {
      return invalid('egressControl');
    }
    egressControl = {
      enabled: rawEgress['enabled'],
      zones: [...(rawEgress['zones'] as ('usb' | 'cloud' | 'clipboard')[])].sort(),
      action: rawEgress['action'],
    };
  }
  if (quarantineExactFingerprints && fingerprints.size === 0)
    return invalid('quarantineExactFingerprints');
  // Nombres de los documentos protegidos: solo de huellas presentes; los de huellas quitadas se
  // descartan para que «Quitar» no exija limpiar dos listas.
  const rawNames = value['fingerprintNames'];
  const fingerprintNames: Record<string, string> = {};
  if (rawNames !== undefined && rawNames !== null) {
    if (!isRecord(rawNames)) return invalid('fingerprintNames');
    for (const [hash, name] of Object.entries(rawNames)) {
      if (typeof name !== 'string') return invalid('fingerprintNames');
      const clean = name
        .replace(/[\u0000-\u001f\u007f]/gu, '')
        .trim()
        .slice(0, 255);
      if (fingerprints.has(hash) && clean) fingerprintNames[hash] = clean;
    }
  }
  const textCatalog = textCatalogOf(
    value['fingerprintsTextV1'],
    value['fingerprintTextNames'],
    invalid,
  );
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
    ...(Object.keys(fingerprintNames).length > 0 ? { fingerprintNames } : {}),
    ...(textCatalog !== undefined ? textCatalog : {}),
    quarantineExactFingerprints,
    egressControl,
    detectionDepth,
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
      fingerprintNames: body['fingerprintNames'],
      fingerprintsTextV1: body['fingerprintsTextV1'],
      fingerprintTextNames: body['fingerprintTextNames'],
      quarantineExactFingerprints: body['quarantineExactFingerprints'],
      egressControl: body['egressControl'],
      detectionDepth: body['detectionDepth'],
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
 * Un cliente anterior no envía `fingerprintsTextV1`. El PUT reemplaza el documento entero:
 * si se omite el campo, se conserva el catálogo ya publicado (incluido `[]`). Enviarlo,
 * aunque vacío, es la forma de vaciar el catálogo que reciben los equipos.
 */
function carryTextCatalog(
  document: DlpPolicyDocument,
  body: unknown,
  previous: DlpPolicyDocument | undefined,
): DlpPolicyDocument {
  if (isRecord(body) && Object.hasOwn(body, 'fingerprintsTextV1')) return document;
  if (!previous || previous.fingerprintsTextV1 === undefined) return document;
  const names = previous.fingerprintTextNames;
  return {
    ...document,
    fingerprintsTextV1: [...previous.fingerprintsTextV1],
    ...(names && Object.keys(names).length > 0 ? { fingerprintTextNames: { ...names } } : {}),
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

/** Resumen auditable de una política publicada (sin huellas ni SIDs). */
function policyAuditMetadata(
  policy: DlpPolicyDocument & { readonly revision: number },
): Record<string, string | number | boolean | null> {
  return {
    revision: policy.revision,
    policyVersion: policy.policyVersion,
    enabledRuleIds: policy.enabledRuleIds.join(',').slice(0, 1_000),
    enabledRuleCount: policy.enabledRuleIds.length,
    fingerprintCount: policy.fingerprintsSha256.length,
    textFingerprintCount: policy.fingerprintsTextV1?.length ?? 0,
    quarantineExactFingerprints: policy.quarantineExactFingerprints,
    usbControlEnabled: policy.usbControl.enabled,
    usbControlEngine: policy.usbControl.engine,
    usbControlAccess: policy.usbControl.access,
    usbAllowedGroupCount: policy.usbControl.allowedGroups.length,
    egressEnabled: policy.egressControl?.enabled ?? false,
    egressZones: (policy.egressControl?.zones ?? []).join(','),
    egressAction: policy.egressControl?.action ?? 'quarantine',
    egressProtectionMode: policy.egressProtection.mode,
    egressProtectionRecipient: policy.egressProtection.recipient,
    egressRootCount: policy.egressProtection.egressRoots.length,
    detectionDepthEdm: policy.detectionDepth?.edm.enabled ?? false,
    detectionDepthShingling: policy.detectionDepth?.shingling.enabled ?? false,
    detectionDepthOcr: policy.detectionDepth?.ocr.enabled ?? false,
  };
}

/**
 * Qué incluye una política, para el mapa de grupos de la consola: reglas, cuántos documentos
 * protege (sin las huellas), cuarentena y modo USB (sin grupos ni SIDs).
 */
function policyMap(policy: DlpPolicyDocument) {
  return {
    policyVersion: policy.policyVersion,
    enabledRuleIds: [...policy.enabledRuleIds],
    fingerprintCount: policy.fingerprintsSha256.length,
    textFingerprintCount: policy.fingerprintsTextV1?.length ?? 0,
    quarantineExactFingerprints: policy.quarantineExactFingerprints,
    egressControl: policy.egressControl ?? DISABLED_EGRESS_CONTROL,
    usbControl: {
      enabled: policy.usbControl.enabled,
      engine: policy.usbControl.engine,
      access: policy.usbControl.access,
    },
  };
}

function defaultPolicy(): DlpPolicyDocument {
  return {
    policyVersion: DEFAULT_POLICY_VERSION,
    enabledRuleIds: [...DEFAULT_ENABLED_RULE_IDS],
    fingerprintsSha256: [],
    quarantineExactFingerprints: false,
    egressControl: DISABLED_EGRESS_CONTROL,
    detectionDepth: DISABLED_DETECTION_DEPTH,
    usbControl: { ...DISABLED_USB_CONTROL, allowedGroups: [] },
    egressProtection: { ...DISABLED_EGRESS_PROTECTION, egressRoots: [] },
  };
}

/**
 * Zonas de salida que entiende cada agente. Los agentes de Linux y macOS hasta 1.4.4 rechazaban la
 * política completa ante una zona desconocida, y el bloqueo de copiar y pegar existe en Windows
 * desde 1.4.4: a los demás no se les envía «clipboard».
 */
const CLIPBOARD_MIN_VERSION: Readonly<Record<string, string>> = { windows: '1.4.4' };

function egressForAgent(
  egress: DlpEgressControl | undefined,
  reported:
    | { readonly agentVersion?: string | undefined; readonly agentPlatform?: string | undefined }
    | undefined,
): DlpEgressControl {
  const control = egress ?? DISABLED_EGRESS_CONTROL;
  if (!control.zones.includes('clipboard')) return control;
  const family = reported?.agentPlatform?.split('-')[0] ?? '';
  const minimum = CLIPBOARD_MIN_VERSION[family];
  const supported =
    minimum !== undefined &&
    reported?.agentVersion !== undefined &&
    (compareAgentVersions(reported.agentVersion, minimum) ?? -1) >= 0;
  return supported
    ? control
    : { ...control, zones: control.zones.filter((zone) => zone !== 'clipboard') };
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

/** Vigente: ni terminado a mano ni vencido. */
function activeBypass(
  bypass: DlpBypassRecord | null | undefined,
  now: Date,
): DlpBypassRecord | null {
  if (!bypass || bypass.endedAt || bypass.expiresAt.getTime() <= now.getTime()) return null;
  return bypass;
}

/**
 * Vista para la consola. `applied` es el acuse del agente; un agente anterior a esta función nunca
 * lo envía, así que la consola puede distinguir «pendiente en el equipo» de «aplicado».
 */
function bypassView(bypass: DlpBypassRecord | null | undefined, now: Date) {
  if (!bypass) return null;
  const state = bypass.endedAt
    ? 'ended'
    : bypass.expiresAt.getTime() <= now.getTime()
      ? 'expired'
      : 'active';
  return {
    id: bypass.id,
    controls: [...bypass.controls],
    reason: bypass.reason,
    grantedBy: bypass.grantedBy,
    grantedAt: bypass.grantedAt.toISOString(),
    expiresAt: bypass.expiresAt.toISOString(),
    endedAt: bypass.endedAt?.toISOString() ?? null,
    state,
    applied: bypass.acknowledgedAt !== null,
    acknowledgedAt: bypass.acknowledgedAt?.toISOString() ?? null,
    remainingSeconds:
      state === 'active' ? Math.ceil((bypass.expiresAt.getTime() - now.getTime()) / 1_000) : 0,
  };
}

function parseBypassGrant(body: unknown, correlationId: string) {
  if (!isRecord(body)) throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
  const controls = body['controls'];
  if (
    !Array.isArray(controls) ||
    controls.length < 1 ||
    controls.length > DLP_BYPASS_CONTROLS.length ||
    controls.some(
      (c) => typeof c !== 'string' || !(DLP_BYPASS_CONTROLS as readonly string[]).includes(c),
    ) ||
    new Set(controls).size !== controls.length
  ) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['controls']);
  }
  const minutes = body['durationMinutes'];
  if (
    typeof minutes !== 'number' ||
    !Number.isInteger(minutes) ||
    minutes < 1 ||
    minutes > DLP_BYPASS_MAX_MINUTES
  ) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['durationMinutes']);
  }
  const reason = typeof body['reason'] === 'string' ? body['reason'].trim() : '';
  if (
    reason.length < BYPASS_REASON_MIN ||
    reason.length > BYPASS_REASON_MAX ||
    /[\u0000-\u001f\u007f]/u.test(reason)
  ) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['reason']);
  }
  const confirmHostname = body['confirmHostname'];
  if (
    confirmHostname !== undefined &&
    (typeof confirmHostname !== 'string' || !MAX_HOSTNAME.test(confirmHostname))
  ) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['confirmHostname']);
  }
  // Orden canónico: usb antes que quarantine.
  const ordered = DLP_BYPASS_CONTROLS.filter((c) =>
    (controls as string[]).includes(c),
  ) as DlpBypassControl[];
  return {
    controls: ordered,
    durationMinutes: minutes,
    reason,
    confirmHostname: confirmHostname as string | undefined,
  };
}

/**
 * Datos del equipo que declara un instalador ≥ 1.4. Ausentes = instalador anterior (se aceptan).
 * Presentes pero inválidos = 400: el instalador nuevo nunca los manda mal y no se guarda basura.
 * El alias es texto libre visible (sin controles); nunca sustituye al hostname real.
 */
function deviceFactsOf(value: unknown, correlationId: string): DlpDeviceFacts | undefined {
  if (value === undefined || value === null) return undefined;
  const invalid = (field: string): never => {
    throw new ApiError('VALIDATION_FAILED', correlationId, [`device.${field}`]);
  };
  if (!isRecord(value)) return invalid('');
  const rawName = value['displayName'];
  let displayName: string | null = null;
  if (rawName !== undefined && rawName !== null && rawName !== '') {
    if (typeof rawName !== 'string') return invalid('displayName');
    const name = rawName.trim().replace(/\s+/gu, ' ');
    if (
      name.length < 1 ||
      name.length > DISPLAY_NAME_MAX ||
      /[\u0000-\u001f\u007f<>]/u.test(name)
    ) {
      return invalid('displayName');
    }
    displayName = name;
  }
  const osFamily = value['osFamily'] ?? 'unknown';
  if (typeof osFamily !== 'string' || !(DLP_OS_FAMILIES as readonly string[]).includes(osFamily)) {
    return invalid('osFamily');
  }
  const rawVersion = value['osVersion'];
  let osVersion: string | null = null;
  if (rawVersion !== undefined && rawVersion !== null && rawVersion !== '') {
    if (typeof rawVersion !== 'string' || !OS_VERSION.test(rawVersion.trim())) {
      return invalid('osVersion');
    }
    osVersion = rawVersion.trim();
  }
  const architecture = value['architecture'] ?? 'unknown';
  if (
    typeof architecture !== 'string' ||
    !(DLP_ARCHITECTURES as readonly string[]).includes(architecture)
  ) {
    return invalid('architecture');
  }
  const chassisType = value['chassisType'] ?? 'unknown';
  if (
    typeof chassisType !== 'string' ||
    !(DLP_CHASSIS_TYPES as readonly string[]).includes(chassisType)
  ) {
    return invalid('chassisType');
  }
  return {
    displayName,
    osFamily: osFamily as DlpOsFamily,
    osVersion,
    architecture: architecture as DlpArchitecture,
    chassisType: chassisType as DlpChassisType,
  };
}

function connectionNoticeView(endpoint: DlpEndpointRecord) {
  const notice = endpoint.connectionNotice;
  if (!notice) return null;
  return {
    state: notice.state,
    attempts: notice.attempts,
    sentAt: notice.sentAt?.toISOString() ?? null,
    lastError: notice.lastError,
  };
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
  private readonly packages: AgentPackageSource;
  /** Directorio de instaladores (el de la imagen; las pruebas lo sustituyen). */
  private readonly installerDirectory: string;
  private readonly textFingerprintCommand: string;
  private readonly protectEnv: { readonly PATH: string; readonly SYSTEMROOT?: string };
  private readonly downloadTickets = new Map<string, DownloadTicket>();

  public constructor(
    @Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime,
    @Optional() @Inject(DLP_PACKAGES_DIRECTORY) packagesDirectory?: string,
    @Optional() @Inject(DLP_TEXT_FINGERPRINT_COMMAND) textFingerprintCommand?: string,
  ) {
    this.installerDirectory = packagesDirectory ?? INSTALLER_DIR;
    this.packages = new AgentPackageSource(this.installerDirectory, () => this.runtime.now());
    this.textFingerprintCommand =
      textFingerprintCommand ?? runtime.environment['RABBITDLP_PROTECT'] ?? 'rabbitdlp-protect';
    this.protectEnv = {
      PATH: runtime.environment['PATH'] ?? '',
      ...(runtime.environment['SYSTEMROOT']
        ? { SYSTEMROOT: runtime.environment['SYSTEMROOT'] }
        : {}),
    };
  }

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
    // Sin latido (consulta de actualización) tampoco se registra la versión declarada.
    const reported = recordHeartbeat ? reportedAgentVersion(request) : undefined;
    const endpoint = await this.store(correlationId).endpointByToken({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      ...(recordHeartbeat ? {} : { recordHeartbeat: false }),
      at: this.runtime.now(),
      ...(reported
        ? { agentVersion: reported.agentVersion, agentPlatform: reported.agentPlatform }
        : {}),
    });
    if (!endpoint) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    if (!endpoint.firstContactAt) await this.firstContact(endpoint, correlationId);
    return { correlationId, endpoint, reported };
  }

  /**
   * Primer contacto autenticado con la credencial propia del equipo: deja constancia y encola el
   * aviso de Teams «equipo conectado» (docs/33), separado de las alertas del SOC. La base lo
   * deduplica; un fallo aquí nunca rechaza la petición del agente (el siguiente contacto reintenta
   * mientras `first_contact_at` siga vacío).
   */
  private async firstContact(endpoint: DlpEndpointRecord, correlationId: string) {
    const store = this.store(correlationId);
    let first = false;
    try {
      first = await store.recordFirstContact({
        tenantId: endpoint.tenantId,
        endpointId: endpoint.id,
        at: this.runtime.now(),
      });
    } catch {
      return;
    }
    if (!first) return;
    this.runtime.kickDlpLifecycleNotices?.();
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: endpoint.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: 'system:ferrispector-agent', type: 'service' },
      action: 'dlp.endpoint.first_contact',
      resource: { type: 'dlp_endpoint', id: endpoint.id },
      outcome: 'succeeded',
      correlationId,
      metadata: {
        hostname: endpoint.hostname,
        enrollmentSource: endpoint.enrollmentSource ?? 'console',
      },
    }).catch(() => undefined);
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

  // ---------------------------------------------------------- grupos de política (docs/32)
  // Un equipo pertenece como máximo a un grupo; sin grupo recibe la política base. Publicar exige
  // la revisión, el borrador y la huella de membresía que vio la vista previa (409 si cambiaron).

  @Get('groups')
  @Header('Cache-Control', 'no-store')
  public async groups(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const store = this.store(correlationId);
    const [rows, base] = await Promise.all([
      store.groups(actor.tenantId),
      store.policy(actor.tenantId),
    ]);
    const items = rows.map(({ document, ...group }) => {
      let policy: ReturnType<typeof policyMap> | null = null;
      // Un documento ilegible no debe ocultar la lista: el grupo se muestra sin su mapa.
      try {
        policy = document == null ? null : policyMap(documentOf(document, correlationId));
      } catch {
        policy = null;
      }
      return { ...group, policy };
    });
    return {
      correlationId,
      items,
      base: policyMap(currentPolicy(base, correlationId)),
      maximum: DLP_GROUPS_MAXIMUM,
    };
  }

  @Post('groups')
  public async createGroup(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const name = groupNameOf(body, correlationId);
    // Política inicial opcional: se valida antes de crear para no dejar un grupo a medias.
    const rawPolicy = isRecord(body) ? body['policy'] : undefined;
    let document: DlpPolicyDocument | null = null;
    if (rawPolicy !== undefined && rawPolicy !== null) {
      if (!isRecord(rawPolicy)) throw new ApiError('VALIDATION_FAILED', correlationId, ['policy']);
      document = parsePolicyUpdate({ ...rawPolicy, expectedRevision: 0 }, correlationId).document;
    }
    const id = randomUUID();
    const store = this.store(correlationId);
    const at = this.runtime.now();
    const created = await store.createGroup({
      tenantId: actor.tenantId,
      id,
      name,
      actor: actor.subjectId,
      at,
    });
    // Nombre repetido entre los activos o tope de grupos alcanzado.
    if (!created) throw new ApiError('STATE_CONFLICT', correlationId, ['name']);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.created',
      { type: 'dlp_group', id },
      { name, initialPolicy: document !== null },
    );
    if (document === null) return { correlationId, id, name, inherited: true };

    // Grupo recién creado y sin equipos: se publica con su alcance vacío y la revisión vigente.
    const [row, detail] = await Promise.all([
      store.groupPolicy(actor.tenantId, id),
      store.groupDetail(actor.tenantId, id),
    ]);
    const published =
      row !== undefined &&
      detail !== undefined &&
      (await store.publishGroup({
        tenantId: actor.tenantId,
        id,
        document,
        expectedRevision: currentPolicy(row, correlationId).revision,
        expectedDraftRevision: detail.draftRevision,
        scope: detail.scope,
        actor: actor.subjectId,
        at,
      }));
    // El grupo existe (heredando la base); la consola lo muestra así y se puede publicar después.
    if (!published) throw new ApiError('STATE_CONFLICT', correlationId, ['policy']);
    const view = await this.groupPolicyView(actor, correlationId, id);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.policy_published',
      { type: 'dlp_group', id },
      { ...policyAuditMetadata(view), inherit: false, endpointCount: view.endpointCount },
    );
    return { correlationId, id, name, inherited: false };
  }

  @Put('groups/:id')
  public async editGroup(
    @Req() request: IncomingRequest,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const id = groupIdOf(rawId, correlationId);
    const name = groupNameOf(body, correlationId);
    const archive = isRecord(body) && body['archive'] === true;
    const edited = await this.store(correlationId).editGroup({
      tenantId: actor.tenantId,
      id,
      name,
      archive,
      expectedRevision: expectedRevisionOf(body, correlationId),
    });
    // Revisión vieja, nombre repetido o (al archivar) equipos o claves que aún lo usan.
    if (!edited) throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      archive ? 'dlp.group.archived' : 'dlp.group.renamed',
      { type: 'dlp_group', id },
      { name },
    );
    return { correlationId, id, name, archived: archive };
  }

  @Post('groups/move')
  public async moveMembers(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!isRecord(body) || !Array.isArray(body['members'])) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    }
    const target = body['groupId'];
    const groupId =
      target === null ? null : groupIdOf(typeof target === 'string' ? target : '', correlationId);
    const rawMembers: unknown[] = body['members'];
    if (rawMembers.length === 0 || rawMembers.length > DLP_GROUP_MOVE_MAXIMUM) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    }
    const members = rawMembers.map((item) => {
      if (!isRecord(item) || typeof item['id'] !== 'string' || !UUID.test(item['id'])) {
        throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
      }
      return { id: item['id'].toLowerCase(), revision: expectedRevisionOf(item, correlationId) };
    });
    if (new Set(members.map((member) => member.id)).size !== members.length) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['members']);
    }
    const moved = await this.store(correlationId).moveMembers({
      tenantId: actor.tenantId,
      groupId,
      members,
    });
    // Todo o nada: algún equipo cambió de grupo entretanto, fue revocado o el destino no existe.
    if (!moved) throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.group.members_moved',
      { type: 'dlp_group', id: groupId ?? 'unassigned' },
      { count: members.length, endpointIds: members.map((member) => member.id).join(',') },
    );
    return { correlationId, groupId, moved: members.length };
  }

  @Get('groups/:id/policy')
  @Header('Cache-Control', 'no-store')
  public async getGroupPolicy(@Req() request: IncomingRequest, @Param('id') rawId: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    return this.groupPolicyView(actor, correlationId, groupIdOf(rawId, correlationId));
  }

  @Post('groups/:id/policy/preview')
  @Header('Cache-Control', 'no-store')
  public async previewGroupPolicy(
    @Req() request: IncomingRequest,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    const id = groupIdOf(rawId, correlationId);
    const store = this.store(correlationId);
    const draft = parsePolicyDraft(
      await withPublishedProtection(body, correlationId, () =>
        store.groupPolicy(actor.tenantId, id),
      ),
      correlationId,
    );
    const [row, detail, endpoints] = await Promise.all([
      store.groupPolicy(actor.tenantId, id),
      store.groupDetail(actor.tenantId, id),
      store.endpoints(actor.tenantId),
    ]);
    if (!row || !detail) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const published = currentPolicy(row, correlationId);
    const document = carryTextCatalog(draft.document, body, published);
    const changes = policyDiff(published, document);
    return {
      correlationId,
      scope: detail.scope,
      published: { revision: published.revision, policyVersion: published.policyVersion },
      stale: draft.basedOnRevision !== null && draft.basedOnRevision !== published.revision,
      ...changes,
      impact: endpointImpact(
        endpoints.filter((endpoint) => endpoint.groupId === id),
        published.revision,
        this.runtime.now(),
        DLP_ONLINE_WINDOW_MS,
      ),
    };
  }

  @Put('groups/:id/draft')
  public async saveGroupDraft(
    @Req() request: IncomingRequest,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const id = groupIdOf(rawId, correlationId);
    const draft = parsePolicyDraft(
      await withPublishedProtection(body, correlationId, () =>
        this.store(correlationId).groupPolicy(actor.tenantId, id),
      ),
      correlationId,
    );
    const expectedDraftRevision = draftRevisionOf(body, correlationId);
    const store = this.store(correlationId);
    const [row, detail] = await Promise.all([
      store.groupPolicy(actor.tenantId, id),
      store.groupDetail(actor.tenantId, id),
    ]);
    let previous: DlpPolicyDocument | undefined = row
      ? currentPolicy(row, correlationId)
      : undefined;
    if (detail?.draft != null) {
      try {
        const storedDraft = documentOf(detail.draft, correlationId);
        if (storedDraft.fingerprintsTextV1 !== undefined) previous = storedDraft;
      } catch {
        // Un borrador ilegible no borra el catálogo publicado.
      }
    }
    const document = carryTextCatalog(draft.document, body, previous);
    const saved = await store.saveGroupDraft({
      tenantId: actor.tenantId,
      id,
      document,
      expectedDraftRevision,
    });
    if (!saved) throw new ApiError('STATE_CONFLICT', correlationId);
    await this.audit(actor, correlationId, 'dlp.group.draft_saved', { type: 'dlp_group', id }, {});
    return { correlationId, draftRevision: expectedDraftRevision + 1 };
  }

  /** Publica la política del grupo, o con `inherit: true` lo devuelve a la base. */
  @Put('groups/:id/policy')
  public async publishGroupPolicy(
    @Req() request: IncomingRequest,
    @Param('id') rawId: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const id = groupIdOf(rawId, correlationId);
    if (!isRecord(body) || typeof body['scope'] !== 'string' || body['scope'].length > 64) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['scope']);
    }
    const inherit = body['inherit'] === true;
    const store = this.store(correlationId);
    const current = inherit ? undefined : await store.groupPolicy(actor.tenantId, id);
    const document = inherit
      ? null
      : carryTextCatalog(
          parsePolicyUpdate(
            await withPublishedProtection(body, correlationId, async () => current ?? undefined),
            correlationId,
          ).document,
          body,
          current ? currentPolicy(current, correlationId) : undefined,
        );
    const published = await store.publishGroup({
      tenantId: actor.tenantId,
      id,
      document,
      expectedRevision: expectedRevisionOf(body, correlationId),
      expectedDraftRevision: draftRevisionOf(body, correlationId),
      scope: body['scope'],
      actor: actor.subjectId,
      at: this.runtime.now(),
    });
    if (!published) {
      const row = await store.groupPolicy(actor.tenantId, id);
      if (!row) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
      throw policyConflict(correlationId, currentPolicy(row, correlationId));
    }
    const view = await this.groupPolicyView(actor, correlationId, id);
    await this.audit(
      actor,
      correlationId,
      inherit ? 'dlp.group.policy_inherited' : 'dlp.group.policy_published',
      { type: 'dlp_group', id },
      { ...policyAuditMetadata(view), inherit, endpointCount: view.endpointCount },
    );
    return view;
  }

  @Get('groups/:id/publications/:generation')
  @Header('Cache-Control', 'no-store')
  public async groupPublication(
    @Req() request: IncomingRequest,
    @Param('id') rawId: string,
    @Param('generation') rawGeneration: string,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.read');
    const id = groupIdOf(rawId, correlationId);
    const generation = Number(rawGeneration);
    if (!/^\d{1,10}$/u.test(rawGeneration) || !Number.isSafeInteger(generation)) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    const row = await this.store(correlationId).groupPublication(actor.tenantId, id, generation);
    if (!row) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return {
      correlationId,
      generation,
      inherited: row.document === null,
      ...(row.document === null ? {} : documentOf(row.document, correlationId)),
    };
  }

  private async groupPolicyView(
    actor: { readonly tenantId: string; readonly capabilities: ReadonlySet<string> },
    correlationId: string,
    id: string,
  ) {
    const store = this.store(correlationId);
    const [row, detail, history, endpoints] = await Promise.all([
      store.groupPolicy(actor.tenantId, id),
      store.groupDetail(actor.tenantId, id),
      store.groupHistory(actor.tenantId, id),
      store.endpoints(actor.tenantId),
    ]);
    if (!row || !detail) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    // Un borrador guardado antes de un cambio de contrato no debe romper la lectura del grupo.
    let draft: DlpPolicyDocument | null = null;
    try {
      draft = detail.draft === null ? null : documentOf(detail.draft, correlationId, true);
    } catch {
      draft = null;
    }
    return {
      correlationId,
      group: { id, name: detail.name },
      ...currentPolicy(row, correlationId),
      inherited: detail.inherited,
      scope: detail.scope,
      draft,
      draftRevision: detail.draftRevision,
      history: history.map((entry) => ({
        generation: entry.generation,
        publishedAt: entry.publishedAt.toISOString(),
        publishedBy: entry.publishedBy,
        inherited: entry.inherited,
      })),
      canManage: actor.capabilities.has('dlp.configure'),
      endpointCount: endpoints.filter(
        (endpoint) => endpoint.groupId === id && endpoint.revokedAt === null,
      ).length,
    };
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
    const previous = currentPolicy(await store.policy(actor.tenantId), correlationId);
    const document = carryTextCatalog(update.document, body, previous);
    const saved = await store.putPolicy(
      actor.tenantId,
      document,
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
      policyAuditMetadata(policy),
    );
    return { correlationId, ...policy, propagationIntervalSeconds: 5 };
  }

  /**
   * Registra un PDF o un Word para la coincidencia por texto. El cuerpo es el archivo en crudo
   * (`application/octet-stream`, hasta 8 MiB). No se guarda el archivo ni su nombre: la respuesta
   * trae `text-v1:…` para que la consola lo publique en `fingerprintsTextV1`.
   */
  @Post('policy/text-fingerprint')
  public async registerTextFingerprint(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    const bytes = Buffer.isBuffer(body)
      ? body
      : body instanceof Uint8Array
        ? Buffer.from(body.buffer, body.byteOffset, body.byteLength)
        : undefined;
    if (!bytes) throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
    const result = await fingerprintWithProtect(
      bytes,
      this.textFingerprintCommand,
      this.protectEnv,
    );
    await this.audit(
      actor,
      correlationId,
      'dlp.policy.text_fingerprint_computed',
      { type: 'dlp_policy', id: actor.tenantId },
      {
        status: result.status,
        code: result.status === 'failed' ? result.code : null,
        bytes: bytes.byteLength,
      },
    );
    return {
      correlationId,
      status: result.status,
      ...(result.status === 'fingerprinted'
        ? { fingerprint: result.fingerprint }
        : { code: result.code }),
    };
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
    const document = carryTextCatalog(draft.document, body, published);
    const changes = policyDiff(published, document);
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
          // Permiso temporal vigente o el último concedido (null si nunca hubo).
          bypass: bypassView(endpoint.bypass, now),
          // Instalación de un clic (docs/33): alias, datos del equipo y aviso de conexión.
          displayName: endpoint.displayName ?? null,
          device: {
            osFamily: endpoint.osFamily ?? null,
            osVersion: endpoint.osVersion ?? null,
            architecture: endpoint.architecture ?? null,
            chassisType: endpoint.chassisType ?? null,
          },
          enrollmentSource: endpoint.enrollmentSource ?? 'console',
          firstContactAt: endpoint.firstContactAt?.toISOString() ?? null,
          connectionNotice: connectionNoticeView(endpoint),
        };
      }),
    };
  }

  @Post('enrollment-tokens')
  @Header('Cache-Control', 'no-store')
  public async createEnrollmentToken(@Req() request: IncomingRequest, @Body() body?: unknown) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    // El grupo lo fija quien emite la clave, nunca el agente (docs/32). Sin grupo: «Sin asignar».
    const rawGroup = isRecord(body) ? body['groupId'] : undefined;
    let groupId: string | undefined;
    if (rawGroup !== undefined && rawGroup !== null) {
      if (typeof rawGroup !== 'string' || !UUID.test(rawGroup)) {
        throw new ApiError('VALIDATION_FAILED', correlationId, ['groupId']);
      }
      groupId = rawGroup.toLowerCase();
      const groups = await this.store(correlationId).groups(actor.tenantId);
      if (!groups.some((group) => group.id === groupId)) {
        throw new ApiError('VALIDATION_FAILED', correlationId, ['groupId']);
      }
    }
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
        { expiresAt: expiresAt.toISOString(), groupId: groupId ?? null },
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
    const path = join(this.installerDirectory, filename);
    // Hash en caché (ruta + tamaño + mtime): el archivo se sirve en streaming, sin leerlo entero.
    const digest = await fileDigest(path);
    if (!digest) throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    reply.header('X-Content-SHA256', digest.sha256);
    await this.audit(
      actor,
      correlationId,
      'dlp.installer.requested',
      { type: 'dlp_installer', id: platform },
      {
        filename,
        bytes: digest.size,
      },
    );
    return this.stream(path, {
      filename,
      size: digest.size,
      mediaType: DLP_INSTALLER_MEDIA_TYPE[dlpInstallerKind(platform as DlpPackagePlatform)],
      correlationId,
    });
  }

  /** Respuesta en streaming del archivo; comprueba antes que sigue teniendo el tamaño esperado. */
  private async stream(
    path: string,
    file: { filename: string; size: number; mediaType: string; correlationId: string },
    tag?: TaggedInstallerPlan,
  ) {
    try {
      const info = await stat(path);
      if (!info.isFile() || info.size !== (tag ? tag.baseSize : file.size))
        throw new Error('changed');
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', file.correlationId);
    }
    return new StreamableFile(tag ? taggedInstallerStream(path, tag) : createReadStream(path), {
      type: file.mediaType,
      disposition: `attachment; filename="${file.filename}"`,
      length: file.size,
    });
  }

  /**
   * Descarga de un ticket emitido por `POST installers/:target/provisioned` con
   * `delivery: 'link'`. La abre el navegador (cookie de sesión, sin CSRF porque no cambia estado
   * salvo consumir el ticket) y el instalador llega en streaming.
   */
  @Get('installers/downloads/:ticket')
  @Header('Cache-Control', 'private, no-store')
  public async downloadTicket(
    @Req() request: IncomingRequest,
    @Param('ticket') ticket: string,
    @Res({ passthrough: true }) reply: OutgoingReply,
  ) {
    const { session, correlationId } = await this.authorized(request, 'dlp.configure');
    const now = this.runtime.now().getTime();
    const issued = DOWNLOAD_TICKET.test(ticket) ? this.downloadTickets.get(ticket) : undefined;
    // Un solo uso: se retira antes de comprobar el resto, así un intento fallido no lo reabre.
    if (issued) this.downloadTickets.delete(ticket);
    if (!issued || issued.expiresAt <= now || issued.sessionId !== session.id) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    reply.header('X-Content-SHA256', issued.sha256);
    return this.stream(
      issued.path,
      { filename: issued.filename, size: issued.size, mediaType: issued.mediaType, correlationId },
      issued.tag,
    );
  }

  private issueDownloadTicket(input: Omit<DownloadTicket, 'expiresAt'>): string {
    const now = this.runtime.now().getTime();
    for (const [key, value] of this.downloadTickets) {
      if (value.expiresAt <= now) this.downloadTickets.delete(key);
    }
    while (this.downloadTickets.size >= DOWNLOAD_TICKET_MAXIMUM) {
      const oldest = this.downloadTickets.keys().next().value;
      if (oldest === undefined) break;
      this.downloadTickets.delete(oldest);
    }
    const ticket = randomBytes(32).toString('hex');
    this.downloadTickets.set(ticket, { ...input, expiresAt: now + DOWNLOAD_TICKET_TTL_MS });
    return ticket;
  }

  /**
   * Instalación de un clic (docs/33). Emite una autorización de inscripción de un solo uso y con
   * vencimiento corto, ligada a esta descarga y auditada, y devuelve el instalador con la
   * autorización y el servidor en el nombre del archivo (el binario firmado no se modifica). El
   * equipo que la use nace en la política base; moverlo de grupo sigue siendo tarea de un
   * administrador. No es una credencial global: deja de servir al inscribir un equipo, al vencer o
   * al cancelarla (`POST enrollment-tokens/:id/cancel`).
   */
  @Post('installers/:target/provisioned')
  @Header('Cache-Control', 'private, no-store')
  public async downloadProvisionedInstaller(
    @Req() request: IncomingRequest,
    @Param('target') target: string,
    @Res({ passthrough: true }) reply: OutgoingReply,
    @Body() body?: unknown,
  ) {
    const { actor, session, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!(DLP_PROVISIONING_TARGETS as readonly string[]).includes(target)) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    const rawHours = isRecord(body) ? body['ttlHours'] : undefined;
    const ttlHours = rawHours ?? PROVISIONING_TTL_DEFAULT_HOURS;
    if (
      typeof ttlHours !== 'number' ||
      !Number.isInteger(ttlHours) ||
      ttlHours < 1 ||
      ttlHours > PROVISIONING_TTL_MAX_HOURS
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['ttlHours']);
    }
    const rawEnrollments = isRecord(body) ? body['maxEnrollments'] : undefined;
    const maxEnrollments = rawEnrollments ?? PROVISIONING_ENROLLMENTS_DEFAULT;
    if (
      typeof maxEnrollments !== 'number' ||
      !Number.isInteger(maxEnrollments) ||
      maxEnrollments < 1 ||
      maxEnrollments > PROVISIONING_ENROLLMENTS_MAX
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['maxEnrollments']);
    }
    const origin = controlPlaneOrigin(
      this.runtime.environment['B89_DLP_CONTROL_PLANE_URL'] ?? this.runtime.consoleBaseUrl,
    );
    if (!origin) throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    // Solo un instalador que figura como aceptado en el catálogo verificado (SHA-256 de la release
    // y, si el despliegue lo exige, firmado) recibe una autorización.
    const catalog = await readDlpPackageCatalog(this.installerDirectory).catch(() => null);
    const artifact = catalog?.provisioning.find((item) => item.target === target);
    if (!catalog || !artifact?.accepted || !artifact.fileName || !artifact.sha256) {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    if (this.runtime.environment['B89_DLP_REQUIRE_SIGNED_INSTALLERS'] === '1' && !artifact.signed) {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    const delivery = isRecord(body) ? body['delivery'] : undefined;
    if (delivery !== undefined && delivery !== 'link' && delivery !== 'file') {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['delivery']);
    }
    // El catálogo ya verificó el SHA-256 del archivo servido (hash en caché por tamaño y mtime).
    const installerPath = join(this.installerDirectory, artifact.fileName);
    const sha256 = artifact.sha256;
    const size = artifact.size ?? 0;

    // 32 bytes en hexadecimal: el nombre del archivo no admite el alfabeto base64url completo.
    const token = randomBytes(32).toString('hex');
    const id = randomUUID();
    const now = this.runtime.now();
    const expiresAt = new Date(now.getTime() + ttlHours * 60 * 60_000);
    const store = this.store(correlationId);
    let created: boolean;
    try {
      // Clave de instalación con cupo: el mismo archivo sirve para `maxEnrollments` equipos.
      created = await store.issueProvisioningKey({
        id,
        tenantId: actor.tenantId,
        tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
        target,
        maxEnrollments,
        expiresAt,
        createdBy: actor.subjectId,
        now,
      });
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    if (!created) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    try {
      await this.audit(
        actor,
        correlationId,
        'dlp.installer.provisioned_download',
        { type: 'dlp_provisioning_key', id },
        {
          target,
          expiresAt: expiresAt.toISOString(),
          ttlHours,
          maxEnrollments,
          installerSha256: sha256,
          signed: artifact.signed,
          policy: 'base',
        },
      );
    } catch {
      await store
        .revokeProvisioningKey({ tenantId: actor.tenantId, id, at: this.runtime.now() })
        .catch(() => false);
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    const kind = artifact.installer;
    const filename = provisionedInstallerFileName(origin, token, kind);
    // Windows y Linux: la autorización también va grabada dentro del archivo; renombrarlo no la pierde.
    const tag =
      kind === 'exe' || kind === 'run'
        ? await planTaggedInstaller(installerPath, filename, kind).catch(() => null)
        : null;
    const served = tag ? { sha256: tag.sha256, size: tag.size } : { sha256, size };
    if (delivery === 'link') {
      // La consola abre el enlace: el gestor de descargas del navegador empieza al instante.
      const ticket = this.issueDownloadTicket({
        sessionId: session.id,
        path: installerPath,
        filename,
        sha256: served.sha256,
        size: served.size,
        mediaType: DLP_INSTALLER_MEDIA_TYPE[kind],
        tag: tag ?? undefined,
      });
      reply.header('Cache-Control', 'private, no-store');
      return {
        correlationId,
        provisioningId: id,
        expiresAt: expiresAt.toISOString(),
        maxEnrollments,
        filename,
        sha256: served.sha256,
        size: served.size,
        downloadPath: `/dlp/installers/downloads/${ticket}`,
        downloadExpiresInSeconds: DOWNLOAD_TICKET_TTL_MS / 1_000,
      };
    }
    // Clientes anteriores: el archivo en la misma respuesta, también en streaming.
    reply.header('X-Content-SHA256', served.sha256);
    reply.header('X-RabbitDLP-Provisioning-Id', id);
    reply.header('X-RabbitDLP-Provisioning-Expires-At', expiresAt.toISOString());
    return this.stream(
      installerPath,
      { filename, size: served.size, mediaType: DLP_INSTALLER_MEDIA_TYPE[kind], correlationId },
      tag ?? undefined,
    );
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
    const now = this.runtime.now();
    const uninstall = newUninstallCode(now);
    const revoked = await this.store(correlationId).revokeEndpoint({
      tenantId: actor.tenantId,
      id,
      at: now,
      uninstallCodeHash: uninstall.hash,
      uninstallCodeExpiresAt: uninstall.expiresAt,
    });
    if (!revoked) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.revoked',
      { type: 'dlp_endpoint', id },
      { hostnameConfirmed: confirmHostname !== undefined, uninstallCodeIssued: true },
    );
    // El código se muestra una sola vez: solo se guarda su SHA-256.
    return {
      correlationId,
      id,
      revoked: true,
      uninstallCode: uninstall.code,
      uninstallCodeExpiresAt: uninstall.expiresAt.toISOString(),
    };
  }

  /** Código de desinstalación nuevo para un equipo ya revocado (el anterior deja de valer). */
  @Post('endpoints/:id/uninstall-code')
  public async reissueUninstallCode(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const store = this.store(correlationId);
    if (!store.issueUninstallCode) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const uninstall = newUninstallCode(this.runtime.now());
    const issued = await store.issueUninstallCode({
      tenantId: actor.tenantId,
      id,
      codeHash: uninstall.hash,
      expiresAt: uninstall.expiresAt,
    });
    if (!issued) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.uninstall_code_issued',
      { type: 'dlp_endpoint', id },
      {},
    );
    return {
      correlationId,
      id,
      uninstallCode: uninstall.code,
      uninstallCodeExpiresAt: uninstall.expiresAt.toISOString(),
    };
  }

  /**
   * Permiso temporal en un equipo: suspende el control USB, la cuarentena o ambos durante
   * `durationMinutes` (1–480). Exige `dlp.configure` e inicio de sesión reciente, y un motivo que
   * queda en la auditoría. Conceder otro permiso reemplaza al vigente. El agente lo aplica en su
   * siguiente sincronización (≤ 30 s) y vuelve a aplicar los controles al vencer, aunque pierda la
   * conexión. La detección y los eventos al SIEM siguen activos durante el permiso.
   */
  @Post('endpoints/:id/bypass')
  public async grantBypass(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true);
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const grant = parseBypassGrant(body, correlationId);
    const store = this.store(correlationId);
    const row = await store.enrollment({ tenantId: actor.tenantId, id });
    if (!row || !row.enrolledAt || row.revokedAt)
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    if (grant.confirmHostname !== undefined && row.hostname !== grant.confirmHostname) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['confirmHostname']);
    }
    const now = this.runtime.now();
    const replaced = activeBypass(row.bypass, now);
    const bypass = {
      id: randomUUID(),
      controls: grant.controls,
      reason: grant.reason,
      grantedBy: actor.subjectId,
      grantedAt: now,
      expiresAt: new Date(now.getTime() + grant.durationMinutes * 60_000),
    };
    const granted = await store.grantBypass({ tenantId: actor.tenantId, endpointId: id, bypass });
    if (!granted) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    try {
      await this.audit(
        actor,
        correlationId,
        'dlp.endpoint.bypass_granted',
        { type: 'dlp_endpoint', id },
        {
          bypassId: bypass.id,
          hostname: row.hostname,
          controls: bypass.controls.join(','),
          durationMinutes: grant.durationMinutes,
          expiresAt: bypass.expiresAt.toISOString(),
          reason: bypass.reason,
          replacedBypassId: replaced?.id ?? null,
          hostnameConfirmed: grant.confirmHostname !== undefined,
        },
      );
    } catch {
      // Sin auditoría duradera no queda un permiso vigente sin rastro.
      await store
        .endBypass({
          tenantId: actor.tenantId,
          endpointId: id,
          bypassId: bypass.id,
          at: this.runtime.now(),
        })
        .catch(() => false);
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    return {
      correlationId,
      endpointId: id,
      bypass: bypassView({ ...bypass, endedAt: null, acknowledgedAt: null }, now),
      propagationIntervalSeconds: 30,
    };
  }

  /**
   * Termina antes de tiempo el permiso `bypassId`. No exige inicio de sesión reciente: solo
   * devuelve los controles, y bloquearlo dejaría el permiso abierto hasta que venza.
   */
  @Post('endpoints/:id/bypass/end')
  public async endBypass(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    if (!ENDPOINT_ID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const bypassId = isRecord(body) ? body['bypassId'] : undefined;
    if (typeof bypassId !== 'string' || !UUID.test(bypassId)) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['bypassId']);
    }
    const ended = await this.store(correlationId).endBypass({
      tenantId: actor.tenantId,
      endpointId: id,
      bypassId: bypassId.toLowerCase(),
      at: this.runtime.now(),
    });
    if (!ended) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.endpoint.bypass_ended',
      { type: 'dlp_endpoint', id },
      { bypassId: bypassId.toLowerCase() },
    );
    return { correlationId, endpointId: id, bypassId: bypassId.toLowerCase(), ended: true };
  }

  /**
   * Comprobación previa del instalador: confirma que la autorización de un solo uso sigue vigente
   * sin consumirla, para fallar antes de tocar el equipo (Wazuh, motor, tarea). No revela nada
   * más que la vigencia; una autorización desconocida, usada o vencida responde igual (404).
   */
  /** Claves de instalación recientes, con su cupo usado (sin el valor de la clave). */
  @Get('provisioning-keys')
  @Header('Cache-Control', 'no-store')
  public async provisioningKeys(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure');
    const now = this.runtime.now();
    const keys = await this.store(correlationId).provisioningKeys(actor.tenantId, now);
    return {
      correlationId,
      items: keys.map((key) => ({
        id: key.id,
        target: key.target,
        maxEnrollments: key.maxEnrollments,
        enrollments: key.enrollments,
        expiresAt: key.expiresAt.toISOString(),
        revokedAt: key.revokedAt?.toISOString() ?? null,
        createdBy: key.createdBy,
        createdAt: key.createdAt.toISOString(),
        state: key.revokedAt
          ? 'revoked'
          : key.expiresAt.getTime() <= now.getTime()
            ? 'expired'
            : key.enrollments >= key.maxEnrollments
              ? 'exhausted'
              : 'active',
      })),
    };
  }

  /**
   * Revoca una clave de instalación: ningún equipo nuevo puede usarla. Los equipos ya inscritos
   * conservan su credencial. Sin inicio de sesión reciente: solo reduce acceso.
   */
  @Post('provisioning-keys/:id/revoke')
  public async revokeProvisioningKey(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await this.authorized(request, 'dlp.configure', true, false);
    if (!UUID.test(id)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const revoked = await this.store(correlationId).revokeProvisioningKey({
      tenantId: actor.tenantId,
      id: id.toLowerCase(),
      at: this.runtime.now(),
    });
    if (!revoked) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await this.audit(
      actor,
      correlationId,
      'dlp.installer.provisioning_key_revoked',
      { type: 'dlp_provisioning_key', id: id.toLowerCase() },
      {},
    );
    return { correlationId, id: id.toLowerCase(), revoked: true };
  }

  @Post('agent/provisioning/check')
  @Header('Cache-Control', 'no-store')
  public async checkProvisioning(@Req() request: IncomingRequest) {
    const correlationId = correlationIdOf(request);
    const token = bearer(request);
    if (!token) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const pending = await this.store(correlationId).pendingEnrollment({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      at: this.runtime.now(),
    });
    if (!pending) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return {
      correlationId,
      valid: true,
      expiresAt: pending.expiresAt.toISOString(),
      remaining: pending.remaining,
      ...(wazuhEnrollment(this.runtime.environment)
        ? { wazuh: wazuhEnrollment(this.runtime.environment) }
        : {}),
    };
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
    // El agente no elige grupo ni política: aunque mande `groupId` se ignora (docs/32 y 33).
    const device = deviceFactsOf(body['device'], correlationId);
    const endpointCredential = randomBytes(32).toString('base64url');
    const store = this.store(correlationId);
    const tokenHash = createHash('sha256').update(token, 'utf8').digest('hex');
    const credentialHash = createHash('sha256').update(endpointCredential, 'utf8').digest('hex');
    // Primero una clave de un solo uso de la consola; si no, una clave de instalación con cupo.
    const endpoint =
      (await store.enrollEndpoint({
        tenantId: this.runtime.tenantId,
        tokenHash,
        credentialHash,
        hostname,
        agentId,
        ...(device ? { device } : {}),
        at: this.runtime.now(),
      })) ??
      (await store.enrollWithProvisioningKey({
        tenantId: this.runtime.tenantId,
        tokenHash,
        endpointId: randomUUID(),
        credentialHash,
        hostname,
        agentId,
        ...(device ? { device } : {}),
        at: this.runtime.now(),
      }));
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
      metadata: {
        hostname,
        agentId,
        displayName: device?.displayName ?? null,
        osFamily: device?.osFamily ?? null,
        architecture: device?.architecture ?? null,
        chassisType: device?.chassisType ?? null,
        enrollmentSource: endpoint.enrollmentSource ?? 'console',
        groupId: endpoint.groupId ?? null,
      },
    });
    return {
      correlationId,
      endpointId: endpoint.id,
      endpointCredential,
      enrolledAt: endpoint.enrolledAt?.toISOString(),
    };
  }

  /**
   * Retirada tras una instalación fallida (docs/33): el instalador revierte el equipo y pide aquí,
   * con la credencial recién emitida, que se revoque y se devuelva el cupo de su clave. Solo vale en
   * las 2 h siguientes a la inscripción: no sirve para dar de baja equipos en servicio.
   */
  /**
   * El desinstalador de RabbitDLP presenta la credencial del equipo (revocado) y el código que la
   * consola mostró al revocarlo. Sin `authorized: true` no se desinstala. 10 intentos fallidos
   * bloquean el código; la consola puede emitir otro.
   */
  @Post('agent/uninstall')
  @Header('Cache-Control', 'no-store')
  public async authorizeUninstall(@Req() request: IncomingRequest, @Body() body: unknown) {
    const correlationId = correlationIdOf(request);
    const token = bearer(request);
    const raw = isRecord(body) ? body['code'] : undefined;
    if (!token || typeof raw !== 'string' || raw.length > 64)
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const store = this.store(correlationId);
    if (!store.redeemUninstallCode) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const result = await store.redeemUninstallCode({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      codeHash: uninstallCodeHash(raw),
      at: this.runtime.now(),
      maxAttempts: UNINSTALL_MAX_ATTEMPTS,
    });
    if (result.status === 'unknown') throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    if (result.status === 'ok') {
      await recordAudit(this.runtime.audit, {
        id: randomUUID(),
        tenantId: this.runtime.tenantId,
        occurredAt: this.runtime.now(),
        actor: { id: 'system:ferrispector-agent', type: 'service' },
        action: 'dlp.endpoint.uninstall_authorized',
        resource: { type: 'dlp_endpoint', id: result.endpointId! },
        outcome: 'succeeded',
        correlationId,
        metadata: { hostname: result.hostname ?? null },
      }).catch(() => undefined);
    }
    return {
      correlationId,
      authorized: result.status === 'ok',
      reason: result.status === 'ok' ? null : result.status,
    };
  }

  @Post('agent/withdraw')
  public async withdrawAgent(@Req() request: IncomingRequest) {
    const correlationId = correlationIdOf(request);
    const token = bearer(request);
    if (!token) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const store = this.store(correlationId);
    const endpoint = await store.endpointByToken({
      tenantId: this.runtime.tenantId,
      tokenHash: createHash('sha256').update(token, 'utf8').digest('hex'),
      at: this.runtime.now(),
    });
    if (!endpoint) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const withdrawn = await store.withdrawEndpoint({
      tenantId: endpoint.tenantId,
      id: endpoint.id,
      at: this.runtime.now(),
    });
    if (!withdrawn) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: endpoint.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: 'system:ferrispector-agent', type: 'service' },
      action: 'dlp.endpoint.install_withdrawn',
      resource: { type: 'dlp_endpoint', id: endpoint.id },
      outcome: 'succeeded',
      correlationId,
      metadata: { hostname: endpoint.hostname },
    }).catch(() => undefined);
    return { correlationId, endpointId: endpoint.id, withdrawn: true };
  }

  @Get('agent/policy')
  @Header('Cache-Control', 'no-store')
  public async getAgentPolicy(@Req() request: IncomingRequest) {
    const { correlationId, endpoint, reported } = await this.agent(request);
    const store = this.store(correlationId);
    const row = store.effectivePolicy
      ? await store.effectivePolicy(endpoint.tenantId, endpoint.id)
      : await store.policy(endpoint.tenantId);
    // Consulta corta (agentes ≥ 1.3.1, cada 5 s): si ya aplicó la revisión vigente, no se reenvía
    // el catálogo de huellas. La consulta completa (cada 30 s) trae además el permiso temporal y
    // la oferta de actualización, así que esos datos nunca quedan atrás más de 30 s.
    const known = request.headers['x-rabbitdlp-policy-revision'];
    const revision = row?.revision ?? 0;
    if (
      typeof known === 'string' &&
      known === String(revision) &&
      endpoint.appliedRevision === revision &&
      endpoint.policyVersion
    ) {
      return { correlationId, revision, unchanged: true };
    }
    const policy = currentPolicy(row, correlationId);
    const now = this.runtime.now();
    // Autoactualización: un catálogo ilegible nunca debe impedir que el agente reciba su política.
    const update = await this.packages
      .offer({
        endpointId: endpoint.id,
        agentVersion: reported?.agentVersion,
        platform: reported?.agentPlatform,
        settings: agentUpdateSettings(this.runtime.environment),
      })
      .catch(() => null);
    const bypass = activeBypass(endpoint.bypass, now);
    // Agents issued before these rules were introduced reject any unknown ID in enabledRuleIds.
    const enabledRuleIds = policy.enabledRuleIds.filter(
      (id) => id !== DLP_EIGHT_DIGITS_RULE_ID && id !== DLP_SHORT_PASSWORD_RULE_ID,
    );
    return {
      correlationId,
      ...policy,
      egressControl: egressForAgent(policy.egressControl, reported),
      enabledRuleIds,
      extendedEnabledRuleIds: policy.enabledRuleIds.filter((id) => id === DLP_EIGHT_DIGITS_RULE_ID),
      // Permiso temporal de este equipo. El agente usa `remainingSeconds` con su propio reloj
      // monotónico (no `expiresAt`), así un reloj local desajustado no alarga el permiso.
      // Un agente anterior ignora el campo y mantiene los controles.
      bypass: bypass
        ? {
            id: bypass.id,
            controls: [...bypass.controls],
            expiresAt: bypass.expiresAt.toISOString(),
            remainingSeconds: Math.max(
              1,
              Math.floor((bypass.expiresAt.getTime() - now.getTime()) / 1_000),
            ),
          }
        : null,
      // Paquete más nuevo para la plataforma que declara el agente; un agente anterior lo ignora.
      update,
      serverTime: now.toISOString(),
      detectOnlyRuleIds: policy.enabledRuleIds.filter((id) => id === DLP_SHORT_PASSWORD_RULE_ID),
    };
  }

  /**
   * Compatibilidad con los actualizadores programados (`update-windows-endpoint.ps1`,
   * `update-unix-endpoint.py`): consultan el paquete vigente con la credencial del equipo, sin
   * contar como latido del escáner. La autoactualización del agente usa `agent/package`.
   */
  private async agentRelease(request: IncomingRequest) {
    const { correlationId } = await this.agent(request, false);
    const platform = reportedAgentVersion(request)?.agentPlatform;
    if (!platform) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const available = await this.packages.forPlatform(platform).catch(() => null);
    return { available, correlationId };
  }

  @Get('agent/update')
  @Header('Cache-Control', 'no-store')
  public async agentUpdate(@Req() request: IncomingRequest) {
    const { available } = await this.agentRelease(request);
    return {
      release: available
        ? { version: available.item.productVersion, sha256: available.item.packageSha256 }
        : null,
    };
  }

  @Get('agent/update/:digest')
  @Header('Cache-Control', 'no-store')
  public async agentUpdatePackage(
    @Req() request: IncomingRequest,
    @Param('digest') digest: string,
  ) {
    const { available, correlationId } = await this.agentRelease(request);
    if (!available || digest !== available.item.packageSha256) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    let bytes: Buffer;
    try {
      bytes = await readFile(available.path);
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    if (createHash('sha256').update(bytes).digest('hex') !== digest) {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    return new StreamableFile(bytes, { type: AGENT_PACKAGE_MEDIA_TYPE, length: bytes.byteLength });
  }

  /**
   * Paquete ZIP versionado de la plataforma que declara el agente, para su autoactualización.
   * Solo con la credencial del propio equipo; el agente verifica `X-Content-SHA256` y el SHA-256
   * que recibió en la política antes de instalarlo.
   */
  @Get('agent/package')
  @Header('Cache-Control', 'no-store')
  public async downloadAgentPackage(
    @Req() request: IncomingRequest,
    @Res({ passthrough: true }) reply: OutgoingReply,
  ) {
    const { correlationId, endpoint, reported } = await this.agent(request);
    if (!reported?.agentPlatform) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    const available = await this.packages.forPlatform(reported.agentPlatform);
    if (!available) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    let bytes: Buffer;
    try {
      bytes = await readFile(available.path);
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    // El archivo cambió entre la verificación del catálogo y la lectura: no se sirve.
    if (sha256 !== available.item.packageSha256) {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    reply.header('X-Content-SHA256', sha256);
    this.packages.recordDownload(endpoint.id, sha256);
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: this.runtime.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: 'system:ferrispector-agent', type: 'service' },
      action: 'dlp.endpoint.update_downloaded',
      resource: { type: 'dlp_endpoint', id: endpoint.id },
      outcome: 'succeeded',
      correlationId,
      metadata: {
        hostname: endpoint.hostname,
        fromVersion: reported.agentVersion,
        toVersion: available.item.productVersion,
        platform: reported.agentPlatform,
        sha256,
      },
    });
    return new StreamableFile(bytes, {
      type: AGENT_PACKAGE_MEDIA_TYPE,
      disposition: `attachment; filename="${available.item.versionedFileName}"`,
      length: bytes.byteLength,
    });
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
    // Acuse opcional del permiso temporal (agentes anteriores no lo envían).
    const rawBypass = isRecord(body['bypass']) ? body['bypass'] : undefined;
    const bypassId =
      rawBypass &&
      rawBypass['status'] === 'active' &&
      typeof rawBypass['id'] === 'string' &&
      UUID.test(rawBypass['id'])
        ? rawBypass['id'].toLowerCase()
        : undefined;
    const saved = await this.store(correlationId).acknowledgePolicy({
      endpointId: endpoint.id,
      tenantId: this.runtime.tenantId,
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControlStatus: usb['status'] as (typeof allowedUsbStatuses)[number],
      usbControlCode: usb['code'] as string | null,
      ...(scanSummary ? { scanSummary } : {}),
      ...(bypassId ? { bypassId } : {}),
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

/**
 * Instalación de un clic (docs/33): el instalador aprovisionado recibe con su clave vigente el
 * administrador Wazuh y la contraseña de registro (authd) que el despliegue deja en el entorno del
 * API; quien instala no escribe nada salvo el nombre del equipo. Sin contraseña no se ofrece nada y
 * el instalador la pide como antes.
 */
const WAZUH_MANAGER = /^[A-Za-z0-9.-]{1,253}$/u;
const WAZUH_GROUP = /^[A-Za-z0-9._,-]{1,128}$/u;
/**
 * `B89_DLP_WAZUH_MANAGER` admite varias direcciones separadas por comas (`agents.<host>,<EIP>`):
 * `manager` es la primera (instaladores anteriores) y `managers` todas, para que el agente Wazuh
 * tenga a dónde conmutar si un nombre no resuelve o una ruta no responde.
 */
export function wazuhEnrollment(
  env: Readonly<Record<string, string | undefined>>,
): { manager: string; managers: string[]; group: string; registrationPassword: string } | null {
  const managers = [
    ...new Set(
      (env['B89_DLP_WAZUH_MANAGER'] ?? '')
        .split(',')
        .map((entry) => entry.trim())
        .filter((entry) => WAZUH_MANAGER.test(entry)),
    ),
  ].slice(0, 4);
  const registrationPassword = env['B89_DLP_WAZUH_REGISTRATION_PASSWORD']?.trim() ?? '';
  const group = env['B89_DLP_WAZUH_AGENT_GROUP']?.trim() || 'default';
  const manager = managers[0];
  if (!manager || !WAZUH_GROUP.test(group)) return null;
  if (
    registrationPassword.length < 8 ||
    registrationPassword.length > 256 ||
    /[\s'"]/u.test(registrationPassword)
  )
    return null;
  return { manager, managers, group, registrationPassword };
}

/**
 * Código de desinstalación (docs/33): 12 caracteres sin ambiguos (sin 0/O, 1/I/L) en tres grupos,
 * `K7QM-4XTR-9PHC`. Vale 30 días y un solo uso; se guarda solo su SHA-256.
 */
const UNINSTALL_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const UNINSTALL_MAX_ATTEMPTS = 10;
const UNINSTALL_TTL_MS = 30 * 24 * 60 * 60_000;
export function normalizeUninstallCode(value: string): string {
  return value.toUpperCase().replace(/[\s-]/gu, '');
}
export function uninstallCodeHash(value: string): string {
  return createHash('sha256')
    .update(`rabbitdlp-uninstall:${normalizeUninstallCode(value)}`, 'utf8')
    .digest('hex');
}
function newUninstallCode(now: Date): { code: string; hash: string; expiresAt: Date } {
  let plain = '';
  for (let index = 0; index < 12; index += 1)
    plain += UNINSTALL_ALPHABET[randomInt(UNINSTALL_ALPHABET.length)];
  const code = `${plain.slice(0, 4)}-${plain.slice(4, 8)}-${plain.slice(8, 12)}`;
  return {
    code,
    hash: uninstallCodeHash(code),
    expiresAt: new Date(now.getTime() + UNINSTALL_TTL_MS),
  };
}
