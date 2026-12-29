/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Lógica pura de la pantalla «DLP de endpoints»: catálogo de reglas en español, resumen de
 * equipos, cambios sin guardar, comando de instalación y el asistente de conexión. Sin React,
 * para probarla sin DOM.
 */

import { B89ApiError } from '../api/client';
import type {
  DlpEgressProtection,
  DlpEndpoint,
  DlpEnrollmentStatus,
  DlpEnrollmentToken,
  DlpGroup,
  DlpPolicy,
  DlpPolicyDocument,
  DlpPolicyMap,
  DlpProvisioningTarget,
  DlpUsbControlGroup,
  DlpUsbControlPolicy,
  DlpEgressControl,
} from '../api/dlp';
import { DISABLED_EGRESS_CONTROL, getDlpEnrollmentStatus } from '../api/dlp';
import type { B89ApiClient } from '../api/client';

// ------------------------------------------------------------------ reglas

export interface DlpRule {
  readonly id: string;
  /** Nombre visible. Las marcas (GitHub, Slack…) van tal cual: no se traducen. */
  readonly label: string;
  /** Una frase para el tooltip, junto al ID técnico. */
  readonly hint: string;
  readonly advanced: boolean;
}

export const DLP_RULES: readonly DlpRule[] = [
  {
    id: 'B89_CRED_PRIVATE_KEY_PEM',
    label: 'Claves privadas (PEM, SSH)',
    hint: 'Archivos de clave RSA, EC, OpenSSH o DSA.',
    advanced: false,
  },
  {
    id: 'B89_CRED_GITHUB_TOKEN',
    label: 'Tokens de GitHub',
    hint: 'Tokens clásicos y de grano fino.',
    advanced: false,
  },
  {
    id: 'B89_CRED_SLACK_TOKEN',
    label: 'Tokens de Slack',
    hint: 'Tokens de bot, usuario o aplicación de Slack.',
    advanced: false,
  },
  {
    id: 'B89_CRED_GOOGLE_API_KEY',
    label: 'Claves de API de Google',
    hint: 'Claves con el prefijo AIza.',
    advanced: false,
  },
  {
    id: 'B89_CRED_AZURE_STORAGE_KEY',
    label: 'Claves de Azure Storage',
    hint: 'AccountKey dentro de una cadena de conexión.',
    advanced: false,
  },
  {
    id: 'B89_CRED_OPENAI_API_KEY',
    label: 'Claves de API de OpenAI',
    hint: 'Claves con prefijo sk-.',
    advanced: false,
  },
  {
    id: 'B89_CRED_AWS_ACCESS_KEY_PAIR',
    label: 'Claves de acceso de AWS',
    hint: 'ID y clave secreta juntos en el mismo archivo.',
    advanced: true,
  },
  {
    id: 'B89_SECRET_DATABASE_CONNECTION',
    label: 'Conexiones a bases de datos con contraseña',
    hint: 'Cadenas de conexión con usuario y contraseña.',
    advanced: true,
  },
  {
    id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT',
    label: 'Contraseñas escritas en archivos',
    hint: 'password, client_secret o api_key con un valor visible.',
    advanced: true,
  },
  {
    id: 'B89_PII_PERU_DNI_CONTEXTUAL',
    label: 'Números de DNI',
    hint: 'Ocho dígitos junto a la palabra DNI. Dato personal: requiere aprobación de privacidad.',
    advanced: true,
  },
  {
    id: 'B89_PII_PERU_RUC_CONTEXTUAL',
    label: 'Números de RUC',
    hint: 'Once dígitos junto a la palabra RUC.',
    advanced: true,
  },
  {
    id: 'B89_PII_EIGHT_DIGITS',
    label: 'Números de ocho dígitos (posible DNI)',
    hint: 'Cualquier número de ocho dígitos, sin contexto. Genera muchas alertas falsas.',
    advanced: true,
  },
  {
    id: 'B89_SECRET_SHORT_PASSWORD',
    label: 'Posibles contraseñas cortas',
    hint: 'De 6 a 11 caracteres junto a «contraseña», «clave» o «password». Solo alerta: no cifra el archivo.',
    advanced: true,
  },
];

const RULE_LABEL = new Map(DLP_RULES.map((rule) => [rule.id, rule.label]));

export function ruleLabel(id: string): string {
  return RULE_LABEL.get(id) ?? id;
}

/** Nombre de lo que encontró Ferrispector, incluida la huella de documento (siempre activa). */
export function detectorLabel(id: string | null): string {
  if (!id) return 'Tipo desconocido';
  if (id === 'B89_DLP_EXACT_FILE_FINGERPRINT') return 'Copia de un documento protegido';
  if (id === 'B89_DLP_TEXT_FINGERPRINT') return 'Mismo texto que un documento registrado';
  return RULE_LABEL.get(id) ?? 'Otro dato sensible';
}

// ------------------------------------------------------------------ huellas

const HASH = /^[0-9a-f]{64}$/iu;

/** Una huella SHA-256 por línea; `#` comenta. Devuelve los números de línea inválidos. */
export async function fingerprintDocument(
  file: Pick<File, 'size' | 'arrayBuffer'>,
): Promise<string> {
  if (file.size === 0 || file.size > 25 * 1024 * 1024) {
    throw new Error('Selecciona un documento de entre 1 byte y 25 MiB.');
  }
  if (!globalThis.crypto?.subtle) {
    throw new Error('Abre la consola por HTTPS para calcular la huella.');
  }
  try {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', await file.arrayBuffer());
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join(
      '',
    );
  } catch {
    throw new Error('No se pudo leer el documento o calcular su huella.');
  }
}

export function parseFingerprints(text: string): { values: string[]; invalid: number[] } {
  const values: string[] = [];
  const invalid: number[] = [];
  const seen = new Set<string>();
  text.split(/\r?\n/u).forEach((source, index) => {
    const line = source.trim();
    if (!line || line.startsWith('#')) return;
    if (!HASH.test(line)) {
      invalid.push(index + 1);
      return;
    }
    const normalized = line.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      values.push(normalized);
    }
  });
  return { values, invalid };
}

export function nextVersion(value: string): string {
  const match = /^(\d+)\.(\d+)\.(\d+)$/u.exec(value);
  if (!match) return '1.0.0';
  return `${match[1]}.${Number(match[2]) + 1}.0`;
}

// ------------------------------------------------------------------ cambios sin guardar

export const NO_EGRESS_PROTECTION: DlpEgressProtection = {
  mode: 'off',
  recipient: null,
  egressRoots: [],
};

/** Mientras se escribe se conservan las líneas tal cual; para comparar y guardar se limpian. */
export function normalizeEgressProtection(value: DlpEgressProtection): DlpEgressProtection {
  return {
    mode: value.mode,
    recipient: value.recipient?.trim() || null,
    egressRoots: [...new Set(value.egressRoots.map((root) => root.trim()).filter(Boolean))],
  };
}

const protectionKey = (value: DlpEgressProtection): string => {
  const { mode, recipient, egressRoots } = normalizeEgressProtection(value);
  return JSON.stringify([mode, recipient, [...egressRoots].sort()]);
};

/** Primer problema del cifrado editado, o null. La API repite la validación y es la que manda. */
export function egressProtectionError(edited: DlpEgressProtection): string | null {
  const value = normalizeEgressProtection(edited);
  if (value.recipient && !/^age1[0-9a-z]{58}$/u.test(value.recipient)) {
    return 'La clave pública debe empezar por «age1» y tener 62 caracteres. No pegues la clave privada (AGE-SECRET-KEY).';
  }
  if (value.mode === 'egress' && !value.recipient) {
    return 'Pega la clave pública de la empresa para activar el cifrado.';
  }
  if (value.egressRoots.length > 20) return 'Indica como máximo 20 carpetas.';
  const bad = value.egressRoots.find((root) => !/^[A-Za-z]:\\[^<>:"/|?]+$/u.test(root));
  return bad
    ? `«${bad}» no es una carpeta local de Windows, por ejemplo C:\\Users\\*\\OneDrive.`
    : null;
}

export interface PolicyDiff {
  readonly enabled: readonly string[];
  readonly disabled: readonly string[];
  readonly fingerprintsAdded: number;
  readonly fingerprintsRemoved: number;
  readonly textFingerprintsAdded: number;
  readonly textFingerprintsRemoved: number;
  readonly quarantineChanged: boolean;
  readonly usbControlChanged: boolean;
  readonly egressControlChanged: boolean;
  /** Cambió el nombre de un documento que ya estaba (las altas y bajas cuentan aparte). */
  readonly fingerprintNamesChanged: boolean;
  readonly egressProtectionChanged: boolean;
  readonly textFingerprintNamesChanged: boolean;
}

/** Nombres solo de las huellas presentes (los de huellas quitadas no se envían). */
export function namesFor(
  hashes: readonly string[],
  names: Readonly<Record<string, string>>,
): Record<string, string> {
  const result: Record<string, string> = {};
  for (const hash of hashes) if (names[hash]) result[hash] = names[hash]!;
  return result;
}

export function policyDiff(
  policy: Pick<
    DlpPolicy,
    | 'enabledRuleIds'
    | 'fingerprintsSha256'
    | 'quarantineExactFingerprints'
    | 'usbControl'
    | 'egressControl'
    | 'fingerprintNames'
    | 'egressProtection'
    | 'fingerprintsTextV1'
    | 'fingerprintTextNames'
  >,
  rules: readonly string[],
  fingerprints: readonly string[],
  quarantineExactFingerprints = policy.quarantineExactFingerprints,
  usbControl: DlpUsbControlPolicy = policy.usbControl,
  egressControl: DlpEgressControl = policy.egressControl ?? DISABLED_EGRESS_CONTROL,
  fingerprintNames: Readonly<Record<string, string>> = policy.fingerprintNames ?? {},
  egressProtection: DlpEgressProtection = policy.egressProtection ?? NO_EGRESS_PROTECTION,
  textFingerprints: readonly string[] = policy.fingerprintsTextV1 ?? [],
  textFingerprintNames: Readonly<Record<string, string>> = policy.fingerprintTextNames ?? {},
): PolicyDiff {
  const before = new Set(policy.enabledRuleIds);
  const after = new Set(rules);
  const hashesBefore = new Set(policy.fingerprintsSha256);
  const hashesAfter = new Set(fingerprints);
  const textBefore = new Set(policy.fingerprintsTextV1 ?? []);
  const textAfter = new Set(textFingerprints);
  const order = (ids: string[]) =>
    DLP_RULES.map((rule) => rule.id).filter((id) => ids.includes(id));
  return {
    enabled: order([...after].filter((id) => !before.has(id))),
    disabled: order([...before].filter((id) => !after.has(id))),
    fingerprintsAdded: [...hashesAfter].filter((hash) => !hashesBefore.has(hash)).length,
    fingerprintsRemoved: [...hashesBefore].filter((hash) => !hashesAfter.has(hash)).length,
    textFingerprintsAdded: [...textAfter].filter((fingerprint) => !textBefore.has(fingerprint))
      .length,
    textFingerprintsRemoved: [...textBefore].filter((fingerprint) => !textAfter.has(fingerprint))
      .length,
    quarantineChanged: quarantineExactFingerprints !== policy.quarantineExactFingerprints,
    usbControlChanged: JSON.stringify(usbControl) !== JSON.stringify(policy.usbControl),
    egressControlChanged: !sameEgress(
      egressControl,
      policy.egressControl ?? DISABLED_EGRESS_CONTROL,
    ),
    fingerprintNamesChanged: policy.fingerprintsSha256.some(
      (hash) =>
        fingerprints.includes(hash) &&
        (fingerprintNames[hash] ?? '') !== (policy.fingerprintNames?.[hash] ?? ''),
    ),
    egressProtectionChanged:
      protectionKey(egressProtection) !==
      protectionKey(policy.egressProtection ?? NO_EGRESS_PROTECTION),
    textFingerprintNamesChanged: (policy.fingerprintsTextV1 ?? []).some(
      (fingerprint) =>
        textFingerprints.includes(fingerprint) &&
        (textFingerprintNames[fingerprint] ?? '') !==
          (policy.fingerprintTextNames?.[fingerprint] ?? ''),
    ),
  };
}

function sameEgress(a: DlpEgressControl, b: DlpEgressControl): boolean {
  return (
    a.enabled === b.enabled &&
    a.action === b.action &&
    [...a.zones].sort().join(',') === [...b.zones].sort().join(',')
  );
}

export function hasChanges(diff: PolicyDiff): boolean {
  return (
    diff.enabled.length +
      diff.disabled.length +
      diff.fingerprintsAdded +
      diff.fingerprintsRemoved +
      diff.textFingerprintsAdded +
      diff.textFingerprintsRemoved >
      0 ||
    diff.quarantineChanged ||
    diff.usbControlChanged ||
    diff.egressControlChanged ||
    diff.fingerprintNamesChanged ||
    diff.egressProtectionChanged ||
    diff.textFingerprintNamesChanged
  );
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/** Frases cortas para la barra de guardado: «Activa Tokens de Slack», «+3 documentos». */
export function describeDiff(diff: PolicyDiff): string[] {
  const lines: string[] = [];
  if (diff.enabled.length) lines.push(`Activa: ${diff.enabled.map(ruleLabel).join(', ')}`);
  if (diff.disabled.length) lines.push(`Desactiva: ${diff.disabled.map(ruleLabel).join(', ')}`);
  if (diff.fingerprintsAdded)
    lines.push(`Agrega ${plural(diff.fingerprintsAdded, 'documento', 'documentos')}`);
  if (diff.fingerprintsRemoved)
    lines.push(`Quita ${plural(diff.fingerprintsRemoved, 'documento', 'documentos')}`);
  if (diff.textFingerprintsAdded)
    lines.push(
      `Agrega ${plural(diff.textFingerprintsAdded, 'documento por contenido', 'documentos por contenido')}`,
    );
  if (diff.textFingerprintsRemoved)
    lines.push(
      `Quita ${plural(diff.textFingerprintsRemoved, 'documento por contenido', 'documentos por contenido')}`,
    );
  if (diff.quarantineChanged) lines.push('Cambia la cuarentena de huellas exactas');
  if (diff.usbControlChanged) lines.push('Cambia el control de USB');
  if (diff.egressControlChanged)
    lines.push('Cambia las zonas de salida (USB, nube y portapapeles)');
  if (diff.fingerprintNamesChanged) lines.push('Cambia nombres de documentos');
  if (diff.egressProtectionChanged) lines.push('Cambia el cifrado de archivos al salir');
  if (diff.textFingerprintNamesChanged) lines.push('Cambia nombres de documentos por contenido');
  return lines;
}

/** PDF o Word que el comando de los equipos acepta. El tope es el del extractor (8 MiB). */
export const TEXT_FINGERPRINT_MAX_BYTES = 8 * 1024 * 1024;

export function textFingerprintFileError(file: { readonly size: number }): string | null {
  if (file.size <= 0) return 'El archivo está vacío.';
  if (file.size > TEXT_FINGERPRINT_MAX_BYTES)
    return 'Elige un PDF o un documento Word de hasta 8 MiB.';
  return null;
}

/** Qué decirle a quien registra, a partir del código del comando. El archivo no se menciona. */
export function textFingerprintError(code: string): string {
  switch (code) {
    case 'no_text':
      return 'Ese archivo no tiene texto que se pueda comparar (por ejemplo, un PDF solo de imágenes).';
    case 'unsupported_format':
      return 'Solo se registran PDF y documentos Word (.docx).';
    case 'encrypted_document':
      return 'El documento está protegido con contraseña. Quítala y vuelve a intentarlo.';
    case 'limit_exceeded':
      return 'El documento supera el límite (8 MiB, 100 páginas o el texto extraíble).';
    case 'invalid_document':
      return 'El archivo no es un PDF o un Word válido.';
    case 'unreadable_document':
      return 'No se pudo leer el archivo.';
    case 'timed_out':
      return 'Tardó demasiado. Prueba con un documento más pequeño.';
    case 'extractor_unavailable':
      return 'El servidor no tiene el comando de huellas de los equipos. Avisa a quien administra B89.';
    default:
      return 'No se pudo calcular la huella por contenido.';
  }
}

// ------------------------------------------------------------------ control USB

/**
 * Modo de USB que entiende una persona. `defender` solo aparece si la política ya lo usaba: es el
 * modo heredado por SID, que necesita Active Directory/Entra y licencia de Defender for Endpoint.
 */
export type UsbMode = 'off' | 'read-only' | 'block' | 'defender';

export function usbModeOf(policy: DlpUsbControlPolicy): UsbMode {
  if (!policy.enabled) return 'off';
  if ((policy.engine ?? 'defender') === 'defender') return 'defender';
  return policy.access === 'read-only' ? 'read-only' : 'block';
}

/** Política para un modo local; conserva grupos y confirmación por si se vuelve al modo heredado. */
export function usbPolicyForMode(mode: UsbMode, current: DlpUsbControlPolicy): DlpUsbControlPolicy {
  if (mode === 'defender') return { ...current, enabled: true, engine: 'defender' };
  if (mode === 'off') {
    return {
      ...current,
      enabled: false,
      engine: 'windows-local',
      access: current.access ?? 'read-only',
    };
  }
  return { ...current, enabled: true, engine: 'windows-local', access: mode };
}

export const USB_MODE_LABEL: Record<UsbMode, string> = {
  off: 'Sin restricción',
  'read-only': 'Solo lectura',
  block: 'Bloquear',
  defender: 'Defender por identidad (heredado)',
};

/** Rótulo corto del estado USB que informa cada equipo; `null` si no hay nada que decir. */
export function usbStatusLabel(
  status: string | undefined,
  code: string | null | undefined,
  mode: UsbMode,
): { text: string; tone: 'success' | 'primary' | 'warning' | 'danger' | 'subdued' } | null {
  if (mode === 'off') return null;
  const target =
    mode === 'read-only' ? 'solo lectura' : mode === 'block' ? 'bloqueado' : 'Defender';
  switch (status) {
    case 'active':
      return { text: `USB ${target}`, tone: 'success' };
    case 'pending':
      return { text: 'USB: aplicando', tone: 'primary' };
    case 'conflict':
      return {
        text:
          code === 'LOCAL_POLICY_CONFLICT'
            ? 'USB: otra directiva local o GPO ya controla el USB'
            : 'USB: conflicto con otra política',
        tone: 'warning',
      };
    case 'unsupported':
      return { text: 'USB: este Windows no admite el modo elegido', tone: 'warning' };
    case 'error':
      return { text: 'USB: no se pudo aplicar', tone: 'danger' };
    case 'not-applicable':
      return { text: 'USB: solo Windows', tone: 'subdued' };
    case 'disabled':
      return { text: 'USB: pendiente de recibir la política', tone: 'subdued' };
    default:
      return { text: 'USB: sin confirmar', tone: 'subdued' };
  }
}

const EGRESS_CODE_TEXT: Readonly<Record<string, string>> = {
  PROTECT_TOOL_MISSING: 'falta el módulo de cifrado; reinstala el paquete actual',
  PROTECT_TOOL_FAILED: 'el módulo de cifrado no funciona; reinstala el paquete actual',
  RECIPIENT_MISSING: 'no recibió la clave pública',
  RECIPIENT_INVALID: 'la clave pública no es válida',
  RECIPIENT_PIN_MISMATCH: 'sigue usando la primera clave que recibió; la de la consola es otra',
  REMOVABLE_WATCH_FAILED: 'no pudo vigilar el USB',
  FANOTIFY_UNAVAILABLE: 'este Linux no permite vigilar el USB',
};

/** Estado del cifrado al salir en un equipo; `null` si la política no lo pide. */
export function egressStatusLabel(
  protection: { readonly status: string; readonly code: string | null } | null | undefined,
  enabled: boolean,
): { text: string; tone: 'success' | 'warning' | 'danger' | 'subdued' } | null {
  if (!enabled) return null;
  switch (protection?.status) {
    case 'active':
      return { text: 'Cifra al salir', tone: 'success' };
    case 'error':
      return {
        text: `No cifra bien: ${EGRESS_CODE_TEXT[protection.code ?? ''] ?? protection.code ?? 'sin detalle'}`,
        tone: 'danger',
      };
    case 'not-applicable':
      return { text: 'No cifra: macOS aún no lo admite', tone: 'warning' };
    case 'disabled':
      return { text: 'Cifrado: pendiente de recibir la política', tone: 'subdued' };
    default:
      return { text: 'No informa cifrado; actualiza el agente', tone: 'warning' };
  }
}

export function normalizeUsbGroups(groups: readonly DlpUsbControlGroup[]): DlpUsbControlGroup[] {
  return groups.map((group) => ({
    id: group.id.toLowerCase(),
    name: group.name.trim(),
    identities: [
      ...new Set(group.identities.map((identity) => identity.trim().toUpperCase()).filter(Boolean)),
    ].sort(),
  }));
}

// ------------------------------------------------------------------ equipos

export type EndpointHealth = 'ok' | 'updating' | 'offline' | 'never' | 'reinstall' | 'revoked';

export function endpointHealth(endpoint: DlpEndpoint): EndpointHealth {
  switch (endpoint.status) {
    case 'revoked':
      return 'revoked';
    case 're-enrollment-required':
      return 'reinstall';
    case 'offline':
      return endpoint.lastSeenAt ? 'offline' : 'never';
    case 'updating':
      return 'updating';
    case 'current':
      return 'ok';
    default:
      // Estado que esta versión de la consola no conoce: no lo damos por bueno.
      return 'offline';
  }
}

// ------------------------------------------------------------------ versión del agente

const PLATFORM_LABEL: Readonly<Record<string, string>> = {
  'windows-x64': 'Windows x64',
  'windows-arm64': 'Windows ARM64',
  'macos-x64': 'macOS Intel',
  'macos-arm64': 'macOS Apple Silicon',
  'linux-x64': 'Linux x64',
  'linux-arm64': 'Linux ARM64',
};

/** Compara versiones SemVer (`1.10.0` > `1.9.0`; una prerelease va antes que su versión final). */
export function compareAgentVersions(a: string, b: string): number {
  const parse = (value: string) => {
    const [core = '', pre] = value.split('-', 2);
    return { parts: core.split('.').map((part) => Number.parseInt(part, 10) || 0), pre };
  };
  const left = parse(a);
  const right = parse(b);
  for (let index = 0; index < 3; index += 1) {
    const diff = (left.parts[index] ?? 0) - (right.parts[index] ?? 0);
    if (diff !== 0) return diff;
  }
  if (left.pre === right.pre) return 0;
  if (left.pre === undefined) return 1;
  if (right.pre === undefined) return -1;
  return left.pre < right.pre ? -1 : 1;
}

/** Versión más nueva entre los equipos activos, o null si ninguno la informó. */
export function newestAgentVersion(endpoints: readonly DlpEndpoint[]): string | null {
  let newest: string | null = null;
  for (const endpoint of endpoints) {
    const version = endpoint.agent?.version;
    if (endpoint.status === 'revoked' || !version) continue;
    if (newest === null || compareAgentVersions(version, newest) > 0) newest = version;
  }
  return newest;
}

/**
 * Texto de versión de un equipo: «RabbitDLP 1.2.0 · Windows x64». `outdated` si otro equipo de la
 * flota ya corre una versión más nueva (base para las actualizaciones automáticas).
 */
export function agentVersionLabel(
  endpoint: DlpEndpoint,
  newest: string | null,
): { text: string; outdated: boolean } {
  const agent = endpoint.agent;
  if (!agent) return { text: 'Versión no informada', outdated: false };
  const platform = agent.platform ? (PLATFORM_LABEL[agent.platform] ?? agent.platform) : null;
  return {
    text: `RabbitDLP ${agent.version}${platform ? ` · ${platform}` : ''}`,
    outdated: newest !== null && compareAgentVersions(agent.version, newest) < 0,
  };
}

export const HEALTH_LABEL: Record<EndpointHealth, string> = {
  ok: 'Protegido',
  updating: 'Aplicando cambios',
  offline: 'Sin conexión',
  never: 'Nunca se conectó',
  reinstall: 'Reinstalar',
  revoked: 'Revocado',
};

export const HEALTH_TONE: Record<
  EndpointHealth,
  'success' | 'primary' | 'warning' | 'danger' | 'hollow'
> = {
  ok: 'success',
  updating: 'primary',
  offline: 'warning',
  never: 'warning',
  reinstall: 'danger',
  revoked: 'hollow',
};

/** Qué debe hacer una persona con un equipo en ese estado; `null` si nada. */
export const HEALTH_ACTION: Record<EndpointHealth, string | null> = {
  ok: null,
  updating: null,
  offline: 'Enciende el equipo, conéctalo a la red y, si es portátil, al cargador.',
  never: 'La clave se usó, pero el agente no envió su primer latido.',
  reinstall: 'Revoca este equipo y vuelve a conectarlo con una clave nueva.',
  revoked: null,
};

/**
 * Pasos concretos para un equipo sin conexión, del más probable al menos. Las causas reales vistas
 * en campo: portátil con batería (la tarea programada no arrancaba), agente de una versión anterior
 * que no inicia, y servidor inaccesible desde la red del equipo.
 */
export function offlineSteps(endpoint: DlpEndpoint, now: number): string[] {
  const health = endpointHealth(endpoint);
  if (health !== 'offline' && health !== 'never') return [];
  const lastSeen = endpoint.lastSeenAt ? Date.parse(endpoint.lastSeenAt) : Number.NaN;
  const days = Number.isFinite(lastSeen) ? Math.floor((now - lastSeen) / 86400000) : null;
  const steps = [
    'Confirma que el equipo está encendido, con red y, si es portátil, conectado al cargador o con la versión actual instalada (las versiones anteriores no arrancaban con batería).',
    'En el equipo, abre «Diagnosticar RabbitDLP» como administrador (menú Inicio). Indica si la tarea está detenida, si el agente es antiguo o si no llega al servidor, y con «-Repair» corrige la tarea programada.',
  ];
  if (health === 'never' || (days !== null && days >= 2)) {
    steps.push(
      'Si sigue sin conexión, reinstala el paquete actual de esta página encima del anterior. Mantiene la conexión del equipo: no hace falta otra clave.',
    );
  }
  steps.push(
    'Si el diagnóstico dice que la credencial fue rechazada, revoca el equipo y conéctalo con una clave nueva.',
  );
  return steps;
}

const HEALTH_ORDER: readonly EndpointHealth[] = [
  'reinstall',
  'offline',
  'never',
  'updating',
  'ok',
  'revoked',
];

/** Lo que necesita atención primero; después por nombre. */
export function sortEndpoints(endpoints: readonly DlpEndpoint[]): DlpEndpoint[] {
  return [...endpoints].sort((a, b) => {
    const order = HEALTH_ORDER.indexOf(endpointHealth(a)) - HEALTH_ORDER.indexOf(endpointHealth(b));
    return order !== 0 ? order : a.hostname.localeCompare(b.hostname);
  });
}

export interface FleetSummary {
  /** Equipos con credencial vigente (no revocados). */
  readonly total: number;
  readonly counts: Record<EndpointHealth, number>;
  readonly attention: number;
  readonly headline: string;
  readonly tone: 'success' | 'primary' | 'warning' | 'subdued';
}

export function summarizeFleet(endpoints: readonly DlpEndpoint[]): FleetSummary {
  const counts: Record<EndpointHealth, number> = {
    ok: 0,
    updating: 0,
    offline: 0,
    never: 0,
    reinstall: 0,
    revoked: 0,
  };
  for (const endpoint of endpoints) counts[endpointHealth(endpoint)] += 1;
  const total = endpoints.length - counts.revoked;
  const attention = counts.offline + counts.never + counts.reinstall;
  if (total === 0) {
    return { total, counts, attention, headline: 'Ningún equipo conectado', tone: 'subdued' };
  }
  if (attention > 0) {
    return {
      total,
      counts,
      attention,
      // «1 de 3 equipos necesita atención»: el sustantivo concuerda con el total, el verbo con
      // los que necesitan atención.
      headline: `${attention} de ${total} ${total === 1 ? 'equipo' : 'equipos'} ${attention === 1 ? 'necesita' : 'necesitan'} atención`,
      tone: 'warning',
    };
  }
  if (counts.updating > 0) {
    return {
      total,
      counts,
      attention,
      headline: `${plural(counts.updating, 'equipo está', 'equipos están')} recibiendo la última política`,
      tone: 'primary',
    };
  }
  return {
    total,
    counts,
    attention,
    headline:
      total === 1
        ? 'El equipo tiene la política al día'
        : `Los ${total} equipos tienen la política al día`,
    tone: 'success',
  };
}

/** Cuántos equipos activos ya confirmaron la revisión indicada. */
export function rolloutProgress(
  endpoints: readonly DlpEndpoint[],
  revision: number,
): { applied: number; total: number } {
  const active = endpoints.filter((endpoint) => endpointHealth(endpoint) !== 'revoked');
  return {
    // Con grupos (docs/32) cada equipo tiene su propia revisión vigente.
    applied: active.filter(
      (endpoint) => (endpoint.currentRevision ?? -1) >= (endpoint.desiredRevision ?? revision),
    ).length,
    total: active.length,
  };
}

// ------------------------------------------------------------------ grupos de política

/** Rótulo de los equipos sin grupo: reciben la política base. */
export const UNASSIGNED_GROUP_LABEL = 'Sin asignar';

export function groupNameOf(
  groups: readonly { readonly id: string; readonly name: string }[],
  id: string | null | undefined,
): string {
  if (!id) return UNASSIGNED_GROUP_LABEL;
  return groups.find((group) => group.id === id)?.name ?? 'Grupo archivado';
}

/** Equipos activos (no revocados) de un grupo; `null` = «Sin asignar». */
export function groupMembers(
  endpoints: readonly DlpEndpoint[],
  groupId: string | null,
): DlpEndpoint[] {
  return endpoints.filter(
    (endpoint) => endpointHealth(endpoint) !== 'revoked' && (endpoint.groupId ?? null) === groupId,
  );
}

export interface GroupRollout {
  readonly total: number;
  /** Confirmó la revisión que le corresponde. */
  readonly confirmed: number;
  /** Conectado, aún sin confirmar. */
  readonly pending: number;
  /** Sin conexión: la aplicará al volver. */
  readonly offline: number;
  /** Windows informó un conflicto o error del control USB. */
  readonly failed: number;
}

/** Estado de aplicación de un grupo, cada equipo en una sola categoría. */
export function groupRollout(members: readonly DlpEndpoint[]): GroupRollout {
  const counts = { total: 0, confirmed: 0, pending: 0, offline: 0, failed: 0 };
  for (const endpoint of members) {
    const health = endpointHealth(endpoint);
    if (health === 'revoked') continue;
    counts.total += 1;
    const applied =
      endpoint.currentRevision !== null &&
      endpoint.desiredRevision !== undefined &&
      endpoint.currentRevision >= endpoint.desiredRevision;
    if (endpoint.usbControlStatus === 'error' || endpoint.usbControlStatus === 'conflict') {
      counts.failed += 1;
    } else if (applied) {
      counts.confirmed += 1;
    } else if (health === 'offline' || health === 'never') {
      counts.offline += 1;
    } else {
      counts.pending += 1;
    }
  }
  return counts;
}

/** «12 equipos · 8 confirmados · 3 pendientes · 1 con error» (omite los ceros). */
export function groupRolloutSentence(rollout: GroupRollout): string {
  const plural = (count: number, one: string, many: string) =>
    `${count} ${count === 1 ? one : many}`;
  const parts = [plural(rollout.total, 'equipo', 'equipos')];
  if (rollout.total === 0) return parts[0]!;
  if (rollout.confirmed) parts.push(plural(rollout.confirmed, 'confirmado', 'confirmados'));
  if (rollout.pending) parts.push(plural(rollout.pending, 'pendiente', 'pendientes'));
  if (rollout.offline) parts.push(`${rollout.offline} sin conexión`);
  if (rollout.failed) parts.push(`${rollout.failed} con error`);
  return parts.join(' · ');
}

/** Estado de un equipo dentro de su grupo, en texto (no solo color). */
export function memberState(
  endpoint: DlpEndpoint,
): 'Confirmada' | 'Pendiente' | 'Sin conexión' | 'Con error' {
  const one = groupRollout([endpoint]);
  if (one.failed) return 'Con error';
  if (one.confirmed) return 'Confirmada';
  if (one.offline) return 'Sin conexión';
  return 'Pendiente';
}

// ------------------------------------------------------------------ mapa de políticas

/** Lo que incluye un documento de política, en la forma que devuelve la lista de grupos. */
export function policyMapOf(policy: DlpPolicyDocument): DlpPolicyMap {
  const textFingerprintCount = policy.fingerprintsTextV1?.length ?? 0;
  return {
    policyVersion: policy.policyVersion,
    enabledRuleIds: [...policy.enabledRuleIds],
    fingerprintCount: policy.fingerprintsSha256.length,
    ...(textFingerprintCount > 0 ? { textFingerprintCount } : {}),
    quarantineExactFingerprints: policy.quarantineExactFingerprints,
    usbControl: {
      enabled: policy.usbControl.enabled,
      engine: policy.usbControl.engine,
      access: policy.usbControl.access,
    },
  };
}

/**
 * Política que reciben de verdad los equipos de un grupo: la base si hereda, la propia si no.
 * `null` si no se pudo leer (grupo propio sin mapa o base aún sin cargar).
 */
export function effectivePolicyMap(
  group: DlpGroup | null,
  base: DlpPolicyMap | null,
): DlpPolicyMap | null {
  if (!group || group.inherited) return base;
  return group.policy ?? null;
}

/** Modo USB de un mapa (sin grupos ni licencia: solo lo que se ve). */
export function usbModeOfMap(map: DlpPolicyMap): UsbMode {
  return usbModeOf({ ...map.usbControl, supportedPlanConfirmed: false, allowedGroups: [] });
}

export function documentsLabel(map: DlpPolicyMap): string {
  const text = map.textFingerprintCount ?? 0;
  if (map.fingerprintCount === 0 && text === 0) return 'Ninguno';
  const parts: string[] = [];
  if (map.fingerprintCount > 0) {
    parts.push(
      `${map.fingerprintCount} ${map.fingerprintCount === 1 ? 'documento' : 'documentos'}`,
    );
  }
  if (text > 0) parts.push(`${text} por contenido`);
  return parts.join(', ');
}

/** «7 de 11 reglas · 2 documentos (cuarentena) · USB: Solo lectura». */
export function policyIncludesSentence(map: DlpPolicyMap): string {
  const rules = DLP_RULES.filter((rule) => map.enabledRuleIds.includes(rule.id)).length;
  const parts = [`${rules} de ${DLP_RULES.length} reglas`];
  const textDocuments = map.textFingerprintCount ?? 0;
  if (map.fingerprintCount > 0 || textDocuments > 0) {
    const quarantine =
      map.fingerprintCount > 0 && map.quarantineExactFingerprints
        ? '(cuarentena)'
        : '(solo alerta)';
    parts.push(`${documentsLabel(map)} ${quarantine}`);
  }
  parts.push(`USB: ${USB_MODE_LABEL[usbModeOfMap(map)]}`);
  return parts.join(' · ');
}

// ------------------------------------------------------------------ instalación

export type InstallOs = 'windows' | 'macos' | 'linux';

export interface InstallInput {
  readonly os: InstallOs;
  /** Origen público de la consola; el agente llama a `{origen}/api/dlp/agent/...`. */
  readonly controlPlaneUrl: string;
}

/** Cada sistema se instala con su asistente gráfico; nunca con un ZIP y un comando. */
export const INSTALLER_LABEL: Readonly<Record<InstallOs, string>> = {
  windows: 'asistente de Windows (.exe)',
  macos: 'paquete del Instalador de macOS (.pkg)',
  linux: 'asistente de Linux (.run)',
};

/**
 * Pasos para la persona que instala. Las carpetas, el servidor Wazuh y la clave se piden dentro
 * del asistente: la clave se pega en una entrada oculta y no queda en historiales ni procesos.
 */
export function installerSteps(os: InstallOs): readonly string[] {
  switch (os) {
    case 'windows':
      return [
        'Descarga el asistente de Windows (.exe) de la arquitectura del equipo en «Instalar RabbitDLP».',
        'Ábrelo con doble clic y acepta el permiso de administrador de Windows.',
        'Sigue el asistente: confirma el servidor Wazuh, elige las carpetas aprobadas y, en «Conectar con B89», pega la URL y la clave de abajo.',
      ];
    case 'macos':
      return [
        'Descarga el paquete de macOS (.pkg) para Apple Silicon o Intel en «Instalar RabbitDLP».',
        'Ábrelo con doble clic y sigue el Instalador de macOS. Mientras el paquete no esté firmado por B89, usa clic derecho → Abrir.',
        'Al terminar, el instalador pide las carpetas aprobadas, la URL y la clave de abajo.',
      ];
    case 'linux':
      return [
        'Descarga el asistente de Linux (.run) de la arquitectura del equipo en «Instalar RabbitDLP».',
        'Ábrelo con doble clic (en Propiedades, permite ejecutarlo como programa). El asistente comprueba su integridad antes de empezar.',
        'Elige las carpetas aprobadas, pega la URL y la clave de abajo y confirma con la contraseña de administrador.',
      ];
  }
}

// ------------------------------------------------------------------ asistente de conexión

export type WizardState =
  | { readonly step: 'closed' }
  | {
      readonly step: 'create';
      readonly busy: boolean;
      readonly error: unknown;
      readonly stepUp: boolean;
    }
  | { readonly step: 'waiting'; readonly token: DlpEnrollmentToken }
  | { readonly step: 'connected'; readonly hostname: string; readonly endpointId: string }
  | { readonly step: 'expired' };

export type WizardEvent =
  | { readonly type: 'open' }
  | { readonly type: 'close' }
  | { readonly type: 'creating' }
  | { readonly type: 'created'; readonly token: DlpEnrollmentToken }
  | { readonly type: 'createFailed'; readonly error: unknown }
  | { readonly type: 'status'; readonly status: EnrollmentCheck }
  | { readonly type: 'tick'; readonly now: number };

export type EnrollmentCheck =
  | { readonly state: 'waiting' }
  | { readonly state: 'connected'; readonly hostname: string; readonly endpointId: string }
  | { readonly state: 'expired' }
  /** Error de red o del servidor: se reintenta en el siguiente sondeo sin molestar. */
  | { readonly state: 'unknown' };

export function wizardReducer(state: WizardState, event: WizardEvent): WizardState {
  switch (event.type) {
    case 'open':
      return state.step === 'waiting'
        ? state
        : { step: 'create', busy: false, error: null, stepUp: false };
    case 'close':
      return { step: 'closed' };
    case 'creating':
      return { step: 'create', busy: true, error: null, stepUp: false };
    case 'created':
      return { step: 'waiting', token: event.token };
    case 'createFailed': {
      const stepUp = event.error instanceof B89ApiError && event.error.code === 'STEP_UP_REQUIRED';
      return { step: 'create', busy: false, error: stepUp ? null : event.error, stepUp };
    }
    case 'status':
      if (state.step !== 'waiting') return state;
      if (event.status.state === 'connected') {
        return {
          step: 'connected',
          hostname: event.status.hostname,
          endpointId: event.status.endpointId,
        };
      }
      if (event.status.state === 'expired') return { step: 'expired' };
      return state;
    case 'tick':
      if (state.step === 'waiting' && Date.parse(state.token.expiresAt) <= event.now)
        return { step: 'expired' };
      return state;
    default:
      return state;
  }
}

/** Consulta una vez si la clave ya se usó. Un 404 significa que la clave venció y se limpió. */
export async function checkEnrollment(api: B89ApiClient, id: string): Promise<EnrollmentCheck> {
  let status: DlpEnrollmentStatus;
  try {
    status = await getDlpEnrollmentStatus(api, id);
  } catch (error) {
    if (error instanceof B89ApiError && error.code === 'RESOURCE_UNAVAILABLE') {
      return { state: 'expired' };
    }
    return { state: 'unknown' };
  }
  if ((status.state === 'connected' || status.state === 'revoked') && status.endpoint) {
    return {
      state: 'connected',
      hostname: status.endpoint.hostname,
      endpointId: status.endpoint.id,
    };
  }
  if (status.state === 'expired') return { state: 'expired' };
  return { state: 'waiting' };
}

export function minutesLeft(expiresAt: string, now: number): number {
  return Math.max(0, Math.ceil((Date.parse(expiresAt) - now) / 60000));
}

// ------------------------------------------------------------------ instalación de un clic (docs/33)

export interface InstallerChoice {
  readonly target: DlpProvisioningTarget;
  readonly label: string;
  readonly detail: string;
  /** Tipo de archivo que se descarga. */
  readonly kind: string;
}

/** Un instalador por sistema: cada uno lleva x64 y ARM64 e instala la versión nativa del equipo. */
export const INSTALLER_CHOICES: readonly InstallerChoice[] = [
  {
    target: 'windows',
    label: 'Windows',
    kind: '.exe',
    detail: 'Un solo instalador .exe para 64 bits (Intel/AMD) y ARM64',
  },
  {
    target: 'macos',
    label: 'macOS',
    kind: '.pkg',
    detail: 'Un solo instalador .pkg para Apple Silicon e Intel',
  },
  {
    target: 'linux',
    label: 'Linux',
    kind: '.run',
    detail: 'Un solo asistente .run para 64 bits (Intel/AMD) y ARM64',
  },
];

/**
 * Sistema del navegador para preseleccionar la descarga. Solo es una sugerencia: quien administra
 * suele descargar para otro equipo y puede elegir otro sistema. La arquitectura no importa: cada
 * instalador lleva x64 y ARM64.
 */
export function suggestedInstaller(agent: {
  readonly userAgent?: string;
  readonly platform?: string;
  readonly userAgentData?: { readonly platform?: string } | undefined;
}): DlpProvisioningTarget {
  const platform =
    `${agent.userAgentData?.platform ?? ''} ${agent.platform ?? ''} ${agent.userAgent ?? ''}`.toLowerCase();
  if (/mac|iphone|ipad/u.test(platform)) return 'macos';
  if (/linux|x11|cros/u.test(platform) && !/android/u.test(platform)) return 'linux';
  return 'windows';
}

/** Validez de la autorización que se ofrece al descargar (la API admite 1 h – 7 días). */
export const PROVISIONING_TTL_OPTIONS: readonly {
  readonly hours: number;
  readonly label: string;
}[] = [
  { hours: 8, label: '8 horas' },
  { hours: 24, label: '1 día' },
  { hours: 72, label: '3 días' },
  { hours: 168, label: '7 días' },
];

/** Cuántos equipos puede inscribir un mismo instalador (la API admite 1–1000). */
export const ENROLLMENT_LIMIT_OPTIONS: readonly number[] = [1, 10, 50, 200, 1000];

/** «21,7 MB»; «—» si no se conoce. */
export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes <= 0) return '—';
  const megabytes = bytes / 1000000;
  return megabytes >= 1
    ? `${megabytes.toLocaleString('es-PE', { maximumFractionDigits: 1 })} MB`
    : `${Math.max(1, Math.round(bytes / 1000)).toLocaleString('es-PE')} kB`;
}

/** Estado legible de una clave de instalación. */
export function provisioningKeyLabel(key: {
  readonly state: 'active' | 'exhausted' | 'expired' | 'revoked';
}): string {
  switch (key.state) {
    case 'active':
      return 'Activo';
    case 'exhausted':
      return 'Cupo completo';
    case 'expired':
      return 'Vencido';
    default:
      return 'Revocado';
  }
}

/** Nombre que se muestra: el alias si lo hay; el hostname real siempre queda visible aparte. */
export function endpointDisplayName(
  endpoint: Pick<DlpEndpoint, 'hostname' | 'displayName'>,
): string {
  const alias = endpoint.displayName?.trim();
  return alias ? alias : endpoint.hostname;
}

const OS_LABEL: Readonly<Record<string, string>> = {
  windows: 'Windows',
  macos: 'macOS',
  linux: 'Linux',
};
const ARCH_LABEL: Readonly<Record<string, string>> = {
  x64: '64 bits',
  arm64: 'ARM64',
  x86: '32 bits',
};
const CHASSIS_LABEL: Readonly<Record<string, string>> = {
  desktop: 'Escritorio',
  laptop: 'Portátil',
  tablet: 'Tableta',
  server: 'Servidor',
  virtual: 'Máquina virtual',
};

/** «Windows 10.0.26100 · ARM64 · Portátil»; `null` si el instalador no declaró nada. */
export function deviceSummary(endpoint: Pick<DlpEndpoint, 'device'>): string | null {
  const device = endpoint.device;
  if (!device || (!device.osFamily && !device.architecture && !device.chassisType)) return null;
  const os = device.osFamily && OS_LABEL[device.osFamily];
  const parts = [
    os ? (device.osVersion ? `${os} ${device.osVersion}` : os) : 'Sistema desconocido',
    device.architecture && ARCH_LABEL[device.architecture]
      ? ARCH_LABEL[device.architecture]
      : 'Arquitectura desconocida',
    device.chassisType && CHASSIS_LABEL[device.chassisType]
      ? CHASSIS_LABEL[device.chassisType]
      : 'Tipo de equipo desconocido',
  ];
  return parts.join(' · ');
}

/** Estado del aviso de Teams «equipo conectado», o `null` si no hubo (equipos anteriores). */
export function connectionNoticeLabel(
  endpoint: Pick<DlpEndpoint, 'connectionNotice'>,
): { readonly tone: 'ok' | 'warn' | 'muted'; readonly text: string } | null {
  const notice = endpoint.connectionNotice;
  if (!notice) return null;
  if (notice.state === 'sent') return { tone: 'ok', text: 'Aviso de conexión enviado a Teams' };
  if (notice.state === 'failed') {
    return {
      tone: 'warn',
      text: `Aviso de conexión no entregado a Teams (${notice.lastError ?? 'sin detalle'})`,
    };
  }
  return {
    tone: 'muted',
    text:
      notice.attempts > 0
        ? `Aviso de conexión pendiente (reintento ${notice.attempts})`
        : 'Aviso de conexión pendiente',
  };
}
