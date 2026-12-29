/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Qué encontró RabbitDLP (Ferrispector), leído del documento original de Wazuh de una alerta
 * 101110-101112 (hallazgo) o 101133, 101134 y 101136 (archivo que salió del equipo). Puro: lo usan el detalle de la alerta, la investigación y la pregunta a Bunny.
 *
 * Desde RabbitDLP 1.4.1 (docs/33, decisión del dueño) el agente envía la ruta, el nombre, la
 * línea y un extracto ENMASCARADO de la coincidencia; nunca el archivo ni el dato en claro. Los
 * agentes anteriores no los envían: esta lectura no inventa lo que no llega.
 */

import { DLP_EGRESS_RULES, DLP_FINDING_RULES } from './dlp_findings';
import { dlpSecretFingerprints } from './dlp_secrets';

export type DlpEvidenceKind =
  'sensitive' | 'credential' | 'fingerprint' | 'encrypted' | 'plaintext' | 'unreadable';

export interface DlpEvidence {
  readonly kind: DlpEvidenceKind;
  readonly ruleId: string;
  /** Regla de Ferrispector (`B89_CRED_GITHUB_TOKEN`…), o null si no llegó. */
  readonly detector: string | null;
  /** Nombre en español de lo encontrado («Tokens de GitHub», «Números de DNI»…). */
  readonly what: string;
  /** Una frase para quien no conoce la regla. */
  readonly summary: string;
  readonly endpoint: string | null;
  readonly extension: string | null;
  readonly sizeBytes: number | null;
  /** Cuándo lo vio el agente en el equipo (puede ir unos segundos antes que la alerta). */
  readonly observedAt: string | null;
  readonly fileSha256: string | null;
  readonly policySha256: string | null;
  readonly mitre: readonly string[];
  /** Agentes ≥ 1.4.1: dónde está el archivo y qué coincidió (enmascarado). */
  readonly fileName: string | null;
  readonly filePath: string | null;
  readonly matchLine: number | null;
  readonly matchExcerpt: string | null;
  /** Regla 101132: zona de salida (`usb`, `cloud`), acción del agente y dueño del archivo. */
  readonly egressZone: string | null;
  readonly egressAction: string | null;
  readonly fileOwner: string | null;
  /**
   * RabbitDLP ≥ 1.5.1: huellas NO reversibles de los valores encontrados (la primera corresponde al
   * extracto). El mismo secreto en otro archivo del equipo comparte huella; nunca es el valor.
   */
  readonly secretFingerprints: readonly string[];
}

/**
 * Nombres visibles de las reglas de Ferrispector. Mismos textos que el catálogo de la pantalla
 * DLP (`public/components/dlp_model.ts`), aquí sin dependencias para usarlos en `common`.
 */
export const DLP_DETECTOR_LABEL: Readonly<Record<string, string>> = {
  B89_CRED_PRIVATE_KEY_PEM: 'Claves privadas (PEM, SSH)',
  B89_CRED_GITHUB_TOKEN: 'Tokens de GitHub',
  B89_CRED_SLACK_TOKEN: 'Tokens de Slack',
  B89_CRED_GOOGLE_API_KEY: 'Claves de API de Google',
  B89_CRED_AZURE_STORAGE_KEY: 'Claves de Azure Storage',
  B89_CRED_OPENAI_API_KEY: 'Claves de API de OpenAI',
  B89_CRED_AWS_ACCESS_KEY_PAIR: 'Claves de acceso de AWS',
  B89_SECRET_DATABASE_CONNECTION: 'Conexiones a bases de datos con contraseña',
  B89_SECRET_CREDENTIAL_ASSIGNMENT: 'Contraseñas escritas en archivos',
  B89_SECRET_SHORT_PASSWORD: 'Posibles contraseñas cortas',
  B89_PII_PERU_DNI_CONTEXTUAL: 'Números de DNI',
  B89_PII_EIGHT_DIGITS: 'Números de ocho dígitos (posible DNI)',
  B89_PII_PERU_RUC_CONTEXTUAL: 'Números de RUC',
  B89_DLP_EXACT_FILE_FINGERPRINT: 'Copia de un documento protegido',
  B89_DLP_TEXT_FINGERPRINT: 'Mismo texto que un documento registrado',
};

const KIND_OF_RULE: Readonly<Record<string, DlpEvidenceKind>> = {
  '101110': 'sensitive',
  '101111': 'credential',
  '101112': 'fingerprint',
  '101133': 'encrypted',
  '101134': 'plaintext',
  '101136': 'unreadable',
};

/** 101132 cubre los tres tipos: el detector dice cuál. */
function kindOfDetector(detector: string | null): DlpEvidenceKind {
  if (!detector) return 'sensitive';
  if (detector === 'B89_DLP_EXACT_FILE_FINGERPRINT' || detector === 'B89_DLP_TEXT_FINGERPRINT') {
    return 'fingerprint';
  }
  return /^B89_(CRED|SECRET)_/u.test(detector) ? 'credential' : 'sensitive';
}

/** «USB» / «nube» y qué hizo el agente, para títulos y la ficha. */
export const DLP_EGRESS_ZONE_LABEL: Readonly<Record<string, string>> = {
  usb: 'memoria USB',
  cloud: 'carpeta sincronizada con la nube',
};
export const DLP_EGRESS_ACTION_LABEL: Readonly<Record<string, string>> = {
  quarantined: 'Retenido en cuarentena',
  alerted: 'Solo alerta (la política no retiene)',
  bypassed: 'Permitido por un permiso temporal',
  failed: 'No se pudo retener',
};

const SUMMARY: Readonly<Record<DlpEvidenceKind, string>> = {
  sensitive:
    'Un archivo del equipo contiene datos personales o de negocio que la política marca como sensibles.',
  credential:
    'Un archivo del equipo guarda una credencial en texto: quien abra el archivo puede usarla.',
  fingerprint:
    'Apareció en el equipo una copia idéntica de un documento registrado como protegido.',
  encrypted:
    'Alguien llevó un archivo sensible a un USB o a una carpeta que sale del equipo. La copia quedó cifrada: sin la clave de la empresa no se puede leer.',
  plaintext: 'Un archivo sensible salió del equipo y no se pudo cifrar: esa copia se puede leer.',
  unreadable:
    'Salió del equipo un archivo con contraseña, RAR o 7z. RabbitDLP no puede revisar su contenido y no lo cifró.',
};

type Json = Record<string, unknown>;
const obj = (value: unknown): Json =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
const text = (value: unknown, max = 256): string | null =>
  typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : null;
const HEX64 = /^[0-9a-f]{64}$/iu;
const hash = (value: unknown): string | null => {
  const candidate = text(value, 64);
  return candidate && HEX64.test(candidate) ? candidate.toLowerCase() : null;
};

/** Wazuh guarda los números de `data.*` como texto (`"36"`); se aceptan ambos. */
function size(value: unknown): number | null {
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d{1,15}$/u.test(value)
        ? Number(value)
        : NaN;
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : null;
}

export function isDlpFindingRule(ruleId: string | null | undefined): boolean {
  return Boolean(
    ruleId && ([...DLP_FINDING_RULES, ...DLP_EGRESS_RULES] as readonly string[]).includes(ruleId),
  );
}

/** `_source` de Wazuh → evidencia DLP; null si el documento no es un hallazgo de Ferrispector. */
export function dlpEvidenceOf(raw: unknown): DlpEvidence | null {
  const source = obj(raw);
  const rule = obj(source.rule);
  const data = obj(source.data);
  const ruleId = text(rule.id, 16);
  if (!ruleId || !isDlpFindingRule(ruleId)) return null;
  if (data.integration !== undefined && data.integration !== 'b89_ferrispector') return null;
  const detector = text(data.yara_rule_id, 96);
  const kind = KIND_OF_RULE[ruleId] ?? kindOfDetector(detector);
  const what = detector
    ? (DLP_DETECTOR_LABEL[detector] ?? 'Otro dato sensible')
    : kind === 'fingerprint'
      ? DLP_DETECTOR_LABEL.B89_DLP_EXACT_FILE_FINGERPRINT!
      : kind === 'credential'
        ? 'Credencial'
        : kind === 'unreadable'
          ? 'Archivo que no se puede revisar'
          : 'Dato sensible';
  const extension = text(data.file_extension, 32);
  const mitre = Array.isArray(obj(rule.mitre).id)
    ? (obj(rule.mitre).id as unknown[])
        .map((id) => text(id, 32))
        .filter((id): id is string => id !== null)
    : [];
  return {
    kind,
    ruleId,
    detector,
    what,
    summary:
      detector === 'B89_DLP_TEXT_FINGERPRINT'
        ? 'Apareció un PDF o un Word con el mismo texto que un documento registrado. La coincidencia alerta; no mueve el archivo.'
        : SUMMARY[kind],
    endpoint: text(data.endpoint, 128) ?? text(obj(source.agent).name, 128),
    extension: extension
      ? (extension.startsWith('.') ? extension : `.${extension}`).toLowerCase()
      : null,
    sizeBytes: size(data.file_size_bytes),
    observedAt: text(data.observed_at, 40),
    fileSha256: hash(data.file_sha256),
    policySha256: hash(data.policy_sha256),
    mitre,
    fileName: text(data.file_name, 260),
    filePath: text(data.file_path, 1024),
    matchLine: size(data.match_line),
    matchExcerpt: text(data.match_excerpt, 300),
    egressZone: text(data.egress_zone, 16),
    egressAction: text(data.egress_action, 24),
    fileOwner: text(data.file_owner, 256),
    secretFingerprints: dlpSecretFingerprints(data),
  };
}

/** `36` → «36 bytes»; `2_400_000` → «2,3 MB». */
export function formatDlpSize(bytes: number | null): string | null {
  if (bytes === null) return null;
  if (bytes < 1024) return `${bytes} ${bytes === 1 ? 'byte' : 'bytes'}`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toLocaleString('es-PE', { maximumFractionDigits: 1 })} ${units[unit]}`;
}

/** Frase corta para un título o una notificación: «Tokens de GitHub en un archivo .txt · ADRIAN». */
export function dlpHeadline(evidence: DlpEvidence): string {
  const zone = evidence.egressZone ? DLP_EGRESS_ZONE_LABEL[evidence.egressZone] : undefined;
  const where = zone
    ? `copiado a ${zone}`
    : evidence.extension
      ? `en un archivo ${evidence.extension}`
      : 'en un archivo';
  return evidence.endpoint
    ? `${evidence.what} ${where} · ${evidence.endpoint}`
    : `${evidence.what} ${where}`;
}

/** Qué hacer primero, por tipo de hallazgo. Lo completa la guía de la regla. */
export const DLP_FIRST_STEPS: Readonly<Record<DlpEvidenceKind, readonly string[]>> = {
  sensitive: [
    'Pregunta a la persona del equipo para qué tiene ese archivo y si debe estar ahí.',
    'Si no hay motivo, que lo mueva a la carpeta autorizada o lo borre; si salió del equipo, abre un incidente.',
  ],
  credential: [
    'Da por expuesta la credencial: pide a su dueño que la revoque o la rote hoy mismo.',
    'Después, que borre el archivo o quite el secreto; buscar el mismo SHA-256 en otros equipos dice si se copió.',
  ],
  encrypted: [
    'Habla con la persona del equipo: qué archivo era, a quién iba y si estaba autorizado.',
    'Si no lo estaba, abre un incidente. Si contenía una credencial, rótala igual.',
  ],
  plaintext: [
    'Recupera el USB o borra la copia de la carpeta compartida ahora.',
    'Rota las credenciales que tuviera el archivo y abre un incidente.',
    'Mira en «DLP de endpoints» por qué ese equipo no cifra.',
  ],
  unreadable: [
    'Pregunta a la persona qué contiene y por qué lo protegió así.',
    'Si no hay motivo de trabajo, recupera la copia y abre un incidente.',
  ],
  fingerprint: [
    'Confirma con la persona por qué tiene una copia del documento protegido.',
    'Si no está autorizada, abre un incidente: la copia es idéntica al original.',
  ],
};

/** Pregunta para Bunny con los datos del hallazgo: así no tiene que adivinar qué pasó. */
export function dlpBunnyQuestion(
  alert: { id: string; priority: string; occurredAt: string },
  evidence: DlpEvidence,
): string {
  const lines = [
    `Ayúdame con este hallazgo DLP de RabbitDLP (alerta ${alert.id}, ${alert.priority}, ${alert.occurredAt}).`,
    `Qué encontró: ${evidence.what}${evidence.detector ? ` (regla ${evidence.detector})` : ''}, regla de Wazuh ${evidence.ruleId}.`,
  ];
  const file = [
    evidence.extension ? `extensión ${evidence.extension}` : null,
    formatDlpSize(evidence.sizeBytes),
    evidence.fileSha256 ? `SHA-256 ${evidence.fileSha256}` : null,
  ].filter(Boolean);
  if (evidence.endpoint) lines.push(`Equipo: ${evidence.endpoint}.`);
  if (file.length > 0) lines.push(`Archivo: ${file.join(', ')}.`);
  lines.push(
    '¿Hay otros hallazgos DLP de este equipo o del mismo SHA-256 en otros equipos? ¿Qué tan grave es y qué recomiendas?',
    'Si te lo pido, prepara un informe del hallazgo para dirección.',
  );
  return lines.join('\n');
}
