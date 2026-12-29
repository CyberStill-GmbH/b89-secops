/**
 * Texto legible de los hallazgos RabbitDLP (reglas Wazuh 101110–101112, 101133, 101134, 101136 y 101160–101162) para los avisos de
 * Teams/correo y para Bunny. La regla Wazuh describe el hallazgo con el ID técnico del detector
 * («regla B89_CRED_GITHUB_TOKEN») y con el nombre interno del agente (Ferrispector); el analista
 * necesita saber qué tipo de dato se encontró, por qué importa y qué hacer primero.
 *
 * Las etiquetas son las mismas que muestra la consola (b89_ops common/dlp_evidence.ts).
 */

export const DLP_DETECTOR_LABEL: Readonly<Record<string, string>> = Object.freeze({
  B89_CRED_PRIVATE_KEY_PEM: 'claves privadas (PEM, SSH)',
  B89_CRED_GITHUB_TOKEN: 'tokens de GitHub',
  B89_CRED_SLACK_TOKEN: 'tokens de Slack',
  B89_CRED_GOOGLE_API_KEY: 'claves de API de Google',
  B89_CRED_AZURE_STORAGE_KEY: 'claves de Azure Storage',
  B89_CRED_OPENAI_API_KEY: 'claves de API de OpenAI',
  B89_CRED_AWS_ACCESS_KEY_PAIR: 'claves de acceso de AWS',
  B89_SECRET_DATABASE_CONNECTION: 'conexiones a bases de datos con contraseña',
  B89_SECRET_CREDENTIAL_ASSIGNMENT: 'contraseñas escritas en archivos',
  B89_SECRET_SHORT_PASSWORD: 'posibles contraseñas cortas',
  B89_PII_PERU_DNI_CONTEXTUAL: 'números de DNI',
  B89_PII_EIGHT_DIGITS: 'números de ocho dígitos (posible DNI)',
  B89_PII_PERU_RUC_CONTEXTUAL: 'números de RUC',
  B89_DLP_EXACT_FILE_FINGERPRINT: 'copia de un documento protegido',
});

const FINDINGS: Readonly<Record<string, { why: string; next: string }>> = Object.freeze({
  '101110': {
    why: 'Un archivo del equipo contiene datos personales o de negocio que la política DLP marca como sensibles; si el archivo sale del equipo, hay exposición de datos.',
    next: 'Abre el archivo indicado en la ruta del hallazgo con el usuario del equipo y confirma si debe estar ahí; si no, muévelo a una ubicación protegida o elimínalo y cierra la alerta con la decisión.',
  },
  '101111': {
    why: 'Un archivo del equipo guarda una credencial en texto: quien lo abra o lo copie puede usarla para entrar al servicio.',
    next: 'Rota o revoca la credencial en su servicio de origen (GitHub, AWS, la base de datos…), pide al usuario que borre el archivo y busca el mismo SHA-256 en otros equipos.',
  },
  '101112': {
    why: 'Apareció en el equipo una copia idéntica de un documento registrado como protegido: puede ser una fuga en curso.',
    next: 'Averigua con el usuario cómo llegó la copia al equipo, busca el mismo SHA-256 en otros equipos y, si no está autorizado, contén el equipo desde «DLP en equipos».',
  },
  '101133': {
    why: 'Alguien llevó un archivo con datos sensibles a un USB o a una carpeta que sale del equipo. RabbitDLP cifró esa copia: sin la clave de la empresa no se puede leer.',
    next: 'Habla con el usuario del equipo para saber qué archivo era y a quién iba. Si no estaba autorizado, abre un incidente; si contenía una credencial, rótala igual.',
  },
  '101134': {
    why: 'Un archivo con datos sensibles llegó a un USB o a una carpeta que sale del equipo y no se pudo cifrar: esa copia se puede leer.',
    next: 'Recupera el USB o borra la copia de la carpeta compartida ahora, rota las credenciales que tuviera y revisa el código de error para corregir el cifrado en ese equipo.',
  },
  '101136': {
    why: 'Salió del equipo un archivo que RabbitDLP no puede leer por dentro (con contraseña, RAR o 7z): puede llevar datos sensibles y no se cifró.',
    next: 'Pregunta al usuario qué contiene y por qué lo protegió así. Si no hay motivo de trabajo, recupera el USB o borra la copia de la carpeta compartida y abre un incidente.',
  },
  '101160': {
    why: 'Un correo hacia un destinatario externo coincidió con una regla de credenciales. En auditoría el mensaje salió; la credencial debe tratarse como expuesta.',
    next: 'Rota o revoca la credencial, confirma el destinatario y revisa si las reglas de transporte deben pasar a Block.',
  },
  '101161': {
    why: 'Exchange rechazó un correo con credencial hacia un destinatario externo. El intento de salida ya ocurrió.',
    next: 'Rota o revoca la credencial y confirma con el remitente el canal aprobado (bóveda).',
  },
  '101162': {
    why: 'Un correo externo coincidió con el patrón de contraseña corta. Ese patrón nunca bloquea: puede ser un falso positivo.',
    next: 'Confirma si el texto era una contraseña real; si lo era, rótala. No pases esta regla a Block.',
  },
});

export function isDlpFindingRule(ruleId: string | null | undefined): boolean {
  return Boolean(ruleId && FINDINGS[ruleId]);
}

/** Por qué importa y primer paso de un hallazgo DLP, o `undefined` si la regla no es 101110–101112, 101133, 101134, 101136 ni 101160–101162. */
export function dlpFindingExplanation(
  ruleId: string | null | undefined,
): { why: string; next: string } | undefined {
  return ruleId ? FINDINGS[ruleId] : undefined;
}

/**
 * «B89 DLP: Ferrispector encontró una credencial … (regla B89_CRED_GITHUB_TOKEN).»
 * → «B89 DLP: RabbitDLP encontró una credencial … (tokens de GitHub).»
 * Un detector desconocido se deja tal cual: es mejor un ID que perder el dato.
 */
export function readableDlpTitle(title: string): string {
  if (!title.startsWith('B89 DLP:')) return title;
  return title
    .replace(/\bFerrispector\b/gu, 'RabbitDLP')
    .replace(/\(regla ([A-Z0-9_]{3,80})\)/gu, (whole, detector: string) => {
      const label = DLP_DETECTOR_LABEL[detector];
      return label ? `(${label})` : whole;
    });
}

type Json = Record<string, unknown>;
const obj = (value: unknown): Json =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
const text = (value: unknown, max = 128): string | null =>
  typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : null;
const sha256 = (value: unknown): string | null => {
  const candidate = text(value, 64);
  return candidate && /^[0-9a-f]{64}$/iu.test(candidate) ? candidate.toLowerCase() : null;
};

/** Datos estructurados de un hallazgo DLP para Bunny: solo metadatos, nunca contenido. */
export interface DlpFindingFacts {
  readonly ruleId: string;
  readonly kind:
    | 'dato sensible'
    | 'credencial'
    | 'copia de documento protegido'
    | 'archivo sensible cifrado al salir'
    | 'archivo sensible salió sin cifrar'
    | 'archivo que no se puede revisar al salir'
    | 'credencial en correo'
    | 'posible contraseña en correo';
  readonly detector: string | null;
  readonly detectorLabel: string | null;
  readonly endpoint: string | null;
  readonly fileExtension: string | null;
  readonly fileSizeBytes: number | null;
  readonly fileSha256: string | null;
  readonly policySha256: string | null;
  readonly observedAt: string | null;
  /** Agentes ≥ 1.4.1 (docs/33): ruta, nombre, línea y extracto ENMASCARADO de la coincidencia. */
  readonly fileName: string | null;
  readonly filePath: string | null;
  readonly matchLine: number | null;
  readonly matchExcerpt: string | null;
  readonly why: string;
  readonly firstStep: string;
  readonly note: string;
}

const KIND: Readonly<Record<string, DlpFindingFacts['kind']>> = {
  '101110': 'dato sensible',
  '101111': 'credencial',
  '101112': 'copia de documento protegido',
  '101133': 'archivo sensible cifrado al salir',
  '101134': 'archivo sensible salió sin cifrar',
  '101136': 'archivo que no se puede revisar al salir',
  '101160': 'credencial en correo',
  '101161': 'credencial en correo',
  '101162': 'posible contraseña en correo',
};

/**
 * Hechos de un hallazgo a partir del documento Wazuh (`rule.id` 101110–101112, 101133, 101134, 101136, 101160–101162 y `data.*` de
 * b89_ferrispector). `raw` puede faltar (rol sin events.read_raw o evento no encontrado): entonces
 * solo se devuelve lo que da la regla.
 */
function lineOf(value: unknown): number | null {
  const parsed =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d{1,9}$/u.test(value)
        ? Number(value)
        : NaN;
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export function dlpFindingFacts(
  ruleId: string | null | undefined,
  raw?: unknown,
): DlpFindingFacts | null {
  const explanation = dlpFindingExplanation(ruleId);
  if (!ruleId || !explanation) return null;
  const data = obj(obj(raw)['data']);
  const integration = text(data['integration']);
  const usable =
    !integration || integration === 'b89_ferrispector' || integration === 'b89_mail_dlp';
  const pick = <T>(value: T | null): T | null => (usable ? value : null);
  const detector = pick(text(data['yara_rule_id'], 80));
  const rawSize = data['file_size_bytes'];
  const size =
    typeof rawSize === 'number'
      ? rawSize
      : typeof rawSize === 'string' && /^\d{1,15}$/u.test(rawSize)
        ? Number(rawSize)
        : null;
  return {
    ruleId,
    kind: KIND[ruleId]!,
    detector,
    detectorLabel: detector ? (DLP_DETECTOR_LABEL[detector] ?? null) : null,
    endpoint: pick(text(data['endpoint'])),
    fileExtension: pick(text(data['file_extension'], 32)?.toLowerCase() ?? null),
    fileSizeBytes: pick(Number.isFinite(size) ? size : null),
    fileSha256: pick(sha256(data['file_sha256'])),
    policySha256: pick(sha256(data['policy_sha256'])),
    observedAt: pick(text(data['observed_at'], 40)),
    fileName: pick(text(data['file_name'], 260)),
    filePath: pick(text(data['file_path'], 1024)),
    matchLine: pick(lineOf(data['match_line'])),
    matchExcerpt: pick(text(data['match_excerpt'], 300)),
    why: explanation.why,
    firstStep: explanation.next,
    note: 'El extracto de la coincidencia llega enmascarado: RabbitDLP nunca envía el archivo ni el dato en claro. Para buscar la misma copia en otros equipos usa fileSha256.',
  };
}
