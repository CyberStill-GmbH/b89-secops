/**
 * Detectores de profundidad de RabbitDLP: EDM, shingling y OCR.
 *
 * Ferrispector los trae apagados (ADR 0017–0019). Esta pieza es el contrato del plano de
 * control: el operador los ve en la consola y solo se encienden si la política lo pide de
 * forma explícita. El documento no guarda identificadores, texto ni rutas; las alertas
 * tampoco los reciben.
 */

export const DETECTION_DEPTH_IDS = Object.freeze(['edm', 'shingling', 'ocr'] as const);
export type DlpDetectionDepthId = (typeof DETECTION_DEPTH_IDS)[number];

export interface DlpDetectionDepthFlag {
  readonly enabled: boolean;
}

export interface DlpDetectionDepth {
  readonly edm: DlpDetectionDepthFlag;
  readonly shingling: DlpDetectionDepthFlag;
  readonly ocr: DlpDetectionDepthFlag;
}

/** Valor de fábrica y de cualquier documento anterior a este contrato. */
export const DISABLED_DETECTION_DEPTH: DlpDetectionDepth = Object.freeze({
  edm: Object.freeze({ enabled: false }),
  shingling: Object.freeze({ enabled: false }),
  ocr: Object.freeze({ enabled: false }),
});

const DETECTOR_KEYS = new Set<string>(DETECTION_DEPTH_IDS);
/** Campos que nunca viajan en la política: el catálogo EDM y el texto viven fuera de este corte. */
const FORBIDDEN_DETECTOR_KEYS = Object.freeze([
  'salt',
  'hashes',
  'identifiers',
  'identifier',
  'catalog',
  'text',
  'path',
  'paths',
  'content',
  'excerpt',
  'document',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function flagOf(value: unknown): DlpDetectionDepthFlag | null {
  if (!isRecord(value) || typeof value['enabled'] !== 'boolean') return null;
  const keys = Object.keys(value);
  if (keys.some((key) => key !== 'enabled')) return null;
  if (FORBIDDEN_DETECTOR_KEYS.some((key) => key in value)) return null;
  return { enabled: value['enabled'] };
}

/**
 * Lee `detectionDepth` de un documento o de un PUT. Ausente equivale a todo apagado.
 * Cualquier catálogo, identificador o ruta hace fallar la validación.
 */
export function parseDetectionDepth(value: unknown): DlpDetectionDepth | null {
  if (value === undefined || value === null) return DISABLED_DETECTION_DEPTH;
  if (!isRecord(value)) return null;
  const keys = Object.keys(value);
  if (keys.length !== DETECTION_DEPTH_IDS.length || keys.some((key) => !DETECTOR_KEYS.has(key))) {
    return null;
  }
  const edm = flagOf(value['edm']);
  const shingling = flagOf(value['shingling']);
  const ocr = flagOf(value['ocr']);
  if (!edm || !shingling || !ocr) return null;
  return { edm, shingling, ocr };
}

export function detectionDepthEnabledIds(depth: DlpDetectionDepth): DlpDetectionDepthId[] {
  return DETECTION_DEPTH_IDS.filter((id) => depth[id].enabled);
}

export function sameDetectionDepth(left: DlpDetectionDepth, right: DlpDetectionDepth): boolean {
  return DETECTION_DEPTH_IDS.every((id) => left[id].enabled === right[id].enabled);
}

/** Campos que una alerta de estos detectores no puede llevar. */
export const DETECTION_DEPTH_ALERT_FORBIDDEN_FIELDS = Object.freeze([
  'file_path',
  'filePath',
  'file_name',
  'fileName',
  'path',
  'paths',
  'content',
  'text',
  'ocr_text',
  'ocrText',
  'document_text',
  'documentText',
  'match',
  'match_excerpt',
  'matchExcerpt',
  'excerpt',
  'identifier',
  'identifiers',
  'salt',
  'hashes',
]);

/**
 * Recorta un evento antes de tratarlo como alerta: deja metadatos y quita texto, rutas e
 * identificadores. No inventa campos que el evento no traía.
 */
export function sanitizeDetectionDepthAlert(
  event: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(event)) {
    if ((DETECTION_DEPTH_ALERT_FORBIDDEN_FIELDS as readonly string[]).includes(key)) continue;
    clean[key] = value;
  }
  return clean;
}
