/**
 * Resumen de escaneo que el agente Ferrispector adjunta, opcionalmente, al acuse de política.
 *
 * Es telemetría de cobertura: horas, contadores y la revisión usada. El contrato no admite rutas,
 * nombres de archivo ni contenido; la API reconstruye el objeto campo a campo, así que cualquier
 * clave desconocida se descarta y el tamaño guardado queda acotado.
 */

import {
  DLP_SCAN_SKIP_REASONS,
  DLP_STORAGE_CODES,
  type DlpEndpointRecord,
  type DlpScanScope,
  type DlpScanSkipReason,
  type DlpScanSummary,
  type DlpStorageCode,
} from '../runtime/dlp-policy-store.js';

/** Tamaño máximo del JSON recibido; el normalizado ocupa bastante menos. */
export const DLP_SCAN_SUMMARY_MAX_BYTES = 2_048;
const MAX_COUNT = 1_000_000_000;
const MAX_ROOTS = 256;
const MAX_DURATION_MS = 31 * 24 * 60 * 60_000;
const MAX_REVISION = 2_000_000_000;
/** Tolerancia al reloj del equipo: un resumen «del futuro» delata una hora local incorrecta. */
const FUTURE_SKEW_MS = 10 * 60_000;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;
const TRIGGERS = ['startup', 'periodic', 'policy-change', 'watcher-resync'] as const;
const STORAGE_STATUSES = ['ok', 'degraded', 'unknown'] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function count(value: unknown, max = MAX_COUNT): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= max
    ? value
    : undefined;
}

const SCOPE_MODES = ['folders', 'fixed-volumes'] as const;
const MAX_EXCLUSIONS = 512;

/** Alcance opcional (agentes ≥ 1.4). Presente pero inválido invalida el resumen entero. */
function scopeOf(value: unknown): DlpScanScope | null | undefined {
  if (value === undefined || value === null) return null;
  if (!isRecord(value)) return undefined;
  const mode = value['mode'];
  const volumes = count(value['volumes'], MAX_ROOTS);
  const exclusions = count(value['exclusions'], MAX_EXCLUSIONS);
  const directoriesExcluded = count(value['directoriesExcluded'] ?? 0);
  const truncated = value['truncated'] ?? false;
  if (
    typeof mode !== 'string' ||
    !(SCOPE_MODES as readonly string[]).includes(mode) ||
    volumes === undefined ||
    exclusions === undefined ||
    directoriesExcluded === undefined ||
    typeof truncated !== 'boolean'
  ) {
    return undefined;
  }
  return {
    mode: mode as DlpScanScope['mode'],
    volumes,
    exclusions,
    directoriesExcluded,
    truncated,
  };
}

function timestamp(value: unknown): Date | undefined {
  if (typeof value !== 'string' || value.length > 40 || !TIMESTAMP.test(value)) return undefined;
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed : undefined;
}

/**
 * Valida y normaliza un resumen. Devuelve `undefined` si no cumple el contrato; el llamador decide
 * si eso invalida la operación (no lo hace en el acuse: la política se confirma igual).
 * `now` permite rechazar resúmenes con la hora del equipo adelantada; se omite al releer lo guardado.
 */
export function scanSummaryOf(value: unknown, now?: Date): DlpScanSummary | undefined {
  if (!isRecord(value)) return undefined;
  let encoded: string;
  try {
    encoded = JSON.stringify(value);
  } catch {
    return undefined;
  }
  if (Buffer.byteLength(encoded, 'utf8') > DLP_SCAN_SUMMARY_MAX_BYTES) return undefined;

  const trigger = value['trigger'];
  if (typeof trigger !== 'string' || !(TRIGGERS as readonly string[]).includes(trigger)) {
    return undefined;
  }
  const startedAt = timestamp(value['startedAt']);
  const completedAt = timestamp(value['completedAt']);
  if (!startedAt || !completedAt || completedAt.getTime() < startedAt.getTime()) return undefined;
  if (now && completedAt.getTime() > now.getTime() + FUTURE_SKEW_MS) return undefined;

  const durationMs = count(value['durationMs'], MAX_DURATION_MS);
  const rootsConfigured = count(value['rootsConfigured'], MAX_ROOTS);
  const rootsInaccessible = count(value['rootsInaccessible'], MAX_ROOTS);
  const directoriesInaccessible = count(value['directoriesInaccessible'] ?? 0);
  const filesExamined = count(value['filesExamined']);
  const filesSkipped = count(value['filesSkipped']);
  const filesFailed = count(value['filesFailed']);
  const cacheHits = count(value['cacheHits']);
  const policyRevision = count(value['policyRevision'], MAX_REVISION);
  if (
    durationMs === undefined ||
    rootsConfigured === undefined ||
    rootsInaccessible === undefined ||
    rootsInaccessible > rootsConfigured ||
    directoriesInaccessible === undefined ||
    filesExamined === undefined ||
    filesSkipped === undefined ||
    filesFailed === undefined ||
    cacheHits === undefined ||
    policyRevision === undefined
  ) {
    return undefined;
  }

  const reasons = value['skippedByReason'] ?? {};
  if (!isRecord(reasons)) return undefined;
  const skippedByReason = {} as Record<DlpScanSkipReason, number>;
  let skippedTotal = 0;
  for (const key of Object.keys(reasons)) {
    if (!(DLP_SCAN_SKIP_REASONS as readonly string[]).includes(key)) return undefined;
  }
  for (const reason of DLP_SCAN_SKIP_REASONS) {
    const amount = count(reasons[reason] ?? 0);
    if (amount === undefined) return undefined;
    skippedByReason[reason] = amount;
    skippedTotal += amount;
  }
  if (skippedTotal > filesSkipped) return undefined;

  const storageStatus = value['storageStatus'] ?? 'unknown';
  if (
    typeof storageStatus !== 'string' ||
    !(STORAGE_STATUSES as readonly string[]).includes(storageStatus)
  ) {
    return undefined;
  }
  const storageCode = value['storageCode'] ?? null;
  if (
    storageCode !== null &&
    (typeof storageCode !== 'string' ||
      !(DLP_STORAGE_CODES as readonly string[]).includes(storageCode))
  ) {
    return undefined;
  }

  const scope = scopeOf(value['scope']);
  if (scope === undefined) return undefined;

  return {
    trigger: trigger as DlpScanSummary['trigger'],
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    durationMs,
    rootsConfigured,
    rootsInaccessible,
    directoriesInaccessible,
    filesExamined,
    filesSkipped,
    filesFailed,
    cacheHits,
    skippedByReason,
    policyRevision,
    storageStatus: storageStatus as DlpScanSummary['storageStatus'],
    storageCode: storageCode as DlpStorageCode | null,
    ...(scope ? { scope } : {}),
  };
}

/**
 * Cobertura del último ciclo según los contadores: `none` si no se pudo leer ninguna carpeta
 * aprobada, `partial` si faltó alguna carpeta, subcarpeta o archivo, `complete` en otro caso.
 */
export function scanCoverage(summary: DlpScanSummary): 'complete' | 'partial' | 'none' {
  if (summary.rootsConfigured === 0 || summary.rootsInaccessible === summary.rootsConfigured) {
    return 'none';
  }
  return summary.rootsInaccessible > 0 ||
    summary.directoriesInaccessible > 0 ||
    summary.filesFailed > 0 ||
    summary.scope?.truncated === true
    ? 'partial'
    : 'complete';
}

/**
 * Vista pública de `lastScan` en `GET /api/dlp/endpoints`. Tiene su propia fuente y hora, separadas
 * de `lastSeenAt` (contacto) y `currentRevision` (acuse): un equipo puede tener la política al día y
 * no haber completado un escaneo, o al revés.
 */
export function lastScanView(endpoint: DlpEndpointRecord) {
  const summary = scanSummaryOf(endpoint.lastScan);
  if (!summary || !endpoint.lastScanReportedAt) return null;
  return {
    source: 'endpoint-agent' as const,
    reportedAt: endpoint.lastScanReportedAt.toISOString(),
    trigger: summary.trigger,
    startedAt: summary.startedAt,
    completedAt: summary.completedAt,
    durationMs: summary.durationMs,
    policyRevision: summary.policyRevision,
    coverage: scanCoverage(summary),
    roots: { configured: summary.rootsConfigured, inaccessible: summary.rootsInaccessible },
    directoriesInaccessible: summary.directoriesInaccessible,
    files: {
      examined: summary.filesExamined,
      skipped: summary.filesSkipped,
      failed: summary.filesFailed,
      cacheHits: summary.cacheHits,
    },
    skippedByReason: summary.skippedByReason,
    storage: { status: summary.storageStatus, code: summary.storageCode },
    // `null` en agentes anteriores a 1.4 (solo carpetas aprobadas, sin límites declarados).
    scope: summary.scope ?? null,
  };
}
