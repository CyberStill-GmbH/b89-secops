/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Secretos encontrados» de un equipo (docs/33): qué secretos distintos tiene cada endpoint, en qué
 * archivos aparecen, cuándo se vieron por primera y última vez y si alguno salió del equipo.
 *
 * Desde RabbitDLP 1.5.1 cada coincidencia YARA trae la huella NO reversible del valor encontrado
 * (`data.secret_fingerprint` y `data.secret_fingerprints`, HMAC truncado calculado en el equipo):
 * el mismo secreto en dos archivos comparte huella. Nunca llega ni se calcula el valor en claro;
 * aquí solo se agrupa por esa huella. Los agentes anteriores no la envían: sus hallazgos se agrupan
 * por tipo de dato + ruta del archivo y se marcan como «agente anterior, sin huella».
 *
 * Los campos `data.*` no se pueden agregar por elemento de una lista separada por comas, así que se
 * leen los eventos más recientes del equipo (tope `DLP_SECRETS_SCAN_LIMIT`) y se agrupan aquí.
 */

// Sin importar dlp_investigate: ese módulo usa `dlpSecretFingerprints` y un ciclo dejaría las
// constantes sin inicializar al cargar.
import { DLP_EGRESS_RULES } from './dlp_findings';

export const DLP_SECRETS_WINDOWS = ['1h', '24h', '7d', '30d'] as const;
export type DlpSecretsWindow = (typeof DLP_SECRETS_WINDOWS)[number];

export const DLP_SECRETS_ROUTE = '/api/b89_ops/dlp/secrets';
/** Eventos leídos por consulta: el inventario dice `truncated` si el equipo tiene más. */
export const DLP_SECRETS_SCAN_LIMIT = 2_000;
/** Huellas por evento que se aceptan (el agente envía como máximo 16). */
export const DLP_SECRET_FINGERPRINTS_PER_EVENT = 16;
/** Archivos listados por secreto; `fileCount` cuenta todos los distintos vistos. */
export const DLP_SECRET_FILES_LISTED = 10;
const FILE_COUNT_CAP = 1_000;

export interface DlpSecretsFilters {
  readonly window: DlpSecretsWindow;
  readonly host: string | null;
}

export interface DlpSecretFile {
  readonly name: string | null;
  readonly path: string | null;
  readonly lastSeen: string;
}

export interface DlpSecret {
  /** `fp:<huella>` o `legacy:<detector>|<ruta o sha256>`. */
  readonly key: string;
  /** Huella del valor (hex) o null en hallazgos de agentes anteriores. */
  readonly fingerprint: string | null;
  readonly legacy: boolean;
  /** Reglas de RabbitDLP que lo encontraron (`B89_CRED_GITHUB_TOKEN`…). */
  readonly detectors: readonly string[];
  /** Extracto ENMASCARADO más reciente de este secreto (o null si ningún evento lo trae). */
  readonly maskedExcerpt: string | null;
  readonly fileCount: number;
  readonly files: readonly DlpSecretFile[];
  readonly firstSeen: string;
  readonly lastSeen: string;
  readonly events: number;
  /** Zonas de salida a las que llegó (`usb`, `cloud`, `clipboard`) o canal de protección. */
  readonly egressZones: readonly string[];
}

export interface DlpSecretInventory {
  readonly readable: 'ok' | 'forbidden' | 'error';
  readonly filters: DlpSecretsFilters;
  /** Eventos del equipo en el periodo. */
  readonly total: number;
  /** Eventos leídos y agrupados (≤ `DLP_SECRETS_SCAN_LIMIT`). */
  readonly scanned: number;
  /** Quedaron eventos sin leer: primera vez vista y conteos pueden quedarse cortos. */
  readonly truncated: boolean;
  readonly secrets: readonly DlpSecret[];
}

type Json = Record<string, unknown>;
const obj = (value: unknown): Json => (value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {});
const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const str = (value: unknown, max = 1024): string | null =>
  typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : null;
const num = (value: unknown): number | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() && Number.isFinite(Number(value))) return Number(value);
  return null;
};

const FINGERPRINT = /^[0-9a-f]{16,64}$/u;

/**
 * Huellas de secreto de un `data.*` de RabbitDLP: `secret_fingerprint` primero y luego
 * `secret_fingerprints` (lista o texto separado por comas). Solo hex en minúsculas: cualquier otra
 * cosa se descarta, así un valor en claro mal enviado nunca se muestra como huella.
 */
export function dlpSecretFingerprints(data: unknown): string[] {
  const source = obj(data);
  const listed = source.secret_fingerprints;
  const raw = [
    source.secret_fingerprint,
    ...(Array.isArray(listed) ? listed : typeof listed === 'string' ? listed.split(',') : []),
  ];
  const out: string[] = [];
  for (const value of raw) {
    if (typeof value !== 'string') continue;
    const candidate = value.trim().toLowerCase();
    if (FINGERPRINT.test(candidate) && !out.includes(candidate)) out.push(candidate);
    if (out.length >= DLP_SECRET_FINGERPRINTS_PER_EVENT) break;
  }
  return out;
}

/** Huella abreviada para la pantalla: suficiente para distinguir y buscar. */
export function shortDlpFingerprint(value: string): string {
  return value.length > 12 ? `${value.slice(0, 12)}…` : value;
}

export function normalizeDlpSecretsFilters(input: Record<string, unknown>): DlpSecretsFilters {
  const window = (DLP_SECRETS_WINDOWS as readonly unknown[]).includes(input.window)
    ? (input.window as DlpSecretsWindow)
    : '30d';
  const host = typeof input.host === 'string' ? input.host.trim() : '';
  return { window, host: host && host.length <= 128 && /^[A-Za-z0-9_.-]+$/u.test(host) ? host : null };
}

/** Hallazgos (101110-101112, 101128, 101132; los mismos de «Investigar») y salidas (101133-101136). */
export const DLP_SECRETS_RULES = ['101110', '101111', '101112', '101128', '101132', ...DLP_EGRESS_RULES] as const;

/** Sin equipo no hay consulta: el inventario es siempre de un endpoint. */
export function dlpSecretsQuery(filters: DlpSecretsFilters): Json {
  return {
    size: DLP_SECRETS_SCAN_LIMIT,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: [
      'timestamp', 'rule.id', 'data.yara_rule_id', 'data.file_name', 'data.file_path', 'data.file_sha256',
      'data.match_excerpt', 'data.secret_fingerprint', 'data.secret_fingerprints', 'data.egress_zone',
      'data.protect_channel',
    ],
    query: {
      bool: {
        filter: [
          { range: { timestamp: { gte: `now-${filters.window}`, lte: 'now' } } },
          { terms: { 'rule.id': [...DLP_SECRETS_RULES] } },
          {
            bool: {
              should: [{ term: { 'agent.name': filters.host ?? '' } }, { term: { 'data.endpoint': filters.host ?? '' } }],
              minimum_should_match: 1,
            },
          },
        ],
      },
    },
  };
}

interface Building {
  key: string;
  fingerprint: string | null;
  legacy: boolean;
  detectors: Set<string>;
  maskedExcerpt: string | null;
  fileKeys: Set<string>;
  files: DlpSecretFile[];
  firstSeen: string;
  lastSeen: string;
  events: number;
  egressZones: Set<string>;
}

const EGRESS = new Set<string>(DLP_EGRESS_RULES);

export function parseDlpSecretInventory(filters: DlpSecretsFilters, response: unknown): DlpSecretInventory {
  const body = obj(response);
  const hitsBlock = obj(body.hits);
  const totalRaw = hitsBlock.total;
  const hits = arr(hitsBlock.hits);
  const total = typeof totalRaw === 'number' ? totalRaw : num(obj(totalRaw).value) ?? hits.length;
  const groups = new Map<string, Building>();
  for (const hit of hits) {
    const source = obj(obj(hit)._source);
    const data = obj(source.data);
    const at = str(source.timestamp, 64);
    if (!at) continue;
    const ruleId = str(obj(source.rule).id, 16) ?? '';
    const detector = str(data.yara_rule_id, 64);
    const path = str(data.file_path, 1024);
    const name = str(data.file_name, 260);
    const sha256 = str(data.file_sha256, 64);
    const zone = str(data.egress_zone, 16) ?? (EGRESS.has(ruleId) ? str(data.protect_channel, 24) ?? 'salida' : null);
    const fingerprints = dlpSecretFingerprints(data);
    const keys: Array<{ key: string; fingerprint: string | null; first: boolean }> = fingerprints.length
      ? fingerprints.map((fingerprint, index) => ({ key: `fp:${fingerprint}`, fingerprint, first: index === 0 }))
      : // Un evento de salida sin huella no dice qué secreto llevaba: no abre un grupo propio.
        EGRESS.has(ruleId) || !(path ?? sha256)
        ? []
        : [{ key: `legacy:${detector ?? 'sin-tipo'}|${(path ?? sha256)!.toLowerCase()}`, fingerprint: null, first: true }];
    for (const { key, fingerprint, first } of keys) {
      let group = groups.get(key);
      if (!group) {
        group = {
          key, fingerprint, legacy: fingerprint === null, detectors: new Set(), maskedExcerpt: null,
          fileKeys: new Set(), files: [], firstSeen: at, lastSeen: at, events: 0, egressZones: new Set(),
        };
        groups.set(key, group);
      }
      group.events += 1;
      if (at < group.firstSeen) group.firstSeen = at;
      if (at > group.lastSeen) group.lastSeen = at;
      if (detector) group.detectors.add(detector);
      if (zone) group.egressZones.add(zone);
      // El extracto del evento corresponde a la primera coincidencia, que es `secret_fingerprint`.
      if (first && group.maskedExcerpt === null) group.maskedExcerpt = str(data.match_excerpt, 300);
      const fileKey = (path ?? sha256 ?? name ?? '').toLowerCase();
      if (fileKey && !group.fileKeys.has(fileKey) && group.fileKeys.size < FILE_COUNT_CAP) {
        group.fileKeys.add(fileKey);
        if (group.files.length < DLP_SECRET_FILES_LISTED) group.files.push({ name, path, lastSeen: at });
      }
    }
  }
  const secrets = [...groups.values()]
    .map((group): DlpSecret => ({
      key: group.key,
      fingerprint: group.fingerprint,
      legacy: group.legacy,
      detectors: [...group.detectors].sort(),
      maskedExcerpt: group.maskedExcerpt,
      fileCount: group.fileKeys.size,
      files: group.files,
      firstSeen: group.firstSeen,
      lastSeen: group.lastSeen,
      events: group.events,
      egressZones: [...group.egressZones].sort(),
    }))
    // Primero lo que salió del equipo, luego lo más reciente; los de agentes anteriores al final.
    .sort((left, right) =>
      Number(right.egressZones.length > 0) - Number(left.egressZones.length > 0) ||
      Number(left.legacy) - Number(right.legacy) ||
      right.lastSeen.localeCompare(left.lastSeen) ||
      left.key.localeCompare(right.key));
  return { readable: 'ok', filters, total, scanned: hits.length, truncated: total > hits.length, secrets };
}

export function emptyDlpSecretInventory(
  filters: DlpSecretsFilters,
  readable: DlpSecretInventory['readable'],
): DlpSecretInventory {
  return { readable, filters, total: 0, scanned: 0, truncated: false, secrets: [] };
}
