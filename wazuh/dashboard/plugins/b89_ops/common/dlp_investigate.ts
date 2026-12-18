/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Investigar» en DLP de endpoints (docs/33): búsqueda de hallazgos de RabbitDLP en el SIEM con
 * filtros por equipo, tipo de dato, archivo (nombre o ruta), extensión y SHA-256, línea de tiempo,
 * rankings (equipos, tipos, carpetas, extensiones) y la evidencia de cada hallazgo: ruta, nombre,
 * línea y el extracto ENMASCARADO que envía el agente. Consulta y lectura puras: la ruta del plugin
 * las ejecuta con la identidad de quien mira y nunca acepta DSL del navegador.
 */

export const DLP_INVESTIGATE_ROUTE = '/api/b89_ops/dlp/investigate';
export const DLP_INVESTIGATE_RULES = ['101110', '101111', '101112', '101128', '101132'] as const;
export const DLP_INVESTIGATE_WINDOWS = ['1h', '24h', '7d', '30d'] as const;
export type DlpInvestigateWindow = (typeof DLP_INVESTIGATE_WINDOWS)[number];
const PAGE_SIZE = 50;
const MAX_PAGE = 20;

export interface DlpInvestigateFilters {
  readonly window: DlpInvestigateWindow;
  /** Nombre del equipo exacto. */
  readonly host: string | null;
  /** Tipo de dato (regla de RabbitDLP, p. ej. `B89_CRED_GITHUB_TOKEN`). */
  readonly detector: string | null;
  /** Texto contenido en el nombre o la ruta del archivo (sin distinguir mayúsculas). */
  readonly file: string | null;
  readonly extension: string | null;
  readonly sha256: string | null;
  /** Carpeta exacta (pivote desde el ranking de carpetas). */
  readonly directory: string | null;
  readonly page: number;
}

export interface DlpInvestigateHit {
  readonly id: string;
  readonly at: string;
  readonly host: string;
  readonly agentId: string | null;
  readonly ruleId: string;
  readonly level: number | null;
  readonly detector: string | null;
  readonly fileName: string | null;
  readonly filePath: string | null;
  readonly directory: string | null;
  readonly extension: string | null;
  readonly sizeBytes: number | null;
  readonly sha256: string | null;
  readonly modifiedAt: string | null;
  readonly matchCount: number | null;
  readonly matchLine: number | null;
  readonly matchPattern: string | null;
  /** Extracto enmascarado de la coincidencia (nunca el dato en claro). */
  readonly matchExcerpt: string | null;
  readonly quarantine: string | null;
  /** Zona de salida donde apareció (`usb`, `cloud`), qué hizo el agente y el dueño del archivo. */
  readonly egressZone: string | null;
  readonly egressAction: string | null;
  readonly fileOwner: string | null;
}

export interface DlpInvestigation {
  readonly readable: 'ok' | 'forbidden' | 'error';
  readonly filters: DlpInvestigateFilters;
  readonly total: number;
  readonly pageSize: number;
  readonly hits: readonly DlpInvestigateHit[];
  readonly timeline: ReadonlyArray<{ readonly at: string; readonly count: number }>;
  readonly byHost: ReadonlyArray<{ readonly key: string; readonly count: number }>;
  readonly byDetector: ReadonlyArray<{ readonly key: string; readonly count: number }>;
  readonly byDirectory: ReadonlyArray<{ readonly key: string; readonly count: number }>;
  readonly byExtension: ReadonlyArray<{ readonly key: string; readonly count: number }>;
  readonly uniqueFiles: number;
  readonly affectedHosts: number;
}

type Json = Record<string, unknown>;
const obj = (value: unknown): Json =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const str = (value: unknown, max = 1024): string | null =>
  typeof value === 'string' && value.trim() ? value.slice(0, max) : null;
const num = (value: unknown): number | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() && Number.isFinite(Number(value)))
    return Number(value);
  return null;
};

function text(value: unknown, pattern: RegExp, max: number): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed && trimmed.length <= max && pattern.test(trimmed) ? trimmed : null;
}

/** Filtros desde la URL o el cuerpo: valores acotados, nunca sintaxis de consulta. */
export function normalizeDlpInvestigateFilters(
  input: Record<string, unknown>,
): DlpInvestigateFilters {
  const window = (DLP_INVESTIGATE_WINDOWS as readonly unknown[]).includes(input.window)
    ? (input.window as DlpInvestigateWindow)
    : '7d';
  const page = Math.min(MAX_PAGE, Math.max(0, Math.floor(num(input.page) ?? 0)));
  return {
    window,
    host: text(input.host, /^[A-Za-z0-9_.-]+$/u, 128),
    detector: text(input.detector, /^B89_[A-Z0-9_]+$/u, 64),
    // Sin comodines ni comillas: se buscan literales dentro del nombre o la ruta.
    file: text(input.file, /^[^*?"\\\u0000-\u001f]+$/u, 200),
    extension: text(
      typeof input.extension === 'string' ? input.extension.toLowerCase() : input.extension,
      /^\.[a-z0-9]{1,16}$/u,
      17,
    ),
    sha256: text(
      typeof input.sha256 === 'string' ? input.sha256.toLowerCase() : input.sha256,
      /^[0-9a-f]{64}$/u,
      64,
    ),
    directory: text(input.directory, /^[^\u0000-\u001f]+$/u, 512),
    page,
  };
}

const INTERVAL: Readonly<Record<DlpInvestigateWindow, string>> = {
  '1h': '5m',
  '24h': '1h',
  '7d': '6h',
  '30d': '1d',
};

export function dlpInvestigateQuery(filters: DlpInvestigateFilters): Json {
  const filter: Json[] = [
    { range: { timestamp: { gte: `now-${filters.window}`, lte: 'now' } } },
    { terms: { 'rule.id': [...DLP_INVESTIGATE_RULES] } },
  ];
  if (filters.host)
    filter.push({
      bool: {
        should: [
          { term: { 'agent.name': filters.host } },
          { term: { 'data.endpoint': filters.host } },
        ],
        minimum_should_match: 1,
      },
    });
  if (filters.detector) filter.push({ term: { 'data.yara_rule_id': filters.detector } });
  if (filters.extension) filter.push({ term: { 'data.file_extension': filters.extension } });
  if (filters.sha256) filter.push({ term: { 'data.file_sha256': filters.sha256 } });
  if (filters.directory) filter.push({ term: { 'data.file_directory': filters.directory } });
  if (filters.file) {
    const literal = `*${filters.file}*`;
    filter.push({
      bool: {
        should: [
          { wildcard: { 'data.file_name': { value: literal, case_insensitive: true } } },
          { wildcard: { 'data.file_path': { value: literal, case_insensitive: true } } },
        ],
        minimum_should_match: 1,
      },
    });
  }
  return {
    size: PAGE_SIZE,
    from: filters.page * PAGE_SIZE,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: [
      'timestamp',
      'agent.name',
      'agent.id',
      'rule.id',
      'rule.level',
      'data.endpoint',
      'data.yara_rule_id',
      'data.file_name',
      'data.file_path',
      'data.file_directory',
      'data.file_extension',
      'data.file_size_bytes',
      'data.file_sha256',
      'data.file_modified_at',
      'data.match_count',
      'data.match_line',
      'data.match_pattern',
      'data.match_excerpt',
      'data.quarantine_status',
      'data.egress_zone',
      'data.egress_action',
      'data.file_owner',
    ],
    query: { bool: { filter } },
    aggs: {
      timeline: {
        date_histogram: {
          field: 'timestamp',
          fixed_interval: INTERVAL[filters.window],
          min_doc_count: 0,
          extended_bounds: { min: `now-${filters.window}`, max: 'now' },
        },
      },
      hosts: { terms: { field: 'agent.name', size: 10 } },
      detectors: { terms: { field: 'data.yara_rule_id', size: 15 } },
      directories: { terms: { field: 'data.file_directory', size: 10 } },
      extensions: { terms: { field: 'data.file_extension', size: 10 } },
      uniqueFiles: { cardinality: { field: 'data.file_sha256', precision_threshold: 1000 } },
      affectedHosts: { cardinality: { field: 'agent.name', precision_threshold: 1000 } },
    },
  };
}

function buckets(value: unknown): Array<{ key: string; count: number }> {
  return arr(obj(value).buckets)
    .map((bucket) => ({
      key: String(obj(bucket).key ?? ''),
      count: num(obj(bucket).doc_count) ?? 0,
    }))
    .filter((bucket) => bucket.key);
}

export function parseDlpInvestigation(
  filters: DlpInvestigateFilters,
  response: unknown,
): DlpInvestigation {
  const body = obj(response);
  const hitsBlock = obj(body.hits);
  const totalRaw = hitsBlock.total;
  const total = typeof totalRaw === 'number' ? totalRaw : (num(obj(totalRaw).value) ?? 0);
  const aggs = obj(body.aggregations);
  const hits = arr(hitsBlock.hits).map((hit): DlpInvestigateHit => {
    const source = obj(obj(hit)._source);
    const data = obj(source.data);
    const agent = obj(source.agent);
    const rule = obj(source.rule);
    return {
      id: str(obj(hit)._id, 128) ?? '',
      at: str(source.timestamp, 64) ?? '',
      host: str(agent.name, 128) ?? str(data.endpoint, 128) ?? 'Equipo sin nombre',
      agentId: str(agent.id, 16),
      ruleId: str(rule.id, 16) ?? '',
      level: num(rule.level),
      detector: str(data.yara_rule_id, 64),
      fileName: str(data.file_name, 260),
      filePath: str(data.file_path, 1024),
      directory: str(data.file_directory, 1024),
      extension: str(data.file_extension, 24),
      sizeBytes: num(data.file_size_bytes),
      sha256: str(data.file_sha256, 64),
      modifiedAt: str(data.file_modified_at, 64),
      matchCount: num(data.match_count),
      matchLine: num(data.match_line),
      matchPattern: str(data.match_pattern, 64),
      matchExcerpt: str(data.match_excerpt, 300),
      quarantine: str(data.quarantine_status, 32),
      egressZone: str(data.egress_zone, 16),
      egressAction: str(data.egress_action, 24),
      fileOwner: str(data.file_owner, 256),
    };
  });
  return {
    readable: 'ok',
    filters,
    total,
    pageSize: PAGE_SIZE,
    hits,
    timeline: arr(obj(aggs.timeline).buckets).map((bucket) => ({
      at: str(obj(bucket).key_as_string, 64) ?? new Date(num(obj(bucket).key) ?? 0).toISOString(),
      count: num(obj(bucket).doc_count) ?? 0,
    })),
    byHost: buckets(aggs.hosts),
    byDetector: buckets(aggs.detectors),
    byDirectory: buckets(aggs.directories),
    byExtension: buckets(aggs.extensions),
    uniqueFiles: num(obj(aggs.uniqueFiles).value) ?? 0,
    affectedHosts: num(obj(aggs.affectedHosts).value) ?? 0,
  };
}

export function emptyDlpInvestigation(
  filters: DlpInvestigateFilters,
  readable: DlpInvestigation['readable'],
): DlpInvestigation {
  return {
    readable,
    filters,
    total: 0,
    pageSize: PAGE_SIZE,
    hits: [],
    timeline: [],
    byHost: [],
    byDetector: [],
    byDirectory: [],
    byExtension: [],
    uniqueFiles: 0,
    affectedHosts: 0,
  };
}
