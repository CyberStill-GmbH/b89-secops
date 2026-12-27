/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Hallazgos DLP (Ferrispector) leídos del SIEM: cuántos, de qué tipo, en qué equipos y los últimos,
 * más las fallas sostenidas del agente. Consulta y lectura puras; la ruta del servidor del plugin
 * las ejecuta con la identidad de quien mira (`asCurrentUser`).
 */

export const DLP_FINDINGS_ROUTE = '/api/b89_ops/dlp/findings';
/** 101132: el hallazgo llegó a una zona de salida (USB, carpeta sincronizada con la nube). */
export const DLP_FINDING_RULES = ['101110', '101111', '101112', '101132'] as const;
/**
 * Salud del agente y control USB: 101113-101118 (política, escaneo, latido), 101119-101121 (USB:
 * conexión, varios dispositivos, política no aplicada), 101122 (carpeta vigilada no disponible) y
 * 101135 (el equipo no puede cifrar).
 */
export const DLP_HEALTH_RULES = [
  '101113', '101114', '101115', '101116', '101117', '101118',
  '101119', '101120', '101121', '101122', '101135',
] as const;
/** Solo estas reglas se cuentan como alertas que requieren atención. */
export const DLP_ACTIONABLE_HEALTH_RULES = ['101114', '101116', '101118', '101120', '101121', '101122', '101135'] as const;
/**
 * Archivos que salieron del equipo: 101133 cifrado, 101134 sin cifrar, 101136 imposible de revisar.
 * Se cuentan aparte de los hallazgos: el mismo archivo también genera su hallazgo de contenido.
 */
export const DLP_EGRESS_RULES = ['101133', '101134', '101136'] as const;
/** Contexto y eventos sueltos: se cuentan, pero no marcan el equipo como «por revisar». */
export const DLP_DIAGNOSTIC_HEALTH_RULES = ['101113', '101115', '101117', '101119'] as const;
/** Reglas nativas Wazuh FIM: modificación, eliminación y alta de archivo. */
export const DLP_FIM_RULES = ['550', '553', '554'] as const;
export const DLP_WINDOWS = ['24h', '7d', '30d'] as const;
export type DlpWindow = (typeof DLP_WINDOWS)[number];

const LATEST = 20;
const EGRESS_LATEST = 10;
const FIM_LATEST = 12;
const MAX_FIM_HOSTS = 200;

/** Lista cerrada de nombres de equipos; evita DSL libre y acota la consulta FIM. */
export function normalizeDlpHosts(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return [...new Set(value
    .filter((host): host is string => typeof host === 'string')
    .map((host) => host.trim())
    .filter((host) => host.length <= 128 && /^[A-Za-z0-9_.-]+$/u.test(host)))].slice(0, MAX_FIM_HOSTS);
}

/** IDs asignados por Wazuh; no se acepta sintaxis de consulta enviada por el navegador. */
export function normalizeDlpAgentIds(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return [...new Set(value
    .filter((id): id is string => typeof id === 'string')
    .map((id) => id.trim())
    .filter((id) => id.length <= 16 && /^[A-Za-z0-9_.-]+$/u.test(id)))].slice(0, MAX_FIM_HOSTS);
}

export function normalizeDlpScope(hosts: unknown, agentIds: unknown): { hosts: string[]; agentIds: string[] } {
  const normalizedIds = normalizeDlpAgentIds(agentIds);
  return {
    agentIds: normalizedIds,
    hosts: normalizeDlpHosts(hosts).slice(0, Math.max(0, MAX_FIM_HOSTS - normalizedIds.length)),
  };
}

export interface DlpFinding {
  readonly id: string;
  readonly at: string;
  readonly host: string;
  readonly ruleId: string;
  /** Regla de Ferrispector (`B89_CRED_GITHUB_TOKEN`, `B89_DLP_EXACT_FILE_FINGERPRINT`…). */
  readonly detector: string | null;
  readonly extension: string | null;
  readonly sizeBytes: number | null;
  readonly sha256: string | null;
  /** Agentes ≥ 1.4.1 (docs/33). */
  readonly fileName?: string | null;
  readonly filePath?: string | null;
}

export interface DlpFindings {
  readonly window: DlpWindow;
  readonly readable: 'ok' | 'forbidden' | 'error';
  readonly total: number;
  readonly affectedHosts: number;
  readonly byDetector: ReadonlyArray<{ readonly detector: string; readonly count: number }>;
  readonly byHost: ReadonlyArray<{ readonly host: string; readonly count: number }>;
  readonly latest: readonly DlpFinding[];
  readonly byFindingRule: ReadonlyArray<{ readonly ruleId: string; readonly count: number }>;
  /** Recuentos de alertas sostenidas por regla (101114 política, 101116 escaneo, 101118 latido). */
  readonly byAlertRule: ReadonlyArray<{ readonly ruleId: string; readonly count: number }>;
  /** Señales de diagnóstico de nivel 3: no son paging ni alertas sostenidas. */
  readonly byDiagnosticRule: ReadonlyArray<{ readonly ruleId: string; readonly count: number }>;
  /** Equipos con alertas sostenidas del agente. */
  readonly agentIssues: ReadonlyArray<{ readonly host: string; readonly ruleId: string; readonly count: number; readonly last: string | null }>;
  /** Archivos sensibles que salieron del equipo (USB o carpetas de salida). */
  readonly egress: {
    readonly byRule: ReadonlyArray<{ readonly ruleId: string; readonly count: number }>;
    readonly latest: readonly DlpEgressEvent[];
  };
  readonly fim: {
    /** Equipos DLP enrolados incluidos en el filtro FIM. */
    readonly scopedHosts: number;
    readonly total: number;
    readonly byRule: ReadonlyArray<{ readonly ruleId: string; readonly count: number }>;
    readonly latest: readonly DlpFimEvent[];
  };
}

export interface DlpEgressEvent {
  readonly id: string;
  readonly at: string;
  readonly host: string;
  readonly ruleId: string;
  readonly detector: string | null;
  readonly extension: string | null;
  readonly channel: 'removable' | 'folder' | null;
  /** Código del agente (`OUTPUT_WRITE_FAILED`, `DOCUMENT_ENCRYPTED`…). */
  readonly code: string | null;
}

export interface DlpFimEvent {
  readonly id: string;
  readonly at: string;
  readonly host: string;
  readonly ruleId: string;
  readonly change: 'modified' | 'deleted' | 'added' | 'other';
  readonly path: string | null;
  readonly sha256: string | null;
}

export function dlpWindow(value: unknown): DlpWindow {
  return (DLP_WINDOWS as readonly unknown[]).includes(value) ? (value as DlpWindow) : '7d';
}

type Json = Record<string, unknown>;

export function dlpFindingsQuery(window: DlpWindow, enrolledHosts: readonly string[] = [], enrolledAgentIds: readonly string[] = []): Json {
  const range = { range: { timestamp: { gte: `now-${window}`, lte: 'now' } } };
  const { hosts: fimHosts, agentIds: fimAgentIds } = normalizeDlpScope(enrolledHosts, enrolledAgentIds);
  const fimScope: Json[] = [];
  if (fimAgentIds.length) fimScope.push({ terms: { 'agent.id': fimAgentIds } });
  if (fimHosts.length) fimScope.push({ terms: { 'agent.name': fimHosts } });
  const fimHostFilter = fimScope.length ? { bool: { should: fimScope, minimum_should_match: 1 } } : { match_none: {} };
  return {
    size: LATEST,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: ['timestamp', 'agent.name', 'rule.id', 'data.endpoint', 'data.yara_rule_id', 'data.file_extension', 'data.file_size_bytes', 'data.file_sha256', 'data.file_name', 'data.file_path'],
    query: { bool: { filter: [range, { terms: { 'rule.id': [...DLP_FINDING_RULES] } }] } },
    aggs: {
      detectors: { terms: { field: 'data.yara_rule_id', size: 20 } },
      hosts: { terms: { field: 'agent.name', size: MAX_FIM_HOSTS } },
      affectedHosts: { cardinality: { field: 'agent.name', precision_threshold: 1_000 } },
      findingRules: { terms: { field: 'rule.id', size: DLP_FINDING_RULES.length } },
      health: {
        global: {},
        aggs: {
          scoped: {
            filter: { bool: { filter: [range, { terms: { 'rule.id': [...DLP_HEALTH_RULES] } }] } },
            aggs: {
              hosts: {
                terms: { field: 'agent.name', size: MAX_FIM_HOSTS },
                aggs: { rules: { terms: { field: 'rule.id', size: DLP_HEALTH_RULES.length }, aggs: { last: { max: { field: 'timestamp' } } } } },
              },
              rules: { terms: { field: 'rule.id', size: DLP_HEALTH_RULES.length } },
            },
          },
        },
      },
      egress: {
        global: {},
        aggs: {
          scoped: {
            filter: { bool: { filter: [range, { terms: { 'rule.id': [...DLP_EGRESS_RULES] } }] } },
            aggs: {
              byRule: { terms: { field: 'rule.id', size: DLP_EGRESS_RULES.length } },
              latest: {
                top_hits: {
                  size: EGRESS_LATEST,
                  sort: [{ timestamp: { order: 'desc' } }],
                  _source: ['timestamp', 'agent.name', 'rule.id', 'data.endpoint', 'data.yara_rule_id', 'data.file_extension', 'data.protect_channel', 'data.action_code'],
                },
              },
            },
          },
        },
      },
      fim: {
        global: {},
        aggs: {
          scoped: {
            filter: { bool: { filter: [range, { terms: { 'rule.id': [...DLP_FIM_RULES] } }, fimHostFilter] } },
            aggs: {
              byRule: { terms: { field: 'rule.id', size: DLP_FIM_RULES.length } },
              latest: {
                top_hits: {
                  size: FIM_LATEST,
                  sort: [{ timestamp: { order: 'desc' } }],
                  _source: ['timestamp', 'agent.name', 'rule.id', 'syscheck.path', 'syscheck.sha256_after'],
                },
              },
            },
          },
        },
      },
    },
  };
}

const obj = (value: unknown): Json => (value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {});
const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const str = (value: unknown): string | null => (typeof value === 'string' && value.trim() ? value.slice(0, 256) : null);
const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null);

function buckets(value: unknown): Array<{ key: string; count: number; raw: Json }> {
  return arr(obj(value).buckets)
    .map((bucket) => ({ key: String(obj(bucket).key ?? ''), count: num(obj(bucket).doc_count) ?? 0, raw: obj(bucket) }))
    .filter((bucket) => bucket.key);
}

const fimChange = (ruleId: string): DlpFimEvent['change'] => ruleId === '550' ? 'modified' : ruleId === '553' ? 'deleted' : ruleId === '554' ? 'added' : 'other';

export function parseDlpFindings(
  window: DlpWindow,
  response: unknown,
  enrolledHosts: readonly string[] = [],
  enrolledAgentIds: readonly string[] = [],
): DlpFindings {
  const body = obj(response);
  const hits = obj(body.hits);
  const totalRaw = hits.total;
  const total = typeof totalRaw === 'number' ? totalRaw : num(obj(totalRaw).value) ?? 0;
  const aggs = obj(body.aggregations);
  const latest = arr(hits.hits).map((hit): DlpFinding => {
    const source = obj(obj(hit)._source);
    const data = obj(source.data);
    return {
      id: str(obj(hit)._id) ?? '',
      at: str(source.timestamp) ?? '',
      host: str(obj(source.agent).name) ?? str(data.endpoint) ?? 'Equipo sin nombre',
      ruleId: str(obj(source.rule).id) ?? '',
      detector: str(data.yara_rule_id),
      extension: str(data.file_extension),
      sizeBytes: num(data.file_size_bytes) ?? (typeof data.file_size_bytes === 'string' ? Number(data.file_size_bytes) || null : null),
      sha256: str(data.file_sha256),
      fileName: str(data.file_name),
      filePath: typeof data.file_path === 'string' && data.file_path.trim() ? data.file_path.slice(0, 1024) : null,
    };
  });
  const healthScoped = obj(obj(aggs.health).scoped);
  const issues = buckets(healthScoped.hosts).flatMap((host) => buckets(host.raw.rules).map((rule) => {
    const lastValue = obj(rule.raw.last);
    const millis = num(lastValue.value);
    return {
      host: host.key,
      ruleId: rule.key,
      count: rule.count,
      last: str(lastValue.value_as_string) ?? (millis !== null ? new Date(millis).toISOString() : null),
    };
  })).filter((issue) => (DLP_ACTIONABLE_HEALTH_RULES as readonly string[]).includes(issue.ruleId));
  const healthRuleBuckets = buckets(healthScoped.rules);
  const egressScoped = obj(obj(aggs.egress).scoped);
  const egressLatest = arr(obj(obj(egressScoped.latest).hits).hits).map((hit): DlpEgressEvent => {
    const source = obj(obj(hit)._source);
    const data = obj(source.data);
    return {
      id: str(obj(hit)._id) ?? '',
      at: str(source.timestamp) ?? '',
      host: str(obj(source.agent).name) ?? str(data.endpoint) ?? 'Equipo sin nombre',
      ruleId: str(obj(source.rule).id) ?? '',
      detector: str(data.yara_rule_id),
      extension: str(data.file_extension),
      channel: data.protect_channel === 'removable' ? 'removable' : data.protect_channel ? 'folder' : null,
      code: str(data.action_code),
    };
  });
  const fimScoped = obj(obj(aggs.fim).scoped);
  const scope = normalizeDlpScope(enrolledHosts, enrolledAgentIds);
  const fimLatest = arr(obj(obj(fimScoped.latest).hits).hits).map((hit): DlpFimEvent => {
    const source = obj(obj(hit)._source);
    const syscheck = obj(source.syscheck);
    const ruleId = str(obj(source.rule).id) ?? '';
    return {
      id: str(obj(hit)._id) ?? '',
      at: str(source.timestamp) ?? '',
      host: str(obj(source.agent).name) ?? 'Equipo sin nombre',
      ruleId,
      change: fimChange(ruleId),
      path: str(syscheck.path),
      sha256: str(syscheck.sha256_after),
    };
  });
  const fimTotal = num(fimScoped.doc_count) ?? 0;
  return {
    window,
    readable: 'ok',
    total,
    affectedHosts: num(obj(aggs.affectedHosts).value) ?? buckets(aggs.hosts).length,
    byDetector: buckets(aggs.detectors).map((bucket) => ({ detector: bucket.key, count: bucket.count })),
    byHost: buckets(aggs.hosts).map((bucket) => ({ host: bucket.key, count: bucket.count })),
    latest,
    byFindingRule: buckets(aggs.findingRules).map((bucket) => ({ ruleId: bucket.key, count: bucket.count })),
    byAlertRule: healthRuleBuckets
      .filter((bucket) => (DLP_ACTIONABLE_HEALTH_RULES as readonly string[]).includes(bucket.key))
      .map((bucket) => ({ ruleId: bucket.key, count: bucket.count })),
    byDiagnosticRule: healthRuleBuckets
      .filter((bucket) => (DLP_DIAGNOSTIC_HEALTH_RULES as readonly string[]).includes(bucket.key))
      .map((bucket) => ({ ruleId: bucket.key, count: bucket.count })),
    agentIssues: issues,
    egress: {
      byRule: buckets(egressScoped.byRule).map((bucket) => ({ ruleId: bucket.key, count: bucket.count })),
      latest: egressLatest,
    },
    fim: {
      scopedHosts: new Set([...scope.hosts, ...scope.agentIds]).size,
      total: fimTotal,
      byRule: buckets(fimScoped.byRule).map((bucket) => ({ ruleId: bucket.key, count: bucket.count })),
      latest: fimLatest,
    },
  };
}

export function emptyDlpFindings(window: DlpWindow, readable: DlpFindings['readable']): DlpFindings {
  return { window, readable, total: 0, affectedHosts: 0, byDetector: [], byHost: [], latest: [], byFindingRule: [], byAlertRule: [], byDiagnosticRule: [], agentIssues: [], egress: { byRule: [], latest: [] }, fim: { scopedHosts: 0, total: 0, byRule: [], latest: [] } };
}
