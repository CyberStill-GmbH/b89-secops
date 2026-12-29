/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Contrato de hallazgos DLP, revisión 2: campos ADITIVOS sobre `DlpFindings` (dlp_findings.ts).
 * Vive en un módulo aparte para no tocar la consulta/lectura base que comparten otras ramas:
 * `withDlpContractQuery` añade agregaciones y campos a la consulta base, y `withDlpContract`
 * añade al resultado base los campos nuevos leídos de la misma respuesta. Los campos existentes
 * (`total`, `byHost`, `agentIssues`, `latest[*]`…) no cambian de nombre, forma ni significado.
 *
 * Qué resuelve (docs/rabbit-dlp/consola.md, P0 de lectura fiable):
 * - `byHost` es un top N: `byHostLimit` y `byHostTruncated` lo dicen; la cuenta de equipos distintos
 *   es `hostsDistinct` (`cardinality` sobre `agent.id`, aproximada por definición).
 * - `agentIssuesByHost`: una entrada por agente con cada causa, su conteo y su última señal en el
 *   periodo. Son fallas OBSERVADAS en `range`, nunca el estado actual del equipo.
 * - `latest[*]` suma la acción local (`quarantine_status`, `quarantine_id`, `action_code`) con un
 *   estado explícito `unconfirmed` cuando falta, e identificadores para abrir el evento en Discover.
 * - `outcome` distingue `results`, `empty`, `error` y `forbidden`: «Sin hallazgos» solo con `empty`.
 */

import {
  DLP_FINDING_RULES,
  DlpFinding,
  DlpFindings,
  DlpWindow,
  emptyDlpFindings,
} from './dlp_findings';

export const DLP_FINDINGS_CONTRACT_REVISION = 2;

/** KQL de Discover que reproduce exactamente `total` (solo reglas de hallazgo, no de salud). */
export const DLP_FINDINGS_KQL = `rule.id:(${DLP_FINDING_RULES.join(' or ')})`;

/**
 * Reglas que indican una falla del agente y su causa. 101114 y 101116 existen desde la primera
 * versión; 101118, 101121 y 101122 llegan con la rama de telemetría y, mientras no existan en el
 * manager, simplemente no tienen eventos.
 */
export const DLP_AGENT_FAILURE_CAUSES = {
  '101114': 'policy_unavailable',
  '101116': 'scan_failures',
  '101118': 'heartbeat_failures',
  '101121': 'usb_policy_not_applied',
  '101122': 'watch_root_unavailable',
  '101135': 'egress_protection_unavailable',
} as const;
export type DlpFailureCause =
  (typeof DLP_AGENT_FAILURE_CAUSES)[keyof typeof DLP_AGENT_FAILURE_CAUSES];
export const DLP_AGENT_FAILURE_RULES = Object.keys(DLP_AGENT_FAILURE_CAUSES);
export const DLP_HEALTH_KQL = `rule.id:(${DLP_AGENT_FAILURE_RULES.join(' or ')})`;

/** Agentes con fallas devueltos en `agentIssuesByHost`; `agentIssuesTruncated` avisa si hay más. */
export const DLP_ISSUE_HOSTS_LIMIT = 50;
/**
 * Umbral de precisión de `cardinality` (HyperLogLog++). Por debajo la cuenta es casi exacta; por
 * encima puede desviarse un 1–2 %. Se presenta siempre como aproximada.
 */
export const DLP_HOSTS_PRECISION_THRESHOLD = 3000;
export const DLP_EXACT_FINGERPRINT_DETECTOR = 'B89_DLP_EXACT_FILE_FINGERPRINT';

const WINDOW_MS: Record<DlpWindow, number> = {
  '24h': 24 * 3600000,
  '7d': 7 * 24 * 3600000,
  '30d': 30 * 24 * 3600000,
};

/** Resultado de la consulta: solo `empty` autoriza a decir «Sin hallazgos». */
export type DlpOutcome = 'results' | 'empty' | 'error' | 'forbidden';

/**
 * Acción local sobre el archivo según el evento del endpoint:
 * - `quarantined`: el agente movió la copia exacta al almacén protegido (`quarantineId`).
 * - `failed`: la cuarentena se intentó y falló (`actionCode` dice por qué).
 * - `disabled`: copia exacta con la cuarentena apagada en la política.
 * - `alert_only`: coincidencia de contenido YARA; por diseño solo alerta.
 * - `unconfirmed`: el evento no trae un resultado reconocible («Acción sin confirmar»).
 */
export type DlpActionState = 'quarantined' | 'failed' | 'disabled' | 'alert_only' | 'unconfirmed';

export interface DlpFindingDetail extends DlpFinding {
  /** `agent.id` de Wazuh: distingue equipos con el mismo nombre. */
  readonly agentId: string | null;
  /** Índice del documento (`_index`); con `id` identifica el evento exacto. */
  readonly index: string | null;
  /** `id` de la alerta de Wazuh (p. ej. `1764000000.12345`). */
  readonly alertId: string | null;
  /** Hora de observación en el endpoint (`data.observed_at`), distinta de `at` (alerta). */
  readonly observedAt: string | null;
  readonly policySha256: string | null;
  /** Valores tal como los escribe el endpoint (`data.quarantine_status`, …) o `null`. */
  readonly quarantineStatus: string | null;
  readonly quarantineId: string | null;
  readonly actionCode: string | null;
  readonly action: DlpActionState;
  /** KQL que abre en Discover solo este evento. */
  readonly discoverQuery: string;
}

export interface DlpIssueCause {
  readonly ruleId: string;
  readonly cause: DlpFailureCause | 'other';
  /** Alertas de esta regla en el periodo (cada una resume una ráfaga de eventos del agente). */
  readonly count: number;
  /** Última señal de esta causa en el periodo (ISO) o `null`. */
  readonly last: string | null;
}

export interface DlpAgentIssueGroup {
  readonly host: string;
  readonly agentId: string | null;
  /** Alertas de todas las causas del agente en el periodo. */
  readonly count: number;
  /** Última señal de cualquier causa en el periodo. */
  readonly last: string | null;
  /** Una entrada por regla observada, la más reciente primero. */
  readonly causes: readonly DlpIssueCause[];
}

export interface DlpDistinctCount {
  readonly value: number;
  /** Siempre `true`: `cardinality` es una estimación. */
  readonly approximate: true;
  readonly precisionThreshold: number;
}

export interface DlpFindingsContract {
  readonly contractRevision: number;
  readonly outcome: DlpOutcome;
  /** Hora del servidor al consultar (ISO). */
  readonly queriedAt: string;
  /** Periodo consultado (`now-<window>` .. `now` en `queriedAt`); hallazgos y fallas usan el mismo. */
  readonly range: { readonly from: string; readonly to: string };
  /** Respuesta incompleta (timeout o shards fallidos): los números pueden quedarse cortos. */
  readonly partial: boolean;
  /** Equipos distintos con hallazgos (aproximado) o `null` sin lectura. */
  readonly hostsDistinct: DlpDistinctCount | null;
  /** Tamaño del top `byHost` pedido al índice. */
  readonly byHostLimit: number;
  /** Quedaron equipos con hallazgos fuera de `byHost`. */
  readonly byHostTruncated: boolean;
  readonly byDetectorTruncated: boolean;
  readonly latestLimit: number;
  /** Fallas observadas agrupadas por agente (un equipo cuenta una vez). */
  readonly agentIssuesByHost: readonly DlpAgentIssueGroup[];
  /** Equipos distintos con fallas observadas (aproximado) o `null` sin lectura. */
  readonly agentIssueHosts: DlpDistinctCount | null;
  readonly agentIssuesTruncated: boolean;
  /** Las filas de `latest` conservan sus campos y suman acción local e identificadores. */
  readonly latest: readonly DlpFindingDetail[];
  /** KQL de Discover que reproduce `total` y las fallas. */
  readonly discover: { readonly findings: string; readonly health: string };
}

export type DlpFindingsWithContract = Omit<DlpFindings, 'latest'> & DlpFindingsContract;

type Json = Record<string, unknown>;

const obj = (value: unknown): Json =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : {};
const arr = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const str = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.slice(0, 256) : null;
const num = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null;

const EXTRA_SOURCE = [
  'id',
  'agent.id',
  'data.observed_at',
  'data.policy_sha256',
  'data.quarantine_status',
  'data.quarantine_id',
  'data.action_code',
];

const cardinality = (field: string): Json => ({
  cardinality: { field, precision_threshold: DLP_HOSTS_PRECISION_THRESHOLD },
});

/**
 * Añade a la consulta base los campos de acción local, la cardinalidad de equipos y las fallas
 * agrupadas por agente. No modifica las agregaciones existentes.
 */
export function withDlpContractQuery(base: Json, window: DlpWindow): Json {
  const range = { range: { timestamp: { gte: `now-${window}`, lte: 'now' } } };
  const source = Array.isArray(base._source) ? (base._source as string[]) : [];
  return {
    ...base,
    track_total_hits: true,
    _source: [...source, ...EXTRA_SOURCE.filter((field) => !source.includes(field))],
    aggs: {
      ...obj(base.aggs),
      b89_hosts_distinct: cardinality('agent.id'),
      b89_agent_failures: {
        global: {},
        aggs: {
          scoped: {
            filter: {
              bool: { filter: [range, { terms: { 'rule.id': DLP_AGENT_FAILURE_RULES } }] },
            },
            aggs: {
              agents: {
                terms: { field: 'agent.id', size: DLP_ISSUE_HOSTS_LIMIT },
                aggs: {
                  name: { terms: { field: 'agent.name', size: 1 } },
                  rules: {
                    terms: { field: 'rule.id', size: DLP_AGENT_FAILURE_RULES.length },
                    aggs: { last: { max: { field: 'timestamp' } } },
                  },
                  last: { max: { field: 'timestamp' } },
                },
              },
              distinct: cardinality('agent.id'),
            },
          },
        },
      },
    },
  };
}

function buckets(value: unknown): Array<{ key: string; count: number; raw: Json }> {
  return arr(obj(value).buckets)
    .map((bucket) => ({
      key: String(obj(bucket).key ?? ''),
      count: num(obj(bucket).doc_count) ?? 0,
      raw: obj(bucket),
    }))
    .filter((bucket) => bucket.key);
}

function maxTime(value: unknown): string | null {
  const metric = obj(value);
  const millis = num(metric.value);
  return str(metric.value_as_string) ?? (millis !== null ? new Date(millis).toISOString() : null);
}

const distinct = (value: unknown): DlpDistinctCount | null => {
  const count = num(obj(value).value);
  return count === null
    ? null
    : { value: count, approximate: true, precisionThreshold: DLP_HOSTS_PRECISION_THRESHOLD };
};

const zero = (): DlpDistinctCount => ({
  value: 0,
  approximate: true,
  precisionThreshold: DLP_HOSTS_PRECISION_THRESHOLD,
});

/** `sum_other_doc_count` es exacto: hay documentos de claves que no entraron en los buckets. */
const truncated = (value: unknown): boolean => (num(obj(value).sum_other_doc_count) ?? 0) > 0;

const quoteKql = (value: string): string => `"${value.replace(/["\\]/gu, '\\$&')}"`;

export function dlpRange(window: DlpWindow, now: Date): { from: string; to: string } {
  return { from: new Date(now.getTime() - WINDOW_MS[window]).toISOString(), to: now.toISOString() };
}

export function dlpActionState(
  detector: string | null,
  quarantineStatus: string | null,
): DlpActionState {
  if (
    quarantineStatus === 'quarantined' ||
    quarantineStatus === 'failed' ||
    quarantineStatus === 'disabled'
  ) {
    return quarantineStatus;
  }
  // Las reglas de contenido nunca actúan sobre el archivo; un estado desconocido no se interpreta.
  if (
    quarantineStatus === null &&
    detector !== null &&
    detector !== DLP_EXACT_FINGERPRINT_DETECTOR
  ) {
    return 'alert_only';
  }
  return 'unconfirmed';
}

/**
 * Resultado de cualquier `DlpFindings`, tenga o no los campos de la revisión 2 (p. ej. el vacío
 * que arma el cliente ante un fallo de red).
 */
export function dlpOutcome(
  findings: DlpFindings | (DlpFindings & { outcome?: DlpOutcome }),
): DlpOutcome {
  if ('outcome' in findings && findings.outcome) return findings.outcome;
  if (findings.readable !== 'ok') return findings.readable;
  return findings.total > 0 ? 'results' : 'empty';
}

function detail(finding: DlpFinding, hit: unknown): DlpFindingDetail {
  const source = obj(obj(hit)._source);
  const data = obj(source.data);
  const alertId = str(source.id);
  const quarantineStatus = str(data.quarantine_status);
  return {
    ...finding,
    agentId: str(obj(source.agent).id),
    index: str(obj(hit)._index),
    alertId,
    observedAt: str(data.observed_at),
    policySha256: str(data.policy_sha256),
    quarantineStatus,
    quarantineId: str(data.quarantine_id),
    actionCode: str(data.action_code),
    action: dlpActionState(finding.detector, quarantineStatus),
    discoverQuery: alertId
      ? `id:${quoteKql(alertId)}`
      : finding.id
        ? `_id:${quoteKql(finding.id)}`
        : DLP_FINDINGS_KQL,
  };
}

function contractOf(
  window: DlpWindow,
  readable: DlpFindings['readable'],
  now: Date,
  query: Json,
): Omit<DlpFindingsContract, 'outcome'> {
  const ok = readable === 'ok';
  const aggs = obj(query.aggs);
  return {
    contractRevision: DLP_FINDINGS_CONTRACT_REVISION,
    queriedAt: now.toISOString(),
    range: dlpRange(window, now),
    partial: false,
    hostsDistinct: ok ? zero() : null,
    byHostLimit: num(obj(obj(aggs.hosts).terms).size) ?? 0,
    byHostTruncated: false,
    byDetectorTruncated: false,
    latestLimit: num(query.size) ?? 0,
    agentIssuesByHost: [],
    agentIssueHosts: ok ? zero() : null,
    agentIssuesTruncated: false,
    latest: [],
    discover: { findings: DLP_FINDINGS_KQL, health: DLP_HEALTH_KQL },
  };
}

/** Resultado vacío con contrato (error, sin permiso o consulta correcta sin eventos). */
export function emptyDlpFindingsWithContract(
  window: DlpWindow,
  readable: DlpFindings['readable'],
  now: Date,
  query: Json,
): DlpFindingsWithContract {
  return {
    ...emptyDlpFindings(window, readable),
    ...contractOf(window, readable, now, query),
    outcome: readable === 'ok' ? 'empty' : readable,
  };
}

/**
 * Completa `base` (lectura de `parseDlpFindings`) con los campos de la revisión 2 leídos de la misma
 * respuesta. Una respuesta sin `hits.total` no es una búsqueda válida y se devuelve como `error`.
 */
export function withDlpContract(
  base: DlpFindings,
  response: unknown,
  window: DlpWindow,
  now: Date,
  query: Json,
): DlpFindingsWithContract {
  const body = obj(response);
  const hits = obj(body.hits);
  const total = typeof hits.total === 'number' ? hits.total : num(obj(hits.total).value);
  if (total === null) return emptyDlpFindingsWithContract(window, 'error', now, query);
  const aggs = obj(body.aggregations);
  const scoped = obj(obj(aggs.b89_agent_failures).scoped);
  const groups = buckets(scoped.agents).map((bucket): DlpAgentIssueGroup => {
    const causes = buckets(bucket.raw.rules)
      .map((rule): DlpIssueCause => ({
        ruleId: rule.key,
        cause: (DLP_AGENT_FAILURE_CAUSES as Record<string, DlpFailureCause>)[rule.key] ?? 'other',
        count: rule.count,
        last: maxTime(rule.raw.last),
      }))
      .sort((a, b) => (b.last ?? '').localeCompare(a.last ?? ''));
    return {
      host: buckets(bucket.raw.name)[0]?.key ?? `Agente ${bucket.key}`,
      agentId: bucket.key,
      count: bucket.count,
      last: maxTime(bucket.raw.last) ?? causes[0]?.last ?? null,
      causes,
    };
  });
  const rawHits = arr(hits.hits);
  const shards = obj(body._shards);
  return {
    ...base,
    ...contractOf(window, 'ok', now, query),
    total,
    outcome: total > 0 ? 'results' : 'empty',
    partial: body.timed_out === true || (num(shards.failed) ?? 0) > 0,
    hostsDistinct: distinct(aggs.b89_hosts_distinct) ?? (total === 0 ? zero() : null),
    byHostTruncated: truncated(aggs.hosts),
    byDetectorTruncated: truncated(aggs.detectors),
    agentIssuesByHost: groups,
    agentIssueHosts: distinct(scoped.distinct) ?? (groups.length === 0 ? zero() : null),
    agentIssuesTruncated: truncated(scoped.agents),
    latest: base.latest.map((finding, index) => detail(finding, rawHits[index])),
  };
}
