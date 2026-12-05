/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Contención nocturna»: actividad de ataque en Cloudflare que alimenta (o alimentaría) el bloqueo
 * nocturno, leída del SIEM con la identidad de quien mira. Consulta y lectura puras; la ruta del
 * servidor del plugin las ejecuta (`asCurrentUser`). Las IP bloqueadas y la liberación viven en la
 * API B89 (`/api/cloudflare/night-containment`).
 */

export const NIGHT_ACTIVITY_ROUTE = '/api/b89_ops/night-containment/activity';
export const NIGHT_PROBE_RULE = '101516';
export const NIGHT_SCAN_RULE = '101517';
export const NIGHT_ENFORCED_GROUP = 'b89_cf_enforced';
/** Mismo comportamiento que 101517 detectado sobre tráfico muestreado (GraphQL), sin Logpush. */
export const NIGHT_SAMPLED_SCAN_RULE = '102013';
const ENFORCED_ACTIONS = ['block', 'challenge', 'managed_challenge', 'js_challenge', 'jschallenge'];
/** Ventana nocturna de la contención, en hora de Lima: [20:00, 08:00). */
export const NIGHT_START_HOUR = 20;
export const NIGHT_END_HOUR = 8;
const TOP = 10;

export type NightReadable = 'ok' | 'forbidden' | 'error';

export interface NightHour {
  /** Inicio de la hora (ISO, UTC). */
  readonly at: string;
  /** Hora local de Lima (0-23) del bucket. */
  readonly limaHour: number;
  /** Sondeos a rutas sensibles (101516, por Logpush). */
  readonly probes: number;
  /** Escaneos que disparan la contención (101517). */
  readonly scans: number;
  /** Escaneos de rutas sensibles vistos en tráfico muestreado (102013): candidatos a bloqueo. */
  readonly sampledScans: number;
  /** Ataques que el WAF de Cloudflare ya bloqueó o desafió. */
  readonly enforced: number;
}

export interface NightTopIp {
  readonly ip: string;
  readonly count: number;
}

export type NightLogpush =
  | { readonly status: 'recent' | 'stale'; readonly events24h: number; readonly lastAt: string }
  | { readonly status: 'empty'; readonly events24h: 0 }
  | { readonly status: 'forbidden' | 'error' };

export interface NightActivity {
  readonly readable: NightReadable;
  readonly hours: readonly NightHour[];
  readonly logpush: NightLogpush;
  /** IPs que escanearon rutas sensibles de noche (101517 y 102013). */
  readonly topScannersAtNight: readonly NightTopIp[];
  readonly topEnforcedAtNight: readonly NightTopIp[];
}

export function isNightHour(limaHour: number): boolean {
  return limaHour >= NIGHT_START_HOUR || limaHour < NIGHT_END_HOUR;
}

export function emptyNightActivity(readable: NightReadable): NightActivity {
  return {
    readable,
    hours: [],
    logpush: { status: 'error' },
    topScannersAtNight: [],
    topEnforcedAtNight: [],
  };
}

// Campos excluyentes por tipo de evento (HTTP de Logpush / evento de firewall): no se cuentan doble.
const IP_FIELDS = ['data.cloudflare.http.client_ip', 'data.cloudflare.firewall.client_ip'];

/** Una sola búsqueda acotada: 7 días por hora (Lima), con los principales orígenes de la zona. */
export function nightActivityQuery(zoneId: string): Record<string, unknown> {
  const nightScript = {
    source:
      "def h = doc['timestamp'].value.toInstant().atZone(java.time.ZoneId.of('America/Lima')).getHour(); return h >= params.s || h < params.e;",
    params: { s: NIGHT_START_HOUR, e: NIGHT_END_HOUR },
  };
  // El grupo b89_cf_enforced existe desde 2026-11-30; la acción del firewall cubre el historial.
  const enforcedFilter = {
    bool: {
      should: [
        { term: { 'rule.groups': NIGHT_ENFORCED_GROUP } },
        { terms: { 'data.cloudflare.firewall.action': ENFORCED_ACTIONS } },
      ],
      minimum_should_match: 1,
    },
  };
  return {
    size: 0,
    track_total_hits: false,
    query: {
      bool: {
        filter: [
          { range: { timestamp: { gte: 'now-7d/h', lte: 'now' } } },
          { term: { 'rule.groups': 'cloudflare' } },
          {
            bool: {
              should: [
                { term: { 'data.cloudflare.scope_id': zoneId } },
                { term: { 'data.cloudflare.zone_id': zoneId } },
              ],
              minimum_should_match: 1,
            },
          },
        ],
      },
    },
    aggs: {
      hours: {
        date_histogram: {
          field: 'timestamp',
          fixed_interval: '1h',
          time_zone: 'America/Lima',
          min_doc_count: 0,
          extended_bounds: { min: 'now-7d/h', max: 'now/h' },
        },
        aggs: {
          probes: { filter: { term: { 'rule.id': NIGHT_PROBE_RULE } } },
          scans: { filter: { term: { 'rule.id': NIGHT_SCAN_RULE } } },
          sampledScans: { filter: { term: { 'rule.id': NIGHT_SAMPLED_SCAN_RULE } } },
          enforced: { filter: enforcedFilter },
        },
      },
      scanners_night: {
        filter: {
          bool: {
            filter: [
              { terms: { 'rule.id': [NIGHT_SCAN_RULE, NIGHT_SAMPLED_SCAN_RULE] } },
              { script: { script: nightScript } },
            ],
          },
        },
        aggs: { ips: { terms: { field: 'data.cloudflare.http.client_ip', size: TOP } } },
      },
      enforced_night: {
        filter: {
          bool: {
            filter: [enforcedFilter, { script: { script: nightScript } }],
          },
        },
        aggs: {
          ip0: { terms: { field: IP_FIELDS[0], size: TOP } },
          ip1: { terms: { field: IP_FIELDS[1], size: TOP } },
        },
      },
    },
  };
}

/** El índice de tráfico contiene también las peticiones que no generan alerta en Wazuh. */
export function nightLogpushQuery(zoneId: string): Record<string, unknown> {
  return {
    size: 0,
    track_total_hits: true,
    query: {
      bool: {
        filter: [
          { term: { 'event.dataset': 'http' } },
          { term: { 'event.source': 'logpush' } },
          { term: { 'zone.id': zoneId } },
          { range: { '@timestamp': { gte: 'now-24h', lte: 'now' } } },
        ],
      },
    },
    aggs: { last: { max: { field: '@timestamp' } } },
  };
}

export function parseNightLogpush(body: unknown, now = Date.now()): NightLogpush {
  const response = obj(body);
  const total = obj(obj(response.hits).total);
  const count = total.value;
  const last = obj(obj(response.aggregations).last).value;
  if (
    response.timed_out ||
    obj(response._shards).failed !== 0 ||
    total.relation !== 'eq' ||
    typeof count !== 'number' ||
    !Number.isSafeInteger(count) ||
    count < 0
  )
    return { status: 'error' };
  if (count === 0 && last === null) return { status: 'empty', events24h: 0 };
  if (
    count === 0 ||
    typeof last !== 'number' ||
    !Number.isFinite(last) ||
    last > now ||
    last < now - 25 * 60 * 60_000
  )
    return { status: 'error' };
  return {
    status: now - last <= 15 * 60_000 ? 'recent' : 'stale',
    events24h: count,
    lastAt: new Date(last).toISOString(),
  };
}

function obj(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}
function count(value: unknown): number {
  const n = obj(value).doc_count;
  return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : 0;
}
function limaHourOf(iso: string): number {
  const hour = new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    hour12: false,
    timeZone: 'America/Lima',
  }).format(new Date(iso));
  return Number(hour) % 24;
}
function topIps(...aggregations: unknown[]): NightTopIp[] {
  const merged = new Map<string, number>();
  for (const aggregation of aggregations) {
    const buckets = obj(aggregation).buckets;
    if (!Array.isArray(buckets)) continue;
    for (const bucket of buckets) {
      const key = obj(bucket).key;
      if (typeof key !== 'string' || !key || key.length > 45) continue;
      merged.set(key, (merged.get(key) ?? 0) + count(bucket));
    }
  }
  return [...merged.entries()]
    .map(([ip, n]) => ({ ip, count: n }))
    .sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip))
    .slice(0, TOP);
}

export function parseNightActivity(body: unknown): NightActivity {
  const aggs = obj(obj(body).aggregations);
  const rawHours = obj(aggs.hours).buckets;
  if (!Array.isArray(rawHours) || obj(body).timed_out || Number(obj(obj(body)._shards).failed) > 0)
    return emptyNightActivity('error');
  const hours: NightHour[] = rawHours.flatMap((bucket) => {
    const key = obj(bucket).key;
    if (typeof key !== 'number' || !Number.isFinite(key)) return [];
    const at = new Date(key).toISOString();
    return [
      {
        at,
        limaHour: limaHourOf(at),
        probes: count(obj(bucket).probes),
        scans: count(obj(bucket).scans),
        sampledScans: count(obj(bucket).sampledScans),
        enforced: count(obj(bucket).enforced),
      },
    ];
  });
  const enforcedNight = obj(aggs.enforced_night);
  return {
    readable: 'ok',
    hours,
    logpush: { status: 'error' },
    topScannersAtNight: topIps(obj(aggs.scanners_night).ips),
    topEnforcedAtNight: topIps(enforcedNight.ip0, enforcedNight.ip1),
  };
}
