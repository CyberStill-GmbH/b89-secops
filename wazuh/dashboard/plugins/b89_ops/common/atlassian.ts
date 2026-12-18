/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Bitbucket y Jira»: postura del código y auditoría de administración leídas de `wazuh-alerts-*`
 * con la identidad de quien mira. Consulta y lectura puras; la ruta del servidor del plugin las
 * ejecuta (`asCurrentUser`). Fuente: wazuh/provider-ingestion/atlassian (reglas 102030-102069).
 */

export const ATLASSIAN_ACTIVITY_ROUTE = '/api/b89_ops/atlassian/activity';
export const ATLASSIAN_DAYS = 30;
export const BITBUCKET_SUMMARY_RULE = '102031';
export const BITBUCKET_UNPROTECTED_RULE = '102035';
export const HEARTBEAT_RULES = ['101980', '101981'];
/** Nivel desde el que un evento es un riesgo que alguien debe mirar (no métrica ni higiene). */
export const RISK_LEVEL = 7;
const TOP = 8;
const RECENT = 25;

export type AtlassianReadable = 'ok' | 'forbidden' | 'error';
export type AtlassianSource = 'bitbucket' | 'jira';

export interface AtlassianDay {
  /** Inicio del día en Lima (ISO, UTC). */
  readonly at: string;
  readonly bitbucketRisk: number;
  readonly jiraPrivilege: number;
  readonly jiraOther: number;
}

export interface AtlassianPosture {
  readonly at: string;
  readonly workspace: string;
  readonly repos: number | null;
  readonly publicRepos: number | null;
  readonly mainProtected: number | null;
  readonly mainUnprotected: number | null;
  readonly webhooks: number | null;
  readonly deployKeys: number | null;
  readonly admins: number | null;
  readonly coverageGaps: readonly string[];
}

export interface AtlassianCollector {
  readonly source: AtlassianSource;
  readonly lastRunAt: string | null;
  readonly outcome: string | null;
  readonly auth: string | null;
  readonly lastEventAt: string | null;
}

export interface AtlassianCount {
  readonly key: string;
  readonly count: number;
}

export interface AtlassianRuleCount extends AtlassianCount {
  readonly level: number;
  readonly description: string;
  readonly source: AtlassianSource;
}

export interface AtlassianEvent {
  readonly id: string;
  readonly at: string;
  readonly ruleId: string;
  readonly level: number;
  readonly description: string;
  readonly source: AtlassianSource;
  /** Repositorio o proyecto (lo que se ve primero en la tabla). */
  readonly subject: string;
}

export interface AtlassianActivity {
  readonly readable: AtlassianReadable;
  readonly days: readonly AtlassianDay[];
  readonly posture: AtlassianPosture | null;
  readonly collectors: readonly AtlassianCollector[];
  readonly totals: {
    readonly bitbucketRisk: number;
    readonly jiraPrivilege: number;
    readonly jiraAudit: number;
    readonly high: number;
  };
  readonly byRule: readonly AtlassianRuleCount[];
  readonly jiraKinds: readonly AtlassianCount[];
  readonly topRepos: readonly AtlassianCount[];
  readonly topJiraAuthors: readonly AtlassianCount[];
  readonly unprotectedRepos: readonly string[];
  readonly recent: readonly AtlassianEvent[];
}

export function emptyAtlassianActivity(readable: AtlassianReadable): AtlassianActivity {
  return {
    readable,
    days: [],
    posture: null,
    collectors: [],
    totals: { bitbucketRisk: 0, jiraPrivilege: 0, jiraAudit: 0, high: 0 },
    byRule: [],
    jiraKinds: [],
    topRepos: [],
    topJiraAuthors: [],
    unprotectedRepos: [],
    recent: [],
  };
}

const bitbucket = { term: { 'rule.groups': 'bitbucket' } };
const jira = { term: { 'rule.groups': 'jira' } };
const risk = { range: { 'rule.level': { gte: RISK_LEVEL } } };
const privilege = { term: { 'rule.groups': 'b89_privilege_change' } };
const notMetric = { bool: { must_not: [{ term: { 'rule.groups': 'b89_posture_metric' } }] } };

/** Una búsqueda acotada: 30 días por día (Lima), postura vigente, latidos y lo más reciente. */
export function atlassianActivityQuery(source?: AtlassianSource): Record<string, unknown> {
  const since = `now-${ATLASSIAN_DAYS}d/d`;
  return {
    size: 0,
    track_total_hits: false,
    query: {
      bool: {
        filter: [{ range: { timestamp: { gte: since, lte: 'now' } } }],
        should: [
          bitbucket,
          jira,
          {
            bool: {
              filter: [
                { terms: { 'rule.id': HEARTBEAT_RULES } },
                { terms: { 'data.b89.heartbeat.source_id': ['bitbucket', 'jira'] } },
              ],
            },
          },
        ],
        minimum_should_match: 1,
      },
    },
    aggs: {
      days: {
        filter: { bool: { should: [bitbucket, jira], minimum_should_match: 1 } },
        aggs: {
          series: {
            date_histogram: {
              field: 'timestamp',
              calendar_interval: '1d',
              time_zone: 'America/Lima',
              min_doc_count: 0,
              extended_bounds: { min: since, max: 'now/d' },
            },
            aggs: {
              bitbucketRisk: { filter: { bool: { filter: [bitbucket, risk] } } },
              jiraPrivilege: { filter: { bool: { filter: [jira, privilege] } } },
              jiraOther: {
                filter: { bool: { filter: [jira], must_not: [privilege] } },
              },
            },
          },
        },
      },
      high: { filter: { bool: { filter: [{ bool: { should: [bitbucket, jira] } }, risk] } } },
      jiraAudit: { filter: jira },
      posture: {
        filter: { term: { 'rule.id': BITBUCKET_SUMMARY_RULE } },
        aggs: {
          latest: {
            top_hits: {
              size: 1,
              sort: [{ timestamp: { order: 'desc' } }],
              _source: ['timestamp', 'data.bitbucket.workspace', 'data.bitbucket.posture'],
            },
          },
        },
      },
      heartbeats: {
        filter: { terms: { 'rule.id': HEARTBEAT_RULES } },
        aggs: {
          sources: {
            terms: { field: 'data.b89.heartbeat.source_id', size: 2 },
            aggs: {
              latest: {
                top_hits: {
                  size: 1,
                  sort: [{ timestamp: { order: 'desc' } }],
                  _source: ['timestamp', 'data.b89.heartbeat.outcome', 'data.b89.heartbeat.auth'],
                },
              },
            },
          },
        },
      },
      lastEvent: {
        filter: { bool: { should: [bitbucket, jira], minimum_should_match: 1 } },
        aggs: {
          bitbucket: { filter: bitbucket, aggs: { at: { max: { field: 'timestamp' } } } },
          jira: { filter: jira, aggs: { at: { max: { field: 'timestamp' } } } },
        },
      },
      rules: {
        filter: {
          bool: {
            filter: [
              { bool: { should: [bitbucket, jira], minimum_should_match: 1 } },
              { range: { 'rule.level': { gte: 5 } } },
            ],
          },
        },
        aggs: {
          ids: {
            terms: { field: 'rule.id', size: 20 },
            aggs: {
              sample: {
                top_hits: {
                  size: 1,
                  sort: [{ timestamp: { order: 'desc' } }],
                  _source: ['rule.level', 'rule.description', 'rule.groups'],
                },
              },
            },
          },
        },
      },
      jiraKinds: {
        filter: jira,
        aggs: { kinds: { terms: { field: 'data.jira.audit.kind', size: 12 } } },
      },
      repos: {
        filter: {
          bool: { filter: [bitbucket, notMetric, { range: { 'rule.level': { gte: 5 } } }] },
        },
        aggs: { names: { terms: { field: 'data.bitbucket.repo.name', size: TOP } } },
      },
      authors: {
        filter: { bool: { filter: [jira, privilege] } },
        aggs: { ids: { terms: { field: 'data.jira.audit.author_id', size: TOP } } },
      },
      unprotected: {
        filter: {
          bool: {
            filter: [
              { term: { 'rule.id': BITBUCKET_UNPROTECTED_RULE } },
              { range: { timestamp: { gte: 'now-26h' } } },
            ],
          },
        },
        aggs: { names: { terms: { field: 'data.bitbucket.repo.name', size: 50 } } },
      },
      recent: {
        filter: {
          bool: {
            filter: [
              source
                ? { term: { 'rule.groups': source } }
                : { bool: { should: [bitbucket, jira] } },
              notMetric,
              { range: { 'rule.level': { gte: 5 } } },
            ],
          },
        },
        aggs: {
          hits: {
            top_hits: {
              size: RECENT,
              sort: [{ timestamp: { order: 'desc' } }],
              _source: [
                'timestamp',
                'rule.id',
                'rule.level',
                'rule.description',
                'rule.groups',
                'data.bitbucket.repo.name',
                'data.bitbucket.workspace',
                'data.jira.audit.object.name',
                'data.jira.site',
              ],
            },
          },
        },
      },
    },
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
function text(value: unknown, max = 300): string {
  return typeof value === 'string' ? value.slice(0, max) : '';
}
/** Wazuh guarda los campos JSON decodificados como texto: se aceptan número o texto numérico. */
function num(value: unknown): number | null {
  const n =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && value.trim()
        ? Number(value)
        : NaN;
  return Number.isFinite(n) && n >= 0 ? n : null;
}
function iso(value: unknown): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return new Date(value).toISOString();
  if (typeof value === 'string' && !Number.isNaN(Date.parse(value)))
    return new Date(value).toISOString();
  return null;
}
function firstHit(aggregation: unknown): { id: string; source: Record<string, unknown> } | null {
  const hits = obj(obj(aggregation).hits).hits;
  if (!Array.isArray(hits) || hits.length === 0) return null;
  return { id: text(obj(hits[0])._id, 128), source: obj(obj(hits[0])._source) };
}
function hitsOf(aggregation: unknown): Array<{ id: string; source: Record<string, unknown> }> {
  const hits = obj(obj(aggregation).hits).hits;
  return Array.isArray(hits)
    ? hits.map((hit) => ({ id: text(obj(hit)._id, 128), source: obj(obj(hit)._source) }))
    : [];
}
function buckets(aggregation: unknown): AtlassianCount[] {
  const list = obj(aggregation).buckets;
  if (!Array.isArray(list)) return [];
  return list.flatMap((bucket) => {
    const key = obj(bucket).key;
    const name = typeof key === 'string' ? key : typeof key === 'number' ? String(key) : '';
    return name ? [{ key: name.slice(0, 200), count: count(bucket) }] : [];
  });
}
function sourceOf(groups: unknown): AtlassianSource {
  return Array.isArray(groups) && groups.includes('jira') ? 'jira' : 'bitbucket';
}

export function parseAtlassianActivity(body: unknown): AtlassianActivity {
  const aggs = obj(obj(body).aggregations);
  const rawDays = obj(obj(aggs.days).series).buckets;
  const days: AtlassianDay[] = Array.isArray(rawDays)
    ? rawDays.flatMap((bucket) => {
        const at = iso(obj(bucket).key);
        if (!at) return [];
        return [
          {
            at,
            bitbucketRisk: count(obj(bucket).bitbucketRisk),
            jiraPrivilege: count(obj(bucket).jiraPrivilege),
            jiraOther: count(obj(bucket).jiraOther),
          },
        ];
      })
    : [];

  const summary = firstHit(obj(obj(aggs.posture).latest));
  const postureData = obj(obj(obj(summary?.source.data).bitbucket).posture);
  const gaps = postureData.coverage_gaps;
  const posture: AtlassianPosture | null = summary
    ? {
        at: iso(summary.source.timestamp) ?? '',
        workspace: text(obj(obj(summary.source.data).bitbucket).workspace, 100),
        repos: num(postureData.repos),
        publicRepos: num(postureData.public_repos),
        mainProtected: num(postureData.main_protected),
        mainUnprotected: num(postureData.main_unprotected),
        webhooks: num(postureData.webhooks),
        deployKeys: num(postureData.deploy_keys),
        admins: num(postureData.admins),
        coverageGaps: (Array.isArray(gaps) ? gaps : typeof gaps === 'string' && gaps ? [gaps] : [])
          .map((gap) => text(gap, 60))
          .filter(Boolean),
      }
    : null;

  const heartbeatBuckets = obj(obj(aggs.heartbeats).sources).buckets;
  const lastEvent = obj(aggs.lastEvent);
  const collectors: AtlassianCollector[] = (['bitbucket', 'jira'] as const).map((source) => {
    const bucket = Array.isArray(heartbeatBuckets)
      ? heartbeatBuckets.find((item) => obj(item).key === source)
      : undefined;
    const hit = bucket ? firstHit(obj(bucket).latest) : null;
    const heartbeat = obj(obj(obj(hit?.source.data).b89).heartbeat);
    return {
      source,
      lastRunAt: hit ? iso(hit.source.timestamp) : null,
      outcome: text(heartbeat.outcome, 20) || null,
      auth: text(heartbeat.auth, 20) || null,
      lastEventAt: iso(obj(obj(lastEvent[source]).at).value),
    };
  });

  const ruleBuckets = obj(obj(aggs.rules).ids).buckets;
  const byRule: AtlassianRuleCount[] = Array.isArray(ruleBuckets)
    ? ruleBuckets.flatMap((bucket) => {
        const key = obj(bucket).key;
        const hit = firstHit(obj(bucket).sample);
        const rule = obj(hit?.source.rule);
        if (typeof key !== 'string' || !hit) return [];
        return [
          {
            key,
            count: count(bucket),
            level: num(rule.level) ?? 0,
            description: text(rule.description),
            source: sourceOf(rule.groups),
          },
        ];
      })
    : [];
  byRule.sort((a, b) => b.level - a.level || b.count - a.count);

  const recent: AtlassianEvent[] = hitsOf(obj(aggs.recent).hits).flatMap(({ id, source }) => {
    const rule = obj(source.rule);
    const data = obj(source.data);
    const at = iso(source.timestamp);
    if (!at) return [];
    const origin = sourceOf(rule.groups);
    const subject =
      origin === 'jira'
        ? text(obj(obj(obj(data.jira).audit).object).name, 200) || text(obj(data.jira).site, 200)
        : text(obj(obj(data.bitbucket).repo).name, 200) || text(obj(data.bitbucket).workspace, 200);
    return [
      {
        id,
        at,
        ruleId: text(rule.id, 10),
        level: num(rule.level) ?? 0,
        description: text(rule.description),
        source: origin,
        subject,
      },
    ];
  });

  return {
    readable: 'ok',
    days,
    posture,
    collectors,
    totals: {
      bitbucketRisk: days.reduce((total, day) => total + day.bitbucketRisk, 0),
      jiraPrivilege: days.reduce((total, day) => total + day.jiraPrivilege, 0),
      jiraAudit: count(aggs.jiraAudit),
      high: count(aggs.high),
    },
    byRule,
    jiraKinds: buckets(obj(aggs.jiraKinds).kinds),
    topRepos: buckets(obj(aggs.repos).names),
    topJiraAuthors: buckets(obj(aggs.authors).ids),
    unprotectedRepos: buckets(obj(aggs.unprotected).names).map((item) => item.key),
    recent,
  };
}

/** Rótulos del vocabulario normalizado de Jira (jira.audit.kind). */
export const JIRA_KIND_LABEL: Readonly<Record<string, string>> = {
  group_member_added: 'Alta en grupo',
  group_member_removed: 'Baja de grupo',
  global_permission_changed: 'Permiso global',
  permission_scheme_changed: 'Esquema de permisos',
  security_scheme_changed: 'Seguridad de incidencias',
  project_deleted: 'Proyecto eliminado',
  project_created: 'Proyecto creado',
  user_created: 'Usuario creado',
  user_deactivated: 'Usuario desactivado',
  workflow_changed: 'Flujo de trabajo',
  api_token_or_app: 'Apps',
  other: 'Otros',
};

/** Estado de un collector para la cadena de la pantalla. */
export type CollectorTone = 'ok' | 'warn' | 'fail' | 'neutral';

export function collectorState(
  collector: AtlassianCollector | undefined,
  scheduleMinutes: number,
  now: number = Date.now(),
): { tone: CollectorTone; label: string } {
  if (!collector || !collector.lastRunAt) return { tone: 'neutral', label: 'Sin conectar' };
  if (collector.auth === 'denied' || collector.auth === 'expired')
    return { tone: 'fail', label: 'Credencial rechazada' };
  if (collector.outcome === 'failed') return { tone: 'fail', label: 'Falla' };
  const ageMinutes = (now - Date.parse(collector.lastRunAt)) / 60000;
  if (ageMinutes > scheduleMinutes * 3) return { tone: 'warn', label: 'Atrasado' };
  if (collector.outcome === 'partial') return { tone: 'warn', label: 'Parcial' };
  return { tone: 'ok', label: 'Al día' };
}
