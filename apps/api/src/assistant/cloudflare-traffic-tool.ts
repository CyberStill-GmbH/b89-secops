/**
 * Herramienta de Bunny/MCP: tráfico de Cloudflare (peticiones HTTP, DNS, firewall, auditoría) con la
 * hora REAL de cada evento, por IP, host o ruta. Query construida aquí (sin DSL del usuario), rango
 * acotado a 31 días y respuesta resumida: agregados, primera/última vez (Lima) y los 25 eventos más
 * recientes. Los datos de GraphQL son muestreados (≈1 de cada 11 peticiones en b89.io).
 */
import { BlockList, isIP } from 'node:net';

import type { AssistantTool, ToolOutcome } from '@b89/assistant';

import {
  CloudflareTrafficError,
  type CloudflareTrafficSearch,
} from '../runtime/cloudflare-traffic.js';
import { limaLabel } from './investigation-tools.js';

const DAY = 86_400_000;
const MAX_RANGE = 31 * DAY;

function parseTime(value: unknown): number | null {
  if (typeof value !== 'string' || value.length > 40) return null;
  const at = Date.parse(value);
  return Number.isFinite(at) ? at : null;
}

const escapeWildcard = (value: string) => value.replace(/[\\*?]/gu, (char) => `\\${char}`);

export type TrafficQuery =
  | { ok: true; body: Record<string, unknown>; from: string; to: string; onlyUnallowlisted: boolean; moneyMovementOnly: boolean }
  | { ok: false; error: string };

export function buildTrafficQuery(
  input: Readonly<Record<string, unknown>>,
  now: number,
): TrafficQuery {
  const ip = typeof input['ip'] === 'string' ? input['ip'].trim() : '';
  const moneyMovementOnly = input['moneyMovementOnly'] === true;
  const host = typeof input['host'] === 'string' ? input['host'].trim().toLowerCase() : '';
  const path = typeof input['path'] === 'string' ? input['path'].trim() : '';
  const onlyUnallowlisted = input['onlyUnallowlisted'] === true;
  if (!ip && !host && !path && !moneyMovementOnly)
    return { ok: false, error: 'Indica al menos «ip», «host» o «path».' };
  if (ip && isIP(ip) === 0) {
    return { ok: false, error: 'La «ip» no es una dirección IPv4/IPv6 válida.' };
  }
  if (host.length > 255 || path.length > 300)
    return { ok: false, error: 'Filtro demasiado largo.' };
  const to = parseTime(input['to']) ?? now;
  const from = parseTime(input['from']) ?? to - 7 * DAY;
  if (from >= to) return { ok: false, error: '«from» debe ser anterior a «to».' };
  if (to - from > MAX_RANGE) return { ok: false, error: 'El rango máximo es de 31 días.' };
  const filter: Record<string, unknown>[] = [
    {
      range: {
        '@timestamp': { gte: new Date(from).toISOString(), lt: new Date(to).toISOString() },
      },
    },
  ];
  if (ip) {
    filter.push({
      bool: {
        should: [{ term: { 'client.ip': ip } }, { term: { 'audit.actor_ip': ip } }],
        minimum_should_match: 1,
      },
    });
  }
  if (host) filter.push({ term: { 'http.host': host } });
  else if (moneyMovementOnly) {
    filter.push({
      bool: {
        should: [
          { term: { 'http.host': 'apipayments.b89.io' } },
          { wildcard: { 'http.host': { value: '*-apipayments.b89.io', case_insensitive: true } } },
        ],
        minimum_should_match: 1,
      },
    });
  }
  if (path) {
    filter.push({
      wildcard: { 'http.path': { value: `*${escapeWildcard(path)}*`, case_insensitive: true } },
    });
  }
  if (moneyMovementOnly) {
    filter.push({ terms: { 'http.method': ['POST', 'PUT', 'PATCH', 'DELETE'] } });
    filter.push({
      bool: {
        should: [
          '*payouts/v1/quotes*accept*',
          '*remittance/*quotes*accept*',
          '*/backoffice/v2/balances/transactions*',
          '*remittance/mtc/operation*',
          '*remittance/orders/bulk-status*',
          '*payin/v1/payment*',
          '*exchange*/rate/manual*',
          '*/backoffice/*',
        ].map((pattern) => ({ wildcard: { 'http.path': { value: pattern, case_insensitive: true } } })),
        minimum_should_match: 1,
      },
    });
  }
  const top = (field: string, size: number) => ({ terms: { field, size } });
  return {
    ok: true,
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    body: {
      size: 25,
      track_total_hits: 100_000,
      sort: [{ '@timestamp': 'desc' }],
      _source: [
        '@timestamp',
        'event.dataset',
        'event.source',
        'event.sampled',
        'event.sample_interval',
        'ingested_at',
        'zone.name',
        'client.ip',
        'client.country',
        'client.asn_name',
        'http.method',
        'http.host',
        'http.path',
        'http.status',
        'http.user_agent',
        'dns.query',
        'firewall.action',
        'audit.action',
      ],
      query: { bool: { filter } },
      aggs: {
        datasets: top('event.dataset', 4),
        sources: top('event.source', 10),
        sampleFlags: top('event.sampled', 2),
        ips: {
          terms: { field: 'client.ip', size: moneyMovementOnly ? 1_000 : onlyUnallowlisted ? 10_000 : 10 },
          ...(moneyMovementOnly
            ? {
                aggs: {
                  latestActivity: {
                    top_hits: {
                      size: 3,
                      sort: [{ '@timestamp': 'desc' }],
                      _source: ['@timestamp', 'http.method', 'http.host', 'http.path', 'http.status', 'client.country', 'client.asn_name', 'firewall.action'],
                    },
                  },
                },
              }
            : {}),
        },
        countries: top('client.country', 10),
        networks: top('client.asn_name', 10),
        hosts: top('http.host', 10),
        paths: top('http.path', 15),
        methods: top('http.method', 8),
        statuses: top('http.status', 10),
        first: { min: { field: '@timestamp' } },
        last: { max: { field: '@timestamp' } },
        lastIngested: { max: { field: 'ingested_at' } },
        perDay: {
          date_histogram: {
            field: '@timestamp',
            calendar_interval: 'day',
            time_zone: 'America/Lima',
            min_doc_count: 1,
          },
        },
      },
    },
    onlyUnallowlisted,
    moneyMovementOnly,
  };
}

interface Agg {
  readonly buckets?: readonly { key: unknown; key_as_string?: string; doc_count: number }[];
  readonly value_as_string?: string;
  readonly sum_other_doc_count?: number;
}

function buckets(aggs: Record<string, Agg> | undefined, name: string) {
  return (aggs?.[name]?.buckets ?? []).map((bucket) => ({
    value: String(bucket.key),
    count: bucket.doc_count,
  }));
}

export function cloudflareTrafficTool(
  search: CloudflareTrafficSearch,
  now: () => number = Date.now,
  options: {
    readonly loadAllowlist?: () => Promise<unknown>;
    readonly exposeFullIp?: boolean;
  } = {},
): AssistantTool {
  return {
    name: 'cloudflare_traffic',
    redactPersonalData: !options.exposeFullIp,
    label: 'Buscando en el tráfico de Cloudflare',
    description:
      "Consulta los eventos de Cloudflare ya indexados (HTTP, DNS, firewall/WAF y auditoria cuando existan) por IP, host o ruta, hasta 31 dias. Usala para investigar actividad aunque no haya alertas. Devuelve conteos, primera y ultima actividad, rutas, metodos, estados, pais, ASN y eventos recientes. moneyMovementOnly limita a escrituras de pagos que coinciden con las reglas vigentes de B89 en apipayments.b89.io y sus subdominios; onlyUnallowlisted compara contra la allowlist vigente. La mayoria de los eventos HTTP de GraphQL son muestreados (~1 de cada 11): cuentan registros observados, no transacciones exactas. Considera la hora del evento y la ultima ingesta para conocer el atraso; una consulta vacia no demuestra que no hubo actividad.",
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        ip: { type: 'string', maxLength: 45, description: 'IP del cliente (IPv4 o IPv6).' },
        host: {
          type: 'string',
          maxLength: 255,
          description: 'Host exacto, p. ej. prodv2-apipayments.b89.io.',
        },
        path: {
          type: 'string',
          maxLength: 300,
          description: 'Fragmento de la ruta, p. ej. /backoffice/v2/balances/export.',
        },
        onlyUnallowlisted: {
          type: 'boolean',
          description: 'Enumera IPs observadas fuera de la lista blanca vigente; requiere allowlist.read.',
        },
        moneyMovementOnly: {
          type: 'boolean',
          description: 'Busca actividad de rutas de pagos/movimiento de dinero en apipayments.b89.io y agrupa por IP.',
        },
        from: { type: 'string', maxLength: 40, description: 'Inicio ISO 8601 con zona.' },
        to: { type: 'string', maxLength: 40, description: 'Fin ISO 8601 con zona.' },
      },
    },
    async run(input): Promise<ToolOutcome> {
      const built = buildTrafficQuery(input, now());
      if (!built.ok) return { ok: false, error: built.error };
      let allowlistBlock: BlockList | undefined;
      let allowlistRevision: number | undefined;
      if (built.onlyUnallowlisted || built.moneyMovementOnly) {
        if (!options.loadAllowlist) {
          return { ok: false, error: 'Tu rol no puede consultar la lista blanca vigente.' };
        } else {
          try {
            const result = await options.loadAllowlist();
            if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error();
            const document = result as Record<string, unknown>;
            if (!Array.isArray(document['entries']) || typeof document['revision'] !== 'number') throw new Error();
            allowlistRevision = document['revision'];
            allowlistBlock = new BlockList();
            for (const item of document['entries']) {
              if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
              const entry = item as Record<string, unknown>;
              const addresses = [
                ...(Array.isArray(entry['prodIps']) ? entry['prodIps'] : []),
                ...(Array.isArray(entry['sandboxIps']) ? entry['sandboxIps'] : []),
              ];
              for (const address of addresses) {
                if (typeof address !== 'string') continue;
                const [host, prefix] = address.split('/');
                const family = isIP(host ?? '');
                if (!family) continue;
                try {
                  if (prefix === undefined) allowlistBlock.addAddress(host!, family === 4 ? 'ipv4' : 'ipv6');
                  else allowlistBlock.addSubnet(host!, Number(prefix), family === 4 ? 'ipv4' : 'ipv6');
                } catch {
                  // Una entrada invÃ¡lida no debe ampliar la lista ni ocultar una IP.
                }
              }
            }
          } catch {
            return { ok: false, error: 'No pude leer la lista blanca vigente; no clasificarÃ© IPs.' };
          }
        }
      }
      let raw: unknown;
      try {
        raw = await search(built.body);
      } catch (error) {
        const forbidden =
          error instanceof CloudflareTrafficError && error.code === 'TRAFFIC_FORBIDDEN';
        return {
          ok: true,
          data: {
            available: false,
            note: forbidden
              ? 'El despliegue no tiene permiso de lectura sobre el tráfico de Cloudflare.'
              : 'El índice de tráfico de Cloudflare no respondió ahora; no estimes resultados.',
          },
        };
      }
      const body = (raw ?? {}) as {
        hits?: {
          total?: { value?: number; relation?: string };
          hits?: { _source?: Record<string, unknown> }[];
        };
        aggregations?: Record<string, Agg>;
      };
      const aggs = body.aggregations;
      const events = (body.hits?.hits ?? []).map((hit) => {
        const source = hit._source ?? {};
        const pick = (group: string, key: string): string | undefined => {
          const holder = source[group];
          if (!holder || typeof holder !== 'object') return undefined;
          const value = (holder as Record<string, unknown>)[key];
          return value === undefined || value === null ? undefined : String(value).slice(0, 200);
        };
        const at = typeof source['@timestamp'] === 'string' ? source['@timestamp'] : null;
        return {
          horaLima: limaLabel(at),
          utc: at,
          tipo: pick('event', 'dataset'),
          fuente: pick('event', 'source'),
          muestreado: pick('event', 'sampled'),
          ingestadoUtc: typeof source['ingested_at'] === 'string' ? source['ingested_at'] : null,
          zona: pick('zone', 'name'),
          ip: pick('client', 'ip'),
          pais: pick('client', 'country'),
          red: pick('client', 'asn_name'),
          metodo: pick('http', 'method'),
          host: pick('http', 'host'),
          ruta: pick('http', 'path'),
          estado: pick('http', 'status'),
          userAgent: pick('http', 'user_agent')?.slice(0, 120),
          dns: pick('dns', 'query'),
          firewall: pick('firewall', 'action'),
          auditoria: pick('audit', 'action'),
        };
      });
      const total = body.hits?.total?.value ?? 0;
      const ipAggregation = aggs?.['ips'] as unknown as {
        buckets?: readonly {
          key: unknown;
          doc_count: number;
          latestActivity?: { hits?: { hits?: { _source?: Record<string, unknown> }[] } };
        }[];
        sum_other_doc_count?: number;
      } | undefined;
      const ipBuckets = (ipAggregation?.buckets ?? []).map((bucket) => ({
        value: String(bucket.key),
        count: bucket.doc_count,
      }));
      const ipInventory = ipBuckets.map((bucket) => ({
        ...bucket,
        listaBlanca: allowlistBlock
          ? allowlistBlock.check(bucket.value, isIP(bucket.value) === 6 ? 'ipv6' : 'ipv4')
          : null,
      }));
      const outsideWhitelist = allowlistBlock
        ? ipInventory.filter((entry) => !entry.listaBlanca)
        : [];
      const latestIngestedAt = aggs?.['lastIngested']?.value_as_string ?? null;
      const latestIngestedMs = latestIngestedAt ? Date.parse(latestIngestedAt) : Number.NaN;
      const activityByIp = (ipAggregation?.buckets ?? []).map((bucket) => {
        const latest = bucket.latestActivity?.hits?.hits ?? [];
        return {
          ip: String(bucket.key),
          registros: bucket.doc_count,
          listaBlanca: allowlistBlock
            ? allowlistBlock.check(String(bucket.key), isIP(String(bucket.key)) === 6 ? 'ipv6' : 'ipv4')
            : null,
          actividades: latest.map((hit) => {
            const source = hit._source ?? {};
            const group = (name: string) => source[name] && typeof source[name] === 'object'
              ? source[name] as Record<string, unknown>
              : {};
            const http = group('http');
            const client = group('client');
            const at = typeof source['@timestamp'] === 'string' ? source['@timestamp'] : null;
            return {
              utc: at,
              horaLima: limaLabel(at),
              host: http['host'] ?? null,
              metodo: http['method'] ?? null,
              ruta: http['path'] ?? null,
              estado: http['status'] ?? null,
              pais: client['country'] ?? null,
              red: client['asn_name'] ?? null,
            };
          }),
        };
      });
      return {
        ok: true,
        data: {
          available: true,
          rango: {
            desdeLima: limaLabel(built.from),
            hastaLima: limaLabel(built.to),
            desdeUtc: built.from,
            hastaUtc: built.to,
          },
          total,
          totalEsMinimo: body.hits?.total?.relation === 'gte',
          consultadoUtc: new Date(now()).toISOString(),
          ultimaIngestionUtc: latestIngestedAt,
          retrasoIngestionSegundos: Number.isFinite(latestIngestedMs)
            ? Math.max(0, Math.round((now() - latestIngestedMs) / 1_000))
            : null,
          origenes: buckets(aggs, 'sources'),
          registrosMuestreados: buckets(aggs, 'sampleFlags'),
          listaBlancaRevision: allowlistRevision ?? null,
          ...(built.onlyUnallowlisted ? {
            ipsFueraDeLista: outsideWhitelist,
            ipsFueraDeListaTruncadas: (ipAggregation?.sum_other_doc_count ?? 0) > 0,
            inventarioCompleto: (ipAggregation?.sum_other_doc_count ?? 0) === 0,
          } : {}),
          ...(built.moneyMovementOnly ? {
            actividadMonetariaPorIp: activityByIp,
            actividadPorIpTruncada: (ipAggregation?.sum_other_doc_count ?? 0) > 0,
          } : {}),
          muestreado: (aggs?.['sampleFlags']?.buckets ?? []).some((bucket) => bucket.key === true || bucket.key === 'true'),
          primeraVezLima: limaLabel(aggs?.['first']?.value_as_string ?? null),
          ultimaVezLima: limaLabel(aggs?.['last']?.value_as_string ?? null),
          porTipo: buckets(aggs, 'datasets'),
          porDia: (aggs?.['perDay']?.buckets ?? []).map((bucket) => ({
            dia: String(bucket.key_as_string ?? bucket.key).slice(0, 10),
            registros: bucket.doc_count,
          })),
          ips: built.onlyUnallowlisted ? outsideWhitelist : ipInventory,
          paises: buckets(aggs, 'countries'),
          redes: buckets(aggs, 'networks'),
          hosts: buckets(aggs, 'hosts'),
          rutas: buckets(aggs, 'paths'),
          metodos: buckets(aggs, 'methods'),
          estados: buckets(aggs, 'statuses'),
          eventosRecientes: events,
          nota:
            total === 0
              ? 'Sin registros para ese filtro y rango. Por el muestreo, eso no prueba que no hubo actividad; prueba ampliar el rango.'
              : 'Registros muestreados (≈1 de cada 11 peticiones en b89.io).',
        },
      };
    },
  };
}
