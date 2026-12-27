/**
 * Reputación de indicadores (hash de archivo, dominio, URL) contra VirusTotal v3, solo lectura.
 *
 * Complementa `abuseipdb.ts` (IPs). Lo usan el Analista IA y los agentes SOC por la herramienta
 * MCP `ioc_reputation`: la clave `B89_VIRUSTOTAL_API_KEY` nunca sale del servidor.
 *
 * - Solo CONSULTA (`GET /files/{hash}`, `/domains/{d}`, `/urls/{id}`): nunca sube archivos ni
 *   envía URLs a analizar, de modo que ningún dato interno queda publicado en VirusTotal.
 * - Dominios y URLs internos (nombres de una etiqueta, `.local`, `.internal`, `.lan`, `.corp`,
 *   `.home.arpa`, `localhost`, IPs privadas) jamás salen.
 * - Plan gratuito: 4 consultas por minuto y 500 por día, aplicados aquí antes de llamar; caché de
 *   24 h para hashes (inmutables) y 6 h para dominios y URLs; el «no encontrado» también se guarda.
 * - Un 429 abre un enfriamiento hasta `Retry-After` (o 15 min).
 */

import { publicIp } from './abuseipdb.js';

export type IocKind = 'file' | 'domain' | 'url';

export interface IocReputationReport {
  readonly kind: IocKind;
  readonly indicator: string;
  readonly provider: 'virustotal';
  readonly found: boolean;
  readonly malicious: number;
  readonly suspicious: number;
  readonly harmless: number;
  readonly undetected: number;
  /** 0–100: 20 por motor malicioso y 10 por sospechoso, como en `virusTotalReport`. */
  readonly score: number;
  readonly reputation: number | null;
  readonly lastAnalysisAt: string | null;
  readonly names: readonly string[];
  readonly tags: readonly string[];
  readonly checkedAt: string;
}

export type IocReputationErrorCode =
  | 'IOC_INVALID'
  | 'IOC_INTERNAL'
  | 'VIRUSTOTAL_UNAUTHORIZED'
  | 'VIRUSTOTAL_RATE_LIMITED'
  | 'VIRUSTOTAL_UNAVAILABLE'
  | 'VIRUSTOTAL_INVALID_RESPONSE';

export class IocReputationError extends Error {
  public constructor(public readonly code: IocReputationErrorCode) {
    super(code);
    this.name = 'IocReputationError';
  }
}

export interface IocReputationLookup {
  check(kind: IocKind, indicator: string, signal?: AbortSignal): Promise<IocReputationReport>;
}

const ENDPOINT = 'https://www.virustotal.com/api/v3';
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/u;
const DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/u;
const INTERNAL_SUFFIXES = [
  '.local',
  '.internal',
  '.lan',
  '.corp',
  '.home.arpa',
  '.localhost',
  '.localdomain',
  '.intranet',
];

function internalHost(host: string): boolean {
  if (host === 'localhost' || !host.includes('.')) return true;
  return INTERNAL_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

/** Indicador normalizado y apto para consultar fuera, o el error estable que lo impide. */
export function normalizeIndicator(kind: IocKind, raw: string): string {
  const value = raw.trim();
  if (value.length === 0 || value.length > 2048) throw new IocReputationError('IOC_INVALID');
  if (kind === 'file') {
    const hash = value.toLowerCase();
    if (!HASH.test(hash)) throw new IocReputationError('IOC_INVALID');
    return hash;
  }
  if (kind === 'domain') {
    const domain = value.toLowerCase().replace(/\.$/u, '');
    if (!DOMAIN.test(domain)) throw new IocReputationError('IOC_INVALID');
    if (internalHost(domain)) throw new IocReputationError('IOC_INTERNAL');
    return domain;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new IocReputationError('IOC_INVALID');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new IocReputationError('IOC_INVALID');
  if (url.username || url.password) throw new IocReputationError('IOC_INVALID');
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  const isIpHost = /^[0-9.]+$/u.test(host) || host.includes(':');
  if (isIpHost ? publicIp(host) === null : internalHost(host))
    throw new IocReputationError('IOC_INTERNAL');
  return url.toString();
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0;
}

function cleanList(value: unknown, max: number): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item): item is string => typeof item === 'string')
    .map((item) =>
      [...item]
        .filter((char) => char.charCodeAt(0) >= 0x20 && char.charCodeAt(0) !== 0x7f)
        .join('')
        .trim()
        .slice(0, 120),
    )
    .filter(Boolean)
    .slice(0, max);
}

export function virusTotalIocReport(
  kind: IocKind,
  indicator: string,
  body: unknown,
  at: Date,
): IocReputationReport {
  const attributes = record(record(record(body)['data'])['attributes']);
  const stats = record(attributes['last_analysis_stats']);
  if (Object.keys(stats).length === 0) throw new IocReputationError('VIRUSTOTAL_INVALID_RESPONSE');
  const malicious = count(stats['malicious']);
  const suspicious = count(stats['suspicious']);
  const last = attributes['last_analysis_date'];
  const reputation = attributes['reputation'];
  const names =
    kind === 'file'
      ? cleanList(attributes['names'], 5)
      : kind === 'url'
        ? cleanList([attributes['title']], 1)
        : [];
  return {
    kind,
    indicator,
    provider: 'virustotal',
    found: true,
    malicious,
    suspicious,
    harmless: count(stats['harmless']),
    undetected: count(stats['undetected']),
    score: Math.min(100, malicious * 20 + suspicious * 10),
    reputation:
      typeof reputation === 'number' && Number.isFinite(reputation) ? Math.round(reputation) : null,
    lastAnalysisAt:
      typeof last === 'number' && Number.isFinite(last)
        ? new Date(last * 1000).toISOString()
        : null,
    names,
    tags: cleanList(attributes['tags'], 10),
    checkedAt: at.toISOString(),
  };
}

const notFound = (kind: IocKind, indicator: string, at: Date): IocReputationReport => ({
  kind,
  indicator,
  provider: 'virustotal',
  found: false,
  malicious: 0,
  suspicious: 0,
  harmless: 0,
  undetected: 0,
  score: 0,
  reputation: null,
  lastAnalysisAt: null,
  names: [],
  tags: [],
  checkedAt: at.toISOString(),
});

export interface VirusTotalIocOptions {
  readonly apiKey: string;
  readonly fetch?: typeof fetch;
  readonly now?: () => Date;
  readonly timeoutMs?: number;
  readonly perMinute?: number;
  readonly perDay?: number;
  readonly maxCacheEntries?: number;
}

export const VIRUSTOTAL_IOC_LIMITS = Object.freeze({
  perMinute: 4,
  perDay: 500,
  fileTtlMs: 24 * 3_600_000,
  otherTtlMs: 6 * 3_600_000,
});

export function createVirusTotalIocClient(options: VirusTotalIocOptions): IocReputationLookup {
  const doFetch = options.fetch ?? fetch;
  const now = options.now ?? (() => new Date());
  const timeoutMs = options.timeoutMs ?? 6_000;
  const perMinute = options.perMinute ?? VIRUSTOTAL_IOC_LIMITS.perMinute;
  const perDay = options.perDay ?? VIRUSTOTAL_IOC_LIMITS.perDay;
  const maxEntries = options.maxCacheEntries ?? 5_000;
  const cache = new Map<string, { at: number; report: IocReputationReport }>();
  const inFlight = new Map<string, Promise<IocReputationReport>>();
  const calls: number[] = [];
  let coolDownUntil = 0;

  const path = (kind: IocKind, indicator: string): string => {
    if (kind === 'file') return `/files/${indicator}`;
    if (kind === 'domain') return `/domains/${encodeURIComponent(indicator)}`;
    return `/urls/${Buffer.from(indicator, 'utf8').toString('base64url')}`;
  };

  const fetchReport = async (
    kind: IocKind,
    indicator: string,
    signal?: AbortSignal,
  ): Promise<IocReputationReport> => {
    const timeout = AbortSignal.timeout(timeoutMs);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response: Response;
    try {
      response = await doFetch(`${ENDPOINT}${path(kind, indicator)}`, {
        method: 'GET',
        headers: { 'x-apikey': options.apiKey, Accept: 'application/json' },
        signal: combined,
        redirect: 'error',
      });
    } catch {
      throw new IocReputationError('VIRUSTOTAL_UNAVAILABLE');
    }
    if (response.status === 404) return notFound(kind, indicator, now());
    if (response.status === 401 || response.status === 403) {
      throw new IocReputationError('VIRUSTOTAL_UNAUTHORIZED');
    }
    if (response.status === 429) {
      const retry = Number(response.headers.get('retry-after'));
      coolDownUntil =
        now().getTime() +
        (Number.isFinite(retry) && retry > 0 ? Math.min(retry, 86_400) * 1_000 : 900_000);
      throw new IocReputationError('VIRUSTOTAL_RATE_LIMITED');
    }
    if (response.status !== 200) throw new IocReputationError('VIRUSTOTAL_UNAVAILABLE');
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new IocReputationError('VIRUSTOTAL_INVALID_RESPONSE');
    }
    return virusTotalIocReport(kind, indicator, body, now());
  };

  return {
    async check(kind, raw, signal) {
      const indicator = normalizeIndicator(kind, raw);
      const key = `${kind}:${indicator}`;
      const at = now().getTime();
      const ttl =
        kind === 'file' ? VIRUSTOTAL_IOC_LIMITS.fileTtlMs : VIRUSTOTAL_IOC_LIMITS.otherTtlMs;
      const hit = cache.get(key);
      if (hit && at - hit.at < ttl) return hit.report;
      let pending = inFlight.get(key);
      if (!pending) {
        if (at < coolDownUntil) throw new IocReputationError('VIRUSTOTAL_RATE_LIMITED');
        while (calls.length > 0 && at - calls[0]! >= 86_400_000) calls.shift();
        const lastMinute = calls.filter((stamp) => at - stamp < 60_000).length;
        if (lastMinute >= perMinute || calls.length >= perDay) {
          throw new IocReputationError('VIRUSTOTAL_RATE_LIMITED');
        }
        calls.push(at);
        pending = fetchReport(kind, indicator, signal).finally(() => inFlight.delete(key));
        inFlight.set(key, pending);
      }
      const report = await pending;
      cache.delete(key);
      cache.set(key, { at: now().getTime(), report });
      while (cache.size > maxEntries) {
        const oldest = cache.keys().next().value;
        if (oldest === undefined) break;
        cache.delete(oldest);
      }
      return report;
    },
  };
}

/** Cliente desde `B89_VIRUSTOTAL_API_KEY`; `undefined` sin clave (la herramienta no se ofrece). */
export function virusTotalIocFromEnvironment(
  environment: Readonly<Record<string, string | undefined>>,
): IocReputationLookup | undefined {
  const apiKey = environment['B89_VIRUSTOTAL_API_KEY']?.trim();
  return apiKey ? createVirusTotalIocClient({ apiKey }) : undefined;
}
