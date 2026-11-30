import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import {
  type IpActivityFacet,
  type IpActivityQuery,
  type IpActivityReport,
  SecurityEventProviderError,
  type ActivityQuery,
  type StreamActivity,
  type EventFilters,
  type EventPage,
  type EventQuery,
  type JsonObject,
  type JsonValue,
  type ProviderHealth,
  type ProviderRecord,
  type SecurityEventProvider,
  type SourceCapabilities,
  type SourceSignalsQuery,
  type SourceSignalsReport,
} from '../../application/security-event-provider.js';
import { buildSourceSignalsQuery, parseSourceSignals } from './wazuh-source-signals.js';

export interface WazuhSearchHit {
  readonly _id?: unknown;
  readonly _source?: unknown;
  readonly sort?: unknown;
}
export interface WazuhSearchResponse {
  readonly hits?: { readonly hits?: readonly WazuhSearchHit[]; readonly total?: unknown };
  readonly aggregations?: unknown;
}

/** Minimal B89 hint used to resolve an alert back to its complete Indexer document. */
export interface WazuhAlertHint {
  readonly managerName: string;
  readonly alertId: string;
  readonly occurredAt: string;
}

export type WazuhAlertHintLookup =
  | { readonly status: 'found'; readonly record: ProviderRecord }
  | { readonly status: 'missing' | 'ambiguous' };

/** Wazuh-specific extension to the provider port; generic providers do not have this lookup. */
export interface WazuhAlertHintLookupProvider {
  findByAlertHint(hint: WazuhAlertHint, signal?: AbortSignal): Promise<WazuhAlertHintLookup>;
}
export interface WazuhReadClient {
  health(signal?: AbortSignal): Promise<{ readonly status: string }>;
  search(
    body: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<WazuhSearchResponse>;
  close(): Promise<void>;
}

export interface WazuhConnectorTelemetryEvent {
  readonly connector: 'wazuh';
  readonly operation: 'health' | 'search_security_events' | 'lookup_alert_hint';
  readonly result: 'success' | 'failure';
  readonly errorClass?: string;
  readonly durationMs: number;
}

export interface WazuhConnectorTelemetry {
  record(event: WazuhConnectorTelemetryEvent): void;
}

export interface WazuhSecurityEventProviderOptions {
  readonly sourceId: string;
  readonly allowedDatasets: readonly string[];
  readonly maximumPageSize: number;
  readonly maximumResponseBytes: number;
  readonly retryLimit?: number;
  readonly maximumBackoffMs?: number;
  readonly cursorSecret: string;
  readonly cursorTtlMs?: number;
  readonly client: WazuhReadClient;
  readonly telemetry?: WazuhConnectorTelemetry;
  readonly now?: () => number;
  /**
   * Compila los filtros neutrales a cláusulas `bool.filter` del Indexer (Strategy inyectada
   * por el composition root, que conoce la tabla de normalización). Devuelve `undefined` si
   * algún filtro no se puede empujar al Indexer: la consulta se rechaza antes que responder
   * algo engañoso. Sin compilador, cualquier filtro se rechaza.
   */
  readonly compileFilters?: (filters: EventFilters) => readonly JsonObject[] | undefined;
  /**
   * Campo del documento que identifica el stream para `readActivity` (lo inyecta el composition
   * root, que conoce la fuente). Sin él, la actividad no está disponible.
   */
  readonly activityField?: string;
  /**
   * Grupos de regla (`rule.groups`) que identifican a un proveedor integrado por un collector
   * (p. ej. `snyk`, `bitdefender`). Cada grupo se mide como stream `provider.<grupo>` en la
   * misma consulta de `readActivity`.
   */
  readonly activityGroups?: readonly string[];
}

/** Prefijo de los streams por proveedor en `readActivity`. */
export const PROVIDER_STREAM_PREFIX = 'provider.';

interface CursorPayload {
  readonly v: 1;
  readonly sourceId: string;
  readonly dataset: string;
  readonly from: string;
  readonly to: string;
  readonly pageSize: number;
  readonly sort: readonly JsonValue[];
  readonly exp: number;
  /** Huella canónica de los filtros: un cursor no sirve para otra consulta. */
  readonly f?: string;
}

const MAX_CURSOR_LENGTH = 4096;
const MAX_RANGE_MS = 31 * 24 * 60 * 60 * 1000;
/** Streams como máximo en una medición de actividad (Office 365 publica cinco). */
const ACTIVITY_STREAMS = 10;
const DATASET = 'wazuh-alerts';
/** Window around the alert timestamp to tolerate ingestion/serialization clock precision. */
const ALERT_HINT_TIME_TOLERANCE_MS = 2 * 60_000;
const ALERT_HINT_MAX_ID_LENGTH = 128;
const ALERT_HINT_MAX_MANAGER_LENGTH = 256;
const RFC3339_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;

/**
 * Wazuh puede serializar el offset ISO 8601 como `-0500`, sin los dos puntos de RFC 3339.
 * Normalizamos solo esa variante conocida para el contrato de B89; el crudo permanece intacto.
 */
function normalizeWazuhTimestamp(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const timestamp = RFC3339_TIMESTAMP.test(value)
    ? value
    : value.replace(/^(.*)([+-]\d{2})(\d{2})$/u, '$1$2:$3');
  if (!RFC3339_TIMESTAMP.test(timestamp) || !Number.isFinite(Date.parse(timestamp)))
    return undefined;
  return timestamp;
}

function errorFrom(error: unknown, operation: 'health' | 'readPage'): SecurityEventProviderError {
  if (error instanceof SecurityEventProviderError) return error;
  const candidate = error as {
    statusCode?: number;
    name?: string;
    code?: string;
    meta?: { statusCode?: number };
  };
  const status = candidate?.statusCode ?? candidate?.meta?.statusCode;
  if (
    candidate?.name === 'AbortError' ||
    candidate?.code === 'REQUEST_TIMEOUT' ||
    candidate?.code === 'REQUEST_CANCELLED'
  )
    return new SecurityEventProviderError('PROVIDER_TIMEOUT', operation, false);
  if (status === 401)
    return new SecurityEventProviderError('PROVIDER_AUTHENTICATION_FAILED', operation, false);
  if (status === 403)
    return new SecurityEventProviderError('PROVIDER_AUTHORIZATION_DENIED', operation, false);
  if (status === 429)
    return new SecurityEventProviderError(
      'PROVIDER_RATE_LIMITED',
      operation,
      true,
      'PROVIDER_RATE_LIMITED',
      retryAfterMs(error),
    );
  if (status === 400)
    return new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', operation, false);
  if (
    candidate?.code === 'CERT_HAS_EXPIRED' ||
    candidate?.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
    candidate?.code === 'ERR_TLS_CERT_ALTNAME_INVALID'
  )
    return new SecurityEventProviderError('PROVIDER_TLS_VALIDATION_FAILED', operation, false);
  if (status === 500)
    return new SecurityEventProviderError('PROVIDER_UPSTREAM_SERVER_ERROR', operation, false);
  if (status === 502 || status === 503 || status === 504)
    return new SecurityEventProviderError('PROVIDER_UPSTREAM_UNAVAILABLE', operation, true);
  if (candidate?.code === 'MALFORMED_RESPONSE' || candidate?.code === 'RESPONSE_TOO_LARGE')
    return new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', operation, false);
  return new SecurityEventProviderError('PROVIDER_GATEWAY_UNAVAILABLE', operation, true);
}

function retryAfterMs(error: unknown): number | undefined {
  const candidate = error as {
    retryAfter?: string;
    meta?: { headers?: Record<string, string> };
  };
  const value = candidate.retryAfter ?? candidate.meta?.headers?.['retry-after'];
  if (!value) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds * 1_000, 60_000);
  const date = Date.parse(value);
  return Number.isFinite(date) ? Math.min(Math.max(0, date - Date.now()), 60_000) : undefined;
}

function transient(error: unknown): boolean {
  const candidate = error as { code?: string; statusCode?: number; meta?: { statusCode?: number } };
  const status = candidate.statusCode ?? candidate.meta?.statusCode;
  return (
    status === 429 ||
    status === 502 ||
    status === 503 ||
    status === 504 ||
    ['ECONNRESET', 'ECONNREFUSED', 'EAI_AGAIN', 'ETIMEDOUT'].includes(candidate.code ?? '')
  );
}

async function delay(milliseconds: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) throw new SecurityEventProviderError('PROVIDER_TIMEOUT', 'readPage', false);
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, milliseconds);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(new SecurityEventProviderError('PROVIDER_TIMEOUT', 'readPage', false));
      },
      { once: true },
    );
  });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Filtros en forma canónica (listas ordenadas y sin vacíos) y su huella. Dos consultas con los
 * mismos filtros en distinto orden comparten huella; cualquier otro filtro (u orden), no.
 */
function canonicalFilters(filters: EventFilters | undefined): EventFilters | undefined {
  if (!filters) return undefined;
  const severity = [...new Set(filters.severity ?? [])].sort();
  const category = [...new Set(filters.category ?? [])].sort();
  const entities = [
    ...new Map(
      (filters.entities ?? []).map((entity) => [`${entity.kind}:${entity.value}`, entity]),
    ).values(),
  ]
    .map((entity) => ({ kind: entity.kind, value: entity.value }))
    .sort((left, right) =>
      `${left.kind}:${left.value}`.localeCompare(`${right.kind}:${right.value}`),
    );
  const result: {
    severity?: string[];
    category?: string[];
    outcome?: string;
    entities?: { kind: 'user' | 'ip'; value: string }[];
  } = {};
  if (severity.length > 0) result.severity = severity;
  if (category.length > 0) result.category = category;
  if (filters.outcome) result.outcome = filters.outcome;
  if (entities.length > 0) result.entities = entities;
  return Object.keys(result).length > 0 ? result : undefined;
}

function filterFingerprint(filters: object | undefined): string | undefined {
  return filters
    ? createHash('sha256').update(JSON.stringify(filters), 'utf8').digest('base64url')
    : undefined;
}

function jsonObject(value: unknown): JsonObject | undefined {
  if (!isObject(value)) return undefined;
  try {
    const encoded = JSON.stringify(value);
    if (encoded === undefined || encoded.length > 1_000_000) return undefined;
    return JSON.parse(encoded) as JsonObject;
  } catch {
    return undefined;
  }
}

function totalHitsValue(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  if (!isObject(value)) return undefined;
  const count = value['value'];
  return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? count : undefined;
}

function alertIdFromSource(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value);
  return undefined;
}

function matchesAlertHint(raw: JsonObject, hint: WazuhAlertHint, occurredAtMs: number): boolean {
  const manager = raw['manager'];
  if (!isObject(manager) || manager['name'] !== hint.managerName) return false;
  if (alertIdFromSource(raw['id']) !== hint.alertId) return false;
  const timestamp = normalizeWazuhTimestamp(raw['timestamp']);
  if (!timestamp) return false;
  return Math.abs(Date.parse(timestamp) - occurredAtMs) <= ALERT_HINT_TIME_TOLERANCE_MS;
}

function parseCursor(
  value: string,
  secret: string,
  now: number,
): { payload: CursorPayload; encoded: string } {
  if (value.length > MAX_CURSOR_LENGTH)
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  const parts = value.split('.');
  if (parts.length !== 2)
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  const [encoded, signature] = parts as [string, string];
  const expected = createHmac('sha256', secret).update(encoded).digest();
  let provided: Buffer;
  try {
    provided = Buffer.from(signature, 'base64url');
  } catch {
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  }
  if (provided.length !== expected.length || !timingSafeEqual(provided, expected))
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  let payload: unknown;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  }
  if (
    !isObject(payload) ||
    payload['v'] !== 1 ||
    typeof payload['sourceId'] !== 'string' ||
    typeof payload['dataset'] !== 'string' ||
    typeof payload['from'] !== 'string' ||
    typeof payload['to'] !== 'string' ||
    typeof payload['exp'] !== 'number' ||
    typeof payload['pageSize'] !== 'number' ||
    !Array.isArray(payload['sort'])
  )
    throw new SecurityEventProviderError('PROVIDER_CURSOR_INVALID', 'readPage', false);
  if (payload['exp'] <= now)
    throw new SecurityEventProviderError('PROVIDER_CURSOR_EXPIRED', 'readPage', false);
  return { payload: payload as unknown as CursorPayload, encoded };
}

function makeCursor(payload: CursorPayload, secret: string): string {
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${encoded}.${createHmac('sha256', secret).update(encoded).digest('base64url')}`;
}

export class WazuhSecurityEventProvider implements SecurityEventProvider {
  readonly #now: () => number;
  public constructor(private readonly options: WazuhSecurityEventProviderOptions) {
    if (
      !options.sourceId ||
      options.cursorSecret.length < 32 ||
      options.maximumPageSize < 1 ||
      options.maximumResponseBytes < 1_024 ||
      options.allowedDatasets.length === 0
    )
      throw new SecurityEventProviderError('PROVIDER_CONFIGURATION_INVALID', 'health', false);
    this.#now = options.now ?? Date.now;
  }

  private async searchWithRetries(
    body: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<WazuhSearchResponse> {
    let response: WazuhSearchResponse | undefined;
    for (let attempt = 0; attempt <= (this.options.retryLimit ?? 0); attempt += 1) {
      try {
        response = await this.options.client.search(body, signal);
        break;
      } catch (error) {
        if (!transient(error) || attempt >= (this.options.retryLimit ?? 0)) throw error;
        const cap = Math.min(this.options.maximumBackoffMs ?? 5_000, 100 * 2 ** attempt);
        const wait = retryAfterMs(error) ?? Math.floor(Math.random() * cap);
        await delay(wait, signal);
      }
    }
    if (!response) throw new SecurityEventProviderError('PROVIDER_UNAVAILABLE', 'readPage', true);
    let encoded: string;
    try {
      encoded = JSON.stringify(response);
    } catch {
      throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
    }
    if (Buffer.byteLength(encoded) > this.options.maximumResponseBytes)
      throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
    return response;
  }

  public async capabilities(): Promise<SourceCapabilities> {
    return {
      providerType: 'wazuh',
      datasets: [...this.options.allowedDatasets],
      paginationModes: ['search_after'],
      supportsRawRecords: true,
      supportsReplay: false,
      supportsHealth: true,
      maxPageSize: this.options.maximumPageSize,
      ordering: { primaryField: 'timestamp', tieBreaker: 'id' },
    };
  }

  /**
   * Resolves a minimized alert hint to the complete source document. This method only reads;
   * it never promotes an event. The manager/id field paths are constrained constants, and the
   * returned source is checked again because Indexer mappings or fixtures may not match them.
   */
  public async findByAlertHint(
    hint: WazuhAlertHint,
    signal?: AbortSignal,
  ): Promise<WazuhAlertHintLookup> {
    const started = this.#now();
    if (signal?.aborted)
      throw new SecurityEventProviderError('PROVIDER_TIMEOUT', 'readPage', false);
    const managerName = hint.managerName;
    const alertId = hint.alertId;
    const normalizedOccurredAt = normalizeWazuhTimestamp(hint.occurredAt);
    if (
      !this.options.allowedDatasets.includes(DATASET) ||
      typeof managerName !== 'string' ||
      managerName.length < 1 ||
      managerName.length > ALERT_HINT_MAX_MANAGER_LENGTH ||
      managerName.trim() !== managerName ||
      /[\u0000-\u001f\u007f]/u.test(managerName) ||
      typeof alertId !== 'string' ||
      alertId.length < 1 ||
      alertId.length > ALERT_HINT_MAX_ID_LENGTH ||
      !/^[A-Za-z0-9._:-]+$/u.test(alertId) ||
      !normalizedOccurredAt
    ) {
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);
    }

    try {
      const occurredAtMs = Date.parse(normalizedOccurredAt);
      const query = {
        bool: {
          filter: [
            { term: { 'manager.name': managerName } },
            { term: { id: alertId } },
            {
              range: {
                timestamp: {
                  gte: new Date(occurredAtMs - ALERT_HINT_TIME_TOLERANCE_MS).toISOString(),
                  lte: new Date(occurredAtMs + ALERT_HINT_TIME_TOLERANCE_MS).toISOString(),
                },
              },
            },
          ],
        },
      };
      const response = await this.searchWithRetries(
        { size: 2, track_total_hits: 3, query },
        signal,
      );
      const hits = response.hits?.hits;
      if (!Array.isArray(hits) || hits.length > 2)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      const total = response.hits?.total;
      const totalCount = total === undefined ? undefined : totalHitsValue(total);
      if (total !== undefined && totalCount === undefined)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      if (isObject(total) && total['relation'] !== undefined) {
        if (total['relation'] !== 'eq' && total['relation'] !== 'gte')
          throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
        if (total['relation'] === 'gte') {
          this.options.telemetry?.record({
            connector: 'wazuh',
            operation: 'lookup_alert_hint',
            result: 'success',
            durationMs: Math.max(0, this.#now() - started),
          });
          return { status: 'ambiguous' };
        }
      }
      if (totalCount !== undefined && totalCount < hits.length)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      if (hits.length === 0) {
        if (totalCount !== undefined && totalCount > 0)
          throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
        this.options.telemetry?.record({
          connector: 'wazuh',
          operation: 'lookup_alert_hint',
          result: 'success',
          durationMs: Math.max(0, this.#now() - started),
        });
        return { status: 'missing' };
      }

      // A truncated candidate set or multiple hits is ambiguous. Do not pick one by recency.
      if (hits.length !== 1 || (totalCount !== undefined && totalCount !== 1)) {
        this.options.telemetry?.record({
          connector: 'wazuh',
          operation: 'lookup_alert_hint',
          result: 'success',
          durationMs: Math.max(0, this.#now() - started),
        });
        return { status: 'ambiguous' };
      }

      const hit = hits[0]!;
      const raw = jsonObject(hit._source);
      if (typeof hit._id !== 'string' || hit._id.length < 1 || !raw)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      if (
        !matchesAlertHint(
          raw,
          { managerName, alertId, occurredAt: normalizedOccurredAt },
          occurredAtMs,
        )
      ) {
        this.options.telemetry?.record({
          connector: 'wazuh',
          operation: 'lookup_alert_hint',
          result: 'success',
          durationMs: Math.max(0, this.#now() - started),
        });
        return { status: 'ambiguous' };
      }
      const occurredAt = normalizeWazuhTimestamp(raw['timestamp']);
      if (!occurredAt)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      const record: ProviderRecord = {
        sourceRecordId: hit._id,
        dataset: DATASET,
        occurredAt,
        collectedAt: new Date(this.#now()).toISOString(),
        raw,
        metadata: {},
      };
      this.options.telemetry?.record({
        connector: 'wazuh',
        operation: 'lookup_alert_hint',
        result: 'success',
        durationMs: Math.max(0, this.#now() - started),
      });
      return { status: 'found', record };
    } catch (error) {
      const mapped =
        error instanceof SecurityEventProviderError ? error : errorFrom(error, 'readPage');
      this.options.telemetry?.record({
        connector: 'wazuh',
        operation: 'lookup_alert_hint',
        result: 'failure',
        errorClass: mapped.code,
        durationMs: Math.max(0, this.#now() - started),
      });
      throw mapped;
    }
  }

  public async health(): Promise<ProviderHealth> {
    const checkedAt = new Date(this.#now()).toISOString();
    const check = async (name: string, action: () => Promise<void>) => {
      const started = this.#now();
      try {
        await action();
        return {
          name,
          status: 'healthy' as const,
          code: `${name.toUpperCase()}_HEALTHY`,
          latencyMs: Math.max(0, this.#now() - started),
          message: 'Componente accesible',
        };
      } catch (error) {
        const mapped = errorFrom(error, 'health');
        return {
          name,
          status: 'unhealthy' as const,
          code: mapped.code,
          latencyMs: Math.max(0, this.#now() - started),
          message: 'No fue posible comprobar el componente',
        };
      }
    };
    const started = this.#now();
    const gateway = await check('c28-wazuh-gateway', async () => {
      const health = await this.options.client.health();
      if (
        typeof health.status !== 'string' ||
        !['green', 'yellow'].includes(health.status.toLowerCase())
      )
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'health', false);
    });
    this.options.telemetry?.record({
      connector: 'wazuh',
      operation: 'health',
      result: gateway.status === 'healthy' ? 'success' : 'failure',
      ...(gateway.status === 'healthy' ? {} : { errorClass: gateway.code }),
      durationMs: Math.max(0, this.#now() - started),
    });
    const components = [gateway];
    return {
      status: components.every((component) => component.status === 'healthy')
        ? 'healthy'
        : 'unhealthy',
      checkedAt,
      components,
    };
  }

  public async readPage(query: EventQuery): Promise<EventPage> {
    const readAt = new Date(this.#now()).toISOString();
    if (query.signal?.aborted)
      throw new SecurityEventProviderError('PROVIDER_TIMEOUT', 'readPage', false);
    if (query.cursor && query.sourceId !== this.options.sourceId) {
      const { payload } = parseCursor(query.cursor, this.options.cursorSecret, this.#now());
      if (payload.sourceId !== query.sourceId)
        throw new SecurityEventProviderError('PROVIDER_CURSOR_INCOMPATIBLE', 'readPage', false);
    }
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (
      !query.sourceId ||
      query.sourceId !== this.options.sourceId ||
      !this.options.allowedDatasets.includes(query.dataset) ||
      query.dataset !== DATASET ||
      !Number.isFinite(from) ||
      !Number.isFinite(to) ||
      !RFC3339_TIMESTAMP.test(query.from) ||
      !RFC3339_TIMESTAMP.test(query.to) ||
      from > to ||
      to - from > MAX_RANGE_MS ||
      !Number.isInteger(query.pageSize) ||
      query.pageSize < 1 ||
      query.pageSize > this.options.maximumPageSize
    )
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);
    // Filtros: se compilan antes de tocar la red. Uno que no se puede empujar al Indexer
    // rechaza la consulta: un resultado sin ese filtro aparentaría ser el filtrado.
    const filters = canonicalFilters(query.filters);
    const order = query.order ?? 'asc';
    // El orden entra en la huella: un cursor de una lectura descendente no continúa una
    // ascendente. Sin filtros y en orden ascendente no hay huella (compatibilidad).
    const fingerprint = filterFingerprint(order === 'desc' ? { ...filters, order } : filters);
    const compiled = filters ? this.options.compileFilters?.(filters) : [];
    if (!compiled)
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);
    const timeRange = { range: { timestamp: { gte: query.from, lte: query.to } } };
    let searchAfter: readonly JsonValue[] | undefined;
    if (query.cursor) {
      const { payload } = parseCursor(query.cursor, this.options.cursorSecret, this.#now());
      if (
        payload.sourceId !== query.sourceId ||
        payload.dataset !== query.dataset ||
        payload.from !== query.from ||
        payload.to !== query.to ||
        payload.pageSize !== query.pageSize ||
        payload.f !== fingerprint
      )
        throw new SecurityEventProviderError('PROVIDER_CURSOR_INCOMPATIBLE', 'readPage', false);
      searchAfter = payload.sort;
    }
    try {
      const response = await this.searchWithRetries(
        {
          size: query.pageSize + 1,
          query: compiled.length === 0 ? timeRange : { bool: { filter: [timeRange, ...compiled] } },
          sort: [{ timestamp: { order } }, { id: { order } }],
          ...(searchAfter ? { search_after: searchAfter } : {}),
        },
        query.signal,
      );
      const hits = response.hits?.hits;
      if (!Array.isArray(hits) || hits.length > query.pageSize + 1)
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      const hasMore = hits.length > query.pageSize;
      const selected = hits.slice(0, query.pageSize);
      const items: ProviderRecord[] = [];
      for (const hit of selected) {
        const raw = jsonObject(hit._source);
        const sort = hit.sort;
        if (
          !raw ||
          typeof hit._id !== 'string' ||
          !Array.isArray(sort) ||
          sort.length !== 2 ||
          // OpenSearch devuelve el orden de un campo fecha como epoch en milisegundos
          // (número); se acepta también texto por compatibilidad con gateways que lo
          // serializan. El valor viaja intacto al cursor para `search_after`.
          (typeof sort[0] !== 'string' && !Number.isFinite(sort[0])) ||
          typeof sort[1] !== 'string'
        )
          throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
        const timestamp = normalizeWazuhTimestamp(raw['timestamp']);
        if (!timestamp)
          throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
        items.push({
          sourceRecordId: hit._id,
          dataset: query.dataset,
          occurredAt: timestamp,
          collectedAt: readAt,
          raw,
          metadata: {},
        });
      }
      const lastSort = selected.at(-1)?.sort;
      const nextCursor =
        hasMore && Array.isArray(lastSort)
          ? makeCursor(
              {
                v: 1,
                sourceId: query.sourceId,
                dataset: query.dataset,
                from: query.from,
                to: query.to,
                pageSize: query.pageSize,
                sort: lastSort as readonly JsonValue[],
                exp: this.#now() + (this.options.cursorTtlMs ?? 300_000),
                ...(fingerprint ? { f: fingerprint } : {}),
              },
              this.options.cursorSecret,
            )
          : undefined;
      const result = { items, hasMore, readAt, ...(nextCursor ? { nextCursor } : {}) };
      this.options.telemetry?.record({
        connector: 'wazuh',
        operation: 'search_security_events',
        result: 'success',
        durationMs: Math.max(0, this.#now() - Date.parse(readAt)),
      });
      return result;
    } catch (error) {
      const mapped =
        error instanceof SecurityEventProviderError ? error : errorFrom(error, 'readPage');
      this.options.telemetry?.record({
        connector: 'wazuh',
        operation: 'search_security_events',
        result: 'failure',
        errorClass: mapped.code,
        durationMs: Math.max(0, this.#now() - Date.parse(readAt)),
      });
      throw mapped;
    }
  }

  /**
   * Actividad por stream en `[from, to]`: una agregación `terms` de tamaño fijo con el máximo de
   * `timestamp`, sin documentos (`size: 0`). Acotada por construcción: a lo sumo
   * `ACTIVITY_STREAMS` buckets y la misma ventana máxima que `readPage`.
   */
  public async readActivity(query: ActivityQuery): Promise<readonly StreamActivity[]> {
    const field = this.options.activityField;
    const groups = (this.options.activityGroups ?? []).slice(0, ACTIVITY_STREAMS);
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (
      !field ||
      query.sourceId !== this.options.sourceId ||
      !this.options.allowedDatasets.includes(query.dataset) ||
      !Number.isFinite(from) ||
      !Number.isFinite(to) ||
      from > to ||
      to - from > MAX_RANGE_MS
    )
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);
    let response: WazuhSearchResponse;
    try {
      response = await this.options.client.search(
        {
          size: 0,
          query: { range: { timestamp: { gte: query.from, lte: query.to } } },
          aggs: {
            streams: {
              terms: { field, size: ACTIVITY_STREAMS },
              aggs: { last: { max: { field: 'timestamp' } } },
            },
            ...(groups.length > 0
              ? {
                  providers: {
                    terms: { field: 'rule.groups', include: [...groups], size: groups.length },
                    aggs: { last: { max: { field: 'timestamp' } } },
                  },
                }
              : {}),
          },
        },
        query.signal,
      );
    } catch (error) {
      throw error instanceof SecurityEventProviderError ? error : errorFrom(error, 'readPage');
    }
    const aggregations = response.aggregations as
      { streams?: { buckets?: unknown }; providers?: { buckets?: unknown } } | undefined;
    const buckets = aggregations?.streams?.buckets;
    if (!Array.isArray(buckets) || buckets.length > ACTIVITY_STREAMS)
      throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
    const providerBuckets = groups.length > 0 ? aggregations?.providers?.buckets : [];
    if (!Array.isArray(providerBuckets) || providerBuckets.length > groups.length)
      throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
    return [
      ...buckets.map((bucket: unknown) => streamActivityOf(bucket, '')),
      ...providerBuckets.map((bucket: unknown) => streamActivityOf(bucket, PROVIDER_STREAM_PREFIX)),
    ];
  }

  /**
   * Señales de salud por fuente (ver `wazuh-source-signals.ts`): una búsqueda `size: 0` con
   * agregaciones de tamaño fijo y la misma ventana máxima que `readPage`.
   */
  /**
   * Busca una IP en los campos de IP conocidos y agrega en OpenSearch. Devuelve conteos y los
   * principales valores, nunca documentos crudos.
   */
  public async readIpActivity(query: IpActivityQuery): Promise<IpActivityReport> {
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (
      query.sourceId !== this.options.sourceId ||
      !this.options.allowedDatasets.includes(query.dataset) ||
      query.ip.length > 45 ||
      isIP(query.ip) === 0 ||
      !Number.isFinite(from) ||
      !Number.isFinite(to) ||
      from > to ||
      to - from > MAX_RANGE_MS
    )
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);

    // wazuh-alerts-* maps data.* strings as keyword (no .keyword sub-field).
    const ipFields = [
      'data.srcip',
      'data.dstip',
      'data.cloudflare.firewall.client_ip',
      'data.cloudflare.http.client_ip',
    ] as const;
    const body = {
      size: 0,
      track_total_hits: true,
      query: {
        bool: {
          filter: [{ range: { timestamp: { gte: query.from, lte: query.to } } }],
          should: ipFields.map((field) => ({ term: { [field]: query.ip } })),
          minimum_should_match: 1,
        },
      },
      aggs: {
        first_seen: { min: { field: 'timestamp' } },
        last_seen: { max: { field: 'timestamp' } },
        rules: { terms: { field: 'rule.id', size: 20 } },
        categories: { terms: { field: 'rule.groups', size: 20 } },
        hosts: { terms: { field: 'data.cloudflare.firewall.host', size: 20 } },
        actions: { terms: { field: 'data.cloudflare.firewall.action', size: 20 } },
        countries: { terms: { field: 'data.cloudflare.firewall.country', size: 20 } },
        paths: { terms: { field: 'data.cloudflare.firewall.path', size: 20 } },
      },
    };
    let response: WazuhSearchResponse;
    try {
      response = await this.searchWithRetries(body, query.signal);
    } catch (error) {
      throw error instanceof SecurityEventProviderError ? error : errorFrom(error, 'readPage');
    }
    const total = response.hits?.total;
    const totalValue =
      typeof total === 'number'
        ? total
        : typeof total === 'object' &&
            total !== null &&
            typeof (total as { value?: unknown }).value === 'number'
          ? (total as { value: number }).value
          : undefined;
    if (totalValue === undefined || !Number.isSafeInteger(totalValue) || totalValue < 0)
      throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
    const aggs = response.aggregations as Record<string, unknown> | undefined;
    return {
      from: query.from,
      to: query.to,
      total: totalValue,
      totalIsExact: true,
      firstSeenAt: aggregationTime(aggs?.['first_seen']),
      lastSeenAt: aggregationTime(aggs?.['last_seen']),
      byRule: aggregationBuckets(aggs?.['rules']),
      byCategory: aggregationBuckets(aggs?.['categories']),
      byHost: aggregationBuckets(aggs?.['hosts']),
      byAction: aggregationBuckets(aggs?.['actions']),
      byCountry: aggregationBuckets(aggs?.['countries']),
      byPath: aggregationBuckets(aggs?.['paths']),
    };
  }

  public async readSourceSignals(query: SourceSignalsQuery): Promise<SourceSignalsReport> {
    if (
      query.sourceId !== this.options.sourceId ||
      !this.options.allowedDatasets.includes(query.dataset)
    )
      throw new SecurityEventProviderError('PROVIDER_QUERY_REJECTED', 'readPage', false);
    const body = buildSourceSignalsQuery(query, MAX_RANGE_MS);
    let response: WazuhSearchResponse;
    try {
      response = await this.searchWithRetries(body, query.signal);
    } catch (error) {
      throw error instanceof SecurityEventProviderError ? error : errorFrom(error, 'readPage');
    }
    return parseSourceSignals(query, response, new Date(this.#now()).toISOString());
  }

  public async close(): Promise<void> {
    await this.options.client.close();
  }
}

function streamActivityOf(bucket: unknown, prefix: string): StreamActivity {
  const item = bucket as {
    key?: unknown;
    doc_count?: unknown;
    last?: { value?: unknown; value_as_string?: unknown };
  };
  if (typeof item.key !== 'string' || item.key.length > 128 || !Number.isInteger(item.doc_count))
    throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
  const last =
    typeof item.last?.value === 'number' && Number.isFinite(item.last.value)
      ? new Date(item.last.value).toISOString()
      : null;
  return { stream: `${prefix}${item.key}`, count: item.doc_count as number, lastEventAt: last };
}

function aggregationTime(value: unknown): string | null {
  const number = (value as { value?: unknown } | undefined)?.value;
  return typeof number === 'number' && Number.isFinite(number)
    ? new Date(number).toISOString()
    : null;
}

function aggregationBuckets(value: unknown): IpActivityFacet {
  const agg = value as { buckets?: unknown; sum_other_doc_count?: unknown } | undefined;
  const buckets = agg?.buckets;
  const omittedCount = agg?.sum_other_doc_count;
  if (
    !Array.isArray(buckets) ||
    buckets.length > 20 ||
    (omittedCount !== undefined &&
      (!Number.isSafeInteger(omittedCount) || (omittedCount as number) < 0))
  )
    throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
  return {
    omittedCount: typeof omittedCount === 'number' ? omittedCount : 0,
    buckets: buckets.map((item: unknown) => {
      const bucket = item as { key?: unknown; doc_count?: unknown };
      if (
        (typeof bucket.key !== 'string' && typeof bucket.key !== 'number') ||
        !Number.isSafeInteger(bucket.doc_count) ||
        (bucket.doc_count as number) < 0
      )
        throw new SecurityEventProviderError('PROVIDER_RESPONSE_INVALID', 'readPage', false);
      return { key: String(bucket.key).slice(0, 256), count: bucket.doc_count as number };
    }),
  };
}
