/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { randomBytes } from 'crypto';
import { Readable } from 'stream';
import { schema } from '@osd/config-schema';
import { first } from 'rxjs/operators';
import type {
  CoreSetup,
  CoreStart,
  Logger,
  Plugin,
  PluginInitializerContext,
} from '../../../src/core/server';
import type { ConfigSchema } from './config';
import { LEGACY_LOGIN_PATHS, LOGIN_PATH, LOGOUT_PATH } from '../common';
import { OVERVIEW_ROUTE } from '../common/integrations';
import { buildOverview, SearchClient } from './overview';
import { findEvent, findRelated, findSource } from './investigation';
import { exportFilename, exportTrafficCsv, searchTraffic } from './cloudflare_traffic';
import { AnalysisClient, analyzeTraffic } from './cloudflare_analysis';
import { ANALYSIS_ROUTE, normalizeAnalysisQuery } from '../common/cloudflare_analysis';
import {
  CURSOR_MAX_LENGTH,
  MAX_PAGE_SIZE,
  MAX_ZONES,
  normalizeTrafficFilters,
  RawTrafficQuery,
  TEXT_MAX,
  TRAFFIC_ROUTES,
  TRAFFIC_INDEX,
  UA_MAX,
} from '../common/cloudflare_traffic';
import { readabilityOf } from './overview';
import {
  DLP_FINDINGS_ROUTE,
  dlpFindingsQuery,
  dlpWindow,
  normalizeDlpScope,
  parseDlpFindings,
} from '../common/dlp_findings';
import { readDlpFindings } from './dlp_findings';
import { DLP_INVESTIGATE_ROUTE, normalizeDlpInvestigateFilters } from '../common/dlp_investigate';
import { readDlpInvestigation } from './dlp_investigate';
import { DLP_SECRETS_ROUTE, normalizeDlpSecretsFilters } from '../common/dlp_secrets';
import { readDlpSecretInventory } from './dlp_secrets';
import {
  NIGHT_ACTIVITY_ROUTE,
  emptyNightActivity,
  nightActivityQuery,
  nightLogpushQuery,
  parseNightLogpush,
  NightLogpush,
  parseNightActivity,
} from '../common/night_containment';
import {
  ATLASSIAN_ACTIVITY_ROUTE,
  atlassianActivityQuery,
  emptyAtlassianActivity,
  parseAtlassianActivity,
} from '../common/atlassian';
import {
  INVESTIGATION_ROUTES,
  MAX_QUERY_ENTITIES,
  parseEntityKey,
  RELATED_WINDOWS,
  RelatedWindow,
} from '../common/investigation';
import {
  loginContentSecurityPolicy,
  logoutContentSecurityPolicy,
  rawNextUrl,
  readSignInNotice,
  renderLoginPage,
  renderLogoutPage,
} from './login_page';

const NO_STORE_HEADERS = {
  'cache-control': 'no-store',
  // same-origin: con no-referrer Chrome envía Origin: null en el POST del login y la API lo rechaza.
  'referrer-policy': 'same-origin',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
};

interface SourceQuery {
  id?: string;
  ruleId?: string;
  at?: string;
  description?: string;
}

interface RelatedQuery {
  e: string | string[];
  at: string;
  window: string;
  exclude?: string;
  cursor?: string;
}

const idValidator = (value: string) =>
  /^[A-Za-z0-9_-]{1,128}$/u.test(value) ? undefined : 'identificador no válido';
const digitsValidator = (value: string) =>
  /^\d{1,10}$/u.test(value) ? undefined : 'regla no válida';

interface TrafficResponseFactory {
  customError(options: { statusCode: number; body: { message: string } }): unknown;
}

export class B89OpsServerPlugin implements Plugin<void, void> {
  private readonly logger: Logger;

  constructor(private readonly initializerContext: PluginInitializerContext) {
    this.logger = initializerContext.logger.get();
  }

  public async setup(core: CoreSetup) {
    const config = await this.initializerContext.config
      .create<ConfigSchema>()
      .pipe(first())
      .toPromise();
    if (!config.enabled) return;

    const basePath = core.http.basePath.serverBasePath;
    const router = core.http.createRouter();

    // «Resumen del SOC» e «Integraciones»: agregaciones del Indexer con la identidad de quien
    // mira (proxy auth). Nunca con la identidad interna del dashboard.
    router.get({ path: OVERVIEW_ROUTE, validate: false }, async (context, _request, response) => {
      const client = (
        context as { core: { opensearch: { client: { asCurrentUser: SearchClient } } } }
      ).core.opensearch.client.asCurrentUser;
      const body = await buildOverview(client, config.integrations);
      return response.ok({
        body,
        headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
      });
    });

    // Investigación de alertas: evento de origen, eventos relacionados por entidad y documento
    // completo. Siempre con la identidad de quien mira (asCurrentUser), como el resumen.
    const currentUser = (context: unknown): SearchClient =>
      (context as { core: { opensearch: { client: { asCurrentUser: SearchClient } } } }).core
        .opensearch.client.asCurrentUser;
    const json = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
    const docId = schema.string({ maxLength: 128, validate: idValidator });
    router.get(
      {
        path: INVESTIGATION_ROUTES.source,
        validate: {
          query: schema.object({
            id: schema.maybe(docId),
            ruleId: schema.maybe(schema.string({ maxLength: 10, validate: digitsValidator })),
            at: schema.maybe(schema.string({ maxLength: 40 })),
            description: schema.maybe(schema.string({ maxLength: 400 })),
          }),
        },
      },
      async (context, request, response) =>
        response.ok({
          body: await findSource(currentUser(context), request.query as SourceQuery),
          headers: json,
        }),
    );
    router.get(
      {
        path: INVESTIGATION_ROUTES.event,
        validate: { query: schema.object({ id: docId }) },
      },
      async (context, request, response) =>
        response.ok({
          body: await findEvent(currentUser(context), (request.query as { id: string }).id),
          headers: json,
        }),
    );
    router.get(
      {
        path: INVESTIGATION_ROUTES.related,
        validate: {
          query: schema.object({
            e: schema.oneOf([
              schema.string({ maxLength: 300 }),
              schema.arrayOf(schema.string({ maxLength: 300 }), { maxSize: MAX_QUERY_ENTITIES }),
            ]),
            at: schema.string({ maxLength: 40 }),
            window: schema.string({ defaultValue: '24h', maxLength: 4 }),
            exclude: schema.maybe(docId),
            cursor: schema.maybe(schema.string({ maxLength: 2048 })),
          }),
        },
      },
      async (context, request, response) => {
        const query = request.query as RelatedQuery;
        const keys = Array.isArray(query.e) ? query.e : [query.e];
        const entities = keys
          .map(parseEntityKey)
          .filter((entity): entity is NonNullable<typeof entity> => entity !== null);
        const at = Date.parse(query.at);
        const window = (RELATED_WINDOWS as readonly string[]).includes(query.window)
          ? (query.window as RelatedWindow)
          : '24h';
        if (!Number.isFinite(at) || entities.length === 0) {
          return response.badRequest({ body: 'Entidad u hora no válidas.' });
        }
        try {
          return response.ok({
            body: await findRelated(currentUser(context), {
              entities,
              at,
              window,
              excludeId: query.exclude,
              cursor: query.cursor,
            }),
            headers: json,
          });
        } catch {
          return response.badRequest({
            body: 'Cursor de investigacion no valido para estos filtros.',
          });
        }
      },
    );

    // «Tráfico de Cloudflare»: todo b89-cloudflare-traffic-* (HTTP, DNS, firewall, auditoría)
    // con la identidad de quien mira. Solo filtros validados; nunca DSL del navegador.
    const shortText = schema.string({ maxLength: TEXT_MAX });
    const repeated = (maxSize: number) =>
      schema.maybe(
        schema.oneOf([
          schema.string({ maxLength: 300 }),
          schema.arrayOf(schema.string({ maxLength: 253 }), { maxSize }),
        ]),
      );
    const trafficQuery = {
      from: schema.string({ maxLength: 40 }),
      to: schema.string({ maxLength: 40 }),
      dataset: repeated(4),
      zone: repeated(MAX_ZONES),
      ip: schema.maybe(schema.string({ maxLength: 64 })),
      host: schema.maybe(schema.string({ maxLength: 253 })),
      path: schema.maybe(shortText),
      method: schema.maybe(schema.string({ maxLength: 16 })),
      status: schema.maybe(schema.string({ maxLength: 3 })),
      country: schema.maybe(schema.string({ maxLength: 2 })),
      asn: schema.maybe(schema.string({ maxLength: 12 })),
      ua: schema.maybe(schema.string({ maxLength: UA_MAX })),
      q: schema.maybe(shortText),
    };
    const indexerError = (response: TrafficResponseFactory, error: unknown) => {
      const status = readabilityOf(error);
      if (status === 'forbidden') {
        return response.customError({
          statusCode: 403,
          body: { message: 'Tu rol no puede leer b89-cloudflare-traffic-*.' },
        });
      }
      const missing =
        Number((error as { statusCode?: number })?.statusCode) === 404 ||
        Number((error as { meta?: { statusCode?: number } })?.meta?.statusCode) === 404;
      if (missing) {
        return response.customError({
          statusCode: 404,
          body: { message: 'Aún no existe ningún índice b89-cloudflare-traffic-*.' },
        });
      }
      this.logger.warn(`Tráfico de Cloudflare: el Indexer falló (${String(error).slice(0, 200)})`);
      return response.customError({
        statusCode: 502,
        body: { message: 'El Indexer no respondió a la consulta de tráfico.' },
      });
    };
    router.get(
      {
        path: TRAFFIC_ROUTES.search,
        validate: {
          query: schema.object({
            ...trafficQuery,
            cursor: schema.maybe(schema.string({ maxLength: CURSOR_MAX_LENGTH })),
            size: schema.maybe(schema.string({ maxLength: 3 })),
          }),
        },
      },
      async (context, request, response) => {
        const query = request.query as RawTrafficQuery & { cursor?: string; size?: string };
        const filters = normalizeTrafficFilters(query);
        if (!filters.ok) return response.badRequest({ body: { message: filters.error } });
        const size = query.size === undefined ? undefined : Number(query.size);
        if (size !== undefined && !(Number.isInteger(size) && size >= 1 && size <= MAX_PAGE_SIZE)) {
          return response.badRequest({
            body: { message: `Tamaño de página entre 1 y ${MAX_PAGE_SIZE}.` },
          });
        }
        let result;
        try {
          result = await searchTraffic(currentUser(context), filters.value, {
            cursor: query.cursor,
            size,
          });
        } catch (error) {
          if (error instanceof Error && error.message.startsWith('Cursor no válido')) {
            return response.badRequest({ body: { message: error.message } });
          }
          return indexerError(response as TrafficResponseFactory, error);
        }
        return response.ok({ body: result, headers: json });
      },
    );
    router.get(
      { path: TRAFFIC_ROUTES.export, validate: { query: schema.object(trafficQuery) } },
      async (context, request, response) => {
        const filters = normalizeTrafficFilters(request.query as RawTrafficQuery);
        if (!filters.ok) return response.badRequest({ body: { message: filters.error } });
        let rows;
        try {
          rows = await exportTrafficCsv(currentUser(context), filters.value);
        } catch (error) {
          return indexerError(response as TrafficResponseFactory, error);
        }
        return response.ok({
          body: Readable.from(rows),
          headers: {
            ...json,
            'content-type': 'text/csv; charset=utf-8',
            'content-disposition': `attachment; filename="${exportFilename(filters.value)}"`,
          },
        });
      },
    );

    // «DLP de endpoints»: hallazgos de Ferrispector en el SIEM, con la identidad de quien mira.
    // Sin permiso sobre los índices, responde «forbidden» y la pantalla lo dice (no es un error).
    router.get(
      {
        path: DLP_FINDINGS_ROUTE,
        validate: {
          query: schema.object({
            window: schema.maybe(schema.string({ maxLength: 8 })),
            hosts: schema.maybe(schema.string({ maxLength: 52000 })),
            agents: schema.maybe(schema.string({ maxLength: 13000 })),
          }),
        },
      },
      async (context, request, response) => {
        const query = request.query as { window?: string; hosts?: string; agents?: string };
        const window = dlpWindow(query.window);
        const scope = normalizeDlpScope(
          query.hosts?.split(',') ?? [],
          query.agents?.split(',') ?? [],
        );
        // Contrato v2 (common/dlp_findings_contract.ts): outcome, top N con límite, fallas por equipo.
        const findings = await readDlpFindings(currentUser(context), window, new Date(), {
          query: () => dlpFindingsQuery(window, scope.hosts, scope.agentIds),
          parse: (body) => parseDlpFindings(window, body, scope.hosts, scope.agentIds),
        });
        return response.ok({ body: findings, headers: json });
      },
    );

    // «DLP · Investigar» (docs/33): hallazgos con filtros acotados, evidencia enmascarada y rankings.
    router.get(
      {
        path: DLP_INVESTIGATE_ROUTE,
        validate: {
          query: schema.object({
            window: schema.maybe(schema.string({ maxLength: 8 })),
            host: schema.maybe(schema.string({ maxLength: 128 })),
            detector: schema.maybe(schema.string({ maxLength: 64 })),
            file: schema.maybe(schema.string({ maxLength: 200 })),
            extension: schema.maybe(schema.string({ maxLength: 17 })),
            sha256: schema.maybe(schema.string({ maxLength: 64 })),
            directory: schema.maybe(schema.string({ maxLength: 512 })),
            page: schema.maybe(schema.string({ maxLength: 3 })),
          }),
        },
      },
      async (context, request, response) => {
        const filters = normalizeDlpInvestigateFilters(request.query as Record<string, unknown>);
        const investigation = await readDlpInvestigation(currentUser(context), filters);
        return response.ok({ body: investigation, headers: json });
      },
    );

    // «Secretos encontrados» (docs/33): secretos distintos de un equipo agrupados por la huella que
    // calcula el agente; nunca el valor en claro.
    router.get(
      {
        path: DLP_SECRETS_ROUTE,
        validate: {
          query: schema.object({
            window: schema.maybe(schema.string({ maxLength: 8 })),
            host: schema.maybe(schema.string({ maxLength: 128 })),
          }),
        },
      },
      async (context, request, response) => {
        const filters = normalizeDlpSecretsFilters(request.query as Record<string, unknown>);
        const inventory = await readDlpSecretInventory(currentUser(context), filters);
        return response.ok({ body: inventory, headers: json });
      },
    );

    // «Contención nocturna»: actividad de ataque en Cloudflare (7 días por hora, Lima) con la
    // identidad de quien mira. Sin permiso responde «forbidden» y la pantalla lo explica.
    router.get(
      { path: NIGHT_ACTIVITY_ROUTE, validate: false },
      async (context, _request, response) => {
        const zone = config.nightZoneId;
        if (!zone) return response.ok({ body: emptyNightActivity('error'), headers: json });
        const client = currentUser(context);
        const [activity, logpush] = await Promise.all([
          client
            .search({ index: 'wazuh-alerts-*', body: nightActivityQuery(zone) })
            .then((result) => parseNightActivity(result.body))
            .catch((error) =>
              emptyNightActivity(readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error'),
            ),
          client
            .search({ index: TRAFFIC_INDEX, body: nightLogpushQuery(zone) })
            .then((result) => parseNightLogpush(result.body))
            .catch((error): NightLogpush => ({
              status: readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error',
            })),
        ]);
        return response.ok({ body: { ...activity, logpush }, headers: json });
      },
    );

    // Bitbucket y Jira: postura y auditoría de Atlassian (30 días) con la identidad de quien
    // mira. El único parámetro es la fuente (validado); la consulta es fija y acotada.
    router.get(
      {
        path: ATLASSIAN_ACTIVITY_ROUTE,
        validate: {
          query: schema.object({
            source: schema.maybe(
              schema.oneOf([schema.literal('bitbucket'), schema.literal('jira')]),
            ),
          }),
        },
      },
      async (context, request, response) => {
        const { source } = request.query as { source?: 'bitbucket' | 'jira' };
        try {
          const result = await currentUser(context).search({
            index: 'wazuh-alerts-*',
            body: atlassianActivityQuery(source),
          });
          return response.ok({ body: parseAtlassianActivity(result.body), headers: json });
        } catch (error) {
          const readable = readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error';
          if (readable === 'error') {
            this.logger.warn(`Bitbucket y Jira: el Indexer falló (${String(error).slice(0, 200)})`);
          }
          return response.ok({ body: emptyAtlassianActivity(readable), headers: json });
        }
      },
    );

    // «Tráfico de Cloudflare» → «Análisis»: solo rango y zona; el servidor arma las
    // agregaciones (acotadas) y lee Anomaly Detection con la identidad de quien mira.
    router.get(
      {
        path: ANALYSIS_ROUTE,
        validate: {
          query: schema.object({
            from: trafficQuery.from,
            to: trafficQuery.to,
            zone: trafficQuery.zone,
          }),
        },
      },
      async (context, request, response) => {
        const analysisRequest = normalizeAnalysisQuery(request.query as RawTrafficQuery);
        if (!analysisRequest.ok) {
          return response.badRequest({ body: { message: analysisRequest.error } });
        }
        try {
          const result = await analyzeTraffic(
            currentUser(context) as AnalysisClient,
            analysisRequest.value,
          );
          return response.ok({ body: result, headers: json });
        } catch (error) {
          return indexerError(response as TrafficResponseFactory, error);
        }
      },
    );

    if (!config.login.enabled) return;

    // El login de Wazuh / Security plugin deja de existir: cualquier navegación a él
    // (redirect por sesión ausente, enlace antiguo, logout) llega al login B89.
    core.http.registerOnPreRouting((request, _response, toolkit) => {
      if (request.route.method !== 'get' || !LEGACY_LOGIN_PATHS.includes(request.url.pathname)) {
        return toolkit.next();
      }
      // Se conserva la query (`nextUrl`, `authError`…); `request.url` es un URL WHATWG en 2.19.
      return toolkit.rewriteUrl(`${LOGIN_PATH}${request.url.search}`);
    });

    router.get(
      {
        path: LOGIN_PATH,
        validate: { query: schema.object({}, { unknowns: 'allow' }) },
        options: { authRequired: false, xsrfRequired: false },
      },
      async (_context, request, response) => {
        const query = { ...(request.query as Record<string, unknown>) };
        const raw = rawNextUrl(request.url.search);
        if (raw !== undefined) query.nextUrl = raw;
        const { nextUrl, notice } = readSignInNotice(
          query,
          `${basePath}${config.login.defaultNextUrl}`,
          config.apiPrefix,
        );
        const nonce = randomBytes(16).toString('base64');
        return response.ok({
          body: renderLoginPage({
            basePath,
            apiPrefix: config.apiPrefix,
            nextUrl,
            notice,
            nonce,
            destinationLabel: config.login.destinationLabel,
            passwordEnabled: config.login.passwordEnabled,
            entraEnabled: config.login.entraEnabled,
          }),
          headers: {
            ...NO_STORE_HEADERS,
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': loginContentSecurityPolicy(nonce),
          },
        });
      },
    );

    router.get(
      {
        path: LOGOUT_PATH,
        validate: false,
        options: { authRequired: false, xsrfRequired: false },
      },
      async (_context, _request, response) => {
        const nonce = randomBytes(16).toString('base64');
        return response.ok({
          body: renderLogoutPage({ basePath, apiPrefix: config.apiPrefix, nonce }),
          headers: {
            ...NO_STORE_HEADERS,
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': logoutContentSecurityPolicy(nonce),
          },
        });
      },
    );

    this.logger.info(
      `Login B89 activo en ${basePath}${LOGIN_PATH}; ${LEGACY_LOGIN_PATHS.join(', ')} redirigen aquí`,
    );
  }

  public start(_core: CoreStart) {}

  public stop() {}
}
