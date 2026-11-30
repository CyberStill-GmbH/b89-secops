/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import {
  ANALYSIS_ROUTE,
  AnalysisRequest,
  analysisQueryParams,
  CloudflareAnalysis,
  TRAFFIC_ROUTES,
  TrafficFilters,
  trafficQueryParams,
  TrafficResponse,
} from '../../common';
import type { AllowlistResponse } from '../../common/allowlist';
import { B89ApiError } from './client';

/** Error de la ruta de tráfico con el mensaje en español que devuelve el servidor. */
export class TrafficRequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'TrafficRequestError';
  }
}

const defaultFetch: typeof fetch = (...args) => window.fetch(...args);

async function getJson<T>(
  url: string,
  signal: AbortSignal | undefined,
  fallback: string,
  fetchImpl: typeof fetch,
): Promise<T> {
  let response: Response;
  try {
    response = await fetchImpl(url, {
      credentials: 'same-origin',
      headers: { accept: 'application/json', 'osd-xsrf': 'true' },
      cache: 'no-store',
      ...(signal ? { signal } : {}),
    });
  } catch {
    if (signal?.aborted) throw new DOMException('Solicitud cancelada', 'AbortError');
    throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
  }
  if (response.status === 401) throw new B89ApiError('AUTH_REQUIRED', 401, null);
  if (!response.ok) {
    let message = fallback;
    try {
      const body = (await response.json()) as { message?: unknown };
      if (typeof body.message === 'string' && body.message) message = body.message;
    } catch {
      // Cuerpo no JSON: queda el mensaje genérico.
    }
    throw new TrafficRequestError(response.status, message);
  }
  return (await response.json()) as T;
}

/**
 * Ruta propia del plugin en OSD: el servidor del dashboard consulta
 * `b89-cloudflare-traffic-*` con la identidad de quien mira (como `fetchOverview`).
 */
export async function fetchTraffic(
  basePath: string,
  filters: TrafficFilters,
  options: { cursor?: string | null; size?: number; signal?: AbortSignal } = {},
  fetchImpl: typeof fetch = defaultFetch,
): Promise<TrafficResponse> {
  const params = trafficQueryParams(filters);
  if (options.cursor) params.set('cursor', options.cursor);
  if (options.size) params.set('size', String(options.size));
  return getJson<TrafficResponse>(
    `${basePath}${TRAFFIC_ROUTES.search}?${params.toString()}`,
    options.signal,
    'No se pudo consultar el tráfico de Cloudflare.',
    fetchImpl,
  );
}

/** «Análisis»: sesiones, dinero, lecturas sensibles, hallazgos y anomalías del rango. */
export async function fetchTrafficAnalysis(
  basePath: string,
  request: AnalysisRequest,
  options: { signal?: AbortSignal } = {},
  fetchImpl: typeof fetch = defaultFetch,
): Promise<CloudflareAnalysis> {
  return getJson<CloudflareAnalysis>(
    `${basePath}${ANALYSIS_ROUTE}?${analysisQueryParams(request).toString()}`,
    options.signal,
    'No se pudo calcular el análisis del tráfico de Cloudflare.',
    fetchImpl,
  );
}

export interface CloudflareIpReview {
  readonly ip: string;
  readonly state: 'legitimate' | 'investigating' | 'suspicious';
  readonly comment: string;
  readonly revision: number;
  readonly updatedBy: string;
  readonly updatedAt: string;
  readonly expiresAt: string;
  readonly expired: boolean;
}

export async function fetchCloudflareAllowlist(
  basePath: string,
  signal?: AbortSignal,
  fetchImpl: typeof fetch = defaultFetch,
): Promise<AllowlistResponse> {
  return getJson<AllowlistResponse>(
    `${basePath}/api/cloudflare/allowlist`,
    signal,
    'No se pudo cargar la lista blanca de pagos.',
    fetchImpl,
  );
}

export async function fetchCloudflareIpReviews(
  basePath: string,
  signal?: AbortSignal,
  fetchImpl: typeof fetch = defaultFetch,
): Promise<readonly CloudflareIpReview[]> {
  const result = await getJson<{ items: CloudflareIpReview[] }>(
    `${basePath}/api/cloudflare/ip-reviews?limit=1000`,
    signal,
    'No se pudieron consultar las revisiones de IP.',
    fetchImpl,
  );
  return Array.isArray(result.items) ? result.items : [];
}

export async function saveCloudflareIpReview(
  basePath: string,
  input: {
    readonly ip: string;
    readonly state: CloudflareIpReview['state'];
    readonly comment: string;
    readonly expectedRevision: number;
    readonly expiresAt: string;
  },
  fetchImpl: typeof fetch = defaultFetch,
): Promise<CloudflareIpReview> {
  let response: Response;
  try {
    response = await fetchImpl(`${basePath}/api/cloudflare/ip-reviews`, {
      method: 'PUT',
      credentials: 'same-origin',
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
        'osd-xsrf': 'true',
      },
      cache: 'no-store',
      body: JSON.stringify(input),
    });
  } catch {
    throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
  }
  if (response.status === 401) throw new B89ApiError('AUTH_REQUIRED', 401, null);
  if (!response.ok) {
    let message = 'No se pudo guardar el estado de la IP.';
    try {
      const body = (await response.json()) as { message?: unknown };
      if (typeof body.message === 'string' && body.message) message = body.message;
    } catch {
      // Conserva el mensaje seguro cuando la API no devuelve JSON.
    }
    throw new TrafficRequestError(response.status, message);
  }
  const body = (await response.json()) as { review?: CloudflareIpReview };
  if (!body.review) throw new B89ApiError('DEPENDENCY_DEGRADED', response.status, null);
  return body.review;
}

/** Enlace de descarga del CSV para los filtros actuales (GET con la sesión del dashboard). */
export function trafficExportHref(basePath: string, filters: TrafficFilters): string {
  return `${basePath}${TRAFFIC_ROUTES.export}?${trafficQueryParams(filters).toString()}`;
}
