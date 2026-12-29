/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import {
  API_ERROR_CODES,
  API_ERROR_MESSAGE,
  ApiErrorBody,
  ApiErrorCode,
  LOGIN_PATH,
  SessionInfo,
} from '../../common';

/**
 * Cliente de la API de B89 SecOps desde el navegador.
 *
 * Mismo origen que el dashboard: la cookie `b89_session` (HttpOnly) viaja sola y las
 * mutaciones llevan `x-csrf-token` de la sesión. No usa `core.http` porque la API no vive
 * bajo el basePath de OSD ni acepta sus cabeceras (`osd-xsrf`, `osd-version`).
 */

export class B89ApiError extends Error {
  constructor(
    public readonly code: ApiErrorCode,
    public readonly status: number,
    public readonly correlationId: string | null,
    public readonly fields: readonly string[] = [],
  ) {
    super(API_ERROR_MESSAGE[code]);
    this.name = 'B89ApiError';
  }
}

export type Query = Record<string, string | number | readonly string[] | undefined | null>;

function isApiErrorCode(value: unknown): value is ApiErrorCode {
  return typeof value === 'string' && (API_ERROR_CODES as readonly string[]).includes(value);
}

/** El código del catálogo decide; un cuerpo ajeno (proxy, HTML) se clasifica por estado. */
function errorFrom(status: number, body: unknown): B89ApiError {
  const parsed = (body ?? {}) as Partial<ApiErrorBody>;
  if (isApiErrorCode(parsed.code)) {
    return new B89ApiError(parsed.code, status, parsed.correlationId ?? null, parsed.fields ?? []);
  }
  const code: ApiErrorCode =
    status === 401
      ? 'AUTH_REQUIRED'
      : status === 403
        ? 'REQUEST_NOT_VERIFIED'
        : status === 404
          ? 'RESOURCE_UNAVAILABLE'
          : status === 409
            ? 'STATE_CONFLICT'
            : status === 422
              ? 'VALIDATION_FAILED'
              : status === 429
                ? 'RATE_LIMITED'
                : status === 502 || status === 503 || status === 504
                  ? 'DEPENDENCY_DEGRADED'
                  : 'INTERNAL_ERROR';
  return new B89ApiError(code, status, null);
}

export function buildQuery(query: Query = {}): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) {
      if (value.length > 0) params.set(key, value.join(','));
    } else {
      params.set(key, String(value));
    }
  }
  const text = params.toString();
  return text ? `?${text}` : '';
}

/**
 * Instaladores gráficos de RabbitDLP que sirve `GET /api/dlp/installers/:platform`
 * (`RabbitDLP-Setup-<sistema>-<arq>.<exe|pkg|run>`). El tipo debe coincidir con
 * `DLP_INSTALLER_MEDIA_TYPE` de la API (`apps/api/src/soc/dlp-packages.controller.ts`).
 */
const DOWNLOAD_FILENAME =
  /filename="(RabbitDLP-Setup-(?:windows|macos|linux)-(?:x64|arm64)\.(?:exe|pkg|run)|RabbitDLP-Setup-windows\.exe|RabbitDLP-Setup-macos\.pkg|RabbitDLP-Setup-linux\.run|RabbitDLP-Setup_[a-z0-9.-]{1,253}(?:~\d{1,5})?_[0-9a-f]{64}\.(?:exe|pkg|run))"/iu;
const DOWNLOAD_MEDIA_TYPES: Readonly<Record<string, string>> = {
  exe: 'application/vnd.microsoft.portable-executable',
  pkg: 'application/octet-stream',
  run: 'application/x-sh',
};

export interface B89ApiClientOptions {
  readonly apiPrefix: string;
  readonly basePath: string;
  readonly fetchImpl?: typeof fetch;
  /** Navegación al login B89 cuando la sesión no existe o expiró. */
  readonly redirect?: (url: string) => void;
  readonly currentUrl?: () => string;
}

export class B89ApiClient {
  private sessionPromise: Promise<SessionInfo> | null = null;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly options: B89ApiClientOptions) {
    this.fetchImpl = options.fetchImpl ?? ((...args) => window.fetch(...args));
  }

  /** Sesión B89 (persona, roles, capacidades y token CSRF). Se cachea por montaje. */
  public session(): Promise<SessionInfo> {
    if (!this.sessionPromise) {
      this.sessionPromise = this.request<SessionInfo>('GET', '/auth/session').catch((error) => {
        this.sessionPromise = null;
        throw error;
      });
    }
    return this.sessionPromise;
  }

  public get<T>(path: string, query?: Query): Promise<T> {
    return this.request<T>('GET', `${path}${buildQuery(query)}`);
  }

  public async post<T>(path: string, body?: unknown): Promise<T> {
    const session = await this.session();
    return this.request<T>('POST', path, body, session.csrfToken);
  }

  /** POST del archivo en crudo. Lo usa el registro de huella por contenido (hasta 8 MiB). */
  public async postOctet<T>(path: string, bytes: Uint8Array): Promise<T> {
    const session = await this.session();
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.options.apiPrefix}${path}`, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/octet-stream',
          'x-csrf-token': session.csrfToken,
        },
        credentials: 'same-origin',
        body: bytes,
      });
    } catch {
      throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
    }
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
    if (!response.ok) {
      const error = errorFrom(response.status, parsed);
      if (error.code === 'AUTH_REQUIRED' || error.code === 'SESSION_EXPIRED') {
        this.sessionPromise = null;
        this.options.redirect?.(this.loginUrl());
      }
      throw error;
    }
    return parsed as T;
  }

  /** POST with CSRF for APIs that return a streaming body instead of JSON. */
  public async postStream(path: string, body: unknown, signal?: AbortSignal): Promise<Response> {
    const session = await this.session();
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.options.apiPrefix}${path}`, {
        method: 'POST',
        headers: {
          accept: 'text/event-stream',
          'content-type': 'application/json',
          'x-csrf-token': session.csrfToken,
        },
        credentials: 'same-origin',
        body: JSON.stringify(body),
        ...(signal ? { signal } : {}),
      });
    } catch (error) {
      // Keep AbortError intact so callers can distinguish an intentional cancel
      // from a transport failure and the server can observe the closed stream.
      if (signal?.aborted) throw error;
      throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
    }
    if (!response.ok) {
      let parsed: unknown = null;
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }
      const error = errorFrom(response.status, parsed);
      if (error.code === 'AUTH_REQUIRED' || error.code === 'SESSION_EXPIRED') {
        this.sessionPromise = null;
        this.options.redirect?.(this.loginUrl());
      }
      throw error;
    }
    const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
    if (contentType.includes('application/json')) return response;
    if (!contentType.includes('text/event-stream') || !response.body) {
      throw new B89ApiError('DEPENDENCY_DEGRADED', response.status, null);
    }
    return response;
  }

  public async patch<T>(path: string, body: unknown): Promise<T> {
    const session = await this.session();
    return this.request<T>('PATCH', path, body, session.csrfToken);
  }

  public async put<T>(path: string, body: unknown): Promise<T> {
    const session = await this.session();
    return this.request<T>('PUT', path, body, session.csrfToken);
  }

  public async delete<T>(path: string): Promise<T> {
    const session = await this.session();
    return this.request<T>('DELETE', path, undefined, session.csrfToken);
  }

  /** Descarga protegida de un archivo binario servido por la API B89. */
  public async download(path: string): Promise<{ readonly blob: Blob; readonly filename: string; readonly sha256: string }> {
    const { blob, filename, sha256 } = await this.binary('GET', path);
    return { blob, filename, sha256 };
  }

  /**
   * Descarga de un clic de RabbitDLP (docs/33): `POST` con CSRF porque emite una autorización de
   * un solo uso. Devuelve además su id (para cancelarla) y su vencimiento.
   */
  public async downloadProvisioned(
    path: string,
    body: unknown,
  ): Promise<{
    readonly blob: Blob;
    readonly filename: string;
    readonly sha256: string;
    readonly provisioningId: string | null;
    readonly expiresAt: string | null;
  }> {
    return this.binary('POST', path, body);
  }

  private async binary(method: 'GET' | 'POST', path: string, body?: unknown) {
    const session = await this.session();
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.options.apiPrefix}${path}`, {
        method,
        headers: {
          accept: `${[...new Set(Object.values(DOWNLOAD_MEDIA_TYPES))].join(', ')}, application/json`,
          ...(method === 'POST'
            ? { 'content-type': 'application/json', 'x-csrf-token': session.csrfToken }
            : {}),
        },
        credentials: 'same-origin',
        cache: 'no-store',
        ...(method === 'POST' ? { body: JSON.stringify(body ?? {}) } : {}),
      });
    } catch {
      throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
    }
    if (!response.ok) {
      let parsed: unknown = null;
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }
      const error = errorFrom(response.status, parsed);
      if (error.code === 'AUTH_REQUIRED' || error.code === 'SESSION_EXPIRED') {
        this.sessionPromise = null;
        this.options.redirect?.(this.loginUrl());
      }
      throw error;
    }
    const disposition = response.headers.get('content-disposition') ?? '';
    const filename = DOWNLOAD_FILENAME.exec(disposition)?.[1];
    const sha256 = response.headers.get('x-content-sha256') ?? '';
    const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
    const extension = filename?.slice(filename.lastIndexOf('.') + 1).toLowerCase() ?? '';
    const expectedType = DOWNLOAD_MEDIA_TYPES[extension];
    if (!filename || !expectedType || !/^[0-9a-f]{64}$/iu.test(sha256) || !contentType.includes(expectedType)) {
      throw new B89ApiError('DEPENDENCY_DEGRADED', response.status, null);
    }
    const provisioningId = response.headers.get('x-rabbitdlp-provisioning-id');
    const expiresAt = response.headers.get('x-rabbitdlp-provisioning-expires-at');
    return {
      blob: await response.blob(),
      filename,
      sha256: sha256.toLowerCase(),
      provisioningId: provisioningId && /^[0-9a-f-]{36}$/iu.test(provisioningId) ? provisioningId : null,
      expiresAt: expiresAt && !Number.isNaN(Date.parse(expiresAt)) ? expiresAt : null,
    };
  }

  /** Prefijo público de la API B89 (mismo origen), para sondas opcionales sin redirección. */
  public get apiPrefix(): string {
    return this.options.apiPrefix;
  }

  public loginUrl(): string {
    const current =
      this.options.currentUrl?.() ??
      `${window.location.pathname}${window.location.search}${window.location.hash}`;
    return `${this.options.basePath}${LOGIN_PATH}?nextUrl=${encodeURIComponent(current)}`;
  }

  private async request<T>(
    method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
    csrfToken?: string,
  ): Promise<T> {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (csrfToken) headers['x-csrf-token'] = csrfToken;
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.options.apiPrefix}${path}`, {
        method,
        headers,
        credentials: 'same-origin',
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
    }
    if (response.status === 204) return undefined as unknown as T;
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
    if (!response.ok) {
      const error = errorFrom(response.status, parsed);
      if (error.code === 'AUTH_REQUIRED' || error.code === 'SESSION_EXPIRED') {
        this.sessionPromise = null;
        this.options.redirect?.(this.loginUrl());
      }
      throw error;
    }
    return parsed as T;
  }
}
