/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { buildQuery, B89ApiClient, B89ApiError } from './client';

function jsonResponse(status: number, body: unknown): Response {
  return {
    status,
    ok: status >= 200 && status < 300,
    json: async () => body,
  } as unknown as Response;
}

const SESSION = {
  subjectId: 'oid-1',
  displayName: 'Ana',
  email: 'ana@b89.example',
  tenantId: 't',
  roles: ['b89.soc.analyst'],
  capabilities: ['alerts.read'],
  amr: ['mfa'],
  csrfToken: 'csrf-123',
  correlationId: 'c',
};

describe('buildQuery', () => {
  it('omite vacíos y une listas con coma', () => {
    expect(buildQuery({ status: 'open', q: '', priority: ['P1', 'P2'], cursor: null })).toBe(
      '?status=open&priority=P1%2CP2',
    );
    expect(buildQuery({})).toBe('');
  });
});

describe('B89ApiClient', () => {
  it('las mutaciones llevan el token CSRF de la sesión y la cookie del mismo origen', async () => {
    const calls: Array<[string, RequestInit]> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push([url, init]);
      return url.endsWith('/auth/session')
        ? jsonResponse(200, SESSION)
        : jsonResponse(200, { ok: 1 });
    }) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });

    await client.post('/alerts/a1/commands', { name: 'acknowledge', expectedRevision: 3 });

    const [url, init] = calls[1];
    expect(url).toBe('/api/alerts/a1/commands');
    expect(init.credentials).toBe('same-origin');
    expect((init.headers as Record<string, string>)['x-csrf-token']).toBe('csrf-123');
    expect(JSON.parse(String(init.body))).toEqual({ name: 'acknowledge', expectedRevision: 3 });
  });

  it('traduce el cuerpo del catálogo y conserva la referencia de correlación', async () => {
    const fetchImpl = (async () =>
      jsonResponse(409, {
        code: 'STATE_CONFLICT',
        message: 'x',
        correlationId: 'corr-9',
      })) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });

    await expect(client.get('/alerts/a1')).rejects.toMatchObject({
      code: 'STATE_CONFLICT',
      status: 409,
      correlationId: 'corr-9',
      message: 'Alguien cambió este elemento mientras trabajabas. Recárgalo y repite el cambio.',
    });
  });

  it('una respuesta ajena al catálogo se clasifica por estado', async () => {
    const fetchImpl = (async () => jsonResponse(502, '<html>')) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });
    await expect(client.get('/sources/health')).rejects.toBeInstanceOf(B89ApiError);
    await expect(client.get('/sources/health')).rejects.toMatchObject({
      code: 'DEPENDENCY_DEGRADED',
    });
  });

  it('sin sesión lleva al login B89 con el destino actual', async () => {
    const redirect = jest.fn();
    const fetchImpl = (async () =>
      jsonResponse(401, { code: 'AUTH_REQUIRED' })) as unknown as typeof fetch;
    const client = new B89ApiClient({
      apiPrefix: '/api',
      basePath: '/dash',
      fetchImpl,
      redirect,
      currentUrl: () => '/dash/app/b89-alerts?id=a1',
    });

    await expect(client.get('/alerts')).rejects.toMatchObject({ code: 'AUTH_REQUIRED' });
    expect(redirect).toHaveBeenCalledWith(
      '/dash/b89/login?nextUrl=%2Fdash%2Fapp%2Fb89-alerts%3Fid%3Da1',
    );
  });

  it('un fallo de red se informa como dependencia degradada, no como error interno', async () => {
    const fetchImpl = (async () => {
      throw new TypeError('network');
    }) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });
    await expect(client.get('/alerts')).rejects.toMatchObject({ code: 'DEPENDENCY_DEGRADED' });
  });

  it('preserva AbortError en postStream para que cancelar no parezca una falla del servicio', async () => {
    const controller = new AbortController();
    controller.abort();
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/auth/session')) return jsonResponse(200, SESSION);
      throw new DOMException('Aborted', 'AbortError');
    }) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });

    await expect(
      client.postStream('/assistant/chat/stream', {}, controller.signal),
    ).rejects.toMatchObject({
      name: 'AbortError',
    });
  });
});

describe('B89ApiClient.download (instaladores RabbitDLP)', () => {
  const SHA = 'a'.repeat(64);
  function installerResponse(filename: string, type: string): Response {
    const headers = new Map([
      ['content-disposition', `attachment; filename="${filename}"`],
      ['x-content-sha256', SHA],
      ['content-type', type],
    ]);
    return {
      status: 200,
      ok: true,
      headers: { get: (name: string) => headers.get(name.toLowerCase()) ?? null },
      blob: async () => new Blob(['x']),
    } as unknown as Response;
  }
  function clientFor(response: Response) {
    const fetchImpl = (async (url: string) =>
      url.endsWith('/auth/session')
        ? jsonResponse(200, SESSION)
        : response) as unknown as typeof fetch;
    return new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });
  }

  it.each([
    ['RabbitDLP-Setup-windows-x64.exe', 'application/vnd.microsoft.portable-executable'],
    ['RabbitDLP-Setup-windows-arm64.exe', 'application/vnd.microsoft.portable-executable'],
    ['RabbitDLP-Setup-macos-arm64.pkg', 'application/octet-stream'],
    ['RabbitDLP-Setup-linux-x64.run', 'application/x-sh'],
  ])('acepta %s', async (filename, type) => {
    const result = await clientFor(installerResponse(filename, type)).download('/dlp/installers/x');
    expect(result).toMatchObject({ filename, sha256: SHA });
  });

  it('rechaza un nombre o tipo inesperado', async () => {
    await expect(
      clientFor(installerResponse('RabbitDLP-Setup-windows-x64.exe', 'text/html')).download(
        '/dlp/installers/x',
      ),
    ).rejects.toBeInstanceOf(B89ApiError);
    await expect(
      clientFor(
        installerResponse('otro.exe', 'application/vnd.microsoft.portable-executable'),
      ).download('/dlp/installers/x'),
    ).rejects.toBeInstanceOf(B89ApiError);
  });
});

describe('B89ApiClient.downloadProvisioned (instalación de un clic)', () => {
  const SHA = 'b'.repeat(64);
  const TOKEN = 'c'.repeat(64);
  const ID = '0f0e0d0c-0b0a-4908-8706-050403020100';

  it('envía POST con CSRF y devuelve el id y el vencimiento de la autorización', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const headers = new Map([
      [
        'content-disposition',
        `attachment; filename="RabbitDLP-Setup_b89.example.com_${TOKEN}.exe"`,
      ],
      ['x-content-sha256', SHA],
      ['content-type', 'application/vnd.microsoft.portable-executable'],
      ['x-rabbitdlp-provisioning-id', ID],
      ['x-rabbitdlp-provisioning-expires-at', '2026-12-14T23:00:00.000Z'],
    ]);
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith('/auth/session')) return jsonResponse(200, SESSION);
      return {
        status: 200,
        ok: true,
        headers: { get: (name: string) => headers.get(name.toLowerCase()) ?? null },
        blob: async () => new Blob(['x']),
      } as unknown as Response;
    }) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });
    const result = await client.downloadProvisioned('/dlp/installers/windows/provisioned', {
      ttlHours: 8,
    });
    expect(result).toMatchObject({
      sha256: SHA,
      provisioningId: ID,
      expiresAt: '2026-12-14T23:00:00.000Z',
    });
    expect(result.filename).toBe(`RabbitDLP-Setup_b89.example.com_${TOKEN}.exe`);
    const download = calls.find((call) => call.url.endsWith('/provisioned'))!;
    expect(download.init?.method).toBe('POST');
    expect((download.init?.headers as Record<string, string>)['x-csrf-token']).toBe(
      SESSION.csrfToken,
    );
    expect(download.init?.body).toBe('{"ttlHours":8}');
  });
});

describe('B89ApiClient.postOctet', () => {
  it('envía el archivo en crudo con CSRF y sin convertirlo a JSON', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const bytes = new Uint8Array([1, 2, 3, 4]);
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      return url.endsWith('/auth/session')
        ? jsonResponse(200, SESSION)
        : jsonResponse(200, { status: 'fingerprinted' });
    }) as unknown as typeof fetch;
    const client = new B89ApiClient({ apiPrefix: '/api', basePath: '', fetchImpl });
    await client.postOctet('/dlp/policy/text-fingerprint', bytes);
    const post = calls[1]!;
    expect(post.url).toBe('/api/dlp/policy/text-fingerprint');
    expect(post.init?.method).toBe('POST');
    expect(post.init?.credentials).toBe('same-origin');
    expect(post.init?.body).toBe(bytes);
    const headers = post.init?.headers as Record<string, string>;
    expect(headers['content-type']).toBe('application/octet-stream');
    expect(headers['x-csrf-token']).toBe('csrf-123');
  });
});
