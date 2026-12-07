/**
 * Bloqueos SOAR de Cloudflare (docs/30): contrato con la API de listas de cuenta de Cloudflare
 * (paginación por cursor, cuerpo del DELETE, estados de operación masiva), marcador de propiedad B89
 * y conciliación del libro de operaciones sin inferir éxito ante fallos del proveedor.
 */

import { describe, expect, it } from 'vitest';

import {
  CloudflareBlocksProvider,
  isValidBlockIp,
  parseBlockMetadata,
  reconcileUnblock,
  UNCONFIRMED_DELETE_GRACE_MS,
} from '../src/runtime/cloudflare-blocks.js';

interface Call {
  readonly url: URL;
  readonly method: string;
  readonly body: unknown;
  readonly auth: string | null;
}

function envelope(result: unknown, after?: string): Response {
  return new Response(
    JSON.stringify({
      success: true,
      errors: [],
      result,
      ...(after !== undefined ? { result_info: { cursors: { after } } } : {}),
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

function fakeFetch(responder: (call: Call) => Response): { fetcher: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    const call: Call = {
      url: new URL(String(input)),
      method: init?.method ?? 'GET',
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
      auth: headers.get('authorization'),
    };
    calls.push(call);
    return responder(call);
  }) as typeof fetch;
  return { fetcher, calls };
}

function marker(value: Record<string, unknown>): string {
  return `b89-soar:v1:${Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')}`;
}

const ACCOUNT = '0123456789abcdef0123456789abcdef';
const LIST = 'fedcba9876543210fedcba9876543210';

function provider(fetcher: typeof fetch): CloudflareBlocksProvider {
  return new CloudflareBlocksProvider({
    accountId: ACCOUNT,
    listId: LIST,
    token: 'test-token',
    fetcher,
  });
}

describe('CloudflareBlocksProvider', () => {
  it('pagina con cursor y per_page=500, y solo expone elementos con marcador B89', async () => {
    const owned = marker({
      reason: 'Escaneo nocturno',
      source: 'b89.cloudflare-night-scan-containment',
    });
    const { fetcher, calls } = fakeFetch((call) =>
      call.url.searchParams.get('cursor') === 'page-2'
        ? envelope([
            {
              id: 'b'.repeat(32),
              ip: '203.0.113.9',
              comment: owned,
              created_on: '2026-11-29T01:00:00Z',
            },
          ])
        : envelope(
            [
              {
                id: 'a'.repeat(32),
                ip: '203.0.113.8',
                comment: owned,
                created_on: '2026-11-29T00:30:00Z',
                expires_on: null,
              },
              {
                id: 'c'.repeat(32),
                ip: '198.51.100.1',
                comment: 'bloqueo manual',
                created_on: '2026-11-01T00:00:00Z',
              },
            ],
            'page-2',
          ),
    );

    const items = await provider(fetcher).list();

    expect(items.map((item) => item.ip)).toEqual(['203.0.113.8', '203.0.113.9']);
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url.pathname).toBe(`/client/v4/accounts/${ACCOUNT}/rules/lists/${LIST}/items`);
    expect(calls[0]!.url.searchParams.get('per_page')).toBe('500');
    expect(calls[0]!.url.searchParams.has('page')).toBe(false);
    expect(calls[1]!.url.searchParams.get('cursor')).toBe('page-2');
    expect(calls[0]!.auth).toBe('Bearer test-token');
  });

  it('rechaza un cursor que no avanza en lugar de iterar sin fin', async () => {
    const { fetcher } = fakeFetch(() =>
      envelope([{ id: 'a'.repeat(32), ip: '203.0.113.8', comment: 'x' }], 'same'),
    );
    await expect(provider(fetcher).list()).rejects.toThrow('CLOUDFLARE_BLOCK_PROVIDER_FAILED');
  });

  it('borra con el cuerpo {items:[{id}]} y devuelve el operation_id asíncrono', async () => {
    const { fetcher, calls } = fakeFetch(() =>
      envelope({ operation_id: '4da8780eeb215e6cb7f48dd981c4ea02' }),
    );

    await expect(provider(fetcher).removeItem('a'.repeat(32))).resolves.toBe(
      '4da8780eeb215e6cb7f48dd981c4ea02',
    );
    expect(calls[0]!.method).toBe('DELETE');
    expect(calls[0]!.body).toEqual({ items: [{ id: 'a'.repeat(32) }] });
  });

  it('falla sin operation_id y ante success=false (p. ej. otra operación masiva pendiente)', async () => {
    const missing = fakeFetch(() => envelope({}));
    await expect(provider(missing.fetcher).removeItem('a'.repeat(32))).rejects.toThrow(
      'CLOUDFLARE_OPERATION_ID_MISSING',
    );

    const rejected = fakeFetch(
      () =>
        new Response(JSON.stringify({ success: false, errors: [{ code: 10000 }] }), {
          status: 409,
        }),
    );
    await expect(provider(rejected.fetcher).removeItem('a'.repeat(32))).rejects.toThrow(
      'CLOUDFLARE_BLOCK_PROVIDER_FAILED',
    );

    const notJson = fakeFetch(() => new Response('<html>bad gateway</html>', { status: 502 }));
    await expect(provider(notJson.fetcher).list()).rejects.toThrow(
      'CLOUDFLARE_BLOCK_PROVIDER_FAILED',
    );
  });

  it('traduce los estados documentados de la operación masiva', async () => {
    const states: Record<string, string> = {
      op1: 'pending',
      op2: 'running',
      op3: 'completed',
      op4: 'failed',
    };
    const { fetcher } = fakeFetch((call) =>
      envelope({
        id: call.url.pathname.split('/').pop(),
        status: states[call.url.pathname.split('/').pop()!],
      }),
    );
    const cf = provider(fetcher);
    await expect(cf.operation('op1')).resolves.toBe('pending');
    await expect(cf.operation('op2')).resolves.toBe('pending');
    await expect(cf.operation('op3')).resolves.toBe('complete');
    await expect(cf.operation('op4')).resolves.toBe('failed');
  });
});

describe('parseBlockMetadata', () => {
  it('acepta solo el marcador v1 y acota los campos', () => {
    expect(
      parseBlockMetadata(
        marker({ reason: 'r', source: 's', zoneName: 'example.test', alertId: '1732846800.123' }),
      ),
    ).toEqual({ reason: 'r', source: 's', zoneName: 'example.test', alertId: '1732846800.123' });
    expect(parseBlockMetadata('b89-soar:v2:xxx')).toBeUndefined();
    expect(parseBlockMetadata('b89-soar:v1:not-json')).toBeUndefined();
    expect(parseBlockMetadata(marker({ alertId: '<script>' }))?.alertId).toBeNull();
    expect(parseBlockMetadata(marker({ reason: 'x'.repeat(900) }))?.reason).toHaveLength(500);
  });

  it('valida la IP del elemento', () => {
    expect(isValidBlockIp('203.0.113.8')).toBe(true);
    expect(isValidBlockIp('2001:db8::1')).toBe(true);
    expect(isValidBlockIp('203.0.113.0/24')).toBe(false);
  });
});

describe('reconcileUnblock', () => {
  const requested = new Date('2026-11-30T03:00:00Z');
  const base = { updatedAt: requested, now: new Date(requested.getTime() + 60_000) };

  it('con operation_id solo concluye con el estado que informa Cloudflare', () => {
    expect(
      reconcileUnblock({
        ...base,
        operationId: 'op',
        providerState: 'complete',
        itemStillListed: true,
      }),
    ).toBe('unblocked');
    expect(
      reconcileUnblock({
        ...base,
        operationId: 'op',
        providerState: 'failed',
        itemStillListed: false,
      }),
    ).toBe('failed');
    expect(
      reconcileUnblock({
        ...base,
        operationId: 'op',
        providerState: 'pending',
        itemStillListed: false,
      }),
    ).toBeUndefined();
    expect(
      reconcileUnblock({
        ...base,
        operationId: 'op',
        providerState: undefined,
        itemStillListed: false,
      }),
    ).toBeUndefined();
  });

  it('sin operation_id confirma por ausencia y libera el reintento tras la gracia', () => {
    expect(
      reconcileUnblock({
        ...base,
        operationId: null,
        providerState: undefined,
        itemStillListed: false,
      }),
    ).toBe('unblocked');
    expect(
      reconcileUnblock({
        ...base,
        operationId: null,
        providerState: undefined,
        itemStillListed: true,
      }),
    ).toBeUndefined();
    expect(
      reconcileUnblock({
        operationId: null,
        providerState: undefined,
        itemStillListed: true,
        updatedAt: requested,
        now: new Date(requested.getTime() + UNCONFIRMED_DELETE_GRACE_MS),
      }),
    ).toBe('failed');
  });
});
