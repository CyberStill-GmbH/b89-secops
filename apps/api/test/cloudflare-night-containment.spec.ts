/**
 * Contención nocturna de Cloudflare (docs/detection-engineering/16): contrato con la API de listas
 * de Cloudflare y reglas puras de admisión (IP pública exacta, ventana de Lima, despacho válido).
 */

import { describe, expect, it } from 'vitest';

import {
  CloudflareNightContainmentService,
  CloudflareNightProvider,
  cloudflareBlockConfigError,
  isLimaContainmentWindow,
  isPublicExactIp,
  overlappingCloudflareLists,
  validateNightDispatch,
  type NightContainmentDispatch,
  type NightContainmentLease,
  type NightContainmentStore,
} from '../src/runtime/cloudflare-night-containment.js';

interface Call {
  readonly url: URL;
  readonly method: string;
  readonly body: unknown;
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
    const call: Call = {
      url: new URL(String(input)),
      method: init?.method ?? 'GET',
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(call);
    return responder(call);
  }) as typeof fetch;
  return { fetcher, calls };
}

const ACCOUNT = '0123456789abcdef0123456789abcdef';
const TEMP_LIST = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const EXCLUSION_LIST = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

function provider(fetcher: typeof fetch): CloudflareNightProvider {
  return new CloudflareNightProvider({
    token: 'test-token',
    accountId: ACCOUNT,
    zoneId: 'zone',
    temporaryListId: TEMP_LIST,
    exclusionListId: EXCLUSION_LIST,
    wafRuleId: 'rule',
    fetcher,
  });
}

describe('CloudflareNightProvider', () => {
  it('pagina las exclusiones con cursor y per_page=500 (sin page)', async () => {
    const { fetcher, calls } = fakeFetch((call) =>
      call.url.searchParams.get('cursor') === 'next'
        ? envelope([{ id: '2', ip: '8.8.4.0/24', comment: 'category=provider' }])
        : envelope([{ id: '1', ip: '1.1.1.1', comment: 'category=payment' }], 'next'),
    );

    await expect(provider(fetcher).isAllowlisted('8.8.4.4')).resolves.toBe(true);
    expect(calls).toHaveLength(2);
    expect(calls[0]!.url.pathname).toBe(
      `/client/v4/accounts/${ACCOUNT}/rules/lists/${EXCLUSION_LIST}/items`,
    );
    expect(calls[0]!.url.searchParams.get('per_page')).toBe('500');
    expect(calls[0]!.url.searchParams.has('page')).toBe(false);
    expect(calls[1]!.url.searchParams.get('cursor')).toBe('next');
  });

  it('falla cerrado si el cursor no avanza o la respuesta no es JSON', async () => {
    const loop = fakeFetch(() => envelope([{ id: '1', ip: '1.1.1.1' }], 'same'));
    await expect(provider(loop.fetcher).isAllowlisted('9.9.9.9')).rejects.toThrow(
      'CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR',
    );
    const html = fakeFetch(() => new Response('<html>502</html>', { status: 502 }));
    await expect(provider(html.fetcher).isAllowlisted('9.9.9.9')).rejects.toThrow(
      'CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR',
    );
  });

  it('agrega con array y retira con {items:[{id}]} sobre la lista temporal', async () => {
    const { fetcher, calls } = fakeFetch(() => envelope({ operation_id: 'op-1' }));
    const cf = provider(fetcher);

    await expect(cf.add('8.8.8.8', 'b89-night-soar:v1:x')).resolves.toBe('op-1');
    await expect(cf.remove('c'.repeat(32))).resolves.toBe('op-1');

    expect(calls.map((call) => [call.method, call.url.pathname])).toEqual([
      ['POST', `/client/v4/accounts/${ACCOUNT}/rules/lists/${TEMP_LIST}/items`],
      ['DELETE', `/client/v4/accounts/${ACCOUNT}/rules/lists/${TEMP_LIST}/items`],
    ]);
    expect(calls[0]!.body).toEqual([{ ip: '8.8.8.8', comment: 'b89-night-soar:v1:x' }]);
    expect(calls[1]!.body).toEqual({ items: [{ id: 'c'.repeat(32) }] });
  });
});

describe('overlappingCloudflareLists', () => {
  it('exige listas distintas para consola, contención nocturna y exclusiones', () => {
    expect(overlappingCloudflareLists({})).toBeUndefined();
    expect(
      overlappingCloudflareLists({
        B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID: 'a',
        B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID: 'b',
        B89_CLOUDFLARE_EXCLUSION_LIST_ID: 'c',
      }),
    ).toBeUndefined();
    expect(
      overlappingCloudflareLists({
        B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID: 'a',
        B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID: 'A ',
      }),
    ).toBe('B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID/B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID');
    expect(
      overlappingCloudflareLists({
        B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID: 'x',
        B89_CLOUDFLARE_EXCLUSION_LIST_ID: 'x',
      }),
    ).toBe('B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID/B89_CLOUDFLARE_EXCLUSION_LIST_ID');
  });
});

describe('cloudflareBlockConfigError', () => {
  it('la lista de consola es opcional: token y cuenta bastan para la contención nocturna', () => {
    expect(cloudflareBlockConfigError({})).toBeUndefined();
    expect(
      cloudflareBlockConfigError({
        B89_CLOUDFLARE_RESPONSE_TOKEN: 't',
        B89_CLOUDFLARE_ACCOUNT_ID: 'a',
        B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID: 'n',
      }),
    ).toBeUndefined();
    expect(
      cloudflareBlockConfigError({
        B89_CLOUDFLARE_RESPONSE_TOKEN: 't',
        B89_CLOUDFLARE_ACCOUNT_ID: 'a',
        B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID: 'l',
      }),
    ).toBeUndefined();
  });

  it('una lista de consola sin token o cuenta es un error de configuración', () => {
    expect(cloudflareBlockConfigError({ B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID: 'l' })).toMatch(
      /^CONFIG_REQUIRED_VALUE_MISSING/u,
    );
    expect(
      cloudflareBlockConfigError({
        B89_CLOUDFLARE_RESPONSE_TOKEN: 't',
        B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID: 'l',
      }),
    ).toMatch(/^CONFIG_REQUIRED_VALUE_MISSING/u);
  });
});

describe('reglas de admisión', () => {
  it('solo acepta IP pública exacta', () => {
    expect(isPublicExactIp('8.8.8.8')).toBe(true);
    expect(isPublicExactIp('2606:4700:4700::1111')).toBe(true);
    for (const value of [
      '10.0.0.1',
      '192.168.1.1',
      '127.0.0.1',
      '203.0.113.9',
      '8.8.8.0/24',
      '2001:db8::1',
      'not-an-ip',
    ]) {
      expect(isPublicExactIp(value), value).toBe(false);
    }
  });

  it('ventana [20:00, 08:00) en America/Lima (UTC-5)', () => {
    expect(isLimaContainmentWindow(new Date('2026-11-30T00:59:59Z'))).toBe(false); // 19:59:59
    expect(isLimaContainmentWindow(new Date('2026-11-30T01:00:00Z'))).toBe(true); // 20:00
    expect(isLimaContainmentWindow(new Date('2026-11-30T05:00:00Z'))).toBe(true); // 00:00
    expect(isLimaContainmentWindow(new Date('2026-11-30T12:59:59Z'))).toBe(true); // 07:59:59
    expect(isLimaContainmentWindow(new Date('2026-11-30T13:00:00Z'))).toBe(false); // 08:00
  });

  it('valida regla, evidencia, zona, IP y frescura del despacho', () => {
    const now = new Date('2026-11-30T03:00:00Z');
    const valid: NightContainmentDispatch = {
      alertRef: '1764471600.1234',
      executionKey: 'exec-1',
      ruleId: 101517,
      sourceIp: '8.8.8.8',
      eventTimestamp: '2026-11-30T02:55:00Z',
      zoneRef: 'zone',
      pathRef: `sha256:${'a'.repeat(64)}`,
      ruleRef: '101516',
      evidenceCount: 15,
      evidenceWindowSeconds: 120,
      attackClass: 'sensitive_path_scan',
    };
    expect(validateNightDispatch(valid, now, 'zone')).toBeUndefined();
    expect(validateNightDispatch({ ...valid, ruleId: 101513 }, now, 'zone')).toBe(
      'rule_or_evidence_mismatch',
    );
    expect(validateNightDispatch({ ...valid, evidenceCount: 14 }, now, 'zone')).toBe(
      'rule_or_evidence_mismatch',
    );
    expect(validateNightDispatch({ ...valid, pathRef: '/.env' }, now, 'zone')).toBe(
      'evidence_reference_invalid',
    );
    expect(validateNightDispatch({ ...valid, sourceIp: '10.0.0.1' }, now, 'zone')).toBe(
      'zone_or_ip_invalid',
    );
    expect(validateNightDispatch(valid, now, 'other-zone')).toBe('zone_or_ip_invalid');
    expect(validateNightDispatch({ ...valid, alertRef: 'a\u0000b' }, now, 'zone')).toBe(
      'reference_invalid',
    );
    expect(
      validateNightDispatch({ ...valid, eventTimestamp: '2026-11-30T02:39:59Z' }, now, 'zone'),
    ).toBe('event_stale');
    expect(
      validateNightDispatch({ ...valid, eventTimestamp: '2026-11-30T03:01:00Z' }, now, 'zone'),
    ).toBe('event_stale');
  });
});

describe('readiness: categorías de exclusión', () => {
  const zoneRules = {
    rules: [
      {
        id: 'rule',
        action: 'block',
        enabled: true,
        expression: '(ip.src in $night and not ip.src in $exclusions)',
      },
    ],
  };
  function readinessFetch(comments: readonly string[]) {
    return fakeFetch((call) => {
      const path = call.url.pathname;
      if (path.endsWith('/entrypoint')) return envelope(zoneRules);
      if (path.endsWith(`/lists/${TEMP_LIST}`))
        return envelope({ id: TEMP_LIST, name: 'night', kind: 'ip' });
      if (path.endsWith(`/lists/${EXCLUSION_LIST}`))
        return envelope({ id: EXCLUSION_LIST, name: 'exclusions', kind: 'ip' });
      if (path.endsWith(`/lists/${EXCLUSION_LIST}/items`))
        return envelope(
          comments.map((comment, i) => ({ id: String(i), ip: `8.8.${i}.0/24`, comment })),
        );
      return envelope([]);
    }).fetcher;
  }

  it('exige customer, provider y admin; payment y scanner son opcionales', async () => {
    await expect(
      provider(
        readinessFetch(['category=customer', 'category=provider;src=x', 'category=admin']),
      ).readiness(),
    ).resolves.toMatchObject({ ready: true });
    await expect(
      provider(readinessFetch(['category=customer', 'category=provider'])).readiness(),
    ).rejects.toThrow('CLOUDFLARE_CONTAINMENT_EXCLUSION_CATEGORIES_INCOMPLETE');
  });
});

describe('liberación manual de un bloqueo nocturno', () => {
  const at = new Date('2026-12-01T03:00:00Z');
  function lease(overrides: Partial<NightContainmentLease> = {}): NightContainmentLease {
    return {
      tenantId: 't',
      ip: '8.8.8.8',
      executionKey: 'k',
      comment: 'b89-night-soar:v1:x',
      itemId: 'item-1',
      addOperationId: 'op-add',
      removeOperationId: null,
      status: 'active',
      revision: 3,
      startedAt: new Date(at.getTime() - 10 * 60_000),
      expiresAt: new Date(at.getTime() + 50 * 60_000),
      hardExpiresAt: new Date(at.getTime() + 230 * 60_000),
      updatedAt: at,
      ...overrides,
    };
  }
  function service(current: NightContainmentLease | undefined) {
    const updates: unknown[] = [];
    const audits: string[] = [];
    const store = {
      lease: async () => current,
      updateLease: async (input: { expectedRevision: number; expiresAt: Date; status: string }) => {
        updates.push(input);
        return current && input.expectedRevision === current.revision
          ? { ...current, ...input, revision: current.revision + 1 }
          : undefined;
      },
      leasesToReconcile: async () => [],
      recentLeases: async () => (current ? [{ ...current, alertRef: null }] : []),
    } as unknown as NightContainmentStore;
    const svc = new CloudflareNightContainmentService({
      tenantId: 't',
      zoneId: 'zone',
      provider: {} as CloudflareNightProvider,
      store,
      clock: () => at,
      audit: async (input) => {
        audits.push(input.action);
      },
    });
    return { svc, updates, audits };
  }

  it('adelanta el vencimiento a ahora con la revisión esperada y lo audita', async () => {
    const { svc, updates, audits } = service(lease());
    await expect(svc.requestRelease('8.8.8.8', 3)).resolves.toBe('release_scheduled');
    expect(updates).toEqual([
      expect.objectContaining({
        expectedRevision: 3,
        status: 'active',
        expiresAt: at,
        itemId: 'item-1',
      }),
    ]);
    expect(audits).toEqual(['cloudflare.night_containment.release_requested']);
  });

  it('rechaza revisiones viejas y bloqueos que no están activos sin tocar nada', async () => {
    const stale = service(lease());
    await expect(stale.svc.requestRelease('8.8.8.8', 2)).resolves.toBe('conflict');
    expect(stale.updates).toEqual([]);
    const removing = service(lease({ status: 'removing' }));
    await expect(removing.svc.requestRelease('8.8.8.8', 3)).resolves.toBe('not_active');
    const missing = service(undefined);
    await expect(missing.svc.requestRelease('8.8.8.8', 1)).resolves.toBe('not_active');
  });

  it('el modelo de lectura recupera la alerta desde el comentario si falta el despacho', async () => {
    const { svc } = service(lease());
    const [row] = await svc.leases();
    expect(row).toMatchObject({ ip: '8.8.8.8', alertRef: 'unknown' });
  });
});
