/**
 * Analista IA de punta a punta en memoria (HTTP real por inyección de Fastify, sin red ni
 * proveedor): alerta ingerida → trabajo → resolución determinista → expediente por GET →
 * informe. Más el listado MCP de las herramientas del analista.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import type { NestFastifyApplication } from '@nestjs/platform-fastify';
import type { InMemorySoc } from '@b89/soc';
import { normalizeWazuhAlert } from '@b89/telemetry/wazuh';

import { buildApi } from '../src/bootstrap.js';
import { buildInvestigationTools } from '../src/assistant/investigation-tools.js';
import { dispatchMcpRequest } from '../src/assistant/mcp-protocol.js';
import { buildSocTools } from '../src/assistant/soc-tools.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';

let application: NestFastifyApplication;
let runtime: SecOpsRuntime;
let stop: () => Promise<void>;
const IP = '10.20.9.9';

function server() {
  return application.getHttpAdapter().getInstance();
}

async function signIn(username: string) {
  const start = await server().inject({ method: 'GET', url: '/api/auth/start', remoteAddress: IP });
  const header = start.headers['set-cookie'];
  const flowCookie = (Array.isArray(header) ? header[0] : header)?.split(';', 1)[0] ?? '';
  const state = new URL(start.headers.location as string, 'http://local').searchParams.get('state');
  const authorize = await server().inject({
    method: 'GET',
    url: `/api/auth/local/authorize?state=${encodeURIComponent(state ?? '')}&username=${encodeURIComponent(username)}`,
    remoteAddress: IP,
    headers: { cookie: flowCookie },
  });
  const callback = new URL(authorize.headers.location as string, 'http://local');
  const response = await server().inject({
    method: 'POST',
    url: '/api/auth/callback',
    headers: { cookie: flowCookie, 'content-type': 'application/x-www-form-urlencoded' },
    payload: callback.searchParams.toString(),
    remoteAddress: IP,
  });
  const cookies = response.headers['set-cookie'];
  const list = Array.isArray(cookies) ? cookies : cookies ? [cookies as string] : [];
  const cookie = list.find((value) => value.startsWith('b89_session='))?.split(';', 1)[0] ?? '';
  const session = await server().inject({
    method: 'GET',
    url: '/api/auth/session',
    headers: { cookie },
    remoteAddress: IP,
  });
  const csrf = JSON.parse(session.body).csrfToken as string;
  return { read: { cookie }, write: { cookie, 'x-csrf-token': csrf } };
}

function securityEvent(recordId: string) {
  return {
    schemaVersion: '1.0.0',
    recordId,
    eventUid: `siem-b89-lab:alerts:${recordId}`,
    eventUidType: 'native',
    kind: 'alert',
    occurredAt: new Date(Date.now() - 60_000).toISOString(),
    observedAt: new Date(Date.now() - 59_000).toISOString(),
    receivedAt: new Date(Date.now() - 58_000).toISOString(),
    source: {
      kind: 'siem',
      vendor: 'Wazuh, Inc.',
      product: 'Wazuh',
      dataset: 'alerts',
      instanceId: 'siem-b89-lab',
      nativeEventId: recordId,
    },
    tenant: { id: runtime.tenantId },
    severity: {
      normalized: 'critical',
      score: 95,
      originalValue: 14,
      originalLabel: 'critical',
      originalScale: 'wazuh-level-0-15',
      mappingId: 'b89.wazuh.severity',
      mappingVersion: '1.0.0',
    },
    category: ['intrusion_detection'],
    outcome: 'success',
    action: 'alert.created',
    entities: {
      identities: [{ kind: 'user', id: 'identity-1', principal: 'jperez@b89.example' }],
      resources: [{ kind: 'host', id: 'host-1', name: 'srv-app-01.b89.local', type: 'endpoint' }],
    },
    detection: {
      rule: {
        id: '5716',
        name: 'Acceso sospechoso',
        version: '1',
        provider: 'wazuh',
        groups: ['authentication_failed'],
      },
    },
    raw: { ref: `raw:${recordId}`, sha256: 'a'.repeat(64), mediaType: 'application/json', sizeBytes: 1024 },
    provenance: {
      connector: 'b89-wazuh-indexer',
      connectorVersion: '1.0.0',
      parserVersion: '1.0.0',
      mappingVersion: '1.0.0',
      timestampQuality: 'source',
      ingestionPath: [
        { kind: 'collector', vendor: 'Wazuh, Inc.', product: 'Wazuh', instanceId: 'siem-b89-lab' },
        { kind: 'adapter', vendor: 'B89', product: 'B89 SecOps' },
      ],
    },
  };
}

beforeAll(async () => {
  // Analista activo sin techo diario: todo se resuelve sin modelo (no hay llamadas al proveedor).
  const built = await buildApi(
    { B89_PROFILE: 'test', B89_ANALYST_ENABLED: 'true', AWS_REGION: 'us-east-1',
      B89_SOC_CASE_FIELD_REVEAL: 'true', B89_ENTITY_REF_KEY: 'synthetic-entity-reference-for-test-suite' },
    () => {},
  );
  application = built.application;
  runtime = built.runtime;
  stop = built.stop;
  await application.init();
  await server().ready();
  runtime.detectionContext = {
    privilegedIdentities: new Set(['jperez@b89.example']),
    criticalAssets: new Set(['host-1']),
  };
});

afterAll(async () => {
  await stop();
});

describe('Analista IA de punta a punta (memoria)', () => {
  it('alerta ingerida → trabajo → resolución determinista → expediente y informe', async () => {
    const admin = await signIn('admin@b89.example');
    const analyst = await signIn('analista@b89.example');

    // Apagado en ajustes: la consola ve el estado y la revisión 0.
    const initial = await server().inject({
      method: 'GET',
      url: '/api/ai-investigations/settings',
      headers: admin.read,
      remoteAddress: IP,
    });
    expect(initial.statusCode).toBe(200);
    const view = JSON.parse(initial.body);
    expect(view).toMatchObject({ canConfigure: true, settings: { enabled: false, revision: 0 } });

    const { revision: _r, updatedAt: _u, updatedBy: _b, ...current } = view.settings;
    const { maxImmediatePerHour: _m, ...review } = current.review;
    const saved = await server().inject({
      method: 'PUT',
      url: '/api/ai-investigations/settings',
      headers: { ...admin.write, 'content-type': 'application/json' },
      payload: { settings: { ...current, review, enabled: true, mode: 'assisted' }, expectedRevision: 0 },
      remoteAddress: IP,
    });
    expect(saved.statusCode).toBe(200);
    expect(JSON.parse(saved.body)).toMatchObject({ canConfigure: true, settings: { revision: 1, mode: 'assisted' } });

    // El analista no puede configurar.
    const denied = await server().inject({
      method: 'PUT',
      url: '/api/ai-investigations/settings',
      headers: { ...analyst.write, 'content-type': 'application/json' },
      payload: { settings: current, expectedRevision: 1 },
      remoteAddress: IP,
    });
    expect(denied.statusCode).toBe(404);

    const ingested = await server().inject({
      method: 'POST',
      url: '/api/ingest/security-events',
      payload: securityEvent('01890f47-7abc-7def-8abc-00000000ae01'),
      remoteAddress: IP,
    });
    expect(ingested.statusCode, ingested.body).toBeLessThan(300);
    await new Promise((resolve) => setTimeout(resolve, 20));

    const listed = await server().inject({
      method: 'GET',
      url: '/api/ai-investigations?pageSize=10',
      headers: analyst.read,
      remoteAddress: IP,
    });
    expect(listed.statusCode).toBe(200);
    const page = JSON.parse(listed.body);
    expect(page.items).toHaveLength(1);
    expect(page.items[0]).toMatchObject({ status: 'queued', trigger: 'system' });

    expect(await runtime.analyst!.runOnce()).toBe('processed');

    const detail = await server().inject({
      method: 'GET',
      url: `/api/ai-investigations/${page.items[0].id}`,
      headers: analyst.read,
      remoteAddress: IP,
    });
    expect(detail.statusCode).toBe(200);
    const run = JSON.parse(detail.body).run;
    expect(run).toMatchObject({ inference: 'none', mode: 'assisted' });
    expect(['completed', 'partial', 'requires_review']).toContain(run.status);
    expect(run.result.deterministic.reasons).toContain('INFERENCE_DISABLED');
    expect(run.invocations).toEqual([]);
    expect(run.events.length).toBeGreaterThan(3);
    expect(JSON.stringify(run)).not.toContain('jperez@b89.example');

    const fieldsPath = '/api/ai-investigations/' + run.id + '/private-fields';
    const manifest = await server().inject({ method: 'GET', url: fieldsPath, headers: admin.read, remoteAddress: IP });
    expect(manifest.statusCode, manifest.body).toBe(200);
    expect(manifest.body).not.toContain('jperez');
    const { refs, revision } = JSON.parse(manifest.body);
    expect(refs[0]).toMatch(/^ent_/);
    const payload = { ref: refs[0], reason: 'verify_identity', expectedRevision: revision };
    const reveal = (headers: Record<string, string>, changes = {}) => server().inject({
      method: 'POST', url: fieldsPath + '/reveal', headers, remoteAddress: IP, payload: { ...payload, ...changes },
    });
    expect((await reveal(analyst.write)).statusCode).toBe(404);
    expect((await reveal(admin.read)).statusCode).toBe(403);
    expect((await reveal(admin.write, { reason: '' })).statusCode).toBe(422);
    expect((await reveal(admin.write, { expectedRevision: revision + 1 })).statusCode).toBe(409);
    expect((await reveal(admin.write, { ref: 'ent_other' })).statusCode).toBe(404);
    const failedWrite = vi.spyOn(runtime.audit, 'append').mockRejectedValueOnce(new Error('synthetic audit outage'));
    try {
      const deniedField = await reveal(admin.write);
      expect(deniedField.statusCode).toBeGreaterThanOrEqual(500);
      expect(deniedField.body).not.toContain('jperez');
    } finally { failedWrite.mockRestore(); }
    const field = await reveal(admin.write);
    expect(field.statusCode, field.body).toBe(200);
    expect(JSON.parse(field.body).value).toBe('jperez@b89.example');
    expect(field.headers['cache-control']).toContain('no-store');

    const report = await server().inject({
      method: 'GET',
      url: `/api/ai-investigations/${run.id}/report`,
      headers: analyst.read,
      remoteAddress: IP,
    });
    expect(report.statusCode).toBe(200);
    const body = JSON.parse(report.body).report;
    expect(body.filename).toBe(`expediente-analista-${run.id}.md`);
    expect(body.markdown).toContain('# Expediente del Analista IA');

    const budget = await server().inject({
      method: 'GET',
      url: '/api/ai-investigations/budget',
      headers: analyst.read,
      remoteAddress: IP,
    });
    expect(JSON.parse(budget.body)).toMatchObject({
      enabled: true,
      mode: 'assisted',
      inferenceEnabled: false,
      billing: 'not_connected',
      runs: { withoutInference: 1 },
    });

    // En modo asistido la alerta no cambió.
    const alert = [...(runtime.soc as InMemorySoc).alertRows.values()][0]!;
    expect(alert.status).toBe('new');

    for (const { provider, ruleId, title } of [
      { provider: 'jira', ruleId: '102059', title: 'B89 Jira: cambios administrativos repetidos' },
      { provider: 'bitbucket', ruleId: '102032', title: 'B89 Bitbucket: repositorio expuesto' },
    ]) {
      const at = new Date().toISOString();
      const result = normalizeWazuhAlert(
        {
          record: {
            sourceRecordId: `synthetic-${provider}`,
            dataset: 'alerts',
            collectedAt: at,
            raw: {
              timestamp: at,
              rule: {
                id: ruleId,
                level: 12,
                description: title,
                groups: ['b89_provider', provider],
              },
              data: { b89: { vendor: provider } },
            },
          },
          raw: {
            ref: `raw:synthetic-${provider}`,
            sha256: 'a'.repeat(64),
            mediaType: 'application/json',
            sizeBytes: 1024,
          },
        },
        {
          tenantId: runtime.tenantId,
          instanceId: 'siem-b89-lab',
          connector: 'b89-wazuh-indexer',
          connectorVersion: '1.0.0',
          receivedAt: new Date(at),
        },
      );
      expect(result.status).toBe('normalized');
      if (result.status !== 'normalized') continue;
      const response = await server().inject({
        method: 'POST',
        url: '/api/ingest/security-events',
        payload: result.event,
        remoteAddress: IP,
      });
      expect(response.statusCode, response.body).toBeLessThan(300);
    }
    await expect
      .poll(async () => {
        const response = await server().inject({
          method: 'GET',
          url: '/api/ai-investigations?pageSize=10',
          headers: analyst.read,
          remoteAddress: IP,
        });
        return JSON.parse(response.body).items.filter(
          (item: { status: string }) => item.status === 'queued',
        );
      })
      .toHaveLength(2);
    expect([...(runtime.soc as InMemorySoc).alertRows.values()].map((item) => item.title)).toEqual(
      expect.arrayContaining([
        expect.stringContaining('B89 Jira:'),
        expect.stringContaining('B89 Bitbucket:'),
      ]),
    );
  });
});

describe('herramientas MCP del analista', () => {
  const get = async () => ({ status: 200, body: { items: [] } });

  it.each([
    ['jira', 'B89 Jira: acceso admin a Bitbucket', '102052'],
    ['bitbucket', 'B89 Bitbucket: repositorio Jira expuesto', '102032'],
  ])('Bunny encuentra alertas de %s por proveedor', async (provider, title, id) => {
    const read = async () => ({
      status: 200,
      body: {
        items: [{ id: 'atlassian-alert', title, priority: 'P1', status: 'new', ruleId: id }],
      },
    });
    const tool = buildInvestigationTools(read, new Set(['alerts.read'])).find(
      (item) => item.name === 'find_alerts',
    );
    expect(await tool?.run({ provider })).toMatchObject({
      ok: true,
      data: { matched: 1, byProvider: { [provider]: 1 }, items: [{ provider, title }] },
    });
  });

  it('se ofrecen según capacidad y start_investigation no es de solo lectura', async () => {
    const reader = buildSocTools(get, { roles: [], capabilities: ['investigations.read'] }, {
      startInvestigation: async () => ({ ok: true, data: {} }),
    });
    const names = reader.map((tool) => tool.name);
    expect(names).toEqual(
      expect.arrayContaining(['list_investigations', 'get_investigation_run', 'get_investigation_report']),
    );
    expect(names).not.toContain('start_investigation');

    const runner = buildSocTools(
      get,
      { roles: [], capabilities: ['investigations.read', 'investigations.run'] },
      { startInvestigation: async (alertId) => ({ ok: true, data: { alertId } }) },
    );
    const listing = (await dispatchMcpRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, runner)) as {
      result: { tools: { name: string; description: string; annotations: { readOnlyHint: boolean } }[] };
    };
    const start = listing.result.tools.find((tool) => tool.name === 'start_investigation')!;
    expect(start.annotations.readOnlyHint).toBe(false);
    expect(start.description).toMatch(/confirmación explícita/u);
    expect(listing.result.tools.find((tool) => tool.name === 'get_investigation_run')?.annotations.readOnlyHint).toBe(true);
    const called = (await dispatchMcpRequest(
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'start_investigation', arguments: { alertId: 'abc-1' } } },
      runner,
    )) as { result: { content: { text: string }[] } };
    expect(JSON.parse(called.result.content[0]!.text)).toEqual({ alertId: 'abc-1' });

    const none = buildSocTools(get, { roles: [], capabilities: ['alerts.read'] });
    expect(none.map((tool) => tool.name)).not.toContain('list_investigations');
  });
});
