/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { readDlpFindings } from './dlp_findings';
import type { SearchClient } from './overview';

const NOW = new Date('2026-11-23T12:00:00.000Z');

const client = (impl: SearchClient['search']): SearchClient & { calls: unknown[] } => {
  const calls: unknown[] = [];
  return {
    calls,
    search: (params) => {
      calls.push(params);
      return impl(params);
    },
  };
};

describe('ruta de hallazgos DLP del servidor del plugin', () => {
  it('consulta wazuh-alerts-* con la identidad recibida y devuelve el contrato con resultados', async () => {
    const user = client(async () => ({ body: { hits: { total: { value: 2 }, hits: [] }, aggregations: {} } }));
    const findings = await readDlpFindings(user, '24h', NOW);
    expect(user.calls).toHaveLength(1);
    expect(user.calls[0]).toMatchObject({ index: 'wazuh-alerts-*' });
    expect(findings).toMatchObject({ outcome: 'results', readable: 'ok', total: 2, queriedAt: NOW.toISOString() });
  });

  it('una consulta correcta sin eventos es «empty», la única que permite «Sin hallazgos»', async () => {
    const findings = await readDlpFindings(
      client(async () => ({ body: { hits: { total: 0, hits: [] } } })),
      '7d',
      NOW,
    );
    expect(findings).toMatchObject({ outcome: 'empty', readable: 'ok', total: 0 });
  });

  it('403 del índice es «forbidden» (sesión sin permiso de lectura del SIEM)', async () => {
    const findings = await readDlpFindings(
      client(async () => Promise.reject(Object.assign(new Error('denied'), { statusCode: 403 }))),
      '7d',
      NOW,
    );
    expect(findings).toMatchObject({ outcome: 'forbidden', readable: 'forbidden', total: 0, hostsDistinct: null });
  });

  it('401 en meta también es «forbidden»; 500, red y cuerpo inválido son «error»', async () => {
    const unauthorized = await readDlpFindings(
      client(async () => Promise.reject({ meta: { statusCode: 401 } })),
      '7d',
      NOW,
    );
    expect(unauthorized.outcome).toBe('forbidden');
    const failed = await readDlpFindings(
      client(async () => Promise.reject(Object.assign(new Error('boom'), { statusCode: 500 }))),
      '7d',
      NOW,
    );
    expect(failed.outcome).toBe('error');
    const network = await readDlpFindings(client(async () => Promise.reject(new Error('ECONNRESET'))), '7d', NOW);
    expect(network.outcome).toBe('error');
    const invalid = await readDlpFindings(client(async () => ({ body: '<html>' })), '7d', NOW);
    expect(invalid).toMatchObject({ outcome: 'error', readable: 'error' });
  });
});
