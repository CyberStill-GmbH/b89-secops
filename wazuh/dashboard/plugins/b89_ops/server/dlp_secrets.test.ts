/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { readDlpSecretInventory } from './dlp_secrets';
import type { SearchClient } from './overview';

describe('ruta de secretos DLP del servidor del plugin', () => {
  it('sin equipo no consulta; con equipo usa wazuh-alerts-* y un 403 es «forbidden»', async () => {
    const calls: unknown[] = [];
    const ok: SearchClient = { search: async (params) => { calls.push(params); return { body: { hits: { total: 0, hits: [] } } }; } };
    expect(await readDlpSecretInventory(ok, { host: null, window: '7d' })).toMatchObject({ readable: 'ok', secrets: [] });
    expect(calls).toHaveLength(0);
    expect(await readDlpSecretInventory(ok, { host: 'PC-1', window: '7d' })).toMatchObject({ readable: 'ok', total: 0 });
    expect(calls[0]).toMatchObject({ index: 'wazuh-alerts-*' });
    const denied: SearchClient = { search: async () => { throw Object.assign(new Error('no'), { statusCode: 403 }); } };
    expect((await readDlpSecretInventory(denied, { host: 'PC-1', window: '7d' })).readable).toBe('forbidden');
  });
});
