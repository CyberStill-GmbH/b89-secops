/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
  dlpInvestigateQuery,
  normalizeDlpInvestigateFilters,
  parseDlpInvestigation,
} from './dlp_investigate';

describe('DLP · Investigar', () => {
  it('acepta solo valores acotados: nunca sintaxis de consulta ni comodines del navegador', () => {
    const filters = normalizeDlpInvestigateFilters({
      window: '24h',
      host: 'PC-ANA',
      detector: 'B89_CRED_GITHUB_TOKEN',
      file: 'clientes',
      extension: '.XLSX',
      sha256: 'A'.repeat(64),
      page: '3',
    });
    expect(filters).toMatchObject({ window: '24h', host: 'PC-ANA', detector: 'B89_CRED_GITHUB_TOKEN', file: 'clientes', extension: '.xlsx', sha256: 'a'.repeat(64), page: 3 });
    const hostile = normalizeDlpInvestigateFilters({
      window: '999d',
      host: 'PC-1 OR *',
      detector: '*',
      file: '*" OR 1=1',
      extension: 'exe',
      sha256: 'xyz',
      page: '9999',
    });
    expect(hostile).toMatchObject({ window: '7d', host: null, detector: null, file: null, extension: null, sha256: null, page: 20 });
  });

  it('la búsqueda por archivo busca el literal en el nombre y en la ruta, sin distinguir mayúsculas', () => {
    const query = dlpInvestigateQuery(normalizeDlpInvestigateFilters({ file: 'Nómina', host: 'PC-1', window: '1h' }));
    const text = JSON.stringify(query);
    expect(text).toContain('"data.file_name":{"value":"*Nómina*","case_insensitive":true}');
    expect(text).toContain('"data.file_path":{"value":"*Nómina*","case_insensitive":true}');
    expect(text).toContain('"gte":"now-1h"');
    expect(text).toContain('"fixed_interval":"5m"');
    expect(text).toContain('"agent.name":"PC-1"');
  });

  it('lee la evidencia enmascarada y los rankings; un agente anterior no trae ruta', () => {
    const filters = normalizeDlpInvestigateFilters({});
    const parsed = parseDlpInvestigation(filters, {
      hits: {
        total: { value: 2 },
        hits: [
          {
            _id: 'a1',
            _source: {
              timestamp: '2026-12-14T18:00:00.000Z',
              agent: { name: 'PC-ANA', id: '014' },
              rule: { id: '101111', level: 8 },
              data: {
                yara_rule_id: 'B89_CRED_GITHUB_TOKEN',
                file_name: '.env',
                file_path: 'C:\\Users\\ana\\proyecto\\.env',
                file_directory: 'C:\\Users\\ana\\proyecto',
                file_sha256: 'b'.repeat(64),
                match_line: '4',
                match_count: '1',
                match_excerpt: 'TOKEN=[ghp_••••••••••••AB]',
              },
            },
          },
          { _id: 'a2', _source: { timestamp: '2026-12-14T17:00:00.000Z', agent: { name: 'PC-OLD' }, rule: { id: '101110' }, data: { yara_rule_id: 'B89_PII_PERU_DNI_CONTEXTUAL', file_extension: '.txt' } } },
        ],
      },
      aggregations: {
        hosts: { buckets: [{ key: 'PC-ANA', doc_count: 1 }, { key: 'PC-OLD', doc_count: 1 }] },
        directories: { buckets: [{ key: 'C:\\Users\\ana\\proyecto', doc_count: 1 }] },
        uniqueFiles: { value: 2 },
        affectedHosts: { value: 2 },
        timeline: { buckets: [{ key: 1, key_as_string: '2026-12-14T17:00:00.000Z', doc_count: 1 }] },
      },
    });
    expect(parsed.total).toBe(2);
    expect(parsed.hits[0]).toMatchObject({ fileName: '.env', matchLine: 4, matchExcerpt: 'TOKEN=[ghp_••••••••••••AB]', directory: 'C:\\Users\\ana\\proyecto' });
    expect(parsed.hits[1]).toMatchObject({ filePath: null, matchExcerpt: null, extension: '.txt' });
    expect(parsed.byDirectory[0]).toEqual({ key: 'C:\\Users\\ana\\proyecto', count: 1 });
    expect(parsed.affectedHosts).toBe(2);
  });
});
