import { describe, expect, it } from 'vitest';

import { collectProjection, productCapabilities } from '../src/assistant/report-projection.js';
import type { ReportTableSection } from '../src/assistant/reports-client.js';
import type { InternalGet } from '../src/assistant/soc-tools.js';

const PERIOD = {
  from: '2026-11-16T05:00:00.000Z',
  to: '2026-11-23T05:00:00.000Z',
};

function tableRows(section: unknown): readonly Record<string, unknown>[] {
  return (section as ReportTableSection).rows;
}

describe('proyección determinista de productos de informes', () => {
  it('calcula precisión solo con revisiones de autocierres y no expone filas operativas', async () => {
    const get: InternalGet = async (path) => {
      if (path.startsWith('/api/alerts')) {
        return {
          status: 200,
          body: {
            items: [
              { id: 'alert-secret', title: 'Entidad privada', priority: 'P1', status: 'new' },
              { id: 'alert-p4', priority: 'P4', status: 'new' },
            ],
            totalCount: 2,
          },
        };
      }
      if (path.startsWith('/api/learning/decisions')) {
        return {
          status: 200,
          body: {
            items: [
              { id: 'decision-close', appliedAction: 'AUTO_CLOSE', at: '2026-11-20T12:00:00Z' },
              { id: 'decision-other', appliedAction: 'NONE', at: '2026-11-20T12:00:00Z' },
            ],
            totalCount: 2,
          },
        };
      }
      if (path.startsWith('/api/learning/reviews')) {
        return {
          status: 200,
          body: {
            items: [
              {
                decisionId: 'decision-close',
                status: 'agreed',
                resolvedAt: '2026-11-21T12:00:00Z',
              },
              {
                decisionId: 'decision-other',
                status: 'disagreed',
                resolvedAt: '2026-11-21T12:00:00Z',
              },
            ],
            totalCount: 2,
          },
        };
      }
      throw new Error('unexpected_path');
    };

    const result = await collectProjection({
      kind: 'weekly',
      period: PERIOD,
      cutoff: PERIOD.to,
      get,
    });
    const rows = tableRows(result.sections[0]);
    expect(rows.find((row) => row['metric'] === 'Autocierres aplicados')?.['value']).toBe(1);
    expect(rows.find((row) => row['metric'] === 'Revisiones adjudicadas')?.['value']).toBe(1);
    expect(rows.find((row) => row['metric'] === 'Precisión observada')?.['value']).toBe('100.0 %');
    expect(JSON.stringify(result)).not.toContain('alert-secret');
    expect(JSON.stringify(result)).not.toContain('Entidad privada');
  });

  it('marca truncada una lista de aprendizaje limitada por el API', async () => {
    const get: InternalGet = async (path) => {
      if (path.startsWith('/api/alerts')) {
        return { status: 200, body: { items: [], totalCount: 0 } };
      }
      if (path.startsWith('/api/learning/decisions')) {
        return { status: 200, body: { items: [], totalCount: 201 } };
      }
      return { status: 200, body: { items: [], totalCount: 0 } };
    };
    const result = await collectProjection({
      kind: 'daily',
      period: PERIOD,
      cutoff: PERIOD.to,
      get,
    });
    expect(
      result.sections.some(
        (section) => section.type === 'markdown' && section.heading === 'Cobertura',
      ),
    ).toBe(true);
  });

  it('rechaza una respuesta de lista malformada en lugar de convertirla en cero', async () => {
    const get: InternalGet = async () => ({ status: 200, body: { totalCount: 7 } });
    await expect(
      collectProjection({ kind: 'monthly', period: PERIOD, cutoff: PERIOD.to, get }),
    ).rejects.toThrow('REPORT_SOURCE_INVALID');
  });

  it('requiere las capacidades de las fuentes que cada audiencia consume', () => {
    expect(productCapabilities('hot')).toEqual(['incidents.read', 'alerts.read']);
    expect(productCapabilities('monthly')).toEqual(['incidents.read']);
  });
});
