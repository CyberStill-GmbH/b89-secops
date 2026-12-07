import { describe, expect, it } from 'vitest';

import type { SourceSignalsQuery } from '../src/application/security-event-provider.js';
import { SecurityEventProviderError } from '../src/application/security-event-provider.js';
import {
  buildSourceSignalsQuery,
  parseSourceSignals,
  signalWindows,
} from '../src/infrastructure/wazuh/wazuh-source-signals.js';

const DAY = 86_400_000;
const NOW = '2026-11-18T12:00:00.000Z';
const QUERY: SourceSignalsQuery = {
  sourceId: 'wazuh',
  dataset: 'wazuh-alerts',
  now: NOW,
  sources: [
    { id: 'cloudflare', heartbeatIds: ['cloudflare'], data: { kind: 'rule_group', value: 'cloudflare' }, canaryRuleIds: ['101832'] },
    {
      id: 'entra',
      heartbeatIds: ['m365'],
      data: { kind: 'field', field: 'office365.subscription', values: ['Audit.AzureActiveDirectory'] },
      canaryRuleIds: [],
    },
    { id: 'wazuh-agents', heartbeatIds: [], data: { kind: 'agents' }, canaryRuleIds: ['101835'] },
  ],
  heartbeatLookbackMs: 7 * DAY,
  heartbeatSamples: 6,
  volumeWindowMs: 3 * 3_600_000,
  baselineWeeks: 4,
};

describe('buildSourceSignalsQuery', () => {
  it('is one size-0 search with fixed-size aggregations and no documents', () => {
    const body = buildSourceSignalsQuery(QUERY, 31 * DAY) as Record<string, any>;
    expect(body['size']).toBe(0);
    expect(body['aggs']['heartbeats']['aggs']['ids']['terms']).toMatchObject({
      field: 'data.b89.heartbeat.source_id',
      include: ['cloudflare', 'm365'],
      size: 2,
    });
    expect(body['aggs']['heartbeats']['aggs']['ids']['aggs']['recent']['top_hits']).toMatchObject({
      size: 6,
      _source: ['timestamp', 'data.b89.heartbeat'],
    });
    expect(body['aggs']['s1']['filter']['bool']['filter'][0]).toEqual({
      terms: { 'data.office365.Subscription': ['Audit.AzureActiveDirectory'] },
    });
    // Los latidos y canarios nunca cuentan como datos de la fuente.
    expect(JSON.stringify(body['aggs']['s0']['filter']['bool']['must_not'])).toContain('b89_source_health');
    expect(body['aggs']['retention']['date_range']['ranges']).toHaveLength(5);
  });

  it('rejects unbounded or unsafe input', () => {
    const bad: Partial<SourceSignalsQuery>[] = [
      { heartbeatSamples: 50 },
      { baselineWeeks: 6 },
      { sources: [{ id: 'x', heartbeatIds: [], data: { kind: 'rule_group', value: 'a b"' }, canaryRuleIds: [] }] },
      { sources: [{ id: 'x', heartbeatIds: [], data: { kind: 'rule_group', value: 'a' }, canaryRuleIds: ['drop'] }] },
      { heartbeatLookbackMs: 40 * DAY },
    ];
    for (const override of bad) {
      expect(() => buildSourceSignalsQuery({ ...QUERY, ...override }, 31 * DAY)).toThrow(
        SecurityEventProviderError,
      );
    }
  });

  it('windows are aligned to the same hour of the week', () => {
    const windows = signalWindows(Date.parse(NOW), 3_600_000, 2);
    expect(windows.map((window) => window.to)).toEqual([
      NOW,
      '2026-11-11T12:00:00.000Z',
      '2026-11-04T12:00:00.000Z',
    ]);
  });
});

describe('parseSourceSignals', () => {
  const windows = (counts: number[]) => ({
    buckets: counts.map((doc_count, index) => ({ key: `w${index}`, doc_count })),
  });

  it('keeps unretained weeks as null, orders heartbeats and reads the canary', () => {
    const report = parseSourceSignals(
      QUERY,
      {
        aggregations: {
          retention: windows([500, 400, 0, 380, 0]),
          heartbeats: {
            ids: {
              buckets: [
                {
                  key: 'm365',
                  recent: {
                    hits: {
                      hits: [
                        {
                          _source: {
                            timestamp: '2026-11-18T11:58:00.000+0000',
                            data: {
                              b89: {
                                heartbeat: {
                                  source_id: 'm365',
                                  outcome: 'ok',
                                  auth: 'ok',
                                  items_fetched: '0',
                                  cursor_advanced: 'false',
                                  content: { aad: { enabled: 'true', last_blob_at: '2026-11-18T11:30:00Z' } },
                                },
                              },
                            },
                          },
                        },
                      ],
                    },
                  },
                  auth_ok: { last: { value: Date.parse('2026-11-18T11:58:00Z') } },
                },
              ],
            },
          },
          canaries: { ids: { buckets: [{ key: '101835', last: { value: Date.parse('2026-11-18T06:10:00Z') } }] } },
          s0: { last: { value: null }, windows: windows([0, 0, 0, 0, 0]) },
          s1: { last: { value: Date.parse('2026-11-18T11:00:00Z') }, windows: windows([12, 10, 0, 9, 0]) },
          s2: { last: { value: null }, windows: windows([3, 2, 0, 1, 0]) },
        },
      },
      NOW,
    );
    const [cloudflare, entra, agents] = report.sources;
    expect(cloudflare).toMatchObject({ heartbeats: [], lastEventAt: null, baselineCounts: [0, null, 0, null] });
    expect(entra!.heartbeats[0]).toMatchObject({
      indexedAt: '2026-11-18T11:58:00.000Z',
      itemsFetched: 0,
      cursorAdvanced: false,
      content: { aad: { enabled: true, lastBlobAt: '2026-11-18T11:30:00.000Z' } },
    });
    expect(entra).toMatchObject({ currentCount: 12, lastAuthOkAt: '2026-11-18T11:58:00.000Z' });
    expect(agents!.canaryAt).toBe('2026-11-18T06:10:00.000Z');
  });

  it('rejects a response whose windows do not match the query', () => {
    expect(() =>
      parseSourceSignals(QUERY, { aggregations: { retention: windows([1]) } }, NOW),
    ).toThrow(SecurityEventProviderError);
  });
});
