/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import {
  emptyNightActivity,
  isNightHour,
  nightActivityQuery,
  nightLogpushQuery,
  parseNightLogpush,
  parseNightActivity,
} from './night_containment';

describe('ventana nocturna', () => {
  it('cubre de 20:00 a 07:59 en hora de Lima', () => {
    expect([20, 23, 0, 7].every(isNightHour)).toBe(true);
    expect([8, 12, 19].some(isNightHour)).toBe(false);
  });
});

describe('nightActivityQuery', () => {
  it('es una sola búsqueda acotada a 7 días de Cloudflare, por hora de Lima', () => {
    const query = nightActivityQuery('zona-b89') as {
      size: number;
      query: { bool: { filter: unknown[] } };
      aggs: { hours: { date_histogram: { time_zone: string; fixed_interval: string } } };
    };
    expect(query.size).toBe(0);
    expect(JSON.stringify(query.query)).toContain('now-7d/h');
    expect(JSON.stringify(query.query)).toContain('"rule.groups":"cloudflare"');
    expect(query.aggs.hours.date_histogram).toMatchObject({
      time_zone: 'America/Lima',
      fixed_interval: '1h',
    });
    // Escaneos con Logpush (101517) y muestreados (102013); bloqueos por grupo o acción del WAF.
    const text = JSON.stringify(query);
    expect(text).toContain('101517');
    expect(text).toContain('102013');
    expect(text).toContain('data.cloudflare.firewall.action');
  });
});

describe('parseNightActivity', () => {
  const at = Date.parse('2026-12-01T03:00:00Z'); // 22:00 en Lima
  const body = {
    aggregations: {
      hours: {
        buckets: [
          {
            key: at,
            probes: { doc_count: 20 },
            scans: { doc_count: 1 },
            sampledScans: { doc_count: 4 },
            enforced: { doc_count: 2 },
          },
          { key: 'x' },
        ],
      },
      scanners_night: { ips: { buckets: [{ key: '1.2.3.4', doc_count: 5 }] } },
      enforced_night: {
        ip0: { buckets: [{ key: '5.6.7.8', doc_count: 1 }] },
        ip1: {
          buckets: [
            { key: '5.6.7.8', doc_count: 2 },
            { key: '9.9.9.9', doc_count: 1 },
            { key: 42, doc_count: 9 },
          ],
        },
      },
    },
  };

  it('lee horas con su hora de Lima, Logpush y orígenes fusionados por IP', () => {
    const result = parseNightActivity(body);
    expect(result.readable).toBe('ok');
    expect(result.hours).toEqual([
      {
        at: '2026-12-01T03:00:00.000Z',
        limaHour: 22,
        probes: 20,
        scans: 1,
        sampledScans: 4,
        enforced: 2,
      },
    ]);
    expect(result.topScannersAtNight).toEqual([{ ip: '1.2.3.4', count: 5 }]);
    expect(result.topEnforcedAtNight).toEqual([
      { ip: '5.6.7.8', count: 3 },
      { ip: '9.9.9.9', count: 1 },
    ]);
  });

  it('tolera respuestas vacías o malformadas sin inventar datos', () => {
    expect(parseNightActivity({})).toEqual({ ...emptyNightActivity('error') });
    expect(parseNightActivity(null).hours).toEqual([]);
  });
});

describe('entrega HTTP de Logpush', () => {
  const now = Date.parse('2026-12-02T16:00:00Z');
  const result = (n: number, last: number | null) => ({
    _shards: { failed: 0 },
    hits: { total: { value: n, relation: 'eq' } },
    aggregations: { last: { value: last } },
  });
  it('mide solo HTTP de Logpush en la zona del WAF', () => {
    const query = JSON.stringify(nightLogpushQuery('zona-b89'));
    for (const filter of [
      { 'event.dataset': 'http' },
      { 'event.source': 'logpush' },
      { 'zone.id': 'zona-b89' },
    ])
      expect(query).toContain(JSON.stringify(filter));
  });
  it('distingue entrega reciente, antigua, vacía e incompleta', () => {
    expect(parseNightLogpush(result(12, now - 900_000), now).status).toBe('recent');
    expect(parseNightLogpush(result(12, now - 900_001), now).status).toBe('stale');
    expect(parseNightLogpush(result(0, null), now).status).toBe('empty');
    expect(parseNightLogpush({}, now).status).toBe('error');
    expect(parseNightLogpush({ ...result(12, now), timed_out: true }, now).status).toBe('error');
    expect(parseNightLogpush({ ...result(12, now), _shards: { failed: 1 } }, now).status).toBe(
      'error',
    );
  });
});
