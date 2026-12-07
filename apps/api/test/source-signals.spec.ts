import { describe, expect, it, vi } from 'vitest';

import type { HeartbeatSample, SourceSignalReading } from '@b89/connectors';

import {
  evaluateSourceVerdict,
  ingestLag,
  ingestionVerdict,
  legacyState,
  median,
  SOURCE_HEALTH_MODEL,
  SourceSignalsService,
  sourceIssues,
  volumeBaseline,
  type SourceDefinition,
} from '../src/runtime/source-signals.js';
import { sourcesSection } from '../src/soc/operations-health.js';

const NOW = new Date('2026-11-18T12:00:00.000Z');
const MIN = 60_000;
const at = (minutesAgo: number) => new Date(NOW.getTime() - minutesAgo * MIN).toISOString();
const def = (id: string): SourceDefinition =>
  SOURCE_HEALTH_MODEL.sources.find((source) => source.id === id)!;

function beat(minutesAgo: number, overrides: Partial<HeartbeatSample> = {}): HeartbeatSample {
  return {
    indexedAt: at(minutesAgo),
    sourceId: 'cloudflare',
    finishedAt: at(minutesAgo + 0.5),
    outcome: 'ok',
    auth: 'ok',
    httpStatusClass: '2xx',
    itemsFetched: 3,
    cursorAdvanced: true,
    cursorPosition: at(minutesAgo + 2),
    providerLagSeconds: 120,
    errorCode: null,
    collectorVersion: '2026.11.17',
    content: null,
    ...overrides,
  };
}

function reading(overrides: Partial<SourceSignalReading> = {}): SourceSignalReading {
  return {
    id: 'cloudflare',
    heartbeats: [beat(2), beat(7), beat(12)],
    lastAuthOkAt: at(2),
    lastEventAt: at(30),
    currentCount: 50,
    baselineCounts: [40, 60, 55, null],
    canaryAt: at(6 * 60),
    ...overrides,
  };
}

const verdictOf = (id: string, input: SourceSignalReading) =>
  evaluateSourceVerdict(def(id), input, NOW, NOW.toISOString());

describe('baseline math', () => {
  it('median handles odd, even and empty lists', () => {
    expect(median([5, 1, 3])).toBe(3);
    expect(median([4, 1, 3, 2])).toBe(2.5);
    expect(median([])).toBeNull();
  });

  it('excludes weeks without retained data instead of counting them as zero', () => {
    const baseline = volumeBaseline(10, [100, null, 120, null]);
    expect(baseline).toMatchObject({ expected: 110, weeksUsed: 2, drop: true, windowHours: 3 });
  });

  it('does not opine with too few weeks or a low-volume source', () => {
    expect(volumeBaseline(0, [100, null, null, null]).expected).toBeNull();
    expect(volumeBaseline(0, [100, null, null, null]).drop).toBe(false);
    expect(volumeBaseline(0, [5, 6, 4, 5]).drop).toBe(false);
  });

  it('flags a drop only below the ratio of the median', () => {
    expect(volumeBaseline(21, [100, 100, 100, 100]).drop).toBe(false);
    expect(volumeBaseline(19, [100, 100, 100, 100]).drop).toBe(true);
  });

  it('ingest lag excludes clock skew', () => {
    const lag = ingestLag([
      beat(1, { finishedAt: at(3) }),
      beat(5, { finishedAt: at(4) }),
    ]);
    expect(lag).toEqual({ samples: 1, p50Seconds: 120, maxSeconds: 120, clockSkewSamples: 1 });
  });
});

describe('source verdicts', () => {
  it('healthy: fresh heartbeat, auth ok, recent events', () => {
    const view = verdictOf('cloudflare', reading());
    expect(view.verdict).toBe('healthy');
    expect(view.reasons).toEqual(['HEARTBEAT_OK', 'EVENTS_RECENT']);
    expect(view.lastHeartbeatAt).toBe(at(2));
    expect(view.lastAuthOkAt).toBe(at(2));
    expect(view.volume?.expected).toBe(55);
  });

  it('quiet: heartbeat ok but no events beyond the quiet window is not a failure', () => {
    const view = verdictOf(
      'cloudflare',
      reading({ lastEventAt: at(5 * 24 * 60), currentCount: 0, baselineCounts: [0, 1, 0, null] }),
    );
    expect(view.verdict).toBe('quiet');
    expect(view.reasons).toEqual(['HEARTBEAT_OK', 'NO_RECENT_EVENTS']);
  });

  it('failing: heartbeat missing beyond 2× schedule + grace', () => {
    const view = verdictOf('cloudflare', reading({ heartbeats: [beat(16)] }));
    expect(view.verdict).toBe('failing');
    expect(view.reasons).toContain('HEARTBEAT_MISSING');
  });

  it('failing: auth denied and expired are distinct reasons', () => {
    expect(
      verdictOf('snyk', reading({ heartbeats: [beat(1, { outcome: 'failed', auth: 'denied' })] })).reasons,
    ).toEqual(['AUTH_DENIED']);
    expect(
      verdictOf('snyk', reading({ heartbeats: [beat(1, { outcome: 'failed', auth: 'expired' })] })).reasons,
    ).toEqual(['AUTH_EXPIRED']);
  });

  it('failing after consecutive failed runs; a single failure only degrades', () => {
    const failed = (minutes: number) => beat(minutes, { outcome: 'failed', auth: 'unknown', errorCode: 'network' });
    const three = verdictOf('cloudflare', reading({ heartbeats: [failed(1), failed(6), failed(11), beat(16)] }));
    expect(three.verdict).toBe('failing');
    expect(three.reasons).toEqual(['CONSECUTIVE_FAILURES']);
    expect(three.heartbeat?.consecutiveFailures).toBe(3);
    expect(three.lastSuccessfulRunAt).toBe(at(16));
    const one = verdictOf('cloudflare', reading({ heartbeats: [failed(1), beat(6)] }));
    expect(one.verdict).toBe('degraded');
    expect(one.reasons).toEqual(['RUN_FAILED']);
  });

  it('degraded: partial run, provider lag, ingest lag and volume drop', () => {
    expect(verdictOf('cloudflare', reading({ heartbeats: [beat(1, { outcome: 'partial' })] })).reasons).toEqual([
      'RUN_PARTIAL',
    ]);
    expect(verdictOf('cloudflare', reading({ heartbeats: [beat(1, { providerLagSeconds: 3 * 3_600 })] })).reasons).toEqual([
      'PROVIDER_LAG',
    ]);
    expect(verdictOf('cloudflare', reading({ heartbeats: [beat(1, { finishedAt: at(30) })] })).reasons).toEqual([
      'INGEST_LAG',
    ]);
    const drop = verdictOf('cloudflare', reading({ currentCount: 2, baselineCounts: [100, 120, 90, 110] }));
    expect(drop.verdict).toBe('degraded');
    expect(drop.reasons).toEqual(['VOLUME_DROP']);
  });

  it('unknown: never reported, even when events arrive (no guess presented as measured)', () => {
    expect(verdictOf('bitdefender', reading({ id: 'bitdefender', heartbeats: [], lastEventAt: null })).reasons).toEqual([
      'HEARTBEAT_NEVER_SEEN',
    ]);
    const events = verdictOf('bitdefender', reading({ id: 'bitdefender', heartbeats: [] }));
    expect(events.verdict).toBe('unknown');
    expect(events.reasons).toEqual(['HEARTBEAT_NEVER_SEEN', 'EVENTS_WITHOUT_HEARTBEAT']);
  });

  it('M365/Entra: subscription disabled fails; blob age is the provider lag', () => {
    const m365 = (aad: { enabled: boolean; lastBlobAt: string | null }) =>
      reading({
        id: 'entra',
        heartbeats: [
          beat(1, {
            sourceId: 'm365',
            providerLagSeconds: 60,
            content: { aad, exchange: { enabled: true, lastBlobAt: at(5) } },
          }),
        ],
      });
    const disabled = verdictOf('entra', m365({ enabled: false, lastBlobAt: null }));
    expect(disabled.verdict).toBe('failing');
    expect(disabled.reasons).toEqual(['CONTENT_DISABLED']);
    const old = verdictOf('entra', m365({ enabled: true, lastBlobAt: at(8 * 60) }));
    expect(old.reasons).toEqual(['PROVIDER_LAG']);
    // Sin blob de AAD en la ventana: el atraso de Entra no se toma de Exchange.
    expect(verdictOf('entra', m365({ enabled: true, lastBlobAt: null })).providerLagSeconds).toBeNull();
  });

  it('Wazuh agents: canary drives the verdict', () => {
    const agents = (canaryAt: string | null) =>
      verdictOf('wazuh-agents', reading({ id: 'wazuh-agents', heartbeats: [], canaryAt }));
    expect(agents(null).verdict).toBe('unknown');
    expect(agents(at(60)).verdict).toBe('healthy');
    expect(agents(at(27 * 60)).reasons).toEqual(['CANARY_STALE']);
  });

  it('maps the poll-based ingestion state and the legacy catalog', () => {
    const base = {
      lastAttemptAt: NOW,
      lastSuccessAt: NOW,
      lastEventAt: null,
      consecutiveFailures: 0,
      lastErrorClass: null,
    };
    expect(ingestionVerdict({ ...base, state: 'failed', reason: 'X' } as never, 'Wazuh').verdict).toBe('failing');
    expect(ingestionVerdict({ ...base, state: 'disabled', reason: 'X' } as never, 'Wazuh').verdict).toBe('unknown');
    expect(legacyState('quiet')).toBe('healthy');
    expect(legacyState('failing')).toBe('failed');
  });
});

describe('issues and operations section', () => {
  it('derives SOURCE_* issues only from measured reasons', () => {
    const verdicts = [
      verdictOf('snyk', reading({ heartbeats: [beat(1, { outcome: 'failed', auth: 'expired' })] })),
      verdictOf('cloudflare', reading({ heartbeats: [beat(30)] })),
      verdictOf('aws', reading({ id: 'aws', currentCount: 0, baselineCounts: [100, 100, 100, 100] })),
      verdictOf('bitdefender', reading({ heartbeats: [] })),
    ];
    const issues = sourceIssues(verdicts);
    expect(issues.codes).toEqual(['SOURCE_AUTH_FAILED', 'SOURCE_COLLECTOR_SILENT', 'SOURCE_VOLUME_DROP']);
    const section = sourcesSection(
      {
        modelVersion: SOURCE_HEALTH_MODEL.version,
        measuredAt: NOW.toISOString(),
        stale: false,
        status: 'measured',
        verdicts,
        issues: issues.items,
      },
      NOW,
    );
    expect(section.status).toBe('DEGRADED');
    expect(section.counts).toMatchObject({ failing: 2, degraded: 1, unknown: 1 });
  });

  it('all unknown is NO_DATA, never OK', () => {
    const section = sourcesSection(
      {
        modelVersion: 'v',
        measuredAt: null,
        stale: false,
        status: 'measured',
        verdicts: [{ id: 'a', verdict: 'unknown', reasons: [] }],
        issues: [],
      },
      NOW,
    );
    expect(section.status).toBe('NO_DATA');
  });
});

describe('SourceSignalsService', () => {
  const report = {
    measuredAt: NOW.toISOString(),
    sources: SOURCE_HEALTH_MODEL.sources.map((source) => reading({ id: source.id })),
  };

  it('without a reader every source is unknown (not configured)', async () => {
    const snapshot = await new SourceSignalsService({ sourceId: 's', dataset: 'd' }).snapshot(NOW);
    expect(snapshot.status).toBe('not_configured');
    expect(snapshot.verdicts.every((item) => item.verdict === 'unknown')).toBe(true);
  });

  it('caches one bounded read and serves a stale snapshot when the indexer fails', async () => {
    const read = vi.fn().mockResolvedValueOnce(report).mockRejectedValue(new Error('down'));
    const service = new SourceSignalsService({ read, sourceId: 's', dataset: 'd' });
    await service.snapshot(NOW);
    await service.snapshot(new Date(NOW.getTime() + MIN));
    expect(read).toHaveBeenCalledTimes(1);
    const query = read.mock.calls[0]![0];
    expect(query).toMatchObject({ sourceId: 's', dataset: 'd', baselineWeeks: 4, heartbeatSamples: 6 });
    const stale = await service.snapshot(new Date(NOW.getTime() + 10 * MIN));
    expect(stale).toMatchObject({ status: 'measured', stale: true });
    const gone = await service.snapshot(new Date(NOW.getTime() + 60 * MIN));
    expect(gone.status).toBe('unavailable');
    expect(gone.verdicts.every((item) => item.reasons[0] === 'SIGNALS_UNAVAILABLE')).toBe(true);
  });
});
