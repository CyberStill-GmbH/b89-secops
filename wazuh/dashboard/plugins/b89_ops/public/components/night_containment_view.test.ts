import { describe, expect, it } from 'vitest';
import { emptyNightActivity, NightLogpush } from '../../common/night_containment';
import { NightContainmentResponse } from '../api/cloudflare_night_containment';
import { phaseOf } from './night_containment_view';

describe('estado de la contención', () => {
  const enabled: NightContainmentResponse = {
    correlationId: 'test',
    enabled: true,
    canManage: false,
    reason: null,
    leases: [],
    checks: { ready: true, problem: null, listedNow: 0, exclusionsByCategory: {} },
  };
  const activity = (logpush: NightLogpush) => ({ ...emptyNightActivity('ok'), logpush });
  const recent = activity({ status: 'recent', events24h: 12, lastAt: '2026-12-02T00:00:00Z' });
  it('exige controles verificados y tráfico reciente', () => {
    expect(phaseOf(enabled, recent).tone).toBe('success');
    expect(phaseOf({ ...enabled, enabled: false }, recent).tone).not.toBe('success');
    expect(phaseOf({ ...enabled, checks: null }, recent).tone).not.toBe('success');
    expect(phaseOf(enabled, undefined).tone).not.toBe('success');
    expect(phaseOf(enabled, { ...recent, readable: 'error' }).tone).not.toBe('success');
    for (const status of ['error', 'forbidden'] as const)
      expect(phaseOf(enabled, activity({ status })).tone).not.toBe('success');
    expect(phaseOf(enabled, activity({ status: 'empty', events24h: 0 })).tone).toBe('warning');
    expect(
      phaseOf(enabled, activity({ status: 'stale', events24h: 1, lastAt: '2026-12-01T21:00:00Z' }))
        .tone,
    ).toBe('warning');
  });
});
