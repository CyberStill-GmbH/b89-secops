/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';
import {
  atlassianActivityQuery,
  collectorState,
  emptyAtlassianActivity,
  parseAtlassianActivity,
} from './atlassian';

const hit = (id: string, source: Record<string, unknown>) => ({ hits: { hits: [{ _id: id, _source: source }] } });

const body = {
  aggregations: {
    days: {
      series: {
        buckets: [
          {
            key: Date.parse('2026-12-03T05:00:00Z'),
            bitbucketRisk: { doc_count: 2 },
            jiraPrivilege: { doc_count: 1 },
            jiraOther: { doc_count: 4 },
          },
          {
            key: Date.parse('2026-12-04T05:00:00Z'),
            bitbucketRisk: { doc_count: 1 },
            jiraPrivilege: { doc_count: 0 },
            jiraOther: { doc_count: 2 },
          },
        ],
      },
    },
    high: { doc_count: 4 },
    jiraAudit: { doc_count: 7 },
    posture: {
      latest: hit('p1', {
        timestamp: '2026-12-04T10:00:00Z',
        data: {
          bitbucket: {
            workspace: 'acme',
            posture: {
              repos: '12',
              public_repos: '1',
              main_protected: 10,
              main_unprotected: '2',
              webhooks: '3',
              deploy_keys: '1',
              admins: '',
              coverage_gaps: 'workspace_permissions',
            },
          },
        },
      }),
    },
    heartbeats: {
      sources: {
        buckets: [
          {
            key: 'jira',
            latest: hit('h1', {
              timestamp: '2026-12-04T10:05:00Z',
              data: { b89: { heartbeat: { outcome: 'ok', auth: 'ok' } } },
            }),
          },
        ],
      },
    },
    lastEvent: { bitbucket: { at: { value: Date.parse('2026-12-04T10:00:00Z') } }, jira: { at: { value: null } } },
    rules: {
      ids: {
        buckets: [
          {
            key: '102035',
            doc_count: 5,
            sample: hit('r1', { rule: { level: 5, description: 'B89 Bitbucket: sin protección', groups: ['bitbucket'] } }),
          },
          {
            key: '102052',
            doc_count: 1,
            sample: hit('r2', { rule: { level: 10, description: 'B89 Jira: admin', groups: ['jira'] } }),
          },
        ],
      },
    },
    jiraKinds: { kinds: { buckets: [{ key: 'group_member_added', doc_count: 3 }] } },
    repos: { names: { buckets: [{ key: 'Payments', doc_count: 4 }] } },
    authors: { ids: { buckets: [{ key: 'acc-1', doc_count: 2 }] } },
    unprotected: { names: { buckets: [{ key: 'Payments', doc_count: 1 }, { key: 'Web', doc_count: 1 }] } },
    recent: {
      hits: {
        hits: { hits: [
          {
            _id: 'a1',
            _source: {
              timestamp: '2026-12-04T10:00:00Z',
              rule: { id: '102032', level: '12', description: 'B89 Bitbucket: público', groups: ['bitbucket'] },
              data: { bitbucket: { repo: { name: 'Payments' }, workspace: 'acme' } },
            },
          },
          {
            _id: 'a2',
            _source: {
              timestamp: '2026-12-04T09:00:00Z',
              rule: { id: '102052', level: 10, description: 'B89 Jira: admin', groups: ['b89_provider', 'jira'] },
              data: { jira: { site: 'acme.atlassian.net', audit: { object: { name: 'ana' } } } },
            },
          },
          { _id: 'bad', _source: { timestamp: 'nope' } },
        ] },
      },
    },
  },
};

describe('atlassian activity', () => {
  it('builds one bounded query over bitbucket, jira and their heartbeats', () => {
    const query = atlassianActivityQuery();
    const text = JSON.stringify(query);
    expect(query.size).toBe(0);
    expect(text).toContain('"rule.groups":"bitbucket"');
    expect(text).toContain('"rule.groups":"jira"');
    expect(text).toContain('data.b89.heartbeat.source_id');
    expect(text).toContain('now-30d/d');
  });

  it('parses series, posture (text or number), collectors and recent events', () => {
    const activity = parseAtlassianActivity(body);
    expect(activity.readable).toBe('ok');
    expect(activity.days).toHaveLength(2);
    expect(activity.totals).toEqual({ bitbucketRisk: 3, jiraPrivilege: 1, jiraAudit: 7, high: 4 });
    expect(activity.posture).toMatchObject({
      workspace: 'acme',
      repos: 12,
      publicRepos: 1,
      mainProtected: 10,
      mainUnprotected: 2,
      admins: null,
      coverageGaps: ['workspace_permissions'],
    });
    const [bb, jira] = activity.collectors;
    expect(bb).toMatchObject({ source: 'bitbucket', lastRunAt: null, lastEventAt: '2026-12-04T10:00:00.000Z' });
    expect(jira).toMatchObject({ source: 'jira', outcome: 'ok', auth: 'ok', lastEventAt: null });
    expect(activity.byRule.map((rule) => rule.key)).toEqual(['102052', '102035']);
    expect(activity.byRule[0].source).toBe('jira');
    expect(activity.unprotectedRepos).toEqual(['Payments', 'Web']);
    expect(activity.recent).toHaveLength(2);
    expect(activity.recent[0]).toMatchObject({ id: 'a1', level: 12, source: 'bitbucket', subject: 'Payments' });
    expect(activity.recent[1]).toMatchObject({ source: 'jira', subject: 'ana' });
  });

  it('tolerates an empty or malformed body', () => {
    const activity = parseAtlassianActivity({});
    expect(activity.days).toEqual([]);
    expect(activity.posture).toBeNull();
    expect(activity.collectors.map((c) => c.lastRunAt)).toEqual([null, null]);
    expect(emptyAtlassianActivity('forbidden').readable).toBe('forbidden');
  });

  it('derives the collector state from its last heartbeat', () => {
    const now = Date.parse('2026-12-04T12:00:00Z');
    const base = { source: 'jira' as const, lastEventAt: null };
    expect(collectorState(undefined, 10, now).label).toBe('Sin conectar');
    expect(collectorState({ ...base, lastRunAt: '2026-12-04T11:55:00Z', outcome: 'ok', auth: 'denied' }, 10, now).tone).toBe('fail');
    expect(collectorState({ ...base, lastRunAt: '2026-12-04T10:00:00Z', outcome: 'ok', auth: 'ok' }, 10, now).label).toBe('Atrasado');
    expect(collectorState({ ...base, lastRunAt: '2026-12-04T11:55:00Z', outcome: 'ok', auth: 'ok' }, 10, now).tone).toBe('ok');
  });
});
