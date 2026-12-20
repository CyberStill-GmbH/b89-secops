/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { dlpFindingsQuery, emptyDlpFindings, parseDlpFindings } from './dlp_findings';
import {
  DLP_AGENT_FAILURE_RULES,
  DLP_EXACT_FINGERPRINT_DETECTOR,
  DLP_FINDINGS_KQL,
  DLP_HOSTS_PRECISION_THRESHOLD,
  dlpActionState,
  dlpOutcome,
  emptyDlpFindingsWithContract,
  withDlpContract,
  withDlpContractQuery,
} from './dlp_findings_contract';

const NOW = new Date('2026-11-23T12:00:00.000Z');

const hostBuckets = (count: number) =>
  Array.from({ length: count }, (_, index) => ({ key: `PC-${index + 1}`, doc_count: 30 - index }));

/** Respuesta con 27 equipos con eventos, un equipo con dos causas de falla y acciones locales. */
const FLEET = {
  _shards: { total: 3, successful: 3, failed: 0 },
  timed_out: false,
  hits: {
    total: { value: 412, relation: 'eq' },
    hits: [
      {
        _id: 'doc-1',
        _index: 'wazuh-alerts-4.x-2026.11.23',
        _source: {
          timestamp: '2026-11-23T10:00:00.000Z',
          id: '1763892000.4242',
          agent: { id: '007', name: 'PC-LEGAL' },
          rule: { id: '101112' },
          data: {
            yara_rule_id: 'B89_DLP_EXACT_FILE_FINGERPRINT',
            file_sha256: 'c'.repeat(64),
            observed_at: '2026-11-23T09:59:58Z',
            policy_sha256: 'd'.repeat(64),
            quarantine_status: 'quarantined',
            quarantine_id: '0f8fad5b-d9cb-469f-a165-70867728950e',
            action_code: 'QUARANTINED',
          },
        },
      },
      {
        _id: 'doc-2',
        _source: {
          timestamp: '2026-11-23T09:00:00.000Z',
          agent: { id: '008', name: 'PC-RRHH' },
          rule: { id: '101112' },
          data: { yara_rule_id: 'B89_DLP_EXACT_FILE_FINGERPRINT' },
        },
      },
      {
        _id: 'doc-3',
        _source: {
          timestamp: '2026-11-23T08:00:00.000Z',
          agent: { id: '009', name: 'PC-DEV' },
          rule: { id: '101111' },
          data: { yara_rule_id: 'B89_CRED_GITHUB_TOKEN' },
        },
      },
      {
        _id: 'doc-4',
        _source: {
          timestamp: '2026-11-23T07:00:00.000Z',
          agent: { id: '010', name: 'PC-OPS' },
          rule: { id: '101112' },
          data: {
            yara_rule_id: 'B89_DLP_EXACT_FILE_FINGERPRINT',
            quarantine_status: 'failed',
            action_code: 'FILE_CHANGED',
          },
        },
      },
    ],
  },
  aggregations: {
    detectors: { sum_other_doc_count: 0, buckets: [{ key: 'B89_CRED_GITHUB_TOKEN', doc_count: 412 }] },
    // 27 equipos con eventos: el top devuelve 20 y deja 7 fuera.
    hosts: { sum_other_doc_count: 28, buckets: hostBuckets(20) },
    b89_hosts_distinct: { value: 27 },
    b89_agent_failures: {
      doc_count: 9000,
      scoped: {
        doc_count: 7,
        distinct: { value: 2 },
        agents: {
          sum_other_doc_count: 0,
          buckets: [
            {
              key: '007',
              doc_count: 5,
              name: { buckets: [{ key: 'PC-LEGAL', doc_count: 5 }] },
              last: { value: Date.parse('2026-11-22T18:00:00.000Z'), value_as_string: '2026-11-22T18:00:00.000Z' },
              rules: {
                buckets: [
                  { key: '101116', doc_count: 3, last: { value_as_string: '2026-11-21T08:00:00.000Z' } },
                  { key: '101114', doc_count: 2, last: { value_as_string: '2026-11-22T18:00:00.000Z' } },
                ],
              },
            },
            {
              key: '011',
              doc_count: 2,
              name: { buckets: [{ key: 'mac-finanzas', doc_count: 2 }] },
              last: { value: Date.parse('2026-11-20T08:00:00.000Z') },
              rules: { buckets: [{ key: '101116', doc_count: 2, last: { value: Date.parse('2026-11-20T08:00:00.000Z') } }] },
            },
          ],
        },
      },
    },
  },
};

const query = () => withDlpContractQuery(dlpFindingsQuery('7d'), '7d');
const read = (response: unknown) => withDlpContract(parseDlpFindings('7d', response), response, '7d', NOW, query());

describe('contrato de hallazgos DLP, revisión 2', () => {
  it('añade cardinalidad aproximada, fallas por agente y campos de acción sin tocar la consulta base', () => {
    const base = dlpFindingsQuery('7d') as Record<string, any>;
    const extended = query() as Record<string, any>;
    expect(extended.query).toEqual(base.query);
    for (const name of Object.keys(base.aggs)) expect(extended.aggs[name]).toEqual(base.aggs[name]);
    expect(extended.track_total_hits).toBe(true);
    expect(extended.aggs.b89_hosts_distinct).toEqual({
      cardinality: { field: 'agent.id', precision_threshold: DLP_HOSTS_PRECISION_THRESHOLD },
    });
    const scoped = extended.aggs.b89_agent_failures.aggs.scoped;
    expect(scoped.filter.bool.filter[1]).toEqual({ terms: { 'rule.id': DLP_AGENT_FAILURE_RULES } });
    expect(JSON.stringify(scoped.filter)).toContain('now-7d');
    expect(scoped.aggs.agents.terms.field).toBe('agent.id');
    expect(scoped.aggs.agents.aggs.rules.aggs.last).toEqual({ max: { field: 'timestamp' } });
    expect(extended._source).toEqual(expect.arrayContaining([...base._source, 'id', 'agent.id', 'data.quarantine_status', 'data.quarantine_id', 'data.action_code']));
    expect(DLP_AGENT_FAILURE_RULES).toEqual(expect.arrayContaining(['101114', '101116']));
  });

  it('con 27 equipos: el total coincide con el SIEM, el top se marca truncado y el distinto es aproximado', () => {
    const findings = read(FLEET);
    expect(findings.total).toBe(412);
    expect(findings.outcome).toBe('results');
    expect(findings.byHost).toHaveLength(20);
    expect(findings).toMatchObject({
      contractRevision: 2,
      byHostLimit: (dlpFindingsQuery('7d') as any).aggs.hosts.terms.size,
      byHostTruncated: true,
      byDetectorTruncated: false,
      hostsDistinct: { value: 27, approximate: true, precisionThreshold: DLP_HOSTS_PRECISION_THRESHOLD },
      partial: false,
      queriedAt: '2026-11-23T12:00:00.000Z',
      range: { from: '2026-11-16T12:00:00.000Z', to: '2026-11-23T12:00:00.000Z' },
      discover: { findings: 'rule.id:(101110 or 101111 or 101112 or 101132)' },
    });
    expect(findings.discover.findings).toBe(DLP_FINDINGS_KQL);
    expect(findings.discover.health).toContain('101114 or 101116');
  });

  it('agrupa las fallas por agente: 101114 y 101116 en el mismo equipo cuentan una vez', () => {
    const findings = read(FLEET);
    expect(findings.agentIssuesByHost).toHaveLength(2);
    expect(findings.agentIssueHosts?.value).toBe(2);
    expect(findings.agentIssuesTruncated).toBe(false);
    expect(findings.agentIssuesByHost[0]).toEqual({
      host: 'PC-LEGAL',
      agentId: '007',
      count: 5,
      last: '2026-11-22T18:00:00.000Z',
      causes: [
        { ruleId: '101114', cause: 'policy_unavailable', count: 2, last: '2026-11-22T18:00:00.000Z' },
        { ruleId: '101116', cause: 'scan_failures', count: 3, last: '2026-11-21T08:00:00.000Z' },
      ],
    });
    expect(findings.agentIssuesByHost[1]).toMatchObject({
      host: 'mac-finanzas',
      last: '2026-11-20T08:00:00.000Z',
      causes: [{ ruleId: '101116', last: '2026-11-20T08:00:00.000Z' }],
    });
  });

  it('cada fila conserva sus campos y suma acción local («sin confirmar» si falta) e identificadores', () => {
    const [quarantined, missing, content, failed] = read(FLEET).latest;
    expect(quarantined).toMatchObject({
      id: 'doc-1',
      host: 'PC-LEGAL',
      detector: 'B89_DLP_EXACT_FILE_FINGERPRINT',
      agentId: '007',
      index: 'wazuh-alerts-4.x-2026.11.23',
      alertId: '1763892000.4242',
      observedAt: '2026-11-23T09:59:58Z',
      policySha256: 'd'.repeat(64),
      quarantineStatus: 'quarantined',
      quarantineId: '0f8fad5b-d9cb-469f-a165-70867728950e',
      actionCode: 'QUARANTINED',
      action: 'quarantined',
      discoverQuery: 'id:"1763892000.4242"',
    });
    expect(missing).toMatchObject({ action: 'unconfirmed', quarantineStatus: null, quarantineId: null, discoverQuery: '_id:"doc-2"' });
    expect(content.action).toBe('alert_only');
    expect(failed).toMatchObject({ action: 'failed', actionCode: 'FILE_CHANGED' });
    expect(dlpActionState(DLP_EXACT_FINGERPRINT_DETECTOR, 'disabled')).toBe('disabled');
    expect(dlpActionState(DLP_EXACT_FINGERPRINT_DETECTOR, 'pending')).toBe('unconfirmed');
    expect(dlpActionState(null, null)).toBe('unconfirmed');
  });

  it('distingue resultados, vacío, error y sin permiso; una respuesta sin total es error', () => {
    const empty = read({ hits: { total: { value: 0 }, hits: [] }, aggregations: {} });
    expect(empty).toMatchObject({ outcome: 'empty', readable: 'ok', hostsDistinct: { value: 0 }, agentIssuesByHost: [] });
    expect(read({ error: 'x' })).toMatchObject({ outcome: 'error', readable: 'error', total: 0, hostsDistinct: null });
    expect(emptyDlpFindingsWithContract('7d', 'forbidden', NOW, query())).toMatchObject({
      outcome: 'forbidden',
      readable: 'forbidden',
      hostsDistinct: null,
      agentIssueHosts: null,
    });
    expect(read({ ...FLEET, timed_out: true }).partial).toBe(true);
    expect(read({ ...FLEET, _shards: { failed: 1 } }).partial).toBe(true);
  });

  it('dlpOutcome también sirve para el vacío que arma el cliente sin campos nuevos', () => {
    expect(dlpOutcome(emptyDlpFindings('7d', 'error'))).toBe('error');
    expect(dlpOutcome(emptyDlpFindings('7d', 'forbidden'))).toBe('forbidden');
    expect(dlpOutcome(emptyDlpFindings('7d', 'ok'))).toBe('empty');
    expect(dlpOutcome(read(FLEET))).toBe('results');
  });

  it('los campos de la revisión 1 siguen presentes con la misma forma', () => {
    const findings = read(FLEET);
    const base = parseDlpFindings('7d', FLEET);
    expect(findings.byHost).toEqual(base.byHost);
    expect(findings.byDetector).toEqual(base.byDetector);
    expect(findings.agentIssues).toEqual(base.agentIssues);
    expect(findings.window).toBe('7d');
    expect(findings.readable).toBe('ok');
  });
});
