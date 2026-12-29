/**
 * Aviso de Teams/correo de un hallazgo RabbitDLP: dice qué tipo de dato se encontró (no el ID
 * del detector), por qué importa y qué hacer primero, en vez de la primera línea genérica del
 * runbook (que solo enumera niveles de regla).
 */

import { describe, expect, it } from 'vitest';
import type { Alert, OutboxMessageDraft } from '@b89/soc';

import { notificationEnricher } from '../src/runtime/notification-enricher.js';
import { dlpFindingFacts, readableDlpTitle } from '../src/soc/dlp-alert-text.js';
import type { SocKnowledge } from '../src/assistant/soc-knowledge.js';

const knowledge = {
  rules: {},
  useCases: [],
  runbooks: [
    {
      id: 'dlp-endpoint',
      title: 'DLP de endpoints',
      path: 'docs/detection-engineering/runbooks/dlp-endpoint.md',
      markdown: '# DLP\n\n## 101110–101112 · Hallazgos\n\n- 101110 (nivel 5): dato sensible.\n',
    },
  ],
  techniques: {},
} as unknown as SocKnowledge;

const alert = {
  id: 'al_dlp',
  tenantId: 't',
  title:
    'B89 DLP: Ferrispector encontró una credencial guardada en un archivo del equipo ADRIAN (regla B89_CRED_GITHUB_TOKEN). (wazuh 101111)',
  priority: 'P2',
  score: 61,
  reasons: [{ code: 'DATA_EXPOSURE' }],
  status: 'open',
  occurredAt: new Date('2026-12-07T21:24:54Z'),
  entityKeys: ['host:adrian'],
  entityRefs: [],
  relatedAlertIds: [],
  ruleId: '101111',
  incidentId: null,
  candidateId: 'c',
} as unknown as Alert;

const message = {
  tenantId: 't',
  aggregateType: 'alert',
  messageType: 'soc.alert.created',
  aggregateId: 'al_dlp',
  availableAt: new Date('2026-12-07T21:25:00Z'),
  payload: {},
} as unknown as OutboxMessageDraft;

describe('aviso de un hallazgo RabbitDLP', () => {
  it('nombra el tipo de dato, explica el riesgo y da el primer paso', async () => {
    const enricher = notificationEnricher({ alertById: async () => alert, knowledge });
    const { context } = await enricher.contextFor(message);
    expect(context.title).toContain('RabbitDLP encontró una credencial');
    expect(context.title).toContain('(tokens de GitHub)');
    expect(context.title).not.toContain('B89_CRED_GITHUB_TOKEN');
    expect(context.summary).toMatch(
      /^RabbitDLP encontró una credencial guardada .*\(tokens de GitHub\)\.$/u,
    );
    expect(context.whyItMatters).toContain('guarda una credencial en texto');
    expect(context.nextStep).toMatch(/^Rota o revoca la credencial/u);
    expect(context.reasons).toContain('exposición de datos (DLP)');
  });

  it('deja intactos los títulos que no son DLP y los detectores desconocidos', () => {
    expect(readableDlpTitle('B89 M365: inicio (regla X_Y_Z)')).toBe(
      'B89 M365: inicio (regla X_Y_Z)',
    );
    expect(readableDlpTitle('B89 DLP: Ferrispector encontró algo (regla B89_NUEVO)')).toBe(
      'B89 DLP: RabbitDLP encontró algo (regla B89_NUEVO)',
    );
  });
});

describe('dlpFinding para Bunny', () => {
  const raw = {
    rule: { id: '101111' },
    data: {
      integration: 'b89_ferrispector',
      yara_rule_id: 'B89_CRED_GITHUB_TOKEN',
      endpoint: 'ADRIAN',
      file_extension: '.TXT',
      file_size_bytes: '36',
      file_sha256: '689AB156A2EA2C33A4DB036ED209A217DB3A3B152463BA8ABB880B1CAF2564D1',
      policy_sha256: 'b3c6742aabe182a21dc5439c3881488017582a5bf5700b126a42203176e0f1b9',
      observed_at: '2026-12-07T21:24:52.2887140Z',
    },
  };

  it('da tipo, detector legible, equipo y archivo a partir del documento Wazuh', () => {
    const facts = dlpFindingFacts('101111', raw)!;
    expect(facts).toMatchObject({
      kind: 'credencial',
      detector: 'B89_CRED_GITHUB_TOKEN',
      detectorLabel: 'tokens de GitHub',
      endpoint: 'ADRIAN',
      fileExtension: '.txt',
      fileSizeBytes: 36,
      fileSha256: '689ab156a2ea2c33a4db036ed209a217db3a3b152463ba8abb880b1caf2564d1',
    });
    expect(facts.firstStep).toMatch(/^Rota o revoca/u);
  });

  it('sin documento crudo da solo lo de la regla; fuera de 101110–101112 no da nada', () => {
    expect(dlpFindingFacts('101112')).toMatchObject({
      kind: 'copia de documento protegido',
      fileSha256: null,
    });
    expect(dlpFindingFacts('101113', raw)).toBeNull();
    expect(dlpFindingFacts('101160')).toMatchObject({
      kind: 'credencial en correo',
      filePath: null,
    });
    expect(
      dlpFindingFacts('101111', { data: { ...raw.data, integration: 'otra' } })?.endpoint,
    ).toBeNull();
  });
});
