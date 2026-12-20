/**
 * Política de profundidad de detección: EDM, shingling y OCR nacen apagados y solo se
 * encienden con un PUT explícito. El contrato rechaza identificadores, texto y rutas, y el
 * recorte de alertas los deja fuera.
 */

import { describe, expect, it } from 'vitest';

import {
  DISABLED_DETECTION_DEPTH,
  parseDetectionDepth,
  sanitizeDetectionDepthAlert,
} from '../src/soc/dlp-detection-depth.js';
import { agent, console, failure, harness } from './dlp-harness.js';

const BASE_POLICY = {
  policyVersion: '1.1.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
  fingerprintsSha256: [] as string[],
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] as unknown[] },
};

const ENABLED_EDM = {
  edm: { enabled: true },
  shingling: { enabled: false },
  ocr: { enabled: false },
};

describe('parseDetectionDepth', () => {
  it('trata la ausencia como los tres detectores apagados', () => {
    expect(parseDetectionDepth(undefined)).toEqual(DISABLED_DETECTION_DEPTH);
    expect(parseDetectionDepth(null)).toEqual(DISABLED_DETECTION_DEPTH);
  });

  it('acepta el encendido explícito y rechaza catálogo, identificadores o rutas', () => {
    expect(parseDetectionDepth(ENABLED_EDM)).toEqual(ENABLED_EDM);
    expect(parseDetectionDepth({ ...ENABLED_EDM, edm: { enabled: true, hashes: [] } })).toBeNull();
    expect(
      parseDetectionDepth({
        edm: { enabled: true, identifiers: ['CUST-1'] },
        shingling: { enabled: false },
        ocr: { enabled: false },
      }),
    ).toBeNull();
    expect(
      parseDetectionDepth({
        edm: { enabled: false },
        shingling: { enabled: false },
        ocr: { enabled: true, path: '/tmp/scan.pdf' },
      }),
    ).toBeNull();
  });
});

describe('sanitizeDetectionDepthAlert', () => {
  it('quita texto, rutas e identificadores y conserva el detector', () => {
    expect(
      sanitizeDetectionDepthAlert({
        detector: 'edm',
        match_count: 1,
        file_path: '/home/ana/nomina.xlsx',
        file_name: 'nomina.xlsx',
        identifier: 'CUST-9f3a',
        text: 'contenido del documento',
        match_excerpt: 'CUST-9f3a',
      }),
    ).toEqual({ detector: 'edm', match_count: 1 });
  });
});

describe('política DLP · detectores de profundidad', () => {
  it('la política por defecto y un PUT sin el campo dejan EDM, shingling y OCR apagados', async () => {
    const { controller } = harness();
    const initial = await controller.getPolicy(console());
    expect(initial.detectionDepth).toEqual(DISABLED_DETECTION_DEPTH);

    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    const published = await controller.getPolicy(console());
    expect(published.detectionDepth).toEqual(DISABLED_DETECTION_DEPTH);
    expect(published.enabledRuleIds).not.toContain('edm');
    expect(published.enabledRuleIds).not.toContain('shingling');
    expect(published.enabledRuleIds).not.toContain('ocr');

    const enrollment = await controller.createEnrollmentToken(console());
    const enrolled = await controller.enrollAgent(agent(enrollment.token), {
      hostname: 'PC-1',
      agentId: 'a1',
    });
    const agentPolicy = await controller.getAgentPolicy(agent(enrolled.endpointCredential));
    expect(agentPolicy.detectionDepth).toEqual(DISABLED_DETECTION_DEPTH);
  });

  it('un PUT explícito enciende solo el detector pedido y lo entrega al agente', async () => {
    const { controller } = harness();
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    const saved = await controller.putPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
      detectionDepth: {
        edm: { enabled: true },
        shingling: { enabled: true },
        ocr: { enabled: false },
      },
    });
    expect(saved.detectionDepth).toEqual({
      edm: { enabled: true },
      shingling: { enabled: true },
      ocr: { enabled: false },
    });

    const enrollment = await controller.createEnrollmentToken(console());
    const enrolled = await controller.enrollAgent(agent(enrollment.token), {
      hostname: 'PC-2',
      agentId: 'a2',
    });
    const agentPolicy = await controller.getAgentPolicy(agent(enrolled.endpointCredential));
    expect(agentPolicy.detectionDepth).toEqual(saved.detectionDepth);
    expect(JSON.stringify(agentPolicy)).not.toMatch(/identifier|file_path|salt/u);
  });

  it('rechaza un PUT que intente colar identificadores o rutas en la política', async () => {
    const { controller } = harness();
    expect(
      await failure(() =>
        controller.putPolicy(console(), {
          expectedRevision: 0,
          ...BASE_POLICY,
          detectionDepth: {
            edm: { enabled: true, identifiers: ['CUST-9f3a'] },
            shingling: { enabled: false },
            ocr: { enabled: false },
          },
        }),
      ),
    ).toBe(422);
    expect((await controller.getPolicy(console())).revision).toBe(0);
  });

  it('la vista previa informa el encendido sin guardar', async () => {
    const { controller } = harness();
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    const preview = await controller.previewPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
      detectionDepth: ENABLED_EDM,
    });
    expect(preview.operations).toContain('detection-depth-enabled');
    expect(preview.detectionDepth).toEqual({
      from: DISABLED_DETECTION_DEPTH,
      to: ENABLED_EDM,
    });
    expect((await controller.getPolicy(console())).detectionDepth).toEqual(
      DISABLED_DETECTION_DEPTH,
    );
  });
});
