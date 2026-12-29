/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
  dlpBunnyQuestion,
  dlpEvidenceOf,
  dlpHeadline,
  formatDlpSize,
  isDlpFindingRule,
} from './dlp_evidence';

/** Documento tal como lo indexa Wazuh para un hallazgo real de Ferrispector (101111). */
const credential = {
  timestamp: '2026-12-07T21:24:54.117+0000',
  rule: {
    level: 8,
    description:
      'B89 DLP: Ferrispector encontró una credencial guardada en un archivo del equipo ADRIAN (regla B89_CRED_GITHUB_TOKEN).',
    id: '101111',
    mitre: {
      id: ['T1552.001'],
      tactic: ['Credential Access'],
      technique: ['Credentials In Files'],
    },
    groups: ['windows', 'sysmon', 'b89_endpoint', 'b89_dlp', 'b89_endpoint'],
  },
  agent: { id: '002', name: 'adrian' },
  data: {
    file_extension: '.TXT',
    file_size_bytes: '36',
    integration: 'b89_ferrispector',
    event_type: 'match',
    observed_at: '2026-12-07T21:24:52.2887140Z',
    policy_sha256: 'b3c6742aabe182a21dc5439c3881488017582a5bf5700b126a42203176e0f1b9',
    file_sha256: '689AB156A2EA2C33A4DB036ED209A217DB3A3B152463BA8ABB880B1CAF2564D1',
    yara_rule_id: 'B89_CRED_GITHUB_TOKEN',
    endpoint: 'ADRIAN',
  },
};

describe('evidencia DLP de una alerta', () => {
  it('lee un hallazgo real de Ferrispector en lenguaje claro', () => {
    const evidence = dlpEvidenceOf(credential);
    expect(evidence).toMatchObject({
      kind: 'credential',
      ruleId: '101111',
      detector: 'B89_CRED_GITHUB_TOKEN',
      what: 'Tokens de GitHub',
      endpoint: 'ADRIAN',
      extension: '.txt',
      sizeBytes: 36,
      fileSha256: '689ab156a2ea2c33a4db036ed209a217db3a3b152463ba8abb880b1caf2564d1',
      mitre: ['T1552.001'],
    });
    expect(dlpHeadline(evidence!)).toBe('Tokens de GitHub en un archivo .txt · ADRIAN');
  });

  it('la copia exacta se nombra aunque no traiga regla YARA', () => {
    const evidence = dlpEvidenceOf({
      rule: { id: '101112' },
      data: { integration: 'b89_ferrispector', file_sha256: 'x' },
    });
    expect(evidence?.kind).toBe('fingerprint');
    expect(evidence?.what).toBe('Copia de un documento protegido');
    // Una huella mal formada no se muestra como si fuera válida.
    expect(evidence?.fileSha256).toBeNull();
  });

  it('explica un archivo que salió del equipo: cifrado, legible o imposible de revisar', () => {
    const egress = (id: string, data = {}) =>
      dlpEvidenceOf({ ...credential, rule: { id }, data: { ...credential.data, ...data } });
    expect(egress('101133')).toMatchObject({ kind: 'encrypted', what: 'Tokens de GitHub' });
    expect(egress('101134')?.summary).toContain('se puede leer');
    expect(egress('101136', { yara_rule_id: undefined })).toMatchObject({
      kind: 'unreadable',
      what: 'Archivo que no se puede revisar',
    });
    expect(egress('101135')).toBeNull();
  });

  it('ignora lo que no es un hallazgo DLP (salud del agente, otras reglas, otra integración)', () => {
    expect(
      dlpEvidenceOf({ rule: { id: '101113' }, data: { integration: 'b89_ferrispector' } }),
    ).toBeNull();
    expect(dlpEvidenceOf({ rule: { id: '5716' } })).toBeNull();
    expect(dlpEvidenceOf({ rule: { id: '101110' }, data: { integration: 'otra' } })).toBeNull();
    expect(dlpEvidenceOf(null)).toBeNull();
    expect(isDlpFindingRule('101110')).toBe(true);
    expect(isDlpFindingRule(null)).toBe(false);
  });

  it('tamaños legibles', () => {
    expect(formatDlpSize(36)).toBe('36 bytes');
    expect(formatDlpSize(1)).toBe('1 byte');
    expect(formatDlpSize(2400000)).toMatch(/^2[.,]3 MB$/u);
    expect(formatDlpSize(null)).toBeNull();
  });

  it('la pregunta a Bunny lleva el hallazgo y pide correlación e informe', () => {
    const question = dlpBunnyQuestion(
      { id: 'a-1', priority: 'P2', occurredAt: '2026-12-07T21:24:54.117Z' },
      dlpEvidenceOf(credential)!,
    );
    expect(question).toContain('Tokens de GitHub (regla B89_CRED_GITHUB_TOKEN)');
    expect(question).toContain('Equipo: ADRIAN.');
    expect(question).toContain('extensión .txt, 36 bytes, SHA-256 689ab156');
    expect(question).toContain('mismo SHA-256 en otros equipos');
    expect(question).toContain('informe');
  });
});
