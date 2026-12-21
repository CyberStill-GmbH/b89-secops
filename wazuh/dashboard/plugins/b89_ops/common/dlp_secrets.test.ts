/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import { dlpEvidenceOf } from './dlp_evidence';
import { dlpInvestigateQuery, normalizeDlpInvestigateFilters, parseDlpInvestigation } from './dlp_investigate';
import {
  DLP_SECRETS_SCAN_LIMIT,
  dlpSecretFingerprints,
  DLP_SECRET_TYPES,
  dlpSecretType,
  dlpSecretsQuery,
  isDlpEnvFileName,
  normalizeDlpSecretsFilters,
  parseDlpSecretInventory,
} from './dlp_secrets';

const FP_A = 'a1'.repeat(16);
const FP_B = 'b2'.repeat(16);
const FP_C = 'c3'.repeat(16);

function hit(id: string, at: string, data: Record<string, unknown>, ruleId = '101111') {
  return { _id: id, _source: { timestamp: at, rule: { id: ruleId }, agent: { name: 'PC-DEV-01' }, data: { integration: 'b89_ferrispector', ...data } } };
}

const FILTERS = normalizeDlpSecretsFilters({ host: 'PC-DEV-01', window: '30d' });

describe('DLP · secretos encontrados por equipo', () => {
  it('lee huellas de texto separado por comas o lista y descarta todo lo que no sea hex', () => {
    expect(dlpSecretFingerprints({ secret_fingerprint: FP_A, secret_fingerprints: `${FP_A},${FP_B.toUpperCase()}, ghp_secreto ,${FP_C}` }))
      .toEqual([FP_A, FP_B, FP_C]);
    expect(dlpSecretFingerprints({ secret_fingerprints: [FP_C, 'password=hunter2', 7] })).toEqual([FP_C]);
    expect(dlpSecretFingerprints({ secret_fingerprints: Array.from({ length: 40 }, (_, i) => i.toString(16).padStart(32, '0')) }))
      .toHaveLength(16);
    expect(dlpSecretFingerprints({})).toEqual([]);
  });

  it('acepta solo un equipo con nombre válido y consulta solo ese equipo, sin DSL del navegador', () => {
    expect(normalizeDlpSecretsFilters({ host: 'PC-1 OR *', window: '999d' })).toEqual({ host: null, window: '30d' });
    const query = dlpSecretsQuery(FILTERS);
    expect(query.size).toBe(DLP_SECRETS_SCAN_LIMIT);
    const text = JSON.stringify(query);
    expect(text).toContain('"agent.name":"PC-DEV-01"');
    expect(text).toContain('data.secret_fingerprints');
    expect(text).toContain('101133');
  });

  it('el mismo secreto en dos archivos es un solo renglón; otro secreto es otro renglón', () => {
    const inventory = parseDlpSecretInventory(FILTERS, {
      hits: {
        total: { value: 4 },
        hits: [
          hit('3', '2026-12-20T10:00:00Z', { yara_rule_id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT', file_path: 'C:\\dev\\b\\notas.txt', file_name: 'notas.txt', match_excerpt: 'pass=[hunt•••••r2]', secret_fingerprint: FP_A, secret_fingerprints: FP_A }),
          hit('2', '2026-12-19T10:00:00Z', { yara_rule_id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT', file_path: 'C:\\dev\\a\\.env', file_name: '.env', match_excerpt: 'pass=[hu•••r2]', secret_fingerprint: FP_A, secret_fingerprints: `${FP_A},${FP_B}` }),
          hit('1', '2026-12-18T10:00:00Z', { yara_rule_id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT', file_path: 'C:\\dev\\a\\.env', file_name: '.env', secret_fingerprint: FP_A, secret_fingerprints: FP_A }),
          hit('0', '2026-12-17T10:00:00Z', { yara_rule_id: 'B89_PII_PERU_DNI_CONTEXTUAL', file_path: 'C:\\dev\\clientes.csv', file_name: 'clientes.csv' }, '101110'),
        ],
      },
    });
    expect(inventory).toMatchObject({ readable: 'ok', total: 4, scanned: 4, truncated: false });
    const a = inventory.secrets.find((secret) => secret.fingerprint === FP_A)!;
    expect(a).toMatchObject({ fileCount: 2, events: 3, firstSeen: '2026-12-18T10:00:00Z', lastSeen: '2026-12-20T10:00:00Z', maskedExcerpt: 'pass=[hunt•••••r2]', legacy: false });
    expect(a.files.map((file) => file.name)).toEqual(['notas.txt', '.env']);
    const b = inventory.secrets.find((secret) => secret.fingerprint === FP_B)!;
    // El extracto del evento es de la primera coincidencia: no se atribuye a la segunda huella.
    expect(b).toMatchObject({ fileCount: 1, events: 1, maskedExcerpt: null });
    const legacy = inventory.secrets.find((secret) => secret.legacy)!;
    expect(legacy).toMatchObject({ fingerprint: null, detectors: ['B89_PII_PERU_DNI_CONTEXTUAL'], fileCount: 1 });
    expect(inventory.secrets).toHaveLength(3);
    expect(inventory.secrets[inventory.secrets.length - 1]!.legacy).toBe(true);
  });

  it('marca la salida del equipo y la pone primero; una salida sin huella no abre renglón propio', () => {
    const inventory = parseDlpSecretInventory(FILTERS, {
      hits: {
        total: 3,
        hits: [
          hit('e2', '2026-12-20T11:00:00Z', { protect_channel: 'removable', file_name: 'x.docx' }, '101134'),
          hit('e1', '2026-12-20T09:00:00Z', { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', file_path: 'E:\\x.txt', egress_zone: 'usb', secret_fingerprint: FP_C }, '101132'),
          hit('f1', '2026-12-20T10:00:00Z', { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', file_path: 'C:\\x.txt', secret_fingerprint: FP_B }),
        ],
      },
    });
    expect(inventory.secrets.map((secret) => secret.fingerprint)).toEqual([FP_C, FP_B]);
    expect(inventory.secrets[0]!.egressZones).toEqual(['usb']);
    expect(inventory.secrets[1]!.egressZones).toEqual([]);
  });

  it('avisa cuando el equipo tiene más eventos de los que se agruparon', () => {
    const inventory = parseDlpSecretInventory(FILTERS, {
      hits: { total: { value: 9_000 }, hits: [hit('1', '2026-12-20T10:00:00Z', { file_path: 'C:\\a', secret_fingerprint: FP_A })] },
    });
    expect(inventory).toMatchObject({ total: 9_000, scanned: 1, truncated: true });
  });

  it('la evidencia y la investigación muestran la huella, nunca un valor', () => {
    const source = hit('1', '2026-12-20T10:00:00Z', { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', secret_fingerprint: FP_A, secret_fingerprints: `${FP_A},ghp_abc` })._source;
    expect(dlpEvidenceOf(source)?.secretFingerprints).toEqual([FP_A]);
    const filters = normalizeDlpInvestigateFilters({});
    expect(JSON.stringify(dlpInvestigateQuery(filters))).toContain('data.secret_fingerprint');
    const investigation = parseDlpInvestigation(filters, { hits: { total: 1, hits: [{ _id: '1', _source: source }] } });
    expect(investigation.hits[0]!.secretFingerprints).toEqual([FP_A]);
  });

  it('archivos de entorno: .env, .env.* y *.env; el secreto solo visto ahí queda «inventariado, no alerta»', () => {
    for (const name of ['.env', '.env.local', '.ENV.production', 'prod.env', 'C:\\a\\.env.example']) expect(isDlpEnvFileName(name)).toBe(true);
    for (const name of ['.envrc', 'env.txt', 'environment.ts', null]) expect(isDlpEnvFileName(name)).toBe(false);
    const inventory = parseDlpSecretInventory(FILTERS, {
      hits: {
        total: 2,
        hits: [
          hit('1', '2026-12-20T10:00:00Z', { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', file_path: '/srv/app/.env.production', file_name: '.env.production', secret_fingerprint: FP_A }),
          hit('2', '2026-12-20T10:00:00Z', { yara_rule_id: 'B89_CRED_GITHUB_TOKEN', file_path: '/srv/app/main.py', file_name: 'main.py', secret_fingerprint: FP_B }),
        ],
      },
    });
    expect(inventory.secrets.find((secret) => secret.fingerprint === FP_A)?.onlyInEnvFiles).toBe(true);
    expect(inventory.secrets.find((secret) => secret.fingerprint === FP_B)?.onlyInEnvFiles).toBe(false);
    expect(inventory.files.map((file) => [file.name, file.envFile])).toEqual([['main.py', false], ['.env.production', true]]);
  });

  it('cada detector de la política tiene tipo, formato y proveedor en español', () => {
    for (const id of ['B89_CRED_PRIVATE_KEY_PEM', 'B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN', 'B89_CRED_GOOGLE_API_KEY', 'B89_CRED_AZURE_STORAGE_KEY', 'B89_CRED_OPENAI_API_KEY', 'B89_CRED_AWS_ACCESS_KEY_PAIR', 'B89_SECRET_DATABASE_CONNECTION', 'B89_SECRET_CREDENTIAL_ASSIGNMENT', 'B89_SECRET_SHORT_PASSWORD', 'B89_PII_PERU_DNI_CONTEXTUAL', 'B89_PII_EIGHT_DIGITS', 'B89_PII_PERU_RUC_CONTEXTUAL', 'B89_DLP_EXACT_FILE_FINGERPRINT']) {
      expect(DLP_SECRET_TYPES[id], id).toBeDefined();
    }
    expect(dlpSecretType('B89_CRED_AWS_ACCESS_KEY_PAIR').format).toContain('AKIA');
    expect(dlpSecretType('B89_NUEVA').type).toContain('B89_NUEVA');
    expect(dlpSecretType(null).type).toBe('Tipo desconocido');
  });
});
