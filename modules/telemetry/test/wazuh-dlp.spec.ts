import { describe, expect, it } from 'vitest';

import { dlpSecretFingerprints, isDlpEnvFileName, projectDlpFinding } from '../src/wazuh-dlp.js';

const base = {
  agent: { id: '017', name: 'dev-pc-01' },
  data: {
    integration: 'b89_ferrispector',
    event_type: 'match',
    endpoint: 'dev-pc-01',
    yara_rule_id: 'B89_SECRET_CREDENTIAL_ASSIGNMENT',
    file_path: 'C:\\Users\\dev\\Claves.txt',
    file_sha256: 'A'.repeat(64),
    secret_fingerprint: 'ab'.repeat(16),
    secret_fingerprints: `${'ab'.repeat(16)},${'cd'.repeat(16)},no-hex,${'ab'.repeat(16)}`,
  },
};

describe('extensión b89.dlp (hallazgos RabbitDLP)', () => {
  it('proyecta equipo, detector, huellas válidas, hash de ruta y SHA-256 sin ruta en claro', () => {
    const projected = projectDlpFinding(base);
    expect(projected).toMatchObject({
      version: 1,
      endpoint: '017',
      detector: 'B89_SECRET_CREDENTIAL_ASSIGNMENT',
      secretFingerprints: ['ab'.repeat(16), 'cd'.repeat(16)],
      fileSha256: 'a'.repeat(64),
    });
    expect(projected?.['fileKey']).toMatch(/^[0-9a-f]{64}$/u);
    expect(JSON.stringify(projected)).not.toContain('Claves.txt');
    // La ruta se compara sin mayúsculas (Windows).
    const lower = projectDlpFinding({ ...base, data: { ...base.data, file_path: 'c:\\users\\dev\\claves.txt' } });
    expect(lower?.['fileKey']).toBe(projected?.['fileKey']);
  });

  it('acepta la lista como arreglo y la acota a 16', () => {
    const many = Array.from({ length: 20 }, (_, index) => index.toString(16).padStart(32, '0'));
    expect(dlpSecretFingerprints({ secret_fingerprints: many })).toHaveLength(16);
  });

  it('agentes anteriores: sin huellas; otras integraciones: sin extensión', () => {
    const { secret_fingerprint: _f, secret_fingerprints: _l, ...old } = base.data;
    expect(projectDlpFinding({ ...base, data: old })?.['secretFingerprints']).toEqual([]);
    expect(projectDlpFinding({ ...base, data: { ...base.data, integration: 'sysmon' } })).toBeUndefined();
  });

  it('el canal de salida viene de egress_zone o protect_channel', () => {
    expect(projectDlpFinding({ ...base, data: { ...base.data, egress_zone: 'USB' } })?.['channel']).toBe('usb');
    expect(
      projectDlpFinding({ ...base, data: { ...base.data, event_type: 'file_protection', protect_channel: 'cloud' } })?.[
        'channel'
      ],
    ).toBe('cloud');
  });
});

describe('archivos de entorno (docs/10 · N22)', () => {
  it('reconoce .env, .env.* y *.env sin distinguir mayúsculas', () => {
    for (const name of ['.env', '.env.local', '.ENV.Production', '.env.example', 'prod.env', 'C:\\repo\\.env', '/srv/app/.env.test']) {
      expect(isDlpEnvFileName(name)).toBe(true);
    }
    for (const name of ['.envrc', 'env.txt', 'environment.ts', '.env-backup', 'config.yml', '.env/']) {
      expect(isDlpEnvFileName(name)).toBe(false);
    }
  });

  it('la extensión lleva envFile sin el nombre del archivo', () => {
    const projected = projectDlpFinding({
      agent: { id: '017' },
      data: { integration: 'b89_ferrispector', file_path: '/srv/app/.env.local', file_name: '.env.local' },
    });
    expect(projected?.['envFile']).toBe(true);
    expect(JSON.stringify(projected)).not.toContain('.env.local');
  });
});
