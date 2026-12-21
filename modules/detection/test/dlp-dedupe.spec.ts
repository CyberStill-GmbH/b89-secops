import { describe, expect, it } from 'vitest';

import type { SecurityEvent } from '@b89/contracts';

import { dlpDedupePlan, isDlpRepeat } from '../src/dlp-dedupe.js';

function event(ruleId: string, dlp: Record<string, unknown> | undefined, tenant = 't1'): SecurityEvent {
  return {
    tenant: { id: tenant },
    detection: { rule: { id: ruleId, name: 'B89 DLP', provider: 'wazuh', groups: ['b89_dlp'] } },
    ...(dlp ? { extensions: { 'b89.dlp': { version: 1, ...dlp } } } : {}),
  } as unknown as SecurityEvent;
}

const A = 'a'.repeat(32);
const B = 'b'.repeat(32);

describe('deduplicación DLP por secreto', () => {
  it('en reposo: la clave depende de equipo y huella, no del archivo ni del detector', () => {
    const one = dlpDedupePlan(event('101111', { endpoint: '017', detector: 'X', fileKey: '1', secretFingerprints: [A] }));
    const two = dlpDedupePlan(event('101110', { endpoint: '017', detector: 'Y', fileKey: '2', secretFingerprints: [A] }));
    const other = dlpDedupePlan(event('101111', { endpoint: '018', fileKey: '1', secretFingerprints: [A] }));
    expect(one).toMatchObject({ mode: 'at_rest', basis: 'fingerprint' });
    expect(one?.keys).toEqual(two?.keys);
    expect(other?.keys).not.toEqual(one?.keys);
    expect(one?.keys[0]).toMatch(/^dlp-secret:[0-9a-f]{40}$/u);
  });

  it('repetido solo si todas las huellas ya tienen alerta', () => {
    const plan = dlpDedupePlan(event('101111', { endpoint: '017', secretFingerprints: [A, B] }))!;
    const onlyA = dlpDedupePlan(event('101111', { endpoint: '017', secretFingerprints: [A] }))!;
    expect(isDlpRepeat(plan, [{ entityKeys: onlyA.keys }])).toBe(false);
    expect(isDlpRepeat(plan, [{ entityKeys: plan.keys }])).toBe(true);
  });

  it('agente anterior: detector + archivo; copia exacta: SHA-256 del documento', () => {
    expect(dlpDedupePlan(event('101110', { endpoint: '017', detector: 'X', fileKey: 'f', secretFingerprints: [] })))
      .toMatchObject({ basis: 'file', mode: 'at_rest' });
    expect(
      dlpDedupePlan(event('101112', { endpoint: '017', fileSha256: 'c'.repeat(64), secretFingerprints: [] })),
    ).toMatchObject({ basis: 'document' });
    expect(dlpDedupePlan(event('101110', { endpoint: '017', secretFingerprints: [] }))).toBeUndefined();
  });

  it('salida: ventana corta y clave distinta por canal; un hallazgo con zona cuenta como salida', () => {
    const usb = dlpDedupePlan(event('101132', { endpoint: '017', channel: 'usb', secretFingerprints: [A] }))!;
    const cloud = dlpDedupePlan(event('101132', { endpoint: '017', channel: 'cloud', secretFingerprints: [A] }))!;
    const rest = dlpDedupePlan(event('101111', { endpoint: '017', secretFingerprints: [A] }))!;
    expect(usb.mode).toBe('egress');
    expect(usb.horizonMs).toBe(60 * 60 * 1000);
    expect(usb.keys).not.toEqual(cloud.keys);
    expect(usb.keys).not.toEqual(rest.keys);
    expect(dlpDedupePlan(event('101111', { endpoint: '017', channel: 'usb', secretFingerprints: [A] }))?.mode).toBe(
      'egress',
    );
    expect(
      dlpDedupePlan(event('101133', { endpoint: '017', channel: 'usb', fileSha256: 'c'.repeat(64), secretFingerprints: [] })),
    ).toMatchObject({ mode: 'egress', basis: 'file' });
  });

  it('otras reglas o sin extensión: sin plan', () => {
    expect(dlpDedupePlan(event('5716', { endpoint: '017', secretFingerprints: [A] }))).toBeUndefined();
    expect(dlpDedupePlan(event('101111', undefined))).toBeUndefined();
  });

  it('archivo de entorno: inventario sin alerta en reposo; la salida sigue alertando', () => {
    const atRest = dlpDedupePlan(event('101111', { endpoint: '017', fileKey: 'f', envFile: true, secretFingerprints: [A] }));
    expect(atRest?.mode).toBe('inventory_only');
    const egress = dlpDedupePlan(
      event('101132', { endpoint: '017', channel: 'usb', envFile: true, secretFingerprints: [A] }),
    );
    expect(egress?.mode).toBe('egress');
  });

  it('en reposo: clave de archivo estable para una alerta por archivo', () => {
    const one = dlpDedupePlan(event('101111', { endpoint: '017', detector: 'X', fileKey: 'f', secretFingerprints: [A] }));
    const two = dlpDedupePlan(event('101111', { endpoint: '017', detector: 'Y', fileKey: 'f', secretFingerprints: [B] }));
    const other = dlpDedupePlan(event('101111', { endpoint: '017', fileKey: 'g', secretFingerprints: [B] }));
    const pii = dlpDedupePlan(event('101110', { endpoint: '017', fileKey: 'f', secretFingerprints: [B] }));
    expect(pii?.fileKey).not.toBe(one?.fileKey);
    expect(one?.fileKey).toMatch(/^dlp-file:[0-9a-f]{40}$/u);
    expect(one?.fileKey).toBe(two?.fileKey);
    expect(other?.fileKey).not.toBe(one?.fileKey);
  });
});
