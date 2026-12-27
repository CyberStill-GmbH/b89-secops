/**
 * Hallazgos RabbitDLP (docs/10 · N22): una alerta por archivo con algún secreto que el equipo no
 * conocía; reescaneos y copias del mismo secreto no alertan; los archivos de entorno solo se
 * inventarían; la salida siempre alerta (@b89/detection · dlp-dedupe.ts, extensión `b89.dlp`).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { InMemorySoc } from '@b89/soc';
import { normalizeWazuhAlert } from '@b89/telemetry/wazuh';

import { buildApi } from '../src/bootstrap.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';

let runtime: SecOpsRuntime;
let stop: () => Promise<void>;
let sequence = 0;

const SECRET_A = 'a1'.repeat(16);
const SECRET_B = 'b2'.repeat(16);
const PLAINTEXT = 'ghp_SyntheticPlaintextSecretValue0001';

interface Finding {
  readonly agent?: { readonly id: string; readonly name: string };
  readonly ruleId?: string;
  readonly level?: number;
  readonly detector?: string;
  readonly path: string;
  readonly fingerprints?: readonly string[];
  readonly egressZone?: string;
  readonly fileSha256?: string;
  readonly minutesAgo?: number;
}

function event(finding: Finding) {
  sequence += 1;
  const at = new Date(Date.now() - (finding.minutesAgo ?? 1) * 60_000 + sequence).toISOString();
  const agent = finding.agent ?? { id: '017', name: 'dev-pc-01' };
  const result = normalizeWazuhAlert(
    {
      record: {
        sourceRecordId: `dlp-${sequence}`,
        dataset: 'alerts',
        collectedAt: at,
        raw: {
          timestamp: at,
          rule: {
            id: finding.ruleId ?? '101111',
            level: finding.level ?? 8,
            description: `B89 DLP: Ferrispector encontró una credencial guardada en un archivo del equipo ${agent.name} (regla B89_CRED_GITHUB_TOKEN).`,
            groups: ['b89_dlp', 'b89_endpoint'],
          },
          agent,
          data: {
            integration: 'b89_ferrispector',
            event_type: 'match',
            endpoint: agent.name,
            yara_rule_id: finding.detector ?? 'B89_CRED_GITHUB_TOKEN',
            file_path: finding.path,
            file_name: finding.path.split(/[\\/]/u).pop(),
            file_sha256: finding.fileSha256 ?? `${sequence}`.padStart(64, 'c'),
            match_excerpt: 'TOKEN=[ghp_\u2022\u2022\u2022\u2022\u2022\u202201]',
            ...(finding.fingerprints
              ? {
                  secret_fingerprint: finding.fingerprints[0],
                  secret_fingerprints: finding.fingerprints.join(','),
                  secret_count: finding.fingerprints.length,
                }
              : {}),
            ...(finding.egressZone ? { egress_zone: finding.egressZone, egress_action: 'alerted' } : {}),
          },
        },
      },
      raw: { ref: `raw:dlp-${sequence}`, sha256: 'd'.repeat(64), mediaType: 'application/json', sizeBytes: 900 },
    },
    {
      tenantId: runtime.tenantId,
      instanceId: 'siem-b89-lab',
      connector: 'b89-wazuh-indexer',
      connectorVersion: '1.0.0',
      receivedAt: new Date(at),
    },
  );
  if (result.status !== 'normalized') throw new Error('evento DLP de prueba en cuarentena');
  return result.event;
}

function alertCount(): number {
  return (runtime.soc as InMemorySoc).alertRows.size;
}

beforeAll(async () => {
  const built = await buildApi(
    { B89_PROFILE: 'test', AWS_REGION: 'us-east-1', B89_ENTITY_REF_KEY: 'synthetic-entity-reference-for-test-suite' },
    () => {},
  );
  runtime = built.runtime;
  stop = built.stop;
});

afterAll(async () => {
  await stop();
});

describe('DLP: una alerta por archivo con secretos nuevos', () => {
  it('el mismo secreto en dos archivos del mismo equipo genera una sola alerta', async () => {
    const before = alertCount();
    expect(await runtime.promoteEvent(event({ path: 'C:\\repo\\config.yml', fingerprints: [SECRET_A] }))).toBe(
      'promoted',
    );
    expect(
      await runtime.promoteEvent(event({ path: 'C:\\Users\\dev\\notas.txt', fingerprints: [SECRET_A] })),
    ).toBe('duplicate');
    // Reescaneo del primer archivo (aunque lo hayan tocado): tampoco alerta.
    expect(
      await runtime.promoteEvent(event({ path: 'C:\\repo\\config.yml', fingerprints: [SECRET_A], minutesAgo: 0 })),
    ).toBe('duplicate');
    expect(alertCount()).toBe(before + 1);
    const title = [...(runtime.soc as InMemorySoc).alertRows.values()].at(-1)?.title;
    expect(title).toContain('1 secreto en el archivo (nuevo)');
  });

  it('archivos de entorno: el secreto se inventaría sin alertar y no queda como conocido', async () => {
    const before = alertCount();
    const envSecret = 'e5'.repeat(16);
    for (const path of ['C:\\repo\\.env', '/srv/app/.env.production', 'C:\\repo\\.ENV.local', '/srv/prod.env']) {
      expect(await runtime.promoteEvent(event({ path, fingerprints: [envSecret] }))).toBe('suppressed');
    }
    expect(alertCount()).toBe(before);
    // El mismo secreto copiado fuera del .env sí alerta, una vez.
    expect(await runtime.promoteEvent(event({ path: 'C:\\repo\\src\\app.ts', fingerprints: [envSecret] }))).toBe(
      'promoted',
    );
    // La salida de un .env alerta siempre.
    expect(
      await runtime.promoteEvent(
        event({ ruleId: '101132', level: 12, path: 'E:\\.env', fingerprints: [envSecret], egressZone: 'usb' }),
      ),
    ).toBe('promoted');
    expect(alertCount()).toBe(before + 2);
  });

  it('un archivo con varios secretos: una sola alerta aunque llegue un evento por regla', async () => {
    const before = alertCount();
    const one = 'f1'.repeat(16);
    const two = 'f2'.repeat(16);
    const agent = { id: '021', name: 'dev-pc-05' };
    const path = 'C:\\repo\\settings.json';
    expect(await runtime.promoteEvent(event({ agent, path, fingerprints: [one, two] }))).toBe('promoted');
    const title = [...(runtime.soc as InMemorySoc).alertRows.values()].at(-1)?.title;
    expect(title).toContain('2 secretos en el archivo (todos nuevos)');
    const third = 'f3'.repeat(16);
    expect(
      await runtime.promoteEvent(
        event({ agent, path, detector: 'B89_SECRET_CREDENTIAL_ASSIGNMENT', fingerprints: [third] }),
      ),
    ).toBe('duplicate');
    // El tercero quedó conocido: en otro archivo ya no alerta.
    expect(await runtime.promoteEvent(event({ agent, path: 'C:\\otro.txt', fingerprints: [third] }))).toBe(
      'duplicate',
    );
    expect(alertCount()).toBe(before + 1);
  });

  it('los secretos conocidos son durables: el reclamo es atómico y se deshace si falla la alerta', async () => {
    const store = (runtime.soc as InMemorySoc).dlpKnownSecrets;
    const claimed = await store.claim(runtime.tenantId, ['dlp-secret:' + '0'.repeat(40)], new Date(), 'r1');
    expect(claimed).toHaveLength(1);
    expect(await store.claim(runtime.tenantId, ['dlp-secret:' + '0'.repeat(40)], new Date(), 'r2')).toHaveLength(0);
    await store.release(runtime.tenantId, claimed, 'r2');
    expect(await store.known(runtime.tenantId, claimed)).toHaveLength(1);
    await store.release(runtime.tenantId, claimed, 'r1');
    expect(await store.known(runtime.tenantId, claimed)).toHaveLength(0);
  });

  it('un secreto distinto alerta por separado; un archivo con uno viejo y uno nuevo también', async () => {
    const before = alertCount();
    expect(await runtime.promoteEvent(event({ path: 'C:\\repo\\b.txt', fingerprints: [SECRET_B] }))).toBe('promoted');
    const mixed = 'c3'.repeat(16);
    expect(
      await runtime.promoteEvent(event({ path: 'C:\\repo\\mix.txt', fingerprints: [SECRET_A, mixed] })),
    ).toBe('promoted');
    expect(
      await runtime.promoteEvent(event({ path: 'C:\\repo\\otra.txt', fingerprints: [mixed, SECRET_B] })),
    ).toBe('duplicate');
    expect(alertCount()).toBe(before + 2);
  });

  it('el mismo secreto en otro equipo genera su propia alerta', async () => {
    const before = alertCount();
    const other = { id: '018', name: 'dev-pc-02' };
    expect(
      await runtime.promoteEvent(event({ agent: other, path: 'C:\\repo\\config.yml', fingerprints: [SECRET_A] })),
    ).toBe('promoted');
    expect(alertCount()).toBe(before + 1);
  });

  it('agente anterior sin huella: deduplica por detector y archivo', async () => {
    const before = alertCount();
    const agent = { id: '019', name: 'dev-pc-03' };
    expect(await runtime.promoteEvent(event({ agent, path: 'C:\\old\\a.txt' }))).toBe('promoted');
    expect(await runtime.promoteEvent(event({ agent, path: 'C:\\OLD\\A.txt' }))).toBe('duplicate');
    expect(await runtime.promoteEvent(event({ agent, path: 'C:\\old\\b.txt' }))).toBe('promoted');
    expect(alertCount()).toBe(before + 2);
  });

  it('la salida del equipo siempre alerta, aunque el secreto ya estuviera alertado en reposo', async () => {
    const before = alertCount();
    const egress = (zone: string, minutesAgo = 1) =>
      event({
        ruleId: '101132',
        level: 12,
        path: 'E:\\copia.txt',
        fingerprints: [SECRET_A],
        egressZone: zone,
        minutesAgo,
      });
    expect(await runtime.promoteEvent(egress('usb'))).toBe('promoted');
    // Repetición exacta (mismo secreto y canal) dentro de la hora: no repite la alerta.
    expect(await runtime.promoteEvent(egress('usb'))).toBe('duplicate');
    // Otro canal sí alerta.
    expect(await runtime.promoteEvent(egress('cloud'))).toBe('promoted');
    expect(alertCount()).toBe(before + 2);
  });

  it('pasada la ventana de una hora, la misma salida vuelve a alertar', async () => {
    const before = alertCount();
    const egress = (minutesAgo: number) =>
      event({ ruleId: '101132', level: 12, path: 'E:\\b.txt', fingerprints: [SECRET_B], egressZone: 'usb', minutesAgo });
    expect(await runtime.promoteEvent(egress(180))).toBe('promoted');
    expect(await runtime.promoteEvent(egress(2))).toBe('promoted');
    expect(alertCount()).toBe(before + 2);
  });

  it('ni la alerta ni el evento normalizado llevan el secreto en claro ni la ruta', async () => {
    const normalized = event({ path: 'C:\\secreto\\claves.txt', fingerprints: ['d4'.repeat(16)] });
    const serializedEvent = JSON.stringify(normalized);
    expect(serializedEvent).not.toContain(PLAINTEXT);
    expect(serializedEvent).not.toContain('claves.txt');
    expect(await runtime.promoteEvent(normalized)).toBe('promoted');
    const alerts = JSON.stringify([...(runtime.soc as InMemorySoc).alertRows.values()]);
    expect(alerts).not.toContain(PLAINTEXT);
    expect(alerts).not.toContain('d4'.repeat(16));
    expect(alerts).toMatch(/dlp-secret:[0-9a-f]{40}/u);
  });
});
