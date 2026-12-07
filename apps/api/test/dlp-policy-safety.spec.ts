/**
 * Operación sostenida y cambios seguros de política DLP: resumen de escaneo en el acuse
 * (`lastScan`), 409 con la revisión publicada ante edición concurrente y vista previa de impacto
 * sin efectos.
 */

import { HttpException } from '@nestjs/common';
import { describe, expect, it } from 'vitest';

import { agent, console, failure, harness } from './dlp-harness.js';

const BASE_POLICY = {
  policyVersion: '1.1.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
  fingerprintsSha256: [] as string[],
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] as unknown[] },
};
const FINGERPRINT_A = 'a'.repeat(64);
const FINGERPRINT_B = 'b'.repeat(64);
const GROUP = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';

function summary(overrides: Record<string, unknown> = {}) {
  return {
    trigger: 'periodic',
    startedAt: '2026-11-22T14:58:00Z',
    completedAt: '2026-11-22T14:59:30.1234567Z',
    durationMs: 90_123,
    rootsConfigured: 2,
    rootsInaccessible: 0,
    directoriesInaccessible: 0,
    filesExamined: 120,
    filesSkipped: 3,
    filesFailed: 0,
    cacheHits: 4_000,
    skippedByReason: { symlink: 1, reparsePoint: 0, notRegular: 0, policyNotReady: 0, vanished: 2 },
    policyRevision: 1,
    storageStatus: 'ok',
    storageCode: null,
    ...overrides,
  };
}

async function enrolled(controller: ReturnType<typeof harness>['controller']) {
  const issued = await controller.createEnrollmentToken(console());
  const { endpointCredential } = await controller.enrollAgent(agent(issued.token), {
    hostname: 'PC-1',
    agentId: 'a1',
  });
  return { id: issued.id, credential: endpointCredential };
}

async function conflictBody(action: () => Promise<unknown>) {
  try {
    await action();
  } catch (error) {
    expect(error).toBeInstanceOf(HttpException);
    expect((error as HttpException).getStatus()).toBe(409);
    return (error as HttpException).getResponse() as Record<string, unknown>;
  }
  throw new Error('se esperaba un conflicto');
}

describe('resumen de escaneo en el acuse (lastScan)', () => {
  it('se guarda con su propia hora y se expone aparte de la revisión y del contacto', async () => {
    const { controller, advance } = harness();
    const endpoint = await enrolled(controller);
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });

    // Sin resumen todavía: política y contacto existen, la cobertura es desconocida.
    let item = (await controller.listEndpoints(console())).items[0]!;
    expect(item.lastScan).toBeNull();

    const ack = await controller.acknowledgePolicy(agent(endpoint.credential), {
      revision: 1,
      policyVersion: '1.1.0',
      usbControl: { status: 'not-applicable', code: 'NOT_WINDOWS' },
      scanSummary: summary(),
    });
    expect(ack.scanSummary).toBe('accepted');

    item = (await controller.listEndpoints(console())).items[0]!;
    expect(item.status).toBe('current');
    expect(item.lastScan).toMatchObject({
      source: 'endpoint-agent',
      reportedAt: '2026-11-22T15:00:00.000Z',
      completedAt: '2026-11-22T14:59:30.123Z',
      coverage: 'complete',
      policyRevision: 1,
      roots: { configured: 2, inaccessible: 0 },
      files: { examined: 120, skipped: 3, failed: 0, cacheHits: 4_000 },
      storage: { status: 'ok', code: null },
    });

    // Un acuse posterior sin resumen (agente anterior) conserva el último recibido.
    advance(30_000);
    const legacy = await controller.acknowledgePolicy(agent(endpoint.credential), {
      revision: 1,
      policyVersion: '1.1.0',
      usbControl: { status: 'not-applicable', code: 'NOT_WINDOWS' },
    });
    expect(legacy.scanSummary).toBe('absent');
    item = (await controller.listEndpoints(console())).items[0]!;
    expect(item.lastSeenAt).toBe('2026-11-22T15:00:30.000Z');
    expect(item.lastScan?.reportedAt).toBe('2026-11-22T15:00:00.000Z');
  });

  it('calcula la cobertura con los contadores y conserva el estado de almacenamiento', async () => {
    const { controller } = harness();
    const endpoint = await enrolled(controller);
    const ack = (scanSummary: unknown) =>
      controller.acknowledgePolicy(agent(endpoint.credential), {
        revision: 0,
        policyVersion: '1.0.0',
        usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
        scanSummary,
      });

    await ack(
      summary({ rootsInaccessible: 1, storageStatus: 'degraded', storageCode: 'LOW_DISK_SPACE' }),
    );
    let scan = (await controller.listEndpoints(console())).items[0]!.lastScan;
    expect(scan).toMatchObject({
      coverage: 'partial',
      storage: { status: 'degraded', code: 'LOW_DISK_SPACE' },
    });

    await ack(summary({ rootsInaccessible: 2 }));
    scan = (await controller.listEndpoints(console())).items[0]!.lastScan;
    expect(scan?.coverage).toBe('none');

    await ack(summary({ filesFailed: 4 }));
    scan = (await controller.listEndpoints(console())).items[0]!.lastScan;
    expect(scan?.coverage).toBe('partial');
  });

  it('un resumen fuera de contrato se descarta sin bloquear el acuse de la política', async () => {
    const { controller } = harness();
    const endpoint = await enrolled(controller);
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    const invalid = [
      summary({ path: 'C:\\Users\\ana\\secreto.txt', padding: 'x'.repeat(2_100) }),
      summary({ skippedByReason: { 'C:\\carpeta': 1 } }),
      summary({ filesExamined: -1 }),
      summary({ rootsInaccessible: 3 }),
      summary({ completedAt: '2026-11-22T14:00:00Z' }),
      summary({ completedAt: '2026-11-23T15:00:00Z' }),
      summary({ trigger: 'manual' }),
      summary({ storageCode: 'DISCO_LLENO' }),
      'texto',
    ];
    for (const scanSummary of invalid) {
      const result = await controller.acknowledgePolicy(agent(endpoint.credential), {
        revision: 1,
        policyVersion: '1.1.0',
        usbControl: { status: 'not-applicable', code: 'NOT_WINDOWS' },
        scanSummary,
      });
      expect(result).toMatchObject({ appliedRevision: 1, scanSummary: 'rejected' });
    }
    const item = (await controller.listEndpoints(console())).items[0]!;
    expect(item.status).toBe('current');
    expect(item.lastScan).toBeNull();
  });

  it('solo guarda los campos del contrato: claves extra no llegan a la consola', async () => {
    const { controller, store } = harness();
    const endpoint = await enrolled(controller);
    await controller.acknowledgePolicy(agent(endpoint.credential), {
      revision: 0,
      policyVersion: '1.0.0',
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
      scanSummary: summary({ hostname: 'PC-1', note: 'extra' }),
    });
    const stored = store.rows.get(endpoint.id)!.lastScan as Record<string, unknown>;
    expect(stored).not.toHaveProperty('hostname');
    expect(stored).not.toHaveProperty('note');
    expect(Buffer.byteLength(JSON.stringify(stored))).toBeLessThan(1_024);
  });
});

describe('edición concurrente de la política', () => {
  it('el 409 incluye la revisión publicada para reconciliar el borrador', async () => {
    const { controller } = harness();
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    // Otra persona publica la revisión 2 mientras la primera edita sobre la 1.
    await controller.putPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
    });
    const body = await conflictBody(() =>
      controller.putPolicy(console(), {
        expectedRevision: 1,
        ...BASE_POLICY,
        fingerprintsSha256: [FINGERPRINT_A],
      }),
    );
    expect(body).toMatchObject({
      code: 'STATE_CONFLICT',
      correlationId: expect.any(String),
      publishedRevision: 2,
      published: {
        revision: 2,
        enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
        fingerprintsSha256: [],
      },
    });
    // La publicación vigente no cambió y el borrador reconciliado se guarda con la revisión nueva.
    expect((await controller.getPolicy(console())).revision).toBe(2);
    const saved = await controller.putPolicy(console(), {
      expectedRevision: body['publishedRevision'],
      ...BASE_POLICY,
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
      fingerprintsSha256: [FINGERPRINT_A],
    });
    expect(saved.revision).toBe(3);
  });
});

describe('vista previa de impacto', () => {
  it('describe el cambio, el alcance y la recuperación sin publicar nada', async () => {
    const { controller, store, auditActions, advance } = harness();
    const first = await enrolled(controller);
    const second = await enrolled(controller);
    await controller.putPolicy(console(), {
      expectedRevision: 0,
      ...BASE_POLICY,
      fingerprintsSha256: [FINGERPRINT_A],
    });
    await controller.acknowledgePolicy(agent(first.credential), {
      revision: 1,
      policyVersion: '1.1.0',
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
    });
    // El segundo equipo sigue en la revisión 0 y queda sin conexión.
    advance(3 * 60_000);
    await controller.getAgentPolicy(agent(first.credential));
    const auditBefore = auditActions.length;
    const policyBefore = store.row;

    const preview = await controller.previewPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
      policyVersion: '1.2.0',
      enabledRuleIds: ['B89_CRED_SLACK_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
      fingerprintsSha256: [FINGERPRINT_B],
      quarantineExactFingerprints: true,
      usbControl: {
        enabled: true,
        supportedPlanConfirmed: true,
        allowedGroups: [{ id: GROUP, name: 'Finanzas', identities: ['S-1-5-21-1-2-3-1001'] }],
      },
    });

    expect(preview).toMatchObject({
      published: { revision: 1, policyVersion: '1.1.0' },
      basedOnRevision: 1,
      stale: false,
      hasChanges: true,
      requiresImpactReview: true,
      rules: {
        enabled: ['B89_CRED_SLACK_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
        disabled: ['B89_CRED_GITHUB_TOKEN'],
      },
      fingerprints: {
        added: 1,
        removed: 1,
        addedSha256: [FINGERPRINT_B],
        removedSha256: [FINGERPRINT_A],
        truncated: false,
      },
      quarantine: { from: false, to: true, changed: true },
      usbControl: {
        enabled: { from: false, to: true },
        groupsAdded: [{ id: GROUP, name: 'Finanzas', identityCount: 1 }],
        groupsRemoved: [],
      },
      impact: {
        enrolledEndpoints: 2,
        affectedEndpoints: 2,
        online: 1,
        offline: 1,
        pendingPublishedRevision: 1,
        confirmedRevisions: [
          { revision: 1, endpoints: 1 },
          { revision: 0, endpoints: 1 },
        ],
      },
      recovery: { method: 'republish-previous-values', previousRevision: 1 },
    });
    expect(preview.operations).toEqual(
      expect.arrayContaining([
        'rules-enabled',
        'rules-disabled',
        'privacy-rules-enabled',
        'fingerprints-added',
        'fingerprints-removed',
        'quarantine-enabled',
        'usb-enabled',
        'usb-allowlist-changed',
        'policy-version-changed',
      ]),
    );
    expect(preview.recovery.text).toContain('revisión 1 como una revisión nueva');
    expect(preview.recovery.text).toContain('no restaura archivos ya puestos en cuarentena');

    // Sin efectos: misma política, sin auditoría ni acuses alterados.
    expect(store.row).toBe(policyBefore);
    expect(auditActions.length).toBe(auditBefore);
    expect(store.rows.get(second.id)!.appliedRevision).toBe(0);
  });

  it('marca el borrador desactualizado y no exige sesión reciente', async () => {
    const { controller, advance } = harness({ roles: ['b89.soc.lead'], sessionAgeMs: 60_000 });
    await controller.putPolicy(console(), { expectedRevision: 0, ...BASE_POLICY });
    await controller.putPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
      policyVersion: '1.1.1',
    });
    advance(45 * 60_000);
    const preview = await controller.previewPolicy(console(), {
      expectedRevision: 1,
      ...BASE_POLICY,
    });
    expect(preview).toMatchObject({
      stale: true,
      basedOnRevision: 1,
      published: { revision: 2 },
      operations: ['policy-version-changed'],
      requiresImpactReview: false,
    });
    // Sin expectedRevision compara contra lo publicado y no se declara desactualizado.
    const unchanged = await controller.previewPolicy(console(), {
      ...BASE_POLICY,
      policyVersion: '1.1.1',
    });
    expect(unchanged).toMatchObject({ stale: false, basedOnRevision: null, hasChanges: false });
  });

  it('informa cambios de motor y modo del control USB local', async () => {
    const { controller } = harness();
    const localUsb = {
      enabled: false,
      engine: 'windows-local',
      access: 'read-only',
      supportedPlanConfirmed: false,
      allowedGroups: [],
    };
    await controller.putPolicy(console(), {
      expectedRevision: 0,
      ...BASE_POLICY,
      usbControl: localUsb,
    });
    const preview = await controller.previewPolicy(console(), {
      ...BASE_POLICY,
      usbControl: { ...localUsb, enabled: true, access: 'block' },
    });
    expect(preview.operations).toEqual(['usb-enabled', 'usb-access-changed']);
    expect(preview).toMatchObject({
      requiresImpactReview: true,
      usbControl: {
        engine: { from: 'windows-local', to: 'windows-local' },
        access: { from: 'read-only', to: 'block' },
      },
    });
    const toDefender = await controller.previewPolicy(console(), {
      ...BASE_POLICY,
      usbControl: { ...localUsb, engine: 'defender', access: 'block' },
    });
    expect(toDefender.operations).toEqual(['usb-engine-changed', 'usb-access-changed']);
    // Con el control USB apagado, cambiar el motor no modifica los equipos.
    expect(toDefender.requiresImpactReview).toBe(false);
  });

  it('exige dlp.configure, CSRF y un borrador válido', async () => {
    const reader = harness({ capabilities: ['dlp.read'] });
    expect(
      await failure(() => reader.controller.previewPolicy(console(), BASE_POLICY)),
    ).toBeGreaterThanOrEqual(400);

    const admin = harness();
    const withoutCsrf = { headers: { cookie: 'b89_session=session-1' }, ip: '127.0.0.1' };
    expect(await failure(() => admin.controller.previewPolicy(withoutCsrf, BASE_POLICY))).toBe(403);
    expect(
      await failure(() =>
        admin.controller.previewPolicy(console(), {
          ...BASE_POLICY,
          quarantineExactFingerprints: true,
        }),
      ),
    ).toBe(422);
  });
});
