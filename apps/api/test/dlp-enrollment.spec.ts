/**
 * Conexión de equipos Ferrispector: clave de un solo uso que vence en 30 min, rotación a una
 * credencial propia del equipo, latido/estado, acuse de revisión, revocación y el estado que
 * consulta el asistente de conexión de la consola.
 */

import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { agent, console, failure, harness } from './dlp-harness.js';

describe('conexión de equipos DLP', () => {
  it('la clave vale una sola vez y se cambia por una credencial propia del equipo', async () => {
    const { controller, store } = harness();
    const issued = await controller.createEnrollmentToken(console());
    expect(issued.id).toMatch(/^[0-9a-f-]{36}$/u);
    expect(await controller.enrollmentStatus(console(), issued.id)).toMatchObject({ state: 'waiting', endpoint: null });

    const enrolled = await controller.enrollAgent(agent(issued.token), { hostname: 'PC-FINANZAS-01', agentId: 'a1b2c3d4e5f60718' });
    expect(enrolled.endpointId).toBe(issued.id);
    expect(enrolled.endpointCredential).not.toBe(issued.token);
    // Solo se guarda el hash de la credencial, nunca el valor.
    const row = store.rows.get(issued.id)!;
    expect(row.tokenHash).toBe(createHash('sha256').update(enrolled.endpointCredential, 'utf8').digest('hex'));

    // La clave ya no sirve: ni para inscribir otro equipo ni para pedir la política.
    expect(await failure(() => controller.enrollAgent(agent(issued.token), { hostname: 'OTRO', agentId: 'ffffffffffffffff' }))).toBeGreaterThanOrEqual(400);
    expect(await failure(() => controller.getAgentPolicy(agent(issued.token)))).toBeGreaterThanOrEqual(400);

    const status = await controller.enrollmentStatus(console(), issued.id);
    expect(status).toMatchObject({ state: 'connected', endpoint: { id: issued.id, hostname: 'PC-FINANZAS-01' } });
  });

  it('revocar emite un código de desinstalación de un solo uso que el equipo debe presentar', async () => {
    const { controller, auditActions, advance } = harness();
    const issued = await controller.createEnrollmentToken(console());
    const { endpointCredential } = await controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });
    // Sin revocar no hay código: el equipo no puede desinstalarse.
    expect(await failure(() => controller.authorizeUninstall(agent(endpointCredential), { code: 'AAAA-AAAA-AAAA' }))).toBe(404);
    const revoked = await controller.revokeEndpoint(console(), issued.id);
    expect(revoked.uninstallCode).toMatch(/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/u);
    expect(await controller.authorizeUninstall(agent(endpointCredential), { code: 'ZZZZ-ZZZZ-ZZZZ' })).toMatchObject({
      authorized: false,
      reason: 'invalid',
    });
    // Mayúsculas, minúsculas y guiones dan igual; vale una sola vez.
    const typed = revoked.uninstallCode.toLowerCase().replace(/-/gu, ' ');
    expect(await controller.authorizeUninstall(agent(endpointCredential), { code: typed })).toMatchObject({ authorized: true });
    expect(await controller.authorizeUninstall(agent(endpointCredential), { code: typed })).toMatchObject({
      authorized: false,
      reason: 'locked',
    });
    expect(auditActions).toContain('dlp.endpoint.uninstall_authorized');
    // Otro código para el mismo equipo; diez fallos lo bloquean y vence a los 30 días.
    const again = await controller.reissueUninstallCode(console(), issued.id);
    expect(again.uninstallCode).not.toBe(revoked.uninstallCode);
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await controller.authorizeUninstall(agent(endpointCredential), { code: 'XXXX-XXXX-XXXX' });
    }
    expect(await controller.authorizeUninstall(agent(endpointCredential), { code: again.uninstallCode })).toMatchObject({
      reason: 'locked',
    });
    const third = await controller.reissueUninstallCode(console(), issued.id);
    advance(31 * 24 * 60 * 60_000);
    expect(await controller.authorizeUninstall(agent(endpointCredential), { code: third.uninstallCode })).toMatchObject({
      reason: 'locked',
    });
  });

  it('una clave vencida no inscribe y el asistente la ve vencida', async () => {
    const { controller, advance } = harness();
    const issued = await controller.createEnrollmentToken(console());
    advance(30 * 60_000);
    expect(await failure(() => controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' }))).toBeGreaterThanOrEqual(400);
    expect(await controller.enrollmentStatus(console(), issued.id)).toMatchObject({ state: 'expired' });
  });

  it('cancelar retira una clave sin usar aunque la sesión ya no sea reciente', async () => {
    const { controller, auditActions, advance } = harness({ sessionAgeMs: 60_000, roles: ['b89.soc.lead'] });
    const issued = await controller.createEnrollmentToken(console());
    advance(45 * 60_000); // la sesión pasa de 30 min: crear exige step-up, cancelar no
    expect(await failure(() => controller.createEnrollmentToken(console()))).toBe(403);
    expect(await controller.cancelEnrollmentToken(console(), issued.id)).toMatchObject({ cancelled: true });
    expect(await failure(() => controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' }))).toBeGreaterThanOrEqual(400);
    expect(await failure(() => controller.enrollmentStatus(console(), issued.id))).toBeGreaterThanOrEqual(400);
    expect(auditActions).toContain('dlp.endpoint.enrollment_token_cancelled');
  });

  it('la administración de plataforma no necesita sesión reciente, como en canales', async () => {
    const admin = harness({ sessionAgeMs: 4 * 60 * 60_000 });
    const issued = await admin.controller.createEnrollmentToken(console());
    const { endpointCredential } = await admin.controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });
    expect(endpointCredential).toBeTruthy();
    await admin.controller.putPolicy(console(), {
      expectedRevision: 0,
      policyVersion: '1.1.0',
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    });
    await admin.controller.revokeEndpoint(console(), issued.id);

    const lead = harness({ sessionAgeMs: 4 * 60 * 60_000, roles: ['b89.soc.lead'] });
    expect(await failure(() => lead.controller.createEnrollmentToken(console()))).toBe(403);
    expect(await failure(() => lead.controller.putPolicy(console(), {
      expectedRevision: 0,
      policyVersion: '1.1.0',
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    }))).toBe(403);
  });

  it('no se cancela un equipo ya conectado: se revoca', async () => {
    const { controller } = harness();
    const issued = await controller.createEnrollmentToken(console());
    await controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });
    expect(await failure(() => controller.cancelEnrollmentToken(console(), issued.id))).toBeGreaterThanOrEqual(400);
  });

  it('revocar con confirmación exige el nombre exacto del equipo; sin él sigue funcionando', async () => {
    const { controller, auditActions } = harness();
    const first = await controller.createEnrollmentToken(console());
    const { endpointCredential } = await controller.enrollAgent(agent(first.token), { hostname: 'PC-FINANZAS-01', agentId: 'a1' });

    // Otro nombre, otra capitalización o un valor que no es un nombre de equipo: 422 y no se revoca.
    expect(await failure(() => controller.revokeEndpoint(console(), first.id, { confirmHostname: 'PC-FINANZAS-02' }))).toBe(422);
    expect(await failure(() => controller.revokeEndpoint(console(), first.id, { confirmHostname: 'pc-finanzas-01' }))).toBe(422);
    expect(await failure(() => controller.revokeEndpoint(console(), first.id, { confirmHostname: 42 }))).toBe(422);
    expect(await failure(() => controller.revokeEndpoint(console(), first.id, { confirmHostname: '' }))).toBe(422);
    expect((await controller.listEndpoints(console())).items[0]!.status).not.toBe('revoked');
    expect(await controller.getAgentPolicy(agent(endpointCredential))).toBeTruthy();
    expect(auditActions).not.toContain('dlp.endpoint.revoked');

    expect(await controller.revokeEndpoint(console(), first.id, { confirmHostname: 'PC-FINANZAS-01' })).toMatchObject({ revoked: true });
    expect(await failure(() => controller.getAgentPolicy(agent(endpointCredential)))).toBeGreaterThanOrEqual(400);
    // Revocar dos veces no se confirma como éxito.
    expect(await failure(() => controller.revokeEndpoint(console(), first.id, { confirmHostname: 'PC-FINANZAS-01' }))).toBeGreaterThanOrEqual(400);

    // Compatibilidad: un cliente anterior que no envía el nombre todavía puede revocar.
    const second = await controller.createEnrollmentToken(console());
    await controller.enrollAgent(agent(second.token), { hostname: 'PC-2', agentId: 'a2' });
    expect(await controller.revokeEndpoint(console(), second.id, {})).toMatchObject({ revoked: true });
  });

  const USB_DISABLED = { status: 'disabled', code: 'POLICY_DISABLED' } as const;

  it('distribuye la regla de ocho dígitos como extensión y solo confirma su acuse si se aplicó', async () => {
    const { controller } = harness();
    const enrollment = await controller.createEnrollmentToken(console());
    const enrolled = await controller.enrollAgent(agent(enrollment.token), { hostname: 'PC-FINANZAS', agentId: '008' });
    const endpoint = agent(enrolled.endpointCredential);
    const base = await controller.getAgentPolicy(endpoint);
    const ruleId = 'B89_PII_EIGHT_DIGITS';
    expect(base.extendedEnabledRuleIds).toEqual([]);
    expect(base.enabledRuleIds).not.toContain(ruleId);
    await controller.acknowledgePolicy(endpoint, { revision: base.revision, policyVersion: base.policyVersion, usbControl: USB_DISABLED });

    await controller.putPolicy(console(), {
      expectedRevision: base.revision,
      policyVersion: '1.1.0',
      enabledRuleIds: [...base.enabledRuleIds, ruleId],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    });
    const published = await controller.getAgentPolicy(endpoint);
    expect(published.enabledRuleIds).toEqual([...base.enabledRuleIds].sort());
    expect(published.extendedEnabledRuleIds).toEqual([ruleId]);
    expect((await controller.getPolicy(console())).enabledRuleIds).toContain(ruleId);

    const ack = { revision: published.revision, policyVersion: published.policyVersion, usbControl: USB_DISABLED };
    expect(await controller.acknowledgePolicy(endpoint, ack)).toMatchObject({
      appliedRevision: base.revision,
      pendingRuleIds: [ruleId],
    });
    expect((await controller.listEndpoints(console())).items[0]?.status).toBe('updating');
    expect(await controller.heartbeatAgent(endpoint)).toMatchObject({ endpointId: enrolled.endpointId });

    expect(await controller.acknowledgePolicy(endpoint, { ...ack, extendedAppliedRuleIds: [ruleId] })).toMatchObject({
      appliedRevision: published.revision,
      policyVersion: published.policyVersion,
    });
    expect((await controller.listEndpoints(console())).items[0]?.status).toBe('current');
  });

  describe('cifrado al salir y contraseñas cortas', () => {
    const recipient = `age1${'q'.repeat(58)}`;
    const on = { mode: 'egress', recipient, egressRoots: ['C:\\Users\\*\\OneDrive\\'] };
    const body = (expectedRevision: number, extra: object = {}) => ({
      expectedRevision,
      policyVersion: `1.${expectedRevision + 1}.0`,
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
      ...extra,
    });
    const connected = async () => {
      const h = harness();
      const issued = await h.controller.createEnrollmentToken(console());
      const { endpointCredential } = await h.controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });
      return { ...h, endpoint: agent(endpointCredential) };
    };

    it('está apagado por defecto y el equipo queda pendiente hasta que cifra de verdad', async () => {
      const { controller, endpoint } = await connected();
      expect((await controller.getPolicy(console())).egressProtection).toEqual({ mode: 'off', recipient: null, egressRoots: [] });

      const preview = await controller.previewPolicy(console(), body(0, { egressProtection: on }));
      expect(preview.operations).toEqual(expect.arrayContaining(['encryption-enabled', 'encryption-key-changed', 'encryption-folders-changed']));
      expect(preview.requiresImpactReview).toBe(true);
      expect(preview.recovery.text).toContain('.rabbit');

      await controller.putPolicy(console(), body(0, { egressProtection: on }));
      const policy = await controller.getAgentPolicy(endpoint);
      expect(policy).toMatchObject({ egressProtection: { ...on, egressRoots: ['C:\\Users\\*\\OneDrive'] } });
      const ack = { revision: policy.revision, policyVersion: policy.policyVersion, usbControl: USB_DISABLED };
      for (const egressProtection of [undefined, { status: 'error', code: 'RECIPIENT_PIN_MISMATCH' }, { status: 'disabled' }]) {
        expect(await controller.acknowledgePolicy(endpoint, { ...ack, egressProtection })).toMatchObject({ pendingEgressProtection: true });
      }
      // La consola ve la razón aunque el equipo siga pendiente; un estado o código ajeno no se guarda.
      await controller.acknowledgePolicy(endpoint, { ...ack, egressProtection: { status: 'error', code: 'PROTECT_TOOL_MISSING' } });
      await controller.acknowledgePolicy(endpoint, { ...ack, egressProtection: { status: 'inventado', code: 'X' } });
      expect((await controller.listEndpoints(console())).items[0]).toMatchObject({
        status: 'updating',
        egressProtection: { status: 'error', code: 'PROTECT_TOOL_MISSING' },
      });
      expect(await controller.acknowledgePolicy(endpoint, { ...ack, egressProtection: { status: 'active', code: '<b>no</b>' } })).toMatchObject({ appliedRevision: 1 });
      expect((await controller.listEndpoints(console())).items[0]?.egressProtection).toMatchObject({ status: 'active', code: null });
    });

    it('una consola anterior que no conoce el cifrado no lo apaga', async () => {
      const { controller } = harness();
      await controller.putPolicy(console(), body(0, { egressProtection: on }));
      expect((await controller.previewPolicy(console(), body(1))).operations).not.toContain('encryption-disabled');
      expect((await controller.putPolicy(console(), body(1))).egressProtection.mode).toBe('egress');
    });

    it('rechaza claves privadas, claves ausentes y carpetas peligrosas', async () => {
      const { controller } = harness();
      const rejected = [
        { ...on, recipient: null },
        { ...on, recipient: 'AGE-SECRET-KEY-1ABC' },
        { ...on, mode: 'all' },
        ...[
          'C:\\', 'C:\\*', 'C:\\Windows\\Temp', 'C:\\Program Files\\X', 'C:\\Users', 'C:\\Users\\ana', 'C:\\Users\\*\\*',
          'C:\\Users\\ana\\AppData\\Local', 'C:\\Datos\\..\\Windows', 'C:\\PROGRA~1\\X', '\\\\servidor\\carpeta', 'Datos', 7,
        ].map((root) => ({ ...on, egressRoots: [root] })),
      ];
      for (const egressProtection of rejected) {
        expect(await failure(() => controller.putPolicy(console(), body(0, { egressProtection }))), JSON.stringify(egressProtection)).toBe(422);
      }
    });

    it('la regla de contraseñas cortas viaja aparte para no romper agentes anteriores', async () => {
      const { controller, endpoint } = await connected();
      const ruleId = 'B89_SECRET_SHORT_PASSWORD';
      await controller.putPolicy(console(), body(0, { enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', ruleId] }));
      const policy = await controller.getAgentPolicy(endpoint);
      expect(policy.enabledRuleIds).toEqual(['B89_CRED_GITHUB_TOKEN']);
      expect(policy).toMatchObject({ detectOnlyRuleIds: [ruleId], extendedEnabledRuleIds: [] });
      const ack = { revision: policy.revision, policyVersion: policy.policyVersion, usbControl: USB_DISABLED };
      expect(await controller.acknowledgePolicy(endpoint, ack)).toMatchObject({ pendingRuleIds: [ruleId] });
      expect(await controller.acknowledgePolicy(endpoint, { ...ack, detectOnlyAppliedRuleIds: [ruleId] })).toMatchObject({ appliedRevision: 1 });
    });
  });

  it('latido, acuse de revisión y revocación', async () => {
    const { controller, advance } = harness();
    const issued = await controller.createEnrollmentToken(console());
    const { endpointCredential } = await controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });

    const saved = await controller.putPolicy(console(), {
      expectedRevision: 0,
      policyVersion: '1.1.0',
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    });
    expect(saved.revision).toBe(1);

    let list = await controller.listEndpoints(console());
    expect(list.items[0]).toMatchObject({ status: 'updating', currentRevision: 0, enrolledAt: expect.any(String) });
    expect(list.onlineWindowSeconds).toBe(120);

    const policy = await controller.getAgentPolicy(agent(endpointCredential));
    await controller.acknowledgePolicy(agent(endpointCredential), {
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
    });
    list = await controller.listEndpoints(console());
    expect(list.items[0]).toMatchObject({ status: 'current', currentRevision: 1, currentPolicyVersion: '1.1.0' });

    // Un acuse de una revisión que ya no es la vigente se rechaza.
    expect(await failure(() => controller.acknowledgePolicy(agent(endpointCredential), {
      revision: 0,
      policyVersion: '1.0.0',
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
    }))).toBe(409);

    // Sin latido por más de 2 min: sin conexión. Volver a consultar lo pone en línea.
    advance(121_000);
    expect((await controller.listEndpoints(console())).items[0]!.status).toBe('offline');
    await controller.getAgentPolicy(agent(endpointCredential));
    expect((await controller.listEndpoints(console())).items[0]!.status).toBe('current');

    // Un equipo sin conexión también se puede revocar (p. ej., un portátil perdido).
    advance(10 * 60_000);
    await controller.revokeEndpoint(console(), issued.id);
    expect((await controller.listEndpoints(console())).items[0]!.status).toBe('revoked');
    expect(await failure(() => controller.getAgentPolicy(agent(endpointCredential)))).toBeGreaterThanOrEqual(400);
    expect(await controller.enrollmentStatus(console(), issued.id)).toMatchObject({ state: 'revoked' });
  });

  it('el control USB local de Windows no pide AD, SIDs ni licencia de Defender', async () => {
    const { controller } = harness();
    const issued = await controller.createEnrollmentToken(console());
    const { endpointCredential } = await controller.enrollAgent(agent(issued.token), { hostname: 'PC-1', agentId: 'a1' });

    const initial = await controller.getPolicy(console());
    expect(initial.usbControl).toMatchObject({ enabled: false, engine: 'windows-local', access: 'read-only' });

    const saved = await controller.putPolicy(console(), {
      expectedRevision: 0,
      policyVersion: '1.1.0',
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: true, engine: 'windows-local', access: 'block', supportedPlanConfirmed: false, allowedGroups: [] },
    });
    expect(saved.usbControl).toMatchObject({ enabled: true, engine: 'windows-local', access: 'block' });

    const policy = await controller.getAgentPolicy(agent(endpointCredential));
    expect(policy.usbControl).toMatchObject({ engine: 'windows-local', access: 'block' });
    await controller.acknowledgePolicy(agent(endpointCredential), {
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControl: { status: 'active', code: 'LOCAL_POLICY_ACTIVE' },
    });
    expect((await controller.listEndpoints(console())).items[0]).toMatchObject({
      status: 'current',
      usbControlStatus: 'active',
      usbControlCode: 'LOCAL_POLICY_ACTIVE',
    });

    // Defender sigue exigiendo identidades y confirmación de licencia; un modo desconocido no pasa.
    for (const usbControl of [
      { enabled: true, engine: 'defender', access: 'block', supportedPlanConfirmed: false, allowedGroups: [] },
      { enabled: true, engine: 'windows-local', access: 'write-only', supportedPlanConfirmed: false, allowedGroups: [] },
      { enabled: true, engine: 'intune', access: 'block', supportedPlanConfirmed: false, allowedGroups: [] },
    ]) {
      expect(await failure(() => controller.putPolicy(console(), {
        expectedRevision: 1,
        policyVersion: '1.2.0',
        enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
        fingerprintsSha256: [],
        quarantineExactFingerprints: false,
        usbControl,
      }))).toBe(422);
    }
  });

  it('las personas de solo lectura no crean claves ni consultan su estado', async () => {
    const { controller } = harness({ capabilities: ['dlp.read'] });
    expect(await failure(() => controller.createEnrollmentToken(console()))).toBeGreaterThanOrEqual(400);
    expect(await failure(() => controller.enrollmentStatus(console(), '00000000-0000-4000-8000-000000000000'))).toBeGreaterThanOrEqual(400);
    expect((await controller.listEndpoints(console())).items).toEqual([]);
  });
});
