/**
 * RabbitDLP · políticas por grupo de equipos (docs/32-rabbitdlp-politicas-por-grupo.md).
 *
 * Criterio de salida del diseño: con dos grupos y una base, publicar en uno afecta solo a sus
 * miembros; editar la base alcanza solo a quien hereda; un traslado entrega una revisión mayor y
 * queda pendiente hasta el acuse; publicar con un alcance viejo devuelve 409.
 */

import { describe, expect, it } from 'vitest';

import { agent, console, failure, harness } from './dlp-harness.js';

const POLICY = {
  policyVersion: '1.1.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
  fingerprintsSha256: [] as string[],
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] as unknown[] },
};
const READ_ONLY_USB = {
  enabled: true,
  engine: 'windows-local',
  access: 'read-only',
  supportedPlanConfirmed: false,
  allowedGroups: [] as unknown[],
};

type Harness = ReturnType<typeof harness>;

async function enroll(h: Harness, hostname: string, groupId?: string) {
  const issued = await h.controller.createEnrollmentToken(console(), groupId ? { groupId } : {});
  const enrolled = await h.controller.enrollAgent(agent(issued.token), {
    hostname,
    agentId: hostname.toLowerCase(),
  });
  return { id: enrolled.endpointId, credential: enrolled.endpointCredential };
}

/** Lo que recibe el agente y su acuse, como lo haría Ferrispector. */
async function sync(h: Harness, credential: string) {
  const policy = await h.controller.getAgentPolicy(agent(credential));
  await h.controller.acknowledgePolicy(agent(credential), {
    revision: policy.revision,
    policyVersion: policy.policyVersion,
    usbControl: { status: 'not-applicable', code: 'NOT_WINDOWS' },
  });
  return policy;
}

async function fleet() {
  const h = harness();
  await h.controller.putPolicy(console(), { expectedRevision: 0, ...POLICY });
  const finanzas = await h.controller.createGroup(console(), { name: 'Finanzas' });
  const ventas = await h.controller.createGroup(console(), { name: 'Ventas' });
  const fin1 = await enroll(h, 'PC-FIN-1');
  const fin2 = await enroll(h, 'PC-FIN-2');
  const ven1 = await enroll(h, 'PC-VEN-1');
  const libre = await enroll(h, 'PC-LIBRE');
  await move(h, finanzas.id, [fin1.id, fin2.id]);
  await move(h, ventas.id, [ven1.id]);
  for (const endpoint of [fin1, fin2, ven1, libre]) await sync(h, endpoint.credential);
  return { ...h, finanzas, ventas, fin1, fin2, ven1, libre };
}

async function move(h: Harness, groupId: string | null, ids: string[]) {
  const listed = (await h.controller.listEndpoints(console())).items;
  const members = ids.map((id) => ({
    id,
    expectedRevision: listed.find((item) => item.id === id)?.assignmentRevision ?? 0,
  }));
  return h.controller.moveMembers(console(), { groupId, members });
}

/** Vista previa y publicación como lo hace la consola. */
async function publish(h: Harness, groupId: string, document: typeof POLICY) {
  const current = await h.controller.getGroupPolicy(console(), groupId);
  const preview = await h.controller.previewGroupPolicy(console(), groupId, {
    ...document,
    expectedRevision: current.revision,
  });
  return h.controller.publishGroupPolicy(console(), groupId, {
    ...document,
    expectedRevision: current.revision,
    draftRevision: current.draftRevision,
    scope: preview.scope,
  });
}

describe('políticas DLP por grupo', () => {
  it('publicar en Finanzas cambia solo a sus equipos; Ventas y Sin asignar conservan todo', async () => {
    const h = await fleet();
    const before = {
      ven1: await h.controller.getAgentPolicy(agent(h.ven1.credential)),
      libre: await h.controller.getAgentPolicy(agent(h.libre.credential)),
    };

    const preview = await h.controller.previewGroupPolicy(console(), h.finanzas.id, {
      ...POLICY,
      usbControl: READ_ONLY_USB,
      expectedRevision: (await h.controller.getGroupPolicy(console(), h.finanzas.id)).revision,
    });
    expect(preview.impact.enrolledEndpoints).toBe(2);
    const published = await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    expect(published).toMatchObject({ inherited: false, endpointCount: 2 });
    expect(h.auditActions).toContain('dlp.group.policy_published');

    for (const endpoint of [h.fin1, h.fin2]) {
      const received = await h.controller.getAgentPolicy(agent(endpoint.credential));
      expect(received.usbControl).toMatchObject({ enabled: true, access: 'read-only' });
      expect(received.revision).toBe(published.revision);
    }
    expect(await h.controller.getAgentPolicy(agent(h.ven1.credential))).toMatchObject({
      revision: before.ven1.revision,
      usbControl: { enabled: false },
    });
    expect((await h.controller.getAgentPolicy(agent(h.libre.credential))).revision).toBe(
      before.libre.revision,
    );

    // La consola distingue confirmado de pendiente por equipo.
    await sync(h, h.fin1.credential);
    const items = (await h.controller.listEndpoints(console())).items;
    const state = (id: string) => items.find((item) => item.id === id);
    expect(state(h.fin1.id)).toMatchObject({ groupId: h.finanzas.id, inheritsBase: false });
    expect(state(h.fin1.id)?.currentRevision).toBe(state(h.fin1.id)?.desiredRevision);
    expect(state(h.fin2.id)?.currentRevision).toBeLessThan(state(h.fin2.id)?.desiredRevision ?? 0);
  });

  it('editar la base alcanza a Sin asignar y a los grupos que heredan, no a los propios', async () => {
    const h = await fleet();
    await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    const finanzasBefore = await h.controller.getAgentPolicy(agent(h.fin1.credential));

    const base = await h.controller.getPolicy(console());
    await h.controller.putPolicy(console(), {
      ...POLICY,
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
      expectedRevision: base.revision,
    });

    for (const endpoint of [h.ven1, h.libre]) {
      expect(
        (await h.controller.getAgentPolicy(agent(endpoint.credential))).enabledRuleIds,
      ).toContain('B89_CRED_SLACK_TOKEN');
    }
    expect(await h.controller.getAgentPolicy(agent(h.fin1.credential))).toMatchObject({
      revision: finanzasBefore.revision,
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
    });
    // La base cuenta solo a quienes la reciben: Ventas (hereda) y Sin asignar.
    expect((await h.controller.getPolicy(console())).endpointCount).toBe(2);
  });

  it('un traslado entrega una revisión mayor aunque el destino tenga una menor; el acuse tardío no cuenta', async () => {
    const h = await fleet();
    const finanzas = await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    const old = await sync(h, h.fin1.credential);
    expect(old.revision).toBe(finanzas.revision);

    await move(h, h.ventas.id, [h.fin1.id]);
    const moved = await h.controller.getAgentPolicy(agent(h.fin1.credential));
    expect(moved.revision).toBeGreaterThan(old.revision);
    expect(moved.usbControl.enabled).toBe(false);
    expect(h.auditActions).toContain('dlp.group.members_moved');

    // Un acuse de la revisión de Finanzas, enviado después del traslado, se rechaza.
    expect(
      await failure(() =>
        h.controller.acknowledgePolicy(agent(h.fin1.credential), {
          revision: old.revision,
          policyVersion: old.policyVersion,
          usbControl: { status: 'not-applicable', code: 'NOT_WINDOWS' },
        }),
      ),
    ).toBe(409);
    const pending = (await h.controller.listEndpoints(console())).items.find(
      (i) => i.id === h.fin1.id,
    );
    expect(pending?.currentRevision).toBeLessThan(pending?.desiredRevision ?? 0);
    await sync(h, h.fin1.credential);
  });

  it('publicar con un alcance viejo (alguien movió equipos tras la vista previa) devuelve 409', async () => {
    const h = await fleet();
    const current = await h.controller.getGroupPolicy(console(), h.finanzas.id);
    const preview = await h.controller.previewGroupPolicy(console(), h.finanzas.id, {
      ...POLICY,
      expectedRevision: current.revision,
    });
    await move(h, h.finanzas.id, [h.libre.id]);
    expect(
      await failure(() =>
        h.controller.publishGroupPolicy(console(), h.finanzas.id, {
          ...POLICY,
          usbControl: READ_ONLY_USB,
          expectedRevision: current.revision,
          draftRevision: current.draftRevision,
          scope: preview.scope,
        }),
      ),
    ).toBe(409);
  });

  it('traslado todo o nada: una revisión de asignación vieja rechaza el lote completo', async () => {
    const h = await fleet();
    const listed = (await h.controller.listEndpoints(console())).items;
    const fin1 = listed.find((item) => item.id === h.fin1.id)!;
    expect(
      await failure(() =>
        h.controller.moveMembers(console(), {
          groupId: h.ventas.id,
          members: [
            { id: h.fin1.id, expectedRevision: fin1.assignmentRevision },
            { id: h.fin2.id, expectedRevision: 0 },
          ],
        }),
      ),
    ).toBe(409);
    const after = (await h.controller.listEndpoints(console())).items;
    expect(after.find((item) => item.id === h.fin1.id)?.groupId).toBe(h.finanzas.id);
  });

  it('volver a heredar: el grupo recibe la base y el historial guarda ambas publicaciones', async () => {
    const h = await fleet();
    const own = await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    const preview = await h.controller.previewGroupPolicy(console(), h.finanzas.id, {
      ...POLICY,
      expectedRevision: own.revision,
    });
    const inherited = await h.controller.publishGroupPolicy(console(), h.finanzas.id, {
      inherit: true,
      expectedRevision: own.revision,
      draftRevision: own.draftRevision,
      scope: preview.scope,
    });
    expect(inherited.inherited).toBe(true);
    expect(inherited.usbControl.enabled).toBe(false);
    expect(inherited.history.map((entry) => entry.inherited)).toEqual([true, false]);
    expect(h.auditActions).toContain('dlp.group.policy_inherited');

    const restored = await h.controller.groupPublication(
      console(),
      h.finanzas.id,
      String(inherited.history[1]!.generation),
    );
    expect(restored).toMatchObject({ inherited: false, usbControl: { access: 'read-only' } });
  });

  it('borrador con control optimista; publicar lo descarta', async () => {
    const h = await fleet();
    const saved = await h.controller.saveGroupDraft(console(), h.finanzas.id, {
      ...POLICY,
      usbControl: READ_ONLY_USB,
      draftRevision: 0,
    });
    expect(saved.draftRevision).toBe(1);
    expect(
      await failure(() =>
        h.controller.saveGroupDraft(console(), h.finanzas.id, { ...POLICY, draftRevision: 0 }),
      ),
    ).toBe(409);
    const view = await h.controller.getGroupPolicy(console(), h.finanzas.id);
    expect(view.draft?.usbControl).toMatchObject({ access: 'read-only' });
    const published = await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    expect(published.draft).toBeNull();
  });

  it('nombres únicos sin distinguir mayúsculas; archivar exige el grupo vacío', async () => {
    const h = await fleet();
    expect(await failure(() => h.controller.createGroup(console(), { name: '  finanzas ' }))).toBe(
      409,
    );
    expect(await failure(() => h.controller.createGroup(console(), { name: '' }))).toBe(422);
    expect(await failure(() => h.controller.createGroup(console(), { name: 'x'.repeat(81) }))).toBe(
      422,
    );

    const groups = (await h.controller.groups(console())).items;
    const ventas = groups.find((group) => group.id === h.ventas.id)!;
    // Ventas tiene un equipo: no se puede archivar.
    expect(
      await failure(() =>
        h.controller.editGroup(console(), h.ventas.id, {
          name: 'Ventas',
          archive: true,
          expectedRevision: ventas.metadataRevision,
        }),
      ),
    ).toBe(409);
    await move(h, null, [h.ven1.id]);
    await h.controller.editGroup(console(), h.ventas.id, {
      name: 'Ventas',
      archive: true,
      expectedRevision: ventas.metadataRevision,
    });
    expect((await h.controller.groups(console())).items.map((group) => group.name)).toEqual([
      'Finanzas',
    ]);
    // El nombre de un grupo archivado vuelve a estar libre.
    await h.controller.createGroup(console(), { name: 'Ventas' });
    expect(h.auditActions).toContain('dlp.group.archived');
  });

  it('la clave de enrolamiento fija el grupo; un grupo inexistente se rechaza', async () => {
    const h = await fleet();
    const nuevo = await enroll(h, 'PC-FIN-3', h.finanzas.id);
    const item = (await h.controller.listEndpoints(console())).items.find((i) => i.id === nuevo.id);
    expect(item?.groupId).toBe(h.finanzas.id);
    expect(
      await failure(() =>
        h.controller.createEnrollmentToken(console(), {
          groupId: '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
        }),
      ),
    ).toBe(422);
    expect(
      await failure(() => h.controller.createEnrollmentToken(console(), { groupId: 'finanzas' })),
    ).toBe(422);
  });

  it('un id que no es UUID es un recurso inaccesible; quien solo lee no puede cambiar nada', async () => {
    const h = await fleet();
    expect(await failure(() => h.controller.getGroupPolicy(console(), '../policy'))).toBe(404);

    const reader = harness({ capabilities: ['dlp.read'] });
    for (const [id, row] of h.store.groupRows) reader.store.groupRows.set(id, row);
    const view = await reader.controller.getGroupPolicy(console(), h.finanzas.id);
    expect(view.canManage).toBe(false);
    expect(await failure(() => reader.controller.createGroup(console(), { name: 'Otro' }))).toBe(
      404,
    );
    expect(
      await failure(() => reader.controller.moveMembers(console(), { groupId: null, members: [] })),
    ).toBe(404);
  });

  it('crear con política inicial la publica en el acto; la lista mapea qué incluye cada grupo', async () => {
    const h = await fleet();
    const created = await h.controller.createGroup(console(), {
      name: 'Legal',
      policy: {
        ...POLICY,
        enabledRuleIds: ['B89_CRED_SLACK_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
        fingerprintsSha256: ['a'.repeat(64)],
        quarantineExactFingerprints: true,
        usbControl: READ_ONLY_USB,
      },
    });
    expect(created).toMatchObject({ name: 'Legal', inherited: false });
    expect(h.auditActions).toContain('dlp.group.policy_published');

    const legal = await enroll(h, 'PC-LEGAL-1', created.id);
    const received = await h.controller.getAgentPolicy(agent(legal.credential));
    expect(received.enabledRuleIds).toEqual(
      expect.arrayContaining(['B89_CRED_SLACK_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL']),
    );
    expect(received.usbControl).toMatchObject({ enabled: true, access: 'read-only' });

    const list = await h.controller.groups(console());
    expect(list.base).toMatchObject({
      enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
      fingerprintCount: 0,
    });
    const byName = (name: string) => list.items.find((item) => item.name === name);
    expect(byName('Legal')?.policy).toEqual({
      policyVersion: '1.1.0',
      enabledRuleIds: ['B89_CRED_SLACK_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
      fingerprintCount: 1,
      textFingerprintCount: 0,
      quarantineExactFingerprints: true,
      egressControl: { enabled: false, zones: ['cloud', 'usb'], action: 'quarantine' },
      usbControl: { enabled: true, engine: 'windows-local', access: 'read-only' },
    });
    // Hereda: sin mapa propio (la consola muestra el de la base). Nunca expone huellas.
    expect(byName('Ventas')?.policy).toBeNull();
    expect(JSON.stringify(list)).not.toContain('a'.repeat(64));
  });

  it('una política inicial inválida no crea el grupo', async () => {
    const h = await fleet();
    expect(
      await failure(() =>
        h.controller.createGroup(console(), {
          name: 'Roto',
          policy: { ...POLICY, enabledRuleIds: ['NO_EXISTE'] },
        }),
      ),
    ).toBe(422);
    expect(
      await failure(() => h.controller.createGroup(console(), { name: 'Roto', policy: 'base' })),
    ).toBe(422);
    expect((await h.controller.groups(console())).items.map((item) => item.name)).not.toContain(
      'Roto',
    );
  });

  it('consulta corta: «sin cambios» solo con la revisión vigente ya aplicada; publicar la invalida', async () => {
    const h = await fleet();
    const short = (credential: string, revision: number) =>
      h.controller.getAgentPolicy({
        ...agent(credential),
        headers: { ...agent(credential).headers, 'x-rabbitdlp-policy-revision': String(revision) },
      }) as Promise<Record<string, unknown>>;
    const applied = await h.controller.getAgentPolicy(agent(h.fin1.credential));
    expect(await short(h.fin1.credential, applied.revision)).toEqual({
      correlationId: expect.any(String),
      revision: applied.revision,
      unchanged: true,
    });
    // Una revisión distinta de la vigente recibe la política completa.
    expect((await short(h.fin1.credential, applied.revision - 1)).unchanged).toBeUndefined();

    const published = await publish(h, h.finanzas.id, { ...POLICY, usbControl: READ_ONLY_USB });
    const full = await short(h.fin1.credential, applied.revision);
    expect(full.unchanged).toBeUndefined();
    expect(full.revision).toBe(published.revision);
    expect(full.usbControl).toMatchObject({ enabled: true, access: 'read-only' });
    // Hasta el acuse, la revisión nueva tampoco es «sin cambios».
    expect((await short(h.fin1.credential, published.revision)).unchanged).toBeUndefined();
    await sync(h, h.fin1.credential);
    expect((await short(h.fin1.credential, published.revision)).unchanged).toBe(true);
  });
});
