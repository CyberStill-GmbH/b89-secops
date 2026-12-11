/**
 * Permiso temporal (bypass) de RabbitDLP por equipo: el administrador suspende el control USB, la
 * cuarentena o ambos durante un tiempo acotado. El agente lo recibe con la política y lo acusa.
 */

import { describe, expect, it } from 'vitest';

import { agent, console, failure, harness } from './dlp-harness.js';

async function enrolled(options: Parameters<typeof harness>[0] = {}) {
  const h = harness(options);
  // La inscripción la hace siempre una sesión válida; las opciones solo afectan a lo que sigue.
  const setup = harness();
  const issued = await setup.controller.createEnrollmentToken(console());
  const enrolledAgent = await setup.controller.enrollAgent(agent(issued.token), {
    hostname: 'PC-FINANZAS-1',
    agentId: 'a1',
  });
  for (const [id, row] of setup.store.rows) h.store.rows.set(id, row);
  return { ...h, credential: enrolledAgent.endpointCredential, endpointId: enrolledAgent.endpointId };
}

const grant = (controls: string[], durationMinutes = 5) => ({
  controls,
  durationMinutes,
  reason: 'Copia de respaldo autorizada por TI',
});

describe('permiso temporal DLP por equipo', () => {
  it('concede USB por 5 minutos, el agente lo recibe y la consola lo ve aplicado tras el acuse', async () => {
    const { controller, credential, endpointId, auditActions, advance } = await enrolled();
    const granted = await controller.grantBypass(console(), endpointId, {
      ...grant(['usb']),
      confirmHostname: 'PC-FINANZAS-1',
    });
    expect(granted.bypass).toMatchObject({
      controls: ['usb'],
      state: 'active',
      applied: false,
      remainingSeconds: 300,
      expiresAt: '2026-11-22T15:05:00.000Z',
    });
    expect(auditActions).toContain('dlp.endpoint.bypass_granted');

    advance(60_000);
    const policy = await controller.getAgentPolicy(agent(credential));
    expect(policy.bypass).toEqual({
      id: granted.bypass?.id,
      controls: ['usb'],
      expiresAt: '2026-11-22T15:05:00.000Z',
      remainingSeconds: 240,
    });

    await controller.acknowledgePolicy(agent(credential), {
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
      bypass: { id: granted.bypass?.id, status: 'active' },
    });
    const listed = (await controller.listEndpoints(console())).items[0]?.bypass;
    expect(listed).toMatchObject({ state: 'active', applied: true, remainingSeconds: 240 });
  });

  it('al vencer deja de entregarse al agente y la consola lo muestra vencido', async () => {
    const { controller, credential, endpointId, advance } = await enrolled();
    await controller.grantBypass(console(), endpointId, grant(['usb', 'quarantine'], 1));
    advance(60_000);
    expect((await controller.getAgentPolicy(agent(credential))).bypass).toBeNull();
    expect((await controller.listEndpoints(console())).items[0]?.bypass).toMatchObject({
      state: 'expired',
      remainingSeconds: 0,
    });
  });

  it('terminarlo antes de tiempo lo retira del agente y queda auditado', async () => {
    const { controller, credential, endpointId, auditActions } = await enrolled();
    const granted = await controller.grantBypass(console(), endpointId, grant(['quarantine'], 60));
    await controller.endBypass(console(), endpointId, { bypassId: granted.bypass?.id });
    expect((await controller.getAgentPolicy(agent(credential))).bypass).toBeNull();
    expect((await controller.listEndpoints(console())).items[0]?.bypass?.state).toBe('ended');
    expect(auditActions).toContain('dlp.endpoint.bypass_ended');
    // Ya terminado: no se puede terminar otra vez.
    expect(
      await failure(() => controller.endBypass(console(), endpointId, { bypassId: granted.bypass?.id })),
    ).toBe(404);
  });

  it('un permiso nuevo reemplaza al vigente y el acuse del anterior no cuenta', async () => {
    const { controller, credential, endpointId } = await enrolled();
    const first = await controller.grantBypass(console(), endpointId, grant(['usb']));
    const second = await controller.grantBypass(console(), endpointId, grant(['quarantine'], 15));
    const policy = await controller.getAgentPolicy(agent(credential));
    expect(policy.bypass).toMatchObject({ id: second.bypass?.id, controls: ['quarantine'] });
    await controller.acknowledgePolicy(agent(credential), {
      revision: policy.revision,
      policyVersion: policy.policyVersion,
      usbControl: { status: 'disabled', code: 'POLICY_DISABLED' },
      bypass: { id: first.bypass?.id, status: 'active' },
    });
    expect((await controller.listEndpoints(console())).items[0]?.bypass?.applied).toBe(false);
  });

  it('valida controles, duración, motivo y nombre del equipo', async () => {
    const { controller, endpointId } = await enrolled();
    const invalid = [
      grant([]),
      grant(['usb', 'usb']),
      grant(['camera']),
      grant(['usb'], 0),
      grant(['usb'], 481),
      grant(['usb'], 2.5),
      { ...grant(['usb']), reason: 'ok' },
      { ...grant(['usb']), confirmHostname: 'OTRO-PC' },
    ];
    for (const body of invalid) {
      expect(await failure(() => controller.grantBypass(console(), endpointId, body))).toBe(422);
    }
    // Ocho horas es el máximo permitido.
    await expect(controller.grantBypass(console(), endpointId, grant(['usb'], 480))).resolves.toBeDefined();
  });

  it('exige dlp.configure, inicio de sesión reciente y un equipo vigente', async () => {
    const reader = await enrolled({ capabilities: ['dlp.read'] });
    expect(await failure(() => reader.controller.grantBypass(console(), reader.endpointId, grant(['usb'])))).toBe(404);

    const stale = await enrolled({ sessionAgeMs: 2 * 60 * 60_000, roles: ['b89.soc.lead'] });
    expect(await failure(() => stale.controller.grantBypass(console(), stale.endpointId, grant(['usb'])))).toBe(403);

    const revoked = await enrolled();
    await revoked.controller.revokeEndpoint(console(), revoked.endpointId);
    expect(
      await failure(() => revoked.controller.grantBypass(console(), revoked.endpointId, grant(['usb']))),
    ).toBe(404);
  });
});
