/**
 * Versión del agente RabbitDLP: cada petición del agente la declara en cabeceras y la consola la
 * muestra por equipo. Es informativa: nunca rechaza un latido, y un agente antiguo (sin
 * cabeceras) conserva el último valor conocido.
 */

import { describe, expect, it } from 'vitest';

import type { IncomingRequest } from '../src/http/http-contracts.js';
import { reportedAgentVersion } from '../src/soc/dlp-agent-version.js';
import { agent, console, harness } from './dlp-harness.js';

const versioned = (token: string, version: string, platform?: string): IncomingRequest => ({
  headers: {
    authorization: `Bearer ${token}`,
    'x-rabbitdlp-agent-version': version,
    ...(platform === undefined ? {} : { 'x-rabbitdlp-platform': platform }),
  },
  ip: '10.0.0.8',
});

async function enrolled() {
  const h = harness();
  const issued = await h.controller.createEnrollmentToken(console());
  const { endpointCredential } = await h.controller.enrollAgent(agent(issued.token), {
    hostname: 'PC-1',
    agentId: 'a1',
  });
  return { ...h, credential: endpointCredential };
}

describe('versión del agente DLP', () => {
  it('el latido registra versión y plataforma, y la lista de equipos las muestra', async () => {
    const { controller, credential, advance } = await enrolled();
    expect((await controller.listEndpoints(console())).items[0]?.agent).toBeNull();

    await controller.heartbeatAgent(versioned(credential, '1.2.0', 'windows-x64'));
    expect((await controller.listEndpoints(console())).items[0]?.agent).toEqual({
      version: '1.2.0',
      platform: 'windows-x64',
      reportedAt: '2026-11-22T15:00:00.000Z',
    });

    // La política y el acuse también la actualizan: tras una actualización se ve enseguida.
    advance(60_000);
    await controller.getAgentPolicy(versioned(credential, '1.3.0', 'windows-x64'));
    expect((await controller.listEndpoints(console())).items[0]?.agent).toMatchObject({
      version: '1.3.0',
      reportedAt: '2026-11-22T15:01:00.000Z',
    });
  });

  it('un agente antiguo sin cabeceras conserva la última versión conocida', async () => {
    const { controller, credential, advance } = await enrolled();
    await controller.heartbeatAgent(versioned(credential, '1.2.0', 'linux-arm64'));
    advance(30_000);
    await controller.heartbeatAgent(agent(credential));
    const item = (await controller.listEndpoints(console())).items[0];
    expect(item?.agent).toMatchObject({ version: '1.2.0', platform: 'linux-arm64' });
    expect(item?.lastSeenAt).toBe('2026-11-22T15:00:30.000Z');
  });

  it('un valor mal formado se descarta sin rechazar el latido', async () => {
    const { controller, credential } = await enrolled();
    await expect(controller.heartbeatAgent(versioned(credential, '1.2.0; DROP TABLE', 'windows-x64'))).resolves.toMatchObject({
      endpointId: expect.any(String),
    });
    expect((await controller.listEndpoints(console())).items[0]?.agent).toBeNull();
  });

  it('consultar actualizaciones exige credencial y no simula un latido del escáner', async () => {
    const { controller, credential, advance } = await enrolled();
    const request = versioned(credential, '1.3.0', 'windows-x64');
    await controller.heartbeatAgent(request);
    const before = (await controller.listEndpoints(console())).items[0];
    advance(180_000);
    await controller.agentUpdate(request);
    const after = (await controller.listEndpoints(console())).items[0];
    expect(after?.lastSeenAt).toEqual(before?.lastSeenAt);
    expect(after?.agent).toEqual(before?.agent);
    await expect(controller.agentUpdate(versioned('invalid', '1.3.0', 'windows-x64'))).rejects.toThrow();
  });

  it('valida versión y plataforma declaradas', () => {
    const parse = (version: string, platform?: string) =>
      reportedAgentVersion(versioned('x'.repeat(43), version, platform));
    expect(parse('1.2.0', 'macos-arm64')).toEqual({ agentVersion: '1.2.0', agentPlatform: 'macos-arm64' });
    expect(parse('1.2.0-rc.1', 'WINDOWS-X64')).toEqual({ agentVersion: '1.2.0-rc.1', agentPlatform: 'windows-x64' });
    // Plataforma desconocida: se guarda la versión, no la plataforma.
    expect(parse('1.2.0', 'solaris-sparc')).toEqual({ agentVersion: '1.2.0', agentPlatform: undefined });
    expect(parse('1.2')).toBeUndefined();
    expect(parse('01.2.0')).toBeUndefined();
    expect(parse(`1.2.0-${'a'.repeat(40)}`)).toBeUndefined();
    expect(parse('')).toBeUndefined();
  });
});
