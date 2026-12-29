/**
 * Autoactualización del agente RabbitDLP: la política ofrece el paquete más nuevo de la plataforma
 * que declara el agente y `GET /api/dlp/agent/package` lo sirve con su SHA-256. Nunca degrada,
 * respeta el interruptor y el porcentaje de despliegue, y no se rompe sin catálogo.
 */

import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { IncomingRequest, OutgoingReply } from '../src/http/http-contracts.js';
import {
  agentUpdateSettings,
  compareAgentVersions,
  rolloutBucket,
} from '../src/soc/dlp-agent-update.js';
import { agent, console, failure, harness } from './dlp-harness.js';

const sha = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const PLATFORM = 'windows-x64';
const KIND: Record<string, string> = { windows: 'exe', macos: 'pkg', linux: 'run' };

let directory: string;
beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'b89-dlp-update-'));
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await rm(directory, { recursive: true, force: true });
});

async function writeRelease(version: string, options: { corruptZip?: boolean } = {}) {
  const zip = Buffer.from(`synthetic package ${PLATFORM} ${version}`);
  const setup = Buffer.from(`synthetic installer ${PLATFORM} ${version}`);
  const file = `RabbitDLP-${version}-${PLATFORM}-${sha(zip).slice(0, 12)}.zip`;
  const setupName = `RabbitDLP-Setup-${PLATFORM}.${KIND.windows}`;
  await writeFile(join(directory, file), options.corruptZip ? Buffer.from('tampered') : zip);
  await writeFile(join(directory, setupName), setup);
  const manifest = {
    releaseManifestSchema: 'b89.rabbitdlp.release-manifest/1',
    productVersion: version,
    releaseId: `${version}+abcdef123456`,
    packages: [
      {
        platform: PLATFORM,
        os: 'windows',
        architecture: 'x64',
        file,
        sha256: sha(zip),
        accepted: true,
        installer: { file: setupName, sha256: sha(setup), payloadSha256: sha(zip) },
      },
    ],
    signing: { signed: false },
  };
  await writeFile(join(directory, 'release-manifest.json'), JSON.stringify(manifest));
  return { zip, file };
}

function versioned(token: string, version = '1.2.0', platform = PLATFORM): IncomingRequest {
  const request = agent(token);
  return {
    ...request,
    headers: {
      ...request.headers,
      'x-rabbitdlp-agent-version': version,
      'x-rabbitdlp-platform': platform,
    },
  };
}

async function enrolled() {
  const h = harness({ packagesDirectory: directory });
  const issued = await h.controller.createEnrollmentToken(console());
  const enrolledAgent = await h.controller.enrollAgent(agent(issued.token), {
    hostname: 'PC-FINANZAS-1',
    agentId: 'a1',
  });
  return {
    ...h,
    credential: enrolledAgent.endpointCredential,
    endpointId: enrolledAgent.endpointId,
  };
}

function reply() {
  const headers: Record<string, string> = {};
  return {
    headers,
    reply: {
      header: (name: string, value: string) => (headers[name] = value),
    } as unknown as OutgoingReply,
  };
}

describe('autoactualización del agente RabbitDLP', () => {
  it('ofrece el paquete más nuevo y lo sirve con su SHA-256 al propio equipo', async () => {
    const { zip, file } = await writeRelease('1.3.0');
    const { controller, credential, auditActions } = await enrolled();
    const policy = await controller.getAgentPolicy(versioned(credential, '1.2.0'));
    expect(policy.update).toEqual({
      productVersion: '1.3.0',
      platform: PLATFORM,
      packageSha256: sha(zip),
      size: zip.byteLength,
      downloadPath: '/api/dlp/agent/package',
    });

    const { headers, reply: out } = reply();
    const served = await controller.downloadAgentPackage(versioned(credential, '1.2.0'), out);
    expect(headers['X-Content-SHA256']).toBe(sha(zip));
    expect(served.getHeaders()).toMatchObject({
      type: 'application/zip',
      disposition: `attachment; filename="${file}"`,
      length: zip.byteLength,
    });
    expect(auditActions).toContain('dlp.endpoint.update_downloaded');
  });

  it('tras la descarga no repite la oferta al mismo equipo hasta 6 horas después', async () => {
    await writeRelease('1.3.0');
    const { controller, credential, advance } = await enrolled();
    const offer = async () =>
      (await controller.getAgentPolicy(versioned(credential, '1.2.0'))).update;
    await controller.downloadAgentPackage(versioned(credential, '1.2.0'), reply().reply);
    expect(await offer()).toBeNull();
    advance(6 * 3_600_000 - 1_000);
    expect(await offer()).toBeNull();
    advance(2_000);
    expect(await offer()).toMatchObject({ productVersion: '1.3.0' });
    // Un paquete distinto se ofrece enseguida.
    await controller.downloadAgentPackage(versioned(credential, '1.2.0'), reply().reply);
    await writeRelease('1.4.0');
    advance(120_000);
    expect(await offer()).toMatchObject({ productVersion: '1.4.0' });
  });

  it('no ofrece la misma versión, una anterior ni a un agente que no declara versión', async () => {
    await writeRelease('1.3.0');
    const { controller, credential } = await enrolled();
    expect((await controller.getAgentPolicy(versioned(credential, '1.3.0'))).update).toBeNull();
    expect((await controller.getAgentPolicy(versioned(credential, '1.4.0'))).update).toBeNull();
    expect((await controller.getAgentPolicy(agent(credential))).update).toBeNull();
    expect(
      (await controller.getAgentPolicy(versioned(credential, '1.2.0', 'linux-x64'))).update,
    ).toBeNull();
  });

  it('respeta el interruptor y el porcentaje de despliegue', async () => {
    await writeRelease('1.3.0');
    const { controller, credential, endpointId } = await enrolled();
    vi.stubEnv('B89_DLP_AUTO_UPDATE', 'off');
    expect((await controller.getAgentPolicy(versioned(credential))).update).toBeNull();
    vi.stubEnv('B89_DLP_AUTO_UPDATE', '');
    vi.stubEnv('B89_DLP_AUTO_UPDATE_PERCENT', String(rolloutBucket(endpointId)));
    expect((await controller.getAgentPolicy(versioned(credential))).update).toBeNull();
    vi.stubEnv('B89_DLP_AUTO_UPDATE_PERCENT', String(rolloutBucket(endpointId) + 1));
    expect((await controller.getAgentPolicy(versioned(credential))).update).not.toBeNull();
  });

  it('sin catálogo o con un ZIP alterado no ofrece ni sirve nada, y la política sigue llegando', async () => {
    await writeRelease('1.3.0', { corruptZip: true });
    const { controller, credential } = await enrolled();
    const policy = await controller.getAgentPolicy(versioned(credential));
    expect(policy.update).toBeNull();
    expect(policy.revision).toBeTypeOf('number');
    expect(
      await failure(() => controller.downloadAgentPackage(versioned(credential), reply().reply)),
    ).toBe(404);

    const empty = harness();
    const issued = await empty.controller.createEnrollmentToken(console());
    const other = await empty.controller.enrollAgent(agent(issued.token), {
      hostname: 'PC-2',
      agentId: 'a2',
    });
    expect(
      (await empty.controller.getAgentPolicy(versioned(other.endpointCredential))).update,
    ).toBeNull();
  });

  it('la descarga exige la credencial del equipo', async () => {
    await writeRelease('1.3.0');
    const { controller } = await enrolled();
    expect(
      await failure(() =>
        controller.downloadAgentPackage(versioned('x'.repeat(43)), reply().reply),
      ),
    ).toBe(404);
  });

  it('compara versiones semánticas y lee la configuración', () => {
    expect(compareAgentVersions('1.10.0', '1.9.9')).toBeGreaterThan(0);
    expect(compareAgentVersions('1.3.0', '1.3.0-rc.1')).toBeGreaterThan(0);
    expect(compareAgentVersions('1.3.0-rc.1', '1.3.0')).toBeLessThan(0);
    expect(compareAgentVersions('1.2.0', '1.2.0')).toBe(0);
    expect(compareAgentVersions('1.2', '1.2.0')).toBeNull();
    expect(agentUpdateSettings({})).toEqual({ enabled: true, rolloutPercent: 100 });
    expect(
      agentUpdateSettings({ B89_DLP_AUTO_UPDATE: 'OFF', B89_DLP_AUTO_UPDATE_PERCENT: '250' }),
    ).toEqual({ enabled: false, rolloutPercent: 100 });
  });
});
