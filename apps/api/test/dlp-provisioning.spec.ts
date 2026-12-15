/**
 * Instalación de un clic de RabbitDLP (docs/33): autorización de un solo uso en la descarga,
 * comprobación previa sin consumirla, datos del equipo, política base por defecto, primer contacto
 * deduplicado y aviso de Teams «equipo conectado» reintentable y separado de las alertas del SOC.
 */

import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { OutgoingReply } from '../src/http/http-contracts.js';
import type { DeliveryOutcome, NotificationTransport, TeamsMessage } from '@b89/soar';
import { FORBIDDEN_PAYLOAD_KEYS } from '@b89/soar';
import {
  DLP_LIFECYCLE_POLICY,
  DlpLifecycleNotifier,
} from '../src/runtime/dlp-lifecycle-notifier.js';
import {
  controlPlaneOrigin,
  parseProvisionedInstallerFileName,
  provisionedInstallerFileName,
} from '../src/soc/dlp-provisioning.js';
import { lastScanView, scanSummaryOf } from '../src/soc/dlp-scan-summary.js';
import { provisioningTag } from '../src/soc/dlp-installer-tag.js';
import { agent, console, failure, harness, type MemoryDlpStore } from './dlp-harness.js';

const sha = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
const bootstrapper = Buffer.from('synthetic universal RabbitDLP bootstrapper');
const linuxBootstrapper = Buffer.from('synthetic universal RabbitDLP linux run');
const payload = (platform: string) => Buffer.from(`synthetic package ${platform}`);
const native = (platform: string) => Buffer.from(`synthetic native installer ${platform}`);
const KIND: Record<string, string> = { windows: 'exe', macos: 'pkg', linux: 'run' };

let directory: string;
const savedEnvironment = { ...process.env };

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'b89-dlp-provisioning-'));
  delete process.env['B89_DLP_CONTROL_PLANE_URL'];
  delete process.env['B89_DLP_REQUIRE_SIGNED_INSTALLERS'];
  delete process.env['B89_DLP_WAZUH_MANAGER'];
  delete process.env['B89_DLP_WAZUH_REGISTRATION_PASSWORD'];
});
afterEach(async () => {
  process.env = { ...savedEnvironment };
  await rm(directory, { recursive: true, force: true });
});

async function writeRelease(options: { signed?: boolean; tamper?: boolean } = {}) {
  const platforms = ['windows-x64', 'windows-arm64', 'linux-x64', 'linux-arm64'];
  const packages = platforms.map((platform) => {
    const [os, architecture] = platform.split('-');
    const setupFile = `RabbitDLP-Setup-${platform}.${KIND[os!]}`;
    return {
      platform,
      os,
      architecture,
      file: `RabbitDLP-1.4.0-${platform}.zip`,
      sha256: sha(payload(platform)),
      size: payload(platform).byteLength,
      accepted: true,
      installer: {
        file: setupFile,
        kind: KIND[os!],
        sha256: sha(native(platform)),
        size: native(platform).byteLength,
        payloadSha256: sha(payload(platform)),
        signed: options.signed ?? false,
      },
    };
  });
  for (const platform of platforms) {
    const os = platform.split('-')[0]!;
    await writeFile(join(directory, `RabbitDLP-Setup-${platform}.${KIND[os]}`), native(platform));
  }
  await writeFile(
    join(directory, 'RabbitDLP-Setup-windows.exe'),
    options.tamper ? Buffer.from('tampered') : bootstrapper,
  );
  await writeFile(join(directory, 'RabbitDLP-Setup-linux.run'), linuxBootstrapper);
  await writeFile(
    join(directory, 'release-manifest.json'),
    JSON.stringify({
      releaseManifestSchema: 'b89.rabbitdlp.release-manifest/1',
      productVersion: '1.4.0',
      releaseId: '1.4.0+test',
      packages,
      bootstrappers: [
        {
          target: 'windows',
          file: 'RabbitDLP-Setup-windows.exe',
          sha256: sha(bootstrapper),
          size: bootstrapper.byteLength,
          signed: options.signed ?? false,
          payloads: [
            { platform: 'windows-x64', sha256: sha(payload('windows-x64')) },
            { platform: 'windows-arm64', sha256: sha(payload('windows-arm64')) },
          ],
        },
        {
          target: 'linux',
          file: 'RabbitDLP-Setup-linux.run',
          sha256: sha(linuxBootstrapper),
          size: linuxBootstrapper.byteLength,
          signed: false,
          payloads: [
            { platform: 'linux-x64', sha256: sha(payload('linux-x64')) },
            { platform: 'linux-arm64', sha256: sha(payload('linux-arm64')) },
          ],
        },
      ],
      signing: { signed: options.signed ?? false },
    }),
  );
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

async function provision(target = 'windows', body: unknown = {}, options = {}) {
  const context = harness({ packagesDirectory: directory, ...options });
  const response = reply();
  const file = await context.controller.downloadProvisionedInstaller(
    console(),
    target,
    response.reply,
    body,
  );
  const disposition = (file.getHeaders() as { disposition?: string }).disposition ?? '';
  const filename = /filename="([^"]+)"/u.exec(disposition)?.[1] ?? '';
  const parsed = parseProvisionedInstallerFileName(filename);
  return { ...context, headers: response.headers, filename, parsed, file };
}

const DEVICE = {
  displayName: 'Laptop de Ana · Finanzas',
  osFamily: 'windows',
  osVersion: '10.0.26100',
  architecture: 'arm64',
  chassisType: 'laptop',
};

describe('nombre del instalador aprovisionado', () => {
  it('lleva host, puerto opcional y la autorización hexadecimal, y tolera «(1)»', () => {
    const token = 'ab'.repeat(32);
    const name = provisionedInstallerFileName(
      { host: 'b89.example.com', port: null },
      token,
      'exe',
    );
    expect(name).toBe(`RabbitDLP-Setup_b89.example.com_${token}.exe`);
    expect(parseProvisionedInstallerFileName(name)).toEqual({
      url: 'https://b89.example.com',
      token,
      kind: 'exe',
    });
    const ported = provisionedInstallerFileName({ host: 'b89.local', port: 8443 }, token, 'run');
    expect(parseProvisionedInstallerFileName(ported)?.url).toBe('https://b89.local:8443');
    expect(parseProvisionedInstallerFileName(ported.replace('.run', ' (1).run'))?.token).toBe(
      token,
    );
    expect(parseProvisionedInstallerFileName(ported.replace('.run', '(2).run'))?.token).toBe(token);
    expect(parseProvisionedInstallerFileName('RabbitDLP-Setup-windows.exe')).toBeNull();
    expect(parseProvisionedInstallerFileName(`RabbitDLP-Setup_evil_host_${token}.exe`)).toBeNull();
  });

  it('solo acepta un origen HTTPS sin ruta, credenciales ni consulta', () => {
    expect(controlPlaneOrigin('https://b89.example.com')).toEqual({
      host: 'b89.example.com',
      port: null,
    });
    expect(controlPlaneOrigin('https://b89.example.com:443/')).toEqual({
      host: 'b89.example.com',
      port: null,
    });
    expect(controlPlaneOrigin('https://b89.example.com:8443')).toEqual({
      host: 'b89.example.com',
      port: 8443,
    });
    expect(controlPlaneOrigin('http://b89.example.com')).toBeNull();
    expect(controlPlaneOrigin('https://b89.example.com/console')).toBeNull();
    expect(controlPlaneOrigin('https://user:pw@b89.example.com')).toBeNull();
    expect(controlPlaneOrigin(undefined)).toBeNull();
  });
});

describe('descarga de un clic', () => {
  it('emite una clave de instalación con cupo, auditada y con el instalador verificado', async () => {
    await writeRelease();
    const { filename, parsed, headers, store, auditActions } = await provision('windows', {
      ttlHours: 72,
      maxEnrollments: 25,
    });
    expect(parsed?.url).toBe('https://b89.example.test');
    expect(parsed?.kind).toBe('exe');
    expect(headers['X-Content-SHA256']).toBe(sha(bootstrapper));
    const id = headers['X-RabbitDLP-Provisioning-Id']!;
    const key = store.keys.get(id)!;
    expect(key).toMatchObject({
      target: 'windows',
      maxEnrollments: 25,
      enrollments: 0,
      revokedAt: null,
    });
    // Solo se guarda el hash; el valor solo existe en el nombre del archivo.
    expect(key.tokenHash).toBe(sha(parsed!.token));
    expect(store.rows.size).toBe(0);
    expect(key.expiresAt.toISOString()).toBe(headers['X-RabbitDLP-Provisioning-Expires-At']);
    expect(key.expiresAt.getTime() - new Date('2026-11-22T15:00:00.000Z').getTime()).toBe(
      72 * 3_600_000,
    );
    expect(auditActions).toContain('dlp.installer.provisioned_download');
    expect(filename).not.toContain('/');
  });

  it('un mismo instalador inscribe varios equipos hasta su cupo, cada uno con su credencial', async () => {
    await writeRelease();
    const context = await provision('windows', { maxEnrollments: 3 });
    const token = context.parsed!.token;
    const id = context.headers['X-RabbitDLP-Provisioning-Id']!;
    const checked = await context.controller.checkProvisioning(agent(token));
    expect(checked).toMatchObject({ remaining: 3 });
    expect(checked).not.toHaveProperty('wazuh');
    process.env['B89_DLP_WAZUH_MANAGER'] = 'soc.example.test';
    process.env['B89_DLP_WAZUH_REGISTRATION_PASSWORD'] = 'a'.repeat(48);
    expect(await context.controller.checkProvisioning(agent(token))).toMatchObject({
      wazuh: { manager: 'soc.example.test', managers: ['soc.example.test'], group: 'default', registrationPassword: 'a'.repeat(48) },
    });
    // Varias direcciones: la primera sigue en `manager` para instaladores anteriores.
    process.env['B89_DLP_WAZUH_MANAGER'] = 'agents.example.test, 203.0.113.7,bad host,agents.example.test';
    expect(await context.controller.checkProvisioning(agent(token))).toMatchObject({
      wazuh: { manager: 'agents.example.test', managers: ['agents.example.test', '203.0.113.7'] },
    });
    const credentials = new Set<string>();
    for (const host of ['PC-1', 'PC-2', 'PC-3']) {
      const enrolled = await context.controller.enrollAgent(agent(token), {
        hostname: host,
        agentId: host,
        device: DEVICE,
      });
      credentials.add(enrolled.endpointCredential);
      expect(context.store.rows.get(enrolled.endpointId)).toMatchObject({
        hostname: host,
        groupId: null,
        enrollmentSource: 'download',
      });
    }
    expect(credentials.size).toBe(3);
    expect(
      await failure(() =>
        context.controller.enrollAgent(agent(token), { hostname: 'PC-4', agentId: 'a4' }),
      ),
    ).toBe(404);
    expect(await failure(() => context.controller.checkProvisioning(agent(token)))).toBe(404);
    const listed = await context.controller.provisioningKeys(console());
    expect(listed.items.find((item) => item.id === id)).toMatchObject({
      enrollments: 3,
      maxEnrollments: 3,
      state: 'exhausted',
    });
    expect(JSON.stringify(listed)).not.toContain(token);
  });

  it('revocar la clave detiene nuevas inscripciones y conserva los equipos ya inscritos', async () => {
    await writeRelease();
    const context = await provision('windows', { maxEnrollments: 10 });
    const token = context.parsed!.token;
    const first = await context.controller.enrollAgent(agent(token), {
      hostname: 'PC-1',
      agentId: 'a1',
    });
    const id = context.headers['X-RabbitDLP-Provisioning-Id']!;
    expect(await context.controller.revokeProvisioningKey(console(), id)).toMatchObject({
      revoked: true,
    });
    expect(
      await failure(() =>
        context.controller.enrollAgent(agent(token), { hostname: 'PC-2', agentId: 'a2' }),
      ),
    ).toBe(404);
    expect(await failure(() => context.controller.revokeProvisioningKey(console(), id))).toBe(404);
    expect(await context.controller.heartbeatAgent(agent(first.endpointCredential))).toMatchObject({
      endpointId: first.endpointId,
    });
    expect(context.auditActions).toContain('dlp.installer.provisioning_key_revoked');
    const listed = await context.controller.provisioningKeys(console());
    expect(listed.items.find((item) => item.id === id)?.state).toBe('revoked');
  });

  it('cada descarga es una autorización distinta; hay instalador único por sistema y por arquitectura', async () => {
    await writeRelease();
    const first = await provision('windows');
    const second = await provision('linux-x64');
    expect(first.parsed?.token).not.toBe(second.parsed?.token);
    expect(second.parsed?.kind).toBe('run');
    const linux = await provision('linux');
    expect(linux.parsed?.kind).toBe('run');
    // El autoextraíble de Linux lleva la autorización grabada al final (docs/33).
    const tagged = Buffer.concat([Buffer.from(linuxBootstrapper), provisioningTag(linux.filename)]);
    expect(linux.headers['X-Content-SHA256']).toBe(sha(tagged));
    const body: Buffer[] = [];
    for await (const chunk of linux.file.getStream()) body.push(chunk as Buffer);
    expect(Buffer.concat(body).equals(tagged)).toBe(true);
    // Sin instalador único de macOS en la release: no se emite autorización.
    const mac = harness({ packagesDirectory: directory });
    expect(
      await failure(() =>
        mac.controller.downloadProvisionedInstaller(console(), 'macos', reply().reply, {}),
      ),
    ).toBe(503);
    expect(mac.store.rows.size).toBe(0);
  });

  it('exige dlp.configure, sesión reciente y un vencimiento acotado', async () => {
    await writeRelease();
    const reader = harness({ packagesDirectory: directory, capabilities: ['dlp.read'] });
    expect(
      await failure(() =>
        reader.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {}),
      ),
    ).toBe(404);
    const stale = harness({
      packagesDirectory: directory,
      roles: ['b89.soc.lead'],
      sessionAgeMs: 2 * 3_600_000,
    });
    expect(
      await failure(() =>
        stale.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {}),
      ),
    ).toBe(403);
    const admin = harness({ packagesDirectory: directory });
    expect(
      await failure(() =>
        admin.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {
          ttlHours: 169,
        }),
      ),
    ).toBe(422);
    expect(
      await failure(() =>
        admin.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {
          ttlHours: 0,
        }),
      ),
    ).toBe(422);
    expect(
      await failure(() =>
        admin.controller.downloadProvisionedInstaller(console(), 'solaris', reply().reply, {}),
      ),
    ).toBe(404);
  });

  it('no emite autorización si el instalador no coincide con la release o falta la firma exigida', async () => {
    await writeRelease({ tamper: true });
    const tampered = harness({ packagesDirectory: directory });
    expect(
      await failure(() =>
        tampered.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {}),
      ),
    ).toBe(503);
    expect(tampered.store.rows.size).toBe(0);

    await writeRelease({ signed: false });
    process.env['B89_DLP_REQUIRE_SIGNED_INSTALLERS'] = '1';
    const unsigned = harness({ packagesDirectory: directory });
    expect(
      await failure(() =>
        unsigned.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {}),
      ),
    ).toBe(503);
    await writeRelease({ signed: true });
    expect((await provision('windows')).parsed).not.toBeNull();
  });

  it('sin un origen HTTPS válido del plano de control no emite nada', async () => {
    await writeRelease();
    process.env['B89_DLP_CONTROL_PLANE_URL'] = 'https://b89.example.test/consola';
    const context = harness({ packagesDirectory: directory });
    expect(
      await failure(() =>
        context.controller.downloadProvisionedInstaller(console(), 'windows', reply().reply, {}),
      ),
    ).toBe(503);
    expect(context.store.rows.size).toBe(0);
  });
});

describe('descarga inmediata por enlace (streaming)', () => {
  async function read(file: { getStream(): NodeJS.ReadableStream }) {
    const chunks: Buffer[] = [];
    for await (const chunk of file.getStream()) chunks.push(Buffer.from(chunk as Buffer));
    return Buffer.concat(chunks);
  }

  it('el POST devuelve un enlace de un solo uso y el GET sirve el instalador en streaming', async () => {
    await writeRelease();
    const context = harness({ packagesDirectory: directory });
    const link = (await context.controller.downloadProvisionedInstaller(
      console(),
      'windows',
      reply().reply,
      {
        delivery: 'link',
      },
    )) as {
      downloadPath: string;
      filename: string;
      sha256: string;
      size: number;
      provisioningId: string;
    };
    expect(link.downloadPath).toMatch(/^\/dlp\/installers\/downloads\/[0-9a-f]{64}$/u);
    expect(link.sha256).toBe(sha(bootstrapper));
    expect(link.size).toBe(bootstrapper.byteLength);
    expect(parseProvisionedInstallerFileName(link.filename)?.kind).toBe('exe');
    expect(context.store.keys.get(link.provisioningId)?.maxEnrollments).toBe(50);
    const ticket = link.downloadPath.split('/').at(-1)!;
    const response = reply();
    const file = await context.controller.downloadTicket(console(), ticket, response.reply);
    expect(await read(file as never)).toEqual(bootstrapper);
    expect(response.headers['X-Content-SHA256']).toBe(sha(bootstrapper));
    expect((file.getHeaders() as { disposition?: string }).disposition).toContain(link.filename);
    // Un solo uso.
    expect(
      await failure(() => context.controller.downloadTicket(console(), ticket, reply().reply)),
    ).toBe(404);
  });

  it('el enlace vence, no sirve en otra sesión y un ticket inventado no existe', async () => {
    await writeRelease();
    const context = harness({ packagesDirectory: directory });
    const issue = async () =>
      (
        (await context.controller.downloadProvisionedInstaller(console(), 'linux', reply().reply, {
          delivery: 'link',
        })) as { downloadPath: string }
      ).downloadPath
        .split('/')
        .at(-1)!;
    const expired = await issue();
    context.advance(2 * 60_000);
    expect(
      await failure(() => context.controller.downloadTicket(console(), expired, reply().reply)),
    ).toBe(404);
    const other = await issue();
    const otherSession = { headers: { cookie: 'b89_session=session-2' }, ip: '127.0.0.1' };
    const foreign = harness({ packagesDirectory: directory });
    expect(
      await failure(() => foreign.controller.downloadTicket(otherSession, other, reply().reply)),
    ).toBe(404);
    expect(
      await failure(() =>
        context.controller.downloadTicket(console(), 'f'.repeat(64), reply().reply),
      ),
    ).toBe(404);
    expect(
      await failure(() =>
        context.controller.downloadProvisionedInstaller(console(), 'linux', reply().reply, {
          delivery: 'zip',
        }),
      ),
    ).toBe(422);
  });

  it('la descarga manual por arquitectura también llega en streaming con su SHA-256', async () => {
    await writeRelease();
    const context = harness({ packagesDirectory: directory });
    const response = reply();
    const file = await context.controller.downloadInstaller(console(), 'linux-x64', response.reply);
    expect(await read(file as never)).toEqual(native('linux-x64'));
    expect(response.headers['X-Content-SHA256']).toBe(sha(native('linux-x64')));
  });
});

describe('autorización e inscripción', () => {
  it('la comprobación previa no consume la autorización; usada, vencida o cancelada responde 404', async () => {
    await writeRelease();
    const { controller, parsed, advance } = await provision('windows', {
      ttlHours: 1,
      maxEnrollments: 1,
    });
    const token = parsed!.token;
    expect(await controller.checkProvisioning(agent(token))).toMatchObject({ valid: true });
    expect(await controller.checkProvisioning(agent(token))).toMatchObject({ valid: true });
    expect(await failure(() => controller.checkProvisioning(agent('f'.repeat(64))))).toBe(404);

    const enrolled = await controller.enrollAgent(agent(token), {
      hostname: 'PC-ANA',
      agentId: 'a1b2c3d4e5f60718',
      device: DEVICE,
    });
    expect(enrolled.endpointId).toMatch(/^[0-9a-f-]{36}$/u);
    expect(await failure(() => controller.checkProvisioning(agent(token)))).toBe(404);
    expect(
      await failure(() =>
        controller.enrollAgent(agent(token), { hostname: 'OTRO', agentId: 'b1' }),
      ),
    ).toBe(404);

    const later = await provision('windows', { ttlHours: 1 });
    later.advance(3_600_000);
    expect(
      await failure(() => later.controller.checkProvisioning(agent(later.parsed!.token))),
    ).toBe(404);
    advance(0);

    const cancelled = await provision('windows');
    await cancelled.controller.revokeProvisioningKey(
      console(),
      cancelled.headers['X-RabbitDLP-Provisioning-Id']!,
    );
    expect(
      await failure(() => cancelled.controller.checkProvisioning(agent(cancelled.parsed!.token))),
    ).toBe(404);
  });

  it('guarda el alias y los datos del equipo; el alias no sustituye al hostname', async () => {
    await writeRelease();
    const { controller, parsed, store } = await provision('windows');
    const { endpointId } = await controller.enrollAgent(agent(parsed!.token), {
      hostname: 'PC-ANA',
      agentId: 'a1b2c3d4e5f60718',
      device: DEVICE,
      groupId: '0f0e0d0c-0b0a-4908-8706-050403020100',
    });
    const row = store.rows.get(endpointId)!;
    expect(row).toMatchObject({
      hostname: 'PC-ANA',
      displayName: 'Laptop de Ana · Finanzas',
      osFamily: 'windows',
      architecture: 'arm64',
      chassisType: 'laptop',
      // El agente no elige grupo: nace en la política base.
      groupId: null,
    });
    const listed = (await controller.listEndpoints(console())).items.find(
      (item) => item.id === endpointId,
    )!;
    expect(listed).toMatchObject({
      hostname: 'PC-ANA',
      displayName: 'Laptop de Ana · Finanzas',
      device: {
        osFamily: 'windows',
        osVersion: '10.0.26100',
        architecture: 'arm64',
        chassisType: 'laptop',
      },
      enrollmentSource: 'download',
      inheritsBase: true,
      groupId: null,
    });
  });

  it('los datos ausentes se aceptan (instaladores anteriores) y los inválidos se rechazan', async () => {
    await writeRelease();
    const old = await provision('windows');
    await old.controller.enrollAgent(agent(old.parsed!.token), {
      hostname: 'PC-VIEJO',
      agentId: 'a1',
    });
    const bad = await provision('windows');
    for (const device of [
      { ...DEVICE, chassisType: 'phone' },
      { ...DEVICE, osFamily: 'beos' },
      { ...DEVICE, displayName: 'x'.repeat(65) },
      { ...DEVICE, displayName: 'nombre\u0007raro' },
      { ...DEVICE, osVersion: '10; rm -rf' },
      'windows',
    ]) {
      expect(
        await failure(() =>
          bad.controller.enrollAgent(agent(bad.parsed!.token), {
            hostname: 'PC-2',
            agentId: 'a2',
            device,
          }),
        ),
      ).toBe(422);
    }
    // Una petición inválida no consume la autorización.
    expect(await bad.controller.checkProvisioning(agent(bad.parsed!.token))).toMatchObject({
      valid: true,
    });
    const unknown = await bad.controller.enrollAgent(agent(bad.parsed!.token), {
      hostname: 'PC-2',
      agentId: 'a2',
      device: { osFamily: 'unknown', architecture: 'unknown', chassisType: 'unknown' },
    });
    expect(bad.store.rows.get(unknown.endpointId)).toMatchObject({
      chassisType: 'unknown',
      displayName: null,
    });
  });
});

class RecordingTransport implements NotificationTransport {
  public readonly destinationRef = 'teams:prueba';
  public readonly sent: { message: TeamsMessage; id: string }[] = [];
  public outcomes: DeliveryOutcome[] = [];
  public async send(message: TeamsMessage, id: string): Promise<DeliveryOutcome> {
    this.sent.push({ message, id });
    return this.outcomes.shift() ?? { delivered: true, httpStatus: 202 };
  }
}

async function connected(context: Awaited<ReturnType<typeof provision>>) {
  const { endpointCredential, endpointId } = await context.controller.enrollAgent(
    agent(context.parsed!.token),
    { hostname: 'PC-ANA', agentId: 'a1b2c3d4e5f60718', device: DEVICE },
  );
  return { credential: endpointCredential, endpointId };
}

function notifier(
  store: MemoryDlpStore,
  transport: RecordingTransport,
  clock: () => Date,
  owner = 'api:a',
) {
  return new DlpLifecycleNotifier({
    store,
    transport,
    clock,
    consoleBaseUrl: 'https://b89.example.test',
    owner,
  });
}

describe('primer contacto y aviso de Teams', () => {
  it('la inscripción no es el primer contacto; el primer uso de la credencial lo es, una sola vez', async () => {
    await writeRelease();
    const context = await provision('windows');
    const { credential, endpointId } = await connected(context);
    expect(context.store.notices.size).toBe(0);
    await Promise.all([
      context.controller.heartbeatAgent(agent(credential)),
      context.controller.getAgentPolicy(agent(credential)),
    ]);
    await context.controller.heartbeatAgent(agent(credential));
    expect(context.store.notices.size).toBe(1);
    expect(context.store.notices.get(`${endpointId}:endpoint-connected`)).toMatchObject({
      state: 'pending',
      attempts: 0,
    });
    expect(context.lifecycleKicks.count).toBe(1);
    expect(
      context.auditActions.filter((action) => action === 'dlp.endpoint.first_contact'),
    ).toHaveLength(1);
  });

  it('entrega una tarjeta informativa sin datos sensibles y no la repite', async () => {
    await writeRelease();
    const context = await provision('windows');
    const { credential, endpointId } = await connected(context);
    await context.controller.heartbeatAgent(agent(credential));
    const transport = new RecordingTransport();
    const worker = notifier(context.store, transport, context.now);
    expect(await worker.drain()).toBe(1);
    expect(await worker.drain()).toBe(0);
    expect(transport.sent).toHaveLength(1);
    const { message, id } = transport.sent[0]!;
    expect(id).toBe(`dlp-endpoint-connected-${endpointId}`);
    const text = JSON.stringify(message);
    expect(text).toContain('RabbitDLP · Equipo conectado');
    expect(text).toContain('no es una alerta del SOC');
    expect(text).toContain('Laptop de Ana · Finanzas');
    expect(text).toContain('Base (sin grupo)');
    expect(text).toContain('Instalador de un clic');
    expect(text).not.toContain(credential);
    expect(text).not.toContain(context.parsed!.token);
    const card = JSON.stringify(message.attachments);
    for (const key of FORBIDDEN_PAYLOAD_KEYS) expect(card).not.toContain(`"${key}"`);
    expect(context.store.notices.get(`${endpointId}:endpoint-connected`)).toMatchObject({
      state: 'sent',
      lastError: null,
    });
    const listed = (await context.controller.listEndpoints(console())).items.find(
      (item) => item.id === endpointId,
    )!;
    expect(listed.connectionNotice).toMatchObject({ state: 'sent', attempts: 1 });
    expect(listed.firstContactAt).not.toBeNull();
  });

  it('reintenta fallos transitorios y de canal sin configurar con espera; un rechazo permanente lo cierra', async () => {
    await writeRelease();
    const context = await provision('windows');
    const { credential, endpointId } = await connected(context);
    await context.controller.heartbeatAgent(agent(credential));
    const transport = new RecordingTransport();
    transport.outcomes = [
      { delivered: false, failure: { class: 'transient', code: 'HTTP_429', detail: '' } },
      {
        delivered: false,
        failure: { class: 'permanent', code: 'CHANNEL_NOT_CONFIGURED', detail: '' },
      },
    ];
    const worker = notifier(context.store, transport, context.now);
    await worker.drain();
    const notice = context.store.notices.get(`${endpointId}:endpoint-connected`)!;
    expect(notice).toMatchObject({ state: 'pending', attempts: 1, lastError: 'HTTP_429' });
    expect(await worker.drain()).toBe(0); // todavía no vence la espera
    context.advance(DLP_LIFECYCLE_POLICY.baseDelayMs);
    await worker.drain();
    expect(notice).toMatchObject({
      state: 'pending',
      attempts: 2,
      lastError: 'CHANNEL_NOT_CONFIGURED',
    });
    context.advance(2 * DLP_LIFECYCLE_POLICY.baseDelayMs);
    await worker.drain();
    expect(notice).toMatchObject({ state: 'sent', attempts: 3 });
    // Mismo client-request-id en cada intento: Teams descarta un duplicado ambiguo.
    expect(new Set(transport.sent.map((item) => item.id)).size).toBe(1);

    const other = await provision('windows');
    const second = await connected(other);
    await other.controller.heartbeatAgent(agent(second.credential));
    const rejecting = new RecordingTransport();
    rejecting.outcomes = [
      { delivered: false, failure: { class: 'permanent', code: 'HTTP_400', detail: '' } },
    ];
    await notifier(other.store, rejecting, other.now).drain();
    expect(other.store.notices.get(`${second.endpointId}:endpoint-connected`)).toMatchObject({
      state: 'failed',
      lastError: 'HTTP_400',
    });
  });

  it('un despachador que perdió el lease no puede cerrar el aviso de otro', async () => {
    await writeRelease();
    const context = await provision('windows');
    const { credential, endpointId } = await connected(context);
    await context.controller.heartbeatAgent(agent(credential));
    const claimed = await context.store.claimLifecycleNotices({
      owner: 'api:stale',
      at: context.now(),
      leaseMs: 1_000,
      limit: 10,
      maxAttempts: 12,
    });
    expect(claimed).toHaveLength(1);
    context.advance(2_000);
    const transport = new RecordingTransport();
    await notifier(context.store, transport, context.now, 'api:fresh').drain();
    expect(
      await context.store.finishLifecycleNotice({
        tenantId: claimed[0]!.tenantId,
        endpointId,
        kind: 'endpoint-connected',
        owner: 'api:stale',
        attempt: claimed[0]!.attempt,
        result: { state: 'failed', error: 'STALE' },
      }),
    ).toBe(false);
    expect(context.store.notices.get(`${endpointId}:endpoint-connected`)).toMatchObject({
      state: 'sent',
    });
  });

  it('un equipo revocado antes de contactar no genera aviso', async () => {
    await writeRelease();
    const context = await provision('windows');
    const { credential, endpointId } = await connected(context);
    await context.controller.revokeEndpoint(console(), endpointId);
    expect(await failure(() => context.controller.heartbeatAgent(agent(credential)))).toBe(404);
    expect(context.store.notices.size).toBe(0);
  });
});

describe('cobertura del escaneo por volúmenes', () => {
  const base = {
    trigger: 'periodic',
    startedAt: '2026-11-22T14:00:00.000Z',
    completedAt: '2026-11-22T14:05:00.000Z',
    durationMs: 300_000,
    rootsConfigured: 2,
    rootsInaccessible: 0,
    directoriesInaccessible: 0,
    filesExamined: 900,
    filesSkipped: 12,
    filesFailed: 0,
    cacheHits: 40,
    skippedByReason: { tooLarge: 10, offline: 2 },
    policyRevision: 3,
    storageStatus: 'ok',
    storageCode: null,
  };

  it('acepta el alcance y los motivos nuevos; un ciclo truncado es cobertura parcial', () => {
    const scope = {
      mode: 'fixed-volumes',
      volumes: 2,
      exclusions: 14,
      directoriesExcluded: 31,
      truncated: false,
    };
    const complete = scanSummaryOf({ ...base, scope })!;
    expect(complete.scope).toEqual(scope);
    expect(complete.skippedByReason.tooLarge).toBe(10);
    const view = (summary: unknown) =>
      lastScanView({ lastScan: summary, lastScanReportedAt: new Date() } as never)!;
    expect(view(complete).coverage).toBe('complete');
    expect(view(complete).scope).toEqual(scope);
    const truncated = scanSummaryOf({ ...base, scope: { ...scope, truncated: true } })!;
    expect(view(truncated).coverage).toBe('partial');
    expect(view(scanSummaryOf(base)).scope).toBeNull();
    expect(scanSummaryOf({ ...base, scope: { ...scope, mode: 'whole-disk' } })).toBeUndefined();
    expect(
      scanSummaryOf({ ...base, scope: { ...scope, paths: ['C:\\Users'] }, filesSkipped: 12 })
        ?.scope,
    ).toEqual(scope);
  });
});

describe('instalación fallida', () => {
  it('el instalador retira el equipo recién inscrito y devuelve el cupo; no sirve después de 2 h', async () => {
    await writeRelease();
    const context = await provision('windows', { maxEnrollments: 2 });
    const id = context.headers['X-RabbitDLP-Provisioning-Id']!;
    const first = await context.controller.enrollAgent(agent(context.parsed!.token), {
      hostname: 'PC-1',
      agentId: 'a1',
    });
    expect(context.store.keys.get(id)?.enrollments).toBe(1);
    expect(await context.controller.withdrawAgent(agent(first.endpointCredential))).toMatchObject({
      withdrawn: true,
    });
    expect(context.store.rows.get(first.endpointId)?.revokedAt).not.toBeNull();
    expect(context.store.keys.get(id)?.enrollments).toBe(0);
    expect(context.store.notices.size).toBe(0);
    expect(context.auditActions).toContain('dlp.endpoint.install_withdrawn');
    expect(
      await failure(() => context.controller.withdrawAgent(agent(first.endpointCredential))),
    ).toBe(404);
    const second = await context.controller.enrollAgent(agent(context.parsed!.token), {
      hostname: 'PC-2',
      agentId: 'a2',
    });
    context.advance(2 * 3_600_000);
    expect(
      await failure(() => context.controller.withdrawAgent(agent(second.endpointCredential))),
    ).toBe(404);
  });
});

describe('contención en zonas de salida', () => {
  const base = {
    expectedRevision: 0,
    policyVersion: '1.2.0',
    enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
    fingerprintsSha256: [],
    quarantineExactFingerprints: false,
    usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
  };

  it('la política la publica, el agente la recibe y activarla con cuarentena exige revisión de impacto', async () => {
    const context = harness();
    const preview = (await context.controller.previewPolicy(console(), {
      ...base,
      egressControl: { enabled: true, zones: ['usb', 'cloud'], action: 'quarantine' },
    })) as { operations: string[]; requiresImpactReview: boolean };
    expect(preview.operations).toContain('egress-enabled');
    expect(preview.requiresImpactReview).toBe(true);
    await context.controller.putPolicy(console(), {
      ...base,
      egressControl: { enabled: true, zones: ['usb', 'cloud'], action: 'quarantine' },
    });
    const enrollment = await context.controller.createEnrollmentToken(console());
    const { endpointCredential } = await context.controller.enrollAgent(agent(enrollment.token), {
      hostname: 'PC-1',
      agentId: 'a1',
    });
    const policy = (await context.controller.getAgentPolicy(agent(endpointCredential))) as {
      egressControl: unknown;
    };
    expect(policy.egressControl).toEqual({
      enabled: true,
      zones: ['cloud', 'usb'],
      action: 'quarantine',
    });
  });

  it('rechaza zonas o acciones desconocidas y los documentos anteriores quedan apagados', async () => {
    const context = harness();
    for (const egressControl of [
      { enabled: true, zones: ['email'], action: 'quarantine' },
      { enabled: true, zones: [], action: 'quarantine' },
      { enabled: true, zones: ['usb'], action: 'delete' },
      { enabled: 'yes', zones: ['usb'], action: 'alert' },
    ]) {
      expect(
        await failure(() => context.controller.putPolicy(console(), { ...base, egressControl })),
      ).toBe(422);
    }
    await context.controller.putPolicy(console(), base);
    const current = (await context.controller.getPolicy(console())) as { egressControl: unknown };
    expect(current.egressControl).toEqual({
      enabled: false,
      zones: ['cloud', 'usb'],
      action: 'quarantine',
    });
  });
});
