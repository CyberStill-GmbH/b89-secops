/**
 * Catálogo de paquetes RabbitDLP: la consola obtiene nombre, arquitectura, versión y SHA-256 del
 * artefacto que va a descargar. Solo se ofrecen combinaciones que superaron el contrato del
 * instalador y cuyo archivo servido coincide con la release. Mismo permiso y auditoría que la
 * descarga.
 */

import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { HttpException } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { InMemoryAuditStore } from '@b89/audit';

import type { IncomingRequest, OutgoingReply } from '../src/http/http-contracts.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';
import {
  DLP_PACKAGE_CATALOG_SCHEMA,
  DlpPackagesController,
  readDlpPackageCatalog,
} from '../src/soc/dlp-packages.controller.js';

const TENANT = 'tenant-b89';
const sha = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');

let directory: string;

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'b89-dlp-packages-'));
});
afterEach(async () => {
  await rm(directory, { recursive: true, force: true });
});

function zip(platform: string) {
  return Buffer.from(`synthetic package ${platform}`);
}

const KIND: Record<string, string> = { windows: 'exe', macos: 'pkg', linux: 'run' };
const setupName = (platform: string) => `RabbitDLP-Setup-${platform}.${KIND[platform.split('-')[0]!]}`;
function setup(platform: string) {
  return Buffer.from(`synthetic graphical installer ${platform}`);
}

function entry(platform: string, overrides: Record<string, unknown> = {}) {
  const [os, architecture] = platform.split('-');
  const bytes = zip(platform);
  return {
    platform,
    os,
    architecture,
    file: `RabbitDLP-1.1.0-${platform}-${sha(bytes).slice(0, 12)}.zip`,
    alias: `RabbitDLP-${platform}.zip`,
    sha256: sha(bytes),
    size: bytes.byteLength,
    buildId: sha(bytes).slice(0, 12),
    minimumOs: { description: `mínimo ${os}`, verified: false },
    accepted: true,
    contractErrors: [],
    installer: {
      file: setupName(platform),
      kind: KIND[os!],
      sha256: sha(setup(platform)),
      size: setup(platform).byteLength,
      payloadSha256: sha(bytes),
    },
    installerUnavailableReason: null,
    ...overrides,
  };
}

async function writeRelease(
  packages: readonly Record<string, unknown>[],
  signing: Record<string, unknown> = {},
) {
  const manifest = {
    releaseManifestSchema: 'b89.rabbitdlp.release-manifest/1',
    packageManifestSchema: 'b89.rabbitdlp.package-manifest/1',
    product: 'RabbitDLP',
    productVersion: '1.1.0',
    releaseId: '1.1.0+abcdef123456.0123456789ab',
    source: { repository: 'b89-secops', commit: 'abcdef1234567890' },
    engine: { name: 'YARA-X CLI', version: '1.24.0' },
    policy: { name: 'approved-dlp-rules', version: '1.0.0' },
    sbom: { file: 'rabbitdlp-sbom.cdx.json', sha256: 'f'.repeat(64) },
    packages,
    signing: { signed: false, method: null, reason: 'No signing identity configured', ...signing },
  };
  const bytes = Buffer.from(JSON.stringify(manifest, null, 2));
  await writeFile(join(directory, 'release-manifest.json'), bytes);
  return bytes;
}

function harness(options: { capabilities?: readonly string[]; tenantId?: string } = {}) {
  const audit = new InMemoryAuditStore();
  const events: { action: string; metadata: unknown }[] = [];
  const append = audit.append.bind(audit);
  audit.append = (event) => {
    events.push({ action: event.action, metadata: event.metadata });
    return append(event);
  };
  const runtime = {
    tenantId: TENANT,
    audit,
    now: () => new Date('2026-12-07T10:00:00.000Z'),
    resolveActor: async () => ({
      ok: true,
      actor: {
        tenantId: options.tenantId ?? TENANT,
        subjectId: 'user-admin',
        sessionId: 'session-1',
        roles: ['b89.platform.admin'],
        capabilities: new Set(options.capabilities ?? ['dlp.read', 'dlp.configure']),
      },
      session: { id: 'session-1', createdAt: new Date('2026-12-07T09:59:00.000Z') },
    }),
  } as unknown as SecOpsRuntime;
  return { controller: new DlpPackagesController(runtime, directory), events };
}

const request = (): IncomingRequest => ({
  headers: { cookie: 'b89_session=session-1' },
  ip: '127.0.0.1',
});

function reply() {
  const headers: Record<string, unknown> = {};
  const value: OutgoingReply = {
    status: () => value,
    header: (name, content) => {
      headers[name] = content;
      return value;
    },
    send: () => undefined,
  };
  return { value, headers };
}

async function failure(action: () => Promise<unknown>): Promise<number> {
  try {
    await action();
  } catch (error) {
    expect(error).toBeInstanceOf(HttpException);
    return (error as HttpException).getStatus();
  }
  throw new Error('se esperaba un error');
}

describe('catálogo de paquetes DLP', () => {
  it('lista por artefacto lo que la descarga sirve y marca el resto como no disponible', async () => {
    await writeRelease([
      entry('windows-x64'),
      entry('windows-arm64'),
      entry('macos-x64', {
        accepted: false,
        alias: null,
        contractErrors: ['El paquete no corresponde'],
      }),
      entry('macos-arm64'),
      entry('linux-x64'),
      entry('linux-arm64', { installer: null, installerUnavailableReason: 'no-iscc' }),
    ]);
    await writeFile(join(directory, setupName('windows-x64')), setup('windows-x64'));
    await writeFile(join(directory, setupName('windows-arm64')), setup('windows-arm64'));
    // Un instalador obsoleto de un paquete rechazado no debe ofrecerse.
    await writeFile(join(directory, setupName('macos-x64')), setup('macos-x64'));
    // macos-arm64 falta en disco; linux-x64 fue alterado después de la release.
    await writeFile(join(directory, setupName('linux-x64')), Buffer.from('tampered'));
    // El ZIP existe, pero sin instalador gráfico la consola no ofrece la descarga.
    await writeFile(join(directory, 'RabbitDLP-linux-arm64.zip'), zip('linux-arm64'));

    const { controller, events } = harness();
    const catalog = await controller.list(request());

    expect(catalog.schema).toBe(DLP_PACKAGE_CATALOG_SCHEMA);
    expect(catalog.release).toMatchObject({
      releaseId: '1.1.0+abcdef123456.0123456789ab',
      productVersion: '1.1.0',
      engineVersion: '1.24.0',
      policyVersion: '1.0.0',
      commit: 'abcdef1234567890',
      signed: false,
    });
    expect(catalog.items.map((item) => [item.platform, item.status, item.accepted])).toEqual([
      ['windows-x64', 'available', true],
      ['windows-arm64', 'available', true],
      ['macos-x64', 'contract-failed', false],
      ['macos-arm64', 'missing', false],
      ['linux-x64', 'integrity-mismatch', false],
      ['linux-arm64', 'no-installer', false],
    ]);

    const arm = catalog.items.find((item) => item.platform === 'windows-arm64')!;
    expect(arm).toMatchObject({
      os: 'windows',
      architecture: 'arm64',
      fileName: 'RabbitDLP-Setup-windows-arm64.exe',
      versionedFileName: entry('windows-arm64').file,
      productVersion: '1.1.0',
      sha256: sha(setup('windows-arm64')),
      size: setup('windows-arm64').byteLength,
      packageSha256: sha(zip('windows-arm64')),
      minimumOsVerified: false,
      downloadPath: '/dlp/installers/windows-arm64',
      installer: 'exe',
    });
    for (const item of catalog.items.filter((candidate) => !candidate.accepted)) {
      expect(item.downloadPath).toBeNull();
    }
    expect(events).toEqual([
      {
        action: 'dlp.installer.catalog_viewed',
        metadata: { releaseId: '1.1.0+abcdef123456.0123456789ab', available: 2, signed: false },
      },
    ]);
  });

  it('sin manifiesto de release no ofrece ningún paquete aunque existan los instaladores', async () => {
    await writeFile(join(directory, setupName('windows-x64')), setup('windows-x64'));
    const catalog = await readDlpPackageCatalog(directory);
    expect(catalog.release).toBeNull();
    expect(catalog.items).toHaveLength(6);
    expect(
      catalog.items.every((item) => !item.accepted && item.status === 'no-release-manifest'),
    ).toBe(true);
  });

  it('solo un `signed: true` literal cuenta como firmado', async () => {
    await writeRelease([entry('windows-x64')], { signed: 'true', reason: null });
    expect((await readDlpPackageCatalog(directory)).release?.signed).toBe(false);
    await writeRelease([entry('windows-x64')], { signed: true, method: 'hook', reason: null });
    expect((await readDlpPackageCatalog(directory)).release?.signed).toBe(true);
  });

  it('un paquete aceptado de otra arquitectura no se ofrece para la combinación pedida', async () => {
    await writeRelease([entry('windows-arm64', { architecture: 'x64' })]);
    await writeFile(join(directory, setupName('windows-arm64')), setup('windows-arm64'));
    const arm = (await readDlpPackageCatalog(directory)).items.find(
      (item) => item.platform === 'windows-arm64',
    );
    expect(arm).toMatchObject({ accepted: false, status: 'contract-failed' });
  });

  it('cada sistema recibe su tipo de instalador y no se acepta uno ligado a otro paquete', async () => {
    await writeRelease([
      entry('macos-arm64'),
      entry('linux-x64', {
        installer: { ...entry('linux-x64').installer, payloadSha256: 'a'.repeat(64) },
      }),
    ]);
    await writeFile(join(directory, setupName('macos-arm64')), setup('macos-arm64'));
    await writeFile(join(directory, setupName('linux-x64')), setup('linux-x64'));
    const items = (await readDlpPackageCatalog(directory)).items;
    expect(items.find((item) => item.platform === 'macos-arm64')).toMatchObject({
      accepted: true,
      fileName: 'RabbitDLP-Setup-macos-arm64.pkg',
      installer: 'pkg',
    });
    expect(items.find((item) => item.platform === 'linux-x64')).toMatchObject({
      accepted: false,
      status: 'no-installer',
      fileName: 'RabbitDLP-Setup-linux-x64.run',
      installer: 'run',
    });
  });

  it('exige dlp.configure en el tenant, como la descarga', async () => {
    await writeRelease([entry('windows-x64')]);
    const reader = harness({ capabilities: ['dlp.read'] });
    expect(await failure(() => reader.controller.list(request()))).toBe(404);
    expect(await failure(() => reader.controller.releaseManifest(request(), reply().value))).toBe(
      404,
    );
    const foreign = harness({ tenantId: 'other-tenant' });
    expect(await failure(() => foreign.controller.list(request()))).toBe(404);
    expect([...reader.events, ...foreign.events]).toEqual([]);
  });

  it('entrega el manifiesto de release con su SHA-256 y lo audita', async () => {
    const bytes = await writeRelease([entry('windows-x64')]);
    const { controller, events } = harness();
    const response = reply();
    await controller.releaseManifest(request(), response.value);
    expect(response.headers['X-Content-SHA256']).toBe(sha(bytes));
    expect(events.map((event) => event.action)).toEqual([
      'dlp.installer.release_manifest_requested',
    ]);
    expect(await failure(() => controller.sbom(request(), reply().value))).toBe(503);
  });
});
