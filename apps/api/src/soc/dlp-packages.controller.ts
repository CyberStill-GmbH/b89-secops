/**
 * Catálogo de paquetes RabbitDLP que sirve esta imagen de la API.
 *
 * La fuente es `release-manifest.json`, que escribe `build-release-packages.py` tras aplicar a
 * cada ZIP el contrato del instalador (`package_contract.py`) y construir con él el instalador
 * gráfico de la plataforma (`rabbitdlp_installers.py`): asistente `.exe` de Windows, paquete `.pkg`
 * del Instalador de macOS y asistente `.run` de Linux. La consola descarga siempre ese instalador,
 * nunca el ZIP. Un elemento solo figura como `accepted` si el paquete superó el contrato, tiene
 * instalador y el archivo que sirve `GET /api/dlp/installers/:platform` conserva el SHA-256
 * registrado. Mismo permiso (`dlp.configure`) y auditoría que la descarga.
 */

import { createHash, randomUUID } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';

import {
  Controller,
  Get,
  Header,
  Inject,
  Optional,
  Req,
  Res,
  StreamableFile,
} from '@nestjs/common';

import { recordAudit } from '@b89/audit';
import { ApiError } from '../http/api-error.js';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';

/** Directorio de paquetes; solo se sustituye en pruebas. */
export const DLP_PACKAGES_DIRECTORY = Symbol('DLP_PACKAGES_DIRECTORY');
export const DEFAULT_DLP_PACKAGES_DIRECTORY = '/app/ferrispector-packages';
export const DLP_PACKAGE_CATALOG_SCHEMA = 'b89.dlp.package-catalog/1';
const RELEASE_MANIFEST_SCHEMA = 'b89.rabbitdlp.release-manifest/1';
const RELEASE_MANIFEST = 'release-manifest.json';

export const DLP_PACKAGE_PLATFORMS = Object.freeze([
  'windows-x64',
  'windows-arm64',
  'macos-x64',
  'macos-arm64',
  'linux-x64',
  'linux-arm64',
] as const);
export type DlpPackagePlatform = (typeof DLP_PACKAGE_PLATFORMS)[number];

/** Tipo de instalador gráfico por sistema. */
export type DlpInstallerKind = 'exe' | 'pkg' | 'run';
const INSTALLER_KIND: Readonly<Record<'windows' | 'macos' | 'linux', DlpInstallerKind>> = {
  windows: 'exe',
  macos: 'pkg',
  linux: 'run',
};
export const DLP_INSTALLER_MEDIA_TYPE: Readonly<Record<DlpInstallerKind, string>> = {
  exe: 'application/vnd.microsoft.portable-executable',
  pkg: 'application/octet-stream',
  run: 'application/x-sh',
};

export function dlpInstallerKind(platform: DlpPackagePlatform): DlpInstallerKind {
  return INSTALLER_KIND[platform.split('-')[0] as 'windows' | 'macos' | 'linux'];
}

/** Nombre con el que la imagen guarda y la consola descarga el instalador gráfico. */
export function dlpInstallerFileName(platform: DlpPackagePlatform): string {
  return `RabbitDLP-Setup-${platform}.${dlpInstallerKind(platform)}`;
}

/**
 * - `available`: superó el contrato, tiene instalador y el archivo servido coincide con el manifiesto.
 * - `contract-failed`: el constructor lo rechazó con el validador del instalador.
 * - `no-installer`: el paquete es válido, pero la release no trae su instalador gráfico.
 * - `not-built`: la release no incluye esta combinación.
 * - `missing`: la release lo lista, pero la imagen no tiene el archivo.
 * - `integrity-mismatch`: el archivo servido no coincide con el SHA-256 de la release.
 * - `no-release-manifest`: imagen anterior sin manifiesto; no se puede acreditar el contrato.
 */
export type DlpPackageStatus =
  | 'available'
  | 'contract-failed'
  | 'no-installer'
  | 'not-built'
  | 'missing'
  | 'integrity-mismatch'
  | 'no-release-manifest';

export interface DlpPackageItem {
  readonly platform: DlpPackagePlatform;
  readonly os: 'windows' | 'macos' | 'linux';
  readonly architecture: 'x64' | 'arm64';
  /** Nombre del instalador gráfico con el que llega la descarga (Content-Disposition). */
  readonly fileName: string;
  /** Nombre inmutable del paquete ZIP que el instalador lleva dentro, ligado a su digest. */
  readonly versionedFileName: string | null;
  readonly productVersion: string | null;
  readonly buildId: string | null;
  /** SHA-256 y tamaño del instalador que se descarga. */
  readonly sha256: string | null;
  readonly size: number | null;
  /** SHA-256 del paquete ZIP verificado que el instalador lleva dentro. */
  readonly packageSha256: string | null;
  readonly minimumOs: string | null;
  /** El mínimo de SO es declarado; `false` hasta que exista evidencia de piloto. */
  readonly minimumOsVerified: boolean;
  readonly accepted: boolean;
  readonly status: DlpPackageStatus;
  /** Ruta relativa al cliente de la API, solo si `accepted`. */
  readonly downloadPath: string | null;
  /** `exe`: asistente de Windows; `pkg`: Instalador de macOS; `run`: asistente de Linux. */
  readonly installer: DlpInstallerKind;
}

export interface DlpPackageRelease {
  readonly releaseId: string;
  readonly productVersion: string;
  readonly engineVersion: string | null;
  readonly policyVersion: string | null;
  readonly commit: string | null;
  readonly releaseManifestSha256: string;
  readonly signed: boolean;
  readonly signingReason: string | null;
  readonly sbomSha256: string | null;
}

/** Nombre del instalador único de Windows (x64 y ARM64 en un solo ejecutable). */
export const DLP_WINDOWS_BOOTSTRAPPER_FILE = 'RabbitDLP-Setup-windows.exe';

/** Instalador único por sistema (x64 y ARM64 dentro; se instala la carga nativa). */
export const DLP_BOOTSTRAPPER_FILES: Readonly<Record<'windows' | 'macos' | 'linux', string>> = {
  windows: DLP_WINDOWS_BOOTSTRAPPER_FILE,
  macos: 'RabbitDLP-Setup-macos.pkg',
  linux: 'RabbitDLP-Setup-linux.run',
};

/**
 * Lo que la descarga de un clic (`POST /api/dlp/installers/:target/provisioned`) puede servir:
 * el instalador único de Windows (`windows`) y el instalador nativo de cada plataforma.
 */
export interface DlpProvisioningItem {
  readonly target: string;
  readonly os: 'windows' | 'macos' | 'linux';
  /** Arquitecturas que cubre (`windows`, `macos` y `linux` cubren x64 y arm64). */
  readonly architectures: readonly ('x64' | 'arm64')[];
  readonly installer: DlpInstallerKind;
  readonly fileName: string | null;
  readonly sha256: string | null;
  readonly size: number | null;
  /** Firmado con Authenticode por el gancho de firma de la release; nunca se infiere. */
  readonly signed: boolean;
  readonly accepted: boolean;
  readonly status: DlpPackageStatus;
}

export interface DlpPackageCatalog {
  readonly schema: typeof DLP_PACKAGE_CATALOG_SCHEMA;
  readonly release: DlpPackageRelease | null;
  readonly items: readonly DlpPackageItem[];
  /** Destinos de la descarga de un clic; vacío en imágenes sin manifiesto. */
  readonly provisioning: readonly DlpProvisioningItem[];
}

type Json = Record<string, unknown>;
const SHA256 = /^[0-9a-f]{64}$/u;

const isRecord = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const text = (value: unknown): string | null =>
  typeof value === 'string' && value.length > 0 ? value : null;

/** Evita recalcular el hash de ZIPs de varios MB en cada consulta: clave ruta+tamaño+mtime. */
const digestCache = new Map<
  string,
  { readonly key: string; readonly sha256: string; readonly size: number }
>();

export async function fileDigest(path: string): Promise<{ sha256: string; size: number } | null> {
  let info;
  try {
    info = await stat(path);
  } catch {
    return null;
  }
  if (!info.isFile()) return null;
  const key = `${info.size}:${info.mtimeMs}`;
  const cached = digestCache.get(path);
  if (cached?.key === key) return { sha256: cached.sha256, size: cached.size };
  const bytes = await readFile(path);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  digestCache.set(path, { key, sha256, size: bytes.byteLength });
  return { sha256, size: bytes.byteLength };
}

function platformParts(platform: DlpPackagePlatform) {
  const [os, architecture] = platform.split('-') as [
    DlpPackageItem['os'],
    DlpPackageItem['architecture'],
  ];
  return { os, architecture };
}

function unavailable(
  platform: DlpPackagePlatform,
  status: DlpPackageStatus,
  entry?: Json,
): DlpPackageItem {
  const { os, architecture } = platformParts(platform);
  const minimumOs = isRecord(entry?.['minimumOs']) ? entry['minimumOs'] : undefined;
  const installer = isRecord(entry?.['installer']) ? entry['installer'] : undefined;
  return {
    platform,
    os,
    architecture,
    fileName: dlpInstallerFileName(platform),
    versionedFileName: text(entry?.['file']),
    productVersion: null,
    buildId: text(entry?.['buildId']),
    sha256: text(installer?.['sha256']),
    size: typeof installer?.['size'] === 'number' ? installer['size'] : null,
    packageSha256: text(entry?.['sha256']),
    minimumOs: text(minimumOs?.['description']),
    minimumOsVerified: false,
    accepted: false,
    status,
    downloadPath: null,
    installer: INSTALLER_KIND[os],
  };
}

/** Lee el manifiesto de release y contrasta cada paquete con el archivo que sirve la descarga. */
export async function readDlpPackageCatalog(directory: string): Promise<DlpPackageCatalog> {
  let manifestBytes: Buffer;
  let manifest: unknown;
  try {
    manifestBytes = await readFile(join(directory, RELEASE_MANIFEST));
    manifest = JSON.parse(manifestBytes.toString('utf8'));
  } catch {
    return {
      schema: DLP_PACKAGE_CATALOG_SCHEMA,
      release: null,
      items: DLP_PACKAGE_PLATFORMS.map((platform) => unavailable(platform, 'no-release-manifest')),
      provisioning: [],
    };
  }
  if (
    !isRecord(manifest) ||
    manifest['releaseManifestSchema'] !== RELEASE_MANIFEST_SCHEMA ||
    !Array.isArray(manifest['packages']) ||
    !text(manifest['releaseId']) ||
    !text(manifest['productVersion'])
  ) {
    return {
      schema: DLP_PACKAGE_CATALOG_SCHEMA,
      release: null,
      items: DLP_PACKAGE_PLATFORMS.map((platform) => unavailable(platform, 'no-release-manifest')),
      provisioning: [],
    };
  }
  const productVersion = text(manifest['productVersion'])!;
  const engine = isRecord(manifest['engine']) ? manifest['engine'] : {};
  const policy = isRecord(manifest['policy']) ? manifest['policy'] : {};
  const source = isRecord(manifest['source']) ? manifest['source'] : {};
  const signing = isRecord(manifest['signing']) ? manifest['signing'] : {};
  const sbom = isRecord(manifest['sbom']) ? manifest['sbom'] : {};
  const release: DlpPackageRelease = {
    releaseId: text(manifest['releaseId'])!,
    productVersion,
    engineVersion: text(engine['version']),
    policyVersion: text(policy['version']),
    commit: text(source['commit']),
    releaseManifestSha256: createHash('sha256').update(manifestBytes).digest('hex'),
    // Solo `true` literal cuenta como firmado: nunca se infiere.
    signed: signing['signed'] === true,
    signingReason: text(signing['reason']),
    sbomSha256: text(sbom['sha256']),
  };

  const entries = new Map<string, Json>();
  for (const entry of manifest['packages'] as unknown[]) {
    if (isRecord(entry) && typeof entry['platform'] === 'string')
      entries.set(entry['platform'], entry);
  }
  const items = await Promise.all(
    DLP_PACKAGE_PLATFORMS.map(async (platform): Promise<DlpPackageItem> => {
      const entry = entries.get(platform);
      if (!entry) return unavailable(platform, 'not-built');
      const { os, architecture } = platformParts(platform);
      const expected = text(entry['sha256']);
      if (
        entry['accepted'] !== true ||
        entry['os'] !== os ||
        entry['architecture'] !== architecture ||
        !expected ||
        !SHA256.test(expected)
      ) {
        return unavailable(platform, 'contract-failed', entry);
      }
      const installer = isRecord(entry['installer']) ? entry['installer'] : null;
      const installerSha256 = text(installer?.['sha256']);
      if (
        !installer ||
        installer['file'] !== dlpInstallerFileName(platform) ||
        installer['payloadSha256'] !== expected ||
        !installerSha256 ||
        !SHA256.test(installerSha256)
      ) {
        return unavailable(platform, 'no-installer', entry);
      }
      const served = await fileDigest(join(directory, dlpInstallerFileName(platform)));
      if (!served) return unavailable(platform, 'missing', entry);
      if (served.sha256 !== installerSha256)
        return unavailable(platform, 'integrity-mismatch', entry);
      const base = unavailable(platform, 'available', entry);
      return {
        ...base,
        productVersion,
        sha256: served.sha256,
        size: served.size,
        accepted: true,
        downloadPath: `/dlp/installers/${platform}`,
      };
    }),
  );
  const provisioning: DlpProvisioningItem[] = [
    ...(await Promise.all(
      (['windows', 'macos', 'linux'] as const).map((os) =>
        bootstrapper(directory, os, manifest['bootstrappers'], items),
      ),
    )),
    ...items.map((item): DlpProvisioningItem => {
      const entry = entries.get(item.platform);
      const installer = isRecord(entry?.['installer']) ? entry['installer'] : undefined;
      return {
        target: item.platform,
        os: item.os,
        architectures: [item.architecture],
        installer: item.installer,
        fileName: item.accepted ? item.fileName : null,
        sha256: item.accepted ? item.sha256 : null,
        size: item.accepted ? item.size : null,
        signed: installer?.['signed'] === true,
        accepted: item.accepted,
        status: item.status,
      };
    }),
  ];
  return { schema: DLP_PACKAGE_CATALOG_SCHEMA, release, items, provisioning };
}

/**
 * Instalador único de un sistema: solo se acepta si el archivo servido coincide con el manifiesto
 * y cada carga útil que lleva dentro es exactamente el paquete aceptado de su arquitectura.
 */
async function bootstrapper(
  directory: string,
  os: 'windows' | 'macos' | 'linux',
  value: unknown,
  items: readonly DlpPackageItem[],
): Promise<DlpProvisioningItem> {
  const fileName = DLP_BOOTSTRAPPER_FILES[os];
  const base = {
    target: os,
    os,
    architectures: ['x64', 'arm64'] as const,
    installer: INSTALLER_KIND[os],
  };
  const none = (status: DlpPackageStatus, signed = false): DlpProvisioningItem => ({
    ...base,
    fileName: null,
    sha256: null,
    size: null,
    signed,
    accepted: false,
    status,
  });
  const entry = Array.isArray(value)
    ? value.find((candidate) => isRecord(candidate) && candidate['target'] === os)
    : undefined;
  if (!isRecord(entry)) return none('not-built');
  const signed = entry['signed'] === true;
  const expected = text(entry['sha256']);
  const payloads = Array.isArray(entry['payloads']) ? entry['payloads'] : [];
  if (entry['file'] !== fileName || !expected || !SHA256.test(expected)) {
    return none('no-installer', signed);
  }
  for (const architecture of base.architectures) {
    const platform = `${os}-${architecture}`;
    const item = items.find((candidate) => candidate.platform === platform);
    const payload = payloads.find(
      (candidate) => isRecord(candidate) && candidate['platform'] === platform,
    );
    if (!item?.accepted || !isRecord(payload) || payload['sha256'] !== item.packageSha256) {
      return none('contract-failed', signed);
    }
  }
  const served = await fileDigest(join(directory, fileName));
  if (!served) return none('missing', signed);
  if (served.sha256 !== expected) return none('integrity-mismatch', signed);
  return {
    ...base,
    fileName,
    sha256: served.sha256,
    size: served.size,
    signed,
    accepted: true,
    status: 'available',
  };
}

@Controller('api/dlp/packages')
export class DlpPackagesController {
  private readonly directory: string;

  public constructor(
    @Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime,
    @Optional() @Inject(DLP_PACKAGES_DIRECTORY) directory?: string,
  ) {
    this.directory = directory ?? DEFAULT_DLP_PACKAGES_DIRECTORY;
  }

  /** Mismo criterio que la descarga de paquetes: `dlp.configure` del tenant, sin step-up. */
  private async authorized(request: IncomingRequest) {
    const resolved = await readingActor(this.runtime, request);
    if (
      !resolved.actor.capabilities.has('dlp.configure') ||
      resolved.actor.tenantId !== this.runtime.tenantId
    ) {
      throw new ApiError('RESOURCE_UNAVAILABLE', resolved.correlationId);
    }
    return resolved;
  }

  private async audit(
    resolved: Awaited<ReturnType<DlpPackagesController['authorized']>>,
    action: string,
    id: string,
    metadata: Readonly<Record<string, string | number | boolean | null>>,
  ) {
    const { actor, correlationId } = resolved;
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: actor.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
      action,
      resource: { type: 'dlp_installer_catalog', id },
      outcome: 'succeeded',
      correlationId,
      metadata,
    });
  }

  @Get()
  @Header('Cache-Control', 'private, no-store')
  public async list(@Req() request: IncomingRequest): Promise<DlpPackageCatalog> {
    const resolved = await this.authorized(request);
    const catalog = await readDlpPackageCatalog(this.directory);
    await this.audit(
      resolved,
      'dlp.installer.catalog_viewed',
      catalog.release?.releaseId ?? 'none',
      {
        releaseId: catalog.release?.releaseId ?? null,
        available: catalog.items.filter((item) => item.accepted).length,
        signed: catalog.release?.signed ?? false,
      },
    );
    return catalog;
  }

  /** Manifiesto de release íntegro, para contrastarlo con el publicado por un canal independiente. */
  @Get('release-manifest')
  @Header('Cache-Control', 'private, no-store')
  public async releaseManifest(
    @Req() request: IncomingRequest,
    @Res({ passthrough: true }) reply: OutgoingReply,
  ) {
    return this.document(
      request,
      reply,
      RELEASE_MANIFEST,
      'dlp.installer.release_manifest_requested',
    );
  }

  @Get('sbom')
  @Header('Cache-Control', 'private, no-store')
  public async sbom(
    @Req() request: IncomingRequest,
    @Res({ passthrough: true }) reply: OutgoingReply,
  ) {
    return this.document(request, reply, 'rabbitdlp-sbom.cdx.json', 'dlp.installer.sbom_requested');
  }

  private async document(
    request: IncomingRequest,
    reply: OutgoingReply,
    filename: string,
    action: string,
  ) {
    const resolved = await this.authorized(request);
    let bytes: Buffer;
    try {
      bytes = await readFile(join(this.directory, filename));
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', resolved.correlationId);
    }
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    reply.header('X-Content-SHA256', sha256);
    await this.audit(resolved, action, filename, { filename, bytes: bytes.byteLength, sha256 });
    return new StreamableFile(bytes, {
      type: 'application/json',
      disposition: `attachment; filename="${filename}"`,
      length: bytes.byteLength,
    });
  }
}
