/**
 * Autoactualización del agente RabbitDLP, como la de un antivirus. Cada vez que la imagen de la API
 * trae un paquete más nuevo que el que declara un equipo (`X-RabbitDLP-Agent-Version`), la respuesta
 * de `GET /api/dlp/agent/policy` le ofrece ese paquete en `update` y el agente lo descarga de
 * `GET /api/dlp/agent/package`, verifica el SHA-256 y lo instala solo.
 *
 * - Solo se ofrece un paquete `accepted` del catálogo (contrato e instalador verificados) cuyo ZIP
 *   versionado conserva el SHA-256 del manifiesto de release, y de la plataforma que el propio agente
 *   declara. Nunca se ofrece una versión igual o anterior (sin degradaciones).
 * - `B89_DLP_AUTO_UPDATE=off` lo apaga para todo el tenant; `B89_DLP_AUTO_UPDATE_PERCENT` (0-100,
 *   100 por defecto) limita el despliegue a un porcentaje estable de equipos (hash del id).
 * - Tras descargar un paquete, el equipo no vuelve a recibir esa misma oferta durante 6 horas. Los
 *   agentes Windows hasta la 1.5.3 siguen consultando la política mientras acaban un escaneo y, sin
 *   esta pausa, descargaban e instalaban el mismo paquete cada 40 segundos en vez de reiniciarse.
 * - Límite: el paquete no lleva firma de código; la confianza es la de la API (TLS y credencial del
 *   equipo). El agente comprueba además los hashes del manifiesto interno antes de cambiar nada.
 */

import { createHash } from 'node:crypto';
import { join } from 'node:path';

import {
  type DlpPackageCatalog,
  type DlpPackageItem,
  type DlpPackagePlatform,
  fileDigest,
  readDlpPackageCatalog,
} from './dlp-packages.controller.js';

export const AGENT_PACKAGE_PATH = '/api/dlp/agent/package';
export const AGENT_PACKAGE_MEDIA_TYPE = 'application/zip';
/** Nombre del ZIP versionado en el directorio de paquetes (lo escribe `build-release-packages.py`). */
const VERSIONED_FILE =
  /^RabbitDLP-[0-9A-Za-z.-]{1,48}-(?:windows|macos|linux)-(?:x64|arm64)-[0-9a-f]{8,64}\.zip$/u;
const CATALOG_TTL_MS = 60_000;
/** El agente ya espera 6 horas tras un fallo: la pausa del servidor no retrasa ningún reintento. */
export const REOFFER_AFTER_DOWNLOAD_MS = 6 * 60 * 60 * 1_000;

export interface AgentUpdateSettings {
  readonly enabled: boolean;
  readonly rolloutPercent: number;
}

export interface AgentUpdateOffer {
  readonly productVersion: string;
  readonly platform: DlpPackagePlatform;
  readonly packageSha256: string;
  readonly downloadPath: typeof AGENT_PACKAGE_PATH;
}

export function agentUpdateSettings(
  env: Readonly<Record<string, string | undefined>>,
): AgentUpdateSettings {
  const flag = (env['B89_DLP_AUTO_UPDATE'] ?? '').trim().toLowerCase();
  const percent = Number.parseInt(env['B89_DLP_AUTO_UPDATE_PERCENT'] ?? '', 10);
  return {
    enabled: !['off', 'false', '0', 'no', 'disabled'].includes(flag),
    rolloutPercent: Number.isInteger(percent) && percent >= 0 && percent <= 100 ? percent : 100,
  };
}

type SemVer = readonly [number, number, number, string | null];

function parseSemVer(value: string): SemVer | null {
  const match = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:-([0-9A-Za-z.-]{1,32}))?$/u.exec(value);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3]), match[4] ?? null];
}

/** >0 si `a` es más nueva que `b`; una versión con sufijo (-rc) es anterior a la misma sin él. */
export function compareAgentVersions(a: string, b: string): number | null {
  const left = parseSemVer(a);
  const right = parseSemVer(b);
  if (!left || !right) return null;
  for (let index = 0; index < 3; index += 1) {
    const difference = (left[index] as number) - (right[index] as number);
    if (difference !== 0) return difference;
  }
  if (left[3] === right[3]) return 0;
  if (left[3] === null) return 1;
  if (right[3] === null) return -1;
  return left[3] < right[3] ? -1 : 1;
}

/** Cubeta estable 0-99 por equipo: el mismo equipo entra o no entra siempre en el mismo porcentaje. */
export function rolloutBucket(endpointId: string): number {
  return createHash('sha256').update(endpointId, 'utf8').digest().readUInt32BE(0) % 100;
}

/** Paquete servible para el agente: ZIP versionado presente y con el SHA-256 de la release. */
export interface AgentPackage {
  readonly item: DlpPackageItem & {
    readonly productVersion: string;
    readonly versionedFileName: string;
    readonly packageSha256: string;
  };
  readonly path: string;
  readonly size: number;
}

export class AgentPackageSource {
  /** Última descarga por equipo, en memoria: si la API se reinicia, solo cuesta una descarga más. */
  private readonly downloads = new Map<string, { readonly sha256: string; readonly at: number }>();
  private cached: { readonly at: number; readonly catalog: DlpPackageCatalog } | null = null;

  public constructor(
    private readonly directory: string,
    private readonly clock: () => Date,
  ) {}

  private async catalog(): Promise<DlpPackageCatalog> {
    const now = this.clock().getTime();
    if (this.cached && now - this.cached.at >= 0 && now - this.cached.at < CATALOG_TTL_MS) {
      return this.cached.catalog;
    }
    const catalog = await readDlpPackageCatalog(this.directory);
    this.cached = { at: now, catalog };
    return catalog;
  }

  public async forPlatform(platform: DlpPackagePlatform): Promise<AgentPackage | null> {
    const item = (await this.catalog()).items.find((entry) => entry.platform === platform);
    if (
      !item?.accepted ||
      !item.productVersion ||
      !item.packageSha256 ||
      !item.versionedFileName ||
      !VERSIONED_FILE.test(item.versionedFileName)
    ) {
      return null;
    }
    const path = join(this.directory, item.versionedFileName);
    const served = await fileDigest(path);
    if (!served || served.sha256 !== item.packageSha256) return null;
    return {
      item: {
        ...item,
        productVersion: item.productVersion,
        versionedFileName: item.versionedFileName,
        packageSha256: item.packageSha256,
      },
      path,
      size: served.size,
    };
  }

  public recordDownload(endpointId: string, sha256: string): void {
    this.downloads.set(endpointId, { sha256, at: this.clock().getTime() });
  }

  private recentlyDownloaded(endpointId: string, sha256: string): boolean {
    const last = this.downloads.get(endpointId);
    if (!last) return false;
    if (last.sha256 === sha256 && this.clock().getTime() - last.at < REOFFER_AFTER_DOWNLOAD_MS) {
      return true;
    }
    this.downloads.delete(endpointId);
    return false;
  }

  /** Oferta para un equipo, o `null` si está al día, fuera del despliegue o sin paquete. */
  public async offer(input: {
    readonly endpointId: string;
    readonly agentVersion: string | undefined;
    readonly platform: DlpPackagePlatform | undefined;
    readonly settings: AgentUpdateSettings;
  }): Promise<(AgentUpdateOffer & { readonly size: number }) | null> {
    const { endpointId, agentVersion, platform, settings } = input;
    // Un agente que no declara versión y plataforma no sabe actualizarse.
    if (!settings.enabled || !agentVersion || !platform) return null;
    if (rolloutBucket(endpointId) >= settings.rolloutPercent) return null;
    const available = await this.forPlatform(platform);
    if (!available) return null;
    const newer = compareAgentVersions(available.item.productVersion, agentVersion);
    if (newer === null || newer <= 0) return null;
    if (this.recentlyDownloaded(endpointId, available.item.packageSha256)) return null;
    return {
      productVersion: available.item.productVersion,
      platform,
      packageSha256: available.item.packageSha256,
      size: available.size,
      downloadPath: AGENT_PACKAGE_PATH,
    };
  }
}
