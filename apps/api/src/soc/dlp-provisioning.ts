/**
 * Instalación de un clic de RabbitDLP (docs/33): el instalador firmado no cambia; la autorización
 * de un solo uso y el servidor viajan en el nombre del archivo descargado.
 *
 *   RabbitDLP-Setup_<host>[~<puerto>]_<64 hex>.<exe|pkg|run>
 *
 * - `<host>` es el nombre DNS (o IPv4) del plano de control HTTPS; `_` y `~` no existen en nombres
 *   DNS, así que separan sin ambigüedad. El puerto solo aparece si no es 443.
 * - La autorización es hexadecimal (32 bytes): el alfabeto base64url incluye `_`.
 * - Los navegadores renombran duplicados como `nombre (1).exe` o `nombre(1).exe`; los instaladores
 *   aceptan ese sufijo (`PROVISIONED_FILE_NAME`, mismo patrón en Inno Setup y en los scripts Unix).
 *
 * Quien tenga el archivo puede inscribir un equipo hasta que la autorización se use, venza (≤ 24 h)
 * o se cancele. El equipo nace en la política base y obtiene su propia credencial revocable.
 */

import type { DlpInstallerKind } from './dlp-packages.controller.js';

/**
 * `windows`, `macos` y `linux` son el instalador único de cada sistema (x64 y ARM64 dentro; el
 * equipo instala la carga nativa). El resto, el instalador de una sola arquitectura.
 */
export const DLP_PROVISIONING_TARGETS = Object.freeze([
  'windows',
  'macos',
  'linux',
  'windows-x64',
  'windows-arm64',
  'macos-x64',
  'macos-arm64',
  'linux-x64',
  'linux-arm64',
] as const);
export type DlpProvisioningTarget = (typeof DLP_PROVISIONING_TARGETS)[number];

const HOST =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u;

export const PROVISIONED_FILE_NAME =
  /^RabbitDLP-Setup_([a-z0-9.-]{1,253})(?:~(\d{1,5}))?_([0-9a-f]{64})(?: ?\(\d{1,3}\))?\.(exe|pkg|run)$/iu;

/**
 * Origen HTTPS del plano de control al que se inscriben los agentes. Solo esquema, host y puerto:
 * una ruta, credenciales, consulta o fragmento lo invalidan (`null`), porque el nombre del archivo
 * solo transporta host y puerto.
 */
export function controlPlaneOrigin(
  value: string | undefined,
): { readonly host: string; readonly port: number | null } | null {
  if (!value) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    (url.pathname !== '/' && url.pathname !== '')
  ) {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (!HOST.test(host)) return null;
  const port = url.port ? Number(url.port) : null;
  return { host, port: port === 443 ? null : port };
}

export function provisionedInstallerFileName(
  origin: { readonly host: string; readonly port: number | null },
  token: string,
  kind: DlpInstallerKind,
): string {
  if (!/^[0-9a-f]{64}$/u.test(token)) throw new Error('DLP_PROVISIONING_TOKEN_FORMAT');
  const server = origin.port ? `${origin.host}~${origin.port}` : origin.host;
  return `RabbitDLP-Setup_${server}_${token}.${kind}`;
}

/** Inverso de `provisionedInstallerFileName` (lo usan las pruebas y documenta el contrato). */
export function parseProvisionedInstallerFileName(
  name: string,
): { readonly url: string; readonly token: string; readonly kind: DlpInstallerKind } | null {
  const match = PROVISIONED_FILE_NAME.exec(name);
  if (!match) return null;
  const [, host, port, token, kind] = match;
  if (!host || !token || !kind || !HOST.test(host.toLowerCase())) return null;
  const portNumber = port ? Number(port) : null;
  if (portNumber !== null && (portNumber < 1 || portNumber > 65_535)) return null;
  return {
    url: `https://${host.toLowerCase()}${portNumber ? `:${portNumber}` : ''}`,
    token: token.toLowerCase(),
    kind: kind.toLowerCase() as DlpInstallerKind,
  };
}
