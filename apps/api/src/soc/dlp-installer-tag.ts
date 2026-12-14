/**
 * Autorización grabada dentro del instalador de Windows y del autoextraíble de Linux (docs/33). El
 * `.pkg` de macOS sigue con la autorización solo en el nombre hasta verificar en un Mac que el
 * Instalador acepta un xar con bytes añadidos.
 *
 * El nombre del archivo (`RabbitDLP-Setup_<host>_<token>.exe`) se pierde cuando alguien lo renombra
 * o lo pasa por WhatsApp, Teams o una memoria USB, y el instalador quedaba en modo manual pidiendo
 * URL y claves. Al descargarlo, la consola le añade al final la marca
 * `\0RABBITDLP-PROVISION=<nombre aprovisionado>\0` (rellena a múltiplos de 8 bytes), que el
 * asistente Inno Setup lee de su propio archivo.
 *
 * Con firma Authenticode la marca va dentro de la tabla de certificados (la misma técnica de
 * «etiquetado» de los instaladores de Chrome/Omaha): se agranda la entrada de seguridad del
 * encabezado PE y el `dwLength` del único WIN_CERTIFICATE. Authenticode no incluye esa tabla en
 * el hash, así que la firma sigue siendo válida. El archivo en disco nunca se modifica: los cambios
 * se aplican al vuelo mientras se envía.
 */
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open } from 'node:fs/promises';
import { Readable } from 'node:stream';

export const PROVISION_TAG_MARKER = 'RABBITDLP-PROVISION=';

export interface InstallerPatch {
  readonly offset: number;
  readonly bytes: Buffer;
}

export interface TaggedInstallerPlan {
  /** Tamaño del archivo original (se comprueba antes de enviar). */
  readonly baseSize: number;
  readonly patches: readonly InstallerPatch[];
  readonly trailer: Buffer;
  readonly size: number;
  readonly sha256: string;
  readonly signed: boolean;
}

export function provisioningTag(fileName: string): Buffer {
  if (!/^[A-Za-z0-9._~-]{1,320}$/u.test(fileName)) throw new Error('DLP_PROVISIONING_TAG_NAME');
  const body = Buffer.from(`\0${PROVISION_TAG_MARKER}${fileName}\0`, 'ascii');
  const padded = Math.ceil(body.length / 8) * 8;
  return Buffer.concat([body, Buffer.alloc(padded - body.length)]);
}

function u32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(value, 0);
  return bytes;
}

/**
 * Plan de etiquetado de un PE. `null` si el archivo no es un PE reconocible o su tabla de
 * certificados no está al final (entonces se entrega sin etiqueta y vale el nombre del archivo).
 */
export async function planTaggedInstaller(
  path: string,
  provisionedFileName: string,
  kind: 'exe' | 'run' = 'exe',
): Promise<TaggedInstallerPlan | null> {
  if (kind === 'run') return planAppended(path, provisionedFileName);
  const handle = await open(path, 'r');
  let patches: InstallerPatch[] = [];
  let signed = false;
  let baseSize: number;
  try {
    baseSize = (await handle.stat()).size;
    const header = Buffer.alloc(Math.min(4096, baseSize));
    await handle.read(header, 0, header.length, 0);
    if (header.length < 64 || header.toString('ascii', 0, 2) !== 'MZ') return null;
    const peOffset = header.readUInt32LE(0x3c);
    if (peOffset + 24 + 2 > header.length || header.toString('binary', peOffset, peOffset + 4) !== 'PE\0\0') return null;
    const optional = peOffset + 24;
    const magic = header.readUInt16LE(optional);
    if (magic !== 0x10b && magic !== 0x20b) return null;
    const directories = optional + (magic === 0x20b ? 112 : 96);
    const security = directories + 4 * 8;
    if (security + 8 > header.length) return null;
    const certificateOffset = header.readUInt32LE(security);
    const certificateSize = header.readUInt32LE(security + 4);
    const trailer = provisioningTag(provisionedFileName);
    if (certificateSize > 0) {
      // Solo la forma estándar: una tabla al final del archivo y alineada a 8 bytes.
      if (certificateOffset + certificateSize !== baseSize || certificateOffset % 8 !== 0) return null;
      const entry = Buffer.alloc(8);
      await handle.read(entry, 0, 8, certificateOffset);
      const length = entry.readUInt32LE(0);
      if (length < 8 || length > certificateSize) return null;
      const grown = certificateSize + trailer.length;
      patches = [
        { offset: security + 4, bytes: u32(grown) },
        { offset: certificateOffset, bytes: u32(grown) },
      ];
      signed = true;
    }
    const plan = { baseSize, patches, trailer, size: baseSize + trailer.length, signed };
    const digest = createHash('sha256');
    for await (const chunk of taggedChunks(path, plan)) digest.update(chunk);
    return { ...plan, sha256: digest.digest('hex') };
  } finally {
    await handle.close();
  }
}

/**
 * Linux `.run`: el autoextraíble lee su paquete por OFFSET y SIZE y verifica su SHA-256, así que
 * los bytes añadidos al final no lo alteran; su cabecera busca la marca en los últimos 1024 bytes.
 */
async function planAppended(path: string, provisionedFileName: string): Promise<TaggedInstallerPlan> {
  const handle = await open(path, 'r');
  let baseSize: number;
  try {
    baseSize = (await handle.stat()).size;
  } finally {
    await handle.close();
  }
  const plan = { baseSize, patches: [], trailer: provisioningTag(provisionedFileName), signed: false };
  const digest = createHash('sha256');
  for await (const chunk of taggedChunks(path, plan)) digest.update(chunk);
  return { ...plan, size: baseSize + plan.trailer.length, sha256: digest.digest('hex') };
}

async function* taggedChunks(
  path: string,
  plan: Pick<TaggedInstallerPlan, 'patches' | 'trailer'>,
): AsyncGenerator<Buffer> {
  let position = 0;
  for await (const raw of createReadStream(path, { highWaterMark: 256 * 1024 })) {
    const chunk = raw as Buffer;
    const end = position + chunk.length;
    let output = chunk;
    for (const patch of plan.patches) {
      const from = Math.max(patch.offset, position);
      const to = Math.min(patch.offset + patch.bytes.length, end);
      if (from >= to) continue;
      if (output === chunk) output = Buffer.from(chunk);
      patch.bytes.copy(output, from - position, from - patch.offset, to - patch.offset);
    }
    position = end;
    yield output;
  }
  yield plan.trailer;
}

/** El instalador etiquetado, en streaming. */
export function taggedInstallerStream(
  path: string,
  plan: Pick<TaggedInstallerPlan, 'patches' | 'trailer'>,
): Readable {
  return Readable.from(taggedChunks(path, plan));
}
