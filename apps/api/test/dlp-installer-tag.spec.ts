import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  PROVISION_TAG_MARKER,
  planTaggedInstaller,
  provisioningTag,
  taggedInstallerStream,
} from '../src/soc/dlp-installer-tag.js';

const NAME = `RabbitDLP-Setup_dev.security.b89.io_${'ab'.repeat(32)}.exe`;
const SECURITY = 0x80 + 24 + 112 + 32; // PE32+: directorio de seguridad

/** PE32+ mínimo; con `certificate` lleva una tabla de certificados al final (alineada a 8). */
function fakePe(certificate?: Buffer): Buffer {
  const body = Buffer.alloc(0x400, 0x90);
  body.write('MZ', 0, 'ascii');
  body.writeUInt32LE(0x80, 0x3c);
  body.write('PE\0\0', 0x80, 'binary');
  body.writeUInt16LE(0x20b, 0x80 + 24);
  body.fill(0, SECURITY, SECURITY + 8);
  if (!certificate) return body;
  const padded = Buffer.alloc(Math.ceil(certificate.length / 8) * 8);
  certificate.copy(padded);
  body.writeUInt32LE(body.length, SECURITY);
  body.writeUInt32LE(padded.length, SECURITY + 4);
  return Buffer.concat([body, padded]);
}

async function collect(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

describe('autorización grabada en el instalador de Windows', () => {
  let directory = '';
  afterEach(async () => {
    if (directory) await rm(directory, { recursive: true, force: true });
    directory = '';
  });

  async function file(bytes: Buffer): Promise<string> {
    directory = await mkdtemp(join(tmpdir(), 'rabbitdlp-tag-'));
    const path = join(directory, 'RabbitDLP-Setup-windows.exe');
    await writeFile(path, bytes);
    return path;
  }

  it('añade la marca al final de un instalador sin firma', async () => {
    const original = fakePe();
    const path = await file(original);
    const plan = await planTaggedInstaller(path, NAME);
    expect(plan).not.toBeNull();
    const tagged = await collect(taggedInstallerStream(path, plan!));
    expect(plan!.signed).toBe(false);
    expect(tagged.subarray(0, original.length).equals(original)).toBe(true);
    expect(tagged.length).toBe(plan!.size);
    expect(tagged.length % 8).toBe(0);
    expect(createHash('sha256').update(tagged).digest('hex')).toBe(plan!.sha256);
    const tail = tagged.subarray(-1024).toString('latin1');
    expect(tail).toContain(`${PROVISION_TAG_MARKER}${NAME}\0`);
  });

  it('con firma, guarda la marca dentro de la tabla de certificados', async () => {
    const certificate = Buffer.alloc(0x15, 0x30);
    certificate.writeUInt32LE(0x15, 0); // dwLength (sin el relleno de alineación)
    certificate.writeUInt16LE(0x0200, 4);
    certificate.writeUInt16LE(0x0002, 6);
    const original = fakePe(certificate);
    const path = await file(original);
    const plan = await planTaggedInstaller(path, NAME);
    const tagged = await collect(taggedInstallerStream(path, plan!));
    const trailer = provisioningTag(NAME);
    expect(plan!.signed).toBe(true);
    expect(tagged.readUInt32LE(SECURITY)).toBe(0x400);
    expect(tagged.readUInt32LE(SECURITY + 4)).toBe(0x18 + trailer.length);
    expect(tagged.readUInt32LE(0x400)).toBe(0x18 + trailer.length);
    // El resto del certificado y del archivo no cambia.
    expect(tagged.subarray(0x404, original.length).equals(original.subarray(0x404))).toBe(true);
    expect(tagged.subarray(original.length).equals(trailer)).toBe(true);
    expect(createHash('sha256').update(tagged).digest('hex')).toBe(plan!.sha256);
  });

  it('no toca un archivo que no es PE ni una tabla que no está al final', async () => {
    expect(await planTaggedInstaller(await file(Buffer.from('not a pe file at all, just text')), NAME)).toBeNull();
    await rm(directory, { recursive: true, force: true });
    const odd = fakePe(Buffer.alloc(16, 1));
    odd.writeUInt32LE(0x10, SECURITY); // la tabla no está al final
    expect(await planTaggedInstaller(await file(odd), NAME)).toBeNull();
  });

  it('el autoextraíble de Linux recibe la marca al final sin cambiar nada más', async () => {
    const original = Buffer.from('#!/bin/sh\nOFFSET=10\nSIZE=4\n...payload...');
    const path = await file(original);
    const runName = NAME.replace(/\.exe$/u, '.run');
    const plan = await planTaggedInstaller(path, runName, 'run');
    const tagged = await collect(taggedInstallerStream(path, plan!));
    expect(tagged.subarray(0, original.length).equals(original)).toBe(true);
    expect(tagged.subarray(-1024).toString('latin1')).toContain(`${PROVISION_TAG_MARKER}${runName}\0`);
    expect(createHash('sha256').update(tagged).digest('hex')).toBe(plan!.sha256);
  });

  it('rechaza nombres que no son de un instalador aprovisionado', () => {
    expect(() => provisioningTag('a b')).toThrow();
    expect(provisioningTag(NAME).length % 8).toBe(0);
  });
});
