/**
 * Registro de un documento para la coincidencia text-v1.
 *
 * La huella la produce un ejecutable llamado `rabbitdlp-protect` (el comando de los equipos),
 * no la biblioteca Python de Ferrispector. El doble de este archivo solo imita la salida JSON
 * de `fingerprint --in`.
 */

import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import Fastify from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { agent, console, failure, harness, TENANT } from './dlp-harness.js';
import {
  interpretProtectOutput,
  installTextFingerprintTransport,
  isRabbitDlpProtectCommand,
  TEXT_FINGERPRINT_MAX_BYTES,
  type TextFingerprintTransport,
} from '../src/soc/dlp-text-fingerprint.js';

const POLICY = {
  policyVersion: '1.1.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
  fingerprintsSha256: [] as string[],
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] as unknown[] },
};
const FINGERPRINT = `text-v1:${'ab'.repeat(32)}`;
const CANARY = 'CANARY-SECRET-TEXT-not-a-document';

const STUB = `#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const args = process.argv.slice(2);
const input = args[1] === '--in' ? args[2] : '';
let bytes = Buffer.alloc(0);
if (input) bytes = fs.readFileSync(input);
fs.writeFileSync(path.join(__dirname, 'last-call.json'), JSON.stringify({
  args,
  bytes: bytes.length,
  head: bytes.subarray(0, 80).toString('utf8'),
  input,
}));
if (args.length !== 3 || args[0] !== 'fingerprint' || args[1] !== '--in') {
  process.stdout.write(JSON.stringify({ status: 'failed', code: 'USAGE' }) + '\\n');
  process.exit(1);
}
const head = bytes.toString('utf8');
if (head.startsWith('CODE:')) {
  process.stdout.write(JSON.stringify({ status: 'failed', code: head.slice(5).trim() }) + '\\n');
  process.exit(1);
}
process.stdout.write(JSON.stringify({ status: 'fingerprinted', fingerprint: '${FINGERPRINT}' }) + '\\n');
`;

let directory = '';
let command = '';

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'b89-protect-stub-'));
  command = join(directory, 'rabbitdlp-protect');
  await writeFile(command, STUB, { mode: 0o755 });
  await chmod(command, 0o755);
});

afterAll(async () => {
  if (directory) await rm(directory, { recursive: true, force: true });
});

async function lastCall(): Promise<{ args: string[]; bytes: number; head: string; input: string }> {
  return JSON.parse(await readFile(join(directory, 'last-call.json'), 'utf8')) as {
    args: string[];
    bytes: number;
    head: string;
    input: string;
  };
}

describe('rabbitdlp-protect fingerprint', () => {
  it('solo acepta el comando de los equipos, no un intérprete ni la biblioteca Python', () => {
    expect(isRabbitDlpProtectCommand('/opt/b89/rabbitdlp-protect')).toBe(true);
    expect(isRabbitDlpProtectCommand('rabbitdlp-protect.exe')).toBe(true);
    expect(isRabbitDlpProtectCommand('python3')).toBe(false);
    expect(isRabbitDlpProtectCommand('fingerprint.py')).toBe(false);
    expect(isRabbitDlpProtectCommand('/opt/b89/document_fingerprint/fingerprint.py')).toBe(false);
  });

  it('normaliza la huella y no trata USAGE como un código de documento', () => {
    expect(
      interpretProtectOutput(
        `{"status":"fingerprinted","fingerprint":"TEXT-V1:${'AB'.repeat(32)}"}\n`,
        0,
        false,
      ),
    ).toEqual({
      status: 'fingerprinted',
      fingerprint: FINGERPRINT,
    });
    expect(interpretProtectOutput('{"status":"failed","code":"USAGE"}\n', 1, false)).toEqual({
      status: 'failed',
      code: 'extractor_failed',
    });
    expect(interpretProtectOutput('no es json', 1, false)).toEqual({
      status: 'failed',
      code: 'extractor_failed',
    });
    expect(interpretProtectOutput('', null, true)).toEqual({ status: 'failed', code: 'timed_out' });
  });

  it('el módulo no importa la biblioteca Python', async () => {
    const source = await readFile(
      new URL('../src/soc/dlp-text-fingerprint.ts', import.meta.url),
      'utf8',
    );
    expect(source).not.toContain('document_fingerprint');
    expect(source).not.toContain('fingerprint.py');
    expect(source).toContain("['fingerprint', '--in', file]");
  });

  it('ejecuta fingerprint --in, no devuelve el archivo y borra el temporal', async () => {
    const h = harness({ textFingerprintCommand: command });
    const body = Buffer.from(`${CANARY}\n`, 'utf8');
    const result = await h.controller.registerTextFingerprint(console(), body);
    expect(result).toMatchObject({ status: 'fingerprinted', fingerprint: FINGERPRINT });
    expect(JSON.stringify(result)).not.toContain(CANARY);

    const call = await lastCall();
    expect(call.args).toEqual(['fingerprint', '--in', call.input]);
    expect(call.head).toContain(CANARY);
    expect(call.bytes).toBe(body.byteLength);
    await expect(access(call.input)).rejects.toThrow();

    const events = await h.audit.range(TENANT, 0n, 20);
    const event = events.find((item) => item.action === 'dlp.policy.text_fingerprint_computed');
    expect(event?.metadata).toMatchObject({
      status: 'fingerprinted',
      code: null,
      bytes: body.byteLength,
    });
    const metadata = JSON.stringify(event?.metadata);
    expect(metadata).not.toContain(CANARY);
    expect(metadata).not.toContain('text-v1:');
  });

  it('traduce el código del comando y no guarda el documento', async () => {
    const h = harness({ textFingerprintCommand: command });
    const result = await h.controller.registerTextFingerprint(
      console(),
      Buffer.from('CODE:no_text', 'utf8'),
    );
    expect(result).toMatchObject({ status: 'failed', code: 'no_text' });
    expect(result).not.toHaveProperty('fingerprint');
    const events = await h.audit.range(TENANT, 0n, 20);
    const event = events.find((item) => item.action === 'dlp.policy.text_fingerprint_computed');
    expect(event?.metadata).toMatchObject({ status: 'failed', code: 'no_text' });
  });

  it('no ejecuta python3 ni otro nombre, aunque exista en el sistema', async () => {
    await rm(join(directory, 'last-call.json'), { force: true });
    const h = harness({ textFingerprintCommand: 'python3' });
    const result = await h.controller.registerTextFingerprint(
      console(),
      Buffer.from(CANARY, 'utf8'),
    );
    expect(result).toMatchObject({ status: 'failed', code: 'extractor_unavailable' });
    await expect(access(join(directory, 'last-call.json'))).rejects.toThrow();
  });

  it('un lector no dispara el comando', async () => {
    await rm(join(directory, 'last-call.json'), { force: true });
    const h = harness({ capabilities: ['dlp.read'], textFingerprintCommand: command });
    expect(
      await failure(() => h.controller.registerTextFingerprint(console(), Buffer.from('x'))),
    ).toBe(404);
    await expect(access(join(directory, 'last-call.json'))).rejects.toThrow();
  });

  it('sin sesión reciente no dispara el comando', async () => {
    await rm(join(directory, 'last-call.json'), { force: true });
    const h = harness({
      roles: ['b89.soc.lead'],
      sessionAgeMs: 31 * 60_000,
      textFingerprintCommand: command,
    });
    expect(
      await failure(() => h.controller.registerTextFingerprint(console(), Buffer.from('x'))),
    ).toBe(403);
    await expect(access(join(directory, 'last-call.json'))).rejects.toThrow();
  });

  it('rechaza un cuerpo que no es el archivo', async () => {
    const h = harness({ textFingerprintCommand: command });
    expect(
      await failure(() => h.controller.registerTextFingerprint(console(), { file: CANARY })),
    ).toBe(422);
  });
});

describe('catálogo fingerprintsTextV1 en la política de los equipos', () => {
  it('publica la huella, conserva la omisión de un cliente anterior y vacía con []', async () => {
    const h = harness();
    await h.controller.putPolicy(console(), { expectedRevision: 0, ...POLICY });
    const issued = await h.controller.createEnrollmentToken(console(), {});
    const enrolled = await h.controller.enrollAgent(agent(issued.token), {
      hostname: 'PC-TEXT-1',
      agentId: 'pc-text-1',
    });
    const before = await h.controller.getAgentPolicy(agent(enrolled.endpointCredential));
    expect(Object.hasOwn(before, 'fingerprintsTextV1')).toBe(false);

    const names = { [FINGERPRINT]: 'Contrato.pdf' };
    const added = await h.controller.putPolicy(console(), {
      expectedRevision: 1,
      ...POLICY,
      policyVersion: '1.2.0',
      fingerprintsTextV1: [FINGERPRINT.toUpperCase()],
      fingerprintTextNames: { ...names, 'text-v1:no': 'fuera' },
    });
    expect(added.fingerprintsTextV1).toEqual([FINGERPRINT]);
    expect(added.fingerprintTextNames).toEqual(names);
    const received = await h.controller.getAgentPolicy(agent(enrolled.endpointCredential));
    expect(received.fingerprintsTextV1).toEqual([FINGERPRINT]);
    expect(received.fingerprintTextNames).toEqual(names);

    const kept = await h.controller.putPolicy(console(), {
      expectedRevision: 2,
      ...POLICY,
      policyVersion: '1.3.0',
    });
    expect(kept.fingerprintsTextV1).toEqual([FINGERPRINT]);
    expect(kept.fingerprintTextNames).toEqual(names);
    const preview = await h.controller.previewPolicy(console(), {
      expectedRevision: 3,
      ...POLICY,
      policyVersion: '1.3.0',
    });
    expect(preview.operations).not.toContain('text-fingerprints-removed');

    const cleared = await h.controller.putPolicy(console(), {
      expectedRevision: 3,
      ...POLICY,
      policyVersion: '1.4.0',
      fingerprintsTextV1: [],
    });
    expect(cleared.fingerprintsTextV1).toEqual([]);
    expect(cleared).not.toHaveProperty('fingerprintTextNames');
    const after = await h.controller.getAgentPolicy(agent(enrolled.endpointCredential));
    expect(after.fingerprintsTextV1).toEqual([]);
    const removal = await h.controller.previewPolicy(console(), {
      expectedRevision: 4,
      ...POLICY,
      policyVersion: '1.3.0',
      fingerprintsTextV1: [FINGERPRINT],
    });
    expect(removal.operations).toContain('text-fingerprints-added');
    expect(removal.requiresImpactReview).toBe(false);
  });

  it('un grupo publicado llega al equipo y una omisión no borra el catálogo', async () => {
    const h = harness();
    await h.controller.putPolicy(console(), { expectedRevision: 0, ...POLICY });
    const created = await h.controller.createGroup(console(), {
      name: 'Legal',
      policy: {
        ...POLICY,
        fingerprintsTextV1: [FINGERPRINT],
        fingerprintTextNames: { [FINGERPRINT]: 'Anexo.docx' },
      },
    });
    const issued = await h.controller.createEnrollmentToken(console(), { groupId: created.id });
    const enrolled = await h.controller.enrollAgent(agent(issued.token), {
      hostname: 'PC-LEGAL-1',
      agentId: 'pc-legal-1',
    });
    expect(
      (await h.controller.getAgentPolicy(agent(enrolled.endpointCredential))).fingerprintsTextV1,
    ).toEqual([FINGERPRINT]);

    const current = await h.controller.getGroupPolicy(console(), created.id);
    const published = await h.controller.publishGroupPolicy(console(), created.id, {
      ...POLICY,
      policyVersion: '1.2.0',
      expectedRevision: current.revision,
      draftRevision: current.draftRevision,
      scope: current.scope,
    });
    expect(published.fingerprintsTextV1).toEqual([FINGERPRINT]);
    expect(published.fingerprintTextNames).toEqual({ [FINGERPRINT]: 'Anexo.docx' });
    expect(
      (await h.controller.getAgentPolicy(agent(enrolled.endpointCredential))).fingerprintsTextV1,
    ).toEqual([FINGERPRINT]);
    expect(JSON.stringify(published)).not.toContain('a'.repeat(64));
  });

  it('rechaza una huella que no es text-v1 y no cuenta como cuarentena', async () => {
    const h = harness();
    await h.controller.putPolicy(console(), { expectedRevision: 0, ...POLICY });
    expect(
      await failure(() =>
        h.controller.putPolicy(console(), {
          expectedRevision: 1,
          ...POLICY,
          fingerprintsTextV1: ['ab'.repeat(32)],
        }),
      ),
    ).toBe(422);
    expect(
      await failure(() =>
        h.controller.putPolicy(console(), {
          expectedRevision: 1,
          ...POLICY,
          fingerprintsTextV1: [FINGERPRINT, FINGERPRINT],
        }),
      ),
    ).toBe(422);
    const quarantine = await h.controller.putPolicy(console(), {
      expectedRevision: 1,
      ...POLICY,
      fingerprintsTextV1: [FINGERPRINT],
      quarantineExactFingerprints: false,
    });
    expect(quarantine.quarantineExactFingerprints).toBe(false);
  });
});

describe('cuerpo octet-stream', () => {
  it('acepta más de 1 MiB solo en el registro y lo rechaza en el resto', async () => {
    const app = Fastify({ bodyLimit: 1024 * 1024 });
    installTextFingerprintTransport(app as unknown as TextFingerprintTransport);
    app.post('/api/dlp/policy/text-fingerprint', async (request) => ({
      bytes: Buffer.isBuffer(request.body) ? request.body.byteLength : -1,
    }));
    app.post('/api/dlp/policy', async () => ({ ok: true }));
    await app.ready();
    const large = Buffer.alloc(2 * 1024 * 1024, 1);
    const allowed = await app.inject({
      method: 'POST',
      url: '/api/dlp/policy/text-fingerprint',
      headers: { 'content-type': 'application/octet-stream' },
      payload: large,
    });
    expect(allowed.statusCode).toBe(200);
    expect(allowed.json()).toEqual({ bytes: large.byteLength });
    const rejected = await app.inject({
      method: 'POST',
      url: '/api/dlp/policy',
      headers: { 'content-type': 'application/octet-stream' },
      payload: Buffer.from('no'),
    });
    expect(rejected.statusCode).toBe(415);
    const json = await app.inject({
      method: 'POST',
      url: '/api/dlp/policy',
      headers: { 'content-type': 'application/json' },
      payload: { ok: true },
    });
    expect(json.statusCode).toBe(200);
    expect(TEXT_FINGERPRINT_MAX_BYTES).toBe(8 * 1024 * 1024 + 1);
    await app.close();
  });
});
