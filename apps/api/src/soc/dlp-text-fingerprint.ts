/**
 * Huella text-v1 de un documento registrado en la consola.
 *
 * La calcula el mismo comando que los equipos (`rabbitdlp-protect fingerprint --in`),
 * no la biblioteca Python de Ferrispector: Word y LibreOffice aún no coinciden al extraer
 * texto de algunos PDF, y registrar con otro extractor haría que el catálogo no coincida
 * con lo que detecta el agente. El archivo solo vive en un temporal de este proceso.
 */

import { execFile } from 'node:child_process';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';

/** Inyectable en pruebas. En producción manda `RABBITDLP_PROTECT` o el nombre en `PATH`. */
export const DLP_TEXT_FINGERPRINT_COMMAND = Symbol('DLP_TEXT_FINGERPRINT_COMMAND');

export const TEXT_FINGERPRINT_ROUTE = '/api/dlp/policy/text-fingerprint';
/** Un byte de más para que el comando pueda responder `limit_exceeded` en el tope de 8 MiB. */
export const TEXT_FINGERPRINT_MAX_BYTES = 8 * 1024 * 1024 + 1;
export const TEXT_FINGERPRINT_LIMIT = 10_000;
export const TEXT_FINGERPRINT_PATTERN = /^text-v1:[0-9a-f]{64}$/u;

const COMMAND_TIMEOUT_MS = 12_000;
const MAX_OUTPUT_BYTES = 64 * 1024;
const FAILURE_CODES = new Set([
  'no_text',
  'unsupported_format',
  'encrypted_document',
  'limit_exceeded',
  'invalid_document',
  'unreadable_document',
  'timed_out',
  'extractor_failed',
  'extractor_unavailable',
]);

const INSTALLED = new WeakSet<object>();

/**
 * El servidor HTTP que acepta el archivo. No importa Fastify aquí: el armado del servidor
 * vive en `composition-root`.
 */
export interface TextFingerprintTransport {
  hasContentTypeParser(contentType: string): boolean;
  removeContentTypeParser(contentType: string): void;
  addContentTypeParser(
    contentType: string,
    options: { readonly parseAs: 'buffer'; readonly bodyLimit: number },
    parser: (request: unknown, body: unknown, done: (error: null, body: unknown) => void) => void,
  ): void;
  addHook(
    name: 'onRequest',
    hook: (
      request: { method: string; url: string; headers: Record<string, unknown> },
      reply: {
        code(status: number): {
          type(value: string): { send(body: unknown): unknown };
        };
      },
    ) => Promise<void>,
  ): void;
}

/** PATH y SYSTEMROOT que el proceso ya resolvió. Este módulo no lee el entorno. */
export interface ProtectProcessEnv {
  readonly PATH?: string;
  readonly SYSTEMROOT?: string;
}

export type TextFingerprintResult =
  | { readonly status: 'fingerprinted'; readonly fingerprint: string }
  | { readonly status: 'failed'; readonly code: string };

export interface TextFingerprintCatalog {
  readonly fingerprintsTextV1: readonly string[];
  readonly fingerprintTextNames?: Readonly<Record<string, string>>;
}

export function isRabbitDlpProtectCommand(command: string): boolean {
  const name = basename(command).toLowerCase();
  return name === 'rabbitdlp-protect' || name === 'rabbitdlp-protect.exe';
}

export function isTextFingerprintUpload(method: string, url: string): boolean {
  const path = url.split('?')[0] ?? url;
  return method.toUpperCase() === 'POST' && path === TEXT_FINGERPRINT_ROUTE;
}

/**
 * `application/octet-stream` solo en el registro, con tope propio. El resto de la API sigue
 * en 1 MiB: un PDF de 8 MiB no cabe en JSON y no debe subir el límite global.
 */
export function installTextFingerprintTransport(app: TextFingerprintTransport): void {
  if (INSTALLED.has(app)) return;
  INSTALLED.add(app);
  if (app.hasContentTypeParser('application/octet-stream')) {
    app.removeContentTypeParser('application/octet-stream');
  }
  app.addContentTypeParser(
    'application/octet-stream',
    { parseAs: 'buffer', bodyLimit: TEXT_FINGERPRINT_MAX_BYTES },
    (_request, body, done) => {
      done(null, body);
    },
  );
  app.addHook('onRequest', async (request, reply) => {
    const header = request.headers['content-type'];
    const media = typeof header === 'string' ? header.split(';')[0]?.trim().toLowerCase() : '';
    if (
      media === 'application/octet-stream' &&
      !isTextFingerprintUpload(request.method, request.url)
    ) {
      await reply.code(415).type('application/json; charset=utf-8').send({
        code: 'VALIDATION_FAILED',
        message: 'application/octet-stream solo se acepta al registrar una huella por contenido.',
      });
    }
  });
}

/** Última línea JSON del comando. `USAGE` no sale de este proceso: es un fallo del extractor. */
export function interpretProtectOutput(
  stdout: string,
  exitCode: number | null,
  killed: boolean,
): TextFingerprintResult {
  if (killed) return { status: 'failed', code: 'timed_out' };
  const line = stdout
    .split(/\r?\n/u)
    .map((item) => item.trim())
    .filter(Boolean)
    .at(-1);
  let parsed: unknown;
  try {
    parsed = JSON.parse(line ?? '');
  } catch {
    return { status: 'failed', code: 'extractor_failed' };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { status: 'failed', code: 'extractor_failed' };
  }
  const record = parsed as Record<string, unknown>;
  if (
    exitCode === 0 &&
    record['status'] === 'fingerprinted' &&
    typeof record['fingerprint'] === 'string'
  ) {
    const fingerprint = record['fingerprint'].trim().toLowerCase();
    return TEXT_FINGERPRINT_PATTERN.test(fingerprint)
      ? { status: 'fingerprinted', fingerprint }
      : { status: 'failed', code: 'extractor_failed' };
  }
  const code = typeof record['code'] === 'string' ? record['code'] : '';
  if (code === 'USAGE' || !FAILURE_CODES.has(code))
    return { status: 'failed', code: 'extractor_failed' };
  return { status: 'failed', code };
}

function protectEnvironment(base: ProtectProcessEnv): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { PATH: base.PATH ?? '' };
  if (base.SYSTEMROOT) env['SYSTEMROOT'] = base.SYSTEMROOT;
  return env;
}

/**
 * Escribe el documento, ejecuta el comando y borra el temporal. No usa el shell.
 * Un binario cuyo nombre no es `rabbitdlp-protect` no se ejecuta.
 */
export async function fingerprintWithProtect(
  bytes: Buffer,
  command: string,
  baseEnv: ProtectProcessEnv = {},
): Promise<TextFingerprintResult> {
  if (bytes.byteLength > TEXT_FINGERPRINT_MAX_BYTES) {
    return { status: 'failed', code: 'limit_exceeded' };
  }
  if (!isRabbitDlpProtectCommand(command)) {
    return { status: 'failed', code: 'extractor_unavailable' };
  }
  const directory = await mkdtemp(join(tmpdir(), 'b89-text-fp-'));
  const file = join(directory, 'document');
  try {
    await writeFile(file, bytes, { mode: 0o600 });
    await chmod(file, 0o600);
    const outcome = await new Promise<{
      stdout: string;
      code: number | null;
      killed: boolean;
      spawnError: boolean;
    }>((resolve) => {
      execFile(
        command,
        ['fingerprint', '--in', file],
        {
          encoding: 'utf8',
          timeout: COMMAND_TIMEOUT_MS,
          killSignal: 'SIGKILL',
          maxBuffer: MAX_OUTPUT_BYTES,
          windowsHide: true,
          shell: false,
          env: protectEnvironment(baseEnv),
        },
        (error, stdout) => {
          const failed = error as (NodeJS.ErrnoException & { killed?: boolean }) | null;
          const spawnError =
            failed?.code === 'ENOENT' || failed?.code === 'EACCES' || failed?.code === 'EPERM';
          resolve({
            stdout: typeof stdout === 'string' ? stdout : '',
            code: failed?.killed
              ? null
              : typeof failed?.code === 'number'
                ? failed.code
                : error
                  ? null
                  : 0,
            killed: Boolean(failed?.killed),
            spawnError,
          });
        },
      );
    });
    if (outcome.spawnError) return { status: 'failed', code: 'extractor_unavailable' };
    return interpretProtectOutput(outcome.stdout, outcome.code, outcome.killed);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function visibleName(value: string): string {
  let clean = '';
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code > 0x1f && code !== 0x7f) clean += char;
  }
  return clean.trim().slice(0, 255);
}

/**
 * Catálogo `fingerprintsTextV1` de un documento de política. Ausente: no se toca el catálogo
 * guardado (un cliente anterior no lo envía). Presente, aunque vacío: el agente lo reemplaza.
 */
export function textCatalogOf(
  fingerprints: unknown,
  names: unknown,
  invalid: (field: string) => never,
): TextFingerprintCatalog | undefined {
  if (fingerprints === undefined) return undefined;
  if (!Array.isArray(fingerprints) || fingerprints.length > TEXT_FINGERPRINT_LIMIT) {
    return invalid('fingerprintsTextV1');
  }
  const seen = new Set<string>();
  for (const item of fingerprints) {
    if (typeof item !== 'string') return invalid('fingerprintsTextV1');
    const fingerprint = item.trim().toLowerCase();
    if (!TEXT_FINGERPRINT_PATTERN.test(fingerprint) || seen.has(fingerprint)) {
      return invalid('fingerprintsTextV1');
    }
    seen.add(fingerprint);
  }
  const allowed = [...seen].sort();
  const fingerprintTextNames: Record<string, string> = {};
  if (names !== undefined && names !== null) {
    if (typeof names !== 'object' || Array.isArray(names)) return invalid('fingerprintTextNames');
    for (const [key, name] of Object.entries(names)) {
      if (typeof name !== 'string') return invalid('fingerprintTextNames');
      const fingerprint = key.trim().toLowerCase();
      const clean = visibleName(name);
      if (allowed.includes(fingerprint) && clean) fingerprintTextNames[fingerprint] = clean;
    }
  }
  return {
    fingerprintsTextV1: allowed,
    ...(Object.keys(fingerprintTextNames).length > 0 ? { fingerprintTextNames } : {}),
  };
}
