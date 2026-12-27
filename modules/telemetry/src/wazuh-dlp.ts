import { createHash } from 'node:crypto';

import type { JsonValue } from '@b89/contracts';

/**
 * Hallazgos RabbitDLP (integración `b89_ferrispector`, reglas 101110–101136) → extensión
 * `b89.dlp` v1. Solo lleva lo que la deduplicación por secreto necesita
 * (`@b89/detection` · dlp-dedupe.ts), nunca contenido ni ruta en claro:
 *
 * - `endpoint`: id del agente Wazuh (estable) o, si falta, el nombre que envía RabbitDLP.
 * - `detector`: detector YARA (`B89_CRED_GITHUB_TOKEN`…).
 * - `secretFingerprints`: huellas HMAC del valor encontrado (agentes ≥ 1.5.1), hex validado.
 *   La clave HMAC es propia de cada instalación: la huella no sirve fuera del equipo.
 * - `fileKey`: SHA-256 de la ruta en minúsculas (o el SHA-256 del archivo si no hay ruta). Es
 *   el respaldo de agentes anteriores, que no envían huella.
 * - `fileSha256`, `channel`: zona o canal de salida (`usb`, `cloud`, `clipboard`…).
 * - `envFile`: el archivo es de variables de entorno (`isDlpEnvFileName`). Solo el booleano: el
 *   nombre no viaja. Sus secretos en reposo se inventarían pero no alertan (docs/10 · N22).
 */
export const DLP_EXTENSION_NAMESPACE = 'b89.dlp' as const;

const FINGERPRINT = /^[0-9a-f]{16,64}$/u;
const SHA256 = /^[0-9a-f]{64}$/u;
const SAFE_TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/u;
const MAX_FINGERPRINTS = 16;

type RawObject = Readonly<Record<string, unknown>>;

function readObject(value: unknown): RawObject | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  return value as RawObject;
}

function token(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isSafeInteger(value)) return String(value);
  if (typeof value !== 'string') return undefined;
  const clean = value.trim();
  return SAFE_TOKEN.test(clean) ? clean : undefined;
}

/** `secret_fingerprint` + `secret_fingerprints` (texto separado por comas o arreglo). */
export function dlpSecretFingerprints(data: RawObject): readonly string[] {
  const listed = data['secret_fingerprints'];
  const items = [
    data['secret_fingerprint'],
    ...(Array.isArray(listed) ? listed : typeof listed === 'string' ? listed.split(',') : []),
  ];
  const out: string[] = [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    const value = item.trim().toLowerCase();
    if (FINGERPRINT.test(value) && !out.includes(value)) out.push(value);
    if (out.length >= MAX_FINGERPRINTS) break;
  }
  return out;
}

/**
 * Archivo de variables de entorno (docs/10 · N22): `.env`, `.env.<lo que sea>` (`.env.local`,
 * `.env.production`, `.env.example`…) y `<nombre>.env` (`prod.env`), sin distinguir mayúsculas.
 * No cuentan `.envrc`, `env.txt` ni `environment.ts`.
 */
export function isDlpEnvFileName(name: string): boolean {
  const base = (name.split(/[\\/]/u).pop() ?? '').trim().toLowerCase();
  return base === '.env' || base.startsWith('.env.') || (base.endsWith('.env') && base.length > 4);
}

/**
 * Código fuente (docs/10 · N22, ajuste 2026-12-21): los detectores de credenciales saltan con
 * literales de ejemplo, pruebas y dependencias. Un hallazgo en reposo en un archivo de código, o
 * dentro de carpetas de dependencias/compilados, queda solo en el inventario (no alerta) cuando el equipo es
 * de un grupo DLP de desarrollo (runtime). La
 * configuración (.yml, .json, .xml, .properties, .ini…) sí alerta. La salida del equipo siempre alerta.
 */
const DLP_CODE_EXTENSIONS = new Set([
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'vue', 'svelte', 'go', 'py', 'pyi', 'ipynb',
  'java', 'kt', 'kts', 'scala', 'groovy', 'gradle', 'rb', 'php', 'cs', 'vb', 'fs', 'c', 'h', 'cc',
  'cpp', 'cxx', 'hpp', 'rs', 'swift', 'm', 'mm', 'dart', 'lua', 'pl', 'pm', 'r', 'sh', 'bash', 'zsh',
  'ps1', 'psm1', 'bat', 'cmd', 'sql', 'tf', 'hcl', 'map', 'html', 'htm', 'css', 'scss', 'less',
]);
const DLP_CODE_DIRECTORIES = /(^|[\\/])(node_modules|vendor|\.git|site-packages|dist-packages|__pycache__|\.venv|venv|target|bower_components|\.next|\.nuxt|\.turbo|\.cache|\.parcel-cache|\.angular|\.svelte-kit|\.gradle|\.m2|\.idea|\.vs|\.vscode|\.terraform|dist|build|out|bin|obj|coverage|\.pytest_cache|\.mypy_cache|\.tox)([\\/]|$)/iu;

export function isDlpCodeFileName(name: string | null | undefined): boolean {
  const value = (name ?? '').trim();
  if (!value) return false;
  if (DLP_CODE_DIRECTORIES.test(value)) return true;
  const base = value.split(/[\\/]/u).pop()?.toLowerCase() ?? '';
  const dot = base.lastIndexOf('.');
  return dot > 0 && DLP_CODE_EXTENSIONS.has(base.slice(dot + 1));
}


export function projectDlpFinding(source: RawObject): Record<string, JsonValue> | undefined {
  const data = readObject(source['data']);
  if (!data || data['integration'] !== 'b89_ferrispector') return undefined;
  const agent = readObject(source['agent']);
  const endpoint = token(agent?.['id']) ?? token(data['endpoint']) ?? token(agent?.['name']);
  if (!endpoint) return undefined;
  const sha = typeof data['file_sha256'] === 'string' ? data['file_sha256'].trim().toLowerCase() : '';
  const path = typeof data['file_path'] === 'string' ? data['file_path'].trim() : '';
  const fileSha256 = SHA256.test(sha) ? sha : undefined;
  const fileKey = path
    ? createHash('sha256').update(path.toLowerCase(), 'utf8').digest('hex')
    : fileSha256;
  const detector = token(data['yara_rule_id']);
  const channel = token(data['egress_zone']) ?? token(data['protect_channel']);
  const name = typeof data['file_name'] === 'string' && data['file_name'].trim() ? data['file_name'] : path;
  const envFile = name ? isDlpEnvFileName(name) : false;
  // Código fuente: el runtime lo inventaría sin alertar solo si el equipo es de un grupo de desarrollo.
  const codeFile = !envFile && (isDlpCodeFileName(path) || isDlpCodeFileName(name));
  return {
    version: 1,
    endpoint,
    ...(detector ? { detector } : {}),
    secretFingerprints: [...dlpSecretFingerprints(data)],
    ...(fileKey ? { fileKey } : {}),
    ...(fileSha256 ? { fileSha256 } : {}),
    ...(channel ? { channel: channel.toLowerCase() } : {}),
    ...(envFile ? { envFile: true } : {}),
    ...(codeFile ? { codeFile: true } : {}),
    ...(codeFile && token(agent?.['name']) ? { host: token(agent?.['name']) as string } : {}),
    ...(codeFile && token(data['endpoint']) ? { dlpEndpoint: token(data['endpoint']) as string } : {}),
  };
}
