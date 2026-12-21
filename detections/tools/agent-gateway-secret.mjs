#!/usr/bin/env node
/**
 * Genera los secretos de máquina de la pasarela MCP de agentes (N17, docs/soc-learning/36).
 *
 *   node detections/tools/agent-gateway-secret.mjs --secrets-out ./agent-secrets.json [--agents grok,duet,dot,audit]
 *
 * - Un secreto aleatorio de 256 bits por agente (base64url), escrito SOLO en --secrets-out con
 *   permisos 0600. Ese archivo se carga en AWS Secrets Manager y se borra; nunca se versiona.
 * - Por la salida estándar imprime la línea B89_AGENT_GATEWAY_CLIENTS con los hashes scrypt
 *   (`$scrypt$ln=16,r=8,p=1$sal$clave`, el mismo formato que verifica el API). Los hashes no son
 *   secretos, pero contienen `$`: en api.env van entre comillas simples (Compose interpola `$`).
 * - Rotación: generar de nuevo solo el agente afectado (`--agents dot`) y reemplazar su entrada.
 */

import { randomBytes, scrypt } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const AGENTS = {
  grok: 'grok@b89.io',
  duet: 'duet@b89.io',
  dot: 'dot@b89.io',
  // N20: agente revisor del aprendizaje (no cierra alertas).
  audit: 'audit@b89.io',
};
const LOG_N = 16;
const R = 8;
const P = 1;

function argument(name) {
  const index = process.argv.indexOf(`--${name}`);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

const secretsOut = argument('secrets-out');
if (!secretsOut) {
  console.error(
    'Uso: agent-gateway-secret.mjs --secrets-out <archivo> [--agents grok,duet,dot,audit]',
  );
  process.exit(2);
}
const names = (argument('agents') ?? 'grok,duet,dot').split(',').map((name) => name.trim());
for (const name of names) {
  if (!AGENTS[name]) {
    console.error(`Agente desconocido: ${name}`);
    process.exit(2);
  }
}

const derive = (secret, salt) =>
  new Promise((resolve, reject) => {
    scrypt(
      Buffer.from(secret, 'utf8'),
      salt,
      32,
      { N: 2 ** LOG_N, r: R, p: P, maxmem: 2 * 128 * 2 ** LOG_N * R },
      (error, key) => (error ? reject(error) : resolve(key)),
    );
  });
const b64 = (buffer) => buffer.toString('base64').replace(/=+$/u, '');

const secrets = {};
const clients = [];
for (const name of names) {
  const agent = AGENTS[name];
  const secret = randomBytes(32).toString('base64url');
  const salt = randomBytes(16);
  const key = await derive(secret, salt);
  secrets[agent] = secret;
  clients.push({ agent, secretHash: `$scrypt$ln=${LOG_N},r=${R},p=${P}$${b64(salt)}$${b64(key)}` });
}

writeFileSync(secretsOut, `${JSON.stringify(secrets, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
console.error(
  `Secretos escritos en ${secretsOut} (0600). Cárgalos en Secrets Manager y borra el archivo.`,
);
console.log(`B89_AGENT_GATEWAY_CLIENTS='${JSON.stringify({ clients })}'`);
