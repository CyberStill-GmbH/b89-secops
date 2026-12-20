#!/usr/bin/env node
/**
 * Converts the two SOC agent passwords read from Secrets Manager into the runtime account
 * hashes. Passwords are accepted only on stdin and never appear in stdout or argv.
 */

import { spawnSync } from 'node:child_process';
import { stdin, stdout, stderr, argv, exit } from 'node:process';
import { fileURLToPath } from 'node:url';

const EXPECTED_USERS = ['grok@b89.io', 'duet@b89.io'];
const HASHER = fileURLToPath(new URL('./hash-demo-admin-password.mjs', import.meta.url));

function fail(message) {
  stderr.write(`${message}\n`);
  exit(1);
}

async function readInput() {
  const chunks = [];
  for await (const chunk of stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

function validateAccountSecret(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  if (Object.keys(value).sort().join(',') !== 'accounts') return false;
  if (!Array.isArray(value.accounts) || value.accounts.length !== EXPECTED_USERS.length) return false;
  const seen = new Set();
  for (const account of value.accounts) {
    if (typeof account !== 'object' || account === null || Array.isArray(account)) return false;
    if (Object.keys(account).sort().join(',') !== 'password,username') return false;
    if (!EXPECTED_USERS.includes(account.username) || seen.has(account.username)) return false;
    if (
      typeof account.password !== 'string' ||
      account.password.length < 14 ||
      account.password.trim() !== account.password ||
      /[\r\n]/u.test(account.password) ||
      Buffer.byteLength(account.password, 'utf8') > 256
    ) return false;
    seen.add(account.username);
  }
  return EXPECTED_USERS.every((username) => seen.has(username));
}

function hashPassword(password) {
  const result = spawnSync(process.execPath, [HASHER], {
    input: password,
    encoding: 'utf8',
    maxBuffer: 4_096,
    windowsHide: true,
  });
  if (result.error || result.status !== 0 || !result.stdout.trim().startsWith('$scrypt$')) {
    throw new Error('PASSWORD_POLICY_OR_HASH_FAILED');
  }
  return result.stdout.trim();
}

async function main() {
  if (argv.length !== 2) fail('No se aceptan argumentos para las contraseñas.');
  let secret;
  try {
    secret = JSON.parse(await readInput());
  } catch {
    fail('El secreto debe ser JSON válido.');
  }
  if (!validateAccountSecret(secret)) {
    fail('El secreto debe incluir solo grok@b89.io y duet@b89.io.');
  }

  const accounts = secret.accounts.map((account) => ({
    username: account.username,
    passwordHash: hashPassword(account.password),
  }));
  stdout.write(`${JSON.stringify(accounts)}\n`);
}

main().catch((error) => {
  fail(error instanceof Error ? error.message : 'Error inesperado.');
});
