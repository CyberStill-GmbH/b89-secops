/**
 * Contrato PostgreSQL de los cupos de agentes (N19): upsert condicional atómico, todo o nada,
 * concurrencia entre clientes (procesos) y persistencia ante un cliente nuevo (reinicio).
 */

import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { PrismaAgentRateLimitStore } from '../src/agent-rate-limit-store.js';
import { closeDatabaseClient, createDatabaseClient } from '../src/client.js';

const exec = promisify(execFile);
const databaseUrl = process.env['DATABASE_URL'];
const databaseRoot = fileURLToPath(new URL('../', import.meta.url));
const WINDOW = new Date('2026-12-20T12:00:00.000Z');

const charge = (key: string, limit: number, windowMs = 60_000) => ({
  key,
  windowStart: WINDOW,
  windowMs,
  limit,
});

async function provisionDatabase() {
  if (!databaseUrl) throw new Error('DATABASE_URL is required for agent rate limit integration');
  const parsed = new URL(databaseUrl);
  const name = `b89_agent_rate_${process.pid}_${Date.now()}`.toLowerCase();
  const adminUrl = new URL(parsed);
  adminUrl.pathname = '/postgres';
  const admin = new Client(adminUrl.toString());
  await admin.connect();
  await admin.query(`CREATE DATABASE "${name}"`);
  parsed.pathname = `/${name}`;
  const url = parsed.toString();
  try {
    await exec(
      process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm',
      ['exec', 'prisma', 'migrate', 'deploy', '--schema', 'prisma/schema.prisma'],
      {
        cwd: databaseRoot,
        env: { ...process.env, DATABASE_URL: url },
        shell: process.platform === 'win32',
      },
    );
    return { admin, name, url };
  } catch (error) {
    await admin.query(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    await admin.end();
    throw error;
  }
}

describe.skipIf(!databaseUrl)('PrismaAgentRateLimitStore · contrato PostgreSQL', () => {
  let database: Awaited<ReturnType<typeof provisionDatabase>> | undefined;
  let clients: ReturnType<typeof createDatabaseClient>[];
  let store: PrismaAgentRateLimitStore;
  let other: PrismaAgentRateLimitStore;

  beforeAll(async () => {
    database = await provisionDatabase();
    clients = [
      createDatabaseClient({ connectionString: database.url, maxConnections: 8 }),
      createDatabaseClient({ connectionString: database.url, maxConnections: 8 }),
    ];
    store = new PrismaAgentRateLimitStore(clients[0]!);
    other = new PrismaAgentRateLimitStore(clients[1]!);
  });

  beforeEach(async () => {
    await clients[0]!.$executeRaw`TRUNCATE TABLE "agent_rate_limit_counters"`;
  });

  afterAll(async () => {
    if (!database) return;
    await Promise.all(clients.map((client) => closeDatabaseClient(client)));
    await database.admin.query(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
    await database.admin.end();
  });

  it('dos procesos a la vez: exactamente el tope pasa', async () => {
    const results = await Promise.all(
      Array.from({ length: 60 }, (_, index) =>
        (index % 2 === 0 ? store : other).consume([charge('agent:a:writes_per_minute', 30)]),
      ),
    );
    expect(results.filter((result) => result.allowed)).toHaveLength(30);
    expect(await store.peek([charge('agent:a:writes_per_minute', 30)])).toEqual([30]);
  });

  it('todo o nada: si el techo global está lleno no se gasta la ventana del agente', async () => {
    await store.consume([charge('gateway:writes_per_hour', 1, 3_600_000)]);
    const denied = await store.consume([
      charge('agent:b:writes_per_minute', 30),
      charge('gateway:writes_per_hour', 1, 3_600_000),
    ]);
    expect(denied).toEqual({ allowed: false, tripped: 1 });
    expect(await store.peek([charge('agent:b:writes_per_minute', 30)])).toEqual([0]);
  });

  it('un cliente nuevo (reinicio) ve los conteos anteriores', async () => {
    for (let index = 0; index < 3; index += 1)
      await store.consume([charge('agent:c:writes_per_hour', 3)]);
    const restarted = createDatabaseClient({ connectionString: database!.url, maxConnections: 2 });
    try {
      const fresh = new PrismaAgentRateLimitStore(restarted);
      expect(await fresh.consume([charge('agent:c:writes_per_hour', 3)])).toEqual({
        allowed: false,
        tripped: 0,
      });
    } finally {
      await closeDatabaseClient(restarted);
    }
  });

  it('cuenta intentos sin tope y purga ventanas vencidas', async () => {
    expect(await store.add(charge('ip:198.51.100.7:failed_auth_per_minute', 10))).toBe(1);
    expect(await store.add(charge('ip:198.51.100.7:failed_auth_per_minute', 10))).toBe(2);
    expect(await store.prune(new Date(WINDOW.getTime() + 30_000))).toBe(0);
    expect(await store.prune(new Date(WINDOW.getTime() + 61_000))).toBe(1);
  });
});
