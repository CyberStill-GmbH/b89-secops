/**
 * Contrato PostgreSQL del registro de cuentas de agente (N21): alta idempotente, CAS por revisión,
 * último uso sin cambiar la revisión, arriendo de rotación entre procesos y restricciones de la tabla.
 */

import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { PrismaAgentAccountStore, type AgentAccountRow } from '../src/agent-account-store.js';
import { closeDatabaseClient, createDatabaseClient } from '../src/client.js';

const exec = promisify(execFile);
const databaseUrl = process.env['DATABASE_URL'];
const databaseRoot = fileURLToPath(new URL('../', import.meta.url));
const NOW = new Date('2026-12-21T12:00:00.000Z');
const HASH = '$scrypt$ln=15,r=8,p=1$c2FsdHNhbHRzYWx0c2FsdA$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U';

const row = (agentId: string, overrides: Partial<AgentAccountRow> = {}): AgentAccountRow => ({
  agentId,
  displayName: 'Nova',
  lane: 'hygiene',
  enabled: true,
  source: 'console',
  secretHash: HASH,
  previousSecretHash: null,
  previousSecretValidUntil: null,
  secretCreatedAt: NOW,
  secretRotatedAt: NOW,
  secretName: 'b89-secops/agent-gateway/nova',
  secretArn: null,
  rotationDays: null,
  lastUsedAt: null,
  createdBy: 'owner-1',
  createdAt: NOW,
  updatedAt: NOW,
  deletedAt: null,
  revision: 0,
  ...overrides,
});

async function provisionDatabase() {
  if (!databaseUrl) throw new Error('DATABASE_URL is required for agent account integration');
  const parsed = new URL(databaseUrl);
  const name = `b89_agent_accounts_${process.pid}_${Date.now()}`.toLowerCase();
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

describe.skipIf(!databaseUrl)('PrismaAgentAccountStore · contrato PostgreSQL', () => {
  let database: Awaited<ReturnType<typeof provisionDatabase>> | undefined;
  let clients: ReturnType<typeof createDatabaseClient>[];
  let store: PrismaAgentAccountStore;
  let other: PrismaAgentAccountStore;

  beforeAll(async () => {
    database = await provisionDatabase();
    clients = [
      createDatabaseClient({ connectionString: database.url, maxConnections: 4 }),
      createDatabaseClient({ connectionString: database.url, maxConnections: 4 }),
    ];
    store = new PrismaAgentAccountStore(clients[0]!);
    other = new PrismaAgentAccountStore(clients[1]!);
  });

  beforeEach(async () => {
    await clients[0]!.$executeRaw`TRUNCATE TABLE "agent_accounts"`;
  });

  afterAll(async () => {
    if (!database) return;
    await Promise.all(clients.map((client) => closeDatabaseClient(client)));
    await database.admin.query(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
    await database.admin.end();
  });

  it('N21: la migración pasa a `full` a los agentes de fábrica que siguen en su carril', async () => {
    const env = { source: 'env' as const, secretName: null };
    await store.insert(row('grok@b89.io', { ...env, displayName: 'Grok', lane: 'l2_p1p2' }));
    await store.insert(row('dot@b89.io', { ...env, displayName: 'Dot', lane: 'hygiene' }));
    // La consola ya movió a Duet: se respeta.
    await store.insert(row('duet@b89.io', { ...env, displayName: 'Duet', lane: 'auditor' }));
    await store.insert(row('audit@b89.io', { ...env, displayName: 'Audit', lane: 'auditor' }));
    const sql = readFileSync(
      join(databaseRoot, 'prisma/migrations/20261221110000_agent_accounts_full_lane/migration.sql'),
      'utf8',
    )
      .replace(/^\s*BEGIN;\s*$/mu, '')
      .replace(/^\s*COMMIT;\s*$/mu, '');
    await clients[0]!.$executeRawUnsafe(sql);
    const lanes = Object.fromEntries((await store.list()).map((saved) => [saved.agentId, [saved.lane, saved.revision]]));
    expect(lanes).toEqual({
      'grok@b89.io': ['full', 1],
      'dot@b89.io': ['full', 1],
      'duet@b89.io': ['auditor', 0],
      'audit@b89.io': ['auditor', 0],
    });
  });

  it('N21 · un solo registro: importa `managed_soc_agents` con nivel → carril y el mismo hash', async () => {
    await clients[0]!.$executeRawUnsafe(`TRUNCATE TABLE "managed_soc_agents"`);
    const insert = (email: string, tier: string, hash: string, enabled = true) =>
      clients[0]!.$executeRawUnsafe(
        `INSERT INTO "managed_soc_agents" (tenant_id, email, subject_id, name, tier, secret_hash, enabled)
         VALUES ('t1', $1, $2, $3, $4, $5, $6)`,
        email, `b89-agent:${email}`, `Agente ${tier}`, tier, hash, enabled,
      );
    await insert('mail-l3@b89.io', 'L3', HASH);
    await insert('triage-l2@b89.io', 'L2', HASH);
    await insert('ruido-l1@b89.io', 'L1', HASH, false);
    await insert('consulta@b89.io', 'Lectura', HASH);
    await insert('fuera@example.org', 'L3', HASH);
    await insert('raro@b89.io', 'L2', 'plano');
    // Ya existe en el registro: no se pisa.
    await store.insert(row('triage-l2@b89.io', { lane: 'hygiene' }));
    const migration = readFileSync(
      join(databaseRoot, 'prisma/migrations/20261221100000_agent_accounts/migration.sql'),
      'utf8',
    );
    const block = /-- BEGIN managed import\n([\s\S]*?)-- END managed import/u.exec(migration)![1]!;
    await clients[0]!.$executeRawUnsafe(block);
    const saved = Object.fromEntries(
      (await store.list()).map((item) => [item.agentId, [item.lane, item.enabled, item.secretHash === HASH, item.secretName]]),
    );
    expect(saved).toEqual({
      'mail-l3@b89.io': ['full', true, true, null],
      'triage-l2@b89.io': ['hygiene', true, true, 'b89-secops/agent-gateway/nova'],
      'ruido-l1@b89.io': ['l1_p3p4', false, true, null],
      'consulta@b89.io': ['lectura', true, true, null],
    });
  });

  it('alta idempotente: el segundo insert del mismo id no pisa la fila', async () => {
    expect(await store.insert(row('nova@b89.io'))).toBe(true);
    expect(await other.insert(row('nova@b89.io', { displayName: 'Otra' }))).toBe(false);
    const [saved] = await store.list();
    expect(saved).toMatchObject({ agentId: 'nova@b89.io', displayName: 'Nova', revision: 0, source: 'console' });
  });

  it('CAS por revisión: una sola de dos escrituras concurrentes gana', async () => {
    await store.insert(row('nova@b89.io'));
    const results = await Promise.all([
      store.update(row('nova@b89.io', { lane: 'auditor' }), 0),
      other.update(row('nova@b89.io', { lane: 'l2_p1p2' }), 0),
    ]);
    expect(results.filter(Boolean)).toHaveLength(1);
    const [saved] = await store.list();
    expect(saved!.revision).toBe(1);
  });

  it('último uso no cambia la revisión y solo avanza', async () => {
    await store.insert(row('nova@b89.io'));
    await store.touch('nova@b89.io', new Date(NOW.getTime() + 60_000));
    await store.touch('nova@b89.io', NOW);
    const [saved] = await store.list();
    expect(saved).toMatchObject({ revision: 0, lastUsedAt: new Date(NOW.getTime() + 60_000) });
  });

  it('arriendo de rotación: un solo proceso a la vez; vencido, otro lo toma', async () => {
    await store.insert(row('nova@b89.io'));
    const until = new Date(NOW.getTime() + 600_000);
    const claims = await Promise.all([
      store.claimRotation('nova@b89.io', 'a', until, NOW),
      other.claimRotation('nova@b89.io', 'b', until, NOW),
    ]);
    expect(claims.filter(Boolean)).toHaveLength(1);
    const later = new Date(until.getTime() + 1);
    expect(await other.claimRotation('nova@b89.io', 'c', new Date(later.getTime() + 600_000), later)).toBe(true);
    await other.releaseRotation('nova@b89.io', 'c');
    expect(await store.claimRotation('nova@b89.io', 'd', until, NOW)).toBe(true);
  });

  it('la tabla rechaza ids, hashes y periodos fuera de forma', async () => {
    await expect(store.insert(row('nova@gmail.com'))).rejects.toThrow();
    await expect(store.insert(row('nova@b89.io', { secretHash: 'plain-secret' }))).rejects.toThrow();
    await expect(store.insert(row('nova@b89.io', { rotationDays: 999 }))).rejects.toThrow();
    expect(await store.list()).toHaveLength(0);
  });
});
