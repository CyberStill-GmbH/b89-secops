// RabbitDLP · instalación de un clic (docs/33): verificación local de la migración
// `dlp_endpoint_provisioning` con PGlite (Postgres 17 en WASM). Aplica todas las migraciones
// reales, siembra un equipo ya inscrito ANTES de la migración y comprueba que:
//   - los equipos existentes quedan con primer contacto (no generan aviso al desplegar);
//   - una autorización de descarga no puede llevar grupo (política base);
//   - las restricciones rechazan chasis, sistema o arquitectura fuera del contrato;
//   - el primer contacto encola un único aviso aunque se repita;
//   - reclamar y cerrar avisos respeta lease, intento y vencimiento;
//   - la lista de equipos devuelve el estado del aviso.
// Las sentencias replican las de platform/database/src/dlp-policy-store.ts.
// No cubre concurrencia real (PGlite serializa todo).
//
//   node scripts/dlp/verify-provisioning-pglite.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = fileURLToPath(new URL('../..', import.meta.url));
const MIGRATION = '20261214120000_dlp_endpoint_provisioning';

async function loadPGlite() {
  const store = join(repo, 'node_modules/.pnpm');
  const folder = readdirSync(store)
    .filter((entry) => entry.startsWith('@electric-sql+pglite@'))
    .sort()
    .at(-1);
  if (!folder) {
    console.error('PGlite no está en node_modules/.pnpm; ejecute pnpm install.');
    process.exit(2);
  }
  const entry = join(store, folder, 'node_modules/@electric-sql/pglite/dist/index.js');
  return (await import(pathToFileURL(entry).href)).PGlite;
}

const PGlite = await loadPGlite();
const db = new PGlite();
const migrationsDir = join(repo, 'platform/database/prisma/migrations');
const migrations = readdirSync(migrationsDir, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name)
  .sort();
const apply = async (name) => {
  try {
    await db.exec(readFileSync(join(migrationsDir, name, 'migration.sql'), 'utf8'));
  } catch (error) {
    console.log(`MIGRATION FAIL ${name}: ${error.message}`);
    process.exit(1);
  }
};

await db.exec(`CREATE ROLE b89_migrator; CREATE ROLE b89_soc_runtime;`);
const T = 't-dlp';
for (const name of migrations.filter((n) => n < MIGRATION)) await apply(name);
await db.exec(`
INSERT INTO dlp_endpoints (id, tenant_id, token_hash, enrollment_expires_at, enrolled_at, last_seen_at, credential_version, hostname, agent_id)
VALUES ('ep-old', '${T}', repeat('a', 64), now(), now() - interval '2 days', now() - interval '1 hour', 1, 'PC-OLD', '001');
INSERT INTO dlp_groups (tenant_id, id, name, updated_by) VALUES ('${T}', 'g-fin', 'Finanzas', 'admin');
`);
for (const name of migrations.filter((n) => n >= MIGRATION)) await apply(name);
console.log(`migraciones aplicadas: ${migrations.length}`);

const results = [];
const check = async (name, fn) => {
  try {
    await fn();
    results.push(['OK', name]);
  } catch (error) {
    results.push(['FAIL', name, String(error.message ?? error).slice(0, 300)]);
  }
};
const assert = (condition, message) => {
  if (!condition) throw new Error(message);
};
const one = async (sql, params = []) => (await db.query(sql, params)).rows[0];
const rejects = async (sql, params = []) => {
  try {
    await db.query(sql, params);
  } catch {
    return;
  }
  throw new Error(`se esperaba un rechazo: ${sql.slice(0, 80)}`);
};

const RECORD_FIRST_CONTACT = `
  WITH first AS (
    UPDATE "dlp_endpoints" SET "first_contact_at" = $3
     WHERE "tenant_id" = $1 AND "id" = $2
       AND "first_contact_at" IS NULL AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL
    RETURNING "tenant_id", "id")
  INSERT INTO "dlp_lifecycle_notices"
         ("tenant_id", "endpoint_id", "kind", "state", "attempts", "next_attempt_at", "created_at")
  SELECT "tenant_id", "id", 'endpoint-connected', 'pending', 0, $3, $3 FROM first
  ON CONFLICT DO NOTHING
  RETURNING "endpoint_id" AS "endpointId"`;
const CLAIM = `
  WITH due AS (
    SELECT n."tenant_id", n."endpoint_id", n."kind" FROM "dlp_lifecycle_notices" n
     WHERE n."state" = 'pending' AND n."next_attempt_at" <= $2
       AND (n."lease_until" IS NULL OR n."lease_until" <= $2)
       AND n."attempts" < $5
     ORDER BY n."next_attempt_at" ASC
     LIMIT $4
     FOR UPDATE SKIP LOCKED)
  UPDATE "dlp_lifecycle_notices" n
     SET "attempts" = n."attempts" + 1, "lease_owner" = $1, "lease_until" = $3
    FROM due
    JOIN "dlp_endpoints" e ON e."tenant_id" = due."tenant_id" AND e."id" = due."endpoint_id"
    LEFT JOIN "dlp_groups" g ON g."tenant_id" = e."tenant_id" AND g."id" = e."group_id"
   WHERE n."tenant_id" = due."tenant_id" AND n."endpoint_id" = due."endpoint_id" AND n."kind" = due."kind"
  RETURNING n."tenant_id" AS "tenantId", n."endpoint_id" AS "endpointId", n."kind" AS "kind",
            n."attempts" AS "attempt", e."hostname" AS "hostname", e."display_name" AS "displayName",
            e."chassis_type" AS "chassisType", g."name" AS "groupName",
            e."enrollment_source" AS "enrollmentSource"`;
const FINISH = `
  UPDATE "dlp_lifecycle_notices"
     SET "state" = $6, "sent_at" = $7,
         "next_attempt_at" = COALESCE($8::timestamptz, "next_attempt_at"),
         "last_error" = $9, "lease_owner" = NULL, "lease_until" = NULL
   WHERE "tenant_id" = $1 AND "endpoint_id" = $2
     AND "kind" = $3 AND "state" = 'pending'
     AND "lease_owner" = $4 AND "attempts" = $5`;
const now = new Date('2026-12-14T15:00:00.000Z');
const later = (ms) => new Date(now.getTime() + ms);

await check(
  'los equipos existentes ya tienen primer contacto (sin aviso al desplegar)',
  async () => {
    const row = await one(
      `SELECT first_contact_at, enrollment_source FROM dlp_endpoints WHERE id = 'ep-old'`,
    );
    assert(row.first_contact_at !== null, 'first_contact_at vacío');
    assert(row.enrollment_source === 'console', 'origen por defecto');
    const inserted = (await db.query(RECORD_FIRST_CONTACT, [T, 'ep-old', now])).rows;
    assert(inserted.length === 0, 'un equipo existente generó aviso');
  },
);

await check('una autorización de descarga nunca lleva grupo', async () => {
  await rejects(
    `INSERT INTO dlp_endpoints (id, tenant_id, token_hash, enrollment_expires_at, group_id, enrollment_source)
     VALUES ('ep-bad', $1, repeat('c', 64), now() + interval '1 hour', 'g-fin', 'download')`,
    [T],
  );
  await db.query(
    `INSERT INTO dlp_endpoints (id, tenant_id, token_hash, enrollment_expires_at, enrollment_source)
     VALUES ('ep-new', $1, repeat('d', 64), $2, 'download')`,
    [T, later(3_600_000)],
  );
});

await check('pendingEnrollment ve la autorización vigente sin consumirla', async () => {
  const sql = `SELECT "id", "enrollment_expires_at" AS "expiresAt" FROM "dlp_endpoints"
    WHERE "tenant_id" = $1 AND "token_hash" = $2 AND "enrolled_at" IS NULL AND "credential_version" = 0
      AND "enrollment_expires_at" > $3`;
  assert((await db.query(sql, [T, 'd'.repeat(64), now])).rows.length === 1, 'no visible');
  assert(
    (await db.query(sql, [T, 'd'.repeat(64), later(3_600_000)])).rows.length === 0,
    'vencida visible',
  );
});

await check('la inscripción guarda datos del equipo y valida el contrato', async () => {
  await rejects(`UPDATE dlp_endpoints SET chassis_type = 'phone' WHERE id = 'ep-new'`);
  await rejects(`UPDATE dlp_endpoints SET os_family = 'beos' WHERE id = 'ep-new'`);
  await rejects(`UPDATE dlp_endpoints SET display_name = '   ' WHERE id = 'ep-new'`);
  await db.query(
    `UPDATE dlp_endpoints SET token_hash = repeat('e', 64), credential_version = 1, hostname = 'PC-ANA',
            agent_id = 'a1', display_name = 'Laptop de Ana', os_family = 'windows', os_version = '10.0.26100',
            architecture = 'arm64', chassis_type = 'laptop', enrolled_at = $2, last_seen_at = $2,
            enrollment_expires_at = $2
      WHERE tenant_id = $1 AND token_hash = repeat('d', 64) AND enrolled_at IS NULL`,
    [T, now],
  );
  const row = await one(
    `SELECT display_name, chassis_type, first_contact_at FROM dlp_endpoints WHERE id = 'ep-new'`,
  );
  assert(
    row.display_name === 'Laptop de Ana' && row.chassis_type === 'laptop',
    'datos no guardados',
  );
  assert(row.first_contact_at === null, 'la inscripción no es el primer contacto');
});

await check('el primer contacto encola un único aviso', async () => {
  const first = (await db.query(RECORD_FIRST_CONTACT, [T, 'ep-new', now])).rows;
  const again = (await db.query(RECORD_FIRST_CONTACT, [T, 'ep-new', later(1000)])).rows;
  assert(
    first.length === 1 && again.length === 0,
    `primero=${first.length} repetido=${again.length}`,
  );
  const count = await one(`SELECT count(*)::int AS n FROM dlp_lifecycle_notices`);
  assert(count.n === 1, `avisos=${count.n}`);
});

await check(
  'reclamar respeta vencimiento, lease y máximo de intentos; cerrar exige el intento',
  async () => {
    const claim = (await db.query(CLAIM, ['api:a', now, later(120_000), 10, 12])).rows;
    assert(claim.length === 1 && claim[0].attempt === 1, 'no reclamado');
    assert(
      claim[0].displayName === 'Laptop de Ana' && claim[0].groupName === null,
      'datos del aviso',
    );
    assert(claim[0].enrollmentSource === 'download', 'origen');
    const busy = (await db.query(CLAIM, ['api:b', later(1000), later(121_000), 10, 12])).rows;
    assert(busy.length === 0, 'reclamado con lease vigente');
    const retry = await db.query(FINISH, [
      T,
      'ep-new',
      'endpoint-connected',
      'api:a',
      1,
      'pending',
      null,
      later(30_000),
      'HTTP_429',
    ]);
    assert(retry.affectedRows === 1, 'no reprogramado');
    assert(
      (await db.query(CLAIM, ['api:b', later(10_000), later(130_000), 10, 12])).rows.length === 0,
      'antes de la espera',
    );
    const second = (await db.query(CLAIM, ['api:b', later(31_000), later(151_000), 10, 12])).rows;
    assert(second.length === 1 && second[0].attempt === 2, 'segundo intento');
    const stale = await db.query(FINISH, [
      T,
      'ep-new',
      'endpoint-connected',
      'api:a',
      1,
      'failed',
      null,
      null,
      'STALE',
    ]);
    assert(stale.affectedRows === 0, 'un lease perdido cerró el aviso');
    const sent = await db.query(FINISH, [
      T,
      'ep-new',
      'endpoint-connected',
      'api:b',
      2,
      'sent',
      later(32_000),
      null,
      null,
    ]);
    assert(sent.affectedRows === 1, 'no cerrado');
    await rejects(`UPDATE dlp_lifecycle_notices SET sent_at = NULL WHERE endpoint_id = 'ep-new'`);
    assert(
      (await db.query(CLAIM, ['api:c', later(999_999), later(1_100_000), 10, 12])).rows.length ===
        0,
      'reenviado',
    );
  },
);

await check('la lista de equipos expone el estado del aviso', async () => {
  const row = await one(`
    SELECT (SELECT jsonb_build_object('state', n."state", 'attempts', n."attempts", 'sentAt', n."sent_at",
                   'lastError', n."last_error")
              FROM "dlp_lifecycle_notices" n
             WHERE n."tenant_id" = e."tenant_id" AND n."endpoint_id" = e."id"
               AND n."kind" = 'endpoint-connected') AS notice
      FROM dlp_endpoints e WHERE e.id = 'ep-new'`);
  assert(row.notice.state === 'sent' && row.notice.attempts === 2, JSON.stringify(row.notice));
});

const ENROLL_WITH_KEY = `
  WITH key AS (
    UPDATE "dlp_provisioning_keys" SET "enrollments" = "enrollments" + 1
     WHERE "tenant_id" = $1 AND "token_hash" = $2
       AND "revoked_at" IS NULL AND "expires_at" > $3
       AND "enrollments" < "max_enrollments"
       AND (SELECT COUNT(*) FROM "dlp_endpoints" WHERE "tenant_id" = $1) < 5000
    RETURNING "id")
  INSERT INTO "dlp_endpoints"
         ("id", "tenant_id", "token_hash", "enrollment_expires_at", "credential_version",
          "hostname", "agent_id", "enrolled_at", "last_seen_at", "enrollment_source",
          "provisioning_key_id", "display_name", "os_family", "os_version", "architecture", "chassis_type")
  SELECT $4, $1, $5, $3, 1, $6, 'a1', $3, $3, 'download', key."id", NULL, 'windows', NULL, 'x64', 'laptop'
    FROM key
  RETURNING "id", "enrollment_source" AS "source", "group_id" AS "groupId", NULL::jsonb AS "bypass"`;
const PENDING = `
  SELECT "id", "enrollment_expires_at" AS "expiresAt", 1 AS "remaining" FROM "dlp_endpoints"
   WHERE "tenant_id" = $1 AND "token_hash" = $2 AND "enrolled_at" IS NULL AND "credential_version" = 0
     AND "enrollment_expires_at" > $3
  UNION ALL
  SELECT "id", "expires_at", "max_enrollments" - "enrollments" FROM "dlp_provisioning_keys"
   WHERE "tenant_id" = $1 AND "token_hash" = $2 AND "revoked_at" IS NULL AND "expires_at" > $3
     AND "enrollments" < "max_enrollments"
  LIMIT 1`;

await check('una clave de instalación inscribe varios equipos hasta su cupo', async () => {
  await db.query(
    `INSERT INTO dlp_provisioning_keys (tenant_id, id, token_hash, target, max_enrollments, expires_at, created_by, created_at)
     VALUES ($1, 'k1', repeat('f', 64), 'windows', 2, $2, 'admin', $3)`,
    [T, later(24 * 3_600_000), now],
  );
  const pending = await one(PENDING, [T, 'f'.repeat(64), now]);
  assert(pending && Number(pending.remaining) === 2, `pendiente ${JSON.stringify(pending)}`);
  const a = (await db.query(ENROLL_WITH_KEY, [T, 'f'.repeat(64), now, 'ep-k1', '1'.repeat(64), 'PC-1'])).rows;
  const b = (await db.query(ENROLL_WITH_KEY, [T, 'f'.repeat(64), now, 'ep-k2', '2'.repeat(64), 'PC-2'])).rows;
  const c = (await db.query(ENROLL_WITH_KEY, [T, 'f'.repeat(64), now, 'ep-k3', '3'.repeat(64), 'PC-3'])).rows;
  assert(a.length === 1 && b.length === 1 && c.length === 0, `inscritos ${a.length}/${b.length}/${c.length}`);
  assert(a[0].source === 'download' && a[0].groupId === null, 'política base');
  const key = await one(`SELECT enrollments FROM dlp_provisioning_keys WHERE id = 'k1'`);
  assert(key.enrollments === 2, `cupo ${key.enrollments}`);
  assert(!(await one(PENDING, [T, 'f'.repeat(64), now])), 'agotada sigue vigente');
  const linked = await one(`SELECT count(*)::int AS n FROM dlp_endpoints WHERE provisioning_key_id = 'k1'`);
  assert(linked.n === 2, 'equipos ligados a la clave');
});

await check('una clave revocada o vencida no inscribe y sus límites se validan', async () => {
  await db.query(
    `INSERT INTO dlp_provisioning_keys (tenant_id, id, token_hash, target, max_enrollments, expires_at, created_by, created_at)
     VALUES ($1, 'k2', repeat('e', 64), 'linux', 5, $2, 'admin', $3)`,
    [T, later(3_600_000), now],
  );
  await db.query(`UPDATE dlp_provisioning_keys SET revoked_at = $1 WHERE id = 'k2'`, [now]);
  assert((await db.query(ENROLL_WITH_KEY, [T, 'e'.repeat(64), now, 'ep-k4', '4'.repeat(64), 'PC-4'])).rows.length === 0, 'revocada inscribe');
  await rejects(
    `INSERT INTO dlp_provisioning_keys (tenant_id, id, token_hash, target, max_enrollments, expires_at, created_by, created_at)
     VALUES ($1, 'k3', repeat('d', 64), 'windows', 5, $2, 'admin', $3)`,
    [T, later(8 * 24 * 3_600_000), now],
  );
  await rejects(
    `INSERT INTO dlp_provisioning_keys (tenant_id, id, token_hash, target, max_enrollments, expires_at, created_by, created_at)
     VALUES ($1, 'k4', repeat('c', 64), 'windows', 1001, $2, 'admin', $3)`,
    [T, later(3_600_000), now],
  );
});

await check('una instalación fallida retira su equipo y devuelve el cupo', async () => {
  const WITHDRAW = `
    WITH ep AS (
      UPDATE "dlp_endpoints" SET "revoked_at" = $3
       WHERE "tenant_id" = $1 AND "id" = $2 AND "revoked_at" IS NULL AND "enrolled_at" IS NOT NULL AND "enrolled_at" > $4
      RETURNING "provisioning_key_id"),
    quota AS (
      UPDATE "dlp_provisioning_keys" k SET "enrollments" = k."enrollments" - 1 FROM ep
       WHERE k."tenant_id" = $1 AND k."id" = ep."provisioning_key_id" AND k."enrollments" > 0
      RETURNING k."id")
    SELECT COUNT(*)::int AS "n" FROM ep`;
  const before = (await one(`SELECT enrollments FROM dlp_provisioning_keys WHERE id = 'k1'`)).enrollments;
  const done = await one(WITHDRAW, [T, 'ep-k1', now, later(-2 * 3_600_000)]);
  assert(done.n === 1, 'no retirado');
  const after = (await one(`SELECT enrollments FROM dlp_provisioning_keys WHERE id = 'k1'`)).enrollments;
  assert(after === before - 1, `cupo ${before} → ${after}`);
  const again = await one(WITHDRAW, [T, 'ep-k1', now, later(-2 * 3_600_000)]);
  assert(again.n === 0, 'retirado dos veces');
});

await check('el código de desinstalación vale una vez, cuenta fallos y bloquea', async () => {
  const REDEEM = `
    WITH target AS (
      SELECT "id", "hostname",
             CASE
               WHEN "uninstall_code_hash" IS NULL THEN 'unknown'
               WHEN "uninstall_code_used_at" IS NOT NULL OR "uninstall_code_expires_at" <= $4
                    OR "uninstall_code_attempts" >= $5 THEN 'locked'
               WHEN "uninstall_code_hash" = $3::char(64) THEN 'ok'
               ELSE 'invalid' END AS "status"
        FROM "dlp_endpoints"
       WHERE "tenant_id" = $1 AND "token_hash" = $2
         AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NOT NULL
       FOR UPDATE
    ), updated AS (
      UPDATE "dlp_endpoints" e
         SET "uninstall_code_used_at" = CASE WHEN t."status" = 'ok' THEN $4 ELSE e."uninstall_code_used_at" END,
             "uninstall_code_attempts" = CASE WHEN t."status" = 'invalid' THEN e."uninstall_code_attempts" + 1
                                              ELSE e."uninstall_code_attempts" END
        FROM target t WHERE e."id" = t."id"
      RETURNING e."id"
    )
    SELECT t."id", t."hostname", t."status" FROM target t`;
  const REVOKE = `
    UPDATE "dlp_endpoints" SET "revoked_at" = $3,
           "uninstall_code_hash" = $4::char(64), "uninstall_code_expires_at" = $5::timestamptz,
           "uninstall_code_used_at" = NULL, "uninstall_code_attempts" = 0
     WHERE "tenant_id" = $1 AND "id" = $2 AND "enrolled_at" IS NOT NULL AND "revoked_at" IS NULL`;
  await db.query(
    `INSERT INTO dlp_endpoints (id, tenant_id, token_hash, enrollment_expires_at, enrolled_at, last_seen_at, credential_version, hostname, agent_id)
     VALUES ('ep-un', $1, repeat('c', 64), $2, $2, $2, 1, 'PC-UN', '0099')`,
    [T, now],
  );
  const good = 'd'.repeat(64);
  const revoked = await db.query(REVOKE, [T, 'ep-un', now, good, later(86_400_000)]);
  assert(revoked.affectedRows === 1, 'no revocado');
  const wrong = await one(REDEEM, [T, 'c'.repeat(64), 'e'.repeat(64), now, 2]);
  assert(wrong.status === 'invalid', `fallo: ${wrong.status}`);
  const okay = await one(REDEEM, [T, 'c'.repeat(64), good, now, 2]);
  assert(okay.status === 'ok' && okay.hostname === 'PC-UN', `bueno: ${okay.status}`);
  const reused = await one(REDEEM, [T, 'c'.repeat(64), good, now, 2]);
  assert(reused.status === 'locked', `reutilizado: ${reused.status}`);
  const attempts = await one(`SELECT uninstall_code_attempts AS n FROM dlp_endpoints WHERE id = 'ep-un'`);
  assert(attempts.n === 1, `intentos ${attempts.n}`);
  const none = (await db.query(REDEEM, [T, 'f'.repeat(64), good, now, 2])).rows;
  assert(none.length === 0, 'credencial ajena');
});

let failed = 0;
for (const [status, name, detail] of results) {
  console.log(`${status} ${name}${detail ? ` — ${detail}` : ''}`);
  if (status !== 'OK') failed += 1;
}
console.log(`${results.length - failed}/${results.length} comprobaciones`);
process.exit(failed ? 1 : 0);
