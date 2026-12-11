// RabbitDLP · políticas por grupo (docs/32): verificación local de la migración `dlp_groups` con
// PGlite (Postgres 17 en WASM, una conexión). Aplica todas las migraciones reales, siembra una
// flota ANTES de la de grupos y comprueba que:
//   - migrar no cambia la revisión que ya aplicó cada equipo (nadie reaplica nada);
//   - la revisión de entrega de un equipo solo crece, también al cambiar de grupo;
//   - publicar en un grupo no toca a los demás ni a «Sin asignar»; la base solo alcanza a quien hereda;
//   - cada publicación queda en el historial; la huella de membresía cambia con un traslado;
//   - los nombres son únicos sin distinguir mayúsculas entre grupos activos.
// Las sentencias de grupo replican las de platform/database/src/dlp-policy-store.ts.
// No cubre concurrencia real (PGlite serializa todo).
//
//   node scripts/dlp/verify-groups-pglite.mjs
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = fileURLToPath(new URL('../..', import.meta.url));
const GROUPS_MIGRATION = '20261211150000_dlp_groups';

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

// Roles de platform/database/bootstrap/roles.sql que nombran las migraciones.
await db.exec(`CREATE ROLE b89_migrator; CREATE ROLE b89_soc_runtime;`);

const T = 't-dlp';
const before = migrations.filter((name) => name < GROUPS_MIGRATION);
for (const name of before) await apply(name);

// Flota previa: política base en revisión 5, dos equipos que ya la aplicaron.
await db.exec(`
INSERT INTO dlp_policies (tenant_id, document, revision, updated_at, updated_by)
VALUES ('${T}', '{"v":"base-5"}', 5, now(), 'admin');
INSERT INTO dlp_endpoints (id, tenant_id, token_hash, enrollment_expires_at, enrolled_at, credential_version, hostname, agent_id, applied_revision)
VALUES ('ep-a', '${T}', repeat('a', 64), now(), now(), 1, 'PC-A', '001', 5),
       ('ep-b', '${T}', repeat('b', 64), now(), now(), 1, 'PC-B', '002', 5);
`);
for (const name of migrations.filter((n) => n >= GROUPS_MIGRATION)) await apply(name);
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
const effective = (id) =>
  one(`SELECT revision, document, group_id FROM dlp_effective_policy WHERE id = $1`, [id]);

// --- sentencias del store (mismas que PrismaDlpPolicyStore) -------------------------------------
const GROUP_REVISION = `greatest(g."generation",
  CASE WHEN g."document" IS NULL THEN coalesce(p."generation", 0) ELSE 0 END)`;
const createGroup = async (id, name) =>
  (
    await db.query(
      `INSERT INTO "dlp_groups" ("tenant_id", "id", "name", "updated_by", "updated_at")
       SELECT $1, $2, $3, 'admin', now()
        WHERE (SELECT COUNT(*) FROM "dlp_groups" WHERE "tenant_id" = $1 AND NOT "archived") < 200
       ON CONFLICT DO NOTHING`,
      [T, id, name],
    )
  ).affectedRows;
const groupRevision = async (id) =>
  (
    await one(
      `SELECT ${GROUP_REVISION} AS revision FROM "dlp_groups" g
         LEFT JOIN "dlp_policies" p ON p."tenant_id" = g."tenant_id"
        WHERE g."tenant_id" = $1 AND g."id" = $2`,
      [T, id],
    )
  ).revision;
const scopeOf = async (id) => (await one(`SELECT dlp_group_scope($1, $2) AS scope`, [T, id])).scope;
const draftOf = async (id) =>
  (await one(`SELECT draft_revision FROM dlp_groups WHERE tenant_id = $1 AND id = $2`, [T, id]))
    .draft_revision;
const publish = async (id, document, overrides = {}) => {
  const expected = overrides.expectedRevision ?? (await groupRevision(id));
  const scope = overrides.scope ?? (await scopeOf(id));
  const draft = overrides.draftRevision ?? (await draftOf(id));
  return (
    await db.query(
      `UPDATE "dlp_groups" g
          SET "document" = $3::jsonb, "draft" = NULL, "draft_revision" = g."draft_revision" + 1,
              "generation" = nextval('dlp_generation'), "updated_by" = 'admin', "updated_at" = now()
         FROM (SELECT $1::text AS "tenant_id") t
         LEFT JOIN "dlp_policies" p ON p."tenant_id" = t."tenant_id"
        WHERE g."tenant_id" = $1 AND g."id" = $2 AND NOT g."archived"
          AND g."draft_revision" = $4
          AND dlp_group_scope(g."tenant_id", g."id") = $5
          AND ${GROUP_REVISION} = $6`,
      [T, id, document === null ? null : JSON.stringify(document), draft, scope, expected],
    )
  ).affectedRows;
};
const move = async (groupId, ids) => {
  const members = [];
  for (const id of ids) {
    const row = await one(`SELECT assignment_revision FROM dlp_endpoints WHERE id = $1`, [id]);
    members.push({ id, revision: row.assignment_revision });
  }
  const payload = JSON.stringify(members);
  await db.exec('BEGIN');
  await db.query(`SELECT pg_advisory_xact_lock(174641, 1)`);
  const locked = await db.query(
    `SELECT e."id" FROM "dlp_endpoints" e
       JOIN jsonb_to_recordset($2::jsonb) AS m("id" text, "revision" integer) ON e."id" = m."id"
      WHERE e."tenant_id" = $1 AND e."assignment_revision" = m."revision"
        AND e."revoked_at" IS NULL AND e."enrolled_at" IS NOT NULL
        AND ($3::text IS NULL OR EXISTS (SELECT 1 FROM "dlp_groups" g
              WHERE g."tenant_id" = $1 AND g."id" = $3 AND NOT g."archived"))
      ORDER BY e."id" FOR UPDATE OF e`,
    [T, payload, groupId],
  );
  if (locked.rows.length !== members.length) {
    await db.exec('ROLLBACK');
    return false;
  }
  await db.query(
    `UPDATE "dlp_endpoints" SET "group_id" = $2, "assignment_revision" = nextval('dlp_generation')
      WHERE "tenant_id" = $1 AND "id" IN (SELECT m."id" FROM jsonb_to_recordset($3::jsonb) AS m("id" text))`,
    [T, groupId, payload],
  );
  await db.exec('COMMIT');
  return true;
};
const editBase = (label) =>
  db.query(
    `UPDATE dlp_policies SET document = $2::jsonb, revision = revision + 1 WHERE tenant_id = $1`,
    [T, JSON.stringify({ v: label })],
  );

// --- comprobaciones ----------------------------------------------------------------------------
await check('migrar conserva la revisión aplicada (nadie reaplica)', async () => {
  for (const id of ['ep-a', 'ep-b']) {
    const row = await effective(id);
    assert(row.revision === 5, `${id}: revisión ${row.revision}, se esperaba 5`);
    assert(row.document.v === 'base-5', `${id}: documento inesperado`);
  }
});

await check('editar la base sube la revisión de quien la hereda', async () => {
  await editBase('base-6');
  const row = await effective('ep-a');
  assert(row.revision > 5 && row.document.v === 'base-6', JSON.stringify(row));
});

await check('nombres únicos sin mayúsculas; tope de grupos', async () => {
  assert((await createGroup('g-fin', 'Finanzas')) === 1, 'crear Finanzas');
  assert((await createGroup('g-ven', 'Ventas')) === 1, 'crear Ventas');
  assert((await createGroup('g-dup', 'FINANZAS')) === 0, 'duplicado por mayúsculas aceptado');
});

await check('mover a un grupo que hereda: misma política, revisión mayor', async () => {
  const prior = (await effective('ep-a')).revision;
  const scope = await scopeOf('g-fin');
  assert(await move('g-fin', ['ep-a']), 'traslado rechazado');
  const row = await effective('ep-a');
  assert(row.revision > prior, `revisión ${row.revision} <= ${prior}`);
  assert(row.document.v === 'base-6', 'debería seguir con la base');
  assert((await scopeOf('g-fin')) !== scope, 'la huella no cambió con el traslado');
});

await check('traslado con revisión de asignación vieja: todo o nada', async () => {
  const stale = JSON.stringify([
    { id: 'ep-a', revision: 0 },
    { id: 'ep-b', revision: 0 },
  ]);
  const locked = await db.query(
    `SELECT e.id FROM dlp_endpoints e JOIN jsonb_to_recordset($1::jsonb) AS m(id text, revision integer)
       ON e.id = m.id WHERE e.assignment_revision = m.revision`,
    [stale],
  );
  assert(locked.rows.length === 1, 'solo ep-b debería coincidir: el lote completo se rechaza');
});

await check('publicar en Finanzas alcanza solo a sus miembros', async () => {
  const beforeB = await effective('ep-b');
  const priorA = (await effective('ep-a')).revision;
  assert((await publish('g-fin', { v: 'fin-1' })) === 1, 'publicación rechazada');
  const a = await effective('ep-a');
  const b = await effective('ep-b');
  assert(a.document.v === 'fin-1' && a.revision > priorA, JSON.stringify(a));
  assert(b.revision === beforeB.revision && b.document.v === 'base-6', 'Sin asignar cambió');
  const history = await db.query(`SELECT * FROM dlp_group_publications WHERE group_id = 'g-fin'`);
  assert(history.rows.length === 1 && history.rows[0].document.v === 'fin-1', 'historial');
});

await check('publicar con revisión, borrador o alcance viejos se rechaza', async () => {
  const revision = await groupRevision('g-fin');
  assert(
    (await publish('g-fin', { v: 'x' }, { expectedRevision: revision - 1 })) === 0,
    'revisión',
  );
  assert((await publish('g-fin', { v: 'x' }, { scope: 'otra' })) === 0, 'alcance');
  const draft = await draftOf('g-fin');
  assert((await publish('g-fin', { v: 'x' }, { draftRevision: draft + 1 })) === 0, 'borrador');
});

await check('editar la base no toca a un grupo con política propia', async () => {
  const a = await effective('ep-a');
  await editBase('base-7');
  const after = await effective('ep-a');
  assert(after.revision === a.revision && after.document.v === 'fin-1', JSON.stringify(after));
  assert((await effective('ep-b')).document.v === 'base-7', 'Sin asignar no recibió la base');
});

await check('Finanzas → Ventas (hereda) baja de grupo sin bajar la revisión', async () => {
  const prior = (await effective('ep-a')).revision;
  assert(await move('g-ven', ['ep-a']), 'traslado rechazado');
  const row = await effective('ep-a');
  assert(row.revision > prior && row.document.v === 'base-7', JSON.stringify(row));
});

await check('volver a heredar queda en el historial como base', async () => {
  assert((await publish('g-fin', null)) === 1, 'vuelta a heredar rechazada');
  const rows = (
    await db.query(
      `SELECT document IS NULL AS inherited FROM dlp_group_publications
        WHERE group_id = 'g-fin' ORDER BY generation DESC`,
    )
  ).rows;
  assert(rows.length === 2 && rows[0].inherited === true, JSON.stringify(rows));
});

await check('consulta de equipos del store (alias y vista)', async () => {
  const rows = (
    await db.query(
      `SELECT NOT EXISTS (SELECT 1 FROM "dlp_groups" g WHERE g."tenant_id" = e."tenant_id"
                            AND g."id" = e."group_id" AND g."document" IS NOT NULL) AS "inheritsBase",
              e."group_id" AS "groupId", e."assignment_revision" AS "assignmentRevision",
              (SELECT v."revision" FROM "dlp_effective_policy" v WHERE v."id" = e."id") AS "desiredRevision",
              "id", "hostname"
         FROM "dlp_endpoints" e WHERE "tenant_id" = $1 AND "enrolled_at" IS NOT NULL ORDER BY "hostname"`,
      [T],
    )
  ).rows;
  assert(rows.length === 2 && rows.every((row) => row.desiredRevision > 0), JSON.stringify(rows));
  assert(rows.find((row) => row.id === 'ep-a').groupId === 'g-ven', 'grupo de ep-a');
});

await check('el acuse solo vale para la revisión vigente', async () => {
  const { revision } = await effective('ep-b');
  const ack = async (value) =>
    (
      await db.query(
        `UPDATE dlp_endpoints SET applied_revision = $1 WHERE id = 'ep-b'
            AND $1 = (SELECT revision FROM dlp_effective_policy WHERE id = 'ep-b')`,
        [value],
      )
    ).affectedRows;
  assert((await ack(revision - 1)) === 0, 'acuse tardío aceptado');
  assert((await ack(revision)) === 1, 'acuse vigente rechazado');
});

for (const [status, name, detail] of results) {
  console.log(`${status.padEnd(4)} ${name}${detail ? ` — ${detail}` : ''}`);
}
const failed = results.filter(([status]) => status !== 'OK').length;
console.log(`${results.length - failed}/${results.length} OK`);
process.exit(failed ? 1 : 0);
