// Crea b89_migrator y b89_soc_runtime si faltan. Las migraciones posteriores a
// 20261124100000 hacen ALTER ... OWNER y GRANT hacia esos roles.
import { readFile } from 'node:fs/promises';
import pg from 'pg';

const databaseUrl = process.env['DATABASE_URL'];
if (!databaseUrl) {
  console.error('DATABASE_URL es obligatorio');
  process.exit(2);
}

const sql = await readFile(
  new URL('./bootstrap/ensure-migration-roles.sql', import.meta.url),
  'utf8',
);
const client = new pg.Client({ connectionString: databaseUrl });
await client.connect();
try {
  await client.query(sql);
} finally {
  await client.end();
}
