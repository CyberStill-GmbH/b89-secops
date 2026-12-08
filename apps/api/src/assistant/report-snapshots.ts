import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type { ArtifactMeta, ArtifactOwner, ArtifactVault } from '@b89/assistant';
import { productAudience, productCapabilities, type ProductKind } from './report-projection.js';
import type { ReportFormat, ReportSection } from './reports-client.js';
import type { InternalGet } from './soc-tools.js';

export const REPORT_TEMPLATE = 'soc-1';
const QUERY_VERSION = 'soc-1';

export interface Projection {
  title: string;
  period: { from: string; to: string };
  sections: ReportSection[];
  sources: string[];
}

interface Request {
  owner: ArtifactOwner;
  kind: ProductKind;
  windowEnd: string;
  messageIds: readonly string[];
  incidentId?: string;
  revision: number;
}

interface Snapshot extends Request {
  reportId: string;
  audience: string;
  zone: 'America/Lima';
  cutoff: string;
  template: string;
  query: string;
  permissions: readonly string[];
  projection: Projection;
  projectionHash: string;
  manifestHash: string;
}

function canonical(value: unknown): string {
  return JSON.stringify(value, (_, item: unknown) =>
    item && typeof item === 'object' && !Array.isArray(item)
      ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
      : item,
  );
}

function hash(value: unknown): string {
  return createHash('sha256').update(canonical(value)).digest('hex');
}

export class ReportAccessError extends Error {}
export class ReportInputError extends Error {}

/** Small local installation. The winning projection is committed before any renderer sees it. */
export class ReportSnapshots {
  private readonly db: DatabaseSync;
  constructor(
    path: string,
    readonly productTenants: ReadonlySet<string>,
    readonly slideTenants: ReadonlySet<string>,
  ) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS requests (
        id TEXT PRIMARY KEY, request_key TEXT UNIQUE NOT NULL, tenant TEXT NOT NULL,
        owner TEXT NOT NULL, snapshot TEXT
      );
      CREATE TABLE IF NOT EXISTS exports (
        report_id TEXT NOT NULL, format TEXT NOT NULL, lease TEXT, lease_until INTEGER,
        artifact TEXT, pages INTEGER, PRIMARY KEY(report_id, format)
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  read(owner: ArtifactOwner, id: string): Snapshot | undefined {
    const row = this.db.prepare('SELECT snapshot FROM requests WHERE id=? AND tenant=? AND owner=?')
      .get(id, owner.tenantId, owner.ownerId);
    if (typeof row?.snapshot !== 'string') return undefined;
    const snapshot: Snapshot = JSON.parse(row.snapshot);
    const { manifestHash, projection, ...manifest } = snapshot;
    if (manifest.reportId !== id || manifest.owner.tenantId !== owner.tenantId ||
        manifest.owner.ownerId !== owner.ownerId || hash(projection) !== manifest.projectionHash ||
        hash(manifest) !== manifestHash) throw new ReportAccessError();
    return snapshot;
  }

  async authorized(owner: ArtifactOwner, id: string, capabilities: ReadonlySet<string>, get: InternalGet) {
    const snapshot = this.read(owner, id);
    if (!snapshot || ![...snapshot.permissions, ...productCapabilities(snapshot.kind)].every(cap => capabilities.has(cap))) {
      throw new ReportAccessError();
    }
    if (snapshot.incidentId) {
      const detail = await get(`/api/incidents/${snapshot.incidentId}`);
      const body = detail.body as { incident?: { id?: string } } | null;
      if (detail.status !== 200 || body?.incident?.id !== snapshot.incidentId) throw new ReportAccessError();
    }
    return snapshot;
  }

  async materialize(request: Request, cutoff: string, collect: () => Promise<Projection>): Promise<Snapshot> {
    const key = hash({ ...request, template: REPORT_TEMPLATE, query: QUERY_VERSION, audience: productAudience(request.kind) });
    this.db.prepare('INSERT INTO requests(id,request_key,tenant,owner) VALUES(?,?,?,?) ON CONFLICT(request_key) DO NOTHING')
      .run(randomUUID(), key, request.owner.tenantId, request.owner.ownerId);
    const id = this.db.prepare('SELECT id FROM requests WHERE request_key=?').get(key)!.id as string;
    const existing = this.read(request.owner, id);
    if (existing) return existing;
    const projection = await collect();
    const manifest = {
      ...request, reportId: id, cutoff, zone: 'America/Lima' as const,
      permissions: productCapabilities(request.kind), audience: productAudience(request.kind),
      query: QUERY_VERSION, template: REPORT_TEMPLATE, projectionHash: hash(projection),
    };
    const snapshot: Snapshot = { ...manifest, projection, manifestHash: hash(manifest) };
    this.db.prepare('UPDATE requests SET snapshot=? WHERE id=? AND snapshot IS NULL').run(canonical(snapshot), id);
    return this.read(request.owner, id)!;
  }

  /** Claim one render per snapshot/format. A crashed writer is recoverable after its lease. */
  async export(snapshot: Snapshot, format: ReportFormat, vault: ArtifactVault, now: Date,
    render: () => Promise<{ artifact: ArtifactMeta; pages: number | undefined }>) {
    const { reportId: id, owner } = snapshot;
    const record = this.db.prepare('SELECT artifact,pages FROM exports WHERE report_id=? AND format=?').get(id, format);
    if (typeof record?.artifact === 'string') {
      const artifact = await vault.get(owner, record.artifact);
      if (artifact) return { artifact, pages: typeof record.pages === 'number' ? record.pages : undefined };
    }
    const lease = randomUUID();
    const claim = this.db.prepare(`INSERT INTO exports(report_id,format,lease,lease_until) VALUES(?,?,?,?)
      ON CONFLICT(report_id,format) DO UPDATE SET lease=excluded.lease,lease_until=excluded.lease_until
      WHERE (lease IS NULL OR lease_until <= ?) AND artifact IS ?`)
      .run(id, format, lease, now.getTime() + 120_000, now.getTime(), record?.artifact ?? null);
    if (!claim.changes) throw new ReportInputError('Este formato se está generando. Reintenta en un momento.');
    try {
      // A process can stop after the vault insert but before the export pointer is committed.
      const expectedName = productFilename(snapshot.kind, id, format);
      const saved = (await vault.list(owner)).find(item => item.reportId === id && item.filename === expectedName);
      const output = saved ? { artifact: saved, pages: undefined } : await render();
      const stored = this.db.prepare('UPDATE exports SET artifact=?,pages=?,lease=NULL,lease_until=NULL WHERE report_id=? AND format=? AND lease=?')
        .run(output.artifact.id, output.pages ?? null, id, format, lease);
      if (!stored.changes) throw new ReportInputError('La reserva de exportación venció. Reintenta la descarga.');
      return output;
    } catch (error) {
      this.db.prepare('UPDATE exports SET lease=NULL,lease_until=NULL WHERE report_id=? AND format=? AND lease=?').run(id, format, lease);
      throw error;
    }
  }
}

export function productFilename(kind: ProductKind, id: string, format: ReportFormat) {
  return `B89-${kind}-${id}${format === 'slides' ? '-slides.html' : '.' + format}`;
}

export function configuredSnapshots(env: Readonly<Record<string, string | undefined>>) {
  const path = env['B89_REPORT_SNAPSHOT_DB'];
  if (!path) return undefined;
  const tenants = (value?: string) => new Set((value ?? '').split(',').map(s => s.trim()).filter(Boolean));
  return new ReportSnapshots(path, tenants(env['B89_REPORT_PRODUCT_TENANTS']), tenants(env['B89_REPORT_SLIDE_TENANTS']));
}
