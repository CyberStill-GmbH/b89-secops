import { artifactRefOf, type ToolInput, type ToolOutcome } from '@b89/assistant';
import type { ReportToolDependencies } from './report-tool.js';
import { collectProjection, productCapabilities, type ProductKind } from './report-projection.js';
import { reportWindow } from './report-schedule.js';
import { productFilename, ReportAccessError, ReportInputError, type Projection } from './report-snapshots.js';
import type { ReportFormat } from './reports-client.js';

function record(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

/** The only narrative input that crosses the boundary is a list of catalogue identifiers. */
export function narrativeOrder(input: ToolInput, kind: ProductKind): string[] {
  const narrative = record(input['narrative']);
  if (kind === 'monthly' || input['title'] !== undefined || !narrative ||
      Object.keys(narrative).some(key => key !== 'messageIds')) return [];
  const ids = narrative['messageIds'];
  return Array.isArray(ids) && ids.length <= 12 && new Set(ids).size === ids.length &&
    ids.every(id => typeof id === 'string' && /^[a-z][a-z0-9_-]{0,79}$/u.test(id)) ? ids : [];
}

/** Each selected message stays bound to its authorized metric value, unit and dimension. */
export function orderConclusion(projection: Projection, ids: readonly string[]): Projection {
  const [conclusion, ...sections] = projection.sections;
  if (!ids.length || conclusion?.type !== 'table') return projection;
  const byId = new Map(conclusion.rows.map(row => [
    String(row['metric']).normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^a-z0-9]+/gu, '_').replace(/^_|_$/gu, ''), row,
  ]));
  if (byId.size !== conclusion.rows.length || !ids.every(id => byId.has(id))) return projection;
  const selected = ids.map(id => byId.get(id)!);
  return { ...projection, sections: [
    { ...conclusion, rows: [...selected, ...conclusion.rows.filter(row => !selected.includes(row))] }, ...sections,
  ] };
}

function closedWindow(kind: ProductKind, end: unknown, now: Date) {
  if (end === undefined) return reportWindow(kind, now);
  if (typeof end !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(end)) {
    throw new ReportInputError('El fin de ventana debe ser una fecha UTC.');
  }
  const time = new Date(end);
  if (!Number.isFinite(time.getTime()) || time > now || kind === 'hot') {
    throw new ReportInputError('El corte solicitado no es válido.');
  }
  const window = reportWindow(kind, time);
  if (window.to !== time.toISOString()) throw new ReportInputError('El fin solicitado debe cerrar una ventana de calendario de Lima.');
  return window;
}

export async function productReport(deps: ReportToolDependencies, input: ToolInput, kind: ProductKind, format: ReportFormat): Promise<ToolOutcome> {
  const snapshots = deps.snapshots;
  const { owner, reports, now: clock } = deps;
  if (!reports || !snapshots) throw new ReportInputError('unavailable: informes SOC desactivados.');
  if (!productCapabilities(kind).every(cap => deps.capabilities.has(cap))) throw new ReportAccessError();
  if (format === 'slides' && (kind !== 'monthly' || !snapshots.slideTenants.has(owner.tenantId))) {
    throw new ReportInputError('La presentación está disponible solo para el mensual habilitado.');
  }
  const now = clock();
  const scope = input['scope'] === undefined ? {} : record(input['scope']);
  if (!scope || Object.keys(scope).some(key => !['windowEnd','incidentId','reportId','revision'].includes(key))) {
    throw new ReportInputError('El alcance del producto no es válido.');
  }
  let id = scope['reportId'];
  if (id !== undefined) {
    if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/u.test(id) || Object.keys(scope).length !== 1) {
      throw new ReportInputError('Para reimprimir usa solo el identificador del informe.');
    }
  } else {
    if (!snapshots.productTenants.has(owner.tenantId)) throw new ReportInputError('unavailable: generación SOC desactivada.');
    const revision = scope['revision'] ?? 1;
    if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1 || revision > 100_000) {
      throw new ReportInputError('Revisión fuera de rango.');
    }
    const incidentId = scope['incidentId'];
    if (kind === 'hot' ? (typeof incidentId !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/u.test(incidentId)) : incidentId !== undefined) {
      throw new ReportInputError('El informe HOT requiere un identificador de incidente válido.');
    }
    const incident = typeof incidentId === 'string' ? { incidentId } : {};
    const period = closedWindow(kind, scope['windowEnd'], now);
    const cutoff = now.toISOString();
    const messageIds = narrativeOrder(input, kind);
    const snapshot = await snapshots.materialize({ owner, kind, windowEnd: period.to, ...incident, revision, messageIds }, cutoff,
      async () => orderConclusion(await collectProjection({ kind, period, cutoff, ...incident, get: deps.get }), messageIds));
    id = snapshot.reportId;
  }
  const snapshot = await snapshots.authorized(owner, id as string, deps.capabilities, deps.get);
  if (snapshot.kind !== kind) throw new ReportAccessError();
  const { projection } = snapshot;
  const storedFormat = format === 'slides' ? 'html' : format;
  const output = await snapshots.export(snapshot, format, deps.vault, now, async () => {
    const rendered = await reports.render({
      version: 1, format, kind, title: projection.title, period: projection.period,
      generatedAt: snapshot.cutoff, generatedBy: 'B89 SOC', timeZone: snapshot.zone,
      classification: 'Confidencial · uso interno B89', subtitle: snapshot.audience,
      sections: projection.sections, kpis: [], sources: projection.sources,
    }, deps.signal);
    const artifact = await deps.vault.create(owner, {
      reportId: snapshot.reportId, filename: productFilename(kind, snapshot.reportId, format),
      format: storedFormat, title: projection.title, content: rendered.bytes, conversationId: deps.conversationId,
    });
    return { artifact, pages: rendered.pages };
  });
  const artifact = artifactRefOf(output.artifact);
  const rows = projection.sections.reduce((count, section) => count + (section.type === 'table' ? section.rows.length : 0), 0);
  await Promise.resolve().then(() => deps.onStored?.({ artifact, kind, format: storedFormat, size: artifact.size,
    sha256: output.artifact.sha256, rows, pages: output.pages })).catch(() => undefined);
  return { ok: true, data: { reportId: snapshot.reportId, revision: snapshot.revision, manifestHash: snapshot.manifestHash,
    projectionHash: snapshot.projectionHash, artifactId: artifact.id, filename: artifact.filename, format: storedFormat,
    expiresAt: artifact.expiresAt, url: artifact.url, attached: true, rows, ...(output.pages ? { pages: output.pages } : {}) } };
}
