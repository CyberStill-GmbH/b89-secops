import type { ReportSection } from './reports-client.js';
import type { InternalGet, InternalResponse } from './soc-tools.js';

export const PRODUCT_KINDS = ['daily', 'weekly', 'monthly', 'hot', 'ai_quality'] as const;
export type ProductKind = (typeof PRODUCT_KINDS)[number];

const PAGE_LIMIT = 10;
const PAGE_SIZE = 200;
const DAY_MS = 86_400_000;
const LIMA_OFFSET_MS = 5 * 60 * 60_000;

type Row = Record<string, unknown>;
interface ProjectionRequest {
  readonly kind: ProductKind;
  readonly period: { readonly from: string; readonly to: string };
  readonly cutoff: string;
  readonly incidentId?: string;
  readonly get: InternalGet;
}

function record(value: unknown): Row | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Row)
    : undefined;
}

function rows(response: InternalResponse): Row[] {
  const body = record(response.body);
  if (!Array.isArray(body?.['items'])) throw new Error('REPORT_SOURCE_INVALID');
  return (body['items'] as unknown[]).map(record).filter((row): row is Row => row !== undefined);
}

function checkedBody(response: InternalResponse): Row {
  if (response.status === 401 || response.status === 403 || response.status === 404) {
    throw new Error('REPORT_SOURCE_FORBIDDEN');
  }
  if (response.status !== 200) throw new Error('REPORT_SOURCE_UNAVAILABLE');
  return record(response.body) ?? {};
}

async function list(get: InternalGet, path: string): Promise<{ items: Row[]; truncated: boolean }> {
  const items: Row[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < PAGE_LIMIT; page += 1) {
    const query = new URLSearchParams({ pageSize: String(PAGE_SIZE) });
    if (cursor) query.set('cursor', cursor);
    const response = await get(`${path}${path.includes('?') ? '&' : '?'}${query}`);
    const body = checkedBody(response);
    items.push(...rows({ ...response, body }));
    const next = body['nextCursor'];
    cursor = typeof next === 'string' && next !== '' ? next : undefined;
    if (!cursor) {
      const boundedList = /\/api\/learning\/(?:decisions|reviews|patterns)/u.test(path);
      const totalCount = body['totalCount'];
      return {
        items,
        truncated:
          body['truncated'] === true ||
          (boundedList && typeof totalCount === 'number' && totalCount > items.length),
      };
    }
  }
  return { items, truncated: cursor !== undefined };
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function inPeriod(value: unknown, period: ProjectionRequest['period']): boolean {
  if (typeof value !== 'string') return false;
  const at = Date.parse(value);
  return Number.isFinite(at) && at >= Date.parse(period.from) && at < Date.parse(period.to);
}

function table(
  heading: string,
  rows: readonly { metric: string; value: string | number | null; note?: string }[],
): ReportSection {
  return {
    type: 'table',
    heading,
    columns: [
      { key: 'metric', label: 'Indicador', kind: 'text' },
      { key: 'value', label: 'Valor', kind: 'number' },
      { key: 'note', label: 'Definición / cobertura', kind: 'text' },
    ],
    rows: rows.map((row) => ({ metric: row.metric, value: row.value, note: row.note ?? '' })),
  };
}

function dayInLima(iso: string): string {
  return new Date(Date.parse(iso) - LIMA_OFFSET_MS).toISOString().slice(0, 10);
}

function projection(
  title: string,
  period: ProjectionRequest['period'],
  sections: ReportSection[],
  sources: string[],
) {
  return { title, period, sections, sources };
}

export function productCapabilities(kind: ProductKind): readonly string[] {
  switch (kind) {
    case 'daily':
    case 'weekly':
      return ['alerts.read', 'learning.read'];
    case 'monthly':
      return ['incidents.read'];
    case 'hot':
      return ['incidents.read', 'alerts.read'];
    case 'ai_quality':
      return ['investigations.read'];
  }
}

export function productAudience(kind: ProductKind): string {
  switch (kind) {
    case 'daily':
      return 'Turno SOC';
    case 'weekly':
      return 'Operación y detección';
    case 'monthly':
      return 'Dirección';
    case 'hot':
      return 'Investigación autorizada';
    case 'ai_quality':
      return 'Líder SOC e ingeniería';
  }
}

async function alertsProjection(request: ProjectionRequest, daily: boolean) {
  const [alertsResult, decisionsResult, reviewsResult] = await Promise.all([
    list(request.get, '/api/alerts?status=open'),
    list(request.get, '/api/learning/decisions'),
    list(request.get, '/api/learning/reviews'),
  ]);
  const alerts = alertsResult.items;
  const decisions = decisionsResult.items.filter((row) => inPeriod(row['at'], request.period));
  const autoCloseIds = new Set(
    decisions.filter((row) => row['appliedAction'] === 'AUTO_CLOSE').map((row) => row['id']),
  );
  const reviews = reviewsResult.items.filter(
    (row) =>
      inPeriod(row['resolvedAt'], request.period) &&
      typeof row['decisionId'] === 'string' &&
      autoCloseIds.has(row['decisionId']),
  );
  const autoClosed = autoCloseIds.size;
  const adjudicated = reviews.filter(
    (row) => row['status'] === 'agreed' || row['status'] === 'disagreed',
  );
  const correct = adjudicated.filter((row) => row['status'] === 'agreed').length;
  const sections: ReportSection[] = [
    table(daily ? 'Conclusión del turno' : 'Calidad y ruido por periodo', [
      {
        metric: 'Alertas abiertas',
        value: alerts.length,
        note: 'Filas accesibles en la API al corte; máximo 2.000.',
      },
      {
        metric: 'Alertas P1/P2 abiertas',
        value: alerts.filter((row) => row['priority'] === 'P1' || row['priority'] === 'P2').length,
        note: 'Conteo directo por prioridad; no sustituye la banda HOT/WARM.',
      },
      {
        metric: 'Autocierres aplicados',
        value: autoClosed,
        note: 'Decisiones del motor con appliedAction=AUTO_CLOSE dentro del intervalo.',
      },
      {
        metric: 'Revisiones adjudicadas',
        value: adjudicated.length,
        note: 'Revisiones agree/disagree resueltas dentro del intervalo.',
      },
      {
        metric: 'Precisión observada',
        value: adjudicated.length ? `${((correct / adjudicated.length) * 100).toFixed(1)} %` : null,
        note: adjudicated.length
          ? `${correct}/${adjudicated.length}; revisión observada, no estimación poblacional.`
          : 'Sin muestra adjudicada.',
      },
    ]),
  ];
  if (alertsResult.truncated || decisionsResult.truncated || reviewsResult.truncated) {
    sections.push({
      type: 'markdown',
      heading: 'Cobertura',
      body: 'Una o más fuentes alcanzaron el límite de consulta; los conteos afectados son mínimos y no deben interpretarse como totales.',
    });
  }
  return projection(
    daily ? 'Resumen operativo diario' : 'Resumen operativo semanal',
    request.period,
    sections,
    ['/api/alerts?status=open', '/api/learning/decisions', '/api/learning/reviews'],
  );
}

async function monthlyProjection(request: ProjectionRequest) {
  const result = await list(request.get, '/api/incidents?status=active');
  const open = result.items;
  const sections: ReportSection[] = [
    table('Riesgo operativo agregado', [
      {
        metric: 'Incidentes abiertos',
        value: open.length,
        note: 'Incidentes activos visibles en la API; sin identificadores ni texto libre.',
      },
      {
        metric: 'Incidentes críticos/altos',
        value: open.filter((row) => row['severity'] === 'critical' || row['severity'] === 'high')
          .length,
        note: 'Severidad del incidente, limitada a critical/high.',
      },
    ]),
  ];
  if (result.truncated)
    sections.push({
      type: 'markdown',
      heading: 'Cobertura',
      body: 'La consulta alcanzó el límite de paginación; los conteos son mínimos.',
    });
  return projection('Resumen ejecutivo mensual', request.period, sections, [
    '/api/incidents?status=active',
  ]);
}

async function hotProjection(request: ProjectionRequest) {
  if (!request.incidentId) throw new Error('REPORT_INCIDENT_REQUIRED');
  const [detailResponse, alertsResult, timelineResult, tasksResult, notesResult] =
    await Promise.all([
      request.get(`/api/incidents/${encodeURIComponent(request.incidentId)}`),
      list(request.get, `/api/incidents/${encodeURIComponent(request.incidentId)}/alerts`),
      list(request.get, `/api/incidents/${encodeURIComponent(request.incidentId)}/timeline`),
      list(request.get, `/api/incidents/${encodeURIComponent(request.incidentId)}/tasks`),
      list(request.get, `/api/incidents/${encodeURIComponent(request.incidentId)}/notes`),
    ]);
  const detail = checkedBody(detailResponse);
  const incident = record(detail['incident']);
  if (!incident) throw new Error('REPORT_INCIDENT_UNAVAILABLE');
  const timeline = timelineResult.items
    .filter((item) =>
      inPeriod(item['at'], {
        from: String(incident['openedAt'] ?? request.period.from),
        to: request.cutoff,
      }),
    )
    .slice(0, 80)
    .map((item) => ({
      at: typeof item['at'] === 'string' ? item['at'] : '',
      title: String(item['kind'] ?? 'Evento'),
      detail: String(item['summary'] ?? '').slice(0, 500),
    }));
  const sections: ReportSection[] = [
    table('Estado y acciones', [
      {
        metric: 'Incidente',
        value: String(incident['id'] ?? ''),
        note: String(incident['title'] ?? ''),
      },
      {
        metric: 'Severidad',
        value: String(incident['severity'] ?? ''),
        note: `Estado: ${String(incident['status'] ?? '')}`,
      },
      {
        metric: 'Alertas vinculadas',
        value: alertsResult.items.length,
        note: 'Filas autorizadas; la API limita el conjunto a 200.',
      },
      {
        metric: 'Tareas pendientes',
        value: tasksResult.items.filter(
          (task) => task['status'] === 'open' || task['status'] === 'in_progress',
        ).length,
        note: 'Tareas abiertas o en curso.',
      },
      {
        metric: 'Notas registradas',
        value: notesResult.items.length,
        note: 'Contenido de notas omitido del informe generado.',
      },
    ]),
    { type: 'timeline', heading: 'Cronología', items: timeline },
  ];
  if ([alertsResult, timelineResult, tasksResult, notesResult].some((result) => result.truncated)) {
    sections.push({
      type: 'markdown',
      heading: 'Cobertura',
      body: 'Una fuente alcanzó el límite de paginación; la cronología mostrada puede estar incompleta.',
    });
  }
  return projection('Informe de incidente HOT', request.period, sections, [
    `/api/incidents/${request.incidentId}`,
    `/api/incidents/${request.incidentId}/alerts`,
    `/api/incidents/${request.incidentId}/timeline`,
    `/api/incidents/${request.incidentId}/tasks`,
  ]);
}

async function qualityProjection(request: ProjectionRequest) {
  const from = dayInLima(request.period.from);
  const to = dayInLima(new Date(Date.parse(request.period.to) - DAY_MS).toISOString());
  const response = await request.get(`/api/ai-investigations/digest?from=${from}&to=${to}`);
  const body = checkedBody(response);
  const digest = record(body['digest']);
  const totals = record(digest?.['totals']);
  const coverage = record(digest?.['coverage']);
  const estimated = digest?.['estimatedMicroUsd'];
  const sections = [
    table('Calidad y uso del analista IA', [
      {
        metric: 'Investigaciones terminadas',
        value: count(totals?.['runs']),
        note: 'Corridas finalizadas dentro del periodo.',
      },
      {
        metric: 'Escalamientos',
        value: count(totals?.['escalated']),
        note: 'Acciones de escalamiento ejecutadas.',
      },
      {
        metric: 'Cierres benignos',
        value: count(totals?.['closedBenign']),
        note: 'Acciones registradas; no equivale a precisión sin adjudicación.',
      },
      {
        metric: 'Requieren revisión',
        value: count(totals?.['requiresReview']),
        note: 'Trabajos marcados para intervención humana.',
      },
      {
        metric: 'Alertas investigadas',
        value: count(coverage?.['alertsInvestigated']),
        note: 'Alertas únicas incluidas en corridas.',
      },
      {
        metric: 'Costo estimado (micro-USD)',
        value: typeof estimated === 'number' ? estimated : null,
        note: 'Estimación conciliada; no facturación.',
      },
    ]),
  ];
  return projection('Informe de calidad de IA', request.period, sections, [
    '/api/ai-investigations/digest',
  ]);
}

export async function collectProjection(request: ProjectionRequest) {
  switch (request.kind) {
    case 'daily':
      return alertsProjection(request, true);
    case 'weekly':
      return alertsProjection(request, false);
    case 'monthly':
      return monthlyProjection(request);
    case 'hot':
      return hotProjection(request);
    case 'ai_quality':
      return qualityProjection(request);
  }
}
