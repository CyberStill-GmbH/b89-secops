/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useMemo, useState } from 'react';
import { EuiButtonGroup, EuiLoadingContent, EuiToolTip } from '@elastic/eui';
import {
  CAPABILITIES,
  HEALTH_TONE,
  IntegrationSpec,
  LEVEL_BANDS,
  LevelBand,
  LevelCounts,
  OperationsHealth,
  OverviewResponse,
  parseVerdicts,
  PRIORITY_STEP,
  providerDashboardPath,
  PROVIDER_IDS,
  ProviderId,
  SourceHealth,
  SourceVerdictView,
  TrendBucket,
} from '../../common';
import { fetchOverview, probeRespond } from '../api/overview';
import { BunnyConfig, fetchBunnyConfig } from '../bunny/chat_client';
import { useConsole } from './console_context';
import { AsyncState, Timestamp, useAsync } from './primitives';
import { ServiceStatus } from './service_status';

/** Color de cada banda: los mismos pasos que la prioridad B89 (doc 02 §2.5), no la paleta de marca. */
export const LEVEL_COLOR: Readonly<Record<LevelBand, string>> = {
  low: PRIORITY_STEP.P4.color,
  medium: PRIORITY_STEP.P3.color,
  high: PRIORITY_STEP.P2.color,
  critical: PRIORITY_STEP.P1.color,
};

const NUMBER = new Intl.NumberFormat('es-PE');
export const formatNumber = (value: number): string => NUMBER.format(value);

/** Recarga periódica mientras la pestaña está visible. */
export function useInterval(callback: () => void, ms: number): void {
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') callback();
    }, ms);
    return () => window.clearInterval(timer);
  }, [callback, ms]);
}

export interface PlatformData {
  readonly overview: AsyncState<OverviewResponse>;
  readonly sources: AsyncState<{
    sources: SourceHealth[];
    verdicts: readonly SourceVerdictView[];
  } | null>;
  readonly operations: AsyncState<OperationsHealth | null>;
  readonly bunny: AsyncState<BunnyConfig | null>;
  readonly respond: AsyncState<boolean>;
  readonly reload: () => void;
}

/**
 * Todo lo que «Resumen del SOC» e «Integraciones» necesitan, cada fuente con su propio estado:
 * una que falla (o que el rol no puede leer) no tumba a las demás.
 */
export function usePlatformData(basePath: string): PlatformData {
  const { api, can } = useConsole();
  const overview = useAsync(() => fetchOverview(basePath), [basePath]);
  const sources = useAsync(
    () =>
      can(CAPABILITIES.sourcesRead)
        ? api
            .get<{ sources: SourceHealth[]; verdicts?: unknown }>('/sources/health')
            .then(({ sources, verdicts }) => ({ sources, verdicts: parseVerdicts(verdicts) }))
        : Promise.resolve(null),
    [api],
  );
  const operations = useAsync(
    () =>
      can(CAPABILITIES.observabilitySoc) || can(CAPABILITIES.observabilityPlatform)
        ? api.get<OperationsHealth>('/operations/health')
        : Promise.resolve(null),
    [api],
  );
  const bunny = useAsync(() => fetchBunnyConfig(api).catch(() => null), [api]);
  const respond = useAsync(() => probeRespond(basePath), [basePath]);
  const reload = useMemo(
    () => () => {
      overview.reload();
      sources.reload();
      operations.reload();
      bunny.reload();
      respond.reload();
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [overview.reload, sources.reload, operations.reload, bunny.reload, respond.reload],
  );
  return { overview, sources, operations, bunny, respond, reload };
}

/* ------------------------------------------------------------------- Piezas */

export function StatusPill({ status }: { status: ServiceStatus }) {
  const mark = HEALTH_TONE[status.tone];
  return (
    <span className="b89Pill" data-tone={status.tone}>
      <span aria-hidden="true" className="b89Pill__mark" style={{ color: mark.color }}>
        {mark.glyph}
      </span>
      <span>{status.label}</span>
    </span>
  );
}

export function Monogram({ text }: { text: string }) {
  return (
    <span className="b89Monogram" aria-hidden="true" data-length={text.length}>
      {text}
    </span>
  );
}

export interface Metric {
  readonly label: string;
  readonly value: React.ReactNode;
  readonly hint?: string;
  readonly emphasis?: 'danger' | 'warning';
  /** Consulta KQL de las alertas que cuenta la métrica; la tarjeta la convierte en enlace. */
  readonly drill?: { readonly kql: string; readonly from: string };
  /** Vista de la consola (ruta `/app/…`, sin basePath) con lo que cuenta la métrica. */
  readonly path?: string;
  /** Destino del valor: la lista de alertas contadas, para investigarlas una a una. */
  readonly href?: string;
  /**
   * El valor filtra la lista «Atención prioritaria» de la misma tarjeta (sin salir):
   * `critical` deja solo el nivel 12 o más; `all`, el nivel 8 o más.
   */
  readonly focus?: 'critical' | 'all';
  /** Acción en la tarjeta; tiene prioridad sobre `href`. */
  readonly onSelect?: () => void;
}

export function MetricList({ metrics }: { metrics: readonly Metric[] }) {
  if (metrics.length === 0) return null;
  return (
    <dl className="b89Metrics">
      {metrics.map((metric) => (
        <div key={metric.label} className="b89Metrics__item" data-emphasis={metric.emphasis}>
          <dt>{metric.label}</dt>
          <dd className="b89Tabular" title={metric.hint}>
            {metric.onSelect ? (
              <button
                type="button"
                className="b89Metrics__link b89Metrics__button"
                onClick={metric.onSelect}
                aria-label={`${metric.label}: ${
                  metric.focus === 'all'
                    ? 'mostrar los eventos de nivel 8 o más en esta tarjeta'
                    : 'mostrar solo los eventos de nivel 12 o más en esta tarjeta'
                }`}
              >
                {metric.value}
              </button>
            ) : metric.href ? (
              <a
                className="b89Metrics__link"
                href={metric.href}
                aria-label={`${metric.label}: ${metric.drill ? 'investigar estas alertas' : 'ver el detalle'}`}
              >
                {metric.value}
              </a>
            ) : (
              metric.value
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * Nombre de cada banda del SIEM por su rango de nivel («Nivel 12–15»). Nunca «Crítica/Alta»: esas
 * palabras son de la prioridad de las alertas (P1–P4) y de la severidad de los incidentes.
 */
export const LEVEL_BAND_NAME: Readonly<Record<LevelBand, string>> = {
  low: 'Nivel 0–3',
  medium: 'Nivel 4–7',
  high: 'Nivel 8–11',
  critical: 'Nivel 12–15',
};

/** Complemento de una cifra, para enlaces del tipo «3 de nivel 12–15 →». */
export const LEVEL_BAND_PLURAL: Readonly<Record<LevelBand, string>> = {
  low: 'de nivel 0–3',
  medium: 'de nivel 4–7',
  high: 'de nivel 8–11',
  critical: 'de nivel 12–15',
};

/** Destino de una banda (p. ej. Discover con solo esa banda); sin él, la pieza no es enlace. */
export type BandHref = (band: LevelBand) => string;

export function SeverityBar({
  levels,
  label,
  hrefFor,
}: {
  levels: LevelCounts;
  label: string;
  hrefFor?: BandHref;
}) {
  const total = LEVEL_BANDS.reduce((sum, band) => sum + levels[band], 0);
  const summary = LEVEL_BANDS.map(
    (band) => `${LEVEL_BAND_NAME[band]}: ${formatNumber(levels[band])}`,
  ).join(', ');
  const segments =
    total === 0 ? (
      <span className="b89SeverityBar__empty" />
    ) : (
      LEVEL_BANDS.map((band) => {
        if (levels[band] === 0) return null;
        const style = { flexGrow: levels[band], backgroundColor: LEVEL_COLOR[band] };
        const title = `${LEVEL_BAND_NAME[band]}: ${formatNumber(levels[band])}`;
        return hrefFor ? (
          <a
            key={band}
            className="b89SeverityBar__segment"
            style={style}
            href={hrefFor(band)}
            title={`${title} · ver solo estos`}
            aria-label={`Ver solo los ${formatNumber(levels[band])} eventos ${LEVEL_BAND_PLURAL[band]}`}
            data-band={band}
          />
        ) : (
          <span key={band} className="b89SeverityBar__segment" style={style} title={title} />
        );
      })
    );
  return hrefFor ? (
    <div className="b89SeverityBar b89SeverityBar--links" aria-label={`${label}: ${summary}`}>
      {segments}
    </div>
  ) : (
    <div className="b89SeverityBar" role="img" aria-label={`${label}: ${summary}`}>
      {segments}
    </div>
  );
}

/**
 * Leyenda de niveles del SIEM. Con `hrefFor`, cada banda es un enlace a solo esa banda y con
 * conteos dice exactamente lo que filtra («3 de nivel 12–15 →»).
 */
export function LevelLegend({ levels, hrefFor }: { levels?: LevelCounts; hrefFor?: BandHref }) {
  return (
    <ul className={`b89Legend${hrefFor ? ' b89Legend--links' : ''}`}>
      {[...LEVEL_BANDS].reverse().map((band) => {
        const swatch = (
          <span
            aria-hidden="true"
            className="b89Legend__swatch"
            style={{ backgroundColor: LEVEL_COLOR[band] }}
          />
        );
        if (hrefFor) {
          return (
            <li key={band}>
              <a className="b89Legend__link" href={hrefFor(band)} data-band={band}>
                {swatch}
                {levels ? (
                  <span>
                    <strong className="b89Tabular">{formatNumber(levels[band])}</strong>{' '}
                    {LEVEL_BAND_PLURAL[band]} →
                  </span>
                ) : (
                  <span>{LEVEL_BAND_NAME[band]} →</span>
                )}
              </a>
            </li>
          );
        }
        return (
          <li key={band}>
            {swatch}
            <span>{LEVEL_BAND_NAME[band]}</span>
            {levels && <strong className="b89Tabular">{formatNumber(levels[band])}</strong>}
          </li>
        );
      })}
    </ul>
  );
}

const HOUR = new Intl.DateTimeFormat('es-PE', { hour: '2-digit', minute: '2-digit' });
const DAY = new Intl.DateTimeFormat('es-PE', { weekday: 'short', day: '2-digit' });

/**
 * Barras apiladas por nivel del SIEM, en HTML (columnas flex): escala con el contenedor sin
 * deformar el texto y se lee en un teléfono. Cada columna lleva su resumen accesible.
 */
export function TrendChart({
  trend24h,
  trend7d,
  hrefFor,
}: {
  trend24h: readonly TrendBucket[];
  trend7d: readonly TrendBucket[];
  /** Destino de una banda en el rango visible (`now-24h` o `now-7d`). */
  hrefFor?: (band: LevelBand, from: string) => string;
}) {
  const [range, setRange] = useState<'24h' | '7d'>('24h');
  const buckets = range === '24h' ? trend24h : trend7d;
  const totals = buckets.map((bucket) =>
    LEVEL_BANDS.reduce((sum, band) => sum + bucket.levels[band], 0),
  );
  const max = Math.max(1, ...totals);
  const format = (iso: string) => (range === '24h' ? HOUR : DAY).format(new Date(iso));
  const labelEvery = range === '24h' ? 6 : 1;
  return (
    <div className="b89Trend">
      <div className="b89Trend__toolbar">
        <LevelLegend
          hrefFor={
            hrefFor ? (band) => hrefFor(band, range === '24h' ? 'now-24h' : 'now-7d') : undefined
          }
        />
        <EuiButtonGroup
          legend="Rango del gráfico"
          buttonSize="compressed"
          options={[
            { id: '24h', label: '24 h' },
            { id: '7d', label: '7 días' },
          ]}
          idSelected={range}
          onChange={(id) => setRange(id as '24h' | '7d')}
        />
      </div>
      {totals.every((value) => value === 0) ? (
        <p className="b89Trend__empty">Sin eventos en este rango.</p>
      ) : (
        <div className="b89Trend__plot" role="list" aria-label="Eventos por nivel">
          <span className="b89Trend__max b89Tabular" aria-hidden="true">
            {formatNumber(max)}
          </span>
          {buckets.map((bucket, index) => {
            const summary = `${format(bucket.at)}: ${formatNumber(totals[index])} eventos (${[
              ...LEVEL_BANDS,
            ]
              .reverse()
              .map((band) => `${LEVEL_BAND_NAME[band]}: ${bucket.levels[band]}`)
              .join(', ')})`;
            return (
              <div key={bucket.at} className="b89Trend__column" role="listitem">
                <EuiToolTip content={summary} position="top" display="block">
                  <div
                    className="b89Trend__stack"
                    tabIndex={0}
                    aria-label={summary}
                    style={{ height: `${(totals[index] / max) * 100}%` }}
                  >
                    {[...LEVEL_BANDS].reverse().map((band) =>
                      bucket.levels[band] > 0 ? (
                        <span
                          key={band}
                          style={{
                            flexGrow: bucket.levels[band],
                            backgroundColor: LEVEL_COLOR[band],
                          }}
                        />
                      ) : null,
                    )}
                  </div>
                </EuiToolTip>
                <span className="b89Trend__tick" aria-hidden="true">
                  {index % labelEvery === 0 ? format(bucket.at) : ''}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function SkeletonCard() {
  return (
    <div className="b89Service b89Service--loading" aria-busy="true">
      <EuiLoadingContent lines={4} />
    </div>
  );
}

/** Enlaces de una integración: su dashboard B89 (proveedores) y sus módulos de Wazuh. */
export function integrationLinks(spec: IntegrationSpec, basePath: string) {
  const links = [...spec.links];
  if ((PROVIDER_IDS as readonly string[]).includes(spec.id)) {
    links.unshift({
      label: spec.id === 'bitbucket' || spec.id === 'jira' ? 'Ver actividad' : 'Ver dashboard',
      href: providerDashboardPath(spec.id as ProviderId),
    });
  }
  return links.map((link) => ({
    ...link,
    href: link.href.startsWith('http') ? link.href : `${basePath}${link.href}`,
  }));
}

export function LastEvent({ iso }: { iso: string | null | undefined }) {
  return (
    <span className="b89LastEvent">
      Último evento: <Timestamp iso={iso ?? null} />
    </span>
  );
}
