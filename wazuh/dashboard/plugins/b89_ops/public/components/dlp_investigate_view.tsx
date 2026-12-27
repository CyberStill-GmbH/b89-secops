/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * DLP · Investigar (docs/33). Búsqueda de hallazgos de RabbitDLP en el SIEM con la estructura de la
 * investigación de Cloudflare: filtros, línea de tiempo, rankings que filtran al hacer clic, tabla de
 * resultados y un panel con la evidencia de cada hallazgo (ruta, línea y extracto enmascarado) y
 * pivotes: el mismo archivo en otros equipos, el equipo, la carpeta y el tipo de dato.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiFieldSearch,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutHeader,
  EuiLoadingContent,
} from '@elastic/eui';

import type {
  DlpInvestigateFilters,
  DlpInvestigateHit,
  DlpInvestigateWindow,
  DlpInvestigation,
} from '../../common/dlp_investigate';
import { DLP_EGRESS_ACTION_LABEL, DLP_EGRESS_ZONE_LABEL } from '../../common/dlp_evidence';
import { DLP_INVESTIGATE_WINDOWS } from '../../common/dlp_investigate';
import { getDlpInvestigation } from '../api/dlp';
import { DlpSecretsPanel } from './dlp_secrets';
import { detectorLabel, formatBytes } from './dlp_model';
import { Mono, Timestamp } from './primitives';

const WINDOW_LABEL: Readonly<Record<DlpInvestigateWindow, string>> = {
  '1h': '1 hora',
  '24h': '24 horas',
  '7d': '7 días',
  '30d': '30 días',
};

const EMPTY_FILTERS: DlpInvestigateFilters = {
  window: '7d',
  host: null,
  detector: null,
  file: null,
  extension: null,
  sha256: null,
  directory: null,
  page: 0,
};

type FilterKey = 'host' | 'detector' | 'file' | 'extension' | 'sha256' | 'directory';
const FILTER_LABEL: Readonly<Record<FilterKey, string>> = {
  host: 'Equipo',
  detector: 'Tipo de dato',
  file: 'Archivo',
  extension: 'Extensión',
  sha256: 'SHA-256',
  directory: 'Carpeta',
};

function shortSha(value: string): string {
  return `${value.slice(0, 10)}…${value.slice(-6)}`;
}

function copy(text: string) {
  void navigator.clipboard?.writeText(text).catch(() => undefined);
}

function Ranking({
  title,
  items,
  label,
  onPick,
}: {
  title: string;
  items: ReadonlyArray<{ key: string; count: number }>;
  label?: (key: string) => string;
  onPick: (key: string) => void;
}) {
  const max = Math.max(1, ...items.map((item) => item.count));
  return (
    <div className="b89Investigate__ranking">
      <h4>{title}</h4>
      {items.length === 0 ? (
        <p className="b89Investigate__muted">Sin datos en este periodo.</p>
      ) : (
        <ol>
          {items.map((item) => (
            <li key={item.key}>
              <button
                type="button"
                onClick={() => onPick(item.key)}
                title={`Filtrar por ${item.key}`}
              >
                <span className="b89Investigate__rankLabel" data-b89-no-translate="">
                  {label ? label(item.key) : item.key}
                </span>
                <span className="b89Investigate__rankCount">
                  {item.count.toLocaleString('es-PE')}
                </span>
                <span
                  className="b89Investigate__rankBar"
                  style={{ width: `${(item.count / max) * 100}%` }}
                />
              </button>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function Timeline({ points }: { points: DlpInvestigation['timeline'] }) {
  const max = Math.max(1, ...points.map((point) => point.count));
  if (points.length === 0) return null;
  return (
    <div className="b89Investigate__timeline" role="img" aria-label="Hallazgos en el tiempo">
      {points.map((point) => (
        <span
          key={point.at}
          className="b89Investigate__bar"
          data-empty={point.count === 0 ? 'true' : undefined}
          style={{ height: `${Math.max(4, (point.count / max) * 100)}%` }}
          title={`${new Date(point.at).toLocaleString('es-PE')} · ${point.count} hallazgos`}
        />
      ))}
    </div>
  );
}

function Evidence({
  hit,
  onPivot,
  onClose,
}: {
  hit: DlpInvestigateHit;
  onPivot: (patch: Partial<DlpInvestigateFilters>) => void;
  onClose: () => void;
}) {
  const rows: Array<[string, React.ReactNode]> = [
    ['Tipo de dato', hit.detector ? detectorLabel(hit.detector) : 'Sin dato'],
    ['Equipo', <span data-b89-no-translate="">{hit.host}</span>],
    ['Visto', <Timestamp iso={hit.at} focusable={false} />],
    [
      'Carpeta',
      hit.directory ? <Mono>{hit.directory}</Mono> : 'Sin dato (agente anterior a 1.4.1)',
    ],
    ['Tamaño', formatBytes(hit.sizeBytes)],
    [
      'Modificado',
      hit.modifiedAt ? <Timestamp iso={hit.modifiedAt} focusable={false} /> : 'Sin dato',
    ],
    ['Coincidencias', hit.matchCount === null ? 'Sin dato' : String(hit.matchCount)],
    ['Línea', hit.matchLine === null ? 'Sin dato' : String(hit.matchLine)],
    ['Cuarentena', hit.quarantine ?? 'No aplica'],
    [
      'Huella del secreto',
      hit.secretFingerprints.length ? (
        <>
          <Mono>{hit.secretFingerprints[0]}</Mono>
          {hit.secretFingerprints.length > 1 ? ` y ${hit.secretFingerprints.length - 1} más` : ''}
        </>
      ) : (
        'Sin dato (agente anterior a 1.5.1)'
      ),
    ],
  ];
  if (hit.egressZone) {
    rows.unshift(
      [
        'Salida',
        `${DLP_EGRESS_ZONE_LABEL[hit.egressZone] ?? hit.egressZone} · ${hit.egressAction ? (DLP_EGRESS_ACTION_LABEL[hit.egressAction] ?? hit.egressAction) : 'acción no informada'}`,
      ],
      ['Dueño del archivo', hit.fileOwner ? <Mono>{hit.fileOwner}</Mono> : 'Sin dato'],
    );
  }
  return (
    <EuiFlyout
      onClose={onClose}
      size="m"
      ownFocus
      aria-labelledby="b89-dlp-evidence-title"
      className="b89Investigate__flyout"
    >
      <EuiFlyoutHeader hasBorder>
        <span className="b89Investigate__eyebrow">
          {hit.detector ? detectorLabel(hit.detector) : 'Hallazgo DLP'}
        </span>
        <h2
          id="b89-dlp-evidence-title"
          className="b89Investigate__fileTitle"
          data-b89-no-translate=""
        >
          {hit.fileName ?? (hit.extension ? `Archivo ${hit.extension}` : 'Archivo sin nombre')}
        </h2>
        {hit.filePath && (
          <div className="b89Investigate__pathLine">
            <Mono>{hit.filePath}</Mono>
            <EuiButtonEmpty size="xs" iconType="copy" onClick={() => copy(hit.filePath ?? '')}>
              Copiar ruta
            </EuiButtonEmpty>
          </div>
        )}
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <section className="b89Investigate__evidence">
          <h3>Evidencia</h3>
          {hit.matchExcerpt ? (
            <pre className="b89Investigate__excerpt" data-b89-no-translate="">
              {hit.matchLine !== null && (
                <span className="b89Investigate__lineNo">{hit.matchLine}</span>
              )}
              {hit.matchExcerpt}
            </pre>
          ) : (
            <p className="b89Investigate__muted">
              {hit.detector === 'B89_DLP_EXACT_FILE_FINGERPRINT'
                ? 'Copia exacta de un documento protegido: coincide la huella SHA-256 del archivo completo.'
                : 'Este hallazgo no trae extracto (agente anterior a 1.4.1).'}
            </p>
          )}
          <p className="b89Investigate__note">
            El dato sensible se muestra enmascarado: RabbitDLP nunca envía el archivo ni la
            credencial en claro.
          </p>
        </section>
        <dl className="b89Investigate__facts">
          {rows.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
          {hit.sha256 && (
            <div>
              <dt>SHA-256</dt>
              <dd>
                <Mono>{hit.sha256}</Mono>{' '}
                <EuiButtonEmpty size="xs" iconType="copy" onClick={() => copy(hit.sha256 ?? '')}>
                  Copiar
                </EuiButtonEmpty>
              </dd>
            </div>
          )}
        </dl>
        <section className="b89Investigate__pivots">
          <h3>Seguir investigando</h3>
          <div>
            {hit.sha256 && (
              <EuiButton
                size="s"
                iconType="inspect"
                onClick={() =>
                  onPivot({ sha256: hit.sha256, host: null, directory: null, file: null })
                }
              >
                Este archivo en todos los equipos
              </EuiButton>
            )}
            <EuiButton
              size="s"
              iconType="desktop"
              onClick={() => onPivot({ host: hit.host, sha256: null })}
            >
              Todo en {hit.host}
            </EuiButton>
            {hit.directory && (
              <EuiButton
                size="s"
                iconType="folderOpen"
                onClick={() => onPivot({ directory: hit.directory, sha256: null })}
              >
                Esta carpeta
              </EuiButton>
            )}
            {hit.detector && (
              <EuiButton
                size="s"
                iconType="tag"
                onClick={() => onPivot({ detector: hit.detector, sha256: null })}
              >
                Este tipo de dato
              </EuiButton>
            )}
          </div>
        </section>
      </EuiFlyoutBody>
    </EuiFlyout>
  );
}

export function DlpInvestigateView({ basePath }: { basePath: string }) {
  const [filters, setFilters] = useState<DlpInvestigateFilters>(EMPTY_FILTERS);
  const [search, setSearch] = useState('');
  const [result, setResult] = useState<DlpInvestigation | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<DlpInvestigateHit | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setResult(await getDlpInvestigation(basePath, filters));
    setLoading(false);
  }, [basePath, filters]);

  useEffect(() => {
    void load();
  }, [load]);

  const apply = (patch: Partial<DlpInvestigateFilters>) => {
    setSelected(null);
    setFilters((current) => ({ ...current, ...patch, page: patch.page ?? 0 }));
  };

  const active = useMemo(
    () => (Object.keys(FILTER_LABEL) as FilterKey[]).filter((key) => filters[key]),
    [filters],
  );
  const pages = result ? Math.max(1, Math.ceil(Math.min(result.total, 1000) / result.pageSize)) : 1;

  return (
    <section className="b89Investigate" aria-label="Investigar hallazgos de RabbitDLP">
      <div className="b89Investigate__toolbar">
        <div className="b89Investigate__windows" role="group" aria-label="Periodo">
          {DLP_INVESTIGATE_WINDOWS.map((value) => (
            <button
              key={value}
              type="button"
              aria-pressed={filters.window === value}
              onClick={() => apply({ window: value })}
            >
              {WINDOW_LABEL[value]}
            </button>
          ))}
        </div>
        <form
          className="b89Investigate__search"
          onSubmit={(event) => {
            event.preventDefault();
            const value = search.trim();
            apply(
              /^[0-9a-f]{64}$/iu.test(value)
                ? { sha256: value.toLowerCase(), file: null }
                : { file: value || null },
            );
          }}
        >
          <EuiFieldSearch
            placeholder="Nombre o ruta del archivo, o SHA-256"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            fullWidth
            aria-label="Buscar archivo"
          />
          <EuiButton type="submit" fill size="s">
            Buscar
          </EuiButton>
        </form>
        <EuiButtonEmpty size="s" iconType="refresh" onClick={() => void load()} isLoading={loading}>
          Actualizar
        </EuiButtonEmpty>
      </div>

      {active.length > 0 && (
        <div className="b89Investigate__chips">
          {active.map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => apply({ [key]: null })}
              title="Quitar filtro"
            >
              <strong>{FILTER_LABEL[key]}:</strong>{' '}
              <span data-b89-no-translate="">
                {key === 'sha256'
                  ? shortSha(filters.sha256 ?? '')
                  : key === 'detector'
                    ? detectorLabel(filters.detector ?? '')
                    : filters[key]}
              </span>{' '}
              ✕
            </button>
          ))}
          <EuiButtonEmpty
            size="xs"
            onClick={() => {
              setSearch('');
              apply({ ...EMPTY_FILTERS, window: filters.window });
            }}
          >
            Limpiar filtros
          </EuiButtonEmpty>
        </div>
      )}

      {result === null ? (
        <EuiLoadingContent lines={6} />
      ) : result.readable !== 'ok' ? (
        <p className="b89Investigate__notice" role="alert">
          {result.readable === 'forbidden'
            ? 'Tu cuenta no puede leer las alertas del SIEM. Pide a la administración el acceso de lectura a wazuh-alerts.'
            : 'No se pudo consultar el SIEM. Vuelve a intentarlo en unos segundos.'}
        </p>
      ) : (
        <>
          <div className="b89Investigate__tiles">
            <div>
              <span>Hallazgos</span>
              <strong>{result.total.toLocaleString('es-PE')}</strong>
            </div>
            <div>
              <span>Archivos únicos</span>
              <strong>{result.uniqueFiles.toLocaleString('es-PE')}</strong>
            </div>
            <div>
              <span>Equipos afectados</span>
              <strong>{result.affectedHosts.toLocaleString('es-PE')}</strong>
            </div>
            <div>
              <span>Tipos de dato</span>
              <strong>{result.byDetector.length}</strong>
            </div>
          </div>
          <Timeline points={result.timeline} />
          <div className="b89Investigate__rankings">
            <Ranking title="Equipos" items={result.byHost} onPick={(host) => apply({ host })} />
            <Ranking
              title="Tipos de dato"
              items={result.byDetector}
              label={detectorLabel}
              onPick={(detector) => apply({ detector })}
            />
            <Ranking
              title="Carpetas"
              items={result.byDirectory}
              onPick={(directory) => apply({ directory })}
            />
            <Ranking
              title="Extensiones"
              items={result.byExtension}
              onPick={(extension) => apply({ extension })}
            />
          </div>

          {filters.host && (
            <DlpSecretsPanel basePath={basePath} host={filters.host} window={filters.window} />
          )}

          <div className="b89Investigate__results">
            <div className="b89Investigate__resultsHead">
              <h3>Hallazgos</h3>
              <span>
                {loading
                  ? 'Actualizando…'
                  : `${result.total.toLocaleString('es-PE')} en ${WINDOW_LABEL[filters.window]}`}
              </span>
            </div>
            {result.hits.length === 0 ? (
              <p className="b89Investigate__empty">
                No hay hallazgos con estos filtros en el periodo elegido.
              </p>
            ) : (
              <div className="b89TableScroll">
                <table className="b89Investigate__table">
                  <thead>
                    <tr>
                      <th scope="col">Cuándo</th>
                      <th scope="col">Equipo</th>
                      <th scope="col">Tipo de dato</th>
                      <th scope="col">Archivo</th>
                      <th scope="col">Evidencia</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.hits.map((hit) => (
                      <tr
                        key={hit.id}
                        onClick={() => setSelected(hit)}
                        tabIndex={0}
                        onKeyDown={(event) => {
                          if (event.key === 'Enter') setSelected(hit);
                        }}
                        data-level={hit.ruleId === '101112' ? 'high' : undefined}
                      >
                        <td>
                          <Timestamp iso={hit.at} focusable={false} />
                        </td>
                        <td data-b89-no-translate="">{hit.host}</td>
                        <td>{hit.detector ? detectorLabel(hit.detector) : 'Sin dato'}</td>
                        <td className="b89Investigate__fileCell">
                          <strong data-b89-no-translate="">
                            {hit.fileName ??
                              (hit.extension ? `Archivo ${hit.extension}` : 'Sin nombre')}
                          </strong>
                          <small data-b89-no-translate="">
                            {hit.directory ?? (hit.sha256 ? `SHA-256 ${shortSha(hit.sha256)}` : '')}
                          </small>
                        </td>
                        <td className="b89Investigate__excerptCell" data-b89-no-translate="">
                          {hit.matchExcerpt ? (
                            <code>
                              {hit.matchLine !== null ? `L${hit.matchLine} · ` : ''}
                              {hit.matchExcerpt}
                            </code>
                          ) : (
                            <span className="b89Investigate__muted">
                              {hit.detector === 'B89_DLP_EXACT_FILE_FINGERPRINT'
                                ? 'Copia exacta'
                                : '—'}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {result.total > result.pageSize && (
              <div className="b89Investigate__pager">
                <EuiButtonEmpty
                  size="s"
                  iconType="arrowLeft"
                  isDisabled={filters.page === 0}
                  onClick={() => apply({ page: filters.page - 1 })}
                >
                  Anteriores
                </EuiButtonEmpty>
                <span>
                  Página {filters.page + 1} de {pages}
                </span>
                <EuiButtonEmpty
                  size="s"
                  iconType="arrowRight"
                  iconSide="right"
                  isDisabled={filters.page + 1 >= pages}
                  onClick={() => apply({ page: filters.page + 1 })}
                >
                  Siguientes
                </EuiButtonEmpty>
              </div>
            )}
          </div>
        </>
      )}

      {selected && (
        <Evidence
          hit={selected}
          onClose={() => setSelected(null)}
          onPivot={(patch) => {
            setSearch('');
            apply({ ...patch, file: patch.file ?? null });
          }}
        />
      )}
    </section>
  );
}
