/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import {
  EuiBadge,
  EuiButtonEmpty,
  EuiCallOut,
  EuiLoadingContent,
  EuiSpacer,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import {
  AtlassianActivity,
  AtlassianCount,
  AtlassianEvent,
  AtlassianRuleCount,
  ATLASSIAN_DAYS,
  JIRA_KIND_LABEL,
  collectorState,
} from '../../common';
import { fetchAtlassianActivity } from '../api/atlassian';
import { B89Page } from './console_context';
import { formatNumber } from './overview_parts';
import { ErrorCallout, HealthMark, Mono, relativeTime, useAsync } from './primitives';

const BB_COLOR = '#e7664c';
const JIRA_PRIV_COLOR = '#9170b8';
const JIRA_COLOR = '#6092c0';

const WHEN = new Intl.DateTimeFormat('es-PE', {
  day: '2-digit',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  timeZone: 'America/Lima',
});

const SOURCE_LABEL = { bitbucket: 'Bitbucket', jira: 'Jira' } as const;

const GAP_LABEL: Record<string, string> = {
  workspace_permissions: 'administradores del workspace',
  branch_restrictions: 'protecciones de rama',
  webhooks: 'webhooks',
  deploy_keys: 'llaves de despliegue',
};

function discoverHref(basePath: string, kql: string): string {
  const query = kql.replace(/'/gu, "!'");
  return `${basePath}/app/data-explorer/discover#?_g=(time:(from:now-${ATLASSIAN_DAYS}d,to:now))&_q=(query:(language:kuery,query:'${encodeURIComponent(query)}'))`;
}

function LevelBadge({ level }: { level: number }) {
  const color = level >= 12 ? 'danger' : level >= 10 ? '#e7664c' : level >= 7 ? 'warning' : 'hollow';
  const label = level >= 12 ? 'Crítica' : level >= 10 ? 'Alta' : level >= 7 ? 'Media' : 'Baja';
  return (
    <EuiToolTip content={`Nivel Wazuh ${level}`}>
      <EuiBadge color={color}>{label}</EuiBadge>
    </EuiToolTip>
  );
}

function Kpi({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: number | null;
  sub: string;
  tone?: 'danger' | 'ok';
}) {
  return (
    <div className={`b89Kpi${tone ? ` b89AtlKpi--${tone}` : ''}`}>
      <span className="b89Kpi__label">{label}</span>
      <span className="b89Kpi__value b89Tabular">
        {value === null ? <span className="b89Kpi__pending">—</span> : formatNumber(value)}
      </span>
      <span className="b89Kpi__sub">{sub}</span>
    </div>
  );
}

/** Barra de cumplimiento: ramas principales protegidas frente a sin protección. */
function ProtectionBar({ activity }: { activity: AtlassianActivity }) {
  const posture = activity.posture;
  const protectedCount = posture?.mainProtected ?? null;
  const unprotected = posture?.mainUnprotected ?? null;
  if (protectedCount === null || unprotected === null)
    return <p className="b89NightTop__empty">Sin medición de protecciones de rama todavía.</p>;
  const total = protectedCount + unprotected;
  const pct = total ? Math.round((protectedCount / total) * 100) : 0;
  return (
    <div className="b89AtlProtection">
      <div className="b89AtlProtection__head">
        <strong className="b89Tabular">{pct}%</strong>
        <span>
          de las ramas principales exige revisión o restringe el push ({formatNumber(protectedCount)} de{' '}
          {formatNumber(total)}).
        </span>
      </div>
      <div
        className="b89AtlProtection__bar"
        role="img"
        aria-label={`${protectedCount} protegidas, ${unprotected} sin protección`}
      >
        <span className="b89AtlProtection__ok" style={{ flexGrow: protectedCount }} />
        <span className="b89AtlProtection__bad" style={{ flexGrow: unprotected }} />
      </div>
      {activity.unprotectedRepos.length > 0 && (
        <>
          <EuiSpacer size="s" />
          <EuiText size="xs" color="subdued">
            <p>Sin protección (últimas 24 h):</p>
          </EuiText>
          <div className="b89AtlChips">
            {activity.unprotectedRepos.map((repo) => (
              <EuiBadge key={repo} color="hollow">
                {repo}
              </EuiBadge>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

function TopList({
  title,
  hint,
  items,
  color,
  empty,
  label,
  hrefOf,
}: {
  title: string;
  hint: string;
  items: readonly AtlassianCount[];
  color: string;
  empty: string;
  label?: (key: string) => string;
  hrefOf?: (key: string) => string;
}) {
  const max = Math.max(1, ...items.map((item) => item.count));
  return (
    <section className="b89Panel b89NightTop" aria-label={title}>
      <EuiTitle size="xs">
        <h3>{title}</h3>
      </EuiTitle>
      <EuiText size="xs" color="subdued">
        <p>{hint}</p>
      </EuiText>
      <EuiSpacer size="s" />
      {items.length === 0 ? (
        <p className="b89NightTop__empty">{empty}</p>
      ) : (
        <ol className="b89NightTop__list">
          {items.map((item) => {
            const name = label ? label(item.key) : item.key;
            return (
              <li key={item.key}>
                {hrefOf ? (
                  <a href={hrefOf(item.key)} title="Ver los eventos en Explorar">
                    <Mono>{name}</Mono>
                  </a>
                ) : (
                  <Mono>{name}</Mono>
                )}
                <span className="b89NightTop__bar" aria-hidden="true">
                  <span style={{ width: `${(item.count / max) * 100}%`, background: color }} />
                </span>
                <strong className="b89Tabular">{formatNumber(item.count)}</strong>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

function RuleBreakdown({ rules, basePath }: { rules: readonly AtlassianRuleCount[]; basePath: string }) {
  if (rules.length === 0)
    return <p className="b89NightTop__empty">Ninguna política disparó en {ATLASSIAN_DAYS} días.</p>;
  const max = Math.max(1, ...rules.map((rule) => rule.count));
  return (
    <ol className="b89AtlRules">
      {rules.map((rule) => (
        <li key={rule.key}>
          <LevelBadge level={rule.level} />
          <span className="b89AtlRules__source">{SOURCE_LABEL[rule.source]}</span>
          <a className="b89AtlRules__text" href={discoverHref(basePath, `rule.id:${rule.key}`)} title={rule.description}>
            {rule.description.replace(/^B89 (Bitbucket|Jira): /u, '').replace(/\$\([^)]*\)/gu, '…')}
          </a>
          <span className="b89NightTop__bar" aria-hidden="true">
            <span style={{ width: `${(rule.count / max) * 100}%`, background: rule.source === 'jira' ? JIRA_PRIV_COLOR : BB_COLOR }} />
          </span>
          <strong className="b89Tabular">{formatNumber(rule.count)}</strong>
        </li>
      ))}
    </ol>
  );
}

function RecentTable({ events, basePath }: { events: readonly AtlassianEvent[]; basePath: string }) {
  if (events.length === 0)
    return <p className="b89NightTop__empty">Sin eventos de nivel 5 o más en {ATLASSIAN_DAYS} días.</p>;
  return (
    <div className="b89AtlTable" role="region" aria-label="Lo último que pasó" tabIndex={0}>
      <table>
        <thead>
          <tr>
            <th scope="col">Cuándo (Lima)</th>
            <th scope="col">Severidad</th>
            <th scope="col">Origen</th>
            <th scope="col">Qué pasó</th>
            <th scope="col">Repositorio / objeto</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id || `${event.at}-${event.ruleId}`}>
              <td className="b89Tabular">
                <EuiToolTip content={relativeTime(event.at)}>
                  <span>{WHEN.format(new Date(event.at))}</span>
                </EuiToolTip>
              </td>
              <td>
                <LevelBadge level={event.level} />
              </td>
              <td>{SOURCE_LABEL[event.source]}</td>
              <td>
                <a
                  href={discoverHref(basePath, event.id ? `_id:"${event.id}"` : `rule.id:${event.ruleId}`)}
                  title="Abrir el evento completo en Explorar"
                >
                  {event.description.replace(/^B89 (Bitbucket|Jira): /u, '')}
                </a>
              </td>
              <td>{event.subject ? <Mono>{event.subject}</Mono> : '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ProviderActivityView({ source, basePath }: { source: 'jira' | 'bitbucket'; basePath: string }) {
  const activity = useAsync(() => fetchAtlassianActivity(basePath, undefined, source), [basePath, source]);
  const data = activity.data;
  const bb = source === 'bitbucket';
  const collector = data?.collectors.find((item) => item.source === source);
  const health = collectorState(collector, bb ? 60 : 10);
  const posture = data?.posture;
  return (
    <B89Page title={SOURCE_LABEL[source]} description={bb ? 'Exposición del código y cambios en los repositorios.' : 'Cambios de privilegios y auditoría administrativa.'}
      actions={<EuiButtonEmpty iconType="refresh" onClick={activity.reload} isLoading={activity.loading}>Actualizar</EuiButtonEmpty>}>
      {activity.error ? <ErrorCallout error={activity.error} onRetry={activity.reload} />
        : activity.loading && !data ? <EuiLoadingContent lines={5} />
        : data?.readable === 'forbidden' ? <EuiCallOut title="Tu rol requiere acceso de lectura a los eventos" color="warning" />
        : data?.readable !== 'ok' ? <ErrorCallout error={new Error('indexer')} onRetry={activity.reload} />
        : <>
          <div className="b89ProviderStatus">
            <img src={`${basePath}/ui/b89/${source}.svg`} width="36" height="36" alt="" />
            <HealthMark tone={health.tone} label={health.label} />
            {collector?.lastRunAt && <span>Última lectura {relativeTime(collector.lastRunAt)}</span>}
            <EuiButtonEmpty size="s" href={discoverHref(basePath, `rule.groups: "${source}"`)}>Explorar eventos · {ATLASSIAN_DAYS} días</EuiButtonEmpty>
          </div>
          <div className="b89AtlRow">
            <Kpi label={bb ? 'Repositorios públicos' : 'Cambios de privilegio'} value={bb ? posture?.publicRepos ?? null : data.totals.jiraPrivilege} sub={bb ? 'Última lectura de postura' : 'Últimos 30 días'} />
            <Kpi label={bb ? 'Ramas principales sin protección' : 'Registros de auditoría'} value={bb ? posture?.mainUnprotected ?? null : data.totals.jiraAudit} sub={bb ? 'Última lectura de postura' : 'Últimos 30 días'} />
          </div>
          <EuiSpacer size="m" />
          <section className="b89Panel" aria-labelledby="b89-provider-alerts">
            <h2 id="b89-provider-alerts">Alertas recientes de {SOURCE_LABEL[source]}</h2>
            <p>Hasta 25 alertas Wazuh de nivel 5 o superior en los últimos 30 días. Abre la descripción para investigar el evento.</p>
            <RecentTable events={data.recent.filter(event => event.source === source)} basePath={basePath} />
            <EuiButtonEmpty size="s" href={`${basePath}/app/b89-alerts?q=${source}`}>Buscar {SOURCE_LABEL[source]} en la cola SOC</EuiButtonEmpty>
          </section>
          <EuiSpacer size="m" />
          {bb && !!posture?.coverageGaps.length && <EuiCallOut color="warning" title="Cobertura parcial"><p>{posture.coverageGaps.map(key => GAP_LABEL[key] ?? key).join(', ')}</p></EuiCallOut>}
          <div className="b89AtlRow">
            {bb ? <section className="b89Panel"><h2>Protección de ramas principales</h2><ProtectionBar activity={data} /></section>
              : <TopList title="Auditoría por tipo" hint="Distribución de registros en 30 días" items={data.jiraKinds} color={JIRA_COLOR} empty="Sin registros en el periodo." label={key => JIRA_KIND_LABEL[key] ?? key} />}
            <TopList title={bb ? 'Repositorios con cambios de riesgo' : 'Autores de cambios de privilegio'} hint="Eventos en los últimos 30 días" items={bb ? data.topRepos : data.topJiraAuthors} color={bb ? BB_COLOR : JIRA_PRIV_COLOR} empty="Sin eventos en el periodo." />
          </div>
          <EuiSpacer size="m" />
          <section className="b89Panel"><h2>Reglas activadas en 30 días</h2>
            <RuleBreakdown rules={data.byRule.filter(rule => rule.source === source)} basePath={basePath} />
          </section>
        </>}
    </B89Page>
  );
}
