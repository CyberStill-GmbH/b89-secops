/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import {
  EuiAccordion,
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
  AtlassianDay,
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

const DAY = new Intl.DateTimeFormat('es-PE', { day: '2-digit', month: 'short', timeZone: 'America/Lima' });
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

/** Políticas activas (wazuh/provider-ingestion/rules/b89_atlassian_rules.xml) y qué hacer. */
const POLICIES: ReadonlyArray<{
  rule: string;
  level: number;
  source: 'bitbucket' | 'jira';
  what: string;
  respond: string;
}> = [
  { rule: '102032', level: 12, source: 'bitbucket', what: 'Repositorio privado pasa a público', respond: 'Volverlo privado ya; revisar si expuso secretos y rotarlos.' },
  { rule: '102033', level: 10, source: 'bitbucket', what: 'Repositorio creado como público', respond: 'Confirmar con el dueño que es código abierto aprobado.' },
  { rule: '102044', level: 12, source: 'bitbucket', what: 'Protecciones quitadas en 3+ repos en 15 min', respond: 'Tratar como cuenta comprometida: revisar admins y sesiones.' },
  { rule: '102045', level: 13, source: 'bitbucket', what: 'Borrado masivo (5+ repos en 1 h)', respond: 'Incidente: suspender la cuenta y restaurar desde respaldo.' },
  { rule: '102039', level: 10, source: 'bitbucket', what: 'Nuevo administrador del workspace', respond: 'Verificar la alta con el responsable; si no hay ticket, revertir.' },
  { rule: '102034', level: 9, source: 'bitbucket', what: 'Se quita la protección de la rama principal', respond: 'Restaurar la regla y revisar los commits directos posteriores.' },
  { rule: '102041', level: 9, source: 'bitbucket', what: 'Repositorio eliminado', respond: 'Confirmar que fue planificado.' },
  { rule: '102038', level: 8, source: 'bitbucket', what: 'Llave de despliegue nueva', respond: 'Validar a qué sistema pertenece.' },
  { rule: '102036', level: 7, source: 'bitbucket', what: 'Webhook nuevo hacia un host', respond: 'Confirmar que el destino es un servicio conocido.' },
  { rule: '102035', level: 5, source: 'bitbucket', what: 'Rama principal sin revisión ni restricción (diario)', respond: 'Exigir PR con aprobación y bloquear push directo.' },
  { rule: '102043', level: 5, source: 'bitbucket', what: 'Cobertura incompleta (permiso faltante)', respond: 'Dar al token permiso de lectura de administración.' },
  { rule: '102052', level: 10, source: 'jira', what: 'Privilegio de administrador concedido', respond: 'Verificar la alta; si no hay ticket, revertir.' },
  { rule: '102059', level: 12, source: 'jira', what: '10+ cambios de privilegio del mismo autor en 15 min', respond: 'Tratar como cuenta comprometida.' },
  { rule: '102055', level: 9, source: 'jira', what: 'Proyecto eliminado o archivado', respond: 'Confirmar que fue planificado.' },
  { rule: '102053', level: 8, source: 'jira', what: 'Cambio de permiso global', respond: 'Revisar quién gana acceso.' },
  { rule: '102058', level: 7, source: 'jira', what: 'App instalada o cambiada', respond: 'Validar el proveedor y los permisos de la app.' },
  { rule: '102054', level: 6, source: 'jira', what: 'Esquema de permisos modificado', respond: 'Revisar el cambio con el dueño del proyecto.' },
  { rule: '102056', level: 6, source: 'jira', what: 'Seguridad de incidencias modificada', respond: 'Revisar qué incidencias quedan visibles.' },
];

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

/** Qué pasa ahora, en una frase. */
function phaseOf(activity: AtlassianActivity | undefined): {
  tone: 'success' | 'warning' | 'danger' | 'primary';
  title: string;
  text: string;
} {
  if (!activity) return { tone: 'primary', title: 'Cargando…', text: '' };
  const [bb, jira] = activity.collectors;
  const states = [collectorState(bb, 60), collectorState(jira, 10)];
  if (states.every((state) => state.label === 'Sin conectar') && activity.days.every((d) => d.bitbucketRisk + d.jiraPrivilege + d.jiraOther === 0))
    return {
      tone: 'primary',
      title: 'Sin conectar',
      text: 'Aún no llegan datos de Bitbucket ni de Jira. Se activan solos cuando el host tenga las credenciales (BITBUCKET_* y JIRA_* en services.env) y se reinstalen los collectors.',
    };
  if (states.some((state) => state.tone === 'fail'))
    return {
      tone: 'danger',
      title: 'Un collector falla',
      text: 'Revisa la cadena de abajo: una credencial rechazada o una falla deja ese producto sin vigilancia.',
    };
  const critical = activity.recent.filter((event) => event.level >= 12).length;
  if (critical > 0)
    return {
      tone: 'danger',
      title: `${critical} evento${critical === 1 ? '' : 's'} crítico${critical === 1 ? '' : 's'} reciente${critical === 1 ? '' : 's'}`,
      text: 'Código expuesto, borrado masivo o una ráfaga de cambios de privilegio. Revisa la tabla «Lo último que pasó».',
    };
  if (states.some((state) => state.tone === 'warn') || (activity.posture?.coverageGaps.length ?? 0) > 0)
    return {
      tone: 'warning',
      title: 'Vigilando con huecos',
      text: 'Un collector va atrasado o la credencial no puede leer todo. Abajo ves qué falta.',
    };
  return {
    tone: 'success',
    title: 'Vigilando',
    text: 'Bitbucket se revisa cada hora y Jira cada 10 minutos. Cada cambio de riesgo genera una alerta en la cola.',
  };
}

function Chain({ activity }: { activity: AtlassianActivity }) {
  const [bb, jira] = activity.collectors;
  const steps = [
    {
      title: 'Bitbucket · postura (cada hora)',
      state: collectorState(bb, 60),
      detail: bb?.lastRunAt
        ? `Última lectura ${relativeTime(bb.lastRunAt)}${activity.posture?.workspace ? ` · workspace ${activity.posture.workspace}` : ''}.`
        : 'Sin latido del collector todavía.',
    },
    {
      title: 'Jira · auditoría (cada 10 min)',
      state: collectorState(jira, 10),
      detail: jira?.lastRunAt
        ? `Última lectura ${relativeTime(jira.lastRunAt)}${jira.lastEventAt ? `; último registro ${relativeTime(jira.lastEventAt)}` : ''}.`
        : 'Sin latido del collector todavía.',
    },
    {
      title: 'Cobertura de permisos',
      state:
        !activity.posture
          ? { tone: 'neutral' as const, label: 'Sin medir' }
          : activity.posture.coverageGaps.length
            ? { tone: 'warn' as const, label: 'Incompleta' }
            : { tone: 'ok' as const, label: 'Completa' },
      detail: activity.posture?.coverageGaps.length
        ? `No puede leer: ${activity.posture.coverageGaps.map((gap) => GAP_LABEL[gap] ?? gap).join(', ')}.`
        : 'Repos, ramas, webhooks, llaves y admins.',
    },
    {
      title: `Políticas activas (${POLICIES.length})`,
      state: { tone: 'ok' as const, label: 'Cargadas' },
      detail: `${formatNumber(activity.totals.high)} alertas de riesgo en ${ATLASSIAN_DAYS} días.`,
    },
  ];
  return (
    <ol className="b89NightChain" aria-label="Estado de la vigilancia de Bitbucket y Jira">
      {steps.map((step) => (
        <li key={step.title} className={`b89NightChain__step b89NightChain__step--${step.state.tone}`}>
          <span className="b89NightChain__title">{step.title}</span>
          <HealthMark tone={step.state.tone} label={step.state.label} />
          <span className="b89NightChain__detail">{step.detail}</span>
        </li>
      ))}
    </ol>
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

function DailyChart({ days }: { days: readonly AtlassianDay[] }) {
  const total = (day: AtlassianDay) => day.bitbucketRisk + day.jiraPrivilege + day.jiraOther;
  const max = Math.max(1, ...days.map(total));
  if (days.every((day) => total(day) === 0))
    return <p className="b89Trend__empty">Sin actividad de Bitbucket ni de Jira en {ATLASSIAN_DAYS} días.</p>;
  return (
    <div className="b89NightChart">
      <ul className="b89NightChart__legend" aria-label="Leyenda">
        <li>
          <span style={{ background: BB_COLOR }} /> Bitbucket: cambios de riesgo
        </li>
        <li>
          <span style={{ background: JIRA_PRIV_COLOR }} /> Jira: cambios de privilegio
        </li>
        <li>
          <span style={{ background: JIRA_COLOR }} /> Jira: resto de la auditoría
        </li>
      </ul>
      <div className="b89NightChart__plot" role="list" aria-label={`Actividad por día, ${ATLASSIAN_DAYS} días`}>
        <span className="b89Trend__max b89Tabular" aria-hidden="true">
          {formatNumber(max)}
        </span>
        {days.map((day, index) => {
          const summary = `${DAY.format(new Date(day.at))}: ${day.bitbucketRisk} de Bitbucket, ${day.jiraPrivilege} de privilegio en Jira, ${day.jiraOther} de auditoría de Jira`;
          return (
            <div key={day.at} role="listitem" className="b89NightChart__column">
              <EuiToolTip content={summary} position="top" display="block">
                <div
                  className="b89NightChart__stack"
                  tabIndex={0}
                  aria-label={summary}
                  style={{ height: `${(total(day) / max) * 100}%` }}
                >
                  {day.bitbucketRisk > 0 && <span style={{ flexGrow: day.bitbucketRisk, background: BB_COLOR }} />}
                  {day.jiraPrivilege > 0 && <span style={{ flexGrow: day.jiraPrivilege, background: JIRA_PRIV_COLOR }} />}
                  {day.jiraOther > 0 && <span style={{ flexGrow: day.jiraOther, background: JIRA_COLOR }} />}
                </div>
              </EuiToolTip>
              {index % 7 === 0 && (
                <span className="b89Trend__tick" aria-hidden="true">
                  {DAY.format(new Date(day.at))}
                </span>
              )}
            </div>
          );
        })}
      </div>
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

/** «Bitbucket y Jira»: postura del código, auditoría de administración y políticas activas. */
export function AtlassianView({ basePath }: { basePath: string }) {
  const activity = useAsync(() => fetchAtlassianActivity(basePath), [basePath]);
  const data = activity.data ?? undefined;
  const readable = data?.readable === 'ok';
  const phase = phaseOf(readable ? data : undefined);
  const posture = readable ? data?.posture ?? null : null;

  return (
    <B89Page
      title="Bitbucket y Jira"
      description="Quién cambia la seguridad del código y de la administración: repos que se vuelven públicos, ramas sin protección, admins nuevos, llaves, webhooks y cambios de permisos en Jira."
      actions={
        <EuiButtonEmpty iconType="refresh" size="s" onClick={activity.reload} isLoading={activity.loading}>
          Actualizar
        </EuiButtonEmpty>
      }
    >
      {activity.loading && !data ? (
        <EuiLoadingContent lines={6} />
      ) : activity.error ? (
        <ErrorCallout error={activity.error} onRetry={activity.reload} />
      ) : data?.readable === 'forbidden' ? (
        <EuiCallOut color="warning" title="Tu rol no puede leer las alertas de Bitbucket y Jira" size="s">
          <p>Se necesita lectura de wazuh-alerts-*.</p>
        </EuiCallOut>
      ) : data?.readable === 'error' || !data ? (
        <ErrorCallout error={new Error('indexer')} onRetry={activity.reload} />
      ) : (
        <>
          <EuiCallOut
            color={phase.tone}
            iconType={phase.tone === 'success' ? 'check' : phase.tone === 'danger' ? 'alert' : 'clock'}
            title={phase.title}
          >
            {phase.text && <p>{phase.text}</p>}
          </EuiCallOut>
          <EuiSpacer size="m" />
          <Chain activity={data} />
          <EuiSpacer size="l" />

          <div className="b89KpiRow">
            <Kpi label="Repositorios" value={posture?.repos ?? null} sub={posture ? `Workspace ${posture.workspace}` : 'Sin lectura de postura'} />
            <Kpi
              label="Repos públicos"
              value={posture?.publicRepos ?? null}
              sub="Visibles en Internet"
              tone={posture?.publicRepos ? 'danger' : undefined}
            />
            <Kpi
              label="Rama principal sin protección"
              value={posture?.mainUnprotected ?? null}
              sub="Sin revisión obligatoria ni push restringido"
              tone={posture?.mainUnprotected ? 'danger' : posture ? 'ok' : undefined}
            />
            <Kpi
              label="Admins del workspace"
              value={posture?.admins ?? null}
              sub={posture && posture.admins === null ? 'La credencial no puede leerlos' : 'Con control total'}
            />
            <Kpi
              label={`Cambios de privilegio en Jira (${ATLASSIAN_DAYS} d)`}
              value={data.totals.jiraPrivilege}
              sub={`${formatNumber(data.totals.jiraAudit)} registros de auditoría en total`}
            />
            <Kpi
              label={`Alertas de riesgo (${ATLASSIAN_DAYS} d)`}
              value={data.totals.high}
              sub="Nivel 7 o más, en la cola de alertas"
              tone={data.totals.high ? 'danger' : 'ok'}
            />
          </div>
          <EuiSpacer size="l" />

          <div className="b89AtlRow">
            <section className="b89Panel" aria-labelledby="b89-atl-protection">
              <EuiTitle size="s">
                <h2 id="b89-atl-protection">Protección de la rama principal</h2>
              </EuiTitle>
              <EuiSpacer size="s" />
              <ProtectionBar activity={data} />
              {posture && (
                <EuiText size="xs" color="subdued">
                  <p>
                    {formatNumber(posture.webhooks ?? 0)} webhooks y {formatNumber(posture.deployKeys ?? 0)} llaves de
                    despliegue vigiladas · medido {relativeTime(posture.at)}.
                  </p>
                </EuiText>
              )}
            </section>
            <section className="b89Panel" aria-labelledby="b89-atl-rules">
              <EuiTitle size="s">
                <h2 id="b89-atl-rules">Qué políticas dispararon ({ATLASSIAN_DAYS} días)</h2>
              </EuiTitle>
              <EuiSpacer size="s" />
              <RuleBreakdown rules={data.byRule} basePath={basePath} />
            </section>
          </div>
          <EuiSpacer size="l" />

          <section className="b89Panel" aria-labelledby="b89-atl-chart">
            <EuiTitle size="s">
              <h2 id="b89-atl-chart">Actividad por día ({ATLASSIAN_DAYS} días, hora de Lima)</h2>
            </EuiTitle>
            <EuiText size="xs" color="subdued">
              <p>Picos en rojo o morado son cambios que debilitan controles o dan privilegios: revisa ese día.</p>
            </EuiText>
            <EuiSpacer size="m" />
            <DailyChart days={data.days} />
          </section>
          <EuiSpacer size="l" />

          <div className="b89AtlTriple">
            <TopList
              title="Repos con más cambios de riesgo"
              hint="Nivel 5 o más. Clic para ver sus eventos."
              items={data.topRepos}
              color={BB_COLOR}
              empty="Ninguno en 30 días."
              hrefOf={(repo) => discoverHref(basePath, `data.bitbucket.repo.name:"${repo}"`)}
            />
            <TopList
              title="Quién cambia privilegios en Jira"
              hint="ID de cuenta Atlassian del autor."
              items={data.topJiraAuthors}
              color={JIRA_PRIV_COLOR}
              empty="Nadie en 30 días."
              hrefOf={(author) => discoverHref(basePath, `data.jira.audit.author_id:"${author}"`)}
            />
            <TopList
              title="Auditoría de Jira por tipo"
              hint="Vocabulario normalizado por B89."
              items={data.jiraKinds}
              color={JIRA_COLOR}
              empty="Sin registros en 30 días."
              label={(kind) => JIRA_KIND_LABEL[kind] ?? kind}
              hrefOf={(kind) => discoverHref(basePath, `data.jira.audit.kind:${kind}`)}
            />
          </div>
          <EuiSpacer size="l" />

          <section className="b89Panel" aria-labelledby="b89-atl-recent">
            <EuiTitle size="s">
              <h2 id="b89-atl-recent">Lo último que pasó</h2>
            </EuiTitle>
            <EuiText size="xs" color="subdued">
              <p>Los 25 eventos más recientes de nivel 5 o más. Los de nivel 7 o más también están en la cola de alertas.</p>
            </EuiText>
            <EuiSpacer size="s" />
            <RecentTable events={data.recent} basePath={basePath} />
          </section>
          <EuiSpacer size="l" />

          <EuiAccordion id="b89-atl-policies" buttonContent={`Políticas activas (${POLICIES.length}) y cómo responder`}>
            <EuiSpacer size="s" />
            <div className="b89AtlTable" role="region" aria-label="Políticas activas" tabIndex={0}>
              <table>
                <thead>
                  <tr>
                    <th scope="col">Regla</th>
                    <th scope="col">Severidad</th>
                    <th scope="col">Origen</th>
                    <th scope="col">Detecta</th>
                    <th scope="col">Qué hacer</th>
                  </tr>
                </thead>
                <tbody>
                  {POLICIES.map((policy) => (
                    <tr key={policy.rule}>
                      <td>
                        <Mono>{policy.rule}</Mono>
                      </td>
                      <td>
                        <LevelBadge level={policy.level} />
                      </td>
                      <td>{SOURCE_LABEL[policy.source]}</td>
                      <td>{policy.what}</td>
                      <td>{policy.respond}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <EuiSpacer size="s" />
            <EuiText size="xs" color="subdued">
              <p>
                Bitbucket se mide por diferencia entre lecturas: B89 ve el cambio, no a su autor (eso requiere
                Atlassian Guard). Jira sí registra el autor y la IP.
              </p>
            </EuiText>
          </EuiAccordion>
        </>
      )}
    </B89Page>
  );
}
