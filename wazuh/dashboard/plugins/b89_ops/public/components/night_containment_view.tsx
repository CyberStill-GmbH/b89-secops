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
import { NightActivity, NightHour, NightTopIp, TRAFFIC_APP_PATH, isNightHour } from '../../common';
import {
  NightContainmentResponse,
  fetchNightActivity,
  getNightContainment,
} from '../api/cloudflare_night_containment';
import { B89Page, useConsole } from './console_context';
import { NightLeasesSection } from './cloudflare_night_containment_panel';
import { formatNumber } from './overview_parts';
import { ErrorCallout, HealthMark, Mono, relativeTime, useAsync } from './primitives';

type Tone = 'ok' | 'warn' | 'fail' | 'neutral' | 'info';

const PROBLEM_TEXT: Record<string, string> = {
  CLOUDFLARE_CONTAINMENT_WAF_NOT_READY:
    'La regla WAF de b89.io falta, está apagada o no usa las dos listas.',
  CLOUDFLARE_CONTAINMENT_EXCLUSION_CATEGORIES_INCOMPLETE:
    'Faltan exclusiones de clientes, proveedores o admin en b89_no_auto_block.',
  CLOUDFLARE_CONTAINMENT_EXCLUSIONS_INVALID:
    'La lista de exclusiones está vacía o tiene entradas inválidas.',
  CLOUDFLARE_CONTAINMENT_LIST_INVALID: 'Una de las listas de Cloudflare no existe o no es de IPs.',
  CLOUDFLARE_CONTAINMENT_TEMP_LIST_INVALID:
    'La lista b89_night_auto_block tiene entradas inválidas.',
  CLOUDFLARE_CONTAINMENT_PROVIDER_ERROR: 'Cloudflare no respondió a la verificación.',
};

const CATEGORY_LABEL: Record<string, string> = {
  customer: 'clientes',
  provider: 'proveedores',
  admin: 'admin',
  payment: 'pagos',
  scanner: 'escáneres',
  other: 'sin categoría',
};

const DAY = new Intl.DateTimeFormat('es-PE', {
  weekday: 'short',
  day: '2-digit',
  timeZone: 'America/Lima',
});
const HOUR = new Intl.DateTimeFormat('es-PE', {
  weekday: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  timeZone: 'America/Lima',
});

function trafficHref(basePath: string, ip: string): string {
  return `${basePath}${TRAFFIC_APP_PATH}?r=7d&ip=${encodeURIComponent(ip)}`;
}

/** Qué pasa ahora, en una frase, y con qué tono. */
export function phaseOf(
  data: NightContainmentResponse | undefined,
  activity: NightActivity | undefined,
): { tone: 'success' | 'warning' | 'danger' | 'primary'; title: string; text: string } {
  if (!data) return { tone: 'primary', title: 'Cargando estado…', text: '' };
  if (!data.enabled)
    return {
      tone: 'primary',
      title: 'Apagada',
      text: 'No se bloquea ninguna IP automáticamente. Las gráficas muestran lo que se habría bloqueado.',
    };
  if (data.checks && !data.checks.ready)
    return {
      tone: 'danger',
      title: 'Encendida, pero bloqueada por un control',
      text:
        (data.checks.problem && PROBLEM_TEXT[data.checks.problem]) ||
        'Un control de Cloudflare falla; la contención no actúa hasta corregirlo.',
    };
  if (
    !data.checks?.ready ||
    activity?.readable !== 'ok' ||
    !activity?.logpush ||
    ['forbidden', 'error'].includes(activity.logpush.status)
  )
    return {
      tone: 'warning',
      title: 'Estado sin verificar',
      text: 'La consola necesita verificar el tráfico HTTP, las alertas y los controles de Cloudflare.',
    };
  if (activity.logpush.status !== 'recent')
    return {
      tone: 'warning',
      title:
        activity.logpush.status === 'stale'
          ? 'Última petición hace más de 15 min'
          : 'Esperando tráfico HTTP de b89.io',
      text: 'B89 busca peticiones HTTP de Logpush en el índice de tráfico. La contención evalúa cada alerta nueva de la regla 101517.',
    };
  return {
    tone: 'success',
    title: 'Vigilando',
    text: 'Logs en tiempo real, regla WAF y exclusiones verificadas. De 20:00 a 08:00 bloquea solo las IP que escanean rutas sensibles.',
  };
}

function Chain({
  data,
  activity,
}: {
  data: NightContainmentResponse | undefined;
  activity: NightActivity | undefined;
}) {
  const delivery = activity?.logpush;
  let logpush: [Tone, string, string] = [
    'neutral',
    'Sin lectura',
    'No se pudo verificar el índice de tráfico.',
  ];
  if (delivery?.status === 'forbidden')
    logpush = ['neutral', 'Sin acceso', 'Tu rol necesita acceso de lectura al índice de tráfico.'];
  if (delivery?.status === 'recent' || delivery?.status === 'stale')
    logpush = [
      delivery.status === 'recent' ? 'ok' : 'warn',
      delivery.status === 'recent' ? 'Llegan' : 'Sin tráfico reciente',
      formatNumber(delivery.events24h) +
        ' peticiones en 24 h. Última ' +
        relativeTime(delivery.lastAt) +
        '.',
    ];
  if (delivery?.status === 'empty')
    logpush = [
      'warn',
      'Sin datos en 24 h',
      'No se han observado peticiones HTTP de Logpush para esta zona.',
    ];
  const checks = data?.checks;
  const waf: [Tone, string, string] = !data?.enabled
    ? ['neutral', 'Sin verificar', 'Se verifica cuando la contención está encendida.']
    : checks?.problem === 'CLOUDFLARE_CONTAINMENT_WAF_NOT_READY'
      ? ['fail', 'Revisar', PROBLEM_TEXT.CLOUDFLARE_CONTAINMENT_WAF_NOT_READY]
      : checks?.ready
        ? ['ok', 'Activa', 'Bloquea b89_night_auto_block salvo b89_no_auto_block.']
        : ['warn', 'Sin verificar', 'Cloudflare no confirmó la regla.'];
  const categories = Object.entries(checks?.exclusionsByCategory ?? {})
    .filter(([, count]) => count > 0)
    .map(([category, count]) => `${count} ${CATEGORY_LABEL[category] ?? category}`);
  const exclusions: [Tone, string, string] = !data?.enabled
    ? ['neutral', 'Sin verificar', 'Se verifica cuando la contención está encendida.']
    : checks?.ready
      ? ['ok', 'Cargadas', categories.join(' · ') || 'Lista verificada.']
      : checks?.problem?.includes('EXCLUSION')
        ? ['fail', 'Revisar', PROBLEM_TEXT[checks.problem] ?? 'Revisar exclusiones.']
        : ['warn', 'Sin verificar', categories.join(' · ') || 'Cloudflare no confirmó la lista.'];
  const steps: Array<{ title: string; state: [Tone, string, string] }> = [
    { title: '1. Logs HTTP en tiempo real (Logpush)', state: logpush },
    {
      title: '2. Detección (regla 101517 → B89)',
      state: data?.enabled
        ? ['info', 'Configurada', '15+ sondeos a rutas sensibles en 2 min desde una IP.']
        : ['neutral', 'Apagada', 'Wazuh no envía la alerta mientras la contención esté apagada.'],
    },
    { title: '3. Regla WAF en b89.io', state: waf },
    { title: '4. Exclusiones (nunca se bloquean)', state: exclusions },
  ];
  return (
    <ol className="b89NightChain" aria-label="Cadena de la contención nocturna">
      {steps.map((step) => (
        <li
          key={step.title}
          className={`b89NightChain__step b89NightChain__step--${step.state[0]}`}
        >
          <span className="b89NightChain__title">{step.title}</span>
          <HealthMark tone={step.state[0]} label={step.state[1]} />
          <span className="b89NightChain__detail">{step.state[2]}</span>
        </li>
      ))}
    </ol>
  );
}

function Kpi({ label, value, sub }: { label: string; value: number | null; sub: string }) {
  return (
    <div className="b89Kpi">
      <span className="b89Kpi__label">{label}</span>
      <span className="b89Kpi__value b89Tabular">
        {value === null ? <span className="b89Kpi__pending">—</span> : formatNumber(value)}
      </span>
      <span className="b89Kpi__sub">{sub}</span>
    </div>
  );
}

const SCAN_COLOR = '#e7664c';
const WAF_COLOR = '#6092c0';

/** 7 días por hora (Lima): escaneos candidatos y bloqueos del WAF; la franja nocturna sombreada. */
function NightChart({ hours }: { hours: readonly NightHour[] }) {
  const series = hours.map((hour) => ({
    hour,
    scans: hour.scans + hour.sampledScans,
    enforced: hour.enforced,
  }));
  const max = Math.max(1, ...series.map((item) => item.scans + item.enforced));
  if (series.every((item) => item.scans + item.enforced === 0))
    return <p className="b89Trend__empty">Sin escaneos ni bloqueos del WAF en 7 días.</p>;
  return (
    <div className="b89NightChart">
      <ul className="b89NightChart__legend" aria-label="Leyenda">
        <li>
          <span style={{ background: SCAN_COLOR }} /> Escaneos de rutas sensibles
        </li>
        <li>
          <span style={{ background: WAF_COLOR }} /> Bloqueados por el WAF de Cloudflare
        </li>
        <li>
          <span className="b89NightChart__nightSwatch" /> 20:00–08:00 (ventana de la contención)
        </li>
      </ul>
      <div className="b89NightChart__plot" role="list" aria-label="Actividad por hora, 7 días">
        <span className="b89Trend__max b89Tabular" aria-hidden="true">
          {formatNumber(max)}
        </span>
        {series.map(({ hour, scans, enforced }) => {
          const night = isNightHour(hour.limaHour);
          const summary = `${HOUR.format(new Date(hour.at))}: ${scans} escaneos, ${enforced} bloqueos del WAF${
            night ? ' (ventana nocturna)' : ''
          }`;
          return (
            <div
              key={hour.at}
              role="listitem"
              className={`b89NightChart__column${night ? ' b89NightChart__column--night' : ''}`}
            >
              <EuiToolTip content={summary} position="top" display="block">
                <div
                  className="b89NightChart__stack"
                  tabIndex={0}
                  aria-label={summary}
                  style={{ height: `${((scans + enforced) / max) * 100}%` }}
                >
                  {scans > 0 && <span style={{ flexGrow: scans, background: SCAN_COLOR }} />}
                  {enforced > 0 && <span style={{ flexGrow: enforced, background: WAF_COLOR }} />}
                </div>
              </EuiToolTip>
              {hour.limaHour === 0 && (
                <span className="b89Trend__tick" aria-hidden="true">
                  {DAY.format(new Date(hour.at))}
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function TopIps({
  title,
  hint,
  items,
  basePath,
}: {
  title: string;
  hint: string;
  items: readonly NightTopIp[];
  basePath: string;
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
        <p className="b89NightTop__empty">Ninguna en 7 días.</p>
      ) : (
        <ol className="b89NightTop__list">
          {items.map((item) => (
            <li key={item.ip}>
              <a href={trafficHref(basePath, item.ip)} title="Ver su tráfico de 7 días">
                <Mono>{item.ip}</Mono>
              </a>
              <span className="b89NightTop__bar" aria-hidden="true">
                <span style={{ width: `${(item.count / max) * 100}%` }} />
              </span>
              <strong className="b89Tabular">{formatNumber(item.count)}</strong>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/** «Contención nocturna (SOAR)»: estado, cadena, actividad de 7 días y bloqueos con liberación. */
export function NightContainmentView({ basePath }: { basePath: string }) {
  const { api, can } = useConsole();
  const allowedToRead = can('cloudflare.block.read');
  const state = useAsync(() => getNightContainment(api), [api, allowedToRead]);
  const activity = useAsync(() => fetchNightActivity(basePath), [basePath]);
  const reload = () => {
    state.reload();
    activity.reload();
  };
  React.useEffect(() => {
    if (!allowedToRead) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        state.reload();
        activity.reload();
      }
    }, 60_000);
    return () => window.clearInterval(timer);
  }, [allowedToRead, state.reload, activity.reload]);
  const data = state.error ? undefined : (state.data ?? undefined);
  const activityData = activity.error ? undefined : (activity.data ?? undefined);
  const hours = activity.data?.hours ?? [];
  const night = hours.filter((hour) => isNightHour(hour.limaHour));
  const sum = (items: readonly NightHour[], pick: (hour: NightHour) => number) =>
    items.reduce((total, hour) => total + pick(hour), 0);
  const phase = state.error
    ? {
        tone: 'warning' as const,
        title: 'Estado sin verificar',
        text: 'La API de contención no respondió.',
      }
    : phaseOf(data, activityData);
  const readable = activityData?.readable === 'ok';

  return (
    <B89Page
      title="Contención nocturna (SOAR)"
      description="De 20:00 a 08:00 (Lima) B89 bloquea en Cloudflare, por 60 min, las IP que escanean rutas sensibles (/.env, /.git, wp-login…). Nunca bloquea clientes, proveedores ni admin, y cada bloqueo se retira solo."
      actions={
        <EuiButtonEmpty
          iconType="refresh"
          size="s"
          onClick={reload}
          isLoading={state.loading || activity.loading}
        >
          Actualizar
        </EuiButtonEmpty>
      }
    >
      {!allowedToRead ? (
        <EuiCallOut color="warning" title="Tu rol no puede ver la contención nocturna" size="s">
          <p>Se necesita el permiso de lectura de bloqueos de Cloudflare.</p>
        </EuiCallOut>
      ) : (
        <>
          <EuiCallOut
            color={phase.tone}
            iconType={
              phase.tone === 'success' ? 'check' : phase.tone === 'danger' ? 'alert' : 'clock'
            }
            title={
              <span>
                {data && (
                  <EuiBadge color={data.enabled ? 'success' : 'hollow'}>
                    {data?.enabled ? 'Encendida' : 'Apagada'}
                  </EuiBadge>
                )}{' '}
                {phase.title}
              </span>
            }
          >
            {phase.text && <p>{phase.text}</p>}
          </EuiCallOut>
          {state.error && <ErrorCallout error={state.error} onRetry={state.reload} />}
          <EuiSpacer size="m" />
          <Chain data={data} activity={activityData} />
          <EuiSpacer size="l" />

          <div className="b89KpiRow">
            <Kpi
              label="IPs bloqueadas ahora"
              value={data?.checks?.ready ? data.checks.listedNow : null}
              sub="En la lista b89_night_auto_block"
            />
            <Kpi
              label="Bloqueos confirmados (72 h)"
              value={
                data
                  ? data.leases.filter(
                      (lease) =>
                        ['active', 'cleanup_pending', 'removing', 'removed'].includes(
                          lease.status,
                        ) && Date.parse(lease.startedAt) >= Date.now() - 72 * 60 * 60_000,
                    ).length
                  : null
              }
              sub="Entre los registros consultados"
            />
            <Kpi
              label="Escaneos nocturnos (7 d)"
              value={readable ? sum(night, (hour) => hour.scans + hour.sampledScans) : null}
              sub="Detecciones de Logpush y del tráfico muestreado"
            />
            <Kpi
              label="Frenados por el WAF de noche"
              value={readable ? sum(night, (hour) => hour.enforced) : null}
              sub="Cloudflare ya los bloqueó o desafió"
            />
          </div>
          <EuiSpacer size="l" />

          <section className="b89Panel" aria-labelledby="b89-night-chart-title">
            <EuiTitle size="s">
              <h2 id="b89-night-chart-title">
                Actividad de ataque por hora (7 días, hora de Lima)
              </h2>
            </EuiTitle>
            <EuiText size="xs" color="subdued">
              <p>
                La franja sombreada marca el horario de contención. Los escaneos incluyen las
                alertas de Logpush (101517) y las del tráfico muestreado (102013). Solo la regla
                101517 activa la evaluación de bloqueo.
              </p>
            </EuiText>
            <EuiSpacer size="m" />
            {activity.loading && !activity.data ? (
              <EuiLoadingContent lines={5} />
            ) : activity.data?.readable === 'forbidden' ? (
              <EuiCallOut
                color="warning"
                size="s"
                title="Tu rol no puede leer las alertas de Cloudflare"
              />
            ) : activity.data?.readable === 'error' || activity.error ? (
              <ErrorCallout
                error={activity.error ?? new Error('indexer')}
                onRetry={activity.reload}
              />
            ) : (
              <NightChart hours={hours} />
            )}
          </section>
          <EuiSpacer size="l" />

          {readable && (
            <div className="b89NightTopRow">
              <TopIps
                title="IPs que más escanean de noche"
                hint="Ordenadas por escaneos observados. Selecciona una IP para ver su tráfico."
                items={activity.data?.topScannersAtNight ?? []}
                basePath={basePath}
              />
              <TopIps
                title="IPs que el WAF bloqueó de noche"
                hint="Ataques que Cloudflare ya frenó con sus reglas."
                items={activity.data?.topEnforcedAtNight ?? []}
                basePath={basePath}
              />
            </div>
          )}
          <EuiSpacer size="l" />

          {state.loading && !data ? (
            <EuiLoadingContent lines={4} />
          ) : data ? (
            <NightLeasesSection data={data} onChanged={reload} />
          ) : null}
          <EuiSpacer size="l" />

          <EuiAccordion id="b89-night-how" buttonContent="Cómo funciona y cómo liberar una IP">
            <EuiText size="s">
              <ol>
                <li>
                  Cloudflare envía cada petición HTTP a B89 en tiempo real (Logpush). Wazuh marca
                  los sondeos a rutas sensibles (regla 101516).
                </li>
                <li>
                  Si una misma IP hace 15 o más en 2 minutos, salta la regla 101517 y Wazuh avisa a
                  B89 con un mensaje firmado.
                </li>
                <li>
                  Entre 20:00 y 08:00, B89 verifica la regla WAF y las exclusiones y agrega la IP a{' '}
                  <Mono>b89_night_auto_block</Mono>. La regla WAF de b89.io la bloquea salvo que
                  esté en <Mono>b89_no_auto_block</Mono>.
                </li>
                <li>
                  El bloqueo dura 60 min; si sigue atacando se extiende hasta 4 h. Al vencer, B89 lo
                  retira solo. Todo queda en la auditoría.
                </li>
                <li>
                  Para soltar una IP antes: «Liberar ahora» en la lista. Para que nunca se bloquee:
                  agrégala a <Mono>b89_no_auto_block</Mono> en Cloudflare con{' '}
                  <Mono>category=customer|provider|admin</Mono>.
                </li>
              </ol>
            </EuiText>
          </EuiAccordion>
        </>
      )}
    </B89Page>
  );
}
