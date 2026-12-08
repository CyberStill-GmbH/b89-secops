/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useMemo, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutFooter,
  EuiFlyoutHeader,
  EuiLoadingContent,
  EuiSpacer,
  EuiSwitch,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
} from '@elastic/eui';
import {
  ACKNOWLEDGEABLE,
  Alert,
  ALERT_STATUS_LABEL,
  alertQuestion,
  CAPABILITIES,
  NOTIFICATION_CHANNEL_LABEL,
  NotificationAttempt,
  Page,
} from '../../common';
import { B89ApiError } from '../api/client';
import { fetchSource } from '../api/investigation';
import { askBunny } from '../bunny_bridge';
import { B89Page, useChanges, useConsole } from './console_context';
import { alertInvestigationHref } from './investigation_links';
import {
  DataZone,
  EmptyLine,
  ErrorCallout,
  HealthMark,
  Mono,
  Person,
  PriorityMark,
  Timestamp,
  useAsync,
  useIsMobile,
} from './primitives';
import { AlertReasonsList } from './alert_reasons_list';
import { VendorLogo } from './vendor_logo';
import { ChannelsPanel } from './channels_panel';
import {
  DELIVERY,
  deliveryLines,
  describeGroup,
  groupNotifications,
  latestByChannel,
  NotificationGroup,
} from './notification_groups';

/**
 * Bandeja de notificaciones (doc 04 §6). Agrupa los avisos de la misma alerta o incidente,
 * muestra de qué alerta se trata (título, prioridad, origen, entidad enmascarada y regla) y el
 * estado de entrega por canal e intento: Entregado al canal / Entrega confirmada / Fallido /
 * Visto por el SOC. Que el canal lo reciba no significa que una persona lo haya visto.
 */

export function NotificationsView() {
  const { can } = useConsole();
  if (!can(CAPABILITIES.notificationsRead)) {
    return (
      <B89Page title="Notificaciones">
        <EmptyLine>
          Tu rol no incluye la bandeja de notificaciones. Pídela a tu Líder SOC si la necesitas.
        </EmptyLine>
      </B89Page>
    );
  }
  return <NotificationsContent />;
}

function NotificationsContent() {
  const { api, notifications, basePath } = useConsole();
  const [onlyPending, setOnlyPending] = useState(true);
  const [items, setItems] = useState<readonly NotificationAttempt[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<unknown>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<Record<string, Alert | null>>({});
  const [tab, setTab] = useState<'inbox' | 'channels'>('inbox');
  // La pestaña permanece visible aunque la API falle: ocultarla hacía parecer que
  // la configuración de Teams no existía. ChannelsPanel presenta el error real.
  const showChannels = true;
  const page = useAsync(
    () => api.get<Page<NotificationAttempt>>('/notifications', { pageSize: 100 }),
    [api],
  );

  useEffect(() => {
    if (page.data) {
      setItems(page.data.items);
      setCursor(page.data.nextCursor);
    }
  }, [page.data]);

  useChanges(['notification'], () => page.reload());

  const groups = useMemo(() => groupNotifications(items), [items]);
  const visible = onlyPending
    ? groups.filter((group) =>
        group.items.some(
          (item) =>
            ACKNOWLEDGEABLE.includes(item.status) ||
            (item.individualPage && ['pending', 'sending', 'failed'].includes(item.status)),
        ),
      )
    : groups;
  const visibleKey = visible.map((group) => group.key).join('|');

  // Título y prioridad de la alerta cuando la API solo trae su id (máx. 50 por carga).
  useEffect(() => {
    const missing = visible
      .filter((group) => group.alertId && !(group.alertId in alerts))
      .slice(0, 50)
      .map((group) => group.alertId as string);
    if (missing.length === 0) return undefined;
    let alive = true;
    Promise.all(
      missing.map((id) =>
        api
          .get<{ alert: Alert }>(`/alerts/${encodeURIComponent(id)}`)
          .then((r): [string, Alert | null] => [id, r.alert])
          .catch((): [string, Alert | null] => [id, null]),
      ),
    ).then((pairs) => {
      if (!alive) return;
      setAlerts((current) => {
        const next = { ...current };
        for (const [id, alert] of pairs) next[id] = alert;
        return next;
      });
    });
    return () => {
      alive = false;
    };
  }, [api, visibleKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(null);
    try {
      const next = await api.get<Page<NotificationAttempt>>('/notifications', {
        pageSize: 100,
        cursor,
      });
      setItems((current) => [...current, ...next.items]);
      setCursor(next.nextCursor);
    } catch (failure) {
      setMoreError(failure);
    } finally {
      setLoadingMore(false);
    }
  };

  const acknowledge = async (attempt: NotificationAttempt) => {
    setBusy(attempt.id);
    setError(null);
    try {
      const result = await api.post<{ status: NotificationAttempt['status'] }>(
        `/notifications/${encodeURIComponent(attempt.id)}/acknowledge`,
      );
      setItems((current) =>
        current.map((item) =>
          item.id === attempt.id
            ? { ...item, status: result.status, acknowledgedAt: new Date().toISOString() }
            : item,
        ),
      );
      notifications.toasts.addSuccess({ title: 'Marcado como visto por el SOC' });
    } catch (failure) {
      setError(failure);
      if (failure instanceof B89ApiError && failure.code === 'STATE_CONFLICT') page.reload();
    } finally {
      setBusy(null);
    }
  };

  const selected = groups.find((group) => group.key === open) ?? null;

  return (
    <B89Page
      title="Notificaciones"
      description="Avisos por Teams, correo o consola, agrupados por alerta. Que el canal reciba un aviso no significa que alguien lo vio: márcalo como visto cuando lo atiendas."
      actions={
        showChannels && tab === 'channels' ? undefined : (
          <EuiSwitch
            compressed
            label="Solo los que nadie marcó como vistos"
            checked={onlyPending}
            onChange={(event) => setOnlyPending(event.target.checked)}
          />
        )
      }
    >
      {showChannels && (
        <EuiTabs size="s" className="b89Tabs">
          <EuiTab isSelected={tab === 'inbox'} onClick={() => setTab('inbox')}>
            Bandeja
          </EuiTab>
          <EuiTab isSelected={tab === 'channels'} onClick={() => setTab('channels')}>
            Canales
          </EuiTab>
        </EuiTabs>
      )}
      <EuiSpacer size="m" />
      {showChannels && tab === 'channels' ? (
        <ChannelsPanel />
      ) : (
        <>
          <details className="b89Guide__details">
            <summary>¿Cuándo se envía un aviso?</summary>
            <p>
              P1 y P2 recientes se avisan de inmediato. Las P2 que llegan con más de una hora de
              atraso y las ráfagas de la misma regla van en un resumen; P3 y P4 se juntan cada seis
              horas. Revisa «Canales» para la configuración y «Salud de fuentes» para la última
              actividad recibida.
            </p>
          </details>
          <EuiSpacer size="m" />
          {page.error != null ? (
            <ErrorCallout error={page.error} onRetry={page.reload} />
          ) : page.loading && items.length === 0 ? (
            <EuiLoadingContent lines={6} />
          ) : visible.length === 0 ? (
            <EmptyLine>
              {onlyPending
                ? 'No hay avisos pendientes: todos están marcados como vistos.'
                : 'Todavía no se ha enviado ninguna notificación.'}
            </EmptyLine>
          ) : (
            <DataZone>
              <ul className="b89NotifList" aria-label="Notificaciones por alerta y destinatario">
                {visible.map((group) => {
                  const info = describeGroup(group, group.alertId ? alerts[group.alertId] : null);
                  const pending = group.items.some(
                    (item) =>
                      ACKNOWLEDGEABLE.includes(item.status) ||
                      (item.individualPage &&
                        ['pending', 'sending', 'failed'].includes(item.status)),
                  );
                  return (
                    <li key={group.key}>
                      <button
                        type="button"
                        className={`b89Notif${pending ? ' b89Notif--pending' : ''}`}
                        onClick={() => setOpen(group.key)}
                        aria-haspopup="dialog"
                      >
                        <span className="b89Notif__lead">
                          <VendorLogo id={info.vendor} basePath={basePath} size="m" />
                          {info.priority && <PriorityMark priority={info.priority} />}
                        </span>
                        <span className="b89Notif__body">
                          <span className="b89Notif__title">
                            {info.title ??
                              (group.alertId
                                ? 'Cargando la alerta…'
                                : `Aviso ${(group.latest.messageId ?? group.latest.id).slice(0, 12)}`)}
                            {group.items.length > 1 && (
                              <EuiBadge color="hollow" className="b89Notif__count">
                                ×{group.items.length}
                              </EuiBadge>
                            )}
                          </span>
                          <span className="b89CellMeta">
                            {[
                              info.summary,
                              group.latest.individualPage && group.latest.recipientDisplayName
                                ? `Para: ${group.latest.recipientDisplayName}`
                                : null,
                              info.entity,
                              info.ruleId ? `regla ${info.ruleId}` : null,
                            ]
                              .filter(Boolean)
                              .join(' · ') ||
                              'Aviso recibido; abre el detalle para revisar el contexto disponible.'}
                          </span>
                          <span className="b89Notif__deliveries">
                            {latestByChannel(group.items).map((line) => (
                              <span key={line.channel} className="b89Notif__delivery">
                                <span className="b89Muted">
                                  {NOTIFICATION_CHANNEL_LABEL[line.channel] ?? line.channel}:
                                </span>{' '}
                                <HealthMark
                                  tone={DELIVERY[line.kind].tone}
                                  label={DELIVERY[line.kind].label}
                                />
                              </span>
                            ))}
                          </span>
                        </span>
                        <span className="b89Notif__time">
                          <Timestamp
                            iso={
                              group.latest.acknowledgedAt ??
                              group.latest.sentAt ??
                              group.latest.createdAt ??
                              null
                            }
                          />
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
              {moreError != null && <ErrorCallout error={moreError} onRetry={loadMore} />}
              {cursor && (
                <>
                  <EuiSpacer size="s" />
                  <EuiButtonEmpty size="s" isLoading={loadingMore} onClick={loadMore}>
                    Cargar más
                  </EuiButtonEmpty>
                </>
              )}
            </DataZone>
          )}
        </>
      )}
      {selected && (
        <NotificationFlyout
          group={selected}
          alert={selected.alertId ? alerts[selected.alertId] : null}
          busy={busy}
          error={error}
          onAcknowledge={acknowledge}
          onClose={() => {
            setOpen(null);
            setError(null);
          }}
        />
      )}
    </B89Page>
  );
}

function NotificationFlyout({
  group,
  alert,
  busy,
  error = null,
  onAcknowledge,
  onClose,
}: {
  group: NotificationGroup;
  alert: Alert | null | undefined;
  busy: string | null;
  /** Error de la última acción: se muestra dentro del panel, no detrás de él. */
  error?: unknown;
  onAcknowledge: (attempt: NotificationAttempt) => void;
  onClose: () => void;
}) {
  const { basePath, notifications, session } = useConsole();
  const mobile = useIsMobile();
  const info = describeGroup(group, alert);
  const source = useAsync(
    () =>
      alert
        ? fetchSource(basePath, {
            ruleId: info.ruleId,
            at: alert.occurredAt,
            description: alert.title.replace(/\s*\(wazuh \d+\)\s*$/u, ''),
          })
        : Promise.resolve(null),
    [basePath, alert?.id],
  );
  const mitre = source.data?.event?.mitre;
  const incidentId = group.incidentId ?? alert?.incidentId ?? null;
  const acknowledgeable = group.items.filter(
    (item) => ACKNOWLEDGEABLE.includes(item.status) && item.canAcknowledge !== false,
  );
  const acknowledged = group.items.filter((item) => item.acknowledgedAt);
  const lines = group.items
    .flatMap((item) => deliveryLines(item))
    .sort((a, b) => ((a.at ?? '') < (b.at ?? '') ? 1 : -1));

  return (
    <EuiFlyout
      onClose={onClose}
      size={mobile ? 'l' : 'm'}
      ownFocus
      className="b89Flyout"
      aria-labelledby="b89NotifTitle"
    >
      <EuiFlyoutHeader hasBorder>
        <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
          <EuiFlexItem grow={false}>
            <VendorLogo id={info.vendor} basePath={basePath} size="m" />
          </EuiFlexItem>
          {info.priority && (
            <EuiFlexItem grow={false}>
              <PriorityMark priority={info.priority} />
            </EuiFlexItem>
          )}
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiTitle size="s">
          <h2 id="b89NotifTitle" data-b89-no-translate="">
            {info.title ?? 'Aviso sin alerta vinculada'}
          </h2>
        </EuiTitle>
        <EuiText size="xs" color="subdued">
          <p>
            {group.items.length} {group.items.length === 1 ? 'aviso' : 'avisos agrupados'}
            {info.source ? ` · ${info.source}` : ''}
            {group.latest.individualPage && group.latest.recipientDisplayName
              ? ` · para ${group.latest.recipientDisplayName}`
              : ''}
            {info.entity ? ` · ${info.entity}` : ''}
            {info.ruleId ? ` · regla ${info.ruleId}` : ''}
          </p>
        </EuiText>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <DataZone>
          <EuiTitle size="xxs">
            <h3>{group.incidentId ? 'Contexto del aviso' : 'Resumen de la alerta'}</h3>
          </EuiTitle>
          <EuiSpacer size="s" />
          {(info.summary ||
            info.whyItMatters ||
            info.nextStep ||
            info.occurredAt ||
            group.latest.individualPage) && (
            <dl className="b89KeyValues">
              {info.summary && (
                <>
                  <dt>Qué ocurrió</dt>
                  <dd>{info.summary}</dd>
                </>
              )}
              {group.latest.individualPage && (
                <>
                  <dt>Destinatario</dt>
                  <dd>{group.latest.recipientDisplayName ?? 'No resuelto'}</dd>
                </>
              )}
              {info.whyItMatters && (
                <>
                  <dt>Por qué importa</dt>
                  <dd>{info.whyItMatters}</dd>
                </>
              )}
              {info.nextStep && (
                <>
                  <dt>Siguiente paso</dt>
                  <dd>{info.nextStep}</dd>
                </>
              )}
              {info.occurredAt && (
                <>
                  <dt>Ocurrió</dt>
                  <dd>
                    <Timestamp iso={info.occurredAt} />
                  </dd>
                </>
              )}
            </dl>
          )}
          {!group.alertId && group.latest.kind === 'digest' ? (
            <EuiCallOut size="s" color="primary" title="Resumen de varias alertas">
              <p>
                Este aviso agrupa alertas que no se enviaron una por una (baja prioridad, atraso
                tras una caída o ráfagas de la misma regla). No corresponde a una sola alerta: la
                revisión se hace en la cola, ordenada por prioridad.
              </p>
              <EuiButton size="s" href={`${basePath}/app/b89-alerts`}>
                Abrir la cola de alertas
              </EuiButton>
            </EuiCallOut>
          ) : !group.alertId ? (
            <>
              <EuiCallOut
                size="s"
                color={group.incidentId ? 'primary' : 'warning'}
                title={group.incidentId ? 'Aviso ligado a un incidente' : 'Alerta no vinculada'}
              >
                {group.incidentId ? (
                  <p>
                    El aviso pertenece a un incidente, no a una alerta concreta. Ábrelo con «Ver
                    incidente».
                  </p>
                ) : (
                  <>
                    <p>
                      Este aviso no está vinculado a una alerta concreta. Se muestra lo que trae el
                      aviso.
                    </p>
                    <details className="b89Guide__details">
                      <summary>Identificador del aviso</summary>
                      <Mono>{group.latest.messageId ?? group.latest.id}</Mono>
                    </details>
                  </>
                )}
              </EuiCallOut>
              {!group.incidentId && !info.summary && (
                <EmptyLine>
                  El aviso no incluye título ni resumen. Revisa la entrega por canal más abajo.
                </EmptyLine>
              )}
            </>
          ) : alert === undefined ? (
            <EuiLoadingContent lines={2} />
          ) : alert === null ? (
            <EmptyLine>No encontramos la alerta o tu rol no puede verla.</EmptyLine>
          ) : (
            <dl className="b89KeyValues">
              <dt>Estado</dt>
              <dd>{ALERT_STATUS_LABEL[alert.status]}</dd>
              <dt>Ocurrió</dt>
              <dd>
                <Timestamp iso={alert.occurredAt} />
              </dd>
              <dt>Puntuación</dt>
              <dd className="b89Tabular">{alert.score}</dd>
              {incidentId && (
                <>
                  <dt>Incidente</dt>
                  <dd>
                    <Mono>{incidentId}</Mono>
                  </dd>
                </>
              )}
            </dl>
          )}
          {alert && (
            <>
              <EuiSpacer size="l" />
              <EuiTitle size="xxs">
                <h3>Motivos de la prioridad</h3>
              </EuiTitle>
              <EuiSpacer size="s" />
              {mitre && mitre.ids.length > 0 && (
                <p className="b89Chips">
                  {mitre.ids.map((id, index) => (
                    <span key={id} className="b89Mitre">
                      {id}
                      {mitre.techniques[index] ? ` · ${mitre.techniques[index]}` : ''}
                    </span>
                  ))}
                </p>
              )}
              <AlertReasonsList reasons={alert.reasons} />
            </>
          )}
          <EuiSpacer size="l" />
          <EuiTitle size="xxs">
            <h3>Entrega por canal e intento</h3>
          </EuiTitle>
          <EuiSpacer size="s" />
          <ol className="b89DeliveryList">
            {lines.map((line) => (
              <li key={line.key} className="b89DeliveryList__item">
                <span className="b89DeliveryList__channel">
                  {NOTIFICATION_CHANNEL_LABEL[line.channel] ?? line.channel}
                </span>
                <HealthMark tone={DELIVERY[line.kind].tone} label={DELIVERY[line.kind].label} />
                <span className="b89CellMeta">
                  {line.attempt !== null ? `Intento ${line.attempt} · ` : null}
                  <Timestamp iso={line.at} />
                  {line.kind === 'acknowledged' && line.actor ? (
                    <>
                      {' '}
                      · por <Person id={line.actor} viewerId={session.subjectId} />
                    </>
                  ) : null}
                  {line.reason ? ` · ${line.reason}` : ''}
                </span>
                {line.link && (
                  <a href={line.link} target="_blank" rel="noopener noreferrer">
                    Ver en Teams
                  </a>
                )}
              </li>
            ))}
          </ol>
          <EuiSpacer size="l" />
          <EuiTitle size="xxs">
            <h3>Visto por el SOC</h3>
          </EuiTitle>
          <EuiSpacer size="s" />
          {acknowledged.length > 0 ? (
            <ul className="b89List">
              {acknowledged.map((item) => (
                <li key={item.id}>
                  Marcado como visto <Timestamp iso={item.acknowledgedAt} />
                  {item.acknowledgedBy ? (
                    <>
                      {' '}
                      por <Person id={item.acknowledgedBy} viewerId={session.subjectId} />
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <EmptyLine>
              Nadie lo marcó como visto todavía. Que el canal lo reciba no significa que alguien del
              SOC lo vio.
            </EmptyLine>
          )}
        </DataZone>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        {error != null && (
          <>
            <ErrorCallout error={error} />
            <EuiSpacer size="s" />
          </>
        )}
        <EuiFlexGroup gutterSize="s" justifyContent="flexEnd" wrap responsive={false}>
          {group.latest.individualPage &&
            group.latest.canAcknowledge === false &&
            group.items.some((item) => ACKNOWLEDGEABLE.includes(item.status)) && (
              <EuiFlexItem grow={false}>
                <EuiText size="xs" color="subdued">
                  Esta página corresponde a {group.latest.recipientDisplayName ?? 'otra persona'};
                  solo esa persona puede acusar recibo.
                </EuiText>
              </EuiFlexItem>
            )}
          {acknowledgeable.length > 0 && (
            <EuiFlexItem grow={false}>
              <EuiButton
                fill
                iconType="check"
                isLoading={busy === acknowledgeable[0].id}
                onClick={() => onAcknowledge(acknowledgeable[0])}
              >
                Marcar como visto
              </EuiButton>
            </EuiFlexItem>
          )}
          {incidentId && (
            <EuiFlexItem grow={false}>
              <EuiButtonEmpty
                href={`${basePath}/app/b89-incidents?id=${encodeURIComponent(incidentId)}`}
              >
                Ver incidente
              </EuiButtonEmpty>
            </EuiFlexItem>
          )}
          {alert && (
            <EuiFlexItem grow={false}>
              <EuiButton
                iconType="discuss"
                onClick={() => {
                  const opened = askBunny({
                    prompt: alertQuestion({
                      id: alert.id,
                      title: alert.title,
                      priority: alert.priority,
                      occurredAt: alert.occurredAt,
                      ruleId: info.ruleId,
                      mitre: mitre?.ids,
                    }),
                    context: { alertId: alert.id },
                  });
                  if (!opened)
                    notifications.toasts.addWarning({ title: 'Bunny no está disponible' });
                }}
              >
                Preguntar a Bunny
              </EuiButton>
            </EuiFlexItem>
          )}
          <EuiFlexItem grow={false}>
            <EuiButton
              fill={acknowledgeable.length === 0}
              iconType="inspect"
              isDisabled={!group.alertId}
              href={group.alertId ? alertInvestigationHref(basePath, group.alertId) : undefined}
            >
              Abrir en investigación
            </EuiButton>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
}
