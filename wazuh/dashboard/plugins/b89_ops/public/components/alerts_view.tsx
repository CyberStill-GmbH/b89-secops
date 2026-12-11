/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiBasicTable,
  EuiBasicTableColumn,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiCheckbox,
  EuiFieldSearch,
  EuiFieldText,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutFooter,
  EuiFlyoutHeader,
  EuiFormRow,
  EuiLoadingContent,
  EuiSelect,
  EuiSpacer,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTextArea,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import {
  Alert,
  ALERT_STATUS_LABEL,
  ALERT_VERDICTS,
  AlertCommandName,
  AlertStatus,
  AlertVerdict,
  CAPABILITIES,
  discoverUrlForEntity,
  INCIDENT_SEVERITIES,
  IncidentSeverity,
  Page,
  PRIORITIES,
  Priority,
  SEVERITY_LABEL,
  VERDICT_LABEL,
  vendorOfTitle,
} from '../../common';
import { cleanAlertTitle, explainAlert } from '../../common/alert_why';
import { PRIORITY_NAME, priorityFromParam } from './alerts_filters';
import { openIncidentForAlert } from '../api/alert_review';
import { B89ApiError } from '../api/client';
import { alertInvestigationHref } from './investigation_links';
import { VendorLogo } from './vendor_logo';
import { B89Page, useChanges, useConsole } from './console_context';
import {
  DataZone,
  EmptyLine,
  ErrorCallout,
  Mono,
  Person,
  PriorityMark,
  Timestamp,
  useAsync,
  useIsMobile,
} from './primitives';
import { AlertGuidePanel } from './alert_guide_panel';
import { dlpEvidenceOf, isDlpFindingRule } from '../../common/dlp_evidence';
import { fetchSource } from '../api/investigation';
import { DlpEvidencePanel } from './dlp_evidence_panel';
import { ALERT_ACTION_DONE, alertActionPlan } from './alert_actions';
import type { AlertActionId } from './alert_actions';

interface AlertGroupView {
  readonly id: string;
  readonly status: 'open' | 'closed';
  readonly level: 'fine' | 'coarse';
  readonly coarse: boolean;
  readonly ruleKey: string | null;
  readonly alertCount: number;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly highestPriority: Priority;
  readonly primaryAlertId: string;
}

type GroupClosureReason =
  | 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA'
  | 'FP_REGLA_MAL_AFINADA'
  | 'FP_DATOS_ERRONEOS'
  | 'TP_BENIGNO_PRUEBA_O_PENTEST'
  | 'TP_RIESGO_ACEPTADO'
  | 'DUPLICADA'
  | 'TP_REAL';
type GroupEvidenceType =
  | 'change_ticket'
  | 'owner_confirmation'
  | 'signed_known_binary'
  | 'documented_service_account'
  | 'vendor_documentation'
  | 'log_correlation'
  | 'scheduled_job'
  | 'other';
type GroupEvidenceKind = 'ticket' | 'url' | 'alert' | 'incident' | 'attachment' | 'investigation';

const GROUP_CLOSE_LIMIT = 100;
const GROUP_CLOSURE_REASONS: ReadonlyArray<{ value: GroupClosureReason; text: string }> = [
  { value: 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA', text: 'Actividad legítima conocida' },
  { value: 'FP_REGLA_MAL_AFINADA', text: 'Regla mal afinada' },
  { value: 'FP_DATOS_ERRONEOS', text: 'Datos erróneos' },
  { value: 'TP_BENIGNO_PRUEBA_O_PENTEST', text: 'Prueba o pentest autorizado' },
  { value: 'TP_RIESGO_ACEPTADO', text: 'Riesgo aceptado' },
  { value: 'DUPLICADA', text: 'Duplicada' },
  { value: 'TP_REAL', text: 'Amenaza real' },
];
const GROUP_REASON_VERDICTS: Readonly<Record<GroupClosureReason, readonly AlertVerdict[]>> = {
  FP_ACTIVIDAD_LEGITIMA_CONOCIDA: ['false_positive', 'benign'],
  FP_REGLA_MAL_AFINADA: ['false_positive'],
  FP_DATOS_ERRONEOS: ['false_positive'],
  TP_BENIGNO_PRUEBA_O_PENTEST: ['benign'],
  TP_RIESGO_ACEPTADO: ['benign'],
  DUPLICADA: ['duplicate'],
  TP_REAL: ['true_positive'],
};
const GROUP_EVIDENCE_TYPES: ReadonlyArray<{ value: GroupEvidenceType; text: string }> = [
  { value: 'change_ticket', text: 'Ticket de cambio' },
  { value: 'owner_confirmation', text: 'Confirmación del responsable' },
  { value: 'signed_known_binary', text: 'Binario conocido y firmado' },
  { value: 'documented_service_account', text: 'Cuenta de servicio documentada' },
  { value: 'vendor_documentation', text: 'Documentación del proveedor' },
  { value: 'log_correlation', text: 'Correlación de registros' },
  { value: 'scheduled_job', text: 'Trabajo programado' },
  { value: 'other', text: 'Otra evidencia' },
];
const GROUP_EVIDENCE_KINDS: ReadonlyArray<{ value: GroupEvidenceKind; text: string }> = [
  { value: 'ticket', text: 'Ticket' },
  { value: 'url', text: 'URL o documento' },
  { value: 'alert', text: 'Alerta original' },
  { value: 'incident', text: 'Incidente original' },
  { value: 'attachment', text: 'Adjunto' },
  { value: 'investigation', text: 'Investigación' },
];

type AlertQueueRow = Alert & { readonly groupVisibleCount: number };

/** Agrupa alertas con huella compartida en esta página; conserva el total remoto original. */
function collapseVisibleGroups(alerts: readonly Alert[]): AlertQueueRow[] {
  const visibleCounts = new Map<string, number>();
  for (const alert of alerts) {
    if (alert.group?.collapsible && alert.group.alertCount > 1) {
      visibleCounts.set(alert.group.id, (visibleCounts.get(alert.group.id) ?? 0) + 1);
    }
  }
  const seen = new Set<string>();
  const rows: AlertQueueRow[] = [];
  for (const alert of alerts) {
    const group = alert.group;
    if (!group?.collapsible || group.alertCount < 2) {
      rows.push({ ...alert, groupVisibleCount: 1 });
      continue;
    }
    if (seen.has(group.id)) continue;
    seen.add(group.id);
    rows.push({ ...alert, groupVisibleCount: visibleCounts.get(group.id) ?? 1 });
  }
  return rows;
}

type StatusFilter = 'open' | AlertStatus;

const STATUS_TABS: ReadonlyArray<{ id: StatusFilter; label: string }> = [
  { id: 'open', label: 'Abiertas' },
  { id: 'new', label: ALERT_STATUS_LABEL.new },
  { id: 'acknowledged', label: ALERT_STATUS_LABEL.acknowledged },
  { id: 'triaged', label: ALERT_STATUS_LABEL.triaged },
  { id: 'escalated', label: ALERT_STATUS_LABEL.escalated },
  { id: 'closed', label: ALERT_STATUS_LABEL.closed },
];

const ENTITY_KIND_LABEL: Record<string, string> = {
  user: 'Usuario',
  ip: 'IP',
  host: 'Equipo',
};

const NOTE_MIN = 10;
const NOTE_MAX = 2000;

/** Selector de prioridad de la cola («P1 · Crítica»…). */
export function PriorityFilter({
  priority,
  onChange,
}: {
  priority: Priority | '';
  onChange: (priority: Priority | '') => void;
}) {
  return (
    <EuiSelect
      compressed
      fullWidth
      aria-label="Filtrar por prioridad"
      value={priority}
      onChange={(event) => onChange(priorityFromParam(event.target.value))}
      options={[
        { value: '', text: 'Todas las prioridades' },
        ...PRIORITIES.map((value) => ({ value, text: `${value} · ${PRIORITY_NAME[value]}` })),
      ]}
    />
  );
}

/**
 * Aviso del filtro activo con «Quitar filtro»: quien llega desde «P1 Crítica» del resumen ve qué
 * se está filtrando y cómo deshacerlo.
 */
export function PriorityFilterNotice({
  priority,
  onChange,
  total,
}: {
  priority: Priority | '';
  onChange: (priority: Priority | '') => void;
  total?: number;
}) {
  if (!priority) return null;
  return (
    <p className="b89FilterNotice" role="status" data-priority={priority}>
      <span>
        Mostrando solo <PriorityMark priority={priority} /> {PRIORITY_NAME[priority]}
        {total !== undefined ? ` · ${total} alerta${total === 1 ? '' : 's'}` : ''}
      </span>
      <button type="button" className="b89FilterNotice__clear" onClick={() => onChange('')}>
        Quitar filtro
      </button>
    </p>
  );
}

/**
 * Celda principal de la cola: título limpio (botón: se abre con teclado) y, debajo, por qué saltó
 * en una línea. El ID técnico de la regla nunca va en el título.
 */
export function AlertQueueTitle({
  alert,
  basePath,
  onOpen,
  onShowGroup,
  groupVisibleCount = 1,
  expandedGroupId,
}: {
  alert: Pick<Alert, 'id' | 'title' | 'priority' | 'reasons' | 'entities' | 'ruleId' | 'group'>;
  basePath: string;
  onOpen: (id: string) => void;
  onShowGroup?: (alert: Pick<Alert, 'id' | 'group'>) => void;
  groupVisibleCount?: number;
  expandedGroupId?: string | null;
}) {
  const why = explainAlert(alert);
  const meta = why.detailLine;
  return (
    <span className="b89CellTitle">
      <span className="b89CellTitle__main">
        <VendorLogo id={vendorOfTitle(alert.title)} basePath={basePath} size="s" />
        <button
          type="button"
          className="b89LinkButton"
          onClick={(event) => {
            event.stopPropagation();
            onOpen(alert.id);
          }}
          data-b89-no-translate=""
        >
          {why.title}
        </button>
      </span>
      {meta && (
        <span className="b89CellMeta b89AlertWhy" title={meta} data-b89-no-translate="">
          <span className="b89VisuallyHidden">Por qué saltó: </span>
          {meta}
        </span>
      )}
      {alert.group?.collapsible && alert.group.alertCount > 1 && (
        <span className="b89AlertGroupInline">
          <span className="b89AlertGroupInline__count">
            {alert.group.alertCount} alertas en el grupo
            {groupVisibleCount > 1 ? ` · ${groupVisibleCount} juntas en esta página` : ''}
          </span>
          {onShowGroup && (
            <button
              type="button"
              className="b89LinkButton b89AlertGroupInline__button"
              aria-expanded={expandedGroupId === alert.id}
              aria-controls="b89AlertGroupPanel"
              onClick={(event) => {
                event.stopPropagation();
                onShowGroup(alert);
              }}
              aria-label={`Ver periodo y detalles del grupo de ${alert.group.alertCount} alertas`}
            >
              Ver grupo
            </button>
          )}
          {alert.group.coarse && <span className="b89AlertGroupInline__coarse">Coincidencia amplia</span>}
        </span>
      )}
    </span>
  );
}

export function AlertsView({
  selectedId,
  onSelect,
  basePath,
  initialPriority = null,
  initialQuery = null,
  onPriorityChange,
}: {
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  basePath: string;
  /** `?priority=` de la URL; se vuelve a leer cada vez que cambia (también con la vista montada). */
  initialPriority?: string | null;
  /** Escribe el filtro en la URL (`?priority=`): así el enlace se comparte y «Atrás» funciona. */
  onPriorityChange?: (priority: Priority | '') => void;
  /** `?q=` (pivote desde una entidad de la investigación). */
  initialQuery?: string | null;
}) {
  const { api, session, can } = useConsole();
  const [status, setStatus] = useState<StatusFilter>('open');
  const urlPriority = priorityFromParam(initialPriority);
  const [localPriority, setLocalPriority] = useState<Priority | ''>(urlPriority);
  // Con URL, la prioridad es la de la URL (fuente única): un enlace «P1 Crítica» pulsado con la
  // cola ya abierta cambia el filtro sin remontar la vista.
  const priority = onPriorityChange ? urlPriority : localPriority;
  const setPriority = (next: Priority | '') => {
    setLocalPriority(next);
    onPriorityChange?.(next);
  };
  useEffect(() => setLocalPriority(urlPriority), [urlPriority]);
  const [search, setSearch] = useState((initialQuery ?? '').slice(0, 120));
  const [query, setQuery] = useState((initialQuery ?? '').trim().slice(0, 120));
  const [items, setItems] = useState<readonly Alert[]>([]);
  const [groupAlert, setGroupAlert] = useState<Pick<Alert, 'id' | 'group'> | null>(null);
  const [groupDetails, setGroupDetails] = useState<AlertGroupDetails | null>(null);
  const groupPanelRef = useRef<HTMLElement | null>(null);
  const [groupLoading, setGroupLoading] = useState(false);
  const [groupError, setGroupError] = useState<unknown>(null);
  const [groupRefresh, setGroupRefresh] = useState(0);
  const [cursor, setCursor] = useState<string | null>(null);
  const [moreBusy, setMoreBusy] = useState(false);
  const [moreError, setMoreError] = useState<unknown>(null);

  const page = useAsync(
    () =>
      api.get<Page<Alert>>('/alerts', {
        status,
        priority: priority || undefined,
        q: query || undefined,
        pageSize: 50,
      }),
    [api, status, priority, query],
  );

  useEffect(() => {
    if (page.data) {
      setItems(page.data.items);
      setCursor(page.data.nextCursor);
      setMoreError(null);
    }
  }, [page.data]);

  // En vivo: una alerta nueva o cambiada recarga la primera página de la cola.
  useChanges(['alert'], () => page.reload());

  useEffect(() => {
    if (!groupAlert) return undefined;
    let cancelled = false;
    setGroupLoading(true);
    setGroupError(null);
    setGroupDetails(null);
    void api.get<{
      group: AlertGroupView | null;
      alertIds: readonly string[];
      alerts?: readonly AlertGroupMember[];
    }>(
      `/alerts/${encodeURIComponent(groupAlert.id)}/group`,
    ).then((result) => {
      if (cancelled) return;
      if (!result.group) {
        setGroupError(new Error('El grupo ya no está disponible. Actualiza la cola e inténtalo de nuevo.'));
      } else {
        setGroupDetails({
          group: result.group,
          alertIds: result.alertIds,
          alerts: result.alerts ?? [],
        });
      }
    }).catch((error: unknown) => {
      if (!cancelled) setGroupError(error);
    }).finally(() => {
      if (!cancelled) setGroupLoading(false);
    });
    return () => { cancelled = true; };
  }, [api, groupAlert, groupRefresh]);

  const loadMore = async () => {
    if (!cursor || moreBusy) return;
    setMoreBusy(true);
    setMoreError(null);
    try {
      const next = await api.get<Page<Alert>>('/alerts', {
        status,
        priority: priority || undefined,
        q: query || undefined,
        pageSize: 50,
        cursor,
      });
      setItems((current) => [...current, ...next.items]);
      setCursor(next.nextCursor);
    } catch (failure) {
      setMoreError(failure);
    } finally {
      setMoreBusy(false);
    }
  };

  const queueRows = useMemo(() => collapseVisibleGroups(items), [items]);

  // Pulsar una alerta siempre abre su detalle (y desde ahí «Investigar»), también si está agrupada:
  // el grupo se abre solo con «Ver grupo».
  const openRow = (alert: AlertQueueRow) => onSelect(alert.id);

  // El panel del grupo está sobre la tabla: se lleva a la vista para que el clic tenga respuesta.
  useEffect(() => {
    if (!groupAlert) return;
    const panel = groupPanelRef.current;
    panel?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
    panel?.focus?.({ preventScroll: true });
  }, [groupAlert]);

  const columns: Array<EuiBasicTableColumn<AlertQueueRow>> = [
    {
      field: 'priority',
      name: 'Prioridad',
      width: '104px',
      render: (value: Priority) => <PriorityMark priority={value} />,
      mobileOptions: { header: false },
    },
    {
      field: 'title',
      name: 'Alerta y por qué saltó',
      truncateText: false,
      render: (_value: string, alert: AlertQueueRow) => (
        <AlertQueueTitle
          alert={alert}
          basePath={basePath}
          onOpen={() => openRow(alert)}
          onShowGroup={(group) => setGroupAlert(group)}
          groupVisibleCount={alert.groupVisibleCount}
          expandedGroupId={groupAlert?.id}
        />
      ),
      mobileOptions: { header: false },
    },
    {
      field: 'status',
      name: 'Estado',
      width: '120px',
      render: (value: AlertStatus) => (
        <EuiBadge color="hollow">{ALERT_STATUS_LABEL[value]}</EuiBadge>
      ),
    },
    {
      field: 'assigneeId',
      name: 'Responsable',
      width: '140px',
      render: (value: string | null) => <Person id={value} viewerId={session.subjectId} />,
    },
    {
      field: 'occurredAt',
      name: 'Ocurrió',
      width: '120px',
      render: (value: string) => <Timestamp iso={value} focusable={false} />,
    },
  ];

  return (
    <B89Page
      title="Cola de alertas"
      description="Las más urgentes primero. Abre una para ver por qué saltó y qué hacer."
    >
      <EuiTabs size="s" className="b89Tabs">
        {STATUS_TABS.map((tab) => (
          <EuiTab key={tab.id} isSelected={status === tab.id} onClick={() => setStatus(tab.id)}>
            {tab.label}
            {status === tab.id && page.data?.totalCount !== undefined && (
              <span className="b89TabCount">{page.data.totalCount}</span>
            )}
          </EuiTab>
        ))}
      </EuiTabs>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="s" responsive wrap className="b89Filters">
        <EuiFlexItem grow={3}>
          <EuiFieldSearch
            fullWidth
            compressed
            placeholder="Buscar por título, usuario o IP"
            value={search}
            onChange={(event) => setSearch(event.target.value.slice(0, 120))}
            onSearch={(value) => setQuery(value.trim().slice(0, 120))}
            aria-label="Buscar alertas"
          />
        </EuiFlexItem>
        <EuiFlexItem grow={1}>
          <PriorityFilter priority={priority} onChange={setPriority} />
        </EuiFlexItem>
      </EuiFlexGroup>
      <PriorityFilterNotice
        priority={priority}
        onChange={setPriority}
        total={page.loading ? undefined : page.data?.totalCount}
      />
      <EuiSpacer size="m" />
      {page.error ? (
        <ErrorCallout error={page.error} onRetry={page.reload} />
      ) : (
        <DataZone>
          {items.length > queueRows.length && (
            <p className="b89AlertQueueMeta" role="status">
              {items.length} alertas cargadas · {queueRows.length} filas visibles. Las alertas agrupables se muestran juntas; P1 y P2 conservan filas separadas.
            </p>
          )}
          {groupAlert && (
            <section
              id="b89AlertGroupPanel"
              ref={groupPanelRef}
              tabIndex={-1}
              className="b89AlertGroupPanel"
              aria-labelledby="b89AlertGroupTitle"
            >
              <div className="b89AlertGroupPanel__header">
                <h2 id="b89AlertGroupTitle">Grupo de alertas</h2>
                <EuiButtonEmpty size="xs" onClick={() => setGroupAlert(null)}>Cerrar detalle</EuiButtonEmpty>
              </div>
              {groupLoading && <EuiLoadingContent lines={1} />}
              {groupError && <ErrorCallout error={groupError} />}
              {groupDetails && (
                <>
                  <p>
                    <strong>{groupDetails.group.alertCount} alertas</strong>
                    {' · '}desde <Timestamp iso={groupDetails.group.firstSeenAt} focusable={false} />
                    {' · '}última <Timestamp iso={groupDetails.group.lastSeenAt} focusable={false} />
                  </p>
                  <p className="b89Muted">
                    {groupDetails.group.coarse
                      ? 'Coinciden por regla y entidad; esta agrupación es amplia y no confirma por sí sola que los eventos sean duplicados.'
                      : 'Comparten la misma huella de señal. La agrupación organiza la cola y no descarta eventos.'}
                    {groupDetails.group.coarse && ['P1', 'P2'].includes(groupDetails.group.highestPriority)
                      ? ' Las alertas P1/P2 se conservan como filas independientes.'
                      : ''}
                  </p>
                  <AlertGroupMembers
                    details={groupDetails}
                    basePath={basePath}
                    viewerId={session.subjectId}
                    selectedId={selectedId}
                    onOpen={onSelect}
                  />
                  {groupDetails.group.alertCount > groupDetails.alertIds.length && (
                    <p className="b89Muted">
                      El detalle devuelve {groupDetails.alertIds.length} de {groupDetails.group.alertCount} miembros como máximo.
                    </p>
                  )}
                  {can(CAPABILITIES.alertsTriage) && groupDetails.group.alertCount > 1 && (
                    <GroupCloseControls
                      anchorAlertId={groupAlert.id}
                      group={groupDetails.group}
                      membersLoaded={groupDetails.alertIds.length === groupDetails.group.alertCount}
                      onClosed={() => page.reload()}
                      onConflict={() => {
                        page.reload();
                        setGroupRefresh((value) => value + 1);
                      }}
                    />
                  )}
                </>
              )}
            </section>
          )}
          <EuiBasicTable<AlertQueueRow>
            items={queueRows}
            columns={columns}
            loading={page.loading}
            responsive
            tableLayout="auto"
            rowProps={(alert) => ({
              // Ayuda para el ratón; con teclado se abre con el botón del título.
              onClick: () => openRow(alert),
              className: `b89Row b89Row--p${alert.priority.slice(1)}${
                alert.id === selectedId ? ' euiTableRow-isSelected' : ''
              }`,
              'data-test-subj': `b89AlertRow-${alert.id}`,
            })}
            noItemsMessage={
              page.loading
                ? 'Cargando alertas…'
                : query || priority
                  ? 'Ninguna alerta coincide con los filtros. Quita un filtro para ampliar la búsqueda.'
                  : status === 'open'
                    ? 'La cola está al día: no hay alertas abiertas.'
                    : 'No hay alertas en este estado.'
            }
          />
          {moreError != null && <ErrorCallout error={moreError} onRetry={() => void loadMore()} />}
          {cursor && (
            <>
              <EuiSpacer size="s" />
              <EuiButtonEmpty size="s" onClick={() => void loadMore()} isLoading={moreBusy}>
                Ver más alertas ({items.length} mostradas)
              </EuiButtonEmpty>
            </>
          )}
        </DataZone>
      )}
      {selectedId && (
        <AlertFlyout
          alertId={selectedId}
          basePath={basePath}
          onClose={() => onSelect(null)}
          onChanged={() => page.reload()}
        />
      )}
    </B89Page>
  );
}

/** Miembro de un grupo tal como lo resume `GET /alerts/:id/group` (APIs anteriores: solo ids). */
export interface AlertGroupMember {
  readonly id: string;
  readonly title: string;
  readonly priority: Priority;
  readonly status: AlertStatus;
  readonly assigneeId: string | null;
  readonly occurredAt: string;
}

interface AlertGroupDetails {
  readonly group: AlertGroupView;
  readonly alertIds: readonly string[];
  readonly alerts: readonly AlertGroupMember[];
}

/**
 * Alertas del grupo, legibles y abribles: prioridad, título, estado, responsable y hora, con
 * «Ver detalle» (abre la alerta aquí) e «Investigar» (abre la investigación).
 */
export function AlertGroupMembers({
  details,
  basePath,
  viewerId,
  selectedId,
  onOpen,
}: {
  readonly details: Pick<AlertGroupDetails, 'alertIds' | 'alerts'>;
  readonly basePath: string;
  readonly viewerId: string;
  readonly selectedId: string | null;
  readonly onOpen: (id: string) => void;
}) {
  const known = new Map(details.alerts.map((alert) => [alert.id, alert]));
  return (
    <div className="b89AlertGroupMembers">
      <h3>Alertas del grupo ({details.alertIds.length})</h3>
      <ul>
        {details.alertIds.map((id) => {
          const alert = known.get(id);
          return (
            <li key={id} className={id === selectedId ? 'b89AlertGroupMembers__selected' : undefined}>
              {alert ? (
                <>
                  <PriorityMark priority={alert.priority} />
                  <span className="b89AlertGroupMembers__main">
                    <button
                      type="button"
                      className="b89LinkButton"
                      onClick={() => onOpen(id)}
                      data-b89-no-translate=""
                    >
                      {cleanAlertTitle(alert.title)}
                    </button>
                    <span className="b89CellMeta">
                      {ALERT_STATUS_LABEL[alert.status]} · <Person id={alert.assigneeId} viewerId={viewerId} />{' '}
                      · <Timestamp iso={alert.occurredAt} focusable={false} />
                    </span>
                  </span>
                </>
              ) : (
                <span className="b89AlertGroupMembers__main">
                  <button type="button" className="b89LinkButton" onClick={() => onOpen(id)}>
                    Alerta {id.slice(0, 8)}
                  </button>
                </span>
              )}
              <span className="b89AlertGroupMembers__actions">
                <EuiButtonEmpty size="xs" onClick={() => onOpen(id)}>
                  Ver detalle
                </EuiButtonEmpty>
                <EuiButtonEmpty size="xs" iconType="inspect" href={alertInvestigationHref(basePath, id)}>
                  Investigar
                </EuiButtonEmpty>
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

interface GroupCloseResult {
  readonly groupId: string;
  readonly decisionGroupId: string | null;
  readonly closed: number;
  readonly closedAlertIds: readonly string[];
  readonly skipped: readonly { readonly alertId: string; readonly reason: string }[];
}

function GroupCloseControls({
  anchorAlertId,
  group,
  membersLoaded,
  onClosed,
  onConflict,
}: {
  anchorAlertId: string;
  group: AlertGroupView;
  membersLoaded: boolean;
  onClosed: () => void;
  onConflict: () => void;
}) {
  const { api, notifications } = useConsole();
  const [expanded, setExpanded] = useState(false);
  const [verdict, setVerdict] = useState<AlertVerdict | ''>('');
  const [reason, setReason] = useState<GroupClosureReason | ''>('');
  const [evidenceType, setEvidenceType] = useState<GroupEvidenceType | ''>('');
  const [statement, setStatement] = useState('');
  const [legitimacyField, setLegitimacyField] = useState('');
  const [legitimacyValue, setLegitimacyValue] = useState('');
  const [evidenceKind, setEvidenceKind] = useState<GroupEvidenceKind | ''>('');
  const [evidenceRef, setEvidenceRef] = useState('');
  const [confirmCoarse, setConfirmCoarse] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<GroupCloseResult | null>(null);

  const allowedReasons = verdict
    ? GROUP_CLOSURE_REASONS.filter((option) =>
        GROUP_REASON_VERDICTS[option.value].includes(verdict),
      )
    : [];
  const statementLength = statement.trim().length;
  const referenceRuleMatches =
    (reason !== 'DUPLICADA' || evidenceKind === 'alert' || evidenceKind === 'incident') &&
    ((reason !== 'TP_BENIGNO_PRUEBA_O_PENTEST' && reason !== 'TP_RIESGO_ACEPTADO') ||
      evidenceKind === 'ticket' ||
      evidenceKind === 'url');
  const evidenceComplete = Boolean(evidenceKind && evidenceRef.trim() && referenceRuleMatches);
  const legitimacyComplete =
    reason !== 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA' || Boolean(legitimacyField.trim());
  const formDisabled = busy || !membersLoaded || group.alertCount > GROUP_CLOSE_LIMIT;
  const canSubmit =
    membersLoaded &&
    group.alertCount >= 2 &&
    group.alertCount <= GROUP_CLOSE_LIMIT &&
    Boolean(verdict && reason && evidenceType) &&
    statementLength >= 20 &&
    statement.length <= 2000 &&
    evidenceComplete &&
    legitimacyComplete &&
    (!group.coarse || confirmCoarse) &&
    !result &&
    !busy;

  const changeVerdict = (next: AlertVerdict | '') => {
    setVerdict(next);
    setReason((current) =>
      current && next && GROUP_REASON_VERDICTS[current].includes(next)
        ? current
        : '',
    );
  };

  const submit = async () => {
    if (!canSubmit || !verdict || !reason || !evidenceType || !evidenceKind) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const response = await api.post<GroupCloseResult>(
        `/alerts/${encodeURIComponent(anchorAlertId)}/group/close`,
        {
          expectedAlertCount: group.alertCount,
          verdict,
          confirmCoarse: group.coarse ? confirmCoarse : undefined,
          closure: {
            reason,
            justification: {
              evidenceType,
              statement: statement.trim(),
              ...(legitimacyField.trim() ? { legitimacyField: legitimacyField.trim() } : {}),
              ...(legitimacyValue.trim() ? { legitimacyValue: legitimacyValue.trim() } : {}),
            },
            evidenceRefs: [{ kind: evidenceKind, ref: evidenceRef.trim() }],
          },
        },
      );
      setResult(response);
      if (response.closed > 0) {
        notifications.toasts.addSuccess({
          title: 'Cierre grupal procesado',
          text: `${response.closed} ${response.closed === 1 ? 'alerta cerrada' : 'alertas cerradas'}; ${response.skipped.length} omitidas por seguridad.`,
        });
      }
      onClosed();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  const skipLabels: Readonly<Record<string, string>> = {
    P1_P2: 'Prioridad P1/P2',
    INCIDENT_LINKED: 'Vinculada a un incidente',
    ALREADY_CLOSED: 'Ya cerrada',
    ASSIGNED_TO_OTHER: 'Asignada a otra persona',
    NOT_ASSIGNED: 'Sin asignar a esta persona',
    VERDICT_MISMATCH: 'Conclusión distinta',
    UNSUPPORTED_STATUS: 'Estado no compatible',
  };
  const skipCounts = (result?.skipped ?? []).reduce<Record<string, number>>((counts, item) => {
    counts[item.reason] = (counts[item.reason] ?? 0) + 1;
    return counts;
  }, {});

  return (
    <div className="b89AlertGroupForm">
      <EuiSpacer size="s" />
      {!expanded ? (
        <EuiButton
          size="s"
          iconType="check"
          isDisabled={group.alertCount < 2}
          onClick={() => setExpanded(true)}
        >
          Preparar cierre grupal
        </EuiButton>
      ) : (
        <>
          <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" gutterSize="s" responsive>
            <EuiFlexItem>
              <EuiTitle size="xxs"><h3>Cerrar alertas elegibles</h3></EuiTitle>
            </EuiFlexItem>
            <EuiFlexItem grow={false}>
              <EuiButtonEmpty
                size="xs"
                onClick={() => setExpanded(false)}
                disabled={busy}
              >
                Cancelar
              </EuiButtonEmpty>
            </EuiFlexItem>
          </EuiFlexGroup>
          <EuiText size="s" color="subdued">
            <p>
              Se revisará todo el grupo, aunque parte no aparezca en los filtros actuales. La misma
              conclusión y evidencia se aplicará a las alertas elegibles. Las P1/P2 de coincidencia amplia, las alertas de
              incidentes y alertas asignadas a otra persona se conservarán y aparecerán como
              omitidas.
            </p>
          </EuiText>
          {group.alertCount > GROUP_CLOSE_LIMIT && (
            <EuiCallOut color="warning" title="Grupo demasiado grande">
              El cierre grupal admite hasta {GROUP_CLOSE_LIMIT} alertas por operación. Las alertas no se han modificado.
            </EuiCallOut>
          )}
          {!membersLoaded && group.alertCount <= GROUP_CLOSE_LIMIT && (
            <EuiCallOut color="warning" title="No se cargó el grupo completo">
              Actualiza la cola antes de cerrar. La operación requiere confirmar todos los miembros del grupo.
            </EuiCallOut>
          )}
          {group.coarse && (
            <EuiCallOut color="warning" title="Coincidencia amplia">
              El grupo solo coincide por regla y entidad; puede incluir actividad distinta. Revisa el alcance antes de continuar.
            </EuiCallOut>
          )}
          <EuiFlexGroup gutterSize="m" responsive>
            <EuiFlexItem>
              <EuiFormRow label="Conclusión" fullWidth>
                <EuiSelect
                  fullWidth
                  value={verdict}
                  onChange={(event) => changeVerdict(event.target.value as AlertVerdict | '')}
                  options={[
                    { value: '', text: 'Elige una conclusión…' },
                    ...ALERT_VERDICTS.map((value) => ({ value, text: VERDICT_LABEL[value] })),
                  ]}
                  disabled={formDisabled}
                />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem>
              <EuiFormRow label="Motivo de cierre" fullWidth>
                <EuiSelect
                  fullWidth
                  value={reason}
                  onChange={(event) => setReason(event.target.value as GroupClosureReason | '')}
                  options={[
                    { value: '', text: verdict ? 'Elige un motivo compatible…' : 'Elige primero una conclusión…' },
                    ...allowedReasons,
                  ]}
                  disabled={formDisabled || !verdict}
                />
              </EuiFormRow>
            </EuiFlexItem>
          </EuiFlexGroup>
          <EuiFormRow label="Tipo de evidencia" fullWidth>
            <EuiSelect
              fullWidth
              value={evidenceType}
              onChange={(event) => setEvidenceType(event.target.value as GroupEvidenceType | '')}
              options={[
                { value: '', text: 'Elige el tipo de evidencia…' },
                ...GROUP_EVIDENCE_TYPES,
              ]}
              disabled={formDisabled}
            />
          </EuiFormRow>
          <EuiFormRow
            label="Qué demuestra la decisión"
            helpText={`${statementLength}/2000 · mínimo 20 caracteres`}
            fullWidth
          >
            <EuiTextArea
              fullWidth
              rows={3}
              maxLength={2000}
              value={statement}
              onChange={(event) => setStatement(event.target.value)}
              disabled={formDisabled}
            />
          </EuiFormRow>
          {reason === 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA' && (
            <EuiFlexGroup gutterSize="m" responsive>
              <EuiFlexItem>
                <EuiFormRow label="Dato observable" helpText="Obligatorio para actividad legítima conocida" fullWidth>
                  <EuiFieldText fullWidth maxLength={128} placeholder="process.sha256" value={legitimacyField} onChange={(event) => setLegitimacyField(event.target.value)} disabled={formDisabled} />
                </EuiFormRow>
              </EuiFlexItem>
              <EuiFlexItem>
                <EuiFormRow label="Valor observado" fullWidth>
                  <EuiFieldText fullWidth maxLength={256} placeholder="Valor observado" value={legitimacyValue} onChange={(event) => setLegitimacyValue(event.target.value)} disabled={formDisabled} />
                </EuiFormRow>
              </EuiFlexItem>
            </EuiFlexGroup>
          )}
          <EuiFlexGroup gutterSize="m" responsive>
            <EuiFlexItem grow={1}>
              <EuiFormRow label="Referencia de evidencia" fullWidth>
                <EuiSelect
                  fullWidth
                  value={evidenceKind}
                  onChange={(event) => setEvidenceKind(event.target.value as GroupEvidenceKind | '')}
                  options={[
                    { value: '', text: 'Tipo de referencia…' },
                    ...GROUP_EVIDENCE_KINDS,
                  ]}
                  disabled={formDisabled}
                />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem grow={2}>
              <EuiFormRow
                label="Identificador o URL"
                helpText={!referenceRuleMatches ? 'Este motivo exige una alerta/incidente o un ticket/URL.' : undefined}
                fullWidth
              >
                <EuiFieldText fullWidth maxLength={512} value={evidenceRef} onChange={(event) => setEvidenceRef(event.target.value)} disabled={formDisabled} />
              </EuiFormRow>
            </EuiFlexItem>
          </EuiFlexGroup>
          {group.coarse && (
            <EuiCheckbox
              id="b89ConfirmCoarseGroupClose"
              checked={confirmCoarse}
              onChange={(event) => setConfirmCoarse(event.target.checked)}
              label="Confirmo que revisé la coincidencia amplia y deseo cerrar las alertas elegibles."
              disabled={formDisabled}
            />
          )}
          {error && (
            <>
              <ErrorCallout error={error} />
              {error instanceof B89ApiError && error.code === 'STATE_CONFLICT' && (
                <EuiButtonEmpty
                  size="s"
                  iconType="refresh"
                  onClick={() => {
                    setError(null);
                    onConflict();
                  }}
                >
                  Actualizar el grupo
                </EuiButtonEmpty>
              )}
            </>
          )}
          {result && (
            <EuiCallOut
              color={result.closed > 0 ? 'success' : 'warning'}
              title={result.closed > 0
                ? `${result.closed} ${result.closed === 1 ? 'alerta cerrada' : 'alertas cerradas'}`
                : 'No hubo alertas elegibles para cerrar'}
            >
              {result.skipped.length === 0 ? (
                <p>No se omitió ninguna alerta.</p>
              ) : (
                <p>
                  {result.skipped.length} omitidas: {Object.entries(skipCounts)
                    .map(([key, count]) => `${skipLabels[key] ?? key}: ${count}`)
                    .join(' · ')}
                </p>
              )}
            </EuiCallOut>
          )}
          <EuiSpacer size="s" />
          <EuiButton
            fill
            size="s"
            iconType="check"
            isLoading={busy}
            isDisabled={!canSubmit}
            onClick={() => void submit()}
          >
            Aplicar cierre al grupo
          </EuiButton>
        </>
      )}
    </div>
  );
}

type FlyoutMode = 'idle' | 'classify' | 'close' | 'incident';

const COMMAND_OF: Partial<Record<AlertActionId, AlertCommandName>> = {
  take: 'acknowledge',
  assign_me: 'assign',
  escalate: 'escalate',
  reopen: 'reopen',
};

export function AlertFlyout({
  alertId,
  basePath,
  onClose,
  onChanged,
  inInvestigation = false,
}: {
  alertId: string;
  basePath: string;
  onClose: () => void;
  onChanged: (alert: Alert) => void;
  /** Abierto sobre la investigación: sin el botón «Investigar», que llevaría a la misma página. */
  inInvestigation?: boolean;
}) {
  const { api, session, can, notifications } = useConsole();
  const mobile = useIsMobile();
  const loaded = useAsync(
    () => api.get<{ alert: Alert }>(`/alerts/${encodeURIComponent(alertId)}`),
    [api, alertId],
  );
  const [alert, setAlert] = useState<Alert | null>(null);
  const [mode, setMode] = useState<FlyoutMode>('idle');
  const [verdict, setVerdict] = useState<AlertVerdict | ''>('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const formRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (loaded.data) setAlert(loaded.data.alert);
  }, [loaded.data]);

  // Hallazgo DLP: los datos (tipo, archivo, huella) están en el documento original de Wazuh.
  const dlpRule = alert && isDlpFindingRule(alert.ruleId) ? alert.ruleId : null;
  const dlpSource = useAsync(
    () =>
      alert && dlpRule
        ? fetchSource(basePath, {
            ...(alert.rawRef?.startsWith('raw:') ? { id: alert.rawRef.slice(4) } : {}),
            ruleId: dlpRule,
            at: alert.occurredAt,
            description: alert.title.replace(/\s*\(wazuh \d+\)\s*$/u, ''),
          })
        : Promise.resolve(null),
    [basePath, alert?.id, dlpRule],
  );
  const dlpEvidence = dlpSource.data?.event ? dlpEvidenceOf(dlpSource.data.event.raw) : null;

  // Al abrir un formulario, se lleva a la vista y el foco va a su primer campo.
  useEffect(() => {
    if (mode === 'idle' || !formRef.current) return;
    formRef.current.scrollIntoView?.({ block: 'start', behavior: 'smooth' });
    formRef.current.querySelector<HTMLElement>('select, textarea, input')?.focus();
  }, [mode]);

  // Si otra persona cambia esta alerta mientras está abierta, se recarga (no al editar).
  useChanges(['alert'], (changes, resync) => {
    if (mode === 'idle' && (resync || changes.some((c) => c.resource.id === alertId)))
      loaded.reload();
  });

  const command = async (
    action: AlertActionId,
    name: AlertCommandName,
    extra: Record<string, unknown> = {},
  ) => {
    if (!alert) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.post<{
        alert: Alert;
        groupPropagation?: {
          matched: number;
          updated: number;
          skipped: number;
          failed: number;
          truncated: boolean;
        };
      }>(
        `/alerts/${encodeURIComponent(alert.id)}/commands`,
        { name, expectedRevision: alert.revision, ...extra },
      );
      setAlert(result.alert);
      onChanged(result.alert);
      setMode('idle');
      setNote('');
      setVerdict('');
      const propagation = result.groupPropagation;
      notifications.toasts.addSuccess({
        title: ALERT_ACTION_DONE[action],
        ...(propagation
          ? {
              text:
                `${propagation.updated} de ${propagation.matched} alertas con la misma huella fina ` +
                `se actualizaron${propagation.failed ? `; ${propagation.failed} encontraron un conflicto` : ''}` +
                `${propagation.truncated ? '. El grupo supera el límite de esta operación.' : '.'}`,
            }
          : {}),
      });
    } catch (failure) {
      setError(failure);
      if (failure instanceof B89ApiError && failure.code === 'STATE_CONFLICT') loaded.reload();
    } finally {
      setBusy(false);
    }
  };

  const run = (action: AlertActionId) => {
    if (action === 'classify') return setMode('classify');
    if (action === 'close') return setMode('close');
    if (action === 'open_incident') return setMode('incident');
    const name = COMMAND_OF[action];
    if (!name) return undefined;
    return void command(action, name, action === 'assign_me' ? { assigneeId: session.subjectId } : {});
  };

  const plan = alert
    ? alertActionPlan(alert, session.subjectId, {
        canTriage: can(CAPABILITIES.alertsTriage),
        canAssign: can(CAPABILITIES.alertsAssign),
        canOpenIncident: can(CAPABILITIES.incidentsWrite),
      })
    : null;
  const noteLength = note.trim().length;
  const noteValid = noteLength >= NOTE_MIN && note.length <= NOTE_MAX;
  const noteRequired = mode === 'classify' || (mode === 'close' && alert?.status !== 'triaged');
  const submitBlocked =
    mode === 'classify' ? !verdict || !noteValid : noteRequired ? !noteValid : false;
  const blockedReason =
    mode === 'classify' && !verdict
      ? 'Elige la conclusión para guardar.'
      : noteRequired && !noteValid
        ? `Escribe al menos ${NOTE_MIN} caracteres en la nota para guardar.`
        : null;
  const title = alert ? cleanAlertTitle(alert.title) : 'Alerta';

  return (
    <EuiFlyout
      onClose={onClose}
      size={mobile ? 'l' : 'm'}
      ownFocus={mobile}
      className="b89Flyout"
      aria-labelledby="b89AlertTitle"
    >
      <EuiFlyoutHeader hasBorder>
        <div lang="es-PE" translate="no">
          {alert && (
            <span className="b89AlertHead__source">
              <PriorityMark priority={alert.priority} />
              <VendorLogo id={vendorOfTitle(alert.title)} basePath={basePath} size="s" />
            </span>
          )}
          <EuiSpacer size="xs" />
          <EuiTitle size="s">
            <h2 id="b89AlertTitle" data-b89-no-translate="">
              {title}
            </h2>
          </EuiTitle>
          {alert && (
            <EuiText size="xs" color="subdued">
              <p className="b89AlertHead__facts">
                {ALERT_STATUS_LABEL[alert.status]} · Responsable:{' '}
                <Person id={alert.assigneeId} viewerId={session.subjectId} /> ·{' '}
                <Timestamp iso={alert.occurredAt} />
              </p>
            </EuiText>
          )}
          {alert && !inInvestigation && (
            <>
              <EuiSpacer size="s" />
              <EuiFlexGroup gutterSize="s" responsive={false} wrap>
                <EuiFlexItem grow={false}>
                  <EuiButton
                    size="s"
                    iconType="inspect"
                    href={alertInvestigationHref(basePath, alert.id)}
                    data-test-subj="b89InvestigateAlert"
                  >
                    Investigar
                  </EuiButton>
                </EuiFlexItem>
                {can(CAPABILITIES.investigationsRun) && (
                  <EuiFlexItem grow={false}>
                    <EuiButtonEmpty
                      size="s"
                      href={`${basePath}/app/b89-ai-analyst?alertId=${encodeURIComponent(alert.id)}`}
                      data-test-subj="b89InvestigateWithAnalyst"
                    >
                      Pedir análisis al Analista IA
                    </EuiButtonEmpty>
                  </EuiFlexItem>
                )}
              </EuiFlexGroup>
            </>
          )}
        </div>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <div lang="es-PE" translate="no">
          {loaded.error != null && <ErrorCallout error={loaded.error} onRetry={loaded.reload} />}
          {!alert && loaded.loading && <EmptyLine>Cargando la alerta…</EmptyLine>}
          {alert && mode !== 'idle' && (
            <div ref={formRef} className="b89AlertForm">
              {mode === 'classify' && (
                <>
                  <EuiTitle size="xxs">
                    <h3>Clasificar la alerta</h3>
                  </EuiTitle>
                  <EuiSpacer size="s" />
                  <EuiFormRow label="Conclusión" fullWidth>
                    <EuiSelect
                      fullWidth
                      value={verdict}
                      onChange={(event) => setVerdict(event.target.value as AlertVerdict)}
                      options={[
                        { value: '', text: 'Elige una conclusión…' },
                        ...ALERT_VERDICTS.map((value) => ({ value, text: VERDICT_LABEL[value] })),
                      ]}
                    />
                  </EuiFormRow>
                  <NoteField note={note} onChange={setNote} required />
                </>
              )}
              {mode === 'close' && (
                <>
                  <EuiTitle size="xxs">
                    <h3>Cerrar la alerta</h3>
                  </EuiTitle>
                  <EuiSpacer size="s" />
                  <NoteField
                    note={note}
                    onChange={setNote}
                    required={alert.status !== 'triaged'}
                    help={
                      alert.status !== 'triaged'
                        ? 'Aún no tiene conclusión: explica por qué se cierra.'
                        : undefined
                    }
                  />
                </>
              )}
              {mode === 'incident' && (
                <OpenIncidentForm
                  alert={alert}
                  onCancel={() => setMode('idle')}
                  onOpened={(incidentId) => {
                    notifications.toasts.addSuccess({
                      title: ALERT_ACTION_DONE.open_incident,
                      text: `Puedes seguirlo en Incidentes (${incidentId}).`,
                    });
                    setMode('idle');
                    loaded.reload();
                  }}
                />
              )}
              <EuiSpacer size="l" />
            </div>
          )}
          {alert && dlpRule && (
            <>
              {dlpEvidence ? (
                <DlpEvidencePanel evidence={dlpEvidence} alert={alert} basePath={basePath} />
              ) : dlpSource.loading ? (
                <EmptyLine>Cargando lo que encontró RabbitDLP…</EmptyLine>
              ) : (
                <EmptyLine>
                  No se pudo leer el hallazgo original en Wazuh (permisos del índice o evento ya
                  rotado). «Investigar» muestra lo que haya.
                </EmptyLine>
              )}
              <EuiSpacer size="l" />
            </>
          )}
          {alert && (
            <>
              <AlertGuidePanel
                title={alert.title}
                reasons={alert.reasons}
                priority={alert.priority}
                entities={alert.entities}
                score={alert.score}
                ruleId={alert.ruleId}
                explanation={alert.explanation}
                framed={false}
              />
              <EuiSpacer size="l" />
              <EuiTitle size="xxs">
                <h3>Involucrados</h3>
              </EuiTitle>
              <EuiSpacer size="s" />
              {alert.entities.length === 0 ? (
                <EmptyLine>El evento no trae usuario, IP ni equipo.</EmptyLine>
              ) : (
                <ul className="b89List">
                  {alert.entities.map((entity, index) => {
                    const discover = discoverUrlForEntity(basePath, entity, alert.occurredAt);
                    return (
                      <li key={entity.ref ?? `${entity.kind}-${index}`}>
                        <span className="b89Muted">
                          {ENTITY_KIND_LABEL[entity.kind] ?? entity.kind}
                        </span>{' '}
                        <Mono>{entity.label}</Mono>
                        {discover && (
                          <>
                            {' '}
                            <a
                              className="b89InlineLink"
                              href={discover}
                              aria-label={`Ver qué más pasó con ${entity.label}, una hora antes y después`}
                            >
                              Ver qué más pasó (±1 h)
                            </a>
                          </>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
              <EuiSpacer size="l" />
              <dl className="b89KeyValues b89AlertFacts">
                <dt>Conclusión</dt>
                <dd>{alert.verdict ? VERDICT_LABEL[alert.verdict] : 'Sin clasificar'}</dd>
                <dt>Incidente</dt>
                <dd>
                  {alert.incidentId ? (
                    <a
                      href={`${basePath}/app/b89-incidents?id=${encodeURIComponent(alert.incidentId)}`}
                    >
                      Ver incidente vinculado
                    </a>
                  ) : (
                    'Sin incidente'
                  )}
                </dd>
              </dl>
              <details className="b89Guide__details">
                <summary>Identificador de la alerta</summary>
                <Mono>{alert.id}</Mono>
              </details>
            </>
          )}
        </div>
      </EuiFlyoutBody>
      {alert && plan && mode !== 'incident' && (
        <EuiFlyoutFooter>
          <div lang="es-PE" translate="no">
            {error != null && (
              <>
                <ErrorCallout error={error} />
                <EuiSpacer size="s" />
              </>
            )}
            {mode !== 'idle' ? (
              <>
                {blockedReason && (
                  <EuiText size="xs" color="subdued" className="b89FooterHint">
                    <p role="status">{blockedReason}</p>
                  </EuiText>
                )}
                <EuiFlexGroup gutterSize="s" responsive={false} wrap justifyContent="flexEnd">
                  <EuiFlexItem grow={false}>
                    <EuiButtonEmpty onClick={() => setMode('idle')} disabled={busy}>
                      Volver
                    </EuiButtonEmpty>
                  </EuiFlexItem>
                  <EuiFlexItem grow={false}>
                    <EuiButton
                      fill
                      isLoading={busy}
                      isDisabled={submitBlocked}
                      onClick={() =>
                        mode === 'classify'
                          ? void command('classify', 'triage', { verdict, note: note.trim() })
                          : void command('close', 'close', note.trim() ? { note: note.trim() } : {})
                      }
                    >
                      {mode === 'classify' ? 'Guardar conclusión' : 'Cerrar alerta'}
                    </EuiButton>
                  </EuiFlexItem>
                </EuiFlexGroup>
              </>
            ) : (
              <>
                {plan.hint && (
                  <EuiText size="xs" color="subdued" className="b89FooterHint">
                    <p>{plan.hint}</p>
                  </EuiText>
                )}
                {plan.actions.length > 0 && (
                  <EuiFlexGroup gutterSize="s" responsive={false} wrap justifyContent="flexEnd">
                    {plan.actions.map((action) => {
                      const button = (
                        <EuiButton
                          fill={action.primary}
                          isLoading={busy && action.primary}
                          isDisabled={busy}
                          onClick={() => run(action.id)}
                        >
                          {action.label}
                        </EuiButton>
                      );
                      return (
                        <EuiFlexItem grow={false} key={action.id}>
                          {action.help ? (
                            <EuiToolTip content={action.help}>{button}</EuiToolTip>
                          ) : (
                            button
                          )}
                        </EuiFlexItem>
                      );
                    })}
                  </EuiFlexGroup>
                )}
              </>
            )}
          </div>
        </EuiFlyoutFooter>
      )}
    </EuiFlyout>
  );
}

function NoteField({
  note,
  onChange,
  required,
  help,
}: {
  note: string;
  onChange: (value: string) => void;
  required: boolean;
  help?: string;
}) {
  const length = note.trim().length;
  const invalid = required && note.length > 0 && length < NOTE_MIN;
  return (
    <EuiFormRow
      label={required ? 'Nota (obligatoria)' : 'Nota (opcional)'}
      helpText={`${help ? `${help} ` : ''}${length} de ${NOTE_MAX} caracteres${required ? ` · mínimo ${NOTE_MIN}` : ''}`}
      isInvalid={invalid}
      error={invalid ? `Escribe al menos ${NOTE_MIN} caracteres.` : undefined}
      fullWidth
    >
      <EuiTextArea
        fullWidth
        rows={4}
        value={note}
        maxLength={NOTE_MAX}
        isInvalid={invalid}
        placeholder="Qué revisaste y por qué llegas a esta conclusión."
        onChange={(event) => onChange(event.target.value)}
      />
    </EuiFormRow>
  );
}

export function OpenIncidentForm({
  alert,
  onCancel,
  onOpened,
  initialSummary = '',
  heading = 'Abrir incidente desde esta alerta',
}: {
  alert: Alert;
  onCancel: () => void;
  onOpened: (incidentId: string) => void;
  /** Resumen precargado y editable (p. ej. la conclusión del Analista IA). */
  initialSummary?: string;
  heading?: string;
}) {
  const { api } = useConsole();
  const defaultSeverity = useMemo<IncidentSeverity>(
    () => (({ P1: 'critical', P2: 'high', P3: 'medium', P4: 'low' }) as const)[alert.priority],
    [alert.priority],
  );
  const [title, setTitle] = useState(() => cleanAlertTitle(alert.title));
  const [severity, setSeverity] = useState<IncidentSeverity>(defaultSeverity);
  const [summary, setSummary] = useState(initialSummary);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const missing = [
    title.trim().length === 0 ? 'el título' : null,
    summary.trim().length === 0 ? 'el resumen' : null,
  ].filter((part): part is string => Boolean(part));

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      onOpened(await openIncidentForAlert(api, alert, { title, severity, summary }));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <EuiTitle size="xxs">
        <h3>{heading}</h3>
      </EuiTitle>
      <EuiSpacer size="s" />
      {error != null && <ErrorCallout error={error} />}
      <EuiFormRow label="Título (obligatorio)" fullWidth>
        <EuiFieldText
          fullWidth
          value={title}
          maxLength={200}
          onChange={(e) => setTitle(e.target.value)}
        />
      </EuiFormRow>
      <EuiFormRow
        label="Severidad"
        fullWidth
        helpText={`Sugerida según la prioridad ${alert.priority} de la alerta.`}
      >
        <EuiSelect
          fullWidth
          value={severity}
          onChange={(event) => setSeverity(event.target.value as IncidentSeverity)}
          options={INCIDENT_SEVERITIES.map((value) => ({ value, text: SEVERITY_LABEL[value] }))}
        />
      </EuiFormRow>
      <EuiFormRow
        label="Resumen (obligatorio)"
        fullWidth
        helpText="Qué se sabe y qué falta confirmar, en 2 o 3 frases."
      >
        <EuiTextArea
          fullWidth
          rows={4}
          value={summary}
          onChange={(e) => setSummary(e.target.value)}
        />
      </EuiFormRow>
      <EuiSpacer size="m" />
      {missing.length > 0 && (
        <EuiText size="xs" color="subdued" className="b89FooterHint">
          <p>Falta {missing.join(' y ')} para abrir el incidente.</p>
        </EuiText>
      )}
      <EuiFlexGroup gutterSize="s" justifyContent="flexEnd" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty onClick={onCancel} disabled={busy}>
            Volver
          </EuiButtonEmpty>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton fill isLoading={busy} isDisabled={missing.length > 0} onClick={submit}>
            Abrir incidente
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
    </>
  );
}
