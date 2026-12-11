/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * RabbitDLP · grupos de política (docs/32-rabbitdlp-politicas-por-grupo.md).
 *
 * Cada equipo pertenece como máximo a un grupo. Sin grupo («Sin asignar») recibe la política base;
 * un grupo la hereda hasta que se le publica una propia. Las acciones con efecto en equipos
 * (trasladar, publicar, volver a heredar) muestran antes el alcance: qué equipos y qué cambia.
 *
 * Los componentes reciben datos y acciones por props (sin contexto) para probarse con marcado
 * estático; `dlp_view` hace las llamadas a la API.
 */

import React, { useMemo, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCheckbox,
  EuiConfirmModal,
  EuiFieldText,
  EuiFormRow,
  EuiLoadingContent,
  EuiSelect,
} from '@elastic/eui';
import type { DlpEndpoint, DlpGroup, DlpGroupPolicy } from '../api/dlp';
import { B89ApiError } from '../api/client';
import {
  groupMembers,
  groupNameOf,
  groupRollout,
  groupRolloutSentence,
  memberState,
  UNASSIGNED_GROUP_LABEL,
} from './dlp_model';
import { ErrorCallout, Timestamp } from './primitives';

export const GROUP_NAME_MAX = 80;
export const GROUP_MOVE_MAX = 100;

/** Un 409 en grupos casi siempre es «alguien cambió esto antes»: se explica sin jerga. */
export function GroupConflictNotice({ error }: { error: unknown }) {
  if (error instanceof B89ApiError && error.code === 'STATE_CONFLICT') {
    return (
      <p className="b89Dlp__groupError" role="alert">
        Otra persona cambió estos datos o el nombre ya está en uso. La lista se actualizó: revisa y
        vuelve a intentarlo.
      </p>
    );
  }
  return <ErrorCallout error={error} />;
}

/** Ejecuta una acción de modal: evita el doble envío y guarda el error para mostrarlo dentro. */
function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const inFlight = useRef(false);
  const run = async (action: () => Promise<void>, onDone: () => void) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
      onDone();
    } catch (reason) {
      setError(reason);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };
  return { busy, error, run, reset: () => setError(null) };
}

// ======================================================================== lista de grupos

export interface GroupsSectionProps {
  readonly groups: readonly DlpGroup[] | null;
  readonly groupsError: unknown;
  readonly endpoints: readonly DlpEndpoint[] | null;
  readonly canConfigure: boolean;
  readonly maximum?: number;
  /** Abre la política de un grupo; `null` abre la política base. */
  readonly onOpen: (group: DlpGroup | null) => void;
  readonly onCreate: (name: string) => Promise<void>;
  readonly onRename: (group: DlpGroup, name: string) => Promise<void>;
  readonly onArchive: (group: DlpGroup) => Promise<void>;
  readonly onMove: (destination: string | null, endpoints: readonly DlpEndpoint[]) => Promise<void>;
}

export function GroupsSection(props: GroupsSectionProps) {
  const { groups, groupsError, endpoints, canConfigure, maximum = 200 } = props;
  const [name, setName] = useState('');
  const [renaming, setRenaming] = useState<DlpGroup | null>(null);
  const [newName, setNewName] = useState('');
  const [archiving, setArchiving] = useState<DlpGroup | null>(null);
  const create = useAction();
  const rename = useAction();
  const archive = useAction();

  if (groupsError && !groups) return <ErrorCallout error={groupsError} />;
  if (!groups || !endpoints) return <EuiLoadingContent lines={3} />;

  const trimmed = name.trim();
  const atLimit = groups.length >= maximum;
  const rows: { group: DlpGroup | null; members: DlpEndpoint[] }[] = [
    { group: null, members: groupMembers(endpoints, null) },
    ...groups.map((group) => ({ group, members: groupMembers(endpoints, group.id) })),
  ];

  return (
    <>
      <section className="b89Panel" aria-labelledby="b89-dlp-groups">
        <div className="b89Panel__header">
          <h2 id="b89-dlp-groups">Grupos de política</h2>
          <span className="b89Panel__meta">
            {groups.length} {groups.length === 1 ? 'grupo' : 'grupos'}
          </span>
        </div>
        <p className="b89Dlp__groupIntro">
          Cada equipo recibe la política de su grupo. Los equipos sin grupo y los grupos sin
          política propia reciben la política base.
        </p>
        <div className="b89TableScroll">
          <table className="b89Dlp__table b89Dlp__groupTable">
            <thead>
              <tr>
                <th scope="col">Grupo</th>
                <th scope="col">Política</th>
                <th scope="col">Equipos</th>
                <th scope="col">
                  <span className="b89VisuallyHidden">Acciones</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ group, members }) => {
                const label = group ? group.name : UNASSIGNED_GROUP_LABEL;
                return (
                  <tr key={group?.id ?? 'unassigned'}>
                    <th scope="row">
                      <EuiButtonEmpty
                        size="s"
                        flush="left"
                        onClick={() => props.onOpen(group)}
                        aria-label={
                          group ? `Abrir la política de ${label}` : 'Abrir la política base'
                        }
                      >
                        {label}
                      </EuiButtonEmpty>
                    </th>
                    <td>
                      {!group ? (
                        <EuiBadge color="hollow">Política base</EuiBadge>
                      ) : group.inherited ? (
                        <EuiBadge color="hollow">Hereda la base</EuiBadge>
                      ) : (
                        <EuiBadge color="primary">Política propia</EuiBadge>
                      )}
                    </td>
                    <td>{groupRolloutSentence(groupRollout(members))}</td>
                    <td className="b89Dlp__groupActions">
                      {group && canConfigure && (
                        <>
                          <EuiButtonEmpty
                            size="xs"
                            onClick={() => {
                              setNewName(group.name);
                              rename.reset();
                              setRenaming(group);
                            }}
                          >
                            Renombrar
                          </EuiButtonEmpty>
                          <EuiButtonEmpty
                            size="xs"
                            color="danger"
                            isDisabled={members.length > 0}
                            title={
                              members.length > 0
                                ? 'Mueve antes sus equipos a otro grupo'
                                : undefined
                            }
                            onClick={() => {
                              archive.reset();
                              setArchiving(group);
                            }}
                          >
                            Archivar
                          </EuiButtonEmpty>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {canConfigure && (
          <form
            className="b89Dlp__groupCreate"
            onSubmit={(event) => {
              event.preventDefault();
              if (!trimmed || atLimit) return;
              void create.run(
                () => props.onCreate(trimmed),
                () => setName(''),
              );
            }}
          >
            <EuiFormRow
              label="Nuevo grupo"
              helpText={
                atLimit
                  ? `Se alcanzó el máximo de ${maximum} grupos. Archiva uno vacío para crear otro.`
                  : 'Nace heredando la política base; publícale una propia cuando quieras.'
              }
            >
              <EuiFieldText
                value={name}
                maxLength={GROUP_NAME_MAX}
                placeholder="Finanzas"
                disabled={atLimit}
                onChange={(event) => setName(event.target.value)}
              />
            </EuiFormRow>
            <EuiButton
              type="submit"
              size="s"
              isLoading={create.busy}
              isDisabled={!trimmed || atLimit}
            >
              Crear grupo
            </EuiButton>
            {Boolean(create.error) && <GroupConflictNotice error={create.error} />}
          </form>
        )}
      </section>

      {canConfigure && groups && endpoints && (
        <MovePanel groups={groups} endpoints={endpoints} onMove={props.onMove} />
      )}

      {renaming && (
        <EuiConfirmModal
          title={`Renombrar ${renaming.name}`}
          cancelButtonText="Cancelar"
          confirmButtonText="Guardar nombre"
          isLoading={rename.busy}
          confirmButtonDisabled={!newName.trim() || newName.trim() === renaming.name}
          onCancel={() => setRenaming(null)}
          onConfirm={() =>
            void rename.run(
              () => props.onRename(renaming, newName.trim()),
              () => setRenaming(null),
            )
          }
        >
          <EuiFormRow label="Nombre del grupo">
            <EuiFieldText
              value={newName}
              maxLength={GROUP_NAME_MAX}
              onChange={(event) => setNewName(event.target.value)}
            />
          </EuiFormRow>
          {Boolean(rename.error) && <GroupConflictNotice error={rename.error} />}
        </EuiConfirmModal>
      )}

      {archiving && (
        <EuiConfirmModal
          title={`¿Archivar ${archiving.name}?`}
          cancelButtonText="Cancelar"
          confirmButtonText="Archivar grupo"
          buttonColor="danger"
          isLoading={archive.busy}
          onCancel={() => setArchiving(null)}
          onConfirm={() =>
            void archive.run(
              () => props.onArchive(archiving),
              () => setArchiving(null),
            )
          }
        >
          <p>
            El grupo deja de aparecer en la lista y su nombre queda libre. Su historial de
            publicaciones se conserva en la auditoría.
          </p>
          {Boolean(archive.error) && <GroupConflictNotice error={archive.error} />}
        </EuiConfirmModal>
      )}
    </>
  );
}

// ======================================================================== traslado de equipos

function MovePanel({
  groups,
  endpoints,
  onMove,
}: {
  readonly groups: readonly DlpGroup[];
  readonly endpoints: readonly DlpEndpoint[];
  readonly onMove: GroupsSectionProps['onMove'];
}) {
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [destination, setDestination] = useState('');
  const [confirming, setConfirming] = useState(false);
  const move = useAction();

  const active = useMemo(
    () =>
      groupMembers(endpoints, null).concat(
        groups.flatMap((group) => groupMembers(endpoints, group.id)),
      ),
    [endpoints, groups],
  );
  const needle = query.trim().toLowerCase();
  const visible = active
    .filter((endpoint) => !needle || endpoint.hostname.toLowerCase().includes(needle))
    .sort((a, b) => a.hostname.localeCompare(b.hostname));
  const target = destination || null;
  // Solo se mueven los que cambian de grupo: elegir el mismo destino no es un traslado.
  const chosen = active.filter(
    (endpoint) => selected.has(endpoint.id) && (endpoint.groupId ?? null) !== target,
  );
  const targetName = groupNameOf(groups, target);
  const targetGroup = groups.find((group) => group.id === target);
  const toggle = (id: string) =>
    setSelected((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  if (active.length === 0) return null;
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-move">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-move">Mover equipos de grupo</h2>
        <span className="b89Panel__meta">{selected.size} seleccionados</span>
      </div>
      <div className="b89Dlp__toolbar">
        <EuiFieldText
          compressed
          placeholder="Buscar equipo"
          aria-label="Buscar equipo"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <EuiFormRow label="Destino" display="columnCompressed">
          <EuiSelect
            compressed
            value={destination}
            onChange={(event) => setDestination(event.target.value)}
            options={[
              { value: '', text: `${UNASSIGNED_GROUP_LABEL} (política base)` },
              ...groups.map((group) => ({ value: group.id, text: group.name })),
            ]}
          />
        </EuiFormRow>
        <EuiButton
          size="s"
          isDisabled={chosen.length === 0 || chosen.length > GROUP_MOVE_MAX}
          onClick={() => {
            move.reset();
            setConfirming(true);
          }}
        >
          {chosen.length > GROUP_MOVE_MAX
            ? `Máximo ${GROUP_MOVE_MAX} por traslado`
            : `Mover ${chosen.length} ${chosen.length === 1 ? 'equipo' : 'equipos'}`}
        </EuiButton>
      </div>
      <div className="b89TableScroll">
        <table className="b89Dlp__table">
          <thead>
            <tr>
              <th scope="col">
                <span className="b89VisuallyHidden">Seleccionar</span>
              </th>
              <th scope="col">Equipo</th>
              <th scope="col">Grupo actual</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((endpoint) => (
              <tr key={endpoint.id}>
                <td>
                  <EuiCheckbox
                    id={`b89-dlp-move-${endpoint.id}`}
                    checked={selected.has(endpoint.id)}
                    onChange={() => toggle(endpoint.id)}
                    aria-label={`Seleccionar ${endpoint.hostname}`}
                  />
                </td>
                <td>{endpoint.hostname}</td>
                <td>{groupNameOf(groups, endpoint.groupId)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {confirming && (
        <EuiConfirmModal
          title={`¿Mover ${chosen.length} ${chosen.length === 1 ? 'equipo' : 'equipos'} a ${targetName}?`}
          cancelButtonText="Cancelar"
          confirmButtonText="Mover"
          isLoading={move.busy}
          onCancel={() => setConfirming(false)}
          onConfirm={() =>
            void move.run(
              () => onMove(target, chosen),
              () => {
                setConfirming(false);
                setSelected(new Set());
              },
            )
          }
        >
          <p>
            Desde ahora reciben{' '}
            {targetGroup && !targetGroup.inherited
              ? `la política propia de ${targetName}`
              : 'la política base'}
            . Los equipos sin conexión la aplicarán al reconectarse.
          </p>
          <ul className="b89Dlp__moveList">
            {chosen.map((endpoint) => (
              <li key={endpoint.id}>
                {endpoint.hostname}: {groupNameOf(groups, endpoint.groupId)} → {targetName}
              </li>
            ))}
          </ul>
          {Boolean(move.error) && <GroupConflictNotice error={move.error} />}
        </EuiConfirmModal>
      )}
    </section>
  );
}

// ======================================================================== política de un grupo

export interface GroupScopeHeaderProps {
  readonly policy: DlpGroupPolicy;
  readonly members: readonly DlpEndpoint[];
  readonly canConfigure: boolean;
  /** El editor tiene cambios sin publicar (habilita «Guardar borrador»). */
  readonly dirty: boolean;
  readonly onBack: () => void;
  readonly onSaveDraft: () => Promise<void>;
  readonly onRestoreDraft: () => void;
  readonly onInherit: () => Promise<void>;
  readonly onLoadPublication: (generation: number) => Promise<void>;
}

export function GroupScopeHeader(props: GroupScopeHeaderProps) {
  const { policy, members, canConfigure } = props;
  const [inheriting, setInheriting] = useState(false);
  const draft = useAction();
  const inherit = useAction();
  const load = useAction();
  const rollout = groupRollout(members);
  const name = policy.group.name;

  return (
    <section className="b89Panel b89Dlp__groupScope" aria-labelledby="b89-dlp-group-scope">
      <EuiButtonEmpty size="xs" iconType="arrowLeft" flush="left" onClick={props.onBack}>
        Grupos
      </EuiButtonEmpty>
      <div className="b89Panel__header">
        <h2 id="b89-dlp-group-scope">Política de {name}</h2>
        {policy.inherited ? (
          <EuiBadge color="hollow">Hereda la base</EuiBadge>
        ) : (
          <EuiBadge color="primary">Política propia</EuiBadge>
        )}
      </div>
      <p className="b89Dlp__groupRollout" aria-live="polite">
        {groupRolloutSentence(rollout)}
      </p>
      {policy.inherited && (
        <p className="b89Dlp__groupIntro">
          Este grupo recibe la política base. Al publicar aquí pasa a tener una propia y los cambios
          de la base dejan de alcanzarlo.
        </p>
      )}

      {members.length > 0 && (
        <details>
          <summary>Equipos y estado de aplicación</summary>
          <ul className="b89Dlp__memberList">
            {members.map((endpoint) => (
              <li key={endpoint.id}>
                <span>{endpoint.hostname}</span> · {memberState(endpoint)}
              </li>
            ))}
          </ul>
        </details>
      )}

      {policy.history.length > 0 && (
        <details>
          <summary>Historial de publicaciones</summary>
          <ul className="b89Dlp__memberList">
            {policy.history.map((entry) => (
              <li key={entry.generation}>
                Revisión {entry.generation} ·{' '}
                {entry.inherited ? 'Volvió a la base' : 'Política propia'} · {entry.publishedBy} ·{' '}
                <Timestamp iso={entry.publishedAt} />
                {canConfigure && !entry.inherited && (
                  <EuiButtonEmpty
                    size="xs"
                    isLoading={load.busy}
                    onClick={() =>
                      void load.run(
                        () => props.onLoadPublication(entry.generation),
                        () => undefined,
                      )
                    }
                  >
                    Cargar en el editor
                  </EuiButtonEmpty>
                )}
              </li>
            ))}
          </ul>
          {Boolean(load.error) && <ErrorCallout error={load.error} />}
        </details>
      )}

      {canConfigure && (
        <div className="b89Dlp__groupScopeActions">
          <EuiButtonEmpty
            size="s"
            isDisabled={!props.dirty}
            isLoading={draft.busy}
            onClick={() => void draft.run(props.onSaveDraft, () => undefined)}
          >
            Guardar borrador
          </EuiButtonEmpty>
          {policy.draft && (
            <EuiButtonEmpty size="s" onClick={props.onRestoreDraft}>
              Recuperar borrador guardado
            </EuiButtonEmpty>
          )}
          {!policy.inherited && (
            <EuiButtonEmpty
              size="s"
              color="danger"
              onClick={() => {
                inherit.reset();
                setInheriting(true);
              }}
            >
              Volver a heredar la base
            </EuiButtonEmpty>
          )}
        </div>
      )}
      {Boolean(draft.error) && <GroupConflictNotice error={draft.error} />}

      {inheriting && (
        <EuiConfirmModal
          title={`¿Aplicar la política base a ${name}?`}
          cancelButtonText="Cancelar"
          confirmButtonText="Volver a heredar"
          buttonColor="danger"
          isLoading={inherit.busy}
          onCancel={() => setInheriting(false)}
          onConfirm={() => void inherit.run(props.onInherit, () => setInheriting(false))}
        >
          <p>
            {groupRolloutSentence(rollout)}. Todos pasan a recibir la política base y sus cambios
            futuros. La política propia queda en el historial.
          </p>
          {Boolean(inherit.error) && <GroupConflictNotice error={inherit.error} />}
        </EuiConfirmModal>
      )}
    </section>
  );
}

// ======================================================================== confirmación al publicar

export interface GroupPublishModalProps {
  readonly groupName: string;
  readonly impact: { readonly enrolledEndpoints: number; readonly offline: number };
  readonly changes: readonly string[];
  readonly busy: boolean;
  readonly error: unknown;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

export function GroupPublishModal(props: GroupPublishModalProps) {
  const { impact } = props;
  return (
    <EuiConfirmModal
      title={`¿Publicar en ${props.groupName}?`}
      cancelButtonText="Seguir editando"
      confirmButtonText={`Publicar en ${props.groupName}`}
      isLoading={props.busy}
      onCancel={props.onCancel}
      onConfirm={props.onConfirm}
    >
      <p>
        Alcance: {impact.enrolledEndpoints} {impact.enrolledEndpoints === 1 ? 'equipo' : 'equipos'}
        {impact.offline > 0 && ` (${impact.offline} sin conexión la aplicarán al reconectarse)`}.
        Los demás grupos no cambian.
      </p>
      {props.changes.length > 0 && (
        <ul className="b89Dlp__moveList">
          {props.changes.map((change) => (
            <li key={change}>{change}</li>
          ))}
        </ul>
      )}
      {Boolean(props.error) && <GroupConflictNotice error={props.error} />}
    </EuiConfirmModal>
  );
}
