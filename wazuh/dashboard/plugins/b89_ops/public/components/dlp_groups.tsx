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

import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCheckbox,
  EuiConfirmModal,
  EuiFieldText,
  EuiFormRow,
  EuiLoadingContent,
  EuiRadio,
  EuiSelect,
} from '@elastic/eui';
import type {
  DlpEndpoint,
  DlpGroup,
  DlpGroupPolicy,
  DlpPolicyDocument,
  DlpPolicyMap,
} from '../api/dlp';
import { B89ApiError } from '../api/client';
import {
  DLP_RULES,
  documentsLabel,
  effectivePolicyMap,
  groupMembers,
  groupNameOf,
  groupRollout,
  groupRolloutSentence,
  memberState,
  policyIncludesSentence,
  policyMapOf,
  UNASSIGNED_GROUP_LABEL,
  USB_MODE_LABEL,
  usbModeOf,
  usbModeOfMap,
  usbPolicyForMode,
} from './dlp_model';
import type { UsbMode } from './dlp_model';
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
  /** Qué incluye la política base (`null` mientras carga). */
  readonly base: DlpPolicyMap | null;
  /** Abre la política de un grupo; `null` abre la política base. */
  readonly onOpen: (group: DlpGroup | null) => void;
  /**
   * `policy` = política propia inicial (`null` = nace heredando la base); `members` = equipos que
   * pasan al grupo nuevo al crearlo.
   */
  readonly onCreate: (
    name: string,
    policy: DlpPolicyDocument | null,
    members: readonly DlpEndpoint[],
  ) => Promise<void>;
  /** Documento completo de la base (`null`) o de un grupo, para partir de él al crear. */
  readonly onLoadTemplate: (groupId: string | null) => Promise<DlpPolicyDocument>;
  readonly onRename: (group: DlpGroup, name: string) => Promise<void>;
  readonly onArchive: (group: DlpGroup) => Promise<void>;
  readonly onMove: (destination: string | null, endpoints: readonly DlpEndpoint[]) => Promise<void>;
}

export function GroupsSection(props: GroupsSectionProps) {
  const { groups, groupsError, endpoints, canConfigure, maximum = 200, base } = props;
  const [renaming, setRenaming] = useState<DlpGroup | null>(null);
  const [newName, setNewName] = useState('');
  const [archiving, setArchiving] = useState<DlpGroup | null>(null);
  const [creating, setCreating] = useState(false);
  const rename = useAction();
  const archive = useAction();

  if (groupsError && !groups) return <ErrorCallout error={groupsError} />;
  if (!groups || !endpoints) return <EuiLoadingContent lines={3} />;

  const atLimit = groups.length >= maximum;
  if (creating && canConfigure) {
    return (
      <GroupCreateWizard
        groups={groups}
        endpoints={endpoints}
        onCreate={props.onCreate}
        onLoadTemplate={props.onLoadTemplate}
        onCancel={() => setCreating(false)}
        onCreated={() => setCreating(false)}
      />
    );
  }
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
          {canConfigure && (
            <EuiButton
              size="s"
              fill
              iconType="plusInCircle"
              isDisabled={atLimit}
              title={
                atLimit
                  ? `Se alcanzó el máximo de ${maximum} grupos. Archiva uno vacío para crear otro.`
                  : undefined
              }
              onClick={() => setCreating(true)}
            >
              Crear grupo
            </EuiButton>
          )}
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
                <th scope="col">Qué incluye</th>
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
                    <td>
                      <IncludesCell map={effectivePolicyMap(group, base)} />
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
      </section>

      <PolicyMapTable groups={groups} base={base} onOpen={props.onOpen} />

      {canConfigure && groups && endpoints && (
        <MovePanel groups={groups} endpoints={endpoints} base={base} onMove={props.onMove} />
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

// ======================================================================== mapa de políticas

/** Resumen de una política en una celda: reglas, documentos y USB. */
function IncludesCell({ map }: { readonly map: DlpPolicyMap | null }) {
  if (!map) return <span className="b89Dlp__hint">No disponible</span>;
  return <span>{policyIncludesSentence(map)}</span>;
}

/** Categorías del mapa: cada regla cae en una según su prefijo. */
const MAP_CATEGORIES: readonly {
  readonly key: string;
  readonly title: string;
  readonly ids: readonly string[];
}[] = [
  {
    key: 'credentials',
    title: 'Credenciales',
    ids: DLP_RULES.filter((rule) => rule.id.startsWith('B89_CRED_')).map((rule) => rule.id),
  },
  {
    key: 'secrets',
    title: 'Secretos',
    ids: DLP_RULES.filter((rule) => rule.id.startsWith('B89_SECRET_')).map((rule) => rule.id),
  },
  {
    key: 'personal',
    title: 'Datos personales',
    ids: DLP_RULES.filter((rule) => rule.id.startsWith('B89_PII_')).map((rule) => rule.id),
  },
];

/** «7 de 7», «2 de 7» o «Ninguna», con marca cuando están todas activas. */
function CategoryCell({
  map,
  ids,
}: {
  readonly map: DlpPolicyMap;
  readonly ids: readonly string[];
}) {
  const on = ids.filter((id) => map.enabledRuleIds.includes(id)).length;
  const tone =
    on === 0
      ? ''
      : on === ids.length
        ? ' b89Dlp__policyMapCell--on'
        : ' b89Dlp__policyMapCell--partial';
  return (
    <td className={`b89Dlp__policyMapCell${tone}`}>
      {on === ids.length && <span aria-hidden="true">✓ </span>}
      {on === 0 ? 'Ninguna' : `${on} de ${ids.length}`}
    </td>
  );
}

/** Las 11 reglas de un grupo, una por una (se abre desde «Ver controles»). */
function RuleDetail({ map }: { readonly map: DlpPolicyMap }) {
  return (
    <div className="b89Dlp__policyMapDetail">
      {MAP_CATEGORIES.map((category) => (
        <div key={category.key}>
          <h4>{category.title}</h4>
          <ul>
            {DLP_RULES.filter((rule) => category.ids.includes(rule.id)).map((rule) => {
              const on = map.enabledRuleIds.includes(rule.id);
              return (
                <li
                  key={rule.id}
                  className={on ? 'b89Dlp__policyMapCell--on' : 'b89Dlp__policyMapCell'}
                  title={rule.hint}
                >
                  {on ? '✓ ' : '— '}
                  {rule.label}
                  <span className="b89VisuallyHidden">{on ? ': activa' : ': no'}</span>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </div>
  );
}

/**
 * Qué reciben los equipos de cada grupo: una fila por grupo (crece hacia abajo, no a lo ancho) y
 * columnas por categoría; «Ver controles» muestra las 11 reglas una por una.
 */
export function PolicyMapTable({
  groups,
  base,
  onOpen,
  initialExpanded = [],
}: {
  readonly groups: readonly DlpGroup[];
  readonly base: DlpPolicyMap | null;
  readonly onOpen: (group: DlpGroup | null) => void;
  /** Solo para pruebas de marcado estático: filas abiertas (`'base'` o el id del grupo). */
  readonly initialExpanded?: readonly string[];
}) {
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set(initialExpanded));
  const rows: { key: string; group: DlpGroup | null; map: DlpPolicyMap | null }[] = [
    { key: 'base', group: null, map: base },
    ...groups.map((group) => ({ key: group.id, group, map: effectivePolicyMap(group, base) })),
  ];
  const columns = 3 + MAP_CATEGORIES.length + 3;
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-policy-map">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-policy-map">Mapa de políticas</h2>
        <span className="b89Panel__meta">{DLP_RULES.length} reglas · documentos · USB</span>
      </div>
      <p className="b89Dlp__groupIntro">
        Qué controles reciben los equipos de cada grupo. Los grupos que heredan muestran la política
        base. Abre un grupo para cambiar su política.
      </p>
      <div className="b89TableScroll">
        <table className="b89Dlp__table b89Dlp__policyMap">
          <thead>
            <tr>
              <th scope="col">Grupo</th>
              <th scope="col">Origen</th>
              {MAP_CATEGORIES.map((category) => (
                <th scope="col" key={category.key}>
                  {category.title}
                </th>
              ))}
              <th scope="col">Documentos</th>
              <th scope="col">Cuarentena</th>
              <th scope="col">USB</th>
              <th scope="col">
                <span className="b89VisuallyHidden">Detalle</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ key, group, map }) => {
              const open = expanded.has(key);
              const name = group ? group.name : 'Política base';
              return (
                <React.Fragment key={key}>
                  <tr>
                    <th scope="row">
                      <EuiButtonEmpty
                        size="xs"
                        flush="left"
                        onClick={() => onOpen(group)}
                        aria-label={
                          group ? `Abrir la política de ${group.name}` : 'Abrir la política base'
                        }
                      >
                        {name}
                      </EuiButtonEmpty>
                    </th>
                    <td className="b89Dlp__policyMapOrigin">
                      {!group
                        ? `${UNASSIGNED_GROUP_LABEL} y herederos`
                        : group.inherited
                          ? 'Hereda la base'
                          : 'Política propia'}
                    </td>
                    {map ? (
                      <>
                        {MAP_CATEGORIES.map((category) => (
                          <CategoryCell key={category.key} map={map} ids={category.ids} />
                        ))}
                        <td
                          className={`b89Dlp__policyMapCell${map.fingerprintCount + (map.textFingerprintCount ?? 0) > 0 ? ' b89Dlp__policyMapCell--on' : ''}`}
                        >
                          {documentsLabel(map)}
                        </td>
                        <td
                          className={`b89Dlp__policyMapCell${
                            map.quarantineExactFingerprints && map.fingerprintCount > 0
                              ? ' b89Dlp__policyMapCell--on'
                              : ''
                          }`}
                        >
                          {map.quarantineExactFingerprints && map.fingerprintCount > 0
                            ? 'Activa'
                            : 'No'}
                        </td>
                        <td
                          className={`b89Dlp__policyMapCell${usbModeOfMap(map) !== 'off' ? ' b89Dlp__policyMapCell--on' : ''}`}
                        >
                          {USB_MODE_LABEL[usbModeOfMap(map)]}
                        </td>
                        <td>
                          <EuiButtonEmpty
                            size="xs"
                            iconType={open ? 'arrowUp' : 'arrowDown'}
                            iconSide="right"
                            aria-expanded={open}
                            aria-label={`${open ? 'Ocultar' : 'Ver'} los controles de ${name}`}
                            onClick={() => setExpanded((previous) => toggled(previous, key))}
                          >
                            {open ? 'Ocultar' : 'Ver controles'}
                          </EuiButtonEmpty>
                        </td>
                      </>
                    ) : (
                      <td className="b89Dlp__policyMapCell" colSpan={columns - 2}>
                        No disponible
                      </td>
                    )}
                  </tr>
                  {open && map && (
                    <tr className="b89Dlp__policyMapDetailRow">
                      <td colSpan={columns}>
                        <RuleDetail map={map} />
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// ======================================================================== crear un grupo

const USB_CHOICES: readonly Exclude<UsbMode, 'defender'>[] = ['off', 'read-only', 'block'];

/** Lo que el formulario permite elegir de la política inicial. */
export interface PolicyChoice {
  readonly rules: readonly string[];
  readonly keepDocuments: boolean;
  readonly quarantine: boolean;
  readonly usb: UsbMode;
}

export function choiceOf(template: DlpPolicyDocument): PolicyChoice {
  return {
    rules: DLP_RULES.map((rule) => rule.id).filter((id) => template.enabledRuleIds.includes(id)),
    keepDocuments:
      template.fingerprintsSha256.length > 0 || (template.fingerprintsTextV1?.length ?? 0) > 0,
    quarantine: template.quarantineExactFingerprints,
    usb: usbModeOf(template.usbControl),
  };
}

/** Documento que se publica al crear: lo elegido sobre la plantilla. */
export function documentFromChoice(
  template: DlpPolicyDocument,
  choice: PolicyChoice,
): DlpPolicyDocument {
  const fingerprints = choice.keepDocuments ? [...template.fingerprintsSha256] : [];
  // Siempre se envía el arreglo: si falta, el equipo conserva el catálogo que ya tenía.
  const textFingerprints = choice.keepDocuments ? [...(template.fingerprintsTextV1 ?? [])] : [];
  const textNames: Record<string, string> = {};
  for (const fingerprint of textFingerprints) {
    const name = template.fingerprintTextNames?.[fingerprint];
    if (name) textNames[fingerprint] = name;
  }
  return {
    policyVersion: template.policyVersion,
    enabledRuleIds: [...choice.rules],
    fingerprintsSha256: fingerprints,
    fingerprintsTextV1: textFingerprints,
    ...(Object.keys(textNames).length > 0 ? { fingerprintTextNames: textNames } : {}),
    quarantineExactFingerprints: choice.quarantine && fingerprints.length > 0,
    usbControl: usbPolicyForMode(choice.usb, template.usbControl),
  };
}

export const WIZARD_STEPS = [
  'Nombre y política',
  'Seleccionar equipos',
  'Revisar y crear',
] as const;

export interface GroupCreateWizardProps {
  readonly groups: readonly DlpGroup[];
  readonly endpoints: readonly DlpEndpoint[];
  readonly onCreate: GroupsSectionProps['onCreate'];
  readonly onLoadTemplate: GroupsSectionProps['onLoadTemplate'];
  readonly onCancel: () => void;
  readonly onCreated: () => void;
  /** Solo para pruebas de marcado estático. */
  readonly initialStep?: number;
  readonly initialState?: {
    readonly name?: string;
    readonly template?: DlpPolicyDocument;
    readonly memberIds?: readonly string[];
  };
}

/**
 * Crear un grupo en tres pasos (diseño de Codex): nombre y política (heredar la base o una propia
 * con cada control elegible), equipos de cualquier grupo y un resumen antes de crear.
 */
export function GroupCreateWizard(props: GroupCreateWizardProps) {
  const { groups, endpoints, onLoadTemplate, initialState } = props;
  const [step, setStep] = useState(props.initialStep ?? 0);
  const [name, setName] = useState(initialState?.name ?? '');
  const [own, setOwn] = useState(Boolean(initialState?.template));
  const [source, setSource] = useState('');
  const [template, setTemplate] = useState<DlpPolicyDocument | null>(
    initialState?.template ?? null,
  );
  const [choice, setChoice] = useState<PolicyChoice | null>(
    initialState?.template ? choiceOf(initialState.template) : null,
  );
  const [memberIds, setMemberIds] = useState<ReadonlySet<string>>(
    new Set(initialState?.memberIds ?? []),
  );
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const create = useAction();
  const request = useRef(0);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [step]);

  /** Cambiar el origen vuelve a copiar sus controles; solo cuenta la última respuesta. */
  const loadTemplate = (sourceId: string) => {
    const current = ++request.current;
    setSource(sourceId);
    setProblem(null);
    setLoadError(null);
    setLoading(true);
    onLoadTemplate(sourceId || null).then(
      (loaded) => {
        if (current !== request.current) return;
        setTemplate(loaded);
        setChoice(choiceOf(loaded));
        setLoading(false);
      },
      (error: unknown) => {
        if (current !== request.current) return;
        setLoadError(error);
        setLoading(false);
      },
    );
  };

  const trimmed = name.trim();
  const duplicate = groups.some((group) => group.name.toLowerCase() === trimmed.toLowerCase());
  const fleet = activeFleet(endpoints, groups);
  const members = fleet.filter((endpoint) => memberIds.has(endpoint.id));
  const sources = groups.filter((group) => !group.inherited);
  const sourceName = source ? groupNameOf(groups, source) : 'la política base';
  const document = own && template && choice ? documentFromChoice(template, choice) : null;
  const update = (next: Partial<PolicyChoice>) =>
    setChoice((previous) => (previous ? { ...previous, ...next } : previous));

  /** Lo que impide avanzar desde el paso actual, en una frase; `null` si se puede. */
  const blocker = (): string | null => {
    if (step === 0) {
      if (!trimmed) return 'Escribe el nombre del grupo.';
      if (duplicate) return 'Ya existe un grupo con ese nombre.';
      if (own && (loading || !document)) return 'Espera a que cargue la política de origen.';
      if (
        document &&
        document.enabledRuleIds.length === 0 &&
        document.fingerprintsSha256.length === 0 &&
        (document.fingerprintsTextV1?.length ?? 0) === 0 &&
        !document.usbControl.enabled
      ) {
        return 'Activa al menos una regla, conserva documentos o restringe el USB.';
      }
    }
    if (step === 1 && members.length > GROUP_MOVE_MAX) {
      return `Elige como máximo ${GROUP_MOVE_MAX} equipos; agrega el resto después.`;
    }
    return null;
  };

  const next = () => {
    const reason = blocker();
    setProblem(reason);
    if (reason) return;
    if (step < WIZARD_STEPS.length - 1) {
      setStep(step + 1);
      return;
    }
    void create.run(() => props.onCreate(trimmed, document, members), props.onCreated);
  };

  return (
    <section className="b89Panel b89GroupWizard" aria-label="Crear grupo DLP">
      <ol className="b89GroupWizard__steps">
        {WIZARD_STEPS.map((label, index) => (
          <li key={label} aria-current={index === step ? 'step' : undefined}>
            <span>{index + 1}</span>
            {label}
          </li>
        ))}
      </ol>
      <div className="b89GroupWizard__body">
        <h3 ref={heading} tabIndex={-1}>
          {WIZARD_STEPS[step]}
        </h3>

        {step === 0 && (
          <>
            <EuiFormRow
              label="Nombre del grupo"
              isInvalid={duplicate}
              error={duplicate ? 'Ya existe un grupo con ese nombre.' : undefined}
            >
              <EuiFieldText
                value={name}
                maxLength={GROUP_NAME_MAX}
                placeholder="Por ejemplo, Finanzas"
                isInvalid={duplicate}
                onChange={(event) => setName(event.target.value)}
              />
            </EuiFormRow>
            <fieldset className="b89Dlp__groupPolicyChoice">
              <legend>Política de protección</legend>
              <EuiRadio
                id="b89-dlp-create-inherit"
                name="b89-dlp-create-policy"
                label="Heredar la política base: el grupo recibe también los cambios que publiques en la base"
                checked={!own}
                onChange={() => setOwn(false)}
              />
              <EuiRadio
                id="b89-dlp-create-own"
                name="b89-dlp-create-policy"
                label="Política propia: elegir qué incluye, control por control"
                checked={own}
                onChange={() => {
                  setOwn(true);
                  if (!template) loadTemplate(source);
                }}
              />
            </fieldset>
            {own && (
              <div className="b89Dlp__groupPicker">
                <EuiFormRow
                  label="Partir de"
                  helpText="Copia sus controles; luego activa o quita lo que necesites."
                >
                  <EuiSelect
                    value={source}
                    onChange={(event) => loadTemplate(event.target.value)}
                    options={[
                      { value: '', text: 'Política base' },
                      ...sources.map((group) => ({ value: group.id, text: group.name })),
                    ]}
                  />
                </EuiFormRow>
                {Boolean(loadError) && (
                  <ErrorCallout error={loadError} onRetry={() => loadTemplate(source)} />
                )}
                {loading && <EuiLoadingContent lines={3} />}
                {!loading && template && choice && (
                  <PolicyPicker
                    template={template}
                    choice={choice}
                    sourceName={sourceName}
                    onChange={update}
                  />
                )}
              </div>
            )}
          </>
        )}

        {step === 1 && (
          <>
            <p className="b89Dlp__hint">
              Elige hasta {GROUP_MOVE_MAX} equipos, de «Sin asignar» o de otro grupo, o continúa con
              el grupo vacío. Recibirán su política al sincronizar.
            </p>
            <p role="status">{members.length} seleccionados</p>
            <EndpointPicker
              idPrefix="b89-dlp-create-member"
              candidates={fleet}
              groups={groups}
              selected={memberIds}
              onToggle={(id) => setMemberIds((previous) => toggled(previous, id))}
            />
          </>
        )}

        {step === 2 && (
          <dl className="b89GroupWizard__summary">
            <dt>Nombre</dt>
            <dd>{trimmed}</dd>
            <dt>Política</dt>
            <dd>
              {document
                ? `Propia, a partir de ${sourceName}: ${policyIncludesSentence(policyMapOf(document))}`
                : 'Hereda la política base'}
            </dd>
            <dt>Equipos</dt>
            <dd>
              {members.length === 0 ? (
                'Ninguno por ahora'
              ) : (
                <ul className="b89Dlp__moveList">
                  {members.map((endpoint) => (
                    <li key={endpoint.id}>
                      {endpoint.hostname}: {groupNameOf(groups, endpoint.groupId)} → {trimmed}
                    </li>
                  ))}
                </ul>
              )}
            </dd>
          </dl>
        )}

        {problem && (
          <p className="b89Dlp__error" role="alert">
            {problem}
          </p>
        )}
        {Boolean(create.error) && <GroupConflictNotice error={create.error} />}

        <footer className="b89GroupWizard__footer">
          <EuiButtonEmpty onClick={props.onCancel} isDisabled={create.busy}>
            Cancelar
          </EuiButtonEmpty>
          {step > 0 && (
            <EuiButtonEmpty onClick={() => setStep(step - 1)} isDisabled={create.busy}>
              Atrás
            </EuiButtonEmpty>
          )}
          <EuiButton fill isLoading={create.busy} isDisabled={loading} onClick={next}>
            {step === WIZARD_STEPS.length - 1 ? 'Crear grupo' : 'Siguiente'}
          </EuiButton>
        </footer>
      </div>
    </section>
  );
}

/** Todos los controles de la política, para elegirlos al crear el grupo. */
export function PolicyPicker({
  template,
  choice,
  sourceName,
  onChange,
}: {
  readonly template: DlpPolicyDocument;
  readonly choice: PolicyChoice;
  readonly sourceName: string;
  readonly onChange: (next: Partial<PolicyChoice>) => void;
}) {
  const documents = template.fingerprintsSha256.length + (template.fingerprintsTextV1?.length ?? 0);
  const toggle = (id: string, on: boolean) =>
    onChange({
      rules: DLP_RULES.map((rule) => rule.id).filter((rule) =>
        rule === id ? on : choice.rules.includes(rule),
      ),
    });
  const usbOptions: UsbMode[] = [
    ...USB_CHOICES,
    ...(usbModeOf(template.usbControl) === 'defender' ? (['defender'] as const) : []),
  ];
  const renderRules = (advanced: boolean) => (
    <ul className="b89Dlp__pickerRules">
      {DLP_RULES.filter((rule) => rule.advanced === advanced).map((rule) => (
        <li key={rule.id}>
          <EuiCheckbox
            id={`b89-dlp-create-${rule.id}`}
            label={rule.label}
            checked={choice.rules.includes(rule.id)}
            onChange={(event) => toggle(rule.id, event.target.checked)}
          />
          <small>{rule.hint}</small>
        </li>
      ))}
    </ul>
  );
  return (
    <div className="b89Dlp__picker">
      <fieldset>
        <legend>
          Reglas básicas · {choice.rules.filter((id) => !isAdvanced(id)).length} de{' '}
          {DLP_RULES.filter((rule) => !rule.advanced).length}
        </legend>
        {renderRules(false)}
      </fieldset>
      <fieldset>
        <legend>
          Reglas avanzadas · {choice.rules.filter(isAdvanced).length} de{' '}
          {DLP_RULES.filter((rule) => rule.advanced).length}
        </legend>
        <p className="b89Dlp__hint">
          Pueden dar falsos positivos. DNI y RUC son datos personales: actívalos solo con aprobación
          de privacidad.
        </p>
        {renderRules(true)}
      </fieldset>
      <fieldset>
        <legend>Documentos y dispositivos</legend>
        <EuiCheckbox
          id="b89-dlp-create-documents"
          label={
            documents > 0
              ? `Proteger ${documents === 1 ? 'el documento' : `los ${documents} documentos`} de ${sourceName}`
              : `${sourceName[0]!.toUpperCase()}${sourceName.slice(1)} no tiene documentos protegidos`
          }
          checked={choice.keepDocuments}
          disabled={documents === 0}
          onChange={(event) => onChange({ keepDocuments: event.target.checked })}
        />
        <EuiCheckbox
          id="b89-dlp-create-quarantine"
          label="Poner en cuarentena las copias exactas de esos documentos"
          checked={choice.quarantine && choice.keepDocuments}
          disabled={!choice.keepDocuments}
          onChange={(event) => onChange({ quarantine: event.target.checked })}
        />
        <EuiFormRow label="Memorias y discos USB">
          <EuiSelect
            value={choice.usb}
            onChange={(event) => onChange({ usb: event.target.value as UsbMode })}
            options={usbOptions.map((mode) => ({ value: mode, text: USB_MODE_LABEL[mode] }))}
          />
        </EuiFormRow>
        <p className="b89Dlp__hint">
          Documentos nuevos se registran después, en la política del grupo.
        </p>
      </fieldset>
    </div>
  );
}

const ADVANCED_RULES = new Set(DLP_RULES.filter((rule) => rule.advanced).map((rule) => rule.id));
function isAdvanced(id: string): boolean {
  return ADVANCED_RULES.has(id);
}

// ======================================================================== traslado de equipos

function MovePanel({
  groups,
  endpoints,
  base,
  onMove,
}: {
  readonly groups: readonly DlpGroup[];
  readonly endpoints: readonly DlpEndpoint[];
  readonly base: DlpPolicyMap | null;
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
          {(() => {
            const map = effectivePolicyMap(targetGroup ?? null, base);
            return map && <p>Incluye: {policyIncludesSentence(map)}.</p>;
          })()}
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

// ======================================================================== equipos de un grupo

/** Equipos activos de toda la flota (sin revocados), ordenados por nombre. */
function activeFleet(
  endpoints: readonly DlpEndpoint[],
  groups: readonly DlpGroup[],
): DlpEndpoint[] {
  return groupMembers(endpoints, null)
    .concat(groups.flatMap((group) => groupMembers(endpoints, group.id)))
    .sort((a, b) => a.hostname.localeCompare(b.hostname));
}

/** Lista de equipos con buscador y casillas: agregar a un grupo o elegirlos al crearlo. */
export function EndpointPicker({
  idPrefix,
  candidates,
  groups,
  selected,
  onToggle,
}: {
  readonly idPrefix: string;
  readonly candidates: readonly DlpEndpoint[];
  readonly groups: readonly DlpGroup[];
  readonly selected: ReadonlySet<string>;
  readonly onToggle: (id: string) => void;
}) {
  const [query, setQuery] = useState('');
  const needle = query.trim().toLowerCase();
  const visible = candidates.filter(
    (endpoint) => !needle || endpoint.hostname.toLowerCase().includes(needle),
  );
  if (candidates.length === 0) {
    return <p className="b89Dlp__hint">No hay otros equipos conectados para agregar.</p>;
  }
  return (
    <div className="b89Dlp__picker">
      <EuiFieldText
        compressed
        placeholder="Buscar equipo"
        aria-label="Buscar equipo"
        value={query}
        onChange={(event) => setQuery(event.target.value)}
      />
      <div className="b89TableScroll b89Dlp__pickerList">
        <table className="b89Dlp__table">
          <thead>
            <tr>
              <th scope="col">
                <span className="b89VisuallyHidden">Seleccionar</span>
              </th>
              <th scope="col">Equipo</th>
              <th scope="col">Grupo actual</th>
              <th scope="col">Estado</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((endpoint) => (
              <tr key={endpoint.id}>
                <td>
                  <EuiCheckbox
                    id={`${idPrefix}-${endpoint.id}`}
                    checked={selected.has(endpoint.id)}
                    onChange={() => onToggle(endpoint.id)}
                    aria-label={`Seleccionar ${endpoint.hostname}`}
                  />
                </td>
                <td>{endpoint.hostname}</td>
                <td>{groupNameOf(groups, endpoint.groupId)}</td>
                <td>{memberState(endpoint)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function toggled(previous: ReadonlySet<string>, id: string): Set<string> {
  const next = new Set(previous);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  return next;
}

export interface GroupMembersPanelProps {
  readonly group: { readonly id: string; readonly name: string };
  readonly groups: readonly DlpGroup[];
  readonly endpoints: readonly DlpEndpoint[];
  readonly canConfigure: boolean;
  readonly onMove: GroupsSectionProps['onMove'];
}

/**
 * Equipos del grupo, como los miembros de un grupo de IAM: se ven con su estado, se agregan desde
 * cualquier otro grupo y se quitan (vuelven a «Sin asignar»). Cada cambio se confirma antes.
 */
export function GroupMembersPanel({
  group,
  groups,
  endpoints,
  canConfigure,
  onMove,
}: GroupMembersPanelProps) {
  const [removeSelection, setRemoveSelection] = useState<ReadonlySet<string>>(new Set());
  const [addSelection, setAddSelection] = useState<ReadonlySet<string>>(new Set());
  const [adding, setAdding] = useState(false);
  const [confirming, setConfirming] = useState<'add' | 'remove' | null>(null);
  const move = useAction();

  const members = groupMembers(endpoints, group.id).sort((a, b) =>
    a.hostname.localeCompare(b.hostname),
  );
  const others = activeFleet(endpoints, groups).filter((endpoint) => endpoint.groupId !== group.id);
  const toAdd = others.filter((endpoint) => addSelection.has(endpoint.id));
  const toRemove = members.filter((endpoint) => removeSelection.has(endpoint.id));
  const chosen = confirming === 'add' ? toAdd : toRemove;
  const count = (n: number) => `${n} ${n === 1 ? 'equipo' : 'equipos'}`;

  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-group-members">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-group-members">Equipos del grupo</h2>
        <span className="b89Panel__meta">{count(members.length)}</span>
      </div>
      {members.length === 0 ? (
        <p className="b89Dlp__groupIntro">
          Este grupo aún no tiene equipos. Agrégalos aquí o elige el grupo al conectar un equipo
          nuevo.
        </p>
      ) : (
        <div className="b89TableScroll">
          <table className="b89Dlp__table">
            <thead>
              <tr>
                {canConfigure && (
                  <th scope="col">
                    <span className="b89VisuallyHidden">Seleccionar</span>
                  </th>
                )}
                <th scope="col">Equipo</th>
                <th scope="col">Política aplicada</th>
                <th scope="col">Último contacto</th>
              </tr>
            </thead>
            <tbody>
              {members.map((endpoint) => (
                <tr key={endpoint.id}>
                  {canConfigure && (
                    <td>
                      <EuiCheckbox
                        id={`b89-dlp-member-${endpoint.id}`}
                        checked={removeSelection.has(endpoint.id)}
                        onChange={() =>
                          setRemoveSelection((previous) => toggled(previous, endpoint.id))
                        }
                        aria-label={`Seleccionar ${endpoint.hostname}`}
                      />
                    </td>
                  )}
                  <td>{endpoint.hostname}</td>
                  <td>{memberState(endpoint)}</td>
                  <td>{endpoint.lastSeenAt ? <Timestamp iso={endpoint.lastSeenAt} /> : 'Nunca'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {canConfigure && (
        <div className="b89Dlp__groupScopeActions">
          <EuiButton
            size="s"
            iconType={adding ? 'minusInCircle' : 'plusInCircle'}
            onClick={() => {
              setAdding((open) => !open);
              setAddSelection(new Set());
            }}
          >
            {adding ? 'Cerrar' : 'Agregar equipos'}
          </EuiButton>
          <EuiButtonEmpty
            size="s"
            color="danger"
            isDisabled={toRemove.length === 0 || toRemove.length > GROUP_MOVE_MAX}
            onClick={() => {
              move.reset();
              setConfirming('remove');
            }}
          >
            {toRemove.length > 0 ? `Quitar ${count(toRemove.length)}` : 'Quitar del grupo'}
          </EuiButtonEmpty>
        </div>
      )}

      {canConfigure && adding && (
        <div className="b89Dlp__groupAdd">
          <EndpointPicker
            idPrefix="b89-dlp-add"
            candidates={others}
            groups={groups}
            selected={addSelection}
            onToggle={(id) => setAddSelection((previous) => toggled(previous, id))}
          />
          {others.length > 0 && (
            <EuiButton
              size="s"
              fill
              isDisabled={toAdd.length === 0 || toAdd.length > GROUP_MOVE_MAX}
              onClick={() => {
                move.reset();
                setConfirming('add');
              }}
            >
              {toAdd.length > GROUP_MOVE_MAX
                ? `Máximo ${GROUP_MOVE_MAX} por vez`
                : `Agregar ${count(toAdd.length)} a ${group.name}`}
            </EuiButton>
          )}
        </div>
      )}

      {confirming && (
        <EuiConfirmModal
          title={
            confirming === 'add'
              ? `¿Agregar ${count(chosen.length)} a ${group.name}?`
              : `¿Quitar ${count(chosen.length)} de ${group.name}?`
          }
          cancelButtonText="Cancelar"
          confirmButtonText={confirming === 'add' ? 'Agregar' : 'Quitar del grupo'}
          buttonColor={confirming === 'add' ? 'primary' : 'danger'}
          isLoading={move.busy}
          onCancel={() => setConfirming(null)}
          onConfirm={() =>
            void move.run(
              () => onMove(confirming === 'add' ? group.id : null, chosen),
              () => {
                setConfirming(null);
                setAddSelection(new Set());
                setRemoveSelection(new Set());
                setAdding(false);
              },
            )
          }
        >
          <p>
            {confirming === 'add'
              ? `Desde ahora reciben la política de ${group.name}.`
              : `Pasan a ${UNASSIGNED_GROUP_LABEL} y reciben la política base.`}{' '}
            Los equipos sin conexión la aplicarán al reconectarse.
          </p>
          <ul className="b89Dlp__moveList">
            {chosen.map((endpoint) => (
              <li key={endpoint.id}>
                {endpoint.hostname}:{' '}
                {confirming === 'add'
                  ? `${groupNameOf(groups, endpoint.groupId)} → ${group.name}`
                  : `${group.name} → ${UNASSIGNED_GROUP_LABEL}`}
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
