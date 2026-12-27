/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Usuarios y sesiones» → «Agentes» (N21, docs/soc-learning/36 §Registro).
 *
 * Cuentas de máquina de la pasarela MCP (Grok, Duet, Dot y las que cree el dueño): quién es, en qué
 * carril trabaja, si está activo, cuándo se usó y cuándo rotó su secreto. El secreto se ve una sola
 * vez, al crear o rotar; después solo queda en AWS Secrets Manager (se muestra su nombre y ARN,
 * nunca el valor). Las acciones peligrosas piden escribir el id del agente, como en DLP.
 */

import React, { useMemo, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiBasicTable,
  EuiBasicTableColumn,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiCheckbox,
  EuiDescriptionList,
  EuiFieldText,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSelect,
  EuiSpacer,
  EuiText,
} from '@elastic/eui';
import type {
  AgentAccountsResponse,
  AgentAccountView,
  AgentCredential,
  AgentCredentialResponse,
  AgentLaneView,
} from '../api/agents';
import { useConsole } from './console_context';
import {
  absoluteUrl,
  AGENT_LANE_SHORT,
  AGENT_STATE_LABEL,
  AGENT_STATE_TONE,
  agentDraftProblems,
  agentErrorText,
  canAct,
  connectionExample,
  rotationSummary,
  suggestedAgentId,
} from './agents_model';
import type { AgentDraft } from './agents_model';
import { confirmationMatches } from './dlp_confirm';
import { EmptyLine, ErrorCallout, HealthMark, Mono, Timestamp, useAsync } from './primitives';

const REASON_MIN = 10;
const REASON_MAX = 500;

function copyText(text: string): Promise<boolean> {
  const clipboard = typeof navigator === 'undefined' ? undefined : navigator.clipboard;
  if (!clipboard) return Promise.resolve(false);
  return clipboard.writeText(text).then(
    () => true,
    () => false,
  );
}

/** Error de la sección con su texto propio; si no hay, el genérico de la consola. */
export function AgentError({ error, maxAgents }: { error: unknown; maxAgents?: number }) {
  const text = agentErrorText(error, maxAgents);
  if (!text) return <ErrorCallout error={error} />;
  return (
    <EuiCallOut size="s" color="warning" iconType="alert" title={text} role="alert" />
  );
}

// ── Vistas sin estado (se prueban con marcado estático) ─────────────────────────────────────

export function AgentConnectionView({
  data,
  origin,
}: {
  data: Pick<AgentAccountsResponse, 'gateway' | 'policy' | 'registry'>;
  origin?: string;
}) {
  const tokenUrl = absoluteUrl(data.gateway.tokenPath, origin);
  const mcpUrl = absoluteUrl(data.gateway.mcpPath, origin);
  return (
    <>
      {!data.gateway.enabled && (
        <>
          <EuiCallOut size="s" color="warning" iconType="alert" title="La pasarela MCP de agentes está apagada">
            <p>
              Puedes preparar agentes y credenciales, pero ninguno obtendrá token hasta encender la
              pasarela en el host (B89_AGENT_GATEWAY_ENABLED=true con sus rangos de red).
            </p>
          </EuiCallOut>
          <EuiSpacer size="s" />
        </>
      )}
      {!data.registry.healthy && (
        <>
          <EuiCallOut size="s" color="warning" iconType="alert" title="El registro de agentes no responde">
            <p>
              La pasarela sigue funcionando con la última lista conocida y con los agentes del
              despliegue. Los cambios desde aquí no se pueden guardar hasta que vuelva la base.
            </p>
          </EuiCallOut>
          <EuiSpacer size="s" />
        </>
      )}
      <EuiDescriptionList compressed type="column" listItems={connectionItems(data, tokenUrl, mcpUrl)} />
    </>
  );
}

/** Filas de «cómo conectarse»: URL del token y del MCP, redes y rotación. */
export function connectionItems(
  data: Pick<AgentAccountsResponse, 'gateway' | 'policy'>,
  tokenUrl: string,
  mcpUrl: string,
): Array<{ title: string; description: NonNullable<React.ReactNode> }> {
  return [
          { title: 'URL del token (OAuth client_credentials)', description: <Mono>{tokenUrl}</Mono> },
          { title: 'URL del MCP (Bearer)', description: <Mono>{mcpUrl}</Mono> },
          {
            title: 'Redes permitidas',
            description: data.gateway.allowedCidrs.length ? (
              <Mono>{data.gateway.allowedCidrs.join(', ')}</Mono>
            ) : (
              'Sin rangos: la pasarela no acepta conexiones'
            ),
          },
          {
            title: 'Rotación de secretos',
            description:
              data.policy.defaultRotationDays > 0
                ? `Automática cada ${data.policy.defaultRotationDays} días en AWS Secrets Manager; el secreto anterior vale ${data.policy.graceMinutes} min más para que el agente lo relea.`
                : 'Automática apagada en este despliegue; usa «Rotar ahora».',
          },
  ];
}

export function agentColumns(
  canManage: boolean,
  onAction: (action: AgentAction, agent: AgentAccountView) => void,
): Array<EuiBasicTableColumn<AgentAccountView>> {
  return [
    {
      field: 'displayName',
      name: 'Agente',
      truncateText: false,
      render: (value: string, agent: AgentAccountView) => (
        <span className="b89CellTitle" data-b89-no-translate="">
          <span>{value}</span>
          <span className="b89CellMeta">
            <Mono>{agent.agentId}</Mono>
            {agent.source === 'env' ? ' · del despliegue' : ''}
          </span>
        </span>
      ),
      mobileOptions: { header: false },
    },
    {
      field: 'lane',
      name: 'Carril / rol',
      render: (lane: string, agent: AgentAccountView) => (
        <span title={agent.laneLabel}>
          <EuiBadge color="hollow">{AGENT_LANE_SHORT[lane] ?? lane}</EuiBadge>
        </span>
      ),
    },
    {
      field: 'state',
      name: 'Estado',
      render: (state: AgentAccountView['state']) => (
        <HealthMark tone={AGENT_STATE_TONE[state]} label={AGENT_STATE_LABEL[state]} />
      ),
    },
    {
      field: 'lastUsedAt',
      name: 'Último uso',
      render: (value: string | null) => (
        <Timestamp iso={value} focusable={false} emptyLabel="Nunca" />
      ),
    },
    {
      field: 'secretRotatedAt',
      name: 'Secreto',
      truncateText: false,
      render: (value: string | null, agent: AgentAccountView) => (
        <span className="b89CellTitle">
          <span>
            {value ? (
              <>
                Rotado <Timestamp iso={value} focusable={false} />
              </>
            ) : (
              'Sin rotación registrada'
            )}
          </span>
          <span className="b89CellMeta">
            {rotationSummary(agent)}
            {agent.graceUntil ? ' · el anterior aún vale unos minutos' : ''}
          </span>
          {agent.secretName && (
            <span className="b89CellMeta" title={agent.secretArn ?? undefined}>
              Secrets Manager: <Mono>{agent.secretName}</Mono>
            </span>
          )}
        </span>
      ),
    },
    {
      name: 'Acciones',
      render: (agent: AgentAccountView) =>
        canAct(agent, canManage) ? (
          <span className="b89IdList">
            <EuiButtonEmpty size="xs" onClick={() => onAction('rotate', agent)} aria-label={`Rotar ahora el secreto de ${agent.displayName}`}>
              Rotar ahora
            </EuiButtonEmpty>
            <EuiButtonEmpty size="xs" onClick={() => onAction('settings', agent)} aria-label={`Cambiar el carril de ${agent.displayName}`}>
              Carril
            </EuiButtonEmpty>
            {agent.enabled ? (
              <EuiButtonEmpty size="xs" color="danger" onClick={() => onAction('disable', agent)} aria-label={`Deshabilitar a ${agent.displayName}`}>
                Deshabilitar
              </EuiButtonEmpty>
            ) : (
              <EuiButtonEmpty size="xs" onClick={() => onAction('enable', agent)} aria-label={`Habilitar a ${agent.displayName}`}>
                Habilitar
              </EuiButtonEmpty>
            )}
            <EuiButtonEmpty size="xs" color="danger" onClick={() => onAction('delete', agent)} aria-label={`Borrar a ${agent.displayName}`}>
              Borrar
            </EuiButtonEmpty>
          </span>
        ) : null,
    },
  ];
}

/** El secreto, una sola vez: copiar, advertencia y confirmación de que se guardó. */
export function AgentSecretOnceView({
  credential,
  action,
  tokenUrl,
  acknowledged,
  copied,
  onCopy,
  onAcknowledge,
  onClose,
}: {
  credential: AgentCredential;
  action: 'created' | 'rotated';
  tokenUrl: string;
  acknowledged: boolean;
  copied: boolean;
  onCopy: () => void;
  onAcknowledge: (value: boolean) => void;
  onClose: () => void;
}) {
  return (
    <EuiModal onClose={acknowledged ? onClose : () => undefined} className="b89Modal" maxWidth={640} aria-labelledby="b89-agent-secret-title">
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id="b89-agent-secret-title" data-b89-no-translate="">
            {action === 'created' ? 'Agente creado' : 'Secreto rotado'}: {credential.clientId}
          </h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <EuiCallOut size="s" color="warning" iconType="alert" title="Este secreto se muestra una sola vez">
            <p>
              Al cerrar esta ventana B89 no lo vuelve a mostrar: solo guarda su hash. El valor ya
              quedó en AWS Secrets Manager, en <Mono>{credential.secretName}</Mono>; el agente puede
              leerlo de ahí.
            </p>
          </EuiCallOut>
          <EuiSpacer size="m" />
          <EuiDescriptionList compressed listItems={secretItems(credential, tokenUrl)} />
          <EuiSpacer size="s" />
          <EuiButton size="s" iconType={copied ? 'check' : 'copy'} onClick={onCopy}>
            {copied ? 'Copiado' : 'Copiar secreto'}
          </EuiButton>
          <EuiSpacer size="m" />
          <EuiText size="xs">
            <pre className="b89Mono" data-b89-no-translate="">
              {connectionExample(tokenUrl, credential.clientId, credential.secretName)}
            </pre>
          </EuiText>
          <EuiSpacer size="m" />
          <EuiCheckbox
            id="b89-agent-secret-ack"
            label="Guardé el secreto o el agente lo leerá de Secrets Manager"
            checked={acknowledged}
            onChange={(event: React.ChangeEvent<HTMLInputElement>) => onAcknowledge(event.target.checked)}
          />
        </div>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButton fill isDisabled={!acknowledged} onClick={onClose}>
          Cerrar y ocultar el secreto
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

/** Filas del secreto recién emitido (solo en la ventana de una sola vez). */
export function secretItems(
  credential: AgentCredential,
  tokenUrl: string,
): Array<{ title: string; description: NonNullable<React.ReactNode> }> {
  return [
    { title: 'Id de cliente (client_id)', description: <Mono>{credential.clientId}</Mono> },
    {
      title: 'Secreto (client_secret)',
      description: (
        <span className="b89AgentSecret" data-b89-secret="">
          <Mono>{credential.clientSecret}</Mono>
        </span>
      ),
    },
    { title: 'Secrets Manager', description: <Mono title={credential.secretArn}>{credential.secretArn}</Mono> },
    { title: 'URL del token', description: <Mono>{tokenUrl}</Mono> },
  ];
}

export type AgentAction = 'rotate' | 'settings' | 'disable' | 'enable' | 'delete';

/** Qué pasa con cada acción, en frases para el modal. */
export function agentActionConsequences(
  action: AgentAction,
  agent: AgentAccountView,
  options: { immediate?: boolean; graceMinutes: number; recoveryDays: number },
): string[] {
  switch (action) {
    case 'rotate':
      return [
        `Se genera un secreto nuevo y se guarda primero en AWS Secrets Manager (${agent.secretName ?? 'b89-secops/agent-gateway/…'}).`,
        options.immediate
          ? 'El secreto anterior deja de valer al instante y se cierran las sesiones abiertas del agente (úsalo si sospechas una filtración).'
          : `El secreto anterior sigue valiendo ${options.graceMinutes} minutos para que el agente relea el nuevo sin cortes.`,
        'El secreto nuevo se muestra una sola vez.',
      ];
    case 'disable':
      return [
        `${agent.displayName} deja de obtener tokens y sus sesiones se cierran al instante.`,
        'El piloto autónomo deja de asignarle trabajo; su secreto queda en Secrets Manager sin cambios.',
        'Puedes volver a habilitarlo cuando quieras.',
      ];
    case 'enable':
      return [`${agent.displayName} vuelve a obtener tokens con su secreto actual.`];
    case 'delete':
      return [
        `${agent.displayName} deja de autenticarse y sus sesiones se cierran al instante.`,
        `El secreto en Secrets Manager se marca como retirado y se agenda su eliminación con ${options.recoveryDays} días de recuperación.`,
        'El id no se puede reutilizar: su historia queda en Auditoría.',
      ];
    case 'settings':
      return [];
  }
}

// ── Panel con estado ────────────────────────────────────────────────────────────────────────

export function AgentsPanel() {
  const { api } = useConsole();
  const agents = useAsync(() => api.get<AgentAccountsResponse>('/admin/agents'), [api]);
  const [creating, setCreating] = useState(false);
  const [acting, setActing] = useState<{ action: AgentAction; agent: AgentAccountView } | null>(null);
  const [issued, setIssued] = useState<{ credential: AgentCredential; action: 'created' | 'rotated' } | null>(null);

  if (agents.error) return <ErrorCallout error={agents.error} onRetry={agents.reload} />;
  const data = agents.data;
  const canManage = data?.canManage === true && data.registry.manageable;
  const tokenUrl = data ? absoluteUrl(data.gateway.tokenPath) : '';
  const active = data?.items.length ?? 0;

  return (
    <div lang="es-PE" translate="no">
      <EuiText size="s" color="subdued">
        <p>
          Cuentas de máquina de la pasarela MCP: trabajan como analistas por la API con su propia
          identidad auditada. El carril decide qué pueden cerrar y escalar.
        </p>
      </EuiText>
      <EuiSpacer size="m" />
      {data && <AgentConnectionView data={data} />}
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
        <EuiFlexItem grow>
          <EuiText size="s">
            <strong>{data ? `${active} de ${data.policy.maxAgents} agentes` : 'Agentes'}</strong>
          </EuiText>
        </EuiFlexItem>
        {canManage && (
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              fill
              iconType="plusInCircle"
              isDisabled={active >= (data?.policy.maxAgents ?? 0)}
              onClick={() => setCreating(true)}
            >
              Crear agente
            </EuiButton>
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiBasicTable<AgentAccountView>
        items={(data?.items ?? []) as AgentAccountView[]}
        columns={agentColumns(canManage, (action, agent) => setActing({ action, agent }))}
        loading={agents.loading}
        responsive
        tableLayout="auto"
        noItemsMessage={
          agents.loading
            ? 'Cargando agentes…'
            : 'No hay agentes. Crea uno para que trabaje por la pasarela MCP.'
        }
      />
      {!canManage && data && (
        <>
          <EuiSpacer size="s" />
          <EmptyLine>
            {data.canManage
              ? 'La administración de agentes no está disponible en este despliegue.'
              : 'Crear, rotar y administrar agentes es solo para administración de plataforma.'}
          </EmptyLine>
        </>
      )}
      {creating && data && (
        <CreateAgentModal
          lanes={data.lanes}
          defaultLane={defaultLaneOf(data.lanes, data.defaultLane)}
          existingIds={data.items.map((item) => item.agentId)}
          maxAgents={data.policy.maxAgents}
          defaultRotationDays={data.policy.defaultRotationDays}
          onClose={() => setCreating(false)}
          onCreated={(credential) => {
            setCreating(false);
            setIssued({ credential, action: 'created' });
            agents.reload();
          }}
        />
      )}
      {acting && data && acting.action === 'settings' && (
        <AgentSettingsModal
          agent={acting.agent}
          lanes={data.lanes}
          onClose={() => setActing(null)}
          onDone={() => {
            setActing(null);
            agents.reload();
          }}
        />
      )}
      {acting && data && acting.action !== 'settings' && (
        <AgentActionModal
          action={acting.action}
          agent={acting.agent}
          graceMinutes={data.policy.graceMinutes}
          recoveryDays={data.policy.retireRecoveryDays}
          onClose={() => setActing(null)}
          onDone={(credential) => {
            setActing(null);
            if (credential) setIssued({ credential, action: 'rotated' });
            agents.reload();
          }}
        />
      )}
      {issued && (
        <SecretOnceModal
          credential={issued.credential}
          action={issued.action}
          tokenUrl={tokenUrl}
          onClose={() => setIssued(null)}
        />
      )}
    </div>
  );
}

function SecretOnceModal({
  credential,
  action,
  tokenUrl,
  onClose,
}: {
  credential: AgentCredential;
  action: 'created' | 'rotated';
  tokenUrl: string;
  onClose: () => void;
}) {
  const [acknowledged, setAcknowledged] = useState(false);
  const [copied, setCopied] = useState(false);
  return (
    <AgentSecretOnceView
      credential={credential}
      action={action}
      tokenUrl={tokenUrl}
      acknowledged={acknowledged}
      copied={copied}
      onCopy={() => void copyText(credential.clientSecret).then(setCopied)}
      onAcknowledge={setAcknowledged}
      onClose={onClose}
    />
  );
}

/** Carril propuesto al crear (N21): el que indica el API si existe en el catálogo; si no, `full`. */
export function defaultLaneOf(lanes: readonly AgentLaneView[], proposed: string | undefined): string {
  const wanted = proposed ?? 'full';
  return lanes.some((lane) => lane.id === wanted) ? wanted : '';
}

function laneOptions(lanes: readonly AgentLaneView[]) {
  return lanes.map((lane) => ({ value: lane.id, text: lane.label }));
}

function CreateAgentModal({
  lanes,
  existingIds,
  maxAgents,
  defaultRotationDays,
  onClose,
  onCreated,
  defaultLane,
}: {
  lanes: readonly AgentLaneView[];
  defaultLane: string;
  existingIds: readonly string[];
  maxAgents: number;
  defaultRotationDays: number;
  onClose: () => void;
  onCreated: (credential: AgentCredential) => void;
}) {
  const { api } = useConsole();
  const [draft, setDraft] = useState<AgentDraft>({ displayName: '', agentId: '', lane: defaultLane, rotationDays: '' });
  const [idTouched, setIdTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const inFlight = useRef(false);
  const problems = useMemo(() => agentDraftProblems(draft, existingIds), [draft, existingIds]);
  const ready = Object.keys(problems).length === 0;

  const submit = async () => {
    if (!ready || inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await api.post<AgentCredentialResponse>('/admin/agents', {
        displayName: draft.displayName.trim(),
        agentId: draft.agentId.trim().toLowerCase(),
        lane: draft.lane,
        ...(draft.rotationDays.trim() !== '' ? { rotationDays: Number(draft.rotationDays) } : {}),
      });
      onCreated(result.credential);
    } catch (failure) {
      setError(failure);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  const selected = lanes.find((lane) => lane.id === draft.lane);
  return (
    <EuiModal onClose={busy ? () => undefined : onClose} className="b89Modal" maxWidth={600} aria-labelledby="b89-agent-create-title">
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id="b89-agent-create-title">Crear agente</h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <EuiFormRow label="Nombre" fullWidth isInvalid={Boolean(draft.displayName) && Boolean(problems.displayName)} error={problems.displayName}>
            <EuiFieldText
              fullWidth
              value={draft.displayName}
              maxLength={60}
              onChange={(event: React.ChangeEvent<HTMLInputElement>) => {
                const displayName = event.target.value;
                setDraft((current) => ({
                  ...current,
                  displayName,
                  agentId: idTouched ? current.agentId : suggestedAgentId(displayName),
                }));
              }}
            />
          </EuiFormRow>
          <EuiFormRow
            label="Id de cliente"
            fullWidth
            helpText="Es el client_id del agente y el nombre de su secreto en Secrets Manager. No se puede cambiar después."
            isInvalid={Boolean(draft.agentId) && Boolean(problems.agentId)}
            error={problems.agentId}
          >
            <EuiFieldText
              fullWidth
              value={draft.agentId}
              autoComplete="off"
              spellCheck={false}
              data-b89-no-translate=""
              onChange={(event: React.ChangeEvent<HTMLInputElement>) => {
                setIdTouched(true);
                setDraft((current) => ({ ...current, agentId: event.target.value }));
              }}
            />
          </EuiFormRow>
          <EuiFormRow label="Carril / rol" fullWidth helpText={selected ? laneHelp(selected) : 'Decide qué puede cerrar y escalar.'}>
            <EuiSelect
              fullWidth
              hasNoInitialSelection
              options={laneOptions(lanes)}
              value={draft.lane}
              onChange={(event: React.ChangeEvent<HTMLSelectElement>) =>
                setDraft((current) => ({ ...current, lane: event.target.value }))
              }
            />
          </EuiFormRow>
          <EuiFormRow
            label="Rotación automática (días)"
            fullWidth
            helpText={`Vacío: la del despliegue (${defaultRotationDays > 0 ? `cada ${defaultRotationDays} días` : 'apagada'}). 0 apaga la rotación de este agente.`}
            isInvalid={Boolean(problems.rotationDays)}
            error={problems.rotationDays}
          >
            <EuiFieldText
              fullWidth
              inputMode="numeric"
              value={draft.rotationDays}
              onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                setDraft((current) => ({ ...current, rotationDays: event.target.value }))
              }
            />
          </EuiFormRow>
          {Boolean(error) && (
            <>
              <EuiSpacer size="s" />
              <AgentError error={error} maxAgents={maxAgents} />
            </>
          )}
        </div>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose} isDisabled={busy}>
          Cancelar
        </EuiButtonEmpty>
        <EuiButton fill isDisabled={!ready || busy} isLoading={busy} onClick={submit}>
          Crear y mostrar el secreto
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

export function laneHelp(lane: AgentLaneView): string {
  if (lane.profile === 'full') {
    return 'Todo lo operativo del SOC: cierra con cualquier motivo en P1–P4, reabre, escala, incidentes, investigaciones, informes, DLP, respuesta y aprendizaje. Nunca administra agentes, roles, sesiones ajenas ni la configuración de la plataforma.';
  }
  if (lane.profile === 'read_only') {
    return 'Solo consulta: lee alertas, incidentes, eventos e investigaciones. No cierra, no escala ni anota.';
  }
  if (lane.profile === 'learning_reviewer') {
    return 'Solo aprueba el aprendizaje: firma, rechaza o revoca patrones y habilitaciones por regla. No lee la cola, no cierra ni escala.';
  }
  const closes = lane.closeReasons.length
    ? `Cierra: ${lane.closeReasons.length === 5 ? 'todos los motivos' : lane.closeReasons.join(', ')}.`
    : 'No cierra alertas.';
  return `${closes} ${lane.canEscalate ? 'Escala a incidente.' : 'No escala.'}`;
}

function AgentSettingsModal({
  agent,
  lanes,
  onClose,
  onDone,
}: {
  agent: AgentAccountView;
  lanes: readonly AgentLaneView[];
  onClose: () => void;
  onDone: () => void;
}) {
  const { api, notifications } = useConsole();
  const [lane, setLane] = useState<string>(agent.lane);
  const [rotationDays, setRotationDays] = useState(
    agent.rotationDaysOverride === null ? '' : String(agent.rotationDaysOverride),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const daysValue = rotationDays.trim() === '' ? null : Number(rotationDays);
  const daysInvalid = daysValue !== null && (!Number.isInteger(daysValue) || daysValue < 0 || daysValue > 365);
  const changed = lane !== agent.lane || daysValue !== agent.rotationDaysOverride;
  const selected = lanes.find((candidate) => candidate.id === lane);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.post(`/admin/agents/${encodeURIComponent(agent.agentId)}/settings`, {
        expectedRevision: agent.revision,
        ...(lane !== agent.lane ? { lane } : {}),
        ...(daysValue !== agent.rotationDaysOverride ? { rotationDays: daysValue } : {}),
      });
      notifications.toasts.addSuccess({ title: `${agent.displayName}: cambios guardados. Rigen desde su próxima llamada.` });
      onDone();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  };

  return (
    <EuiModal onClose={busy ? () => undefined : onClose} className="b89Modal" maxWidth={560} aria-labelledby="b89-agent-settings-title">
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id="b89-agent-settings-title" data-b89-no-translate="">
            Carril y rotación de {agent.displayName}
          </h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <EuiFormRow label="Carril / rol" fullWidth helpText={selected ? laneHelp(selected) : undefined}>
            <EuiSelect
              fullWidth
              options={laneOptions(lanes)}
              value={lane}
              onChange={(event: React.ChangeEvent<HTMLSelectElement>) => setLane(event.target.value)}
            />
          </EuiFormRow>
          <EuiFormRow
            label="Rotación automática (días)"
            fullWidth
            helpText="Vacío: la del despliegue. 0 apaga la rotación de este agente."
            isInvalid={daysInvalid}
            error={daysInvalid ? 'Un número entre 0 y 365.' : undefined}
          >
            <EuiFieldText fullWidth inputMode="numeric" value={rotationDays} onChange={(event: React.ChangeEvent<HTMLInputElement>) => setRotationDays(event.target.value)} />
          </EuiFormRow>
          {Boolean(error) && <AgentError error={error} />}
        </div>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose} isDisabled={busy}>
          Cancelar
        </EuiButtonEmpty>
        <EuiButton fill isDisabled={!changed || daysInvalid || busy} isLoading={busy} onClick={save}>
          Guardar
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

const ACTION_TITLE: Readonly<Record<Exclude<AgentAction, 'settings'>, (name: string) => string>> = {
  rotate: (name) => `¿Rotar ahora el secreto de ${name}?`,
  disable: (name) => `¿Deshabilitar a ${name}?`,
  enable: (name) => `¿Habilitar a ${name}?`,
  delete: (name) => `¿Borrar a ${name}?`,
};

const ACTION_CONFIRM: Readonly<Record<Exclude<AgentAction, 'settings'>, string>> = {
  rotate: 'Rotar secreto',
  disable: 'Deshabilitar agente',
  enable: 'Habilitar agente',
  delete: 'Borrar agente',
};

function AgentActionModal({
  action,
  agent,
  graceMinutes,
  recoveryDays,
  onClose,
  onDone,
}: {
  action: Exclude<AgentAction, 'settings'>;
  agent: AgentAccountView;
  graceMinutes: number;
  recoveryDays: number;
  onClose: () => void;
  onDone: (credential?: AgentCredential) => void;
}) {
  const { api, notifications } = useConsole();
  const [typed, setTyped] = useState('');
  const [reason, setReason] = useState('');
  const [immediate, setImmediateMode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const inFlight = useRef(false);
  const needsPhrase = action !== 'enable';
  const needsReason = action !== 'rotate';
  const phraseOk = !needsPhrase || confirmationMatches(typed, agent.agentId);
  const reasonLength = reason.trim().length;
  const reasonOk = !needsReason || (reasonLength >= REASON_MIN && reasonLength <= REASON_MAX);
  const danger = action !== 'enable';

  const confirm = async () => {
    if (!phraseOk || !reasonOk || inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    const path = `/admin/agents/${encodeURIComponent(agent.agentId)}/${action}`;
    try {
      if (action === 'rotate') {
        const result = await api.post<AgentCredentialResponse>(path, {
          expectedRevision: agent.revision,
          mode: immediate ? 'immediate' : 'graceful',
        });
        onDone(result.credential);
        return;
      }
      const result = await api.post<{ revokedSessions?: number }>(path, {
        expectedRevision: agent.revision,
        reason: reason.trim(),
      });
      const closed = result.revokedSessions ? ` Se cerraron ${result.revokedSessions} sesiones.` : '';
      notifications.toasts.addSuccess({
        title:
          action === 'enable'
            ? `${agent.displayName} está habilitado.`
            : action === 'disable'
              ? `${agent.displayName} quedó deshabilitado.${closed}`
              : `${agent.displayName} fue borrado.${closed}`,
      });
      onDone();
    } catch (failure) {
      setError(failure);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  return (
    <EuiModal onClose={busy ? () => undefined : onClose} className="b89Modal b89DlpConfirm" maxWidth={560} aria-labelledby="b89-agent-action-title">
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id="b89-agent-action-title" className="b89DlpConfirm__title" data-b89-no-translate="">
            {ACTION_TITLE[action](agent.displayName)}
          </h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <ul className="b89DlpConfirm__consequences">
            {agentActionConsequences(action, agent, { immediate, graceMinutes, recoveryDays }).map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
          {action === 'rotate' && (
            <EuiCheckbox
              id="b89-agent-rotate-immediate"
              label="Sospecho una filtración: invalidar el secreto anterior ya y cerrar sus sesiones"
              checked={immediate}
              onChange={(event: React.ChangeEvent<HTMLInputElement>) => setImmediateMode(event.target.checked)}
            />
          )}
          {needsReason && (
            <EuiFormRow
              label="Motivo (queda en Auditoría)"
              fullWidth
              helpText={
                reasonLength < REASON_MIN
                  ? `Al menos ${REASON_MIN} caracteres (faltan ${REASON_MIN - reasonLength}).`
                  : `${reasonLength} de ${REASON_MAX} caracteres`
              }
            >
              <EuiFieldText fullWidth value={reason} maxLength={REASON_MAX} onChange={(event: React.ChangeEvent<HTMLInputElement>) => setReason(event.target.value)} />
            </EuiFormRow>
          )}
          {needsPhrase && (
            <EuiFormRow
              label="Escribe el id del agente para confirmar"
              fullWidth
              helpText={
                <span>
                  Escribe <code className="b89DlpConfirm__phrase" data-b89-no-translate="">{agent.agentId}</code> tal como aparece.
                </span>
              }
            >
              <EuiFieldText
                fullWidth
                value={typed}
                autoComplete="off"
                spellCheck={false}
                data-b89-no-translate=""
                onChange={(event: React.ChangeEvent<HTMLInputElement>) => setTyped(event.target.value)}
              />
            </EuiFormRow>
          )}
          {Boolean(error) && <AgentError error={error} />}
        </div>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose} isDisabled={busy}>
          Cancelar
        </EuiButtonEmpty>
        <EuiButton
          fill
          color={danger ? 'danger' : 'primary'}
          isDisabled={!phraseOk || !reasonOk || busy}
          isLoading={busy}
          data-b89-confirm=""
          onClick={confirm}
        >
          {ACTION_CONFIRM[action]}
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}
