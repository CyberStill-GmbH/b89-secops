/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * DLP de endpoints. Responde primero «¿qué equipos están protegidos y hay algo que atender?»;
 * después, conectar un equipo (asistente de 3 pasos) y qué detecta la política. Lo técnico
 * (IDs de regla, huellas SHA-256, reglas avanzadas) queda plegado o en tooltips.
 *
 * `lang="es-PE" translate="no"`: el dashboard declara la página en inglés y el traductor del
 * navegador convertía «Tokens de Slack» en «Accede a una holgura».
 */

import React, { useCallback, useEffect, useMemo, useReducer, useRef, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiFieldText,
  EuiFormRow,
  EuiIcon,
  EuiLoadingContent,
  EuiLoadingSpinner,
  EuiFlexGroup,
  EuiFlexItem,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSelect,
  EuiSwitch,
  EuiTextArea,
  EuiToolTip,
} from '@elastic/eui';
import { ALERTS_PATH, LOGOUT_PATH } from '../../common';
import { B89ApiError } from '../api/client';
import type {
  DlpBypassControl,
  DlpBypassGrant,
  DlpEndpoint,
  DlpEnrollmentToken,
  DlpGroup,
  DlpGroupPolicy,
  DlpGroupPreview,
  DlpPolicy,
  DlpPolicyDocument,
  DlpPolicyMap,
  DlpUninstallCode,
  DlpUsbControlPolicy,
  DlpEgressControl,
  DlpEgressProtection,
  DlpEgressZone,
} from '../api/dlp';
import {
  DISABLED_EGRESS_CONTROL,
  cancelDlpEnrollmentToken,
  createDlpEnrollmentToken,
  createDlpGroup,
  editDlpGroup,
  endDlpBypass,
  getDlpEndpoints,
  getDlpGroupPolicy,
  getDlpGroupPublication,
  grantDlpBypass,
  getDlpPolicy,
  listDlpGroups,
  moveDlpEndpoints,
  previewDlpGroupPolicy,
  publishDlpGroupPolicy,
  reissueDlpUninstallCode,
  registerDlpTextFingerprint,
  revokeDlpEndpoint,
  saveDlpGroupDraft,
  saveDlpPolicy,
} from '../api/dlp';
import {
  GroupMembersPanel,
  GroupPublishModal,
  GroupScopeHeader,
  GroupsSection,
} from './dlp_groups';
import { B89Page, useConsole } from './console_context';
import type {
  FleetSummary,
  InstallInput,
  InstallOs,
  PolicyDiff,
  UsbMode,
  WizardState,
} from './dlp_model';
import {
  agentVersionLabel,
  connectionNoticeLabel,
  deviceSummary,
  endpointDisplayName,
  newestAgentVersion,
  checkEnrollment,
  describeDiff,
  DLP_RULES,
  egressProtectionError,
  egressStatusLabel,
  NO_EGRESS_PROTECTION,
  normalizeEgressProtection,
  endpointHealth,
  hasChanges,
  HEALTH_ACTION,
  HEALTH_LABEL,
  HEALTH_TONE,
  INSTALLER_LABEL,
  installerSteps,
  minutesLeft,
  namesFor,
  nextVersion,
  parseFingerprints,
  fingerprintDocument,
  textFingerprintError,
  textFingerprintFileError,
  groupMembers,
  policyDiff,
  rolloutProgress,
  sortEndpoints,
  summarizeFleet,
  normalizeUsbGroups,
  policyMapOf,
  UNASSIGNED_GROUP_LABEL,
  offlineSteps,
  USB_MODE_LABEL,
  usbModeOf,
  usbPolicyForMode,
  usbStatusLabel,
  wizardReducer,
} from './dlp_model';
import { ErrorCallout, Mono, Timestamp } from './primitives';
import { FerrispectorMark } from './ferrispector_mark';
import { getDlpFindings } from '../api/dlp';
import { protectionReductions, TypedConfirmModal } from './dlp_confirm';
import { activeBypass, BypassModal, BypassStatus } from './dlp_bypass';
import { DlpAlertsSection } from './dlp_alerts';
import { InstallerDownloads } from './dlp_install';
import { DlpInvestigateView } from './dlp_investigate_view';
import {
  DISABLED_DETECTION_DEPTH,
  DetectionDepthPanel,
  describeDetectionDepthChange,
  detectionDepthOf,
  sameDetectionDepth,
  type DlpDetectionDepth,
} from './dlp_detectors';

const DLP_SECTIONS = [
  'Alertas',
  'Investigar',
  'Monitoreo',
  'Equipos',
  'Grupos',
  'Política',
  'Instalación',
] as const;
type DlpSection = (typeof DLP_SECTIONS)[number];
import type { DlpFindings, DlpWindow } from '../../common/dlp_findings';
import { detectorLabel } from './dlp_model';

// La lista se refresca cada 5 s (decisión del dueño, 9e3b05a): un equipo recién instalado aparece solo.
const ENDPOINT_POLL_MS = 5_000;
const ROLLOUT_POLL_MS = 5_000;
const ENROLLMENT_POLL_MS = 5_000;
const INSTALL_PREFS_KEY = 'b89.dlp.install';

const isStepUp = (error: unknown) =>
  error instanceof B89ApiError && error.code === 'STEP_UP_REQUIRED';

function copy(text: string): Promise<boolean> {
  const clipboard = typeof navigator === 'undefined' ? undefined : navigator.clipboard;
  if (!clipboard) return Promise.resolve(false);
  return clipboard.writeText(text).then(
    () => true,
    () => false,
  );
}

function readInstallPrefs(): Pick<InstallInput, 'os'> {
  try {
    const raw = window.localStorage.getItem(INSTALL_PREFS_KEY);
    const parsed = raw ? (JSON.parse(raw) as { os?: unknown }) : {};
    const os = parsed.os === 'unix' ? 'linux' : parsed.os;
    return { os: os === 'macos' || os === 'linux' ? os : 'windows' };
  } catch {
    return { os: 'windows' };
  }
}

function writeInstallPrefs(input: InstallInput) {
  try {
    window.localStorage.setItem(INSTALL_PREFS_KEY, JSON.stringify({ os: input.os }));
  } catch {
    // Solo es una comodidad: sin almacenamiento, la persona vuelve a elegir el sistema.
  }
}

// ======================================================================== piezas exportadas

/** Aviso de reautenticación: solo aparece junto a la acción que la pidió. */
export function StepUpNotice({
  action,
  logoutHref,
  onDismiss,
}: {
  action: string;
  logoutHref: string;
  onDismiss?: () => void;
}) {
  return (
    <EuiCallOut
      color="warning"
      size="s"
      iconType="lock"
      title={`Para ${action}, vuelve a iniciar sesión`}
      className="b89Dlp__stepUp"
    >
      <p>Por seguridad, esta acción pide un inicio de sesión de menos de 30 minutos.</p>
      <div className="b89Dlp__inlineActions">
        <EuiButton size="s" href={logoutHref}>
          Cerrar sesión y volver a entrar
        </EuiButton>
        {onDismiss && (
          <EuiButtonEmpty size="s" onClick={onDismiss}>
            Ahora no
          </EuiButtonEmpty>
        )}
      </div>
    </EuiCallOut>
  );
}

/** Palabra que confirma un cambio de política que quita protección. */
export const REDUCE_PHRASE = 'reducir';

/** Qué pasa al revocar, en el orden en que la persona lo notará. */
/**
 * Código de desinstalación recién emitido: se muestra una sola vez, grande y fácil de dictar o
 * copiar, con cuándo vence y cómo usarlo en el equipo.
 */
export function UninstallCodeModal({
  hostname,
  code,
  expiresAt,
  onClose,
}: {
  hostname: string;
  code: string;
  expiresAt: string;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void navigator.clipboard?.writeText(code).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };
  return (
    <EuiModal
      onClose={onClose}
      aria-labelledby="b89-uninstall-code-title"
      className="b89UninstallCode"
    >
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id="b89-uninstall-code-title">Código de desinstalación · {hostname}</h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <p className="b89UninstallCode__lead">
          El equipo quedó revocado. RabbitDLP sigue protegiéndolo hasta que alguien lo desinstale
          con este código:
        </p>
        <div
          className="b89UninstallCode__code"
          data-b89-no-translate=""
          aria-label={`Código ${code.split('').join(' ')}`}
        >
          {code}
        </div>
        <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
          <EuiFlexItem grow={false}>
            <EuiButton size="s" iconType={copied ? 'check' : 'copy'} onClick={copy}>
              {copied ? 'Copiado' : 'Copiar código'}
            </EuiButton>
          </EuiFlexItem>
          <EuiFlexItem>
            <span className="b89Muted">
              Un solo uso · vence el <Timestamp iso={expiresAt} focusable={false} /> · 10 intentos
              fallidos lo bloquean
            </span>
          </EuiFlexItem>
        </EuiFlexGroup>
        <ol className="b89UninstallCode__steps">
          <li>
            <strong>Windows:</strong> Inicio → RabbitDLP → «Desinstalar RabbitDLP» (o Configuración
            → Aplicaciones) y escribe el código cuando lo pida.
          </li>
          <li>
            <strong>macOS y Linux:</strong> <code>sudo /opt/b89/ferrispector/uninstall.sh</code> y
            escribe el código.
          </li>
          <li>
            El equipo necesita Internet: el código se valida con la consola B89 y queda en la
            auditoría.
          </li>
        </ol>
        <EuiCallOut size="s" color="warning" iconType="eyeClosed" title="Guárdalo ahora">
          <p>
            La consola no vuelve a mostrar este código. Si se pierde, usa «Nuevo código de
            desinstalación» en Equipos revocados: el anterior deja de valer.
          </p>
        </EuiCallOut>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButton fill onClick={onClose}>
          Listo
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

export function revokeConsequences(hostname: string): string[] {
  return [
    `La credencial de ${hostname} deja de funcionar de inmediato: el agente ya no puede pedir la política ni informar su estado.`,
    'El equipo deja de recibir cambios de política y sale del conteo de equipos protegidos.',
    'Para volver a protegerlo hay que reinstalar RabbitDLP con una clave de conexión nueva.',
    'RabbitDLP sigue instalado y protegiendo el equipo. Al revocar recibirás un código de desinstalación de un solo uso: sin él nadie puede quitar RabbitDLP de ese equipo.',
    'Sus hallazgos y alertas anteriores se conservan en el SIEM.',
  ];
}

/** La respuesta primero: cuántos equipos están protegidos y si hay algo que atender. */
export function FleetStatus({
  summary,
  policy,
  endpointsError,
  stale,
  onRetry,
}: {
  summary: FleetSummary | null;
  policy: DlpPolicy | null;
  endpointsError: unknown;
  stale: boolean;
  onRetry: () => void;
}) {
  const unknown = summary === null;
  const tone = summary === null ? 'warning' : summary.tone;
  const parts: { key: string; tone: string; text: string }[] = [];
  if (summary) {
    const { counts } = summary;
    if (counts.ok)
      parts.push({
        key: 'ok',
        tone: 'success',
        text: `${counts.ok} con política al día`,
      });
    if (counts.updating)
      parts.push({
        key: 'updating',
        tone: 'primary',
        text: `${counts.updating} aplicando cambios`,
      });
    if (counts.offline + counts.never)
      parts.push({
        key: 'offline',
        tone: 'warning',
        text: `${counts.offline + counts.never} sin conexión`,
      });
    if (counts.reinstall)
      parts.push({ key: 'reinstall', tone: 'danger', text: `${counts.reinstall} por reinstalar` });
  }
  return (
    <section
      className={`b89Dlp__status b89Dlp__status--${tone}`}
      aria-labelledby="b89-dlp-status"
      aria-live="polite"
    >
      <div>
        <h2 id="b89-dlp-status">
          {summary === null ? 'No se pudo consultar el estado de los equipos' : summary.headline}
        </h2>
        {parts.length > 0 && (
          <p className="b89Dlp__counts">
            {parts.map((part) => (
              <span key={part.key} className={`b89Dlp__count b89Dlp__count--${part.tone}`}>
                {part.text}
              </span>
            ))}
          </p>
        )}
        {(unknown || stale) && (
          <p className="b89Dlp__stale">
            {unknown
              ? endpointsError instanceof B89ApiError
                ? endpointsError.message
                : 'El servicio no respondió.'
              : 'No se pudo actualizar; se muestran los últimos datos recibidos.'}{' '}
            <EuiButtonEmpty size="xs" flush="left" onClick={onRetry}>
              Reintentar
            </EuiButtonEmpty>
          </p>
        )}
      </div>
      {policy && (
        <p className="b89Dlp__policyMeta">
          {policy.revision === 0 ? (
            'Política inicial del paquete'
          ) : (
            <>
              Política revisión {policy.revision} · <Timestamp iso={policy.updatedAt} />
            </>
          )}
        </p>
      )}
    </section>
  );
}

function EndpointRow({
  endpoint,
  policyRevision,
  usbMode,
  encrypts,
  canConfigure,
  now,
  newestVersion,
  onRevoke,
  onBypass,
  onEndBypass,
  onUninstallCode,
}: {
  endpoint: DlpEndpoint;
  policyRevision: number | null;
  newestVersion: string | null;
  usbMode: UsbMode;
  encrypts: boolean;
  canConfigure: boolean;
  now: number;
  onRevoke: (endpoint: DlpEndpoint) => void;
  onBypass?: ((endpoint: DlpEndpoint) => void) | undefined;
  onEndBypass?: ((endpoint: DlpEndpoint) => void) | undefined;
  onUninstallCode?: ((endpoint: DlpEndpoint) => void) | undefined;
}) {
  const bypass = activeBypass(endpoint.bypass, now);
  const health = endpointHealth(endpoint);
  const action = HEALTH_ACTION[health];
  const steps = offlineSteps(endpoint, now);
  const lagging =
    health === 'updating' && policyRevision !== null && endpoint.currentRevision !== null;
  const usb = usbStatusLabel(endpoint.usbControlStatus, endpoint.usbControlCode, usbMode);
  const encryption =
    health === 'revoked' ? null : egressStatusLabel(endpoint.egressProtection, encrypts);
  const version = agentVersionLabel(endpoint, newestVersion);
  return (
    <tr data-health={health}>
      <th scope="row">
        <span className="b89Dlp__host" data-b89-no-translate="">
          {endpointDisplayName(endpoint)}
        </span>
        {endpoint.displayName?.trim() && (
          <small data-b89-no-translate="">Equipo {endpoint.hostname}</small>
        )}
        {deviceSummary(endpoint) && <small>{deviceSummary(endpoint)}</small>}
        {endpoint.enrolledAt && (
          <small>
            Conectado <Timestamp iso={endpoint.enrolledAt} focusable={false} />
          </small>
        )}
        <small
          className={
            version.outdated ? 'b89Dlp__version b89Dlp__version--outdated' : 'b89Dlp__version'
          }
        >
          <span data-b89-no-translate="">{version.text}</span>
          {version.outdated && newestVersion && <> · hay una versión más nueva ({newestVersion})</>}
        </small>
      </th>
      <td data-label="Estado">
        <EuiBadge color={HEALTH_TONE[health]}>{HEALTH_LABEL[health]}</EuiBadge>
        {health !== 'revoked' && <BypassStatus bypass={endpoint.bypass} now={now} />}
        {connectionNoticeLabel(endpoint) && (
          <small
            className={`b89Dlp__count b89Dlp__count--${connectionNoticeLabel(endpoint)!.tone}`}
          >
            {connectionNoticeLabel(endpoint)!.text}
          </small>
        )}
        {lagging && (
          <small>
            Tiene la revisión {endpoint.currentRevision}; la vigente es{' '}
            {endpoint.desiredRevision ?? policyRevision}.
          </small>
        )}
        {action && <small>{action}</small>}
        {steps.length > 0 && (
          <details className="b89Dlp__fix">
            <summary>Cómo resolverlo</summary>
            <ol>
              {steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </details>
        )}
      </td>
      {usbMode !== 'off' && (
        <td data-label="USB">
          {usb ? (
            <span className={`b89Dlp__count b89Dlp__count--${usb.tone}`}>{usb.text}</span>
          ) : null}
        </td>
      )}
      {encrypts && (
        <td data-label="Cifrado">
          {encryption ? (
            <span className={`b89Dlp__count b89Dlp__count--${encryption.tone}`}>
              {encryption.text}
            </span>
          ) : null}
        </td>
      )}
      <td data-label="Último contacto">
        {health === 'never' ? (
          <span className="b89Muted">Nunca</span>
        ) : (
          <Timestamp iso={endpoint.lastSeenAt} />
        )}
      </td>
      <td className="b89Dlp__rowAction">
        {canConfigure && health !== 'revoked' && bypass && onEndBypass && (
          <EuiButtonEmpty
            size="xs"
            onClick={() => onEndBypass(endpoint)}
            aria-label={`Terminar el permiso temporal de ${endpoint.hostname}`}
          >
            Terminar permiso
          </EuiButtonEmpty>
        )}
        {canConfigure && health !== 'revoked' && onBypass && (
          <EuiButtonEmpty
            size="xs"
            onClick={() => onBypass(endpoint)}
            aria-label={`Permitir temporalmente en ${endpoint.hostname}`}
          >
            {bypass ? 'Cambiar permiso' : 'Permitir temporalmente'}
          </EuiButtonEmpty>
        )}
        {canConfigure && health !== 'revoked' && (
          <EuiButtonEmpty
            size="xs"
            color="danger"
            onClick={() => onRevoke(endpoint)}
            aria-label={`Revocar ${endpoint.hostname}`}
          >
            Revocar
          </EuiButtonEmpty>
        )}
        {canConfigure && health === 'revoked' && onUninstallCode && (
          <EuiButtonEmpty
            size="xs"
            iconType="lock"
            onClick={() => onUninstallCode(endpoint)}
            aria-label={`Nuevo código de desinstalación para ${endpoint.hostname}`}
          >
            Nuevo código de desinstalación
          </EuiButtonEmpty>
        )}
      </td>
    </tr>
  );
}

export function EndpointList({
  endpoints,
  policyRevision,
  usbMode = 'off',
  encrypts = false,
  canConfigure,
  now = Date.now(),
  onRevoke,
  onBypass,
  onEndBypass,
  onConnect,
  onUninstallCode,
}: {
  endpoints: readonly DlpEndpoint[];
  policyRevision: number | null;
  usbMode?: UsbMode;
  /** La política pide cifrado al salir: muestra la columna «Cifrado» por equipo. */
  encrypts?: boolean;
  canConfigure: boolean;
  now?: number;
  onRevoke: (endpoint: DlpEndpoint) => void;
  /** Abre el permiso temporal de un equipo; sin él no se ofrece la acción. */
  onBypass?: (endpoint: DlpEndpoint) => void;
  onEndBypass?: (endpoint: DlpEndpoint) => void;
  onConnect?: () => void;
  /** Emite un código de desinstalación nuevo para un equipo revocado. */
  onUninstallCode?: (endpoint: DlpEndpoint) => void;
}) {
  const [filter, setFilter] = useState<'all' | 'attention'>('all');
  const [query, setQuery] = useState('');
  const sorted = sortEndpoints(endpoints);
  const active = sorted.filter((endpoint) => endpointHealth(endpoint) !== 'revoked');
  const revoked = sorted.filter((endpoint) => endpointHealth(endpoint) === 'revoked');
  const needsAttention = (endpoint: DlpEndpoint) =>
    ['offline', 'never', 'reinstall'].includes(endpointHealth(endpoint));
  const attentionCount = active.filter(needsAttention).length;
  // Si los equipos por atender se resuelven mientras el filtro está activo, el botón se deshabilita
  // (y la barra puede desaparecer): sin esto la lista quedaba vacía y sin salida.
  const effectiveFilter = attentionCount === 0 ? 'all' : filter;
  const needle = query.trim().toLowerCase();
  const visible = active.filter(
    (endpoint) =>
      (effectiveFilter === 'all' || needsAttention(endpoint)) &&
      (!needle ||
        endpoint.hostname.toLowerCase().includes(needle) ||
        (endpoint.displayName ?? '').toLowerCase().includes(needle)),
  );
  const newestVersion = newestAgentVersion(active);
  const table = (rows: readonly DlpEndpoint[]) => (
    <div className="b89TableScroll">
      <table className="b89Dlp__table b89Dlp__endpointTable">
        <thead>
          <tr>
            <th scope="col">Equipo</th>
            <th scope="col">Estado</th>
            {usbMode !== 'off' && <th scope="col">USB</th>}
            {encrypts && <th scope="col">Cifrado</th>}
            <th scope="col">Último contacto</th>
            <th scope="col">
              <span className="b89VisuallyHidden">Acciones</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((endpoint) => (
            <EndpointRow
              key={endpoint.id}
              endpoint={endpoint}
              policyRevision={policyRevision}
              newestVersion={newestVersion}
              usbMode={usbMode}
              encrypts={encrypts}
              canConfigure={canConfigure}
              now={now}
              onRevoke={onRevoke}
              onBypass={onBypass}
              onEndBypass={onEndBypass}
              onUninstallCode={onUninstallCode}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-endpoints">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-endpoints">Equipos</h2>
        <span className="b89Panel__meta">
          {active.length} {active.length === 1 ? 'conectado' : 'conectados'}
        </span>
      </div>
      {active.length === 0 ? (
        <p className="b89Dlp__empty">
          Aún no hay equipos conectados.
          {canConfigure && onConnect && (
            <EuiButtonEmpty size="s" onClick={onConnect}>
              Conectar el primero
            </EuiButtonEmpty>
          )}
        </p>
      ) : (
        <>
          {(active.length > 6 || attentionCount > 0) && (
            <div className="b89Dlp__toolbar">
              <span className="b89Dlp__segmented" role="group" aria-label="Filtrar equipos">
                <EuiButtonEmpty
                  size="xs"
                  isSelected={effectiveFilter === 'all'}
                  aria-pressed={effectiveFilter === 'all'}
                  onClick={() => setFilter('all')}
                >
                  Todos ({active.length})
                </EuiButtonEmpty>
                <EuiButtonEmpty
                  size="xs"
                  isSelected={effectiveFilter === 'attention'}
                  aria-pressed={effectiveFilter === 'attention'}
                  isDisabled={attentionCount === 0}
                  onClick={() => setFilter('attention')}
                >
                  Por atender ({attentionCount})
                </EuiButtonEmpty>
              </span>
              {active.length > 6 && (
                <EuiFieldText
                  compressed
                  icon="search"
                  placeholder="Buscar equipo"
                  aria-label="Buscar equipo"
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                />
              )}
            </div>
          )}
          {visible.length === 0 ? (
            <p className="b89Dlp__empty" role="status">
              {needle
                ? `Ningún equipo coincide con «${query.trim()}».`
                : 'Ningún equipo coincide con el filtro.'}
              <EuiButtonEmpty
                size="s"
                onClick={() => {
                  setQuery('');
                  setFilter('all');
                }}
              >
                Mostrar todos
              </EuiButtonEmpty>
            </p>
          ) : (
            table(visible)
          )}
        </>
      )}
      {revoked.length > 0 && (
        <details className="b89Guide__details b89Dlp__more">
          <summary>Revocados ({revoked.length})</summary>
          {table(revoked)}
        </details>
      )}
    </section>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  useEffect(() => {
    if (state === 'idle') return undefined;
    const timer = window.setTimeout(() => setState('idle'), 2500);
    return () => window.clearTimeout(timer);
  }, [state]);
  return (
    <EuiButton
      size="s"
      iconType={state === 'copied' ? 'check' : 'copyClipboard'}
      onClick={() => void copy(text).then((ok) => setState(ok ? 'copied' : 'failed'))}
    >
      {state === 'copied' ? 'Copiado' : state === 'failed' ? 'Selecciónalo y copia' : label}
    </EuiButton>
  );
}

const STEP_TITLES = ['Crear una clave', 'Instalar en el equipo', 'Esperar a que aparezca'] as const;

function stepIndex(state: WizardState): number {
  if (state.step === 'create') return 0;
  if (state.step === 'waiting') return 1;
  return 2;
}

/** Asistente de 3 pasos: crear la clave, abrir el instalador, esperar al equipo (se detecta solo). */
export function ConnectWizard({
  state,
  install,
  now,
  logoutHref,
  onInstallChange,
  onCreate,
  onCancel,
  onClose,
}: {
  state: WizardState;
  install: InstallInput;
  now: number;
  logoutHref: string;
  onInstallChange: (next: InstallInput) => void;
  onCreate: () => void;
  onCancel: () => void;
  onClose: () => void;
}) {
  if (state.step === 'closed') return null;
  const current = stepIndex(state);
  const consoleUrl = install.controlPlaneUrl.replace(/\/+$/u, '');
  const set = (patch: Partial<InstallInput>) => onInstallChange({ ...install, ...patch });
  const token: DlpEnrollmentToken | null = state.step === 'waiting' ? state.token : null;
  return (
    <section className="b89Panel b89Dlp__wizard" aria-labelledby="b89-dlp-wizard">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-wizard">Conectar un equipo</h2>
        {state.step !== 'waiting' && (
          <EuiButtonEmpty size="s" onClick={onClose}>
            Cerrar
          </EuiButtonEmpty>
        )}
      </div>
      <ol className="b89Dlp__steps">
        {STEP_TITLES.map((title, index) => (
          <li
            key={title}
            className={`b89Dlp__step${index === current ? ' b89Dlp__step--active' : ''}${index < current ? ' b89Dlp__step--done' : ''}`}
            aria-current={index === current ? 'step' : undefined}
          >
            <span className="b89Dlp__stepMark" aria-hidden="true">
              {index < current ? <EuiIcon type="check" size="s" /> : index + 1}
            </span>
            <span className="b89Dlp__stepTitle">{title}</span>
          </li>
        ))}
      </ol>

      {state.step === 'create' && (
        <div className="b89Dlp__stepBody">
          <p>La clave sirve para un solo equipo y vence en 30 minutos.</p>
          {state.stepUp && <StepUpNotice action="crear la clave" logoutHref={logoutHref} />}
          {state.error instanceof B89ApiError ? (
            <EuiCallOut
              color={state.error.code === 'DEPENDENCY_DEGRADED' ? 'warning' : 'danger'}
              iconType={state.error.code === 'DEPENDENCY_DEGRADED' ? 'alert' : 'cross'}
              size="s"
              title="No se pudo crear la clave de conexión"
            >
              <p>
                {state.error.code === 'DEPENDENCY_DEGRADED'
                  ? 'El servicio DLP o su base de datos no respondió. La clave no quedó activa. Reintenta en unos minutos.'
                  : state.error.code === 'RESOURCE_UNAVAILABLE'
                    ? 'No se pudo reservar la clave. Comprueba el permiso de administración de DLP y el límite de equipos; si continúa, comparte la referencia con Plataforma.'
                    : 'La solicitud no se completó. Revisa tu sesión y vuelve a intentarlo.'}
              </p>
              {state.error.correlationId && (
                <p>
                  Referencia: <Mono>{state.error.correlationId}</Mono>
                </p>
              )}
              <EuiButtonEmpty size="s" flush="left" onClick={onCreate}>
                Intentar de nuevo
              </EuiButtonEmpty>
            </EuiCallOut>
          ) : state.error ? (
            <ErrorCallout error={state.error} />
          ) : null}
          <EuiButton fill onClick={onCreate} isLoading={state.busy}>
            Crear clave
          </EuiButton>
        </div>
      )}

      {token && (
        <div className="b89Dlp__stepBody">
          <div className="b89Dlp__osPicker" role="group" aria-label="Sistema del equipo">
            {(
              [
                ['windows', 'Windows'],
                ['macos', 'macOS'],
                ['linux', 'Linux'],
              ] as const
            ).map(([os, label]) => (
              <EuiButton
                key={os}
                size="s"
                fill={install.os === os}
                aria-pressed={install.os === os}
                onClick={() => set({ os: os as InstallOs })}
              >
                {label}
              </EuiButton>
            ))}
          </div>
          <p className="b89Dlp__hint">
            Instala con el {INSTALLER_LABEL[install.os]}; no hace falta descomprimir nada ni usar
            una terminal.
          </p>
          <ol className="b89Dlp__installSteps">
            {installerSteps(install.os).map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
          <p className="b89Dlp__hint">URL de la consola B89:</p>
          <div className="b89Dlp__token">
            <Mono>{consoleUrl}</Mono>
            <CopyButton text={consoleUrl} label="Copiar URL" />
          </div>
          <p className="b89Dlp__hint">
            Clave de inscripción (el asistente la pide en una entrada oculta):
          </p>
          <div className="b89Dlp__token">
            <Mono>{token.token}</Mono>
            <CopyButton text={token.token} label="Copiar clave" />
          </div>
          <p className="b89Dlp__waiting" role="status">
            <EuiLoadingSpinner size="m" /> Esperando al equipo… aparecerá aquí solo.{' '}
            <span className="b89Muted">
              La clave vence en {minutesLeft(token.expiresAt, now)} min.
            </span>
          </p>
          <EuiButtonEmpty size="s" color="danger" flush="left" onClick={onCancel}>
            Cancelar y anular la clave
          </EuiButtonEmpty>
        </div>
      )}

      {state.step === 'connected' && (
        <div className="b89Dlp__stepBody">
          <EuiCallOut
            color="success"
            iconType="check"
            size="s"
            title={`${state.hostname} se conectó`}
          >
            <p>Recibirá la política vigente en menos de un minuto.</p>
          </EuiCallOut>
          <div className="b89Dlp__inlineActions">
            <EuiButton fill size="s" onClick={onClose}>
              Listo
            </EuiButton>
            <EuiButtonEmpty size="s" onClick={onCreate}>
              Conectar otro equipo
            </EuiButtonEmpty>
          </div>
        </div>
      )}

      {state.step === 'expired' && (
        <div className="b89Dlp__stepBody">
          <EuiCallOut
            color="warning"
            size="s"
            title="La clave venció sin que el equipo se conectara"
          >
            <p>
              Si el instalador mostró un error, revísalo y vuelve a intentar con una clave nueva.
            </p>
          </EuiCallOut>
          <EuiButton size="s" onClick={onCreate}>
            Crear otra clave
          </EuiButton>
        </div>
      )}
    </section>
  );
}

function RuleSwitch({
  ruleId,
  label,
  hint,
  checked,
  disabled,
  onToggle,
}: {
  ruleId: string;
  label: string;
  hint: string;
  checked: boolean;
  disabled: boolean;
  onToggle: (id: string, on: boolean) => void;
}) {
  return (
    <li className="b89Dlp__rule">
      <EuiSwitch
        compressed
        label={label}
        checked={checked}
        disabled={disabled}
        onChange={(event) => onToggle(ruleId, event.target.checked)}
      />
      <EuiToolTip
        content={
          <>
            {hint}
            <br />
            ID: {ruleId}
          </>
        }
      >
        <EuiIcon
          type="iInCircle"
          color="subdued"
          tabIndex={0}
          aria-label={`Más información sobre ${label}`}
        />
      </EuiToolTip>
    </li>
  );
}

export function RulesPanel({
  rules,
  fingerprintsText,
  fingerprintError,
  fingerprintNames = {},
  quarantineExactFingerprints,
  canConfigure,
  onToggle,
  onRemoveFingerprint = () => undefined,
  onFingerprintsChange,
  onQuarantineChange,
  onImport,
  onRegister,
  registering,
  textFingerprints = [],
  textFingerprintNames = {},
  textFingerprintErrorMessage = null,
  registeringText = false,
  onRegisterText = () => undefined,
  onRemoveTextFingerprint = () => undefined,
}: {
  rules: readonly string[];
  fingerprintsText: string;
  fingerprintError: string | null;
  /** SHA-256 → nombre del documento (del archivo registrado). */
  fingerprintNames?: Readonly<Record<string, string>>;
  quarantineExactFingerprints: boolean;
  /** Quita un documento del monitoreo (se guarda con la política). */
  onRemoveFingerprint?: (hash: string) => void;
  canConfigure: boolean;
  onToggle: (id: string, on: boolean) => void;
  onFingerprintsChange: (text: string) => void;
  onQuarantineChange: (enabled: boolean) => void;
  onImport: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onRegister: (event: React.ChangeEvent<HTMLInputElement>) => void;
  registering: boolean;
  /** Huellas `text-v1:` ya en el borrador. */
  textFingerprints?: readonly string[];
  textFingerprintNames?: Readonly<Record<string, string>>;
  textFingerprintErrorMessage?: string | null;
  registeringText?: boolean;
  onRegisterText?: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onRemoveTextFingerprint?: (fingerprint: string) => void;
}) {
  const basic = DLP_RULES.filter((rule) => !rule.advanced);
  const advanced = DLP_RULES.filter((rule) => rule.advanced);
  const advancedOn = advanced.filter((rule) => rules.includes(rule.id)).length;
  const parsed = parseFingerprints(fingerprintsText);
  const renderRule = (rule: (typeof DLP_RULES)[number]) => (
    <RuleSwitch
      key={rule.id}
      ruleId={rule.id}
      label={rule.label}
      hint={rule.hint}
      checked={rules.includes(rule.id)}
      disabled={!canConfigure}
      onToggle={onToggle}
    />
  );
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-rules">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-rules">Qué detecta</h2>
        <span className="b89Panel__meta">
          {rules.length} de {DLP_RULES.length} reglas activas
        </span>
      </div>
      <ul className="b89Dlp__rules">{basic.map(renderRule)}</ul>
      <details className="b89Guide__details b89Dlp__more" open={advancedOn > 0 ? true : undefined}>
        <summary>
          Reglas avanzadas · {advancedOn} de {advanced.length} activas
        </summary>
        <p className="b89Dlp__hint">
          Pueden dar falsos positivos. DNI y RUC son datos personales: actívalos solo con aprobación
          de privacidad.
        </p>
        <ul className="b89Dlp__rules">{advanced.map(renderRule)}</ul>
      </details>
      <div className="b89Dlp__docs" aria-labelledby="b89-dlp-docs">
        <div className="b89Dlp__docsHeader">
          <div>
            <h3 id="b89-dlp-docs">Documentos protegidos · {parsed.values.length}</h3>
            <p className="b89Dlp__hint">
              Detecta copias exactas aunque cambien de nombre o de carpeta. El documento no sale de
              tu navegador: la consola guarda su nombre y su huella SHA-256.
            </p>
          </div>
          {canConfigure && (
            <label className="b89Dlp__addDocs">
              <EuiIcon type="plusInCircle" aria-hidden="true" />
              <span>{registering ? 'Calculando huellas…' : 'Agregar documentos'}</span>
              <input type="file" multiple onChange={onRegister} disabled={registering} />
            </label>
          )}
        </div>
        {parsed.values.length === 0 ? (
          <p className="b89Dlp__docsEmpty">
            Aún no hay documentos protegidos. Usa «Agregar documentos» y elige uno o varios (hasta
            25 MiB cada uno).
          </p>
        ) : (
          <ul className="b89Dlp__docList">
            {parsed.values.map((hash) => (
              <li key={hash} className="b89Dlp__doc">
                <EuiIcon type="document" aria-hidden="true" />
                <span className="b89Dlp__docName" data-b89-no-translate="">
                  {fingerprintNames[hash] ?? 'Documento sin nombre (agregado por huella)'}
                </span>
                <EuiToolTip content={hash}>
                  <code className="b89Dlp__docHash">{hash.slice(0, 12)}…</code>
                </EuiToolTip>
                {canConfigure && (
                  <EuiButtonEmpty
                    size="xs"
                    color="danger"
                    iconType="cross"
                    onClick={() => onRemoveFingerprint(hash)}
                    aria-label={`Quitar ${fingerprintNames[hash] ?? hash} del monitoreo`}
                  >
                    Quitar
                  </EuiButtonEmpty>
                )}
              </li>
            ))}
          </ul>
        )}
        <div className="b89Dlp__actionSetting">
          <EuiSwitch
            compressed
            label="Poner en cuarentena copias exactas detectadas"
            checked={quarantineExactFingerprints}
            disabled={!canConfigure || parsed.values.length === 0}
            onChange={(event) => onQuarantineChange(event.target.checked)}
          />
          <p className="b89Dlp__hint">
            Solo actúa sobre huellas SHA-256 de esta lista. El archivo se mueve a una carpeta local
            protegida y se puede restaurar con permisos de administrador. Las coincidencias de
            reglas de contenido siguen siendo alertas.
          </p>
        </div>
        <details className="b89Guide__details b89Dlp__more">
          <summary>Avanzado: pegar o importar huellas SHA-256</summary>
          {canConfigure && (
            <label className="b89Dlp__import">
              <span>Importar desde .txt</span>
              <input type="file" accept=".txt,text/plain" onChange={onImport} />
            </label>
          )}
          <EuiTextArea
            aria-label="Huellas SHA-256, una por línea"
            value={fingerprintsText}
            readOnly={!canConfigure}
            onChange={(event) => onFingerprintsChange(event.target.value)}
            rows={6}
            resize="vertical"
            fullWidth
            isInvalid={Boolean(fingerprintError) || parsed.invalid.length > 0}
            placeholder={
              canConfigure ? 'Una huella SHA-256 por línea' : 'Sin documentos registrados'
            }
          />
          {parsed.invalid.length > 0 && (
            <p className="b89Dlp__error">
              {parsed.invalid.length === 1 ? 'La línea' : 'Las líneas'}{' '}
              {parsed.invalid.slice(0, 8).join(', ')}
              {parsed.invalid.length > 8 ? '…' : ''} no{' '}
              {parsed.invalid.length === 1 ? 'es una huella válida' : 'son huellas válidas'} (64
              caracteres 0-9, a-f).
            </p>
          )}
        </details>
      </div>
      <div className="b89Dlp__docs" aria-labelledby="b89-dlp-text-docs">
        <div className="b89Dlp__docsHeader">
          <div>
            <h3 id="b89-dlp-text-docs">Mismo texto en PDF y Word · {textFingerprints.length}</h3>
            <p className="b89Dlp__hint">
              Una copia convertida entre PDF y Word sigue coincidiendo. La huella la calcula en el
              servidor el mismo comando que usan los equipos, y el archivo no se guarda. Esta
              coincidencia alerta; no mueve el archivo a cuarentena.
            </p>
          </div>
          {canConfigure && (
            <label className="b89Dlp__addDocs">
              <EuiIcon type="plusInCircle" aria-hidden="true" />
              <span>
                {registeringText ? 'Calculando huella por contenido…' : 'Registrar por contenido'}
              </span>
              <input
                type="file"
                multiple
                accept=".pdf,.docx,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                onChange={onRegisterText}
                disabled={registeringText}
              />
            </label>
          )}
        </div>
        {textFingerprints.length === 0 ? (
          <p className="b89Dlp__docsEmpty">
            Aún no hay documentos por contenido. Elige un PDF o un Word de hasta 8 MiB.
          </p>
        ) : (
          <ul className="b89Dlp__docList">
            {textFingerprints.map((fingerprint) => (
              <li key={fingerprint} className="b89Dlp__doc">
                <EuiIcon type="document" aria-hidden="true" />
                <span className="b89Dlp__docName" data-b89-no-translate="">
                  {textFingerprintNames[fingerprint] ?? 'Documento sin nombre'}
                </span>
                <EuiToolTip content={fingerprint}>
                  <code className="b89Dlp__docHash">{fingerprint.slice(8, 20)}…</code>
                </EuiToolTip>
                {canConfigure && (
                  <EuiButtonEmpty
                    size="xs"
                    color="danger"
                    iconType="cross"
                    onClick={() => onRemoveTextFingerprint(fingerprint)}
                    aria-label={`Quitar ${textFingerprintNames[fingerprint] ?? fingerprint} del monitoreo por contenido`}
                  >
                    Quitar
                  </EuiButtonEmpty>
                )}
              </li>
            ))}
          </ul>
        )}
        {textFingerprintErrorMessage && (
          <p className="b89Dlp__error" role="alert">
            {textFingerprintErrorMessage}
          </p>
        )}
      </div>
      {fingerprintError && (
        <p className="b89Dlp__error" role="alert">
          {fingerprintError}
        </p>
      )}
    </section>
  );
}

const USB_MODE_HINT: Record<Exclude<UsbMode, 'defender'>, string> = {
  off: 'Las memorias y discos USB funcionan con normalidad. RabbitDLP igual registra cada conexión.',
  'read-only':
    'Se pueden abrir archivos desde un USB, pero no copiar archivos hacia él. Recomendado para frenar fugas sin bloquear el trabajo.',
  block:
    'Windows no permite leer ni escribir en almacenamiento extraíble, teléfonos (MTP) ni CD/DVD.',
};

const EGRESS_ZONES: ReadonlyArray<{ zone: DlpEgressZone; label: string; hint: string }> = [
  {
    zone: 'usb',
    label: 'Memorias y discos USB',
    hint: 'Unidades extraíbles en Windows, /media y /run/media en Linux, /Volumes en macOS.',
  },
  {
    zone: 'cloud',
    label: 'Carpetas sincronizadas con la nube',
    hint: 'OneDrive, Dropbox, Google Drive, iCloud Drive y Box del usuario.',
  },
  {
    zone: 'clipboard',
    label: 'Copiar y pegar (Ctrl+C)',
    hint: 'Vacía el portapapeles si se copia una credencial o un archivo con hallazgos, y alerta con la aplicación usada.',
  },
];

/**
 * Zonas de salida (docs/33): si un archivo con hallazgo aparece en un USB o en una carpeta que se
 * sincroniza con la nube, el agente lo retiene en cuarentena y alerta (regla 101132) con el dueño
 * del archivo. Actúa en cuanto el archivo llega; no intercepta el copiar y pegar antes de que ocurra.
 */
export function EgressControlPanel({
  policy,
  canConfigure,
  onChange,
}: {
  policy: DlpEgressControl;
  canConfigure: boolean;
  onChange: (policy: DlpEgressControl) => void;
}) {
  const toggleZone = (zone: DlpEgressZone, on: boolean) => {
    const zones = on
      ? [...new Set([...policy.zones, zone])]
      : policy.zones.filter((item) => item !== zone);
    if (zones.length === 0) return;
    onChange({ ...policy, zones: [...zones].sort() as DlpEgressZone[] });
  };
  const status = !policy.enabled
    ? 'Desactivado'
    : policy.action === 'quarantine'
      ? 'Retener y alertar'
      : 'Solo alertar';
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-egress">
      <div className="b89Panel__header">
        <div>
          <h2 id="b89-dlp-egress">Zonas de salida</h2>
          <p className="b89Dlp__sub">
            Archivos con credenciales o datos sensibles que se copian a un USB o a la nube quedan
            retenidos en cuarentena; copiar una credencial con Ctrl+C vacía el portapapeles. Cada
            intento genera una alerta crítica con quién, qué hizo, el archivo y su ruta.
          </p>
        </div>
        <span className="b89Panel__meta">{status}</span>
      </div>
      <div className="b89Dlp__actionSetting">
        <EuiSwitch
          compressed
          label="Vigilar las zonas de salida"
          checked={policy.enabled}
          disabled={!canConfigure}
          onChange={(event) => onChange({ ...policy, enabled: event.target.checked })}
        />
      </div>
      <fieldset className="b89Dlp__choice" disabled={!canConfigure || !policy.enabled}>
        <legend className="b89VisuallyHidden">Zonas vigiladas</legend>
        {EGRESS_ZONES.map(({ zone, label, hint }) => (
          <label
            key={zone}
            className={`b89Dlp__choiceCard${policy.zones.includes(zone) ? ' b89Dlp__choiceCard--selected' : ''}`}
          >
            <input
              type="checkbox"
              checked={policy.zones.includes(zone)}
              onChange={(event) => toggleZone(zone, event.target.checked)}
            />
            <span>
              <strong>{label}</strong>
              <small>{hint}</small>
            </span>
          </label>
        ))}
      </fieldset>
      <fieldset className="b89Dlp__choice" disabled={!canConfigure || !policy.enabled}>
        <legend className="b89VisuallyHidden">Qué hace el agente</legend>
        {(
          [
            [
              'quarantine',
              'Retener y alertar',
              'Mueve el archivo a la cuarentena local protegida; se puede restaurar con permisos de administrador.',
            ],
            ['alert', 'Solo alertar', 'Deja el archivo donde está y envía la alerta.'],
          ] as const
        ).map(([action, label, hint]) => (
          <label
            key={action}
            className={`b89Dlp__choiceCard${policy.action === action ? ' b89Dlp__choiceCard--selected' : ''}`}
          >
            <input
              type="radio"
              name="b89-dlp-egress-action"
              checked={policy.action === action}
              onChange={() => onChange({ ...policy, action })}
            />
            <span>
              <strong>{label}</strong>
              <small>{hint}</small>
            </span>
          </label>
        ))}
      </fieldset>
      <p className="b89Dlp__hint">
        Actúa en cuanto el archivo llega al USB o a la carpeta, antes de que termine de
        sincronizarse en la mayoría de los casos. Bloquear el copiar y pegar antes de que ocurra
        requiere un controlador del kernel y no está incluido.
      </p>
    </section>
  );
}

/**
 * Cifrado al salir del equipo. Solo maneja la clave pública: quien tenga acceso a la consola no
 * puede abrir los archivos cifrados.
 */
export function EgressProtectionPanel({
  policy,
  usbMode,
  canConfigure,
  validationError,
  onChange,
}: {
  policy: DlpEgressProtection;
  usbMode: UsbMode;
  canConfigure: boolean;
  validationError: string | null;
  onChange: (policy: DlpEgressProtection) => void;
}) {
  const on = policy.mode === 'egress';
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-encryption">
      <div className="b89Panel__header">
        <div>
          <h2 id="b89-dlp-encryption">Cifrado al salir del equipo</h2>
          <p className="b89Dlp__sub">
            Si alguien copia un archivo sensible a un USB, la copia queda ilegible y se crea una
            alerta P1. Funciona en Windows y Linux; macOS todavía no cifra. No necesita licencias de
            Microsoft.
          </p>
        </div>
        <span className="b89Panel__meta">{on ? 'Activo' : 'Apagado'}</span>
      </div>
      {validationError && (
        <EuiCallOut color="danger" size="s" title="Revisa el cifrado">
          <p>{validationError}</p>
        </EuiCallOut>
      )}
      <EuiSwitch
        label="Cifrar los archivos sensibles que salgan del equipo"
        checked={on}
        disabled={!canConfigure}
        onChange={(event) => onChange({ ...policy, mode: event.target.checked ? 'egress' : 'off' })}
      />
      {on && (usbMode === 'read-only' || usbMode === 'block') && (
        <p className="b89Dlp__hint">
          El control de USB ya impide copiar archivos a un USB. El cifrado actuará solo en las
          carpetas de abajo.
        </p>
      )}
      <p>
        <label htmlFor="b89-dlp-recipient">Clave pública de la empresa</label>
        <EuiFieldText
          id="b89-dlp-recipient"
          fullWidth
          placeholder="age1…"
          spellCheck={false}
          autoComplete="off"
          value={policy.recipient ?? ''}
          disabled={!canConfigure}
          onChange={(event) => onChange({ ...policy, recipient: event.target.value || null })}
        />
      </p>
      <details className="b89Dlp__details">
        <summary>Cómo crear la clave</summary>
        <p>
          En un equipo de confianza con RabbitDLP, abre PowerShell como administrador y ejecuta{' '}
          <Mono>
            {
              '& (Get-ChildItem "$env:ProgramFiles\\B89\\RabbitDLP" -Recurse -Filter rabbitdlp-protect.exe | Select-Object -First 1).FullName keygen --out "$env:USERPROFILE\\clave-rabbit.txt"'
            }
          </Mono>
          . Pega aquí la clave pública que muestra. Guarda <Mono>clave-rabbit.txt</Mono> en la
          bóveda de la empresa, con una copia, y bórrala del equipo: sin ella nadie puede abrir los
          archivos cifrados.
        </p>
      </details>
      <p>
        <label htmlFor="b89-dlp-egress-roots">
          Carpetas que también salen del equipo (una por línea)
        </label>
        <EuiTextArea
          id="b89-dlp-egress-roots"
          fullWidth
          rows={3}
          spellCheck={false}
          placeholder={'C:\\Users\\*\\OneDrive\nC:\\Users\\*\\Dropbox'}
          value={policy.egressRoots.join('\n')}
          disabled={!canConfigure}
          onChange={(event) =>
            onChange({
              ...policy,
              egressRoots: event.target.value ? event.target.value.split('\n') : [],
            })
          }
        />
      </p>
      <ul className="b89Dlp__notes">
        <li>
          Opcional y solo en Windows. Úsalo para nubes personales. No pongas el OneDrive de la
          empresa si ahí se sincronizan Escritorio y Documentos: se cifraría el trabajo diario.
        </li>
        <li>Los archivos que ya estaban en el USB o en la carpeta no se tocan.</li>
        <li>
          Cada equipo recuerda la primera clave pública que recibe y rechaza otra enviada desde
          aquí. Para cambiarla hay que reinstalar el agente con la clave nueva.
        </li>
        <li>No cubre lo que se sube desde el navegador, WhatsApp o Telegram.</li>
      </ul>
    </section>
  );
}

/**
 * Control de USB sin Active Directory: la directiva local «Acceso a almacenamiento extraíble» de
 * Windows aplica a todas las cuentas del equipo. El modo por SID de Defender solo se muestra si la
 * política ya lo usaba, para poder salir de él.
 */
export function UsbControlPanel({
  policy,
  canConfigure,
  validationError,
  onChange,
}: {
  policy: DlpUsbControlPolicy;
  canConfigure: boolean;
  validationError: string | null;
  onChange: (policy: DlpUsbControlPolicy) => void;
}) {
  const mode = usbModeOf(policy);
  const modes: Exclude<UsbMode, 'defender'>[] = ['off', 'read-only', 'block'];
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-usb">
      <div className="b89Panel__header">
        <div>
          <h2 id="b89-dlp-usb">Memorias y discos USB</h2>
          <p className="b89Dlp__sub">
            Se aplica en equipos Windows con la directiva local de Windows. No necesita Active
            Directory, SIDs ni licencias de Defender.
          </p>
        </div>
        <span className="b89Panel__meta">{USB_MODE_LABEL[mode]}</span>
      </div>
      {validationError && (
        <EuiCallOut color="danger" size="s" title="Revisa el control de USB">
          <p>{validationError}</p>
        </EuiCallOut>
      )}
      <fieldset className="b89Dlp__choice" disabled={!canConfigure}>
        <legend className="b89VisuallyHidden">Qué pueden hacer los equipos con un USB</legend>
        {modes.map((option) => (
          <label
            key={option}
            className={`b89Dlp__choiceCard${mode === option ? ' b89Dlp__choiceCard--selected' : ''}`}
          >
            <input
              type="radio"
              name="b89-dlp-usb-mode"
              value={option}
              checked={mode === option}
              onChange={() => onChange(usbPolicyForMode(option, policy))}
            />
            <span>
              <strong>{USB_MODE_LABEL[option]}</strong>
              <small>{USB_MODE_HINT[option]}</small>
            </span>
          </label>
        ))}
      </fieldset>
      {mode === 'defender' && (
        <EuiCallOut
          color="warning"
          size="s"
          title="Esta política usa el modo heredado por identidad"
        >
          <p>
            Depende de SIDs de Active Directory y de Microsoft Defender for Endpoint. Sin AD no se
            puede mantener: elige uno de los modos de arriba para pasar a la directiva local.
          </p>
        </EuiCallOut>
      )}
      <ul className="b89Dlp__notes">
        <li>Aplica a todas las cuentas del equipo, incluidos los administradores.</li>
        <li>
          Un USB que ya estaba conectado toma la nueva regla al desconectarlo y volver a conectarlo.
        </li>
        <li>
          Cada conexión llega al SIEM con modelo, serie y tamaño (regla 101119); tres dispositivos
          distintos en una hora elevan la alerta 101120. Nunca se envían nombres de archivo.
        </li>
        <li>
          Si una GPO u otra herramienta ya controla el USB, el equipo lo informa como conflicto y no
          la sobrescribe.
        </li>
      </ul>
    </section>
  );
}

/** Aparece solo con cambios sin guardar y dice exactamente qué cambiará. */
export function SaveBar({
  diff,
  saving,
  stepUp,
  conflict,
  logoutHref,
  onSave,
  onDiscard,
  onReload,
  onDismissStepUp,
  extraLines = [],
}: {
  diff: PolicyDiff;
  saving: boolean;
  stepUp: boolean;
  conflict: boolean;
  logoutHref: string;
  onSave: () => void;
  onDiscard: () => void;
  onReload: () => void;
  onDismissStepUp: () => void;
  extraLines?: readonly string[];
}) {
  if (!hasChanges(diff) && extraLines.length === 0 && !conflict) return null;
  return (
    <div className="b89Dlp__saveBar" role="region" aria-label="Cambios sin guardar">
      {conflict ? (
        <EuiCallOut color="warning" size="s" title="Alguien guardó otra versión mientras editabas">
          <EuiButtonEmpty size="xs" flush="left" onClick={onReload}>
            Cargar la versión nueva (descarta tus cambios)
          </EuiButtonEmpty>
        </EuiCallOut>
      ) : (
        <>
          <div>
            <strong>Cambios sin guardar</strong>
            <ul className="b89Dlp__diff">
              {[...describeDiff(diff), ...extraLines].map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </div>
          <div className="b89Dlp__inlineActions">
            <EuiButton fill size="s" onClick={onSave} isLoading={saving}>
              Guardar y enviar a los equipos
            </EuiButton>
            <EuiButtonEmpty size="s" onClick={onDiscard} disabled={saving}>
              Descartar
            </EuiButtonEmpty>
          </div>
        </>
      )}
      {stepUp && (
        <StepUpNotice action="guardar" logoutHref={logoutHref} onDismiss={onDismissStepUp} />
      )}
    </div>
  );
}

/** Después de guardar: qué cambió y cuántos equipos ya aplicaron la revisión. */
export function RolloutNotice({
  revision,
  changes,
  applied,
  total,
  onDismiss,
}: {
  revision: number;
  changes: readonly string[];
  applied: number;
  total: number;
  onDismiss: () => void;
}) {
  const done = total > 0 && applied >= total;
  const title =
    total === 0
      ? `Revisión ${revision} guardada. No hay equipos conectados que la reciban.`
      : done
        ? `Revisión ${revision} aplicada en ${total === 1 ? 'el equipo' : `los ${total} equipos`}`
        : `Revisión ${revision} guardada · ${applied} de ${total} ${total === 1 ? 'equipo la aplicó' : 'equipos la aplicaron'}`;
  return (
    <EuiCallOut
      color={done || total === 0 ? 'success' : 'primary'}
      size="s"
      iconType={done ? 'check' : 'clock'}
      title={title}
      className="b89Dlp__rollout"
    >
      {changes.length > 0 && (
        <ul className="b89Dlp__diff">
          {changes.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
      {!done && total > 0 && (
        <p className="b89Muted">Los equipos en línea la reciben en menos de un minuto.</p>
      )}
      <EuiButtonEmpty size="xs" flush="left" onClick={onDismiss}>
        Cerrar
      </EuiButtonEmpty>
    </EuiCallOut>
  );
}

const WINDOW_LABEL: Record<DlpWindow, string> = { '24h': '24 h', '7d': '7 días', '30d': '30 días' };
const HEALTH_RULE_LABEL: Readonly<Record<string, string>> = {
  '101114': 'no recibe la política',
  '101116': 'no puede revisar muchos archivos',
  '101118': 'no confirma el latido de forma sostenida',
  '101120': 'conectó varios USB distintos en una hora',
  '101121': 'no aplicó la política USB',
  '101122': 'tiene una carpeta vigilada no disponible',
  '101135': 'no puede cifrar los archivos que salen',
};
const SOC_RULES: ReadonlyArray<{
  id: string;
  label: string;
  level: number;
  source: 'finding' | 'health' | 'diagnostic' | 'egress';
}> = [
  { id: '101110', label: 'Dato sensible o personal', level: 5, source: 'finding' },
  { id: '101111', label: 'Credencial reconocible', level: 8, source: 'finding' },
  { id: '101112', label: 'Documento protegido por huella', level: 10, source: 'finding' },
  {
    id: '101113',
    label: 'Error al sincronizar política (diagnóstico)',
    level: 3,
    source: 'diagnostic',
  },
  { id: '101114', label: 'Política sin sincronizar', level: 7, source: 'health' },
  { id: '101115', label: 'Error al revisar archivo (diagnóstico)', level: 3, source: 'diagnostic' },
  { id: '101116', label: 'Errores repetidos de escaneo', level: 6, source: 'health' },
  { id: '101117', label: 'Error de latido (diagnóstico)', level: 3, source: 'diagnostic' },
  { id: '101118', label: 'Latido fallido de forma sostenida', level: 7, source: 'health' },
  { id: '101119', label: 'USB conectado (contexto)', level: 3, source: 'diagnostic' },
  { id: '101120', label: 'Varios USB distintos en una hora', level: 7, source: 'health' },
  { id: '101121', label: 'Política USB no aplicada', level: 6, source: 'health' },
  { id: '101122', label: 'Carpeta vigilada no disponible', level: 5, source: 'health' },
  { id: '101133', label: 'Archivo sensible cifrado al salir', level: 12, source: 'egress' },
  { id: '101134', label: 'Archivo sensible salió sin cifrar', level: 14, source: 'egress' },
  { id: '101135', label: 'El equipo no puede cifrar', level: 8, source: 'health' },
  { id: '101136', label: 'Salió un archivo imposible de revisar', level: 8, source: 'egress' },
];
const EGRESS_LABEL: Readonly<Record<string, string>> = {
  '101133': 'Cifrado',
  '101134': 'Salió sin cifrar',
  '101136': 'No se pudo revisar',
};
const FIM_CHANGE_LABEL: Readonly<Record<string, string>> = {
  '550': 'Modificado',
  '553': 'Eliminado',
  '554': 'Agregado',
};

/** Cola de alertas del SOC filtrada por los títulos de las reglas DLP («B89 DLP: …»). */
export function dlpAlertsHref(basePath: string): string {
  return `${basePath}${ALERTS_PATH}?${new URLSearchParams({ q: 'B89 DLP' }).toString()}`;
}

/** Enlace a Discover con una consulta KQL y el periodo elegido. */
function discoverHref(basePath: string, range: DlpWindow, query: string): string {
  const kql = query.replace(/'/gu, "!'");
  return `${basePath}/app/data-explorer/discover#?_g=(time:(from:now-${range},to:now))&_q=(query:(language:kuery,query:'${encodeURIComponent(kql)}'))`;
}

/** Qué encontró Ferrispector en el SIEM y qué equipos tienen el agente con fallas. */
export function FindingsPanel({
  findings,
  range,
  onRange,
  basePath,
  totalEndpointCount = 0,
  onRetry,
}: {
  findings: DlpFindings | null;
  range: DlpWindow;
  onRange: (range: DlpWindow) => void;
  basePath: string;
  totalEndpointCount?: number;
  onRetry?: () => void;
}) {
  const issueHostCount = findings
    ? new Set(findings.agentIssues.map((issue) => issue.host)).size
    : 0;
  const findingRuleCounts = new Map(
    (findings?.byFindingRule ?? []).map((item) => [item.ruleId, item.count]),
  );
  const healthRuleCounts = new Map(
    (findings?.byAlertRule ?? []).map((item) => [item.ruleId, item.count]),
  );
  const egressRuleCounts = new Map(
    (findings?.egress.byRule ?? []).map((item) => [item.ruleId, item.count]),
  );
  const egressTotal = [...egressRuleCounts.values()].reduce((sum, count) => sum + count, 0);
  const egressPlaintext = egressRuleCounts.get('101134') ?? 0;
  const diagnosticRuleCounts = new Map(
    (findings?.byDiagnosticRule ?? []).map((item) => [item.ruleId, item.count]),
  );
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-findings">
      <div className="b89Panel__header">
        <h2 id="b89-dlp-findings">Hallazgos en el SIEM</h2>
        <span className="b89Dlp__windows" role="group" aria-label="Periodo">
          {(Object.keys(WINDOW_LABEL) as DlpWindow[]).map((value) => (
            <EuiButtonEmpty
              key={value}
              size="xs"
              aria-pressed={value === range}
              isSelected={value === range}
              onClick={() => onRange(value)}
            >
              {WINDOW_LABEL[value]}
            </EuiButtonEmpty>
          ))}
        </span>
      </div>
      {findings === null ? (
        <div role="status" aria-label="Cargando hallazgos">
          <EuiLoadingContent lines={2} />
        </div>
      ) : findings.readable === 'forbidden' ? (
        <p className="b89Dlp__hint">
          Tu rol no tiene permiso para ver los eventos del SIEM, así que no se pueden mostrar los
          hallazgos.
        </p>
      ) : findings.readable === 'error' ? (
        <EuiCallOut
          color="warning"
          size="s"
          iconType="alert"
          title="No se pudieron leer los hallazgos del SIEM"
        >
          <p>
            El estado de los equipos de arriba sigue siendo válido; solo faltan los hallazgos. Se
            reintenta solo cada minuto.
          </p>
          {onRetry && (
            <EuiButtonEmpty size="xs" flush="left" onClick={onRetry}>
              Reintentar ahora
            </EuiButtonEmpty>
          )}
        </EuiCallOut>
      ) : (
        <>
          <div className="b89Dlp__metrics" aria-label="Estadísticas del periodo">
            <div className="b89Dlp__metric b89Dlp__metric--primary">
              <span>Hallazgos DLP</span>
              <strong className="b89Tabular">{findings.total}</strong>
              <small>{WINDOW_LABEL[range]}</small>
            </div>
            <div className="b89Dlp__metric">
              <span>Equipos afectados</span>
              <strong className="b89Tabular">{findings.affectedHosts}</strong>
              <small>con hallazgos DLP</small>
            </div>
            <div className={`b89Dlp__metric${egressPlaintext ? ' b89Dlp__metric--warning' : ''}`}>
              <span>Salidas del equipo</span>
              <strong className="b89Tabular">{egressTotal}</strong>
              <small>
                {egressRuleCounts.get('101133') ?? 0} cifradas · {egressPlaintext} sin cifrar ·{' '}
                {egressRuleCounts.get('101136') ?? 0} sin poder revisar
              </small>
            </div>
            <div
              className={`b89Dlp__metric${findings.agentIssues.length ? ' b89Dlp__metric--warning' : ''}`}
            >
              <span>Alertas de salud</span>
              <strong className="b89Tabular">
                {findings.byAlertRule.reduce((sum, item) => sum + item.count, 0)}
              </strong>
              <small>
                {issueHostCount === 0
                  ? 'ningún equipo por revisar'
                  : `${issueHostCount} ${issueHostCount === 1 ? 'equipo' : 'equipos'} por revisar`}
              </small>
            </div>
            <div className="b89Dlp__metric">
              <span>Cambios FIM</span>
              <strong className="b89Tabular">{findings.fim.total}</strong>
              <small>
                {findings.fim.scopedHosts} {findings.fim.scopedHosts === 1 ? 'equipo' : 'equipos'}{' '}
                en alcance · {WINDOW_LABEL[range]}
              </small>
            </div>
          </div>
          <p className="b89Dlp__findingsHeadline">
            {findings.total === 0
              ? `Sin hallazgos en ${WINDOW_LABEL[range]}.`
              : `${findings.total} ${findings.total === 1 ? 'hallazgo' : 'hallazgos'} en ${WINDOW_LABEL[range]}`}
          </p>
          <section className="b89Dlp__ruleMonitor" aria-labelledby="b89-dlp-rules-live">
            <div className="b89Dlp__sectionHeading">
              <div>
                <h3 id="b89-dlp-rules-live">Reglas establecidas</h3>
                <p>Conteos por periodo · nivel SIEM Wazuh, separado de la prioridad SOC B89.</p>
              </div>
              <a href={dlpAlertsHref(basePath)}>Ver alertas DLP en la cola del SOC</a>
            </div>
            <p className="b89Muted">
              Cada hallazgo abre una alerta: dato sensible como P3, credencial o copia exacta de un
              documento protegido como P2. Un archivo sensible que sale del equipo, cifrado o no, es
              P1. El Analista IA y Bunny las investigan desde la cola.
            </p>
            <ul className="b89Dlp__ruleMonitorGrid">
              {SOC_RULES.map((rule) => {
                const count =
                  rule.source === 'finding'
                    ? (findingRuleCounts.get(rule.id) ?? 0)
                    : rule.source === 'health'
                      ? (healthRuleCounts.get(rule.id) ?? 0)
                      : rule.source === 'egress'
                        ? (egressRuleCounts.get(rule.id) ?? 0)
                        : (diagnosticRuleCounts.get(rule.id) ?? 0);
                return (
                  <li key={rule.id}>
                    <a href={discoverHref(basePath, range, `rule.id:${rule.id}`)}>
                      <span>{rule.label}</span>
                      <small>
                        Regla {rule.id} · nivel {rule.level}
                      </small>
                    </a>
                    <strong className="b89Tabular">{count}</strong>
                  </li>
                );
              })}
            </ul>
          </section>
          {findings.agentIssues.length > 0 && (
            <EuiCallOut size="s" color="warning" title="Fallas del agente observadas en el periodo">
              <ul className="b89Dlp__issues">
                {findings.agentIssues.map((issue) => (
                  <li key={`${issue.host}-${issue.ruleId}`}>
                    <strong data-b89-no-translate="">{issue.host}</strong>:{' '}
                    {HEALTH_RULE_LABEL[issue.ruleId] ?? 'Falla sostenida del agente'}
                    {issue.last ? (
                      <>
                        {' · '}
                        <Timestamp iso={issue.last} focusable={false} />
                      </>
                    ) : null}
                  </li>
                ))}
              </ul>
              <ul className="b89Dlp__ruleCounts" aria-label="Alertas por regla">
                {findings.byAlertRule.map((item) => (
                  <li key={item.ruleId}>
                    <a href={discoverHref(basePath, range, `rule.id:${item.ruleId}`)}>
                      <span>{HEALTH_RULE_LABEL[item.ruleId] ?? 'Alerta de salud'}</span>
                      <code>{item.ruleId}</code>
                    </a>
                    <strong className="b89Tabular">{item.count}</strong>
                  </li>
                ))}
              </ul>
            </EuiCallOut>
          )}
          {findings.total > 0 && (
            <div className="b89Dlp__findingsGrid">
              <div>
                <h3>Por tipo</h3>
                <ul className="b89Dlp__bars">
                  {findings.byDetector.map((item) => (
                    <li key={item.detector}>
                      <span>{detectorLabel(item.detector)}</span>
                      <strong className="b89Tabular">{item.count}</strong>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <h3>Por equipo</h3>
                <ul className="b89Dlp__bars">
                  {findings.byHost.map((item) => (
                    <li key={item.host}>
                      <a
                        href={discoverHref(
                          basePath,
                          range,
                          `rule.groups:b89_dlp and agent.name:"${item.host}"`,
                        )}
                        data-b89-no-translate=""
                      >
                        {item.host}
                      </a>
                      <strong className="b89Tabular">{item.count}</strong>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
          {findings.egress.latest.length > 0 && (
            <section aria-labelledby="b89-dlp-egress">
              <h3 id="b89-dlp-egress">Últimos archivos que salieron</h3>
              <div className="b89TableScroll">
                <table className="b89Dlp__table">
                  <thead>
                    <tr>
                      <th scope="col">Cuándo</th>
                      <th scope="col">Equipo</th>
                      <th scope="col">Resultado</th>
                      <th scope="col">Archivo</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.egress.latest.map((event) => (
                      <tr key={event.id || `${event.at}-${event.host}-${event.ruleId}`}>
                        <td>
                          <Timestamp iso={event.at} focusable={false} />
                        </td>
                        <th scope="row" data-b89-no-translate="">
                          {event.host}
                        </th>
                        <td>
                          {EGRESS_LABEL[event.ruleId] ?? 'Otro resultado'}
                          {event.ruleId !== '101133' && event.code && (
                            <small>
                              Código: <Mono>{event.code}</Mono>
                            </small>
                          )}
                        </td>
                        <td>
                          {event.extension ?? 'sin extensión'}
                          {event.channel &&
                            (event.channel === 'removable'
                              ? ' a un USB'
                              : ' a una carpeta de salida')}
                          {event.detector && <small>{detectorLabel(event.detector)}</small>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <a
                className="b89InlineLink"
                href={discoverHref(basePath, range, 'rule.id:(101133 or 101134 or 101136)')}
              >
                Ver todas las salidas en el SIEM
              </a>
            </section>
          )}
          {findings.latest.length > 0 && (
            <details className="b89Guide__details b89Dlp__more">
              <summary>Últimos hallazgos ({findings.latest.length})</summary>
              <div className="b89TableScroll">
                <table className="b89Dlp__table">
                  <thead>
                    <tr>
                      <th scope="col">Cuándo</th>
                      <th scope="col">Equipo</th>
                      <th scope="col">Qué</th>
                      <th scope="col">Archivo</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.latest.map((finding) => (
                      <tr key={finding.id || `${finding.at}-${finding.sha256 ?? ''}`}>
                        <td>
                          <Timestamp iso={finding.at} focusable={false} />
                        </td>
                        <th scope="row" data-b89-no-translate="">
                          {finding.host}
                        </th>
                        <td>{detectorLabel(finding.detector)}</td>
                        <td>
                          {finding.fileName && (
                            <>
                              <strong
                                data-b89-no-translate=""
                                title={finding.filePath ?? undefined}
                              >
                                {finding.fileName}
                              </strong>
                              <br />
                            </>
                          )}
                          {finding.extension ?? 'sin extensión'}
                          {finding.sha256 && (
                            <small>
                              Huella:{' '}
                              <Mono title={finding.sha256}>{finding.sha256.slice(0, 12)}…</Mono>
                            </small>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <a
                className="b89InlineLink"
                href={discoverHref(basePath, range, 'rule.groups:b89_dlp')}
              >
                Ver todos en el SIEM
              </a>
            </details>
          )}
          <section className="b89Dlp__fim" aria-labelledby="b89-dlp-fim">
            <div className="b89Dlp__sectionHeading">
              <div>
                <h3 id="b89-dlp-fim">Integridad de archivos (FIM)</h3>
                <p>Cambios de archivos informados por Wazuh en equipos DLP enrolados.</p>
              </div>
              <a href={`${basePath}/app/file-integrity-monitoring`}>Abrir monitor FIM</a>
            </div>
            {findings.fim.scopedHosts === 0 ? (
              <p className="b89Dlp__hint">
                No hay equipos DLP disponibles para correlacionar cambios FIM.
              </p>
            ) : findings.fim.total === 0 ? (
              <>
                {totalEndpointCount > findings.fim.scopedHosts && (
                  <p className="b89Dlp__scopeNote">
                    La consulta está limitada a {findings.fim.scopedHosts} de {totalEndpointCount}{' '}
                    equipos para mantenerla rápida.
                  </p>
                )}
                <p className="b89Dlp__hint">
                  Sin cambios FIM en {WINDOW_LABEL[range]}{' '}
                  {findings.fim.scopedHosts === 1
                    ? 'para el equipo en alcance'
                    : `para los ${findings.fim.scopedHosts} equipos en alcance`}
                  .
                </p>
              </>
            ) : (
              <>
                {totalEndpointCount > findings.fim.scopedHosts && (
                  <p className="b89Dlp__scopeNote">
                    La consulta está limitada a {findings.fim.scopedHosts} de {totalEndpointCount}{' '}
                    equipos para mantenerla rápida.
                  </p>
                )}
                <ul className="b89Dlp__fimCounts" aria-label="Cambios FIM por regla">
                  {findings.fim.byRule.map((item) => (
                    <li key={item.ruleId}>
                      <span
                        className={`b89Dlp__fimDot b89Dlp__fimDot--${item.ruleId}`}
                        aria-hidden="true"
                      />
                      <span>{FIM_CHANGE_LABEL[item.ruleId] ?? 'Otro cambio'}</span>
                      <code>{item.ruleId}</code>
                      <strong className="b89Tabular">{item.count}</strong>
                    </li>
                  ))}
                </ul>
                <div className="b89TableScroll">
                  <table className="b89Dlp__table b89Dlp__fimTable">
                    <thead>
                      <tr>
                        <th scope="col">Cuándo</th>
                        <th scope="col">Equipo</th>
                        <th scope="col">Cambio</th>
                        <th scope="col">Archivo</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.fim.latest.map((event) => (
                        <tr key={event.id || `${event.at}-${event.host}-${event.ruleId}`}>
                          <td>
                            <Timestamp iso={event.at} focusable={false} />
                          </td>
                          <th scope="row" data-b89-no-translate="">
                            {event.host}
                          </th>
                          <td>
                            {FIM_CHANGE_LABEL[event.ruleId] ?? 'Otro cambio'}{' '}
                            <code>{event.ruleId}</code>
                          </td>
                          <td>
                            {event.path ? (
                              <Mono title={event.path}>{event.path}</Mono>
                            ) : (
                              'Ruta no disponible'
                            )}
                            {event.sha256 && (
                              <small>
                                SHA-256:{' '}
                                <Mono title={event.sha256}>{event.sha256.slice(0, 12)}…</Mono>
                              </small>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <a
                  className="b89InlineLink"
                  href={discoverHref(basePath, range, 'rule.id:(550 or 553 or 554)')}
                >
                  Investigar todos los cambios FIM en el SIEM
                </a>
              </>
            )}
          </section>
        </>
      )}
    </section>
  );
}

function FindingsLoader({
  basePath,
  enrolledEndpoints,
  totalEndpointCount,
}: {
  basePath: string;
  enrolledEndpoints: readonly DlpEndpoint[];
  totalEndpointCount: number;
}) {
  const [range, setRange] = useState<DlpWindow>('7d');
  const [findings, setFindings] = useState<DlpFindings | null>(null);
  const [attempt, setAttempt] = useState(0);
  const endpointScopeKey = enrolledEndpoints
    .map((endpoint) => `${endpoint.agentId ?? ''}:${endpoint.hostname}`)
    .join(',');
  const endpointScope = useRef(enrolledEndpoints);
  endpointScope.current = enrolledEndpoints;
  useEffect(() => {
    let active = true;
    setFindings(null);
    const load = () =>
      void getDlpFindings(basePath, range, undefined, endpointScope.current).then((result) => {
        if (active) setFindings(result);
      });
    load();
    const timer = globalThis.setInterval(load, 60_000);
    return () => {
      active = false;
      globalThis.clearInterval(timer);
    };
  }, [basePath, range, endpointScopeKey, attempt]);
  return (
    <FindingsPanel
      findings={findings}
      range={range}
      onRange={setRange}
      basePath={basePath}
      totalEndpointCount={totalEndpointCount}
      onRetry={() => setAttempt((value) => value + 1)}
    />
  );
}

// ======================================================================== pantalla

/**
 * La pantalla se monta de nuevo al entrar o salir de un grupo (`key`): el editor de política es el
 * mismo para la base y para cada grupo, y así nunca arrastra estado de un alcance a otro.
 */
export function DlpView() {
  const [scope, setScope] = useState<{ group: DlpGroup | null; section: DlpSection }>({
    group: null,
    section: 'Alertas',
  });
  return (
    <DlpWorkspace
      key={scope.group?.id ?? 'base'}
      group={scope.group}
      initial={scope.section}
      onScope={(group, section) => setScope({ group, section })}
    />
  );
}

function DlpWorkspace({
  group,
  initial,
  onScope,
}: {
  readonly group: DlpGroup | null;
  readonly initial: DlpSection;
  readonly onScope: (group: DlpGroup | null, section: DlpSection) => void;
}) {
  const { api, can, basePath } = useConsole();
  const canRead = can('dlp.read');
  const canConfigure = can('dlp.configure');
  const logoutHref = `${basePath}${LOGOUT_PATH}`;

  // «Alertas» primero: es lo que alguien tiene que mirar. «Monitoreo» son los conteos del SIEM.
  const [section, setSection] = useState<DlpSection>(initial);
  const [groups, setGroups] = useState<readonly DlpGroup[] | null>(null);
  /** Qué incluye la base según la lista de grupos (APIs anteriores no la envían). */
  const [groupsBase, setGroupsBase] = useState<DlpPolicyMap | null>(null);
  const [groupsError, setGroupsError] = useState<unknown>(null);
  /** Grupo en el que quedará el próximo equipo que se conecte (`''` = «Sin asignar»). */
  const [enrollGroup, setEnrollGroup] = useState('');
  /** Política del grupo abierto (con alcance, borrador e historial); `null` en la base. */
  const [groupPolicy, setGroupPolicy] = useState<DlpGroupPolicy | null>(null);
  const [groupPublish, setGroupPublish] = useState<{
    readonly scope: string;
    readonly impact: DlpGroupPreview['impact'];
    readonly changes: readonly string[];
  } | null>(null);
  const [policy, setPolicy] = useState<DlpPolicy | null>(null);
  const [policyError, setPolicyError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [endpoints, setEndpoints] = useState<readonly DlpEndpoint[] | null>(null);
  const [endpointsError, setEndpointsError] = useState<unknown>(null);

  const [rules, setRules] = useState<string[]>([]);
  const [fingerprintsText, setFingerprintsText] = useState('');
  const [registering, setRegistering] = useState(false);
  const fingerprintRequest = useRef(0);
  const [textFingerprints, setTextFingerprints] = useState<string[]>([]);
  const [textFingerprintNames, setTextFingerprintNames] = useState<Record<string, string>>({});
  const [textFingerprintErrorMessage, setTextFingerprintErrorMessage] = useState<string | null>(
    null,
  );
  const [registeringText, setRegisteringText] = useState(false);
  const textFingerprintRequest = useRef(0);
  const [quarantineExactFingerprints, setQuarantineExactFingerprints] = useState(false);
  const [usbControl, setUsbControl] = useState<DlpUsbControlPolicy>({
    enabled: false,
    engine: 'windows-local',
    access: 'read-only',
    supportedPlanConfirmed: false,
    allowedGroups: [],
  });
  const [usbControlError, setUsbControlError] = useState<string | null>(null);
  const [egressControl, setEgressControl] = useState<DlpEgressControl>(DISABLED_EGRESS_CONTROL);
  const [egressProtection, setEgressProtection] =
    useState<DlpEgressProtection>(NO_EGRESS_PROTECTION);
  const [egressError, setEgressError] = useState<string | null>(null);
  const [detectionDepth, setDetectionDepth] = useState<DlpDetectionDepth>(DISABLED_DETECTION_DEPTH);
  const [fingerprintNames, setFingerprintNames] = useState<Record<string, string>>({});
  const [fingerprintError, setFingerprintError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveStepUp, setSaveStepUp] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [rollout, setRollout] = useState<{
    revision: number;
    changes: string[];
    at: number;
  } | null>(null);

  const [wizard, dispatch] = useReducer(wizardReducer, { step: 'closed' } as WizardState);
  const [install, setInstall] = useState<InstallInput>(() => ({
    ...readInstallPrefs(),
    controlPlaneUrl: typeof window === 'undefined' ? '' : window.location.origin,
  }));
  const [now, setNow] = useState(() => Date.now());

  const [revokeTarget, setRevokeTarget] = useState<DlpEndpoint | null>(null);
  const [uninstallCode, setUninstallCode] = useState<
    (DlpUninstallCode & { readonly hostname: string }) | null
  >(null);
  const [bypassTarget, setBypassTarget] = useState<DlpEndpoint | null>(null);
  const [reductionConfirm, setReductionConfirm] = useState<readonly string[] | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const applyPolicy = (data: DlpPolicy) => {
    fingerprintRequest.current += 1;
    textFingerprintRequest.current += 1;
    setRegistering(false);
    setRegisteringText(false);
    setPolicy(data);
    setRules([...data.enabledRuleIds]);
    setFingerprintsText(data.fingerprintsSha256.join('\n'));
    setTextFingerprints([...(data.fingerprintsTextV1 ?? [])]);
    setTextFingerprintNames({ ...(data.fingerprintTextNames ?? {}) });
    setQuarantineExactFingerprints(data.quarantineExactFingerprints);
    setUsbControl(data.usbControl);
    setEgressControl(data.egressControl ?? DISABLED_EGRESS_CONTROL);
    setEgressProtection(data.egressProtection ?? NO_EGRESS_PROTECTION);
    setEgressError(null);
    setDetectionDepth(detectionDepthOf(data.detectionDepth));
    setFingerprintNames({ ...(data.fingerprintNames ?? {}) });
    setFingerprintError(null);
    setTextFingerprintErrorMessage(null);
    setConflict(false);
  };

  /** Lleva un documento (borrador o publicación anterior) al editor, sin publicarlo. */
  const loadIntoEditor = (document: DlpPolicyDocument) => {
    setRules([...document.enabledRuleIds]);
    setFingerprintsText(document.fingerprintsSha256.join('\n'));
    setTextFingerprints([...(document.fingerprintsTextV1 ?? [])]);
    setTextFingerprintNames({ ...(document.fingerprintTextNames ?? {}) });
    setQuarantineExactFingerprints(document.quarantineExactFingerprints);
    setUsbControl(document.usbControl);
    setEgressControl(document.egressControl ?? DISABLED_EGRESS_CONTROL);
    setEgressProtection(document.egressProtection ?? NO_EGRESS_PROTECTION);
    setEgressError(null);
    setDetectionDepth(detectionDepthOf(document.detectionDepth));
    setFingerprintNames({ ...(document.fingerprintNames ?? {}) });
  };

  const groupId = group?.id ?? null;
  const loadPolicy = useCallback(async () => {
    setPolicyError(null);
    try {
      if (groupId) {
        const data = await getDlpGroupPolicy(api, groupId);
        setGroupPolicy(data);
        applyPolicy(data);
      } else {
        applyPolicy(await getDlpPolicy(api));
      }
    } catch (error) {
      setPolicyError(error);
    } finally {
      setLoading(false);
    }
  }, [api, groupId]);

  const loadEndpoints = useCallback(async () => {
    try {
      const result = await getDlpEndpoints(api);
      setEndpoints(result.items);
      setEndpointsError(null);
    } catch (error) {
      // Se conservan los datos anteriores: la pantalla pasa a «degradada», no a vacía.
      setEndpointsError(error);
    }
  }, [api]);

  const loadGroups = useCallback(async () => {
    try {
      const list = await listDlpGroups(api);
      setGroups(list.items);
      setGroupsBase(list.base ?? null);
      setGroupsError(null);
    } catch (error) {
      setGroupsError(error);
    }
  }, [api]);
  useEffect(() => {
    // Dentro de un grupo también: «Agregar equipos» muestra el grupo actual de cada uno.
    if (canRead && (group || section === 'Grupos' || section === 'Instalación')) void loadGroups();
  }, [section, canRead, group, loadGroups]);

  /** Tras crear, renombrar, archivar o mover: lista y equipos frescos (también si falló por 409). */
  const groupAction = async (action: () => Promise<void>) => {
    try {
      await action();
    } finally {
      await Promise.all([loadGroups(), loadEndpoints()]);
    }
  };

  useEffect(() => {
    if (!canRead) return;
    void loadPolicy();
    void loadEndpoints();
  }, [canRead, loadPolicy, loadEndpoints]);

  // Equipos que recibe la política que se edita: los del grupo, o los que heredan la base.
  const scopedEndpoints = useMemo(
    () =>
      endpoints === null
        ? null
        : group
          ? groupMembers(endpoints, group.id)
          : endpoints.filter((endpoint) => endpoint.inheritsBase !== false),
    [endpoints, group],
  );
  // Mientras una revisión recién guardada se distribuye, se consulta más seguido (5 min máx.).
  const progress =
    policy && scopedEndpoints ? rolloutProgress(scopedEndpoints, policy.revision) : null;
  const fastPoll = Boolean(
    rollout && progress && progress.applied < progress.total && now - rollout.at < 5 * 60_000,
  );
  useEffect(() => {
    if (!canRead) return undefined;
    const timer = window.setInterval(
      () => void loadEndpoints(),
      fastPoll ? ROLLOUT_POLL_MS : ENDPOINT_POLL_MS,
    );
    return () => window.clearInterval(timer);
  }, [canRead, fastPoll, loadEndpoints]);

  // Reloj para la cuenta regresiva de la clave y la ventana de sondeo rápido.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 15_000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => dispatch({ type: 'tick', now }), [now]);

  // Paso 3: detectar solo cuándo el equipo usa la clave.
  const waitingId = wizard.step === 'waiting' ? wizard.token.id : null;
  const mounted = useRef(true);
  useEffect(
    () => () => {
      mounted.current = false;
    },
    [],
  );
  useEffect(() => {
    if (!waitingId) return undefined;
    let cancelled = false;
    const poll = async () => {
      const status = await checkEnrollment(api, waitingId);
      if (cancelled) return;
      dispatch({ type: 'status', status });
      if (status.state === 'connected') void loadEndpoints();
    };
    const timer = window.setInterval(() => void poll(), ENROLLMENT_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [api, waitingId, loadEndpoints]);

  const parsed = useMemo(() => parseFingerprints(fingerprintsText), [fingerprintsText]);
  const diff = useMemo(
    () =>
      policy
        ? policyDiff(
            policy,
            rules,
            parsed.values,
            quarantineExactFingerprints,
            usbControl,
            egressControl,
            fingerprintNames,
            egressProtection,
            textFingerprints,
            textFingerprintNames,
          )
        : {
            enabled: [],
            disabled: [],
            fingerprintsAdded: 0,
            fingerprintsRemoved: 0,
            textFingerprintsAdded: 0,
            textFingerprintsRemoved: 0,
            quarantineChanged: false,
            usbControlChanged: false,
            egressControlChanged: false,
            fingerprintNamesChanged: false,
            egressProtectionChanged: false,
            textFingerprintNamesChanged: false,
          },
    [
      policy,
      rules,
      parsed.values,
      quarantineExactFingerprints,
      usbControl,
      egressControl,
      fingerprintNames,
      egressProtection,
      textFingerprints,
      textFingerprintNames,
    ],
  );
  const publishedDepth = detectionDepthOf(policy?.detectionDepth);
  const depthLines = policy ? describeDetectionDepthChange(publishedDepth, detectionDepth) : [];
  const depthDirty = Boolean(policy) && !sameDetectionDepth(publishedDepth, detectionDepth);
  const summary = endpoints ? summarizeFleet(endpoints) : null;
  // Keep revoked enrollments in the FIM lookback so analysts retain recent file-change context.
  const fimEndpoints = endpoints ?? [];
  const fimEndpointCount = fimEndpoints.length;

  const createToken = async () => {
    dispatch({ type: 'creating' });
    try {
      const token = await createDlpEnrollmentToken(api, enrollGroup || null);
      if (mounted.current) dispatch({ type: 'created', token });
    } catch (error) {
      if (mounted.current) dispatch({ type: 'createFailed', error });
    }
  };

  const cancelToken = async () => {
    if (wizard.step !== 'waiting') return;
    const id = wizard.token.id;
    setActionError(null);
    dispatch({ type: 'close' });
    try {
      await cancelDlpEnrollmentToken(api, id);
    } catch (error) {
      // Si ya se usó o venció, no hay nada que anular; cualquier otro error se muestra.
      if (!(error instanceof B89ApiError && error.code === 'RESOURCE_UNAVAILABLE'))
        setActionError(error);
      void loadEndpoints();
    }
  };

  const updateInstall = (next: InstallInput) => {
    setInstall(next);
    writeInstallPrefs(next);
  };

  /** Valida lo editado; devuelve `false` y deja el mensaje junto al campo si algo no cuadra. */
  const validatePolicy = (): boolean => {
    if (registering || registeringText || !policy) return false;
    if (parsed.invalid.length > 0) {
      setFingerprintError('Corrige las huellas marcadas antes de guardar.');
      return false;
    }
    if (quarantineExactFingerprints && parsed.values.length === 0) {
      setFingerprintError('Agrega al menos una huella exacta o desactiva la cuarentena.');
      return false;
    }
    if (
      rules.length === 0 &&
      parsed.values.length === 0 &&
      textFingerprints.length === 0 &&
      !usbControl.enabled
    ) {
      setFingerprintError('Activa al menos una regla o agrega un documento.');
      return false;
    }
    const normalizedGroups = normalizeUsbGroups(usbControl.allowedGroups);
    // Los grupos por SID solo cuentan en el modo heredado de Defender; el modo local no los usa.
    if (usbModeOf(usbControl) === 'defender') {
      if (
        normalizedGroups.length === 0 ||
        normalizedGroups.some(
          (group) =>
            !group.name ||
            group.name.length > 64 ||
            group.identities.length === 0 ||
            group.identities.some((sid) => !/^S-1-(?:\d+-){1,14}\d+$/iu.test(sid)),
        ) ||
        !usbControl.supportedPlanConfirmed
      ) {
        setUsbControlError(
          'El modo heredado de Defender necesita grupos con SIDs válidos y licencia confirmada. Sin Active Directory, elige «Solo lectura» o «Bloquear».',
        );
        return false;
      }
    }
    setUsbControlError(null);
    const encryptionProblem = egressProtectionError(egressProtection);
    setEgressError(encryptionProblem);
    if (encryptionProblem) return false;
    return true;
  };

  /** Documento que está en el editor, tal como se envía a la API. */
  const editedDocument = (): DlpPolicyDocument | null =>
    policy && {
      policyVersion: nextVersion(policy.policyVersion),
      enabledRuleIds: rules,
      fingerprintsSha256: parsed.values,
      fingerprintsTextV1: [...textFingerprints].sort(),
      fingerprintTextNames: namesFor(textFingerprints, textFingerprintNames),
      quarantineExactFingerprints,
      usbControl: { ...usbControl, allowedGroups: normalizeUsbGroups(usbControl.allowedGroups) },
      egressControl,
      fingerprintNames: namesFor(parsed.values, fingerprintNames),
      egressProtection: normalizeEgressProtection(egressProtection),
      detectionDepth,
    };

  /** Alcance confirmado en la vista previa del grupo: publicar exige el mismo. */
  const publishScope = useRef<string | null>(null);

  /** Guarda y distribuye. Lanza el error para que quien llama decida dónde mostrarlo. */
  const persistPolicy = async () => {
    const document = editedDocument();
    if (!policy || !document) return;
    const changes = [...describeDiff(diff), ...depthLines];
    setActionError(null);
    setSaving(true);
    setFingerprintError(null);
    setSaveStepUp(false);
    try {
      let updated: DlpPolicy;
      if (groupPolicy) {
        const published = await publishDlpGroupPolicy(
          api,
          groupPolicy,
          publishScope.current ?? groupPolicy.scope,
          document,
        );
        setGroupPolicy(published);
        updated = published;
      } else {
        updated = await saveDlpPolicy(api, { expectedRevision: policy.revision, ...document });
      }
      applyPolicy(updated);
      setRollout({ revision: updated.revision, changes, at: Date.now() });
      void loadEndpoints();
    } finally {
      setSaving(false);
    }
  };

  /** Quitar protección (reglas, documentos, cuarentena, USB) pide confirmación escrita. */
  const confirmOrPersist = async () => {
    if (!policy) return;
    const reductions = protectionReductions(
      policy,
      rules,
      parsed.values,
      quarantineExactFingerprints,
      usbControl,
      normalizeEgressProtection(egressProtection),
      textFingerprints,
    );
    if (reductions.length > 0) {
      setReductionConfirm(reductions);
      return;
    }
    try {
      await persistPolicy();
    } catch (error) {
      if (error instanceof B89ApiError && error.code === 'STATE_CONFLICT') setConflict(true);
      else if (isStepUp(error)) setSaveStepUp(true);
      else setActionError(error);
    }
  };

  /** En un grupo: vista previa con el alcance real antes de publicar (docs/32). */
  const previewGroupPublish = async () => {
    const document = editedDocument();
    if (!groupPolicy || !document) return;
    setActionError(null);
    try {
      const preview = await previewDlpGroupPolicy(api, groupPolicy.group.id, {
        ...document,
        expectedRevision: groupPolicy.revision,
      });
      if (preview.stale) {
        setConflict(true);
        return;
      }
      setGroupPublish({
        scope: preview.scope,
        impact: preview.impact,
        changes: describeDiff(diff),
      });
    } catch (error) {
      if (isStepUp(error)) setSaveStepUp(true);
      else setActionError(error);
    }
  };

  const confirmGroupPublish = async () => {
    if (!groupPublish || saving) return;
    publishScope.current = groupPublish.scope;
    setGroupPublish(null);
    await confirmOrPersist();
  };

  const save = async () => {
    if (!policy || !validatePolicy()) return;
    if (groupPolicy) {
      await previewGroupPublish();
      return;
    }
    await confirmOrPersist();
  };

  const confirmReduction = async () => {
    try {
      await persistPolicy();
      setReductionConfirm(null);
    } catch (error) {
      if (error instanceof B89ApiError && error.code === 'STATE_CONFLICT') {
        // Otra persona guardó antes: la barra de guardado ofrece cargar la versión nueva.
        setReductionConfirm(null);
        setConflict(true);
        return;
      }
      throw error;
    }
  };

  const confirmRevoke = async (target: DlpEndpoint) => {
    const code = await revokeDlpEndpoint(api, target.id, target.hostname);
    setRevokeTarget(null);
    if (code) setUninstallCode({ hostname: endpointDisplayName(target), ...code });
    void loadEndpoints();
  };

  const reissueUninstallCode = async (target: DlpEndpoint) => {
    setActionError(null);
    try {
      const code = await reissueDlpUninstallCode(api, target.id);
      setUninstallCode({ hostname: endpointDisplayName(target), ...code });
    } catch (error) {
      setActionError(error);
    }
  };

  const confirmBypass = async (target: DlpEndpoint, grant: DlpBypassGrant) => {
    await grantDlpBypass(api, target.id, target.hostname, grant);
    setBypassTarget(null);
    void loadEndpoints();
  };

  // Terminar devuelve los controles: sin confirmación escrita ni inicio de sesión reciente.
  const endBypass = async (target: DlpEndpoint) => {
    const bypass = activeBypass(target.bypass, Date.now());
    if (!bypass) return;
    setActionError(null);
    try {
      await endDlpBypass(api, target.id, bypass.bypass.id);
    } catch (error) {
      setActionError(error);
    }
    void loadEndpoints();
  };

  /** Controles que la política publicada ya tiene apagados (el permiso no cambia nada en ellos). */
  const inactiveBypassControls: DlpBypassControl[] = policy
    ? [
        ...(policy.usbControl.enabled ? [] : (['usb'] as const)),
        ...(policy.quarantineExactFingerprints ? [] : (['quarantine'] as const)),
      ]
    : [];

  /** El error de reautenticación se explica dentro del modal, con su botón para volver a entrar. */
  const renderConfirmError = (action: string) => (error: unknown) => {
    if (isStepUp(error)) return <StepUpNotice action={action} logoutHref={logoutHref} />;
    if (
      error instanceof B89ApiError &&
      error.code === 'VALIDATION_FAILED' &&
      (revokeTarget || bypassTarget)
    ) {
      // La API compara el nombre escrito con el registrado: si no coincide, la fila quedó vieja.
      return (
        <EuiCallOut
          color="danger"
          size="s"
          iconType="cross"
          title="El equipo no coincide con el registrado"
        >
          <p>
            El nombre registrado de este equipo cambió o ya no existe. Cierra este aviso, espera a
            que la lista se actualice y vuelve a intentarlo.
          </p>
        </EuiCallOut>
      );
    }
    return null;
  };

  const registerTextDocument = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.currentTarget.files ?? []);
    event.currentTarget.value = '';
    if (files.length === 0 || !canConfigure || registeringText || registering || saving || conflict)
      return;
    const request = ++textFingerprintRequest.current;
    const isCurrent = () => mounted.current && textFingerprintRequest.current === request;
    setRegisteringText(true);
    setTextFingerprintErrorMessage(null);
    try {
      for (const file of files) {
        const local = textFingerprintFileError(file);
        if (local) throw new Error(local);
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (!isCurrent()) return;
        const result = await registerDlpTextFingerprint(api, bytes);
        if (!isCurrent()) return;
        if (result.status !== 'fingerprinted') throw new Error(textFingerprintError(result.code));
        const fingerprint = result.fingerprint;
        const name = file.name
          .replace(/[\u0000-\u001f\u007f]/gu, '')
          .trim()
          .slice(0, 255);
        setTextFingerprints((previous) =>
          previous.includes(fingerprint) ? previous : [...previous, fingerprint].sort(),
        );
        if (name) setTextFingerprintNames((previous) => ({ ...previous, [fingerprint]: name }));
      }
    } catch (error) {
      if (isCurrent()) {
        setTextFingerprintErrorMessage(
          error instanceof B89ApiError
            ? error.message
            : error instanceof Error
              ? error.message
              : 'No se pudo calcular la huella por contenido.',
        );
      }
    } finally {
      if (isCurrent()) setRegisteringText(false);
    }
  };

  const registerDocument = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.currentTarget.files ?? []);
    event.currentTarget.value = '';
    if (files.length === 0 || !canConfigure || registering || saving || conflict) return;
    const request = ++fingerprintRequest.current;
    const isCurrent = () => mounted.current && fingerprintRequest.current === request;
    setRegistering(true);
    setFingerprintError(null);
    try {
      for (const file of files) {
        const hash = await fingerprintDocument(file);
        if (!isCurrent()) return;
        setFingerprintsText((previous) => {
          if (parseFingerprints(previous).values.includes(hash)) return previous;
          return [previous.trim(), hash].filter(Boolean).join('\n');
        });
        setFingerprintNames((previous) => ({ ...previous, [hash]: file.name.slice(0, 255) }));
      }
    } catch (error) {
      if (isCurrent()) {
        setFingerprintError(
          error instanceof Error ? error.message : 'No se pudo calcular la huella.',
        );
      }
    } finally {
      if (isCurrent()) setRegistering(false);
    }
  };

  const importFile = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setFingerprintsText((previous) => [previous.trim(), text.trim()].filter(Boolean).join('\n'));
      setFingerprintError(null);
    };
    reader.onerror = () =>
      setFingerprintError('No se pudo leer el archivo. Usa un .txt con una huella por línea.');
    reader.readAsText(file);
  };

  if (!canRead) {
    return (
      <B89Page title="DLP de endpoints">
        <div lang="es-PE" translate="no">
          <EuiCallOut color="warning" title="Tu rol no tiene acceso a DLP">
            <p>Pide al administrador el acceso de lectura de DLP.</p>
          </EuiCallOut>
        </div>
      </B89Page>
    );
  }

  const openWizard = () => {
    setSection('Instalación');
    if (wizard.step === 'closed') dispatch({ type: 'open' });
  };

  return (
    <B89Page
      title="DLP de endpoints"
      icon={<FerrispectorMark size={30} basePath={basePath} />}
      actions={
        canConfigure ? (
          (wizard.step === 'closed' || section !== 'Instalación') && (
            <EuiButton fill iconType="plusInCircle" onClick={openWizard}>
              {wizard.step === 'closed' ? 'Conectar un equipo' : 'Volver al asistente'}
            </EuiButton>
          )
        ) : (
          <EuiBadge color="hollow">Solo lectura</EuiBadge>
        )
      }
    >
      <div className="b89Dlp" lang="es-PE" translate="no">
        {policyError && (
          <ErrorCallout
            error={policyError}
            onRetry={() => {
              void loadPolicy();
              void loadEndpoints();
            }}
          />
        )}
        {Boolean(actionError) && <ErrorCallout error={actionError} />}

        <nav className="b89Dlp__navigation" aria-label="Secciones de RabbitDLP">
          {/* Dentro de un grupo solo se edita su política; el resto es de toda la flota. */}
          {DLP_SECTIONS.filter((name) =>
            group ? name === 'Política' : name !== 'Instalación' || canConfigure,
          ).map((name) => (
            <button
              type="button"
              key={name}
              aria-current={section === name ? 'page' : undefined}
              onClick={() => setSection(name)}
            >
              {name}
              {name === 'Política' && (hasChanges(diff) || depthDirty) && (
                <small>Sin guardar</small>
              )}
            </button>
          ))}
        </nav>
        <header className="b89Dlp__pageHeading">
          <h2>
            {section === 'Instalación'
              ? 'Instalar y conectar'
              : section === 'Política'
                ? group
                  ? `Grupo ${group.name}`
                  : 'Política base'
                : section}
          </h2>
          <p>
            {
              {
                Alertas:
                  'Lo que RabbitDLP encontró y hay que revisar. Abre cada alerta, investígala o pide a Bunny un resumen o un informe.',
                Investigar:
                  'Busca hallazgos por equipo, tipo de dato o archivo: ruta, línea y extracto enmascarado de cada coincidencia, con su historia y los equipos donde aparece el mismo archivo.',
                Monitoreo:
                  'Conteos del SIEM por regla y por equipo, fallas del agente y cambios de archivos (FIM) en el periodo elegido.',
                Grupos:
                  'Organiza los equipos en grupos y publica una política distinta en cada uno.',
                Equipos:
                  'Comprueba el último contacto y la revisión de política aplicada por cada equipo.',
                Política: group
                  ? 'Sus equipos y los controles que reciben. Agrega o quita equipos, activa o desactiva cada control y publica: solo cambia este grupo.'
                  : 'Llega a los equipos sin grupo y a los grupos que la heredan. Revisa reglas, huellas y control USB antes de distribuir.',
                Instalación:
                  'Descarga un instalador ya autorizado para tus equipos: se conectan solos con la política base.',
              }[section]
            }
          </p>
        </header>
        {groupPolicy && endpoints && (
          <GroupScopeHeader
            policy={groupPolicy}
            members={groupMembers(endpoints, groupPolicy.group.id)}
            canConfigure={canConfigure}
            dirty={hasChanges(diff) || depthDirty}
            onBack={() => onScope(null, 'Grupos')}
            onSaveDraft={async () => {
              const document = editedDocument();
              if (!document || !validatePolicy()) return;
              const saved = await saveDlpGroupDraft(api, groupPolicy.group.id, {
                ...document,
                draftRevision: groupPolicy.draftRevision,
              });
              setGroupPolicy({
                ...groupPolicy,
                draft: document,
                draftRevision: saved.draftRevision,
              });
            }}
            onRestoreDraft={() => {
              if (groupPolicy.draft) loadIntoEditor(groupPolicy.draft);
            }}
            onInherit={async () => {
              const preview = await previewDlpGroupPolicy(api, groupPolicy.group.id, {
                ...(editedDocument() ?? groupPolicy),
                expectedRevision: groupPolicy.revision,
              });
              const updated = await publishDlpGroupPolicy(api, groupPolicy, preview.scope, {
                inherit: true,
              });
              setGroupPolicy(updated);
              applyPolicy(updated);
              setRollout({
                revision: updated.revision,
                changes: ['Vuelve a la política base'],
                at: Date.now(),
              });
              void loadEndpoints();
            }}
            onLoadPublication={async (generation) => {
              const publication = await getDlpGroupPublication(
                api,
                groupPolicy.group.id,
                generation,
              );
              if (!publication.inherited) loadIntoEditor(publication);
            }}
          />
        )}
        {groupPolicy && endpoints && (
          <GroupMembersPanel
            group={groupPolicy.group}
            groups={groups ?? []}
            endpoints={endpoints}
            canConfigure={canConfigure}
            onMove={(destination, selected) =>
              groupAction(() => moveDlpEndpoints(api, destination, selected))
            }
          />
        )}
        {section === 'Grupos' && !group && (
          <GroupsSection
            groups={groups}
            groupsError={groupsError}
            endpoints={endpoints}
            canConfigure={canConfigure}
            base={policy ? policyMapOf(policy) : groupsBase}
            onOpen={(target) => onScope(target, 'Política')}
            onCreate={(name, document, members) =>
              groupAction(async () => {
                const created = await createDlpGroup(api, name, document);
                if (members.length > 0) await moveDlpEndpoints(api, created.id, members);
              })
            }
            onLoadTemplate={async (sourceId) => {
              // Fuera de un grupo, `policy` es la base ya cargada.
              const source = sourceId ? await getDlpGroupPolicy(api, sourceId) : policy;
              if (!source)
                throw new Error('La política base aún no se cargó. Vuelve a intentarlo.');
              return {
                policyVersion: source.policyVersion,
                enabledRuleIds: source.enabledRuleIds,
                fingerprintsSha256: source.fingerprintsSha256,
                quarantineExactFingerprints: source.quarantineExactFingerprints,
                usbControl: source.usbControl,
                egressControl: source.egressControl ?? DISABLED_EGRESS_CONTROL,
                detectionDepth: detectionDepthOf(source.detectionDepth),
                fingerprintNames: source.fingerprintNames ?? {},
              };
            }}
            onRename={(target, name) =>
              groupAction(() => editDlpGroup(api, target, { name, archive: false }))
            }
            onArchive={(target) =>
              groupAction(() => editDlpGroup(api, target, { name: target.name, archive: true }))
            }
            onMove={(destination, selected) =>
              groupAction(() => moveDlpEndpoints(api, destination, selected))
            }
          />
        )}
        <div
          hidden={
            section === 'Política' ||
            section === 'Instalación' ||
            section === 'Grupos' ||
            section === 'Investigar'
          }
        >
          {endpoints === null && !endpointsError ? (
            <EuiLoadingContent lines={2} />
          ) : (
            <FleetStatus
              summary={summary}
              policy={policy}
              endpointsError={endpointsError}
              stale={Boolean(endpointsError) && endpoints !== null}
              onRetry={() => void loadEndpoints()}
            />
          )}
        </div>
        <div hidden={section !== 'Instalación'}>
          {canConfigure && <InstallerDownloads api={api} basePath={basePath} />}
        </div>

        {section === 'Investigar' && <DlpInvestigateView basePath={basePath} />}

        {section === 'Alertas' && (
          <DlpAlertsSection
            fleet={summary ? { endpoints: summary.total, attention: summary.attention } : null}
          />
        )}

        <div hidden={section !== 'Monitoreo'}>
          <FindingsLoader
            basePath={basePath}
            enrolledEndpoints={fimEndpoints}
            totalEndpointCount={fimEndpointCount}
          />
          <EuiButtonEmpty
            iconType="arrowRight"
            iconSide="right"
            onClick={() => setSection('Equipos')}
          >
            Ver el estado de cada equipo
          </EuiButtonEmpty>
        </div>

        {rollout && policy && progress && rollout.revision === policy.revision && (
          <RolloutNotice
            revision={rollout.revision}
            changes={rollout.changes}
            applied={progress.applied}
            total={progress.total}
            onDismiss={() => setRollout(null)}
          />
        )}

        {canConfigure && section === 'Instalación' && (
          <>
            {groups && groups.length > 0 && (
              <EuiFormRow
                label="Grupo del equipo al conectarse"
                helpText="Lo fija la clave de un solo uso: el equipo no puede elegir su grupo."
              >
                <EuiSelect
                  value={enrollGroup}
                  disabled={wizard.step !== 'closed'}
                  onChange={(event) => setEnrollGroup(event.target.value)}
                  options={[
                    { value: '', text: `${UNASSIGNED_GROUP_LABEL} (política base)` },
                    ...groups.map((item) => ({ value: item.id, text: item.name })),
                  ]}
                />
              </EuiFormRow>
            )}
            <ConnectWizard
              state={wizard}
              install={install}
              now={now}
              logoutHref={logoutHref}
              onInstallChange={updateInstall}
              onCreate={() => void createToken()}
              onCancel={() => void cancelToken()}
              onClose={() => dispatch({ type: 'close' })}
            />
          </>
        )}

        {section === 'Equipos' && endpoints !== null && (
          <EndpointList
            endpoints={endpoints}
            policyRevision={policy?.revision ?? null}
            usbMode={policy ? usbModeOf(policy.usbControl) : 'off'}
            encrypts={policy?.egressProtection?.mode === 'egress'}
            canConfigure={canConfigure}
            now={now}
            onRevoke={setRevokeTarget}
            onBypass={setBypassTarget}
            onEndBypass={(target) => void endBypass(target)}
            onConnect={openWizard}
            onUninstallCode={(target) => void reissueUninstallCode(target)}
          />
        )}

        <div className="b89Dlp__policyWorkspace" hidden={section !== 'Política'}>
          {loading && !policy ? (
            <EuiLoadingContent lines={4} />
          ) : (
            policy && (
              <>
                <RulesPanel
                  rules={rules}
                  fingerprintsText={fingerprintsText}
                  fingerprintError={fingerprintError}
                  fingerprintNames={fingerprintNames}
                  quarantineExactFingerprints={quarantineExactFingerprints}
                  canConfigure={canConfigure}
                  onRemoveFingerprint={(hash) => {
                    setFingerprintsText((previous) =>
                      previous
                        .split(/\r?\n/u)
                        .filter((line) => line.trim().toLowerCase() !== hash)
                        .join('\n'),
                    );
                    setFingerprintNames((previous) => {
                      const next = { ...previous };
                      delete next[hash];
                      return next;
                    });
                    setFingerprintError(null);
                  }}
                  onToggle={(id, on) =>
                    setRules((current) =>
                      on
                        ? [...current.filter((rule) => rule !== id), id]
                        : current.filter((rule) => rule !== id),
                    )
                  }
                  onFingerprintsChange={(text) => {
                    setFingerprintsText(text);
                    setFingerprintError(null);
                  }}
                  onQuarantineChange={setQuarantineExactFingerprints}
                  onImport={importFile}
                  onRegister={(event) => void registerDocument(event)}
                  registering={registering}
                  textFingerprints={textFingerprints}
                  textFingerprintNames={textFingerprintNames}
                  textFingerprintErrorMessage={textFingerprintErrorMessage}
                  registeringText={registeringText}
                  onRegisterText={(event) => void registerTextDocument(event)}
                  onRemoveTextFingerprint={(fingerprint) => {
                    setTextFingerprints((previous) =>
                      previous.filter((item) => item !== fingerprint),
                    );
                    setTextFingerprintNames((previous) => {
                      const next = { ...previous };
                      delete next[fingerprint];
                      return next;
                    });
                    setTextFingerprintErrorMessage(null);
                  }}
                />
                <UsbControlPanel
                  policy={usbControl}
                  canConfigure={canConfigure}
                  validationError={usbControlError}
                  onChange={(next) => {
                    setUsbControl({ ...next, allowedGroups: [...next.allowedGroups] });
                    setUsbControlError(null);
                  }}
                />
                <EgressControlPanel
                  policy={egressControl}
                  canConfigure={canConfigure}
                  onChange={setEgressControl}
                />
                <EgressProtectionPanel
                  policy={egressProtection}
                  usbMode={usbModeOf(usbControl)}
                  canConfigure={canConfigure}
                  validationError={egressError}
                  onChange={(next) => {
                    setEgressProtection(next);
                    setEgressError(null);
                  }}
                />
                {/* EDM, shingling y OCR: visibles y apagados hasta que el operador los encienda. */}
                <DetectionDepthPanel
                  value={detectionDepth}
                  canConfigure={canConfigure}
                  onChange={setDetectionDepth}
                />
                {canConfigure && (
                  <SaveBar
                    diff={diff}
                    extraLines={depthLines}
                    saving={saving}
                    stepUp={saveStepUp}
                    conflict={conflict}
                    logoutHref={logoutHref}
                    onSave={() => void save()}
                    onDiscard={() => applyPolicy(policy)}
                    onReload={() => void loadPolicy()}
                    onDismissStepUp={() => setSaveStepUp(false)}
                  />
                )}
              </>
            )
          )}
        </div>
      </div>

      {groupPublish && group && (
        <GroupPublishModal
          groupName={group.name}
          impact={groupPublish.impact}
          changes={groupPublish.changes}
          busy={saving}
          error={null}
          onCancel={() => setGroupPublish(null)}
          onConfirm={() => void confirmGroupPublish()}
        />
      )}
      {revokeTarget && (
        <TypedConfirmModal
          key={revokeTarget.id}
          title={`¿Revocar ${revokeTarget.hostname}?`}
          consequences={revokeConsequences(revokeTarget.hostname)}
          phrase={revokeTarget.hostname}
          phraseLabel="Escribe el nombre del equipo para confirmar"
          confirmLabel="Revocar equipo"
          onConfirm={() => confirmRevoke(revokeTarget)}
          onCancel={() => setRevokeTarget(null)}
          renderError={renderConfirmError('revocar un equipo')}
        />
      )}

      {uninstallCode && (
        <UninstallCodeModal
          hostname={uninstallCode.hostname}
          code={uninstallCode.uninstallCode}
          expiresAt={uninstallCode.uninstallCodeExpiresAt}
          onClose={() => setUninstallCode(null)}
        />
      )}

      {bypassTarget && (
        <BypassModal
          key={bypassTarget.id}
          hostname={bypassTarget.hostname}
          replacing={activeBypass(bypassTarget.bypass, now)?.bypass ?? null}
          inactiveControls={inactiveBypassControls}
          onConfirm={(grant) => confirmBypass(bypassTarget, grant)}
          onCancel={() => setBypassTarget(null)}
          renderError={renderConfirmError('conceder un permiso temporal')}
        />
      )}

      {reductionConfirm && policy && (
        <TypedConfirmModal
          title={
            progress && progress.total > 0
              ? `¿Reducir la protección en ${progress.total === 1 ? 'el equipo' : `los ${progress.total} equipos`}?`
              : '¿Reducir la protección de la política?'
          }
          consequences={[
            ...reductionConfirm,
            'Los equipos en línea aplican la nueva revisión en menos de un minuto. Para recuperar la protección habrá que volver a activarla y guardar.',
          ]}
          phrase={REDUCE_PHRASE}
          phraseLabel="Escribe la palabra para confirmar"
          confirmLabel="Guardar y reducir protección"
          onConfirm={confirmReduction}
          onCancel={() => setReductionConfirm(null)}
          renderError={renderConfirmError('guardar')}
        />
      )}
    </B89Page>
  );
}
