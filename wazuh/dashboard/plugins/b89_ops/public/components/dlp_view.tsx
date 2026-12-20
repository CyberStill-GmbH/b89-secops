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
  EuiIcon,
  EuiLoadingContent,
  EuiLoadingSpinner,
  EuiSwitch,
  EuiTextArea,
  EuiToolTip,
} from '@elastic/eui';
import { DlpGroupWizard } from './dlp_group_wizard';
import { ALERTS_PATH, LOGOUT_PATH } from '../../common';
import { B89ApiError } from '../api/client';
import type {
  DlpEgressProtection,
  DlpEndpoint,
  DlpEnrollmentToken,
  DlpPolicy,
  DlpUsbControlPolicy,
} from '../api/dlp';
import {
  cancelDlpEnrollmentToken,
  createDlpEnrollmentToken,
  getDlpEndpoints,
  getDlpPolicy,
  revokeDlpEndpoint,
  saveDlpPolicy,
} from '../api/dlp';
import { B89Page, useConsole } from './console_context';
import type { FleetSummary, InstallInput, InstallOs, PolicyDiff, UsbMode, WizardState } from './dlp_model';
import {
  agentVersionLabel,
  newestAgentVersion,
  checkEnrollment,
  describeDiff,
  DLP_RULES,
  egressProtectionError,
  endpointHealth,
  hasChanges,
  HEALTH_ACTION,
  HEALTH_LABEL,
  HEALTH_TONE,
  INSTALLER_LABEL,
  installerSteps,
  minutesLeft,
  nextVersion,
  NO_EGRESS_PROTECTION,
  normalizeEgressProtection,
  parseFingerprints,
  fingerprintDocument,
  policyDiff,
  rolloutProgress,
  sortEndpoints,
  summarizeFleet,
  normalizeUsbGroups,
  offlineSteps,
  USB_MODE_LABEL,
  usbModeOf,
  usbPolicyForMode,
  egressStatusLabel,
  usbStatusLabel,
  wizardReducer,
} from './dlp_model';
import { ErrorCallout, Mono, Timestamp } from './primitives';
import { FerrispectorMark } from './ferrispector_mark';
import { getDlpFindings } from '../api/dlp';
import { protectionReductions, TypedConfirmModal } from './dlp_confirm';
import { DlpAlertsSection } from './dlp_alerts';

const DLP_SECTIONS = ['Alertas', 'Monitoreo', 'Equipos', 'Grupos', 'Política', 'Instalación'] as const;
type DlpSection = (typeof DLP_SECTIONS)[number];
import type { DlpFindings, DlpWindow } from '../../common/dlp_findings';
import { detectorLabel } from './dlp_model';

// La lista se refresca cada 5 s (decisión del dueño, 9e3b05a): un equipo recién instalado aparece solo.
const ENDPOINT_POLL_MS = 5_000;
const ROLLOUT_POLL_MS = 2_000;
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
export function revokeConsequences(hostname: string): string[] {
  return [
    `La credencial de ${hostname} deja de funcionar de inmediato: el agente ya no puede pedir la política ni informar su estado.`,
    'El equipo deja de recibir cambios de política y sale del conteo de equipos protegidos.',
    'Para volver a protegerlo hay que reinstalar RabbitDLP con una clave de conexión nueva.',
    'RabbitDLP sigue instalado en el equipo; para quitarlo, desinstálalo allí. Sus hallazgos y alertas anteriores se conservan en el SIEM.',
  ];
}

const INSTALLER_GROUPS = [
  {
    platform: 'windows',
    label: 'Windows',
    kind: 'Asistente .exe',
    options: [
      { arch: 'x64', label: '64 bits · Intel o AMD' },
      { arch: 'arm64', label: 'ARM64' },
    ],
  },
  {
    platform: 'macos',
    label: 'macOS',
    kind: 'Instalador .pkg',
    options: [
      { arch: 'arm64', label: 'Apple Silicon' },
      { arch: 'x64', label: 'Intel' },
    ],
  },
  {
    platform: 'linux',
    label: 'Linux',
    kind: 'Asistente .run',
    options: [
      { arch: 'x64', label: '64 bits · Intel o AMD' },
      { arch: 'arm64', label: 'ARM64' },
    ],
  },
] as const;

/**
 * Descargas solo para administradores. Cada sistema recibe un instalador con asistente gráfico
 * (.exe, .pkg o .run) que lleva dentro el motor y las reglas verificadas.
 */
function InstallerDownloads({ api }: { api: ReturnType<typeof useConsole>['api'] }) {
  const [downloading, setDownloading] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [downloaded, setDownloaded] = useState<{ filename: string; sha256: string } | null>(null);
  const download = async (platform: string, arch: string) => {
    const target = `${platform}-${arch}`;
    setDownloading(target);
    setError(null);
    try {
      const result = await api.download(`/dlp/installers/${target}`);
      setDownloaded({ filename: result.filename, sha256: result.sha256 });
      const url = URL.createObjectURL(result.blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = result.filename;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch (reason) {
      setError(reason);
    } finally {
      setDownloading(null);
    }
  };

  return (
    <section className="b89Panel b89Dlp__downloads" aria-labelledby="b89-dlp-downloads">
      <div className="b89Panel__header">
        <div>
          <h2 id="b89-dlp-downloads">Instalar RabbitDLP</h2>
          <p>
            Descarga el instalador para el equipo que vas a proteger: un asistente que se abre con
            doble clic. La clave de conexión se crea aparte.
          </p>
        </div>
      </div>
      {error && <ErrorCallout error={error} />}
      <div className="b89Dlp__downloadOptions">
        {INSTALLER_GROUPS.map((group) => (
          <details className="b89Dlp__downloadCard" key={group.platform}>
            <summary>
              <span>{group.label}</span>
              <span className="b89Muted">{group.kind} · elegir arquitectura</span>
            </summary>
            <div className="b89Dlp__downloadChoices">
              {(group.options as ReadonlyArray<{ arch: string; label: string }>).map((option) => {
                const target = `${group.platform}-${option.arch}`;
                return (
                  <EuiButton
                    key={target}
                    size="s"
                    iconType="download"
                    isLoading={downloading === target}
                    isDisabled={Boolean(downloading)}
                    onClick={() => void download(group.platform, option.arch)}
                  >
                    {option.label}
                  </EuiButton>
                );
              })}
            </div>
          </details>
        ))}
      </div>
      {downloaded && (
        <p className="b89Dlp__downloaded" role="status">
          {downloaded.filename} descargado. SHA-256: <Mono>{downloaded.sha256}</Mono>
        </p>
      )}
      <p className="b89Dlp__downloadNote">
        El asistente instala el motor y las reglas iniciales, pide las carpetas aprobadas y conecta
        el equipo con una clave de un solo uso. Si RabbitDLP ya está instalado, lo actualiza y
        conserva su conexión.
      </p>
    </section>
  );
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
}: {
  endpoint: DlpEndpoint;
  policyRevision: number | null;
  newestVersion: string | null;
  usbMode: UsbMode;
  encrypts: boolean;
  canConfigure: boolean;
  now: number;
  onRevoke: (endpoint: DlpEndpoint) => void;
}) {
  const health = endpointHealth(endpoint);
  const action = HEALTH_ACTION[health];
  const steps = offlineSteps(endpoint, now);
  const lagging =
    health === 'updating' && policyRevision !== null && endpoint.currentRevision !== null;
  const usb = usbStatusLabel(endpoint.usbControlStatus, endpoint.usbControlCode, usbMode);
  const encryption = health === 'revoked' ? null : egressStatusLabel(endpoint.egressProtection, encrypts);
  const version = agentVersionLabel(endpoint, newestVersion);
  return (
    <tr data-health={health}>
      <th scope="row">
        <span className="b89Dlp__host" data-b89-no-translate="">
          {endpoint.hostname}
        </span>
        {endpoint.enrolledAt && (
          <small>
            Conectado <Timestamp iso={endpoint.enrolledAt} focusable={false} />
          </small>
        )}
        <small className={version.outdated ? 'b89Dlp__version b89Dlp__version--outdated' : 'b89Dlp__version'}>
          <span data-b89-no-translate="">{version.text}</span>
          {version.outdated && newestVersion && <> · hay una versión más nueva ({newestVersion})</>}
        </small>
      </th>
      <td data-label="Estado">
        <EuiBadge color={HEALTH_TONE[health]}>{HEALTH_LABEL[health]}</EuiBadge>
        {lagging && (
          <small>
            Tiene la revisión {endpoint.currentRevision}; la vigente es {endpoint.desiredRevision ?? policyRevision}.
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
            <span className={`b89Dlp__count b89Dlp__count--${encryption.tone}`}>{encryption.text}</span>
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
  onConnect,
  releases,
}: {
  releases?: Readonly<Record<string,string>>;
  endpoints: readonly DlpEndpoint[];
  policyRevision: number | null;
  usbMode?: UsbMode;
  encrypts?: boolean;
  canConfigure: boolean;
  now?: number;
  onRevoke: (endpoint: DlpEndpoint) => void;
  onConnect?: () => void;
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
      (!needle || endpoint.hostname.toLowerCase().includes(needle)),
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
              newestVersion={releases ? releases[endpoint.agent?.platform ?? ''] ?? null : newestVersion}
              usbMode={usbMode}
              encrypts={encrypts}
              canConfigure={canConfigure}
              now={now}
              onRevoke={onRevoke}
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
              {needle ? `Ningún equipo coincide con «${query.trim()}».` : 'Ningún equipo coincide con el filtro.'}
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
          <p className="b89Dlp__hint">Clave de inscripción (el asistente la pide en una entrada oculta):</p>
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
  quarantineExactFingerprints,
  canConfigure,
  onToggle,
  onFingerprintsChange,
  onQuarantineChange,
  onImport,
  onRegister,
  registering,
}: {
  rules: readonly string[];
  fingerprintsText: string;
  fingerprintError: string | null;
  quarantineExactFingerprints: boolean;
  canConfigure: boolean;
  onToggle: (id: string, on: boolean) => void;
  onFingerprintsChange: (text: string) => void;
  onQuarantineChange: (enabled: boolean) => void;
  onImport: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onRegister: (event: React.ChangeEvent<HTMLInputElement>) => void;
  registering: boolean;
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
      <details className="b89Guide__details b89Dlp__more">
        <summary>Documentos específicos · {parsed.values.length}</summary>
        <p className="b89Dlp__hint">
          Detecta copias exactas aunque cambie el nombre. Selecciona un documento de hasta 25 MiB
          o agrega su SHA-256. La consola recibe únicamente la huella al guardar.
        </p>
        {canConfigure && (
          <label className="b89Dlp__import">
            <span>Registrar documento</span>
            <input type="file" onChange={onRegister} disabled={registering} />
          </label>
        )}
        {canConfigure && registering && <p role="status">Calculando la huella del documento…</p>}
        {canConfigure && (
          <label className="b89Dlp__import">
            <span>Importar desde .txt</span>
            <input type="file" accept=".txt,text/plain" onChange={onImport} />
          </label>
        )}
        <div className="b89Dlp__actionSetting">
          <EuiSwitch
            compressed
            label="Poner en cuarentena copias exactas detectadas"
            checked={quarantineExactFingerprints}
            disabled={!canConfigure || (!quarantineExactFingerprints && parsed.values.length === 0)}
            onChange={(event) => onQuarantineChange(event.target.checked)}
          />
          <p className="b89Dlp__hint">
            En Windows, macOS y Linux, el agente retira de las carpetas vigiladas los archivos cuyo
            SHA-256 coincide con esta lista. Un administrador puede restaurarlos desde la cuarentena
            local. Las reglas de contenido generan alertas.
          </p>
        </div>
        <EuiTextArea
          aria-label="Huellas SHA-256, una por línea"
          value={fingerprintsText}
          readOnly={!canConfigure}
          onChange={(event) => onFingerprintsChange(event.target.value)}
          rows={6}
          resize="vertical"
          fullWidth
          isInvalid={Boolean(fingerprintError) || parsed.invalid.length > 0}
          placeholder={canConfigure ? 'Una huella SHA-256 por línea' : 'Sin documentos registrados'}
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
  block: 'Windows no permite leer ni escribir en almacenamiento extraíble, teléfonos (MTP) ni CD/DVD.',
};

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
        <EuiCallOut color="warning" size="s" title="Esta política usa el modo heredado por identidad">
          <p>
            Depende de SIDs de Active Directory y de Microsoft Defender for Endpoint. Sin AD no se
            puede mantener: elige uno de los modos de arriba para pasar a la directiva local.
          </p>
        </EuiCallOut>
      )}
      <ul className="b89Dlp__notes">
        <li>Aplica a todas las cuentas del equipo, incluidos los administradores.</li>
        <li>Un USB que ya estaba conectado toma la nueva regla al desconectarlo y volver a conectarlo.</li>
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
            alerta P1. Funciona en Windows y Linux; macOS todavía no cifra. No necesita licencias de Microsoft.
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
          . Pega aquí la clave pública que muestra. Guarda <Mono>clave-rabbit.txt</Mono> en la bóveda
          de la empresa, con una copia, y bórrala del equipo: sin ella nadie puede abrir los
          archivos cifrados.
        </p>
      </details>
      <p>
        <label htmlFor="b89-dlp-egress-roots">Carpetas que también salen del equipo (una por línea)</label>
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
          Opcional y solo en Windows. Úsalo para nubes personales. No pongas el OneDrive de la empresa si ahí se
          sincronizan Escritorio y Documentos: se cifraría el trabajo diario.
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
}) {
  if (!hasChanges(diff) && !conflict) return null;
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
              {describeDiff(diff).map((line) => (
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
  '101128': 'no puede cifrar los archivos que salen',
};
const SOC_RULES: ReadonlyArray<{ id: string; label: string; level: number; source: 'finding' | 'health' | 'diagnostic' | 'egress' }> = [
  { id: '101110', label: 'Dato sensible o personal', level: 5, source: 'finding' },
  { id: '101111', label: 'Credencial reconocible', level: 8, source: 'finding' },
  { id: '101112', label: 'Documento protegido por huella', level: 10, source: 'finding' },
  { id: '101113', label: 'Error al sincronizar política (diagnóstico)', level: 3, source: 'diagnostic' },
  { id: '101114', label: 'Política sin sincronizar', level: 7, source: 'health' },
  { id: '101115', label: 'Error al revisar archivo (diagnóstico)', level: 3, source: 'diagnostic' },
  { id: '101116', label: 'Errores repetidos de escaneo', level: 6, source: 'health' },
  { id: '101117', label: 'Error de latido (diagnóstico)', level: 3, source: 'diagnostic' },
  { id: '101118', label: 'Latido fallido de forma sostenida', level: 7, source: 'health' },
  { id: '101119', label: 'USB conectado (contexto)', level: 3, source: 'diagnostic' },
  { id: '101120', label: 'Varios USB distintos en una hora', level: 7, source: 'health' },
  { id: '101121', label: 'Política USB no aplicada', level: 6, source: 'health' },
  { id: '101122', label: 'Carpeta vigilada no disponible', level: 5, source: 'health' },
  { id: '101126', label: 'Archivo sensible cifrado al salir', level: 12, source: 'egress' },
  { id: '101127', label: 'Archivo sensible salió sin cifrar', level: 14, source: 'egress' },
  { id: '101128', label: 'El equipo no puede cifrar', level: 8, source: 'health' },
  { id: '101129', label: 'Salió un archivo imposible de revisar', level: 8, source: 'egress' },
];
const EGRESS_LABEL: Readonly<Record<string, string>> = {
  '101126': 'Cifrado',
  '101127': 'Salió sin cifrar',
  '101129': 'No se pudo revisar',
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
  const issueHostCount = findings ? new Set(findings.agentIssues.map((issue) => issue.host)).size : 0;
  const findingRuleCounts = new Map((findings?.byFindingRule ?? []).map((item) => [item.ruleId, item.count]));
  const healthRuleCounts = new Map((findings?.byAlertRule ?? []).map((item) => [item.ruleId, item.count]));
  const egressRuleCounts = new Map((findings?.egress.byRule ?? []).map((item) => [item.ruleId, item.count]));
  const egressTotal = [...egressRuleCounts.values()].reduce((sum, count) => sum + count, 0);
  const egressPlaintext = egressRuleCounts.get('101127') ?? 0;
  const diagnosticRuleCounts = new Map((findings?.byDiagnosticRule ?? []).map((item) => [item.ruleId, item.count]));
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
        <EuiCallOut color="warning" size="s" iconType="alert" title="No se pudieron leer los hallazgos del SIEM">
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
                {egressRuleCounts.get('101126') ?? 0} cifradas · {egressPlaintext} sin cifrar ·{' '}
                {egressRuleCounts.get('101129') ?? 0} sin poder revisar
              </small>
            </div>
            <div className={`b89Dlp__metric${findings.agentIssues.length ? ' b89Dlp__metric--warning' : ''}`}>
              <span>Alertas de salud</span>
              <strong className="b89Tabular">{findings.byAlertRule.reduce((sum, item) => sum + item.count, 0)}</strong>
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
                {findings.fim.scopedHosts} {findings.fim.scopedHosts === 1 ? 'equipo' : 'equipos'} en
                alcance · {WINDOW_LABEL[range]}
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
              <a href={dlpAlertsHref(basePath)}>
                Ver alertas DLP en la cola del SOC
              </a>
            </div>
            <p className="b89Muted">
              Cada hallazgo abre una alerta: dato sensible como P3, credencial o copia exacta de un
              documento protegido como P2. Un archivo sensible que sale del equipo, cifrado o no, es P1. El Analista IA y Bunny las investigan desde la cola.
            </p>
            <ul className="b89Dlp__ruleMonitorGrid">
              {SOC_RULES.map((rule) => {
                const count = rule.source === 'finding'
                  ? findingRuleCounts.get(rule.id) ?? 0
                  : rule.source === 'health'
                    ? healthRuleCounts.get(rule.id) ?? 0
                    : rule.source === 'egress'
                    ? egressRuleCounts.get(rule.id) ?? 0
                    : diagnosticRuleCounts.get(rule.id) ?? 0;
                return (
                  <li key={rule.id}>
                    <a href={discoverHref(basePath, range, `rule.id:${rule.id}`)}>
                      <span>{rule.label}</span>
                      <small>Regla {rule.id} · nivel {rule.level}</small>
                    </a>
                    <strong className="b89Tabular">{count}</strong>
                  </li>
                );
              })}
            </ul>
          </section>
          {findings.agentIssues.length > 0 && (
            <EuiCallOut
              size="s"
              color="warning"
              title="Fallas del agente observadas en el periodo"
            >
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
                          {event.ruleId !== '101126' && event.code && (
                            <small>
                              Código: <Mono>{event.code}</Mono>
                            </small>
                          )}
                        </td>
                        <td>
                          {event.extension ?? 'sin extensión'}
                          {event.channel && (event.channel === 'removable' ? ' a un USB' : ' a una carpeta de salida')}
                          {event.detector && <small>{detectorLabel(event.detector)}</small>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <a
                className="b89InlineLink"
                href={discoverHref(basePath, range, 'rule.id:(101126 or 101127 or 101129)')}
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
              <p className="b89Dlp__hint">No hay equipos DLP disponibles para correlacionar cambios FIM.</p>
            ) : findings.fim.total === 0 ? (
              <>
                {totalEndpointCount > findings.fim.scopedHosts && (
                  <p className="b89Dlp__scopeNote">La consulta está limitada a {findings.fim.scopedHosts} de {totalEndpointCount} equipos para mantenerla rápida.</p>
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
                  <p className="b89Dlp__scopeNote">La consulta está limitada a {findings.fim.scopedHosts} de {totalEndpointCount} equipos para mantenerla rápida.</p>
                )}
                <ul className="b89Dlp__fimCounts" aria-label="Cambios FIM por regla">
                  {findings.fim.byRule.map((item) => (
                    <li key={item.ruleId}>
                      <span className={`b89Dlp__fimDot b89Dlp__fimDot--${item.ruleId}`} aria-hidden="true" />
                      <span>{FIM_CHANGE_LABEL[item.ruleId] ?? 'Otro cambio'}</span>
                      <code>{item.ruleId}</code>
                      <strong className="b89Tabular">{item.count}</strong>
                    </li>
                  ))}
                </ul>
                <div className="b89TableScroll">
                  <table className="b89Dlp__table b89Dlp__fimTable">
                    <thead><tr><th scope="col">Cuándo</th><th scope="col">Equipo</th><th scope="col">Cambio</th><th scope="col">Archivo</th></tr></thead>
                    <tbody>
                      {findings.fim.latest.map((event) => (
                        <tr key={event.id || `${event.at}-${event.host}-${event.ruleId}`}>
                          <td><Timestamp iso={event.at} focusable={false} /></td>
                          <th scope="row" data-b89-no-translate="">{event.host}</th>
                          <td>{FIM_CHANGE_LABEL[event.ruleId] ?? 'Otro cambio'} <code>{event.ruleId}</code></td>
                          <td>
                            {event.path ? <Mono title={event.path}>{event.path}</Mono> : 'Ruta no disponible'}
                            {event.sha256 && <small>SHA-256: <Mono title={event.sha256}>{event.sha256.slice(0, 12)}…</Mono></small>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <a className="b89InlineLink" href={discoverHref(basePath, range, 'rule.id:(550 or 553 or 554)')}>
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

function FindingsLoader({ basePath, enrolledEndpoints, totalEndpointCount }: { basePath: string; enrolledEndpoints: readonly DlpEndpoint[]; totalEndpointCount: number }) {
  const [range, setRange] = useState<DlpWindow>('7d');
  const [findings, setFindings] = useState<DlpFindings | null>(null);
  const [attempt, setAttempt] = useState(0);
  const endpointScopeKey = enrolledEndpoints.map((endpoint) => `${endpoint.agentId ?? ''}:${endpoint.hostname}`).join(',');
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

type PolicyGroup = { id: string; name: string; inherited: boolean; metadataRevision:number };

export function DlpView() {
  const [group, setGroup] = useState<PolicyGroup | null>(null);
  const [initial, setInitial] = useState<DlpSection>('Alertas');
  return (
    <DlpWorkspace
      key={group?.id ?? 'base'}
      group={group}
      initial={initial}
      onScope={(next) => {
        setInitial(next ? 'Política' : 'Grupos');
        setGroup(next);
      }}
    />
  );
}

function DlpWorkspace({
  group,
  initial,
  onScope,
}: {
  group: PolicyGroup | null;
  initial: DlpSection;
  onScope: (group: PolicyGroup | null) => void;
}) {
  const { api, can, basePath } = useConsole();
  const canRead = can('dlp.read');
  const canConfigure = can('dlp.configure');
  const logoutHref = `${basePath}${LOGOUT_PATH}`;

  // «Alertas» primero: es lo que alguien tiene que mirar. «Monitoreo» son los conteos del SIEM.
  const [section, setSection] = useState<DlpSection>(initial);
  const [releases, setReleases] = useState<Record<string,string>>({});
  useEffect(() => {
    if (section !== 'Equipos' || !canConfigure) return;
    let active = true;
    const refreshReleases = () => api.get<{ items: { platform:string; productVersion:string|null; accepted:boolean }[] }>('/dlp/packages')
      .then(catalog => {
        if (!active) return;
        const available:Record<string,string> = {};
        for (const item of catalog.items) {
          if (item.accepted && item.productVersion) available[item.platform] = item.productVersion;
        }
        setReleases(available);
      }).catch(() => { /* Keep the last known catalog during a temporary outage. */ });
    void refreshReleases();
    const timer = window.setInterval(refreshReleases, 30_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [api, section, canConfigure]);
  const [groups, setGroups] = useState<PolicyGroup[]>([]);
  const [creatingGroup, setCreatingGroup] = useState(false);
  const [groupSearch, setGroupSearch] = useState('');
  const [createdName, setCreatedName] = useState('');
  const [moveIds, setMoveIds] = useState<string[]>([]);
  const [destination, setDestination] = useState('');
  const [groupBusy, setGroupBusy] = useState(false);
  const [policy, setPolicy] = useState<DlpPolicy | null>(null);
  const [policyError, setPolicyError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [endpoints, setEndpoints] = useState<readonly DlpEndpoint[] | null>(null);
  const [endpointsError, setEndpointsError] = useState<unknown>(null);

  const [rules, setRules] = useState<string[]>([]);
  const [fingerprintsText, setFingerprintsText] = useState('');
  const [registering, setRegistering] = useState(false);
  const fingerprintRequest = useRef(0);
  const [quarantineExactFingerprints, setQuarantineExactFingerprints] = useState(false);
  const [usbControl, setUsbControl] = useState<DlpUsbControlPolicy>({
    enabled: false,
    engine: 'windows-local',
    access: 'read-only',
    supportedPlanConfirmed: false,
    allowedGroups: [],
  });
  const [egressProtection, setEgressProtection] =
    useState<DlpEgressProtection>(NO_EGRESS_PROTECTION);
  const [egressError, setEgressError] = useState<string | null>(null);
  const [usbControlError, setUsbControlError] = useState<string | null>(null);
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
  const [reductionConfirm, setReductionConfirm] = useState<readonly string[] | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);

  const applyPolicy = (data: DlpPolicy) => {
    fingerprintRequest.current += 1;
    setRegistering(false);
    setPolicy(data);
    setRules([...data.enabledRuleIds]);
    setFingerprintsText(data.fingerprintsSha256.join('\n'));
    setQuarantineExactFingerprints(data.quarantineExactFingerprints);
    setUsbControl(data.usbControl);
    setEgressProtection(data.egressProtection ?? NO_EGRESS_PROTECTION);
    setEgressError(null);
    setFingerprintError(null);
    setConflict(false);
  };

  const loadPolicy = useCallback(async () => {
    setPolicyError(null);
    try {
      applyPolicy(await getDlpPolicy(api, group?.id));
    } catch (error) {
      setPolicyError(error);
    } finally {
      setLoading(false);
    }
  }, [api, group]);

  const loadEndpoints = useCallback(async () => {
    try {
      const result = await getDlpEndpoints(api);
      setEndpoints(group ? result.items.filter((e) => e.groupId === group.id) : result.items);
      setEndpointsError(null);
    } catch (error) {
      // Se conservan los datos anteriores: la pantalla pasa a «degradada», no a vacía.
      setEndpointsError(error);
    }
  }, [api, group]);

  const loadGroups = useCallback(async () => {
    const response = await api.get<{ items: PolicyGroup[] }>('/dlp/groups');
    setGroups(response.items);
  }, [api]);
  useEffect(() => {
    if (canRead && (section === 'Grupos' || section === 'Instalación'))
      void loadGroups().catch(setActionError);
  }, [section, canRead, loadGroups]);
  const changeGroup = async (operation: () => Promise<void>) => {
    setGroupBusy(true);
    setActionError(null);
    try {
      await operation();
      await loadGroups();
      await loadEndpoints();
    } catch (error) {
      setActionError(error);
    } finally {
      setGroupBusy(false);
    }
  };

  useEffect(() => {
    if (!canRead) return;
    void loadPolicy();
    void loadEndpoints();
  }, [canRead, loadPolicy, loadEndpoints]);

  // Mientras una revisión recién guardada se distribuye, se consulta más seguido (5 min máx.).
  const progress =
    policy && endpoints
      ? rolloutProgress(
          group ? endpoints : endpoints.filter((e) => e.inheritsBase !== false),
          policy.revision,
        )
      : null;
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
            egressProtection,
          )
        : {
            enabled: [],
            disabled: [],
            fingerprintsAdded: 0,
            fingerprintsRemoved: 0,
            quarantineChanged: false,
            usbControlChanged: false,
            egressProtectionChanged: false,
          },
    [policy, rules, parsed.values, quarantineExactFingerprints, usbControl, egressProtection],
  );
  const summary = endpoints ? summarizeFleet(endpoints) : null;
  // Keep revoked enrollments in the FIM lookback so analysts retain recent file-change context.
  const fimEndpoints = endpoints ?? [];
  const fimEndpointCount = fimEndpoints.length;

  const createToken = async () => {
    dispatch({ type: 'creating' });
    try {
      const token = await createDlpEnrollmentToken(api, destination || undefined);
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
    if (registering || !policy) return false;
    if (parsed.invalid.length > 0) {
      setFingerprintError('Corrige las huellas marcadas antes de guardar.');
      return false;
    }
    if (quarantineExactFingerprints && parsed.values.length === 0) {
      setFingerprintError('Agrega al menos una huella exacta o desactiva la cuarentena.');
      return false;
    }
    if (rules.length === 0 && parsed.values.length === 0 && !usbControl.enabled) {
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

  /** Guarda y distribuye. Lanza el error para que quien llama decida dónde mostrarlo. */
  const persistPolicy = async () => {
    if (!policy) return;
    const changes = describeDiff(diff);
    setActionError(null);
    setSaving(true);
    setFingerprintError(null);
    setSaveStepUp(false);
    try {
      const updated = await saveDlpPolicy(
        api,
        {
          ...(group ? { scope: policy.scope, draftRevision: policy.draftRevision } : {}),
          expectedRevision: policy.revision,
          policyVersion: nextVersion(policy.policyVersion),
          enabledRuleIds: rules,
          fingerprintsSha256: parsed.values,
          quarantineExactFingerprints,
          usbControl: {
            ...usbControl,
            allowedGroups: normalizeUsbGroups(usbControl.allowedGroups),
          },
          egressProtection: normalizeEgressProtection(egressProtection),
        },
        group?.id,
      );
      applyPolicy(updated);
      setRollout({ revision: updated.revision, changes, at: Date.now() });
      void loadEndpoints();
    } finally {
      setSaving(false);
    }
  };

  const save = async () => {
    if (!policy || !validatePolicy()) return;
    if (group) {
      try {
        const preview = await api.post<{
          scope: string;
          impact: { enrolledEndpoints: number; offline: number };
        }>(`/dlp/groups/${group.id}/policy/preview`, {
          expectedRevision: policy.revision,
          policyVersion: nextVersion(policy.policyVersion),
          enabledRuleIds: rules,
          fingerprintsSha256: parsed.values,
          quarantineExactFingerprints,
          usbControl,
          egressProtection: normalizeEgressProtection(egressProtection),
        });
        if (preview.scope !== policy.scope) {
          setConflict(true);
          return;
        }
        if (
          !window.confirm(
            [
              `Publicar en ${group.name} · ${preview.impact.enrolledEndpoints} equipos · ${preview.impact.offline} sin conexión`,
              ...describeDiff(diff),
            ].join('\n'),
          )
        )
          return;
      } catch (error) {
        if (error instanceof B89ApiError && error.code === 'STATE_CONFLICT') setConflict(true);
        else setActionError(error);
        return;
      }
    }
    // Quitar protección (reglas, documentos, cuarentena, USB) pide confirmación escrita.
    const reductions = protectionReductions(
      policy,
      rules,
      parsed.values,
      quarantineExactFingerprints,
      usbControl,
      normalizeEgressProtection(egressProtection),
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
    await revokeDlpEndpoint(api, target.id, target.hostname);
    setRevokeTarget(null);
    void loadEndpoints();
  };

  /** El error de reautenticación se explica dentro del modal, con su botón para volver a entrar. */
  const renderConfirmError = (action: string) => (error: unknown) => {
    if (isStepUp(error)) return <StepUpNotice action={action} logoutHref={logoutHref} />;
    if (error instanceof B89ApiError && error.code === 'VALIDATION_FAILED' && revokeTarget) {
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

  const registerDocument = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = '';
    if (!file || !canConfigure || registering || saving || conflict) return;
    const request = ++fingerprintRequest.current;
    const isCurrent = () => mounted.current && fingerprintRequest.current === request;
    setRegistering(true);
    setFingerprintError(null);
    try {
      const hash = await fingerprintDocument(file);
      if (!isCurrent()) return;
      setFingerprintsText((previous) => {
        if (parseFingerprints(previous).values.includes(hash)) return previous;
        return [previous.trim(), hash].filter(Boolean).join('\n');
      });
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
              {name === 'Política' && hasChanges(diff) && <small>Sin guardar</small>}
            </button>
          ))}
        </nav>
        <header className="b89Dlp__pageHeading">
          <h2>
            {section === 'Instalación'
              ? 'Instalar y conectar'
              : section === 'Política' && !group
                ? 'Política base'
                : section}
          </h2>
          <p>
            {
              {
                Alertas:
                  'Lo que RabbitDLP encontró y hay que revisar. Abre cada alerta, investígala o pide a Bunny un resumen o un informe.',
                Monitoreo:
                  'Conteos del SIEM por regla y por equipo, fallas del agente y cambios de archivos (FIM) en el periodo elegido.',
                Grupos: 'Asigna equipos y publica políticas por grupo.',
                Equipos:
                  'Comprueba el último contacto y la revisión de política aplicada por cada equipo.',
                Política:
                  'Revisa las reglas, las huellas de documentos, el control USB y el cifrado antes de distribuir cambios.',
                Instalación:
                  'Descarga el instalador con asistente de tu plataforma y conecta el equipo con una clave de un solo uso.',
              }[section]
            }
          </p>
        </header>
        {group && (
          <section className="b89Panel">
            <button type="button" onClick={() => onScope(null)}>
              Volver a grupos
            </button>
            <h3>Política de {group.name}</h3>
            <p>{endpoints?.filter((e) => !e.revokedAt).length ?? '—'} equipos en el alcance</p>
            {endpoints && (
              <details>
                <summary>Equipos y estado de aplicación</summary>
                <ul>
                  {endpoints
                    .filter((e) => !e.revokedAt)
                    .map((e) => (
                      <li key={e.id}>
                        {e.hostname} · {e.status === 'offline' ? 'Sin conexión · ' : ''}
                        {e.currentRevision === e.desiredRevision ? 'Confirmada' : 'Pendiente'} · USB{' '}
                        {e.usbControlStatus ?? 'desconocido'}
                      </li>
                    ))}
                </ul>
              </details>
            )}
            {canConfigure && policy && policy.inherited === false && (
              <button
                disabled={groupBusy}
                onClick={() =>
                  void changeGroup(async () => {
                    if (
                      !window.confirm(`¿Aplicar la política base a los equipos de ${group.name}?`)
                    )
                      return;
                    await api.put(`/dlp/groups/${group.id}/policy`, {
                      expectedRevision: policy.revision,
                      scope: policy.scope,
                      draftRevision: policy.draftRevision,
                      inherit: true,
                    });
                    onScope(null);
                  })
                }
              >
                Volver a heredar la base
              </button>
            )}
            {policy && canConfigure && (
              <button
                disabled={groupBusy}
                onClick={() =>
                  void changeGroup(async () => {
                    if (!validatePolicy()) return;
                    const draft = {
                      enabledRuleIds: rules,
                      fingerprintsSha256: parsed.values,
                      quarantineExactFingerprints,
                      usbControl,
                      egressProtection: normalizeEgressProtection(egressProtection),
                    };
                    const result = await api.put<{ draftRevision: number }>(
                      `/dlp/groups/${group.id}/draft`,
                      {
                        ...draft,
                        expectedRevision: policy.draftRevision,
                        policyVersion: nextVersion(policy.policyVersion),
                      },
                    );
                    setPolicy({ ...policy, draftRevision: result.draftRevision, draft });
                  })
                }
              >
                Guardar borrador
              </button>
            )}
            {policy?.draft && canConfigure && (
              <button
                onClick={() => {
                  const d = policy.draft!;
                  setRules([...d.enabledRuleIds]);
                  setFingerprintsText(d.fingerprintsSha256.join('\n'));
                  setQuarantineExactFingerprints(d.quarantineExactFingerprints);
                  setUsbControl(d.usbControl);
                  setEgressProtection(d.egressProtection ?? NO_EGRESS_PROTECTION);
                }}
              >
                Recuperar borrador
              </button>
            )}
            {!!policy?.history?.length && (
              <details>
                <summary>Historial de publicaciones</summary>
                <ul>
                  {policy.history.map((h) => (
                    <li key={h.generation}>
                      Revisión {h.generation} · {h.inherited ? 'Base' : 'Propia'} · {h.publishedBy}{' '}
                      · <Timestamp iso={h.publishedAt} />
                      {canConfigure && !h.inherited && (
                        <button
                          onClick={() =>
                            void changeGroup(async () => {
                              const { document: d } = await api.get<{ document: DlpPolicy }>(
                                `/dlp/groups/${group.id}/publications/${h.generation}`,
                              );
                              setRules([...d.enabledRuleIds]);
                              setFingerprintsText(d.fingerprintsSha256.join('\n'));
                              setQuarantineExactFingerprints(d.quarantineExactFingerprints);
                              setUsbControl(d.usbControl);
                              setEgressProtection(d.egressProtection ?? NO_EGRESS_PROTECTION);
                            })
                          }
                        >
                          Cargar revisión en el editor
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </section>
        )}
        {section === 'Grupos' && creatingGroup && (
          <DlpGroupWizard
            groups={groups}
            endpoints={endpoints}
            onCancel={() => setCreatingGroup(false)}
            onCreated={(item) => {
              setCreatingGroup(false);
              setCreatedName(item.name);
              setGroupSearch('');
              void changeGroup(async () => {});
            }}
          />
        )}
        {section === 'Grupos' && !creatingGroup && (
          <section className="b89Panel b89GroupIndex">
            {createdName && <EuiCallOut color="success" title={`Grupo ${createdName} creado`} />}
            <header>
              <h3>Grupos de política ({groups.length})</h3>
              {canConfigure && (
                <EuiButton
                  fill
                  onClick={() => {
                    setCreatedName('');
                    setCreatingGroup(true);
                  }}
                >
                  Crear grupo
                </EuiButton>
              )}
            </header>
            <EuiFieldText
              aria-label="Buscar grupos"
              placeholder="Buscar grupo por nombre"
              value={groupSearch}
              onChange={(e) => setGroupSearch(e.target.value)}
            />
            <div className="b89GroupIndex__table">
              <table>
                <thead>
                  <tr>
                    <th>Grupo</th>
                    <th>Política</th>
                    <th>Equipos activos</th>
                    <th>Acciones</th>
                  </tr>
                </thead>
                <tbody>
                  {!groupSearch && (
                    <tr>
                      <td>Sin asignar</td>
                      <td>Base</td>
                      <td>{endpoints?.filter((e) => !e.groupId && !e.revokedAt).length ?? '—'}</td>
                      <td>
                        <EuiButtonEmpty size="xs" onClick={() => setSection('Política')}>
                          Ver política base
                        </EuiButtonEmpty>
                      </td>
                    </tr>
                  )}
                  {groups
                    .filter((item) =>
                      item.name.toLowerCase().includes(groupSearch.trim().toLowerCase()),
                    )
                    .map((item) => (
                      <tr key={item.id}>
                        <td>
                          <button className="b89LinkButton" onClick={() => onScope(item)}>
                            {item.name}
                          </button>
                        </td>
                        <td>{item.inherited ? 'Hereda la base' : 'Política propia'}</td>
                        <td>
                          {endpoints?.filter((e) => e.groupId === item.id && !e.revokedAt).length ??
                            '—'}
                        </td>
                        <td>
                          {canConfigure && (
                            <>
                              <button
                                disabled={groupBusy}
                                onClick={() =>
                                  void changeGroup(async () => {
                                    const name = window
                                      .prompt('Nombre del grupo', item.name)
                                      ?.trim();
                                    if (!name || name === item.name) return;
                                    await api.put(`/dlp/groups/${item.id}`, {
                                      name,
                                      archive: false,
                                      expectedRevision: item.metadataRevision,
                                    });
                                  })
                                }
                              >
                                Renombrar
                              </button>
                              <button
                                disabled={
                                  groupBusy ||
                                  endpoints?.some((e) => e.groupId === item.id && !e.revokedAt)
                                }
                                onClick={() =>
                                  void changeGroup(async () => {
                                    if (!window.confirm(`¿Archivar ${item.name}?`)) return;
                                    await api.put(`/dlp/groups/${item.id}`, {
                                      name: item.name,
                                      archive: true,
                                      expectedRevision: item.metadataRevision,
                                    });
                                  })
                                }
                              >
                                Archivar
                              </button>
                            </>
                          )}
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
            {groupSearch &&
              !groups.some((g) =>
                g.name.toLowerCase().includes(groupSearch.trim().toLowerCase()),
              ) && <p>Ningún grupo coincide con la búsqueda.</p>}
            {canConfigure && (
              <fieldset disabled={groupBusy}>
                <legend>Mover equipo</legend>
                <label>
                  Equipos (hasta 100){' '}
                  <select
                    multiple
                    value={moveIds}
                    onChange={(e) =>
                      setMoveIds(Array.from(e.target.selectedOptions, (option) => option.value))
                    }
                  >
                    {endpoints
                      ?.filter((e) => !e.revokedAt)
                      .map((e) => (
                        <option key={e.id} value={e.id}>
                          {e.hostname ?? e.id} ·{' '}
                          {groups.find((g) => g.id === e.groupId)?.name ?? 'Sin asignar'}
                        </option>
                      ))}
                  </select>
                </label>
                <label>
                  Destino{' '}
                  <select value={destination} onChange={(e) => setDestination(e.target.value)}>
                    <option value="">Sin asignar (base)</option>
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </label>
                <button
                  disabled={!moveIds.length || moveIds.length > 100}
                  onClick={() =>
                    void changeGroup(async () => {
                      const members = (endpoints ?? []).filter(
                        (e) => moveIds.includes(e.id) && (e.groupId ?? '') !== destination,
                      );
                      if (
                        !members.length ||
                        !window.confirm(
                          `¿Mover ${members.length} equipos a ${groups.find((g) => g.id === destination)?.name ?? 'Sin asignar'}?\n${members.map((e) => e.hostname).join(', ')}`,
                        )
                      )
                        return;
                      await api.post('/dlp/groups/move', {
                        groupId: destination || null,
                        members: members.map((e) => ({
                          id: e.id,
                          expectedRevision: e.assignmentRevision ?? 0,
                        })),
                      });
                      setMoveIds([]);
                    })
                  }
                >
                  Confirmar traslado
                </button>
              </fieldset>
            )}
          </section>
        )}
        <div hidden={section === 'Grupos' || section === 'Política' || section === 'Instalación'}>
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
          {canConfigure && <InstallerDownloads api={api} />}
        </div>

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
            <label>
              Grupo del equipo al conectar{' '}
              <select
                value={destination}
                disabled={wizard.step !== 'closed'}
                onChange={(e) => setDestination(e.target.value)}
              >
                <option value="">Sin asignar (base)</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            </label>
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
            releases={releases}
            endpoints={endpoints}
            policyRevision={policy?.revision ?? null}
            usbMode={policy ? usbModeOf(policy.usbControl) : 'off'}
            encrypts={policy?.egressProtection?.mode === 'egress'}
            canConfigure={canConfigure}
            now={now}
            onRevoke={setRevokeTarget}
            onConnect={openWizard}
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
                  quarantineExactFingerprints={quarantineExactFingerprints}
                  canConfigure={canConfigure}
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
                {canConfigure && (
                  <SaveBar
                    diff={diff}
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
