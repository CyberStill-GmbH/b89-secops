/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Instalar RabbitDLP» (docs/33). Un instalador autorizado por sistema que sirve para varios
 * equipos: se elige el sistema, cuántos equipos y cuánto tiempo vale la autorización, y la descarga
 * empieza al instante en el gestor del navegador. Debajo, las autorizaciones emitidas con su uso y
 * la opción de revocarlas, y las descargas por arquitectura para despliegues manuales.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { EuiButton, EuiButtonEmpty } from '@elastic/eui';

import type { B89ApiClient } from '../api/client';
import type { DlpInstallerArtifact, DlpProvisioningKey, DlpProvisioningTarget } from '../api/dlp';
import {
  downloadDlpProvisionedInstaller,
  getDlpInstallerArtifacts,
  listDlpProvisioningKeys,
  revokeDlpProvisioningKey,
  startBrowserDownload,
} from '../api/dlp';
import {
  ENROLLMENT_LIMIT_OPTIONS,
  formatBytes,
  INSTALLER_CHOICES,
  provisioningKeyLabel,
  PROVISIONING_TTL_OPTIONS,
  suggestedInstaller,
} from './dlp_model';
import { ErrorCallout, Mono, Timestamp } from './primitives';

const MANUAL_GROUPS: readonly {
  readonly platform: string;
  readonly label: string;
  readonly options: readonly (readonly [string, string])[];
}[] = [
  {
    platform: 'windows',
    label: 'Windows',
    options: [
      ['x64', '64 bits'],
      ['arm64', 'ARM64'],
    ],
  },
  {
    platform: 'macos',
    label: 'macOS',
    options: [
      ['arm64', 'Apple Silicon'],
      ['x64', 'Intel'],
    ],
  },
  {
    platform: 'linux',
    label: 'Linux',
    options: [
      ['x64', '64 bits'],
      ['arm64', 'ARM64'],
    ],
  },
];

/** Iconos propios y neutros por sistema (sin logotipos de terceros). */
function OsGlyph({ os }: { os: 'windows' | 'macos' | 'linux' }) {
  const common = { width: 28, height: 28, viewBox: '0 0 28 28', 'aria-hidden': true as const };
  if (os === 'windows') {
    return (
      <svg {...common}>
        <rect x="4" y="4" width="9" height="9" rx="1.5" fill="currentColor" />
        <rect x="15" y="4" width="9" height="9" rx="1.5" fill="currentColor" opacity="0.8" />
        <rect x="4" y="15" width="9" height="9" rx="1.5" fill="currentColor" opacity="0.8" />
        <rect x="15" y="15" width="9" height="9" rx="1.5" fill="currentColor" opacity="0.6" />
      </svg>
    );
  }
  if (os === 'macos') {
    return (
      <svg {...common}>
        <rect
          x="5"
          y="6"
          width="18"
          height="12"
          rx="2"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
        />
        <path d="M3 21h22" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <rect
        x="4"
        y="5"
        width="20"
        height="18"
        rx="2.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
      />
      <path
        d="M8 11l3 3-3 3M13 17h6"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

interface Issued {
  readonly id: string;
  readonly filename: string;
  readonly sha256: string;
  readonly size: number;
  readonly expiresAt: string;
  readonly maxEnrollments: number;
  readonly label: string;
}

export function InstallerDownloads({ api, basePath }: { api: B89ApiClient; basePath: string }) {
  const suggested = useMemo(
    () =>
      suggestedInstaller(
        typeof navigator === 'undefined'
          ? {}
          : (navigator as Navigator & { userAgentData?: { platform?: string } }),
      ),
    [],
  );
  const [target, setTarget] = useState<DlpProvisioningTarget>(suggested);
  const [maxEnrollments, setMaxEnrollments] = useState(50);
  const [ttlHours, setTtlHours] = useState(24);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [issued, setIssued] = useState<Issued | null>(null);
  const [artifacts, setArtifacts] = useState<{
    version: string | null;
    items: readonly DlpInstallerArtifact[];
  } | null>(null);
  const [keys, setKeys] = useState<readonly DlpProvisioningKey[] | null>(null);
  const [revoking, setRevoking] = useState<string | null>(null);

  const refreshKeys = useCallback(() => {
    listDlpProvisioningKeys(api)
      .then(setKeys)
      .catch(() => setKeys([]));
  }, [api]);

  useEffect(() => {
    getDlpInstallerArtifacts(api)
      .then(setArtifacts)
      .catch(() => setArtifacts({ version: null, items: [] }));
    refreshKeys();
  }, [api, refreshKeys]);

  const artifactOf = (choice: DlpProvisioningTarget) =>
    artifacts?.items.find((item) => item.target === choice);
  const choice = INSTALLER_CHOICES.find((item) => item.target === target) ?? INSTALLER_CHOICES[0]!;
  const selected = artifactOf(target);
  const unavailable = artifacts !== null && !selected?.accepted;

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await downloadDlpProvisionedInstaller(api, target, ttlHours, maxEnrollments);
      startBrowserDownload(api, result.downloadPath, result.filename);
      setIssued({
        id: result.provisioningId,
        filename: result.filename,
        sha256: result.sha256,
        size: result.size,
        expiresAt: result.expiresAt,
        maxEnrollments: result.maxEnrollments,
        label: choice.label,
      });
      refreshKeys();
    } catch (reason) {
      setError(reason);
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (id: string) => {
    setRevoking(id);
    setError(null);
    try {
      await revokeDlpProvisioningKey(api, id);
      refreshKeys();
    } catch (reason) {
      setError(reason);
    } finally {
      setRevoking(null);
    }
  };

  const visibleKeys = (keys ?? []).slice(0, 8);

  return (
    <section className="b89Install" aria-labelledby="b89-install-title">
      <header className="b89Install__hero">
        <div className="b89Install__heroText">
          <span className="b89Install__eyebrow">
            <img src={`${basePath}/ui/b89/b89-mark-gradient.png`} alt="" width={20} height={20} />
            RabbitDLP{artifacts?.version ? ` ${artifacts.version}` : ''} · B89
          </span>
          <h2 id="b89-install-title">Protege tus equipos en un clic</h2>
          <p>
            Descarga un instalador ya autorizado y ábrelo en cada equipo. Se conecta solo, entra con
            la política base en modo detección y te avisa por Teams.
          </p>
          <ul className="b89Install__facts">
            <li>Sin claves que copiar</li>
            <li>Un archivo para x64 y ARM64</li>
            <li>Cada equipo con su propia credencial</li>
          </ul>
        </div>
        <img
          className="b89Install__art"
          src={`${basePath}/ui/b89/b89_login_hero.webp`}
          alt=""
          loading="lazy"
          decoding="async"
        />
      </header>

      {error ? <ErrorCallout error={error} /> : null}

      <div className="b89Install__steps">
        <div className="b89Install__step">
          <span className="b89Install__stepNumber">1</span>
          <div className="b89Install__stepBody">
            <h3>Sistema</h3>
            <div className="b89Install__osGrid" role="radiogroup" aria-label="Sistema del equipo">
              {INSTALLER_CHOICES.map((item) => {
                const artifact = artifactOf(item.target);
                const off = artifacts !== null && !artifact?.accepted;
                return (
                  <button
                    key={item.target}
                    type="button"
                    role="radio"
                    aria-checked={item.target === target}
                    className="b89Install__os"
                    data-selected={item.target === target ? 'true' : undefined}
                    disabled={off}
                    onClick={() => setTarget(item.target)}
                  >
                    <OsGlyph os={item.target as 'windows' | 'macos' | 'linux'} />
                    <span className="b89Install__osName">{item.label}</span>
                    <span className="b89Install__osMeta">
                      {off
                        ? 'No disponible'
                        : `${item.kind} · ${formatBytes(artifact?.size ?? null)}`}
                    </span>
                    {item.target === suggested && (
                      <span className="b89Install__pill">Este equipo</span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        <div className="b89Install__step">
          <span className="b89Install__stepNumber">2</span>
          <div className="b89Install__stepBody">
            <h3>Alcance de la autorización</h3>
            <div className="b89Install__choices">
              <fieldset>
                <legend>Equipos que puede instalar</legend>
                <div className="b89Install__segmented">
                  {ENROLLMENT_LIMIT_OPTIONS.map((value) => (
                    <button
                      key={value}
                      type="button"
                      aria-pressed={maxEnrollments === value}
                      onClick={() => setMaxEnrollments(value)}
                    >
                      {value === 1 ? '1 equipo' : `${value}`}
                    </button>
                  ))}
                </div>
              </fieldset>
              <fieldset>
                <legend>Vale durante</legend>
                <div className="b89Install__segmented">
                  {PROVISIONING_TTL_OPTIONS.map((option) => (
                    <button
                      key={option.hours}
                      type="button"
                      aria-pressed={ttlHours === option.hours}
                      onClick={() => setTtlHours(option.hours)}
                    >
                      {option.label}
                    </button>
                  ))}
                </div>
              </fieldset>
            </div>
          </div>
        </div>

        <div className="b89Install__step b89Install__step--action">
          <span className="b89Install__stepNumber">3</span>
          <div className="b89Install__stepBody">
            <h3>Descargar</h3>
            <EuiButton
              fill
              size="m"
              iconType="download"
              className="b89Install__download"
              isLoading={busy}
              isDisabled={busy || unavailable}
              onClick={() => void download()}
            >
              Descargar para {choice.label}
            </EuiButton>
            <p className="b89Install__hint">
              {maxEnrollments === 1
                ? 'Sirve para 1 equipo'
                : `Sirve para hasta ${maxEnrollments} equipos`}{' '}
              · {PROVISIONING_TTL_OPTIONS.find((option) => option.hours === ttlHours)?.label}.
              Guárdalo en un lugar interno: quien lo tenga puede conectar equipos hasta que lo
              revoques.
            </p>
          </div>
        </div>
      </div>

      {issued && (
        <div className="b89Install__issued" role="status">
          <div className="b89Install__issuedHead">
            <span className="b89Install__check" aria-hidden="true">
              ✓
            </span>
            <div>
              <strong>Descarga iniciada · {issued.label}</strong>
              <span>
                Hasta {issued.maxEnrollments} {issued.maxEnrollments === 1 ? 'equipo' : 'equipos'} ·
                vence <Timestamp iso={issued.expiresAt} focusable={false} />
              </span>
            </div>
            <EuiButtonEmpty
              size="s"
              color="danger"
              isLoading={revoking === issued.id}
              onClick={() => void revoke(issued.id)}
            >
              Revocar
            </EuiButtonEmpty>
          </div>
          <dl className="b89Install__issuedMeta">
            <div>
              <dt>Tamaño</dt>
              <dd>{formatBytes(issued.size)}</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd>
                <Mono>{issued.sha256}</Mono>
              </dd>
            </div>
          </dl>
        </div>
      )}

      <div className="b89Install__keys">
        <div className="b89Install__keysHead">
          <h3>Instaladores emitidos</h3>
          <span>
            {keys === null
              ? 'Cargando…'
              : `${keys.filter((key) => key.state === 'active').length} activos`}
          </span>
        </div>
        {keys !== null && visibleKeys.length === 0 ? (
          <p className="b89Install__empty">Aún no has descargado instaladores autorizados.</p>
        ) : (
          <ul className="b89Install__keyList">
            {visibleKeys.map((key) => {
              const label = provisioningKeyLabel(key);
              const percent = Math.min(
                100,
                Math.round((key.enrollments / key.maxEnrollments) * 100),
              );
              return (
                <li key={key.id} data-state={key.state}>
                  <span className="b89Install__keyOs">
                    {INSTALLER_CHOICES.find((item) => item.target === key.target)?.label ??
                      key.target}
                  </span>
                  <span
                    className="b89Install__usage"
                    aria-label={`${key.enrollments} de ${key.maxEnrollments} equipos`}
                  >
                    <span className="b89Install__usageBar">
                      <span style={{ width: `${percent}%` }} />
                    </span>
                    <span>
                      {key.enrollments}/{key.maxEnrollments} equipos
                    </span>
                  </span>
                  <span className={`b89Install__state b89Install__state--${key.state}`}>
                    {label}
                  </span>
                  <span className="b89Install__keyDate">
                    {key.state === 'active' ? 'Vence ' : ''}
                    <Timestamp
                      iso={key.state === 'revoked' && key.revokedAt ? key.revokedAt : key.expiresAt}
                      focusable={false}
                    />
                  </span>
                  {key.state === 'active' ? (
                    <EuiButtonEmpty
                      size="xs"
                      color="danger"
                      isLoading={revoking === key.id}
                      onClick={() => void revoke(key.id)}
                    >
                      Revocar
                    </EuiButtonEmpty>
                  ) : (
                    <span />
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <details className="b89Install__manual">
        <summary>Descargas por arquitectura (con clave de la consola)</summary>
        <p>
          Para despliegues manuales: piden la URL de B89 y una clave de «Conectar un equipo». Si
          RabbitDLP ya está instalado, cualquier instalador lo actualiza y conserva su conexión.
        </p>
        <div className="b89Install__manualGrid">
          {MANUAL_GROUPS.map((group) => (
            <div key={group.platform}>
              <strong>{group.label}</strong>
              {group.options.map(([arch, label]) => (
                <EuiButtonEmpty
                  key={arch}
                  size="xs"
                  iconType="download"
                  onClick={() =>
                    startBrowserDownload(api, `/dlp/installers/${group.platform}-${arch}`)
                  }
                >
                  {label}
                </EuiButtonEmpty>
              ))}
            </div>
          ))}
        </div>
      </details>
    </section>
  );
}
