/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Qué encontró RabbitDLP»: el hallazgo de una alerta DLP (hallazgo o salida del equipo) en lenguaje claro, con los
 * datos que manda el agente (nunca el contenido ni la ruta del archivo), los primeros pasos y un
 * botón para pedir a Bunny el análisis o el informe.
 */

import React from 'react';
import { EuiButton, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiTitle } from '@elastic/eui';

import {
  DLP_FIRST_STEPS,
  dlpBunnyQuestion,
  DlpEvidence,
  formatDlpSize,
} from '../../common/dlp_evidence';
import { askBunny } from '../bunny_bridge';
import { Mono, Timestamp } from './primitives';

const KIND_TITLE: Readonly<Record<DlpEvidence['kind'], string>> = {
  sensitive: 'Dato sensible en un archivo',
  credential: 'Credencial guardada en un archivo',
  fingerprint: 'Copia de un documento protegido',
  encrypted: 'Archivo sensible cifrado al salir del equipo',
  plaintext: 'Archivo sensible salió SIN cifrar',
  unreadable: 'Salió un archivo imposible de revisar',
};

const KIND_COLOR: Readonly<Record<DlpEvidence['kind'], 'warning' | 'danger'>> = {
  sensitive: 'warning',
  credential: 'danger',
  fingerprint: 'danger',
  encrypted: 'warning',
  plaintext: 'danger',
  unreadable: 'warning',
};

export function DlpEvidencePanel({
  evidence,
  alert,
  basePath,
}: {
  evidence: DlpEvidence;
  alert?: { id: string; priority: string; occurredAt: string };
  basePath: string;
}) {
  const size = formatDlpSize(evidence.sizeBytes);
  const dlpHref = `${basePath}/app/b89-dlp`;
  return (
    <section className="b89DlpEvidence" aria-labelledby="b89DlpEvidenceTitle" data-test-subj="b89DlpEvidence">
      <EuiCallOut
        color={KIND_COLOR[evidence.kind]}
        iconType="document"
        title={<span id="b89DlpEvidenceTitle">{KIND_TITLE[evidence.kind]}: {evidence.what}</span>}
      >
        <p>{evidence.summary}</p>
      </EuiCallOut>
      <EuiSpacer size="m" />
      <EuiTitle size="xxs">
        <h3>Qué encontró RabbitDLP</h3>
      </EuiTitle>
      <EuiSpacer size="s" />
      <dl className="b89KeyValues">
        <dt>Tipo de dato</dt>
        <dd>
          {evidence.what}
          {evidence.detector && (
            <>
              {' '}
              <span className="b89Muted">
                (<Mono>{evidence.detector}</Mono>)
              </span>
            </>
          )}
        </dd>
        <dt>Equipo</dt>
        <dd>{evidence.endpoint ? <Mono>{evidence.endpoint}</Mono> : 'No informado'}</dd>
        <dt>Archivo</dt>
        <dd>
          {[evidence.extension ? `Extensión ${evidence.extension}` : 'Extensión desconocida', size]
            .filter(Boolean)
            .join(' · ')}
          <br />
          <span className="b89Muted">
            RabbitDLP no envía el nombre, la ruta ni el contenido del archivo.
          </span>
        </dd>
        {evidence.observedAt && (
          <>
            <dt>Visto en el equipo</dt>
            <dd>
              <Timestamp iso={evidence.observedAt} />
            </dd>
          </>
        )}
        {evidence.fileSha256 && (
          <>
            <dt>Huella del archivo (SHA-256)</dt>
            <dd>
              <Mono>{evidence.fileSha256}</Mono>
              <br />
              <span className="b89Muted">
                Sirve para encontrar el mismo archivo en otros equipos.
              </span>
            </dd>
          </>
        )}
        {evidence.mitre.length > 0 && (
          <>
            <dt>MITRE ATT&amp;CK</dt>
            <dd>{evidence.mitre.join(', ')}</dd>
          </>
        )}
        {evidence.policySha256 && (
          <>
            <dt>Versión de la política</dt>
            <dd>
              <Mono>{evidence.policySha256.slice(0, 12)}</Mono>
            </dd>
          </>
        )}
      </dl>
      <EuiSpacer size="m" />
      <EuiTitle size="xxs">
        <h3>Primeros pasos</h3>
      </EuiTitle>
      <EuiText size="s">
        <ol>
          {DLP_FIRST_STEPS[evidence.kind].map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
      </EuiText>
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" responsive={false} wrap>
        {alert && (
          <EuiFlexItem grow={false}>
            <EuiButton
              size="s"
              iconType="discuss"
              onClick={() =>
                askBunny({
                  prompt: dlpBunnyQuestion(alert, evidence),
                  context: { alertId: alert.id },
                })
              }
              data-test-subj="b89DlpAskBunny"
            >
              Analizar con Bunny o pedir informe
            </EuiButton>
          </EuiFlexItem>
        )}
        <EuiFlexItem grow={false}>
          <EuiButton size="s" color="text" href={dlpHref} data-test-subj="b89DlpOpenEndpoints">
            Ver el equipo en DLP de endpoints
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
    </section>
  );
}
