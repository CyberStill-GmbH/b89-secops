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
  DLP_EGRESS_ACTION_LABEL,
  DLP_EGRESS_ZONE_LABEL,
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
          {evidence.fileName && (
            <>
              <strong data-b89-no-translate="">{evidence.fileName}</strong>
              <br />
            </>
          )}
          {evidence.filePath && (
            <>
              <Mono>{evidence.filePath}</Mono>
              <br />
            </>
          )}
          {[evidence.extension ? `Extensión ${evidence.extension}` : 'Extensión desconocida', size]
            .filter(Boolean)
            .join(' · ')}
          {!evidence.filePath && (
            <>
              <br />
              <span className="b89Muted">Agente anterior a RabbitDLP 1.4.1: no informa la ruta del archivo.</span>
            </>
          )}
        </dd>
        {evidence.egressZone && (
          <>
            <dt>Salida del equipo</dt>
            <dd>
              <strong>{DLP_EGRESS_ZONE_LABEL[evidence.egressZone] ?? evidence.egressZone}</strong>
              {' · '}
              {evidence.egressAction ? DLP_EGRESS_ACTION_LABEL[evidence.egressAction] ?? evidence.egressAction : 'Acción no informada'}
              {evidence.fileOwner && (
                <>
                  <br />
                  Dueño del archivo: <Mono>{evidence.fileOwner}</Mono>
                </>
              )}
            </dd>
          </>
        )}
        {evidence.matchExcerpt && (
          <>
            <dt>Coincidencia{evidence.matchLine !== null ? ` (línea ${evidence.matchLine})` : ''}</dt>
            <dd>
              <code className="b89DlpExcerpt" data-b89-no-translate="">{evidence.matchExcerpt}</code>
              <br />
              <span className="b89Muted">El dato sensible se muestra enmascarado.</span>
            </dd>
          </>
        )}
        {evidence.secretFingerprints.length > 0 && (
          <>
            <dt>Huella del secreto</dt>
            <dd>
              <Mono>{evidence.secretFingerprints[0]}</Mono>
              {evidence.secretFingerprints.length > 1 && (
                <span className="b89Muted"> y {evidence.secretFingerprints.length - 1} más en el mismo archivo</span>
              )}
              <br />
              <span className="b89Muted">
                No revela el valor: el mismo secreto en otro archivo del equipo tiene la misma huella.
              </span>
            </dd>
          </>
        )}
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
