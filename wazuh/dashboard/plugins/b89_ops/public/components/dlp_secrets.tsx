/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Secretos encontrados» de un equipo (docs/33): un renglón por secreto distinto, agrupado por la
 * huella no reversible que calcula RabbitDLP. Muestra el tipo de dato, el extracto enmascarado, en
 * qué archivos apareció, primera y última vez y si salió del equipo. Nunca el valor en claro.
 */

import React, { useEffect, useState } from 'react';
import { EuiLoadingContent } from '@elastic/eui';

import type { DlpSecret, DlpSecretInventory, DlpSecretsWindow } from '../../common/dlp_secrets';
import { DLP_SECRET_FILES_LISTED, shortDlpFingerprint } from '../../common/dlp_secrets';
import { DLP_EGRESS_ZONE_LABEL } from '../../common/dlp_evidence';
import { getDlpSecretInventory } from '../api/dlp';
import { detectorLabel } from './dlp_model';
import { Mono, Timestamp } from './primitives';

const ZONE_LABEL: Readonly<Record<string, string>> = {
  ...DLP_EGRESS_ZONE_LABEL,
  clipboard: 'portapapeles',
  removable: 'memoria USB',
  salida: 'salida del equipo',
};

function SecretRow({ secret }: { secret: DlpSecret }) {
  const what = secret.detectors.length ? secret.detectors.map(detectorLabel).join(', ') : 'Tipo desconocido';
  return (
    <tr data-level={secret.egressZones.length ? 'high' : undefined}>
      <td>
        {secret.fingerprint ? (
          <Mono>{shortDlpFingerprint(secret.fingerprint)}</Mono>
        ) : (
          <span className="b89Investigate__muted">agente anterior, sin huella</span>
        )}
      </td>
      <td>{what}</td>
      <td className="b89Investigate__excerptCell" data-b89-no-translate="">
        {secret.maskedExcerpt ? <code>{secret.maskedExcerpt}</code> : <span className="b89Investigate__muted">—</span>}
      </td>
      <td className="b89Investigate__fileCell">
        <strong>
          {secret.fileCount === 1 ? '1 archivo' : `${secret.fileCount.toLocaleString('es-PE')} archivos`}
        </strong>
        {secret.files.map((file) => (
          <small key={`${file.path ?? file.name}`} data-b89-no-translate="" title={file.path ?? undefined}>
            {file.path ?? file.name ?? 'Sin ruta'}
          </small>
        ))}
        {secret.fileCount > DLP_SECRET_FILES_LISTED && (
          <small className="b89Investigate__muted">y {secret.fileCount - secret.files.length} más</small>
        )}
      </td>
      <td><Timestamp iso={secret.firstSeen} focusable={false} /></td>
      <td><Timestamp iso={secret.lastSeen} focusable={false} /></td>
      <td>
        {secret.egressZones.length
          ? <strong>Sí: {secret.egressZones.map((zone) => ZONE_LABEL[zone] ?? zone).join(', ')}</strong>
          : 'No'}
      </td>
    </tr>
  );
}

export function DlpSecretsPanel({
  basePath,
  host,
  window,
}: {
  basePath: string;
  host: string;
  window: DlpSecretsWindow;
}) {
  const [inventory, setInventory] = useState<DlpSecretInventory | null>(null);

  useEffect(() => {
    let alive = true;
    setInventory(null);
    void getDlpSecretInventory(basePath, { host, window }).then((result) => {
      if (alive) setInventory(result);
    });
    return () => {
      alive = false;
    };
  }, [basePath, host, window]);

  return <DlpSecretsContent host={host} inventory={inventory} />;
}

/** Contenido del panel; separado del efecto de carga para poder probarlo sin red. */
export function DlpSecretsContent({ host, inventory }: { host: string; inventory: DlpSecretInventory | null }) {
  return (
    <section className="b89Investigate__results" aria-label={`Secretos encontrados en ${host}`}>
      <div className="b89Investigate__resultsHead">
        <h3>Secretos encontrados</h3>
        <span data-b89-no-translate="">{host}</span>
      </div>
      {inventory === null ? (
        <EuiLoadingContent lines={3} />
      ) : inventory.readable !== 'ok' ? (
        <p className="b89Investigate__notice" role="alert">
          {inventory.readable === 'forbidden'
            ? 'Tu cuenta no puede leer las alertas del SIEM.'
            : 'No se pudo armar el inventario de secretos. Vuelve a intentarlo en unos segundos.'}
        </p>
      ) : inventory.secrets.length === 0 ? (
        <p className="b89Investigate__empty">Este equipo no tiene hallazgos en el periodo elegido.</p>
      ) : (
        <>
          <p className="b89Investigate__note">
            Un renglón por secreto distinto: el mismo valor en varios archivos comparte huella y se cuenta una
            sola vez. La huella no permite recuperar el valor; el extracto va enmascarado.
            {inventory.truncated &&
              ` Se agruparon los ${inventory.scanned.toLocaleString('es-PE')} hallazgos más recientes de ${inventory.total.toLocaleString('es-PE')}: la primera vez vista puede ser anterior.`}
          </p>
          <div className="b89TableScroll">
            <table className="b89Investigate__table">
              <thead>
                <tr>
                  <th scope="col">Huella</th>
                  <th scope="col">Tipo de dato</th>
                  <th scope="col">Evidencia</th>
                  <th scope="col">Archivos</th>
                  <th scope="col">Primera vez</th>
                  <th scope="col">Última vez</th>
                  <th scope="col">Salió del equipo</th>
                </tr>
              </thead>
              <tbody>
                {inventory.secrets.map((secret) => (
                  <SecretRow key={secret.key} secret={secret} />
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
