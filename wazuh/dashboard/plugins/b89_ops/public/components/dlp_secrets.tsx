/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Secretos encontrados» de un equipo (docs/33): un renglón por secreto distinto, agrupado por la
 * huella no reversible que calcula RabbitDLP. Muestra el tipo de credencial, su formato y
 * proveedor, el extracto enmascarado, en qué archivos apareció, primera y última vez y si salió del
 * equipo; debajo, un renglón por archivo con todos sus secretos. Los archivos de entorno (`.env`)
 * se marcan «inventariado, no alerta» (docs/10 · N22). Nunca el valor en claro.
 */

import React, { useEffect, useState } from 'react';
import { EuiLoadingContent } from '@elastic/eui';

import type {
  DlpSecret,
  DlpSecretFileGroup,
  DlpSecretInventory,
  DlpSecretsWindow,
} from '../../common/dlp_secrets';
import { DLP_SECRET_FILES_LISTED, dlpSecretType, shortDlpFingerprint } from '../../common/dlp_secrets';
import { DLP_EGRESS_ZONE_LABEL } from '../../common/dlp_evidence';
import { getDlpSecretInventory } from '../api/dlp';
import { Mono, Timestamp } from './primitives';

const ZONE_LABEL: Readonly<Record<string, string>> = {
  ...DLP_EGRESS_ZONE_LABEL,
  clipboard: 'portapapeles',
  removable: 'memoria USB',
  salida: 'salida del equipo',
};

const ENV_NOTE = 'inventariado, no alerta';

/** Tipo, formato y proveedor de cada detector del secreto (sin repetir). */
function SecretTypeCell({ detectors }: { detectors: readonly string[] }) {
  const ids: ReadonlyArray<string | null> = detectors.length ? detectors : [null];
  const types = ids.map((id) => dlpSecretType(id));
  return (
    <td className="b89Investigate__fileCell">
      {types.map((type) => (
        <React.Fragment key={type.type}>
          <strong>{type.type}</strong>
          <small>Formato: {type.format}</small>
          <small className="b89Investigate__muted">Proveedor: {type.provider}</small>
        </React.Fragment>
      ))}
    </td>
  );
}

function SecretRow({ secret }: { secret: DlpSecret }) {
  return (
    <tr data-level={secret.egressZones.length ? 'high' : undefined}>
      <td>
        {secret.fingerprint ? (
          <Mono>{shortDlpFingerprint(secret.fingerprint)}</Mono>
        ) : (
          <span className="b89Investigate__muted">agente anterior, sin huella</span>
        )}
      </td>
      <SecretTypeCell detectors={secret.detectors} />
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
            {file.envFile && <span className="b89Investigate__muted"> ({ENV_NOTE})</span>}
          </small>
        ))}
        {secret.onlyInEnvFiles && <small className="b89Investigate__muted">Solo en archivos de entorno: {ENV_NOTE}.</small>}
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

function FileRow({ file, secrets }: { file: DlpSecretFileGroup; secrets: ReadonlyMap<string, DlpSecret> }) {
  const listed = file.secretKeys.map((key) => secrets.get(key)).filter((secret): secret is DlpSecret => !!secret);
  return (
    <tr>
      <td className="b89Investigate__fileCell" data-b89-no-translate="">
        <strong title={file.path ?? undefined}>{file.name ?? file.path ?? 'Sin ruta'}</strong>
        {file.path && <small>{file.path}</small>}
      </td>
      <td>
        {file.envFile ? (
          <span className="b89Investigate__muted">Archivo de entorno: {ENV_NOTE}</span>
        ) : (
          'Alerta una vez si trae un secreto nuevo para el equipo'
        )}
      </td>
      <td className="b89Investigate__fileCell">
        <strong>{file.secretCount === 1 ? '1 secreto' : `${file.secretCount.toLocaleString('es-PE')} secretos`}</strong>
        {listed.map((secret) => (
          <small key={secret.key}>
            {secret.detectors.map((detector) => dlpSecretType(detector).type).join(', ') || 'Tipo desconocido'}
            {' · '}
            {secret.fingerprint ? <Mono>{shortDlpFingerprint(secret.fingerprint)}</Mono> : 'sin huella'}
            {secret.maskedExcerpt && (
              <>
                {' · '}
                <code data-b89-no-translate="">{secret.maskedExcerpt}</code>
              </>
            )}
          </small>
        ))}
      </td>
      <td><Timestamp iso={file.firstSeen} focusable={false} /></td>
      <td><Timestamp iso={file.lastSeen} focusable={false} /></td>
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
  const secretsByKey = new Map((inventory?.secrets ?? []).map((secret) => [secret.key, secret]));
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
                  <th scope="col">Tipo, formato y proveedor</th>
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
          {inventory.files.length > 0 && (
            <>
              <div className="b89Investigate__resultsHead">
                <h3>Por archivo</h3>
                <span>
                  {inventory.fileTotal === 1 ? '1 archivo' : `${inventory.fileTotal.toLocaleString('es-PE')} archivos`}
                </span>
              </div>
              <p className="b89Investigate__note">
                Un renglón por archivo con todos sus secretos. El SOC abre una sola alerta por archivo y solo cuando
                trae un secreto que el equipo no tenía; los reescaneos no vuelven a alertar. Los archivos de entorno
                (.env, .env.*, *.env) se inventarían sin alerta; si su contenido sale del equipo, sí alerta.
              </p>
              <div className="b89TableScroll">
                <table className="b89Investigate__table">
                  <thead>
                    <tr>
                      <th scope="col">Archivo</th>
                      <th scope="col">Alerta</th>
                      <th scope="col">Secretos</th>
                      <th scope="col">Primera vez</th>
                      <th scope="col">Última vez</th>
                    </tr>
                  </thead>
                  <tbody>
                    {inventory.files.map((file) => (
                      <FileRow key={file.key} file={file} secrets={secretsByKey} />
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
