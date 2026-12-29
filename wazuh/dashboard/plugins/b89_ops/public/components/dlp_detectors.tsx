/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Panel de detectores de profundidad: EDM, shingling y OCR. Se muestran siempre y nacen
 * apagados; el operador tiene que encenderlos a propósito. El panel no pide identificadores,
 * texto de documento ni rutas.
 */

import React from 'react';
import { EuiSwitch, EuiToolTip, EuiIcon } from '@elastic/eui';

export const DETECTION_DEPTH_IDS = ['edm', 'shingling', 'ocr'] as const;
export type DlpDetectionDepthId = (typeof DETECTION_DEPTH_IDS)[number];

export interface DlpDetectionDepth {
  readonly edm: { readonly enabled: boolean };
  readonly shingling: { readonly enabled: boolean };
  readonly ocr: { readonly enabled: boolean };
}

export const DISABLED_DETECTION_DEPTH: DlpDetectionDepth = {
  edm: { enabled: false },
  shingling: { enabled: false },
  ocr: { enabled: false },
};

export const DETECTION_DEPTH_DETECTORS: readonly {
  readonly id: DlpDetectionDepthId;
  readonly label: string;
  readonly hint: string;
}[] = [
  {
    id: 'edm',
    label: 'Coincidencia exacta de identificadores (EDM)',
    hint: 'Compara hashes con sal de identificadores de clientes. Dato personal: actívalo solo con aprobación de privacidad. Las alertas no llevan el identificador.',
  },
  {
    id: 'shingling',
    label: 'Similitud de documentos editados',
    hint: 'Reconoce copias parciales de un documento. No es la huella exacta. Las alertas no llevan el texto.',
  },
  {
    id: 'ocr',
    label: 'Lectura de imágenes y PDF escaneados (OCR)',
    hint: 'Queda apagado por el coste de CPU. Encenderlo no extrae texto mientras no haya un motor revisado. Las alertas no llevan el texto reconocido.',
  },
];

export function detectionDepthOf(value: DlpDetectionDepth | undefined | null): DlpDetectionDepth {
  if (!value) return DISABLED_DETECTION_DEPTH;
  return {
    edm: { enabled: value.edm?.enabled === true },
    shingling: { enabled: value.shingling?.enabled === true },
    ocr: { enabled: value.ocr?.enabled === true },
  };
}

export function sameDetectionDepth(left: DlpDetectionDepth, right: DlpDetectionDepth): boolean {
  return DETECTION_DEPTH_IDS.every((id) => left[id].enabled === right[id].enabled);
}

export function describeDetectionDepthChange(
  before: DlpDetectionDepth,
  after: DlpDetectionDepth,
): string[] {
  const enabled = DETECTION_DEPTH_DETECTORS.filter(
    (detector) => after[detector.id].enabled && !before[detector.id].enabled,
  ).map((detector) => detector.label);
  const disabled = DETECTION_DEPTH_DETECTORS.filter(
    (detector) => before[detector.id].enabled && !after[detector.id].enabled,
  ).map((detector) => detector.label);
  const lines: string[] = [];
  if (enabled.length) lines.push(`Activa: ${enabled.join(', ')}`);
  if (disabled.length) lines.push(`Desactiva: ${disabled.join(', ')}`);
  return lines;
}

export function DetectionDepthPanel({
  value,
  canConfigure,
  onChange,
}: {
  value: DlpDetectionDepth;
  canConfigure: boolean;
  onChange: (next: DlpDetectionDepth) => void;
}) {
  const active = DETECTION_DEPTH_IDS.filter((id) => value[id].enabled).length;
  return (
    <section className="b89Panel" aria-labelledby="b89-dlp-depth">
      <div className="b89Panel__header">
        <div>
          <h2 id="b89-dlp-depth">Detectores de profundidad</h2>
          <p className="b89Dlp__sub">
            EDM, similitud de documentos y OCR. Los tres están apagados hasta que los actives.
            Privacidad tiene que aceptar EDM antes de usarlo en una flota.
          </p>
        </div>
        <span className="b89Panel__meta">
          {active} de {DETECTION_DEPTH_IDS.length} activos
        </span>
      </div>
      <ul className="b89Dlp__rules">
        {DETECTION_DEPTH_DETECTORS.map((detector) => (
          <li className="b89Dlp__rule" key={detector.id}>
            <EuiSwitch
              compressed
              label={detector.label}
              checked={value[detector.id].enabled}
              disabled={!canConfigure}
              onChange={(event) =>
                onChange({
                  ...value,
                  [detector.id]: { enabled: event.target.checked },
                })
              }
            />
            <EuiToolTip
              content={
                <>
                  {detector.hint}
                  <br />
                  ID: {detector.id}
                </>
              }
            >
              <EuiIcon
                type="iInCircle"
                color="subdued"
                tabIndex={0}
                aria-label={`Más información sobre ${detector.label}`}
              />
            </EuiToolTip>
          </li>
        ))}
      </ul>
    </section>
  );
}
