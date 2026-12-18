/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * El panel muestra EDM, shingling y OCR apagados por defecto, y el encendido explícito
 * queda visible. El marcado no incluye identificadores, rutas ni texto de documento.
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  DISABLED_DETECTION_DEPTH,
  DetectionDepthPanel,
  describeDetectionDepthChange,
  detectionDepthOf,
  sameDetectionDepth,
} from './dlp_detectors';

const noop = () => undefined;

describe('detectores de profundidad en la consola', () => {
  it('la ausencia de política equivale a los tres apagados', () => {
    expect(detectionDepthOf(undefined)).toEqual(DISABLED_DETECTION_DEPTH);
    expect(detectionDepthOf(null)).toEqual(DISABLED_DETECTION_DEPTH);
    expect(sameDetectionDepth(DISABLED_DETECTION_DEPTH, detectionDepthOf(undefined))).toBe(true);
  });

  it('el panel nombra los tres detectores y los deja apagados', () => {
    const markup = renderToStaticMarkup(
      <DetectionDepthPanel value={DISABLED_DETECTION_DEPTH} canConfigure onChange={noop} />,
    );
    expect(markup).toContain('Detectores de profundidad');
    expect(markup).toContain('Coincidencia exacta de identificadores (EDM)');
    expect(markup).toContain('Similitud de documentos editados');
    expect(markup).toContain('Lectura de imágenes y PDF escaneados (OCR)');
    expect(markup).toContain('0 de 3 activos');
    expect(markup).not.toMatch(/checked=""/u);
    expect(markup).not.toMatch(/CUST-|\/home\/|contenido del documento/u);
  });

  it('un encendido explícito se ve en el panel y en el resumen de cambios', () => {
    const enabled = {
      edm: { enabled: true },
      shingling: { enabled: false },
      ocr: { enabled: false },
    };
    const markup = renderToStaticMarkup(
      <DetectionDepthPanel value={enabled} canConfigure onChange={noop} />,
    );
    expect(markup).toContain('1 de 3 activos');
    expect(markup).toMatch(/checked=""/u);
    expect(describeDetectionDepthChange(DISABLED_DETECTION_DEPTH, enabled)).toEqual([
      'Activa: Coincidencia exacta de identificadores (EDM)',
    ]);
  });

  it('solo lectura: interruptores deshabilitados', () => {
    const markup = renderToStaticMarkup(
      <DetectionDepthPanel value={DISABLED_DETECTION_DEPTH} canConfigure={false} onChange={noop} />,
    );
    expect(markup).toContain('disabled=""');
  });
});
