/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { DlpPolicy } from '../api/dlp';
import { B89ApiError } from '../api/client';
import {
  confirmationMatches,
  protectionReductions,
  TypedConfirmModal,
  TypedConfirmModalView,
} from './dlp_confirm';
import type { TypedConfirmViewProps } from './dlp_confirm';
import { REDUCE_PHRASE, revokeConsequences } from './dlp_view';

const noop = () => undefined;
const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const POLICY: DlpPolicy = {
  revision: 3,
  policyVersion: '1.2.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
  fingerprintsSha256: [HASH_A, HASH_B],
  quarantineExactFingerprints: true,
  usbControl: {
    enabled: true,
    engine: 'windows-local',
    access: 'block',
    supportedPlanConfirmed: false,
    allowedGroups: [],
  },
  updatedAt: '2026-11-22T14:00:00.000Z',
};

function view(overrides: Partial<TypedConfirmViewProps> = {}) {
  return renderToStaticMarkup(
    <TypedConfirmModalView
      title="¿Revocar PC-FIN-01?"
      consequences={revokeConsequences('PC-FIN-01')}
      phrase="PC-FIN-01"
      phraseLabel="Escribe el nombre del equipo para confirmar"
      confirmLabel="Revocar equipo"
      fieldId="confirm-test"
      typed=""
      busy={false}
      error={null}
      onTypedChange={noop}
      onConfirm={noop}
      onCancel={noop}
      {...overrides}
    />,
  );
}

/** El botón peligroso es el único marcado con `data-b89-confirm`. */
function confirmButton(markup: string): string {
  const match = /<button[^>]*data-b89-confirm=""[^>]*>/u.exec(markup);
  if (!match) throw new Error('sin botón de confirmación');
  return match[0];
}

describe('confirmationMatches', () => {
  it('exige el nombre exacto, tolera espacios de un pegado y respeta mayúsculas', () => {
    expect(confirmationMatches('PC-FIN-01', 'PC-FIN-01')).toBe(true);
    expect(confirmationMatches('  PC-FIN-01 \n', 'PC-FIN-01')).toBe(true);
    expect(confirmationMatches('pc-fin-01', 'PC-FIN-01')).toBe(false);
    expect(confirmationMatches('PC-FIN-0', 'PC-FIN-01')).toBe(false);
    expect(confirmationMatches('PC-FIN-011', 'PC-FIN-01')).toBe(false);
    expect(confirmationMatches('', '')).toBe(false);
  });
});

describe('TypedConfirmModalView', () => {
  it('explica las consecuencias de revocar y deja el botón deshabilitado hasta escribir el nombre', () => {
    const markup = view();
    expect(markup).toContain('role="dialog"');
    expect(markup).toContain('aria-labelledby="confirm-test-title"');
    expect(markup).toContain('id="confirm-test-title"');
    expect(markup).toContain('deja de funcionar de inmediato');
    expect(markup).toContain('deja de recibir cambios de política');
    expect(markup).toContain('reinstalar RabbitDLP con una clave de conexión nueva');
    expect(markup).toContain('no se puede deshacer');
    expect(markup).toContain('Escribe el nombre del equipo para confirmar');
    expect(markup).toContain('tal como aparece');
    expect(confirmButton(markup)).toContain('disabled');
    expect(markup).toContain('Revocar equipo');
    expect(markup).toContain('Cancelar');
  });

  it('se habilita solo con el nombre exacto y avisa cuando lo escrito no coincide', () => {
    expect(confirmButton(view({ typed: 'PC-FIN-01' }))).not.toContain('disabled');
    expect(confirmButton(view({ typed: 'PC-FIN-0' }))).toContain('disabled');
    const wrong = view({ typed: 'PC-FIN-02' });
    expect(confirmButton(wrong)).toContain('disabled');
    expect(wrong).toContain('No coincide');
    // Mientras se escribe (más corto que el nombre) no se marca como error.
    expect(view({ typed: 'PC-' })).not.toContain('No coincide');
  });

  it('evita el doble envío: ocupado, ambos botones quedan deshabilitados', () => {
    const markup = view({ typed: 'PC-FIN-01', busy: true });
    expect(confirmButton(markup)).toContain('disabled');
    expect(markup).toMatch(/<button[^>]*disabled=""[^>]*>Cancelar<\/button>/u);
    expect(markup).toMatch(/<input[^>]*id="confirm-test"[^>]*disabled=""/u);
  });

  it('muestra el error de la API dentro del modal', () => {
    const error = new B89ApiError('DEPENDENCY_DEGRADED', 503, 'corr-123');
    const markup = view({ typed: 'PC-FIN-01', error });
    expect(markup).toContain('role="alert"');
    expect(markup).toContain('corr-123');
    const custom = view({ error, renderError: () => <p>Vuelve a iniciar sesión</p> });
    expect(custom).toContain('Vuelve a iniciar sesión');
  });

  it('el envoltorio con estado arranca vacío y deshabilitado', () => {
    const markup = renderToStaticMarkup(
      <TypedConfirmModal
        title="¿Reducir la protección?"
        consequences={['Desactiva 1 regla.']}
        phrase={REDUCE_PHRASE}
        phraseLabel="Escribe la palabra para confirmar"
        confirmLabel="Guardar y reducir protección"
        onConfirm={() => Promise.resolve()}
        onCancel={noop}
      />,
    );
    expect(markup).toContain('value=""');
    expect(confirmButton(markup)).toContain('disabled');
    expect(markup).toContain(`>${REDUCE_PHRASE}</code>`);
  });
});

describe('protectionReductions', () => {
  it('avisa al apagar el cifrado o quitar una carpeta, no al activarlo', () => {
    const on = { mode: 'egress' as const, recipient: 'age1x', egressRoots: ['C:\\Nube'] };
    const lines = (
      before: typeof on | undefined,
      after: Parameters<typeof protectionReductions>[5],
    ) =>
      protectionReductions(
        { ...POLICY, egressProtection: before },
        POLICY.enabledRuleIds,
        POLICY.fingerprintsSha256,
        POLICY.quarantineExactFingerprints,
        POLICY.usbControl,
        after,
      );
    expect(lines(undefined, on)).toEqual([]);
    expect(lines(on, { ...on, egressRoots: [] })).toEqual([
      'Deja de cifrar lo que se copie en: C:\\Nube.',
    ]);
    expect(lines(on, { ...on, mode: 'off' })[0]).toContain('Apaga el cifrado');
  });

  it('no pide confirmación si el cambio solo agrega o endurece', () => {
    expect(
      protectionReductions(
        POLICY,
        [...POLICY.enabledRuleIds, 'B89_CRED_OPENAI_API_KEY'],
        [HASH_A, HASH_B, 'c'.repeat(64)],
        true,
        POLICY.usbControl,
      ),
    ).toEqual([]);
    const lenient = {
      ...POLICY,
      usbControl: { ...POLICY.usbControl, access: 'read-only' as const },
      quarantineExactFingerprints: false,
    };
    expect(
      protectionReductions(
        lenient,
        lenient.enabledRuleIds,
        lenient.fingerprintsSha256,
        true,
        POLICY.usbControl,
      ),
    ).toEqual([]);
  });

  it('lista cada protección que se quita', () => {
    const lines = protectionReductions(POLICY, ['B89_CRED_GITHUB_TOKEN'], [HASH_A], false, {
      ...POLICY.usbControl,
      access: 'read-only',
    });
    expect(lines).toHaveLength(4);
    expect(lines[0]).toMatch(/^Desactiva 1 regla: /u);
    expect(lines[1]).toBe('Deja de proteger 1 documento registrado por huella.');
    expect(lines[2]).toContain('Apaga la cuarentena');
    expect(lines[3]).toBe('Relaja el control de USB: de «Bloquear» a «Solo lectura».');
  });

  it('vaciar las huellas o apagar el USB también cuenta', () => {
    const lines = protectionReductions(POLICY, POLICY.enabledRuleIds, [], true, {
      ...POLICY.usbControl,
      enabled: false,
    });
    expect(lines).toEqual([
      'Deja de proteger 2 documentos registrados por huella.',
      'Relaja el control de USB: de «Bloquear» a «Sin restricción».',
    ]);
  });

  it('quitar un documento por contenido es reducir protección; agregarlo no', () => {
    const fingerprint = `text-v1:${'ab'.repeat(32)}`;
    const policy = { ...POLICY, fingerprintsTextV1: [fingerprint] };
    expect(
      protectionReductions(
        policy,
        policy.enabledRuleIds,
        policy.fingerprintsSha256,
        true,
        policy.usbControl,
        undefined,
        [],
      ),
    ).toEqual(['Deja de proteger 1 documento por contenido.']);
    expect(
      protectionReductions(
        POLICY,
        POLICY.enabledRuleIds,
        POLICY.fingerprintsSha256,
        POLICY.quarantineExactFingerprints,
        POLICY.usbControl,
        undefined,
        [fingerprint],
      ),
    ).toEqual([]);
  });
});
