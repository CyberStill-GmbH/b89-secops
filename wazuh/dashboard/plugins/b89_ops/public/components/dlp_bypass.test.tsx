/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { DlpBypass, DlpEndpoint } from '../api/dlp';
import {
  activeBypass,
  bypassFormErrors,
  bypassGrantOf,
  BypassModalView,
  BypassStatus,
  EMPTY_BYPASS_FORM,
  remainingText,
} from './dlp_bypass';
import type { BypassForm, BypassModalViewProps } from './dlp_bypass';
import { EndpointList } from './dlp_view';

const noop = () => undefined;
const NOW = Date.parse('2026-12-10T15:00:00.000Z');
const BYPASS: DlpBypass = {
  id: '11111111-1111-4111-8111-111111111111',
  controls: ['usb', 'quarantine'],
  reason: 'Respaldo autorizado por TI',
  grantedBy: 'user-admin',
  grantedAt: '2026-12-10T14:58:00.000Z',
  expiresAt: '2026-12-10T15:04:00.000Z',
  endedAt: null,
  state: 'active',
  applied: false,
  acknowledgedAt: null,
  remainingSeconds: 240,
};
const ENDPOINT: DlpEndpoint = {
  id: 'e1',
  hostname: 'PC-FIN-01',
  agentId: '001',
  status: 'current',
  lastSeenAt: '2026-12-10T14:59:50.000Z',
  currentRevision: 3,
  currentPolicyVersion: '1.0.0',
  bypass: BYPASS,
};

function view(overrides: Partial<BypassModalViewProps> = {}) {
  return renderToStaticMarkup(
    <BypassModalView
      hostname="PC-FIN-01"
      form={EMPTY_BYPASS_FORM}
      showErrors={false}
      busy={false}
      error={null}
      replacing={null}
      inactiveControls={[]}
      fieldId="t"
      onChange={noop}
      onConfirm={noop}
      onCancel={noop}
      {...overrides}
    />,
  );
}

describe('permiso temporal DLP', () => {
  it('exige al menos un control, una duración válida y un motivo', () => {
    expect(Object.keys(bypassFormErrors(EMPTY_BYPASS_FORM)).sort()).toEqual(['controls', 'reason']);
    const custom: BypassForm = { controls: ['usb'], preset: 'custom', customMinutes: '481', reason: 'Respaldo TI' };
    expect(bypassFormErrors(custom).duration).toBeDefined();
    expect(bypassGrantOf(custom)).toBeNull();
    expect(bypassGrantOf({ ...custom, customMinutes: '2.5' })).toBeNull();
    expect(bypassGrantOf({ ...custom, customMinutes: '45' })).toEqual({
      controls: ['usb'],
      durationMinutes: 45,
      reason: 'Respaldo TI',
    });
  });

  it('envía los controles en orden canónico y el motivo sin espacios sobrantes', () => {
    expect(
      bypassGrantOf({ controls: ['quarantine', 'usb'], preset: 5, customMinutes: '', reason: '  Respaldo TI  ' }),
    ).toEqual({ controls: ['usb', 'quarantine'], durationMinutes: 5, reason: 'Respaldo TI' });
  });

  it('el modal resume qué se suspende y avisa si reemplaza un permiso vigente', () => {
    const html = view({
      form: { controls: ['usb'], preset: 15, customMinutes: '', reason: 'Respaldo TI' },
      replacing: BYPASS,
      inactiveControls: ['quarantine'],
    });
    expect(html).toContain('Permiso temporal en PC-FIN-01');
    expect(html).toContain('PC-FIN-01 quedará sin control usb durante 15 min');
    expect(html).toContain('El nuevo lo reemplaza');
    expect(html).toContain('ya lo tiene apagado');
  });

  it('muestra los errores solo después de intentar conceder', () => {
    expect(view()).not.toContain('Elige al menos un control');
    expect(view({ showErrors: true })).toContain('Elige al menos un control');
  });

  it('la cuenta atrás usa el reloj del navegador y desaparece al vencer', () => {
    expect(activeBypass(BYPASS, NOW)?.remainingSeconds).toBe(240);
    expect(activeBypass(BYPASS, Date.parse(BYPASS.expiresAt))).toBeNull();
    expect(activeBypass({ ...BYPASS, state: 'ended' }, NOW)).toBeNull();
    expect(remainingText(30)).toBe('menos de 1 min');
    expect(remainingText(240)).toBe('4 min');
    expect(remainingText(80 * 60)).toBe('1 h 20 min');
    const html = renderToStaticMarkup(<BypassStatus bypass={BYPASS} now={NOW} />);
    expect(html).toContain('Sin control usb y cuarentena · quedan 4 min');
    expect(html).toContain('pendiente de aplicar en el equipo');
  });

  it('la lista de equipos ofrece conceder y terminar el permiso solo a quien configura', () => {
    const admin = renderToStaticMarkup(
      <EndpointList
        endpoints={[ENDPOINT]}
        policyRevision={3}
        canConfigure
        now={NOW}
        onRevoke={noop}
        onBypass={noop}
        onEndBypass={noop}
      />,
    );
    expect(admin).toContain('Terminar permiso');
    expect(admin).toContain('Cambiar permiso');
    expect(admin).toContain('Permiso temporal');
    const reader = renderToStaticMarkup(
      <EndpointList endpoints={[ENDPOINT]} policyRevision={3} canConfigure={false} now={NOW} onRevoke={noop} />,
    );
    expect(reader).not.toContain('Terminar permiso');
    expect(reader).toContain('Permiso temporal');
  });
});
