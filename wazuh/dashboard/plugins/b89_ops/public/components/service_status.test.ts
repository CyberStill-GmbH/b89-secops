/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { emptyLevels, IntegrationsConfig, OverviewResponse, ProviderStats } from '../../common';
import type { SourceVerdictView } from '../../common';
import { providerStatus, wazuhStatus } from './service_status';

const AUTO = { state: 'auto' as const, missingPermissions: [], note: '' };
const NOW = Date.parse('2026-11-04T16:00:00Z');

function stats(lastEventAt: string | null): ProviderStats {
  return { events24h: 1, lastEventAt, levels24h: emptyLevels(), metrics: {} };
}

function overview(patch: Partial<OverviewResponse> = {}): OverviewResponse {
  const integrations = {
    wazuh: AUTO,
    office365: {
      state: 'blocked',
      missingPermissions: ['ActivityFeed.Read'],
      note: 'Pedir consentimiento',
    },
    sharepoint: { state: 'disabled', missingPermissions: [], note: 'Permisos pendientes de validar.' },
    bitdefender: AUTO,
    snyk: AUTO,
    cloudflare: AUTO,
    aws: { state: 'disabled', missingPermissions: [], note: '' },
    bitbucket: AUTO,
    jira: AUTO,
    respond: AUTO,
    bunny: AUTO,
    alertMail: AUTO,
  } as IntegrationsConfig;
  return {
    generatedAt: new Date(NOW).toISOString(),
    alertsAccess: 'ok',
    monitoringAccess: 'ok',
    siem: null,
    providers: {
      office365: stats(null),
      sharepoint: stats(null),
      bitdefender: stats('2026-11-04T15:50:00Z'),
      snyk: stats('2026-10-30T10:00:00Z'),
      cloudflare: stats('2026-11-02T10:00:00Z'),
      aws: stats(null),
      bitbucket: stats(null),
      jira: stats('2026-11-04T15:30:00Z'),
    },
    topEvents: [],
    agents: { total: 1, active: 1, disconnected: 0, other: 0, groups: {}, measuredAt: null },
    integrations,
    ...patch,
  };
}

describe('estado de servicios', () => {
  it('distingue la actividad de Atlassian, la falta de datos y el fallo de lectura', () => {
    expect(providerStatus('jira', overview(), NOW)).toMatchObject({
      tone: 'info',
      label: 'Actividad reciente',
    });
    expect(providerStatus('bitbucket', overview(), NOW)).toMatchObject({
      tone: 'neutral',
      label: 'Sin datos',
    });
    expect(providerStatus('jira', overview({ alertsAccess: 'forbidden' }), NOW).label)
      .toBe('Sin permiso de lectura');
    expect(providerStatus('jira', overview({ alertsAccess: 'error' }), NOW).label)
      .toBe('El SIEM no responde');
  });

  it('usa el veredicto del colector de Atlassian antes de inferir desde la actividad', () => {
    const verdict: SourceVerdictView = {
      id: 'jira',
      label: 'Jira',
      provider: 'jira',
      verdict: 'failing',
      reasons: ['AUTH_EXPIRED'],
      lastHeartbeatAt: null,
      lastSuccessfulRunAt: null,
      lastAuthOkAt: null,
      lastEventAt: null,
      canaryAt: null,
      heartbeat: null,
      providerLagSeconds: null,
      ingestLag: null,
      volume: null,
      expectedHeartbeatMs: null,
      measuredAt: null,
    };
    expect(providerStatus('jira', overview(), NOW, [verdict])).toEqual({
      tone: 'fail',
      label: 'Caída',
      detail: 'Credencial vencida',
    });
    expect(providerStatus('bitbucket', overview(), NOW, [verdict]).label).toBe('Sin datos');
  });

  it('lo declarado manda: permiso faltante, servicio no configurado', () => {
    expect(providerStatus('office365', overview(), NOW)).toEqual({
      tone: 'warn',
      label: 'Requiere permiso',
      detail: 'ActivityFeed.Read · Pedir consentimiento',
    });
    expect(providerStatus('aws', overview(), NOW).label).toBe('Desactivada');
  });

  it('lo medido: reciente, callado según el ritmo del proveedor', () => {
    expect(providerStatus('bitdefender', overview(), NOW).tone).toBe('ok');
    // Snyk solo emite por cambio: 5 días sin eventos sigue siendo normal.
    expect(providerStatus('snyk', overview(), NOW).tone).toBe('ok');
    expect(providerStatus('cloudflare', overview(), NOW)).toMatchObject({
      tone: 'warn',
      label: 'Sin eventos',
    });
    expect(providerStatus('bitdefender', overview(), NOW).label).toBe('Funciona');
  });

  it('sin permiso de lectura no se presenta como caída', () => {
    expect(providerStatus('snyk', overview({ alertsAccess: 'forbidden' }), NOW)).toMatchObject({
      tone: 'neutral',
      label: 'Sin permiso de lectura',
    });
  });

  it('Wazuh: agentes desconectados degradan; todo activo es operativo', () => {
    expect(wazuhStatus(overview(), null).label).toBe('Funciona');
    expect(
      wazuhStatus(
        overview({
          agents: { total: 3, active: 2, disconnected: 1, other: 0, groups: {}, measuredAt: null },
        }),
        null,
      ),
    ).toMatchObject({ tone: 'warn', label: 'Agentes desconectados' });
  });

  it('monitor de plataforma: manda si es reciente; permisos solo con error de permisos', () => {
    const auto = { state: 'auto' as const, missingPermissions: [], note: '' };
    const health = (state: string, summary = '', at = '2026-11-04T15:30:00Z') => ({
      access: 'ok' as const,
      sources: {
        office365: {
          source: 'office365',
          state: state as 'ok',
          at,
          severity: 'info' as const,
          summary,
          lastSeen: null,
          since: null,
        },
      },
      problems: [],
    });
    const base = overview();
    const o = (h: ReturnType<typeof health>) =>
      ({
        ...base,
        integrations: { ...base.integrations, office365: auto },
        providers: { ...base.providers!, office365: stats('2026-11-04T15:55:00Z') },
        platformHealth: h,
      }) as OverviewResponse;
    expect(providerStatus('office365', o(health('ok')), NOW).label).toBe('Funciona');
    expect(providerStatus('office365', o(health('failing', 'HTTP 503 del proveedor')), NOW)).toMatchObject({
      tone: 'fail',
      label: 'Con problemas',
    });
    expect(
      providerStatus('office365', o(health('failing', 'AF10001: permission set does not include')), NOW)
        .label,
    ).toBe('Requiere permiso');
    // Monitor atrasado («deshabilitado»/«silencioso») con eventos fluyendo: Operativo.
    expect(providerStatus('office365', o(health('disabled', 'falta ActivityFeed.Read')), NOW).label).toBe(
      'Funciona',
    );
    expect(providerStatus('office365', o(health('silent')), NOW).label).toBe('Funciona');
    // Monitor con más de 2 h: deciden los datos.
    expect(
      providerStatus('office365', o(health('failing', 'x', '2026-11-04T10:00:00Z')), NOW).label,
    ).toBe('Funciona');
    // Sin eventos: el monitor manda.
    const quiet = { ...o(health('disabled')), providers: { ...base.providers!, office365: stats(null) } };
    expect(providerStatus('office365', quiet as OverviewResponse, NOW).label).toBe('Desactivada');
  });
});
