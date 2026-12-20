/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { Alert } from '../../common/api_contract';
import {
  DlpAlertsPanel,
  dlpAlertHost,
  dlpAlertTitle,
  dlpQueueHref,
  dlpReportPrompt,
} from './dlp_alerts';
import type { DlpAlertsState } from './dlp_alerts';

const noop = () => undefined;

function alert(partial: Partial<Alert> & { id: string }): Alert {
  return {
    title: 'B89 DLP: Credencial reconocible en un archivo',
    priority: 'P2',
    score: 70,
    status: 'new',
    assigneeId: null,
    verdict: null,
    incidentId: null,
    occurredAt: '2026-12-08T10:00:00.000Z',
    revision: 1,
    reasons: [],
    entities: [{ ref: 'host:1', kind: 'host', label: 'PC-FIN-01' }],
    ruleId: '101111',
    ...partial,
  };
}

const render = (state: DlpAlertsState, bunnyUnavailable = false) =>
  renderToStaticMarkup(
    <DlpAlertsPanel
      state={state}
      basePath="/base"
      bunnyUnavailable={bunnyUnavailable}
      onRetry={noop}
      onAskAlert={noop}
      onReport={noop}
    />,
  );

describe('Alertas DLP en la pantalla DLP', () => {
  it('lista cada alerta con su detalle, la investigación y Bunny', () => {
    const markup = render({ kind: 'ok', items: [alert({ id: 'a-1' })], more: false });
    expect(markup).toContain('Alertas DLP abiertas');
    expect(markup).toContain('>Credencial reconocible en un archivo</a>');
    expect(markup).toContain('href="/base/app/b89-alerts?id=a-1"');
    // El adaptador de pruebas no conserva `href` en botones; basta con que la acción exista.
    expect(markup).toContain('>Investigar</button>');
    expect(markup).toContain('aria-label="1 alerta DLP abierta"');
    expect(markup).toContain('Preguntar a Bunny');
    expect(markup).toContain('PC-FIN-01');
    expect(markup).toContain('Nueva');
    expect(markup).toContain('Pedir informe a Bunny');
    expect(markup).toContain('Cómo investigar una alerta DLP');
    expect(markup).not.toContain('Ver todas en la cola del SOC');
  });

  it('con más de una página enlaza a la cola filtrada', () => {
    const markup = render({ kind: 'ok', items: [alert({ id: 'a-1' })], more: true });
    expect(markup).toContain('Ver todas en la cola del SOC');
    expect(dlpQueueHref('/base')).toBe('/base/app/b89-alerts?q=B89+DLP');
  });

  it('dice qué pasa en vez de quedar en blanco: vacío, sin permiso, error y cargando', () => {
    expect(render({ kind: 'ok', items: [], more: false })).toContain('No hay alertas DLP abiertas');
    expect(render({ kind: 'forbidden' })).toContain('no la cola de alertas');
    const failed = render({ kind: 'error', error: new Error('x') });
    expect(failed).toContain('No se pudo leer la cola de alertas');
    expect(failed).toContain('Reintentar ahora');
    expect(render({ kind: 'loading' })).toContain('Cargando alertas DLP');
  });

  it('avisa si Bunny no está disponible', () => {
    expect(render({ kind: 'loading' }, true)).toContain('Bunny no está disponible en esta página');
  });

  it('títulos y equipos legibles', () => {
    expect(dlpAlertTitle('B89 DLP: Dato personal')).toBe('Dato personal');
    expect(dlpAlertTitle('Otra alerta')).toBe('Otra alerta');
    expect(dlpAlertHost(alert({ id: 'x' }))).toBe('PC-FIN-01');
    expect(dlpAlertHost(alert({ id: 'x', entities: [] }))).toBeNull();
  });

  it('el informe para Bunny pide lo que importa e incluye el contexto de la consola', () => {
    const prompt = dlpReportPrompt({ openAlerts: 3, endpoints: 12, attention: 2 });
    expect(prompt).toContain('informe de DLP');
    expect(prompt).toContain('101110 a 101122 y 101126 a 101129');
    expect(prompt).toContain('3 alertas DLP abiertas, 12 equipos conectados, 2 necesitan atención');
    expect(dlpReportPrompt({ openAlerts: null, endpoints: null, attention: null })).not.toContain(
      'Lo que muestra la consola',
    );
  });
});
