/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { AgentAccountView, AgentAccountsResponse } from '../api/agents';
import { B89ApiError } from '../api/client';
import {
  agentActionConsequences,
  agentColumns,
  AgentConnectionView,
  AgentError,
  AgentSecretOnceView,
  connectionItems,
  defaultLaneOf,
  laneHelp,
  secretItems,
} from './agents_panel';

const itemsMarkup = (items: Array<{ title: string; description: React.ReactNode }>) =>
  renderToStaticMarkup(
    <dl>
      {items.map((item) => (
        <React.Fragment key={item.title}>
          <dt>{item.title}</dt>
          <dd>{item.description}</dd>
        </React.Fragment>
      ))}
    </dl>,
  );
import {
  agentDraftProblems,
  agentErrorText,
  connectionExample,
  rotationSummary,
  suggestedAgentId,
} from './agents_model';

const noop = () => undefined;

const GROK: AgentAccountView = {
  agentId: 'grok@b89.io',
  displayName: 'Grok',
  lane: 'l2_p1p2',
  laneLabel: 'Analista L2 · P1/P2 — cierra con evidencia y escala (como Grok)',
  enabled: true,
  state: 'active',
  source: 'env',
  persisted: true,
  secretName: 'b89-secops/agent-gateway/grok',
  secretArn: 'arn:aws:secretsmanager:us-east-1:111122223333:secret:b89-secops/agent-gateway/grok-AbCdEf',
  secretRotatedAt: '2026-12-21T12:00:00.000Z',
  rotationDays: 30,
  rotationDaysOverride: null,
  nextRotationAt: '2027-01-20T12:00:00.000Z',
  graceUntil: null,
  lastUsedAt: null,
  createdBy: 'deploy',
  createdAt: '2026-12-21T12:00:00.000Z',
  revision: 0,
};

const RESPONSE: Pick<AgentAccountsResponse, 'gateway' | 'policy' | 'registry'> = {
  gateway: {
    enabled: true,
    tokenPath: '/api/agents/oauth/token',
    mcpPath: '/api/agents/mcp',
    allowedCidrs: ['10.20.0.0/24'],
  },
  registry: { healthy: true, manageable: true },
  policy: { maxAgents: 20, defaultRotationDays: 30, graceMinutes: 15, retireRecoveryDays: 30 },
};

describe('Agentes: formulario de alta', () => {
  it('sugiere el id a partir del nombre, sin acentos ni símbolos', () => {
    expect(suggestedAgentId('Nova Prime')).toBe('nova-prime@b89.io');
    expect(suggestedAgentId('Ñandú 2')).toBe('nandu-2@b89.io');
    expect(suggestedAgentId('9')).toBe('');
  });

  it('valida nombre, id, carril y días antes de enviar', () => {
    const ok = { displayName: 'Nova', agentId: 'nova@b89.io', lane: 'hygiene', rotationDays: '' };
    expect(agentDraftProblems(ok, [])).toEqual({});
    expect(Object.keys(agentDraftProblems({ ...ok, agentId: 'nova@gmail.com' }, []))).toEqual(['agentId']);
    expect(agentDraftProblems(ok, ['nova@b89.io']).agentId).toBe('Ese id ya existe.');
    expect(Object.keys(agentDraftProblems({ ...ok, lane: '' }, []))).toEqual(['lane']);
    expect(Object.keys(agentDraftProblems({ ...ok, rotationDays: '400' }, []))).toEqual(['rotationDays']);
    expect(agentDraftProblems({ ...ok, rotationDays: '0' }, [])).toEqual({});
  });
});

describe('Agentes: errores con sentido', () => {
  it('Secrets Manager sin permiso o caído dice que no se cambió nada', () => {
    const denied = new B89ApiError('DEPENDENCY_DEGRADED', 503, 'c1', ['secretsManagerPermission']);
    expect(agentErrorText(denied)).toContain('No se creó ni cambió nada');
    const down = new B89ApiError('DEPENDENCY_DEGRADED', 503, 'c1', ['secretsManager']);
    expect(agentErrorText(down)).toContain('Secrets Manager no respondió');
    expect(agentErrorText(new B89ApiError('STATE_CONFLICT', 409, 'c1', ['agentLimit']), 20)).toContain('20 agentes');
    expect(agentErrorText(new B89ApiError('STATE_CONFLICT', 409, 'c1', ['agentId']))).toContain('no se reutilizan');
    expect(agentErrorText(new B89ApiError('STEP_UP_REQUIRED', 403, 'c1'))).toContain('vuelve a iniciar sesión');
    expect(agentErrorText(new Error('x'))).toBeNull();
    const markup = renderToStaticMarkup(<AgentError error={denied} />);
    expect(markup).toContain('role="alert"');
  });
});

describe('Agentes: tabla y conexión', () => {
  it('muestra carril, estado, uso, rotación y el nombre del secreto, nunca su valor', () => {
    const columns = agentColumns(true, noop);
    expect(columns.map((column) => String(column.name))).toEqual([
      'Agente',
      'Carril / rol',
      'Estado',
      'Último uso',
      'Secreto',
      'Acciones',
    ]);
    const cells = columns.map((column) => {
      const render = (column as { render?: (...args: unknown[]) => React.ReactNode }).render!;
      const field = (column as { field?: keyof AgentAccountView }).field;
      return renderToStaticMarkup(<>{field ? render(GROK[field], GROK) : render(GROK)}</>);
    });
    expect(cells[0]).toContain('grok@b89.io');
    expect(cells[0]).toContain('del despliegue');
    expect(cells[1]).toContain('L2 · P1/P2');
    expect(cells[2]).toContain('Activo');
    expect(cells[3]).toContain('Nunca');
    expect(cells[4]).toContain('b89-secops/agent-gateway/grok');
    expect(cells[4]).toContain('Automática cada 30 días');
    expect(cells[5]).toContain('Rotar ahora');
    expect(cells[5]).toContain('Deshabilitar');
    // Sin permiso de administración no hay acciones.
    const readOnly = agentColumns(false, noop).at(-1) as { render: (agent: AgentAccountView) => React.ReactNode };
    expect(readOnly.render(GROK)).toBeNull();
  });

  it('da las URL del token y del MCP, las redes y la política de rotación', () => {
    const markup = renderToStaticMarkup(<AgentConnectionView data={RESPONSE} origin="https://soc.b89.io" />);
    expect(markup).not.toContain('está apagada');
    const items = itemsMarkup(
      connectionItems(RESPONSE, 'https://soc.b89.io/api/agents/oauth/token', 'https://soc.b89.io/api/agents/mcp'),
    );
    expect(items).toContain('https://soc.b89.io/api/agents/oauth/token');
    expect(items).toContain('https://soc.b89.io/api/agents/mcp');
    expect(items).toContain('10.20.0.0/24');
    expect(items).toContain('cada 30 días');
    const off = renderToStaticMarkup(
      <AgentConnectionView
        data={{ ...RESPONSE, gateway: { ...RESPONSE.gateway, enabled: false }, registry: { healthy: false, manageable: true } }}
        origin="https://soc.b89.io"
      />,
    );
    expect(off).toContain('La pasarela MCP de agentes está apagada');
    expect(off).toContain('El registro de agentes no responde');
  });

  it('propone «Analista completo» al crear y explica sus límites (N21)', () => {
    const full = { id: 'full', label: 'Analista completo', closeReasons: [], canEscalate: true, profile: 'full' as const };
    const auditor = { id: 'auditor', label: 'Auditor', closeReasons: [], canEscalate: false, profile: 'learning_reviewer' as const };
    expect(defaultLaneOf([full, auditor], 'full')).toBe('full');
    expect(defaultLaneOf([full, auditor], undefined)).toBe('full');
    expect(defaultLaneOf([auditor], 'full')).toBe('');
    expect(laneHelp(full)).toContain('Nunca administra agentes, roles');
    expect(laneHelp(full)).toContain('P1–P4');
    expect(laneHelp(auditor)).toContain('Solo aprueba el aprendizaje');
  });

  it('explica cada carril y cada acción antes de confirmar', () => {
    expect(laneHelp({ id: 'auditor', label: 'Auditor', closeReasons: [], canEscalate: false })).toBe(
      'No cierra alertas. No escala.',
    );
    const options = { graceMinutes: 15, recoveryDays: 30 };
    expect(agentActionConsequences('rotate', GROK, options).join(' ')).toContain('15 minutos');
    expect(agentActionConsequences('rotate', GROK, { ...options, immediate: true }).join(' ')).toContain('al instante');
    expect(agentActionConsequences('delete', GROK, options).join(' ')).toContain('30 días de recuperación');
    expect(rotationSummary({ rotationDays: 0, persisted: true })).toBe('Sin rotación automática');
  });
});

describe('Agentes: el secreto se ve una sola vez', () => {
  const credential = {
    clientId: 'nova@b89.io',
    clientSecret: 'b89ag_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG',
    secretName: 'b89-secops/agent-gateway/nova',
    secretArn: 'arn:aws:secretsmanager:us-east-1:111122223333:secret:b89-secops/agent-gateway/nova-x',
  };
  const view = (acknowledged: boolean) =>
    renderToStaticMarkup(
      <AgentSecretOnceView
        credential={credential}
        action="created"
        tokenUrl="https://soc.b89.io/api/agents/oauth/token"
        acknowledged={acknowledged}
        copied={false}
        onCopy={noop}
        onAcknowledge={noop}
        onClose={noop}
      />,
    );

  it('advierte, muestra dónde quedó y no deja cerrar sin confirmar que se guardó', () => {
    const markup = view(false);
    expect(markup).toContain('Este secreto se muestra una sola vez');
    expect(markup).toContain('b89-secops/agent-gateway/nova');
    const items = itemsMarkup(secretItems(credential, 'https://soc.b89.io/api/agents/oauth/token'));
    expect(items).toContain(credential.clientSecret);
    expect(items).toContain(credential.secretArn);
    expect(markup).toContain('Copiar secreto');
    const close = /<button[^>]*>(?:(?!<\/button>).)*Cerrar y ocultar el secreto/su.exec(markup)?.[0] ?? '';
    expect(close).toContain('disabled');
    expect(view(true)).not.toMatch(/<button[^>]*disabled[^>]*>(?:(?!<\/button>).)*Cerrar y ocultar/su);
  });

  it('el ejemplo de conexión lee de Secrets Manager y no incluye el secreto', () => {
    const example = connectionExample('https://soc.b89.io/api/agents/oauth/token', 'nova@b89.io', 'b89-secops/agent-gateway/nova');
    expect(example).toContain('aws secretsmanager get-secret-value --secret-id b89-secops/agent-gateway/nova');
    expect(example).toContain('client_credentials');
    expect(example).not.toContain('b89ag_');
  });
});
