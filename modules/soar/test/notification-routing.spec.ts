/**
 * Sprint 5 — avisos de Teams por rol del SOC.
 *
 * Fija la política (qué eventos avisan y a qué roles) y las menciones de la tarjeta. Correos
 * sintéticos.
 */

import { describe, expect, it } from 'vitest';

import {
  audienceFor,
  buildTeamsMessage,
  FORBIDDEN_PAYLOAD_KEYS,
  groupByAudience,
  rolesToNotify,
} from '../src/index.js';

describe('política de ruteo por rol', () => {
  it('P1 → analista y admin; al líder solo en un incidente crítico', () => {
    const withoutLead = ['b89.soc.analyst', 'b89.platform.admin'];
    expect(
      rolesToNotify({ messageType: 'soc.alert.created', payload: { priority: 'P1' } }),
    ).toEqual(withoutLead);
    expect(
      rolesToNotify({
        messageType: 'soc.alert.review_requested',
        payload: { priority: 'P1', urgency: 'immediate' },
      }),
    ).toEqual(withoutLead);
    expect(
      rolesToNotify({ messageType: 'soc.alert.escalated', payload: { priority: 'P1' } }),
    ).toEqual(['b89.platform.admin']);
    expect(
      rolesToNotify({ messageType: 'soc.incident.opened', payload: { severity: 'critical' } }),
    ).toEqual(['b89.soc.lead', 'b89.platform.admin']);
  });

  it('P2 no llega a Teams por ninguna vía', () => {
    for (const messageType of [
      'soc.alert.created',
      'soc.alert.escalated',
      'soc.alert.review_requested',
    ] as const) {
      expect(
        rolesToNotify({ messageType, payload: { priority: 'P2', urgency: 'immediate' } }),
      ).toEqual([]);
    }
  });

  it('lo que no es crítico no se notifica', () => {
    expect(
      rolesToNotify({ messageType: 'soc.alert.created', payload: { priority: 'P3' } }),
    ).toEqual([]);
    expect(
      rolesToNotify({ messageType: 'soc.alert.triaged', payload: { priority: 'P1' } }),
    ).toEqual([]);
    expect(
      rolesToNotify({ messageType: 'soc.incident.opened', payload: { severity: 'high' } }),
    ).toEqual([]);
  });
});

describe('grupos por rol', () => {
  it('cada persona sale una vez, con su papel, y nadie se pierde', () => {
    const audience = audienceFor({
      messageType: 'soc.incident.opened',
      payload: { severity: 'critical' },
    });
    const groups = groupByAudience(audience, [
      { upn: 'a@x', displayName: 'Admin', roles: ['b89.platform.admin'] },
      { upn: 'l@x', displayName: 'Lider', roles: ['b89.platform.admin', 'b89.soc.lead'] },
      { upn: 's@x', displayName: 'Sin rol' },
    ]);
    expect(groups.map((group) => [group.label, group.recipients.map((item) => item.upn)])).toEqual([
      ['Responsable · Líder SOC', ['l@x']],
      ['Responsable · Administrador de plataforma', ['a@x']],
      [null, ['s@x']],
    ]);
  });
});

describe('tarjeta con menciones', () => {
  const base = {
    tenantId: 't',
    messageType: 'soc.alert.created' as const,
    aggregateType: 'alert' as const,
    aggregateId: 'a-1',
    title: 'Regla de reenvío externa',
    severity: 'P1',
    occurredAt: new Date('2026-10-13T01:00:00.000Z'),
    consoleBaseUrl: 'https://app.b89.example',
    clientRequestId: 'req-1',
  };

  it('menciona a cada destinatario por UPN y sin marcado inyectable en el nombre', () => {
    const message = buildTeamsMessage({
      ...base,
      mentions: [
        { upn: 'ana@b89-lab.example', displayName: 'Ana <script>' },
        { upn: 'beto@b89-lab.example', displayName: 'Beto' },
      ],
    });
    const card = message.attachments[0].content as {
      body: { text?: string }[];
      msteams: { entities: { text: string; mentioned: { id: string } }[] };
    };
    expect(card.msteams.entities.map((entity) => entity.mentioned.id)).toEqual([
      'ana@b89-lab.example',
      'beto@b89-lab.example',
    ]);
    expect(card.msteams.entities[0]!.text).toBe('<at>Ana script</at>');
    expect(
      card.body.some((block) => block.text === 'Para: <at>Ana script</at>, <at>Beto</at>'),
    ).toBe(true);
  });

  it('sin destinatarios no agrega menciones, y nunca lleva campos prohibidos', () => {
    const text = JSON.stringify(buildTeamsMessage(base));
    expect(text).not.toContain('msteams');
    for (const key of FORBIDDEN_PAYLOAD_KEYS) expect(text).not.toContain(`"${key}"`);
  });
});
