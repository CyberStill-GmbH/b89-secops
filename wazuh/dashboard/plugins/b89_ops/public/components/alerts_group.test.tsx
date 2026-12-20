/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AlertGroupMembers } from './alerts_view';
import type { AlertGroupMember } from './alerts_view';

const MEMBER: AlertGroupMember = {
  id: '01a26694-3658-73cf-a222-df716d03fbc0',
  title: 'Inicio de sesión desde país inusual',
  priority: 'P2',
  status: 'new',
  assigneeId: null,
  occurredAt: '2026-12-11T19:00:00.000Z',
};

describe('cola de alertas · panel del grupo', () => {
  it('muestra cada alerta legible, con «Ver detalle» e «Investigar»', () => {
    const html = renderToStaticMarkup(
      <AlertGroupMembers
        details={{ alertIds: [MEMBER.id], alerts: [MEMBER] }}
        basePath="/b"
        viewerId="ana"
        selectedId={null}
        onOpen={() => undefined}
      />,
    );
    expect(html).toContain('Alertas del grupo (1)');
    expect(html).toContain('Inicio de sesión desde país inusual');
    expect(html).toContain('Ver detalle');
    expect(html).toContain('Investigar');
    // El id completo ya no es lo que se lee.
    expect(html).not.toContain(`>${MEMBER.id}<`);
  });

  it('con una API anterior (solo ids) sigue ofreciendo abrir e investigar', () => {
    const html = renderToStaticMarkup(
      <AlertGroupMembers
        details={{ alertIds: [MEMBER.id], alerts: [] }}
        basePath="/b"
        viewerId="ana"
        selectedId={MEMBER.id}
        onOpen={() => undefined}
      />,
    );
    expect(html).toContain('Alerta 01a26694');
    expect(html).toContain('Investigar');
    expect(html).toContain('b89AlertGroupMembers__selected');
  });
});
