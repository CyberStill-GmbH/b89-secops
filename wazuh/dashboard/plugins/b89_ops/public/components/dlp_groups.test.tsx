/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { DlpEndpoint, DlpGroup, DlpGroupPolicy } from '../api/dlp';
import { GroupPublishModal, GroupScopeHeader, GroupsSection } from './dlp_groups';
import {
  groupMembers,
  groupNameOf,
  groupRollout,
  groupRolloutSentence,
  memberState,
} from './dlp_model';

const noop = () => undefined;
const asyncNoop = async () => undefined;

function endpoint(partial: Partial<DlpEndpoint> & { id: string }): DlpEndpoint {
  return {
    hostname: partial.id,
    agentId: 'a1',
    status: 'current',
    lastSeenAt: '2026-12-11T15:00:00.000Z',
    currentRevision: 20,
    currentPolicyVersion: '1.1.0',
    desiredRevision: 20,
    groupId: null,
    assignmentRevision: 3,
    ...partial,
  };
}

const FINANZAS: DlpGroup = { id: 'g-fin', name: 'Finanzas', inherited: false, metadataRevision: 0 };
const VENTAS: DlpGroup = { id: 'g-ven', name: 'Ventas', inherited: true, metadataRevision: 2 };

const FLEET = [
  endpoint({ id: 'PC-FIN-1', groupId: 'g-fin' }),
  endpoint({ id: 'PC-FIN-2', groupId: 'g-fin', currentRevision: 18 }),
  endpoint({ id: 'PC-FIN-3', groupId: 'g-fin', status: 'offline', currentRevision: 18 }),
  endpoint({ id: 'PC-FIN-4', groupId: 'g-fin', usbControlStatus: 'conflict' }),
  endpoint({ id: 'PC-FIN-OLD', groupId: 'g-fin', status: 'revoked' }),
  endpoint({ id: 'PC-LIBRE' }),
];

describe('DLP · estado de aplicación por grupo', () => {
  it('cuenta cada equipo una vez y en texto: confirmado, pendiente, sin conexión o con error', () => {
    const members = groupMembers(FLEET, 'g-fin');
    expect(members.map((item) => item.id)).not.toContain('PC-FIN-OLD');
    expect(groupRollout(members)).toEqual({
      total: 4,
      confirmed: 1,
      pending: 1,
      offline: 1,
      failed: 1,
    });
    expect(groupRolloutSentence(groupRollout(members))).toBe(
      '4 equipos · 1 confirmado · 1 pendiente · 1 sin conexión · 1 con error',
    );
    expect(groupRolloutSentence(groupRollout([]))).toBe('0 equipos');
    expect(members.map(memberState)).toEqual([
      'Confirmada',
      'Pendiente',
      'Sin conexión',
      'Con error',
    ]);
  });

  it('nombra «Sin asignar» y los grupos que ya no existen', () => {
    expect(groupNameOf([FINANZAS], null)).toBe('Sin asignar');
    expect(groupNameOf([FINANZAS], 'g-fin')).toBe('Finanzas');
    expect(groupNameOf([FINANZAS], 'g-old')).toBe('Grupo archivado');
  });
});

describe('DLP · lista de grupos', () => {
  const section = (canConfigure: boolean) =>
    renderToStaticMarkup(
      <GroupsSection
        groups={[FINANZAS, VENTAS]}
        groupsError={null}
        endpoints={FLEET}
        canConfigure={canConfigure}
        onOpen={noop}
        onCreate={asyncNoop}
        onRename={asyncNoop}
        onArchive={asyncNoop}
        onMove={asyncNoop}
      />,
    );

  it('muestra Sin asignar con la base, el origen de cada política y su estado', () => {
    const html = section(true);
    expect(html).toContain('Sin asignar');
    expect(html).toContain('Política base');
    expect(html).toContain('Política propia');
    expect(html).toContain('Hereda la base');
    expect(html).toContain('4 equipos · 1 confirmado · 1 pendiente · 1 sin conexión · 1 con error');
    expect(html).toContain('Crear grupo');
    expect(html).toContain('Mover equipos de grupo');
    expect(html).toContain('Sin asignar (política base)');
  });

  it('quien solo lee ve los grupos pero no puede crear, mover, renombrar ni archivar', () => {
    const html = section(false);
    expect(html).toContain('Finanzas');
    expect(html).not.toContain('Crear grupo');
    expect(html).not.toContain('Mover equipos de grupo');
    expect(html).not.toContain('Renombrar');
    expect(html).not.toContain('Archivar');
  });
});

describe('DLP · política de un grupo', () => {
  const POLICY: DlpGroupPolicy = {
    group: { id: 'g-fin', name: 'Finanzas' },
    revision: 20,
    policyVersion: '1.1.0',
    enabledRuleIds: ['B89_CRED_GITHUB_TOKEN'],
    fingerprintsSha256: [],
    quarantineExactFingerprints: false,
    usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    updatedAt: '2026-12-11T14:00:00.000Z',
    inherited: false,
    scope: 'abc',
    draft: null,
    draftRevision: 1,
    history: [
      {
        generation: 20,
        publishedAt: '2026-12-11T14:00:00.000Z',
        publishedBy: 'ana',
        inherited: false,
      },
    ],
    canManage: true,
    endpointCount: 4,
  };
  const header = (policy: DlpGroupPolicy, canConfigure = true) =>
    renderToStaticMarkup(
      <GroupScopeHeader
        policy={policy}
        members={groupMembers(FLEET, 'g-fin')}
        canConfigure={canConfigure}
        dirty={false}
        onBack={noop}
        onSaveDraft={asyncNoop}
        onRestoreDraft={noop}
        onInherit={asyncNoop}
        onLoadPublication={asyncNoop}
      />,
    );

  it('encabezado estable: grupo, origen, estado de aplicación e historial', () => {
    const html = header(POLICY);
    expect(html).toContain('Política de Finanzas');
    expect(html).toContain('Política propia');
    expect(html).toContain('4 equipos · 1 confirmado');
    expect(html).toContain('Revisión 20');
    expect(html).toContain('Cargar en el editor');
    expect(html).toContain('Volver a heredar la base');
  });

  it('un grupo que hereda explica qué pasa al publicar y no ofrece volver a heredar', () => {
    const html = header({ ...POLICY, inherited: true, history: [] });
    expect(html).toContain('Hereda la base');
    expect(html).toContain('dejan de alcanzarlo');
    expect(html).not.toContain('Volver a heredar la base');
  });

  it('solo lectura: sin borrador, historial cargable ni vuelta a la base', () => {
    const html = header(POLICY, false);
    expect(html).not.toContain('Guardar borrador');
    expect(html).not.toContain('Cargar en el editor');
    expect(html).not.toContain('Volver a heredar');
  });
});

describe('DLP · confirmación al publicar en un grupo', () => {
  it('muestra el alcance, los desconectados y los cambios antes de publicar', () => {
    const html = renderToStaticMarkup(
      <GroupPublishModal
        groupName="Finanzas"
        impact={{ enrolledEndpoints: 12, offline: 3 }}
        changes={['Control USB: solo lectura']}
        busy={false}
        error={null}
        onConfirm={noop}
        onCancel={noop}
      />,
    );
    expect(html).toContain('¿Publicar en Finanzas?');
    expect(html).toContain('12 equipos');
    expect(html).toContain('3 sin conexión la aplicarán al reconectarse');
    expect(html).toContain('Control USB: solo lectura');
    expect(html).toContain('Publicar en Finanzas');
  });
});
