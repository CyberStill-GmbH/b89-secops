/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type {
  DlpEndpoint,
  DlpGroup,
  DlpGroupPolicy,
  DlpPolicyDocument,
  DlpPolicyMap,
} from '../api/dlp';
import {
  choiceOf,
  documentFromChoice,
  GroupPublishModal,
  GroupCreateWizard,
  GroupMembersPanel,
  GroupScopeHeader,
  GroupsSection,
  PolicyMapTable,
  PolicyPicker,
} from './dlp_groups';
import {
  DLP_RULES,
  effectivePolicyMap,
  groupMembers,
  groupNameOf,
  groupRollout,
  groupRolloutSentence,
  memberState,
  policyIncludesSentence,
  policyMapOf,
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

const BASE: DlpPolicyMap = {
  policyVersion: '1.0.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
  fingerprintCount: 0,
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, engine: 'windows-local', access: 'read-only' },
};
const FINANZAS_MAP: DlpPolicyMap = {
  policyVersion: '1.2.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
  fingerprintCount: 2,
  quarantineExactFingerprints: true,
  usbControl: { enabled: true, engine: 'windows-local', access: 'read-only' },
};
const FINANZAS: DlpGroup = {
  id: 'g-fin',
  name: 'Finanzas',
  inherited: false,
  metadataRevision: 0,
  policy: FINANZAS_MAP,
};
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

const TEMPLATE: DlpPolicyDocument = {
  policyVersion: '1.2.0',
  enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
  fingerprintsSha256: ['a'.repeat(64), 'b'.repeat(64)],
  quarantineExactFingerprints: true,
  usbControl: {
    enabled: true,
    engine: 'windows-local',
    access: 'read-only',
    supportedPlanConfirmed: false,
    allowedGroups: [],
  },
};

describe('DLP · mapa de políticas', () => {
  it('resume qué incluye cada política y usa la base para los que heredan', () => {
    expect(policyIncludesSentence(FINANZAS_MAP)).toBe(
      '2 de 13 reglas · 2 documentos (cuarentena) · USB: Solo lectura',
    );
    expect(policyIncludesSentence(BASE)).toBe('2 de 13 reglas · USB: Sin restricción');
    expect(effectivePolicyMap(VENTAS, BASE)).toBe(BASE);
    expect(effectivePolicyMap(FINANZAS, BASE)).toBe(FINANZAS_MAP);
    expect(effectivePolicyMap(null, BASE)).toBe(BASE);
    expect(effectivePolicyMap({ ...FINANZAS, policy: null }, BASE)).toBeNull();
    expect(policyMapOf(TEMPLATE)).toEqual(FINANZAS_MAP);
  });

  it('pone una fila por grupo con categorías, documentos, cuarentena y USB', () => {
    const html = renderToStaticMarkup(
      <PolicyMapTable groups={[FINANZAS, VENTAS]} base={BASE} onOpen={noop} />,
    );
    expect(html).toContain('Mapa de políticas');
    for (const title of [
      'Credenciales',
      'Secretos',
      'Datos personales',
      'Documentos',
      'Cuarentena',
      'USB',
    ]) {
      expect(html).toContain(`>${title}</th>`);
    }
    expect(html).toContain('Abrir la política base');
    expect(html).toContain('Abrir la política de Finanzas');
    expect(html).toContain('Hereda la base');
    expect(html).toContain('Política propia');
    const rowOf = (name: string) => {
      const from = html.indexOf(`Abrir la política de ${name}`);
      const row = html.slice(from, html.indexOf('</tr>', from));
      return (row.match(/<td[^>]*>.*?<\/td>/gu) ?? []).map((cell) => cell.replace(/<[^>]+>/gu, ''));
    };
    // Origen, Credenciales, Secretos, Datos personales, Documentos, Cuarentena, USB, detalle.
    expect(rowOf('Finanzas').slice(0, 7)).toEqual([
      'Política propia',
      '1 de 7',
      'Ninguna',
      '1 de 3',
      '2 documentos',
      'Activa',
      'Solo lectura',
    ]);
    expect(rowOf('Ventas').slice(0, 4)).toEqual(['Hereda la base', '2 de 7', 'Ninguna', 'Ninguna']);
    // Cerrado, el detalle no se dibuja: la tabla no crece a lo ancho con los grupos.
    expect(html).not.toContain('b89Dlp__policyMapDetail"');
    expect(html).toContain('Ver los controles de Finanzas');
  });

  it('el detalle de un grupo lista las 11 reglas una por una', () => {
    const html = renderToStaticMarkup(
      <PolicyMapTable
        groups={[FINANZAS, VENTAS]}
        base={BASE}
        onOpen={noop}
        initialExpanded={['g-fin']}
      />,
    );
    for (const rule of DLP_RULES) expect(html).toContain(rule.label);
    expect(html).toContain('Ocultar los controles de Finanzas');
    const dni = DLP_RULES.find((rule) => rule.id === 'B89_PII_PERU_DNI_CONTEXTUAL')!;
    const slack = DLP_RULES.find((rule) => rule.id === 'B89_CRED_SLACK_TOKEN')!;
    expect(html).toContain(`${dni.label}<span class="b89VisuallyHidden">: activa</span>`);
    expect(html).toContain(`${slack.label}<span class="b89VisuallyHidden">: no</span>`);
  });

  it('un grupo propio sin mapa legible se marca, no se inventa', () => {
    const html = renderToStaticMarkup(
      <PolicyMapTable groups={[{ ...FINANZAS, policy: null }]} base={BASE} onOpen={noop} />,
    );
    expect(html).toContain('No disponible');
  });
});

describe('DLP · crear un grupo con su política', () => {
  it('ofrece todas las reglas, documentos, cuarentena y USB partiendo de la plantilla', () => {
    const html = renderToStaticMarkup(
      <PolicyPicker
        template={TEMPLATE}
        choice={choiceOf(TEMPLATE)}
        sourceName="la política base"
        onChange={noop}
      />,
    );
    for (const rule of DLP_RULES) expect(html).toContain(rule.label);
    expect(html).toContain('Reglas básicas · 1 de 6');
    expect(html).toContain('Reglas avanzadas · 1 de 7');
    expect(html).toContain('Proteger los 2 documentos de la política base');
    expect(html).toContain('Poner en cuarentena las copias exactas');
    expect(html).toContain('Bloquear');
    expect(html).not.toContain('Defender por identidad');
  });

  it('publica exactamente lo elegido: sin documentos no hay cuarentena', () => {
    const choice = { ...choiceOf(TEMPLATE), rules: ['B89_CRED_SLACK_TOKEN'], keepDocuments: false };
    expect(documentFromChoice(TEMPLATE, { ...choice, usb: 'block' })).toEqual({
      policyVersion: '1.2.0',
      enabledRuleIds: ['B89_CRED_SLACK_TOKEN'],
      fingerprintsSha256: [],
      fingerprintsTextV1: [],
      quarantineExactFingerprints: false,
      usbControl: {
        ...TEMPLATE.usbControl,
        enabled: true,
        engine: 'windows-local',
        access: 'block',
      },
    });
    expect(documentFromChoice(TEMPLATE, choiceOf(TEMPLATE)).fingerprintsSha256).toHaveLength(2);
  });

  it('conserva el catálogo por contenido cuando se mantienen los documentos', () => {
    const fingerprint = `text-v1:${'cd'.repeat(32)}`;
    const template = {
      ...TEMPLATE,
      fingerprintsTextV1: [fingerprint],
      fingerprintTextNames: { [fingerprint]: 'Anexo.docx' },
    };
    expect(choiceOf(template).keepDocuments).toBe(true);
    expect(documentFromChoice(template, choiceOf(template)).fingerprintsTextV1).toEqual([
      fingerprint,
    ]);
    expect(documentFromChoice(template, choiceOf(template)).fingerprintTextNames).toEqual({
      [fingerprint]: 'Anexo.docx',
    });
    expect(
      documentFromChoice(template, { ...choiceOf(template), keepDocuments: false })
        .fingerprintsTextV1,
    ).toEqual([]);
  });
});

describe('DLP · asistente para crear un grupo (tres pasos)', () => {
  const wizard = (
    initialStep: number,
    initialState?: Parameters<typeof GroupCreateWizard>[0]['initialState'],
  ) =>
    renderToStaticMarkup(
      <GroupCreateWizard
        groups={[FINANZAS, VENTAS]}
        endpoints={FLEET}
        onCreate={asyncNoop}
        onLoadTemplate={async () => TEMPLATE}
        onCancel={noop}
        onCreated={noop}
        initialStep={initialStep}
        initialState={initialState}
      />,
    );

  it('paso 1: nombre y política, heredada o propia con todos los controles', () => {
    const html = wizard(0, { name: 'Legal', template: TEMPLATE });
    expect(html).toContain('Nombre y política');
    expect(html).toContain('Seleccionar equipos');
    expect(html).toContain('Revisar y crear');
    expect(html).toContain('Heredar la política base');
    expect(html).toContain('Política propia: elegir qué incluye');
    for (const rule of DLP_RULES) expect(html).toContain(rule.label);
    expect(html).toContain('Memorias y discos USB');
    expect(html).toContain('Siguiente');
    expect(html).not.toContain('Atrás');
  });

  it('marca un nombre repetido', () => {
    expect(wizard(0, { name: 'finanzas' })).toContain('Ya existe un grupo con ese nombre.');
  });

  it('paso 2: equipos de cualquier grupo, con su grupo actual', () => {
    const html = wizard(1, { name: 'Legal', memberIds: ['PC-LIBRE'] });
    expect(html).toContain('1 seleccionados');
    expect(html).toContain('b89-dlp-create-member-PC-LIBRE');
    expect(html).toContain('b89-dlp-create-member-PC-FIN-1');
    expect(html).not.toContain('PC-FIN-OLD');
    expect(html).toContain('Atrás');
  });

  it('paso 3: resumen de nombre, política y traslados antes de crear', () => {
    const html = wizard(2, {
      name: 'Legal',
      template: TEMPLATE,
      memberIds: ['PC-LIBRE', 'PC-FIN-1'],
    });
    expect(html).toContain('Legal');
    expect(html).toContain('Propia, a partir de la política base: 2 de 13 reglas');
    expect(html).toContain('PC-LIBRE: Sin asignar → Legal');
    expect(html).toContain('PC-FIN-1: Finanzas → Legal');
    expect(html).toContain('Crear grupo');
    expect(wizard(2, { name: 'Legal' })).toContain('Hereda la política base');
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
        base={BASE}
        onOpen={noop}
        onCreate={asyncNoop}
        onLoadTemplate={async () => TEMPLATE}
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
    // «Qué incluye»: lo propio de Finanzas, la base para Ventas y Sin asignar.
    expect(html).toContain('Qué incluye');
    expect(html).toContain('2 de 13 reglas · 2 documentos (cuarentena) · USB: Solo lectura');
    expect(html).toContain('2 de 13 reglas · USB: Sin restricción');
    expect(html).toContain('Mapa de políticas');
    expect(html).toContain('Crear grupo');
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

describe('DLP · equipos de un grupo (como IAM)', () => {
  const panel = (canConfigure: boolean) =>
    renderToStaticMarkup(
      <GroupMembersPanel
        group={{ id: 'g-fin', name: 'Finanzas' }}
        groups={[FINANZAS, VENTAS]}
        endpoints={FLEET}
        canConfigure={canConfigure}
        onMove={asyncNoop}
      />,
    );

  it('lista sus equipos con el estado de la política y permite agregar o quitar', () => {
    const html = panel(true);
    expect(html).toContain('Equipos del grupo');
    expect(html).toContain('4 equipos');
    for (const host of ['PC-FIN-1', 'PC-FIN-2', 'PC-FIN-3', 'PC-FIN-4'])
      expect(html).toContain(host);
    expect(html).not.toContain('PC-FIN-OLD');
    expect(html).not.toContain('PC-LIBRE');
    expect(html).toContain('Con error');
    expect(html).toContain('Agregar equipos');
    expect(html).toContain('Quitar del grupo');
  });

  it('quien solo lee ve los equipos pero no los cambia', () => {
    const html = panel(false);
    expect(html).toContain('PC-FIN-1');
    expect(html).not.toContain('Agregar equipos');
    expect(html).not.toContain('Quitar del grupo');
  });

  it('un grupo vacío explica cómo sumar equipos', () => {
    const html = renderToStaticMarkup(
      <GroupMembersPanel
        group={{ id: 'g-ven', name: 'Ventas' }}
        groups={[FINANZAS, VENTAS]}
        endpoints={FLEET}
        canConfigure
        onMove={asyncNoop}
      />,
    );
    expect(html).toContain('aún no tiene equipos');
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
