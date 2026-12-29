/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { DlpEndpoint, DlpPolicy } from '../api/dlp';
import { DLP_RULES, policyDiff, summarizeFleet } from './dlp_model';
import type { InstallInput } from './dlp_model';
import {
  ConnectWizard,
  EgressProtectionPanel,
  EndpointList,
  FleetStatus,
  RolloutNotice,
  RulesPanel,
  SaveBar,
  StepUpNotice,
  UsbControlPanel,
} from './dlp_view';

const noop = () => undefined;
const POLICY: DlpPolicy = {
  revision: 7,
  policyVersion: '1.6.0',
  enabledRuleIds: DLP_RULES.filter((rule) => !rule.advanced).map((rule) => rule.id),
  fingerprintsSha256: [],
  quarantineExactFingerprints: false,
  usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
  updatedAt: '2026-11-22T14:00:00.000Z',
};

function endpoint(partial: Partial<DlpEndpoint> & { id: string }): DlpEndpoint {
  return {
    hostname: partial.id,
    agentId: 'a1',
    status: 'current',
    lastSeenAt: '2026-11-22T15:00:00.000Z',
    currentRevision: 7,
    currentPolicyVersion: '1.6.0',
    ...partial,
  };
}

const INSTALL: InstallInput = {
  os: 'windows',
  controlPlaneUrl: 'https://dev.security.b89.io/',
};

describe('DLP · estado de los equipos primero', () => {
  it('responde si hay algo que atender, sin relleno', () => {
    const fleet = [endpoint({ id: 'PC-OK' }), endpoint({ id: 'PC-OFF', status: 'offline' })];
    const markup = renderToStaticMarkup(
      <FleetStatus
        summary={summarizeFleet(fleet)}
        policy={POLICY}
        endpointsError={null}
        stale={false}
        onRetry={noop}
      />,
    );
    expect(markup).toContain('1 de 2 equipos necesita atención');
    expect(markup).toContain('1 con política al día');
    expect(markup).toContain('1 sin conexión');
    expect(markup).toContain('Política revisión 7');
    expect(markup).not.toContain('Versión 1.6.0');
    expect(markup).not.toContain('Sin dato');
    expect(markup).not.toContain('Reintentar');
  });

  it('estado desconocido cuando la lista no responde', () => {
    const markup = renderToStaticMarkup(
      <FleetStatus
        summary={null}
        policy={POLICY}
        endpointsError={new Error('x')}
        stale={false}
        onRetry={noop}
      />,
    );
    expect(markup).toContain('No se pudo consultar el estado de los equipos');
    expect(markup).toContain('Reintentar');
  });

  it('degradado: conserva los últimos datos y lo dice', () => {
    const markup = renderToStaticMarkup(
      <FleetStatus
        summary={summarizeFleet([endpoint({ id: 'A' })])}
        policy={POLICY}
        endpointsError={new Error('x')}
        stale
        onRetry={noop}
      />,
    );
    expect(markup).toContain('El equipo tiene la política al día');
    expect(markup).toContain('se muestran los últimos datos recibidos');
  });

  it('una política nunca guardada no muestra «revisión 0»', () => {
    const markup = renderToStaticMarkup(
      <FleetStatus
        summary={summarizeFleet([])}
        policy={{ ...POLICY, revision: 0, updatedAt: null }}
        endpointsError={null}
        stale={false}
        onRetry={noop}
      />,
    );
    expect(markup).toContain('Ningún equipo conectado');
    expect(markup).toContain('Política inicial del paquete');
    expect(markup).not.toContain('revisión 0');
  });
});

describe('DLP · lista de equipos', () => {
  it('vacía: una línea y el atajo para conectar el primero', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[]}
        policyRevision={7}
        canConfigure
        onRevoke={noop}
        onConnect={noop}
      />,
    );
    expect(markup).toContain('Aún no hay equipos conectados.');
    expect(markup).toContain('Conectar el primero');
    expect(markup).not.toContain('<table');
  });

  it('lo que necesita atención arriba, con qué hacer; revocados plegados', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[
          endpoint({ id: 'A-OK' }),
          endpoint({ id: 'B-OLD', status: 're-enrollment-required' }),
          endpoint({ id: 'C-LAG', status: 'updating', currentRevision: 5 }),
          endpoint({ id: 'D-GONE', status: 'revoked' }),
        ]}
        policyRevision={7}
        canConfigure
        onRevoke={noop}
      />,
    );
    expect(markup.indexOf('B-OLD')).toBeLessThan(markup.indexOf('C-LAG'));
    expect(markup.indexOf('C-LAG')).toBeLessThan(markup.indexOf('A-OK'));
    expect(markup).toContain('Revoca este equipo y vuelve a conectarlo con una clave nueva.');
    expect(markup).toContain('Tiene la revisión 5; la vigente es 7.');
    expect(markup).toMatch(/<details[^>]*><summary>Revocados \(1\)<\/summary>/u);
    expect(markup).not.toContain('Conectar el primero');
  });

  it('con el cifrado activo dice qué equipo no cifra y por qué', () => {
    const list = (encrypts: boolean) =>
      renderToStaticMarkup(
        <EndpointList
          endpoints={[
            endpoint({
              id: 'A',
              egressProtection: { status: 'active', code: null, checkedAt: null },
            }),
            endpoint({
              id: 'B',
              egressProtection: { status: 'error', code: 'PROTECT_TOOL_MISSING', checkedAt: null },
            }),
            endpoint({
              id: 'C',
              egressProtection: {
                status: 'not-applicable',
                code: 'MACOS_UNSUPPORTED',
                checkedAt: null,
              },
            }),
            endpoint({ id: 'D' }),
          ]}
          policyRevision={7}
          encrypts={encrypts}
          canConfigure
          onRevoke={noop}
        />,
      );
    const markup = list(true);
    expect(markup).toContain('Cifra al salir');
    expect(markup).toContain(
      'No cifra bien: falta el módulo de cifrado; reinstala el paquete actual',
    );
    expect(markup).toContain('No cifra: macOS aún no lo admite');
    expect(markup).toContain('No informa cifrado; actualiza el agente');
    expect(list(false)).not.toContain('Cifrado');
  });

  it('muestra la versión del agente y avisa si hay una más nueva en la flota', () => {
    const reportedAt = '2026-12-08T15:00:00.000Z';
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[
          endpoint({ id: 'OLD', agent: { version: '1.2.0', platform: 'windows-x64', reportedAt } }),
          endpoint({ id: 'NEW', agent: { version: '1.3.0', platform: 'linux-arm64', reportedAt } }),
          endpoint({ id: 'LEGACY' }),
        ]}
        policyRevision={7}
        canConfigure
        onRevoke={noop}
      />,
    );
    expect(markup).toContain('RabbitDLP 1.2.0 · Windows x64');
    expect(markup).toContain('RabbitDLP 1.3.0 · Linux ARM64');
    expect(markup).toContain('hay una versión más nueva (1.3.0)');
    expect(markup.match(/hay una versión más nueva/gu)).toHaveLength(1);
    expect(markup).toContain('Versión no informada');
  });

  it('un equipo sin conexión también se puede revocar (portátil perdido)', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[endpoint({ id: 'LOST', status: 'offline' })]}
        policyRevision={7}
        canConfigure
        onRevoke={noop}
      />,
    );
    expect(markup).toContain('aria-label="Revocar LOST"');
  });

  it('en pantallas angostas cada celda lleva su rótulo para la vista apilada', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[endpoint({ id: 'A' })]}
        policyRevision={7}
        usbMode="block"
        canConfigure
        onRevoke={noop}
      />,
    );
    expect(markup).toContain('b89Dlp__endpointTable');
    expect(markup).toContain('data-label="Estado"');
    expect(markup).toContain('data-label="USB"');
    expect(markup).toContain('data-label="Último contacto"');
  });

  it('solo lectura: sin revocar ni conectar', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[endpoint({ id: 'A' })]}
        policyRevision={7}
        canConfigure={false}
        onRevoke={noop}
      />,
    );
    expect(markup).not.toContain('Revocar');
    const empty = renderToStaticMarkup(
      <EndpointList endpoints={[]} policyRevision={7} canConfigure={false} onRevoke={noop} />,
    );
    expect(empty).not.toContain('Conectar');
  });
});

describe('DLP · qué detecta', () => {
  const render = (canConfigure: boolean, rules = POLICY.enabledRuleIds) =>
    renderToStaticMarkup(
      <RulesPanel
        rules={rules}
        fingerprintsText=""
        fingerprintError={null}
        canConfigure={canConfigure}
        onToggle={noop}
        onFingerprintsChange={noop}
        onImport={noop}
        onRegister={noop}
        registering={false}
      />,
    );

  it('interruptores con nombres en español; el ID técnico no se ve', () => {
    const markup = render(true);
    expect(markup).toContain('Tokens de Slack');
    expect(markup).toContain('Tokens de GitHub');
    expect(markup).toContain('6 de 13 reglas');
    for (const rule of DLP_RULES) expect(markup).not.toContain(rule.id);
    expect(markup).not.toMatch(/holgura|Accede a|Reglas principales/iu);
  });

  it('avanzadas plegadas; documentos protegidos visibles con su nombre y «Quitar»', () => {
    const markup = render(true);
    expect(markup).toContain('<summary>Reglas avanzadas · 0 de 7 activas</summary>');
    expect(markup).toContain('Documentos protegidos · 0');
    expect(markup).toContain('Agregar documentos');
    expect(markup).toContain('<summary>Avanzado: pegar o importar huellas SHA-256</summary>');
    expect(markup).not.toMatch(/<details[^>]*open/u);
    // Con una avanzada activa, su grupo se abre para que se vea.
    expect(render(true, [...POLICY.enabledRuleIds, 'B89_PII_PERU_DNI_CONTEXTUAL'])).toMatch(
      /<details[^>]*open=""[^>]*><summary>Reglas avanzadas · 1 de 7/u,
    );
  });

  it('solo lectura: interruptores deshabilitados y sin importar', () => {
    const markup = render(false);
    expect(markup).toContain('disabled=""');
    expect(markup).not.toContain('Importar');
  });
});

describe('DLP · guardar', () => {
  const props = {
    saving: false,
    stepUp: false,
    conflict: false,
    logoutHref: '/app/b89/logout',
    onSave: noop,
    onDiscard: noop,
    onReload: noop,
    onDismissStepUp: noop,
  };

  it('no aparece sin cambios', () => {
    expect(
      renderToStaticMarkup(
        <SaveBar diff={policyDiff(POLICY, POLICY.enabledRuleIds, [])} {...props} />,
      ),
    ).toBe('');
  });

  it('dice exactamente qué cambiará', () => {
    const diff = policyDiff(
      POLICY,
      POLICY.enabledRuleIds.filter((id) => id !== 'B89_CRED_SLACK_TOKEN'),
      ['a'.repeat(64)],
    );
    const markup = renderToStaticMarkup(<SaveBar diff={diff} {...props} />);
    expect(markup).toContain('Desactiva: Tokens de Slack');
    expect(markup).toContain('Agrega 1 documento');
    expect(markup).toContain('Guardar y enviar a los equipos');
    expect(markup).not.toContain('vuelve a iniciar sesión');
  });

  it('la reautenticación aparece solo tras intentar guardar', () => {
    const diff = policyDiff(POLICY, [], []);
    const markup = renderToStaticMarkup(<SaveBar diff={diff} {...props} stepUp />);
    expect(markup).toContain('Para guardar, vuelve a iniciar sesión');
    expect(markup).toContain('Cerrar sesión y volver a entrar');
  });

  it('conflicto: ofrece cargar la versión nueva', () => {
    const markup = renderToStaticMarkup(
      <SaveBar diff={policyDiff(POLICY, POLICY.enabledRuleIds, [])} {...props} conflict />,
    );
    expect(markup).toContain('Alguien guardó otra versión');
    expect(markup).not.toContain('Guardar y enviar');
  });

  it('tras guardar: qué cambió y cuántos equipos ya aplicaron la revisión', () => {
    const progress = renderToStaticMarkup(
      <RolloutNotice
        revision={8}
        changes={['Desactiva: Tokens de Slack']}
        applied={1}
        total={3}
        onDismiss={noop}
      />,
    );
    expect(progress).toContain('Revisión 8 guardada · 1 de 3 equipos la aplicaron');
    expect(progress).toContain('Desactiva: Tokens de Slack');
    const done = renderToStaticMarkup(
      <RolloutNotice revision={8} changes={[]} applied={3} total={3} onDismiss={noop} />,
    );
    expect(done).toContain('Revisión 8 aplicada en los 3 equipos');
    const none = renderToStaticMarkup(
      <RolloutNotice revision={8} changes={[]} applied={0} total={0} onDismiss={noop} />,
    );
    expect(none).toContain('No hay equipos conectados que la reciban');
  });
});

describe('DLP · asistente de conexión', () => {
  const props = {
    install: INSTALL,
    now: Date.parse('2026-11-22T15:02:00.000Z'),
    logoutHref: '/app/b89/logout',
    onInstallChange: noop,
    onCreate: noop,
    onCancel: noop,
    onClose: noop,
  };
  const token = {
    id: '11111111-1111-4111-8111-111111111111',
    token: 'SECRETO_DE_PRUEBA_0123456789abcdefghijklmnop',
    expiresAt: '2026-11-22T15:30:00.000Z',
  };

  it('cerrado no ocupa espacio', () => {
    expect(renderToStaticMarkup(<ConnectWizard state={{ step: 'closed' }} {...props} />)).toBe('');
  });

  it('paso 1: crear la clave, en 3 pasos numerados', () => {
    const markup = renderToStaticMarkup(
      <ConnectWizard
        state={{ step: 'create', busy: false, error: null, stepUp: false }}
        {...props}
      />,
    );
    expect(markup).toContain('Crear una clave');
    expect(markup).toContain('Instalar en el equipo');
    expect(markup).toContain('Esperar a que aparezca');
    expect(markup).toContain('aria-current="step"');
    expect(markup).toContain('vence en 30 minutos');
    expect(markup).not.toContain('vuelve a iniciar sesión');
  });

  it('paso 1 con step-up: el aviso aparece en el paso que lo pidió', () => {
    const markup = renderToStaticMarkup(
      <ConnectWizard
        state={{ step: 'create', busy: false, error: null, stepUp: true }}
        {...props}
      />,
    );
    expect(markup).toContain('Para crear la clave, vuelve a iniciar sesión');
  });

  it('pasos 2 y 3: abrir el asistente, URL y clave para pegar, espera automática', () => {
    const markup = renderToStaticMarkup(
      <ConnectWizard state={{ step: 'waiting', token }} {...props} />,
    );
    expect(markup).toContain('asistente de Windows (.exe)');
    expect(markup).toContain('doble clic');
    expect(markup).toContain('https://dev.security.b89.io<');
    expect(markup).toContain('Copiar URL');
    expect(markup).toContain('Copiar clave');
    expect(markup).toContain(token.token);
    // Nada de comandos ni paquetes ZIP: el asistente pide carpetas, Wazuh y clave.
    expect(markup).not.toMatch(/\.ps1|\.zip|sudo|<pre/u);
    expect(markup).toContain('Esperando al equipo');
    expect(markup).toContain('La clave vence en 28 min.');
    expect(markup).toContain('Cancelar y anular la clave');
  });

  it('macOS y Linux reciben su propio instalador', () => {
    const mac = renderToStaticMarkup(
      <ConnectWizard
        state={{ step: 'waiting', token }}
        {...props}
        install={{ ...INSTALL, os: 'macos' }}
      />,
    );
    expect(mac).toContain('Instalador de macOS (.pkg)');
    expect(mac).toContain('aria-pressed="true"');
    const linux = renderToStaticMarkup(
      <ConnectWizard
        state={{ step: 'waiting', token }}
        {...props}
        install={{ ...INSTALL, os: 'linux' }}
      />,
    );
    expect(linux).toContain('asistente de Linux (.run)');
    expect(linux).not.toContain('sudo');
  });

  it('conectado y vencido', () => {
    const connected = renderToStaticMarkup(
      <ConnectWizard
        state={{ step: 'connected', hostname: 'PC-01', endpointId: token.id }}
        {...props}
      />,
    );
    expect(connected).toContain('PC-01 se conectó');
    expect(connected).toContain('Conectar otro equipo');
    const expired = renderToStaticMarkup(<ConnectWizard state={{ step: 'expired' }} {...props} />);
    expect(expired).toContain('La clave venció');
    expect(expired).toContain('Crear otra clave');
  });
});

describe('DLP · reautenticación', () => {
  it('lleva a cerrar sesión y permite posponer', () => {
    const markup = renderToStaticMarkup(
      <StepUpNotice action="revocar un equipo" logoutHref="/b89/logout" onDismiss={noop} />,
    );
    expect(markup).toContain('Para revocar un equipo, vuelve a iniciar sesión');
    expect(markup).toContain('Ahora no');
  });
});

describe('DLP · cifrado al salir', () => {
  const render = (overrides = {}, usbMode: 'off' | 'block' = 'off') =>
    renderToStaticMarkup(
      <EgressProtectionPanel
        policy={{ mode: 'egress', recipient: 'age1abc', egressRoots: ['C:\\Nube'], ...overrides }}
        usbMode={usbMode}
        canConfigure
        validationError={null}
        onChange={noop}
      />,
    );

  it('explica qué hace, pide solo la clave pública y dice qué no cubre', () => {
    const markup = render();
    expect(markup).toContain('alerta P1');
    expect(markup).toContain('Clave pública de la empresa');
    expect(markup).toContain('C:\\Nube');
    expect(markup).toContain('No cubre lo que se sube desde el navegador');
    expect(markup).not.toContain('AGE-SECRET-KEY');
    expect(markup).not.toContain('ya impide copiar');
  });

  it('avisa si el control de USB ya bloquea la copia', () => {
    expect(render({}, 'block')).toContain('ya impide copiar');
    expect(render({ mode: 'off' })).toContain('Apagado');
  });
});

describe('DLP · USB sin Active Directory', () => {
  it('ofrece tres modos locales y no pide SIDs ni licencia de Defender', () => {
    const markup = renderToStaticMarkup(
      <UsbControlPanel
        policy={{
          enabled: true,
          engine: 'windows-local',
          access: 'read-only',
          supportedPlanConfirmed: false,
          allowedGroups: [],
        }}
        canConfigure
        validationError={null}
        onChange={noop}
      />,
    );
    expect(markup).toContain('Sin restricción');
    expect(markup).toContain('Solo lectura');
    expect(markup).toContain('Bloquear');
    expect(markup).toMatch(/value="read-only"[^>]*checked=""|checked=""[^>]*value="read-only"/u);
    expect(markup).not.toContain('SID autorizado');
    expect(markup).not.toContain('Confirmo que los equipos tienen Defender');
  });

  it('marca la política heredada por SID para poder salir de ella', () => {
    const markup = renderToStaticMarkup(
      <UsbControlPanel
        policy={{ enabled: true, supportedPlanConfirmed: true, allowedGroups: [] }}
        canConfigure
        validationError={null}
        onChange={noop}
      />,
    );
    expect(markup).toContain('modo heredado por identidad');
  });

  it('un equipo sin conexión trae los pasos para resolverlo y el estado USB', () => {
    const markup = renderToStaticMarkup(
      <EndpointList
        endpoints={[
          endpoint({
            id: 'ADRIAN',
            status: 'offline',
            lastSeenAt: '2026-11-20T15:00:00.000Z',
            usbControlStatus: 'conflict',
            usbControlCode: 'LOCAL_POLICY_CONFLICT',
          }),
        ]}
        policyRevision={7}
        usbMode="read-only"
        canConfigure
        now={Date.parse('2026-11-30T15:00:00.000Z')}
        onRevoke={noop}
      />,
    );
    expect(markup).toContain('Cómo resolverlo');
    expect(markup).toContain('Diagnosticar RabbitDLP');
    expect(markup).toContain('reinstala el paquete actual');
    expect(markup).toContain('otra directiva local o GPO');
    expect(markup).toContain('Por atender (1)');
  });
});

describe('DLP · documentos protegidos con nombre', () => {
  it('lista el nombre del documento, su huella corta y «Quitar»', () => {
    const hash = 'a'.repeat(64);
    const markup = renderToStaticMarkup(
      <RulesPanel
        rules={[]}
        fingerprintsText={hash}
        fingerprintError={null}
        fingerprintNames={{ [hash]: 'Contrato confidencial.pdf' }}
        quarantineExactFingerprints={false}
        canConfigure
        onToggle={() => undefined}
        onFingerprintsChange={() => undefined}
        onQuarantineChange={() => undefined}
        onImport={() => undefined}
        onRegister={() => undefined}
        registering={false}
      />,
    );
    expect(markup).toContain('Contrato confidencial.pdf');
    expect(markup).toContain('aaaaaaaaaaaa…');
    expect(markup).toContain('Quitar Contrato confidencial.pdf del monitoreo');
  });

  it('ofrece registrar por contenido y lista la huella text-v1 sin activar la cuarentena', () => {
    const fingerprint = `text-v1:${'ab'.repeat(32)}`;
    const markup = renderToStaticMarkup(
      <RulesPanel
        rules={[]}
        fingerprintsText=""
        fingerprintError={null}
        quarantineExactFingerprints={false}
        canConfigure
        onToggle={() => undefined}
        onFingerprintsChange={() => undefined}
        onQuarantineChange={() => undefined}
        onImport={() => undefined}
        onRegister={() => undefined}
        registering={false}
        textFingerprints={[fingerprint]}
        textFingerprintNames={{ [fingerprint]: 'Anexo.docx' }}
        textFingerprintErrorMessage={null}
        registeringText={false}
        onRegisterText={() => undefined}
        onRemoveTextFingerprint={() => undefined}
      />,
    );
    expect(markup).toContain('Registrar por contenido');
    expect(markup).toContain('Anexo.docx');
    expect(markup).toContain('no mueve el archivo a cuarentena');
    expect(markup).toContain('Quitar Anexo.docx del monitoreo por contenido');
    expect(markup).toContain('Poner en cuarentena copias exactas');
  });
});
