/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { B89ApiError } from '../api/client';
import type { B89ApiClient } from '../api/client';
import type { DlpEndpoint } from '../api/dlp';
import {
  connectionNoticeLabel,
  deviceSummary,
  endpointDisplayName,
  suggestedInstaller,
  agentVersionLabel,
  compareAgentVersions,
  newestAgentVersion,
  checkEnrollment,
  describeDiff,
  DLP_RULES,
  endpointHealth,
  fingerprintDocument,
  hasChanges,
  INSTALLER_LABEL,
  installerSteps,
  minutesLeft,
  nextVersion,
  offlineSteps,
  parseFingerprints,
  egressProtectionError,
  policyDiff,
  textFingerprintError,
  textFingerprintFileError,
  rolloutProgress,
  sortEndpoints,
  summarizeFleet,
  usbModeOf,
  usbPolicyForMode,
  usbStatusLabel,
  wizardReducer,
} from './dlp_model';
import type { WizardState } from './dlp_model';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

function endpoint(partial: Partial<DlpEndpoint> & { id: string }): DlpEndpoint {
  return {
    hostname: partial.id.toUpperCase(),
    agentId: 'a1',
    status: 'current',
    lastSeenAt: '2026-11-22T15:00:00.000Z',
    currentRevision: 3,
    currentPolicyVersion: '1.2.0',
    ...partial,
  };
}

describe('catálogo de reglas', () => {
  it('coincide con DLP_RULE_IDS de la API y del agente, en el mismo orden', () => {
    expect(DLP_RULES.map((rule) => rule.id)).toEqual([
      'B89_CRED_PRIVATE_KEY_PEM',
      'B89_CRED_GITHUB_TOKEN',
      'B89_CRED_SLACK_TOKEN',
      'B89_CRED_GOOGLE_API_KEY',
      'B89_CRED_AZURE_STORAGE_KEY',
      'B89_CRED_OPENAI_API_KEY',
      'B89_CRED_AWS_ACCESS_KEY_PAIR',
      'B89_SECRET_DATABASE_CONNECTION',
      'B89_SECRET_CREDENTIAL_ASSIGNMENT',
      'B89_PII_PERU_DNI_CONTEXTUAL',
      'B89_PII_PERU_RUC_CONTEXTUAL',
      'B89_PII_EIGHT_DIGITS',
      'B89_SECRET_SHORT_PASSWORD',
    ]);
    expect(DLP_RULES.filter((rule) => !rule.advanced)).toHaveLength(6);
  });

  it('nombra las marcas tal cual y en español', () => {
    const labels = DLP_RULES.map((rule) => rule.label).join(' | ');
    expect(labels).toContain('Tokens de GitHub');
    expect(labels).toContain('Tokens de Slack');
    expect(labels).not.toMatch(/holgura|Accede a|Principales/iu);
  });
});

describe('cifrado al salir', () => {
  const recipient = `age1${'q'.repeat(58)}`;

  it('exige la clave pública, rechaza la privada y valida las carpetas', () => {
    const base = {
      mode: 'egress' as const,
      recipient,
      egressRoots: ['C:\\Users\\*\\OneDrive', ' '],
    };
    expect(egressProtectionError(base)).toBeNull();
    expect(egressProtectionError({ ...base, recipient: null })).toContain('clave pública');
    expect(egressProtectionError({ ...base, recipient: 'AGE-SECRET-KEY-1ABC' })).toContain(
      'privada',
    );
    expect(egressProtectionError({ ...base, egressRoots: ['\\\\servidor\\x'] })).toContain(
      'carpeta local',
    );
    expect(egressProtectionError({ mode: 'off', recipient: null, egressRoots: [] })).toBeNull();
  });

  it('detecta el cambio sin confundir líneas vacías ni un servidor anterior', () => {
    const policy = {
      enabledRuleIds: [],
      fingerprintsSha256: [],
      quarantineExactFingerprints: false,
      usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
    };
    const changed = (egress: Parameters<typeof egressProtectionError>[0]) =>
      policyDiff(policy, [], [], false, policy.usbControl, undefined, undefined, egress)
        .egressProtectionChanged;
    expect(changed({ mode: 'off', recipient: null, egressRoots: ['', ' '] })).toBe(false);
    expect(changed({ mode: 'egress', recipient, egressRoots: [] })).toBe(true);
  });
});

describe('huellas y versión', () => {
  it('calcula el SHA-256 con los bytes que selecciona el operador', async () => {
    const bytes = Uint8Array.of(97, 98, 99);
    await expect(
      fingerprintDocument({ size: bytes.length, arrayBuffer: async () => bytes.buffer }),
    ).resolves.toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it.each([0, 25 * 1024 * 1024 + 1])('rechaza %s bytes antes de leer el archivo', async (size) => {
    const arrayBuffer = vi.fn();
    await expect(fingerprintDocument({ size, arrayBuffer })).rejects.toThrow('25 MiB');
    expect(arrayBuffer).not.toHaveBeenCalled();
  });

  it('normaliza, quita duplicados y señala líneas inválidas', () => {
    const parsed = parseFingerprints(
      `# catálogo\n${HASH_A.toUpperCase()}\n${HASH_A}\nno-es-hash\n\n${HASH_B}`,
    );
    expect(parsed.values).toEqual([HASH_A, HASH_B]);
    expect(parsed.invalid).toEqual([4]);
  });

  it('sube la versión menor', () => {
    expect(nextVersion('1.4.2')).toBe('1.5.0');
    expect(nextVersion('raro')).toBe('1.0.0');
  });
});

describe('cambios sin guardar', () => {
  it('dice qué reglas se activan o desactivan y cuántos documentos cambian', () => {
    const diff = policyDiff(
      {
        enabledRuleIds: ['B89_CRED_GITHUB_TOKEN', 'B89_CRED_SLACK_TOKEN'],
        fingerprintsSha256: [HASH_A],
        quarantineExactFingerprints: false,
        usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
      },
      ['B89_CRED_GITHUB_TOKEN', 'B89_PII_PERU_DNI_CONTEXTUAL'],
      [HASH_B],
    );
    expect(diff).toEqual({
      enabled: ['B89_PII_PERU_DNI_CONTEXTUAL'],
      disabled: ['B89_CRED_SLACK_TOKEN'],
      fingerprintsAdded: 1,
      fingerprintsRemoved: 1,
      textFingerprintsAdded: 0,
      textFingerprintsRemoved: 0,
      quarantineChanged: false,
      usbControlChanged: false,
      egressControlChanged: false,
      fingerprintNamesChanged: false,
      egressProtectionChanged: false,
      textFingerprintNamesChanged: false,
    });
    expect(describeDiff(diff)).toEqual([
      'Activa: Números de DNI',
      'Desactiva: Tokens de Slack',
      'Agrega 1 documento',
      'Quita 1 documento',
    ]);
  });

  it('cuenta los documentos por contenido aparte de la huella exacta', () => {
    const text = `text-v1:${'ab'.repeat(32)}`;
    const other = `text-v1:${'cd'.repeat(32)}`;
    const diff = policyDiff(
      {
        enabledRuleIds: [],
        fingerprintsSha256: [],
        fingerprintsTextV1: [text],
        quarantineExactFingerprints: false,
        usbControl: { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
      },
      [],
      [],
      false,
      { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] },
      undefined,
      {},
      undefined,
      [other],
    );
    expect(diff.textFingerprintsAdded).toBe(1);
    expect(diff.textFingerprintsRemoved).toBe(1);
    expect(diff.fingerprintsAdded).toBe(0);
    expect(describeDiff(diff)).toEqual([
      'Agrega 1 documento por contenido',
      'Quita 1 documento por contenido',
    ]);
    expect(hasChanges(diff)).toBe(true);
  });

  it('explica por qué no se pudo registrar un documento por contenido', () => {
    expect(textFingerprintFileError({ size: 0 })).toMatch(/vacío/u);
    expect(textFingerprintFileError({ size: 8 * 1024 * 1024 + 1 })).toMatch(/8 MiB/u);
    expect(textFingerprintFileError({ size: 12 })).toBeNull();
    expect(textFingerprintError('no_text')).toMatch(/no tiene texto/u);
    expect(textFingerprintError('extractor_unavailable')).toMatch(/comando de huellas/u);
    expect(textFingerprintError('otra')).toMatch(/No se pudo calcular/u);
  });
});

describe('estado de los equipos', () => {
  it('sin equipos lo dice en una línea', () => {
    expect(summarizeFleet([])).toMatchObject({
      total: 0,
      headline: 'Ningún equipo conectado',
      tone: 'subdued',
    });
  });

  it('todo al día', () => {
    expect(summarizeFleet([endpoint({ id: 'a' }), endpoint({ id: 'b' })]).headline).toBe(
      'Los 2 equipos tienen la política al día',
    );
    expect(summarizeFleet([endpoint({ id: 'a' })]).headline).toBe(
      'El equipo tiene la política al día',
    );
  });

  it('lo que necesita atención va primero y concuerda en número', () => {
    const fleet = [
      endpoint({ id: 'ok' }),
      endpoint({ id: 'off', status: 'offline' }),
      endpoint({ id: 'old', status: 're-enrollment-required' }),
      endpoint({ id: 'gone', status: 'revoked', revokedAt: '2026-11-20T00:00:00.000Z' }),
    ];
    const summary = summarizeFleet(fleet);
    expect(summary.total).toBe(3);
    expect(summary.headline).toBe('2 de 3 equipos necesitan atención');
    expect(
      summarizeFleet([endpoint({ id: 'a' }), endpoint({ id: 'b', status: 'offline' })]).headline,
    ).toBe('1 de 2 equipos necesita atención');
    expect(sortEndpoints(fleet).map((item) => item.id)).toEqual(['old', 'off', 'ok', 'gone']);
  });

  it('distingue «nunca se conectó» y no da por bueno un estado desconocido', () => {
    expect(endpointHealth(endpoint({ id: 'n', status: 'offline', lastSeenAt: null }))).toBe(
      'never',
    );
    expect(
      endpointHealth(endpoint({ id: 'x', status: 'nuevo' as unknown as DlpEndpoint['status'] })),
    ).toBe('offline');
  });

  it('cuenta quién ya aplicó la revisión, sin los revocados', () => {
    const fleet = [
      endpoint({ id: 'a', currentRevision: 4 }),
      endpoint({ id: 'b', currentRevision: 3, status: 'updating' }),
      endpoint({ id: 'c', currentRevision: null, status: 'offline' }),
      endpoint({ id: 'd', currentRevision: 4, status: 'revoked' }),
    ];
    expect(rolloutProgress(fleet, 4)).toEqual({ applied: 1, total: 3 });
  });
});

describe('instalación con asistente', () => {
  it('cada sistema se instala con su asistente gráfico, sin ZIP ni terminal', () => {
    expect(INSTALLER_LABEL).toEqual({
      windows: 'asistente de Windows (.exe)',
      macos: 'paquete del Instalador de macOS (.pkg)',
      linux: 'asistente de Linux (.run)',
    });
    for (const os of ['windows', 'macos', 'linux'] as const) {
      const steps = installerSteps(os).join(' ');
      expect(installerSteps(os)).toHaveLength(3);
      expect(steps).toContain('doble clic');
      expect(steps).toContain('la URL y la clave');
      expect(steps).not.toMatch(/\.zip|powershell|sudo|\.ps1|install-unix-endpoint/iu);
    }
    expect(installerSteps('windows').join(' ')).toContain('.exe');
    expect(installerSteps('macos').join(' ')).toContain('.pkg');
    expect(installerSteps('linux').join(' ')).toContain('.run');
  });
});

describe('asistente de conexión', () => {
  const token = {
    id: '11111111-1111-4111-8111-111111111111',
    token: 't'.repeat(43),
    expiresAt: '2026-11-22T15:30:00.000Z',
  };

  it('recorre crear → esperar → conectado', () => {
    let state: WizardState = { step: 'closed' };
    state = wizardReducer(state, { type: 'open' });
    expect(state).toMatchObject({ step: 'create', busy: false });
    state = wizardReducer(state, { type: 'creating' });
    expect(state).toMatchObject({ step: 'create', busy: true });
    state = wizardReducer(state, { type: 'created', token });
    expect(state).toEqual({ step: 'waiting', token });
    state = wizardReducer(state, { type: 'status', status: { state: 'waiting' } });
    state = wizardReducer(state, { type: 'status', status: { state: 'unknown' } });
    expect(state.step).toBe('waiting');
    state = wizardReducer(state, {
      type: 'status',
      status: { state: 'connected', hostname: 'PC-01', endpointId: token.id },
    });
    expect(state).toEqual({ step: 'connected', hostname: 'PC-01', endpointId: token.id });
  });

  it('vence sola al pasar la hora y no se reabre encima de una espera', () => {
    const waiting: WizardState = { step: 'waiting', token };
    expect(wizardReducer(waiting, { type: 'open' })).toBe(waiting);
    expect(wizardReducer(waiting, { type: 'tick', now: Date.parse(token.expiresAt) - 1 })).toBe(
      waiting,
    );
    expect(wizardReducer(waiting, { type: 'tick', now: Date.parse(token.expiresAt) })).toEqual({
      step: 'expired',
    });
    expect(minutesLeft(token.expiresAt, Date.parse('2026-11-22T15:01:30.000Z'))).toBe(29);
  });

  it('pedir reautenticación no es un error genérico', () => {
    const state = wizardReducer(
      { step: 'create', busy: true, error: null, stepUp: false },
      {
        type: 'createFailed',
        error: new B89ApiError('STEP_UP_REQUIRED', 403, null),
      },
    );
    expect(state).toEqual({ step: 'create', busy: false, error: null, stepUp: true });
  });

  it('consulta el estado de la clave y traduce las respuestas', async () => {
    const reply = (value: unknown) => ({ get: async () => value }) as unknown as B89ApiClient;
    const fail = (error: unknown) =>
      ({
        get: async () => {
          throw error;
        },
      }) as unknown as B89ApiClient;
    expect(
      await checkEnrollment(
        reply({ id: token.id, state: 'waiting', expiresAt: token.expiresAt, endpoint: null }),
        token.id,
      ),
    ).toEqual({ state: 'waiting' });
    expect(
      await checkEnrollment(
        reply({
          id: token.id,
          state: 'connected',
          expiresAt: token.expiresAt,
          endpoint: {
            id: token.id,
            hostname: 'PC-01',
            enrolledAt: token.expiresAt,
            lastSeenAt: null,
          },
        }),
        token.id,
      ),
    ).toEqual({ state: 'connected', hostname: 'PC-01', endpointId: token.id });
    expect(
      await checkEnrollment(
        reply({ id: token.id, state: 'expired', expiresAt: token.expiresAt, endpoint: null }),
        token.id,
      ),
    ).toEqual({ state: 'expired' });
    expect(
      await checkEnrollment(fail(new B89ApiError('RESOURCE_UNAVAILABLE', 404, null)), token.id),
    ).toEqual({ state: 'expired' });
    expect(await checkEnrollment(fail(new TypeError('red caída')), token.id)).toEqual({
      state: 'unknown',
    });
  });
});

describe('control USB', () => {
  const base = { enabled: false, supportedPlanConfirmed: false, allowedGroups: [] };
  it('traduce la política a un modo y vuelve sin perder grupos heredados', () => {
    expect(usbModeOf(base)).toBe('off');
    expect(usbModeOf({ ...base, enabled: true })).toBe('defender');
    const readOnly = usbPolicyForMode('read-only', base);
    expect(readOnly).toMatchObject({ enabled: true, engine: 'windows-local', access: 'read-only' });
    expect(usbModeOf(readOnly)).toBe('read-only');
    expect(usbModeOf(usbPolicyForMode('block', readOnly))).toBe('block');
    expect(usbPolicyForMode('off', readOnly)).toMatchObject({
      enabled: false,
      engine: 'windows-local',
    });
  });
  it('rotula el estado del equipo según el modo', () => {
    expect(usbStatusLabel('active', 'LOCAL_POLICY_ACTIVE', 'read-only')?.text).toBe(
      'USB solo lectura',
    );
    expect(usbStatusLabel('active', null, 'off')).toBeNull();
    expect(usbStatusLabel('error', 'LOCAL_APPLY_FAILED', 'block')?.tone).toBe('danger');
  });
});

describe('equipo sin conexión', () => {
  const now = Date.parse('2026-11-30T15:00:00.000Z');
  const off = (lastSeenAt: string | null): DlpEndpoint => ({
    id: 'e1',
    hostname: 'ADRIAN',
    agentId: null,
    status: 'offline',
    lastSeenAt,
    currentRevision: 1,
    currentPolicyVersion: '1.0.0',
  });
  it('propone diagnóstico primero y reinstalar solo si lleva días', () => {
    const recent = offlineSteps(off('2026-11-30T14:00:00.000Z'), now);
    expect(recent.join(' ')).toContain('Diagnosticar RabbitDLP');
    expect(recent.join(' ')).not.toContain('reinstala');
    expect(offlineSteps(off('2026-11-20T14:00:00.000Z'), now).join(' ')).toContain('reinstala');
    expect(offlineSteps({ ...off(null), status: 'current' }, now)).toEqual([]);
  });
});

describe('versión del agente', () => {
  const at = '2026-12-08T15:00:00.000Z';
  const running = (id: string, version: string | null, status: DlpEndpoint['status'] = 'current') =>
    endpoint({
      id,
      status,
      agent: version ? { version, platform: 'windows-x64', reportedAt: at } : null,
    });

  it('compara SemVer por número, no como texto', () => {
    expect(compareAgentVersions('1.10.0', '1.9.0')).toBeGreaterThan(0);
    expect(compareAgentVersions('1.2.0', '1.2.0')).toBe(0);
    expect(compareAgentVersions('1.2.0-rc.1', '1.2.0')).toBeLessThan(0);
    expect(compareAgentVersions('2.0.0', '1.99.99')).toBeGreaterThan(0);
  });

  it('marca como desactualizado lo que va detrás de la versión más nueva de la flota', () => {
    const fleet = [
      running('A', '1.2.0'),
      running('B', '1.3.0'),
      running('C', null),
      running('D', '9.0.0', 'revoked'),
    ];
    // Un equipo revocado no cuenta como referencia.
    const newest = newestAgentVersion(fleet);
    expect(newest).toBe('1.3.0');
    expect(agentVersionLabel(fleet[0]!, newest)).toEqual({
      text: 'RabbitDLP 1.2.0 · Windows x64',
      outdated: true,
    });
    expect(agentVersionLabel(fleet[1]!, newest).outdated).toBe(false);
    expect(agentVersionLabel(fleet[2]!, newest)).toEqual({
      text: 'Versión no informada',
      outdated: false,
    });
    expect(newestAgentVersion([running('C', null)])).toBeNull();
  });
});

describe('instalación de un clic (docs/33)', () => {
  it('propone el instalador del sistema del navegador; Windows recibe el instalador único', () => {
    expect(suggestedInstaller({ userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' })).toBe(
      'windows',
    );
    expect(suggestedInstaller({ userAgentData: { platform: 'Windows' } })).toBe('windows');
    expect(suggestedInstaller({ userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)' })).toBe(
      'macos',
    );
    expect(suggestedInstaller({ userAgent: 'Mozilla/5.0 (X11; Linux x86_64)' })).toBe('linux');
    expect(suggestedInstaller({ userAgent: 'Mozilla/5.0 (X11; Linux aarch64)' })).toBe('linux');
    expect(suggestedInstaller({})).toBe('windows');
  });

  it('muestra el alias sin ocultar el hostname y resume los datos del equipo', () => {
    expect(endpointDisplayName({ hostname: 'PC-ANA', displayName: 'Laptop de Ana' })).toBe(
      'Laptop de Ana',
    );
    expect(endpointDisplayName({ hostname: 'PC-ANA', displayName: '  ' })).toBe('PC-ANA');
    expect(endpointDisplayName({ hostname: 'PC-ANA' })).toBe('PC-ANA');
    expect(
      deviceSummary({
        device: {
          osFamily: 'windows',
          osVersion: '10.0.26100',
          architecture: 'arm64',
          chassisType: 'laptop',
        },
      }),
    ).toBe('Windows 10.0.26100 · ARM64 · Portátil');
    expect(
      deviceSummary({
        device: {
          osFamily: 'linux',
          osVersion: null,
          architecture: 'unknown',
          chassisType: 'unknown',
        },
      }),
    ).toBe('Linux · Arquitectura desconocida · Tipo de equipo desconocido');
    expect(deviceSummary({ device: null })).toBeNull();
    expect(deviceSummary({})).toBeNull();
  });

  it('describe el aviso de conexión sin confundirlo con una alerta', () => {
    expect(connectionNoticeLabel({})).toBeNull();
    expect(
      connectionNoticeLabel({
        connectionNotice: { state: 'sent', attempts: 1, sentAt: 'x', lastError: null },
      }),
    ).toEqual({
      tone: 'ok',
      text: 'Aviso de conexión enviado a Teams',
    });
    expect(
      connectionNoticeLabel({
        connectionNotice: { state: 'pending', attempts: 2, sentAt: null, lastError: 'HTTP_429' },
      })?.text,
    ).toBe('Aviso de conexión pendiente (reintento 2)');
    expect(
      connectionNoticeLabel({
        connectionNotice: { state: 'failed', attempts: 12, sentAt: null, lastError: 'HTTP_400' },
      }),
    ).toMatchObject({ tone: 'warn' });
  });
});
