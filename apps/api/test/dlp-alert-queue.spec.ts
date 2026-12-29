/**
 * RabbitDLP → cola de alertas del SOC, de punta a punta en la API.
 *
 * Fija el tramo que dejó de entregar hallazgos DLP a la cola: un documento de `wazuh-alerts-*`
 * con la forma que produce el manager para el `localfile` JSON de Ferrispector (campos del
 * agente en `data.*`, `file_size_bytes` como texto, timestamp `+0000`) pasa por la ingesta real
 * (`createWazuhIngestion`), se normaliza, se prioriza y termina como alerta abierta que la consola
 * encuentra con el filtro de la pantalla DLP (`q=B89 DLP`, `dlpAlertsHref`).
 *
 * El hallazgo de dato sensible (101110, nivel 5 → severidad media) es el que más se pierde: sin el
 * motivo `DATA_EXPOSURE` (priorización 1.3.0) queda `below_threshold`, la marca de agua avanza y
 * el evento no se vuelve a evaluar. La salud del agente (101113, nivel 3) no abre alerta.
 */

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { EventQuery, ProviderRecord, SecurityEventProvider } from '@b89/connectors';
import type { InMemorySoc } from '@b89/soc';

import { buildApi } from '../src/bootstrap.js';
import type { SecOpsRuntime } from '../src/runtime/secops-runtime.js';
import { createWazuhIngestion } from '../src/runtime/wazuh-ingestion.js';

const DESCRIPTIONS: Readonly<Record<string, string>> = {
  '101110':
    'B89 DLP: Ferrispector encontró datos sensibles en un archivo del equipo PC-PRUEBA-01 (regla B89_PII_PERU_DNI_CONTEXTUAL).',
  '101111':
    'B89 DLP: Ferrispector encontró una credencial guardada en un archivo del equipo PC-PRUEBA-01 (regla B89_CRED_GITHUB_TOKEN).',
  '101112':
    'B89 DLP: apareció una copia exacta de un documento protegido en el equipo PC-PRUEBA-01.',
  '101113': 'B89 DLP: Ferrispector no pudo consultar la política en el servidor.',
  '101160':
    'B89 DLP: correo con credencial hacia externo@socio.example desde ana@empresa.example (auditoría, regla RabbitDLP - Credenciales en el texto).',
  '101161':
    'B89 DLP: Exchange rechazó un correo con credencial hacia fuera@partner.example desde luis@empresa.example (regla RabbitDLP - Credenciales en adjuntos).',
};

/** Documento del Indexer tal como lo deja el manager para una línea de `events.jsonl`. */
function ferrispectorAlert(
  id: string,
  at: string,
  rule: { id: string; level: number; groups: string[]; mitre?: Record<string, string[]> },
  data: Record<string, unknown>,
): ProviderRecord {
  return {
    sourceRecordId: id,
    dataset: 'wazuh-alerts',
    occurredAt: at,
    collectedAt: at,
    metadata: {},
    raw: {
      timestamp: at.replace('Z', '+0000'),
      rule: { ...rule, description: DESCRIPTIONS[rule.id], firedtimes: 1, mail: false },
      agent: {
        id: '017',
        name: 'PC-PRUEBA-01',
        ip: '192.0.2.17',
        labels: { b89: { policy: 'windows-workstations' } },
      },
      manager: { name: 'wazuh.manager' },
      id: `1765190000.${id}`,
      decoder: { name: 'json' },
      data: {
        integration: 'b89_ferrispector',
        endpoint: 'PC-PRUEBA-01',
        observed_at: at,
        ...data,
      },
      location: 'C:\\ProgramData\\B89\\Ferrispector\\events.jsonl',
    },
  };
}

function mailAlert(
  id: string,
  at: string,
  rule: { id: string; level: number },
  data: Record<string, unknown>,
): ProviderRecord {
  return {
    sourceRecordId: id,
    dataset: 'wazuh-alerts',
    occurredAt: at,
    collectedAt: at,
    metadata: {},
    raw: {
      timestamp: at.replace('Z', '+0000'),
      rule: {
        ...rule,
        description: DESCRIPTIONS[rule.id],
        firedtimes: 1,
        mail: false,
        groups: ['b89_dlp', 'b89_mail_dlp', 'b89_exfiltration'],
      },
      agent: { id: '000', name: 'wazuh.manager' },
      manager: { name: 'wazuh.manager' },
      id: `1765190000.${id}`,
      decoder: { name: 'json' },
      data,
      location: '/var/ossec/logs/b89-collectors/mail-trace.jsonl',
    },
  };
}

function finding(
  id: string,
  at: string,
  ruleId: string,
  level: number,
  yara: string,
): ProviderRecord {
  return ferrispectorAlert(
    id,
    at,
    // Grupos tal como los deja el manager: el `<group>` del fichero de reglas va primero.
    {
      id: ruleId,
      level,
      groups: ['windows', 'sysmon', 'b89_endpoint', 'b89_dlp', 'b89_endpoint'],
      ...(ruleId === '101111'
        ? {
            mitre: {
              id: ['T1552.001'],
              tactic: ['Credential Access'],
              technique: ['Credentials In Files'],
            },
          }
        : {}),
    },
    {
      event_type: 'match',
      yara_rule_id: yara,
      file_sha256: 'a'.repeat(64),
      file_extension: '.txt',
      file_size_bytes: '36',
      policy_sha256: 'b'.repeat(64),
    },
  );
}

describe('hallazgos RabbitDLP en la cola del SOC', () => {
  let runtime: SecOpsRuntime;
  let stop: () => Promise<void>;

  beforeAll(async () => {
    const built = await buildApi({ B89_PROFILE: 'test' }, () => {});
    runtime = built.runtime;
    stop = built.stop;
  });

  afterAll(async () => {
    await stop();
  });

  it('cada hallazgo 101110–101112 abre una alerta que la pantalla DLP encuentra; la salud no', async () => {
    const minutesAgo = (minutes: number) =>
      new Date(runtime.now().getTime() - minutes * 60_000).toISOString();
    const docs = [
      finding('dlp-sensitive', minutesAgo(12), '101110', 5, 'B89_PII_PERU_DNI_CONTEXTUAL'),
      finding('dlp-credential', minutesAgo(11), '101111', 8, 'B89_CRED_GITHUB_TOKEN'),
      finding('dlp-fingerprint', minutesAgo(10), '101112', 10, 'B89_DLP_EXACT_FILE_FINGERPRINT'),
      ferrispectorAlert(
        'dlp-health',
        minutesAgo(9),
        {
          id: '101113',
          level: 3,
          groups: ['windows', 'sysmon', 'b89_endpoint', 'b89_dlp', 'b89_dlp_health'],
        },
        { event_type: 'policy_sync_error', error_code: 'DLP_POLICY_UNAVAILABLE' },
      ),
      mailAlert(
        'mail-audit',
        minutesAgo(8),
        { id: '101160', level: 8 },
        {
          integration: 'b89_mail_dlp',
          event_type: 'credential_mail_external',
          sender: 'ana@empresa.example',
          recipient: 'externo@socio.example',
          recipient_scope: 'external',
          mail_action: 'audit',
          rule_kind: 'credential',
          rule_name: 'RabbitDLP - Credenciales en el texto',
        },
      ),
      mailAlert(
        'mail-block',
        minutesAgo(7),
        { id: '101161', level: 12 },
        {
          integration: 'b89_mail_dlp',
          event_type: 'credential_mail_external',
          sender: 'luis@empresa.example',
          recipient: 'fuera@partner.example',
          recipient_scope: 'external',
          mail_action: 'blocked',
          rule_kind: 'credential',
          rule_name: 'RabbitDLP - Credenciales en adjuntos',
        },
      ),
    ];
    const provider = {
      readPage: async (query: EventQuery) => ({
        items: docs.filter((doc) => doc.occurredAt! >= query.from && doc.occurredAt! <= query.to),
        hasMore: false,
      }),
    } as unknown as SecurityEventProvider;
    const soc = runtime.soc as InMemorySoc;
    const tenantId = [...soc.alertRows.values()][0]?.tenantId ?? 'tenant-dlp';
    soc.alertRows.clear();
    soc.ingestion.cursors.clear();

    const loop = createWazuhIngestion({
      runtime,
      tenantId,
      sourceId: 'wazuh-indexer',
      intervalMs: 60_000,
      initialLookbackMs: 3_600_000,
      onError: () => undefined,
      provider,
    });
    loop.start();
    await new Promise((resolve) => setTimeout(resolve, 300));
    await loop.stop();

    const queue = await runtime.soc.listAlerts({ tenantId, status: 'open', search: 'b89 dlp' });
    const byRule = new Map(queue.items.map((alert) => [alert.ruleId, alert]));
    expect([...byRule.keys()].sort()).toEqual(['101110', '101111', '101112', '101160', '101161']);
    expect(byRule.get('101110')?.priority).toBe('P3');
    expect(byRule.get('101111')?.priority).toBe('P2');
    expect(byRule.get('101112')?.priority).toBe('P2');
    expect(byRule.get('101160')?.priority).toBe('P2');
    expect(byRule.get('101161')?.priority).toBe('P1');
    for (const alert of queue.items) {
      expect(alert.title).toMatch(/^B89 DLP: /u);
      expect(alert.reasons.map((reason) => reason.code)).toContain('DATA_EXPOSURE');
      expect(JSON.stringify(alert)).not.toMatch(/subject|message body|\\\\Users\\\\/iu);
    }
  });
});
