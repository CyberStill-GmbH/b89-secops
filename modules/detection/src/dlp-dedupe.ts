import { createHash } from 'node:crypto';

import type { SecurityEvent } from '@b89/contracts';

/**
 * Deduplicación de hallazgos RabbitDLP por secreto (docs/31 · «una alerta por secreto»).
 *
 * El agente emite un evento por archivo y por escaneo; sin esto, el mismo secreto copiado en
 * varios archivos o reescaneado generaba cientos de alertas 101110/101111. La regla:
 *
 * - **En reposo** (101110, 101111, 101112, 101128): una alerta por secreto distinto y por equipo,
 *   para siempre (horizonte de un año). La clave es equipo + huella HMAC del valor que envía el
 *   agente ≥ 1.5.1, sin importar archivo ni detector. Un archivo con varios secretos alerta si
 *   alguno es nuevo. Agentes anteriores (sin huella): equipo + detector + ruta del archivo, así
 *   los reescaneos del mismo archivo dejan de alertar. Copia exacta (101112/101128): equipo +
 *   SHA-256 del documento.
 * - **Salida** (101132, 101133, 101134, 101136 o cualquier hallazgo con zona de salida): siempre
 *   alerta; solo se descarta la repetición exacta del mismo secreto (o archivo) por el mismo canal
 *   dentro de una hora.
 *
 * Las claves viajan como `entityKeys` de la alerta (`dlp-secret:`/`dlp-egress:` + hash): no
 * revelan el secreto ni la ruta y la búsqueda usa el índice GIN de `soc_alerts.entity_keys`. El
 * evento repetido no se pierde: sigue en el SIEM y en el inventario «Secretos encontrados».
 */
export const DLP_EXTENSION_NAMESPACE = 'b89.dlp' as const;

export const DLP_AT_REST_RULE_IDS: ReadonlySet<string> = new Set(['101110', '101111', '101112', '101128']);
export const DLP_EGRESS_RULE_IDS: ReadonlySet<string> = new Set(['101132', '101133', '101134', '101136']);
const EXACT_COPY_RULE_IDS: ReadonlySet<string> = new Set(['101112', '101128']);

export const DLP_AT_REST_DEDUPE_HORIZON_MS = 365 * 24 * 60 * 60 * 1000;
export const DLP_EGRESS_DEDUPE_HORIZON_MS = 60 * 60 * 1000;

export interface DlpDedupePlan {
  readonly mode: 'at_rest' | 'egress';
  /** Claves que la alerta guarda en `entityKeys`; el evento es repetido si todas ya existen. */
  readonly keys: readonly string[];
  readonly horizonMs: number;
  /** `fingerprint` (agente ≥ 1.5.1), `document` (copia exacta) o `file` (agente anterior). */
  readonly basis: 'fingerprint' | 'document' | 'file';
}

interface DlpFacts {
  readonly endpoint: string;
  readonly detector?: string;
  readonly secretFingerprints: readonly string[];
  readonly fileKey?: string;
  readonly fileSha256?: string;
  readonly channel?: string;
}

function readFacts(event: SecurityEvent): DlpFacts | undefined {
  const raw = (event.extensions as Readonly<Record<string, unknown>> | undefined)?.[
    DLP_EXTENSION_NAMESPACE
  ];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return undefined;
  const facts = raw as Readonly<Record<string, unknown>>;
  const text = (value: unknown): string | undefined =>
    typeof value === 'string' && value.length > 0 ? value : undefined;
  const endpoint = text(facts['endpoint']);
  if (!endpoint) return undefined;
  const fingerprints = Array.isArray(facts['secretFingerprints'])
    ? facts['secretFingerprints'].filter(
        (item): item is string => typeof item === 'string' && /^[0-9a-f]{16,64}$/u.test(item),
      )
    : [];
  const detector = text(facts['detector']);
  const fileKey = text(facts['fileKey']);
  const fileSha256 = text(facts['fileSha256']);
  const channel = text(facts['channel']);
  return {
    endpoint,
    secretFingerprints: fingerprints,
    ...(detector ? { detector } : {}),
    ...(fileKey ? { fileKey } : {}),
    ...(fileSha256 ? { fileSha256 } : {}),
    ...(channel ? { channel } : {}),
  };
}

function digest(...parts: readonly string[]): string {
  return createHash('sha256').update(parts.join('\u0000'), 'utf8').digest('hex').slice(0, 40);
}

/** Plan de deduplicación de un hallazgo DLP, o `undefined` si el evento no es uno deduplicable. */
export function dlpDedupePlan(event: SecurityEvent): DlpDedupePlan | undefined {
  const ruleId = event.detection?.rule.id;
  if (!ruleId) return undefined;
  const facts = readFacts(event);
  if (!facts) return undefined;
  const tenant = event.tenant.id;
  const egress = DLP_EGRESS_RULE_IDS.has(ruleId) || (DLP_AT_REST_RULE_IDS.has(ruleId) && facts.channel !== undefined);
  if (egress) {
    const channel = facts.channel ?? 'unknown';
    const subjects =
      facts.secretFingerprints.length > 0
        ? facts.secretFingerprints.map((fingerprint) => `s:${fingerprint}`)
        : [facts.fileSha256 ? `f:${facts.fileSha256}` : facts.fileKey ? `p:${facts.fileKey}` : undefined];
    if (subjects.some((subject) => subject === undefined)) return undefined;
    return {
      mode: 'egress',
      keys: (subjects as string[]).map(
        (subject) => `dlp-egress:${digest(tenant, facts.endpoint, ruleId, channel, subject)}`,
      ),
      horizonMs: DLP_EGRESS_DEDUPE_HORIZON_MS,
      basis: facts.secretFingerprints.length > 0 ? 'fingerprint' : 'file',
    };
  }
  if (!DLP_AT_REST_RULE_IDS.has(ruleId)) return undefined;
  if (EXACT_COPY_RULE_IDS.has(ruleId)) {
    if (!facts.fileSha256) return undefined;
    return {
      mode: 'at_rest',
      keys: [`dlp-secret:${digest(tenant, facts.endpoint, 'document', facts.fileSha256)}`],
      horizonMs: DLP_AT_REST_DEDUPE_HORIZON_MS,
      basis: 'document',
    };
  }
  if (facts.secretFingerprints.length > 0) {
    return {
      mode: 'at_rest',
      keys: facts.secretFingerprints.map(
        (fingerprint) => `dlp-secret:${digest(tenant, facts.endpoint, 'secret', fingerprint)}`,
      ),
      horizonMs: DLP_AT_REST_DEDUPE_HORIZON_MS,
      basis: 'fingerprint',
    };
  }
  // Agente anterior a 1.5.1: sin huella del valor, la unidad es detector + archivo.
  if (!facts.fileKey) return undefined;
  return {
    mode: 'at_rest',
    keys: [
      `dlp-secret:${digest(tenant, facts.endpoint, 'file', facts.detector ?? '', facts.fileKey)}`,
    ],
    horizonMs: DLP_AT_REST_DEDUPE_HORIZON_MS,
    basis: 'file',
  };
}

/**
 * `true` si las alertas previas ya cubren todas las claves del plan: el hallazgo no trae ningún
 * secreto nuevo para ese equipo (o es la misma salida repetida dentro de la ventana).
 */
export function isDlpRepeat(
  plan: DlpDedupePlan,
  previous: readonly { readonly entityKeys: readonly string[] }[],
): boolean {
  const seen = new Set(previous.flatMap((alert) => alert.entityKeys));
  return plan.keys.length > 0 && plan.keys.every((key) => seen.has(key));
}
