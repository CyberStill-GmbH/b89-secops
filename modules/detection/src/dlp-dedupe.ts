import { createHash } from 'node:crypto';

import type { SecurityEvent } from '@b89/contracts';

/**
 * Deduplicación de hallazgos RabbitDLP (docs/31 · «una alerta por archivo con secretos nuevos»;
 * docs/10 · N22).
 *
 * El agente emite un evento por archivo, regla y escaneo; sin esto, cada reescaneo repetía las
 * alertas 101110/101111. La regla:
 *
 * - **En reposo** (101110, 101111, 101112, 101128): el equipo tiene un conjunto de secretos
 *   CONOCIDOS (tabla durable `dlp_known_secrets`, clave = hash de tenant + equipo + huella HMAC
 *   del valor que envía el agente ≥ 1.5.1). Un hallazgo alerta solo si trae al menos un secreto
 *   que el equipo aún no tenía; si todos son conocidos (reescaneo, archivo tocado, el mismo
 *   secreto copiado en otro archivo) no alerta nunca: queda en el SIEM y en el inventario. Una
 *   alerta por ARCHIVO (y regla de detección, para no esconder una credencial 101111 dentro de un dato
 *   personal 101110): lleva la clave `dlp-file:` y los eventos del mismo archivo que llegan
 *   dentro de `DLP_FILE_MERGE_WINDOW_MS` (las otras reglas del mismo escaneo) se suman a esa
 *   alerta en vez de abrir otra. Agentes anteriores (sin huella): equipo + detector + ruta.
 *   Copia exacta (101112/101128): equipo + SHA-256 del documento.
 * - **Archivos de entorno** (`.env`, `.env.*`, `*.env`; `envFile` de @b89/telemetry): sus
 *   secretos en reposo se inventarían y no alertan (`mode: 'inventory_only'`). No los vuelve
 *   conocidos: si el mismo secreto aparece en un archivo que no es de entorno, alerta una vez.
 * - **Salida** (101132, 101133, 101134, 101136 o cualquier hallazgo con zona de salida): siempre
 *   alerta, sea o no un archivo de entorno; solo se descarta la repetición exacta del mismo secreto
 *   (o archivo) por el mismo canal dentro de una hora.
 *
 * Las claves viajan como `entityKeys` de la alerta (`dlp-secret:`/`dlp-file:`/`dlp-egress:` +
 * hash): no revelan el secreto ni la ruta y la búsqueda usa el índice GIN de
 * `soc_alerts.entity_keys`.
 */
export const DLP_EXTENSION_NAMESPACE = 'b89.dlp' as const;

export const DLP_AT_REST_RULE_IDS: ReadonlySet<string> = new Set([
  '101110',
  '101111',
  '101112',
  '101128',
]);
export const DLP_EGRESS_RULE_IDS: ReadonlySet<string> = new Set([
  '101132',
  '101133',
  '101134',
  '101136',
]);
const EXACT_COPY_RULE_IDS: ReadonlySet<string> = new Set(['101112', '101128']);

export const DLP_AT_REST_DEDUPE_HORIZON_MS = 365 * 24 * 60 * 60 * 1000;
export const DLP_EGRESS_DEDUPE_HORIZON_MS = 60 * 60 * 1000;
/** Eventos del mismo archivo dentro de esta ventana se suman a la alerta ya abierta del archivo. */
export const DLP_FILE_MERGE_WINDOW_MS = 60 * 60 * 1000;

export interface DlpDedupePlan {
  /** `inventory_only`: secreto en reposo dentro de un archivo de entorno; no alerta. */
  readonly mode: 'at_rest' | 'egress' | 'inventory_only';
  /**
   * Claves de secreto que la alerta guarda en `entityKeys`. En reposo son las de
   * `dlp_known_secrets`: el evento es repetido si todas ya son conocidas.
   */
  readonly keys: readonly string[];
  /**
   * `dlp-file:<hash>` de archivo + regla de detección (en reposo, si hay ruta o SHA-256): una alerta por
   * archivo y nivel; una credencial (101111) no se esconde dentro de la alerta de un DNI (101110).
   */
  readonly fileKey?: string;
  /**
   * Hallazgo en reposo en código fuente (N22, 2026-12-21): el runtime lo pasa a inventario sin
   * alerta solo si el equipo `endpoint` pertenece a un grupo DLP de desarrollo.
   */
  readonly codeFile?: boolean;
  /** Identidades del equipo (id del agente, nombre, id RabbitDLP) para buscar su grupo DLP. */
  readonly endpointIds?: readonly string[];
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
  readonly envFile: boolean;
  readonly codeFile: boolean;
  readonly host?: string;
  readonly dlpEndpoint?: string;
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
    envFile: facts['envFile'] === true,
    codeFile: facts['codeFile'] === true,
    ...(text(facts['host']) ? { host: text(facts['host']) as string } : {}),
    ...(text(facts['dlpEndpoint']) ? { dlpEndpoint: text(facts['dlpEndpoint']) as string } : {}),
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
  const egress =
    DLP_EGRESS_RULE_IDS.has(ruleId) ||
    (DLP_AT_REST_RULE_IDS.has(ruleId) && facts.channel !== undefined);
  if (egress) {
    const channel = facts.channel ?? 'unknown';
    const subjects =
      facts.secretFingerprints.length > 0
        ? facts.secretFingerprints.map((fingerprint) => `s:${fingerprint}`)
        : [
            facts.fileSha256
              ? `f:${facts.fileSha256}`
              : facts.fileKey
                ? `p:${facts.fileKey}`
                : undefined,
          ];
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
  const fileSubject = facts.fileKey ?? facts.fileSha256;
  const fileKey = fileSubject
    ? { fileKey: `dlp-file:${digest(tenant, facts.endpoint, 'file-alert', ruleId, fileSubject)}` }
    : {};
  if (EXACT_COPY_RULE_IDS.has(ruleId)) {
    if (!facts.fileSha256) return undefined;
    return {
      mode: 'at_rest',
      keys: [`dlp-secret:${digest(tenant, facts.endpoint, 'document', facts.fileSha256)}`],
      ...fileKey,
      horizonMs: DLP_AT_REST_DEDUPE_HORIZON_MS,
      basis: 'document',
    };
  }
  // Secreto en un archivo de entorno: inventario, sin alerta (la salida ya se resolvió arriba).
  const mode = facts.envFile ? 'inventory_only' : 'at_rest';
  const code =
    mode === 'at_rest' && facts.codeFile
      ? {
          codeFile: true,
          endpointIds: [facts.endpoint, facts.host, facts.dlpEndpoint].filter(
            (id): id is string => !!id,
          ),
        }
      : {};
  if (facts.secretFingerprints.length > 0) {
    return {
      mode,
      keys: facts.secretFingerprints.map(
        (fingerprint) => `dlp-secret:${digest(tenant, facts.endpoint, 'secret', fingerprint)}`,
      ),
      ...fileKey,
      ...code,
      horizonMs: DLP_AT_REST_DEDUPE_HORIZON_MS,
      basis: 'fingerprint',
    };
  }
  // Agente anterior a 1.5.1: sin huella del valor, la unidad es detector + archivo.
  if (!facts.fileKey) return undefined;
  return {
    mode,
    keys: [
      `dlp-secret:${digest(tenant, facts.endpoint, 'file', facts.detector ?? '', facts.fileKey)}`,
    ],
    ...fileKey,
    ...code,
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
