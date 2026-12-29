/**
 * C-16 — priorización B89 sobre alertas ya detectadas por el proveedor de origen.
 *
 * Esto **no** es un motor de detección y no reimplementa el ruleset del SIEM. El
 * proveedor decide que algo es una alerta; B89 decide qué merece la atención de un
 * analista hoy, usando contexto que el SIEM no tiene: qué identidades son privilegiadas,
 * qué activos son críticos y qué ventanas de mantenimiento están abiertas.
 *
 * Cada ajuste deja un reason code. Un analista debe poder responder "¿por qué está esto
 * arriba?" sin leer código, y una prioridad sin razones sería incontestable.
 *
 * Historial del ruleset:
 *
 * - 1.0.0: severidad, identidad privilegiada, activo crítico/expuesto, intrusión exitosa,
 *   repetición, supresión por mantenimiento o regla benigna.
 * - 1.1.0: cuentas break-glass (siempre P1 y no suprimibles), correlación por entidad
 *   (`CORRELATED_ENTITY`) y cadena de compromiso de cuenta (`ATTACK_CHAIN`); comparación de
 *   identidades y activos sin distinguir mayúsculas, porque los UPN de Entra no las
 *   distinguen y una diferencia de capitalización no puede apagar un ajuste.
 * - 1.2.0 (2026-11-25, docs/detection-engineering/07): una alerta del proveedor de severidad
 *   media o menor solo se promueve con contexto de negocio o de ataque
 *   (`PROMOTION_CONTEXT_REASONS`). Antes, todo nivel de origen 4–7 (medium = 40 ≥ 35) abría una
 *   alerta P3 por sí solo, y la repetición del mismo ruido sumaba puntos en vez de agrupar.
 *   Los puntajes y prioridades no cambian; cambia qué se promueve (`isPromotable`).
 * - 1.3.0 (2026-12-07): un hallazgo DLP de endpoint (reglas 101110–101112: dato sensible,
 *   credencial o copia exacta de un documento protegido) es exposición de datos confirmada por
 *   contenido, no ruido del SIEM. Suma `DATA_EXPOSURE` (+15), que cuenta como contexto de
 *   promoción: un dato sensible (medio) abre P3 y una credencial o copia exacta (alta) abre P2,
 *   que recibe análisis con modelo y aviso inmediato. La salud del agente no cambia.
 * - 1.4.0 (2026-12-08): operaciones críticas de remittance (reglas 102071–102074) son P1 y no se silencian
 *   por ventanas de mantenimiento o reglas benignas: cada llamada exige atención humana.
 * - 1.5.0 (2026-12-17): un archivo sensible que sale del equipo (reglas 101133 cifrado y 101134 sin
 *   cifrar) es siempre P1 y no se silencia por ventanas de mantenimiento o reglas benignas.
 * - 1.6.0 (2026-12-18): hallazgos DLP de correo (101160–101162) siguen el mismo motivo
 *   `DATA_EXPOSURE` que los de endpoint, para que la auditoría de credenciales abra alerta SOC.
 */

import type { SecurityEvent } from '@b89/contracts';

import type { CorrelationSignal } from './correlation.js';

export const PRIORITIZATION_RULESET_ID = 'b89.detection.prioritization' as const;
export const PRIORITIZATION_RULESET_VERSION = '1.6.0' as const;

export const PRIORITIES = ['P1', 'P2', 'P3', 'P4'] as const;
export type Priority = (typeof PRIORITIES)[number];

export const REASON_CODES = [
  'BASE_SEVERITY',
  'BREAK_GLASS_IDENTITY',
  'PRIVILEGED_IDENTITY',
  'CRITICAL_ASSET',
  'SUCCESSFUL_INTRUSION',
  'REPEATED_ACTIVITY',
  'CORRELATED_ENTITY',
  'ATTACK_CHAIN',
  'DATA_EXPOSURE',
  'EXTERNAL_EXPOSURE',
  'HIGH_IMPACT_API_OPERATION',
  'MAINTENANCE_WINDOW',
  'KNOWN_BENIGN',
  'INFORMATIONAL_ONLY',
] as const;
export type ReasonCode = (typeof REASON_CODES)[number];

export interface Reason {
  readonly code: ReasonCode;
  readonly delta: number;
  readonly detail: string;
}

/** Contexto B89. Lo aporta un puerto; el dominio no consulta inventarios. */
export interface PrioritizationContext {
  readonly privilegedIdentities: ReadonlySet<string>;
  /**
   * Cuentas de emergencia excluidas de Conditional Access. Su uso legítimo es excepcional
   * y siempre debe revisarse, por eso fuerzan P1 y no admiten supresión.
   */
  readonly breakGlassIdentities?: ReadonlySet<string>;
  readonly criticalAssets: ReadonlySet<string>;
  readonly internetFacingAssets?: ReadonlySet<string>;
  /** Eventos equivalentes observados en la ventana reciente, sin contar el actual. */
  readonly recentSimilarCount?: number;
  readonly maintenanceWindow?: {
    readonly from: Date;
    readonly to: Date;
    readonly reference: string;
  };
  /** Reglas del proveedor declaradas benignas por acuerdo, con su referencia documental. */
  readonly knownBenignRuleIds?: ReadonlySet<string>;
  /**
   * Resultado de `correlate` para este evento. Si está presente, su `recentSimilarCount`
   * prevalece sobre el campo homónimo de arriba, que se conserva por compatibilidad.
   */
  readonly correlation?: CorrelationSignal;
}

export interface PrioritizationOutcome {
  readonly score: number;
  readonly priority: Priority;
  readonly reasons: readonly Reason[];
  readonly suppressed: boolean;
  readonly rulesetId: string;
  readonly rulesetVersion: string;
}

const BASE_SCORE: Readonly<Record<SecurityEvent['severity']['normalized'], number>> = Object.freeze(
  {
    critical: 80,
    high: 60,
    medium: 40,
    low: 20,
    informational: 5,
    unknown: 15,
  },
);

export const PRIORITY_THRESHOLDS = Object.freeze({ P1: 85, P2: 65, P3: 35 });

/** Umbral de promoción a alerta SOC. Por debajo, el evento permanece consultable. */
export const PROMOTION_THRESHOLD = PRIORITY_THRESHOLDS.P3;

/** Severidades que se promueven por sí solas al superar el umbral (nivel de origen ≥ 8). */
const SELF_PROMOTING_SEVERITIES: ReadonlySet<SecurityEvent['severity']['normalized']> = new Set([
  'high',
  'critical',
]);

/**
 * Ajustes que cuentan como contexto para promover una alerta media o menor (1.2.0). No incluye
 * `REPEATED_ACTIVITY` (repetir el mismo ruido no lo vuelve incidente) ni `EXTERNAL_EXPOSURE`
 * (en las fuentes del borde todo activo está expuesto: no distingue nada).
 */
export const PROMOTION_CONTEXT_REASONS: ReadonlySet<ReasonCode> = new Set<ReasonCode>([
  'BREAK_GLASS_IDENTITY',
  'PRIVILEGED_IDENTITY',
  'CRITICAL_ASSET',
  'SUCCESSFUL_INTRUSION',
  'CORRELATED_ENTITY',
  'ATTACK_CHAIN',
  'DATA_EXPOSURE',
]);

/**
 * Hallazgos DLP de contenido: endpoint (101110–101112) y correo externo (101160–101162).
 * La salud del agente sigue el camino normal y necesita su propio contexto para abrir alerta.
 */
export const DLP_FINDING_RULE_IDS: ReadonlySet<string> = new Set([
  '101110',
  '101111',
  '101112',
  '101160',
  '101161',
  '101162',
]);
const DLP_FINDING_LABEL: Readonly<Record<string, string>> = Object.freeze({
  '101110': 'dato sensible',
  '101111': 'credencial',
  '101112': 'copia exacta de un documento protegido',
  '101160': 'credencial en correo externo (auditoría)',
  '101161': 'credencial en correo externo (rechazado)',
  '101162': 'posible contraseña en correo externo',
});

/**
 * ¿Abre alerta? Supera el umbral, no está suprimida y, si su severidad es media o menor, trae
 * al menos un ajuste de contexto. Lo que no se promueve sigue consultable como evento.
 */
export function isPromotable(
  severity: SecurityEvent['severity']['normalized'],
  outcome: PrioritizationOutcome,
): boolean {
  if (outcome.suppressed || outcome.score < PROMOTION_THRESHOLD) return false;
  if (SELF_PROMOTING_SEVERITIES.has(severity)) return true;
  return outcome.reasons.some((reason) => PROMOTION_CONTEXT_REASONS.has(reason.code));
}

const REPEAT_THRESHOLD = 5;
/** Un archivo sensible llegó a un punto de salida (RabbitDLP, `detections/dlp/ferrispector-protection`). */
const DLP_EGRESS_DETAIL: ReadonlyMap<string, string> = new Map([
  [
    '101133',
    'Un archivo con datos sensibles salía del equipo y RabbitDLP lo cifró (regla 101133).',
  ],
  ['101134', 'Un archivo con datos sensibles salió del equipo sin cifrar (regla 101134).'],
]);
const PER_CALL_HIGH_IMPACT_RULE_IDS = new Set(['102071', '102072', '102073', '102074']);
/** Alertas distintas sobre la misma entidad que justifican subir la atención. */
const CORRELATION_THRESHOLD = 3;

export function priorityForScore(score: number): Priority {
  if (score >= PRIORITY_THRESHOLDS.P1) return 'P1';
  if (score >= PRIORITY_THRESHOLDS.P2) return 'P2';
  if (score >= PRIORITY_THRESHOLDS.P3) return 'P3';
  return 'P4';
}

function identityKeys(event: SecurityEvent): readonly string[] {
  return event.entities.identities.flatMap((identity) =>
    [identity.principal, identity.id, identity.name].filter(
      (value): value is string => typeof value === 'string' && value.length > 0,
    ),
  );
}

function resourceKeys(event: SecurityEvent): readonly string[] {
  return event.entities.resources.flatMap((resource) =>
    [resource.id, resource.name].filter(
      (value): value is string => typeof value === 'string' && value.length > 0,
    ),
  );
}

/**
 * Búsqueda sin distinguir mayúsculas. El conjunto de contexto se normaliza una vez por
 * llamada: es pequeño (cientos de entradas) y así el puerto que lo aporta no tiene que
 * conocer esta regla.
 */
function findIn(keys: readonly string[], set: ReadonlySet<string> | undefined): string | undefined {
  if (!set || set.size === 0) return undefined;
  const normalized = new Set([...set].map((value) => value.toLowerCase()));
  return keys.find((key) => normalized.has(key.toLowerCase()));
}

export function prioritize(
  event: SecurityEvent,
  context: PrioritizationContext,
): PrioritizationOutcome {
  const reasons: Reason[] = [];
  const base = BASE_SCORE[event.severity.normalized];
  const ruleId = event.detection?.rule?.id;
  const perCallHighImpact = ruleId !== undefined && PER_CALL_HIGH_IMPACT_RULE_IDS.has(ruleId);
  reasons.push({
    code: 'BASE_SEVERITY',
    delta: base,
    detail: `Severidad normalizada ${event.severity.normalized} (origen ${event.severity.originalLabel}).`,
  });
  if (perCallHighImpact) {
    reasons.push({
      code: 'HIGH_IMPACT_API_OPERATION',
      // El score se limita a 100; este ajuste lleva cualquier severidad normalizada a P1.
      delta: 100,
      detail: `La regla ${ruleId} identifica una llamada a un endpoint crítico de remittance que requiere revisión individual.`,
    });
  }

  const identities = identityKeys(event);
  const resources = resourceKeys(event);
  const breakGlass = findIn(identities, context.breakGlassIdentities);
  if (breakGlass) {
    reasons.push({
      code: 'BREAK_GLASS_IDENTITY',
      // El total se recorta a 100: con este ajuste siempre alcanza P1.
      delta: 100,
      detail: `Cuenta de emergencia (break-glass) involucrada: ${breakGlass}.`,
    });
  }
  // Una break-glass ya es privilegiada; sumar ambos ajustes contaría dos veces lo mismo.
  const privileged = breakGlass ? undefined : findIn(identities, context.privilegedIdentities);
  if (privileged) {
    reasons.push({
      code: 'PRIVILEGED_IDENTITY',
      delta: 15,
      detail: `Identidad privilegiada involucrada: ${privileged}.`,
    });
  }
  const criticalAsset = findIn(resources, context.criticalAssets);
  if (criticalAsset) {
    reasons.push({
      code: 'CRITICAL_ASSET',
      delta: 15,
      detail: `Activo crítico involucrado: ${criticalAsset}.`,
    });
  }
  const exposed = findIn(resources, context.internetFacingAssets);
  if (exposed) {
    reasons.push({
      code: 'EXTERNAL_EXPOSURE',
      delta: 10,
      detail: `Activo expuesto a Internet: ${exposed}.`,
    });
  }
  const offensive = event.category.some((category) =>
    ['intrusion_detection', 'malware', 'threat'].includes(category),
  );
  if (offensive && event.outcome === 'success') {
    reasons.push({
      code: 'SUCCESSFUL_INTRUSION',
      delta: 20,
      detail: 'Actividad ofensiva con resultado exitoso.',
    });
  }
  const correlation = context.correlation;
  const repeats = correlation?.recentSimilarCount ?? context.recentSimilarCount ?? 0;
  if (repeats >= REPEAT_THRESHOLD) {
    reasons.push({
      code: 'REPEATED_ACTIVITY',
      delta: 10,
      detail: `${repeats} eventos equivalentes en la ventana reciente.`,
    });
  }
  if (correlation && correlation.relatedCount >= CORRELATION_THRESHOLD) {
    reasons.push({
      code: 'CORRELATED_ENTITY',
      delta: 10,
      detail:
        `${correlation.relatedCount} alertas recientes comparten usuario o IP ` +
        `(${correlation.entityKeys.join(', ')}).`,
    });
  }
  if (correlation?.chain) {
    reasons.push({
      code: 'ATTACK_CHAIN',
      delta: 25,
      detail:
        `${correlation.chain.description} ` +
        `Alertas precursoras: ${correlation.chain.precursorAlertIds.length}.`,
    });
  }

  if (ruleId && DLP_FINDING_RULE_IDS.has(ruleId)) {
    reasons.push({
      code: 'DATA_EXPOSURE',
      delta: 15,
      detail: ['101160', '101161', '101162'].includes(ruleId)
        ? `Hallazgo DLP de correo (regla ${ruleId}): ${DLP_FINDING_LABEL[ruleId]}.`
        : `Hallazgo DLP de endpoint (regla ${ruleId}): ${DLP_FINDING_LABEL[ruleId]} en un archivo del equipo.`,
    });
  }

  const dlpEgress = ruleId === undefined ? undefined : DLP_EGRESS_DETAIL.get(ruleId);
  if (dlpEgress) {
    // El score se limita a 100: con este ajuste siempre alcanza P1.
    reasons.push({ code: 'DATA_EXPOSURE', delta: 100, detail: dlpEgress });
  }

  let suppressed = false;
  // Ni una regla benigna ni una ventana de mantenimiento silencian una cuenta break-glass
  // ni una cadena de compromiso: son justamente lo que un atacante haría coincidir. Las
  // operaciones de remittance también son no suprimibles por requisito de una alerta por llamada,
  // y la salida de un archivo sensible por decisión del dueño.
  const suppressible = !breakGlass && !correlation?.chain && !perCallHighImpact && !dlpEgress;
  if (suppressible && ruleId && context.knownBenignRuleIds?.has(ruleId)) {
    suppressed = true;
    reasons.push({
      code: 'KNOWN_BENIGN',
      delta: -base,
      detail: `Regla ${ruleId} declarada benigna por acuerdo vigente.`,
    });
  }
  const window = context.maintenanceWindow;
  if (suppressible && window) {
    const occurred = new Date(event.occurredAt).getTime();
    if (occurred >= window.from.getTime() && occurred <= window.to.getTime()) {
      suppressed = true;
      reasons.push({
        code: 'MAINTENANCE_WINDOW',
        delta: -base,
        detail: `Ventana de mantenimiento ${window.reference}.`,
      });
    }
  }
  if (event.severity.normalized === 'informational' && !suppressed) {
    reasons.push({
      code: 'INFORMATIONAL_ONLY',
      delta: 0,
      detail: 'Evento informativo: queda consultable y no asciende por sí solo.',
    });
  }

  const score = Math.max(
    0,
    Math.min(
      100,
      reasons.reduce((total, reason) => total + reason.delta, 0),
    ),
  );
  return {
    score,
    priority: priorityForScore(score),
    reasons,
    suppressed,
    rulesetId: PRIORITIZATION_RULESET_ID,
    rulesetVersion: PRIORITIZATION_RULESET_VERSION,
  };
}
