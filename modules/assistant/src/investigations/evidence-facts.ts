/**
 * Hechos de evidencia que leen tanto la valoración por reglas como la política de triaje.
 * Viven aparte para que assessment.ts no importe policy.ts: la política ya llama a assessEvidence.
 */

import type { EvidenceBundle } from './types.js';

export const UNHEALTHY_SOURCE_STATES: readonly string[] = Object.freeze([
  'degraded',
  'failed',
  'unknown',
]);

export interface SourceHealthConfig {
  readonly unhealthySourceStates: readonly string[];
}

function distinct(values: readonly (string | null | undefined)[]): string[] {
  return [...new Set(values.filter((value): value is string => !!value))];
}

function isCorrelated(bundle: EvidenceBundle): boolean {
  return (
    bundle.alerts.length > 1 ||
    bundle.relatedAlerts.length > 0 ||
    bundle.alerts.some((alert) => alert.relatedAlertIds.length > 0) ||
    (bundle.candidate?.memberCount ?? 0) > 1
  );
}

export function isCorrelatedEvidence(bundle: EvidenceBundle): boolean {
  return isCorrelated(bundle);
}

export function evidenceSources(bundle: EvidenceBundle): string[] {
  return distinct([
    ...bundle.alerts.map((alert) => alert.source),
    ...bundle.relatedAlerts.map((alert) => alert.source),
    ...(bundle.candidate?.sources ?? []),
  ]);
}

export function unhealthySources(
  bundle: EvidenceBundle,
  config: SourceHealthConfig = { unhealthySourceStates: UNHEALTHY_SOURCE_STATES },
) {
  return bundle.sourceHealth.filter(
    (source) =>
      source.state !== 'disabled' &&
      (!source.fresh || config.unhealthySourceStates.includes(source.state)),
  );
}
