/** Resultado de triaje que comparten el expediente y el chat. Solo el servidor firma el contexto. */
export interface CaseDecisionMetadata {
  readonly caseId: string;
  readonly decisionId: string;
  readonly evidenceRevision: string;
  readonly policyVersion: string;
  readonly modelVersion: string;
  readonly promptVersion: string;
  readonly coverage: 'complete' | 'partial' | 'unknown';
}

export type CaseVerdict = 'fp_probable' | 'tp_probable' | 'benigno_probable' | 'indeterminado';
export type CaseRecommendation = 'revisar_evidencia' | 'solicitar_contexto' | 'escalar_humano' | 'ninguna';
export interface CaseClaim {
  readonly category: 'hecho' | 'interpretacion';
  readonly text: string;
  readonly evidenceIds: readonly string[];
}
export interface CaseDecisionV1 extends CaseDecisionMetadata {
  readonly schemaVersion: 1;
  readonly verdict: CaseVerdict;
  readonly claims: readonly CaseClaim[];
  readonly missing: readonly string[];
  readonly recommendation: CaseRecommendation;
  readonly confidence: {readonly band: 'low' | 'medium' | 'high'; readonly source: 'uncalibrated'};
  readonly verified: boolean;
  readonly abstentionReason: string | null;
}

export const CASE_OUTPUT_INSTRUCTIONS =
  'Devuelve exclusivamente un objeto JSON con schemaVersion:1, verdict (fp_probable, tp_probable, benigno_probable o indeterminado), ' +
  'claims (1–12 objetos con category hecho o interpretacion, text de hasta 400 caracteres y evidenceIds con 1–5 IDs distintos del manifiesto), ' +
  'missing (hasta 8 textos de hasta 200 caracteres), recommendation (revisar_evidencia, solicitar_contexto, escalar_humano o ninguna) ' +
  'y confidence (low, medium o high). Escribe texto plano. Incluye las referencias exclusivamente en evidenceIds. ' +
  'Usa indeterminado cuando la evidencia no permita un veredicto.';

export function abstainCaseDecision(metadata: CaseDecisionMetadata, reason: string): CaseDecisionV1 {
  return { ...metadata, schemaVersion: 1, verdict: 'indeterminado', claims: [], missing: [],
    recommendation: 'escalar_humano', confidence: { band: 'low', source: 'uncalibrated' },
    verified: false, abstentionReason: reason };
}

function exactKeys(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function plainText(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= max &&
    !/[<>\x00-\x1f\x7f]|(?:https?|data|javascript):|\]\(/iu.test(value);
}
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value);
}

export function validateCaseDecision(value: unknown, allowedIds: ReadonlySet<string>, metadata: CaseDecisionMetadata): CaseDecisionV1 {
  const invalid = () => abstainCaseDecision(metadata, 'INVALID_CASE_OUTPUT');
  if (!exactKeys(value, ['schemaVersion','verdict','claims','missing','recommendation','confidence']) ||
      value.schemaVersion !== 1 ||
      !oneOf(value.verdict, ['fp_probable','tp_probable','benigno_probable','indeterminado'] as const) ||
      !oneOf(value.recommendation, ['revisar_evidencia','solicitar_contexto','escalar_humano','ninguna'] as const) ||
      !oneOf(value.confidence, ['low','medium','high'] as const) ||
      !Array.isArray(value.claims) || value.claims.length > 12 ||
      !Array.isArray(value.missing) || value.missing.length > 8 || !value.missing.every(item => plainText(item, 200))) return invalid();
  const claims: CaseClaim[] = [];
  for (const item of value.claims as unknown[]) {
    if (!exactKeys(item, ['category','text','evidenceIds']) ||
        !oneOf(item.category, ['hecho','interpretacion'] as const) || !plainText(item.text, 400) ||
        !Array.isArray(item.evidenceIds) || item.evidenceIds.length === 0 || item.evidenceIds.length > 5 ||
        new Set(item.evidenceIds).size !== item.evidenceIds.length) return invalid();
    if (!item.evidenceIds.every((id: unknown) => typeof id === 'string' && allowedIds.has(id))) {
      return abstainCaseDecision(metadata, 'INVALID_EVIDENCE_REFERENCE');
    }
    claims.push({ category: item.category, text: item.text.trim(), evidenceIds: [...item.evidenceIds] });
  }
  if (value.verdict === 'indeterminado') {
    return {...abstainCaseDecision(metadata, 'INSUFFICIENT_EVIDENCE'), missing: [...value.missing]};
  }
  if (claims.length === 0) return invalid();
  return { ...metadata, schemaVersion: 1, verdict: value.verdict, claims, missing: [...value.missing],
    recommendation: value.recommendation, confidence: {band: value.confidence, source:'uncalibrated'},
    verified: true, abstentionReason: null };
}

/** Revalida el JSONB contra las citas guardadas. Una fila heredada se lee sin adjudicar. */
export function readCaseDecision(value: unknown, ids: ReadonlySet<string>): CaseDecisionV1 | undefined {
  if (!exactKeys(value, ['schemaVersion','verdict','claims','missing','recommendation','confidence',
    'caseId','decisionId','evidenceRevision','policyVersion','modelVersion','promptVersion','coverage','verified','abstentionReason']) ||
    value.schemaVersion !== 1 || !exactKeys(value.confidence,['band','source']) ||
    value.confidence.source !== 'uncalibrated' ||
    !oneOf(value.coverage,['complete','partial','unknown'] as const)) return undefined;
  const {caseId,decisionId,evidenceRevision,policyVersion,modelVersion,promptVersion} = value;
  if (typeof caseId !== 'string' || typeof decisionId !== 'string' || typeof evidenceRevision !== 'string' ||
    typeof policyVersion !== 'string' || typeof modelVersion !== 'string' || typeof promptVersion !== 'string') return undefined;
  const metadata = {caseId,decisionId,evidenceRevision,policyVersion,modelVersion,promptVersion,coverage:value.coverage};
  if (value.verified === false && typeof value.abstentionReason === 'string' && /^[A-Z_]{1,64}$/u.test(value.abstentionReason)) {
    return {...abstainCaseDecision(metadata,value.abstentionReason), missing:Array.isArray(value.missing) &&
      value.missing.length <= 8 && value.missing.every(item=>plainText(item,200)) ? value.missing : []};
  }
  if (value.verified !== true || value.abstentionReason !== null) return undefined;
  return validateCaseDecision({schemaVersion:1,verdict:value.verdict,claims:value.claims,missing:value.missing,
    recommendation:value.recommendation,confidence:value.confidence.band},ids,metadata);
}
