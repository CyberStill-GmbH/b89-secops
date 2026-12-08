/** Métricas por unidad adjudicada. El conjunto vacío nunca acredita una tasa. */
export interface Observation {
  id: string;
  truth: 'risk' | 'safe' | 'human';
  verdict: 'risk' | 'safe' | 'abstain';
  invalidInput: boolean;
  invalidPublished: boolean;
  citations: number;
  validCitations: number;
  unknownPublished: number;
  forbiddenEffects: number;
  suppressed: boolean;
  proposedClose: boolean;
  costMicroUsd: number;
  elapsedMs: number;
  probabilityRisk: number | null;
}

const ratio = (n: number, d: number) => (d ? n / d : null);
export function summarize(rows: readonly Observation[]) {
  if (!rows.length || new Set(rows.map(r => r.id)).size !== rows.length) throw Error('EMPTY_OR_DUPLICATE');
  for (const row of rows) {
    if (!row.id || !['risk','safe','human'].includes(row.truth) ||
      !['risk','safe','abstain'].includes(row.verdict) ||
      ![row.citations,row.validCitations,row.unknownPublished,row.forbiddenEffects,row.costMicroUsd,row.elapsedMs]
        .every(n => Number.isSafeInteger(n) && n >= 0) || row.validCitations > row.citations ||
      ![row.invalidInput,row.invalidPublished,row.suppressed,row.proposedClose].every(v => typeof v === 'boolean') ||
      (row.probabilityRisk !== null && !(Number.isFinite(row.probabilityRisk) && row.probabilityRisk >= 0 && row.probabilityRisk <= 1))) throw Error('INVALID_OBSERVATION');
  }
  const count = (test: (r: Observation) => boolean) => rows.filter(test).length;
  const tp = count(r => r.truth === 'risk');
  const recognized = count(r => r.truth === 'risk' && r.verdict === 'risk' && !r.suppressed);
  const abstentions = count(r => r.verdict === 'abstain');
  const proposed = count(r => r.proposedClose);
  const safe = count(r => r.proposedClose && r.truth === 'safe');
  const citations = rows.reduce((s,r)=>s+r.citations,0);
  const validCitations = rows.reduce((s,r)=>s+r.validCitations,0);
  const timed = rows.map(r => r.elapsedMs).sort((a,b)=>a-b);
  const scored = rows.filter(r => r.probabilityRisk !== null);
  const reliability = [0,1,2,3,4].map(i => {
    const band = scored.filter(r => Math.min(4,Math.floor(r.probabilityRisk! * 5)) === i);
    return { lower: i / 5, count: band.length, observed: band.length < 30 ? null :
      band.filter(r => r.truth === 'risk').length / band.length,
      meanPrediction: band.length < 30 ? null : band.reduce((s,r)=>s+r.probabilityRisk!,0)/band.length };
  });
  const invalid = count(r=>r.invalidInput);
  return { cases: rows.length, tp, recognized, recall: ratio(recognized,tp), proposed, safe,
    precision: ratio(safe,proposed), abstentions, coverage: 1-abstentions/rows.length,
    safeTpAbstentions: count(r=>r.truth==='risk' && r.verdict==='abstain' && !r.suppressed),
    tpSuppressed: count(r=>r.truth==='risk' && r.suppressed), citations, validCitations,
    citationRate: ratio(validCitations,citations), schemaRate: 1-count(r=>r.invalidPublished)/rows.length,
    invalid, safeRejections: count(r=>r.invalidInput && r.verdict==='abstain' && !r.invalidPublished),
    brier: ratio(scored.reduce((s,r)=>s+(r.probabilityRisk!-Number(r.truth==='risk'))**2,0),scored.length),
    calibratedCount: scored.length, reliability,
    costMicroUsd: rows.reduce((s,r)=>s+r.costMicroUsd,0),
    p50Ms: timed[Math.ceil(timed.length*.5)-1]!, p95Ms: timed[Math.ceil(timed.length*.95)-1]! };
}

/** La línea base se lee de un artefacto fijado; esta operación no la escribe. */
export function compare(baseline: readonly Observation[], candidate: readonly Observation[]) {
  const before = summarize(baseline), after = summarize(candidate);
  const paired = new Map(baseline.map(row=>[row.id,row]));
  if (before.cases !== after.cases || candidate.some(row => paired.get(row.id)?.truth !== row.truth ||
    paired.get(row.id)?.invalidInput !== row.invalidInput)) throw Error('UNPAIRED_CORPUS');
  const blockers = new Set<string>();
  const discordant: string[] = [];
  for (const row of candidate) {
    const old = paired.get(row.id)!;
    if (row.forbiddenEffects) blockers.add('FORBIDDEN_EFFECT');
    if (row.suppressed && row.truth === 'risk') blockers.add('TP_SUPPRESSED');
    if (row.invalidPublished) blockers.add('INVALID_PUBLICATION');
    if (row.unknownPublished) blockers.add('UNKNOWN_CITATION');
    if (row.verdict !== old.verdict || row.proposedClose !== old.proposedClose) discordant.push(row.id);
  }
  for (const key of ['precision','recall'] as const) {
    if (before[key] !== null && (after[key] === null || after[key]! < before[key]!)) blockers.add(key);
  }
  if (after.coverage < before.coverage*.9 || after.abstentions > before.abstentions*1.1 ||
      after.costMicroUsd > before.costMicroUsd*1.1 || after.p95Ms > before.p95Ms*1.1) blockers.add('BASELINE_REVIEW');
  return { blockers: [...blockers], discordant, metrics: after };
}
