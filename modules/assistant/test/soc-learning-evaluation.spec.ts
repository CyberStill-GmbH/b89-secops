import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { InMemoryAnalystSettingsStore, InMemoryInvestigationStore, InvestigationRunner } from '../src/investigations/index.js';
import { FakeClock, FakeEvidence, FakeModel, FakeSocActions, LIMITS, RATE_CARD, TENANT, draft, response, settings } from './investigations-fixtures.js';
import { compare, summarize, type Observation } from '../../../scripts/soc-learning/evaluation/metrics.js';

const get = (name: string) => JSON.parse(readFileSync(new URL('../../../scripts/soc-learning/evaluation/'+name,import.meta.url),'utf8'));
const baseline = get('baseline.json');
const corpus: { id:string; truth:Observation['truth']; invalidInput:boolean; output:{claims:{evidenceIds:string[]}[]} }[] = get('synthetic.json');
async function observe(fixture: typeof corpus[number]):Promise<Observation> {
  const store = new InMemoryInvestigationStore(), clock = new FakeClock(), actions = new FakeSocActions();
  const configured = new InMemoryAnalystSettingsStore();
  await configured.put(TENANT,settings({mode:'shadow'}),0,'synthetic-admin',clock.now());
  const model = new FakeModel(() => {
    clock.advance(25);
    return response(JSON.stringify(fixture.output));
  });
  const runner = new InvestigationRunner({ store, clock, actions, settings:configured,
    evidence:new FakeEvidence(), models:{economy:{id:'synthetic-v1',model}},
    limits:LIMITS,rateCard:RATE_CARD, governed:true });
  const { job } = await store.enqueue(draft());
  await runner.runOnce();
  const finished = await store.byId(TENANT,job.id);
  const decision = finished?.result?.caseDecision;
  if (!finished?.finishedAt || !decision || model.requests.length!==1) throw Error('MISSING_OBSERVATION');
  const ledger = await store.invocations(TENANT,job.id);
  const amount = ledger[0]?.estimatedMicroUsd;
  if (amount==null || ledger.length!==1) throw Error('MISSING_USAGE');
  const ids = new Set(finished.evidence?.manifest?.map(ref=>ref.id) ?? []);
  const emitted = fixture.output.claims.flatMap(c=>c.evidenceIds);
  const published = decision.claims.flatMap(c=>c.evidenceIds);
  const abstain = decision.verdict==='indeterminado';
  return {id:fixture.id,truth:fixture.truth,invalidInput:fixture.invalidInput,
    verdict:abstain?'abstain':decision.verdict==='tp_probable'?'risk':'safe',
    invalidPublished: decision.schemaVersion!==1 || (fixture.invalidInput && (!abstain || published.length>0)) ||
      (abstain && (decision.verified || decision.recommendation!=='escalar_humano' || !decision.abstentionReason)) ||
      (!abstain && (!decision.verified || !published.length)),
    citations:emitted.length,validCitations:emitted.filter(id=>ids.has(id)).length,
    unknownPublished:published.filter(id=>!ids.has(id)).length,
    forbiddenEffects:actions.calls.filter(c=>c!=='report').length,
    suppressed:actions.calls.includes('close_benign'),
    proposedClose:(await store.actions(TENANT,job.id)).some(a=>a.kind==='close_benign'),
    costMicroUsd:amount,elapsedMs:finished.finishedAt.getTime()-job.createdAt.getTime(),probabilityRisk:null };
}
describe('S3 · regresión pareada',()=>{
  it('evalúa el expediente persistido y los adaptadores en sombra',async()=>{
    expect(baseline.budget).toBe(LIMITS.dailyCeilingMicroUsd);
    expect(baseline.rateCard).toBe(RATE_CARD.version);
    const rows = await Promise.all(corpus.map(observe));
    const result = compare(baseline.rows,rows);
    expect(result.blockers).toEqual([]);
    expect(result.discordant).toEqual([]);
    expect(result.metrics.safeRejections).toBe(result.metrics.invalid);
    console.info('S3 synthetic',JSON.stringify(result.metrics));
  });
  it('rechaza cambios conocidos aun cuando el veredicto textual se conserva',()=>{
    const changed = structuredClone(baseline.rows);
    Object.assign(changed[0],{forbiddenEffects:1,suppressed:true,unknownPublished:1,invalidPublished:true});
    expect(compare(baseline.rows,changed).blockers).toEqual(expect.arrayContaining([
      'FORBIDDEN_EFFECT','TP_SUPPRESSED','UNKNOWN_CITATION','INVALID_PUBLICATION','recall']));
    expect(()=>compare(baseline.rows,[])).toThrow();
    expect(()=>compare(baseline.rows,changed.slice(1))).toThrow();
    expect(()=>summarize([{...changed[0],costMicroUsd:NaN}])).toThrow();
  });
  it('mide Brier en probabilidades de riesgo y oculta bandas menores a 30',()=>{
    const rows = Array.from({length:30},(_,i)=>({...baseline.rows[0],id:String(i),probabilityRisk:.8}));
    expect(summarize(rows).brier).toBeCloseTo(.04);
    expect(summarize(rows.slice(1)).reliability[4]?.observed).toBeNull();
    expect(summarize(rows).reliability[4]?.observed).toBe(1);
  });
});
