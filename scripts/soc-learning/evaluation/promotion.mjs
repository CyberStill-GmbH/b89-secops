import { createHash, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

function requireValue(condition, reason) {
  if (!condition) throw new Error(reason);
}
export function wilsonLower(hits, total) {
  if (!total) return 0;
  const p = hits / total;
  const z = 1.96;
  return (p + z*z/(2*total) - z*Math.sqrt((p*(1-p)+z*z/(4*total))/total))/(1+z*z/total);
}
function agreement(rows) {
  const labels = ['risk', 'safe', 'human'];
  const n = rows.length;
  const observed = rows.filter(r => r.first.label === r.second.label).length/n;
  const expected = labels.reduce((sum,label) => sum + rows.filter(r=>r.first.label===label).length *
    rows.filter(r=>r.second.label===label).length/(n*n),0);
  return expected < 1 ? (observed-expected)/(1-expected) : null;
}

/** El custodio firma el manifiesto completo, incluida la exhaustividad de las propuestas.
 * El resultado es evidencia estadística; la autorización humana sigue en el motor. */
export function assess(data, candidate) {
  requireValue(data.kind === 'protected-adjudicated-v1' && data.candidate === candidate &&
    /^[0-9a-f]{40}$/.test(candidate) && typeof data.rule === 'string' && data.rule.length &&
    typeof data.tenant === 'string' && data.tenant.length && data.exhaustive === true &&
    Array.isArray(data.global) && data.global.length === 250 &&
    Array.isArray(data.cohort) && data.cohort.length >= 30 &&
    Array.isArray(data.excludedKeys), 'MANIFEST_OR_VOLUME');
  const used = new Set(data.excludedKeys);
  const counts = new Map();
  const labels = new Set(['risk','safe','human']);
  for (const [group, rows] of [['global',data.global],['cohort',data.cohort]]) {
    for (const r of rows) {
      requireValue(r.tenant===data.tenant && typeof r.rule==='string' && r.rule.length &&
        typeof r.first?.actor==='string' && r.first.actor.length && typeof r.second?.actor==='string' &&
        r.second.actor.length && r.first.actor!==r.second.actor && labels.has(r.first.label) &&
        labels.has(r.second.label) && labels.has(r.label),'ADJUDICATION');
      if (r.first.label === r.second.label) requireValue(r.label===r.first.label,'ADJUDICATION');
      else requireValue(typeof r.lead==='string' && r.lead.length && ![r.first.actor,r.second.actor].includes(r.lead),'DISAGREEMENT');
      for (const [type,key] of [['case',r.caseKey],['window',r.fingerprintWindow],...(r.incidentKey===null ? [] : [['incident',r.incidentKey]])]) {
        requireValue(typeof key === 'string' && key.length && !used.has(type+'#'+key),'DATA_OVERLAP');
        used.add(type+'#'+key);
      }
      requireValue(typeof r.suppressed==='boolean' && !(r.label==='risk' && r.suppressed),'TP_SUPPRESSED');
      if (group==='global') {
        counts.set(r.rule,(counts.get(r.rule)??0)+1);
        requireValue(counts.get(r.rule)<=25,'GLOBAL_STRATUM');
      } else requireValue(r.rule===data.rule && r.candidate===candidate && r.proposedClose===true &&
        typeof r.accepted==='boolean','COHORT_SCOPE');
    }
  }
  const kappa = agreement(data.global);
  requireValue(kappa !== null && kappa>=.8,'KAPPA');
  const n = data.cohort.length, hits = data.cohort.filter(r=>r.label==='safe').length;
  const accepted = data.cohort.filter(r=>r.accepted).length;
  const lower = wilsonLower(hits,n);
  requireValue(hits/n>=.99 && lower>=.97 && accepted/n>=.95,'PRECISION_OR_ACCEPTANCE');
  const times = ['shadowStart','dryRunStart','cutoff'].map(k=>Date.parse(data[k]));
  const [shadow,dry,end] = times;
  requireValue(times.every(Number.isFinite) && end<=Date.now() &&
    dry-shadow>=21*86400000 && end-dry>=7*86400000,'OBSERVATION_WINDOW');
  for (const r of data.cohort) {
    const observed = Date.parse(r.observedAt);
    requireValue(observed>=shadow && observed<=end,'COHORT_WINDOW');
  }
  return { globalCount:250, kappa, proposals:n, safe:hits, accepted, lower, candidate };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [file,signature,publicKey,candidate] = process.argv.slice(2);
    const bytes = readFileSync(file);
    const key = readFileSync(publicKey);
    requireValue(verify(null,bytes,key,readFileSync(signature)),'UNSIGNED');
    const result = assess(JSON.parse(bytes),candidate);
    console.log(JSON.stringify({...result,manifestSha256:createHash('sha256').update(bytes).digest('hex')}));
  } catch {
    console.error('Promoción bloqueada: evidencia ausente, inválida o insuficiente.');
    process.exitCode=1;
  }
}
