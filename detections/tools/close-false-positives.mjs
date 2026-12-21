// B89 SOC · cierre auditado de alertas falsas positivas por regla (docs/17 §Ajuste y reducción de falsos positivos).
//
// Corre UNA vez dentro de la imagen de la API (mismo código de dominio, misma auditoría con cadena hash) como
// principal de servicio, nunca con el login de una persona. Cada alerta pasa por los comandos normales del
// dominio: assign → triage(false_positive, nota) → close(nota). Sin --apply solo lista lo que haría.
//
//   docker run --rm --network b89_default --env-file <env de b89-api-1> \
//     -v "$PWD/detections/tools/close-false-positives.mjs:/app/dist/b89-close-fp.mjs:ro" \
//     b89/api:local dist/b89-close-fp.mjs --rule 521 --search rootkit \
//     --reason "falso positivo: rootcheck sobre overlay de Docker (regla 521)" --evidence "https://.../PR-o-ticket-del-ajuste" [--apply]
//
// Aprendizaje SOC · etapa A: el cierre lleva motivo FP_REGLA_MAL_AFINADA y la referencia de
// --evidence. El backend lo registra con origen `bulk_script`: nunca cuenta para patrones.
// Toda la corrida comparte un decisionGroupId (una sola decisión, no N).
import { randomUUID } from 'node:crypto';

import { executeAlertCommand } from '@b89/soc';
import { buildApi } from './bootstrap.js';

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const rule = opt('rule');
const reason = opt('reason');
const search = opt('search', '');
const evidence = opt('evidence');
const apply = args.includes('--apply');
const limit = Number(opt('limit', '100000'));
// Motivo y veredicto (por defecto, regla mal afinada). TP_REAL etiqueta ataques reales ya contenidos
// (p. ej. bloqueados por el WAF): el motor de aprendizaje los cuenta como verdaderos positivos y
// nunca forma un patrón de supresión sobre esa huella.
const closureReason = opt('closure-reason', 'FP_REGLA_MAL_AFINADA');
const VERDICTS = {
  FP_REGLA_MAL_AFINADA: 'false_positive',
  FP_ACTIVIDAD_LEGITIMA_CONOCIDA: 'benign',
  TP_REAL: 'true_positive',
};
const verdict = VERDICTS[closureReason];
const evidenceType = opt('evidence-type', 'other');
const legitimacyField = opt('legitimacy-field');
// --ids a,b,c: cierra esas alertas (deben ser de la regla indicada y seguir abiertas).
const ids = (opt('ids', '') ?? '').split(',').map((v) => v.trim()).filter(Boolean);
if (!verdict) {
  console.error(`--closure-reason admite: ${Object.keys(VERDICTS).join(', ')}`);
  process.exit(2);
}
if (!rule || !reason || reason.length < 20 || !evidence) {
  console.error(
    'uso: --rule <id> --reason "<motivo de al menos 20 caracteres>" --evidence <url o ticket> ' +
      '[--search texto] [--apply] [--limit n]',
  );
  process.exit(2);
}

const api = await buildApi(process.env, () => {});
const runtime = api.runtime;
const tenantId = runtime.tenantId;
const stamp = new Date().toISOString().replace(/[-:.]/gu, '');
const actor = {
  subjectId: 'svc:b89-detection-engineering',
  tenantId,
  sessionId: `oneoff:close-fp:${rule}:${stamp}`,
  capabilities: new Set(['alerts.assign', 'alerts.triage']),
  roles: ['b89.service.detection-engineering'],
};
const correlationId = `close-fp-${rule}-${stamp}`;
const decisionGroupId = randomUUID();
const closure = {
  reason: closureReason,
  justification: {
    evidenceType,
    statement: reason,
    ...(legitimacyField ? { legitimacyField } : {}),
  },
  evidenceRefs: [{ kind: /^https?:\/\//u.test(evidence) ? 'url' : 'ticket', ref: evidence }],
};

let closed = 0;
let examined = 0;
let initialMatching = 0;
const failures = {};
let firstPage = true;
let after;
while (examined < limit) {
  const page = ids.length
    ? await (async () => {
        if (after) return { items: [], total: 0 };
        const found = await Promise.all(ids.map((id) => runtime.soc.alertById(tenantId, id)));
        const items = found.filter(
          (a) => a && a.ruleId === rule && !String(a.status).startsWith('closed'),
        );
        return { items, total: items.length };
      })()
    : await runtime.soc.listAlerts({
        tenantId,
        status: 'open',
        ruleId: rule,
        ...(after ? { after } : {}),
        ...(search ? { search } : {}),
      });
  if (firstPage) {
    initialMatching = page.total;
    console.log(JSON.stringify({
      event: 'close-fp.plan', rule, matching: page.total,
      firstBatch: page.items.length, apply, correlationId,
    }));
    firstPage = false;
  }
  if (!page.items.length) break;
  for (const original of page.items) {
    if (examined >= limit) break;
    examined += 1;
    if (!apply) continue;
    let alert = original;
    const run = async (command) => {
      const result = await executeAlertCommand(runtime.socDependencies(), {
        actor,
        alertId: alert.id,
        correlationId,
        decisionGroupId,
        command: { ...command, expectedRevision: alert.revision },
      });
      if (!result.ok) throw new Error(`${command.name}:${result.code}`);
      alert = result.value;
    };
    try {
      if (alert.status === 'new' || alert.assigneeId !== actor.subjectId) {
        await run({ name: 'assign', assigneeId: actor.subjectId });
      }
      if (alert.status === 'acknowledged')
        await run({ name: 'triage', verdict, note: reason });
      await run({ name: 'close', note: reason, closure });
      closed += 1;
    } catch (error) {
      const code = error instanceof Error ? error.message : 'UNKNOWN';
      failures[code] = (failures[code] ?? 0) + 1;
    }
  }
  const last = page.items.at(-1);
  if (!last) break;
  after = { occurredAt: last.occurredAt, id: last.id };
}
console.log(JSON.stringify({
  event: 'close-fp.done', rule, initialMatching, examined, closed,
  remainingEstimate: Math.max(0, initialMatching - closed), failures,
}));
await api.stop();
process.exit(Object.keys(failures).length > 0 ? 1 : 0);
