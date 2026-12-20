// B89 SOC · limpieza única del atraso de alertas (autonomía L1, docs/soc-learning/35, decisión N16).
//
// Recorre TODAS las alertas abiertas, de la más antigua a la más reciente (sin el tope de 2000 filas del
// listado), y cierra solo dos cosas, ambas reversibles y sin juicio sobre si la actividad fue maliciosa:
//
//   1. DUPLICADA: repetidas de un grupo de huella fina cuya representante (la más reciente abierta del grupo)
//      sigue abierta. Nada se pierde: la representante conserva el caso. Nunca una repetida más grave que la
//      representante. Aplica a P2/P3/P4; P1 nunca.
//   2. EXPIRADA_SIN_ACTIVIDAD: P3/P4 con más de --expire-days (30) días y sin repeticiones en 7 días.
//
// Nunca toca: P1, alertas con incidente, asignadas a una persona, triadas como verdadero positivo, ni las reglas
// protegidas (remittance por llamada 102071–102074, salida de archivo sensible 101126/101127).
//
// Corre dentro de la imagen de la API como principal de servicio `svc:b89-detection-engineering`: origen
// `bulk_script`, que el motor de aprendizaje excluye. Cada alerta pasa por los comandos del dominio, con su
// auditoría; toda la corrida comparte un decisionGroupId. Sin --apply solo informa lo que haría.
//
//   docker run --rm --network b89_default --env-file <env de b89-api-1> \
//     -v "$PWD/detections/tools/backlog-cleanup.mjs:/app/dist/b89-backlog-cleanup.mjs:ro" \
//     b89/api:local dist/b89-backlog-cleanup.mjs [--expire-days 30] [--limit 50000] [--apply]
//
// Requiere la migración 20261220120000_closure_reason_expired aplicada (motivo EXPIRADA_SIN_ACTIVIDAD).
import { randomUUID } from 'node:crypto';

import { ACTION_HARD_GUARDS } from '@b89/assistant';
import { executeAlertCommand } from '@b89/soc';
import { buildApi } from './bootstrap.js';

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const apply = args.includes('--apply');
const expireDays = Number(opt('expire-days', '30'));
const quietDays = 7;
const limit = Number(opt('limit', '1000000'));
if (
  !Number.isInteger(expireDays) ||
  expireDays < 14 ||
  expireDays > 365 ||
  !Number.isInteger(limit) ||
  limit < 1
) {
  console.error('uso: [--expire-days 14..365] [--limit n] [--apply]');
  process.exit(2);
}

const DAY = 86_400_000;
const RANK = { P1: 1, P2: 2, P3: 3, P4: 4 };
const PROTECTED = new Set(ACTION_HARD_GUARDS.neverAutoCloseRuleIds);
const SERVICE = 'svc:b89-detection-engineering';

const api = await buildApi(process.env, () => {});
const runtime = api.runtime;
const soc = runtime.soc;
const tenantId = runtime.tenantId;
const now = Date.now();
const stamp = new Date(now).toISOString().replace(/[-:.]/gu, '');
const actor = {
  subjectId: SERVICE,
  tenantId,
  sessionId: `oneoff:backlog-cleanup:${stamp}`,
  capabilities: new Set(['alerts.assign', 'alerts.triage']),
  roles: ['b89.service.detection-engineering'],
};
const correlationId = `backlog-cleanup-${stamp}`;
const decisionGroupId = randomUUID();

/** Representante por grupo: la más reciente ABIERTA del grupo (o null si no hay). */
const representatives = new Map();
async function representativeOf(group) {
  if (representatives.has(group.id)) return representatives.get(group.id);
  const ids = (await soc.alertGroupMembers?.(tenantId, group.id, 101)) ?? [];
  let best = null;
  for (const id of ids) {
    const member = await soc.alertById(tenantId, id);
    if (!member || member.status === 'closed') continue;
    if (
      !best ||
      member.occurredAt > best.occurredAt ||
      (member.occurredAt.getTime() === best.occurredAt.getTime() && member.id > best.id)
    ) {
      best = member;
    }
  }
  representatives.set(group.id, best);
  return best;
}

function untouchable(alert) {
  return (
    alert.priority === 'P1' ||
    alert.incidentId ||
    (alert.assigneeId && !alert.assigneeId.startsWith('svc:')) ||
    alert.verdict === 'true_positive' ||
    (alert.ruleId && PROTECTED.has(alert.ruleId))
  );
}

async function decide(alert, group) {
  if (untouchable(alert)) return null;
  if (group && group.level === 'fine' && group.tenantId === tenantId) {
    const rep = await representativeOf(group);
    if (
      rep &&
      rep.id !== alert.id &&
      rep.ruleId === alert.ruleId &&
      RANK[alert.priority] >= RANK[rep.priority]
    ) {
      return { reason: 'DUPLICADA', original: rep };
    }
  }
  if (alert.priority === 'P3' || alert.priority === 'P4') {
    const lastSeen = Math.max(alert.occurredAt.getTime(), group?.lastSeenAt?.getTime?.() ?? 0);
    const verdictOk =
      alert.verdict === null || alert.verdict === 'false_positive' || alert.verdict === 'benign';
    if (
      verdictOk &&
      now - alert.createdAt.getTime() >= expireDays * DAY &&
      now - lastSeen >= quietDays * DAY
    ) {
      return { reason: 'EXPIRADA_SIN_ACTIVIDAD' };
    }
  }
  return null;
}

async function close(original, decision) {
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
  if (alert.status === 'new' || alert.assigneeId !== SERVICE)
    await run({ name: 'assign', assigneeId: SERVICE });
  const statement =
    decision.reason === 'DUPLICADA'
      ? `Repetida de la misma huella fina que ${decision.original.id}, que sigue abierta con el caso. Limpieza del atraso ${correlationId}.`
      : `Sin repeticiones en ${quietDays} días, más de ${expireDays} días abierta, sin incidente ni triaje de verdadero positivo. Caducada por la limpieza del atraso ${correlationId}.`;
  await run({
    name: 'close',
    note: statement,
    closure: {
      reason: decision.reason,
      justification: { evidenceType: 'log_correlation', statement },
      evidenceRefs: [
        { kind: 'alert', ref: decision.reason === 'DUPLICADA' ? decision.original.id : alert.id },
      ],
    },
  });
}

const counts = {};
const byRule = {};
const failures = {};
let scanned = 0;
let acted = 0;
let after;
console.log(
  JSON.stringify({
    event: 'backlog-cleanup.start',
    apply,
    expireDays,
    quietDays,
    limit,
    correlationId,
  }),
);
for (;;) {
  const page = await soc.listAlerts({
    tenantId,
    status: 'open',
    order: 'oldest',
    ...(after ? { after } : {}),
  });
  if (page.items.length === 0) break;
  const groups =
    (await soc.alertGroupsOf?.(
      tenantId,
      page.items.map((alert) => alert.id),
    )) ?? new Map();
  for (const alert of page.items) {
    scanned += 1;
    if (acted >= limit) break;
    const decision = await decide(alert, groups.get(alert.id));
    if (!decision) continue;
    const key = `${decision.reason}:${alert.priority}`;
    counts[key] = (counts[key] ?? 0) + 1;
    byRule[alert.ruleId ?? 'sin-regla'] = (byRule[alert.ruleId ?? 'sin-regla'] ?? 0) + 1;
    acted += 1;
    if (!apply) continue;
    try {
      await close(alert, decision);
    } catch (error) {
      const code = error instanceof Error ? error.message : 'UNKNOWN';
      failures[code] = (failures[code] ?? 0) + 1;
    }
  }
  if (acted >= limit) break;
  const last = page.items.at(-1);
  after = { occurredAt: last.occurredAt, id: last.id };
  console.log(JSON.stringify({ event: 'backlog-cleanup.progress', scanned, acted }));
}
const topRules = Object.entries(byRule)
  .sort((left, right) => right[1] - left[1])
  .slice(0, 20);
console.log(
  JSON.stringify({
    event: 'backlog-cleanup.done',
    apply,
    scanned,
    acted,
    counts,
    topRules,
    failures,
  }),
);
await api.stop();
process.exit(Object.keys(failures).length > 0 ? 1 : 0);
