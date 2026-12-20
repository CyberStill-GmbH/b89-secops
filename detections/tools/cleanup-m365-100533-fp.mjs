// Limpieza auditada de alertas abiertas de la regla M365 100533.
// Por defecto solo muestra el plan. --apply ejecuta assign → triage(false_positive) → close
// mediante el dominio SOC y pagina hasta agotar el límite o no lograr progreso.
import { fileURLToPath } from 'node:url';

const options = process.argv.slice(2);
const apply = options.includes('--apply');
const limitIndex = options.indexOf('--limit');
const limit = limitIndex >= 0 ? options[limitIndex + 1] : '500000';
if (!/^\d{1,7}$/u.test(limit) || Number(limit) < 1 || Number(limit) > 1_000_000) {
  console.error('uso: cleanup-m365-100533-fp.mjs [--apply] [--limit 1..1000000]');
  process.exit(2);
}

const rule = '100533';
const reason =
  'Cierre masivo clasificado como falso positivo por el responsable SOC: ruido de acceso delegado durante la falta de enriquecimiento del ClientAppId; no equivale a revisión individual.';
const evidence = 'docs/detection-engineering/runbooks/100533-m365-delegated-access.md';
const implementation = process.env.B89_CLOSE_FP_MODULE ??
  fileURLToPath(new URL('./close-false-positives.mjs', import.meta.url));
process.argv = [
  process.argv[0], implementation,
  '--rule', rule,
  '--reason', reason,
  '--evidence', evidence,
  '--limit', limit,
  ...(apply ? ['--apply'] : []),
];
await import('./close-false-positives.mjs');
