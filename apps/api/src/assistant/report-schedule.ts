import type { ProductKind } from './report-projection.js';

const DAY = 86_400_000;
const HOUR = DAY / 24;
const limaDate = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'America/Lima', year: 'numeric', month: '2-digit', day: '2-digit',
});

export type ScheduledProduct = Exclude<ProductKind, 'hot'>;
export interface ReportPeriod { readonly from: string; readonly to: string }

/** Fecha civil en Lima. Las fechas del SOC actual usan UTC−05:00, sin horario de verano. */
function midnight(at: Date): Date {
  return new Date(limaDate.format(at) + 'T00:00:00-05:00');
}

function monthStart(at: Date, offset: number): number {
  return Date.UTC(at.getUTCFullYear(), at.getUTCMonth() + offset, 1, 5);
}

export function reportWindow(kind: ProductKind, now: Date): ReportPeriod {
  const day = midnight(now);
  let to = day.getTime();
  let from = to - DAY;
  if (kind === 'weekly' || kind === 'ai_quality') {
    to -= ((day.getUTCDay() + 6) % 7) * DAY;
    from = to - 7 * DAY;
  } else if (kind === 'monthly') {
    to = monthStart(day, 0);
    from = monthStart(day, -1);
  } else if (kind === 'hot') {
    // El colector reemplaza el inicio al leer la apertura autorizada del incidente.
    from = to = now.getTime();
  }
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() };
}

export function startOfScheduleDay(at: Date): number {
  return midnight(at).getTime();
}

function workingDay(day: Date, holidays: ReadonlySet<string>): boolean {
  return day.getUTCDay() !== 0 && day.getUTCDay() !== 6 && !holidays.has(limaDate.format(day));
}

/** Horario de la suscripción en ese día, o null si no corresponde. Calidad IA usa el lunes. */
export function dueAt(kind: ScheduledProduct, dayMs: number, holidays: ReadonlySet<string>): number | null {
  const day = new Date(dayMs);
  if (kind === 'weekly' || kind === 'ai_quality') {
    if (day.getUTCDay() !== 1) return null;
  } else if (kind === 'monthly') {
    if (!workingDay(day, holidays)) return null;
    for (let earlier = monthStart(day, 0); earlier < dayMs; earlier += DAY) {
      if (workingDay(new Date(earlier), holidays)) return null;
    }
  }
  return dayMs + (kind === 'monthly' ? 9 : 8) * HOUR;
}
