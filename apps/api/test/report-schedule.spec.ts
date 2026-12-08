import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { dueAt, reportWindow, startOfScheduleDay } from '../src/assistant/report-schedule.js';
import { LocalReportSchedule, type Subscription } from '../../../scripts/soc-learning/report-schedule-store.js';

const sub: Subscription = { tenant: 'test', owner: 'turno', audience: 'turno', kind: 'daily', template: 'soc-1', revision: 1 };
let temp: string | undefined;
const connections: LocalReportSchedule[] = [];
function open() {
  temp ??= mkdtempSync(join(tmpdir(), 'b89-test-schedule-'));
  const schedule = new LocalReportSchedule(join(temp, 'test.sqlite'));
  connections.push(schedule);
  return schedule;
}
afterEach(() => {
  for (const schedule of connections.splice(0)) schedule.close();
  if (temp) rmSync(temp, { force: true, recursive: true });
  temp = undefined;
});

function fixture(at = '2026-11-23T13:00:00Z') {
  const clock = { at: new Date(at) };
  const channels = new Set<'teams'|'email'>(['teams','email']);
  const generate = vi.fn(async (_windowEnd: string) => ({
    reportId: randomUUID(), artifactId: randomUUID(), expiresAt: new Date(clock.at.getTime() + 86_400_000).toISOString(),
  }));
  return { clock, channels, tick: { now: () => clock.at, authorizedChannels: () => channels, generate } };
}

describe('agenda local de informes', () => {
  it('cierra día, semana y mes civiles de Lima, también en límites UTC, año y bisiesto', () => {
    expect(reportWindow('daily', new Date('2026-01-01T04:59Z'))).toEqual({ from:'2025-12-30T05:00:00.000Z', to:'2025-12-31T05:00:00.000Z' });
    expect(reportWindow('weekly', new Date('2026-01-05T05:00Z'))).toEqual({ from:'2025-12-29T05:00:00.000Z', to:'2026-01-05T05:00:00.000Z' });
    expect(reportWindow('monthly', new Date('2024-03-01T05:00Z'))).toEqual({ from:'2024-02-01T05:00:00.000Z', to:'2024-03-01T05:00:00.000Z' });
    expect(reportWindow('hot', new Date('2026-01-01T01:23Z')).to).toBe('2026-01-01T01:23:00.000Z');
  });

  it('mensual al primer hábil 09:00, semanal y calidad IA el lunes 08:00', () => {
    const holidays = new Set(['2026-11-02']);
    const day = (date: string) => startOfScheduleDay(new Date(date + 'T12:00:00Z'));
    expect(dueAt('monthly',day('2026-11-01'),holidays)).toBeNull();
    expect(dueAt('monthly',day('2026-11-02'),holidays)).toBeNull();
    expect(dueAt('monthly',day('2026-11-03'),holidays)).toBe(Date.parse('2026-11-03T14:00Z'));
    expect(dueAt('monthly',day('2026-11-04'),holidays)).toBeNull();
    expect(dueAt('ai_quality',day('2026-11-02'),holidays)).toBe(Date.parse('2026-11-02T13:00Z'));
    expect(dueAt('weekly',day('2026-11-03'),holidays)).toBeNull();
  });

  it('dos observaciones del mismo minuto, rechazo por canal y reanudación tras reinicio', async () => {
    const { clock, tick } = fixture('2026-11-23T12:59:59Z');
    const store = open();
    expect((await store.tick(sub, tick)).accepted).toBe(0);
    clock.at = new Date('2026-11-23T13:00:00Z');
    expect(await store.tick(sub, { ...tick, rejects: channel => channel === 'email' })).toEqual({accepted:1,failed:1,generationFailed:0});
    expect((await store.tick(sub, tick)).accepted).toBe(0);
    const restarted = open();
    clock.at = new Date('2026-11-23T13:00:02Z');
    expect((await restarted.tick(sub, tick)).accepted).toBe(1);
    expect(tick.generate).toHaveBeenCalledTimes(1);
    const inbox = restarted.db.prepare('SELECT * FROM simulated_inbox').all();
    expect(inbox.map(row => row.channel).sort()).toEqual(['email','teams']);
    expect(inbox[0]!.url).toBe(inbox[1]!.url);
    expect(Object.keys(inbox[0]!)).toEqual(['delivery','channel','url','expires_at']);
    expect((await store.tick(sub, tick)).accepted).toBe(0);
  });

  it('recupera ventanas omitidas y revalida los canales antes de cada entrega', async () => {
    const {clock,channels,tick} = fixture();
    const store = open();
    await store.tick(sub, { ...tick, generate: async (end) => { const result = await tick.generate(end); channels.delete('email'); return result; } });
    clock.at = new Date('2026-11-26T14:00Z');
    expect((await store.tick(sub, tick)).accepted).toBe(3);
    expect(store.db.prepare('SELECT count(*) AS n FROM simulated_inbox WHERE channel=?').get('email')!.n).toBe(0);
    expect(tick.generate.mock.calls.map(([end]) => end.slice(0,10))).toEqual(['2026-11-23','2026-11-24','2026-11-25','2026-11-26']);
  });

  it('una respuesta vencida o inválida no llega al buzón; una generación fallida se recupera', async () => {
    const {tick,clock} = fixture();
    const store = open();
    const invalid = {reportId:randomUUID(),artifactId:randomUUID(),expiresAt:clock.at.toISOString()};
    for (const link of [invalid, {...invalid,artifactId:'https://example.invalid',expiresAt:'2999-01-01'}]) {
      expect((await store.tick(sub, { ...tick, generate: async () => link })).generationFailed).toBe(1);
    }
    expect(store.db.prepare('SELECT * FROM simulated_inbox').all()).toEqual([]);
    expect((await store.tick(sub,tick)).accepted).toBe(2);
  });

  it('ticks concurrentes deduplican la entrega con un generador idempotente', async () => {
    const {tick,clock} = fixture();
    const immutable = {reportId:randomUUID(),artifactId:randomUUID(),expiresAt:new Date(clock.at.getTime()+60_000).toISOString()};
    const options = {...tick,generate:async () => immutable};
    const [a,b] = await Promise.all([open().tick(sub,options),open().tick(sub,options)]);
    expect(a.accepted+b.accepted).toBe(2);
  });
});
