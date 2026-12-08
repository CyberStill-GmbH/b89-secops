/** Agenda y buzón exclusivamente locales. No hay transportes de red en este adaptador. */
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { nextDelayMs, RETRY_POLICY } from '../../modules/soar/src/delivery-policy.js';
import { dueAt, reportWindow, startOfScheduleDay, type ScheduledProduct } from '../../apps/api/src/assistant/report-schedule.js';

type Channel = 'teams' | 'email';
const CHANNELS: readonly Channel[] = ['teams', 'email'];
const DAY = 86_400_000;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/iu;

export interface Subscription {
  tenant: string;
  owner: string;
  audience: string;
  kind: ScheduledProduct;
  template: string;
  revision: number;
}

export interface GeneratedLink {
  reportId: string;
  artifactId: string;
  expiresAt: string;
}

interface Tick {
  now(): Date;
  /** Las claves las fija el servidor de desarrollo, nunca una solicitud del modelo. */
  authorizedChannels(): ReadonlySet<Channel>;
  holidays?: ReadonlySet<string>;
  generate(windowEnd: string): Promise<GeneratedLink>;
  /** Inyección de rechazo local de un canal durante pruebas. */
  rejects?: (channel: Channel) => boolean;
}

function key(...fields: unknown[]): string {
  return createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}

export class LocalReportSchedule {
  readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA busy_timeout=5000;
      PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS schedule_cursor (subscription TEXT PRIMARY KEY, instant INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS schedule_jobs (
        id TEXT PRIMARY KEY, subscription TEXT NOT NULL, window_end TEXT NOT NULL,
        report_id TEXT, artifact_id TEXT, expires_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS channel_deliveries (
        id TEXT PRIMARY KEY, job TEXT NOT NULL, channel TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        retry_at INTEGER NOT NULL DEFAULT 0, accepted INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS simulated_inbox (
        delivery TEXT PRIMARY KEY, channel TEXT NOT NULL, url TEXT NOT NULL, expires_at INTEGER NOT NULL
      );`);
  }

  close(): void { this.db.close(); }

  /** Avanza calendario y crea solicitudes en un solo commit. En el primer uso empieza hoy. */
  private requestDue(subscription: Subscription, tick: Tick, now: Date, subKey: string): void {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const cursor = this.db.prepare('SELECT instant FROM schedule_cursor WHERE subscription=?').get(subKey);
      const since = Number(cursor?.instant ?? (startOfScheduleDay(now) - 1));
      // Una caída larga se recupera por tandas de 31 días al invocar el comando de nuevo.
      const until = Math.min(now.getTime(), since + 31 * DAY);
      if (until > since) {
        const channels = tick.authorizedChannels();
        for (let day = startOfScheduleDay(new Date(since + 1)); day <= until; day += DAY) {
          const scheduled = dueAt(subscription.kind, day, tick.holidays ?? new Set());
          if (scheduled === null || scheduled <= since || scheduled > until || !channels.size) continue;
          const period = reportWindow(subscription.kind, new Date(scheduled));
          const job = key(subKey, period.from, period.to);
          this.db.prepare('INSERT OR IGNORE INTO schedule_jobs(id,subscription,window_end) VALUES(?,?,?)')
            .run(job, subKey, period.to);
          for (const channel of CHANNELS.filter(item => channels.has(item))) {
            this.db.prepare('INSERT OR IGNORE INTO channel_deliveries(id,job,channel) VALUES(?,?,?)')
              .run(key(job, channel), job, channel);
          }
        }
        this.db.prepare('INSERT OR REPLACE INTO schedule_cursor(subscription,instant) VALUES(?,?)').run(subKey, until);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  async tick(sub: Subscription, options: Tick) {
    const subKey = key(sub.tenant, sub.owner, sub.audience, sub.kind, sub.template, sub.revision);
    const now = options.now();
    this.requestDue(sub, options, now, subKey);
    const jobs = this.db.prepare(`SELECT DISTINCT j.* FROM schedule_jobs j JOIN channel_deliveries d ON j.id=d.job
      WHERE j.subscription=? AND d.accepted=0 AND d.attempts<? AND d.retry_at<=? ORDER BY j.window_end LIMIT 31`)
      .all(subKey, RETRY_POLICY.maximumAttempts, now.getTime());
    let accepted = 0, failed = 0, generationFailed = 0;
    for (const job of jobs) {
      const deliveries = this.db.prepare(`SELECT * FROM channel_deliveries
        WHERE job=? AND accepted=0 AND attempts<? AND retry_at<=?`).all(job.id!, RETRY_POLICY.maximumAttempts, now.getTime());
      if (!deliveries.some(row => options.authorizedChannels().has(row.channel as Channel))) continue;
      let artifactId = job.artifact_id as string | null;
      let expires = Number(job.expires_at);
      if (!artifactId || expires <= options.now().getTime()) {
        try {
          // La herramienta deduplica snapshot y render por dueño/ventana/plantilla/revisión.
          const generated = await options.generate(String(job.window_end));
          expires = Date.parse(generated.expiresAt);
          const checkAt = options.now().getTime();
          if (!UUID.test(generated.artifactId) || !UUID.test(generated.reportId) || !Number.isFinite(expires) ||
              expires <= checkAt || expires > checkAt + DAY || (job.report_id && job.report_id !== generated.reportId)) {
            throw new Error('Enlace inválido');
          }
          artifactId = generated.artifactId;
          this.db.prepare('UPDATE schedule_jobs SET report_id=?,artifact_id=?,expires_at=? WHERE id=?')
            .run(generated.reportId, artifactId, expires, job.id!);
        } catch {
          generationFailed++;
          continue;
        }
      }
      for (const row of deliveries) {
        const channel = row.channel as Channel;
        const instant = options.now().getTime();
        if (expires <= instant || !options.authorizedChannels().has(channel)) continue;
        // Cada buzón deduplica su propia clave. Su recibo y el intento cambian atómicamente.
        this.db.exec('BEGIN IMMEDIATE');
        try {
          const rejected = options.rejects?.(channel) === true;
          const changed = this.db.prepare(`UPDATE channel_deliveries SET attempts=attempts+1,retry_at=?,accepted=?
            WHERE id=? AND attempts=? AND accepted=0`).run(instant + nextDelayMs(Number(row.attempts) + 1),
            rejected ? 0 : 1, row.id!, row.attempts!);
          if (changed.changes) {
            if (rejected) failed++;
            else {
              this.db.prepare('INSERT INTO simulated_inbox VALUES(?,?,?,?)')
                .run(row.id!, channel, '/api/assistant/artifacts/' + artifactId, expires);
              accepted++;
            }
          }
          this.db.exec('COMMIT');
        } catch (error) {
          this.db.exec('ROLLBACK');
          throw error;
        }
      }
    }
    return { accepted, failed, generationFailed };
  }
}
