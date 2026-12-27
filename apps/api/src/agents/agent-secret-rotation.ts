/**
 * Rotación automática de los secretos de agente (N21, docs/soc-learning/36 §Registro).
 *
 * Cada hora revisa el registro: un agente habilitado cuyo secreto tiene más de su periodo
 * (`rotationDays` propio o `B89_AGENT_SECRET_ROTATION_DAYS`, 30 por defecto; 0 = sin rotación
 * automática) se rota en modo `graceful`: Secrets Manager primero (AWSCURRENT), luego el hash en
 * B89, y el secreto anterior vale `B89_AGENT_SECRET_GRACE_MINUTES` (15) más para que el agente que
 * relee Secrets Manager no falle a mitad de la rotación.
 *
 * Varios procesos del API: cada agente se rota bajo un arriendo en su fila (`claimRotation`), así
 * que solo uno lo hace. El valor nunca se registra: la auditoría dice qué agente, cuándo y si salió.
 */

import { randomUUID } from 'node:crypto';

import type { AgentAccountAdministration } from './agent-accounts.js';
import { AgentGatewayConfigError } from './agent-gateway-config.js';
import type { AgentRegistry } from './agent-registry.js';

type Environment = Readonly<Record<string, string | undefined>>;

export interface AgentSecretRotationConfig {
  readonly defaultRotationDays: number;
  readonly graceMinutes: number;
  readonly region: string;
}

function integerVariable(
  environment: Environment,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = environment[name]?.trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!/^\d+$/u.test(raw) || value < min || value > max) throw new AgentGatewayConfigError(name);
  return value;
}

/** Lee la política de rotación del entorno. Fail-closed ante valores inválidos. */
export function loadAgentSecretRotationConfig(environment: Environment): AgentSecretRotationConfig {
  const region = environment['B89_AGENT_SECRETS_REGION']?.trim() || 'us-east-1';
  if (!/^[a-z]{2}(?:-[a-z]+)+-\d$/u.test(region)) {
    throw new AgentGatewayConfigError('B89_AGENT_SECRETS_REGION');
  }
  return Object.freeze({
    defaultRotationDays: integerVariable(environment, 'B89_AGENT_SECRET_ROTATION_DAYS', 30, 0, 365),
    graceMinutes: integerVariable(environment, 'B89_AGENT_SECRET_GRACE_MINUTES', 15, 1, 120),
    region,
  });
}

export const AGENT_SECRET_ROTATION_DEFAULTS = Object.freeze({
  intervalMs: 60 * 60_000,
  firstPassDelayMs: 2 * 60_000,
  leaseMs: 10 * 60_000,
});

export interface AgentRotationPassReport {
  readonly due: number;
  readonly rotated: number;
  readonly failed: number;
  readonly skipped: number;
}

export class AgentSecretRotator {
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<AgentRotationPassReport> | undefined;
  private readonly owner = `rotator:${randomUUID()}`;

  public constructor(
    private readonly registry: AgentRegistry,
    private readonly accounts: AgentAccountAdministration,
    private readonly tenantId: string,
    private readonly now: () => Date,
    private readonly options: {
      readonly intervalMs?: number;
      readonly firstPassDelayMs?: number;
      readonly leaseMs?: number;
      readonly log?: (event: string, detail: Readonly<Record<string, string | number | boolean>>) => void;
    } = {},
  ) {}

  public start(): void {
    if (this.timer) return;
    const schedule = (delay: number) => {
      this.timer = setTimeout(() => {
        void this.runPass()
          .catch(() => this.log('agent.secret_rotation.failed', { code: 'ROTATION_PASS_FAILED' }))
          .finally(() => {
            if (this.timer) schedule(this.options.intervalMs ?? AGENT_SECRET_ROTATION_DEFAULTS.intervalMs);
          });
      }, delay);
      this.timer.unref?.();
    };
    schedule(this.options.firstPassDelayMs ?? AGENT_SECRET_ROTATION_DEFAULTS.firstPassDelayMs);
  }

  public async stop(): Promise<void> {
    if (this.timer) clearTimeout(this.timer);
    this.timer = undefined;
    await this.running?.catch(() => undefined);
  }

  /** ¿Toca rotar? Periodo propio o el del despliegue; 0 = sin rotación automática. */
  public isDue(entry: { readonly rotationDays: number | null; readonly secretRotatedAt: Date }, nowMs: number): boolean {
    const days = this.accounts.effectiveRotationDays(entry);
    return days > 0 && entry.secretRotatedAt.getTime() + days * 86_400_000 <= nowMs;
  }

  public runPass(): Promise<AgentRotationPassReport> {
    this.running ??= this.pass().finally(() => {
      this.running = undefined;
    });
    return this.running;
  }

  private async pass(): Promise<AgentRotationPassReport> {
    await this.registry.refresh();
    const nowMs = this.now().getTime();
    const due = this.registry
      .entries()
      .filter(
        (entry) => entry.persisted && !entry.deletedAt && entry.enabled && this.isDue(entry, nowMs),
      );
    let rotated = 0;
    let failed = 0;
    let skipped = 0;
    for (const entry of due) {
      const leaseUntil = new Date(nowMs + (this.options.leaseMs ?? AGENT_SECRET_ROTATION_DEFAULTS.leaseMs));
      const claimed = await this.registry.store
        .claimRotation(entry.agentId, this.owner, leaseUntil, this.now())
        .catch(() => false);
      if (!claimed) {
        skipped += 1;
        continue;
      }
      try {
        // Otro proceso pudo rotar antes de que tomáramos el arriendo: se relee y se vuelve a mirar.
        await this.registry.refresh();
        const fresh = this.registry.find(entry.agentId);
        if (!fresh || !fresh.enabled || !this.isDue(fresh, this.now().getTime())) {
          skipped += 1;
          continue;
        }
        const result = await this.accounts.rotate(
          entry.agentId,
          { mode: 'graceful', expectedRevision: fresh.revision, automatic: true },
          { subjectId: 'b89-agent-secret-rotation', tenantId: this.tenantId, type: 'service' },
          `agent-rotation-${randomUUID()}`,
        );
        if (result.ok) rotated += 1;
        else failed += 1;
      } finally {
        await this.registry.store.releaseRotation(entry.agentId, this.owner).catch(() => undefined);
      }
    }
    this.log('agent.secret_rotation.completed', { due: due.length, rotated, failed, skipped });
    return { due: due.length, rotated, failed, skipped };
  }

  private log(event: string, detail: Readonly<Record<string, string | number | boolean>>): void {
    this.options.log?.(event, detail);
  }
}
