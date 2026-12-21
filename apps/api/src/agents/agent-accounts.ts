/**
 * Administración de cuentas de agente (N21, docs/soc-learning/36 §Registro).
 *
 * Crear, rotar, habilitar/deshabilitar, cambiar carril y borrar (baja lógica) una cuenta de agente
 * de la pasarela MCP. Reglas:
 *
 * - **El secreto se muestra una vez.** `create` y `rotate` devuelven el secreto nuevo en su
 *   respuesta y nada más lo vuelve a mostrar: B89 guarda solo el hash scrypt; el valor queda en AWS
 *   Secrets Manager (`b89-secops/agent-gateway/<agente>`).
 * - **Secrets Manager primero, fail-closed.** Si no se pudo escribir el secreto, no se crea la cuenta
 *   ni cambia el hash. Si se escribió pero B89 no pudo guardar el hash (conflicto o base caída), se
 *   deshace la versión en Secrets Manager.
 * - **Corte inmediato.** Deshabilitar, borrar y la rotación manual inmediata revocan las sesiones
 *   del agente (tokens de la pasarela y login de consola N15). La rotación automática deja el secreto
 *   anterior vigente durante la ventana de gracia y no corta sesiones (vencen en ≤ 1 h).
 * - **Agentes del entorno.** Grok, Duet y Dot sembrados por `B89_AGENT_GATEWAY_CLIENTS` se importan
 *   al registro en el primer cambio (o al arrancar, `AgentRegistry.seed`).
 * - Auditoría completa sin valores secretos (ni el secreto ni su hash).
 */

import { randomBytes, randomUUID } from 'node:crypto';

import { revokeSession, type SessionStore } from '@b89/access';
import { recordAudit } from '@b89/audit';

import { hashDemoAdminPassword } from '../access/demo-admin-credentials.js';
import { agentSubjectOf } from './agent-gateway-config.js';
import { isAgentLaneKind, type AgentLaneKind } from './agent-lanes.js';
import {
  agentSecretName,
  isValidAgentId,
  type AgentAccountRecord,
  type AgentRegistry,
  type AgentRegistryEntry,
} from './agent-registry.js';
import { AgentSecretVaultError, type AgentSecretVault } from './agent-secret-vault.js';

export interface AgentAccountPolicy {
  readonly maxAgents: number;
  readonly defaultRotationDays: number;
  readonly graceMinutes: number;
  readonly retireRecoveryDays: number;
  readonly nameMin: number;
  readonly nameMax: number;
}

export const AGENT_ACCOUNT_POLICY: AgentAccountPolicy = Object.freeze({
  maxAgents: 20,
  defaultRotationDays: 30,
  graceMinutes: 15,
  /** Días de recuperación del secreto en Secrets Manager al borrar una cuenta. */
  retireRecoveryDays: 30,
  nameMin: 2,
  nameMax: 60,
});

export type AgentAccountFailure =
  | 'AGENT_ID_INVALID'
  | 'AGENT_NAME_INVALID'
  | 'AGENT_LANE_INVALID'
  | 'AGENT_ROTATION_INVALID'
  | 'AGENT_ID_TAKEN'
  | 'AGENT_LIMIT_REACHED'
  | 'AGENT_NOT_FOUND'
  | 'STATE_CONFLICT'
  | 'SECRET_STORE_UNAVAILABLE'
  | 'SECRET_STORE_DENIED'
  | 'REGISTRY_UNAVAILABLE';

export type AgentAccountResult<T> =
  | ({ readonly ok: true } & T)
  | { readonly ok: false; readonly code: AgentAccountFailure };

export interface AgentAccountActor {
  readonly subjectId: string;
  readonly tenantId: string;
  readonly sessionId?: string;
  readonly type: 'user' | 'service';
}

/** Credencial nueva: solo en la respuesta de crear o rotar. */
export interface IssuedAgentCredential {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly secretName: string;
  readonly secretArn: string;
}

export interface AgentAccountsRuntime {
  readonly tenantId: string;
  readonly sessions: SessionStore;
  readonly audit: Parameters<typeof recordAudit>[0];
  now(): Date;
}

const AGENT_NAME = /^[\p{L}\p{N}][\p{L}\p{N} ._-]*$/u;

/** Secreto de máquina: 32 bytes aleatorios en base64url con prefijo reconocible. */
export function generateAgentSecret(): string {
  return `b89ag_${randomBytes(32).toString('base64url')}`;
}

function strip(entry: AgentRegistryEntry): AgentAccountRecord {
  const { persisted: _persisted, subjectId: _subject, ...record } = entry;
  return record;
}

export class AgentAccountAdministration {
  public constructor(
    private readonly registry: AgentRegistry,
    private readonly vault: AgentSecretVault,
    private readonly runtime: AgentAccountsRuntime,
    public readonly policy: AgentAccountPolicy = AGENT_ACCOUNT_POLICY,
    private readonly hashSecret: (secret: string) => Promise<string> = (secret) =>
      hashDemoAdminPassword(secret),
  ) {}

  public effectiveRotationDays(entry: Pick<AgentAccountRecord, 'rotationDays'>): number {
    return entry.rotationDays ?? this.policy.defaultRotationDays;
  }

  private async auditEvent(
    actor: AgentAccountActor,
    correlationId: string,
    action: string,
    agentId: string,
    outcome: 'succeeded' | 'failed' | 'denied',
    metadata: Readonly<Record<string, string | number | boolean>>,
    reason?: string,
  ): Promise<void> {
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: actor.tenantId,
      occurredAt: this.runtime.now(),
      actor: {
        id: actor.subjectId,
        type: actor.type,
        ...(actor.sessionId ? { sessionId: actor.sessionId } : {}),
      },
      action,
      resource: { type: 'agent_account', id: agentId },
      outcome,
      correlationId,
      ...(reason ? { reason } : {}),
      metadata,
    });
  }

  /** Revoca las sesiones activas del agente (tokens de la pasarela y consola). */
  private async revokeSessions(agentId: string): Promise<number> {
    const at = this.runtime.now();
    const sessions = await this.runtime.sessions.activeBySubject(
      this.runtime.tenantId,
      agentSubjectOf(agentId),
    );
    let revoked = 0;
    for (const session of sessions) {
      if (await this.runtime.sessions.update(revokeSession(session, 'administrative', at), session.revision)) {
        revoked += 1;
      }
    }
    return revoked;
  }

  /** Fila persistida del agente; importa al registro un agente que solo vive en el entorno. */
  private async persisted(agentId: string): Promise<AgentAccountResult<{ entry: AgentRegistryEntry }>> {
    await this.registry.refresh();
    if (!this.registry.healthy) return { ok: false, code: 'REGISTRY_UNAVAILABLE' };
    const entry = this.registry.find(agentId);
    if (!entry) return { ok: false, code: 'AGENT_NOT_FOUND' };
    if (entry.persisted) return { ok: true, entry };
    const now = this.runtime.now();
    await this.registry.store.insert({
      ...strip(entry),
      secretCreatedAt: now,
      secretRotatedAt: now,
      createdAt: now,
      updatedAt: now,
    });
    await this.registry.refresh();
    const adopted = this.registry.find(agentId);
    return adopted?.persisted ? { ok: true, entry: adopted } : { ok: false, code: 'REGISTRY_UNAVAILABLE' };
  }

  private async write(
    entry: AgentRegistryEntry,
    next: AgentAccountRecord,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord }>> {
    let written: boolean;
    try {
      written = await this.registry.store.update(next, entry.revision);
    } catch {
      return { ok: false, code: 'REGISTRY_UNAVAILABLE' };
    }
    if (!written) return { ok: false, code: 'STATE_CONFLICT' };
    const account = { ...next, revision: entry.revision + 1 };
    this.registry.apply(account);
    return { ok: true, account };
  }

  private checkRevision(entry: AgentRegistryEntry, expectedRevision: number | undefined): boolean {
    return expectedRevision === undefined || entry.revision === expectedRevision;
  }

  public async create(
    input: { readonly agentId: unknown; readonly displayName: unknown; readonly lane: unknown; readonly rotationDays?: unknown },
    actor: AgentAccountActor,
    correlationId: string,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord; credential: IssuedAgentCredential }>> {
    const agentId = typeof input.agentId === 'string' ? input.agentId.trim().toLowerCase() : '';
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    if (!isValidAgentId(agentId)) return { ok: false, code: 'AGENT_ID_INVALID' };
    if (
      displayName.length < this.policy.nameMin ||
      displayName.length > this.policy.nameMax ||
      !AGENT_NAME.test(displayName)
    ) {
      return { ok: false, code: 'AGENT_NAME_INVALID' };
    }
    if (!isAgentLaneKind(input.lane)) return { ok: false, code: 'AGENT_LANE_INVALID' };
    const rotationDays = this.rotationDaysOf(input.rotationDays);
    if (rotationDays === false) return { ok: false, code: 'AGENT_ROTATION_INVALID' };
    await this.registry.refresh();
    if (!this.registry.healthy) return { ok: false, code: 'REGISTRY_UNAVAILABLE' };
    const entries = this.registry.entries();
    // Un id borrado no se reutiliza: su sujeto ya tiene historia en la auditoría.
    if (entries.some((entry) => entry.agentId === agentId)) return { ok: false, code: 'AGENT_ID_TAKEN' };
    if (entries.filter((entry) => !entry.deletedAt).length >= this.policy.maxAgents) {
      return { ok: false, code: 'AGENT_LIMIT_REACHED' };
    }
    const secretName = agentSecretName(agentId);
    const clientSecret = generateAgentSecret();
    const secretHash = await this.hashSecret(clientSecret);
    let stored;
    try {
      stored = await this.vault.put({ name: secretName, agentId, clientSecret });
    } catch (error) {
      return this.vaultFailure(error, actor, correlationId, 'agent.account.create_failed', agentId);
    }
    const now = this.runtime.now();
    const account: AgentAccountRecord = {
      agentId,
      displayName,
      lane: input.lane,
      enabled: true,
      source: 'console',
      secretHash,
      previousSecretHash: null,
      previousSecretValidUntil: null,
      secretCreatedAt: now,
      secretRotatedAt: now,
      secretName,
      secretArn: stored.arn,
      rotationDays: rotationDays ?? null,
      lastUsedAt: null,
      createdBy: actor.subjectId,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
      revision: 0,
    };
    let inserted = false;
    try {
      inserted = await this.registry.store.insert(account);
    } catch {
      inserted = false;
    }
    if (!inserted) {
      await this.vault.rollback(secretName, stored).catch(() => undefined);
      return { ok: false, code: 'STATE_CONFLICT' };
    }
    this.registry.apply(account);
    await this.auditEvent(actor, correlationId, 'agent.account.created', agentId, 'succeeded', {
      lane: account.lane,
      secretName,
      secretCreated: stored.created,
    });
    return {
      ok: true,
      account,
      credential: { clientId: agentId, clientSecret, secretName, secretArn: stored.arn },
    };
  }

  /**
   * Rota el secreto. `immediate` (manual, por defecto): el anterior deja de valer ya y se cortan
   * las sesiones. `graceful` (automática): el anterior vale `graceMinutes` más.
   */
  public async rotate(
    agentId: string,
    options: { readonly mode: 'immediate' | 'graceful'; readonly expectedRevision?: number; readonly automatic?: boolean },
    actor: AgentAccountActor,
    correlationId: string,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord; credential: IssuedAgentCredential; revokedSessions: number }>> {
    const found = await this.persisted(agentId);
    if (!found.ok) return found;
    const entry = found.entry;
    if (!this.checkRevision(entry, options.expectedRevision)) return { ok: false, code: 'STATE_CONFLICT' };
    const secretName = entry.secretName ?? agentSecretName(agentId);
    const clientSecret = generateAgentSecret();
    const secretHash = await this.hashSecret(clientSecret);
    let stored;
    try {
      stored = await this.vault.put({ name: secretName, agentId, clientSecret });
    } catch (error) {
      return this.vaultFailure(error, actor, correlationId, 'agent.account.rotation_failed', agentId, {
        automatic: options.automatic === true,
      });
    }
    const now = this.runtime.now();
    const graceful = options.mode === 'graceful';
    const next: AgentAccountRecord = {
      ...strip(entry),
      secretHash,
      previousSecretHash: graceful ? entry.secretHash : null,
      previousSecretValidUntil: graceful
        ? new Date(now.getTime() + this.policy.graceMinutes * 60_000)
        : null,
      secretRotatedAt: now,
      secretName,
      secretArn: stored.arn,
      updatedAt: now,
    };
    const written = await this.write(entry, next);
    if (!written.ok) {
      // Secrets Manager ya tiene el valor nuevo y B89 no: se vuelve a la versión anterior.
      const rolledBack = await this.vault.rollback(secretName, stored).then(
        () => true,
        () => false,
      );
      await this.auditEvent(actor, correlationId, 'agent.account.rotation_failed', agentId, 'failed', {
        code: written.code,
        secretRolledBack: rolledBack,
        automatic: options.automatic === true,
      });
      return written;
    }
    const revokedSessions = graceful ? 0 : await this.revokeSessions(agentId);
    await this.auditEvent(actor, correlationId, 'agent.account.rotated', agentId, 'succeeded', {
      mode: options.mode,
      automatic: options.automatic === true,
      secretName,
      revokedSessions,
      ...(graceful ? { graceMinutes: this.policy.graceMinutes } : {}),
    });
    return {
      ok: true,
      account: written.account,
      credential: { clientId: agentId, clientSecret, secretName, secretArn: stored.arn },
      revokedSessions,
    };
  }

  public async setEnabled(
    agentId: string,
    enabled: boolean,
    expectedRevision: number | undefined,
    reason: string,
    actor: AgentAccountActor,
    correlationId: string,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord; revokedSessions: number }>> {
    const found = await this.persisted(agentId);
    if (!found.ok) return found;
    const entry = found.entry;
    if (!this.checkRevision(entry, expectedRevision)) return { ok: false, code: 'STATE_CONFLICT' };
    const written = await this.write(entry, { ...strip(entry), enabled, updatedAt: this.runtime.now() });
    if (!written.ok) return written;
    const revokedSessions = enabled ? 0 : await this.revokeSessions(agentId);
    await this.auditEvent(
      actor,
      correlationId,
      enabled ? 'agent.account.enabled' : 'agent.account.disabled',
      agentId,
      'succeeded',
      { revokedSessions },
      reason,
    );
    return { ok: true, account: written.account, revokedSessions };
  }

  /** Cambia carril, nombre o periodo de rotación. El carril rige desde la próxima llamada. */
  public async update(
    agentId: string,
    input: { readonly lane?: unknown; readonly displayName?: unknown; readonly rotationDays?: unknown },
    expectedRevision: number | undefined,
    actor: AgentAccountActor,
    correlationId: string,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord }>> {
    if (input.lane !== undefined && !isAgentLaneKind(input.lane)) {
      return { ok: false, code: 'AGENT_LANE_INVALID' };
    }
    let displayName: string | undefined;
    if (input.displayName !== undefined) {
      displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
      if (
        displayName.length < this.policy.nameMin ||
        displayName.length > this.policy.nameMax ||
        !AGENT_NAME.test(displayName)
      ) {
        return { ok: false, code: 'AGENT_NAME_INVALID' };
      }
    }
    const rotationDays = input.rotationDays === undefined ? undefined : this.rotationDaysOf(input.rotationDays);
    if (rotationDays === false) return { ok: false, code: 'AGENT_ROTATION_INVALID' };
    const found = await this.persisted(agentId);
    if (!found.ok) return found;
    const entry = found.entry;
    if (!this.checkRevision(entry, expectedRevision)) return { ok: false, code: 'STATE_CONFLICT' };
    const lane = (input.lane as AgentLaneKind | undefined) ?? entry.lane;
    const next: AgentAccountRecord = {
      ...strip(entry),
      lane,
      displayName: displayName ?? entry.displayName,
      rotationDays: input.rotationDays === undefined ? entry.rotationDays : (rotationDays ?? null),
      updatedAt: this.runtime.now(),
    };
    const written = await this.write(entry, next);
    if (!written.ok) return written;
    await this.auditEvent(actor, correlationId, 'agent.account.updated', agentId, 'succeeded', {
      lane,
      previousLane: entry.lane,
      rotationDays: this.effectiveRotationDays(next),
      renamed: displayName !== undefined && displayName !== entry.displayName,
    });
    return { ok: true, account: written.account };
  }

  /**
   * Baja lógica: la fila queda (auditoría, id no reutilizable), se cortan sus sesiones y el secreto
   * en Secrets Manager se marca `b89:status=retired` y se agenda su eliminación con 30 días de
   * recuperación. Si Secrets Manager falla, la baja sigue (el agente ya no autentica) y queda
   * auditado para completarla a mano.
   */
  public async remove(
    agentId: string,
    expectedRevision: number | undefined,
    reason: string,
    actor: AgentAccountActor,
    correlationId: string,
  ): Promise<AgentAccountResult<{ account: AgentAccountRecord; revokedSessions: number; secretRetired: boolean }>> {
    const found = await this.persisted(agentId);
    if (!found.ok) return found;
    const entry = found.entry;
    if (!this.checkRevision(entry, expectedRevision)) return { ok: false, code: 'STATE_CONFLICT' };
    const now = this.runtime.now();
    const written = await this.write(entry, {
      ...strip(entry),
      enabled: false,
      deletedAt: now,
      previousSecretHash: null,
      previousSecretValidUntil: null,
      updatedAt: now,
    });
    if (!written.ok) return written;
    const revokedSessions = await this.revokeSessions(agentId);
    let awsError: string | undefined;
    const secretName = entry.secretName ?? agentSecretName(agentId);
    const secretRetired = await this.vault.retire(secretName, this.policy.retireRecoveryDays).then(
      () => true,
      (error: unknown) => {
        awsError = error instanceof AgentSecretVaultError ? error.awsError : 'UnknownError';
        return false;
      },
    );
    await this.auditEvent(
      actor,
      correlationId,
      'agent.account.deleted',
      agentId,
      'succeeded',
      {
        revokedSessions,
        secretName,
        secretRetired,
        ...(awsError ? { awsError } : {}),
        recoveryWindowDays: this.policy.retireRecoveryDays,
      },
      reason,
    );
    return { ok: true, account: written.account, revokedSessions, secretRetired };
  }

  /** `undefined` = usar el valor por defecto; `false` = inválido. */
  private rotationDaysOf(value: unknown): number | null | undefined | false {
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 365) return false;
    return value;
  }

  private async vaultFailure(
    error: unknown,
    actor: AgentAccountActor,
    correlationId: string,
    action: string,
    agentId: string,
    extra: Readonly<Record<string, string | number | boolean>> = {},
  ): Promise<{ readonly ok: false; readonly code: AgentAccountFailure }> {
    const code = error instanceof AgentSecretVaultError ? error.code : 'SECRET_STORE_UNAVAILABLE';
    const awsError = error instanceof AgentSecretVaultError ? error.awsError : 'UnknownError';
    await this.auditEvent(actor, correlationId, action, agentId, 'failed', { code, awsError, ...extra });
    return { ok: false, code };
  }
}
