/**
 * «Usuarios y sesiones» → «Agentes» (N21, docs/soc-learning/36 §Registro).
 *
 * - `GET  /api/admin/agents` (`agents.read`): cuentas de agente con carril, estado, último uso,
 *   última rotación y el nombre/ARN del secreto en Secrets Manager. Nunca el secreto ni su hash.
 *   Incluye cómo conectarse (URL del token y del MCP), la política de rotación y el catálogo de
 *   carriles.
 * - `POST /api/admin/agents` (`agents.manage`): crea un agente. La respuesta trae el secreto UNA vez.
 * - `POST /api/admin/agents/:agentId/rotate` {mode, expectedRevision}: secreto nuevo, UNA vez.
 * - `POST /api/admin/agents/:agentId/enable|disable` {reason, expectedRevision}.
 * - `POST /api/admin/agents/:agentId/settings` {lane?, displayName?, rotationDays?, expectedRevision}.
 * - `POST /api/admin/agents/:agentId/delete` {reason, expectedRevision}: baja lógica.
 *
 * Las mutaciones exigen sesión, CSRF, `agents.manage` (solo `b89.platform.admin`) y sesión reciente
 * (`needsRecentAuth`, igual que canales y Analista IA). Respuestas con secreto: `Cache-Control:
 * no-store`. Todo queda en Auditoría sin valores secretos.
 */

import { Body, Controller, Get, Header, Inject, Param, Post, Req } from '@nestjs/common';

import { ApiError } from '../http/api-error.js';
import type { IncomingRequest } from '../http/http-contracts.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { needsRecentAuth } from '../soc/notification-channels.controller.js';
import { mutatingActor, readingActor } from '../soc/session-actor.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import type {
  AgentAccountActor,
  AgentAccountAdministration,
  AgentAccountFailure,
} from './agent-accounts.js';
import { AGENT_ACCOUNT_POLICY } from './agent-accounts.js';
import {
  AGENT_LANE_KINDS,
  AGENT_LANE_LABEL,
  AGENT_LANE_RULES,
  DEFAULT_AGENT_LANE,
  isAgentLaneKind,
} from './agent-lanes.js';
import type { AgentAccountRecord, AgentRegistryEntry } from './agent-registry.js';

export const AGENT_GATEWAY_PATHS = Object.freeze({
  token: '/api/agents/oauth/token',
  mcp: '/api/agents/mcp',
});

const REASON = Object.freeze({ min: 10, max: 500 });

const FAILURE: Readonly<Record<AgentAccountFailure, { code: ConstructorParameters<typeof ApiError>[0]; fields: string[] }>> = {
  AGENT_ID_INVALID: { code: 'VALIDATION_FAILED', fields: ['agentId'] },
  AGENT_NAME_INVALID: { code: 'VALIDATION_FAILED', fields: ['displayName'] },
  AGENT_LANE_INVALID: { code: 'VALIDATION_FAILED', fields: ['lane'] },
  AGENT_ROTATION_INVALID: { code: 'VALIDATION_FAILED', fields: ['rotationDays'] },
  AGENT_ID_TAKEN: { code: 'STATE_CONFLICT', fields: ['agentId'] },
  AGENT_LIMIT_REACHED: { code: 'STATE_CONFLICT', fields: ['agentLimit'] },
  AGENT_NOT_FOUND: { code: 'RESOURCE_UNAVAILABLE', fields: [] },
  STATE_CONFLICT: { code: 'STATE_CONFLICT', fields: [] },
  SECRET_STORE_UNAVAILABLE: { code: 'DEPENDENCY_DEGRADED', fields: ['secretsManager'] },
  SECRET_STORE_DENIED: { code: 'DEPENDENCY_DEGRADED', fields: ['secretsManagerPermission'] },
  REGISTRY_UNAVAILABLE: { code: 'DEPENDENCY_DEGRADED', fields: ['agentRegistry'] },
};

function fail(code: AgentAccountFailure, correlationId: string): never {
  const mapped = FAILURE[code];
  throw new ApiError(mapped.code, correlationId, mapped.fields);
}

function field(body: unknown, name: string): unknown {
  return body && typeof body === 'object' ? (body as Record<string, unknown>)[name] : undefined;
}

function expectedRevisionOf(body: unknown, correlationId: string): number {
  const value = field(body, 'expectedRevision');
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['expectedRevision']);
  }
  return value;
}

function reasonOf(body: unknown, correlationId: string): string {
  const value = field(body, 'reason');
  const reason = typeof value === 'string' ? value.trim() : '';
  if (reason.length < REASON.min || reason.length > REASON.max) {
    throw new ApiError('VALIDATION_FAILED', correlationId, ['reason']);
  }
  return reason;
}

@Controller('api/admin/agents')
export class AgentAccountsController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  private administration(correlationId: string): AgentAccountAdministration {
    const accounts = this.runtime.agentAccounts;
    if (!accounts) throw new ApiError('DEPENDENCY_DEGRADED', correlationId, ['agentRegistry']);
    return accounts;
  }

  private async manager(request: IncomingRequest) {
    const resolved = await mutatingActor(this.runtime, request);
    if (!resolved.actor.capabilities.has('agents.manage')) {
      throw new ApiError('RESOURCE_UNAVAILABLE', resolved.correlationId);
    }
    if (needsRecentAuth(resolved.actor, resolved.session, this.runtime.now())) {
      throw new ApiError('STEP_UP_REQUIRED', resolved.correlationId);
    }
    const actor: AgentAccountActor = {
      subjectId: resolved.actor.subjectId,
      tenantId: resolved.actor.tenantId,
      sessionId: resolved.actor.sessionId,
      type: 'user',
    };
    return { ...resolved, auditActor: actor };
  }

  private view(entry: AgentAccountRecord & Partial<Pick<AgentRegistryEntry, 'persisted'>>) {
    const registry = this.runtime.agentRegistry;
    const accounts = this.runtime.agentAccounts;
    const now = this.runtime.now().getTime();
    const persisted = entry.persisted ?? true;
    const rotationDays = accounts?.effectiveRotationDays(entry) ?? entry.rotationDays ?? AGENT_ACCOUNT_POLICY.defaultRotationDays;
    const rotatedAt = persisted ? entry.secretRotatedAt : null;
    const hostDisabled = this.runtime.agentGateway.disabled.has(entry.agentId);
    const state = entry.deletedAt
      ? 'deleted'
      : !entry.enabled
        ? 'disabled'
        : hostDisabled
          ? 'host_disabled'
          : !this.runtime.agentGateway.enabled
            ? 'gateway_off'
            : 'active';
    const graceUntil = entry.previousSecretValidUntil && entry.previousSecretValidUntil.getTime() > now
      ? entry.previousSecretValidUntil.toISOString()
      : null;
    return {
      agentId: entry.agentId,
      displayName: entry.displayName,
      lane: entry.lane,
      laneLabel: isAgentLaneKind(entry.lane) ? AGENT_LANE_LABEL[entry.lane] : entry.lane,
      enabled: entry.enabled,
      state,
      source: entry.source,
      persisted,
      secretName: entry.secretName,
      secretArn: entry.secretArn,
      secretRotatedAt: rotatedAt?.toISOString() ?? null,
      rotationDays,
      rotationDaysOverride: entry.rotationDays,
      nextRotationAt:
        rotatedAt && rotationDays > 0
          ? new Date(rotatedAt.getTime() + rotationDays * 86_400_000).toISOString()
          : null,
      graceUntil,
      lastUsedAt: entry.lastUsedAt?.toISOString() ?? null,
      createdBy: entry.createdBy,
      createdAt: persisted ? entry.createdAt.toISOString() : null,
      revision: entry.revision,
      subjectId: registry.find(entry.agentId)?.subjectId ?? null,
    };
  }

  @Get()
  @Header('Cache-Control', 'no-store')
  public async list(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await readingActor(this.runtime, request);
    if (!actor.capabilities.has('agents.read')) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    const registry = this.runtime.agentRegistry;
    await registry.refresh();
    const accounts = this.runtime.agentAccounts;
    const policy = accounts?.policy ?? AGENT_ACCOUNT_POLICY;
    const items = registry
      .entries()
      .filter((entry) => !entry.deletedAt)
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.agentId.localeCompare(b.agentId))
      .map((entry) => this.view(entry));
    return {
      correlationId,
      canManage: actor.capabilities.has('agents.manage') && accounts !== undefined,
      gateway: {
        enabled: this.runtime.agentGateway.enabled,
        tokenPath: AGENT_GATEWAY_PATHS.token,
        mcpPath: AGENT_GATEWAY_PATHS.mcp,
        allowedCidrs: this.runtime.agentGateway.allowedCidrs,
      },
      registry: { healthy: registry.healthy, manageable: accounts !== undefined },
      policy: {
        maxAgents: policy.maxAgents,
        defaultRotationDays: policy.defaultRotationDays,
        graceMinutes: policy.graceMinutes,
        retireRecoveryDays: policy.retireRecoveryDays,
      },
      defaultLane: DEFAULT_AGENT_LANE,
      lanes: AGENT_LANE_KINDS.map((id) => ({
        id,
        label: AGENT_LANE_LABEL[id],
        closeReasons: AGENT_LANE_RULES[id].closeReasons,
        canEscalate: AGENT_LANE_RULES[id].canEscalate,
        profile: AGENT_LANE_RULES[id].profile,
      })),
      items,
    };
  }

  @Post()
  @Header('Cache-Control', 'no-store')
  public async create(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { correlationId, auditActor } = await this.manager(request);
    const result = await this.administration(correlationId).create(
      {
        agentId: field(body, 'agentId'),
        displayName: field(body, 'displayName'),
        lane: field(body, 'lane'),
        rotationDays: field(body, 'rotationDays'),
      },
      auditActor,
      correlationId,
    );
    if (!result.ok) fail(result.code, correlationId);
    return { correlationId, agent: this.view(result.account), credential: result.credential };
  }

  @Post(':agentId/rotate')
  @Header('Cache-Control', 'no-store')
  public async rotate(
    @Req() request: IncomingRequest,
    @Param('agentId') agentId: string,
    @Body() body: unknown,
  ) {
    const { correlationId, auditActor } = await this.manager(request);
    const mode = field(body, 'mode') ?? 'immediate';
    if (mode !== 'immediate' && mode !== 'graceful') {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['mode']);
    }
    const expectedRevision = expectedRevisionOf(body, correlationId);
    const result = await this.administration(correlationId).rotate(
      agentId,
      { mode, expectedRevision },
      auditActor,
      correlationId,
    );
    if (!result.ok) fail(result.code, correlationId);
    return {
      correlationId,
      agent: this.view(result.account),
      credential: result.credential,
      revokedSessions: result.revokedSessions,
    };
  }

  @Post(':agentId/enable')
  public enable(@Req() request: IncomingRequest, @Param('agentId') agentId: string, @Body() body: unknown) {
    return this.toggle(request, agentId, body, true);
  }

  @Post(':agentId/disable')
  public disable(@Req() request: IncomingRequest, @Param('agentId') agentId: string, @Body() body: unknown) {
    return this.toggle(request, agentId, body, false);
  }

  private async toggle(request: IncomingRequest, agentId: string, body: unknown, enabled: boolean) {
    const { correlationId, auditActor } = await this.manager(request);
    const expectedRevision = expectedRevisionOf(body, correlationId);
    const reason = reasonOf(body, correlationId);
    const result = await this.administration(correlationId).setEnabled(
      agentId,
      enabled,
      expectedRevision,
      reason,
      auditActor,
      correlationId,
    );
    if (!result.ok) fail(result.code, correlationId);
    return { correlationId, agent: this.view(result.account), revokedSessions: result.revokedSessions };
  }

  @Post(':agentId/settings')
  public async settings(
    @Req() request: IncomingRequest,
    @Param('agentId') agentId: string,
    @Body() body: unknown,
  ) {
    const { correlationId, auditActor } = await this.manager(request);
    const expectedRevision = expectedRevisionOf(body, correlationId);
    const input = {
      ...(field(body, 'lane') !== undefined ? { lane: field(body, 'lane') } : {}),
      ...(field(body, 'displayName') !== undefined ? { displayName: field(body, 'displayName') } : {}),
      ...(field(body, 'rotationDays') !== undefined ? { rotationDays: field(body, 'rotationDays') } : {}),
    };
    if (Object.keys(input).length === 0) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['lane', 'displayName', 'rotationDays']);
    }
    const result = await this.administration(correlationId).update(
      agentId,
      input,
      expectedRevision,
      auditActor,
      correlationId,
    );
    if (!result.ok) fail(result.code, correlationId);
    return { correlationId, agent: this.view(result.account) };
  }

  @Post(':agentId/delete')
  public async remove(
    @Req() request: IncomingRequest,
    @Param('agentId') agentId: string,
    @Body() body: unknown,
  ) {
    const { correlationId, auditActor } = await this.manager(request);
    const expectedRevision = expectedRevisionOf(body, correlationId);
    const reason = reasonOf(body, correlationId);
    const result = await this.administration(correlationId).remove(
      agentId,
      expectedRevision,
      reason,
      auditActor,
      correlationId,
    );
    if (!result.ok) fail(result.code, correlationId);
    return {
      correlationId,
      agentId,
      revokedSessions: result.revokedSessions,
      secretRetired: result.secretRetired,
      recoveryWindowDays: this.administration(correlationId).policy.retireRecoveryDays,
    };
  }
}
