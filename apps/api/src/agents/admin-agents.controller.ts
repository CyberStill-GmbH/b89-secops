import { randomBytes, randomUUID } from 'node:crypto';
import { Body, Controller, Get, Header, Inject, Param, Post, Query, Req } from '@nestjs/common';
import { recordAudit } from '@b89/audit';
import { hashDemoAdminPassword } from '../access/demo-admin-credentials.js';
import { ApiError } from '../http/api-error.js';
import type { IncomingRequest } from '../http/http-contracts.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { readingActor, mutatingActor } from '../soc/session-actor.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import { AGENT_GATEWAY_AGENTS, agentOfSubject, agentSubjectOf } from './agent-gateway-config.js';
import { AGENT_LANES } from './agent-gateway.js';

const emailPattern = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}$/u;
const isTier = (tier: unknown): tier is string =>
  tier === 'L1' || tier === 'L2' || tier === 'L3' || tier === 'Lectura';

@Controller('api/admin/agents')
export class AdminAgentsController {
  constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  async list(@Req() request: IncomingRequest, @Query('after') after?: string) {
    const { actor, correlationId } = await readingActor(this.runtime, request);
    if (!actor.capabilities.has('users.read'))
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    if (after !== undefined && (typeof after !== 'string' || after.length > 254))
      throw new ApiError('VALIDATION_FAILED', correlationId);
    const store = this.runtime.managedAgents;
    const rows = (await store?.list(actor.tenantId, after ?? '')) ?? [];
    const existing =
      after || !store
        ? []
        : await Promise.all(
            AGENT_GATEWAY_AGENTS.map((email) =>
              store.bySubject(actor.tenantId, agentSubjectOf(email)),
            ),
          );
    const legacy = after
      ? []
      : AGENT_GATEWAY_AGENTS.filter(
          (email) =>
            this.runtime.agentGateway.clients.some((client) => client.agent === email) &&
            !existing.some((row) => row?.email === email),
        ).map((email) => ({
          email,
          name: AGENT_LANES[email].label,
          tier: email === 'dot@b89.io' ? 'Higiene' : email === 'duet@b89.io' ? 'L1.5' : 'L1',
          configured: true,
          enabled: !this.runtime.agentGateway.disabled.has(email),
          revision: 0,
        }));
    return {
      items: [...legacy, ...rows.slice(0, 50)],
      next: rows.length > 50 ? rows[49]!.email : null,
      writable: Boolean(store),
    };
  }

  private async admin(request: IncomingRequest) {
    const auth = await mutatingActor(this.runtime, request);
    if (
      !auth.actor.roles.includes('b89.platform.admin') ||
      !auth.actor.capabilities.has('users.read')
    )
      throw new ApiError('RESOURCE_UNAVAILABLE', auth.correlationId);
    const store = this.runtime.managedAgents;
    if (!store) throw new ApiError('DEPENDENCY_DEGRADED', auth.correlationId);
    return { ...auth, store };
  }

  private async audit(
    auth: Awaited<ReturnType<AdminAgentsController['admin']>>,
    email: string,
    action: string,
  ) {
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: auth.actor.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: auth.actor.subjectId, type: 'user', sessionId: auth.actor.sessionId },
      action: `agent.registry.${action}`,
      resource: { type: 'agent', id: agentSubjectOf(email) },
      outcome: 'succeeded',
      correlationId: auth.correlationId,
    });
  }

  @Post()
  @Header('Cache-Control', 'no-store')
  async create(@Req() request: IncomingRequest, @Body() body: Record<string, unknown>) {
    const auth = await this.admin(request);
    const email = typeof body?.['email'] === 'string' ? body['email'].trim().toLowerCase() : '';
    const name = typeof body?.['name'] === 'string' ? body['name'].trim() : '';
    const tier = body?.['tier'];
    if (
      !emailPattern.test(email) ||
      email.length > 254 ||
      !name ||
      name.length > 100 ||
      !isTier(tier)
    )
      throw new ApiError('VALIDATION_FAILED', auth.correlationId);
    if (
      agentOfSubject(agentSubjectOf(email)) &&
      (body['adopt'] !== true ||
        !this.runtime.agentGateway.clients.some((client) => client.agent === email))
    )
      throw new ApiError('STATE_CONFLICT', auth.correlationId);
    const secret = randomBytes(32).toString('base64url');
    const created = await auth.store.create({
      tenantId: auth.actor.tenantId,
      email,
      name,
      tier,
      subjectId: agentSubjectOf(email),
      secretHash: await hashDemoAdminPassword(secret),
    });
    if (!created) throw new ApiError('STATE_CONFLICT', auth.correlationId);
    await this.audit(auth, email, 'create');
    return { clientId: email, clientSecret: secret };
  }

  @Post(':email')
  @Header('Cache-Control', 'no-store')
  async update(
    @Req() request: IncomingRequest,
    @Param('email') email: string,
    @Body() body: Record<string, unknown>,
  ) {
    const auth = await this.admin(request);
    const revision = body?.['revision'];
    if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 1)
      throw new ApiError('VALIDATION_FAILED', auth.correlationId);
    const op = body['operation'];
    let change: { tier?: string; enabled?: boolean; secretHash?: string };
    let secret: string | undefined;
    if (op === 'tier' && isTier(body['tier'])) change = { tier: body['tier'] };
    else if (op === 'disable' || op === 'enable') change = { enabled: op === 'enable' };
    else if (op === 'rotate') {
      secret = randomBytes(32).toString('base64url');
      change = { secretHash: await hashDemoAdminPassword(secret) };
    } else throw new ApiError('VALIDATION_FAILED', auth.correlationId);
    if (!(await auth.store.update(auth.actor.tenantId, email, revision, change)))
      throw new ApiError('STATE_CONFLICT', auth.correlationId);
    await this.audit(auth, email, op);
    return secret ? { clientId: email, clientSecret: secret } : { changed: true };
  }
}
