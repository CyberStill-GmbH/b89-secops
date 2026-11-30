import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { Body, Controller, Get, Header, Inject, Param, Post, Req } from '@nestjs/common';
import { recordAudit } from '@b89/audit';
import type { IncomingRequest } from '../http/http-contracts.js';
import { ApiError } from '../http/api-error.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { mutatingActor, readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';

const STEP_UP_MS = 30 * 60_000;
const MAX_JUSTIFICATION = 1000;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Console view of the Cloudflare night containment (docs/detection-engineering/16): what the
 * automation blocked, until when, and an audited early release. Release only shortens the lease;
 * the executor's reconciler performs the removal, so the lease owner stays the only writer.
 */
@Controller('api/cloudflare/night-containment')
export class CloudflareNightContainmentViewController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  private async reader(request: IncomingRequest) {
    const resolved = await readingActor(this.runtime, request);
    if (
      !resolved.actor.capabilities.has('cloudflare.block.read') ||
      resolved.actor.tenantId !== this.runtime.tenantId
    ) {
      throw new ApiError('RESOURCE_UNAVAILABLE', resolved.correlationId);
    }
    return resolved;
  }

  private async administrator(request: IncomingRequest) {
    const resolved = await mutatingActor(this.runtime, request);
    if (
      !resolved.actor.capabilities.has('cloudflare.block.manage') ||
      resolved.actor.tenantId !== this.runtime.tenantId
    ) {
      throw new ApiError('RESOURCE_UNAVAILABLE', resolved.correlationId);
    }
    if (this.runtime.now().getTime() - resolved.session.createdAt.getTime() > STEP_UP_MS) {
      throw new ApiError('STEP_UP_REQUIRED', resolved.correlationId);
    }
    return resolved;
  }

  @Get()
  @Header('Cache-Control', 'no-store')
  public async list(@Req() request: IncomingRequest) {
    const { actor, correlationId } = await this.reader(request);
    const service = this.runtime.cloudflareNightContainment?.service;
    if (!service) {
      // Disabled is a real state, not an error: the console explains why nothing is listed.
      return {
        correlationId,
        enabled: false,
        reason: this.runtime.cloudflareNightContainment?.blockedStatus ?? 'disabled',
        canManage: false,
        checks: null,
        leases: [],
      };
    }
    try {
      const now = this.runtime.now();
      const [leases, checks] = await Promise.all([service.leases(), service.checks()]);
      return {
        correlationId,
        enabled: true,
        reason: null,
        canManage: actor.capabilities.has('cloudflare.block.manage'),
        checks,
        leases: leases.map((lease) => ({
          ip: lease.ip,
          status: lease.status,
          revision: lease.revision,
          alertRef: lease.alertRef,
          startedAt: lease.startedAt.toISOString(),
          expiresAt: lease.expiresAt.toISOString(),
          hardExpiresAt: lease.hardExpiresAt.toISOString(),
          updatedAt: lease.updatedAt.toISOString(),
          canRelease: lease.status === 'active' && lease.expiresAt > now,
        })),
      };
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
  }

  @Post(':ip/release')
  public async release(
    @Req() request: IncomingRequest,
    @Param('ip') ip: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.administrator(request);
    if (ip.length > 45 || isIP(ip) === 0 || !record(body))
      throw new ApiError('VALIDATION_FAILED', correlationId, ['ip']);
    const { expectedRevision, justification } = body;
    if (
      typeof expectedRevision !== 'number' ||
      !Number.isSafeInteger(expectedRevision) ||
      expectedRevision < 1 ||
      typeof justification !== 'string' ||
      justification.trim().length < 8 ||
      justification.length > MAX_JUSTIFICATION
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['expectedRevision', 'justification']);
    }
    const service = this.runtime.cloudflareNightContainment?.service;
    if (!service) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    let outcome;
    try {
      await recordAudit(this.runtime.audit, {
        id: randomUUID(),
        tenantId: actor.tenantId,
        occurredAt: this.runtime.now(),
        actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
        action: 'cloudflare.night_containment.release_requested',
        resource: { type: 'cloudflare_night_lease', id: ip },
        outcome: 'succeeded',
        correlationId,
        metadata: { expectedRevision, justification: justification.trim() },
      });
      outcome = await service.requestRelease(ip, expectedRevision);
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
    if (outcome === 'conflict') throw new ApiError('STATE_CONFLICT', correlationId);
    if (outcome === 'not_active') throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    return { correlationId, releaseStatus: 'pending' };
  }
}
