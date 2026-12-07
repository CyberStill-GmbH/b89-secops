import { randomUUID } from 'node:crypto';
import { Body, Controller, Get, Header, Inject, Param, Post, Req } from '@nestjs/common';
import { recordAudit } from '@b89/audit';
import type { IncomingRequest } from '../http/http-contracts.js';
import { ApiError } from '../http/api-error.js';
import { correlationIdOf } from '../http/request-context.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import {
  cloudflareListRevision,
  isValidBlockIp,
  parseBlockMetadata,
  reconcileUnblock,
} from '../runtime/cloudflare-blocks.js';
import { mutatingActor, readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';

const STEP_UP_MS = 30 * 60_000;
/** Service identity for audit events written while reconciling Cloudflare bulk operations. */
const RECONCILER_ACTOR = 'svc:cloudflare-block-reconciler';
const MAX_JUSTIFICATION = 1000;
const ITEM_ID = /^[A-Za-z0-9_-]{1,128}$/u;
type UnblockMode = 'once' | 'false_positive';

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

@Controller('api/cloudflare/blocks')
export class CloudflareBlocksController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  private provider(correlationId: string) {
    if (!this.runtime.cloudflareBlocks || !this.runtime.cloudflareBlockStore) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    return { provider: this.runtime.cloudflareBlocks, store: this.runtime.cloudflareBlockStore };
  }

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
    // Without a console list (B16: it is never the night list) this view is not configured, which is
    // a state to show, not an error.
    if (!this.runtime.cloudflareBlocks || !this.runtime.cloudflareBlockStore) {
      return { correlationId, configured: false, canManage: false, revision: '', items: [] };
    }
    const { provider, store } = this.provider(correlationId);
    try {
      const [cloudItems, previous] = await Promise.all([
        provider.list(),
        store.operations(actor.tenantId),
      ]);
      const currentById = new Map(cloudItems.map((item) => [item.id, item]));
      const ledger = new Map(previous.map((operation) => [operation.itemId, operation]));
      // Reconcile provider bulk operations (reconcileUnblock): with an operation ID only Cloudflare's
      // own state settles it; without one, absence from the dedicated list confirms removal and a
      // still-listed item becomes retryable after a grace period.
      for (const operation of previous) {
        if (operation.status !== 'unblocking') continue;
        try {
          const providerState = operation.operationId
            ? await provider.operation(operation.operationId)
            : undefined;
          const now = this.runtime.now();
          const next = reconcileUnblock({
            operationId: operation.operationId,
            providerState,
            itemStillListed: currentById.has(operation.itemId),
            updatedAt: operation.updatedAt,
            now,
          });
          if (!next) continue;
          const updated = await store.updateOperation({
            tenantId: actor.tenantId,
            itemId: operation.itemId,
            expectedRevision: operation.revision,
            status: next,
            operationId: operation.operationId,
            exclusionStatus: operation.exclusionStatus,
            at: now,
          });
          if (!updated) continue;
          ledger.set(updated.itemId, updated);
          await recordAudit(this.runtime.audit, {
            id: randomUUID(),
            tenantId: actor.tenantId,
            occurredAt: now,
            actor: { id: RECONCILER_ACTOR, type: 'service' },
            action:
              next === 'unblocked'
                ? 'cloudflare.block.unblock_confirmed'
                : 'cloudflare.block.unblock_failed',
            resource: { type: 'cloudflare_ip_list_item', id: operation.itemId },
            outcome: next === 'unblocked' ? 'succeeded' : 'failed',
            correlationId,
            metadata: {
              revision: updated.revision,
              providerOperation: operation.operationId !== null,
              requestedBy: operation.actorId,
            },
          });
        } catch {
          /* provider outage keeps the operation pending; never infer success */
        }
      }
      const itemsById = new Map(cloudItems.map((item) => [item.id, item]));
      for (const operation of ledger.values()) {
        if (operation.status !== 'unblocking' && operation.status !== 'unblocked') continue;
        if (!itemsById.has(operation.itemId)) itemsById.set(operation.itemId, operation.item);
      }
      const items = [...itemsById.values()].flatMap((item) => {
        const metadata = parseBlockMetadata(item.comment);
        if (!metadata) return [];
        const operation = ledger.get(item.id);
        return [
          {
            id: item.id,
            revision: operation?.revision ?? 0,
            ip: item.ip,
            reason: metadata.reason,
            source: metadata.source,
            firstSeenAt: item.createdAt.toISOString(),
            expiresAt: item.expiresAt?.toISOString() ?? null,
            status: operation?.status ?? 'blocked',
            zoneName: metadata.zoneName,
            alertId: metadata.alertId,
            canUnblock: !operation || operation.status === 'failed',
          },
        ];
      });
      return {
        correlationId,
        configured: true,
        canManage: actor.capabilities.has('cloudflare.block.manage'),
        revision: cloudflareListRevision(cloudItems, [...ledger.values()]),
        items,
      };
    } catch {
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
  }

  @Post(':id/unblock')
  public async unblock(
    @Req() request: IncomingRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const { actor, correlationId } = await this.administrator(request);
    if (!ITEM_ID.test(id) || !record(body))
      throw new ApiError('VALIDATION_FAILED', correlationId, ['body']);
    const expectedRevision = body.expectedRevision;
    const justification = body.justification;
    const mode = body.mode;
    const exclusionHours = body.exclusionHours;
    if (
      typeof expectedRevision !== 'number' ||
      !Number.isSafeInteger(expectedRevision) ||
      expectedRevision < 0 ||
      typeof justification !== 'string' ||
      justification.trim().length < 8 ||
      justification.length > MAX_JUSTIFICATION ||
      (mode !== 'once' && mode !== 'false_positive') ||
      (mode === 'false_positive'
        ? exclusionHours !== 24 && exclusionHours !== 168
        : exclusionHours !== undefined)
    ) {
      throw new ApiError('VALIDATION_FAILED', correlationId, [
        'expectedRevision',
        'justification',
        'mode',
        'exclusionHours',
      ]);
    }
    const { provider, store } = this.provider(correlationId);
    try {
      const item = (await provider.list()).find((candidate) => candidate.id === id);
      if (!item || !parseBlockMetadata(item.comment) || !isValidBlockIp(item.ip)) {
        throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
      }
      const existing = await store.operation(actor.tenantId, id);
      if ((existing?.revision ?? 0) !== expectedRevision || existing?.status === 'unblocking') {
        throw new ApiError('STATE_CONFLICT', correlationId);
      }
      const now = this.runtime.now();
      const operation = await store.beginOperation({
        tenantId: actor.tenantId,
        itemId: id,
        item,
        actorId: actor.subjectId,
        expectedRevision,
        justification: justification.trim(),
        mode: mode as UnblockMode,
        exclusionHours: mode === 'false_positive' ? (exclusionHours as number) : null,
        requestedAt: now,
        status: 'unblocking',
        exclusionStatus: mode === 'false_positive' ? 'pending' : 'not_requested',
      });
      if (!operation) throw new ApiError('STATE_CONFLICT', correlationId);

      // Persist exclusion before requesting provider mutation. It is an append-only policy
      // record; producer enforcement is separately wired through isIpExcluded().
      if (mode === 'false_positive') {
        await store.createExclusion({
          tenantId: actor.tenantId,
          ip: item.ip,
          justification: justification.trim(),
          actorId: actor.subjectId,
          createdAt: now,
          expiresAt: new Date(now.getTime() + (exclusionHours as number) * 60 * 60_000),
        });
      }
      await recordAudit(this.runtime.audit, {
        id: randomUUID(),
        tenantId: actor.tenantId,
        occurredAt: now,
        actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
        action: 'cloudflare.block.unblock_requested',
        resource: { type: 'cloudflare_ip_list_item', id },
        outcome: 'succeeded',
        correlationId,
        metadata: {
          mode,
          exclusionHours: mode === 'false_positive' ? (exclusionHours as number) : null,
          justification: justification.trim(),
        },
      });
      let operationId: string | null = null;
      try {
        operationId = await provider.removeItem(id);
      } catch {
        /* reconcile from durable ledger and list on next GET */
      }
      const exclusionStatus = mode === 'false_positive' ? 'pending' : 'not_requested';
      let blockStatus: 'unblocking' | 'unblocked' | 'failed' = 'unblocking';
      if (operationId) {
        try {
          const state = await provider.operation(operationId);
          if (state === 'complete') blockStatus = 'unblocked';
          else if (state === 'failed') blockStatus = 'failed';
        } catch {
          /* keep pending */
        }
      }
      const saved = await store.updateOperation({
        tenantId: actor.tenantId,
        itemId: id,
        expectedRevision: operation.revision,
        status: blockStatus,
        operationId,
        exclusionStatus,
        at: this.runtime.now(),
      });
      if (!saved) throw new ApiError('STATE_CONFLICT', correlationId);
      return {
        correlationId,
        blockStatus: saved.status,
        unblockStatus:
          saved.status === 'unblocked'
            ? 'applied'
            : saved.status === 'failed'
              ? 'failed'
              : 'pending',
        exclusionStatus: saved.exclusionStatus,
        exclusionExpiresAt: saved.exclusionHours
          ? new Date(saved.requestedAt.getTime() + saved.exclusionHours * 60 * 60_000).toISOString()
          : null,
      };
    } catch (error) {
      if (error instanceof ApiError) throw error;
      throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    }
  }
}
