import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { Body, Controller, Get, Header, Inject, Put, Query, Req } from '@nestjs/common';

import { recordAudit } from '@b89/audit';
import { ApiError } from '../http/api-error.js';
import type { IncomingRequest } from '../http/http-contracts.js';
import type {
  CloudflareIpReviewRecord,
  CloudflareIpReviewState,
} from '../runtime/cloudflare-ip-review-store.js';
import { CLOUDFLARE_IP_REVIEW_STATES } from '../runtime/cloudflare-ip-review-store.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { mutatingActor, readingActor } from './session-actor.js';
import { SECOPS_RUNTIME } from './tokens.js';

const DAY_MS = 86_400_000;
const MAX_REVIEW_DAYS = 90;
const MAX_COMMENT = 500;
const MAX_LIST = 1_000;
const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/u;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function invalid(correlationId: string, field: string): never {
  throw new ApiError('VALIDATION_FAILED', correlationId, [field]);
}

function expectedRevisionOf(value: unknown, correlationId: string): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > 2_000_000_000
  ) {
    return invalid(correlationId, 'expectedRevision');
  }
  return value;
}

function reviewView(record: CloudflareIpReviewRecord, now: Date) {
  return {
    ip: record.ip,
    state: record.state,
    comment: record.comment,
    revision: record.revision,
    updatedBy: record.updatedBy,
    updatedAt: record.updatedAt.toISOString(),
    expiresAt: record.expiresAt.toISOString(),
    expired: record.expiresAt.getTime() <= now.getTime(),
  };
}

@Controller('api/cloudflare/ip-reviews')
export class CloudflareIpReviewController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  public async list(@Req() request: IncomingRequest, @Query('limit') rawLimit?: string) {
    const { actor, correlationId } = await readingActor(this.runtime, request);
    if (!actor.capabilities.has('allowlist.read')) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    const limit = rawLimit === undefined ? 500 : Number(rawLimit);
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST) {
      return invalid(correlationId, 'limit');
    }
    const now = this.runtime.now();
    const items = await this.runtime.cloudflareIpReviewStore.list(actor.tenantId, limit);
    return {
      correlationId,
      items: items.map((item) => reviewView(item, now)),
      limit,
      canReview: actor.capabilities.has('alerts.triage'),
    };
  }

  @Put()
  public async put(@Req() request: IncomingRequest, @Body() body: unknown) {
    const { actor, correlationId } = await mutatingActor(this.runtime, request);
    if (!actor.capabilities.has('alerts.triage')) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    if (!isRecord(body)) return invalid(correlationId, 'body');

    const ip = typeof body['ip'] === 'string' ? body['ip'].trim().toLowerCase() : '';
    if (!ip || isIP(ip) === 0) return invalid(correlationId, 'ip');
    const state = body['state'];
    if (!(CLOUDFLARE_IP_REVIEW_STATES as readonly unknown[]).includes(state)) {
      return invalid(correlationId, 'state');
    }
    const comment = typeof body['comment'] === 'string' ? body['comment'].trim() : '';
    if (
      comment.length < 2 ||
      comment.length > MAX_COMMENT ||
      /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(comment)
    ) {
      return invalid(correlationId, 'comment');
    }
    const expectedRevision = expectedRevisionOf(body['expectedRevision'], correlationId);
    const expiresAtValue = body['expiresAt'];
    if (typeof expiresAtValue !== 'string' || !ISO_UTC.test(expiresAtValue)) {
      return invalid(correlationId, 'expiresAt');
    }
    const expiresAt = new Date(expiresAtValue);
    const [expiryDate, expiryFraction] = expiresAtValue.slice(0, -1).split('.');
    const canonicalExpiry = `${expiryDate}.${(expiryFraction ?? '').padEnd(3, '0')}Z`;
    const now = this.runtime.now();
    if (
      Number.isNaN(expiresAt.getTime()) ||
      expiresAt.toISOString() !== canonicalExpiry ||
      expiresAt.getTime() <= now.getTime() ||
      expiresAt.getTime() > now.getTime() + MAX_REVIEW_DAYS * DAY_MS
    ) {
      return invalid(correlationId, 'expiresAt');
    }

    const record: CloudflareIpReviewRecord = {
      tenantId: actor.tenantId,
      ip,
      state: state as CloudflareIpReviewState,
      comment,
      revision: expectedRevision + 1,
      updatedBy: actor.subjectId,
      updatedAt: now,
      expiresAt,
    };
    const saved = await this.runtime.cloudflareIpReviewStore.put(record, expectedRevision);
    if (!saved) throw new ApiError('STATE_CONFLICT', correlationId);

    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: actor.tenantId,
      occurredAt: now,
      actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
      action: 'cloudflare.ip_review.updated',
      resource: { type: 'cloudflare_ip_review', id: ip },
      outcome: 'succeeded',
      correlationId,
      reason: comment,
      metadata: { state: String(state), revision: record.revision, expiresAt: expiresAt.toISOString() },
    });

    return { correlationId, review: reviewView(record, now) };
  }
}
