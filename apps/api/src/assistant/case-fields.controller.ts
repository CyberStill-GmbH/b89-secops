import { Body, Controller, Get, Header, HttpCode, Inject, Param, Post, Req } from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import type { Actor } from '@b89/access';
import { isInvestigationId } from '@b89/assistant';
import { recordAudit } from '@b89/audit';
import { ApiError } from '../http/api-error.js';
import type { IncomingRequest } from '../http/http-contracts.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { mutatingActor, readingActor } from '../soc/session-actor.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import { primaryAlertIdOf } from './ai-investigations.dto.js';

const REASONS = ['verify_identity', 'investigate_scope', 'verify_evidence'];
const ENTITY = /^ent_[A-Za-z0-9_-]{4,128}$/u;

@Controller('api/ai-investigations')
export class CaseFieldsController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  private async fields(actor: Actor, id: string, correlationId: string) {
    const unavailable = () => new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    if (!this.runtime.caseFieldReveal || actor.tenantId !== this.runtime.tenantId ||
        !actor.capabilities.has('investigations.read') || !actor.capabilities.has('alerts.read') ||
        !actor.capabilities.has('events.read') || !actor.capabilities.has('events.read_raw') ||
        !isInvestigationId(id)) throw unavailable();
    const job = await this.runtime.analyst?.store.byId(actor.tenantId, id);
    if (!job || job.tenantId !== actor.tenantId) throw unavailable();
    const alertId = primaryAlertIdOf(job);
    const alert = alertId && await this.runtime.soc.alertById(actor.tenantId, alertId);
    if (!alert || alert.tenantId !== actor.tenantId) throw unavailable();
    const values = new Map<string, string>();
    if (alert.entityKeys.length === alert.entityRefs.length) {
      alert.entityRefs.forEach((ref, index) => {
        const key = alert.entityKeys[index];
        if (ENTITY.test(ref) && key?.startsWith('user:') && key.length > 5 &&
            key.length <= 325 && !/[\p{Cc}\p{Cf}]/u.test(key)) values.set(ref, key.slice(5));
      });
    }
    return { values, revision: alert.revision };
  }

  @Get(':id/private-fields')
  @Header('Cache-Control', 'no-store')
  public async list(@Req() request: IncomingRequest, @Param('id') id: string) {
    const { actor, correlationId } = await readingActor(this.runtime, request);
    const { values, revision } = await this.fields(actor, id, correlationId);
    return { correlationId, refs: [...values.keys()], revision };
  }

  @Post(':id/private-fields/reveal')
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  public async reveal(@Req() request: IncomingRequest, @Param('id') id: string,
    @Body() body: { ref?: unknown; reason?: unknown; expectedRevision?: unknown } | undefined) {
    const { actor, correlationId } = await mutatingActor(this.runtime, request);
    const { values, revision } = await this.fields(actor, id, correlationId);
    if (typeof body?.reason !== 'string' || !REASONS.includes(body.reason)) {
      throw new ApiError('VALIDATION_FAILED', correlationId, ['reason']);
    }
    if (body.expectedRevision !== revision) throw new ApiError('STATE_CONFLICT', correlationId);
    const ref = body.ref;
    if (typeof ref !== 'string' || !values.has(ref)) throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    await recordAudit(this.runtime.audit, {
      id: randomUUID(), tenantId: actor.tenantId, occurredAt: this.runtime.now(),
      actor: { id: actor.subjectId, type: 'user', sessionId: actor.sessionId },
      action: 'investigation.field.reveal', resource: { type: 'ai_investigation', id },
      correlationId, outcome: 'succeeded', metadata: { ref, revision, reason: body.reason },
    });
    return { correlationId, ref, value: values.get(ref)! };
  }
}
