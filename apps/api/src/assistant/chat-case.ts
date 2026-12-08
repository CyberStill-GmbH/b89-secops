import { createHash } from 'node:crypto';
import { hasPromptInjection, type AssistantTool, type ChatCaseEvidence, type Citation } from '@b89/assistant';
import type { Actor } from '@b89/access';
import { ApiError } from '../http/api-error.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';

const ID = /^[A-Za-z0-9_-]{1,64}$/u;
const record = (value: unknown): Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {};

/** El cliente elige un caso, el servidor resuelve las entradas y su revisión bajo la sesión. */
export async function chatCaseEvidence(
  runtime: SecOpsRuntime, actor: Actor, caseId: unknown, correlationId: string, tools: readonly AssistantTool[],
): Promise<ChatCaseEvidence> {
  if (typeof caseId !== 'string' || !ID.test(caseId)) throw new ApiError('VALIDATION_FAILED', correlationId, ['caseId']);
  if (actor.tenantId !== runtime.tenantId || !actor.capabilities.has('alerts.read')) {
    throw new ApiError('RESOURCE_UNAVAILABLE',correlationId);
  }
  const alert = await runtime.soc.alertById(actor.tenantId, caseId);
  const context = await tools.find(tool => tool.name === 'get_alert_context')?.run({id:caseId});
  if (!alert || alert.tenantId !== actor.tenantId || !context?.ok) throw new ApiError('RESOURCE_UNAVAILABLE',correlationId);
  const detail = record(context.data);
  const visible = record(detail.alert);
  if (visible.id !== alert.id || visible.revision !== alert.revision) throw new ApiError('STATE_CONFLICT',correlationId);
  const event = record(detail.sourceEvent);
  const exactEvent = event.recordId === alert.eventRecordId && actor.capabilities.has('events.read');
  const injection = hasPromptInjection(visible) || (exactEvent && hasPromptInjection(event));
  const entries: {id:string; source:string; observedAt:string; data:unknown}[] = [
    { id: alert.id, source:'soc_alert', observedAt:alert.occurredAt.toISOString(),
      data:{title:visible.title, priority:alert.priority, status:alert.status, revision:alert.revision, ruleId:alert.ruleId,
        reasons:visible.reasons, linkedIncident:alert.incidentId !== null} },
  ];
  const citations: Citation[] = [{kind:'alert',id:alert.id,label:'Alerta del caso'}];
  if (exactEvent) {
    entries.push({id:alert.eventRecordId, source:'source_event', observedAt:String(event.occurredAt),
      data: {title:event.title,severity:event.severity,category:event.category,outcome:event.outcome,action:event.action}});
    citations.push({kind:'event',id:alert.eventRecordId,label:'Evento de origen'});
  }
  const entityRef = alert.entityRefs[0];
  if (alert.ruleId && entityRef && !injection) {
    const memory = await runtime.soc.listClosureMemory?.({tenantId:actor.tenantId, ruleId:alert.ruleId, entityRef,
      now:runtime.now(), excludeIds:[alert.id]}) ?? [];
    for (const entry of memory) {
      entries.push({id:entry.alertId, source:'human_closure', observedAt:entry.closedAt.toISOString(), data:{
        reason:entry.reason, revision:entry.revision, closureId:entry.closureId, expiresAt:entry.expiresAt.toISOString(),
        evidenceRefCount:entry.evidenceRefCount}});
      citations.push({kind:'alert',id:entry.alertId,label:'Cierre humano vigente'});
    }
  }
  if (injection) {
    if (!runtime.analyst) throw new ApiError('DEPENDENCY_DEGRADED',correlationId);
    await runtime.analyst.store.recordInjection({tenantId:actor.tenantId,alertId:alert.id,revision:alert.revision,
      priority:alert.priority,at:runtime.now()});
  }
  return {caseId:alert.id,evidenceRevision:createHash('sha256').update(JSON.stringify(entries)).digest('hex'),
    entries,citations,injection,coverage:'partial'};
}
