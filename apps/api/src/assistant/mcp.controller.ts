import { Body, Controller, HttpCode, Inject, Post, Req, Res } from '@nestjs/common';

import { ApiError } from '../http/api-error.js';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import { mutatingActor } from '../soc/session-actor.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { dispatchMcpRequest } from './mcp-protocol.js';
import { buildMcpToolset } from './mcp-toolset.js';
import { governedTools } from './governed-tools.js';
import { agentTriageActions } from './agent-triage.js';

const READ_CAPABILITIES = [
  'alerts.read',
  'incidents.read',
  'events.read',
  'sources.health.read',
  'notifications.read',
  'audit.read',
  'observability.read_soc',
  'users.read',
  'investigations.read',
] as const;

@Controller('api/assistant')
export class AssistantMcpController {
  public constructor(@Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime) {}

  /** MCP Streamable HTTP stateless endpoint. B89 session, CSRF and per-request capabilities apply. */
  @Post('mcp')
  @HttpCode(200)
  public async handle(
    @Req() request: IncomingRequest,
    @Body() body: unknown,
    @Res() response: OutgoingReply,
  ) {
    const { actor, session, correlationId } = await mutatingActor(this.runtime, request);
    if (!this.runtime.assistant || !READ_CAPABILITIES.some((cap) => actor.capabilities.has(cap))) {
      throw new ApiError('RESOURCE_UNAVAILABLE', correlationId);
    }
    if (!this.runtime.internalServer) throw new ApiError('DEPENDENCY_DEGRADED', correlationId);
    const agentTriage = agentTriageActions(this.runtime, actor, correlationId);
    const tools = buildMcpToolset(this.runtime, {
      actor,
      session,
      request,
      correlationId,
      via: 'mcp',
      internalServer: this.runtime.internalServer,
      ...(agentTriage ? { agentTriage } : {}),
    });
    const result = await dispatchMcpRequest(body, this.runtime.governedAssistant ? governedTools(tools) : tools,
      { governed: this.runtime.governedAssistant });
    if (result === null) {
      response.status(202).send();
      return;
    }
    response.header('content-type', 'application/json').send(result);
  }
}
