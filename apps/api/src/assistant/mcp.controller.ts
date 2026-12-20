import { Body, Controller, HttpCode, Inject, Post, Req, Res } from '@nestjs/common';
import { randomUUID } from 'node:crypto';

import { recordAudit } from '@b89/audit';
import { ARTIFACT_URL_PREFIX, type AssistantTool } from '@b89/assistant';

import { ApiError } from '../http/api-error.js';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import { mutatingActor } from '../soc/session-actor.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { createInternalGet } from './internal-client.js';
import { dispatchMcpRequest } from './mcp-protocol.js';
import { buildSocTools } from './soc-tools.js';
import { governedTools } from './governed-tools.js';
import { agentTriageActions } from './agent-triage.js';
import { startInvestigationAction } from './analyst-tools.js';
import { buildReportTool } from './report-tool.js';

const ARTIFACT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

/** MCP consumers need the owner-scoped download path in the tool result. */
function withArtifactDownload(tool: AssistantTool, consoleBaseUrl: string): AssistantTool {
  return {
    ...tool,
    description: `${tool.description} En MCP la respuesta incluye downloadUrl para descargar el artefacto con esta misma sesión.`,
    readOnly: false,
    async run(input, signal) {
      const outcome = await tool.run(input, signal);
      if (!outcome.ok || !outcome.data || typeof outcome.data !== 'object' || Array.isArray(outcome.data)) {
        return outcome;
      }
      const data = outcome.data as Record<string, unknown>;
      const artifactId = data['artifactId'];
      if (typeof artifactId !== 'string' || !ARTIFACT_ID.test(artifactId)) return outcome;
      return {
        ...outcome,
        data: {
          ...data,
          attached: false,
          downloadUrl: new URL(`${ARTIFACT_URL_PREFIX}/${artifactId}`, consoleBaseUrl).toString(),
        },
      };
    },
  };
}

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
    const startInvestigation = startInvestigationAction(this.runtime, actor, correlationId, 'mcp');
    const agentTriage = agentTriageActions(this.runtime, actor, correlationId);
    const get = createInternalGet(this.runtime.internalServer, request);
    const socTools = buildSocTools(
      get,
      { roles: actor.roles, capabilities: [...actor.capabilities] },
      {
        ...(startInvestigation ? { startInvestigation } : {}),
        ...(agentTriage ? { agentTriage } : {}),
        ...(this.runtime.ipReputation ? { ipReputation: this.runtime.ipReputation } : {}),
        ...(this.runtime.cloudflareTraffic
          ? { cloudflareTraffic: this.runtime.cloudflareTraffic }
          : {}),
      },
    );
    const service = this.runtime.assistant;
    const canReadReports = actor.capabilities.has('alerts.read') || actor.capabilities.has('incidents.read');
    const reportTools =
      !this.runtime.governedAssistant &&
      service !== undefined &&
      service.artifacts !== undefined &&
      service.reports !== undefined &&
      canReadReports
        ? [
            withArtifactDownload(
              buildReportTool({
                get,
                capabilities: actor.capabilities,
                displayName: session.displayName ?? actor.subjectId,
                consoleBaseUrl: this.runtime.consoleBaseUrl,
                now: () => this.runtime.now(),
                reports: service.reports,
                snapshots: service.snapshots,
                vault: service.artifacts,
                owner: { tenantId: actor.tenantId, ownerId: actor.subjectId },
                onStored: async (report) => {
                  await recordAudit(this.runtime.audit, {
                    id: randomUUID(),
                    tenantId: actor.tenantId,
                    occurredAt: this.runtime.now(),
                    actor: { id: actor.subjectId, type: 'user' },
                    action: 'assistant.artifact.create',
                    resource: { type: 'assistant_artifact', id: report.artifact.id },
                    outcome: 'succeeded',
                    correlationId,
                    metadata: {
                      kind: report.kind,
                      format: report.format,
                      size: report.size,
                      sha256: report.sha256,
                      rows: report.rows,
                      ...(report.pages ? { pages: report.pages } : {}),
                      via: 'mcp',
                    },
                  }).catch(() => undefined);
                },
              }),
              this.runtime.consoleBaseUrl,
            ),
          ]
        : [];
    const tools = [...socTools, ...reportTools];
    const result = await dispatchMcpRequest(body, this.runtime.governedAssistant ? governedTools(tools) : tools,
      { governed: this.runtime.governedAssistant });
    if (result === null) {
      response.status(202).send();
      return;
    }
    response.header('content-type', 'application/json').send(result);
  }
}
