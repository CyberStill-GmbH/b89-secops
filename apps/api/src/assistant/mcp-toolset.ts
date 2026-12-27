/**
 * Catálogo MCP común a personas (`/api/assistant/mcp`, sesión + CSRF) y a la pasarela de agentes
 * (`/api/agents/mcp`, bearer). Mismas herramientas y mismas lecturas internas con la sesión de
 * quien llama: la autorización por capacidad la aplica cada ruta interna, no este catálogo.
 */

import { randomUUID } from 'node:crypto';

import type { Actor, Session } from '@b89/access';
import { recordAudit } from '@b89/audit';
import { ARTIFACT_URL_PREFIX, type AssistantTool } from '@b89/assistant';

import type { IncomingRequest } from '../http/http-contracts.js';
import type { InjectingServer } from './internal-client.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import type { IocReputationLookup } from '../runtime/virustotal-ioc.js';
import type { AgentTriageActions } from './agent-triage.js';
import { startInvestigationAction } from './analyst-tools.js';
import { createInternalGet } from './internal-client.js';
import { iocReputationTool } from './ioc-reputation-tool.js';
import { buildReportTool } from './report-tool.js';
import { buildSocTools } from './soc-tools.js';

const ARTIFACT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

/** MCP consumers need the owner-scoped download path in the tool result. */
export function withArtifactDownload(tool: AssistantTool, consoleBaseUrl: string): AssistantTool {
  return {
    ...tool,
    description: `${tool.description} En MCP la respuesta incluye downloadUrl para descargar el artefacto con esta misma sesión.`,
    readOnly: false,
    async run(input, signal) {
      const outcome = await tool.run(input, signal);
      if (
        !outcome.ok ||
        !outcome.data ||
        typeof outcome.data !== 'object' ||
        Array.isArray(outcome.data)
      ) {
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

export interface McpToolsetInput {
  readonly actor: Actor;
  readonly session: Session;
  readonly request: IncomingRequest;
  readonly correlationId: string;
  readonly agentTriage?: AgentTriageActions;
  /** Origen de la sesión en la auditoría de artefactos. */
  readonly via: 'mcp' | 'agent-gateway';
  /** Servidor interno ya comprobado por la ruta (DEPENDENCY_DEGRADED si falta). */
  readonly internalServer: InjectingServer;
  /** VirusTotal para hash, dominio y URL; por defecto el del runtime (uno por proceso: cupo y caché compartidos). */
  readonly iocReputation?: IocReputationLookup | null;
  /** Herramientas de escritura propias del canal (p. ej. escalamiento de agentes). */
  readonly extraTools?: readonly AssistantTool[];
}

export function buildMcpToolset(runtime: SecOpsRuntime, input: McpToolsetInput): AssistantTool[] {
  const { actor, session, correlationId, request, agentTriage } = input;
  const startInvestigation = startInvestigationAction(runtime, actor, correlationId, 'mcp');
  const get = createInternalGet(input.internalServer, request);
  const socTools = buildSocTools(
    get,
    { roles: actor.roles, capabilities: [...actor.capabilities] },
    {
      ...(startInvestigation ? { startInvestigation } : {}),
      ...(agentTriage ? { agentTriage } : {}),
      ...(runtime.ipReputation ? { ipReputation: runtime.ipReputation } : {}),
      ...(runtime.cloudflareTraffic ? { cloudflareTraffic: runtime.cloudflareTraffic } : {}),
    },
  );
  const service = runtime.assistant;
  const canReadReports =
    actor.capabilities.has('alerts.read') || actor.capabilities.has('incidents.read');
  const reportTools =
    !runtime.governedAssistant &&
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
              consoleBaseUrl: runtime.consoleBaseUrl,
              now: () => runtime.now(),
              reports: service.reports,
              snapshots: service.snapshots,
              vault: service.artifacts,
              owner: { tenantId: actor.tenantId, ownerId: actor.subjectId },
              onStored: async (report) => {
                await recordAudit(runtime.audit, {
                  id: randomUUID(),
                  tenantId: actor.tenantId,
                  occurredAt: runtime.now(),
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
                    via: input.via,
                  },
                }).catch(() => undefined);
              },
            }),
            runtime.consoleBaseUrl,
          ),
        ]
      : [];
  const ioc = input.iocReputation === undefined ? runtime.iocReputation : input.iocReputation;
  const canReadIndicators =
    actor.capabilities.has('alerts.read') || actor.capabilities.has('events.read');
  const iocTools = ioc && canReadIndicators ? [iocReputationTool(ioc)] : [];
  return [...socTools, ...iocTools, ...reportTools, ...(input.extraTools ?? [])];
}
