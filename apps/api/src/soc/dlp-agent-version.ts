import type { IncomingRequest } from '../http/http-contracts.js';
import type { DlpEndpointRecord } from '../runtime/dlp-policy-store.js';

/**
 * Versión del agente RabbitDLP declarada en cada petición del agente. El agente la toma del
 * `manifest.json` del paquete instalado (`productVersion` y `platform`) y la envía en estas
 * cabeceras; un agente anterior no las envía y la consola conserva el último valor conocido.
 *
 * Es informativa: un valor ausente o mal formado nunca rechaza la petición (el latido debe
 * seguir funcionando), solo se descarta.
 */
export const AGENT_VERSION_HEADER = 'x-rabbitdlp-agent-version';
export const AGENT_PLATFORM_HEADER = 'x-rabbitdlp-platform';

export const AGENT_PLATFORMS = [
  'windows-x64',
  'windows-arm64',
  'macos-x64',
  'macos-arm64',
  'linux-x64',
  'linux-arm64',
] as const;
export type AgentPlatform = (typeof AGENT_PLATFORMS)[number];

/** SemVer sin metadatos de build largos; cabe en `agent_version VARCHAR(48)`. */
const AGENT_VERSION = /^(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})\.(?:0|[1-9]\d{0,3})(?:-[0-9A-Za-z.-]{1,32})?$/u;

export interface ReportedAgentVersion {
  readonly agentVersion: string;
  readonly agentPlatform: AgentPlatform | undefined;
}

function header(request: IncomingRequest, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === 'string' ? value.trim() : undefined;
}

/** Versión y plataforma declaradas, o `undefined` si no hay una versión válida. */
export function reportedAgentVersion(request: IncomingRequest): ReportedAgentVersion | undefined {
  const version = header(request, AGENT_VERSION_HEADER);
  if (!version || version.length > 48 || !AGENT_VERSION.test(version)) return undefined;
  const platform = header(request, AGENT_PLATFORM_HEADER)?.toLowerCase();
  return {
    agentVersion: version,
    agentPlatform: (AGENT_PLATFORMS as readonly string[]).includes(platform ?? '')
      ? (platform as AgentPlatform)
      : undefined,
  };
}

/** Vista pública en `GET /api/dlp/endpoints`; `null` si el agente nunca declaró su versión. */
export function agentVersionView(endpoint: DlpEndpointRecord) {
  if (!endpoint.agentVersion || !endpoint.agentVersionReportedAt) return null;
  return {
    version: endpoint.agentVersion,
    platform: endpoint.agentPlatform ?? null,
    reportedAt: endpoint.agentVersionReportedAt.toISOString(),
  };
}
