/**
 * Pasarela MCP de agentes SOC (decisión N17, docs/soc-learning/36).
 *
 * - `POST /api/agents/oauth/token`: OAuth 2.0 `client_credentials`. Credenciales en
 *   `Authorization: Basic` (client_secret_basic) o en el cuerpo JSON (client_secret_post).
 * - `POST /api/agents/mcp`: MCP Streamable HTTP sin estado con `Authorization: Bearer`.
 *
 * Solo se registra con `B89_AGENT_GATEWAY_ENABLED=true`. El catálogo de herramientas es el mismo
 * que ve una persona por `/api/assistant/mcp` (mcp-toolset.ts), filtrado por las capacidades del rol
 * analista, más las escrituras de L1 del carril del agente. Ninguna clave de proveedor sale.
 */

import { Body, Controller, HttpCode, Inject, Post, Req, Res } from '@nestjs/common';

import { agentTriageActions, sharedAgentBudget } from '../assistant/agent-triage.js';
import { governedTools } from '../assistant/governed-tools.js';
import { dispatchMcpRequest } from '../assistant/mcp-protocol.js';
import { buildMcpToolset } from '../assistant/mcp-toolset.js';
import type { IncomingRequest, OutgoingReply } from '../http/http-contracts.js';
import { correlationIdOf, originOf, SESSION_COOKIE } from '../http/request-context.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { SECOPS_RUNTIME } from '../soc/tokens.js';
import { agentEscalationActions, agentEscalationTools, laneTriage } from './agent-escalation.js';
import { agentPlaybook } from './agent-playbooks.js';
import type { AgentGateway, GatewayDenial } from './agent-gateway.js';

export const AGENT_GATEWAY = Symbol('AGENT_GATEWAY');

const DENIAL_STATUS: Readonly<Record<GatewayDenial, number>> = {
  GATEWAY_DISABLED: 404,
  NETWORK_NOT_ALLOWED: 403,
  RATE_LIMITED: 429,
  INVALID_CLIENT: 401,
  AGENT_DISABLED: 403,
  AUTH_REQUIRED: 401,
  SESSION_EXPIRED: 401,
};

/** Error OAuth (RFC 6749 §5.2) sin detalle interno. */
const OAUTH_ERROR: Readonly<Record<GatewayDenial, string>> = {
  GATEWAY_DISABLED: 'invalid_request',
  NETWORK_NOT_ALLOWED: 'access_denied',
  RATE_LIMITED: 'slow_down',
  INVALID_CLIENT: 'invalid_client',
  AGENT_DISABLED: 'unauthorized_client',
  AUTH_REQUIRED: 'invalid_client',
  SESSION_EXPIRED: 'invalid_client',
};

function header(request: IncomingRequest, name: string): string | undefined {
  const value = request.headers[name];
  return typeof value === 'string' ? value : value?.[0];
}

/** Credenciales del cliente: Basic primero (recomendado por RFC 6749 §2.3.1), luego cuerpo JSON. */
export function clientCredentialsOf(
  request: IncomingRequest,
  body: unknown,
):
  | { readonly grantType: string; readonly clientId: string; readonly clientSecret: string }
  | undefined {
  const fields = body !== null && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  const grantType = typeof fields['grant_type'] === 'string' ? fields['grant_type'] : '';
  const basic = /^Basic ([A-Za-z0-9+/=]{4,1024})$/u.exec(
    header(request, 'authorization')?.trim() ?? '',
  );
  if (basic) {
    const decoded = Buffer.from(basic[1]!, 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator <= 0) return undefined;
    return {
      grantType,
      clientId: decodeURIComponent(decoded.slice(0, separator)),
      clientSecret: decodeURIComponent(decoded.slice(separator + 1)),
    };
  }
  const clientId = fields['client_id'];
  const clientSecret = fields['client_secret'];
  if (typeof clientId !== 'string' || typeof clientSecret !== 'string') return undefined;
  return { grantType, clientId, clientSecret };
}

@Controller('api/agents')
export class AgentMcpController {
  public constructor(
    @Inject(SECOPS_RUNTIME) private readonly runtime: SecOpsRuntime,
    @Inject(AGENT_GATEWAY) private readonly gateway: AgentGateway,
  ) {}

  @Post('oauth/token')
  @HttpCode(200)
  public async token(
    @Req() request: IncomingRequest,
    @Body() body: unknown,
    @Res() response: OutgoingReply,
  ) {
    const correlationId = correlationIdOf(request);
    response.header('cache-control', 'no-store').header('pragma', 'no-cache');
    let credentials: ReturnType<typeof clientCredentialsOf>;
    try {
      credentials = clientCredentialsOf(request, body);
    } catch {
      credentials = undefined;
    }
    if (!credentials) {
      response.status(400).send({ error: 'invalid_request' });
      return;
    }
    if (credentials.grantType !== 'client_credentials') {
      response.status(400).send({ error: 'unsupported_grant_type' });
      return;
    }
    const issued = await this.gateway.issueToken(credentials, originOf(request), correlationId);
    if (!issued.ok) {
      response.status(DENIAL_STATUS[issued.reason]).send({ error: OAUTH_ERROR[issued.reason] });
      return;
    }
    response.send({
      access_token: issued.accessToken,
      token_type: 'Bearer',
      expires_in: issued.expiresInSeconds,
    });
  }

  @Post('mcp')
  @HttpCode(200)
  public async mcp(
    @Req() request: IncomingRequest,
    @Body() body: unknown,
    @Res() response: OutgoingReply,
  ) {
    const correlationId = correlationIdOf(request);
    const resolved = await this.gateway.resolve(
      header(request, 'authorization'),
      originOf(request),
    );
    if (!resolved.ok) {
      response
        .status(DENIAL_STATUS[resolved.reason])
        .header('www-authenticate', 'Bearer realm="b89-agents"')
        .send({ error: resolved.reason, correlationId });
      return;
    }
    const internalServer = this.runtime.internalServer;
    if (!this.runtime.assistant || !internalServer) {
      response.status(503).send({ error: 'DEPENDENCY_DEGRADED', correlationId });
      return;
    }
    const { actor, session, agent, lane, token } = resolved;
    // Las lecturas internas viajan con la sesión del agente como cookie: misma autorización por
    // ruta que una persona, sin abrir un camino nuevo dentro del API.
    // `ip` es un getter del prototipo en Fastify: el spread no lo copia y la lectura interna saldría
    // como 127.0.0.1, fuera del CIDR de agentes (todas las herramientas de lectura daban 403/404).
    const asSession: IncomingRequest = {
      ip: request.ip,
      headers: {
        ...request.headers,
        authorization: undefined,
        cookie: `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
      },
    };
    const budget = sharedAgentBudget();
    const triage = agentTriageActions(this.runtime, actor, correlationId, budget);
    const escalation = agentEscalationActions(this.runtime, actor, lane, correlationId, budget);
    const governed = this.runtime.governedAssistant;
    const tools = buildMcpToolset(this.runtime, {
      actor,
      session,
      request: asSession,
      correlationId,
      via: 'agent-gateway',
      internalServer,
      ...(triage ? { agentTriage: laneTriage(triage, lane) } : {}),
      ...(triage ? { extraTools: agentEscalationTools(escalation, lane) } : {}),
    });
    const guarded = this.gateway.guardTools(
      governed ? governedTools(tools) : tools,
      agent,
      actor.subjectId,
      correlationId,
    );
    const result = await dispatchMcpRequest(body, guarded, {
      governed,
      instructions: agentPlaybook(agent),
    });
    if (result === null) {
      response.status(202).send();
      return;
    }
    response.header('content-type', 'application/json').send(result);
  }
}
