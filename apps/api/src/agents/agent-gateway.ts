/**
 * Pasarela MCP de agentes SOC (docs/soc-learning/36, decisión N17).
 *
 * Grok, Duet y Dot operan 24/7 como analistas L1 por MCP sobre HTTP, sin consola ni cookies de
 * navegador. No es un camino paralelo de autorización: el token que emite la pasarela ES una
 * sesión B89 del servidor, de modo que capacidades por rol, auditoría, revocación desde el panel de
 * Sesiones, inactividad y vencimiento son los mismos que para una persona.
 *
 * - Credencial de máquina por agente (OAuth 2.0 `client_credentials`, RFC 6749 §4.4): secreto propio,
 *   hash scrypt en el host, secreto en Secrets Manager. Nunca la contraseña interactiva.
 * - Token bearer de vida corta (1 h absoluta, 30 min de inactividad). Al ser cabecera y no cookie,
 *   no hay CSRF que proteger.
 * - CIDR aprobado al emitir el token y en cada llamada; interruptor global y por agente.
 * - Cupos (N19, agent-rate-limit.ts): 10 intentos fallidos por minuto y origen, 30 tokens por minuto,
 *   120 llamadas a herramientas por minuto y 30/300/3000 escrituras por minuto/hora/día por agente,
 *   más un techo global de escrituras. Contadores en PostgreSQL, comunes a todos los procesos.
 * - Las claves de VirusTotal, AbuseIPDB, Cloudflare y del modelo NUNCA salen del servidor: el agente
 *   usa herramientas, no credenciales.
 * - Contención (aislar, bloquear, deshabilitar, revocar, borrar) fuera del alcance: B89 Respond con
 *   aprobación humana (N16).
 */

import { randomUUID } from 'node:crypto';

import {
  evaluateNetwork,
  matchesCidr,
  openSession,
  type Actor,
  type RequestOrigin,
  type Session,
} from '@b89/access';
import type { AssistantTool, ToolOutcome } from '@b89/assistant';
import { recordAudit } from '@b89/audit';

import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { BFF_SCOPES, sessionCapabilities } from '../runtime/secops-runtime.js';
import {
  AgentRateLimiter,
  rateDetail,
  sharedAgentRateLimiter,
  type RateDecision,
  type RateMeter,
} from './agent-rate-limit.js';
import {
  agentOfSubject,
  agentSubjectOf,
  type AgentGatewayConfig,
  type BuiltinGatewayAgent,
} from './agent-gateway-config.js';
import { BUILTIN_AGENT_LANES, BUILTIN_AGENT_NAMES } from './agent-lanes.js';
import {
  environmentAgentRegistry,
  laneOfKind,
  type AgentRegistry,
  type ResolvedAgentLane,
} from './agent-registry.js';

export const AGENT_GATEWAY_LIMITS = Object.freeze({
  tokenLifetimeMs: 60 * 60 * 1000,
  secretMaxLength: 256,
});

/**
 * Rol de las cuentas de agente de N15 (carriles acotados `l2_p1p2`, `l1_p3p4`, `hygiene`). Desde
 * N21 el rol del token sale del carril (`AgentLane.sessionRole`): `b89.agent.full` para el analista
 * completo y `b89.agent.learning_reviewer` para el revisor. La firma de patrones de aprendizaje
 * (N20) no viene del rol: solo existe dentro de `agent-learning.ts`.
 */
export const AGENT_GATEWAY_ROLE = 'b89.soc.analyst';
export const AGENT_GATEWAY_AMR = 'agent_client_credentials';

/**
 * Carril de cada agente: qué motivos de cierre y qué acciones de escritura le corresponden. Desde
 * N21 es un dato del registro (agent-registry.ts, catálogo en agent-lanes.ts) que la consola
 * cambia; `AGENT_LANES` conserva el carril de fábrica de Grok, Duet y Dot.
 */
/**
 * Carril efectivo: motivos de cierre, escalamiento, si escribe en la cola (`canWriteAlerts`; el
 * revisor `auditor` no) y si firma aprendizaje (`canApproveLearning`, N20; además debe estar en
 * `B89_LEARNING_AGENT_APPROVERS`). Lo define el catálogo de agent-lanes.ts.
 */
export type AgentLane = ResolvedAgentLane;

const builtinLane = (agent: BuiltinGatewayAgent): AgentLane =>
  laneOfKind(BUILTIN_AGENT_LANES[agent]!, BUILTIN_AGENT_NAMES[agent]!);

export const AGENT_LANES: Readonly<Record<BuiltinGatewayAgent, AgentLane>> = Object.freeze({
  'grok@b89.io': builtinLane('grok@b89.io'),
  'duet@b89.io': builtinLane('duet@b89.io'),
  'dot@b89.io': builtinLane('dot@b89.io'),
  // N20 · agente revisor: no cierra, no reabre, no escala ni anota; solo lee y firma aprendizaje.
  'audit@b89.io': builtinLane('audit@b89.io'),
});

export { agentOfSubject, agentSubjectOf };

export type GatewayDenial =
  | 'GATEWAY_DISABLED'
  | 'NETWORK_NOT_ALLOWED'
  | 'RATE_LIMITED'
  | 'INVALID_CLIENT'
  | 'AGENT_DISABLED'
  | 'AUTH_REQUIRED'
  | 'SESSION_EXPIRED';

export type TokenIssue =
  | {
      readonly ok: true;
      readonly accessToken: string;
      readonly expiresInSeconds: number;
      readonly agent: string;
      readonly rate?: RateDecision;
    }
  | {
      readonly ok: false;
      readonly reason: GatewayDenial;
      /** Con `RATE_LIMITED`: segundos para reintentar y estado del cupo (cabeceras HTTP). */
      readonly rate?: Extract<RateDecision, { ok: false }>;
    };

export type AgentResolution =
  | {
      readonly ok: true;
      readonly agent: string;
      readonly lane: AgentLane;
      readonly tier?: string;
      readonly actor: Actor;
      readonly session: Session;
      readonly token: string;
    }
  | {
      readonly ok: false;
      readonly reason: GatewayDenial;
      readonly rate?: Extract<RateDecision, { ok: false }>;
    };

type GatewayRuntime = Pick<
  SecOpsRuntime,
  'tenantId' | 'sessions' | 'networkPolicy' | 'audit' | 'now' | 'resolveActor'
> &
  Partial<Pick<SecOpsRuntime, 'agentRegistry'>>;

export class AgentGateway {
  private readonly limiterSource: () => AgentRateLimiter;
  /** Registro de agentes (N21); sin él (pruebas), solo los agentes del entorno. */
  public readonly registry: AgentRegistry;

  /** Sin `limiter`, el compartido del proceso (el mismo que usan el triaje y el piloto). */
  public constructor(
    private readonly config: AgentGatewayConfig,
    private readonly runtime: GatewayRuntime,
    limiter?: AgentRateLimiter,
    private readonly limits = AGENT_GATEWAY_LIMITS,
  ) {
    this.limiterSource = limiter ? () => limiter : sharedAgentRateLimiter;
    this.registry = runtime.agentRegistry ?? environmentAgentRegistry(config, () => runtime.now());
  }

  public get limiter(): AgentRateLimiter {
    return this.limiterSource();
  }

  public get enabled(): boolean {
    return this.config.enabled;
  }

  /** IP del cliente si la cadena de proxies es confiable y cae en un CIDR aprobado. */
  private allowedIp(origin: RequestOrigin): string | undefined {
    const network = evaluateNetwork(origin, this.runtime.networkPolicy);
    const ip = network.clientIp;
    if (network.decision === 'untrusted_chain' || !ip) return undefined;
    return this.config.allowedCidrs.some((cidr) => matchesCidr(ip, cidr)) ? ip : undefined;
  }

  private async audit(
    action: string,
    outcome: 'succeeded' | 'denied' | 'failed',
    correlationId: string,
    actorId: string,
    metadata: Readonly<Record<string, string | number | boolean>>,
  ): Promise<void> {
    await recordAudit(this.runtime.audit, {
      id: randomUUID(),
      tenantId: this.runtime.tenantId,
      occurredAt: this.runtime.now(),
      actor: { id: actorId, type: 'service' },
      action,
      resource: { type: 'agent_gateway', id: actorId },
      outcome,
      correlationId,
      metadata,
    }).catch(() => undefined);
  }

  /** `POST /api/agents/oauth/token` con `grant_type=client_credentials`. */
  public async issueToken(
    input: { readonly clientId: string; readonly clientSecret: string },
    origin: RequestOrigin,
    correlationId: string,
  ): Promise<TokenIssue> {
    if (!this.config.enabled) return { ok: false, reason: 'GATEWAY_DISABLED' };
    const nowMs = this.runtime.now().getTime();
    const ip = this.allowedIp(origin);
    if (!ip) {
      await this.audit('agent.gateway.token', 'denied', correlationId, 'anonymous', {
        reason: 'NETWORK_NOT_ALLOWED',
      });
      return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
    }
    // Origen bloqueado por intentos fallidos: sin auditoría por intento (no amplificar un ataque).
    const blocked = await this.limiter.failedAuth(ip, nowMs);
    if (!blocked.ok) return { ok: false, reason: 'RATE_LIMITED', rate: blocked };
    const clientId = input.clientId.trim().toLowerCase();
    const secret = input.clientSecret.slice(0, this.limits.secretMaxLength);
    await this.registry.ensureFresh();
    // Siempre se verifica un hash (el registro usa uno señuelo): el tiempo no revela si existe.
    const matches = await this.registry.verify(clientId, secret);
    const client = this.registry.find(clientId);
    if (!client || !matches) {
      await this.limiter.recordFailedAuth(ip, nowMs);
      await this.audit('agent.gateway.token', 'denied', correlationId, 'anonymous', {
        reason: 'INVALID_CLIENT',
      });
      return { ok: false, reason: 'INVALID_CLIENT' };
    }
    const lane = this.registry.laneOf(client.agentId);
    if (!this.registry.isActive(client.agentId) || !lane) {
      await this.audit(
        'agent.gateway.token',
        'denied',
        correlationId,
        agentSubjectOf(client.agentId),
        { reason: 'AGENT_DISABLED' },
      );
      return { ok: false, reason: 'AGENT_DISABLED' };
    }
    const subjectId = agentSubjectOf(client.agentId);
    const issuance = await this.limiter.tokens(subjectId, nowMs);
    if (!issuance.ok) {
      await this.audit('agent.gateway.token', 'denied', correlationId, subjectId, {
        reason: 'RATE_LIMITED',
        bucket: issuance.bucket,
        retryAfterSeconds: issuance.retryAfterSeconds,
      });
      return { ok: false, reason: 'RATE_LIMITED', rate: issuance };
    }
    const now = this.runtime.now();
    // N21: el rol del token sale del carril (analista completo, analista o revisor).
    const roles = [lane.sessionRole];
    const plan = openSession(
      {
        subjectId,
        displayName: lane.label,
        email: client.agentId,
        tenantId: this.runtime.tenantId,
        roles,
        scopes: [...BFF_SCOPES],
        capabilities: sessionCapabilities(subjectId, roles),
        amr: [AGENT_GATEWAY_AMR],
        authenticationMethod: 'agent',
        clientIp: ip,
      },
      [],
      now,
    );
    // Varios trabajadores del mismo agente pueden tener token a la vez: no se reemplazan entre sí.
    const session: Session = {
      ...plan.session,
      absoluteExpiresAt: new Date(now.getTime() + this.limits.tokenLifetimeMs),
    };
    await this.runtime.sessions.create(session);
    await this.registry.touch(client.agentId);
    await this.audit('agent.gateway.token', 'succeeded', correlationId, session.subjectId, {
      agent: client.agentId,
      expiresInSeconds: Math.floor(this.limits.tokenLifetimeMs / 1000),
    });
    return {
      ok: true,
      accessToken: session.id,
      expiresInSeconds: Math.floor(this.limits.tokenLifetimeMs / 1000),
      agent: client.agentId,
      rate: issuance,
    };
  }

  /** Resuelve el agente detrás de `Authorization: Bearer`. Revalida CIDR, interruptores y sesión. */
  public async resolve(
    authorization: string | undefined,
    origin: RequestOrigin,
  ): Promise<AgentResolution> {
    if (!this.config.enabled) return { ok: false, reason: 'GATEWAY_DISABLED' };
    const match = /^Bearer ([A-Za-z0-9_-]{20,200})$/u.exec(authorization?.trim() ?? '');
    if (!match) return { ok: false, reason: 'AUTH_REQUIRED' };
    const ip = this.allowedIp(origin);
    if (!ip) return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
    const nowMs = this.runtime.now().getTime();
    // Un origen que adivina bearers agota el mismo cupo de intentos fallidos que el token.
    const blocked = await this.limiter.failedAuth(ip, nowMs);
    if (!blocked.ok) return { ok: false, reason: 'RATE_LIMITED', rate: blocked };
    const token = match[1]!;
    await this.registry.ensureFresh();
    const resolved = await this.runtime.resolveActor(token, origin);
    if (!resolved.ok) {
      if (resolved.reason === 'NETWORK_NOT_ALLOWED')
        return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
      await this.limiter.recordFailedAuth(ip, nowMs);
      return { ok: false, reason: resolved.reason };
    }
    const agent = this.registry.agentOfSubject(resolved.actor.subjectId);
    // Una sesión humana nunca entra por la pasarela de agentes, aunque traiga su cookie como bearer.
    if (!agent || !resolved.session.amr.includes(AGENT_GATEWAY_AMR)) {
      await this.limiter.recordFailedAuth(ip, nowMs);
      return { ok: false, reason: 'AUTH_REQUIRED' };
    }
    const lane = this.registry.laneOf(agent);
    if (!this.registry.isActive(agent) || !lane) return { ok: false, reason: 'AGENT_DISABLED' };
    return {
      ok: true,
      agent,
      lane,
      actor: resolved.actor,
      session: resolved.session,
      token,
    };
  }

  /**
   * Envuelve las herramientas con el cupo por agente y la auditoría de toda escritura. Las
   * lecturas no se auditan una por una (volumen 24/7); las negaciones por cupo sí. Cada decisión
   * de cupo queda en `meter` para las cabeceras `RateLimit` y el 429 de la respuesta.
   */
  public guardTools(
    tools: readonly AssistantTool[],
    agent: string,
    actorId: string,
    correlationId: string,
    meter?: RateMeter,
  ): AssistantTool[] {
    return tools.map((tool) => ({
      ...tool,
      run: async (input, signal): Promise<ToolOutcome> => {
        const nowMs = this.runtime.now().getTime();
        const call = await this.limiter.reads(actorId, nowMs);
        meter?.record(call);
        if (!call.ok) {
          await this.audit('agent.gateway.tool', 'denied', correlationId, actorId, {
            tool: tool.name,
            agent,
            reason: 'RATE_LIMITED',
            bucket: call.bucket,
            retryAfterSeconds: call.retryAfterSeconds,
          });
          return {
            ok: false,
            error: `RATE_LIMITED: superaste el cupo de llamadas por minuto de esta cuenta; espera ${call.retryAfterSeconds} s y reintenta. ${rateDetail(call)}`,
          };
        }
        const started = Date.now();
        const outcome = await tool.run(input, signal);
        if (tool.readOnly === false) {
          await this.audit(
            'agent.gateway.tool',
            outcome.ok ? 'succeeded' : 'failed',
            correlationId,
            actorId,
            {
              tool: tool.name,
              agent,
              ms: Date.now() - started,
            },
          );
        }
        return outcome;
      },
    }));
  }
}
