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
 * - Límites: 10 intentos fallidos por minuto y origen; 120 llamadas a herramientas por minuto y agente.
 * - Las claves de VirusTotal, AbuseIPDB, Cloudflare y del modelo NUNCA salen del servidor: el agente
 *   usa herramientas, no credenciales.
 * - Contención (aislar, bloquear, deshabilitar, revocar, borrar) fuera del alcance: B89 Respond con
 *   aprobación humana (N16).
 */

import { createHash, randomUUID } from 'node:crypto';

import {
  effectiveCapabilities,
  evaluateNetwork,
  matchesCidr,
  openSession,
  type Actor,
  type RequestOrigin,
  type Session,
} from '@b89/access';
import type { AssistantTool, ToolOutcome } from '@b89/assistant';
import { recordAudit } from '@b89/audit';
import { AGENT_SUBJECT_PREFIX } from '@b89/soc';

import { verifyScryptPassword } from '../access/demo-admin-credentials.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { BFF_SCOPES, withoutAgentDeniedCapabilities } from '../runtime/secops-runtime.js';
import {
  AGENT_GATEWAY_AGENTS,
  type AgentGatewayConfig,
  type GatewayAgent,
} from './agent-gateway-config.js';

export const AGENT_GATEWAY_LIMITS = Object.freeze({
  tokenLifetimeMs: 60 * 60 * 1000,
  failedAttemptsPerMinute: 10,
  toolCallsPerMinute: 120,
  secretMaxLength: 256,
});

/** Rol único de las cuentas de agente (N15): analista, sin administración ni aprobaciones. */
export const AGENT_GATEWAY_ROLE = 'b89.soc.analyst';
export const AGENT_GATEWAY_AMR = 'agent_client_credentials';

/**
 * Carril de cada agente: qué motivos de cierre y qué acciones de escritura le corresponden.
 * Grok: triage L1. Duet: L1.5, casos dudosos y segundo par de ojos. Dot: higiene y tuning
 * (caducadas y duplicados; no escala, propone).
 */
export interface AgentLane {
  readonly label: string;
  readonly closeReasons: readonly string[];
  readonly canEscalate: boolean;
}

const ALL_CLOSE_REASONS = [
  'FP_ACTIVIDAD_LEGITIMA_CONOCIDA',
  'FP_REGLA_MAL_AFINADA',
  'FP_DATOS_ERRONEOS',
  'DUPLICADA',
  'EXPIRADA_SIN_ACTIVIDAD',
] as const;

export const AGENT_LANES: Readonly<Record<GatewayAgent, AgentLane>> = Object.freeze({
  'grok@b89.io': {
    label: 'Grok (agente B89)',
    closeReasons: ALL_CLOSE_REASONS,
    canEscalate: true,
  },
  'duet@b89.io': {
    label: 'Duet (agente B89)',
    closeReasons: ALL_CLOSE_REASONS,
    canEscalate: true,
  },
  'dot@b89.io': {
    label: 'Dot (agente B89)',
    closeReasons: ['DUPLICADA', 'EXPIRADA_SIN_ACTIVIDAD'],
    canEscalate: false,
  },
});

/** Mismo sujeto que el login interactivo de N15: una sola identidad por agente en la auditoría. */
export function agentSubjectOf(agent: GatewayAgent): string {
  const key = createHash('sha256')
    .update(`b89-soc-agent:${agent}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
  return `${AGENT_SUBJECT_PREFIX}${key}`;
}

const SUBJECT_TO_AGENT: ReadonlyMap<string, GatewayAgent> = new Map(
  AGENT_GATEWAY_AGENTS.map((agent) => [agentSubjectOf(agent), agent]),
);

export function agentOfSubject(subjectId: string): GatewayAgent | undefined {
  return SUBJECT_TO_AGENT.get(subjectId);
}

/** Ventana deslizante de 1 minuto por clave. */
class MinuteWindow {
  private readonly hits = new Map<string, number[]>();

  public constructor(private readonly max: number) {}

  public take(key: string, nowMs: number): boolean {
    const recent = (this.hits.get(key) ?? []).filter((at) => nowMs - at < 60_000);
    if (recent.length >= this.max) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(nowMs);
    this.hits.set(key, recent);
    return true;
  }

  public count(key: string, nowMs: number): number {
    return (this.hits.get(key) ?? []).filter((at) => nowMs - at < 60_000).length;
  }

  public add(key: string, nowMs: number): void {
    const recent = (this.hits.get(key) ?? []).filter((at) => nowMs - at < 60_000);
    recent.push(nowMs);
    this.hits.set(key, recent);
  }
}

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
      readonly agent: GatewayAgent;
    }
  | { readonly ok: false; readonly reason: GatewayDenial };

export type AgentResolution =
  | {
      readonly ok: true;
      readonly agent: GatewayAgent;
      readonly lane: AgentLane;
      readonly actor: Actor;
      readonly session: Session;
      readonly token: string;
    }
  | { readonly ok: false; readonly reason: GatewayDenial };

type GatewayRuntime = Pick<
  SecOpsRuntime,
  'tenantId' | 'sessions' | 'networkPolicy' | 'audit' | 'now' | 'resolveActor'
>;

export class AgentGateway {
  private readonly failures: MinuteWindow;
  private readonly calls: MinuteWindow;

  public constructor(
    private readonly config: AgentGatewayConfig,
    private readonly runtime: GatewayRuntime,
    private readonly limits = AGENT_GATEWAY_LIMITS,
  ) {
    this.failures = new MinuteWindow(limits.failedAttemptsPerMinute);
    this.calls = new MinuteWindow(limits.toolCallsPerMinute);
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
    if (this.failures.count(`ip:${ip}`, nowMs) >= this.limits.failedAttemptsPerMinute) {
      return { ok: false, reason: 'RATE_LIMITED' };
    }
    const clientId = input.clientId.trim().toLowerCase().slice(0, 64);
    const secret = input.clientSecret.slice(0, this.limits.secretMaxLength);
    const client = this.config.clients.find((candidate) => candidate.agent === clientId);
    // Siempre se verifica un hash: el tiempo no revela si el cliente existe.
    const target = client ?? this.config.clients[0]!;
    const matches = await verifyScryptPassword(secret, target.secretHash);
    if (!client || !matches) {
      this.failures.add(`ip:${ip}`, nowMs);
      await this.audit('agent.gateway.token', 'denied', correlationId, 'anonymous', {
        reason: 'INVALID_CLIENT',
      });
      return { ok: false, reason: 'INVALID_CLIENT' };
    }
    if (this.config.disabled.has(client.agent)) {
      await this.audit(
        'agent.gateway.token',
        'denied',
        correlationId,
        agentSubjectOf(client.agent),
        { reason: 'AGENT_DISABLED' },
      );
      return { ok: false, reason: 'AGENT_DISABLED' };
    }
    const now = this.runtime.now();
    const roles = [AGENT_GATEWAY_ROLE];
    const subjectId = agentSubjectOf(client.agent);
    const plan = openSession(
      {
        subjectId,
        displayName: AGENT_LANES[client.agent].label,
        email: client.agent,
        tenantId: this.runtime.tenantId,
        roles,
        scopes: [...BFF_SCOPES],
        capabilities: withoutAgentDeniedCapabilities(
          subjectId,
          effectiveCapabilities(roles, BFF_SCOPES),
        ),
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
    await this.audit('agent.gateway.token', 'succeeded', correlationId, session.subjectId, {
      agent: client.agent,
      expiresInSeconds: Math.floor(this.limits.tokenLifetimeMs / 1000),
    });
    return {
      ok: true,
      accessToken: session.id,
      expiresInSeconds: Math.floor(this.limits.tokenLifetimeMs / 1000),
      agent: client.agent,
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
    if (!this.allowedIp(origin)) return { ok: false, reason: 'NETWORK_NOT_ALLOWED' };
    const token = match[1]!;
    const resolved = await this.runtime.resolveActor(token, origin);
    if (!resolved.ok) {
      return {
        ok: false,
        reason: resolved.reason === 'NETWORK_NOT_ALLOWED' ? 'NETWORK_NOT_ALLOWED' : resolved.reason,
      };
    }
    const agent = agentOfSubject(resolved.actor.subjectId);
    // Una sesión humana nunca entra por la pasarela de agentes, aunque traiga su cookie como bearer.
    if (!agent || !resolved.session.amr.includes(AGENT_GATEWAY_AMR))
      return { ok: false, reason: 'AUTH_REQUIRED' };
    if (this.config.disabled.has(agent)) return { ok: false, reason: 'AGENT_DISABLED' };
    return {
      ok: true,
      agent,
      lane: AGENT_LANES[agent],
      actor: resolved.actor,
      session: resolved.session,
      token,
    };
  }

  /**
   * Envuelve las herramientas con el cupo por agente y la auditoría de toda escritura. Las
   * lecturas no se auditan una por una (volumen 24/7); las negaciones por cupo sí.
   */
  public guardTools(
    tools: readonly AssistantTool[],
    agent: GatewayAgent,
    actorId: string,
    correlationId: string,
  ): AssistantTool[] {
    return tools.map((tool) => ({
      ...tool,
      run: async (input, signal): Promise<ToolOutcome> => {
        const nowMs = this.runtime.now().getTime();
        if (!this.calls.take(agent, nowMs)) {
          await this.audit('agent.gateway.tool', 'denied', correlationId, actorId, {
            tool: tool.name,
            reason: 'RATE_LIMITED',
          });
          return {
            ok: false,
            error:
              'RATE_LIMITED: superaste el cupo de llamadas por minuto de esta cuenta; espera y reintenta.',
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
