/**
 * Pasarela MCP de agentes SOC (docs/soc-learning/36, decisión N17): configuración del despliegue.
 *
 * Apagada por defecto y fail-closed. Con `B89_AGENT_GATEWAY_ENABLED=true` exige las dos piezas:
 *
 * - `B89_AGENT_GATEWAY_CLIENTS`: JSON `{"clients":[{"agent":"grok@b89.io","secretHash":"scrypt$…"}]}`
 *   con un secreto de máquina POR agente (no la contraseña interactiva de N15). Solo se guarda el
 *   hash scrypt; el secreto vive en AWS Secrets Manager y en el cliente del agente.
 * - `B89_AGENT_GATEWAY_ALLOWED_CIDRS`: rangos desde donde corren los agentes, separados por coma.
 *   Sin valor amplio por defecto; `0.0.0.0/0` y `::/0` se rechazan.
 *
 * `B89_AGENT_GATEWAY_DISABLED` (opcional) apaga agentes concretos sin redeploy de código
 * (`dot@b89.io,grok@b89.io`).
 *
 * `B89_AGENT_GATEWAY_RATE_LIMITS` (opcional) ajusta los cupos (N19, agent-rate-limit.ts).
 */

import { createHash } from 'node:crypto';

import { AGENT_SUBJECT_PREFIX } from '@b89/soc';

import { parseScryptHash, type ScryptHash } from '../access/demo-admin-credentials.js';

/**
 * Agentes que puede sembrar el entorno (`B89_AGENT_GATEWAY_CLIENTS`). `audit@b89.io`: agente
 * revisor (N20), no cierra nada; solo firma aprendizaje.
 */
export const AGENT_GATEWAY_AGENTS = [
  'grok@b89.io',
  'duet@b89.io',
  'dot@b89.io',
  'audit@b89.io',
] as const;
export type BuiltinGatewayAgent = (typeof AGENT_GATEWAY_AGENTS)[number];
/**
 * Id de cliente de un agente (`nombre@b89.io`). Desde N21 los agentes viven en el registro
 * (agent-registry.ts): la consola crea más, así que el tipo ya no es la lista fija de fábrica.
 */
export type GatewayAgent = string;

export const AGENT_GATEWAY_VARIABLES = [
  'B89_AGENT_GATEWAY_ENABLED',
  'B89_AGENT_GATEWAY_CLIENTS',
  'B89_AGENT_GATEWAY_ALLOWED_CIDRS',
  'B89_AGENT_GATEWAY_DISABLED',
  'B89_AGENT_GATEWAY_RATE_LIMITS',
  'B89_AGENT_SECRET_ROTATION_DAYS',
  'B89_AGENT_SECRET_GRACE_MINUTES',
  'B89_AGENT_SECRETS_REGION',
] as const;

export interface AgentGatewayClient {
  readonly agent: BuiltinGatewayAgent;
  readonly secretHash: ScryptHash;
}

export interface AgentGatewayConfig {
  readonly enabled: boolean;
  readonly clients: readonly AgentGatewayClient[];
  readonly allowedCidrs: readonly string[];
  readonly disabled: ReadonlySet<GatewayAgent>;
}

export class AgentGatewayConfigError extends Error {
  public constructor(public readonly variable: string) {
    super(`AGENT_GATEWAY_CONFIG_INVALID:${variable}`);
    this.name = 'AgentGatewayConfigError';
  }
}

const CIDR =
  /^(?:\d{1,3}(?:\.\d{1,3}){3}\/(?:[0-9]|[12][0-9]|3[0-2])|[0-9a-f:]+\/(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))$/iu;

const isAgent = (value: unknown): value is BuiltinGatewayAgent =>
  typeof value === 'string' && (AGENT_GATEWAY_AGENTS as readonly string[]).includes(value);

/** Mismo sujeto que el login interactivo de N15: una sola identidad por agente en la auditoría. */
export function agentSubjectOf(agent: string): string {
  const key = createHash('sha256')
    .update(`b89-soc-agent:${agent}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
  return `${AGENT_SUBJECT_PREFIX}${key}`;
}

const SUBJECT_TO_AGENT: ReadonlyMap<string, BuiltinGatewayAgent> = new Map(
  AGENT_GATEWAY_AGENTS.map((agent) => [agentSubjectOf(agent), agent]),
);

/** Solo agentes de fábrica; los del registro se resuelven con `AgentRegistry.agentOfSubject`. */
export function agentOfSubject(subjectId: string): BuiltinGatewayAgent | undefined {
  return SUBJECT_TO_AGENT.get(subjectId);
}

type Environment = Readonly<Record<string, string | undefined>>;

export const DISABLED_AGENT_GATEWAY: AgentGatewayConfig = Object.freeze({
  enabled: false,
  clients: [],
  allowedCidrs: [],
  disabled: new Set<GatewayAgent>(),
});

export function loadAgentGatewayConfig(environment: Environment, registryAvailable = false): AgentGatewayConfig {
  const flag = environment['B89_AGENT_GATEWAY_ENABLED']?.trim();
  if (flag === undefined || flag === '' || flag === 'false') return DISABLED_AGENT_GATEWAY;
  if (flag !== 'true') throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_ENABLED');

  const rawClients = environment['B89_AGENT_GATEWAY_CLIENTS']?.trim();
  if (!rawClients && !registryAvailable) throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_CLIENTS');
  let parsed: unknown;
  try {
    parsed = rawClients ? JSON.parse(rawClients) : {clients:[]};
  } catch {
    throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_CLIENTS');
  }
  const list = (parsed as { clients?: unknown } | null)?.clients;
  if (!Array.isArray(list) || (!registryAvailable && list.length === 0) || list.length > AGENT_GATEWAY_AGENTS.length) {
    throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_CLIENTS');
  }
  const clients = list.map((entry): AgentGatewayClient => {
    const agent = (entry as { agent?: unknown }).agent;
    const hashText = (entry as { secretHash?: unknown }).secretHash;
    const secretHash = typeof hashText === 'string' ? parseScryptHash(hashText) : undefined;
    if (!isAgent(agent) || !secretHash)
      throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_CLIENTS');
    return Object.freeze({ agent, secretHash });
  });
  if (new Set(clients.map((client) => client.agent)).size !== clients.length) {
    throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_CLIENTS');
  }

  // Una sola red de agentes: sin rango propio, la pasarela usa el del login de agentes (N15).
  const cidrSource =
    environment['B89_AGENT_GATEWAY_ALLOWED_CIDRS']?.trim() ||
    environment['B89_SOC_AGENT_ALLOWED_CIDRS']?.trim() ||
    '';
  const allowedCidrs = cidrSource
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    allowedCidrs.length === 0 ||
    allowedCidrs.some((cidr) => !CIDR.test(cidr) || cidr.endsWith('/0'))
  ) {
    throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_ALLOWED_CIDRS');
  }

  const disabled = parseDisabledAgents(environment);
  return Object.freeze({ enabled: true, clients: Object.freeze(clients), allowedCidrs, disabled });
}

/**
 * Interruptor por agente (`B89_AGENT_GATEWAY_DISABLED`, p. ej. `dot@b89.io`): un agente apagado no
 * obtiene token en la pasarela NI trabaja en el piloto autónomo. Un solo interruptor para detenerlo.
 */
export function parseDisabledAgents(environment: Environment): ReadonlySet<GatewayAgent> {
  const disabled = new Set<GatewayAgent>();
  for (const value of (environment['B89_AGENT_GATEWAY_DISABLED'] ?? '').split(',')) {
    const agent = value.trim().toLowerCase();
    if (!agent) continue;
    if (!isAgent(agent)) throw new AgentGatewayConfigError('B89_AGENT_GATEWAY_DISABLED');
    disabled.add(agent);
  }
  return disabled;
}
