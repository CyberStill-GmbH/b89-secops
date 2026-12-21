/**
 * Registro de cuentas de agente de la pasarela MCP (N21, docs/soc-learning/36 §Registro).
 *
 * Fuente de verdad de qué agentes existen, su carril, si están habilitados y el hash de su secreto.
 * La pasarela (token y cada llamada), la validación de sesiones del runtime y el piloto autónomo
 * leen de aquí.
 *
 * - **Entorno + base, la base manda.** `B89_AGENT_GATEWAY_CLIENTS` sigue sembrando a Grok, Duet y
 *   Dot: al arrancar se importan al registro si faltan (`seed`), con su hash y su carril de
 *   fábrica. Una vez importado, el registro manda (una rotación desde la consola no se pierde en el
 *   siguiente deploy). Si la base no responde, el entorno sigue funcionando solo: nunca se pierde
 *   un agente por un deploy.
 * - `B89_AGENT_GATEWAY_DISABLED` sigue siendo el interruptor de emergencia del host: apaga un agente
 *   aunque el registro diga habilitado.
 * - **Caché corta.** Instantánea en memoria que se renueva cada `cacheTtlMs` (5 s) y al instante en
 *   el proceso que hizo el cambio. Otro proceso ve el cambio en ≤ 5 s; mientras tanto las sesiones
 *   del agente ya quedaron revocadas en la base (agent-accounts.ts).
 * - **Ventana de gracia.** Tras una rotación automática, el secreto anterior vale hasta
 *   `previousSecretValidUntil` (15 min) para que un agente que lee Secrets Manager no falle a mitad
 *   de la rotación.
 */

import { randomBytes } from 'node:crypto';

import {
  formatScryptHash,
  hashDemoAdminPassword,
  parseScryptHash,
  verifyScryptPassword,
  type ScryptHash,
} from '../access/demo-admin-credentials.js';
import {
  agentSubjectOf,
  type AgentGatewayConfig,
  type GatewayAgent,
} from './agent-gateway-config.js';
import {
  AGENT_LANE_RULES,
  AGENT_SESSION_ROLE,
  BUILTIN_AGENT_FOCUS,
  BUILTIN_AGENT_LANES,
  BUILTIN_AGENT_NAMES,
  DEFAULT_AGENT_LANE,
  isAgentLaneKind,
  type AgentLaneKind,
  type AgentSessionProfile,
} from './agent-lanes.js';

/** Fila del registro (misma forma que `@b89/database` `AgentAccountRow`). Sin secretos. */
export interface AgentAccountRecord {
  readonly agentId: string;
  readonly displayName: string;
  readonly lane: string;
  readonly enabled: boolean;
  readonly source: 'env' | 'console';
  readonly secretHash: string;
  readonly previousSecretHash: string | null;
  readonly previousSecretValidUntil: Date | null;
  readonly secretCreatedAt: Date;
  readonly secretRotatedAt: Date;
  readonly secretName: string | null;
  readonly secretArn: string | null;
  readonly rotationDays: number | null;
  readonly lastUsedAt: Date | null;
  readonly createdBy: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly deletedAt: Date | null;
  readonly revision: number;
}

export interface AgentAccountStore {
  list(): Promise<readonly AgentAccountRecord[]>;
  insert(row: AgentAccountRecord): Promise<boolean>;
  update(row: AgentAccountRecord, expectedRevision: number): Promise<boolean>;
  touch(agentId: string, at: Date): Promise<void>;
  claimRotation(agentId: string, owner: string, until: Date, now: Date): Promise<boolean>;
  releaseRotation(agentId: string, owner: string): Promise<void>;
  close?(): Promise<void>;
}

/** Store en memoria: pruebas y despliegues sin PostgreSQL. */
export class InMemoryAgentAccountStore implements AgentAccountStore {
  private readonly rows = new Map<string, AgentAccountRecord>();
  private readonly leases = new Map<string, { owner: string; until: Date }>();

  public async list(): Promise<readonly AgentAccountRecord[]> {
    return [...this.rows.values()];
  }

  public async insert(row: AgentAccountRecord): Promise<boolean> {
    if (this.rows.has(row.agentId)) return false;
    this.rows.set(row.agentId, row);
    return true;
  }

  public async update(row: AgentAccountRecord, expectedRevision: number): Promise<boolean> {
    const current = this.rows.get(row.agentId);
    if (!current || current.revision !== expectedRevision) return false;
    this.rows.set(row.agentId, { ...row, lastUsedAt: current.lastUsedAt, revision: expectedRevision + 1 });
    return true;
  }

  public async touch(agentId: string, at: Date): Promise<void> {
    const current = this.rows.get(agentId);
    if (current && (!current.lastUsedAt || current.lastUsedAt < at)) {
      this.rows.set(agentId, { ...current, lastUsedAt: at });
    }
  }

  public async claimRotation(agentId: string, owner: string, until: Date, now: Date): Promise<boolean> {
    if (!this.rows.has(agentId)) return false;
    const lease = this.leases.get(agentId);
    if (lease && lease.until >= now && lease.owner !== owner) return false;
    this.leases.set(agentId, { owner, until });
    return true;
  }

  public async releaseRotation(agentId: string, owner: string): Promise<void> {
    if (this.leases.get(agentId)?.owner === owner) this.leases.delete(agentId);
  }
}

/** Carril efectivo de un agente: reglas duras más el rótulo que ven las notas y la auditoría. */
export interface ResolvedAgentLane {
  readonly kind: AgentLaneKind;
  readonly label: string;
  readonly closeReasons: readonly string[];
  readonly canEscalate: boolean;
  readonly canWriteAlerts: boolean;
  readonly canApproveLearning: boolean;
  /** Perfil de la sesión (N21): rol del token, capacidades y catálogo MCP. */
  readonly profile: AgentSessionProfile;
  /** Único rol que lleva el token del agente (`AGENT_SESSION_ROLE[profile]`). */
  readonly sessionRole: string;
}

/** Entrada de la instantánea: fila más si ya está persistida en el registro. */
export interface AgentRegistryEntry extends AgentAccountRecord {
  /** `false`: agente sembrado por el entorno que aún no se importó a la base. */
  readonly persisted: boolean;
  readonly subjectId: string;
}

export interface AgentRegistryOptions {
  readonly config: AgentGatewayConfig;
  readonly store: AgentAccountStore;
  readonly now: () => Date;
  readonly cacheTtlMs?: number;
  readonly log?: (event: string, detail: Readonly<Record<string, string | number | boolean>>) => void;
}

export const AGENT_REGISTRY_DEFAULTS = Object.freeze({
  cacheTtlMs: 5_000,
  /** Último uso: como mucho una escritura por agente y minuto. */
  touchIntervalMs: 60_000,
  /** Reintento de lectura tras un secreto que no coincide (otro proceso pudo rotar). */
  missRefreshMs: 1_000,
});

const LOCAL_NAME = /^([a-z][a-z0-9-]{1,30})@b89\.io$/u;

/** Nombre del secreto en AWS Secrets Manager: `b89-secops/agent-gateway/<nombre>`. */
export function agentSecretName(agentId: string): string {
  const local = LOCAL_NAME.exec(agentId)?.[1];
  if (!local) throw new Error('AGENT_ID_INVALID');
  return `b89-secops/agent-gateway/${local}`;
}

export function isValidAgentId(value: string): boolean {
  return LOCAL_NAME.test(value);
}

export function laneOfKind(kind: AgentLaneKind, displayName: string): ResolvedAgentLane {
  const rules = AGENT_LANE_RULES[kind];
  return {
    kind,
    label: kind === 'auditor' ? `${displayName} (agente revisor B89)` : `${displayName} (agente B89)`,
    closeReasons: rules.closeReasons,
    canEscalate: rules.canEscalate,
    canWriteAlerts: rules.canWriteAlerts,
    canApproveLearning: rules.canApproveLearning,
    profile: rules.profile,
    sessionRole: AGENT_SESSION_ROLE[rules.profile],
  };
}

export class AgentRegistry {
  private snapshot = new Map<string, AgentRegistryEntry>();
  private bySubject = new Map<string, string>();
  private loadedAt = Number.NEGATIVE_INFINITY;
  private refreshing: Promise<void> | undefined;
  private readonly touched = new Map<string, number>();
  private readonly parsed = new Map<string, ScryptHash | undefined>();
  private dummyHash: Promise<ScryptHash> | undefined;
  private storeHealthy = true;

  public constructor(private readonly options: AgentRegistryOptions) {
    this.rebuild([]);
  }

  public get config(): AgentGatewayConfig {
    return this.options.config;
  }

  public get store(): AgentAccountStore {
    return this.options.store;
  }

  /** `false` si la última lectura de la base falló (la consola lo muestra como degradado). */
  public get healthy(): boolean {
    return this.storeHealthy;
  }

  private now(): Date {
    return this.options.now();
  }

  /** Agentes del entorno como filas no persistidas. */
  private environmentRows(): AgentRegistryEntry[] {
    const at = new Date(0);
    return this.options.config.clients.map((client) => ({
      agentId: client.agent,
      displayName: BUILTIN_AGENT_NAMES[client.agent] ?? client.agent,
      lane: BUILTIN_AGENT_LANES[client.agent] ?? DEFAULT_AGENT_LANE,
      enabled: true,
      source: 'env' as const,
      secretHash: formatScryptHash(client.secretHash),
      previousSecretHash: null,
      previousSecretValidUntil: null,
      secretCreatedAt: at,
      secretRotatedAt: at,
      secretName: agentSecretName(client.agent),
      secretArn: null,
      rotationDays: null,
      lastUsedAt: null,
      createdBy: 'deploy',
      createdAt: at,
      updatedAt: at,
      deletedAt: null,
      revision: 0,
      persisted: false,
      subjectId: agentSubjectOf(client.agent),
    }));
  }

  private rebuild(rows: readonly AgentAccountRecord[]): void {
    const next = new Map<string, AgentRegistryEntry>();
    for (const row of this.environmentRows()) next.set(row.agentId, row);
    for (const row of rows) {
      next.set(row.agentId, { ...row, persisted: true, subjectId: agentSubjectOf(row.agentId) });
    }
    this.snapshot = next;
    this.bySubject = new Map(
      [...next.values()].filter((row) => !row.deletedAt).map((row) => [row.subjectId, row.agentId]),
    );
  }

  /** Importa al registro los agentes del entorno que falten. Idempotente; no pisa la base. */
  public async seed(): Promise<number> {
    const now = this.now();
    let imported = 0;
    for (const row of this.environmentRows()) {
      const { persisted: _persisted, subjectId: _subject, ...record } = row;
      const inserted = await this.options.store.insert({
        ...record,
        secretCreatedAt: now,
        secretRotatedAt: now,
        createdAt: now,
        updatedAt: now,
      });
      if (inserted) imported += 1;
    }
    if (imported > 0) this.log('agent.registry.seeded', { imported });
    await this.refresh();
    return imported;
  }

  public async refresh(): Promise<void> {
    this.refreshing ??= (async () => {
      try {
        const rows = await this.options.store.list();
        this.rebuild(rows);
        this.storeHealthy = true;
      } catch {
        // La instantánea anterior (o el entorno) sigue sirviendo: fail-safe para no perder agentes.
        this.storeHealthy = false;
        this.log('agent.registry.refresh_failed', { code: 'AGENT_REGISTRY_UNAVAILABLE' });
      } finally {
        this.loadedAt = Date.now();
        this.refreshing = undefined;
      }
    })();
    return this.refreshing;
  }

  /** Renueva si la instantánea tiene más de `cacheTtlMs`. Nunca lanza. */
  public async ensureFresh(maxAgeMs = this.options.cacheTtlMs ?? AGENT_REGISTRY_DEFAULTS.cacheTtlMs): Promise<void> {
    if (Date.now() - this.loadedAt > maxAgeMs) await this.refresh();
  }

  /** Aplica en este proceso una fila recién escrita (sin esperar la próxima lectura). */
  public apply(row: AgentAccountRecord): void {
    const rows = [...this.snapshot.values()]
      .filter((entry) => entry.persisted && entry.agentId !== row.agentId)
      .map(({ persisted: _p, subjectId: _s, ...rest }) => rest);
    this.rebuild([...rows, row]);
  }

  /** Todas las cuentas, incluidas las borradas (la consola las oculta). */
  public entries(): readonly AgentRegistryEntry[] {
    return [...this.snapshot.values()];
  }

  public find(agentId: string): AgentRegistryEntry | undefined {
    const entry = this.snapshot.get(agentId);
    return entry && !entry.deletedAt ? entry : undefined;
  }

  public agentOfSubject(subjectId: string): GatewayAgent | undefined {
    return this.bySubject.get(subjectId);
  }

  /** Sujeto de un agente persistido que la consola deshabilitó o borró. */
  public subjectBlocked(subjectId: string): boolean {
    return [...this.snapshot.values()].some(
      (entry) =>
        entry.persisted && entry.subjectId === subjectId && (!entry.enabled || entry.deletedAt !== null),
    );
  }

  /** Habilitado en el registro, no borrado y sin el interruptor de emergencia del host. */
  public isActive(agentId: string): boolean {
    const entry = this.find(agentId);
    return (
      entry !== undefined &&
      entry.enabled &&
      isAgentLaneKind(entry.lane) &&
      !this.options.config.disabled.has(agentId)
    );
  }

  public laneOf(agentId: string): ResolvedAgentLane | undefined {
    const entry = this.find(agentId);
    if (!entry || !isAgentLaneKind(entry.lane)) return undefined;
    return laneOfKind(entry.lane, entry.displayName);
  }

  /**
   * Primer agente activo de los carriles pedidos, en ese orden (el piloto autónomo: P1/P2 primero
   * al carril L2 y si no está al L1, etc.). Entre varios del mismo carril, el más antiguo. Un
   * agente de fábrica en carril `full` (N21) cuenta para el carril de su foco
   * (`BUILTIN_AGENT_FOCUS`: Grok P1/P2, Duet P3/P4, Dot higiene).
   */
  public pick(kinds: readonly AgentLaneKind[]): GatewayAgent | undefined {
    const active = [...this.snapshot.values()]
      .filter((entry) => this.isActive(entry.agentId))
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || a.agentId.localeCompare(b.agentId));
    for (const kind of kinds) {
      const found =
        active.find((entry) => entry.lane === kind) ??
        active.find((entry) => entry.lane === 'full' && BUILTIN_AGENT_FOCUS[entry.agentId] === kind);
      if (found) return found.agentId;
    }
    return undefined;
  }

  private hashOf(text: string | null): ScryptHash | undefined {
    if (!text) return undefined;
    if (!this.parsed.has(text)) this.parsed.set(text, parseScryptHash(text));
    return this.parsed.get(text);
  }

  private dummy(): Promise<ScryptHash> {
    this.dummyHash ??= hashDemoAdminPassword(randomBytes(24).toString('base64url')).then(
      (text) => parseScryptHash(text)!,
    );
    return this.dummyHash;
  }

  private async matches(entry: AgentRegistryEntry | undefined, secret: string): Promise<boolean> {
    const current = this.hashOf(entry?.secretHash ?? null);
    // Siempre se verifica un hash: el tiempo no revela si el cliente existe.
    const currentMatch = await verifyScryptPassword(secret, current ?? (await this.dummy()));
    if (entry && current && currentMatch) return true;
    const previous = this.hashOf(entry?.previousSecretHash ?? null);
    const until = entry?.previousSecretValidUntil;
    if (entry && previous && until && until.getTime() > this.now().getTime()) {
      return verifyScryptPassword(secret, previous);
    }
    return false;
  }

  /**
   * ¿El secreto corresponde a este agente? Acepta el secreto anterior dentro de la ventana de
   * gracia. Si no coincide, vuelve a leer el registro una vez (otro proceso pudo rotar).
   */
  public async verify(agentId: string, secret: string): Promise<boolean> {
    if (await this.matches(this.find(agentId), secret)) return true;
    if (Date.now() - this.loadedAt < AGENT_REGISTRY_DEFAULTS.missRefreshMs) return false;
    await this.refresh();
    const entry = this.find(agentId);
    return entry !== undefined && (await this.matches(entry, secret));
  }

  /** Último uso del agente (emisión de token); como mucho una escritura por minuto. */
  public async touch(agentId: string): Promise<void> {
    const nowMs = Date.now();
    if (nowMs - (this.touched.get(agentId) ?? 0) < AGENT_REGISTRY_DEFAULTS.touchIntervalMs) return;
    this.touched.set(agentId, nowMs);
    if (!this.find(agentId)?.persisted) return;
    await this.options.store.touch(agentId, this.now()).catch(() => undefined);
  }

  private log(event: string, detail: Readonly<Record<string, string | number | boolean>>): void {
    this.options.log?.(event, detail);
  }
}

/** Registro sin base: solo los agentes del entorno (pruebas y procesos sin PostgreSQL). */
export function environmentAgentRegistry(config: AgentGatewayConfig, now: () => Date = () => new Date()): AgentRegistry {
  return new AgentRegistry({ config, store: new InMemoryAgentAccountStore(), now });
}
