/**
 * Registro y administración de cuentas de agente (N21, docs/soc-learning/36 §Registro): agentes del
 * entorno, crear/rotar/deshabilitar/cambiar carril/borrar, secreto mostrado una sola vez, Secrets
 * Manager primero y fail-closed, ventana de gracia, rotación automática con arriendo, revocación de
 * sesiones, auditoría sin secretos y la pasarela emitiendo tokens contra el registro.
 */

import { describe, expect, it } from 'vitest';

import { capabilitiesForRoles, InMemorySessionStore, openSession, type RequestOrigin } from '@b89/access';
import { InMemoryAuditStore } from '@b89/audit';
import { KNOWN_B89_VARIABLES } from '@b89/configuration';

import { hashDemoAdminPassword } from '../src/access/demo-admin-credentials.js';
import { AgentAccountAdministration, AGENT_ACCOUNT_POLICY } from '../src/agents/agent-accounts.js';
import { AgentAccountsController } from '../src/agents/agent-accounts.controller.js';
import { AgentGateway, agentSubjectOf } from '../src/agents/agent-gateway.js';
import { loadAgentGatewayConfig, type AgentGatewayConfig } from '../src/agents/agent-gateway-config.js';
import { builtinAutopilotRoster } from '../src/agents/agent-autopilot.js';
import { agentPlaybook } from '../src/agents/agent-playbooks.js';
import { AgentRateLimiter } from '../src/agents/agent-rate-limit.js';
import {
  agentSecretName,
  AgentRegistry,
  InMemoryAgentAccountStore,
  type AgentAccountRecord,
} from '../src/agents/agent-registry.js';
import { AgentSecretRotator, loadAgentSecretRotationConfig } from '../src/agents/agent-secret-rotation.js';
import {
  AgentSecretVaultError,
  AwsAgentSecretVault,
  type AgentSecretVault,
  type AgentSecretWrite,
  type AgentSecretWriteResult,
} from '../src/agents/agent-secret-vault.js';
import { ApiError } from '../src/http/api-error.js';
import { sessionCapabilities, type SecOpsRuntime } from '../src/runtime/secops-runtime.js';

const T = 't1';
const AGENT_IP = '198.51.100.7';
const GROK_SECRET = 'grok-machine-secret-0123456789abcdef';
const origin = (ip: string): RequestOrigin => ({ remoteAddress: ip });
const fastHash = (secret: string) => hashDemoAdminPassword(secret, { logN: 15 });

let grokHash: string | undefined;

async function gatewayConfig(): Promise<AgentGatewayConfig> {
  grokHash ??= await fastHash(GROK_SECRET);
  return loadAgentGatewayConfig({
    B89_AGENT_GATEWAY_ENABLED: 'true',
    B89_AGENT_GATEWAY_CLIENTS: JSON.stringify({ clients: [{ agent: 'grok@b89.io', secretHash: grokHash }] }),
    B89_AGENT_GATEWAY_ALLOWED_CIDRS: '198.51.100.0/24',
  });
}

class FakeVault implements AgentSecretVault {
  public readonly values = new Map<string, string>();
  public readonly writes: AgentSecretWrite[] = [];
  public readonly rollbacks: string[] = [];
  public readonly retired: Array<{ name: string; days: number }> = [];
  public failWith: AgentSecretVaultError | undefined;
  private version = 0;

  public async put(input: AgentSecretWrite): Promise<AgentSecretWriteResult> {
    if (this.failWith) throw this.failWith;
    const created = !this.values.has(input.name);
    const previousVersionId = created ? undefined : `v${this.version}`;
    this.version += 1;
    this.values.set(input.name, JSON.stringify({ client_id: input.agentId, client_secret: input.clientSecret }));
    this.writes.push(input);
    return {
      arn: `arn:aws:secretsmanager:us-east-1:111122223333:secret:${input.name}-AbCdEf`,
      versionId: `v${this.version}`,
      ...(previousVersionId ? { previousVersionId } : {}),
      created,
    };
  }

  public async rollback(name: string): Promise<void> {
    this.rollbacks.push(name);
  }

  public async retire(name: string, days: number): Promise<void> {
    this.retired.push({ name, days });
  }
}

/** Store que falla las actualizaciones (base caída después de escribir en Secrets Manager). */
class FailingUpdateStore extends InMemoryAgentAccountStore {
  public failUpdates = false;
  public override async update(row: AgentAccountRecord, expectedRevision: number): Promise<boolean> {
    if (this.failUpdates) throw new Error('db down');
    return super.update(row, expectedRevision);
  }
}

async function world(options: { configured?: boolean } = {}) {
  const clock = { now: new Date('2026-12-21T12:00:00Z') };
  const config = options.configured === false ? loadAgentGatewayConfig({}) : await gatewayConfig();
  const store = new FailingUpdateStore();
  const registry = new AgentRegistry({ config, store, now: () => clock.now });
  const sessions = new InMemorySessionStore();
  const audit = new InMemoryAuditStore();
  const vault = new FakeVault();
  const runtimeLike = { tenantId: T, sessions, audit, now: () => clock.now };
  const accounts = new AgentAccountAdministration(registry, vault, runtimeLike, AGENT_ACCOUNT_POLICY, fastHash);
  const gatewayRuntime = {
    ...runtimeLike,
    agentRegistry: registry,
    networkPolicy: { allowedCidrs: ['10.0.0.0/8'], trustedProxyCidrs: [] },
    async resolveActor(sessionId: string | undefined) {
      const session = sessionId ? await sessions.byId(sessionId) : undefined;
      if (!session) return { ok: false as const, reason: 'AUTH_REQUIRED' as const };
      if (session.state !== 'active') return { ok: false as const, reason: 'SESSION_EXPIRED' as const };
      return {
        ok: true as const,
        session,
        actor: {
          subjectId: session.subjectId,
          tenantId: session.tenantId,
          sessionId: session.id,
          capabilities: session.capabilities,
          roles: session.roles,
        },
      };
    },
  };
  const gateway = new AgentGateway(config, gatewayRuntime as never, new AgentRateLimiter({ log: () => undefined }));
  const admin = { subjectId: 'owner-1', tenantId: T, sessionId: 's1', type: 'user' as const };
  return { clock, config, store, registry, sessions, audit, vault, accounts, gateway, admin };
}

type World = Awaited<ReturnType<typeof world>>;

const token = (w: World, clientId: string, clientSecret: string) =>
  w.gateway.issueToken({ clientId, clientSecret }, origin(AGENT_IP), 'c-token');

async function auditText(w: World): Promise<string> {
  const events = await w.audit.range(T, 0n, 10_000);
  return JSON.stringify(events, (_key, value: unknown) => (typeof value === 'bigint' ? value.toString() : value));
}

describe('registro de agentes: entorno + base', () => {
  it('los agentes del entorno funcionan sin base y se importan al registro sin perderse', async () => {
    const w = await world();
    expect(w.registry.find('grok@b89.io')?.persisted).toBe(false);
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(true);
    expect(await w.registry.seed()).toBe(1);
    expect(await w.registry.seed()).toBe(0);
    const grok = w.registry.find('grok@b89.io')!;
    // N21: el entorno siembra a Grok, Duet y Dot como analistas completos.
    expect(grok).toMatchObject({ persisted: true, lane: 'full', source: 'env', secretName: 'b89-secops/agent-gateway/grok' });
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(true);
  });

  it('la base manda sobre el entorno y una base caída deja servir la última instantánea', async () => {
    const w = await world();
    await w.registry.seed();
    const disabled = await w.accounts.setEnabled('grok@b89.io', false, 0, 'prueba de precedencia', w.admin, 'c1');
    expect(disabled.ok).toBe(true);
    const reloaded = new AgentRegistry({ config: w.config, store: w.store, now: () => w.clock.now });
    await reloaded.refresh();
    expect(reloaded.isActive('grok@b89.io')).toBe(false);
    const broken = new AgentRegistry({
      config: w.config,
      store: { ...w.store, list: () => Promise.reject(new Error('down')) } as never,
      now: () => w.clock.now,
    });
    await broken.refresh();
    expect(broken.healthy).toBe(false);
    expect(broken.isActive('grok@b89.io')).toBe(true);
  });

  it('el nombre del secreto sigue el formato existente y los ids se validan', () => {
    expect(agentSecretName('nova@b89.io')).toBe('b89-secops/agent-gateway/nova');
    expect(() => agentSecretName('nova@evil.io')).toThrow('AGENT_ID_INVALID');
  });
});

describe('crear, rotar, deshabilitar, carril y baja', () => {
  it('crea un agente: Secrets Manager primero, secreto una sola vez, la pasarela lo acepta', async () => {
    const w = await world();
    const created = await w.accounts.create(
      { agentId: 'Nova@B89.io', displayName: 'Nova', lane: 'l1_p3p4' },
      w.admin,
      'c-create',
    );
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    expect(created.credential.clientId).toBe('nova@b89.io');
    expect(created.credential.clientSecret).toMatch(/^b89ag_[A-Za-z0-9_-]{43}$/u);
    expect(created.credential.secretName).toBe('b89-secops/agent-gateway/nova');
    expect(JSON.parse(w.vault.values.get('b89-secops/agent-gateway/nova')!)).toEqual({
      client_id: 'nova@b89.io',
      client_secret: created.credential.clientSecret,
    });
    // B89 guarda solo el hash.
    const row = (await w.store.list()).find((entry) => entry.agentId === 'nova@b89.io')!;
    expect(row.secretHash.startsWith('$scrypt$')).toBe(true);
    expect(JSON.stringify(row)).not.toContain(created.credential.clientSecret);
    const issued = await token(w, 'nova@b89.io', created.credential.clientSecret);
    expect(issued.ok).toBe(true);
    const resolved = await w.gateway.resolve(`Bearer ${issued.ok ? issued.accessToken : ''}`, origin(AGENT_IP));
    expect(resolved.ok && resolved.lane.kind).toBe('l1_p3p4');
    const text = await auditText(w);
    expect(text).toContain('agent.account.created');
    expect(text).not.toContain(created.credential.clientSecret);
    expect(text).not.toContain(row.secretHash);
  });

  it('Secrets Manager caído o sin permiso: no se crea el agente ni cambia el hash', async () => {
    const w = await world();
    w.vault.failWith = new AgentSecretVaultError('SECRET_STORE_DENIED', 'AccessDeniedException');
    const created = await w.accounts.create({ agentId: 'nova@b89.io', displayName: 'Nova', lane: 'hygiene' }, w.admin, 'c');
    expect(created).toEqual({ ok: false, code: 'SECRET_STORE_DENIED' });
    expect(w.registry.find('nova@b89.io')).toBeUndefined();
    expect((await w.store.list()).length).toBe(0);
    const rotated = await w.accounts.rotate('grok@b89.io', { mode: 'immediate' }, w.admin, 'c');
    expect(rotated).toEqual({ ok: false, code: 'SECRET_STORE_DENIED' });
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(true);
    expect(await auditText(w)).toContain('AccessDeniedException');
  });

  it('si B89 no puede guardar el hash tras escribir el secreto, se deshace la versión', async () => {
    const w = await world();
    await w.registry.seed();
    w.store.failUpdates = true;
    const rotated = await w.accounts.rotate('grok@b89.io', { mode: 'immediate', expectedRevision: 0 }, w.admin, 'c');
    expect(rotated).toEqual({ ok: false, code: 'REGISTRY_UNAVAILABLE' });
    expect(w.vault.rollbacks).toEqual(['b89-secops/agent-gateway/grok']);
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(true);
  });

  it('rotación manual inmediata: el anterior deja de valer y se cortan las sesiones', async () => {
    const w = await world();
    const before = await token(w, 'grok@b89.io', GROK_SECRET);
    expect(before.ok).toBe(true);
    const rotated = await w.accounts.rotate('grok@b89.io', { mode: 'immediate', expectedRevision: 0 }, w.admin, 'c');
    expect(rotated.ok).toBe(true);
    if (!rotated.ok || !before.ok) return;
    expect(rotated.revokedSessions).toBe(1);
    expect((await w.gateway.resolve(`Bearer ${before.accessToken}`, origin(AGENT_IP))).ok).toBe(false);
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(false);
    expect((await token(w, 'grok@b89.io', rotated.credential.clientSecret)).ok).toBe(true);
    // Revisión vieja: conflicto, sin escribir en Secrets Manager.
    const writes = w.vault.writes.length;
    expect(await w.accounts.rotate('grok@b89.io', { mode: 'immediate', expectedRevision: 0 }, w.admin, 'c')).toEqual({
      ok: false,
      code: 'STATE_CONFLICT',
    });
    expect(w.vault.writes.length).toBe(writes);
  });

  it('rotación con gracia: el anterior vale 15 minutos más y después no', async () => {
    const w = await world();
    const rotated = await w.accounts.rotate('grok@b89.io', { mode: 'graceful' }, w.admin, 'c');
    expect(rotated.ok).toBe(true);
    if (!rotated.ok) return;
    expect(rotated.revokedSessions).toBe(0);
    expect(await w.registry.verify('grok@b89.io', GROK_SECRET)).toBe(true);
    expect(await w.registry.verify('grok@b89.io', rotated.credential.clientSecret)).toBe(true);
    w.clock.now = new Date(w.clock.now.getTime() + 16 * 60_000);
    expect(await w.registry.verify('grok@b89.io', GROK_SECRET)).toBe(false);
    expect(await w.registry.verify('grok@b89.io', rotated.credential.clientSecret)).toBe(true);
  });

  it('deshabilitar corta tokens y sesiones al instante; habilitar lo devuelve', async () => {
    const w = await world();
    const issued = await token(w, 'grok@b89.io', GROK_SECRET);
    const disabled = await w.accounts.setEnabled('grok@b89.io', false, 0, 'incidente con el agente', w.admin, 'c');
    expect(disabled.ok && disabled.revokedSessions).toBe(1);
    expect(await token(w, 'grok@b89.io', GROK_SECRET)).toMatchObject({ ok: false, reason: 'AGENT_DISABLED' });
    expect((await w.gateway.resolve(`Bearer ${issued.ok ? issued.accessToken : ''}`, origin(AGENT_IP))).ok).toBe(false);
    expect(w.registry.subjectBlocked(agentSubjectOf('grok@b89.io'))).toBe(true);
    expect((await w.accounts.setEnabled('grok@b89.io', true, 1, 'incidente resuelto ya', w.admin, 'c')).ok).toBe(true);
    expect((await token(w, 'grok@b89.io', GROK_SECRET)).ok).toBe(true);
  });

  it('cambiar el carril rige en la próxima llamada sin nuevo token', async () => {
    const w = await world();
    const issued = await token(w, 'grok@b89.io', GROK_SECRET);
    const updated = await w.accounts.update('grok@b89.io', { lane: 'hygiene', rotationDays: 7 }, 0, w.admin, 'c');
    expect(updated.ok).toBe(true);
    const resolved = await w.gateway.resolve(`Bearer ${issued.ok ? issued.accessToken : ''}`, origin(AGENT_IP));
    expect(resolved.ok && resolved.lane).toMatchObject({ kind: 'hygiene', canEscalate: false });
    expect(await w.accounts.update('grok@b89.io', { lane: 'jefe' }, 1, w.admin, 'c')).toEqual({
      ok: false,
      code: 'AGENT_LANE_INVALID',
    });
    expect((await w.accounts.update('grok@b89.io', { lane: 'auditor' }, 1, w.admin, 'c')).ok).toBe(true);
    expect(w.registry.laneOf('grok@b89.io')).toMatchObject({ closeReasons: [], canEscalate: false });
  });

  it('baja lógica: id no reutilizable, sesiones cortadas y secreto agendado con recuperación', async () => {
    const w = await world();
    const created = await w.accounts.create({ agentId: 'nova@b89.io', displayName: 'Nova', lane: 'hygiene' }, w.admin, 'c');
    if (!created.ok) throw new Error('create');
    await token(w, 'nova@b89.io', created.credential.clientSecret);
    const removed = await w.accounts.remove('nova@b89.io', 0, 'agente retirado del piloto', w.admin, 'c');
    expect(removed).toMatchObject({ ok: true, revokedSessions: 1, secretRetired: true });
    expect(w.vault.retired).toEqual([{ name: 'b89-secops/agent-gateway/nova', days: 30 }]);
    expect((await token(w, 'nova@b89.io', created.credential.clientSecret)).ok).toBe(false);
    expect(await w.accounts.create({ agentId: 'nova@b89.io', displayName: 'Nova 2', lane: 'hygiene' }, w.admin, 'c')).toEqual({
      ok: false,
      code: 'AGENT_ID_TAKEN',
    });
  });

  it('valida id, nombre, carril y el tope de 20 agentes', async () => {
    const w = await world({ configured: false });
    const bad = [
      { agentId: 'nova@gmail.com', displayName: 'Nova', lane: 'hygiene' },
      { agentId: 'nova@b89.io', displayName: '<script>', lane: 'hygiene' },
      { agentId: 'nova@b89.io', displayName: 'Nova', lane: 'root' },
    ];
    expect(await Promise.all(bad.map((input) => w.accounts.create(input, w.admin, 'c')))).toEqual([
      { ok: false, code: 'AGENT_ID_INVALID' },
      { ok: false, code: 'AGENT_NAME_INVALID' },
      { ok: false, code: 'AGENT_LANE_INVALID' },
    ]);
    const limited = new AgentAccountAdministration(
      w.registry,
      w.vault,
      { tenantId: T, sessions: w.sessions, audit: w.audit, now: () => w.clock.now },
      { ...AGENT_ACCOUNT_POLICY, maxAgents: 2 },
      fastHash,
    );
    expect((await limited.create({ agentId: 'a1@b89.io', displayName: 'A1', lane: 'hygiene' }, w.admin, 'c')).ok).toBe(true);
    expect((await limited.create({ agentId: 'a2@b89.io', displayName: 'A2', lane: 'hygiene' }, w.admin, 'c')).ok).toBe(true);
    expect(await limited.create({ agentId: 'a3@b89.io', displayName: 'A3', lane: 'hygiene' }, w.admin, 'c')).toEqual({
      ok: false,
      code: 'AGENT_LIMIT_REACHED',
    });
  });
});

describe('rotación automática', () => {
  it('rota en modo gracia lo vencido, una sola vez aunque haya dos procesos', async () => {
    const w = await world();
    await w.registry.seed();
    const a = new AgentSecretRotator(w.registry, w.accounts, T, () => w.clock.now);
    const b = new AgentSecretRotator(w.registry, w.accounts, T, () => w.clock.now);
    expect((await a.runPass()).due).toBe(0);
    w.clock.now = new Date(w.clock.now.getTime() + 31 * 86_400_000);
    const [first, second] = await Promise.all([a.runPass(), b.runPass()]);
    expect(first.rotated + second.rotated).toBe(1);
    expect(w.vault.writes.length).toBe(1);
    // Gracia: el secreto anterior sigue valiendo durante la rotación.
    expect(await w.registry.verify('grok@b89.io', GROK_SECRET)).toBe(true);
    const text = await auditText(w);
    expect(text).toContain('"automatic":true');
    expect(text).not.toContain(w.vault.writes[0]!.clientSecret);
  });

  it('0 días apaga la rotación de un agente; la configuración es fail-closed', async () => {
    const w = await world();
    await w.registry.seed();
    await w.accounts.update('grok@b89.io', { rotationDays: 0 }, 0, w.admin, 'c');
    w.clock.now = new Date(w.clock.now.getTime() + 400 * 86_400_000);
    expect((await new AgentSecretRotator(w.registry, w.accounts, T, () => w.clock.now).runPass()).due).toBe(0);
    expect(loadAgentSecretRotationConfig({})).toEqual({ defaultRotationDays: 30, graceMinutes: 15, region: 'us-east-1' });
    expect(() => loadAgentSecretRotationConfig({ B89_AGENT_SECRET_ROTATION_DAYS: 'nunca' })).toThrow();
    expect(() => loadAgentSecretRotationConfig({ B89_AGENT_SECRETS_REGION: 'mars' })).toThrow();
    for (const name of ['B89_AGENT_SECRET_ROTATION_DAYS', 'B89_AGENT_SECRET_GRACE_MINUTES', 'B89_AGENT_SECRETS_REGION']) {
      expect(KNOWN_B89_VARIABLES.has(name)).toBe(true);
    }
  });
});

describe('Secrets Manager con el SDK v3 (cliente simulado)', () => {
  function fakeSdk(behaviour: { exists: boolean; deny?: boolean }) {
    const sent: Array<{ name: string; input: Record<string, unknown> }> = [];
    const command = (name: string) =>
      class {
        public readonly name = name;
        public constructor(public readonly input: Record<string, unknown>) {}
      };
    const sdk = {
      SecretsManagerClient: class {
        public async send(cmd: { name: string; input: Record<string, unknown> }) {
          sent.push({ name: cmd.name, input: cmd.input });
          if (behaviour.deny) throw Object.assign(new Error('User: arn:aws:sts::1:assumed-role/x is not authorized'), { name: 'AccessDeniedException' });
          if (cmd.name === 'DescribeSecret') {
            if (!behaviour.exists) throw Object.assign(new Error('nf'), { name: 'ResourceNotFoundException' });
            return { VersionIdsToStages: { old: ['AWSCURRENT'], older: ['AWSPREVIOUS'] } };
          }
          return { ARN: 'arn:aws:secretsmanager:us-east-1:1:secret:b89-secops/agent-gateway/nova-x', VersionId: 'new' };
        }
      },
      DescribeSecretCommand: command('DescribeSecret'),
      CreateSecretCommand: command('CreateSecret'),
      PutSecretValueCommand: command('PutSecretValue'),
      UpdateSecretVersionStageCommand: command('UpdateSecretVersionStage'),
      TagResourceCommand: command('TagResource'),
      DeleteSecretCommand: command('DeleteSecret'),
    };
    return { sent, vault: new AwsAgentSecretVault('us-east-1', async () => sdk as never) };
  }
  const input = { name: 'b89-secops/agent-gateway/nova', agentId: 'nova@b89.io', clientSecret: 'b89ag_x' };

  it('crea el secreto si no existe, con el formato de siempre y etiquetas', async () => {
    const { sent, vault } = fakeSdk({ exists: false });
    const result = await vault.put(input);
    expect(result.created).toBe(true);
    expect(sent.map((call) => call.name)).toEqual(['DescribeSecret', 'CreateSecret']);
    expect(JSON.parse(sent[1]!.input['SecretString'] as string)).toEqual({ client_id: 'nova@b89.io', client_secret: 'b89ag_x' });
    expect(JSON.stringify(sent[1]!.input['Tags'])).toContain('b89:managed-by');
  });

  it('pone una versión nueva si existe y deshace moviendo AWSCURRENT a la anterior', async () => {
    const { sent, vault } = fakeSdk({ exists: true });
    const result = await vault.put(input);
    expect(result).toMatchObject({ created: false, previousVersionId: 'old', versionId: 'new' });
    await vault.rollback(input.name, result);
    expect(sent.at(-1)).toEqual({
      name: 'UpdateSecretVersionStage',
      input: { SecretId: input.name, VersionStage: 'AWSCURRENT', MoveToVersionId: 'old', RemoveFromVersionId: 'new' },
    });
    await vault.retire(input.name, 30);
    expect(sent.slice(-2).map((call) => call.name)).toEqual(['TagResource', 'DeleteSecret']);
    expect(sent.at(-1)!.input).toEqual({ SecretId: input.name, RecoveryWindowInDays: 30 });
  });

  it('sin permiso falla cerrado con el nombre del error, sin el mensaje de AWS', async () => {
    const { vault } = fakeSdk({ exists: true, deny: true });
    const error = await vault.put(input).catch((failure: unknown) => failure);
    expect(error).toBeInstanceOf(AgentSecretVaultError);
    expect(error).toMatchObject({ code: 'SECRET_STORE_DENIED', awsError: 'AccessDeniedException' });
    expect(String((error as Error).message)).not.toContain('assumed-role');
  });
});

describe('piloto autónomo con el registro', () => {
  it('el carril de higiene lo toma el agente que la consola puso en ese carril', async () => {
    const w = await world();
    const created = await w.accounts.create({ agentId: 'sweep@b89.io', displayName: 'Sweep', lane: 'hygiene' }, w.admin, 'c');
    expect(created.ok).toBe(true);
    expect(w.registry.pick(['hygiene'])).toBe('sweep@b89.io');
    expect(w.registry.pick(['l2_p1p2', 'l1_p3p4'])).toBe('grok@b89.io');
    await w.accounts.setEnabled('grok@b89.io', false, 0, 'pausa de mantenimiento', w.admin, 'c');
    expect(w.registry.pick(['l2_p1p2', 'l1_p3p4'])).toBeUndefined();
    // Sin registro, los tres agentes de fábrica con su carril fijo.
    const builtin = builtinAutopilotRoster(new Set(['dot@b89.io']));
    expect(builtin.pick(['hygiene'])).toBeUndefined();
    expect(builtin.pick(['l1_p3p4'])).toBe('duet@b89.io');
  });
});

describe('manual del agente según su carril', () => {
  it('conserva el texto de fábrica y usa el del carril si la consola lo cambió', () => {
    expect(agentPlaybook('grok@b89.io', { lane: 'l2_p1p2' })).toContain('Grok, L1 principal');
    expect(agentPlaybook('grok@b89.io')).toContain('Rol: analista SOC completo');
    const reviewer = agentPlaybook('grok@b89.io', { lane: 'auditor' });
    expect(reviewer).toContain('Rol: auditor');
    // El revisor no recibe el flujo de la cola: no tiene esas herramientas.
    expect(reviewer).not.toContain('list_investigations');
    expect(agentPlaybook('nova@b89.io', { lane: 'hygiene' })).toContain('higiene del atraso');
  });
});

describe('API /api/admin/agents', () => {
  async function api(options: { capabilities: readonly string[]; sessionAgeMs?: number; csrf?: boolean; roles?: string[] }) {
    const w = await world();
    const now = w.clock.now;
    const runtime = {
      now: () => w.clock.now,
      audit: w.audit,
      agentRegistry: w.registry,
      agentAccounts: w.accounts,
      agentGateway: w.config,
      csrfTokenFor: () => 'csrf-ok',
      resolveActor: () =>
        Promise.resolve({
          ok: true,
          actor: {
            subjectId: 'owner-1',
            tenantId: T,
            sessionId: 's1',
            capabilities: new Set(options.capabilities),
            roles: options.roles ?? [],
          },
          session: { id: 's1', createdAt: new Date(now.getTime() - (options.sessionAgeMs ?? 60_000)) },
        }),
    } as unknown as SecOpsRuntime;
    const request = {
      ip: '10.0.0.1',
      headers: { cookie: 'b89_session=s1', ...(options.csrf === false ? {} : { 'x-csrf-token': 'csrf-ok' }) },
    };
    return { ...w, controller: new AgentAccountsController(runtime), request };
  }
  const code = async (promise: Promise<unknown>) => {
    try {
      await promise;
      return 'OK';
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      const body = error.getResponse() as { code: string; fields?: string[] };
      return [body.code, ...(body.fields ?? [])].join(':');
    }
  };
  const MANAGE = ['agents.read', 'agents.manage'];

  it('solo el administrador de plataforma ve y administra agentes', () => {
    expect(capabilitiesForRoles(['b89.platform.admin']).has('agents.manage')).toBe(true);
    expect(capabilitiesForRoles(['b89.platform.admin']).has('agents.read')).toBe(true);
    for (const role of ['b89.soc.lead', 'b89.soc.analyst', 'b89.auditor']) {
      expect(capabilitiesForRoles([role]).has('agents.manage')).toBe(false);
    }
  });

  it('lista sin material secreto, con conexión MCP, carriles y nombre del secreto', async () => {
    const a = await api({ capabilities: MANAGE });
    const listed = await a.controller.list(a.request as never);
    expect(listed.canManage).toBe(true);
    expect(listed.gateway).toMatchObject({ tokenPath: '/api/agents/oauth/token', mcpPath: '/api/agents/mcp' });
    expect(listed.lanes.map((lane) => lane.id)).toEqual(['full', 'l2_p1p2', 'l1_p3p4', 'hygiene', 'lectura', 'auditor']);
    expect(listed.defaultLane).toBe('full');
    expect(listed.lanes.find((lane) => lane.id === 'full')?.label).toBe(
      'Analista completo — puede hacer todo menos administrar agentes y roles',
    );
    expect(listed.lanes.find((lane) => lane.id === 'auditor')?.label).toBe(
      'Auditor — solo aprueba el aprendizaje',
    );
    expect(listed.items).toHaveLength(1);
    expect(listed.items[0]).toMatchObject({ agentId: 'grok@b89.io', state: 'active', secretName: 'b89-secops/agent-gateway/grok' });
    const text = JSON.stringify(listed);
    expect(text).not.toContain('$scrypt$');
    expect(text).not.toMatch(/secretHash|clientSecret/u);
  });

  it('crear devuelve el secreto una vez; listar después ya no lo trae', async () => {
    const a = await api({ capabilities: MANAGE });
    const created = await a.controller.create(a.request as never, { agentId: 'nova@b89.io', displayName: 'Nova', lane: 'auditor' });
    expect(created.credential.clientSecret).toMatch(/^b89ag_/u);
    expect(created.agent).toMatchObject({ lane: 'auditor', state: 'active', secretArn: expect.stringContaining('agent-gateway/nova') });
    const listed = JSON.stringify(await a.controller.list(a.request as never));
    expect(listed).toContain('nova@b89.io');
    expect(listed).not.toContain(created.credential.clientSecret);
  });

  it('N21: un agente analista completo no ve ni administra agentes (no se autoeleva)', async () => {
    const full = [...sessionCapabilities(agentSubjectOf('grok@b89.io'), ['b89.agent.full'])];
    expect(full).not.toContain('agents.manage');
    const agent = await api({ capabilities: full, roles: ['b89.agent.full'] });
    expect(await code(agent.controller.list(agent.request as never))).toBe('RESOURCE_UNAVAILABLE');
    expect(await code(agent.controller.create(agent.request as never, { agentId: 'x2@b89.io', displayName: 'X', lane: 'full' }))).toBe('RESOURCE_UNAVAILABLE');
    expect(await code(agent.controller.rotate(agent.request as never, 'grok@b89.io', { expectedRevision: 0 }))).toBe('RESOURCE_UNAVAILABLE');
    expect(agent.vault.writes).toHaveLength(0);
    // Tampoco pide ni aprueba roles ni revoca sesiones ajenas (los controladores exigen esas capabilities).
    for (const capability of ['roles.request', 'roles.approve', 'roles.approve.privileged', 'sessions.revoke'])
      expect(full).not.toContain(capability);
  });

  it('sin capability, sin CSRF o con sesión vieja no se cambia nada', async () => {
    const reader = await api({ capabilities: ['agents.read'] });
    expect(await code(reader.controller.create(reader.request as never, { agentId: 'x1@b89.io', displayName: 'X', lane: 'hygiene' }))).toBe('RESOURCE_UNAVAILABLE');
    const none = await api({ capabilities: [] });
    expect(await code(none.controller.list(none.request as never))).toBe('RESOURCE_UNAVAILABLE');
    const noCsrf = await api({ capabilities: MANAGE, csrf: false });
    expect(await code(noCsrf.controller.rotate(noCsrf.request as never, 'grok@b89.io', { expectedRevision: 0 }))).toBe('REQUEST_NOT_VERIFIED');
    const stale = await api({ capabilities: MANAGE, sessionAgeMs: 2 * 3_600_000 });
    expect(await code(stale.controller.disable(stale.request as never, 'grok@b89.io', { expectedRevision: 0, reason: 'motivo suficiente' }))).toBe('STEP_UP_REQUIRED');
    for (const h of [reader, noCsrf, stale]) expect(h.vault.writes).toHaveLength(0);
    expect(stale.registry.isActive('grok@b89.io')).toBe(true);
  });

  it('errores con campo: motivo, revisión, Secrets Manager y tope', async () => {
    const a = await api({ capabilities: MANAGE });
    expect(await code(a.controller.disable(a.request as never, 'grok@b89.io', { expectedRevision: 0, reason: 'corto' }))).toBe('VALIDATION_FAILED:reason');
    expect(await code(a.controller.rotate(a.request as never, 'grok@b89.io', {}))).toBe('VALIDATION_FAILED:expectedRevision');
    expect(await code(a.controller.rotate(a.request as never, 'ghost@b89.io', { expectedRevision: 0 }))).toBe('RESOURCE_UNAVAILABLE');
    a.vault.failWith = new AgentSecretVaultError('SECRET_STORE_UNAVAILABLE', 'InternalServiceError');
    expect(await code(a.controller.rotate(a.request as never, 'grok@b89.io', { expectedRevision: 0 }))).toBe('DEPENDENCY_DEGRADED:secretsManager');
    expect(await code(a.controller.settings(a.request as never, 'grok@b89.io', { expectedRevision: 0 }))).toContain('VALIDATION_FAILED');
    const changed = await a.controller.settings(a.request as never, 'grok@b89.io', { expectedRevision: 0, lane: 'l1_p3p4' });
    expect(changed.agent).toMatchObject({ lane: 'l1_p3p4', revision: 1 });
  });
});

describe('sesión de agente en el runtime', () => {
  it('la sesión de un agente creado por la consola vale; la de uno deshabilitado no', async () => {
    const w = await world();
    const created = await w.accounts.create({ agentId: 'nova@b89.io', displayName: 'Nova', lane: 'l2_p1p2' }, w.admin, 'c');
    if (!created.ok) throw new Error('create');
    const subject = agentSubjectOf('nova@b89.io');
    expect(w.registry.agentOfSubject(subject)).toBe('nova@b89.io');
    expect(w.registry.isActive('nova@b89.io')).toBe(true);
    const plan = openSession(
      {
        subjectId: subject,
        tenantId: T,
        roles: ['b89.soc.analyst'],
        scopes: [],
        capabilities: new Set(),
        amr: ['agent_client_credentials'],
        authenticationMethod: 'agent',
        clientIp: AGENT_IP,
      } as never,
      [],
      w.clock.now,
    );
    await w.sessions.create(plan.session);
    const disabled = await w.accounts.setEnabled('nova@b89.io', false, 0, 'se pausa el agente', w.admin, 'c');
    expect(disabled.ok && disabled.revokedSessions).toBe(1);
    expect(w.registry.isActive('nova@b89.io')).toBe(false);
  });
});
