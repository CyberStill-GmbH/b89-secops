import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { openSession } from '@b89/access';
import { buildApi } from '../src/bootstrap.js';

// Dedicated, already migrated disposable database with the B89 runtime login.
const url = process.env['B89_TEST_AGENT_DATABASE_URL'];

describe.skipIf(!url)('Registro de agentes por HTTP y PostgreSQL', () => {
  it('aplica permisos, publica skills por nivel y revoca tokens al editar o rotar', async () => {
    const db = new URL(url!);
    const ip = '10.20.5.9';
    const built = await buildApi(
      {
        B89_PROFILE: 'test',
        B89_SOC_PERSISTENCE: 'postgres',
        B89_POSTGRES_HOST: db.hostname,
        B89_POSTGRES_PORT: db.port,
        B89_POSTGRES_DATABASE: db.pathname.slice(1),
        B89_POSTGRES_USERNAME: db.username,
        B89_POSTGRES_PASSWORD: decodeURIComponent(db.password),
        B89_AGENT_GATEWAY_ENABLED: 'true',
        B89_AGENT_GATEWAY_ALLOWED_CIDRS: '10.20.0.0/16',
      },
      () => {},
    );
    try {
      await built.application.init();
      const server = built.application.getHttpAdapter().getInstance();
      const session = async (role: string) => {
        const { session } = openSession(
          {
            subjectId: randomUUID(),
            tenantId: built.runtime.tenantId,
            roles: [role],
            scopes: [],
            capabilities: new Set(),
            amr: ['mfa'],
            clientIp: ip,
          },
          [],
          new Date(),
        );
        await built.runtime.sessions.create(session);
        return {
          cookie: `b89_session=${session.id}`,
          'x-csrf-token': built.runtime.csrfTokenFor(session.id),
        };
      };
      const admin = await session('b89.platform.admin');
      const email = `agent-${randomUUID()}@example.org`;
      const body = { email, name: 'Analista de correo', tier: 'L3' };
      const post = (path: string, payload: object, headers: Record<string, string> = {}) =>
        server.inject({ method: 'POST', url: path, payload, headers, remoteAddress: ip });
      const create = (headers: Record<string, string>) => post('/api/admin/agents', body, headers);
      expect((await create(await session('b89.soc.analyst'))).statusCode).toBe(404);
      expect((await create({ cookie: admin.cookie })).statusCode).toBe(403);
      const created = await create(admin);
      expect(created.statusCode).toBe(201);
      expect(created.headers['cache-control']).toBe('no-store');
      expect((await create(admin)).statusCode).toBe(409);
      const issue = (secret: string) =>
        post('/api/agents/oauth/token', {
          grant_type: 'client_credentials',
          client_id: email,
          client_secret: secret,
        });
      const secret = created.json().clientSecret;
      const issued = await issue(secret);
      expect(issued.statusCode).toBe(200);
      const call = (token: string, method: string, params: object = {}) =>
        post(
          '/api/agents/mcp',
          { jsonrpc: '2.0', id: 1, method, params },
          { authorization: `Bearer ${token}` },
        );
      const token = issued.json().access_token;
      const get = (token: string, id: string) =>
        call(token, 'tools/call', { name: 'get_investigation_skill', arguments: { id } });
      const allowed = await get(token, 'alcance-del-incidente');
      expect(allowed.statusCode).toBe(200);
      expect(allowed.body).toContain('Reconstrucción del incidente');
      const listing = await server.inject({
        method: 'GET',
        url: '/api/admin/agents',
        headers: admin,
        remoteAddress: ip,
      });
      expect(listing.body).not.toContain(secret);
      expect(listing.body).not.toContain('secretHash');
      const update = (payload: object) =>
        post('/api/admin/agents/' + encodeURIComponent(email), payload, admin);
      expect((await update({ operation: 'tier', tier: 'Lectura', revision: 1 })).statusCode).toBe(
        201,
      );
      expect((await call(token, 'tools/list')).statusCode).toBe(401);
      expect((await update({ operation: 'disable', revision: 1 })).statusCode).toBe(409);
      const readToken = (await issue(secret)).json().access_token;
      expect((await get(readToken, 'alcance-del-incidente')).body).toContain('Skill no disponible');
      expect((await get(readToken, 'correlacion-de-eventos')).body).toContain(
        'Correlación de eventos',
      );
      const names = (await call(readToken, 'tools/list'))
        .json()
        .result.tools.map((t: { name: string }) => t.name);
      expect(names).not.toContain('generate_report');
      expect(names).not.toContain('close_alert');
      const rotation = await update({ operation: 'rotate', revision: 2 });
      expect(rotation.statusCode).toBe(201);
      expect((await issue(secret)).statusCode).toBe(401);
      expect((await call(readToken, 'tools/list')).statusCode).toBe(401);
      const nextSecret = rotation.json().clientSecret;
      expect((await issue(nextSecret)).statusCode).toBe(200);
      expect((await update({ operation: 'disable', revision: 3 })).statusCode).toBe(201);
      expect((await issue(nextSecret)).statusCode).toBe(401);
    } finally {
      await built.stop();
    }
  });
});
