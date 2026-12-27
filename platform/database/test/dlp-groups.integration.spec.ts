/**
 * Políticas DLP por grupo contra PostgreSQL real (docs/32). Se ejecuta con
 * `DLP_TEST_DATABASE_URL`; sin ella se omite (la verificación local sin Docker es
 * `scripts/dlp/verify-groups-pglite.mjs`).
 */
import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PrismaDlpPolicyStore } from '../src/dlp-policy-store.js';

const url = process.env['DLP_TEST_DATABASE_URL'];

describe.skipIf(!url)('distribución de políticas por grupo en PostgreSQL', () => {
  it('aísla el borrador, comprueba el alcance y descarta acuses anteriores al traslado', async () => {
    const store = PrismaDlpPolicyStore.connect({ connectionString: url! });
    const tenant = randomUUID();
    const group = randomUUID();
    const endpoint = randomUUID();
    const token = 'a' + tenant.replaceAll('-', '') + '0'.repeat(31);
    const now = new Date();
    try {
      expect(await store.putPolicy(tenant, { mode: 'base' }, 0, 'admin', now)).toBe(true);
      expect(
        await store.createGroup({
          tenantId: tenant,
          id: group,
          name: 'Finanzas',
          actor: 'admin',
          at: now,
        }),
      ).toBe(true);
      const inherited = (await store.groupPolicy(tenant, group))!;
      const before = (await store.groupDetail(tenant, group))!;
      await store.issueEnrollmentToken({
        id: endpoint,
        tenantId: tenant,
        groupId: group,
        tokenHash: token,
        expiresAt: new Date(now.getTime() + 60000),
        now,
      });
      await store.enrollEndpoint({
        tenantId: tenant,
        tokenHash: token,
        credentialHash: token,
        hostname: 'prueba',
        agentId: '017',
        at: now,
      });
      expect(
        await store.saveGroupDraft({
          tenantId: tenant,
          id: group,
          document: { mode: 'propia' },
          expectedDraftRevision: 0,
        }),
      ).toBe(true);
      expect((await store.effectivePolicy(tenant, endpoint))?.document).toEqual({ mode: 'base' });
      expect(
        await store.publishGroup({
          tenantId: tenant,
          id: group,
          document: { mode: 'propia' },
          expectedRevision: inherited.revision,
          expectedDraftRevision: 1,
          scope: before.scope,
          actor: 'admin',
          at: now,
        }),
      ).toBe(false);
      const scope = (await store.groupDetail(tenant, group))!.scope;
      expect(
        await store.publishGroup({
          tenantId: tenant,
          id: group,
          document: { mode: 'propia' },
          expectedRevision: inherited.revision,
          expectedDraftRevision: 1,
          scope,
          actor: 'admin',
          at: now,
        }),
      ).toBe(true);
      await store.putPolicy(tenant, { mode: 'base2' }, 1, 'admin', now);
      const assigned = (await store.effectivePolicy(tenant, endpoint))!;
      expect(assigned.document).toEqual({ mode: 'propia' });
      expect(
        await store.moveMembers({
          tenantId: tenant,
          groupId: null,
          members: [
            { id: endpoint, revision: 0 },
            { id: randomUUID(), revision: 0 },
          ],
        }),
      ).toBe(false);
      expect(
        await store.moveMembers({
          tenantId: tenant,
          groupId: null,
          members: [{ id: endpoint, revision: 0 }],
        }),
      ).toBe(true);
      const moved = (await store.effectivePolicy(tenant, endpoint))!;
      expect(moved.document).toEqual({ mode: 'base2' });
      expect(moved.revision).toBeGreaterThan(assigned.revision);
      expect(
        await store.acknowledgePolicy({
          tenantId: tenant,
          endpointId: endpoint,
          revision: assigned.revision,
          policyVersion: '1.0.0',
          usbControlStatus: 'disabled',
          usbControlCode: null,
          at: now,
        }),
      ).toBe(false);
      // Un equipo que no confirma la política igual deja dicho por qué no cifra al salir.
      await store.recordEgressProtection({
        tenantId: tenant,
        endpointId: endpoint,
        status: 'error',
        code: 'PROTECT_TOOL_MISSING',
        at: now,
      });
      expect(await store.enrollment({ tenantId: tenant, id: endpoint })).toMatchObject({
        egressProtectionStatus: 'error',
        egressProtectionCode: 'PROTECT_TOOL_MISSING',
        egressProtectionCheckedAt: now,
      });
      expect(await store.groupHistory(tenant, group)).toHaveLength(1);
      // La lista lleva el documento propio para el mapa de políticas de la consola.
      expect(await store.groups(tenant)).toEqual([
        expect.objectContaining({ id: group, inherited: false, document: { mode: 'propia' } }),
      ]);
      expect(await store.groupPolicy(randomUUID(), group)).toBeUndefined();
    } finally {
      await store.close();
    }
  });
});
