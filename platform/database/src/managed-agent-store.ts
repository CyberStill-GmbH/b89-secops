import type { PrismaClient } from '../generated/client/client.js';
import { createDatabaseClient, type DatabaseConnectionOptions } from './client.js';

const profile = {
  email: true,
  subjectId: true,
  name: true,
  tier: true,
  enabled: true,
  revision: true,
} as const;

export class ManagedAgentStore {
  constructor(private readonly client: PrismaClient) {}
  static connect(options: DatabaseConnectionOptions) {
    return new ManagedAgentStore(createDatabaseClient(options));
  }
  close() {
    return this.client.$disconnect();
  }
  byEmail(tenantId: string, email: string) {
    return this.client.managedSocAgent.findUnique({
      where: { tenantId_email: { tenantId, email } },
      select: { ...profile, secretHash: true },
    });
  }
  bySubject(tenantId: string, subjectId: string) {
    return this.client.managedSocAgent.findUnique({
      where: { tenantId_subjectId: { tenantId, subjectId } },
      select: profile,
    });
  }
  list(tenantId: string, after: string) {
    return this.client.managedSocAgent.findMany({
      where: { tenantId, email: { gt: after } },
      orderBy: { email: 'asc' },
      take: 51,
      select: profile,
    });
  }
  async reviewer(tenantId: string, tier: string, pivot: string, disabled: readonly string[] = []) {
    const where = {
      tenantId,
      tier,
      enabled: true,
      ...(disabled.length ? { email: { notIn: [...disabled] } } : {}),
    };
    const args = { orderBy: { subjectId: 'asc' as const }, select: profile };
    return (
      (await this.client.managedSocAgent.findFirst({
        ...args,
        where: { ...where, subjectId: { gte: pivot } },
      })) ?? this.client.managedSocAgent.findFirst({ ...args, where })
    );
  }
  async create(data: {
    tenantId: string;
    email: string;
    name: string;
    subjectId: string;
    tier: string;
    secretHash: string;
  }) {
    return (
      (await this.client.managedSocAgent.createMany({ data: [data], skipDuplicates: true }))
        .count === 1
    );
  }
  async update(
    tenantId: string,
    email: string,
    revision: number,
    change: { tier?: string; enabled?: boolean; secretHash?: string },
  ) {
    return (
      (
        await this.client.managedSocAgent.updateMany({
          where: { tenantId, email, revision },
          data: { ...change, revision: { increment: 1 } },
        })
      ).count === 1
    );
  }
}
