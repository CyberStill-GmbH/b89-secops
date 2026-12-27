import { createHash, timingSafeEqual } from 'node:crypto';

import { SOC_AGENT_ACCOUNT_USERNAMES, type SocAgentAccountConfig } from '@b89/configuration';

import {
  parseScryptHash,
  verifyScryptPassword,
  type ScryptHash,
} from './demo-admin-credentials.js';

export const SOC_AGENT_SUBJECT_PREFIX = 'b89-agent:';
export const SOC_AGENT_ROLE = 'b89.soc.analyst';

export interface SocAgentAccount {
  readonly username: (typeof SOC_AGENT_ACCOUNT_USERNAMES)[number];
  readonly subjectId: string;
  readonly displayName: string;
  readonly role: typeof SOC_AGENT_ROLE;
  readonly usernameDigest: Buffer;
  readonly passwordHash: ScryptHash;
}

export type SocAgentAuthentication =
  | { readonly result: 'match'; readonly account: SocAgentAccount }
  | { readonly result: 'mismatch' | 'busy' };

const MAX_CONCURRENT_VERIFICATIONS = 4;

function digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function subjectIdOf(username: string): string {
  const key = digest(`b89-soc-agent:${username}`).toString('hex').slice(0, 16);
  return `${SOC_AGENT_SUBJECT_PREFIX}${key}`;
}

function displayNameOf(username: string): string {
  return username === 'grok@b89.io' ? 'Grok (agente B89)' : 'Duet (agente B89)';
}

export class SocAgentAccountLogin {
  public readonly accounts: readonly SocAgentAccount[];
  #inFlight = 0;

  public constructor(configuredAccounts: readonly SocAgentAccountConfig[]) {
    const accounts = configuredAccounts.map((row) => {
      const passwordHash = parseScryptHash(row.passwordHash.reveal());
      if (!passwordHash) throw new Error('SOC_AGENT_PASSWORD_HASH_INVALID');
      return Object.freeze({
        username: row.username,
        subjectId: subjectIdOf(row.username),
        displayName: displayNameOf(row.username),
        role: SOC_AGENT_ROLE,
        usernameDigest: digest(row.username),
        passwordHash,
      });
    });
    if (
      accounts.length !== SOC_AGENT_ACCOUNT_USERNAMES.length ||
      new Set(accounts.map((account) => account.username)).size !== accounts.length ||
      !SOC_AGENT_ACCOUNT_USERNAMES.every((username) =>
        accounts.some((account) => account.username === username),
      )
    ) {
      throw new Error('SOC_AGENT_ACCOUNT_SET_INVALID');
    }
    this.accounts = Object.freeze(accounts);
  }

  public async authenticate(username: string, password: string): Promise<SocAgentAuthentication> {
    if (this.#inFlight >= MAX_CONCURRENT_VERIFICATIONS) return { result: 'busy' };
    this.#inFlight += 1;
    try {
      const candidate = digest(username.trim().toLowerCase());
      let found: SocAgentAccount | undefined;
      for (const account of this.accounts) {
        const matches = timingSafeEqual(candidate, account.usernameDigest);
        if (matches && found === undefined) found = account;
      }
      const target = found ?? this.accounts[0]!;
      const passwordMatches = await verifyScryptPassword(password, target.passwordHash);
      return found !== undefined && passwordMatches
        ? { result: 'match', account: found }
        : { result: 'mismatch' };
    } finally {
      this.#inFlight -= 1;
    }
  }

  public accountForSubject(subjectId: string): SocAgentAccount | undefined {
    return this.accounts.find((account) => account.subjectId === subjectId);
  }
}
