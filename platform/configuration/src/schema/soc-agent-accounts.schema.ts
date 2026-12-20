import { isIP } from 'node:net';

import { configurationError } from '../configuration.errors.js';
import { SecretValue, type EnvironmentInput } from '../configuration.types.js';
import type { ConfigurationProfile } from '../profiles/index.js';
import type { AccessConfig } from './access.schema.js';

export const SOC_AGENT_ACCOUNT_USERNAMES = Object.freeze(['grok@b89.io', 'duet@b89.io'] as const);
const MAX_CONFIG_BYTES = 4_096;

export interface SocAgentAccountConfig {
  readonly username: (typeof SOC_AGENT_ACCOUNT_USERNAMES)[number];
  readonly passwordHash: SecretValue;
}

export type SocAgentAccountsConfig =
  | { readonly enabled: false }
  | {
      readonly enabled: true;
      readonly accounts: readonly SocAgentAccountConfig[];
      readonly allowedCidrs: readonly string[];
    };

function validAgentCidr(value: string): boolean {
  const separator = value.lastIndexOf('/');
  if (separator < 1) return false;
  const address = value.slice(0, separator);
  const family = isIP(address);
  const prefix = Number(value.slice(separator + 1));
  const minimumPrefix = family === 4 || family === 6 ? 0 : Number.POSITIVE_INFINITY;
  const maximumPrefix = family === 4 ? 32 : family === 6 ? 128 : -1;
  return Number.isInteger(prefix) && prefix >= minimumPrefix && prefix <= maximumPrefix;
}

/**
 * Persistent agent identities are deliberately fixed to two usernames and the analyst role.
 * Their password hashes arrive from the operator deployment flow, never from a browser API.
 */
export function parseSocAgentAccounts(
  environment: EnvironmentInput,
  profile: ConfigurationProfile,
  access: AccessConfig,
): SocAgentAccountsConfig {
  const rawAccounts = environment['B89_SOC_AGENT_ACCOUNTS'];
  const rawCidrs = environment['B89_SOC_AGENT_ALLOWED_CIDRS'];
  if (rawAccounts === undefined || rawAccounts === '') {
    if (rawCidrs !== undefined && rawCidrs !== '') {
      throw configurationError(
        'CONFIG_VALUE_INVALID',
        'B89_SOC_AGENT_ALLOWED_CIDRS',
        profile.name,
        { reason: 'AGENT_ACCOUNTS_NOT_CONFIGURED' },
      );
    }
    return { enabled: false };
  }

  const invalid = (reason: string, index?: number) =>
    configurationError('CONFIG_VALUE_INVALID', 'B89_SOC_AGENT_ACCOUNTS', profile.name, {
      reason,
      ...(index === undefined ? {} : { index }),
    });
  if (profile.name === 'production' && access.identityMode !== 'entra') {
    throw invalid('ENTRA_IDENTITY_REQUIRED');
  }
  if (Buffer.byteLength(rawAccounts, 'utf8') > MAX_CONFIG_BYTES) {
    throw configurationError('CONFIG_LIMIT_INVALID', 'B89_SOC_AGENT_ACCOUNTS', profile.name, {
      maximumBytes: MAX_CONFIG_BYTES,
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawAccounts);
  } catch {
    throw invalid('NOT_JSON');
  }
  if (!Array.isArray(parsed) || parsed.length !== SOC_AGENT_ACCOUNT_USERNAMES.length) {
    throw invalid('EXPECTED_TWO_ACCOUNTS');
  }

  const accounts = parsed.map((entry: unknown, index): SocAgentAccountConfig => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw invalid('ENTRY_NOT_OBJECT', index);
    }
    const account = entry as Record<string, unknown>;
    if (Object.keys(account).sort().join(',') !== 'passwordHash,username') {
      throw invalid('ENTRY_KEYS', index);
    }
    if (
      typeof account.username !== 'string' ||
      !SOC_AGENT_ACCOUNT_USERNAMES.includes(
        account.username as (typeof SOC_AGENT_ACCOUNT_USERNAMES)[number],
      )
    ) {
      throw invalid('USERNAME_INVALID', index);
    }
    if (typeof account.passwordHash !== 'string' || !account.passwordHash.startsWith('$scrypt$')) {
      throw invalid('PASSWORD_HASH_INVALID', index);
    }
    return {
      username: account.username as (typeof SOC_AGENT_ACCOUNT_USERNAMES)[number],
      passwordHash: new SecretValue(account.passwordHash),
    };
  });
  if (new Set(accounts.map((account) => account.username)).size !== accounts.length) {
    throw invalid('USERNAME_DUPLICATE');
  }
  if (
    !SOC_AGENT_ACCOUNT_USERNAMES.every((username) =>
      accounts.some((row) => row.username === username),
    )
  ) {
    throw invalid('EXPECTED_TWO_ACCOUNTS');
  }

  const demoUsernames = new Set<string>();
  const demoAdminUsername = environment['B89_DEMO_ADMIN_USERNAME']?.trim().toLowerCase();
  if (demoAdminUsername) demoUsernames.add(demoAdminUsername);
  const rawDemoAccounts = environment['B89_DEMO_ACCOUNTS'];
  if (rawDemoAccounts) {
    try {
      const parsedDemoAccounts: unknown = JSON.parse(rawDemoAccounts);
      if (Array.isArray(parsedDemoAccounts)) {
        for (const entry of parsedDemoAccounts) {
          if (
            typeof entry === 'object' &&
            entry !== null &&
            !Array.isArray(entry) &&
            typeof (entry as Record<string, unknown>).username === 'string'
          ) {
            demoUsernames.add(
              ((entry as Record<string, unknown>).username as string).trim().toLowerCase(),
            );
          }
        }
      }
    } catch {
      // The dedicated demo account parser reports malformed JSON with its own configuration path.
    }
  }
  if (accounts.some((account) => demoUsernames.has(account.username))) {
    throw invalid('USERNAME_CONFLICTS_WITH_DEMO_ACCOUNT');
  }

  const allowedCidrs = (rawCidrs ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  if (allowedCidrs.length === 0 || allowedCidrs.some((cidr) => !validAgentCidr(cidr))) {
    throw configurationError('CONFIG_VALUE_INVALID', 'B89_SOC_AGENT_ALLOWED_CIDRS', profile.name, {
      reason: 'CIDR_REQUIRED_OR_INVALID',
    });
  }

  return Object.freeze({
    enabled: true,
    accounts: Object.freeze(accounts),
    allowedCidrs: Object.freeze(allowedCidrs),
  });
}
