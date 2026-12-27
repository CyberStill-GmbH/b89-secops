/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import {
  DlpSecretInventory,
  DlpSecretsFilters,
  dlpSecretsQuery,
  emptyDlpSecretInventory,
  parseDlpSecretInventory,
} from '../common/dlp_secrets';
import { readabilityOf, SearchClient } from './overview';

/**
 * `GET /api/b89_ops/dlp/secrets`: secretos distintos de un equipo, con la identidad de quien mira.
 * Sin equipo no consulta. Nunca lanza: 401/403 → `forbidden`; cualquier otro fallo → `error`.
 */
export async function readDlpSecretInventory(
  client: SearchClient,
  filters: DlpSecretsFilters,
): Promise<DlpSecretInventory> {
  if (!filters.host) return emptyDlpSecretInventory(filters, 'ok');
  let body: unknown;
  try {
    body = (await client.search({ index: 'wazuh-alerts-*', body: dlpSecretsQuery(filters) })).body;
  } catch (error) {
    return emptyDlpSecretInventory(filters, readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error');
  }
  try {
    return parseDlpSecretInventory(filters, body);
  } catch {
    return emptyDlpSecretInventory(filters, 'error');
  }
}
