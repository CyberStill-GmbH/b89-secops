/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import {
  DlpInvestigateFilters,
  DlpInvestigation,
  dlpInvestigateQuery,
  emptyDlpInvestigation,
  parseDlpInvestigation,
} from '../common/dlp_investigate';
import { readabilityOf, SearchClient } from './overview';

/**
 * `GET /api/b89_ops/dlp/investigate`: una búsqueda en `wazuh-alerts-*` con la identidad de quien
 * mira. Nunca lanza: 401/403 → `forbidden`; cualquier otro fallo → `error`.
 */
export async function readDlpInvestigation(
  client: SearchClient,
  filters: DlpInvestigateFilters,
): Promise<DlpInvestigation> {
  let body: unknown;
  try {
    body = (await client.search({ index: 'wazuh-alerts-*', body: dlpInvestigateQuery(filters) })).body;
  } catch (error) {
    return emptyDlpInvestigation(filters, readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error');
  }
  try {
    return parseDlpInvestigation(filters, body);
  } catch {
    return emptyDlpInvestigation(filters, 'error');
  }
}
