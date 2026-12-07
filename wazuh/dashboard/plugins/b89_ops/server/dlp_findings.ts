/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { DlpFindings, DlpWindow, dlpFindingsQuery, parseDlpFindings } from '../common/dlp_findings';
import {
  DlpFindingsWithContract,
  emptyDlpFindingsWithContract,
  withDlpContract,
  withDlpContractQuery,
} from '../common/dlp_findings_contract';
import { readabilityOf, SearchClient } from './overview';

type Json = Record<string, unknown>;

/** Consulta y lectura base; la ruta puede pasar las suyas (p. ej. con el alcance de equipos). */
export interface DlpFindingsReader {
  readonly query: () => Json;
  readonly parse: (body: unknown) => DlpFindings;
}

/**
 * `GET /api/b89_ops/dlp/findings`: una búsqueda con la identidad de quien mira. Nunca lanza:
 * 401/403 → `forbidden`; cualquier otro fallo o una respuesta sin `hits.total` → `error`. Así la
 * pantalla solo puede decir «Sin hallazgos» con `outcome === 'empty'`, tras una consulta correcta.
 */
export async function readDlpFindings(
  client: SearchClient,
  window: DlpWindow,
  now: Date = new Date(),
  reader: DlpFindingsReader = {
    query: () => dlpFindingsQuery(window),
    parse: (body) => parseDlpFindings(window, body),
  },
): Promise<DlpFindingsWithContract> {
  const query = withDlpContractQuery(reader.query(), window);
  let body: unknown;
  try {
    body = (await client.search({ index: 'wazuh-alerts-*', body: query })).body;
  } catch (error) {
    const readable = readabilityOf(error) === 'forbidden' ? 'forbidden' : 'error';
    return emptyDlpFindingsWithContract(window, readable, now, query);
  }
  try {
    return withDlpContract(reader.parse(body), body, window, now, query);
  } catch {
    return emptyDlpFindingsWithContract(window, 'error', now, query);
  }
}
