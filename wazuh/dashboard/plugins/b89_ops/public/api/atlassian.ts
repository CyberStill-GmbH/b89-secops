/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import { ATLASSIAN_ACTIVITY_ROUTE, AtlassianActivity } from '../../common';
import { B89ApiError } from './client';

/** Postura de Bitbucket y auditoría de Jira (ruta del propio plugin, identidad de quien mira). */
export async function fetchAtlassianActivity(
  basePath: string,
  fetchImpl: typeof fetch = (...args) => window.fetch(...args),
  source?: 'bitbucket' | 'jira',
): Promise<AtlassianActivity> {
  let response: Response;
  try {
    response = await fetchImpl(`${basePath}${ATLASSIAN_ACTIVITY_ROUTE}${source ? `?source=${source}` : ''}`, {
      credentials: 'same-origin',
      headers: { accept: 'application/json', 'osd-xsrf': 'true' },
      cache: 'no-store',
    });
  } catch {
    throw new B89ApiError('DEPENDENCY_DEGRADED', 0, null);
  }
  if (!response.ok) {
    throw new B89ApiError(
      response.status === 401 ? 'AUTH_REQUIRED' : 'DEPENDENCY_DEGRADED',
      response.status,
      null,
    );
  }
  return (await response.json()) as AtlassianActivity;
}
