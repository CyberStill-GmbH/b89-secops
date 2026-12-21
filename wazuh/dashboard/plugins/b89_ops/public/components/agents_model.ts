/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * «Usuarios y sesiones» → «Agentes» (N21): textos y reglas puras de la sección, sin React.
 */

import { B89ApiError } from '../api/client';
import type { AgentAccountView, AgentState } from '../api/agents';

export const AGENT_STATE_LABEL: Readonly<Record<AgentState, string>> = {
  active: 'Activo',
  disabled: 'Deshabilitado',
  host_disabled: 'Apagado en el host',
  gateway_off: 'Pasarela apagada',
  deleted: 'Borrado',
};

export const AGENT_STATE_TONE: Readonly<Record<AgentState, 'ok' | 'warn' | 'fail' | 'neutral'>> = {
  active: 'ok',
  disabled: 'neutral',
  host_disabled: 'warn',
  gateway_off: 'warn',
  deleted: 'fail',
};

/** Nombre corto del carril para la tabla (el largo va en el formulario). */
export const AGENT_LANE_SHORT: Readonly<Record<string, string>> = {
  full: 'Analista completo',
  l2_p1p2: 'L2 · P1/P2',
  l1_p3p4: 'L1 · P3/P4',
  hygiene: 'Higiene',
  lectura: 'Lectura',
  auditor: 'Auditor',
};

export const AGENT_ID_PATTERN = /^[a-z][a-z0-9-]{1,30}@b89\.io$/u;
const NAME_PATTERN = /^[\p{L}\p{N}][\p{L}\p{N} ._-]*$/u;

export interface AgentDraft {
  readonly displayName: string;
  readonly agentId: string;
  readonly lane: string;
  /** Vacío: el periodo del despliegue. */
  readonly rotationDays: string;
}

/** Id sugerido a partir del nombre: «Nova Prime» → `nova-prime@b89.io`. */
export function suggestedAgentId(displayName: string): string {
  const local = displayName
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .replace(/^[^a-z]+/u, '')
    .slice(0, 31);
  return local.length >= 2 ? `${local}@b89.io` : '';
}

/** Problemas del formulario de alta, por campo; vacío si se puede enviar. */
export function agentDraftProblems(
  draft: AgentDraft,
  existingIds: readonly string[],
): Partial<Record<keyof AgentDraft, string>> {
  const problems: Partial<Record<keyof AgentDraft, string>> = {};
  const name = draft.displayName.trim();
  if (name.length < 2 || name.length > 60 || !NAME_PATTERN.test(name)) {
    problems.displayName = 'Entre 2 y 60 caracteres: letras, números, espacio, punto, guion.';
  }
  const id = draft.agentId.trim().toLowerCase();
  if (!AGENT_ID_PATTERN.test(id)) {
    problems.agentId = 'Forma nombre@b89.io: minúsculas, números o guiones (2 a 31).';
  } else if (existingIds.includes(id)) {
    problems.agentId = 'Ese id ya existe.';
  }
  if (!draft.lane) problems.lane = 'Elige el carril del agente.';
  if (draft.rotationDays.trim() !== '') {
    const days = Number(draft.rotationDays);
    if (!Number.isInteger(days) || days < 0 || days > 365) {
      problems.rotationDays = 'Un número de días entre 0 (sin rotación automática) y 365.';
    }
  }
  return problems;
}

/** Texto del error de la API para esta sección; `null` deja el mensaje genérico. */
export function agentErrorText(error: unknown, maxAgents?: number): string | null {
  if (!(error instanceof B89ApiError)) return null;
  const fields = new Set(error.fields);
  if (fields.has('secretsManagerPermission')) {
    return 'B89 no tiene permiso para escribir en AWS Secrets Manager (rol de la instancia). No se creó ni cambió nada: revisa la política del rol y reintenta.';
  }
  if (fields.has('secretsManager')) {
    return 'AWS Secrets Manager no respondió. No se creó ni cambió nada; reintenta en unos minutos.';
  }
  if (fields.has('agentRegistry')) {
    return 'El registro de agentes no responde (base de datos). No se cambió nada.';
  }
  if (fields.has('agentLimit')) {
    return `Llegaste al tope de ${maxAgents ?? 20} agentes. Borra uno que ya no uses para crear otro.`;
  }
  if (error.code === 'STATE_CONFLICT' && fields.has('agentId')) {
    return 'Ese id ya existe o existió: los ids de agentes borrados no se reutilizan.';
  }
  if (error.code === 'STATE_CONFLICT') {
    return 'Alguien cambió este agente mientras tanto. Recarga la lista y vuelve a intentarlo.';
  }
  if (error.code === 'STEP_UP_REQUIRED') {
    return 'Por seguridad, vuelve a iniciar sesión (hace más de 30 minutos que entraste) y repite la acción.';
  }
  if (error.code === 'VALIDATION_FAILED' && fields.has('reason')) {
    return 'Escribe un motivo de al menos 10 caracteres.';
  }
  return null;
}

/** «Cada 30 días · próxima 2027-01-20» / «Sin rotación automática». */
export function rotationSummary(agent: Pick<AgentAccountView, 'rotationDays' | 'persisted'>): string {
  if (!agent.persisted) return 'Se activa al importar el agente al registro';
  if (agent.rotationDays <= 0) return 'Sin rotación automática';
  return `Automática cada ${agent.rotationDays} ${agent.rotationDays === 1 ? 'día' : 'días'}`;
}

/** URL absoluta de la consola para una ruta del API (pasarela MCP). */
export function absoluteUrl(path: string, origin?: string): string {
  const base =
    origin ?? (typeof window !== 'undefined' && window.location ? window.location.origin : '');
  return `${base}${path}`;
}

/** Ejemplo para conectar un cliente MCP: token y luego MCP con Bearer. Sin el secreto. */
export function connectionExample(tokenUrl: string, clientId: string, secretName: string): string {
  return [
    `# 1) Lee el secreto de AWS Secrets Manager (${secretName})`,
    `SECRET=$(aws secretsmanager get-secret-value --secret-id ${secretName} --query SecretString --output text | jq -r .client_secret)`,
    '# 2) Pide un token (válido 1 h)',
    `curl -s -u '${clientId}':"$SECRET" -H 'content-type: application/json' -d '{"grant_type":"client_credentials"}' ${tokenUrl}`,
  ].join('\n');
}

export function canAct(agent: AgentAccountView, canManage: boolean): boolean {
  return canManage && agent.state !== 'deleted';
}
