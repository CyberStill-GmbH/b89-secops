/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Contrato de `/api/admin/agents` (N21): cuentas de agente de la pasarela MCP. La lista nunca trae
 * secretos; `AgentCredential` solo llega en la respuesta de crear o rotar, una vez.
 */

export type AgentLaneId = 'full' | 'l2_p1p2' | 'l1_p3p4' | 'hygiene' | 'lectura' | 'auditor' | (string & {});

export type AgentState = 'active' | 'disabled' | 'host_disabled' | 'gateway_off' | 'deleted';

export interface AgentAccountView {
  readonly agentId: string;
  readonly displayName: string;
  readonly lane: AgentLaneId;
  readonly laneLabel: string;
  readonly enabled: boolean;
  readonly state: AgentState;
  readonly source: 'env' | 'console';
  /** `false`: sembrado por el entorno y aún sin importar al registro. */
  readonly persisted: boolean;
  readonly secretName: string | null;
  readonly secretArn: string | null;
  readonly secretRotatedAt: string | null;
  readonly rotationDays: number;
  readonly rotationDaysOverride: number | null;
  readonly nextRotationAt: string | null;
  readonly graceUntil: string | null;
  readonly lastUsedAt: string | null;
  readonly createdBy: string;
  readonly createdAt: string | null;
  readonly revision: number;
}

export interface AgentLaneView {
  readonly id: AgentLaneId;
  readonly label: string;
  readonly closeReasons: readonly string[];
  readonly canEscalate: boolean;
  /** Perfil de sesión (N21): `full` todo menos administración; `learning_reviewer` solo aprendizaje. */
  readonly profile?: 'full' | 'analyst' | 'read_only' | 'learning_reviewer';
}

export interface AgentAccountsResponse {
  readonly canManage: boolean;
  readonly gateway: {
    readonly enabled: boolean;
    readonly tokenPath: string;
    readonly mcpPath: string;
    readonly allowedCidrs: readonly string[];
  };
  readonly registry: { readonly healthy: boolean; readonly manageable: boolean };
  readonly policy: {
    readonly maxAgents: number;
    readonly defaultRotationDays: number;
    readonly graceMinutes: number;
    readonly retireRecoveryDays: number;
  };
  /** Carril propuesto al crear un agente (N21: `full`). */
  readonly defaultLane?: AgentLaneId;
  readonly lanes: readonly AgentLaneView[];
  readonly items: readonly AgentAccountView[];
}

export interface AgentCredential {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly secretName: string;
  readonly secretArn: string;
}

export interface AgentCredentialResponse {
  readonly agent: AgentAccountView;
  readonly credential: AgentCredential;
  readonly revokedSessions?: number;
}
