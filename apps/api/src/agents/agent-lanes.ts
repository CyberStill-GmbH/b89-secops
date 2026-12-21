/**
 * Carriles (rol de trabajo) de las cuentas de agente (N17/N21, docs/soc-learning/36 §Registro).
 *
 * El carril decide qué motivos de cierre y qué escrituras usa un agente, y qué trabajo le asigna el
 * piloto autónomo. Antes estaba fijo por agente (Grok, Duet, Dot); ahora es un dato del registro que
 * la consola puede cambiar. Catálogo extensible: agregar un carril es agregar una entrada aquí (la
 * base solo valida la forma del identificador).
 */

export const AGENT_LANE_KINDS = ['full', 'l2_p1p2', 'l1_p3p4', 'hygiene', 'lectura', 'auditor'] as const;
export type AgentLaneKind = (typeof AGENT_LANE_KINDS)[number];

/** Carril por defecto de un agente nuevo y de Grok, Duet y Dot (N21): analista completo. */
export const DEFAULT_AGENT_LANE: AgentLaneKind = 'full';

/**
 * Perfil de sesión del carril (N21): qué rol lleva el token del agente y, con él, qué capacidades.
 * - `full`: `b89.agent.full`, todo lo operativo del SOC salvo la frontera fija de N21
 *   (`AGENT_EXCLUDED_CAPABILITIES` en @b89/access).
 * - `analyst`: `b89.soc.analyst`, el rol de N15 (carriles acotados de antes).
 * - `read_only`: `b89.agent.read`, solo consulta (capacidades `*.read` del analista); el MCP le
 *   expone solo herramientas de lectura.
 * - `learning_reviewer`: `b89.agent.learning_reviewer`, solo lectura de aprendizaje; el MCP le
 *   expone solo `whoami` y las herramientas de aprendizaje.
 */
export type AgentSessionProfile = 'full' | 'analyst' | 'read_only' | 'learning_reviewer';

export const AGENT_SESSION_ROLE: Readonly<Record<AgentSessionProfile, string>> = Object.freeze({
  full: 'b89.agent.full',
  analyst: 'b89.soc.analyst',
  read_only: 'b89.agent.read',
  learning_reviewer: 'b89.agent.learning_reviewer',
});

/** Herramientas MCP del revisor (`learning_reviewer`): nada fuera del aprendizaje. */
export const LEARNING_REVIEWER_TOOLS: readonly string[] = Object.freeze([
  'whoami',
  'list_learning_patterns',
  'approve_learning_pattern',
  'reject_learning_pattern',
  'revoke_learning_pattern',
  'list_rule_enablements',
  'request_rule_enablement',
  'approve_rule_enablement',
  'revoke_rule_enablement',
]);

export const ALL_CLOSE_REASONS = [
  'FP_ACTIVIDAD_LEGITIMA_CONOCIDA',
  'FP_REGLA_MAL_AFINADA',
  'FP_DATOS_ERRONEOS',
  'DUPLICADA',
  'EXPIRADA_SIN_ACTIVIDAD',
  'TP_REAL',
  'TP_BENIGNO_PRUEBA_O_PENTEST',
  'TP_RIESGO_ACEPTADO',
] as const;

/** Lo que el servidor permite a un agente de cada carril (las reglas duras, no el manual). */
export interface AgentLaneRules {
  readonly closeReasons: readonly string[];
  readonly canEscalate: boolean;
  /** Cierra, reabre y anota alertas/incidentes. El revisor (`auditor`) no escribe en la cola. */
  readonly canWriteAlerts: boolean;
  /**
   * N20: firma, rechaza y revoca patrones y habilitaciones por regla (capa 2); además debe estar en
   * `B89_LEARNING_AGENT_APPROVERS`. Dot puede: sus cierres (duplicadas y caducadas) no enseñan.
   */
  readonly canApproveLearning: boolean;
  /** Rol y capacidades de la sesión del agente (N21). */
  readonly profile: AgentSessionProfile;
}

export const AGENT_LANE_RULES: Readonly<Record<AgentLaneKind, AgentLaneRules>> = Object.freeze({
  // N21 · analista completo: todo motivo, toda prioridad, escala, reabre, anota y firma
  // aprendizaje; su sesión lleva todas las capacidades operativas del SOC.
  full: {
    closeReasons: ALL_CLOSE_REASONS,
    canEscalate: true,
    canWriteAlerts: true,
    canApproveLearning: true,
    profile: 'full',
  },
  l2_p1p2: {
    closeReasons: ALL_CLOSE_REASONS,
    canEscalate: true,
    canWriteAlerts: true,
    canApproveLearning: true,
    profile: 'analyst',
  },
  l1_p3p4: {
    closeReasons: ALL_CLOSE_REASONS,
    canEscalate: true,
    canWriteAlerts: true,
    canApproveLearning: true,
    profile: 'analyst',
  },
  hygiene: {
    closeReasons: ['DUPLICADA', 'EXPIRADA_SIN_ACTIVIDAD'],
    canEscalate: false,
    canWriteAlerts: true,
    canApproveLearning: true,
    profile: 'analyst',
  },
  // N21 · solo consulta (tier «Lectura» del registro de Codex): lee, no escribe nada.
  lectura: {
    closeReasons: [],
    canEscalate: false,
    canWriteAlerts: false,
    canApproveLearning: false,
    profile: 'read_only',
  },
  // N20 · revisor: no cierra, no reabre, no escala ni anota; solo firma aprendizaje (N21: su MCP
  // expone solo las herramientas de aprendizaje y su sesión, solo `learning.read`).
  auditor: {
    closeReasons: [],
    canEscalate: false,
    canWriteAlerts: false,
    canApproveLearning: true,
    profile: 'learning_reviewer',
  },
});

/** Nombre del carril en la consola (español). */
export const AGENT_LANE_LABEL: Readonly<Record<AgentLaneKind, string>> = Object.freeze({
  full: 'Analista completo — puede hacer todo menos administrar agentes y roles',
  l2_p1p2: 'Analista L2 · P1/P2 — cierra con evidencia y escala (como Grok)',
  l1_p3p4: 'Analista L1 · P3/P4 — segundo par de ojos, cierra y escala (como Duet)',
  hygiene: 'Higiene del atraso — solo duplicadas y caducadas, no escala (como Dot)',
  lectura: 'Lectura — solo consulta',
  auditor: 'Auditor — solo aprueba el aprendizaje',
});

/** Manual del carril que recibe el agente al conectarse (instrucciones MCP). */
export const AGENT_LANE_PLAYBOOK: Readonly<Record<AgentLaneKind, string>> = Object.freeze({
  full:
    'Rol: analista SOC completo. Puedes triar, cerrar con cualquier motivo en cualquier prioridad, reabrir, escalar, anotar incidentes, pedir investigaciones e informes y firmar aprendizaje. Lo único fuera de tu alcance es administrar agentes, roles, sesiones ajenas y la configuración de la plataforma. Cierra con evidencia, escala lo real y, ante la duda en un P1, escala.',
  l2_p1p2:
    'Rol: L1 principal de P1/P2. Cierra falsos positivos con evidencia (los P1/P2 con veredicto del Analista IA), reabre si aparece algo nuevo y escala lo real con escalate_alert (severidad ≥ prioridad). Ante la duda en un P1, escala.',
  l1_p3p4:
    'Rol: L1.5 y segundo par de ojos de P3/P4. Revisa lo que el Analista IA dejó en revisión, cierra falsos positivos claros, escala lo que dos análisis coinciden en que es real y cubre al carril P1/P2 si no está.',
  hygiene:
    'Rol: higiene del atraso. Solo cierra DUPLICADA (con duplicateOf: la representante abierta del mismo grupo de huella fina) y EXPIRADA_SIN_ACTIVIDAD (P3/P4, 30 días, 7 sin repeticiones). No escalas: si ves algo que parece real, no la cierres y pide start_investigation. Señala las reglas más ruidosas para tuning.',
  lectura:
    'Rol: solo consulta. Lees alertas, incidentes, eventos e investigaciones y reportas lo que ves; no cierras, no reabres, no escalas ni anotas. Si algo parece real, dilo en el chat que te consultó con la evidencia y pide a un analista que actúe.',
  auditor:
    'Rol: auditor. Solo apruebas el aprendizaje: no cierras, no escalas ni lees la cola. list_learning_patterns trae la evidencia de cada patrón (alertas de origen, quién las cerró, motivos y verdaderos positivos vistos); con ella firmas, rechazas o revocas, citando la evidencia.',
});

export function isAgentLaneKind(value: unknown): value is AgentLaneKind {
  return typeof value === 'string' && (AGENT_LANE_KINDS as readonly string[]).includes(value);
}

/** Carril de cada agente de fábrica (los que siembra `B89_AGENT_GATEWAY_CLIENTS`). */
export const BUILTIN_AGENT_LANES: Readonly<Record<string, AgentLaneKind>> = Object.freeze({
  // N21: Grok, Duet y Dot son analistas completos; Audit sigue de revisor (no cierra nada, así
  // que siempre hay un firmante de aprendizaje que no cerró las alertas de origen).
  'grok@b89.io': 'full',
  'duet@b89.io': 'full',
  'dot@b89.io': 'full',
  'audit@b89.io': 'auditor',
});

/**
 * Trabajo que el piloto autónomo reparte a cada agente de fábrica en carril `full` (N21): el
 * carril ya no limita permisos, pero Grok sigue con P1/P2, Duet con P3/P4 y Dot con la higiene.
 */
export const BUILTIN_AGENT_FOCUS: Readonly<Record<string, AgentLaneKind>> = Object.freeze({
  'grok@b89.io': 'l2_p1p2',
  'duet@b89.io': 'l1_p3p4',
  'dot@b89.io': 'hygiene',
});

export const BUILTIN_AGENT_NAMES: Readonly<Record<string, string>> = Object.freeze({
  'grok@b89.io': 'Grok',
  'duet@b89.io': 'Duet',
  'dot@b89.io': 'Dot',
  'audit@b89.io': 'Audit',
});

/**
 * Nivel de las skills de investigación (agent-skills.ts) por carril (N21): el catálogo de Codex usa
 * Lectura/Higiene/L1/L2/L3. El revisor no recibe skills (su MCP es solo aprendizaje).
 */
export const AGENT_LANE_SKILL_LEVEL: Readonly<Record<AgentLaneKind, string | undefined>> =
  Object.freeze({
    full: 'L3',
    l2_p1p2: 'L2',
    l1_p3p4: 'L1',
    hygiene: 'Higiene',
    lectura: 'Lectura',
    auditor: undefined,
  });

/** Carril del registro para cada nivel de `managed_soc_agents` (importación de la migración N21). */
export const MANAGED_TIER_LANE: Readonly<Record<string, AgentLaneKind>> = Object.freeze({
  L3: 'full',
  L2: 'l2_p1p2',
  L1: 'l1_p3p4',
  Lectura: 'lectura',
});
