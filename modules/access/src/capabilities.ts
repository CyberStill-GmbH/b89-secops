/**
 * C-18 — capabilities, roles y scopes.
 *
 * El rol de Entra es un dato de entrada, no la autorización. B89 traduce roles a
 * capabilities propias para que un cambio en el directorio no redefina en silencio lo
 * que alguien puede hacer, y para que la autorización sea revisable aquí.
 *
 * Deny por defecto (ADR-009): un rol desconocido no aporta capabilities, no las hereda
 * y no degrada a lectura.
 */

export const CAPABILITIES = [
  'events.read',
  'events.read_raw',
  'alerts.read',
  'alerts.triage',
  'alerts.assign',
  'incidents.read',
  'incidents.write',
  'incidents.close',
  /** Crear y mover tareas del incidente (S5-D8). Cerrar el incidente sigue en `incidents.close`. */
  'incidents.tasks.write',
  /** Escribir en la bitácora append-only del incidente (S5-D8). */
  'incidents.notes.write',
  'notifications.read',
  /**
   * Forzar una pasada del despacho de notificaciones. Es un efecto externo (Teams), así que
   * no basta con poder leer la bandeja: el despacho normal lo hace el bucle del runtime.
   */
  'notifications.dispatch',
  /**
   * Administrar los canales de aviso (webhook de Teams, encender/apagar canales, probarlos).
   * Cambiar el webhook redirige los avisos del SOC: solo administración de plataforma.
   */
  'notifications.manage',
  /** Salud del pipeline SOC (ingesta, cola de notificaciones, despacho). Agregado, sin PII. */
  'observability.read_soc',
  /** Salud por fuente de telemetría (Sprint 5 · fase 2): estado, motivo y transiciones. */
  'sources.health.read',
  /** Salud del runtime de plataforma (proceso, base de datos). Solo administración. */
  'observability.read_platform',
  /** Ver el padrón del grupo de admisión y el origen de cada rol (Sprint 5 · fase 3). */
  'users.read',
  /**
   * Solicitar que se conceda o retire un rol a un miembro del padrón. La solicitud no cambia nada
   * hasta que aprobadores distintos la resuelven (entra-soc-user-admin.md).
   */
  'roles.request',
  /** Aprobar o rechazar, en la etapa de Acceso, una solicitud de rol ajena. */
  'roles.approve',
  /** Segunda etapa, de Seguridad, para los roles privilegiados (`b89.platform.admin`). */
  'roles.approve.privileged',
  /** Ver sesiones del tenant (quién está dentro, desde dónde y con qué factor). */
  'sessions.read',
  /** Revocar una sesión ajena: acción administrativa auditada. */
  'sessions.revoke',
  /** Ver las cuentas de agente de la pasarela MCP (N21): carril, estado, rotación. Sin secretos. */
  'agents.read',
  /**
   * Crear, rotar, habilitar/deshabilitar, cambiar carril y borrar cuentas de agente (N21). Emite
   * credenciales de máquina: solo administración de plataforma.
   */
  'agents.manage',
  'audit.read',
  'audit.read_sensitive',
  'audit.verify',
  'secrets.write',
  /** Ver investigaciones del Analista IA, su presupuesto, informes y resumen (docs/27). */
  'investigations.read',
  /** Pedir o reintentar/cancelar una investigación del Analista IA sobre una alerta. */
  'investigations.run',
  /**
   * Configurar el Analista IA (modo, acciones autónomas, presupuesto). Concede autonomía sobre la
   * cola de alertas: solo administración de plataforma, con sesión reciente (step-up).
   */
  'investigations.configure',
  /** Consultar la política DLP y el estado de los equipos Ferrispector. */
  'dlp.read',
  /** Administrar reglas Ferrispector, fingerprints y equipos; solo administración de plataforma. */
  'dlp.configure',
  /** Ver la lista blanca de la API de pagos (clientes, proveedores e IPs autorizadas). */
  'allowlist.read',
  /** Agregar o cambiar clientes e IPs de la lista blanca; solo administración de plataforma. */
  'allowlist.manage',
  /** Ver las IPs bloqueadas por las acciones SOAR de Cloudflare. */
  'cloudflare.block.read',
  /** Retirar un bloqueo SOAR de Cloudflare; solo administración de plataforma. */
  'cloudflare.block.manage',
  /** Aprendizaje SOC · etapa D: ver patrones de FP, su evidencia y sus bloqueos de preparación. */
  'learning.read',
  /**
   * Firmar, rechazar o revocar patrones de FP. Además de la capability, la persona debe estar en
   * la lista de aprobadores designados (`B89_SOC_LEARNING_APPROVERS`): se otorga por persona.
   */
  'learning.patterns.approve',
  /** Etapa E: resolver revisiones del motor (muestras, propuestas en dry-run) y revertir autocierres. */
  'learning.reviews.resolve',
] as const;
export type Capability = (typeof CAPABILITIES)[number];

/**
 * Roles que se pueden solicitar desde la administración: los cuatro roles runtime, ni uno más.
 * `b89.platform.admin` es privilegiado y necesita además la etapa de Seguridad.
 */
export const REQUESTABLE_ROLES = [
  'b89.auditor',
  'b89.platform.admin',
  'b89.soc.analyst',
  'b89.soc.lead',
] as const;
export type RequestableRole = (typeof REQUESTABLE_ROLES)[number];
export const PRIVILEGED_ROLES: readonly RequestableRole[] = ['b89.platform.admin'];

/** Aprobador de la etapa de Acceso (bundle `ACCESS_ADMIN`). */
export const ACCESS_APPROVER_ROLE = 'b89.access.approver';
/** Revisor de Seguridad privilegiado: segunda etapa de los roles privilegiados. */
export const SECURITY_APPROVER_ROLE = 'b89.security.approver';

/** Roles de aplicación publicados en el app registration de Entra. */
export const ROLE_CAPABILITIES: Readonly<Record<string, readonly Capability[]>> = Object.freeze({
  'b89.soc.analyst': [
    'events.read',
    'alerts.read',
    'alerts.triage',
    'alerts.assign',
    'incidents.read',
    'incidents.write',
    'incidents.tasks.write',
    'incidents.notes.write',
    'notifications.read',
    'investigations.read',
    'investigations.run',
    'dlp.read',
    'allowlist.read',
    'cloudflare.block.read',
    'learning.read',
    'learning.reviews.resolve',
  ],
  'b89.soc.lead': [
    'events.read',
    'events.read_raw',
    'alerts.read',
    'alerts.triage',
    'alerts.assign',
    'incidents.read',
    'incidents.write',
    'incidents.tasks.write',
    'incidents.notes.write',
    'incidents.close',
    'notifications.read',
    'notifications.dispatch',
    'observability.read_soc',
    'sources.health.read',
    'audit.read',
    'investigations.read',
    'investigations.run',
    'allowlist.read',
    'cloudflare.block.read',
    'learning.read',
    'learning.patterns.approve',
    'learning.reviews.resolve',
  ],
  'b89.auditor': [
    'audit.read',
    'audit.read_sensitive',
    'audit.verify',
    'incidents.read',
    'sources.health.read',
    'learning.read',
  ],
  // La solicitud del producto define al administrador de plataforma como el rol
  // operativo con acceso a todos los módulos actuales. El enforcement sigue siendo
  // capability-by-capability y queda limitado por los scopes que el BFF solicita.
  'b89.platform.admin': [
    'events.read',
    'events.read_raw',
    'alerts.read',
    'alerts.triage',
    'alerts.assign',
    'incidents.read',
    'incidents.write',
    'incidents.tasks.write',
    'incidents.notes.write',
    'incidents.close',
    'notifications.read',
    'notifications.dispatch',
    'notifications.manage',
    'observability.read_soc',
    'sources.health.read',
    'observability.read_platform',
    'users.read',
    // Solicita cambios de rol; no aprueba ninguno (entra-soc-user-admin.md, `PLATFORM_ADMIN`).
    'roles.request',
    'sessions.read',
    'sessions.revoke',
    'agents.read',
    'agents.manage',
    'audit.read',
    'audit.read_sensitive',
    'audit.verify',
    'secrets.write',
    'investigations.read',
    'investigations.run',
    // Configurar el analista concede autonomía sobre la cola: solo este rol (no aprueba roles,
    // así que no se autoconcede nada por esta vía).
    'investigations.configure',
    'dlp.read',
    'allowlist.read',
    'dlp.configure',
    'allowlist.manage',
    'cloudflare.block.read',
    'cloudflare.block.manage',
  ],
  // Aprobadores de cambios de rol. No son asignables desde la consola ni por `B89_ROLE_BINDINGS`:
  // solo los reciben los OID declarados en `B89_ACCESS_APPROVER_OIDS` y
  // `B89_SECURITY_APPROVER_OIDS`, y el BFF vuelve a exigir esa declaración al aprobar.
  [ACCESS_APPROVER_ROLE]: ['users.read', 'roles.approve'],
  [SECURITY_APPROVER_ROLE]: ['users.read', 'roles.approve.privileged'],
});

/**
 * Frontera fija de las cuentas de agente (N21): lo que un agente NUNCA ejerce, ni en el carril
 * «Analista completo». Administrar agentes (emitir o rotar credenciales de máquina), pedir o
 * aprobar roles, revocar sesiones ajenas y cambiar la configuración de la plataforma (avisos,
 * autonomía del Analista IA, secretos). Así un agente no puede elevar sus propios privilegios ni
 * crear o rotar credenciales.
 */
export const AGENT_EXCLUDED_CAPABILITIES: readonly Capability[] = Object.freeze([
  'agents.read',
  'agents.manage',
  'roles.request',
  'roles.approve',
  'roles.approve.privileged',
  'sessions.revoke',
  'notifications.manage',
  'investigations.configure',
  'secrets.write',
]);

/** Rol de sesión del carril «Analista completo» (N21). Solo lo emite la pasarela de agentes. */
export const AGENT_FULL_ROLE = 'b89.agent.full';
/** Rol de sesión del carril «Lectura» (N21): solo consulta. */
export const AGENT_READ_ROLE = 'b89.agent.read';
/** Rol de sesión del revisor de aprendizaje (N21): solo lee aprendizaje. */
export const AGENT_LEARNING_REVIEWER_ROLE = 'b89.agent.learning_reviewer';

/**
 * Capacidades de los roles de agente (N21). Viven FUERA de `ROLE_CAPABILITIES` a propósito: un app
 * role de Entra, un binding del deploy o un grant de la consola con ese nombre no aporta nada a una
 * persona (deny por defecto). Solo `effectiveAgentCapabilities`, para sujetos `b89-agent:`, las lee.
 *
 * `b89.agent.full` es la lista explícita de todo lo operativo (una capability nueva no llega sola
 * a los agentes: la prueba de la frontera obliga a decidir).
 */
export const AGENT_ROLE_CAPABILITIES: Readonly<Record<string, readonly Capability[]>> =
  Object.freeze({
    [AGENT_FULL_ROLE]: [
      'events.read',
      'events.read_raw',
      'alerts.read',
      'alerts.triage',
      'alerts.assign',
      'incidents.read',
      'incidents.write',
      'incidents.close',
      'incidents.tasks.write',
      'incidents.notes.write',
      'notifications.read',
      'notifications.dispatch',
      'observability.read_soc',
      'sources.health.read',
      'observability.read_platform',
      'users.read',
      'sessions.read',
      'audit.read',
      'audit.read_sensitive',
      'audit.verify',
      'investigations.read',
      'investigations.run',
      'dlp.read',
      'dlp.configure',
      'allowlist.read',
      'allowlist.manage',
      'cloudflare.block.read',
      'cloudflare.block.manage',
      'learning.read',
      'learning.patterns.approve',
      'learning.reviews.resolve',
    ],
    [AGENT_READ_ROLE]: [
      'events.read',
      'alerts.read',
      'incidents.read',
      'notifications.read',
      'investigations.read',
      'dlp.read',
      'allowlist.read',
      'cloudflare.block.read',
      'learning.read',
    ],
    [AGENT_LEARNING_REVIEWER_ROLE]: ['learning.read'],
  });

/**
 * Capacidades efectivas de una sesión de agente: los roles de agente (N21) o, para los carriles
 * acotados, los roles normales; siempre sin la frontera fija y acotadas por los scopes.
 */
export function effectiveAgentCapabilities(
  roles: readonly string[],
  scopes: readonly string[],
): ReadonlySet<Capability> {
  const byScope = capabilitiesForScopes(scopes);
  const excluded = new Set<Capability>(AGENT_EXCLUDED_CAPABILITIES);
  const granted = new Set<Capability>();
  for (const role of roles) {
    for (const capability of AGENT_ROLE_CAPABILITIES[role] ?? ROLE_CAPABILITIES[role] ?? []) {
      if (byScope.has(capability) && !excluded.has(capability)) granted.add(capability);
    }
  }
  return granted;
}

/** Scopes OAuth del BFF. El scope acota al cliente; la capability acota a la persona. */
export const SCOPES = ['soc.read', 'soc.write', 'audit.read'] as const;
export type Scope = (typeof SCOPES)[number];

const SCOPE_CAPABILITIES: Readonly<Record<Scope, readonly Capability[]>> = Object.freeze({
  'soc.read': [
    'events.read',
    'events.read_raw',
    'alerts.read',
    'incidents.read',
    'notifications.read',
    'observability.read_soc',
    'sources.health.read',
    'observability.read_platform',
    'users.read',
    'sessions.read',
    'agents.read',
    'investigations.read',
    'dlp.read',
    'allowlist.read',
    'cloudflare.block.read',
    'learning.read',
  ],
  'soc.write': [
    'alerts.triage',
    'alerts.assign',
    'incidents.write',
    'incidents.close',
    'incidents.tasks.write',
    'incidents.notes.write',
    'notifications.dispatch',
    'notifications.manage',
    'sessions.revoke',
    'agents.manage',
    'roles.request',
    'roles.approve',
    'roles.approve.privileged',
    'investigations.run',
    'investigations.configure',
    'dlp.configure',
    'allowlist.manage',
    'cloudflare.block.manage',
    'learning.patterns.approve',
    'learning.reviews.resolve',
  ],
  'audit.read': ['audit.read', 'audit.read_sensitive', 'audit.verify'],
});

export function capabilitiesForRoles(roles: readonly string[]): ReadonlySet<Capability> {
  const granted = new Set<Capability>();
  for (const role of roles) {
    for (const capability of ROLE_CAPABILITIES[role] ?? []) granted.add(capability);
  }
  return granted;
}

export function capabilitiesForScopes(scopes: readonly string[]): ReadonlySet<Capability> {
  const granted = new Set<Capability>();
  for (const scope of scopes) {
    for (const capability of SCOPE_CAPABILITIES[scope as Scope] ?? []) granted.add(capability);
  }
  return granted;
}

/**
 * Capabilities efectivas: intersección de lo que la persona tiene por rol y lo que el
 * cliente pidió por scope. Un scope amplio no concede nada que el rol no tenga, y un rol
 * amplio no se ejerce por un cliente que no pidió ese scope.
 */
export function effectiveCapabilities(
  roles: readonly string[],
  scopes: readonly string[],
): ReadonlySet<Capability> {
  const byRole = capabilitiesForRoles(roles);
  const byScope = capabilitiesForScopes(scopes);
  return new Set([...byRole].filter((capability) => byScope.has(capability)));
}
