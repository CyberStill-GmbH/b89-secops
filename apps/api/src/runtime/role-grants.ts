/**
 * Roles concedidos por fuentes B89 y Entra al iniciar sesión.
 *
 * Los grants dinámicos de la consola se leen aparte y solo cuentan para miembros vigentes del
 * padrón. Una caída de Graph o del store dinámico nunca concede privilegios adicionales.
 */

import {
  ACCESS_APPROVER_ROLE,
  AGENT_ROLE_CAPABILITIES,
  SECURITY_APPROVER_ROLE,
  type DirectorySyncState,
  type RoleGrantStore,
} from '@b89/access';
import { GROUP_OWNER_ROLE, type RoleGrantsConfig } from '@b89/configuration';

/** Dueños del grupo vistos en el directorio; OID en minúsculas. */
export interface GroupOwnerSource {
  owners(): Promise<ReadonlySet<string>>;
  /** Miembros vigentes del grupo sincronizado; solo cuenta si ese grupo es admin. */
  isMember?(oid: string): Promise<boolean>;
  /** Object ID del grupo sincronizado, en minúsculas. */
  readonly groupId?: string | undefined;
}

export type RoleGrantResolver = (
  oid: string | undefined,
  groups?: readonly string[],
) => Promise<readonly string[]>;

/**
 * Roles que se aceptan del claim `roles` del ID token (app roles de Entra). Los aprobadores
 * nunca: solo los concede la declaración explícita del deploy (`B89_ACCESS_APPROVER_OIDS`,
 * `B89_SECURITY_APPROVER_OIDS`), así que un app role con ese nombre no aporta nada. Los roles de
 * agente (N21, `b89.agent.*`) tampoco: solo los emite la pasarela de agentes.
 */
export function rolesFromIdToken(roles: readonly string[] | undefined): string[] {
  return (roles ?? []).filter(
    (role) =>
      role !== ACCESS_APPROVER_ROLE &&
      role !== SECURITY_APPROVER_ROLE &&
      !Object.hasOwn(AGENT_ROLE_CAPABILITIES, role),
  );
}

/** El padrón se considera viejo después de tres ciclos de sincronización. */
export const ROSTER_STALE_AFTER_INTERVALS = 3;

/** Valida que el último padrón confirmado sea reciente; un estado fallido nunca es fresco. */
export function isRoleRosterFresh(
  state: DirectorySyncState | undefined,
  now: Date,
  intervalMs: number,
): boolean {
  if (state?.status !== 'ok' || !state.lastSuccessAt) return false;
  const age = now.getTime() - state.lastSuccessAt.getTime();
  return age >= 0 && age <= ROSTER_STALE_AFTER_INTERVALS * intervalMs;
}

export function createRoleGrantResolver(
  config: RoleGrantsConfig,
  directory?: GroupOwnerSource,
): RoleGrantResolver {
  const deployOwners = new Set(config.groupOwnerOids);
  const adminGroups = new Set(config.adminGroupIds);
  const accessApprovers = new Set(config.accessApproverOids ?? []);
  const securityApprovers = new Set(config.securityApproverOids ?? []);

  return async (oid, groups = []) => {
    if (!oid) return [];
    const key = oid.toLowerCase();
    const roles = new Set<string>(config.bindings[key] ?? []);
    // Aprobadores: solo por declaración explícita del deploy, nunca derivados de otro rol.
    if (accessApprovers.has(key)) roles.add(ACCESS_APPROVER_ROLE);
    if (securityApprovers.has(key)) roles.add(SECURITY_APPROVER_ROLE);

    let admin =
      deployOwners.has(key) || groups.some((group) => adminGroups.has(group.toLowerCase()));
    if (!admin && directory) {
      try {
        // `directory` may be a lazy source: its group ID is undefined at construction time and
        // becomes available after Graph resolves the configured group name. Read it per login.
        const directoryIsAdmin =
          directory.groupId !== undefined && adminGroups.has(directory.groupId.toLowerCase());
        admin =
          (await directory.owners()).has(key) ||
          (directoryIsAdmin && (await directory.isMember?.(key)) === true);
      } catch {
        // Sin directorio disponible se conservan los roles estáticos del deploy/token.
        admin = false;
      }
    }
    if (admin) roles.add(GROUP_OWNER_ROLE);
    return [...roles];
  };
}

/**
 * Suma los grants dinámicos a lo que resuelve `base` (deploy, Entra y dueños).
 *
 * Un grant guardado no concede acceso si el usuario salió del grupo o fue deshabilitado. Si el
 * padrón o el store falla, el login conserva únicamente las fuentes estáticas ya resueltas.
 */
export function withDynamicGrants(
  base: RoleGrantResolver,
  dynamic: {
    readonly store: RoleGrantStore;
    readonly tenantId: string;
    /** `true` solo cuando el padrón Graph del grupo de admisión sigue fresco. */
    readonly isRosterFresh: () => Promise<boolean>;
    /** `true` solo para miembro vigente con `accountEnabled === true`. */
    readonly isActiveMember: (oid: string) => Promise<boolean>;
  },
): RoleGrantResolver {
  return async (oid, groups = []) => {
    const roles = await base(oid, groups);
    if (!oid) return roles;
    try {
      const key = oid.toLowerCase();
      if (!(await dynamic.isRosterFresh())) return roles;
      if (!(await dynamic.isActiveMember(key))) return roles;
      const grant = await dynamic.store.current(dynamic.tenantId, key);
      return [...new Set([...roles, ...grant.roles])];
    } catch {
      return roles;
    }
  };
}

export type RoleOrigin =
  'group_owner' | 'admin_group' | 'b89_assignment' | 'deploy_binding' | 'entra_app_role' | 'none';

/** Origen principal del rol mostrado en el padrón administrativo. */
export function explainRole(
  config: RoleGrantsConfig,
  directoryOwners: ReadonlySet<string>,
  oid: string,
  observedRoles: readonly string[],
  adminGroupMember = false,
  dynamicGrantRoles: readonly string[] = [],
): { readonly roles: readonly string[]; readonly origin: RoleOrigin } {
  const key = oid.toLowerCase();
  if (config.groupOwnerOids.includes(key) || directoryOwners.has(key)) {
    return { roles: [GROUP_OWNER_ROLE], origin: 'group_owner' };
  }
  if (adminGroupMember) return { roles: [GROUP_OWNER_ROLE], origin: 'admin_group' };
  if (dynamicGrantRoles.length > 0) {
    return { roles: dynamicGrantRoles, origin: 'b89_assignment' };
  }
  const bound = config.bindings[key];
  if (bound && bound.length > 0) return { roles: bound, origin: 'deploy_binding' };
  if (observedRoles.length > 0) return { roles: observedRoles, origin: 'entra_app_role' };
  return { roles: [], origin: 'none' };
}
