/**
 * Sprint 5 — a quién avisar en Teams según el evento y el rol en el SOC.
 *
 * La política es una tabla (dato, no código repartido): cada evento notificable declara qué
 * roles B89 lo reciben. Los destinatarios concretos (correos) los resuelve
 * `RecipientDirectory`, que implementa el composition root con el padrón del grupo de admisión
 * y el rol efectivo de cada persona. Quien queda «sin acceso asignado» nunca recibe nada.
 *
 * | Evento                             | Responsable    | Apoyo                      |
 * | ---------------------------------- | -------------- | -------------------------- |
 * | `soc.alert.created` P1             | analista, admin de plataforma | —           |
 * | `soc.alert.escalated` P1           | admin de plataforma           | —           |
 * | `soc.incident.opened` crítico      | lead, admin de plataforma     | —           |
 * | `soc.alert.review_requested` P1    | analista, admin de plataforma | —           |
 *
 * Decisión del dueño (2026-12-29): a Teams solo llega P1 (`TEAMS_P1_ONLY` apaga además los
 * resúmenes y los avisos de equipos) y al líder solo se le etiqueta en un incidente crítico.
 *
 * Cada fila dice además qué se espera de ese rol (`task`): la tarjeta agrupa las menciones por
 * rol con esa instrucción, para que nadie tenga que adivinar por qué lo etiquetaron.
 *
 * Cualquier otro evento no se notifica. Los avisos generales van al canal Teams con menciones;
 * las reglas de Remittance se separan en una tarjeta y un acuse por destinatario.
 */

import type { OutboxMessageDraft } from '@b89/soc';

export const NOTIFIED_ROLES = ['b89.soc.analyst', 'b89.soc.lead', 'b89.platform.admin'] as const;
export type NotifiedRole = (typeof NOTIFIED_ROLES)[number];

const INDIVIDUAL_PAGE_RULE_IDS = new Set(['102071', '102072', '102073', '102074']);

export function isIndividualPagingRule(ruleId: unknown): boolean {
  return typeof ruleId === 'string' && INDIVIDUAL_PAGE_RULE_IDS.has(ruleId);
}

/** Remittance high-impact calls fan out to one addressed notification per SOC person. */
export function requiresIndividualPaging(
  message: Pick<OutboxMessageDraft, 'messageType' | 'payload'>,
): boolean {
  const ruleId = message.payload['ruleId'];
  return message.messageType === 'soc.alert.created' && isIndividualPagingRule(ruleId);
}

/** Nombre visible de cada rol en los avisos. */
export const ROLE_LABELS: Readonly<Record<NotifiedRole, string>> = Object.freeze({
  'b89.soc.analyst': 'Analista SOC',
  'b89.soc.lead': 'Líder SOC',
  'b89.platform.admin': 'Administrador de plataforma',
});

export type AudienceDuty = 'responsible' | 'support';

export const DUTY_LABELS: Readonly<Record<AudienceDuty, string>> = Object.freeze({
  responsible: 'Responsable',
  support: 'Apoyo',
});

/** Un rol al que se avisa, con qué papel y qué se espera de él. */
export interface AudienceEntry {
  readonly role: NotifiedRole;
  readonly duty: AudienceDuty;
  readonly task: string;
}

interface Route {
  readonly messageType: OutboxMessageDraft['messageType'];
  readonly matches: (payload: Readonly<Record<string, unknown>>) => boolean;
  readonly audience: readonly AudienceEntry[];
}

/** Teams recibe solo P1: sin resúmenes P3/P4 ni del Analista IA, ni avisos de equipo conectado. */
export const TEAMS_P1_ONLY = true;

const isP1 = (payload: Readonly<Record<string, unknown>>): boolean => payload['priority'] === 'P1';

export const NOTIFICATION_ROUTES: readonly Route[] = Object.freeze([
  {
    messageType: 'soc.alert.created',
    matches: isP1,
    audience: [
      {
        role: 'b89.soc.analyst',
        duty: 'responsible',
        task: 'Investiga la alerta, acusa recibo y registra el triaje.',
      },
      {
        role: 'b89.platform.admin',
        duty: 'responsible',
        task: 'Confirma si el cambio o acceso era esperado, acusa recibo y decide si se escala a incidente.',
      },
    ],
  },
  {
    messageType: 'soc.alert.escalated',
    matches: isP1,
    audience: [
      {
        role: 'b89.platform.admin',
        duty: 'responsible',
        task: 'Toma el caso, define el alcance y decide la contención.',
      },
    ],
  },
  {
    messageType: 'soc.incident.opened',
    matches: (payload) => payload['severity'] === 'critical',
    audience: [
      {
        role: 'b89.soc.lead',
        duty: 'responsible',
        task: 'Conduce el incidente, asigna tareas y comunica el estado.',
      },
      {
        role: 'b89.platform.admin',
        duty: 'responsible',
        task: 'Ejecuta la contención que apruebe el líder y confirma el impacto en los servicios.',
      },
    ],
  },
  {
    // Analista IA: pide a una persona que revise. Lo no inmediato se ve solo en la consola.
    messageType: 'soc.alert.review_requested',
    matches: (payload) => isP1(payload) && payload['urgency'] === 'immediate',
    audience: [
      {
        role: 'b89.soc.analyst',
        duty: 'responsible',
        task: 'Revisa el análisis de la IA y confirma o corrige su conclusión.',
      },
      {
        role: 'b89.platform.admin',
        duty: 'responsible',
        task: 'Decide el caso si la conclusión de la IA no es clara.',
      },
    ],
  },
]);

/** Roles y papel de cada uno para un mensaje del outbox; vacío = el mensaje no se notifica. */
export function audienceFor(
  message: Pick<OutboxMessageDraft, 'messageType' | 'payload'>,
): readonly AudienceEntry[] {
  const route = NOTIFICATION_ROUTES.find(
    (candidate) =>
      candidate.messageType === message.messageType && candidate.matches(message.payload),
  );
  return route?.audience ?? [];
}

/** Roles a notificar para un mensaje del outbox; vacío = el mensaje no se notifica. */
export function rolesToNotify(
  message: Pick<OutboxMessageDraft, 'messageType' | 'payload'>,
): readonly NotifiedRole[] {
  return audienceFor(message).map((entry) => entry.role);
}

export interface AudienceGroup {
  /** «Responsable · Líder SOC»; `null` si no se conoce el rol de la persona. */
  readonly label: string | null;
  readonly task: string | null;
  readonly recipients: readonly NotificationRecipient[];
}

/**
 * Agrupa a los mencionados por rol, en el orden de la ruta. Quien tiene varios roles aparece una
 * sola vez, en el primero. Nadie se pierde: sin rol conocido va a un grupo final sin etiqueta.
 */
export function groupByAudience(
  audience: readonly AudienceEntry[],
  recipients: readonly NotificationRecipient[],
): readonly AudienceGroup[] {
  let rest = recipients;
  const groups: AudienceGroup[] = [];
  for (const entry of audience) {
    const matched = rest.filter((recipient) => recipient.roles?.includes(entry.role));
    if (matched.length === 0) continue;
    rest = rest.filter((recipient) => !matched.includes(recipient));
    groups.push({
      label: `${DUTY_LABELS[entry.duty]} · ${ROLE_LABELS[entry.role]}`,
      task: entry.task,
      recipients: matched,
    });
  }
  if (rest.length > 0) groups.push({ label: null, task: null, recipients: rest });
  return groups;
}

export interface NotificationRecipient {
  /** UPN o correo con que Teams resuelve la mención. */
  readonly upn: string;
  readonly displayName: string;
  /** Clave de la persona para sus dispositivos (OID de Entra). */
  readonly subjectKey?: string;
  /** Roles efectivos: deciden en qué grupo de la tarjeta aparece la mención. */
  readonly roles?: readonly string[];
}

/** Destinatarios por rol; lo implementa el composition root con el padrón del grupo. */
export interface RecipientDirectory {
  recipientsFor(
    tenantId: string,
    roles: readonly NotifiedRole[],
  ): Promise<readonly NotificationRecipient[]>;
}

/** Menciones por tarjeta: más allá de esto el aviso deja de ser útil y Teams lo recorta. */
export const MAXIMUM_MENTIONS = 25;
