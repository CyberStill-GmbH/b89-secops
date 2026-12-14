/**
 * Avisos de ciclo de vida de RabbitDLP (docs/33): hoy, «equipo conectado» por Teams tras el primer
 * contacto autenticado de un equipo nuevo.
 *
 * No es una alerta ni un incidente: no pasa por el outbox del SOC, no crea casos y no cuenta en las
 * colas de triaje. Usa el canal de Teams ya configurado (`NotificationChannelRegistry`), así que la
 * URL del webhook sigue cifrada y del lado del servidor, y respeta si el canal está desactivado.
 *
 * Garantías:
 * - **Uno por equipo**: la base lo encola junto con `first_contact_at` (clave primaria por equipo y
 *   tipo). Un reintento ambiguo reutiliza el mismo `client-request-id`, que Teams Workflows usa
 *   para no publicar dos tarjetas.
 * - **Reintentable**: lease por intento con fencing (`attempt`); un fallo transitorio, ambiguo o de
 *   canal sin configurar se reprograma con espera exponencial; un rechazo permanente del destino
 *   lo cierra como `failed`. Tras `maxAttempts` queda `failed` y visible en la consola.
 * - **Sin datos sensibles**: alias, hostname, sistema, arquitectura, chasis, versión del agente y
 *   grupo. Nunca credenciales, rutas, IP ni contenido.
 */

import { randomUUID } from 'node:crypto';

import type { NotificationTransport, TeamsMessage } from '@b89/soar';

import type {
  DlpLifecycleNoticeClaim,
  DlpLifecycleNoticeResult,
  DlpPolicyStore,
} from './dlp-policy-store.js';

export const DLP_LIFECYCLE_POLICY = Object.freeze({
  intervalMs: 30_000,
  leaseMs: 2 * 60_000,
  batch: 10,
  maxAttempts: 12,
  baseDelayMs: 30_000,
  maxDelayMs: 60 * 60_000,
});

/** Códigos de fallo «permanentes» que sí merecen reintento: el canal puede configurarse después. */
const RETRYABLE_PERMANENT = new Set(['CHANNEL_DISABLED', 'CHANNEL_NOT_CONFIGURED']);

const OS_LABELS: Readonly<Record<string, string>> = {
  windows: 'Windows',
  macos: 'macOS',
  linux: 'Linux',
  unknown: 'Desconocido',
};
const CHASSIS_LABELS: Readonly<Record<string, string>> = {
  desktop: 'Escritorio',
  laptop: 'Portátil',
  tablet: 'Tableta',
  server: 'Servidor',
  virtual: 'Máquina virtual',
  unknown: 'Desconocido',
};

export interface DlpLifecycleNotifierOptions {
  readonly store: Pick<DlpPolicyStore, 'claimLifecycleNotices' | 'finishLifecycleNotice'>;
  readonly transport: NotificationTransport;
  readonly clock: () => Date;
  readonly consoleBaseUrl: string;
  readonly owner?: string;
}

function clean(value: string | null | undefined, maximum: number): string {
  return (value ?? '')
    .replace(/[\u0000-\u001f\u007f]/gu, ' ')
    .trim()
    .slice(0, maximum);
}

function consoleLink(base: string): string {
  try {
    return new URL('/app/b89-dlp', base).toString();
  } catch {
    return base;
  }
}

/** Tarjeta adaptable del aviso. Exportada para las pruebas de contenido. */
export function buildEndpointConnectedMessage(
  notice: DlpLifecycleNoticeClaim,
  consoleBaseUrl: string,
  clientRequestId: string,
): TeamsMessage {
  const hostname = clean(notice.hostname, 128) || 'Sin dato';
  const alias = clean(notice.displayName, 64);
  const title = alias ? `${alias} (${hostname})` : hostname;
  const os = OS_LABELS[notice.osFamily ?? 'unknown'] ?? 'Desconocido';
  const osVersion = clean(notice.osVersion, 64);
  const facts = [
    { title: 'Equipo', value: hostname },
    ...(alias ? [{ title: 'Alias', value: alias }] : []),
    { title: 'Sistema', value: osVersion ? `${os} ${osVersion}` : os },
    { title: 'Arquitectura', value: clean(notice.architecture, 16) || 'Desconocida' },
    {
      title: 'Tipo de equipo',
      value: CHASSIS_LABELS[notice.chassisType ?? 'unknown'] ?? 'Desconocido',
    },
    { title: 'Agente RabbitDLP', value: clean(notice.agentVersion, 48) || 'Sin dato' },
    {
      title: 'Política',
      value: notice.groupName ? `Grupo «${clean(notice.groupName, 80)}»` : 'Base (sin grupo)',
    },
    {
      title: 'Instalación',
      value:
        notice.enrollmentSource === 'download' ? 'Instalador de un clic' : 'Clave de la consola',
    },
    { title: 'Primer contacto', value: (notice.firstContactAt ?? notice.createdAt).toISOString() },
  ];
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: {
          type: 'AdaptiveCard',
          version: '1.2',
          $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
          body: [
            {
              type: 'TextBlock',
              size: 'Medium',
              weight: 'Bolder',
              wrap: true,
              text: 'RabbitDLP · Equipo conectado',
            },
            {
              type: 'TextBlock',
              wrap: true,
              text: `${title} se conectó a B89 y recibe su política. Aviso informativo: no es una alerta del SOC.`,
            },
            { type: 'FactSet', facts },
          ],
          actions: [
            {
              type: 'Action.OpenUrl',
              title: 'Abrir DLP de endpoints',
              url: consoleLink(consoleBaseUrl),
            },
          ],
        },
      },
    ],
    b89: {
      version: 'dlp-lifecycle/1',
      clientRequestId,
      aggregateId: `dlp-endpoint:${notice.endpointId}`,
    },
  };
}

export class DlpLifecycleNotifier {
  private readonly owner: string;

  public constructor(private readonly options: DlpLifecycleNotifierOptions) {
    this.owner = options.owner ?? `api:${randomUUID()}`;
  }

  /** Una pasada: reclama un lote y lo entrega. Devuelve cuántos avisos procesó. */
  public async drain(): Promise<number> {
    const claims = await this.options.store.claimLifecycleNotices({
      owner: this.owner,
      at: this.options.clock(),
      leaseMs: DLP_LIFECYCLE_POLICY.leaseMs,
      limit: DLP_LIFECYCLE_POLICY.batch,
      maxAttempts: DLP_LIFECYCLE_POLICY.maxAttempts,
    });
    for (const claim of claims) await this.deliver(claim);
    return claims.length;
  }

  private async deliver(claim: DlpLifecycleNoticeClaim): Promise<void> {
    // Mismo id en cada intento del mismo aviso: Teams descarta la tarjeta repetida.
    const clientRequestId = `dlp-${claim.kind}-${claim.endpointId}`;
    const message = buildEndpointConnectedMessage(
      claim,
      this.options.consoleBaseUrl,
      clientRequestId,
    );
    let result: DlpLifecycleNoticeResult;
    try {
      const outcome = await this.options.transport.send(message, clientRequestId);
      result = outcome.delivered
        ? { state: 'sent', at: this.options.clock() }
        : this.failure(
            claim,
            outcome.failure?.class ?? 'ambiguous',
            outcome.failure?.code ?? 'UNKNOWN',
          );
    } catch {
      result = this.failure(claim, 'ambiguous', 'TRANSPORT_ERROR');
    }
    await this.options.store.finishLifecycleNotice({
      tenantId: claim.tenantId,
      endpointId: claim.endpointId,
      kind: claim.kind,
      owner: this.owner,
      attempt: claim.attempt,
      result,
    });
  }

  private failure(
    claim: DlpLifecycleNoticeClaim,
    failureClass: string,
    code: string,
  ): DlpLifecycleNoticeResult {
    const error = code.slice(0, 64);
    const retryable = failureClass !== 'permanent' || RETRYABLE_PERMANENT.has(code);
    if (!retryable || claim.attempt >= DLP_LIFECYCLE_POLICY.maxAttempts) {
      return { state: 'failed', error };
    }
    const delay = Math.min(
      DLP_LIFECYCLE_POLICY.maxDelayMs,
      DLP_LIFECYCLE_POLICY.baseDelayMs * 2 ** (claim.attempt - 1),
    );
    return {
      state: 'retry',
      nextAttemptAt: new Date(this.options.clock().getTime() + delay),
      error,
    };
  }
}
