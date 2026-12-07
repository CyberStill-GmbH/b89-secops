/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiEmptyPrompt,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSpacer,
  EuiText,
  EuiTextArea,
  EuiTitle,
} from '@elastic/eui';
import {
  NightContainmentResponse,
  NightLease,
  NightLeaseStatus,
  releaseNightLease,
} from '../api/cloudflare_night_containment';
import { Mono, Timestamp, relativeTime } from './primitives';
import { useConsole } from './console_context';

export const LEASE_STATUS: Record<
  NightLeaseStatus,
  { label: string; color: 'success' | 'warning' | 'danger' | 'hollow' }
> = {
  claiming: { label: 'Aplicando', color: 'warning' },
  adding: { label: 'Aplicando', color: 'warning' },
  active: { label: 'Bloqueada', color: 'danger' },
  cleanup_pending: { label: 'Retirando', color: 'warning' },
  removing: { label: 'Retirando', color: 'warning' },
  removed: { label: 'Retirada', color: 'success' },
  failed: { label: 'No se aplicó', color: 'hollow' },
  unknown: { label: 'Revisar en Cloudflare', color: 'danger' },
};

export const OPEN_LEASE: ReadonlySet<NightLeaseStatus> = new Set<NightLeaseStatus>([
  'claiming',
  'adding',
  'active',
  'cleanup_pending',
  'removing',
  'unknown',
]);

function retirementLabel(lease: NightLease): string {
  if (lease.status === 'removed') return `Retirada ${relativeTime(lease.updatedAt)}`;
  if (!OPEN_LEASE.has(lease.status)) return '—';
  return new Date(lease.expiresAt).getTime() > Date.now()
    ? `Se retira ${relativeTime(lease.expiresAt)}`
    : 'Retiro en curso';
}

/** Bloqueos vigentes e historial de 72 h, con la liberación anticipada auditada. */
export function NightLeasesSection({
  data,
  onChanged,
}: {
  data: NightContainmentResponse;
  onChanged: () => void;
}) {
  const { api, can, notifications } = useConsole();
  const [selected, setSelected] = useState<NightLease | null>(null);
  const [justification, setJustification] = useState('');
  const [saving, setSaving] = useState(false);
  const canManage = can('cloudflare.block.manage') && data.canManage;
  const open = data.leases.filter((lease) => OPEN_LEASE.has(lease.status));
  const history = data.leases.filter((lease) => !OPEN_LEASE.has(lease.status));

  const confirmRelease = async () => {
    if (!selected || justification.trim().length < 8 || saving) return;
    setSaving(true);
    try {
      await releaseNightLease(api, selected, justification);
      notifications.toasts.add({
        title: `Liberación de ${selected.ip} solicitada`,
        text: 'B89 la retirará de la lista en segundos. Si vuelve a atacar esta noche, puede bloquearse de nuevo.',
        color: 'success',
      });
      setSelected(null);
      setJustification('');
      onChanged();
    } catch {
      notifications.toasts.add({
        title: 'No se pudo liberar la IP',
        text: 'Actualiza la lista: el bloqueo pudo haber cambiado o vencido.',
        color: 'danger',
      });
    } finally {
      setSaving(false);
    }
  };

  const row = (lease: NightLease) => (
    <article
      className="b89CloudflareBlock"
      key={`${lease.ip}-${lease.revision}`}
      aria-label={`Bloqueo nocturno ${lease.ip}`}
    >
      <div className="b89CloudflareBlock__main">
        <div className="b89CloudflareBlock__address">
          <h3>
            <Mono>{lease.ip}</Mono>
          </h3>
          <EuiBadge color={LEASE_STATUS[lease.status].color}>
            {LEASE_STATUS[lease.status].label}
          </EuiBadge>
        </div>
        <p className="b89CloudflareBlock__reason">
          Escaneo de rutas sensibles: 15 o más sondeos en 2 minutos (regla 101517).
        </p>
        <div className="b89CloudflareBlock__context">
          <span>
            Alerta: <Mono>{lease.alertRef}</Mono>
          </span>
        </div>
      </div>
      <dl className="b89CloudflareBlock__times">
        <div>
          <dt>Bloqueada</dt>
          <dd>
            <Timestamp iso={lease.startedAt} />
          </dd>
        </div>
        <div>
          <dt>Retiro</dt>
          <dd>{retirementLabel(lease)}</dd>
        </div>
        <div>
          <dt>Máximo</dt>
          <dd>
            <Timestamp iso={lease.hardExpiresAt} />
          </dd>
        </div>
      </dl>
      <div className="b89CloudflareBlock__action">
        {canManage && lease.canRelease ? (
          <EuiButton
            size="s"
            color="danger"
            iconType="minusInCircle"
            onClick={() => {
              setJustification('');
              setSelected(lease);
            }}
          >
            Liberar ahora
          </EuiButton>
        ) : lease.status === 'unknown' ? (
          <EuiText size="xs" color="danger">
            Estado incierto: compruébalo en la lista b89_night_auto_block
          </EuiText>
        ) : (
          <EuiText size="xs" color="subdued">
            Sin acciones
          </EuiText>
        )}
      </div>
    </article>
  );

  return (
    <section className="b89Panel" aria-labelledby="b89-night-leases-title">
      <header className="b89Panel__header">
        <div>
          <EuiTitle size="s">
            <h2 id="b89-night-leases-title">IPs bloqueadas ahora</h2>
          </EuiTitle>
          <EuiText size="xs" color="subdued">
            <p>
              Cada bloqueo dura 60 min y se extiende si la IP sigue atacando, hasta 4 h. Al vencer,
              B89 la retira solo de la lista <Mono>b89_night_auto_block</Mono>.
            </p>
          </EuiText>
        </div>
      </header>
      {open.length === 0 ? (
        <EuiEmptyPrompt
          iconType="clock"
          title={<h3>No hay IPs bloqueadas ahora</h3>}
          body={
            <p>
              {data.enabled
                ? 'Cuando una IP escanee rutas sensibles de noche aparecerá aquí con su alerta y la hora de retiro.'
                : 'La contención está apagada: no se bloquea ninguna IP automáticamente.'}
            </p>
          }
        />
      ) : (
        <div className="b89CloudflareBlocks__list" aria-live="polite">
          {open.map(row)}
        </div>
      )}
      {history.length > 0 && (
        <>
          <EuiSpacer size="l" />
          <EuiTitle size="xs">
            <h3>Retiradas en las últimas 72 horas</h3>
          </EuiTitle>
          <EuiSpacer size="s" />
          <div className="b89CloudflareBlocks__list">{history.map(row)}</div>
        </>
      )}

      {selected && (
        <EuiModal
          onClose={() => !saving && setSelected(null)}
          aria-labelledby="b89-night-release-title"
        >
          <EuiModalHeader>
            <EuiModalHeaderTitle id="b89-night-release-title">
              Liberar <Mono>{selected.ip}</Mono>
            </EuiModalHeaderTitle>
          </EuiModalHeader>
          <EuiModalBody>
            <EuiText size="s">
              <p>
                B89 adelanta el vencimiento y retira la IP de la lista nocturna en los próximos
                segundos. Si vuelve a escanear esta noche, puede bloquearse otra vez; para que nunca
                se bloquee, agrégala a <Mono>b89_no_auto_block</Mono>.
              </p>
            </EuiText>
            <EuiSpacer size="m" />
            <EuiFormRow
              label="Motivo (obligatorio)"
              helpText="Queda en la auditoría del SOC."
              isInvalid={justification.length > 0 && justification.trim().length < 8}
              error={
                justification.length > 0 && justification.trim().length < 8
                  ? 'Escribe al menos 8 caracteres.'
                  : undefined
              }
            >
              <EuiTextArea
                value={justification}
                rows={3}
                maxLength={500}
                autoFocus
                onChange={(event) => setJustification(event.target.value.slice(0, 500))}
                placeholder="Ej.: IP de un aliado verificada por teléfono."
                aria-label="Motivo para liberar la IP"
              />
            </EuiFormRow>
          </EuiModalBody>
          <EuiModalFooter>
            <EuiButtonEmpty onClick={() => setSelected(null)} disabled={saving}>
              Cancelar
            </EuiButtonEmpty>
            <EuiButton
              color="danger"
              fill
              isLoading={saving}
              disabled={justification.trim().length < 8 || saving}
              onClick={() => void confirmRelease()}
            >
              Liberar ahora
            </EuiButton>
          </EuiModalFooter>
        </EuiModal>
      )}
    </section>
  );
}
