/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useMemo, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiEmptyPrompt,
  EuiFieldSearch,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiLoadingContent,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSelect,
  EuiSpacer,
  EuiText,
  EuiTextArea,
  EuiTitle,
} from '@elastic/eui';
import { CloudflareBlock, CloudflareBlockStatus, getCloudflareBlocks, unblockCloudflareIp } from '../api/cloudflare_blocks';
import { ErrorCallout, Mono, Timestamp, relativeTime, useAsync } from './primitives';
import { useConsole } from './console_context';

type UnblockMode = 'once' | 'false_positive';
type StatusFilter = 'active' | 'all' | 'history';

const STATUS: Record<CloudflareBlockStatus, { label: string; color: 'success' | 'warning' | 'danger' | 'hollow' }> = {
  blocked: { label: 'Bloqueada', color: 'danger' },
  active: { label: 'Bloqueada', color: 'danger' },
  unblocking: { label: 'Retirada en proceso', color: 'warning' },
  unblocked: { label: 'Desbloqueada', color: 'success' },
  expired: { label: 'Venció', color: 'hollow' },
  failed: { label: 'No se pudo retirar', color: 'danger' },
};

const EXCLUSION_OPTIONS = [
  { value: '24', text: '24 horas' },
  { value: '168', text: '7 días' },
];

function isCurrentlyBlocked(status: CloudflareBlockStatus): boolean {
  return status === 'blocked' || status === 'active' || status === 'unblocking' || status === 'failed';
}

function expirationLabel(expiresAt: string | null): string {
  if (!expiresAt) return 'Sin vencimiento informado';
  const remaining = new Date(expiresAt).getTime() - Date.now();
  if (remaining <= 0) return 'Vencimiento pendiente de confirmar';
  return `Vence ${relativeTime(expiresAt)}`;
}

function CloudflareBlockRow({
  block,
  canManage,
  onUnblock,
}: {
  block: CloudflareBlock;
  canManage: boolean;
  onUnblock: (block: CloudflareBlock) => void;
}) {
  const status = STATUS[block.status];
  const details = [block.reason, block.zoneName, block.source]
    .filter((value): value is string => Boolean(value?.trim()));

  return (
    <article className="b89CloudflareBlock" aria-labelledby={`b89-cf-block-${block.id}`}>
      <div className="b89CloudflareBlock__main">
        <div className="b89CloudflareBlock__address">
          <h3 id={`b89-cf-block-${block.id}`}>
            <Mono>{block.ip}</Mono>
          </h3>
          <EuiBadge color={status.color}>{status.label}</EuiBadge>
        </div>
        <p className="b89CloudflareBlock__reason">
          {block.reason || 'El SOAR bloqueó esta IP tras detectar actividad de ataque.'}
        </p>
        <div className="b89CloudflareBlock__context">
          {block.zoneName && <span>Zona: {block.zoneName}</span>}
          {block.source && <span>Origen: {block.source}</span>}
          {block.alertId && <span>Alerta: <Mono>{block.alertId}</Mono></span>}
        </div>
      </div>

      <dl className="b89CloudflareBlock__times">
        <div>
          <dt>Bloqueada</dt>
          <dd><Timestamp iso={block.firstSeenAt} /></dd>
        </div>
        <div>
          <dt>Retiro automático</dt>
          <dd>{expirationLabel(block.expiresAt)}</dd>
        </div>
      </dl>

      <div className="b89CloudflareBlock__action">
        {canManage && block.canUnblock && isCurrentlyBlocked(block.status) ? (
          <EuiButton
            size="s"
            color="danger"
            iconType="minusInCircle"
            onClick={() => onUnblock(block)}
          >
            {block.status === 'failed' ? 'Reintentar retiro' : 'Desbloquear IP'}
          </EuiButton>
        ) : block.status === 'unblocking' ? (
          <EuiText size="xs" color="subdued">Esperando confirmación de Cloudflare</EuiText>
        ) : block.status === 'failed' ? (
          <EuiText size="xs" color="danger">Cloudflare no confirmó el retiro</EuiText>
        ) : (
          <EuiText size="xs" color="subdued">Sin acciones disponibles</EuiText>
        )}
      </div>
    </article>
  );
}

/** Panel de control de las IP bloqueadas por los playbooks de B89 Respond. */
export function CloudflareBlocksPanel() {
  const { api, can, notifications } = useConsole();
  const allowedToRead = can('cloudflare.block.read');
  const allowedToManage = can('cloudflare.block.manage');
  const state = useAsync(() => getCloudflareBlocks(api), [api, allowedToRead]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('active');
  const [selected, setSelected] = useState<CloudflareBlock | null>(null);
  const [mode, setMode] = useState<UnblockMode>('once');
  const [exclusionHours, setExclusionHours] = useState<24 | 168>(24);
  const [justification, setJustification] = useState('');
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ color: 'success' | 'warning' | 'danger'; title: string; text?: string } | null>(null);
  const canManage = allowedToManage && state.data?.canManage === true;

  const activeCount = (state.data?.items ?? []).filter((block) => isCurrentlyBlocked(block.status)).length;
  const visibleItems = useMemo(() => {
    const query = search.trim().toLocaleLowerCase('es');
    return (state.data?.items ?? []).filter((block) => {
      const active = isCurrentlyBlocked(block.status);
      if (statusFilter === 'active' && !active) return false;
      if (statusFilter === 'history' && active) return false;
      if (!query) return true;
      return [block.ip, block.reason, block.zoneName, block.source, block.alertId]
        .some((value) => value?.toLocaleLowerCase('es').includes(query));
    });
  }, [search, state.data, statusFilter]);

  const openUnblock = (block: CloudflareBlock) => {
    setFeedback(null);
    setMode('once');
    setExclusionHours(24);
    setJustification('');
    setSelected(block);
  };

  const closeUnblock = () => {
    if (saving) return;
    setSelected(null);
    setJustification('');
  };

  const confirmUnblock = async () => {
    if (!selected || justification.trim().length < 8 || saving) return;
    setSaving(true);
    try {
      const result = await unblockCloudflareIp(
        api,
        selected,
        justification,
        mode,
        mode === 'false_positive' ? exclusionHours : undefined,
      );
      setSelected(null);
      setJustification('');
      if (
        result.blockStatus === 'failed' ||
        result.unblockStatus === 'failed' ||
        result.exclusionStatus === 'failed' ||
        (mode === 'false_positive' && result.exclusionStatus === 'not_requested')
      ) {
        setFeedback({
          color: 'danger',
          title: 'Cloudflare no confirmó todos los cambios',
          text: 'La IP puede seguir bloqueada o volver a bloquearse. Revisa el estado antes de cerrar el caso.',
        });
        notifications.toasts.add({
          title: 'No se confirmó el desbloqueo',
          color: 'danger',
        });
      } else if (result.blockStatus === 'unblocking' || result.unblockStatus === 'pending' || result.exclusionStatus === 'pending') {
        setFeedback({
          color: 'warning',
          title: 'Solicitud pendiente de confirmación',
          text: result.exclusionStatus === 'pending'
            ? 'El desbloqueo o la exclusión aún no están confirmados. No se puede asegurar que el SOAR no vuelva a bloquear esta IP.'
            : 'Cloudflare aún está procesando el desbloqueo. La IP seguirá marcada como pendiente hasta recibir confirmación.',
        });
        notifications.toasts.add({
          title: 'Solicitud enviada; falta confirmación',
          color: 'warning',
        });
      } else {
        const expiry = result.exclusionExpiresAt
          ? new Date(result.exclusionExpiresAt).toLocaleString('es-PE', {
              year: 'numeric',
              month: 'short',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit',
              timeZone: 'America/Lima',
            })
          : null;
        const exclusionApplied = mode === 'false_positive' && result.exclusionStatus === 'applied';
        setFeedback({
          color: 'success',
          title: exclusionApplied ? 'IP desbloqueada y excluida' : 'IP desbloqueada',
          text: exclusionApplied
            ? `La exclusión está activa hasta ${expiry ?? (exclusionHours === 24 ? 'dentro de 24 horas' : 'dentro de 7 días')}.`
            : 'El desbloqueo quedó confirmado. Si la actividad vuelve a cumplir la regla, el SOAR podría bloquearla de nuevo.',
        });
        notifications.toasts.add({
          title: exclusionApplied ? 'IP desbloqueada y excluida' : 'IP desbloqueada',
          color: 'success',
        });
      }
      state.reload();
    } catch {
      setFeedback({
        color: 'danger',
        title: 'No se pudo enviar el desbloqueo',
        text: 'La IP no se ha marcado como desbloqueada. Actualiza la lista y vuelve a intentarlo.',
      });
      notifications.toasts.add({ title: 'No se pudo desbloquear la IP', color: 'danger' });
    } finally {
      setSaving(false);
    }
  };

  if (!allowedToRead || state.data?.configured === false) return null;

  if (state.loading && !state.data) {
    return <section className="b89Panel" aria-labelledby="b89-cloudflare-blocks-title"><EuiLoadingContent lines={3} /></section>;
  }

  return (
    <section className="b89Panel" aria-labelledby="b89-cloudflare-blocks-title">
      <header className="b89Panel__header">
        <div>
          <EuiTitle size="s"><h2 id="b89-cloudflare-blocks-title">IPs bloqueadas por el SOAR</h2></EuiTitle>
          <EuiText size="xs" color="subdued">
            <p>Revisa qué provocó el bloqueo, cuándo vence y retíralo si fue un falso positivo.</p>
          </EuiText>
        </div>
        <EuiFlexGroup gutterSize="s" alignItems="center" responsive>
          <EuiFlexItem grow={false}>
            <EuiBadge color={activeCount > 0 ? 'danger' : 'hollow'}>
              {activeCount} {activeCount === 1 ? 'IP bloqueada o pendiente' : 'IPs bloqueadas o pendientes'}
            </EuiBadge>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty iconType="refresh" size="s" onClick={state.reload} isLoading={state.loading}>
              Actualizar
            </EuiButtonEmpty>
          </EuiFlexItem>
        </EuiFlexGroup>
      </header>

      {feedback && (
        <EuiCallOut color={feedback.color} title={feedback.title} size="s">
          {feedback.text && <p>{feedback.text}</p>}
        </EuiCallOut>
      )}
      {state.error && <ErrorCallout error={state.error} onRetry={state.reload} />}
      {!state.error && state.data && !state.data.canManage && (
        <EuiCallOut color="warning" title="Tu cuenta puede consultar, pero no retirar bloqueos" size="s">
          <p>Un administrador de plataforma puede desbloquear la IP desde esta misma lista.</p>
        </EuiCallOut>
      )}

      <EuiSpacer size="m" />
      <EuiFlexGroup responsive alignItems="flexEnd" gutterSize="m">
        <EuiFlexItem>
          <EuiFormRow label="Buscar por IP, causa, zona o alerta">
            <EuiFieldSearch
              fullWidth
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Ej.: 203.0.113.8 o escaneo de rutas"
              aria-label="Buscar IP bloqueada"
            />
          </EuiFormRow>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFormRow label="Mostrar">
            <EuiSelect
              options={[
                { value: 'active', text: 'Bloqueadas ahora' },
                { value: 'history', text: 'Historial de retiros y vencimientos' },
                { value: 'all', text: 'Todas' },
              ]}
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
              aria-label="Filtrar bloqueos por estado"
            />
          </EuiFormRow>
        </EuiFlexItem>
      </EuiFlexGroup>

      <EuiSpacer size="m" />
      {visibleItems.length === 0 ? (
        <EuiEmptyPrompt
          title={<h3>{state.data?.items.length ? 'No hay resultados' : 'No hay IPs bloqueadas'}</h3>}
          body={<p>{state.data?.items.length
            ? 'Prueba con otra IP o cambia el filtro de estado.'
            : 'Los bloqueos que aplique el SOAR aparecerán aquí con su causa y vencimiento.'}</p>}
          iconType="globe"
        />
      ) : (
        <div className="b89CloudflareBlocks__list" aria-live="polite">
          {visibleItems.map((block) => (
            <CloudflareBlockRow
              key={block.id}
              block={block}
              canManage={canManage}
              onUnblock={openUnblock}
            />
          ))}
        </div>
      )}

      {selected && (
        <EuiModal onClose={closeUnblock} aria-labelledby="b89-cloudflare-unblock-title">
          <EuiModalHeader>
            <EuiModalHeaderTitle id="b89-cloudflare-unblock-title">Retirar bloqueo de IP</EuiModalHeaderTitle>
          </EuiModalHeader>
          <EuiModalBody>
            <EuiText>
              <p>Vas a retirar el bloqueo de <Mono>{selected.ip}</Mono> en Cloudflare.</p>
              <p><strong>Causa registrada:</strong> {selected.reason || 'No especificada'}</p>
            </EuiText>
            <EuiSpacer size="m" />

            <fieldset className="b89CloudflareBlocks__choices">
              <legend>¿Qué debe hacer el SOAR después?</legend>
              <label>
                <input
                  type="radio"
                  name="b89-cloudflare-unblock-mode"
                  value="once"
                  checked={mode === 'once'}
                  onChange={() => setMode('once')}
                />
                <span><strong>Desbloquear esta vez</strong><small>Si vuelve a cumplir la regla, podrá bloquearse de nuevo.</small></span>
              </label>
              <label>
                <input
                  type="radio"
                  name="b89-cloudflare-unblock-mode"
                  value="false_positive"
                  checked={mode === 'false_positive'}
                  onChange={() => setMode('false_positive')}
                />
                <span><strong>Falso positivo: solicitar exclusión</strong><small>La exclusión evitará nuevos bloqueos cuando el SOAR confirme que quedó aplicada.</small></span>
              </label>
            </fieldset>

            {mode === 'false_positive' && (
              <>
                <EuiSpacer size="m" />
                <EuiFormRow label="Duración de la exclusión">
                  <EuiSelect
                    options={EXCLUSION_OPTIONS}
                    value={String(exclusionHours)}
                    onChange={(event) => setExclusionHours(Number(event.target.value) as 24 | 168)}
                    aria-label="Duración de la exclusión por falso positivo"
                  />
                </EuiFormRow>
              </>
            )}

            <EuiSpacer size="m" />
            <EuiFormRow
              label="Motivo (obligatorio)"
              helpText="Se guardará en la auditoría del SOC. No incluyas secretos ni datos personales."
              isInvalid={justification.length > 0 && justification.trim().length < 8}
              error={justification.length > 0 && justification.trim().length < 8 ? 'Escribe al menos 8 caracteres.' : undefined}
            >
              <EuiTextArea
                value={justification}
                onChange={(event) => setJustification(event.target.value.slice(0, 500))}
                placeholder="Ej.: IP del proveedor verificada; el escaneo fue una prueba autorizada."
                rows={3}
                maxLength={500}
                autoFocus
                aria-label="Motivo para retirar el bloqueo"
              />
            </EuiFormRow>
          </EuiModalBody>
          <EuiModalFooter>
            <EuiButtonEmpty onClick={closeUnblock} disabled={saving}>Cancelar</EuiButtonEmpty>
            <EuiButton
              color="danger"
              fill
              isLoading={saving}
              disabled={justification.trim().length < 8 || saving}
              onClick={() => void confirmUnblock()}
            >
              {mode === 'false_positive' ? 'Solicitar desbloqueo y exclusión' : 'Confirmar desbloqueo'}
            </EuiButton>
          </EuiModalFooter>
        </EuiModal>
      )}
    </section>
  );
}
