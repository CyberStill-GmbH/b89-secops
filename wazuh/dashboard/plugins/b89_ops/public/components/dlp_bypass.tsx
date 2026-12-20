/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Permiso temporal (bypass) de RabbitDLP en un equipo. Quien administra el DLP elige qué suspender
 * (control USB, cuarentena o ambos), durante cuánto tiempo (1 minuto a 8 horas) y por qué. El
 * agente lo aplica en su siguiente sincronización y vuelve a aplicar los controles al vencer,
 * aunque pierda la conexión. La detección y las alertas siguen activas durante el permiso.
 *
 * `BypassModalView` no tiene estado (se prueba con marcado estático); `BypassModal` guarda el
 * formulario, evita el doble envío y muestra el error de la API dentro del modal.
 */

import React, { useRef, useState } from 'react';
import {
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiCheckbox,
  EuiFieldNumber,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiSelect,
  EuiTextArea,
} from '@elastic/eui';
import type { DlpBypass, DlpBypassControl, DlpBypassGrant } from '../api/dlp';
import { ErrorCallout } from './primitives';

export const BYPASS_MAX_MINUTES = 480;
export const BYPASS_REASON_MIN = 5;
export const BYPASS_REASON_MAX = 500;

/** Duraciones rápidas, en minutos; «custom» deja escribir otra. */
export const BYPASS_DURATIONS: readonly { readonly minutes: number; readonly label: string }[] = [
  { minutes: 5, label: '5 minutos' },
  { minutes: 15, label: '15 minutos' },
  { minutes: 30, label: '30 minutos' },
  { minutes: 60, label: '1 hora' },
  { minutes: 120, label: '2 horas' },
  { minutes: 480, label: '8 horas (máximo)' },
];

export const BYPASS_CONTROL_LABEL: Record<DlpBypassControl, string> = {
  usb: 'Control USB',
  quarantine: 'Cuarentena',
};

const BYPASS_CONTROL_HELP: Record<DlpBypassControl, string> = {
  usb: 'El equipo podrá usar memorias y discos USB sin la restricción de la política (solo Windows).',
  quarantine:
    'Las copias exactas de documentos protegidos se detectan y alertan, pero no se mueven a cuarentena.',
};

export interface BypassForm {
  readonly controls: readonly DlpBypassControl[];
  /** Minutos elegidos en la lista, o 'custom'. */
  readonly preset: number | 'custom';
  /** Texto del campo de minutos cuando `preset` es 'custom'. */
  readonly customMinutes: string;
  readonly reason: string;
}

export const EMPTY_BYPASS_FORM: BypassForm = {
  controls: [],
  preset: 5,
  customMinutes: '',
  reason: '',
};

export interface BypassFormErrors {
  readonly controls?: string;
  readonly duration?: string;
  readonly reason?: string;
}

/** Duración en minutos, o null si el valor personalizado no es un entero entre 1 y 480. */
export function bypassMinutes(form: BypassForm): number | null {
  if (form.preset !== 'custom') return form.preset;
  const text = form.customMinutes.trim();
  if (!/^\d{1,3}$/u.test(text)) return null;
  const minutes = Number(text);
  return minutes >= 1 && minutes <= BYPASS_MAX_MINUTES ? minutes : null;
}

export function bypassFormErrors(form: BypassForm): BypassFormErrors {
  const reason = form.reason.trim();
  return {
    ...(form.controls.length === 0 ? { controls: 'Elige al menos un control.' } : {}),
    ...(bypassMinutes(form) === null
      ? { duration: `Escribe un número entero de minutos entre 1 y ${BYPASS_MAX_MINUTES}.` }
      : {}),
    ...(reason.length < BYPASS_REASON_MIN
      ? { reason: `Explica el motivo (al menos ${BYPASS_REASON_MIN} caracteres); queda en la auditoría.` }
      : reason.length > BYPASS_REASON_MAX
        ? { reason: `Máximo ${BYPASS_REASON_MAX} caracteres.` }
        : {}),
  };
}

/** El cuerpo para la API, o null si el formulario no es válido. */
export function bypassGrantOf(form: BypassForm): DlpBypassGrant | null {
  const minutes = bypassMinutes(form);
  if (minutes === null || Object.keys(bypassFormErrors(form)).length > 0) return null;
  const order: readonly DlpBypassControl[] = ['usb', 'quarantine'];
  return {
    controls: order.filter((control) => form.controls.includes(control)),
    durationMinutes: minutes,
    reason: form.reason.trim(),
  };
}

export function bypassControlsText(controls: readonly DlpBypassControl[]): string {
  const names = controls.map((control) => BYPASS_CONTROL_LABEL[control].toLowerCase());
  return names.length === 2 ? `${names[0]} y ${names[1]}` : (names[0] ?? '');
}

/** «4 min», «1 h 20 min», «menos de 1 min». */
export function remainingText(seconds: number): string {
  if (seconds < 60) return 'menos de 1 min';
  const minutes = Math.ceil(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (hours === 0) return `${minutes} min`;
  return rest === 0 ? `${hours} h` : `${hours} h ${rest} min`;
}

export function durationText(minutes: number): string {
  return remainingText(minutes * 60);
}

/**
 * Estado del permiso visto desde la consola, recalculado con el reloj del navegador para que la
 * cuenta atrás avance entre recargas. null si no hay permiso vigente.
 */
export function activeBypass(
  bypass: DlpBypass | null | undefined,
  now: number,
): { readonly bypass: DlpBypass; readonly remainingSeconds: number } | null {
  if (!bypass || bypass.state !== 'active') return null;
  const remainingSeconds = Math.floor((Date.parse(bypass.expiresAt) - now) / 1000);
  if (!Number.isFinite(remainingSeconds) || remainingSeconds <= 0) return null;
  return { bypass, remainingSeconds };
}

/** Aviso en la fila del equipo mientras el permiso está vigente. */
export function BypassStatus({ bypass, now }: { bypass: DlpBypass | null | undefined; now: number }) {
  const active = activeBypass(bypass, now);
  if (!active) return null;
  return (
    <span className="b89DlpBypass__status" role="status">
      <EuiBadge color="warning" iconType="clock">
        Permiso temporal
      </EuiBadge>
      <small>
        Sin {bypassControlsText(active.bypass.controls)} · quedan {remainingText(active.remainingSeconds)}
        {active.bypass.applied ? '' : ' · pendiente de aplicar en el equipo'}
      </small>
      <small className="b89Muted" title={active.bypass.reason}>
        Motivo: {active.bypass.reason}
      </small>
    </span>
  );
}

export interface BypassModalViewProps {
  readonly hostname: string;
  readonly form: BypassForm;
  readonly showErrors: boolean;
  readonly busy: boolean;
  readonly error: unknown;
  /** Permiso vigente que el nuevo reemplazaría. */
  readonly replacing: DlpBypass | null;
  /** Controles que la política publicada tiene apagados (suspenderlos no cambia nada). */
  readonly inactiveControls: readonly DlpBypassControl[];
  readonly fieldId: string;
  readonly renderError?: (error: unknown) => React.ReactNode;
  readonly onChange: (form: BypassForm) => void;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

export function BypassModalView({
  hostname,
  form,
  showErrors,
  busy,
  error,
  replacing,
  inactiveControls,
  fieldId,
  renderError,
  onChange,
  onConfirm,
  onCancel,
}: BypassModalViewProps) {
  const errors = showErrors ? bypassFormErrors(form) : {};
  const grant = bypassGrantOf(form);
  const titleId = `${fieldId}-title`;
  const toggle = (control: DlpBypassControl, on: boolean) =>
    onChange({
      ...form,
      controls: on
        ? [...form.controls.filter((item) => item !== control), control]
        : form.controls.filter((item) => item !== control),
    });
  return (
    <EuiModal
      onClose={busy ? () => undefined : onCancel}
      aria-labelledby={titleId}
      className="b89Modal b89DlpBypass"
      maxWidth={600}
    >
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id={titleId} data-b89-no-translate="">
            Permiso temporal en {hostname}
          </h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <p>
            Suspende controles solo en este equipo y durante el tiempo que elijas. Al vencer, el
            equipo los vuelve a aplicar solo, aunque esté sin conexión. Las detecciones y alertas
            siguen activas.
          </p>
          {replacing && (
            <p className="b89DlpBypass__replace" role="note">
              Este equipo ya tiene un permiso vigente (sin {bypassControlsText(replacing.controls)}). El
              nuevo lo reemplaza.
            </p>
          )}
          <EuiFormRow
            label="Qué suspender"
            fullWidth
            isInvalid={Boolean(errors.controls)}
            error={errors.controls}
          >
            <div className="b89DlpBypass__controls">
              {(['usb', 'quarantine'] as const).map((control) => (
                <div key={control}>
                  <EuiCheckbox
                    id={`${fieldId}-${control}`}
                    label={BYPASS_CONTROL_LABEL[control]}
                    checked={form.controls.includes(control)}
                    disabled={busy}
                    onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                      toggle(control, event.target.checked)
                    }
                  />
                  <small className="b89Muted">
                    {BYPASS_CONTROL_HELP[control]}
                    {inactiveControls.includes(control) &&
                      ' La política publicada ya lo tiene apagado: este permiso no cambia nada.'}
                  </small>
                </div>
              ))}
            </div>
          </EuiFormRow>
          <EuiFormRow
            label="Duración"
            fullWidth
            isInvalid={Boolean(errors.duration)}
            error={errors.duration}
          >
            <div className="b89DlpBypass__duration">
              <EuiSelect
                id={`${fieldId}-duration`}
                aria-label="Duración del permiso"
                disabled={busy}
                value={String(form.preset)}
                options={[
                  ...BYPASS_DURATIONS.map((option) => ({ value: String(option.minutes), text: option.label })),
                  { value: 'custom', text: 'Otra duración…' },
                ]}
                onChange={(event: React.ChangeEvent<HTMLSelectElement>) =>
                  onChange({
                    ...form,
                    preset: event.target.value === 'custom' ? 'custom' : Number(event.target.value),
                  })
                }
              />
              {form.preset === 'custom' && (
                <EuiFieldNumber
                  id={`${fieldId}-minutes`}
                  aria-label="Minutos"
                  placeholder="Minutos (1–480)"
                  min={1}
                  max={BYPASS_MAX_MINUTES}
                  step={1}
                  disabled={busy}
                  value={form.customMinutes}
                  isInvalid={Boolean(errors.duration)}
                  onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                    onChange({ ...form, customMinutes: event.target.value })
                  }
                />
              )}
            </div>
          </EuiFormRow>
          <EuiFormRow
            label="Motivo"
            fullWidth
            isInvalid={Boolean(errors.reason)}
            error={errors.reason}
            helpText="Queda en la auditoría junto con tu usuario, el equipo y la duración."
          >
            <EuiTextArea
              id={`${fieldId}-reason`}
              fullWidth
              rows={2}
              maxLength={BYPASS_REASON_MAX}
              disabled={busy}
              value={form.reason}
              isInvalid={Boolean(errors.reason)}
              placeholder="Ej.: copia de respaldo autorizada por TI, ticket 1234"
              onChange={(event: React.ChangeEvent<HTMLTextAreaElement>) =>
                onChange({ ...form, reason: event.target.value })
              }
            />
          </EuiFormRow>
          {grant && (
            <p className="b89DlpBypass__summary" data-b89-bypass-summary="">
              {hostname} quedará sin {bypassControlsText(grant.controls)} durante{' '}
              {durationText(grant.durationMinutes)}. El equipo lo aplica en menos de un minuto si
              está en línea.
            </p>
          )}
          {Boolean(error) && (
            <div className="b89DlpConfirm__error" role="alert">
              {renderError?.(error) ?? <ErrorCallout error={error} />}
            </div>
          )}
        </div>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onCancel} isDisabled={busy}>
          Cancelar
        </EuiButtonEmpty>
        <EuiButton
          fill
          color="warning"
          isDisabled={busy}
          isLoading={busy}
          data-b89-confirm=""
          onClick={onConfirm}
        >
          Conceder permiso
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

let nextFieldId = 0;

export function BypassModal({
  hostname,
  replacing,
  inactiveControls,
  onConfirm,
  onCancel,
  renderError,
}: {
  readonly hostname: string;
  readonly replacing: DlpBypass | null;
  readonly inactiveControls: readonly DlpBypassControl[];
  /** Resuelve si se concedió (quien llama cierra el modal); si rechaza, se muestra el error. */
  readonly onConfirm: (grant: DlpBypassGrant) => Promise<void>;
  readonly onCancel: () => void;
  readonly renderError?: (error: unknown) => React.ReactNode;
}) {
  const [fieldId] = useState(() => `b89-dlp-bypass-${++nextFieldId}`);
  const [form, setForm] = useState<BypassForm>(EMPTY_BYPASS_FORM);
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const inFlight = useRef(false);
  const confirm = async () => {
    setShowErrors(true);
    const grant = bypassGrantOf(form);
    if (!grant || inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(grant);
    } catch (reason) {
      setError(reason);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };
  return (
    <BypassModalView
      hostname={hostname}
      form={form}
      showErrors={showErrors}
      busy={busy}
      error={error}
      replacing={replacing}
      inactiveControls={inactiveControls}
      fieldId={fieldId}
      {...(renderError ? { renderError } : {})}
      onChange={setForm}
      onConfirm={() => void confirm()}
      onCancel={onCancel}
    />
  );
}

