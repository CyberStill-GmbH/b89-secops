/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

/**
 * Confirmación escrita para acciones DLP destructivas (al estilo de AWS): el modal explica qué
 * pasará y el botón peligroso solo se habilita cuando la persona escribe exactamente el nombre del
 * recurso. Un clic accidental en «Revocar» ya no basta para dejar un equipo sin protección.
 *
 * `TypedConfirmModalView` no tiene estado (se prueba con marcado estático); `TypedConfirmModal`
 * guarda lo escrito, evita el doble envío y muestra el error de la API dentro del modal.
 */

import React, { useRef, useState } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiFieldText,
  EuiFormRow,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
} from '@elastic/eui';
import type { DlpEgressProtection, DlpPolicy, DlpUsbControlPolicy } from '../api/dlp';
import { NO_EGRESS_PROTECTION, ruleLabel, USB_MODE_LABEL, usbModeOf } from './dlp_model';
import type { UsbMode } from './dlp_model';
import { ErrorCallout } from './primitives';

/**
 * ¿Lo escrito coincide con el nombre pedido? Se ignoran espacios al inicio y al final (al pegar
 * suelen colarse); mayúsculas y minúsculas sí cuentan, como en el nombre que muestra la fila.
 */
export function confirmationMatches(typed: string, expected: string): boolean {
  return expected.length > 0 && typed.trim() === expected;
}

const USB_STRICTNESS: Record<UsbMode, number> = { off: 0, 'read-only': 1, block: 2, defender: 2 };

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * Qué protección quita un cambio de política, en frases para el modal. Vacío si el cambio solo
 * agrega o endurece: en ese caso se guarda sin confirmación escrita.
 */
export function protectionReductions(
  policy: Pick<
    DlpPolicy,
    | 'enabledRuleIds'
    | 'fingerprintsSha256'
    | 'quarantineExactFingerprints'
    | 'usbControl'
    | 'egressProtection'
    | 'fingerprintsTextV1'
  >,
  rules: readonly string[],
  fingerprints: readonly string[],
  quarantineExactFingerprints: boolean,
  usbControl: DlpUsbControlPolicy,
  egressProtection: DlpEgressProtection = policy.egressProtection ?? NO_EGRESS_PROTECTION,
  textFingerprints: readonly string[] = policy.fingerprintsTextV1 ?? [],
): string[] {
  const lines: string[] = [];
  const after = new Set(rules);
  const disabled = policy.enabledRuleIds.filter((id) => !after.has(id));
  if (disabled.length) {
    lines.push(
      `Desactiva ${plural(disabled.length, 'regla', 'reglas')}: ${disabled.map(ruleLabel).join(', ')}.`,
    );
  }
  const kept = new Set(fingerprints);
  const removed = policy.fingerprintsSha256.filter((hash) => !kept.has(hash)).length;
  if (removed) {
    lines.push(
      `Deja de proteger ${plural(removed, 'documento registrado', 'documentos registrados')} por huella.`,
    );
  }
  const textKept = new Set(textFingerprints);
  const textRemoved = (policy.fingerprintsTextV1 ?? []).filter(
    (fingerprint) => !textKept.has(fingerprint),
  ).length;
  if (textRemoved) {
    lines.push(
      `Deja de proteger ${plural(textRemoved, 'documento por contenido', 'documentos por contenido')}.`,
    );
  }
  if (policy.quarantineExactFingerprints && !quarantineExactFingerprints) {
    lines.push('Apaga la cuarentena: las copias exactas solo generarán alertas.');
  }
  const before = usbModeOf(policy.usbControl);
  const next = usbModeOf(usbControl);
  if (USB_STRICTNESS[next] < USB_STRICTNESS[before]) {
    lines.push(
      `Relaja el control de USB: de «${USB_MODE_LABEL[before]}» a «${USB_MODE_LABEL[next]}».`,
    );
  }
  const encryption = policy.egressProtection ?? NO_EGRESS_PROTECTION;
  if (encryption.mode === 'egress') {
    const folders = encryption.egressRoots.filter(
      (root) => !egressProtection.egressRoots.includes(root),
    );
    if (egressProtection.mode === 'off') {
      lines.push('Apaga el cifrado: los archivos sensibles copiados a un USB saldrán legibles.');
    } else if (folders.length) {
      lines.push(`Deja de cifrar lo que se copie en: ${folders.join(', ')}.`);
    }
  }
  return lines;
}

export interface TypedConfirmContent {
  /** Pregunta del encabezado: «¿Revocar PC-FINANZAS-01?». */
  readonly title: string;
  /** Qué pasará, una consecuencia por elemento. */
  readonly consequences: readonly React.ReactNode[];
  /** Texto que hay que escribir para habilitar la acción (p. ej., el nombre del equipo). */
  readonly phrase: string;
  /** Rótulo del campo: «Escribe el nombre del equipo para confirmar». */
  readonly phraseLabel: string;
  /** Botón peligroso: «Revocar equipo». */
  readonly confirmLabel: string;
}

export interface TypedConfirmViewProps extends TypedConfirmContent {
  readonly fieldId: string;
  readonly typed: string;
  readonly busy: boolean;
  readonly error: unknown;
  readonly renderError?: (error: unknown) => React.ReactNode;
  readonly onTypedChange: (value: string) => void;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

export function TypedConfirmModalView({
  title,
  consequences,
  phrase,
  phraseLabel,
  confirmLabel,
  fieldId,
  typed,
  busy,
  error,
  renderError,
  onTypedChange,
  onConfirm,
  onCancel,
}: TypedConfirmViewProps) {
  const matches = confirmationMatches(typed, phrase);
  const mismatch = typed.trim().length >= phrase.length && !matches;
  const titleId = `${fieldId}-title`;
  return (
    <EuiModal
      onClose={busy ? () => undefined : onCancel}
      initialFocus={`#${fieldId}`}
      aria-labelledby={titleId}
      className="b89Modal b89DlpConfirm"
      maxWidth={560}
    >
      {/* Sin <form>: EuiModal necesita encabezado, cuerpo y pie como hijos directos para el
          desplazamiento interno. Enter en el campo confirma igual que el botón. */}
      <EuiModalHeader>
        <EuiModalHeaderTitle>
          <h2 id={titleId} className="b89DlpConfirm__title" data-b89-no-translate="">
            {title}
          </h2>
        </EuiModalHeaderTitle>
      </EuiModalHeader>
      <EuiModalBody>
        <div lang="es-PE" translate="no">
          <p className="b89DlpConfirm__lead">Esta acción no se puede deshacer:</p>
          <ul className="b89DlpConfirm__consequences">
            {consequences.map((item, index) => (
              <li key={index}>{item}</li>
            ))}
          </ul>
          <EuiFormRow
            label={phraseLabel}
            fullWidth
            isInvalid={mismatch}
            error={mismatch ? 'No coincide. Revisa mayúsculas, guiones y puntos.' : undefined}
            helpText={
              <span>
                Escribe{' '}
                <code className="b89DlpConfirm__phrase" data-b89-no-translate="">
                  {phrase}
                </code>{' '}
                tal como aparece.
              </span>
            }
          >
            <EuiFieldText
              id={fieldId}
              fullWidth
              value={typed}
              isInvalid={mismatch}
              disabled={busy}
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              data-b89-no-translate=""
              onChange={(event: React.ChangeEvent<HTMLInputElement>) =>
                onTypedChange(event.target.value)
              }
              onKeyDown={(event: React.KeyboardEvent<HTMLInputElement>) => {
                if (event.key !== 'Enter') return;
                event.preventDefault();
                if (matches && !busy) onConfirm();
              }}
            />
          </EuiFormRow>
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
          color="danger"
          isDisabled={!matches || busy}
          isLoading={busy}
          data-b89-confirm=""
          onClick={onConfirm}
        >
          {confirmLabel}
        </EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

let nextFieldId = 0;

export function TypedConfirmModal({
  onConfirm,
  onCancel,
  renderError,
  ...content
}: TypedConfirmContent & {
  /** Resuelve si la acción se completó (quien llama cierra el modal); si rechaza, se muestra el error. */
  readonly onConfirm: () => Promise<void>;
  readonly onCancel: () => void;
  readonly renderError?: (error: unknown) => React.ReactNode;
}) {
  const [fieldId] = useState(() => `b89-dlp-confirm-${++nextFieldId}`);
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // El estado de React llega tarde para un doble clic o Enter repetido: la referencia es inmediata.
  const inFlight = useRef(false);
  const mounted = useRef(true);
  React.useEffect(
    () => () => {
      mounted.current = false;
    },
    [],
  );

  const confirm = async () => {
    if (inFlight.current || !confirmationMatches(typed, content.phrase)) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
    } catch (reason) {
      if (mounted.current) setError(reason);
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  };

  return (
    <TypedConfirmModalView
      {...content}
      fieldId={fieldId}
      typed={typed}
      busy={busy}
      error={error}
      renderError={renderError}
      onTypedChange={(value) => {
        setTyped(value);
        if (error) setError(null);
      }}
      onConfirm={() => void confirm()}
      onCancel={() => {
        if (!inFlight.current) onCancel();
      }}
    />
  );
}
