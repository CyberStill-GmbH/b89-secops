import React, { useEffect, useRef, useState } from 'react';
import {
  EuiButton,
  EuiButtonEmpty,
  EuiFieldSearch,
  EuiFieldText,
  EuiFormRow,
  EuiLoadingContent,
  EuiSelect,
} from '@elastic/eui';
import { getDlpPolicy, DlpEndpoint, DlpPolicy } from '../api/dlp';
import { useConsole } from './console_context';
import { ErrorCallout } from './primitives';

const steps = ['Nombre y política', 'Seleccionar equipos', 'Revisar y crear'];
type Group = { id: string; name: string };

export function DlpGroupWizard({
  groups,
  endpoints,
  onCancel,
  onCreated,
}: {
  groups: readonly Group[];
  endpoints: readonly DlpEndpoint[] | null;
  onCancel: () => void;
  onCreated: (group: Group) => void;
}) {
  const { api } = useConsole();
  const [step, setStep] = useState(0);
  const [name, setName] = useState('');
  const [mode, setMode] = useState<'inherit' | 'copy'>('inherit');
  const [source, setSource] = useState('base');
  const [policy, setPolicy] = useState<DlpPolicy | null>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<DlpEndpoint[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [retry, setRetry] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const activeSource = mode === 'inherit' ? 'base' : source;
  useEffect(() => {
    let active = true;
    setPolicy(null);
    setLoadError(null);
    getDlpPolicy(api, activeSource === 'base' ? undefined : activeSource)
      .then((result) => {
        if (active) setPolicy(result);
      })
      .catch((reason) => {
        if (active) setLoadError(reason);
      });
    return () => {
      active = false;
    };
  }, [api, activeSource, retry]);
  useEffect(() => {
    heading.current?.focus();
  }, [step]);
  const groupName = (id?: string | null) => groups.find((g) => g.id === id)?.name ?? 'Sin asignar';
  const origin = activeSource === 'base' ? 'Política base' : groupName(activeSource);
  const duplicate = groups.some((g) => g.name.toLowerCase() === name.trim().toLowerCase());
  const available = endpoints?.filter(
    (e) => !e.revokedAt && (e.hostname ?? e.id).toLowerCase().includes(query.trim().toLowerCase()),
  );
  const create = async () => {
    if (!policy || busy) return;
    setBusy(true);
    setError(null);
    try {
      const group = await api.post<Group>('/dlp/groups', {
        name: name.trim(),
        source: mode === 'inherit' ? null : source,
        expectedRevision: policy.revision,
        members: selected.map((e) => ({ id: e.id, expectedRevision: e.assignmentRevision ?? 0 })),
      });
      onCreated(group);
    } catch (reason) {
      setError(reason);
      setBusy(false);
    }
  };
  return (
    <section className="b89Panel b89GroupWizard" aria-label="Crear grupo DLP">
      <ol className="b89GroupWizard__steps">
        {steps.map((label, i) => (
          <li key={label} aria-current={i === step ? 'step' : undefined}>
            <span>{i + 1}</span>
            {label}
          </li>
        ))}
      </ol>
      <div>
        <h3 ref={heading} tabIndex={-1}>
          {steps[step]}
        </h3>
        {step === 0 && (
          <>
            <EuiFormRow
              label="Nombre del grupo"
              isInvalid={duplicate}
              error="Ya existe un grupo con ese nombre."
            >
              <EuiFieldText
                value={name}
                maxLength={80}
                placeholder="Por ejemplo, Finanzas"
                onChange={(e) => setName(e.target.value)}
              />
            </EuiFormRow>
            <fieldset>
              <legend>Política de protección</legend>
              <label className="b89GroupChoice">
                <input
                  type="radio"
                  name="policyMode"
                  checked={mode === 'inherit'}
                  onChange={() => setMode('inherit')}
                />
                <span>
                  <strong>Heredar la política base</strong>El grupo recibirá los cambios que
                  publiques en la base.
                </span>
              </label>
              <label className="b89GroupChoice">
                <input
                  type="radio"
                  name="policyMode"
                  checked={mode === 'copy'}
                  onChange={() => setMode('copy')}
                />
                <span>
                  <strong>Crear una política propia</strong>Copia una política publicada. Podrás
                  editar sus reglas, huellas y control USB dentro del grupo.
                </span>
              </label>
            </fieldset>
            {mode === 'copy' && (
              <EuiFormRow label="Copiar desde">
                <EuiSelect
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                  options={[
                    { value: 'base', text: 'Política base' },
                    ...groups.map((g) => ({ value: g.id, text: g.name })),
                  ]}
                />
              </EuiFormRow>
            )}
          </>
        )}
        {step === 1 && (
          <>
            <p>
              Selecciona hasta 100 equipos o continúa con el grupo vacío. Los equipos elegidos
              recibirán la política al sincronizar.
            </p>
            <EuiFieldSearch
              aria-label="Buscar equipo"
              placeholder="Buscar por nombre de equipo"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <p role="status">{selected.length} seleccionados</p>
            <div className="b89GroupWizard__members">
              {available === undefined ? (
                <p>Inventario pendiente de lectura.</p>
              ) : !available.length ? (
                <p>Sin equipos que coincidan.</p>
              ) : (
                available.map((e) => {
                  const checked = selected.some((item) => item.id === e.id);
                  return (
                    <label key={e.id}>
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!checked && selected.length >= 100}
                        onChange={() =>
                          setSelected((prev) =>
                            checked ? prev.filter((item) => item.id !== e.id) : [...prev, e],
                          )
                        }
                      />
                      <strong>{e.hostname ?? e.id}</strong>
                      <span>{groupName(e.groupId)}</span>
                    </label>
                  );
                })
              )}
            </div>
          </>
        )}
        {step === 2 && (
          <>
            <dl className="b89GroupWizard__summary">
              <dt>Nombre</dt>
              <dd>{name.trim()}</dd>
              <dt>Política</dt>
              <dd>
                {mode === 'inherit' ? 'Heredada de la base' : `Copia independiente de ${origin}`}
              </dd>
              <dt>Equipos</dt>
              <dd>{selected.length}</dd>
            </dl>
            {!!selected.length && (
              <details>
                <summary>Ver equipos y grupos de origen</summary>
                <ul>
                  {selected.map((e) => (
                    <li key={e.id}>
                      {e.hostname ?? e.id} · {groupName(e.groupId)}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </>
        )}
        {step !== 1 &&
          (loadError ? (
            <ErrorCallout error={loadError} onRetry={() => setRetry((n) => n + 1)} />
          ) : !policy ? (
            <EuiLoadingContent lines={2} />
          ) : (
            <p className="b89GroupWizard__policy">
              {origin} · Revisión {policy.revision} · {policy.enabledRuleIds.length} reglas
              configuradas · {policy.fingerprintsSha256.length} huellas · USB{' '}
              {policy.usbControl.enabled
                ? policy.usbControl.access === 'read-only'
                  ? 'solo lectura'
                  : 'bloqueado'
                : 'sin restricción'}
            </p>
          ))}
        {!!error && (
          <ErrorCallout
            error={error}
            onRetry={() => {
              setError(null);
              setRetry((n) => n + 1);
              setSelected([]);
              setStep(0);
            }}
          />
        )}
        <footer>
          <EuiButtonEmpty onClick={onCancel} isDisabled={busy}>
            Cancelar
          </EuiButtonEmpty>
          {step > 0 && (
            <EuiButtonEmpty onClick={() => setStep(step - 1)} isDisabled={busy}>
              Atrás
            </EuiButtonEmpty>
          )}
          <EuiButton
            fill
            isLoading={busy}
            isDisabled={!name.trim() || duplicate || !policy || busy}
            onClick={() => (step === 2 ? void create() : setStep(step + 1))}
          >
            {step === 2 ? 'Crear grupo' : 'Siguiente'}
          </EuiButton>
        </footer>
      </div>
    </section>
  );
}
