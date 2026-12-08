import React, { useEffect, useRef, useState } from 'react';
import type { SessionInfo } from '../../common';
import { B89ApiClient, B89ApiError } from '../api/client';
import { useConsole } from './console_context';
import { useAsync } from './primitives';

type Manifest = { refs: string[]; revision: number };

/** Key the entire subtree to the access context; revealed values live only in component memory. */
export function CasePrivateFields({ caseId }: { caseId: string }) {
  const { api, session, can } = useConsole();
  if (!['investigations.read', 'alerts.read', 'events.read', 'events.read_raw'].every(can)) return null;
  return <FieldList key={JSON.stringify([caseId, session.csrfToken, session.capabilities, session.roles])}
    api={api} session={session} caseId={caseId} />;
}

function FieldList({ api, caseId, session }: { api: B89ApiClient; caseId: string; session: SessionInfo }) {
  const path = '/ai-investigations/' + encodeURIComponent(caseId) + '/private-fields';
  const manifest = useAsync(() => api.get<Manifest>(path), [api, path]);
  const [selection, setSelection] = useState('');
  const [reason, setReason] = useState('');
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const generation = useRef(0);
  const clear = () => {
    ++generation.current;
    setValue(''); setReason(''); setSelection(''); setBusy(false); setError('');
  };
  useEffect(() => {
    const hidden = () => { if (document.hidden) clear(); };
    window.addEventListener('blur', clear);
    window.addEventListener('pagehide', clear);
    document.addEventListener('visibilitychange', hidden);
    return () => {
      ++generation.current;
      window.removeEventListener('blur', clear);
      window.removeEventListener('pagehide', clear);
      document.removeEventListener('visibilitychange', hidden);
    };
  }, []);
  useEffect(() => {
    if (!value) return;
    const request = generation.current;
    let checking = false;
    const timer = window.setInterval(async () => {
      if (checking) return;
      checking = true;
      try {
        const current = await api.get<SessionInfo>('/auth/session');
        if (generation.current === request && (current.csrfToken !== session.csrfToken ||
            current.tenantId !== session.tenantId || current.subjectId !== session.subjectId ||
            current.roles.slice().sort().join() !== session.roles.slice().sort().join() ||
            current.capabilities.slice().sort().join() !== session.capabilities.slice().sort().join())) clear();
      } catch { if (generation.current === request) clear(); }
      finally { checking = false; }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [api, session, value]);
  if (manifest.error) {
    if (manifest.error instanceof B89ApiError && manifest.error.code === 'RESOURCE_UNAVAILABLE') return null;
    return <p role="status">Datos personales no disponibles. <button onClick={manifest.reload}>Reintentar</button></p>;
  }
  const data = manifest.data;
  if (!data || !Array.isArray(data.refs) || !data.refs.length) return null;
  async function reveal() {
    if (!data || !selection || !reason || busy) return;
    const request = ++generation.current;
    setBusy(true); setValue(''); setError('');
    try {
      const result = await api.post<{ ref: string; value: string }>(path + '/reveal',
        { ref: selection, reason, expectedRevision: data.revision });
      if (generation.current === request && result.ref === selection && typeof result.value === 'string') setValue(result.value);
    } catch {
      if (generation.current === request) {
        clear();
        setError('Campo no disponible. Vuelve a consultar el expediente.');
        manifest.reload();
      }
    } finally { if (generation.current === request) setBusy(false); }
  }
  return <section aria-label="Datos personales" className="b89AiSection">
    <h3>Datos personales</h3>
    <label>Identidad de la alerta <select value={selection}
      onChange={(event) => { clear(); setSelection(event.target.value); }}>
      <option value="">Elegir campo</option>
      {data.refs.map((ref, index) => <option key={ref} value={ref}>Identidad {index + 1} · {ref}</option>)}
    </select></label>
    {selection && !value && <><label>Motivo de acceso <select value={reason} disabled={busy}
      onChange={(event) => setReason(event.target.value)}>
      <option value="">Elegir motivo</option><option value="verify_identity">Verificar identidad</option>
      <option value="investigate_scope">Investigar alcance</option><option value="verify_evidence">Contrastar evidencia</option>
    </select></label> <button disabled={!reason || busy} onClick={() => void reveal()}>
      {busy ? 'Consultando…' : 'Revelar campo'}</button></>}
    {value && <><output data-b89-no-translate="">{value}</output> <button onClick={clear}>Volver a ocultar</button></>}
    {error && <p role="alert">{error}</p>}
  </section>;
}
