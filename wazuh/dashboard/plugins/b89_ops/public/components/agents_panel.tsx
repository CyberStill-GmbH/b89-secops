import React, { useEffect, useState } from 'react';
import {
  EuiBasicTable,
  EuiButton,
  EuiButtonEmpty,
  EuiCallOut,
  EuiFieldText,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFormRow,
  EuiSelect,
  EuiSpacer,
} from '@elastic/eui';
import { useConsole } from './console_context';

interface Agent {
  name: string;
  email: string;
  tier: string;
  revision: number;
  enabled: boolean;
  configured?: boolean;
}
interface AgentPage {
  items: Agent[];
  next: string | null;
  writable: boolean;
}
interface Credential {
  clientId: string;
  clientSecret: string;
}
const tiers = ['L1', 'L2', 'L3', 'Lectura'].map((value) => ({ value, text: value }));

export function AgentsPanel() {
  const { api, session } = useConsole();
  const [page, setPage] = useState<AgentPage | null>(null);
  const [pages, setPages] = useState(['']);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [adopt, setAdopt] = useState(false);
  const [tier, setTier] = useState('L1');
  const [credential, setCredential] = useState<Credential | null>(null);
  const after = pages[pages.length - 1];
  useEffect(() => {
    let active = true;
    setPage(null);
    api
      .get<AgentPage>('/admin/agents', { after })
      .then((result) => {
        if (active) setPage(result);
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, [api, after, refresh]);
  const admin = session.roles.includes('b89.platform.admin') && page?.writable;
  async function mutate(path: string, body: object) {
    if (busy) return;
    setBusy(true);
    setError('');
    setCredential(null);
    try {
      const result = await api.post<Partial<Credential>>(path, body);
      if (result.clientSecret && result.clientId)
        setCredential({ clientSecret: result.clientSecret, clientId: result.clientId });
      if (path === '/admin/agents') {
        setName('');
        setEmail('');
        setAdopt(false);
        setPages(['']);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo guardar el acceso.');
    } finally {
      setBusy(false);
      setRefresh((n) => n + 1);
    }
  }
  const update = (agent: Agent, operation: string, newTier?: string) =>
    mutate('/admin/agents/' + encodeURIComponent(agent.email), {
      operation,
      revision: agent.revision,
      tier: newTier,
    });
  return (
    <section aria-label="Agentes SOC">
      {error && <EuiCallOut color="danger" title={error} />}
      {adopt && (
        <EuiCallOut
          color="warning"
          title="La incorporación sustituirá la clave MCP del despliegue e invalidará sus tokens anteriores."
        />
      )}
      {admin && (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void mutate('/admin/agents', { name, email, tier, adopt });
          }}
        >
          <EuiFlexGroup alignItems="flexEnd" wrap>
            <EuiFlexItem>
              <EuiFormRow label="Nombre">
                <EuiFieldText
                  required
                  maxLength={100}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem>
              <EuiFormRow label="Correo del agente">
                <EuiFieldText
                  required
                  type="email"
                  readOnly={adopt}
                  maxLength={254}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem grow={false}>
              <EuiFormRow label="Nivel">
                <EuiSelect options={tiers} value={tier} onChange={(e) => setTier(e.target.value)} />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem grow={false}>
              <EuiButton type="submit" isDisabled={busy}>
                {adopt ? 'Incorporar y generar clave' : 'Crear acceso'}
              </EuiButton>
              {adopt && (
                <EuiButtonEmpty
                  onClick={() => {
                    setAdopt(false);
                    setEmail('');
                    setName('');
                  }}
                >
                  Cancelar
                </EuiButtonEmpty>
              )}
            </EuiFlexItem>
          </EuiFlexGroup>
          <EuiSpacer size="m" />
        </form>
      )}
      {credential && (
        <EuiCallOut color="warning" title={`Clave de ${credential.clientId}`}>
          <p>Guarda esta clave ahora. Se muestra una sola vez.</p>
          <code>{credential.clientSecret}</code>
          <EuiButtonEmpty onClick={() => setCredential(null)}>Ocultar clave</EuiButtonEmpty>
        </EuiCallOut>
      )}
      {page && !page.writable && (
        <EuiCallOut title="El registro requiere la pasarela MCP y PostgreSQL activos." />
      )}
      <EuiBasicTable<Agent>
        loading={!page && !error}
        items={page?.items ?? []}
        itemId="email"
        columns={[
          { field: 'name', name: 'Agente' },
          { field: 'email', name: 'Correo' },
          {
            name: 'Nivel',
            render: (a: Agent) =>
              admin && !a.configured ? (
                <EuiSelect
                  aria-label={`Nivel de ${a.name}`}
                  disabled={busy}
                  options={tiers}
                  value={a.tier}
                  onChange={(e) => void update(a, 'tier', e.target.value)}
                />
              ) : (
                a.tier
              ),
          },
          { name: 'Estado', render: (a: Agent) => (a.enabled ? 'Activo' : 'Desactivado') },
          {
            name: 'Acceso',
            render: (a: Agent) =>
              a.configured ? (
                admin ? (
                  <EuiButtonEmpty
                    onClick={() => {
                      setAdopt(true);
                      setEmail(a.email);
                      setName(a.name);
                      setTier('L1');
                    }}
                  >
                    Incorporar
                  </EuiButtonEmpty>
                ) : (
                  'Configuración del despliegue'
                )
              ) : admin ? (
                <>
                  <EuiButtonEmpty
                    isDisabled={busy}
                    onClick={() => void update(a, a.enabled ? 'disable' : 'enable')}
                  >
                    {a.enabled ? 'Desactivar' : 'Activar'}
                  </EuiButtonEmpty>
                  <EuiButtonEmpty isDisabled={busy} onClick={() => void update(a, 'rotate')}>
                    Rotar clave
                  </EuiButtonEmpty>
                </>
              ) : (
                'Gestionado'
              ),
          },
        ]}
      />
      {pages.length > 1 && (
        <EuiButtonEmpty onClick={() => setPages((p) => p.slice(0, -1))}>Anterior</EuiButtonEmpty>
      )}
      {page?.next && (
        <EuiButtonEmpty onClick={() => setPages((p) => [...p, page.next!])}>
          Siguiente
        </EuiButtonEmpty>
      )}
    </section>
  );
}
