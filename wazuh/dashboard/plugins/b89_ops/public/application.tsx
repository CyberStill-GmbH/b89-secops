/*
 * Copyright B89. SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useState } from 'react';
import ReactDOM from 'react-dom';
import type { AppMountParameters, CoreStart } from '../../../src/core/public';
import type { B89View } from '../common';
import type { ChangeFeed } from './api/change_feed';
import type { B89ApiClient } from './api/client';
import { ViewErrorBoundary } from './render_failure';
import { AccessView } from './components/access_view';
import { AiAnalystView } from './components/ai_analyst_view';
import { AlertsView } from './components/alerts_view';
import { searchWithPriority } from './components/alerts_filters';
import { AuditView } from './components/audit_view';
import { CloudflareTrafficView } from './components/cloudflare_traffic_view';
import { ProviderActivityView } from './components/atlassian_view';
import { ConsoleProvider } from './components/console_context';
import { IncidentsView } from './components/incidents_view';
import { DlpView } from './components/dlp_view';
import { IntegrationsView } from './components/integrations_view';
import { NightContainmentView } from './components/night_containment_view';
import { InvestigationView } from './components/investigation_view';
import { OverviewView } from './components/overview_view';
import { PoliciesView } from './components/policies_view';
import { NotificationsView } from './components/notifications_view';
import { SessionView } from './components/session_view';
import { SourcesView } from './components/sources_view';

type History = AppMountParameters['history'];

/** El elemento abierto vive en `?id=`: se puede compartir y sobrevive a recargar. */
function useSelection(history: History) {
  const read = () => new URLSearchParams(history.location.search).get('id');
  const [selected, setSelected] = useState<string | null>(read);
  useEffect(() => history.listen(() => setSelected(read())), [history]); // eslint-disable-line react-hooks/exhaustive-deps
  const select = (id: string | null) => {
    const params = new URLSearchParams(history.location.search);
    if (id) params.set('id', id);
    else params.delete('id');
    const search = params.toString();
    history.push({ pathname: history.location.pathname, search: search ? `?${search}` : '' });
  };
  return [selected, select] as const;
}

function Console({
  view,
  history,
  basePath,
}: {
  view: B89View;
  history: History;
  basePath: string;
}) {
  const [selected, select] = useSelection(history);
  // Cualquier cambio de query (p. ej. investigación ⇄ cola) vuelve a renderizar la vista.
  const [search, setSearch] = useState(history.location.search);
  useEffect(() => history.listen((location) => setSearch(location.search)), [history]);
  const params = new URLSearchParams(search);
  switch (view) {
    case 'overview':
      return <OverviewView basePath={basePath} />;
    case 'integrations':
      return <IntegrationsView basePath={basePath} />;
    case 'cloudflare_traffic':
      // Filtros en la query (`?from=…&ip=…`): el enlace se comparte tal cual.
      return (
        <CloudflareTrafficView
          basePath={basePath}
          navigator={{
            search,
            push: (next) =>
              history.push({ pathname: history.location.pathname, search: next ? `?${next}` : '' }),
          }}
        />
      );
    case 'night_containment':
      return <NightContainmentView basePath={basePath} />;
    case 'bitbucket':
    case 'jira':
      return <ProviderActivityView source={view} basePath={basePath} />;
    case 'policies':
      return <PoliciesView basePath={basePath} />;
    case 'dlp':
      return <DlpView />;
    case 'alerts':
      // `?investigate=1` abre la investigación (alerta `id` o entidad `entity` + `at`).
      if (params.get('investigate') === '1') {
        return (
          <InvestigationView
            key={`${selected ?? ''}|${params.get('entity') ?? ''}|${params.get('at') ?? ''}`}
            alertId={selected}
            entity={params.get('entity')}
            at={params.get('at')}
            basePath={basePath}
            onOpenTriage={(id) =>
              history.push({ pathname: '/', search: `?id=${encodeURIComponent(id)}` })
            }
          />
        );
      }
      return (
        <AlertsView
          key={JSON.stringify([params.get('priority'), params.get('q')])}
          selectedId={selected}
          onSelect={select}
          basePath={basePath}
          initialPriority={params.get('priority')}
          initialQuery={params.get('q')}
          onPriorityChange={(priority) =>
            history.push({
              pathname: history.location.pathname,
              search: searchWithPriority(history.location.search, priority),
            })
          }
        />
      );
    case 'incidents':
      return <IncidentsView selectedId={selected} onSelect={select} />;
    case 'ai_analyst':
      // `?id=` abre un expediente; `?alertId=` precarga «Investigar alerta».
      return (
        <AiAnalystView
          selectedId={selected}
          onSelect={select}
          basePath={basePath}
          initialAlertId={params.get('alertId')}
        />
      );
    case 'notifications':
      return <NotificationsView />;
    case 'sources':
      // «Salud de fuentes» incluye, plegada, la salud operativa de la plataforma (una sola
      // entrada de menú, un solo botón «Actualizar»).
      return <SourcesView basePath={basePath} />;
    case 'audit':
      return <AuditView />;
    case 'access':
      return <AccessView />;
    case 'session':
      return <SessionView basePath={basePath} />;
  }
}

/** Monta una vista de la consola. React 16 (OSD 2.19): `ReactDOM.render`, no `createRoot`. */
export function renderApp(
  core: CoreStart,
  params: AppMountParameters,
  view: B89View,
  api: B89ApiClient,
  feed: ChangeFeed,
) {
  const basePath = core.http.basePath.get();
  params.element.classList.add('b89App');
  ReactDOM.render(
    <ViewErrorBoundary>
      <core.i18n.Context>
        <ConsoleProvider
          api={api}
          notifications={core.notifications}
          feed={feed}
          basePath={basePath}
        >
          <Console view={view} history={params.history} basePath={basePath} />
        </ConsoleProvider>
      </core.i18n.Context>
    </ViewErrorBoundary>,
    params.element,
  );
  return () => {
    ReactDOM.unmountComponentAtNode(params.element);
    params.element.classList.remove('b89App');
  };
}
