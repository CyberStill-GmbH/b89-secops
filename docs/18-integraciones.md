# 18 · Integraciones

> Estado (2026-11-08). Fuente de verdad de los textos de la página «Integraciones»:
> `wazuh/dashboard/plugins/b89_ops/common/integrations.ts`; estados declarados en
> `infra/aws-poweruser/host/opensearch_dashboards.yml` (`b89_ops.integrations.*`). Rangos de reglas
> registrados en [`detections/catalog.yaml`](../detections/catalog.yaml). Las reglas de correlación
> del programa de detección (101700–101769) se documentan en [17](17-ingenieria-de-deteccion.md).
> Ninguna integración ejecuta acciones en el proveedor: todas son de **solo lectura**.

## Resumen

| Fuente | Mecanismo | Intervalo | Reglas B89 | Estado |
| --- | --- | --- | --- | --- |
| Agentes Wazuh | Agente → manager (TCP 1514/1515) | Tiempo real | Ruleset oficial + B89 (AD 101300–101307, endpoint, Linux 101750–101769) | Activo: solo el agente del propio nodo |
| Microsoft 365 / Entra ID | Módulo `office365` de Wazuh | 1 min | 100502–100530 (+ cadenas 101700–101709) | **Activo** (2026-11-10): `ActivityFeed.Read` concedido; 4 suscripciones (Entra ID, Exchange, SharePoint, General) |
| Microsoft 365 · SharePoint/OneDrive | Módulo `office365` (Audit.SharePoint) o collector Purview `sharepoint.py audit` + postura `sharepoint.py posture` | 5 min · 60 min | 101900–101979 (+ 100515) | **Activo** (auditoría por el módulo office365); postura **bloqueada**: faltan `SharePointTenantSettings.Read.All` y `Sites.Read.All` |
| Bitdefender GravityZone | Collector `gravityzone.py` (systemd) | 10 min | 101400–101411 (+ 101720–101729) | Activo |
| Snyk | Collector `issues.py` (systemd) | 15 min | 101450–101458 (+ 101730–101739) | Activo |
| Cloudflare | Collector `security.py` (systemd) | 5 min | 101500–101521 (+ 101740–101749) | Activo |
| Bitbucket Cloud | Collector `atlassian.py bitbucket` (postura, diferencias) | 60 min | 102030–102045 | **Instalado sin activar**: faltan `BITBUCKET_*` en `services.env` ([abajo](#bitbucket-y-jira-atlassian)) |
| Jira Cloud | Collector `atlassian.py jira` (auditoría) | 10 min | 102050–102059 | **Instalado sin activar**: faltan `JIRA_*` en `services.env` |
| AWS (cuenta B89) | EventBridge → SNS → webhook → receptor `aws-events` | Push, casi tiempo real | 101600–101699 (+ 101710–101719) | Activo (17 suscripciones) |
| Correo de alertas | `b89_alert_mail.py` → Microsoft Graph `sendMail` | `ALERT_INTERVAL_MIN` | Nivel ≥ 8 | **Bloqueado**: falta `Mail.Send` |
| Bunny | API de Anthropic (Claude) | Bajo demanda | — | Activo si hay clave ([15](15-bunny-asistente.md)) |
| AbuseIPDB (reputación de IP) | `GET /api/v2/check` desde el API | Bajo demanda, caché 6 h | — | Activo si hay clave ([abajo](#abuseipdb--reputación-de-ip)) |
| B89 Respond | Embebido por SSO | Bajo demanda | — | Activo ([20](20-guia-de-usuario.md#b89-respond)) |

Escala de severidad B89 sobre `rule.level` (`modules/telemetry`): baja 0–3, media 4–7, **alta
8–11**, **crítica 12–15**. El correo y la portada usan esa escala.

Los collectors leen secretos de archivos 0600 en `/opt/b89/secrets/collectors/` (separados de
`services.env` por el instalador), escriben JSONL con `fsync` y checkpoint dentro del volumen de logs
del manager (`/var/ossec/logs/b89-collectors/`) y el manager los lee con
`<localfile log_format="json">`. Instalación de los tres collectors y del correo:

```bash
sudo bash /opt/b89/src/wazuh/provider-ingestion/install-b89-collectors.sh
```

`B89_ENABLE_{BITDEFENDER,SNYK,CLOUDFLARE,BITBUCKET,JIRA,ALERT_MAIL}=true|false` fuerza cada uno; por defecto se
activa el que tenga sus secretos. El instalador valida con `wazuh-analysisd -t`, revierte si falla y
reinicia solo el manager. Estado: `systemctl list-timers 'b89-*'`.

> Trabajo en curso de otro agente (sin fusionar): una variante de monitoreo de proveedores con
> `deploy-provider-monitoring.sh`, timers `b89-provider-*` (incluida la salud de M365) y reglas
> `b89_provider_service_rules.xml` (101216–101299). Cuando se fusione, esta página se actualiza.

## Salud por fuente (latido, sonda de auth y veredicto)

Cada collector emite **un latido por corrida** en su propio JSONL y prueba la credencial con una
llamada de solo lectura antes de leer datos; la API combina latido, auth, volumen esperado, retraso y
canario en un veredicto (Sana, Silenciosa, Degradada, Fallando, Desconocida). Modelo, umbrales y campos:
[20 §4](20-monitoreo-de-plataforma-y-priorizacion.md#4-salud-por-fuente-multiseñal-api-b89).

| Fuente | Latido | Sonda de auth (solo lectura) | Lo que sigue sin medirse |
| --- | --- | --- | --- |
| Bitdefender | `gravityzone.py`, cada corrida | `general.getApiKeyDetails`; sin API `Network` habilitada ⇒ `denied` | Hora de cambio del proveedor (sin atraso informado) |
| Snyk | `issues.py` | `GET /rest/self` (401/403 ⇒ `denied`; Snyk no distingue token vencido) | Atraso del proveedor |
| Cloudflare | `security.py` | `/user/tokens/verify` (`expired` ⇒ vencido); token de cuenta ⇒ `GET /accounts?per_page=1` | — (atraso = `recovery.lag_seconds`) |
| SharePoint | `sharepoint.py audit/posture` (`vendor: m365`) | token Graph nuevo; AADSTS7000222/700027 ⇒ `expired` | Una credencial rechazada ya no escribe los eventos `capability` de esa corrida: lo informa el latido |
| Microsoft 365 / Entra | `third_party.py m365` (`b89-provider-m365-health.timer`, credenciales de `/opt/b89/secrets/provider-services`) | token `manage.office.com` + `subscriptions/list`; luego lista blobs (no los consume) de las últimas 3 h por tipo | Los datos los recoge el wodle `office365`: el latido prueba API y suscripciones, no el wodle en sí |
| AWS | receptor `aws-events`, cada `B89_AWS_HEARTBEAT_SECONDS` (300) | `auth: ok` si alguna firma SNS se verificó desde el arranque; si no, `unknown` | Estado de suscripción en SNS (solo las confirmadas por este proceso) |
| Agentes Wazuh | — | — | Solo el canario diario `b89-canary` (101835) |

Sophos y Cato no tienen latido: no son fuentes contratadas.

## Agentes Wazuh (endpoints y servidores)

- **Recoge:** logs del sistema (journald, Windows Event Log), FIM, SCA (CIS), inventario y
  vulnerabilidades, rootcheck.
- **Enrolamiento:** `agents.dev.security.b89.io`, contraseña obligatoria
  (`/opt/b89/secrets/wazuh-authd.pass`, distribuir por gestor de secretos o MDM). Instrucciones
  Linux y Windows en [AGENTS.md](../infra/aws-poweruser/AGENTS.md).
- **Grupos instalados en el nodo:** `linux-pilot`, `windows-pilot`, `windows-sysmon-pilot`,
  `windows-domain-controller` (`setup-wazuh-content.sh`). Las políticas por grupo de
  [16](16-politicas.md) (`linux-servers`, `windows-servers`, …) se aplican con
  `apply-policies.sh`; usar el grupo que corresponda al enrolar (`WAZUH_AGENT_GROUP`).
- **Estado:** solo el propio nodo está enrolado. Cobertura de endpoints reales: brecha
  [19 #1](19-brechas-y-roadmap.md).

## Metadatos de mensaje para investigación correlada

- El schema oficial de Microsoft define `MailboxOwnerUPN` y `recipientList` como campos opcionales del
  schema de Exchange Mailbox; `InternetMessageId` y `NetworkMessageId` aparecen en determinados tipos
  de registro y no son universales. `recipientList` puede contener hasta 1000 direcciones, pero B89
  proyecta como máximo 50 direcciones únicas por evento e incluye `recipientCount` y
  `recipientsTruncated` para que el analista vea cuándo el resumen quedó limitado. Véase el
  [schema de Office 365 Management Activity API](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema).
- El parser B89 solo permite esos campos expresamente declarados; no copia `Parameters`,
  `ModifiedProperties`, cuerpos ni adjuntos. Las direcciones son datos personales: quedan sujetas a
  los controles y retención del índice de auditoría. La versión local del mapping pasa a `1.3.0`.
- La investigación puede pivotar de remitente/propietario a destinatarios y agrupar eventos solo cuando
  comparten un `NetworkMessageId` o `InternetMessageId` explícito. Una coincidencia temporal o de usuario
  sigue siendo contexto correlado, no evidencia de que sea el mismo mensaje. La proyección local tiene
  fixtures sintéticos; falta validar que el tenant y el parser Wazuh entreguen estos campos en los
  eventos reales aprobados.
- El template estándar Wazuh 4.14.8 mapea strings dinámicos como `keyword`, lo que permite el pivot
  `term` sobre `data.office365.recipientList.Address` en índices creados con ese template; el mapping de
  los índices existentes del entorno aún debe comprobarse. Véase el
  [template oficial Wazuh 4.14.8](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.8/extensions/elasticsearch/7.x/wazuh-template.json).
- La consulta de investigación limita cada grupo a ocho entidades seleccionadas. Aunque la proyección
  admite hasta 50 destinatarios en un evento, un expediente grande puede requerir seleccionar/pivotar
  varios destinatarios en consultas separadas; no se anuncia una expansión ilimitada de la búsqueda.

## Microsoft 365 / Entra ID

- **Recoge:** `Audit.AzureActiveDirectory`, `Audit.Exchange`, `Audit.SharePoint`, `Audit.General`
  (inicios de sesión, roles, consentimientos OAuth, reglas de bandeja, reenvíos, auditoría).
- **Reglas:** 100502–100530 (fuerza bruta, spray, login tras fuerza bruta, reenvío, roles, OAuth,
  federación, auditoría desactivada, break-glass por lista CDB `b89-break-glass`). Tabla completa en
  [`wazuh/office365/README.md`](../wazuh/office365/README.md).
- **Permisos necesarios:** app de Entra con **Office 365 Management APIs › `ActivityFeed.Read`**
  (aplicación, consentimiento de administrador). Unified Audit Log activo. Salida HTTPS a
  `login.microsoftonline.com` y `manage.office.com`.
- **Estado actual (2026-11-10):** `ActivityFeed.Read` fue concedido y se documentaron eventos de auditoria recibidos.
  Comprueba la salud de la fuente y la hora del ultimo evento antes de interpretar que no hay actividad.
  `SecurityAlert.Read.All` y `SecurityIncident.Read.All` siguen siendo permisos separados para el modulo
  `ms-graph`; su ausencia no implica que el feed `Audit.*` este bloqueado. Diagnostico sin secretos:
  `python3 wazuh/office365/check_entra_app.py`.
- **Operar:** si la fuente aparece degradada, revisar salud, suscripciones activas y errores del modulo
  en el host; no volver a conceder permisos ni cambiar el estado del dashboard sin validar la causa.


## Microsoft 365 · SharePoint y OneDrive

- **Recoge:** actividad de archivos (descargas y sincronización, borrados y papelera, enlaces anónimos e
  invitaciones, política de uso compartido, administradores de sitio, etiquetas y DLP) por el módulo `office365`
  (A1) o, sin `ActivityFeed.Read`, por Purview Audit Search (A2, `sharepoint.py audit`, misma forma
  `office365.*` + contexto `b89.*`: fuera de horario, red nueva, cuenta deshabilitada, invitado). Postura cada
  60 min (`sharepoint.py posture`): configuración de uso compartido del tenant, sitios nuevos y enlaces
  anónimos/externos.
- **Reglas:** 101900–101979 (`detections/sharepoint/`, 6 casos de uso, 54 reglas, 1832 casos de logtest): descarga web/API
  masiva 150/10 min (10), sincronización OneDrive 500/10 min (7), fuera de horario 40/30 min (12), destrucción 300/15 min (13), correo personal (9), etiqueta
  quitada y compartido (13), tenant debilitado (12). Allowlists `b89-m365-service-accounts` y
  `b89-m365-sharing-approved`; reputación `b89-ti-blocklist` / `b89-ti-tor`.
- **Permisos mínimos:** `ActivityFeed.Read` **o** `AuditLogsQuery-SharePoint.Read.All` +
  `AuditLogsQuery-OneDrive.Read.All`; `SharePointTenantSettings.Read.All` y `Sites.Read.All` para la postura;
  `User.Read.All` (concedido). Diagnóstico sin secretos: `check_sharepoint_access.py`.
- **Estado (2026-11-10):** `ActivityFeed.Read` concedido → auditoría por el módulo office365 (753 eventos de
  SharePoint/OneDrive en 24 h); reglas, listas y timers `b89-collector-sharepoint-{audit,posture}` activos en AWS.
  Postura bloqueada (403 en `admin/sharepoint/settings` y `sites`): faltan `SharePointTenantSettings.Read.All` y
  `Sites.Read.All`. Purview (`auditLog/queries`) en 403: no hace falta mientras exista `ActivityFeed.Read`.
- **Detalle:** [23](23-sharepoint-onedrive.md) · runbook
  [exfiltración desde SharePoint](detection-engineering/runbooks/exfiltracion-sharepoint.md).

## Bitdefender GravityZone

- **Recoge:** estado de endpoints administrados (infección, aislamiento, módulos apagados, firmas o
  agente desactualizados, política no aplicada; cambios + snapshot diario) y cuarentena.
- **Reglas:** 101400–101411. Infectado nivel 12; detección, aislado, antimalware apagado o
  cuarentena nivel 10; 3+ cuarentenas en 1 h nivel 13.
- **Permisos:** API key con Network y Quarantine (solo lectura). La key actual también tiene
  Accounts, Companies, Policies y Reports; **no** tiene Push, Licensing, Packages ni Integrations, e
  Incidents responde «sin EDR» (verificado 2026-11-03).
- **Secretos:** `BITDEFENDER_API_KEY`, `BITDEFENDER_REGION`. Diagnóstico:
  `journalctl -u b89-collector-bitdefender`.

## Snyk

- **Recoge:** issues REST (`version=2024-10-15`) por `updated_after`, con severidad, paquete, CVE y
  madurez del exploit; sin `SNYK_ORG_ID` lee todas las organizaciones visibles.
- **Reglas:** 101450–101458. Crítica 12 (13 con exploit maduro), alta 10 (11), media 5, baja 3;
  resueltos e ignorados nivel 2. Exposición a Internet (101730–101731) con la lista
  `b89-internet-facing-projects`.
- **Permisos:** token de servicio con lectura de la organización. Secretos: `SNYK_TOKEN`,
  `SNYK_ORG_ID`, `SNYK_API_URL`.
- **Nota:** un evento por cambio de issue; sin cambios no hay eventos nuevos.

## Bitbucket y Jira (Atlassian)

El **Resumen del SOC** muestra tarjetas separadas para Bitbucket y Jira, con las señales recientes y
la salud de cada colector cuando está disponible. **Investigación → Bitbucket y Jira**
(`/app/b89-atlassian`) muestra la postura, las reglas que dispararon, la actividad de 30 días y los
eventos recientes. Los colectores también publican su estado en **Salud de fuentes**.

- **Bitbucket recoge** (solo lectura, `api.bitbucket.org/2.0`): repos del workspace (visibilidad,
  rama principal), restricciones de rama que la cubren, webhooks (solo el host), llaves de despliegue
  y dueños del workspace. Compara con la lectura anterior y emite un evento por cambio; la primera
  corrida solo fija la línea base. Cada corrida emite un resumen de postura (102031, nivel 3) que
  alimenta las métricas. Un 403 en un endpoint opcional no detiene la corrida: emite
  `coverage_gap` (102043).
- **Jira recoge** `GET /rest/api/3/auditing/record` con cursor, 15 min de solape y deduplicación
  por id. Cada registro se normaliza en `jira.audit.kind` (alta/baja de grupo, permiso global,
  esquema de permisos, seguridad de incidencias, proyecto, usuario, flujo, apps) y
  `jira.audit.admin_group` (grupo de administración).
- **Políticas** ([b89_atlassian_rules.xml](../wazuh/provider-ingestion/rules/b89_atlassian_rules.xml)):

  | Regla | Nivel | Detecta |
  | --- | --- | --- |
  | 102032 | 12 | Repo privado que pasa a público |
  | 102033 | 10 | Repo creado como público |
  | 102039 | 10 | Nuevo administrador del workspace |
  | 102034 | 9 | Se quita protección de la rama principal |
  | 102041 | 9 | Repo eliminado |
  | 102038 | 8 | Llave de despliegue nueva |
  | 102036 | 7 | Webhook nuevo |
  | 102035 | 5 | Rama principal sin revisión ni push restringido (una vez al día por repo) |
  | 102043 | 5 | Cobertura incompleta (permiso faltante) |
  | 102044 | 12 | Protecciones quitadas en 3+ repos en 15 min |
  | 102045 | 13 | 5+ repos eliminados en 1 h |
  | 102052 | 10 | Privilegio de administrador concedido en Jira |
  | 102053 | 8 | Cambio de permiso global |
  | 102055 | 9 | Proyecto eliminado o archivado |
  | 102058 | 7 | App instalada o cambiada |
  | 102054 / 102056 | 6 | Esquema de permisos / seguridad de incidencias |
  | 102059 | 12 | 10+ cambios de privilegio del mismo autor en 15 min |

  Las reglas de nivel 7 o superior pasan por la cola y las políticas de notificación de B89. Cuando
  el analista de IA está habilitado para una alerta, puede analizar la evidencia normalizada de
  Jira o Bitbucket. Bunny puede filtrar ambos proveedores por separado.
- **Secretos** (`/opt/b89/secrets/services.env`): `BITBUCKET_WORKSPACE`, `BITBUCKET_USERNAME` (o
  `BITBUCKET_EMAIL`), `BITBUCKET_API_TOKEN` (o `BITBUCKET_APP_PASSWORD`); `JIRA_BASE_URL`
  (`https://<sitio>.atlassian.net`), `JIRA_EMAIL`, `JIRA_API_TOKEN`. Con una sola cuenta
  Atlassian basta `ATLASSIAN_EMAIL` y `ATLASSIAN_API_TOKEN`.
- **Permisos:** Bitbucket, lectura de repositorios y de administración del workspace (sin esta
  última no se ven los admins ni las protecciones: queda como `coverage_gap`). Jira, una cuenta
  administradora (la auditoría solo la leen administradores de Jira).
- **Límite conocido:** Bitbucket se mide por diferencia entre lecturas: B89 ve el cambio, no a su
  autor. El autor exige Atlassian Guard (API de eventos de la organización).
- **Activar:** agregar los secretos y volver a correr `install-b89-collectors.sh` (o forzar con
  `B89_ENABLE_BITBUCKET=true` / `B89_ENABLE_JIRA=true`). Pruebas: `python -m pytest
  wazuh/provider-ingestion/tests/test_atlassian.py` y la suite `atlassian` de
  `detections/tools/test-in-container.sh`.

## Cloudflare

- **Recoge:** audit logs de la cuenta (DNS, reglas de seguridad, tokens, miembros) y
  `firewallEventsAdaptive` (GraphQL) por zona.
- **Reglas:** 101500–101521. Zona eliminada 12; control de seguridad eliminado o cambio de
  tokens/miembros 10; 20 bloqueos de una IP en 5 min 10. 101515–101521 son los candidatos y disparadores
  de la contención nocturna ([14](detection-engineering/14-cloudflare-night-containment.md)); los
  disparadores (nivel 7) solo actúan a través de B89 Respond cuando se cumplan sus gates.
- **Permisos:** API token con `Account Audit Logs:Read` y `Zone Analytics:Read`. Secreto:
  `CLOUDFLARE_API_TOKEN`.
- **Nota:** los bloqueos del WAF dependen del tráfico real; 0 eventos puede ser normal.

## AWS (cuenta 061098277310)

- **Mecanismo (sin IAM):** trail de la cuenta → EventBridge (bus default; reglas por categoría en
  `us-east-1` y un centinela que reenvía toda escritura en cada una de las otras 16 regiones
  habilitadas) → SNS cifrado con CMK propia (política de recurso con `aws:SourceArn`) →
  `https://dev.security.b89.io/hooks/aws-sns` (ALB + WAF → edge: solo POST, 300 KB, 50 r/s) →
  receptor `aws-events` (firma SNS v2, `TopicArn` permitido, deduplicación, timestamp ≤ 1 h) →
  `/var/ossec/logs/b89-collectors/aws/aws-events.jsonl`.
- **Recoge:** consola y root, IAM/Identity Center/Organizations/Access Analyzer, red y EC2 sensible,
  S3 (políticas, ACL, bloqueo público, cifrado), KMS, CloudTrail/GuardDuty/Security Hub/Config,
  manipulación del propio pipeline y actividad en regiones no habituales. Solo **eventos de
  escritura** de gestión.
- **Reglas:** 101600–101699 (p. ej. 101605 login de root, 101620 CloudTrail detenido, 101641 SG
  abierto a Internet, 101616 cambio del pipeline); 50/50 casos en
  `wazuh/aws-events/tests/run-aws-logtest.sh`. Correlación 101710–101719 en [17](17-ingenieria-de-deteccion.md).
- **No recoge:** eventos de lectura ni de datos (S3 GetObject), VPC Flow Logs, CloudWatch Logs,
  cambios de Identity Center (viven en la cuenta de administración). GuardDuty y Security Hub están
  apagados: sus reglas (101663–101673) quedan listas sin datos.
- **Habilitar en un nodo nuevo:** `terraform apply`, copiar `terraform output -raw
  aws_events_receiver_env` a `infra/aws-poweruser/host/aws-events.env`, `sudo bash
  wazuh/aws-events/install-aws-events.sh` y recrear `aws-events`. Las suscripciones se confirman solas.

La plataforma remittance-api es otra fuente AWS, independiente de la cuenta y del colector CloudTrail
de B89. Sus llamadas HTTP, logs ALB/CloudWatch y eventos de aplicación **no** llegan por esta integración.
La fuente, el contrato de evento, el baseline de 30 días y los gates de activación están definidos en
[30 · Alertas de rutas críticas de remittance](30-alertas-endpoints-criticos-remittance.md).

## AbuseIPDB · reputación de IP

Enriquecimiento externo, no una fuente de eventos. El API consulta AbuseIPDB (reportes de 90 días)
para las IP **públicas** de una alerta. Las IP privadas, reservadas o de documentación nunca salen.

- **Analista IA**: el lector de evidencia consulta hasta 3 IP públicas de la alerta principal y las
  agrega a `context.ipReputation`. Viajan con la referencia opaca `ent_…`, nunca con la IP. El modelo
  recibe el puntaje, los reportes, el país, el tipo de uso, Tor y la lista blanca. La política de
  triaje (`b89-analyst-2026-11-18.1`) trata un puntaje de 75 o más, fuera de lista blanca, como
  `IP_REPUTATION_MALICIOUS`: anula el atajo «patrón benigno conocido», lleva un P3/P4 aislado a
  inferencia económica y sube un P2 a nivel avanzado. Nunca cierra ni rebaja una alerta.
- **Consola**: el expediente del analista muestra la sección «Reputación de IP (AbuseIPDB)» con la
  banda, el puntaje, los reportes, el país, el tipo de uso, el ISP, Tor y la fecha del último reporte.
- **Bunny/MCP**: la herramienta de solo lectura `ip_reputation` está disponible con `alerts.read` o
  `events.read`.
- **Fallas**: un 429 activa un enfriamiento hasta `Retry-After` (15 min si el proveedor no lo
  indica). La falla queda como vacío del expediente, pero no vuelve parcial la evidencia interna.
- **Secreto**: `ABUSEIPDB_API_KEY` va en `/opt/b89/secrets/services.env`. `deploy-host.sh` la copia
  a `secrets/api.env` como `B89_ABUSEIPDB_API_KEY`. Sin clave, la integración queda apagada y el
  expediente lo indica. El plan gratuito permite 1000 consultas al día; la caché en memoria (6 h,
  2000 IP) las ahorra.

## Correo de alertas

- **Qué hace:** un correo por intervalo con las alertas nuevas de nivel ≥ 8 (lotes de hasta 50,
  máximo 6 correos/hora, deduplicado, cola acotada), HTML y texto en español con enlace a la cola.
- **Permiso necesario:** Microsoft Graph **`Mail.Send`** (aplicación) con consentimiento,
  idealmente limitado al buzón `ALERT_EMAIL_FROM` con una Application Access Policy de Exchange.
- **Bloqueado:** la app «Soc Interno» tiene `Organization.Read.All`, `Policy.Read.All`,
  `SecurityEvents.Read.All`, `User.Read.All` y `UserAuthenticationMethod.Read.All`, pero no
  `Mail.Send`. El instalador deja `b89-alert-mail.timer` apagado.
- **Habilitar:** conceder el permiso; comprobar con
  `python3 /opt/b89/collectors/alert-mail/b89_alert_mail.py --config /opt/b89/collectors/etc/alert-mail.json --check`
  y `--test`; relanzar `install-b89-collectors.sh`; cambiar `b89_ops.integrations.alertMail.state`.

## Inicialización de canales de aviso

Los avisos del SOC (API, `modules/soar`) salen por tres canales administrables en
**Notificaciones → Canales**: Microsoft Teams (Workflows), correo de respaldo (Graph `Mail.Send`)
y avisos al navegador (Web Push). La bandeja de B89 es el último respaldo y no se apaga.

| Canal | Entrada del despliegue | Queda «configurado» cuando |
| --- | --- | --- |
| `teams` | `B89_TEAMS_WORKFLOW_URL` en `secrets/services.env`, o el webhook pegado en la consola | hay URL en la base o en el entorno |
| `email` | `B89_ALERT_MAIL_SENDER` en `secrets/services.env` + `B89_ENTRA_CLIENT_SECRET` | están el buzón y el secreto de la app |
| `push` | `B89_VAPID_PRIVATE_KEY` | existe la clave VAPID |

**Qué hace el arranque** (`NotificationChannelRegistry.initialize()`, idempotente):

- Por cada canal sin fila en `notification_channels` escribe una con autor `system:bootstrap` y
  `revision = 1`. Configurado ⇒ nace activo; sin configurar ⇒ nace apagado y la consola lo muestra
  como pendiente (`setup: configure`), nunca como canal sano.
- Si hay URL de Teams en el entorno y existe `B89_ENTITY_REF_KEY`, la guarda cifrada
  (AES-256-GCM). Sin clave, o si la URL no pasa la validación del webhook, no guarda el secreto:
  la URL sigue sirviendo desde el entorno y el arranque lo informa (`secretSkipped`).
- Una fila existente no se toca: **la base manda sobre el entorno**. Varias réplicas pueden
  arrancar a la vez (inserción «solo si no existe»).
- Cada siembra queda auditada (`notifications.channel.initialized`, actor de servicio) solo con
  la máscara del destino. Con la base caída el arranque no falla: lo reporta y los canales
  configurados por entorno siguen entregando.

**Dónde se ve:** una línea de arranque `notifications.channel.status` por canal (estado, `setup`,
origen, revisión; sin destino); `degradedReasons` de `GET /api/operations/health`
(`NOTIFICATION_TEAMS_NOT_CONFIGURED`, `NOTIFICATION_NO_P1_CHANNEL`); y la pestaña Canales, con la
guía de puesta en marcha de Teams mientras falte configurar, activar o probar.

**Concurrencia:** `GET /api/notifications/channels` publica `revision`, `setup` y `needsSetup`
por canal. `PUT …/teams` y `POST …/{id}/enable|disable` aceptan `expectedRevision`; si la fila
cambió responden `STATE_CONFLICT` sin escribir. Los resultados de envío (salud) se guardan
aparte y no cambian la revisión. Con el canal `push` apagado no se avisa a ningún dispositivo.

**A quién se etiqueta en Teams:** depende del rol B89, no de una lista de nombres. La tabla vive en
`modules/soar/src/notification-routing.ts` (`NOTIFICATION_ROUTES`).

| Aviso | A quién se etiqueta |
| --- | --- |
| Alerta nueva P1 | Analista SOC, Administrador de plataforma |
| Alerta P1 escalada | Administrador de plataforma |
| Incidente crítico | Líder SOC, Administrador de plataforma |
| Revisión inmediata de una P1 pedida por el Analista IA | Analista SOC, Administrador de plataforma |

A Teams solo llega P1 (decisión del dueño, 2026-12-29). Las P2 y menores, los resúmenes y los avisos de
«equipo conectado» de RabbitDLP se ven solo en la consola (`TEAMS_P1_ONLY`).

La tarjeta los agrupa en «Quién debe actuar», con la tarea de cada rol. Para etiquetar a otra persona
se le asigna el rol en la consola; cuenta desde el siguiente aviso, aunque no haya iniciado sesión.
Los mismos destinatarios reciben el correo de P1 e incidentes y el aviso del navegador, si esos
canales están activos. Las reglas 102071–102074 envían una tarjeta aparte a cada persona.

Procedimiento paso a paso: [06 · Operación](06-operacion.md#inicialización-de-canales-de-aviso).

## Integraciones instaladas sin activar

- `custom-b89`, `custom-b89-shuffle`, `custom-b89-teams` en `/var/ossec/integrations` (sin bloque
  `<integration>`): necesitan URL y clave de destino.
- Para `custom-b89`, el código local del punto 1 envía un hint HMAC minimizado y espera aceptación
  durable de `POST /api/ingest/wazuh`; el API lo busca en Indexer antes de promoverlo. Aún falta
  cablear/verificar URL y secreto coincidentes en Manager y API, aplicar la migración PostgreSQL,
  habilitar el bloque `<integration>` y ejecutar un canario sintético. Hasta completar esas etapas,
  la ruta no se considera activa ni casi en tiempo real; el pull periódico sigue como recuperación.
  Estado y gates: [07](07-deteccion-ml-y-soar.md#ingesta-push-mas-reconciliacion) y
  [25](25-programa-confiabilidad-e-investigacion.md#punto-1--ingesta-push-durable-en-el-perfil-vigente).
- Sophos Central y Cato: código en `wazuh/provider-ingestion` (copiado a
  `/opt/b89/provider-ingestion` sin timers). No son fuentes contratadas por B89; su rango
  101550–101599 está reservado.
