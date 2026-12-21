# 36 · Pasarela MCP de agentes SOC

20 dic 2026 · decisiones [N16–N19](../10-decisiones.md) · sigue a [35](35-autonomia-l1-agentes.md)

## Propósito

Grok (`grok@b89.io`), Duet (`duet@b89.io`) y Dot (`dot@b89.io`) trabajan 24/7 como analistas L1. Se
conectan al SOC por MCP sobre HTTP, sin consola y sin cookies de navegador. Usan todo lo que un analista
puede leer: alertas, incidentes, eventos, riesgo, salud de fuentes, AbuseIPDB, VirusTotal, Cloudflare e
informes. Además cierran, reabren y escalan dentro de las guardas de N16.

Las claves de VirusTotal, AbuseIPDB, Cloudflare y del modelo **nunca salen del servidor**. El agente usa
herramientas, no credenciales.

## Arquitectura

Hay dos puntos de entrada. El cliente MCP recibe en `initialize` el manual de su agente y puede
responder en la conversación desde la que trabaja. El [piloto interno](37-piloto-autonomo-agentes.md)
ejecuta pasadas programadas en el API, incluso sin un cliente conectado. El piloto carece de una
conversación de origen a la que responder.

| Situación | Decisión y comunicación |
|---|---|
| P1/P2 con recomendación de escalamiento | Grok abre el incidente. La apertura crítica activa el enrutamiento a las personas de guardia según la configuración. El estado de la notificación permite distinguir envío, fallo y acuse. |
| P3/P4 con recomendación inicial | Duet solicita una segunda investigación por revisión de alerta. Si vuelve a recomendar escalar, abre el incidente. |
| Atraso por duplicados o caducidad | Dot aplica las condiciones de higiene de N16. En un chat autorizado, resume los cierres confirmados por motivo y cantidad. |
| Solicitud de estado por chat | El cliente devuelve prioridad, referencia de alerta o incidente, evidencia, resultado y siguiente paso. Un expediente en cola sigue pendiente. Una nota aporta evidencia al incidente. |

La pasarela permite cerrar **alertas**. La resolución final de un **incidente** queda fuera de su
catálogo. Los avisos proactivos pasan por el enrutamiento del SOC y sus canales configurados,
incluido Teams. El mensaje en la conversación depende del cliente MCP.

### Coste de una pasada

Cada cinco minutos Grok y Duet consultan las acciones de las últimas 72 horas. El piloto conserva
la revisión más reciente por expediente antes de ordenar. Las revisiones reservadas a personas se
cuentan por motivo sin cargar expediente ni alerta. Con ambos revisores apagados se omite la
consulta. El límite de 50 corresponde a acciones efectuadas y no acota las filas leídas.

Dos costes quedan por medir con datos del entorno. La lectura de 72 horas puede crecer con el
histórico reciente. Dot puede consultar hasta 101 miembros por grupo para elegir representante y
reutiliza el resultado durante esa pasada. Para priorizar un índice de revisiones o una consulta
agrupada de miembros, comparar filas leídas, consultas y duración p95 por pasada con el mismo
volumen de alertas. Para comunicación, medir por separado el tiempo entre apertura y entrega.

```text
agente (Grok/Duet/Dot)
  │ 1. POST /api/agents/oauth/token   client_credentials (Basic o JSON)
  │ 2. POST /api/agents/mcp           Authorization: Bearer <token>
  ▼
edge nginx ── POST solamente · 10 r/s por IP (ráfaga 40) · sin Cookie hacia el API
  ▼
API B89 · AgentGateway
  ├─ CIDR aprobado al emitir el token y en cada llamada
  ├─ secreto scrypt por agente · 10 fallos por minuto por IP (token o bearer inválido)
  ├─ interruptor global y por agente (B89_AGENT_GATEWAY_DISABLED)
  ├─ cupos en PostgreSQL (N19): 30 tokens/min · 120 llamadas/min · 30/300/3000 escrituras
  │  por minuto/hora/día por agente · techo global 1500 escrituras/h
  └─ catálogo MCP común (mcp-toolset.ts) = el mismo que ve una persona en /api/assistant/mcp
       ├─ lecturas: rutas internas del API con la sesión del agente (misma autorización por ruta)
       ├─ ip_reputation (AbuseIPDB / VirusTotal) · ioc_reputation (VirusTotal: hash, dominio, URL)
       └─ escrituras L1 del carril: close_alert · reopen_alert · escalate_alert · add_incident_note
```

**El token es una sesión B89.** No es un camino paralelo de autorización. Por eso aplican igual que a una
persona las capacidades por rol, la auditoría, la revocación desde «Sesiones», la inactividad de 30 minutos
y el vencimiento (1 hora absoluta). Al viajar en una cabecera y no en una cookie, no hay CSRF.

## Decisiones (N17)

| # | Decisión | Valor |
|---|---|---|
| 1 | Credencial | OAuth 2.0 `client_credentials` (RFC 6749 §4.4). Un secreto de máquina de 256 bits por agente, distinto de la contraseña interactiva de N15. En el host solo está el hash scrypt; el secreto vive en Secrets Manager y en el cliente del agente |
| 2 | Token | Bearer de 1 hora absoluta. Varios trabajadores del mismo agente pueden tener token a la vez |
| 3 | Red | CIDR obligatorio. `0.0.0.0/0` y `::/0` se rechazan al arrancar |
| 4 | Identidad | Mismo sujeto que la cuenta N15 (`b89-agent:` + sha256), de modo que hay una sola identidad por agente en la auditoría. Rol `b89.soc.analyst` |
| 5 | Juicio humano | Ninguna cuenta de agente ejerce `learning.reviews.resolve`. Se quita en cada petición, por cookie o por pasarela |
| 6 | Carriles | Grok: L1 completo y escala. Duet: L1.5, segundo par de ojos, escala. Dot: higiene (DUPLICADA y EXPIRADA), no escala; propone tuning. Audit (`audit@b89.io`, N20b): revisor, no cierra/reabre/escala/anota; solo lee y firma aprendizaje y capa 2 ([38](38-agentes-analistas-aprendizaje.md)) |
| 7 | Escalamiento | `escalate_alert` abre un incidente (o suma la alerta a uno abierto). Eso avisa a la persona responsable por el enrutamiento existente. La severidad nunca queda bajo la prioridad (P1 critical, P2 high, P3 medium, P4 low) |
| 8 | Cupos | Ver [Cupos (N19)](#cupos-n19): contadores en PostgreSQL compartidos entre procesos y reinicios. 120 llamadas a herramientas por minuto; 30/300/3000 escrituras por minuto/hora/día por agente (cierres, reaperturas, escalamientos y notas), techo global de 1500 por hora |
| 9 | VirusTotal | Solo consulta: nunca sube archivos ni envía URLs a analizar. Indicadores internos no salen. Plan gratuito: 4 por minuto y 500 por día; caché de 24 h (hash) y 6 h (dominio, URL) |
| 10 | Contención | Fuera de la pasarela: B89 Respond con aprobación humana (N16) |
| 11 | Auditoría | `agent.gateway.token` en cada emisión y negación (la negación por cupo lleva `bucket` y `retryAfterSeconds`; un origen bloqueado por intentos fallidos no se audita intento por intento, para no amplificar un ataque). `agent.gateway.tool` en cada escritura y cada negación por cupo. Las lecturas no se auditan una por una (volumen 24/7) |

## Cupos (N19)

Los cupos por credencial y por IP complementan el filtro de CIDR. El 2026-12-20, tras un reinicio del API, un agente hizo más de 1.100
escrituras en ~15 minutos: los contadores vivían en memoria del proceso y cada reinicio regalaba un
cupo nuevo. Desde N19 viven en PostgreSQL.

| Cupo (`bucket`) | Defecto | Ventana | Alcance |
|---|---|---|---|
| `reads_per_minute` | 120 | 1 min | Toda llamada a herramienta, por agente |
| `writes_per_minute` | 30 | 1 min | Escrituras por agente (ráfaga) |
| `writes_per_hour` | 300 | 1 h | Escrituras por agente |
| `writes_per_day` | 3000 | 24 h (UTC) | Escrituras por agente |
| `gateway_writes_per_hour` | 1500 | 1 h | Techo global: todas las escrituras de todos los agentes |
| `tokens_per_minute` | 30 | 1 min | Emisión de token, por agente |
| `failed_auth_per_minute` | 10 | 1 min | Secreto erróneo o bearer inválido, por IP |

- **Escritura** es todo lo que cambia el SOC: `close_alert`, `reopen_alert`, `escalate_alert`,
  `add_incident_note` y, con N20, `approve_/reject_/revoke_learning_pattern` y
  `request_/approve_/revoke_rule_enablement`
  ([38](38-agentes-analistas-aprendizaje.md)). El piloto autónomo ([37](37-piloto-autonomo-agentes.md)) usa los mismos
  contadores que el MCP.
- **Almacén:** tabla `agent_rate_limit_counters` (migración
  `20261220140000_agent_rate_limit_counters`), una fila por clave y ventana fija. Cada escritura hace,
  en una transacción, `INSERT … ON CONFLICT DO UPDATE SET hits = hits + 1 WHERE hits < tope RETURNING`
  sobre las cuatro ventanas (minuto, hora y día del agente, y el techo global). Si alguna está llena,
  la transacción se deshace: una negación no gasta las otras ventanas. Las ventanas vencidas se
  borran de forma oportunista (cada 10 minutos como mucho).
- **Ventana fija:** el borde de la ventana admite hasta el doble del tope en dos ventanas seguidas
  (p. ej. 30 escrituras a las 12:00:59 y 30 a las 12:01:00). Lo acotan las ventanas de hora y día.
- **Configuración:** `B89_AGENT_GATEWAY_RATE_LIMITS`, `clave=valor` separados por coma; lo que no se
  indica conserva su defecto. Una clave desconocida o repetida, o un valor que no sea entero entre 1 y
  1.000.000, detiene el arranque (`AGENT_GATEWAY_CONFIG_INVALID:B89_AGENT_GATEWAY_RATE_LIMITS`).

  ```sh
  B89_AGENT_GATEWAY_RATE_LIMITS='writes_per_hour=200,gateway_writes_per_hour=800'
  ```

- **Respuestas HTTP:** el token y el MCP responden con `RateLimit-Policy` (p. ej.
  `"writes_per_hour";q=300;w=3600`) y `RateLimit` (`"reads_per_minute";r=117;t=42`) según
  draft-ietf-httpapi-ratelimit-headers. Un cupo agotado responde **429** con `Retry-After` (segundos
  hasta que se renueva la ventana). El token añade `error: "slow_down"` y `retry_after_seconds`. En el
  MCP, el cuerpo JSON-RPC conserva el resultado de la herramienta con `RATE_LIMITED` (lecturas) o
  `AGENT_BUDGET_EXCEEDED` (escrituras) y el sufijo
  `(bucket=…, limit=…, windowSeconds=…, retryAfterSeconds=…)`.
- **Modo degradado:** si PostgreSQL falla o tarda más de 2 s, el limitador usa los mismos topes en
  memoria del proceso (nunca sin límite) y registra `agent.rate_limit.degraded` una vez;
  `agent.rate_limit.recovered` al volver. En ese modo los conteos son por proceso y se pierden al
  reiniciar.
- **Bitácora:** cada negación emite `agent.rate_limited` con `scope` (sujeto del agente, `gateway` o
  la IP), `bucket`, `limit`, `windowSeconds`, `retryAfterSeconds` y `degraded`. Nunca secretos ni
  tokens.
- **Código:** `apps/api/src/agents/agent-rate-limit.ts` (limitador, configuración, cabeceras) y
  `platform/database/src/agent-rate-limit-store.ts` (SQL). Pruebas en
  `apps/api/test/agent-rate-limit.spec.ts` y `platform/database/test/postgres-agent-rate-limit.integration.spec.ts`.

## Herramientas que ve un agente

Son las de un analista en `/api/assistant/mcp`, filtradas por capacidades:

- **Lectura:** `whoami`, alertas, incidentes, eventos, entidades y riesgo, salud de fuentes, notificaciones,
  investigaciones del Analista IA, tráfico de Cloudflare, `ip_reputation`, `ioc_reputation` y
  `generate_report`.
- **`start_investigation`:** encola al Analista IA sobre una alerta.

Escrituras del carril:

| Herramienta | Grok | Duet | Dot | Audit |
|---|---|---|---|---|
| `close_alert` (FP_*) | ✓ | ✓ | — | — |
| `close_alert` (DUPLICADA, EXPIRADA) | ✓ | ✓ | ✓ | — |
| `reopen_alert` | ✓ | ✓ | ✓ | — |
| `escalate_alert` | ✓ | ✓ | — | — |
| `add_incident_note` | ✓ | ✓ | ✓ | — |

Con `B89_ASSISTANT_GOVERNED=true`, la pasarela solo expone lecturas, igual que para personas.

## Cómo se enciende

1. Generar los secretos, fuera del repositorio:

   ```sh
   node detections/tools/agent-gateway-secret.mjs --secrets-out ./agent-secrets.json
   ```

   - Cargar `agent-secrets.json` en Secrets Manager (un secreto por agente) y borrar el archivo.
   - La línea que imprime va a `/opt/b89/secrets/api.env` **entre comillas simples**, porque Compose
     interpola `$`.

2. Variables del API, ya incluidas en la lista de variables conocidas:

   ```sh
   B89_AGENT_GATEWAY_ENABLED=true
   B89_AGENT_GATEWAY_CLIENTS='{"clients":[{"agent":"grok@b89.io","secretHash":"$scrypt$..."}, ...]}'
   B89_AGENT_GATEWAY_ALLOWED_CIDRS=<IP o rango de donde corren los agentes>
   B89_AGENT_TRIAGE_ENABLED=true          # escrituras L1 (N16)
   B89_AGENT_GATEWAY_RATE_LIMITS=...      # opcional: ajusta los cupos (N19)
   B89_ANALYST_ENABLED=true               # confirmación cruzada de P1/P2
   B89_VIRUSTOTAL_API_KEY=...             # ioc_reputation (secreto)
   ```

3. Desplegar el API y el edge (`edge.conf.template` trae la ruta `/api/agents/`).

4. Configurar el cliente MCP del agente:
   - URL: `https://<consola>/api/agents/mcp`.
   - Token: `POST /api/agents/oauth/token` con `grant_type=client_credentials` y Basic
     `<agente>:<secreto>`.
   - Renovar el token antes de que pase 1 hora.

**Rollback:** cualquiera de estas acciones corta el acceso sin redeploy de código, con recrear el API.
- `B89_AGENT_GATEWAY_ENABLED=false`: las rutas desaparecen.
- `B89_AGENT_GATEWAY_DISABLED=dot@b89.io`: apaga un agente.
- Revocar la sesión en «Sesiones».

**Rotación:** desde N21, «Usuarios y sesiones» → «Agentes» → «Rotar ahora» (y la rotación
automática). `--agents dot` y reemplazar su entrada en `B89_AGENT_GATEWAY_CLIENTS` solo sirve para
un agente que aún no está en el registro: una vez importado, manda el registro.

## Registro de agentes (N21)

Desde N21 los agentes no son una lista fija: viven en el registro `agent_accounts` (migración
`20261221100000_agent_accounts`) y se administran en la consola, «Usuarios y sesiones» → «Agentes».

**De dónde salen los agentes.** Entorno + base, la base manda:

- Al arrancar, el API importa al registro los agentes de `B89_AGENT_GATEWAY_CLIENTS` que falten
  (Grok, Duet y Dot, con su hash y su carril de fábrica: `full`; Audit, `auditor`). No pisa filas
  existentes.
- Una vez importado, manda el registro: una rotación o un cambio de carril desde la consola no se
  pierde en el siguiente deploy aunque el `api.env` siga con el hash viejo.
- Si PostgreSQL no responde, la pasarela sigue con la última lista leída y, sin ninguna, con los
  agentes del entorno. Nunca se pierde un agente por un deploy.
- `B89_AGENT_GATEWAY_DISABLED` sigue siendo el interruptor de emergencia del host: apaga un agente
  aunque el registro diga habilitado.
- Caché de 5 s por proceso; el proceso que hace el cambio lo aplica al instante. Un secreto que no
  coincide fuerza una relectura (otro proceso pudo rotar).

**Carriles** (`apps/api/src/agents/agent-lanes.ts`, catálogo extensible; la base solo valida la forma):

| Carril | En la consola | Cierra | Escala | Piloto autónomo |
|---|---|---|---|---|
| `full` (por defecto) | Analista completo — puede hacer todo menos administrar agentes y roles | todos los motivos, P1–P4 | sí | Grok revisiones P1/P2, Duet P3/P4, Dot higiene (su foco de fábrica) |
| `l2_p1p2` | Analista L2 · P1/P2 (como Grok) | todos los motivos | sí | revisiones P1/P2 (y P3/P4 si no hay L1) |
| `l1_p3p4` | Analista L1 · P3/P4 (como Duet) | todos los motivos | sí | revisiones P3/P4 (y P1/P2 si no hay L2) |
| `hygiene` | Higiene del atraso (como Dot) | `DUPLICADA`, `EXPIRADA_SIN_ACTIVIDAD` | no | pasada de higiene |
| `lectura` | Lectura — solo consulta | nada | no | — |
| `auditor` | Auditor — solo aprueba el aprendizaje | nada | no | firmas de aprendizaje |

El carril rige desde la próxima llamada del agente. Si el cambio pasa a otro perfil de sesión
(abajo), los tokens ya emitidos dejan de valer y el agente pide uno nuevo. Entre varios agentes
activos del mismo carril, el piloto usa el más antiguo. El manual MCP (`initialize`) sigue al carril:
texto de fábrica si el agente sigue en el suyo, el genérico del carril si la consola lo cambió.

**Perfil de sesión por carril (N21).** El token del agente lleva un solo rol, que sale del carril, y
el runtime solo acepta la sesión si ese rol coincide con el carril vigente:

| Perfil | Carriles | Rol del token | Qué puede |
|---|---|---|---|
| Analista completo | `full` | `b89.agent.full` | Todo lo operativo del SOC: alertas (triage, asignar, cerrar con cualquier motivo en P1–P4, reabrir), incidentes (crear, escribir, tareas, notas, cerrar), investigaciones e informes, eventos y raw, salud, auditoría, DLP (política, grupos, equipos), lista blanca, bloqueos Cloudflare y aprendizaje (lectura y firma de patrones y capa 2) |
| Analista acotado | `l2_p1p2`, `l1_p3p4`, `hygiene` | `b89.soc.analyst` | El rol analista de N15 y las reglas del carril |
| Solo consulta | `lectura` | `b89.agent.read` | Las capacidades `*.read` del analista; su MCP ofrece solo herramientas de lectura |
| Revisor | `auditor` | `b89.agent.learning_reviewer` | Solo `learning.read`. Su MCP expone únicamente `whoami`, `list_learning_patterns`, `approve_/reject_/revoke_learning_pattern`, `list_rule_enablements`, `request_/approve_/revoke_rule_enablement`. `list_learning_patterns` trae la evidencia (cerradores distintos, motivo, TP vistos y vivos, resumen de hasta 3 alertas de origen) para firmar sin leer la cola |

**Un solo registro (unificación con `ee6c0fbd`).** El registro anterior de Codex
(`managed_soc_agents`, niveles L1/L2/L3/Lectura, `/api/admin/agents` propio) se retiró del API: la
migración `20261221100000_agent_accounts` importa sus filas a `agent_accounts` (L3 → `full`, L2 →
`l2_p1p2`, L1 → `l1_p3p4`, Lectura → `lectura`) con el mismo hash scrypt (ambos usan
`hashDemoAdminPassword`, así que el secreto ya entregado sigue valiendo) y sin secreto en Secrets
Manager hasta la primera rotación. Se omiten, y quedan en la tabla anterior, los ids fuera de
`nombre@b89.io` o con un hash no scrypt; la tabla se conserva sin uso. Se mantienen sus skills de
investigación (`agent-skills.ts`): `list_investigation_skills`/`get_investigation_skill` por nivel
del carril (`full` L3, `l2_p1p2` L2, `l1_p3p4` L1, `hygiene` Higiene, `lectura` Lectura; el revisor
no recibe skills) y la guía de skills del Analista IA por prioridad. También se mantiene que una
sesión de agente no muta por las rutas de la consola (`mutatingActor` responde
`REQUEST_NOT_VERIFIED`): los agentes actúan solo por las herramientas MCP.

**Frontera fija** (`AGENT_EXCLUDED_CAPABILITIES` en `modules/access/src/capabilities.ts`), que ningún
agente ejerce, ni en `full`: `agents.read`/`agents.manage` (ver y administrar agentes, emitir o rotar
credenciales), `roles.request`/`roles.approve`/`roles.approve.privileged` (pedir o aprobar roles y
SoD), `sessions.revoke` (sesiones ajenas), `notifications.manage`, `investigations.configure` y
`secrets.write` (configuración de la plataforma). Motivo: un agente no puede elevar sus propios
privilegios ni crear o rotar credenciales. Tampoco `learning.reviews.resolve` (N16: un agente no
entrena al motor). Los roles `b89.agent.*` viven fuera de `ROLE_CAPABILITIES`: una persona con ese
nombre de rol en Entra, en un binding o en un grant no recibe nada, y `rolesFromIdToken` los descarta.
La lista de `b89.agent.full` es explícita y una prueba exige que sea el catálogo completo menos la
frontera: una capability nueva obliga a decidir si la tiene un agente.

**Lo que se mantiene para todos los agentes, también `full`:** la confirmación cruzada del Analista
IA para cerrar un P1/P2 como falso positivo (vive en `agent-triage.ts` para toda cuenta de agente,
no por carril), las reglas protegidas, nunca cerrar alertas de un incidente o asignadas a otro, los
cupos de N19, la auditoría append-only, «nunca suprimir» y la separación de funciones del
aprendizaje (quien cerró las alertas de origen no firma su patrón; por eso Audit sigue en
`auditor`). La contención en B89 Respond sigue con aprobación humana. El MCP aún no tiene
herramientas de escritura para DLP, lista blanca o bloqueos Cloudflare: el perfil `full` lleva las
capacidades, y las rutas de la consola las exigen igual que a una persona.

**API** (`apps/api/src/agents/agent-accounts.controller.ts`). Lectura con `agents.read`; cambios con
`agents.manage` (solo `b89.platform.admin`), CSRF y sesión de menos de 30 min (`STEP_UP_REQUIRED`):

| Ruta | Qué hace |
|---|---|
| `GET /api/admin/agents` | Lista sin material secreto: carril, estado, último uso, última y próxima rotación, nombre/ARN del secreto; URL del token y del MCP, redes, política y catálogo de carriles |
| `POST /api/admin/agents` | Crea (`agentId`, `displayName`, `lane`, `rotationDays?`). Devuelve el secreto **una vez** |
| `POST /api/admin/agents/:id/rotate` | `mode: graceful` (el anterior vale 15 min) o `immediate` (corta ya y revoca sesiones). Devuelve el secreto **una vez** |
| `POST /api/admin/agents/:id/enable` · `/disable` | Con `reason`; deshabilitar revoca sus sesiones (token y consola) |
| `POST /api/admin/agents/:id/settings` | `lane`, `displayName`, `rotationDays` (`null` = la del despliegue, `0` = sin rotación) |
| `POST /api/admin/agents/:id/delete` | Baja lógica con `reason`; el id no se reutiliza |

Todas llevan `expectedRevision` (CAS). Tope: 20 agentes activos. Respuestas con secreto:
`Cache-Control: no-store`. Auditoría `agent.account.{created,rotated,rotation_failed,enabled,disabled,updated,deleted}`
sin el secreto ni su hash.

**Secrets Manager.** Mismo almacén y formato de siempre: `b89-secops/agent-gateway/<nombre>` con
`{"client_id":"…","client_secret":"…"}` (región `B89_AGENT_SECRETS_REGION`, `us-east-1`). El API usa el
SDK v3 con la cadena de credenciales por defecto (rol de la instancia, sin claves estáticas) y nunca
lee el valor:

1. Crear o rotar genera 32 bytes aleatorios (`b89ag_…`), escribe **primero** en Secrets Manager
   (`CreateSecret` si no existe, `PutSecretValue` → AWSCURRENT si existe) y después guarda el hash.
2. Si Secrets Manager falla (sin permiso, caído): no se crea el agente ni cambia el hash. La consola
   dice que no se cambió nada.
3. Si B89 no puede guardar el hash (conflicto o base caída): AWSCURRENT vuelve a la versión anterior
   (`UpdateSecretVersionStage`); un secreto recién creado se agenda para borrar.
4. Deshabilitar no toca el secreto. Borrar lo etiqueta `b89:status=retired` y agenda su eliminación
   con 30 días de recuperación (`DeleteSecret RecoveryWindowInDays=30`); si eso falla, la baja sigue y
   queda auditado para completarla a mano.

Permisos del rol de la instancia: `infra/aws-poweruser/iam/agent-gateway-secrets-policy.json`
(`CreateSecret`, `PutSecretValue`, `DescribeSecret`, `TagResource`, `UpdateSecretVersionStage`,
`DeleteSecret` sobre `arn:aws:secretsmanager:us-east-1:<cuenta>:secret:b89-secops/agent-gateway/*`;
sin `GetSecretValue`). Si los secretos usan una CMK propia, agregar `kms:GenerateDataKey` y
`kms:Encrypt` sobre esa clave. El nodo PowerUser hoy no tiene perfil de instancia y su IMDSv2 tiene
`http_put_response_hop_limit = 1`, que no alcanza desde un contenedor: hasta que un administrador de
la cuenta asocie el rol y suba el límite a 2, crear y rotar fallan cerrados (la lectura, habilitar,
deshabilitar y cambiar carril funcionan).

**Rotación automática** (`agent-secret-rotation.ts`). Cada hora, por agente habilitado: si su secreto
tiene más de `rotationDays` (propio) o `B89_AGENT_SECRET_ROTATION_DAYS` (30; `0` apaga), toma un
arriendo en su fila (10 min, un solo proceso), escribe el secreto nuevo en Secrets Manager y cambia el
hash. El anterior vale `B89_AGENT_SECRET_GRACE_MINUTES` (15) más: el agente que relee Secrets Manager
no falla a mitad de la rotación. Los agentes importados del entorno cuentan su periodo desde la
importación. Auditado como `agent.account.rotated` con `automatic: true`.

## Estado en dev (2026-12-20)

- Pasarela **encendida** en `https://dev.security.b89.io/api/agents/` para `grok@b89.io`, `duet@b89.io` y `dot@b89.io`.
- Secretos de máquina en AWS Secrets Manager: `b89-secops/agent-gateway/{grok,duet,dot}` (JSON con
  `client_id` y `client_secret`). En el host solo están los hashes scrypt (`/opt/b89/secrets/api.env`).
- Red permitida: `10.89.0.0/24` y `100.56.47.204/32`. Fuera de ese rango, el token responde 403.
- Prueba de humo: los tres agentes obtienen token, `initialize` devuelve su manual y `tools/list`
  expone 29 herramientas. Dot quedó operativo tras el arreglo H17 (doc 37).

## Errores que el agente debe entender

| Código | Qué hacer |
|---|---|
| `401 invalid_client` | Secreto erróneo. No reintentar en bucle: 10 fallos por minuto bloquean el origen |
| `429 slow_down` (token) | Demasiados tokens o fallos: esperar `Retry-After` |
| `403 access_denied` / `NETWORK_NOT_ALLOWED` | Fuera del CIDR aprobado |
| `401 SESSION_EXPIRED` | Pedir un token nuevo |
| `429` + `RATE_LIMITED` (herramienta) | Esperar `retryAfterSeconds` (o `Retry-After`) y reintentar una vez |
| `429` + `AGENT_BUDGET_EXCEEDED` | Detenerse hasta `retryAfterSeconds`; avisar si el cupo es `writes_per_day` o `gateway_writes_per_hour` |
| `LANE_FORBIDDEN` | La acción no es de su carril. Dejar la alerta para Grok o Duet |
| `CROSS_CONFIRMATION_PENDING` / `_DISAGREES` | Ver [35](35-autonomia-l1-agentes.md) |

## Pendiente

- **Trabajo sin cliente externo:** resuelto en N18 con el piloto autónomo
  ([37](37-piloto-autonomo-agentes.md)). La pasarela queda para clientes MCP externos opcionales.

- **Evidencia operativa:** la prueba de humo anterior cubrió autenticación, inicialización y catálogo.
  La aceptación de extremo a extremo requiere correlacionar una alerta de prueba, la acción, el
  incidente y la entrega al canal configurado. Las pruebas unitarias ejercitan las decisiones del piloto.
- **CIDR único con N15:** resuelto. Sin `B89_AGENT_GATEWAY_ALLOWED_CIDRS`, la pasarela usa
  `B89_SOC_AGENT_ALLOWED_CIDRS` y sigue rechazando `/0`. El token se registra como
  `authentication_method = agent`, y cada agente recibe su manual en `initialize` ([37](37-piloto-autonomo-agentes.md)).
- **Cupos por proceso:** resuelto en N19. Los contadores viven en PostgreSQL y los comparten todos
  los procesos del API; ver [Cupos (N19)](#cupos-n19).
- **VirusTotal Premium:** con plan pago, subir `perMinute`/`perDay` en `VIRUSTOTAL_IOC_LIMITS`.
