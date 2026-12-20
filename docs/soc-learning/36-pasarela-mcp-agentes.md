# 36 · Pasarela MCP de agentes SOC

20 dic 2026 · decisión [N17](../10-decisiones.md) · rama `claude/l1-autonomy` · sigue a [35](35-autonomia-l1-agentes.md)

## Propósito

Grok (`grok@b89.io`), Duet (`duet@b89.io`) y Dot (`dot@b89.io`) trabajan 24/7 como analistas L1. Se
conectan al SOC por MCP sobre HTTP, sin consola y sin cookies de navegador. Usan todo lo que un analista
puede leer: alertas, incidentes, eventos, riesgo, salud de fuentes, AbuseIPDB, VirusTotal, Cloudflare e
informes. Además cierran, reabren y escalan dentro de las guardas de N16.

Las claves de VirusTotal, AbuseIPDB, Cloudflare y del modelo **nunca salen del servidor**. El agente usa
herramientas, no credenciales.

## Arquitectura

```text
agente (Grok/Duet/Dot)
  │ 1. POST /api/agents/oauth/token   client_credentials (Basic o JSON)
  │ 2. POST /api/agents/mcp           Authorization: Bearer <token>
  ▼
edge nginx ── POST solamente · 10 r/s por IP (ráfaga 40) · sin Cookie hacia el API
  ▼
API B89 · AgentGateway
  ├─ CIDR aprobado al emitir el token y en cada llamada
  ├─ secreto scrypt por agente · 10 fallos por minuto por IP
  ├─ interruptor global y por agente (B89_AGENT_GATEWAY_DISABLED)
  ├─ 120 llamadas a herramientas por minuto por agente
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
| 6 | Carriles | Grok: L1 completo y escala. Duet: L1.5, segundo par de ojos, escala. Dot: higiene (DUPLICADA y EXPIRADA), no escala; propone tuning |
| 7 | Escalamiento | `escalate_alert` abre un incidente (o suma la alerta a uno abierto). Eso avisa a la persona responsable por el enrutamiento existente. La severidad nunca queda bajo la prioridad (P1 critical, P2 high, P3 medium, P4 low) |
| 8 | Cupos | 300 escrituras por hora y 3000 por día por agente, compartidos entre cierres, reaperturas y escalamientos. 120 llamadas a herramientas por minuto |
| 9 | VirusTotal | Solo consulta: nunca sube archivos ni envía URLs a analizar. Indicadores internos no salen. Plan gratuito: 4 por minuto y 500 por día; caché de 24 h (hash) y 6 h (dominio, URL) |
| 10 | Contención | Fuera de la pasarela: B89 Respond con aprobación humana (N16) |
| 11 | Auditoría | `agent.gateway.token` en cada emisión y negación. `agent.gateway.tool` en cada escritura y cada negación por cupo. Las lecturas no se auditan una por una (volumen 24/7) |

## Herramientas que ve un agente

Son las de un analista en `/api/assistant/mcp`, filtradas por capacidades:

- **Lectura:** `whoami`, alertas, incidentes, eventos, entidades y riesgo, salud de fuentes, notificaciones,
  investigaciones del Analista IA, tráfico de Cloudflare, `ip_reputation`, `ioc_reputation` y
  `generate_report`.
- **`start_investigation`:** encola al Analista IA sobre una alerta.

Escrituras del carril:

| Herramienta | Grok | Duet | Dot |
|---|---|---|---|
| `close_alert` (FP_*) | ✓ | ✓ | — |
| `close_alert` (DUPLICADA, EXPIRADA) | ✓ | ✓ | ✓ |
| `reopen_alert` | ✓ | ✓ | ✓ |
| `escalate_alert` | ✓ | ✓ | — |
| `add_incident_note` | ✓ | ✓ | ✓ |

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

**Rotación:** `--agents dot` regenera solo ese secreto. Se reemplaza su entrada en
`B89_AGENT_GATEWAY_CLIENTS`.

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
| `403 access_denied` / `NETWORK_NOT_ALLOWED` | Fuera del CIDR aprobado |
| `401 SESSION_EXPIRED` | Pedir un token nuevo |
| `RATE_LIMITED` (herramienta) | Esperar al minuto siguiente |
| `AGENT_BUDGET_EXCEEDED` | Detenerse y avisar |
| `LANE_FORBIDDEN` | La acción no es de su carril. Dejar la alerta para Grok o Duet |
| `CROSS_CONFIRMATION_PENDING` / `_DISAGREES` | Ver [35](35-autonomia-l1-agentes.md) |

## Pendiente

- **Trabajo sin cliente externo:** resuelto en N18 con el piloto autónomo
  ([37](37-piloto-autonomo-agentes.md)). La pasarela queda para clientes MCP externos opcionales.

- **Evidencia real:** nada de esto está probado contra el SOC desplegado. Las pruebas son unitarias, con
  adaptadores en memoria (`apps/api/test/agent-gateway.spec.ts`).
- **CIDR único con N15:** resuelto. Sin `B89_AGENT_GATEWAY_ALLOWED_CIDRS`, la pasarela usa
  `B89_SOC_AGENT_ALLOWED_CIDRS` y sigue rechazando `/0`. El token se registra como
  `authentication_method = agent`, y cada agente recibe su manual en `initialize` ([37](37-piloto-autonomo-agentes.md)).
- **Cupos por proceso:** viven en memoria por instancia del API. Con más de una réplica, pasarlos a
  Postgres o Redis.
- **VirusTotal Premium:** con plan pago, subir `perMinute`/`perDay` en `VIRUSTOTAL_IOC_LIMITS`.
