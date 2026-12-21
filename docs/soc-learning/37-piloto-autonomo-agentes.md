# 37 · Piloto autónomo de los agentes SOC

20 dic 2026 · decisión [N18](../10-decisiones.md) · sigue a [35](35-autonomia-l1-agentes.md) (autonomía L1) y
[36](36-pasarela-mcp-agentes.md) (pasarela MCP)

## Propósito

Con N16 y N17, Grok, Duet y Dot podían cerrar, reabrir y escalar, pero solo si un cliente MCP externo
los conectaba. Sin ese cliente no hacían nada, y el atraso de más de 200 000 alertas seguía creciendo.

El **piloto autónomo** hace que los tres agentes trabajen **solos y 24/7 dentro del API**:

- Dot limpia el atraso.
- Grok y Duet resuelven lo que el Analista IA no pudo cerrar.

Una persona recibe aviso **solo cuando algo es crítico**.

El piloto no es una segunda vía de escritura. Usa la misma identidad de cada agente, su carril, su cupo
de cambios y las guardas del servidor que ya se aplican por MCP (`agentTriageActions` y
`agentEscalationActions`). Esas guardas llaman a los casos de uso del SOC, que dejan auditoría y verifican
concurrencia.

## Flujo completo de una alerta

```text
Wazuh / M365 / Cloudflare / DLP
  ▼
alerta B89 (prioridad P1–P4, grupo de huella fina)
  ▼
Analista IA (svc:b89-ai-analyst) ─ investiga cada alerta nueva y barre el atraso cada 5 min
  ├─ benigna verificada ─────────────► cierra (y sus repetidas como DUPLICADA)           [N16]
  ├─ verdadero positivo verificado ──► abre incidente                                    [N16]
  └─ no lo resuelve ─────────────────► pedido de revisión (request_review)
                                         ▼
                         Grok (P1/P2) · Duet (P3/P4) — cada 5 min                   [N18]
                           ├─ escalada recomendada en P1/P2 ──► abre incidente
                           ├─ parcial / falla / presupuesto ──► 2.ª investigación (una vez)
                           └─ QA, juicio o uso sin conciliar ─► queda para la persona
Dot — cada 10 min, sobre TODO el atraso abierto                                    [N18]
  ├─ repetida de huella fina con representante abierta ──► DUPLICADA
  └─ P3/P4 con 30 días abierta y 7 sin repeticiones ─────► EXPIRADA_SIN_ACTIVIDAD
  ▼
Persona responsable: solo incidentes críticos (aviso inmediato), resumen diario y muestras de QA
```

## Responsabilidades

| Actor | Trabajo | Puede | No puede |
|---|---|---|---|
| Analista IA | Investiga cada alerta (modelo y reglas) | Cerrar con veredicto verificado, escalar, pedir revisión | Contener, cerrar reglas protegidas |
| **Grok** | Cola de revisión P1/P2 | Escalar a incidente, pedir 2.ª investigación, todos los motivos de cierre por MCP | Resolver revisiones de aprendizaje, contener |
| **Duet** | Cola de revisión P3/P4. Cubre a Grok si está apagado | Lo mismo que Grok | Lo mismo que Grok |
| **Dot** | Higiene de todo el atraso | `DUPLICADA` y `EXPIRADA_SIN_ACTIVIDAD` | Falso positivo, escalar, tocar P1 |
| Persona | Incidentes críticos, QA y juicio | Todo, incluida la contención en B89 Respond | — |

## Reglas de decisión

### Dot · higiene

Dot recorre las alertas abiertas de la más antigua a la más reciente. En cada pasada revisa hasta 5000 y
cierra hasta 250. El cursor sigue en la próxima pasada y vuelve al principio al llegar al final.

| Caso | Condición | Motivo |
|---|---|---|
| Repetida | Mismo grupo de huella fina y misma regla. La representante (la más reciente abierta del grupo) sigue abierta. Nunca más grave que la representante | `DUPLICADA`, con referencia a la original |
| Caducada | P3/P4, al menos 30 días desde su creación y 7 sin repeticiones en el grupo. Sin veredicto, o con veredicto de falso positivo o benigno | `EXPIRADA_SIN_ACTIVIDAD` |

**Nunca toca:**

- P1;
- alertas con incidente;
- alertas asignadas a una persona o a otro agente;
- alertas triadas como verdadero positivo;
- reglas protegidas: 102071–102074 (remesas por llamada) y 101133/101134 (salida de archivo sensible).

Una alerta que tenía el Analista IA (`svc:`) sí la asume: el agente se la asigna antes de cerrar.

### Grok y Duet · cola de revisión

Grok y Duet leen los pedidos de revisión del Analista IA de las últimas 72 horas. Atienden un pedido por
expediente, el más reciente primero, y hasta 50 acciones por pasada. Saltan las alertas cerradas, las que
ya tienen incidente y las que tiene una persona.

| Motivo del analista | Prioridad | Acción del agente |
|---|---|---|
| `REVIEW_ESCALATION_RECOMMENDED`, `REVIEW_ESCALATION_NOT_VERIFIED` | P1/P2 | **Abre el incidente.** El resumen indica si las citas del analista no se pudieron verificar. Severidad: P1 critical, P2 high |
| `REVIEW_ESCALATION_RECOMMENDED`, `REVIEW_ESCALATION_NOT_VERIFIED` | P3/P4 | Segunda investigación. **Si esa segunda investigación vuelve a recomendar escalar, Duet abre el incidente** (medium o low, sin aviso inmediato): dos análisis independientes coinciden |
| `REVIEW_PARTIAL`, `REVIEW_FAILED` | Todas | Segunda investigación |
| `REVIEW_BUDGET_EXHAUSTED` | Todas | Segunda investigación, solo desde el día siguiente (el cupo diario se renueva a las 00:00 UTC) |
| `REVIEW_AUTOCLOSE_QA` | P1/P2/P3 | Persona: es la muestra que mide la precisión de los cierres |
| `REVIEW_USAGE_UNRECONCILED` | Todas | Persona: hay costo sin conciliar |
| `REVIEW_REQUIRES_REVIEW`, `REVIEW_BENIGN_NOT_CLOSEABLE`, `REVIEW_STATE_CHANGE_NOTICE` | Todas | Persona. Si es P3/P4 y nadie la toca, Dot la caduca a los 30 días |

**La segunda investigación ocurre una sola vez por revisión de la alerta.** Si esa segunda investigación
termina parcial o fallida, ya no se repite: queda para la persona. La clave idempotente es
`agent-retry:<alerta>:<revisión>`. Si esa investigación vuelve a pedir revisión, el caso queda para la
persona, sin bucles. Si la alerta cambia (repetición nueva, otra revisión), puede reinvestigarse.

### Cuándo se avisa a una persona

| Evento | Aviso |
|---|---|
| Incidente **critical** (escalada de un P1) | Inmediato, por el enrutamiento existente (`soc.incident.opened` crítico → líder y administración de plataforma, Teams/correo/push) |
| Incidente high (escalada de un P2) | Sin aviso inmediato: aparece en la cola de incidentes |
| Revisiones que quedan para la persona | Resumen diario del Analista IA |
| Cierres de Dot, Grok y Duet | Ninguno. Quedan en la auditoría y se pueden reabrir |

## Alimentación de datos y herramientas por agente

| Fuente | Analista IA (bucle) | Bunny (chat) | Grok/Duet/Dot por MCP (pasarela) | Piloto autónomo |
|---|---|---|---|---|
| Alerta, grupo, regla, MITRE, runbook | ✓ (paquete de evidencia) | ✓ herramientas | ✓ herramientas | ✓ (lee alertas y grupos) |
| Eventos, entidades, riesgo, incidentes | ✓ | ✓ | ✓ | — (no razona: aplica reglas y el veredicto del analista) |
| Salud de fuentes, notificaciones, auditoría | ✓ (parcial) | ✓ | ✓ | — |
| AbuseIPDB (IP públicas) | ✓ automático | ✓ `ip_reputation` | ✓ `ip_reputation` | Vía el analista |
| VirusTotal (hash, dominio, URL) | **✗ hueco H2** | ✓ `ioc_reputation` | ✓ `ioc_reputation` | Vía el analista (no aún) |
| Tráfico Cloudflare | ✓ informes | ✓ | ✓ | — |
| Investigaciones del analista | — | ✓ | ✓ | ✓ (cola de revisión) |
| Escribir | Cerrar y escalar por política | Pedir investigación | Cerrar, reabrir, escalar, anotar (carril) | Cerrar (Dot), escalar y reinvestigar (Grok/Duet) |

Las claves de VirusTotal, AbuseIPDB, Cloudflare y del modelo nunca salen del servidor.

## Cómo se comunican entre ellos

No hay mensajes sueltos entre agentes: se coordinan por el estado del SOC, que es auditable.

| De | A | Por dónde |
|---|---|---|
| Analista IA | Grok / Duet | Pedido de revisión (`request_review`) con su motivo y el expediente |
| Grok / Duet | Analista IA | Segunda investigación (`agent-retry:<alerta>:<revisión>`) |
| Analista IA (2.ª opinión) | Duet | Nuevo pedido de revisión sobre la reinvestigación: si confirma la escalada, Duet escala |
| Grok / Duet | Persona | Incidente con el resumen del analista y el expediente citado. P1 critical avisa de inmediato |
| Dot | Grok / Duet / analista | Dot no escala: lo que parece real lo deja abierto y, por MCP, pide `start_investigation` |
| Todos | Auditoría | `agent.autopilot.*` y `soc.alert.*` / `soc.incident.*` con el sujeto de cada agente |

## Manual de cada agente (por la pasarela)

Un cliente MCP que conecta a un agente recibe su manual en `initialize.instructions`
(`apps/api/src/agents/agent-playbooks.ts`):

- su rol y su carril;
- el flujo: `whoami`, el expediente del analista, la alerta y su contexto, `ip_reputation` e
  `ioc_reputation`, y una decisión citada;
- cómo coordinarse con el analista y con los otros agentes;
- qué hacer con cada código de error.

Las reglas duras no dependen de ese texto: están en el servidor.

## Guardas que aplican

Son las mismas guardas de [35](35-autonomia-l1-agentes.md) y [36](36-pasarela-mcp-agentes.md), en el servidor:

- **Carril por agente:** Dot nunca cierra como falso positivo ni escala.
- **Cupo compartido por agente (N19):** 30 cambios por minuto, 300 por hora y 3000 por día, más un techo
  global de 1500 por hora para todos los agentes, entre MCP y el piloto. Los contadores viven en
  PostgreSQL y sobreviven a reinicios ([36 · Cupos](36-pasarela-mcp-agentes.md#cupos-n19)). Al
  agotarse, el piloto se detiene en esa pasada y lo deja en la auditoría.
- **Confirmación cruzada:** un falso positivo P1/P2 exige un veredicto propio del Analista IA.
- **Origen del cierre:** `agent` (antes `service_other`). Alimenta el motor de aprendizaje solo con
  `B89_LEARNING_AGENT_ANALYSTS=true` (decisión N20, [38](38-agentes-analistas-aprendizaje.md)); con N20
  Grok y Duet además firman patrones en una pasada cada 30 min (`agent.autopilot.learning`).
- **Capacidades del agente:** el rol `b89.soc.analyst` sin `learning.reviews.resolve`.
- **Contención:** aislar, bloquear o deshabilitar sigue en B89 Respond con aprobación humana.
- **Modo gobernado:** con `B89_ASSISTANT_GOVERNED=true` el triaje de agentes no existe, y el piloto no actúa.

## Cómo se enciende

Orden recomendado en `dev.security.b89.io`:

1. Aplicar la migración `20261220120000_closure_reason_expired` (motivo `EXPIRADA_SIN_ACTIVIDAD`).
2. Correr `detections/tools/backlog-cleanup.mjs` **en modo prueba** (dry-run, por defecto) y revisar
   cuántas cerraría por motivo y regla. Con `--apply` hace la limpieza única grande. Así el piloto empieza
   con el atraso ya reducido.
3. En el host, en `/opt/b89/secrets/services.env` (lo lee `deploy-host.sh`; `config/api.env` se
   regenera en cada despliegue y no se edita a mano):

   ```bash
   B89_ANALYST_ENABLED=true                 # ya es el valor por defecto del despliegue
   B89_ANALYST_DAILY_CEILING_USD=20         # techo diario estimado (por defecto 2)
   B89_ANALYST_MODEL_VERDICT_CLOSE=true     # N16: el analista cierra por veredicto verificado
   B89_AGENT_TRIAGE_ENABLED=true            # N16: herramientas de cierre de agentes
   B89_AGENT_AUTOPILOT_ENABLED=true         # N18: Grok, Duet y Dot trabajan solos
   # B89_AGENT_GATEWAY_DISABLED=dot@b89.io  # apaga un agente en el piloto y en la pasarela
   ```

   Si el piloto llega encendido sin el analista o sin el triaje, `deploy-host.sh` se detiene antes de
   tocar el API (y, si alguien edita el entorno a mano, el API no arranca). Un encendido incompleto
   nunca queda mudo.
4. Desplegar el API. En los registros debe aparecer `agent.autopilot.started` con los agentes activos.
5. Durante la primera semana: revisar a diario las muestras de QA y los incidentes que abrieron los
   agentes (ver «Operación»).

La pasarela MCP de [36](36-pasarela-mcp-agentes.md) es **opcional**. Solo hace falta si además se quiere
conectar un cliente externo a los agentes.

## Operación

**Auditoría** (consola «Auditoría» o `audit_events` por MCP):

| Acción | Qué registra |
|---|---|
| `agent.autopilot.hygiene` | Una por pasada de Dot con trabajo: revisadas, cerradas, motivo de detención y conteo por `motivo:resultado` |
| `agent.autopilot.review` | Una por pasada de Grok/Duet: conteo por `ESCALATE:*`, `REINVESTIGATE:*`, `HUMAN:<motivo>`, `SKIP_*` |
| `agent.autopilot.reinvestigate` | Cada segunda investigación pedida: agente, expediente, motivo |
| `soc.alert.*` / `soc.incident.*` | Cada cierre, toma y escalamiento por los casos de uso del SOC, con el sujeto `b89-agent:` |

**Registros del proceso:** `agent.autopilot.started`, `agent.autopilot.{hygiene,review}.completed` y
`.failed`. Solo llevan conteos y códigos, nunca contenido.

**Revisión semanal:**

- Precisión: tasa de reaperturas de cierres de agentes (`closureOrigin = agent`; antes de N20, `service_other`).
- Con N20: patrones firmados por agentes y revocados después (`learning.pattern.revoked` con sujeto `b89-agent:`).
- Muestras de QA sin resolver.
- Reglas con más `DUPLICADA` o `EXPIRADA`: son candidatas a tuning (ver
  [07](../detection-engineering/07-ajuste-falsos-positivos.md)).

## Apagado y reversión

| Necesidad | Acción |
|---|---|
| Detener a un agente | `B89_AGENT_GATEWAY_DISABLED=<agente>` y reiniciar el API. Lo detiene en el piloto y en la pasarela |
| Detener el piloto | `B89_AGENT_AUTOPILOT_ENABLED=false`. La pasarela y el analista siguen |
| Deshacer cierres | Todo cierre de agente se puede reabrir (`reopen_alert` o la consola). La auditoría identifica cada lote por `correlationId` (`autopilot-dot-…`, `autopilot-review-…`) |
| Deshacer escalamientos | Cerrar el incidente desde la consola, como cualquier otro |

## Análisis de huecos

Revisión de lo que impedía que los agentes actuaran solos y de lo que falta.

| # | Hueco | Estado |
|---|---|---|
| H1 | Los agentes no tenían motor: sin un cliente MCP externo no trabajaban | **Cerrado en N18** (piloto autónomo) |
| H2 | El Analista IA no consulta VirusTotal: las alertas solo tienen entidades `ip:`, `user:` y `email:`, no hash ni dominio | Abierto. Plan: extraer hash, dominio y URL del evento al crear la alerta y sumarlos al paquete de evidencia con `virusTotalIocFromEnvironment` |
| H3 | Lo que el analista no resolvía quedaba en una cola de revisión humana que nadie atendía | **Cerrado en N18** (Grok/Duet). Quedan para la persona solo QA, juicio y costos |
| H4 | `EXPIRADA_SIN_ACTIVIDAD` solo existía como limpieza única | **Cerrado en N18** (Dot continuo) |
| H5 | Un agente no podía cerrar una alerta que había tomado el Analista IA: el triaje exige ser el asignado | **Cerrado en N18:** el agente asume las alertas de cuentas `svc:`, nunca las de personas u otros agentes |
| H6 | `high-impact-rules.generated.ts` desactualizado: faltaban 102026/102027 (acceso a credenciales) en el piso de alto impacto | **Cerrado** (regenerado al fusionar a `main`) |
| H7 | Cupos y cursor del piloto viven en memoria por proceso | **Cupos cerrados en N19** (PostgreSQL, comunes a todos los procesos y persistentes entre reinicios). El cursor sigue en memoria: con más réplicas, correr el piloto en una sola |
| H8 | Una escalada P2 (incidente high) no avisa de inmediato | Por diseño: solo lo crítico avisa. Si el equipo lo quiere, se cambia en `soc/events.ts` |
| H9 | Dot propone tuning pero no abre el PR | Abierto: PR semanal con las reglas más caducadas o duplicadas |
| H10 | Sin dedup en la ingesta: el ruido se crea y luego se cierra | Abierto: dedup en la ingesta por huella fina |
| H11 | Evidencia real | Abierto: nada probado contra el SOC desplegado |
| H12 | N15 (cuentas de consola de Grok y Duet) no estaba en `main` | **Cerrado:** integrado desde la release de dev del 20 dic. Dot no tiene login de consola por diseño: los agentes trabajan por el piloto y la pasarela, no por la interfaz |
| H13 | «Sesiones» no distinguía una sesión de agente | **Cerrado:** el token de la pasarela se registra como `authentication_method = agent` (migración `20261220130000`). Falta la etiqueta en la consola (Codex) |
| H14 | Dos rangos de red de agentes | **Cerrado:** sin `B89_AGENT_GATEWAY_ALLOWED_CIDRS`, la pasarela usa `B89_SOC_AGENT_ALLOWED_CIDRS`, con la misma regla: nunca `/0` |
| H15 | En dev, `B89_SOC_AGENT_ALLOWED_CIDRS=0.0.0.0/0,::/0`: el login de consola de agentes se aceptaba desde cualquier IP | **Cerrado (2026-12-20):** rango único de agentes `10.89.0.0/24` (VPC) y `100.56.47.204/32` (salida del host). La consola y la pasarela solo aceptan agentes que corren dentro de la infraestructura B89 |
| H17 | El control de cuentas de consola (N15) revocaba la sesión de Dot emitida por la pasarela (401 `SESSION_EXPIRED` en la primera llamada) | **Cerrado:** las sesiones `authentication_method = agent` las valida la configuración de la pasarela |
| H16 | Etiqueta `EXPIRADA_SIN_ACTIVIDAD` y acciones `agent.autopilot.*` en la consola | Abierto (Codex) |

## Pruebas

- `apps/api/test/agent-autopilot.spec.ts`: 13 pruebas.
  - Configuración e identidad.
  - Dot: caduca y asume alertas del analista; cierra duplicadas y deja la representante; nunca toca
    P1, incidentes, dueños humanos, verdaderos positivos ni reglas protegidas; se detiene por cupo con
    auditoría; apagado.
  - Grok/Duet: escala un P1 a critical sin duplicar; Duet cubre a Grok; reinvestiga una sola vez;
    espera el día nuevo del presupuesto; QA y juicio quedan para la persona; sin analista no actúa.
- `apps/api/test/agent-triage.spec.ts`: asume una alerta del Analista IA; niega las de una persona o de
  otro agente.
- `platform/configuration/test/assistant-config.spec.ts`: el piloto exige analista y triaje.
