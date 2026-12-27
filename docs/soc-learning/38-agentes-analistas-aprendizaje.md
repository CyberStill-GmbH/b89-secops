# 38 · Agentes SOC como analistas del motor de aprendizaje (N20)

> Decisión del dueño del SOC (2026-12-21): **no hay aprobadores humanos**. Las cuentas de agente
> Grok, Duet y Dot actúan como analistas y el sistema de aprendizaje aprende de ellas, para que los
> falsos positivos recurrentes dejen de llegar a la cola. Los escaneos de Cloudflare y las
> infecciones de Bitdefender son **verdaderos positivos** y nunca se suprimen
> (`B89_LEARNING_NEVER_SUPPRESS_RULES` y cierres `TP_REAL`).

> **Agente revisor (2026-12-21, dueño):** cero humanos en el ciclo. Se suma la cuenta de agente
> **Audit** (`audit@b89.io`, carril `auditor`), que no cierra nada y solo revisa y firma; Dot también
> firma; con N20 la política baja a **4 confirmaciones**; y la **capa 2** (habilitación por regla) la
> firman agentes. Siempre dos firmantes distintos que no cerraron las alertas de origen.

Esta decisión cambia la regla «solo cierres humanos» de [01 · diseño](01-diseno.md) (D5, §5.2) y la
de [35](35-autonomia-l1-agentes.md)/[37](37-piloto-autonomo-agentes.md) («el origen del agente nunca
alimenta patrones»). Todo lo demás del diseño sigue igual.

## Qué cambia

| Antes | Con N20 (`B89_LEARNING_AGENT_ANALYSTS=true`) |
|---|---|
| Un cierre de `b89-agent:` llevaba origen `service_other` y nunca alimentaba patrones | Lleva origen propio `agent` (migración `20261221090000_closure_origin_agent`; las filas históricas quedan como `service_other` y no cuentan) |
| Solo `origin = human` contaba como evidencia | `human` y `agent` cuentan; cada agente es un analista distinto |
| Solo personas en `B89_SOC_LEARNING_APPROVERS` firmaban | También los agentes de `B89_LEARNING_AGENT_APPROVERS` (por defecto Grok, Duet, Dot y Audit), por MCP y por el piloto |
| 5 confirmaciones por candidato | 4 confirmaciones (`AGENT_ANALYST_CANDIDATE_POLICY`); el resto de la política igual |
| Capa 2 (habilitación por regla) solo de dos personas | También la firman dos agentes designados distintos, con los mismos vetos |

Con la opción apagada (valor por defecto) el comportamiento es el de antes, salvo el nombre del
origen (`agent` en vez de `service_other`), que no alimenta nada sin la opción.

## Guardas que no cambian

- **Motivos aprendibles:** solo `FP_ACTIVIDAD_LEGITIMA_CONOCIDA` y `FP_REGLA_MAL_AFINADA`. `DUPLICADA`,
  `EXPIRADA_SIN_ACTIVIDAD` y `FP_DATOS_ERRONEOS` nunca enseñan (Dot solo cierra los dos primeros).
- **Evidencia:** todo cierre con motivo lleva al menos una referencia (lo exige `validateClosure`; el
  agente además falla con `EVIDENCE_REQUIRED`). Un P1/P2 como FP exige el veredicto del Analista IA.
- **Veto TP_REAL:** un TP de cualquier origen en la huella impide el candidato y revoca o pausa el patrón.
- **Nunca suprimir y alto impacto:** el motor no pasa de sombra en reglas de alto impacto y no suprime
  las de `B89_LEARNING_NEVER_SUPPRESS_RULES`. Además, un agente **no firma** esos patrones.
- **Anti-envenenamiento:** `bulk_script`, `ai_analyst`, `learning_engine`, `service_other` y
  `legacy_unknown` nunca cuentan. Un cierre en bloque (`decisionGroupId`) es una sola decisión.
- **Política de candidatos:** 5 alertas, 3 días distintos, 2 analistas distintos, como máximo 2
  confirmaciones por analista, ventana de 30 días. Confirmaciones: 5 con la opción apagada, **4** con
  N20 (así Grok + Duet, 2 + 2, alcanzan solos; sin ningún otro cambio de la política).
- **Kill switch** global y por regla (`B89_LEARNING_KILL_SWITCH`, `B89_LEARNING_KILLED_RULES`).
- **Separación de funciones:** quien cerró alertas de origen de un patrón no lo firma; dos firmantes
  distintos por ciclo (A+B).
- **Revisiones del motor** (`learning.reviews.resolve`: muestras de QA, dry-run, revertir) siguen
  siendo humanas y **opcionales**: los agentes no tienen esa capacidad. Sin revisor humano las
  muestras quedan pendientes; el motor sigue funcionando y una persona puede resolverlas cuando
  quiera (y revocar o apagar con el kill switch).

## Modelo de aprobación

- `B89_SOC_LEARNING_APPROVERS` (personas) sigue igual. Los agentes designados se suman a esa lista
  solo dentro de las acciones de aprendizaje del agente y en la compuerta de preparación
  (`APPROVERS_NOT_CONFIGURED` cuenta personas + agentes designados).
- La capacidad `learning.patterns.approve` **no** se agrega a la sesión del agente. Existe solo dentro
  de `apps/api/src/agents/agent-learning.ts`, que aplica antes las guardas del agente. Por la consola
  (REST) un agente sigue sin poder firmar.
- Firma de un agente, además de las reglas del dominio: sin kill switch; regla fuera de «nunca
  suprimir» (entorno y contexto vigente) y de las apagadas (`PROTECTED_RULE`); regla que no sea de
  alto impacto (`HIGH_IMPACT_RULE`); `truePositiveSeen = 0` y sin TP_REAL en vivo en la huella
  (`TRUE_POSITIVE_SEEN`); la evidencia del patrón sigue cumpliendo la política (`POLICY_NOT_MET`).
  El dominio (`checkApproval`/`agentApprovalVeto`) repite los tres vetos de regla y TP.
- Un patrón firmado y aprobado no cierra nada por sí mismo: el motor sigue en el techo
  `B89_LEARNING_MAX_MODE` y por encima de sombra solo para reglas habilitadas (ver «Cómo activar»).

## Agente revisor Audit

`audit@b89.io` es un cliente más de la pasarela (N17) con carril `auditor`:

- **No cierra, no reabre, no escala, no anota**: su MCP no tiene `close_alert`, `reopen_alert`,
  `escalate_alert` ni `add_incident_note` (`canWriteAlerts = false`). Como nunca cierra, nunca queda
  inhabilitado por separación de funciones.
- Lee igual que los demás (cola, alertas, contexto) y, con N20, tiene las herramientas de aprendizaje
  y de capa 2. Mismos cupos N19 que el resto.
- Secreto en Secrets Manager `b89-secops/agent-gateway/audit` (como `grok`, `duet`, `dot`).

## Herramientas MCP (pasarela N17)

| Herramienta | Grok | Duet | Dot | Audit | Escritura |
|---|---|---|---|---|---|
| `list_learning_patterns` (estado, evidencia, `youCannotSign`) | ✓ | ✓ | ✓ | ✓ | no |
| `approve_learning_pattern` (`patternId`, `expectedRevision`, `comment` 20–1000) | ✓ | ✓ | ✓ | ✓ | sí |
| `reject_learning_pattern` | ✓ | ✓ | ✓ | ✓ | sí |
| `revoke_learning_pattern` (apaga un patrón abierto, también activo) | ✓ | ✓ | ✓ | ✓ | sí |
| `list_rule_enablements` (capa 2: pendientes, aprobadas, vencimiento) | ✓ | ✓ | ✓ | ✓ | no |
| `request_rule_enablement` (`ruleKey`, `mode`, `reason`; 30 días la primera vez, 90 al renovar) | ✓ | ✓ | ✓ | ✓ | sí |
| `approve_rule_enablement` (`id`, `expectedRevision`) | ✓ | ✓ | ✓ | ✓ | sí |
| `revoke_rule_enablement` | ✓ | ✓ | ✓ | ✓ | sí |

Solo aparecen con `B89_LEARNING_ENABLED=true` y `B89_LEARNING_AGENT_ANALYSTS=true`; las de escritura,
solo para los agentes designados en `B89_LEARNING_AGENT_APPROVERS`. Cada escritura consume el cupo de cambios del agente (N19: 30/min,
300/h, 3000/día y el techo global) y queda en la auditoría del dominio (`learning.pattern.*`) y de la
pasarela (`agent.gateway.tool`). El comentario se guarda con el prefijo del agente
(`[Grok (agente B89)] …`). El manual de `initialize` explica cuándo firmar y cuándo revocar.

## Capa 2 por agentes

Con N20, la habilitación por regla (`RuleEnablement`, la que deja a una regla salir de sombra) la
pueden pedir y aprobar los agentes designados. Reglas:

- **Dos firmantes distintos:** quien pide no aprueba (`SAME_APPROVER_TWICE`).
- **Separación de funciones:** un agente que cerró alertas de origen de algún patrón activo de la regla
  no firma (`APPROVER_CLOSED_ORIGIN_ALERTS`).
- **Vetos:** `HIGH_IMPACT_RULE` (también en el dominio, `agentEnablementVeto`), `PROTECTED_RULE`
  («nunca suprimir» y reglas apagadas; también en el dominio), `TRUE_POSITIVE_SEEN` (TP en algún
  patrón activo o en vivo), `NO_ACTIVE_PATTERN` (la regla no tiene patrón activo) y `POLICY_NOT_MET`
  (algún patrón activo ya no cumple la política). Con kill switch no se firma nada.
- **Sin cambios:** duración `FIRST_ACTIVATION_DAYS` (30) la primera vez y `RENEWAL_DAYS` (90) al
  renovar; kill switch; techo `B89_LEARNING_MAX_MODE`; **capa 1** (`B89_LEARNING_ACTIVE_RULES`) sigue
  siendo una variable de entorno que decide el dueño. El modo pedido por el piloto es `active`, pero
  el modo efectivo es el menor entre la habilitación, la capa 1 y el techo.
- Las personas designadas siguen pudiendo usar la consola con step-up, como antes.

## Piloto autónomo

Con `B89_AGENT_AUTOPILOT_ENABLED=true` y N20 encendido, cada 30 min (`learningIntervalMs`) los agentes
designados revisan hasta 20 patrones `pending_second_approval` y `candidate`:

- Orden de preferencia: **Audit** primero (no cierra, así que siempre puede); luego Grok (techo P1/P2)
  o Duet (el resto), el que no cerró; **Dot** al final. En la práctica: Audit + el de Grok/Duet que no
  cerró; si ambos cerraron, Audit + Dot.
- Una sola firma por patrón y pasada: la segunda firma llega como pronto en la pasada siguiente.
- Omite y cuenta (`SKIP:<motivo>`) lo que no cumple: `PROTECTED_RULE`, `HIGH_IMPACT_RULE`,
  `TRUE_POSITIVE_SEEN`, `POLICY_NOT_MET`, `APPROVER_CLOSED_ORIGIN_ALERTS`. Con kill switch no corre.
- Después de los patrones, la **capa 2**: por cada regla con patrón activo, si la habilitación está
  aprobada y vigente no hace nada (`ENABLEMENT:VIGENTE`); si hay una pendiente la aprueba el primer
  firmante elegible distinto del que la pidió (`ENABLEMENT_APPROVE:*`); si no, la pide
  (`ENABLEMENT_REQUEST:*`, modo `active`). Lo que no cumple se cuenta como `ENABLEMENT_SKIP:<motivo>`.
- Es determinista (sin modelo). Auditoría: `agent.autopilot.learning` por pasada; registros
  `agent.autopilot.learning.completed` / `.failed`.

## Cómo activar (dev)

En `/opt/b89/secrets/services.env` del host:

```bash
# Ya vigentes en dev
B89_LEARNING_ENABLED=true
B89_SOC_CLOSURE_REASON_REQUIRED=true            # compuerta CLOSURE_REASON_NOT_REQUIRED
B89_LEARNING_NEVER_SUPPRESS_RULES=<escaneos Cloudflare y Bitdefender>   # ya configurado

# N20
B89_LEARNING_AGENT_ANALYSTS=true                # cierres de agentes como evidencia
# B89_LEARNING_AGENT_APPROVERS=grok@b89.io,duet@b89.io,dot@b89.io,audit@b89.io   # por defecto los 4; `none` = ninguno

# Para que el piloto firme
B89_AGENT_AUTOPILOT_ENABLED=true                # ya exige B89_ANALYST_ENABLED y B89_AGENT_TRIAGE_ENABLED
```

Cuenta del agente revisor Audit (en `/opt/b89/secrets/api.env`):

```bash
# 1. Generar secreto y hash scrypt (fuera del repo; el JSON queda solo en tu máquina)
node detections/tools/agent-gateway-secret.mjs --secrets-out ./agent-secrets.json --agents audit
# 2. Agregar la entrada impresa {"agent":"audit@b89.io","secretHash":"$scrypt$..."} al arreglo
#    B89_AGENT_GATEWAY_CLIENTS (entre comillas simples por los `$`)
# 3. Guardar el secreto en Secrets Manager `b89-secops/agent-gateway/audit` como
#    {"client_id":"audit@b89.io","client_secret":"..."}, igual que grok, duet y dot; borrar el JSON local
```

Con eso el sistema **aprende y firma en sombra**: decide y registra, no cierra nada. Para pasar de
sombra (la activación es siempre por regla):

```bash
B89_LEARNING_MAX_MODE=dry_run                   # o active; en producción exige además:
B89_LEARNING_PROMOTION_REF=<registro del cambio, docs/22>
B89_LEARNING_SAMPLING_KEY=<≥ 32 caracteres aleatorios>   # muestreo de QA; sin ella el motor escala
B89_LEARNING_SAMPLING_KEY_ID=kid-2026-12
B89_LEARNING_SAMPLING_KEY_ISSUED_AT=2026-12-21
B89_LEARNING_ACTIVE_RULES=<rule_key,…>          # capa 1: reglas que pueden salir de sombra
B89_LEARNING_CHANGE_CALENDAR_ACK_UNTIL=2027-01-31        # calendario de cambios confirmado
# Teams (B89_TEAMS_WORKFLOW_URL) debe estar configurado o el techo vuelve a sombra
```

Además, **capa 2**: cada regla necesita una habilitación aprobada y vigente. Con N20 y el piloto
encendido, la piden y aprueban dos agentes distintos (ver «Capa 2 por agentes»); las personas
designadas pueden seguir usando `POST /api/learning/enablements` y `/approve` con step-up.

## Riesgos residuales y límites conocidos

- **Los agentes LLM se equivocan.** Un cierre FP erróneo y repetido puede enseñar un patrón.
  Mitigaciones: motivos aprendibles acotados, evidencia obligatoria, confirmación cruzada del Analista
  IA en P1/P2, tope por analista y días distintos, veto TP_REAL, «nunca suprimir», piso de alto
  impacto, sombra por defecto, muestreo de QA (humano), informe de sombra, revocación por agentes y
  kill switch.
- **Cero humanos en el ciclo (decisión del dueño, 2026-12-21).** Cierran agentes, firman agentes y
  habilitan reglas agentes. El riesgo es que un error sistemático de un modelo (o un prompt
  envenenado en los datos de una alerta) se propague: dos cierres de Grok y dos de Duet en tres días
  bastan para un candidato, y Audit + otro agente lo firman. Mitigaciones: Audit no cierra y el piloto
  firma de forma determinista (sin modelo) solo lo que cumple la política; vetos de alto impacto,
  «nunca suprimir» y TP; capa 1 en entorno (decisión del dueño); techo `B89_LEARNING_MAX_MODE`;
  habilitaciones que vencen (30/90 días); revocación y kill switch.
- **Umbral más bajo.** 4 confirmaciones en vez de 5 solo con N20; el resto de la política no cambia.
- **Dot firma.** Dot cierra solo `DUPLICADA`/`EXPIRADA_SIN_ACTIVIDAD`, que nunca enseñan; firmar no
  le da nada que cerrar.
- **QA sin revisor.** Las muestras de QA y las revisiones del motor quedan sin resolver si nadie las
  mira; no bloquean el motor, pero tampoco lo corrigen. Se recomienda que una persona las revise de
  vez en cuando.
- **Informe de sombra:** su «coincidencia» compara solo con cierres humanos; los cierres de agentes no
  se cuentan como acuerdo.
- Los cierres históricos de agentes (`service_other`) no se reetiquetan: el aprendizaje parte de cero.
