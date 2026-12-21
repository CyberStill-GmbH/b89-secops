# 38 · Agentes SOC como analistas del motor de aprendizaje (N20)

> Decisión del dueño del SOC (2026-12-21): **no hay aprobadores humanos**. Las cuentas de agente
> Grok, Duet y Dot actúan como analistas y el sistema de aprendizaje aprende de ellas, para que los
> falsos positivos recurrentes dejen de llegar a la cola. Los escaneos de Cloudflare y las
> infecciones de Bitdefender son **verdaderos positivos** y nunca se suprimen
> (`B89_LEARNING_NEVER_SUPPRESS_RULES` y cierres `TP_REAL`).

Esta decisión cambia la regla «solo cierres humanos» de [01 · diseño](01-diseno.md) (D5, §5.2) y la
de [35](35-autonomia-l1-agentes.md)/[37](37-piloto-autonomo-agentes.md) («el origen del agente nunca
alimenta patrones»). Todo lo demás del diseño sigue igual.

## Qué cambia

| Antes | Con N20 (`B89_LEARNING_AGENT_ANALYSTS=true`) |
|---|---|
| Un cierre de `b89-agent:` llevaba origen `service_other` y nunca alimentaba patrones | Lleva origen propio `agent` (migración `20261221090000_closure_origin_agent`; las filas históricas quedan como `service_other` y no cuentan) |
| Solo `origin = human` contaba como evidencia | `human` y `agent` cuentan; cada agente es un analista distinto |
| Solo personas en `B89_SOC_LEARNING_APPROVERS` firmaban | También Grok y Duet (`B89_LEARNING_AGENT_APPROVERS`), por MCP y por el piloto. **Dot nunca firma** |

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
- **Política de candidatos:** 5 confirmaciones, 5 alertas, 3 días distintos, 2 analistas distintos,
  como máximo 2 confirmaciones por analista, ventana de 30 días.
- **Kill switch** global y por regla (`B89_LEARNING_KILL_SWITCH`, `B89_LEARNING_KILLED_RULES`).
- **Separación de funciones:** quien cerró alertas de origen de un patrón no lo firma; dos firmantes
  distintos por ciclo (A+B).
- **Revisiones del motor** (`learning.reviews.resolve`: muestras, dry-run, revertir) siguen siendo
  humanas: los agentes no tienen esa capacidad.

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

## Herramientas MCP (pasarela N17)

| Herramienta | Grok | Duet | Dot | Escritura |
|---|---|---|---|---|
| `list_learning_patterns` (estado, evidencia, `youCannotSign`) | ✓ | ✓ | ✓ | no |
| `approve_learning_pattern` (`patternId`, `expectedRevision`, `comment` 20–1000) | ✓ | ✓ | — | sí |
| `reject_learning_pattern` | ✓ | ✓ | — | sí |
| `revoke_learning_pattern` (apaga un patrón abierto, también activo) | ✓ | ✓ | — | sí |

Solo aparecen con `B89_LEARNING_ENABLED=true` y `B89_LEARNING_AGENT_ANALYSTS=true`; las de escritura,
solo para el agente designado. Cada escritura consume el cupo de cambios del agente (N19: 30/min,
300/h, 3000/día y el techo global) y queda en la auditoría del dominio (`learning.pattern.*`) y de la
pasarela (`agent.gateway.tool`). El comentario se guarda con el prefijo del agente
(`[Grok (agente B89)] …`). El manual de `initialize` explica cuándo firmar y cuándo revocar.

## Piloto autónomo

Con `B89_AGENT_AUTOPILOT_ENABLED=true` y N20 encendido, cada 30 min (`learningIntervalMs`) Grok y
Duet revisan hasta 20 patrones `pending_second_approval` y `candidate`:

- Grok firma primero los patrones con techo P1/P2 y Duet el resto; si uno no puede (separación de
  funciones, ya firmó la primera etapa), firma el otro.
- Una sola firma por patrón y pasada: la segunda firma llega como pronto en la pasada siguiente.
- Omite y cuenta (`SKIP:<motivo>`) lo que no cumple: `PROTECTED_RULE`, `HIGH_IMPACT_RULE`,
  `TRUE_POSITIVE_SEEN`, `POLICY_NOT_MET`, `APPROVER_CLOSED_ORIGIN_ALERTS`. Con kill switch no corre.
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
# B89_LEARNING_AGENT_APPROVERS=grok@b89.io,duet@b89.io   # por defecto ambos; `none` = ninguno

# Para que el piloto firme
B89_AGENT_AUTOPILOT_ENABLED=true                # ya exige B89_ANALYST_ENABLED y B89_AGENT_TRIAGE_ENABLED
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

Además, **capa 2**: cada regla necesita una habilitación aprobada y vigente
(`POST /api/learning/enablements` y `/approve`, ≤ 90 días). Esa habilitación **sigue siendo de dos personas
designadas** con step-up: N20 no la delega a agentes. Mientras no haya dos personas en
`B89_SOC_LEARNING_APPROVERS`, ninguna regla sale de sombra.

## Riesgos residuales y límites conocidos

- **Los agentes LLM se equivocan.** Un cierre FP erróneo y repetido puede enseñar un patrón.
  Mitigaciones: motivos aprendibles acotados, evidencia obligatoria, confirmación cruzada del Analista
  IA en P1/P2, tope por analista y días distintos, veto TP_REAL, «nunca suprimir», piso de alto
  impacto, sombra por defecto, muestreo de QA (humano), informe de sombra, revocación por agentes y
  kill switch.
- **Dos agentes no alcanzan solos la política.** Con tope de 2 por analista, Grok + Duet suman 4
  confirmaciones (< 5). Dot no cierra FP. Hace falta al menos un tercer analista (una persona) con
  cierres aprendibles en la huella, o cambiar la política (decisión del dueño).
- **Separación de funciones con dos agentes firmantes.** Si Grok y Duet cerraron alertas de origen
  del patrón, ninguno lo puede firmar (`APPROVER_CLOSED_ORIGIN_ALERTS`). Un patrón nacido de cierres
  de ambos agentes necesita una persona designada para firmar, o una decisión del dueño que relaje la
  regla.
- **Capa 2 humana:** la habilitación por regla para salir de sombra sigue siendo de dos personas.
- **Informe de sombra:** su «coincidencia» compara solo con cierres humanos; los cierres de agentes no
  se cuentan como acuerdo.
- Los cierres históricos de agentes (`service_other`) no se reetiquetan: el aprendizaje parte de cero.
