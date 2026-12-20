# Estado operativo del motor de aprendizaje SOC · 2026-12-19

## Alcance y cambio aplicado

La verificación y el cambio se hicieron en `dev.security.b89.io`, nodo `b89-soc-dev-node`, cuenta AWS
`061098277310`, región `us-east-1`. El release ejecutado en el nodo es
`7b5588ee881a5951230c0bcdb48a6fb1fc269a56` (`dirty=0`). **Este registro no acredita un despliegue en
producción.**

Se activó el motor de aprendizaje en **modo sombra** mediante las variables de entorno del API:

| Variable | Valor efectivo |
| --- | --- |
| `B89_LEARNING_ENABLED` | `true` |
| `B89_LEARNING_MAX_MODE` | `shadow` |
| `B89_LEARNING_REFRESH_MINUTES` | `15` |
| `B89_LEARNING_KILL_SWITCH` | `false` |
| Reglas habilitadas para actuar | `0` |

La configuración está en `/opt/b89/secrets/api.env`, con permisos de root. El API se recreó sin
reconstruir imágenes ni reiniciar los demás servicios. Se conservó el respaldo
`/opt/b89/secrets/api.env.before-learning-shadow-20261219T213904Z` para rollback.

## Evidencia observada

En la comprobación posterior, el API estaba `running/healthy`, el evento de configuración más reciente
registraba `shadow` y cero reglas activas, y el worker tenía un heartbeat de cuatro segundos de edad.
PostgreSQL mostró cero trabajos, decisiones y patrones de aprendizaje al momento de la consulta.

El sondeo más reciente de Wazuh Indexer terminó con `success`, leyó 657 registros y promovió cero.
Las cinco pasadas observadas tenían el mismo conteo de registros; esto acredita que el lector responde,
pero no que haya alertas nuevas distintas entrando al motor.

La cola de B89 tenía 246.729 alertas abiertas: 723 P1, 95.372 P2 y 150.634 P3. De ellas, 245.431
estaban en estado `new`. El motor de aprendizaje no retroencola esta cola existente: la ingesta crea
trabajos de aprendizaje cuando promueve alertas nuevas.

En los cierres de los últimos 30 días había 2.211 falsos positivos y 1.332 benignos con origen humano.
El histórico también tenía cierres de `bulk_script`, que el motor excluye deliberadamente como evidencia
de aprendizaje. La política solo cuenta cierres humanos con motivo y huella válidos.

## Qué significa la sombra

- El worker está encendido y emite latidos; la API está sana.
- El modo `shadow` registra decisiones hipotéticas, pero no cierra, degrada ni suprime alertas.
- En la captura había cero trabajos y decisiones; por tanto, todavía no se comprobó una decisión de
  extremo a extremo sobre una alerta nueva.
- `B89_CORRELATOR_EMIT=true` pertenece al correlador. `B89_CORRELATOR_AUTO_SUPPRESS` no está definido
  y su valor predeterminado es `false`; esta función solo modifica el puntaje del correlador, no limpia
  la cola de alertas Wazuh.
- No se habilitó respuesta activa de Wazuh, bloqueo de IP ni aislamiento de equipos.

## Condiciones para responder sin revisión por alerta

El motor puede actuar sin solicitar aprobación por cada alerta cuando exista un patrón exacto aprobado
y vigente. La política vigente limita el autocierre a P4 con evidencia y contexto completos. P3 puede
como máximo degradarse; P1/P2 y los casos con señales de impacto, deriva, incidentes o fuentes no sanas
se escalan. La activación del patrón exige dos aprobadores distintos, al menos cinco cierres humanos de
cinco alertas en tres días y dos analistas, además de las guardas de fuente, huella, contexto y colisión
de IDs. El paso de sombra requiere 21 días y al menos 30 propuestas con precisión mínima de 99 %; el
paso de `dry_run` requiere siete días antes de activar una regla. Ver [ADR 001](adr/001-gobierno-y-evaluacion.md),
[plan de despliegue en sombra](24-despliegue-sombra.md) y [riesgos residuales](33-riesgos-residuales.md).

La cola P2/P3 existente no se limpia con la configuración actual. Para tratarla hace falta un trabajo
separado de backfill, agrupación/deduplicación y tuning de detecciones, con controles por prioridad y
sin convertir cierres masivos históricos en verdad de entrenamiento.

## Rollback

Restaurar el archivo conservado y recrear solo el API con los mismos tres archivos Compose, desde
`/opt/b89/wazuh-docker/single-node`:

```sh
sudo cp -p /opt/b89/secrets/api.env.before-learning-shadow-20261219T213904Z /opt/b89/secrets/api.env
sudo env SOC_HOSTNAME=dev.security.b89.io docker compose \
  --env-file /opt/b89/secrets/compose.env \
  -f /opt/b89/wazuh-docker/single-node/docker-compose.yml \
  -f /opt/b89/src/infra/aws-poweruser/host/compose.b89.yaml \
  -f /opt/b89/src/infra/aws-poweruser/host/compose.respond.yaml \
  up -d --no-deps --no-build api
```
