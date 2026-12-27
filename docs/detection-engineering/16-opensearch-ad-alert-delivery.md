# OpenSearch ML: cobertura y entrega profesional de alertas

Estado: implementado en el código. La última evidencia de despliegue registrada aquí corresponde al release del 2026-11-23; no acredita el estado actual del entorno.

## Objetivo y límites

Acortar la demora de una anomalía desde que el evento queda indexado hasta que el SOC muestra
una alerta explicable, cubrir las integraciones que ya aterrizan en el Indexer y conservar una
política de ruido medible. «Inmediato» significa que el sistema consulta resultados en segundos;
la propia detección requiere completar al menos un intervalo de datos y ejecutar el modelo. No se
promete detección en un segundo cuando el detector agrupa ventanas de 1 minuto.

Alcance actual comprobable en el repo: eventos Wazuh (incluidos grupos de actividad AWS,
Cloudflare, Bitdefender y Snyk), actividad Microsoft 365 por suscripción, y tráfico Logpush de
Cloudflare. Se habilitará ML solo donde exista un campo, volumen y granularidad adecuados. La
presencia de un collector no demuestra por sí sola que tenga volumen suficiente para entrenar un
detector; streams con escasa actividad mantienen reglas deterministas y salud de fuente hasta
reunir datos suficientes.

## Diagnóstico y decisiones de diseño

1. El repositorio contiene doce detectores versionados. Cuatro consultan Cloudflare Logpush y ocho
   consultan `wazuh-alerts-*`; el instalador valida todos y solo reemplaza detectores existentes con
   `B89_AD_UPDATE=true`.
2. `detections/tools/apply-anomaly-monitors.sh` conserva monitores técnicos de compatibilidad. No
   es la ruta de notificación al SOC.
3. La API consulta resultados de Anomaly Detection por el gateway allowlist y promueve los resultados
   cualificados mediante `apps/api/src/runtime/opensearch-anomaly-ingestion.ts`.
4. Se mantiene el Indexer detrás del gateway de lectura allowlist. Ni navegador ni API reciben
   DSL arbitrario. La consulta de resultados usa un endpoint fijo, un intervalo corto, un rango
   de tiempo acotado y `search_after`/orden estable.
5. Una anomalía cualificada se incorpora como señal `finding` con identidad determinista del
   resultado, detector y entidad. El motor de promoción/correlación sigue siendo dueño de la
   prioridad; una anomalía aislada crea como máximo una alerta de investigación de baja prioridad,
   y no un incidente ni una acción de respuesta.
6. Los umbrales iniciales son conservadores y versionados: `anomaly_grade >= 0.80` y
   `confidence >= 0.90`; resultados con baja confianza durante el aprendizaje inicial quedan
   fuera del SOC. Los resultados del mismo detector y entidad se agrupan en ventanas de 30 min.
   Una señal que no supera ambos límites queda disponible en el análisis ML,
   no llega a la bandeja de alertas. Se ajustará únicamente con revisión de falsos positivos,
   precisión y latencia por integración.
7. Solo el detector Cloudflare de errores por tres hosts fijos usa buckets de 1 minuto. Los
   detectores por IP (alta cardinalidad), WAF y streams Wazuh/M365 usan 5 minutos. El delay queda
   en 5 minutos hasta medir el percentil alto de llegada; los cuatro detectores Logpush reducen
   su delay anterior de 15 a 5 minutos. No se fija en cero ni por debajo de una demora medida.
8. OpenSearch Alerting no será el segundo sistema de notificación SOC: actualmente no hay acción
   configurada. B89 será el camino único de promoción, deduplicación, auditoría y envío por los
   canales habilitados (Teams, correo, push). OpenSearch conserva la evaluación y el historial ML.

## Revisión de cobertura y aprendizaje SOC (2026-12-19)

La revisión del código encontró una brecha concreta en la lista de presentación del ingestador.
El detector `b89-waf-blocks-per-zone` está definido en `wazuh/indexer/anomaly-detection/`,
pero faltaba en `PRESENTATION`. El lector filtra resultados sin una presentación conocida antes de
llamar a `promote`, por lo que los resultados de ese detector quedaban en OpenSearch sin crear alerta
B89. Se agregó su mapeo a Cloudflare WAF y categoría web en el código local. La corrección no
se ha desplegado ni verificado contra el Indexer de AWS.
Un cotejo estático de los doce nombres en los JSON de detector contra `PRESENTATION` confirmó que
todos tienen ahora un mapeo. El repositorio no tiene una prueba dedicada del ingestador AD.

La realimentación de falsos positivos es otra ruta distinta al RCF de OpenSearch. El RCF aprende la
distribución de eventos y no recibe el veredicto de cierre de B89. Los cierres humanos estructurados
pueden sustentar patrones gobernados de B89, pero `B89_LEARNING_ENABLED` es falso por defecto y las
reglas permanecen en sombra salvo habilitación específica. Además, la agrupación de alertas anota
eventos equivalentes y reduce trabajo de presentación, pero no impide que futuras alertas se creen.

Por ello, esta revisión confirma un defecto de cobertura para el detector WAF y explica por qué el
cierre de una alerta no cambia por sí mismo el comportamiento del RCF ni suprime una repetición. No
hay evidencia local que confirme la causa del total de más de 100 000 alertas ni el modo efectivo de
aprendizaje en el entorno desplegado. La aceptación requiere verificar allí la configuración efectiva,
la cola de trabajos de aprendizaje, los cierres estructurados, el backlog del Indexer y la entrega de
resultados por detector.

## Arquitectura objetivo

```mermaid
flowchart LR
  subgraph sources[Fuentes conectadas]
    cf[Cloudflare Logpush]
    wazuh[Wazuh: agentes y reglas]
    m365[Microsoft 365]
    aws[AWS]
    edr[Bitdefender]
    vuln[Snyk]
  end
  cf --> traffic[(b89-cloudflare-traffic-*)]
  wazuh --> alerts[(wazuh-alerts-*)]
  m365 --> alerts
  aws --> alerts
  edr --> alerts
  vuln --> alerts
  traffic --> detectors[OpenSearch AD: detectores por servicio/señal]
  alerts --> detectors
  detectors --> results[(.opendistro-anomaly-results*)]
  results --> gateway[Gateway interno: endpoint fijo, solo lectura]
  gateway --> poller[API: poll cada 5 s, ventana solapada]
  poller --> qualify[Validación, umbrales, entidad y deduplicación]
  qualify --> promote[Correlación y prioridad B89]
  promote --> soc[(Alertas + auditoría + outbox)]
  soc --> notify[Teams / correo / push configurados]
  results --> analysis[Vista de análisis ML existente]
```

## Secuencia de una anomalía

```mermaid
sequenceDiagram
  participant S as Servicio conectado
  participant I as Indexer
  participant AD as OpenSearch AD
  participant G as Gateway de solo lectura
  participant P as Poller B89
  participant D as Detección y correlación B89
  participant N as Outbox de notificaciones
  S->>I: Indexa evento con hora original
  AD->>I: Lee ventana completa y genera resultado RCF
  AD->>I: Escribe resultado con detector, entidad, grado y confianza
  P->>G: Cada 5 s consulta resultados recientes (ventana solapada)
  G->>I: Consulta fija de resultados, sin DSL del caller
  I-->>G: Resultados ordenados por execution_end_time
  G-->>P: Página acotada
  P->>P: Valida, filtra grado/confianza, calcula ID determinista
  P->>D: Promueve solo si R cumple política y no fue visto
  D->>D: Correlaciona entidad y aplica prioridad con razones
  D->>N: Persiste alerta/outbox de forma idempotente
  N-->>S: Entrega por canales SOC activos; registra aceptación/fallo
```

## Reglas de cobertura por integración

| Integración ya conectada | Datos/índice observados en repo | Señal ML inicial | Granularidad propuesta | Guarda de calidad |
| --- | --- | --- | --- | --- |
| Cloudflare Logpush | `b89-cloudflare-traffic-*` | Errores/rutas de pagos, exportaciones y actividad por IP del backoffice | 1 min para errores de pagos; 5 min para detectores por IP y actividad | Solo hosts/rutas allowlist; requiere datos continuos y entidad IP/host; grado ≥ 0.80 y confianza ≥ 0.90 |
| Microsoft 365 | `wazuh-alerts-*`, grupos `office365`, `data.office365.Subscription` | Fallos de login y descargas SharePoint por usuario | 5 min | Excluir eventos ajenos a esas operaciones; separar suscripciones y usuario |
| AWS | `wazuh-alerts-*`, grupo `aws` | Volumen de hallazgos/eventos AWS por familia | 5 min al reunir densidad | No mezclar con otros proveedores; mantener detecciones Wazuh de cambios críticos |
| Bitdefender | `wazuh-alerts-*`, grupo `bitdefender` | Actividad de endpoint/hallazgos | 5 min al reunir densidad | Las reglas de malware deterministas siguen siendo primarias |
| Snyk | `wazuh-alerts-*`, grupo `snyk` | Cambios/burst de hallazgos por proyecto cuando haya clave estable | 5 min al reunir densidad | No agrupar por campos de alta cardinalidad no validados |
| Wazuh endpoints | `wazuh-alerts-*`, `agent.name`, `rule.level` | Volumen anómalo por agente y nivel alto | 5 min | Nivel mínimo explícito; no sustituye reglas Wazuh |
| Autenticación Wazuh | `wazuh-alerts-*`, identidad de cuenta y eventos de login | Aumento inusual de inicios de sesión por usuario | 5 min | Identidad estable y regla de autenticación; no sustituye reglas Wazuh |

Los detectores por proveedor se activan solo si el campo y el mapeo están verificados y la
frecuencia de eventos permite formar un modelo estable. La API reportará por detector: última
ejecución, atraso, resultados aceptados/rechazados por umbral y fallos de consulta. Un proveedor
sin datos se marca «sin muestra suficiente», no como healthy ni como incidencia ML.

## Metas operativas iniciales

- Poll de resultados: cada 5 s, con timeout de 3 s, página máxima 200 y overlap de 2 min.
- Latencia de entrega B89 tras `execution_end_time`: P95 ≤ 15 s; deduplicación efectiva = 100%.
- Latencia evento→alerta ML: medir por separado (estimación inicial P95 ≤ 7 min para los errores
  por host Cloudflare y ≤ 11 min para streams con bucket de 5 min); depende de ingestión y
  calentamiento del modelo.
- Falso positivo: revisión semanal por integración, porcentaje de alertas ML marcadas benignas,
  supresiones, grado/confianza y reglas de corroboración. No bajar umbrales por conveniencia.
- Backlog/errores: exponer última lectura exitosa, documentos procesados y lag; el pull solapado
  permite recuperarse tras reinicios sin perder resultados.

## Secuencia de implementación

1. Endurecer gateway y permisos con acceso read-only a resultados ML y endpoint fijo.
2. Agregar cliente/normalizador de resultados con cursor temporal solapado, validación de esquema,
   límites estrictos, IDs deterministas y métricas de lag.
3. Conectarlo al `promoteEvent` y al outbox existentes; mantener incidentes/respuestas fuera del
   alcance de una anomalía aislada.
4. Reducir intervalo/delay de detectores continuos y añadir detección por proveedor solo con
   campos reales y densidad suficiente; cambiar en forma versionada e idempotente.
5. Eliminar la brecha del monitor Alerting (sin acciones y cobertura parcial): dejarlo como
   monitor técnico de salud o documentar que B89 es el único notificador operativo.
6. Documentar runbook, política anti-ruido y capacidad/rollback. Tras publicar, comprobar roles
   efectivos, estado de detectores y llegada de un resultado al SOC antes de declarar medidos los
   objetivos de latencia; hasta entonces son metas, no mediciones.

## Evidencia del despliegue

- `main` publicado en `fc13b1dc69d7241d36dfea430665febb0e6518fb`; release EC2
  `20261123T024915-1e35` completado en `i-042136f7d23a8ccf2`.
- La compilación de producción de API/dashboard/migrador/correlador/informes terminó correctamente.
  Las migraciones no tenían pendientes. API, PostgreSQL, Indexer, gateway y correlador quedaron
  saludables al terminar el despliegue; la comprobación del usuario `b89_reader` dio búsqueda
  `200` y escritura `403`.
- Los 12 detectores pasaron validación antes de modificar los existentes; 8 se crearon y 4 se
  actualizaron. Todos aceptaron `_start`. Se crearon 12 monitores técnicos de Alerting sin acciones.
- El API consultó ambos endpoints internos del gateway con TLS validado: detector search `200`
  con 12 detectores, y anomaly-results search `200`. La respuesta de resultados aún tenía cero
  coincidencias en esa comprobación; no se generó una detección real para medir latencia ni falsos
  positivos. Esos resultados quedan pendientes de observación con tráfico real.
- El canal Teams está configurado en el host; el respaldo por correo no está configurado. Las
  notificaciones externas siguen las reglas de prioridad del canal; toda alerta ML cualificada
  se persiste primero en la bandeja SOC/outbox B89.

## Evidencia y fuentes técnicas

- OpenSearch recomienda dimensionar intervalo según densidad; intervalos cortos dan rapidez pero
  pueden aumentar ruido/coste, y `window_delay` debe reflejar el límite alto real de ingesta:
  <https://docs.opensearch.org/latest/observing-your-data/ad/index/>.
- La documentación describe la demora de actualización del índice de resultados y el uso de
  `execution_end_time` más un pequeño solapamiento para recuperar resultados recién indexados:
  <https://docs.opensearch.org/latest/observing-your-data/ad/managing-anomalies/>.
- Los monitores pueden generar alertas y ejecutar acciones; el repo actual tiene `actions: []`,
  por eso no hay entrega efectiva desde Alerting:
  <https://docs.opensearch.org/latest/observing-your-data/alerting/monitors/>.
