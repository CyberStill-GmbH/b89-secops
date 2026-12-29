# 30 · Alertas por llamadas a endpoints críticos de remittance-api

**Fecha de especificación:** 2026-12-04  
**Estado:** fan-out individual y acuse ligado al destinatario implementados en B89; emisor, baseline, roster sincronizado, transporte humano validado y despliegue pendientes.  
**Alcance:** servicios Moleculer `merchants` y `backoffice`; rutas relativas a su prefijo de gateway.

## Objetivo y estado

La regla Wazuh B89 prevista crea un registro de alerta por **cada llamada** a las 14 operaciones listadas abajo, sin
importar el resultado HTTP. Los 401/403 y los demás 4xx de crear o confirmar comercios también producen una
alerta individual. Cada llamada puede ser una operación legítima; la alerta pide revisión y no declara por sí
sola un incidente ni dispara una respuesta automatizada.

La lista se obtuvo de la revisión de rutas mutables del código de `remittance-api` entregada para este trabajo.
Este repositorio contiene B89 SecOps, pero no contiene el servicio Moleculer, su cuenta AWS, los logs ALB ni un
proveedor de paging/on-call dedicado. Por eso el catálogo, las reglas y el manejo P1 por evento se han preparado aquí con estado
`pending-provider-evidence`. **No hay un baseline consultado, una fuente conectada ni alertas en producción.**
No activar ni desplegar las reglas hasta cerrar los gates de esta especificación.

La verificación de esta entrega tampoco pudo abrir `remittance-api` en un checkout local ni en los repositorios
GitHub accesibles; la sesión de AWS CLI estaba expirada. Por tanto, la tabla de rutas es el inventario aportado
para esta tarea, no una comprobación independiente contra el código desplegado; no se consultó ni cambió AWS.

## Rutas incluidas

Las rutas son relativas al prefijo de gateway del servicio. Los parámetros se representan con plantilla, nunca
con el valor real del identificador.

| Servicio | Clave de evento | Método y ruta | Motivo |
| --- | --- | --- | --- |
| merchants | `merchants.create` | `POST /v1` | Crea un comercio. Sin sesión; protegido solo por `x-merchant-create-key` (PRD-9652). |
| merchants | `merchants.confirm` | `POST /v1/confirmation` | Activa un comercio. La comprobación de `x-merchant-confirmation-key` quedó pospuesta en PRD-9652. |
| merchants | `merchants.wallet.create` | `POST /v1/remittance/wallets` | Alta de billetera durante onboarding. |
| merchants | `merchants.wallet.confirm` | `POST /v1/remittance/wallets/confirm` | Confirmación de billetera durante onboarding. |
| merchants | `merchants.credit_line.update` | `PATCH /v1/balances/:walletId/credit-line` | Cambia exposición financiera. |
| merchants | `merchants.payout_provider.create` | `POST /v1/remittance/create/provider` | Incorpora un proveedor de pago y altera el enrutamiento del dinero. |
| backoffice | `backoffice.payout_provider.create` | `POST /v2/remittance/create/provider` | Incorpora un proveedor de pago y altera el enrutamiento del dinero. |
| backoffice | `backoffice.mtc_provider.create` | `POST /v2/remittance/mtc/providers` | Crea un proveedor MTC. |
| backoffice | `backoffice.mtc_provider.update` | `PATCH /v2/remittance/mtc/providers/:id` | Modifica un proveedor MTC. |
| backoffice | `backoffice.merchant_whitelist.add` | `POST /v2/whitelist/merchants/:id` | Añade un comercio a una lista que omite controles de cumplimiento. |
| backoffice | `backoffice.merchant_whitelist.remove` | `DELETE /v2/whitelist/merchants` | Quita comercios de esa lista. |
| backoffice | `backoffice.payer_whitelist.add` | `POST /v2/whitelist/payers/:id` | Añade un pagador a una lista que omite controles de cumplimiento. |
| backoffice | `backoffice.payer_whitelist.remove` | `DELETE /v2/whitelist/payers` | Quita pagadores de esa lista. |
| backoffice | `backoffice.blocked_payer.add` | `POST /v2/blocked-payers` | Añade un pagador a la lista de bloqueo. |

La revisión recibida también pide vigilar eliminaciones de pagadores bloqueados, pero no identifica su método ni
ruta. Esa operación no se inventa ni se cubre en la regla: al acceder al repositorio `remittance-api`, hay que
ubicar la ruta de borrado y agregarla a la lista con su propio `endpoint_key` antes de habilitar el detector.

## Contrato del evento de auditoría

El servicio debe emitir un evento JSON por cada respuesta de una ruta incluida. El evento se crea al completar
la llamada y usa el estado visible para el cliente. Debe cubrir rechazos de autenticación/autorización que ocurran
antes del handler y respuestas de error, además de los éxitos.

Campos requeridos:

| Campo | Semántica |
| --- | --- |
| `b89.vendor` | Valor constante `remittance`, para el decoder/regla de B89. |
| `b89.source` | Origen concreto (`moleculer-audit`, `gateway` o `alb-waf`) para distinguir quién observó la respuesta. |
| `b89.event_type` | `http_route_completed`. |
| `b89.environment` | `production`; los entornos no productivos no disparan esta regla. |
| `b89.occurred_at_utc` / `b89.occurred_at_lima` | La misma hora del evento en RFC 3339 UTC y Lima (`-05:00`). |
| `remittance.endpoint_key` | Una de las claves de evento de la tabla anterior; clave estable y generada desde la definición de ruta. |
| `remittance.service`, `method`, `route`, `status_code` | Servicio, método, plantilla de ruta relativa y estado HTTP entero. |
| `remittance.actor_type` | `backoffice_user`, `merchant`, `anonymous` o el tipo de identidad confirmado por el servicio. |
| `remittance.backoffice_user_id` | ID del usuario backoffice, si corresponde. |
| `remittance.merchant_id`, `remittance.merchant_code` | Identidad del comercio si la solicitud la proporciona o se resuelve. |
| `remittance.api_key_id` | ID opaco de la clave, si existe. Nunca se registra el valor de la clave. |
| `remittance.source_ip`, `remittance.user_agent` | IP cliente obtenida desde el proxy de confianza y user agent; no confiar ciegamente en `X-Forwarded-For` enviado por el cliente. |
| `remittance.request_id` | Request/correlation ID compartido con logs del servicio y auditoría de backoffice. Conservar también `trace_id` ALB si existe. |
| `remittance.event_id` | ID único por llamada, estable en reintentos de entrega para deduplicar duplicados de transporte sin agrupar llamadas distintas. |

Ejemplo sintético (no corresponde a una persona ni a tráfico real):

```json
{
  "b89": {
    "vendor": "remittance",
    "source": "moleculer-audit",
    "event_type": "http_route_completed",
    "environment": "production",
    "occurred_at_utc": "2026-12-04T15:20:30.125Z",
    "occurred_at_lima": "2026-12-04T10:20:30.125-05:00"
  },
  "remittance": {
    "event_id": "evt-example-01",
    "endpoint_key": "merchants.confirm",
    "service": "merchants",
    "method": "POST",
    "route": "/v1/confirmation",
    "status_code": 403,
    "actor_type": "anonymous",
    "backoffice_user_id": null,
    "merchant_id": null,
    "merchant_code": null,
    "api_key_id": null,
    "source_ip": "203.0.113.8",
    "user_agent": "synthetic-client/1.0",
    "request_id": "req-example-01"
  }
}
```

No incluir cuerpo, query string, credenciales, valor de API key, cookie, token de sesión ni otros headers. Limitar
el user agent a 512 caracteres. Si el gateway/ALB genera un rechazo antes de llegar a Moleculer, su evento puede
no tener identidad de negocio; registrar `actor_type=anonymous` y dejar los IDs ausentes, sin inventarlos. El
servicio debe registrar los errores de su propio handler y el pipeline de borde debe cubrir WAF/ALB si se exige
alerta también para las respuestas generadas allí.

## Arquitectura AWS y límites

1. **Línea base:** consultar los access logs de ALB ya almacenados en S3 mediante Athena, o los logs ALB
   entregados a CloudWatch Logs si esa integración está habilitada en la cuenta de remittance. Guardar el periodo
   `[ahora - 30 días, ahora)` en UTC, los conteos por servicio/ruta/método/estado y la evidencia de cobertura.
2. **Señal por llamada:** emitir el evento de aplicación con los campos anteriores a un log group dedicado de
   CloudWatch Logs o a la fuente de auditoría aprobada por el dueño de remittance.
3. **Entrega operativa:** transportar cada evento a B89 con reintentos, idempotencia y una cola/DLQ o recibo
   durable; mapearlo al JSONL observado por Wazuh. El destino debe mandar un aviso por evento al canal de
   seguridad inmediato, sin coalescer llamadas distintas. El emisor y el receptor deben comprobar que la misma
   `event_id` reentregada se deduplica; la clave cliente de B89 por sí sola no demuestra deduplicación de un
   Workflow externo. Monitorizar también edad/errores/backlog del transporte.
4. **Separar alerta y alarma:** una alarma CloudWatch sobre métricas o una Logs Insights Log Alarm sirve para
   agregado y salud del pipeline. No satisface por sí sola la entrega de una alerta humana por cada llamada.

La implementación local de SOAR crea una tarjeta Teams con una sola mención por destinatario activo del padrón
con rol `b89.soc.analyst`, `b89.soc.lead` o `b89.platform.admin`, y un intento/acuse separado. La bandeja presenta filas distintas y solo
la persona cuyo Object ID de Entra está ligado al intento puede acusar recibo; si la sesión carece de OID, se
requiere coincidencia exacta con el UPN de la sesión. Los destinos actuales son el Workflow Teams compartido y,
si Graph está configurado, un correo dirigido a cada destinatario; una aceptación HTTP no prueba que esa persona
leyó el aviso. Web Push no participa en este flujo porque no acredita una entrega individual ni un acuse asociado.
Esto entrega avisos dirigidos individualmente, no incluye rotación on-call, chat privado,
escalamiento temporizado ni confirmación de lectura de un proveedor pager dedicado. [Microsoft documenta las
menciones por UPN y Object ID](https://learn.microsoft.com/en-us/microsoftteams/platform/task-modules-and-cards/cards/cards-format)
y que los Workflows entrantes dependen de propietarios activos ([guía de webhook](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)).

Si el padrón no se puede consultar o no devuelve destinatarios, B89 conserva la falla visible, no marca la llamada
como entregada y reintenta el outbox. Hace cinco intentos rápidos; después la deja visible como
`PAGING_ROUTING_RETRY_EXHAUSTED` y aparca el reintento cada 30 minutos, sin añadir evidencia duplicada. En cada
reintento el roster activo se vuelve a resolver: una página pendiente de alguien que ya no es elegible queda
como fallo auditado y no se reenvía a una identidad revocada; las personas activas reciben sus propios intentos.
Cuando una ruta sin destinatario se recupera y llega al menos a una persona, el diagnóstico sin resolver queda
marcado como sustituido para que no siga apareciendo como página pendiente.

El AWS actual de B89 no ingiere los logs de CloudWatch de otra cuenta: su colector `aws-events` recibe eventos de
gestión CloudTrail de la cuenta B89, y `POST /api/ingest/wazuh` recibe referencias firmadas de alertas Wazuh, no
eventos JSON arbitrarios de remittance. En B89 ya se preparó la excepción local: las reglas alertables 102071–102074
se promueven a P1, no admiten supresión por mantenimiento/regla benigna y crean una página por persona del padrón
SOC (analistas, líderes y administradores de plataforma), con clave por `aggregateId` y destinatario. Cada aviso dirigido tiene su propio intento y acuse;
los reintentos conservan la clave idempotente y personas/llamadas distintas no comparten el grupo de aviso.
Esto no configura un destino externo. El adaptador directo Wazuh→Teams está desactivado. La tarjeta Teams estándar
limita el título y excluye identidades/IPs por diseño; por ello no puede cumplir la lista completa de campos del
canal sin una integración dedicada, autorizada y revisada para esos datos. Hace falta acordar la fuente, el canal
humano individual y qué campos pueden salir de B89, además del permiso mínimo en AWS de remittance. No se cambió
ni aplicó Terraform AWS para este servicio.

## Gate antes de habilitar

El runbook [endpoints críticos de remittance](detection-engineering/runbooks/remittance-api-endpoints-criticos.md)
define la consulta Athena, la revisión de datos y la puesta en marcha. En resumen, antes de pasar la detección a
`testing` o `production` se debe:

1. Revisar los logs de ALB/CloudWatch de los 30 días completos, confirmar cobertura y no confundir ausencia de
   objetos/eventos con cero llamadas. AWS documenta ALB access logs como *best effort*, no como contabilidad
   completa; contrastar conteos con la
   auditoría de aplicación antes de concluir rareza.
2. Confirmar cada ruta canónica y su método contra el código desplegado, mapear estados `elb_status_code` y
   `target_status_code`, y obtener conteos separados de éxitos, 4xx, 5xx y bloqueos de borde.
3. Obtener del dueño de cada servicio la frecuencia esperada y la confirmación de que las 14 operaciones sí son
   extraordinarias en producción. No hay un umbral numérico de rareza aprobado en esta especificación.
4. Probar un evento sintético por tipo, incluyendo 2xx, 4xx, 401/403 y 5xx, desde el productor hasta el Indexer,
   la alerta B89 y la notificación inmediata; verificar deduplicación de transporte sin agrupar llamadas, request
   ID, campos de caller y manejo de fallos.
5. Configurar y confirmar un canal humano inmediato por evento, además de alertas de falta de eventos, retraso y
   entrega fallida.
   Revisar el plan AWS exacto y permisos de IAM del destino antes de aplicar infraestructura.

## Referencias AWS

- [Access logs de ALB: campos, entrega S3 y límites](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html)
- [Consultar access logs de ALB con Athena](https://docs.aws.amazon.com/athena/latest/ug/application-load-balancer-logs.html) y [ejemplos de consulta](https://docs.aws.amazon.com/athena/latest/ug/query-alb-access-logs-examples.html)
- [Entrega de logs ALB a CloudWatch Logs](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-cloudwatch-logs.html)
- [Alarmas sobre logs en CloudWatch](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/Alarm-On-Logs.html)
- [Patrones de filtros métricos de CloudWatch Logs](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntaxForMetricFilters.html)
- [Sintaxis de reglas Wazuh: condiciones AND y campos negados](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
