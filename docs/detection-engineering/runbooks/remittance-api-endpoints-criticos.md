# Runbook · endpoints críticos de remittance-api

**Estado:** preparado; no ejecutar alertas en producción hasta cerrar todos los gates.  
**Detección:** [B89-DET-REM-001](../../../detections/remittance/rare-high-impact-api-endpoints/metadata.yaml) · IDs Wazuh 102070–102074.  
**Especificación:** [30 · Alertas por llamadas a endpoints críticos](../../30-alertas-endpoints-criticos-remittance.md).

## 1. Propósito

Un aviso inmediato representa una invocación a un endpoint de remesas seleccionado, no una confirmación de fraude.
Cada evento debe llegar a una persona sin agruparse con otras llamadas. Operar el cambio legítimo mediante el
procedimiento habitual y conservar el acuse/la razón de negocio en B89.

En B89, las alertas Wazuh 102071–102074 se fuerzan a P1, no son suprimibles por mantenimiento/regla benigna y
generan una tarjeta, un intento y un acuse separado por cada destinatario resuelto (analistas y líderes). La
bandeja presenta filas distintas y solo permite acusar recibo a la persona asignada. Si el padrón no está
disponible o no devuelve destinatarios, el intento queda fallido y visible, el outbox conserva la llamada y la
vuelve a intentar. Hace cinco intentos rápidos y luego aparca el outbox 30 minutos entre intentos, manteniendo
`PAGING_ROUTING_RETRY_EXHAUSTED` visible sin crecer la evidencia a cada pasada. Cada reintento vuelve a resolver
el padrón activo; una página pendiente de alguien que dejó de ser elegible queda fallida y auditada, y no se
reenvía a una identidad revocada. Al recuperar el enrutamiento, se cierra el registro temporal sin destinatario.
Esto implementa
el fan-out individual dentro de B89, pero no equivale a un proveedor on-call: Teams usa un Workflow/canal
compartido y Graph puede enviar un correo individual; Web Push no se usa en este flujo porque no tiene acuse
individual durable. No hay rotación, escalamiento ni
confirmación externa de lectura. El productor remittance-api y el Workflow siguen sin estar conectados ni
validados en este entorno. La tarjeta estándar no transporta IP/identidades por diseño; revisar privacidad y
definir el detalle completo detrás del acceso B89 antes de habilitar.

La regla cubre `merchants.create`, `merchants.confirm`, las dos rutas de billetera, la línea de crédito, los
proveedores de pago y MTC, las altas/bajas en las listas blancas y el alta de pagadores bloqueados. El método y
la ruta completa por clave están en la especificación. La ruta de eliminación de pagador bloqueado falta en la
revisión fuente y debe agregarse al inventario antes de activar.

## 2. Gate de frecuencia: baseline de 30 días

Ejecutar en la cuenta AWS de remittance con acceso de solo lectura al bucket/prefijo real de ALB o al log group
CloudWatch real. Consultar el intervalo móvil `[hora_de_consulta - 30 días, hora_de_consulta)` en UTC. En Athena,
crear primero la tabla con la plantilla oficial de ALB y su ubicación real; si existe una partición de fecha,
añadir también su predicado para limitar el escaneo. No pegar datos de producción en este repositorio.

Esta consulta asume la tabla oficial llamada `alb_access_logs`. Produce conteos diarios por ruta canónica y por
los dos códigos de respuesta: `elb_status_code` (lo que vio el cliente) y `target_status_code` (lo que devolvió
el target). Los valores de ruta son los relativos a `merchants`/`backoffice`.

```sql
WITH raw AS (
  SELECT
    from_iso8601_timestamp(time) AS event_time_utc,
    request_verb AS method,
    try_cast(elb_status_code AS integer) AS elb_status_code,
    try_cast(target_status_code AS integer) AS target_status_code,
    regexp_extract(request_url, '^https?://[^/]+([^? ]*)', 1) AS request_path
  FROM alb_access_logs
  WHERE from_iso8601_timestamp(time) >= current_timestamp - INTERVAL '30' DAY
    AND from_iso8601_timestamp(time) < current_timestamp
), classified AS (
  SELECT
    date(event_time_utc AT TIME ZONE 'UTC') AS day_utc,
    method,
    elb_status_code,
    target_status_code,
    CASE
      WHEN method = 'POST' AND request_path = '/merchants/v1' THEN 'merchants.create'
      WHEN method = 'POST' AND request_path = '/merchants/v1/confirmation' THEN 'merchants.confirm'
      WHEN method = 'POST' AND request_path = '/merchants/v1/remittance/wallets' THEN 'merchants.wallet.create'
      WHEN method = 'POST' AND request_path = '/merchants/v1/remittance/wallets/confirm' THEN 'merchants.wallet.confirm'
      WHEN method = 'PATCH' AND regexp_like(request_path, '^/merchants/v1/balances/[^/]+/credit-line$') THEN 'merchants.credit_line.update'
      WHEN method = 'POST' AND request_path = '/merchants/v1/remittance/create/provider' THEN 'merchants.payout_provider.create'
      WHEN method = 'POST' AND request_path = '/backoffice/v2/remittance/create/provider' THEN 'backoffice.payout_provider.create'
      WHEN method = 'POST' AND request_path = '/backoffice/v2/remittance/mtc/providers' THEN 'backoffice.mtc_provider.create'
      WHEN method = 'PATCH' AND regexp_like(request_path, '^/backoffice/v2/remittance/mtc/providers/[^/]+$') THEN 'backoffice.mtc_provider.update'
      WHEN method = 'POST' AND regexp_like(request_path, '^/backoffice/v2/whitelist/merchants/[^/]+$') THEN 'backoffice.merchant_whitelist.add'
      WHEN method = 'DELETE' AND request_path = '/backoffice/v2/whitelist/merchants' THEN 'backoffice.merchant_whitelist.remove'
      WHEN method = 'POST' AND regexp_like(request_path, '^/backoffice/v2/whitelist/payers/[^/]+$') THEN 'backoffice.payer_whitelist.add'
      WHEN method = 'DELETE' AND request_path = '/backoffice/v2/whitelist/payers' THEN 'backoffice.payer_whitelist.remove'
      WHEN method = 'POST' AND request_path = '/backoffice/v2/blocked-payers' THEN 'backoffice.blocked_payer.add'
      ELSE NULL
    END AS endpoint_key
  FROM raw
)
SELECT
  day_utc,
  endpoint_key,
  elb_status_code,
  target_status_code,
  count(*) AS calls
FROM classified
WHERE endpoint_key IS NOT NULL
GROUP BY day_utc, endpoint_key, elb_status_code, target_status_code
ORDER BY day_utc, endpoint_key, elb_status_code, target_status_code;
```

No asumir que una fila ausente significa cero llamadas: confirmar que el ALB y los logs estuvieron habilitados
durante los 30 días, revisar objetos/intervalos faltantes y comparar con logs de aplicación. AWS advierte que
ALB access logs tienen entrega *best effort*. Las respuestas WAF/ALB pueden aparecer con target status vacío;
no confundir el status del target con el status del cliente.

Registrar para cada clave:

- fecha inicio/fin UTC, cuenta/región, ALB/host y tabla/log group consultados;
- objetos/horas con datos y periodos no cubiertos;
- total de llamadas por método/ruta y conteo por `elb_status_code` / `target_status_code`;
- fuentes de diferencias (reintentos, duplicados, rutas sin plantilla, rechazos del borde);
- confirmación escrita del owner de producto de que la frecuencia observada es extraordinaria y la expectativa
  legítima de onboarding/configuración.

No existe un umbral cuantitativo acordado para llamar “rara” a una ruta. El SOC no debe elegir uno a partir del
conteo. Si una ruta no resulta rara, actualizar alcance o requerir validación del owner antes de conservarla.

## 3. Confirmar el evento y el aviso

Antes de instalar la regla, el owner de remittance debe entregar eventos sintéticos con datos ficticios para cada
`endpoint_key`, éxito, 4xx, 401/403 y 5xx. Verificar que:

1. El evento tiene `b89.vendor=remittance`, `b89.environment=production`, clave, método, ruta plantilla, status,
   timestamp UTC/Lima, IP, user agent, identidad y request ID.
2. No contiene cuerpos, API keys, tokens, cookies ni query strings. La clave identificadora (`api_key_id`) nunca
   es la clave secreta.
3. Una única solicitud produce una única alerta (regla 102071 para otras rutas; 102072 para 4xx no-401/403 de
   create/confirmation; 102073 para 401/403 y 102074 para otros estados de esos dos endpoints). Las ramas son
   disjuntas. La reentrega del mismo evento no duplica alertas; dos llamadas distintas
   nunca se colapsan ni quedan bajo ventanas silenciosas o límites por hora.
4. La notificación individual llega al canal/página de seguridad correcto con los campos del evento y el ID permite encontrar el
   request en logs de Moleculer y auditoría de backoffice.
5. Una detención del transporte o una entrega fallida eleva una alarma separada de salud/backlog y no pierde el
   evento sin registro durable.

El ALB registra campos útiles para el baseline (método, URL, IP cliente, status de ALB/target, user agent y
trace ID), pero no la identidad de negocio. Además, esos logs son *best effort* y no equivalen a un aviso por
llamada. La identidad debe venir del evento de aplicación; respuestas bloqueadas antes del handler requieren
ingesta del registro de ALB/WAF y pueden quedar con caller desconocido.

## 4. Triage por alerta

1. Leer `service`, método, ruta, status, caller, merchant, `api_key_id`, IP, UA, timestamp UTC/Lima y request ID.
   Correlacionar el request ID en logs de Moleculer y en el registro de auditoría de backoffice.
2. Para `merchants.create`/`merchants.confirm` con 401/403, comparar origen, frecuencia e identidad entre
   eventos cercanos. Tratarlo como intento de adivinación de key hasta que el owner confirme otra causa; no
   buscar ni pedir el valor de la clave.
3. Para cambios exitosos, verificar ticket/aprobación de onboarding o cambio de configuración, actor esperado y
   objeto afectado. Escalar si falta aprobación, el actor no coincide o cambia proveedor, línea de crédito o
   lista de cumplimiento sin autorización.
4. Registrar acuse, clasificación, motivo de benignidad o incidente y evidencia. No suprimir automáticamente
   operaciones legítimas: el alertado por llamada es el control solicitado.
5. Si falta un ID, timestamp, status o request ID, marcar la fuente como degradada y avisar al owner de
   integración. Si el evento no llega al canal inmediato, pausar el despliegue/activación y revisar la cola/DLQ,
   reintentos e idempotencia.

## 5. Activación y rollback

- Mantener `pending-provider-evidence` hasta confirmar los 30 días y la ruta de notificación.
- Pasar a `testing` solo tras validar parser/regla con eventos sintéticos y una muestra autorizada de producción
  redactada; completar revisión de una persona distinta del autor.
- Desplegar por el flujo normal de detecciones con revisión del bundle exacto y rollback preparado. No ejecutar
  `ship.sh` ni `deploy-host.sh` para este cambio.
- Cambiar a `production` únicamente tras canario de extremo a extremo confirmado por el SOC y por el owner de
  remittance.
- Para rollback, retirar la regla/transportador del flujo de eventos con el procedimiento de detecciones,
  conservar evidencia histórica y documentar la causa. No retirar ni borrar los logs del ALB.
