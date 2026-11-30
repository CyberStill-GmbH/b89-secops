# Bloqueos SOAR de Cloudflare en la consola

El BFF expone una vista de los elementos que B89 SOAR agrega a una Cloudflare Account IP List dedicada. Solo muestra entradas cuyo comentario empieza por `b89-soar:v1:` seguido de JSON codificado en base64url. El comentario debe incluir `reason`, `source` y, cuando estén disponibles, `zoneName` y `alertId`. Los elementos de otras listas o sin este marcador no son visibles ni accionables desde esta API.

## Configuración

Configura estas variables en el entorno de secretos del API:

- `B89_CLOUDFLARE_RESPONSE_TOKEN` o `B89_CLOUDFLARE_RESPONSE_TOKEN_REF`: token Cloudflare acotado a la cuenta y a la lista B89. Requiere lectura de Account IP Lists y permiso de escritura para eliminar elementos de la lista.
- `B89_CLOUDFLARE_ACCOUNT_ID`: identificador de la cuenta Cloudflare.
- `B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID`: ID de la lista exclusiva de bloqueos SOAR B89.

Los tres valores son obligatorios juntos. Una configuración parcial impide que el API arranque. Sin ellos, las rutas devuelven `RESOURCE_UNAVAILABLE` y no ejecutan cambios. La funcionalidad necesita PostgreSQL y la migración `20261130120000_cloudflare_block_operations` aplicada.

El runtime de Cloudflare y el generador del token deben confirmar los permisos y endpoints de la cuenta objetivo antes de habilitar cambios. No se debe conceder gestión de zonas o reglas WAF si la automatización opera mediante esta lista.

## Contrato HTTP

`GET /api/cloudflare/blocks` requiere `cloudflare.block.read` y una sesión autenticada. Devuelve `correlationId`, `canManage`, `revision` y `items`. Cada elemento incluye `id`, `revision`, `ip`, `reason`, `source`, `firstSeenAt`, `expiresAt`, `status`, `zoneName`, `alertId` y `canUnblock`. Los estados son `blocked`, `unblocking`, `unblocked` y `failed`. El GET vuelve a consultar Cloudflare y concilia las operaciones masivas pendientes; un fallo del proveedor no se presenta como éxito.

`POST /api/cloudflare/blocks/:id/unblock` requiere `cloudflare.block.manage`, cookie de sesión, CSRF y una sesión con autenticación reciente (máximo 30 minutos). El cuerpo es:

```json
{
  "expectedRevision": 0,
  "justification": "Confirmado como falso positivo en el ticket INC-1234",
  "mode": "false_positive",
  "exclusionHours": 24
}
```

`mode` admite `once` (solo quitar el elemento) o `false_positive` (guardar una exclusión local de 24 o 168 horas). `justification` es obligatoria. El resultado devuelve `blockStatus`, `unblockStatus`, `exclusionStatus` y `exclusionExpiresAt`. Cloudflare elimina elementos de listas mediante una operación masiva asíncrona; la consola mantiene el estado pendiente hasta que Cloudflare confirma el resultado.

La exclusión de falso positivo es append-only, con tenant, IP exacta, actor, motivo y vencimiento. El estado es `pending` hasta que el productor SOAR consulta `isIpExcluded(tenantId, ip, at)` antes de agregar bloqueos. Por tanto, la API no afirma que se evitará un rebloqueo hasta que esa comprobación esté integrada en la ruta de admisión del SOAR.

Cada solicitud de retirada genera un evento append-only en la auditoría SOC. La API solo actúa sobre el Account IP List configurado y no elimina elementos sin el marcador de propiedad B89.

## Listas separadas

`B89_CLOUDFLARE_AUTO_BLOCK_LIST_ID` (esta consola), `B89_CLOUDFLARE_NIGHT_BLOCK_LIST_ID` (contención nocturna,
[16](detection-engineering/16-cloudflare-night-containment-runtime.md)) y `B89_CLOUDFLARE_EXCLUSION_LIST_ID` deben
ser listas distintas; si coinciden, el API no arranca (`CONFIG_VALUE_INVALID`). La contención nocturna es dueña de su
lista mediante leases duraderos: si la consola borrara uno de sus elementos, el lease quedaría desincronizado. Sus
bloqueos vencen solos (60 min, máximo 4 h) y quedan auditados; no se muestran en esta consola.

## Conciliación con Cloudflare

El adaptador sigue la [API de listas](https://developers.cloudflare.com/api/resources/rules/subresources/lists/):
lista elementos con `per_page=500` y el cursor `result_info.cursors.after`, borra con el cuerpo
`{"items":[{"id":…}]}` y consulta la operación masiva (`pending`, `running`, `completed`, `failed`).
Cloudflare admite una sola operación masiva pendiente por cuenta y rechaza las demás.

Cada `GET` concilia las retiradas en `unblocking` (`reconcileUnblock`):

| Situación | Resultado |
| --- | --- |
| Hay `operation_id` y Cloudflare informa `completed` / `failed` | `unblocked` / `failed` |
| Hay `operation_id` y Cloudflare informa `pending`/`running` o no responde | Sigue `unblocking` |
| No hay `operation_id` y el elemento ya no está en la lista | `unblocked` |
| No hay `operation_id`, el elemento sigue y pasaron 5 min | `failed` (reintentable; borrar por ID es idempotente) |

Nunca se infiere éxito de un error del proveedor. Cada cambio conciliado se audita como
`cloudflare.block.unblock_confirmed` o `cloudflare.block.unblock_failed` (actor de servicio
`svc:cloudflare-block-reconciler`, con el solicitante original en los metadatos).
