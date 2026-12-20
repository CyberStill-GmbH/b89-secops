# Ajuste operativo de la regla Wazuh 100533

**Estado:** sincronización automática implementada; identificación inicial pendiente de corregir credencial/permiso Graph y desplegar reglas.
**Última medición:** ventana móvil de siete días, consulta read-only al índice Wazuh desde AWS CLI/EIC, 2026-12-20 UTC.

## Evidencia observada

- 78.271 eventos de la regla 100533 en siete días. Todos los eventos agregados tenían `LogonType=2` (delegado).
- Un actor produjo 76.026 eventos; un buzón concentró 73.808 de esos eventos. Los buckets recientes de 30 minutos fluctuaron aproximadamente entre 400 y 600 eventos.
- Los tres eventos más recientes revisados fueron `AttachmentAccess`, `ResultStatus=Succeeded`, `ExternalAccess=false`, con propiedad `AttachmentAccessType=Bind`.
- La aplicación observada fue `ed2cb067-130c-4bd3-ad09-f1cfd294757a`. No aparece en `detections/lists/b89-m365-mail-apps` y no se encontró atribución pública verificable.
- La comprobación `--check-only` obtuvo un token nuevo, pero el claim `roles` no contiene `Application.Read.All` y Graph rechazó `servicePrincipals` con `403 Authorization_RequestDenied`; no se consultó la identidad de la app ni se modificó la lista. El cliente configurado es `8b23cf6c-b012-405f-a419-7273f788a285` en el tenant `22ff391c-075c-40a7-bf4b-0a8cd3f4fc6a`.

La repetición del mismo patrón explica el volumen, pero los datos disponibles no prueban que sean falsos positivos. La aplicación no catalogada realiza accesos exitosos a adjuntos mediante una sesión delegada. Por eso no se incorporó manualmente esa aplicación a la allowlist ni se cerraron alertas históricas.

## Alta automática de apps verificadas

`detections/tools/sync-verified-m365-apps.py` corre cada 15 minutos en el host. Busca ClientAppId presentes en eventos de auditoría de buzón de los últimos 30 días, consulta el service principal de cada ID en Microsoft Graph y solo escribe en `etc/lists/b89-m365-verified-mail-apps` las apps con `accountEnabled=true` y `verifiedPublisher.verifiedPublisherId` y `displayName` válidos. No admite apps que no hayan aparecido en auditoría real. La lista se recalcula en cada pasada; si una app deja de estar activa durante 30 días o deja de cumplir la verificación, se retira.

La regla 100539 deja esos accesos delegados en nivel 3, indexados y consultables. La regla 100540 eleva a nivel 10 100 accesos al mismo buzón en 15 minutos, y 100541 conserva la alerta de 10 buzones distintos en 15 minutos. La allowlist no suprime el evento ni desactiva estas correlaciones. 100532 usa la misma lista dinámica para la lectura del dueño.

La identidad de aplicación del API necesita permiso de aplicación `Application.Read.All` con admin consent para consultar `servicePrincipals`. El sincronizador falla cerrado y conserva la lista cargada si Graph, el índice o el reload de Wazuh fallan. En Wazuh 4.14.8 actualiza la lista CDB y solicita la recarga de ruleset por la API local solo cuando cambia el contenido.

La verificación del publisher acredita la identidad del publicador; por sí sola no certifica la seguridad del producto ni la aprobación del SOC. Microsoft documenta `verifiedPublisher` en el recurso `servicePrincipal` y `Application.Read.All` como permiso mínimo de lectura de esa API: [servicePrincipal](https://learn.microsoft.com/graph/api/resources/serviceprincipal), [Get servicePrincipal](https://learn.microsoft.com/graph/api/serviceprincipal-get?view=graph-rest-1.0).

## Procedimiento de tuning

1. **Identificar la aplicación.** Con las credenciales Entra correctas para el tenant de producción y `Application.Read.All`, consultar el service principal por `appId=ed2cb067-130c-4bd3-ad09-f1cfd294757a`. Registrar nombre, publisher, tipo, consentimiento, permisos y fecha de consentimiento. Si Graph no devuelve la aplicación o falta permiso de lectura, escalarlo al administrador Entra; no inferir que es una aplicación Microsoft.
2. **Validar la relación de acceso.** Confirmar que el actor tiene delegación documentada sobre el buzón y que ambos pertenecen al mismo flujo operativo aprobado. Revisar `ClientIPAddress`, geolocalización, `ExternalAccess`, operación y resultado en una muestra de eventos; no cerrar en bloque si hay IP o consentimiento inesperados.
3. **Validar la decisión de confianza.** La lista automática se basa en `verifiedPublisher` y evidencia de acceso al buzón. El publisher verificado prueba identidad del publicador, no aprobación de negocio. Revisar la delegación y permisos del app; si no se autoriza su uso, quitarlo de la lista y bloquear/retirar su consentimiento con el administrador Entra. No bajar 100533 globalmente ni agregar solo por nombre de aplicación.
4. **Validar antes de desplegar.** Agregar fixtures positivos y negativos para la condición permitida, app distinta, actor distinto, acceso externo y acceso masivo. Ejecutar `detections/tools/test-in-container.sh`, `wazuh-analysisd -t` y medir siete días antes/después. La reducción debe limitarse al patrón aprobado; 100535 y las condiciones no permitidas deben seguir alertando.
5. **Desplegar y observar.** Desplegar el paquete versionado de detecciones con respaldo y rollback del procedimiento habitual. Verificar manager, agente 001, muestras reales y volumen P3/P2 durante 24–48 horas. Guardar SHA, revisión, comando, ventana, conteos y resultado.
6. **Tratar el backlog.** No cerrar las alertas actuales hasta confirmar una muestra aleatoria revisada por un analista. Si todas son falsas positivas, ejecutar primero `close-false-positives.mjs` en modo de planificación y después cerrar por lotes con motivo y evidencia auditables.

## Criterio de salida

El alta automática queda operativa cuando el cliente `8b23cf6c-b012-405f-a419-7273f788a285` del tenant `22ff391c-075c-40a7-bf4b-0a8cd3f4fc6a` obtiene `Application.Read.All` como permiso de aplicación con admin consent, el timer está activo y `wazuh-analysisd` carga 100539–100541. La ejecución actual confirmó que el token nuevo todavía no incluye ese rol. Hasta corregirlo, la CDB no se actualiza y los eventos siguen con la severidad existente; el dato de volumen por sí solo no autoriza un cierre automático.

## Limpieza auditada a solicitud del responsable SOC

El ejecutable `detections/tools/cleanup-m365-100533-fp.sh` llama al dominio SOC para asignar, clasificar como falso positivo y cerrar alertas abiertas de 100533, con un grupo de decisión y evidencia del runbook. La consulta es por `ruleId` y usa cursor estable; procesa todas las páginas hasta agotar el límite, no solo las primeras 2.000.

```bash
# Plan completo, sin cambios
bash /opt/b89/src/detections/tools/cleanup-m365-100533-fp.sh

# Aplicar la clasificación solicitada por el responsable SOC
bash /opt/b89/src/detections/tools/cleanup-m365-100533-fp.sh --apply
```

La nota de auditoría deja claro que es una clasificación masiva ordenada por el responsable y que no representa revisión individual de cada evento. El cierre de 100533 no elimina el evento de Wazuh ni cambia la regla. No usar este script para 100535/100539–100541.
