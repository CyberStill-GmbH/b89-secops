# Runbook · solicitudes del ALB y conexiones VPC rechazadas

**Estado:** preparado, sin fuente conectada al correlador. La persona responsable informó que ambos logs se almacenan en S3 con retención de 400 días. B89 aún no tiene permiso cross-account ni transporte desde esos buckets.  
**Detección:** [B89-DET-AWS-EDGE-001](../../../detections/aws/remittance-edge-logs/metadata.yaml) · reglas 102180–102196.  
**Normalizador:** [`remittance_edge.py`](../../../wazuh/provider-ingestion/aws/remittance_edge.py).

## Alcance de la señal

La detección usa dos conjuntos de datos.

| Fuente | Campos que aporta | Uso en B89 |
| --- | --- | --- |
| ALB access logs | IP cliente, hora, host y ruta, método, status del ALB y target, User-Agent, acción de borde | Sondeos de rutas sensibles, patrones de SQLi, XSS, recorrido de rutas, comandos, SSRF y plantillas, herramienta de escaneo por User-Agent, rechazos de login y respuesta HTTP 500 del target |
| VPC Flow Logs filtrados a REJECT | IP de origen/destino, puerto destino, protocolo, interfaz, inicio y fin de flujo, estado de entrega | Detectar diez puertos destino distintos rechazados desde una misma IP en diez minutos y señalar `SKIPDATA` |

La normalización de la URL ocurre en el host. El evento que llega a Wazuh conserva la ruta, las categorías detectadas y el contexto de respuesta. No conserva query string ni cuerpo HTTP. No se inspeccionan cuerpos de POST, identidad de negocio, cabeceras fuera del User-Agent ni contenido que no aparezca en el access log.

Las reglas se alinean con las señales web existentes para Cloudflare. Una coincidencia identifica un intento probable, no explotación. Un bloqueo de AWS WAF se identifica solo cuando `actions_executed` contiene `waf` y no hay target registrado. Una respuesta `403` por sí sola no demuestra bloqueo de WAF. La regla de impacto exige que el **target** haya devuelto `500`. Un `502` del ALB y un target sin status no cuentan como error de aplicación.

El mapeo a OWASP Top 10:2025 es limitado a patrones de solicitud: A05 Injection para SQLi, XSS, comandos y plantillas; A01 Broken Access Control solo como señal de intento para recorrido de rutas y SSRF. Ninguno confirma que la aplicación sea vulnerable o que la carga se haya ejecutado. Las rutas sensibles y User-Agent de escáner son señales de reconocimiento sin categoría OWASP; un HTTP 500 solo es un status de respuesta. No se infieren A03 Software Supply Chain Failures desde rutas, firmas o respuestas: requiere evidencia de dependencias, builds o procedencia. Tampoco se infiere A10 Mishandling of Exceptional Conditions desde un HTTP 500: requiere evidencia de error interno o manejo incorrecto de excepciones. Los logs ALB/VPC no aportan evidencia suficiente para clasificar A02, A04, A06, A07, A08 o A09 como vulnerabilidades; la señal de intentos de autenticación se conserva como actividad operativa. Ver [OWASP Top 10:2025](https://top10.owasp.org/2025/), [A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/), [A05 Injection](https://top10.owasp.org/2025/A05_2025-Injection/), [A03 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) y [A10 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/).

## Estado de integración y bloqueo actual

Las carpetas S3 comunicadas son `s3://b89-remittance-prod-alb-logs-513051816730/` y `s3://b89-remittance-prod-vpc-flow-logs-513051816730/`. El perfil SSO `b89-sso` opera en la cuenta `061098277310`, permission set `SOC-PowerUser`. Una consulta read-only de ubicación del bucket fue denegada para ambos nombres. El nodo B89 documentado en `infra/aws-poweruser` corre en EC2 sin instance role. No hay permisos de lectura ni trust cross-account confirmados.

El archivo [infra/aws-poweruser/README.md](../../../infra/aws-poweruser/README.md) confirma que el stack actual no equipa el host con rol runtime. El normalizador acepta objetos de texto ALB y Flow Logs staged localmente, pero todavía no hay un proceso que lea S3, cargue esos eventos al nodo ni monitorice su cola. Los buckets, la retención y la existencia de datos no se verificaron directamente.

Antes de activar, el owner de remittance/AWS debe conceder un camino read-only revisado para los dos prefijos o entregar una réplica aprobada en la cuenta de B89. El transporte tiene que deduplicar por contenido y source scope, conservar objetos hasta el acuse durable, reintentar fallos y emitir salud de backlog, retraso y `SKIPDATA`. El host no debe recibir credenciales de larga duración. Revisar el plan de IAM/política del bucket y el destino exacto antes de desplegar cualquier cambio.

## Parseo normalizado

El normalizador [`remittance_edge.py`](../../../wazuh/provider-ingestion/aws/remittance_edge.py) recibe un objeto completo por invocación. Admite archivo de texto plano o `.gz`, ALB access log actual/antiguo compatible por posiciones, y Flow Logs en texto con formato por defecto. Para Flow Logs usa las primeras catorce columnas v2 y conserva solo `action=REJECT`; `NODATA` no genera evento y `SKIPDATA` crea una señal de cobertura. El parser no admite Parquet ni layouts de Flow Logs custom, que deben revisarse antes de usar.

Ejemplo local una vez que un componente autorizado haya copiado un objeto íntegro al spool:

```sh
python3 /opt/b89/src/wazuh/provider-ingestion/aws/remittance_edge.py \
  --input /opt/b89/collectors/spool/alb/object.log.gz \
  --output /var/ossec/logs/b89-remittance-edge.jsonl \
  --state /opt/b89/collectors/state/remittance-alb.json \
  --source alb \
  --scope 513051816730:us-east-1:alb:object-key-sha256
```

El comando procesa solo el objeto local indicado. El scope debe identificar de forma estable el objeto S3, por ejemplo con el SHA-256 de su key, para deduplicar la redelivery del mismo objeto sin colapsar objetos distintos con contenido igual. La integración completa todavía requiere que el gestor del spool invoque el parser con `--source alb` o `--source flow`, y que Wazuh `localfile` lea el JSONL como `json`. No configurar un downloader de S3 hasta tener un principal, bucket policy, prefijos y región confirmados.

## Triage en 10 minutos

1. Busca el evento por `rule.id`, IP de origen, host y ventana. Para VPC, confirma `aws.flow.action=REJECT`, `log_status=OK`, puerto destino y dirección del flujo. Los Flow Logs representan flujos agregados, no una fila por paquete.
2. Para 102181–102184 y 102196, verifica la categoría y la ruta. El query string se procesó para clasificar, pero no está en B89. Busca el mismo request en logs de aplicación usando la hora, IP, host y trace ID si la fuente de origen lo expone.
3. Para 102187, confirma `aws.alb.edge_action=waf_block`, el status del ALB y ausencia de target status. Un 403 del target no equivale a bloqueo de borde.
4. Para 102189, revisa el status producido por el target y la excepción de aplicación. HTTP 500 con una URL que coincide es evidencia de error observable, no una prueba de ejecución de la carga.
5. Para 102190 y 102193, compara las rutas o puertos distintos y verifica si el origen es un escáner autorizado. La allowlist mantiene esas observaciones a nivel bajo y fuera de la agregación.
6. Para 102194, marca cobertura degradada. `SKIPDATA` indica que faltan registros en el intervalo, así que las cantidades de rechazos no están completas.

No bloquear direcciones IP ni cambiar WAF, SG o NACL desde estas detecciones. La contención requiere la aprobación humana y el flujo gobernado de B89 Respond.

## Umbrales y límites

| Regla | Condición | Uso |
| --- | --- | --- |
| 102181–102186 | Firma por solicitud, señal nivel 3 | Investigación en búsquedas y correlación |
| 102187 | AWS WAF rechazó una solicitud que coincide con patrón conocido, nivel 8 | Actividad contenida que puede agruparse por fuente/ruta |
| 102188 | Target respondió 2xx/3xx a una petición con patrón, nivel 5 | Confirmar recorrido hasta la aplicación; no asumir explotación |
| 102189 | Target respondió 500 a petición con patrón, nivel 10 | Revisar error de aplicación y evidencia independiente |
| 102190 | Cinco rutas sensibles distintas desde la misma IP en diez minutos, nivel 8 | Campaña de reconocimiento web |
| 102191–102192 | Rechazos 401/403 en `POST` a login/auth; diez desde la misma IP/host en cinco minutos, nivel 10 | Fuerza bruta observable en status del target |
| 102193 | Diez puertos destino distintos rechazados desde una IP en diez minutos, nivel 8 | Posible sondeo de puertos |
| 102194 | `SKIPDATA`, nivel 8 | Pérdida explícita de cobertura VPC |

Los umbrales son valores iniciales y necesitan revisión con un baseline real y el owner del servicio. El acceso ALB y VPC es de entrega *best effort*. La ausencia de un evento o de un objeto no demuestra cero solicitudes ni cero conexiones.

## Gate de activación

1. Confirmar permiso read-only para ambos buckets y registrar cuenta, región, prefijo, formato, compresión y status de retención.
2. Revisar un objeto de cada fuente en un entorno autorizado. Confirmar variante actual del ALB, formato predeterminado o custom de VPC, campos de scope, valores de acción y distribución de `SKIPDATA`.
3. Ejecutar fixtures del normalizador y `wazuh-logtest` con las reglas candidatas. Verificar positive, negative, allowlist, reentrega de objetos, bloqueo WAF, target 500 y Flow scan de diez puertos.
4. Conectar el spool durable y alarmas de salud. Confirmar que un evento sintético llega una sola vez a `wazuh-alerts-*` y puede consultarse en Discover.
5. Pasar el estado de `pending-provider-evidence` a `testing` tras revisión del Líder SOC. Publicar solo después del canario autorizado y rollback del bundle.

## Referencias oficiales

- [Formato y entrega de ALB access logs](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html)
- [Formato, campos, agregación y límites de VPC Flow Logs](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html)
- [Cobertura OWASP 2025 en Cloudflare y límites de logs HTTP](../cloudflare-owasp-coverage.md)
