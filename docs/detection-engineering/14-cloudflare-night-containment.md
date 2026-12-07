# B89 · Contención nocturna de escaneos y ataques en Cloudflare

Fecha: 2026-11-29 (revisado 2026-11-30). Estado: detección probada con `wazuh-logtest`; playbook y permisos de
escritura pendientes de conexión al runtime.

## Objetivo operativo

Cuando una misma IP genere **3 o más eventos WAF muestreados** en 15 minutos por sondeo de rutas sensibles
o intentos de inyección/explotación, Wazuh genera una alerta del grupo `b89_cf_night_containment`
(`101517`, `101520` o `101521`, según la rama; ver [Diseño de reglas](#diseño-de-reglas-en-wazuh)). El SOAR solo añade esa IP a una lista
temporal de Cloudflare si la hora **actual** en `America/Lima` está entre las 20:00 y las 08:00. El horario
cruza medianoche: 20:00 está incluido; 08:00 está excluido. La estimación de 30 o más solicitudes reales es
la equivalencia indicada por la detección muestreada, no un conteo exacto del proveedor.

El bloqueo debe usar una lista de IP temporal dedicada y una regla WAF acotada a esa lista. Nunca se crea
una regla general por país/ASN ni se modifica una regla administrada existente.

## Flujo

```mermaid
flowchart TD
  CF[Eventos WAF de Cloudflare] --> ING[Colector actual: firewallEventsAdaptive]
  ING --> W[Wazuh]
  W -->|candidatos 101515/101516 no bloqueados · 101518/101519 bloqueados| C{3+ candidatos de la misma IP en 15 min?}
  C -->|no| IDX[Indexar y conservar como evidencia]
  C -->|sí: 101517/101520/101521, fuera de exclusiones| G{20:00–08:00 America/Lima ahora?}
  G -->|no| IDX
  G -->|sí| V[SOAR valida alerta, IP global, frescura e idempotencia]
  V --> A{IP en allowlist de clientes, pagos, proveedores,
  administradores o escáneres?}
  A -->|sí| N[No bloquear; abrir investigación y auditar exclusión]
  A -->|no| L[Añadir IP exacta a lista temporal Cloudflare]
  L --> P[Esperar confirmación de operación asíncrona]
  P --> F[WAF bloquea IP de la lista temporal]
  F --> T[Lease 60 min; tope 4 h; retirar al vencer]
  T --> AUD[Registrar decisión, IP, alerta, operación, expiración y resultado]
  L -->|error / estado incierto| HOLD[No reintentar ciegamente; marcar UNKNOWN y alertar al SOC]
```

## Criterios de detección

| Regla | Nivel | Qué detecta |
| --- | --- | --- |
| `101518` | 4 | Ruta sensible (`/.env`, `/.git`, `wp-login`, `/phpmyadmin`, `/actuator`, `/server-status`, `/cgi-bin`, `/manager/html`…) que el WAF **bloqueó o desafió** |
| `101519` | 4 | Regla WAF cuyo nombre indica SQLi, XSS, RCE, command injection, path traversal, LFI/RFI, exploit o payload malicioso, **bloqueada o desafiada** |
| `101515` | 6 | Ruta sensible que el WAF **no bloqueó** (`log`, `allow`, `skip`…): la petición llegó al origen |
| `101516` | 6 | Firma de ataque que el WAF **no bloqueó** |
| `101517` / `101520` | 7 | Disparador: 3 candidatos de la misma IP en 900 s; el último fue `101518` / `101519` |
| `101521` | 7 | Disparador: 3 candidatos de la misma IP en 900 s; el último fue `101515` o `101516` |

- Las tres reglas disparadoras son **la misma detección**. Para el SOAR se identifican por el grupo
  `b89_cf_night_containment`. Cuentan candidatos de ambas ramas: dos bloqueos y un `log` disparan.
- Los escáneres de `b89-authorized-scanners` no son candidatos (sus bloqueos siguen en `101743`, nivel 2).
  `b89-cloudflare-no-auto-block` y `b89-admin-ips` generan candidatos, pero nunca disparadores.
- Sin `ignore`: el disparador se repite cada 3 candidatos de la IP. B89 Respond deduplica por lease y lo
  usa para renovarlo. Un `ignore` de Wazuh silenciaría la regla para **todas** las IPs y dejaría sin
  contener a un segundo atacante simultáneo.
- La alerta contiene solo la IP, host, path, rule ID, timestamp y referencias Wazuh mínimas. No se remite
  `cloudflare.raw`, query string, user-agent completo ni cuerpo HTTP al workflow.

## Diseño de reglas en Wazuh

La primera versión colgaba los candidatos de `101512` y **nunca habría disparado con un ataque bloqueado**:
un evento `block`/`challenge` termina en `101510` y no llega a `101512`. Al corregirlo, `wazuh-logtest`
(Wazuh 4.14.8) mostró seis comportamientos de `analysisd` que fijan la estructura actual. Están anotados
en el XML y cada uno tiene un caso en los fixtures:

1. **Hermanos por nivel.** Entre hermanos gana el primero que coincide, y se prueban por nivel descendente,
   no por orden del archivo. Las ramas aplicada y no aplicada se separan por acción (`negate`), no por orden.
2. **Cuenta la regla final.** Un evento solo cuenta para `if_matched_sid`/`if_matched_group` si su regla
   final tiene ese SID o grupo. Por eso `101513` (20 bloqueos en 5 min) y `101740` (oleada distribuida)
   cuentan el grupo `b89_cf_enforced` en lugar de `101510`: un bloqueo de SQLi sigue contando aunque
   termine en `101519` o `101520`.
3. **Varios padres cuentan doble.** Una regla con varios `if_sid` se registra una vez por padre en la lista
   del grupo y su evento cuenta dos veces (además ignora `same_field`). Toda regla que pertenece a un grupo
   contado tiene un único padre; por eso hay dos disparadores aplicados (`101517` y `101520`).
4. **Orden de carga.** Las reglas que alimentan un `if_matched_group` se enlazan al cargar la regla
   correlacionadora. `101513` va al final del archivo para contar también los disparadores.
5. **Eventos consumidos.** Cuando una correlación dispara, marca sus eventos y otra de nivel menor o igual
   ya no los cuenta. Los disparadores tienen nivel 7, por debajo de `101740` (8) y `101513` (10). Con nivel 12
   anulaban `101513` para todo atacante con firmas SQLi/XSS.
6. **Tres listas.** Con tres `<list>` en una regla, Wazuh ignoró una (con dos funciona). Los escáneres se
   excluyen en los candidatos y los disparadores solo consultan dos listas.

Consecuencia operativa: un bloqueo de SQLi o de ruta sensible deja de verse como `101510` y pasa a
`101518`/`101519` (siguen en `b89_waf`). Las consultas de bloqueos deben usar `rule.groups:b89_cf_enforced`
en lugar de `rule.id:101510`.

Pruebas: `detections/cloudflare/night-scan-containment/fixtures.jsonl` tiene 27 casos: ramas aplicada, no
aplicada y mixta, escáner, no-auto-block en ambas ramas, administración, tráfico benigno y rutas parecidas.
Las suites `collectors`, `noise-tuning` y `waf-attack-surge` se actualizaron y confirman que `101513`,
`101741`, `101742` y `101740` disparan en las mismas posiciones que antes.

```bash
B89_DETECTIONS_TRACKED_ONLY=0 bash detections/tools/test-in-container.sh   # manager desechable, sin red
```

## Política de respuesta

1. Aceptar solo alertas Wazuh del grupo `b89_cf_night_containment` (`101517`, `101520`, `101521`), con
   timestamp válido y evidencia no mayor a 20 minutos. Rechazar duplicados por clave estable
   `alert.id`/IP/ventana; una alerta repetida de la misma IP con lease activo solo lo renueva.
2. Usar `America/Lima` y la hora presente del worker, no la zona horaria de Docker ni solo la hora de la
   alerta. Fuera del horario, registrar `not_actioned_outside_window`.
3. Rechazar IP privada, reservada, multicast, loopback, link-local, CIDR y valores malformados. Solo se
   bloquea la dirección exacta observada.
4. Consultar las exclusiones: las listas CDB ya las aplicó Wazuh, pero el SOAR debe consultar además las
   exclusiones por falso positivo que registra la consola (`isIpExcluded`, ver
   [30](../30-cloudflare-soar-blocks.md)). Ante error o timeout de esa consulta, **fallar cerrado**: no bloquear.
5. Añadir la IP a `b89-night-auto-block` con el comentario `b89-soar:v1:<base64url JSON>` (`reason`,
   `source`, `zoneName`, `alertId`; sin IP ni datos del proveedor). Sin ese marcador la consola no muestra
   ni permite retirar el elemento. La operación de Cloudflare es asíncrona: confirmar su estado antes de
   declarar que el WAF está bloqueando.
6. Mantener el lease 60 minutos por defecto (configurable hasta 4 horas), renovarlo solo ante otra alerta
   válida dentro del horario y eliminar exclusivamente el item creado por esta automatización.
7. Si el vencimiento coincide con las 08:00, retirar el item igualmente. No iniciar bloqueos a las 08:00
   aunque la alerta se haya producido minutos antes.
8. No suprimir la alerta ni cerrar el caso. Notificar al SOC con causa, evidencia, si se bloqueó o se omitió,
   vencimiento y acción para retirar/reabrir manualmente.

## Estado del sistema y limitaciones actuales

Las reglas están en el XML Cloudflare con IDs `101515–101521`. El collector Cloudflare actual consulta
GraphQL `firewallEventsAdaptive` en ventanas de hasta una hora y deja dos minutos de margen; el timer es de
cinco minutos. Puede muestrear y retrasar la detección. `docs/detection-engineering/12-cloudflare-logpush.md`
describe el adaptador de spool, pero no hay entrega Logpush real configurada. Por tanto, el disparador no
equivale a una respuesta en tiempo real.

El webhook Wazuh→Shuffle existente filtra por nivel ≥ 12, excluye IP, ruta y datos del proveedor, y solo
inicia triage. Estos disparadores (nivel 7) no viajan por él: necesitan un despacho propio filtrado por el
grupo `b89_cf_night_containment`. El módulo
`modules/soar` de la API despacha notificaciones, no acciones de proveedor. El playbook todavía no está
conectado al flujo ejecutable ni importado en B89 Respond. La autorización del dueño para esta política queda
registrada en [10 · Decisiones](../10-decisiones.md) como Gate; **no declarar el bloqueo automático operativo
hasta conectar el contrato, crear listas/regla WAF, suministrar scopes y validar una prueba controlada**.

## Aprovisionamiento y permisos

Crear una sola vez, acotado a la cuenta Cloudflare de B89:

- lista de IP `b89-night-auto-block` (operación temporal; no mezclar con bloqueos manuales);
- lista de exclusión `b89-cloudflare-no-auto-block` con clientes, IPs de pagos, proveedores, administración
  y escáneres autorizados. El administrador debe mantenerla al día;
- regla WAF de fase `http_request_firewall_custom`: bloquear si
  `ip.src in $b89-night-auto-block` y omitir cualquier IP en la lista de exclusión.

Separar credenciales:

- **aprovisionamiento inicial**, ejecutado por el administrador: `Account Filter Lists Edit` para las
  listas y `Zone WAF Edit` (o `Account WAF Edit` si se usa una regla de cuenta) para desplegar la regla WAF.
  Conceder lectura de WAF solo si el proceso de aprovisionamiento debe inspeccionar reglas existentes;
- **runtime SOAR**: `Account Filter Lists Edit`, limitado a la cuenta B89. Cloudflare acepta ese permiso
  para consultar exclusiones/listas y estados bulk además de mutar items. El runtime no necesita WAF/ruleset
  de escritura después de que la regla dedicada quede aprovisionada;
- conservar el token en el almacén cifrado de Shuffle/B89 Respond, no en variables de workflow, Git,
  argumentos de proceso o logs. El token de lectura actual del collector no alcanza para escribir.

Cloudflare documenta `Account Filter Lists Edit` para mutar items de una lista; el alta de items es
asíncrona y entrega un `operation_id`. La regla personalizada se configura en la fase
`http_request_firewall_custom` ([API de items](https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/create/),
[API de reglas WAF](https://developers.cloudflare.com/waf/custom-rules/create-api/),
[permisos de API](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)).

## Despliegue pendiente

1. Activar recepción Logpush de `firewall_events` o documentar que el feed muestreado sirve solo como
   respuesta diferida; ahora mismo no se promete inmediatez.
2. Crear las dos listas, la regla WAF y las exclusiones reales en Cloudflare.
3. Preparar token runtime de mínimo privilegio en el almacén seguro de Respond y una identidad de webhook
   firmada dedicada para el despacho del grupo `b89_cf_night_containment`.
4. Implementar lease duradero/idempotente, expiración, reconciliación de operaciones ambiguas y auditoría
   antes de activar el efecto.
5. Validar con IP sintética controlada en una zona de prueba, comprobar bloqueo y retiro y revisar el evento
   en Wazuh/Cloudflare. Solo entonces cambiar el estado de Gate a Vigente y habilitar la ejecución.
