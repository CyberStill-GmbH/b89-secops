# Runbook · Oleada de ataques en el WAF (Cloudflare)

Alcance: `cloudflare/audit-and-waf` (101501–101513) y `cloudflare/waf-attack-surge` (101740).

## Triage en 10 minutos

1. **¿Una IP o muchas?** 101513 = una IP insistente (20 en 5 min); 101740 = oleada distribuida (50 IPs distintas en
   10 min sobre un host) → P2/alta para investigar. El nivel 8 refleja volumen observado, no ataque exitoso: los eventos que la activan son bloqueos o desafíos.
2. **¿Qué buscan?** Rutas (`data.cloudflare.firewall.path`) y regla del WAF (`rule_description`): SQLi, RCE,
   `/login` (credenciales), rutas de un CVE reciente.
3. **¿Pasa algo?** Eventos `log` (101511) con la misma firma = la regla está solo en modo registro y la solicitud pudo llegar
   a la aplicación. Correlaciona con logs de aplicación, respuesta HTTP y vulnerabilidad expuesta antes de elevar a P1 (caza **H07**).
4. **¿Alguien tocó los controles?** 101504/101505 (WAF/ruleset deshabilitado) en la misma ventana → P1.

## Contención (cambio aprobado)

- Rate limiting o regla de bloqueo por ASN/país/ruta; Under Attack mode si afecta disponibilidad.
- Pasar a `block` la regla administrada que está en `log`.
- Nunca bloquear rangos de proveedores de B89 sin confirmar (pagos, monitoreo).

## Playbook: escaneo/ataque nocturno de rutas sensibles

La regla Wazuh `101517` se activa con **15 o más peticiones Logpush `http_requests` en 120 s** desde
la misma IP que coinciden con `101516` (sondeos de rutas sensibles como `/.env`, `/.git` o `wp-login`).
No clasifica inyecciones ni exploits. El SOAR solo puede poner la IP exacta en la lista temporal de
Cloudflare entre **20:00 y 08:00, hora de Lima**; clientes, pagos, proveedores, administradores,
escáneres autorizados y la allowlist vigente de pagos deben quedar excluidos.

El playbook con validación, lease de 60 min (máximo 4 h), retiro automático, estados de error y permisos
está descrito en [16 · Contrato runtime de contención nocturna Cloudflare](../16-cloudflare-night-containment-runtime.md) y en el
manifiesto `infra/wazuh/launch-detections/b89-respond/playbooks.json` (`b89.cloudflare-night-scan-containment`).
**No se ha activado ni desplegado**: el wrapper y la integración firmada están preparados; falta completar
la conexión runtime y aceptar las gates de listas/exclusiones, configuración, token y prueba controlada.
Hasta pasar sus gates, las alertas
se investigan manualmente; no activar otro playbook ni una regla general de bloqueo.

## Investigación y cierre

Top IPs, ASN y países (H08), user agents, horarios; correlacionar con errores 5xx de la aplicación y con logins
exitosos en la misma ventana. Cerrar con la medida aplicada y su vencimiento.

## Consultas

```text
rule.id:(101513 or 101740)
rule.groups:b89_waf and data.cloudflare.firewall.host:"<host>"
rule.id:101511
```
