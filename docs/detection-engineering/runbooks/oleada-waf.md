# Runbook · Oleada de ataques en el WAF (Cloudflare)

Alcance: `cloudflare/audit-and-waf` (101501–101514), `cloudflare/night-scan-containment` (101515–101521) y
`cloudflare/waf-attack-surge` (101740).

## Triage en 10 minutos

1. **¿Una IP o muchas?** 101513 = una IP insistente (20 en 5 min); 101740 = oleada distribuida (50 IPs distintas en
   10 min sobre un host) → P2/alta para investigar. El nivel 8 refleja volumen observado, no ataque exitoso: los eventos que la activan son bloqueos o desafíos.
2. **¿Qué buscan?** Rutas (`data.cloudflare.firewall.path`) y regla del WAF (`rule_description`): SQLi, RCE,
   `/login` (credenciales), rutas de un CVE reciente.
3. **¿Pasa algo?** Eventos `log` (101511) o candidatos no bloqueados (101515 ruta sensible, 101516 firma de ataque,
   nivel 6) = la solicitud pudo llegar a la aplicación. Correlaciona con logs de aplicación, respuesta HTTP y vulnerabilidad expuesta antes de elevar a P1 (caza **H07**).
4. **¿Alguien tocó los controles?** 101504/101505 (WAF/ruleset deshabilitado) en la misma ventana → P1.

## Contención (cambio aprobado)

- Rate limiting o regla de bloqueo por ASN/país/ruta; Under Attack mode si afecta disponibilidad.
- Pasar a `block` la regla administrada que está en `log`.
- Nunca bloquear rangos de proveedores de B89 sin confirmar (pagos, monitoreo).

## Playbook: escaneo/ataque nocturno de rutas sensibles

Los disparadores `101517`, `101520` y `101521` (grupo `b89_cf_night_containment`, nivel 7) se activan con
**3+ eventos WAF muestreados en 15 min** desde la misma IP, clasificados como sondeo de rutas sensibles o
firmas de inyección/exploit (candidatos 101515/101516 no bloqueados, 101518/101519 bloqueados). El SOAR solo
puede poner la IP exacta en la lista temporal de Cloudflare entre **20:00 y 08:00, hora de Lima**. Nunca
disparan para `b89-cloudflare-no-auto-block`, `b89-authorized-scanners` ni `b89-admin-ips`. El disparador se
repite cada 3 candidatos de la IP: no es una alerta nueva, sino la misma campaña.

El playbook con validación, lease de 60 min (máximo 4 h), retiro automático, estados de error y permisos
está descrito en [14 · Contención nocturna Cloudflare](../14-cloudflare-night-containment.md) y en el
manifiesto `infra/wazuh/launch-detections/b89-respond/playbooks.json` (`b89.cloudflare-night-scan-containment`).
**Aún no ejecuta acciones en producción**: Wazuh→Respond no transmite estos campos, el SOAR actual no tiene
ejecutor de acciones Cloudflare y falta el token de escritura/lista WAF. Hasta pasar sus gates, las alertas
se investigan manualmente; no activar otro playbook ni una regla general de bloqueo.

## Investigación y cierre

Top IPs, ASN y países (H08), user agents, horarios; correlacionar con errores 5xx de la aplicación y con logins
exitosos en la misma ventana. Cerrar con la medida aplicada y su vencimiento.

## Consultas

```text
rule.id:(101513 or 101740)
rule.groups:b89_waf and data.cloudflare.firewall.host:"<host>"
rule.groups:b89_cf_enforced and data.cloudflare.firewall.client_ip:"<ip>"
rule.id:(101511 or 101515 or 101516)
rule.groups:b89_cf_night_containment
```
