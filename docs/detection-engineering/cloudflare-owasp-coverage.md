# Cobertura OWASP Top 10:2025 con Cloudflare

Estado revisado: 22 de noviembre de 2026. Referencia: [OWASP Top 10:2025](https://top10.owasp.org/2025/).

## Qué mide hoy la integración

Cloudflare aporta auditoría de cambios de cuenta y eventos del firewall/WAF. Los eventos guardan la acción,
la IP, el host, la ruta, el identificador y la descripción de la regla. La integración puede mostrar que el
WAF bloqueó, desafió o registró una solicitud. **Eso no demuestra por sí solo que la aplicación fuera
vulnerable ni que el ataque tuviera éxito.** La regla B89 101740 solo cuenta bloqueos/desafíos distribuidos;
queda en prioridad alta de investigación, no crítica.

La cobertura actual es parcial y basada en señales: no existe una detección Cloudflare que pruebe las diez
categorías de OWASP. Un WAF tampoco puede observar todos los controles, decisiones de diseño, código o
registros internos que hacen falta para cubrirlas.

## Matriz de cobertura

| OWASP 2025 | Qué aporta Cloudflare | Estado y evidencia que falta |
| --- | --- | --- |
| A01 Control de acceso roto | Solicitudes, rutas, respuestas de borde | Parcial. Para detectar IDOR/autorización rota hacen falta identidad, objeto solicitado y decisión de autorización en la aplicación. |
| A02 Configuración incorrecta | Auditoría de cambios de WAF, Access y controles de zona | Parcial. Una modificación de control se registra; una mala configuración requiere una política de referencia y comparación. |
| A03 Fallos de la cadena de suministro de software | Ninguna señal suficiente en firewall events | No cubierto por Cloudflare. Usar SCA, inventario de dependencias, CI/CD y procedencia de artefactos. |
| A04 Fallos criptográficos | Ninguna señal suficiente en firewall events | No cubierto por Cloudflare. Revisar configuración TLS, certificados y almacenamiento/código de la aplicación. |
| A05 Inyección | Reglas WAF y sus descripciones pueden mostrar firmas SQLi/XSS u otras | Señal parcial. Normalizar la categoría de firma y correlacionar con respuesta y logs de aplicación; no inferir éxito desde un bloqueo. |
| A06 Diseño inseguro | No es observable de forma concluyente en eventos del borde | No cubierto por Cloudflare. Requiere modelado de amenazas y pruebas de diseño/negocio. |
| A07 Fallos de autenticación | Rutas, acciones y volumen hacia endpoints de acceso | Parcial. Para confirmar abuso hacen falta eventos de login, usuario, MFA y resultado de la aplicación. |
| A08 Fallos de integridad de software o datos | Auditoría de cambios y solicitudes | Parcial. Hace falta procedencia/verificación de builds y cambios de datos del lado de la aplicación. |
| A09 Fallos de registro y alertas | Auditoría de Cloudflare y salud/latencia del collector | Parcial para la ingesta del propio origen. Para cobertura completa hay que medir fuentes, brechas, retención y alertas de los servicios. |
| A10 Manejo incorrecto de excepciones | Respuesta de borde y estado HTTP, si el dataset los incluye | Parcial. La aplicación debe enviar errores y trazas de excepciones; un status del borde no explica la causa interna. |

## Reglas de prioridad

- Una solicitud bloqueada o desafiada es **actividad contenida**. Su volumen puede crear una alerta alta para
  investigar; no se etiqueta crítica solo por superar un umbral.
- Una regla en modo `log` significa que Cloudflare registró una coincidencia sin aplicar esa acción de
  mitigación. No confirma que la aplicación procesara la petición ni que el exploit funcionara.
- Reservar prioridad crítica para evidencia corroborada de impacto, una acción destructiva de control, o una
  combinación explícita de activo crítico y señales independientes de éxito.
- Mantener por separado: qué pasó, qué contuvo Cloudflare, qué se observó en la aplicación y qué todavía no
  se puede confirmar.

## Ampliación propuesta

1. Verificar en la cuenta y el plan de Cloudflare qué campos de `firewall_events` están habilitados antes de
   depender de ellos. La documentación de Cloudflare lista señales como puntuación WAF y puntuaciones de
   ataques; un valor `0` puede significar que la solicitud no llegó a esa etapa, no una puntuación benigna.
2. Normalizar las categorías de firmas y los campos de puntuación disponibles en Logpush; conservar la regla,
   acción, host, ruta, hora, Ray ID y estado de respuesta como evidencia.
3. Correlacionar las señales de Cloudflare con eventos de autenticación y aplicación por Ray ID/request ID,
   ruta, host e IP con controles de privacidad.
4. Añadir pruebas positivas y negativas por categoría antes de activar nuevas reglas. Las categorías sin una
   fuente verificable deben mostrarse como «sin datos suficientes», nunca como «cubiertas».

La documentación de referencia de campos y acciones está en
[Cloudflare Firewall Events](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/)
y [WAF traffic detections](https://developers.cloudflare.com/waf/detections/).
