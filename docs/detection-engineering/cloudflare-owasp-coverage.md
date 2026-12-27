# Cobertura OWASP Top 10:2025 con Cloudflare

Estado revisado: 19 de diciembre de 2026. Referencia: [OWASP Top 10:2025](https://top10.owasp.org/2025/).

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
| A01 Broken Access Control | Solicitudes, rutas y patrones de recorrido/SSRF | Señales de intento. Para confirmar bypass hacen falta identidad, recurso solicitado y decisión de autorización de la aplicación. |
| A02 Security Misconfiguration | Auditoría de cambios de WAF, Access y controles de zona | Una modificación se registra; la misconfiguración requiere una política de referencia y comparación. Los escáneres y rutas solicitadas no prueban A02. |
| A03 Software Supply Chain Failures | Ninguna señal suficiente en firewall events | No cubierto por Cloudflare. Usar SCA, inventario de dependencias, CI/CD y procedencia de artefactos. Una solicitud Log4Shell no demuestra una falla de cadena de suministro ni inventario vulnerable. |
| A04 Fallos criptográficos | Ninguna señal suficiente en firewall events | No cubierto por Cloudflare. Revisar configuración TLS, certificados y almacenamiento/código de la aplicación. |
| A05 Injection | Patrones de solicitud y reglas WAF para SQLi, XSS, comandos y plantillas | Señal parcial de intento. Correlacionar con la aplicación; no inferir éxito desde un bloqueo ni desde una respuesta HTTP. |
| A06 Diseño inseguro | No es observable de forma concluyente en eventos del borde | No cubierto por Cloudflare. Requiere modelado de amenazas y pruebas de diseño/negocio. |
| A07 Fallos de autenticación | Rutas, acciones y volumen hacia endpoints de acceso | Parcial. Para confirmar abuso hacen falta eventos de login, usuario, MFA y resultado de la aplicación. |
| A08 Fallos de integridad de software o datos | Auditoría de cambios y solicitudes | Parcial. Hace falta procedencia/verificación de builds y cambios de datos del lado de la aplicación. |
| A09 Fallos de registro y alertas | Auditoría de Cloudflare y salud/latencia del collector | Parcial para la ingesta del propio origen. Para cobertura completa hay que medir fuentes, brechas, retención y alertas de los servicios. |
| A10 Mishandling of Exceptional Conditions | Ninguna señal suficiente en logs de borde | Un HTTP 500 no identifica causa interna ni demuestra mal manejo de excepciones. Se requieren logs/trazas y evidencia del comportamiento de la aplicación. |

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
