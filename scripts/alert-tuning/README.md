# B89 · Candidato para staging

Paquete independiente del catálogo de producción. Usar las instrucciones siguientes para esta versión. No se aplicó en producción.

## Compatibilidad con main

- 101516 y sus correlaciones 101517 y 102013 conservan el comportamiento vigente. En Wazuh 4.14.8, cuando 110031 sustituye a 101516, ambos correladores dejan de contar los sondeos bloqueados. La reducción y la escalada de esa familia quedan pendientes hasta preservar las dos correlaciones.
- 101980 y 101981 alimentan la salud de múltiples proveedores. Mantener salud deshabilitado hasta migrar el correlador. El propietario opcional usa una dirección .invalid. Sustituir ambos patrones solo en la copia privada. Verificar que las excepciones M365 no oculten 100532 ni 100535.
- Probar 110010 con acción log, path /login y status 200 y 504 (L10) y comprobar que FileDownloaded y los bots fuera de Search Engine Crawler conserven su alerta.

## Antes de instalar

1. Verificar la salud de las fuentes. Ejecutar consultas.http en Dev Tools. Ajustar los campos exactos según mapping. Confirmar Logpush, IP real, AWS, M365, Entra y entrega de correo L8. Los contadores de latidos sirven mientras se indexen. Para suprimirlos, medir la llegada en el receptor o en otro índice independiente y probar una interrupción por fuente.
2. En wazuh-logtest comprobar la fase 2 con eventos originales, sin el envoltorio del índice. Se asumieron cloudflare.* y office365.* sin data. Ajustar también same_field y list si difieren. Verificar que 102024 solo cubre bots verificados en la API y 91537 solo SharePoint. Las dos reglas de nivel 0 están en `opcionales/reduccion_indice.xml`. Ambas quitan evidencia del índice y requieren validar sus fuentes y campos antes de activarlas. Confirmar también FileAccessedExtended, incluido en el XML de origen.
3. Desde esta carpeta, ejecutar `python3 -B pruebas.py` con Python 3.11+ y GNU grep PCRE2. Es un modelo local de coincidencias con prioridad por nivel. No ejecuta Wazuh, listas o ventanas temporales.
4. En el manager de staging ejecutar `sudo bash staging.sh`. Solo copia el XML base de Cloudflare, respalda reglas, listas y configuración y valida antes y después. Revisa archivos en rutas estándar, incluso reglas inactivas. Confirmar orden de carga de padres antes del XML y revisar advertencias de reglas ignoradas o duplicadas. No instalar el adjunto original a la vez.

## Pruebas que condicionan el pase

Ejecutar /var/ossec/bin/wazuh-logtest en una sesión por serie con eventos originales de cada familia. Generar primero las secuencias que disparan los padres. Comparar con la línea base. Los umbrales cuentan coincidencias del padre, que puede ser ya una correlación.

- 102012 y 102014 pasan a L3 ante acción explícita `block` y estado HTTP de borde 3xx/4xx. Un desafío, una acción ausente o un estado HTTP ausente conservan el padre. Los controles de revisión conservan el nivel para 2xx/5xx con mitigación o acciones simultáneas. Confirmar la prioridad de 110010 en la escalada y revisar correlaciones por SID.
- Los agregados L4 quedan pendientes. En Wazuh 4.14.8, 110023 no disparó con 26 resultados 110021 por IP en una serie de dos IP. La aceptación de una implementación posterior requiere validar cada IP por separado y los límites de la ventana. Comprobar que siguen disparando 101517 (Logpush) y 102013 (GraphQL) con series que incluyen sondeos bloqueados, además de P1 y sus insumos.
- Opcionales fuera del directorio de reglas. Habilitar salud solo con monitor independiente, propietario solo con Entra operativo y campos de propietario confirmados. Para cuentas y delegados requerir CDB aprobadas por separado por el responsable de M365. Cada lista se declara como elemento list de ruleset con la ruta indicada en el XML y claves usuario@dominio: en líneas individuales. Verificar alcance por buzón del padre 100533 antes de aprobar delegados. Probar autorizados y no autorizados y repetir validación tras cada cambio.
- Comparar 24 h de staging, verificar que no se pierdan P1, contención ni escaladas. Con aprobación del líder SOC repetir respaldo y validación en producción antes de reiniciar wazuh-manager. Vigilar 24 h. Para revertir mover solo XML nuevos fuera de rules, restaurar cambios de configuración y listas desde el respaldo si corresponde, validar y reiniciar. La meta de caída del 80 % requiere medición.

## Cola histórica

`python3 backlog.py exportacion.jsonl candidatos.jsonl` procesa una exportación unida al estado del portal. Ejemplo de formato sintético por línea

    {"_id":"ejemplo","_source":{"timestamp":"2026-12-01T10:00:00Z","rule":{"id":"102012","level":8},"data":{"cloudflare":{"http":{"security_action":"block","status":403}}}},"portal":{"id":"ejemplo","estado":"Nueva","prioridad":"P2","dueno":null}}

Usar una fila vigente y única por ID, confirmar correspondencia con el portal. Solo admite block inequívoco, exige estado de borde 3xx/4xx para HTTP, admite estado de origen 0 (sin respuesta HTTP de origen) y permite firewall puro sin estado. Excluye desafíos para revisión manual, datos incompletos, dueños humanos y la última hora. No escribe en sistemas externos. Comparar conteo con OpenSearch, explicar diferencias y confirmar con CISO. Revalidar cada estado antes del piloto de 200, revisar 10 y luego lotes de 500 guardando los IDs, estados previos y motivos de cierre para poder revertirlos. No modificar índices. El portal requiere su contrato real de API.
