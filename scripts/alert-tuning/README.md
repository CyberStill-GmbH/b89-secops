# B89 · Candidato para staging

Paquete independiente del catálogo de producción. Usar las instrucciones siguientes para esta versión. No se aplicó en producción.

## Compatibilidad con main

- 101516 parte de L2 en el repositorio. L3 añade visibilidad y los controles de revisión L6 elevan la prioridad. Verificar que 101517 y 102013 sigan contando. Para GraphQL comprobar que exista security_action. Sin este dato no se infiere un bloqueo. En las campañas validar la mitigación de toda la serie antes de habilitar la reducción en producción.
- 101980 y 101981 alimentan la salud de múltiples proveedores. Mantener salud deshabilitado hasta migrar el correlador. El propietario opcional usa una dirección .invalid. Sustituir ambos patrones solo en la copia privada. Verificar que las excepciones M365 no oculten 100532 ni 100535.
- Probar 110010 con acción log, path /login y status 200 y 504 (L10), 110030 con allow y 200 (L12), y comprobar que FileDownloaded y los bots fuera de Search Engine Crawler conserven su alerta.

## Antes de instalar

1. Verificar la salud de las fuentes. Ejecutar consultas.http en Dev Tools. Ajustar los campos exactos según mapping. Confirmar Logpush, IP real, AWS, M365, Entra y entrega de correo L8. Los contadores de latidos sirven mientras se indexen. Para suprimirlos, medir la llegada en el receptor o en otro índice independiente y probar una interrupción por fuente.
2. En wazuh-logtest comprobar la fase 2 con eventos originales, sin el envoltorio del índice. Se asumieron cloudflare.* y office365.* sin data. Ajustar también same_field y list si difieren. Verificar que 102024 solo cubre bots verificados en la API y 91537 solo SharePoint. Ambas supresiones L0 quitan evidencia del índice. Confirmar también FileAccessedExtended, incluido en el XML de origen.
3. Desde esta carpeta, ejecutar `python3 -B pruebas.py` con Python 3.11+ y GNU grep PCRE2. Es un modelo local de coincidencias con prioridad por nivel. No ejecuta Wazuh, listas o ventanas temporales.
4. En el manager de staging ejecutar `sudo bash staging.sh`. Solo copia el XML base nuevo, respalda reglas, listas y configuración y valida antes y después. Revisa archivos en rutas estándar, incluso reglas inactivas. Confirmar orden de carga de padres antes del XML y revisar advertencias de reglas ignoradas o duplicadas. No instalar el adjunto original a la vez.

## Pruebas que condicionan el pase

Ejecutar /var/ossec/bin/wazuh-logtest en una sesión por serie con eventos originales de cada familia. Generar primero las secuencias que disparan los padres. Comparar con la línea base. Los umbrales cuentan coincidencias del padre, que puede ser ya una correlación.

- 102012, 102014 y 101516 con bloqueo o desafío según el plan pasan a L3. Confirmar semántica de desafíos en la fuente. Un desafío puede resolverse. Si hay resultados exitosos mezclados retirar esas variantes antes del pase. Sin acción se conserva el padre. Los controles 110040 a 110048 mantienen la severidad original ante mitigación con 2xx/5xx o acciones simultáneas. Cambia el ID, revisar correlaciones por SID. Confirmar prioridad de 110010 y 110030 sobre controles y de controles sobre L3. La respuesta de borde no demuestra acceso al origen.
- Alternar dos IP por fuente y familia. Verificar L4 al alcanzar 10/20/20 coincidencias en 600 s respectivamente, ausencia por debajo y fuera de ventana. Sin ignore global. Puede repetirse L4. Para una ficha por hora agrupar en portal por familia, fuente e IP durante 3600 s desde la primera alerta L4. No deduplicar escaladas. Confirmar 101517 con 15 sondeos en 120 s en horario aplicable, incluidos bloqueados. Si falla, retirar todo el bloque dependiente de 101516 y repetir. Verificar también P1 y sus insumos.
- Opcionales fuera del directorio de reglas. Habilitar salud solo con monitor independiente, propietario solo con Entra operativo y campos de propietario confirmados. Para cuentas y delegados requerir CDB aprobadas por separado por el responsable de M365. Cada lista se declara como elemento list de ruleset con la ruta indicada en el XML y claves usuario@dominio: en líneas individuales. Verificar alcance por buzón del padre 100533 antes de aprobar delegados. Probar autorizados y no autorizados y repetir validación tras cada cambio.
- Comparar 24 h de staging, verificar que no se pierdan P1, contención ni escaladas. Con aprobación del líder SOC repetir respaldo y validación en producción antes de reiniciar wazuh-manager. Vigilar 24 h. Para revertir mover solo XML nuevos fuera de rules, restaurar cambios de configuración y listas desde el respaldo si corresponde, validar y reiniciar. La meta de caída del 80 % requiere medición.

## Cola histórica

`python3 backlog.py exportacion.jsonl candidatos.jsonl` procesa una exportación unida al estado del portal. Ejemplo de formato sintético por línea

    {"_id":"ejemplo","_source":{"timestamp":"2026-12-01T10:00:00Z","rule":{"id":"102012","level":8},"data":{"cloudflare":{"http":{"security_action":"block","status":403}}}},"portal":{"id":"ejemplo","estado":"Nueva","prioridad":"P2","dueno":null}}

Usar una fila vigente y única por ID, confirmar correspondencia con el portal. Solo admite block inequívoco, exige estado 3xx/4xx para HTTP y permite firewall puro sin estado. Excluye desafíos para revisión manual, datos incompletos, dueños humanos y la última hora. No escribe en sistemas externos. Comparar conteo con OpenSearch, explicar diferencias y confirmar con CISO. Revalidar cada estado antes del piloto de 200, revisar 10 y luego lotes de 500 guardando los IDs, estados previos y motivos de cierre para poder revertirlos. No modificar índices. El portal requiere su contrato real de API.
