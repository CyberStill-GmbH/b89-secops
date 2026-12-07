# Detección y respuesta de RabbitDLP

**Base técnica** · B89 SecOps, revisión `8f12cc81`. Este capítulo sirve al analista que recibe un hallazgo, al propietario de la información y al ingeniero que promueve una política. Un hallazgo acredita que el agente leyó bytes compatibles con una regla en una carpeta autorizada. Para declarar un incidente de exposición se necesita contexto de negocio. Para afirmar que hubo una transferencia se necesita evidencia del canal utilizado.

## Recorrido de un archivo

1. Plataforma fija las carpetas autorizadas al instalar. El agente Windows usa PowerShell para vigilar y reconciliar archivos. Linux y macOS usan un recorrido periódico en Python. Los tres consultan la política del servidor en modo administrado. Comprobar revisión aplicada, última conexión y alcance local antes de interpretar el silencio.
2. El agente calcula el SHA-256 y compara el archivo con el catálogo aprobado. Ejecuta YARA-X sobre los bytes legibles y filtra los resultados por los identificadores habilitados. Un archivo puede generar varias coincidencias. El caché local evita repetir análisis de archivos con la misma firma de metadatos.
3. El agente escribe eventos JSONL con `integration=b89_ferrispector`. Wazuh recoge el log, decodifica el JSON y aplica las reglas de endpoint. La consola consulta los hallazgos indexados. El latido y el acuse de política viajan por la API de B89 en un circuito distinto. Probar ambos circuitos al dar de alta un equipo.
4. Solo una huella exacta incluida en el catálogo y la opción de cuarentena habilitada autorizan al agente a intentar mover el archivo. Un resultado YARA genera una alerta. El control USB usa otra política y otro mecanismo, Microsoft Defender Device Control en Windows. Para acreditar una denegación concreta se necesita el evento de Defender o una prueba física controlada.

La cobertura alcanza archivos en reposo dentro de las raíces configuradas. No se acredita inspección de correo, red, impresión o portapapeles ni extracción general de texto de archivos cifrados, comprimidos o imágenes. Una extensión encontrada en el SIEM tampoco certifica que el agente pueda interpretar el formato. [Agente Windows](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/infra/wazuh/endpoint/ferrispector/ferrispector.ps1) · [Agente macOS/Linux](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/infra/wazuh/endpoint/ferrispector/ferrispector.py)

## Catálogo y severidad

| Señal | Activación inicial | Regla Wazuh y nivel | Decisión de triage |
|---|---|---|---|
| Cabecera PEM de clave privada, tokens GitHub y Slack, claves Google, Azure Storage y OpenAI | Seis reglas habilitadas | 101111 · 8 | Confirmar servicio, propietario, legitimidad del almacenamiento y vigencia por canal autorizado. Una cabecera PEM también puede aparecer en material didáctico. |
| Par de claves AWS y URI de base de datos con contraseña | Dos reglas opcionales | 101111 · 8 | Confirmar que los campos pertenecen a la misma credencial y revisar uso reciente si se confirma exposición. |
| Asignación genérica de credencial, DNI y RUC de Perú | Tres reglas opcionales | 101110 · 5 | Pedir validación del custodio. En estas reglas, etiqueta y valor pueden aparecer en puntos diferentes del archivo. El clasificador no valida la identidad de una persona. |
| Documento aprobado por huella exacta | Catálogo inicialmente vacío | 101112 · 10 | Identificar propietario y política de ubicación. Al cambiar un byte cambia la huella. Revisar el resultado de cuarentena si corresponde. |
| Fallo al consultar o confirmar la política | Evento de salud | 101113 · 3, escalado 101114 · 7 | El XML configura 10 eventos en 600 s con igual `agent.id`. Investigar credencial, red o API. Un endpoint apagado puede permanecer en silencio. |
| Fallo de lectura o del motor | Evento de salud | 101115 · 3, escalado 101116 · 6 | El XML configura 20 eventos en 900 s con igual `agent.id`. Inspeccionar código de error, permisos y disponibilidad local. |

La regla 101110 también es la regla padre para cualquier evento `match` de esta integración. Un identificador nuevo requiere revisar su clasificación y añadir pruebas. Validar en Wazuh real cómo se agrupan los eventos del mismo agente antes de usar los umbrales para guardias o indicadores. [Catálogo YARA](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/infra/wazuh/endpoint/ferrispector/policy/starter-credentials.yar) · [Reglas del manager](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/infra/wazuh/endpoint/rules/b89_endpoint_rules.xml)

## Triage y custodia de evidencia

1. **Identificar.** Anotar hora UTC, referencia de alerta, identificador de agente, regla Wazuh, regla YARA, revisión consultada y SHA-256 según disponibilidad. Diferenciar la hora de observación del endpoint y la de alerta del manager. Comprobar si varias alertas corresponden al mismo archivo y si la copia aparece en más de un equipo.
2. **Interpretar.** Pedir al custodio si el tipo de dato está autorizado en esa ubicación. Cuando haga falta la ruta, el administrador la verifica localmente bajo autorización. En el caso registrar solo la conclusión y la referencia de verificación. Una credencial se valida mediante su propietario y registros del servicio, sin probar el valor encontrado.
3. **Responder.** Para una credencial confirmada, el responsable del servicio ejecuta su procedimiento de rotación y revisa accesos. Para datos personales, el custodio acuerda almacenamiento y tratamiento con el responsable de privacidad. Para una huella exacta, consultar `quarantine_status`, `quarantine_id` y `action_code` en el evento cuando estén presentes. La consulta resumida del panel omite esos campos en esta revisión. Si faltan, verificar el inventario protegido local con el administrador y consignar «acción sin confirmar».
4. **Cerrar.** Registrar disposición (exposición confirmada, almacenamiento permitido, falso positivo o evidencia insuficiente), propietario, fechas y próxima comprobación. Si se autoriza restaurar, resolver primero la política que causó la cuarentena, comprobar el hash, un destino disponible y el resultado de la siguiente exploración. Conservar el ID del objeto y el resultado redactado.

El JSONL de hallazgos contiene equipo, hora, regla, extensión, tamaño, SHA-256 de archivo y de política. El índice y los tickets pueden revelar la presencia de un documento conocido por su huella. Limitar acceso a cada rol, acordar con el custodio el plazo de retención por almacén y verificar su vencimiento antes de ampliar el piloto. El estado local puede incluir rutas y la cuarentena conserva tanto el objeto como metadatos para restaurarlo. Excluir estos archivos, las claves de inscripción y las coincidencias textuales de exportaciones de soporte. [Consulta del panel](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/common/dlp_findings.ts) · [Procedimiento de respuesta y restauración](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/docs/detection-engineering/runbooks/dlp-endpoint.md)

## Pruebas de aceptación

| Escenario con material sintético | Resultado exigido para el piloto |
|---|---|
| Positivo y negativo por regla habilitada | En la raíz aprobada, el positivo llega al SOC con la regla esperada y el negativo completa el análisis sin coincidencias. Para DNI/RUC incluir formularios válidos de prueba, números aislados y etiquetas distantes. |
| Límites y alcance | Revisar un archivo interior y un testigo exterior, un enlace y un archivo ilegible. Registrar archivos legibles, omitidos y con error por sistema. Una ausencia de alerta por sí sola no acredita que un negativo se haya leído. |
| Huella aprobada | Probar el original sintético y una variante de un byte. Con cuarentena apagada, el original permanece. Con cuarentena encendida, cotejar el ID, la desaparición del original y el hash tras restaurar. Comprobar rechazo de sobrescritura. |
| Salud del agente | En laboratorio, simular indisponibilidad del plano de control y un error de lectura. En el manager probar 101113–101116 con una sesión temporal por agente y con dos agentes intercalados. Registrar regla final, ventanas y recuperación. |
| Privacidad | Usar nombre y contenido sintéticos reconocibles. Inspeccionar JSONL, alerta Wazuh, panel y exportación del caso. Admitir solo campos aprobados. Verificar por separado permisos sobre caché y cuarentena locales. |
| Renovación de política | Cambiar reglas en un entorno de prueba aislado, observar el acuse y el reanálisis de un archivo preexistente. Reiniciar el servicio y repetir con conectividad intermitente. Registrar duplicados, omisiones y tiempo hasta el hallazgo en cada plataforma. |

**Comprobación local ejecutada** · En la revisión indicada, desde la raíz, `python infra/wazuh/endpoint/tests/validate-dlp-fixtures.py` devolvió `PASS: 7 synthetic Ferrispector cases reach the expected DLP rule`. El programa compara campos de JSON sintético con el XML e incluye dos negativos. Quedan por acreditar la ejecución del motor sobre archivos, los umbrales en Wazuh, la recepción real y los efectos en cada sistema. Registrar SHA del código, digest del instalador, plataforma, revisión de política, tiempos, alerta y resultado redactado por escenario. [Validador y fixtures](https://github.com/CyberStill-GmbH/b89-secops/tree/8f12cc81/infra/wazuh/endpoint/tests)

## Mejoras de ingeniería de detección

| Orden | Entrega y responsable propuesto | Criterio de cierre |
|---|---|---|
| 1 · Antes del piloto | Detección y custodios preparan un corpus versionado por regla con positivos, documentos permitidos y negativos difíciles. Mantener DNI/RUC desactivados hasta aprobar finalidad, carpetas y revisión de falsos positivos. | Publicar matriz esperado/observado por regla y SO. Ante una regresión bloquear promoción e identificar la última revisión aceptada. |
| 2 · Antes de habilitar acciones | SOC y Plataforma enlazan la decisión de cuarentena con el resultado del endpoint en la ficha de investigación. | Un operador distingue deshabilitada, ejecutada, fallida y sin evidencia. Puede verificar un caso restaurado con el ID local y la huella. |
| 3 · Durante el piloto | Detección revisa por regla positivos confirmados, falsos positivos, permitidos y pendientes. Medir precisión sobre positivos/falsos positivos adjudicados y cobertura sobre positivos conocidos del corpus. Publicar denominadores y ventana. | Una regla que supere el ruido aceptado por el SOC vuelve a observación. Probar cada ajuste frente a todos los casos previos. Las excepciones propuestas deben tener ámbito, dueño y caducidad. |
| 4 · Antes de ampliar | Plataforma instrumenta duración de escaneo, carpetas inaccesibles, archivos examinados, omitidos y fallidos, retraso hasta el SIEM y latidos durante archivos grandes. | Mostrar cobertura desconocida ante pérdida de telemetría y poder localizar qué tramo falló usando contadores agregados sin rutas. Medir percentiles y acordar límites por clase de equipo con el piloto. |
| 5 · Siguiente revisión | Detección evalúa proximidad real etiqueta-valor y validación estructural en reglas avanzadas. Versionar cambios y conservar el procedimiento para restablecer la política previa. | Comparar antes/después sobre el mismo corpus, revisar los casos perdidos con el custodio y registrar el voto de promoción del SOC. |
