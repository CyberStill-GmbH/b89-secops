# Runbook · DLP de endpoints (Ferrispector)

Reglas 101110–101118 (`infra/wazuh/endpoint/rules/b89_endpoint_rules.xml`). Ferrispector detecta; no
bloquea, no mueve y no borra archivos. Los eventos traen el equipo, la regla, la extensión, el tamaño y la
huella SHA-256 del archivo; nunca la ruta ni el contenido.

## Flujo operativo

1. Ferrispector analiza exclusivamente las carpetas aprobadas y escribe eventos JSONL redactados.
2. El agente Wazuh los lleva al manager; las reglas locales 101110–101112 clasifican hallazgos y
   101113–101118 detectan errores de sincronización, escaneo y latido.
3. Wazuh Indexer conserva la alerta; la ingesta B89 la normaliza y la convierte en alerta de la cola
   del SOC. La prioridad de B89 y el nivel SIEM de Wazuh son campos distintos.
4. El analista revisa el detalle, decide si es real y registra conclusión, evidencia y acciones. La
   contención de una credencial o archivo se ejecuta en el servicio o equipo de origen y se registra
   en el expediente; Ferrispector no bloquea archivos.
5. Las reglas base de salud son señales de diagnóstico. La regla de frecuencia de cada clase crea
   aviso cuando la falla persiste; un fallo aislado no debe generar paging.

El latido del control plane se envía aparte cada 30 segundos, incluso mientras el motor revisa un
archivo grande. La consola considera conectado al agente si lo recibió en los últimos 120 segundos.
Un error puntual queda como señal de nivel 3 (101117) en el SIEM; diez errores en diez minutos del
mismo agente producen la alerta de nivel 7 (101118), que B89 promueve a la cola del SOC.

## Registrar una copia exacta

Abre **DLP de endpoints → Qué detecta → Documentos específicos → Registrar documento**.
Selecciona un archivo de hasta 25 MiB y guarda la política revisionada. El navegador calcula el
SHA-256 localmente y envía la huella al guardar. Comprueba que el equipo de prueba confirme la revisión
y genera el hallazgo 101112 en una carpeta vigilada con una copia sintética renombrada. Para registrar
una huella calculada por otro medio, pégala en el catálogo o impórtala desde texto.

## Triage de 10 minutos

1. Abre la alerta y mira «Por qué saltó»: qué tipo de dato se encontró y en qué equipo.
2. Abre **DLP de endpoints** y revisa si el equipo está «Protegido» y con la revisión vigente.
3. Contacta a la persona que usa el equipo y pídele que ubique el archivo por su huella SHA-256 (la consola la muestra en el detalle técnico).
4. Credencial real: rótala o revócala en el servicio de origen y revisa su uso reciente; luego borra el archivo.
5. Dato personal o documento protegido: confirma si ese equipo y esa carpeta pueden guardarlo; si no, muévelo a la ubicación aprobada.
6. Clasifica la alerta con la conclusión y una nota de lo que hiciste.

## 101110–101112 · Hallazgos

- 101110 (nivel 5): dato sensible de una regla avanzada (DNI, RUC, contraseñas en texto).
- 101111 (nivel 8): credencial reconocible (clave privada, token de GitHub, Slack, Google, Azure, OpenAI, AWS, base de datos).
- 101112 (nivel 10): copia exacta de un documento protegido por huella.

## 101113–101118 · Salud del agente

1. 101114 (sin política más de 5 minutos): revisa si el equipo fue revocado a propósito. Si no, comprueba la red del equipo y que la consola responda.
2. 101116 (muchos archivos sin revisar): revisa permisos de las carpetas aprobadas y archivos bloqueados por otro programa.
3. 101118 (latido sostenidamente fallido): compara la hora del último latido en DLP de endpoints con el estado del agente Wazuh; verifica DNS, TLS y conectividad HTTPS hacia la consola. Si el equipo fue revocado, la desconexión es esperada.

La consola muestra los conteos por regla y host. 101113, 101115 y 101117 son eventos diagnósticos de nivel 3;
101114, 101116 y 101118 son las alertas sostenidas que requieren atención. Un evento aislado no es una alerta
de caída confirmada.

## Integridad de archivos (FIM)

La tarjeta FIM de **DLP de endpoints** correlaciona las reglas estándar de Wazuh con los agentes enrolados:
550 (integridad modificada), 553 (archivo eliminado) y 554 (archivo agregado). Muestra el volumen por regla,
los cambios recientes, la ruta y SHA-256 reportados por syscheck, además de un enlace al monitor FIM nativo.
El periodo es el mismo que el selector de hallazgos (24 h, 7 o 30 días). Se consulta por ID de agente Wazuh;
si el enrolamiento no tiene ID, usa el nombre registrado. La consulta se limita a 200 equipos para mantener
un tiempo de respuesta estable y la pantalla señala si hay más equipos enrolados.

FIM no es lo mismo que Ferrispector: syscheck puede vigilar rutas que DLP no analiza. Revisa el cambio en FIM
y el contexto del equipo antes de concluir que el contenido del archivo fue expuesto; las alertas DLP no
incluyen ni envían el contenido.
