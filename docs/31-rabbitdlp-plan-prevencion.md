# RabbitDLP · Evaluación y plan de implementación

Fecha de corte 2026-12-07. Alcance inicial propuesto: equipos Windows gestionados. La detección local actual también existe en macOS y Linux. Las capacidades nuevas se aceptan por sistema, canal y versión.

## Objetivo

Registrar un documento en **DLP de endpoints**, reconocer sus copias con otro nombre y detectar su contenido cuando se convierte de PDF a Word. Aplicar una política común a equipos gestionados, con prevención verificable en USB, carpetas compartidas de red y destinos de nube definidos. Ofrecer una excepción temporal que solo el administrador de plataforma pueda otorgar o revocar desde la consola, sin modificar la pertenencia del equipo a su grupo.

## Estado comprobado en el repositorio

- **Documento y renombrado.** El catálogo existente distribuye SHA-256 por tenant mediante políticas revisionadas y acuse del agente. Una copia con los mismos bytes conserva la huella al renombrarla. El flujo original importa hashes de texto. La selección local de un documento en la consola permite agregar su SHA-256 sin transferir el archivo al servidor. Los bytes cambian al convertir a otro formato.
- **PDF y Word.** Los agentes existentes comparan hashes y aplican reglas YARA-X a los archivos de carpetas aprobadas. Hace falta extraer y normalizar contenido con una versión de algoritmo común entre registro y agente. PDF escaneado, Word binario, archivos cifrados y documentos con pérdida de texto durante la conversión precisan tratamiento propio.
- **Posible DNI.** Existe una regla opcional que busca una etiqueta de DNI y ocho dígitos delimitados por palabra dentro del mismo archivo. El requisito nuevo pide identificar cualquier secuencia de exactamente ocho dígitos, incluso sin etiqueta, y bloquear la salida por los canales habilitados. Eso requiere un detector optativo de números, lectura del contenido descomprimido y evaluación de falsos positivos. El hecho de coincidir no valida una identidad.
- **USB, red y nube.** Ferrispector sondea archivos locales y emite hallazgos. Su capacidad de inspeccionar una carpeta local de OneDrive y la ingesta de auditoría de M365 no acreditan bloqueo. El repositorio no muestra un punto de control preventivo para estas transferencias.
- **Excepción y grupos.** El API enrola y revoca equipos individualmente. La política es común al tenant. El instalador de Windows puede elegir un grupo de Wazuh preexistente, pero ese dato no se presenta como grupo en la flota DLP. No hay una excepción temporal consumida por un punto de control.
- **Instalador Windows.** Ya existe el asistente Inno Setup, selección de carpetas, enrolamiento, diagnóstico, desinstalación y flujo de compilación para x64/ARM64. Se requiere evidencia de un EXE construido y del ciclo de instalación en hosts limpios. El certificado de firma corporativa es un requisito de distribución administrada.

Fuentes del repositorio: [agente y empaquetado](../infra/wazuh/endpoint/ferrispector/README.md), [reglas y límites](../infra/wazuh/endpoint/ferrispector/policy/README.md), [contrato API](../apps/api/src/soc/dlp-policy.controller.ts), [integración SharePoint y OneDrive](23-sharepoint-onedrive.md) y [runbook](detection-engineering/runbooks/dlp-endpoint.md).

## Entrega disponible en la rama

- La consola registra la huella SHA-256 de un archivo seleccionado. El registro queda en el borrador de
  política y se publica al guardar la revisión. La coincidencia exacta sigue funcionando con otro nombre.
- La política permite activar la detección de ocho dígitos ASCII en bytes visibles al escáner. La regla
  queda apagada por defecto. Los agentes anteriores siguen aplicando sus reglas y su acuse queda pendiente
  mientras la nueva regla esté activa. La extracción de celdas XLSX sigue en el alcance pendiente.
- El agente de Windows y el de Linux pueden cifrar un archivo sensible al llegar a un USB (en Windows, también a una
  carpeta de salida) y generar una alerta P1 (101133, o 101134 si no pudo). Está apagado por defecto y se activa por política desde la consola o
  con el instalador. Extrae texto de Office, ZIP y PDF. Falta probarlo con un USB físico.
  [Huecos y estado](33-rabbitdlp-huecos.md)
  [Runbook](detection-engineering/runbooks/dlp-endpoint.md)
- Hay reglas de correo de Exchange Online para Business Standard, Business Premium, E3 y E5. Sin desplegar.
  [Reglas de correo](../infra/m365/exchange-dlp/README.md)
- La consola registra un PDF o un Word con `POST /api/dlp/policy/text-fingerprint`. La huella la calcula
  `rabbitdlp-protect fingerprint`, el mismo comando que los equipos, y se publica en `fingerprintsTextV1`.
  La biblioteca Python de Ferrispector no se usa para registrar: Word y LibreOffice aún no coinciden en
  algunos PDF. La coincidencia alerta; no pone el archivo en cuarentena.
  [Contrato del extractor](../infra/wazuh/endpoint/ferrispector/document_fingerprint/README.md)
- La vista por grupos, la prevención y la excepción administrativa requieren las integraciones definidas
  abajo. El instalador gráfico existente está disponible como código. Validar el EXE requiere un compilador
  Inno Setup autorizado y un equipo Windows de pruebas.

## Sesiones y criterios de aceptación

### 1. Registro local de documentos y huella por contenido

- Mantener la huella exacta y el flujo de aprobación por revisión. Permitir elegir el documento en la consola. Validar tamaño, errores de lectura y duplicados. Guardar solo la huella por el flujo autorizado.
- Versionar y normalizar texto de PDF textual y DOCX con la misma implementación en registro e inspección. Hacer explícitos los estados de análisis incompleto y formato no admitido. No distribuir el contenido ni la coincidencia en claro: desde 1.4.2 el evento lleva ruta, nombre, línea y un extracto enmascarado (decisión del dueño, docs/33). Tratar las huellas como metadatos sensibles y auditables.
- Probar original y copia renombrada, PDF y DOCX equivalentes con texto sintético, documento diferente, formato fuera de alcance y entrada inválida. Verificar despliegue mixto con agentes antiguos. La aceptación integral exige registrar en consola, aplicar una revisión, inspeccionar las copias y confirmar el hallazgo en Wazuh con el identificador correcto.

### 2. Regla de ocho dígitos y agrupación de flota

La propuesta posterior amplía el filtro de inventario a un alcance editable de política. [Arquitectura de políticas por grupo](32-rabbitdlp-politicas-por-grupo.md)

- Crear una regla optativa separada de la regla contextual existente. Evaluar texto y celdas de XLSX, incluyendo valores con cero inicial cuando el formato visible lo preserve. Definir en la política cómo se tratan valores numéricos, cadenas y límites entre celdas.
- Probar ocho dígitos, con y sin etiqueta, secuencias de siete y nueve, fórmulas, números con formato y documentos benignos. Acordar con Privacidad el umbral de falsos positivos antes de aplicar bloqueo. Mantener la regla apagada por defecto.
- Resolver grupos por identidad verificada del agente Wazuh y respetar la visibilidad de los equipos. Mostrar un estado explícito si falta el dato, permitir ver equipos sin grupo y especificar cómo se muestran membresías múltiples. El alcance de la política global no depende de estos filtros.
- Dependencia del diseño actual: el BFF valida `dlp.read` y el tenant de los endpoints. El plugin lee
  `wazuh-monitoring-*` bajo la identidad Wazuh, pero los documentos de ese índice carecen de tenant.
  Derivar en servidor el inventario autorizado y confirmar segregación por tenant/manager antes
  de enriquecerlo. La concordancia de ID y hostname reduce errores de asociación.

### 3. Prevención por canal y versión

- **USB.** Piloto en Windows gestionado con control que pueda denegar la copia antes de que el destino reciba el documento. Verificar archivo protegido y benigno, operación por Explorador y aplicaciones de la matriz, dispositivo autorizado y ejecución fuera de línea.
- **Red.** Delimitar el piloto a recursos compartidos SMB y unidades mapeadas. Verificar acceso y copias por rutas UNC y unidades mapeadas. La cobertura de red general exige identificar protocolos y aplicaciones adicionales.
- **Nube.** Acordar destinos, navegadores soportados, OneDrive sincronizado y cargas por web como operaciones distintas. Verificar cada ruta con su control y evidencia del proveedor. Evaluar de forma independiente correo, portapapeles, impresión y demás canales solicitados.
- Evaluar Microsoft Purview Endpoint DLP como opción de prevención gestionada para USB, SMB y dominios restringidos. Verificar en un tenant de pruebas licencia, onboarding de dispositivos, cobertura por cliente, clasificación compatible con el catálogo y capacidades soportadas para excepciones. Un modo de anulación iniciado por el usuario no satisface la excepción administrada de B89. Si el proveedor no garantiza ese requisito, evaluar un componente de enforcement cuyo contrato sí haga cumplir el vencimiento local.
- Validar por canal que el intento se deniega, que el destino queda sin datos y que el evento distingue detección, bloqueo y permiso de excepción. Ejecutar pruebas en auditoría y luego piloto de bloqueo con rollback por canal.

Referencias del proveedor: [actividades Endpoint DLP](https://learn.microsoft.com/en-us/purview/endpoint-dlp-learn-about), [acciones de política](https://learn.microsoft.com/en-us/purview/dlp-policy-reference) y [huellas de documentos](https://learn.microsoft.com/en-us/purview/document-fingerprinting).

### 4. Excepción temporal administrada

- Autorizar solo el rol servidor `b89.platform.admin`. Aplicar protección CSRF y autenticación reciente. Confirmar el administrador objetivo si el negocio requiere designar una única cuenta entre varios administradores.
- Autorizar por equipo, documento o regla, canal y justificación. Cinco minutos como valor inicial propuesto. Guardar identificador, actor, inicio, fin y revocación. Conservar política y membresía del equipo vigentes durante toda la operación. Evitar excepciones globales y datos del documento en el registro de auditoría.
- Activar el contador tras confirmación del punto de control, con un plazo de entrega separado que evita solicitudes pendientes indefinidas. Mostrar estados pendiente, activa, vencida, revocada y fallida. Medir por canal la propagación de revocación. Mantener la política habitual si no existe una autorización aplicable y vigente.
- Probar denegación para líder SOC y demás roles, aislamiento entre tenants, reinicio y desconexión durante una ventana, solicitud duplicada, expiración, revocación, y que otro equipo, canal o archivo sigue bloqueado. Aceptar solo si una transferencia sintética se permite en la ventana y se deniega al vencerla sin cambiar de grupo.

### 5. Instalador y liberación

- Compilar los instaladores y capturar versión, SHA del repo, hash del binario y resultado de firma. Probar instalación sin Wazuh y con Wazuh existente, enrolamiento, reinicio, rollback por fallo y desinstalación. Revisar diagnóstico y confirmar que las credenciales no aparecen en comandos, logs o eventos.
- Preparar hosts gestionados Windows x64 y ARM64 y una cuenta con rol de líder SOC y otra de admin, USB de prueba, recurso SMB y tenant de M365 de laboratorio autorizado. Utilizar solo información sintética. Registrar por caso la versión, canal, decisión, evento y resultado observado en el destino.
- Pasar primero las pruebas automatizadas de política/contrato, UI y extracción. La salida a producción requiere pruebas reales de cada canal y matriz de excepciones, aceptación de Privacidad, resultados del piloto y rollback verificado.

## Sincronización con Ferrispector `e9e36907` (1.5.2, 2026-12-21)

- Tomado de `origin/rabbitdlp/consolidate`: PR #2 (reglas validadas Luhn, RUC y ID de clave AWS en
  `policy/validated-identifiers.yar`, solo con Ferrispector CLI), PR #3 (`rabbitdlp-protect fingerprint`
  text-v1), PR #6 (EDM, shingling y negativa de OCR, apagados por defecto y sin conexión al agente) y la
  corrección `cd8e0b8f` de `Set-PrivateAcl`. PR #1 (ADR y requisitos) se cita desde Ferrispector.
- Pendiente: los paquetes que construye `apps/api/Dockerfile` usan YARA-X CLI 1.25.0, así que no compilan
  las reglas validadas. Para ofrecerlas hay que compilar `yr` del fork y pasarlo con `RABBITDLP_ENGINE_DIR`,
  y que la API las ofrezca en `extendedEnabledRuleIds` con aprobación de Privacidad. Si la consola activa
  una regla que el paquete no trae, el agente sigue con el resto y la informa en `unavailableRuleIds`.
- Sin cambios para B89: IDs de detector, huella HMAC, deduplicación por archivo, `.env` sin alerta,
  alcance, salida, cuarentena y contención.
- Segunda pasada (Ferrispector `main` `f9c757cf`): entra el cableado text-v1 del agente (PR #4, inactivo
  mientras la API no envíe `fingerprintsTextV1`), canales de actualización (PR #16, `stable`), formatos MDM
  (PR #19, herramientas fuera del paquete) y OCR con Tesseract (PR #23, apagado). No se distribuyen el
  complemento de Outlook (PR #8), el minifiltro de Windows (PR #13) ni el agente Rust unificado (PR #7).
- **Rango de reglas Wazuh (2026-12-23).** El DLP tiene un segundo rango, 102200–102249 (`detections/catalog.yaml`).
  Tercera pasada (Ferrispector `main` `c38ac2dd`): se fusionaron los PRs #9, #11, #14, #15, #17, #18 y #20 con sus reglas
  renumeradas a 102200–102225 (navegador 102200–102202, Linux fanotify/USBGuard 102203–102205, macOS Endpoint Security
  102206–102209, SMB 102210–102213, excepciones firmadas 102214–102217, recuperación y rotación de llaves 102218–102221,
  ICAP/milter 102222–102225). Las 26 reglas se cargan en `b89_endpoint_rules.xml`; los paquetes llevan `linux_prewrite.py`,
  `macos_prewrite.py`, `smb_session.py`, `managed_exceptions.py` y la rotación de llaves de `rabbitdlp-protect`, todos
  inactivos por defecto (modo `audit` u opt-in). La extensión del navegador y la pasarela ICAP/milter no van en los paquetes.
  Sigue pendiente: upstream mantiene text-v1 (101130), Outlook (101131–101134) y el minifiltro (101135–101139) en IDs que en
  B89 significan salida, portapapeles y USB (`dlp-dedupe.ts`, `DLP_EGRESS_RULE_IDS`). Para activarlos hay que moverlos a
  102226–102249. Hasta entonces un hallazgo `B89_DLP_TEXT_FINGERPRINT` cae en la regla genérica 101110.

## Una alerta por archivo con secretos nuevos (N22, 2026-12-21)

Sustituye la regla «una alerta por secreto» de abajo en lo que dice de alertas en reposo:

- Conocidos durables: `dlp_known_secrets` (migración `20261221120000_dlp_known_secrets`) guarda la
  clave opaca `dlp-secret:<hash>` de cada secreto del equipo; se rellena con las alertas DLP ya
  existentes para que el despliegue no repita alertas. El reclamo es atómico (`INSERT … ON CONFLICT DO
  NOTHING RETURNING`) y se deshace si la alerta no se pudo guardar.
- Un hallazgo en reposo alerta solo si trae al menos un secreto que el equipo no conocía. Una alerta por
  archivo y regla Wazuh (clave `dlp-file:`); otro evento del mismo archivo en la hora se suma a ella.
- `.env`, `.env.*` y `*.env`: inventario sin alerta en reposo; no vuelven conocido el secreto.
- La salida sigue igual: alerta siempre.
- Agentes 1.5.1 ya instalados: sin cambios en el equipo. El servidor agrupa por archivo y deduplica.

## Una alerta por secreto (1.5.1)

- El agente envía la huella HMAC de cada valor encontrado (`secret_fingerprints`); la clave HMAC es
  de la instalación, así que la huella no permite recuperar el valor ni compararlo entre equipos.
- B89 crea una sola alerta por secreto distinto y equipo, aunque aparezca en otros archivos o en
  cada reescaneo; un archivo con un secreto nuevo sí alerta. Los repetidos siguen en Wazuh y en
  «Secretos encontrados» (nombre, ruta, detector, extracto enmascarado, primera y última vez).
- La salida del equipo (USB, nube, portapapeles, cifrado al salir) alerta siempre; solo se descarta
  la repetición exacta del mismo secreto por el mismo canal dentro de una hora.
- Agentes < 1.5.1 sin huella: una alerta por detector y archivo.
