# RabbitDLP · Arquitectura de políticas por grupo de equipos

**Propuesta para implementación y revisión SOC · 11 de diciembre de 2026**  
Base inspeccionada: b89-secops, revisión `94ca3656`. El diseño cubre el control plane, la consola y la distribución de las capacidades que ya reconoce RabbitDLP.

## Resultado esperado

Una administradora crea «Finanzas», añade dos portátiles de prueba, habilita USB de solo lectura para ese grupo y publica. Antes de confirmar ve los dos equipos afectados. Después distingue cuál confirmó la directiva, cuál sigue pendiente y si Windows informó un conflicto. Un portátil de Ventas continúa con su configuración anterior. Desde cualquier ficha de equipo puede reconstruir por qué recibió esa política.

## Punto de partida comprobado

| Componente | Comportamiento actual | Cambio necesario |
|---|---|---|
| Persistencia | `DlpPolicy` tiene una fila por tenant. `DlpEndpoint` guarda identidad, versión de agente, última conexión, revisión aplicada y resultado USB. | Asociar equipos a un ámbito de política y mantener historial de publicaciones. |
| API de administración | Lectura, previsualización y escritura de política global. La escritura valida el documento y usa `expectedRevision`. | Reutilizar validaciones con el grupo como alcance explícito y calcular impacto sobre su flota. |
| Entrega | `GET agent/policy` autentica al agente y lee la política del tenant. Separa reglas extendidas por compatibilidad. El heartbeat y el acuse son operaciones distintas. | Resolver el documento desde el endpoint autenticado y vincular el acuse con la entrega correcta. |
| Agente | Ferrispector en Python compara revisión y versión para detectar cambios. El resultado USB contiene estados como conflicto o plataforma no aplicable. | Conservar el formato existente y probar cambios de grupo incluso cuando dos grupos tienen la misma revisión editorial. |
| Consola | Ya existen editor, previsualización, confirmación, inventario y hallazgos. El plan anterior proponía filtrar equipos por grupos Wazuh. | Añadir un ámbito editable y visible de extremo a extremo, desde el inventario hasta el acuse. |

Fuentes primarias: [modelo de datos](../platform/database/prisma/schema.prisma), [API y validadores](../apps/api/src/soc/dlp-policy.controller.ts), [previsualización](../apps/api/src/soc/dlp-policy-preview.ts), [agente](../infra/wazuh/endpoint/ferrispector/ferrispector.py), [consola](../wazuh/dashboard/plugins/b89_ops/public/components/dlp_view.tsx) y [plan de prevención](31-rabbitdlp-plan-prevencion.md).

## Alcance y resolución de política

**Un equipo pertenece a un único grupo de política DLP dentro del tenant.** Se propone esta cardinalidad para que dos administradores puedan anticipar el resultado de mover un equipo sin resolver prioridades entre grupos. Un grupo Wazuh puede servir para buscar y seleccionar equipos cuando se disponga de una asociación verificada. Los grupos y SIDs de Windows del control USB siguen identificando usuarios autorizados dentro de una política.

Cada tenant tiene una **política base** y un grupo permanente **Sin asignar** que la hereda. Un grupo nuevo hereda la base hasta su primera publicación. «Personalizar» copia la base publicada a un borrador. Publicar fija el documento completo para ese grupo. Los cambios posteriores de la base alcanzan solo a los grupos que la heredan. «Volver a heredar» muestra las diferencias y requiere publicar esa transición. La primera versión evita mezclas implícitas de listas de huellas, reglas o permisos USB.

| Operación | Resultado para los equipos |
|---|---|
| Editar borrador | Continúa vigente la última publicación. |
| Publicar una política propia | Todos los miembros reciben la política del grupo en su siguiente consulta. |
| Mover un equipo | Desde el commit le corresponde el documento vigente del destino. Si está desconectado conserva la última política local hasta sincronizar. |
| Enrolar | El token puede fijar un grupo del mismo tenant al emitirlo. En ausencia de grupo se usa Sin asignar. El agente no elige su grupo. |
| Archivar | Requiere grupo vacío y sin tokens vigentes vinculados. El historial permanece consultable. |
| Revertir | Publicar una copia de una versión anterior con una nueva revisión. La reversión se puede seguir por equipo. |

El editor admite los campos del contrato vigente: reglas habilitadas, huellas, cuarentena por coincidencia exacta y directiva USB con sus validaciones actuales. Las capacidades de bloqueo por canal y excepciones temporales del plan de prevención tienen su propio ciclo de implementación.

## Persistencia y concurrencia propuestas

| Registro | Identidad y contenido |
|---|---|
| Grupo DLP | Clave compuesta tenant/grupo, nombre único normalizado entre activos del tenant, descripción, modo heredado o propio, revisión y estado. |
| Miembro | FK compuesta tenant/grupo en el endpoint. Revisión de asignación independiente del heartbeat. Índice por tenant, grupo y estado. |
| Publicación | ID inmutable, tenant, ámbito base o grupo, revisión editorial, documento validado, hash canónico, fecha y actor. Puntero a publicación activa por ámbito. |
| Borrador | Grupo o base, documento, revisión del borrador, publicación de origen y autor. Control optimista en cada guardado. |
| Entrega por equipo | Endpoint, publicación resuelta, revisión numérica de entrega, última entrega y último acuse válido. Restricción única sobre tenant, endpoint y revisión de entrega. |

**La revisión que recibe el agente debe crecer por equipo.** En la consulta autenticada, resolver la asignación y la publicación en una transacción consistente. Bajo bloqueo del endpoint, reutilizar la revisión para la misma asignación y publicación. Si cambió alguna, emitir una revisión superior a la última emitida y aplicada. Mantener la versión y campos que esperan los clientes actuales. Un salto de Finanzas v12 a Ventas v2 debe desencadenar una nueva aplicación. Una repetición de la misma consulta devuelve la misma revisión.

Al recibir un acuse, verificar identidad, revisión emitida y asignación/publicación vigentes. Un acuse tardío se conserva como histórico sin marcar la nueva política como aplicada. Un acuse repetido es idempotente. Un heartbeat reciente solo prueba conectividad. La interfaz muestra por separado confirmación de política y resultado de cada control. Durante la transición se conservan los valores desconocidos de versión y plataforma.

Publicar valida contenido, autorización y revisiones de origen en la misma transacción que registra el cambio y la auditoría. El traslado comprueba la revisión de asignación de cada equipo y valida destino, tenant y estado activo. Para una selección explícita y acotada, aplicar el lote entero o devolver conflicto con los miembros desactualizados. Ante reintento con la misma clave de operación, devolver el resultado previo. Registrar actor, origen, destino, revisiones y conteos sin incorporar credenciales ni contenido de archivos.

## Contrato propuesto para la API

Rutas relativas al prefijo DLP existente. Aplicar el mismo control de sesión, autorización de lectura y `dlp.configure` que el controlador actual. El servidor deriva el tenant de la identidad autenticada y valida pertenencia en cada consulta.

| Interacción | Contrato propuesto |
|---|---|
| Inventario | `GET /groups` y `GET /endpoints?groupId=…` con paginación y conteos por estado. La ficha devuelve origen de política, publicación deseada, aplicada y última lectura. |
| Administrar grupo | `POST /groups`, `PATCH /groups/:id` para nombre, descripción y archivo con revisión esperada. |
| Preparar política | `GET /groups/:id/policy` devuelve modo, publicación y borrador. `PUT /groups/:id/policy/draft` guarda con revisión esperada. |
| Previsualizar y publicar | `POST /groups/:id/policy/preview` devuelve diferencias, alcance, incompatibilidades conocidas y versión del conjunto de miembros. `POST /groups/:id/policy/publish` comprueba estas versiones y la de la base cuando corresponda. Si cambió el alcance, devolver 409 y recalcular la vista previa. |
| Trasladar | `POST /groups/:id/members/preview` y `POST /groups/:id/members/move`. Enviar IDs explícitos y revisiones de asignación. Devolver política anterior y nueva, alcance confirmado y resultado. |
| Base y agentes | Mantener las rutas de base y los endpoints actuales de enrolamiento, lectura, heartbeat y acuse. Adaptar la escritura de base al mismo servicio de publicación. Previsualizar los grupos heredados afectados antes de confirmar desde la consola. |

Mostrar errores de validación junto al campo correspondiente. Un operador sin permiso de escritura puede consultar la política con su permiso de lectura. Una referencia de otro tenant debe seguir el tratamiento de recurso inaccesible del API.

## Diseño de la consola

**DLP de endpoints → Grupos y políticas** será la entrada. En la tabla: nombre, origen de política, número de equipos y equipos pendientes o con fallo. La fila abre un grupo; la búsqueda opera por nombre. «Crear grupo» pide nombre y descripción opcional. Si aún no hay equipos, la acción principal es «Añadir equipos». La política base tiene acceso propio, con el número de grupos que heredan.

**Ficha de grupo.** Encabezado estable con nombre, miembros y origen de la política. Pestañas «Equipos», «Política» e «Historial». En Equipos se filtra por plataforma, conexión y aplicación. En Política se reutiliza el editor existente con el grupo en el encabezado y el botón «Publicar en Finanzas». Mantener el borrador al recibir un conflicto y ofrecer revisar diferencias. En Historial se distinguen publicación, traslado y acuse por fecha y actor.

**Confirmaciones con alcance.** Al mover equipos mostrar origen → destino, diferencias materiales y lista seleccionada. Distinguir «seleccionar esta página» de cualquier acción sobre toda la flota. Al publicar mostrar controles que cambian, equipos afectados, desconectados y capacidades desconocidas. Tras el commit mostrar «Publicado · pendiente de confirmación» y acceso a los equipos pendientes. Ejemplo: «12 equipos · 8 confirmados · 3 pendientes · 1 con error». Conservar fecha de última actualización y expresar los estados con texto además de color.

**Accesibilidad y operación.** Poder completar creación, asignación, previsualización y publicación con teclado. Al cerrar la confirmación devolver el foco a la acción de origen. Anunciar conflictos y resultados a lectores de pantalla. En móvil mantener visibles grupo, control y estado antes de los detalles secundarios. Desde un hallazgo, enlazar al equipo y mostrar la política aplicada en el momento del evento cuando exista correlación verificable; identificar como desconocidas las alertas históricas sin esa evidencia.

## Implementación, migración y verificación

1. **Datos y compatibilidad.** Añadir tablas y claves compuestas. Crear Sin asignar por tenant. Copiar la política vigente a una publicación base preservando documento, versión y revisión. Para tenants sin fila materializar el mismo valor que hoy devuelve el resolver. Vincular equipos y sembrar el contador de entrega desde el máximo conocido. El backfill debe poder repetirse. Comparar documentos efectivos antiguos y nuevos antes de activar escrituras por grupo.
2. **API y entrega.** Implementar resolver, borradores, publicación, movimiento y auditoría en los almacenes de memoria y PostgreSQL. Probar edición concurrente, cambio de base durante una previsualización, traslado durante polling, reintentos y aislamiento entre tenants.
3. **Interfaz.** Implementar lista y ficha, adaptar editor y añadir selección de destino al enrolamiento. Verificar operador lector, administrador, grupo vacío, equipo revocado, conflicto y pérdida de conexión durante el guardado.
4. **Piloto.** Activar por tenant con equipos de ensayo. Validar en agentes instalados por plataforma y versión: política heredada, propia, traslado, desconexión y reconexión, USB no aplicable y acuse tardío. Registrar versiones, políticas redactadas y tiempos reales hasta el acuse.
5. **Reversión operativa.** Ante un fallo, detener publicaciones y movimientos. Mantener la resolución de políticas ya asignadas. Si se necesita restaurar la base en toda la flota, previsualizar y publicar el retorno a herencia, comprobar acuses y contabilizar desconectados antes de retirar el resolver. Volver directamente al lector global podría cambiar controles de equipos personalizados.

**Criterio de salida.** Con dos grupos y una base, publicar un cambio en uno debe afectar exclusivamente a sus miembros. El otro grupo conserva documento y revisión de entrega. Una edición de base alcanza solo los grupos heredados. Un traslado offline permanece pendiente hasta que el agente confirme la nueva entrega. Debe poder demostrarse cada resultado desde la consola, el registro de auditoría y al menos un agente real de cada plataforma declarada compatible.

**Decisiones para revisión de producto.** Se propone un grupo de política por equipo, herencia de documento completo y asignación explícita. Confirmar estos tres puntos antes de fijar las migraciones. La sincronización automática desde grupos Wazuh requeriría una regla de precedencia para equipos con membresía múltiple y un tratamiento del dato ausente; el modelo inicial permite añadirla como fuente de asignación más adelante.

## Estado de implementación · 11 de diciembre de 2026

Implementado sobre `main` (diseño de Codex, terminado por Claude). Las tres decisiones de producto quedan como se proponen: un grupo por equipo, herencia de documento completo y asignación explícita.

| Pieza | Dónde | Notas |
|---|---|---|
| Datos | `platform/database/prisma/migrations/20261211150000_dlp_groups` | Secuencia `dlp_generation` para la revisión de entrega, vista `dlp_effective_policy`, historial inmutable `dlp_group_publications` (trigger), huella de membresía `dlp_group_scope` y candado consultivo compartido por publicaciones y traslados. Migrar no cambia la revisión aplicada: ningún equipo reaplica nada. |
| API | `apps/api/src/soc/dlp-policy.controller.ts` | `GET/POST /dlp/groups`, `PUT /dlp/groups/:id` (renombrar o archivar), `POST /dlp/groups/move` (≤ 100, todo o nada), `GET /dlp/groups/:id/policy`, `POST …/policy/preview`, `PUT …/draft`, `PUT …/policy` (publicar o `inherit: true`), `GET …/publications/:generation`. Tope de 200 grupos por tenant. La clave de enrolamiento acepta `groupId`. Auditoría: `dlp.group.created/renamed/archived/members_moved/draft_saved/policy_published/policy_inherited`. |
| Agente | sin cambios | `GET agent/policy` resuelve la política efectiva del equipo; el acuse solo vale para la revisión vigente. |
| Consola | `public/components/dlp_groups.tsx` | Sección «Grupos» (lista con «Sin asignar», crear, renombrar, archivar, mover con confirmación de origen → destino), encabezado del grupo con estado de aplicación, borrador, historial y vuelta a la base, y confirmación de alcance antes de publicar. Grupo opcional al generar la clave en «Instalación». |

Mapa de políticas (11 de diciembre, segunda entrega): `GET /dlp/groups` devuelve qué incluye la base (`base`) y la política propia de cada grupo (`policy`: reglas activas, número de documentos sin las huellas, cuarentena y modo USB sin SIDs; `null` si hereda). La consola muestra en «Grupos» la columna «Qué incluye» y un mapa con los 11 controles de reglas, documentos, cuarentena y USB frente a cada grupo (los que heredan muestran la base). `POST /dlp/groups` acepta `policy` opcional: crear un grupo permite heredar la base o partir de la base o de otro grupo y elegir cada regla, conservar sus documentos, la cuarentena y el modo USB; se valida antes de crear y se publica en el acto (auditoría `dlp.group.policy_published`).

Página del grupo al estilo IAM (pedido de dirección, 11 de diciembre): al abrir un grupo se ven juntos sus equipos («Equipos del grupo»: estado de la política en cada uno, «Agregar equipos» desde cualquier otro grupo o «Sin asignar», «Quitar del grupo» que los devuelve a la base, siempre con confirmación) y todos sus controles para activar o desactivar y publicar. Crear un grupo permite elegir también sus equipos. Los miembros son equipos (no personas de Entra/AD) y cada grupo tiene sus propios controles (no políticas con nombre adjuntables): decisión del dueño.

Diferencias con la propuesta: un acuse tardío se rechaza (409) en lugar de guardarse como histórico; la ficha del equipo aún no enlaza la política vigente en el momento de cada hallazgo; la sincronización desde grupos Wazuh queda fuera, como se propuso.

Verificación: `node scripts/dlp/verify-groups-pglite.mjs` (12 comprobaciones sobre PostgreSQL 17 con todas las migraciones reales), `apps/api/test/dlp-groups.spec.ts` (criterio de salida en la API) y `public/components/dlp_groups.test.tsx`. Pendiente el piloto con agentes reales por plataforma (paso 4).
