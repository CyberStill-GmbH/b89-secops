# RabbitDLP en la consola de B89

**Decisión de diseño.** La primera pantalla debe permitir que el analista identifique un hallazgo que requiere atención, el equipo afectado y la siguiente acción. El administrador necesita además conectar equipos, publicar políticas y verificar su aplicación. Cada afirmación en pantalla debe señalar qué observó B89 y cuándo.

## Qué existe

La referencia de producto es el plugin Wazuh Dashboard en `8f12cc81`, accesible desde `/app/b89-dlp` bajo la ruta base del Dashboard. Incluye un resumen de flota, equipos ordenados por necesidad de atención, consulta de hallazgos, publicación de política, descargas y asistente de conexión. El checkout de documentación en `c6cdfef1` contiene una variante local anterior de la pantalla. Para reproducir los contratos y las pruebas de este capítulo se debe usar la referencia de producto. La revisión cubrió código y pruebas locales. [Pantalla en la revisión estudiada](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/public/components/dlp_view.tsx)

| Tarea | Contrato observado | Qué puede concluir el operador |
| --- | --- | --- |
| Consultar política y equipos | El cliente consulta `GET /dlp/policy` y `GET /dlp/endpoints`. La pantalla requiere `dlp.read`. | La revisión publicada, la confirmada por cada agente y el último contacto describen la sincronización. La cobertura de escaneo requiere evidencia aparte. |
| Investigar hallazgos | El servidor del plugin consulta el SIEM con la identidad del usuario. Admite 24 h, 7 días y 30 días. Usa 101110–101112 para hallazgos y 101114/101116 para problemas del agente. | El total corresponde a eventos del periodo. Una copia escaneada varias veces puede contribuir varios eventos. El acceso a la flota y la lectura del SIEM tienen permisos diferenciados. |
| Cambiar política | `PUT /dlp/policy` incluye `expectedRevision`, reglas, huellas, opción de cuarentena y política USB. El administrador tiene `dlp.configure`. | Guardar confirma la publicación. El progreso cuenta cuántos equipos con credencial vigente han confirmado la revisión. |
| Registrar por contenido | `POST /api/dlp/policy/text-fingerprint` recibe el PDF o el Word en `application/octet-stream` (hasta 8 MiB). Exige `dlp.configure`, CSRF y sesión reciente. La respuesta es `text-v1:` más 64 hex, calculada por `rabbitdlp-protect fingerprint`. Guardar la política envía `fingerprintsTextV1` (también `[]`). Si el cliente omite el campo, el servidor conserva el catálogo ya publicado. | El archivo no se guarda. La coincidencia en el equipo alerta y no mueve el archivo a cuarentena. Un cliente anterior que no envía el campo no borra el catálogo. |
| Conectar o revocar | Descarga por plataforma y arquitectura, emisión de clave de uso único, consulta de estado de alta, cancelación de la clave y revocación del equipo. | «Descargado», «Conectado» y «Revisión aplicada» tienen evidencias distintas. Revocar la credencial corta la sincronización futura y el escaneo local puede continuar. |

**Contratos añadidos para «Política al día», cobertura y cambios seguros.** La API ya ofrece los datos de las mejoras P0 y P1 de este capítulo. La pantalla todavía no los usa.

| Contrato | Qué devuelve | Qué permite afirmar |
| --- | --- | --- |
| `GET /dlp/endpoints` → `items[].lastScan` | `null` hasta el primer resumen. Después: `source: endpoint-agent`, `reportedAt` (hora del servidor), `startedAt`, `completedAt`, `durationMs`, `trigger`, `policyRevision` usada, `coverage` (`complete`, `partial`, `none`), carpetas configuradas e inaccesibles, subcarpetas ilegibles, archivos revisados, omitidos por motivo, fallidos y aciertos de caché, y `storage` (`ok`, `degraded`, `unknown` con su código). | Que el equipo completó un ciclo y con qué cobertura. Es independiente de `status`, `currentRevision` y `lastSeenAt`. Un equipo puede figurar con la política al día y cobertura parcial. |
| `PUT /dlp/policy` con `expectedRevision` desactualizada | 409 `STATE_CONFLICT` con `publishedRevision` y `published`, la política vigente completa. | El cliente conserva el borrador, muestra lo publicado y reintenta con `expectedRevision = publishedRevision`. |
| `POST /dlp/policy/preview` (`dlp.configure`, CSRF, sin sesión reciente) | Diferencias con la publicada: reglas activadas y desactivadas, huellas añadidas y retiradas (conteo y hasta 100 por sentido), cuarentena, USB, `operations` y `requiresImpactReview`. Alcance: equipos inscritos, los que la recibirán, en línea y sin conexión, distribución de la última revisión confirmada. Recuperación: `republish-previous-values` y su texto. | Revisar el impacto antes de guardar. No guarda, no audita y no cambia la revisión. Con `expectedRevision` informa `stale` si otra persona publicó entretanto. |

Las rutas `/dlp/…` son relativas al cliente de la API. Los hallazgos usan `/api/b89_ops/dlp/findings` en el servidor del plugin. [Cliente de política y equipos](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/public/api/dlp.ts) · [Consulta y contrato de hallazgos](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/common/dlp_findings.ts)

## Recorridos de trabajo

1. **Analista de turno.** Seleccionar el periodo, leer el tipo de hallazgo y el equipo, y abrir los eventos asociados en Discover. Revisar la revisión aplicada y las fallas de lectura del mismo equipo. Registrar en la investigación el identificador de la alerta, hora con zona, detector y conclusión. Para una credencial, coordinar la rotación con su propietario. Para una huella en cuarentena, comprobar el resultado de la acción y su identificador antes de comunicar que el archivo fue aislado. [Runbook SOC](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/docs/detection-engineering/runbooks/dlp-endpoint.md)
2. **Administrador de plataforma.** Elegir sistema y arquitectura, descargar el paquete y registrar versión y SHA-256. Abrir «Conectar un equipo», seleccionar la carpeta autorizada e introducir la clave cuando la solicite el instalador. El asistente comprueba el estado de esa alta. Cerrar la tarea al comprobar identidad del equipo, contacto y revisión aplicada. Si vence la clave, emitir otra. Mantener secretos fuera del comando, del ticket y de las capturas.
3. **Responsable de política.** Revisar las diferencias antes de guardar. Probar una regla avanzada con datos sintéticos y una carpeta aprobada. Tras la publicación, comprobar equipos pendientes y revisar el primer evento esperado. Si otra persona publicó mientras se editaba, recuperar la revisión vigente y volver a contrastar los cambios. Para USB, revisar los SID autorizados y el estado de Defender por equipo. El estado `active` acredita la configuración comunicada por Defender. La prueba física de permiso y denegación requiere un equipo Windows compatible.

## Presentación y mejoras prioritarias

Usar el shell de Wazuh, la superficie grafito y Satoshi del sistema B89. Reservar la cabecera para el nombre del módulo, el estado de lectura y la acción que permite la sesión. Mantener «Hallazgos», «Equipos» y «Política» como puntos de navegación. En equipos pequeños conservar primero la pregunta operativa, el estado y su acción. Los identificadores técnicos y las huellas completas pueden consultarse en el detalle. [Identidad visual B89](../brand/b89-visual-identity.md)

| Prioridad y responsable | Cambio concreto | Cómo se acepta |
| --- | --- | --- |
| P0 · Frontend y detección | Corregir el resumen de alcance. La consulta agrega los primeros 20 equipos y la vista presenta la longitud del arreglo como total de equipos. Etiquetar «Equipos con más hallazgos» y retirar el total de equipos del titular hasta contar con una medida de cardinalidad y precisión acordadas. | Con eventos de 27 equipos, el total de eventos coincide con el SIEM y la lista muestra su límite de 20. Ningún texto afirma que solo 20 equipos tuvieron eventos. |
| P0 · Frontend y detección | Agrupar las fallas por equipo. Hoy el aviso cuenta filas de equipo y regla. Mostrar la última señal por causa, la ventana consultada y la etiqueta «Fallas observadas». | Un equipo con 101114 y 101116 cuenta una vez y permite leer ambas causas. Una falla de ayer aparece con su hora y no afirma una falla actual. |
| P0 · Frontend y plataforma | Sustituir «protegido y al día» por «Política al día» en los resúmenes calculados desde la flota. Mostrar último escaneo con su propia fuente cuando exista contrato. Mantener la última lectura válida con su hora si falla la actualización. | Un equipo con revisión vigente y un error de lectura muestra ambos hechos. Un timeout inicial produce «Estado desconocido». Con un dato anterior conserva su fecha y ofrece «Reintentar». |
| P1 · Frontend | Priorizar hallazgos y equipos con atención en la vista de turno. Agrupar descargas y alta en «Conectar un equipo». En el alta, conservar el foco en el paso actual, indicar expiración y dar alternativa manual si el portapapeles falla. | Un analista entra desde el resumen y llega al evento del mismo periodo. Un administrador termina el alta usando teclado. La interfaz anuncia el estado de copia sin leer el secreto en voz alta. |
| P1 · Frontend y plataforma | Añadir revisión de impacto para cuarentena y USB. Mostrar operación, alcance, última revisión confirmada y método de recuperación. Conservar el borrador durante la comparación de revisiones en conflicto. | Dos administradores editan simultáneamente. El segundo conserva el borrador, ve la revisión publicada y puede reconciliarla. Cancelar deja la política publicada intacta. |
| P2 · Frontend | Incorporar búsqueda por equipo o agente, filtros de estado y acceso al detalle conservando periodo y filtro al volver. Definir paginación en servidor antes de ampliar el volumen de flota soportado. | Probar con nombres largos, nombres repetidos y distinto ID. El enlace abre el equipo correcto. El filtro activo sigue visible después de regresar. |

Las dos incidencias de conteo se pueden verificar siguiendo las agregaciones `hosts` y `health` hasta el titular de `FindingsPanel`. El texto de cobertura proviene de `summarizeFleet`. [Agregaciones](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/common/dlp_findings.ts) · [Modelo de flota](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/public/components/dlp_model.ts)

## Aceptación en la interfaz real

**Boceto funcional propuesto para escritorio.** Los corchetes identifican controles y los campos entre ángulos representan datos del contrato. «Conectar un equipo» corresponde al perfil administrador. En móvil la ficha de investigación ocupa el ancho disponible y «Volver a hallazgos» recupera periodo, filtro y foco de la fila seleccionada.

```text
RabbitDLP                                      [Conectar un equipo]
[Hallazgos]  [Equipos]  [Política]

Hallazgos                         [Últimos 7 días ▾]  [Actualizar]
Última lectura del SIEM <fecha y hora con zona>
Hora              Equipo             Detector             Detalle
<hora>            <equipo>           <regla>              [Abrir]

Detalle del hallazgo seleccionado
<detector> · <equipo> · <hora del evento>
Archivo           <extensión, tamaño y huella>
Acción local      <resultado respaldado por el evento>
                  [Ver evento en Discover]
```

Si la consulta falla antes de recibir datos, reemplazar el cuerpo por «No se pudieron leer los hallazgos» y ofrecer «Reintentar». Si la consulta se completa sin resultados, mostrar «Sin hallazgos en el periodo seleccionado» y conservar el selector. Si el contrato carece del resultado local, mostrar «Acción sin confirmar». Esa etiqueta permite al analista decidir si necesita consultar el evento original.

| Escenario del piloto | Evidencia que debe quedar |
| --- | --- |
| Sesiones sin lectura DLP, de lectura, de lectura DLP sin acceso al SIEM y de administración | Captura redactada por perfil. Las acciones visibles coinciden con sus capacidades. Una sesión con acceso al inventario y sin lectura del SIEM muestra «Sin permiso» en hallazgos. Verificar el rechazo de la operación administrativa también en el servidor. |
| Inventario vacío, sin primera respuesta, lectura obsoleta y revocación de equipo desconectado | Mensajes distintos, hora de última lectura y resultado de revocación. El operador puede revocar un portátil perdido y regresar al listado con el foco en una posición predecible. |
| Teclado, lector de pantalla y ampliación al 200 % | Recorrer periodo, lista, editor, importación, diálogo y asistente. Verificar encabezados de tabla, nombres accesibles, foco visible y retorno tras cerrar. Los estados deben expresarse en texto. Las actualizaciones automáticas deben conservar foco y posición. |
| Pantallas de 360 y 1280 píxeles | Capturas sin claves ni información real. Comprobar nombres largos, fecha y zona, hash, error y acciones en ambas anchuras. Mantener el desplazamiento horizontal acotado a tablas que lo requieran. |
| Hallazgo sintético, revocación, política concurrente y caída del SIEM | Registro de hora, revisión, identificador del evento o de auditoría, pasos y resultado por perfil. Comprobar que «Sin hallazgos» se muestre únicamente con consulta satisfactoria. |

**Verificación realizada.** En el plugin limpio de `8f12cc81`, con Node 24.21.0 y Vitest 5.1.0, pasaron 49 pruebas en tres archivos. Cubren el modelo de flota, la consulta de hallazgos y estados de componentes. La sesión real, navegación con teclado y lector, dimensiones de pantalla, credenciales, respuesta del SIEM y equipo físico quedan pendientes de prueba en el piloto. Reproducir desde `wazuh/dashboard/plugins/b89_ops` con las dependencias del monorepo instaladas.

```powershell
node ../../../../node_modules/vitest/vitest.mjs run --config vitest.config.mts --configLoader native public/components/dlp_model.test.ts public/components/dlp_view.test.tsx public/components/dlp_findings.test.tsx
```
