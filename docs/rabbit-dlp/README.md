# RabbitDLP en B89

**Decisión de la revisión del 7 de diciembre de 2026.** Preparar un piloto de detección en carpetas aprobadas. Diferir la distribución general. Los cuatro ZIP que genera el canal de consola para Linux y macOS fallan la comprobación de plataforma del instalador. En Windows faltan evidencia de instalación y recuperación en equipos representativos de B89 y un canal de publicación con identidad de editor verificable. Las acciones que modifican archivos o restringen USB requieren ensayos separados.

Esta guía usa el código de `main` en `8f12cc81`, confirmado contra la referencia remota. El checkout donde se entrega la documentación está en `c6cdfef1` y contiene una implementación parcial en desarrollo. Las referencias técnicas apuntan a la revisión examinada. Para una liberación, registrar también el SHA y el digest de los componentes efectivamente desplegados. [Árbol de referencia](https://github.com/CyberStill-GmbH/b89-secops/tree/8f12cc81d41e61a54612bf110a766d2e6b19582a)

| Si necesitas… | Documento de trabajo |
| --- | --- |
| Presentar la consola, diseñar el flujo del analista y probar permisos y accesibilidad | [Consola y experiencia de operación](consola.md) |
| Elegir reglas, delimitar la cobertura, investigar un hallazgo y medir falsos positivos | [Ingeniería de detección](deteccion.md) |
| Construir y verificar paquetes, instalar, actualizar, retirar o recuperar un equipo | [Distribución y operación de plataforma](distribucion.md) |

## Qué compra B89 con este control

RabbitDLP permite al SOC descubrir una credencial reconocible o una copia exacta de un documento catalogado en las carpetas locales seleccionadas. Ferrispector lee el archivo en el equipo, usa el motor YARA-X y calcula su huella. El SOC puede investigar la exposición con metadatos. Un hallazgo en disco por sí solo no demuestra transferencia, uso de una credencial ni compromiso. Correo, navegación, impresión y portapapeles quedan fuera de esta cobertura. Los eventos DLP de Microsoft 365 constituyen otra fuente.

```mermaid
flowchart LR
  SOC["Operador B89"] --> UI["Consola RabbitDLP"]
  UI --> API["API DLP"]
  API --> DB["PostgreSQL · política, inscripciones y acuses"]
  EP["Endpoint · Ferrispector"] -->|"Inscripción, consulta y acuse HTTPS"| API
  ROOT["Carpetas aprobadas"] --> EP
  EP -->|"Eventos JSONL locales"| WA["Agente Wazuh"]
  WA --> M["Manager · reglas DLP"]
  M --> IDX["Indexer · alertas"]
  UI --> PL["Servidor del plugin con la identidad del operador"]
  PL --> IDX
```

Hay dos comprobaciones independientes para declarar operativo un equipo. Plataforma verifica el latido y el acuse de la revisión vigente. Detección coloca un archivo sintético autorizado en una raíz vigilada y comprueba la alerta en Wazuh y en la consola del analista. Si falla la segunda prueba, un equipo puede seguir figurando al día. El catálogo de equipos inscritos tampoco es el inventario de activos de B89. Para medir cobertura de flota hay que reconciliar ambos por un identificador de activo validado. [Contrato de equipos y política](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/apps/api/src/soc/dlp-policy.controller.ts) · [Consulta de hallazgos](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/wazuh/dashboard/plugins/b89_ops/common/dlp_findings.ts)

## Secuencia de entrega

Las prioridades siguientes son decisiones propuestas para B89. Los responsables se expresan por función para que el dueño del servicio pueda asignar personas y registrar su aprobación.

| Prioridad y alcance | Responsable | Trabajo y criterio de cierre |
| --- | --- | --- |
| P0 · distribución Unix | Plataforma | Unificar el esquema del manifiesto del generador de consola y los instaladores. Instalar el archivo descargado de esa misma API en cada combinación de SO y arquitectura anunciada, verificar el primer acuse y la primera alerta. Hasta entonces, retirar esas opciones del catálogo publicado o identificarlas como indisponibles. |
| P0 · asistente Windows | Frontend + Plataforma | El comando generado incluye el nombre del ZIP x64 incluso cuando se elige ARM64. Construirlo a partir del archivo y del hash seleccionados. Comprobar en cada arquitectura que el comando mostrado usa la descarga correcta y completa el alta. |
| P0 · confianza y recuperación | Ingeniería de release + TI | Identificar editor, versión, hash, componentes y canal de distribución de cada artefacto. Verificarlo en un equipo limpio con las políticas corporativas vigentes. Ensayar actualización, instalación interrumpida y retirada conservando Wazuh y archivos del usuario. |
| P0 · piloto de observación | Dueño del dato + SOC | Aprobar raíces, equipos, lectores y conservación de evidencia. Usar credenciales ficticias, una huella de prueba y un archivo benigno. Exigir llegada al analista, control de acceso y ausencia de contenido, rutas y secretos en la evidencia remitida. |
| P0 · lectura fiable | Frontend + SOC | Mostrar por separado vigencia de política, lectura del SIEM y resultado de la acción. Corregir totales truncados o duplicados y validar con más de 20 equipos, dos fallas en un equipo y una sesión sin permisos de índice. |
| P1 · calidad de detección | Detection Engineering | Versionar corpus positivo, negativo y de límites. Revisar falsos positivos por detector, volumen por equipo y cola de archivos omitidos. Publicar muestra y denominador junto a cada tasa. |
| P1 · operación sostenida | Plataforma + mesa de ayuda | Medir CPU, memoria, disco, demora del análisis y crecimiento de logs/cuarentena bajo carga representativa. Acordar límites con TI antes de ampliar la flota, ensayar pérdida y recuperación de conectividad. |
| P1 · acciones sobre el endpoint | Seguridad de endpoint + dueño del dato | Ensayar cuarentena únicamente por hash aprobado, restauración sin sobrescritura y reversión de política. Para USB, probar físicamente acceso permitido y denegado en Windows y documentar conflictos y recuperación. |
| P2 · despliegue por grupos | Plataforma + frontend | Diseñar asignación de política por cohorte con vista previa, revisión previa recuperable y auditoría del alcance. Probar que dos cohortes reciben revisiones independientes antes de exponer el selector al operador. |

**Límite importante del piloto.** La revisión examinada guarda una política por tenant. Un cambio puede llegar a todos sus endpoints inscritos. Ejecutar pruebas de cuarentena, reglas avanzadas y USB dentro de un tenant de prueba aislado. Un grupo de agentes Wazuh etiqueta equipos y no limita la propagación de esa política. Recuperar la configuración anterior publicando sus valores como una nueva revisión y comprobar los acuses. Para un equipo desconectado, programar verificación al reconectar. Una política revertida no restaura automáticamente un archivo ya puesto en cuarentena. [Controlador de política](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/apps/api/src/soc/dlp-policy.controller.ts) · [Grupos DLP de Wazuh](https://github.com/CyberStill-GmbH/b89-secops/blob/8f12cc81/infra/wazuh/endpoint/DLP-WAZUH-GROUPS.md)

## Evidencia para decidir la salida

| Prueba ejecutada sobre la revisión de referencia | Resultado | Alcance |
| --- | --- | --- |
| `node node_modules/vitest/vitest.mjs run apps/api/test/dlp-enrollment.spec.ts` desde la raíz | 7 de 7 | Uso único, caducidad, cancelación, permisos, latido, acuse y revocación en el entorno de pruebas. |
| `node ../../../../node_modules/vitest/vitest.mjs run --config vitest.config.mts --configLoader native public/components/dlp_findings.test.tsx public/components/dlp_view.test.tsx public/components/dlp_model.test.ts` desde el plugin `b89_ops` | 49 de 49 | Contratos y componentes. Falta el recorrido en navegador con sesiones B89 y datos del piloto. |
| `python infra/wazuh/endpoint/tests/validate-dlp-fixtures.py` desde la raíz | 7 de 7 | Clasificación de eventos JSONL sintéticos por campos XML. Pendientes el escaneo real, la correlación temporal en el manager y la entrega al SIEM. |
| Comprobación local del manifiesto creado por el generador de release con insumos sintéticos frente al validador Unix | 4 de 4 combinaciones rechazadas | Reproduce el bloqueo del contrato de empaquetado antes de instalar. Procedimiento en [distribución](distribucion.md). |

**Acta mínima por candidato y plataforma.** Registrar el entorno y fecha UTC, dueño, versión y SHA del agente/API/plugin/reglas, hash del paquete descargado, SO y arquitectura, perfil de permisos, revisión de política, pasos, resultado esperado y observado, alerta y acuse correlacionados, incidencia abierta y decisión. Usar identificadores seudonimizados en capturas y anexos. Guardar la evidencia en el repositorio de evidencias de acceso restringido que designe B89.

**Decisión de ampliación.** El líder SOC acepta detección y triage. TI acepta instalación, consumo y reversión por plataforma. El dueño del dato aprueba raíces, reglas sensibles y período de conservación. El dueño del servicio registra qué combinación queda habilitada, qué acciones están permitidas y qué condición detiene el despliegue. Detener una oleada ante pérdida de datos, cambios de USB fuera del alcance aprobado, exposición de secretos o imposibilidad de restaurar. Para reanudar, repetir el caso fallido con el nuevo candidato y conservar el resultado anterior.
