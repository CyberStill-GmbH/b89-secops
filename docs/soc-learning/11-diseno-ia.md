# Diseño del Analista IA y de Bunny

**Contrato de diseño · 24 de noviembre de 2026.** Los campos y capacidades descritos como nuevos son propuestas para implementación local. La base es el puerto de modelo, el paquete de evidencia, el validador y el libro de invocaciones existentes. Referencias: `modules/assistant/src/ports.ts:104`, `modules/assistant/src/investigations/evidence-pack.ts:107`, `modules/assistant/src/investigations/analyst-output.ts:199`, `platform/database/src/ai-investigation-store.ts:7`. Aplican la [auditoría](10-auditoria-asistente.md) y el [ADR 001](adr/001-gobierno-y-evaluacion.md).

## Recorrido de una investigación

1. La API autentica la sesión y crea un manifiesto de evidencia legible para el tenant, caso, solicitante y revisión. Cada entrada lleva un ID opaco, tipo, procedencia, fecha observada y estado de cobertura. El servidor fija política, versión de prompt, modelo y presupuesto. La solicitud del cliente no puede cambiar esos valores.
2. La política distingue triaje determinista, inferencia económica e investigación avanzada. Reutiliza la cola, el lease, el fencing y el outbox. Las consultas internas tipadas solo leen campos permitidos. La pasarela del proveedor es el único punto de inferencia autorizado. En el perfil restringido, la reputación usa información ya ingerida o indica «sin dato».
3. Antes de enviar, la pasarela minimiza y seudonimiza el paquete completo, incluidos prefacio, página, historial y errores. Ensambla el mensaje de sistema desde un artefacto versionado con hash y changelog. Los datos serializados quedan en el mensaje de datos. Conservar solo conteos y huellas autorizadas en trazas. El perfil RAG recupera cierres humanos elegibles del tenant, con fuente, motivo, revisión y TTL inicial de 30 días. Reevaluar permisos, reapertura y vigencia al recuperar.
4. Una validación local interpreta la respuesta completa. El servidor emite una decisión estructurada o una abstención, guarda evidencia y motivos, y registra cualquier incremento de atención. El render de chat y el expediente consumen la misma proyección autorizada. Los comandos humanos con efectos siguen su endpoint, comprobación de capacidad, sesión, CSRF y revisión esperada.

## Esquema aditivo V1

En la entrada, `caseId`, `tenantId`, `evidenceRevision`, prioridad y severidad original, estado de fuentes, lista de evidencia y guardas provienen del servidor. Fecha UTC en ISO 8601. Desconocido se representa explícitamente. Las referencias son claves del manifiesto, nunca URLs elegidas por el modelo.

| Campo nuevo del resultado | Contrato |
|---|---|
| `schemaVersion`, `verdict` | Versión literal 1. Veredicto en `fp_probable, tp_probable, benigno_probable, indeterminado`. Actividad maliciosa real correctamente bloqueada y actividad legítima detectada se distinguen al adjudicar. |
| `claims[]` | Cada elemento contiene categoría `hecho` o `interpretacion`, texto de hasta 400 caracteres y entre 1 y 5 IDs distintos y autorizados. Máximo 12 afirmaciones. Un resumen se construye con afirmaciones verificadas. |
| `missing[]`, `recommendation` | Hasta 8 vacíos de información de 200 caracteres. Acción propuesta en `revisar_evidencia, solicitar_contexto, escalar_humano, ninguna`. Toda abstención lleva motivo y `escalar_humano`. |
| `confidence` | Banda ordinal y procedencia. Probabilidad opcional en [0,1], calculada por el servidor con versión y cohorte de calibración. Sin datos adecuados se presenta «sin calibrar». |
| Metadatos del servidor | IDs de caso/decisión, versiones de política, modelo, prompt y manifiesto, `verified`, motivo de abstención y cobertura. El modelo carece de autoridad para fijar validación, acción aplicada o permisos. |

Rechazar tipos incorrectos, claves desconocidas, referencias vacías para conclusiones, IDs fuera del manifiesto, texto que exceda los límites y recomendaciones fuera de catálogo. Ante una infracción se descarta toda conclusión, incluso si otra cita es correcta. Resolver un ID acredita que existe y es visible. El respaldo semántico de la conclusión se mide con adjudicación. Durante la transición, el lector V1 acepta expedientes históricos como «legado sin verificar». Para lectores anteriores, proyectar `tp_probable` a `likely_true_positive`, `fp_probable` a `likely_false_positive`, y tanto `benigno_probable` como `indeterminado` a `inconclusive`. Solo el contrato V1 conserva la distinción completa. La proyección histórica nunca alimenta aprendizaje ni acciones. Las respuestas generales de ayuda se distinguen explícitamente de un triaje de caso.

## Pasarela, concurrencia y recuperación

Conservar los adaptadores Anthropic y Bedrock. El adaptador opcional de modelo autoalojado implementa el mismo puerto con destino fijado por el administrador, autenticación de servicio, versión inmutable y verificación de artefactos. El turno y el contenido de un evento no eligen destino ni modelo. Aislar la caché por tenant, caso, permisos efectivos, revisión de evidencia, versión de política, prompt y modelo. Invalidar por reapertura, revocación o cambio de alcance.

Reservar el peor costo por intento contra el saldo del caso y del día UTC en una sola transacción. Libro común para chat y worker con clave de idempotencia por intento lógico. Liquidar tokens conocidos, dejar importe reservado en uso incierto, conciliar antes de repetir. Diferenciar costo estimado y facturado. Propuesta inicial de cortacircuitos por proveedor/modelo: abrir tras 5 fallos transitorios consecutivos, probar una sola solicitud después de 60 s y cerrar tras éxito. Un rechazo de política no cuenta como fallo del proveedor. Cola y concurrencia acotadas por tenant/fuente, prioridad preservada y reintentos con backoff solo cuando se acredita que no hubo envío. Si se agota el tiempo, el saldo o la capacidad, entregar resultado determinista o revisión manual. No crear un trabajo adicional al cerrar y reabrir el panel.

## Entregas, salida y reversión

**Base local comprobada el 24/11/2026 en Windows.** Antes de integrar S1–S8 pasaron 60 pruebas en cuatro suites ya existentes: `modules/soc/test/closure.spec.ts`, `modules/soc/test/alert-group.spec.ts`, `modules/detection/test/fingerprint.spec.ts` y `modules/soc/test/fingerprint-persistence.spec.ts`. Se ejecutó Vitest 5.1.0 con `run --config vitest.config.ts --maxWorkers 1` y esas cuatro rutas. Esta medición cubre la base de cierre, huellas y agrupación. Las mediciones del asistente y los ensayos en PostgreSQL tienen verificación propia.

Cada bandera propuesta es independiente por tenant y tiene registro de revisión. Comprobar permisos y guardas de seguridad en el servidor incluso si un cliente antiguo omite los campos. La reversión conserva datos aditivos y evidencia histórica.

| Rebanada | Condición de salida con datos sintéticos | Reversión local |
|---|---|---|
| S1. Contrato y sombra | Chat y worker rechazan citas mixtas, preservan lectores antiguos y producen cero efectos de cierre en sombra. | Volver a lectura histórica y modo manual. |
| S2. Seguridad | PII, confirmación, detector de alertas y aislamiento de herramientas se prueban por entrada pública. | Deshabilitar inferencia o herramienta afectada y conservar la revisión humana. |
| S3. Evaluación | La CI detecta una regresión conocida del evaluador y cuenta efectos observados. | Conservar última versión aprobada y resultados de ambas. |
| S4. Chat por caso | Citas autorizadas, estados, revelación y teclado probados. | Mostrar expediente y lector seguro anterior. |
| S5. Cola y gobierno | SLA, quórum, CAS, pausa y reversión comprobados con dos sesiones sintéticas. | Pasar a sombra, conservar cola humana y auditoría. |
| S6. Reportes | Snapshot reproducible, cifras cotejadas y permisos de audiencia comprobados. | Usar plantilla determinista y último esquema legible. |
| S7. Presentación | HTML, impresión y diapositivas concuerdan con el mismo snapshot ejecutivo. | Desactivar presentación, mantener PDF y HTML verificados. |
| S8. Operación | Reservas sobreviven reinicio, paro frena nuevos efectos y panel distingue costo incierto. | Detener efectos, mantener conciliación y lectura de métricas. |

**Objetivos iniciales, pendientes de medir.** p95 ≤2 s de acuse del turno y ≤60 s para triaje económico, disponibilidad mensual ≥99,5 % de la consulta manual del expediente. Denominadores por ruta, separando cancelaciones del usuario. La cola expone antigüedad por prioridad. Alarmas por guardas, costo incierto, corte de proveedor y retraso que comprometa SLA. Etiquetas acotadas a proveedor, categoría, versión y resultado. IDs de caso solo en trazas con acceso restringido.

## Revisión adversarial del diseño

| Perspectiva | Pregunta que cambió la decisión | Cambio incorporado y prueba de salida |
|---|---|---|
| Externo | ¿El prefacio de página o la vista previa pueden salir de los límites del paquete? | Minimización del turno completo, progreso por estados y publicación solo de unidades ya verificadas. Comprobar página sintética y descarte de una cita mixta antes de publicar. |
| Interno | ¿Una persona puede usar dos sesiones, dos firmas antiguas o una reapertura para influir en nuevos casos? | Comparar sujeto humano estable y revisión firmada en transacción. Revalidar procedencia al recuperar memoria. Probar duplicación, cambio de revisión y reapertura. |
| SRE | ¿Un timeout, una cola atrasada o el apagado entre aprobación y efecto duplica el costo o el cierre? | Reserva durable, uso incierto retenido, fencing y revisión de pausa/vigencia en la escritura final. Probar recuperación y demostrar un único efecto auditable. |
