# Datos, audiencias y exportación de informes

**Contrato de diseño.** Reutilizar el recolector autorizado de `apps/api/src/assistant/report-tool.ts`, el contrato validado de `services/b89-reports/app/spec.py`, sus renderizadores y el digest de `modules/soar/src/notification-digest.ts`. El archivo `services/b89-reports/app/server.py` tiene cambios del dueño y queda fuera de las ediciones. Incorporar cambios en módulos de recolección, validación y render existentes o nuevos. [Auditoría, hallazgo 8](10-auditoria-asistente.md).

## Productos y ventanas

| Producto | Lectores y ventana en Lima | Primera página y detalle |
|---|---|---|
| Diario | Turno SOC; día anterior, programado a las 08:00 | WARM pendientes, cambios desde el turno previo, autocierres por patrón y muestra pendiente. Un resumen por canal autorizado. |
| Semanal | Operación y detección; semana calendario cerrada, lunes 08:00 | Reglas ruidosas, denominador revisado, precisión por patrón, reversiones y propuestas de ajuste con referencia. |
| Mensual | Dirección; mes calendario cerrado, primer día hábil 09:00 | Riesgo residual explicado por incidentes abiertos de alto impacto y cobertura; tendencias, MTTD/MTTR y estimación de tiempo. Solo agregados, sin IDs operativos, entidades ni texto libre del modelo. |
| Incidente HOT | Investigador autorizado; desde apertura hasta el corte común | Estado y decisión pendiente, cronología, acciones confirmadas, procedencia y lagunas. Reaperturas visibles. |
| Calidad IA | Líder SOC e ingeniería; semana y versión de modelo/prompt/política | Precisión/recall por clase, TP suprimidos, abstenciones por causa, deriva, costo incierto y p95. |

Cada ejecución fija `reportId`, tenant, audiencia, intervalo [desde, hasta), zona, corte de ingesta, parámetros normalizados, versión de consultas/plantilla, hash del manifiesto y de la proyección autorizada. Materializar los valores y las filas permitidas en un snapshot inmutable. Para datos mutables, guardar la revisión o la proyección usada a la hora de extracción. Un `asOf` futuro o una fecha de generación por sí solos no reproducen una extracción anterior. Reimprimir usa el snapshot; regenerar con datos nuevos crea otra revisión. Un acceso revocado impide la descarga. SOLICITAR → GENERAR → ENTREGAR son estados distintos con claves idempotentes por tenant, ventana, audiencia, plantilla, canal y revisión.

## Métricas y consultas deterministas

Los siguientes nombres expresan consultas lógicas. Mapearlos a campos reales con pruebas del adaptador. Las tablas de aprendizaje propuestas en el diseño requieren implementación antes de publicar esas métricas. Ver `platform/database/prisma/schema.prisma` (SocAlert, SocAlertClosure, AiInvestigationInvocation), [modelo operativo](../detection-engineering/03-modelo-operativo.md) y [plan de evaluación](07-plan-evaluacion.md).

| Indicador | Fuente y reducción sobre el snapshot |
|---|---|
| Cola WARM y ruido | Contar IDs únicos de alertas abiertas con banda WARM a la hora de corte. Para ruido, agrupar alertas creadas en la ventana por fuente y regla, ordenar por volumen y publicar FP humanos aprendibles por separado. |
| Autocierres y reversiones | Contar decisiones distintas con efecto aplicado de autocierre, fecha del efecto y versión de patrón. Vincular reversiones por decisionId. Una revisión de calidad y una reversión del mismo cierre cuentan una vez. |
| Precisión y cobertura | En decisiones autocerradas adjudicadas: correctas / revisadas, agrupar por patrón/regla/versión. Informar n, intervalo Wilson y revisadas / autocerradas. Identificar si la estimación proviene de muestreo aleatorio o revisión dirigida. Sin denominador mostrar «sin muestra». |
| MTTD, MTTA y MTTR | Media aritmética de duraciones válidas: creación de alerta menos ocurrencia del evento, primer acuse menos creación y cierre de incidente menos apertura, respectivamente. Filtrar la cohorte por el instante final en la ventana, separar reaperturas, reportar también mediana, p95, número válido y exclusiones. Reloj invertido o timestamp ausente queda excluido y contado. |
| Tiempo ahorrado | Número de autocierres por regla × mediana de **tiempo de trabajo humano medido** en casos comparables, ponderado por regla. El tiempo calendario de un incidente incluye esperas y solo puede publicarse como duración de ciclo. Si faltan mediciones humanas, mostrar «sin estimación». |
| Deriva, costo y latencia | Distribución de veredictos/abstenciones por versión y fuentes comparables. Sumar costo estimado por invocación liquidada una sola vez; informar uso incierto por separado. p95 de latencia sobre casos terminados; cancelaciones y fallos con conteos propios. |
| Riesgo residual | Desglose de incidentes de alto impacto pendientes al corte, controles sin cobertura y tiempo de exposición conocido. Sin puntuación compuesta a menos que exista un modelo validado. |

**Narrativa.** Cada frase cuantitativa se arma desde identificadores de métricas y dimensiones permitidas contra el snapshot. El modelo puede seleccionar o ordenar mensajes permitidos y redactar prosa cualitativa sujeta a revisión. Rechazar cantidades, fechas o comparaciones sin enlace verificable, incluso números en palabras, signos, porcentajes y redondeo discordante. Un fallo descarta la narrativa completa y usa texto determinista. Para dirección, usar solo vocabulario y plantilla con agregados autorizados, suprimir celdas con menos de cinco casos y subtotales que permitan reconstruirlas. El documento comienza con conclusión e incertidumbre, seguido de tendencia, detalle y glosario.

**Presentación y pruebas.** HTML autocontenido e imprimible, PDF con la base existente y modo presentación ejecutivo de hasta cinco diapositivas HTML navegables por teclado, imprimibles una por página. Compartir snapshot, selección por audiencia y formateadores. Cada gráfico lleva etiquetas y alternativa tabular, con contraste y símbolos además de color. Los adaptadores de canal reciben un enlace autorizado de vida limitada o agregados previamente clasificados. Fallos de envío se reintentan por canal con clave de entrega; los ensayos locales usan buzón de prueba. Golden semántico por producto y formato, con reloj, locale y fixtures fijos. Comparar cifras, rótulos, cobertura y privacidad en exportaciones; verificar paginación, bloqueo de recursos remotos y que una repetición produce la misma proyección aun tras modificarse el origen.
