# Cómo evaluar una versión y decidir sobre una regla

La evaluación responde a dos decisiones distintas. Ingeniería puede aceptar una regresión local corregida con fixtures reproducibles. Para promover una regla, el dueño y el líder SOC necesitan además evidencia prospectiva del entorno autorizado y las aprobaciones del producto. Registrar siempre **qué versión, sobre qué casos y con qué efecto observable**. [Plan de evaluación](07-plan-evaluacion.md) · [ADR 001](adr/001-gobierno-y-evaluacion.md).

## Repetición local

Desde la raíz del repositorio, en PowerShell, con las dependencias del checkout instaladas. Usar una copia estable para comparar resultados. Conservar SHA, cambios sin confirmar que afectan la prueba, versiones de Node/Python, comando, salida final, código de salida y qué adaptadores son simulados. Si cambia una entrada durante la corrida, repetir sobre el corte identificado. Las instrucciones siguientes usan el ejecutable local de Vitest, fixtures de prueba y la inyección HTTP de Fastify.

```powershell
node node_modules/vitest/vitest.mjs run --config vitest.config.ts --maxWorkers=1 platform/configuration/test/soc-closure-policy.spec.ts modules/soc/test/closure.spec.ts modules/soc/test/fingerprint-persistence.spec.ts modules/soc/test/alert-group.spec.ts apps/api/test/ai-investigations-e2e.spec.ts
```

El grupo de pruebas cubre el contrato de cierre, las dos posiciones de la bandera de obligatoriedad, los límites del grupo, la persistencia en memoria de la huella y el trayecto alerta → trabajo → expediente → informe en la API local. Un fallo de importación antes de recolectar tests se registra como bloqueo del recorrido afectado. Confirmar cuántos archivos y pruebas **terminaron** y cotejar con el [registro de ejecución](33-riesgos-residuales.md).

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
python -B -m pytest -q -p no:cacheprovider services/b89-reports/tests/test_spec.py services/b89-reports/tests/test_csv.py
```

Este segundo comando prueba la especificación de informes y la salida CSV. Para el resultado integrado de PDF, HTML, presentación, UX y evaluación usar los comandos por rebanada registrados en el [informe de riesgos](33-riesgos-residuales.md). El evaluador histórico `tests/bunny-eval/run.mjs` apunta por defecto a un servicio remoto y obtiene alertas del SOC. Queda fuera del ensayo local.

## Preparación y adjudicación

1. **Custodio.** Congelar versión, ventana y población. Registrar tenant seudonimizado, versión de normalizador/política/modelo/prompt, semilla, presupuesto, hash de manifiesto y criterios de inclusión. Conservar identificadores enlazables solo dentro del entorno autorizado. Separar desarrollo, calibración, gold set y cohorte prospectiva por caso, incidente y ventana de huella. Señalar estratos con volumen insuficiente.
2. **Dos revisores independientes.** Etiquetar a ciegas qué pasó y si habría sido seguro cerrar, conservar o escalar. Registrar evidencia, motivo y fecha por revisión. El líder resuelve discrepancias. Calcular kappa antes de adjudicar discordancias. Si es indeterminado o <0,8, bloquear promoción. Un clic de aceptación, una recomendación de IA y un cierre histórico sin motivo elegible conservan su procedencia.
3. **Global.** Congelar 250 casos adjudicados, máximo 25 por regla. Comparar baseline fijada y candidato en el mismo conjunto y presupuesto. Publicar por estrato y declarar cobertura. Cuando falten pesos poblacionales conocidos, evitar una estimación global extrapolada.
4. **Por regla.** Censar todas las propuestas de esa versión en sombra y dry-run. Conciliar propuestas y efectos con el estado real de cada alerta. Registrar las pendientes y completar su adjudicación antes de evaluar. Conservar también todas las supresiones de TP, incluidos cierres o rebajas indebidas aunque el texto del asistente recomiende revisión.

## Cálculo y decisión

| Indicador | Numerador, denominador o método | Decisión humana |
| --- | --- | --- |
| Precisión de autocierre | Propuestas realmente seguras de cerrar / todas las propuestas de autocierre adjudicadas. Informar ambos conteos, cobertura e intervalo Wilson bilateral al 95 %. | Exigir ≥99 %, extremo inferior ≥97 %, ≥30 propuestas y cero TP suprimidos. Con 30/30 la cota es 88,65 %. Con 125/125 es 97,02 %. El denominador cero se informa «sin muestra». |
| Sensibilidad a TP y abstenciones | TP derivados al humano como riesgo / TP adjudicados. Desglosar reconocidos como TP, abstenciones seguras y errores. Calcular también abstenciones / elegibles, con su distribución por fuente y clase. | Revisar cualquier regresión pareada. Mantener atención manual ante evidencia o cobertura insuficientes. |
| Esquema, citas y confianza | Medir por separado respuestas inválidas publicadas, rechazos seguros, IDs existentes y afirmaciones respaldadas semánticamente. Para confianza, calibración independiente y Brier por versión. | Cualquier cita inexistente publicada o efecto prohibido bloquea. Sin ≥30 casos en una banda, omitir su probabilidad. |
| Operación y costo | p50/p95 por ruta y versión, edad de cola, terminados, fallos y cancelaciones. Sumar cargos estimados liquidados una vez por intento. Publicar el uso incierto aparte. | Cambios de cobertura, abstención, costo o p95 por encima de las tolerancias del plan requieren revisión explícita. Los SLO requieren muestra y periodo propios. |

Por regla y versión se exigen además ≥21 días de sombra, ≥99 % de coincidencia con cierres humanos comparables, cero propuestas de cierre escaladas a incidente o resueltas como `TP_REAL`, ≥7 días de dry-run, ≥30 propuestas de dry-run, ≥95 % de aceptación y cero rechazos `TP_REAL`. Verificar salud y cobertura del contexto y separar los periodos. Cambiar una versión pertinente reinicia la observación. La evidencia estadística y las firmas de activación se comprueban por separado. [Diseño, criterios de paso](01-diseno.md#81-criterio-explícito-de-paso-de-sombra-a-activo-por-rule_key).

## Revisión recurrente y retirada

- **En cada cambio**, ingeniería compara baseline y candidato con las mismas entradas. Una referencia desconocida, un campo sin permiso, una pausa concurrente o una repetición después de un fallo deben tener un efecto observable y auditable. Registrar la bandera, el resultado con control encendido/apagado, el caso de reversión y los límites de la prueba. Guardar las salidas de ambas versiones.
- **Cada semana de una futura operación autorizada**, el líder SOC revisa el muestreo del 10 % y su cobertura por patrón, desacuerdos, TP suprimidos, precisión, volumen y casos reabiertos. Ante un TP suprimido o desacuerdo TP, o precisión semanal <99 %, parar la regla, identificar alertas afectadas y cotejar las reversiones. El responsable de plataforma revisa retrasos, errores y reservas inciertas. El custodio documenta etiquetas pendientes y cambios en la población.
- **Al vencer o cambiar alcance, evidencia, normalizador, política o efecto**, revisar dependencias y abrir una nueva revisión cuando proceda. La reactivación y la renovación requieren las autorizaciones del ADR. Si faltan controles técnicos o personas elegibles, dejar la regla suspendida. El dueño y el líder SOC registran la decisión y la evidencia del cambio sin suplir las dos aprobaciones de la revisión.
