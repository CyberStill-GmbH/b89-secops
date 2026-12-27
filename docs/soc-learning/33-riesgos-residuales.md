# Riesgos residuales y decisión de operación · Fase 4

**Decisión de operación: mantener la atención humana y los efectos automáticos deshabilitados.** Este expediente documenta el checkout local de `feat/soc-learning-stage-a`. El laboratorio trabaja con casos sintéticos. No consta aceptación operativa, población adjudicada, periodo de observación real ni firmas de activación.

**Documentos de turno:** [runbook del analista](30-runbook-analista.md), [configuración y recuperación](31-guia-configuracion.md), [evaluación y promoción](32-guia-evaluacion.md). El mandato de dos aprobaciones, las condiciones para un autocierre P4 y el tratamiento de contexto desconocido se especifican en el [ADR 001](adr/001-gobierno-y-evaluacion.md).

## Estado por área

| Área | Evidencia local disponible | Riesgo pendiente, responsable y condición para cerrar |
| --- | --- | --- |
| F1 · Núcleo de IA y evidencia | El worker dispone de ruta determinista, expediente, libro de invocaciones y control de revisiones. La etapa B conserva la versión de la huella y el normalizador v2 separa nuevos resultados. | El líder SOC debe adjudicar el respaldo semántico y la calibración por versión. Un ID válido o una banda alta no acredita que un caso sea seguro de cerrar. Mantener revisión humana si falta evidencia o cobertura. |
| F2 · Seguridad y herramientas | El backend deriva del actor el origen del cierre, valida el objeto estructurado y comprueba capacidades al leer la alerta. El ADR exige doble firma para cada ciclo de patrón reutilizable; el dominio rechaza una sola firma en activación, renovación y reanudación. Las firmas pasan por la regla de sesión reciente de `allowlist.manage`; rechazo y revocación conservan vía rápida. | No se ha ejecutado la verificación integrada de sesión, quórum, permisos, privacidad y paro ante un trabajo en vuelo. El motor sigue deshabilitado hasta completar esa verificación en el entorno autorizado. |
| F3 · Consola y trabajo del analista | Hay expediente, actividad, lectura de alerta, revisión y comando individual de reapertura. A–C aportan contratos de backend para cierres, huellas y grupos. | El responsable de consola debe acreditar cierre estructurado desde la pantalla, visibilidad de cada P1/P2, recorrido por teclado, aislamiento entre casos y estados de datos revocados. Un contrato de API por sí solo deja sin medir el recorrido del analista. |
| F4 · Informes y presentación | La especificación y el CSV cuentan con pruebas de fixtures. El contrato por audiencia prescribe fuente, corte, denominador y supresión de celdas pequeñas. | El responsable del informe debe poder repetir la proyección, cotejar formatos y permisos y explicar exclusiones y caducidad. Tiempo ahorrado requiere medición humana. Mientras falte el dato, publicar «sin estimación». |
| F5 · Operación y evaluación | El worker separa uso incierto de consumo liquidado. El plan distingue el conjunto global de la cohorte por regla. Las etapas D–E incluyen pruebas de canarios y de esquema según la coordinación. | Plataforma/SRE debe demostrar persistencia, concurrencia, paro efectivo y conciliación en el entorno autorizado. El custodio, el líder SOC y el dueño responden por adjudicación, métricas por regla, observación y aprobación antes de activar. |

## Cadena A–E y decisiones incompatibles

En A, exigir motivo desde el backend puede interrumpir el formulario legado. En B, incluir huellas de dos versiones en la misma cohorte invalida su interpretación. En C, el listado del grupo devuelve hasta 100 IDs y una huella gruesa puede reunir actividades distintas. Para las tres etapas, conservar el acceso individual y el historial durante paro o reversión. [Contrato de cierre](../../modules/soc/src/closure.ts) · [API de alertas](../../apps/api/src/soc/soc.controller.ts) · [Normalizador v2](15-normalizador-v2.md).

La coordinación de D–E conserva el comportamiento A / A+B del diseño original; el ADR 001 fija el quórum de dos personas para todo patrón reutilizable, incluso P4, y para cada ciclo. Prevalece esta política de mayor seguridad porque los patrones afectan casos futuros y el dueño delegó cerrar ambigüedades. El dominio la aplica: ninguna categoría puede pasar a `approved` tras una sola firma; renovar y reanudar abren una revisión nueva y requieren firmas distintas. Los cambios de revisión separan las firmas previas del ciclo vigente. [Dominio de patrones](../../modules/soc/src/learning-pattern.ts) · [ADR 001](adr/001-gobierno-y-evaluacion.md) · [Contrato de canarios](16-contrato-canarios-motor.md).

## Evidencia de esta sesión

PowerShell local, Node 24.22.3 y Python 3.12.12 en un entorno virtual temporal con `requirements-dev.txt`. La rama recibió cambios concurrentes de integración. Un SHA de base identifica el historial confirmado y no identifica por sí solo todos los cambios sin commit. Los comandos de reproducción están en la [guía de evaluación](32-guia-evaluacion.md).

- **Informes.** `test_spec.py`, `test_csv.py`, `test_xlsx.py` y `test_product_exports.py` dieron **59 aprobadas**. Las seis fallas restantes corresponden a PDF y paginación de diapositivas: WeasyPrint no puede cargar `libgobject-2.0-0` en este Windows. El golden XLSX del título «Cronología» se corrigió haciendo condicional la reserva del nombre a la presencia de una hoja timeline; los 13 casos XLSX pasan. La generación PDF necesita verificación en un entorno con las bibliotecas GTK/Pango requeridas.
- **Antecedente de A–E.** La coordinación registra PGlite sobre PostgreSQL 17 WASM y canarios en memoria. Las pruebas en un proceso y el cálculo sobre datos sintéticos no acreditan transacciones Prisma concurrentes en una instancia PostgreSQL, reinicio entre efectos o rendimiento real.

## Verificación integrada local · 24 de noviembre de 2026

Tras alinear la doble firma por ciclo, la configuración del modo gobernado, las citas verificadas y el proyector de informes, la suite unitaria terminó con **138 archivos y 1.780 pruebas aprobados**. El comando se ejecutó directamente con `node node_modules/vitest/vitest.mjs run --config vitest.config.ts`, porque el wrapper `pnpm` del host no cumple las versiones fijadas por el repo (pnpm 11.25.0 frente a 12.4.2; Node 24.22.3 frente a 24.21.0). TypeScript `--noEmit` terminó sin errores en `apps/api`, `modules/soc`, `modules/assistant` y `platform/configuration`.

Oxlint terminó con código 0 y 14 warnings, principalmente expresiones de control-character y preferencias de estilo ya presentes. Prettier se aplicó a los seis archivos afectados por la revisión y la suite unitaria volvió a quedar verde. La suite de informes indicada arriba cubre contratos, CSV, XLSX y HTML; PDF y exportación impresa de diapositivas siguen sin validación local por la dependencia nativa ausente.

No se ejecutaron la suite de red team, axe/WCAG en navegador, mediciones de rendimiento ni ensayos concurrentes/reinicio contra PostgreSQL real. Las métricas de evaluación cubiertas por pruebas unitarias y fixtures sintéticos no sustituyen la adjudicación protegida de 250 casos ni la cohorte prospectiva por regla. Se conserva el estado operativo deshabilitado del ADR 001 hasta completar esas comprobaciones en el entorno autorizado.

## Saturación de alertas y expectativa de aprendizaje (revisión 2026-12-19)

El código revisado confirma que el cierre de una alerta no alimenta el modelo RCF de OpenSearch.
OpenSearch Anomaly Detection aprende distribuciones de sus eventos de entrada. Los veredictos del
analista pertenecen a una ruta separada de B89. Esa ruta solo se compone cuando
`B89_LEARNING_ENABLED=true`; el valor por defecto es `false`. Cuando está habilitada, se encolan
trabajos fuera de la ingesta, se evalúan cierres humanos con motivo estructurado y los patrones
reutilizables requieren verificación, aprobaciones y contexto vigente. La habilitación no hace que
cada cierre suprima de inmediato la siguiente alerta.

La agrupación por huella registra alertas equivalentes y permite presentarlas juntas. Conserva
individualmente el estado y la prioridad de cada alerta, y por sí sola no evita crear ni contar
eventos posteriores. Las reglas de alto impacto permanecen fuera de la supresión gobernada. Esta
separación explica por qué cerrar falsos positivos no reduce automáticamente los eventos recibidos.

La revisión también halló que el detector `b89-waf-blocks-per-zone` carecía de mapeo en el lector
de resultados y era descartado antes de la promoción SOC. El mapeo se añadió al código local y se
registró en [la cobertura de OpenSearch AD](../detection-engineering/16-opensearch-ad-alert-delivery.md).
No se verificó en AWS.

No hay un corte de alertas exportado, telemetría del entorno ni confirmación de las variables
efectivas que permita atribuir el volumen de más de 100 000 a un detector concreto. Para cerrar ese
diagnóstico hacen falta conteos por regla y fuente, estados de grupos, veredictos y cierres, salud de
los workers, resultados AD pendientes/aceptados, y `GET /api/learning/health` del entorno afectado.
Hasta contrastar esos datos, el motor no debe pasar a `active` y las alertas P1/P2 siguen visibles.

## Evidencia que corresponde a operación

El custodio debe aportar el manifiesto protegido y la cobertura conocida. Dos revisores adjudican independientemente y el líder resuelve discrepancias. Plataforma concilia reservas, latencia y disponibilidad en las ventanas medidas. El dueño y el líder SOC verifican la decisión de cambio, y cada patrón requiere sus aprobaciones elegibles. Registrar versión, evidencia y revisión exacta de cada decisión. Sin volumen suficiente o evidencia de paro, la regla permanece fuera de operación activa.

Ante supresión de un TP, discrepancia TP en muestreo, fuga de datos o pérdida de trazabilidad, el líder inicia el paro y la revisión de casos potencialmente afectados. El [runbook](30-runbook-analista.md#paro-y-recuperación) cubre asignación humana, reapertura y conservación del historial. La [guía de configuración](31-guia-configuracion.md#paro-conciliación-y-recuperación) cubre procesos, conciliación y criterios de reanudación.
