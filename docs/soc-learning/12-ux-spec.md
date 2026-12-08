# Experiencia del analista

**Objetivo de la decisión de triaje.** Al abrir un caso, la persona debe poder contestar qué se sabe, por qué se cree y qué falta para actuar. El expediente ya resuelve parte del problema con veredicto, confianza y citas. Bunny usará esa proyección donde el contrato de caso esté disponible. [Auditoría, hallazgos 4, 6 y 10](10-auditoria-asistente.md).

## Flujo y maqueta de caso

```mermaid
flowchart TD
    A[Cola por urgencia y vencimiento] --> B[Expediente de alerta]
    B --> C[Veredicto, confianza y motivo]
    C --> D[Hasta tres evidencias clave]
    D --> E[Consultar registro con permisos actuales]
    C --> F[Información faltante y siguiente paso]
    F --> G[Revisión manual del caso]
    B --> H[Conversación del caso]
    H --> C
    G --> I[Cierre con motivo y evidencia]
    G --> J[Proponer patrón reutilizable]
    J --> K[Dos revisiones humanas por versión]
```

```text
Caso · prioridad original · estado · responsable
Veredicto provisional         Confianza / Sin calibrar
Motivo que sustenta el veredicto [evidencia]
Evidencia principal           Fuente · momento · Abrir
Evidencia corroborante        Fuente · momento · Abrir
Qué falta comprobar           [Revisar manualmente]
▸ Más evidencias y cronología      ▸ Actividad del asistente
Conversación de este caso     [Preguntar a Bunny]
```

La maqueta describe el orden y las acciones. Mostrar hasta tres referencias distintas según relevancia para el veredicto, diversidad de fuente y fecha, con desempate por ID. Mostrar las disponibles si hay menos. Una sola fuente con varios registros se identifica como tal. No confundir un expediente legado o una inferencia indeterminada con una alerta benigna. Con etiquetas largas, permitir copiar ID y priorizar el rótulo legible. En vista estrecha, una sola columna y compositor que conserva acceso al texto y al foco.

## Inventario y contratos de interacción

| Superficie | Reutilización | Cambio y prueba funcional |
|---|---|---|
| Caso | `ai_analyst_case_file.tsx`, medidor, colección de citas | Un único DTO autorizado para expediente y chat. Regla de cobertura visible. Una cita revocada o inexistente conserva su marcador como «evidencia no disponible» y no muestra vista previa. |
| Conversación | `bunny_panel.tsx`, `bunny_composer_view.tsx`, historial y controles SSE | Hilos asociados a caso/tenant/propietario con permiso revalidado. Abrir otro caso conserva ambos borradores separados. Progreso por herramientas y bloques completamente validados. Detener cancela render/transporte. Reintentar crea un gesto humano nuevo y deduplica efectos. Ayuda general admite respuesta sin caso. |
| Teclado y acciones rápidas | Atajos de envío y devolución de foco actuales | Enter envía, Shift+Enter añade línea, Escape cierra el diálogo superior. Paleta accesible por botón o Ctrl/Cmd+K si está libre en el shell. Sugerencias rellenan borrador. Foco inicial predecible y retorno al invocador. |
| Evidencia personal | Lectura por sesión bajo capacidades vigentes | Oculta inicialmente. Revelar exige acción por campo, capacidad efectiva, motivo y auditoría exitosa antes de responder. Reocultar al cambiar de caso, rol o sesión. Historial y reportes ejecutivos conservan la proyección minimizada. |
| Voto | Control nativo de valoración ya persistido | Registrar motivo estructurado: cita incorrecta, veredicto, omisión, claridad u otro. Voto y motivo abren candidato a adjudicación. Un voto retirado mantiene historial de cambios. |
| Cola | Filtros de prioridad y `attention-ranking.ts` | HOT: P1/P2, guardas de seguridad urgentes o SLA vencido. WARM: P3 o revisión humana en curso. COLD: P4 restante. Orden estable por banda, vencimiento más cercano, severidad, fecha e ID. P4 en revisión conserva visibilidad. Banda y prioridad original se muestran por separado. |
| Gobierno | Panel de sombra, detalle de investigación y auditoría | Ciclo candidato → firma A → firma B → activo; pausa/revoca/caduca con motivo. Mostrar próxima expiración, sujeto y evidencia de origen. Parar global o por regla requiere capacidad, confirmación y CAS. Reabrir un autocierre muestra impacto, revisión esperada y resultado individual. |
| Acciones masivas | Capacidades y revisión de cada alerta en backend | Solo asignar o enviar a revisión, con selección explícita, cantidad, alcance y vista previa. No habilitar cierre, degradación ni aprobación por lote. Reautorizar y comparar revisión por fila. Conflicto parcial conserva los fallos seleccionados. |

**Tiempo.** El backend emite vencimiento UTC, reloj de referencia, zona y revisión del calendario. La consola muestra la hora Lima y el tiempo restante. Para acuse, P1 tiene 15 min continuos, P2 tiene 1 h en horario y 4 h fuera, P3 un día hábil y P4 revisión semanal. Calendario faltante se muestra como «SLA sin calcular» y abre revisión operativa. No inventar un temporizador de P4. [Objetivos del SOC](../detection-engineering/03-modelo-operativo.md).

**Estados y seguridad visual.** Cargando preserva encabezado y foco. Vacío distingue ausencia de alertas de filtros sin coincidencias. Parcial enumera fuentes ausentes y última cobertura. Con IA caída, abrir flujo manual del caso conserva evidencia y borrador. Errores de permiso usan mensaje neutro y retiran la vista anterior. Confirmar antes de abrir enlaces fuera de la consola, mostrando el dominio de destino. Nunca traer imágenes ni vistas previas remotas de un mensaje. UI oculta controles de gobierno si el servidor no anuncia soporte. Una capacidad insuficiente en una operación iniciada se maneja en el servidor.

**Aceptación.** Recorrer por teclado abrir caso → consultar cita → volver → detener respuesta → revisar manualmente; comprobar lector de pantalla, móvil a 320 px, zoom 200/400 %, temas claro y oscuro, movimiento reducido, foco visible y sin cubrir. Contraste AA, estados identificados con texto, blancos de interacción de 24 CSS px o espacio equivalente según el criterio aplicable. axe sin resultados críticos/serios más prueba manual de foco y significado. Presupuestos iniciales en build de producción y fixture de 100 filas: p95 de interacción local ≤200 ms, render inicial de caso ≤2 s en el perfil acordado, sin contar inferencia. Registrar dispositivo, viewport y tiempos. [WCAG 2.2](https://www.w3.org/TR/WCAG22/).
