# Modelo de amenazas del asistente SOC

**Ámbito.** Chat, expediente, herramientas MCP, memoria de cierres, pasarela de inferencia, motor de aprendizaje y exportación. Activos protegidos: identidad de la persona, PII, evidencia original, visibilidad/prioridad de alertas, presupuesto y trazabilidad. La auditoría documenta la procedencia de cada superficie. [Auditoría](10-auditoria-asistente.md).

| Límite de confianza | Entrada no confiable | Propiedad que debe sobrevivir al cruce |
|---|---|---|
| Fuente → ingesta → contexto | Texto y campos de eventos, títulos, archivos, indicadores y contenido de terceros | Datos etiquetados con procedencia, tamaño y fecha. Campo desconocido queda fuera. Una señal de inyección eleva atención y genera revisión incluso si la IA está caída. |
| Navegador/MCP → API | Página actual, identidad declarada, ID de caso, filtros, acciones o revisiones | Sesión real, capacidad y tenant comprobados en cada operación, incluidos historial, citas, revelación y descarga. Confirmación humana y efecto quedan vinculados a sujeto, caso, revisión, operación y vencimiento. |
| API → proveedor | Pregunta, contexto, historial y paquete recuperado | Solo proyección mínima, credenciales redactadas y PII seudonimizada localmente. La correlación reversible queda en el entorno B89. Presupuesto reservado antes del envío. |
| Modelo → herramientas y pantalla | Conclusiones, referencias, formatos y argumentos | Herramientas internas de lectura en lista explícita. Respuesta de caso validada completa. Recursos externos del Markdown bloqueados, texto escapado y referencias reautorizadas. |
| Histórico → patrón → motor | Etiquetas humanas, cambios de dueño, ráfagas de cierres o duplicados | Último cierre vigente, origen/motivo válidos, huella estricta, quórum por revisión, caducidad y reversión. Un chat, voto o importación carecen de autoridad para aprobar. |
| Worker → base de datos/canales | Eventos repetidos, entrega tardía, procesos caídos y publicaciones aplazadas | Fencing, claves idempotentes, transacción de auditoría/efecto y pausa consultada en la escritura. Envío solo al canal y audiencia configurados. |
| Informe → destinatario | Narrativa, celdas, archivos generados y enlaces | Plantilla por audiencia, firma del manifiesto de datos, saneado, autorización en descarga y clasificación. El documento ejecutivo contiene agregados y suprime grupos pequeños. |

**Riesgos residuales.** Un dato legítimamente visible puede ser incorrecto. Una cita válida no demuestra causalidad. Dos analistas pueden compartir un sesgo y una regla rara puede tardar en reunir evidencia. Controles compensatorios: alternativa explícita e incertidumbre, etiquetado ciego, muestreo semanal y suspensión ante un TP suprimido. La confirmación del chat comprueba intención por operación; la aprobación de patrones comprueba quórum independiente por revisión.

**Evidencia de aceptación.** Para cada límite, registrar ID del control y resultado, versión, fixture, número de efectos y motivo de rechazo. No guardar el contenido del log ni tokens. La [matriz de seguridad](06-llm-security.md) cubre los controles, y la [revisión adversarial](11-diseno-ia.md#revisión-adversarial-del-diseño) recoge los cambios del diseño.
