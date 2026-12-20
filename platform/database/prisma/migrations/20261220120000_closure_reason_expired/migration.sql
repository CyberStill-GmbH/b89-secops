-- Autonomía L1 (docs/soc-learning/35): motivo de cierre por caducidad.
-- Aditiva: solo amplía el catálogo. Rollback: volver a crear las restricciones sin el motivo
-- (solo si no hay filas con 'EXPIRADA_SIN_ACTIVIDAD').
ALTER TABLE "soc_alerts" DROP CONSTRAINT "soc_alerts_closure_reason_catalog";
ALTER TABLE "soc_alerts"
    ADD CONSTRAINT "soc_alerts_closure_reason_catalog" CHECK (
        "closure_reason" IS NULL OR "closure_reason" IN (
            'FP_ACTIVIDAD_LEGITIMA_CONOCIDA', 'FP_REGLA_MAL_AFINADA', 'FP_DATOS_ERRONEOS',
            'TP_BENIGNO_PRUEBA_O_PENTEST', 'TP_RIESGO_ACEPTADO', 'DUPLICADA', 'TP_REAL',
            'EXPIRADA_SIN_ACTIVIDAD'
        )
    ) NOT VALID;

ALTER TABLE "soc_alert_closures" DROP CONSTRAINT "soc_alert_closures_reason_catalog";
ALTER TABLE "soc_alert_closures"
    ADD CONSTRAINT "soc_alert_closures_reason_catalog" CHECK (
        "closure_reason" IS NULL OR "closure_reason" IN (
            'FP_ACTIVIDAD_LEGITIMA_CONOCIDA', 'FP_REGLA_MAL_AFINADA', 'FP_DATOS_ERRONEOS',
            'TP_BENIGNO_PRUEBA_O_PENTEST', 'TP_RIESGO_ACEPTADO', 'DUPLICADA', 'TP_REAL',
            'EXPIRADA_SIN_ACTIVIDAD'
        )
    ) NOT VALID;
ALTER TABLE "soc_alert_closures" VALIDATE CONSTRAINT "soc_alert_closures_reason_catalog";
