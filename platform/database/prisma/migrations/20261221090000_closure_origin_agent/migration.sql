-- Decisión N20 (docs/10-decisiones.md): los agentes SOC (Grok, Duet, Dot) actúan como analistas
-- del motor de aprendizaje. Sus cierres llevan el origen propio 'agent' en vez de 'service_other',
-- para que el aprendizaje pueda contarlos cuando `B89_LEARNING_AGENT_ANALYSTS=true`.
-- Aditiva: solo amplía el catálogo. Las filas históricas de agentes quedan como 'service_other'
-- (nunca alimentan patrones). Rollback: volver a crear las restricciones sin 'agent' (solo si no
-- hay filas con ese origen).

ALTER TABLE "soc_alerts" DROP CONSTRAINT "soc_alerts_closure_origin_catalog";
ALTER TABLE "soc_alerts"
    ADD CONSTRAINT "soc_alerts_closure_origin_catalog" CHECK (
        "closure_origin" IS NULL OR "closure_origin" IN (
            'human', 'ai_analyst', 'bulk_script', 'learning_engine', 'service_other', 'legacy_unknown',
            'agent'
        )
    ) NOT VALID;
ALTER TABLE "soc_alerts" VALIDATE CONSTRAINT "soc_alerts_closure_origin_catalog";

ALTER TABLE "soc_alert_closures" DROP CONSTRAINT "soc_alert_closures_origin_catalog";
ALTER TABLE "soc_alert_closures"
    ADD CONSTRAINT "soc_alert_closures_origin_catalog" CHECK (
        "origin" IN (
            'human', 'ai_analyst', 'bulk_script', 'learning_engine', 'service_other', 'legacy_unknown',
            'agent'
        )
    ) NOT VALID;
ALTER TABLE "soc_alert_closures" VALIDATE CONSTRAINT "soc_alert_closures_origin_catalog";
