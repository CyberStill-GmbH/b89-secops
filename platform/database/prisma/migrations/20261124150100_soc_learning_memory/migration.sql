BEGIN;

-- CAS on the parent serializes transitions. Record its revision also for older writers.
ALTER TABLE soc_alert_closures ADD COLUMN alert_revision INTEGER;
CREATE FUNCTION soc_closure_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    SELECT revision INTO STRICT NEW.alert_revision
      FROM soc_alerts WHERE tenant_id = NEW.tenant_id AND id = NEW.alert_id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER soc_closure_revision BEFORE INSERT ON soc_alert_closures
    FOR EACH ROW EXECUTE FUNCTION soc_closure_revision();

-- Match the current state AND its last transition before filtering reasons. A later
-- reopen or ineligible close must never expose an earlier eligible event.
CREATE VIEW soc_learnable_closures AS
SELECT a.tenant_id, a.id AS alert_id, a.rule_id, a.entity_refs, a.created_at,
       a.revision, c.id AS closure_id, c.at AS closed_at, c.origin, c.closure_reason,
       COALESCE(c.decision_group_id, c.id) AS decision_id,
       jsonb_array_length(c.evidence_refs) AS evidence_ref_count
  FROM soc_alerts a
  CROSS JOIN LATERAL (
      SELECT h.*, count(*) OVER (PARTITION BY h.alert_revision, h.at, h.recorded_at) AS tied
        FROM soc_alert_closures h WHERE h.tenant_id = a.tenant_id AND h.alert_id = a.id
       ORDER BY h.alert_revision DESC NULLS LAST, h.at DESC, h.recorded_at DESC LIMIT 1
  ) c
 WHERE a.status = 'closed' AND c.kind = 'close' AND c.tied = 1
   AND a.closure_origin = 'human' AND c.origin = 'human'
   AND a.closed_by = c.actor_id AND trim(c.actor_id) <> '' AND c.actor_id NOT LIKE 'svc:%'
   AND a.closed_at = c.at AND a.closure_reason = c.closure_reason AND a.verdict = c.verdict
   AND (c.alert_revision IS NULL OR c.alert_revision <= a.revision)
   AND ((c.closure_reason = 'FP_ACTIVIDAD_LEGITIMA_CONOCIDA' AND c.verdict IN ('false_positive', 'benign'))
     OR (c.closure_reason = 'FP_REGLA_MAL_AFINADA' AND c.verdict = 'false_positive'))
   AND jsonb_array_length(c.evidence_refs) BETWEEN 1 AND 10
   AND NOT EXISTS (
       SELECT FROM jsonb_array_elements(c.evidence_refs) e
        WHERE jsonb_typeof(e) IS DISTINCT FROM 'object'
           OR jsonb_typeof(e->'kind') IS DISTINCT FROM 'string'
           OR e->>'kind' NOT IN ('ticket','url','alert','incident','attachment','investigation')
           OR jsonb_typeof(e->'ref') IS DISTINCT FROM 'string'
           OR length(trim(e->>'ref')) NOT BETWEEN 1 AND 512
           OR e->>'ref' ~ '[[:cntrl:]]'
   );
COMMIT;
