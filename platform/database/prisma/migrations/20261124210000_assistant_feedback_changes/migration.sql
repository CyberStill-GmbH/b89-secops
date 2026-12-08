-- Minimal adjudication history. Retraction is a subsequent row with NULL rating.
CREATE TABLE assistant_feedback_changes (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id text NOT NULL,
  owner_id text NOT NULL,
  conversation_id uuid NOT NULL,
  message_id uuid NOT NULL,
  rating text CHECK (rating IN ('up','down')),
  reason text CHECK (reason IN ('citation','verdict','omission','clarity','other')),
  occurred_at timestamptz NOT NULL,
  CHECK (rating IS NOT NULL OR reason IS NULL)
);
CREATE INDEX assistant_feedback_by_message ON assistant_feedback_changes
  (tenant_id, conversation_id, message_id, seq DESC);
