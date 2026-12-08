-- Una revisión humana por versión de alerta. No se guarda el contenido detectado.
CREATE TABLE assistant_injection_reviews (
  tenant_id text NOT NULL,
  alert_id text NOT NULL,
  revision integer NOT NULL CHECK (revision > 0),
  original_priority text NOT NULL CHECK (original_priority IN ('P1', 'P2', 'P3', 'P4')),
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, alert_id, revision)
);
