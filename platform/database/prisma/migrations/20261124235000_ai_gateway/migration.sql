-- Shared between Bunny and the analyst. Admission, circuit state and stop serialize per tenant.
CREATE TABLE ai_gateway_control (
  tenant text PRIMARY KEY, stopped boolean NOT NULL DEFAULT false,
  revision integer NOT NULL DEFAULT 0, stopped_by text, stopped_at timestamptz
);
CREATE TABLE ai_gateway_attempt (
  tenant text NOT NULL REFERENCES ai_gateway_control, attempt text NOT NULL, case_key text NOT NULL,
  actor text NOT NULL, source text NOT NULL CHECK(source IN ('chat','worker')),
  route text NOT NULL, tariff text NOT NULL, generation integer NOT NULL,
  started timestamptz NOT NULL DEFAULT clock_timestamp(), finished timestamptz,
  state text NOT NULL CHECK(state IN ('dispatching','unknown','settled','released')),
  reserved bigint NOT NULL CHECK(reserved>0), estimate bigint CHECK(estimate>=0),
  billed bigint CHECK(billed>=0), tokens jsonb, resolved_by text, evidence_ref text,
  PRIMARY KEY(tenant,attempt)
);
CREATE INDEX ai_gateway_case ON ai_gateway_attempt(tenant,case_key);
CREATE INDEX ai_gateway_period ON ai_gateway_attempt(tenant,started);
CREATE INDEX ai_gateway_unresolved ON ai_gateway_attempt(tenant) WHERE state IN ('dispatching','unknown');
CREATE TABLE ai_gateway_circuit (
  tenant text NOT NULL, route text NOT NULL, failures integer NOT NULL DEFAULT 0,
  opens_until timestamptz, generation integer NOT NULL DEFAULT 0, probe text,
  PRIMARY KEY(tenant,route)
);
CREATE TABLE ai_gateway_guard (
  tenant text NOT NULL, day date NOT NULL, code text NOT NULL, hits bigint NOT NULL DEFAULT 0,
  PRIMARY KEY(tenant,day,code)
);

CREATE FUNCTION ai_gateway_admit(t text, k text, c text, a text, s text, r text, tariff_id text,
  worst bigint, day_cap bigint, case_cap bigint, actor_calls integer, source_calls integer, concurrency_cap integer)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  ctl ai_gateway_control; circuit ai_gateway_circuit; reason text;
  stamp timestamptz; day_start timestamptz;
  balance numeric; case_balance numeric; actors bigint; sources bigint; running bigint; uncertain bigint;
BEGIN
  INSERT INTO ai_gateway_control(tenant) VALUES(t) ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT ctl FROM ai_gateway_control WHERE tenant=t FOR UPDATE;
  stamp := clock_timestamp();
  day_start := date_trunc('day', stamp AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
  -- The worker may die after admission. Its balance survives, with no automatic retry.
  UPDATE ai_gateway_attempt SET state='unknown',finished=stamp
    WHERE tenant=t AND state='dispatching' AND started<=stamp-interval '5 minutes';
  INSERT INTO ai_gateway_circuit(tenant,route) VALUES(t,r) ON CONFLICT DO NOTHING;
  SELECT * INTO STRICT circuit FROM ai_gateway_circuit WHERE tenant=t AND route=r;
  IF circuit.probe IS NOT NULL AND EXISTS(SELECT FROM ai_gateway_attempt WHERE tenant=t AND attempt=circuit.probe AND state='unknown') THEN
    UPDATE ai_gateway_circuit SET probe=NULL,generation=generation+1,opens_until=stamp+interval '60 seconds'
      WHERE tenant=t AND route=r RETURNING * INTO circuit;
  END IF;
  WITH amounts AS (
    SELECT *, CASE WHEN state='settled' THEN greatest(estimate,billed) WHEN state IN ('dispatching','unknown')
      THEN reserved ELSE 0 END AS amount FROM ai_gateway_attempt WHERE tenant=t AND
      (started>=day_start OR case_key=c OR state IN ('dispatching','unknown'))
  ) SELECT coalesce(sum(amount) FILTER(WHERE started>=day_start OR state IN ('dispatching','unknown')),0),
    coalesce(sum(amount) FILTER(WHERE case_key=c),0),
    count(*) FILTER(WHERE actor=a AND started>=day_start),count(*) FILTER(WHERE source=s AND started>=day_start),
    count(*) FILTER(WHERE state='dispatching'),count(*) FILTER(WHERE case_key=c AND state='unknown')
    INTO balance,case_balance,actors,sources,running,uncertain FROM amounts;
  reason := CASE
    WHEN ctl.stopped THEN 'STOPPED'
    WHEN EXISTS(SELECT FROM ai_gateway_attempt WHERE tenant=t AND attempt=k) THEN 'DUPLICATE'
    WHEN uncertain>0 THEN 'UNCERTAIN'
    WHEN circuit.opens_until>stamp OR circuit.probe IS NOT NULL THEN 'CIRCUIT_OPEN'
    WHEN worst<=0 OR worst+balance>day_cap OR worst+case_balance>case_cap THEN 'BUDGET'
    WHEN actors>=actor_calls OR sources>=source_calls THEN 'QUOTA'
    WHEN running>=concurrency_cap THEN 'CONCURRENCY'
  END;
  IF reason IS NOT NULL THEN
    INSERT INTO ai_gateway_guard VALUES(t,(stamp AT TIME ZONE 'UTC')::date,reason,1)
      ON CONFLICT (tenant,day,code) DO UPDATE SET hits=ai_gateway_guard.hits+1;
    RETURN reason;
  END IF;
  IF circuit.opens_until IS NOT NULL THEN
    UPDATE ai_gateway_circuit SET probe=k WHERE tenant=t AND route=r;
  END IF;
  INSERT INTO ai_gateway_attempt(tenant,attempt,case_key,actor,source,route,tariff,generation,started,state,reserved)
    VALUES(t,k,c,a,s,r,tariff_id,circuit.generation,stamp,'dispatching',worst);
  RETURN 'OK';
END $$;

CREATE FUNCTION ai_gateway_finish(t text,k text,outcome text,cost bigint,usage_counts jsonb,transient boolean)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE row_data ai_gateway_attempt; circuit ai_gateway_circuit;
BEGIN
  PERFORM 1 FROM ai_gateway_control WHERE tenant=t FOR UPDATE;
  UPDATE ai_gateway_attempt SET state=outcome,finished=clock_timestamp(),estimate=cost,tokens=usage_counts
    WHERE tenant=t AND attempt=k AND state='dispatching' RETURNING * INTO row_data;
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT * INTO STRICT circuit FROM ai_gateway_circuit WHERE tenant=t AND route=row_data.route;
  IF circuit.generation=row_data.generation THEN
    IF transient AND (circuit.failures>=4 OR circuit.probe=k) THEN
      UPDATE ai_gateway_circuit SET failures=failures+1,probe=NULL,generation=generation+1,
        opens_until=clock_timestamp()+interval '60 seconds' WHERE tenant=t AND route=row_data.route;
    ELSIF transient THEN
      UPDATE ai_gateway_circuit SET failures=failures+1 WHERE tenant=t AND route=row_data.route;
    ELSIF outcome='settled' THEN
      UPDATE ai_gateway_circuit SET failures=0,probe=NULL,opens_until=NULL WHERE tenant=t AND route=row_data.route;
    ELSIF circuit.probe=k THEN
      UPDATE ai_gateway_circuit SET probe=NULL WHERE tenant=t AND route=row_data.route;
    END IF;
  END IF;
  RETURN true;
END $$;
