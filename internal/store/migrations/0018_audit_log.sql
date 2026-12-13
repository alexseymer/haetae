-- Append-only audit log for deploy, rollback, operator restart, approval and
-- setting changes (S7 / H3). Application role may INSERT and SELECT only.
-- Even the table owner cannot UPDATE, DELETE or TRUNCATE unless a test helper
-- sets haetae.allow_audit_reset for the session (never a default bypass).

CREATE TABLE audit_log (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES orgs(id),
  at timestamptz NOT NULL,
  actor_kind text NOT NULL CHECK (actor_kind IN ('user', 'operator', 'system')),
  actor_id uuid,
  trigger text NOT NULL CHECK (trigger IN ('chat', 'ui', 'api', 'rule', 'auto')),
  action_kind text NOT NULL,
  target text NOT NULL DEFAULT '',
  result text NOT NULL DEFAULT '',
  detail jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_log_org_at_idx ON audit_log (org_id, at DESC, id DESC);
CREATE INDEX audit_log_org_action_idx ON audit_log (org_id, action_kind, at DESC);

CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
BEGIN
  IF current_setting('haetae.allow_audit_reset', true) = 'on' THEN
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    ELSIF TG_OP = 'UPDATE' THEN
      RETURN NEW;
    END IF;
    RETURN NULL; -- TRUNCATE
  END IF;
  RAISE EXCEPTION 'audit_log is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

DO $$
DECLARE
  cond text := 'nullif(current_setting(''app.org_id'', true), '''')::uuid';
BEGIN
  ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
  EXECUTE format(
    'CREATE POLICY tenant_isolation ON audit_log USING (org_id = %s) WITH CHECK (org_id = %s)',
    cond, cond);
END
$$;

GRANT SELECT, INSERT ON audit_log TO haetae_app;
-- No UPDATE or DELETE for haetae_app (append-only).
