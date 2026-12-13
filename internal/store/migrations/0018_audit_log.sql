-- Append-only audit log for deploy, rollback, operator restart, approval and
-- setting changes (S7 / H3). Application role may INSERT and SELECT only.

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
