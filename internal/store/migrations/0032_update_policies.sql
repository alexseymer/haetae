-- Per-host, per-stack update policy (D-64). A missing row is manual.
-- Pause is derived from update_runs after resumed_at, never stored.

CREATE TABLE update_policies (
  org_id uuid NOT NULL REFERENCES orgs(id),
  host_id uuid NOT NULL REFERENCES hosts(id),
  stack text NOT NULL,
  mode text NOT NULL CHECK (mode IN ('manual', 'auto')),
  update_window text NOT NULL DEFAULT '',
  patch_only boolean NOT NULL DEFAULT true,
  resumed_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host_id, stack)
);

CREATE INDEX update_policies_org_id_idx ON update_policies (org_id);

ALTER TABLE update_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON update_policies
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON update_policies TO haetae_app;

-- New alert rule: a policy run failed and automatic updates of that stack paused.
ALTER TABLE alerts DROP CONSTRAINT alerts_rule_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_rule_check CHECK (rule IN (
  'crash_loop', 'oom_kill', 'unhealthy', 'host_offline', 'cpu_high',
  'mem_high', 'disk_high', 'deploy_failed', 'new_cve', 'cert_expiring',
  'auto_update_failed'
));
