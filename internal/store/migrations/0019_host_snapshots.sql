-- Change report (#164): one JSON snapshot of a Host per day, taken by the
-- server from its own tables. Kept for 30 days by PruneHostSnapshots.

CREATE TABLE host_snapshots (
  org_id   uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  host_id  uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  taken_at timestamptz NOT NULL,
  data     jsonb NOT NULL,
  PRIMARY KEY (host_id, taken_at)
);

ALTER TABLE host_snapshots ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON host_snapshots
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON host_snapshots TO haetae_app;
