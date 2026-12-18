-- One recorded image update. The agent reports phases; the server writes
-- unknown itself when no terminal phase arrives. haetae_app may insert a run
-- and update only its progress columns.

CREATE TABLE update_runs (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES orgs(id),
  host_id uuid NOT NULL REFERENCES hosts(id),
  container_id text NOT NULL,
  -- Stack name (com.docker.compose.project). Null or empty when the container
  -- is not a Compose service; the active-run index then uses container_id.
  project text,
  image_ref text NOT NULL,
  from_digest text NOT NULL,
  to_digest text NOT NULL,
  status text NOT NULL CHECK (status IN (
    'pending', 'pulling', 'starting', 'healthy', 'rolling_back',
    'rolled_back', 'rollback_failed', 'failed', 'refused', 'unknown'
  )),
  detail text NOT NULL DEFAULT '',
  started_by uuid,
  trigger text NOT NULL CHECK (trigger IN ('ui', 'api', 'policy')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- One non-terminal run per Stack on a host. A container with no Stack keeps
-- one run per container. A repeat of the same id is the same run (the primary
-- key); a second id while one is still in progress is refused.
CREATE UNIQUE INDEX update_runs_one_active
  ON update_runs (host_id, (COALESCE(NULLIF(project, ''), container_id)))
  WHERE status IN ('pending', 'pulling', 'starting', 'rolling_back');

CREATE INDEX update_runs_host_created_idx ON update_runs (org_id, host_id, created_at DESC, id DESC);

CREATE INDEX update_runs_stale_idx ON update_runs (updated_at)
  WHERE status IN ('pending', 'pulling', 'starting', 'rolling_back');

ALTER TABLE update_runs ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON update_runs
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

GRANT SELECT ON update_runs TO haetae_app;
GRANT INSERT (
  id, org_id, host_id, container_id, project, image_ref, from_digest, to_digest,
  status, detail, started_by, trigger
) ON update_runs TO haetae_app;
GRANT UPDATE (status, detail, updated_at) ON update_runs TO haetae_app;
