-- API tokens (#59, ADR 0004). A token is stored only as the SHA-256 of its
-- value, like a session. The owner pool reads and writes this table; the
-- restricted role has no access, because a token is looked up before the
-- organisation is known.

-- The composite foreign key below ties a token to a user of its own
-- organisation.
ALTER TABLE users ADD CONSTRAINT users_org_id_id_key UNIQUE (org_id, id);

CREATE TABLE api_tokens (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  token_hash   bytea NOT NULL UNIQUE,
  scope        text NOT NULL CHECK (scope IN ('read', 'restart', 'update', 'admin')),
  created_by   uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  revoked_at   timestamptz,
  last_used_at timestamptz,
  FOREIGN KEY (org_id, created_by) REFERENCES users (org_id, id)
);
CREATE INDEX api_tokens_org_idx ON api_tokens (org_id, created_at DESC);

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON api_tokens
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
REVOKE ALL ON api_tokens FROM haetae_app;
