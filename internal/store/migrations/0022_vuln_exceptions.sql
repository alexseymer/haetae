-- Accepted risks (#65): a record says which vulnerability is accepted, for
-- which image or Host (NULL means any), why, by whom and until when. Records
-- are revoked, never deleted: the role has no DELETE grant.

CREATE TABLE vuln_exceptions (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id     uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  vuln_id    text NOT NULL CHECK (char_length(vuln_id) BETWEEN 3 AND 64),
  image_id   text,
  host_id    uuid REFERENCES hosts(id) ON DELETE CASCADE,
  reason     text NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
  created_by uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);

ALTER TABLE vuln_exceptions ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vuln_exceptions
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT, INSERT ON vuln_exceptions TO haetae_app;
GRANT UPDATE (revoked_at) ON vuln_exceptions TO haetae_app;
