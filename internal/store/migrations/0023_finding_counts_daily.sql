-- Finding history (#65): one row per Host and UTC day with the open Findings
-- per severity and the Findings covered by an accepted risk (counted apart).
-- Kept for 400 days by PruneFindingCounts.

CREATE TABLE finding_counts_daily (
  org_id   uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  host_id  uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  day      date NOT NULL,
  critical integer NOT NULL DEFAULT 0 CHECK (critical >= 0),
  high     integer NOT NULL DEFAULT 0 CHECK (high >= 0),
  medium   integer NOT NULL DEFAULT 0 CHECK (medium >= 0),
  low      integer NOT NULL DEFAULT 0 CHECK (low >= 0),
  unknown  integer NOT NULL DEFAULT 0 CHECK (unknown >= 0),
  accepted integer NOT NULL DEFAULT 0 CHECK (accepted >= 0),
  PRIMARY KEY (host_id, day)
);

ALTER TABLE finding_counts_daily ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON finding_counts_daily
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON finding_counts_daily TO haetae_app;
