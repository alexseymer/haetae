-- Known-exploited catalogue (CISA KEV). Public data, not tenant data:
-- the same rows apply to every organisation, so this table has no row-level
-- security. The server's own role writes it. haetae_app may only read it.

CREATE TABLE kev_entries (
  cve_id text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  date_added date NOT NULL,
  updated_at timestamptz NOT NULL
);

GRANT SELECT ON kev_entries TO haetae_app;
