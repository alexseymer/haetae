-- Files a scan could not read fully. The scan stays ok; packages can be missing.
-- unreadable_count is the full number; unreadable_files holds at most 20 paths.

ALTER TABLE scans
  ADD COLUMN unreadable_count integer NOT NULL DEFAULT 0,
  ADD COLUMN unreadable_files text[] NOT NULL DEFAULT '{}';
