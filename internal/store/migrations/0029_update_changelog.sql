-- Candidate OCI labels (D-64): source URL and version. Nullable so rows
-- written before this migration stay valid. haetae_app already has table-level
-- SELECT on image_updates (0009), which covers columns added later; there is
-- no column-level grant on this table to extend.
ALTER TABLE image_updates
  ADD COLUMN source_url text,
  ADD COLUMN version text;
