-- Explicit match state when Grype cannot match an SBOM distro. Must never
-- look like a clean zero-finding result (S8 / H4).

ALTER TABLE image_match_state DROP CONSTRAINT IF EXISTS image_match_state_status_check;
ALTER TABLE image_match_state ADD CONSTRAINT image_match_state_status_check
  CHECK (status IN ('ok', 'failed', 'unsupported', 'pending')) NOT VALID;
ALTER TABLE image_match_state VALIDATE CONSTRAINT image_match_state_status_check;
