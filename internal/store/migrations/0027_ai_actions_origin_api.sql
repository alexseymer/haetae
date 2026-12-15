-- A restart through the API is an ai_actions row with origin api (#60, ADR 0004).
-- The handler runs as haetae_app, so that role may insert the row and then
-- set its outcome. It still cannot delete a row.

ALTER TABLE ai_actions DROP CONSTRAINT IF EXISTS ai_actions_origin_check;
ALTER TABLE ai_actions ADD CONSTRAINT ai_actions_origin_check
  CHECK (origin IN ('proposed', 'approved', 'auto', 'api'));

GRANT INSERT (
  org_id, host_id, container_id, kind, level, origin, outcome,
  reason, evidence_ids, detail, approved_by, approved_at
) ON ai_actions TO haetae_app;

GRANT UPDATE (outcome, detail) ON ai_actions TO haetae_app;
