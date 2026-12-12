-- Who approved an operator action (S7). Existing rows keep NULL; the claim
-- path sets both columns atomically when origin becomes 'approved'.

ALTER TABLE ai_actions
  ADD COLUMN approved_by uuid REFERENCES users(id),
  ADD COLUMN approved_at timestamptz;
