-- The mode the agent reports on Hello (D-163): observe, restart or deploy.
-- NULL for agents that do not report one (before 0.10).
ALTER TABLE hosts ADD COLUMN agent_mode text
  CHECK (agent_mode IN ('observe', 'restart', 'deploy'));
