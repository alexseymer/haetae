-- Read-only role (#59, ADR 0004). A viewer sees what a member sees and may
-- only sign out, change their password and delete their own chat link.
-- The CHECK from 0004 is unnamed, so Postgres called it users_role_check.
ALTER TABLE users DROP CONSTRAINT users_role_check,
  ADD CONSTRAINT users_role_check CHECK (role IN ('admin', 'member', 'viewer'));
