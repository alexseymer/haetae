-- An administrator changes a user's role and disables or re-enables them
-- (I-05). 0005 granted haetae_app only SELECT and INSERT on users. Password
-- changes stay on the server's own role, which can update every column.
GRANT UPDATE (role, disabled_at) ON users TO haetae_app;

-- Backstop for the application role: a query that skips the store's
-- last-administrator check still cannot leave an organisation with none.
-- The trigger fires only for haetae_app. The server's own role bypasses RLS
-- and is what password changes and tests use to mark a user disabled; it is
-- not subject to this trigger. Deferred so two concurrent updates are judged
-- on the committed state. store.UpdateUser maps the exception to ErrLastAdmin.
CREATE FUNCTION users_keep_one_admin() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF current_user <> 'haetae_app' THEN
    RETURN NULL;
  END IF;
  -- FOR SHARE conflicts with the row lock of a concurrent role or
  -- disabled_at update, so two transactions cannot both pass on a stale view.
  PERFORM 1 FROM users
    WHERE org_id = NEW.org_id
      AND role = 'admin'
      AND disabled_at IS NULL
    FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the last administrator cannot be demoted or disabled'
      USING ERRCODE = '23514', CONSTRAINT = 'users_one_admin';
  END IF;
  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION users_keep_one_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION users_keep_one_admin() TO haetae_app;

CREATE CONSTRAINT TRIGGER users_one_admin
  AFTER UPDATE OF role, disabled_at ON users
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  EXECUTE FUNCTION users_keep_one_admin();
