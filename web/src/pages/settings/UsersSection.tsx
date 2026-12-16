import { useState } from "react";
import { ApiError, api } from "../../api/client";
import type { Role, User } from "../../api/types";
import { Badge } from "../../components/Badge";

const ROLES: Array<{ value: Role; label: string }> = [
  { value: "member", label: "member" },
  { value: "admin", label: "admin" },
  { value: "viewer", label: "Viewer (read only)" },
];

function isRole(value: string): value is Role {
  return value === "admin" || value === "member" || value === "viewer";
}

/** Users of this Organisation. Role and disable controls are administrators only. */
export function UsersSection({
  users,
  error,
  isAdmin,
  onChanged,
}: {
  users: User[];
  error: string | null;
  isAdmin: boolean;
  onChanged: () => Promise<void> | void;
}) {
  const [actionError, setActionError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [draftRole, setDraftRole] = useState<{ id: string; role: Role } | null>(null);

  const run = async (user: User, body: { role?: Role; disabled?: boolean }) => {
    setActionError(null);
    setSavingId(user.id);
    try {
      await api.updateUser(user.id, body);
      await onChanged();
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : "Failed to update user");
    } finally {
      setSavingId(null);
      setDraftRole(null);
    }
  };

  return (
    <section className="card" style={{ marginBottom: "1.5rem" }}>
      <h2>Users</h2>
      {error ? (
        <div className="app-error" role="alert" aria-live="assertive">
          {error}
        </div>
      ) : null}
      {actionError ? (
        <div className="app-error" role="alert" aria-live="assertive">
          {actionError}
        </div>
      ) : null}
      <div className="table-wrap">
        <table className="data">
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
              {isAdmin ? <th>Actions</th> : null}
            </tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>
                  {u.email}
                  {u.disabled ? (
                    <>
                      {" "}
                      <Badge variant="offline">disabled</Badge>
                    </>
                  ) : null}
                </td>
                <td>
                  {isAdmin ? (
                    <>
                      <label className="sr-only" htmlFor={`user-role-${u.id}`}>
                        Role for {u.email}
                      </label>
                      <select
                        id={`user-role-${u.id}`}
                        value={draftRole?.id === u.id ? draftRole.role : u.role}
                        disabled={savingId === u.id}
                        onChange={(e) => {
                          const next = e.target.value;
                          if (!isRole(next) || next === u.role) return;
                          setDraftRole({ id: u.id, role: next });
                          void run(u, { role: next });
                        }}
                      >
                        {ROLES.map((r) => (
                          <option key={r.value} value={r.value}>
                            {r.label}
                          </option>
                        ))}
                      </select>
                    </>
                  ) : (
                    <Badge variant="info">{u.role}</Badge>
                  )}
                </td>
                {isAdmin ? (
                  <td>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      disabled={savingId === u.id}
                      aria-label={`${u.disabled ? "Enable" : "Disable"} ${u.email}`}
                      onClick={() => void run(u, { disabled: !u.disabled })}
                    >
                      {u.disabled ? "Enable" : "Disable"}
                    </button>
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
