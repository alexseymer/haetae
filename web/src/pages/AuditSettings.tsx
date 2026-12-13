import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api/client";
import type { AuditCursor, AuditEntry } from "../api/auditTypes";
import { EmptyState } from "../components/EmptyState";
import { Loading } from "../components/Skeleton";
import { formatDateTime } from "../lib/format";

/** Read-only Organisation audit log (admins). */
export function AuditSettingsSection({ isAdmin }: { isAdmin: boolean }) {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [next, setNext] = useState<AuditCursor | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionKind, setActionKind] = useState("");
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    try {
      const res = await api.audit({
        actionKind: actionKind || undefined,
        limit: 100,
      });
      if (!mountedRef.current) return;
      setEntries(res.entries);
      setNext(res.next ?? null);
      setError(null);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(err instanceof ApiError ? err.message : "Failed to load audit log");
    }
  }, [isAdmin, actionKind]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadMore = useCallback(async () => {
    if (!isAdmin || !next || loadingMore) return;
    setLoadingMore(true);
    try {
      const res = await api.audit({
        actionKind: actionKind || undefined,
        limit: 100,
        before: next.at,
        beforeId: next.id,
      });
      if (!mountedRef.current) return;
      setEntries((prev) => [...(prev ?? []), ...res.entries]);
      setNext(res.next ?? null);
      setError(null);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(err instanceof ApiError ? err.message : "Failed to load audit log");
    } finally {
      if (mountedRef.current) setLoadingMore(false);
    }
  }, [isAdmin, next, loadingMore, actionKind]);

  if (!isAdmin) {
    return (
      <EmptyState
        title="Admins only"
        text="The audit log is visible to administrators of this Organisation."
      />
    );
  }

  if (error) {
    return (
      <div className="app-error" role="alert">
        {error}
      </div>
    );
  }

  if (entries == null) {
    return <Loading label="Loading audit log" />;
  }

  return (
    <div>
      <div className="row" style={{ marginBottom: "1rem", gap: "0.75rem", flexWrap: "wrap" }}>
        <label className="field" style={{ margin: 0 }}>
          <span className="field-label">Action</span>
          <select
            value={actionKind}
            onChange={(e) => setActionKind(e.target.value)}
            aria-label="Filter by action kind"
          >
            <option value="">All</option>
            <option value="deploy">deploy</option>
            <option value="rollback">rollback</option>
            <option value="restart">restart</option>
            <option value="approval">approval</option>
            <option value="setting_change">setting_change</option>
          </select>
        </label>
      </div>
      {entries.length === 0 ? (
        <EmptyState title="No entries" text="Actions you take will show up here." />
      ) : (
        <>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Action</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Trigger</th>
                  <th scope="col">Target</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id}>
                    <td>{formatDateTime(e.at)}</td>
                    <td>
                      <code>{e.actionKind}</code>
                    </td>
                    <td>
                      {e.actorKind}
                      {e.actorId ? (
                        <>
                          {" "}
                          <span className="muted">({e.actorId.slice(0, 8)}…)</span>
                        </>
                      ) : null}
                    </td>
                    <td>{e.trigger}</td>
                    <td className="mono">{e.target || "—"}</td>
                    <td>{e.result || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {next ? (
            <div style={{ marginTop: "1rem" }}>
              <button type="button" className="btn" onClick={() => void loadMore()} disabled={loadingMore}>
                {loadingMore ? "Loading…" : "Load more"}
              </button>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
