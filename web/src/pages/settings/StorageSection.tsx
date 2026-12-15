import { useEffect, useState } from "react";
import { ApiError, api } from "../../api/client";
import type { StorageResponse } from "../../api/types";
import { EmptyState } from "../../components/EmptyState";
import { Loading } from "../../components/Skeleton";
import { formatBytes } from "../../lib/format";

/** Database size and largest tables (GET /api/settings/storage, admins). */
export function StorageSection({ isAdmin }: { isAdmin: boolean }) {
  const [storage, setStorage] = useState<StorageResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isAdmin) return;
    let active = true;
    api
      .storage()
      .then((res) => {
        if (!active) return;
        setStorage(res);
        setError(null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof ApiError ? err.message : "Failed to load storage size");
      });
    return () => {
      active = false;
    };
  }, [isAdmin]);

  if (!isAdmin) {
    return (
      <EmptyState title="Admins only">
        The storage size is visible to administrators of this Organisation.
      </EmptyState>
    );
  }

  if (error) {
    return (
      <div className="app-error" role="alert">
        {error}
      </div>
    );
  }

  if (storage == null) {
    return <Loading label="Loading storage size" />;
  }

  return (
    <section className="card">
      <h2>Database size</h2>
      <p>
        The database uses <strong>{formatBytes(storage.databaseBytes)}</strong>.
      </p>
      {storage.tables.length === 0 ? (
        <p className="muted">No tables found.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Table</th>
                <th>Size</th>
              </tr>
            </thead>
            <tbody>
              {storage.tables.map((t) => (
                <tr key={t.name}>
                  <td>{t.name}</td>
                  <td>{formatBytes(t.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="muted">
        Retention for logs and metrics is set with environment variables; see the environment
        variable reference.
      </p>
    </section>
  );
}
