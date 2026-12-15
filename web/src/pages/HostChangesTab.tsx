import { useCallback, useRef, useState } from "react";
import type { Change, HostChangesResponse } from "../api/changesTypes";
import { Badge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import { Loading } from "../components/Skeleton";
import { usePolling } from "../hooks/usePolling";
import { groupByStack, kindLabel, stackLabel } from "../lib/changes";
import { formatDateTime } from "../lib/format";

interface HostChangesTabProps {
  hostId: string;
  active: boolean;
}

async function fetchChanges(hostId: string): Promise<HostChangesResponse> {
  const res = await fetch(`/api/hosts/${encodeURIComponent(hostId)}/changes`, {
    credentials: "same-origin",
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? (JSON.parse(text) as unknown) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const message =
      data &&
      typeof data === "object" &&
      "error" in data &&
      typeof (data as { error: unknown }).error === "string"
        ? (data as { error: string }).error
        : "Failed to load changes";
    throw new Error(message);
  }
  return data as HostChangesResponse;
}

export function HostChangesTab({ hostId, active }: HostChangesTabProps) {
  const [data, setData] = useState<HostChangesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const genRef = useRef(0);

  const load = useCallback(async () => {
    if (!hostId) return;
    const gen = ++genRef.current;
    try {
      const res = await fetchChanges(hostId);
      if (gen !== genRef.current || !mountedRef.current) return;
      setData(res);
      setError(null);
    } catch (err) {
      if (gen !== genRef.current || !mountedRef.current) return;
      setError(err instanceof Error ? err.message : "Failed to load changes");
    }
  }, [hostId]);

  usePolling(load, 60_000, active && !!hostId, hostId);

  if (!active) return null;

  const textHref = `/api/hosts/${encodeURIComponent(hostId)}/changes?format=text`;

  return (
    <div
      className="stack"
      role="tabpanel"
      id="panel-changes"
      aria-labelledby="tab-changes"
    >
      <p className="tab-intro">
        What changed on this Host since the previous daily snapshot: new or gone containers,
        image and port changes, and new findings.
      </p>
      {error ? (
        <div className="app-error" role="alert" aria-live="assertive">
          {error}
        </div>
      ) : null}
      {!data ? (
        <Loading label="Loading…" variant="table" rows={3} />
      ) : data.baseline ? (
        <EmptyState title="The first snapshot is the baseline. Changes appear from the next day." />
      ) : data.changes.length === 0 ? (
        <EmptyState title={`No changes since ${formatDateTime(data.from)}`} />
      ) : (
        groupByStack(data.changes).map(([stack, items]) => (
          <section key={stack} className="stack" aria-label={stackLabel(stack)}>
            <h2 style={{ margin: 0, fontSize: "1rem" }}>{stackLabel(stack)}</h2>
            <ChangesTable changes={items} />
          </section>
        ))
      )}
      <p className="muted" style={{ margin: 0 }}>
        <a href={textHref} rel="noopener noreferrer" target="_blank">
          as text
        </a>
      </p>
    </div>
  );
}

function ChangesTable({ changes }: { changes: Change[] }) {
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th>Kind</th>
            <th>Container</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {changes.map((c, i) => (
            <tr key={`${c.kind}-${c.container ?? ""}-${c.detail}-${i}`}>
              <td>
                {kindLabel(c.kind)}
                {c.deployed ? (
                  <>
                    {" "}
                    <Badge variant="info">deployed</Badge>
                  </>
                ) : null}
              </td>
              <td>{c.container ?? ""}</td>
              <td>{c.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
