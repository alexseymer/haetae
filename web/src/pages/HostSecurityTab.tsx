import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api/client";
import type {
  ContainerVuln,
  HostImageUpdatesResponse,
  ImageUpdate,
  HostOutboundResponse,
  HostSecurityResponse,
  HostVulnerabilitiesResponse,
  MisconfigFinding,
} from "../api/securityTypes";
import { useAuth } from "../auth";
import { Badge } from "../components/Badge";
import { AcceptRiskControl } from "../components/AcceptRiskControl";
import { DigestPanel } from "../components/DigestPanel";
import { EmptyState } from "../components/EmptyState";
import { Modal } from "../components/Modal";
import { InfoTip } from "../components/InfoTip";
import { SeverityBadge } from "../components/SeverityBadge";
import { Loading } from "../components/Skeleton";
import { usePolling } from "../hooks/usePolling";
import { formatDateTime, formatRelativeTime } from "../lib/format";
import { changelogLink } from "../lib/updates";
import { INTROS } from "../lib/help";
import {
  containerScanStatusLine,
  imageUpdateDecisionLabel,
  isMatchFailedStatus,
  isScanFailedStatus,
  misconfigKindLabel,
  noKnownVulnerabilitiesText,
  scanUnreadableCount,
  scanUnreadableFiles,
  unreadableFilesMoreText,
  unreadableFilesSentence,
  vulnIdHref,
} from "../lib/security";

interface HostSecurityTabProps {
  hostId: string;
  active: boolean;
}

export function HostSecurityTab({ hostId, active }: HostSecurityTabProps) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [security, setSecurity] = useState<HostSecurityResponse | null>(null);
  const [vulns, setVulns] = useState<HostVulnerabilitiesResponse | null>(null);
  const [outbound, setOutbound] = useState<HostOutboundResponse | null>(null);
  const [updates, setUpdates] = useState<HostImageUpdatesResponse | null>(null);
  const [autoPull, setAutoPull] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [pendingScan, setPendingScan] = useState<Record<string, boolean>>({});
  const [scanMsg, setScanMsg] = useState<Record<string, string>>({});
  const [autoPullBusy, setAutoPullBusy] = useState(false);
  const [updateBusy, setUpdateBusy] = useState<Record<string, boolean>>({});
  const [updateStatus, setUpdateStatus] = useState<Record<string, string>>({});
  // Containers updated from this tab, id to name. A successful update replaces
  // the container, so its row disappears; the result is then shown on its own.
  const [startedUpdates, setStartedUpdates] = useState<Record<string, string>>({});
  const [confirmUpdate, setConfirmUpdate] = useState<{ id: string; critical: boolean } | null>(null);
  const [confirmErr, setConfirmErr] = useState("");
  const [updateMsg, setUpdateMsg] = useState<Record<string, string>>({});
  const mountedRef = useRef(true);
  const genRef = useRef(0);
  const updatePollRef = useRef<number | null>(null);
  const refreshUpdateRunsRef = useRef<() => Promise<void>>(async () => {});

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (updatePollRef.current != null) {
        window.clearInterval(updatePollRef.current);
        updatePollRef.current = null;
      }
    };
  }, []);

  const refreshUpdateRuns = useCallback(async () => {
    try {
      const res = await api.hostUpdateRuns(hostId);
      if (!mountedRef.current) return;
      const next: Record<string, string> = {};
      let running = false;
      for (const run of res.runs) {
        if (next[run.containerId] !== undefined) continue;
        next[run.containerId] = updateRunLabel(run.status, run.detail);
        if (!updateRunIsFinal(run.status)) running = true;
      }
      setUpdateStatus(next);
      if (!running && updatePollRef.current != null) {
        window.clearInterval(updatePollRef.current);
        updatePollRef.current = null;
      }
    } catch {
      // A failed read is not a final state; the interval keeps trying.
    }
  }, [hostId]);
  refreshUpdateRunsRef.current = refreshUpdateRuns;

  const startUpdatePoll = () => {
    if (updatePollRef.current != null) return;
    updatePollRef.current = window.setInterval(() => {
      void refreshUpdateRunsRef.current();
    }, 3000);
  };

  // onUpdate starts the update and returns why it did not start ("" if it did).
  const onUpdate = async (cid: string, critical: boolean): Promise<string> => {
    setUpdateBusy((p) => ({ ...p, [cid]: true }));
    try {
      await api.startContainerUpdate(hostId, cid, critical ? { critical: true } : {});
      if (!mountedRef.current) return "";
      setUpdateMsg((m) => ({ ...m, [cid]: "" }));
      const name = updates?.updates.find((u) => u.containerId === cid)?.containerName || cid;
      setStartedUpdates((p) => ({ ...p, [cid]: name }));
      startUpdatePoll();
      await refreshUpdateRuns();
      return "";
    } catch (err) {
      return err instanceof ApiError ? err.message : "Update failed to start";
    } finally {
      if (mountedRef.current) setUpdateBusy((p) => ({ ...p, [cid]: false }));
    }
  };

  // A dialog left open must not come back when the tab or the host changes.
  useEffect(() => {
    setConfirmUpdate(null);
    setConfirmErr("");
  }, [active, hostId]);

  useEffect(() => {
    setStartedUpdates({});
  }, [hostId]);

  const load = useCallback(async () => {
    if (!hostId) return;
    const gen = ++genRef.current;
    try {
      const [sec, v, out, ups, settings] = await Promise.all([
        api.hostSecurity(hostId),
        api.hostVulnerabilities(hostId),
        api.hostOutbound(hostId, 200),
        api.hostImageUpdates(hostId),
        api.updateSettings(),
      ]);
      if (gen !== genRef.current || !mountedRef.current) return;
      setSecurity(sec);
      setVulns(v);
      setOutbound(out);
      setUpdates(ups);
      setAutoPull(settings.autoPull);
      setError(null);
    } catch (err) {
      if (gen !== genRef.current || !mountedRef.current) return;
      setError(err instanceof ApiError ? err.message : "Failed to load security");
    }
  }, [hostId]);

  usePolling(load, 15_000, active && !!hostId, hostId);

  const onScan = async (cid: string) => {
    setPendingScan((p) => ({ ...p, [cid]: true }));
    setScanMsg((m) => ({ ...m, [cid]: "" }));
    try {
      await api.forceContainerScan(hostId, cid);
      setScanMsg((m) => ({ ...m, [cid]: "Scan requested" }));
      void load();
    } catch (err) {
      setScanMsg((m) => ({
        ...m,
        [cid]: err instanceof ApiError ? err.message : "Scan failed to start",
      }));
    } finally {
      setPendingScan((p) => ({ ...p, [cid]: false }));
    }
  };

  const onAutoPull = async (next: boolean) => {
    setAutoPullBusy(true);
    try {
      const res = await api.putUpdateSettings({ autoPull: next });
      if (!mountedRef.current) return;
      setAutoPull(res.autoPull);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(err instanceof ApiError ? err.message : "Failed to update setting");
    } finally {
      if (mountedRef.current) setAutoPullBusy(false);
    }
  };

  const closeConfirm = () => {
    setConfirmUpdate(null);
    setConfirmErr("");
  };

  if (!active) return null;

  const misByContainer = groupMisconfigs(security?.misconfigs ?? []);
  const conntrack = security?.conntrack;
  const degraded =
    conntrack &&
    (conntrack.state === "degraded" || conntrack.state === "unavailable");

  return (
    <div
      className="stack"
      role="tabpanel"
      id="panel-security"
      aria-labelledby="tab-security"
    >
      <p className="tab-intro">{INTROS.hostSecurity}</p>
      <DigestPanel
        heading="Security digest"
        buttonLabel="Create security digest"
        showAttention
        run={() => api.securityDigest(hostId)}
      />
      {error ? (
        <div className="app-error" role="alert" aria-live="assertive">
          {error}
        </div>
      ) : null}

      <section className="stack" aria-labelledby="sec-vulns-heading">
        <div className="row heading-row">
          <h2 id="sec-vulns-heading">Vulnerabilities</h2>
          <InfoTip term="severity" />
        </div>
        {vulns && !vulns.db.configured ? (
          <p className="muted" role="status">
            Vulnerability database not configured
          </p>
        ) : null}
        {vulns?.db.status === "failed" ? (
          <p className="muted" role="status">
            Vulnerability database update failed
            {vulns.db.error ? `: ${vulns.db.error}` : ""}
          </p>
        ) : null}
        {!vulns ? (
          <Loading label="Loading…" variant="table" rows={3} />
        ) : vulns.containers.length === 0 ? (
          <EmptyState title="No running containers to scan">
            Haetae scans the software in running containers. Start a container or deploy an
            app and the first scan runs on its own.
          </EmptyState>
        ) : (
          vulns.containers.map((c) => (
            <VulnCard
              key={c.containerId}
              c={c}
              isAdmin={isAdmin}
              hostId={hostId}
              onChanged={() => void load()}
              expanded={!!expanded[c.containerId]}
              pending={!!pendingScan[c.containerId]}
              message={scanMsg[c.containerId] ?? ""}
              onToggle={() =>
                setExpanded((e) => ({
                  ...e,
                  [c.containerId]: !e[c.containerId],
                }))
              }
              onScan={() => void onScan(c.containerId)}
            />
          ))
        )}
      </section>

      <section className="stack" aria-labelledby="sec-mis-heading">
        <h2 id="sec-mis-heading">Misconfigurations</h2>
        {!security ? (
          <Loading label="Loading…" variant="table" rows={3} />
        ) : Object.keys(misByContainer).length === 0 ? (
          <EmptyState title="No misconfigurations found">
            Haetae checks for risky settings such as published ports, a mounted Docker socket,
            running as root and expiring certificates. None are open right now.
          </EmptyState>
        ) : (
          Object.entries(misByContainer).map(([name, items]) => (
            <div key={name} className="stack" style={{ gap: "0.35rem" }}>
              <h3 style={{ margin: 0, fontSize: "1rem" }}>{name || "(host)"}</h3>
              <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: "0.35rem" }}>
                {items.map((m, i) => (
                  <li key={`${m.kind}-${m.detail}-${i}`} className="row" style={{ gap: "0.5rem" }}>
                    <SeverityBadge severity={m.severity} />
                    <span>
                      {misconfigKindLabel(m.kind)}
                      {m.detail ? `: ${m.detail}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ))
        )}
      </section>

      <section className="stack" aria-labelledby="sec-out-heading">
        <h2 id="sec-out-heading">Outbound connections</h2>
        {degraded ? (
          <div className="app-error" role="status" aria-live="polite">
            Conntrack {conntrack.state}
            {conntrack.reason ? `: ${conntrack.reason}` : ""} <InfoTip term="degraded" />
          </div>
        ) : null}
        {conntrack && conntrack.notMonitored.length > 0 ? (
          <p className="muted" role="status">
            Not monitored (host network): {conntrack.notMonitored.join(", ")}{" "}
            <InfoTip term="notMonitored" />
          </p>
        ) : null}
        {!outbound ? (
          <Loading label="Loading…" variant="table" rows={3} />
        ) : outbound.conns.length === 0 ? (
          <EmptyState title="No outbound connections recorded yet">
            Connections made by your containers to other servers are listed here as they happen.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Container</th>
                  <th>Destination</th>
                  <th>Port</th>
                  <th>Proto</th>
                  <th>Count</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {outbound.conns.map((c) => (
                  <tr key={`${c.containerId}-${c.dstIp}-${c.dstPort}-${c.proto}`}>
                    <td>{c.containerName || c.containerId}</td>
                    <td>{c.dstIp}</td>
                    <td>{c.dstPort}</td>
                    <td>{c.proto}</td>
                    <td>{c.count}</td>
                    <td title={formatDateTime(c.lastSeen)}>
                      {formatRelativeTime(c.lastSeen)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="stack" aria-labelledby="sec-img-heading">
        <div className="row heading-row">
          <h2 id="sec-img-heading">Image updates</h2>
          <InfoTip term="autoPull" />
        </div>
        {isAdmin ? (
          <label className="row" style={{ gap: "0.5rem" }}>
            <input
              type="checkbox"
              checked={autoPull}
              disabled={autoPullBusy}
              onChange={(e) => void onAutoPull(e.target.checked)}
            />
            <span>
              Automatically pull eligible image updates (never restarts
              containers; waits 48 hours unless a verified critical CVE fix)
            </span>
          </label>
        ) : (
          <p className="muted">
            Auto-pull is {autoPull ? "on" : "off"} (admins can change this).
          </p>
        )}
        {updates
          ? Object.entries(startedUpdates)
              .filter(([id]) => updateStatus[id] && !updates.updates.some((u) => u.containerId === id))
              .map(([id, name]) => (
                <p key={id} role="status" style={{ margin: 0 }}>
                  {name}: {updateStatus[id]}
                </p>
              ))
          : null}
        {!updates ? (
          <Loading label="Loading…" variant="table" rows={3} />
        ) : updates.updates.length === 0 ? (
          <EmptyState title="No image update decisions yet">
            Once a running image has been checked against its registry, the decision appears here.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Container</th>
                  <th>Image</th>
                  <th>Changelog</th>
                  <th>Decision</th>
                  <th>Decided</th>
                  {isAdmin ? <th>Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {updates.updates.map((u) => {
                  const changelog = changelogLink(u.sourceUrl, u.version);
                  const status = updateStatus[u.containerId];
                  return (
                    <tr key={u.containerId}>
                      <td>{u.containerName || u.containerId}</td>
                      <td className="image-ref">{u.image}</td>
                      <td>
                        {changelog ? (
                          <a href={changelog} rel="noopener noreferrer" target="_blank">
                            Changelog
                          </a>
                        ) : null}
                      </td>
                      <td>{imageUpdateDecisionLabel(u.decision)}</td>
                      <td title={formatDateTime(u.decidedAt)}>
                        {formatRelativeTime(u.decidedAt)}
                      </td>
                      {isAdmin ? (
                        <td style={{ minWidth: "14rem" }}>
                          {u.decision === "eligible" ? (
                            <button
                              type="button"
                              className="btn btn-secondary"
                              disabled={!!updateBusy[u.containerId]}
                              onClick={() => setConfirmUpdate({ id: u.containerId, critical: false })}
                            >
                              {updateBusy[u.containerId] ? "Updating…" : "Update now"}
                            </button>
                          ) : null}
                          {u.decision === "eligible_critical_fix" ? (
                            <div className="stack">
                              <button
                                type="button"
                                className="btn btn-secondary"
                                disabled={!!updateBusy[u.containerId]}
                                onClick={() => setConfirmUpdate({ id: u.containerId, critical: true })}
                              >
                                {updateBusy[u.containerId] ? "Updating…" : "Apply critical fix"}
                              </button>
                              <span className="muted">
                                Younger than 48 hours; it fixes a critical CVE.
                              </span>
                            </div>
                          ) : null}
                          {status ? (
                            <p className="muted" role="status" style={{ margin: 0 }}>
                              {status}
                            </p>
                          ) : null}
                          {updateMsg[u.containerId] ? (
                            <p className="muted" role="status" style={{ margin: 0 }}>
                              {updateMsg[u.containerId]}
                            </p>
                          ) : null}
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Modal
        title={confirmUpdate?.critical ? "Confirm critical fix" : "Confirm update"}
        open={confirmUpdate != null}
        onClose={closeConfirm}
      >
        {confirmUpdate ? (
          <UpdateConfirm
            // The row is read again on every refresh: what the dialog shows is
            // what the server decides on when the confirmation arrives.
            update={updates?.updates.find((x) => x.containerId === confirmUpdate.id) ?? null}
            critical={confirmUpdate.critical}
            busy={!!updateBusy[confirmUpdate.id]}
            error={confirmErr}
            onCancel={closeConfirm}
            onConfirm={() => {
              const { id, critical } = confirmUpdate;
              setConfirmErr("");
              void onUpdate(id, critical).then((why) => {
                if (!mountedRef.current) return;
                if (why === "") closeConfirm();
                else setConfirmErr(why);
              });
            }}
          />
        ) : null}
      </Modal>
    </div>
  );
}

function updateRunIsFinal(status: string): boolean {
  return (
    status === "healthy" ||
    status === "rolled_back" ||
    status === "rollback_failed" ||
    status === "failed" ||
    status === "refused" ||
    status === "unknown"
  );
}

// updateRunLabel adds the agent's detail once the run is final: the reason of a
// refusal, or what else changed. A detail often starts with the status itself.
export function updateRunLabel(status: string, detail: string): string {
  const words = status.split("_").join(" ");
  if (!detail || !updateRunIsFinal(status)) return `Update ${words}`;
  return detail.startsWith(words) ? `Update ${detail}` : `Update ${words}: ${detail}`;
}

function VulnCard({
  c,
  isAdmin,
  hostId,
  onChanged,
  expanded,
  pending,
  message,
  onToggle,
  onScan,
}: {
  c: ContainerVuln;
  isAdmin: boolean;
  hostId: string;
  onChanged: () => void;
  expanded: boolean;
  pending: boolean;
  message: string;
  onToggle: () => void;
  onScan: () => void;
}) {
  const statusLine = containerScanStatusLine(c, formatRelativeTime, formatDateTime);
  const failed = isScanFailedStatus(c.scan.status) || isMatchFailedStatus(c.match.status);
  const showCounts = c.scan.status === "ok" && c.match.status === "ok";
  const unreadableCount = scanUnreadableCount(c.scan);
  const unreadableFiles = scanUnreadableFiles(c.scan);
  const unreadableMore = unreadableFilesMoreText(unreadableCount, unreadableFiles.length);

  return (
    <div className="stack" style={{ gap: "0.35rem", borderBottom: "1px solid var(--color-border, #ddd)", paddingBottom: "0.75rem" }}>
      <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <div className="row" style={{ gap: "0.5rem", flexWrap: "wrap" }}>
          <strong>{c.name || c.containerId}</strong>
          <span className="muted image-ref">{c.image}</span>
          {showCounts ? (
            <>
              <Badge variant="danger">{`critical ${c.counts.critical}`}</Badge>
              <Badge variant="danger">{`high ${c.counts.high}`}</Badge>
              <Badge variant="warn">{`medium ${c.counts.medium}`}</Badge>
              <Badge variant="info">{`low ${c.counts.low}`}</Badge>
            </>
          ) : null}
        </div>
        {isAdmin ? (
          <button
            type="button"
            className="btn btn-secondary"
            disabled={pending || c.scan.status === "pending"}
            onClick={onScan}
          >
            {pending ? "Scanning…" : "Scan now"}
          </button>
        ) : null}
      </div>
      <p className={failed ? "app-error" : "muted"} role="status" style={{ margin: 0 }}>
        {statusLine}
      </p>
      {c.scan.status === "ok" && unreadableCount > 0 ? (
        <div className="warning-banner" role="status">
          <p style={{ margin: 0 }}>{unreadableFilesSentence(unreadableCount)}</p>
          <details>
            <summary>Show files</summary>
            <ul
              className="stack"
              style={{ listStyle: "none", padding: 0, margin: 0, gap: "0.35rem" }}
            >
              {unreadableFiles.map((path, i) => (
                <li key={`${path}-${i}`} style={{ overflowWrap: "anywhere" }}>{path}</li>
              ))}
              {unreadableMore ? <li>{unreadableMore}</li> : null}
            </ul>
          </details>
        </div>
      ) : null}
      {failed ? <InfoTip term="scanFailed" /> : null}
      {c.scan.status === "ok" && c.match.status !== "ok" && !failed ? (
        <InfoTip term="matchingPending" />
      ) : null}
      {showCounts && c.findings.length === 0 ? (
        <p className="muted" style={{ margin: 0 }}>
          {noKnownVulnerabilitiesText(unreadableCount)}
        </p>
      ) : null}
      {message ? (
        <p className="muted" role="status" style={{ margin: 0 }}>
          {message}
        </p>
      ) : null}
      {showCounts && c.findings.length > 0 ? (
        <>
          <button type="button" className="btn btn-secondary" onClick={onToggle}>
            {expanded ? "Hide findings" : `Show findings (${c.findings.length})`}
          </button>
          {expanded ? (
            <FindingsTable
              findings={c.findings}
              imageId={c.imageId}
              hostId={hostId}
              isAdmin={isAdmin}
              onChanged={onChanged}
            />
          ) : null}
        </>
      ) : null}
    </div>
  );
}

function FindingsTable({
  findings,
  imageId,
  hostId,
  isAdmin,
  onChanged,
}: {
  findings: ContainerVuln["findings"];
  imageId: string;
  hostId: string;
  isAdmin: boolean;
  onChanged: () => void;
}) {
  return (
    <>
      <ul className="finding-cards" aria-label="Findings">
        {findings.map((f) => {
          const href = vulnIdHref(f.vulnId, f.urls);
          return (
            <li key={`${f.vulnId}-${f.package}-${f.version}`} className="finding-card">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <strong className="mono finding-card-id">
                  {href ? (
                    <a href={href} rel="noopener noreferrer" target="_blank">
                      {f.vulnId}
                    </a>
                  ) : (
                    f.vulnId
                  )}
                </strong>
                <SeverityBadge severity={f.severity} />
              </div>
              <div className="muted">
                {f.package} {f.version}
              </div>
              {f.fixedVersion ? <div className="muted">Fixed in {f.fixedVersion}</div> : null}
              <AcceptRiskControl
                finding={f}
                imageId={imageId}
                hostId={hostId}
                isAdmin={isAdmin}
                onChanged={onChanged}
              />
            </li>
          );
        })}
      </ul>
      <div className="table-wrap findings-table">
        <table className="data">
          <thead>
            <tr>
              <th>CVE</th>
              <th>Severity</th>
              <th>Package</th>
              <th>Version</th>
              <th>Fixed</th>
              <th>Description</th>
              <th>Risk</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => {
              const href = vulnIdHref(f.vulnId, f.urls);
              return (
                <tr key={`${f.vulnId}-${f.package}-${f.version}`}>
                  <td>
                    {href ? (
                      <a href={href} rel="noopener noreferrer" target="_blank">
                        {f.vulnId}
                      </a>
                    ) : (
                      f.vulnId
                    )}
                  </td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td>{f.package}</td>
                  <td>{f.version}</td>
                  <td>{f.fixedVersion || "—"}</td>
                  <td>{f.description}</td>
                  <td>
                    <AcceptRiskControl
                      finding={f}
                      imageId={imageId}
                      hostId={hostId}
                      isAdmin={isAdmin}
                      onChanged={onChanged}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}

function groupMisconfigs(ms: MisconfigFinding[]): Record<string, MisconfigFinding[]> {
  const out: Record<string, MisconfigFinding[]> = {};
  for (const m of ms) {
    const key = m.containerName || m.containerId || "(host)";
    (out[key] ??= []).push(m);
  }
  return out;
}

function shortDigest(d: string): string {
  if (d === "") return "—";
  const hex = d.startsWith("sha256:") ? d.slice(7) : d;
  return "sha256:" + hex.slice(0, 12);
}

export function UpdateConfirm({
  update: u,
  critical,
  busy,
  error,
  onCancel,
  onConfirm,
}: {
  update: ImageUpdate | null;
  critical: boolean;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const stillOffered =
    u != null && (critical ? u.decision === "eligible_critical_fix" : u.decision === "eligible");
  if (u == null || !stillOffered) {
    return (
      <div className="stack">
        <p>This update is no longer offered. Close the dialog to see the current state.</p>
        <div className="row">
          <button type="button" className="btn btn-secondary" onClick={onCancel}>
            Close
          </button>
        </div>
      </div>
    );
  }
  const changelog = changelogLink(u.sourceUrl, u.version);
  return (
    <div className="stack">
      <div className="stack">
        <p style={{ margin: 0 }}>
          <span className="muted">Container </span>
          {u.containerName || u.containerId}
        </p>
        <p style={{ margin: 0 }}>
          <span className="muted">Image </span>
          <span className="image-ref">{u.image}</span>
        </p>
        <p style={{ margin: 0 }}>
          <span className="muted">Running </span>
          <span className="mono" title={u.runningDigest}>
            {shortDigest(u.runningDigest)}
          </span>
        </p>
        <p style={{ margin: 0 }}>
          <span className="muted">Update to </span>
          <span className="mono" title={u.candidateDigest}>
            {shortDigest(u.candidateDigest)}
          </span>
          {u.version ? <span className="muted"> (version {u.version})</span> : null}
        </p>
        <p style={{ margin: 0 }}>
          <span className="muted">Changelog </span>
          {changelog ? (
            <a href={changelog} rel="noopener noreferrer" target="_blank">
              Read the changelog
            </a>
          ) : (
            <span className="muted">the image names none</span>
          )}
        </p>
      </div>
      {critical ? (
        <p className="muted">This image is younger than 48 hours; it fixes a critical CVE.</p>
      ) : null}
      <p className="muted">
        The container is recreated with the new image. If it does not become healthy, Haetae
        puts the previous image back. Volumes and data are kept; Haetae cannot undo changes the
        new version makes to its data.
      </p>
      {error ? (
        <div className="app-error" role="alert">
          {error}
        </div>
      ) : null}
      <div className="row">
        <button type="button" className="btn" disabled={busy} onClick={onConfirm}>
          {busy ? "Starting…" : critical ? "Apply fix" : "Update"}
        </button>
        <button type="button" className="btn btn-secondary" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}
