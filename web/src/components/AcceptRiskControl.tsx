import { useId, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { CreateVulnExceptionRequest, RiskScope, VulnFinding } from "../api/securityTypes";
import { formatDateTime } from "../lib/format";
import { acceptedBadgeText } from "../lib/security";
import { Badge } from "./Badge";
import { Modal } from "./Modal";

const DEFAULT_DAYS = 90;
const MAX_DAYS = 365;
const MIN_REASON = 3;
const MAX_REASON = 500;

interface AcceptRiskControlProps {
  finding: VulnFinding;
  /** Image of the container the finding belongs to. */
  imageId: string;
  hostId: string;
  isAdmin: boolean;
  /** Called after an accept or a revoke so the caller reloads the findings. */
  onChanged: () => void;
}

/**
 * The accepted-risk state of one finding (#65): a badge for everyone, and for
 * administrators the action to accept it or to revoke it. Put it in a finding
 * row or card; it does not depend on the markup around it.
 */
export function AcceptRiskControl({
  finding,
  imageId,
  hostId,
  isAdmin,
  onChanged,
}: AcceptRiskControlProps) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onRevoke = async () => {
    if (!finding.exceptionId) return;
    setBusy(true);
    setError(null);
    try {
      await api.revokeVulnException(finding.exceptionId);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not revoke the accepted risk");
    } finally {
      setBusy(false);
    }
  };

  if (finding.accepted) {
    return (
      <div className="row" style={{ gap: "0.5rem", flexWrap: "wrap" }}>
        <Badge variant="info">
          {acceptedBadgeText(finding.acceptedUntil, (iso) => formatDateTime(iso))}
        </Badge>
        {isAdmin && finding.exceptionId ? (
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            onClick={() => void onRevoke()}
          >
            {busy ? "Revoking…" : "Revoke"}
          </button>
        ) : null}
        {error ? (
          <span className="app-error" role="alert">
            {error}
          </span>
        ) : null}
      </div>
    );
  }

  if (!isAdmin) return null;

  return (
    <>
      <button type="button" className="btn btn-secondary" onClick={() => setOpen(true)}>
        Accept risk
      </button>
      {open ? (
        <AcceptRiskDialog
          finding={finding}
          imageId={imageId}
          hostId={hostId}
          onClose={() => setOpen(false)}
          onAccepted={() => {
            setOpen(false);
            onChanged();
          }}
        />
      ) : null}
    </>
  );
}

function AcceptRiskDialog({
  finding,
  imageId,
  hostId,
  onClose,
  onAccepted,
}: {
  finding: VulnFinding;
  imageId: string;
  hostId: string;
  onClose: () => void;
  onAccepted: () => void;
}) {
  const ids = useId();
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(String(DEFAULT_DAYS));
  const [scope, setScope] = useState<RiskScope>(imageId ? "image" : "host");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const trimmed = reason.trim();
    const n = Number(days);
    if (trimmed.length < MIN_REASON || trimmed.length > MAX_REASON) {
      setError(`Give a reason of ${MIN_REASON} to ${MAX_REASON} characters.`);
      return;
    }
    if (!Number.isInteger(n) || n < 1 || n > MAX_DAYS) {
      setError(`Accept for 1 to ${MAX_DAYS} days.`);
      return;
    }
    const body: CreateVulnExceptionRequest = {
      vulnId: finding.vulnId,
      reason: trimmed,
      expiresInDays: n,
    };
    if (scope === "image" || scope === "image_host") body.imageId = imageId;
    if (scope === "host") body.hostId = hostId;

    setBusy(true);
    setError(null);
    try {
      await api.createVulnException(body);
      setReason("");
      setDays(String(DEFAULT_DAYS));
      onAccepted();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not accept the risk");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Accept risk ${finding.vulnId}`} open onClose={onClose}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        <div className="stack" style={{ gap: "0.25rem" }}>
          <label htmlFor={`${ids}-reason`}>Reason</label>
          <input
            id={`${ids}-reason`}
            type="text"
            required
            minLength={MIN_REASON}
            maxLength={MAX_REASON}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
        <div className="stack" style={{ gap: "0.25rem" }}>
          <label htmlFor={`${ids}-days`}>Accept for (days)</label>
          <input
            id={`${ids}-days`}
            type="number"
            required
            min={1}
            max={MAX_DAYS}
            value={days}
            onChange={(e) => setDays(e.target.value)}
          />
        </div>
        <fieldset className="stack" style={{ gap: "0.25rem", border: 0, padding: 0, margin: 0 }}>
          <legend>Applies to</legend>
          {imageId ? (
            <label className="radio">
              <input
                type="radio"
                name={`${ids}-scope`}
                checked={scope === "image"}
                onChange={() => setScope("image")}
              />
              <span>This image</span>
            </label>
          ) : null}
          <label className="radio">
            <input
              type="radio"
              name={`${ids}-scope`}
              checked={scope === "host"}
              onChange={() => setScope("host")}
            />
            <span>This host</span>
          </label>
          <label className="radio">
            <input
              type="radio"
              name={`${ids}-scope`}
              checked={scope === "everywhere"}
              onChange={() => setScope("everywhere")}
            />
            <span>Everywhere in the organisation</span>
          </label>
        </fieldset>
        {error ? (
          <p className="app-error" role="alert">
            {error}
          </p>
        ) : null}
        <div className="row" style={{ justifyContent: "flex-end", gap: "0.5rem" }}>
          <button type="button" className="btn btn-ghost" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Accepting…" : "Accept risk"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
