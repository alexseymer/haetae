import { useEffect, useId, useState } from "react";
import { ApiError, api } from "../api/client";
import type { PutUpdatePolicyRequest, UpdatePolicy, UpdatePolicyMode } from "../api/securityTypes";
import { Badge } from "./Badge";
import { Modal } from "./Modal";

const PAUSE_REASONS: Record<string, string> = {
  rolled_back: "the last update was rolled back",
  rollback_failed: "the last update failed and could not be rolled back",
  failed: "the last update failed",
  unknown: "the outcome of the last update is unknown",
};

export function updatePolicySummary(policy: UpdatePolicy | null): string {
  if (!policy || policy.mode !== "auto") return "Updates: manual";
  const versions = policy.patchOnly ? "patch versions only" : "all versions";
  if (policy.window) return `Updates: automatic, ${versions}, ${policy.window} UTC`;
  return `Updates: automatic, ${versions}`;
}

export function pauseReasonText(reason: string): string {
  return PAUSE_REASONS[reason] ?? reason;
}

function hhmm(value: string): string {
  return value.length >= 5 ? value.slice(0, 5) : value;
}

function splitWindow(window: string): { from: string; to: string } {
  if (window.length === 11 && window[5] === "-") {
    return { from: window.slice(0, 5), to: window.slice(6) };
  }
  return { from: "", to: "" };
}

interface StackUpdatePolicyProps {
  hostId: string;
  stack: string;
  policy: UpdatePolicy | null;
  isAdmin: boolean;
  deployMode: boolean;
  onSaved: () => void;
}

export function StackUpdatePolicy({
  hostId,
  stack,
  policy,
  isAdmin,
  deployMode,
  onSaved,
}: StackUpdatePolicyProps) {
  const [changeOpen, setChangeOpen] = useState(false);
  const [resumeOpen, setResumeOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setChangeOpen(false);
    setResumeOpen(false);
    setBusy(false);
    setError("");
  }, [hostId]);

  const closeDialogs = () => {
    setChangeOpen(false);
    setResumeOpen(false);
    setError("");
  };

  const save = async (body: PutUpdatePolicyRequest) => {
    setBusy(true);
    setError("");
    try {
      await api.putUpdatePolicy(hostId, stack, body);
      closeDialogs();
      onSaved();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to save update policy");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <div className="row">
        <span>{updatePolicySummary(policy)}</span>
        {isAdmin ? (
          <button
            type="button"
            className="btn btn-secondary"
            aria-label={`Change updates for ${stack}`}
            onClick={() => {
              setError("");
              setChangeOpen(true);
            }}
          >
            Change
          </button>
        ) : null}
      </div>
      {policy?.paused ? (
        <div className="row">
          <Badge variant="warn">automatic updates paused</Badge>
          <span>{pauseReasonText(policy.pausedReason)}</span>
          {isAdmin ? (
            <button
              type="button"
              className="btn btn-secondary"
              aria-label={`Resume updates for ${stack}`}
              onClick={() => {
                setError("");
                setResumeOpen(true);
              }}
            >
              Resume
            </button>
          ) : null}
        </div>
      ) : null}

      <Modal title={`Updates for ${stack}`} open={changeOpen} onClose={closeDialogs}>
        {changeOpen ? (
          <ChangePolicyForm
            policy={policy}
            deployMode={deployMode}
            busy={busy}
            error={error}
            onCancel={closeDialogs}
            onSave={(body) => void save(body)}
          />
        ) : null}
      </Modal>

      <Modal title={`Resume updates for ${stack}`} open={resumeOpen} onClose={closeDialogs}>
        {resumeOpen && policy ? (
          <div className="stack dialog-stack">
            <p>
              The failed image is not tried again automatically. The next one is.
            </p>
            {error ? (
              <div className="app-error" role="alert">
                {error}
              </div>
            ) : null}
            <div className="row dialog-actions">
              <button
                type="button"
                className="btn"
                disabled={busy}
                onClick={() =>
                  void save({
                    mode: policy.mode === "auto" ? "auto" : "manual",
                    window: policy.window,
                    patchOnly: policy.patchOnly,
                    resume: true,
                  })
                }
              >
                {busy ? "Saving…" : "Resume"}
              </button>
              <button type="button" className="btn btn-secondary" onClick={closeDialogs}>
                Cancel
              </button>
            </div>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}

function ChangePolicyForm({
  policy,
  deployMode,
  busy,
  error,
  onCancel,
  onSave,
}: {
  policy: UpdatePolicy | null;
  deployMode: boolean;
  busy: boolean;
  error: string;
  onCancel: () => void;
  onSave: (body: PutUpdatePolicyRequest) => void;
}) {
  const ids = useId();
  const initialWindow = splitWindow(policy?.window ?? "");
  const [mode, setMode] = useState<UpdatePolicyMode>(policy?.mode === "auto" ? "auto" : "manual");
  const [patchOnly, setPatchOnly] = useState(policy ? policy.patchOnly : true);
  const [windowOn, setWindowOn] = useState((policy?.window ?? "") !== "");
  const [from, setFrom] = useState(initialWindow.from);
  const [to, setTo] = useState(initialWindow.to);
  const [localError, setLocalError] = useState("");

  const shownError = localError || error;

  const submit = () => {
    setLocalError("");
    if (mode === "auto" && !deployMode) {
      setLocalError("Automatic updates need deploy mode on this host.");
      return;
    }
    // Manual keeps the stored window, so switching back does not lose it.
    let window = mode === "manual" ? (policy?.window ?? "") : "";
    if (mode === "auto" && windowOn) {
      const start = hhmm(from);
      const end = hhmm(to);
      if (!start || !end) {
        setLocalError("Set both times.");
        return;
      }
      if (start === end) {
        setLocalError("From and To must be different.");
        return;
      }
      window = `${start}-${end}`;
    }
    onSave({
      mode,
      window,
      patchOnly: mode === "auto" ? patchOnly : (policy?.patchOnly ?? true),
    });
  };

  return (
    <form
      className="stack dialog-stack dialog-form"
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      <fieldset className="settings-fieldset">
        <legend>Mode</legend>
        <label className="radio">
          <input
            type="radio"
            name={`${ids}-mode`}
            checked={mode === "manual"}
            onChange={() => setMode("manual")}
          />
          Manual
        </label>
        <label className="radio">
          <input
            type="radio"
            name={`${ids}-mode`}
            checked={mode === "auto"}
            disabled={!deployMode}
            onChange={() => setMode("auto")}
          />
          Automatic
        </label>
        {!deployMode ? (
          <p className="field-hint">Automatic updates need deploy mode on this host.</p>
        ) : null}
      </fieldset>
      {mode === "auto" ? (
        <>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={patchOnly}
              onChange={(e) => setPatchOnly(e.target.checked)}
            />
            Patch versions only (1.2.3 to 1.2.4)
          </label>
          <p className="field-hint">Images without a version label stay manual.</p>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={windowOn}
              onChange={(e) => setWindowOn(e.target.checked)}
            />
            Only in a daily time window
          </label>
          {windowOn ? (
            <div className="row">
              <div className="field">
                <label htmlFor={`${ids}-from`}>From (UTC)</label>
                <input
                  id={`${ids}-from`}
                  type="time"
                  value={from}
                  onChange={(e) => setFrom(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor={`${ids}-to`}>To (UTC)</label>
                <input
                  id={`${ids}-to`}
                  type="time"
                  value={to}
                  onChange={(e) => setTo(e.target.value)}
                />
              </div>
            </div>
          ) : null}
        </>
      ) : null}
      <p className="muted">
        Updates start 48 hours after an image appears, only while the container is healthy.
        They roll back if the new one is not healthy, and pause after a failure. Data changes
        cannot be undone.
      </p>
      {shownError ? (
        <div className="app-error" role="alert">
          {shownError}
        </div>
      ) : null}
      <div className="row dialog-actions">
        <button type="submit" className="btn" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        <button type="button" className="btn btn-secondary" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
