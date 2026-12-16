import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, api } from "../../api/client";
import type { APIToken, TokenScope } from "../../api/types";
import { EmptyState } from "../../components/EmptyState";
import { Modal } from "../../components/Modal";
import { Loading } from "../../components/Skeleton";
import { formatDateTime, formatRelativeTime } from "../../lib/format";
import { expiryLabel, scopeLabel } from "../../lib/tokens";

const SCOPES: TokenScope[] = ["read", "restart", "update", "admin"];

async function copySecret(value: string, input: HTMLInputElement | null): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Fall through to a selection. The secret stays in the field either way.
  }
  if (!input) return false;
  input.focus();
  input.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  }
}

/** API tokens for scripts (GET/POST/DELETE /api/tokens, administrators). */
export function TokensSection({ isAdmin }: { isAdmin: boolean }) {
  const [tokens, setTokens] = useState<APIToken[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const [name, setName] = useState("");
  const [scope, setScope] = useState<TokenScope>("read");
  const [days, setDays] = useState("30");
  const [submitting, setSubmitting] = useState(false);
  // The secret is React state only. It is cleared on dismiss and when this
  // section unmounts (leaving the tab). Never localStorage or sessionStorage.
  const [secret, setSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const secretRef = useRef<HTMLInputElement>(null);
  const [revokeTarget, setRevokeTarget] = useState<APIToken | null>(null);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  useEffect(() => {
    if (!isAdmin) {
      setSecret(null);
      return;
    }
    let active = true;
    api
      .listTokens()
      .then((res) => {
        if (!active) return;
        setTokens(res.tokens);
        setLoadError(null);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setLoadError(err instanceof ApiError ? err.message : "Failed to load API tokens");
      });
    return () => {
      active = false;
    };
  }, [isAdmin, version]);

  const dismissSecret = () => {
    setSecret(null);
    setCopied(false);
    setCopyError(null);
  };

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const trimmed = name.trim();
    const length = Array.from(trimmed).length;
    if (length < 1 || length > 64) {
      setFormError("name must be 1 to 64 characters");
      return;
    }
    const ttlDays = Number(days);
    if (!Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 90) {
      setFormError("ttlDays must be 1 to 90");
      return;
    }
    setSubmitting(true);
    try {
      const created = await api.createToken({ name: trimmed, scope, ttlDays });
      setSecret(created.token);
      setCopied(false);
      setCopyError(null);
      setName("");
      setDays("30");
      setScope("read");
      setVersion((v) => v + 1);
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : "Failed to create token");
    } finally {
      setSubmitting(false);
    }
  };

  const onCopy = async () => {
    if (!secret) return;
    const ok = await copySecret(secret, secretRef.current);
    if (ok) {
      setCopied(true);
      setCopyError(null);
      return;
    }
    setCopyError("Could not copy. Select the token and copy it yourself.");
  };

  const closeRevoke = () => {
    if (revoking) return;
    setRevokeOpen(false);
    setRevokeError(null);
  };

  const onConfirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    setRevokeError(null);
    try {
      await api.revokeToken(revokeTarget.id);
      setRevokeOpen(false);
      setVersion((v) => v + 1);
    } catch (err) {
      setRevokeError(err instanceof ApiError ? err.message : "Failed to revoke token");
    } finally {
      setRevoking(false);
    }
  };

  if (!isAdmin) {
    return (
      <EmptyState title="Admins only">
        API tokens are managed by administrators of this Organisation.
      </EmptyState>
    );
  }

  return (
    <>
      {secret ? (
        <section className="card" style={{ marginBottom: "1.5rem" }} aria-label="New API token">
          <h2>New token</h2>
          <p>Shown once. Store it now.</p>
          <div className="field">
            <label htmlFor="new-api-token">API token</label>
            <input
              id="new-api-token"
              ref={secretRef}
              readOnly
              value={secret}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          {copyError ? (
            <div className="app-error" role="alert" aria-live="assertive">
              {copyError}
            </div>
          ) : null}
          <div className="row">
            <button type="button" className="btn btn-secondary" onClick={() => void onCopy()}>
              {copied ? "Copied" : "Copy"}
            </button>
            <button type="button" className="btn btn-ghost" onClick={dismissSecret}>
              Dismiss
            </button>
          </div>
        </section>
      ) : null}

      <section className="card" style={{ marginBottom: "1.5rem" }}>
        <h2>Create an API token</h2>
        <form onSubmit={(e) => void onCreate(e)}>
          <div className="field">
            <label htmlFor="token-name">Name</label>
            <input
              id="token-name"
              name="name"
              type="text"
              autoComplete="off"
              maxLength={64}
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label htmlFor="token-scope">Scope</label>
            <select
              id="token-scope"
              name="scope"
              value={scope}
              onChange={(e) => setScope(e.target.value as TokenScope)}
            >
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <p className="field-hint">{scopeLabel(scope)}</p>
          </div>
          <div className="field">
            <label htmlFor="token-days">Days</label>
            <input
              id="token-days"
              name="ttlDays"
              type="number"
              min={1}
              max={90}
              required
              value={days}
              onChange={(e) => setDays(e.target.value)}
            />
            <p className="field-hint">From 1 to 90. The default is 30.</p>
          </div>
          {formError ? (
            <div className="app-error" role="alert" aria-live="assertive">
              {formError}
            </div>
          ) : null}
          {secret ? (
            <p className="field-hint">Dismiss the new token above before you create another one.</p>
          ) : null}
          <button type="submit" className="btn" disabled={submitting || secret !== null}>
            {submitting ? "Creating…" : "Create token"}
          </button>
        </form>
      </section>

      <section className="card">
        <h2>API tokens</h2>
        {loadError ? (
          <div className="app-error" role="alert" aria-live="assertive">
            {loadError}
          </div>
        ) : null}
        {tokens == null && !loadError ? (
          <Loading label="Loading API tokens" />
        ) : null}
        {tokens != null && tokens.length === 0 ? (
          <EmptyState title="No API tokens">
            A token lets a script call the API until it expires or you revoke it.
          </EmptyState>
        ) : null}
        {tokens != null && tokens.length > 0 ? (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Scope</th>
                  <th>Expires</th>
                  <th>Last used</th>
                  <th>Revoked</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td>{t.name}</td>
                    <td>{t.scope}</td>
                    <td title={formatDateTime(t.expiresAt)}>{expiryLabel(t.expiresAt, Date.now())}</td>
                    <td title={formatDateTime(t.lastUsedAt)}>{formatRelativeTime(t.lastUsedAt)}</td>
                    <td title={formatDateTime(t.revokedAt)}>
                      {t.revokedAt ? formatRelativeTime(t.revokedAt) : "—"}
                    </td>
                    <td>
                      {t.revokedAt ? null : (
                        <button
                          type="button"
                          className="btn btn-secondary"
                          aria-label={`Revoke ${t.name}`}
                          onClick={() => {
                            setRevokeError(null);
                            setRevokeTarget(t);
                            setRevokeOpen(true);
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <Modal title="Revoke token" open={revokeOpen} onClose={closeRevoke}>
        <div className="stack">
          <p>
            Revoke <strong>{revokeTarget?.name}</strong>? Scripts using it stop working. This
            cannot be undone.
          </p>
          {revokeError ? (
            <div className="app-error" role="alert" aria-live="assertive">
              {revokeError}
            </div>
          ) : null}
          <div className="row">
            <button
              type="button"
              className="btn"
              disabled={revoking || revokeTarget == null}
              onClick={() => void onConfirmRevoke()}
            >
              {revoking ? "Revoking…" : "Revoke token"}
            </button>
            <button type="button" className="btn btn-secondary" onClick={closeRevoke}>
              Cancel
            </button>
          </div>
        </div>
      </Modal>
    </>
  );
}
