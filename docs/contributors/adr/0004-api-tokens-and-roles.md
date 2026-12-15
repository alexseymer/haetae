# ADR 0004: API tokens, a read-only role and a restart endpoint

Status: Accepted · 2026-12-15 (the maintainer decided D-59 and D-60 as recommended in `docs/contributors/agents/README.md`)

## Context

The API (`internal/api`) accepts only the browser session cookie `haetae_session`. A script, a CLI or an assistant (the optional MCP server of #60) would have to sign in as a user and keep a cookie. Roles are only `admin` and `member`; there is no read-only role, and no way to disable a user or change a role although `users.disabled_at` exists. Restarting a container is possible only through the operator's chat approval.

Hard constraints that apply: the operator and every client act only within the rules the maintainer set; every action is recorded with actor and trigger (the audit log, ADR in `docs/contributors/design`); tenants never see each other (row-level security).

## Decision

### Tokens

- A token is `hae_` followed by 32 random bytes, base64url without padding. It is shown **once**, on creation. The server stores only its SHA-256 (`auth.HashToken`, as for sessions) in `api_tokens`.
- A token has a **scope**, a **required expiry** (1 to 90 days, default 30), a name, its creator and `last_used_at`. It can be revoked; it is never deleted.
- Scopes, each including the ones before it for reading:
  - `read`: every `GET` route.
  - `restart`: `read` plus the restart endpoint below.
  - `update`: `read` plus starting an image update (ADR 0005).
  - `admin`: every route an administrator may call, **except** token management, sign-out and password change.
- A token is checked against its creator on every request: if the creating user is disabled, the token stops working at once.
- Tokens live on the owner pool, like sessions, and `haetae_app` has no access to the table: a token is looked up before the organisation is known.
- The `Authorization: Bearer hae_…` header is accepted by the same `authenticate` middleware as the cookie. A bearer header that does not validate is a `401`; the server does not fall back to a cookie. The CSRF rule (`X-Haetae-Request: 1`, JSON content type for non-`GET`) stays in force for bearer requests: it costs a client one header and keeps one code path.

### One place decides what a principal may write

`writeAllowed(principal, method, routePattern)` is the only function that answers it, keyed by the route pattern the router matched (`r.Pattern`):

- `GET`/`HEAD`: always.
- Session of role `viewer`: only `POST /api/logout` and `POST /api/password`.
- Session of role `admin` or `member`: as today (`requireAdmin` still guards administrator routes).
- Token: `admin` may write; `read` may not; `restart` and `update` may call only the pattern listed for that scope in `scopeWrites`.

A test over `API.Routes()` (every registered pattern) keeps the table honest: a new write route that is not classified fails the test.

### Roles and users

- A new role `viewer` (read-only). The role check is by allowlist (`viewer` may write almost nothing), not by denylist.
- An administrator can change a user's role and disable or re-enable a user (`PATCH /api/users/{id}`). Disabling ends the user's sessions and, through the creator check, their tokens. Users are never deleted. The last active administrator cannot be demoted or disabled.

### Restart through the API (D-60)

`POST /api/hosts/{id}/containers/{cid}/restart` for an administrator or a token with scope `restart`. The server sends the agent the existing `RestartContainer` command with a new `AUTHORIZATION_USER`. The agent treats it as a user action (class `user`: allowed at every Autonomy level, because a human asked) but still refuses, as before: the ingress container, the agent's own container, and any host whose mode is `observe`. The server refuses the same targets first. Every call is an audit entry (actor user, trigger `ui` for a session or `api` for a token).

### Out of scope

OIDC, SAML and SCIM stay out of this version. A token cannot create or revoke tokens, sign out or change a password: those need the interactive session.

## What this buys, and what it does not

It buys machine access that is narrow (scopes), short-lived (at most 90 days), revocable, audited and tied to a person (the creator). A leaked `read` token reads, nothing more.

It does **not** make a leaked `admin` token harmless: it can do what an administrator can do except manage tokens. Keep `admin` tokens rare and short. Tokens travel in a header, so the server must keep serving the API over TLS only (it does); `X-Haetae-Request` is no authentication.

## Consequences

- Migrations: `api_tokens` (owner pool only), `viewer` in the role check, `GRANT UPDATE (role, disabled_at)` on `users` to `haetae_app`.
- The OpenAPI document (#60) describes both security schemes and the scope of each write route.
- The MCP server (#60) is a separate binary that uses a `read` token and has no write tool.
- A later per-organisation token limit and token rotation are not part of this decision.
