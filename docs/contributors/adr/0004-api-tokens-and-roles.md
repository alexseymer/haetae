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
- A token is checked against its creator **on every request**: the creator must exist in the token's organisation, not be disabled, and for scopes `restart`, `update` and `admin` still have role `admin` (a demoted creator's tokens stop working; scope never exceeds the creator's current role). Disabling a user sets `revoked_at` on all their tokens; re-enabling does **not** restore them. Changing a password revokes all of the user's tokens in the same transaction. A handler that sends a command re-checks the creator and role immediately before the send.
- Tokens live on the owner pool, like sessions, and `haetae_app` has no access to the table: a token is looked up before the organisation is known. **The hash lookup is the only unscoped read** (one row, `UNIQUE (token_hash)`); the organisation then comes only from that row, never from a header or body, and every later `UPDATE`, `DELETE` or `SELECT` of a token row carries `org_id`. `created_by` is a composite foreign key `(org_id, created_by)` to `users (org_id, id)`, so a token cannot be bound to a user of another organisation. A `401` never names an organisation and is the same text for unknown, expired, revoked and disabled.
- Failed bearer attempts are rate limited per client address like failed logins; there is no per-token or per-user lockout (it would let anyone lock a user out). Log lines and audit details never contain a token; the redaction rules get `hae_[A-Za-z0-9_-]{20,}`. The web UI never stores a token and never sends a bearer header: the SPA keeps using the `HttpOnly` cookie.
- The `Authorization: Bearer hae_…` header is accepted by the same `authenticate` middleware as the cookie. A bearer header that does not validate is a `401`; the server does not fall back to a cookie. The CSRF rule (`X-Haetae-Request: 1`, JSON content type for non-`GET`) stays in force for bearer requests: it costs a client one header and keeps one code path.

### One place decides what a principal may write

`writeAllowed(principal, method, routePattern)` is the only function that answers it, keyed by the route pattern the router matched (`r.Pattern`). **Every** non-`GET` route is in exactly one class in one table; there is no default:

- `session-only`: `POST /api/logout`, `POST /api/password`, `POST /api/tokens`, `DELETE /api/tokens/{id}`. Only a cookie session may call them; **no token does, whatever its scope**. A viewer may call `logout`, `password` and (below) delete their own chat link; `tokens` are administrator-only.
- `viewer-ok`: `POST /api/logout`, `POST /api/password`, `DELETE /api/chat/accounts/{id}` (the handler lets a viewer delete only their own link).
- `restart` and `update`: the one pattern each for the token scopes of the same name (`scopeWrites`).
- `admin`: every other write route, today guarded by `requireAdmin`. A session needs role `admin`; a token needs scope `admin` **and** its creator must still be an administrator.
- `member`: the remaining write routes a member session may call today (chat messages, chat link and approvals as they are guarded now). A token with scope `admin` may call them; `read`, `restart` and `update` tokens may not.

A test over `API.Routes()` fails when a registered non-`GET` pattern is in no class, so a new write route cannot ship unclassified.

### Roles and users

- A new role `viewer` (read-only). The role check is by allowlist (`viewer` may write almost nothing), not by denylist.
- An administrator can change a user's role and disable or re-enable a user (`PATCH /api/users/{id}`). Disabling ends the user's sessions and, through the creator check, their tokens. Users are never deleted. The last active administrator cannot be demoted or disabled: the change runs in one transaction that locks the organisation's active administrator rows (`SELECT … FOR UPDATE`), and a constraint trigger on `users` enforces the same rule so a later query of the application role cannot bypass it. The loser of two concurrent demotions gets `409`.

### Restart through the API (D-60)

`POST /api/hosts/{id}/containers/{cid}/restart` for an administrator or a token with scope `restart`. The server sends the agent the existing `RestartContainer` command with a new `AUTHORIZATION_USER`.

- **Agent.** Only `restart_container` with exactly `AUTHORIZATION_USER` is treated as class `user`: allowed at every Autonomy level and above `--max-autonomy`, because a human asked. `AUTHORIZATION_UNSPECIFIED` stays refused, every other kind is unchanged, and `decide`/`ExecuteApproved` keep sending `AUTO` and `APPROVED`. The host mode check stays the **first** step of `Check` (`observe` refuses the restart), and `restartGuard` is unchanged: the ingress container (also when renamed) and the agent's own container are refused there. An agent that does not know the value rejects it through its existing default branch.
- **Server.** The server refuses the default ingress name (`haetae-caddy`) first; a renamed ingress and the agent's own container are the agent's to refuse, and the server does not claim otherwise. The handler loads the host and container through the organisation-scoped store, like every other handler.
- **Not a way around the operator's limits.** The API restart writes an `ai_actions` row (origin `api`, with the actor) **before** the command goes out and counts toward the same hourly restart limit as the operator's restarts; it appears in `GET /api/actions`. Unlike the operator, a human may restart a healthy container: the "exited, restarting or unhealthy" condition applies to the operator only. Every call is also an audit entry (actor user, trigger `ui` for a session or `api` for a token).

### Out of scope

OIDC, SAML and SCIM stay out of this version. A token cannot create or revoke tokens, sign out or change a password: those need the interactive session.

## What this buys, and what it does not

It buys machine access that is narrow (scopes), short-lived (at most 90 days), revocable, audited and tied to a person (the creator). A leaked `read` token reads, nothing more.

It does **not** make a leaked `admin` token harmless: it can do what an administrator can do except manage tokens. Keep `admin` tokens rare and short. Tokens travel in a header, so the server must keep serving the API over TLS only (it does); `X-Haetae-Request` is no authentication.

## Consequences

- Migrations: `api_tokens` (owner pool only), `viewer` in the role check, `GRANT UPDATE (role, disabled_at)` on `users` to `haetae_app`.
- `ai_actions.origin` gets the value `api` (migration with the restart endpoint).
- The OpenAPI document (#60) describes both security schemes and the scope of each write route.
- The MCP server (#60) is a separate binary that uses a `read` token and has no write tool.
- A later per-organisation token limit and token rotation are not part of this decision.
