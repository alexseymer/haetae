# haetae-dockerproxy

Allowlisting reverse proxy in front of the Docker Engine unix socket (ADR 0003).
The proxy is the only process with access to the real socket; the agent,
inventory helper and deploy CLI each get a profile socket.

## Flags and environment

| Flag | Environment | Default |
|------|-------------|---------|
| `--upstream` | `HAETAE_DOCKERPROXY_UPSTREAM` | `/var/run/docker.sock` |
| `--runtime-dir` | `HAETAE_DOCKERPROXY_RUNTIME_DIR` | `/run/haetae` |
| `--group` | `HAETAE_DOCKERPROXY_GROUP` | `haetae-agent` |
| `--check` | | dial each socket, `GET /version`, exit 0/1 |
| `--version` | | print version and exit |

Unix sockets only: no TCP listener.

## Sockets

Created under `--runtime-dir` (mode `0750`), each mode `0660`, group `--group`:

| Socket | Profile |
|--------|---------|
| `agent.sock` | agent |
| `inventory.sock` | inventory |
| `deploy.sock` | deploy |
| `observe.sock` | observe (the agent profile without any write call, for an agent in mode observe) |

The proxy user must be a member of `--group`. `chown`/`chgrp` of the runtime
dir and sockets is a hard error if it fails (the installer adds
`haetae-dockerproxy` to `haetae-agent` via `SupplementaryGroups`). Bind uses
umask `0117` so sockets are never created wider than `0660` between `Listen`
and `chmod`. A symlinked runtime dir is refused; a live socket is not stolen.

## Profiles

Allowlists live as data in `internal/dockerallow`. The agent's in-process
filter uses the same `agent` profile.

- **agent** — monitoring, logs, events, restart, pull (exactly today's agent client; exact API version).
- **inventory** — read-only calls traced from `haetae-inventory` (plus `GET /version` for `--check`).
- **deploy** — docker / compose CLI needs; no volume `DELETE`, no prune, container remove refused when `v` is truthy, create refused when `HostConfig.AutoRemove` is true. Protocol upgrades only on `/session` and `/grpc` (`Upgrade: h2c|tcp`).

Query helper note: for `QueryParamAbsentOrFalsy`, values `""`, `0`, `false`, and `no` are falsy; every other value — including `none` — is truthy.

## Adding a call to a profile

1. Edit the profile in `internal/dockerallow/profiles.go` (one file).
2. Run the package tests: they cover matching, the inventory/deploy trace replay, and the proxy refusal matrix.
3. If the call is on the agent profile, update the table in `docs/contributors/threat-model.md` (the `ALLOWED_CALLS_TABLE` markers); `TestAllowedCallsDocTable` will fail until it matches.
4. Prefer a new `{id}` / `{name}` path segment over a broad literal; never add prune or volume delete.
