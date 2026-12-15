# ADR 0003: An allowlisting proxy in front of the Docker socket

Status: Accepted · 2026-12-13 (the maintainer decided to include it in 0.9.0, roadmap H6 step A)

## Context

The agent's service user `haetae-agent` is in the `docker` group, which is root-equivalent: anyone who runs code as that user can start a privileged container and own the host. `docs/contributors/threat-model.md` lists this as the main gap. The in-process filter of H6 step B (`internal/agent/dockerapi`, `AllowedCalls`) only guards against agent bugs, because a compromised agent can dial `/var/run/docker.sock` itself.

Three things reach the Docker socket today:

1. the agent's own client (`internal/agent/dockerapi`): monitoring, logs, events, restart, pull;
2. the inventory helper (`haetae-inventory`, Syft) through `DOCKER_HOST`;
3. deploy and ingress, which run the `docker` / `docker compose` CLI (`internal/agent/deploy`, `internal/agent/ingress`).

## Decision

Add a small proxy process, `haetae-dockerproxy` (one static Go binary in this module, no new dependency), that is the only process with access to the real socket. The agent user leaves the `docker` group. The proxy serves **one socket per profile**, and each profile is an allowlist of method, path pattern and query rules. A request outside the profile is refused with `403` before it reaches the daemon, logged (rate limited) and counted.

### Contract

- Binary and flags: `haetae-dockerproxy --upstream /var/run/docker.sock --runtime-dir /run/haetae --group haetae-agent`. Environment `HAETAE_DOCKERPROXY_UPSTREAM`, `_RUNTIME_DIR`, `_GROUP` are the text equivalents. Unix sockets only: the proxy opens **no TCP port** and no other listener.
- Sockets, created in the runtime dir (mode `0750`, owned by the proxy user, group `haetae-agent`), each mode `0660`, same owner and group:
  - `agent.sock`: the profile `agent` (see below), for the agent's own client;
  - `observe.sock`: the profile `observe` (the `agent` profile without any write call, GET and HEAD only), for an agent in mode `observe` (#163);
  - `inventory.sock`: the profile `inventory`, for `haetae-inventory`;
  - `deploy.sock`: the profile `deploy`, for the Docker CLI that deploy and ingress run.
- The proxy process must have the target group (`haetae-agent`) as its primary or a supplementary group: `chown`/`chgrp` of the runtime dir and sockets is a hard error if it fails. The unit runs the proxy with `Group=haetae-agent` (so the runtime directory is already owned by that group) and `docker` as a supplementary group. Bind uses umask `0117` so the socket is never created wider than `0660` between `Listen` and `chmod`.
- The allowlists are **data in one shared Go package** (`internal/dockerallow`); the agent's in-process filter and the proxy use the same package, so there is one list to review. `dockerapi.AllowedCalls` becomes the `agent` profile; `docs/contributors/threat-model.md` keeps its table, still compared with the Go list by a test.
- Profile `agent`: exactly today's `AllowedCalls` (exact API version prefix only).
- Profile `inventory`: only the read calls Syft's Docker source needs (image inspect, image save/`get`, container inspect and list, `version`, `info`); derived by tracing a real scan against a recording socket, with a test that fails when the helper needs a call that is not listed.
- Profile `deploy`: the calls `docker compose up/down`, `docker build`, `docker pull` and the ingress commands need (container create, start, stop, restart, remove, wait, rename; network create, connect, disconnect, remove, inspect, list; volume create, inspect, list; image build, create, inspect, tag, list; `events`, `version`, `info`, and the protocol upgrades BuildKit needs, `/session` and `/grpc`, flagged `Upgrade: true`). Volume deletion at the socket is constrained as follows: **no `DELETE` on volumes**, **no `POST .../prune`**, container removal refused when the query has a truthy `v`, and `POST /containers/create` refused when `HostConfig.AutoRemove` is true. Everything else is refused. What still stays possible: root-equivalent creation through bind mounts in create (documented), build-cache pruning through the BuildKit gRPC tunnel on `/grpc`, and removal of **any** container on the host (not only Haetae's) via `DELETE /containers/{id}?force=1`.
- Streaming (`logs`, `events`, image pull) and connection upgrades (only on flagged deploy rules, `Upgrade: h2c|tcp`) pass through; upgrade tunnels have a 10-minute idle deadline and a 1-hour maximum lifetime. The proxy reads no request or response bodies into memory beyond a fixed bound, and the proxy stays under 64 MiB resident.
- systemd unit `haetae-dockerproxy.service`: `User=haetae-dockerproxy`, `Group=haetae-agent`, `SupplementaryGroups=docker` (primary group `haetae-agent` so `RuntimeDirectory=/run/haetae` is owned `haetae-dockerproxy:haetae-agent` mode `0750` and the agent can traverse it; `docker` is only supplementary so the proxy can still read `/var/run/docker.sock`); `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies=AF_UNIX`, an empty `CapabilityBoundingSet`, `MemoryMax=64M`, `RuntimeDirectory=haetae`, `Restart=always`. The agent unit gets `Requires=haetae-dockerproxy.service` and `After=`.
- Consumers: the agent's default Docker socket becomes `/run/haetae/agent.sock`; the inventory launcher passes `/run/haetae/inventory.sock` (`--docker-socket` and the allowlisted `DOCKER_HOST` it already forwards); deploy and ingress run their CLI with `DOCKER_HOST=unix:///run/haetae/deploy.sock`. Every path stays configurable (flag and environment variable), so a host without the proxy keeps working.
- Installer: a new install creates the two users, installs both binaries and units, and does **not** add `haetae-agent` to the `docker` group. An upgrade is idempotent and safe: install the proxy, start it, verify `GET /version` on each socket, switch the agent's configuration, restart the agent, verify it reports in, and only then remove `haetae-agent` from the `docker` group. If any step fails the old configuration stays, and the installer says so. `--legacy-docker-group` keeps the old behaviour.
- Release: the release builds and signs `haetae-dockerproxy-linux-amd64` and `-arm64` like the other binaries, lists them in `SHA256SUMS`, and the server serves them under `/download/` for the agent installer.

## Verified against a real daemon

The profiles were exercised against Docker 26.1.5 with a recording proxy and by running the real clients through the proxy sockets: `docker compose up -d`, a recreate after a change (which uses `rename`), `docker compose down`, the classic `docker build`, and a **BuildKit build** (`DOCKER_BUILDKIT=1`, buildx 0.13.1 with the default `docker` driver) with a local base image. The BuildKit build passed through `deploy.sock` with no refused call, so the `/session` and `/grpc` upgrades work. Refusals were checked with harmless requests only (never prune or delete against a real daemon): `compose down -v` is refused at the container removal with `v=1` and the volume survives, `Upgrade` on the agent and inventory sockets is refused, `%3F` smuggling is refused, container creation with `AutoRemove` is refused.

Not verified: builds that pull their base image from a registry, `buildx` with other drivers (`docker-container`, remote), BuildKit features that need extra entitlements (`RUN --mount=type=ssh`, `--allow security.insecure`), and Docker versions other than 26.1.

## What this buys, and what it does not

It buys:

- the agent process no longer holds the real socket: a compromised agent is limited to the profiles it can reach, not to "any call";
- the inventory helper, which parses untrusted image content, gets a read-only profile;
- **volume deletion is constrained at the socket**: no volume `DELETE`, no prune, no anonymous-volume removal via `v` on container delete, no `HostConfig.AutoRemove` on create;
- every refused call is logged and counted at one place, and other local users cannot use the socket (group `haetae-agent` only).

It does **not** make a compromised agent harmless: deploy is a legitimate, server-authorised capability, and `deploy.sock` can create a container with a host mount or privileged mode, which is root-equivalent. A compromised agent can use it. The remaining protection for deploys is the server's authority and the mTLS stream.

## Consequences and follow-up

- Container operations in the deploy profile apply to **any** container on the host (no label scoping). Label scoping (the proxy inspecting the target's labels before forwarding) is a follow-up.
- The `deploy` profile is the honest remainder of the root-equivalent gap. The next step to close it is to split the privileged part from the agent: a separate deployer that only accepts deploy commands **signed by the control plane** (the server signs, the deployer verifies; a compromised agent can then replay but not forge). That is a protocol and key-management decision and needs its own ADR; it is not part of 0.9.0.
- The proxy is one more process per host: an extra unit to run and a binary to ship; its memory is separate from the agent's 50 MB budget and measured on its own.
- Hosts that cannot run the proxy (no systemd, rootless Docker) keep `--legacy-docker-group` and the in-process filter.
