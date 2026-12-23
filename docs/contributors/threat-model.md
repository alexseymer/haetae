# Agent and Docker socket threat model

H5 (issue #66, roadmap 0.9.0). Scope: the host agent, its Docker Engine access, and the boundaries that touch it. Generic cloud-security prose is out; every mitigation names a test or is marked **gap**.

Related: [architecture.md](architecture.md) (trust model overview), [design/m7-security.md](design/m7-security.md) (inventory cgroup), [spec.md](spec.md) S1/S7/S10.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Host root / Docker daemon | Unix socket (default `/var/run/docker.sock`) | Socket access is root-equivalent: any Engine API call the daemon accepts. |
| Organisation data on the server | PostgreSQL (`org_id` + RLS) | Metrics, Log-Events, Findings, deploy config, chat links. |
| Agent identity | Client cert + key under the agent state dir; CA pin | Proves the host on the control-plane stream. |
| Enrollment token | One-shot, time-limited; consumed at enroll | Bootstraps the first certificate. |
| Secrets on the host | Compose env files, bind mounts, Git tokens on the server | Must not leave the host unredacted; must not be decoded from Docker inspect. |
| Inventory helper binary | `haetae-inventory` child | Links Syft; must not share the agent's memory budget. |

## Trust boundaries

### 1. Server stream (outbound mTLS)

- **Who can reach it.** Only a process that presents a client certificate issued by the server CA for that host id. The agent dials out; it opens no listening port (`test/integration/connection_test.go` `TestAgentOpensNoListeningSocket`).
- **What an attacker gains.** If they steal the agent key: impersonate the host on the stream (send fake metrics/logs, receive commands including `restart_container` and deploy). If they only MITM the network without the key: nothing useful (mTLS).
- **What stops them today.** Internal CA and enroll pin (`internal/pki`); gateway requires the client cert; host removal revokes. Certificate renewal refuses wrong host / reused key / expired session (architecture.md). Command Autonomy level enforced on server and agent (`internal/agent/policy.go`, `internal/agent/allowlist_test.go`, `test/integration/autonomy_test.go` `TestAutonomyWelcomeAndPushPolicy`). Operator class is exactly `restart_container`; no data-deleting kind (`TestNoDataDeletingKinds`).
- **Gaps.** Compromised host root still owns the key on disk (**gap**, accepted for a host agent). Enrollment token theft before use enrolls an attacker-controlled host (**gap**: physical/ops control of the install command).

### 2. Docker Engine socket

- **Who can reach it.** The agent process (and anything that shares its credentials), `haetae-inventory` while a scan runs, and any other host user/process that can open the socket. The agent uses `internal/agent/dockerapi` for monitoring, logs, scans, security facts, image pull and restart. Deploy and ingress also call the `docker` / `docker compose` CLI against the same socket (`internal/agent/deploy`, `internal/agent/ingress`) — that path is **not** covered by `AllowedCalls`.
- **What an attacker gains.** Full Docker control: create privileged containers, mount the host, escape to root. Reading inspect/logs can expose env and secrets if clients decode them.
- **What stops them today.** The agent never listens on a port (S1 test above). `dockerapi` decodes only needed inspect fields; env/cmd/arbitrary labels are omitted (`TestInspectContainer`, `TestInspectImageOmitsEnv` in `internal/agent/dockerapi`). Bodies and log lines are bounded (`TestBodyLimit`, `MaxLogLine`). Restart rejects bad container refs before building a URL (`TestRestartContainerRejectsBadRef`). The documented call list is `AllowedCalls` below; the Client's HTTP transport refuses anything outside it before dialling the socket (`allowTransport`, `TestTransportRefusesDisallowed`). `TestClientRequestsMatchAllowedCalls` fails if the Client issues an unlisted call or if the list has orphans; `TestAllowedCallsDocTable` keeps this document in sync. Misconfig scan reports a mounted docker.sock as critical (`internal/agent/secfacts`).
- **Gaps.** Deploy/ingress CLI usage can issue Engine operations far outside the agent `AllowedCalls` list; H6a (ADR 0003) routes them through the wider `deploy` proxy profile when `HAETAE_AGENT_DEPLOY_DOCKER_HOST` is set (**remaining gap**: a compromised agent can still use `deploy.sock`). Inventory helper uses Syft's own Docker client via the inventory socket / `DOCKER_HOST` (**remaining gap**: its calls are outside agent `AllowedCalls`, covered by the `inventory` proxy profile when configured). A replaced agent binary or raw `net.Dial` to the real socket bypasses the in-process filter; with the proxy and the agent out of the `docker` group that path is closed (H6a). Query strings are not constrained by the allowlist (**gap**: for example `POST /images/create?fromSrc=` imports from a URL). The in-process refused-call counter (`dockerapi.RefusedCalls`) is not exported on the agent stream (**gap**: needs a protobuf field; left for a contract change).

### 3. Host (agent process and state)

- **Who can reach it.** The agent runs as the unprivileged user `haetae-agent` (`internal/installer/agent-install.sh`: `NoNewPrivileges`, `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_ADMIN`). The default install gives `haetae-dockerproxy` the `docker` group only as a supplementary group (`Group=haetae-agent` so `/run/haetae/` is traversable by the agent) and gives the agent allowlisted sockets under `/run/haetae/` (ADR 0003). With `--legacy-docker-group`, the installer still adds `haetae-agent` to `docker` (root-equivalent; it warns). Root can always reach the real socket.
- **What an attacker gains.** Agent private key, ability to replace the binary, full socket access (boundary 2), ability to run as the agent under systemd.
- **What stops them today.** No inbound port (S1). RSS budget under 50 MB measured in load tests (`test/integration/load_test.go`, `test/bench/agent_rss_test.go`). Bounded buffers in dockerapi and logpipe. Redaction on the host before Log-Events leave (`internal/redact`, `TestRedactBatchFailClosed`). Autonomy and allowlist as above.
- **Gaps.** Membership of the `docker` group made the unit hardening (`NoNewPrivileges`, `ProtectSystem`) irrelevant against a compromised agent; H6a removes the agent from that group and puts the allowlisting proxy in front of the socket (ADR 0003). Host root compromise is total for that host (**gap**, accepted). Agent state dir permissions are ops-dependent (**gap**: document/enforce 0600 in install if not already proven by a test).

### 4. Inventory helper (cgroup)

- **Who can reach it.** Only the agent launches it (`internal/agent/scan` launcher). It gets an allowlisted environment, no ambient capabilities, and a memory-limited cgroup v2 leaf (or rlimit fallback).
- **What an attacker gains.** If the helper is compromised: whatever Syft's Docker access allows on the socket for that scan, plus CPU/memory pressure on the host up to the cgroup cap.
- **What stops them today.** Separate binary so Syft is not linked into the agent; cgroup `memory.max` / kill on teardown (`internal/agent/scan/launcher.go`, `TestRealCgroupDelegation` when `HAETAE_REAL_CGROUP=1`). Failed scan is reported as failed, never as empty Findings (scanner + server matching; see acceptance.md S8).
- **Gaps.** Helper speaks to Docker through Syft; with H6a it uses the inventory proxy socket when `HAETAE_AGENT_INVENTORY_DOCKER_SOCKET` is set (ADR 0003), otherwise the legacy socket (**remaining gap** on `--legacy-docker-group` hosts). Without a writable cgroup v2 the agent falls back to `GOMEMLIMIT`+`RLIMIT_AS` (**gap**: weaker isolation; recorded in m7 design).

### 5. Log text as untrusted input

- **Who can reach it.** Any container that writes logs; an attacker who controls a workload can inject strings into the log pipeline and into AI prompts.
- **What an attacker gains.** Attempted prompt injection toward the operator; attempt to trigger actions; attempt to smuggle secrets past redaction.
- **What stops them today.** Logs treated as quoted untrusted data; injection cannot trigger an action (`test/operator` injection cases; acceptance.md S7). Approvals only from verified linked accounts. Redaction fails closed (`TestRedactBatchFailClosed`). Rule-based Alerts keep working when the AI is unreachable (S9; operator unreachable tests).
- **Gaps.** Redaction is pattern-based with a time budget; novel secret shapes can slip through (**gap**: tracked as ongoing corpus work, not closed by H5).

### 6. Compose files as input (`include`, `extends`, `env_file`)

The agent resolves Compose files with the Docker Compose CLI, as `haetae-agent`. A deploy runs `build`, `up` and `ps` on the original files, and each command resolves them again. An image update runs `docker compose config` once and writes the result to a private snapshot (ADR 0005). Behaviour marked *checked* was observed on 2026-12-22 with Docker Compose v5.8.1 and dummy files.

- **Who can reach it.** For a deploy: whoever can push to the tracked Git branch, or edit the project as an administrator. For an update of any Compose project on the host, also one Haetae did not deploy: whoever can write its Compose files or a file they include, extend or read, inside or outside the project directory; and whoever can create containers, because the paths come from container labels.
- **What an attacker gains.**
  - `include`, `extends`, `env_file` and `label_file` may name files outside the project directory (*checked* for `include` and `env_file`). An included file can add services, also privileged ones; in a deploy they start.
  - `env_file` puts the `KEY=value` and `key: value` lines of a file that `haetae-agent` can read into the container's environment (*checked*). `label_file` does the same for labels. A file only root can read fails with "permission denied". A PEM file such as the agent's own key fails to parse, and its body is not copied (*checked*).
  - `include` also takes Git and `oci://` references. Compose 2.34 and newer, including v5, fetches them by default while it resolves the project (*checked* with v5.8.1: it tried to connect). Older versions refuse them unless an experimental variable is set. The content can then change without a commit or a change on the host, even between two commands of one deploy. The agent leaves this on for a deploy and switches it off for an update.
  - For a deploy the author is root-equivalent on that host already: a Compose file can bind-mount `/` or ask for `privileged`. A remote `include` extends that trust to whoever controls the remote.
  - For an update this does not hold. A local user who can edit one project, but has no Docker access, can point `env_file` or `label_file` at a file that only the agent can read, or change the command. An update a person starts applies it; an update a policy starts is refused.
- **What stops them today.** The main Compose file must be inside the source or project directory, symlinks resolved (`assertComposeInside`, `resolveProjectPaths`). The child process gets `PATH`, `HOME` in the agent state dir, `LANG`, `DOCKER_HOST` and `XDG_RUNTIME_DIR`, nothing else from the agent (`DockerCLIEnv`). An update is refused, and nothing is changed, when the service differs from the running container in privileged, host mode for pid or ipc, network mode, capabilities, security options, devices, bind mounts or networks (`driftReason`). An update that needs a remote `include` or `extends` is refused before anything is fetched: the agent sets `COMPOSE_EXPERIMENTAL_GIT_REMOTE` and `COMPOSE_EXPERIMENTAL_OCI_REMOTE` to `false`, and the project's `.env` cannot override that (*checked* with 2.26.1 and v5.8.1). The agent also compares Compose's own hash of the service, the `com.docker.compose.config-hash` label, with the hash of the snapshot it is about to apply (`inputsChanged`). The hash covers environment with the `env_file` values, command, entrypoint, user and labels. If it differs or cannot be compared, a run a policy started is refused, and a run a person started says so in its result. The agent does not inspect the container's environment for this and cannot name the changed key. Only that service is recreated (`--no-deps`), so an included service does not start. The snapshot and the override file have mode `0600` in a `0700` directory in the agent state dir and are not sent to the server; they are removed after the run, or after a crash by the sweep of a later update once they are an hour old. Compose output in deploy logs goes through redaction; an update reports only the exit status of a failed `config`.
- **Gaps.** The directory check covers the main file only (**gap**; accepted for a deploy, where the author is trusted as root; projects do share files such as `../common.env`). When a person starts an update, a changed environment, command, entrypoint, user or label is still applied with the image, including values from an `env_file` or `label_file` the editor could not read; the result says that something changed, after the fact (**gap**; accepted, the person asked for the update). A remote `include` or `extends` can be fetched in a deploy (**gap**; accepted by the maintainer on 2026-12-23: whoever may deploy is trusted as root on that host already, and a project may use remote includes on purpose).

## Allowed Docker Engine API calls

Source of truth: `var AllowedCalls` in `internal/agent/dockerapi/allowed.go`. The table between the markers must match that list (`TestAllowedCallsDocTable`).

<!-- ALLOWED_CALLS_TABLE_BEGIN -->
```
| Method | Path | Purpose |
| --- | --- | --- |
| GET | /version | daemon reachability and API version |
| GET | /containers/json | list containers for state, scans, security, conntrack |
| GET | /containers/{id}/json | inspect one container (state, logs tty, misconfigs) |
| GET | /containers/{id}/stats | one-shot CPU/memory/IO sample |
| GET | /containers/{id}/logs | follow container stdout/stderr |
| POST | /containers/{id}/restart | operator restart_container action |
| GET | /images/{name}/json | image digests for update checks |
| POST | /images/create | pull an image by ref (PullImage command) |
| GET | /networks | list networks for conntrack inventory |
| GET | /events | stream container/network lifecycle events |
```
<!-- ALLOWED_CALLS_TABLE_END -->

Paths are Engine paths after `/v1.41`. Query strings (for example `all=1`, `stream=false`, event filters) are not part of the allowlist key and are **not** constrained (**gap**: `POST /images/create?fromSrc=` can still point at a remote URL).

## Case: agent process compromised

If an attacker runs code as the agent user (or replaces the agent binary), they inherit the agent's open right to the Docker socket. That is **root-equivalent** on a typical install: they can start a privileged container, bind-mount `/`, and pivot to host root. Today's mitigations (mTLS, Autonomy level, command allowlist, redaction) do not contain that. Reporting a mounted docker.sock as a Finding only helps for *other* containers, not for the agent itself.

H6 must shrink what a compromised or buggy agent can do through Docker. Options:

| Option | What it does | Cost | Notes |
|---|---|---|---|
| A. External allowlisting socket proxy (e.g. Tecnativa `docker-socket-proxy` or a tiny custom proxy) | Agent dials a filtered proxy socket; proxy permits only method+path from `AllowedCalls` (writes split: restart + pull only). | Extra container or unit; another moving part on every host; deploy/CLI still needs a wider socket or a second proxy profile. | Clear process boundary; the only option that removes the agent's direct socket access. |
| B. In-agent filter in `dockerapi` | `Client` refuses any request that fails `MatchAllowed` before `http.Do`. | Small code change; no new process; RSS unchanged. Does **not** stop a replaced binary or a raw `net.Dial("unix", docker.sock)`. | Stops agent bugs and unexpected Client use; weak against full process compromise. |
| C. A + B | Proxy for defense in depth; in-agent filter for tests and belt-and-braces. | Highest ops and code cost. | Best against both bugs and a partially constrained attacker. |
| D. Rootless / user-namespace Docker for the agent only | Shrink blast radius of socket access. | Often incompatible with how users run Compose today; large ops story. | Unlikely for the target audience (2–20 VPS with normal Docker). |

**Recommendation for H6.** The agent's service user is in the `docker` group, so an in-agent filter (B) only guards against agent bugs and unexpected client use: a compromised agent dials the real socket itself. The security boundary is a separate process (A): a small allowlisting proxy owned by another user that holds the real socket, a proxy socket that only `haetae-agent` can open, and `haetae-agent` removed from the `docker` group. Prefer a tiny proxy in this repository (one static Go binary, same module, auditable, allowlist generated from `AllowedCalls`) over a third-party proxy image: fewer moving parts and no new supply-chain dependency. Do B first (cheap, it makes the allowlist testable), then A. Do not implement D in 0.9.0. The deploy and ingress CLI path needs far wider calls (create, remove, build): the H6 ADR must say how it is covered (a second, wider proxy profile used only while a deploy runs, or deploy executed by a separate privileged helper), otherwise the allowlist is theatre.

H6 step B (in-agent filter) is implemented in `internal/agent/dockerapi`. Step A (proxy) remains a gap.

## Mitigation index

| Mitigation | Test or status |
|---|---|
| Agent opens no listening port | `test/integration/connection_test.go` `TestAgentOpensNoListeningSocket` |
| Agent RSS under 50 MB | `test/integration/load_test.go`, `test/bench/agent_rss_test.go` |
| Command allowlist / no delete | `internal/agent/allowlist_test.go` |
| Autonomy on stream | `test/integration/autonomy_test.go` `TestAutonomyWelcomeAndPushPolicy` |
| Inspect omits env/secrets | `internal/agent/dockerapi` `TestInspectContainer`, `TestInspectImageOmitsEnv` |
| AllowedCalls ↔ Client traffic | `TestClientRequestsMatchAllowedCalls` |
| AllowedCalls ↔ this doc | `TestAllowedCallsDocTable` |
| Redaction fails closed | `internal/redact` `TestRedactBatchFailClosed` |
| Log injection cannot act | `test/operator` injection coverage (acceptance.md S7) |
| Inventory cgroup isolation | `internal/agent/scan` `TestRealCgroupDelegation` (real cgroup) |
| Socket allowlist enforced in the agent | `internal/agent/dockerapi` `allowTransport` / `TestTransportRefusesDisallowed` (H6 step B) |
| Agent removed from the `docker` group, proxy in front of the socket | H6a (ADR 0003); agent wiring tests: `cmd/haetae-agent` `TestParseRunArgs*`, `internal/agent` `TestMonitorMissingSocketNoFallback`, `internal/agent/dockerapi` `TestNewUsesSocket`, `internal/agent/scan` `TestLauncherMissingDockerSocket` / `TestLauncherPassesSocketToHelper`, `internal/agent/deploy` `TestExecRunnerDockerHost*`, `internal/agent/ingress` `TestExecRunnerDockerHost*` |
| Deploy/ingress CLI under same allowlist | **gap** (H6 ADR) |
| Inventory/Syft socket calls listed | **gap** |
| Query strings constrained on allowed paths | **gap** (e.g. `fromSrc` on `/images/create`) |
| Refused Docker call counter exported to gateway | **gap** (needs protobuf; `RefusedCalls` is local only) |
| Compose file inside the source, fixed child environment, drift refusal, private snapshot | `internal/agent/deploy` `TestSymlinkedComposeRefused`, `TestExecRunnerMinimalEnv`, `TestUpdateRefusedBeforeChange`, `TestDriftNetworkClass`, `TestDriftRemainingFields`, `TestDriftFileMounts`, `TestUpdateHappyPath`, `TestSnapshotSweepsStaleDirs` |
| Remote `include` and `extends` refused in an update | `TestUpdateRefusesRemoteResources`; `TestUpdateRealDockerInputs` (`make test-update-real`) |
| Changed env, command, entrypoint, user or labels: a policy's update refused, a person's update noted | `TestUpdateInputsChangedOrUnknown`, `TestUpdateInputsAfterAnUpdate`, `TestUpdateInputsDependsOn`; `TestUpdateRealDockerInputs` (`make test-update-real`) |
