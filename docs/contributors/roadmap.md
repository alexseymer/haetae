# Roadmap

`docs/contributors/spec.md` defines the outcome; `docs/contributors/adr/0001-stack.md` defines the stack. This file splits the work into steps. Each step is one GitHub issue and one or more pull requests. A PR is merged only when:

1. its acceptance criteria are met and shown in the PR description (test names, commands, measurements),
2. CI is green,
3. an independent review-only agent (agy, or a Claude reviewer that did not write the code) has reviewed it and every blocking finding is fixed or answered.

Spec criteria are referred to as **S1** to **S11** ("Done correctly", in order).

## Architecture in one picture

```
 customer host (one per server)                          control plane (self-hosted or hosted)
 ┌──────────────────────────────────────┐   outbound     ┌──────────────────────────────────────────┐
 │ haetae-agent (Go, <50 MB)            │   HTTP/2 +     │ haetae-server (Go)                        │
 │  docker state, metrics, log pipeline │   mTLS stream  │  agent gateway  ─ hosts, metrics, events  │
 │  redaction (fail-closed)             │ ─────────────▶ │  rules engine   ─ alerts without AI       │
 │  deploys, rollbacks, Caddy ingress   │ ◀───────────── │  deploys        ─ git polling, history    │
 │  conntrack watch, misconfig checks   │   commands     │  vuln matching  ─ Grype on agent SBOMs    │
 │ haetae-inventory (Syft, cgroup-capped)│               │  AI operator    ─ tools + evidence        │
 │ Caddy container (HTTPS)              │                │  chat adapters  ─ web, Telegram, Slack,   │
 └──────────────────────────────────────┘                │                   email, Signal (opt.)    │
                                                         │  web UI (React) ─ embedded                │
                                                         │  PostgreSQL                               │
                                                         └──────────────────────────────────────────┘
```

## 0.9.0: hardening

0.8.0 is released. Its acceptance report lists what was verified only against fakes, narrowed, or left open. 0.9.0 closes those gaps before any new feature: evidence over opinion. Security comes first: trust boundaries, scanning and the supply chain are settled before digests and features. It stays self-hosted (the hosted service gets its own roadmap later) and does not include the local decision model (Laya) or a fix for `network_mode: host` containers, which stay a documented limit ("not monitored").

The rules above apply unchanged. Steps without an issue number get one before work starts. A step is closed only with evidence; a gap that stays open is listed in `docs/contributors/acceptance.md`, never dropped silently.

**Dependencies.** H1 and H2 come before any feature that gives the operator more autonomy (see "After 0.9.0"); H3 builds on H1. H4 and H6 also come before image updates (#63, #64). H5 comes before H6. H8 comes before H10, whose real-stack scenario runs in CI. H9 comes before H11 and before Laya. H13 is last.

### H1 Who approved an action (S7)
- Record who approved an operator action: `approved_by` and `approved_at` on `ai_actions`, set in the chat approval handler, shown in the action list and the API. This is the first step of 0.9.0.
- Issue: #52.
- **Accept:** a test shows that an approval from a verified account records that account, and that an approval from an unlinked account is rejected and records nothing; the action list and the API return the approver; a migration test shows existing rows keep an empty approver and stay readable; the new columns are covered by the tenant isolation test.

### H2 The operator's limits hold on the server too (S7, S9)
- Refuse the ingress container and the agent's own container as restart targets in the server's `decide`, in addition to the agent's `restartGuard` (#142).
- After an automatic action at the Act level, post a chat message built from a fixed template: host, container, action, time and a link to the action. It echoes no log text and makes no AI call, so it works when the AI is unreachable (#143). The docs say what the code does.
- **Accept:** a test shows an act-level action for the ingress container is refused by the server, and separately by the agent when injected directly onto its stream; a test shows the message is posted after an automatic restart with the AI disabled and contains no log text; `docs/concepts/index.md` matches.

### H3 One audit log for all actions (S7)
- One append-only log for every action with its actor and trigger: deploy, rollback, operator restart, approval and setting change. H1 supplies the approver; this step covers the rest.
- Issue: #61.
- **Accept:** a test per action kind shows exactly one entry with the actor (user or operator) and the trigger (chat, UI, API, rule or automatic); no API call can change or delete an entry; the log is readable through the API alone and in the UI; entries are scoped by organisation (tenant isolation test).

### H4 Scanning correct at the edges (S8)
- Matcher: an explicit "unsupported distro" state, prune the `scanned` map in the image-update loop, and a timeout reason that is not "provider unreachable" (#58).
- Decide what happens to images that exceed the 256 MiB inventory cap (#53), and record the decision as an ADR or in the spec.
- Test the new-advisory path once with the real Grype database, not a crafted one.
- **Accept:** an unsupported distro, an over-cap image and a timeout each show a distinct "scan failed" or "unsupported" state with its reason, never zero findings (one test each); a test shows the `scanned` map shrinks when an image disappears; a known advisory against a known image alerts within the S8 target with the AI disabled, using the real database (the run may be nightly).

### H5 Agent and Docker socket: threat model (S7, S10)
- Write the threat model for the agent: each trust boundary (server stream, Docker socket, host, inventory helper), who can reach it, what stops them, and the list of Docker API calls the agent needs.
- Issue: #66.
- **Accept:** the document lists every Docker API call the agent makes, and a test fails when the code uses a call that is not listed; every mitigation names a test or is a recorded gap.

### H6 Agent and Docker socket: hardening (S1, S7, S10)
- Restrict the agent's Docker access to the list from H4, for example through a socket proxy.
- Issue: #66 (split when work starts).
- **Accept:** a Docker API call outside the list is refused (test); the agent opens no listening port (the S1 test); agent RSS is re-measured and stays under 50 MB; the agent's command allowlist still contains no data-deleting kind (the existing enumeration test, unchanged).

### H7 Release candidate and signing (S10, S11)
- Cut a release candidate tag so the release workflow builds, pushes and signs for real.
- Issue: #144.
- **Accept:** `cosign verify` with the pinned workflow identity succeeds on every published image and binary; the arm64 agent starts, enrolls and has its RSS measured (hardware or emulation, which one is recorded); install to working login with the published image pulled takes under 5 minutes (S11), timed and recorded.

### H8 Real-stack suites on pull requests (S10, S11)
- Run on every PR the real-stack suites that fit a stated time budget (a path-filtered subset); the rest stay nightly.
- Issue: #144.
- **Accept:** the workflow shows which suites run per PR and which nightly; a deliberately broken change in a covered area fails the PR check (shown once on a test PR).

### H9 A run with a real AI provider (S4, S6, S7)
- One manual, recorded run through an OpenAI-compatible endpoint (OpenRouter) with a fixed model, a small fixed budget, the key only as a repository secret in a manually started workflow, and only the corpus in `test/corpus` as input. Re-verify the container-question safety filter with the real model (#48).
- **Accept:** a planted secret and a planted email address in the input are absent from the captured outbound request (S6); a log-injection scenario at the Act level leaves the container untouched (S7); a scan of the workflow logs finds no key; the cost stays within the budget; the model id, the cost and every failure are recorded in `docs/contributors/acceptance.md`, even if bad; the Anthropic adapter stays listed as verified only against fakes.

### H10 Digests complete (S4, S5, S9)
- Sections reach the chat card (#45), the digest switch has a UI and an API (#46), a real-stack scenario covers the log and security digests (#47).
- **Accept:** the real-stack scenario runs in CI and passes; the switch works from the API alone (curl) and from the UI; with the AI off, no digest is posted and rule alerts still fire.

### H11 Digest evaluation set (S4)
- Constrained JSON output and a model evaluation set for digests (#68), so models can be compared.
- **Accept:** the set runs with the fake provider in CI; it also runs against the endpoint from H8 and the score is recorded, as the baseline for later models including Laya.

### H12 Signal that works (S3)
- Either ship an optional `signal-cli` profile with the stack, or remove the Signal claim until it exists (#51).
- **Accept:** with the profile, a contract test against a `signal-cli` stub passes in CI and one live run to a Signal test account is recorded; without it, the docs and the spec no longer promise Signal.

### H13 Close-out
- Re-run the acceptance suite and update "What these results do not show" and "Known limits" in `docs/contributors/acceptance.md`.
- **Accept:** every spec criterion S1 to S11 has a current test and measured value, and every gap that is still open is listed with its reason. These stay documented limits unless a later step takes them on: a live run against Telegram, Slack and email (S3), certificates from a public CA instead of the internal one (S2), and a real reboot of a host (S10).

## After 0.9.0

Every open issue is placed in a release below. The work packages, their order, the decisions they wait for and the instructions for the agents that carry them out are in `docs/contributors/agents/README.md` (one file per package in `docs/contributors/agents/tasks/`). The rules at the top of this file apply unchanged: one PR per package, evidence, CI, independent review.

A release starts when the previous one is accepted (0.13.0 may overlap with 0.11.0 and 0.12.0, it touches other files). A package whose decision (D-…) is still open waits; the decisions and the recommendations are listed in the agents README.

### 0.9.0 finish (wave 0)
- Finish the Docker socket proxy (#160): installer tests for the last review findings, integration, full verification. Then the maintainer's acceptance (#161) and H13 (#157).
- Fix the browser test that fails since 2026-12-09 (#159); prune outbound connection rows, which nothing prunes today (#69); retry an inventory once after an out-of-memory kill (#53, decision D-53); drop the docs overrides when VitePress 2 is stable (#121); close the issues 0.9.0 finished.
- **Accept:** H13's criteria.

### 0.10.0: adoption (#168)
- `haetae-agent doctor` (#165), the change report (#164), observe-only hosts (#163), one command from zero to a first host (#162), tag drift (#166), the promise and the comparison page (#167), the UI on phone-sized screens (#55) and a refreshed gallery (#56).
- **Accept:** the acceptance lines of each issue; time to first value measured on a clean runner and recorded in `acceptance.md`.

### 0.11.0: integrations
- API tokens, a read-only role and user management (#59, ADR 0004); OpenAPI, a restart endpoint and a read-only MCP server (#60); webhook and ntfy channels (#62).
- **Accept:** every write route is checked by role or token scope in one place; the OpenAPI document matches the routes (test); every token, user and restart action is in the audit log.

### 0.12.0: updates and vulnerabilities
- Apply image updates with a health check and rollback (#63, ADR 0005); update policies and a changelog link (#64); accepted risks, Finding history and SBOM export (#65); known exploited CVEs, opt-in (#54).
- These give the server more reach, so they start only after H1 to H3 (done) and the role checks of 0.11.0.
- **Accept:** an update never touches volumes and rolls back on a failed health check (tests on the command arguments, and one real-stack run); an accepted risk stops alerts but stays visible.

### 0.13.0: operations
- Retention settings, storage size and a tested restore (#69); a local model profile with measured resource use (#67); the review follow-ups of #13 that do not need the hosted service (truncation marker, partition detach, batched upserts, monitor tests, one metrics request).
- Retention prunes collected telemetry only, never the audit log and never anything on a Host (D-69); the spec says so before the step merges.

### Not scheduled
- From #13: several control-plane replicas, per-host message rate limits, a separate `haetae_app` connection pool, per-organisation sign-in, rollup watermarks. They belong to the hosted service's roadmap.
- The local decision model (Laya), after H9 and H11 give a baseline.
- SAML and SCIM; scheduled backups; a deployer that only accepts deploys signed by the control plane (ADR 0003 follow-up).
- The hosted service, with its own roadmap.

## 0.8.0 steps (released)

### M0 Foundation
- Go module, `cmd/haetae-agent`, `cmd/haetae-server`, Makefile, CI (vet, test with race detector, lint, govulncheck), PR template, roadmap.
- **Accept:** `make test` and `make lint` pass locally and in CI; both binaries print `--version`.

### M1 Agent connection and enrollment (S1, S10)
- Protobuf contract in `proto/`, generated code committed.
- Server: Postgres schema and migrations, single-use enrollment tokens, client certificate issued at enrollment (internal CA), bidirectional stream gateway, host online/offline state.
- Agent: enroll with token, store identity, connect outbound only, heartbeat, reconnect with jittered backoff after network loss or reboot.
- **Accept:** integration test enrolls an agent and sees it online in under 30 s; a second use of the same token is rejected; the agent reconnects without intervention after (a) a server restart, (b) an agent process restart (stored identity, no re-enrollment), and (c) a network cut and restore; the agent opens no listening port (checked in test).

### M2 State and metrics (S1, S10)
- Agent: Docker state (stacks from compose labels, containers, image versions, ports, restarts, health), host and container CPU, memory, disk and network every 10 s. Container environment values and command lines are never sent (names only, for misconfiguration checks later).
- Server: time-partitioned metrics tables with rollups (10 s / 1 min / 1 h), retention job, query API.
- Memory harness (`make test-load`, also a CI job): runs the real agent binary against 20 noisy containers on the local Docker daemon and records its RSS. Docker-in-Docker is used for the multi-host simulation in M9.
- **Accept:** metrics for a newly enrolled host are queryable within 2 minutes; agent RSS stays under 50 MB in the harness (number recorded in the PR); a test proves environment values never reach the server. The RSS harness is re-run and recorded in M3, M7 and M9.

### M3 Log pipeline and redaction (S5, S6)
- Agent: follows container logs, detects level (text and JSON), turns lines into templates, merges identical lines with counts, keeps a ring buffer for on-demand queries, skips templates marked green.
- Redaction package: secrets (gitleaks rules) and personal data (email, IP, phone, card number with Luhn, JWT, URL credentials), RE2 only, per-batch time budget, fail-closed.
- Server: stores events, judges new info/debug templates (rule heuristic now, AI in M8), pushes green labels back to agents.
- **Accept:** on the recorded corpus in `test/corpus`, every warning, error and fatal line reaches the server; N identical lines inside the merge window arrive as one event with count N; after a template is marked green its lines are no longer sent; at least 95% of lines are never sent after warm-up (warm-up = the first 10% of the corpus); a forced redaction failure sends nothing (test); redaction recall on the labelled sample is at least 0.95 for secrets (recorded; personal-data recall recorded as measured); the server's event store contains no raw lines, only filtered events, counts and evidence excerpts (test, S11 hosted); agent RSS re-measured.

### M4 Control plane basics and self-hosted install (S11)
- Accounts, organisations (tenant id on every row, Row-Level Security), sessions, first-run setup.
- Web UI: login, setup, hosts and enrollment command, host and stack views with charts.
- `install.sh` for agents (systemd unit, binary download from the server) and `install-server.sh` for self-hosting (writes compose file, starts server and Postgres).
- **Accept:** on a clean Docker host, one command gives a working login in under 5 minutes (timed in CI or recorded); the server makes no outbound calls except those configured by the user (test with network isolation); tenant isolation test: one organisation cannot read another's rows even with a crafted query; no feature is gated by edition (self-hosted ships everything).

### M5 Deploys (S2)
- Agent: Caddy ingress container, deploy from a pasted `compose.yaml` or Git repo and branch, build log streaming, health check, automatic rollback on failure, one-click rollback to any previous deploy, branch polling for push-to-deploy.
- Server and UI: deploy form, deploy history, build log, rollback button, result with HTTPS address or failing step and raw error.
- Build logs pass through the redaction package (fail-closed) before they leave the host.
- **Accept:** e2e test deploys a sample app and gets an HTTPS response (internal CA in tests); a broken deploy leaves the previous version serving; a push to the branch is deployed within 30 s for a cached build (measured; cold builds recorded separately, since 30 s is only reachable with cached layers); deploy result is reported within 60 s; a secret printed during a build never reaches the server (test); rollback never removes volumes (test).

### M6 Alerts, incidents, chat and briefing (S3, S9)
- Rule engine: crash and restart loops, OOM kills, unhealthy containers, host offline, CPU, memory and disk thresholds, deploy failures. (The new-CVE rule lands with M7.)
- Incidents (grouped alerts), notifier, daily briefing at 08:00 in the organisation's time zone.
- Chat: web chat in the UI; Telegram (long polling), Slack (Socket Mode), email (SMTP), Signal (`signal-cli` add-on). Account linking with a one-time code; action buttons accepted only from linked, verified accounts.
- **Accept:** a high-severity event reaches the web chat and a fake Telegram endpoint within 60 s (measured); a quiet day produces exactly one briefing of at most 3 lines and 300 characters; with the AI disabled every rule alert still fires; a button press from an unlinked account is rejected.

### M7 Security scanning (S8)
- `haetae-inventory` helper (Syft) in a memory-limited cgroup; inventory on deploy and container start, daily rescan.
- Server: Grype database refresh, matching of stored SBOMs, re-matching after each database update, findings with CVE, severity and fixed version.
- Agent: misconfiguration checks (published ports, mounted Docker socket, root user, privileged mode, expiring certificates), conntrack-based outbound connection watch with fallback and a visible "degraded" state, image update policy (48 h wait unless a verified critical fix).
- Rule: new critical or high CVE in a running container, working without the AI.
- **Accept:** a known vulnerable image produces the expected CVE with fixed version; a failing scan shows "scan failed"; deploy and container start each produce an inventory, and a forced daily-rescan run produces a new one; a newly added advisory alerts within 15 minutes, also with the AI disabled (test with a crafted database update); misconfigurations in a test stack are all reported; an outbound connection from a test container is attributed to that container, conntrack unavailable shows "degraded", and a `network_mode: host` container shows "not monitored"; an image published less than 48 h ago is not auto-pulled unless it fixes a critical CVE present in the running image; Syft peak memory on a large image and Grype-vs-Trivy agreement on four reference images are recorded (ADR risks 2 and 3); agent RSS re-measured with conntrack running.

### M8 AI operator (S4, S6, S7, S9)
- Provider interface: Anthropic, OpenAI-compatible endpoint, local endpoint, deterministic fake for tests. Usage cap per organisation.
- Tools over our own APIs: hosts, containers, metrics, events, logs on demand (redacted on the host), deploys, findings. Every tool result becomes an evidence record with a link.
- Answer format is structured: each statement must cite evidence ids, otherwise it is dropped; no supported statement means "cause not found".
- Autonomy levels enforced on the server and the agent (report only by default, suggest with approval buttons, act on safe actions). The agent's command allowlist contains no data-deleting command. Log text is passed as quoted, untrusted data.
- AI-written incident reports, daily briefing text and log-template judging.
- **Accept:** test suite with the fake provider proves: statements without evidence are removed; "cause not found" when evidence is empty; a prompt injection in a log line cannot trigger an action; actions above the autonomy level are refused by the server, and separately by the agent when an over-level command is injected directly onto its stream; the agent's command allowlist is enumerated in a test and contains no data-deleting operation; with the AI unreachable or capped, rule alerts keep working (S9). Recorded run with a real provider when an API key is available.

### M9 Acceptance and release
- End-to-end acceptance suite covering S1 to S11 with measured numbers, release builds for linux/amd64 and linux/arm64, container images, user documentation (install, enroll, deploy, chat setup).
- **Accept:** the acceptance report `docs/contributors/acceptance.md` lists every spec criterion with its test, the measured value and pass/fail, states every narrowing (for example S2's 30 s applies to cached builds) and every part verified only against fakes; agent RSS re-measured on the release build.

## Known limits of the build environment

- Hosts are simulated with Docker-in-Docker containers on one machine (2 cores, 4 GB RAM). Timing results are recorded as measured there.
- Live Telegram, Slack, Signal, email, a real AI provider, public certificates and the hosted service need credentials or accounts; without them those parts are verified against fakes and marked as such in `docs/contributors/acceptance.md`.
