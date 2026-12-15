# Multi-agent plan

This folder turns the roadmap (`docs/contributors/roadmap.md`) into work packages that a small coding model (Claude Haiku, or any worker with the same limits) can carry out without making design decisions. One file in `tasks/` is one work package. This README holds the rules that apply to all of them, so a task file only lists what is specific to it.

Read this file in full before running any task. A task file and this README together are the complete instructions: a worker needs nothing else from the conversation that created it.

## Roles

| Role | Who | Does | Never does |
|---|---|---|---|
| **Maintainer** | the project owner | Takes the decisions in "Decisions" below, runs the manual acceptance (#161), merges PRs. | |
| **Coordinator** | a large model (Claude Opus) in the main session | Checks a task's gates, creates the worktree, fills the placeholders, dispatches the worker, reviews the diff, runs the checks again, commits, opens the PR, requests the review, answers findings. Owns every task marked *coordinator*. | Lets a worker's report count as evidence without running the checks again. Dispatches a task whose gate is open. |
| **Implementer** | Haiku (`Agent` with `model: haiku`), Grok Build (`ask-grok implement`) as fallback | Carries out exactly one task file in the worktree it is given. Leaves the changes uncommitted. Writes the report. | Commits, pushes, deletes branches, edits files outside the task's list, changes a decision, weakens a test or a hard constraint. |
| **Verifier** | Haiku, read-only | Runs the commands of a finished task in its worktree and pastes the raw output. Used when the coordinator's context is full. | Edits files. |
| **Reviewer** | `haetae-reviewer` through agy (one call per PR, daily budget), or `ask-grok review` when the budget is gone | The independent review every PR needs before merge (roadmap rules). Read-only; findings with file:line, severity and a concrete fix. | Edits files. |

## How a task runs

1. **Gate check (coordinator).** Every dependency in the task's `Depends on` is merged into `main`; every decision in `Gate` is recorded (the decision's line in "Decisions" below says `decided` with a link). If not, the task waits.
2. **Worktree (coordinator).** `git -C /home/dev/projects/haetae worktree add -b <branch> /home/dev/projects/haetae-wt/<task-id> origin/main`. The branch name is in the task file.
3. **Placeholders (coordinator).** Replace every `<NNNN>` in the task text sent to the worker with the migration number assigned at dispatch (see "Migrations"). Nothing else is changed in the text.
4. **Dispatch (coordinator).** One message to the worker:
   > Work in `/home/dev/projects/haetae-wt/<task-id>`. Read `docs/contributors/agents/README.md` and `docs/contributors/agents/tasks/<task-id>.md` in that worktree and carry out the task exactly. Migration number: `<NNNN>`. Do not commit. End with the report in the format of the README.
5. **Review (coordinator).** `git -C <worktree> diff --stat` must list only files from the task's *Files* list (plus generated files it names). Read the whole diff. Run every command of *Checks* yourself. Run the mutation step if the task has one. Reject and send the worker back with the exact failure, at most twice; after that the coordinator finishes the task or splits it.
6. **Commit and PR (coordinator).** Commit message: imperative subject under 72 characters, body with the why; PR from `.github/pull_request_template.md`; acceptance criteria ticked only with evidence.
7. **Independent review.** One `haetae-reviewer` call per PR. Fix blocking findings, answer the rest.
8. **Merge.** Squash, after CI is green and the review is answered. The maintainer merges unless they delegated it.

Tasks of one wave that touch disjoint files may run in parallel, **at most two implementers at a time** (the build machine has 2 cores and 4 GB RAM), and at most one of them running a Docker-based suite (`-tags integration`, `test/install`, `test/selfhost`, `test/e2e`).

## Rules for every worker

1. Touch only the files listed under *Files* in the task. If a step seems to need another file, **stop** and report it; do not edit it.
2. Do not commit, push, merge, rebase, delete branches or run `git clean`/`git reset`/`git checkout -- .`.
3. Never print, log, commit or send secrets. Do not read `.env`, `haetae.env`, `secrets*` or private keys.
4. Never send prune, delete or remove requests to the real Docker daemon. Do not run `internal/installer/agent-install.sh` or `deploy/install-server.sh` outside the test harnesses that already wrap them.
5. The hard constraints in `CLAUDE.md` are not negotiable: agent under 50 MB and no inbound port; redaction before anything leaves a host, nothing sent if it fails; the operator never deletes data; "scan failed" is never "no vulnerabilities"; rule-based alerts work without the AI. If a test can only pass by weakening one, stop.
6. Regular expressions: Go `regexp` only.
7. Use the words of `GLOSSARY.md` (Host, Stack, Finding, Briefing, Digest, Autonomy level, ...) in code comments, docs and UI text.
8. Write the test first when the task lists tests, run it, see it fail for the right reason, then write the code.
9. Do not add dependencies (`go.mod`, `web/package.json`, `docs/package.json`) unless the task says so by name and version.
10. If an instruction in the task contradicts what you find in the code (a function has another name, a file does not exist, a line number is off by more than 30 lines and you cannot find the place), **stop** and report what you found. Do not guess.
11. Keep changes minimal: no reformatting of untouched code, no renames that the task does not ask for, no new comments that only restate the code.

## Standard commands

Run from the worktree root. Every Go command needs the toolchain environment:

```bash
export PATH=/home/dev/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/bin:$PATH
export GOTOOLCHAIN=local GOFLAGS=-p=1
```

| Name | Command | Notes |
|---|---|---|
| `unit` | `nice -n 10 go test -race -count=1 ./<pkg>/...` | the packages the task names |
| `unit-all` | `nice -n 10 go test -count=1 ./...` | before handing back |
| `integration` | `nice -n 10 go test -race -count=1 -tags integration -timeout 15m ./<pkg>/...` | needs Docker or `HAETAE_TEST_DATABASE_URL`; never run two at once |
| `lint` | `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...` | must print `0 issues` |
| `fmt` | `gofmt -l .` | must print nothing |
| `vuln` | `make vuln` | only when the task changes `go.mod` |
| `web` | `cd web && ln -sfn /home/dev/projects/haetae/web/node_modules node_modules && npx tsc --noEmit && npx vitest run` | for tasks under `web/`; remove the symlink before the report (`rm web/node_modules`) |
| `shell` | `docker run --rm -v "$PWD:/mnt" koalaman/shellcheck:stable <file>` | for shell scripts |
| `actions` | `docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.7` | for workflow files |
| `install` | `nice -n 10 go test -count=1 -tags integration -timeout 30m ./test/install/` | about 11 minutes |
| `proto` | `make generate` | needs `buf`; if it is missing, stop and report (the coordinator generates) |

Run commands one at a time, not chained with `;`, and read each result before the next.

## Migrations

New migrations go in `internal/store/migrations/<NNNN>_<name>.sql`. The coordinator assigns `<NNNN>` at dispatch: the next free number on `main` at that moment, and only one open task at a time may hold a new migration number, so they merge in order. If the file name already exists in the worktree, stop. Every new table with tenant data follows `0011_operator_chat.sql`: an `org_id uuid NOT NULL` column, `ENABLE ROW LEVEL SECURITY`, the `tenant_isolation` policy, and explicit grants to `haetae_app` (only the privileges the code needs). Each new table gets a case in the tenant isolation test (`internal/store/rls_test.go`, `seedTwoOrgs`).

## Mutation step

Tasks marked *mutation* end with this proof that the new test can fail: undo the one line named in the task (for example, comment out the new check), run the new test, paste the failing output, then restore the line and run it again green. The coordinator repeats this during review.

## Report format

The worker's last message is exactly this, nothing after it:

```
TASK: <task-id>
STATUS: done | blocked | partial
FILES CHANGED: <output of git diff --stat>
CHECKS:
- <command>: <pass|fail> (<one line: counts, "0 issues", duration>)
MUTATION: <test name> failed with "<first failing line>" when <line> was undone; green after restore | n/a
ACCEPTANCE:
- [x|  ] <each acceptance line of the task, with the test name or output that shows it>
NOT DONE OR NOT CHECKED: <list, or "none">
QUESTIONS: <list, or "none">
```

`STATUS: blocked` must name the step and the stop rule that applied.

## Decisions

A task whose *Gate* names one of these waits until the maintainer has decided. The recommendation is the coordinator's; the maintainer may choose differently, and the coordinator then updates the affected task files **before** dispatch. Record each decision here (`decided: <choice>, <date>, <link>`) and in an ADR where marked.

| ID | Question | Recommendation | Affects | State |
|---|---|---|---|---|
| D-53 | Images over the 256 MiB inventory cap (ADR 0002) | Option B: retry once at twice the cap after `oom`, ceiling 1 GiB and at most half of `MemAvailable`; keep the first failure visible as `scan failed: oom` if the retry also fails. ADR 0002 → Accepted. | W0-08 | decided |
| D-167 | The promise, one sentence (#167) | Candidate A from #167: "Haetae tells you what changed on your servers and what needs you: once a day, in your chat, with the evidence. It never acts without your say-so." | A-18, A-19 | decided |
| D-163 | Host modes for observe-only (#163) | The mode is **local to the host**, like `--max-autonomy`: agent flag `--mode observe|restart|deploy`; new installs default to `observe`, upgrades keep `deploy` (today's behaviour); the server cannot raise it. `observe` uses a new read-only proxy socket `observe.sock`. The agent reports its mode; the server writes an audit entry when the reported mode changes. | A-09 to A-13 | decided |
| D-164 | Where the change report keeps its memory (#164) | Table `host_snapshots` (one JSON snapshot per Host per day, kept 30 days), taken by the server from its own tables; changes are computed by a pure package; a change caused by a Haetae deploy in the same window is labelled `deployed`. | A-04 to A-08, A-21 | decided |
| D-162 | First administrator without the UI (#162) | `haetae-server setup --org <name> --email <addr>` creates the organisation and the first administrator with a generated password that is printed once on stdout; refuses when setup is already done. `install-server.sh --enroll-this-host` uses it and then enrols the local Host. | A-15, A-16 | decided |
| D-166 | Where tag drift lands (#166) | A `drift` column on `image_updates` (`same`, `changed`, `tag_gone`, `unknown`) and a change kind in the change report; not a row in `image_findings`, which stays CVE-only. | A-20, A-21 | decided |
| D-59 | API tokens and roles (#59), ADR 0004 | Tokens `hae_` + 32 random bytes (base64url), stored as SHA-256 like sessions, scopes `read`, `restart`, `update`, `admin`, expiry required (max 90 days), revocable, `created_by` recorded; new role `viewer` (read only); OIDC, SAML and SCIM stay out of v1. | I-01 to I-06 | decided |
| D-60 | A restart from the API (#60) | A user or token with scope `restart` may restart a container through `POST /api/hosts/{id}/containers/{cid}/restart`. It goes to the agent with a new `AUTHORIZATION_USER`, which the agent treats as a user action (allowed at every Autonomy level) but still refuses for the ingress, the agent itself and hosts in mode `observe`. Recorded in ADR 0004. MCP server: build it read-only, as a separate binary. | I-09, I-13 | decided |
| D-62 | Webhook and ntfy configuration (#62) | Environment variables (self-hosted), one org-level destination each, no linked chat account; the payload is the same escaped text as the chat message plus structured fields, signed with HMAC-SHA256. Per-org settings in the UI come with the hosted service. | I-10 to I-12 | decided |
| D-63 | Applying image updates (#63), ADR 0005 | Only containers of a Compose project (labels give project, service, working dir and config files). The agent pulls `ref@digest`, tags it as the running tag, runs `docker compose up -d --no-deps --wait` for that one service, and on failure re-tags the previous image id and runs the same command again. The agent must be in mode `deploy`. Every run is a row in a new `update_runs` table and an audit entry (deploy history belongs to Haetae projects, and most updated containers are not one). Volumes are never touched. A user starts it (API or approval), or a Stack's `auto` policy (D-64); the operator may only propose it. | U-02 to U-05 | decided |
| D-64 | Update policies (#64) | Per Stack: `manual` (default) or `auto`; optional daily window `HH:MM-HH:MM` in UTC; optional `patch_only` (semver patch bumps only; non-semver tags are always manual). Changelog: OCI labels `org.opencontainers.image.source` and `.version` of the candidate shown as a link; no release text is fetched. | U-05, U-06 | decided |
| D-54 | Exploit information (#54) | First CISA KEV (public domain, one JSON file, no key), opt-in with `HAETAE_VULN_KEV_URL`; EPSS and exploit-db.ai only after their terms are read and recorded. Only CVE ids leave the server. | X-01 | decided |
| D-67 | Local LLM by Compose service name (#67) | Accept a host name for `local` only if every address it resolves to at start is loopback or private; re-resolve never, log the addresses. | O-04, O-05 | decided |
| D-69 | Retention and "never deletes data" (#69) | Retention prunes telemetry the server collected (metrics, logs, outbound connections, chat delivery rows, snapshots); it never prunes the audit log, never touches a Host's volumes or containers, and is not an operator action. Say so in `spec.md`. | O-01 | decided |

### Decisions taken

On 2026-12-15 the maintainer asked the coordinator to work through all issues and then answered the open questions. **Decided by the maintainer, as recommended:** D-167 (promise: candidate A), D-59 (tokens `hae_…`, scopes read/restart/update/admin, max 90 days, role `viewer`), D-60 (restart through the API with audit), D-62 (webhook and ntfy by environment variables), D-63 (updates for Compose services with rollback; ADR 0005 first), D-64 (manual/auto, window, patch-only, changelog link only), D-54 (CISA KEV, opt-in), D-67 (service names that resolve to private addresses), D-69 (retention prunes telemetry only, by environment variable). **Taken earlier as recommended:** D-53, D-163, D-164, D-162, D-166.

Other decisions: Q-01 uses a new additive proto field `truncated` on the log event (the aggregator passes the flag through `internal/logpipe`); #55 gets compact cards for Findings on phone width (A-23); order of work: finish 0.10.0 (adoption), then 0.11.0, 0.12.0, 0.13.0.

## Waves

```mermaid
flowchart TD
  W0[Wave 0: finish 0.9.0<br/>#160, #159, H13] --> W1[Wave 1: 0.10.0 adoption<br/>#165 #164 #163 #162 #166 #167 #55 #56]
  W1 --> W2[Wave 2: 0.11.0 integrations<br/>#59 #60 #62]
  W2 --> W3[Wave 3: 0.12.0 updates and vulnerabilities<br/>#63 #64 #65 #54]
  W1 --> W4[Wave 4: 0.13.0 operations<br/>#69 #67 #13]
  W2 --> W4
```

Wave 3 needs wave 2 because updates are started through the API with a role check (D-60). Wave 4 can start after wave 1 when the machine is free; its tasks touch other files.

## Task index

`H` = coordinator or maintainer only, `K` = Haiku implementer. *Gate* lists decisions; *after* lists tasks that must be merged first.

### Wave 0: finish 0.9.0

| Task | Issue | Who | After | Gate | Branch |
|---|---|---|---|---|---|
| [W0-01](tasks/W0-01.md) installer round 3 tests | #160 | K | coordinator commit of the open installer diff | | `feat/h6a-dockerproxy-install` |
| [W0-02](tasks/W0-02.md) integrate and verify #160 | #160 | H | W0-01 | | `feat/h6a-dockerproxy` |
| [W0-03](tasks/W0-03.md) e2e navigation retry | #159 | K | | | `fix/e2e-network-changed` |
| [W0-04](tasks/W0-04.md) prune outbound rows | #69 | K | | | `fix/outbound-retention` |
| [W0-05](tasks/W0-05.md) H13 close-out | #157 | K + H | W0-02, maintainer done with #161 | | `docs/h13-closeout` |
| [W0-06](tasks/W0-06.md) drop docs overrides | #121 | K | | VitePress 2 stable | `chore/docs-overrides` |
| [W0-07](tasks/W0-07.md) close finished issues | several | H | W0-02 | maintainer OK | none |
| [W0-08](tasks/W0-08.md) inventory retry after oom | #53 | K | | D-53 | `feat/inventory-oom-retry` |

### Wave 1: 0.10.0 adoption (#168)

| Task | Issue | Who | After | Gate | Branch |
|---|---|---|---|---|---|
| [A-01](tasks/A-01.md) doctor checks | #165 | K | | | `feat/doctor-checks` |
| [A-02](tasks/A-02.md) doctor command | #165 | K | A-01 | | `feat/doctor-cli` |
| [A-03](tasks/A-03.md) doctor reference page | #165 | K | A-02 | | `docs/doctor` |
| [A-04](tasks/A-04.md) change engine | #164 | K | | D-164 | `feat/changes-engine` |
| [A-05](tasks/A-05.md) host snapshots | #164 | K | A-04 | D-164 | `feat/host-snapshots` |
| [A-06](tasks/A-06.md) changes API and daily snapshot | #164 | K | A-05 | D-164 | `feat/changes-api` |
| [A-07](tasks/A-07.md) changes in the Briefing | #164 | K | A-06 | D-164 | `feat/changes-briefing` |
| [A-08](tasks/A-08.md) Changes tab | #164 | K | A-06 | D-164 | `feat/changes-web` |
| [A-09](tasks/A-09.md) agent mode | #163 | K | W0-02 | D-163 | `feat/agent-mode` |
| [A-10](tasks/A-10.md) observe socket | #163 | K | W0-02 | D-163 | `feat/observe-socket` |
| [A-11](tasks/A-11.md) mode reported to the server | #163 | K | A-09 | D-163 | `feat/mode-report` |
| [A-12](tasks/A-12.md) mode and unmanaged Stacks in the UI | #163 | K | A-11 | D-163 | `feat/mode-web` |
| [A-13](tasks/A-13.md) installer `--mode` | #163 | K | A-09, A-10 | D-163 | `feat/installer-mode` |
| [A-14](tasks/A-14.md) validate `token create` | #162 | K | | | `fix/token-create-validate` |
| [A-15](tasks/A-15.md) `haetae-server setup` | #162 | K | A-14 | D-162 | `feat/server-setup-cli` |
| [A-16](tasks/A-16.md) `--enroll-this-host` | #162 | K | A-15, A-13 | D-162 | `feat/enroll-this-host` |
| [A-17](tasks/A-17.md) time to first value | #162 | K | A-16 | | `test/time-to-first-value` |
| [A-18](tasks/A-18.md) promise and claims table | #167 | K | | D-167 | `docs/promise` |
| [A-19](tasks/A-19.md) comparison page | #167 | K | A-18 | D-167 | `docs/comparison` |
| [A-20](tasks/A-20.md) tag drift on the agent | #166 | K | | D-166 | `feat/tag-drift-agent` |
| [A-21](tasks/A-21.md) tag drift on the server | #166 | K | A-20, A-06 | D-166 | `feat/tag-drift-server` |
| [A-22](tasks/A-22.md) phone screenshots | #55 | K | | | `test/phone-screenshots` |
| [A-23](tasks/A-23.md) phone layout fixes | #55 | K | A-22, coordinator list | | `fix/phone-layout` |
| [A-24](tasks/A-24.md) refresh the gallery | #56 | H | A-08, A-12, A-23 | | `docs/screenshots` |

### Wave 2: 0.11.0 integrations

| Task | Issue | Who | After | Gate | Branch |
|---|---|---|---|---|---|
| [I-01](tasks/I-01.md) API token store | #59 | K | | D-59 | `feat/api-tokens-store` |
| [I-02](tasks/I-02.md) bearer authentication | #59 | K | I-01 | D-59 | `feat/bearer-auth` |
| [I-03](tasks/I-03.md) token endpoints | #59 | K | I-02 | D-59 | `feat/token-endpoints` |
| [I-04](tasks/I-04.md) viewer role | #59 | K | I-02 | D-59 | `feat/viewer-role` |
| [I-05](tasks/I-05.md) user management | #59 | K | I-04 | D-59 | `feat/user-management` |
| [I-06](tasks/I-06.md) tokens and users in Settings | #59 | K | I-03, I-05 | D-59 | `feat/tokens-users-web` |
| [I-07](tasks/I-07.md) route registry | #60 | K | | | `refactor/api-route-registry` |
| [I-08](tasks/I-08.md) OpenAPI document | #60 | K | I-07, I-03 | | `feat/openapi` |
| [I-09](tasks/I-09.md) restart endpoint | #60 | K | I-03, A-09 | D-60 | `feat/restart-endpoint` |
| [I-10](tasks/I-10.md) webhook channel | #62 | K | | D-62 | `feat/webhook-channel` |
| [I-11](tasks/I-11.md) ntfy channel | #62 | K | I-10 | D-62 | `feat/ntfy-channel` |
| [I-12](tasks/I-12.md) wire and document channels | #62 | K | I-11 | D-62 | `feat/channels-wiring` |
| [I-13](tasks/I-13.md) read-only MCP server | #60 | K | I-08 | D-60 | `feat/mcp-server` |

### Wave 3: 0.12.0 updates and vulnerabilities

| Task | Issue | Who | After | Gate | Branch |
|---|---|---|---|---|---|
| [U-01](tasks/U-01.md) ADR 0005 image updates | #63 | H | | D-63 | `docs/adr-0005` |
| [U-02](tasks/U-02.md) `update_service` command | #63 | K | U-01 | D-63 | `feat/update-command` |
| [U-03](tasks/U-03.md) agent applies an update | #63 | K | U-02 | D-63 | `feat/agent-update-apply` |
| [U-04](tasks/U-04.md) server starts an update | #63 | K | U-03, I-03 | D-63 | `feat/update-now` |
| [U-05](tasks/U-05.md) update policies | #64 | K | U-04 | D-64 | `feat/update-policies` |
| [U-06](tasks/U-06.md) changelog link | #64 | K | | D-64 | `feat/update-changelog` |
| [V-01](tasks/V-01.md) accepted-risk store | #65 | K | | | `feat/vuln-exceptions-store` |
| [V-02](tasks/V-02.md) accepted risk in alerts | #65 | K | V-01 | | `feat/vuln-exceptions-alerts` |
| [V-03](tasks/V-03.md) accepted-risk API and UI | #65 | K | V-02 | | `feat/vuln-exceptions-api` |
| [V-04](tasks/V-04.md) SBOM export | #65 | K | | | `feat/sbom-export` |
| [V-05](tasks/V-05.md) Finding history | #65 | K | V-01 | | `feat/finding-history` |
| [X-01](tasks/X-01.md) known exploited CVEs | #54 | K | | D-54 | `feat/kev` |

### Wave 4: 0.13.0 operations

| Task | Issue | Who | After | Gate | Branch |
|---|---|---|---|---|---|
| [O-01](tasks/O-01.md) retention settings | #69 | K | W0-04 | D-69 | `feat/retention-env` |
| [O-02](tasks/O-02.md) storage size | #69 | K | | | `feat/storage-size` |
| [O-03](tasks/O-03.md) backup and restore, tested | #69 | K | | | `test/backup-restore` |
| [O-04](tasks/O-04.md) local provider by name | #67 | K | | D-67 | `feat/local-provider-name` |
| [O-05](tasks/O-05.md) `llm` Compose profile | #67 | K | O-04 | D-67 | `feat/llm-profile` |
| [O-06](tasks/O-06.md) measure the local model | #67 | H | O-05 | | `docs/llm-benchmark` |
| [Q-01](tasks/Q-01.md) truncation marker | #13 | K | | | `fix/log-truncation-marker` |
| [Q-02](tasks/Q-02.md) detach before drop | #13 | K | | | `fix/partition-detach` |
| [Q-03](tasks/Q-03.md) batched container upserts | #13 | K | | | `perf/replace-containers` |
| [Q-04](tasks/Q-04.md) monitor tests | #13 | K | | | `test/monitor` |
| [Q-05](tasks/Q-05.md) one metrics request per host | #13 | K | | | `perf/batched-metrics` |

Not scheduled here (they need the hosted service or a later ADR): multi-replica connection ownership, per-host message rate limits, a separate `haetae_app` connection pool, per-organisation sign-in, rollup watermarks, the local decision model (Laya), SAML and SCIM, a signed-deploy agent split (ADR 0003 follow-up). They stay in #13 and the roadmap's "Not scheduled" list.
