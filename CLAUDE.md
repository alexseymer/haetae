# Project CLAUDE.md

Fill this in on first use. It overrides or complements `/opt/devbox/CLAUDE.md` for this repository.

## Project overview

Haetae (working name) is an AI operator for Docker Compose servers. It enrolls servers through a lightweight agent, deploys apps from Git or `compose.yaml`, collects metrics, scans containers for CVEs and misconfigurations, and reports incidents, daily briefings and answers in chat (Telegram, Signal, Slack, email, web). It is for solo developers and small teams (2 to 10 people, 2 to 20 servers) without Kubernetes or an ops person. Free self-hosted (AGPL-3.0) plus a hosted service.

`GLOSSARY.md` fixes the words used in the spec, docs, UI and code; use its terms and check it before inventing a name.

`docs/contributors/spec.md` is the source of truth for scope. A change is done when it meets the relevant "Done correctly" criteria there and stays inside "Out of scope for v1".

Hard constraints from the spec that every change must respect:
- The agent uses under 50 MB RAM, needs no inbound port, and reconnects by itself.
- With a non-local AI, personal data and secrets are removed on the host before sending; if that fails, nothing is sent.
- The operator never deletes data, acts only at the configured autonomy level, and treats logs as untrusted text.
- A failed scan reports "scan failed", never "no vulnerabilities".
- Rule-based alerts keep working when the AI is unreachable.

## Core principle: the Linux principle

Full text in `docs/contributors/principles.md`; it binds every change. Design: one job per component, components cooperate through small explicit interfaces, text is the universal interface (JSON/plain text, env and plain-file config), small is beautiful, prototype early and test for real, portability before cleverness, no captive UI (anything the UI does the API does too), CLI tools behave as filters. Process: release early and often, independent review of every change, open decisions and recorded gaps, evidence over opinion. PR descriptions state the single job of the change and that it works without the UI.

## Stack

Decided in `docs/contributors/adr/0001-stack.md` (accepted). Read it before changing anything structural.

- **Host agent:** Go. `GOMEMLIMIT` and bounded buffers; resident RSS under 50 MB. Inventory helper (Go + Syft library) runs in its own memory-limited cgroup. Outbound monitoring via conntrack netlink events.
- **Control plane:** Go, Connect-RPC / gRPC; vulnerability matching with Grype as a library.
- **Web UI:** React + Vite + TypeScript SPA, embedded in the server binary.
- **Storage:** PostgreSQL only (relational data and time-partitioned metrics; `tenant_id` + Row-Level Security). No TimescaleDB (licensing).
- **Contract:** protobuf schemas in `proto/`.
- **On hosts:** Caddy container for HTTPS ingress, managed by the agent.
- **Self-hosted:** `docker compose` with server + Postgres; Signal (`signal-cli`) is an optional add-on.
- **Regex:** Go standard `regexp` only (RE2). No backtracking regex engines anywhere in the redaction path.

## How to build and test

```bash
make build   # bin/haetae-agent, bin/haetae-server (static, CGO_ENABLED=0)
make test    # go test -race ./...
make lint    # golangci-lint (pinned in Makefile)
make vuln    # govulncheck
```

## Conventions

- Layout: `cmd/<binary>` for entry points, `internal/<package>` for everything else, `proto/` for the agent contract, `web/` for the UI, `test/` for harnesses and corpora.
- Work follows `docs/contributors/roadmap.md`: one GitHub issue per step, PRs with the template in `.github/pull_request_template.md`. A PR merges only with its acceptance criteria evidenced, CI green, and an independent review (agy or a review-only agent) with blocking findings resolved. Squash-merge.
- Commit messages: imperative subject under 72 characters, body explains why.
- Tests sit next to the code (`_test.go`). Integration tests that need Docker or Postgres use the `integration` build tag.
- Never weaken the hard constraints listed above to make a test pass; fix the code or record the miss.

## Personas in this project

Project personas live in `.agents/personas/` (see its `README.md`). A file there with the same name as one in `/opt/devbox/personas` overrides it.

| Persona | Source | Use for |
|---|---|---|
| `haetae-reviewer` | this repo | Independent review of a PR against its acceptance criteria, `spec.md`, ADR 0001 and the hard constraints. Read-only. This is the review the roadmap requires before merge. |
| `cursor-implementer`, `cursor-test-writer`, `cursor-refactorer`, `cursor-docs` | devbox | Bulk work with a clear spec: implementation, tests, mechanical refactors, docs. |
| `agy-reviewer`, `agy-second-opinion` | devbox | Scarce (daily budget). Use `haetae-reviewer` through agy for the merge review, one well-prepared call per PR. |

Cursor vs agy for this repo:
- **Cursor** for anything with a written spec: handlers, migrations, tests, docs, web components. Give it the acceptance criteria from the roadmap step and the test command (`make test`, `make lint`).
- **agy** for the independent review before merge and for design challenges that touch a hard constraint (redaction, autonomy levels, tenant isolation, agent memory). Not for routine implementation.
- Never delegate decisions the spec leaves open; record them as issues or ADRs instead.
- Do not run two Cursor workers on the same files, and review every worker diff before committing.
