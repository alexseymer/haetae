# ADR 0005: Applying image updates with a health check and a rollback

Status: Accepted · 2026-12-15 (the maintainer decided D-63 and D-64 as recommended in `docs/contributors/agents/README.md`)

## Context

Haetae detects that a newer image exists for a running container and, with the organisation setting `auto_pull`, pulls it after the 48 hour rule (`internal/updates`, `internal/agent/imagecheck`). **Nothing recreates the container on the new image.** `imagecheck/pull.go` says so ("It never restarts or removes containers"), and the user has to redeploy by hand. The only path on the agent that starts containers, waits for health and rolls back is the Compose deploy of a Haetae **project** (`internal/agent/deploy`); most containers that need updating are not a Haetae project.

Constraints that apply: the operator never deletes data (an update never touches volumes), every action is recorded with its actor and trigger, the agent keeps its host mode as a local ceiling (ADR 0003 and #163), and a failure must leave the host as it was or say plainly that it did not.

## Decision

### Scope

An update is applied only to a container that belongs to a **Docker Compose project** on the host: the labels `com.docker.compose.project`, `com.docker.compose.service`, `com.docker.compose.project.working_dir` and `com.docker.compose.project.config_files` are present and the config files are readable by the agent user. Anything else (a container started with `docker run`, a service with `build:`) is reported as **not updatable** with the reason, never silently skipped and never approximated.

### The command

A new agent command `update_service` (class `user`, allowed only when the host mode is `deploy`) carries `run_id`, `container_id`, `image_ref` (the tag as run), `candidate_digest` and an optional `health_seconds` (default 120). The agent reports progress as `UpdateEvent` phases: `pulling`, `starting`, `healthy`, `rolling_back`, `rolled_back`, `failed`, `refused`.

### What the agent does (one service, in this order)

1. Refuse (`refused`) when the labels or config files are missing, when the running image already has the candidate digest, or when another update is running on this agent.
2. Remember the id of the image the container runs now.
3. `docker pull <repo>@<candidate_digest>` through the deploy socket.
4. `docker tag <repo>@<digest> <image_ref>`, so that the Compose file's own tag now means the new image.
5. `docker compose -p <project> --project-directory <dir> -f <each config file> up -d --no-deps --pull never --wait --wait-timeout <health_seconds> <service>`: only that service is recreated; `--pull never` keeps Compose from fetching anything else.
6. Healthy (the service passes `--wait` and the existing health logic): `healthy`.
7. Not healthy or `up` failed: `rolling_back`: `docker tag <previous image id> <image_ref>` and the same `up` command again; `rolled_back` when the service is healthy again, otherwise `failed` with both errors.

Never run: `compose down`, `rm`, `-v`/`--volumes`, `prune`. The deploy socket profile already refuses volume deletion and prune (ADR 0003); a test asserts the argument lists.

### Server

- The server decides nothing about the image: it sends the candidate digest it already stored in `image_updates` and refuses (409) unless the decision is `eligible` or `eligible_critical_fix`. A run is a row in `update_runs` (status, detail, who started it, trigger `ui`, `api` or `policy`) and an audit entry on start and on the final phase.
- Who may start one: an administrator (UI or API), a token with scope `update` (ADR 0004), or a Stack whose update policy is `auto` (below). **The AI operator may only propose an update** as an action awaiting approval; it never starts one on its own, at any Autonomy level.
- One run per container at a time; the same candidate digest is not retried automatically after a `rolled_back` or `failed` (a human decides).

### Update policy (D-64)

Per Host and Stack: `manual` (default) or `auto`; optionally a daily window `HH:MM-HH:MM` in UTC and `patch_only`. `patch_only` allows a tag change only between semantic versions that differ in the patch part; a tag that is not a version (`latest`, a digest) is always `manual`. `auto_pull` (pulling) and the policy (applying) are separate switches. The changelog is a **link** built from the candidate image's OCI labels `org.opencontainers.image.source` and `.version`; the server does not fetch release text.

### Deferred

A canary ("one host first", "one replica first") is not part of this decision.

## What this buys, and what it does not

It buys a safe path from "a newer image exists" to "the service runs it and is healthy", with the previous image as the way back, every step recorded, and no way for the operator to start it alone.

It does **not** protect against an image that is healthy but wrong; the health check is Compose's. It does not roll back the data a new version has migrated: **volumes are never touched**, so a database that upgraded its files cannot be reverted by Haetae. An update of a stateful service is the user's decision, which is why the default is `manual`. Because the new image's digest is the one the scanner and the age rule already saw, a tag re-pushed between the check and the pull is refused (the pull is by digest).

## Consequences

- Migrations: `update_runs`, `update_policies`; columns for the changelog link on `image_updates`.
- Protocol: `UpdateService`, `UpdateEvent`, `UpdatePhase` (additive).
- The deploy socket profile needs no new call: `docker pull`, `tag`, `compose up` are in it already (a test of the profile asserts this).
- Work packages U-02 to U-06 follow this ADR.
