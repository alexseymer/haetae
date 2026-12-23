# ADR 0005: Applying image updates with a health check and a rollback

Status: Accepted · 2026-12-15 (the maintainer decided D-63 and D-64 as recommended in `docs/contributors/agents/README.md`)

## Context

Haetae detects that a newer image exists for a running container and, with the organisation setting `auto_pull`, pulls it after the 48 hour rule (`internal/updates`, `internal/agent/imagecheck`). **Nothing recreates the container on the new image.** `imagecheck/pull.go` says so ("It never restarts or removes containers"), and the user has to redeploy by hand. The only path on the agent that starts containers, waits for health and rolls back is the Compose deploy of a Haetae **project** (`internal/agent/deploy`); most containers that need updating are not a Haetae project.

Constraints that apply: the operator never deletes data (an update never touches volumes), every action is recorded with its actor and trigger, the agent keeps its host mode as a local ceiling (ADR 0003 and #163), and a failure must leave the host as it was or say plainly that it did not.

## Decision

### Scope

An update is applied only to a container that belongs to a **Docker Compose project** on the host, with the labels `com.docker.compose.project`, `.service`, `.project.working_dir` and `.project.config_files`. Anything else (a container started with `docker run`, a service with `build:`, a one-off container `com.docker.compose.oneoff=True`, the agent's own container, the ingress container) is reported as **not updatable** with the reason, never skipped silently and never approximated. The unit of an update is the Compose **service** (all its replicas), not one container.

### Labels are hints, not trust

Labels are set by whoever created the container. The agent takes the project name and service name through the same validation the deploy code uses (`internal/deployspec`), requires every config path to be absolute, cleaned, free of symlinks after `EvalSymlinks`, and below the resolved `working_dir`, and refuses otherwise. It never runs the original paths: `docker compose config` resolves the project into **one private snapshot file** (directory mode `0700`, file `0600`, outside the project directory), and `up` gets only that snapshot and an override file.

### The command

`update_service` (class `user`, allowed only in host mode `deploy`) carries `run_id`, `container_id` (to find the service), `image_ref` (the name in the Compose file), `running_digest`, `candidate_digest` and `health_seconds` (default 120; the existing 10 second poll after `--wait` comes on top and looks at **the target service only**). Phases reported as `UpdateEvent`: `pulling`, `starting`, `healthy`, `rolling_back`, `rolled_back`, `rollback_failed`, `failed`, `refused`, `unknown`.

### What the agent does

1. **Refuse** (`refused`, before any change, with the reason) when: a label or path check fails; the resolved service has `build:`; the running image is not `running_digest` any more; the running image already is `candidate_digest`; the project already has an operation running on this host (below); the service has no health check and the run was started by a policy (a manual run proceeds and ends as "running, no health check"); or the resolved service **differs from the running container in anything but the image** (extra `privileged`, `pid`/`ipc`/`network_mode: host`, devices, capabilities, `security_opt`, bind mounts, the Docker socket, other networks): "compose file drifted".
   Two more refusals protect what the list above does not see (#273). A project that loads a file from the network (`include` or `extends` with a Git or `oci://` reference) is refused before anything is fetched. And a run started by a policy is refused when the **Compose configuration of the service changed** since the container was started, for example environment, command, entrypoint, user or labels. The agent compares Compose's `com.docker.compose.config-hash` label with `docker compose config --hash` of its snapshot, so it does not inspect the container's environment and cannot name the changed key. A manual run proceeds and says so in its result. A Compose upgrade can change the hash without a change in the files; automatic updates of that service are then refused until a person updates or redeploys it.
2. **Pull** `<repo>@<candidate_digest>` (the same registry digest check as `verifyCandidate`).
3. Write an override file with only this service: `image: <repo>@<candidate_digest>` and `pull_policy: never`. **No `docker tag`**: tags are host-wide and would change what other projects with the same tag mean, and a rollback by tag would put the wrong image back.
   The override also sets the label `io.haetae.image-ref` to the reference the Compose file uses (for example `repo:1`). The container then runs `repo@digest`, and the image check follows that label, so the next candidate is found; a pinned container without the label (or with a label for another repository) is still reported as "digest-pinned reference cannot change".
4. `docker compose -p <project> --project-directory <working_dir> -f <snapshot> -f <override> up -d --no-deps --pull never --wait --wait-timeout <health_seconds> <service>`.
5. **Verify**: inspect every container of the service; each must run `candidate_digest` and be healthy. Otherwise roll back.
6. **Roll back**: the same `up` with `image: <repo>@<running_digest>` (pulled by digest if it is gone locally). `rolled_back` only when every container of the service runs the previous digest and is healthy; if not, `rollback_failed`. If no terminal event arrives after the start the server marks the run `unknown`: it never concludes `healthy` or `rolled_back` from a timeout.

Never run: `compose down`, `rm`, `-v`/`--volumes`, `prune`, `build`. A test asserts the argument lists. The deploy socket profile (ADR 0003) is root-equivalent: the checks of step 1 and the digest check of step 5 are what keeps an update from creating a privileged container, and the update needs no `/build`, `/session` or `/grpc` call (a narrower profile without them is a follow-up).

### One operation per project

The agent holds one lock per Compose project name that update, deploy, remove and restart of that project all take; a second operation is refused, not queued. The server enforces the same with a partial unique index on `(host_id, project)` for runs that are not final, like `deploys_one_active`. The agent's own container and the ingress container are never updated this way.

### Server

- The server binds the run to its data: it sends the `candidate_digest` and `running_digest` of the `image_updates` row of that container and refuses (409) unless the decision is `eligible` (the age rule is met), or `eligible_critical_fix` **and** the user is an administrator or a token with scope `update` asking explicitly. A policy never applies the young-image exception: `auto` runs only on `eligible`.
- `run_id` is the idempotency key: sending the same `run_id` again returns the existing run and sends no second command. After `rolled_back`, `rollback_failed` or `failed`, a policy does not retry the same `candidate_digest`; an administrator may start it again.
- Who may start: an administrator (UI or API), a token with scope `update` (ADR 0004, re-checked for its creator right before the send), or a Stack whose policy is `auto` and whose host mode is `deploy`. **The AI operator does not start or propose updates in this version** (the spec knows only the restart as an action); that is a later decision.
- Audit: actor `user` (trigger `ui`, `api`) or actor `system` (trigger `auto` for a policy); action kinds `update_service` and `update_rollback`; one entry at the start, one at a `refused` before any change, one at the terminal phase, with run id, host, project, service, both digests, the observed digest and whether a rollback ran, at most 4 KiB, through the redactor. Agent events pass the same redaction as deploy logs. `update_runs` and `update_policies` have `org_id` and row-level security in the migration that creates them.

### Update policy (D-64)

Per Host and Stack: `manual` (default) or `auto`; optionally a daily window `HH:MM-HH:MM` in UTC (a window that crosses midnight is allowed) and `patch_only`. `patch_only` reads `org.opencontainers.image.version` of both images; it allows the run only when both parse as semantic versions and only the patch part differs; anything else (no label, `latest`, a digest tag, a minor or major change) stays `manual`. If the Host and Stack settings disagree, `manual` wins; a `patch_only` on either side applies. `auto_pull` (pulling) and the policy (applying) are separate switches. The changelog is a **link** from the OCI labels `org.opencontainers.image.source` and `.version`; the server fetches no release text.

#### Amendment, 2026-12-22 (decided by the product owner before U-05)

- A policy belongs to one Stack on one Host. There is no host-wide policy, so there is nothing that can disagree with it.
- `patch_only` is **on** when a policy is created and can be switched off.
- `patch_only` compares `containers.image_version` with `image_updates.version`: both `X.Y.Z` (optional `v`), same major and minor, a **higher** patch, and the same suffix (`1.2.3-alpine` to `1.2.4-alpine`).
- **Pause.** After a policy run ends `rolled_back`, `rollback_failed`, `failed` or `unknown`, the Stack starts no further automatic update until an administrator resumes it. The pause is derived from `update_runs` (a policy run in one of these states that changed after `update_policies.resumed_at`), not stored, so no writer can forget it and a late `healthy` ends it. A `refused` run changed nothing on the host and does not pause; its digest is not tried again.
- **Health check.** A policy starts a run only for a container that reports `healthy`, and sends `require_health_check`; the agent then refuses a service without one.
- **Messages.** A paused Stack fires the alert `auto_update_failed` (high; critical after `rollback_failed`), which resolves when it is resumed or set to `manual`. Successful policy runs are counted in the daily Briefing.

### Deferred

A canary, an operator proposal for updates, and a narrower deploy profile for updates.

## What this buys, and what it does not

It buys a safe path from "a newer image exists" to "the service runs it and is healthy", with the previous image as the way back, every step recorded, and no way for the operator to start it alone.

It does **not** protect against an image that is healthy but wrong; the health check is Compose's. It does not roll back the data a new version has migrated: **volumes are never touched**, so a database that upgraded its files cannot be reverted by Haetae. Anonymous volumes are not carried over by `up` (the proxy refuses their removal, so the old one stays dangling and the new container gets an empty one; a rollback does not reattach it): the run detail names them. A network that `up` created stays after a rollback. An update of a stateful service is the user's decision, which is why the default is `manual`. The pull and both `up` commands name the image by digest, so a tag re-pushed between the check and the update cannot change what runs.

## Consequences

- Migrations: `update_runs`, `update_policies`; columns for the changelog link on `image_updates`.
- Protocol: `UpdateService`, `UpdateEvent`, `UpdatePhase` (additive).
- The deploy socket profile needs no new call: `docker pull`, `tag`, `compose up` are in it already (a test of the profile asserts this).
- Work packages U-02 to U-06 follow this ADR.
