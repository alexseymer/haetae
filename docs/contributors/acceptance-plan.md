# Acceptance plan

How Haetae is accepted: every "Done correctly" criterion of `spec.md` (S1 to S11), plus the hardening work (H1 to H13; the numbered issue checklist of the 0.9.0 hardening, #161, stays the human tick list), the image update chain and the known-exploited flag, each with the evidence that proves it and **who** produces that evidence.

The rule: the coordinator runs everything that can run on a development VM, and records the numbers in `acceptance.md`. A human is asked only for what needs a real host, a real external service, a human eye, or a decision. A box is ticked only with evidence; "not run" is written as "not run".

## How a run goes

1. `scripts/acceptance.sh` runs the automated suites A1 to A13 one after another (they share Docker and two cores, so never in parallel). Output goes to `acceptance-results/` (`summary.txt`, `measures.txt`, one log per step).
2. The results replace the numbers in `acceptance.md`: the header, the Criteria table, "What these results do not show" and "Known limits" are brought to the state of the run (a row with no new value says "not measured in this run"). A failed step is a finding: fix it, or record it as a known limit, and re-run that step.
3. The human items (section C) are worked in the order of the table. Each gets one comment on the acceptance issue with the item number and what was seen.
4. The release is approved when every step of section A has passed, in the sequence or alone with the cause of the sequence failure recorded (on a 4 GB VM the sequence can fail from load; `unit-integration` is then run per package with the script's flags), section B is green or has a recorded, accepted limit, and every section C item is ticked or consciously deferred in writing.

## A. Run by the coordinator (automated, repeatable)

| Id | What | Command | Covers |
|---|---|---|---|
| A1 | Build, static checks | `go build ./...`, `go vet` with every tag (as in `scripts/acceptance.sh`), `make lint`, `make vuln` (needs the Go toolchain `go.mod` names first on PATH) | code health; no called vulnerabilities |
| A2 | Web unit and types | `cd web && npm ci && npx tsc --noEmit && npx vitest run` | UI |
| A3 | Unit and integration tests with the race detector | `make test-integration` (every integration package except `test/install`) | S1 (enrollment, metrics), S4 to S9 logic, S10 reconnect, H1 to H4, audit log, tenant isolation, KEV |
| A3b | Agent installer script tests | `make test-install` | installer failure paths (B3) |
| A4 | Agent memory under load | `make test-load` | S10 (under 50 MB) |
| A5 | Self-hosted install to login | `make test-selfhost` | S11 |
| A6 | Real browser against the embedded UI | `make test-e2e` | UI flows |
| A7 | Deploy, rollback, HTTPS | `make test-deploy` | S2 |
| A8 | Alerts and chat | `make test-alerts` | S3, S9 |
| A9 | Security scans | `make test-security` | S8 ("scan failed", new advisory, 48 h wait) |
| A10 | Operator | `make test-operator` | S4, S6, S7, S9; H10 digests (`TestDigestsE2E`, also alone with `make test-digests`) |
| A11 | Image update against real Docker, Compose and a registry | `make test-update-real` | update chain: good update, rollback, second update, drift refusal |
| A12 | Digest evaluation set (fake provider; not in `scripts/acceptance.sh` and not in CI, run by hand) | `make eval-digests` | H11 |
| A13 | Release artifacts | `make release release-image test-release bench-release-rss` | S10 on the release binary (needs `buildx` for the image; not available on every VM) |
| A14 | Signal profile in Compose (digest pin, no ports, `cap_drop: ALL`, own network; not in `scripts/acceptance.sh`, run by hand) | `go test ./deploy/ -run TestSignalProfileInCompose` | H12 configuration |
| A15 | PR suite selection | CI job `select-suites` on a code PR and a docs-only PR (read from the PR checks) | H7, H8 |

## B. Run by the coordinator, with a stated limit

These can be exercised, but not completely, on the development VM.

| Id | What | Limit |
|---|---|---|
| B1 | Update chain through server, gateway and a real agent in one stack | The agent part runs against real Docker (A11). Server plus agent in one real stack has only fake-agent tests. |
| B2 | arm64 | ELF header check only; no emulation on the VM. |
| B3 | Installer, including its failure paths | Runs with stand-ins for `systemctl`, `runuser`, `gpasswd` in Docker. Failure paths cannot be provoked safely on a real host, so they are evidenced by these tests only. A real run is C1. |
| B4 | Threat model consistency | The coordinator checks that every mitigation names a test or is marked as a gap; whether each statement is true is a human read (C9). |

## C. Only a human can do these

| Id | What | Why not automated |
|---|---|---|
| C1 | On a real systemd host (the test host `stratotest` 113): fresh install with the agent not in the Docker group and the proxy running (#161 P2.1); the agent has no direct Docker access (P2.2); deleting a volume through the socket returns 403 (P2.3); deploy and rollback leave volumes (P2.4); a build through the proxy (P2.5); proxy restart and outage (P2.6); upgrade of an existing host (P2.7); `--legacy-docker-group` as way back (P2.9); RSS of agent and proxy (P2.10) | Needs a real host with systemd. The most important manual item. See #161 phase 2 for the expected result of each step. |
| C2 | A real AI provider (H9): start the `provider-run` workflow (`docs/contributors/provider-run.md`: the key lives only in the workflow environment secret), check the artifact (an answer with evidence, one "cause not found", redaction, injection canary), then record model, cost and failures in `acceptance.md` | Needs your key and costs money; the coordinator never handles a provider key. |
| C3 | Alert reaches your own chat within 60 s (Telegram, Signal live, Slack, email) | Needs your accounts and phone. |
| C4 | Host reboot: the agent comes back by itself | Needs a real machine reboot. |
| C5 | Release candidate: published image, signature check, install from the published image | Needs the release workflow to run on GitHub and a registry. |
| C6 | Public certificate issuance (Let's Encrypt) | Needs a public name and open ports 80/443. |
| C7 | Look and feel on a phone and a desktop; whether the wording of operator answers and Digest reads well | A human judgement. |
| C8 | A first real run of the update chain on a real project, before automatic update policies (U-05) are built | Your go on the feature. |
| C9 | Read the threat model and the ICP; confirm nothing is false | A human read. |
| C10 | Decisions still open: the rows of #161 phase 4 not yet answered, `include`/`env_file` in compose config, confirmation dialog on "Update now", #236, #251 (ICP). ADR 0002 is decided (option B) and not on this list | Product decisions, not tests. |

## D. Not accepted by design

The hosted service is not built. Anything in `spec.md` under "Out of scope" is not checked. These are not gaps.

## Result of the latest run

See `acceptance.md`. Items not run there are listed under "What these results do not show"; sections B and C of this plan say why.
