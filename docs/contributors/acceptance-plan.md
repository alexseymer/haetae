# Acceptance plan

How Haetae is accepted: every "Done correctly" criterion of `spec.md` (S1 to S11), plus the hardening work (H1 to H13), the image update chain and the known-exploited flag, each with the evidence that proves it and **who** produces that evidence.

The rule: the coordinator runs everything that can run on a development VM, and records the numbers in `acceptance.md`. A human is asked only for what needs a real host, a real external service, a human eye, or a decision. A box is ticked only with evidence; "not run" is written as "not run".

## How a run goes

1. `scripts/acceptance.sh` runs every automated suite one after another (they share Docker and two cores, so never in parallel). Output goes to `acceptance-results/` (`summary.txt`, `measures.txt`, one log per step).
2. The results replace the numbers in `acceptance.md`. A failed step is a finding: fix it, or record it as a known limit, and re-run that step.
3. The human items (section C) are worked in the order of the table. Each gets one comment on the acceptance issue with the item number and what was seen.
4. The release is approved when section A is green, section B is green or has a recorded, accepted limit, and every section C item is ticked or consciously deferred in writing.

## A. Run by the coordinator (automated, repeatable)

| Id | What | Command | Covers |
|---|---|---|---|
| A1 | Build, static checks | `go build ./...`, `go vet -tags '...' ./...`, `make lint`, `make vuln` | code health; no called vulnerabilities |
| A2 | Web unit and types | `cd web && npx tsc --noEmit && npx vitest run` | UI |
| A3 | Unit and integration tests with the race detector | `go test -race -count=1 -tags integration ./...` | S4 to S9 logic, H1 to H4, audit log, tenant isolation, KEV |
| A4 | Agent memory under load | `make test-load` | S10 (under 50 MB) |
| A5 | Self-hosted install to login | `make test-selfhost` | S11 |
| A6 | Real browser against the embedded UI | `make test-e2e` | UI flows |
| A7 | Deploy, rollback, HTTPS | `make test-deploy` | S2 |
| A8 | Alerts and chat | `make test-alerts` | S3, S9 |
| A9 | Security scans | `make test-security` | S8 ("scan failed", new advisory, 48 h wait) |
| A10 | Operator | `make test-operator` | S4, S6, S7, S9 |
| A11 | Image update against real Docker, Compose and a registry | `make test-update-real` | update chain: good update, rollback, second update, drift refusal |
| A12 | Digest evaluation set | `make eval-digests` | H11 |
| A13 | Release artifacts | `make release release-image test-release bench-release-rss` | S10 on the release binary (needs `buildx` for the image; not available on every VM) |
| A14 | Config checks from the acceptance issue | `grep` of `deploy/compose.yaml` (Signal profile: digest pin, no ports, `cap_drop: ALL`, own network) | H12 configuration |

## B. Run by the coordinator, with a stated limit

These can be exercised, but not completely, on the development VM.

| Id | What | Limit |
|---|---|---|
| B1 | Update chain through server, gateway and a real agent in one stack | The agent part runs against real Docker (A11). Server plus agent in one real stack has only fake-agent tests. |
| B2 | arm64 | ELF header check only; no emulation on the VM. |
| B3 | Installer | Runs with stand-ins for `systemctl`, `runuser`, `gpasswd` in Docker. Never on a real systemd host (C1). |
| B4 | Threat model consistency | The coordinator checks that every mitigation names a test or is marked as a gap; whether each statement is true is a human read (C9). |

## C. Only a human can do these

| Id | What | Why not automated |
|---|---|---|
| C1 | Install the agent on a real systemd host: no Docker group, proxy running, upgrade of an existing host, installer failure paths, `--legacy-docker-group` | Needs a real host with systemd. The most important manual item. |
| C2 | A real AI provider: one answer with evidence, one with "cause not found", redaction before sending | Needs a key and costs money; the coordinator does not handle provider keys. |
| C3 | Alert reaches your own chat within 60 s (Telegram, Signal live, Slack, email) | Needs your accounts and phone. |
| C4 | Host reboot: the agent comes back by itself | Needs a real machine reboot. |
| C5 | Release candidate: published image, signature check, install from the published image | Needs the release workflow to run on GitHub and a registry. |
| C6 | Public certificate issuance (Let's Encrypt) | Needs a public name and open ports 80/443. |
| C7 | Look and feel on a phone and a desktop; whether the wording of operator answers and Digest reads well | A human judgement. |
| C8 | A first real run of the update chain on a real project, before automatic update policies (U-05) are built | Your go on the feature. |
| C9 | Read the threat model and the ICP; confirm nothing is false | A human read. |
| C10 | Decisions: Docker group fallback, oversized images (ADR 0002), `include`/`env_file` in compose config, confirmation dialog on "Update now", signing release binaries | Product decisions, not tests. |

## D. Not accepted by design

The hosted service is not built. Anything in `spec.md` under "Out of scope" is not checked. These are not gaps.

## Result of the latest run

See `acceptance.md`. Items not run there are listed under "What these results do not show".
