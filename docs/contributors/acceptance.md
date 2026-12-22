# Acceptance report

Every "Done correctly" criterion of `docs/contributors/spec.md` (S1 to S11) with the test that checks it, the value measured, and the result. Run on one VM (2 cores, 8 GB, Docker 29, kernel 7.0) on 2026-10-26 with `scripts/acceptance.sh`, which runs every suite in sequence and writes `acceptance-results/` (logs, `summary.txt`, `measures.txt`; not committed). Hosts are Docker containers on the same machine, so all timings are loopback timings: they show the system is not the bottleneck, not what a WAN link will do.

Run result: 16 steps; 14 passed in the full run. Two steps failed and were fixed, then passed on re-run:

- `operator-e2e` failed once on a test race (the harness accepted the previous answer, created less than a second earlier, as the answer to the next question; the product behaved correctly). The harness now ignores messages that existed before the question; the suite then passed (90.6 s).
- `release-verify` and `release-rss` failed because the runner skipped `make release-image` and because the RSS harness pulled a cached image from Docker Hub (rate limited, HTTP 429). Both fixed; `make release release-image test-release bench-release-rss` then passed on a clean tree (version `0.1.0-352c129`).

Final state: build, vet with every tag, lint (0 issues), govulncheck (no called vulnerabilities), web typecheck and unit tests, unit and integration tests with `-race`, load, self-host, web e2e, deploy e2e, alerts e2e, security e2e, operator e2e and release checks all pass.

## Re-run of 2026-12-19

Run with `scripts/acceptance.sh` from `docs/acceptance-plan` (the script at `885d9e7` plus the added `update-real` step) on code of `885d9e7`, on a 4 GB RAM, 2 core VM. The raw `summary.txt` and `measures.txt` are not committed (`acceptance-results/` is ignored). 14 of 18 steps passed in the sequence; the four others failed for causes of the VM, not of the product, and each passed when run on its own:

| Step | In the sequence | Cause | Alone |
|---|---|---|---|
| `vuln` | failed | the system Go (1.27.3) is older than `go.mod` (1.27.5) and `make vuln` uses `GOTOOLCHAIN=local` | **pass**: "No vulnerabilities found" with the 1.27.5 toolchain first on PATH |
| `web-unit` | failed | `web/node_modules` was empty | **pass** after `npm ci`: `tsc` clean, 51 files, 228 tests |
| `unit-integration` | failed (40 min timeout) | the test database got too slow when every package ran at once (`failed SASL auth: context deadline exceeded`); `test/integration` and `test/install` hit the timeout | **pass**: `test/integration` 175 s, `test/install` 966 s, both with `-race` and the script's flags; the two reconnect tests that failed first (`TestReconnectAfterNetworkCut`, `TestReconnectAfterSilentNetworkLoss`) pass in 34 s. The log shows `failed SASL auth: context deadline exceeded` and `drop database: context deadline exceeded` before them. The other packages of `./...` passed in the sequence |
| `update-real` | failed | Docker Hub pull limit (HTTP 429) on `busybox:1.37` | **pass**: all four parts (good update, rollback, second update, drifted file refused), 56 s, no leftover containers |

Passed in the sequence: build, vet with every tag, lint, load (agent RSS 31.1 MiB peak with 20 noisy containers, budget 50), selfhost (install to login 12.1 s, limit 5 min), web e2e, deploy e2e (cached push to healthy 5.0 s, limit 30 s), alerts e2e (crash loop in chat within 1 s, host offline 34 s, limit 60 s), security e2e (new advisory to alert 0.8 s), operator e2e, release, release image, release verify, release RSS.

Not run, as before: any live chat service, a live AI provider, a real systemd host, arm64 execution. The full list and the plan to cover them is in `acceptance-plan.md`, section C.

After this run `test/install` became its own step (`install`, `make test-install`), so `unit-integration` no longer includes it. The rows above describe the run as it was.

The sequence run is therefore **not green** on this VM: its four failures are recorded with their cause, and each step passes alone. It is not a CI gate on a 4 GB VM; run `unit-integration` per package there.

Values of this run for the Criteria table below (the table keeps the October run for the rest): S1 enrollment to online 126 ms (limit 30 s); S2 cached push to healthy 5.0 s (limit 30 s); S3 crash loop in chat 0 s after the alert, host offline 34.0 s (limit 60 s); S5 96.0% of 20 000 corpus lines suppressed, 100% of info lines never sent after green; S6 redaction recall 1.000 secrets and 1.000 PII; S8 new advisory to alert 0.8 s; S10 agent RSS 31.1 MiB peak (budget 50), reconnect after server restart 4.1 s, after agent restart 0.1 s; S11 install to login 12.1 s (limit 5 min). Criteria S4, S7 and S9 passed in `operator-e2e` and `unit-integration` with no new number.

## Criteria

| # | Criterion (short) | Test | Measured | Result |
|---|---|---|---|---|
| S1 | Online within 30 s of enrollment, no inbound port; metrics within 2 min | `test/integration` enroll/connect (`S1 enrollment-to-online`), metrics (`S1 enrollment-to-host-metrics`), the agent process opens no listening socket (`test/integration/connection_test.go`) | online **116 ms**; host metrics **10.1 s**, container metrics **20.1 s** (limit 2 min) | pass |
| S2 | Push deploys to HTTPS within 30 s; a failed deploy leaves the previous version | `test/deploy` (`push-to-healthy cached`, `bad-build-to-failed`, `crash-to-rolled_back`, `inline-to-healthy`) | push to healthy, cached build **6.1 s** (cold, first deploy **3.3 s** for the sample app); inline deploy **3.9 s**; bad build reported **0.7 s**, previous version keeps serving; crash rolled back after **14.1 s** | pass, narrowed (see below) |
| S3 | High-severity event in chat within 60 s; a quiet day gives one short briefing | `test/alerts` (`crash_loop`, `host_offline`, `quiet-day-briefing`); `internal/chat` `TestIncidentToTelegramWithin60s` | crash loop: web **6 ms** after the alert fired (alert **9.6 s** after container start), fake Telegram within the same second; host offline **34.5 s** after last seen (limit 60 s); quiet day: **1 line, 49 characters**, once per day | pass |
| S4 | Every operator statement links to evidence; otherwise "cause not found" | `internal/operator` `TestAskDropsUnsupportedStatements`, `TestAskWithoutEvidenceIsCauseNotFoundWithoutMoreCalls`; `test/operator` `qa_evidence`, `no_evidence` | reply `The host runs a busybox container. [ev_1]` with a `/hosts/<id>` link, unsupported claim removed (**277 ms**); exactly `cause not found` for an uncited statement | pass, scripted provider |
| S5 | Warnings, errors, fatal always reach the AI; identical lines merged; judged-green patterns skipped (target 95% never sent) | `internal/logpipe` corpus test; `test/integration` S5 test | corpus 20 000 lines to 68 events, **96.0%** suppressed after warm-up; live: 60 of 60 warn/error lines stored, after the first template judged green (**10 s**, 1 s windows) **100%** of 1 649 info lines not sent | pass |
| S6 | Non-local AI: personal data and secrets removed on the host first; if that fails nothing is sent | `internal/redact` recall test and fail-closed test; `internal/operator` `TestNonLocalProviderNeverSeesSecretsOrEmails`, `TestRedactionFailureSendsNothing` | recall on the labelled corpus: secrets **1.000**, personal data **1.000**, **0/90** clean lines changed; a failing redactor sent **0** requests | pass |
| S7 | Acts only at the autonomy level; never deletes; logs are untrusted; approvals only from verified accounts | `internal/agent` allowlist and policy tests, `test/integration` `TestAutonomyWelcomeAndPushPolicy`; `internal/operator` injection and level tests; `internal/chat` approval tests; `test/operator` `injection`, `legit_action` | levels: report refused, suggest stored for approval (no command sent), act restarted the container in **282 ms** (`act / auto / succeeded`); an obeyed log injection at level act left the healthy container untouched (`act / auto / refused`); command allowlist enumerated by protobuf reflection, operator class is exactly `restart_container`, no deleting kind; unlinked, non-admin and replayed approvals rejected | pass |
| S8 | Inventory on deploy and start, daily rescan, outbound watch; "scan failed", never "no vulnerabilities"; new advisory alerts within 15 min; 48 h wait | `test/security` (all scenarios); `internal/alerts` `TestNewCVEAdvisoryToAlert`; `internal/agent/conntrack` incl. `TestKernelSourceRealEvent` | known CVE with fixed version **0.8 s**; failed scan **14 ms**, helper timeout reported; deploy and start scans **3.3 s**; crafted advisory to alert **1.0 s** (production check every 10 min plus rematch, under 11 min worst case); misconfigurations reported **2.8 s**, resolved **5.9 s**; image younger than 48 h waits, backdated `created` still waits, eligible after aging first-seen | pass, narrowed |
| S9 | AI unreachable or capped: rule alerts keep working | `test/operator` `s9_*`, `cap`; unit tests with a blocking provider; `internal/alerts` and `internal/operator` import neither each other | provider hanging: incident in chat **9.6 s** after the container started, question answered "operator is unavailable" after **60.1 s** (the provider's own timeout); provider returning 500: **280 ms**; cap: **4 ms** and **0** provider calls | pass |
| S10 | Agent under 50 MB RAM, reconnects by itself | `test/integration` `TestAgentMemoryUnderLoad` and reconnect tests; `make bench-release-rss` on the release binary | RSS: **29.1 MiB** peak with 20 noisy containers (113 110 log lines in); **18.6 MiB** peak on the release build with 4 containers and scan and security active (19.3 MiB as root, live conntrack not confirmed in the harness); reconnect after server restart **0.4 s**, agent restart **0.1 s**, network restore **3.1 s**, silent loss detected after **25.0 s** and reconnected **0.5 s** after it ended | pass |
| S11 | Self-hosted: working login within 5 min of one command, every feature included, no data sent to us | `test/selfhost` (`install-to-login`); `test/install`; the self-host stack runs on an `--internal` Docker network with no route out | install to login **31.4 s** (image already built); no outbound connection except configured ones (the AI provider, chat bots and the vulnerability database URL are all explicit); tenant isolation test over every tenant table; no feature gated by edition | pass, narrowed |

## What these results do not show

These narrowings apply to the numbers above. None of them is hidden in a test.

- **S2**: the 30 s target is for **cached** builds (the sample app builds from cached layers). A cold build of a real application takes as long as its build. HTTPS is exercised with the internal CA and `*.localhost` names; public certificate issuance (Let's Encrypt) was not run.
- **S3**: Telegram runs against a fake Bot API server; Slack, Signal and email are covered by unit tests of the bridges and the delivery code only. No live chat service was used.
- **S4, S6, S7, S9**: the AI is a scripted provider (including a scripted OpenAI-compatible HTTP server in the real-stack test). The Anthropic and OpenAI-compatible wire formats are tested against `httptest` servers. **No run with a live provider was made** (no API key). Answer quality with a real model is therefore unmeasured.
- **S5**: measured on the recorded corpus and on synthetic noisy containers, not on production workloads.
- **S8**: new advisories are tested with a crafted database; the real Grype database was used for the benchmarks only (`docs/contributors/benchmarks-m7.md`). Real conntrack attribution was verified as root on this VM; without `CAP_NET_ADMIN` the state is "unavailable" with the reason. Syft exceeds the default 256 MiB inventory cap on large images (`node:22-bookworm`, `python:3.12`): those report "scan failed: oom" unless `HAETAE_INVENTORY_MEM` is raised. Grype versus Trivy agreement on four reference images is recorded in the benchmarks (0.35 to 1.0 Jaccard; Ubuntu differs because Grype includes unfixed entries).
- **S10**: arm64 binaries are verified by ELF header only (no qemu here); only amd64 was executed. "Reconnects after a reboot" is covered by restart and network-cut tests, not by rebooting a machine.
- **S11**: the install-to-login time excludes building or pulling the server image (5 min 45 s to build locally in the test; a published image was not available to pull). The **hosted** service is not built; "raw logs stay on the customer's server" holds by design (logs live in the agent's ring buffer, are sent only after on-host redaction and only on request) and is tested at the agent and redaction level.
- **Containers on one machine**: all hosts share one kernel and one Docker daemon.
- **Release**: not built or pushed on this VM (no `buildx`); the multi-arch image build, registry push and cosign signing live in `.github/workflows/release.yml` and have not run yet (`docs/contributors/release.md`). The real-stack suites run in CI only nightly (`.github/workflows/nightly.yml`), not per pull request.

## Digest evaluation (H11)

Constrained JSON Digest output and a labelled evaluation set under
`test/evalset/` (see that README for how to add a case). Run with
`make eval-digests` (fake provider, deterministic). With
`HAETAE_PROVIDER_BASE_URL`, `HAETAE_PROVIDER_MODEL` and `HAETAE_PROVIDER_KEY`
set (same names as the H9 harness; never log the key), the runner scores a
real OpenAI-compatible endpoint.

Record each live score here (even if some cases fail):

| Date (UTC) | Model | Mode | Passed / total | Notes |
|---|---|---|---|---|
| _(none yet)_ | | | | Fake-provider baseline: `make eval-digests` on this branch. Anthropic remains verified only against fakes for wire format; Digest `response_format` is OpenAI-compatible only. |

## Known limits and follow-ups

Tracked for after 0.8.0 (issue #13 and below):

- Signal ships as an optional Compose profile `signal`; the bridge is covered by a JSON-RPC contract test against a stub. A live run against a real Signal account is still outstanding (needs a maintainer number).
- The vulnerability matcher reports a distro it cannot recognise without an explicit "unsupported" state; the `scanned` map of the image-update loop is never pruned.
- Reasons for a provider timeout read "provider unreachable".
- Hosted-service operations (billing, tenancy at scale) are outside this build.
- Digest evaluation (H11): live model scores are not yet recorded; the fake-provider set is the CI baseline.

## Reproducing

```bash
scripts/acceptance.sh          # about 40 minutes; needs Docker, Chromium, cached busybox/caddy/alpine/nginx images
cat acceptance-results/summary.txt acceptance-results/measures.txt
```

Individual suites: `make test`, `make test-integration`, `make test-install`, `make test-load`, `make test-selfhost`, `make test-e2e`, `make test-deploy`, `make test-alerts`, `make test-security`, `make test-operator`, `make test-update-real`, `make release release-image test-release bench-release-rss`.
