# Release builds

## Cut a release

```bash
git tag v0.1.0            # optional; without a v* tag the version is 0.8.0-<shortsha>[-dirty]
make release              # npm ci + web build, then bin/dist and bin/release
make release-image        # server image from the release binaries
make test-release         # verifies the artifacts and the image (needs Docker)
make bench-release-rss    # agent RSS on the release binary, 3 minutes (needs Docker)
```

`RELEASE_VERSION=x.y.z make release release-image` overrides the version. The version and
the short commit are stamped with `-ldflags -X internal/version.Version/Commit`, so
`<binary> --version` prints `<name> <version> (<commit>)`.
All binaries are `CGO_ENABLED=0`, `-trimpath`, `-s -w`. `make release` reuses `make dist`
for agent, inventory and dockerproxy (the files the server serves at `/download/`, names
unchanged, with their own `bin/dist/SHA256SUMS`) and builds the server with the web UI embedded.
A `-dirty` suffix means the tracked files differ from HEAD; do not publish such a build.

Before a release, re-read the sources of the comparison page (`docs/concepts/comparison.md`) and update the "checked" dates.

## Cut a release candidate (H7)

A release candidate is a pre-release tag so the publish path runs for real without moving
`:latest`. Use a hyphenated version (release.yml treats any `-` in the version as pre-release):

```bash
git tag v0.9.0-rc1
git push origin v0.9.0-rc1
```

That runs `.github/workflows/release.yml`: build, multi-arch push to
`ghcr.io/alexseymer/haetae-server:0.9.0-rc1` (no `:latest`), cosign keyless sign of the
image digest, and a GitHub pre-release with the binaries and `SHA256SUMS`.

After the workflow finishes, record evidence in `docs/contributors/acceptance.md`
(under "What these results do not show" / the S10 and S11 rows as appropriate):

1. **Cosign verify** — digests and exit status from `make verify-release` (or the
   Release check workflow). Paste the image digest reference used.
2. **arm64 start** — output of `scripts/smoke-arm64.sh` (agent and server `--version`
   under qemu). Note whether enroll was run (hardware vs emulation); enroll under
   emulation is not part of the smoke script.
3. **Install-to-login with the published image** — time from pulling
   `ghcr.io/alexseymer/haetae-server:<version>` through a working login (S11, under
   5 minutes). Prefer the published image, not a locally built one.

Manual check without cutting another tag: Actions → **Release check** → Run workflow
with `image` = `ghcr.io/alexseymer/haetae-server@sha256:…` and `version` = `0.9.0-rc1`.
That runs `scripts/verify-release.sh` and `scripts/smoke-arm64.sh` (read-only permissions).

```bash
# Local equivalent (needs cosign, gh, network):
make verify-release IMAGE=ghcr.io/alexseymer/haetae-server@sha256:… VERSION=0.9.0-rc1
# After downloading arm64 binaries from the release into bin/arm64-smoke:
bash scripts/smoke-arm64.sh bin/arm64-smoke
```

## Publishing (GitHub Actions)

```bash
git tag v0.1.0 && git push --tags
```

Pushing a `v*` tag runs `.github/workflows/release.yml`, which:

1. runs `make release` (version = tag without the `v`) and checks `SHA256SUMS`;
2. builds the root `Dockerfile` for linux/amd64 and linux/arm64 and pushes
   `ghcr.io/alexseymer/haetae-server:<version>` and `:latest` (a tag with a `-` suffix, such as
   `v1.0.0-rc1`, is a pre-release: no `:latest`, and the GitHub Release is marked pre-release);
3. signs the image digest with cosign keyless (GitHub OIDC, recorded in the Sigstore log);
4. creates the GitHub Release with generated notes, the binaries, the tarballs and `SHA256SUMS`.

Verify a published image and its release assets:

```bash
make verify-release IMAGE=ghcr.io/alexseymer/haetae-server@sha256:… VERSION=<version>
```

`scripts/verify-release.sh` runs `cosign verify` with the pinned identity of this
repository's release workflow and checks the downloaded `SHA256SUMS`. Equivalent manual
cosign flags:

```bash
cosign verify ghcr.io/alexseymer/haetae-server@sha256:… \
  --certificate-identity-regexp '^https://github\.com/alexseymer/haetae/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

and the downloaded files with `sha256sum -c SHA256SUMS`. The workflow needs no secrets beyond
`GITHUB_TOKEN`. The first push creates the package as private: set it to public once in the
repository's package settings so installers can pull without logging in.

Only the image is cosign-signed. Binaries and tarballs are protected by `SHA256SUMS` on the
GitHub Release (corruption, not signature identity).

## Artifacts (bin/release)

| File | Notes |
|---|---|
| `haetae-agent-linux-{amd64,arm64}` | about 10 MB each |
| `haetae-inventory-linux-{amd64,arm64}` | about 75-80 MB each (Syft library) |
| `haetae-dockerproxy-linux-{amd64,arm64}` | Docker socket allowlisting proxy (ADR 0003) |
| `haetae-server-linux-{amd64,arm64}` | about 72-77 MB each, web UI embedded |
| `haetae-<version>-linux-{amd64,arm64}.tar.gz` | the four binaries (unsuffixed names), LICENSE, README.md |
| `SHA256SUMS` | `sha256sum` format for all ten files above |
| `VERSION` | the version string, used by `make test-release` |
| `haetae-server-<version>.oci.tar` | multi-arch OCI image, only when `docker buildx` exists |

## Verify

```bash
cd bin/release && sha256sum -c SHA256SUMS
./haetae-agent-linux-amd64 --version
make test-release
```

`make test-release` checks: checksums; every binary is a static ELF of the right machine (no
PT_INTERP, no NEEDED); `--version` of the amd64 binaries equals the stamped version; tarball
contents equal the standalone binaries; `bin/dist/SHA256SUMS` has the six download names and line
format `internal/installer` and `agent-install.sh` verify, and matches the release copies; the
image starts, runs as non-root (65532), contains the release server binary with the embedded
web UI and the installer download directory (agent, inventory, dockerproxy per arch).

## Image

`make release-image` builds from `scripts/Dockerfile.release` (distroless static, nonroot,
copies the release binary; keep it in sync with the root `Dockerfile`). Tags:
`haetae-server:<version>` and `haetae-server:latest` (amd64, loaded into the local daemon). With
`docker buildx` it also writes the linux/amd64 + linux/arm64 OCI tarball. The old
`make docker-image` (source build, tag `:dev`) is unchanged. Nothing is ever pushed by the make targets; only the release workflow publishes.

## Agent RSS on the release build

Measured 2026-10-26 with `haetae-agent-linux-amd64` version `0.1.0-d6e1877-dirty`, harness
`test/bench` (`HAETAE_BENCH_AGENT_BIN`), 3 min, 180 one-second samples, 4 busybox containers,
scan scheduler and security checks active, 8 GB / 2 core VM. Budget 50 MiB.

| Run | max | mean | peak (VmHWM) |
|---|---|---|---|
| Non-root user (`make bench-release-rss`) | 18.69 MiB | 18.10 MiB | 18.69 MiB |
| Root via `sudo` (same harness, compiled test binary) | 19.27 MiB | 18.37 MiB | 19.29 MiB |

The root run was meant to exercise the live conntrack netlink listener as in the M7 measurement
(17.41 MiB peak); the harness does not report whether the listener actually came up, so that is
not confirmed for this run. Raw output: `bench/m7/results-release/`.
Earlier builds: M7 20.21 MiB (non-root), 17.41 MiB (root).

## Real-stack suites on pull requests (H8)

`.github/workflows/nightly.yml` still runs every real-stack leg (`test-e2e`, `test-deploy`,
`test-alerts`, `test-security`, `test-operator`). On pull requests, `ci.yml` runs only the
subset selected by `scripts/changed-suites.sh` from `git diff --name-only <base>...HEAD`
(wall-clock budget ≤ 60 minutes). Docs-only changes skip the job. The path table lives in
that script and is covered by `test/ci/changed_suites_test.go`.

## Not done

- The release workflow has not run yet (no tag has been pushed); the published image is built from the root `Dockerfile` (source build, QEMU for arm64), not from the `make release-image` context.
- Only the image is signed; the tarballs and `SHA256SUMS` are not, so SHA256SUMS protects against corruption only.
- arm64 `--version` smoke is prepared (`scripts/smoke-arm64.sh`); enroll and RSS on arm64 still need a release-candidate run (hardware or emulation) recorded in acceptance.md.
- The arm64 image is built only when `docker buildx` exists; this host has none, so only the
  amd64 image was built and tested and no OCI tarball was produced.
- Tarballs are not reproducibly verified across machines.
