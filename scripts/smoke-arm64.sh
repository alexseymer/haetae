#!/usr/bin/env bash
# Runs the linux/arm64 agent and server binaries under qemu-user (binfmt or
# docker --platform) and checks --version. Text in, exit code out.
#
# Usage:
#   scripts/smoke-arm64.sh [dir]
#   dir defaults to bin/release (expects haetae-{agent,server}-linux-arm64).
#
# Full enroll under emulation is not run here (Postgres + agent enroll is not
# cheap on a small runner). TODO(H7): enroll on arm64 hardware or a dedicated
# emulated job and record RSS + enroll timing in docs/contributors/acceptance.md.
set -euo pipefail

DIR=${1:-bin/release}
AGENT="$DIR/haetae-agent-linux-arm64"
SERVER="$DIR/haetae-server-linux-arm64"

[[ -f "$AGENT" && -x "$AGENT" ]] || { echo "missing executable $AGENT" >&2; exit 1; }
[[ -f "$SERVER" && -x "$SERVER" ]] || { echo "missing executable $SERVER" >&2; exit 1; }

# Run an arm64 ELF: prefer host binfmt (after setup-qemu-action or tonistiigi/binfmt);
# otherwise docker --platform with a tiny static-friendly image.
run_arm64() {
  local bin=$1
  shift
  if "$bin" --version >/dev/null 2>&1; then
    "$bin" "$@"
    return
  fi
  command -v docker >/dev/null || {
    echo "arm64 binary will not execute on this host and docker is unavailable" >&2
    exit 1
  }
  local abs
  abs=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
  # busybox is already used by the real-stack suites; static Go binaries need no libc.
  docker run --rm --platform linux/arm64 \
    -v "$abs:/exe:ro" \
    --entrypoint /exe \
    busybox:1.37 \
    "$@"
}

echo "arm64 agent --version"
agent_out=$(run_arm64 "$AGENT" --version)
printf '%s\n' "$agent_out"
printf '%s\n' "$agent_out" | grep -q '^haetae-agent '

echo "arm64 server --version"
server_out=$(run_arm64 "$SERVER" --version)
printf '%s\n' "$server_out"
printf '%s\n' "$server_out" | grep -q '^haetae-server '

echo "ok arm64 --version"
# TODO(H7): full enroll under emulation only if cheap; otherwise hardware.
# Leave enroll + RSS measurement for a real release-candidate run (acceptance.md).
