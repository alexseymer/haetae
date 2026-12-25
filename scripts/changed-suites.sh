#!/usr/bin/env bash
# Maps changed file paths to real-stack make targets for pull-request CI.
# Full matrix stays in .github/workflows/nightly.yml; PRs run only the subset
# whose paths match (see .github/workflows/ci.yml for the per-PR time budget).
#
# Usage:
#   git diff --name-only -z --no-renames <base>...HEAD | scripts/changed-suites.sh -z
#   git diff --name-only <base>...HEAD | scripts/changed-suites.sh
#   scripts/changed-suites.sh path1 path2 ...
# -z reads NUL-separated paths on stdin (safe for any file name). Prints make
# targets, one per line, in nightly order. Empty output means only paths that
# cannot break a real-stack suite (documentation) changed.
#
# Rule: a path we do not know never means "nothing runs". Everything except
# documentation selects at least test-alerts (server, agent, store and gateway
# end to end); the table adds the suites a path can break more specifically.
set -euo pipefail

declare -A HIT=()

mark() { HIT[$1]=1; }

# Keep this table in sync with test/ci/changed_suites_test.go.
match_path() {
  local f=$1
  case "$f" in
    web/*|test/e2e/*|internal/webui/*) mark test-e2e ;;
  esac
  case "$f" in
    test/deploy/*|internal/deploys/*|internal/deployspec/*|internal/deployphase/*) mark test-deploy ;;
  esac
  case "$f" in
    test/alerts/*|internal/alerts/*|internal/chat/*|internal/briefing/*) mark test-alerts ;;
  esac
  # The store and the gateway carry scan state; the scan code itself is the S8 path.
  # go.mod and go.sum pin Grype and Syft, whose updates can change what a scan finds.
  case "$f" in
    test/security/*|internal/vuln/*|internal/inventory/*|internal/updates/*|internal/store/*|internal/gateway/*|internal/agent/scan/*|internal/agent/imagecheck/*|internal/agent/conntrack/*|cmd/haetae-inventory/*|go.mod|go.sum) mark test-security ;;
  esac
  case "$f" in
    test/operator/*|internal/operator/*|internal/redact/*|internal/dailydigest/*) mark test-operator ;;
  esac
  # Floor: everything that is not documentation selects the broad smoke suite,
  # including CI scripts, workflows, deploy files and any other test harness.
  # web/ is covered by test-e2e alone.
  case "$f" in
    docs/*|web/*|*.md|LICENSE|.gitignore) ;;
    *) mark test-alerts ;;
  esac
}

if [[ $# -gt 0 && $1 == "-z" ]]; then
  while IFS= read -r -d '' f; do
    [[ -z "$f" ]] && continue
    match_path "$f"
  done
elif [[ $# -gt 0 ]]; then
  for f in "$@"; do
    match_path "$f"
  done
else
  if [[ -t 0 ]]; then
    echo "usage: changed-suites.sh [-z] [paths...]  or  paths on stdin" >&2
    exit 2
  fi
  while IFS= read -r f || [[ -n "$f" ]]; do
    [[ -z "$f" ]] && continue
    match_path "$f"
  done
fi

for t in test-e2e test-deploy test-alerts test-security test-operator; do
  if [[ -n "${HIT[$t]:-}" ]]; then
    printf '%s\n' "$t"
  fi
done
