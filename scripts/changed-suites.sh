#!/usr/bin/env bash
# Maps changed file paths to real-stack make targets for pull-request CI.
# Full matrix stays in .github/workflows/nightly.yml; PRs run only the subset
# whose paths match (see .github/workflows/ci.yml for the per-PR time budget).
#
# Usage:
#   git diff --name-only <base>...HEAD | scripts/changed-suites.sh
#   scripts/changed-suites.sh path1 path2 ...
# Prints make targets, one per line, sorted uniquely. Empty output = nothing to run.
set -euo pipefail

declare -A HIT=()

mark() {
  local target=$1
  HIT[$target]=1
}

# Table: path prefix -> suite. A file may match several prefixes; we mark each.
# Keep this table in sync with test/ci/changed_suites_test.go.
# Core Go paths, proto/, go.mod, go.sum, Dockerfile and Makefile always select test-alerts as a floor.
match_path() {
  local f=$1
  case "$f" in
    web/*|test/e2e/*|internal/webui/*)
      mark test-e2e
      ;;
  esac
  case "$f" in
    test/deploy/*|internal/deploys/*|internal/deployspec/*|internal/deployphase/*)
      mark test-deploy
      ;;
  esac
  case "$f" in
    test/alerts/*|internal/alerts/*|internal/chat/*|internal/briefing/*)
      mark test-alerts
      ;;
  esac
  case "$f" in
    test/security/*|internal/vuln/*|internal/inventory/*|internal/updates/*|internal/agent/imagecheck/*|internal/agent/conntrack/*|cmd/haetae-inventory/*)
      mark test-security
      ;;
  esac
  case "$f" in
    test/operator/*|internal/operator/*|internal/redact/*|internal/dailydigest/*)
      mark test-operator
      ;;
  esac
  # Core paths and build inputs: any Go source, the protobuf contract, dependencies and the
  # image build always run the broad end-to-end smoke suite (server, agent, store, gateway).
  # A missing mapping must never mean "nothing runs".
  case "$f" in
    internal/*|cmd/*|proto/*|go.mod|go.sum|Dockerfile|Makefile)
      mark test-alerts
      ;;
  esac
}

if [[ $# -gt 0 ]]; then
  for f in "$@"; do
    match_path "$f"
  done
else
  if [[ -t 0 ]]; then
    echo "usage: changed-suites.sh [paths...]  or  paths on stdin" >&2
    exit 2
  fi
  while IFS= read -r f || [[ -n "$f" ]]; do
    [[ -z "$f" ]] && continue
    match_path "$f"
  done
fi

# Stable order matching nightly.yml matrix.
for t in test-e2e test-deploy test-alerts test-security test-operator; do
  if [[ -n "${HIT[$t]:-}" ]]; then
    printf '%s\n' "$t"
  fi
done
