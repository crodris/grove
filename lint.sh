#!/usr/bin/env bash
# Lint grove's scripts. Runs anywhere shellcheck does, so CI runs it on Linux;
# grove-test.sh runs it first on the Mac.
set -euo pipefail
cd "$(dirname "$0")"
shellcheck grove grove-test.sh lint.sh .claude/skills/verify-grove/scripts/*.sh
# Under pipefail, a reader that stops early (grep -q, head, awk exit) kills
# the writer with SIGPIPE and fails the pipeline. grove must never do that.
if grep -nE '\|[[:space:]]*(grep[^|]*(-[a-zA-Z]*q|--quiet|-m)|head|sed[^|]*[0-9]q|sed[^|]*-n[^|]*[0-9]p)' grove; then
  echo "lint: grove pipes into a reader that stops early (lines above)" >&2; exit 1
fi
if grep -v '^die()' grove | grep -nE 'awk|exit[[:space:]]*[0-9]*;?[[:space:]]*\}'; then
  echo "lint: grove has awk or an exit inside a pipeline stage (lines above)" >&2; exit 1
fi
echo "lint: ok"
