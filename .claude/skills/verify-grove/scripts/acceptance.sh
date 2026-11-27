#!/usr/bin/env bash
# Prove that an agent with no context can set up and use grove from its
# README alone. Each run builds a fresh sandbox, gives a headless Claude Code
# session only acceptance/brief.md (no CLAUDE.md, hooks, memory, or MCP
# servers), grades the end state from git and the disk, and deletes the sandbox.
# Evidence (brief, transcript, the agent's report, grade) stays in the
# evidence folder.
#
# Usage: acceptance.sh [--model haiku|sonnet|opus] [--runs N] [--evidence DIR] [--keep]
#   --runs N      run N times; the result passes only if every run passes
#   --keep        keep each sandbox for inspection (clean it later with sandbox.sh clean)
set -euo pipefail
# bash reads a script as it runs it; the braces make it read the whole file
# first, so a checkout that changes this file mid-run cannot shift what runs next.
{
HERE=$(cd "$(dirname "$0")" && pwd -P)
model=haiku runs=1 keep=0
evidence="${TMPDIR:-/tmp}/verify-grove-evidence/$(date +%Y%m%dT%H%M%S)"
while (($#)); do
  case $1 in
    --model) model=$2; shift 2 ;;
    --runs) runs=$2; shift 2 ;;
    --evidence) evidence=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    *) sed -n '2,13p' "$0" >&2; exit 2 ;;
  esac
done
command -v claude >/dev/null || { echo "acceptance: the claude CLI is not on PATH" >&2; exit 2; }
# The README has the agent set a global pnpm store-dir when none is set. On a
# throwaway CI runner ($CI) that is part of the test. On a person's Mac it
# would change their global pnpm config, so a store set for this run only
# stands in for it.
if [[ -z ${CI:-} && $(pnpm config get store-dir 2>/dev/null) == undefined ]]; then
  export npm_config_store_dir="$HOME/Library/pnpm/store" pnpm_config_store_dir="$HOME/Library/pnpm/store"
fi
mkdir -p "$evidence"
failed=0
for ((n = 1; n <= runs; n++)); do
  e="$evidence/$model-$n"; mkdir -p "$e"
  s=$("$HERE/sandbox.sh" create)
  "$HERE/sandbox.sh" doctor "$s" >"$e/doctor.txt" || { cat "$e/doctor.txt"; exit 1; }
  sed "s|@S@|$s|g" "$HERE/../acceptance/brief.md" >"$e/brief.md"
  start=$(date +%s)
  # --setting-sources project, started in the sandbox, loads no user
  # CLAUDE.md, hooks, or memory. The sandbox has no project settings either.
  (cd "$s" && GROVE_HOME="$s/grove-home" perl -e 'alarm 2700; exec @ARGV' \
    claude -p --model "$model" --setting-sources project --strict-mcp-config \
    --no-session-persistence --dangerously-skip-permissions \
    --output-format stream-json --verbose "$(cat "$e/brief.md")" >"$e/transcript.jsonl" 2>"$e/stderr.txt") || true
  secs=$(($(date +%s) - start))
  python3 -I -c 'import json,sys
r=[json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
print(next((x.get("result","") for x in reversed(r) if x.get("type")=="result"),"(no result message)"))' \
    "$e/transcript.jsonl" >"$e/report.md" 2>/dev/null || true
  if "$HERE/sandbox.sh" grade "$s" "$e/transcript.jsonl" >"$e/grade.txt" 2>&1; then
    echo "run $n ($model, ${secs}s): PASS"
  else
    echo "run $n ($model, ${secs}s): FAIL"; failed=1
    grep '^FAIL' "$e/grade.txt" | sed 's/^/  /' || echo "  the grader failed before any check; see $e/grade.txt"
  fi
  if ((keep)); then echo "  kept sandbox $s"; else "$HERE/sandbox.sh" clean "$s" >/dev/null; fi
done
echo "evidence: $evidence"
exit "$failed"
}
