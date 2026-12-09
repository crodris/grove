#!/usr/bin/env bash
# Points Grove's PR gates (the repo variable PR_RUNNER, read by ci.yml) at Chris-PC's runner
# (label `pc`) while it is online, and at the box's (label `box`) while it is not, such as in
# game mode or when the PC is off. GitHub has no runner priority, so this is how the PC comes first.
# The box runs it every minute from a user timer, as the owner, whose gh login can read runners
# (setup: the header of setup.sh). A deleted PR_RUNNER means GitHub-hosted runners on purpose,
# so the script leaves it deleted. A flip applies to runs that start after it; jobs already
# queued for the PC wait for it.
set -euo pipefail
REPO=${1:-crodris/grove}
# Any failure other than a missing variable, such as a lost gh login, fails the unit. GitHub
# also answers 404 when the login cannot see the repo, so a 404 counts as unset only when the
# repo itself is readable.
err=$(mktemp)
trap 'rm -f "$err"' EXIT
if ! have=$(gh api "repos/$REPO/actions/variables/PR_RUNNER" --jq .value 2>"$err"); then
  if grep -q 'HTTP 404' "$err" && gh api "repos/$REPO" --jq .id >/dev/null; then
    echo "PR_RUNNER is unset; leaving GitHub-hosted runners in place"
    exit 0
  fi
  cat "$err" >&2
  exit 1
fi
# Online when any runner labeled pc is, so a stale registration cannot hide a live one.
pc=$(gh api "repos/$REPO/actions/runners?per_page=100" --jq '[.runners[] | select(any(.labels[]; .name == "pc"))] | if any(.status == "online") then "online" elif length == 0 then "missing" else "offline" end')
want=box
[ "$pc" = online ] && want=pc
[ "$have" = "$want" ] && exit 0
gh variable set PR_RUNNER -R "$REPO" --body "$want"
echo "PR_RUNNER $have -> $want (pc runner $pc)"
