#!/usr/bin/env bash
# Tests pick-runner.sh against a fake gh: which PR_RUNNER it sets for each pc runner state, and how it
# exits when the variable or the repo answers 404 or 401. Needs bash and jq; CI runs it inside the
# Rust (Linux) job.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"
cat >"$T/bin/gh" <<'EOF'
#!/usr/bin/env bash
# FAKE_VAR is PR_RUNNER's value, 404, or 401; FAKE_REPO is ok or 404; FAKE_RUNNERS is the runners
# list as the API returns it, which the script's own --jq filter reads.
echo "$*" >>"$GH_CALLS"
case "$1 $2" in
  "api repos/o/r/actions/variables/PR_RUNNER")
    [ "$FAKE_VAR" = 404 ] && { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    [ "$FAKE_VAR" = 401 ] && { echo "gh: Bad credentials (HTTP 401)" >&2; exit 1; }
    echo "$FAKE_VAR" ;;
  "api repos/o/r")
    [ "$FAKE_REPO" = 404 ] && { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    echo 1 ;;
  "api repos/o/r/actions/runners?per_page=100")
    [ "$3" = --jq ] || { echo "runners query without --jq" >&2; exit 2; }
    printf '%s' "$FAKE_RUNNERS" | jq -r "$4" ;;
  "variable set") ;;
  *) echo "unexpected gh call: $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$T/bin/gh"
fails=0
# Runner lists: a pc runner in each state, a stale offline pc registration beside a live one, and
# another machine's runner only.
runner() { printf '{"name":"%s","status":"%s","labels":[{"name":"self-hosted"},{"name":"%s"}]}' "$1" "$2" "$3"; }
online="{\"runners\":[$(runner chris-pc online pc),$(runner mbp2015 online box)]}"
offline="{\"runners\":[$(runner chris-pc offline pc),$(runner mbp2015 online box)]}"
missing="{\"runners\":[$(runner mbp2015 online box)]}"
stale="{\"runners\":[$(runner old-pc offline pc),$(runner chris-pc online pc)]}"
# pick <var> <repo> <runners>: runs the script and prints its exit code and the PR_RUNNER it set, if any.
pick() {
  : >"$T/calls"
  out=$(PATH="$T/bin:$PATH" GH_CALLS="$T/calls" FAKE_VAR=$1 FAKE_REPO=$2 FAKE_RUNNERS=$3 bash "$here/pick-runner.sh" o/r 2>&1)
  rc=$?
  set_to=$(sed -n 's/^variable set PR_RUNNER -R o\/r --body //p' "$T/calls")
  echo "exit=$rc set=${set_to:-none}"
}
expect() {
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi
}
expect "an online pc runner takes PR_RUNNER from box" "$(pick box ok "$online")" "exit=0 set=pc"
expect "an offline pc runner hands PR_RUNNER to box" "$(pick pc ok "$offline")" "exit=0 set=box"
expect "a missing pc runner hands PR_RUNNER to box" "$(pick pc ok "$missing")" "exit=0 set=box"
expect "a stale offline pc registration cannot hide a live one" "$(pick box ok "$stale")" "exit=0 set=pc"
expect "a PR_RUNNER that already matches is left alone" "$(pick pc ok "$online")" "exit=0 set=none"
expect "an unset PR_RUNNER on a readable repo stays unset" "$(pick 404 ok "$online")" "exit=0 set=none"
expect "a 404 from a repo the login cannot read fails" "$(pick 404 404 "$online")" "exit=1 set=none"
expect "a lost login fails even on a readable repo" "$(pick 401 ok "$online")" "exit=1 set=none"
[ "$fails" = 0 ] && echo "PASS pick-runner" || { echo "$fails failed"; exit 1; }
