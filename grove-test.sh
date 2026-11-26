#!/usr/bin/env bash
# End-to-end check for grove: git, package managers, crash and concurrency safety.
# Usage: grove-test.sh <scratch-dir> [storkie-checkout]
# GROVE_TEST_PMS lists the package managers to test (default: pnpm bun npm); set it
# empty to run only the sections shared by all of them.
# Works only on copies inside <scratch-dir>; the source checkout is cloned, never changed.
set -euo pipefail
# bash reads a script as it runs it; the braces make it read the whole file
# first, so editing this file mid-run cannot shift what runs next.
# shellcheck disable=SC2329 # calls by name (cmd_$cmd, traps) that shellcheck cannot see
{
GROVE="$(cd "$(dirname "$0")" && pwd)/grove"
T=$1; STORKIE_SRC=${2:-}
mkdir -p "$T"; T=$(cd "$T" && pwd -P)
export GROVE_HOME="$T/grove-home"
# Background syncs would race the checks below; the sync section turns one on.
export GROVE_AUTO_SYNC=0
# A failed check exits with images still mounted. Eject them on any exit, so
# deleting <scratch-dir> later never removes files under a live mount.
eject_scratch_mounts() {
  local m
  mount | sed -nE "s|^.* on ($T/.*) \(.*$|\1|p" | while IFS= read -r m; do
    diskutil eject "$m" >/dev/null 2>&1 || diskutil eject force "$m" >/dev/null 2>&1 || true
  done
  # grove locks its image folders. Unlock them for deleting <scratch-dir>, but
  # only when nothing under it is mounted and no attach from this boot may be pending.
  if ! mount | grep -F " on $T/" >/dev/null &&
    ! compgen -G "$T/grove-home/*/pending/$(sysctl -n kern.bootsessionuuid)/*" >/dev/null; then
    chflags -R nouchg "$T" 2>/dev/null || true
  fi
}
trap eject_scratch_mounts EXIT
trap "exit 143" ALRM TERM INT # run the EXIT trap when stopped by a signal too
# Stands in for the global `pnpm config set store-dir` that grove requires.
# pnpm 10 reads npm_config_*, pnpm 11 and later read pnpm_config_*.
export npm_config_store_dir="${npm_config_store_dir:-$HOME/Library/pnpm/store}"
export pnpm_config_store_dir="$npm_config_store_dir"

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; exit 1; }
check() { local msg=$1; shift; if "$@"; then pass "$msg"; else fail "$msg"; fi; }
refuses() { local msg=$1 want=$2; shift 2; local out; if out=$("$@" 2>&1); then fail "$msg"; fi
  if grep -qF -- "$want" <<<"$out"; then pass "$msg"; else fail "$msg (got: $out)"; fi; }

# GROVE_TEST_LINT=0 skips lint where another job runs it, such as CI's e2e job.
if [[ ${GROVE_TEST_LINT:-1} == 1 ]]; then check "lint: shellcheck and grove's pipe rules" "$(dirname "$GROVE")/lint.sh"; fi
dir_of() { local found=("$GROVE_HOME/$1"-*); echo "${found[0]}"; } # $GROVE_HOME/<repo>-<hash>
# The /dev/diskN that macOS attached for the image file <img>.
image_dev() {
  local info
  info=$(hdiutil info)
  awk -v p="$1" '/^image-path/ { hit = (index($0, p) > 0) } hit && /^\/dev\/disk[0-9]+[[:space:]]/ { print $1; exit }' <<<"$info"
}
# The pending mark grove keeps for image <img> of repo folder <dir> (see pending_file).
pending_of() { echo "$1/pending/$(sysctl -n kern.bootsessionuuid)/$(printf %s "${2#"$1"/}" | shasum | cut -d' ' -f1)"; }
snapshots() { git -C "$1" for-each-ref --format='%(refname)' "refs/grove/$2/" | wc -l | tr -d ' '; }

make_js_repo() { # pm [name]
  local pm=$1 name=${2:-$1-app}
  local d="$T/src/$name"
  rm -rf "$d"; mkdir -p "$d/config"; cd "$d"
  git init -q -b main
  printf '{"name":"%s-app","private":true,"scripts":{"check":"tsc --version"},"dependencies":{"typescript":"5.9.3"}}\n' "$pm" >package.json
  printf 'node_modules/\n.env*\nconfig/master.key\n' >.gitignore
  echo config/master.key >.worktreeinclude
  case $pm in
    pnpm) pnpm install --silent >/dev/null ;;
    bun) bun install --silent >/dev/null ;;
    npm) npm install --silent >/dev/null ;;
  esac
  rm -rf node_modules
  echo "SECRET=dev" >.env.local
  echo "SECRET=prod" >.env.production
  echo "k3y" >config/master.key
  git add -A && git commit -qm init
  # A husky-style hooks dir: gitignored, so only the main checkout has it.
  mkdir -p .husky/_; echo '*' >.husky/_/.gitignore
  printf '#!/bin/sh\ntouch .hook-ran\n' >.husky/_/pre-commit; chmod +x .husky/_/pre-commit
  echo .hook-ran >>.git/info/exclude
  git config core.hooksPath .husky/_
  git init -q --bare -b main "$T/remote/$name.git" && git remote add origin "$T/remote/$name.git"
}

js_case() { # pm
  local pm=$1 repo="$T/src/$1-app" d a b c out x y
  make_js_repo "$pm"
  "$GROVE" golden "$repo" >/dev/null
  d=$(dir_of "$pm-app")
  check "$pm: rm of a glob name with no workspaces says so" bash -c "'$GROVE' rm '$repo' '*' 2>&1 | grep -q 'no workspace'"
  a=$("$GROVE" new "$repo" agent-a); b=$("$GROVE" new "$repo" feat/agent-b)
  check "$pm: no golden staging mount is left" bash -c "! mount | grep -q /mnt/.golden"
  check "$pm: dev env file copied" grep -q dev "$a/.env.local"
  check "$pm: .worktreeinclude file copied" grep -q k3y "$a/config/master.key"
  check "$pm: production env file skipped" test ! -e "$a/.env.production"
  check "$pm: git status clean in new workspace" test -z "$(git -C "$a" status --porcelain)"
  check "$pm: script runs from cloned node_modules" bash -c "cd '$a' && $pm run check | grep -q 'Version 5.9.3'"
  case $pm in # a frozen install in the clone must be a no-op, not a reinstall
    npm) check "npm: install is a no-op" bash -c "cd '$a' && npm install --offline 2>&1 | grep -q 'up to date'" ;;
    *) check "$pm: frozen install succeeds offline" bash -c "cd '$a' && $pm install --frozen-lockfile --offline >/dev/null 2>&1" ;;
  esac
  echo a >"$a/a.txt"; git -C "$a" add a.txt; git -C "$a" commit -qm "from a"
  echo b >"$b/b.txt"; git -C "$b" add b.txt; git -C "$b" commit -qm "from b"
  check "$pm: workspaces do not see each other's files" test ! -e "$b/a.txt"
  check "$pm: untracked hooks dir copied, so hooks run" test -e "$a/.hook-ran"
  check "$pm: both branches visible in the main repo" bash -c "git -C '$repo' branch --list agent-a feat/agent-b | wc -l | grep -q 2"
  check "$pm: push from a workspace" git -C "$a" push -q origin agent-a

  # Names that a naive slug would map to the same file stay separate.
  x=$("$GROVE" new "$repo" feat__agent-b); echo x >"$x/x.txt"
  check "$pm: feat/agent-b and feat__agent-b are separate workspaces" test ! -e "$b/x.txt"
  "$GROVE" rm "$repo" feat__agent-b >/dev/null 2>&1

  # Uncommitted work is saved on rm, and each rm keeps its own snapshot.
  echo wip >"$b/wip.txt"
  "$GROVE" rm "$repo" feat/agent-b >/dev/null 2>&1
  check "$pm: uncommitted work saved on rm" test "$(snapshots "$repo" 'feat%2Fagent-b')" = 1
  check "$pm: removed workspace leaves no worktree entry" bash -c "! git -C '$repo' worktree list | grep -q agent-b"
  out=$("$GROVE" new "$repo" feat/agent-b 2>&1 >/dev/null); b=$("$GROVE" new "$repo" feat/agent-b 2>/dev/null)
  check "$pm: resume checks out the existing branch" test -e "$b/b.txt"
  check "$pm: resume names the saved snapshot" grep -q 'refs/grove/feat%2Fagent-b/' <<<"$out"
  echo wip2 >"$b/wip2.txt"
  "$GROVE" rm "$repo" feat/agent-b >/dev/null 2>&1
  check "$pm: a second rm keeps the first snapshot" test "$(snapshots "$repo" 'feat%2Fagent-b')" = 2

  # A commit made on a detached HEAD is saved on rm.
  git -C "$a" switch -q --detach; echo det >"$a/det.txt"; git -C "$a" add det.txt; git -C "$a" commit -qm detached
  y=$(git -C "$a" rev-parse HEAD)
  "$GROVE" rm "$repo" agent-a >/dev/null 2>&1
  check "$pm: detached HEAD commit saved on rm" bash -c "git -C '$repo' for-each-ref --format='%(objectname)' refs/grove/agent-a/ | grep -q $y"

  # A reboot ejects images; grove new reopens them.
  a=$("$GROVE" new "$repo" agent-a 2>/dev/null)
  diskutil eject "$d/mnt/agent-a" >/dev/null
  check "$pm: grove new reopens an ejected workspace" bash -c "'$GROVE' new '$repo' agent-a >/dev/null 2>&1 && git -C '$a' status --porcelain >/dev/null"

  # Reopening a finished workspace keeps what the agent checked out.
  git -C "$a" switch -q --detach; echo z >"$a/z.txt"; git -C "$a" add z.txt; git -C "$a" commit -qm z
  y=$(git -C "$a" rev-parse HEAD)
  diskutil eject "$d/mnt/agent-a" >/dev/null; "$GROVE" new "$repo" agent-a >/dev/null 2>&1
  check "$pm: reopen keeps a detached HEAD" test "$(git -C "$a" rev-parse HEAD)" = "$y"

  # A golden commit file changed inside the workspace is refused, not passed to git.
  y=$(cat "$d/mnt/agent-a/.grove-commit"); echo "--output=$T/injected" >"$d/mnt/agent-a/.grove-commit"
  refuses "$pm: new refuses a golden commit file that holds no commit ID" "does not hold a commit ID" "$GROVE" new "$repo" agent-a
  check "$pm: the refused value never reaches git" test ! -e "$T/injected"
  echo "$y" >"$d/mnt/agent-a/.grove-commit"

  # The disk folds the long s into s; an existing feature/<long s>tart blocks feature/start.
  git -C "$repo" branch -q feature/$'\xc5\xbf'tart main
  refuses "$pm: new refuses a name the disk folds into an existing branch" "only in letter case or Unicode form" \
    "$GROVE" new "$repo" feature/start
  git -C "$repo" branch -q -D feature/$'\xc5\xbf'tart
  # The disk ignores case, so a case-only twin of a branch is refused.
  "$GROVE" new "$repo" Agent-h >/dev/null
  refuses "$pm: new refuses agent-h while Agent-h exists" "only in letter case" "$GROVE" new "$repo" agent-h
  diskutil eject "$d/mnt/Agent-h" >/dev/null
  check "$pm: rm refuses agent-h for the image of Agent-h" bash -c "! '$GROVE' rm '$repo' agent-h >/dev/null 2>&1"
  check "$pm: refused rm keeps the Agent-h image" test -e "$d/workspaces/Agent-h.asif"
  "$GROVE" rm "$repo" Agent-h >/dev/null 2>&1
  refuses "$pm: new refuses agent-h while branch Agent-h exists" "only in letter case" "$GROVE" new "$repo" agent-h
  check "$pm: new refuses an empty branch name" bash -c "! '$GROVE' new '$repo' '' >/dev/null 2>&1"
  # Feature/x would be stored in the existing feature/ folder, so it is refused.
  git -C "$repo" branch -q feature/y
  refuses "$pm: new refuses Feature/x while feature/y exists" "only in letter case" "$GROVE" new "$repo" Feature/x
  git -C "$repo" branch -q -D feature/y
  # A twin made later with plain git does not stop an existing workspace from reopening.
  "$GROVE" new "$repo" bar-x >/dev/null; diskutil eject "$d/mnt/bar-x" >/dev/null
  git -C "$repo" pack-refs --all; git -C "$repo" branch -q Bar-X main
  check "$pm: an existing workspace reopens after a case twin appears" "$GROVE" new "$repo" bar-x >/dev/null
  "$GROVE" rm "$repo" bar-x >/dev/null 2>&1; git -C "$repo" branch -q -D Bar-X
  # APFS also treats Unicode spellings of one name as one file, so names are ASCII.
  refuses "$pm: new refuses a non-ASCII branch name" "must be ASCII" "$GROVE" new "$repo" $'caf\xc3\xa9'
  refuses "$pm: new refuses a name too long for a file" "too long for a workspace file name" "$GROVE" new "$repo" "$(printf '+%.0s' {1..84})"
  # The length limit applies only to new images; an existing one still reopens.
  chflags nouchg "$d/workspaces"; cp -c "$d/golden.asif" "$d/workspaces/$(printf '%%2B%.0s' {1..81}).asif"
  check "$pm: an existing long-named workspace reopens" "$GROVE" new "$repo" "$(printf '+%.0s' {1..81})"
  "$GROVE" rm "$repo" "$(printf '+%.0s' {1..81})" >/dev/null 2>&1

  # @{-1} is shorthand for a previous branch, not a branch name.
  git -C "$repo" switch -q -c prev; git -C "$repo" switch -q main
  check "$pm: new refuses @{-1}" bash -c "cd '$repo' && ! '$GROVE' new '$repo' '@{-1}' >/dev/null 2>&1"
  local any=("$d"/workspaces/*@*); check "$pm: refused @{-1} leaves no image" test ! -e "${any[0]}"

  # A staged file whose working copy was deleted is kept in the snapshot.
  x=$("$GROVE" new "$repo" agent-s); echo s >"$x/staged.txt"; git -C "$x" add staged.txt; rm "$x/staged.txt"
  "$GROVE" rm "$repo" agent-s >/dev/null 2>&1
  check "$pm: snapshot keeps staged content" bash -c "git -C '$repo' show \"\$(git -C '$repo' for-each-ref --format='%(refname)' refs/grove/agent-s/)^2:staged.txt\" | grep -q s"
  x=$("$GROVE" new "$repo" agent-s 2>/dev/null)
  git -C "$x" stash apply -q --index "$(git -C "$repo" for-each-ref --format='%(refname)' refs/grove/agent-s/)"
  check "$pm: the printed restore command brings back the staged file" bash -c "git -C '$x' diff --cached --name-only | grep -qx staged.txt"
  git -C "$x" reset -q --hard; "$GROVE" rm "$repo" agent-s >/dev/null 2>&1

  # A workspace stopped in a merge conflict can still be removed, markers saved.
  # The conflicted path has glob characters; the staged-only file matches them.
  x=$("$GROVE" new "$repo" agent-m); mkdir -p "$x/app"
  echo one >"$x/app/[id].txt"; git -C "$x" add app; git -C "$x" commit -qm one
  git -C "$x" switch -q -c agent-m2 HEAD~1; mkdir -p "$x/app"
  echo two >"$x/app/[id].txt"; git -C "$x" add app; git -C "$x" commit -qm two
  git -C "$x" merge -q agent-m >/dev/null 2>&1 || true
  echo n >"$x/app/i.txt"; git -C "$x" add app/i.txt; rm "$x/app/i.txt" # staged only, during the conflict
  check "$pm: rm saves a workspace with merge conflicts" "$GROVE" rm "$repo" agent-m
  check "$pm: conflict snapshot keeps a staged-only file" bash -c "git -C '$repo' show \"\$(git -C '$repo' for-each-ref --format='%(refname)' refs/grove/agent-m/)^2:app/i.txt\" | grep -q n"
  check "$pm: conflict snapshot keeps the markers" bash -c "git -C '$repo' show \"\$(git -C '$repo' for-each-ref --format='%(refname)' refs/grove/agent-m/):app/[id].txt\" | grep -q '<<<<<<<'"

  # An index that fails write-tree for another reason (a missing object) is
  # refused, not silently reset to HEAD.
  x=$("$GROVE" new "$repo" agent-o); echo o >"$x/o.txt"
  git -C "$x" update-index --add --cacheinfo "100644,$(printf '%040d' 1),ghost.txt"
  check "$pm: rm refuses an index it cannot write" bash -c "! '$GROVE' rm '$repo' agent-o >/dev/null 2>&1"
  git -C "$x" rm -q --cached ghost.txt; "$GROVE" rm "$repo" agent-o >/dev/null 2>&1

  # With a missing index, a tracked file that now matches an ignore rule is still saved.
  x=$("$GROVE" new "$repo" agent-i); echo v1 >"$x/keep.log"; git -C "$x" add keep.log; git -C "$x" commit -qm log
  echo '*.log' >>"$x/.gitignore"; echo v2 >"$x/keep.log"; rm "$(git -C "$x" rev-parse --absolute-git-dir)/index"
  "$GROVE" rm "$repo" agent-i >/dev/null 2>&1
  check "$pm: snapshot without an index keeps an edited ignored tracked file" bash -c "git -C '$repo' show \"\$(git -C '$repo' for-each-ref --format='%(refname)' refs/grove/agent-i/):keep.log\" | grep -q v2"

  # A branch that exists only on origin is checked out tracking it, without
  # relying on git switch guessing the remote.
  git -C "$repo" config checkout.guess false
  x=$("$GROVE" new "$repo" agent-r); "$GROVE" rm "$repo" agent-r >/dev/null 2>&1; git -C "$repo" branch -q -D agent-r
  git -C "$repo" branch -q origin/agent-r main # a local branch that shadows the short name
  x=$("$GROVE" new "$repo" agent-r); echo r >"$x/r.txt"; git -C "$x" add r.txt; git -C "$x" commit -qm r
  git -C "$x" push -q origin agent-r; "$GROVE" rm "$repo" agent-r >/dev/null 2>&1; git -C "$repo" branch -q -D agent-r
  x=$("$GROVE" new "$repo" agent-r)
  check "$pm: remote-only branch is resumed from origin" test -e "$x/r.txt"
  check "$pm: resumed remote branch tracks origin" test "$(git -C "$x" rev-parse --symbolic-full-name '@{u}')" = refs/remotes/origin/agent-r
  "$GROVE" rm "$repo" agent-r >/dev/null 2>&1; git -C "$repo" config --unset checkout.guess
  git -C "$repo" branch -q -D origin/agent-r

  # An exported GIT_DIR must not redirect what rm deletes.
  GIT_DIR="$repo/.git" "$GROVE" rm "$repo" agent-a >/dev/null 2>&1
  check "$pm: rm with GIT_DIR exported keeps the main repo" git -C "$repo" rev-parse --verify -q refs/heads/agent-a

  # A git error during rm keeps the image, and grove new repairs it.
  c=$("$GROVE" new "$repo" agent-c); echo keep >"$c/keep.txt"
  echo corrupt >"$(git -C "$c" rev-parse --absolute-git-dir)/index"
  check "$pm: rm refuses when git status fails" bash -c "! '$GROVE' rm '$repo' agent-c >/dev/null 2>&1"
  check "$pm: refused rm keeps the work" test -e "$c/keep.txt"
  rm "$(git -C "$c" rev-parse --absolute-git-dir)/index"
  "$GROVE" new "$repo" agent-c >/dev/null 2>&1
  "$GROVE" rm "$repo" agent-c >/dev/null 2>&1
  check "$pm: repaired workspace saves its work on rm" test "$(snapshots "$repo" agent-c)" = 1

  # A .git file that points outside this repo's worktrees is refused.
  c=$("$GROVE" new "$repo" agent-g); cp "$c/.git" "$T/agent-g.git"
  echo "gitdir: $repo/.git" >"$c/.git"
  check "$pm: rm refuses a .git that points at the main repo" bash -c "! '$GROVE' rm '$repo' agent-g >/dev/null 2>&1"
  check "$pm: refused rm keeps the image" test -e "$d/workspaces/agent-g.asif"
  cp "$T/agent-g.git" "$c/.git"; "$GROVE" rm "$repo" agent-g >/dev/null 2>&1

  # A hand-deleted image does not block its branch.
  "$GROVE" new "$repo" agent-d >/dev/null
  diskutil eject "$d/mnt/agent-d" >/dev/null
  chflags nouchg "$d/workspaces"; rm "$d/workspaces/agent-d.asif" # grove locks the folder again on its next run
  check "$pm: a hand-deleted image does not block its branch" "$GROVE" new "$repo" agent-d >/dev/null
  "$GROVE" rm "$repo" agent-d >/dev/null 2>&1

  # A branch checked out elsewhere is refused before any image is made.
  check "$pm: new refuses a branch checked out in main" bash -c "! '$GROVE' new '$repo' main >/dev/null 2>&1"
  check "$pm: refused new leaves no image" test ! -e "$d/workspaces/main.asif"

  # Golden refresh picks up main; a failed refresh keeps the old golden.
  echo v2 >"$repo/v2.txt"; git -C "$repo" add v2.txt; git -C "$repo" commit -qm v2
  "$GROVE" golden "$repo" >/dev/null
  c=$("$GROVE" new "$repo" agent-e)
  check "$pm: refreshed golden includes the new main commit" test -e "$c/v2.txt"
  check "$pm: refreshed golden workspace is clean" test -z "$(git -C "$c" status --porcelain)"
  "$GROVE" rm "$repo" agent-e >/dev/null 2>&1
  if [[ $pm == npm ]]; then
    # Resuming a branch whose lockfile differs runs an install; stdout stays the path.
    git -C "$repo" switch -q -c lock-change
    sed -i '' 's/"npm-app"/"npm-app2"/' "$repo/package.json" "$repo/package-lock.json"
    git -C "$repo" commit -qam "lock change"; git -C "$repo" switch -q main
    out=$("$GROVE" new "$repo" lock-change 2>/dev/null)
    check "npm: resume with a changed lockfile prints only the path" test "$out" = "$d/mnt/lock-change/npm-app"
    "$GROVE" rm "$repo" lock-change >/dev/null 2>&1
    # An install that fails during setup is retried, not skipped.
    git -C "$repo" switch -q -c lock-broken # an unreadable lockfile makes npm ci fail
    echo "not json" >"$repo/package-lock.json"
    git -C "$repo" commit -qam "lock broken"; git -C "$repo" switch -q main
    check "npm: setup fails when the install fails" bash -c "! '$GROVE' new '$repo' lock-broken >/dev/null 2>&1"
    check "npm: a retry runs the failed install again" bash -c "! '$GROVE' new '$repo' lock-broken >/dev/null 2>&1"
    "$GROVE" rm "$repo" lock-broken >/dev/null 2>&1
    # A local file never replaces a file the golden commit tracks.
    git -C "$repo" switch -q -c track-key
    echo committed >"$repo/config/master.key"; git -C "$repo" add -f config/master.key
    git -C "$repo" mv -f config/master.key config/Master.key # tracked under another letter case
    git -C "$repo" commit -qm "track key"; git -C "$repo" switch -q main
    mkdir -p "$repo/config"; echo k3y >"$repo/config/master.key" # the switch removed it
    "$GROVE" golden "$repo" track-key >/dev/null 2>&1; c=$("$GROVE" new "$repo" agent-k)
    check "npm: .worktreeinclude skips a path the commit tracks" grep -q committed "$c/config/master.key"
    "$GROVE" rm "$repo" agent-k >/dev/null 2>&1
    # A tracked symlink never redirects a copied file outside the image.
    git -C "$repo" switch -q -c link-dir; mkdir -p "$T/outside"; mv "$repo/config" "$T/config.bak"
    ln -s "$T/outside" "$repo/config"; ln -s missing-target "$repo/dang"
    git -C "$repo" add config dang; git -C "$repo" commit -qm "config link"
    git -C "$repo" switch -q main; rm -f "$repo/config"; mv "$T/config.bak" "$repo/config"
    mkdir -p "$repo/config/sub"; echo X=1 >"$repo/config/sub/.env.local" # nested under the link
    mkdir -p "$repo/dang"; echo X=1 >"$repo/dang/.env.local" # link-dir tracks dang as a dangling link
    check "npm: golden builds with a symlink and a dangling link in the way" "$GROVE" golden "$repo" link-dir
    check "npm: copied files never follow a symlink out of the image" test ! -e "$T/outside/master.key"
    check "npm: no directory is created through a symlink" test ! -e "$T/outside/sub"
    rm -rf "$repo/config/sub" "$repo/dang"
    # A hooks path outside the repo is ignored, not an error.
    git -C "$repo" config core.hooksPath ../outside-hooks; mkdir -p "$T/src/outside-hooks"
    check "npm: golden builds with a hooks path outside the repo" "$GROVE" golden "$repo"
    # A hooks path that leaves and re-enters the repo still counts as inside it.
    git -C "$repo" config core.hooksPath ../npm-app/.husky/_
    "$GROVE" golden "$repo" >/dev/null 2>&1; c=$("$GROVE" new "$repo" agent-hk)
    check "npm: hooks path through ../<repo> is copied" test -x "$c/.husky/_/pre-commit"
    "$GROVE" rm "$repo" agent-hk >/dev/null 2>&1
    git -C "$repo" config core.hooksPath .husky/_
    "$GROVE" golden "$repo" >/dev/null 2>&1
    # A local file deleted from the main checkout leaves the next golden image too.
    mv "$repo/.env.local" "$T/env.local.moved"; "$GROVE" golden "$repo" >/dev/null 2>&1
    c=$("$GROVE" new "$repo" agent-g)
    check "npm: a refresh drops a local file the main checkout no longer has" test ! -e "$c/.env.local"
    "$GROVE" rm "$repo" agent-g >/dev/null 2>&1
    mv "$T/env.local.moved" "$repo/.env.local"; "$GROVE" golden "$repo" >/dev/null 2>&1
    # grove rm copies edited .env files out, since git keeps no copy of them.
    c=$("$GROVE" new "$repo" agent-l); echo SECRET=edited >"$c/.env.local"
    "$GROVE" rm "$repo" agent-l >/dev/null 2>&1
    check "npm: rm saves an edited .env file" bash -c "grep -q edited '$d'/saved/agent-l/*/.env.local"
    # A file the golden image copied in stays covered after its .worktreeinclude line goes.
    c=$("$GROVE" new "$repo" agent-wi); echo n3w >"$c/config/master.key"; : >"$c/.worktreeinclude"
    git -C "$c" commit -qam "drop worktreeinclude"
    "$GROVE" rm "$repo" agent-wi >/dev/null 2>&1
    check "npm: rm saves an edited file that .worktreeinclude no longer lists" \
      bash -c "grep -q n3w '$d'/saved/agent-wi/*/config/master.key"
    # An unreadable copied-in file cannot be saved, so rm keeps the workspace.
    c=$("$GROVE" new "$repo" agent-ur); echo n4w >"$c/config/master.key"; : >"$c/.worktreeinclude"
    git -C "$c" commit -qam "drop worktreeinclude"; chmod 000 "$c/config/master.key"
    refuses "npm: rm keeps a workspace with an unreadable local file" "cannot read" "$GROVE" rm "$repo" agent-ur
    chmod 600 "$c/config/master.key"; "$GROVE" rm "$repo" agent-ur >/dev/null 2>&1
    # A deleted .git file is not a workspace that setup never registered.
    c=$("$GROVE" new "$repo" agent-ng); cp "$c/.git" "$T/agent-ng.git"; rm "$c/.git"
    refuses "npm: rm stops when a workspace's .git file is gone" "lost its .git file" "$GROVE" rm "$repo" agent-ng
    cp "$T/agent-ng.git" "$c/.git"
    git -C "$c" -c worktree.useRelativePaths=true worktree repair >/dev/null 2>&1; rm "$c/.git"
    refuses "npm: rm stops on a lost .git file with a relative registration" "lost its .git file" "$GROVE" rm "$repo" agent-ng
    cp "$T/agent-ng.git" "$c/.git"; "$GROVE" rm "$repo" agent-ng >/dev/null 2>&1
    # The snapshot records a submodule's commit, not edits inside it.
    git init -q -b main "$T/subrepo"; echo a >"$T/subrepo/a.txt"
    git -C "$T/subrepo" add a.txt; git -C "$T/subrepo" commit -qm a
    c=$("$GROVE" new "$repo" agent-sub)
    git -C "$c" -c protocol.file.allow=always submodule add -q "$T/subrepo" sub >/dev/null 2>&1
    git -C "$c" commit -qm "add sub"; echo edit >"$c/sub/a.txt"
    refuses "npm: rm refuses uncommitted changes inside a submodule" "sub has uncommitted changes" "$GROVE" rm "$repo" agent-sub
    git -C "$c/sub" checkout -q a.txt
    # The submodule's repository lives in the worktree's admin dir, which removal deletes.
    git -C "$c/sub" commit -q --allow-empty -m local; lc=$(git -C "$c/sub" rev-parse HEAD)
    git -C "$c/sub" checkout -q HEAD~1 2>/dev/null
    check "npm: rm removes a workspace whose submodule has a commit on no remote" "$GROVE" rm "$repo" agent-sub
    check "npm: rm saves the submodule repository with that commit" \
      bash -c "git --git-dir=\"\$(ls -d '$d'/saved/agent-sub/*.modules)/sub\" cat-file -e $lc"
    out=$("$GROVE" new "$repo" agent-sub 2>&1 >/dev/null)
    check "npm: new names what earlier removals saved outside git" grep -qF "$d/saved/agent-sub/" <<<"$out"
    "$GROVE" rm "$repo" agent-sub >/dev/null 2>&1
    # A clean nested clone loses nothing, so it does not block removal.
    git -C "$T/subrepo" checkout -q --orphan rel; git -C "$T/subrepo" commit -q --allow-empty -m rel
    git -C "$T/subrepo" tag v9; git -C "$T/subrepo" checkout -q main; git -C "$T/subrepo" branch -q -D rel
    c=$("$GROVE" new "$repo" agent-dep); git clone -q "$T/subrepo" "$c/vendor/dep"
    git -C "$c/vendor/dep" checkout -q v9 2>/dev/null # a release tag on no branch
    check "npm: rm removes a workspace with a clean nested clone at a release tag" "$GROVE" rm "$repo" agent-dep
    c=$("$GROVE" new "$repo" agent-det); git clone -q "$T/subrepo" "$c/vendor/dep"
    git -C "$c/vendor/dep" checkout -q --detach; git -C "$c/vendor/dep" commit -q --allow-empty -m patch
    pc=$(git -C "$c/vendor/dep" rev-parse HEAD)
    check "npm: rm removes a workspace whose nested clone has a detached commit" "$GROVE" rm "$repo" agent-det
    check "npm: rm saves the nested clone's git data with that commit" \
      bash -c "git --git-dir=\"\$(ls -d '$d'/saved/agent-det/*.repos)/npm-app/vendor/dep/.git\" cat-file -e $pc"
    c=$("$GROVE" new "$repo" agent-lt); git clone -q "$T/subrepo" "$c/vendor/dep"
    git -C "$c/vendor/dep" commit -q --allow-empty -m bump; git -C "$c/vendor/dep" tag v9.9
    pc=$(git -C "$c/vendor/dep" rev-parse HEAD)
    "$GROVE" rm "$repo" agent-lt >/dev/null 2>&1
    check "npm: rm saves a nested commit that only a local tag holds" \
      bash -c "git --git-dir=\"\$(ls -d '$d'/saved/agent-lt/*.repos)/npm-app/vendor/dep/.git\" cat-file -e $pc"
    # A worktree of a nested clone keeps its commits in the clone's repository,
    # which is copied whole.
    c=$("$GROVE" new "$repo" agent-nwt); git clone -q "$T/subrepo" "$c/vendor/dep"
    git -C "$c/vendor/dep" worktree add -q --detach "$c/vendor/dep-wt"
    git -C "$c/vendor/dep-wt" commit -q --allow-empty -m wt; pc=$(git -C "$c/vendor/dep-wt" rev-parse HEAD)
    check "npm: rm removes a workspace with a worktree of a nested clone" "$GROVE" rm "$repo" agent-nwt
    check "npm: rm saves the commit made in a nested clone's worktree" \
      bash -c "git --git-dir=\"\$(ls -d '$d'/saved/agent-nwt/*.repos)/npm-app/vendor/dep/.git\" cat-file -e $pc"
    # A worktree of a bare clone on the image: only the common git dir holds its commits.
    c=$("$GROVE" new "$repo" agent-bare); git clone -q --bare "$T/subrepo" "$c/vendor/dep.git"
    git -C "$c/vendor/dep.git" worktree add -q --detach "$c/vendor/dep-wt"
    git -C "$c/vendor/dep-wt" commit -q --allow-empty -m wt; pc=$(git -C "$c/vendor/dep-wt" rev-parse HEAD)
    "$GROVE" rm "$repo" agent-bare >/dev/null 2>&1
    check "npm: rm saves a bare clone on the image whole, with its worktree's commit" \
      bash -c "git --git-dir=\"\$(ls -d '$d'/saved/agent-bare/*.repos)/npm-app/vendor/dep.git\" cat-file -e $pc"
    # A busy workspace is kept and still holds its repositories, so no copy stays behind.
    c=$("$GROVE" new "$repo" agent-busy); git clone -q "$T/subrepo" "$c/vendor/dep"
    (exec 9<"$c/package.json"; exec sleep 60) & hold=$!
    refuses "npm: rm keeps a busy workspace" "cannot eject" "$GROVE" rm "$repo" agent-busy
    check "npm: a busy workspace leaves no repository copy in saved/" bash -c "! ls -d '$d'/saved/agent-busy/*.repos 2>/dev/null"
    kill "$hold"; wait "$hold" 2>/dev/null || true; "$GROVE" rm "$repo" agent-busy >/dev/null 2>&1
    # A .git that git opens for another folder, such as a submodule moved with mv.
    c=$("$GROVE" new "$repo" agent-mv); mkdir -p "$c/libs"; git -C "$c/libs" init -q a
    echo x >"$c/libs/a/x.txt"; git -C "$c/libs/a" add x.txt; git -C "$c/libs/a" commit -qm a
    git -C "$c/libs/a" config core.worktree "$c/libs/a"; mv "$c/libs/a" "$c/libs/b"
    refuses "npm: rm refuses a .git that git opens for another folder" "cannot open" "$GROVE" rm "$repo" agent-mv
    rm -rf "$c/libs"; "$GROVE" rm "$repo" agent-mv >/dev/null 2>&1
    # Beside the checkout, a .git file whose target is gone may be a pruned worktree with work.
    c=$("$GROVE" new "$repo" agent-pr); mkdir -p "$d/mnt/agent-pr/scratch"; echo wip >"$d/mnt/agent-pr/scratch/w.txt"
    echo "gitdir: /nonexistent/worktrees/scratch" >"$d/mnt/agent-pr/scratch/.git"
    refuses "npm: rm refuses a broken .git file beside the checkout" "cannot open" "$GROVE" rm "$repo" agent-pr
    rm -rf "$d/mnt/agent-pr/scratch"; "$GROVE" rm "$repo" agent-pr >/dev/null 2>&1
    # A nested .git that git cannot open may hold commits.
    c=$("$GROVE" new "$repo" agent-bg); git clone -q "$T/subrepo" "$c/vendor/dep"; chmod 000 "$c/vendor/dep/.git"
    refuses "npm: rm refuses a nested .git that git cannot open" "cannot check" "$GROVE" rm "$repo" agent-bg
    chmod 755 "$c/vendor/dep/.git"; rm -rf "$c/vendor"; "$GROVE" rm "$repo" agent-bg >/dev/null 2>&1
    # macOS's unreadable .Trashes at the volume root does not block removal.
    c=$("$GROVE" new "$repo" agent-tr); mkdir "$d/mnt/agent-tr/.Trashes"; chmod 1311 "$d/mnt/agent-tr/.Trashes"
    check "npm: rm removes a workspace whose volume has an unreadable .Trashes" "$GROVE" rm "$repo" agent-tr
    # An empty .git folder is not a checkout, so it does not block saving the main one.
    c=$("$GROVE" new "$repo" agent-eg); mkdir -p "$c/tmp/x/.git"; echo wip >"$c/eg.txt"
    check "npm: rm saves work beside an empty .git folder" "$GROVE" rm "$repo" agent-eg
    # A folder the scan cannot read might hold a repository.
    c=$("$GROVE" new "$repo" agent-ur2); mkdir -p "$c/locked"; chmod 000 "$c/locked"
    refuses "npm: rm refuses when it cannot scan every folder" "cannot check" "$GROVE" rm "$repo" agent-ur2
    chmod 755 "$c/locked"; "$GROVE" rm "$repo" agent-ur2 >/dev/null 2>&1
    # A worktree beside the checkout, inside the mount, with uncommitted work.
    c=$("$GROVE" new "$repo" agent-wt); git -C "$c" worktree add -q --detach "$d/mnt/agent-wt/scratch"
    echo x >"$d/mnt/agent-wt/scratch/new.txt"
    refuses "npm: rm refuses a worktree inside the mount with uncommitted work" "uncommitted changes" "$GROVE" rm "$repo" agent-wt
    rm "$d/mnt/agent-wt/scratch/new.txt"; git -C "$d/mnt/agent-wt/scratch" commit -q --allow-empty -m wt
    refuses "npm: rm refuses a worktree inside the mount with a detached commit" "detached HEAD" "$GROVE" rm "$repo" agent-wt
    git -C "$c" worktree remove --force "$d/mnt/agent-wt/scratch"; "$GROVE" rm "$repo" agent-wt >/dev/null 2>&1
    c=$("$GROVE" new "$repo" agent-nest); git init -q "$c/vendor/inner"; echo x >"$c/vendor/inner/x.txt"
    refuses "npm: rm refuses a nested git repository with uncommitted work" "inner has uncommitted changes" "$GROVE" rm "$repo" agent-nest
    rm -rf "$c/vendor"; "$GROVE" rm "$repo" agent-nest >/dev/null 2>&1
    c=$("$GROVE" new "$repo" agent-au); git -C "$c" update-index --assume-unchanged package.json
    echo '{}' >"$c/package.json"
    refuses "npm: rm refuses an edited assume-unchanged file" "assume-unchanged" "$GROVE" rm "$repo" agent-au
    git -C "$c" update-index --no-assume-unchanged package.json; git -C "$c" checkout -q package.json
    "$GROVE" rm "$repo" agent-au >/dev/null 2>&1
    c=$("$GROVE" new "$repo" agent-au2); git -C "$c" update-index --assume-unchanged package.json
    check "npm: rm removes a workspace whose flagged file is unedited" "$GROVE" rm "$repo" agent-au2
    c=$("$GROVE" new "$repo" agent-ln); ln -s package.json "$c/pj-link"; git -C "$c" add pj-link
    git -C "$c" commit -qm link; git -C "$c" update-index --assume-unchanged pj-link
    check "npm: rm removes a workspace whose flagged symlink is unedited" "$GROVE" rm "$repo" agent-ln
    c=$("$GROVE" new "$repo" agent-au3); git -C "$c" update-index --assume-unchanged package.json
    chmod +x "$c/package.json"
    refuses "npm: rm refuses a mode change on a flagged file" "assume-unchanged" "$GROVE" rm "$repo" agent-au3
    rm "$c/package.json"
    refuses "npm: rm refuses a deleted assume-unchanged file" "was deleted" "$GROVE" rm "$repo" agent-au3
    git -C "$c" update-index --no-assume-unchanged package.json; git -C "$c" checkout -q package.json
    "$GROVE" rm "$repo" agent-au3 >/dev/null 2>&1
    c=$("$GROVE" new "$repo" agent-sk); git -C "$c" update-index --skip-worktree package.json; rm "$c/package.json"
    check "npm: rm removes a workspace with an absent skip-worktree file, under bash 3.2 and UTF-8" \
      env LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 PATH="/bin:$PATH" "$GROVE" rm "$repo" agent-sk
    # package.json no longer matches the lockfile, so npm ci fails.
    sed -i '' 's/"5.9.3"/"5.8.3"/' "$repo/package.json"; echo v3 >"$repo/v3.txt"
    git -C "$repo" add -A; git -C "$repo" commit -qm "v3 broken lock"
    check "npm: golden refresh fails on a broken install" bash -c "! '$GROVE' golden '$repo' >/dev/null 2>&1"
    c=$("$GROVE" new "$repo" agent-f)
    check "npm: failed refresh keeps the previous golden" test ! -e "$c/v3.txt"
    check "npm: workspace from the kept golden is clean" test -z "$(git -C "$c" status --porcelain)"
    local stale=("$d"/staging/golden.next.*.asif)
    check "npm: failed refresh leaves no staging image" test ! -e "${stale[0]}"
    "$GROVE" rm "$repo" agent-f >/dev/null 2>&1
    # A hung disk image service makes diskutil wait forever; grove gives up.
    mkdir -p "$T/hung-bin"; printf '#!/bin/sh\nexec sleep 60\n' >"$T/hung-bin/diskutil"; chmod +x "$T/hung-bin/diskutil"
    refuses "npm: a hung diskutil times out with a recovery hint" "Reboot to recover" \
      env GROVE_DISKUTIL_TIMEOUT=2 PATH="$T/hung-bin:$PATH" perl -e 'alarm 30; exec @ARGV' "$GROVE" golden "$repo"
    # macOS may still finish an attach that timed out, so its image is kept and
    # marked, and no grove run deletes or attaches it until a reboot.
    stale=("$d"/staging/golden.next.*.asif)
    check "npm: a timed-out attach keeps its staging image" test -e "${stale[0]}"
    # A run under another time zone is still in the same boot.
    env TZ=UTC "$GROVE" golden "$repo" >/dev/null 2>&1 || true # main's lockfile is broken, so this build fails
    check "npm: a later run in the same boot, under another TZ, keeps the marked image" test -e "${stale[0]}"
    rm "$(pending_of "$d" "${stale[0]}")" # as after a reboot
    "$GROVE" golden "$repo" >/dev/null 2>&1 || true
    stale=("$d"/staging/golden.next.*.asif)
    check "npm: after a reboot, the next golden run deletes the kept staging image" test ! -e "${stale[0]}"
    c=$("$GROVE" new "$repo" agent-pend); diskutil eject "$d/mnt/agent-pend" >/dev/null
    mkdir -p "$(dirname "$(pending_of "$d" "$d/workspaces/agent-pend.asif")")"
    : >"$(pending_of "$d" "$d/workspaces/agent-pend.asif")"
    refuses "npm: new refuses an image whose attach may still be pending" "not confirmed" "$GROVE" new "$repo" agent-pend
    rm "$(pending_of "$d" "$d/workspaces/agent-pend.asif")"; "$GROVE" rm "$repo" agent-pend >/dev/null 2>&1
    # A grove stopped during the attach leaves the image marked, because the
    # mark is written before the request.
    mkdir -p "$T/killed-bin"
    # shellcheck disable=SC2016 # the fake script expands $1, $2, $PPID, and $@ itself
    # It stops grove before the attach request and sends none.
    printf '#!/bin/sh\nif [ "$1 $2" = "image attach" ]; then kill -9 $PPID; exit 1; fi\nexec /usr/sbin/diskutil "$@"\n' >"$T/killed-bin/diskutil"
    chmod +x "$T/killed-bin/diskutil"
    env PATH="$T/killed-bin:$PATH" "$GROVE" new "$repo" agent-kill >/dev/null 2>&1 || true
    refuses "npm: an attach stopped partway leaves its image marked" "not confirmed" "$GROVE" new "$repo" agent-kill
    rm "$(pending_of "$d" "$d/workspaces/agent-kill.asif")" # as after a reboot
    # A golden run deletes the marks of earlier boots.
    mkdir -p "$d/pending/an-earlier-boot"; : >"$d/pending/an-earlier-boot/x"
    "$GROVE" golden "$repo" >/dev/null 2>&1 || true
    check "npm: golden deletes pending marks from earlier boots" test ! -e "$d/pending/an-earlier-boot"
    check "npm: rm removes a workspace that setup never registered" "$GROVE" rm "$repo" agent-kill

    # Writes inside a mounted workspace update its image's time, which the
    # background sync's idle window and grove ls rely on.
    "$GROVE" new "$repo" agent-t >/dev/null 2>&1; diskutil eject "$d/mnt/agent-t" >/dev/null
    touch -t "$(date -v-2H +%Y%m%d%H%M)" "$d/workspaces/agent-t.asif"; old=$(stat -f %m "$d/workspaces/agent-t.asif")
    diskutil image attach --nobrowse --mountPoint "$d/mnt/agent-t" "$d/workspaces/agent-t.asif" >/dev/null
    echo change >"$d/mnt/agent-t/npm-app/write.txt"
    for i in $(seq 30); do (($(stat -f %m "$d/workspaces/agent-t.asif") > old)) && break; sleep 1; done
    check "npm: a write inside a mounted workspace updates its image's time" \
      test "$(stat -f %m "$d/workspaces/agent-t.asif")" -gt "$old"
    rm "$d/mnt/agent-t/npm-app/write.txt"; "$GROVE" rm "$repo" agent-t >/dev/null 2>&1

    # With worktree.useRelativePaths, grove still finds the registration and saves work.
    git -C "$repo" config worktree.useRelativePaths true
    c=$("$GROVE" new "$repo" agent-rel); echo wip >"$c/rel.txt"
    "$GROVE" rm "$repo" agent-rel >/dev/null 2>&1
    check "npm: rm saves work with worktree.useRelativePaths set" \
      test -n "$(git -C "$repo" for-each-ref refs/grove/agent-rel/)"
    git -C "$repo" config --unset worktree.useRelativePaths

    # A staging mount never shares a path with a workspace, whatever its branch name.
    "$GROVE" new "$repo" _golden.424242 >/dev/null 2>&1
    chflags nouchg "$d/staging"; : >"$d/staging/golden.next.424242.asif"; chflags uchg "$d/staging"
    "$GROVE" golden "$repo" >/dev/null 2>&1 || true # cleans up the stale staging file, then fails
    check "npm: staging cleanup leaves a workspace named _golden.<pid> mounted" bash -c "mount | grep -qF ' on $d/mnt/_golden.424242 '"
    "$GROVE" rm "$repo" _golden.424242 >/dev/null 2>&1

    # Files written to an unmounted workspace path would be hidden by the mount.
    "$GROVE" new "$repo" agent-e >/dev/null 2>&1; diskutil eject "$d/mnt/agent-e" >/dev/null
    mkdir -p "$d/mnt/agent-e/npm-app"; echo stray >"$d/mnt/agent-e/npm-app/stray.txt"
    refuses "npm: new refuses to mount over files written while unmounted" "not empty" "$GROVE" new "$repo" agent-e
    rm -rf "$d/mnt/agent-e/npm-app"; "$GROVE" rm "$repo" agent-e >/dev/null 2>&1

    # Every delete relies on hdiutil info listing attached images.
    mkdir -p "$T/blind-bin"
    # shellcheck disable=SC2016 # the fake script expands $1 and $@ itself
    printf '#!/bin/sh\n[ "$1" = info ] && exit 0\nexec /usr/bin/hdiutil "$@"\n' >"$T/blind-bin/hdiutil"
    chmod +x "$T/blind-bin/hdiutil"
    refuses "npm: new stops when hdiutil info does not list the attached image" "cannot check attachments" \
      env PATH="$T/blind-bin:$PATH" "$GROVE" new "$repo" agent-blind
    check "npm: an image hdiutil does not list stays marked" test -e "$(pending_of "$d" "$d/workspaces/agent-blind.asif")"
    check "npm: an image hdiutil does not list stays mounted" bash -c "mount | grep -qF ' on $d/mnt/agent-blind '"
    refuses "npm: new refuses a mounted image whose attach is not confirmed" "not confirmed" \
      env PATH="$T/blind-bin:$PATH" "$GROVE" new "$repo" agent-blind
    refuses "npm: rm refuses a mounted image whose attach is not confirmed" "not confirmed" \
      env PATH="$T/blind-bin:$PATH" "$GROVE" rm "$repo" agent-blind
    check "npm: a refused rm leaves the unconfirmed image mounted" bash -c "mount | grep -qF ' on $d/mnt/agent-blind '"
    check "npm: the next new clears the mark once macOS lists the image" "$GROVE" new "$repo" agent-blind
    "$GROVE" rm "$repo" agent-blind >/dev/null 2>&1

    # diskutil once reported a successful eject and left the volume mounted;
    # rm then detaches it with hdiutil.
    mkdir -p "$T/noeject-bin"
    # shellcheck disable=SC2016 # the fake script expands $1 and $@ itself
    printf '#!/bin/sh\n[ "$1" = eject ] && exit 0\nexec /usr/sbin/diskutil "$@"\n' >"$T/noeject-bin/diskutil"
    chmod +x "$T/noeject-bin/diskutil"
    "$GROVE" new "$repo" agent-x >/dev/null 2>&1
    check "npm: rm falls back to hdiutil when diskutil eject leaves the volume mounted" \
      env PATH="$T/noeject-bin:$PATH" "$GROVE" rm "$repo" agent-x

    # An image attached but not mounted at its mount point is never attached a second time.
    c=$("$GROVE" new "$repo" agent-u); diskutil unmount "$d/mnt/agent-u" >/dev/null
    refuses "npm: new refuses an image that is already attached" "already attached" "$GROVE" new "$repo" agent-u
    hdiutil detach "$(image_dev "$d/workspaces/agent-u.asif")" >/dev/null 2>&1
    "$GROVE" rm "$repo" agent-u >/dev/null 2>&1

    # The image folders stay locked, so rm -rf and the Finder cannot delete an attached image.
    check "npm: the workspaces folder is locked again after a removal" bash -c "ls -ldO '$d/workspaces' | grep -q uchg"
    chflags nouchg "$d/workspaces"; "$GROVE" rm "$repo" no-such >/dev/null 2>&1 || true
    check "npm: a later grove rm locks an unlocked workspaces folder" bash -c "ls -ldO '$d/workspaces' | grep -q uchg"
  fi
  local left=("$d"/workspaces/*.asif)
  check "$pm: no workspace images left" test ! -e "${left[0]}"
}

for pm in ${GROVE_TEST_PMS-pnpm bun npm}; do js_case "$pm"; done

# --- tracking origin main, and removing finished workspaces ---
commit_file() { echo "$2" >"$1/$2.txt"; git -C "$1" add "$2.txt"; git -C "$1" commit -qm "$2"; } # dir name
# Merge or squash a pushed workspace branch into main from another clone, as GitHub would.
merge_on_remote() { # clone branch [--squash]
  git -C "$1" fetch -q origin "$2"
  if [[ ${3:-} == --squash ]]; then
    git -C "$1" merge -q --squash "origin/$2" >/dev/null; git -C "$1" commit -qm "squash $2"
  else
    git -C "$1" merge -q --no-ff -m "merge $2" "origin/$2"
  fi
  git -C "$1" push -q origin main
}
sync_case() {
  local repo="$T/src/sync-app" other="$T/src/sync-other" d w b out hold ino slow t0
  make_js_repo npm sync-app
  git -C "$repo" push -q origin main
  git clone -q "$T/remote/sync-app.git" "$other"
  w=$("$GROVE" new "$repo" s-fresh 2>/dev/null); d=$(dir_of sync-app)
  check "sync: new builds the golden image from origin main on first use" \
    test "$(xattr -p grove.commit "$d/golden.asif")" = "$(git -C "$repo" rev-parse origin/main)"
  check "sync: a workspace image records the commit it started from" \
    test "$(xattr -p grove.start "$d/workspaces/s-fresh.asif")" = "$(git -C "$repo" rev-parse origin/main)"
  ino=$(stat -f %i "$d/golden.asif"); "$GROVE" new "$repo" s-open >/dev/null 2>&1
  check "sync: new keeps the golden image while origin main has not moved" test "$(stat -f %i "$d/golden.asif")" = "$ino"
  # A refresh that waited for another run's build of the same commit skips its own.
  GROVE_GOLDEN_IF_STALE=1 "$GROVE" golden "$repo" "$(xattr -p grove.commit "$d/golden.asif")" >/dev/null 2>&1
  check "sync: a refresh skips a commit another run already published" test "$(stat -f %i "$d/golden.asif")" = "$ino"
  commit_file "$other" m; git -C "$other" push -q origin main # main moves on the remote only
  w=$("$GROVE" new "$repo" s-merge 2>/dev/null)
  check "sync: new rebuilds the golden image when origin main moved" test -e "$w/m.txt"

  # Each workspace commits and pushes; most are then merged into main.
  for b in s-open s-merge s-squash s-dirty s-env s-other s-busy s-closed s-stale s-broken; do
    w=$("$GROVE" new "$repo" "$b" 2>/dev/null); commit_file "$w" "$b"; git -C "$w" push -q origin "$b"
  done
  for b in s-merge s-dirty s-env s-other s-busy s-broken; do merge_on_remote "$other" "$b"; done
  merge_on_remote "$other" s-squash --squash
  echo wip >"$d/mnt/s-dirty/sync-app/wip.txt"
  echo SECRET=edited >"$d/mnt/s-env/sync-app/.env.local"
  git -C "$d/mnt/s-other/sync-app" switch -q -c s-other-2
  ln -s /nonexistent "$d/mnt/s-broken/sync-app/.env.broken" # shasum cannot read it
  # exec sleep, so the held pid is the process with the file open in bash 3.2 too
  (exec 9<"$d/mnt/s-busy/sync-app/package.json"; exec sleep 120) & hold=$! # a process with a file open
  diskutil eject "$d/mnt/s-merge" >/dev/null # removal also works on an ejected workspace
  # A fake gh: a closed pull request at s-closed's commit, and one at an older commit of s-stale.
  mkdir -p "$T/gh-bin" "$T/gh-prs"
  # shellcheck disable=SC2016 # the fake script expands $1 and $2 itself
  printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = --head ] && exec cat "$GH_PRS/$2"; shift; done\nexit 1\n' >"$T/gh-bin/gh"
  chmod +x "$T/gh-bin/gh"
  # s-open: a closed pull request and a reopened one at the same commit; the open one wins.
  printf 'CLOSED %s\nOPEN %s\n' "$(git -C "$repo" rev-parse s-open)" "$(git -C "$repo" rev-parse s-open)" >"$T/gh-prs/s-open"
  echo "CLOSED $(git -C "$repo" rev-parse s-closed)" >"$T/gh-prs/s-closed"
  echo "CLOSED $(git -C "$repo" rev-parse s-stale~1)" >"$T/gh-prs/s-stale"
  out=$(GH_PRS="$T/gh-prs" PATH="$T/gh-bin:$PATH" "$GROVE" sync "$repo" 2>&1)
  echo "$out" >"$T/sync-out.txt"
  kill "$hold"; wait "$hold" 2>/dev/null || true
  gone() { test ! -e "$d/workspaces/$1.asif"; }
  kept() { test -e "$d/workspaces/$1.asif"; }
  check "sync: rebuilds the golden image at the merged main" \
    test "$(xattr -p grove.commit "$d/golden.asif")" = "$(git -C "$other" rev-parse main)"
  check "sync: removes a merged workspace, even an ejected one" gone s-merge
  check "sync: removes a squash-merged workspace" gone s-squash
  check "sync: removes a workspace whose pull request gh reports closed" gone s-closed
  check "sync: removed workspaces keep their branches" git -C "$repo" show-ref -q --verify refs/heads/s-merge
  check "sync: keeps a workspace with no commits yet" kept s-fresh
  check "sync: keeps an unmerged workspace, even with a closed pull request beside an open one" kept s-open
  check "sync: keeps a merged workspace with uncommitted changes" kept s-dirty
  check "sync: keeps a merged workspace with an edited .env file" kept s-env
  check "sync: keeps a merged workspace switched to another branch" kept s-other
  check "sync: keeps a merged workspace that is in use" kept s-busy
  check "sync: says a busy workspace was kept because it is in use" grep -q 'kept s-busy (merged): it is in use' <<<"$out"
  check "sync: hides the raw unmount error for a busy workspace" test -z "$(grep -E 'Unmount|cannot eject' <<<"$out")"
  check "sync: keeps a workspace whose closed pull request is at an older commit" kept s-stale
  check "sync: says why it kept a workspace" grep -q 'kept s-env (merged): its .env' <<<"$out"
  check "sync: keeps a workspace whose local files it cannot check" grep -q 'kept s-broken (merged): grove cannot check' <<<"$out"
  rm "$d/mnt/s-broken/sync-app/.env.broken"
  # Reopening a merged branch is not finished: it has no commits since then.
  "$GROVE" new "$repo" s-merge >/dev/null 2>&1; "$GROVE" sync "$repo" >/dev/null 2>&1
  check "sync: keeps a reopened workspace on an already merged branch" kept s-merge
  "$GROVE" rm "$repo" s-merge >/dev/null 2>&1

  # Ejected first: macOS can write to a mounted volume on its own (its event
  # log), which would update the image's time.
  diskutil eject "$d/mnt/s-open" >/dev/null
  touch -t "$(date -v-8d +%Y%m%d%H%M)" "$d/workspaces/s-open.asif"
  check "ls: a workspace with no writes for 8 days shows idle" bash -c "'$GROVE' ls | grep s-open | grep -q 'idle 8d'"
  check "ls: a recently used workspace shows active" bash -c "'$GROVE' ls | grep s-fresh | grep -q active"

  # Creating a workspace removes finished ones in the background.
  merge_on_remote "$other" s-open
  GROVE_AUTO_SYNC=1 "$GROVE" new "$repo" s-auto >/dev/null 2>&1
  for _ in $(seq 60); do gone s-open && break; sleep 1; done
  lockf "$d/.sync.lock" true # wait for the background sync to exit
  check "sync: a new workspace removes merged ones in the background" gone s-open
  check "sync: the background sync logs what it removed" grep -q 'removed s-open' "$d/sync.log"
  check "sync: the background sync keeps a merged workspace used in the last 30 minutes" \
    grep -q 'kept s-dirty (merged): it was used in the last 30 minutes' "$d/sync.log"
  # sync asks gh without the repo lock, so a slow gh never holds up grove new.
  mkdir -p "$T/slowgh-bin"; printf '#!/bin/sh\nsleep 20\nexit 1\n' >"$T/slowgh-bin/gh"; chmod +x "$T/slowgh-bin/gh"
  PATH="$T/slowgh-bin:$PATH" "$GROVE" sync "$repo" >/dev/null 2>&1 & slow=$!
  sleep 2; t0=$(date +%s); "$GROVE" new "$repo" s-quick >/dev/null 2>&1
  check "sync: a slow gh lookup does not hold up grove new" test $(($(date +%s) - t0)) -lt 10
  wait "$slow" || true
  "$GROVE" rm "$repo" s-quick >/dev/null 2>&1
  refuses "ls: rejects extra arguments" "usage" "$GROVE" ls extra
  # A kept workspace that sync mounted to check gets its old time back.
  if mount | grep -qF " on $d/mnt/s-dirty "; then diskutil eject "$d/mnt/s-dirty" >/dev/null; fi
  touch -t "$(date -v-8d +%Y%m%d%H%M)" "$d/workspaces/s-dirty.asif"
  "$GROVE" sync "$repo" >/dev/null 2>&1
  check "sync: checking a kept workspace keeps its idle time" bash -c "'$GROVE' ls | grep s-dirty | grep -q 'idle 8d'"
  # main moves to a commit whose install fails; sync keeps the golden image and says so.
  sed -i '' 's/"5.9.3"/"5.8.3"/' "$other/package.json"
  git -C "$other" commit -qam "broken lock"; git -C "$other" push -q origin main
  refuses "sync: exits nonzero when the golden refresh fails" "golden refresh failed" "$GROVE" sync "$repo"
  # Some of these were removed by the syncs above.
  for b in s-fresh s-auto s-dirty s-env s-other s-busy s-stale s-broken; do "$GROVE" rm "$repo" "$b" >/dev/null 2>&1 || true; done
  local left=("$d"/workspaces/*.asif)
  check "sync: no workspace images left" test ! -e "${left[0]}"
}
sync_case

# --- grove remove: one repo's workspaces, golden image, and folder ---
remove_case() {
  local repo="$T/src/rmv-app" g="$T/src/gone-app" d gd k a b c w boot held t0 i
  make_js_repo npm rmv-app
  "$GROVE" golden "$repo" >/dev/null 2>&1
  d=$(dir_of rmv-app)
  a=$("$GROVE" new "$repo" r-a 2>/dev/null); b=$("$GROVE" new "$repo" r-b 2>/dev/null)
  check "remove: ls lists the repo folder with its golden image and path" \
    bash -c "'$GROVE' ls | grep -F '${d##*/}' | grep -F 'golden ' | grep -qF '$repo'"
  check "remove: ls lists a workspace under its repo" bash -c "'$GROVE' ls | grep -q '^  r-a'"
  echo wip >"$a/wip.txt"                 # uncommitted work: saved to a ref
  echo "SECRET=changed" >"$b/.env.local" # a changed env file: saved to saved/
  diskutil eject "$d/mnt/r-b" >/dev/null # an ejected workspace is removed too
  # A workspace with work rm cannot save stops the removal.
  c=$("$GROVE" new "$repo" r-c 2>/dev/null); git init -q "$c/inner"; echo x >"$c/inner/f"
  refuses "remove: stops at a workspace grove rm cannot save" "inner has uncommitted changes" "$GROVE" remove "$repo"
  check "remove: keeps the golden image when a workspace stops it" test -e "$d/golden.asif"
  check "remove: stops at that workspace, before checking attachments" \
    bash -c "! '$GROVE' remove '$repo' 2>&1 | grep -q 'still lists'"
  rm -rf "$c/inner"
  # An attach from this boot that macOS has not confirmed may still attach an image.
  boot=$(sysctl -n kern.bootsessionuuid); mkdir -p "$d/pending/$boot"; : >"$d/pending/$boot/x"
  refuses "remove: refuses while an attach is not confirmed" "may still attach one of its images" "$GROVE" remove "$repo"
  check "remove: keeps the golden image while an attach is not confirmed" test -e "$d/golden.asif"
  rm "$d/pending/$boot/x"
  # Files written into a mount point while nothing was mounted there are kept.
  mkdir -p "$d/mnt/r-z"; echo x >"$d/mnt/r-z/stray"
  refuses "remove: keeps files written into a mount point" "holds files written" "$GROVE" remove "$repo"
  rm -rf "$d/mnt/r-z"
  # A running golden build holds .golden.lock; remove waits for it.
  lockf -k "$d/.golden.lock" sleep 4 & held=$!
  sleep 1; t0=$(date +%s)
  check "remove: removes the workspaces, golden image, and folder" "$GROVE" remove "$repo"
  check "remove: waits for a running golden build" test $(($(date +%s) - t0)) -ge 2
  wait "$held"
  check "remove: saved the uncommitted work to a ref" test "$(snapshots "$repo" r-a)" = 1
  check "remove: kept the changed env file" bash -c "grep -rq changed '$d/saved/r-b'"
  check "remove: deletes everything but saved/" test "$(ls -A "$d")" = saved
  check "remove: no worktree entries left" test "$(git -C "$repo" worktree list | wc -l | tr -d ' ')" = 1
  check "remove: ls shows a folder that holds only saved work" \
    bash -c "'$GROVE' ls | grep -F '${d##*/}' | grep -q 'no golden image'"

  # A repo deleted with a workspace still on disk.
  make_js_repo npm gone-app
  "$GROVE" golden "$g" >/dev/null 2>&1
  gd=$(dir_of gone-app); k=${gd##*/}
  w=$("$GROVE" new "$g" g-a 2>/dev/null)
  refuses "remove: sends a folder name back to its repo's path" "run grove remove $g" "$GROVE" remove "$k"
  cd "$T"; rm -rf "$g" # make_js_repo left the shell inside it
  check "remove: ls marks a repo that is gone" bash -c "'$GROVE' ls | grep -F '$k' | grep -q 'repo missing'"
  refuses "remove: refuses workspaces of a repo that is gone" "cannot save their uncommitted work" "$GROVE" remove "$k"
  check "remove: keeps a gone repo's workspace when it refuses" test -e "$gd/workspaces/g-a.asif"
  # Stands in for the reboot the message asks for: eject, wait until macOS
  # no longer lists the image, then delete it by hand.
  diskutil eject "$gd/mnt/g-a" >/dev/null
  for i in $(seq 20); do [[ $(hdiutil info) == *"$gd/workspaces/g-a.asif"* ]] || break; sleep 1; done
  chflags nouchg "$gd/workspaces"; rm "$gd/workspaces/g-a.asif"; chflags uchg "$gd/workspaces"
  check "remove: deletes the folder of a repo that is gone, and says so" \
    bash -c "'$GROVE' remove '$k' 2>&1 | grep -q 'removed 0 workspaces and the golden image'"
  check "remove: nothing is left of a repo that is gone" test ! -e "$gd"
  : "$w"
}
remove_case

# --- grove stopped the way an agent tool stops a command ---
# Each run starts in its own session, so a kill of its process group reaches
# grove and lockf and nothing else, as when a tool stops a command it started.
stop_case() {
  local repo="$T/src/stop-app" d pid out i real t0 sig
  make_js_repo npm stop-app
  git -C "$repo" push -q origin main
  real=$(command -v npm)
  mkdir -p "$T/slow-npm" "$T/slow-du"
  printf '#!/bin/sh\nsleep 8\nexec %s "$@"\n' "$real" >"$T/slow-npm/npm"
  # shellcheck disable=SC2016 # sh expands these when the shim runs
  printf '#!/bin/sh\nif [ "$1 $2" = "image attach" ]; then sleep 4; fi\nexec /usr/sbin/diskutil "$@"\n' >"$T/slow-du/diskutil"
  chmod +x "$T/slow-npm/npm" "$T/slow-du/diskutil"

  # kill -9 of grove new while it waits for the first golden build.
  PATH="$T/slow-npm:$PATH" perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV' "$GROVE" new "$repo" st-a >/dev/null 2>&1 &
  pid=$!
  sleep 3; kill -KILL -- "-$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  d=$(dir_of stop-app)
  out=$("$GROVE" new "$repo" st-a 2>&1 >/dev/null)
  check "stop: grove new succeeds after a kill -9 during its golden build" test -e "$d/mnt/st-a/stop-app/.git"
  check "stop: the retry waits for the killed run's golden build instead of building again" \
    bash -c "! grep -q 'golden image for' <<<'$out'"

  # TERM, and then INT, to grove new's process group while diskutil attaches.
  for sig in TERM INT; do
    # A script's & starts a command with INT ignored; a terminal does not.
    PATH="$T/slow-du:$PATH" perl -MPOSIX -e '$SIG{INT} = "DEFAULT"; POSIX::setsid(); exec @ARGV' \
      "$GROVE" new "$repo" "st-$sig" >/dev/null 2>&1 &
    pid=$!
    for i in $(seq 40); do [[ -n $(ls -A "$d/pending/"*/ 2>/dev/null) ]] && break; sleep 0.25; done
    t0=$(date +%s); kill "-$sig" -- "-$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
    check "stop: the stopped command returns at once after a $sig" test $(($(date +%s) - t0)) -lt 2
    check "stop: the repo lock is still held after a $sig" bash -c "! lockf -k -t 0 '$d/.lock' true"
    for i in $(seq 60); do [[ -e $d/mnt/st-$sig/stop-app/.git && -z $(ls -A "$d/pending/"*/ 2>/dev/null) ]] && break; sleep 0.5; done
    check "stop: grove new finishes an attach it got a $sig during" test -e "$d/mnt/st-$sig/stop-app/.git"
    check "stop: no attach is left unconfirmed after a $sig" bash -c "test -z \"\$(ls -A '$d'/pending/*/ 2>/dev/null)\""
    check "stop: the next grove new reopens it after a $sig" bash -c "test \"\$('$GROVE' new '$repo' st-$sig 2>/dev/null)\" = '$d/mnt/st-$sig/stop-app'"
  done
  "$GROVE" remove "$repo" >/dev/null 2>&1
}
stop_case

# --- a real pnpm monorepo: Storkie, 10 agents at once, during a refresh ---
if [[ -n $STORKIE_SRC ]]; then
  repo="$T/src/Storkie"
  [[ -d $repo ]] || git clone -q "$STORKIE_SRC" "$repo"
  free0=$(df -k "$T" | awk 'NR==2{print $4}')
  start=$(date +%s); "$GROVE" golden "$repo" >/dev/null; echo "info: Storkie golden build took $(($(date +%s) - start)) s"
  free1=$(df -k "$T" | awk 'NR==2{print $4}')
  echo "info: golden image used $(((free0 - free1) / 1024)) MB"
  "$GROVE" golden "$repo" >/dev/null 2>&1 & refresh=$! # a refresh runs during the creates
  start=$(date +%s)
  pids=()
  for i in $(seq 1 10); do "$GROVE" new "$repo" "swarm-$i" >/dev/null 2>&1 & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p" || fail "Storkie: a parallel grove new failed"; done
  echo "info: 10 parallel workspaces created and mounted in $(($(date +%s) - start)) s"
  wait "$refresh" || fail "Storkie: refresh during creates failed"
  free2=$(df -k "$T" | awk 'NR==2{print $4}')
  echo "info: 10 workspaces plus one refresh used $(((free1 - free2) / 1024)) MB"
  check "Storkie: 10 workspaces mounted at once" test "$("$GROVE" ls | grep -c mounted)" -ge 10
  for i in $(seq 1 10); do
    w="$(dir_of Storkie)/mnt/swarm-$i/Storkie"
    [[ -z $(git -C "$w" status --porcelain) ]] || fail "Storkie: swarm-$i not clean"
  done
  pass "Storkie: all 10 workspaces clean"
  w="$(dir_of Storkie)/mnt/swarm-7/Storkie"
  check "Storkie: core typecheck" bash -c "cd '$w' && pnpm --dir packages/core run typecheck >/dev/null 2>&1"
  check "Storkie: core tests" bash -c "cd '$w' && pnpm --dir packages/core run test >/dev/null 2>&1"
  check "Storkie: frozen install offline succeeds" bash -c "cd '$w' && pnpm install --frozen-lockfile --offline >/dev/null 2>&1"
  pids=()
  for i in $(seq 1 10); do "$GROVE" rm "$repo" "swarm-$i" >/dev/null 2>&1 & pids+=($!); done
  for p in "${pids[@]}"; do wait "$p" || fail "Storkie: a parallel grove rm failed"; done
  check "Storkie: all workspaces removed" test "$("$GROVE" ls | grep -c '^  ' || true)" = 0
  check "Storkie: no worktree entries left" test "$(git -C "$repo" worktree list | wc -l | tr -d ' ')" = 1
fi
echo "ALL PASS"
exit
}
