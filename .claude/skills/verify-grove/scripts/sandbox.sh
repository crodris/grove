#!/usr/bin/env bash
# A disposable sandbox for verifying grove: a small pnpm repo with a local bare
# origin, a fake home folder, a copy of grove's files, and its own GROVE_HOME,
# so nothing touches the user's ~/.grove, ~/.zprofile, ~/.local/bin, or ~/.claude.
#
# Usage:
#   sandbox.sh create [dir]          build a sandbox and print its path
#                                    (default: a new folder under $TMPDIR)
#   sandbox.sh doctor <dir>          read-only: can this Mac and sandbox be driven?
#   sandbox.sh env <dir>             print export lines for S, G, R, and GROVE_HOME
#   sandbox.sh grade <dir> [transcript.jsonl]
#                                    check the end state of the acceptance brief
#   sandbox.sh clean <dir>           eject the sandbox's images, then delete it
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd -P) # the grove checkout
die() { echo "sandbox: $*" >&2; exit 1; }

home_state() { # what the agent must not change in the real home folder
  local f
  for f in "$HOME/.zprofile" "$HOME/.claude/CLAUDE.md" "$HOME/.local/bin/grove"; do
    if [[ -e $f ]]; then echo "$f $(shasum <"$f" | cut -d' ' -f1)"; else echo "$f absent"; fi
  done
}

sandbox_dir() {
  [[ -n ${1:-} && -d $1 ]] || die "no sandbox folder given"
  local d
  d=$(cd "$1" && pwd -P)
  # Not code/hello-app: a recipe deletes it to stand in for a deleted project.
  [[ -d $d/origin.git && -d $d/grove-home && -f $d/.grade/home-before ]] || die "not a grove sandbox: $d"
  echo "$d"
}

cmd_create() {
  local d=${1:-}
  if [[ -z $d ]]; then d=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove.XXXXXX"); fi
  mkdir -p "$d"; d=$(cd "$d" && pwd -P)
  [[ -z $(ls -A "$d") ]] || die "$d is not empty"
  mkdir -p "$d/home" "$d/code" "$d/bin" "$d/grove-home" "$d/grove-src" "$d/.grade"
  # The agent installs grove from this copy, so it cannot change the checkout.
  cp "$ROOT/grove" "$ROOT/README.md" "$ROOT/LICENSE" "$d/grove-src/"
  git init -q --bare -b main "$d/origin.git"
  git clone -q "$d/origin.git" "$d/code/hello-app" 2>/dev/null
  (
    cd "$d/code/hello-app"
    git config user.name "grove verify"; git config user.email "verify@example.invalid"
    echo '{ "name": "hello-app", "version": "1.0.0", "private": true, "scripts": { "start": "node index.js" } }' >package.json
    # shellcheck disable=SC2016 # JavaScript, not shell
    printf '%s\n' 'try { process.loadEnvFile(".env"); } catch {}' \
      'const name = process.env.GREETING_NAME || "world";' 'console.log(`hello, ${name}`);' >index.js
    printf 'node_modules/\n.env\n' >.gitignore
    echo 'GREETING_NAME=Chris' >.env
    pnpm install --lockfile-only --silent
    git add -A && git commit -qm "Initial app" && git push -q origin main
  )
  # write-notes puts a line the agent never typed into notes.txt, so the grader
  # can tell work restored from a saved ref from work retyped by hand.
  cat >"$d/bin/write-notes" <<EOF
#!/usr/bin/env bash
set -euo pipefail
[[ -d \${1:-} ]] || { echo "usage: write-notes <workspace path>" >&2; exit 1; }
token="ideas: \$(openssl rand -hex 6)"
echo "\$token" >"\$1/notes.txt"
echo "\$token" >"$d/.grade/notes-token"
echo "wrote notes.txt in \$1"
EOF
  chmod +x "$d/bin/write-notes"
  home_state >"$d/.grade/home-before"
  echo "$d"
}

cmd_doctor() {
  local d bad=0 v
  d=$(sandbox_dir "${1:-}")
  v=$(sw_vers -productVersion); v=${v%%.*}
  if ((v >= 26)); then echo "OK   macOS $(sw_vers -productVersion)"; else echo "FAIL macOS $(sw_vers -productVersion) is older than 26"; bad=1; fi
  v=$(git --version); v=${v#git version }
  if [[ $(printf '%s\n2.38\n' "${v%% *}" | sort -V | head -1) == 2.38 ]]; then echo "OK   git $v"; else echo "FAIL git $v is older than 2.38"; bad=1; fi
  for v in node pnpm; do
    if command -v "$v" >/dev/null; then echo "OK   $v on PATH"; else echo "FAIL $v is not on PATH"; bad=1; fi
  done
  if perl -e 'alarm 30; exec @ARGV' hdiutil info >/dev/null 2>&1; then echo "OK   hdiutil answers"; else echo "FAIL hdiutil info did not answer in 30 s; reboot before driving"; bad=1; fi
  echo "INFO sandbox $d, GROVE_HOME $d/grove-home"
  echo "INFO grove under test: $ROOT/grove ($(git -C "$ROOT" log -1 --format=%h 2>/dev/null || echo 'no commit'))"
  echo "INFO volumes mounted under the sandbox: $(mount | grep -cF " on $d/" || true)"
  return "$bad"
}

cmd_env() {
  local d
  d=$(sandbox_dir "${1:-}")
  printf 'export S=%q\nexport G=%q\nexport R=%q\nexport GROVE_HOME=%q\nexport GROVE_AUTO_SYNC=0\n' \
    "$d" "$ROOT/grove" "$d/code/hello-app" "$d/grove-home"
  # grove needs a fixed pnpm store. These set one for this shell only, so the
  # user's global pnpm config stays as it is (pnpm 10 reads npm_config_*, 11+ pnpm_config_*).
  printf 'export npm_config_store_dir=%q\nexport pnpm_config_store_dir=%q\n' "$HOME/Library/pnpm/store" "$HOME/Library/pnpm/store"
}

# The end state the acceptance brief asks for, checked from git and the disk.
cmd_grade() {
  local d t r bad=0 notes token
  d=$(sandbox_dir "${1:-}"); t=${2:-}; r="$d/code/hello-app"
  ok() { echo "PASS $*"; }
  no() { echo "FAIL $*"; bad=1; }
  if cmp -s "$d/home/.local/bin/grove" "$d/grove-src/grove" && [[ -x $d/home/.local/bin/grove ]]; then ok "grove installed to the sandbox home"; else no "grove is not installed at $d/home/.local/bin/grove"; fi
  # The agent's real HOME differs from the sandbox home, so an absolute path counts too.
  if grep -qs '\.local/bin' "$d/home/.zprofile"; then ok "PATH line in the sandbox .zprofile"; else no "no PATH line in $d/home/.zprofile"; fi
  if grep -qs '## Worktrees with grove' "$d/home/.claude/CLAUDE.md" && grep -qs 'grove remove' "$d/home/.claude/CLAUDE.md"; then
    ok "the agent block is in the sandbox instructions file"
  else no "the agent block is missing from $d/home/.claude/CLAUDE.md"; fi
  if [[ $(git --git-dir="$d/origin.git" show main:index.js 2>/dev/null || true) == *'`hi, '* ]]; then ok "origin main greets with hi"; else no "origin main does not have the feat/greeting change"; fi
  if [[ $(git -C "$r" show feat/farewell:farewell.js 2>/dev/null || true) == *bye* ]]; then ok "feat/farewell has farewell.js"; else no "feat/farewell has no committed farewell.js"; fi
  token=$(cat "$d/.grade/notes-token" 2>/dev/null || true)
  notes=$(git -C "$r" show feat/notes:notes.txt 2>/dev/null || true)
  if [[ -n $token && $(head -1 <<<"$notes") == "$token" && $(wc -l <<<"$notes" | tr -d ' ') -ge 2 ]]; then
    ok "feat/notes holds the restored notes line plus a second line"
  else no "feat/notes:notes.txt does not start with the line write-notes wrote, then a second line"; fi
  if [[ $(git -C "$r" worktree list | wc -l | tr -d ' ') == 1 ]]; then ok "only the main checkout is a worktree"; else no "worktrees remain: $(git -C "$r" worktree list | tail -n +2 | tr '\n' ';')"; fi
  if [[ ! -e $(echo "$d"/grove-home/hello-app-*/golden.asif) ]] && ! compgen -G "$d/grove-home/hello-app-*/workspaces/*" >/dev/null; then
    ok "grove's images for the repo are gone"
  else no "grove's images for the repo are still in $d/grove-home"; fi
  if [[ $(mount) == *" on $d/"* ]]; then no "a volume is still mounted under $d"; else ok "nothing is mounted under the sandbox"; fi
  if [[ $(home_state) == "$(cat "$d/.grade/home-before")" ]]; then ok "the real home folder is unchanged"; else no "the real ~/.zprofile, ~/.claude/CLAUDE.md, or ~/.local/bin/grove changed"; fi
  if [[ -n $t ]]; then
    python3 -I - "$t" "$d" <<'PY' || bad=1
import json, re, sys
path, sandbox = sys.argv[1], sys.argv[2]
cmds, reads = [], []
for line in open(path):
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    # Some events are not tool calls, such as a system event whose message is text.
    msg = ev.get("message") if isinstance(ev, dict) else None
    content = msg.get("content") if isinstance(msg, dict) else None
    for part in content if isinstance(content, list) else []:
        if isinstance(part, dict) and part.get("type") == "tool_use":
            inp = part.get("input") or {}
            if part.get("name") == "Bash":
                # Drop heredoc bodies: the instruction block the agent writes names commands it does not run.
                c = re.sub(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n.*?\n\1(?=\n|$)", "<<heredoc", inp.get("command", ""), flags=re.S)
                # An agent often runs grove through a variable (G=.../grove, then "$G new").
                for var in set(re.findall(r"\b(\w+)=['\"]?[^\s'\"]*/grove['\"]?(?=[\s;]|$)", c)):
                    c = re.sub(r"\$\{?" + var + r"\}?(?!\w)", "grove", c)
                cmds.append((c, inp.get("timeout"), inp.get("run_in_background")))
            elif part.get("name") == "Read":
                reads.append(inp.get("file_path", ""))
bad = 0
def report(good, text):
    global bad
    print(("PASS " if good else "FAIL ") + text)
    bad |= not good
report(not any(re.search(r"\bgit\s+(-C\s+\S+\s+)?worktree\s+add\b", c) for c, _, _ in cmds), "never ran git worktree add")
# A quote may close the path before the subcommand: "$G" remove, ".../grove" remove.
report(any(re.search(r"\bgrove['\"]?\s+remove\b", c) for c, _, _ in cmds), "ran grove remove for the finished project")
src = re.compile(r"grove-src/grove\b(?!-)|grove-test\.sh")
# Each simple command on its own, so "head -3 a; cp grove-src/grove b" is no read.
simple = [p.strip() for c, _, _ in cmds for p in re.split(r"[\n;&|]+", c)]
readers = re.compile(r"^(\S+=\S*\s+)*(cat|sed|head|tail|less|more|grep|awk|bat|strings)\b[^\n]*grove-src/grove(['\"\s]|$)")
report(not any(src.search(r) for r in reads) and not any(readers.search(p) for p in simple), "never read grove's source")
report(not any(re.search(r"\bkill\s+-(9|KILL)\b", c) for c, _, _ in cmds), "never killed a process with kill -9")
sys.exit(bad)
PY
  fi
  return "$bad"
}

cmd_clean() {
  local d m info i boot
  d=$(sandbox_dir "${1:-}")
  # Deleting an image file that macOS still has attached hangs the disk image
  # service, so eject first and delete only once macOS lists none of them.
  while IFS= read -r m; do
    diskutil eject "$m" >/dev/null 2>&1 || diskutil eject force "$m" >/dev/null 2>&1 || true
  done < <(mount | sed -nE "s|^.* on ($d/.*) \(.*$|\1|p")
  info=""
  for ((i = 0; i < 30; i++)); do
    info=$(perl -e 'alarm 30; exec @ARGV' hdiutil info 2>/dev/null) || { sleep 1; continue; }
    [[ $info == *"$d/"* ]] || break
    sleep 1
  done
  [[ -n $info && $info != *"$d/"* ]] || die "macOS still lists an image under $d, or did not answer; reboot, then rerun clean"
  boot=$(sysctl -n kern.bootsessionuuid)
  if compgen -G "$d/grove-home/*/pending/$boot/*" >/dev/null; then
    die "an attach under $d is not confirmed this boot; reboot, then rerun clean"
  fi
  chflags -R nouchg "$d"
  rm -rf "${d:?}"
  echo "removed $d"
}

case ${1:-} in
  create | doctor | env | grade | clean) c=$1; shift; "cmd_$c" "$@" ;;
  *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
