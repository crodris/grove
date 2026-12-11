#!/usr/bin/env bash
# Disposable sandbox harness for verifying Grove v2 (Slice 1 + Slice 2) on macOS & Linux.
#
# Creates a plain-directory sandbox with fake HOME + GROVE_HOME, freshly built
# `grove` and `git-grove` binaries, an offline `pnpm` stub that logs every
# invocation, and a pnpm monorepo fixture with `.env.local`, `.env.prod.local`,
# `apps/web/.env.local`, `.claude/settings.local.json`, `.grove.toml`, Next.js/Vite
# configs, Husky v9 (`core.hooksPath = .husky/_`), both untrusted fork PR variants
# (`origin/pr/99` and plain local branch `pr-100-plain` from `refs/pull/100/head`),
# and simulated cross-harness worktrees (`t3`, `claude`, `codex`, `fathom`, `manual`)
# including `prisma/dev.db` and modified `.claude/settings.local.json`.
#
# Usage:
#   sandbox.sh setup [dir]          build binaries + create a sandbox and print its path
#   sandbox.sh create [dir]         alias for setup
#   sandbox.sh env <dir>            print export lines for S, G, GG, R, HOME, GROVE_HOME, PATH
#   sandbox.sh doctor [dir]         verify toolchain, binaries, and Slice 1+2 smoke check
#   sandbox.sh drive [evidence-dir] run all Slice 1+2 user journeys end to end, save durable
#                                   evidence outside the sandbox, and clean up the sandbox
#   sandbox.sh cleanup <dir>        delete a sandbox directory cleanly
#   sandbox.sh clean <dir>          alias for cleanup
#   sandbox.sh teardown <dir>       alias for cleanup
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../../.." && pwd -P)
die() { echo "sandbox: $*" >&2; exit 1; }

ensure_cargo_on_path() {
  if ! command -v cargo >/dev/null 2>&1 && [[ -x "${HOME:-}/.cargo/bin/cargo" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
}

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

build_bins() {
  ensure_cargo_on_path
  command -v cargo >/dev/null 2>&1 || die "cargo is not on PATH"
  (cd "$ROOT" && cargo build --bins --quiet --target-dir "$TARGET_DIR")
  [[ -x "$TARGET_DIR/debug/grove" ]] || die "missing built binary: $TARGET_DIR/debug/grove"
  [[ -x "$TARGET_DIR/debug/git-grove" ]] || die "missing built binary: $TARGET_DIR/debug/git-grove"
}

sandbox_dir() {
  [[ -n ${1:-} && -d $1 ]] || die "no sandbox folder given"
  local d
  d=$(cd "$1" && pwd -P)
  [[ -f $d/.grove-sandbox-marker ]] && grep -qx 'grove-verify-sandbox-v2' "$d/.grove-sandbox-marker" || die "not a grove v2 sandbox (missing ownership marker): $d"
  [[ -d $d/origin.git && -d $d/grove-home && -d $d/home ]] || die "not a grove v2 sandbox: $d"
  echo "$d"
}

file_mode_octal() {
  local target=$1
  if stat -f '%Lp' "$target" >/dev/null 2>&1; then
    stat -f '%Lp' "$target"
  else
    stat -c '%a' "$target"
  fi
}

file_mtime_ns() {
  local target=$1
  python3 - "$target" <<'EOF'
import os, sys
print(os.stat(sys.argv[1]).st_mtime_ns)
EOF
}

git_clean() {
  env \
    -u GIT_DIR \
    -u GIT_WORK_TREE \
    -u GIT_INDEX_FILE \
    -u GIT_OBJECT_DIRECTORY \
    -u GIT_ALTERNATE_OBJECT_DIRECTORIES \
    -u GIT_COMMON_DIR \
    -u GIT_NAMESPACE \
    -u GIT_SUPER_PREFIX \
    -u GIT_PREFIX \
    -u T3_WORKTREES_DIR \
    GIT_CONFIG_GLOBAL=/dev/null \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_AUTHOR_NAME="Grove Verify" \
    GIT_AUTHOR_EMAIL="verify@example.invalid" \
    GIT_COMMITTER_NAME="Grove Verify" \
    GIT_COMMITTER_EMAIL="verify@example.invalid" \
    GIT_TERMINAL_PROMPT=0 \
    git "$@"
}

create_fork_pr_ref() {
  local d=$1 clone_name=$2 marker_file=$3 remote_ref=$4
  git_clean clone -q "$d/origin.git" "$d/$clone_name" 2>/dev/null
  (
    cd "$d/$clone_name"
    git_clean config user.name "Fork Author"
    git_clean config user.email "fork@example.invalid"
    git_clean config commit.gpgsign false
    cat > package.json <<'EOF'
{
  "name": "acme-app",
  "private": true,
  "packageManager": "pnpm@9.15.0",
  "scripts": {
    "postinstall": "echo SHOULD_NEVER_RUN"
  }
}
EOF
    cat > .grove.toml <<'EOF'
version = 1

[ports.vars]
PORT = 49000
VITE_PORT = 50000
EOF
    printf 'fork change (%s)\n' "$clone_name" > "$marker_file"
    git_clean add package.json .grove.toml "$marker_file"
    git_clean commit -qm "Untrusted fork PR ($clone_name)"
    git_clean push -q origin "HEAD:$remote_ref"
  )
  rm -rf "${d:?}/$clone_name"
}

add_merged_harness_worktree() {
  local repo=$1 wt_path=$2 branch=$3 file=$4
  mkdir -p "$(dirname "$wt_path")"
  git_clean -C "$repo" worktree add -q -b "$branch" "$wt_path" main
  printf 'work from %s\n' "$branch" > "$wt_path/$file"
  git_clean -C "$wt_path" add "$file"
  git_clean -C "$wt_path" commit -qm "Commit from $branch"
  git_clean -C "$repo" merge -q --no-ff "$branch" -m "Merge $branch"
}

setup_sandbox_into() {
  local d=$1
  build_bins
  d=$(cd "$d" && pwd -P)
  [[ -z $(ls -A "$d") ]] || die "$d is not empty"

  printf 'grove-verify-sandbox-v2\n' > "$d/.grove-sandbox-marker"
  mkdir -p "$d/home" "$d/code" "$d/bin" "$d/grove-home"
  chmod 700 "$d/home" "$d/grove-home"
  cp "$TARGET_DIR/debug/grove" "$d/bin/grove"
  cp "$TARGET_DIR/debug/git-grove" "$d/bin/git-grove"
  chmod +x "$d/bin/grove" "$d/bin/git-grove"

  # Offline pnpm stub that logs invocations and creates node_modules/.pnpm-stub
  cat > "$d/bin/pnpm" <<EOF
#!/usr/bin/env sh
set -eu
printf '%s | %s\n' "\$(pwd -P)" "\$*" >> "$d/pnpm-invocations.log"
mkdir -p node_modules
printf 'hydrated\n' > node_modules/.pnpm-stub
exit 0
EOF
  chmod +x "$d/bin/pnpm"

  git_clean init -q --bare -b main "$d/origin.git"
  git_clean clone -q "$d/origin.git" "$d/code/acme-app" 2>/dev/null

  (
    cd "$d/code/acme-app"
    git_clean config user.name "Grove Verify"
    git_clean config user.email "verify@example.invalid"
    git_clean config commit.gpgsign false

    cat > .gitignore <<'EOF'
node_modules/
.env*
!.env.example
.husky/_
prisma/dev.db
.claude/settings.local.json
EOF

    cat > package.json <<'EOF'
{
  "name": "acme-app",
  "private": true,
  "packageManager": "pnpm@9.15.0"
}
EOF

    cat > pnpm-workspace.yaml <<'EOF'
packages:
  - "apps/*"
EOF

    cat > pnpm-lock.yaml <<'EOF'
lockfileVersion: '9.0'
importers:
  .:
    dependencies: {}
  apps/web:
    dependencies: {}
EOF

    mkdir -p apps/web scripts
    cat > apps/web/package.json <<'EOF'
{
  "name": "@acme/web",
  "private": true,
  "version": "0.1.0"
}
EOF
    printf "export const appVersion = 'v1';\n" > apps/web/index.ts

    # Real HTTP server simulators for Next.js (process.env.PORT) and Vite (--port --strictPort)
    cat > scripts/dev-server.py <<'EOF'
import http.server
import json
import os
import socketserver
import sys


class StrictTCPServer(socketserver.TCPServer):
    allow_reuse_address = False


def parse_args():
    mode = sys.argv[1]
    port = None
    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == "--port" and i + 1 < len(sys.argv):
            port = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == "--strictPort":
            i += 1
        else:
            i += 1
    if mode == "next":
        port = int(os.environ["PORT"])
    elif mode == "vite":
        if port is None:
            raise SystemExit("vite mode requires --port")
    else:
        raise SystemExit(f"unknown mode: {mode}")
    return mode, port


mode, port = parse_args()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "server": mode,
            "port": port,
            "slot": os.environ.get("GROVE_SLOT"),
            "cwd": os.getcwd(),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


with StrictTCPServer(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
EOF

    printf 'export default { reactStrictMode: true };\n' > next.config.mjs
    printf 'export default { server: { strictPort: true } };\n' > vite.config.ts
    printf 'PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=replace-me\n' > .env.example

    cat > .grove.toml <<'EOF'
version = 1

[ports.vars]
PORT = 43000
VITE_PORT = 44000

[ports.files.".env.local"]
PORT = "{{PORT}}"
APP_URL = "http://localhost:{{PORT}}"

[ports.files."apps/web/.env.local"]
VITE_PORT = "{{VITE_PORT}}"
VITE_API_URL = "http://localhost:{{PORT}}"
EOF

    git_clean add -A
    git_clean commit -qm "Initial pnpm monorepo fixture"
    git_clean push -q origin main

    # Gitignored local env files (including blocked .env.prod.local) and primary Claude settings
    printf 'PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=sandbox-dev-secret\n' > .env.local
    printf 'PROD_DB_URL=postgres://sandbox-prod-secret\n' > .env.prod.local
    printf 'VITE_PORT=44000\nVITE_API_URL=http://localhost:43000\nWEB_SECRET=sandbox-web-secret\n' > apps/web/.env.local
    mkdir -p .claude
    printf '{"permissions":{"allow":["Bash(pnpm test)"]}}\n' > .claude/settings.local.json

    # Husky v9 core.hooksPath = .husky/_
    mkdir -p .husky/_
    cat > .husky/_/post-checkout <<'EOF'
#!/bin/sh
# husky v9 post-checkout hook
exit 0
EOF
    chmod +x .husky/_/post-checkout
    git_clean config core.hooksPath .husky/_
  )

  # Untrusted fork PR variant 1: remote PR ref origin/pr/99
  create_fork_pr_ref "$d" "fork-pr-99" "fork99.txt" "refs/pull/99/head"
  git_clean -C "$d/code/acme-app" fetch -q origin "+refs/pull/99/head:refs/remotes/origin/pr/99"

  # Untrusted fork PR variant 2: plain local branch fetched directly from refs/pull/100/head
  create_fork_pr_ref "$d" "fork-pr-100" "fork100.txt" "refs/pull/100/head"
  git_clean -C "$d/code/acme-app" fetch -q origin "refs/pull/100/head:refs/heads/pr-100-plain"

  # Slice 2 fixtures: simulated cross-harness worktrees on merged branches,
  # modified .claude/settings.local.json (Bucket 3), and ignored prisma/dev.db (Bucket 4)
  add_merged_harness_worktree "$d/code/acme-app" "$d/home/.t3/worktrees/acme-t3" "feat/t3-merged" "t3.txt"
  add_merged_harness_worktree "$d/code/acme-app" "$d/code/.claude/worktrees/acme-claude" "feat/claude-merged" "claude.txt"
  add_merged_harness_worktree "$d/code/acme-app" "$d/home/.codex/worktrees/acme-codex" "feat/codex-merged" "codex.txt"
  add_merged_harness_worktree "$d/code/acme-app" "$d/code/.fathom/acme-fathom" "feat/fathom-merged" "fathom.txt"
  add_merged_harness_worktree "$d/code/acme-app" "$d/code/.fathom/acme-prisma" "feat/prisma-merged" "prisma-note.txt"
  add_merged_harness_worktree "$d/code/acme-app" "$d/code/acme-manual" "feat/manual-merged" "manual.txt"
  git_clean -C "$d/code/acme-app" push -q origin main

  # Bucket 3 auto-archivable modified Claude local settings inside acme-claude
  mkdir -p "$d/code/.claude/worktrees/acme-claude/.claude"
  printf '{"permissions":{"allow":["Bash(pnpm test)","Bash(cargo test)"]}}\n' \
    > "$d/code/.claude/worktrees/acme-claude/.claude/settings.local.json"

  # Bucket 4 protected ignored SQLite database inside acme-prisma
  mkdir -p "$d/code/.fathom/acme-prisma/prisma"
  printf 'SQLite format 3\nfixture-prisma-db\n' > "$d/code/.fathom/acme-prisma/prisma/dev.db"
}

cmd_setup() {
  local d=${1:-}
  if [[ -z $d ]]; then
    d=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove.XXXXXX")
  else
    mkdir -p "$d"
  fi
  d=$(cd "$d" && pwd -P)
  setup_sandbox_into "$d"
  echo "$d"
}

cmd_env() {
  local d
  d=$(sandbox_dir "${1:-}")
  printf 'unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE GIT_SUPER_PREFIX GIT_PREFIX T3_WORKTREES_DIR\n'
  printf 'export S=%q\n' "$d"
  printf 'export G=%q\n' "$d/bin/grove"
  printf 'export GG=%q\n' "$d/bin/git-grove"
  printf 'export R=%q\n' "$d/code/acme-app"
  printf 'export HOME=%q\n' "$d/home"
  printf 'export GROVE_HOME=%q\n' "$d/grove-home"
  printf 'export GIT_CONFIG_GLOBAL=/dev/null\n'
  printf 'export GIT_CONFIG_NOSYSTEM=1\n'
  printf 'export PATH=%q:"$PATH"\n' "$d/bin"
}

check_git_version() {
  local raw ver major minor
  raw=$(git --version)
  ver=${raw#git version }
  ver=${ver%% *}
  major=${ver%%.*}
  minor=${ver#*.}
  minor=${minor%%.*}
  if (( major > 2 || (major == 2 && minor >= 38) )); then
    echo "OK   git $ver (>= 2.38)"
    return 0
  else
    echo "FAIL git $ver is older than 2.38"
    return 1
  fi
}

DOCTOR_TEMP_DIR=""

cmd_doctor() {
  local bad=0 d="" temp_created=0 scan_out="" ls_out=""
  ensure_cargo_on_path

  check_git_version || bad=1

  for tool in cargo rustc python3; do
    if command -v "$tool" >/dev/null 2>&1; then
      echo "OK   $tool on PATH ($(command -v "$tool"))"
    else
      echo "FAIL $tool is not on PATH"
      bad=1
    fi
  done

  if [[ -n ${1:-} ]]; then
    d=$(sandbox_dir "$1")
  else
    DOCTOR_TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove.XXXXXX")
    DOCTOR_TEMP_DIR=$(cd "$DOCTOR_TEMP_DIR" && pwd -P)
    temp_created=1
    trap '[[ -n "${DOCTOR_TEMP_DIR:-}" && -d "$DOCTOR_TEMP_DIR" ]] && rm -rf "${DOCTOR_TEMP_DIR:?}"' EXIT
    setup_sandbox_into "$DOCTOR_TEMP_DIR"
    d="$DOCTOR_TEMP_DIR"
  fi

  if "$d/bin/grove" --grove-v2 --version >/dev/null 2>&1; then
    echo "OK   grove binary ($("$d/bin/grove" --grove-v2 --version))"
  else
    echo "FAIL grove --grove-v2 --version failed"
    bad=1
  fi

  if "$d/bin/git-grove" --grove-v2 --version >/dev/null 2>&1; then
    echo "OK   git-grove binary ($("$d/bin/git-grove" --grove-v2 --version))"
  else
    echo "FAIL git-grove --grove-v2 --version failed"
    bad=1
  fi

  if (( temp_created == 1 && bad == 0 )); then
    # Self-contained Slice 1 + Slice 2 smoke check inside the disposable sandbox
    if (
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
        HOME="$d/home" GROVE_HOME="$d/grove-home" GROVE_DISABLE_BG_SYNC=1 PATH="$d/bin:$PATH" \
        GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$d/bin/grove" init --yes >/dev/null
    ); then
      echo "OK   grove init --yes in sandbox"
    else
      echo "FAIL grove init --yes failed in sandbox"
      bad=1
    fi

    if scan_out=$(
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
        HOME="$d/home" GROVE_HOME="$d/grove-home" GROVE_DISABLE_BG_SYNC=1 PATH="$d/bin:$PATH" \
        GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$d/bin/grove" doctor --scan 2>&1
    ); then
      if [[ "$scan_out" == *".husky/_"* && "$scan_out" == *".env.prod.local"* && "$scan_out" == *"BLOCKED"* && "$scan_out" == *"{{VITE_PORT}}"* ]]; then
        echo "OK   grove doctor --scan detects Husky, Vite {{VITE_PORT}}, and BLOCKED .env.prod.local"
      else
        echo "FAIL grove doctor --scan output missing expected diagnostics"
        bad=1
      fi
    else
      echo "FAIL grove doctor --scan failed in sandbox"
      bad=1
    fi

    if ls_out=$(
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
        HOME="$d/home" GROVE_HOME="$d/grove-home" GROVE_DISABLE_BG_SYNC=1 PATH="$d/bin:$PATH" \
        GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$d/bin/grove" ls --json 2>&1
    ); then
      if [[ "$ls_out" == *'"origin": "t3"'* && "$ls_out" == *'"origin": "claude"'* && "$ls_out" == *'"origin": "codex"'* && "$ls_out" == *'"origin": "fathom"'* ]]; then
        echo "OK   grove ls --json classifies t3, claude, codex, and fathom worktrees"
      else
        echo "FAIL grove ls --json missing expected cross-harness origins"
        bad=1
      fi
    else
      echo "FAIL grove ls --json failed in sandbox"
      bad=1
    fi

    if (
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
        HOME="$d/home" GROVE_HOME="$d/grove-home" GROVE_DISABLE_BG_SYNC=1 PATH="$d/bin:$PATH" \
        GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$d/bin/grove" uninstall >/dev/null
    ); then
      echo "OK   grove uninstall clean teardown in sandbox"
    else
      echo "FAIL grove uninstall failed in sandbox"
      bad=1
    fi
  else
    echo "INFO sandbox $d (HOME=$d/home, GROVE_HOME=$d/grove-home)"
  fi

  echo "INFO checkout $ROOT ($(git -C "$ROOT" log -1 --format=%h 2>/dev/null || echo 'no commit'))"

  if (( temp_created == 1 )); then
    rm -rf "${DOCTOR_TEMP_DIR:?}"
    DOCTOR_TEMP_DIR=""
    trap - EXIT
    echo "OK   disposable sandbox cleaned up"
  fi

  return "$bad"
}

DRIVE_SANDBOX_DIR=""
DRIVE_PIDS=()

drive_cleanup_trap() {
  local pid
  for pid in "${DRIVE_PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  DRIVE_PIDS=()
  if [[ -n "${DRIVE_SANDBOX_DIR:-}" && -d "$DRIVE_SANDBOX_DIR" ]]; then
    chmod -R u+w "$DRIVE_SANDBOX_DIR" 2>/dev/null || true
    rm -rf "${DRIVE_SANDBOX_DIR:?}"
    DRIVE_SANDBOX_DIR=""
  fi
}

wait_http_json() {
  local port=$1 out_file=$2
  python3 - "$port" "$out_file" <<'EOF'
import sys, time, urllib.request
port = int(sys.argv[1])
out_file = sys.argv[2]
deadline = time.time() + 10.0
last_err = None
while time.time() < deadline:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1.0) as resp:
            if resp.status == 200:
                body = resp.read().decode("utf-8")
                with open(out_file, "w", encoding="utf-8") as f:
                    f.write(body)
                sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(0.1)
sys.stderr.write(f"timed out waiting for http://127.0.0.1:{port}/: {last_err}\n")
sys.exit(1)
EOF
}

cmd_drive() {
  local ev_dir=${1:-}
  local run_id commit_sha
  run_id="$(date -u +%Y%m%dT%H%M%SZ)-$$"
  if [[ -z "$ev_dir" ]]; then
    # `mktemp -d` creates a fresh 0700 directory, so another local user cannot pre-create or
    # symlink a predictable evidence path in a shared temp dir.
    ev_dir=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove-evidence.XXXXXX")
  fi
  mkdir -p "$ev_dir"
  ev_dir=$(cd "$ev_dir" && pwd -P)
  if [[ -e "$ev_dir/report.md" || -e "$ev_dir/transcript.log" ]]; then
    die "evidence directory already contains a prior run: $ev_dir"
  fi

  local report="$ev_dir/report.md"
  local transcript="$ev_dir/transcript.log"
  : > "$transcript"
  commit_sha=$(git -C "$ROOT" log -1 --format=%h 2>/dev/null || echo "unknown")

  trap drive_cleanup_trap EXIT

  DRIVE_SANDBOX_DIR=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove.XXXXXX")
  DRIVE_SANDBOX_DIR=$(cd "$DRIVE_SANDBOX_DIR" && pwd -P)
  setup_sandbox_into "$DRIVE_SANDBOX_DIR"
  local S="$DRIVE_SANDBOX_DIR"
  local G="$S/bin/grove"
  local GG="$S/bin/git-grove"
  local R="$S/code/acme-app"
  local SANDBOX_HOME="$S/home"
  local SANDBOX_GROVE_HOME="$S/grove-home"
  local SANDBOX_PATH="$S/bin:$PATH"

  run_in() {
    local cwd=$1 label=$2
    shift 2
    local out_file="$ev_dir/${label}.stdout"
    local err_file="$ev_dir/${label}.stderr"
    local rc=0
    printf '=== [%s] (%s) %s ===\n' "$label" "$cwd" "$*" >> "$transcript"
    (
      cd "$cwd" || exit 1
      env \
        -u GIT_DIR \
        -u GIT_WORK_TREE \
        -u GIT_INDEX_FILE \
        -u GIT_OBJECT_DIRECTORY \
        -u GIT_ALTERNATE_OBJECT_DIRECTORIES \
        -u GIT_COMMON_DIR \
        -u GIT_NAMESPACE \
        -u GIT_SUPER_PREFIX \
        -u GIT_PREFIX \
        -u T3_WORKTREES_DIR \
        HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" GROVE_DISABLE_BG_SYNC=1 PATH="$SANDBOX_PATH" \
        GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$@"
    ) >"$out_file" 2>"$err_file" || rc=$?
    printf 'exit=%d\n' "$rc" >> "$transcript"
    if [[ -s "$out_file" ]]; then
      sed 's/^/  stdout: /' "$out_file" >> "$transcript"
    fi
    if [[ -s "$err_file" ]]; then
      sed 's/^/  stderr: /' "$err_file" >> "$transcript"
    fi
    return "$rc"
  }

  # 1. Doctor check on the sandbox
  cmd_doctor "$S" > "$ev_dir/00-doctor-sandbox.txt" 2>&1

  # 2. Enrollment and read-only doctor --scan (enrollment-and-doctor)
  run_in "$R" "01-init" "$G" init --yes
  [[ -f "$R/.git/grove/id" ]] || die "grove/id missing after init"
  [[ "$(file_mode_octal "$R/.git/grove/id")" == "600" ]] || die "grove/id mode is not 0600"
  [[ -x "$SANDBOX_GROVE_HOME/bin/grove" ]] || die "launcher missing after init"
  [[ -f "$SANDBOX_HOME/.claude/settings.json" ]] || die "settings.json missing after init"
  [[ -f "$SANDBOX_HOME/.claude/skills/grove/SKILL.md" ]] || die "SKILL.md missing after init"

  run_in "$R" "02-doctor-scan" "$G" doctor --scan
  grep -q '\.husky/_' "$ev_dir/02-doctor-scan.stdout" || die "doctor --scan missed Husky"
  grep -q '{{VITE_PORT}}' "$ev_dir/02-doctor-scan.stdout" || die "doctor --scan missed Vite guidance"
  grep -q 'BLOCKED.*\.env\.prod\.local' "$ev_dir/02-doctor-scan.stdout" || die "doctor --scan missed BLOCKED .env.prod.local"
  ! grep -q 'sandbox-prod-secret' "$ev_dir/02-doctor-scan.stdout" || die "doctor --scan leaked prod secret"
  ! grep -q 'sandbox-dev-secret' "$ev_dir/02-doctor-scan.stdout" || die "doctor --scan leaked dev secret"

  # 3. Cross-harness read-only inventory (grove ls --json)
  run_in "$R" "03-ls-json" "$G" ls --json
  python3 - "$ev_dir/03-ls-json.stdout" <<'EOF'
import json, sys
data = json.load(open(sys.argv[1]))
by_branch = {w["branch"]: w["origin"] for w in data["worktrees"]}
expected = {
    "feat/t3-merged": "t3",
    "feat/claude-merged": "claude",
    "feat/codex-merged": "codex",
    "feat/fathom-merged": "fathom",
    "feat/prisma-merged": "fathom",
    "feat/manual-merged": "manual",
}
for br, orig in expected.items():
    assert by_branch.get(br) == orig, f"branch {br}: expected {orig}, got {by_branch.get(br)}"
EOF

  # 4. Trusted parallel worktrees & hydration (worktrees-and-hydration)
  run_in "$R" "04-new-wt-a" "$G" new wt-a
  [[ "$(wc -l < "$ev_dir/04-new-wt-a.stdout" | tr -d ' ')" == "1" ]] || die "grove new wt-a stdout had != 1 line"
  local wt_a
  wt_a=$(cat "$ev_dir/04-new-wt-a.stdout")
  [[ -d "$wt_a" ]] || die "wt_a missing: $wt_a"

  run_in "$R" "05-new-wt-b" "$G" new wt-b
  [[ "$(wc -l < "$ev_dir/05-new-wt-b.stdout" | tr -d ' ')" == "1" ]] || die "grove new wt-b stdout had != 1 line"
  local wt_b
  wt_b=$(cat "$ev_dir/05-new-wt-b.stdout")
  [[ -d "$wt_b" ]] || die "wt_b missing: $wt_b"

  git_clean -C "$R" worktree list --porcelain > "$ev_dir/06-worktree-list.txt"

  for wt in "$wt_a" "$wt_b"; do
    [[ ! -e "$wt/.env.prod.local" ]] || die ".env.prod.local leaked into $wt"
    [[ -f "$wt/.env.local" ]] || die ".env.local missing in $wt"
    [[ "$(file_mode_octal "$wt/.env.local")" == "600" ]] || die ".env.local not 0600 in $wt"
    [[ -f "$wt/apps/web/.env.local" ]] || die "apps/web/.env.local missing in $wt"
    [[ "$(file_mode_octal "$wt/apps/web/.env.local")" == "600" ]] || die "apps/web/.env.local not 0600 in $wt"
    [[ -f "$wt/node_modules/.pnpm-stub" ]] || die "pnpm hydration did not run in $wt"
  done

  run_in "$wt_a" "07-hydrate-wt-a" "$G" hydrate

  # 5. Ports & real parallel HTTP servers via grove run (ports-and-run)
  run_in "$wt_a" "08-ports-wt-a" "$GG" ports --json
  run_in "$wt_b" "09-ports-wt-b" "$GG" ports --json

  local port_a vite_a slot_a port_b vite_b slot_b
  read -r slot_a port_a vite_a < <(python3 - "$ev_dir/08-ports-wt-a.stdout" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(d["slot"], d["vars"]["PORT"], d["vars"]["VITE_PORT"])
EOF
  )
  read -r slot_b port_b vite_b < <(python3 - "$ev_dir/09-ports-wt-b.stdout" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(d["slot"], d["vars"]["PORT"], d["vars"]["VITE_PORT"])
EOF
  )
  [[ "$slot_a" != "$slot_b" ]] || die "wt-a and wt-b received identical slots"
  [[ "$port_a" != "$port_b" && "$vite_a" != "$vite_b" ]] || die "wt-a and wt-b received colliding ports"

  # Launch real Next.js-sim (wt-a, PORT env) and Vite-sim (wt-b, --port {{VITE_PORT}} --strictPort) concurrently
  (
    cd "$wt_a" || exit 1
    exec env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
      HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" GROVE_DISABLE_BG_SYNC=1 PATH="$SANDBOX_PATH" \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "$G" run -- python3 scripts/dev-server.py next
  ) >"$ev_dir/10-server-next.stdout" 2>"$ev_dir/10-server-next.stderr" &
  DRIVE_PIDS+=("$!")

  (
    cd "$wt_b" || exit 1
    exec env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX -u T3_WORKTREES_DIR \
      HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" GROVE_DISABLE_BG_SYNC=1 PATH="$SANDBOX_PATH" \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "$G" run -- python3 scripts/dev-server.py vite --port '{{VITE_PORT}}' --strictPort
  ) >"$ev_dir/11-server-vite.stdout" 2>"$ev_dir/11-server-vite.stderr" &
  DRIVE_PIDS+=("$!")

  wait_http_json "$port_a" "$ev_dir/12-http-next-wt-a.json"
  wait_http_json "$vite_b" "$ev_dir/13-http-vite-wt-b.json"

  python3 - "$ev_dir/12-http-next-wt-a.json" "$port_a" "$slot_a" "$ev_dir/13-http-vite-wt-b.json" "$vite_b" "$slot_b" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1]))
assert a["server"] == "next" and a["port"] == int(sys.argv[2]) and a["slot"] == sys.argv[3], a
b = json.load(open(sys.argv[4]))
assert b["server"] == "vite" and b["port"] == int(sys.argv[5]) and b["slot"] == sys.argv[6], b
EOF

  # Stop only the server PIDs this run started
  local pid
  for pid in "${DRIVE_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  DRIVE_PIDS=()

  # 6. Untrusted fork PR isolation (both variants: origin/pr/99 + plain local pr-100-plain)
  run_in "$R" "14-new-pr-99" "$G" new pr-99 origin/pr/99
  [[ "$(wc -l < "$ev_dir/14-new-pr-99.stdout" | tr -d ' ')" == "1" ]] || die "grove new pr-99 stdout had != 1 line"
  local wt_pr99
  wt_pr99=$(cat "$ev_dir/14-new-pr-99.stdout")
  [[ -d "$wt_pr99" ]] || die "wt_pr99 missing: $wt_pr99"

  run_in "$R" "17-new-pr-100-plain" "$G" new pr-100-plain
  [[ "$(wc -l < "$ev_dir/17-new-pr-100-plain.stdout" | tr -d ' ')" == "1" ]] || die "grove new pr-100-plain stdout had != 1 line"
  local wt_pr100
  wt_pr100=$(cat "$ev_dir/17-new-pr-100-plain.stdout")
  [[ -d "$wt_pr100" ]] || die "wt_pr100 missing: $wt_pr100"

  for wt_pr in "$wt_pr99" "$wt_pr100"; do
    [[ ! -e "$wt_pr/.env.prod.local" ]] || die ".env.prod.local leaked into untrusted PR $wt_pr"
    if [[ -f "$wt_pr/.env.local" ]]; then
      ! grep -q 'sandbox-dev-secret' "$wt_pr/.env.local" || die "secret leaked into untrusted PR .env.local"
    fi
    if [[ -f "$wt_pr/apps/web/.env.local" ]]; then
      ! grep -q 'sandbox-web-secret' "$wt_pr/apps/web/.env.local" || die "nested secret leaked into untrusted PR apps/web/.env.local"
    fi
    [[ ! -e "$wt_pr/node_modules/.pnpm-stub" ]] || die "pnpm executed inside untrusted PR $wt_pr"
  done

  run_in "$wt_pr99" "15-ports-pr-99" "$GG" ports --json
  run_in "$wt_pr100" "18-ports-pr-100-plain" "$GG" ports --json
  for pf in "$ev_dir/15-ports-pr-99.stdout" "$ev_dir/18-ports-pr-100-plain.stdout"; do
    python3 - "$pf" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
port = int(d["vars"]["PORT"])
vite = int(d["vars"]["VITE_PORT"])
assert 43000 <= port < 49000, f"expected baseline port range, got {port}"
assert 44000 <= vite < 50000, f"expected baseline vite range, got {vite}"
EOF
  done

  local pr_hydrate_rc=0
  run_in "$wt_pr99" "16-hydrate-pr-99-refused" "$G" hydrate || pr_hydrate_rc=$?
  [[ "$pr_hydrate_rc" -eq 10 ]] || die "manual grove hydrate on pr-99 exited $pr_hydrate_rc (expected 10)"

  pr_hydrate_rc=0
  run_in "$wt_pr100" "19-hydrate-pr-100-refused" "$G" hydrate || pr_hydrate_rc=$?
  [[ "$pr_hydrate_rc" -eq 10 ]] || die "manual grove hydrate on pr-100-plain exited $pr_hydrate_rc (expected 10)"

  # 7. Slice 2: Merge wt-a & wt-b, add ignored prisma/dev.db to wt-b, test sync --dry-run & sync --now
  printf 'wt-a change\n' > "$wt_a/wt-a.txt"
  git_clean -C "$wt_a" add wt-a.txt
  git_clean -C "$wt_a" commit -qm "Commit wt-a"
  git_clean -C "$R" merge -q --no-ff wt-a -m "Merge wt-a"

  printf 'wt-b change\n' > "$wt_b/wt-b.txt"
  git_clean -C "$wt_b" add wt-b.txt
  git_clean -C "$wt_b" commit -qm "Commit wt-b"
  git_clean -C "$R" merge -q --no-ff wt-b -m "Merge wt-b"
  git_clean -C "$R" push -q origin main

  mkdir -p "$wt_b/prisma"
  printf 'SQLite format 3\nwt-b-prisma-db-payload\n' > "$wt_b/prisma/dev.db"

  local dry_fetch_rc=0
  run_in "$R" "20-sync-dry-run-fetch-refused" "$G" sync --dry-run --fetch || dry_fetch_rc=$?
  [[ "$dry_fetch_rc" -eq 2 ]] || die "sync --dry-run --fetch exited $dry_fetch_rc (expected 2)"

  local idx_mtime_before idx_mtime_after
  idx_mtime_before=$(file_mtime_ns "$R/.git/index")
  chmod -R a-w "$SANDBOX_GROVE_HOME" "$R/.git"
  local dry_rc=0
  run_in "$R" "21-sync-dry-run" "$G" sync --dry-run --now || dry_rc=$?
  chmod -R u+w "$SANDBOX_GROVE_HOME" "$R/.git"
  [[ "$dry_rc" -eq 0 ]] || die "sync --dry-run --now failed under read-only .git/GROVE_HOME (rc=$dry_rc)"
  idx_mtime_after=$(file_mtime_ns "$R/.git/index")
  [[ "$idx_mtime_before" == "$idx_mtime_after" ]] || die "sync --dry-run modified .git/index mtime"
  grep -Fq "would remove: $wt_a" "$ev_dir/21-sync-dry-run.stdout" || die "dry-run did not preview removing wt-a"
  grep -Fq "$wt_b: kept:" "$ev_dir/21-sync-dry-run.stdout" || die "dry-run did not preview keeping wt-b"
  [[ -d "$wt_a" && -d "$S/code/.claude/worktrees/acme-claude" ]] || die "dry-run deleted worktrees"

  run_in "$R" "22-sync-now" "$G" sync --now
  [[ ! -e "$wt_a" ]] || die "sync --now failed to remove merged wt-a"
  [[ ! -e "$S/home/.t3/worktrees/acme-t3" ]] || die "sync --now failed to remove merged t3 worktree"
  [[ ! -e "$S/code/.claude/worktrees/acme-claude" ]] || die "sync --now failed to remove merged claude worktree"
  [[ ! -e "$S/home/.codex/worktrees/acme-codex" ]] || die "sync --now failed to remove merged codex worktree"
  [[ ! -e "$S/code/.fathom/acme-fathom" ]] || die "sync --now failed to remove merged fathom worktree"
  [[ -d "$wt_b" && -f "$wt_b/prisma/dev.db" ]] || die "sync --now must keep wt-b with prisma/dev.db"
  [[ -d "$S/code/.fathom/acme-prisma" && -f "$S/code/.fathom/acme-prisma/prisma/dev.db" ]] || die "sync --now must keep acme-prisma with prisma/dev.db"
  [[ -d "$S/code/acme-manual" ]] || die "sync --now must keep manual worktree without --include-manual"
  [[ -n "$(find "$SANDBOX_GROVE_HOME/saved" -path '*/files/.claude/settings.local.json' -print -quit)" ]] \
    || die "sync --now did not archive modified .claude/settings.local.json into GROVE_HOME/saved"

  # 8. Slice 2: grove rm safety refusal + dirty rescue + detached grove restore --apply + prune
  local rm_main_rc=0
  run_in "$R" "23-rm-main-refused" "$G" rm main --force || rm_main_rc=$?
  [[ "$rm_main_rc" -eq 3 ]] || die "grove rm main --force exited $rm_main_rc (expected 3)"

  printf "export const appVersion = 'v2-dirty';\n" > "$wt_b/apps/web/index.ts"
  printf 'important scratch note\n' > "$wt_b/scratch-notes.md"

  git_clean -C "$R" for-each-ref --format='%(refname) %(objectname)' > "$ev_dir/24-refs-before-rm.txt"
  run_in "$R" "24-rm-wt-b" "$G" rm wt-b
  [[ ! -e "$wt_b" ]] || die "grove rm wt-b did not remove wt-b"
  git_clean -C "$R" for-each-ref --format='%(refname) %(objectname)' > "$ev_dir/24-refs-after-rm.txt"
  diff -u "$ev_dir/24-refs-before-rm.txt" "$ev_dir/24-refs-after-rm.txt" >/dev/null \
    || die "grove rm polluted shared .git/refs"

  local snap_id
  snap_id=$(awk '/^Saved rescue snapshot: / { print $4; exit }' "$ev_dir/24-rm-wt-b.stdout")
  [[ -n "$snap_id" ]] || die "missing snapshot id in 24-rm-wt-b.stdout"

  run_in "$R" "25-restore-list" "$G" restore
  grep -q "$snap_id" "$ev_dir/25-restore-list.stdout" || die "grove restore list missed $snap_id"

  run_in "$R" "26-restore-apply" "$G" restore --apply "$snap_id"
  git_clean -C "$R" for-each-ref --format='%(refname) %(objectname)' > "$ev_dir/26-refs-after-restore.txt"
  diff -u "$ev_dir/24-refs-after-rm.txt" "$ev_dir/26-refs-after-restore.txt" >/dev/null \
    || die "grove restore --apply polluted shared .git/refs"

  local restored_wt
  restored_wt=$(sed -n 's/^Restored worktree: //p' "$ev_dir/26-restore-apply.stdout" | head -n 1)
  [[ -d "$restored_wt" ]] || die "restored worktree missing: $restored_wt"
  [[ "$(git_clean -C "$restored_wt" rev-parse --abbrev-ref HEAD)" == "HEAD" ]] \
    || die "grove restore --apply did not create detached checkout"
  grep -q "v2-dirty" "$restored_wt/apps/web/index.ts" || die "dirty tracked edit missing in restored worktree"
  grep -q "important scratch note" "$restored_wt/scratch-notes.md" || die "untracked note missing in restored worktree"
  grep -q "wt-b-prisma-db-payload" "$restored_wt/prisma/dev.db" || die "prisma/dev.db missing in restored worktree"

  run_in "$R" "27-restore-prune" "$G" restore --prune-older-than 0d
  run_in "$R" "27-restore-list-after-prune" "$G" restore
  grep -q "No saved snapshots found" "$ev_dir/27-restore-list-after-prune.stdout" \
    || die "expected empty saved snapshots after --prune-older-than 0d"

  # 9. Clean uninstall --with-worktrees without clobbering Husky or non-Grove worktrees
  run_in "$R" "28-new-wt-final" "$G" new wt-final
  local wt_final
  wt_final=$(cat "$ev_dir/28-new-wt-final.stdout")
  [[ -d "$wt_final" ]] || die "wt_final missing"

  run_in "$R" "28-uninstall-with-worktrees" "$G" uninstall --with-worktrees
  [[ ! -e "$wt_final" ]] || die "uninstall --with-worktrees left Grove worktree wt-final"
  [[ ! -e "$wt_pr99" && ! -e "$wt_pr100" ]] || die "uninstall --with-worktrees left Grove PR worktrees"
  [[ -d "$S/code/acme-manual" ]] || die "uninstall --with-worktrees removed manual worktree"
  [[ -d "$restored_wt" ]] || die "uninstall --with-worktrees removed restored detached worktree"
  [[ ! -e "$R/.git/grove/id" ]] || die "grove/id remained after uninstall"
  [[ -x "$R/.husky/_/post-checkout" ]] || die "Husky hook clobbered by uninstall"

  # Write durable summary report
  cat > "$report" <<EOF
# Grove v2 Verification Drive Report (Slice 1 + Slice 2)

- **Commit:** \`$commit_sha\`
- **Run ID:** \`$run_id\`
- **Platform:** \`$(uname -s) $(uname -m)\`
- **Evidence dir:** \`$ev_dir\`

## Verified Journeys

| Feature | Commands driven | Observable proof |
| --- | --- | --- |
| \`enrollment-and-doctor\` | \`grove init --yes\`, \`grove doctor --scan\`, \`grove uninstall --with-worktrees\` | \`grove/id\` mode \`0600\`, launcher + \`SessionStart\` + \`SKILL.md\` installed, \`doctor --scan\` flagged Husky/\`{{VITE_PORT}}\`/BLOCKED \`.env.prod.local\` with zero secret leaks, \`uninstall --with-worktrees\` removed Grove worktrees and \`grove/id\` while preserving non-Grove worktrees and \`.husky/_/post-checkout\`. |
| \`worktrees-and-hydration\` | \`grove new wt-a\`, \`grove new wt-b\`, \`grove hydrate\` | Path-only 1-line stdout, \`.env.local\` and \`apps/web/.env.local\` mode \`0600\`, \`.env.prod.local\` absent, offline \`pnpm\` hydrated both worktrees. |
| \`ports-and-run\` | \`git-grove ports --json\`, \`grove run -- python3 scripts/dev-server.py ...\` | Distinct slots (\`$slot_a\` vs \`$slot_b\`), live HTTP 200 JSON from Next.js-sim (\`127.0.0.1:$port_a\`) and Vite-sim (\`127.0.0.1:$vite_b\`). |
| \`untrusted-pr-isolation\` | \`grove new pr-99 origin/pr/99\`, \`grove new pr-100-plain\`, \`git-grove ports --json\`, \`grove hydrate\` | Both variants exited \`0\` with path-only stdout, zero secrets copied, \`pnpm\` skipped, baseline ports used (not fork \`49000\`/\`50000\`), manual \`grove hydrate\` exited \`10\`. |
| \`slice2-cleanup-rescue\` | \`grove ls --json\`, \`grove sync --dry-run --now\`, \`grove sync --now\`, \`grove rm wt-b\`, \`grove restore --apply\`, \`grove restore --prune-older-than 0d\` | Classified \`t3\`/\`claude\`/\`codex\`/\`fathom\`/\`manual\`; \`--dry-run --fetch\` exited \`2\` and \`--dry-run --now\` succeeded read-only with unchanged \`.git/index\` mtime; \`sync --now\` cleaned merged worktrees, archived modified \`.claude/settings.local.json\`, kept \`prisma/dev.db\` and \`manual\`; \`rm main --force\` exited \`3\`; \`rm wt-b\` + \`restore --apply $snap_id\` restored dirty edits, untracked file, and \`prisma/dev.db\` detached with zero \`.git/refs\` pollution; \`--prune-older-than 0d\` cleared saves. |

## Artifacts
- \`transcript.log\` (all commands, exit codes, stdout/stderr)
- \`00-doctor-sandbox.txt\`, \`02-doctor-scan.stdout\`, \`03-ls-json.stdout\`, \`06-worktree-list.txt\`
- \`08-ports-wt-a.stdout\`, \`09-ports-wt-b.stdout\`, \`15-ports-pr-99.stdout\`, \`18-ports-pr-100-plain.stdout\`
- \`12-http-next-wt-a.json\`, \`13-http-vite-wt-b.json\`
- \`21-sync-dry-run.stdout\`, \`22-sync-now.stdout\`, \`24-rm-wt-b.stdout\`, \`25-restore-list.stdout\`, \`26-restore-apply.stdout\`, \`27-restore-prune.stdout\`, \`28-uninstall-with-worktrees.stderr\`
EOF

  # Tear down disposable sandbox; evidence directory lives outside and must survive
  rm -rf "${DRIVE_SANDBOX_DIR:?}"
  DRIVE_SANDBOX_DIR=""
  trap - EXIT

  [[ -s "$report" ]] || die "evidence report missing after cleanup: $report"
  echo "PASS verify-grove drive (evidence: $report)"
}

cmd_cleanup() {
  local d
  d=$(sandbox_dir "${1:-}")
  chmod -R u+w "$d" 2>/dev/null || true
  rm -rf "${d:?}"
  echo "removed $d"
}

case ${1:-} in
  setup | create) shift; cmd_setup "$@" ;;
  env) shift; cmd_env "$@" ;;
  doctor) shift; cmd_doctor "$@" ;;
  drive) shift; cmd_drive "$@" ;;
  cleanup | clean | teardown) shift; cmd_cleanup "$@" ;;
  *) sed -n '2,22p' "$0" >&2; exit 2 ;;
esac
