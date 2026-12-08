#!/usr/bin/env bash
# Disposable sandbox harness for verifying Grove v2 (Slice 1) on macOS & Linux.
#
# Creates a plain-directory sandbox with fake HOME + GROVE_HOME, freshly built
# `grove` and `git-grove` binaries, an offline `pnpm` stub that logs every
# invocation, and a pnpm monorepo fixture with `.env.local`, `.env.prod.local`,
# `apps/web/.env.local`, `.grove.toml`, Next.js/Vite configs, Husky v9
# (`core.hooksPath = .husky/_`), and an untrusted fork PR ref (`origin/pr/99`).
#
# Usage:
#   sandbox.sh setup [dir]          build binaries + create a sandbox and print its path
#   sandbox.sh create [dir]         alias for setup
#   sandbox.sh env <dir>            print export lines for S, G, GG, R, HOME, GROVE_HOME, PATH
#   sandbox.sh doctor [dir]         verify toolchain, binaries, and Slice 1 smoke check
#   sandbox.sh drive [evidence-dir] run all Slice 1 user journeys end to end, save durable
#                                   evidence outside the sandbox, and clean up the sandbox
#   sandbox.sh cleanup <dir>        delete a sandbox directory cleanly
#   sandbox.sh clean <dir>          alias for cleanup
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
    GIT_CONFIG_GLOBAL=/dev/null \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_AUTHOR_NAME="Grove Verify" \
    GIT_AUTHOR_EMAIL="verify@example.invalid" \
    GIT_COMMITTER_NAME="Grove Verify" \
    GIT_COMMITTER_EMAIL="verify@example.invalid" \
    GIT_TERMINAL_PROMPT=0 \
    git "$@"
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

    # Gitignored local env files (including blocked .env.prod.local)
    printf 'PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=sandbox-dev-secret\n' > .env.local
    printf 'PROD_DB_URL=postgres://sandbox-prod-secret\n' > .env.prod.local
    printf 'VITE_PORT=44000\nVITE_API_URL=http://localhost:43000\nWEB_SECRET=sandbox-web-secret\n' > apps/web/.env.local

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

  # Create an untrusted fork PR commit on origin at refs/pull/99/head and fetch into origin/pr/99
  git_clean clone -q "$d/origin.git" "$d/fork-pr-99" 2>/dev/null
  (
    cd "$d/fork-pr-99"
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
    git_clean add package.json .grove.toml
    git_clean commit -qm "Untrusted fork PR"
    git_clean push -q origin HEAD:refs/pull/99/head
  )
  rm -rf "$d/fork-pr-99"
  git_clean -C "$d/code/acme-app" fetch -q origin "+refs/pull/99/head:refs/remotes/origin/pr/99"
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
  printf 'unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE GIT_SUPER_PREFIX GIT_PREFIX\n'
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
  local bad=0 d="" temp_created=0 scan_out=""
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
    # Self-contained Slice 1 smoke check inside the disposable sandbox
    if (
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX \
        HOME="$d/home" GROVE_HOME="$d/grove-home" PATH="$d/bin:$PATH" \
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
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX \
        HOME="$d/home" GROVE_HOME="$d/grove-home" PATH="$d/bin:$PATH" \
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

    if (
      cd "$d/code/acme-app" || exit 1
      env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX \
        HOME="$d/home" GROVE_HOME="$d/grove-home" PATH="$d/bin:$PATH" \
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
    ev_dir="${TMPDIR:-/tmp}/verify-grove-evidence/$run_id"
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
        HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" PATH="$SANDBOX_PATH" \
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

  # 3. Trusted parallel worktrees & hydration (worktrees-and-hydration)
  run_in "$R" "03-new-wt-a" "$G" new wt-a
  [[ "$(wc -l < "$ev_dir/03-new-wt-a.stdout" | tr -d ' ')" == "1" ]] || die "grove new wt-a stdout had != 1 line"
  local wt_a
  wt_a=$(cat "$ev_dir/03-new-wt-a.stdout")
  [[ -d "$wt_a" ]] || die "wt_a missing: $wt_a"

  run_in "$R" "04-new-wt-b" "$G" new wt-b
  [[ "$(wc -l < "$ev_dir/04-new-wt-b.stdout" | tr -d ' ')" == "1" ]] || die "grove new wt-b stdout had != 1 line"
  local wt_b
  wt_b=$(cat "$ev_dir/04-new-wt-b.stdout")
  [[ -d "$wt_b" ]] || die "wt_b missing: $wt_b"

  git_clean -C "$R" worktree list --porcelain > "$ev_dir/05-worktree-list.txt"

  for wt in "$wt_a" "$wt_b"; do
    [[ ! -e "$wt/.env.prod.local" ]] || die ".env.prod.local leaked into $wt"
    [[ -f "$wt/.env.local" ]] || die ".env.local missing in $wt"
    [[ "$(file_mode_octal "$wt/.env.local")" == "600" ]] || die ".env.local not 0600 in $wt"
    [[ -f "$wt/apps/web/.env.local" ]] || die "apps/web/.env.local missing in $wt"
    [[ "$(file_mode_octal "$wt/apps/web/.env.local")" == "600" ]] || die "apps/web/.env.local not 0600 in $wt"
    [[ -f "$wt/node_modules/.pnpm-stub" ]] || die "pnpm hydration did not run in $wt"
  done

  run_in "$wt_a" "06-hydrate-wt-a" "$G" hydrate

  # 4. Ports & real parallel HTTP servers via grove run (ports-and-run)
  run_in "$wt_a" "07-ports-wt-a" "$GG" ports --json
  run_in "$wt_b" "08-ports-wt-b" "$GG" ports --json

  local port_a vite_a slot_a port_b vite_b slot_b
  read -r slot_a port_a vite_a < <(python3 - "$ev_dir/07-ports-wt-a.stdout" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(d["slot"], d["vars"]["PORT"], d["vars"]["VITE_PORT"])
EOF
  )
  read -r slot_b port_b vite_b < <(python3 - "$ev_dir/08-ports-wt-b.stdout" <<'EOF'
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
    exec env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX \
      HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" PATH="$SANDBOX_PATH" \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "$G" run -- python3 scripts/dev-server.py next
  ) >"$ev_dir/09-server-next.stdout" 2>"$ev_dir/09-server-next.stderr" &
  DRIVE_PIDS+=("$!")

  (
    cd "$wt_b" || exit 1
    exec env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_OBJECT_DIRECTORY -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_COMMON_DIR -u GIT_NAMESPACE -u GIT_SUPER_PREFIX -u GIT_PREFIX \
      HOME="$SANDBOX_HOME" GROVE_HOME="$SANDBOX_GROVE_HOME" PATH="$SANDBOX_PATH" \
      GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
      "$G" run -- python3 scripts/dev-server.py vite --port '{{VITE_PORT}}' --strictPort
  ) >"$ev_dir/10-server-vite.stdout" 2>"$ev_dir/10-server-vite.stderr" &
  DRIVE_PIDS+=("$!")

  wait_http_json "$port_a" "$ev_dir/11-http-next-wt-a.json"
  wait_http_json "$vite_b" "$ev_dir/12-http-vite-wt-b.json"

  python3 - "$ev_dir/11-http-next-wt-a.json" "$port_a" "$slot_a" "$ev_dir/12-http-vite-wt-b.json" "$vite_b" "$slot_b" <<'EOF'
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

  # 5. Untrusted fork PR isolation (untrusted-pr-isolation)
  run_in "$R" "13-new-pr-99" "$G" new pr-99 origin/pr/99
  [[ "$(wc -l < "$ev_dir/13-new-pr-99.stdout" | tr -d ' ')" == "1" ]] || die "grove new pr-99 stdout had != 1 line"
  local wt_pr
  wt_pr=$(cat "$ev_dir/13-new-pr-99.stdout")
  [[ -d "$wt_pr" ]] || die "wt_pr missing: $wt_pr"
  [[ ! -e "$wt_pr/.env.prod.local" ]] || die ".env.prod.local leaked into untrusted PR"
  if [[ -f "$wt_pr/.env.local" ]]; then
    ! grep -q 'sandbox-dev-secret' "$wt_pr/.env.local" || die "secret leaked into untrusted PR .env.local"
  fi
  if [[ -f "$wt_pr/apps/web/.env.local" ]]; then
    ! grep -q 'sandbox-web-secret' "$wt_pr/apps/web/.env.local" || die "nested secret leaked into untrusted PR apps/web/.env.local"
  fi
  [[ ! -e "$wt_pr/node_modules/.pnpm-stub" ]] || die "pnpm executed inside untrusted PR"

  run_in "$wt_pr" "14-ports-pr-99" "$GG" ports --json
  python3 - "$ev_dir/14-ports-pr-99.stdout" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
port = int(d["vars"]["PORT"])
vite = int(d["vars"]["VITE_PORT"])
assert 43000 <= port < 49000, f"expected baseline port range, got {port}"
assert 44000 <= vite < 50000, f"expected baseline vite range, got {vite}"
EOF

  local pr_hydrate_rc=0
  run_in "$wt_pr" "15-hydrate-pr-99-refused" "$G" hydrate || pr_hydrate_rc=$?
  [[ "$pr_hydrate_rc" -eq 10 ]] || die "manual grove hydrate on untrusted PR exited $pr_hydrate_rc (expected 10)"

  # 6. Clean uninstall without clobbering Husky
  run_in "$R" "16-uninstall" "$G" uninstall
  [[ ! -e "$R/.git/grove/id" ]] || die "grove/id remained after uninstall"
  [[ -x "$R/.husky/_/post-checkout" ]] || die "Husky hook clobbered by uninstall"

  # Write durable summary report
  cat > "$report" <<EOF
# Grove v2 Verification Drive Report

- **Commit:** \`$commit_sha\`
- **Run ID:** \`$run_id\`
- **Platform:** \`$(uname -s) $(uname -m)\`
- **Evidence dir:** \`$ev_dir\`

## Verified Journeys

| Feature | Commands driven | Observable proof |
| --- | --- | --- |
| \`enrollment-and-doctor\` | \`grove init --yes\`, \`grove doctor --scan\`, \`grove uninstall\` | \`grove/id\` mode \`0600\`, launcher + \`SessionStart\` + \`SKILL.md\` installed, \`doctor --scan\` flagged Husky/\`{{VITE_PORT}}\`/BLOCKED \`.env.prod.local\` with zero secret leaks, \`uninstall\` removed \`grove/id\` while preserving \`.husky/_/post-checkout\`. |
| \`worktrees-and-hydration\` | \`grove new wt-a\`, \`grove new wt-b\`, \`grove hydrate\` | Path-only 1-line stdout, \`.env.local\` and \`apps/web/.env.local\` mode \`0600\`, \`.env.prod.local\` absent, offline \`pnpm\` hydrated both worktrees. |
| \`ports-and-run\` | \`git-grove ports --json\`, \`grove run -- python3 scripts/dev-server.py ...\` | Distinct slots (\`$slot_a\` vs \`$slot_b\`), live HTTP 200 JSON from Next.js-sim (\`127.0.0.1:$port_a\`) and Vite-sim (\`127.0.0.1:$vite_b\`). |
| \`untrusted-pr-isolation\` | \`grove new pr-99 origin/pr/99\`, \`git-grove ports --json\`, \`grove hydrate\` | Exit \`0\` path-only stdout, zero secrets copied, \`pnpm\` skipped, baseline ports used (not fork \`49000\`/\`50000\`), manual \`grove hydrate\` exited \`10\`. |

## Artifacts
- \`transcript.log\` (all commands, exit codes, stdout/stderr)
- \`00-doctor-sandbox.txt\`, \`02-doctor-scan.stdout\`, \`05-worktree-list.txt\`
- \`07-ports-wt-a.stdout\`, \`08-ports-wt-b.stdout\`, \`14-ports-pr-99.stdout\`
- \`11-http-next-wt-a.json\`, \`12-http-vite-wt-b.json\`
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
  rm -rf "${d:?}"
  echo "removed $d"
}

case ${1:-} in
  setup | create) shift; cmd_setup "$@" ;;
  env) shift; cmd_env "$@" ;;
  doctor) shift; cmd_doctor "$@" ;;
  drive) shift; cmd_drive "$@" ;;
  cleanup | clean) shift; cmd_cleanup "$@" ;;
  *) sed -n '2,18p' "$0" >&2; exit 2 ;;
esac
