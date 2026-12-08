#!/usr/bin/env bash
# Disposable sandbox harness for verifying Grove v2 (Slice 1) on macOS & Linux.
#
# Creates a plain-directory sandbox with fake HOME + GROVE_HOME, freshly built
# `grove` and `git-grove` binaries, and a pnpm monorepo fixture with
# `.env.local`, `.env.prod.local`, `apps/web/.env.local`, `.grove.toml`,
# Next.js/Vite configs, Husky v9 (`core.hooksPath = .husky/_`), and an
# untrusted fork PR ref (`origin/pr/99`).
#
# Usage:
#   sandbox.sh setup [dir]     build binaries + create a sandbox and print its path
#   sandbox.sh create [dir]    alias for setup
#   sandbox.sh env <dir>       print export lines for S, G, GG, R, HOME, GROVE_HOME, PATH
#   sandbox.sh doctor [dir]    verify toolchain, binaries, and Slice 1 smoke check
#                              (with no dir, creates and cleans up a temp sandbox)
#   sandbox.sh cleanup <dir>   delete a sandbox directory cleanly
#   sandbox.sh clean <dir>     alias for cleanup
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../../.." && pwd -P)
die() { echo "sandbox: $*" >&2; exit 1; }

ensure_cargo_on_path() {
  if ! command -v cargo >/dev/null 2>&1 && [[ -x "${HOME:-}/.cargo/bin/cargo" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
}

build_bins() {
  ensure_cargo_on_path
  command -v cargo >/dev/null 2>&1 || die "cargo is not on PATH"
  (cd "$ROOT" && cargo build --bins --quiet)
  [[ -x "$ROOT/target/debug/grove" ]] || die "missing built binary: $ROOT/target/debug/grove"
  [[ -x "$ROOT/target/debug/git-grove" ]] || die "missing built binary: $ROOT/target/debug/git-grove"
}

sandbox_dir() {
  [[ -n ${1:-} && -d $1 ]] || die "no sandbox folder given"
  local d
  d=$(cd "$1" && pwd -P)
  [[ -d $d/origin.git && -d $d/grove-home && -d $d/home ]] || die "not a grove v2 sandbox: $d"
  echo "$d"
}

git_clean() {
  GIT_CONFIG_GLOBAL=/dev/null \
  GIT_CONFIG_NOSYSTEM=1 \
  GIT_AUTHOR_NAME="Grove Verify" \
  GIT_AUTHOR_EMAIL="verify@example.invalid" \
  GIT_COMMITTER_NAME="Grove Verify" \
  GIT_COMMITTER_EMAIL="verify@example.invalid" \
  GIT_TERMINAL_PROMPT=0 \
    git "$@"
}

cmd_setup() {
  local d=${1:-}
  build_bins
  if [[ -z $d ]]; then
    d=$(mktemp -d "${TMPDIR:-/tmp}/verify-grove.XXXXXX")
  else
    mkdir -p "$d"
  fi
  d=$(cd "$d" && pwd -P)
  [[ -z $(ls -A "$d") ]] || die "$d is not empty"

  mkdir -p "$d/home" "$d/code" "$d/bin" "$d/grove-home"
  chmod 700 "$d/home" "$d/grove-home"
  cp "$ROOT/target/debug/grove" "$d/bin/grove"
  cp "$ROOT/target/debug/git-grove" "$d/bin/git-grove"
  chmod +x "$d/bin/grove" "$d/bin/git-grove"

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

    mkdir -p apps/web
    cat > apps/web/package.json <<'EOF'
{
  "name": "@acme/web",
  "private": true,
  "version": "0.1.0"
}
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

  echo "$d"
}

cmd_env() {
  local d
  d=$(sandbox_dir "${1:-}")
  printf 'export S=%q\n' "$d"
  printf 'export G=%q\n' "$d/bin/grove"
  printf 'export GG=%q\n' "$d/bin/git-grove"
  printf 'export R=%q\n' "$d/code/acme-app"
  printf 'export HOME=%q\n' "$d/home"
  printf 'export GROVE_HOME=%q\n' "$d/grove-home"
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
    DOCTOR_TEMP_DIR=$(cmd_setup)
    d="$DOCTOR_TEMP_DIR"
    temp_created=1
    trap '[[ -n "${DOCTOR_TEMP_DIR:-}" && -d "$DOCTOR_TEMP_DIR" ]] && rm -rf "${DOCTOR_TEMP_DIR:?}"' EXIT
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
      cd "$d/code/acme-app"
      HOME="$d/home" GROVE_HOME="$d/grove-home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        "$d/bin/grove" init --yes >/dev/null
    ); then
      echo "OK   grove init --yes in sandbox"
    else
      echo "FAIL grove init --yes failed in sandbox"
      bad=1
    fi

    if scan_out=$(
      cd "$d/code/acme-app"
      HOME="$d/home" GROVE_HOME="$d/grove-home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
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
      cd "$d/code/acme-app"
      HOME="$d/home" GROVE_HOME="$d/grove-home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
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
  cleanup | clean) shift; cmd_cleanup "$@" ;;
  *) sed -n '2,18p' "$0" >&2; exit 2 ;;
esac
