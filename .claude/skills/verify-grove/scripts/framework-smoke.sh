#!/usr/bin/env bash
# Real-package CI smoke test verifying Grove v2 with actual Next.js, Vite, and Husky v9.
# Requires: node, pnpm, git >= 2.38, cargo, python3, and network access to npmjs.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../../.." && pwd -P)
TMP_DIR=""
PIDS=()

cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "${TMP_DIR:?}"
  fi
}
trap cleanup EXIT

wait_http_200() {
  local port=$1 label=$2
  python3 - "$port" "$label" <<'EOF'
import sys, time, urllib.request
port = int(sys.argv[1])
label = sys.argv[2]
deadline = time.time() + 45.0
last_err = None
while time.time() < deadline:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2.0) as resp:
            if resp.status == 200:
                print(f"OK   {label} HTTP 200 on 127.0.0.1:{port}")
                sys.exit(0)
    except Exception as exc:
        last_err = exc
        time.sleep(0.25)
sys.stderr.write(f"FAIL {label} timed out on 127.0.0.1:{port}: {last_err}\n")
sys.exit(1)
EOF
}

(cd "$ROOT" && cargo build --bins --quiet)
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/grove-framework-smoke.XXXXXX")
mkdir -p "$TMP_DIR/home" "$TMP_DIR/grove-home" "$TMP_DIR/bin"
chmod 700 "$TMP_DIR/home" "$TMP_DIR/grove-home"
cp "$ROOT/target/debug/grove" "$TMP_DIR/bin/grove"
cp "$ROOT/target/debug/git-grove" "$TMP_DIR/bin/git-grove"

export HOME="$TMP_DIR/home"
export GROVE_HOME="$TMP_DIR/grove-home"
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME="Grove CI"
export GIT_AUTHOR_EMAIL="ci@example.invalid"
export GIT_COMMITTER_NAME="Grove CI"
export GIT_COMMITTER_EMAIL="ci@example.invalid"
export NEXT_TELEMETRY_DISABLED=1

git init -q --bare -b main "$TMP_DIR/origin.git"
git clone -q "$TMP_DIR/origin.git" "$TMP_DIR/repo" 2>/dev/null
cd "$TMP_DIR/repo"
git config user.name "Grove CI"
git config user.email "ci@example.invalid"
git config commit.gpgsign false

cat > .gitignore <<'EOF'
node_modules/
.next/
.env*
!.env.example
.husky/_
EOF

cat > package.json <<'EOF'
{
  "name": "grove-real-framework-smoke",
  "private": true,
  "devDependencies": {
    "husky": "9.1.7"
  }
}
EOF

cat > pnpm-workspace.yaml <<'EOF'
packages:
  - "apps/*"
onlyBuiltDependencies:
  - esbuild
  - sharp
allowBuilds:
  esbuild: true
  sharp: true
EOF

mkdir -p apps/next-app/pages apps/vite-app

cat > apps/next-app/package.json <<'EOF'
{
  "name": "@smoke/next-app",
  "private": true,
  "scripts": {
    "dev": "next dev -H 127.0.0.1"
  },
  "dependencies": {
    "next": "15.1.7",
    "react": "19.0.0",
    "react-dom": "19.0.0"
  }
}
EOF

cat > apps/next-app/next.config.mjs <<'EOF'
export default { reactStrictMode: true };
EOF

cat > apps/next-app/pages/index.js <<'EOF'
export default function Home() {
  return <div>grove-next-ok</div>;
}
EOF

cat > apps/vite-app/package.json <<'EOF'
{
  "name": "@smoke/vite-app",
  "private": true,
  "scripts": {
    "dev": "vite"
  },
  "devDependencies": {
    "vite": "6.1.1"
  }
}
EOF

cat > apps/vite-app/vite.config.mjs <<'EOF'
export default { server: { strictPort: true } };
EOF

cat > apps/vite-app/index.html <<'EOF'
<!doctype html><html><body>grove-vite-ok</body></html>
EOF

cat > .grove.toml <<'EOF'
version = 1

[ports.vars]
PORT = 43100
VITE_PORT = 44100

[ports.files.".env.local"]
PORT = "{{PORT}}"

[ports.files."apps/vite-app/.env.local"]
VITE_PORT = "{{VITE_PORT}}"
EOF

pnpm install --no-frozen-lockfile
pnpm exec husky init
printf '#!/bin/sh\nexit 0\n' > .husky/pre-commit
chmod +x .husky/pre-commit
printf '#!/bin/sh\necho husky-ran\n' > .husky/post-checkout
chmod +x .husky/post-checkout
git config core.hooksPath .husky/_

git add -A
git commit -qm "Initial real Next.js + Vite + Husky v9 fixture"
git push -q origin main

printf 'PORT=43100\nDEV_TOKEN=ok\n' > .env.local
printf 'PROD_SECRET=blocked\n' > .env.prod.local

"$TMP_DIR/bin/grove" init --yes
scan=$("$TMP_DIR/bin/grove" doctor --scan)
echo "$scan" | grep -q '\.husky/_'
echo "$scan" | grep -q 'BLOCKED.*\.env\.prod\.local'

wt_a=$("$TMP_DIR/bin/grove" new wt-a)
wt_b=$("$TMP_DIR/bin/grove" new wt-b)
test ! -e "$wt_a/.env.prod.local"
test ! -e "$wt_b/.env.prod.local"

port_a=$(python3 -c 'import json,subprocess,sys; print(json.loads(subprocess.check_output([sys.argv[1],"ports","--json"],cwd=sys.argv[2]))["vars"]["PORT"])' "$TMP_DIR/bin/git-grove" "$wt_a")
vite_b=$(python3 -c 'import json,subprocess,sys; print(json.loads(subprocess.check_output([sys.argv[1],"ports","--json"],cwd=sys.argv[2]))["vars"]["VITE_PORT"])' "$TMP_DIR/bin/git-grove" "$wt_b")

(cd "$wt_a" && exec "$TMP_DIR/bin/grove" run -- pnpm --filter @smoke/next-app dev) >"$TMP_DIR/next.log" 2>&1 &
PIDS+=("$!")
(cd "$wt_b" && exec "$TMP_DIR/bin/grove" run -- pnpm --filter @smoke/vite-app exec vite --host 127.0.0.1 --port '{{VITE_PORT}}' --strictPort) >"$TMP_DIR/vite.log" 2>&1 &
PIDS+=("$!")

wait_http_200 "$port_a" "real Next.js (wt-a)" || { cat "$TMP_DIR/next.log" >&2; exit 1; }
wait_http_200 "$vite_b" "real Vite (wt-b)" || { cat "$TMP_DIR/vite.log" >&2; exit 1; }

"$TMP_DIR/bin/grove" uninstall
test -f .husky/post-checkout
test -d .husky/_
echo "PASS real Next.js + Vite + Husky v9 framework smoke"
