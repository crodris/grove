<div align="center">
  <img src="assets/grove-icon.svg" width="84" height="84" alt="grove icon" />
  <h1>grove</h1>
  <p><strong>Hydrate, isolate, and safely clean up Git worktrees for parallel coding agents.</strong></p>
  <p>Cross-platform Rust CLI (<code>grove</code> and <code>git grove</code>) for macOS and Linux.</p>
  <p>
    <a href="#install">Install</a> ·
    <a href="#quick-start">Quick start</a> ·
    <a href="#commands">Commands</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#safety">Safety</a>
  </p>
</div>

---

Running several coding agents in parallel worktrees on one repo always hits the same rough edges: missing dependencies, missing `.env` files, colliding localhost ports, scattered worktree directories across Claude Code / Cursor / Codex / T3 Code, and risky cleanup when an agent leaves behind untracked work.

`grove` handles the full worktree lifecycle from one small binary, whether Grove created the worktree or an external harness did.

## What Grove does

- **Dependency hydration:** Runs the repo's exact non-interactive package manager (`pnpm`, `bun`, `yarn` Classic/Berry, `npm`, `uv`, `bundle`) with Clean-Tree Guard, runtime-pin ABI checks, process-group timeout teardown, and crash-safe `npm ci` rollback.
- **Safe `.env` and local file sync:** Propagates allowed gitignored `.env*`, local HTTPS certs, `.claude/settings.local.json`, and `.worktreeinclude` files with `0600` secret permissions and drift refresh, while enforcing an immutable denylist that blocks `.env.prod*`, `.env.production`, `.envrc*`, `.env.me`, `.env.sentry-build-plugin`, and backup files.
- **Deterministic port isolation:** Assigns each worktree an isolated port slot, patches managed blocks into `.env*`, exports to `CLAUDE_ENV_FILE`, and injects `PORT` / `{{VITE_PORT}}` via `grove run -- <cmd>` and `grove ports`.
- **Cross-harness visibility and cleanup:** Discovers linked worktrees created by Grove, Claude Code (`.claude/worktrees/`), Cursor (`.cursor/worktrees/`), Codex, T3 Code (`~/.t3/worktrees/`), or manual `git worktree add` via `grove ls` and prunes merged or stale checkouts safely via `grove sync`.
- **Verified private rescue and recovery:** Before `grove rm` or `grove sync` deletes a checkout, Grove captures dirty tracked changes, untracked files, and safe ignored files into a private `$GROVE_HOME` rescue snapshot you can inspect and restore anytime with `grove restore`.
- **Untrusted PR isolation:** `grove new pr-99 origin/pr/99` disables repo hooks, `core.fsmonitor`, `submodule.recurse`, and smudge/clean filters pre-trust, skips secret copying and package installs, and allocates a secret-free port slot.

## Requirements

- macOS or Linux
- Rust toolchain (`cargo` and `rustc`) to build from source
- `git` 2.38 or later

## Install

Install both `grove` and `git-grove` (which also enables `git grove <subcommand>`) from source:

```sh
cargo install --git https://github.com/crodris/grove --locked
```

Or from a local clone:

```sh
git clone https://github.com/crodris/grove.git
cd grove
cargo install --path . --locked
```

Verify installation:

```sh
grove --version
git grove --version
```

## Quick start

**1. Enroll a repo and inspect its risk profile read-only**

```sh
cd ~/code/my-app
grove init --yes
grove doctor --scan
```

**2. Create a hydrated, port-isolated worktree and launch your dev server**

```sh
cd "$(grove new feat/login)"
grove ports
grove run -- pnpm dev
grove run -- npx vite --port '{{VITE_PORT}}' --strictPort
```

**3. Review an untrusted fork pull request without leaking secrets or running hooks**

```sh
cd "$(grove new pr-99 origin/pr/99)"
```

**4. See every worktree across harnesses, prune safely, or recover deleted work**

```sh
grove ls --size --pr
grove sync --dry-run
grove rm feat/login
grove restore
```

## Commands

Every command works as `grove <cmd>`, `git grove <cmd>`, or `git-grove <cmd>`.

| Command | Purpose |
| --- | --- |
| `grove init [--yes]` | Enroll the repo, wire `post-checkout` (respecting `core.hooksPath` / Husky), and install Claude Code `SessionStart` + agent `SKILL.md`. |
| `grove new <branch> [base] [--trust]` | Create a linked worktree safely pre-trust, hydrate trusted checkouts, isolate untrusted PRs, and print only the checkout path on stdout. |
| `grove hydrate [path] [--quiet] [--trust] [--allow-dirty]` | Run `.env*` sync, port allocation, and dependency hydration on a worktree (including worktrees created by external harnesses). |
| `grove ports [path] [--json \| --shell \| --reallocate]` | Inspect the worktree's deterministic port slot read-only, or claim a fresh slot on external listener conflict. |
| `grove run [--path WT] [--reallocate] -- <cmd...>` | Execute a command with the worktree's port env injected, stale `GROVE_EXPORTED_KEYS` cleared, and `{{VAR}}` argv placeholders substituted. |
| `grove ls [--all] [--json] [--pr] [--size]` | Unified worktree table across Grove, Claude Code, Cursor, Codex, T3 Code, and manual checkouts, with origin, dirty state, ports, PR status, and disk usage. |
| `grove sync [--dry-run] [--fetch \| --no-fetch] [--now] [--include-manual]` | Safe cross-harness garbage collection with merge verification, active-process checks, idle floors, and quarantine-backed removal. |
| `grove rm <branch-or-path> [--force] [--allow-large-rescue]` | Remove one worktree after capturing a verified private rescue snapshot and checking for active processes or locks. |
| `grove restore [branch] [--apply ID] [--in-place] [--recover-quarantine] [--prune-older-than 14d]` | List saved rescue snapshots, materialize one into a fresh worktree or in place, roll back/finish interrupted quarantines, or prune old saves. |
| `grove doctor [--scan]` | Strictly read-only diagnostics for Git, hooks, Husky v9, Next.js/Vite port guidance, CoW filesystem support, nested unignored worktrees, and `.env*` denylist preview. |
| `grove skill` | Print the bundled deterministic agent operating rules (`SKILL.md`). |
| `grove uninstall [repo] [--with-worktrees] [--purge-saved] [--global]` | Unenroll a repo (restoring any Grove-wrapped hook), optionally remove worktrees or saved snapshots, and/or remove global hooks and unmodified skills. |

## Configuration

Optional repo-level port and hydration settings live in tracked `.grove.toml`:

```toml
version = 1

[ports.vars]
PORT = 3000
VITE_PORT = 5173

[ports.files.".env.local"]
PORT = "{{PORT}}"
APP_URL = "http://localhost:{{PORT}}"
```

User-local overrides, port ledgers, rescue snapshots, and repo enrollment live under `$GROVE_HOME` (default `~/.grove`, directory mode `0700`, config mode `0600`).

## Safety

- **Immutable secret denylist:** Production env files (`.env.prod*`, `.env.production`), `.envrc*`, `.env.me`, `.env.sentry-build-plugin`, and backup files are never copied into worktrees.
- **No silent data loss:** `grove rm` and `grove sync` check open file descriptors/processes, stage deletion through an atomic quarantine with rollback support, and verify a private rescue snapshot before deleting files.
- **Strict trust boundary:** Non-TTY `--trust` is always refused so autonomous agents cannot bypass untrusted PR isolation.

## Verification

Run formatting, lints, and the full test suite:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Run the scripted disposable-sandbox verification drive:

```sh
.claude/skills/verify-grove/scripts/sandbox.sh doctor
.claude/skills/verify-grove/scripts/sandbox.sh drive
```

---

Looking for the legacy macOS 26 bash + ASIF disk-image v1 script? It is preserved at tag [`archive/v1-asif`](https://github.com/crodris/grove/tree/archive/v1-asif).
