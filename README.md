# grove

`grove` is a cross-platform Rust CLI (`grove` and `git-grove`) for macOS and Linux that turns plain git worktrees into hydrated, port-isolated workspaces for parallel coding agents.

> Looking for the legacy macOS 26 bash + ASIF disk-image v1 script?
> It is preserved at tag [`archive/v1-asif`](https://github.com/crodris/grove/tree/archive/v1-asif).

## What Grove v2 solves

When you run several coding agents in parallel worktrees on one repository, every new worktree hits the same four friction points:

1. **Dependency hydration:** Fresh worktrees start without `node_modules`, `.venv`, or `vendor/bundle`.
   Grove runs the repo's exact non-interactive package manager (`pnpm`, `bun`, `yarn` Classic/Berry, `npm`, `uv`, `bundle`) with Clean-Tree Guard, runtime-pin ABI checks, process-group timeout and signal teardown, and crash-safe `npm ci` rollback.
2. **Safe `.env` and local file propagation:** Grove copies allowed gitignored `.env*`, local certificates, `.claude/settings.local.json`, and `.worktreeinclude` files with `0600` secret permissions and drift refresh, while enforcing an immutable denylist that blocks `.env.prod*`, `.env.production`, `.envrc*`, `.env.me`, `.env.sentry-build-plugin`, and backup files.
3. **Port isolation across dev servers:** Grove assigns each worktree a deterministic port slot, patches managed port blocks into `.env*` files, and injects `PORT` / `{{VITE_PORT}}` via `grove run -- <cmd>`, `grove ports`, and Claude Code's `CLAUDE_ENV_FILE`.
4. **Untrusted PR safety:** Checking out an untrusted fork pull request (`grove new pr-99 origin/pr/99`) disables repo Git hooks, `core.fsmonitor`, `submodule.recurse`, and smudge/clean filters pre-trust, skips secret copying and package-manager installs, and derives isolated ports from `<baseline>:.grove.toml`.

## Requirements

- macOS or Linux
- Rust toolchain (`cargo` and `rustc`) to build from source
- `git` 2.38 or later

## Install

Build and install both `grove` and `git-grove` from source:

```sh
cargo install --git https://github.com/crodris/grove --locked
```

Or from a local clone:

```sh
git clone https://github.com/crodris/grove.git
cd grove
cargo install --path . --locked
```

Verify both binaries are on `PATH`:

```sh
grove --grove-v2 --version
git-grove --grove-v2 --version
```

## Quick start

Enroll a repository once and inspect its hook, framework, and `.env` risk profile read-only:

```sh
cd ~/code/my-app
grove init --yes
grove doctor --scan
```

Create an isolated worktree and jump into it (`grove new` prints only the checkout path on stdout):

```sh
cd "$(grove new feat/login)"
```

Inspect assigned ports and start dev servers without colliding across worktrees:

```sh
grove ports --json
grove run -- pnpm dev
grove run -- npx vite --port '{{VITE_PORT}}' --strictPort
```

Review an untrusted fork pull request safely (secret-free, no auto-install):

```sh
cd "$(grove new pr-99 origin/pr/99)"
```

## Slice 1 commands

| Command | Purpose |
| --- | --- |
| `grove init [--yes]` | Enroll the current repo, install `$GROVE_HOME/bin/grove`, wire `post-checkout` (respecting `core.hooksPath` / Husky), and install Claude Code `SessionStart` + `SKILL.md`. |
| `grove doctor [--scan]` | Strictly read-only diagnostics for Git, hooks, Husky v9, Next.js/Vite port guidance, filesystem CoW (`statfs`), and `.env*` denylist preview. |
| `grove new <branch> [base]` | Create a linked worktree safely pre-trust, hydrate trusted checkouts, isolate untrusted PRs, and print only the checkout path on stdout. |
| `grove hydrate` | Run Engine 2 (`.env*` sync), Engine 3 (port allocation and `.env*` patching), and Engine 1 (dependency hydration) on the current worktree. |
| `grove ports [--json \| --shell \| --reallocate]` | Inspect the current worktree's slot and ports read-only (also available as `git grove ports`), or reallocate on conflict. |
| `grove run [--reallocate] -- <cmd...>` | Execute a command with the worktree's port environment injected, stale `GROVE_EXPORTED_KEYS` cleared, and `{{VAR}}` argv placeholders substituted. |
| `grove skill` | Print the bundled agent operating rules (`SKILL.md`). |
| `grove uninstall [--purge-saved] [--global]` | Remove repo enrollment and restore any Grove-wrapped `post-checkout` hook, or remove global hooks and unmodified Grove skill files with `--global`. |

## Configuration (`.grove.toml`)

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

User-local overrides and repo enrollment state live in `$GROVE_HOME/config.toml` (default `~/.grove`, directory mode `0700`, config mode `0600`).

## Roadmap

- **Slice 1 (current):** `init`, `doctor --scan`, `new`, `hydrate`, `ports`, `run`, `skill`, `uninstall`, and the core security/trust/hydration/port engines.
- **Slice 2 (next):** `grove ls`, `grove sync`, `grove rm`, `grove restore`, background sync, and quarantine-aware slot pruning.

## Verification

Run the Rust format, lint, and full test suite (including the Slice 1 acceptance suite):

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
