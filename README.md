<div align="center">
  <img src="assets/grove-icon.svg" width="84" height="84" alt="grove icon" />
  <h1>grove</h1>
  <p><strong>Run one command. Your coding agents handle the rest.</strong></p>
  <p>Cross-platform Rust CLI (<code>grove</code> and <code>git grove</code>) that hydrates, port-isolates, and safely cleans up Git worktrees on macOS and Linux.</p>
  <p>
    <a href="#install">Install</a> ·
    <a href="#one-command-setup">Setup</a> ·
    <a href="#everyday-commands">Commands</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#safety">Safety</a>
  </p>
</div>

---

When several coding agents work in parallel worktrees on one repo, every checkout hits the same friction: missing dependencies, missing `.env` files, colliding localhost ports, worktrees scattered across Claude Code / Cursor / Codex / T3 Code, and risky cleanup when dirty files get left behind.

`grove` automates all of that behind the scenes so neither you nor your agents have to juggle flags.

## One-command setup

Install `grove` (also installs `git-grove`, enabling `git grove <cmd>`):

```sh
cargo install --git https://github.com/crodris/grove --locked
```

Enroll a repo once:

```sh
cd ~/code/my-app
grove init --yes
```

That single command:
1. Wires Git `post-checkout` (respecting `core.hooksPath` and Husky) so new worktrees hydrate automatically.
2. Wires Claude Code's `SessionStart` hook.
3. Installs Grove's bundled agent skill (`SKILL.md`) into every detected harness (`~/.claude/skills/`, `~/.agents/skills/`, `~/.cursor/skills/`, `~/.codex/skills/`), giving your agents a short Situation -> Action playbook for hydration, isolated ports, untrusted PR reviews, cleanup, and recovery.

For any other agent harness, run `grove skill` to print the exact operating rules.

## Everyday commands

Hooks and your agents handle almost everything automatically. If you drive Grove by hand, these four commands cover daily work:

| Command | What it does |
| --- | --- |
| `grove init --yes` | Enroll the repo, wire hooks, and teach your coding agents once. |
| `grove new <branch>` | Create a hydrated, port-isolated worktree and print its path (`cd "$(grove new feat/login)"`). |
| `grove run -- <cmd>` | Start a dev server or test runner on the worktree's isolated port (`grove run -- pnpm dev`). |
| `grove ls` / `grove sync` | See every worktree across harnesses (`grove ls`) or safely prune merged/stale ones (`grove sync --dry-run`). |

Everything else (`hydrate`, `ports`, `rm`, `restore`, `doctor`, `skill`, `uninstall`) runs automatically via hooks/agents or stays out of your way until you need it.

<details>
<summary><strong>Full command reference (all 12 commands)</strong></summary>

Every command works as `grove <cmd>`, `git grove <cmd>`, or `git-grove <cmd>`. Run `grove <cmd> --help` for full flag details.

| Command | Purpose |
| --- | --- |
| `grove init [--yes]` | Enroll the repo, wire `post-checkout` (respecting `core.hooksPath` / Husky), and install Claude Code `SessionStart` + agent `SKILL.md`. |
| `grove new <branch> [base] [--trust]` | Create a linked worktree safely pre-trust, hydrate trusted checkouts, isolate untrusted fork PRs (`grove new pr-99 origin/pr/99`), and print only the checkout path on stdout. |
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

</details>

## What happens automatically

- **Dependency hydration:** Runs the repo's exact non-interactive package manager (`pnpm`, `bun`, `yarn` Classic/Berry, `npm`, `uv`, `bundle`) with Clean-Tree Guard, runtime-pin ABI checks, process-group timeout teardown, and crash-safe `npm ci` rollback.
- **Safe `.env` and local file sync:** Copies allowed gitignored `.env*`, local HTTPS certs, `.claude/settings.local.json`, and `.worktreeinclude` files with `0600` permissions and drift refresh.
- **Deterministic port isolation:** Assigns each worktree an isolated port slot, patches managed blocks into `.env*`, exports to `CLAUDE_ENV_FILE`, and injects `PORT` / `{{VITE_PORT}}` via `grove run -- <cmd>`.
- **Cross-harness visibility and private rescue:** Tracks linked checkouts across Claude Code (`.claude/worktrees/`), Cursor (`.cursor/worktrees/`), T3 Code (`~/.t3/worktrees/`), Codex, Grove, and manual `git worktree add`, capturing verified private rescue snapshots under `~/.grove` before any cleanup removes files.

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
- **No silent data loss:** `grove rm` and `grove sync` scan open file descriptors/processes, stage deletion through an atomic quarantine with rollback support, and verify a private rescue snapshot before deleting files.
- **Strict untrusted PR boundary:** `grove new pr-99 origin/pr/99` disables repo hooks, `core.fsmonitor`, `submodule.recurse`, and smudge/clean filters pre-trust, skips secrets and auto-install, and refuses non-TTY `--trust`.

## Install from a local clone

Requires macOS or Linux, Rust (`cargo` / `rustc`), and `git` 2.38+:

```sh
git clone https://github.com/crodris/grove.git
cd grove
cargo install --path . --locked
```

## Verification

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

---

Looking for the legacy macOS 26 bash + ASIF disk-image v1 script? It is preserved at tag [`archive/v1-asif`](https://github.com/crodris/grove/tree/archive/v1-asif).
