<div align="center">
  <img src="assets/grove-icon.svg" width="84" height="84" alt="grove icon" />
  <h1>grove</h1>
  <p><strong>Set up once. Your coding agents handle the rest.</strong></p>
  <p>Fast Rust CLI (<code>grove</code> and <code>git grove</code>) for macOS and Linux that hydrates, port-isolates, and safely cleans up Git worktrees.</p>
  <p>
    <a href="#setup">Setup</a> ·
    <a href="#everyday-commands">Commands</a> ·
    <a href="#configuration">Configuration</a> ·
    <a href="#safety">Safety</a>
  </p>
</div>

---

When several coding agents work in parallel worktrees on one repo, every checkout hits the same friction: missing dependencies, missing `.env` files, colliding localhost ports, scattered worktrees across Claude Code, Cursor, Codex, and T3 Code, and risky cleanup when dirty edits get left behind.

`grove` automates all of that behind the scenes so neither you nor your agents have to remember flags.

## Setup

Requires macOS or Linux, Rust (`cargo` and `rustc`), and `git` 2.38+.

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
1. Wires Git `post-checkout` so new worktrees hydrate automatically (or leaves custom `core.hooksPath` / Husky untouched so `SessionStart` and the installed agent skill handle hydration).
2. Wires Claude Code's `SessionStart` hook.
3. Installs Grove's bundled `SKILL.md` into `~/.claude/skills/grove/SKILL.md` and `~/.agents/skills/grove/SKILL.md` (the shared user-skills path read by Codex, Antigravity, Cursor, and T3 Code providers).

Re-run `grove init --yes` after upgrades to refresh unmodified skill files. For harnesses without file-based skill discovery, run `grove skill` to print the operating rules.

## Everyday commands

Hooks and your agents handle routine work automatically. When driving Grove by hand, four commands cover daily use:

| Command | What it does |
| --- | --- |
| `grove init --yes` | Enroll the repo once, wire hooks, and install the agent skill. |
| `wt="$(grove new <branch>)" && cd "$wt"` | Create a hydrated, port-isolated worktree and switch into it only on success. |
| `grove run -- <cmd>` | Start a dev server or test runner inside the worktree with `PORT` injected (default `3000 + slot`; e.g., `grove run -- npx vite --port {{PORT}} --strictPort`). |
| `grove ls --pr` | List every linked worktree across harnesses with origin, status, port slot, and GitHub PR state. |

<details>
<summary><strong>All 12 commands (usable as <code>grove</code> or <code>git grove</code>)</strong></summary>

Run `grove <cmd> --help` for full flag details.

| Command | Purpose |
| --- | --- |
| `grove init [--yes]` | Enroll the repo, wire `post-checkout` (skipping custom `core.hooksPath` / Husky), and install Claude Code `SessionStart` + agent `SKILL.md`. |
| `grove new <branch> [base] [--trust]` | Create a linked worktree pre-trust, hydrate trusted checkouts, isolate untrusted fork PRs (see Safety below), and print only the checkout path on stdout. |
| `grove hydrate [path] [--quiet] [--trust] [--allow-dirty]` | Run `.env*` sync, port allocation, and dependency hydration on a worktree (including external-harness and Husky checkouts). |
| `grove ports [path] [--json \| --shell] [--reallocate]` | Inspect the worktree's port slot read-only, or claim a fresh slot on external listener conflict. |
| `grove run [--path WT] [--reallocate] -- <cmd...>` | Execute a command with the worktree's port env injected, stale `GROVE_EXPORTED_KEYS` cleared, and `{{VAR}}` placeholders substituted (`PORT` by default; add `VITE_PORT` in `.grove.toml` if needed). Note: `--path` selects that worktree's port config while keeping the caller's working directory; `cd` into the worktree first when running repo scripts. |
| `grove ls [--all] [--json] [--pr] [--size]` | Unified worktree table across Grove, Claude Code, Cursor, Codex, T3 Code, Fathom, and manual checkouts. |
| `grove sync [--dry-run] [--fetch \| --no-fetch] [--now] [--include-manual]` | Cross-harness cleanup with merge checks, open-process scans, idle floors, and quarantine-backed removal. |
| `grove rm <branch-or-path> [--force] [--allow-large-rescue]` | Remove one worktree after saving a verified private rescue snapshot and checking for active processes or locks. |
| `grove restore [branch] [--apply ID] [--in-place] [--recover-quarantine ID --rollback \| --finish] [--prune-older-than 14d]` | List saved rescue snapshots, materialize one into a fresh worktree or in place, recover an interrupted quarantine (`--rollback` or `--finish`), or prune old saves. |
| `grove doctor [--scan]` | Strictly read-only diagnostics for Git, hooks, Husky v9, port guidance, CoW filesystem support, unignored nested worktrees, and `.env*` denylist preview. |
| `grove skill` | Print the bundled agent operating rules (`SKILL.md`). |
| `grove uninstall [repo] [--with-worktrees] [--purge-saved] [--global]` | Unenroll a repo (restoring any Grove-wrapped hook), optionally remove worktrees or saved snapshots, and/or remove global hooks and unmodified skills. |

</details>

## What happens automatically

- **Dependencies install themselves:** Runs the package manager your lockfile names (`pnpm`, `bun`, `yarn`, `npm`, `uv`, `bundle`), skips cleanly if your tree is dirty, and rolls back failed `npm ci` runs.
- **Local `.env` files stay in sync:** Copies allowed gitignored `.env*`, local HTTPS certs, `.claude/settings.local.json`, and `.worktreeinclude` files with `0600` permissions while blocking denylisted production and backup filenames.
- **Each worktree gets its own port:** Assigns a deterministic `PORT` (`3000 + slot`) per worktree, patches managed `.env*` entries, and injects ports via `grove run -- <cmd>`.
- **Dirty edits are rescued before deletion:** `grove rm` and `grove sync` check for open processes and save dirty, untracked, and safe ignored files privately under `~/.grove` before removing any checkout.

## Configuration

Grove needs zero configuration by default (`PORT = 3000 + slot`). Add an optional `.grove.toml` when you want extra port variables (such as `VITE_PORT`) or `.env` template patching:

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

- **Filename-based secret denylist:** Blocks sensitive filenames and tokens including `.env.production`, `.env.prod`, `.env.prod.local`, `.env.proddb`, `.env.prod1`, `.envrc*`, `.env.me`, `.env.sentry-build-plugin`, and `.bak` / backup env files. Eligible local files (such as `.env.local`) are copied with `0600` permissions and may still hold local development credentials.
- **No silent data loss:** `grove rm` and `grove sync` refuse cleanup when processes are active inside the worktree, stage deletion atomically with rollback support, and verify a private rescue snapshot before deleting files.
- **Strict untrusted PR checkout boundary:** Fetch with `+` and include the short SHA so re-reviews of updated PRs work cleanly:
  ```sh
  git fetch origin +pull/99/head:refs/remotes/origin/pr/99 && \
    wt="$(grove new "pr-99-$(git rev-parse --short=8 origin/pr/99)" origin/pr/99)" && \
    cd "$wt"
  ```
  Checkout and hydration disable repo hooks and filters pre-trust, skip secrets and auto-install, and require an interactive terminal for `--trust`.

## Install from a local clone

```sh
git clone https://github.com/crodris/grove.git
cd grove
cargo install --path . --locked
```

<details>
<summary><strong>Contributor checks</strong></summary>

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

</details>

---

Looking for the legacy macOS 26 bash + ASIF disk-image v1 script? It is preserved at tag [`archive/v1-asif`](https://github.com/crodris/grove/tree/archive/v1-asif).
