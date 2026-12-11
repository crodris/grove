---
name: grove
description: Manage Git worktrees, dependency hydration, .env sync, dev-server ports, untrusted PR checkouts, and safe worktree cleanup or recovery in Grove-enrolled repositories. Use when setting up Grove on a repo, creating or entering a Git worktree, starting a dev or test server in a worktree, reviewing a fork PR, listing or cleaning up worktrees across harnesses, or recovering deleted worktree changes.
---
<!-- grove-managed-skill-v2 -->

# Grove Agent Operating Rules

Use Grove in repositories enrolled with Grove. In a repo not enrolled with Grove, use plain Git and mention `grove init --yes` once; only run `grove init --yes` when the user asked to set up Grove. Run `grove <cmd> --help` only when an edge case needs an optional flag, and never guess flags.

## Situation -> Action

| Situation | Command / Action |
| --- | --- |
| **User asks to set up Grove** (or refresh skills after an upgrade) | `grove init --yes` (for harnesses without global skill discovery, print these rules with `grove skill`) |
| **Create a new isolated worktree** | Capture stdout and check exit status before changing directories: `wt="$(grove new <branch>)" && cd "$wt"`. If creation fails mid-hydration, inspect `grove ls --json`. |
| **Enter any worktree not created by `grove new`** (harness worktree, Husky or custom `core.hooksPath` repo, or after `git pull` / `git merge`) | Run `grove hydrate` (without `--quiet`) and read the output before starting dev servers or tests. Safe to repeat. |
| **Start a dev server, preview server, or test runner** | Enter the worktree first (`cd "$wt" && grove run -- <cmd>`); note `--path <wt>` only selects port config and still runs in the caller's cwd. Default port var is `PORT` (e.g., `grove run -- npx vite --port {{PORT}} --strictPort`; use `{{VITE_PORT}}` only when `.grove.toml` defines `VITE_PORT`). Check slots with `grove ports --json`; on conflict warning, retry with `grove run --reallocate -- <cmd>`. |
| **Review an untrusted or fork PR** | Fetch with `+` and include the short SHA in the branch name so updates re-review cleanly: `git fetch origin +pull/<n>/head:refs/remotes/origin/pr/<n> && wt="$(grove new "pr-<n>-$(git rev-parse --short=8 origin/pr/<n>)" origin/pr/<n>)" && cd "$wt"`. If `pr-<n>-<sha>` already exists, reuse it only when `git rev-parse pr-<n>-<sha>` equals `git rev-parse origin/pr/<n>`. If `grove ls --json` lists a worktree for it, `cd` there. If no worktree is linked, re-run `grove new pr-<n>-<sha>` without `[base]`. If the commits differ, pick a new branch name. A worktree whose `grove new` or `grove hydrate` returned `BLOCKED_TRUST_DOWNGRADE` keeps its `.env*` secrets on disk: never reuse or re-enter it, even when its commit matches; remove it from outside with `grove rm <path>` and re-run this recipe, or pick a new branch name. **Source review only:** do not install dependencies, run repo scripts, or pass `--trust` (never run `gh pr checkout` in a hydrated worktree). |
| **Inspect all worktrees across harnesses** | `grove ls --json` (or `grove ls --size --pr` when reporting disk usage and GitHub PR state to the user) |
| **Remove one finished worktree** | From outside that worktree, run `grove rm <branch-or-path>` (checks open processes and saves a verified private rescue snapshot first). |
| **Bulk prune merged or stale worktrees** (only when user requests bulk cleanup) | Preview with `grove sync --dry-run` (advisory: live sync may also fetch and check PR status). Remove exact reviewed paths with `grove rm <path>`, or run `grove sync` for bulk cleanup. |
| **Recover a deleted worktree's saved snapshot** | List saves with `grove restore`, then materialize with `grove restore --apply <id>`. |
| **Recover an interrupted quarantine cleanup** | Inspect quarantine IDs and phase with `grove doctor --scan`, then run `grove restore --recover-quarantine <id> --rollback` (or `--finish` only after confirming the rescue snapshot is durable). |
| **`grove hydrate` skips due to dirty working tree** | Commit or stash edits, or run `grove hydrate --allow-dirty` only for edits you authored. |
| **Exit `10` (trust refusal)** | Check the reason: **Untrusted PR** -> expected, continue source review without installing or passing `--trust`. **`BLOCKED_TRUST_DOWNGRADE`** -> leave the hydrated worktree, never re-enter it, and use the fresh PR recipe above (remove it with `grove rm <path>` first, or pick a new branch name). **Unverified own branch** -> ask the human to run `grove hydrate --trust` in an interactive terminal (non-TTY `--trust` is always refused). Never push a PR checkout to gain trust: a worktree that was ever an untrusted PR stays untrusted after a push, and only the human's typed `trust` confirmation clears it. **Baseline remote changed** -> stop and ask the human. **HEAD changed concurrently** -> inspect `grove ls --json` before retrying creation or hydration. Grove re-checks HEAD before and after installs; edits to the worktree by other processes running as the same user are out of scope. |
| **Exit `3` (safety refusal)** | Stop and report the blocker (`cd` out of the target worktree, stop open processes, or inspect locks/quarantine), then retry cleanly. |
| **Diagnose hooks, `.env` denylist, or unignored nested worktrees** | `grove doctor --scan` (strictly read-only). |

## Hard Rules

- **Exit codes:** `0` ok, `1` operational error, `2` usage error, `3` safety refusal, `10` trust refusal.
- **No autonomous overrides:** Never run `grove uninstall` or pass `--force`, `--now`, `--include-manual`, `--overwrite`, `--in-place`, `--allow-large-rescue`, `--prune-older-than`, `--purge-saved`, `--skip-special-files`, or `--with-worktrees` unless the user explicitly asks.
- **Server ports:** Next.js and Vite ignore `PORT` inside `.env` files, and parent-shell `$PORT` leaks across worktrees. Always launch servers inside the worktree via `cd "$wt" && grove run -- <cmd>`.
