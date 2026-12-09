---
name: grove
description: Manage Git worktrees, dependency hydration, .env sync, dev-server ports, untrusted PR checkouts, and safe worktree cleanup or recovery with Grove. Use when creating or landing in a Git worktree, starting a dev/preview/test server in a worktree, reviewing a fork PR, listing or pruning worktrees across harnesses, or restoring deleted worktree edits.
---
<!-- grove-managed-skill-v2 -->

# Grove — Agent Operating Rules

Use the default command below for each situation. Run `grove <cmd> --help` only when you need an optional flag not listed here.

## Situation → Action

| Situation | Command |
| --- | --- |
| **Enroll a repo once** | `grove init --yes` |
| **Need a new isolated worktree** (no harness created one yet) | `grove new <branch>` (or `grove new <branch> <base>`). Prints only the checkout path on `stdout`. |
| **Just landed in a linked worktree** (subagent/harness worktree, Husky or custom `core.hooksPath` repo, or after `git pull` / `git merge`) | `grove hydrate --quiet` |
| **Start a dev server, preview server, or test runner** | `grove run -- <cmd>` (e.g., `grove run -- pnpm dev`, or `grove run -- npx vite --port {{VITE_PORT}} --strictPort`). Inspect ports with `grove ports --json`; fix port conflicts with `grove run --reallocate -- <cmd>`. |
| **Review an untrusted or fork PR** | `grove new <branch> <pr-ref>` (disables hooks and filters pre-trust, skips secrets and auto-install, allocates a secret-free port slot). |
| **See all worktrees across harnesses** (Grove, Claude Code, Cursor, T3 Code, Codex, manual) | `grove ls --json` (or `grove ls --size --pr` when reporting to the user) |
| **Prune merged or stale worktrees** | Preview with `grove sync --dry-run`, then run `grove sync` |
| **Remove one finished worktree safely** | `grove rm <branch-or-path>` (checks open processes and saves a verified private rescue snapshot first) |
| **Recover deleted dirty work or an interrupted cleanup** | List saves with `grove restore`; materialize with `grove restore --apply <id>` |
| **`grove hydrate` skips due to dirty tree** | Commit or stash edits, or run `grove hydrate --allow-dirty` only for edits you authored |
| **`grove hydrate` exits `10` (untrusted)** | Push your own branch or ask the human to run `grove hydrate --trust` in an interactive terminal |
| **Diagnose hooks, `.env` denylist, or unignored nested worktrees** | `grove doctor --scan` (strictly read-only) |
| **Remove Grove from a repo or machine** | `grove uninstall` (repo) or `grove uninstall --global` (global hooks and unmodified skills) |

## Hard Invariants

1. **Always launch servers via `grove run -- <cmd>`:** Next.js and Vite ignore `PORT` in `.env` files, and parent-shell `$PORT` / `$VITE_PORT` leak across worktrees. Use `grove run -- <cmd>` with `process.env.VITE_PORT` or `{{VITE_PORT}}` substitution.
2. **Husky / custom `core.hooksPath` repos:** Git skips `.git/hooks/post-checkout` when `core.hooksPath` is set (such as Husky v9 `.husky/_`). Run `grove hydrate --quiet` after entering a linked worktree outside Claude Code `SessionStart`.
3. **Strict untrusted PR boundary:** Always review untrusted or fork PRs in a fresh `grove new <branch> <pr-ref>` checkout. Keep untrusted PR commits out of hydrated worktrees and leave `--trust` strictly to a human on an interactive TTY (non-TTY `--trust` is always refused).
4. **Never guess rare flags:** Default invocations handle routine work; inspect `grove <cmd> --help` if a specific edge case needs a flag.
