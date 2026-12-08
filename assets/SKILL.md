---
name: grove
description: Deterministic worktree lifecycle, hydration, port isolation, and PR review safety rules for Grove v2.
---

# Grove v2 — Agent Operating Rules

Follow these deterministic Situation → Action rules whenever working in a Grove-enrolled repository.

## Situation → Action Table

| Situation | Exact Action |
|---|---|
| **Need a new isolated workspace** and no harness already created one | Run `grove new <branch>` (or `grove new <branch> <base>`). It prints **only** the canonical checkout path on `stdout`. |
| **Just landed in a linked worktree** (e.g., subagent worktree, or a Husky v9 / custom `core.hooksPath` repo in T3 Code / Fathom where Git `post-checkout` hooks did not run) or **after `git pull` / `git merge`** | Run `grove hydrate --quiet`. |
| **Need to start a dev server, preview server, or e2e test** | **Always use `grove run -- <cmd>`** (e.g., `grove run -- pnpm dev`, `grove run -- npx vite` with `vite.config` reading `process.env.VITE_PORT`, or `grove run -- npx vite --port {{VITE_PORT}} --strictPort` using Grove's `{{VAR}}` argv substitution). **Never** rely on parent-shell `"$VITE_PORT"` or `"$PORT"` expansion across worktrees. Inspect assigned ports read-only with `grove ports` (`--json` / `--shell`); resolve external listener conflicts with `grove run --reallocate -- <cmd>` or `grove ports --reallocate`. |
| **`grove hydrate` skips due to a dirty working tree** | Commit or stash your edits, or run `grove hydrate --allow-dirty` (only if you authored the edits). |
| **`grove hydrate` exits `10` (untrusted / unverified / `BLOCKED_TRUST_DOWNGRADE`)** | Push your own branch or ask the human to run `grove hydrate --trust` on an interactive terminal. **Never** pass `--trust` autonomously (non-TTY `--trust` is always refused). |
| **Finished/merged a branch or see stale worktrees** | Run `grove sync` (respects `manual_idle_minutes = 5` by default so you do not delete a sibling agent's just-merged worktree mid-turn; pass `--now` for immediate cleanup). |
| **Explicitly dropping an abandoned worktree** | Run `grove rm <branch-or-path>` (automatically rescues uncommitted edits and local files into `$GROVE_HOME/saved/`). |
| **Reviewing an untrusted or fork PR** | **Always** create a fresh, secret-free worktree with `grove new <branch> <pr-ref>` (`grove new` uses `-c core.hooksPath=/dev/null --no-checkout`, disables smudge/process filters pre-trust, skips secrets and auto-install, and exits `0`). **Never** reuse a hydrated worktree, **never** commit untrusted PR content into a hydrated worktree (e.g., `git merge --squash pr-N && git commit`), and **never** pass `--trust`. |
| **Need compatibility diagnostics or `.env` / hook risk preview** | Run `grove doctor --scan` (strictly read-only). |

## Hard Invariants

1. **Port isolation:** Next.js and Vite ignore `PORT` in `.env` files. Always launch servers through `grove run -- <cmd>` and use `process.env.VITE_PORT` or `{{VITE_PORT}}` substitution rather than hardcoding `:3000` or `:5173`.
2. **Husky / custom `core.hooksPath` fallback:** In repositories with `core.hooksPath` (such as Husky v9 `.husky/_`), Git skips `.git/hooks/post-checkout`. Claude Code `SessionStart` handles hydration automatically in Claude sessions; in T3 Code, Fathom, Codex, or manual terminals, run `grove hydrate --quiet` after worktree creation.
3. **Strict PR-review boundary:** Untrusted PRs receive a secret-free port slot only. Do not copy `.env*` secrets, do not run package-manager installs blindly on untrusted PR code, and never attempt to pass `--trust` without a human typing confirmation on an interactive TTY.
