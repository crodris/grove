# Workspaces & Slice 1 Lifecycle

A user enrolls a repository with `grove init`, inspects environment and framework readiness with `grove doctor --scan`, creates plain-directory worktrees with `grove new` (receiving hydrated dependencies, `0600` patched `.env` files, and isolated port slots), launches dev servers with `grove run` / `grove ports`, and cleanly tears down enrollment with `grove uninstall`.

## Sub-features

- `init` enrolls the repo (`<common-dir>/grove/id`), installs `$GROVE_HOME/bin/grove`, wires `SessionStart` in `$HOME/.claude/settings.json`, and avoids clobbering Husky v9 hooks.
- `doctor-scan` runs strictly read-only and reports Husky (`core.hooksPath=.husky/_`), Next.js / Vite (`grove run` / `{{VITE_PORT}}`) guidance, and `BLOCKED` `.env.prod.local` without printing secret values.
- `new-trusted` creates a linked worktree, prints only the worktree path on stdout, copies non-blocked `.env` files with mode `0600`, patches managed port variables, and isolates `.env.prod.local` (never copied).
- `run-and-ports` exposes deterministic port slots via `grove ports --json` / `git-grove ports --json` and injects `PORT` / `{{VITE_PORT}}` via `grove run -- <cmd>` so parallel Next.js and Vite dev servers bind distinct ports.
- `new-untrusted-pr` creates a worktree for an untrusted fork PR (`origin/pr/99`), exits `0`, prints only the path on stdout, copies zero secrets, skips untrusted package-manager scripts, and derives ports from `<baseline>:.grove.toml`.
- `hydrate` explicitly re-hydrates a worktree on demand (`grove hydrate`).
- `uninstall` removes repo enrollment and `<common-dir>/grove/id` without clobbering Husky's `.husky/_/post-checkout`.

> **Pending Slice 2:** `grove ls`, `grove sync`, `grove rm`, and `grove restore` are deferred to Slice 2.

## How to get to it (user POV)

- Enroll a repo once: `grove init --yes`
- Inspect setup read-only: `grove doctor --scan`
- Create a worktree: `cd "$(grove new wt-a)"`
- Inspect assigned ports: `grove ports --json` (or `git-grove ports --json`)
- Run a dev server with slot ports: `grove run -- <dev-server-cmd> --port {{VITE_PORT}} --strictPort`
- Review an untrusted PR safely: `cd "$(grove new pr-99 origin/pr/99)"`
- Remove Grove from a repo: `grove uninstall`

## Driving it with sandbox.sh

Preconditions:

- A fresh sandbox with its env loaded (`S=$(.claude/skills/verify-grove/scripts/sandbox.sh setup)` and `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`).
- `sandbox.sh doctor "$S"` passes with all `OK` lines.

- **Init & doctor scan.** Run `(cd "$R" && "$G" init --yes)` and `(cd "$R" && "$G" doctor --scan)`. Exit code `0` for both. `doctor --scan` flags `.husky/_`, mentions Next.js and Vite (`grove run` / `{{VITE_PORT}}`), marks `.env.prod.local` as `BLOCKED`, and prints zero secret values.
- **Create two parallel worktrees.** Run `wt_a=$(cd "$R" && "$G" new wt-a 2>/dev/null)` and `wt_b=$(cd "$R" && "$G" new wt-b 2>/dev/null)`. Each prints exactly 1 line (its checkout path). Confirm `test ! -e "$wt_a/.env.prod.local"` and `test ! -e "$wt_b/.env.prod.local"`. Confirm `.env.local` and `apps/web/.env.local` exist with `0600` permissions and patched `PORT` / `VITE_PORT`.
- **Distinct ports via both binaries.** Run `(cd "$wt_a" && "$GG" ports --json)` and `(cd "$wt_b" && "$GG" ports --json)`. Confirm distinct `slot`, `PORT`, and `VITE_PORT` values.
- **Run with port substitution.** Run `(cd "$wt_a" && "$G" run -- printf '%s %s\n' '{{PORT}}' '{{VITE_PORT}}')` or launch parallel HTTP servers and verify HTTP 200 on each worktree's assigned ports.
- **Untrusted fork PR.** Run `wt_pr=$(cd "$R" && "$G" new pr-99 origin/pr/99 2>/dev/null)`. Exit code `0`, 1 line on stdout, zero `.env.local` secrets copied, `.env.prod.local` absent, and `(cd "$wt_pr" && "$GG" ports --json)` uses baseline `43000`/`44000` port range instead of the fork's `49000`/`50000`.
- **Explicit hydrate.** Run `(cd "$wt_a" && "$G" hydrate)`. Exit code `0`.
- **Clean uninstall.** Run `(cd "$R" && "$G" uninstall)`. Exit code `0`. Confirm `$R/.git/grove/id` is removed and `$R/.husky/_/post-checkout` is untouched.
- **Cleanup.** Run `.claude/skills/verify-grove/scripts/sandbox.sh cleanup "$S"`.

## Gotchas

- `grove new` runs package-manager hydration when `pnpm-lock.yaml` is present; if `pnpm` is offline or unavailable, provide a stub on `PATH` or verify via `cargo test --test slice1_acceptance_tests`.
- Always stop any dev servers started with `grove run` before calling `sandbox.sh cleanup "$S"`.
- `grove doctor --scan` is strictly read-only and never prints secret values from `.env*` files.
