# Worktrees and Hydration

A user creates plain-directory linked worktrees with `grove new` or re-hydrates an existing worktree with `grove hydrate`, receiving hydrated dependencies and `0600` patched copies of allowed gitignored `.env*` files while production secrets stay blocked.

## Sub-features

- `new-trusted` creates a linked worktree from a trusted branch, prints only the worktree path on stdout, and runs Engine 2, Engine 3, and Engine 1 automatically.
- `env-copy-denylist` copies gitignored `.env.local` and `apps/web/.env.local` with mode `0600`, skips tracked `.env.example`, and blocks `.env.prod.local` completely.
- `hydrate-explicit` runs `grove hydrate` on demand inside a worktree and exits `0` idempotently when already hydrated.

## How to get to it (user POV)

- Create and enter a new worktree: `cd "$(grove new wt-a)"`
- Re-hydrate a worktree manually: `grove hydrate`
- Re-hydrate quietly from an external harness: `grove hydrate --quiet`

## Driving it with sandbox.sh

Preconditions:

- Fresh sandbox launched and enrolled (`(cd "$R" && "$G" init --yes)`).

- **Create two trusted worktrees (`new-trusted`).** Run `wt_a=$(cd "$R" && "$G" new wt-a 2>/dev/null)` and `wt_b=$(cd "$R" && "$G" new wt-b 2>/dev/null)`. Confirm each exits `0`, prints exactly 1 line, and appears in `git -C "$R" worktree list --porcelain`.
- **Verify env sync and denylist (`env-copy-denylist`).** For both `$wt_a` and `$wt_b`, verify `test ! -e "$wt/.env.prod.local"`, verify `.env.local` and `apps/web/.env.local` exist with mode `0600` (using `stat -f '%Lp'` on macOS or `stat -c '%a'` on Linux), and verify `# >>> grove managed ports >>>` appears in `.env.local`.
- **Verify offline dependency hydration.** Confirm `$wt_a/node_modules/.pnpm-stub` and `$wt_b/node_modules/.pnpm-stub` exist and `$S/pnpm-invocations.log` lists both worktree paths.
- **Explicit hydrate (`hydrate-explicit`).** Run `(cd "$wt_a" && "$G" hydrate)`. Exit code `0`.

## Gotchas

- `grove new` writes diagnostics to stderr so `wt=$(grove new wt-a)` captures only the path.
- `sandbox.sh setup` installs an offline `$S/bin/pnpm` stub on `PATH` so hydration runs deterministically without network access.
- Running `grove hydrate` on a worktree with uncommitted edits to tracked files or untracked `.npmrc` overrides trips the Clean-Tree Guard unless `--allow-dirty` is passed.
