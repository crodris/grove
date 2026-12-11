# Untrusted PR Isolation

A user checks out an untrusted fork pull request with `grove new <branch> origin/pr/99` without copying local secrets, executing untrusted Git hooks or package-manager lifecycle scripts, or reading untrusted `HEAD:.grove.toml` port configs.

## Sub-features

- `pr-checkout-isolated` creates the worktree cleanly with exit code `0` and path-only stdout while skipping `.env*` secret copying and `pnpm` installation.
- `pr-baseline-ports` allocates an isolated port slot using `<baseline>:.grove.toml` (`43000`/`44000`) instead of the untrusted PR's modified `.grove.toml` (`49000`/`50000`).
- `pr-manual-hydrate-refused` exits `10` (`TrustRefusal`) when `grove hydrate` is run manually on an untrusted PR without TTY `--trust` approval.
- `pr-flag-sticky` keeps exit `10` after the PR signals disappear (for example `git push origin HEAD:refs/heads/x` to a trusted remote), because `grove-start.json` records `untrusted_pr` (also when the `--trust` prompt is declined, and on the hook skip paths and primary checkouts); only a `grove hydrate --trust` receipt on a TTY overrides it for that exact head, and the exit-10 message never suggests pushing the branch.

## How to get to it (user POV)

- Create an isolated PR review worktree: `cd "$(grove new pr-99 origin/pr/99)"`
- Inspect its baseline-derived ports: `grove ports --json`
- Explicitly opt in to trusting a PR on a TTY: `grove hydrate --trust` (requires typing `trust`)

## Driving it with sandbox.sh

Preconditions:

- Fresh sandbox launched and enrolled (`(cd "$R" && "$G" init --yes)`).
- Sandbox contains fetched fork ref `origin/pr/99` whose commit adds a `postinstall` script and overrides `.grove.toml` ports to `49000`/`50000`.

- **Create untrusted PR worktree (`pr-checkout-isolated`).** Run `wt_pr=$(cd "$R" && "$G" new pr-99 origin/pr/99 2>/dev/null)`. Exit code `0`, exactly 1 line on stdout. Verify `test ! -e "$wt_pr/.env.prod.local"`, verify `sandbox-dev-secret` does not appear in `$wt_pr/.env.local` (if synthesized), verify `sandbox-web-secret` does not appear in `$wt_pr/apps/web/.env.local` (if synthesized), and verify `test ! -e "$wt_pr/node_modules/.pnpm-stub"` (`pnpm` never ran).
- **Verify baseline port isolation (`pr-baseline-ports`).** Run `(cd "$wt_pr" && "$GG" ports --json)`. Exit code `0`. Verify `vars.PORT` is in `43000..48999` and `vars.VITE_PORT` is in `44000..49999` (baseline config, not the fork's `49000`/`50000`).
- **Verify manual hydrate refusal (`pr-manual-hydrate-refused`).** Run `(cd "$wt_pr" && "$G" hydrate)`. Verify exit code is `10`.
- **Verify the flag is sticky (`pr-flag-sticky`).** Run `(cd "$wt_pr" && git push origin HEAD:refs/heads/laundered && "$G" hydrate)`. Verify exit code is still `10` and `sandbox-dev-secret` does not appear in `$wt_pr/.env.local` (if synthesized).

## Gotchas

- `grove new` intentionally exits `0` on untrusted PRs so creating a review worktree succeeds cleanly, whereas manual `grove hydrate` exits `10` to signal trust refusal.
- Agents must never pass `--trust` autonomously; `--trust` refuses non-TTY stdin and requires a human to type `trust`.
