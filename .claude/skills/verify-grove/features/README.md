# Grove v2 verification map

This directory is the maintained source for verifying Grove v2's user-facing CLI behavior on macOS and Linux.
Read this index before driving Grove, then follow the matching feature file or run the scripted `sandbox.sh drive` command.

## Baseline preconditions

- Build and launch a disposable sandbox with `S=$(.claude/skills/verify-grove/scripts/sandbox.sh setup)`.
- Load its isolated environment with `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`.
  This sets `S`, `G` (`$S/bin/grove`), `GG` (`$S/bin/git-grove`), `R` (`$S/code/acme-app`), `HOME` (`$S/home`), `GROVE_HOME` (`$S/grove-home`), and `PATH` (including the offline `$S/bin/pnpm` stub), and unsets `T3_WORKTREES_DIR` and inherited `GIT_*` overrides.
- Run `.claude/skills/verify-grove/scripts/sandbox.sh doctor "$S"` and require every line to say `OK`.
- Never drive Grove against the user's real `~/.grove`, `~/.claude/settings.json`, or real repositories.

## Driving conventions

- Run Grove as `"$G" <command>` (or `"$GG" <command>` for `git-grove`) from inside `"$R"` or a created worktree.
- `grove new` prints only the created worktree path on stdout and diagnostics on stderr.
- Set `GROVE_DISABLE_BG_SYNC=1` when checking deterministic disk state across sequential manual commands so background sync does not race assertions.
- Start each manual recipe from a fresh sandbox unless stated otherwise, stop any dev server PIDs you started, and remove the sandbox with `.claude/skills/verify-grove/scripts/sandbox.sh cleanup "$S"`.
- For full pre-PR verification, run `.claude/skills/verify-grove/scripts/sandbox.sh drive`.

## Proof and skip reporting

- Capture the command, stdout, stderr, and exit code for every step.
- Verify every side effect with an independent read-only check (`git -C "$R" worktree list --porcelain`, `git -C "$R" for-each-ref`, `"$GG" ports --json`, `stat` permissions/mtimes, `$S/pnpm-invocations.log`, or live HTTP responses).
- Store proof artifacts outside `$S` under `${TMPDIR:-/tmp}/verify-grove-evidence.<random>/` (the `sandbox.sh drive` default) so cleanup never deletes them.
- Report any skipped recipe with the exact command attempted and the unmet precondition.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by four H2 sections in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with sandbox.sh`, and `Gotchas`.

## Features

### Slice 1 (active)

- [Enrollment and Doctor](./enrollment-and-doctor.md) covers `grove init --yes`, `grove doctor --scan`, `grove skill`, and `grove uninstall`.
- [Worktrees and Hydration](./worktrees-and-hydration.md) covers `grove new`, `grove hydrate`, `.env*` denylist enforcement, and `0600` file permissions.
- [Ports and Run](./ports-and-run.md) covers `grove ports`, `git-grove ports`, `grove run` with Next.js `PORT` and Vite `{{VITE_PORT}}`, and parallel HTTP servers.
- [Untrusted PR Isolation](./untrusted-pr-isolation.md) covers `grove new <branch> origin/pr/99`, plain local branch `pr-100-plain`, baseline `.grove.toml` isolation, zero secret copying, and exit `10` on manual `grove hydrate`.

### Slice 2 (active)

- [Cleanup, Rescue & Recovery](./slice2-cleanup-rescue.md) covers `grove ls` / `grove ls --json`, `grove sync --dry-run` and `grove sync --now`, `grove rm`, `grove restore` / `--apply` / `--recover-quarantine` / `--prune-older-than`, and `grove uninstall --with-worktrees`.
