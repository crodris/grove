# Cleanup, Rescue & Recovery

A user inspects worktrees across all coding harnesses (`grove`, `t3`, `claude`, `codex`, `fathom`, `manual`) with `grove ls`, previews and executes zero-loss garbage collection with `grove sync --dry-run` / `grove sync --now`, removes dirty worktrees safely with verified private snapshots via `grove rm`, restores or prunes snapshots and recovers interrupted quarantines via `grove restore`, and tears down Grove-managed worktrees cleanly via `grove uninstall --with-worktrees`.

## Sub-features

- `ls-cross-harness` lists every registered worktree read-only and offline with its harness origin (`grove`, `t3`, `claude`, `codex`, `fathom`, `manual`), cleanliness, port slot, and `$GROVE_HOME/saved/` summary without touching `.git/index` or calling `gh`.
- `sync-dry-run-readonly` rejects `--dry-run --fetch` with exit `2` and previews removals with zero writes, zero lockfiles, and unchanged `.git/index` mtime even against read-only `$GROVE_HOME` and `.git`.
- `sync-now-bucket-guards` cleans merged clean `grove` and external harness (`t3`, `claude`, `codex`, `fathom`) worktrees, archives modified `.claude/settings.local.json` (Bucket 3) into `$GROVE_HOME/saved/` before removing the worktree, keeps worktrees with ignored databases like `prisma/dev.db` (Bucket 4), and leaves `manual` worktrees untouched unless `--include-manual` is passed.
- `rm-private-rescue` refuses `grove rm main --force` with exit `3` and removes dirty worktrees into a verified private bundle + `files/` snapshot under `$GROVE_HOME/saved/` with zero writes to project `.git/refs`.
- `restore-apply-detached` restores a saved snapshot into a detached recovery worktree (`HEAD` detached, zero shared `.git/refs` created) including dirty tracked edits, untracked files, and rescued ignored files like `prisma/dev.db`.
- `restore-quarantine-and-prune` recovers dead-PID quarantine records via `--recover-quarantine [<id>] --rollback|--finish` (refusing `--rollback` in `deleting` phase with exit `3`) and reclaims old saves via `--prune-older-than <Nd>` while protecting any snapshot referenced by an active quarantine record.
- `uninstall-with-worktrees` removes Grove-managed linked worktrees before unenrolling the repository, preserving non-Grove worktrees (`manual`, detached restores) and Husky's `.husky/_/post-checkout`.

## How to get to it (user POV)

- Inspect all worktrees across harnesses: `grove ls` or `grove ls --json`
- Preview cleanup without writing anything: `grove sync --dry-run --now`
- Clean merged worktrees safely now: `grove sync --now`
- Remove one dirty worktree with verified private rescue: `grove rm <branch-or-path>`
- List saved rescue snapshots: `grove restore`
- Materialize a snapshot in a detached recovery worktree: `grove restore --apply <snapshot-id>`
- Recover an interrupted quarantine record: `grove restore --recover-quarantine [<wt-hash>] --rollback` or `--finish`
- Reclaim saved snapshots older than a window: `grove restore --prune-older-than 14d` (or `0d` to clear unreferenced saves)
- Remove Grove enrollment plus Grove-managed worktrees: `grove uninstall --with-worktrees`

## Driving it with sandbox.sh

Preconditions:

- Fresh sandbox launched (`S=$(.claude/skills/verify-grove/scripts/sandbox.sh setup)` and `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`).
- Export `GROVE_DISABLE_BG_SYNC=1` during manual checks so background sync does not race assertions.
- Enrolled repo (`(cd "$R" && "$G" init --yes)`).

- **Cross-harness inventory (`ls-cross-harness`).** Run `(cd "$R" && "$G" ls --json)`. Exit code `0`. Verify JSON `worktrees` contains `feat/t3-merged` (`origin == "t3"`), `feat/claude-merged` (`origin == "claude"`), `feat/codex-merged` (`origin == "codex"`), `feat/fathom-merged` (`origin == "fathom"`), `feat/prisma-merged` (`origin == "fathom"`), and `feat/manual-merged` (`origin == "manual"`).
- **Dry-run contract (`sync-dry-run-readonly`).**
  - Run `(cd "$R" && "$G" sync --dry-run --fetch)`. Verify exit code is `2`.
  - Record `.git/index` mtime, run `(cd "$R" && "$G" sync --dry-run --now)`, verify exit code `0`, stdout previews `would remove:` for `acme-t3` and `acme-claude` and `kept:` for `acme-prisma`, `.git/index` mtime is unchanged, and every worktree directory still exists.
- **Zero-loss sync (`sync-now-bucket-guards`).** Run `(cd "$R" && "$G" sync --now)`. Exit code `0`. Verify:
  - `$S/home/.t3/worktrees/acme-t3`, `$S/code/.claude/worktrees/acme-claude`, `$S/home/.codex/worktrees/acme-codex`, and `$S/code/.fathom/acme-fathom` are removed.
  - `$S/code/.fathom/acme-prisma` is KEPT with `prisma/dev.db` intact.
  - `$S/code/acme-manual` is KEPT (not `--include-manual`).
  - A saved snapshot under `$GROVE_HOME/saved/` contains `files/.claude/settings.local.json` with `acme-claude`'s modified JSON.
- **Dirty removal with private rescue (`rm-private-rescue`).**
  - Run `(cd "$R" && "$G" rm main --force)`. Verify exit code is `3` and `$R` remains intact.
  - Edit `$S/code/.fathom/acme-prisma/apps/web/index.ts` and write `$S/code/.fathom/acme-prisma/scratch-notes.md`.
  - Record `git -C "$R" for-each-ref`. Run `(cd "$R" && "$G" rm feat/prisma-merged)`. Exit code `0`. Capture `<sid>` from `Saved rescue snapshot: <sid>`. Verify `$S/code/.fathom/acme-prisma` is gone and `git -C "$R" for-each-ref` is unchanged.
- **Detached snapshot restore (`restore-apply-detached`).**
  - Run `(cd "$R" && "$G" restore)` and confirm `<sid>` appears.
  - Record `git -C "$R" for-each-ref`. Run `(cd "$R" && "$G" restore --apply "<sid>")`. Exit code `0`. Capture `<restored>` from `Restored worktree: <restored>`.
  - Verify `git -C "$restored" rev-parse --abbrev-ref HEAD` prints `HEAD` (detached), `git -C "$R" for-each-ref` is unchanged, and `apps/web/index.ts`, `scratch-notes.md`, and `prisma/dev.db` match the pre-removal contents byte-for-byte.
- **Quarantine recovery & snapshot pruning (`restore-quarantine-and-prune`).**
  - If `grove doctor --scan` reports any dead-PID quarantine record under `$GROVE_HOME/quarantine/<repo-id>/`, run `(cd "$R" && "$G" restore --recover-quarantine <wt-hash> --rollback)` (in `pre_rename`/`quarantined`/`rescued` phases) or `--finish` (in `deleting` phase, where `--rollback` exits `3`). Automated crash-phase coverage runs in `tests/slice2_acceptance_tests.rs` and `tests/rm_restore_tests.rs`.
  - Run `(cd "$R" && "$G" restore --prune-older-than 0d)`. Exit code `0`. Verify `(cd "$R" && "$G" restore)` prints `No saved snapshots found.`.
- **Uninstall with worktrees (`uninstall-with-worktrees`).**
  - Create a Grove worktree `wt_final=$(cd "$R" && "$G" new wt-final 2>/dev/null)`.
  - Run `(cd "$R" && "$G" uninstall --with-worktrees)`. Exit code `0`. Verify `$wt_final` is removed, `$S/code/acme-manual` and `$restored` still exist, `$R/.git/grove/id` is removed, and `$R/.husky/_/post-checkout` is untouched.

## Gotchas

- `grove sync` without `--now` enforces the 5-minute manual idle floor on freshly touched worktrees; pass `--now` in interactive tests or backdate worktree mtimes.
- `grove restore --apply` intentionally creates a detached worktree with zero shared refs so `git push --mirror` cannot leak rescued commits; pass `--branch <name>` only if you explicitly want a local branch created.
- `grove restore --prune-older-than 0d` skips any `snapshot_id` referenced by an active `$GROVE_HOME/quarantine/` record until that quarantine is recovered via `--recover-quarantine`.
- Unset `T3_WORKTREES_DIR` (handled automatically by `sandbox.sh env`) so host T3 workspace paths do not interfere with simulated `$HOME/.t3/worktrees/` origin classification.
