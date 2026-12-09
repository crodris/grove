# Grove v2 Slice 2 (Cleanup & Private Rescue) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship Milestone 1 / Slice 2 of Grove v2 (`grove ls`, `grove sync`, `grove rm`, `grove restore`, unified ignored-file classifier, cross-platform same-UID process/FD scanner, atomic quarantine + private rescue into `$GROVE_HOME/saved/`, quarantine-aware `slots.json` pruning, dead-PID quarantine auto-rollback, background sync spawning, `grove uninstall --with-worktrees`, and Slice 2 acceptance gates) in one clean PR on branch `feat/grove-v2-slice-2`.

**Architecture:** Slice 2 layers directly onto Slice 1's `SafeFs`, `GitRunner`, `LockManager`, `GroveHome`, `TrustState`, and `ports.rs` primitives via focused, single-responsibility modules (`classifier`, `proc_scan`, `quarantine`, `rescue`, `rm`, `restore`, `sync`) plus thin CLI adapters under `src/commands/`. Every destructive or cleanup path enforces strict canonical lock ordering (`config` -> `worktree` -> `saved` -> `slots`), atomic same-FS quarantine with pre-rename admin backups, zero writes to project `.git/refs` or `.git/objects` during rescue/evaluation, and zero writes or network calls in read-only / `--dry-run` modes.

**Tech Stack:** Rust (edition 2021, stable 1.80+, `clap` 4, `serde`/`serde_json`/`toml`, `fs2`, `globset`, `sha2`, `libc`), Git `>= 2.38`, macOS (`libproc`) + Linux (`/proc`).

**Spec:** [docs/superpowers/specs/2026-12-07-grove-v2-design.md](../specs/2026-12-07-grove-v2-design.md) (§2, §4.5, §5.1–§5.4, §6.2, §6.6, §6.7, §8.1 #3, §8.2)

## Global Constraints

- **Platforms & Git floor:** macOS (Apple Silicon + Intel) and Linux (`x86_64` + `aarch64`), Git `>= 2.38`, Rust edition 2021, zero new heavy crate dependencies without justification.
- **Exit codes (§5.4):** `0` = success (and non-fatal hook/background skips), `1` = operational/I/O/Git error, `2` = CLI parse error (`clap` standard, plus `grove sync --dry-run --fetch`), `3` = safety refusal (main/`env_source`/bare-primary `rm`, active quarantine, dirty/conflicting restore target, active open process/FD, dirty submodule/nested repo, in-progress Git op, non-UTF-8 path, Bucket-4 special file without `--skip-special-files`, large rescue cap exceeded without `--allow-large-rescue`, `--rollback` in `deleting` phase), `10` = trust refusal.
- **Zero `/bin/sh -c`:** All Git and `gh` subprocesses use `std::process::Command` with explicit `OsStr` argv arrays, mandatory `--`, full ref qualification, and static local-git env scrubbing via `GitRunner`.
- **Read-only & dry-run contract (§5.2):** `grove ls`, `grove doctor`, and `grove sync --dry-run` perform **ZERO** writes to `<gitdir>`, `<common-dir>`, worktrees, or `$GROVE_HOME` (never running `git fetch`, `gh pr list`, `git worktree prune`, index refreshes, or creating new lockfiles; `--dry-run` calls `LockManager::try_acquire_existing` only if the lockfile already exists). Both real and dry-run `grove sync` run `git merge-tree --write-tree` with `GIT_OBJECT_DIRECTORY` pointed to a private temp dir under `$TMPDIR` and `GIT_ALTERNATE_OBJECT_DIRECTORIES=<common-dir>/objects`. All read-only commands must pass against `chmod -R a-w` `$GROVE_HOME` and `.git` with unchanged `index` mtime.
- **Zero shared repo rescue pollution (§2 Anti-Goals):** Rescued bundles are constructed in a throwaway bare repo under `$GROVE_HOME/tmp/bundle-<pid>-<6hex>.git` and stored under `$GROVE_HOME/saved/<repo-id>/<branch-id>/<ts>-<pid>-<6hex>/` (`0700`); `grove rm` and `grove restore --apply` NEVER write rescue refs or rescue blobs into project `.git/refs` or `.git/objects` (except `git bundle unbundle` unpacking objects on explicit `--apply`, with zero shared ref creation unless `--branch` is passed).
- **Non-UTF-8 Linux paths (§5.2):** Any path that cannot round-trip cleanly as UTF-8 in `manifest.json` fails closed (exit `3`) before deleting the worktree.
- **State schema version (§5.2):** Every JSON state file carries `"version": 1` (`STATE_SCHEMA_VERSION`) and is written via atomic temp-file + `fsync` + rename (`write_json_atomic`).
- **Canonical lock ordering (§5.3):** `config.lock` (1) -> `worktree-<dev>-<ino>.lock` (2, ascending `(st_dev, st_ino)`) -> `saved-<repo-id>.lock` (5) -> `slots.lock` (6). Never call `grove hydrate` while holding `saved.lock`; never hold `config.lock` across `grove rm` worktree passes.
- **Never delete local Git branches:** Neither `grove sync` nor `grove rm` ever deletes local Git branches.
- **No blanket `git worktree prune`:** Always evaluate/remove `prunable` worktrees one at a time under `worktree.lock` after rescuing unreachable commits and staged index state.

## Review Focus

1. **External `git worktree prune` racing quarantine rename (Git 2.38+):** An external `git worktree prune` checks `locked` one microsecond before Grove writes `<gitdir>/locked` and deletes `<gitdir>` while Grove renames `<original_path>` to `<quarantine-dir>`. Pre-rename `admin_backup_dir` MUST capture `HEAD`, `index`, `commondir`, `gitdir`, `sharedindex.*`, `refs/worktree/*`, and backend-aware `git reflog show` dump BEFORE `rename()`, and both rescue and rollback MUST reconstruct `<gitdir>` from `admin_backup_dir` if pruned (pinned in Tasks 4 & 5).
2. **`status.showUntrackedFiles=no` + Bucket-1 protected leaves + rotated `<env_source>`:** A repo sets `status.showUntrackedFiles=no` in `.git/config`, has `build/dev.sqlite` and `.next/standalone/data/dev.sqlite` inside Bucket-1 dirs, has `XCBuildData/build.db` and `.next/standalone/.env.local` (exempted), and has an unedited `.env.local` matching `grove-local-sums.json` after main's `.env.local` changed. Classifier MUST keep/rescue the `.sqlite` files, discard `XCBuildData/build.db` and `.next/standalone/.env.local`, and classify the outdated unedited `.env.local` as Bucket 3 (archivable, not blocking `sync`) while keeping user-edited `.env.local` as Bucket 4 (pinned in Task 2).
3. **Same-UID `proc_scan` ignoring unrelated root/other-UID `EPERM` while failing safe on same-UID `EPERM`:** On Linux and macOS, scanning `/proc` or `libproc` routinely encounters `EPERM` on PID 1 / other-UID daemons; `proc_scan` MUST ignore other-UID processes and `git fsmonitor--daemon` while failing safe (`SameUidPermissionDenied`) if inspecting a same-UID process returns `EPERM`/`EACCES` (pinned in Task 3).
4. **Thin bundle prerequisite filtering + lossy clean-filter preservation + `nested/` before `files/` on restore:** When `HEAD == merge-base` (or a ref is an ancestor of `prerequisite_oids`), `bundle create` must exclude ancestor refs so `fetch '+refs/grove/*:refs/grove/*'` never fails on empty packs; a tracked file with a lossy clean filter must preserve raw bytes in `raw-filtered/`; and `restore --apply --with-nested` MUST restore `nested/*.bundle` BEFORE copying `files/` so `files/submod/dev.sqlite` never collides with submodule clone (pinned in Tasks 5 & 7).
5. **Quarantine-referenced snapshots & slots protected across `prune-older-than`, `uninstall --purge-saved`, and `slots.json` pruning:** While a worktree is in `quarantine` (e.g. `phase: "deleting"` after partial `EACCES` or `phase: "rescued"` after `SIGKILL`), neither `slots.json` pruning nor `grove restore --prune-older-than 0d` nor `grove uninstall --purge-saved` may drop that worktree's slot or delete its referenced `snapshot_id` (pinned in Tasks 1, 4, 7 & 8).

---

## File Structure (Slice 2)

```
src/
  config.rs                # + QuarantineRecord, QuarantinePhase, QuarantineMode, SavedManifest, RescuedSymlink, RescuedNestedRepo, SyncThrottleState, GroveHome path helpers
  cli.rs                   # + Command::{Ls, Sync, Rm, Restore} with all §6.2 flags
  ports.rs                 # + free_slot_for_gitdir, quarantine-aware prune_stale_slots / prune_stale_pending_slots
  classifier.rs            # NEW: §4.5 4-bucket ignored-file classifier, protected-leaf walk, flagged_edits() with clean/smudge round-trip, HarnessOrigin + protected worktree checks
  proc_scan.rs             # NEW: native same-UID open-process/FD/exe scanner (macOS libproc, Linux /proc) + process start-time identity helpers
  quarantine.rs            # NEW: lock + complete admin_backup_dir + atomic rename + post-rename FD check + rollback + recover_quarantine_record + dead-PID auto-rollback + active quarantine queries
  rescue.rs                # NEW: throwaway bare repo in $GROVE_HOME/tmp, i/u/w commits, thin/standalone bundles, LFS, raw-filtered, nested repos, Bucket-3/4 files, 3-step deep verify, fsync + saved.lock publish, dead tmp sweep
  rm.rs                    # NEW: §6.6 grove rm pipeline (immutable/overridable pre-checks, prunable rescue, quarantine -> rescue -> deleting -> remove -> free slot)
  restore.rs               # NEW: §6.6 grove restore pipeline (list, --apply private unbundle + detached/unborn checkout + nested-before-files + conflict sidecars, --recover-quarantine, --prune-older-than)
  sync.rs                  # NEW: §6.6 grove sync two-phase evaluation, gh PR batching, 6-tier finished precedence, temp-objdir merge-tree, Keep Guards 1-6, atomic quarantine-reverify-delete, single-entry prunable, throttled background trigger
  hydrate.rs               # + dead-PID quarantine auto-rollback under worktree.lock, last_unmerged_sha update in grove-start.json, spawn_background_sync_if_due
  commands/
    mod.rs                 # + dispatch Ls, Sync, Rm, Restore
    ls.rs                  # NEW: thin CLI adapter for grove ls [--all] [--json] [--pr] [--size]
    sync.rs                # NEW: thin CLI adapter for grove sync (including --dry-run --fetch -> exit 2)
    rm.rs                  # NEW: thin CLI adapter for grove rm
    restore.rs             # NEW: thin CLI adapter for grove restore
    new.rs                 # + spawn_background_sync_if_due after hydrate
    doctor.rs              # + active/dead quarantine records, saved/ disk usage & >30d/>1GiB retention notice, cross-harness sprawl summary
    uninstall.rs           # + --with-worktrees per-worktree grove rm pass before config.lock, quarantine-referenced snapshot protection in --purge-saved
tests/
  classifier_tests.rs      # NEW: Task 2 tests
  proc_scan_tests.rs       # NEW: Task 3 tests
  quarantine_tests.rs      # NEW: Task 4 tests
  rescue_tests.rs          # NEW: Task 5 tests
  ls_doctor_slice2_tests.rs # NEW: Task 6 tests
  rm_restore_tests.rs      # NEW: Task 7 tests
  sync_tests.rs            # NEW: Task 8 tests
  slice2_acceptance_tests.rs # NEW: Task 9 §8.1 #3 + §8.2 acceptance suite
.claude/skills/verify-grove/ # Updated for Slice 2 verification coverage
```

---

### Task 1: Slice 2 State Schemas, Quarantine-Aware Slot Pruning & CLI Surface

**Files:**
- Modify: `src/config.rs`
- Modify: `src/ports.rs`
- Modify: `src/cli.rs`
- Modify: `src/commands/mod.rs`
- Create (stubs wired by later tasks): `src/commands/ls.rs`, `src/commands/sync.rs`, `src/commands/rm.rs`, `src/commands/restore.rs`
- Test: `src/config.rs` (unit tests), `src/ports.rs` (unit tests), `tests/cli_scaffold_tests.rs`

**Interfaces:**
- Consumes: `config::VersionedState`, `config::STATE_SCHEMA_VERSION`, `config::GroveHome`, `ports::prune_stale_slots`, `ports::prune_stale_pending_slots`, `locks::LockManager`.
- Produces:
  - `config::QuarantineMode` (`Rm`, `Sync`), `config::QuarantinePhase` (`PreRename`, `Quarantined`, `Rescued`, `Deleting`), `config::QuarantineRecord` (`VersionedState` `"quarantine_record"`).
  - `config::RescuedSymlink { rel_path: String, target: String }`, `config::RescuedNestedRepo { rel_path: String, bundle: String, remote_url: Option<String> }`, `config::SavedManifest` (`VersionedState` `"saved_manifest"` matching §5.2 fields verbatim).
  - `config::SyncThrottleState` (`VersionedState` `"sync_throttle"`, storing `last_run_epoch_secs: u64`).
  - `GroveHome::quarantine_repo_dir(&self, repo_id: &str) -> Result<PathBuf, GroveError>`, `GroveHome::quarantine_record_path(&self, repo_id: &str, wt_hash: &str) -> Result<PathBuf, GroveError>`, `GroveHome::quarantine_admin_backup_dir(&self, repo_id: &str, wt_hash: &str) -> Result<PathBuf, GroveError>`, `GroveHome::saved_repo_dir(&self, repo_id: &str) -> Result<PathBuf, GroveError>`, `GroveHome::sync_throttle_path(&self, repo_id: &str) -> Result<PathBuf, GroveError>`.
  - `ports::free_slot_for_gitdir(home: &GroveHome, locks: &LockManager, gitdir: &Path, lock_deadline: Option<Instant>) -> Result<bool, GroveError>` (removes `gitdir` entry from `slots.json` and `slots-pending.json` under `slots.lock`, moving any still-bound ports? No, freeing only after removal succeeds; removes entry cleanly).
  - Quarantine-aware `ports::prune_stale_slots` and `ports::prune_stale_pending_slots`: scan `$GROVE_HOME/quarantine/*/*.json` read-only and skip pruning any `gitdir` key referenced by an existing quarantine record (matching both raw and canonical path).
  - `cli::Command::{Ls, Sync, Rm, Restore}` matching every §6.2 flag.

- [ ] **Step 1: Write failing tests**
  - Add unit tests in `src/config.rs` verifying round-trip JSON serialization and schema-version rejection for `QuarantineRecord` (all 4 phases + both modes), `SavedManifest` (all §5.2 fields), and `SyncThrottleState`.
  - Add unit test in `src/ports.rs`: `prune_stale_slots_preserves_slot_with_active_quarantine_record_and_free_slot_releases_it` (creates a `slots.json` entry whose `<gitdir>` no longer exists on disk, writes a matching `QuarantineRecord` under `$GROVE_HOME/quarantine/<repo-id>/<wt-hash>.json`, asserts `allocate_or_get_slot` for a sibling does NOT prune or steal that slot; removes the quarantine record and calls `free_slot_for_gitdir`, asserting the slot is cleanly released).
  - Extend `tests/cli_scaffold_tests.rs` to parse all Slice 2 subcommands and flags (`grove ls --all --json --pr --size`, `grove sync --dry-run --fetch --no-fetch --background --now --no-orphans --include-manual --stale-empty-hours 48 --orphan-idle-hours 12`, `grove rm feat/x --force --allow-large-rescue --skip-special-files`, `grove restore feat/x --repo-id r1 --all-repos --apply snap1 --path /tmp/r --branch rec --in-place --force --overwrite --with-nested --recover-quarantine abc --rollback --finish --prune-older-than 14d`).

- [ ] **Step 2: Run targeted tests to verify they fail**
  - Run: `cargo test --lib config::tests && cargo test --lib ports::tests::prune_stale_slots_preserves && cargo test --test cli_scaffold_tests`
  - Expected: FAIL (types / subcommands not defined yet).

- [ ] **Step 3: Implement schemas, quarantine-aware slot pruning, `free_slot_for_gitdir`, and CLI definitions**
  - Add `QuarantineMode`, `QuarantinePhase`, `QuarantineRecord`, `RescuedSymlink`, `RescuedNestedRepo`, `SavedManifest`, `SyncThrottleState`, and `GroveHome` path helpers in `src/config.rs` (rejecting unsafe `repo_id`/`wt_hash` path components via `validate_rel_path` / single-segment check).
  - Add read-only helper `collect_quarantined_gitdirs(home: &GroveHome) -> HashSet<String>` (fail-closed: if a quarantine JSON file is unreadable/corrupt, keep slots unpruned or return safe indicator) and wire it into `prune_stale_slots` and `prune_stale_pending_slots` in `src/ports.rs`, plus implement `free_slot_for_gitdir`.
  - Add `Command::{Ls, Sync, Rm, Restore}` to `src/cli.rs`, wire dispatch in `src/commands/mod.rs`, and add thin placeholder modules `src/commands/{ls,sync,rm,restore}.rs` returning `GroveError::Operational("not yet implemented")` until Tasks 6–8 wire them.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --lib config && cargo test --lib ports && cargo test --test cli_scaffold_tests`
  - Expected: PASS (0 warnings).

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): add state schemas, quarantine-aware slot pruning, and CLI surface"`

---

### Task 2: Unified Ignored-File Classifier, Clean-Filter `flagged_edits()` & Harness Origin Discovery

**Files:**
- Create: `src/classifier.rs`
- Modify: `src/lib.rs` (export `pub mod classifier;`)
- Test: `tests/classifier_tests.rs`

**Interfaces:**
- Consumes: `git::{GitRunner, GitMode, WorktreeInfo, resolved_env_source, bare_primary_worktrees}`, `config::{CleanupConfig, LocalSums, BUILTIN_DISPOSABLE_PATHS}`, `safe_fs::{SafeRoot, validate_rel_path}`, `env_sync::{normalize_env_bytes, sha256_hex}` (expose `pub(crate)` in `src/env_sync.rs` if private).
- Produces:
  - `pub enum HarnessOrigin { Grove, T3, Claude, Codex, Fathom, Manual }`
  - `pub fn classify_harness_origin(wt: &WorktreeInfo, home_dir: Option<&Path>, t3_worktrees_dir: Option<&Path>) -> HarnessOrigin`
  - `pub fn is_protected_branch(branch: Option<&str>, protected_globs: &[String]) -> bool`
  - `pub fn is_protected_worktree(wt: &WorktreeInfo, all_worktrees: &[WorktreeInfo], env_source: Option<&Path>, bare_primaries: &[PathBuf]) -> bool`
  - `pub enum IgnoredBucket { Disposable, UneditedCopy, AutoArchivable, UnknownOrModified }`
  - `pub enum SpecialFileKind { Fifo, Socket, Device }`
  - `pub struct ClassifiedIgnored { pub disposable: Vec<PathBuf>, pub unedited_copies: Vec<PathBuf>, pub auto_archivable: Vec<PathBuf>, pub unknown_or_modified_files: Vec<PathBuf>, pub unknown_or_modified_symlinks: Vec<(PathBuf, PathBuf)>, pub special_files: Vec<(PathBuf, SpecialFileKind)>, pub nested_git_repos: Vec<PathBuf>, pub non_utf8_paths: Vec<PathBuf> }`
  - `pub fn classify_ignored_files(git: &GitRunner, gitdir: &Path, worktree_path: &Path, env_source: Option<&Path>, cleanup: &CleanupConfig, registered_worktree_paths: &[PathBuf]) -> Result<ClassifiedIgnored, GroveError>`
  - `pub struct FlaggedEditsReport { pub assume_unchanged_modified: Vec<PathBuf>, pub skip_worktree_modified: Vec<PathBuf>, pub lossy_clean_filter_paths: Vec<PathBuf> }`
  - `pub fn detect_flagged_edits(git: &GitRunner, gitdir: &Path, worktree_path: &Path) -> Result<FlaggedEditsReport, GroveError>`

- [ ] **Step 1: Write failing tests in `tests/classifier_tests.rs`**
  - `harness_origin_classifies_all_six_origins_and_protected_worktrees`: verifies `grove-origin`, `~/.t3/worktrees/` + `$T3_WORKTREES_DIR`, `/.claude/worktrees/`, `~/.codex/worktrees/`, `/.fathom/`, `manual`, plus main/`env_source`/bare-primary/`protected_branches` (`release/*`).
  - `classifier_overrides_show_untracked_files_no_and_enforces_protected_leaves`: sets `git config status.showUntrackedFiles no`; tests Bucket 1 discards (`node_modules`, `.next`, `.husky/_`, `next-env.d.ts`, `venv/cacert.pem`, `XCBuildData/build.db`, `.next/standalone/.env.local`, Rails `log/test.log` + `tmp/{cache,local_secret.txt,restart.txt,screenshots,storage}`), Bucket 4 protected-leaf promotion (`prisma/dev.db`, `build/dev.sqlite`, `.next/standalone/data/dev.sqlite`, `.claude/plans/note.md`, user-edited `.env.local`), Bucket 2 unedited match against `<env_source>` + synthesized port-only `.env.local` (`sha256("")`), Bucket 3 `.claude/settings.local.json` differing from `<env_source>` AND unedited `.env.local` still matching `grove-local-sums.json` after main's `.env.local` changed, nested gitignored `.git` repo routing to `nested_git_repos`, and FIFO detection in `special_files`.
  - `flagged_edits_detects_assume_unchanged_skip_worktree_and_lossy_clean_filter`: tests `h` (`assume-unchanged`) modified/deleted, sparse-safe `S` (`skip-worktree`, absent vs modified vs clean), and a configured lossy clean/smudge filter where `clean -> smudge` drops local bytes (`lossy_clean_filter_paths`).

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test classifier_tests`
  - Expected: FAIL (`classifier` module not defined).

- [ ] **Step 3: Implement `src/classifier.rs`**
  - Run `git --no-optional-locks -c core.fsmonitor=false -c status.showUntrackedFiles=all status --porcelain=v1 -z --untracked-files=all --ignored=matching` (with `--git-dir` + `--work-tree` so it also works inside quarantined directories!).
  - Implement Bucket-1 matching against `BUILTIN_DISPOSABLE_PATHS` + `cleanup.disposable_paths`, with protected-leaf `SafeRoot` walk (skipping inner leaf checks for package stores `node_modules`, `.venv`, `venv`, `.yarn`, `vendor/bundle` while still checking top-level `.git`/registered worktree; exempting `XCBuildData/build.db`, `.next/standalone/.env*` [NOT `*.sqlite`/`*.db`], and `cleanup.ignore_protected_leaves`).
  - Walk collapsed non-Bucket-1 ignored dirs (e.g. `!! .claude/`, `!! tmp/`, `!! log/`) recursively via `SafeRoot`, classifying every descendant through Buckets 1–4, capturing symlinks (`(rel, target)`), special files (`FIFO`/`Socket`/`Device`), nested `.git` repos, and non-UTF-8 paths.
  - Implement `detect_flagged_edits` via `git ls-files -v -z` (`h`/`S`) checking index OID/mode with `git check-attr filter` + `git hash-object --filters` / clean-smudge round-trip for lossy filters, keeping strictly read-only (`GitMode::ReadOnly`, never modifying index).

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test classifier_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): add unified ignored-file classifier, flagged_edits, and harness origin discovery"`

---

### Task 3: Native Same-UID Open-Process / FD / Exe Scanner

**Files:**
- Create: `src/proc_scan.rs`
- Modify: `src/lib.rs` (export `pub mod proc_scan;`)
- Test: `tests/proc_scan_tests.rs`

**Interfaces:**
- Consumes: `libc`, `std::os::unix::fs::MetadataExt`.
- Produces:
  - `pub struct ActiveProcessHit { pub pid: u32, pub reason: String, pub path: PathBuf }`
  - `pub enum ProcScanResult { Clear, Busy(Vec<ActiveProcessHit>), SameUidPermissionDenied(String) }`
  - `pub fn scan_open_processes_under(target_dir: &Path) -> ProcScanResult` (scans only `euid == current_euid`, skips self PID and `git fsmonitor--daemon`, checks `cwd`, open file descriptors, and executable path against canonicalized `target_dir` prefix; ignores `ENOENT`/`ESRCH` races and non-same-UID `EPERM`; returns `SameUidPermissionDenied` if inspecting a same-UID process returns `EPERM`/`EACCES`).
  - `pub fn current_process_start_id() -> Result<String, GroveError>` and `pub fn is_pid_start_alive(pid: u32, expected_start_id: &str) -> bool` (sharing the exact OS-native start-time format already used in `src/hydrate.rs`: Linux `/proc/<pid>/stat` field 22 ticks, macOS `proc_pidinfo` `pbi_start_tvsec:pbi_start_tvusec`).

- [ ] **Step 1: Write failing tests in `tests/proc_scan_tests.rs`**
  - `proc_scan_detects_child_with_cwd_inside_target_and_clears_after_exit`: spawns a child process with `.current_dir(&target)`, asserts `Busy` with that child's PID, kills & reaps child, asserts `Clear`.
  - `proc_scan_detects_child_holding_open_fd_inside_target`: spawns a child process whose `cwd` is outside `target` but holds an open file inside `target`, asserts `Busy` with that PID, exits child, asserts `Clear`.
  - `proc_scan_ignores_unrelated_root_and_other_uid_processes`: runs `scan_open_processes_under(&empty_temp_dir)` on live host (where PID 1 and root daemons exist) and asserts `ProcScanResult::Clear` (proving routine `EPERM` on root PIDs never triggers false `SameUidPermissionDenied`).
  - `current_process_start_id_matches_self_and_rejects_mismatched_start_time`: verifies `is_pid_start_alive(std::process::id(), &current_process_start_id()) == true` and mismatch returns `false`.

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test proc_scan_tests`
  - Expected: FAIL (`proc_scan` module not defined).

- [ ] **Step 3: Implement `src/proc_scan.rs`**
  - **macOS (`#[cfg(target_os = "macos")]`):** Link/call `libproc` (`proc_listallpids`, `proc_pidinfo` with `PROC_PIDTBSDINFO` to filter `pbi_uid == euid` and ignore `git fsmonitor--daemon`, `PROC_PIDVNODEPATHINFO` for `cwd`, `PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO` for vnode FDs, `proc_pidpath` for exe). Distinguish same-UID `EPERM`/`EACCES` from `ESRCH`/`ENOENT`.
  - **Linux (`#[cfg(target_os = "linux")]`):** Enumerate `/proc/<pid>`, check `stat("/proc/<pid>").uid() == euid`, skip self and `git fsmonitor--daemon` (check `/proc/<pid>/cmdline`), inspect `read_link("/proc/<pid>/cwd")`, `read_link("/proc/<pid>/exe")`, and `/proc/<pid>/fd/*` entries (handling ` (deleted)` suffix cleanly when checking prefix under `target_dir`). Return `SameUidPermissionDenied` on `EACCES`/`EPERM` reading a same-UID process's `cwd`/`fd`/`exe`.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test proc_scan_tests`
  - Expected: PASS (verify zero `#[cfg(target_os = "linux")]` warnings/errors by reading the Linux block carefully).

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): add native same-UID open-process/FD/exe scanner"`

---

### Task 4: Unified Quarantine & Admin-Backup State Machine

**Files:**
- Create: `src/quarantine.rs`
- Modify: `src/lib.rs` (export `pub mod quarantine;`)
- Test: `tests/quarantine_tests.rs`

**Interfaces:**
- Consumes: `config::{GroveHome, QuarantineMode, QuarantinePhase, QuarantineRecord, read_json, write_json_atomic}`, `git::{GitRunner, GitMode}`, `locks::LockManager`, `proc_scan::{current_process_start_id, is_pid_start_alive, scan_open_processes_under, ProcScanResult}`, `safe_fs::SafeRoot`.
- Produces:
  - `pub fn worktree_quarantine_hash(gitdir: &Path) -> String` (deterministic hex SHA-256 prefix of canonical `gitdir`).
  - `pub struct ActiveQuarantine { pub record_path: PathBuf, pub record: QuarantineRecord }`
  - `pub fn enter_quarantine(home: &GroveHome, git: &GitRunner, repo_id: &str, wt_path: &Path, gitdir: &Path, mode: QuarantineMode, force_ignore_open_fds: bool) -> Result<ActiveQuarantine, GroveError>` (caller MUST hold `worktree.lock`; creates complete `admin_backup_dir`, writes `pre_rename` record + fsync, locks worktree via `git worktree lock --reason "grove-quarantine <pid>"` if not already locked, stops `git fsmonitor--daemon`, atomically renames `<wt_path>` -> `<parent>/.grove-quarantine-<pid>-<6hex>`, fsync-advances to `quarantined`, re-checks `<gitdir>` existence, re-runs same-UID `proc_scan` against `<quarantine-dir>` unless `force_ignore_open_fds` — rolling back cleanly on open FD or rename error with exit `3`!).
  - `pub fn advance_quarantine_phase(aq: &mut ActiveQuarantine, phase: QuarantinePhase, snapshot_id: Option<String>) -> Result<(), GroveError>`
  - `pub fn reconstruct_gitdir_from_admin_backup(record: &QuarantineRecord) -> Result<(), GroveError>` (restores `<gitdir>` from `admin_backup_dir` if externally pruned).
  - `pub fn rollback_quarantine(git: &GitRunner, aq: &ActiveQuarantine) -> Result<(), GroveError>` (refuses if `phase == Deleting`; reconstructs `<gitdir>` if needed, atomic no-replace `rename` back via `renameatx_np(RENAME_EXCL)` on macOS / `renameat2(RENAME_NOREPLACE)` on Linux — retaining quarantine and failing closed if unsupported — unlocks if `!was_already_locked`, deletes record + `admin_backup_dir`).
  - `pub fn finalize_quarantine_cleanup(aq: &ActiveQuarantine) -> Result<(), GroveError>` (deletes record + `admin_backup_dir` after `<quarantine-dir>` and `<gitdir>` are deleted).
  - `pub fn list_quarantine_records(home: &GroveHome, repo_id: Option<&str>) -> Result<Vec<ActiveQuarantine>, GroveError>`
  - `pub fn quarantine_referenced_snapshots(home: &GroveHome, repo_id: Option<&str>) -> Result<HashSet<String>, GroveError>`
  - `pub fn auto_rollback_dead_quarantines_for_gitdir(home: &GroveHome, git: &GitRunner, repo_id: &str, gitdir: &Path) -> Result<bool, GroveError>` (caller holds `worktree.lock`; if a dead-PID `pre_rename`/`quarantined` record exists for `gitdir`, rolls it back cleanly).
  - `pub fn is_grove_quarantine_lock(gitdir: &Path, expected_pid: Option<u32>) -> bool` (for `sync` Guard 6 exemption).
  - `pub fn verify_dir_deletable(root: &Path) -> Result<(), GroveError>` (catches non-deletable other-UID/read-only dirs before quarantine).

- [ ] **Step 1: Write failing tests in `tests/quarantine_tests.rs`**
  - `quarantine_creates_complete_admin_backup_and_reconstructs_externally_pruned_gitdir`: enters quarantine, simulates external `rm -rf <gitdir>` (Git 2.38 prune race!), verifies `admin_backup_dir` has `HEAD`, `index`, `commondir`, `gitdir`, `refs/worktree/*`, and reflog dump; calls `rollback_quarantine`, verifies `<gitdir>` and staged index are fully reconstructed and `<wt_path>` is restored.
  - `quarantine_rolls_back_when_open_fd_retained_across_rename`: holds an open FD on a file inside `<wt_path>` in a child process, calls `enter_quarantine(..., force=false)`, verifies exit `3` (`SafetyRefusal`), `<wt_path>` is atomically renamed back, `<gitdir>` unlocked, and quarantine record + `admin_backup_dir` cleaned up.
  - `quarantine_rollback_refuses_deleting_phase_and_refuses_clobbering_recreated_original_path`: verifies `Deleting` phase returns `SafetyRefusal` (exit `3`), and if another process recreated `original_path`, rollback retains quarantine record + `admin_backup_dir` and returns `SafetyRefusal`.
  - `auto_rollback_dead_quarantines_recovers_dead_pid_pre_rename_and_quarantined_but_skips_live_pid`: writes a dead-PID `quarantined` record and verifies auto-rollback restores it, while a live-PID record is left untouched.

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test quarantine_tests`
  - Expected: FAIL (`quarantine` module not defined).

- [ ] **Step 3: Implement `src/quarantine.rs`**
  - Implement no-replace directory rename helper (`rename_dir_noreplace` using atomic no-replace: `libc::renamex_np(..., RENAME_EXCL)` on macOS and `libc::syscall(SYS_renameat2, ..., RENAME_NOREPLACE)` on Linux; remove any `lstat`-then-ordinary-rename fallback and retain quarantine + report that rollback could not proceed if atomic no-replace is unsupported by the filesystem or kernel).
  - Implement complete `admin_backup_dir` snapshot (`HEAD`, `index`, `commondir`, `gitdir`, `sharedindex.*`, `refs/worktree/*`, `git reflog show` dump) + fsync BEFORE `git worktree lock` and `rename()`.
  - Implement `stop_fsmonitor_best_effort` (`git --git-dir=<gitdir> --work-tree=<wt> fsmonitor--daemon stop`).
  - Implement all public functions in the Interfaces block.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test quarantine_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): add unified quarantine and pre-rename admin-backup state machine"`

---

### Task 5: Private Rescue Bundle & Snapshot Publisher

**Files:**
- Create: `src/rescue.rs`
- Modify: `src/lib.rs` (export `pub mod rescue;`)
- Test: `tests/rescue_tests.rs`

**Interfaces:**
- Consumes: `config::{GroveHome, CleanupConfig, SavedManifest, RescuedSymlink, RescuedNestedRepo, write_json_atomic}`, `classifier::{ClassifiedIgnored, FlaggedEditsReport, classify_ignored_files, detect_flagged_edits}`, `git::{GitRunner, GitMode, ResolvedBaseline}`, `locks::LockManager`, `safe_fs::SafeRoot`, `proc_scan::is_pid_start_alive`.
- Produces:
  - `pub struct RescueRequest<'a> { pub home: &'a GroveHome, pub locks: &'a LockManager, pub git: &'a GitRunner, pub repo_id: &'a str, pub common_dir: &'a Path, pub baseline: &'a ResolvedBaseline, pub baseline_remote_url_normalized: Option<&'a str>, pub gitdir: &'a Path, pub admin_backup_dir: Option<&'a Path>, pub work_tree: Option<&'a Path>, pub branch: Option<&'a str>, pub cleanup: &'a CleanupConfig, pub secret_mode: u32, pub allow_large_rescue: bool, pub skip_special_files: bool, pub registered_worktree_paths: &'a [PathBuf], pub classified: Option<&'a ClassifiedIgnored>, pub flagged: Option<&'a FlaggedEditsReport>, pub sync_archive_only: bool }`
  - `pub struct PublishedSnapshot { pub snapshot_id: String, pub snapshot_dir: PathBuf, pub manifest: SavedManifest }`
  - `pub fn create_and_verify_snapshot(req: &RescueRequest<'_>) -> Result<Option<PublishedSnapshot>, GroveError>` (returns `Ok(None)` when nothing needs rescuing in `sync_archive_only` mode or clean worktree with no unreachable commits/files; otherwise builds private bundle in `$GROVE_HOME/tmp/bundle-<pid>-<6hex>.git`, verifies via 3-step deep verify, fsyncs every file + staging dir, acquires `saved-<repo-id>.lock`, atomically renames `.staging-*` -> final dir, fsyncs parent dir, releases lock, deletes tmp bare repo).
  - `pub fn verify_bundle_deep(git: &GitRunner, common_dir: &Path, bundle_path: &Path, expected_refs: &BTreeMap<String, String>, prerequisite_oids: &[String], is_shallow: bool) -> Result<(), GroveError>` (also reused by `restore::apply_snapshot`).
  - `pub fn sweep_dead_tmp_dirs(home: &GroveHome) -> Result<usize, GroveError>` (cleans `$GROVE_HOME/tmp/bundle-*` and `.staging-*` owned by dead PIDs).

- [ ] **Step 1: Write failing tests in `tests/rescue_tests.rs`**
  - `rescue_builds_private_bundle_without_touching_shared_refs_or_objects`: creates a dirty worktree (staged edit, unstaged edit, `git add -N` intent-to-add, untracked file, `assume-unchanged` edit, Bucket-4 `prisma/dev.db`, Bucket-4 symlink, unreachable detached commit), records exact snapshot of project `.git/refs` and `.git/objects`, runs `create_and_verify_snapshot`, asserts project `.git/refs` and `.git/objects` are **completely unchanged**, verifies `manifest.json` fields, `git-snapshot.bundle` passes `verify_bundle_deep`, and `files/prisma/dev.db` matches byte-for-byte.
  - `rescue_handles_head_equals_merge_base_thin_bundle_and_lossy_clean_filter`: tests `HEAD == merge-base` (excluded ancestor ref does not break `fetch '+refs/grove/*:refs/grove/*'`), and tests a repo with a lossy clean filter preserving raw bytes in `raw-filtered/`.
  - `rescue_enforces_500mib_cap_special_file_refusal_and_non_utf8_refusal`: verifies Bucket-4 FIFO fails with exit `3` (`SafetyRefusal`) unless `skip_special_files = true`; verifies `max_rescue_mib` cap fails with exit `3` unless `allow_large_rescue = true`; tests concurrent rescue of two worktrees in parallel threads with zero ref/object collisions.
  - `rescue_bundles_clean_submodule_and_nested_repo_and_rescues_submodule_bucket4_data`: initializes a submodule with an unpushed commit + gitignored `submod/dev.sqlite` AND a clean standalone nested `.git` repo; verifies `nested/*.bundle` and `files/<submod>/dev.sqlite` are both archived and verified.
  - `rescue_prunable_worktree_captures_detached_commit_and_staged_index_without_worktree_dir`: deletes worktree directory (`work_tree: None`) while `<gitdir>` has a detached commit and staged-only index change; verifies `create_and_verify_snapshot` bundles both `refs/grove/head` and `i_commit`.

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test rescue_tests`
  - Expected: FAIL (`rescue` module not defined).

- [ ] **Step 3: Implement `src/rescue.rs`**
  - Implement throwaway bare repo creation matching project `extensions.objectFormat`, copying `<common-dir>/shallow` when shallow, writing `<common-dir>/objects` to `objects/info/alternates`.
  - Implement `i_commit`, `u_commit`, `w_commit` (strictly following §6.6 Step 4 rules: fixed author/committer, `-c core.splitIndex=false -c core.fsmonitor=false`, `GIT_OBJECT_DIRECTORY=<tmp-bare>/objects`, `GIT_ALTERNATE_OBJECT_DIRECTORIES=<common-dir>/objects`, stripping `CE_INTENT_TO_ADD` for `i_commit`, clearing `assume-unchanged`/`skip-worktree` in `<tmp-index>` for `w_commit`, keeping `git rm --cached` files solely in `u_commit`).
  - Implement thin prerequisite selection (`^<merge-base(HEAD, baseline)>` only when on `baseline`, or shallow boundaries, filtering out any ref whose OID is an ancestor of `prerequisite_oids`), LFS object copying, `raw-filtered/` copy, clean submodule / standalone nested `.git` repo `nested/*.bundle` export, Bucket-3/4 `files/` copy with streaming cap enforcement and `SafeRoot` checks, 3-step deep verification (`bundle list-heads`, `fetch '+refs/grove/*:refs/grove/*'` with `fsckObjects=false`, `rev-list --objects | cat-file --batch-check` skipping missing promisor blobs on partial clones), full `fsync` + `saved-<repo-id>.lock` atomic publish, and `sweep_dead_tmp_dirs`.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test rescue_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): add private rescue bundle builder, deep verifier, and atomic snapshot publisher"`

---

### Task 6: `grove ls` & `grove doctor` Slice 2 Integration

**Files:**
- Modify: `src/commands/ls.rs` (replace stub with full implementation)
- Modify: `src/commands/doctor.rs`
- Test: `tests/ls_doctor_slice2_tests.rs`

**Interfaces:**
- Consumes: `classifier::{HarnessOrigin, classify_harness_origin}`, `git::{GitRunner, list_worktrees}`, `ports::lookup_existing_slot_readonly`, `quarantine::list_quarantine_records`, `config::{GroveHome, SavedManifest, UserConfig}`.
- Produces:
  - `commands::ls::exec(global_repo: Option<&Path>, all: bool, json: bool, pr: bool, size: bool) -> Result<(), GroveError>` (strictly read-only, offline & fast by default; no network unless `--pr`; no disk-size walk unless `--size`; handles `prunable` without `ENOENT`; prints `$GROVE_HOME/saved/` count & size footer when non-zero, plus retention notice when `> 30d` or `> 1 GiB`).
  - `commands::doctor` additions: report active/dead-PID quarantine records under `$GROVE_HOME/quarantine/` with exact `grove restore --recover-quarantine` hint, cross-harness worktree sprawl counts (`t3`, `claude`, `codex`, `fathom`, `grove`, `manual`), and `$GROVE_HOME/saved/` disk usage + retention notice (`> 30d` or `> 1 GiB`).

- [ ] **Step 1: Write failing tests in `tests/ls_doctor_slice2_tests.rs`**
  - `grove_ls_works_readonly_and_offline_across_harnesses_and_prunable_worktrees`: creates worktrees across `grove`, `claude`, `manual`, plus a `prunable` worktree and a saved snapshot in `$GROVE_HOME/saved/`; `chmod -R a-w` `$GROVE_HOME` and `.git`; runs `grove ls` and `grove ls --json`; asserts exit `0`, unchanged `.git/index` mtime, accurate harness origins, `prunable` reported without `ENOENT`, and `$GROVE_HOME/saved/` footer shown.
  - `grove_ls_all_lists_multiple_enrolled_repos_and_size_flag_reports_disk_bytes`: enrolls 2 repos, runs `grove ls --all --json` and `grove ls --size`, verifies both repos appear and size is computed only when `--size` is passed.
  - `grove_doctor_reports_dead_quarantine_saved_retention_and_harness_sprawl`: creates a dead-PID quarantine record and a >30-day saved snapshot in `$GROVE_HOME`, `chmod -R a-w` `$GROVE_HOME` and `.git`, runs `grove doctor --scan`, asserts exit `0`, zero writes, quarantine recovery hint, saved retention notice, and harness sprawl summary.

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test ls_doctor_slice2_tests`
  - Expected: FAIL (`ls` stub error / missing doctor sections).

- [ ] **Step 3: Implement `src/commands/ls.rs` and update `src/commands/doctor.rs`**
  - Implement read-only `grove ls` (using `GroveHome::resolve_readonly`, `GitMode::ReadOnly`, optional `--pr` batched `gh pr list`, optional `--size` bounded walk, human table + `--json` output, saved-snapshots summary helper shared with `doctor.rs`).
  - Add quarantine health, saved-snapshot usage/retention (`> 30` days or `> 1 GiB`), and cross-harness sprawl summary to `src/commands/doctor.rs` while keeping `doctor` 100% read-only.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test ls_doctor_slice2_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): implement read-only grove ls and Slice 2 grove doctor diagnostics"`

---

### Task 7: `grove rm` & `grove restore` End-to-End Pipelines

**Files:**
- Create: `src/rm.rs`
- Create: `src/restore.rs`
- Modify: `src/lib.rs` (export `pub mod rm; pub mod restore;`)
- Modify: `src/commands/rm.rs` (replace stub)
- Modify: `src/commands/restore.rs` (replace stub)
- Test: `tests/rm_restore_tests.rs`

**Interfaces:**
- Consumes: `quarantine::*`, `rescue::*`, `classifier::*`, `proc_scan::*`, `ports::free_slot_for_gitdir`, `locks::LockManager`, `safe_fs::SafeRoot`, `trust::*`, `git::*`.
- Produces:
  - `pub struct RmOptions { pub target: String, pub force: bool, pub allow_large_rescue: bool, pub skip_special_files: bool }`
  - `pub struct RmOutcome { pub removed_path: PathBuf, pub gitdir: PathBuf, pub snapshot_id: Option<String>, pub was_prunable: bool }`
  - `pub fn run_rm(home: &GroveHome, locks: &LockManager, git: &GitRunner, repo_path: &Path, opts: &RmOptions) -> Result<RmOutcome, GroveError>` (also called by `uninstall --with-worktrees` in Task 8).
  - `pub struct RestoreApplyOptions { pub snapshot_id: String, pub repo_id: Option<String>, pub path: Option<PathBuf>, pub branch: Option<String>, pub in_place: bool, pub force: bool, pub overwrite: bool, pub with_nested: bool }`
  - `pub struct RestoreApplyOutcome { pub worktree_path: PathBuf, pub conflict_sidecars: Vec<PathBuf>, pub rescued_symlinks: Vec<RescuedSymlink>, pub unpacked_extra_refs: BTreeMap<String, String> }`
  - `pub fn list_snapshots(...)`, `pub fn apply_snapshot(...)`, `pub fn recover_quarantine(home: &GroveHome, locks: &LockManager, git: &GitRunner, repo_id: &str, wt_hash: Option<&str>, rollback: bool, finish: bool) -> Result<String, GroveError>`, `pub fn prune_saved_snapshots(home: &GroveHome, locks: &LockManager, repo_id: &str, older_than: Duration) -> Result<usize, GroveError>`.

- [ ] **Step 1: Write failing tests in `tests/rm_restore_tests.rs`**
  - `rm_refuses_immutable_targets_even_with_force`: verifies `grove rm main --force`, `grove rm <env_source> --force`, `grove rm <bare-primary> --force`, active quarantine target, in-progress Git op, dirty submodule, and unborn `HEAD` with dirty files all exit `3`.
  - `rm_then_restore_apply_roundtrips_dirty_worktree_without_polluting_shared_refs`: creates a dirty worktree (staged, unstaged, untracked, `git add -N`, `assume-unchanged`, Bucket-4 `prisma/dev.db`, symlink, nested clean repo + submodule with `submod/dev.sqlite`), runs `grove rm`, verifies worktree & `<gitdir>` removed, slot freed, local branch still exists, project `.git/refs` untouched; runs `grove restore --apply <id> --with-nested`, verifies detached recovery worktree created with hooks/filters disabled, nested repos restored BEFORE `files/`, `submod/dev.sqlite` & `prisma/dev.db` restored with `secret_mode`, and zero shared recovery branches created!
  - `restore_apply_handles_unborn_head_in_place_lock_order_conflict_sidecars_and_recloned_repo`: tests Git 2.38+ unborn-HEAD restore, `--in-place` (refuses dirty without `--force`; acquires `worktree.lock` before `saved.lock`; writes `.grove-restored.<n>` conflict sidecars without `--overwrite`), and lookup by `baseline_remote_url_normalized` across a re-cloned repo.
  - `restore_recover_quarantine_handles_rollback_and_finish_across_all_phases`: tests `--rollback` in `pre_rename`/`quarantined`/`rescued` (reconciling disk state), `--rollback` refused (exit `3`) in `deleting`, and `--finish` completing deletion in `deleting` while verifying `snapshot_id` exists in `$GROVE_HOME/saved/`.
  - `restore_prune_older_than_protects_quarantine_referenced_snapshots_and_deletes_0555_dirs`: creates two old snapshots (one referenced by an active quarantine record, one unreferenced containing a `0555` read-only directory), runs `grove restore --prune-older-than 0d`, asserts the quarantine-referenced snapshot is preserved and the unreferenced `0555` snapshot is deleted cleanly.
  - `rm_prunable_worktree_refuses_unmounted_mount_root_and_rescues_staged_index`: tests `prunable` worktree with missing mount root (refuses unless `--force`) and `prunable` worktree with staged index / unreachable detached commit (rescued before `<gitdir>` deletion).

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test rm_restore_tests`
  - Expected: FAIL (`rm` / `restore` not implemented).

- [ ] **Step 3: Implement `src/rm.rs`, `src/restore.rs`, `src/commands/rm.rs`, and `src/commands/restore.rs`**
  - Implement every step of `grove rm` (§6.6 Steps 1–5) and `grove restore` (§6.6 list, `--apply`, `--recover-quarantine`, `--prune-older-than`), including exact `Duration` parser for `--prune-older-than <Nd>` (e.g. `14d`, `0d`, `24h`).
  - Enforce canonical lock order: `--in-place` acquires `worktree.lock` (rank 2) BEFORE `saved-<repo-id>.lock` (rank 5), releases both locks before returning, and prints a `grove hydrate` hint (never running `hydrate` under `saved.lock`).

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test rm_restore_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): implement grove rm and grove restore pipelines"`

---

### Task 8: `grove sync`, Background Sync Trigger, Hydrate Quarantine Rollback & `uninstall --with-worktrees`

**Files:**
- Create: `src/sync.rs`
- Modify: `src/lib.rs` (export `pub mod sync;`)
- Modify: `src/commands/sync.rs` (replace stub)
- Modify: `src/hydrate.rs` (add dead-PID quarantine auto-rollback under `worktree.lock`, `last_unmerged_sha` update in `grove-start.json`, and `spawn_background_sync_if_due`)
- Modify: `src/commands/new.rs` (call `spawn_background_sync_if_due` after `hydrate`)
- Modify: `src/commands/uninstall.rs` (wire `--with-worktrees` via `rm::run_rm` BEFORE `config.lock`, and protect quarantine-referenced snapshots in `--purge-saved`)
- Test: `tests/sync_tests.rs`

**Interfaces:**
- Consumes: `classifier::*`, `proc_scan::*`, `quarantine::*`, `rescue::*`, `rm::run_rm`, `ports::free_slot_for_gitdir`, `locks::LockManager`, `git::*`, `config::*`.
- Produces:
  - `pub struct SyncOptions { pub dry_run: bool, pub fetch: Option<bool>, pub background: bool, pub now: bool, pub no_orphans: bool, pub include_manual: bool, pub stale_empty_hours: Option<u64>, pub orphan_idle_hours: Option<u64> }`
  - `pub struct SyncOutcome { pub removed: Vec<PathBuf>, pub kept: Vec<(PathBuf, String)>, pub pruned: Vec<PathBuf> }`
  - `pub fn run_sync(home: &GroveHome, locks: &LockManager, git: &GitRunner, repo_path: &Path, opts: &SyncOptions) -> Result<SyncOutcome, GroveError>` (rejects `dry_run && fetch == Some(true)` with `GroveError::Usage` -> exit `2`).
  - `pub fn spawn_background_sync_if_due(home: &GroveHome, repo_id: &str, common_dir: &Path, interval_minutes: u64)` (throttled via `$GROVE_HOME/sync-throttle-<repo-id>.json`, spawns detached `grove --repo <common-dir> sync --background` with stdio null and never blocks caller).

- [ ] **Step 1: Write failing tests in `tests/sync_tests.rs`**
  - `sync_dry_run_performs_zero_writes_no_lockfiles_and_rejects_dry_run_fetch`: `chmod -R a-w` `$GROVE_HOME` and `.git`; runs `grove sync --dry-run` (evaluating a squash-merged branch via temp `GIT_OBJECT_DIRECTORY` `merge-tree`), asserts exit `0`, `"would remove"`, zero new lockfiles, unchanged `.git/index` mtime, and zero new objects in `.git/objects`; asserts `grove sync --dry-run --fetch` exits `2`.
  - `sync_evaluates_all_finished_evidence_tiers_and_respects_idle_floors`: tests (1) PR-confirmed merge (mock `gh` on `PATH` returning merged PR + verifying no open PR at tip), (2) true `--no-ff` merge, (3) fast-forward merge via `last_unmerged_sha` and reflog fallback, (4) squash/rebase merge via isolated temp-objdir `merge-tree` (and skipped when custom `merge=` driver in `.gitattributes`), (5) closed-unmerged PR kept with `grove rm` hint, (6) stale empty / detached orphan idle windows, (7) manual `5m` vs `--now` `0m` and background `30m` / `24h` harness idle floors.
  - `sync_keep_guards_and_late_writer_atomic_quarantine_rollback`: tests all 6 Keep Guards (in-progress Git op, dirty/untracked, Bucket-4 `prisma/dev.db` vs Bucket-3 `.claude/settings.local.json` archived + removed, `flagged_edits()`, unreachable detached `HEAD` kept while worktree-only reflog commits on merged branch are archived, submodule/locked worktree) AND injects a late writer concurrently writing a file between initial check and quarantine re-verify -> asserts atomic rollback and `"kept: modified concurrently"`.
  - `sync_handles_single_entry_prunable_with_mount_root_and_staged_index_rescue`: tests `prunable` worktree skipped in `--background`, skipped when younger than `prune_expire_days` or mount root missing, and rescued (detached commit + staged index) before `<gitdir>` deletion when expired in manual `sync`.
  - `hydrate_auto_rolls_back_dead_quarantine_and_uninstall_with_worktrees_removes_linked_worktrees`: creates a dead-PID `quarantined` record and verifies `grove hydrate` rolls it back under `worktree.lock`; creates 2 Grove linked worktrees, runs `grove uninstall --with-worktrees`, verifies both are removed via `grove rm` (with rescue if dirty, stopping on first failure) BEFORE `config.lock` is taken, and `--purge-saved` preserves any quarantine-referenced snapshot.

- [ ] **Step 2: Run tests to verify they fail**
  - Run: `cargo test --test sync_tests`
  - Expected: FAIL (`sync` stub / `uninstall --with-worktrees` placeholder).

- [ ] **Step 3: Implement `src/sync.rs`, `src/commands/sync.rs`, and integrations in `hydrate.rs`, `new.rs`, `uninstall.rs`**
  - Implement full two-phase `grove sync` matching §6.6 verbatim (including `gh pr list` batching + targeted `--head` fallback + `--state open` check on `github.com` / `ghes_hosts`, temp `GIT_OBJECT_DIRECTORY` `merge-tree`, Keep Guards 1–6, atomic quarantine -> re-verify with Guard 6 exemption for Grove's own `grove-quarantine <pid>` lock -> Bucket-3/reflog snapshot -> `deleting` -> delete -> free slot, single-entry `prunable`, and `spawn_background_sync_if_due`).
  - Wire dead-PID quarantine auto-rollback, `last_unmerged_sha` update in `grove-start.json`, and `spawn_background_sync_if_due` in `src/hydrate.rs` and `src/commands/new.rs`.
  - Replace the Slice 1 placeholder in `src/commands/uninstall.rs` to run `rm::run_rm` per Grove-origin linked worktree BEFORE taking `config.lock` (stopping on first failure and listing remaining worktrees), and skip quarantine-referenced `snapshot_id`s in `--purge-saved`.

- [ ] **Step 4: Run tests, fmt, and clippy**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --test sync_tests && cargo test --test commands_lifecycle_tests`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(slice2): implement grove sync, background trigger, hydrate quarantine recovery, and uninstall --with-worktrees"`

---

### Task 9: Slice 2 Acceptance Gate, `verify-grove` Update & Whole-Branch Verification

**Files:**
- Create: `tests/slice2_acceptance_tests.rs`
- Modify: `.claude/skills/verify-grove/SKILL.md`
- Modify: `.claude/skills/verify-grove/scripts/sandbox.sh` (add Slice 2 fixtures: `prisma/dev.db`, `.claude/settings.local.json`, simulated `t3`/`claude`/`codex`/`fathom` worktrees, merged + dirty branches)
- Create: `.claude/skills/verify-grove/features/slice2-cleanup-rescue.md`

**Interfaces:**
- Consumes: Complete `grove` and `git-grove` CLI binaries (`init`, `new`, `hydrate`, `run`, `ports`, `ls`, `sync`, `rm`, `restore`, `doctor`, `skill`, `uninstall`).
- Produces: Automated §8.1 #3 + §8.2 acceptance suite in `tests/slice2_acceptance_tests.rs` and updated `verify-grove` skill driven live against the built binaries.

- [ ] **Step 1: Write `tests/slice2_acceptance_tests.rs` covering §8.1 #3 and §8.2 end-to-end scenario**
  - Builds a realistic disposable monorepo sandbox with Next.js/Vite config, Husky v9 `.husky/_`, `.env.local` + `.env.prod.local`, ignored `prisma/dev.db`, modified `.claude/settings.local.json`, simulated `t3`/`claude`/`codex`/`fathom` worktrees, and an untrusted fork PR worktree (including plain local branch fetched from `pull/N/head`).
  - Drives the compiled `grove` binary end-to-end: `grove init --yes` -> `grove ls` -> `grove new` + parallel `grove run` -> refuse untrusted PR variants -> merge branches -> `grove sync --dry-run` (zero writes) -> `grove sync --now` (verifying `prisma/dev.db` worktree is kept and `.claude/settings.local.json` worktree is archived + cleaned) -> `grove rm` dirty worktree -> `grove restore --apply` -> `grove restore --prune-older-than` -> `grove uninstall --with-worktrees`, grading strictly from git, process, HTTP, and disk state.

- [ ] **Step 2: Update `.claude/skills/verify-grove/` for Slice 2 and drive it live**
  - Update `SKILL.md`, `scripts/sandbox.sh`, and add `features/slice2-cleanup-rescue.md` covering `ls`, `sync`, `rm`, `restore`, quarantine recovery, and `uninstall --with-worktrees`.
  - Run the live sandbox drive and verify clean exit + evidence.

- [ ] **Step 3: Full verification gate**
  - Run: `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Expected: All unit, integration, and acceptance tests pass with 0 warnings on macOS, then push PR for `mbp2015` Linux CI + adversarial/CodeRabbit review.

- [ ] **Step 4: Commit**
  - `git commit -m "test(slice2): add Slice 2 acceptance suite and update verify-grove skill"`
