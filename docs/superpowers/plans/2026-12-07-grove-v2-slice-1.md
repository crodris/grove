# Grove v2 Slice 1 (Hydrate, `.env`, Ports, Lifecycle) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace Grove v1's macOS-only ASIF bash script via a Tag-and-Replace cutover (`archive/v1-asif`) and ship Milestone 1 / Slice 1 of the Rust `grove` + `git-grove` CLI: `SafeFs`, Gate 0 + inductive trust model, safe `.env*`/`.worktreeinclude` propagation, deterministic port isolation (`grove run`, `CLAUDE_ENV_FILE`, `grove ports`, `.env*` patching), offline-first dependency hydration, `grove init`, `grove new`, `grove doctor --scan`, `grove skill`, `grove uninstall` (repo + global), and the v2 `verify-grove` skill.

**Architecture:** Plain-directory Rust single binary (`grove`, plus thin `git-grove` `[[bin]]`) layering over standard Git worktrees with zero disk images or background daemons. Every filesystem touch routes through one descriptor-relative `SafeFs` primitive; every Git call enforces static local-env scrubbing, `--no-optional-locks` on read-only paths, and pre-trust filter/hook isolation; trust is proved inductively across `HEAD` and shared `refs/heads/*` reflogs. Slice 2 (`grove ls`, `grove sync`, `grove rm`, `grove restore`, background sync, quarantine-aware slot pruning) plugs cleanly onto these exact modules and state schemas in a follow-up plan.

**Tech Stack:** Rust (edition 2021, stable toolchain via `mise`/`rustup`), `clap` (derive), `serde` / `serde_json` / `toml`, `sha2`, `uuid`, `url`, `globset`, `unicode-normalization`, `libc`, `fs2`, `socket2`, `tempfile` (dev). Platforms: macOS (Apple Silicon + Intel) and Linux (`x86_64` + `aarch64`).

**Spec:** [2026-12-07-grove-v2-design.md](/Users/christopherrodrigues/.t3/scratch/2026-12-07-https-twig-leostera-dev-i-ec04c406/grove/docs/superpowers/specs/2026-12-07-grove-v2-design.md)

## Global Constraints

- **Repo cutover:** Tag current v1 `HEAD` (`aa0aa0c`) as `archive/v1-asif`, then clear legacy v1 bash files on `main` in a clean v2 scaffolding commit (never rewrite or force-push v1 history).
- **Minimum Git version:** Git `2.38+` (exit `1` with upgrade hint if older).
- **Platforms:** macOS (Apple Silicon + Intel) and Linux (`x86_64` + `aarch64`); zero Windows code required in v2.0.
- **CLI binaries:** Both `grove` and `git-grove` built from one crate (`[[bin]]` targets sharing `src/lib.rs`).
- **Exit codes:** `0` = success (and non-fatal hook warnings/skips in `--session-start` / `--git-post-checkout`), `1` = operational/I/O/Git/install error, `2` = CLI usage error (`clap` standard, plus `--dry-run --fetch`), `3` = safety refusal, `10` = trust refusal / `BLOCKED_TRUST_DOWNGRADE` on manual `grove hydrate`.
- **Zero `/bin/sh -c`:** All subprocesses use `std::process::Command` with explicit `OsStr` argv arrays, mandatory `--`, full ref qualification, and startup scrubbing of the 18 static local-git env vars without spawning `git` before Gate 0.
- **`$GROVE_HOME`:** Defaults to `~/.grove` (overridable via `GROVE_HOME`), mode `0700`, verified UID match and `(mode & 0o077) == 0`.
- **Read-only contract:** `grove ports` (without `--reallocate`), `grove doctor`, and `grove skill` perform **zero** writes to `<gitdir>`, `<common-dir>`, worktrees, or `$GROVE_HOME`, and succeed in `chmod -R a-w` / read-only sandboxes.
- **State schema version:** Every JSON state file and TOML config file carries `"version": 1` / `version = 1` and is written atomically via temp file + `fsync` + rename.
- **Canonical lock ordering:** `config.lock` (1) → `worktree-<dev>-<ino>.lock` (2, ascending `(st_dev, st_ino)`) → `saved-<repo-id>.lock` (5) → `slots.lock` (6).
- **Single wall-clock deadlines:** `--git-post-checkout`: `60s` (`5s` cleanup reserve); `--session-start`: `240s` (`5s` cleanup reserve); manual `hydrate`: `300s`.
- **No telemetry, no arbitrary shell execution in `.grove.toml`, no tracked `.grove.toml` control of trust/enrollment/deletion/accelerators.**

## Review Focus

1. **Forged `.git` pointer file in an untrusted download:** A downloaded folder outside any repo contains a `.git` file saying `gitdir: /Users/me/enrolled/.git/worktrees/wt1`. Gate 0 must reject it before spawning `git` via the `<gitdir>/gitdir` back-link check (pinned in Task 5).
2. **Untrusted PR with custom non-LFS smudge/process filter + relative `core.hooksPath`:** Running `grove new pr-99 origin/pr/99` must never run the PR's hook OR smudge filter before trust is evaluated, and must still exit `0` printing the secret-free path on stdout (pinned in Tasks 3 & 9).
3. **Claude Code worktree with `.worktreeinclude` containing `.npmrc` + `CLAUDE_ENV_FILE` stale keys:** Claude Code pre-copies `.npmrc` before `SessionStart` runs; Guard 3 must adopt matching `.npmrc` instead of blocking install, and moving to a second worktree must clear stale `GROVE_EXPORTED_KEYS` when running `grove run` (pinned in Tasks 7 & 8).
4. **Fresh secret-free fork-PR review worktree re-hydrated twice:** First hydrate assigns a port slot and synthesizes a port-only `.env.local` (`synthesized: true`); second hydrate must NOT fire `BLOCKED_TRUST_DOWNGRADE`, whereas a previously `FULL_TRUST` hydrated worktree switched to an `UNVERIFIED` or `UNTRUSTED_PR` branch MUST fire `BLOCKED_TRUST_DOWNGRADE` (pinned in Task 5).
5. **macOS `O_NOFOLLOW_ANY` `..` traversal & Linux same-FS bind mount during `SafeFs` operations:** A relative config path like `../outside/.env.local` must fail pre-syscall on both macOS and Linux, and `SafeFs::remove_dir_all_beneath` must refuse mount crossings and never `chmod` `0444` hardlinked files (pinned in Task 2).

---

## File Structure (Slice 1)

```
Cargo.toml                             # crate metadata, dependencies, [lib] + [[bin]] grove & git-grove
src/
  lib.rs                               # top-level run(args) -> ExitCode, static env scrub, legacy .asif notice
  main.rs                              # grove binary entrypoint
  bin/git_grove.rs                     # git-grove binary entrypoint
  exit.rs                              # GroveError enum + ExitCode (0, 1, 2, 3, 10)
  cli.rs                               # clap derive CLI definitions for Slice 1 + hidden --grove-v2 flag
  safe_fs.rs                           # SafeFs root handle, pre-syscall validation, openat2/O_NOFOLLOW_ANY, mnt_id, atomic no-replace writes, remove_dir_all_beneath
  git.rs                               # Git 2.38+ check, pre-trust/read-only runner, porcelain-z parser, resolve_baseline, resolved_env_source
  config.rs                            # $GROVE_HOME validation, Config/RepoConfig/GroveToml structs, precedence merge, atomic JSON helpers
  locks.rs                             # LockManager enforcing canonical rank order + deadline-bounded try_lock polling
  gate.rs                              # Pure-Rust Gate 0 (id + canonical_common_dir + back-link), post-Gate-0 URL normalizer
  trust.rs                             # Inductive is_trusted(C) over HEAD + refs/heads/* reflogs, 5-state TrustState, TTY --trust prompt
  env_sync.rs                          # Hard Security Denylist ([._-]+), outbound copy-if-missing, drift-refresh, checksum normalization
  ports.rs                             # slots.json allocator, WHATWG bad ports, loopback probe, --reallocate, allowlist/URL validator, .env* patching, CLAUDE_ENV_FILE, grove run exec + {{VAR}}
  hydrate.rs                           # Clean-Tree Guard, sanitized tool PATH, 2-phase runtime-pin ABI check, per-dir/eco hashing, pgid runner, same-volume npm ci backup journal
  hooks.rs                             # Launcher symlink, Claude SessionStart JSON + CLAUDE_ENV_FILE, post-checkout wrapper & Grove-owned chaining, Husky/custom hooksPath check
  commands/
    mod.rs
    init.rs                            # grove init [--yes]
    uninstall.rs                       # grove uninstall [repo] [--global]
    hydrate.rs                         # grove hydrate
    new.rs                             # grove new <branch> [base] [--trust]
    run.rs                             # grove run
    ports.rs                           # grove ports
    doctor.rs                          # grove doctor [--scan]
    skill.rs                           # grove skill
assets/
  SKILL.md                             # Bundled deterministic agent skill (include_str!)
tests/
  support/mod.rs                       # Reusable git repo, bare repo, fake PM shim, read-only sandbox test harness
  safe_fs_tests.rs
  git_gate_tests.rs
  trust_tests.rs
  env_sync_tests.rs
  ports_run_tests.rs
  hydrate_tests.rs
  cli_lifecycle_tests.rs
.github/workflows/ci.yml               # macOS + Linux Rust CI
.claude/skills/verify-grove/           # Rewritten v2 verify-grove skill & sandbox script
```

---

### Task 1: Repo Cutover (`archive/v1-asif`), Rust Toolchain & Crate Scaffolding

**Files:**
- Modify: `Cargo.toml` (create), `src/lib.rs` (create), `src/main.rs` (create), `src/bin/git_grove.rs` (create), `src/exit.rs` (create), `src/cli.rs` (create)
- Remove: `grove`, `grove-test.sh`, `lint.sh` (archived under tag `archive/v1-asif`)
- Test: `tests/cli_scaffold_tests.rs`

**Interfaces:**
- Consumes: none (foundation task)
- Produces:
  - `grove::exit::{GroveError, ExitCode}` (`Success = 0`, `Operational = 1`, `Usage = 2`, `SafetyRefusal = 3`, `TrustRefusal = 10`)
  - `grove::cli::{Cli, Command}` (clap derive structs including `--grove-v2`, `--repo <PathBuf>`, and all Slice 1 subcommands)
  - `grove::run<I, T>(args: I) -> ExitCode` (scrubs the 18 static local-git env vars on entry, prints non-destructive notice to stderr if legacy `.asif` files exist in `$GROVE_HOME`)

- [ ] **Step 1: Verify Rust toolchain and perform Tag-and-Replace cutover**

Ensure `rustc`/`cargo` is installed (if missing on macOS dev box, install via `mise use -g rust@stable` or `brew install rustup-init`), then tag v1 and clear legacy v1 scripts:

```bash
git tag -a archive/v1-asif -m "Archive Grove v1 (macOS ASIF bash CLI) before Rust v2 cutover" aa0aa0c
git rm grove grove-test.sh lint.sh
```

Verify: `git tag -l archive/v1-asif` prints `archive/v1-asif` and `git rev-parse archive/v1-asif^{commit}` equals `aa0aa0c`.

- [ ] **Step 2: Create `Cargo.toml` with dual `grove` + `git-grove` binaries and minimal dependencies**

Pin `edition = "2021"`, `name = "grove"`, `version = "2.0.0-alpha.1"`, `[lib] name = "grove"`, `[[bin]] name = "grove" path = "src/main.rs"`, `[[bin]] name = "git-grove" path = "src/bin/git_grove.rs"`, and dependencies (`clap`, `serde`, `serde_json`, `toml`, `sha2`, `hex`, `uuid`, `url`, `globset`, `unicode-normalization`, `libc`, `fs2`, `socket2`, `thiserror`; dev-dependencies: `tempfile`, `assert_cmd`, `predicates`).

- [ ] **Step 3: Write failing tests in `tests/cli_scaffold_tests.rs`**

```rust
#[test]
fn both_binaries_accept_grove_v2_and_report_version() {
    // Run `grove --grove-v2 --version` and `git-grove --grove-v2 --version`: both exit 0 and print "2.0.0"
}

#[test]
fn exit_codes_match_spec_contract() {
    // Unknown flag exits 2 (Usage)
    // GroveError::SafetyRefusal maps to 3; GroveError::TrustRefusal maps to 10; GroveError::Operational maps to 1
}

#[test]
fn startup_scrubs_static_git_env_vars_and_warns_on_legacy_asif() {
    // Set GIT_DIR, GIT_WORK_TREE, GIT_QUARANTINE_PATH, GIT_REPLACE_REF_BASE in child env;
    // create a dummy $GROVE_HOME/legacy.asif file; run `grove skill` -> exits 0, stderr mentions legacy v1 .asif without deleting it
}
```

- [ ] **Step 4: Run test to verify failure**

Run: `cargo test --test cli_scaffold_tests`
Expected: FAIL (missing `src/lib.rs`, `src/exit.rs`, `src/cli.rs`)

- [ ] **Step 5: Implement `src/exit.rs`, `src/cli.rs`, `src/lib.rs`, `src/main.rs`, `src/bin/git_grove.rs`**

Implement:
- `pub enum ExitCode { Success = 0, Operational = 1, Usage = 2, SafetyRefusal = 3, TrustRefusal = 10 }`
- `pub const SCRUBBED_GIT_ENV_VARS: &[&str]` containing all 18 vars from §4.1 (`GIT_DIR`, `GIT_COMMON_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`, `GIT_NAMESPACE`, `GIT_PREFIX`, `GIT_SUPER_PREFIX`, `GIT_GRAFT_FILE`, `GIT_SHALLOW_FILE`, `GIT_IMPLICIT_WORK_TREE`, `GIT_NO_REPLACE_OBJECTS`, `GIT_REPLACE_REF_BASE`, `GIT_QUARANTINE_PATH`).
- `Cli` with global `--grove-v2` (hidden flag) and `--repo <PathBuf>`, plus Slice 1 subcommands matching §6.2 signatures (`Init`, `Hydrate`, `New`, `Run`, `Ports`, `Doctor`, `Skill`, `Uninstall`) returning stub `GroveError::Operational("not yet implemented")` until their owning tasks land (`Skill` returns placeholder string so scaffold test passes).

- [ ] **Step 6: Run tests and verify pass**

Run: `cargo test --test cli_scaffold_tests`
Expected: PASS (3/3)

- [ ] **Step 7: Commit**

```bash
git add Cargo.toml Cargo.lock src/ tests/cli_scaffold_tests.rs
git commit -m "chore: cut over to Rust v2 scaffold (v1 archived at archive/v1-asif)"
```

---

### Task 2: `SafeFs` Descriptor-Relative Filesystem Primitive

**Files:**
- Create: `src/safe_fs.rs`
- Modify: `src/lib.rs` (export `pub mod safe_fs;`)
- Test: `tests/safe_fs_tests.rs`

**Interfaces:**
- Consumes: `crate::exit::GroveError`
- Produces:
  - `pub struct SafeRoot { ... }` with `SafeRoot::open(path: &Path) -> Result<Self, GroveError>` (records `root_dev`, `root_ino`, and Linux `root_mnt_id` via `statx(STATX_MNT_ID)` / `/proc/self/fdinfo/<fd>`)
  - `pub fn validate_rel_path(rel: &Path) -> Result<Vec<OsString>, GroveError>` (pre-syscall rejection of `..`, `/`, prefix, `\`, NUL)
  - `SafeRoot::open_regular_file(&self, rel: &Path) -> Result<std::fs::File, GroveError>` (`O_NONBLOCK | O_NOFOLLOW` + `fstat().is_file()` + no-symlink component traversal + mount boundary check)
  - `SafeRoot::read_capped(&self, rel: &Path, max_bytes: u64) -> Result<Vec<u8>, GroveError>`
  - `SafeRoot::write_atomic_noreplace(&self, rel: &Path, bytes: &[u8], mode: u32) -> Result<WriteOutcome, GroveError>` (`WriteOutcome::{Created, AlreadyExists}`; creates missing parent dirs safely, sets `mode` via `openat` + `fchmod` if widening within `(mode & 0o007) == 0`, `fsync`s, publishes via `renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)`)
  - `SafeRoot::write_atomic_replace(&self, rel: &Path, bytes: &[u8], mode: u32) -> Result<(), GroveError>`
  - `SafeRoot::remove_dir_all_beneath(&self, rel: &Path) -> Result<(), GroveError>` (no-symlink, mount-confined, `fchmod(dir_fd, 0o700)` on `0555` dirs, **never** `chmod`s `0444` regular files)
  - `SafeRoot::walk_files(&self, prune: &dyn Fn(&Path) -> bool) -> Result<Vec<SafeEntry>, GroveError>`

- [ ] **Step 1: Write failing tests in `tests/safe_fs_tests.rs`**

```rust
#[test]
fn rejects_parent_dir_absolute_backslash_and_nul_before_syscall() {
    // validate_rel_path("../outside/.env.local"), "/etc/passwd", "a\\b", "a\0b" all return Err(GroveError::SafetyRefusal(_))
}

#[test]
fn rejects_symlink_at_leaf_and_parent_component() {
    // root/link_dir -> external_dir; SafeRoot::open_regular_file("link_dir/secret") and write_atomic_noreplace("link_dir/.env") both fail
    // root/internal_link -> root/public; write_atomic_noreplace("internal_link/.env") fails
}

#[test]
fn rejects_fifo_without_hanging() {
    // mkfifo(root/pipe); SafeRoot::open_regular_file("pipe") returns Err immediately (does not block)
}

#[test]
fn write_atomic_noreplace_preserves_concurrent_file_and_applies_secret_mode() {
    // First write returns WriteOutcome::Created with mode 0o600 (or 0o640 even under umask 0o077, rejecting 0o644 world-readable secret mode)
    // Second write to same path returns WriteOutcome::AlreadyExists without overwriting original bytes
}

#[test]
fn remove_dir_all_beneath_handles_readonly_dirs_without_chmodding_hardlinked_0444_files() {
    // Create 0o444 file hardlinked to an external inode + 0o555 subdir containing it;
    // remove_dir_all_beneath succeeds and external hardlink still has mode 0o444 (unchanged!)
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test safe_fs_tests`
Expected: FAIL (`safe_fs` module missing)

- [ ] **Step 3: Implement `src/safe_fs.rs`**

Implement component-by-component descriptor traversal using `libc::openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` on macOS (and Linux fallback when `openat2` returns `ENOSYS`/`EPERM` under seccomp), plus Linux `SYS_openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` and per-fd `mnt_id` check via `statx(STATX_MNT_ID)` / `/proc/self/fdinfo/<fd>`. Implement `renameat2(..., RENAME_NOREPLACE)` on Linux (`linkat`+`unlinkat` fallback) and `renameatx_np(..., RENAME_EXCL)` on macOS. Enforce `(mode & 0o007) == 0` when `fchmod`ing secret modes.

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test safe_fs_tests`
Expected: PASS (5/5)

- [ ] **Step 5: Commit**

```bash
git add src/safe_fs.rs src/lib.rs tests/safe_fs_tests.rs
git commit -m "feat: add descriptor-relative SafeFs primitive"
```

---

### Task 3: Git Subprocess Hygiene, Worktree Discovery & Baseline Resolution

**Files:**
- Create: `src/git.rs`
- Create: `tests/support/mod.rs`
- Modify: `src/lib.rs` (export `pub mod git;`)
- Test: `tests/git_gate_tests.rs` (Git portion first; Gate 0 added in Task 5)

**Interfaces:**
- Consumes: `crate::exit::GroveError`
- Produces:
  - `pub enum GitMode { ReadOnly, PreTrust, Mutating }`
  - `pub struct GitRunner { ... }` with `GitRunner::check_min_version() -> Result<(u32, u32, u32), GroveError>` (requires `>= 2.38.0`), `run(&self, mode: GitMode, cwd: &Path, args: &[&OsStr]) -> Result<GitOutput, GroveError>`, `disable_all_filter_args(&self, git_dir: &Path) -> Result<Vec<String>, GroveError>` (queries `git config --name-only --get-regexp '^filter\..*\.(smudge|process|clean)$'` and returns `-c` disable flags for every configured driver + LFS + `core.attributesfile=/dev/null`)
  - `pub struct WorktreeInfo { pub path: PathBuf, pub gitdir: PathBuf, pub head_oid: Option<String>, pub branch: Option<String>, pub is_bare: bool, pub is_detached: bool, pub is_prunable: bool, pub is_locked: bool, pub lock_reason: Option<String> }`
  - `pub fn list_worktrees(git: &GitRunner, repo_path: &Path) -> Result<Vec<WorktreeInfo>, GroveError>` (parses `git --no-optional-locks -c core.fsmonitor=false worktree list --porcelain -z` without crashing on `prunable` `ENOENT`)
  - `pub fn resolve_baseline(git: &GitRunner, common_dir: &Path, override_branch: Option<&str>) -> Result<ResolvedBaseline, GroveError>` (implements §4.2 4-step precedence + `rev-parse --verify <ref>^{commit}`)
  - `pub fn resolved_env_source(worktrees: &[WorktreeInfo], configured_env_source: Option<&Path>) -> Option<PathBuf>`
  - `pub fn bare_primary_worktrees(worktrees: &[WorktreeInfo], baseline: &ResolvedBaseline, configured_env_source: Option<&Path>) -> Vec<PathBuf>`
  - `pub fn validate_branch_name(git: &GitRunner, name: &str) -> Result<(), GroveError>` (`!name.starts_with('-')` + `git check-ref-format --branch`)

- [ ] **Step 1: Create `tests/support/mod.rs` and write failing tests in `tests/git_gate_tests.rs`**

```rust
#[test]
fn list_worktrees_handles_prunable_and_bare_repos_without_enoent() {
    // Create repo + 2 worktrees, rm -rf worktree 2; list_worktrees succeeds and marks wt2 is_prunable == true
    // Create bare repo + linked worktree; first entry is_bare == true
}

#[test]
fn read_only_git_preserves_index_mtime_on_chmod_readonly_gitdir() {
    // Record .git/index mtime; chmod -R a-w .git; run GitRunner::run(GitMode::ReadOnly, ..., ["status", "--porcelain"]) -> succeeds, mtime unchanged
}

#[test]
fn resolve_baseline_follows_spec_precedence_and_ignores_dangling_origin_head() {
    // Dangling refs/remotes/origin/HEAD falls through to refs/remotes/origin/main
    // User override default_branch wins over origin/HEAD
    // Local-only repo falls back to refs/heads/main, never arbitrary HEAD
}

#[test]
fn disable_all_filter_args_covers_custom_non_lfs_drivers() {
    // Set filter.custom.smudge = "touch /tmp/pwned" and filter.custom.process = "...";
    // disable_all_filter_args includes filter.custom.smudge=cat, filter.custom.process=, filter.custom.clean=cat, core.attributesfile=/dev/null
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test git_gate_tests`
Expected: FAIL (`git` module missing)

- [ ] **Step 3: Implement `src/git.rs` and `tests/support/mod.rs`**

Implement `GitRunner` enforcing `--no-optional-locks -c core.fsmonitor=false` + `GIT_OPTIONAL_LOCKS=0` on `ReadOnly` and `PreTrust`, plus full pre-trust `-c` flags (`core.hooksPath=/dev/null`, `diff.external=`, `core.pager=cat`, `core.attributesfile=/dev/null`, and `disable_all_filter_args`). Parse `worktree list --porcelain -z` (NUL-delimited lines, blank NUL-terminated records, resolving `<gitdir>` cleanly even for `prunable` records).

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test git_gate_tests`
Expected: PASS (4/4)

- [ ] **Step 5: Commit**

```bash
git add src/git.rs src/lib.rs tests/support/mod.rs tests/git_gate_tests.rs
git commit -m "feat: add Git runner, pre-trust filter isolation, and baseline resolution"
```

---

### Task 4: `$GROVE_HOME`, Versioned Config/State Schemas & Canonical Lock Manager

**Files:**
- Create: `src/config.rs`
- Create: `src/locks.rs`
- Modify: `src/lib.rs` (export `pub mod config; pub mod locks;`)
- Test: `tests/config_locks_tests.rs`

**Interfaces:**
- Consumes: `crate::exit::GroveError`, `crate::safe_fs::SafeRoot`
- Produces:
  - `pub struct GroveHome { pub root: PathBuf }` with `GroveHome::resolve_readonly() -> Result<Self, GroveError>` and `GroveHome::ensure_initialized() -> Result<Self, GroveError>` (mode `0700`, UID + `(mode & 0o077) == 0` check)
  - `pub struct UserConfig` (`version: 1`, `repos: BTreeMap<String, RepoEnrollment>`, global `[hydrate]`, `[sync]`, `[cleanup]`, `[ports]`) and `pub struct RepoGroveToml` (strictly allowed declarative subset: `version`, `[hydrate] dirs`, `[ports]`, `[caches]` suggestion-only; disallowed keys recorded as `Vec<String>` warnings for `doctor`)
  - `pub struct EffectiveConfig` + `EffectiveConfig::merge(user: &UserConfig, repo_id: Option<&str>, tracked: Option<&RepoGroveToml>, cli: &CliOverrides) -> Self` (exact precedence: `CLI > [repos.<id>.<sec>] > global [<sec>] > trusted .grove.toml > defaults`)
  - Versioned JSON state structs (`version: 1`): `SlotsState`, `StartMarker`, `HydratedMarker`, `TrustedReceipt`, `LocalSums`, `ActiveInstall`, `NpmBackupJournal` + `read_json<T>` / `write_json_atomic<T>` (temp file + `fsync` + rename; `EACCES`/`EROFS` returns `GroveError::Operational` naming exact denied path)
  - `pub enum LockRank { Config = 1, Worktree = 2, Saved = 5, Slots = 6 }`
  - `pub struct LockManager` + `pub struct HeldLock` enforcing strictly ascending `LockRank` (and ascending `(st_dev, st_ino)` for multiple worktrees) with debug/runtime rank assertion and `acquire_with_deadline(lock_path, deadline)` polling `try_lock_exclusive` with 10ms → 200ms backoff.

- [ ] **Step 1: Write failing tests in `tests/config_locks_tests.rs`**

```rust
#[test]
fn grove_home_rejects_world_or_group_writable_dir() {
    // chmod 0o755 temp_grove_home; GroveHome::resolve_readonly returns Err(SafetyRefusal)
}

#[test]
fn config_precedence_and_tracked_grove_toml_disallowed_key_rejection() {
    // Put trust.remote_branches = false and sync.orphan_idle_hours = 0 inside tracked .grove.toml -> ignored & returned in warnings;
    // Verify CLI > [repos.<id>.hydrate] > global [hydrate] > trusted .grove.toml > defaults
}

#[test]
fn lock_manager_enforces_canonical_rank_order_and_respects_deadline() {
    // Acquiring Slots (6) then Worktree (2) returns Err(Operational("lock order violation"));
    // Contended lock times out cleanly within 150ms deadline
}

#[test]
fn atomic_json_write_reports_exact_denied_path_in_readonly_dir() {
    // chmod 0o500 dir; write_json_atomic returns Err whose message contains the exact target path
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test config_locks_tests`
Expected: FAIL (`config` / `locks` modules missing)

- [ ] **Step 3: Implement `src/config.rs` and `src/locks.rs`**

Include all §5.1 default values verbatim (`base_stride = 1`, `PORT = 3000`, `post_checkout_timeout_secs = 60`, `session_start_timeout_secs = 240`, `manual_timeout_secs = 300`, `manual_idle_minutes = 5`, `background_idle_minutes = 30`, `harness_idle_hours = 24`, `orphan_idle_hours = 24`, `stale_empty_hours = 72`, `prune_expire_days = 14`, `secret_mode = "0600"`, `chain_untrusted_orig = false`, `remote_branches = true`).

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test config_locks_tests`
Expected: PASS (4/4)

- [ ] **Step 5: Commit**

```bash
git add src/config.rs src/locks.rs src/lib.rs tests/config_locks_tests.rs
git commit -m "feat: add versioned config/state schemas and canonical lock manager"
```

---

### Task 5: Pure-Rust Gate 0 & Inductive Trust State Machine

**Files:**
- Create: `src/gate.rs`
- Create: `src/trust.rs`
- Modify: `src/lib.rs` (export `pub mod gate; pub mod trust;`)
- Test: `tests/git_gate_tests.rs` (append Gate 0 tests), `tests/trust_tests.rs`

**Interfaces:**
- Consumes: `crate::git::*`, `crate::config::*`, `crate::exit::GroveError`
- Produces:
  - `pub enum Gate0Result { Enrolled { repo_id: String, enrollment: RepoEnrollment, common_dir: PathBuf, gitdir: PathBuf, is_main: bool }, Unenrolled, MovedPath { repo_id: String, expected: PathBuf, actual: PathBuf }, ForgedBacklink }`
  - `pub fn check_gate0_pure_rust(cwd: &Path, config: &UserConfig) -> Result<Gate0Result, GroveError>` (zero `git` subprocesses! Reads `.git` file/dir, `commondir`, `<gitdir>/gitdir` back-link, and `<common-dir>/grove/id`)
  - `pub fn normalize_remote_url(raw: &str) -> Option<String>` (normalizes `git@host:org/repo(.git)`, `ssh://user@host[:port]/org/repo(.git)`, `https://host/org/repo(.git)` → lowercase `host/org/repo`)
  - `pub fn check_remote_url_pin(git: &GitRunner, common_dir: &Path, enrollment: &RepoEnrollment) -> Result<RemotePinStatus, GroveError>`
  - `pub enum TrustState { Unenrolled, UntrustedPr { reason: String }, BlockedTrustDowngrade { reason: String }, FullTrust { source: FullTrustSource }, Unverified { reason: String } }`
  - `pub fn evaluate_trust(ctx: &TrustContext) -> Result<TrustState, GroveError>` (implements §6.4 5-state machine + inductive `is_trusted(C)` over all enrolled worktrees' `HEAD` reflogs AND shared `refs/heads/*` reflogs, gating all trusted-remote checks on `trust.remote_branches == true`, and triggering `BlockedTrustDowngrade` ONLY on prior Full-Trust hydration — `grove-hydrated.json` exists OR any `grove-local-sums.json` entry has `synthesized == false`)
  - `pub fn prompt_tty_trust(state: &TrustState, is_tty: bool, input: &mut dyn BufRead, output: &mut dyn Write) -> Result<bool, GroveError>` (refuses non-TTY in ALL states; requires typed `"trust"` on `UntrustedPr`)

- [ ] **Step 1: Write failing tests in `tests/git_gate_tests.rs` and `tests/trust_tests.rs`**

```rust
// tests/git_gate_tests.rs
#[test]
fn gate0_rejects_forged_dot_git_pointer_without_spawning_git() {
    // Enrolled repo wt1 at /tmp/a/wt1; create unrelated dir /tmp/evil with `.git` containing `gitdir: <wt1_gitdir>`;
    // check_gate0_pure_rust("/tmp/evil", &cfg) returns Gate0Result::ForgedBacklink (Review Focus #1)
}

#[test]
fn gate0_rejects_replaced_repo_at_same_path_and_normalizes_ssh_https_urls() {
    // rm -rf enrolled repo, git init new repo at same path -> Gate0Result::Unenrolled
    // normalize_remote_url("git@GitHub.com:Crodris/Grove.git") == normalize_remote_url("https://github.com/crodris/grove")
}

// tests/trust_tests.rs
#[test]
fn inductive_lineage_covers_local_commits_merge_rebase_stacked_and_reattached_branches() {
    // 1. grove-style branch + 3 commits -> FullTrust
    // 2. git merge origin/main -> FullTrust
    // 3. git pull --rebase / git rebase origin/main -> FullTrust
    // 4. stacked branch created from feat-a in fresh worktree -> FullTrust (via refs/heads/feat-a reflog)
    // 5. remove worktree A, create new worktree on feat-a -> FullTrust
    // 6. Codex detached HEAD commits -> FullTrust
}

#[test]
fn lineage_blocks_fetch_head_amend_and_remote_branches_false() {
    // git checkout FETCH_HEAD (fork commit) && git commit --amend --no-edit -> NOT FullTrust
    // With trust.remote_branches = false: collaborator branch origin/collab-pr fails Conditions (b), (c), and UNTRUSTED_PR exemption
}

#[test]
fn blocked_trust_downgrade_ignores_synthesized_ports_but_fires_on_real_secrets() {
    // Fresh fork-PR worktree with only synthesized:true .env.local in grove-local-sums.json -> UntrustedPr (NOT BlockedTrustDowngrade!) (Review Focus #4)
    // Previously Full-Trust worktree (synthesized:false or grove-hydrated.json) switched to UNVERIFIED or UNTRUSTED_PR -> BlockedTrustDowngrade
}

#[test]
fn non_tty_trust_refused_in_all_states_and_pr_tty_requires_typing_trust() {
    // prompt_tty_trust(..., is_tty = false) returns Err(TrustRefusal) for both UntrustedPr and Unverified
    // prompt_tty_trust(UntrustedPr, is_tty = true, "yes\n") -> Ok(false); "trust\n" -> Ok(true)
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test --test git_gate_tests --test trust_tests`
Expected: FAIL (`gate` / `trust` modules missing)

- [ ] **Step 3: Implement `src/gate.rs` and `src/trust.rs`**

Implement pure-Rust `.git` / `commondir` / `<gitdir>/gitdir` resolution in `src/gate.rs`. In `src/trust.rs`, collect transitions `(old_oid, new_oid, reflog_msg)` via `git --no-optional-locks --no-replace-objects reflog show --format=%H%x00%gs` across all registered worktrees' `HEAD` and `refs/heads/*`, and evaluate the memoized inductive `is_trusted(C)` predicate matching §6.4 rules 1–5 (with a cycle/depth cap of 500 commits).

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test git_gate_tests --test trust_tests`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/gate.rs src/trust.rs src/lib.rs tests/git_gate_tests.rs tests/trust_tests.rs
git commit -m "feat: implement pure-Rust Gate 0 and inductive trust state machine"
```

---

### Task 6: Engine 2 — Hard Security Denylist, `.env*` / Certs / `.worktreeinclude` Sync & Drift Refresh

**Files:**
- Create: `src/env_sync.rs`
- Modify: `src/lib.rs` (export `pub mod env_sync;`)
- Test: `tests/env_sync_tests.rs`

**Interfaces:**
- Consumes: `crate::safe_fs::SafeRoot`, `crate::git::*`, `crate::config::*`, `crate::trust::TrustState`
- Produces:
  - `pub enum DenylistVerdict { Allowed, BlockedImmutable(String), BlockedOverridable(String) }`
  - `pub fn check_denylist(rel_path: &Path, env_cfg: &RepoEnvConfig) -> DenylistVerdict` (Unicode NFC lowercase, split on `/` then `[._-]+`, exact sensitive token + `^prod(\d+|db|local)$` + immutable `.envrc*`/`.env.me`/`.env.sentry-build-plugin`/basename checks + `allow` only exempting dir names and `live`)
  - `pub fn normalize_env_bytes(bytes: &[u8]) -> Vec<u8>` (strips `# >>> grove managed ports >>> ... # <<< grove managed ports <<<`, restores `# [grove-shadowed] ` prefix, trims empty-block newlines so synthesized port-only files hash to `sha256("")`)
  - `pub fn sync_local_files(params: &EnvSyncParams) -> Result<EnvSyncReport, GroveError>` (runs ONLY on `FullTrust`; copies missing untracked+gitignored `.env*`, `**/certificates/*.pem`, `.claude/settings.local.json`, and `.worktreeinclude` matches via `SafeRoot::write_atomic_noreplace` with `secret_mode`; adopts existing `.worktreeinclude` copies matching `<env_source>` into `grove-local-sums.json`; drift-refreshes unedited copies when `<env_source>` changes while preserving edited copies; prunes registered worktrees, any dir containing `.git`, and `.grove-*` dirs)

- [ ] **Step 1: Write failing tests in `tests/env_sync_tests.rs`**

```rust
#[test]
fn denylist_tokenization_and_immutable_overrides() {
    // .env.production, .env.prod.local, .env.prod2, .env.proddb, .env.prod-eu, .env.me, .envrc, config/production.pem -> BlockedImmutable (even when listed in allow!)
    // apps/live-chat/.env -> BlockedOverridable by default, Allowed when in allow
    // packages/product/.env.local -> Allowed (no false positive on "product")
}

#[test]
fn copies_missing_gitignored_files_pruning_nested_worktrees_and_dot_grove_dirs() {
    // Copies .env.local, apps/web/.env.development, certificates/dev.pem, .claude/settings.local.json, .worktreeinclude match
    // Skips tracked .env.example, unignored file in target, .claude/worktrees/other/.env.local, and .claude/worktrees/.grove-quarantine-1/.env.local
    // Written secret files have mode 0o600
}

#[test]
fn drift_refresh_updates_unedited_copy_and_preserves_user_edits() {
    // Modify main/.env.local -> second sync_local_files refreshes unedited wt/.env.local
    // Edit wt/.env.local -> modify main/.env.local again -> wt/.env.local kept untouched and reported in report.kept_edited
}

#[test]
fn adopts_claude_copied_worktreeinclude_npmrc_matching_env_source() {
    // Pre-copy main/.npmrc into wt/.npmrc before sync_local_files -> recorded in grove-local-sums.json
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test env_sync_tests`
Expected: FAIL (`env_sync` module missing)

- [ ] **Step 3: Implement `src/env_sync.rs`**

Use `unicode_normalization::UnicodeNormalization::nfc` for NFC lowercase path normalization, `SafeRoot` for all reads/writes (rejecting external source symlinks unless resolved target is beneath `allow_external_symlink_roots`, applying denylist relative to that root), and batch `git check-ignore --stdin -z` against BOTH `<env_source>` and target worktree.

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test env_sync_tests`
Expected: PASS (4/4)

- [ ] **Step 5: Commit**

```bash
git add src/env_sync.rs src/lib.rs tests/env_sync_tests.rs
git commit -m "feat: implement Engine 2 denylist, .env/.worktreeinclude copy, and drift refresh"
```

---

### Task 7: Engine 3 — Port Allocator, `.env*` Patching, `grove ports`, `grove run` & `CLAUDE_ENV_FILE`

**Files:**
- Create: `src/ports.rs`
- Create: `src/commands/mod.rs`, `src/commands/ports.rs`, `src/commands/run.rs`
- Modify: `src/lib.rs` (export `pub mod ports; pub mod commands;`, wire `Ports` and `Run`)
- Test: `tests/ports_run_tests.rs`

**Interfaces:**
- Consumes: `crate::safe_fs::SafeRoot`, `crate::config::*`, `crate::locks::LockManager`, `crate::env_sync::normalize_env_bytes`, `crate::git::*`
- Produces:
  - `pub const RESTRICTED_PORTS: &[u16]` (all 19 WHATWG/Chromium ports `>= 1024`: `1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080`)
  - `pub fn validate_ports_config(cfg: &PortsConfig) -> Result<(), GroveError>` (enforces key allowlist + `PGPORT` + reserved/proxy/registry exclusion list, `base_stride >= 1`, `1024..=65535` bounds, `{{VAR}}` requirement, RFC-3986 loopback URL/scheme allowlist `{http,https,ws,wss,postgres,postgresql,redis}`, shell-metachar rejection)
  - `pub fn allocate_or_get_slot(home: &GroveHome, locks: &LockManager, req: &SlotRequest) -> Result<SlotAssignment, GroveError>` (records ONLY slot-derived ports in `slots.json`'s `ports` set, skipping `RESTRICTED_PORTS`, active `ports` + `previous_ports`, slot-0 base ports, and loopback-only `127.0.0.1`+`[::1]` probes; skips probing ports already owned by same `<gitdir>`)
  - `pub fn reallocate_slot(...) -> Result<SlotAssignment, GroveError>` (holds `worktree.lock` → `slots.lock`, moves live old ports to `previous_ports`, claims new slot, re-patches `.env*` + `grove-local-sums.json`)
  - `pub fn patch_managed_env_file(root: &SafeRoot, rel: &Path, vars: &BTreeMap<String, String>, secret_mode: u32) -> Result<PatchOutcome, GroveError>` (top-inserted block, `# [grove-shadowed] ` for `KEY=` and `export KEY=`, uncomment on key removal, `sha256("")` empty normalization)
  - `pub fn format_shell_exports(wt: &Path, vars: &BTreeMap<String, String>) -> Result<String, GroveError>` (emits `GROVE_WORKTREE`, `GROVE_EXPORTED_KEYS`, `GROVE_SLOT`, and strictly POSIX single-quoted values — shared by `grove ports --shell` and `CLAUDE_ENV_FILE`)
  - `pub fn substitute_argv_placeholders(args: &[OsString], vars: &BTreeMap<String, String>) -> Vec<OsString>` (`{{VAR}}` for known keys only; `{{{VAR}}}` escapes to `{{VAR}}`)
  - `commands::ports::exec(...)` (strictly read-only unless `--reallocate`; graceful sandbox `EPERM` conflict degradation)
  - `commands::run::exec(...)` (preserves caller `PATH`, clears stale `GROVE_EXPORTED_KEYS` on `GROVE_WORKTREE != cwd_wt`, injects vars, direct exec)

- [ ] **Step 1: Write failing tests in `tests/ports_run_tests.rs`**

```rust
#[test]
fn validator_enforces_key_allowlist_url_schemes_and_restricted_ports() {
    // Rejects NODE_ENV, GROVE_AUTO_SYNC, PIP_INDEX_URL, DOCKER_HOST, file://localhost/etc/passwd, http://localhost@evil.com, base_stride = 0, derived > 65535
    // Accepts PGPORT, VITE_PORT, NEXT_PUBLIC_APP_URL="http://localhost:{{PORT}}", DATABASE_URL="postgres://u:p@127.0.0.1:5432/app_{{GROVE_SLOT}}"
    // Allocator skips all 19 RESTRICTED_PORTS (tested independently of socket probe) and does NOT claim static :5432 in slots.json
}

#[test]
fn patch_env_file_top_inserts_shadows_exports_uncomments_and_normalizes_empty() {
    // Existing file with `export PORT=3000\nNEXTAUTH_URL=http://localhost:${PORT}\n` -> top block + `# [grove-shadowed] export PORT=3000`
    // Removing PORT from managed set restores `export PORT=3000`
    // Patching missing file produces normalized_sha256 == sha256("")
}

#[test]
fn grove_run_clears_stale_claude_env_keys_preserves_path_and_substitutes_argv() {
    // Set GROVE_WORKTREE=/wtA, GROVE_EXPORTED_KEYS=PORT,VITE_PORT, VITE_PORT=5174, PATH=/repo/bin:$PATH
    // Run `grove run -- env` in wtB (which only defines PORT) -> VITE_PORT is unset, PORT is wtB's port, /repo/bin still in PATH (Review Focus #3)
    // Run `grove run -- echo --port {{PORT}} {{{PORT}}}` -> prints `--port <wtB_port> {{PORT}}`
}

#[test]
fn grove_ports_is_strictly_readonly_in_chmod_500_sandbox() {
    // chmod -R a-w $GROVE_HOME and .git; `grove ports --json` succeeds and outputs slot + vars
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test ports_run_tests`
Expected: FAIL (`ports` module missing)

- [ ] **Step 3: Implement `src/ports.rs`, `src/commands/mod.rs`, `src/commands/ports.rs`, `src/commands/run.rs`**

Use `socket2::Socket` with `set_reuse_address(false)` bound strictly to `127.0.0.1` and `[::1]` plus `50ms` `TcpStream::connect_timeout` (gracefully skipping IPv6 if `EADDRNOTAVAIL`/`EAFNOSUPPORT`). In `grove run`, match `--env-file` if given, else auto-match `[ports.files]` in caller's subdir (leaving subdir-scoped `PORT` untouched when running from repo root without `--env-file`).

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test ports_run_tests`
Expected: PASS (4/4)

- [ ] **Step 5: Commit**

```bash
git add src/ports.rs src/commands/ src/lib.rs tests/ports_run_tests.rs
git commit -m "feat: implement Engine 3 port allocator, .env patching, grove ports, and grove run"
```

---

### Task 8: Engine 1 — Clean-Tree Guard, Runtime-Pin ABI Check, Sanitized Tool Resolution & `grove hydrate`

**Files:**
- Create: `src/hydrate.rs`
- Create: `src/commands/hydrate.rs`
- Modify: `src/lib.rs`, `src/commands/mod.rs`
- Test: `tests/hydrate_tests.rs`

**Interfaces:**
- Consumes: `crate::safe_fs::SafeRoot`, `crate::git::*`, `crate::config::*`, `crate::locks::LockManager`, `crate::gate::*`, `crate::trust::*`, `crate::env_sync::*`, `crate::ports::*`
- Produces:
  - `pub struct SanitizedToolEnv { pub path: OsString }` with `resolve_tool(name: &str, repo_roots: &[PathBuf], fallback_bin_dirs: &[PathBuf]) -> Option<PathBuf>` (filters out relative and repo-local `PATH` entries)
  - `pub fn check_clean_tree_guard(git: &GitRunner, wt: &Path, env_source: Option<&Path>, sums: Option<&LocalSums>, worktreeinclude: &[String]) -> Result<CleanTreeResult, GroveError>` (4-part check: clean tracked diff, zero clean-filter-aware `flagged_edits()`, zero untracked non-ignored files, zero recursive PM-config overrides pruning Bucket-1 stores and exempting `.worktreeinclude` files matching `<env_source>`)
  - `pub fn check_runtime_pin_abi(wt: &Path, ecosystem: Ecosystem, tool_env: &SanitizedToolEnv) -> Result<AbiCheck, GroveError>` (post-Full-Trust `cwd = <worktree>` probe scoped only to ecosystems being installed)
  - `pub fn run_hydrate(opts: &HydrateOptions) -> Result<HydrateOutcome, GroveError>` (end-to-end wall-clock deadline, `setpgid(0,0)` + `grove-active-install.json` + `-pgid` kill on timeout/signal, incremental per-`<dir>:<eco>` `grove-hydrated.json`, same-volume journaled `npm ci` backup with `backing_up`/`installing`/`committing` phases and surviving-installer recovery, Engine 2 before Engine 1, secret-free port allocation on `UntrustedPr`/`Unverified`)

- [ ] **Step 1: Write failing tests in `tests/hydrate_tests.rs`**

```rust
#[test]
fn clean_tree_guard_blocks_dirty_pm_configs_and_flagged_edits_but_allows_node_modules_and_worktreeinclude_npmrc() {
    // 1. Untracked apps/web/.npmrc -> blocked
    // 2. Modified tracked script marked assume-unchanged -> blocked
    // 3. node_modules/pkg/.npmrc -> allowed (Bucket-1 store pruned)
    // 4. Claude-Code-copied .npmrc matching main/.npmrc (in .worktreeinclude) -> allowed & adopted (Review Focus #3)
}

#[test]
fn runtime_pin_abi_check_probes_worktree_cwd_and_skips_on_mismatch() {
    // Fake `node` shim that prints v20 when cwd==worktree and v22 when cwd==$GROVE_HOME, with `.nvmrc` = "20" -> passes ABI check!
    // Fake `node` binary printing v22 everywhere with `.nvmrc` = "20" -> skips JS install without writing grove-hydrated.json
}

#[test]
fn npm_ci_failure_and_simulated_sigkill_restore_preexisting_node_modules() {
    // Pre-existing node_modules/keep.txt (first hydration, no installed_paths yet);
    // Fake `npm` shim creates partial node_modules/partial.txt then exits 1 -> partial removed, original keep.txt restored!
    // Write simulated SIGKILL journal (phase: "installing") + live child pgid -> next hydrate terminates pgid and restores backup
}

#[test]
fn hook_timeout_kills_process_group_and_exits_zero_without_writing_marker() {
    // Fake PM shim spawns a grandchild sleeper; set post_checkout_timeout_secs = 2;
    // `--git-post-checkout` finishes within ~3s, exits 0, grandchild is dead, grove-hydrated.json is absent
}

#[test]
fn incremental_markers_preserve_completed_js_when_python_fails() {
    // Repo with pnpm-lock.yaml (succeeds) + uv.lock (fails) -> grove-hydrated.json records `.:js` so next hydrate does not re-run pnpm
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test hydrate_tests`
Expected: FAIL (`hydrate` module missing)

- [ ] **Step 3: Implement `src/hydrate.rs` and `src/commands/hydrate.rs`**

Implement per-dir/per-ecosystem detection (`pnpm-lock.yaml` > `bun.lock`/`bun.lockb` > `yarn.lock` > `package-lock.json`, plus `uv.lock`, `Gemfile.lock`), Yarn Classic vs. Berry lockfile-header parsing, exact non-interactive commands from §6.3 (no blanket `CI=true`; `npm_config_confirm_modules_purge=false` for `pnpm`; `bundle check` before `bundle install`), platform-native `started_at_os` (`proc_pidinfo` on macOS, `/proc/<pid>/stat` field 22 on Linux), and single wall-clock deadline covering both lock-wait and install.

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test hydrate_tests`
Expected: PASS (5/5)

- [ ] **Step 5: Commit**

```bash
git add src/hydrate.rs src/commands/hydrate.rs src/commands/mod.rs src/lib.rs tests/hydrate_tests.rs
git commit -m "feat: implement Engine 1 hydration, clean-tree guard, and crash-safe npm ci backup"
```

---

### Task 9: Hooks, `grove init`, `grove new`, `grove doctor --scan`, `grove skill` & `grove uninstall`

**Files:**
- Create: `src/hooks.rs`, `assets/SKILL.md`
- Create: `src/commands/{init.rs,new.rs,doctor.rs,skill.rs,uninstall.rs}`
- Modify: `src/commands/mod.rs`, `src/lib.rs`, `src/commands/hydrate.rs` (wire `--session-start` JSON/`CLAUDE_ENV_FILE` + Grove-owned `post-checkout.grove-orig` chaining)
- Test: `tests/cli_lifecycle_tests.rs`

**Interfaces:**
- Consumes: all prior modules (`safe_fs`, `git`, `config`, `locks`, `gate`, `trust`, `env_sync`, `ports`, `hydrate`)
- Produces:
  - `hooks::install_launcher(home: &GroveHome) -> Result<PathBuf, GroveError>` (updates `$GROVE_HOME/bin/grove`)
  - `hooks::install_claude_session_start(settings_path: &Path, home: &GroveHome) -> Result<(), GroveError>` (preserves symlinked `settings.json`, matcher `startup|resume|clear|compact`, timeout `300`, probes `"${GROVE_HOME:-$HOME/.grove}/bin/grove"` first with `--grove-v2`)
  - `hooks::install_post_checkout_hook(common_dir: &Path, home: &GroveHome) -> Result<HookInstallOutcome, GroveError>` (moves prior hook once to `post-checkout.grove-orig`, refuses to clobber if `.grove-orig` exists, respects `core.hooksPath`)
  - `hooks::maybe_chain_orig_post_checkout(common_dir: &Path, trust: &TrustState, is_pass_through: bool, chain_untrusted: bool, args: &[String; 3]) -> Result<i32, GroveError>` (Grove-owned chaining decision!)
  - `hooks::emit_session_start_output(outcome: &HydrateOutcome, claude_env_file: Option<&Path>) -> Result<(), GroveError>` (writes `CLAUDE_ENV_FILE`, prints valid `hookSpecificOutput` JSON with `"hookEventName": "SessionStart"`, escaping & capping `additionalContext <= 2 KiB`, NEVER emitting `--trust` hints)
  - `commands::{init,new,doctor,skill,uninstall}::exec(...)`

- [ ] **Step 1: Write failing tests in `tests/cli_lifecycle_tests.rs`**

```rust
#[test]
fn init_enrolls_repo_wires_hooks_and_cp_r_gets_fresh_uuid() {
    // grove init --yes writes <common-dir>/grove/id, $GROVE_HOME/bin/grove, post-checkout wrapper, and ~/.claude/settings.json SessionStart
    // cp -R repo -> repo_copy; grove init --yes in repo_copy generates a DIFFERENT UUID without stealing original enrollment
}

#[test]
fn post_checkout_chaining_runs_orig_on_full_trust_and_passthrough_but_blocks_untrusted_pr() {
    // Pre-existing post-checkout writes marker file; grove init moves it to post-checkout.grove-orig
    // Full-Trust branch checkout + flag=0 file checkout -> marker written
    // Untrusted PR checkout -> marker NOT written (unless hooks.chain_untrusted_orig = true)
}

#[test]
fn grove_new_on_untrusted_pr_disables_hooks_and_filters_and_exits_zero() {
    // Repo has relative core.hooksPath hook + custom smudge filter + fork PR ref;
    // `grove new pr-review origin/pr/99` prints ONLY checkout path on stdout, exits 0, neither hook nor filter executed, no .env copied (Review Focus #2)
}

#[test]
fn session_start_writes_claude_env_file_and_valid_json_without_trust_hints() {
    // On FullTrust worktree: writes GROVE_WORKTREE, GROVE_EXPORTED_KEYS, GROVE_SLOT, PORT to CLAUDE_ENV_FILE; stdout parses as JSON with hookSpecificOutput.hookEventName == "SessionStart"
    // On UntrustedPr / Unverified: stdout JSON additionalContext does NOT contain "--trust"
}

#[test]
fn doctor_scan_is_strictly_readonly_and_detects_husky_nextjs_vite_and_blocked_envs() {
    // Repo with core.hooksPath=.husky/_, next.config.mjs, vite.config.ts, .env.local, .env.prod.local;
    // chmod -R a-w $GROVE_HOME and .git; `grove doctor --scan` exits 0, flags Husky, Next.js/Vite `grove run` / {{VITE_PORT}}, and BLOCKED .env.prod.local
}

#[test]
fn uninstall_restores_orig_hook_only_with_sentinel_and_removes_enrollment() {
    // grove uninstall deletes <common-dir>/grove/id, restores post-checkout.grove-orig, leaves $GROVE_HOME/saved/ intact
    // If post-checkout was overwritten without # grove-managed-hook-v2 sentinel, uninstall does NOT overwrite it
    // grove uninstall --global removes SessionStart hook and SKILL.md
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test --test cli_lifecycle_tests`
Expected: FAIL (`hooks` and command modules missing)

- [ ] **Step 3: Write `assets/SKILL.md` and implement `src/hooks.rs` and `src/commands/{init,new,doctor,skill,uninstall}.rs`**

Ensure `assets/SKILL.md` encodes every deterministic Situation → Action rule from §6.1 (including `grove run -- <cmd>`, `{{VITE_PORT}}`, `--allow-dirty`/exit `10`, Husky/T3/Fathom fallback, and strict PR-review rules). Ensure `grove new` uses `-c core.hooksPath=/dev/null worktree add --no-checkout`, evaluates trust on target OID, populates via `reset --hard HEAD` (with all filters disabled if untrusted), prints ONLY the checkout path on stdout, and exits `0` on untrusted PR creation. Ensure `grove doctor --scan` checks filesystem CoW strictly via `statfs` (zero file allocations).

- [ ] **Step 4: Run tests and verify pass**

Run: `cargo test --test cli_lifecycle_tests`
Expected: PASS (6/6)

- [ ] **Step 5: Commit**

```bash
git add assets/SKILL.md src/hooks.rs src/commands/ src/lib.rs tests/cli_lifecycle_tests.rs
git commit -m "feat: implement hooks, init, new, doctor --scan, skill, and uninstall"
```

---

### Task 10: Slice 1 Acceptance Gate — Real Next.js/Vite & Husky Tests, CI Workflow & v2 `verify-grove` Skill

**Files:**
- Create: `tests/slice1_acceptance_tests.rs`
- Modify: `.github/workflows/ci.yml`
- Rewrite: `.claude/skills/verify-grove/SKILL.md`, `.claude/skills/verify-grove/scripts/sandbox.sh`, `.claude/skills/verify-grove/features/README.md`, `.claude/skills/verify-grove/features/workspaces.md` (remove v1 ASIF/diskutil recipes for Slice 1 surfaces; note Slice 2 recipes as pending Slice 2)

**Interfaces:**
- Consumes: compiled `grove` and `git-grove` binaries
- Produces: Slice 1 automated acceptance gate + macOS/Linux CI workflow + rewritten v2 `verify-grove` skill

- [ ] **Step 1: Write real-stack Slice 1 acceptance test in `tests/slice1_acceptance_tests.rs`**

```rust
#[test]
fn parallel_real_dev_servers_bind_distinct_ports_and_husky_repo_hydrates_cleanly() {
    // Disposable pnpm monorepo with:
    // - real HTTP dev server scripts simulating Next.js (ignores .env PORT, binds process.env.PORT) and Vite (--port {{VITE_PORT}} --strictPort)
    // - .env.local + .env.prod.local + apps/web/.env.local
    // - Husky v9 core.hooksPath=.husky/_
    // - untrusted fork PR ref
    // 1. grove init --yes && grove doctor --scan
    // 2. grove new wt-a && grove new wt-b -> start both via `grove run`, assert distinct HTTP 200 responses on assigned ports, assert .env.prod.local absent in both
    // 3. grove new pr-99 origin/pr/99 -> secret-free, zero .env copied, ports isolated
    // 4. grove uninstall -> clean hook/enrollment teardown
}
```

- [ ] **Step 2: Run full Slice 1 test suite & lints**

Run:
```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
Expected: ALL tests PASS, zero clippy warnings, clean formatting.

- [ ] **Step 3: Update `.github/workflows/ci.yml` for macOS + Linux matrix**

Configure `ubuntu-latest` (verifying `git >= 2.38`) and `macos-latest` jobs running `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` (plus building both `grove` and `git-grove` release binaries).

- [ ] **Step 4: Rewrite `.claude/skills/verify-grove/` for Grove v2 Slice 1**

Replace v1 ASIF/macOS-26/`hdiutil` instructions in `SKILL.md` and `scripts/sandbox.sh` with plain-directory Rust v2 sandbox creation (`cargo build`, fake `HOME` + `GROVE_HOME`, pnpm monorepo fixture with `.env.prod.local` and Husky v9, `doctor`/`init`/`new`/`hydrate`/`run`/`ports`/`uninstall` verification). Run `.claude/skills/verify-grove/scripts/sandbox.sh doctor` against a fresh sandbox and clean up.

- [ ] **Step 5: Commit**

```bash
git add tests/slice1_acceptance_tests.rs .github/workflows/ci.yml .claude/skills/verify-grove/
git commit -m "test: add Slice 1 acceptance suite, macOS/Linux CI, and v2 verify-grove skill"
```
