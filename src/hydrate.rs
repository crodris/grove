use crate::config::{
    read_json, read_json_optional, write_json_atomic, CliOverrides, EffectiveConfig, EnvConfig,
    GroveHome, LocalSumEntry, LocalSums, NpmBackupEntry, NpmBackupJournal, NpmBackupPhase,
    PortsConfig, QuarantinePhase, RepoGroveToml, StartMarker, TrustedReceipt, UserConfig,
    VersionedState, STATE_SCHEMA_VERSION,
};
use crate::env_sync::{check_denylist, sync_local_files, DenylistVerdict, EnvSyncParams};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{
    bare_primary_worktrees, is_ancestor_pretrust, list_worktrees, parse_nul_paths,
    resolve_baseline, resolve_head_oid_pretrust, resolve_worktree_root, resolved_env_source,
    GitMode, GitRunner, ResolvedBaseline,
};
use crate::locks::LockManager;
use crate::ports::{
    allocate_or_get_slot, clear_pending_slot_reservation, get_existing_slot_readonly,
    patch_worktree_env_files, validate_ports_config, validate_ports_files_against_env_config,
    SlotAssignment, SlotRequest,
};
use crate::quarantine::{
    auto_rollback_dead_quarantines_for_gitdir, list_quarantine_records, lstat_optional,
    try_locked_dead_quarantine_rollback_with_deadline,
};
use crate::safe_fs::{validate_rel_path, SafeRoot};
use crate::trust::{evaluate_trust, prompt_tty_trust, FullTrustSource, TrustContext, TrustState};
use crate::{
    canonicalize_best_effort, digest_to_hex, home_dir, resolve_target_dir, sha256_hex,
    stdin_is_tty, trim_line_endings,
};
use globset::{GlobBuilder, GlobMatcher};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Pre-trust manifest hashing file-count cap (§6.3).
const MAX_HASH_FILES: usize = 512;

/// Pre-trust manifest hashing total byte cap (32 MiB, §6.3).
const MAX_HASH_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum size of a committed config blob (`.grove.toml`, `.worktreeinclude`) read pre-trust (1 MiB).
const MAX_CONFIG_BLOB_BYTES: u64 = 1024 * 1024;

/// Prefix marking an ecosystem hash that omitted at least one existing manifest/lockfile
/// due to the hashing budget (32 MiB / 512 files). Such hashes are never cached as clean
/// up-to-date fingerprints in `grove-hydrated.json`.
const INCOMPLETE_HASH_PREFIX: &str = "incomplete:";

/// Lockfile basenames indicating an independent nested JS application root.
const JS_LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "npm-shrinkwrap.json",
];

/// Maximum size of a single config/pin/PM-config file read during clean-tree or ABI checks (2 MiB).
const MAX_SMALL_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum size of a single flagged tracked file hashed during `flagged_edits()` (32 MiB).
const MAX_FLAGGED_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum bytes read from an installer's captured stderr/stdout log for diagnostics.
const MAX_INSTALL_LOG_TAIL_BYTES: usize = 4096;

/// Cleanup reserve subtracted from hook wall-clock deadlines when the configured timeout exceeds 10s (§6.1).
const HOOK_CLEANUP_RESERVE_SECS: u64 = 5;

/// Grace period between `SIGTERM` and `SIGKILL` when terminating an installer process group.
const PGID_SIGTERM_GRACE: Duration = Duration::from_millis(300);

/// Maximum wait for `kill(-pgid, 0)` to report `ESRCH` after `SIGKILL`.
const PGID_SIGKILL_WAIT: Duration = Duration::from_millis(500);

/// Polling interval for installer `try_wait()` and deadline checks.
const INSTALL_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Git admin files/directories indicating an in-progress Git operation (§6.3).
const IN_PROGRESS_GIT_OPS: &[&str] = &[
    "BISECT_LOG",
    "BISECT_START",
    "rebase-merge",
    "rebase-apply",
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "SQUASH_MSG",
];

/// Bucket-1 package/build store directory names pruned during clean-tree PM-config scans (§6.3).
const CLEAN_TREE_PRUNED_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".next",
    "dist",
    "build",
];

/// Nested Bucket-1 package store paths pruned during clean-tree PM-config scans (§6.3).
/// Note: `.yarn` itself is NOT pruned so `.yarn/plugins/*` and `.yarn/releases/*` remain scanned.
const CLEAN_TREE_PRUNED_NESTED_DIRS: &[(&str, &str)] = &[
    ("vendor", "bundle"),
    (".yarn", "cache"),
    (".yarn", "unplugged"),
];

/// Exact PM-config override basenames inspected recursively by the Clean-Tree Guard (§6.3).
const PM_CONFIG_BASENAMES: &[&str] = &[
    ".npmrc",
    ".pnpmfile.cjs",
    "bunfig.toml",
    ".grove.toml",
    ".worktreeinclude",
    "uv.toml",
    "pip.conf",
    "setup.py",
    "mise.toml",
    ".mise.toml",
    "mise.local.toml",
    ".mise.local.toml",
    ".tool-versions",
];

/// Static runtime pin filenames hashed into `ecosystem_hashes` (§4.4, §6.3).
const STATIC_PIN_FILES: &[&str] = &[
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
];

/// Known user runtime-manager shim directories probed after filtered inherited `PATH` (§4.4).
const USER_SHIM_SUBDIRS: &[&str] = &[
    ".local/share/mise/shims",
    ".asdf/shims",
    ".volta/bin",
    ".rbenv/shims",
    ".pyenv/shims",
];

/// Standard absolute static binary directories probed last (§4.4).
const STATIC_SYSTEM_BIN_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

/// Standard user-home binary directories probed last (§4.4).
const STATIC_HOME_BIN_SUBDIRS: &[&str] = &[
    ".local/bin",
    ".bun/bin",
    "Library/pnpm",
    ".local/share/pnpm",
    ".cargo/bin",
];

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Async-signal-safe flag recording receipt of `SIGTERM` or `SIGINT` during an active install (§6.1).
static INTERRUPTED_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Reference-counted saved signal dispositions so `SignalTrapGuard` restores prior handlers cleanly.
struct SavedSignals {
    refcount: usize,
    prev_term: libc::sigaction,
    prev_int: libc::sigaction,
}

static SIGNAL_TRAP_STATE: Mutex<Option<SavedSignals>> = Mutex::new(None);

extern "C" fn handle_termination_signal(sig: libc::c_int) {
    INTERRUPTED_SIGNAL.store(sig, Ordering::SeqCst);
}

struct SignalTrapGuard;

impl SignalTrapGuard {
    fn install() -> Self {
        let mut guard = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut saved) = *guard {
            saved.refcount += 1;
            return Self;
        }

        INTERRUPTED_SIGNAL.store(0, Ordering::SeqCst);
        let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
        new_action.sa_sigaction = handle_termination_signal as *const () as usize;
        unsafe {
            libc::sigemptyset(&mut new_action.sa_mask);
        }
        new_action.sa_flags = 0;

        let mut prev_term: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut prev_int: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGTERM, &new_action, &mut prev_term);
            libc::sigaction(libc::SIGINT, &new_action, &mut prev_int);
        }

        *guard = Some(SavedSignals {
            refcount: 1,
            prev_term,
            prev_int,
        });
        Self
    }

    fn take_signal() -> Option<i32> {
        let sig = INTERRUPTED_SIGNAL.load(Ordering::SeqCst);
        (sig != 0).then_some(sig)
    }
}

impl Drop for SignalTrapGuard {
    fn drop(&mut self) {
        let mut guard = SIGNAL_TRAP_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut saved) = *guard {
            saved.refcount = saved.refcount.saturating_sub(1);
            if saved.refcount == 0 {
                let prev_term = saved.prev_term;
                let prev_int = saved.prev_int;
                unsafe {
                    libc::sigaction(libc::SIGTERM, &prev_term, std::ptr::null_mut());
                    libc::sigaction(libc::SIGINT, &prev_int, std::ptr::null_mut());
                }
                INTERRUPTED_SIGNAL.store(0, Ordering::SeqCst);
                *guard = None;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public Types
// ---------------------------------------------------------------------------

/// Sanitized absolute `PATH` used for trusted tool resolution, ABI probes,
/// and package-manager installers (§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedToolEnv {
    pub path: OsString,
    normalized_roots: Vec<PathBuf>,
}

impl SanitizedToolEnv {
    /// Creates a [`SanitizedToolEnv`] from an already-constructed `PATH`, filtering out
    /// empty, relative, and `..`-containing entries.
    pub fn from_path(path: OsString) -> Self {
        let dirs: Vec<PathBuf> = std::env::split_paths(&path)
            .filter(|p| is_clean_abs_path(p))
            .collect();
        Self {
            path: std::env::join_paths(&dirs).unwrap_or_default(),
            normalized_roots: Vec::new(),
        }
    }

    /// Builds a sanitized absolute `PATH` in §4.4 probe order:
    /// 1. Filtered absolute inherited `PATH` entries outside every enrolled `repo_roots`
    /// 2. Known user shim dirs (`~/.local/share/mise/shims`, `~/.asdf/shims`, etc.)
    /// 3. Per-repo `fallback_bin_dirs` snapshotted at `grove init`
    /// 4. Standard static bin dirs (`/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, etc.)
    pub fn build(
        inherited_path: Option<&OsStr>,
        repo_roots: &[PathBuf],
        fallback_bin_dirs: &[PathBuf],
    ) -> Self {
        let normalized_roots = normalize_repo_roots(repo_roots);
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();

        let mut push_if_safe = |candidate: PathBuf| {
            if !is_clean_abs_path(&candidate) {
                return;
            }
            if is_inside_any_root(&candidate, &normalized_roots) {
                return;
            }
            if seen.insert(candidate.clone()) {
                dirs.push(candidate);
            }
        };

        // 1. Filtered absolute inherited PATH entries outside repos.
        if let Some(raw) = inherited_path {
            for entry in std::env::split_paths(raw) {
                push_if_safe(entry);
            }
        }

        let home_dir = home_dir();

        // 2. Known user shim dirs.
        if let Some(ref home) = home_dir {
            for sub in USER_SHIM_SUBDIRS {
                push_if_safe(home.join(sub));
            }
        }

        // 3. Per-repo fallback_bin_dirs.
        for dir in fallback_bin_dirs {
            push_if_safe(dir.clone());
        }

        // 4. Standard static bin dirs.
        for dir in STATIC_SYSTEM_BIN_DIRS {
            push_if_safe(PathBuf::from(dir));
        }
        if let Some(ref home) = home_dir {
            for sub in STATIC_HOME_BIN_SUBDIRS {
                push_if_safe(home.join(sub));
            }
        }

        let joined = std::env::join_paths(&dirs).unwrap_or_default();
        Self {
            path: joined,
            normalized_roots,
        }
    }

    /// Resolves `name` strictly from sanitized `PATH` plus `fallback_bin_dirs`,
    /// rejecting empty, relative, `..`, repo-local, and symlink-into-repo entries (§4.4).
    pub fn resolve_tool(
        name: &str,
        repo_roots: &[PathBuf],
        fallback_bin_dirs: &[PathBuf],
    ) -> Option<PathBuf> {
        let env = Self::build(
            std::env::var_os("PATH").as_deref(),
            repo_roots,
            fallback_bin_dirs,
        );
        env.resolve(name)
    }

    /// Resolves `name` against this sanitized `PATH`, verifying neither the directory nor
    /// the resolved symlink target of the executable resides inside any enrolled repo root.
    pub fn resolve(&self, name: &str) -> Option<PathBuf> {
        if !is_valid_tool_name(name) {
            return None;
        }
        for dir in std::env::split_paths(&self.path) {
            if !is_clean_abs_path(&dir) || is_inside_any_root(&dir, &self.normalized_roots) {
                continue;
            }
            let candidate = dir.join(name);
            if is_executable_file(&candidate)
                && !is_inside_any_root(&candidate, &self.normalized_roots)
            {
                return Some(candidate);
            }
        }
        None
    }
}

/// Supported dependency ecosystems for Engine 1 (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    Js,
    Python,
    Ruby,
}

impl Ecosystem {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Js => "js",
            Self::Python => "python",
            Self::Ruby => "ruby",
        }
    }
}

/// Yarn flavor detected from lockfile header / `.yarnrc.yml` without executing `yarn` (§4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YarnFlavor {
    Classic,
    Berry,
}

/// Package manager detected for a single `<dir>` + [`Ecosystem`] (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Pnpm,
    Bun,
    Yarn(YarnFlavor),
    Npm,
    Uv,
    Bundle,
}

impl PackageManager {
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Pnpm => "pnpm",
            Self::Bun => "bun",
            Self::Yarn(_) => "yarn",
            Self::Npm => "npm",
            Self::Uv => "uv",
            Self::Bundle => "bundle",
        }
    }

    pub const fn ecosystem(self) -> Ecosystem {
        match self {
            Self::Pnpm | Self::Bun | Self::Yarn(_) | Self::Npm => Ecosystem::Js,
            Self::Uv => Ecosystem::Python,
            Self::Bundle => Ecosystem::Ruby,
        }
    }
}

/// Outcome of the 4-part Clean-Tree Execution Guard (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanTreeResult {
    pub clean: bool,
    pub reasons: Vec<String>,
    /// `.worktreeinclude`-matched PM-config files whose content matched `<env_source>`
    /// and passed the denylist, eligible for adoption into `grove-local-sums.json`.
    pub adopted_worktreeinclude: Vec<PathBuf>,
}

/// Outcome of the post-Full-Trust runtime-pin ABI probe (§4.4, §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiCheck {
    NoPin,
    Matched {
        runtime: String,
        pinned: String,
        detected: String,
    },
    Mismatch {
        runtime: String,
        pinned: String,
        detected: String,
        pin_source: String,
        hint: String,
    },
    ProbeUnavailable {
        runtime: String,
        pinned: String,
        pin_source: String,
        reason: String,
    },
    Interrupted(i32),
    TimedOut,
}

/// Computed manifest & tracked config hashes used by both `grove hydrate` and
/// `grove-trusted.json` receipt verification (§5.2, §6.3, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeHashes {
    pub ecosystem_hashes: BTreeMap<String, String>,
    pub manifest_hash: String,
    pub grove_toml_hash: Option<String>,
    pub worktreeinclude_hash: Option<String>,
}

/// Options controlling [`run_hydrate`].
#[derive(Debug, Clone, Default)]
pub struct HydrateOptions {
    pub target_path: Option<PathBuf>,
    pub global_repo: Option<PathBuf>,
    pub quiet: bool,
    pub git_post_checkout: Option<(String, String, String)>,
    pub session_start: bool,
    pub trust: bool,
    pub allow_dirty: bool,
}

impl HydrateOptions {
    pub fn is_hook_mode(&self) -> bool {
        self.git_post_checkout.is_some() || self.session_start
    }
}

/// Structured result of [`run_hydrate`] carrying trust, slot, warnings, and repo metadata
/// directly for CLI reporting and Task 9's hook orchestration (`hooks.rs`).
#[derive(Debug, Clone)]
pub struct HydrateOutcome {
    pub trust_state: TrustState,
    pub trust_evaluated: bool,
    pub slot: Option<SlotAssignment>,
    pub warnings: Vec<String>,
    pub is_pass_through_skip: bool,
    pub common_dir: Option<PathBuf>,
    pub gitdir: Option<PathBuf>,
    pub worktree_root: Option<PathBuf>,
    pub effective_config: Option<EffectiveConfig>,
    pub repo_id: Option<String>,
    pub hydrated_ecosystems: Vec<String>,
    pub skipped_ecosystems: Vec<String>,
    pub failed_ecosystems: Vec<(String, String)>,
    pub timed_out: bool,
}

impl HydrateOutcome {
    fn pass_through(trust_state: TrustState, common_dir: Option<PathBuf>) -> Self {
        Self {
            trust_state,
            trust_evaluated: false,
            slot: None,
            warnings: Vec::new(),
            is_pass_through_skip: true,
            common_dir,
            gitdir: None,
            worktree_root: None,
            effective_config: None,
            repo_id: None,
            hydrated_ecosystems: Vec::new(),
            skipped_ecosystems: Vec::new(),
            failed_ecosystems: Vec::new(),
            timed_out: false,
        }
    }
}

/// First line of the `<gitdir>/index.lock` that Grove holds while an installer runs. Recovery
/// removes a lock with this prefix only when its recorded PID is gone.
const INDEX_LOCK_HOLD_PREFIX: &str = "grove-install-hold pid=";

/// Holds `<gitdir>/index.lock` while an installer reads the approved commit's manifests.
///
/// Every Git command that rewrites the worktree (`checkout`, `switch`, `reset --hard`, `merge`)
/// first creates this file exclusively, so a checkout started from another terminal fails
/// instead of swapping `package.json` or the lockfile under the installer. A HEAD comparison
/// alone cannot give that guarantee, because a checkout can still run between the comparison
/// and the installer reading its files. The lock is removed on drop; recovery removes one left
/// behind by a crashed Grove (see [`remove_stale_index_lock_hold`]). Installer scripts that write
/// the Git index (`git add`) fail while it is held, since Git cannot take the lock either.
#[derive(Debug)]
struct IndexLockHold {
    path: PathBuf,
}

impl IndexLockHold {
    fn acquire(gitdir: &Path) -> Result<Self, GroveError> {
        let path = gitdir.join("index.lock");
        let staged = gitdir.join(format!("index.lock.grove-{}", std::process::id()));
        // The owner line is written before the lock is published, so a crash can never leave an
        // empty `index.lock` that recovery would mistake for one that Git owns. `link` fails
        // when `index.lock` exists, which keeps the refusal when Git already holds it.
        let _ = fs::remove_file(&staged);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged)
            .map_err(|err| {
                GroveError::Operational(format!(
                    "cannot stage {} to pin the approved commit during install: {err}",
                    staged.display()
                ))
            })?;
        let written = writeln!(file, "{INDEX_LOCK_HOLD_PREFIX}{}", std::process::id())
            .and_then(|()| file.sync_all());
        drop(file);
        let linked = written.and_then(|()| fs::hard_link(&staged, &path));
        let _ = fs::remove_file(&staged);
        match linked {
            Ok(()) => Ok(Self { path }),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                Err(GroveError::TrustRefusal(format!(
                    "a Git operation holds {}; retry once it finishes",
                    path.display()
                )))
            }
            Err(err) => Err(GroveError::Operational(format!(
                "cannot take {} to pin the approved commit during install: {err}",
                path.display()
            ))),
        }
    }
}

impl Drop for IndexLockHold {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Removes an `index.lock` that a crashed Grove left behind. Only a lock with Grove's owner line
/// and a dead PID is removed, so a lock held by Git or by a live Grove stays. A lock that cannot
/// be inspected or removed also stays: the next install then refuses with the lock's path, and the
/// rest of recovery fails closed on an unreadable `gitdir` by itself.
fn remove_stale_index_lock_hold(gitdir: &Path) -> Option<String> {
    let path = gitdir.join("index.lock");
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 256 {
        return None;
    }
    let text = fs::read_to_string(&path).ok()?;
    let pid = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(INDEX_LOCK_HOLD_PREFIX))
        .and_then(|raw| raw.trim().parse::<i32>().ok())
        .filter(|pid| *pid > 0)?;
    // `kill(pid, 0)` reports ESRCH only when no such process exists.
    let gone = unsafe { libc::kill(pid, 0) } == -1
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    if !gone {
        return None;
    }
    fs::remove_file(&path).ok()?;
    Some(format!(
        "removed {} left by a crashed installer (pid {pid})",
        path.display()
    ))
}

/// Refuses to continue when the index no longer matches the commit that trust approved.
///
/// `git checkout` writes the new worktree and commits the index before it updates HEAD, so
/// holding `index.lock` after a HEAD comparison can still pin a half-finished checkout. With the
/// lock held no checkout is mid-write: an index that equals the approved tree means the worktree
/// files were written for it.
fn ensure_index_matches_commit(
    git: &GitRunner,
    gitdir: &Path,
    approved_oid: &str,
) -> Result<(), GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("diff-index"),
            OsStr::new("--cached"),
            OsStr::new("--quiet"),
            OsStr::new(approved_oid),
            OsStr::new("--"),
        ],
    )?;
    if out.status.success() {
        return Ok(());
    }
    Err(GroveError::TrustRefusal(format!(
        "the index does not match {approved_oid}, which trust approved; a checkout from another terminal may have been mid-write"
    )))
}

/// Refuses to continue when the worktree's HEAD no longer matches the commit that trust approved.
fn ensure_head_unchanged(
    git: &GitRunner,
    gitdir: &Path,
    approved_oid: &str,
) -> Result<(), GroveError> {
    if resolve_head_oid_pretrust(git, gitdir)?.as_deref() != Some(approved_oid) {
        return Err(GroveError::TrustRefusal(format!(
            "HEAD changed concurrently during hydration; trust was evaluated for {approved_oid}"
        )));
    }
    Ok(())
}

/// Whether `state` came from a PR signal, including a previously Full-Trust worktree that
/// reports the same signal as `BlockedTrustDowngrade`.
fn trust_state_observed_untrusted_pr(state: &TrustState) -> bool {
    match state {
        TrustState::UntrustedPr { .. } => true,
        TrustState::BlockedTrustDowngrade { reason } => reason.contains("untrusted PR"),
        _ => false,
    }
}

/// Persists the sticky `untrusted_pr` flag on a path that returns before the regular
/// start-marker update (a file-checkout skip, an in-progress-operation skip, a primary
/// checkout). Without it, a PR commit pushed to a trusted remote branch after the PR ref is
/// pruned would evaluate as `FullTrust`. Takes `worktree.lock` like the regular update, and
/// does nothing for any state that did not observe a PR, so ordinary unverified checkouts stay
/// unflagged.
fn record_observed_untrusted_pr(
    grove_home: Option<&Path>,
    git: &GitRunner,
    common_dir: &Path,
    gitdir: &Path,
    head_oid: &str,
    baseline: &ResolvedBaseline,
    state: &TrustState,
) -> Result<(), GroveError> {
    if !trust_state_observed_untrusted_pr(state) {
        return Ok(());
    }
    // A stopped rebase or bisect leaves HEAD detached at commits that no ref reaches yet, which
    // evaluate as an untrusted PR even on the developer's own branch. That transient state must
    // not become permanent. A regular hydrate records the flag once the operation is over.
    if detects_detaching_git_op(gitdir) && head_is_detached(git, gitdir)? {
        return Ok(());
    }
    let home = match grove_home {
        Some(path) => GroveHome::ensure_initialized_at(path.to_path_buf())?,
        None => GroveHome::ensure_initialized()?,
    };
    let locks = LockManager::from_home(&home);
    let _wt_lock =
        locks.acquire_worktree_path(gitdir, Some(Instant::now() + SKIP_PATH_MARKER_LOCK_WAIT))?;
    update_start_marker(
        git, common_dir, gitdir, head_oid, baseline, false, true, false,
    )
}

/// Whether a rebase or bisect is in progress, the operations that detach HEAD at commits no ref
/// reaches yet. A merge, cherry-pick, revert, or squash in progress does not make a detached HEAD
/// transient, so those never exempt a PR evaluation.
fn detects_detaching_git_op(gitdir: &Path) -> bool {
    ["rebase-merge", "rebase-apply", "BISECT_LOG", "BISECT_START"]
        .iter()
        .any(|marker| fs::symlink_metadata(gitdir.join(marker)).is_ok())
}

/// Whether `<gitdir>`'s HEAD is detached (not a symbolic ref). `git symbolic-ref --quiet` exits
/// 1 for a detached HEAD and 128 for an error, which must not read as detached.
fn head_is_detached(git: &GitRunner, gitdir: &Path) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("symbolic-ref"),
            OsStr::new("--quiet"),
            OsStr::new("HEAD"),
        ],
    )?;
    match out.status.code() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(GroveError::Operational(format!(
            "cannot inspect HEAD of {} (status={})",
            gitdir.display(),
            out.status
        ))),
    }
}

/// How long a skip path waits for `worktree.lock` to record PR provenance.
const SKIP_PATH_MARKER_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Outcome for a hydration skip on a file checkout or during an in-progress Git operation.
///
/// The saved `post-checkout.grove-orig` hook often runs worktree content (pre-commit, husky),
/// so the hook caller chains it only when HEAD evaluates as `FullTrust` here. When no saved
/// hook exists nothing can chain, so the outcome is Full Trust when the evaluation, which also
/// records PR provenance, succeeds. Any evaluation failure counts as untrusted.
#[allow(clippy::too_many_arguments)]
fn pass_through_skip_outcome(
    grove_home: Option<&Path>,
    user_config: &UserConfig,
    repo_id: &str,
    enrollment: &crate::config::RepoEnrollment,
    target_dir: &Path,
    common_dir: PathBuf,
    gitdir: PathBuf,
    warning: Option<String>,
) -> HydrateOutcome {
    let effective =
        EffectiveConfig::merge(user_config, Some(repo_id), None, &CliOverrides::default());
    let has_saved_hook =
        fs::symlink_metadata(common_dir.join("hooks/post-checkout.grove-orig")).is_ok();
    // The full hydrate path refuses a changed baseline remote before it evaluates trust, and
    // `hooks.chain_untrusted_orig` does not apply there. Do the same here: a changed pin never
    // chains the saved hook, so the outcome carries no config for the caller to read the
    // override from. A failed pin check counts as a changed pin.
    let pin_change = if has_saved_hook {
        match check_remote_url_pin(&GitRunner::new(), &common_dir, enrollment) {
            Ok(RemotePinStatus::Changed { expected, actual }) => Some(format!(
                "baseline remote URL changed from `{expected}` to `{}`",
                actual.as_deref().unwrap_or("<none>")
            )),
            Ok(_) => None,
            Err(err) => Some(format!("could not check the baseline remote URL: {err}")),
        }
    } else {
        None
    };
    let trust_state = if let Some(reason) = pin_change.clone() {
        TrustState::Unverified { reason }
    } else if has_saved_hook {
        evaluate_pass_through_trust(
            grove_home,
            user_config,
            repo_id,
            enrollment,
            target_dir,
            &common_dir,
            &gitdir,
            &effective,
        )
        .unwrap_or_else(|err| TrustState::Unverified {
            reason: format!("could not evaluate trust: {err}"),
        })
    } else {
        // Nothing can chain, so the outcome stays Full Trust. The evaluation still records PR
        // provenance, or a PR commit later pushed to a trusted remote branch would lose it. A
        // failed evaluation or write is reported as `Unverified`, like the saved-hook branch,
        // instead of passing silently.
        match evaluate_pass_through_trust(
            grove_home,
            user_config,
            repo_id,
            enrollment,
            target_dir,
            &common_dir,
            &gitdir,
            &effective,
        ) {
            Ok(_) => TrustState::FullTrust {
                source: FullTrustSource::BaselineAncestor,
            },
            Err(err) => TrustState::Unverified {
                reason: format!("could not evaluate trust: {err}"),
            },
        }
    };
    let mut out = HydrateOutcome::pass_through(trust_state, Some(common_dir));
    out.gitdir = Some(gitdir);
    out.repo_id = Some(repo_id.to_string());
    if pin_change.is_none() {
        out.effective_config = Some(effective);
    }
    out.warnings.extend(warning);
    out
}

#[allow(clippy::too_many_arguments)]
fn evaluate_pass_through_trust(
    grove_home: Option<&Path>,
    user_config: &UserConfig,
    repo_id: &str,
    enrollment: &crate::config::RepoEnrollment,
    target_dir: &Path,
    common_dir: &Path,
    gitdir: &Path,
    effective: &EffectiveConfig,
) -> Result<TrustState, GroveError> {
    let git = GitRunner::new();
    let worktree_path = resolve_worktree_root(&git, GitMode::PreTrust, target_dir)?;
    let baseline = resolve_baseline(&git, common_dir, enrollment.default_branch.as_deref())?;
    let Some(head_oid) = resolve_head_oid_pretrust(&git, gitdir)? else {
        return Ok(TrustState::Unverified {
            reason: "unborn HEAD".to_string(),
        });
    };
    let hashes =
        compute_trust_hashes_for_head(&git, gitdir, &worktree_path, user_config, Some(repo_id))
            .ok();
    let state = evaluate_trust(&TrustContext {
        git: git.clone(),
        enrolled: true,
        common_dir: common_dir.to_path_buf(),
        worktree_path,
        gitdir: gitdir.to_path_buf(),
        trust_config: effective.trust.clone(),
        baseline: baseline.clone(),
        target_head_oid: Some(head_oid.clone()),
        current_manifest_hash: hashes.as_ref().map(|h| h.manifest_hash.clone()),
        current_grove_toml_hash: hashes.as_ref().and_then(|h| h.grove_toml_hash.clone()),
        current_worktreeinclude_hash: hashes.as_ref().and_then(|h| h.worktreeinclude_hash.clone()),
    })?;
    // A failed write returns an error, which the caller turns into `Unverified`. Like
    // `UntrustedPr`, that state chains the saved hook only when `hooks.chain_untrusted_orig` is
    // set and the baseline remote pin is unchanged.
    record_observed_untrusted_pr(
        grove_home, &git, common_dir, gitdir, &head_oid, &baseline, &state,
    )
    .map_err(|err| GroveError::Operational(format!("could not record PR provenance: {err}")))?;
    Ok(state)
}

// ---------------------------------------------------------------------------
// Platform-Native `started_at_os` & Process-Group Control (§5.2, §6.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessIdentity {
    pgid: u32,
    started_at_os: String,
    is_zombie: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SurvivingProcess {
    pid: u32,
    started_at_os: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

const INSTALL_GROUP_LOCK_NAME: &str = "grove-install-group.lock";
const ACTIVE_INSTALL_PRE_SPAWN_SENTINEL: &str = "grove-active-install.pre-spawn";
const GROVE_ACTIVE_INSTALL_TOKEN_ENV: &str = "GROVE_ACTIVE_INSTALL_TOKEN";

/// Internal read/write representation of `<gitdir>/grove-active-install.json`.
///
/// Backward-compatible with [`crate::config::ActiveInstall`]: normal active installs
/// omit `pre_spawn`, `helpers_survived`, and `surviving_members`, while `HelpersSurvived`
/// persists verified live member identities so recovery can detect whether the original
/// process group stopped without signaling a potentially reused PGID. `pre_spawn` is
/// persisted BEFORE spawning the installer and cleared immediately after recording the
/// child PGID/identity so a crash or failed post-spawn write never leaves an untracked
/// installer without a durable recovery sentinel on disk. `lock_file` names the advisory
/// `flock` file (`grove-install-group.lock`) inherited by the spawned installer so
/// recovery can detect surviving descendants that retain the lock descriptor even if
/// Grove crashes before `surviving_members` or `grove-active-install.json` is updated.
/// `install_token` is a random 128-bit hex ownership token generated before spawn,
/// persisted in `grove-active-install.json`, and passed to the child via
/// `GROVE_ACTIVE_INSTALL_TOKEN` so recovery can verify and terminate surviving helpers in
/// the original PGID even if Grove crashes after the leader exits and is reaped before
/// `surviving_members` is written.
///
/// POSIX limitation: PGID checks and an inherited `flock` only detect processes that
/// remain in the original process group or retain the inherited lock descriptor; a
/// released lock does NOT guarantee that a detached descendant which both changed
/// session/process group AND closed extra file descriptors (for example, Python's
/// `subprocess.Popen(..., start_new_session=True, close_fds=True)`) has exited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ActiveInstallRecord {
    version: u32,
    pgid: u32,
    started_at_os: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pre_spawn: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    helpers_survived: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    surviving_members: Vec<SurvivingProcess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_token: Option<String>,
}

impl VersionedState for ActiveInstallRecord {
    const SCHEMA_NAME: &'static str = "grove-active-install.json";

    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// Internal read/write representation of `<gitdir>/grove-hydrated.json`.
///
/// Backward-compatible with [`crate::config::HydratedMarker`]: adds an optional
/// `installed_ecosystems` set recording successful installs independently of
/// fingerprint completeness so `hydrate.on_switch = false` is honored even when
/// an oversized lockfile omits its hash from `ecosystem_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HydratedMarkerRecord {
    version: u32,
    #[serde(default)]
    ecosystem_hashes: BTreeMap<String, String>,
    #[serde(default)]
    ports_config_hash: String,
    #[serde(default)]
    installed_paths: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    installed_ecosystems: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    promoted_npm_roots: BTreeMap<String, String>,
}

impl Default for HydratedMarkerRecord {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            ecosystem_hashes: BTreeMap::new(),
            ports_config_hash: String::new(),
            installed_paths: BTreeMap::new(),
            installed_ecosystems: BTreeSet::new(),
            promoted_npm_roots: BTreeMap::new(),
        }
    }
}

impl VersionedState for HydratedMarkerRecord {
    const SCHEMA_NAME: &'static str = "grove-hydrated.json";

    fn schema_version(&self) -> u32 {
        self.version
    }
}

impl HydratedMarkerRecord {
    fn has_successful_install(&self) -> bool {
        !self.installed_ecosystems.is_empty()
            || !self.ecosystem_hashes.is_empty()
            || !self.installed_paths.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessLookup {
    Found(ProcessIdentity),
    NotActive,
    Uninspectable,
}

#[cfg(target_os = "macos")]
fn lookup_process_identity(pid: u32) -> ProcessLookup {
    if pid == 0 {
        return ProcessLookup::NotActive;
    }
    let Ok(pid_int) = libc::c_int::try_from(pid) else {
        return ProcessLookup::NotActive;
    };
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            expected,
        )
    };
    if ret == expected {
        ProcessLookup::Found(ProcessIdentity {
            pgid: info.pbi_pgid,
            started_at_os: format!("{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
            is_zombie: info.pbi_status == libc::SZOMB,
        })
    } else if ret <= 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        // XNU's `proc_find` returns `ESRCH` for both nonexistent PIDs and unreaped zombies.
        ProcessLookup::NotActive
    } else {
        ProcessLookup::Uninspectable
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxProcStat {
    pgid: u32,
    started_at_os: String,
    is_zombie_state: bool,
    num_threads: u32,
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_bytes(stat: &[u8]) -> Option<LinuxProcStat> {
    // Linux writes `comm` as arbitrary raw bytes inside `(...)`, which may contain
    // spaces, parentheses, and non-UTF-8 bytes. Locate the LAST `") "` in the raw
    // byte slice and parse only the ASCII fields that follow `comm`.
    let split_idx = stat.windows(2).rposition(|w| w == b") ")?;
    let after_comm = std::str::from_utf8(&stat[split_idx + 2..]).ok()?;
    let parts: Vec<&str> = after_comm.split_whitespace().collect();
    // 0-based indices after `") "` (field 3 = parts[0]):
    //   parts[0]  -> field 3  (state)
    //   parts[2]  -> field 5  (pgrp)
    //   parts[17] -> field 20 (num_threads)
    //   parts[19] -> field 22 (starttime)
    let state = *parts.first()?;
    let pgid = parts.get(2)?.parse::<u32>().ok()?;
    let num_threads = parts.get(17)?.parse::<u32>().ok()?;
    let starttime = *parts.get(19)?;
    if starttime.is_empty() || !starttime.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(LinuxProcStat {
        pgid,
        started_at_os: starttime.to_string(),
        is_zombie_state: matches!(state, "Z" | "X" | "x"),
        num_threads,
    })
}

/// Checks process-wide liveness for a Linux `/proc/<pid>` entry whose main thread
/// reports a zombie/dead state (`Z`, `X`, or `x`).
///
/// On Linux, a multithreaded process can have a zombie main thread while worker
/// threads continue executing. Returns `true` ONLY when `num_threads <= 1` AND
/// `<proc_pid_dir>/task` confirms no non-zombie tasks remain. Fails closed (returns
/// `false`, treating the process as still live) if reading `task` or any task's
/// `stat` fails with an error other than `NotFound`/`ESRCH`.
#[cfg(any(target_os = "linux", test))]
fn linux_proc_stat_is_true_zombie(proc_pid_dir: &Path, stat: &LinuxProcStat) -> bool {
    if !stat.is_zombie_state {
        return false;
    }
    if stat.num_threads > 1 {
        return false;
    }
    let task_dir = proc_pid_dir.join("task");
    let entries = match fs::read_dir(&task_dir) {
        Ok(rd) => rd,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH) =>
        {
            return true;
        }
        Err(_) => return false,
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let tid_stat_path = entry.path().join("stat");
        let bytes = match fs::read(&tid_stat_path) {
            Ok(b) => b,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(_) => return false,
        };
        let Some(tid_stat) = parse_linux_proc_stat_bytes(&bytes) else {
            return false;
        };
        if !tid_stat.is_zombie_state {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn lookup_process_identity(pid: u32) -> ProcessLookup {
    if pid == 0 {
        return ProcessLookup::NotActive;
    }
    let proc_pid_dir = PathBuf::from(format!("/proc/{pid}"));
    let stat_path = proc_pid_dir.join("stat");
    let bytes = match fs::read(&stat_path) {
        Ok(b) => b,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH) =>
        {
            return ProcessLookup::NotActive;
        }
        Err(_) => return ProcessLookup::Uninspectable,
    };
    let Some(stat) = parse_linux_proc_stat_bytes(&bytes) else {
        return ProcessLookup::Uninspectable;
    };
    let is_zombie = linux_proc_stat_is_true_zombie(&proc_pid_dir, &stat);
    ProcessLookup::Found(ProcessIdentity {
        pgid: stat.pgid,
        started_at_os: stat.started_at_os,
        is_zombie,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn lookup_process_identity(_pid: u32) -> ProcessLookup {
    ProcessLookup::Uninspectable
}

fn query_process_identity(pid: u32) -> Option<ProcessIdentity> {
    match lookup_process_identity(pid) {
        ProcessLookup::Found(id) => Some(id),
        ProcessLookup::NotActive | ProcessLookup::Uninspectable => None,
    }
}

/// Queries the platform-native process start identifier for `pid` (§5.2):
/// - macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` formatted as `<pbi_start_tvsec>:<pbi_start_tvusec>`
/// - Linux: `/proc/<pid>/stat` field 22 (`starttime` clock ticks)
///
/// Returns `None` if `pid` does not exist or cannot be inspected.
pub fn query_process_start_id(pid: u32) -> Option<String> {
    query_process_identity(pid).map(|id| id.started_at_os)
}

/// Returns `true` if `pid` is still running (or cannot be inspected), and `false` if
/// `pid` has exited (`NotActive`) or is a confirmed stopped zombie.
pub fn is_process_active(pid: u32) -> bool {
    match lookup_process_identity(pid) {
        ProcessLookup::NotActive => false,
        ProcessLookup::Found(id) => !id.is_zombie,
        ProcessLookup::Uninspectable => true,
    }
}

/// Returns `true` if the specific process `(pid, expected_start)` is still active
/// (non-zombie with matching `started_at_os`, or uninspectable), and `false` if it
/// has exited, is a confirmed stopped zombie, or its PID has been reused.
pub fn is_process_instance_active(pid: u32, expected_start: &str) -> bool {
    match lookup_process_identity(pid) {
        ProcessLookup::NotActive => false,
        ProcessLookup::Found(id) => !id.is_zombie && id.started_at_os == expected_start,
        ProcessLookup::Uninspectable => true,
    }
}

/// Enumerates live (non-zombie) members of process group `pgid`.
///
/// Returns `Some(members)` when enumeration completed reliably, or `None` if inspection
/// failed or could not verify every member (callers must fail closed).
#[cfg(target_os = "macos")]
fn list_live_process_group_members(pgid: u32) -> Option<Vec<SurvivingProcess>> {
    if pgid <= 1 {
        return Some(Vec::new());
    }
    let pgid_t = libc::pid_t::try_from(pgid).ok()?;
    let approx = unsafe { libc::proc_listpgrppids(pgid_t, std::ptr::null_mut(), 0) };
    if approx < 0 {
        return None;
    }
    if approx == 0 {
        return Some(Vec::new());
    }
    let cap = (approx as usize).saturating_add(32).min(65_536);
    let mut buf: Vec<libc::pid_t> = vec![0; cap];
    let buf_bytes =
        libc::c_int::try_from(buf.len().saturating_mul(std::mem::size_of::<libc::pid_t>())).ok()?;
    let count = unsafe {
        libc::proc_listpgrppids(pgid_t, buf.as_mut_ptr().cast::<libc::c_void>(), buf_bytes)
    };
    if count < 0 || (count as usize) >= buf.len() {
        return None;
    }
    let len = count as usize;
    let mut out = Vec::new();
    for &raw_pid in &buf[..len] {
        if raw_pid <= 0 {
            continue;
        }
        let pid = raw_pid as u32;
        match lookup_process_identity(pid) {
            ProcessLookup::Found(id) => {
                if id.pgid == pgid && !id.is_zombie {
                    out.push(SurvivingProcess {
                        pid,
                        started_at_os: id.started_at_os,
                    });
                }
            }
            ProcessLookup::NotActive => {}
            ProcessLookup::Uninspectable => return None,
        }
    }
    out.sort_by_key(|p| p.pid);
    out.dedup_by_key(|p| p.pid);
    Some(out)
}

/// Enumerates live (non-zombie) members of process group `pgid`.
///
/// Returns `Some(members)` when enumeration completed reliably, or `None` if `/proc`
/// inspection failed or lacked permission for any process (callers must fail closed).
#[cfg(target_os = "linux")]
fn list_live_process_group_members(pgid: u32) -> Option<Vec<SurvivingProcess>> {
    use std::os::unix::fs::MetadataExt;

    if pgid <= 1 {
        return Some(Vec::new());
    }
    let my_uid = unsafe { libc::geteuid() };
    let entries = fs::read_dir("/proc").ok()?;
    let mut out = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return None;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let proc_pid_dir = entry.path();
        let stat_path = proc_pid_dir.join("stat");
        let stat_bytes = match fs::read(&stat_path) {
            Ok(b) => b,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                // Only skip entries verifiably owned by another UID (e.g. hidepid=1);
                // fail closed if our own process or metadata is unreadable.
                match entry.metadata() {
                    Ok(meta) if meta.uid() != my_uid => continue,
                    Err(meta_err)
                        if meta_err.kind() == io::ErrorKind::NotFound
                            || meta_err.raw_os_error() == Some(libc::ESRCH) =>
                    {
                        continue;
                    }
                    _ => return None,
                }
            }
            Err(_) => return None,
        };
        let stat = parse_linux_proc_stat_bytes(&stat_bytes)?;
        if stat.pgid != pgid {
            continue;
        }
        if linux_proc_stat_is_true_zombie(&proc_pid_dir, &stat) {
            continue;
        }
        out.push(SurvivingProcess {
            pid,
            started_at_os: stat.started_at_os,
        });
    }
    out.sort_by_key(|p| p.pid);
    out.dedup_by_key(|p| p.pid);
    Some(out)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn list_live_process_group_members(_pgid: u32) -> Option<Vec<SurvivingProcess>> {
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvTokenCheck {
    Matched,
    NotMatched,
    Uninspectable,
}

fn generate_install_token() -> Result<String, GroveError> {
    let mut bytes = [0u8; 16];
    let mut rng = fs::File::open("/dev/urandom").map_err(|err| {
        GroveError::Operational(format!(
            "failed to open /dev/urandom for active-install ownership token: {err}"
        ))
    })?;
    rng.read_exact(&mut bytes).map_err(|err| {
        GroveError::Operational(format!(
            "failed to read random bytes for active-install ownership token: {err}"
        ))
    })?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn parse_macos_start_pair(s: &str) -> Option<(u64, u64)> {
    let (sec, usec) = s.split_once(':')?;
    Some((sec.parse::<u64>().ok()?, usec.parse::<u64>().ok()?))
}

fn process_started_at_or_after(member_start: &str, leader_start: &str) -> bool {
    if leader_start.is_empty() || member_start.is_empty() {
        return true;
    }
    if let (Ok(m_ticks), Ok(l_ticks)) = (member_start.parse::<u64>(), leader_start.parse::<u64>()) {
        return m_ticks >= l_ticks;
    }
    if let (Some((m_sec, m_usec)), Some((l_sec, l_usec))) = (
        parse_macos_start_pair(member_start),
        parse_macos_start_pair(leader_start),
    ) {
        return (m_sec, m_usec) >= (l_sec, l_usec);
    }
    true
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_environ_has_token(environ_bytes: &[u8], expected_entry: &[u8]) -> bool {
    environ_bytes
        .split(|&b| b == 0)
        .any(|entry| entry == expected_entry)
}

#[cfg(target_os = "linux")]
const MAX_PROC_ENVIRON_BYTES: usize = 1024 * 1024;

#[cfg(target_os = "linux")]
fn check_process_env_token(pid: u32, expected_token: &str) -> EnvTokenCheck {
    if pid <= 1 || expected_token.is_empty() {
        return EnvTokenCheck::NotMatched;
    }
    let path = format!("/proc/{pid}/environ");
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH) =>
        {
            return EnvTokenCheck::NotMatched;
        }
        Err(_) => return EnvTokenCheck::Uninspectable,
    };
    let mut buf = Vec::new();
    let mut reader = file.take((MAX_PROC_ENVIRON_BYTES + 1) as u64);
    match reader.read_to_end(&mut buf) {
        Ok(_) => {}
        Err(err)
            if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH) =>
        {
            return EnvTokenCheck::NotMatched;
        }
        Err(_) => return EnvTokenCheck::Uninspectable,
    }
    let expected = format!("{GROVE_ACTIVE_INSTALL_TOKEN_ENV}={expected_token}");
    if parse_linux_proc_environ_has_token(&buf, expected.as_bytes()) {
        EnvTokenCheck::Matched
    } else if buf.len() > MAX_PROC_ENVIRON_BYTES {
        EnvTokenCheck::Uninspectable
    } else {
        EnvTokenCheck::NotMatched
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_procargs2_has_token(buf: &[u8], expected_entry: &[u8]) -> Option<bool> {
    let int_size = std::mem::size_of::<libc::c_int>();
    if buf.len() < int_size {
        return None;
    }
    let mut argc_bytes = [0u8; std::mem::size_of::<libc::c_int>()];
    argc_bytes.copy_from_slice(&buf[..int_size]);
    let argc = libc::c_int::from_ne_bytes(argc_bytes);
    if argc < 0 {
        return None;
    }
    let mut pos = int_size;
    // Skip `exec_path` up to its terminating NUL.
    let exec_end = buf[pos..].iter().position(|&b| b == 0)?;
    pos += exec_end + 1;
    // Skip consecutive NUL padding bytes between `exec_path` and `argv[0]`.
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    // Skip `argc` NUL-terminated `argv` strings so command-line arguments cannot spoof `envp`.
    for _ in 0..argc {
        let arg_end = buf[pos..].iter().position(|&b| b == 0)?;
        pos += arg_end + 1;
    }
    // Remaining NUL-terminated strings are `envp` entries. On macOS with SIP, `KERN_PROCARGS2`
    // strips all `envp` bytes for Apple-signed system binaries (leaving no non-empty entries
    // after `argv`); treat an absent `envp` section as uninspectable (`None`) rather than
    // falsely reporting `NotMatched`.
    let mut saw_env_entry = false;
    for entry in buf[pos..].split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        saw_env_entry = true;
        if entry == expected_entry {
            return Some(true);
        }
    }
    if saw_env_entry {
        Some(false)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
const MAX_MACOS_PROCARGS2_BYTES: usize = 2 * 1024 * 1024;

#[cfg(target_os = "macos")]
fn check_process_env_token(pid: u32, expected_token: &str) -> EnvTokenCheck {
    if pid <= 1 || expected_token.is_empty() {
        return EnvTokenCheck::NotMatched;
    }
    let Ok(pid_int) = libc::c_int::try_from(pid) else {
        return EnvTokenCheck::NotMatched;
    };
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_int];
    for _attempt in 0..2 {
        let mut size: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH) => EnvTokenCheck::NotMatched,
                Some(libc::EINVAL) => match lookup_process_identity(pid) {
                    ProcessLookup::NotActive => EnvTokenCheck::NotMatched,
                    ProcessLookup::Found(id) if id.is_zombie => EnvTokenCheck::NotMatched,
                    _ => EnvTokenCheck::Uninspectable,
                },
                _ => EnvTokenCheck::Uninspectable,
            };
        }
        if size == 0 || size > MAX_MACOS_PROCARGS2_BYTES {
            return EnvTokenCheck::Uninspectable;
        }
        let mut buf = vec![0u8; size];
        let mut actual_size = size;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut actual_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual_size);
            let expected = format!("{GROVE_ACTIVE_INSTALL_TOKEN_ENV}={expected_token}");
            return match parse_macos_procargs2_has_token(&buf, expected.as_bytes()) {
                Some(true) => EnvTokenCheck::Matched,
                Some(false) => EnvTokenCheck::NotMatched,
                None => EnvTokenCheck::Uninspectable,
            };
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOMEM) {
            continue;
        }
        return match err.raw_os_error() {
            Some(libc::ESRCH) => EnvTokenCheck::NotMatched,
            Some(libc::EINVAL) => match lookup_process_identity(pid) {
                ProcessLookup::NotActive => EnvTokenCheck::NotMatched,
                ProcessLookup::Found(id) if id.is_zombie => EnvTokenCheck::NotMatched,
                _ => EnvTokenCheck::Uninspectable,
            },
            _ => EnvTokenCheck::Uninspectable,
        };
    }
    EnvTokenCheck::Uninspectable
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn check_process_env_token(_pid: u32, _expected_token: &str) -> EnvTokenCheck {
    EnvTokenCheck::Uninspectable
}

fn pgid_has_active_processes(pgid: u32) -> bool {
    if !pgid_is_alive(pgid) {
        return false;
    }
    // `kill(-pgid, 0)` still succeeds if only unreaped zombie process(es) remain in the
    // process group. Verify whether any non-zombie member actually remains; fail closed if
    // process-group enumeration is unavailable or incomplete.
    match list_live_process_group_members(pgid) {
        Some(members) => !members.is_empty(),
        None => true,
    }
}

fn terminate_verified_pid(pid: u32, expected_start: &str) {
    if pid <= 1 || expected_start.is_empty() {
        return;
    }
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return;
    };
    let still_matches = || {
        matches!(
            lookup_process_identity(pid),
            ProcessLookup::Found(id) if !id.is_zombie && id.started_at_os == expected_start
        )
    };
    if !still_matches() {
        return;
    }
    let _ = unsafe { libc::kill(pid_t, libc::SIGTERM) };
    let grace_end = Instant::now() + PGID_SIGTERM_GRACE;
    while Instant::now() < grace_end {
        if !still_matches() {
            return;
        }
        std::thread::sleep(INSTALL_POLL_INTERVAL);
    }
    if still_matches() {
        let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
        let kill_end = Instant::now() + PGID_SIGKILL_WAIT;
        while Instant::now() < kill_end {
            if !still_matches() {
                return;
            }
            std::thread::sleep(INSTALL_POLL_INTERVAL);
        }
    }
}

fn pgid_is_alive(pgid: u32) -> bool {
    if pgid <= 1 {
        return false;
    }
    let rc = unsafe { libc::kill(-(pgid as libc::pid_t), 0) };
    if rc == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    err.raw_os_error() != Some(libc::ESRCH)
}

fn scan_contains_verified_member(
    members: &[SurvivingProcess],
    verified: &[SurvivingProcess],
) -> bool {
    members.iter().any(|m| {
        verified.iter().any(|v| {
            v.pid == m.pid && !v.started_at_os.is_empty() && v.started_at_os == m.started_at_os
        })
    })
}

fn has_verified_live_member_in_pgid(pgid: u32, verified: &[SurvivingProcess]) -> bool {
    verified.iter().any(|m| {
        !m.started_at_os.is_empty()
            && matches!(
                lookup_process_identity(m.pid),
                ProcessLookup::Found(id)
                    if id.pgid == pgid && id.started_at_os == m.started_at_os && !id.is_zombie
            )
    })
}

fn merge_surviving_members(dst: &mut Vec<SurvivingProcess>, src: &[SurvivingProcess]) {
    for m in src {
        if m.started_at_os.is_empty() {
            continue;
        }
        if !dst
            .iter()
            .any(|existing| existing.pid == m.pid && existing.started_at_os == m.started_at_os)
        {
            dst.push(m.clone());
        }
    }
}

/// Builds verified identities for a child that has NOT yet been reaped.
/// Because the child is unreaped, the kernel cannot recycle its PID or PGID.
fn verified_identities_for_unreaped_child(pgid: u32, leader_start: &str) -> Vec<SurvivingProcess> {
    let mut out = Vec::new();
    if !leader_start.is_empty() {
        out.push(SurvivingProcess {
            pid: pgid,
            started_at_os: leader_start.to_string(),
        });
    }
    if let Some(members) = list_live_process_group_members(pgid) {
        merge_surviving_members(&mut out, &members);
    }
    out.sort_by_key(|p| p.pid);
    out
}

/// Checks via POSIX `waitid(..., WEXITED | WNOHANG | WNOWAIT)` whether `pid` has
/// exited WITHOUT reaping it, keeping its PID and PGID pinned in the kernel until
/// the caller finishes persisting any surviving helpers and reaps the child.
fn child_exited_without_reaping(pid: u32) -> io::Result<bool> {
    let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut siginfo,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            let exited_pid = unsafe { siginfo.si_pid() };
            return Ok(exited_pid != 0);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallGroupLockState {
    Held,
    NotHeld,
    Uninspectable,
}

fn acquire_install_group_lock(lock_path: &Path) -> Result<fs::File, GroveError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            return Err(GroveError::Operational(format!(
                "cannot start install while a previous installer process still holds {}",
                lock_path.display()
            )));
        }
        return Err(GroveError::Io(err));
    }
}

fn probe_install_group_lock(lock_path: &Path) -> Result<InstallGroupLockState, GroveError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlinked or directory install lock file: {}",
                    lock_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(InstallGroupLockState::NotHeld);
        }
        Err(_) => return Ok(InstallGroupLockState::Uninspectable),
    }

    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(InstallGroupLockState::NotHeld);
        }
        Err(_) => return Ok(InstallGroupLockState::Uninspectable),
    };

    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(InstallGroupLockState::NotHeld);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            return Ok(InstallGroupLockState::Held);
        }
        return Ok(InstallGroupLockState::Uninspectable);
    }
}

/// Sends `SIGTERM` → brief grace → `SIGKILL` to process group `-pgid`, reaping `child`
/// if provided, binding BOTH `SIGTERM` and `SIGKILL` to `verified_identities` so a
/// numeric PGID reused by an unrelated process group is never signaled.
fn terminate_process_group(
    pgid: u32,
    mut child: Option<&mut Child>,
    verified_identities: &[SurvivingProcess],
) {
    if pgid <= 1 || verified_identities.is_empty() {
        if let Some(ref mut ch) = child {
            let _ = ch.try_wait();
        }
        return;
    }
    let mut tracked: Vec<SurvivingProcess> = verified_identities
        .iter()
        .filter(|m| !m.started_at_os.is_empty())
        .cloned()
        .collect();
    if tracked.is_empty() || !has_verified_live_member_in_pgid(pgid, &tracked) {
        if let Some(ref mut ch) = child {
            let _ = ch.try_wait();
        }
        return;
    }

    // Snapshot any sibling helpers currently in the same verified group before SIGTERM so
    // if the leader exits on SIGTERM while a helper traps SIGTERM, SIGKILL remains bound
    // to that verified helper identity.
    if let Some(members) = list_live_process_group_members(pgid) {
        if scan_contains_verified_member(&members, &tracked) {
            merge_surviving_members(&mut tracked, &members);
        }
    }

    let neg_pgid = -(pgid as libc::pid_t);
    let _ = unsafe { libc::kill(neg_pgid, libc::SIGTERM) };

    let grace_end = Instant::now() + PGID_SIGTERM_GRACE;
    while Instant::now() < grace_end {
        if let Some(members) = list_live_process_group_members(pgid) {
            if scan_contains_verified_member(&members, &tracked) {
                merge_surviving_members(&mut tracked, &members);
            }
        }
        if let Some(ref mut ch) = child {
            let _ = ch.try_wait();
        }
        if !pgid_has_active_processes(pgid) {
            break;
        }
        std::thread::sleep(INSTALL_POLL_INTERVAL);
    }

    // Re-verify BEFORE escalating to SIGKILL: if no verified identity still belongs to
    // `pgid`, the original group exited and `pgid` may have been reused by an unrelated
    // process group, so we MUST NOT send SIGKILL to `-pgid`.
    if pgid_has_active_processes(pgid) && has_verified_live_member_in_pgid(pgid, &tracked) {
        let _ = unsafe { libc::kill(neg_pgid, libc::SIGKILL) };
        let kill_end = Instant::now() + PGID_SIGKILL_WAIT;
        while Instant::now() < kill_end {
            if let Some(ref mut ch) = child {
                let _ = ch.try_wait();
            }
            if !pgid_has_active_processes(pgid) {
                break;
            }
            std::thread::sleep(INSTALL_POLL_INTERVAL);
        }
    }

    if let Some(ref mut ch) = child {
        let _ = ch.try_wait();
    }
}

// ---------------------------------------------------------------------------
// Clean-Tree Execution Guard (§6.3)
// ---------------------------------------------------------------------------

/// Runs the 4-part Clean-Tree Execution Guard (§6.3) using `GitMode::PreTrust`:
/// 1. Clean tracked working tree (`git diff --no-ext-diff --quiet HEAD` and `diff --cached --no-ext-diff --quiet HEAD`).
/// 2. Zero clean-filter-aware `flagged_edits()` (`assume-unchanged` and sparse-safe `skip-worktree`).
/// 3. Zero untracked non-ignored files (`git ls-files --others --exclude-standard -z`).
/// 4. Zero recursive untracked/ignored PM-config overrides across subdirectories, pruning Bucket-1
///    package/build stores while still scanning `.yarn/plugins/*` and `.yarn/releases/*`, and
///    exempting `.worktreeinclude`-matched files whose bytes equal `<env_source>` and pass the denylist.
pub fn check_clean_tree_guard(
    git: &GitRunner,
    wt: &Path,
    env_source: Option<&Path>,
    sums: Option<&LocalSums>,
    worktreeinclude: &[String],
) -> Result<CleanTreeResult, GroveError> {
    check_clean_tree_guard_with_env(
        git,
        wt,
        env_source,
        sums,
        worktreeinclude,
        &EnvConfig::default(),
        false,
    )
}

/// Extended Clean-Tree Execution Guard accepting repository [`EnvConfig`] (`deny_extra` / `allow`)
/// and enabling post-Full-Trust clean-filter-aware `flagged_edits()` (§6.3, §6.6).
pub fn check_clean_tree_guard_with_env(
    git: &GitRunner,
    wt: &Path,
    env_source: Option<&Path>,
    sums: Option<&LocalSums>,
    worktreeinclude: &[String],
    env_config: &EnvConfig,
    clean_filter_aware: bool,
) -> Result<CleanTreeResult, GroveError> {
    let mut reasons = Vec::new();
    let mut adopted_worktreeinclude = Vec::new();

    // Verify HEAD resolves to a commit before diffing.
    let head_check = git.run_strs(
        GitMode::PreTrust,
        wt,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
    )?;
    if !head_check.status.success() {
        reasons.push("unborn or unresolvable HEAD".to_string());
        return Ok(CleanTreeResult {
            clean: false,
            reasons,
            adopted_worktreeinclude,
        });
    }

    // 1. Clean tracked working tree & index (ALWAYS pass `--no-ext-diff` under PreTrust).
    let diff_wt = git.run_strs(
        GitMode::PreTrust,
        wt,
        &["diff", "--no-ext-diff", "--quiet", "HEAD", "--"],
    )?;
    match diff_wt.status.code() {
        Some(0) => {}
        Some(1) => reasons.push("tracked working tree has uncommitted modifications".to_string()),
        _ => reasons.push(format!(
            "failed to inspect tracked working tree diff (status={})",
            diff_wt.status
        )),
    }

    let diff_cached = git.run_strs(
        GitMode::PreTrust,
        wt,
        &["diff", "--cached", "--no-ext-diff", "--quiet", "HEAD", "--"],
    )?;
    match diff_cached.status.code() {
        Some(0) => {}
        Some(1) => reasons.push("index has staged uncommitted changes".to_string()),
        _ => reasons.push(format!(
            "failed to inspect staged index diff (status={})",
            diff_cached.status
        )),
    }

    // 2. Zero clean-filter-aware `flagged_edits()` (`assume-unchanged` / `skip-worktree`).
    let wt_root = SafeRoot::open(wt)?;
    reasons.extend(detect_flagged_edits(git, wt, &wt_root, clean_filter_aware)?);

    // 3. Zero untracked non-ignored files.
    let untracked_out = git.run_strs(
        GitMode::PreTrust,
        wt,
        &[
            "-c",
            "status.showUntrackedFiles=all",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ],
    )?;
    if !untracked_out.status.success() {
        reasons.push(format!(
            "failed to list untracked files (status={})",
            untracked_out.status
        ));
    } else {
        for raw in untracked_out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let p = Path::new(OsStr::from_bytes(raw));
            reasons.push(format!("untracked file: {}", p.display()));
        }
    }

    // 4. Zero recursive untracked/ignored PM-config overrides (pruning Bucket-1 stores).
    let walked =
        wt_root.walk_files_with_kind(&|rel, is_dir| should_prune_clean_tree_entry(rel, is_dir))?;

    let mut pm_entries = Vec::new();
    for entry in walked {
        if entry.is_dir {
            continue;
        }
        if is_pm_config_override_path(&entry.rel_path) {
            pm_entries.push(entry);
        }
    }

    if !pm_entries.is_empty() {
        let candidate_paths: Vec<PathBuf> = pm_entries.iter().map(|e| e.rel_path.clone()).collect();
        let tracked = batch_tracked_files_pretrust(git, wt, &candidate_paths)?;
        let wtinclude_matcher = compile_worktreeinclude_lines(worktreeinclude)?;
        let env_source_root = match env_source {
            Some(src) => SafeRoot::open(src).ok(),
            None => None,
        };

        for entry in pm_entries {
            if tracked.contains(&entry.rel_path) {
                continue;
            }
            if entry.is_symlink {
                reasons.push(format!(
                    "symlinked PM config override: {}",
                    entry.rel_path.display()
                ));
                continue;
            }

            if is_exempt_worktreeinclude_pm_config(
                &wt_root,
                env_source_root.as_ref(),
                &entry.rel_path,
                wtinclude_matcher.as_ref(),
                env_config,
            )? {
                let already_recorded = sums.is_some_and(|s| {
                    rel_path_key(&entry.rel_path)
                        .ok()
                        .is_some_and(|k| s.files.contains_key(&k))
                });
                if !already_recorded {
                    adopted_worktreeinclude.push(entry.rel_path);
                }
            } else {
                reasons.push(format!(
                    "untracked/ignored PM config override: {}",
                    entry.rel_path.display()
                ));
            }
        }
    }

    Ok(CleanTreeResult {
        clean: reasons.is_empty(),
        reasons,
        adopted_worktreeinclude,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagKind {
    AssumeUnchanged,
    SkipWorktree,
}

fn detect_flagged_edits(
    git: &GitRunner,
    wt: &Path,
    wt_root: &SafeRoot,
    clean_filter_aware: bool,
) -> Result<Vec<String>, GroveError> {
    let ls_out = git.run_strs(GitMode::PreTrust, wt, &["ls-files", "-v", "-z"])?;
    if !ls_out.status.success() {
        return Ok(vec![format!(
            "failed to inspect assume-unchanged/skip-worktree index flags (status={})",
            ls_out.status
        )]);
    }

    let mut flagged: Vec<(PathBuf, FlagKind)> = Vec::new();
    for raw in ls_out.stdout.split(|&b| b == 0) {
        if raw.len() < 3 || raw[1] != b' ' {
            continue;
        }
        let tag = raw[0];
        let kind = if tag.is_ascii_lowercase() {
            FlagKind::AssumeUnchanged
        } else if tag == b'S' {
            FlagKind::SkipWorktree
        } else {
            continue;
        };
        let path = PathBuf::from(OsStr::from_bytes(&raw[2..]));
        flagged.push((path, kind));
    }

    if flagged.is_empty() {
        return Ok(Vec::new());
    }

    let stage_map = query_index_stage_entries(
        git,
        wt,
        &flagged.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
    )?;
    let check_filemode = query_core_filemode(git, wt);

    // Before running any clean filters (post-Full-Trust), verify `.gitattributes` files are
    // themselves completely unmodified (checked strictly with `--no-filters`).
    let mut use_clean_filters = clean_filter_aware && are_gitattributes_clean_pretrust(git, wt)?;
    if use_clean_filters {
        for (rel, _) in &flagged {
            if is_gitattributes_path(rel) {
                let Some((_, index_oid)) = stage_map.get(rel) else {
                    use_clean_filters = false;
                    break;
                };
                match wt_root.read_capped(rel, MAX_FLAGGED_FILE_BYTES) {
                    Ok(bytes)
                        if hash_blob_no_filters(git, wt, &bytes).ok().as_deref()
                            == Some(index_oid.as_str()) => {}
                    _ => {
                        use_clean_filters = false;
                        break;
                    }
                }
            }
        }
    }

    let mut edits = Vec::new();
    for (rel, kind) in flagged {
        let Some((index_mode, index_oid)) = stage_map.get(&rel) else {
            edits.push(format!(
                "flagged index entry missing stage metadata: {}",
                rel.display()
            ));
            continue;
        };

        match wt_root.lstat(&rel) {
            Ok(None) => {
                if kind == FlagKind::AssumeUnchanged {
                    edits.push(format!(
                        "assume-unchanged tracked file deleted on disk: {}",
                        rel.display()
                    ));
                }
                // `skip-worktree` missing on disk is a legitimate sparse checkout omission.
            }
            Ok(Some(entry)) => {
                if entry.is_dir {
                    edits.push(format!(
                        "flagged tracked file replaced by directory: {}",
                        rel.display()
                    ));
                    continue;
                }
                if entry.is_symlink {
                    if index_mode != "120000" {
                        edits.push(format!(
                            "flagged tracked file replaced by symlink: {}",
                            rel.display()
                        ));
                        continue;
                    }
                    let target = match wt_root.read_symlink(&rel) {
                        Ok(t) => t,
                        Err(_) => {
                            edits
                                .push(format!("failed to read flagged symlink: {}", rel.display()));
                            continue;
                        }
                    };
                    match hash_blob_no_filters(git, wt, target.as_os_str().as_bytes()) {
                        Ok(oid) if oid == *index_oid => {}
                        _ => edits.push(format!(
                            "flagged symlink differs from index: {}",
                            rel.display()
                        )),
                    }
                    continue;
                }

                // Regular file.
                if index_mode != "100644" && index_mode != "100755" {
                    edits.push(format!(
                        "flagged tracked entry type changed on disk: {}",
                        rel.display()
                    ));
                    continue;
                }
                if check_filemode {
                    let index_exec = index_mode == "100755";
                    // Git tracks ONLY the owner-executable bit (`0o100`).
                    let disk_exec = (entry.mode & 0o100) != 0;
                    if index_exec != disk_exec {
                        edits.push(format!(
                            "flagged tracked file mode modified on disk: {}",
                            rel.display()
                        ));
                        continue;
                    }
                }

                let bytes = match wt_root.read_capped(&rel, MAX_FLAGGED_FILE_BYTES) {
                    Ok(b) => b,
                    Err(_) => {
                        edits.push(format!(
                            "failed to read flagged tracked file: {}",
                            rel.display()
                        ));
                        continue;
                    }
                };
                let hashed = if use_clean_filters && !is_gitattributes_path(&rel) {
                    hash_blob_with_clean_filters(git, wt, &rel, &bytes)
                } else {
                    hash_blob_no_filters(git, wt, &bytes)
                };
                match hashed {
                    Ok(oid) if oid == *index_oid => {}
                    _ => edits.push(format!(
                        "flagged tracked file modified on disk: {}",
                        rel.display()
                    )),
                }
            }
            Err(_) => {
                edits.push(format!(
                    "failed to inspect flagged tracked file: {}",
                    rel.display()
                ));
            }
        }
    }

    Ok(edits)
}

fn is_gitattributes_path(rel: &Path) -> bool {
    rel.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(".gitattributes"))
}

fn are_gitattributes_clean_pretrust(git: &GitRunner, wt: &Path) -> Result<bool, GroveError> {
    let wt_diff = git.run_strs(
        GitMode::PreTrust,
        wt,
        &[
            "diff",
            "--no-ext-diff",
            "--quiet",
            "HEAD",
            "--",
            ":(glob)**/.gitattributes",
            ".gitattributes",
        ],
    )?;
    if wt_diff.status.code() != Some(0) {
        return Ok(false);
    }
    let idx_diff = git.run_strs(
        GitMode::PreTrust,
        wt,
        &[
            "diff",
            "--cached",
            "--no-ext-diff",
            "--quiet",
            "HEAD",
            "--",
            ":(glob)**/.gitattributes",
            ".gitattributes",
        ],
    )?;
    if idx_diff.status.code() != Some(0) {
        return Ok(false);
    }
    let untracked = git.run_strs(
        GitMode::PreTrust,
        wt,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            ":(glob)**/.gitattributes",
            ".gitattributes",
        ],
    )?;
    Ok(untracked.status.success() && untracked.stdout.is_empty())
}

fn query_index_stage_entries(
    git: &GitRunner,
    wt: &Path,
    paths: &[PathBuf],
) -> Result<HashMap<PathBuf, (String, String)>, GroveError> {
    let mut map = HashMap::new();
    for chunk in paths.chunks(256) {
        let mut args: Vec<&OsStr> = Vec::with_capacity(chunk.len() + 4);
        args.push(OsStr::new("ls-files"));
        args.push(OsStr::new("--stage"));
        args.push(OsStr::new("-z"));
        args.push(OsStr::new("--"));
        for p in chunk {
            args.push(p.as_os_str());
        }
        let out = git.run(GitMode::PreTrust, wt, &args)?;
        if !out.status.success() {
            continue;
        }
        for rec in out.stdout.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let meta_str = String::from_utf8_lossy(&rec[..tab_pos]);
            let mut parts = meta_str.split_whitespace();
            let (Some(mode), Some(oid)) = (parts.next(), parts.next()) else {
                continue;
            };
            let path = PathBuf::from(OsStr::from_bytes(&rec[tab_pos + 1..]));
            map.insert(path, (mode.to_string(), oid.to_string()));
        }
    }
    Ok(map)
}

fn query_core_filemode(git: &GitRunner, wt: &Path) -> bool {
    let Ok(out) = git.run_strs(
        GitMode::PreTrust,
        wt,
        &["config", "--bool", "--get", "core.filemode"],
    ) else {
        return true;
    };
    if !out.status.success() {
        return true;
    }
    out.stdout_lossy().trim() != "false"
}

fn hash_blob_no_filters(git: &GitRunner, wt: &Path, bytes: &[u8]) -> Result<String, GroveError> {
    let out = git.run_with_stdin(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("hash-object"),
            OsStr::new("-t"),
            OsStr::new("blob"),
            OsStr::new("--no-filters"),
            OsStr::new("--stdin"),
        ],
        bytes,
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git hash-object failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn hash_blob_with_clean_filters(
    git: &GitRunner,
    wt: &Path,
    rel: &Path,
    bytes: &[u8],
) -> Result<String, GroveError> {
    let out = git.run_with_stdin(
        GitMode::ReadOnly,
        wt,
        &[
            OsStr::new("hash-object"),
            OsStr::new("-t"),
            OsStr::new("blob"),
            OsStr::new("--path"),
            rel.as_os_str(),
            OsStr::new("--stdin"),
        ],
        bytes,
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git hash-object --path failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn should_prune_clean_tree_entry(rel: &Path, is_dir: bool) -> bool {
    if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
        if name.eq_ignore_ascii_case(".git")
            || name
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b".grove-"))
        {
            return true;
        }
        if is_dir
            && CLEAN_TREE_PRUNED_DIRS
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
        {
            return true;
        }
    }
    if !is_dir {
        return false;
    }
    let mut rev = rel.components().rev();
    if let (Some(last), Some(prev)) = (rev.next(), rev.next()) {
        if let (Some(l), Some(p)) = (last.as_os_str().to_str(), prev.as_os_str().to_str()) {
            return CLEAN_TREE_PRUNED_NESTED_DIRS
                .iter()
                .any(|&(a, b)| p.eq_ignore_ascii_case(a) && l.eq_ignore_ascii_case(b));
        }
    }
    false
}

fn is_pm_config_override_path(rel: &Path) -> bool {
    if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
        if PM_CONFIG_BASENAMES
            .iter()
            .any(|b| name.eq_ignore_ascii_case(b))
            || name
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b".yarnrc"))
        {
            return true;
        }
    }

    // `.yarn/plugins/*` and `.yarn/releases/*` at root or any subdirectory (case-insensitive for APFS).
    let mut prev: Option<&str> = None;
    for comp in rel.components() {
        let Some(cur) = comp.as_os_str().to_str() else {
            prev = None;
            continue;
        };
        if let Some(p) = prev {
            if p.eq_ignore_ascii_case(".yarn")
                && (cur.eq_ignore_ascii_case("plugins") || cur.eq_ignore_ascii_case("releases"))
            {
                return true;
            }
        }
        prev = Some(cur);
    }

    let mut rev = rel.components().rev();
    if let (Some(last), Some(parent)) = (rev.next(), rev.next()) {
        if let (Some(l), Some(p)) = (last.as_os_str().to_str(), parent.as_os_str().to_str()) {
            if p.eq_ignore_ascii_case(".bundle") && l.eq_ignore_ascii_case("config") {
                return true;
            }
        }
    }

    false
}

fn batch_tracked_files_pretrust(
    git: &GitRunner,
    wt: &Path,
    paths: &[PathBuf],
) -> Result<HashSet<PathBuf>, GroveError> {
    let mut tracked = HashSet::new();
    for chunk in paths.chunks(256) {
        let mut args: Vec<&OsStr> = Vec::with_capacity(chunk.len() + 3);
        args.push(OsStr::new("ls-files"));
        args.push(OsStr::new("-z"));
        args.push(OsStr::new("--"));
        for p in chunk {
            args.push(p.as_os_str());
        }
        let out = git.run(GitMode::PreTrust, wt, &args)?;
        if out.status.success() {
            tracked.extend(parse_nul_paths(&out.stdout));
        }
    }
    Ok(tracked)
}

fn compile_worktreeinclude_lines(lines: &[String]) -> Result<Option<Gitignore>, GroveError> {
    if lines.is_empty() {
        return Ok(None);
    }
    let mut builder = GitignoreBuilder::new("");
    for line in lines {
        let _ = builder.add_line(None, line);
    }
    let matcher = builder.build().map_err(|err| {
        GroveError::Operational(format!(
            "failed to compile .worktreeinclude patterns: {err}"
        ))
    })?;
    Ok(Some(matcher))
}

fn is_exempt_worktreeinclude_pm_config(
    wt_root: &SafeRoot,
    env_source_root: Option<&SafeRoot>,
    rel: &Path,
    wtinclude_matcher: Option<&Gitignore>,
    env_config: &EnvConfig,
) -> Result<bool, GroveError> {
    let Some(matcher) = wtinclude_matcher else {
        return Ok(false);
    };
    if !matcher.matched_path_or_any_parents(rel, false).is_ignore() {
        return Ok(false);
    }
    if check_denylist(rel, env_config) != DenylistVerdict::Allowed {
        return Ok(false);
    }
    let Some(src_root) = env_source_root else {
        return Ok(false);
    };
    let Ok(Some(src_meta)) = src_root.lstat(rel) else {
        return Ok(false);
    };
    if src_meta.is_dir || src_meta.is_symlink {
        return Ok(false);
    }
    let Ok(wt_bytes) = wt_root.read_capped(rel, MAX_SMALL_FILE_BYTES) else {
        return Ok(false);
    };
    let Ok(src_bytes) = src_root.read_capped(rel, MAX_SMALL_FILE_BYTES) else {
        return Ok(false);
    };
    Ok(wt_bytes == src_bytes)
}

// ---------------------------------------------------------------------------
// Runtime-Pin ABI Check (§4.4, §6.3)
// ---------------------------------------------------------------------------

/// Performs the post-Full-Trust runtime-pin ABI probe for `ecosystem` with
/// `cwd = wt` and `PATH = tool_env.path` so shim managers (`mise`/`asdf`/`volta`)
/// resolve the worktree's pinned version accurately (§4.4, §6.3).
pub fn check_runtime_pin_abi(
    wt: &Path,
    ecosystem: Ecosystem,
    tool_env: &SanitizedToolEnv,
) -> Result<AbiCheck, GroveError> {
    check_runtime_pin_abi_in_dir(wt, Path::new(""), ecosystem, tool_env, None)
}

/// Performs the post-Full-Trust runtime-pin ABI probe for `ecosystem` in `wt/<dir_rel>`
/// (falling back to worktree root pin files), bounded by `deadline`.
pub fn check_runtime_pin_abi_in_dir(
    wt: &Path,
    dir_rel: &Path,
    ecosystem: Ecosystem,
    tool_env: &SanitizedToolEnv,
    deadline: Option<Instant>,
) -> Result<AbiCheck, GroveError> {
    let wt_root = SafeRoot::open(wt)?;
    let probe_cwd = if dir_rel.as_os_str().is_empty() {
        wt.to_path_buf()
    } else {
        wt.join(dir_rel)
    };
    let effective_deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(10));

    let spec = RuntimePinSpec::for_ecosystem(ecosystem);
    let Some(pin) = detect_runtime_pin_in_dir(&wt_root, dir_rel, ecosystem) else {
        return Ok(AbiCheck::NoPin);
    };

    let Some(bin) = spec.bins.iter().find_map(|name| tool_env.resolve(name)) else {
        return Ok(AbiCheck::ProbeUnavailable {
            runtime: spec.runtime.to_string(),
            pinned: pin.raw,
            pin_source: pin.source,
            reason: format!("{} binary not found in sanitized PATH", spec.bins.join("/")),
        });
    };

    let output = match probe_runtime_version(
        &bin,
        &[spec.version_arg],
        &probe_cwd,
        tool_env,
        effective_deadline,
    )? {
        ProbeOutput::Ok(text) => text,
        ProbeOutput::Interrupted(sig) => return Ok(AbiCheck::Interrupted(sig)),
        ProbeOutput::TimedOut => return Ok(AbiCheck::TimedOut),
        ProbeOutput::Failed(reason) => {
            return Ok(AbiCheck::ProbeUnavailable {
                runtime: spec.runtime.to_string(),
                pinned: pin.raw,
                pin_source: pin.source,
                reason,
            });
        }
    };

    let detected = output.trim().to_string();
    let Some((det_major, det_minor)) = parse_semver_major_minor(&output) else {
        return Ok(AbiCheck::ProbeUnavailable {
            runtime: spec.runtime.to_string(),
            pinned: pin.raw,
            pin_source: pin.source,
            reason: format!("unable to parse {} version from '{detected}'", spec.runtime),
        });
    };

    let matched = det_major == pin.major
        && (!spec.check_minor || pin.minor.is_none_or(|pm| det_minor == Some(pm)));
    if matched {
        Ok(AbiCheck::Matched {
            runtime: spec.runtime.to_string(),
            pinned: pin.raw,
            detected,
        })
    } else {
        let hint = if !spec.check_minor {
            format!(
                "runtime ABI mismatch: {} pins {} {} (major {}) but resolved `{}` is {} (major {}); run `mise trust` or re-run `grove init` from your project shell",
                pin.source, spec.display_name, pin.raw, pin.major, spec.runtime, detected, det_major
            )
        } else {
            format!(
                "runtime ABI mismatch: {} pins {} {} but resolved {} is {}; run `mise trust` or re-run `grove init` from your project shell",
                pin.source, spec.display_name, pin.raw, spec.runtime, detected
            )
        };
        Ok(AbiCheck::Mismatch {
            runtime: spec.runtime.to_string(),
            pinned: pin.raw,
            detected,
            pin_source: pin.source,
            hint,
        })
    }
}

struct RuntimePinSpec {
    runtime: &'static str,
    display_name: &'static str,
    bins: &'static [&'static str],
    version_arg: &'static str,
    check_minor: bool,
}

impl RuntimePinSpec {
    const fn for_ecosystem(ecosystem: Ecosystem) -> Self {
        match ecosystem {
            Ecosystem::Js => Self {
                runtime: "node",
                display_name: "Node",
                bins: &["node"],
                version_arg: "--version",
                check_minor: false,
            },
            Ecosystem::Python => Self {
                runtime: "python",
                display_name: "Python",
                bins: &["python3", "python"],
                version_arg: "--version",
                check_minor: true,
            },
            Ecosystem::Ruby => Self {
                runtime: "ruby",
                display_name: "Ruby",
                bins: &["ruby"],
                version_arg: "-v",
                check_minor: true,
            },
        }
    }
}

enum ProbeOutput {
    Ok(String),
    Failed(String),
    Interrupted(i32),
    TimedOut,
}

fn probe_runtime_version(
    bin: &Path,
    args: &[&str],
    cwd: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
) -> Result<ProbeOutput, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(ProbeOutput::Interrupted(sig));
    }
    if Instant::now() >= deadline {
        return Ok(ProbeOutput::TimedOut);
    }

    let extra_env = [
        ("npm_config_manage_package_manager_versions", "false"),
        ("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0"),
    ];
    match run_pgid_subprocess(bin, args, &extra_env, cwd, tool_env, deadline, None, None)? {
        SubprocessOutcome::Exited { status, log_tail } if status.success() => {
            Ok(ProbeOutput::Ok(log_tail))
        }
        SubprocessOutcome::Exited { status, .. } => Ok(ProbeOutput::Failed(format!(
            "`{}` exited with {status}",
            bin.display()
        ))),
        SubprocessOutcome::SpawnFailed(err) => Ok(ProbeOutput::Failed(format!(
            "failed to spawn `{}`: {err}",
            bin.display()
        ))),
        SubprocessOutcome::Interrupted(sig) => Ok(ProbeOutput::Interrupted(sig)),
        SubprocessOutcome::TimedOut => Ok(ProbeOutput::TimedOut),
        SubprocessOutcome::HelpersSurvived => Ok(ProbeOutput::Failed(format!(
            "`{}` helper processes remained alive after exit",
            bin.display()
        ))),
    }
}

fn read_small_text(root: &SafeRoot, rel: &Path) -> Option<String> {
    let bytes = root.read_capped(rel, MAX_SMALL_FILE_BYTES).ok()?;
    String::from_utf8(bytes).ok()
}

fn pin_search_prefixes(dir_rel: &Path) -> Vec<PathBuf> {
    if dir_rel.as_os_str().is_empty() {
        vec![PathBuf::new()]
    } else {
        vec![dir_rel.to_path_buf(), PathBuf::new()]
    }
}

struct RuntimePin {
    major: u32,
    minor: Option<u32>,
    raw: String,
    source: String,
}

fn detect_runtime_pin_in_dir(
    root: &SafeRoot,
    dir_rel: &Path,
    ecosystem: Ecosystem,
) -> Option<RuntimePin> {
    let (direct_files, tool_versions_keys, mise_keys, strip_prefix): (
        &[&str],
        &[&str],
        &[&str],
        Option<&str>,
    ) = match ecosystem {
        Ecosystem::Js => (
            &[".nvmrc", ".node-version"],
            &["nodejs", "node"],
            &["node", "nodejs"],
            None,
        ),
        Ecosystem::Python => (&[".python-version"], &["python"], &["python"], None),
        Ecosystem::Ruby => (&[".ruby-version"], &["ruby"], &["ruby"], Some("ruby-")),
    };

    let parse_pin = |raw: &str, source: String| -> Option<RuntimePin> {
        let trimmed = raw.trim();
        let cleaned = strip_prefix
            .and_then(|pfx| trimmed.strip_prefix(pfx))
            .unwrap_or(trimmed);
        let (major, minor) = parse_strict_pin_version(cleaned)?;
        Some(RuntimePin {
            major,
            minor,
            raw: trimmed.to_string(),
            source,
        })
    };

    for prefix in pin_search_prefixes(dir_rel) {
        for name in direct_files {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                if let Some(pin) = parse_pin(&text, rel.to_string_lossy().into_owned()) {
                    return Some(pin);
                }
            }
        }
        let tv_rel = join_rel(&prefix, ".tool-versions");
        if let Some(text) = read_small_text(root, &tv_rel) {
            if let Some(ver) = extract_tool_versions_value(&text, tool_versions_keys) {
                if let Some(pin) = parse_pin(&ver, tv_rel.to_string_lossy().into_owned()) {
                    return Some(pin);
                }
            }
        }
        for name in ["mise.toml", ".mise.toml"] {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                if let Some(ver) = extract_mise_tool_value(&text, mise_keys) {
                    if let Some(pin) = parse_pin(&ver, rel.to_string_lossy().into_owned()) {
                        return Some(pin);
                    }
                }
            }
        }
        if ecosystem == Ecosystem::Js {
            let pkg_rel = join_rel(&prefix, "package.json");
            if let Some(text) = read_small_text(root, &pkg_rel) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    if let Some(node_eng) = val
                        .get("engines")
                        .and_then(|e| e.get("node"))
                        .and_then(|n| n.as_str())
                    {
                        if let Some(major) = parse_exact_major_engine_spec(node_eng) {
                            return Some(RuntimePin {
                                major,
                                minor: None,
                                raw: node_eng.trim().to_string(),
                                source: format!("{}#engines.node", pkg_rel.display()),
                            });
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_tool_versions_value(content: &str, keys: &[&str]) -> Option<String> {
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(tool) = parts.next() else {
            continue;
        };
        if keys.contains(&tool) {
            if let Some(ver) = parts.next() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

fn extract_mise_tool_value(content: &str, keys: &[&str]) -> Option<String> {
    let val: toml::Value = toml::from_str(content).ok()?;
    let tools = val.get("tools")?.as_table()?;
    for key in keys {
        if let Some(v) = tools.get(*key) {
            if let Some(s) = v.as_str() {
                return Some(s.trim().to_string());
            }
            if let Some(i) = v.as_integer() {
                return Some(i.to_string());
            }
        }
    }
    None
}

fn parse_strict_pin_version(raw: &str) -> Option<(u32, Option<u32>)> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split('.');
    let major_str = parts.next()?;
    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major: u32 = major_str.parse().ok()?;
    let minor = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|m| m.parse().ok());
    Some((major, minor))
}

fn parse_exact_major_engine_spec(spec: &str) -> Option<u32> {
    let s = spec.trim();
    // Skip open-ended ranges (`>=18`, `>18`, `*`, `||`) that allow multiple major versions.
    if s.contains("||") || s.contains('>') || s.contains('<') || s.contains(' ') {
        return None;
    }
    let stripped = s.trim_start_matches(['=', '^', '~', 'v', 'V']);
    parse_strict_pin_version(stripped).map(|(maj, _)| maj)
}

fn parse_semver_major_minor(output: &str) -> Option<(u32, Option<u32>)> {
    for token in output.split_whitespace() {
        let has_v_prefix = token.starts_with('v') || token.starts_with('V');
        let cleaned = if has_v_prefix { &token[1..] } else { token };
        let has_dot = cleaned.contains('.');
        if !has_v_prefix && !has_dot {
            continue;
        }
        let mut parts = cleaned.split('.');
        let Some(maj_raw) = parts.next() else {
            continue;
        };
        if maj_raw.is_empty() || !maj_raw.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(maj) = maj_raw.parse::<u32>() else {
            continue;
        };
        let min = match parts.next() {
            Some(min_raw) => {
                let digits: String = min_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
                if digits.is_empty() {
                    if !has_v_prefix {
                        continue;
                    }
                    None
                } else {
                    digits.parse::<u32>().ok()
                }
            }
            None => None,
        };
        return Some((maj, min));
    }
    None
}

// ---------------------------------------------------------------------------
// Per-Dir / Per-Ecosystem Detection & Shared Manifest/Config Hashing (§6.3, §6.4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct DetectedEcosystem {
    dir_key: String,
    dir_rel: PathBuf,
    ecosystem: Ecosystem,
    pm: PackageManager,
}

impl DetectedEcosystem {
    fn key(&self) -> String {
        format!("{}:{}", self.dir_key, self.ecosystem.as_str())
    }
}

fn normalize_hydrate_dir(raw: &str) -> Result<(String, PathBuf), GroveError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
        return Ok((".".to_string(), PathBuf::new()));
    }
    let comps = validate_rel_path(Path::new(trimmed))?;
    if comps.is_empty() {
        return Ok((".".to_string(), PathBuf::new()));
    }
    let mut rel = PathBuf::new();
    let mut parts = Vec::with_capacity(comps.len());
    for comp in comps {
        let s = comp.to_str().ok_or_else(|| {
            GroveError::SafetyRefusal(format!("non-UTF-8 hydrate.dirs entry: `{raw}`"))
        })?;
        parts.push(s.to_string());
        rel.push(s);
    }
    Ok((parts.join("/"), rel))
}

fn detect_ecosystems_with(
    hydrate_dirs: &[String],
    has_file: impl Fn(&Path) -> bool,
    yarn_flavor: impl Fn(&Path) -> YarnFlavor,
) -> Result<Vec<DetectedEcosystem>, GroveError> {
    let mut out = Vec::new();
    let mut seen_dirs = BTreeSet::new();

    for raw_dir in hydrate_dirs {
        let (dir_key, dir_rel) = normalize_hydrate_dir(raw_dir)?;
        if !seen_dirs.insert(dir_key.clone()) {
            continue;
        }

        // JS detection: strict priority pnpm > bun > yarn > npm (at most ONE per dir).
        let js_pm = if has_file(&join_rel(&dir_rel, "pnpm-lock.yaml")) {
            Some(PackageManager::Pnpm)
        } else if has_file(&join_rel(&dir_rel, "bun.lock"))
            || has_file(&join_rel(&dir_rel, "bun.lockb"))
        {
            Some(PackageManager::Bun)
        } else if has_file(&join_rel(&dir_rel, "yarn.lock")) {
            Some(PackageManager::Yarn(yarn_flavor(&dir_rel)))
        } else if has_file(&join_rel(&dir_rel, "package-lock.json")) {
            Some(PackageManager::Npm)
        } else {
            None
        };

        if let Some(pm) = js_pm {
            out.push(DetectedEcosystem {
                dir_key: dir_key.clone(),
                dir_rel: dir_rel.clone(),
                ecosystem: Ecosystem::Js,
                pm,
            });
        }

        // Python (`uv.lock`) runs independently.
        if has_file(&join_rel(&dir_rel, "uv.lock")) {
            out.push(DetectedEcosystem {
                dir_key: dir_key.clone(),
                dir_rel: dir_rel.clone(),
                ecosystem: Ecosystem::Python,
                pm: PackageManager::Uv,
            });
        }

        // Ruby (`Gemfile.lock`) runs independently.
        if has_file(&join_rel(&dir_rel, "Gemfile.lock")) {
            out.push(DetectedEcosystem {
                dir_key,
                dir_rel,
                ecosystem: Ecosystem::Ruby,
                pm: PackageManager::Bundle,
            });
        }
    }

    Ok(out)
}

fn detect_ecosystems_in_dirs(
    wt_root: &SafeRoot,
    hydrate_dirs: &[String],
) -> Result<Vec<DetectedEcosystem>, GroveError> {
    detect_ecosystems_with(
        hydrate_dirs,
        |rel| file_exists_regular(wt_root, rel),
        |dir_rel| detect_yarn_flavor(wt_root, dir_rel),
    )
}

/// Detects Yarn Classic vs. Berry by inspecting `.yarnrc.yml` and the `yarn.lock` header
/// without invoking `yarn` (§4.4, §6.3).
pub fn detect_yarn_flavor(wt_root: &SafeRoot, dir_rel: &Path) -> YarnFlavor {
    for candidate in [
        join_rel(dir_rel, ".yarnrc.yml"),
        join_rel(dir_rel, ".yarnrc.yaml"),
        PathBuf::from(".yarnrc.yml"),
        PathBuf::from(".yarnrc.yaml"),
    ] {
        if file_exists_regular(wt_root, &candidate) {
            return YarnFlavor::Berry;
        }
    }

    let lock_path = join_rel(dir_rel, "yarn.lock");
    if let Ok(mut file) = wt_root.open_regular_file(&lock_path) {
        let mut buf = [0u8; 4096];
        if let Ok(n) = file.read(&mut buf) {
            let header = String::from_utf8_lossy(&buf[..n]);
            for line in header.lines() {
                let trimmed = line.trim();
                if trimmed == "__metadata:" {
                    return YarnFlavor::Berry;
                }
                if trimmed.contains("yarn lockfile v1") {
                    return YarnFlavor::Classic;
                }
            }
        }
    }

    YarnFlavor::Classic
}

/// Computes `current_manifest_hash`, `current_grove_toml_hash`, and
/// `current_worktreeinclude_hash` strictly from committed `HEAD` blobs using pre-trust,
/// read-only Git queries (§5.2, §6.3, §6.4).
///
/// Hashing strictly committed `HEAD` blobs guarantees that Engine 2 copying untracked
/// `.worktreeinclude` files (such as `.npmrc`) never mutates `manifest_hash` or
/// self-invalidates a `grove-trusted.json` receipt across `grove hydrate`, `grove ports`,
/// and `grove run`.
///
/// Rejects invalid `HEAD:.grove.toml` syntax or unsafe `hydrate.dirs` (e.g. `../escape`);
/// pre-trust callers tolerate errors via `.ok()` so untrusted PRs are classified cleanly,
/// whereas `--trust` requires valid hashes before writing a receipt.
pub fn compute_trust_hashes_for_head(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    user_config: &UserConfig,
    repo_id: Option<&str>,
) -> Result<WorktreeHashes, GroveError> {
    let grove_toml_bytes = git_show_optional(git, gitdir, worktree_path, "HEAD:.grove.toml")?;
    let worktreeinclude_bytes =
        git_show_optional(git, gitdir, worktree_path, "HEAD:.worktreeinclude")?;

    let head_repo_toml = match grove_toml_bytes.as_deref() {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes).map_err(|err| {
                GroveError::Operational(format!("invalid UTF-8 in HEAD:.grove.toml: {err}"))
            })?;
            Some(RepoGroveToml::parse(text)?)
        }
        None => None,
    };

    let effective = EffectiveConfig::merge(
        user_config,
        repo_id,
        head_repo_toml.as_ref(),
        &CliOverrides::default(),
    );

    let mut hashes =
        compute_head_commit_hashes(git, gitdir, worktree_path, &effective.hydrate.dirs)?;
    hashes.grove_toml_hash = grove_toml_bytes.as_deref().map(sha256_hex);
    hashes.worktreeinclude_hash = worktreeinclude_bytes.as_deref().map(sha256_hex);
    Ok(hashes)
}

fn compute_head_commit_hashes(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    hydrate_dirs: &[String],
) -> Result<WorktreeHashes, GroveError> {
    let head_blobs = list_head_tree_blobs(git, gitdir, worktree_path)?;
    let detected = detect_ecosystems_with(
        hydrate_dirs,
        |rel| head_blobs.contains_key(rel),
        |dir_rel| {
            if [
                join_rel(dir_rel, ".yarnrc.yml"),
                join_rel(dir_rel, ".yarnrc.yaml"),
                PathBuf::from(".yarnrc.yml"),
                PathBuf::from(".yarnrc.yaml"),
            ]
            .iter()
            .any(|p| head_blobs.contains_key(p))
            {
                YarnFlavor::Berry
            } else {
                YarnFlavor::Classic
            }
        },
    )?;
    let extra_paths: Vec<PathBuf> = head_blobs
        .keys()
        .filter(|p| is_manifest_extra_path(p))
        .cloned()
        .collect();

    let fetched = batch_read_head_blobs_capped(
        git,
        gitdir,
        worktree_path,
        &detected,
        &head_blobs,
        &extra_paths,
    )?;

    let ecosystem_hashes = hash_detected_ecosystems(&detected, &extra_paths, |rel, remaining| {
        let Some(oid) = head_blobs.get(rel) else {
            return ManifestReadOutcome::Missing;
        };
        match fetched.get(oid) {
            Some(bytes) if (bytes.len() as u64) <= remaining => {
                ManifestReadOutcome::Bytes(Cow::Borrowed(bytes.as_slice()))
            }
            _ => ManifestReadOutcome::Omitted,
        }
    });
    let manifest_hash = compute_manifest_hash_from_ecosystems(&ecosystem_hashes);

    Ok(WorktreeHashes {
        ecosystem_hashes,
        manifest_hash,
        grove_toml_hash: None,
        worktreeinclude_hash: None,
    })
}

fn list_head_tree_blobs(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
) -> Result<BTreeMap<PathBuf, String>, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("-z"),
            OsStr::new("HEAD"),
        ],
    )?;
    if !out.status.success() {
        return Ok(BTreeMap::new());
    }
    let mut blobs = BTreeMap::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta_str = String::from_utf8_lossy(&rec[..tab_pos]);
        let mut parts = meta_str.split_whitespace();
        let (Some(mode), Some(obj_type), Some(oid)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        // Only regular files (exclude symlinks `120000` and gitlinks `160000`).
        if obj_type != "blob" || (mode != "100644" && mode != "100755") {
            continue;
        }
        let path = PathBuf::from(OsStr::from_bytes(&rec[tab_pos + 1..]));
        blobs.insert(path, oid.to_string());
    }
    Ok(blobs)
}

/// Fetches HEAD blobs needed for `detected` ecosystems in at most two `git cat-file` calls
/// (`--batch-check` for sizes, then `--batch` for contents), strictly respecting
/// `MAX_HASH_FILES` and `MAX_HASH_BYTES` before reading blob payloads.
fn batch_read_head_blobs_capped(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    detected: &[DetectedEcosystem],
    head_blobs: &BTreeMap<PathBuf, String>,
    extra_paths: &[PathBuf],
) -> Result<HashMap<String, Vec<u8>>, GroveError> {
    let mut ordered_oids: Vec<Vec<&str>> = Vec::with_capacity(detected.len());
    let mut unique_oids: BTreeSet<&str> = BTreeSet::new();

    for target in detected {
        let mut target_oids = Vec::new();
        for rel in collect_ecosystem_manifest_paths(target, extra_paths) {
            if let Some(oid) = head_blobs.get(&rel) {
                target_oids.push(oid.as_str());
                unique_oids.insert(oid.as_str());
            }
        }
        ordered_oids.push(target_oids);
    }

    if unique_oids.is_empty() {
        return Ok(HashMap::new());
    }

    let mut check_stdin = Vec::with_capacity(unique_oids.len() * 41);
    for oid in &unique_oids {
        check_stdin.extend_from_slice(oid.as_bytes());
        check_stdin.push(b'\n');
    }

    let check_out = git.run_with_stdin(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("--batch-check=%(objectname) %(objectsize)"),
        ],
        &check_stdin,
    )?;
    if !check_out.status.success() {
        return Ok(HashMap::new());
    }

    let mut sizes: HashMap<String, u64> = HashMap::with_capacity(unique_oids.len());
    for line in check_out.stdout_lossy().lines() {
        let Some((oid, size_str)) = line.split_once(' ') else {
            continue;
        };
        if let Ok(size) = size_str.parse::<u64>() {
            sizes.insert(oid.to_string(), size);
        }
    }

    // Select only OIDs that fit within the deterministic MAX_HASH_FILES / MAX_HASH_BYTES budget.
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut oids_to_fetch: BTreeSet<&str> = BTreeSet::new();
    for target_oids in &ordered_oids {
        for &oid in target_oids {
            if total_files >= MAX_HASH_FILES || total_bytes >= MAX_HASH_BYTES {
                break;
            }
            let Some(&size) = sizes.get(oid) else {
                continue;
            };
            if size > MAX_HASH_BYTES.saturating_sub(total_bytes) {
                continue;
            }
            total_files += 1;
            total_bytes = total_bytes.saturating_add(size);
            oids_to_fetch.insert(oid);
        }
    }

    if oids_to_fetch.is_empty() {
        return Ok(HashMap::new());
    }

    let mut fetch_stdin = Vec::with_capacity(oids_to_fetch.len() * 41);
    for oid in &oids_to_fetch {
        fetch_stdin.extend_from_slice(oid.as_bytes());
        fetch_stdin.push(b'\n');
    }

    let batch_out = git.run_with_stdin(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("--batch"),
        ],
        &fetch_stdin,
    )?;
    if !batch_out.status.success() {
        return Ok(HashMap::new());
    }

    let mut blobs = HashMap::with_capacity(oids_to_fetch.len());
    let stdout = &batch_out.stdout;
    let mut pos = 0;
    while pos < stdout.len() {
        let Some(nl_rel) = stdout[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = std::str::from_utf8(&stdout[pos..pos + nl_rel]).unwrap_or("");
        pos += nl_rel + 1;
        let mut parts = header.split_whitespace();
        let (Some(oid), Some(obj_type), Some(size_str)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(size) = size_str.parse::<usize>() else {
            break;
        };
        if pos + size > stdout.len() {
            break;
        }
        if obj_type == "blob" {
            blobs.insert(oid.to_string(), stdout[pos..pos + size].to_vec());
        }
        pos += size;
        if stdout.get(pos) == Some(&b'\n') {
            pos += 1;
        }
    }

    Ok(blobs)
}

enum ManifestReadOutcome<'a> {
    Missing,
    Bytes(Cow<'a, [u8]>),
    Omitted,
}

fn is_incomplete_ecosystem_hash(hash: &str) -> bool {
    hash.starts_with(INCOMPLETE_HASH_PREFIX)
}

fn hash_single_ecosystem_paths<'a>(
    key: &str,
    effective_root_key: Option<&str>,
    paths: &BTreeSet<PathBuf>,
    total_files: &mut usize,
    total_bytes: &mut u64,
    read_capped_file: &mut impl FnMut(&Path, u64) -> ManifestReadOutcome<'a>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"grove-eco-v1\0");
    hasher.update(key.as_bytes());
    hasher.update(b"\0");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"/");
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"\0");
    if let Some(root_key) = effective_root_key {
        hasher.update(b"effective-npm-root\0");
        hasher.update(root_key.as_bytes());
        hasher.update(b"\0");
    }

    let mut incomplete = false;

    for rel in paths {
        if *total_files >= MAX_HASH_FILES || *total_bytes >= MAX_HASH_BYTES {
            match read_capped_file(rel, 0) {
                ManifestReadOutcome::Missing => continue,
                ManifestReadOutcome::Bytes(_) | ManifestReadOutcome::Omitted => {
                    incomplete = true;
                    break;
                }
            }
        }
        let remaining = MAX_HASH_BYTES.saturating_sub(*total_bytes);
        let raw_bytes = match read_capped_file(rel, remaining) {
            ManifestReadOutcome::Missing => continue,
            ManifestReadOutcome::Omitted => {
                incomplete = true;
                continue;
            }
            ManifestReadOutcome::Bytes(bytes) => bytes,
        };
        *total_files += 1;
        *total_bytes = total_bytes.saturating_add(raw_bytes.len() as u64);

        let effective_bytes = if rel.file_name() == Some(OsStr::new(".npmrc")) {
            Cow::Owned(strip_npmrc_auth_lines(&raw_bytes))
        } else {
            raw_bytes
        };

        hasher.update(rel.as_os_str().as_bytes());
        hasher.update(b"\0");
        hasher.update((effective_bytes.len() as u64).to_le_bytes());
        hasher.update(effective_bytes.as_ref());
        hasher.update(b"\0");
    }

    let digest = digest_to_hex(hasher.finalize());
    if incomplete {
        format!("{INCOMPLETE_HASH_PREFIX}{digest}")
    } else {
        digest
    }
}

fn hash_detected_ecosystems<'a>(
    detected: &[DetectedEcosystem],
    extra_paths: &[PathBuf],
    mut read_capped_file: impl FnMut(&Path, u64) -> ManifestReadOutcome<'a>,
) -> BTreeMap<String, String> {
    let mut ecosystem_hashes = BTreeMap::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for target in detected {
        let paths = collect_ecosystem_manifest_paths(target, extra_paths);
        let final_hash = hash_single_ecosystem_paths(
            &target.key(),
            None,
            &paths,
            &mut total_files,
            &mut total_bytes,
            &mut read_capped_file,
        );
        ecosystem_hashes.insert(target.key(), final_hash);
    }

    ecosystem_hashes
}

fn compute_npm_ecosystem_hash(
    wt_root: &SafeRoot,
    target: &DetectedEcosystem,
    effective_dir_rel: &Path,
    tracked_extras: &[PathBuf],
) -> String {
    let mut paths = collect_ecosystem_manifest_paths(target, tracked_extras);
    let promoted_root_key = if effective_dir_rel != target.dir_rel {
        let root_dir_key = if effective_dir_rel.as_os_str().is_empty() {
            ".".to_string()
        } else {
            effective_dir_rel.to_string_lossy().into_owned()
        };
        let root_target = DetectedEcosystem {
            dir_key: root_dir_key.clone(),
            dir_rel: effective_dir_rel.to_path_buf(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        paths.extend(collect_ecosystem_manifest_paths(
            &root_target,
            tracked_extras,
        ));
        Some(root_dir_key)
    } else {
        None
    };

    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut read_file = |rel: &Path, remaining: u64| {
        let meta = match wt_root.lstat(rel) {
            Ok(Some(m)) => m,
            Ok(None) => return ManifestReadOutcome::Missing,
            Err(_) => return ManifestReadOutcome::Omitted,
        };
        if meta.is_dir || meta.is_symlink {
            return ManifestReadOutcome::Missing;
        }
        if meta.size > remaining {
            return ManifestReadOutcome::Omitted;
        }
        match wt_root.read_capped(rel, remaining) {
            Ok(bytes) => ManifestReadOutcome::Bytes(Cow::Owned(bytes)),
            Err(_) => ManifestReadOutcome::Omitted,
        }
    };

    hash_single_ecosystem_paths(
        &target.key(),
        promoted_root_key.as_deref(),
        &paths,
        &mut total_files,
        &mut total_bytes,
        &mut read_file,
    )
}

fn compute_single_ecosystem_hash(
    wt_root: &SafeRoot,
    target: &DetectedEcosystem,
    tracked_extras: &[PathBuf],
) -> String {
    let paths = collect_ecosystem_manifest_paths(target, tracked_extras);
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut read_file = |rel: &Path, remaining: u64| {
        let meta = match wt_root.lstat(rel) {
            Ok(Some(m)) => m,
            Ok(None) => return ManifestReadOutcome::Missing,
            Err(_) => return ManifestReadOutcome::Omitted,
        };
        if meta.is_dir || meta.is_symlink {
            return ManifestReadOutcome::Missing;
        }
        if meta.size > remaining {
            return ManifestReadOutcome::Omitted;
        }
        match wt_root.read_capped(rel, remaining) {
            Ok(bytes) => ManifestReadOutcome::Bytes(Cow::Owned(bytes)),
            Err(_) => ManifestReadOutcome::Omitted,
        }
    };
    hash_single_ecosystem_paths(
        &target.key(),
        None,
        &paths,
        &mut total_files,
        &mut total_bytes,
        &mut read_file,
    )
}

fn is_manifest_extra_path(p: &Path) -> bool {
    let is_pkg_json = p.file_name() == Some(OsStr::new("package.json"));
    let is_patch = p.starts_with("patches/");
    let is_prisma = p
        .parent()
        .and_then(|par| par.file_name())
        .is_some_and(|n| n == OsStr::new("prisma"))
        && p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("schema") && n.ends_with(".prisma"));
    is_pkg_json || is_patch || is_prisma
}

fn collect_ecosystem_manifest_paths(
    target: &DetectedEcosystem,
    tracked_extras: &[PathBuf],
) -> BTreeSet<PathBuf> {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for pin in STATIC_PIN_FILES {
        files.insert(PathBuf::from(pin));
        if !target.dir_rel.as_os_str().is_empty() {
            files.insert(join_rel(&target.dir_rel, pin));
        }
    }

    match target.ecosystem {
        Ecosystem::Js => {
            for name in [
                "pnpm-lock.yaml",
                "bun.lock",
                "bun.lockb",
                "yarn.lock",
                "package-lock.json",
                "npm-shrinkwrap.json",
                "package.json",
                "pnpm-workspace.yaml",
                "turbo.json",
                "nx.json",
                "lerna.json",
                ".npmrc",
                ".yarnrc",
                ".yarnrc.yml",
                ".yarnrc.yaml",
                ".pnpmfile.cjs",
                "bunfig.toml",
            ] {
                files.insert(join_rel(&target.dir_rel, name));
            }
            for extra in tracked_extras {
                if target.dir_rel.as_os_str().is_empty() || extra.starts_with(&target.dir_rel) {
                    files.insert(extra.clone());
                }
            }
        }
        Ecosystem::Python => {
            for name in ["uv.lock", "pyproject.toml", "uv.toml", "requirements.txt"] {
                files.insert(join_rel(&target.dir_rel, name));
            }
        }
        Ecosystem::Ruby => {
            for name in ["Gemfile.lock", "Gemfile", ".bundle/config"] {
                files.insert(join_rel(&target.dir_rel, name));
            }
        }
    }

    files
}

fn compute_manifest_hash_from_ecosystems(ecosystem_hashes: &BTreeMap<String, String>) -> String {
    let mut manifest_hasher = Sha256::new();
    for (k, v) in ecosystem_hashes {
        manifest_hasher.update(k.as_bytes());
        manifest_hasher.update(b"=");
        manifest_hasher.update(v.as_bytes());
        manifest_hasher.update(b"\n");
    }
    digest_to_hex(manifest_hasher.finalize())
}

/// Computes per-`<dir>:<ecosystem>` hashes and overall `manifest_hash` under the pre-trust
/// cap (`<= 512` files / `<= 32 MiB`, §6.3).
pub fn compute_worktree_hashes(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    hydrate_dirs: &[String],
) -> Result<WorktreeHashes, GroveError> {
    let grove_toml_bytes = git_show_optional(git, gitdir, worktree_path, "HEAD:.grove.toml")?;
    let worktreeinclude_bytes =
        git_show_optional(git, gitdir, worktree_path, "HEAD:.worktreeinclude")?;

    let wt_root = SafeRoot::open(worktree_path)?;
    let detected = detect_ecosystems_in_dirs(&wt_root, hydrate_dirs)?;
    let tracked_extras = list_tracked_manifest_extras(git, worktree_path)?;

    let ecosystem_hashes =
        hash_detected_ecosystems(&detected, &tracked_extras, |rel, remaining| {
            let meta = match wt_root.lstat(rel) {
                Ok(Some(m)) => m,
                Ok(None) => return ManifestReadOutcome::Missing,
                Err(_) => return ManifestReadOutcome::Omitted,
            };
            if meta.is_dir || meta.is_symlink {
                return ManifestReadOutcome::Missing;
            }
            if meta.size > remaining {
                return ManifestReadOutcome::Omitted;
            }
            match wt_root.read_capped(rel, remaining) {
                Ok(bytes) => ManifestReadOutcome::Bytes(Cow::Owned(bytes)),
                Err(_) => ManifestReadOutcome::Omitted,
            }
        });
    let manifest_hash = compute_manifest_hash_from_ecosystems(&ecosystem_hashes);

    Ok(WorktreeHashes {
        ecosystem_hashes,
        manifest_hash,
        grove_toml_hash: grove_toml_bytes.as_deref().map(sha256_hex),
        worktreeinclude_hash: worktreeinclude_bytes.as_deref().map(sha256_hex),
    })
}

/// Computes a deterministic hash of `[ports]` configuration so port edits are tracked
/// independently from `ecosystem_hashes` (§6.3).
pub fn compute_ports_config_hash(ports: &PortsConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"grove-ports-v1\0");
    hasher.update(ports.base_stride.to_le_bytes());
    for (k, v) in &ports.vars {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.to_le_bytes());
        hasher.update(b"\0");
    }
    hasher.update(b"\x01");
    for (file, entries) in &ports.files {
        hasher.update(file.as_bytes());
        hasher.update(b"\0");
        for (k, v) in entries {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update(b"\0");
        }
        hasher.update(b"\x02");
    }
    digest_to_hex(hasher.finalize())
}

fn list_tracked_manifest_extras(git: &GitRunner, wt: &Path) -> Result<Vec<PathBuf>, GroveError> {
    let out = git.run_strs(GitMode::PreTrust, wt, &["ls-files", "-z"])?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mut extras = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let p = Path::new(OsStr::from_bytes(raw));
        if is_manifest_extra_path(p) {
            extras.push(p.to_path_buf());
        }
    }
    Ok(extras)
}

fn strip_npmrc_auth_lines(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let lower = String::from_utf8_lossy(line).to_ascii_lowercase();
        let trimmed = lower.trim();
        if trimmed.contains(":_authtoken")
            || trimmed.contains(":_auth")
            || trimmed.contains(":_password")
            || trimmed.starts_with("_auth")
        {
            continue;
        }
        out.extend_from_slice(line);
    }
    out
}

fn git_show_optional(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    spec: &str,
) -> Result<Option<Vec<u8>>, GroveError> {
    let size_out = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("-s"),
            OsStr::new(spec),
        ],
    )?;
    if !size_out.status.success() {
        return Ok(None);
    }
    let size_str = size_out.stdout_lossy();
    let size = size_str.trim().parse::<u64>().map_err(|err| {
        GroveError::Operational(format!(
            "failed to parse size of committed config blob '{spec}': {err}"
        ))
    })?;
    if size > MAX_CONFIG_BLOB_BYTES {
        return Err(GroveError::SafetyRefusal(format!(
            "committed config blob '{spec}' exceeds maximum size ({size} bytes)"
        )));
    }

    let out = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("show"),
            OsStr::new(spec),
        ],
    )?;
    if out.status.success() {
        if out.stdout.len() as u64 > MAX_CONFIG_BLOB_BYTES {
            return Err(GroveError::SafetyRefusal(format!(
                "committed config blob '{spec}' exceeds maximum size ({} bytes)",
                out.stdout.len()
            )));
        }
        Ok(Some(out.stdout))
    } else {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Crash-Safe `npm ci` Backup & Surviving-Installer Recovery (§5.2, §6.3)
// ---------------------------------------------------------------------------

/// Runs at the beginning of `worktree.lock` to terminate any verified surviving
/// installer process group from `grove-active-install.json` and commit/restore
/// any interrupted `grove-npm-backup.json` journal (§6.3).
pub fn recover_crashed_install(
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<Vec<String>, GroveError> {
    let mut notes = Vec::new();

    // 0. If the separate pre-spawn sentinel file is still present, a previous installer either
    //    crashed before recording its PGID or encountered an ambiguous post-spawn journal write
    //    failure (such as a post-rename directory `fsync` error that replaced
    //    `grove-active-install.json` with `pre_spawn: false` without helper identities).
    //    Always fail closed and retain backups/journals until manually verified and cleared.
    let pre_spawn_sentinel_path = gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL);
    match fs::symlink_metadata(&pre_spawn_sentinel_path) {
        Ok(_) => {
            let fixed_lock_path = gitdir.join(INSTALL_GROUP_LOCK_NAME);
            return match probe_install_group_lock(&fixed_lock_path)? {
                InstallGroupLockState::Held => Err(GroveError::Operational(format!(
                    "previous installer crashed or failed to record its PGID after spawning (sentinel {}) and installer lock {} is still held; retaining active-install and backup journals; wait for the installer to exit or verify no installer processes remain, then remove {} and grove-active-install.json before re-running `grove hydrate` (manual recovery required)",
                    pre_spawn_sentinel_path.display(),
                    fixed_lock_path.display(),
                    pre_spawn_sentinel_path.display(),
                ))),
                InstallGroupLockState::Uninspectable => Err(GroveError::Operational(format!(
                    "previous installer crashed or failed to record its PGID after spawning (sentinel {}) and cannot inspect installer lock {}; retaining active-install and backup journals; verify no installer processes remain, then remove {} and grove-active-install.json before re-running `grove hydrate` (manual recovery required)",
                    pre_spawn_sentinel_path.display(),
                    fixed_lock_path.display(),
                    pre_spawn_sentinel_path.display(),
                ))),
                InstallGroupLockState::NotHeld => Err(GroveError::Operational(format!(
                    "previous installer crashed or failed to record its PGID after spawning (sentinel {}); group termination cannot be proven from the lock alone; retaining active-install and backup journals; verify no installer processes remain, then remove {} and grove-active-install.json before re-running `grove hydrate` (manual recovery required)",
                    pre_spawn_sentinel_path.display(),
                    pre_spawn_sentinel_path.display(),
                ))),
            };
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GroveError::Operational(format!(
                "cannot inspect pre-spawn sentinel {} during recovery ({err}); retaining active-install and backup journals",
                pre_spawn_sentinel_path.display(),
            )));
        }
    }

    // 1. Verify/terminate surviving installer processes recorded in `grove-active-install.json`
    //    BEFORE touching `grove-npm-backup.json`.
    let active_path = gitdir.join("grove-active-install.json");
    match fs::symlink_metadata(&active_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(GroveError::Operational(format!(
                    "invalid active-install record {} during recovery (expected regular file); refusing recovery and retaining backup",
                    active_path.display(),
                )));
            }
            let active: ActiveInstallRecord = read_json(&active_path)?;
            recover_active_install_record(gitdir, &active_path, active, &mut notes)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GroveError::Operational(format!(
                "cannot inspect active-install record {} during recovery ({err}); retaining active-install and backup journals",
                active_path.display(),
            )));
        }
    }

    // 1b. Always probe the fixed `<gitdir>/grove-install-group.lock` path BEFORE touching
    //     `grove-npm-backup.json`, even when `grove-active-install.json` is absent (for example,
    //     if Grove crashed or failed to write the active record after spawning the installer).
    let fixed_lock_path = gitdir.join(INSTALL_GROUP_LOCK_NAME);
    match probe_install_group_lock(&fixed_lock_path)? {
        InstallGroupLockState::Held => {
            return Err(GroveError::Operational(format!(
                "installer lock {} is still held during recovery; retaining backup for recovery",
                fixed_lock_path.display()
            )));
        }
        InstallGroupLockState::Uninspectable => {
            return Err(GroveError::Operational(format!(
                "cannot inspect installer lock {} during recovery; retaining backup for recovery",
                fixed_lock_path.display()
            )));
        }
        InstallGroupLockState::NotHeld => {
            if fs::symlink_metadata(&fixed_lock_path).is_ok() {
                let _ = fs::remove_file(&fixed_lock_path);
            }
        }
    }

    // The installer is provably gone, so an index lock that a crashed Grove left behind no longer
    // pins anything. Removed earlier, it would unpin the checkout of an installer that outlived Grove.
    notes.extend(remove_stale_index_lock_hold(gitdir));

    // 2. Recover any interrupted `grove-npm-backup.json` journal.
    let journal_path = gitdir.join("grove-npm-backup.json");
    match fs::symlink_metadata(&journal_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(GroveError::Operational(format!(
                    "invalid npm backup journal {} during recovery (expected regular file); refusing recovery and retaining backup",
                    journal_path.display(),
                )));
            }
            let journal: NpmBackupJournal = read_json(&journal_path)?;
            let wt_parent = worktree_path.parent().ok_or_else(|| {
                GroveError::Operational(format!(
                    "worktree {} has no parent directory for npm backup recovery",
                    worktree_path.display()
                ))
            })?;
            let backup_dir_path = PathBuf::from(&journal.backup_dir);
            let backup_name = validate_sibling_backup_dir(wt_parent, &backup_dir_path)?;

            match journal.phase {
                NpmBackupPhase::Committing => {
                    invalidate_marker_hashes_for_committed_npm_backup(
                        gitdir,
                        &journal.entries,
                        &HashSet::new(),
                    )?;
                    remove_backup_dir_if_present(wt_parent, &backup_name)?;
                    let _ = fs::remove_file(&journal_path);
                    notes.push("cleaned up committed npm backup directory".to_string());
                }
                NpmBackupPhase::BackingUp | NpmBackupPhase::Installing => {
                    restore_npm_backup_entries(worktree_path, &backup_dir_path, &journal.entries)?;
                    remove_backup_dir_if_present(wt_parent, &backup_name)?;
                    let _ = fs::remove_file(&journal_path);
                    notes.push(
                        "restored pre-existing node_modules from interrupted npm ci backup"
                            .to_string(),
                    );
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(GroveError::Operational(format!(
                "cannot inspect npm backup journal {} during recovery ({err}); retaining backup for recovery",
                journal_path.display(),
            )));
        }
    }

    Ok(notes)
}

struct RecoveryProcessOps<'a> {
    lookup: &'a mut dyn FnMut(u32) -> ProcessLookup,
    pgid_alive: &'a mut dyn FnMut(u32) -> bool,
    list_group: &'a mut dyn FnMut(u32) -> Option<Vec<SurvivingProcess>>,
    check_env_token: &'a mut dyn FnMut(u32, &str) -> EnvTokenCheck,
    terminate_group: &'a mut dyn FnMut(u32, &[SurvivingProcess]),
    terminate_pid: &'a mut dyn FnMut(u32, &str),
}

fn recover_active_install_record(
    gitdir: &Path,
    active_path: &Path,
    active: ActiveInstallRecord,
    notes: &mut Vec<String>,
) -> Result<(), GroveError> {
    let mut lookup = lookup_process_identity;
    let mut pgid_alive = pgid_is_alive;
    let mut list_group = list_live_process_group_members;
    let mut check_env_token = check_process_env_token;
    let mut terminate_group = |pgid: u32, verified: &[SurvivingProcess]| {
        terminate_process_group(pgid, None, verified);
    };
    let mut terminate_pid = terminate_verified_pid;
    let mut ops = RecoveryProcessOps {
        lookup: &mut lookup,
        pgid_alive: &mut pgid_alive,
        list_group: &mut list_group,
        check_env_token: &mut check_env_token,
        terminate_group: &mut terminate_group,
        terminate_pid: &mut terminate_pid,
    };
    recover_active_install_record_with(gitdir, active_path, active, notes, &mut ops)
}

fn recover_active_install_record_with(
    gitdir: &Path,
    active_path: &Path,
    mut active: ActiveInstallRecord,
    notes: &mut Vec<String>,
    ops: &mut RecoveryProcessOps<'_>,
) -> Result<(), GroveError> {
    let pgid = active.pgid;

    let lock_path = match active.lock_file.as_deref() {
        Some(name) => {
            if name != INSTALL_GROUP_LOCK_NAME {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing unexpected active-install lock_file '{name}'"
                )));
            }
            Some(gitdir.join(name))
        }
        None => None,
    };

    // If `pre_spawn` is still set, an installer was spawned (or Grove crashed / failed to
    // update the journal right after spawn) without durably recording its PGID/member
    // identities. A surviving helper may have closed its inherited lock FD, so a free
    // lock does NOT prove group termination: probe the lock first and fail closed either
    // way, retaining both `grove-active-install.json` and `grove-npm-backup.json`.
    if active.pre_spawn {
        let lock_to_probe = lock_path
            .as_deref()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| gitdir.join(INSTALL_GROUP_LOCK_NAME));
        return match probe_install_group_lock(&lock_to_probe)? {
            InstallGroupLockState::Held => Err(GroveError::Operational(format!(
                "previous installer crashed or failed to record its PGID after spawning and installer lock {} is still held; retaining active-install and backup journals; manual verification and cleanup is required before restoring node_modules",
                lock_to_probe.display()
            ))),
            InstallGroupLockState::Uninspectable => Err(GroveError::Operational(format!(
                "previous installer crashed or failed to record its PGID after spawning and cannot inspect installer lock {}; retaining active-install and backup journals; manual verification and cleanup is required before restoring node_modules",
                lock_to_probe.display()
            ))),
            InstallGroupLockState::NotHeld => Err(GroveError::Operational(format!(
                "previous installer crashed or failed to record its PGID after spawning ({}); group termination cannot be proven from the lock alone; retaining active-install and backup journals; verify no installer processes remain, then remove {} before re-running `grove hydrate` (manual verification and cleanup required before restoring node_modules)",
                active_path.display(),
                active_path.display()
            ))),
        };
    }

    // 1. Scan 1 (before termination): check whether the recorded leader PID is still present
    //    with matching identity and PGID, distinguishing `Uninspectable` from confirmed exit.
    let leader_lookup = if pgid > 1 {
        (ops.lookup)(pgid)
    } else {
        ProcessLookup::NotActive
    };
    let leader_matches_pgid = !active.started_at_os.is_empty()
        && matches!(
            &leader_lookup,
            ProcessLookup::Found(id) if id.started_at_os == active.started_at_os && id.pgid == pgid
        );
    let leader_live_in_pgid = !active.started_at_os.is_empty()
        && matches!(
            &leader_lookup,
            ProcessLookup::Found(id)
                if !id.is_zombie && id.started_at_os == active.started_at_os && id.pgid == pgid
        );
    let leader_pid_reused = !active.started_at_os.is_empty()
        && matches!(
            &leader_lookup,
            ProcessLookup::Found(id) if id.started_at_os != active.started_at_os
        );

    // 2. Scan 1 for recorded surviving helper members: distinguish inspection failures from
    //    confirmed exit, zombie state, or PID reuse. Never signal uninspectable processes.
    let mut verified_live_members: Vec<(SurvivingProcess, ProcessIdentity)> = Vec::new();
    let mut scan1_uninspectable_members: Vec<SurvivingProcess> = Vec::new();
    for member in &active.surviving_members {
        if member.started_at_os.is_empty() {
            continue;
        }
        match (ops.lookup)(member.pid) {
            ProcessLookup::Found(actual) => {
                if !actual.is_zombie && actual.started_at_os == member.started_at_os {
                    verified_live_members.push((member.clone(), actual));
                }
            }
            ProcessLookup::NotActive => {}
            ProcessLookup::Uninspectable => {
                scan1_uninspectable_members.push(member.clone());
            }
        }
    }

    // Collect verified live members currently belonging to `pgid` to bind both SIGTERM and SIGKILL.
    let mut verified_group_identities: Vec<SurvivingProcess> = Vec::new();
    if leader_live_in_pgid {
        verified_group_identities.push(SurvivingProcess {
            pid: pgid,
            started_at_os: active.started_at_os.clone(),
        });
    }
    for (member, actual) in &verified_live_members {
        if actual.pgid == pgid {
            merge_surviving_members(&mut verified_group_identities, std::slice::from_ref(member));
        }
    }
    // While our leader or a verified helper is confirmed in `pgid`, snapshot any sibling live
    // members in `pgid` so termination and post-termination verification stay tied to the same
    // group even if the leader exits first.
    //
    // If Grove crashed after the leader exited and was reaped BEFORE `surviving_members` was
    // written, neither the leader nor any recorded helper is verified yet. In that case, verify
    // uncovered live members in `pgid` via the per-install `GROVE_ACTIVE_INSTALL_TOKEN` inherited
    // from birth (never adopting or signaling non-matching/uninspectable processes).
    let mut token_verified_members: Vec<SurvivingProcess> = Vec::new();
    if !verified_group_identities.is_empty() || leader_matches_pgid {
        if let Some(members) = (ops.list_group)(pgid) {
            let scan_tied_to_ours =
                scan_contains_verified_member(&members, &verified_group_identities)
                    || (leader_matches_pgid
                        && matches!(
                            (ops.lookup)(pgid),
                            ProcessLookup::Found(id)
                                if id.started_at_os == active.started_at_os && id.pgid == pgid
                        ));
            if scan_tied_to_ours {
                merge_surviving_members(&mut verified_group_identities, &members);
            }
        }
    } else if !leader_pid_reused && pgid > 1 {
        if let Some(token) = active.install_token.as_deref().filter(|t| !t.is_empty()) {
            if (ops.pgid_alive)(pgid) {
                if let Some(members) = (ops.list_group)(pgid) {
                    for member in &members {
                        if member.started_at_os.is_empty()
                            || !process_started_at_or_after(
                                &member.started_at_os,
                                &active.started_at_os,
                            )
                        {
                            continue;
                        }
                        match (ops.check_env_token)(member.pid, token) {
                            EnvTokenCheck::Matched => {
                                // Re-verify process identity after inspecting env to guard against
                                // PID-reuse TOCTOU before adopting into `verified_group_identities`.
                                if matches!(
                                    (ops.lookup)(member.pid),
                                    ProcessLookup::Found(actual)
                                        if !actual.is_zombie
                                            && actual.started_at_os == member.started_at_os
                                            && actual.pgid == pgid
                                ) {
                                    merge_surviving_members(
                                        &mut token_verified_members,
                                        std::slice::from_ref(member),
                                    );
                                }
                            }
                            EnvTokenCheck::NotMatched | EnvTokenCheck::Uninspectable => {}
                        }
                    }
                    if !token_verified_members.is_empty() {
                        merge_surviving_members(
                            &mut verified_group_identities,
                            &token_verified_members,
                        );
                        if scan_contains_verified_member(&members, &verified_group_identities) {
                            merge_surviving_members(&mut verified_group_identities, &members);
                        }
                    }
                }
            }
        }
    }
    let group_verified_ours = !verified_group_identities.is_empty();

    // 3. Terminate ONLY verified processes / process groups (never signal an unverified PGID
    //    or an uninspectable PID).
    if !verified_group_identities.is_empty() {
        (ops.terminate_group)(pgid, &verified_group_identities);
    }
    for (member, actual) in &verified_live_members {
        if actual.pgid != pgid {
            (ops.terminate_pid)(member.pid, &member.started_at_os);
        }
    }

    // 4. Scan 2 (after termination): re-verify leader and every recorded helper, retaining any
    //    still-live verified helper OR any `Uninspectable` helper so rollback is deferred.
    let post_leader_lookup = if pgid > 1 {
        (ops.lookup)(pgid)
    } else {
        ProcessLookup::NotActive
    };
    let post_leader_uninspectable = matches!(post_leader_lookup, ProcessLookup::Uninspectable);
    let post_leader_pid_reused = !active.started_at_os.is_empty()
        && matches!(
            &post_leader_lookup,
            ProcessLookup::Found(id) if id.started_at_os != active.started_at_os
        );
    let post_leader_matches_live_in_pgid = !active.started_at_os.is_empty()
        && matches!(
            &post_leader_lookup,
            ProcessLookup::Found(id)
                if !id.is_zombie && id.started_at_os == active.started_at_os && id.pgid == pgid
        );

    let mut retained_members: Vec<SurvivingProcess> = Vec::new();
    let mut verified_post_live_in_pgid: Vec<SurvivingProcess> = Vec::new();
    let mut inspection_uncertain = post_leader_uninspectable;

    let mut members_to_recheck = active.surviving_members.clone();
    merge_surviving_members(&mut members_to_recheck, &token_verified_members);
    for member in &members_to_recheck {
        if member.started_at_os.is_empty() {
            continue;
        }
        match (ops.lookup)(member.pid) {
            ProcessLookup::Found(actual) => {
                if !actual.is_zombie && actual.started_at_os == member.started_at_os {
                    merge_surviving_members(&mut retained_members, std::slice::from_ref(member));
                    if actual.pgid == pgid {
                        merge_surviving_members(
                            &mut verified_post_live_in_pgid,
                            std::slice::from_ref(member),
                        );
                    }
                }
            }
            ProcessLookup::NotActive => {}
            ProcessLookup::Uninspectable => {
                merge_surviving_members(&mut retained_members, std::slice::from_ref(member));
                inspection_uncertain = true;
            }
        }
    }
    let _ = &scan1_uninspectable_members;

    let mut known_group_identities = verified_group_identities.clone();
    if post_leader_matches_live_in_pgid {
        merge_surviving_members(
            &mut known_group_identities,
            &[SurvivingProcess {
                pid: pgid,
                started_at_os: active.started_at_os.clone(),
            }],
        );
    }
    merge_surviving_members(&mut known_group_identities, &verified_post_live_in_pgid);

    let pgid_members_scan = if pgid > 1 && (ops.pgid_alive)(pgid) {
        (ops.list_group)(pgid)
    } else {
        Some(Vec::new())
    };
    let pgid_alive = match &pgid_members_scan {
        Some(members) => !members.is_empty(),
        None => true,
    };

    // Probe inherited advisory flock (`grove-install-group.lock`) when recorded.
    // When we just terminated our verified group, allow a brief settle window for the kernel
    // to finish closing the exiting process's file descriptors.
    let lock_state = match lock_path.as_deref() {
        Some(lp) => {
            let mut state = probe_install_group_lock(lp)?;
            if group_verified_ours && state == InstallGroupLockState::Held {
                let wait_end = Instant::now() + Duration::from_millis(50);
                while state == InstallGroupLockState::Held && Instant::now() < wait_end {
                    std::thread::sleep(Duration::from_millis(10));
                    state = probe_install_group_lock(lp)?;
                }
            }
            state
        }
        None => InstallGroupLockState::NotHeld,
    };
    let lock_blocks_recovery = matches!(
        lock_state,
        InstallGroupLockState::Held | InstallGroupLockState::Uninspectable
    );

    if pgid_alive {
        // Only adopt newly observed members from `pgid_members_scan` when THAT SAME fresh scan
        // ALSO contains at least one previously verified identity proving `pgid` is still our
        // original installer group (never adopt a replacement group's members into the journal).
        let fresh_scan_verified_ours = pgid_members_scan
            .as_ref()
            .is_some_and(|members| scan_contains_verified_member(members, &known_group_identities));

        if fresh_scan_verified_ours {
            let mut refreshed = retained_members;
            if let Some(members) = pgid_members_scan {
                merge_surviving_members(&mut refreshed, &members);
            }
            refreshed.sort_by_key(|p| p.pid);
            active.helpers_survived = true;
            active.surviving_members = refreshed;
            let write_note = match write_json_atomic(active_path, &active, 0o600) {
                Ok(()) => String::new(),
                Err(err) => {
                    format!("; additionally failed to update active-install journal ({err})")
                }
            };
            return Err(GroveError::Operational(format!(
                "surviving installer process group {pgid} did not terminate during recovery; retaining active-install and backup journals{write_note}"
            )));
        }
    }

    if !retained_members.is_empty() {
        retained_members.sort_by_key(|p| p.pid);
        active.helpers_survived = true;
        active.surviving_members = retained_members;
        let write_note = match write_json_atomic(active_path, &active, 0o600) {
            Ok(()) => String::new(),
            Err(err) => format!("; additionally failed to update active-install journal ({err})"),
        };
        let detail = if inspection_uncertain {
            format!(
                "cannot inspect recorded surviving installer helper process(es) for group {pgid} during recovery; retaining active-install and backup journals{write_note}"
            )
        } else {
            format!(
                "surviving installer helper process(es) for group {pgid} did not terminate during recovery; retaining active-install and backup journals{write_note}"
            )
        };
        return Err(GroveError::Operational(detail));
    }

    if inspection_uncertain {
        return Err(GroveError::Operational(format!(
            "cannot inspect installer process identity for group {pgid} during recovery; retaining active-install and backup journals"
        )));
    }

    if lock_blocks_recovery {
        let lock_display = lock_path
            .as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| INSTALL_GROUP_LOCK_NAME.to_string());
        let detail = match lock_state {
            InstallGroupLockState::Held => format!(
                "installer process group lock {lock_display} for group {pgid} is still held during recovery; retaining active-install and backup journals"
            ),
            InstallGroupLockState::Uninspectable => format!(
                "cannot inspect installer process group lock {lock_display} for group {pgid} during recovery; retaining active-install and backup journals"
            ),
            InstallGroupLockState::NotHeld => unreachable!(),
        };
        return Err(GroveError::Operational(detail));
    }

    // 5. No verified leader or recorded member is alive and the inherited lock is not held;
    //    confirm the original process group is gone before allowing journal removal or npm
    //    backup rollback.
    if pgid_alive {
        // Under POSIX (Linux & macOS), PID `pgid` cannot be reallocated to a new process while any
        // member still belongs to process group `pgid`. For a normal (non-`helpers_survived`)
        // active-install journal with no held install-group lock, a different process now occupying
        // PID `pgid` shows no process remains in the original process group (detached descendants
        // that both changed session/PGID and closed extra FDs cannot be observed via POSIX PGID
        // + inherited-flock checks). Never signal `-pgid`.
        if (leader_pid_reused || post_leader_pid_reused) && !active.helpers_survived {
            let _ = fs::remove_file(active_path);
            if let Some(ref lp) = lock_path {
                let _ = fs::remove_file(lp);
            }
            return Ok(());
        }
        return Err(GroveError::Operational(format!(
            "cannot verify surviving installer process group {pgid} has exited (group still active without a verifiable member identity); retaining active-install and backup journals without signaling"
        )));
    }

    // 6. Original process group is gone (`ESRCH`), inherited lock is not held, and all recorded
    //    verified members exited. (POSIX limitation: detached descendants that both moved to a
    //    new session/PGID and closed extra FDs are not visible to PGID or inherited-flock checks.)
    if group_verified_ours || !verified_live_members.is_empty() {
        notes.push(format!(
            "terminated surviving installer process group {pgid}"
        ));
    } else if active.helpers_survived {
        notes.push(format!(
            "verified surviving installer process group {pgid} has exited"
        ));
    }
    let _ = fs::remove_file(active_path);
    if let Some(ref lp) = lock_path {
        let _ = fs::remove_file(lp);
    }
    Ok(())
}

fn js_node_modules_rel_for_ecosystem_key(eco_key: &str) -> Option<String> {
    let dir_key = eco_key.strip_suffix(":js")?;
    if dir_key == "." || dir_key.is_empty() {
        Some("node_modules".to_string())
    } else {
        Some(format!("{dir_key}/node_modules"))
    }
}

fn path_overlaps_committed(path_str: &str, committed_set: &HashSet<&str>) -> bool {
    if committed_set.contains(path_str) {
        return true;
    }
    let p = Path::new(path_str);
    committed_set.iter().any(|c| {
        let cp = Path::new(c);
        p.starts_with(cp) || cp.starts_with(p)
    })
}

fn marker_key_overlaps_committed(
    marker: &HydratedMarkerRecord,
    eco_key: &str,
    committed_set: &HashSet<&str>,
) -> bool {
    let recorded_overlaps = marker.installed_paths.get(eco_key).is_some_and(|paths| {
        paths
            .iter()
            .any(|p| path_overlaps_committed(p, committed_set))
    });
    let js_nm_overlaps = js_node_modules_rel_for_ecosystem_key(eco_key)
        .is_some_and(|nm| path_overlaps_committed(&nm, committed_set));
    recorded_overlaps || js_nm_overlaps
}

const MAX_VERIFY_UNCHANGED_FILES: usize = 256;
const MAX_VERIFY_UNCHANGED_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
struct SameRootNpmPeer {
    key: String,
    effective_dir_rel: PathBuf,
    recorded_paths: Vec<String>,
}

struct NpmBackupCommitResult {
    committed_paths: Vec<String>,
    invalidated_marker_keys: Vec<String>,
    verified_unchanged_peers: HashSet<String>,
}

fn collect_bounded_subtree(
    root: &SafeRoot,
    prefix: &Path,
) -> Option<Vec<(PathBuf, crate::safe_fs::SafeEntry)>> {
    let meta = root.lstat(prefix).ok()??;
    if !meta.is_dir || meta.is_symlink {
        return None;
    }
    let count = Cell::new(0usize);
    let exceeded = Cell::new(false);
    let walked = root
        .walk_files_with_kind(&|rel, is_dir| {
            if exceeded.get() {
                return true;
            }
            if is_dir {
                if !rel.starts_with(prefix) && !prefix.starts_with(rel) {
                    return true;
                }
            } else if !rel.starts_with(prefix) {
                return true;
            }
            if rel.starts_with(prefix) && rel != prefix {
                let next = count.get() + 1;
                count.set(next);
                if next > MAX_VERIFY_UNCHANGED_FILES {
                    exceeded.set(true);
                    return true;
                }
            }
            false
        })
        .ok()?;
    if exceeded.get() {
        return None;
    }
    let mut entries = Vec::new();
    for entry in walked {
        if entry.rel_path == prefix {
            continue;
        }
        let Ok(stripped) = entry.rel_path.strip_prefix(prefix) else {
            continue;
        };
        entries.push((stripped.to_path_buf(), entry));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    Some(entries)
}

fn backup_entry_matches_post_install_tree(
    wt_root: &SafeRoot,
    backup_root: &SafeRoot,
    entry: &NpmBackupEntry,
) -> bool {
    let wt_rel = Path::new(&entry.rel_path);
    let backup_rel = Path::new(&entry.backup_name);
    let (Some(old_entries), Some(new_entries)) = (
        collect_bounded_subtree(backup_root, backup_rel),
        collect_bounded_subtree(wt_root, wt_rel),
    ) else {
        return false;
    };
    if old_entries.len() != new_entries.len() {
        return false;
    }
    let mut total_bytes = 0u64;
    for ((old_sub, old_meta), (new_sub, new_meta)) in old_entries.iter().zip(new_entries.iter()) {
        if old_sub != new_sub
            || old_meta.is_dir != new_meta.is_dir
            || old_meta.is_symlink != new_meta.is_symlink
        {
            return false;
        }
        if old_meta.is_dir {
            continue;
        }
        if old_meta.is_symlink {
            let Ok(old_target) = backup_root.read_symlink(&old_meta.rel_path) else {
                return false;
            };
            let Ok(new_target) = wt_root.read_symlink(&new_meta.rel_path) else {
                return false;
            };
            if old_target != new_target {
                return false;
            }
            continue;
        }
        if old_meta.size != new_meta.size {
            return false;
        }
        total_bytes = total_bytes.saturating_add(old_meta.size);
        if total_bytes > MAX_VERIFY_UNCHANGED_BYTES {
            return false;
        }
        let Ok(old_bytes) = backup_root.read_capped(&old_meta.rel_path, old_meta.size) else {
            return false;
        };
        let Ok(new_bytes) = wt_root.read_capped(&new_meta.rel_path, new_meta.size) else {
            return false;
        };
        if old_bytes != new_bytes {
            return false;
        }
    }
    true
}

fn verify_unchanged_same_root_peers(
    worktree_path: &Path,
    backup_dir_path: &Path,
    entries: &[NpmBackupEntry],
    same_root_peers: &[SameRootNpmPeer],
) -> HashSet<String> {
    if same_root_peers.is_empty() || entries.is_empty() {
        return HashSet::new();
    }
    let (Ok(wt_root), Ok(backup_root)) = (
        SafeRoot::open(worktree_path),
        SafeRoot::open(backup_dir_path),
    ) else {
        return HashSet::new();
    };
    let mut entry_match_cache: HashMap<usize, bool> = HashMap::new();
    let mut verified = HashSet::new();
    for peer in same_root_peers {
        if peer
            .recorded_paths
            .iter()
            .any(|p| !matches!(wt_root.lstat(Path::new(p)), Ok(Some(_))))
        {
            continue;
        }
        let peer_js_nm = js_node_modules_rel_for_ecosystem_key(&peer.key);
        let mut all_overlapping_unchanged = true;
        for (idx, entry) in entries.iter().enumerate() {
            let single: HashSet<&str> = std::iter::once(entry.rel_path.as_str()).collect();
            let overlaps_recorded = peer
                .recorded_paths
                .iter()
                .any(|p| path_overlaps_committed(p, &single));
            let overlaps_js_nm = peer_js_nm
                .as_deref()
                .is_some_and(|nm| path_overlaps_committed(nm, &single));
            if !overlaps_recorded && !overlaps_js_nm {
                continue;
            }
            let matched = *entry_match_cache.entry(idx).or_insert_with(|| {
                backup_entry_matches_post_install_tree(&wt_root, &backup_root, entry)
            });
            if !matched {
                all_overlapping_unchanged = false;
                break;
            }
        }
        if all_overlapping_unchanged {
            verified.insert(peer.key.clone());
        }
    }
    verified
}

fn invalidate_marker_hashes_for_committed_npm_backup(
    gitdir: &Path,
    committed_entries: &[NpmBackupEntry],
    verified_unchanged_peers: &HashSet<String>,
) -> Result<Vec<String>, GroveError> {
    if committed_entries.is_empty() {
        return Ok(Vec::new());
    }
    let marker_path = gitdir.join("grove-hydrated.json");
    let Some(mut marker) = read_json_optional::<HydratedMarkerRecord>(&marker_path)? else {
        return Ok(Vec::new());
    };
    let committed_set: HashSet<&str> = committed_entries
        .iter()
        .map(|e| e.rel_path.as_str())
        .collect();
    let keys_to_remove: Vec<String> = marker
        .ecosystem_hashes
        .keys()
        .filter(|eco_key| {
            !verified_unchanged_peers.contains(eco_key.as_str())
                && marker_key_overlaps_committed(&marker, eco_key, &committed_set)
        })
        .cloned()
        .collect();
    if !keys_to_remove.is_empty() {
        for key in &keys_to_remove {
            marker.ecosystem_hashes.remove(key);
        }
        write_json_atomic(&marker_path, &marker, 0o600)?;
    }
    Ok(keys_to_remove)
}

struct ActiveNpmBackup {
    gitdir: PathBuf,
    journal_path: PathBuf,
    wt_parent: PathBuf,
    backup_dir_path: PathBuf,
    backup_dir_name: OsString,
    journal: NpmBackupJournal,
}

enum NpmBackupCreateOutcome {
    Created(Option<ActiveNpmBackup>),
    TimedOut,
}

impl ActiveNpmBackup {
    fn create(
        gitdir: &Path,
        worktree_path: &Path,
        dir_rel: &Path,
        npm_workspaces: &ResolvedNpmWorkspaces,
        recorded_installed_paths: Option<&[String]>,
        all_detected: &[DetectedEcosystem],
        deadline: Option<Instant>,
    ) -> Result<NpmBackupCreateOutcome, GroveError> {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(NpmBackupCreateOutcome::TimedOut);
        }
        let wt_root = SafeRoot::open(worktree_path)?;
        let existing_dirs = match discover_existing_node_modules_inner(
            &wt_root,
            dir_rel,
            Some(npm_workspaces),
            recorded_installed_paths,
            all_detected,
            deadline,
            true,
        )? {
            NodeModulesScan::Found(dirs) => dirs,
            NodeModulesScan::TimedOut => return Ok(NpmBackupCreateOutcome::TimedOut),
        };
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(NpmBackupCreateOutcome::TimedOut);
        }
        if existing_dirs.is_empty() {
            return Ok(NpmBackupCreateOutcome::Created(None));
        }

        let wt_parent = worktree_path.parent().ok_or_else(|| {
            GroveError::Operational(format!(
                "worktree {} has no parent directory",
                worktree_path.display()
            ))
        })?;

        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let suffix = format!(
            "{:06x}",
            (seq.wrapping_mul(0x9e37_79b9) ^ (std::process::id() as u64)) & 0xff_ffff
        );
        let backup_dir_name =
            OsString::from(format!(".grove-npm-backup-{}-{suffix}", std::process::id()));
        let backup_dir_path = wt_parent.join(&backup_dir_name);
        DirBuilder::new().mode(0o700).create(&backup_dir_path)?;

        let entries: Vec<NpmBackupEntry> = existing_dirs
            .iter()
            .enumerate()
            .map(|(idx, rel)| NpmBackupEntry {
                rel_path: rel.clone(),
                backup_name: idx.to_string(),
            })
            .collect();

        let journal_path = gitdir.join("grove-npm-backup.json");
        let mut journal = NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::BackingUp,
            backup_dir: backup_dir_path.to_string_lossy().into_owned(),
            entries,
        };

        // Write & fsync `phase: "backing_up"` BEFORE moving the first directory (§6.3).
        write_json_atomic(&journal_path, &journal, 0o600)?;

        let backup_root = SafeRoot::open(&backup_dir_path)?;
        for entry in &journal.entries {
            if let Err(err) = backup_root.rename_dir_from(
                &wt_root,
                Path::new(&entry.rel_path),
                Path::new(&entry.backup_name),
            ) {
                // Only remove the backup dir and journal if rollback succeeds completely!
                // On rollback failure, retain both so the next recovery pass can retry without data loss.
                match restore_npm_backup_entries(worktree_path, &backup_dir_path, &journal.entries)
                {
                    Ok(()) => {
                        let _ = remove_backup_dir_if_present(wt_parent, &backup_dir_name);
                        let _ = fs::remove_file(&journal_path);
                        return Err(GroveError::Operational(format!(
                            "failed same-volume npm backup rename for {}: {err}",
                            entry.rel_path
                        )));
                    }
                    Err(restore_err) => {
                        return Err(GroveError::Operational(format!(
                            "failed same-volume npm backup rename for {}: {err}; rollback also failed ({restore_err}); backup journal retained at {}",
                            entry.rel_path,
                            journal_path.display()
                        )));
                    }
                }
            }
        }

        journal.phase = NpmBackupPhase::Installing;
        write_json_atomic(&journal_path, &journal, 0o600)?;

        Ok(NpmBackupCreateOutcome::Created(Some(Self {
            gitdir: gitdir.to_path_buf(),
            journal_path,
            wt_parent: wt_parent.to_path_buf(),
            backup_dir_path,
            backup_dir_name,
            journal,
        })))
    }

    fn commit(
        mut self,
        worktree_path: &Path,
        same_root_peers: &[SameRootNpmPeer],
    ) -> Result<NpmBackupCommitResult, GroveError> {
        let verified_unchanged_peers = verify_unchanged_same_root_peers(
            worktree_path,
            &self.backup_dir_path,
            &self.journal.entries,
            same_root_peers,
        );
        self.journal.phase = NpmBackupPhase::Committing;
        write_json_atomic(&self.journal_path, &self.journal, 0o600)?;
        let invalidated_marker_keys = invalidate_marker_hashes_for_committed_npm_backup(
            &self.gitdir,
            &self.journal.entries,
            &verified_unchanged_peers,
        )?;
        remove_backup_dir_if_present(&self.wt_parent, &self.backup_dir_name)?;
        let _ = fs::remove_file(&self.journal_path);
        Ok(NpmBackupCommitResult {
            committed_paths: self
                .journal
                .entries
                .into_iter()
                .map(|e| e.rel_path)
                .collect(),
            invalidated_marker_keys,
            verified_unchanged_peers,
        })
    }

    fn restore(self, worktree_path: &Path) -> Result<(), GroveError> {
        restore_npm_backup_entries(worktree_path, &self.backup_dir_path, &self.journal.entries)?;
        remove_backup_dir_if_present(&self.wt_parent, &self.backup_dir_name)?;
        let _ = fs::remove_file(&self.journal_path);
        Ok(())
    }
}

fn validate_sibling_backup_dir(
    wt_parent: &Path,
    backup_dir: &Path,
) -> Result<OsString, GroveError> {
    let name = backup_dir.file_name().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "invalid npm backup_dir path: {}",
            backup_dir.display()
        ))
    })?;
    if !name.as_bytes().starts_with(b".grove-npm-backup-") {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-grove npm backup_dir: {}",
            backup_dir.display()
        )));
    }
    let parent_canon = canonicalize_best_effort(wt_parent);
    let backup_parent = backup_dir
        .parent()
        .map(canonicalize_best_effort)
        .unwrap_or_default();
    if backup_parent != parent_canon {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing npm backup_dir outside worktree parent: {}",
            backup_dir.display()
        )));
    }
    let parent_root = SafeRoot::open(wt_parent)?;
    if let Some(entry) = parent_root.lstat(Path::new(name))? {
        if entry.is_symlink || !entry.is_dir {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlinked or non-directory npm backup_dir: {}",
                backup_dir.display()
            )));
        }
    }
    Ok(name.to_os_string())
}

fn remove_backup_dir_if_present(wt_parent: &Path, backup_name: &OsStr) -> Result<(), GroveError> {
    let parent_root = SafeRoot::open(wt_parent)?;
    let rel = Path::new(backup_name);
    if parent_root.lstat(rel)?.is_some() {
        parent_root.remove_dir_all_beneath(rel)?;
    }
    Ok(())
}

fn restore_npm_backup_entries(
    worktree_path: &Path,
    backup_dir: &Path,
    entries: &[NpmBackupEntry],
) -> Result<(), GroveError> {
    let wt_root = SafeRoot::open(worktree_path)?;
    let backup_root = match SafeRoot::open(backup_dir) {
        Ok(r) => r,
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };

    for entry in entries {
        // Validate relative paths strictly and enforce leaf == `node_modules` before touching disk.
        let rel_comps = validate_rel_path(Path::new(&entry.rel_path))?;
        if rel_comps.is_empty()
            || rel_comps.last().map(OsString::as_os_str) != Some(OsStr::new("node_modules"))
        {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid npm backup rel_path '{}': leaf component must be 'node_modules'",
                entry.rel_path
            )));
        }
        let bname_comps = validate_rel_path(Path::new(&entry.backup_name))?;
        if bname_comps.len() != 1 {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid npm backup entry name '{}'",
                entry.backup_name
            )));
        }

        let bname_rel = Path::new(&entry.backup_name);
        match backup_root.lstat(bname_rel)? {
            None => continue,
            Some(b_entry) if b_entry.is_symlink || !b_entry.is_dir => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlinked or non-directory npm backup entry '{}'",
                    entry.backup_name
                )));
            }
            Some(_) => {}
        }

        let rel = Path::new(&entry.rel_path);
        if let Some(existing) = wt_root.lstat(rel)? {
            if existing.is_dir && !existing.is_symlink {
                wt_root.remove_dir_all_beneath(rel)?;
            } else {
                wt_root.unlink_file_beneath(rel)?;
            }
        }

        wt_root.rename_dir_from(&backup_root, bname_rel, rel)?;
    }
    Ok(())
}

fn is_strict_descendant_dir(parent_dir: &Path, candidate_dir: &Path) -> bool {
    if parent_dir.as_os_str().is_empty() {
        !candidate_dir.as_os_str().is_empty()
    } else {
        candidate_dir != parent_dir && candidate_dir.starts_with(parent_dir)
    }
}

fn dir_has_js_lockfile(wt_root: &SafeRoot, dir: &Path) -> bool {
    JS_LOCKFILE_NAMES
        .iter()
        .any(|name| file_exists_regular(wt_root, &join_rel(dir, name)))
}

const NPM_MAP_WORKSPACES_TIMEOUT: Duration = Duration::from_secs(10);

const NPM_MAP_WORKSPACES_SCRIPT: &str = r#"
const fs = require('fs');
const path = require('path');
const mapWorkspaces = require(process.argv[1]);
const cwd = process.argv[2];
const raw = fs.readFileSync(path.join(cwd, 'package.json'), 'utf8');
const pkg = JSON.parse(raw.replace(/^\uFEFF/, ''));
Promise.resolve(mapWorkspaces({ cwd, pkg }))
  .then((ws) => {
    const out = [];
    for (const p of ws.values()) {
      const rel = path.relative(cwd, p).split(path.sep).join('/');
      out.push(rel);
    }
    process.stdout.write(JSON.stringify(out));
  })
  .catch((err) => {
    process.stderr.write(String(err && err.stack ? err.stack : err));
    process.exit(1);
  });
"#;

enum PatternSegment {
    GlobStar,
    Single {
        matcher: GlobMatcher,
        allows_dot: bool,
    },
}

struct WorkspacePattern {
    raw: String,
    segments: Vec<PatternSegment>,
}

impl WorkspacePattern {
    fn from_normalized(raw: &str, normalized: String) -> Result<Self, String> {
        if has_unsupported_dot_rule_pattern(&normalized) {
            return Err(format!(
                "workspace glob `{raw}` cannot be evaluated safely under npm's dot-directory rule without `@npmcli/map-workspaces`"
            ));
        }
        let mut segments = Vec::new();
        for seg in normalized.split('/').filter(|s| !s.is_empty()) {
            if seg == "**" {
                segments.push(PatternSegment::GlobStar);
            } else {
                let allows_dot = seg.starts_with('.');
                let matcher = GlobBuilder::new(seg)
                    .literal_separator(true)
                    .build()
                    .map_err(|err| format!("invalid workspace glob `{raw}`: {err}"))?
                    .compile_matcher();
                segments.push(PatternSegment::Single {
                    matcher,
                    allows_dot,
                });
            }
        }
        Ok(Self {
            raw: normalized,
            segments,
        })
    }

    fn matches_path(&self, rel_str: &str, enforce_dot_rule: bool) -> bool {
        let path_segs: Vec<&str> = rel_str.split('/').filter(|s| !s.is_empty()).collect();
        let m = self.segments.len();
        let n = path_segs.len();
        let mut dp = vec![vec![false; n + 1]; m + 1];
        dp[0][0] = true;
        for i in 1..=m {
            match &self.segments[i - 1] {
                PatternSegment::GlobStar => {
                    dp[i][0] = dp[i - 1][0];
                    for j in 1..=n {
                        let dot_ok = !enforce_dot_rule || !path_segs[j - 1].starts_with('.');
                        dp[i][j] = dp[i - 1][j] || (dp[i][j - 1] && dot_ok);
                    }
                }
                PatternSegment::Single {
                    matcher,
                    allows_dot,
                } => {
                    for j in 1..=n {
                        let seg = path_segs[j - 1];
                        let dot_ok = !enforce_dot_rule || *allows_dot || !seg.starts_with('.');
                        dp[i][j] = dp[i - 1][j - 1] && dot_ok && matcher.is_match(seg);
                    }
                }
            }
        }
        dp[m][n]
    }
}

struct NpmWorkspaceMatcher {
    patterns: Vec<WorkspacePattern>,
    negated_patterns: Vec<WorkspacePattern>,
}

enum ResolvedNpmWorkspaces {
    ExactSet(BTreeSet<PathBuf>),
    Matcher(NpmWorkspaceMatcher),
}

enum NpmWorkspaceResolution {
    Resolved(ResolvedNpmWorkspaces),
    TimedOut,
    Interrupted(i32),
}

enum MapWorkspacesInvokeOutcome {
    Resolved(BTreeSet<PathBuf>),
    TimedOut,
    Interrupted(i32),
}

impl ResolvedNpmWorkspaces {
    fn is_member(&self, sub_rel: &Path) -> bool {
        if sub_rel.as_os_str().is_empty() {
            return false;
        }
        match self {
            Self::ExactSet(set) => set.contains(sub_rel),
            Self::Matcher(matcher) => matcher.is_member(sub_rel),
        }
    }
}

fn parse_npm_workspace_patterns_from_str(text: &str) -> Result<Vec<String>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let val = serde_json::from_str::<serde_json::Value>(text)
        .map_err(|err| format!("invalid JSON: {err}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "top-level package.json value must be a JSON object".to_string())?;
    let Some(ws) = obj.get("workspaces") else {
        return Ok(Vec::new());
    };
    let raw_patterns: Option<&Vec<serde_json::Value>> = if let Some(arr) = ws.as_array() {
        Some(arr)
    } else {
        ws.as_object()
            .and_then(|obj| obj.get("packages"))
            .and_then(|pkgs| pkgs.as_array())
    };
    let items = raw_patterns.ok_or_else(|| {
        "invalid `workspaces` field: expected an array or `{ \"packages\": [...] }`".to_string()
    })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .as_str()
            .ok_or_else(|| "invalid `workspaces` entry: expected a string".to_string())?;
        out.push(raw.to_string());
    }
    Ok(out)
}

fn read_npm_workspace_patterns(
    wt_root: &SafeRoot,
    dir_rel: &Path,
) -> Result<Vec<String>, GroveError> {
    let pkg_rel = join_rel(dir_rel, "package.json");
    let bytes = match wt_root.read_capped(&pkg_rel, MAX_SMALL_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(GroveError::SafetyRefusal(msg)) => {
            return Err(GroveError::SafetyRefusal(format!(
                "cannot inspect npm workspace manifest {}: {msg}",
                pkg_rel.display()
            )));
        }
        Err(err) => {
            return Err(GroveError::Operational(format!(
                "cannot inspect npm workspace manifest {}: {err}",
                pkg_rel.display()
            )));
        }
    };
    let text = String::from_utf8(bytes).map_err(|err| {
        GroveError::Operational(format!(
            "cannot decode npm workspace manifest {} as UTF-8: {err}",
            pkg_rel.display()
        ))
    })?;
    parse_npm_workspace_patterns_from_str(&text).map_err(|err| {
        GroveError::Operational(format!(
            "cannot parse npm workspace manifest {}: {err}",
            pkg_rel.display()
        ))
    })
}

fn has_unsupported_dot_rule_pattern(normalized: &str) -> bool {
    let mut brace_depth: usize = 0;
    let mut brace_start: Option<usize> = None;
    for (idx, ch) in normalized.char_indices() {
        match ch {
            '{' => {
                brace_depth += 1;
                if brace_depth > 1 {
                    return true;
                }
                brace_start = Some(idx);
            }
            '}' => {
                if brace_depth == 0 {
                    return true;
                }
                if let Some(start) = brace_start.take() {
                    let inner = &normalized[start + 1..idx];
                    if inner.contains("..") {
                        return true;
                    }
                }
                brace_depth -= 1;
            }
            '/' if brace_depth > 0 => return true,
            _ => {}
        }
    }
    if brace_depth != 0 {
        return true;
    }

    for seg in normalized.split('/').filter(|s| !s.is_empty()) {
        if seg == ".."
            || seg.contains('\\')
            || (seg != "**" && seg.contains("**"))
            || seg.starts_with('[')
        {
            return true;
        }
        if let Some(rest) = seg.strip_prefix('{') {
            let Some(end) = rest.find('}') else {
                return true;
            };
            let inner = &rest[..end];
            for alt in inner.split(',') {
                if alt.is_empty()
                    || alt.starts_with('.')
                    || alt.starts_with('*')
                    || alt.starts_with('?')
                    || alt.starts_with('[')
                    || alt.starts_with('\\')
                {
                    return true;
                }
            }
        }
    }
    false
}

fn has_ambiguous_or_extglob_workspace_patterns(raw_patterns: &[String]) -> bool {
    let mut seen_negated = false;
    for raw in raw_patterns {
        if raw.is_empty() {
            continue;
        }
        if raw.starts_with('#')
            || raw.contains("@(")
            || raw.contains("+(")
            || raw.contains("*(")
            || raw.contains("?(")
            || raw.contains("!(")
        {
            return true;
        }
        let bang_count = raw.bytes().take_while(|&b| b == b'!').count();
        let negated = bang_count % 2 == 1;
        let pat_body = &raw[bang_count..];
        let normalized = normalize_workspace_glob(pat_body);
        if normalized.is_empty() {
            continue;
        }
        if has_unsupported_dot_rule_pattern(&normalized) {
            return true;
        }
        if negated {
            seen_negated = true;
        } else if seen_negated {
            return true;
        }
    }
    false
}

fn locate_npm_map_workspaces(
    npm_bin: &Path,
    tool_env: Option<&SanitizedToolEnv>,
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(canon) = fs::canonicalize(npm_bin) {
        if let Some(real_dir) = canon.parent() {
            candidates.push(real_dir.join("../node_modules/@npmcli/map-workspaces"));
        }
    }
    if let Some(bin_parent) = npm_bin.parent() {
        candidates
            .push(bin_parent.join("../lib/node_modules/npm/node_modules/@npmcli/map-workspaces"));
        candidates.push(bin_parent.join("node_modules/npm/node_modules/@npmcli/map-workspaces"));
    }

    for candidate in candidates {
        if !candidate.join("package.json").is_file() {
            continue;
        }
        let resolved_dir = fs::canonicalize(&candidate).unwrap_or(candidate);
        if let Some(env) = tool_env {
            if is_inside_any_root(&resolved_dir, &env.normalized_roots) {
                continue;
            }
        }
        return Some(resolved_dir);
    }
    None
}

fn locate_node_for_npm(npm_bin: &Path, tool_env: Option<&SanitizedToolEnv>) -> Option<PathBuf> {
    if let Some(bin_parent) = npm_bin.parent() {
        let sibling = bin_parent.join("node");
        if is_executable_file(&sibling)
            && tool_env.is_none_or(|env| !is_inside_any_root(&sibling, &env.normalized_roots))
        {
            return Some(sibling);
        }
    }
    tool_env.and_then(|env| env.resolve("node"))
}

fn invoke_npm_map_workspaces(
    node_bin: &Path,
    map_workspaces_dir: &Path,
    npm_root: &Path,
    tool_env: Option<&SanitizedToolEnv>,
    deadline: Option<Instant>,
) -> Result<MapWorkspacesInvokeOutcome, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(MapWorkspacesInvokeOutcome::Interrupted(sig));
    }
    let start_now = Instant::now();
    let effective_deadline = match deadline {
        Some(d) => {
            if start_now >= d {
                return Ok(MapWorkspacesInvokeOutcome::TimedOut);
            }
            let remaining = d
                .saturating_duration_since(start_now)
                .min(NPM_MAP_WORKSPACES_TIMEOUT);
            start_now + remaining
        }
        None => start_now + NPM_MAP_WORKSPACES_TIMEOUT,
    };

    let cwd = canonicalize_best_effort(npm_root);
    let stdout_log = TempLogFile::create()?;
    let stderr_log = TempLogFile::create()?;
    let stdout_stdio = stdout_log.dup_stdio()?;
    let stderr_stdio = stderr_log.dup_stdio()?;

    let mut cmd = Command::new(node_bin);
    cmd.arg("-e")
        .arg(NPM_MAP_WORKSPACES_SCRIPT)
        .arg("--")
        .arg(map_workspaces_dir)
        .arg(&cwd)
        .current_dir(&cwd)
        .env_remove("NODE_OPTIONS")
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);
    if let Some(env) = tool_env {
        cmd.env("PATH", &env.path);
    }

    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|err| {
        GroveError::Operational(format!(
            "failed to invoke `{}` for npm workspace resolution via {}: {err}",
            node_bin.display(),
            map_workspaces_dir.display()
        ))
    })?;
    let pgid = child.id();
    let leader_start = query_process_start_id(pgid).unwrap_or_default();

    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if let Some(sig) = SignalTrapGuard::take_signal() {
            let verified = verified_identities_for_unreaped_child(pgid, &leader_start);
            terminate_process_group(pgid, Some(&mut child), &verified);
            return Ok(MapWorkspacesInvokeOutcome::Interrupted(sig));
        }
        let now = Instant::now();
        if now >= effective_deadline {
            let verified = verified_identities_for_unreaped_child(pgid, &leader_start);
            terminate_process_group(pgid, Some(&mut child), &verified);
            if deadline.is_some_and(|d| now >= d) {
                return Ok(MapWorkspacesInvokeOutcome::TimedOut);
            }
            return Err(GroveError::Operational(format!(
                "npm workspace resolution via {} timed out after {}s",
                map_workspaces_dir.display(),
                NPM_MAP_WORKSPACES_TIMEOUT.as_secs()
            )));
        }
        let remaining = effective_deadline.saturating_duration_since(now);
        std::thread::sleep(INSTALL_POLL_INTERVAL.min(remaining));
    };

    if !status.success() {
        let stderr_tail = stderr_log.read_tail(MAX_INSTALL_LOG_TAIL_BYTES);
        let detail = if stderr_tail.is_empty() {
            format!("exited with {status}")
        } else {
            format!("exited with {status}: {stderr_tail}")
        };
        return Err(GroveError::Operational(format!(
            "npm workspace resolution via {} failed ({detail})",
            map_workspaces_dir.display()
        )));
    }

    let raw_stdout = stdout_log.read_capped(MAX_SMALL_FILE_BYTES)?;
    let rel_paths: Vec<String> = serde_json::from_slice(&raw_stdout).map_err(|err| {
        GroveError::Operational(format!(
            "failed to parse npm workspace resolution JSON from {}: {err}",
            map_workspaces_dir.display()
        ))
    })?;

    let mut out = BTreeSet::new();
    for raw in rel_paths {
        if raw.is_empty() || raw == "." {
            continue;
        }
        let comps = validate_rel_path(Path::new(&raw)).map_err(|err| {
            GroveError::Operational(format!(
                "npm workspace resolver returned unsafe relative path `{raw}`: {err}"
            ))
        })?;
        if comps.is_empty() {
            continue;
        }
        let mut normalized = PathBuf::new();
        for comp in comps {
            normalized.push(comp);
        }
        out.insert(normalized);
    }
    Ok(MapWorkspacesInvokeOutcome::Resolved(out))
}

fn resolve_npm_workspaces(
    wt_root: &SafeRoot,
    worktree_path: &Path,
    dir_rel: &Path,
    npm_bin: Option<&Path>,
    tool_env: Option<&SanitizedToolEnv>,
    deadline: Option<Instant>,
) -> Result<NpmWorkspaceResolution, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(NpmWorkspaceResolution::Interrupted(sig));
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(NpmWorkspaceResolution::TimedOut);
    }

    let raw_patterns = read_npm_workspace_patterns(wt_root, dir_rel)?;
    if raw_patterns.iter().all(String::is_empty) {
        return Ok(NpmWorkspaceResolution::Resolved(
            ResolvedNpmWorkspaces::ExactSet(BTreeSet::new()),
        ));
    }

    if let Some(bin) = npm_bin {
        if let Some(map_workspaces_dir) = locate_npm_map_workspaces(bin, tool_env) {
            let Some(node_bin) = locate_node_for_npm(bin, tool_env) else {
                return Err(GroveError::Operational(format!(
                    "located npm workspace resolver at {} for `{}`, but could not locate `node` to execute it",
                    map_workspaces_dir.display(),
                    bin.display()
                )));
            };
            let npm_root = if dir_rel.as_os_str().is_empty() {
                worktree_path.to_path_buf()
            } else {
                worktree_path.join(dir_rel)
            };
            return match invoke_npm_map_workspaces(
                &node_bin,
                &map_workspaces_dir,
                &npm_root,
                tool_env,
                deadline,
            )? {
                MapWorkspacesInvokeOutcome::Resolved(exact) => Ok(
                    NpmWorkspaceResolution::Resolved(ResolvedNpmWorkspaces::ExactSet(exact)),
                ),
                MapWorkspacesInvokeOutcome::TimedOut => Ok(NpmWorkspaceResolution::TimedOut),
                MapWorkspacesInvokeOutcome::Interrupted(sig) => {
                    Ok(NpmWorkspaceResolution::Interrupted(sig))
                }
            };
        }
    }

    let pkg_rel = join_rel(dir_rel, "package.json");
    if has_ambiguous_or_extglob_workspace_patterns(&raw_patterns) {
        return Err(GroveError::Operational(format!(
            "cannot safely resolve npm workspace patterns in {}: patterns use extended glob syntax, unsupported dot-directory glob syntax, or version-dependent exclusion overrides, and `@npmcli/map-workspaces` could not be located next to the selected `npm` executable",
            pkg_rel.display()
        )));
    }

    let matcher = NpmWorkspaceMatcher::from_raw_patterns(&raw_patterns).map_err(|err| {
        GroveError::Operational(format!(
            "cannot parse npm workspace manifest {}: {err}",
            pkg_rel.display()
        ))
    })?;
    Ok(NpmWorkspaceResolution::Resolved(
        ResolvedNpmWorkspaces::Matcher(matcher),
    ))
}

impl NpmWorkspaceMatcher {
    #[cfg(test)]
    fn from_package_json(wt_root: &SafeRoot, dir_rel: &Path) -> Result<Self, GroveError> {
        let raw_patterns = read_npm_workspace_patterns(wt_root, dir_rel)?;
        let pkg_rel = join_rel(dir_rel, "package.json");
        Self::from_raw_patterns(&raw_patterns).map_err(|err| {
            GroveError::Operational(format!(
                "cannot parse npm workspace manifest {}: {err}",
                pkg_rel.display()
            ))
        })
    }

    #[cfg(test)]
    fn from_json_str(text: &str) -> Result<Self, String> {
        let raw_patterns = parse_npm_workspace_patterns_from_str(text)?;
        Self::from_raw_patterns(&raw_patterns)
    }

    fn from_raw_patterns(items: &[String]) -> Result<Self, String> {
        // Match npm's `@npmcli/map-workspaces` (`appendNegatedPatterns`) semantics:
        // 1. An odd number of leading `!` marks a negated pattern (`!packages/ui`, `!!!packages/ui`),
        //    whereas an even number (`!!packages/ui`) is a positive workspace pattern.
        // 2. When a positive pattern is processed, earlier negated patterns matching that positive
        //    pattern string are removed in place (e.g. `["packages/**", "!packages/b/**", "!!packages/b/a"]`
        //    removes `!packages/b/**`, leaving sibling `packages/b/c` matched by `packages/**`).
        // 3. Remaining negated patterns then eagerly drop matching positive patterns.
        let mut patterns: Vec<WorkspacePattern> = Vec::new();
        let mut negated_patterns: Vec<WorkspacePattern> = Vec::new();
        for raw in items {
            if raw.is_empty() {
                continue;
            }
            let bang_count = raw.bytes().take_while(|&b| b == b'!').count();
            let negated = bang_count % 2 == 1;
            let pat_body = &raw[bang_count..];
            let normalized = normalize_workspace_glob(pat_body);
            if normalized.is_empty() {
                continue;
            }
            let pat = WorkspacePattern::from_normalized(raw, normalized)?;
            if negated {
                negated_patterns.push(pat);
            } else {
                let mut i = 0;
                while i < negated_patterns.len() {
                    if negated_patterns[i].matches_path(&pat.raw, false) {
                        negated_patterns.remove(i);
                    }
                    i += 1;
                }
                patterns.push(pat);
            }
        }

        for negated in &negated_patterns {
            patterns.retain(|p| !negated.matches_path(&p.raw, false));
        }

        Ok(Self {
            patterns,
            negated_patterns,
        })
    }

    fn is_member(&self, sub_rel: &Path) -> bool {
        if self.patterns.is_empty() || sub_rel.as_os_str().is_empty() {
            return false;
        }
        let Some(rel_str) = sub_rel.to_str() else {
            return false;
        };
        self.patterns
            .iter()
            .any(|pat| pat.matches_path(rel_str, true))
            && !self
                .negated_patterns
                .iter()
                .any(|pat| pat.matches_path(rel_str, false))
    }
}

fn normalize_workspace_glob(raw: &str) -> String {
    let mut s = raw;
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    while let Some(rest) = s.strip_suffix('/') {
        s = rest;
    }
    s.to_string()
}

fn is_independent_nested_js_root(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    candidate_dir: &Path,
    all_detected: &[DetectedEcosystem],
) -> bool {
    if !is_strict_descendant_dir(dir_rel, candidate_dir) {
        return false;
    }
    if all_detected
        .iter()
        .any(|eco| eco.ecosystem == Ecosystem::Js && eco.dir_rel == candidate_dir)
    {
        return true;
    }
    dir_has_js_lockfile(wt_root, candidate_dir)
}

fn is_inside_independent_nested_js_root(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    nm_path: &Path,
    all_detected: &[DetectedEcosystem],
) -> bool {
    let mut cur = nm_path.parent();
    while let Some(dir) = cur {
        if dir == dir_rel || (dir_rel.as_os_str().is_empty() && dir.as_os_str().is_empty()) {
            break;
        }
        if is_independent_nested_js_root(wt_root, dir_rel, dir, all_detected) {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn is_owned_js_node_modules(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    nm_path: &Path,
    npm_workspaces: Option<&ResolvedNpmWorkspaces>,
    all_detected: &[DetectedEcosystem],
) -> bool {
    if nm_path.file_name() != Some(OsStr::new("node_modules")) {
        return false;
    }
    if !dir_rel.as_os_str().is_empty() && !nm_path.starts_with(dir_rel) {
        return false;
    }
    let nm_parent = nm_path.parent().unwrap_or_else(|| Path::new(""));
    if nm_parent == dir_rel || (dir_rel.as_os_str().is_empty() && nm_parent.as_os_str().is_empty())
    {
        return true;
    }
    if !is_strict_descendant_dir(dir_rel, nm_parent) {
        return false;
    }
    if let Some(workspaces) = npm_workspaces {
        // For npm installs, workspace selection by npm itself determines cleanup ownership:
        // npm clears `node_modules` inside every selected workspace even if that workspace
        // also contains its own lockfile or a symlinked `package.json`, while leaving
        // unselected nested apps untouched.
        let sub_rel = if dir_rel.as_os_str().is_empty() {
            nm_parent
        } else {
            let Ok(stripped) = nm_parent.strip_prefix(dir_rel) else {
                return false;
            };
            stripped
        };
        return match workspaces {
            ResolvedNpmWorkspaces::ExactSet(_) => workspaces.is_member(sub_rel),
            ResolvedNpmWorkspaces::Matcher(_) => {
                workspaces.is_member(sub_rel)
                    && wt_root
                        .lstat(&join_rel(nm_parent, "package.json"))
                        .ok()
                        .flatten()
                        .is_some_and(|meta| !meta.is_dir)
            }
        };
    }
    !is_inside_independent_nested_js_root(wt_root, dir_rel, nm_path, all_detected)
}

enum NodeModulesScan {
    Found(Vec<String>),
    TimedOut,
}

fn inspect_node_modules_for_scan(
    wt_root: &SafeRoot,
    nm_path: &Path,
    strict_backup_check: bool,
    found: &mut BTreeSet<String>,
) -> Result<(), GroveError> {
    match wt_root.lstat(nm_path) {
        Ok(Some(meta)) if meta.is_dir && !meta.is_symlink => {
            if let Ok(key) = rel_path_key(nm_path) {
                found.insert(key);
            }
            Ok(())
        }
        Ok(Some(_)) if strict_backup_check => Err(GroveError::SafetyRefusal(format!(
            "cannot safely back up {}: refusing symlink or non-directory node_modules before `npm ci`",
            nm_path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if strict_backup_check => Err(GroveError::SafetyRefusal(format!(
            "cannot safely inspect {} before `npm ci`: {err}",
            nm_path.display()
        ))),
        Err(_) => Ok(()),
    }
}

fn discover_existing_node_modules(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    npm_workspaces: Option<&ResolvedNpmWorkspaces>,
    recorded_installed_paths: Option<&[String]>,
    all_detected: &[DetectedEcosystem],
    deadline: Option<Instant>,
) -> Result<NodeModulesScan, GroveError> {
    discover_existing_node_modules_inner(
        wt_root,
        dir_rel,
        npm_workspaces,
        recorded_installed_paths,
        all_detected,
        deadline,
        false,
    )
}

fn discover_existing_node_modules_inner(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    npm_workspaces: Option<&ResolvedNpmWorkspaces>,
    recorded_installed_paths: Option<&[String]>,
    all_detected: &[DetectedEcosystem],
    deadline: Option<Instant>,
    strict_backup_check: bool,
) -> Result<NodeModulesScan, GroveError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(NodeModulesScan::TimedOut);
    }
    let mut found = BTreeSet::new();

    if let Some(recorded) = recorded_installed_paths {
        for raw in recorded {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(NodeModulesScan::TimedOut);
            }
            let p = Path::new(raw);
            if !is_owned_js_node_modules(wt_root, dir_rel, p, npm_workspaces, all_detected) {
                continue;
            }
            inspect_node_modules_for_scan(wt_root, p, strict_backup_check, &mut found)?;
        }
    }

    let root_nm = join_rel(dir_rel, "node_modules");
    inspect_node_modules_for_scan(wt_root, &root_nm, strict_backup_check, &mut found)?;

    // When npm resolved an exact set of workspace directories during preflight, check those
    // directories directly without walking unrelated trees or re-reading manifests.
    if let Some(ResolvedNpmWorkspaces::ExactSet(members)) = npm_workspaces {
        for member in members {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(NodeModulesScan::TimedOut);
            }
            let member_dir = if dir_rel.as_os_str().is_empty() {
                member.clone()
            } else {
                dir_rel.join(member)
            };
            let nm_path = join_rel(&member_dir, "node_modules");
            if is_owned_js_node_modules(wt_root, dir_rel, &nm_path, npm_workspaces, all_detected) {
                inspect_node_modules_for_scan(wt_root, &nm_path, strict_backup_check, &mut found)?;
            }
        }
        return Ok(NodeModulesScan::Found(found.into_iter().collect()));
    }

    // Also scan for nested workspace `node_modules` directories (without descending into `node_modules`
    // or independent nested JS application roots that own their own JS lockfile / JS ecosystem root).
    let walked = wt_root.walk_files_with_kind(&|rel, is_dir| {
        if !is_dir {
            return true;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return true;
        }
        if !dir_rel.as_os_str().is_empty() && !rel.starts_with(dir_rel) && !dir_rel.starts_with(rel)
        {
            return true;
        }
        if let Some(name) = rel.file_name() {
            if name == OsStr::new(".git")
                || name == OsStr::new(".venv")
                || name == OsStr::new("target")
                || name.as_bytes().starts_with(b".grove-")
            {
                return true;
            }
        }
        if npm_workspaces.is_none()
            && is_independent_nested_js_root(wt_root, dir_rel, rel, all_detected)
        {
            return true;
        }
        // Do not descend *inside* a `node_modules` directory, but allow visiting `node_modules` itself.
        rel.parent().is_some_and(|p| {
            p.components()
                .any(|c| c.as_os_str() == OsStr::new("node_modules"))
        })
    })?;

    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(NodeModulesScan::TimedOut);
    }

    for entry in walked {
        if is_owned_js_node_modules(
            wt_root,
            dir_rel,
            &entry.rel_path,
            npm_workspaces,
            all_detected,
        ) {
            if entry.is_dir && !entry.is_symlink {
                if let Ok(key) = rel_path_key(&entry.rel_path) {
                    found.insert(key);
                }
            } else if strict_backup_check {
                return Err(GroveError::SafetyRefusal(format!(
                    "cannot safely back up {}: refusing symlink or non-directory node_modules before `npm ci`",
                    entry.rel_path.display()
                )));
            }
        }
    }

    Ok(NodeModulesScan::Found(found.into_iter().collect()))
}

struct EffectiveNpmRoot {
    dir_rel: PathBuf,
    workspaces: ResolvedNpmWorkspaces,
}

enum EffectiveNpmRootResolution {
    Resolved(EffectiveNpmRoot),
    TimedOut,
    Interrupted(i32),
}

enum ExternalAncestorCheck {
    Safe,
    TimedOut,
    Interrupted(i32),
}

fn read_external_package_json_capped(path: &Path) -> Result<Option<String>, GroveError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(GroveError::Operational(format!(
                "cannot inspect external ancestor npm manifest {}: {err}",
                path.display()
            )));
        }
    };
    let meta = file.metadata().map_err(|err| {
        GroveError::Operational(format!(
            "cannot inspect external ancestor npm manifest {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(GroveError::Operational(format!(
            "refusing `npm ci`: external ancestor npm manifest {} is not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_SMALL_FILE_BYTES + 1);
    limited.read_to_end(&mut buf).map_err(|err| {
        GroveError::Operational(format!(
            "cannot read external ancestor npm manifest {}: {err}",
            path.display()
        ))
    })?;
    if buf.len() as u64 > MAX_SMALL_FILE_BYTES {
        return Err(GroveError::Operational(format!(
            "external ancestor npm manifest {} exceeds size limit ({MAX_SMALL_FILE_BYTES} bytes); refusing `npm ci` because npm could promote its project root outside the worktree",
            path.display()
        )));
    }
    let text = String::from_utf8(buf).map_err(|err| {
        GroveError::Operational(format!(
            "cannot decode external ancestor npm manifest {} as UTF-8: {err}",
            path.display()
        ))
    })?;
    Ok(Some(text))
}

fn check_external_npm_ancestors(
    worktree_path: &Path,
    target_dir_rel: &Path,
    effective_dir_rel: &Path,
    has_in_wt_pkg_json: bool,
    npm_bin: Option<&Path>,
    tool_env: Option<&SanitizedToolEnv>,
    deadline: Option<Instant>,
) -> Result<ExternalAncestorCheck, GroveError> {
    let canon_wt = canonicalize_best_effort(worktree_path);
    let mut check_paths: Vec<PathBuf> = Vec::new();
    let target_abs = if target_dir_rel.as_os_str().is_empty() {
        canon_wt.clone()
    } else {
        canon_wt.join(target_dir_rel)
    };
    check_paths.push(target_abs);
    if effective_dir_rel != target_dir_rel {
        let eff_abs = if effective_dir_rel.as_os_str().is_empty() {
            canon_wt.clone()
        } else {
            canon_wt.join(effective_dir_rel)
        };
        check_paths.push(eff_abs);
    }

    let target_label = if target_dir_rel.as_os_str().is_empty() {
        ".".to_string()
    } else {
        target_dir_rel.display().to_string()
    };

    let mut cur = canon_wt.parent();
    while let Some(anc) = cur {
        if let Some(sig) = SignalTrapGuard::take_signal() {
            return Ok(ExternalAncestorCheck::Interrupted(sig));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(ExternalAncestorCheck::TimedOut);
        }

        if !has_in_wt_pkg_json {
            let nm_path = anc.join("node_modules");
            match fs::symlink_metadata(&nm_path) {
                Ok(_) => {
                    return Err(GroveError::Operational(format!(
                        "refusing `npm ci`: worktree has no package.json for `{target_label}` and external ancestor {} contains node_modules, so npm would promote its project root outside the worktree",
                        anc.display(),
                    )));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::PermissionDenied
                            | io::ErrorKind::NotADirectory
                    ) => {}
                Err(err) => {
                    return Err(GroveError::Operational(format!(
                        "cannot inspect external ancestor {}: {err}",
                        nm_path.display()
                    )));
                }
            }
        }

        let pkg_path = anc.join("package.json");
        match fs::symlink_metadata(&pkg_path) {
            Ok(_) => {
                if !has_in_wt_pkg_json {
                    return Err(GroveError::Operational(format!(
                        "refusing `npm ci`: worktree has no package.json for `{target_label}` and external ancestor {} contains package.json, so npm would promote its project root outside the worktree",
                        anc.display(),
                    )));
                }
                let Some(text) = read_external_package_json_capped(&pkg_path)? else {
                    cur = anc.parent();
                    continue;
                };
                let raw_patterns = parse_npm_workspace_patterns_from_str(&text).map_err(|err| {
                    GroveError::Operational(format!(
                        "cannot parse external ancestor npm manifest {}: {err}",
                        pkg_path.display()
                    ))
                })?;
                if !raw_patterns.iter().all(String::is_empty) {
                    let rel_candidates: Vec<PathBuf> = check_paths
                        .iter()
                        .filter_map(|p| p.strip_prefix(anc).ok().map(Path::to_path_buf))
                        .filter(|p| !p.as_os_str().is_empty())
                        .collect();
                    let located_resolver = npm_bin.and_then(|bin| {
                        locate_npm_map_workspaces(bin, tool_env).map(|mw_dir| (bin, mw_dir))
                    });
                    let resolved = if let Some((bin, mw_dir)) = located_resolver {
                        let Some(node_bin) = locate_node_for_npm(bin, tool_env) else {
                            return Err(GroveError::Operational(format!(
                                "refusing `npm ci`: located npm workspace resolver at {} for `{}` while checking external ancestor {}, but could not locate `node` to execute it",
                                mw_dir.display(),
                                bin.display(),
                                pkg_path.display()
                            )));
                        };
                        match invoke_npm_map_workspaces(
                            &node_bin, &mw_dir, anc, tool_env, deadline,
                        )? {
                            MapWorkspacesInvokeOutcome::Resolved(exact) => {
                                ResolvedNpmWorkspaces::ExactSet(exact)
                            }
                            MapWorkspacesInvokeOutcome::TimedOut => {
                                return Ok(ExternalAncestorCheck::TimedOut);
                            }
                            MapWorkspacesInvokeOutcome::Interrupted(sig) => {
                                return Ok(ExternalAncestorCheck::Interrupted(sig));
                            }
                        }
                    } else if has_ambiguous_or_extglob_workspace_patterns(&raw_patterns) {
                        return Err(GroveError::Operational(format!(
                            "refusing `npm ci`: external ancestor workspace manifest {} uses patterns that cannot be resolved safely without `@npmcli/map-workspaces`",
                            pkg_path.display()
                        )));
                    } else {
                        let matcher = NpmWorkspaceMatcher::from_raw_patterns(&raw_patterns)
                            .map_err(|err| {
                                GroveError::Operational(format!(
                                    "cannot parse external ancestor workspace manifest {}: {err}",
                                    pkg_path.display()
                                ))
                            })?;
                        ResolvedNpmWorkspaces::Matcher(matcher)
                    };

                    if rel_candidates.iter().any(|rel| resolved.is_member(rel)) {
                        return Err(GroveError::Operational(format!(
                            "refusing `npm ci`: external ancestor workspace root {} outside worktree selects `{target_label}` and cannot be safely backed up",
                            anc.display(),
                        )));
                    }
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::NotADirectory
                ) => {}
            Err(err) => {
                return Err(GroveError::Operational(format!(
                    "cannot inspect external ancestor {}: {err}",
                    pkg_path.display()
                )));
            }
        }

        cur = anc.parent();
    }

    Ok(ExternalAncestorCheck::Safe)
}

fn resolve_effective_npm_root(
    wt_root: &SafeRoot,
    worktree_path: &Path,
    target_dir_rel: &Path,
    npm_bin: Option<&Path>,
    tool_env: Option<&SanitizedToolEnv>,
    deadline: Option<Instant>,
) -> Result<EffectiveNpmRootResolution, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(EffectiveNpmRootResolution::Interrupted(sig));
    }
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(EffectiveNpmRootResolution::TimedOut);
    }

    // 1. Locate npm's initial local prefix inside the worktree: if `target_dir_rel` lacks a
    //    `package.json`, npm's `findPrefix` walks upward to the nearest ancestor containing
    //    `package.json` (once `node_modules` is backed up, only `package.json` anchors it).
    let mut initial_dir_rel = target_dir_rel.to_path_buf();
    let mut has_in_wt_pkg_json = false;
    loop {
        let pkg_rel = join_rel(&initial_dir_rel, "package.json");
        match wt_root.lstat(&pkg_rel)? {
            Some(meta) if meta.is_symlink || meta.is_dir => {
                return Err(GroveError::SafetyRefusal(format!(
                    "cannot inspect npm manifest {}: refusing symlink or non-regular file",
                    pkg_rel.display()
                )));
            }
            Some(_) => {
                has_in_wt_pkg_json = true;
                break;
            }
            None => {
                if initial_dir_rel.as_os_str().is_empty() {
                    break;
                }
                initial_dir_rel = initial_dir_rel
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_default();
            }
        }
    }
    let effective_initial = if has_in_wt_pkg_json {
        initial_dir_rel
    } else {
        target_dir_rel.to_path_buf()
    };

    // 2. If `effective_initial` is nested inside the worktree, check in-worktree ancestors from
    //    nearest to farthest for a workspace root whose resolved workspaces include it, matching
    //    npm 10.9.4 `@npmcli/config`'s `localPrefix` lookup. npm returns at the first matching
    //    ancestor, so an in-worktree match stops before npm can ever inspect external ancestors.
    if has_in_wt_pkg_json && !effective_initial.as_os_str().is_empty() {
        let mut ancestors: Vec<PathBuf> = Vec::new();
        let mut cur = effective_initial.parent();
        while let Some(p) = cur {
            ancestors.push(p.to_path_buf());
            if p.as_os_str().is_empty() {
                break;
            }
            cur = p.parent();
        }

        for anc in ancestors {
            let anc_pkg = join_rel(&anc, "package.json");
            match wt_root.lstat(&anc_pkg)? {
                None => continue,
                Some(meta) if meta.is_symlink || meta.is_dir => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "cannot inspect ancestor npm manifest {}: refusing symlink or non-regular file",
                        anc_pkg.display()
                    )));
                }
                Some(_) => {}
            }
            let ws = match resolve_npm_workspaces(
                wt_root,
                worktree_path,
                &anc,
                npm_bin,
                tool_env,
                deadline,
            )? {
                NpmWorkspaceResolution::Resolved(ws) => ws,
                NpmWorkspaceResolution::TimedOut => {
                    return Ok(EffectiveNpmRootResolution::TimedOut);
                }
                NpmWorkspaceResolution::Interrupted(sig) => {
                    return Ok(EffectiveNpmRootResolution::Interrupted(sig));
                }
            };
            let sub_rel = if anc.as_os_str().is_empty() {
                effective_initial.as_path()
            } else {
                effective_initial
                    .strip_prefix(&anc)
                    .unwrap_or(effective_initial.as_path())
            };
            if ws.is_member(sub_rel) {
                return Ok(EffectiveNpmRootResolution::Resolved(EffectiveNpmRoot {
                    dir_rel: anc,
                    workspaces: ws,
                }));
            }
        }
    }

    // 3. No in-worktree ancestor matched (or no in-worktree `package.json` exists), so npm's
    //    prefix/workspace search can reach external ancestors above the worktree. Refuse `npm ci`
    //    if an external ancestor would promote npm's prefix outside the worktree where Grove
    //    cannot safely back up `node_modules`.
    match check_external_npm_ancestors(
        worktree_path,
        target_dir_rel,
        &effective_initial,
        has_in_wt_pkg_json,
        npm_bin,
        tool_env,
        deadline,
    )? {
        ExternalAncestorCheck::Safe => {}
        ExternalAncestorCheck::TimedOut => return Ok(EffectiveNpmRootResolution::TimedOut),
        ExternalAncestorCheck::Interrupted(sig) => {
            return Ok(EffectiveNpmRootResolution::Interrupted(sig));
        }
    }

    // 4. Standalone target (or root target): resolve workspaces at `effective_initial`.
    let workspaces = match resolve_npm_workspaces(
        wt_root,
        worktree_path,
        &effective_initial,
        npm_bin,
        tool_env,
        deadline,
    )? {
        NpmWorkspaceResolution::Resolved(ws) => ws,
        NpmWorkspaceResolution::TimedOut => return Ok(EffectiveNpmRootResolution::TimedOut),
        NpmWorkspaceResolution::Interrupted(sig) => {
            return Ok(EffectiveNpmRootResolution::Interrupted(sig));
        }
    };
    Ok(EffectiveNpmRootResolution::Resolved(EffectiveNpmRoot {
        dir_rel: effective_initial,
        workspaces,
    }))
}

// ---------------------------------------------------------------------------
// Package Manager Execution (§6.3)
// ---------------------------------------------------------------------------

enum InstallOutcome {
    Success,
    Failed(String),
    TimedOut,
    Interrupted(i32),
    HelpersSurvived,
}

struct EcosystemInstallResult {
    outcome: InstallOutcome,
    npm_root: Option<EffectiveNpmRoot>,
    pre_install_npm_hash: Option<String>,
    timeout_stage: Option<&'static str>,
    committed_backup_paths: Vec<String>,
    invalidated_marker_keys: Vec<String>,
    verified_unchanged_peers: HashSet<String>,
}

type ActiveRecordWriter<'a> = dyn FnMut(&Path, &ActiveInstallRecord) -> Result<(), GroveError> + 'a;
type SentinelUnlinker<'a> = dyn FnMut(&Path) -> io::Result<()> + 'a;

fn combine_post_install_errors(
    helper_persist_err: Option<GroveError>,
    sentinel_cleanup_err: Option<GroveError>,
) -> Option<GroveError> {
    match (helper_persist_err, sentinel_cleanup_err) {
        (Some(persist_err), Some(sentinel_err)) => Some(GroveError::Operational(format!(
            "failed to persist surviving helpers ({persist_err}); additionally {sentinel_err}"
        ))),
        (Some(persist_err), None) => Some(GroveError::Operational(format!(
            "failed to persist surviving helpers ({persist_err})"
        ))),
        (None, sentinel_err) => sentinel_err,
    }
}

/// Re-checks that HEAD still matches the commit trust approved. Runs between the steps of an
/// installer that executes worktree content more than once (`bundle check`, then `bundle install`).
type HeadGuard<'a> = &'a dyn Fn() -> Result<(), GroveError>;

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install(
    target: &DetectedEcosystem,
    all_detected: &[DetectedEcosystem],
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
) -> Result<EcosystemInstallResult, GroveError> {
    run_ecosystem_install_with_context(
        target,
        all_detected,
        pm_bin,
        wt,
        gitdir,
        tool_env,
        offline_only,
        deadline,
        recorded_installed_paths,
        &[],
        &[],
        &|| Ok(()),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install_with_context(
    target: &DetectedEcosystem,
    all_detected: &[DetectedEcosystem],
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
    pre_install_tracked_extras: &[PathBuf],
    same_root_npm_peers: &[SameRootNpmPeer],
    head_guard: HeadGuard<'_>,
) -> Result<EcosystemInstallResult, GroveError> {
    let mut default_writer =
        |path: &Path, record: &ActiveInstallRecord| write_json_atomic(path, record, 0o600);
    let mut default_persist =
        |active_path: &Path, record: &mut ActiveInstallRecord, helpers: &[SurvivingProcess]| {
            persist_surviving_helpers(active_path, record, helpers)
        };
    run_ecosystem_install_inner(
        target,
        all_detected,
        pm_bin,
        wt,
        gitdir,
        tool_env,
        offline_only,
        deadline,
        recorded_installed_paths,
        pre_install_tracked_extras,
        same_root_npm_peers,
        head_guard,
        &mut default_writer,
        &mut default_persist,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install_with_active_writer(
    target: &DetectedEcosystem,
    all_detected: &[DetectedEcosystem],
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
    write_active_record: &mut ActiveRecordWriter<'_>,
) -> Result<EcosystemInstallResult, GroveError> {
    let mut default_persist =
        |active_path: &Path, record: &mut ActiveInstallRecord, helpers: &[SurvivingProcess]| {
            persist_surviving_helpers(active_path, record, helpers)
        };
    run_ecosystem_install_inner(
        target,
        all_detected,
        pm_bin,
        wt,
        gitdir,
        tool_env,
        offline_only,
        deadline,
        recorded_installed_paths,
        &[],
        &[],
        &|| Ok(()),
        write_active_record,
        &mut default_persist,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install_with_hooks(
    target: &DetectedEcosystem,
    all_detected: &[DetectedEcosystem],
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
    write_active_record: &mut ActiveRecordWriter<'_>,
    on_helpers_detected: &mut HelpersDetectedCallback<'_>,
) -> Result<EcosystemInstallResult, GroveError> {
    run_ecosystem_install_inner(
        target,
        all_detected,
        pm_bin,
        wt,
        gitdir,
        tool_env,
        offline_only,
        deadline,
        recorded_installed_paths,
        &[],
        &[],
        &|| Ok(()),
        write_active_record,
        on_helpers_detected,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install_inner(
    target: &DetectedEcosystem,
    all_detected: &[DetectedEcosystem],
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
    pre_install_tracked_extras: &[PathBuf],
    same_root_npm_peers: &[SameRootNpmPeer],
    head_guard: HeadGuard<'_>,
    write_active_record: &mut ActiveRecordWriter<'_>,
    on_helpers_detected: &mut HelpersDetectedCallback<'_>,
) -> Result<EcosystemInstallResult, GroveError> {
    let cwd = if target.dir_rel.as_os_str().is_empty() {
        wt.to_path_buf()
    } else {
        wt.join(&target.dir_rel)
    };

    if target.pm == PackageManager::Bundle {
        // Run `BUNDLE_FROZEN=true bundle check` first; skip `bundle install` if already satisfied (§6.3).
        let check_res = spawn_pgid_command_with_hooks(
            pm_bin,
            &["check"],
            &[("BUNDLE_FROZEN", "true")],
            &cwd,
            gitdir,
            tool_env,
            deadline,
            write_active_record,
            on_helpers_detected,
        )?;
        let post_err = combine_post_install_errors(
            check_res.helper_persist_err,
            check_res.sentinel_cleanup_err,
        );
        if matches!(check_res.outcome, InstallOutcome::HelpersSurvived) {
            let detail = match post_err {
                Some(err) => format!(
                    "installer helper processes or installer lock remained active; preserving recovery state and backup ({err})"
                ),
                None => "installer helper processes or installer lock remained active; preserving recovery state and backup".to_string(),
            };
            return Err(GroveError::Operational(detail));
        }
        if let Some(err) = post_err {
            return Err(err);
        }
        match check_res.outcome {
            InstallOutcome::Success => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::Success,
                    npm_root: None,
                    pre_install_npm_hash: None,
                    timeout_stage: None,
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
            InstallOutcome::TimedOut => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::TimedOut,
                    npm_root: None,
                    pre_install_npm_hash: None,
                    timeout_stage: None,
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
            InstallOutcome::Interrupted(sig) => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::Interrupted(sig),
                    npm_root: None,
                    pre_install_npm_hash: None,
                    timeout_stage: None,
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
            InstallOutcome::HelpersSurvived => unreachable!(),
            InstallOutcome::Failed(_) => {
                // `bundle check` ran the Gemfile of the approved commit. Do not run
                // `bundle install` on whatever commit HEAD moved to meanwhile.
                head_guard()?;
            }
        }
    }

    let (npm_root, pre_install_npm_hash, npm_backup) = if target.pm == PackageManager::Npm {
        // Always resolve the effective npm root and workspace set immediately before backup
        // creation so any manifest/workspace edits made by an earlier target's lifecycle script
        // are reflected in both the backup scope and external-promotion enforcement.
        let wt_root = SafeRoot::open(wt)?;
        let effective = match resolve_effective_npm_root(
            &wt_root,
            wt,
            &target.dir_rel,
            Some(pm_bin),
            Some(tool_env),
            Some(deadline),
        )? {
            EffectiveNpmRootResolution::Resolved(root) => root,
            EffectiveNpmRootResolution::TimedOut => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::TimedOut,
                    npm_root: None,
                    pre_install_npm_hash: None,
                    timeout_stage: Some("npm workspace resolution"),
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
            EffectiveNpmRootResolution::Interrupted(sig) => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::Interrupted(sig),
                    npm_root: None,
                    pre_install_npm_hash: None,
                    timeout_stage: None,
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
        };
        let backup = match ActiveNpmBackup::create(
            gitdir,
            wt,
            &effective.dir_rel,
            &effective.workspaces,
            recorded_installed_paths,
            all_detected,
            Some(deadline),
        )? {
            NpmBackupCreateOutcome::Created(backup) => backup,
            NpmBackupCreateOutcome::TimedOut => {
                return Ok(EcosystemInstallResult {
                    outcome: InstallOutcome::TimedOut,
                    npm_root: Some(effective),
                    pre_install_npm_hash: None,
                    timeout_stage: Some("npm backup"),
                    committed_backup_paths: Vec::new(),
                    invalidated_marker_keys: Vec::new(),
                    verified_unchanged_peers: HashSet::new(),
                });
            }
        };
        // Capture the effective fingerprint immediately before spawning `npm ci` (after any
        // earlier target's scripts have finished, and before `npm ci`'s own lifecycle scripts run).
        let pre_hash = compute_npm_ecosystem_hash(
            &wt_root,
            target,
            &effective.dir_rel,
            pre_install_tracked_extras,
        );
        (Some(effective), Some(pre_hash), backup)
    } else {
        (None, None, None)
    };

    let (args, extra_env): (Vec<&str>, Vec<(&str, &str)>) = match target.pm {
        PackageManager::Pnpm => {
            let args = if offline_only {
                vec!["install", "--frozen-lockfile", "--offline"]
            } else {
                vec!["install", "--frozen-lockfile", "--prefer-offline"]
            };
            (args, vec![("npm_config_confirm_modules_purge", "false")])
        }
        PackageManager::Bun => {
            let args = if offline_only {
                vec!["install", "--frozen-lockfile", "--offline"]
            } else {
                vec!["install", "--frozen-lockfile"]
            };
            (args, Vec::new())
        }
        PackageManager::Npm => {
            let args = if offline_only {
                vec![
                    "ci",
                    "--offline",
                    "--no-audit",
                    "--no-fund",
                    "--dry-run=false",
                    "--package-lock-only=false",
                ]
            } else {
                vec![
                    "ci",
                    "--prefer-offline",
                    "--no-audit",
                    "--no-fund",
                    "--dry-run=false",
                    "--package-lock-only=false",
                ]
            };
            (
                args,
                vec![
                    ("npm_config_dry_run", "false"),
                    ("npm_config_package_lock_only", "false"),
                ],
            )
        }
        PackageManager::Yarn(YarnFlavor::Berry) => {
            let env = if offline_only {
                vec![("YARN_ENABLE_NETWORK", "false")]
            } else {
                Vec::new()
            };
            (vec!["install", "--immutable"], env)
        }
        PackageManager::Yarn(YarnFlavor::Classic) => {
            let args = if offline_only {
                vec!["install", "--frozen-lockfile", "--offline"]
            } else {
                vec!["install", "--frozen-lockfile"]
            };
            (args, Vec::new())
        }
        PackageManager::Uv => {
            let args = if offline_only {
                vec!["sync", "--frozen", "--offline"]
            } else {
                vec!["sync", "--frozen"]
            };
            (args, Vec::new())
        }
        PackageManager::Bundle => {
            let args = if offline_only {
                vec!["install", "--local"]
            } else {
                vec!["install"]
            };
            (args, vec![("BUNDLE_FROZEN", "true")])
        }
    };

    let cmd_res = match spawn_pgid_command_with_hooks(
        pm_bin,
        &args,
        &extra_env,
        &cwd,
        gitdir,
        tool_env,
        deadline,
        write_active_record,
        on_helpers_detected,
    ) {
        Ok(res) => res,
        Err(err) => {
            if let Some(backup) = npm_backup {
                if let Err(restore_err) = backup.restore(wt) {
                    return Err(GroveError::Operational(format!(
                        "{err}; additionally failed to restore npm backup ({restore_err})"
                    )));
                }
            }
            return Err(err);
        }
    };
    let outcome = cmd_res.outcome;
    let post_err =
        combine_post_install_errors(cmd_res.helper_persist_err, cmd_res.sentinel_cleanup_err);

    let commit_result = match (&outcome, npm_backup) {
        (InstallOutcome::Success, Some(backup)) => {
            let matching_same_root_peers: Vec<SameRootNpmPeer> = npm_root
                .as_ref()
                .map(|root| {
                    same_root_npm_peers
                        .iter()
                        .filter(|p| p.effective_dir_rel == root.dir_rel)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            match backup.commit(wt, &matching_same_root_peers) {
                Ok(res) => res,
                Err(commit_err) => {
                    if let Some(extra_err) = post_err {
                        return Err(GroveError::Operational(format!(
                            "{commit_err}; additionally {extra_err}"
                        )));
                    }
                    return Err(commit_err);
                }
            }
        }
        (
            InstallOutcome::Failed(_) | InstallOutcome::TimedOut | InstallOutcome::Interrupted(_),
            Some(backup),
        ) => match backup.restore(wt) {
            Ok(()) => NpmBackupCommitResult {
                committed_paths: Vec::new(),
                invalidated_marker_keys: Vec::new(),
                verified_unchanged_peers: HashSet::new(),
            },
            Err(restore_err) => {
                if let Some(extra_err) = post_err {
                    return Err(GroveError::Operational(format!(
                        "{restore_err}; additionally {extra_err}"
                    )));
                }
                return Err(restore_err);
            }
        },
        (InstallOutcome::HelpersSurvived, _) => {
            let detail = match post_err {
                Some(err) => format!(
                    "installer helper processes or installer lock remained active; preserving recovery state and backup ({err})"
                ),
                None => "installer helper processes or installer lock remained active; preserving recovery state and backup".to_string(),
            };
            return Err(GroveError::Operational(detail));
        }
        (_, None) => NpmBackupCommitResult {
            committed_paths: Vec::new(),
            invalidated_marker_keys: Vec::new(),
            verified_unchanged_peers: HashSet::new(),
        },
    };

    if let Some(err) = post_err {
        return Err(err);
    }

    Ok(EcosystemInstallResult {
        outcome,
        npm_root,
        pre_install_npm_hash,
        timeout_stage: None,
        committed_backup_paths: commit_result.committed_paths,
        invalidated_marker_keys: commit_result.invalidated_marker_keys,
        verified_unchanged_peers: commit_result.verified_unchanged_peers,
    })
}

#[derive(Debug)]
enum SubprocessOutcome {
    Exited {
        status: ExitStatus,
        log_tail: String,
    },
    SpawnFailed(io::Error),
    TimedOut,
    Interrupted(i32),
    HelpersSurvived,
}

struct SubprocessRunResult {
    outcome: SubprocessOutcome,
    sentinel_cleanup_err: Option<GroveError>,
    helper_persist_err: Option<GroveError>,
}

struct SpawnCommandResult {
    outcome: InstallOutcome,
    sentinel_cleanup_err: Option<GroveError>,
    helper_persist_err: Option<GroveError>,
}

type HelpersDetectedCallback<'a> =
    dyn FnMut(&Path, &mut ActiveInstallRecord, &[SurvivingProcess]) -> Result<(), GroveError> + 'a;

fn persist_surviving_helpers(
    active_path: &Path,
    record: &mut ActiveInstallRecord,
    helpers: &[SurvivingProcess],
) -> Result<(), GroveError> {
    record.helpers_survived = true;
    merge_surviving_members(&mut record.surviving_members, helpers);
    record.surviving_members.sort_by_key(|p| p.pid);
    write_json_atomic(active_path, record, 0o600)
}

fn install_group_lock_still_held(lock_path: Option<&Path>) -> bool {
    let Some(lp) = lock_path else {
        return false;
    };
    let wait_end = Instant::now() + Duration::from_millis(50);
    loop {
        match probe_install_group_lock(lp) {
            Ok(InstallGroupLockState::NotHeld) => return false,
            Ok(InstallGroupLockState::Held) if Instant::now() < wait_end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(InstallGroupLockState::Held | InstallGroupLockState::Uninspectable) | Err(_) => {
                return true;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pgid_subprocess(
    bin: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
    active_install_gitdir: Option<&Path>,
    on_helpers_detected: Option<&mut HelpersDetectedCallback<'_>>,
) -> Result<SubprocessOutcome, GroveError> {
    let mut default_writer =
        |path: &Path, record: &ActiveInstallRecord| write_json_atomic(path, record, 0o600);
    let res = run_pgid_subprocess_with_active_writer(
        bin,
        args,
        extra_env,
        cwd,
        tool_env,
        deadline,
        active_install_gitdir,
        on_helpers_detected,
        &mut default_writer,
    )?;
    if let Some(err) = res.helper_persist_err {
        return Err(err);
    }
    if let Some(err) = res.sentinel_cleanup_err {
        return Err(err);
    }
    Ok(res.outcome)
}

#[allow(clippy::too_many_arguments)]
fn run_pgid_subprocess_with_active_writer(
    bin: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
    active_install_gitdir: Option<&Path>,
    on_helpers_detected: Option<&mut HelpersDetectedCallback<'_>>,
    write_active_record: &mut ActiveRecordWriter<'_>,
) -> Result<SubprocessRunResult, GroveError> {
    let mut default_unlink = |path: &Path| fs::remove_file(path);
    run_pgid_subprocess_with_hooks(
        bin,
        args,
        extra_env,
        cwd,
        tool_env,
        deadline,
        active_install_gitdir,
        on_helpers_detected,
        write_active_record,
        &mut default_unlink,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_pgid_subprocess_with_hooks(
    bin: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
    active_install_gitdir: Option<&Path>,
    mut on_helpers_detected: Option<&mut HelpersDetectedCallback<'_>>,
    write_active_record: &mut ActiveRecordWriter<'_>,
    unlink_sentinel: &mut SentinelUnlinker<'_>,
) -> Result<SubprocessRunResult, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(SubprocessRunResult {
            outcome: SubprocessOutcome::Interrupted(sig),
            sentinel_cleanup_err: None,
            helper_persist_err: None,
        });
    }
    if Instant::now() >= deadline {
        return Ok(SubprocessRunResult {
            outcome: SubprocessOutcome::TimedOut,
            sentinel_cleanup_err: None,
            helper_persist_err: None,
        });
    }

    // Redirect child stdout + stderr to a private temp log file so hook stdout stays clean
    // and grandchildren holding descriptors never hang pipe readers (§6.1).
    let log_guard = TempLogFile::create()?;
    let stdout_stdio = log_guard.dup_stdio()?;
    let stderr_stdio = log_guard.dup_stdio()?;

    // Acquire an inherited advisory `flock` on `<gitdir>/grove-install-group.lock` when tracking
    // an active install. `FD_CLOEXEC` is cleared ONLY in the child's `pre_exec` hook, and the
    // parent closes its copy immediately after `spawn()`, so the kernel holds the lock as long as
    // any spawned process retains the inherited descriptor — even if Grove crashes before writing
    // `grove-active-install.json` or `surviving_members`, or if a descendant changes session/PGID
    // while keeping inherited FDs open.
    //
    // POSIX limitation: PGID checks + an inherited `flock` do NOT guarantee that every descendant
    // exited; a detached worker that both moves to a new session/process group AND closes extra
    // file descriptors (e.g. Python `subprocess.Popen(..., start_new_session=True, close_fds=True)`)
    // is neither in `pgid` nor holding this lock.
    let active_path = active_install_gitdir.map(|gd| gd.join("grove-active-install.json"));
    let pre_spawn_sentinel_path =
        active_install_gitdir.map(|gd| gd.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL));
    let lock_path = active_install_gitdir.map(|gd| gd.join(INSTALL_GROUP_LOCK_NAME));
    let install_token = if active_path.is_some() {
        Some(generate_install_token()?)
    } else {
        None
    };
    let parent_lock_file = match lock_path.as_deref() {
        Some(lp) => Some(acquire_install_group_lock(lp)?),
        None => None,
    };
    let child_lock_fd = parent_lock_file.as_ref().map(AsRawFd::as_raw_fd);

    // Persist BOTH a separate durable pre-spawn sentinel file (`grove-active-install.pre-spawn`)
    // AND a `pre_spawn: true` record in `grove-active-install.json` BEFORE spawning the installer.
    // The separate sentinel is unlinked ONLY after the post-spawn `grove-active-install.json`
    // write returns `Ok(())` (both `renameat` and directory `fsync` succeeded). If the post-spawn
    // write returns `Err` for ANY reason (including a post-rename directory `fsync` failure that
    // already replaced `grove-active-install.json` with `pre_spawn: false`), the separate sentinel
    // remains on disk so crash recovery still fails closed.
    if let Some(ref sentinel_path) = pre_spawn_sentinel_path {
        if let Some(gd) = active_install_gitdir {
            let gd_root = SafeRoot::open(gd)?;
            if let Err(err) = gd_root.write_atomic_replace(
                Path::new(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
                b"1\n",
                0o600,
                true,
            ) {
                drop(parent_lock_file);
                let _ = fs::remove_file(sentinel_path);
                if let Some(ref lp) = lock_path {
                    let _ = fs::remove_file(lp);
                }
                return Err(err);
            }
        }
    }
    if let Some(ref path) = active_path {
        let pre_spawn_record = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid: 0,
            started_at_os: String::new(),
            pre_spawn: true,
            helpers_survived: false,
            surviving_members: Vec::new(),
            lock_file: Some(INSTALL_GROUP_LOCK_NAME.to_string()),
            install_token: install_token.clone(),
        };
        if let Err(err) = write_active_record(path, &pre_spawn_record) {
            drop(parent_lock_file);
            let _ = fs::remove_file(path);
            if let Some(ref sp) = pre_spawn_sentinel_path {
                let _ = fs::remove_file(sp);
            }
            if let Some(ref lp) = lock_path {
                let _ = fs::remove_file(lp);
            }
            return Err(err);
        }
    }

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .env("PATH", &tool_env.path)
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);

    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(ref token) = install_token {
        cmd.env(GROVE_ACTIVE_INSTALL_TOKEN_ENV, token);
    } else {
        cmd.env_remove(GROVE_ACTIVE_INSTALL_TOKEN_ENV);
    }

    unsafe {
        cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(fd) = child_lock_fd {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => {
            // Release parent handle immediately so only the spawned installer (and any
            // descendants that keep the inherited descriptor open) holds the flock.
            drop(parent_lock_file);
            c
        }
        Err(err) => {
            drop(parent_lock_file);
            if let Some(ref path) = active_path {
                let _ = fs::remove_file(path);
            }
            if let Some(ref sp) = pre_spawn_sentinel_path {
                let _ = fs::remove_file(sp);
            }
            if let Some(ref lp) = lock_path {
                let _ = fs::remove_file(lp);
            }
            return Ok(SubprocessRunResult {
                outcome: SubprocessOutcome::SpawnFailed(err),
                sentinel_cleanup_err: None,
                helper_persist_err: None,
            });
        }
    };
    let pgid = child.id();
    let leader_start = query_process_start_id(pgid).unwrap_or_default();

    let mut active_record: Option<ActiveInstallRecord> = None;
    let mut sentinel_unlink_pending = false;
    if let Some(ref path) = active_path {
        let record = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid,
            started_at_os: leader_start.clone(),
            pre_spawn: false,
            helpers_survived: false,
            surviving_members: Vec::new(),
            lock_file: Some(INSTALL_GROUP_LOCK_NAME.to_string()),
            install_token: install_token.clone(),
        };
        if let Err(err) = write_active_record(path, &record) {
            let verified = verified_identities_for_unreaped_child(pgid, &leader_start);
            terminate_process_group(pgid, Some(&mut child), &verified);
            let group_still_active = pgid > 1 && pgid_has_active_processes(pgid);
            let lock_still_held = install_group_lock_still_held(lock_path.as_deref());
            if group_still_active || lock_still_held {
                // Retain the separate `grove-active-install.pre-spawn` sentinel on disk so
                // recovery fails closed even if `write_active_record` replaced
                // `grove-active-install.json` with `pre_spawn: false` before returning a
                // post-publication sync error AND a surviving helper closed its lock FD.
                return Ok(SubprocessRunResult {
                    outcome: SubprocessOutcome::HelpersSurvived,
                    sentinel_cleanup_err: None,
                    helper_persist_err: None,
                });
            }
            let _ = fs::remove_file(path);
            if let Some(ref lp) = lock_path {
                let _ = fs::remove_file(lp);
            }
            if let Some(ref sp) = pre_spawn_sentinel_path {
                if let Err(rm_err) = unlink_sentinel(sp) {
                    if rm_err.kind() != io::ErrorKind::NotFound {
                        return Err(GroveError::Operational(format!(
                            "{err}; additionally failed to remove pre-spawn sentinel {} after installer stopped ({rm_err}); manual cleanup required before next hydrate",
                            sp.display()
                        )));
                    }
                }
            }
            return Err(err);
        }
        if let Some(ref sp) = pre_spawn_sentinel_path {
            if let Err(rm_err) = unlink_sentinel(sp) {
                if rm_err.kind() != io::ErrorKind::NotFound {
                    sentinel_unlink_pending = true;
                }
            }
        }
        active_record = Some(record);
    }

    let mut record_helpers = |active_path: Option<&Path>,
                              active_record: &mut Option<ActiveInstallRecord>,
                              helpers: &[SurvivingProcess]|
     -> Result<(), GroveError> {
        if helpers.is_empty() {
            return Ok(());
        }
        if let (Some(path), Some(record)) = (active_path, active_record.as_mut()) {
            if let Some(cb) = on_helpers_detected.as_deref_mut() {
                cb(path, record, helpers)?;
            } else {
                persist_surviving_helpers(path, record, helpers)?;
            }
        }
        Ok(())
    };

    let mut helper_persist_err: Option<GroveError> = None;
    let result = loop {
        if child_exited_without_reaping(pgid)? {
            // Leader exited, but is STILL UNREAPED (`WNOWAIT`): the kernel cannot recycle its
            // PID or PGID yet. Snapshot live helpers in `pgid` and persist their identities
            // into `grove-active-install.json` BEFORE reaping `child` and BEFORE signaling `-pgid`.
            let mut helpers: Vec<SurvivingProcess> = if pgid > 1 {
                list_live_process_group_members(pgid)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|m| m.pid != pgid)
                    .collect()
            } else {
                Vec::new()
            };
            helpers.sort_by_key(|m| m.pid);
            helpers.dedup_by_key(|m| m.pid);

            if let Err(err) = record_helpers(active_path.as_deref(), &mut active_record, &helpers) {
                helper_persist_err = Some(err);
            }

            let status = child.wait()?;

            let mut group_still_active = false;
            if !helpers.is_empty() {
                terminate_process_group(pgid, None, &helpers);
                group_still_active = pgid > 1 && pgid_has_active_processes(pgid);
            } else if pgid > 1 && pgid_has_active_processes(pgid) {
                group_still_active = true;
            }

            if group_still_active || install_group_lock_still_held(lock_path.as_deref()) {
                break SubprocessOutcome::HelpersSurvived;
            }
            let log_tail = log_guard.read_tail(MAX_INSTALL_LOG_TAIL_BYTES);
            break SubprocessOutcome::Exited { status, log_tail };
        }

        if let Some(sig) = SignalTrapGuard::take_signal() {
            let verified = verified_identities_for_unreaped_child(pgid, &leader_start);
            let helpers: Vec<SurvivingProcess> =
                verified.iter().filter(|m| m.pid != pgid).cloned().collect();
            if let Err(err) = record_helpers(active_path.as_deref(), &mut active_record, &helpers) {
                helper_persist_err = Some(err);
            }
            terminate_process_group(pgid, Some(&mut child), &verified);
            if (pgid > 1 && pgid_has_active_processes(pgid))
                || install_group_lock_still_held(lock_path.as_deref())
            {
                break SubprocessOutcome::HelpersSurvived;
            }
            break SubprocessOutcome::Interrupted(sig);
        }

        let now = Instant::now();
        if now >= deadline {
            let verified = verified_identities_for_unreaped_child(pgid, &leader_start);
            let helpers: Vec<SurvivingProcess> =
                verified.iter().filter(|m| m.pid != pgid).cloned().collect();
            if let Err(err) = record_helpers(active_path.as_deref(), &mut active_record, &helpers) {
                helper_persist_err = Some(err);
            }
            terminate_process_group(pgid, Some(&mut child), &verified);
            if (pgid > 1 && pgid_has_active_processes(pgid))
                || install_group_lock_still_held(lock_path.as_deref())
            {
                break SubprocessOutcome::HelpersSurvived;
            }
            break SubprocessOutcome::TimedOut;
        }

        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(INSTALL_POLL_INTERVAL.min(remaining));
    };

    let mut sentinel_cleanup_err = None;
    if matches!(result, SubprocessOutcome::HelpersSurvived) {
        if let (Some(ref path), Some(mut record)) = (active_path, active_record) {
            record.helpers_survived = true;
            let mut known = record.surviving_members.clone();
            if !leader_start.is_empty() {
                merge_surviving_members(
                    &mut known,
                    &[SurvivingProcess {
                        pid: pgid,
                        started_at_os: leader_start.clone(),
                    }],
                );
            }
            if let Some(members) = list_live_process_group_members(pgid) {
                if scan_contains_verified_member(&members, &known) {
                    merge_surviving_members(&mut record.surviving_members, &members);
                    record.surviving_members.sort_by_key(|p| p.pid);
                }
            }
            if let Err(err) = write_json_atomic(path, &record, 0o600) {
                if helper_persist_err.is_none() {
                    helper_persist_err = Some(err);
                }
            }
        }
    } else {
        if let Some(path) = active_path {
            let _ = fs::remove_file(path);
        }
        if let Some(lp) = lock_path {
            let _ = fs::remove_file(lp);
        }
        if sentinel_unlink_pending {
            if let Some(ref sp) = pre_spawn_sentinel_path {
                if let Err(rm_err) = unlink_sentinel(sp) {
                    if rm_err.kind() != io::ErrorKind::NotFound {
                        sentinel_cleanup_err = Some(GroveError::Operational(format!(
                            "installer stopped cleanly, but failed to remove pre-spawn sentinel {} ({rm_err}); manual cleanup required before next hydrate",
                            sp.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(SubprocessRunResult {
        outcome: result,
        sentinel_cleanup_err,
        helper_persist_err,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_pgid_command_with_hooks(
    bin: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
    write_active_record: &mut ActiveRecordWriter<'_>,
    on_helpers_detected: &mut HelpersDetectedCallback<'_>,
) -> Result<SpawnCommandResult, GroveError> {
    let run_res = run_pgid_subprocess_with_active_writer(
        bin,
        args,
        extra_env,
        cwd,
        tool_env,
        deadline,
        Some(gitdir),
        Some(on_helpers_detected),
        write_active_record,
    )?;
    let outcome = match run_res.outcome {
        SubprocessOutcome::Exited { status, .. } if status.success() => InstallOutcome::Success,
        SubprocessOutcome::Exited { status, log_tail } => {
            let msg = if log_tail.is_empty() {
                format!(
                    "`{} {}` exited with {status}",
                    bin.display(),
                    args.join(" ")
                )
            } else {
                format!(
                    "`{} {}` exited with {status}: {log_tail}",
                    bin.display(),
                    args.join(" ")
                )
            };
            InstallOutcome::Failed(msg)
        }
        SubprocessOutcome::SpawnFailed(err) => {
            return Err(GroveError::Operational(format!(
                "failed to spawn `{}`: {err}",
                bin.display()
            )));
        }
        SubprocessOutcome::TimedOut => InstallOutcome::TimedOut,
        SubprocessOutcome::Interrupted(sig) => InstallOutcome::Interrupted(sig),
        SubprocessOutcome::HelpersSurvived => InstallOutcome::HelpersSurvived,
    };
    Ok(SpawnCommandResult {
        outcome,
        sentinel_cleanup_err: run_res.sentinel_cleanup_err,
        helper_persist_err: run_res.helper_persist_err,
    })
}

struct TempLogFile {
    path: PathBuf,
    file: fs::File,
}

impl TempLogFile {
    fn create() -> Result<Self, GroveError> {
        let dir = std::env::temp_dir();
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("grove-install-{}-{seq}.log", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        Ok(Self { path, file })
    }

    fn dup_stdio(&self) -> Result<Stdio, GroveError> {
        Ok(Stdio::from(self.file.try_clone()?))
    }

    fn read_capped(&self, max_bytes: u64) -> Result<Vec<u8>, GroveError> {
        let mut f = self.file.try_clone()?;
        let len = f.seek(SeekFrom::End(0))?;
        if len > max_bytes {
            return Err(GroveError::Operational(format!(
                "subprocess stdout exceeded cap of {max_bytes} bytes ({len} bytes)"
            )));
        }
        f.seek(SeekFrom::Start(0))?;
        let mut buf = Vec::with_capacity(len as usize);
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn read_tail(&self, max_bytes: usize) -> String {
        let Ok(mut f) = self.file.try_clone() else {
            return String::new();
        };
        let Ok(len) = f.seek(SeekFrom::End(0)) else {
            return String::new();
        };
        let start = len.saturating_sub(max_bytes as u64);
        if f.seek(SeekFrom::Start(start)).is_err() {
            return String::new();
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            return String::new();
        }
        String::from_utf8_lossy(&buf).trim().to_string()
    }
}

impl Drop for TempLogFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn scan_installed_paths(
    wt_root: &SafeRoot,
    target: &DetectedEcosystem,
    npm_root: Option<&EffectiveNpmRoot>,
    all_detected: &[DetectedEcosystem],
    deadline: Option<Instant>,
) -> Result<Option<Vec<String>>, GroveError> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(None);
    }
    match target.ecosystem {
        Ecosystem::Js => {
            let effective_dir_rel = npm_root
                .map(|r| r.dir_rel.as_path())
                .unwrap_or(target.dir_rel.as_path());
            let npm_workspaces = npm_root.map(|r| &r.workspaces);
            let mut paths = match discover_existing_node_modules(
                wt_root,
                effective_dir_rel,
                npm_workspaces,
                None,
                all_detected,
                deadline,
            )? {
                NodeModulesScan::Found(paths) => paths,
                NodeModulesScan::TimedOut => return Ok(None),
            };
            for pnp in [".pnp.cjs", ".pnp.loader.mjs"] {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return Ok(None);
                }
                let rel = join_rel(&target.dir_rel, pnp);
                if file_exists_regular(wt_root, &rel) {
                    if let Ok(k) = rel_path_key(&rel) {
                        paths.push(k);
                    }
                }
            }
            paths.sort();
            paths.dedup();
            Ok(Some(paths))
        }
        Ecosystem::Python => {
            let venv = join_rel(&target.dir_rel, ".venv");
            if let Ok(Some(meta)) = wt_root.lstat(&venv) {
                if meta.is_dir && !meta.is_symlink {
                    return Ok(Some(vec![rel_path_key(&venv)?]));
                }
            }
            Ok(Some(Vec::new()))
        }
        Ecosystem::Ruby => {
            let vendor = join_rel(&target.dir_rel, "vendor/bundle");
            if let Ok(Some(meta)) = wt_root.lstat(&vendor) {
                if meta.is_dir && !meta.is_symlink {
                    return Ok(Some(vec![rel_path_key(&vendor)?]));
                }
            }
            Ok(Some(Vec::new()))
        }
    }
}

fn fallback_installed_paths(
    wt_root: &SafeRoot,
    target: &DetectedEcosystem,
    npm_dir_rel: Option<&Path>,
) -> Vec<String> {
    let mut paths = Vec::new();
    match target.ecosystem {
        Ecosystem::Js => {
            let effective_dir_rel = npm_dir_rel.unwrap_or(target.dir_rel.as_path());
            let root_nm = join_rel(effective_dir_rel, "node_modules");
            if let Ok(Some(meta)) = wt_root.lstat(&root_nm) {
                if meta.is_dir && !meta.is_symlink {
                    if let Ok(k) = rel_path_key(&root_nm) {
                        paths.push(k);
                    }
                }
            }
            for pnp in [".pnp.cjs", ".pnp.loader.mjs"] {
                let rel = join_rel(&target.dir_rel, pnp);
                if file_exists_regular(wt_root, &rel) {
                    if let Ok(k) = rel_path_key(&rel) {
                        paths.push(k);
                    }
                }
            }
        }
        Ecosystem::Python => {
            let venv = join_rel(&target.dir_rel, ".venv");
            if let Ok(Some(meta)) = wt_root.lstat(&venv) {
                if meta.is_dir && !meta.is_symlink {
                    if let Ok(k) = rel_path_key(&venv) {
                        paths.push(k);
                    }
                }
            }
        }
        Ecosystem::Ruby => {
            let vendor = join_rel(&target.dir_rel, "vendor/bundle");
            if let Ok(Some(meta)) = wt_root.lstat(&vendor) {
                if meta.is_dir && !meta.is_symlink {
                    if let Ok(k) = rel_path_key(&vendor) {
                        paths.push(k);
                    }
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn is_ecosystem_up_to_date(
    wt_root: &SafeRoot,
    marker: &HydratedMarkerRecord,
    target: &DetectedEcosystem,
    current_hash: &str,
) -> bool {
    if is_incomplete_ecosystem_hash(current_hash) {
        return false;
    }
    let key = target.key();
    if marker.ecosystem_hashes.get(&key).map(String::as_str) != Some(current_hash) {
        return false;
    }
    let Some(expected_paths) = marker.installed_paths.get(&key) else {
        return true;
    };
    for rel in expected_paths {
        match wt_root.lstat(Path::new(rel)) {
            Ok(Some(_)) => {}
            _ => return false,
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Main Engine 1 Orchestrator (`run_hydrate`)
// ---------------------------------------------------------------------------

/// Runs the complete Grove v2 hydration pipeline (§6.1–§6.5) with a single
/// end-to-end wall-clock deadline, Gate 0 verification, trust evaluation,
/// Engine 2 local-file sync, Engine 3 port slot isolation, Clean-Tree Guard,
/// post-trust runtime-pin ABI checks, and crash-safe incremental Engine 1 installs.
pub fn run_hydrate(opts: &HydrateOptions) -> Result<HydrateOutcome, GroveError> {
    let is_tty = stdin_is_tty();
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stderr = io::stderr();
    run_hydrate_with_io(opts, is_tty, &mut stdin_lock, &mut stderr)
}

#[doc(hidden)]
#[derive(Default)]
pub struct HydrateRunOverrides<'a> {
    pub grove_home: Option<&'a Path>,
    pub path_env: Option<&'a OsStr>,
    pub before_npm_workspace_resolve: Option<&'a mut dyn FnMut(&mut Instant)>,
    pub after_install: Option<&'a mut dyn FnMut(&mut Instant)>,
}

/// Testable entrypoint for [`run_hydrate`] accepting explicit TTY state and I/O streams
/// for interactive `--trust` confirmation.
pub fn run_hydrate_with_io(
    opts: &HydrateOptions,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<HydrateOutcome, GroveError> {
    run_hydrate_with_io_and_bg_sync(opts, is_tty, input, output, None)
}

#[doc(hidden)]
pub fn run_hydrate_with_overrides(
    opts: &HydrateOptions,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    overrides: HydrateRunOverrides<'_>,
) -> Result<HydrateOutcome, GroveError> {
    run_hydrate_with_io_and_bg_sync(opts, is_tty, input, output, Some(overrides))
}

fn run_hydrate_with_io_and_bg_sync(
    opts: &HydrateOptions,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    overrides: Option<HydrateRunOverrides<'_>>,
) -> Result<HydrateOutcome, GroveError> {
    let grove_home_override = overrides
        .as_ref()
        .and_then(|o| o.grove_home.map(Path::to_path_buf));
    let outcome = run_hydrate_with_io_inner(opts, is_tty, input, output, overrides)?;
    if opts.session_start && !outcome.timed_out {
        if let (Some(repo_id), Some(common_dir), Some(cfg)) = (
            outcome.repo_id.as_deref(),
            outcome.common_dir.as_deref(),
            outcome.effective_config.as_ref(),
        ) {
            let home_res = match grove_home_override {
                Some(path) => GroveHome::ensure_initialized_at(path),
                None => GroveHome::ensure_initialized(),
            };
            if let Ok(home) = home_res {
                crate::sync::spawn_background_sync_if_due(
                    &home,
                    repo_id,
                    common_dir,
                    cfg.sync.auto_sync_interval_minutes,
                );
            }
        }
    }
    Ok(outcome)
}

fn run_hydrate_with_io_inner(
    opts: &HydrateOptions,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    mut overrides: Option<HydrateRunOverrides<'_>>,
) -> Result<HydrateOutcome, GroveError> {
    let start_time = Instant::now();
    let hook_mode = opts.is_hook_mode();

    let mut target_dir =
        resolve_target_dir(opts.target_path.as_deref().or(opts.global_repo.as_deref()))?;

    // Read-only Gate 0 check first so unenrolled repos never create `$GROVE_HOME` or touch disk!
    let home_ro = match overrides.as_ref().and_then(|o| o.grove_home) {
        Some(path) => GroveHome::resolve_readonly_at(path.to_path_buf())?,
        None => GroveHome::resolve_readonly()?,
    };
    let user_config = UserConfig::load_or_default(&home_ro.config_path())?;
    let mut pre_rollback_warnings: Vec<String> = Vec::new();

    let mut gate0 = check_gate0_pure_rust(&target_dir, &user_config)?;
    if matches!(gate0, Gate0Result::Unenrolled | Gate0Result::ForgedBacklink) {
        match try_rollback_dead_quarantine_for_target(
            &home_ro,
            overrides.as_ref().and_then(|o| o.grove_home),
            &user_config,
            &target_dir,
            matches!(gate0, Gate0Result::Unenrolled),
            start_time,
            opts,
        )? {
            PreRollbackOutcome::None => {}
            PreRollbackOutcome::RolledBack {
                restored_target,
                note,
            } => {
                target_dir = restored_target;
                if let Some(w) = note {
                    pre_rollback_warnings.push(w);
                }
                gate0 = check_gate0_pure_rust(&target_dir, &user_config)?;
            }
            PreRollbackOutcome::HookLockTimedOut {
                repo_id,
                common_dir,
                warning,
                effective_config,
            } => {
                pre_rollback_warnings.push(warning);
                return Ok(HydrateOutcome {
                    trust_state: TrustState::Unverified {
                        reason: "lock wait timed out".to_string(),
                    },
                    trust_evaluated: false,
                    slot: None,
                    warnings: pre_rollback_warnings,
                    is_pass_through_skip: false,
                    common_dir: Some(common_dir),
                    gitdir: None,
                    worktree_root: None,
                    effective_config: Some(*effective_config),
                    repo_id: Some(repo_id),
                    hydrated_ecosystems: Vec::new(),
                    skipped_ecosystems: Vec::new(),
                    failed_ecosystems: Vec::new(),
                    timed_out: true,
                });
            }
        }
    }

    let (repo_id, enrollment, common_dir, gitdir, is_main) = match gate0 {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            common_dir,
            gitdir,
            is_main,
        } => (repo_id, enrollment, common_dir, gitdir, is_main),
        Gate0Result::Unenrolled => {
            if hook_mode {
                return Ok(HydrateOutcome::pass_through(TrustState::Unenrolled, None));
            }
            return Err(GroveError::Operational(format!(
                "repository at {} is not enrolled with Grove; run `grove init` first",
                target_dir.display()
            )));
        }
        Gate0Result::MovedPath {
            expected, actual, ..
        } => {
            let msg = format!(
                "enrolled repository moved from {} to {}; re-run `grove init` to update enrollment",
                expected.display(),
                actual.display()
            );
            if hook_mode {
                let mut out = HydrateOutcome::pass_through(TrustState::Unenrolled, Some(actual));
                // A moved repository is a refusal, not a plain unenrolled pass-through: do not
                // chain the saved hook from a path that no longer matches the enrollment.
                out.is_pass_through_skip = false;
                out.warnings.push(msg);
                return Ok(out);
            }
            return Err(GroveError::Operational(msg));
        }
        Gate0Result::ForgedBacklink => {
            let msg = format!(
                "refusing forged or symlinked .git metadata at {}",
                target_dir.display()
            );
            if hook_mode {
                let mut out = HydrateOutcome::pass_through(TrustState::Unenrolled, None);
                out.is_pass_through_skip = false;
                out.warnings.push(msg);
                return Ok(out);
            }
            return Err(GroveError::SafetyRefusal(msg));
        }
    };

    // Fast `--git-post-checkout` `flag == "0"` (file checkout) pass-through skip (§6.1, §6.3).
    if let Some((_, _, ref flag)) = opts.git_post_checkout {
        if flag == "0" {
            return Ok(pass_through_skip_outcome(
                overrides.as_ref().and_then(|o| o.grove_home),
                &user_config,
                &repo_id,
                &enrollment,
                &target_dir,
                common_dir,
                gitdir,
                None,
            ));
        }
    }

    // Fast skip during any in-progress Git operation (§6.3).
    if let Some(op) = detect_in_progress_git_op(&gitdir) {
        return Ok(pass_through_skip_outcome(
            overrides.as_ref().and_then(|o| o.grove_home),
            &user_config,
            &repo_id,
            &enrollment,
            &target_dir,
            common_dir,
            gitdir,
            Some(format!(
                "skipping hydration during in-progress Git operation ({op})"
            )),
        ));
    }

    let git = GitRunner::new();
    let mut warnings = pre_rollback_warnings;

    // Post-Gate-0 remote URL pin verification (§4.2, §6.4).
    match check_remote_url_pin(&git, &common_dir, &enrollment)? {
        RemotePinStatus::Matched => {}
        RemotePinStatus::AddedRemote { actual } => {
            warnings.push(format!(
                "repository added baseline remote `{actual}`; re-run `grove init` to pin it"
            ));
        }
        RemotePinStatus::Changed { expected, actual } => {
            let msg = format!(
                "baseline remote URL changed from `{expected}` to `{}`; re-run `grove init` to re-enroll",
                actual.as_deref().unwrap_or("<none>")
            );
            if hook_mode {
                let mut out =
                    HydrateOutcome::pass_through(TrustState::Unenrolled, Some(common_dir));
                out.is_pass_through_skip = false;
                out.gitdir = Some(gitdir);
                out.repo_id = Some(repo_id);
                out.warnings.push(msg);
                return Ok(out);
            }
            return Err(GroveError::TrustRefusal(msg));
        }
    }

    let worktree_path = resolve_worktree_root(&git, GitMode::PreTrust, &target_dir)?;
    let worktrees = list_worktrees(&git, &common_dir)?;
    let baseline = resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref())?;

    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let bare_primaries =
        bare_primary_worktrees(&worktrees, &baseline, enrollment.env_source.as_deref());
    let is_primary = is_main
        || env_source.as_deref() == Some(worktree_path.as_path())
        || bare_primaries.contains(&worktree_path);

    let prelim_effective =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());

    let mut deadline = compute_wall_clock_deadline(start_time, opts, &prelim_effective);

    let make_outcome = |trust_state: TrustState,
                        slot: Option<SlotAssignment>,
                        warnings: Vec<String>,
                        is_pass_through_skip: bool,
                        effective_config: EffectiveConfig| HydrateOutcome {
        trust_state,
        trust_evaluated: true,
        slot,
        warnings,
        is_pass_through_skip,
        common_dir: Some(common_dir.clone()),
        gitdir: Some(gitdir.clone()),
        worktree_root: Some(worktree_path.clone()),
        effective_config: Some(effective_config),
        repo_id: Some(repo_id.clone()),
        hydrated_ecosystems: Vec::new(),
        skipped_ecosystems: Vec::new(),
        failed_ecosystems: Vec::new(),
        timed_out: false,
    };

    let make_timed_out = |trust_state: TrustState,
                          slot: Option<SlotAssignment>,
                          mut warnings: Vec<String>,
                          effective_config: EffectiveConfig,
                          stage: &str| {
        warnings.push(format!("hydration timed out {stage}"));
        let mut out = make_outcome(trust_state, slot, warnings, false, effective_config);
        out.timed_out = true;
        out
    };

    // Check unborn HEAD (skip cleanly, exit 0 per §6.3).
    let head_oid = match resolve_head_oid_pretrust(&git, &gitdir)? {
        Some(oid) => oid,
        None => {
            warnings.push("skipping hydration on unborn HEAD".to_string());
            let mut out = make_outcome(
                TrustState::Unverified {
                    reason: "unborn HEAD".to_string(),
                },
                None,
                warnings,
                true,
                prelim_effective,
            );
            out.trust_evaluated = false;
            return Ok(out);
        }
    };

    // Primary checkouts (main / env_source / bare primary): evaluate trust so hook callers
    // know whether to chain `post-checkout.grove-orig`, return slot 0, and skip Engine 2/1 (§6.1, §6.3).
    if is_primary {
        let hashes = compute_trust_hashes_for_head(
            &git,
            &gitdir,
            &worktree_path,
            &user_config,
            Some(&repo_id),
        )
        .ok();
        let trust_state = evaluate_trust(&TrustContext {
            git: git.clone(),
            enrolled: true,
            common_dir: common_dir.clone(),
            worktree_path: worktree_path.clone(),
            gitdir: gitdir.clone(),
            trust_config: prelim_effective.trust.clone(),
            baseline: baseline.clone(),
            target_head_oid: Some(head_oid.clone()),
            current_manifest_hash: hashes.as_ref().map(|h| h.manifest_hash.clone()),
            current_grove_toml_hash: hashes.as_ref().and_then(|h| h.grove_toml_hash.clone()),
            current_worktreeinclude_hash: hashes
                .as_ref()
                .and_then(|h| h.worktreeinclude_hash.clone()),
        })?;

        let tracked =
            load_tracked_grove_toml(&git, &gitdir, &worktree_path, &trust_state, &baseline)?;
        let effective_config = EffectiveConfig::merge(
            &user_config,
            Some(&repo_id),
            tracked.as_ref(),
            &CliOverrides::default(),
        );
        let slot = if validate_ports_config(&effective_config.ports).is_ok() {
            get_existing_slot_readonly(
                &home_ro,
                &SlotRequest {
                    repo_id: repo_id.clone(),
                    gitdir: gitdir.clone(),
                    worktree_path: worktree_path.clone(),
                    ports_config: effective_config.ports.clone(),
                    is_primary: true,
                    lock_deadline: None,
                },
            )
            .ok()
            .flatten()
        } else {
            None
        };

        // The flag is sticky like a linked worktree's. A primary has no `--trust` receipt path, so
        // clear it by deleting `<gitdir>/grove-start.json` once the PR commit is gone.
        if let Err(err) = record_observed_untrusted_pr(
            overrides.as_ref().and_then(|o| o.grove_home),
            &git,
            &common_dir,
            &gitdir,
            &head_oid,
            &baseline,
            &trust_state,
        ) {
            warnings.push(format!("could not record PR provenance: {err}"));
        }

        let is_pass_through_skip = matches!(trust_state, TrustState::FullTrust { .. });
        return Ok(make_outcome(
            trust_state,
            slot,
            warnings,
            is_pass_through_skip,
            effective_config,
        ));
    }

    // Linked worktree: initialize writable `$GROVE_HOME` and acquire Rank 2 `worktree.lock` (§5.3).
    let home = match overrides.as_ref().and_then(|o| o.grove_home) {
        Some(path) => GroveHome::ensure_initialized_at(path.to_path_buf())?,
        None => GroveHome::ensure_initialized()?,
    };
    let locks = LockManager::from_home(&home);
    let _wt_lock = match locks.acquire_worktree_path(&gitdir, Some(deadline)) {
        Ok(guard) => guard,
        Err(err) if hook_mode && is_lock_timeout_error(&err) => {
            warnings.push(err.to_string());
            let mut out = make_outcome(
                TrustState::Unverified {
                    reason: "lock wait timed out".to_string(),
                },
                None,
                warnings,
                false,
                prelim_effective,
            );
            out.trust_evaluated = false;
            out.timed_out = true;
            return Ok(out);
        }
        Err(err) => return Err(err),
    };

    if Instant::now() >= deadline {
        let mut out = make_timed_out(
            TrustState::Unverified {
                reason: "hydration timed out".to_string(),
            },
            None,
            warnings,
            prelim_effective,
            "after acquiring worktree.lock",
        );
        out.trust_evaluated = false;
        return Ok(out);
    }

    // Auto-roll back any dead-PID `pre_rename`/`quarantined` quarantine record for this gitdir
    // under `worktree.lock` BEFORE identity verification and crash recovery (§6.2).
    if auto_rollback_dead_quarantines_for_gitdir(&home, &git, &repo_id, &gitdir)? {
        warnings.push(format!(
            "rolled back interrupted dead-PID quarantine for {}",
            worktree_path.display()
        ));
    }

    // Re-verify `<gitdir>` and worktree identity inside `worktree.lock` (§5.3).
    verify_worktree_identity_locked(&gitdir, &worktree_path)?;

    // Crash recovery runs FIRST inside `worktree.lock`: terminate surviving installer pgid
    // and commit/restore any interrupted `npm ci` backup (§6.3).
    let recovery_notes = recover_crashed_install(&gitdir, &worktree_path)?;
    warnings.extend(recovery_notes);

    if Instant::now() >= deadline {
        let mut out = make_timed_out(
            TrustState::Unverified {
                reason: "hydration timed out".to_string(),
            },
            None,
            warnings,
            prelim_effective,
            "after crash recovery",
        );
        out.trust_evaluated = false;
        return Ok(out);
    }

    // Re-resolve HEAD inside `worktree.lock` so `target_head_oid` always matches the locked
    // HEAD revision whose files and hashes are evaluated and hydrated.
    let head_oid = match resolve_head_oid_pretrust(&git, &gitdir)? {
        Some(oid) => oid,
        None => {
            warnings.push("skipping hydration on unborn HEAD".to_string());
            let mut out = make_outcome(
                TrustState::Unverified {
                    reason: "unborn HEAD".to_string(),
                },
                None,
                warnings,
                true,
                prelim_effective,
            );
            out.trust_evaluated = false;
            return Ok(out);
        }
    };

    // Compute committed HEAD manifest & config hashes and evaluate the 5-state trust machine (§6.4).
    // Tolerate invalid untrusted `HEAD:.grove.toml` pre-trust so untrusted PRs classify cleanly
    // and fall back to `<baseline>:.grove.toml`, while rejecting invalid configs on `--trust`.
    let hashes_res =
        compute_trust_hashes_for_head(&git, &gitdir, &worktree_path, &user_config, Some(&repo_id));
    let hashes_opt = hashes_res.as_ref().ok();

    let mut trust_state = evaluate_trust(&TrustContext {
        git: git.clone(),
        enrolled: true,
        common_dir: common_dir.clone(),
        worktree_path: worktree_path.clone(),
        gitdir: gitdir.clone(),
        trust_config: prelim_effective.trust.clone(),
        baseline: baseline.clone(),
        target_head_oid: Some(head_oid.clone()),
        current_manifest_hash: hashes_opt.map(|h| h.manifest_hash.clone()),
        current_grove_toml_hash: hashes_opt.and_then(|h| h.grove_toml_hash.clone()),
        current_worktreeinclude_hash: hashes_opt.and_then(|h| h.worktreeinclude_hash.clone()),
    })?;

    if Instant::now() >= deadline {
        return Ok(make_timed_out(
            trust_state,
            None,
            warnings,
            prelim_effective,
            "after trust evaluation",
        ));
    }

    // Recorded before `--trust` can turn the state into FullTrust, so a confirmed PR stays flagged.
    // A previously Full-Trust worktree reports the same PR signal as `BlockedTrustDowngrade`.
    let evaluated_untrusted_pr = trust_state_observed_untrusted_pr(&trust_state);

    // Interactive TTY `--trust` confirmation & `grove-trusted.json` receipt writing (§6.4).
    let mut reanchored_start_on_trust = false;
    if opts.trust {
        // A refusal, a decline, or a failure before the receipt exists must not forget what was
        // observed: keep the PR flag, but write no receipt and do not re-anchor the start marker.
        let persist_observed_pr = || -> Result<(), GroveError> {
            if evaluated_untrusted_pr {
                update_start_marker(
                    &git,
                    &common_dir,
                    &gitdir,
                    &head_oid,
                    &baseline,
                    false,
                    true,
                    false,
                )?;
            }
            Ok(())
        };
        let prompt = prompt_tty_trust(&trust_state, is_tty, input, output);
        if !matches!(prompt, Ok(true)) {
            persist_observed_pr()?;
        }
        if !prompt? {
            return Err(GroveError::TrustRefusal(
                "trust confirmation declined".to_string(),
            ));
        }
        if !matches!(trust_state, TrustState::FullTrust { .. }) {
            let hashes = match hashes_res {
                Ok(hashes) => hashes,
                Err(err) => {
                    persist_observed_pr()?;
                    return Err(err);
                }
            };
            let pr_confirmed = matches!(
                trust_state,
                TrustState::UntrustedPr { .. } | TrustState::BlockedTrustDowngrade { .. }
            );
            let receipt = TrustedReceipt {
                version: STATE_SCHEMA_VERSION,
                head_sha: head_oid.clone(),
                manifest_hash: hashes.manifest_hash.clone(),
                pr_confirmed,
                grove_toml_hash: hashes.grove_toml_hash.clone(),
                worktreeinclude_hash: hashes.worktreeinclude_hash.clone(),
            };
            if let Err(err) = write_json_atomic(&gitdir.join("grove-trusted.json"), &receipt, 0o600)
            {
                persist_observed_pr()?;
                return Err(err);
            }

            if matches!(trust_state, TrustState::Unverified { .. }) {
                reanchored_start_on_trust = true;
            }
            trust_state = TrustState::FullTrust {
                source: FullTrustSource::TrustedReceipt { pr_confirmed },
            };
        }
    }

    // Create/update `<gitdir>/grove-start.json` inside `worktree.lock` (§6.3, §6.4).
    update_start_marker(
        &git,
        &common_dir,
        &gitdir,
        &head_oid,
        &baseline,
        matches!(trust_state, TrustState::FullTrust { .. }),
        evaluated_untrusted_pr,
        reanchored_start_on_trust,
    )?;

    // Load trust-appropriate `.grove.toml` (`HEAD:.grove.toml` on FullTrust, else `<baseline>:.grove.toml`).
    let tracked_toml =
        load_tracked_grove_toml(&git, &gitdir, &worktree_path, &trust_state, &baseline)?;
    let effective_config = EffectiveConfig::merge(
        &user_config,
        Some(&repo_id),
        tracked_toml.as_ref(),
        &CliOverrides::default(),
    );
    validate_ports_config(&effective_config.ports)?;
    validate_ports_files_against_env_config(&effective_config.ports, &effective_config.env)?;

    let slot_req = SlotRequest {
        repo_id: repo_id.clone(),
        gitdir: gitdir.clone(),
        worktree_path: worktree_path.clone(),
        ports_config: effective_config.ports.clone(),
        is_primary: false,
        lock_deadline: Some(deadline),
    };

    // Branch on trust state (§6.4):
    match &trust_state {
        TrustState::UntrustedPr { .. } | TrustState::Unverified { .. } => {
            // NEVER run Engine 2 or Engine 1; ONLY secret-free Engine 3 port allocation + `.env*` patching.
            let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
            patch_worktree_env_files(
                &git,
                &worktree_path,
                &gitdir,
                &assignment,
                &effective_config.env,
            )?;
            clear_pending_slot_reservation(&home, &locks, &gitdir, Some(deadline))?;
            let notice = if matches!(trust_state, TrustState::UntrustedPr { .. }) {
                "untrusted PR checkout; skipping secrets and auto-install"
            } else {
                "unverified checkout; skipping secrets and auto-install"
            };
            warnings.push(notice.to_string());
            return Ok(make_outcome(
                trust_state,
                Some(assignment),
                warnings,
                false,
                effective_config,
            ));
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            // Allocate/preserve slot without touching existing `.env*` secrets or running Engine 2/1 (§6.4).
            let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
            warnings.push(format!(
                "BLOCKED_TRUST_DOWNGRADE ({reason}): existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree"
            ));
            return Ok(make_outcome(
                trust_state,
                Some(assignment),
                warnings,
                false,
                effective_config,
            ));
        }
        TrustState::Unenrolled => {
            return Ok(HydrateOutcome::pass_through(trust_state, Some(common_dir)));
        }
        TrustState::FullTrust { .. } => {}
    }

    // -----------------------------------------------------------------------
    // FULL TRUST: Engine 2 -> Engine 3 -> Clean-Tree Guard -> Engine 1
    // -----------------------------------------------------------------------

    if Instant::now() >= deadline {
        return Ok(make_timed_out(
            trust_state,
            None,
            warnings,
            effective_config,
            "before local file sync",
        ));
    }

    // Engine 2: sync untracked+gitignored `.env*`, certs, `.worktreeinclude` FIRST.
    let _sync_report = sync_local_files(&EnvSyncParams {
        git: git.clone(),
        trust_state: trust_state.clone(),
        env_source: env_source.clone(),
        worktree_path: worktree_path.clone(),
        gitdir: gitdir.clone(),
        env_config: effective_config.env.clone(),
    })?;

    // Engine 3: allocate port slot and patch managed `.env*` files.
    let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
    patch_worktree_env_files(
        &git,
        &worktree_path,
        &gitdir,
        &assignment,
        &effective_config.env,
    )?;
    clear_pending_slot_reservation(&home, &locks, &gitdir, Some(deadline))?;

    let wt_root = SafeRoot::open(&worktree_path)?;
    let detected = detect_ecosystems_in_dirs(&wt_root, &effective_config.hydrate.dirs)?;
    let mut current_hashes = compute_worktree_hashes(
        &git,
        &gitdir,
        &worktree_path,
        &effective_config.hydrate.dirs,
    )?;

    let current_ports_hash = compute_ports_config_hash(&effective_config.ports);

    let marker_path = gitdir.join("grove-hydrated.json");
    let existing_marker = read_json_optional::<HydratedMarkerRecord>(&marker_path)?;

    // Existing branch switch in `--git-post-checkout` when deps already exist:
    // apply the switch skip BEFORE npm workspace resolution so `on_switch = false` finishes
    // cleanly after env/port refreshes without spending hook budget in the workspace resolver
    // (§6.3).
    if let Some((ref prev, _, _)) = opts.git_post_checkout {
        let is_existing_switch = !prev.is_empty() && !prev.bytes().all(|b| b == b'0');
        if is_existing_switch
            && !effective_config.hydrate.on_switch
            && existing_marker
                .as_ref()
                .is_some_and(HydratedMarkerRecord::has_successful_install)
        {
            if let Some(mut marker) = existing_marker {
                let mut switch_tracked_extras: Option<Vec<PathBuf>> = None;
                let mut lockfile_changed = false;
                for t in &detected {
                    let key = t.key();
                    let changed = if t.pm == PackageManager::Npm {
                        if let Some(promoted_root_key) = marker.promoted_npm_roots.get(&key) {
                            let eff_dir_rel = if promoted_root_key == "." {
                                Some(PathBuf::new())
                            } else {
                                validate_rel_path(Path::new(promoted_root_key))
                                    .ok()
                                    .map(|comps| {
                                        let mut p = PathBuf::new();
                                        for c in comps {
                                            p.push(c);
                                        }
                                        p
                                    })
                            };
                            if let Some(eff_dir_rel) = eff_dir_rel {
                                let extras = match switch_tracked_extras.as_deref() {
                                    Some(cached) => cached,
                                    None => {
                                        let loaded =
                                            list_tracked_manifest_extras(&git, &worktree_path)?;
                                        switch_tracked_extras.insert(loaded).as_slice()
                                    }
                                };
                                let cur =
                                    compute_npm_ecosystem_hash(&wt_root, t, &eff_dir_rel, extras);
                                is_incomplete_ecosystem_hash(&cur)
                                    || marker.ecosystem_hashes.get(&key).map(String::as_str)
                                        != Some(cur.as_str())
                            } else {
                                false
                            }
                        } else if !t.dir_rel.as_os_str().is_empty()
                            && marker.installed_paths.get(&key).is_some_and(|paths| {
                                paths.iter().any(|p| !Path::new(p).starts_with(&t.dir_rel))
                            })
                        {
                            // Legacy marker recorded a promoted npm install without
                            // `promoted_npm_roots`; fingerprints are not comparable without
                            // running the resolver, so omit the advisory for this target.
                            false
                        } else {
                            match current_hashes.ecosystem_hashes.get(&key) {
                                Some(cur) if is_incomplete_ecosystem_hash(cur) => true,
                                other => other != marker.ecosystem_hashes.get(&key),
                            }
                        }
                    } else {
                        match current_hashes.ecosystem_hashes.get(&key) {
                            Some(cur) if is_incomplete_ecosystem_hash(cur) => true,
                            other => other != marker.ecosystem_hashes.get(&key),
                        }
                    };
                    if changed {
                        lockfile_changed = true;
                        break;
                    }
                }
                if lockfile_changed {
                    warnings.push(
                        "lockfile changed on branch switch; run `grove hydrate` to update dependencies"
                            .to_string(),
                    );
                }
                if marker.ports_config_hash != current_ports_hash {
                    marker.ports_config_hash = current_ports_hash;
                    write_json_atomic(&marker_path, &marker, 0o600)?;
                }
            }
            return Ok(make_outcome(
                trust_state,
                Some(assignment),
                warnings,
                false,
                effective_config,
            ));
        }
    }

    // Build sanitized tool environment excluding all enrolled repo & worktree roots (§4.4).
    // Only add `canonical_common_dir.parent()` for non-bare repos whose common dir is `.git`,
    // never for bare repos (e.g. `$HOME/repo.git`) where `.parent()` would strip `$HOME`!
    let mut repo_roots: Vec<PathBuf> = worktrees.iter().map(|w| w.path.clone()).collect();
    repo_roots.push(worktree_path.clone());
    for enrolled in user_config.repos.values() {
        if enrolled.canonical_common_dir.file_name() == Some(OsStr::new(".git")) {
            if let Some(parent) = enrolled.canonical_common_dir.parent() {
                repo_roots.push(parent.to_path_buf());
            }
        }
        repo_roots.push(enrolled.canonical_common_dir.clone());
    }
    let inherited_path = std::env::var_os("PATH");
    let raw_path = overrides
        .as_ref()
        .and_then(|o| o.path_env)
        .or(inherited_path.as_deref());
    let tool_env = SanitizedToolEnv::build(raw_path, &repo_roots, &enrollment.fallback_bin_dirs);

    // Trap SIGTERM/SIGINT while running probes, workspace resolution & installers so `-pgid` and
    // `npm_backup` are torn down & restored cleanly before releasing `worktree.lock` (§6.1).
    let _signal_guard = SignalTrapGuard::install();

    // Resolve each npm target's effective workspace root BEFORE cache-eligibility checks on runs
    // that can install, so a nested target promoted to an ancestor workspace root fingerprints
    // the governing root files for its initial cache decision. Actual installs still re-resolve
    // immediately before backup creation so edits from earlier targets' lifecycle scripts are seen.
    if let Some(hook) = overrides
        .as_mut()
        .and_then(|o| o.before_npm_workspace_resolve.as_deref_mut())
    {
        hook(&mut deadline);
    }
    let npm_bin_for_resolve = tool_env.resolve("npm");
    let mut npm_preflight_roots: HashMap<usize, PathBuf> = HashMap::new();
    let mut npm_preflight_errors: HashSet<usize> = HashSet::new();
    let mut tracked_extras_cache: Option<Vec<PathBuf>> = None;
    for (idx, target) in detected.iter().enumerate() {
        if target.pm != PackageManager::Npm {
            continue;
        }
        let key = target.key();
        match resolve_effective_npm_root(
            &wt_root,
            &worktree_path,
            &target.dir_rel,
            npm_bin_for_resolve.as_deref(),
            Some(&tool_env),
            Some(deadline),
        ) {
            Ok(EffectiveNpmRootResolution::Resolved(root)) => {
                if root.dir_rel != target.dir_rel {
                    let extras = match tracked_extras_cache.as_deref() {
                        Some(cached) => cached,
                        None => {
                            let loaded = list_tracked_manifest_extras(&git, &worktree_path)?;
                            tracked_extras_cache.insert(loaded).as_slice()
                        }
                    };
                    let promoted_hash =
                        compute_npm_ecosystem_hash(&wt_root, target, &root.dir_rel, extras);
                    current_hashes
                        .ecosystem_hashes
                        .insert(key.clone(), promoted_hash);
                }
                npm_preflight_roots.insert(idx, root.dir_rel);
            }
            Ok(EffectiveNpmRootResolution::TimedOut) => {
                return Ok(make_timed_out(
                    trust_state,
                    Some(assignment),
                    warnings,
                    effective_config,
                    "during npm workspace resolution",
                ));
            }
            Ok(EffectiveNpmRootResolution::Interrupted(sig)) => {
                warnings.push(format!(
                    "npm workspace resolution for {key} interrupted by signal {sig}"
                ));
                let mut out = make_outcome(
                    trust_state,
                    Some(assignment),
                    warnings,
                    false,
                    effective_config,
                );
                out.timed_out = true;
                return Ok(out);
            }
            Err(_) => {
                npm_preflight_errors.insert(idx);
            }
        }
    }

    for (eco_key, eco_hash) in &current_hashes.ecosystem_hashes {
        if is_incomplete_ecosystem_hash(eco_hash) {
            warnings.push(format!(
                "manifest/lockfile fingerprint for {eco_key} exceeded the hashing cap (32 MiB / 512 files); not caching install fingerprint"
            ));
        }
    }

    // Identify stale vs. up-to-date ecosystems (stat-only check for JS/Python).
    const MAX_TARGET_REPAIRS: usize = 1;
    let mut pending_queue: VecDeque<usize> = VecDeque::new();
    let mut npm_repair_queue: VecDeque<usize> = VecDeque::new();
    let mut non_npm_repair_queue: VecDeque<usize> = VecDeque::new();
    let mut satisfied_targets: Vec<usize> = Vec::new();
    let mut satisfied_npm_effective_roots: HashMap<usize, PathBuf> = HashMap::new();
    let mut satisfied_fingerprints: HashMap<usize, String> = HashMap::new();
    let mut repair_counts: HashMap<usize, usize> = HashMap::new();

    for (idx, target) in detected.iter().enumerate() {
        let key = target.key();
        let is_stale = if npm_preflight_errors.contains(&idx) {
            true
        } else if let Some(cur_hash) = current_hashes.ecosystem_hashes.get(&key) {
            match existing_marker.as_ref() {
                Some(marker) => !is_ecosystem_up_to_date(&wt_root, marker, target, cur_hash),
                None => true,
            }
        } else {
            false
        };
        if is_stale {
            pending_queue.push_back(idx);
        } else {
            satisfied_targets.push(idx);
            if let Some(cur_hash) = current_hashes.ecosystem_hashes.get(&key) {
                satisfied_fingerprints.insert(idx, cur_hash.clone());
            }
            if let Some(root_dir) = npm_preflight_roots.get(&idx) {
                satisfied_npm_effective_roots.insert(idx, root_dir.clone());
            }
        }
    }

    if pending_queue.is_empty() {
        if let Some(mut marker) = existing_marker {
            if marker.ports_config_hash != current_ports_hash {
                marker.ports_config_hash = current_ports_hash;
                write_json_atomic(&marker_path, &marker, 0o600)?;
            }
        }
        return Ok(make_outcome(
            trust_state,
            Some(assignment),
            warnings,
            false,
            effective_config,
        ));
    }

    if Instant::now() >= deadline {
        let mut out = make_timed_out(
            trust_state,
            Some(assignment),
            warnings,
            effective_config,
            "before clean-tree check",
        );
        out.skipped_ecosystems = pending_queue
            .iter()
            .map(|&idx| detected[idx].key())
            .collect();
        return Ok(out);
    }

    // Clean-Tree Execution Guard (overridden only by manual `--allow-dirty` on FullTrust, §6.3).
    if !opts.allow_dirty {
        let sums = read_json_optional::<LocalSums>(&gitdir.join("grove-local-sums.json"))?;
        let wtinclude_lines =
            load_worktreeinclude_lines(&git, &gitdir, &worktree_path, env_source.as_deref())?;
        let clean_res = check_clean_tree_guard_with_env(
            &git,
            &worktree_path,
            env_source.as_deref(),
            sums.as_ref(),
            &wtinclude_lines,
            &effective_config.env,
            true,
        )?;

        if !clean_res.adopted_worktreeinclude.is_empty() {
            adopt_worktreeinclude_files(&wt_root, &gitdir, &clean_res.adopted_worktreeinclude)?;
        }

        if !clean_res.clean {
            warnings.push(format!(
                "dirty working tree; skipping automatic dependency install ({}). Commit/stash edits or run `grove hydrate --allow-dirty`.",
                clean_res.reasons.join("; ")
            ));
            let mut out = make_outcome(
                trust_state,
                Some(assignment),
                warnings,
                false,
                effective_config,
            );
            out.skipped_ecosystems = pending_queue
                .iter()
                .map(|&idx| detected[idx].key())
                .collect();
            return Ok(out);
        }
    }

    if Instant::now() >= deadline {
        let mut out = make_timed_out(
            trust_state,
            Some(assignment),
            warnings,
            effective_config,
            "before dependency install",
        );
        out.skipped_ecosystems = pending_queue
            .iter()
            .map(|&idx| detected[idx].key())
            .collect();
        return Ok(out);
    }

    // Run post-trust runtime-pin ABI checks (scoped only to stale ecosystems) and install incrementally.
    let mut marker = existing_marker.unwrap_or_default();
    let mut abi_cache: HashMap<(String, Ecosystem), AbiCheck> = HashMap::new();
    let mut hydrated_ecosystems = Vec::new();
    let mut skipped_ecosystems = Vec::new();
    let mut failed_ecosystems = Vec::new();
    let mut timed_out = false;

    // Drain initially stale targets first, then requeued npm repairs before non-npm repairs so
    // non-npm targets (such as pnpm workspaces) rebuild AFTER overlapping npm installs finish.
    while let Some(target_idx) = pending_queue
        .pop_front()
        .or_else(|| npm_repair_queue.pop_front())
        .or_else(|| non_npm_repair_queue.pop_front())
    {
        let target = &detected[target_idx];
        let key = target.key();
        if let Some(sig) = SignalTrapGuard::take_signal() {
            warnings.push(format!(
                "hydration interrupted by signal {sig} before installing {key}"
            ));
            timed_out = true;
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            warnings.push(format!("hydration timed out before installing {key}"));
            break;
        }

        let cache_key = (target.dir_key.clone(), target.ecosystem);
        let abi = if let Some(cached) = abi_cache.get(&cache_key) {
            cached.clone()
        } else {
            let res = check_runtime_pin_abi_in_dir(
                &worktree_path,
                &target.dir_rel,
                target.ecosystem,
                &tool_env,
                Some(deadline),
            )?;
            if !matches!(res, AbiCheck::Interrupted(_) | AbiCheck::TimedOut) {
                abi_cache.insert(cache_key, res.clone());
            }
            res
        };

        match abi {
            AbiCheck::Interrupted(sig) => {
                timed_out = true;
                warnings.push(format!(
                    "runtime version probe for {key} interrupted by signal {sig}"
                ));
                break;
            }
            AbiCheck::TimedOut => {
                timed_out = true;
                warnings.push(format!("runtime version probe for {key} timed out"));
                break;
            }
            AbiCheck::Mismatch { hint, .. } => {
                warnings.push(hint);
                skipped_ecosystems.push(key);
                continue;
            }
            AbiCheck::NoPin | AbiCheck::Matched { .. } | AbiCheck::ProbeUnavailable { .. } => {}
        }

        let Some(pm_bin) = tool_env.resolve(target.pm.binary_name()) else {
            warnings.push(format!(
                "package manager `{}` not found in sanitized PATH; skipping {key}",
                target.pm.binary_name()
            ));
            skipped_ecosystems.push(key);
            continue;
        };

        let recorded_paths = marker.installed_paths.get(&key).cloned();
        let pre_install_tracked_extras = list_tracked_manifest_extras(&git, &worktree_path)?;
        let pre_install_non_npm_hash = if target.pm != PackageManager::Npm {
            Some(compute_single_ecosystem_hash(
                &wt_root,
                target,
                &pre_install_tracked_extras,
            ))
        } else {
            None
        };
        let same_root_npm_peers: Vec<SameRootNpmPeer> = if target.pm == PackageManager::Npm {
            satisfied_targets
                .iter()
                .filter_map(|&other_idx| {
                    if other_idx == target_idx {
                        return None;
                    }
                    let other = &detected[other_idx];
                    if other.pm != PackageManager::Npm {
                        return None;
                    }
                    let eff_root = satisfied_npm_effective_roots.get(&other_idx)?;
                    let other_key = other.key();
                    Some(SameRootNpmPeer {
                        effective_dir_rel: eff_root.clone(),
                        recorded_paths: marker
                            .installed_paths
                            .get(&other_key)
                            .cloned()
                            .unwrap_or_default(),
                        key: other_key,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        // Invalidate any previously cached fingerprint BEFORE running the installer so that
        // if replacement commits and we then hit the deadline/interrupt before publishing the
        // new fingerprint, checking out the old revision cannot falsely cache-hit on the
        // replacement dependencies. Keep `installed_paths` and `installed_ecosystems` intact
        // for backup discovery and switch-mode detection.
        if marker.ecosystem_hashes.remove(&key).is_some() {
            write_json_atomic(&marker_path, &marker, 0o600)?;
        }
        // Trust was evaluated for `head_oid` only. A checkout from another terminal does not take
        // `worktree.lock`, so refuse to run an installer on any other commit.
        // The index lock pins the checkout from the HEAD comparison until the installer is done,
        // so the installer can only read the approved commit's manifests and lockfile.
        let index_lock = IndexLockHold::acquire(&gitdir)?;
        ensure_head_unchanged(&git, &gitdir, &head_oid)?;
        // `--allow-dirty` accepts staged changes, which this comparison cannot tell from a
        // checkout that is mid-write.
        if !opts.allow_dirty {
            ensure_index_matches_commit(&git, &gitdir, &head_oid)?;
        }
        let install_res = run_ecosystem_install_with_context(
            target,
            &detected,
            &pm_bin,
            &worktree_path,
            &gitdir,
            &tool_env,
            effective_config.hydrate.offline_only,
            deadline,
            recorded_paths.as_deref(),
            &pre_install_tracked_extras,
            &same_root_npm_peers,
            &|| ensure_head_unchanged(&git, &gitdir, &head_oid),
        );
        drop(index_lock);
        let install_res = install_res?;

        // If a successful npm install committed a backup (or cleared workspace `node_modules`),
        // immediately synchronize in-memory `marker.ecosystem_hashes` with `commit()`'s on-disk
        // invalidations and invalidate EVERY affected previously satisfied target (including
        // already-requeued targets) — even if the deadline expires right after this install.
        // Schedule npm repairs before non-npm repairs, and if a target exceeds the repair cap,
        // fail it instead of reporting success.
        if matches!(install_res.outcome, InstallOutcome::Success)
            && (!install_res.committed_backup_paths.is_empty()
                || !install_res.invalidated_marker_keys.is_empty()
                || target.pm == PackageManager::Npm)
        {
            for eco_key in &install_res.invalidated_marker_keys {
                marker.ecosystem_hashes.remove(eco_key);
            }
            let committed_set: HashSet<&str> = install_res
                .committed_backup_paths
                .iter()
                .map(String::as_str)
                .collect();
            let target_eff_root = install_res.npm_root.as_ref().map(|r| r.dir_rel.as_path());
            let mut invalidated_any = false;
            let mut remaining_satisfied = Vec::with_capacity(satisfied_targets.len());
            for other_idx in satisfied_targets.drain(..) {
                if other_idx == target_idx {
                    remaining_satisfied.push(other_idx);
                    continue;
                }
                let other = &detected[other_idx];
                let other_key = other.key();
                let same_npm_effective_root = target.pm == PackageManager::Npm
                    && other.pm == PackageManager::Npm
                    && target_eff_root.is_some()
                    && satisfied_npm_effective_roots
                        .get(&other_idx)
                        .map(PathBuf::as_path)
                        == target_eff_root;
                let missing_recorded_path =
                    marker.installed_paths.get(&other_key).is_some_and(|paths| {
                        paths
                            .iter()
                            .any(|p| !matches!(wt_root.lstat(Path::new(p)), Ok(Some(_))))
                    });
                let overlaps_committed =
                    marker_key_overlaps_committed(&marker, &other_key, &committed_set);
                let verified_unchanged = same_npm_effective_root
                    && install_res.verified_unchanged_peers.contains(&other_key);
                let affected = if verified_unchanged {
                    missing_recorded_path
                } else {
                    missing_recorded_path || overlaps_committed
                };
                if affected {
                    satisfied_npm_effective_roots.remove(&other_idx);
                    satisfied_fingerprints.remove(&other_idx);
                    hydrated_ecosystems.retain(|k| k != &other_key);
                    if marker.ecosystem_hashes.remove(&other_key).is_some() {
                        invalidated_any = true;
                    }
                    let repairs = repair_counts.entry(other_idx).or_insert(0);
                    if *repairs < MAX_TARGET_REPAIRS {
                        *repairs += 1;
                        if other.pm == PackageManager::Npm {
                            npm_repair_queue.push_back(other_idx);
                        } else {
                            non_npm_repair_queue.push_back(other_idx);
                        }
                    } else {
                        let msg = format!(
                            "dependencies for {other_key} were repeatedly invalidated by overlapping npm install `{key}` and could not be repaired within the retry limit"
                        );
                        warnings.push(msg.clone());
                        failed_ecosystems.push((other_key, msg));
                    }
                } else {
                    remaining_satisfied.push(other_idx);
                }
            }
            satisfied_targets = remaining_satisfied;

            // Keep in-memory `marker` consistent with `ActiveNpmBackup::commit()` for any
            // historical marker entries not currently in `satisfied_targets`, so a later marker
            // write cannot resurrect a cache hash that `commit()` cleared on disk.
            if !committed_set.is_empty() {
                let satisfied_keys: HashSet<String> = satisfied_targets
                    .iter()
                    .map(|&idx| detected[idx].key())
                    .collect();
                let stale_historical: Vec<String> = marker
                    .ecosystem_hashes
                    .keys()
                    .filter(|eco_key| {
                        !satisfied_keys.contains(eco_key.as_str())
                            && marker_key_overlaps_committed(&marker, eco_key, &committed_set)
                    })
                    .cloned()
                    .collect();
                for eco_key in stale_historical {
                    if marker.ecosystem_hashes.remove(&eco_key).is_some() {
                        invalidated_any = true;
                    }
                }
            }

            if invalidated_any {
                write_json_atomic(&marker_path, &marker, 0o600)?;
            }
        }

        if let Some(hook) = overrides
            .as_mut()
            .and_then(|o| o.after_install.as_deref_mut())
        {
            hook(&mut deadline);
        }

        match install_res.outcome {
            InstallOutcome::Success => {
                if let Some(sig) = SignalTrapGuard::take_signal() {
                    timed_out = true;
                    warnings.push(format!(
                        "hydration interrupted by signal {sig} after installing {key}; skipping marker update"
                    ));
                    break;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    warnings.push(format!(
                        "hydration timed out after installing {key}; skipping marker update"
                    ));
                    break;
                }
                let installed_paths = match scan_installed_paths(
                    &wt_root,
                    target,
                    install_res.npm_root.as_ref(),
                    &detected,
                    Some(deadline),
                ) {
                    Ok(Some(paths)) => paths,
                    Ok(None) => {
                        timed_out = true;
                        warnings.push(format!(
                            "hydration timed out while scanning installed paths for {key}"
                        ));
                        break;
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "post-install path scan for {key} failed ({err}); recording root install paths"
                        ));
                        fallback_installed_paths(
                            &wt_root,
                            target,
                            install_res.npm_root.as_ref().map(|r| r.dir_rel.as_path()),
                        )
                    }
                };
                if Instant::now() >= deadline {
                    timed_out = true;
                    warnings.push(format!(
                        "hydration timed out before recording marker for {key}"
                    ));
                    break;
                }
                let post_extras = list_tracked_manifest_extras(&git, &worktree_path)?;
                let mut self_modified_inputs = false;
                let mut post_install_fingerprint: Option<String> = None;
                if target.pm == PackageManager::Npm {
                    if let Some(ref effective_root) = install_res.npm_root {
                        let post_hash = compute_npm_ecosystem_hash(
                            &wt_root,
                            target,
                            &effective_root.dir_rel,
                            &post_extras,
                        );
                        if install_res
                            .pre_install_npm_hash
                            .as_deref()
                            .is_some_and(|pre| pre != post_hash.as_str())
                        {
                            self_modified_inputs = true;
                            warnings.push(format!(
                                "installer for {key} modified its own manifest or lockfile during install; skipping cache fingerprint update"
                            ));
                        } else {
                            let was_incomplete = current_hashes
                                .ecosystem_hashes
                                .get(&key)
                                .is_some_and(|h| is_incomplete_ecosystem_hash(h));
                            if is_incomplete_ecosystem_hash(&post_hash) && !was_incomplete {
                                warnings.push(format!(
                                    "manifest/lockfile fingerprint for {key} exceeded the hashing cap (32 MiB / 512 files); not caching install fingerprint"
                                ));
                            }
                        }
                        current_hashes
                            .ecosystem_hashes
                            .insert(key.clone(), post_hash.clone());
                        post_install_fingerprint = Some(post_hash);
                        satisfied_npm_effective_roots
                            .insert(target_idx, effective_root.dir_rel.clone());
                        if effective_root.dir_rel != target.dir_rel {
                            let eff_dir_key = if effective_root.dir_rel.as_os_str().is_empty() {
                                ".".to_string()
                            } else {
                                effective_root.dir_rel.to_string_lossy().into_owned()
                            };
                            marker.promoted_npm_roots.insert(key.clone(), eff_dir_key);
                        } else {
                            marker.promoted_npm_roots.remove(&key);
                        }
                    }
                } else {
                    marker.promoted_npm_roots.remove(&key);
                    let post_hash = compute_single_ecosystem_hash(&wt_root, target, &post_extras);
                    if pre_install_non_npm_hash
                        .as_deref()
                        .is_some_and(|pre| pre != post_hash.as_str())
                    {
                        self_modified_inputs = true;
                        warnings.push(format!(
                            "installer for {key} modified its own manifest or lockfile during install; skipping cache fingerprint update"
                        ));
                    } else {
                        let was_incomplete = current_hashes
                            .ecosystem_hashes
                            .get(&key)
                            .is_some_and(|h| is_incomplete_ecosystem_hash(h));
                        if is_incomplete_ecosystem_hash(&post_hash) && !was_incomplete {
                            warnings.push(format!(
                                "manifest/lockfile fingerprint for {key} exceeded the hashing cap (32 MiB / 512 files); not caching install fingerprint"
                            ));
                        }
                    }
                    current_hashes
                        .ecosystem_hashes
                        .insert(key.clone(), post_hash.clone());
                    post_install_fingerprint = Some(post_hash);
                }
                marker.installed_ecosystems.insert(key.clone());
                if self_modified_inputs {
                    marker.ecosystem_hashes.remove(&key);
                } else if let Some(hash) = current_hashes.ecosystem_hashes.get(&key) {
                    if is_incomplete_ecosystem_hash(hash) {
                        marker.ecosystem_hashes.remove(&key);
                    } else {
                        marker.ecosystem_hashes.insert(key.clone(), hash.clone());
                    }
                }
                marker.installed_paths.insert(key.clone(), installed_paths);
                marker.ports_config_hash = current_ports_hash.clone();
                write_json_atomic(&marker_path, &marker, 0o600)?;
                if !hydrated_ecosystems.contains(&key) {
                    hydrated_ecosystems.push(key.clone());
                }
                if !satisfied_targets.contains(&target_idx) {
                    satisfied_targets.push(target_idx);
                }
                if let Some(fp) = post_install_fingerprint {
                    satisfied_fingerprints.insert(target_idx, fp);
                }

                // Revalidate all other previously satisfied targets in case this installer's
                // lifecycle scripts modified their manifests, lockfiles, or workspace membership.
                if satisfied_targets.iter().any(|&idx| idx != target_idx) {
                    let mut revalidated_invalidated = false;
                    let mut revalidation_stopped = false;
                    let mut remaining_satisfied = Vec::with_capacity(satisfied_targets.len());
                    let mut drain = std::mem::take(&mut satisfied_targets).into_iter();
                    while let Some(other_idx) = drain.next() {
                        if other_idx == target_idx {
                            remaining_satisfied.push(other_idx);
                            continue;
                        }
                        if let Some(sig) = SignalTrapGuard::take_signal() {
                            warnings.push(format!(
                                "hydration interrupted by signal {sig} while revalidating cached targets after installing {key}"
                            ));
                            timed_out = true;
                            revalidation_stopped = true;
                            remaining_satisfied.push(other_idx);
                            remaining_satisfied.extend(drain);
                            break;
                        }
                        if Instant::now() >= deadline {
                            warnings.push(format!(
                                "hydration timed out while revalidating cached targets after installing {key}"
                            ));
                            timed_out = true;
                            revalidation_stopped = true;
                            remaining_satisfied.push(other_idx);
                            remaining_satisfied.extend(drain);
                            break;
                        }
                        let other = &detected[other_idx];
                        let other_key = other.key();
                        let missing_recorded_path =
                            marker.installed_paths.get(&other_key).is_some_and(|paths| {
                                paths
                                    .iter()
                                    .any(|p| !matches!(wt_root.lstat(Path::new(p)), Ok(Some(_))))
                            });
                        let (stale_or_changed, refreshed_npm_root) = if other.pm
                            == PackageManager::Npm
                        {
                            match resolve_effective_npm_root(
                                &wt_root,
                                &worktree_path,
                                &other.dir_rel,
                                npm_bin_for_resolve.as_deref(),
                                Some(&tool_env),
                                Some(deadline),
                            ) {
                                Ok(EffectiveNpmRootResolution::Resolved(eff_root)) => {
                                    let fresh_hash = compute_npm_ecosystem_hash(
                                        &wt_root,
                                        other,
                                        &eff_root.dir_rel,
                                        &post_extras,
                                    );
                                    let changed = missing_recorded_path
                                        || is_incomplete_ecosystem_hash(&fresh_hash)
                                        || satisfied_fingerprints
                                            .get(&other_idx)
                                            .map(String::as_str)
                                            != Some(fresh_hash.as_str());
                                    (changed, Some(eff_root.dir_rel))
                                }
                                Ok(EffectiveNpmRootResolution::TimedOut) => {
                                    warnings.push(format!(
                                            "npm workspace resolution for {other_key} timed out while revalidating cached targets after installing {key}"
                                        ));
                                    timed_out = true;
                                    revalidation_stopped = true;
                                    remaining_satisfied.push(other_idx);
                                    remaining_satisfied.extend(drain);
                                    break;
                                }
                                Ok(EffectiveNpmRootResolution::Interrupted(sig)) => {
                                    warnings.push(format!(
                                            "npm workspace resolution for {other_key} interrupted by signal {sig} while revalidating cached targets after installing {key}"
                                        ));
                                    timed_out = true;
                                    revalidation_stopped = true;
                                    remaining_satisfied.push(other_idx);
                                    remaining_satisfied.extend(drain);
                                    break;
                                }
                                Err(_) => (true, None),
                            }
                        } else {
                            let fresh_hash =
                                compute_single_ecosystem_hash(&wt_root, other, &post_extras);
                            let changed = missing_recorded_path
                                || is_incomplete_ecosystem_hash(&fresh_hash)
                                || satisfied_fingerprints.get(&other_idx).map(String::as_str)
                                    != Some(fresh_hash.as_str());
                            (changed, None)
                        };

                        if stale_or_changed {
                            satisfied_npm_effective_roots.remove(&other_idx);
                            satisfied_fingerprints.remove(&other_idx);
                            hydrated_ecosystems.retain(|k| k != &other_key);
                            if marker.ecosystem_hashes.remove(&other_key).is_some() {
                                revalidated_invalidated = true;
                            }
                            let repairs = repair_counts.entry(other_idx).or_insert(0);
                            if *repairs < MAX_TARGET_REPAIRS {
                                *repairs += 1;
                                if other.pm == PackageManager::Npm {
                                    npm_repair_queue.push_back(other_idx);
                                } else {
                                    non_npm_repair_queue.push_back(other_idx);
                                }
                            } else {
                                let msg = format!(
                                    "manifest or lockfile inputs for {other_key} were repeatedly modified by `{key}` and could not be repaired within the retry limit"
                                );
                                warnings.push(msg.clone());
                                failed_ecosystems.push((other_key, msg));
                            }
                        } else {
                            if let Some(root_dir) = refreshed_npm_root {
                                satisfied_npm_effective_roots.insert(other_idx, root_dir);
                            }
                            remaining_satisfied.push(other_idx);
                        }
                    }
                    satisfied_targets = remaining_satisfied;
                    if revalidated_invalidated {
                        write_json_atomic(&marker_path, &marker, 0o600)?;
                    }
                    if revalidation_stopped {
                        break;
                    }
                }
            }
            InstallOutcome::TimedOut => {
                timed_out = true;
                let stage = install_res.timeout_stage.unwrap_or("dependency install");
                warnings.push(format!(
                    "{stage} for {key} ({}) timed out and was terminated",
                    target.pm.binary_name()
                ));
                break;
            }
            InstallOutcome::Interrupted(sig) => {
                timed_out = true;
                warnings.push(format!(
                    "dependency install for {key} ({}) interrupted by signal {sig} and terminated",
                    target.pm.binary_name()
                ));
                break;
            }
            InstallOutcome::Failed(msg) => {
                warnings.push(format!("dependency install failed for {key}: {msg}"));
                failed_ecosystems.push((key, msg));
            }
            InstallOutcome::HelpersSurvived => {
                return Err(GroveError::Operational(
                    "installer helper processes or installer lock remained active; preserving recovery state and backup"
                        .to_string(),
                ));
            }
        }
    }

    let mut out = make_outcome(
        trust_state,
        Some(assignment),
        warnings,
        false,
        effective_config,
    );
    out.hydrated_ecosystems = hydrated_ecosystems;
    out.skipped_ecosystems = skipped_ecosystems;
    out.failed_ecosystems = failed_ecosystems;
    out.timed_out = timed_out;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn compute_wall_clock_deadline(
    start_time: Instant,
    opts: &HydrateOptions,
    cfg: &EffectiveConfig,
) -> Instant {
    let total_secs = if opts.git_post_checkout.is_some() {
        cfg.hydrate.post_checkout_timeout_secs
    } else if opts.session_start {
        cfg.hydrate.session_start_timeout_secs
    } else {
        cfg.hydrate.manual_timeout_secs
    };

    let effective_secs = if opts.is_hook_mode() && total_secs > HOOK_CLEANUP_RESERVE_SECS * 2 {
        total_secs - HOOK_CLEANUP_RESERVE_SECS
    } else {
        total_secs
    };

    start_time + Duration::from_secs(effective_secs.max(1))
}

pub(crate) fn detect_in_progress_git_op(gitdir: &Path) -> Option<&'static str> {
    IN_PROGRESS_GIT_OPS
        .iter()
        .copied()
        .find(|marker| fs::symlink_metadata(gitdir.join(marker)).is_ok())
}

pub(crate) fn verify_worktree_identity_locked(
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<(), GroveError> {
    let meta = fs::symlink_metadata(gitdir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "worktree gitdir is no longer a regular directory: {}",
            gitdir.display()
        )));
    }
    let dot_git = worktree_path.join(".git");
    let dot_git_meta = fs::symlink_metadata(&dot_git)?;
    if dot_git_meta.file_type().is_symlink() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked .git entry at {}",
            dot_git.display()
        )));
    }
    let gitdir_backlink = gitdir.join("gitdir");
    let backlink_meta = fs::symlink_metadata(&gitdir_backlink)?;
    if backlink_meta.file_type().is_symlink() || !backlink_meta.is_file() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked or non-regular gitdir backlink at {}",
            gitdir_backlink.display()
        )));
    }
    let raw = fs::read(&gitdir_backlink)?;
    let trimmed = trim_line_endings(&raw);
    let target = Path::new(OsStr::from_bytes(trimmed));
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        gitdir.join(target)
    };
    let resolved_meta = fs::symlink_metadata(&resolved)?;
    if resolved_meta.file_type().is_symlink() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked gitdir backlink target at {}",
            resolved.display()
        )));
    }
    let expected = canonicalize_best_effort(&dot_git);
    if canonicalize_best_effort(&resolved) != expected {
        return Err(GroveError::SafetyRefusal(format!(
            "worktree identity changed while acquiring worktree.lock for {}",
            worktree_path.display()
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn update_start_marker(
    git: &GitRunner,
    common_dir: &Path,
    gitdir: &Path,
    head_oid: &str,
    baseline: &ResolvedBaseline,
    is_full_trust: bool,
    is_untrusted_pr: bool,
    force_reanchor: bool,
) -> Result<(), GroveError> {
    let branch_out = git.run(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("symbolic-ref"),
            OsStr::new("--quiet"),
            OsStr::new("HEAD"),
        ],
    )?;
    let current_branch = if branch_out.status.success() {
        let raw = branch_out.stdout_lossy().trim().to_string();
        raw.strip_prefix("refs/heads/").map(ToString::to_string)
    } else {
        None
    };

    let head_on_baseline = is_ancestor_pretrust(git, common_dir, head_oid, &baseline.oid)?;

    let path = gitdir.join("grove-start.json");
    let existing = read_json_optional::<StartMarker>(&path)?;

    let was_untrusted_pr = existing.as_ref().is_some_and(|m| m.untrusted_pr);
    let mut changed = true;
    let updated = match existing {
        Some(mut marker) if !force_reanchor && marker.branch == current_branch => {
            changed = false;
            if is_untrusted_pr && !marker.untrusted_pr {
                marker.untrusted_pr = true;
                changed = true;
            }
            if !head_on_baseline && marker.last_unmerged_sha.as_deref() != Some(head_oid) {
                marker.last_unmerged_sha = Some(head_oid.to_string());
                changed = true;
            }
            marker
        }
        _ => StartMarker {
            version: STATE_SCHEMA_VERSION,
            branch: current_branch,
            start_sha: head_oid.to_string(),
            start_trusted: is_full_trust,
            last_unmerged_sha: (!head_on_baseline).then(|| head_oid.to_string()),
            untrusted_pr: was_untrusted_pr || is_untrusted_pr,
        },
    };

    if changed {
        write_json_atomic(&path, &updated, 0o600)?;
    }
    Ok(())
}

fn canonicalize_quarantine_lookup_path(path: &Path) -> PathBuf {
    let best = crate::git::canonicalize_best_effort(path);
    if !best
        .components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return best;
    }
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in best.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(
                    stack.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    stack.push(comp);
                }
            }
            other => stack.push(other),
        }
    }
    let cleaned: PathBuf = stack.iter().collect();
    crate::git::canonicalize_best_effort(&cleaned)
}

fn is_lock_timeout_error(err: &GroveError) -> bool {
    matches!(err, GroveError::Operational(ref msg) if msg.contains("timed out waiting for lock"))
}

enum PreRollbackOutcome {
    None,
    RolledBack {
        restored_target: PathBuf,
        note: Option<String>,
    },
    HookLockTimedOut {
        repo_id: String,
        common_dir: PathBuf,
        warning: String,
        effective_config: Box<EffectiveConfig>,
    },
}

fn try_rollback_dead_quarantine_for_target(
    home_ro: &GroveHome,
    home_override: Option<&Path>,
    user_config: &UserConfig,
    target_dir: &Path,
    target_unenrolled: bool,
    start_time: Instant,
    opts: &HydrateOptions,
) -> Result<PreRollbackOutcome, GroveError> {
    let hook_mode = opts.is_hook_mode();
    let target_lmeta = lstat_optional(target_dir).ok().flatten();
    if target_lmeta
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink())
    {
        return Ok(PreRollbackOutcome::None);
    }
    let target_missing = target_lmeta.is_none();
    let Ok(records) = list_quarantine_records(home_ro, None) else {
        return Ok(PreRollbackOutcome::None);
    };
    let canon_target = canonicalize_quarantine_lookup_path(target_dir);
    let matched = records.into_iter().find(|aq| {
        if !matches!(
            aq.record.phase,
            QuarantinePhase::PreRename | QuarantinePhase::Quarantined
        ) {
            return false;
        }
        let orig = canonicalize_quarantine_lookup_path(Path::new(&aq.record.original_path));
        if target_unenrolled {
            orig == canon_target
                && (target_missing
                    || (aq.record.phase == QuarantinePhase::PreRename
                        && !Path::new(&aq.record.gitdir).exists()))
        } else {
            let quar = canonicalize_quarantine_lookup_path(Path::new(&aq.record.quarantine_path));
            aq.record.phase == QuarantinePhase::Quarantined && quar == canon_target
        }
    });

    let Some(aq) = matched else {
        return Ok(PreRollbackOutcome::None);
    };

    let Some(enrollment) = user_config.repos.get(&aq.record.repo_id) else {
        return Ok(PreRollbackOutcome::None);
    };
    if !matches!(
        check_gate0_pure_rust(&enrollment.canonical_common_dir, user_config)?,
        Gate0Result::Enrolled { .. }
    ) {
        return Ok(PreRollbackOutcome::None);
    }

    if is_process_instance_active(aq.record.pid, &aq.record.started_at_os) {
        if hook_mode {
            return Ok(PreRollbackOutcome::None);
        }
        return Err(GroveError::SafetyRefusal(format!(
            "worktree {} has an active quarantine record (pid {})",
            aq.record.original_path, aq.record.pid
        )));
    }

    let prelim_effective = EffectiveConfig::merge(
        user_config,
        Some(&aq.record.repo_id),
        None,
        &CliOverrides::default(),
    );
    let deadline = compute_wall_clock_deadline(start_time, opts, &prelim_effective);

    let home = match home_override {
        Some(path) => GroveHome::ensure_initialized_at(path.to_path_buf())?,
        None => GroveHome::ensure_initialized()?,
    };
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    let rolled = match try_locked_dead_quarantine_rollback_with_deadline(
        &home,
        &locks,
        &git,
        &aq,
        false,
        Some(deadline),
    ) {
        Ok(rolled) => rolled,
        Err(err) if hook_mode && is_lock_timeout_error(&err) => {
            return Ok(PreRollbackOutcome::HookLockTimedOut {
                repo_id: aq.record.repo_id,
                common_dir: enrollment.canonical_common_dir.clone(),
                warning: err.to_string(),
                effective_config: Box::new(prelim_effective),
            });
        }
        Err(err) => return Err(err),
    };
    if rolled {
        let note = Some(format!(
            "rolled back interrupted dead-PID quarantine for {}",
            aq.record.original_path
        ));
        return Ok(PreRollbackOutcome::RolledBack {
            restored_target: PathBuf::from(&aq.record.original_path),
            note,
        });
    }
    if lstat_optional(&aq.record_path)?.is_none() && Path::new(&aq.record.original_path).is_dir() {
        return Ok(PreRollbackOutcome::RolledBack {
            restored_target: PathBuf::from(&aq.record.original_path),
            note: None,
        });
    }
    Ok(PreRollbackOutcome::None)
}

pub(crate) fn load_tracked_grove_toml(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    trust_state: &TrustState,
    baseline: &ResolvedBaseline,
) -> Result<Option<RepoGroveToml>, GroveError> {
    let spec = match trust_state {
        TrustState::FullTrust { .. } => "HEAD:.grove.toml".to_string(),
        TrustState::UntrustedPr { .. }
        | TrustState::Unverified { .. }
        | TrustState::BlockedTrustDowngrade { .. } => format!("{}:.grove.toml", baseline.oid),
        TrustState::Unenrolled => return Ok(None),
    };
    let Some(bytes) = git_show_optional(git, gitdir, wt, &spec)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|err| GroveError::Operational(format!("invalid UTF-8 in {spec}: {err}")))?;
    Ok(Some(RepoGroveToml::parse(&text)?))
}

fn load_worktreeinclude_lines(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    env_source: Option<&Path>,
) -> Result<Vec<String>, GroveError> {
    if let Some(bytes) = git_show_optional(git, gitdir, wt, "HEAD:.worktreeinclude")? {
        return Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .map(ToString::to_string)
            .collect());
    }
    if let Some(src) = env_source {
        if let Ok(src_root) = SafeRoot::open(src) {
            if let Ok(Some(meta)) = src_root.lstat(Path::new(".worktreeinclude")) {
                if !meta.is_dir && !meta.is_symlink {
                    if let Ok(bytes) =
                        src_root.read_capped(Path::new(".worktreeinclude"), MAX_SMALL_FILE_BYTES)
                    {
                        return Ok(String::from_utf8_lossy(&bytes)
                            .lines()
                            .map(ToString::to_string)
                            .collect());
                    }
                }
            }
        }
    }
    Ok(Vec::new())
}

fn adopt_worktreeinclude_files(
    wt_root: &SafeRoot,
    gitdir: &Path,
    paths: &[PathBuf],
) -> Result<(), GroveError> {
    let sums_path = gitdir.join("grove-local-sums.json");
    let mut sums = read_json_optional::<LocalSums>(&sums_path)?.unwrap_or_default();
    let mut dirty = false;
    for rel in paths {
        let Ok(bytes) = wt_root.read_capped(rel, MAX_SMALL_FILE_BYTES) else {
            continue;
        };
        let key = rel_path_key(rel)?;
        sums.files.insert(
            key,
            LocalSumEntry {
                normalized_sha256: sha256_hex(&bytes),
                synthesized: false,
            },
        );
        dirty = true;
    }
    if dirty {
        write_json_atomic(&sums_path, &sums, 0o600)?;
    }
    Ok(())
}

fn is_clean_abs_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().is_empty()
        && !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn normalize_repo_roots(repo_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(repo_roots.len() * 2);
    for root in repo_roots {
        if !root.as_os_str().is_empty() {
            out.push(root.clone());
            if let Ok(canon) = fs::canonicalize(root) {
                if canon != *root {
                    out.push(canon);
                }
            }
        }
    }
    out
}

fn is_inside_any_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    if roots.iter().any(|r| candidate.starts_with(r)) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(candidate) {
        if roots.iter().any(|r| canon.starts_with(r)) {
            return true;
        }
    }
    false
}

fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

fn file_exists_regular(root: &SafeRoot, rel: &Path) -> bool {
    matches!(
        root.lstat(rel),
        Ok(Some(entry)) if !entry.is_dir && !entry.is_symlink
    )
}

fn join_rel(dir_rel: &Path, leaf: &str) -> PathBuf {
    if dir_rel.as_os_str().is_empty() {
        PathBuf::from(leaf)
    } else {
        dir_rel.join(leaf)
    }
}

fn rel_path_key(rel: &Path) -> Result<String, GroveError> {
    let comps = validate_rel_path(rel)?;
    let mut parts = Vec::with_capacity(comps.len());
    for comp in comps {
        let s = comp.to_str().ok_or_else(|| {
            GroveError::SafetyRefusal(format!("non-UTF-8 relative path: {}", rel.display()))
        })?;
        parts.push(s.to_string());
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn npm_workspace_matcher_supports_array_object_negation_and_literal_separator() {
        let arr = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["./packages/*/","tools/cli","!packages/ignored"]}"#,
        )
        .unwrap();
        assert!(arr.is_member(Path::new("packages/ui")));
        assert!(arr.is_member(Path::new("tools/cli")));
        assert!(!arr.is_member(Path::new("packages/ignored")));
        assert!(!arr.is_member(Path::new("packages/ui/nested")));
        assert!(!arr.is_member(Path::new("apps/web")));

        let obj = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":{"packages":["packages/**","!packages/skip"]}}"#,
        )
        .unwrap();
        assert!(obj.is_member(Path::new("packages/ui")));
        assert!(obj.is_member(Path::new("packages/ui/nested")));
        assert!(!obj.is_member(Path::new("packages/skip")));
        assert!(!obj.is_member(Path::new("services/api")));

        let empty = NpmWorkspaceMatcher::from_json_str(r#"{"name":"plain"}"#).unwrap();
        assert!(!empty.is_member(Path::new("packages/ui")));
    }

    #[test]
    fn npm_workspace_matcher_matches_leading_bang_parity_rules() {
        // Standalone `!!packages/ui` is a positive pattern (even bang count).
        let standalone = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["!!packages/ui","!packages/excluded"]}"#,
        )
        .unwrap();
        assert!(standalone.is_member(Path::new("packages/ui")));
        assert!(!standalone.is_member(Path::new("packages/excluded")));

        // Parity across `!`, `!!`, and `!!!`: odd = negative, even = positive.
        let parity = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/*","!packages/excluded","!packages/ui","!!packages/ui","!!!packages/triple"]}"#,
        )
        .unwrap();
        assert!(parity.is_member(Path::new("packages/a")));
        assert!(!parity.is_member(Path::new("packages/excluded")));
        assert!(parity.is_member(Path::new("packages/ui")));
        assert!(!parity.is_member(Path::new("packages/triple")));
    }

    #[test]
    fn npm_workspace_matcher_matches_npm_exclusion_override_rules() {
        // Matches npm's `@npmcli/map-workspaces` (`appendNegatedPatterns`): processing
        // `!!packages/b/a` removes the earlier `!packages/b/**` exclusion, so sibling
        // `packages/b/c` (and `packages/b`) still match `packages/**`!
        let override_case = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/**","!packages/b/**","!!packages/b/a"]}"#,
        )
        .unwrap();
        assert!(override_case.is_member(Path::new("packages/a")));
        assert!(override_case.is_member(Path::new("packages/b")));
        assert!(override_case.is_member(Path::new("packages/b/a")));
        assert!(
            override_case.is_member(Path::new("packages/b/c")),
            "sibling packages/b/c must remain matched once !!packages/b/a removes !packages/b/**"
        );

        // Without the later re-inclusion, `!packages/b/**` excludes `packages/b` and all children.
        let excluded_subtree = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/**","!packages/b/**"]}"#,
        )
        .unwrap();
        assert!(excluded_subtree.is_member(Path::new("packages/a")));
        assert!(!excluded_subtree.is_member(Path::new("packages/b")));
        assert!(!excluded_subtree.is_member(Path::new("packages/b/a")));
        assert!(!excluded_subtree.is_member(Path::new("packages/b/c")));

        // `!packages/b` (without `/**`) excludes only `packages/b`, not its children.
        let excluded_single = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/**","!packages/b","!!packages/b/a"]}"#,
        )
        .unwrap();
        assert!(excluded_single.is_member(Path::new("packages/a")));
        assert!(!excluded_single.is_member(Path::new("packages/b")));
        assert!(excluded_single.is_member(Path::new("packages/b/a")));
        assert!(excluded_single.is_member(Path::new("packages/b/c")));

        // Matches npm's in-place loop when two consecutive negated patterns match a later
        // positive pattern: the first is spliced out and the second remains to eagerly prune.
        let splice_parity = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/**","!packages/b/**","!packages/**","packages/b/a"]}"#,
        )
        .unwrap();
        assert!(!splice_parity.is_member(Path::new("packages/a")));
        assert!(!splice_parity.is_member(Path::new("packages/b/a")));
        assert!(!splice_parity.is_member(Path::new("packages/b/c")));
    }

    #[test]
    fn has_ambiguous_or_extglob_workspace_patterns_classifies_extglobs_and_exclusion_overrides() {
        // Simple patterns and negations strictly after positive patterns are allowed.
        assert!(!has_ambiguous_or_extglob_workspace_patterns(&[
            "packages/*".to_string(),
        ]));
        assert!(!has_ambiguous_or_extglob_workspace_patterns(&[
            "packages/*".to_string(),
            "!packages/excluded".to_string(),
        ]));
        assert!(!has_ambiguous_or_extglob_workspace_patterns(&[
            "./packages/*/".to_string(),
            "tools/cli".to_string(),
            "!packages/ignored".to_string(),
        ]));
        assert!(!has_ambiguous_or_extglob_workspace_patterns(&[
            "!!packages/ui".to_string(),
            "!packages/excluded".to_string(),
            "!!!packages/triple".to_string(),
        ]));

        // Extended globs (`@(`, `+(`, `*(`, `?(`, `!(`) must be flagged.
        for extglob in [
            "packages/@(ui|api)",
            "packages/+(a|b)",
            "packages/*(a|b)",
            "packages/?(a|b)",
            "packages/!(excluded)",
            "!(excluded)",
        ] {
            assert!(
                has_ambiguous_or_extglob_workspace_patterns(&[extglob.to_string()]),
                "extglob `{extglob}` must be flagged"
            );
        }

        // Any positive/re-inclusion pattern appearing after a negated pattern must be flagged.
        assert!(has_ambiguous_or_extglob_workspace_patterns(&[
            "packages/**".to_string(),
            "!packages/b/**".to_string(),
            "!!packages/b/a".to_string(),
        ]));
        assert!(has_ambiguous_or_extglob_workspace_patterns(&[
            "packages/**".to_string(),
            "!packages/b/**".to_string(),
            "packages/b/a".to_string(),
        ]));
        assert!(has_ambiguous_or_extglob_workspace_patterns(&[
            "!packages/excluded".to_string(),
            "packages/*".to_string(),
        ]));
    }

    #[test]
    fn resolve_npm_workspaces_fails_closed_when_located_map_workspaces_errors() {
        use std::os::unix::fs::PermissionsExt;

        let tool_env = SanitizedToolEnv {
            path: std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
            normalized_roots: Vec::new(),
        };
        if tool_env.resolve("node").is_none() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        fs::create_dir_all(wt.join("packages/a")).unwrap();
        // Simple pattern that WOULD normally allow fallback, to prove we do NOT silently fall back
        // when `@npmcli/map-workspaces` was located next to the selected `npm` and failed!
        fs::write(
            wt.join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(
            wt.join("packages/a/package.json"),
            r#"{"name":"@t/a","version":"1.0.0"}"#,
        )
        .unwrap();

        let prefix = tmp.path().join("npm-prefix");
        let npm_bin = prefix.join("bin/npm");
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(npm_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(&npm_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&npm_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            r#"{"name":"@npmcli/map-workspaces","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            mw_dir.join("index.js"),
            "module.exports = async () => { throw new Error('simulated map-workspaces failure'); };\n",
        )
        .unwrap();

        let wt_root = SafeRoot::open(&wt).unwrap();
        let err = resolve_npm_workspaces(
            &wt_root,
            &wt,
            Path::new(""),
            Some(&npm_bin),
            Some(&tool_env),
            None,
        )
        .err()
        .expect("located @npmcli/map-workspaces failure must fail closed without silent fallback");
        assert!(
            matches!(err, GroveError::Operational(_)),
            "expected Operational error, got: {err:?}"
        );
        assert!(
            err.to_string().contains("simulated map-workspaces failure"),
            "expected error detail from @npmcli/map-workspaces, got: {err}"
        );
    }

    #[test]
    fn npm_workspace_matcher_from_package_json_rejects_oversized_and_unreadable_manifests() {
        let tmp = TempDir::new().unwrap();
        let root = SafeRoot::open(tmp.path()).unwrap();

        // 1. Absent package.json -> Ok(empty).
        let absent = NpmWorkspaceMatcher::from_package_json(&root, Path::new("")).unwrap();
        assert!(!absent.is_member(Path::new("packages/a")));

        // 2. Valid package.json without `workspaces` -> Ok(empty).
        fs::write(tmp.path().join("package.json"), r#"{"name":"plain"}"#).unwrap();
        let plain = NpmWorkspaceMatcher::from_package_json(&root, Path::new("")).unwrap();
        assert!(!plain.is_member(Path::new("packages/a")));

        // 3. Oversized (> 2 MiB) valid JSON -> Err(SafetyRefusal).
        let pad = " ".repeat((MAX_SMALL_FILE_BYTES as usize) + 64);
        let oversized = format!(r#"{{"name":"big","workspaces":["packages/*"],"pad":"{pad}"}}"#);
        fs::write(tmp.path().join("package.json"), oversized).unwrap();
        let err = NpmWorkspaceMatcher::from_package_json(&root, Path::new(""))
            .err()
            .expect("oversized package.json must fail instead of returning empty workspaces");
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for oversized package.json, got: {err:?}"
        );

        // 4. Invalid JSON -> Err(Operational).
        fs::write(tmp.path().join("package.json"), "{not-valid-json").unwrap();
        let err = NpmWorkspaceMatcher::from_package_json(&root, Path::new(""))
            .err()
            .expect("invalid JSON package.json must fail");
        assert!(
            matches!(err, GroveError::Operational(_)),
            "expected Operational for invalid JSON package.json, got: {err:?}"
        );

        // 5. Symlinked package.json -> Err(SafetyRefusal).
        let target_file = tmp.path().join("real-pkg.json");
        fs::write(
            &target_file,
            r#"{"name":"real","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::remove_file(tmp.path().join("package.json")).unwrap();
        std::os::unix::fs::symlink(&target_file, tmp.path().join("package.json")).unwrap();
        let err = NpmWorkspaceMatcher::from_package_json(&root, Path::new(""))
            .err()
            .expect("symlinked package.json must fail");
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for symlinked package.json, got: {err:?}"
        );
    }

    #[test]
    fn parse_linux_proc_stat_bytes_handles_non_utf8_comm_and_extracts_fields() {
        // Real Linux `/proc/<pid>/stat` format including spaces and parens in comm:
        // fields: 1(pid) 2(comm) 3(state) 4(ppid) 5(pgrp) ... 20(num_threads) ... 22(starttime)
        let live = b"4321 (npm (ci) worker) S 1 4300 4300 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 3 0 987654321 1000 50";
        assert_eq!(
            parse_linux_proc_stat_bytes(live),
            Some(LinuxProcStat {
                pgid: 4300,
                started_at_os: "987654321".to_string(),
                is_zombie_state: false,
                num_threads: 3,
            })
        );

        let zombie =
            b"4322 (sleep) Z 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0";
        assert_eq!(
            parse_linux_proc_stat_bytes(zombie),
            Some(LinuxProcStat {
                pgid: 4300,
                started_at_os: "123456".to_string(),
                is_zombie_state: true,
                num_threads: 1,
            })
        );

        // Non-UTF-8 raw bytes and embedded ") " inside `comm` must still parse cleanly!
        let mut non_utf8 = Vec::new();
        non_utf8.extend_from_slice(b"4323 (bad-\xff-\xfe) (comm) S 1 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 555666 0 0");
        assert_eq!(
            parse_linux_proc_stat_bytes(&non_utf8),
            Some(LinuxProcStat {
                pgid: 4300,
                started_at_os: "555666".to_string(),
                is_zombie_state: false,
                num_threads: 1,
            })
        );
    }

    #[test]
    fn linux_zombie_liveness_retains_multithreaded_and_live_worker_tasks() {
        let tmp = TempDir::new().unwrap();

        // 1. Multi-threaded zombie main thread (`num_threads > 1`): must be treated as LIVE.
        let mt_dir = tmp.path().join("mt");
        fs::create_dir_all(mt_dir.join("task/4322")).unwrap();
        let mt_stat = parse_linux_proc_stat_bytes(
            b"4322 (worker) Z 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 2 0 123456 0 0",
        )
        .unwrap();
        assert!(
            !linux_proc_stat_is_true_zombie(&mt_dir, &mt_stat),
            "multithreaded zombie main thread (num_threads=2) must be treated as live"
        );

        // 2. `num_threads == 1` in main stat, but a live worker task exists under `task/<tid>/stat`:
        //    must be treated as LIVE.
        let live_task_dir = tmp.path().join("live_task");
        fs::create_dir_all(live_task_dir.join("task/4322")).unwrap();
        fs::create_dir_all(live_task_dir.join("task/4323")).unwrap();
        fs::write(
            live_task_dir.join("task/4322/stat"),
            b"4322 (main) Z 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0",
        )
        .unwrap();
        fs::write(
            live_task_dir.join("task/4323/stat"),
            b"4323 (bg) S 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123457 0 0",
        )
        .unwrap();
        let single_z_stat = parse_linux_proc_stat_bytes(
            b"4322 (main) Z 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0",
        )
        .unwrap();
        assert!(
            !linux_proc_stat_is_true_zombie(&live_task_dir, &single_z_stat),
            "zombie main thread with a live worker task must be treated as live"
        );

        // 3. True single-thread zombie (`num_threads == 1` and only zombie task): ignored as zombie.
        let true_z_dir = tmp.path().join("true_z");
        fs::create_dir_all(true_z_dir.join("task/4322")).unwrap();
        fs::write(
            true_z_dir.join("task/4322/stat"),
            b"4322 (main) Z 100 4300 4300 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0",
        )
        .unwrap();
        assert!(
            linux_proc_stat_is_true_zombie(&true_z_dir, &single_z_stat),
            "true single-thread zombie must be ignored as zombie"
        );

        // 4. Unreadable/corrupt task stat fails closed (treated as live).
        let bad_task_dir = tmp.path().join("bad_task");
        fs::create_dir_all(bad_task_dir.join("task/4322")).unwrap();
        fs::write(bad_task_dir.join("task/4322/stat"), b"corrupt").unwrap();
        assert!(
            !linux_proc_stat_is_true_zombie(&bad_task_dir, &single_z_stat),
            "unparseable task stat must fail closed (treat as live)"
        );
    }

    #[test]
    fn recover_active_install_retains_uninspectable_helper_and_defers_rollback() {
        let tmp = TempDir::new().unwrap();
        let gitdir = tmp.path();
        let active_path = gitdir.join("grove-active-install.json");
        let active = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid: 5000,
            started_at_os: "leader-start".to_string(),
            pre_spawn: false,
            helpers_survived: true,
            surviving_members: vec![
                SurvivingProcess {
                    pid: 5001,
                    started_at_os: "helper-uninspectable".to_string(),
                },
                SurvivingProcess {
                    pid: 5002,
                    started_at_os: "helper-exited".to_string(),
                },
                SurvivingProcess {
                    pid: 5003,
                    started_at_os: "helper-reused".to_string(),
                },
                SurvivingProcess {
                    pid: 5004,
                    started_at_os: "helper-zombie".to_string(),
                },
            ],
            lock_file: None,
            install_token: None,
        };
        write_json_atomic(&active_path, &active, 0o600).unwrap();

        let mut signaled_groups = Vec::new();
        let mut signaled_pids = Vec::new();
        let mut lookup = |pid: u32| match pid {
            5000 => ProcessLookup::NotActive,
            5001 => ProcessLookup::Uninspectable,
            5002 => ProcessLookup::NotActive,
            5003 => ProcessLookup::Found(ProcessIdentity {
                pgid: 9999,
                started_at_os: "different-start".to_string(),
                is_zombie: false,
            }),
            5004 => ProcessLookup::Found(ProcessIdentity {
                pgid: 5000,
                started_at_os: "helper-zombie".to_string(),
                is_zombie: true,
            }),
            _ => ProcessLookup::NotActive,
        };
        let mut pgid_alive = |_pgid: u32| false;
        let mut list_group = |_pgid: u32| Some(Vec::new());
        let mut check_env_token = |_pid: u32, _token: &str| EnvTokenCheck::NotMatched;
        let mut terminate_group = |pgid: u32, _: &[SurvivingProcess]| {
            signaled_groups.push(pgid);
        };
        let mut terminate_pid = |pid: u32, _: &str| {
            signaled_pids.push(pid);
        };
        let mut ops = RecoveryProcessOps {
            lookup: &mut lookup,
            pgid_alive: &mut pgid_alive,
            list_group: &mut list_group,
            check_env_token: &mut check_env_token,
            terminate_group: &mut terminate_group,
            terminate_pid: &mut terminate_pid,
        };
        let mut notes = Vec::new();
        let err =
            recover_active_install_record_with(gitdir, &active_path, active, &mut notes, &mut ops)
                .expect_err("uninspectable helper must defer rollback");
        assert!(matches!(err, GroveError::Operational(_)));
        assert!(signaled_groups.is_empty());
        assert!(signaled_pids.is_empty());
        assert!(active_path.exists(), "journal must be retained");
        let saved: ActiveInstallRecord = read_json(&active_path).unwrap();
        assert_eq!(
            saved.surviving_members,
            vec![SurvivingProcess {
                pid: 5001,
                started_at_os: "helper-uninspectable".to_string(),
            }],
            "only the uninspectable helper should be retained; exited/reused/zombie helpers dropped"
        );
    }

    #[test]
    fn recover_active_install_does_not_adopt_replacement_group_members() {
        let tmp = TempDir::new().unwrap();
        let gitdir = tmp.path();
        let active_path = gitdir.join("grove-active-install.json");
        let active = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid: 6000,
            started_at_os: "orig-leader".to_string(),
            pre_spawn: false,
            helpers_survived: true,
            surviving_members: vec![SurvivingProcess {
                pid: 6001,
                started_at_os: "orig-helper".to_string(),
            }],
            lock_file: None,
            install_token: None,
        };
        write_json_atomic(&active_path, &active, 0o600).unwrap();

        // Simulate: before termination our helper (6001) is verified in pgid 6000; during
        // termination our group exits and an unrelated replacement group (pid 7777) reuses
        // pgid 6000. Post-termination scan MUST NOT adopt pid 7777 into the journal!
        let terminated = std::cell::Cell::new(false);
        let mut lookup = |pid: u32| {
            if !terminated.get() {
                match pid {
                    6001 => ProcessLookup::Found(ProcessIdentity {
                        pgid: 6000,
                        started_at_os: "orig-helper".to_string(),
                        is_zombie: false,
                    }),
                    _ => ProcessLookup::NotActive,
                }
            } else {
                match pid {
                    7777 => ProcessLookup::Found(ProcessIdentity {
                        pgid: 6000,
                        started_at_os: "unrelated-replacement".to_string(),
                        is_zombie: false,
                    }),
                    _ => ProcessLookup::NotActive,
                }
            }
        };
        let mut pgid_alive = |pgid: u32| pgid == 6000;
        let mut list_group = |pgid: u32| {
            if pgid != 6000 {
                return Some(Vec::new());
            }
            if !terminated.get() {
                Some(vec![SurvivingProcess {
                    pid: 6001,
                    started_at_os: "orig-helper".to_string(),
                }])
            } else {
                Some(vec![SurvivingProcess {
                    pid: 7777,
                    started_at_os: "unrelated-replacement".to_string(),
                }])
            }
        };
        let mut check_env_token = |_pid: u32, _token: &str| EnvTokenCheck::NotMatched;
        let mut terminate_group = |_pgid: u32, verified: &[SurvivingProcess]| {
            assert_eq!(verified.len(), 1);
            assert_eq!(verified[0].pid, 6001);
            terminated.set(true);
        };
        let mut terminate_pid = |_pid: u32, _: &str| {};
        let mut ops = RecoveryProcessOps {
            lookup: &mut lookup,
            pgid_alive: &mut pgid_alive,
            list_group: &mut list_group,
            check_env_token: &mut check_env_token,
            terminate_group: &mut terminate_group,
            terminate_pid: &mut terminate_pid,
        };
        let mut notes = Vec::new();
        let err =
            recover_active_install_record_with(gitdir, &active_path, active, &mut notes, &mut ops)
                .expect_err(
                    "uncertain replacement group must defer rollback without adopting members",
                );
        assert!(matches!(err, GroveError::Operational(_)));
        assert!(active_path.exists());
        let saved: ActiveInstallRecord = read_json(&active_path).unwrap();
        assert!(
            !saved.surviving_members.iter().any(|m| m.pid == 7777),
            "replacement group member 7777 must NEVER be adopted into grove-active-install.json, got: {:?}",
            saved.surviving_members
        );
    }

    #[test]
    fn run_pgid_subprocess_persists_helpers_before_reaping_leader() {
        let tmp = TempDir::new().unwrap();
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&gitdir).unwrap();
        let helper_pid_file = tmp.path().join("helper.pid");
        let helper_ready = tmp.path().join("helper.ready");
        let script = format!(
            "/bin/sleep 30 &\necho $! > '{}'\necho ready > '{}'\nexit 0\n",
            helper_pid_file.display(),
            helper_ready.display()
        );
        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };

        let mut callback_called = false;
        let mut persisted_helper_pids = Vec::new();
        let mut leader_was_unreaped_in_cb = false;
        let mut cb = |active_path: &Path,
                      record: &mut ActiveInstallRecord,
                      helpers: &[SurvivingProcess]|
         -> Result<(), GroveError> {
            callback_called = true;
            // Verify the leader is STILL unreaped (waitid with WNOWAIT still reports it exited).
            leader_was_unreaped_in_cb = child_exited_without_reaping(record.pgid).unwrap_or(false);
            persist_surviving_helpers(active_path, record, helpers)?;
            let on_disk: ActiveInstallRecord = read_json(active_path).unwrap();
            persisted_helper_pids = on_disk.surviving_members.iter().map(|m| m.pid).collect();
            Ok(())
        };

        let outcome = run_pgid_subprocess(
            Path::new("/bin/sh"),
            &["-c", &script],
            &[],
            tmp.path(),
            &tool_env,
            Instant::now() + Duration::from_secs(10),
            Some(&gitdir),
            Some(&mut cb),
        )
        .expect("run_pgid_subprocess");

        assert!(matches!(outcome, SubprocessOutcome::Exited { status, .. } if status.success()));
        let expected_helper: u32 = fs::read_to_string(&helper_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(callback_called, "on_helpers_detected callback must run");
        assert!(
            leader_was_unreaped_in_cb,
            "leader must still be unreaped when helper identity is persisted"
        );
        assert!(
            persisted_helper_pids.contains(&expected_helper),
            "helper pid {expected_helper} must be persisted into grove-active-install.json before reaping leader, got {persisted_helper_pids:?}"
        );
        assert!(!gitdir.join("grove-active-install.json").exists());
        assert!(!gitdir.join(INSTALL_GROUP_LOCK_NAME).exists());
    }

    #[test]
    fn parse_linux_proc_environ_and_macos_procargs2_token_parsers() {
        let expected = b"GROVE_ACTIVE_INSTALL_TOKEN=0123456789abcdef0123456789abcdef";

        // Linux `/proc/<pid>/environ` parsing:
        assert!(parse_linux_proc_environ_has_token(
            b"PATH=/usr/bin\0GROVE_ACTIVE_INSTALL_TOKEN=0123456789abcdef0123456789abcdef\0HOME=/tmp\0",
            expected
        ));
        assert!(!parse_linux_proc_environ_has_token(
            b"PATH=/usr/bin\0GROVE_ACTIVE_INSTALL_TOKEN=different\0",
            expected
        ));
        assert!(!parse_linux_proc_environ_has_token(
            b"PREFIX_GROVE_ACTIVE_INSTALL_TOKEN=0123456789abcdef0123456789abcdef\0",
            expected
        ));

        // macOS `KERN_PROCARGS2` parsing:
        let build_procargs2 = |argc: libc::c_int, exec: &[u8], argv: &[&[u8]], envp: &[&[u8]]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&argc.to_ne_bytes());
            buf.extend_from_slice(exec);
            buf.extend_from_slice(b"\0\0\0");
            for arg in argv {
                buf.extend_from_slice(arg);
                buf.push(0);
            }
            for env in envp {
                buf.extend_from_slice(env);
                buf.push(0);
            }
            buf
        };

        let matched = build_procargs2(
            2,
            b"/bin/sleep",
            &[b"/bin/sleep", b"30"],
            &[b"PATH=/usr/bin", expected, b"HOME=/tmp"],
        );
        assert_eq!(
            parse_macos_procargs2_has_token(&matched, expected),
            Some(true)
        );

        // Token in `argv` MUST NOT spoof `envp`:
        let spoofed_argv = build_procargs2(
            2,
            b"/bin/sleep",
            &[b"/bin/sleep", expected],
            &[b"PATH=/usr/bin"],
        );
        assert_eq!(
            parse_macos_procargs2_has_token(&spoofed_argv, expected),
            Some(false)
        );

        // Negative argc, truncated buffer, or SIP-stripped empty `envp` fails closed (`None`):
        assert_eq!(
            parse_macos_procargs2_has_token(&(-1 as libc::c_int).to_ne_bytes(), expected),
            None
        );
        assert_eq!(parse_macos_procargs2_has_token(b"\x01\x00", expected), None);
        let sip_stripped = build_procargs2(2, b"/bin/sleep", &[b"/bin/sleep", b"30"], &[]);
        assert_eq!(
            parse_macos_procargs2_has_token(&sip_stripped, expected),
            None
        );
    }

    #[test]
    #[ignore = "helper subprocess invoked by recover_active_install_verifies_and_terminates_live_helper_via_install_token_after_crash"]
    fn grove_test_sleep_helper() {
        if std::env::var_os("GROVE_TEST_SLEEP_HELPER").is_none() {
            return;
        }
        if let Some(pid_path) = std::env::var_os("GROVE_TEST_HELPER_PID_FILE") {
            let _ = fs::write(&pid_path, format!("{}\n", std::process::id()));
        }
        if let Some(ready_path) = std::env::var_os("GROVE_TEST_HELPER_READY_FILE") {
            let _ = fs::write(&ready_path, "ready\n");
        }
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn recover_active_install_verifies_and_terminates_live_helper_via_install_token_after_crash() {
        struct HelperGuard {
            pid: u32,
            started_at_os: String,
            armed: bool,
        }
        impl HelperGuard {
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for HelperGuard {
            fn drop(&mut self) {
                if !self.armed || self.pid <= 1 || self.started_at_os.is_empty() {
                    return;
                }
                if matches!(
                    lookup_process_identity(self.pid),
                    ProcessLookup::Found(id)
                        if !id.is_zombie && id.started_at_os == self.started_at_os
                ) {
                    let _ = unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) };
                }
            }
        }

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&gitdir).unwrap();

        // Prepare a pre-existing npm backup journal + backup dir to verify full rollback succeeds.
        let backup_dir = tmp.path().join(".grove-npm-backup-token-crash-test");
        fs::create_dir_all(backup_dir.join("0")).unwrap();
        fs::write(backup_dir.join("0/keep.txt"), "restored-after-crash\n").unwrap();
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::write(wt.join("node_modules/partial.txt"), "clobbered\n").unwrap();
        let backup_journal = NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: backup_dir.to_string_lossy().to_string(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        };
        write_json_atomic(
            &gitdir.join("grove-npm-backup.json"),
            &backup_journal,
            0o600,
        )
        .unwrap();

        // Spawn a leader process in its own PGID with `GROVE_ACTIVE_INSTALL_TOKEN=<token>` that
        // spawns a non-SIP live helper (our own test binary running `grove_test_sleep_helper`) in
        // the same PGID and exits immediately. Using `current_exe()` guarantees full `envp`
        // visibility via `KERN_PROCARGS2` on macOS (unlike SIP-protected `/bin/sleep`) and
        // `/proc/<pid>/environ` on Linux with zero external tool dependencies.
        let token = generate_install_token().unwrap();
        let helper_pid_file = tmp.path().join("helper.pid");
        let helper_ready = tmp.path().join("helper.ready");
        let current_exe = std::env::current_exe().expect("current_exe");
        let script = format!(
            "GROVE_TEST_SLEEP_HELPER=1 GROVE_TEST_HELPER_PID_FILE='{}' GROVE_TEST_HELPER_READY_FILE='{}' '{}' --exact hydrate::tests::grove_test_sleep_helper --ignored --nocapture >/dev/null 2>&1 &\nexit 0\n",
            helper_pid_file.display(),
            helper_ready.display(),
            current_exe.display(),
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script])
            .env(GROVE_ACTIVE_INSTALL_TOKEN_ENV, &token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut leader = cmd.spawn().expect("spawn leader");
        let pgid = leader.id();
        let leader_start = query_process_start_id(pgid).unwrap_or_default();

        // Completely reap the leader while `grove-active-install.json` has ONLY the leader +
        // `install_token` and `surviving_members: []` (simulating Grove crashing before
        // `persist_surviving_helpers` could run!).
        let status = leader.wait().expect("reap leader");
        assert!(status.success());

        let wait_ready_end = Instant::now() + Duration::from_secs(10);
        while !helper_ready.exists() && Instant::now() < wait_ready_end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(helper_ready.exists(), "helper must have started");
        let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let helper_start = query_process_start_id(helper_pid)
            .expect("query helper start time while helper is active");
        let mut guard = HelperGuard {
            pid: helper_pid,
            started_at_os: helper_start,
            armed: true,
        };
        assert!(
            is_process_active(helper_pid),
            "helper pid {helper_pid} must be alive before recovery"
        );
        assert_eq!(
            check_process_env_token(helper_pid, &token),
            EnvTokenCheck::Matched,
            "live helper must carry the inherited GROVE_ACTIVE_INSTALL_TOKEN"
        );

        let active = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid,
            started_at_os: leader_start,
            pre_spawn: false,
            helpers_survived: false,
            surviving_members: Vec::new(),
            lock_file: None,
            install_token: Some(token),
        };
        let active_path = gitdir.join("grove-active-install.json");
        write_json_atomic(&active_path, &active, 0o600).unwrap();

        let notes = recover_crashed_install(&gitdir, &wt)
            .expect("recovery must verify live helper via install_token, terminate it, and restore npm backup");

        assert!(
            !is_process_active(helper_pid),
            "live helper pid {helper_pid} must be terminated during crash recovery"
        );
        guard.disarm();
        assert!(
            !active_path.exists(),
            "grove-active-install.json must be removed after terminating verified helper"
        );
        assert!(
            !gitdir.join("grove-npm-backup.json").exists(),
            "grove-npm-backup.json must be removed after rollback"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "restored-after-crash\n"
        );
        assert!(!wt.join("node_modules/partial.txt").exists());
        assert!(
            notes
                .iter()
                .any(|n| n.contains("terminated surviving installer process group")),
            "expected termination note, got: {notes:?}"
        );
    }

    #[test]
    fn recover_active_install_install_token_ignores_non_matching_and_defers_uninspectable() {
        for (label, env_result) in [
            (
                "non-matching replacement process",
                EnvTokenCheck::NotMatched,
            ),
            ("uninspectable process", EnvTokenCheck::Uninspectable),
        ] {
            let tmp = TempDir::new().unwrap();
            let gitdir = tmp.path();
            let active_path = gitdir.join("grove-active-install.json");
            let active = ActiveInstallRecord {
                version: STATE_SCHEMA_VERSION,
                pgid: 7100,
                started_at_os: "100".to_string(),
                pre_spawn: false,
                helpers_survived: false,
                surviving_members: Vec::new(),
                lock_file: None,
                install_token: Some("deadbeefdeadbeefdeadbeefdeadbeef".to_string()),
            };
            write_json_atomic(&active_path, &active, 0o600).unwrap();

            let mut signaled_groups = Vec::new();
            let mut signaled_pids = Vec::new();
            let mut lookup = |pid: u32| match pid {
                7101 => ProcessLookup::Found(ProcessIdentity {
                    pgid: 7100,
                    started_at_os: "200".to_string(),
                    is_zombie: false,
                }),
                _ => ProcessLookup::NotActive,
            };
            let mut pgid_alive = |pgid: u32| pgid == 7100;
            let mut list_group = |pgid: u32| {
                if pgid == 7100 {
                    Some(vec![SurvivingProcess {
                        pid: 7101,
                        started_at_os: "200".to_string(),
                    }])
                } else {
                    Some(Vec::new())
                }
            };
            let mut check_env_token = |_pid: u32, _token: &str| env_result;
            let mut terminate_group = |pgid: u32, _: &[SurvivingProcess]| {
                signaled_groups.push(pgid);
            };
            let mut terminate_pid = |pid: u32, _: &str| {
                signaled_pids.push(pid);
            };
            let mut ops = RecoveryProcessOps {
                lookup: &mut lookup,
                pgid_alive: &mut pgid_alive,
                list_group: &mut list_group,
                check_env_token: &mut check_env_token,
                terminate_group: &mut terminate_group,
                terminate_pid: &mut terminate_pid,
            };
            let mut notes = Vec::new();
            let err = recover_active_install_record_with(
                gitdir,
                &active_path,
                active,
                &mut notes,
                &mut ops,
            )
            .expect_err(
                "must defer rollback when pgid member cannot be verified via install_token",
            );
            assert!(
                matches!(err, GroveError::Operational(_)),
                "{label}: expected Operational error, got {err:?}"
            );
            assert!(
                signaled_groups.is_empty() && signaled_pids.is_empty(),
                "{label}: must NEVER signal unverified process"
            );
            assert!(active_path.exists(), "{label}: journal must be retained");
            let saved: ActiveInstallRecord = read_json(&active_path).unwrap();
            assert!(
                saved.surviving_members.is_empty(),
                "{label}: must NOT adopt unverified member into surviving_members, got: {:?}",
                saved.surviving_members
            );
        }
    }

    #[test]
    fn persist_surviving_helpers_surfaces_write_errors() {
        let tmp = TempDir::new().unwrap();
        // 1. Direct unit check: writing to a nonexistent parent directory returns `Err`.
        let bad_active_path = tmp.path().join("missing-dir/grove-active-install.json");
        let mut rec = ActiveInstallRecord {
            version: STATE_SCHEMA_VERSION,
            pgid: 9001,
            started_at_os: "100".to_string(),
            pre_spawn: false,
            helpers_survived: false,
            surviving_members: Vec::new(),
            lock_file: None,
            install_token: Some("0123456789abcdef0123456789abcdef".to_string()),
        };
        let err = persist_surviving_helpers(
            &bad_active_path,
            &mut rec,
            &[SurvivingProcess {
                pid: 9002,
                started_at_os: "101".to_string(),
            }],
        )
        .expect_err("persist_surviving_helpers must return write errors instead of ignoring them");
        assert!(
            matches!(err, GroveError::Io(_) | GroveError::Operational(_)),
            "expected Io or Operational error, got: {err:?}"
        );

        // 2. End-to-end check via `run_pgid_subprocess`: if persisting helpers fails when a
        //    helper outlives the leader, `run_pgid_subprocess` terminates the helper and
        //    surfaces the write error instead of silently returning `Ok(...)`.
        struct HelperGuard {
            helpers: std::rc::Rc<std::cell::RefCell<Vec<SurvivingProcess>>>,
            armed: bool,
        }
        impl HelperGuard {
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for HelperGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                for helper in self.helpers.borrow().iter() {
                    if helper.pid <= 1 || helper.started_at_os.is_empty() {
                        continue;
                    }
                    if matches!(
                        lookup_process_identity(helper.pid),
                        ProcessLookup::Found(id)
                            if !id.is_zombie && id.started_at_os == helper.started_at_os
                    ) {
                        let _ = unsafe { libc::kill(helper.pid as libc::pid_t, libc::SIGKILL) };
                    }
                }
            }
        }
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&gitdir).unwrap();
        let helper_pid_file = tmp.path().join("persist_err_helper.pid");
        let observed_helpers = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard = HelperGuard {
            helpers: std::rc::Rc::clone(&observed_helpers),
            armed: true,
        };
        let script = format!(
            "/bin/sleep 30 &\necho $! > '{}'\nexit 0\n",
            helper_pid_file.display()
        );
        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let observed_for_cb = std::rc::Rc::clone(&observed_helpers);
        let mut failing_cb = move |_active_path: &Path,
                                   _record: &mut ActiveInstallRecord,
                                   helpers: &[SurvivingProcess]|
              -> Result<(), GroveError> {
            observed_for_cb.borrow_mut().extend_from_slice(helpers);
            Err(GroveError::Operational(
                "injected persist_surviving_helpers write failure".to_string(),
            ))
        };
        let err = run_pgid_subprocess(
            Path::new("/bin/sh"),
            &["-c", &script],
            &[],
            tmp.path(),
            &tool_env,
            Instant::now() + Duration::from_secs(10),
            Some(&gitdir),
            Some(&mut failing_cb),
        )
        .expect_err("run_pgid_subprocess must propagate persist_surviving_helpers write error");
        assert!(
            err.to_string()
                .contains("injected persist_surviving_helpers write failure"),
            "unexpected error: {err}"
        );
        let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !is_process_active(helper_pid),
            "helper pid {helper_pid} must still be terminated even when persist_surviving_helpers fails"
        );
        guard.disarm();
    }

    #[test]
    fn run_ecosystem_install_preserves_npm_backup_when_active_write_fails_with_held_lock() {
        use std::os::unix::fs::PermissionsExt;

        struct PidKillGuard {
            pid: Option<u32>,
            pid_file: PathBuf,
        }
        impl Drop for PidKillGuard {
            fn drop(&mut self) {
                let pid = self.pid.take().or_else(|| {
                    fs::read_to_string(&self.pid_file)
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                });
                if let Some(pid) = pid {
                    let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                }
            }
        }

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(wt.join("package.json"), r#"{"name":"app"}"#).unwrap();
        fs::write(wt.join("node_modules/keep.txt"), "original-nm\n").unwrap();

        let helper_pid_file = tmp.path().join("detached-helper.pid");
        let ready_file = tmp.path().join("detached-helper.ready");
        let close_fds_trigger = tmp.path().join("detached-helper.close-fds");
        let closed_fds_ready = tmp.path().join("detached-helper.closed-fds");
        let fake_npm_detached = tmp.path().join("fake-npm-detached");
        let detached_script = format!(
            "#!/bin/sh\npython3 -c '\nimport os, sys, time\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    tmp_pid = sys.argv[1] + \".tmp\"\n    with open(tmp_pid, \"w\") as f:\n        f.write(str(os.getpid()))\n    os.replace(tmp_pid, sys.argv[1])\n    with open(sys.argv[2], \"w\") as f:\n        f.write(\"ready\")\n    gate_deadline = time.monotonic() + 15.0\n    while time.monotonic() < gate_deadline and not os.path.exists(sys.argv[3]):\n        time.sleep(0.02)\n    if not os.path.exists(sys.argv[3]):\n        os._exit(0)\n    os.closerange(3, 1024)\n    with open(sys.argv[4], \"w\") as f:\n        f.write(\"closed\")\n    time.sleep(15)\n    os._exit(0)\nelse:\n    pid_deadline = time.monotonic() + 10.0\n    while time.monotonic() < pid_deadline and not os.path.exists(sys.argv[2]):\n        time.sleep(0.01)\n    time.sleep(15)\n' '{}' '{}' '{}' '{}'\n",
            helper_pid_file.display(),
            ready_file.display(),
            close_fds_trigger.display(),
            closed_fds_ready.display()
        );
        fs::write(&fake_npm_detached, detached_script).unwrap();
        fs::set_permissions(&fake_npm_detached, fs::Permissions::from_mode(0o755)).unwrap();

        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let all_detected = vec![target.clone()];
        let tool_env = SanitizedToolEnv {
            path: std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
            normalized_roots: Vec::new(),
        };

        // Guard helper PID immediately before spawning so unwinding cleans up even if the writer panics.
        let mut helper_guard = PidKillGuard {
            pid: None,
            pid_file: helper_pid_file.clone(),
        };

        // 1. Pre-spawn sentinel write succeeds; post-spawn active-record write fails while a
        //    helper survives holding the inherited `grove-install-group.lock`:
        //    - `grove-active-install.json` (`pre_spawn: true`) MUST remain on disk!
        //    - npm backup MUST be preserved (NOT restored)!
        //    - EVEN AFTER the surviving helper closes its inherited lock FD (freeing
        //      `grove-install-group.lock`), `recover_crashed_install` MUST STILL refuse to
        //      restore `node_modules`!
        let ready_clone = ready_file.clone();
        let mut failing_post_spawn_writer =
            |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                if record.pre_spawn {
                    return write_json_atomic(path, record, 0o600);
                }
                let wait_until = Instant::now() + Duration::from_secs(5);
                while !ready_clone.exists() && Instant::now() < wait_until {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(
                ready_clone.exists(),
                "detached helper should signal ready before post-spawn active-record write fails"
            );
                Err(GroveError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated post-spawn active-install write failure",
                )))
            };

        let err = run_ecosystem_install_with_active_writer(
            &target,
            &all_detected,
            &fake_npm_detached,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut failing_post_spawn_writer,
        )
        .err()
        .expect(
            "must return error when post-spawn active-record write fails with surviving helper",
        );

        let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        helper_guard.pid = Some(helper_pid);
        let helper_start = query_process_start_id(helper_pid).expect("detached helper must live");

        assert!(
            matches!(err, GroveError::Operational(_)),
            "expected Operational error preserving backup, got: {err:?}"
        );
        let active_path = gitdir.join("grove-active-install.json");
        assert!(
            active_path.exists(),
            "pre_spawn grove-active-install.json sentinel MUST remain on disk"
        );
        let on_disk_active: ActiveInstallRecord = read_json(&active_path).unwrap();
        assert!(
            on_disk_active.pre_spawn,
            "retained active-install record must have pre_spawn=true, got: {on_disk_active:?}"
        );
        assert!(
            gitdir.join("grove-npm-backup.json").exists(),
            "npm backup journal must be preserved while helper survives"
        );
        assert!(
            gitdir.join(INSTALL_GROUP_LOCK_NAME).exists(),
            "installer lock file must be preserved while held"
        );
        assert!(
            !wt.join("node_modules").exists(),
            "node_modules must NOT be immediately restored while helper survives"
        );

        // 1a. Recovery while helper still holds the lock reports the held lock and retains both journals.
        let rec_err_held = recover_crashed_install(&gitdir, &wt)
            .expect_err("recovery must defer while pre_spawn sentinel and held lock exist");
        assert!(
            rec_err_held.to_string().contains(INSTALL_GROUP_LOCK_NAME),
            "expected error naming {INSTALL_GROUP_LOCK_NAME}, got: {rec_err_held}"
        );
        assert!(active_path.exists());
        assert!(gitdir.join("grove-npm-backup.json").exists());
        assert!(!wt.join("node_modules").exists());

        // 1b. Now the surviving helper closes all extra FDs (including `grove-install-group.lock`)
        //     while STAYING ALIVE: lock becomes free, yet recovery MUST STILL fail closed!
        fs::write(&close_fds_trigger, "close\n").unwrap();
        let close_deadline = Instant::now() + Duration::from_secs(5);
        while !closed_fds_ready.exists() && Instant::now() < close_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            closed_fds_ready.exists(),
            "helper must confirm closing extra FDs"
        );
        assert!(
            is_process_instance_active(helper_pid, &helper_start),
            "helper must still be alive after closing lock FD"
        );
        assert_eq!(
            probe_install_group_lock(&gitdir.join(INSTALL_GROUP_LOCK_NAME)).unwrap(),
            InstallGroupLockState::NotHeld,
            "lock must now be free after helper closed inherited FD"
        );

        let rec_err_free = recover_crashed_install(&gitdir, &wt).expect_err(
            "recovery MUST still fail closed for pre_spawn sentinel even when lock is free",
        );
        assert!(
            matches!(rec_err_free, GroveError::Operational(_)),
            "expected Operational error, got: {rec_err_free:?}"
        );
        assert!(
            rec_err_free.to_string().contains("PGID")
                && rec_err_free.to_string().contains("manual"),
            "expected explicit PGID/manual-verification message, got: {rec_err_free}"
        );
        assert!(
            active_path.exists(),
            "pre_spawn grove-active-install.json must be retained when failing closed"
        );
        assert!(
            gitdir.join("grove-npm-backup.json").exists(),
            "grove-npm-backup.json must be retained when failing closed"
        );
        assert!(
            !wt.join("node_modules").exists(),
            "node_modules must NOT be restored when pre_spawn sentinel fails closed"
        );

        // Terminate helper and manually remove the `pre_spawn` sentinel so we can verify recovery
        // restores the preserved backup once the user has manually verified/cleaned up.
        if let Some(pid) = helper_guard.pid.take() {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        let stop_deadline = Instant::now() + Duration::from_secs(2);
        while is_process_instance_active(helper_pid, &helper_start)
            && Instant::now() < stop_deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::remove_file(&active_path).unwrap();
        let _ = fs::remove_file(gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL));

        let notes = recover_crashed_install(&gitdir, &wt)
            .expect("recovery restores backup once user removes verified pre_spawn sentinel");
        assert!(notes
            .iter()
            .any(|n| n.contains("restored pre-existing node_modules")));
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "original-nm\n"
        );
        assert!(!gitdir.join("grove-npm-backup.json").exists());
        assert!(!gitdir.join(INSTALL_GROUP_LOCK_NAME).exists());

        // 2. When the PRE-SPAWN write fails (before `npm ci` spawns), `npm ci` is NEVER invoked
        //    and the npm backup IS restored cleanly.
        let invoked_marker = tmp.path().join("pre-spawn-npm-invoked.txt");
        let fake_npm_never = tmp.path().join("fake-npm-never");
        fs::write(
            &fake_npm_never,
            format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
                invoked_marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_npm_never, fs::Permissions::from_mode(0o755)).unwrap();

        let mut failing_pre_spawn_writer =
            |_path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                assert!(
                    record.pre_spawn,
                    "first active-record write must be the pre_spawn sentinel"
                );
                Err(GroveError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated pre-spawn active-install write failure",
                )))
            };

        let err = run_ecosystem_install_with_active_writer(
            &target,
            &all_detected,
            &fake_npm_never,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut failing_pre_spawn_writer,
        )
        .err()
        .expect("must return write error when pre-spawn write fails");
        assert!(
            matches!(err, GroveError::Io(_)),
            "expected original Io error on pre-spawn write failure, got: {err:?}"
        );
        assert!(
            !invoked_marker.exists(),
            "npm ci must NEVER spawn when pre-spawn active-record write fails"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "original-nm\n",
            "backup must be immediately restored when pre-spawn write fails"
        );
        assert!(!active_path.exists());
        assert!(!gitdir.join("grove-npm-backup.json").exists());
        assert!(!gitdir.join(INSTALL_GROUP_LOCK_NAME).exists());

        // 3. When the post-spawn write fails and group termination cleanly stops everything
        //    (PGID exited AND lock is free), the pre_spawn sentinel and lock are unlinked and
        //    the npm backup IS restored cleanly.
        let fake_npm_clean = tmp.path().join("fake-npm-clean");
        fs::write(&fake_npm_clean, "#!/bin/sh\n/bin/sleep 30\n").unwrap();
        fs::set_permissions(&fake_npm_clean, fs::Permissions::from_mode(0o755)).unwrap();

        let mut failing_post_spawn_clean =
            |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                if record.pre_spawn {
                    return write_json_atomic(path, record, 0o600);
                }
                Err(GroveError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated clean-termination post-spawn write failure",
                )))
            };

        let err = run_ecosystem_install_with_active_writer(
            &target,
            &all_detected,
            &fake_npm_clean,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut failing_post_spawn_clean,
        )
        .err()
        .expect("must return write error when post-spawn active-record write fails");
        assert!(
            matches!(err, GroveError::Io(_)),
            "expected original write Io error when termination succeeded, got: {err:?}"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "original-nm\n",
            "backup must be immediately restored when cleanup confirmed termination and lock is free"
        );
        assert!(
            !active_path.exists(),
            "pre_spawn sentinel must be unlinked once termination and lock release are confirmed"
        );
        assert!(!gitdir.join("grove-npm-backup.json").exists());
        assert!(!gitdir.join(INSTALL_GROUP_LOCK_NAME).exists());
        assert!(!gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL).exists());
    }

    #[test]
    fn npm_selected_workspace_with_own_lockfile_is_backed_up_and_bom_manifest_parses() {
        let tmp = tempfile::tempdir().unwrap();
        let wt = tmp.path().join("wt");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(wt.join("apps/independent/node_modules")).unwrap();

        // Include a UTF-8 BOM in root package.json (which npm accepts).
        fs::write(
            wt.join("package.json"),
            "\u{feff}{\"name\":\"root\",\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(
            wt.join("packages/ui/package.json"),
            "{\"name\":\"@t/ui\"}\n",
        )
        .unwrap();
        // Selected npm workspace ALSO has its own package-lock.json!
        fs::write(wt.join("packages/ui/package-lock.json"), "{}\n").unwrap();
        fs::write(
            wt.join("apps/independent/package.json"),
            "{\"name\":\"@t/ind\"}\n",
        )
        .unwrap();
        fs::write(wt.join("apps/independent/package-lock.json"), "{}\n").unwrap();

        let wt_root = SafeRoot::open(&wt).unwrap();
        let all_detected = vec![
            DetectedEcosystem {
                dir_key: ".".to_string(),
                dir_rel: PathBuf::new(),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Npm,
            },
            DetectedEcosystem {
                dir_key: "packages/ui".to_string(),
                dir_rel: PathBuf::from("packages/ui"),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Npm,
            },
            DetectedEcosystem {
                dir_key: "apps/independent".to_string(),
                dir_rel: PathBuf::from("apps/independent"),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Npm,
            },
        ];

        let recorded = vec![
            "node_modules".to_string(),
            "packages/ui/node_modules".to_string(),
            "apps/independent/node_modules".to_string(),
        ];
        let resolved = match resolve_npm_workspaces(&wt_root, &wt, Path::new(""), None, None, None)
            .expect("resolve_npm_workspaces with BOM manifest")
        {
            NpmWorkspaceResolution::Resolved(ws) => ws,
            _ => panic!("expected resolved workspaces, got unexpected outcome"),
        };
        let dirs = match discover_existing_node_modules(
            &wt_root,
            Path::new(""),
            Some(&resolved),
            Some(&recorded),
            &all_detected,
            None,
        )
        .expect("discover_existing_node_modules with BOM and workspace lockfile")
        {
            NodeModulesScan::Found(dirs) => dirs,
            NodeModulesScan::TimedOut => panic!("unexpected timeout"),
        };

        assert!(dirs.iter().any(|d| d == "node_modules"), "got: {dirs:?}");
        assert!(
            dirs.iter().any(|d| d == "packages/ui/node_modules"),
            "selected npm workspace with its own lockfile must be backed up, got: {dirs:?}"
        );
        assert!(
            !dirs.iter().any(|d| d == "apps/independent/node_modules"),
            "unselected independent nested app must stay excluded, got: {dirs:?}"
        );
    }

    #[test]
    fn post_publication_active_write_sync_failure_retains_pre_spawn_sentinel_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(wt.join("package.json"), "{\"name\":\"post-pub\"}\n").unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(wt.join("node_modules/keep.txt"), "original-nm\n").unwrap();

        let helper_pid_file = tmp.path().join("helper.pid");
        let helper_close_gate = tmp.path().join("close.gate");
        let helper_closed_marker = tmp.path().join("closed.marker");
        let fake_npm = tmp.path().join("fake-npm-postpub");
        let script = format!(
            "#!/bin/sh\npython3 -c 'import os, sys, time, signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\npid = os.fork()\nif pid == 0:\n    os.setsid()\n    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n    tmp_pid = sys.argv[1] + \".tmp\"\n    with open(tmp_pid, \"w\") as f:\n        f.write(str(os.getpid()))\n    os.replace(tmp_pid, sys.argv[1])\n    gate_deadline = time.monotonic() + 15.0\n    while not os.path.exists(sys.argv[2]) and time.monotonic() < gate_deadline:\n        time.sleep(0.02)\n    if not os.path.exists(sys.argv[2]):\n        os._exit(0)\n    max_fd = os.sysconf(\"SC_OPEN_MAX\")\n    if max_fd < 0 or max_fd > 4096:\n        max_fd = 4096\n    for fd in range(3, max_fd):\n        try:\n            os.close(fd)\n        except OSError:\n            pass\n    open(sys.argv[3], \"w\").write(\"closed\")\n    time.sleep(15)\n    os._exit(0)\npid_deadline = time.monotonic() + 10.0\nwhile not os.path.exists(sys.argv[1]) and time.monotonic() < pid_deadline:\n    time.sleep(0.01)\ntime.sleep(15)\n' '{}' '{}' '{}'\n",
            helper_pid_file.display(),
            helper_close_gate.display(),
            helper_closed_marker.display(),
        );
        fs::write(&fake_npm, script).unwrap();
        fs::set_permissions(&fake_npm, fs::Permissions::from_mode(0o755)).unwrap();

        let tool_env = SanitizedToolEnv {
            path: OsString::from("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let all_detected = vec![target.clone()];

        // Simulate a post-publication directory `fsync` error on the post-spawn write AFTER the
        // detached helper has spawned: `grove-active-install.json` IS replaced on disk with
        // `pre_spawn: false`, yet `write_active_record` returns `Err`.
        let helper_pid_wait = helper_pid_file.clone();
        let mut post_pub_sync_err_writer =
            move |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                if !record.pre_spawn {
                    let wait_deadline = Instant::now() + Duration::from_secs(5);
                    while !helper_pid_wait.exists() && Instant::now() < wait_deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(
                        helper_pid_wait.exists(),
                        "detached helper must spawn before simulated post-spawn sync error"
                    );
                }
                write_json_atomic(path, record, 0o600)?;
                if !record.pre_spawn {
                    return Err(GroveError::Io(io::Error::other(
                        "simulated post-rename dir fsync failure",
                    )));
                }
                Ok(())
            };

        struct KillGuard {
            pid: Option<u32>,
            pid_file: PathBuf,
        }
        impl Drop for KillGuard {
            fn drop(&mut self) {
                let pid = self.pid.take().or_else(|| {
                    fs::read_to_string(&self.pid_file)
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                });
                if let Some(pid) = pid {
                    let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                }
            }
        }
        let mut helper_guard = KillGuard {
            pid: None,
            pid_file: helper_pid_file.clone(),
        };

        let outcome_err = run_ecosystem_install_with_active_writer(
            &target,
            &all_detected,
            &fake_npm,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut post_pub_sync_err_writer,
        )
        .err()
        .expect("post-publication sync error with surviving helper must return Operational error");

        let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
            .expect("helper pid")
            .trim()
            .parse()
            .expect("parse pid");
        helper_guard.pid = Some(helper_pid);
        let helper_start = query_process_start_id(helper_pid).expect("helper start");

        assert!(
            matches!(outcome_err, GroveError::Operational(_)),
            "expected Operational error preserving backup, got: {outcome_err:?}"
        );
        assert!(!wt.join("node_modules").exists());
        assert!(gitdir.join("grove-npm-backup.json").exists());

        // Confirm `grove-active-install.json` was indeed replaced with `pre_spawn: false`,
        // AND the separate `grove-active-install.pre-spawn` sentinel was retained!
        let active_on_disk: ActiveInstallRecord =
            read_json(&gitdir.join("grove-active-install.json")).unwrap();
        assert!(!active_on_disk.pre_spawn);
        assert!(gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL).exists());

        // Have the detached helper close its inherited lock FD so the lock becomes free.
        fs::write(&helper_close_gate, "go").unwrap();
        let close_deadline = Instant::now() + Duration::from_secs(5);
        while !helper_closed_marker.exists() && Instant::now() < close_deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(helper_closed_marker.exists());
        assert_eq!(
            probe_install_group_lock(&gitdir.join(INSTALL_GROUP_LOCK_NAME)).unwrap(),
            InstallGroupLockState::NotHeld
        );

        // Even though `grove-active-install.json` has `pre_spawn: false` AND the lock is free,
        // `recover_crashed_install` MUST still fail closed because of `grove-active-install.pre-spawn`!
        let err = recover_crashed_install(&gitdir, &wt)
            .expect_err("recovery must fail closed when pre-spawn sentinel remains on disk");
        assert!(
            err.to_string().contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
            "expected error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {err}"
        );
        assert!(!wt.join("node_modules").exists());
        assert!(gitdir.join("grove-npm-backup.json").exists());

        // Cleanup helper and remove both sentinels -> recovery succeeds.
        if let Some(pid) = helper_guard.pid.take() {
            let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        let stop_deadline = Instant::now() + Duration::from_secs(2);
        while is_process_instance_active(helper_pid, &helper_start)
            && Instant::now() < stop_deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::remove_file(gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL)).unwrap();
        fs::remove_file(gitdir.join("grove-active-install.json")).unwrap();

        let notes = recover_crashed_install(&gitdir, &wt).expect("recovery after manual cleanup");
        assert!(notes
            .iter()
            .any(|n| n.contains("restored pre-existing node_modules")));
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "original-nm\n"
        );
    }

    #[test]
    fn resolve_npm_workspaces_node_resolver_accepts_utf8_bom_manifest() {
        use std::os::unix::fs::PermissionsExt;

        let tool_env = SanitizedToolEnv {
            path: std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
            normalized_roots: Vec::new(),
        };
        if tool_env.resolve("node").is_none() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        fs::create_dir_all(wt.join("packages/ui")).unwrap();
        fs::write(
            wt.join("package.json"),
            "\u{feff}{\"name\":\"bom-root\",\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        fs::write(
            wt.join("packages/ui/package.json"),
            "{\"name\":\"@bom/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();

        let prefix = tmp.path().join("npm-prefix");
        let npm_bin = prefix.join("bin/npm");
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(npm_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(&npm_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&npm_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            r#"{"name":"@npmcli/map-workspaces","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            mw_dir.join("index.js"),
            "const path = require('path');\nmodule.exports = async ({ cwd, pkg }) => {\n  if (!pkg || !Array.isArray(pkg.workspaces) || pkg.workspaces[0] !== 'packages/*') {\n    throw new Error('unexpected pkg payload');\n  }\n  return new Map([['@bom/ui', path.join(cwd, 'packages/ui')]]);\n};\n",
        )
        .unwrap();

        let wt_root = SafeRoot::open(&wt).unwrap();
        let resolved = resolve_npm_workspaces(
            &wt_root,
            &wt,
            Path::new(""),
            Some(&npm_bin),
            Some(&tool_env),
            None,
        )
        .expect("Node workspace resolver must accept a single leading UTF-8 BOM in package.json");
        match resolved {
            NpmWorkspaceResolution::Resolved(ResolvedNpmWorkspaces::ExactSet(set)) => {
                assert!(
                    set.contains(Path::new("packages/ui")),
                    "expected packages/ui in resolved set, got: {set:?}"
                );
            }
            _ => panic!("expected ExactSet from Node workspace resolver"),
        }

        // Double BOM must still be rejected as malformed JSON.
        fs::write(
            wt.join("package.json"),
            "\u{feff}\u{feff}{\"name\":\"bom-root\",\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        let err = resolve_npm_workspaces(
            &wt_root,
            &wt,
            Path::new(""),
            Some(&npm_bin),
            Some(&tool_env),
            None,
        )
        .err()
        .expect("double BOM must remain invalid JSON");
        assert!(
            matches!(err, GroveError::Operational(_)),
            "expected Operational malformed JSON error, got: {err:?}"
        );
    }

    #[test]
    fn npm_workspace_resolution_and_install_respect_expired_and_short_deadlines() {
        use std::os::unix::fs::PermissionsExt;

        let tool_env = SanitizedToolEnv {
            path: std::env::var_os("PATH").unwrap_or_else(|| OsString::from("/usr/bin:/bin")),
            normalized_roots: Vec::new(),
        };
        let has_node = tool_env.resolve("node").is_some();

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
        fs::write(wt.join("packages/ui/node_modules/keep.txt"), "ui-orig\n").unwrap();
        fs::write(
            wt.join("package.json"),
            r#"{"name":"dl-root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(
            wt.join("packages/ui/package.json"),
            r#"{"name":"@dl/ui","version":"1.0.0"}"#,
        )
        .unwrap();

        let prefix = tmp.path().join("npm-prefix");
        let npm_bin = prefix.join("bin/npm");
        let npm_invoked = tmp.path().join("npm-invoked.txt");
        let mw_invoked = tmp.path().join("mw-invoked.txt");
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(npm_bin.parent().unwrap()).unwrap();
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(
            &npm_bin,
            format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
                npm_invoked.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&npm_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            r#"{"name":"@npmcli/map-workspaces","main":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            mw_dir.join("index.js"),
            format!(
                "const fs = require('fs');\nmodule.exports = async () => {{\n  fs.writeFileSync({}, 'started');\n  await new Promise((r) => setTimeout(r, 30000));\n  return new Map();\n}};\n",
                serde_json::to_string(&mw_invoked.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();

        let wt_root = SafeRoot::open(&wt).unwrap();
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let all_detected = vec![target.clone()];

        // 1. Expired deadline before workspace lookup returns TimedOut without spawning Node or npm.
        let expired = Instant::now() - Duration::from_secs(1);
        let res = resolve_npm_workspaces(
            &wt_root,
            &wt,
            Path::new(""),
            Some(&npm_bin),
            Some(&tool_env),
            Some(expired),
        )
        .expect("expired deadline must return Ok(TimedOut), not Operational error");
        assert!(matches!(res, NpmWorkspaceResolution::TimedOut));
        assert!(
            !mw_invoked.exists(),
            "Node resolver must not spawn when deadline is already expired"
        );

        let install_res = run_ecosystem_install(
            &target,
            &all_detected,
            &npm_bin,
            &wt,
            &gitdir,
            &tool_env,
            true,
            expired,
            None,
        )
        .expect("expired deadline during pre-install lookup must return Ok(TimedOut)");
        assert!(matches!(install_res.outcome, InstallOutcome::TimedOut));
        assert!(!npm_invoked.exists());
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "root-orig\n"
        );

        // 2. Post-install scan stops immediately when deadline is already expired.
        let empty_root = EffectiveNpmRoot {
            dir_rel: PathBuf::new(),
            workspaces: ResolvedNpmWorkspaces::ExactSet(BTreeSet::new()),
        };
        let scan_res = scan_installed_paths(
            &wt_root,
            &target,
            Some(&empty_root),
            &all_detected,
            Some(expired),
        )
        .expect("expired scan_installed_paths returns Ok(None)");
        assert!(scan_res.is_none());

        // 3. Short deadline expiring DURING slow `@npmcli/map-workspaces` lookup bounds Node
        //    to the remaining time and yields InstallOutcome::TimedOut (not Operational error).
        if has_node {
            let started = Instant::now();
            let short_deadline = started + Duration::from_millis(200);
            let install_res = run_ecosystem_install(
                &target,
                &all_detected,
                &npm_bin,
                &wt,
                &gitdir,
                &tool_env,
                true,
                short_deadline,
                None,
            )
            .expect("deadline expiring during Node resolver must return Ok(TimedOut)");
            let elapsed = started.elapsed();
            assert!(
                matches!(install_res.outcome, InstallOutcome::TimedOut),
                "expected InstallOutcome::TimedOut"
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "resolver must be bounded by remaining hydration deadline, not 10s cap (took {elapsed:?})"
            );
            assert!(!npm_invoked.exists());
            assert_eq!(
                fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
                "root-orig\n"
            );
            assert_eq!(
                fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
                "ui-orig\n"
            );
        }
    }

    #[test]
    fn npm_workspace_matcher_enforces_dot_directory_rule_and_refuses_unsupported_patterns() {
        // Under `packages/*`: `packages/.local` must NOT match, `packages/ui` MUST match.
        let star =
            NpmWorkspaceMatcher::from_json_str(r#"{"name":"root","workspaces":["packages/*"]}"#)
                .unwrap();
        assert!(star.is_member(Path::new("packages/ui")));
        assert!(!star.is_member(Path::new("packages/.local")));
        assert!(!star.is_member(Path::new("packages/.hidden")));

        // Under `packages/?ocal`: `?` must NOT match leading `.`.
        let qmark = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/?ocal"]}"#,
        )
        .unwrap();
        assert!(qmark.is_member(Path::new("packages/local")));
        assert!(!qmark.is_member(Path::new("packages/.ocal")));

        // Under `packages/**`: `**` must NOT match dot-prefixed segments.
        let globstar =
            NpmWorkspaceMatcher::from_json_str(r#"{"name":"root","workspaces":["packages/**"]}"#)
                .unwrap();
        assert!(globstar.is_member(Path::new("packages/ui")));
        assert!(globstar.is_member(Path::new("packages/a/b")));
        assert!(!globstar.is_member(Path::new("packages/.local")));
        assert!(!globstar.is_member(Path::new("packages/.local/sub")));
        assert!(!globstar.is_member(Path::new("packages/a/.hidden")));

        // Explicit literal leading `.` in pattern segment DOES match `packages/.local`.
        let explicit_dot = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/.local"]}"#,
        )
        .unwrap();
        assert!(explicit_dot.is_member(Path::new("packages/.local")));
        assert!(!explicit_dot.is_member(Path::new("packages/ui")));

        // Pattern segment starting with literal `.` + wildcard (`.*`) matches dot directories.
        let dot_star =
            NpmWorkspaceMatcher::from_json_str(r#"{"name":"root","workspaces":["packages/.*"]}"#)
                .unwrap();
        assert!(dot_star.is_member(Path::new("packages/.local")));
        assert!(!dot_star.is_member(Path::new("packages/ui")));

        // Explicit dot parent with child wildcard: `.local/sub` matches, `.local/.sub` does not.
        let nested_dot = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/.local/*"]}"#,
        )
        .unwrap();
        assert!(nested_dot.is_member(Path::new("packages/.local/sub")));
        assert!(!nested_dot.is_member(Path::new("packages/.local/.sub")));

        // Negation matches dot directories too (matching npm's `glob` ignore semantics).
        let negated_dot = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/.local","!packages/*"]}"#,
        )
        .unwrap();
        assert!(!negated_dot.is_member(Path::new("packages/.local")));

        // Simple non-dot brace alternation still works and excludes dot directories.
        assert!(!has_ambiguous_or_extglob_workspace_patterns(&[
            "packages/{ui,api}".to_string(),
        ]));
        let brace = NpmWorkspaceMatcher::from_json_str(
            r#"{"name":"root","workspaces":["packages/{ui,api}"]}"#,
        )
        .unwrap();
        assert!(brace.is_member(Path::new("packages/ui")));
        assert!(brace.is_member(Path::new("packages/api")));
        assert!(!brace.is_member(Path::new("packages/.local")));

        // Patterns where the dot-directory rule cannot be applied cleanly MUST be refused
        // for fallback in both `has_ambiguous_or_extglob_workspace_patterns` and `from_raw_patterns`.
        for unsupported in [
            "packages/[.]local",
            "packages/[!a]*",
            "packages/{.local,ui}",
            "packages/{*,ui}",
            "{packages/a,apps/b}",
            r"packages/\.local",
        ] {
            assert!(
                has_ambiguous_or_extglob_workspace_patterns(&[unsupported.to_string()]),
                "pattern `{unsupported}` must be refused for fallback"
            );
            assert!(
                NpmWorkspaceMatcher::from_raw_patterns(&[unsupported.to_string()]).is_err(),
                "from_raw_patterns must also refuse `{unsupported}`"
            );
        }

        // End-to-end discovery under `packages/*` must include `packages/ui/node_modules`
        // and leave `packages/.local/node_modules` untouched.
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/.local/node_modules")).unwrap();
        fs::write(
            wt.join("package.json"),
            r#"{"name":"root","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(wt.join("packages/ui/package.json"), r#"{"name":"@t/ui"}"#).unwrap();
        fs::write(
            wt.join("packages/.local/package.json"),
            r#"{"name":"@t/local"}"#,
        )
        .unwrap();
        let wt_root = SafeRoot::open(&wt).unwrap();
        let resolved =
            match resolve_npm_workspaces(&wt_root, &wt, Path::new(""), None, None, None).unwrap() {
                NpmWorkspaceResolution::Resolved(ws) => ws,
                _ => panic!("expected resolved fallback matcher"),
            };
        let dirs = match discover_existing_node_modules(
            &wt_root,
            Path::new(""),
            Some(&resolved),
            None,
            &[],
            None,
        )
        .unwrap()
        {
            NodeModulesScan::Found(dirs) => dirs,
            NodeModulesScan::TimedOut => panic!("unexpected timeout"),
        };
        assert!(dirs.iter().any(|d| d == "packages/ui/node_modules"));
        assert!(
            !dirs.iter().any(|d| d == "packages/.local/node_modules"),
            "fallback matcher must NOT treat packages/.local as a workspace under packages/*: {dirs:?}"
        );
    }

    #[test]
    fn recover_crashed_install_fails_closed_on_uninspectable_pre_spawn_sentinel() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&gitdir).unwrap();

        let backup_dir = tmp.path().join(".grove-npm-backup-999-uninspectable");
        fs::create_dir_all(backup_dir.join("0")).unwrap();
        fs::write(backup_dir.join("0/keep.txt"), "backed-up-nm\n").unwrap();

        let journal = NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        };
        let journal_path = gitdir.join("grove-npm-backup.json");
        write_json_atomic(&journal_path, &journal, 0o600).unwrap();

        // Part A: ENOTDIR on `pre_spawn_sentinel_path` (works even as root) fails closed.
        let not_a_dir = tmp.path().join("not-a-dir");
        fs::write(&not_a_dir, "file\n").unwrap();
        let enotdir_err = recover_crashed_install(&not_a_dir, &wt)
            .expect_err("non-NotFound sentinel lookup error (ENOTDIR) must fail closed");
        assert!(
            matches!(enotdir_err, GroveError::Operational(_))
                && enotdir_err
                    .to_string()
                    .contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
            "expected Operational error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {enotdir_err}"
        );

        // Part B: EACCES on unsearchable `gitdir` fails closed, retains backup journal, and
        // does NOT restore `node_modules`.
        if unsafe { libc::geteuid() } != 0 {
            struct RestorePerms(PathBuf);
            impl Drop for RestorePerms {
                fn drop(&mut self) {
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
                }
            }
            let _restore = RestorePerms(gitdir.clone());
            fs::set_permissions(&gitdir, fs::Permissions::from_mode(0o000)).unwrap();

            let err = recover_crashed_install(&gitdir, &wt).expect_err(
                "unsearchable gitdir must fail closed instead of treating sentinel as absent",
            );
            assert!(
                matches!(err, GroveError::Operational(_))
                    && err.to_string().contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
                "expected Operational error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {err}"
            );

            drop(_restore);
            assert!(
                journal_path.exists(),
                "grove-npm-backup.json must be retained when sentinel cannot be inspected"
            );
            assert!(
                backup_dir.join("0/keep.txt").exists(),
                "backup directory must be retained when sentinel cannot be inspected"
            );
            assert!(
                !wt.join("node_modules").exists(),
                "node_modules must NOT be restored when sentinel lookup fails"
            );
        }
    }

    #[test]
    fn npm_effective_root_backs_up_ancestor_workspace_and_refuses_external_ancestor() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&gitdir).unwrap();
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/api/node_modules")).unwrap();
        fs::create_dir_all(wt.join("apps/standalone/node_modules")).unwrap();

        fs::write(
            wt.join("package.json"),
            "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        fs::write(wt.join("node_modules/root.txt"), "root-orig\n").unwrap();
        fs::write(
            wt.join("packages/ui/package.json"),
            "{\"name\":\"@t/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(wt.join("packages/ui/package-lock.json"), "{}\n").unwrap();
        fs::write(wt.join("packages/ui/node_modules/ui.txt"), "ui-orig\n").unwrap();
        fs::write(
            wt.join("packages/api/package.json"),
            "{\"name\":\"@t/api\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(wt.join("packages/api/node_modules/api.txt"), "api-orig\n").unwrap();
        fs::write(
            wt.join("apps/standalone/package.json"),
            "{\"name\":\"standalone\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(wt.join("apps/standalone/package-lock.json"), "{}\n").unwrap();
        fs::write(
            wt.join("apps/standalone/node_modules/standalone.txt"),
            "standalone-orig\n",
        )
        .unwrap();

        let ui_target = DetectedEcosystem {
            dir_key: "packages/ui".to_string(),
            dir_rel: PathBuf::from("packages/ui"),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let standalone_target = DetectedEcosystem {
            dir_key: "apps/standalone".to_string(),
            dir_rel: PathBuf::from("apps/standalone"),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let all_detected = vec![ui_target.clone(), standalone_target.clone()];
        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };

        // 1. Selecting `packages/ui` (which is a member of root's `workspaces`) must back up
        //    root `node_modules`, `packages/ui/node_modules`, AND sibling `packages/api/node_modules`,
        //    while leaving `apps/standalone/node_modules` untouched; on failure all three restore!
        let ui_partial_marker = tmp.path().join("ui-reached-partial.txt");
        let fake_npm_ui = tmp.path().join("fake-npm-ui");
        let ui_script = format!(
            "#!/bin/sh\nset -e\nif [ -e '{wt}/node_modules' ]; then echo 'root nm not backed up' >&2; exit 41; fi\nif [ -e '{wt}/packages/ui/node_modules' ]; then echo 'ui nm not backed up' >&2; exit 42; fi\nif [ -e '{wt}/packages/api/node_modules' ]; then echo 'api sibling nm not backed up' >&2; exit 43; fi\nif [ ! -f '{wt}/apps/standalone/node_modules/standalone.txt' ]; then echo 'standalone should not be backed up' >&2; exit 44; fi\nmkdir -p '{wt}/node_modules' '{wt}/packages/api/node_modules'\necho partial > '{wt}/node_modules/root.txt'\necho partial > '{wt}/packages/api/node_modules/api.txt'\necho reached > '{marker}'\nexit 1\n",
            wt = wt.display(),
            marker = ui_partial_marker.display()
        );
        fs::write(&fake_npm_ui, ui_script).unwrap();
        fs::set_permissions(&fake_npm_ui, fs::Permissions::from_mode(0o755)).unwrap();

        let ui_res = run_ecosystem_install(
            &ui_target,
            &all_detected,
            &fake_npm_ui,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .expect("workspace-promoted npm install returns Failed outcome and restores backups");
        assert!(
            ui_partial_marker.exists(),
            "fake npm must pass all backup preconditions and reach partial writes before exiting 1"
        );
        assert!(
            matches!(
                &ui_res.outcome,
                InstallOutcome::Failed(msg)
                    if msg.ends_with("exit status: 1") || msg.contains("exit status: 1:")
            ),
            "expected Failed outcome reporting intentional exit status 1, got: {:?}",
            match &ui_res.outcome {
                InstallOutcome::Failed(msg) => msg.as_str(),
                _ => "<non-failed>",
            }
        );
        assert_eq!(
            ui_res.npm_root.as_ref().map(|r| r.dir_rel.as_path()),
            Some(Path::new("")),
            "effective npm root for packages/ui must promote to worktree root"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/root.txt")).unwrap(),
            "root-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/ui/node_modules/ui.txt")).unwrap(),
            "ui-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/api/node_modules/api.txt")).unwrap(),
            "api-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("apps/standalone/node_modules/standalone.txt")).unwrap(),
            "standalone-orig\n"
        );

        // 2. Selecting `apps/standalone` (NOT in root's `workspaces`) remains scoped to itself.
        let standalone_partial_marker = tmp.path().join("standalone-reached-partial.txt");
        let fake_npm_standalone = tmp.path().join("fake-npm-standalone");
        let standalone_script = format!(
            "#!/bin/sh\nset -e\nif [ -e '{wt}/apps/standalone/node_modules' ]; then echo 'standalone nm not backed up' >&2; exit 51; fi\nif [ ! -f '{wt}/node_modules/root.txt' ]; then echo 'root nm should stay untouched' >&2; exit 52; fi\nif [ ! -f '{wt}/packages/api/node_modules/api.txt' ]; then echo 'api nm should stay untouched' >&2; exit 53; fi\nmkdir -p '{wt}/apps/standalone/node_modules'\necho partial > '{wt}/apps/standalone/node_modules/standalone.txt'\necho reached > '{marker}'\nexit 1\n",
            wt = wt.display(),
            marker = standalone_partial_marker.display()
        );
        fs::write(&fake_npm_standalone, standalone_script).unwrap();
        fs::set_permissions(&fake_npm_standalone, fs::Permissions::from_mode(0o755)).unwrap();

        let standalone_res = run_ecosystem_install(
            &standalone_target,
            &all_detected,
            &fake_npm_standalone,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .expect("standalone nested app stays scoped to apps/standalone");
        assert!(
            standalone_partial_marker.exists(),
            "standalone fake npm must pass all backup preconditions and reach partial write before exiting 1"
        );
        assert!(
            matches!(
                &standalone_res.outcome,
                InstallOutcome::Failed(msg)
                    if msg.ends_with("exit status: 1") || msg.contains("exit status: 1:")
            ),
            "expected Failed outcome reporting intentional exit status 1, got: {:?}",
            match &standalone_res.outcome {
                InstallOutcome::Failed(msg) => msg.as_str(),
                _ => "<non-failed>",
            }
        );
        assert_eq!(
            standalone_res
                .npm_root
                .as_ref()
                .map(|r| r.dir_rel.as_path()),
            Some(Path::new("apps/standalone"))
        );
        assert_eq!(
            fs::read_to_string(wt.join("apps/standalone/node_modules/standalone.txt")).unwrap(),
            "standalone-orig\n"
        );

        // 3. External ancestor workspace root ABOVE `worktree_path` selecting the worktree
        //    must be refused BEFORE moving any directories or invoking `npm`.
        let outer = tmp.path().join("outer-monorepo");
        let ext_wt = outer.join("wt-child");
        let ext_gitdir = tmp.path().join("ext-gitdir");
        fs::create_dir_all(ext_wt.join("node_modules")).unwrap();
        fs::create_dir_all(&ext_gitdir).unwrap();
        fs::write(
            outer.join("package.json"),
            "{\"name\":\"outer\",\"workspaces\":[\"wt-*\"]}\n",
        )
        .unwrap();
        fs::write(ext_wt.join("package.json"), "{\"name\":\"child\"}\n").unwrap();
        fs::write(ext_wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(ext_wt.join("node_modules/keep.txt"), "keep-ext\n").unwrap();

        let invoked = tmp.path().join("ext-npm-invoked.txt");
        let fake_npm_ext = tmp.path().join("fake-npm-ext");
        fs::write(
            &fake_npm_ext,
            format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
                invoked.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_npm_ext, fs::Permissions::from_mode(0o755)).unwrap();

        let ext_target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let ext_err = run_ecosystem_install(
            &ext_target,
            std::slice::from_ref(&ext_target),
            &fake_npm_ext,
            &ext_wt,
            &ext_gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .err()
        .expect("external ancestor workspace root selecting worktree must refuse npm ci");
        assert!(
            matches!(ext_err, GroveError::Operational(_))
                && ext_err.to_string().contains("outside worktree"),
            "expected Operational error mentioning outside worktree, got: {ext_err}"
        );
        assert!(
            !invoked.exists(),
            "npm ci must NOT spawn when external ancestor workspace root would promote prefix"
        );
        assert_eq!(
            fs::read_to_string(ext_wt.join("node_modules/keep.txt")).unwrap(),
            "keep-ext\n",
            "existing node_modules must not be moved when external ancestor check refuses"
        );
    }

    #[test]
    fn run_pgid_subprocess_retries_and_reports_pre_spawn_sentinel_unlink_failure() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        let sentinel_path = gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL);
        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };

        // 1. Transient unlink failure: replacing the sentinel with a directory causes the initial
        //    post-write unlink to fail deterministically (`sentinel_unlink_pending = true`) BEFORE
        //    we release the child via `gate_file`; the child then restores it as a regular file
        //    before exiting cleanly, and completion cleanup retries the unlink and succeeds.
        let gate_file = tmp.path().join("sentinel-is-dir.gate");
        let transient_cmd = tmp.path().join("transient-cmd");
        let transient_script = format!(
            "#!/bin/sh\npython3 -c 'import os, sys, time\nd = time.monotonic() + 5.0\nwhile time.monotonic() < d and not os.path.exists(sys.argv[1]):\n    time.sleep(0.01)\nif os.path.isdir(sys.argv[2]):\n    os.rmdir(sys.argv[2])\n    open(sys.argv[2], \"w\").write(\"1\\n\")\n' '{}' '{}'\n",
            gate_file.display(),
            sentinel_path.display()
        );
        fs::write(&transient_cmd, transient_script).unwrap();
        fs::set_permissions(&transient_cmd, fs::Permissions::from_mode(0o755)).unwrap();

        let sp_clone = sentinel_path.clone();
        let mut transient_writer =
            move |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                write_json_atomic(path, record, 0o600)?;
                if !record.pre_spawn {
                    fs::remove_file(&sp_clone)?;
                    fs::create_dir(&sp_clone)?;
                }
                Ok(())
            };

        let mut transient_unlink_attempts = 0usize;
        let gate_clone = gate_file.clone();
        let mut transient_unlinker = |path: &Path| -> io::Result<()> {
            transient_unlink_attempts += 1;
            let res = fs::remove_file(path);
            if transient_unlink_attempts == 1 {
                assert!(
                    res.is_err(),
                    "first sentinel unlink must fail deterministically while sentinel is a directory"
                );
                fs::write(&gate_clone, "ready\n")?;
            }
            res
        };

        let res = run_pgid_subprocess_with_hooks(
            &transient_cmd,
            &[],
            &[],
            &cwd,
            &tool_env,
            Instant::now() + Duration::from_secs(10),
            Some(&gitdir),
            None,
            &mut transient_writer,
            &mut transient_unlinker,
        )
        .expect("transient sentinel unlink failure must succeed on completion retry");
        assert_eq!(
            transient_unlink_attempts, 2,
            "expected initial failed unlink plus completion retry unlink"
        );
        assert!(
            res.sentinel_cleanup_err.is_none(),
            "completion retry must clear sentinel without cleanup error"
        );
        assert!(
            matches!(res.outcome, SubprocessOutcome::Exited { status, .. } if status.success())
        );
        assert!(
            !sentinel_path.exists(),
            "completion retry must unlink pre-spawn sentinel after clean exit"
        );

        // 2. Persistent unlink failure: sentinel remains a directory through clean exit ->
        //    completion retry fails and returns the cleanup error separately alongside the
        //    successful `Exited` outcome so callers can still commit backups first.
        let persistent_cmd = tmp.path().join("persistent-cmd");
        fs::write(&persistent_cmd, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&persistent_cmd, fs::Permissions::from_mode(0o755)).unwrap();

        let sp_clone2 = sentinel_path.clone();
        let mut persistent_writer =
            move |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                write_json_atomic(path, record, 0o600)?;
                if !record.pre_spawn {
                    fs::remove_file(&sp_clone2)?;
                    fs::create_dir(&sp_clone2)?;
                }
                Ok(())
            };

        let mut persistent_unlink_attempts = 0usize;
        let mut persistent_unlinker = |path: &Path| -> io::Result<()> {
            persistent_unlink_attempts += 1;
            fs::remove_file(path)
        };

        let persistent_res = run_pgid_subprocess_with_hooks(
            &persistent_cmd,
            &[],
            &[],
            &cwd,
            &tool_env,
            Instant::now() + Duration::from_secs(10),
            Some(&gitdir),
            None,
            &mut persistent_writer,
            &mut persistent_unlinker,
        )
        .expect("persistent sentinel unlink failure must preserve subprocess outcome");
        assert_eq!(persistent_unlink_attempts, 2);
        assert!(
            matches!(persistent_res.outcome, SubprocessOutcome::Exited { status, .. } if status.success()),
            "successful subprocess exit must be preserved separately from sentinel cleanup failure"
        );
        let err = persistent_res.sentinel_cleanup_err.expect(
            "persistent sentinel unlink failure after clean stop must return cleanup error",
        );
        assert!(
            matches!(err, GroveError::Operational(_))
                && err.to_string().contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
            "expected Operational error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {err}"
        );
        let _ = fs::remove_dir(&sentinel_path);
    }

    #[test]
    fn run_hydrate_invalidates_old_fingerprint_before_replacement_on_post_install_timeout() {
        let tmp = TempDir::new().unwrap();
        let repo_root = tmp.path().join("repo");
        fs::create_dir_all(&repo_root).unwrap();

        let run_git = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Grove Test")
                .env("GIT_AUTHOR_EMAIL", "grove@example.com")
                .env("GIT_COMMITTER_NAME", "Grove Test")
                .env("GIT_COMMITTER_EMAIL", "grove@example.com")
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        run_git(&repo_root, &["init", "-b", "main"]);
        fs::write(repo_root.join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(
            repo_root.join("package.json"),
            "{\"name\":\"fp-test\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(repo_root.join("package-lock.json"), "{\"rev\":\"A\"}\n").unwrap();
        run_git(&repo_root, &["add", "."]);
        run_git(&repo_root, &["commit", "-m", "rev A"]);

        let wt = tmp.path().join("wt-fp");
        run_git(
            &repo_root,
            &["worktree", "add", "-b", "rev-a", wt.to_str().unwrap()],
        );

        // Create rev-b commit on a branch off main so both rev-a and rev-b are trusted ancestors/branches.
        run_git(&repo_root, &["checkout", "-b", "rev-b"]);
        fs::write(repo_root.join("package-lock.json"), "{\"rev\":\"B\"}\n").unwrap();
        run_git(&repo_root, &["add", "package-lock.json"]);
        run_git(&repo_root, &["commit", "-m", "rev B"]);
        run_git(&repo_root, &["checkout", "main"]);
        run_git(&repo_root, &["merge", "--ff-only", "rev-b"]);

        // Re-anchor rev-a at the original commit (which is an ancestor of main -> FullTrust)
        // and rev-b at main HEAD (also FullTrust!).
        let home_dir = tmp.path().join("grove-home");
        let home = GroveHome::ensure_initialized_at(home_dir).unwrap();
        let common_dir = canonicalize_best_effort(&repo_root.join(".git"));
        let grove_dir = common_dir.join("grove");
        fs::create_dir_all(&grove_dir).unwrap();
        fs::write(grove_dir.join("id"), "fp-repo-0001\n").unwrap();

        let bin_dir = tmp.path().join("fake-bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let npm_runs = tmp.path().join("npm-runs.log");
        let fake_npm = bin_dir.join("npm");
        let npm_script = format!(
            "#!/bin/sh\nset -e\necho run >> '{}'\nmkdir -p node_modules\ncp package-lock.json node_modules/ver.txt\nexit 0\n",
            npm_runs.display()
        );
        fs::write(&fake_npm, npm_script).unwrap();
        fs::set_permissions(&fake_npm, fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = UserConfig::default();
        cfg.repos.insert(
            "fp-repo-0001".to_string(),
            crate::config::RepoEnrollment {
                id: "fp-repo-0001".to_string(),
                canonical_common_dir: common_dir,
                baseline_ref: Some("refs/heads/main".to_string()),
                default_branch: Some("main".to_string()),
                fallback_bin_dirs: vec![bin_dir.clone()],
                ..crate::config::RepoEnrollment::default()
            },
        );
        cfg.save_atomic(&home.config_path()).unwrap();

        let test_path =
            std::env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
                .unwrap();

        let opts = HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: false,
            allow_dirty: false,
        };

        // 1. Hydrate revision A -> establishes valid A marker and A's `node_modules`.
        let mut stdin = io::Cursor::new(Vec::<u8>::new());
        let mut stderr = Vec::<u8>::new();
        let out_a = run_hydrate_with_io_inner(
            &opts,
            false,
            &mut stdin,
            &mut stderr,
            Some(HydrateRunOverrides {
                grove_home: Some(home.root.as_path()),
                path_env: Some(test_path.as_os_str()),
                before_npm_workspace_resolve: None,
                after_install: None,
            }),
        )
        .expect("initial hydrate on rev A");
        assert_eq!(out_a.hydrated_ecosystems, vec![".:js".to_string()]);
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/ver.txt")).unwrap(),
            "{\"rev\":\"A\"}\n"
        );

        let gitdir = match check_gate0_pure_rust(&wt, &cfg).unwrap() {
            Gate0Result::Enrolled { gitdir, .. } => gitdir,
            _ => panic!("expected enrolled worktree"),
        };
        let marker_path = gitdir.join("grove-hydrated.json");
        let marker_a: HydratedMarkerRecord = read_json(&marker_path).unwrap();
        assert!(marker_a.ecosystem_hashes.contains_key(".:js"));
        assert_eq!(
            marker_a.installed_paths.get(".:js"),
            Some(&vec!["node_modules".to_string()])
        );

        // 2. Check out revision B and hydrate: fake `npm` commits B's `node_modules`, and then
        //    the deadline expires immediately after install before publishing B's fingerprint.
        run_git(&wt, &["checkout", "rev-b"]);
        let mut expire_after_install = |deadline: &mut Instant| {
            *deadline = Instant::now() - Duration::from_secs(1);
        };
        let out_b = run_hydrate_with_io_inner(
            &opts,
            false,
            &mut stdin,
            &mut stderr,
            Some(HydrateRunOverrides {
                grove_home: Some(home.root.as_path()),
                path_env: Some(test_path.as_os_str()),
                before_npm_workspace_resolve: None,
                after_install: Some(&mut expire_after_install),
            }),
        )
        .expect("hydrate on rev B timing out after install");
        assert!(out_b.timed_out, "expected timed_out=true");
        assert!(
            out_b
                .warnings
                .iter()
                .any(|w| w.contains("hydration timed out after installing")),
            "expected post-install timeout warning, got: {:?}",
            out_b.warnings
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/ver.txt")).unwrap(),
            "{\"rev\":\"B\"}\n",
            "B's replacement node_modules must already be committed on disk"
        );

        // Old fingerprint A MUST have been invalidated before installing B, while `installed_paths`
        // and `installed_ecosystems` remain intact!
        let marker_after_b: HydratedMarkerRecord = read_json(&marker_path).unwrap();
        assert!(
            !marker_after_b.ecosystem_hashes.contains_key(".:js"),
            "old rev-A fingerprint must be invalidated before replacing dependencies, got: {:?}",
            marker_after_b.ecosystem_hashes
        );
        assert_eq!(
            marker_after_b.installed_paths.get(".:js"),
            Some(&vec!["node_modules".to_string()]),
            "installed_paths must be retained for backup discovery"
        );
        assert!(marker_after_b.installed_ecosystems.contains(".:js"));

        // 3. Check out revision A again and run manual `grove hydrate`: MUST NOT falsely cache-hit
        //    on B's dependencies!
        run_git(&wt, &["checkout", "rev-a"]);
        let out_a_again = run_hydrate_with_io_inner(
            &opts,
            false,
            &mut stdin,
            &mut stderr,
            Some(HydrateRunOverrides {
                grove_home: Some(home.root.as_path()),
                path_env: Some(test_path.as_os_str()),
                before_npm_workspace_resolve: None,
                after_install: None,
            }),
        )
        .expect("re-hydrate on rev A after invalidated marker");
        assert_eq!(
            out_a_again.hydrated_ecosystems,
            vec![".:js".to_string()],
            "checking out rev A again must re-install instead of falsely cache-hitting on rev B deps"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/ver.txt")).unwrap(),
            "{\"rev\":\"A\"}\n"
        );
    }

    #[test]
    fn recover_crashed_install_refuses_directory_or_symlink_active_record_and_backup_journal() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&gitdir).unwrap();

        let backup_dir = tmp.path().join(".grove-npm-backup-999-dir-active");
        fs::create_dir_all(backup_dir.join("0")).unwrap();
        fs::write(backup_dir.join("0/keep.txt"), "backed-up-nm\n").unwrap();

        let journal = NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        };
        let journal_path = gitdir.join("grove-npm-backup.json");
        write_json_atomic(&journal_path, &journal, 0o600).unwrap();

        // 1. Directory at `grove-active-install.json` must fail recovery and retain backup.
        let active_path = gitdir.join("grove-active-install.json");
        fs::create_dir(&active_path).unwrap();
        let dir_err = recover_crashed_install(&gitdir, &wt)
            .expect_err("directory at grove-active-install.json must be refused during recovery");
        assert!(
            matches!(dir_err, GroveError::Operational(_))
                && dir_err.to_string().contains("grove-active-install.json"),
            "expected Operational error naming grove-active-install.json, got: {dir_err}"
        );
        assert!(journal_path.exists(), "backup journal must be retained");
        assert!(
            backup_dir.join("0/keep.txt").exists(),
            "backup directory must be retained"
        );
        assert!(
            !wt.join("node_modules").exists(),
            "node_modules must NOT be restored when active-install record is a directory"
        );
        fs::remove_dir(&active_path).unwrap();

        // 2. Symlink at `grove-active-install.json` must also fail recovery and retain backup.
        let symlink_target = tmp.path().join("active-target.json");
        fs::write(&symlink_target, "{}\n").unwrap();
        std::os::unix::fs::symlink(&symlink_target, &active_path).unwrap();
        let sym_err = recover_crashed_install(&gitdir, &wt)
            .expect_err("symlink at grove-active-install.json must be refused during recovery");
        assert!(
            matches!(sym_err, GroveError::Operational(_))
                && sym_err.to_string().contains("grove-active-install.json"),
            "expected Operational error naming grove-active-install.json, got: {sym_err}"
        );
        assert!(journal_path.exists());
        assert!(!wt.join("node_modules").exists());
        fs::remove_file(&active_path).unwrap();

        // 3. Directory at `grove-npm-backup.json` must fail recovery and retain backup directory.
        let saved_journal = fs::read(&journal_path).unwrap();
        fs::remove_file(&journal_path).unwrap();
        fs::create_dir(&journal_path).unwrap();
        let jdir_err = recover_crashed_install(&gitdir, &wt)
            .expect_err("directory at grove-npm-backup.json must be refused during recovery");
        assert!(
            matches!(jdir_err, GroveError::Operational(_))
                && jdir_err.to_string().contains("grove-npm-backup.json"),
            "expected Operational error naming grove-npm-backup.json, got: {jdir_err}"
        );
        assert!(backup_dir.join("0/keep.txt").exists());
        assert!(!wt.join("node_modules").exists());
        fs::remove_dir(&journal_path).unwrap();
        fs::write(&journal_path, saved_journal).unwrap();

        // 4. Absent `grove-active-install.json` with free lock still recovers cleanly.
        let notes = recover_crashed_install(&gitdir, &wt)
            .expect("recovery must succeed when grove-active-install.json is absent");
        assert!(
            notes.iter().any(|n| n.contains("restored")),
            "expected restore note, got: {notes:?}"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "backed-up-nm\n"
        );
        assert!(!journal_path.exists());
    }

    #[test]
    fn external_ancestor_fifo_package_json_fails_immediately_without_blocking() {
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path().join("outer-fifo");
        let wt = outer.join("wt-child");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("package.json"), "{\"name\":\"child\"}\n").unwrap();

        let fifo_path = outer.join("package.json");
        let c_path = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let start = Instant::now();
        let err = check_external_npm_ancestors(
            &wt,
            Path::new(""),
            Path::new(""),
            true,
            None,
            None,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .err()
        .expect("FIFO at external ancestor package.json must fail immediately");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "FIFO check must not block, elapsed: {:?}",
            start.elapsed()
        );
        assert!(
            matches!(err, GroveError::Operational(_))
                && err.to_string().contains("not a regular file"),
            "expected Operational error mentioning non-regular file, got: {err}"
        );
    }

    #[test]
    fn external_ancestor_workspace_preserves_leading_and_trailing_spaces() {
        // Fallback matcher itself must preserve leading/trailing spaces just like npm 10.9.4.
        let matcher = NpmWorkspaceMatcher::from_raw_patterns(&[" checkout".to_string()]).unwrap();
        assert!(matcher.is_member(Path::new(" checkout")));
        assert!(!matcher.is_member(Path::new("checkout")));

        let trailing =
            NpmWorkspaceMatcher::from_raw_patterns(&["packages/ui ".to_string()]).unwrap();
        assert!(trailing.is_member(Path::new("packages/ui ")));
        assert!(!trailing.is_member(Path::new("packages/ui")));

        // Worktree literally named `" checkout"` under an external parent declaring
        // `"workspaces": [" checkout"]` must be refused BEFORE moving `node_modules` or spawning `npm`.
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path().join("outer-space-parent");
        let ext_wt = outer.join(" checkout");
        let ext_gitdir = tmp.path().join("ext-space-gitdir");
        fs::create_dir_all(ext_wt.join("node_modules")).unwrap();
        fs::create_dir_all(&ext_gitdir).unwrap();
        fs::write(
            outer.join("package.json"),
            "{\"name\":\"outer\",\"workspaces\":[\" checkout\"]}\n",
        )
        .unwrap();
        fs::write(ext_wt.join("package.json"), "{\"name\":\"space-wt\"}\n").unwrap();
        fs::write(ext_wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(ext_wt.join("node_modules/keep.txt"), "keep-space\n").unwrap();

        let invoked = tmp.path().join("space-npm-invoked.txt");
        let fake_npm = tmp.path().join("fake-npm-space");
        fs::write(
            &fake_npm,
            format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
                invoked.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_npm, fs::Permissions::from_mode(0o755)).unwrap();

        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let err = run_ecosystem_install(
            &target,
            std::slice::from_ref(&target),
            &fake_npm,
            &ext_wt,
            &ext_gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .err()
        .expect(
            "external parent declaring `[\" checkout\"]` must refuse worktree named ` checkout`",
        );
        assert!(
            matches!(err, GroveError::Operational(_))
                && err.to_string().contains("outside worktree"),
            "expected Operational error mentioning outside worktree, got: {err}"
        );
        assert!(
            !invoked.exists(),
            "npm must NOT run when external parent selects space-prefixed worktree"
        );
        assert_eq!(
            fs::read_to_string(ext_wt.join("node_modules/keep.txt")).unwrap(),
            "keep-space\n"
        );
    }

    #[test]
    fn resolve_effective_npm_root_selects_nearest_matching_workspace_ancestor() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(&gitdir).unwrap();
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("apps/group/node_modules")).unwrap();
        fs::create_dir_all(wt.join("apps/group/ui/node_modules")).unwrap();

        // Both `.` and `apps/group` declare workspaces selecting `apps/group/ui`.
        // npm 10.9.4 stops at the NEAREST matching ancestor (`apps/group`), NOT `.`.
        fs::write(
            wt.join("package.json"),
            "{\"name\":\"outer-root\",\"private\":true,\"workspaces\":[\"apps/group/ui\"]}\n",
        )
        .unwrap();
        fs::write(wt.join("node_modules/root.txt"), "root-orig\n").unwrap();
        fs::write(
            wt.join("apps/group/package.json"),
            "{\"name\":\"inner-group\",\"private\":true,\"workspaces\":[\"ui\"]}\n",
        )
        .unwrap();
        fs::write(wt.join("apps/group/node_modules/group.txt"), "group-orig\n").unwrap();
        fs::write(
            wt.join("apps/group/ui/package.json"),
            "{\"name\":\"@group/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(wt.join("apps/group/ui/package-lock.json"), "{}\n").unwrap();
        fs::write(wt.join("apps/group/ui/node_modules/ui.txt"), "ui-orig\n").unwrap();

        let wt_root = SafeRoot::open(&wt).unwrap();
        let resolved = match resolve_effective_npm_root(
            &wt_root,
            &wt,
            Path::new("apps/group/ui"),
            None,
            None,
            None,
        )
        .unwrap()
        {
            EffectiveNpmRootResolution::Resolved(root) => root,
            _ => panic!("expected resolved effective npm root"),
        };
        assert_eq!(
            resolved.dir_rel,
            Path::new("apps/group"),
            "must select nearest matching workspace ancestor apps/group, not worktree root"
        );

        let partial_marker = tmp.path().join("nearest-reached-partial.txt");
        let fake_npm = tmp.path().join("fake-npm-nearest");
        let script = format!(
            "#!/bin/sh\nset -e\nif [ -e '{wt}/apps/group/node_modules' ]; then echo 'group nm not backed up' >&2; exit 71; fi\nif [ -e '{wt}/apps/group/ui/node_modules' ]; then echo 'ui nm not backed up' >&2; exit 72; fi\nif [ ! -f '{wt}/node_modules/root.txt' ]; then echo 'outer root nm should stay untouched' >&2; exit 73; fi\nmkdir -p '{wt}/apps/group/node_modules' '{wt}/apps/group/ui/node_modules'\necho partial > '{wt}/apps/group/node_modules/group.txt'\necho partial > '{wt}/apps/group/ui/node_modules/ui.txt'\necho reached > '{marker}'\nexit 1\n",
            wt = wt.display(),
            marker = partial_marker.display()
        );
        fs::write(&fake_npm, script).unwrap();
        fs::set_permissions(&fake_npm, fs::Permissions::from_mode(0o755)).unwrap();

        let target = DetectedEcosystem {
            dir_key: "apps/group/ui".to_string(),
            dir_rel: PathBuf::from("apps/group/ui"),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };
        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let res = run_ecosystem_install(
            &target,
            std::slice::from_ref(&target),
            &fake_npm,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .expect("nearest-ancestor npm install should return Failed and restore apps/group backup");
        assert!(partial_marker.exists());
        assert!(
            matches!(
                &res.outcome,
                InstallOutcome::Failed(msg)
                    if msg.ends_with("exit status: 1") || msg.contains("exit status: 1:")
            ),
            "expected intentional exit status 1"
        );
        assert_eq!(
            res.npm_root.as_ref().map(|r| r.dir_rel.as_path()),
            Some(Path::new("apps/group"))
        );
        assert_eq!(
            fs::read_to_string(wt.join("apps/group/node_modules/group.txt")).unwrap(),
            "group-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("apps/group/ui/node_modules/ui.txt")).unwrap(),
            "ui-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/root.txt")).unwrap(),
            "root-orig\n"
        );
    }

    #[test]
    fn npm_ci_commits_new_deps_before_reporting_persistent_sentinel_cleanup_error() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(wt.join("package.json"), "{\"name\":\"sentinel-commit\"}\n").unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(wt.join("node_modules/state.txt"), "old-deps\n").unwrap();

        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };

        // 1. Successful `npm ci` + persistent sentinel unlink failure -> MUST commit new deps
        //    (NOT roll back to old deps) AND still report the sentinel cleanup error!
        let fake_npm_ok = tmp.path().join("fake-npm-ok");
        fs::write(
            &fake_npm_ok,
            "#!/bin/sh\nset -e\nmkdir -p node_modules\necho new-deps > node_modules/state.txt\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_npm_ok, fs::Permissions::from_mode(0o755)).unwrap();

        let sentinel_path = gitdir.join(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL);
        let sp_ok = sentinel_path.clone();
        let mut writer_ok =
            move |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                write_json_atomic(path, record, 0o600)?;
                if !record.pre_spawn {
                    fs::remove_file(&sp_ok)?;
                    fs::create_dir(&sp_ok)?;
                }
                Ok(())
            };

        let err_ok = run_ecosystem_install_with_active_writer(
            &target,
            std::slice::from_ref(&target),
            &fake_npm_ok,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut writer_ok,
        )
        .err()
        .expect("persistent sentinel cleanup error must still be reported");
        assert!(
            matches!(err_ok, GroveError::Operational(_))
                && err_ok
                    .to_string()
                    .contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
            "expected Operational error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {err_ok}"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/state.txt")).unwrap(),
            "new-deps\n",
            "successful npm ci MUST commit new dependencies instead of rolling back on sentinel cleanup failure"
        );
        assert!(
            !gitdir.join("grove-npm-backup.json").exists(),
            "backup journal must be committed and removed"
        );
        fs::remove_dir(&sentinel_path).unwrap();

        // 2. Failed `npm ci` + persistent sentinel unlink failure -> MUST restore previous deps
        //    AND still report the sentinel cleanup error!
        let fake_npm_fail = tmp.path().join("fake-npm-fail");
        fs::write(
            &fake_npm_fail,
            "#!/bin/sh\nmkdir -p node_modules\necho broken-deps > node_modules/state.txt\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_npm_fail, fs::Permissions::from_mode(0o755)).unwrap();

        let sp_fail = sentinel_path.clone();
        let mut writer_fail =
            move |path: &Path, record: &ActiveInstallRecord| -> Result<(), GroveError> {
                write_json_atomic(path, record, 0o600)?;
                if !record.pre_spawn {
                    fs::remove_file(&sp_fail)?;
                    fs::create_dir(&sp_fail)?;
                }
                Ok(())
            };

        let err_fail = run_ecosystem_install_with_active_writer(
            &target,
            std::slice::from_ref(&target),
            &fake_npm_fail,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut writer_fail,
        )
        .err()
        .expect("persistent sentinel cleanup error must still be reported after failed npm ci");
        assert!(
            matches!(err_fail, GroveError::Operational(_))
                && err_fail
                    .to_string()
                    .contains(ACTIVE_INSTALL_PRE_SPAWN_SENTINEL),
            "expected Operational error naming {ACTIVE_INSTALL_PRE_SPAWN_SENTINEL}, got: {err_fail}"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/state.txt")).unwrap(),
            "new-deps\n",
            "failed npm ci MUST restore previous dependencies before reporting sentinel cleanup failure"
        );
        assert!(!gitdir.join("grove-npm-backup.json").exists());
        fs::remove_dir(&sentinel_path).unwrap();
    }

    #[test]
    fn resolve_effective_npm_root_stops_at_in_worktree_match_before_external_ancestor() {
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path().join("outer");
        let checkout = outer.join("checkout");
        fs::create_dir_all(checkout.join("apps/ui")).unwrap();

        // External parent above the worktree selects `checkout/apps/ui`.
        fs::write(
            outer.join("package.json"),
            "{\"name\":\"outer\",\"private\":true,\"workspaces\":[\"checkout/apps/ui\"]}\n",
        )
        .unwrap();
        // Worktree root ALSO selects `apps/ui` — npm 10.9.4 stops at `checkout`, so this must
        // resolve to `checkout` without checking the external parent.
        fs::write(
            checkout.join("package.json"),
            "{\"name\":\"checkout-root\",\"private\":true,\"workspaces\":[\"apps/ui\"]}\n",
        )
        .unwrap();
        fs::write(
            checkout.join("apps/ui/package.json"),
            "{\"name\":\"@checkout/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(checkout.join("apps/ui/package-lock.json"), "{}\n").unwrap();

        let wt_root = SafeRoot::open(&checkout).unwrap();
        let resolved = match resolve_effective_npm_root(
            &wt_root,
            &checkout,
            Path::new("apps/ui"),
            None,
            None,
            None,
        )
        .expect("in-worktree ancestor match must succeed without refusing on external parent")
        {
            EffectiveNpmRootResolution::Resolved(root) => root,
            _ => panic!("expected resolved effective npm root"),
        };
        assert_eq!(
            resolved.dir_rel,
            Path::new(""),
            "must select in-worktree root `checkout`"
        );
        assert!(resolved.workspaces.is_member(Path::new("apps/ui")));

        // Now remove `apps/ui` from `checkout/package.json`'s workspaces so npm's prefix search
        // reaches the external parent `outer/package.json`: Grove MUST still refuse!
        fs::write(
            checkout.join("package.json"),
            "{\"name\":\"checkout-root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        let err =
            resolve_effective_npm_root(&wt_root, &checkout, Path::new("apps/ui"), None, None, None)
                .err()
                .expect("external parent as first matching ancestor must still be refused");
        assert!(
            matches!(err, GroveError::Operational(_))
                && err.to_string().contains("outside worktree"),
            "expected Operational refusal mentioning outside worktree, got: {err}"
        );
    }

    #[test]
    fn active_npm_backup_commit_clears_overlapping_peer_hashes_while_restore_preserves_them() {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(wt.join("apps/standalone/node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(
            wt.join("package.json"),
            "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        fs::write(
            wt.join("packages/ui/package.json"),
            "{\"name\":\"@t/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        fs::write(wt.join("node_modules/root.txt"), "root-orig\n").unwrap();
        fs::write(wt.join("packages/ui/node_modules/pnpm.txt"), "pnpm-orig\n").unwrap();
        fs::write(
            wt.join("apps/standalone/node_modules/standalone.txt"),
            "standalone-orig\n",
        )
        .unwrap();

        let marker_path = gitdir.join("grove-hydrated.json");
        let mut marker = HydratedMarkerRecord::default();
        marker
            .ecosystem_hashes
            .insert("packages/ui:js".to_string(), "hash-ui".to_string());
        marker.ecosystem_hashes.insert(
            "apps/standalone:js".to_string(),
            "hash-standalone".to_string(),
        );
        marker.installed_paths.insert(
            "packages/ui:js".to_string(),
            vec!["packages/ui/node_modules".to_string()],
        );
        marker.installed_paths.insert(
            "apps/standalone:js".to_string(),
            vec!["apps/standalone/node_modules".to_string()],
        );
        marker
            .installed_ecosystems
            .insert("packages/ui:js".to_string());
        marker
            .installed_ecosystems
            .insert("apps/standalone:js".to_string());
        write_json_atomic(&marker_path, &marker, 0o600).unwrap();

        let workspaces = ResolvedNpmWorkspaces::Matcher(
            NpmWorkspaceMatcher::from_raw_patterns(&["packages/*".to_string()]).unwrap(),
        );
        let all_detected = vec![
            DetectedEcosystem {
                dir_key: ".".to_string(),
                dir_rel: PathBuf::new(),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Npm,
            },
            DetectedEcosystem {
                dir_key: "packages/ui".to_string(),
                dir_rel: PathBuf::from("packages/ui"),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Pnpm,
            },
            DetectedEcosystem {
                dir_key: "apps/standalone".to_string(),
                dir_rel: PathBuf::from("apps/standalone"),
                ecosystem: Ecosystem::Js,
                pm: PackageManager::Pnpm,
            },
        ];

        // 1. Ordinary rollback (`restore`) must preserve peer hashes and restore files.
        let backup1 = match ActiveNpmBackup::create(
            &gitdir,
            &wt,
            Path::new(""),
            &workspaces,
            None,
            &all_detected,
            None,
        )
        .unwrap()
        {
            NpmBackupCreateOutcome::Created(Some(b)) => b,
            _ => panic!("expected backup"),
        };
        backup1.restore(&wt).unwrap();
        let after_restore: HydratedMarkerRecord = read_json(&marker_path).unwrap();
        assert_eq!(
            after_restore
                .ecosystem_hashes
                .get("packages/ui:js")
                .map(String::as_str),
            Some("hash-ui"),
            "restore must preserve peer hashes"
        );
        assert_eq!(
            after_restore
                .ecosystem_hashes
                .get("apps/standalone:js")
                .map(String::as_str),
            Some("hash-standalone")
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/ui/node_modules/pnpm.txt")).unwrap(),
            "pnpm-orig\n"
        );

        // 2. Commit (`commit`) must clear overlapping peer hashes in `grove-hydrated.json`
        //    before deleting backup dirs/journal, while preserving non-overlapping peers.
        let backup2 = match ActiveNpmBackup::create(
            &gitdir,
            &wt,
            Path::new(""),
            &workspaces,
            None,
            &all_detected,
            None,
        )
        .unwrap()
        {
            NpmBackupCreateOutcome::Created(Some(b)) => b,
            _ => panic!("expected backup"),
        };
        let commit_res = backup2.commit(&wt, &[]).unwrap();
        assert!(commit_res
            .committed_paths
            .iter()
            .any(|p| p == "packages/ui/node_modules"));
        assert!(commit_res
            .invalidated_marker_keys
            .iter()
            .any(|k| k == "packages/ui:js"));
        let after_commit: HydratedMarkerRecord = read_json(&marker_path).unwrap();
        assert!(
            !after_commit.ecosystem_hashes.contains_key("packages/ui:js"),
            "commit must clear overlapping peer hash before unlinking journal"
        );
        assert_eq!(
            after_commit
                .ecosystem_hashes
                .get("apps/standalone:js")
                .map(String::as_str),
            Some("hash-standalone"),
            "non-overlapping peer hash must be preserved"
        );
        assert!(after_commit.installed_ecosystems.contains("packages/ui:js"));
    }

    #[test]
    fn npm_selected_workspace_with_symlinked_manifest_is_backed_up_and_unsafe_node_modules_refused()
    {
        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        fs::create_dir_all(wt.join("manifests")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();

        fs::write(
            wt.join("package.json"),
            "{\"name\":\"symlink-manifest-root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        )
        .unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(
            wt.join("manifests/ui.package.json"),
            "{\"name\":\"@sym/ui\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            wt.join("manifests/ui.package.json"),
            wt.join("packages/ui/package.json"),
        )
        .unwrap();
        fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
        fs::write(wt.join("packages/ui/node_modules/keep.txt"), "ui-orig\n").unwrap();

        let prefix = tmp.path().join("prefix");
        let bin_dir = prefix.join("bin");
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            "{\"name\":\"@npmcli/map-workspaces\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();

        let canon_wt = canonicalize_best_effort(&wt);
        let fake_node = bin_dir.join("node");
        fs::write(
            &fake_node,
            format!(
                "#!/bin/sh\nif [ \"$5\" = '{}' ]; then\n  printf '%s\\n' '[\"packages/ui\"]'\nelse\n  printf '[]\\n'\nfi\n",
                canon_wt.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_node, fs::Permissions::from_mode(0o755)).unwrap();

        let npm_started = tmp.path().join("npm-started.txt");
        let backed_up_marker = tmp.path().join("ui-backed-up.txt");
        let fake_npm = bin_dir.join("npm");
        fs::write(
            &fake_npm,
            format!(
                "#!/bin/sh\necho started >> '{}'\nif [ ! -e node_modules ] && [ ! -e packages/ui/node_modules ]; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules packages/ui/node_modules\necho clobbered > packages/ui/node_modules/keep.txt\nexit 1\n",
                npm_started.display(),
                backed_up_marker.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&fake_npm, fs::Permissions::from_mode(0o755)).unwrap();

        let tool_env = SanitizedToolEnv {
            path: OsString::from(format!("{}:/usr/bin:/bin", bin_dir.display())),
            normalized_roots: Vec::new(),
        };
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };

        // 1. Valid symlinked `packages/ui/package.json` selected by exact `@npmcli/map-workspaces`
        //    MUST have its `packages/ui/node_modules` backed up and restored when `npm ci` fails.
        let res = run_ecosystem_install(
            &target,
            std::slice::from_ref(&target),
            &fake_npm,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .expect("run_ecosystem_install with symlinked workspace package.json");
        assert!(matches!(res.outcome, InstallOutcome::Failed(_)));
        assert!(
            backed_up_marker.exists(),
            "packages/ui/node_modules must be backed up before npm ci runs even when packages/ui/package.json is a symlink"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
            "ui-orig\n",
            "packages/ui/node_modules must be restored after npm ci fails"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "root-orig\n"
        );

        // 2. If the selected workspace's `node_modules` itself is a symlink (cannot be safely
        //    backed up), Grove MUST refuse with SafetyRefusal BEFORE starting `npm ci`.
        let _ = fs::remove_file(&npm_started);
        fs::remove_dir_all(wt.join("packages/ui/node_modules")).unwrap();
        let outside = tmp.path().join("outside-nm");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, wt.join("packages/ui/node_modules")).unwrap();

        let err = run_ecosystem_install(
            &target,
            std::slice::from_ref(&target),
            &fake_npm,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
        )
        .err()
        .expect("symlinked workspace node_modules must be refused before npm starts");
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal, got: {err:?}"
        );
        assert!(
            !npm_started.exists(),
            "npm ci must NOT start when selected workspace node_modules cannot be safely backed up"
        );
    }

    #[test]
    fn npm_ci_commits_new_deps_and_restores_failed_deps_before_reporting_helper_persist_error() {
        struct HelperGuard {
            helpers: std::rc::Rc<std::cell::RefCell<Vec<SurvivingProcess>>>,
            armed: bool,
        }
        impl HelperGuard {
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for HelperGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                for helper in self.helpers.borrow().iter() {
                    if helper.pid <= 1 || helper.started_at_os.is_empty() {
                        continue;
                    }
                    if matches!(
                        lookup_process_identity(helper.pid),
                        ProcessLookup::Found(id)
                            if !id.is_zombie && id.started_at_os == helper.started_at_os
                    ) {
                        let _ = unsafe { libc::kill(helper.pid as libc::pid_t, libc::SIGKILL) };
                    }
                }
            }
        }

        let tmp = TempDir::new().unwrap();
        let wt = tmp.path().join("wt");
        let gitdir = tmp.path().join("gitdir");
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(wt.join("package.json"), "{\"name\":\"helper-persist\"}\n").unwrap();
        fs::write(wt.join("package-lock.json"), "{}\n").unwrap();
        fs::write(wt.join("node_modules/state.txt"), "old-deps\n").unwrap();

        let tool_env = SanitizedToolEnv {
            path: OsString::from("/usr/bin:/bin"),
            normalized_roots: Vec::new(),
        };
        let target = DetectedEcosystem {
            dir_key: ".".to_string(),
            dir_rel: PathBuf::new(),
            ecosystem: Ecosystem::Js,
            pm: PackageManager::Npm,
        };

        // 1. npm exits 0 + spawns a helper + persist_surviving_helpers fails, BUT Grove
        //    terminates the helper cleanly -> MUST commit new_deps BEFORE returning the error!
        let fake_npm_ok = tmp.path().join("fake-npm-helper-ok");
        fs::write(
            &fake_npm_ok,
            "#!/bin/sh\nset -e\nmkdir -p node_modules\necho new-deps > node_modules/state.txt\n/bin/sleep 30 &\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_npm_ok, fs::Permissions::from_mode(0o755)).unwrap();

        let observed_ok = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard_ok = HelperGuard {
            helpers: std::rc::Rc::clone(&observed_ok),
            armed: true,
        };
        let mut default_writer =
            |path: &Path, record: &ActiveInstallRecord| write_json_atomic(path, record, 0o600);
        let obs_ok_cb = std::rc::Rc::clone(&observed_ok);
        let mut failing_persist_ok = move |_active_path: &Path,
                                           _record: &mut ActiveInstallRecord,
                                           helpers: &[SurvivingProcess]|
              -> Result<(), GroveError> {
            obs_ok_cb.borrow_mut().extend_from_slice(helpers);
            Err(GroveError::Operational(
                "injected helper persist write error (ok path)".to_string(),
            ))
        };

        let err_ok = run_ecosystem_install_with_hooks(
            &target,
            std::slice::from_ref(&target),
            &fake_npm_ok,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut default_writer,
            &mut failing_persist_ok,
        )
        .err()
        .expect("helper persistence write error must still be reported");
        assert!(
            err_ok
                .to_string()
                .contains("injected helper persist write error (ok path)"),
            "unexpected error: {err_ok}"
        );
        assert!(
            !observed_ok.borrow().is_empty(),
            "expected helper to be detected before termination"
        );
        for helper in observed_ok.borrow().iter() {
            assert!(
                !matches!(
                    lookup_process_identity(helper.pid),
                    ProcessLookup::Found(id)
                        if !id.is_zombie && id.started_at_os == helper.started_at_os
                ),
                "helper pid {} must be terminated",
                helper.pid
            );
        }
        guard_ok.disarm();
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/state.txt")).unwrap(),
            "new-deps\n",
            "successful npm ci MUST commit new_deps before returning helper persistence error"
        );
        assert!(
            !gitdir.join("grove-npm-backup.json").exists(),
            "backup journal must be committed and removed"
        );

        // 2. npm exits 1 + spawns a helper + persist_surviving_helpers fails, AND Grove
        //    terminates the helper cleanly -> MUST restore previous deps BEFORE returning error!
        let fake_npm_fail = tmp.path().join("fake-npm-helper-fail");
        fs::write(
            &fake_npm_fail,
            "#!/bin/sh\nmkdir -p node_modules\necho broken-deps > node_modules/state.txt\n/bin/sleep 30 &\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&fake_npm_fail, fs::Permissions::from_mode(0o755)).unwrap();

        let observed_fail = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut guard_fail = HelperGuard {
            helpers: std::rc::Rc::clone(&observed_fail),
            armed: true,
        };
        let obs_fail_cb = std::rc::Rc::clone(&observed_fail);
        let mut failing_persist_fail = move |_active_path: &Path,
                                             _record: &mut ActiveInstallRecord,
                                             helpers: &[SurvivingProcess]|
              -> Result<(), GroveError> {
            obs_fail_cb.borrow_mut().extend_from_slice(helpers);
            Err(GroveError::Operational(
                "injected helper persist write error (fail path)".to_string(),
            ))
        };

        let err_fail = run_ecosystem_install_with_hooks(
            &target,
            std::slice::from_ref(&target),
            &fake_npm_fail,
            &wt,
            &gitdir,
            &tool_env,
            true,
            Instant::now() + Duration::from_secs(15),
            None,
            &mut default_writer,
            &mut failing_persist_fail,
        )
        .err()
        .expect("helper persistence write error must be reported after failed npm ci");
        assert!(
            err_fail
                .to_string()
                .contains("injected helper persist write error (fail path)"),
            "unexpected error: {err_fail}"
        );
        for helper in observed_fail.borrow().iter() {
            assert!(
                !matches!(
                    lookup_process_identity(helper.pid),
                    ProcessLookup::Found(id)
                        if !id.is_zombie && id.started_at_os == helper.started_at_os
                ),
                "helper pid {} must be terminated",
                helper.pid
            );
        }
        guard_fail.disarm();
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/state.txt")).unwrap(),
            "new-deps\n",
            "failed npm ci MUST restore previous deps before returning helper persistence error"
        );
        assert!(!gitdir.join("grove-npm-backup.json").exists());
    }

    fn git_in(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn committed_repo() -> (TempDir, PathBuf, String) {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git_in(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("package-lock.json"), "{\"rev\":\"A\"}\n").unwrap();
        git_in(&repo, &["add", "."]);
        git_in(&repo, &["commit", "-m", "A"]);
        let head = git_in(&repo, &["rev-parse", "HEAD"]);
        (tmp, repo, head)
    }

    /// A checkout commits the index before it moves HEAD, so a HEAD that still names the approved
    /// commit can sit next to an index that already holds the next one.
    #[test]
    fn ensure_index_matches_commit_refuses_an_index_that_moved_ahead_of_head() {
        let (_tmp, repo, approved) = committed_repo();
        let git = GitRunner::new();
        let gitdir = repo.join(".git");
        ensure_index_matches_commit(&git, &gitdir, &approved).expect("clean index matches");

        fs::write(repo.join("package-lock.json"), "{\"rev\":\"B\"}\n").unwrap();
        git_in(&repo, &["add", "package-lock.json"]);
        let err = ensure_index_matches_commit(&git, &gitdir, &approved)
            .expect_err("a staged next commit must be refused");
        assert!(matches!(err, GroveError::TrustRefusal(_)), "got {err}");
    }

    /// The hold is published with its owner line already in it, never as an empty file, and a lock
    /// that Git owns is refused and left untouched.
    #[test]
    fn index_lock_hold_publishes_its_owner_line_and_refuses_a_git_owned_lock() {
        let tmp = TempDir::new().unwrap();
        let gitdir = tmp.path().to_path_buf();
        let lock = gitdir.join("index.lock");

        {
            let _hold = IndexLockHold::acquire(&gitdir).expect("acquire");
            assert_eq!(
                fs::read_to_string(&lock).unwrap(),
                format!("{INDEX_LOCK_HOLD_PREFIX}{}\n", std::process::id())
            );
            let leftovers: Vec<_> = fs::read_dir(&gitdir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("index.lock.grove-"))
                .collect();
            assert!(
                leftovers.is_empty(),
                "staged file left behind: {leftovers:?}"
            );
            assert!(matches!(
                IndexLockHold::acquire(&gitdir),
                Err(GroveError::TrustRefusal(_))
            ));
        }
        assert!(!lock.exists(), "drop must release the hold");

        fs::write(&lock, "").unwrap();
        let err = IndexLockHold::acquire(&gitdir).expect_err("Git-owned lock must be refused");
        assert!(matches!(err, GroveError::TrustRefusal(_)), "got {err}");
        assert_eq!(
            fs::read_to_string(&lock).unwrap(),
            "",
            "Git's lock must stay as it was"
        );
    }

    /// `symbolic-ref` exits 1 for a detached HEAD and 128 on an error, which must not read as detached.
    #[test]
    fn head_is_detached_separates_detached_from_an_inspection_error() {
        let (tmp, repo, head) = committed_repo();
        let git = GitRunner::new();
        let gitdir = repo.join(".git");
        assert!(!head_is_detached(&git, &gitdir).unwrap());
        git_in(&repo, &["checkout", "--detach", &head]);
        assert!(head_is_detached(&git, &gitdir).unwrap());
        // A corrupt config makes git exit 128, which is an inspection error, not a detached HEAD.
        git_in(&repo, &["checkout", "main"]);
        fs::write(gitdir.join("config"), "[core\n").unwrap();
        assert!(head_is_detached(&git, &gitdir).is_err());
        let _ = &tmp;
    }

    /// Marking the PR flag on an existing marker must also refresh a stale `last_unmerged_sha`.
    #[test]
    fn update_start_marker_updates_both_fields_in_one_write() {
        let (_tmp, repo, _a) = committed_repo();
        let git = GitRunner::new();
        let gitdir = repo.join(".git");
        let baseline_oid = git_in(&repo, &["rev-parse", "HEAD"]);
        let baseline = ResolvedBaseline {
            ref_name: "refs/heads/main".to_string(),
            branch_name: "main".to_string(),
            remote_name: None,
            oid: baseline_oid,
        };
        git_in(&repo, &["checkout", "-b", "feat"]);
        fs::write(repo.join("a.txt"), "a\n").unwrap();
        git_in(&repo, &["add", "."]);
        git_in(&repo, &["commit", "-m", "unmerged A"]);
        let unmerged_a = git_in(&repo, &["rev-parse", "HEAD"]);
        update_start_marker(
            &git,
            &gitdir,
            &gitdir,
            &unmerged_a,
            &baseline,
            false,
            false,
            false,
        )
        .unwrap();
        let first: StartMarker = read_json(&gitdir.join("grove-start.json")).unwrap();
        assert!(!first.untrusted_pr);
        assert_eq!(
            first.last_unmerged_sha.as_deref(),
            Some(unmerged_a.as_str())
        );

        fs::write(repo.join("b.txt"), "b\n").unwrap();
        git_in(&repo, &["add", "."]);
        git_in(&repo, &["commit", "-m", "unmerged B"]);
        let unmerged_b = git_in(&repo, &["rev-parse", "HEAD"]);
        update_start_marker(
            &git,
            &gitdir,
            &gitdir,
            &unmerged_b,
            &baseline,
            false,
            true,
            false,
        )
        .unwrap();
        let second: StartMarker = read_json(&gitdir.join("grove-start.json")).unwrap();
        assert!(second.untrusted_pr);
        assert_eq!(
            second.last_unmerged_sha.as_deref(),
            Some(unmerged_b.as_str()),
            "the PR flag write must refresh the stale unmerged sha too"
        );
    }
}
