use crate::config::{
    read_json, write_json_atomic, ActiveInstall, CliOverrides, EffectiveConfig, EnvConfig,
    GroveHome, HydratedMarker, LocalSumEntry, LocalSums, NpmBackupEntry, NpmBackupJournal,
    NpmBackupPhase, PortsConfig, RepoGroveToml, StartMarker, TrustedReceipt, UserConfig,
    STATE_SCHEMA_VERSION,
};
use crate::env_sync::{check_denylist, sync_local_files, DenylistVerdict, EnvSyncParams};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolved_env_source, GitMode,
    GitRunner, ResolvedBaseline,
};
use crate::locks::LockManager;
use crate::ports::{
    allocate_or_get_slot, get_existing_slot_readonly, patch_worktree_env_files,
    validate_ports_config, validate_ports_files_against_env_config, SlotAssignment, SlotRequest,
};
use crate::safe_fs::{validate_rel_path, SafeRoot};
use crate::trust::{evaluate_trust, prompt_tty_trust, FullTrustSource, TrustContext, TrustState};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Pre-trust manifest hashing file-count cap (§6.3).
const MAX_HASH_FILES: usize = 512;

/// Pre-trust manifest hashing total byte cap (32 MiB, §6.3).
const MAX_HASH_BYTES: u64 = 32 * 1024 * 1024;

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
const CLEAN_TREE_PRUNED_NESTED_DIRS: &[&str] = &["vendor/bundle", ".yarn/cache", ".yarn/unplugged"];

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

        let home_dir = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from);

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

// ---------------------------------------------------------------------------
// Platform-Native `started_at_os` & Process-Group Control (§5.2, §6.3)
// ---------------------------------------------------------------------------

/// Queries the platform-native process start identifier for `pid` (§5.2):
/// - macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` formatted as `<pbi_start_tvsec>:<pbi_start_tvusec>`
/// - Linux: `/proc/<pid>/stat` field 22 (`starttime` clock ticks)
///
/// Returns `None` if `pid` does not exist or cannot be inspected.
#[cfg(target_os = "macos")]
pub fn query_process_start_id(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            expected,
        )
    };
    if ret == expected {
        Some(format!(
            "{}:{}",
            info.pbi_start_tvsec, info.pbi_start_tvusec
        ))
    } else {
        None
    }
}

/// Queries the platform-native process start identifier for `pid` (§5.2).
#[cfg(target_os = "linux")]
pub fn query_process_start_id(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(") ")?.1;
    let starttime = after_comm.split_whitespace().nth(19)?;
    if starttime.is_empty() || !starttime.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(starttime.to_string())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn query_process_start_id(_pid: u32) -> Option<String> {
    None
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

/// Sends `SIGTERM` → brief grace → `SIGKILL` to process group `-pgid`, reaping `child`
/// if provided, until all processes in the group exit or the bounded wait expires.
fn terminate_process_group(pgid: u32, mut child: Option<&mut Child>) {
    if pgid <= 1 {
        return;
    }
    let neg_pgid = -(pgid as libc::pid_t);
    let _ = unsafe { libc::kill(neg_pgid, libc::SIGTERM) };

    let grace_end = Instant::now() + PGID_SIGTERM_GRACE;
    while Instant::now() < grace_end {
        if let Some(ref mut ch) = child {
            let _ = ch.try_wait();
        }
        if !pgid_is_alive(pgid) {
            break;
        }
        std::thread::sleep(INSTALL_POLL_INTERVAL);
    }

    if pgid_is_alive(pgid) {
        let _ = unsafe { libc::kill(neg_pgid, libc::SIGKILL) };
        let kill_end = Instant::now() + PGID_SIGKILL_WAIT;
        while Instant::now() < kill_end {
            if let Some(ref mut ch) = child {
                let _ = ch.try_wait();
            }
            if !pgid_is_alive(pgid) {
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
    for edit in detect_flagged_edits(git, wt, &wt_root, clean_filter_aware)? {
        reasons.push(edit);
    }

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
        let lower = name.to_ascii_lowercase();
        if lower == ".git" || lower.starts_with(".grove-") {
            return true;
        }
        if is_dir && CLEAN_TREE_PRUNED_DIRS.contains(&lower.as_str()) {
            return true;
        }
    }
    if !is_dir {
        return false;
    }
    let lower_comps: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_ascii_lowercase))
        .collect();
    for nested in CLEAN_TREE_PRUNED_NESTED_DIRS {
        let parts: Vec<&str> = nested.split('/').collect();
        if lower_comps.len() >= parts.len()
            && lower_comps[lower_comps.len() - parts.len()..]
                .iter()
                .zip(parts.iter())
                .all(|(a, b)| a == b)
        {
            return true;
        }
    }
    false
}

fn is_pm_config_override_path(rel: &Path) -> bool {
    if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if PM_CONFIG_BASENAMES.contains(&lower.as_str()) || lower.starts_with(".yarnrc") {
            return true;
        }
    }

    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_ascii_lowercase))
        .collect();

    if comps.len() >= 2 && comps[comps.len() - 2] == ".bundle" && comps[comps.len() - 1] == "config"
    {
        return true;
    }

    // `.yarn/plugins/*` and `.yarn/releases/*` at root or any subdirectory (case-insensitive for APFS).
    for window in comps.windows(2) {
        if window[0] == ".yarn" && (window[1] == "plugins" || window[1] == "releases") {
            return true;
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
            for raw in out.stdout.split(|&b| b == 0) {
                if !raw.is_empty() {
                    tracked.insert(PathBuf::from(OsStr::from_bytes(raw)));
                }
            }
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
    Ok(sha256_hex(&wt_bytes) == sha256_hex(&src_bytes))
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

    match ecosystem {
        Ecosystem::Js => {
            let Some((pin_major, pin_raw, pin_source)) = detect_js_pin_in_dir(&wt_root, dir_rel)?
            else {
                return Ok(AbiCheck::NoPin);
            };
            let Some(node_bin) = tool_env.resolve("node") else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "node".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: "node binary not found in sanitized PATH".to_string(),
                });
            };
            let output = match probe_runtime_version(
                &node_bin,
                &["--version"],
                &probe_cwd,
                tool_env,
                effective_deadline,
            )? {
                ProbeOutput::Ok(text) => text,
                ProbeOutput::Failed(reason) => {
                    return Ok(AbiCheck::ProbeUnavailable {
                        runtime: "node".to_string(),
                        pinned: pin_raw,
                        pin_source,
                        reason,
                    });
                }
            };
            let Some((det_major, _)) = parse_semver_major_minor(&output) else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "node".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: format!("unable to parse node version from '{}'", output.trim()),
                });
            };
            if det_major == pin_major {
                Ok(AbiCheck::Matched {
                    runtime: "node".to_string(),
                    pinned: pin_raw,
                    detected: output.trim().to_string(),
                })
            } else {
                Ok(AbiCheck::Mismatch {
                    runtime: "node".to_string(),
                    pinned: pin_raw.clone(),
                    detected: output.trim().to_string(),
                    pin_source: pin_source.clone(),
                    hint: format!(
                        "runtime ABI mismatch: {pin_source} pins Node {pin_raw} (major {pin_major}) but resolved `node` is {} (major {det_major}); run `mise trust` or re-run `grove init` from your project shell",
                        output.trim()
                    ),
                })
            }
        }
        Ecosystem::Python => {
            let Some(RuntimePin {
                major: pin_major,
                minor: pin_minor,
                raw: pin_raw,
                source: pin_source,
            }) = detect_python_pin_in_dir(&wt_root, dir_rel)?
            else {
                return Ok(AbiCheck::NoPin);
            };
            let bin = tool_env
                .resolve("python3")
                .or_else(|| tool_env.resolve("python"));
            let Some(py_bin) = bin else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "python".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: "python3/python binary not found in sanitized PATH".to_string(),
                });
            };
            let output = match probe_runtime_version(
                &py_bin,
                &["--version"],
                &probe_cwd,
                tool_env,
                effective_deadline,
            )? {
                ProbeOutput::Ok(text) => text,
                ProbeOutput::Failed(reason) => {
                    return Ok(AbiCheck::ProbeUnavailable {
                        runtime: "python".to_string(),
                        pinned: pin_raw,
                        pin_source,
                        reason,
                    });
                }
            };
            let Some((det_major, det_minor)) = parse_semver_major_minor(&output) else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "python".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: format!("unable to parse python version from '{}'", output.trim()),
                });
            };
            let matched =
                det_major == pin_major && pin_minor.is_none_or(|pm| det_minor == Some(pm));
            if matched {
                Ok(AbiCheck::Matched {
                    runtime: "python".to_string(),
                    pinned: pin_raw,
                    detected: output.trim().to_string(),
                })
            } else {
                Ok(AbiCheck::Mismatch {
                    runtime: "python".to_string(),
                    pinned: pin_raw.clone(),
                    detected: output.trim().to_string(),
                    pin_source: pin_source.clone(),
                    hint: format!(
                        "runtime ABI mismatch: {pin_source} pins Python {pin_raw} but resolved python is {}; run `mise trust` or re-run `grove init` from your project shell",
                        output.trim()
                    ),
                })
            }
        }
        Ecosystem::Ruby => {
            let Some(RuntimePin {
                major: pin_major,
                minor: pin_minor,
                raw: pin_raw,
                source: pin_source,
            }) = detect_ruby_pin_in_dir(&wt_root, dir_rel)?
            else {
                return Ok(AbiCheck::NoPin);
            };
            let Some(ruby_bin) = tool_env.resolve("ruby") else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "ruby".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: "ruby binary not found in sanitized PATH".to_string(),
                });
            };
            let output = match probe_runtime_version(
                &ruby_bin,
                &["-v"],
                &probe_cwd,
                tool_env,
                effective_deadline,
            )? {
                ProbeOutput::Ok(text) => text,
                ProbeOutput::Failed(reason) => {
                    return Ok(AbiCheck::ProbeUnavailable {
                        runtime: "ruby".to_string(),
                        pinned: pin_raw,
                        pin_source,
                        reason,
                    });
                }
            };
            let Some((det_major, det_minor)) = parse_semver_major_minor(&output) else {
                return Ok(AbiCheck::ProbeUnavailable {
                    runtime: "ruby".to_string(),
                    pinned: pin_raw,
                    pin_source,
                    reason: format!("unable to parse ruby version from '{}'", output.trim()),
                });
            };
            let matched =
                det_major == pin_major && pin_minor.is_none_or(|pm| det_minor == Some(pm));
            if matched {
                Ok(AbiCheck::Matched {
                    runtime: "ruby".to_string(),
                    pinned: pin_raw,
                    detected: output.trim().to_string(),
                })
            } else {
                Ok(AbiCheck::Mismatch {
                    runtime: "ruby".to_string(),
                    pinned: pin_raw.clone(),
                    detected: output.trim().to_string(),
                    pin_source: pin_source.clone(),
                    hint: format!(
                        "runtime ABI mismatch: {pin_source} pins Ruby {pin_raw} but resolved ruby is {}; run `mise trust` or re-run `grove init` from your project shell",
                        output.trim()
                    ),
                })
            }
        }
    }
}

enum ProbeOutput {
    Ok(String),
    Failed(String),
}

fn probe_runtime_version(
    bin: &Path,
    args: &[&str],
    cwd: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
) -> Result<ProbeOutput, GroveError> {
    if Instant::now() >= deadline {
        return Ok(ProbeOutput::Failed(
            "runtime version probe timed out before start".to_string(),
        ));
    }

    let log_guard = TempLogFile::create()?;
    let stdout_stdio = log_guard.dup_stdio()?;
    let stderr_stdio = log_guard.dup_stdio()?;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir(cwd)
        .env("PATH", &tool_env.path)
        .env("npm_config_manage_package_manager_versions", "false")
        .env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);

    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return Ok(ProbeOutput::Failed(format!(
                "failed to spawn `{}`: {err}",
                bin.display()
            )));
        }
    };
    let pgid = child.id();

    loop {
        match child.try_wait()? {
            Some(status) => {
                let text = log_guard.read_tail(MAX_INSTALL_LOG_TAIL_BYTES);
                if !status.success() {
                    return Ok(ProbeOutput::Failed(format!(
                        "`{}` exited with {status}",
                        bin.display()
                    )));
                }
                return Ok(ProbeOutput::Ok(text));
            }
            None => {
                if SignalTrapGuard::take_signal().is_some() {
                    terminate_process_group(pgid, Some(&mut child));
                    return Ok(ProbeOutput::Failed(
                        "runtime version probe interrupted by signal".to_string(),
                    ));
                }
                let now = Instant::now();
                if now >= deadline {
                    terminate_process_group(pgid, Some(&mut child));
                    return Ok(ProbeOutput::Failed(
                        "runtime version probe timed out".to_string(),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(INSTALL_POLL_INTERVAL.min(remaining));
            }
        }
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

fn detect_js_pin_in_dir(
    root: &SafeRoot,
    dir_rel: &Path,
) -> Result<Option<(u32, String, String)>, GroveError> {
    for prefix in pin_search_prefixes(dir_rel) {
        for name in [".nvmrc", ".node-version"] {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                let trimmed = text.trim();
                if let Some((major, _)) = parse_strict_pin_version(trimmed) {
                    return Ok(Some((
                        major,
                        trimmed.to_string(),
                        rel.to_string_lossy().into_owned(),
                    )));
                }
            }
        }
        let tv_rel = join_rel(&prefix, ".tool-versions");
        if let Some(text) = read_small_text(root, &tv_rel) {
            if let Some(ver) = extract_tool_versions_value(&text, &["nodejs", "node"]) {
                if let Some((major, _)) = parse_strict_pin_version(&ver) {
                    return Ok(Some((major, ver, tv_rel.to_string_lossy().into_owned())));
                }
            }
        }
        for name in ["mise.toml", ".mise.toml"] {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                if let Some(ver) = extract_mise_tool_value(&text, &["node", "nodejs"]) {
                    if let Some((major, _)) = parse_strict_pin_version(&ver) {
                        return Ok(Some((major, ver, rel.to_string_lossy().into_owned())));
                    }
                }
            }
        }
        let pkg_rel = join_rel(&prefix, "package.json");
        if let Some(text) = read_small_text(root, &pkg_rel) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                if let Some(node_eng) = val
                    .get("engines")
                    .and_then(|e| e.get("node"))
                    .and_then(|n| n.as_str())
                {
                    if let Some(major) = parse_exact_major_engine_spec(node_eng) {
                        return Ok(Some((
                            major,
                            node_eng.trim().to_string(),
                            format!("{}#engines.node", pkg_rel.display()),
                        )));
                    }
                }
            }
        }
    }
    Ok(None)
}

struct RuntimePin {
    major: u32,
    minor: Option<u32>,
    raw: String,
    source: String,
}

fn detect_python_pin_in_dir(
    root: &SafeRoot,
    dir_rel: &Path,
) -> Result<Option<RuntimePin>, GroveError> {
    for prefix in pin_search_prefixes(dir_rel) {
        let pv_rel = join_rel(&prefix, ".python-version");
        if let Some(text) = read_small_text(root, &pv_rel) {
            let trimmed = text.trim();
            if let Some((major, minor)) = parse_strict_pin_version(trimmed) {
                return Ok(Some(RuntimePin {
                    major,
                    minor,
                    raw: trimmed.to_string(),
                    source: pv_rel.to_string_lossy().into_owned(),
                }));
            }
        }
        let tv_rel = join_rel(&prefix, ".tool-versions");
        if let Some(text) = read_small_text(root, &tv_rel) {
            if let Some(ver) = extract_tool_versions_value(&text, &["python"]) {
                if let Some((major, minor)) = parse_strict_pin_version(&ver) {
                    return Ok(Some(RuntimePin {
                        major,
                        minor,
                        raw: ver,
                        source: tv_rel.to_string_lossy().into_owned(),
                    }));
                }
            }
        }
        for name in ["mise.toml", ".mise.toml"] {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                if let Some(ver) = extract_mise_tool_value(&text, &["python"]) {
                    if let Some((major, minor)) = parse_strict_pin_version(&ver) {
                        return Ok(Some(RuntimePin {
                            major,
                            minor,
                            raw: ver,
                            source: rel.to_string_lossy().into_owned(),
                        }));
                    }
                }
            }
        }
    }
    Ok(None)
}

fn detect_ruby_pin_in_dir(
    root: &SafeRoot,
    dir_rel: &Path,
) -> Result<Option<RuntimePin>, GroveError> {
    for prefix in pin_search_prefixes(dir_rel) {
        let rv_rel = join_rel(&prefix, ".ruby-version");
        if let Some(text) = read_small_text(root, &rv_rel) {
            let trimmed = text.trim();
            let cleaned = trimmed.strip_prefix("ruby-").unwrap_or(trimmed);
            if let Some((major, minor)) = parse_strict_pin_version(cleaned) {
                return Ok(Some(RuntimePin {
                    major,
                    minor,
                    raw: trimmed.to_string(),
                    source: rv_rel.to_string_lossy().into_owned(),
                }));
            }
        }
        let tv_rel = join_rel(&prefix, ".tool-versions");
        if let Some(text) = read_small_text(root, &tv_rel) {
            if let Some(ver) = extract_tool_versions_value(&text, &["ruby"]) {
                let cleaned = ver.strip_prefix("ruby-").unwrap_or(&ver);
                if let Some((major, minor)) = parse_strict_pin_version(cleaned) {
                    return Ok(Some(RuntimePin {
                        major,
                        minor,
                        raw: ver,
                        source: tv_rel.to_string_lossy().into_owned(),
                    }));
                }
            }
        }
        for name in ["mise.toml", ".mise.toml"] {
            let rel = join_rel(&prefix, name);
            if let Some(text) = read_small_text(root, &rel) {
                if let Some(ver) = extract_mise_tool_value(&text, &["ruby"]) {
                    let cleaned = ver.strip_prefix("ruby-").unwrap_or(&ver);
                    if let Some((major, minor)) = parse_strict_pin_version(cleaned) {
                        return Ok(Some(RuntimePin {
                            major,
                            minor,
                            raw: ver,
                            source: rel.to_string_lossy().into_owned(),
                        }));
                    }
                }
            }
        }
    }
    Ok(None)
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
    let minor = match parts.next() {
        Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) => m.parse().ok(),
        Some("x") | Some("X") | Some("*") | None => None,
        Some(_) => None,
    };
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

fn detect_ecosystems_in_dirs(
    wt_root: &SafeRoot,
    hydrate_dirs: &[String],
) -> Result<Vec<DetectedEcosystem>, GroveError> {
    let mut out = Vec::new();
    let mut seen_dirs = BTreeSet::new();

    for raw_dir in hydrate_dirs {
        let (dir_key, dir_rel) = normalize_hydrate_dir(raw_dir)?;
        if !seen_dirs.insert(dir_key.clone()) {
            continue;
        }

        // JS detection: strict priority pnpm > bun > yarn > npm (at most ONE per dir).
        let js_pm = if file_exists_regular(wt_root, &join_rel(&dir_rel, "pnpm-lock.yaml")) {
            Some(PackageManager::Pnpm)
        } else if file_exists_regular(wt_root, &join_rel(&dir_rel, "bun.lock"))
            || file_exists_regular(wt_root, &join_rel(&dir_rel, "bun.lockb"))
        {
            Some(PackageManager::Bun)
        } else if file_exists_regular(wt_root, &join_rel(&dir_rel, "yarn.lock")) {
            let flavor = detect_yarn_flavor(wt_root, &dir_rel);
            Some(PackageManager::Yarn(flavor))
        } else if file_exists_regular(wt_root, &join_rel(&dir_rel, "package-lock.json")) {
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
        if file_exists_regular(wt_root, &join_rel(&dir_rel, "uv.lock")) {
            out.push(DetectedEcosystem {
                dir_key: dir_key.clone(),
                dir_rel: dir_rel.clone(),
                ecosystem: Ecosystem::Python,
                pm: PackageManager::Uv,
            });
        }

        // Ruby (`Gemfile.lock`) runs independently.
        if file_exists_regular(wt_root, &join_rel(&dir_rel, "Gemfile.lock")) {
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
    let detected = detect_ecosystems_from_head_blobs(&head_blobs, hydrate_dirs)?;
    let extra_paths: Vec<PathBuf> = head_blobs
        .keys()
        .filter(|p| is_manifest_extra_path(p))
        .cloned()
        .collect();

    let mut ecosystem_hashes = BTreeMap::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for target in &detected {
        let mut hasher = Sha256::new();
        hasher.update(b"grove-eco-v1\0");
        hasher.update(target.key().as_bytes());
        hasher.update(b"\0");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"/");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"\0");

        let files = collect_ecosystem_manifest_paths(target, &extra_paths);

        for rel in files {
            if total_files >= MAX_HASH_FILES || total_bytes >= MAX_HASH_BYTES {
                break;
            }
            let Some(blob_oid) = head_blobs.get(&rel) else {
                continue;
            };
            let remaining = MAX_HASH_BYTES.saturating_sub(total_bytes);
            let Some(raw_bytes) =
                read_head_blob_capped(git, gitdir, worktree_path, blob_oid, remaining)?
            else {
                continue;
            };
            total_files += 1;
            total_bytes = total_bytes.saturating_add(raw_bytes.len() as u64);

            let effective_bytes = if rel.file_name() == Some(OsStr::new(".npmrc")) {
                strip_npmrc_auth_lines(&raw_bytes)
            } else {
                raw_bytes
            };

            hasher.update(rel.as_os_str().as_bytes());
            hasher.update(b"\0");
            hasher.update((effective_bytes.len() as u64).to_le_bytes());
            hasher.update(&effective_bytes);
            hasher.update(b"\0");
        }

        ecosystem_hashes.insert(target.key(), digest_to_hex(hasher.finalize()));
    }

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

fn detect_ecosystems_from_head_blobs(
    head_blobs: &BTreeMap<PathBuf, String>,
    hydrate_dirs: &[String],
) -> Result<Vec<DetectedEcosystem>, GroveError> {
    let mut out = Vec::new();
    let mut seen_dirs = BTreeSet::new();

    for raw_dir in hydrate_dirs {
        let (dir_key, dir_rel) = normalize_hydrate_dir(raw_dir)?;
        if !seen_dirs.insert(dir_key.clone()) {
            continue;
        }

        let js_pm = if head_blobs.contains_key(&join_rel(&dir_rel, "pnpm-lock.yaml")) {
            Some(PackageManager::Pnpm)
        } else if head_blobs.contains_key(&join_rel(&dir_rel, "bun.lock"))
            || head_blobs.contains_key(&join_rel(&dir_rel, "bun.lockb"))
        {
            Some(PackageManager::Bun)
        } else if head_blobs.contains_key(&join_rel(&dir_rel, "yarn.lock")) {
            let flavor = if head_blobs.contains_key(&join_rel(&dir_rel, ".yarnrc.yml"))
                || head_blobs.contains_key(&join_rel(&dir_rel, ".yarnrc.yaml"))
                || head_blobs.contains_key(Path::new(".yarnrc.yml"))
                || head_blobs.contains_key(Path::new(".yarnrc.yaml"))
            {
                YarnFlavor::Berry
            } else {
                YarnFlavor::Classic
            };
            Some(PackageManager::Yarn(flavor))
        } else if head_blobs.contains_key(&join_rel(&dir_rel, "package-lock.json")) {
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
        if head_blobs.contains_key(&join_rel(&dir_rel, "uv.lock")) {
            out.push(DetectedEcosystem {
                dir_key: dir_key.clone(),
                dir_rel: dir_rel.clone(),
                ecosystem: Ecosystem::Python,
                pm: PackageManager::Uv,
            });
        }
        if head_blobs.contains_key(&join_rel(&dir_rel, "Gemfile.lock")) {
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

fn read_head_blob_capped(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    oid: &str,
    max_bytes: u64,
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
            OsStr::new(oid),
        ],
    )?;
    if !size_out.status.success() {
        return Ok(None);
    }
    let Ok(size) = size_out.stdout_lossy().trim().parse::<u64>() else {
        return Ok(None);
    };
    if size > max_bytes {
        return Ok(None);
    }
    let blob_out = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("blob"),
            OsStr::new(oid),
        ],
    )?;
    if blob_out.status.success() && (blob_out.stdout.len() as u64) <= max_bytes {
        Ok(Some(blob_out.stdout))
    } else {
        Ok(None)
    }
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

    let mut ecosystem_hashes = BTreeMap::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for target in &detected {
        let mut hasher = Sha256::new();
        hasher.update(b"grove-eco-v1\0");
        hasher.update(target.key().as_bytes());
        hasher.update(b"\0");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"/");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"\0");

        let files = collect_ecosystem_manifest_paths(target, &tracked_extras);

        for rel in files {
            if total_files >= MAX_HASH_FILES || total_bytes >= MAX_HASH_BYTES {
                break;
            }
            let Ok(Some(meta)) = wt_root.lstat(&rel) else {
                continue;
            };
            if meta.is_dir || meta.is_symlink {
                continue;
            }
            let remaining = MAX_HASH_BYTES.saturating_sub(total_bytes);
            let Ok(raw_bytes) = wt_root.read_capped(&rel, remaining) else {
                continue;
            };
            total_files += 1;
            total_bytes = total_bytes.saturating_add(raw_bytes.len() as u64);

            let effective_bytes = if rel.file_name() == Some(OsStr::new(".npmrc")) {
                strip_npmrc_auth_lines(&raw_bytes)
            } else {
                raw_bytes
            };

            hasher.update(rel.as_os_str().as_bytes());
            hasher.update(b"\0");
            hasher.update((effective_bytes.len() as u64).to_le_bytes());
            hasher.update(&effective_bytes);
            hasher.update(b"\0");
        }

        ecosystem_hashes.insert(target.key(), digest_to_hex(hasher.finalize()));
    }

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

    // 1. Terminate verified surviving installer `-pgid` first.
    let active_path = gitdir.join("grove-active-install.json");
    if fs::symlink_metadata(&active_path).is_ok() {
        if let Ok(active) = read_json::<ActiveInstall>(&active_path) {
            if let Some(actual_start) = query_process_start_id(active.pgid) {
                if actual_start == active.started_at_os {
                    terminate_process_group(active.pgid, None);
                    notes.push(format!(
                        "terminated surviving installer process group {}",
                        active.pgid
                    ));
                }
            }
        }
        let _ = fs::remove_file(&active_path);
    }

    // 2. Recover any interrupted `grove-npm-backup.json` journal.
    let journal_path = gitdir.join("grove-npm-backup.json");
    if fs::symlink_metadata(&journal_path).is_ok() {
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
                remove_backup_dir_if_present(wt_parent, &backup_name)?;
                let _ = fs::remove_file(&journal_path);
                notes.push("cleaned up committed npm backup directory".to_string());
            }
            NpmBackupPhase::BackingUp | NpmBackupPhase::Installing => {
                restore_npm_backup_entries(worktree_path, &backup_dir_path, &journal.entries)?;
                remove_backup_dir_if_present(wt_parent, &backup_name)?;
                let _ = fs::remove_file(&journal_path);
                notes.push(
                    "restored pre-existing node_modules from interrupted npm ci backup".to_string(),
                );
            }
        }
    }

    Ok(notes)
}

struct ActiveNpmBackup {
    journal_path: PathBuf,
    wt_parent: PathBuf,
    backup_dir_path: PathBuf,
    backup_dir_name: OsString,
    journal: NpmBackupJournal,
}

impl ActiveNpmBackup {
    fn create(
        gitdir: &Path,
        worktree_path: &Path,
        dir_rel: &Path,
        recorded_installed_paths: Option<&[String]>,
    ) -> Result<Option<Self>, GroveError> {
        let wt_root = SafeRoot::open(worktree_path)?;
        let existing_dirs =
            discover_existing_node_modules(&wt_root, dir_rel, recorded_installed_paths)?;
        if existing_dirs.is_empty() {
            return Ok(None);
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

        Ok(Some(Self {
            journal_path,
            wt_parent: wt_parent.to_path_buf(),
            backup_dir_path,
            backup_dir_name,
            journal,
        }))
    }

    fn commit(mut self) -> Result<(), GroveError> {
        self.journal.phase = NpmBackupPhase::Committing;
        write_json_atomic(&self.journal_path, &self.journal, 0o600)?;
        remove_backup_dir_if_present(&self.wt_parent, &self.backup_dir_name)?;
        let _ = fs::remove_file(&self.journal_path);
        Ok(())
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

fn discover_existing_node_modules(
    wt_root: &SafeRoot,
    dir_rel: &Path,
    recorded_installed_paths: Option<&[String]>,
) -> Result<Vec<String>, GroveError> {
    let mut found = BTreeSet::new();

    if let Some(recorded) = recorded_installed_paths {
        for raw in recorded {
            let p = Path::new(raw);
            if let Ok(Some(meta)) = wt_root.lstat(p) {
                if meta.is_dir && !meta.is_symlink {
                    found.insert(raw.clone());
                }
            }
        }
    }

    let root_nm = join_rel(dir_rel, "node_modules");
    if let Ok(Some(meta)) = wt_root.lstat(&root_nm) {
        if meta.is_dir && !meta.is_symlink {
            if let Ok(key) = rel_path_key(&root_nm) {
                found.insert(key);
            }
        }
    }

    // Also scan for nested workspace `node_modules` directories (without descending into `node_modules`).
    let walked = wt_root.walk_files_with_kind(&|rel, is_dir| {
        if !is_dir {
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
        // Do not descend *inside* a `node_modules` directory, but allow visiting `node_modules` itself.
        rel.parent().is_some_and(|p| {
            p.components()
                .any(|c| c.as_os_str() == OsStr::new("node_modules"))
        })
    })?;

    for entry in walked {
        if entry.is_dir
            && !entry.is_symlink
            && entry.rel_path.file_name() == Some(OsStr::new("node_modules"))
            && (dir_rel.as_os_str().is_empty() || entry.rel_path.starts_with(dir_rel))
        {
            if let Ok(key) = rel_path_key(&entry.rel_path) {
                found.insert(key);
            }
        }
    }

    Ok(found.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Package Manager Execution (§6.3)
// ---------------------------------------------------------------------------

enum InstallOutcome {
    Success,
    Failed(String),
    TimedOut,
    Interrupted(i32),
}

#[allow(clippy::too_many_arguments)]
fn run_ecosystem_install(
    target: &DetectedEcosystem,
    pm_bin: &Path,
    wt: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    offline_only: bool,
    deadline: Instant,
    recorded_installed_paths: Option<&[String]>,
) -> Result<InstallOutcome, GroveError> {
    let cwd = if target.dir_rel.as_os_str().is_empty() {
        wt.to_path_buf()
    } else {
        wt.join(&target.dir_rel)
    };

    if target.pm == PackageManager::Bundle {
        // Run `BUNDLE_FROZEN=true bundle check` first; skip `bundle install` if already satisfied (§6.3).
        let check_outcome = spawn_pgid_command(
            pm_bin,
            &["check"],
            &[("BUNDLE_FROZEN", "true")],
            &cwd,
            gitdir,
            tool_env,
            deadline,
        )?;
        match check_outcome {
            InstallOutcome::Success => return Ok(InstallOutcome::Success),
            InstallOutcome::TimedOut => return Ok(InstallOutcome::TimedOut),
            InstallOutcome::Interrupted(sig) => return Ok(InstallOutcome::Interrupted(sig)),
            InstallOutcome::Failed(_) => {}
        }
    }

    let npm_backup = if target.pm == PackageManager::Npm {
        ActiveNpmBackup::create(gitdir, wt, &target.dir_rel, recorded_installed_paths)?
    } else {
        None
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
                vec!["ci", "--offline", "--no-audit", "--no-fund"]
            } else {
                vec!["ci", "--prefer-offline", "--no-audit", "--no-fund"]
            };
            (args, Vec::new())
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

    let outcome =
        match spawn_pgid_command(pm_bin, &args, &extra_env, &cwd, gitdir, tool_env, deadline) {
            Ok(outcome) => outcome,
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

    match (&outcome, npm_backup) {
        (InstallOutcome::Success, Some(backup)) => {
            backup.commit()?;
        }
        (
            InstallOutcome::Failed(_) | InstallOutcome::TimedOut | InstallOutcome::Interrupted(_),
            Some(backup),
        ) => {
            backup.restore(wt)?;
        }
        (_, None) => {}
    }

    Ok(outcome)
}

fn spawn_pgid_command(
    bin: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    cwd: &Path,
    gitdir: &Path,
    tool_env: &SanitizedToolEnv,
    deadline: Instant,
) -> Result<InstallOutcome, GroveError> {
    if let Some(sig) = SignalTrapGuard::take_signal() {
        return Ok(InstallOutcome::Interrupted(sig));
    }
    if Instant::now() >= deadline {
        return Ok(InstallOutcome::TimedOut);
    }

    // Redirect child stdout + stderr to a private temp log file so hook stdout stays clean
    // and grandchildren holding descriptors never hang pipe readers (§6.1).
    let log_guard = TempLogFile::create()?;
    let stdout_stdio = log_guard.dup_stdio()?;
    let stderr_stdio = log_guard.dup_stdio()?;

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

    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|err| {
        GroveError::Operational(format!("failed to spawn `{}`: {err}", bin.display()))
    })?;
    let pgid = child.id();
    let started_at_os = query_process_start_id(pgid).unwrap_or_default();

    let active_path = gitdir.join("grove-active-install.json");
    let _ = write_json_atomic(
        &active_path,
        &ActiveInstall {
            version: STATE_SCHEMA_VERSION,
            pgid,
            started_at_os,
        },
        0o600,
    );

    let result = loop {
        match child.try_wait()? {
            Some(status) => {
                if status.success() {
                    break InstallOutcome::Success;
                }
                let tail = log_guard.read_tail(MAX_INSTALL_LOG_TAIL_BYTES);
                let msg = if tail.is_empty() {
                    format!(
                        "`{} {}` exited with {status}",
                        bin.display(),
                        args.join(" ")
                    )
                } else {
                    format!(
                        "`{} {}` exited with {status}: {tail}",
                        bin.display(),
                        args.join(" ")
                    )
                };
                break InstallOutcome::Failed(msg);
            }
            None => {
                if let Some(sig) = SignalTrapGuard::take_signal() {
                    terminate_process_group(pgid, Some(&mut child));
                    break InstallOutcome::Interrupted(sig);
                }
                let now = Instant::now();
                if now >= deadline {
                    terminate_process_group(pgid, Some(&mut child));
                    break InstallOutcome::TimedOut;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(INSTALL_POLL_INTERVAL.min(remaining));
            }
        }
    };

    let _ = fs::remove_file(&active_path);
    Ok(result)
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
) -> Result<Vec<String>, GroveError> {
    match target.ecosystem {
        Ecosystem::Js => {
            let mut paths = discover_existing_node_modules(wt_root, &target.dir_rel, None)?;
            for pnp in [".pnp.cjs", ".pnp.loader.mjs"] {
                let rel = join_rel(&target.dir_rel, pnp);
                if file_exists_regular(wt_root, &rel) {
                    if let Ok(k) = rel_path_key(&rel) {
                        paths.push(k);
                    }
                }
            }
            paths.sort();
            paths.dedup();
            Ok(paths)
        }
        Ecosystem::Python => {
            let venv = join_rel(&target.dir_rel, ".venv");
            if let Ok(Some(meta)) = wt_root.lstat(&venv) {
                if meta.is_dir && !meta.is_symlink {
                    return Ok(vec![rel_path_key(&venv)?]);
                }
            }
            Ok(Vec::new())
        }
        Ecosystem::Ruby => {
            let vendor = join_rel(&target.dir_rel, "vendor/bundle");
            if let Ok(Some(meta)) = wt_root.lstat(&vendor) {
                if meta.is_dir && !meta.is_symlink {
                    return Ok(vec![rel_path_key(&vendor)?]);
                }
            }
            Ok(Vec::new())
        }
    }
}

fn is_ecosystem_up_to_date(
    wt_root: &SafeRoot,
    marker: &HydratedMarker,
    target: &DetectedEcosystem,
    current_hash: &str,
) -> bool {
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
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stderr = io::stderr();
    run_hydrate_with_io(opts, is_tty, &mut stdin_lock, &mut stderr)
}

/// Testable entrypoint for [`run_hydrate`] accepting explicit TTY state and I/O streams
/// for interactive `--trust` confirmation.
pub fn run_hydrate_with_io(
    opts: &HydrateOptions,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<HydrateOutcome, GroveError> {
    let start_time = Instant::now();
    let hook_mode = opts.is_hook_mode();

    let caller_cwd = std::env::current_dir()?;
    let explicit_target = opts.target_path.as_deref().or(opts.global_repo.as_deref());
    let target_dir = match explicit_target {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => caller_cwd.join(p),
        None => caller_cwd,
    };

    // Read-only Gate 0 check first so unenrolled repos never create `$GROVE_HOME` or touch disk!
    let home_ro = GroveHome::resolve_readonly()?;
    let user_config = UserConfig::load_or_default(&home_ro.config_path())?;

    let (repo_id, enrollment, common_dir, gitdir, is_main) =
        match check_gate0_pure_rust(&target_dir, &user_config)? {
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
                    let mut out =
                        HydrateOutcome::pass_through(TrustState::Unenrolled, Some(actual));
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
            let mut out = HydrateOutcome::pass_through(
                TrustState::FullTrust {
                    source: FullTrustSource::BaselineAncestor,
                },
                Some(common_dir),
            );
            out.gitdir = Some(gitdir);
            out.repo_id = Some(repo_id);
            return Ok(out);
        }
    }

    // Fast skip during any in-progress Git operation (§6.3).
    if let Some(op) = detect_in_progress_git_op(&gitdir) {
        let mut out = HydrateOutcome::pass_through(
            TrustState::FullTrust {
                source: FullTrustSource::BaselineAncestor,
            },
            Some(common_dir),
        );
        out.gitdir = Some(gitdir);
        out.repo_id = Some(repo_id);
        out.warnings.push(format!(
            "skipping hydration during in-progress Git operation ({op})"
        ));
        return Ok(out);
    }

    let git = GitRunner::new();
    let mut warnings = Vec::new();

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

    let worktree_path = resolve_worktree_root(&git, &target_dir)?;
    let worktrees = list_worktrees(&git, &common_dir)?;
    let baseline = resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref())?;

    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let bare_primaries =
        bare_primary_worktrees(&worktrees, &baseline, enrollment.env_source.as_deref());
    let is_primary = is_main
        || env_source.as_deref() == Some(worktree_path.as_path())
        || bare_primaries.iter().any(|p| p == &worktree_path);

    let prelim_effective =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());

    let deadline = compute_wall_clock_deadline(start_time, opts, &prelim_effective);

    // Check unborn HEAD (skip cleanly, exit 0 per §6.3).
    let head_oid = match resolve_head_oid_pretrust(&git, &gitdir)? {
        Some(oid) => oid,
        None => {
            let mut out = HydrateOutcome::pass_through(
                TrustState::Unverified {
                    reason: "unborn HEAD".to_string(),
                },
                Some(common_dir),
            );
            out.gitdir = Some(gitdir);
            out.worktree_root = Some(worktree_path);
            out.repo_id = Some(repo_id);
            out.effective_config = Some(prelim_effective);
            out.warnings = warnings;
            out.warnings
                .push("skipping hydration on unborn HEAD".to_string());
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
            target_head_oid: Some(head_oid),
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

        let is_pass_through_skip = matches!(trust_state, TrustState::FullTrust { .. });
        return Ok(HydrateOutcome {
            trust_state,
            slot,
            warnings,
            is_pass_through_skip,
            common_dir: Some(common_dir),
            gitdir: Some(gitdir),
            worktree_root: Some(worktree_path),
            effective_config: Some(effective_config),
            repo_id: Some(repo_id),
            hydrated_ecosystems: Vec::new(),
            skipped_ecosystems: Vec::new(),
            failed_ecosystems: Vec::new(),
            timed_out: false,
        });
    }

    // Linked worktree: initialize writable `$GROVE_HOME` and acquire Rank 2 `worktree.lock` (§5.3).
    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);
    let _wt_lock = match locks.acquire_worktree_path(&gitdir, Some(deadline)) {
        Ok(guard) => guard,
        Err(err) if hook_mode && err.to_string().contains("timed out waiting for lock") => {
            warnings.push(err.to_string());
            return Ok(HydrateOutcome {
                trust_state: TrustState::Unverified {
                    reason: "lock wait timed out".to_string(),
                },
                slot: None,
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(prelim_effective),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: Vec::new(),
                failed_ecosystems: Vec::new(),
                timed_out: true,
            });
        }
        Err(err) => return Err(err),
    };

    // Re-verify `<gitdir>` and worktree identity inside `worktree.lock` (§5.3).
    verify_worktree_identity_locked(&gitdir, &worktree_path)?;

    // Crash recovery runs FIRST inside `worktree.lock`: terminate surviving installer pgid
    // and commit/restore any interrupted `npm ci` backup (§6.3).
    let recovery_notes = recover_crashed_install(&gitdir, &worktree_path)?;
    warnings.extend(recovery_notes);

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

    // Interactive TTY `--trust` confirmation & `grove-trusted.json` receipt writing (§6.4).
    let mut reanchored_start_on_trust = false;
    if opts.trust {
        let confirmed = prompt_tty_trust(&trust_state, is_tty, input, output)?;
        if !confirmed {
            return Err(GroveError::TrustRefusal(
                "trust confirmation declined".to_string(),
            ));
        }
        if !matches!(trust_state, TrustState::FullTrust { .. }) {
            let hashes = hashes_res?;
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
            write_json_atomic(&gitdir.join("grove-trusted.json"), &receipt, 0o600)?;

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
        TrustState::UntrustedPr { .. } => {
            // NEVER run Engine 2 or Engine 1; ONLY secret-free Engine 3 port allocation + `.env*` patching.
            let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
            patch_worktree_env_files(
                &git,
                &worktree_path,
                &gitdir,
                &assignment,
                &effective_config.env,
            )?;
            warnings.push("untrusted PR checkout; skipping secrets and auto-install".to_string());
            return Ok(HydrateOutcome {
                trust_state,
                slot: Some(assignment),
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(effective_config),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: Vec::new(),
                failed_ecosystems: Vec::new(),
                timed_out: false,
            });
        }
        TrustState::Unverified { .. } => {
            // NEVER run Engine 2 or Engine 1; ONLY secret-free Engine 3 port allocation + `.env*` patching.
            let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
            patch_worktree_env_files(
                &git,
                &worktree_path,
                &gitdir,
                &assignment,
                &effective_config.env,
            )?;
            warnings.push("unverified checkout; skipping secrets and auto-install".to_string());
            return Ok(HydrateOutcome {
                trust_state,
                slot: Some(assignment),
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(effective_config),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: Vec::new(),
                failed_ecosystems: Vec::new(),
                timed_out: false,
            });
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            // Allocate/preserve slot without touching existing `.env*` secrets or running Engine 2/1 (§6.4).
            let assignment = allocate_or_get_slot(&home, &locks, &slot_req)?;
            warnings.push(format!(
                "BLOCKED_TRUST_DOWNGRADE ({reason}): existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree"
            ));
            return Ok(HydrateOutcome {
                trust_state,
                slot: Some(assignment),
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(effective_config),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: Vec::new(),
                failed_ecosystems: Vec::new(),
                timed_out: false,
            });
        }
        TrustState::Unenrolled => {
            return Ok(HydrateOutcome::pass_through(trust_state, Some(common_dir)));
        }
        TrustState::FullTrust { .. } => {}
    }

    // -----------------------------------------------------------------------
    // FULL TRUST: Engine 2 -> Engine 3 -> Clean-Tree Guard -> Engine 1
    // -----------------------------------------------------------------------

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

    let wt_root = SafeRoot::open(&worktree_path)?;
    let detected = detect_ecosystems_in_dirs(&wt_root, &effective_config.hydrate.dirs)?;
    let current_hashes = compute_worktree_hashes(
        &git,
        &gitdir,
        &worktree_path,
        &effective_config.hydrate.dirs,
    )?;
    let current_ports_hash = compute_ports_config_hash(&effective_config.ports);

    let marker_path = gitdir.join("grove-hydrated.json");
    let existing_marker = load_optional_hydrated_marker(&marker_path)?;

    // Existing branch switch in `--git-post-checkout` when deps already exist:
    // refresh `.env`/ports only unless `hydrate.on_switch = true` (§6.3).
    if let Some((ref prev, _, _)) = opts.git_post_checkout {
        let is_existing_switch = !prev.is_empty() && !prev.bytes().all(|b| b == b'0');
        if is_existing_switch
            && !effective_config.hydrate.on_switch
            && existing_marker
                .as_ref()
                .is_some_and(|m| !m.ecosystem_hashes.is_empty())
        {
            if let Some(mut marker) = existing_marker {
                let lockfile_changed = detected.iter().any(|t| {
                    let key = t.key();
                    current_hashes.ecosystem_hashes.get(&key) != marker.ecosystem_hashes.get(&key)
                });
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
            return Ok(HydrateOutcome {
                trust_state,
                slot: Some(assignment),
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(effective_config),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: Vec::new(),
                failed_ecosystems: Vec::new(),
                timed_out: false,
            });
        }
    }

    // Identify stale ecosystems (stat-only check for JS/Python).
    let stale_targets: Vec<&DetectedEcosystem> = detected
        .iter()
        .filter(|target| {
            let key = target.key();
            let Some(cur_hash) = current_hashes.ecosystem_hashes.get(&key) else {
                return false;
            };
            match existing_marker.as_ref() {
                Some(marker) => !is_ecosystem_up_to_date(&wt_root, marker, target, cur_hash),
                None => true,
            }
        })
        .collect();

    if stale_targets.is_empty() {
        if let Some(mut marker) = existing_marker {
            if marker.ports_config_hash != current_ports_hash {
                marker.ports_config_hash = current_ports_hash;
                write_json_atomic(&marker_path, &marker, 0o600)?;
            }
        }
        return Ok(HydrateOutcome {
            trust_state,
            slot: Some(assignment),
            warnings,
            is_pass_through_skip: false,
            common_dir: Some(common_dir),
            gitdir: Some(gitdir),
            worktree_root: Some(worktree_path),
            effective_config: Some(effective_config),
            repo_id: Some(repo_id),
            hydrated_ecosystems: Vec::new(),
            skipped_ecosystems: Vec::new(),
            failed_ecosystems: Vec::new(),
            timed_out: false,
        });
    }

    // Clean-Tree Execution Guard (overridden only by manual `--allow-dirty` on FullTrust, §6.3).
    if !opts.allow_dirty {
        let sums = load_optional_sums(&gitdir.join("grove-local-sums.json"))?;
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
            let skipped = stale_targets.iter().map(|t| t.key()).collect();
            return Ok(HydrateOutcome {
                trust_state,
                slot: Some(assignment),
                warnings,
                is_pass_through_skip: false,
                common_dir: Some(common_dir),
                gitdir: Some(gitdir),
                worktree_root: Some(worktree_path),
                effective_config: Some(effective_config),
                repo_id: Some(repo_id),
                hydrated_ecosystems: Vec::new(),
                skipped_ecosystems: skipped,
                failed_ecosystems: Vec::new(),
                timed_out: false,
            });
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
    let tool_env = SanitizedToolEnv::build(
        std::env::var_os("PATH").as_deref(),
        &repo_roots,
        &enrollment.fallback_bin_dirs,
    );

    // Trap SIGTERM/SIGINT while running probes & installers so `-pgid` and `npm_backup`
    // are torn down & restored cleanly before releasing `worktree.lock` (§6.1).
    let _signal_guard = SignalTrapGuard::install();

    // Run post-trust runtime-pin ABI checks (scoped only to stale ecosystems) and install incrementally.
    let mut marker = existing_marker.unwrap_or_default();
    let mut abi_cache: HashMap<(String, Ecosystem), AbiCheck> = HashMap::new();
    let mut hydrated_ecosystems = Vec::new();
    let mut skipped_ecosystems = Vec::new();
    let mut failed_ecosystems = Vec::new();
    let mut timed_out = false;

    for target in stale_targets {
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
            abi_cache.insert(cache_key, res.clone());
            res
        };

        if let AbiCheck::Mismatch { hint, .. } = abi {
            warnings.push(hint);
            skipped_ecosystems.push(key);
            continue;
        }

        let Some(pm_bin) = tool_env.resolve(target.pm.binary_name()) else {
            warnings.push(format!(
                "package manager `{}` not found in sanitized PATH; skipping {key}",
                target.pm.binary_name()
            ));
            skipped_ecosystems.push(key);
            continue;
        };

        let recorded_paths = marker.installed_paths.get(&key).map(Vec::as_slice);
        let install_res = run_ecosystem_install(
            target,
            &pm_bin,
            &worktree_path,
            &gitdir,
            &tool_env,
            effective_config.hydrate.offline_only,
            deadline,
            recorded_paths,
        )?;

        match install_res {
            InstallOutcome::Success => {
                let installed_paths = scan_installed_paths(&wt_root, target)?;
                if let Some(hash) = current_hashes.ecosystem_hashes.get(&key) {
                    marker.ecosystem_hashes.insert(key.clone(), hash.clone());
                }
                marker.installed_paths.insert(key.clone(), installed_paths);
                marker.ports_config_hash = current_ports_hash.clone();
                write_json_atomic(&marker_path, &marker, 0o600)?;
                hydrated_ecosystems.push(key);
            }
            InstallOutcome::TimedOut => {
                timed_out = true;
                warnings.push(format!(
                    "dependency install for {key} ({}) timed out and was terminated",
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
        }
    }

    Ok(HydrateOutcome {
        trust_state,
        slot: Some(assignment),
        warnings,
        is_pass_through_skip: false,
        common_dir: Some(common_dir),
        gitdir: Some(gitdir),
        worktree_root: Some(worktree_path),
        effective_config: Some(effective_config),
        repo_id: Some(repo_id),
        hydrated_ecosystems,
        skipped_ecosystems,
        failed_ecosystems,
        timed_out,
    })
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

fn detect_in_progress_git_op(gitdir: &Path) -> Option<&'static str> {
    IN_PROGRESS_GIT_OPS
        .iter()
        .copied()
        .find(|marker| fs::symlink_metadata(gitdir.join(marker)).is_ok())
}

fn resolve_worktree_root(git: &GitRunner, target_dir: &Path) -> Result<PathBuf, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--show-toplevel"),
        ],
    )?;
    if out.status.success() {
        let raw = out.stdout_lossy();
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            return Ok(canonicalize_best_effort(Path::new(trimmed)));
        }
    }
    Ok(canonicalize_best_effort(target_dir))
}

fn resolve_head_oid_pretrust(git: &GitRunner, gitdir: &Path) -> Result<Option<String>, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new("HEAD^{commit}"),
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let s = out.stdout_lossy().trim().to_string();
    Ok((!s.is_empty()).then_some(s))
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

fn update_start_marker(
    git: &GitRunner,
    common_dir: &Path,
    gitdir: &Path,
    head_oid: &str,
    baseline: &ResolvedBaseline,
    is_full_trust: bool,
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
    let existing = match fs::symlink_metadata(&path) {
        Ok(_) => Some(read_json::<StartMarker>(&path)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };

    let updated = match existing {
        Some(mut marker) if !force_reanchor && marker.branch == current_branch => {
            if !head_on_baseline {
                marker.last_unmerged_sha = Some(head_oid.to_string());
            }
            marker
        }
        _ => StartMarker {
            version: STATE_SCHEMA_VERSION,
            branch: current_branch,
            start_sha: head_oid.to_string(),
            start_trusted: is_full_trust,
            last_unmerged_sha: (!head_on_baseline).then(|| head_oid.to_string()),
        },
    };

    write_json_atomic(&path, &updated, 0o600)
}

fn is_ancestor_pretrust(
    git: &GitRunner,
    common_dir: &Path,
    candidate: &str,
    ancestor_of: &str,
) -> Result<bool, GroveError> {
    if candidate == ancestor_of {
        return Ok(true);
    }
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new("--is-ancestor"),
            OsStr::new(candidate),
            OsStr::new(ancestor_of),
        ],
    )?;
    Ok(out.status.success())
}

fn load_tracked_grove_toml(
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
    let mut sums = load_optional_sums(&sums_path)?.unwrap_or_default();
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

fn load_optional_hydrated_marker(path: &Path) -> Result<Option<HydratedMarker>, GroveError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_json::<HydratedMarker>(path).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn load_optional_sums(path: &Path) -> Result<Option<LocalSums>, GroveError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_json::<LocalSums>(path).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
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

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn trim_line_endings(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b'\n' || last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn sha256_hex(bytes: &[u8]) -> String {
    digest_to_hex(Sha256::digest(bytes))
}

fn digest_to_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}
