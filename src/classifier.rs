use crate::config::{read_json_optional, CleanupConfig, LocalSums, BUILTIN_DISPOSABLE_PATHS};
use crate::env_sync::{
    is_dotenv_file, is_sync_candidate, load_worktreeinclude_readonly, normalized_sha256_hex,
};
use crate::exit::GroveError;
use crate::git::{
    canonicalize_best_effort, resolve_head_oid_pretrust_in_wt, GitMode, GitRunner, WorktreeInfo,
};
use crate::safe_fs::{validate_rel_path, SafeFileType, SafeRoot};
use crate::sha256_hex;
use globset::{GlobBuilder, GlobMatcher};
use ignore::gitignore::Gitignore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{DirBuilder, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_OBJ_SEQ: AtomicU64 = AtomicU64::new(0);

/// Private `0700` temporary directory under `$TMPDIR` cleaned up on `Drop`.
pub(crate) struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    pub(crate) fn new(prefix: &str) -> Result<Self, GroveError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_OBJ_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{seq}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(GroveError::Operational(
            "failed to create unique private temporary directory after 64 attempts".into(),
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Maximum size of a file read for Bucket 2 / Bucket 3 normalized SHA-256 comparison (16 MiB).
const MAX_CLASSIFY_COMPARE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size of `<gitdir>/grove-origin` read during harness origin discovery.
const MAX_ORIGIN_FILE_BYTES: u64 = 64;

/// Maximum cumulative `.gitattributes` snapshot size materialized from `HEAD` (16 MiB).
const MAX_ATTR_SNAPSHOT_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum header line length parsed from `git cat-file --batch` / `--batch-check`.
const MAX_CAT_FILE_HEADER_BYTES: usize = 1024;

/// Maximum size of `<common_dir>/config` or `<gitdir>/config.worktree` copied into an isolated filter gitdir.
const MAX_GIT_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum cumulative `HEAD` blob size materialized into an ephemeral `--dry-run` scratch worktree (64 MiB).
const MAX_DRY_RUN_SCRATCH_WT_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum tree entries materialized into an ephemeral `--dry-run` scratch worktree.
const MAX_DRY_RUN_SCRATCH_WT_FILES: usize = 50_000;

/// Git `convert.c` conversion attributes pinned inside `<tmp_gitdir>/info/attributes`.
const CONVERSION_ATTRS: &[&str] = &[
    "filter",
    "text",
    "eol",
    "crlf",
    "ident",
    "working-tree-encoding",
    "binary",
];

/// Maximum stdout bytes captured from `git hash-object` OID output.
const MAX_GIT_OID_STDOUT_BYTES: usize = 1024;

/// Maximum stderr bytes captured from streaming Git child processes.
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;

/// Chunk size for streaming file/pipe comparisons.
const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Built-in package store directory names whose inner files skip protected-leaf checks
/// (only top-level `.git` and registered worktree checks apply, per §4.5).
const PACKAGE_STORE_NAMES: &[&str] = &["node_modules", ".venv", "venv", ".yarn"];

/// Built-in multi-segment package store paths relative to repo or monorepo subpackage roots.
const PACKAGE_STORE_NESTED_SUFFIXES: &[&str] = &["vendor/bundle", ".yarn/cache", ".yarn/unplugged"];

/// Built-in multi-segment disposable paths that may also appear under monorepo subpackages.
const MONOREPO_NESTED_DISPOSABLE_SUFFIXES: &[&str] = &[
    "vendor/bundle",
    ".yarn/cache",
    ".yarn/unplugged",
    ".yarn/install-state.gz",
    ".husky/_",
];

/// Harness / creation origin of a registered Git worktree (§6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HarnessOrigin {
    Grove,
    T3,
    Claude,
    Codex,
    Fathom,
    Manual,
}

impl HarnessOrigin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Grove => "grove",
            Self::T3 => "t3",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Fathom => "fathom",
            Self::Manual => "manual",
        }
    }
}

impl fmt::Display for HarnessOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classification bucket for gitignored entries (§4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoredBucket {
    Disposable,
    UneditedCopy,
    AutoArchivable,
    UnknownOrModified,
}

/// Kind of non-regular POSIX special file discovered in Bucket 4 (§4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpecialFileKind {
    Fifo,
    Socket,
    Device,
}

/// Complete deterministic classification of every gitignored entry in a worktree (§4.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassifiedIgnored {
    pub disposable: Vec<PathBuf>,
    pub unedited_copies: Vec<PathBuf>,
    pub auto_archivable: Vec<PathBuf>,
    pub unknown_or_modified_files: Vec<PathBuf>,
    pub unknown_or_modified_symlinks: Vec<(PathBuf, PathBuf)>,
    pub special_files: Vec<(PathBuf, SpecialFileKind)>,
    pub nested_git_repos: Vec<PathBuf>,
    pub non_utf8_paths: Vec<PathBuf>,
}

/// Read-only report of modified `assume-unchanged` (`h`), modified sparse-safe
/// `skip-worktree` (`S`), and lossy clean-filter working-tree files (§6.6 Guard 4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlaggedEditsReport {
    pub assume_unchanged_modified: Vec<PathBuf>,
    pub skip_worktree_modified: Vec<PathBuf>,
    pub lossy_clean_filter_paths: Vec<PathBuf>,
}

impl FlaggedEditsReport {
    pub fn is_empty(&self) -> bool {
        self.assume_unchanged_modified.is_empty()
            && self.skip_worktree_modified.is_empty()
            && self.lossy_clean_filter_paths.is_empty()
    }
}

/// Classifies a registered worktree's harness origin deterministically (§6.6):
/// 1. `grove`: `<gitdir>/grove-origin` contains `"grove"`
/// 2. `t3`: canonical path under `~/.t3/worktrees/` or `$T3_WORKTREES_DIR`
/// 3. `claude`: canonical path contains `/.claude/worktrees/`
/// 4. `codex`: canonical path under `~/.codex/worktrees/`
/// 5. `fathom`: canonical path contains `/.fathom/`
/// 6. `manual`: everything else
pub fn classify_harness_origin(
    wt: &WorktreeInfo,
    home_dir: Option<&Path>,
    t3_worktrees_dir: Option<&Path>,
) -> HarnessOrigin {
    if has_grove_origin_marker(&wt.gitdir) {
        return HarnessOrigin::Grove;
    }

    let wt_canon = canonicalize_best_effort(&wt.path);

    if let Some(t3_dir) = t3_worktrees_dir {
        if is_strictly_under(&wt_canon, t3_dir) || is_strictly_under(&wt.path, t3_dir) {
            return HarnessOrigin::T3;
        }
    }
    if let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) {
        let default_t3 = home.join(".t3").join("worktrees");
        if is_strictly_under(&wt_canon, &default_t3) || is_strictly_under(&wt.path, &default_t3) {
            return HarnessOrigin::T3;
        }
    }

    if path_contains_components(&wt_canon, &[".claude", "worktrees"])
        || path_contains_components(&wt.path, &[".claude", "worktrees"])
    {
        return HarnessOrigin::Claude;
    }

    if let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) {
        let codex_dir = home.join(".codex").join("worktrees");
        if is_strictly_under(&wt_canon, &codex_dir) || is_strictly_under(&wt.path, &codex_dir) {
            return HarnessOrigin::Codex;
        }
    }

    if path_contains_components(&wt_canon, &[".fathom"])
        || path_contains_components(&wt.path, &[".fathom"])
    {
        return HarnessOrigin::Fathom;
    }

    HarnessOrigin::Manual
}

/// Returns `true` when `branch` matches any glob in `protected_globs` (§6.6).
pub fn is_protected_branch(branch: Option<&str>, protected_globs: &[String]) -> bool {
    let Some(raw) = branch else {
        return false;
    };
    let short = raw.strip_prefix("refs/heads/").unwrap_or(raw);
    for pat in protected_globs {
        let trimmed = pat.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == short {
            return true;
        }
        if let Ok(glob) = GlobBuilder::new(trimmed).literal_separator(false).build() {
            if glob.compile_matcher().is_match(short) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `wt` is a protected worktree that must NEVER be removed by
/// `grove sync` or `grove rm` (§6.6):
/// - bare repository entry itself
/// - non-bare main checkout (`all_worktrees[0]`)
/// - validated `resolved_env_source()` checkout
/// - bare repo's default-branch / `env_source` primary checkout (`bare_primaries`)
pub fn is_protected_worktree(
    wt: &WorktreeInfo,
    all_worktrees: &[WorktreeInfo],
    env_source: Option<&Path>,
    bare_primaries: &[PathBuf],
) -> bool {
    if wt.is_bare {
        return true;
    }

    let wt_canon = canonicalize_best_effort(&wt.path);

    if let Some(first) = all_worktrees.first() {
        if !first.is_bare && same_canonical_path(&wt_canon, &first.path) {
            return true;
        }
    }

    if let Some(src) = env_source {
        if same_canonical_path(&wt_canon, src) {
            return true;
        }
    }

    bare_primaries
        .iter()
        .any(|primary| same_canonical_path(&wt_canon, primary))
}

/// Classifies all gitignored entries in `worktree_path` into Buckets 1–4 (§4.5).
///
/// Strictly read-only (`GitMode::ReadOnly`, explicit `--git-dir` + `--work-tree`,
/// forcing `-c status.showUntrackedFiles=all`) so it works identically on live
/// worktrees, quarantined directories, and read-only sandboxes.
pub fn classify_ignored_files(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    env_source: Option<&Path>,
    cleanup: &CleanupConfig,
    registered_worktree_paths: &[PathBuf],
) -> Result<ClassifiedIgnored, GroveError> {
    let wt_canon = canonicalize_best_effort(worktree_path);
    let gitdir_canon = canonicalize_best_effort(gitdir);
    let wt_root = SafeRoot::open(&wt_canon)?;

    let env_source_canon = env_source
        .map(canonicalize_best_effort)
        .filter(|src| *src != wt_canon);
    let env_source_root = env_source_canon
        .as_deref()
        .and_then(|src| SafeRoot::open(src).ok());

    let local_sums = read_json_optional::<LocalSums>(&gitdir_canon.join("grove-local-sums.json"))?
        .unwrap_or_default();
    let worktreeinclude = load_worktreeinclude_readonly(
        git,
        &gitdir_canon,
        env_source_root.as_ref(),
        env_source_canon.as_deref(),
    )?;

    let nested_registered = collect_nested_registered_rels(&wt_canon, registered_worktree_paths);

    let disposable_matcher = DisposableMatcher::new(&cleanup.disposable_paths);
    let archive_matcher = PathPatternMatcher::new(&cleanup.archive_on_sync);
    let ignore_protected_matcher = PathPatternMatcher::new(&cleanup.ignore_protected_leaves);

    let status_out = git.run_checked(
        GitMode::PreTrust,
        &wt_canon,
        &[
            OsStr::new("--git-dir"),
            gitdir_canon.as_os_str(),
            OsStr::new("--work-tree"),
            wt_canon.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("status"),
            OsStr::new("--porcelain=v1"),
            OsStr::new("-z"),
            OsStr::new("--untracked-files=all"),
            OsStr::new("--ignored=matching"),
            OsStr::new("--ignore-submodules=all"),
        ],
    )?;

    let ignored_entries = parse_porcelain_v1_ignored(&status_out.stdout);

    let mut ctx = ClassifyContext {
        wt_root: &wt_root,
        env_source_root: env_source_root.as_ref(),
        local_sums: &local_sums,
        worktreeinclude: worktreeinclude.as_ref(),
        empty_sha256: sha256_hex(b""),
        nested_registered: &nested_registered,
        disposable_matcher: &disposable_matcher,
        archive_matcher: &archive_matcher,
        ignore_protected_matcher: &ignore_protected_matcher,
        out: ClassifiedIgnored::default(),
    };

    let mut handled_dirs = HashSet::new();

    for raw_rel in ignored_entries {
        let Ok(comps) = validate_rel_path(&raw_rel) else {
            ctx.out.non_utf8_paths.push(raw_rel);
            continue;
        };
        if comps.is_empty() {
            continue;
        }
        let mut rel = PathBuf::new();
        for c in comps {
            rel.push(c);
        }

        let Some((entry, file_type)) = ctx.wt_root.lstat_kind(&rel)? else {
            continue;
        };

        match file_type {
            SafeFileType::Dir => {
                handled_dirs.insert(rel.clone());
                ctx.classify_dir(&rel)?;
            }
            SafeFileType::Regular => ctx.classify_regular_file(&rel, entry.size)?,
            SafeFileType::Symlink => {
                if has_package_store_ancestor(&rel) && ctx.disposable_matcher.matches(&rel) {
                    ctx.out.disposable.push(rel);
                } else {
                    ctx.record_symlink(&rel)?;
                }
            }
            SafeFileType::Fifo => ctx.record_special(&rel, SpecialFileKind::Fifo),
            SafeFileType::Socket => ctx.record_special(&rel, SpecialFileKind::Socket),
            SafeFileType::Device | SafeFileType::Other => {
                ctx.record_special(&rel, SpecialFileKind::Device)
            }
        }
    }

    // `git status` silently omits POSIX special files (FIFOs, Unix sockets, devices) outside
    // collapsed ignored directories. Scan remaining non-disposable, non-`.git` directories
    // via `SafeRoot` (without ever opening special files) so none can escape detection.
    let extra_specials =
        wt_root.walk_subtree_with_kind(Path::new("."), |child, kind| match kind {
            SafeFileType::Dir => {
                if child.file_name() == Some(OsStr::new(".git"))
                    || handled_dirs.contains(child)
                    || disposable_matcher.matches(child)
                {
                    return Ok(true);
                }
                is_nested_git_or_registered_wt_raw(&wt_root, child, &nested_registered)
            }
            SafeFileType::Regular | SafeFileType::Symlink => Ok(true),
            SafeFileType::Fifo
            | SafeFileType::Socket
            | SafeFileType::Device
            | SafeFileType::Other => Ok(false),
        })?;

    for (entry, kind) in extra_specials {
        if disposable_matcher.matches(&entry.rel_path) {
            continue;
        }
        match kind {
            SafeFileType::Fifo => ctx.record_special(&entry.rel_path, SpecialFileKind::Fifo),
            SafeFileType::Socket => ctx.record_special(&entry.rel_path, SpecialFileKind::Socket),
            SafeFileType::Device | SafeFileType::Other => {
                ctx.record_special(&entry.rel_path, SpecialFileKind::Device)
            }
            SafeFileType::Dir | SafeFileType::Regular | SafeFileType::Symlink => {}
        }
    }

    ctx.out.finalize();
    Ok(ctx.out)
}

/// Detects modified `assume-unchanged` (`h`), modified sparse-safe `skip-worktree` (`S`),
/// and (when `clean_filter_aware` is `true` and `.gitattributes` is unmodified) lossy non-LFS
/// clean-filter working-tree files (§6.6 Guard 4).
///
/// Delegates to [`detect_flagged_edits_with_trust`] with `clean_filter_aware = false` (pre-trust
/// safe default: runs `GitMode::PreTrust` and `--no-filters`).
pub fn detect_flagged_edits(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<FlaggedEditsReport, GroveError> {
    detect_flagged_edits_with_trust(git, gitdir, worktree_path, false)
}

/// Trust-aware variant of [`detect_flagged_edits`] (§6.6 Guard 4).
///
/// - When `clean_filter_aware == false` (nested repos, `UntrustedPr`, `Unverified`, etc.), runs
///   strictly with `GitMode::PreTrust` and NEVER invokes `hash-object --filters` or
///   `cat-file --filters`.
/// - Even when `clean_filter_aware == true` (verified `FullTrust` outer checkout), verifies
///   `.gitattributes` is completely unmodified before invoking filtered commands.
pub fn detect_flagged_edits_with_trust(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    clean_filter_aware: bool,
) -> Result<FlaggedEditsReport, GroveError> {
    detect_flagged_edits_inner(git, gitdir, worktree_path, clean_filter_aware, false)
}

/// Dry-run variant of [`detect_flagged_edits_with_trust`] (§6.6 Guard 4).
///
/// Evaluates clean/smudge filters inside an ephemeral `HEAD` scratch worktree when needed so
/// zero writes ever land in `worktree_path`, while returning the same Guard 4 classification as
/// a real run.
pub fn detect_flagged_edits_with_trust_for_dry_run(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    clean_filter_aware: bool,
) -> Result<FlaggedEditsReport, GroveError> {
    detect_flagged_edits_inner(git, gitdir, worktree_path, clean_filter_aware, true)
}

fn detect_flagged_edits_inner(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    clean_filter_aware: bool,
    dry_run: bool,
) -> Result<FlaggedEditsReport, GroveError> {
    let wt_canon = canonicalize_best_effort(worktree_path);
    let gitdir_canon = canonicalize_best_effort(gitdir);
    let wt_root = SafeRoot::open(&wt_canon)?;

    let ls_out = git.run_checked(
        GitMode::PreTrust,
        &wt_canon,
        &[
            OsStr::new("--git-dir"),
            gitdir_canon.as_os_str(),
            OsStr::new("--work-tree"),
            wt_canon.as_os_str(),
            OsStr::new("ls-files"),
            OsStr::new("-v"),
            OsStr::new("-s"),
            OsStr::new("-z"),
        ],
    )?;

    let entries = parse_ls_files_vs_z(&ls_out.stdout);
    if entries.is_empty() {
        return Ok(FlaggedEditsReport::default());
    }

    let filemode_enabled = query_core_filemode(git, &gitdir_canon, &wt_canon)?;

    let mut attr_view = if clean_filter_aware {
        prepare_verified_attr_view(git, &gitdir_canon, &wt_canon, &wt_root, &entries)?
    } else {
        None
    };

    let mut filtered_paths = if let Some(ref view) = attr_view {
        let non_lfs_clean_drivers = query_non_lfs_clean_drivers(git, &gitdir_canon, &wt_canon)?;
        if non_lfs_clean_drivers.is_empty() {
            HashSet::new()
        } else {
            query_paths_with_clean_filter(
                git,
                &gitdir_canon,
                view,
                &entries,
                &non_lfs_clean_drivers,
            )?
        }
    } else {
        HashSet::new()
    };

    let mut candidate_paths = Vec::new();
    if attr_view.is_some() {
        let mut seen_candidates = HashSet::new();
        for idx_entry in &entries {
            if idx_entry.mode == "160000" || idx_entry.stage != 0 {
                continue;
            }
            let flagged = idx_entry.tag == b'h'
                || matches!(idx_entry.tag, b'S' | b's')
                || filtered_paths.contains(&idx_entry.rel_path);
            if flagged
                && !is_gitattributes_path(&idx_entry.rel_path)
                && seen_candidates.insert(idx_entry.rel_path.clone())
            {
                candidate_paths.push(idx_entry.rel_path.clone());
            }
        }
    }

    let mut filter_ctx: Option<IsolatedFilterContext> = None;
    let mut filter_ctx_attempted = false;
    let mut report = FlaggedEditsReport::default();

    for idx_entry in entries {
        // Skip submodule gitlinks (handled separately by Guard 6) and non-stage-0 conflict entries.
        if idx_entry.mode == "160000" || idx_entry.stage != 0 {
            continue;
        }

        let is_assume_unchanged = idx_entry.tag == b'h';
        let is_skip_worktree = matches!(idx_entry.tag, b'S' | b's');
        let has_non_lfs_clean = filtered_paths.contains(&idx_entry.rel_path);

        if !is_assume_unchanged && !is_skip_worktree && !has_non_lfs_clean {
            continue;
        }

        let rel = &idx_entry.rel_path;
        let Some((disk_entry, file_type)) = wt_root.lstat_kind(rel)? else {
            // Absent on disk: `h` (assume-unchanged) is modified/deleted,
            // while `S` (skip-worktree) is sparse-safe!
            if is_assume_unchanged {
                report.assume_unchanged_modified.push(rel.clone());
            }
            continue;
        };

        let mut modified = false;

        match file_type {
            SafeFileType::Symlink => {
                if idx_entry.mode != "120000" {
                    modified = true;
                } else {
                    let target = wt_root.read_symlink(rel)?;
                    let disk_oid = hash_object_raw_bytes(
                        git,
                        &gitdir_canon,
                        &wt_canon,
                        target.as_os_str().as_bytes(),
                    )?;
                    if disk_oid != idx_entry.oid {
                        modified = true;
                    }
                }
            }
            SafeFileType::Regular => {
                if idx_entry.mode != "100644" && idx_entry.mode != "100755" {
                    modified = true;
                } else {
                    if filemode_enabled {
                        // Git tracks ONLY the owner-executable bit (`0o100`).
                        let disk_exec = (disk_entry.mode & 0o100) != 0;
                        let idx_exec = idx_entry.mode == "100755";
                        if disk_exec != idx_exec {
                            modified = true;
                        }
                    }

                    if let Some(view) = attr_view.as_ref().filter(|_| !is_gitattributes_path(rel)) {
                        if !filter_ctx_attempted {
                            filter_ctx_attempted = true;
                            match IsolatedFilterContext::prepare(
                                git,
                                &gitdir_canon,
                                &wt_canon,
                                view,
                                &candidate_paths,
                                dry_run,
                            )? {
                                Some(ctx) => filter_ctx = Some(ctx),
                                None => {
                                    attr_view = None;
                                    filtered_paths.clear();
                                }
                            }
                        }
                    }

                    let active_ctx = filter_ctx.as_ref().filter(|_| !is_gitattributes_path(rel));
                    if active_ctx.is_none() && !is_assume_unchanged && !is_skip_worktree {
                        continue;
                    }

                    let mut file = wt_root.open_regular_file(rel)?;

                    let cleaned_oid = if let Some(ctx) = active_ctx {
                        hash_object_filtered_file(git, ctx, rel, &mut file)?
                    } else {
                        hash_object_raw_file(git, &gitdir_canon, &wt_canon, &mut file)?
                    };
                    if cleaned_oid != idx_entry.oid {
                        modified = true;
                    }

                    if let Some(ctx) = active_ctx.filter(|_| has_non_lfs_clean) {
                        let roundtrip_matches = if cleaned_oid == idx_entry.oid {
                            cat_file_filtered_matches_file(
                                git,
                                ctx,
                                rel,
                                &idx_entry.oid,
                                &mut file,
                            )?
                        } else {
                            roundtrip_clean_smudge_matches_file(git, ctx, rel, &mut file)?
                        };

                        if !roundtrip_matches {
                            report.lossy_clean_filter_paths.push(rel.clone());
                            modified = true;
                        }
                    }
                }
            }
            SafeFileType::Dir
            | SafeFileType::Fifo
            | SafeFileType::Socket
            | SafeFileType::Device
            | SafeFileType::Other => {
                // Type mismatch against regular file / symlink in index; never open special files.
                modified = true;
            }
        }

        if modified {
            if is_assume_unchanged {
                report.assume_unchanged_modified.push(rel.clone());
            } else if is_skip_worktree {
                report.skip_worktree_modified.push(rel.clone());
            }
        }
    }

    report.assume_unchanged_modified.sort();
    report.assume_unchanged_modified.dedup();
    report.skip_worktree_modified.sort();
    report.skip_worktree_modified.dedup();
    report.lossy_clean_filter_paths.sort();
    report.lossy_clean_filter_paths.dedup();

    Ok(report)
}

// ---------------------------------------------------------------------------
// Harness Origin & Protection Helpers
// ---------------------------------------------------------------------------

pub(crate) fn has_grove_origin_marker(gitdir: &Path) -> bool {
    let Ok(root) = SafeRoot::open(gitdir) else {
        return false;
    };
    let Ok(bytes) = root.read_capped(Path::new("grove-origin"), MAX_ORIGIN_FILE_BYTES) else {
        return false;
    };
    std::str::from_utf8(&bytes).is_ok_and(|text| text.trim() == "grove")
}

fn is_strictly_under(candidate: &Path, dir: &Path) -> bool {
    if dir.as_os_str().is_empty() {
        return false;
    }
    let dir_canon = canonicalize_best_effort(dir);
    let check = |base: &Path| {
        !base.as_os_str().is_empty()
            && candidate
                .strip_prefix(base)
                .is_ok_and(|rest| !rest.as_os_str().is_empty())
    };
    check(&dir_canon) || check(dir)
}

fn path_contains_components(path: &Path, needle: &[&str]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let normals: Vec<&OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if normals.len() <= needle.len() {
        return false;
    }
    // Must have at least one component strictly beneath the needle directory sequence.
    for start in 0..(normals.len() - needle.len()) {
        if needle
            .iter()
            .enumerate()
            .all(|(i, expected)| normals[start + i] == OsStr::new(expected))
        {
            return true;
        }
    }
    false
}

fn same_canonical_path(canon_a: &Path, raw_b: &Path) -> bool {
    canon_a == raw_b || canon_a == canonicalize_best_effort(raw_b)
}

// ---------------------------------------------------------------------------
// Ignored-File Classification Internals
// ---------------------------------------------------------------------------

impl ClassifiedIgnored {
    fn finalize(&mut self) {
        self.disposable.sort();
        self.disposable.dedup();
        self.unedited_copies.sort();
        self.unedited_copies.dedup();
        self.auto_archivable.sort();
        self.auto_archivable.dedup();
        self.unknown_or_modified_files.sort();
        self.unknown_or_modified_files.dedup();
        self.unknown_or_modified_symlinks.sort();
        self.unknown_or_modified_symlinks.dedup();
        self.special_files.sort();
        self.special_files.dedup();
        self.nested_git_repos.sort();
        self.nested_git_repos.dedup();
        self.non_utf8_paths.sort();
        self.non_utf8_paths.dedup();
    }
}

struct ClassifyContext<'a> {
    wt_root: &'a SafeRoot,
    env_source_root: Option<&'a SafeRoot>,
    local_sums: &'a LocalSums,
    worktreeinclude: Option<&'a Gitignore>,
    empty_sha256: String,
    nested_registered: &'a HashSet<PathBuf>,
    disposable_matcher: &'a DisposableMatcher,
    archive_matcher: &'a PathPatternMatcher,
    ignore_protected_matcher: &'a PathPatternMatcher,
    out: ClassifiedIgnored,
}

impl ClassifyContext<'_> {
    fn classify_dir(&mut self, rel: &Path) -> Result<(), GroveError> {
        if self.is_nested_git_or_registered_wt(rel)? {
            self.record_nested_repo(rel);
            return Ok(());
        }

        if self.disposable_matcher.matches(rel) {
            self.classify_bucket1_dir(rel)?;
        } else {
            self.classify_non_bucket1_dir(rel)?;
        }
        Ok(())
    }

    fn classify_bucket1_dir(&mut self, rel: &Path) -> Result<(), GroveError> {
        if is_package_store_dir(rel) {
            // Package stores (`node_modules`, `.venv`, `venv`, `.yarn`, `vendor/bundle`):
            // top-level `.git` check already ran (verifying mount confinement and readability);
            // check only registered worktrees beneath it.
            let nested_under: Vec<PathBuf> = self
                .nested_registered
                .iter()
                .filter(|p| p.starts_with(rel))
                .cloned()
                .collect();
            if nested_under.is_empty() {
                self.out.disposable.push(rel.to_path_buf());
            } else {
                for n in nested_under {
                    self.record_nested_repo(&n);
                }
            }
            return Ok(());
        }

        // Non-package-store Bucket-1 dir: walk via SafeRoot for nested `.git` repos,
        // registered worktrees, and protected data leaves (skipping inner package stores).
        let mut nested_repos_found: Vec<PathBuf> = Vec::new();
        let mut clean_pkg_stores: Vec<PathBuf> = Vec::new();
        let wt_root = self.wt_root;
        let nested_registered = self.nested_registered;

        let entries = self.wt_root.walk_subtree_with_kind(rel, |child, kind| {
            if kind != SafeFileType::Dir {
                return Ok(false);
            }
            if is_nested_git_or_registered_wt_raw(wt_root, child, nested_registered)? {
                nested_repos_found.push(child.to_path_buf());
                return Ok(true);
            }
            if is_package_store_dir(child) {
                let mut has_nested = false;
                for reg in nested_registered {
                    if reg.starts_with(child) {
                        nested_repos_found.push(reg.clone());
                        has_nested = true;
                    }
                }
                if !has_nested {
                    clean_pkg_stores.push(child.to_path_buf());
                }
                return Ok(true);
            }
            Ok(false)
        })?;

        let nested_repos = nested_repos_found;
        let pkg_stores = clean_pkg_stores;

        let mut promoted_files = Vec::new();
        let mut promoted_symlinks = Vec::new();
        let mut non_promoted_disposable = Vec::new();

        for (entry, kind) in entries {
            match kind {
                SafeFileType::Dir => {}
                SafeFileType::Regular => {
                    if is_protected_leaf(&entry.rel_path, self.ignore_protected_matcher) {
                        promoted_files.push(entry.rel_path);
                    } else {
                        non_promoted_disposable.push(entry.rel_path);
                    }
                }
                SafeFileType::Symlink => {
                    if is_protected_leaf(&entry.rel_path, self.ignore_protected_matcher) {
                        promoted_symlinks.push(entry.rel_path);
                    } else {
                        non_promoted_disposable.push(entry.rel_path);
                    }
                }
                SafeFileType::Fifo
                | SafeFileType::Socket
                | SafeFileType::Device
                | SafeFileType::Other => {
                    // Special files inside Bucket-1 dirs (e.g. Rails `tmp/sockets`) remain disposable.
                    non_promoted_disposable.push(entry.rel_path);
                }
            }
        }

        if nested_repos.is_empty() && promoted_files.is_empty() && promoted_symlinks.is_empty() {
            self.out.disposable.push(rel.to_path_buf());
        } else {
            for repo_rel in nested_repos {
                self.record_nested_repo(&repo_rel);
            }
            for f in promoted_files {
                self.record_unknown_file(&f);
            }
            for link in promoted_symlinks {
                self.record_symlink(&link)?;
            }
            for p in pkg_stores {
                self.out.disposable.push(p);
            }
            for d in non_promoted_disposable {
                self.out.disposable.push(d);
            }
        }

        Ok(())
    }

    fn classify_non_bucket1_dir(&mut self, rel: &Path) -> Result<(), GroveError> {
        let mut nested_repos_found: Vec<PathBuf> = Vec::new();
        let mut bucket1_subdirs_found: Vec<PathBuf> = Vec::new();
        let wt_root = self.wt_root;
        let nested_registered = self.nested_registered;
        let disposable_matcher = self.disposable_matcher;

        let entries = self.wt_root.walk_subtree_with_kind(rel, |child, kind| {
            if kind != SafeFileType::Dir {
                return Ok(false);
            }
            if is_nested_git_or_registered_wt_raw(wt_root, child, nested_registered)? {
                nested_repos_found.push(child.to_path_buf());
                return Ok(true);
            }
            if disposable_matcher.matches(child) {
                bucket1_subdirs_found.push(child.to_path_buf());
                return Ok(true);
            }
            Ok(false)
        })?;

        for repo_rel in nested_repos_found {
            self.record_nested_repo(&repo_rel);
        }
        for b1_dir in bucket1_subdirs_found {
            self.classify_bucket1_dir(&b1_dir)?;
        }

        for (entry, kind) in entries {
            match kind {
                SafeFileType::Dir => {}
                SafeFileType::Regular => self.classify_regular_file(&entry.rel_path, entry.size)?,
                SafeFileType::Symlink => self.record_symlink(&entry.rel_path)?,
                SafeFileType::Fifo => self.record_special(&entry.rel_path, SpecialFileKind::Fifo),
                SafeFileType::Socket => {
                    self.record_special(&entry.rel_path, SpecialFileKind::Socket)
                }
                SafeFileType::Device | SafeFileType::Other => {
                    self.record_special(&entry.rel_path, SpecialFileKind::Device)
                }
            }
        }

        Ok(())
    }

    fn classify_regular_file(&mut self, rel: &Path, size: u64) -> Result<(), GroveError> {
        // Bucket 1: Disposable regenerable artifact file, enforcing protected-leaf precedence
        // whenever `rel` is not beneath a package store (e.g. a non-collapsed Bucket-1 dir
        // containing a tracked `.keep` file alongside `tmp/storage/development.sqlite3`).
        if self.disposable_matcher.matches(rel) {
            if !has_package_store_ancestor(rel)
                && is_protected_leaf(rel, self.ignore_protected_matcher)
            {
                self.record_unknown_file(rel);
            } else {
                self.out.disposable.push(rel.to_path_buf());
            }
            return Ok(());
        }

        let Some(rel_key) = rel.to_str() else {
            self.out.non_utf8_paths.push(rel.to_path_buf());
            return Ok(());
        };

        let sum_entry = self.local_sums.files.get(rel_key);
        let is_candidate = is_sync_candidate(rel, self.worktreeinclude);
        let is_archive_pattern = self.archive_matcher.matches(rel);

        let wt_norm_sha = if (sum_entry.is_some() || is_candidate || is_archive_pattern)
            && size <= MAX_CLASSIFY_COMPARE_BYTES
        {
            match self.wt_root.read_capped(rel, MAX_CLASSIFY_COMPARE_BYTES) {
                Ok(bytes) => Some(normalized_sha256_hex(rel, &bytes)),
                Err(_) => None,
            }
        } else {
            None
        };

        // Bucket 2(b): synthesized port-only `.env*` with normalized sha256("")
        if let (Some(entry), Some(ref wt_sha)) = (sum_entry, &wt_norm_sha) {
            if entry.synthesized
                && is_dotenv_file(rel)
                && *wt_sha == self.empty_sha256
                && entry.normalized_sha256 == self.empty_sha256
            {
                self.out.unedited_copies.push(rel.to_path_buf());
                return Ok(());
            }
        }

        // Bucket 2(a): unedited local copy matching current `<env_source>`
        if (sum_entry.is_some() || is_candidate || is_archive_pattern) && wt_norm_sha.is_some() {
            if let Some(src_sha) = self.read_env_source_normalized_sha256(rel) {
                if wt_norm_sha.as_deref() == Some(src_sha.as_str()) {
                    self.out.unedited_copies.push(rel.to_path_buf());
                    return Ok(());
                }
            }
        }

        // Bucket 3(a): file matching `cleanup.archive_on_sync` that differs from `<env_source>`
        if is_archive_pattern {
            self.out.auto_archivable.push(rel.to_path_buf());
            return Ok(());
        }

        // Bucket 3(b): unedited Grove copy still matching `grove-local-sums.json` even though
        // `<env_source>` changed, rotated, or deleted the source
        if let (Some(entry), Some(ref wt_sha)) = (sum_entry, &wt_norm_sha) {
            if !entry.synthesized && *wt_sha == entry.normalized_sha256 {
                self.out.auto_archivable.push(rel.to_path_buf());
                return Ok(());
            }
        }

        // Bucket 4: unknown or user-modified ignored file
        self.out.unknown_or_modified_files.push(rel.to_path_buf());
        Ok(())
    }

    fn read_env_source_normalized_sha256(&self, rel: &Path) -> Option<String> {
        let src_root = self.env_source_root?;
        let (entry, file_type) = src_root.lstat_kind(rel).ok()??;
        if file_type != SafeFileType::Regular || entry.size > MAX_CLASSIFY_COMPARE_BYTES {
            return None;
        }
        let bytes = src_root.read_capped(rel, MAX_CLASSIFY_COMPARE_BYTES).ok()?;
        Some(normalized_sha256_hex(rel, &bytes))
    }

    fn is_nested_git_or_registered_wt(&self, rel: &Path) -> Result<bool, GroveError> {
        is_nested_git_or_registered_wt_raw(self.wt_root, rel, self.nested_registered)
    }

    fn record_unknown_file(&mut self, rel: &Path) {
        if rel.to_str().is_none() {
            self.out.non_utf8_paths.push(rel.to_path_buf());
        } else {
            self.out.unknown_or_modified_files.push(rel.to_path_buf());
        }
    }

    fn record_symlink(&mut self, rel: &Path) -> Result<(), GroveError> {
        let target = self.wt_root.read_symlink(rel)?;
        if rel.to_str().is_none() || target.to_str().is_none() {
            self.out.non_utf8_paths.push(rel.to_path_buf());
        } else {
            self.out
                .unknown_or_modified_symlinks
                .push((rel.to_path_buf(), target));
        }
        Ok(())
    }

    fn record_special(&mut self, rel: &Path, kind: SpecialFileKind) {
        if rel.to_str().is_none() {
            self.out.non_utf8_paths.push(rel.to_path_buf());
        } else {
            self.out.special_files.push((rel.to_path_buf(), kind));
        }
    }

    fn record_nested_repo(&mut self, rel: &Path) {
        if rel.to_str().is_none() {
            self.out.non_utf8_paths.push(rel.to_path_buf());
        } else {
            self.out.nested_git_repos.push(rel.to_path_buf());
        }
    }
}

fn is_nested_git_or_registered_wt_raw(
    wt_root: &SafeRoot,
    rel: &Path,
    nested_registered: &HashSet<PathBuf>,
) -> Result<bool, GroveError> {
    if nested_registered.contains(rel) {
        return Ok(true);
    }
    match wt_root.lstat(&rel.join(".git")) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(GroveError::Io(err))
            if err.kind() == io::ErrorKind::NotFound
                || err.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

fn collect_nested_registered_rels(
    wt_canon: &Path,
    registered_worktree_paths: &[PathBuf],
) -> HashSet<PathBuf> {
    let mut nested = HashSet::new();
    for p in registered_worktree_paths {
        let p_canon = canonicalize_best_effort(p);
        if p_canon != wt_canon {
            if let Ok(rel) = p_canon.strip_prefix(wt_canon) {
                if !rel.as_os_str().is_empty() {
                    nested.insert(rel.to_path_buf());
                }
            }
        }
    }
    nested
}

fn parse_porcelain_v1_ignored(stdout: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut iter = stdout.split(|&b| b == 0);
    while let Some(rec) = iter.next() {
        if rec.len() < 4 {
            continue;
        }
        let x = rec[0];
        let y = rec[1];
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let _orig = iter.next();
        }
        if x == b'!' && y == b'!' && rec[2] == b' ' {
            let mut raw = &rec[3..];
            while raw.ends_with(b"/") {
                raw = &raw[..raw.len() - 1];
            }
            if !raw.is_empty() {
                out.push(PathBuf::from(OsStr::from_bytes(raw)));
            }
        }
    }
    out
}

fn is_package_store_dir(rel: &Path) -> bool {
    if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
        if PACKAGE_STORE_NAMES.contains(&name) {
            return true;
        }
    }
    PACKAGE_STORE_NESTED_SUFFIXES
        .iter()
        .any(|suffix| rel.ends_with(Path::new(suffix)))
}

fn has_package_store_ancestor(rel: &Path) -> bool {
    let mut cur = rel.parent();
    while let Some(anc) = cur {
        if anc.as_os_str().is_empty() {
            break;
        }
        if is_package_store_dir(anc) {
            return true;
        }
        cur = anc.parent();
    }
    false
}

fn is_protected_leaf(rel: &Path, ignore_matcher: &PathPatternMatcher) -> bool {
    let Some(name_os) = rel.file_name() else {
        return false;
    };
    let lower_bytes: Vec<u8> = name_os
        .as_bytes()
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect();
    let is_db_leaf = lower_bytes.ends_with(b".sqlite")
        || lower_bytes.ends_with(b".sqlite3")
        || lower_bytes.ends_with(b".db");
    let is_key_or_cert_leaf = lower_bytes.ends_with(b".pem") || lower_bytes.ends_with(b".key");
    let matches_protected = is_db_leaf || lower_bytes.starts_with(b".env") || is_key_or_cert_leaf;

    if !matches_protected {
        return false;
    }

    // Exemption 1: `XCBuildData/build.db`
    if rel.ends_with(Path::new("XCBuildData/build.db")) {
        return false;
    }

    // Exemption 2: `.next/standalone/.env*` (NOT `*.sqlite`/`*.sqlite3`/`*.db` or key/cert leaves under `.next/standalone`!)
    if lower_bytes.starts_with(b".env")
        && !is_db_leaf
        && !is_key_or_cert_leaf
        && path_contains_components(rel, &[".next", "standalone"])
    {
        return false;
    }

    // Exemption 3: user-local `cleanup.ignore_protected_leaves`
    if ignore_matcher.matches(rel) {
        return false;
    }

    true
}

pub(crate) struct DisposableMatcher {
    basename_exact: HashSet<String>,
    basename_globs: Vec<GlobMatcher>,
    path_exact: HashSet<String>,
    path_globs: Vec<GlobMatcher>,
}

impl DisposableMatcher {
    pub(crate) fn new(user_patterns: &[String]) -> Self {
        let mut seen = HashSet::new();
        let mut basename_exact = HashSet::new();
        let mut basename_globs = Vec::new();
        let mut path_exact = HashSet::new();
        let mut path_globs = Vec::new();

        for raw in BUILTIN_DISPOSABLE_PATHS
            .iter()
            .copied()
            .chain(user_patterns.iter().map(String::as_str))
        {
            let trimmed = raw
                .trim()
                .trim_start_matches("./")
                .trim_start_matches('/')
                .trim_end_matches('/');
            if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
                continue;
            }

            let has_glob_meta = trimmed.contains(['*', '?', '[', '{']);
            if !trimmed.contains('/') {
                if has_glob_meta {
                    if let Ok(g) = GlobBuilder::new(trimmed).literal_separator(true).build() {
                        basename_globs.push(g.compile_matcher());
                    }
                } else {
                    basename_exact.insert(trimmed.to_string());
                }
            } else {
                if has_glob_meta {
                    if let Ok(g) = GlobBuilder::new(trimmed).literal_separator(true).build() {
                        path_globs.push(g.compile_matcher());
                    }
                } else {
                    path_exact.insert(trimmed.to_string());
                }
            }
        }

        Self {
            basename_exact,
            basename_globs,
            path_exact,
            path_globs,
        }
    }

    pub(crate) fn matches(&self, rel: &Path) -> bool {
        let Some(rel_str) = rel.to_str() else {
            return false;
        };
        let norm = rel_str.trim_start_matches("./").trim_end_matches('/');

        for comp in rel.components() {
            if let Component::Normal(part) = comp {
                if let Some(name) = part.to_str() {
                    if self.basename_exact.contains(name) {
                        return true;
                    }
                    if self.basename_globs.iter().any(|g| g.is_match(name)) {
                        return true;
                    }
                }
            }
        }

        if self.path_exact.contains(norm) {
            return true;
        }
        if self.path_exact.iter().any(|p| {
            norm.strip_prefix(p.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return true;
        }
        if self.path_globs.iter().any(|g| g.is_match(norm)) {
            return true;
        }

        let mut cur = Some(rel);
        while let Some(path) = cur {
            if path.as_os_str().is_empty() {
                break;
            }
            if MONOREPO_NESTED_DISPOSABLE_SUFFIXES
                .iter()
                .any(|suffix| path.ends_with(Path::new(suffix)))
            {
                return true;
            }
            cur = path.parent();
        }

        false
    }
}

struct PathPatternMatcher {
    exact: HashSet<String>,
    prefixes: Vec<String>,
    globs: Vec<GlobMatcher>,
    basename_globs: Vec<GlobMatcher>,
}

impl PathPatternMatcher {
    fn new(patterns: &[String]) -> Self {
        let mut exact = HashSet::new();
        let mut prefixes = Vec::new();
        let mut globs = Vec::new();
        let mut basename_globs = Vec::new();

        for raw in patterns {
            let trimmed = raw.trim().trim_start_matches("./").trim_start_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            if let Some(prefix) = trimmed.strip_suffix('/') {
                if !prefix.is_empty() {
                    prefixes.push(prefix.to_string());
                }
                continue;
            }
            let has_glob_meta = trimmed.contains(['*', '?', '[', '{']);
            if !has_glob_meta {
                exact.insert(trimmed.to_string());
            }
            if let Ok(g) = GlobBuilder::new(trimmed).literal_separator(true).build() {
                let matcher = g.compile_matcher();
                if !trimmed.contains('/') {
                    basename_globs.push(matcher.clone());
                }
                globs.push(matcher);
            }
        }

        Self {
            exact,
            prefixes,
            globs,
            basename_globs,
        }
    }

    pub(crate) fn matches(&self, rel: &Path) -> bool {
        let Some(rel_str) = rel.to_str() else {
            return false;
        };
        let norm = rel_str.trim_start_matches("./").trim_end_matches('/');
        if self.exact.contains(norm) {
            return true;
        }
        if self.prefixes.iter().any(|p| {
            norm == p.as_str()
                || norm
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return true;
        }
        if self.globs.iter().any(|g| g.is_match(norm)) {
            return true;
        }
        if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
            if self.basename_globs.iter().any(|g| g.is_match(name)) {
                return true;
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Clean-Filter-Aware `detect_flagged_edits` Helpers
// ---------------------------------------------------------------------------

struct IndexEntry {
    tag: u8,
    mode: String,
    oid: String,
    stage: u8,
    rel_path: PathBuf,
}

fn parse_ls_files_vs_z(stdout: &[u8]) -> Vec<IndexEntry> {
    let mut entries = Vec::new();
    for rec in stdout.split(|&b| b == 0) {
        if rec.len() < 4 {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta_bytes = &rec[..tab_pos];
        let path_bytes = &rec[tab_pos + 1..];
        if path_bytes.is_empty() {
            continue;
        }
        let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
            continue;
        };
        let mut parts = meta_str.split_whitespace();
        let Some(tag_str) = parts.next() else {
            continue;
        };
        let Some(mode) = parts.next() else {
            continue;
        };
        let Some(oid) = parts.next() else {
            continue;
        };
        let Some(stage_str) = parts.next() else {
            continue;
        };
        let Some(&tag) = tag_str.as_bytes().first() else {
            continue;
        };
        let Ok(stage) = stage_str.parse::<u8>() else {
            continue;
        };
        entries.push(IndexEntry {
            tag,
            mode: mode.to_string(),
            oid: oid.to_string(),
            stage,
            rel_path: PathBuf::from(OsStr::from_bytes(path_bytes)),
        });
    }
    entries
}

fn is_gitattributes_path(rel: &Path) -> bool {
    rel.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(".gitattributes"))
}

pub(crate) fn are_gitattributes_clean_pretrust(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
) -> Result<bool, GroveError> {
    are_gitattributes_clean_for_rev_pretrust(git, gitdir, wt, "HEAD")
}

fn are_gitattributes_clean_for_rev_pretrust(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    rev: &str,
) -> Result<bool, GroveError> {
    let wt_diff = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("diff"),
            OsStr::new("--no-ext-diff"),
            OsStr::new("--quiet"),
            OsStr::new(rev),
            OsStr::new("--"),
            OsStr::new(":(icase,glob)**/.gitattributes"),
            OsStr::new(":(icase).gitattributes"),
        ],
    )?;
    if wt_diff.status.code() != Some(0) {
        return Ok(false);
    }
    let idx_diff = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("diff"),
            OsStr::new("--cached"),
            OsStr::new("--no-ext-diff"),
            OsStr::new("--quiet"),
            OsStr::new(rev),
            OsStr::new("--"),
            OsStr::new(":(icase,glob)**/.gitattributes"),
            OsStr::new(":(icase).gitattributes"),
        ],
    )?;
    if idx_diff.status.code() != Some(0) {
        return Ok(false);
    }
    // Omit `--exclude-standard` so ignored untracked `.gitattributes` files cannot slip past the gate.
    let untracked = git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("-z"),
            OsStr::new("--"),
            OsStr::new(":(icase,glob)**/.gitattributes"),
            OsStr::new(":(icase).gitattributes"),
        ],
    )?;
    Ok(untracked.status.success() && untracked.stdout.is_empty())
}

struct VerifiedAttrView {
    _attr_dir: PrivateTempDir,
    attr_wt: PathBuf,
    head_oid: String,
    common_dir: PathBuf,
}

fn path_from_git_output_bytes(bytes: &[u8]) -> PathBuf {
    let trimmed = crate::trim_line_endings(bytes);
    PathBuf::from(OsStr::from_bytes(trimmed))
}

fn resolve_common_dir_pretrust(git: &GitRunner, gitdir: &Path) -> Result<PathBuf, GroveError> {
    let common_out = git.run_checked(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    Ok(canonicalize_best_effort(&path_from_git_output_bytes(
        &common_out.stdout,
    )))
}

fn is_info_attributes_clean(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file() && meta.len() == 0,
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn has_external_attributes_file(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("config"),
            OsStr::new("--null"),
            OsStr::new("--get"),
            OsStr::new("core.attributesfile"),
        ],
    )?;
    match out.status.code() {
        Some(0) => {
            let val = out
                .stdout
                .split(|&b| b == 0)
                .next()
                .unwrap_or_default()
                .trim_ascii();
            Ok(!val.is_empty() && val != b"/dev/null")
        }
        Some(1) => Ok(false),
        _ => Err(GroveError::Operational(format!(
            "failed to read core.attributesfile in {}: {}",
            gitdir.display(),
            out.stderr_lossy().trim()
        ))),
    }
}

/// Verifies `.gitattributes` cleanliness against an immutable `HEAD` commit and
/// materializes a private `0700` attribute worktree directory containing only those
/// verified `.gitattributes` blobs. Returns `Ok(None)` when a stable immutable view
/// cannot be guaranteed (unborn HEAD, non-empty `info/attributes`, configured external
/// `core.attributesfile`, or dirty/untracked/ignored `.gitattributes`).
fn prepare_verified_attr_view(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    wt_root: &SafeRoot,
    entries: &[IndexEntry],
) -> Result<Option<VerifiedAttrView>, GroveError> {
    let Some(head_oid) = resolve_head_oid_pretrust_in_wt(git, gitdir, Some(wt))? else {
        return Ok(None);
    };

    let common_dir = resolve_common_dir_pretrust(git, gitdir)?;
    if !is_info_attributes_clean(&gitdir.join("info/attributes"))
        || !is_info_attributes_clean(&common_dir.join("info/attributes"))
    {
        return Ok(None);
    }

    if has_external_attributes_file(git, gitdir, wt)? {
        return Ok(None);
    }

    if !are_gitattributes_clean_for_rev_pretrust(git, gitdir, wt, &head_oid)? {
        return Ok(None);
    }

    for idx_entry in entries {
        if idx_entry.mode == "160000" || idx_entry.stage != 0 {
            continue;
        }
        if !(idx_entry.tag == b'h' || matches!(idx_entry.tag, b'S' | b's')) {
            continue;
        }
        if is_gitattributes_path(&idx_entry.rel_path) {
            match wt_root.lstat_kind(&idx_entry.rel_path)? {
                Some((_, SafeFileType::Regular)) => {
                    let mut f = wt_root.open_regular_file(&idx_entry.rel_path)?;
                    if hash_object_raw_file(git, gitdir, wt, &mut f)? != idx_entry.oid {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
        }
    }

    let ls_tree = git.run_with_env_and_stdin(
        GitMode::PreTrust,
        wt,
        &[("GIT_NO_LAZY_FETCH", OsStr::new("1"))],
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("--full-tree"),
            OsStr::new("-z"),
            OsStr::new(&head_oid),
        ],
        &[],
    )?;
    if !ls_tree.status.success() {
        return Ok(None);
    }

    let mut attr_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_lower_paths = HashSet::new();

    for rec in ls_tree.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            return Ok(None);
        };
        let meta = &rec[..tab_pos];
        let path_bytes = &rec[tab_pos + 1..];
        let Ok(meta_str) = std::str::from_utf8(meta) else {
            return Ok(None);
        };
        let mut parts = meta_str.split_whitespace();
        let (Some(mode), Some(obj_type), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Ok(None);
        };
        let rel_path = Path::new(OsStr::from_bytes(path_bytes));
        if !is_gitattributes_path(rel_path) {
            continue;
        }
        if obj_type != "blob" || (mode != "100644" && mode != "100755") {
            return Ok(None);
        }
        if validate_rel_path(rel_path).is_err() {
            return Ok(None);
        }
        let lower_key: Vec<u8> = path_bytes.iter().map(u8::to_ascii_lowercase).collect();
        if !seen_lower_paths.insert(lower_key) {
            return Ok(None);
        }
        attr_entries.push((oid.to_string(), rel_path.to_path_buf()));
    }

    let attr_dir = PrivateTempDir::new("grove-attr-view")?;
    let attr_wt = canonicalize_best_effort(attr_dir.path());

    if !attr_entries.is_empty() {
        let mut batch_stdin = Vec::new();
        for (oid, _) in &attr_entries {
            batch_stdin.extend_from_slice(oid.as_bytes());
            batch_stdin.push(b'\n');
        }

        // Preflight sizes with `--batch-check` before ever invoking `--batch` so an
        // oversized snapshot is declined cleanly without buffering large object contents.
        if !preflight_attr_snapshot_sizes(git, gitdir, wt, &attr_entries, &batch_stdin)? {
            return Ok(None);
        }

        let attr_root = SafeRoot::open(&attr_wt)?;
        if !stream_attr_blobs_into_root(git, gitdir, wt, &attr_entries, &batch_stdin, &attr_root)? {
            return Ok(None);
        }
    }

    Ok(Some(VerifiedAttrView {
        _attr_dir: attr_dir,
        attr_wt,
        head_oid,
        common_dir,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamAction {
    Complete,
    TruncatedEof,
    Declined,
}

fn read_line_capped<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<Option<(Vec<u8>, bool)>> {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok([]) => {
                return if line.is_empty() && !overflow {
                    Ok(None)
                } else {
                    Ok(Some((line, overflow)))
                };
            }
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let consume_len = nl_pos + 1;
            if line.len() + nl_pos <= max_len {
                line.extend_from_slice(&avail[..nl_pos]);
            } else {
                overflow = true;
            }
            reader.consume(consume_len);
            return Ok(Some((line, overflow)));
        }
        let len = avail.len();
        if line.len() + len <= max_len {
            line.extend_from_slice(avail);
        } else {
            reader.consume(len);
            return Ok(Some((line, true)));
        }
        reader.consume(len);
    }
}

fn run_git_stdout_stream<F>(
    mut cmd: Command,
    stdin_bytes: &[u8],
    label: &str,
    read_stdout: F,
) -> Result<bool, GroveError>
where
    F: FnOnce(std::process::ChildStdout) -> Result<StreamAction, GroveError>,
{
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let mut stdin_pipe = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| GroveError::Operational(format!("{label}: missing stdout pipe")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| GroveError::Operational(format!("{label}: missing stderr pipe")))?;

    let (action_res, write_res, err_res) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> io::Result<()> {
            use std::io::Write as _;
            if let Some(mut pipe) = stdin_pipe.take() {
                pipe.write_all(stdin_bytes)?;
            }
            Ok(())
        });
        let err_handle = s.spawn(move || read_capped_and_drain(stderr, MAX_GIT_STDERR_BYTES));
        let action_res = read_stdout(stdout);
        if matches!(action_res, Ok(StreamAction::Declined) | Err(_)) {
            let _ = child.kill();
        }
        let write_res = writer
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stdin writer thread panicked")));
        let err_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr reader thread panicked")));
        (action_res, write_res, err_res)
    });

    let status = child.wait()?;
    let action = action_res?;
    let (stderr_bytes, _) = err_res?;
    if matches!(action, StreamAction::Declined) {
        return Ok(false);
    }
    if !status.success() {
        return Err(GroveError::Operational(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    if let Err(err) = write_res {
        if err.kind() != io::ErrorKind::BrokenPipe {
            return Err(err.into());
        }
    }
    Ok(matches!(action, StreamAction::Complete))
}

fn parse_cat_file_header_line(line: &[u8], expected_oid: &str) -> Option<u64> {
    let header_str = std::str::from_utf8(line).ok()?;
    let mut parts = header_str.split_whitespace();
    let (Some(got_oid), Some(got_type), Some(size_str), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if got_oid != expected_oid || got_type != "blob" {
        return None;
    }
    size_str.parse::<u64>().ok()
}

fn preflight_attr_snapshot_sizes(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    attr_entries: &[(String, PathBuf)],
    batch_stdin: &[u8],
) -> Result<bool, GroveError> {
    let mut cmd = build_git_command(git, GitMode::PreTrust, wt)?;
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd.args([
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
        OsStr::new("cat-file"),
        OsStr::new("--batch-check=%(objectname) %(objecttype) %(objectsize)"),
    ]);

    run_git_stdout_stream(
        cmd,
        batch_stdin,
        "git cat-file --batch-check for .gitattributes snapshot",
        |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut total_bytes = 0u64;
            for (expected_oid, _) in attr_entries {
                let Some((line, overflow)) =
                    read_line_capped(&mut reader, MAX_CAT_FILE_HEADER_BYTES)?
                else {
                    return Ok(StreamAction::TruncatedEof);
                };
                if overflow {
                    return Ok(StreamAction::Declined);
                }
                let Some(size) = parse_cat_file_header_line(&line, expected_oid) else {
                    return Ok(StreamAction::Declined);
                };
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_ATTR_SNAPSHOT_BYTES {
                    return Ok(StreamAction::Declined);
                }
            }
            if read_line_capped(&mut reader, MAX_CAT_FILE_HEADER_BYTES)?.is_some() {
                return Ok(StreamAction::Declined);
            }
            Ok(StreamAction::Complete)
        },
    )
}

fn stream_attr_blobs_into_root(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    attr_entries: &[(String, PathBuf)],
    batch_stdin: &[u8],
    attr_root: &SafeRoot,
) -> Result<bool, GroveError> {
    let mut cmd = build_git_command(git, GitMode::PreTrust, wt)?;
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd.args([
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
        OsStr::new("cat-file"),
        OsStr::new("--batch"),
    ]);

    run_git_stdout_stream(
        cmd,
        batch_stdin,
        "git cat-file --batch for .gitattributes snapshot",
        |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut total_bytes = 0u64;

            for (expected_oid, rel_path) in attr_entries {
                let Some((line, overflow)) =
                    read_line_capped(&mut reader, MAX_CAT_FILE_HEADER_BYTES)?
                else {
                    return Ok(StreamAction::TruncatedEof);
                };
                if overflow {
                    return Ok(StreamAction::Declined);
                }
                let Some(size) = parse_cat_file_header_line(&line, expected_oid) else {
                    return Ok(StreamAction::Declined);
                };
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_ATTR_SNAPSHOT_BYTES {
                    return Ok(StreamAction::Declined);
                }
                let Ok(size_usize) = usize::try_from(size) else {
                    return Ok(StreamAction::Declined);
                };

                let mut blob_bytes = Vec::with_capacity(size_usize.min(STREAM_BUF_SIZE));
                (&mut reader).take(size).read_to_end(&mut blob_bytes)?;
                if blob_bytes.len() != size_usize {
                    return Ok(StreamAction::TruncatedEof);
                }

                let mut lf = [0u8; 1];
                match reader.read_exact(&mut lf) {
                    Ok(()) if lf[0] == b'\n' => {}
                    Ok(()) => return Ok(StreamAction::Declined),
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                        return Ok(StreamAction::TruncatedEof);
                    }
                    Err(err) => return Err(err.into()),
                }

                attr_root.write_atomic_replace(rel_path, &blob_bytes, 0o600, true)?;
            }

            let mut trailing = [0u8; 1];
            if reader.read(&mut trailing)? != 0 {
                return Ok(StreamAction::Declined);
            }
            Ok(StreamAction::Complete)
        },
    )
}

fn query_core_filemode(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        worktree_path,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            worktree_path.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--bool"),
            OsStr::new("--get"),
            OsStr::new("core.filemode"),
        ],
    )?;
    match out.status.code() {
        Some(0) => Ok(out.stdout_lossy().trim() != "false"),
        Some(1) => Ok(true),
        _ => Err(GroveError::Operational(format!(
            "failed to read core.filemode in {}: {}",
            gitdir.display(),
            out.stderr_lossy().trim()
        ))),
    }
}

fn query_non_lfs_clean_drivers(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<HashSet<String>, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        worktree_path,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            worktree_path.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--name-only"),
            OsStr::new("-z"),
            OsStr::new("--get-regexp"),
            OsStr::new(r"^filter\..*\.(clean|process)$"),
        ],
    )?;

    let mut drivers = HashSet::new();
    match out.status.code() {
        Some(0) => {
            for raw_key in out.stdout.split(|&b| b == 0) {
                if raw_key.is_empty() {
                    continue;
                }
                if let Ok(key) = std::str::from_utf8(raw_key) {
                    if let Some(rest) = key.strip_prefix("filter.") {
                        if let Some((driver, op)) = rest.rsplit_once('.') {
                            if !driver.is_empty()
                                && driver != "lfs"
                                && matches!(op, "clean" | "process")
                            {
                                drivers.insert(driver.to_string());
                            }
                        }
                    }
                }
            }
        }
        Some(1) => {}
        _ => {
            return Err(GroveError::Operational(format!(
                "failed to query clean filter config in {}: {}",
                gitdir.display(),
                out.stderr_lossy().trim()
            )));
        }
    }
    Ok(drivers)
}

fn query_paths_with_clean_filter(
    git: &GitRunner,
    gitdir: &Path,
    attr_view: &VerifiedAttrView,
    entries: &[IndexEntry],
    non_lfs_drivers: &HashSet<String>,
) -> Result<HashSet<PathBuf>, GroveError> {
    let mut stdin = Vec::new();
    for entry in entries {
        if entry.mode == "160000" || entry.stage != 0 {
            continue;
        }
        stdin.extend_from_slice(entry.rel_path.as_os_str().as_bytes());
        stdin.push(0);
    }
    if stdin.is_empty() {
        return Ok(HashSet::new());
    }

    let out = git.run_with_env_and_stdin(
        GitMode::ReadOnly,
        &attr_view.attr_wt,
        &[
            ("GIT_ATTR_NOSYSTEM", OsStr::new("1")),
            ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
        ],
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            attr_view.attr_wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.attributesfile=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("attr.tree="),
            OsStr::new("check-attr"),
            OsStr::new("--stdin"),
            OsStr::new("-z"),
            OsStr::new("filter"),
            OsStr::new("--"),
        ],
        &stdin,
    )?;

    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git check-attr filter failed in {}: {}",
            gitdir.display(),
            out.stderr_lossy().trim()
        )));
    }

    Ok(parse_check_attr_filter_z(&out.stdout, non_lfs_drivers))
}

fn parse_check_attr_filter_z(stdout: &[u8], non_lfs_drivers: &HashSet<String>) -> HashSet<PathBuf> {
    let mut matched = HashSet::new();
    let fields: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    // Each record is 3 NUL-terminated fields: <path>\0<attr>\0<value>\0.
    // Use `chunks_exact(3)` rather than `as_chunks::<3>()` (stabilized in Rust 1.88) for Rust 1.80 compatibility.
    #[allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
    for chunk in fields.chunks_exact(3) {
        let [path_bytes, _attr_bytes, val_bytes] = [chunk[0], chunk[1], chunk[2]];
        if path_bytes.is_empty() {
            continue;
        }
        if let Ok(val) = std::str::from_utf8(val_bytes) {
            if non_lfs_drivers.contains(val) {
                matched.insert(PathBuf::from(OsStr::from_bytes(path_bytes)));
            }
        }
    }
    matched
}

fn build_git_command(git: &GitRunner, mode: GitMode, cwd: &Path) -> Result<Command, GroveError> {
    let mut cmd = Command::new(git.git_bin());
    crate::scrub_git_command_env(&mut cmd);
    cmd.current_dir(cwd);
    cmd.env("GIT_OPTIONAL_LOCKS", "0");
    cmd.args(["--no-optional-locks", "-c", "core.fsmonitor=false"]);
    if mode == GitMode::PreTrust {
        let filter_args = git.disable_all_filter_args(cwd)?;
        cmd.env_remove("GIT_EXTERNAL_DIFF");
        cmd.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-c",
            "core.pager=cat",
        ]);
        cmd.args(&filter_args);
    }
    Ok(cmd)
}

struct IsolatedFilterContext {
    _tmp_gitdir_guard: PrivateTempDir,
    tmp_gitdir: PathBuf,
    _scratch_wt_guard: Option<PrivateTempDir>,
    exec_wt: PathBuf,
}

impl IsolatedFilterContext {
    /// Builds an ephemeral `0700` gitdir pinning verified `HEAD` conversion attributes in
    /// `info/attributes` and pointing `objects/info/alternates` at `<common_dir>/objects`,
    /// preserving the worktree context (`real_wt` on real runs, or a lazy `HEAD` scratch
    /// worktree on `--dry-run` when external filters apply).
    fn prepare(
        git: &GitRunner,
        gitdir: &Path,
        real_wt: &Path,
        attr_view: &VerifiedAttrView,
        candidate_paths: &[PathBuf],
        dry_run: bool,
    ) -> Result<Option<Self>, GroveError> {
        for rel in candidate_paths {
            let bytes = rel.as_os_str().as_bytes();
            if bytes.is_empty() || bytes.iter().any(|&b| matches!(b, b'\n' | b'\r' | 0)) {
                return Ok(None);
            }
        }

        let common_objects = attr_view.common_dir.join("objects");
        let alt_bytes = common_objects.as_os_str().as_bytes();
        if alt_bytes.contains(&b'\n') || alt_bytes.contains(&b'\r') || alt_bytes.contains(&0) {
            return Err(GroveError::SafetyRefusal(format!(
                "cannot configure temp alternates with newline/NUL in path: {}",
                common_objects.display()
            )));
        }

        let Some((info_attrs_payload, needs_worktree_for_external_filter)) =
            build_pinned_info_attributes(git, gitdir, attr_view, candidate_paths)?
        else {
            return Ok(None);
        };

        let common_root = SafeRoot::open(&attr_view.common_dir)?;
        let config_bytes = match common_root.lstat_kind(Path::new("config"))? {
            Some((_, SafeFileType::Regular)) => {
                common_root.read_capped(Path::new("config"), MAX_GIT_CONFIG_BYTES)?
            }
            _ => return Ok(None),
        };

        let gitdir_root = SafeRoot::open(gitdir)?;
        let worktree_config_bytes = match gitdir_root.lstat_kind(Path::new("config.worktree"))? {
            Some((_, SafeFileType::Regular)) => {
                Some(gitdir_root.read_capped(Path::new("config.worktree"), MAX_GIT_CONFIG_BYTES)?)
            }
            Some(_) => return Ok(None),
            None => None,
        };

        let tmp_gitdir_guard = PrivateTempDir::new("grove-filter-gitdir")?;
        let tmp_gitdir = canonicalize_best_effort(tmp_gitdir_guard.path());
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(tmp_gitdir.join("objects/info"))?;
        DirBuilder::new()
            .mode(0o700)
            .create(tmp_gitdir.join("info"))?;
        DirBuilder::new()
            .mode(0o700)
            .create(tmp_gitdir.join("refs"))?;

        let tmp_root = SafeRoot::open(&tmp_gitdir)?;
        let head_payload = format!("{}\n", attr_view.head_oid);
        tmp_root.write_atomic_replace(Path::new("HEAD"), head_payload.as_bytes(), 0o600, true)?;
        tmp_root.write_atomic_replace(Path::new("config"), &config_bytes, 0o600, true)?;
        if let Some(wt_cfg) = worktree_config_bytes {
            tmp_root.write_atomic_replace(Path::new("config.worktree"), &wt_cfg, 0o600, true)?;
        }

        let mut alternates_payload = alt_bytes.to_vec();
        alternates_payload.push(b'\n');
        tmp_root.write_atomic_replace(
            Path::new("objects/info/alternates"),
            &alternates_payload,
            0o600,
            true,
        )?;
        tmp_root.write_atomic_replace(
            Path::new("info/attributes"),
            &info_attrs_payload,
            0o600,
            true,
        )?;

        let (scratch_wt_guard, exec_wt) = if !dry_run {
            (None, real_wt.to_path_buf())
        } else if !needs_worktree_for_external_filter {
            (None, attr_view.attr_wt.clone())
        } else {
            let (guard, path) =
                materialize_dry_run_scratch_wt(git, &tmp_gitdir, &attr_view.head_oid)?;
            (Some(guard), path)
        };

        Ok(Some(Self {
            _tmp_gitdir_guard: tmp_gitdir_guard,
            tmp_gitdir,
            _scratch_wt_guard: scratch_wt_guard,
            exec_wt,
        }))
    }
}

/// Escapes a repository-relative path as a literal root-anchored `.gitattributes` pattern
/// using fnmatch escapes followed by Git C-style quoting.
fn gitattr_escape_root_pattern(rel_bytes: &[u8]) -> Vec<u8> {
    let mut fnmatch_escaped = Vec::with_capacity(rel_bytes.len() + 8);
    for &b in rel_bytes {
        if matches!(b, b'*' | b'?' | b'[' | b'\\') {
            fnmatch_escaped.push(b'\\');
        }
        fnmatch_escaped.push(b);
    }

    let mut out = Vec::with_capacity(fnmatch_escaped.len() + 8);
    out.extend_from_slice(b"\"/");
    for b in fnmatch_escaped {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' => out.extend_from_slice(b"\\\""),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1f | 0x7f..=0xff => {
                use std::io::Write as _;
                let _ = write!(&mut out, "\\{b:03o}");
            }
            _ => out.push(b),
        }
    }
    out.push(b'"');
    out
}

fn push_pinned_attr_token(out: &mut Vec<u8>, attr_name: &str, val: &str) {
    out.push(b' ');
    match val {
        "unspecified" => {
            out.push(b'!');
            out.extend_from_slice(attr_name.as_bytes());
        }
        "unset" => {
            out.push(b'-');
            out.extend_from_slice(attr_name.as_bytes());
        }
        "set" => {
            out.extend_from_slice(attr_name.as_bytes());
        }
        other => {
            out.extend_from_slice(attr_name.as_bytes());
            out.push(b'=');
            out.extend_from_slice(other.as_bytes());
        }
    }
}

fn build_pinned_info_attributes(
    git: &GitRunner,
    gitdir: &Path,
    attr_view: &VerifiedAttrView,
    candidate_paths: &[PathBuf],
) -> Result<Option<(Vec<u8>, bool)>, GroveError> {
    if candidate_paths.is_empty() {
        return Ok(Some((Vec::new(), false)));
    }

    let mut stdin = Vec::new();
    for rel in candidate_paths {
        stdin.extend_from_slice(rel.as_os_str().as_bytes());
        stdin.push(0);
    }

    let mut args: Vec<&OsStr> = vec![
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
        OsStr::new("--work-tree"),
        attr_view.attr_wt.as_os_str(),
        OsStr::new("-c"),
        OsStr::new("core.attributesfile=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("attr.tree="),
        OsStr::new("check-attr"),
        OsStr::new("--stdin"),
        OsStr::new("-z"),
    ];
    for attr in CONVERSION_ATTRS {
        args.push(OsStr::new(attr));
    }
    args.push(OsStr::new("--"));

    let out = git.run_with_env_and_stdin(
        GitMode::ReadOnly,
        &attr_view.attr_wt,
        &[
            ("GIT_ATTR_NOSYSTEM", OsStr::new("1")),
            ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
        ],
        &args,
        &stdin,
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git check-attr conversion attributes failed in {}: {}",
            gitdir.display(),
            out.stderr_lossy().trim()
        )));
    }

    parse_and_format_pinned_info_attributes(&out.stdout, candidate_paths)
}

fn parse_and_format_pinned_info_attributes(
    stdout: &[u8],
    candidate_paths: &[PathBuf],
) -> Result<Option<(Vec<u8>, bool)>, GroveError> {
    let Some(without_trailing_nul) = stdout.strip_suffix(b"\0") else {
        return Ok(None);
    };
    let fields: Vec<&[u8]> = without_trailing_nul.split(|&b| b == 0).collect();
    let expected_records = candidate_paths.len() * CONVERSION_ATTRS.len();
    if fields.len() != expected_records * 3 {
        return Ok(None);
    }

    let mut payload = Vec::new();
    let mut needs_worktree_for_external_filter = false;

    for (path_idx, rel) in candidate_paths.iter().enumerate() {
        let rel_bytes = rel.as_os_str().as_bytes();
        let base = path_idx * CONVERSION_ATTRS.len() * 3;
        let mut attr_vals: [&str; 7] = [""; 7];

        for (attr_idx, attr_name) in CONVERSION_ATTRS.iter().enumerate() {
            let off = base + attr_idx * 3;
            let [got_path, got_attr, got_val] = [fields[off], fields[off + 1], fields[off + 2]];
            if got_path != rel_bytes || got_attr != attr_name.as_bytes() {
                return Ok(None);
            }
            let Ok(val_str) = std::str::from_utf8(got_val) else {
                return Ok(None);
            };
            if val_str.is_empty() || val_str.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
                return Ok(None);
            }
            attr_vals[attr_idx] = val_str;
        }

        let filter_val = attr_vals[0];
        if !matches!(filter_val, "unspecified" | "unset" | "set") {
            needs_worktree_for_external_filter = true;
        }

        payload.extend_from_slice(&gitattr_escape_root_pattern(rel_bytes));
        // Pin `binary` before `text` so `text`'s verified state overrides `binary`'s `-text` macro.
        push_pinned_attr_token(&mut payload, CONVERSION_ATTRS[6], attr_vals[6]);
        for idx in 0..6 {
            push_pinned_attr_token(&mut payload, CONVERSION_ATTRS[idx], attr_vals[idx]);
        }
        payload.push(b'\n');
    }

    Ok(Some((payload, needs_worktree_for_external_filter)))
}

fn materialize_dry_run_scratch_wt(
    git: &GitRunner,
    tmp_gitdir: &Path,
    head_oid: &str,
) -> Result<(PrivateTempDir, PathBuf), GroveError> {
    let ls_out = git.run_with_env_and_stdin(
        GitMode::PreTrust,
        tmp_gitdir,
        &[("GIT_NO_LAZY_FETCH", OsStr::new("1"))],
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            tmp_gitdir.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("--full-tree"),
            OsStr::new("-z"),
            OsStr::new(head_oid),
        ],
        &[],
    )?;
    if !ls_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git ls-tree for dry-run scratch worktree failed: {}",
            ls_out.stderr_lossy().trim()
        )));
    }

    let mut file_count = 0usize;
    let mut tree_blob_oids: Vec<String> = Vec::new();
    let mut unique_oids: Vec<String> = Vec::new();
    let mut seen_oids = HashSet::new();

    for rec in ls_out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        file_count += 1;
        if file_count > MAX_DRY_RUN_SCRATCH_WT_FILES {
            return Err(GroveError::SafetyRefusal(format!(
                "dry-run scratch worktree exceeds safety cap ({file_count} > {MAX_DRY_RUN_SCRATCH_WT_FILES} entries)"
            )));
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            return Err(GroveError::Operational(
                "malformed ls-tree record while sizing dry-run scratch worktree".into(),
            ));
        };
        let Ok(meta_str) = std::str::from_utf8(&rec[..tab_pos]) else {
            return Err(GroveError::Operational(
                "non-UTF-8 ls-tree metadata while sizing dry-run scratch worktree".into(),
            ));
        };
        let mut parts = meta_str.split_whitespace();
        let (Some(_mode), Some(obj_type), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(GroveError::Operational(
                "unexpected ls-tree metadata columns while sizing dry-run scratch worktree".into(),
            ));
        };
        if obj_type == "blob" {
            let oid_str = oid.to_string();
            if seen_oids.insert(oid_str.clone()) {
                unique_oids.push(oid_str.clone());
            }
            tree_blob_oids.push(oid_str);
        }
    }

    if !unique_oids.is_empty() {
        let mut blob_stdin = Vec::new();
        for oid in &unique_oids {
            blob_stdin.extend_from_slice(oid.as_bytes());
            blob_stdin.push(b'\n');
        }
        let mut oid_sizes = std::collections::HashMap::with_capacity(unique_oids.len());
        let mut check_cmd = build_git_command(git, GitMode::PreTrust, tmp_gitdir)?;
        check_cmd.env("GIT_NO_LAZY_FETCH", "1");
        check_cmd.args([
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            tmp_gitdir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("--batch-check=%(objectname) %(objecttype) %(objectsize)"),
        ]);
        let all_blobs_local = run_git_stdout_stream(
            check_cmd,
            &blob_stdin,
            "git cat-file --batch-check for dry-run scratch worktree",
            |stdout| {
                let mut reader = BufReader::new(stdout);
                for expected_oid in &unique_oids {
                    let Some((line, overflow)) =
                        read_line_capped(&mut reader, MAX_CAT_FILE_HEADER_BYTES)?
                    else {
                        return Ok(StreamAction::TruncatedEof);
                    };
                    if overflow {
                        return Ok(StreamAction::Declined);
                    }
                    let Some(size) = parse_cat_file_header_line(&line, expected_oid) else {
                        return Ok(StreamAction::Declined);
                    };
                    oid_sizes.insert(expected_oid.clone(), size);
                }
                if read_line_capped(&mut reader, MAX_CAT_FILE_HEADER_BYTES)?.is_some() {
                    return Ok(StreamAction::Declined);
                }
                Ok(StreamAction::Complete)
            },
        )?;
        if !all_blobs_local {
            return Err(GroveError::SafetyRefusal(
                "dry-run scratch worktree missing local blob(s) in HEAD".into(),
            ));
        }

        let mut total_bytes = 0u64;
        for oid in &tree_blob_oids {
            let size = oid_sizes.get(oid).copied().unwrap_or(0);
            total_bytes = total_bytes.saturating_add(size);
            if total_bytes > MAX_DRY_RUN_SCRATCH_WT_BYTES {
                return Err(GroveError::SafetyRefusal(format!(
                    "dry-run scratch worktree exceeds safety cap ({total_bytes} > {MAX_DRY_RUN_SCRATCH_WT_BYTES} bytes)"
                )));
            }
        }
    }

    let scratch_wt_guard = PrivateTempDir::new("grove-dry-run-wt")?;
    let scratch_wt = canonicalize_best_effort(scratch_wt_guard.path());
    let scratch_index = tmp_gitdir.join("scratch.index");

    let filter_args = git.disable_all_filter_args(tmp_gitdir)?;
    let filter_os_args: Vec<&OsStr> = filter_args.iter().map(OsStr::new).collect();

    let mut read_tree_args: Vec<&OsStr> = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        tmp_gitdir.as_os_str(),
        OsStr::new("-c"),
        OsStr::new("core.bare=false"),
        OsStr::new("-c"),
        OsStr::new("core.sparseCheckout=false"),
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("core.attributesfile=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("attr.tree="),
    ];
    read_tree_args.extend_from_slice(&filter_os_args);
    read_tree_args.extend_from_slice(&[OsStr::new("read-tree"), OsStr::new(head_oid)]);

    let rt_out = git.run_with_env_and_stdin(
        GitMode::ReadOnly,
        tmp_gitdir,
        &[
            ("GIT_INDEX_FILE", scratch_index.as_os_str()),
            ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
            ("GIT_ATTR_NOSYSTEM", OsStr::new("1")),
        ],
        &read_tree_args,
        &[],
    )?;
    if !rt_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git read-tree for dry-run scratch worktree failed: {}",
            rt_out.stderr_lossy().trim()
        )));
    }

    let mut checkout_args: Vec<&OsStr> = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        tmp_gitdir.as_os_str(),
        OsStr::new("--work-tree"),
        scratch_wt.as_os_str(),
        OsStr::new("-c"),
        OsStr::new("core.bare=false"),
        OsStr::new("-c"),
        OsStr::new("core.sparseCheckout=false"),
        OsStr::new("-c"),
        OsStr::new("core.autocrlf=false"),
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("core.attributesfile=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("attr.tree="),
    ];
    checkout_args.extend_from_slice(&filter_os_args);
    checkout_args.extend_from_slice(&[
        OsStr::new("checkout-index"),
        OsStr::new("-a"),
        OsStr::new("-f"),
    ]);

    let co_out = git.run_with_env_and_stdin(
        GitMode::ReadOnly,
        &scratch_wt,
        &[
            ("GIT_INDEX_FILE", scratch_index.as_os_str()),
            ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
            ("GIT_ATTR_NOSYSTEM", OsStr::new("1")),
        ],
        &checkout_args,
        &[],
    )?;
    if !co_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git checkout-index for dry-run scratch worktree failed: {}",
            co_out.stderr_lossy().trim()
        )));
    }

    Ok((scratch_wt_guard, scratch_wt))
}

fn apply_isolated_filter_args_and_env(cmd: &mut Command, filter_ctx: &IsolatedFilterContext) {
    cmd.env("GIT_ATTR_NOSYSTEM", "1");
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd.args([
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        filter_ctx.tmp_gitdir.as_os_str(),
        OsStr::new("--work-tree"),
        filter_ctx.exec_wt.as_os_str(),
        OsStr::new("-c"),
        OsStr::new("core.bare=false"),
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("core.attributesfile=/dev/null"),
        OsStr::new("-c"),
        OsStr::new("attr.tree="),
        OsStr::new("-c"),
        OsStr::new("diff.external="),
        OsStr::new("-c"),
        OsStr::new("core.pager=cat"),
    ]);
}

fn read_capped_and_drain<R: Read>(mut reader: R, cap: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((out, truncated))
}

fn compare_reader_to_file<R: Read>(mut reader: R, file: &mut File) -> io::Result<bool> {
    file.seek(SeekFrom::Start(0))?;
    let mut r_buf = vec![0u8; STREAM_BUF_SIZE];
    let mut f_buf = vec![0u8; STREAM_BUF_SIZE];
    let mut matches = true;

    loop {
        let n = match reader.read(&mut r_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if matches {
            let mut filled = 0;
            while filled < n {
                match file.read(&mut f_buf[filled..n]) {
                    Ok(0) => {
                        matches = false;
                        break;
                    }
                    Ok(m) => filled += m,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
            if matches && f_buf[..n] != r_buf[..n] {
                matches = false;
            }
        }
    }

    if matches {
        loop {
            match file.read(&mut f_buf[..1]) {
                Ok(0) => break,
                Ok(_) => {
                    matches = false;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    Ok(matches)
}

fn run_hash_object_stream(
    mut cmd: Command,
    file: &mut File,
    label: &str,
) -> Result<String, GroveError> {
    file.seek(SeekFrom::Start(0))?;
    let stdin_file = file.try_clone()?;
    cmd.stdin(Stdio::from(stdin_file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| GroveError::Operational(format!("{label}: missing stdout pipe")))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| GroveError::Operational(format!("{label}: missing stderr pipe")))?;

    let (out_res, err_res) = std::thread::scope(|s| {
        let err_handle = s.spawn(move || read_capped_and_drain(stderr, MAX_GIT_STDERR_BYTES));
        let out_res = read_capped_and_drain(stdout, MAX_GIT_OID_STDOUT_BYTES);
        let err_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr reader thread panicked")));
        (out_res, err_res)
    });

    let status = child.wait()?;
    let (stdout_bytes, stdout_truncated) = out_res?;
    let (stderr_bytes, _) = err_res?;
    if !status.success() {
        return Err(GroveError::Operational(format!(
            "{label} failed: {}",
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    if stdout_truncated {
        return Err(GroveError::Operational(format!(
            "{label} returned unexpectedly large stdout"
        )));
    }
    let oid = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if oid.is_empty() {
        return Err(GroveError::Operational(format!(
            "{label} returned empty object id"
        )));
    }
    Ok(oid)
}

fn hash_object_raw_bytes(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    bytes: &[u8],
) -> Result<String, GroveError> {
    let out = git.run_with_stdin(
        GitMode::PreTrust,
        worktree_path,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            worktree_path.as_os_str(),
            OsStr::new("hash-object"),
            OsStr::new("--no-filters"),
            OsStr::new("--stdin"),
        ],
        bytes,
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git hash-object --no-filters failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn hash_object_raw_file(
    git: &GitRunner,
    gitdir: &Path,
    worktree_path: &Path,
    file: &mut File,
) -> Result<String, GroveError> {
    let mut cmd = build_git_command(git, GitMode::PreTrust, worktree_path)?;
    cmd.args([
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
        OsStr::new("--work-tree"),
        worktree_path.as_os_str(),
        OsStr::new("hash-object"),
        OsStr::new("--no-filters"),
        OsStr::new("--stdin"),
    ]);
    run_hash_object_stream(cmd, file, "git hash-object --no-filters")
}

fn run_hash_object_filtered_file(
    git: &GitRunner,
    filter_ctx: &IsolatedFilterContext,
    write_temp_obj: bool,
    rel: &Path,
    file: &mut File,
) -> Result<String, GroveError> {
    let mut cmd = build_git_command(git, GitMode::ReadOnly, &filter_ctx.exec_wt)?;
    apply_isolated_filter_args_and_env(&mut cmd, filter_ctx);
    cmd.args([OsStr::new("hash-object")]);
    if write_temp_obj {
        cmd.arg(OsStr::new("-w"));
    }
    cmd.args([
        OsStr::new("--filters"),
        OsStr::new("--path"),
        rel.as_os_str(),
        OsStr::new("--stdin"),
    ]);
    let label = if write_temp_obj {
        format!(
            "git hash-object -w --filters (temp objects) for {}",
            rel.display()
        )
    } else {
        format!("git hash-object --filters for {}", rel.display())
    };
    run_hash_object_stream(cmd, file, &label)
}

fn hash_object_filtered_file(
    git: &GitRunner,
    filter_ctx: &IsolatedFilterContext,
    rel: &Path,
    file: &mut File,
) -> Result<String, GroveError> {
    run_hash_object_filtered_file(git, filter_ctx, false, rel, file)
}

fn cat_file_filtered_matches_file(
    git: &GitRunner,
    filter_ctx: &IsolatedFilterContext,
    rel: &Path,
    oid: &str,
    file: &mut File,
) -> Result<bool, GroveError> {
    let mut cmd = build_git_command(git, GitMode::ReadOnly, &filter_ctx.exec_wt)?;
    apply_isolated_filter_args_and_env(&mut cmd, filter_ctx);
    cmd.args([
        OsStr::new("cat-file"),
        OsStr::new("--filters"),
        OsStr::new("--path"),
        rel.as_os_str(),
        OsStr::new(oid),
    ]);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| GroveError::Operational("missing git cat-file stdout pipe".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| GroveError::Operational("missing git cat-file stderr pipe".into()))?;

    let (cmp_res, stderr_res) = std::thread::scope(|s| {
        let err_handle = s.spawn(move || read_capped_and_drain(stderr, MAX_GIT_STDERR_BYTES));
        let cmp_res = compare_reader_to_file(stdout, file);
        let stderr_res = err_handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("stderr reader thread panicked")));
        (cmp_res, stderr_res)
    });

    let status = child.wait()?;
    let (stderr_bytes, _) = stderr_res?;
    if !status.success() {
        return Err(GroveError::Operational(format!(
            "git cat-file --filters failed for {}: {}",
            rel.display(),
            String::from_utf8_lossy(&stderr_bytes).trim()
        )));
    }
    Ok(cmp_res?)
}

fn roundtrip_clean_smudge_matches_file(
    git: &GitRunner,
    filter_ctx: &IsolatedFilterContext,
    rel: &Path,
    file: &mut File,
) -> Result<bool, GroveError> {
    let tmp_oid = run_hash_object_filtered_file(git, filter_ctx, true, rel, file)?;
    cat_file_filtered_matches_file(git, filter_ctx, rel, &tmp_oid, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disposable_matcher_handles_builtins_monorepo_and_user_globs() {
        let user = vec!["custom-gen".to_string(), "out/*.tmp".to_string()];
        let m = DisposableMatcher::new(&user);

        assert!(m.matches(Path::new("node_modules")));
        assert!(m.matches(Path::new("apps/web/node_modules")));
        assert!(m.matches(Path::new(".next")));
        assert!(m.matches(Path::new("apps/web/.next")));
        assert!(m.matches(Path::new("next-env.d.ts")));
        assert!(m.matches(Path::new("apps/web/next-env.d.ts")));
        assert!(m.matches(Path::new(".husky/_")));
        assert!(m.matches(Path::new("apps/web/.husky/_")));
        assert!(m.matches(Path::new("vendor/bundle")));
        assert!(m.matches(Path::new("services/api/vendor/bundle")));
        assert!(m.matches(Path::new("log/test.log")));
        assert!(m.matches(Path::new("tmp/cache")));
        assert!(m.matches(Path::new("tmp/cache/sub")));
        assert!(m.matches(Path::new("tmp/local_secret.txt")));
        assert!(m.matches(Path::new("custom-gen")));
        assert!(m.matches(Path::new("out/a.tmp")));

        assert!(!m.matches(Path::new("tmp")));
        assert!(!m.matches(Path::new("tmp/notes.txt")));
        assert!(!m.matches(Path::new("log")));
        assert!(!m.matches(Path::new("log/notes.txt")));
        assert!(!m.matches(Path::new(".claude")));
        assert!(!m.matches(Path::new("prisma/dev.db")));
    }

    #[test]
    fn protected_leaf_enforces_exact_exemptions() {
        let ignore = PathPatternMatcher::new(&["dist/exempt.db".to_string()]);
        assert!(is_protected_leaf(Path::new("build/dev.sqlite"), &ignore));
        assert!(is_protected_leaf(Path::new("build/dev.sqlite3"), &ignore));
        assert!(is_protected_leaf(Path::new("build/app.db"), &ignore));
        assert!(is_protected_leaf(Path::new("build/.env.local"), &ignore));
        assert!(is_protected_leaf(Path::new("build/server.pem"), &ignore));
        assert!(is_protected_leaf(Path::new("build/server.key"), &ignore));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/data/dev.sqlite"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/dev.db"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/.env-cache.sqlite"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/.env.sqlite3"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/.env.db"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/.env.key"),
            &ignore
        ));
        assert!(is_protected_leaf(
            Path::new(".next/standalone/.env.pem"),
            &ignore
        ));
        assert!(is_protected_leaf(Path::new("data/dev.sqlite"), &ignore));

        // Exact exemptions
        assert!(!is_protected_leaf(
            Path::new("build/XCBuildData/build.db"),
            &ignore
        ));
        assert!(!is_protected_leaf(
            Path::new("XCBuildData/build.db"),
            &ignore
        ));
        assert!(!is_protected_leaf(
            Path::new(".next/standalone/.env.local"),
            &ignore
        ));
        assert!(!is_protected_leaf(
            Path::new("apps/web/.next/standalone/.env.production"),
            &ignore
        ));
        assert!(!is_protected_leaf(Path::new("dist/exempt.db"), &ignore));
        assert!(!is_protected_leaf(Path::new("build/app.js"), &ignore));

        // Non-UTF-8 protected leaf inside a Bucket-1 dir is still detected
        let non_utf8 = PathBuf::from(OsStr::from_bytes(b"build/bad\xff.sqlite"));
        assert!(is_protected_leaf(&non_utf8, &ignore));
    }

    #[test]
    fn porcelain_v1_parser_skips_rename_second_token() {
        let raw = b"R  new.txt\0!! fake-old.txt\0!! real-ignored.txt\0!! dir/\0";
        let parsed = parse_porcelain_v1_ignored(raw);
        assert_eq!(
            parsed,
            vec![PathBuf::from("real-ignored.txt"), PathBuf::from("dir")]
        );
    }

    #[test]
    fn has_package_store_ancestor_distinguishes_package_stores_from_build_dirs() {
        assert!(has_package_store_ancestor(Path::new(
            "vendor/bundle/cacert.pem"
        )));
        assert!(has_package_store_ancestor(Path::new(
            "apps/api/vendor/bundle/gems/a/cert.pem"
        )));
        assert!(has_package_store_ancestor(Path::new(
            "node_modules/pkg/cert.pem"
        )));
        assert!(has_package_store_ancestor(Path::new("venv/cacert.pem")));
        assert!(has_package_store_ancestor(Path::new(
            ".next/standalone/node_modules/pkg/cert.pem"
        )));
        assert!(!has_package_store_ancestor(Path::new(
            "tmp/storage/development.sqlite3"
        )));
        assert!(!has_package_store_ancestor(Path::new(
            ".next/standalone/data/dev.sqlite"
        )));
        assert!(!has_package_store_ancestor(Path::new("build/dev.sqlite")));
    }

    #[test]
    fn is_nested_git_or_registered_wt_propagates_permission_and_symlink_errors() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).expect("mkdir node_modules");
        std::fs::set_permissions(&nm, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");

        let root = SafeRoot::open(tmp.path()).expect("open root");
        let err =
            is_nested_git_or_registered_wt_raw(&root, Path::new("node_modules"), &HashSet::new())
                .expect_err("unreadable dir must fail closed");

        // Restore permissions before asserting so TempDir cleanup always succeeds.
        std::fs::set_permissions(&nm, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
        assert!(matches!(
            err,
            GroveError::Io(ref io_err) if io_err.kind() == io::ErrorKind::PermissionDenied
        ));

        // Symlinked package store dir must fail closed with SafetyRefusal.
        let ext = tempfile::TempDir::new().expect("ext tempdir");
        let link_path = tmp.path().join("linked_nm");
        std::os::unix::fs::symlink(ext.path(), &link_path).expect("symlink");
        let sym_err =
            is_nested_git_or_registered_wt_raw(&root, Path::new("linked_nm"), &HashSet::new())
                .expect_err("symlinked dir must fail closed");
        assert!(matches!(sym_err, GroveError::SafetyRefusal(_)));
    }

    #[test]
    fn parse_check_attr_filter_z_handles_complete_triples_and_trailing_incomplete_group() {
        let drivers = HashSet::from(["custom".to_string()]);
        let raw =
            b"a.txt\0filter\0custom\0b.txt\0filter\0lfs\0c.txt\0filter\0custom\0trailing\0partial";
        let matched = parse_check_attr_filter_z(raw, &drivers);
        assert_eq!(
            matched,
            HashSet::from([PathBuf::from("a.txt"), PathBuf::from("c.txt")])
        );
    }

    #[test]
    fn path_from_git_output_bytes_preserves_non_utf8_bytes() {
        let parsed = path_from_git_output_bytes(b"/tmp/repo_\xff_common/.git\r\n");
        assert_eq!(parsed.as_os_str().as_bytes(), b"/tmp/repo_\xff_common/.git");
    }

    #[test]
    fn gitattr_escape_root_pattern_escapes_special_characters_and_non_utf8() {
        assert_eq!(
            gitattr_escape_root_pattern(b"sub/file *?[]\\\"#\t!\xff.txt"),
            br##""/sub/file \\*\\?\\[]\\\\\"#\t!\377.txt""##
        );
    }

    #[test]
    fn stream_attr_blobs_into_root_declines_oversized_stream_without_buffering() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root_dir = tmp.path().join("attr_root");
        std::fs::create_dir_all(&root_dir).expect("mkdir attr_root");
        let attr_root = SafeRoot::open(&root_dir).expect("open attr_root");

        let oid = "1111111111111111111111111111111111111111";
        let oversized = MAX_ATTR_SNAPSHOT_BYTES + 1024;
        let fake_git = tmp.path().join("fake-git.sh");
        let script = format!(
            "#!/bin/sh\ncase \"$*\" in\n  *\"cat-file --batch\"*)\n    printf '%s blob %s\\n' '{oid}' '{oversized}'\n    exit 0\n    ;;\n  *\"config\"*)\n    exit 1\n    ;;\nesac\nexit 0\n"
        );
        std::fs::write(&fake_git, script).expect("write fake git");
        std::fs::set_permissions(&fake_git, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake git");

        let git = GitRunner::with_binary(&fake_git);
        let entries = vec![(oid.to_string(), PathBuf::from(".gitattributes"))];
        let stdin = format!("{oid}\n");
        let ok = stream_attr_blobs_into_root(
            &git,
            tmp.path(),
            tmp.path(),
            &entries,
            stdin.as_bytes(),
            &attr_root,
        )
        .expect("stream_attr_blobs_into_root must decline cleanly");
        assert!(
            !ok,
            "oversized header in cat-file --batch stream must be declined before allocating"
        );
        assert!(
            !root_dir.join(".gitattributes").exists(),
            "declined snapshot must not write .gitattributes"
        );
    }
}
