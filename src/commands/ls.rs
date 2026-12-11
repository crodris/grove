use crate::classifier::{
    classify_harness_origin, is_protected_worktree, HarnessOrigin, PrivateTempDir,
};
use crate::config::{
    read_json, CliOverrides, EffectiveConfig, GroveHome, RepoEnrollment, RepoGroveToml,
    SavedManifest, UserConfig, STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, Gate0Result};
use crate::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolved_env_source, GitMode,
    GitRunner, WorktreeInfo,
};
use crate::hydrate::SanitizedToolEnv;
use crate::ports::{lookup_existing_slot_readonly, SlotRequest};
use crate::safe_fs::SafeRoot;
use crate::{canonicalize_best_effort, home_dir, resolve_target_dir, scrub_git_command_env};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Retention age threshold for `$GROVE_HOME/saved/` notices (§5.2: 30 days).
pub(crate) const SAVED_RETENTION_MAX_AGE_DAYS: u64 = 30;
pub(crate) const SAVED_RETENTION_MAX_AGE_SECS: u64 = SAVED_RETENTION_MAX_AGE_DAYS * 86_400;

/// Retention total-size threshold for `$GROVE_HOME/saved/` notices (§5.2: 1 GiB).
pub(crate) const SAVED_RETENTION_MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum `.grove.toml` size read during read-only inspection (2 MiB).
const MAX_GROVE_TOML_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum directory depth walked by `grove ls --size` and saved-store sizing.
const MAX_SIZE_WALK_DEPTH: usize = 64;

/// Summary of saved rescue snapshots under `$GROVE_HOME/saved/` (§5.2, §6.2, §6.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SavedSnapshotsSummary {
    pub dir: PathBuf,
    pub count: usize,
    pub total_bytes: u64,
    pub older_than_30_days: usize,
    pub oldest_age_days: Option<u64>,
    pub retention_notice: Option<String>,
}

impl SavedSnapshotsSummary {
    pub(crate) fn exceeds_age_threshold(&self) -> bool {
        self.older_than_30_days > 0
    }

    pub(crate) fn exceeds_size_threshold(&self) -> bool {
        self.total_bytes > SAVED_RETENTION_MAX_BYTES
    }

    pub(crate) fn needs_retention_notice(&self) -> bool {
        self.exceeds_age_threshold() || self.exceeds_size_threshold()
    }

    pub(crate) fn is_non_empty(&self) -> bool {
        self.count > 0 || self.total_bytes > 0
    }

    fn compute_retention_notice(&self) -> Option<String> {
        if !self.needs_retention_notice() {
            return None;
        }
        let mut reasons = Vec::new();
        if self.exceeds_age_threshold() {
            let oldest = self
                .oldest_age_days
                .unwrap_or(SAVED_RETENTION_MAX_AGE_DAYS + 1);
            reasons.push(format!(
                "{} snapshot(s) older than {} days (oldest: {}d)",
                self.older_than_30_days, SAVED_RETENTION_MAX_AGE_DAYS, oldest
            ));
        }
        if self.exceeds_size_threshold() {
            reasons.push(format!(
                "total size {} exceeds 1 GiB",
                format_bytes(self.total_bytes)
            ));
        }
        Some(format!(
            "saved snapshots in {} exceed retention threshold ({}); run `grove restore --prune-older-than 30d` to reclaim space.",
            self.dir.display(),
            reasons.join("; ")
        ))
    }
}

/// Optional GitHub pull request metadata returned when `--pr` is passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PrInfo {
    number: u64,
    state: String,
    url: String,
}

#[derive(Debug, Deserialize)]
struct GhPrRecord {
    #[serde(rename = "headRefName")]
    head_ref_name: String,
    number: u64,
    state: String,
    url: String,
}

/// Single worktree row for `grove ls` (table and `--json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LsWorktreeRow {
    repo_id: Option<String>,
    path: PathBuf,
    gitdir: PathBuf,
    branch: Option<String>,
    head_oid: Option<String>,
    origin: HarnessOrigin,
    is_primary: bool,
    bare: bool,
    detached: bool,
    prunable: bool,
    locked: bool,
    lock_reason: Option<String>,
    dirty: Option<bool>,
    hydrated: bool,
    status: String,
    slot: Option<u16>,
    ports: BTreeMap<String, u16>,
    size_bytes: Option<u64>,
    pr: Option<PrInfo>,
}

#[derive(Debug, Serialize)]
struct LsJsonOutput {
    version: u32,
    all: bool,
    worktrees: Vec<LsWorktreeRow>,
    saved: SavedSnapshotsSummary,
}

/// Executes `grove ls [--all] [--json] [--pr] [--size]` (§6.2).
///
/// Strictly read-only, offline, and fast by default:
/// - Performs ZERO writes to `<gitdir>`, `<common-dir>`, worktrees, or `$GROVE_HOME`.
/// - Performs ZERO network / `gh` calls unless `--pr` is explicitly passed.
/// - Performs ZERO worktree disk-size walks unless `--size` is explicitly passed.
/// - Handles `prunable` worktrees cleanly without `ENOENT`.
/// - Prints `$GROVE_HOME/saved/` summary footer when non-zero, plus a retention notice
///   whenever saved snapshots exceed 30 days or 1 GiB.
pub fn exec(
    global_repo: Option<&Path>,
    all: bool,
    json: bool,
    pr: bool,
    size: bool,
) -> Result<(), GroveError> {
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    run_ls_to_writers(global_repo, all, json, pr, size, &mut stdout, &mut stderr)
}

pub(crate) fn run_ls_to_writers(
    global_repo: Option<&Path>,
    all: bool,
    json: bool,
    pr: bool,
    size: bool,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
) -> Result<(), GroveError> {
    let home = GroveHome::resolve_readonly()?;
    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let git = GitRunner::new();
    let user_home = home_dir();
    let t3_worktrees_dir = std::env::var_os("T3_WORKTREES_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let mut rows = Vec::new();

    if all {
        for (repo_id, enrollment) in &user_config.repos {
            let common_dir = &enrollment.canonical_common_dir;
            if !common_dir.exists() {
                let _ = writeln!(
                    err_out,
                    "grove: warning: skipping enrolled repo `{repo_id}` with missing git dir {}",
                    common_dir.display()
                );
                continue;
            }
            match collect_repo_rows(
                &home,
                &user_config,
                &git,
                common_dir,
                Some(repo_id.as_str()),
                Some(enrollment),
                user_home.as_deref(),
                t3_worktrees_dir.as_deref(),
                pr,
                size,
                err_out,
            ) {
                Ok(mut repo_rows) => rows.append(&mut repo_rows),
                Err(err) => {
                    let _ = writeln!(
                        err_out,
                        "grove: warning: failed to inspect enrolled repo `{repo_id}` ({}): {err}",
                        common_dir.display()
                    );
                }
            }
        }
    } else {
        let target_dir = resolve_target_dir(global_repo)?;
        if !target_dir.exists() {
            return Err(GroveError::Operational(format!(
                "target path does not exist: {}",
                target_dir.display()
            )));
        }

        let (common_dir, repo_id, enrollment) = match check_gate0_pure_rust(
            &target_dir,
            &user_config,
        )? {
            Gate0Result::Enrolled {
                repo_id,
                enrollment,
                common_dir,
                ..
            } => (common_dir, Some(repo_id), Some(enrollment)),
            Gate0Result::MovedPath {
                repo_id,
                expected,
                actual,
            } => {
                let _ = writeln!(
                    err_out,
                    "grove: notice: enrolled repo `{repo_id}` moved from {} to {}; re-run `grove init` to update enrollment",
                    expected.display(),
                    actual.display()
                );
                let enrollment = user_config.repos.get(&repo_id).cloned();
                (actual, Some(repo_id), enrollment)
            }
            Gate0Result::ForgedBacklink => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing forged or symlinked .git metadata at {}",
                    target_dir.display()
                )));
            }
            Gate0Result::Unenrolled => {
                let Some(common_dir) = discover_common_dir_pretrust(&git, &target_dir)? else {
                    return Err(GroveError::Operational(format!(
                        "not inside a Git repository: {}",
                        target_dir.display()
                    )));
                };
                (common_dir, None, None)
            }
        };

        rows = collect_repo_rows(
            &home,
            &user_config,
            &git,
            &common_dir,
            repo_id.as_deref(),
            enrollment.as_ref(),
            user_home.as_deref(),
            t3_worktrees_dir.as_deref(),
            pr,
            size,
            err_out,
        )?;
    }

    let saved = summarize_saved_snapshots(&home);

    if json {
        let payload = LsJsonOutput {
            version: STATE_SCHEMA_VERSION,
            all,
            worktrees: rows,
            saved,
        };
        let rendered = serde_json::to_string_pretty(&payload).map_err(|err| {
            GroveError::Operational(format!("failed to serialize ls JSON: {err}"))
        })?;
        writeln!(out, "{rendered}")?;
        return Ok(());
    }

    render_ls_table(&rows, &saved, all, pr, size, out)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_repo_rows(
    home: &GroveHome,
    user_config: &UserConfig,
    git: &GitRunner,
    common_dir: &Path,
    repo_id: Option<&str>,
    enrollment: Option<&RepoEnrollment>,
    user_home: Option<&Path>,
    t3_worktrees_dir: Option<&Path>,
    pr: bool,
    size: bool,
    err_out: &mut dyn Write,
) -> Result<Vec<LsWorktreeRow>, GroveError> {
    let worktrees = list_worktrees(git, common_dir)?;
    let baseline = resolve_baseline(
        git,
        common_dir,
        enrollment.and_then(|e| e.default_branch.as_deref()),
    )
    .ok();

    let env_source =
        resolved_env_source(&worktrees, enrollment.and_then(|e| e.env_source.as_deref()));
    let bare_primaries = baseline
        .as_ref()
        .map(|b| {
            bare_primary_worktrees(
                &worktrees,
                b,
                enrollment.and_then(|e| e.env_source.as_deref()),
            )
        })
        .unwrap_or_default();

    let tracked_toml = load_declarative_grove_toml_readonly(
        git,
        common_dir,
        baseline.as_ref().map(|b| b.oid.as_str()),
    );
    let effective_cfg = EffectiveConfig::merge(
        user_config,
        repo_id,
        tracked_toml.as_ref(),
        &CliOverrides::default(),
    );

    let pr_map = if pr {
        let fallback_bins = enrollment
            .map(|e| e.fallback_bin_dirs.as_slice())
            .unwrap_or(&[]);
        query_repo_prs_batched(common_dir, &worktrees, fallback_bins, err_out)
    } else {
        HashMap::new()
    };

    let all_canon_paths: Vec<PathBuf> = if size {
        worktrees
            .iter()
            .filter(|w| !w.is_bare && !w.is_prunable)
            .map(|w| canonicalize_best_effort(&w.path))
            .collect()
    } else {
        Vec::new()
    };

    let mut rows = Vec::with_capacity(worktrees.len());

    for wt in &worktrees {
        let is_prunable =
            wt.is_prunable || (!wt.is_bare && fs::symlink_metadata(&wt.path).is_err());
        let origin = classify_harness_origin(wt, user_home, t3_worktrees_dir);
        let is_primary = !wt.is_bare
            && !is_prunable
            && is_protected_worktree(wt, &worktrees, env_source.as_deref(), &bare_primaries);

        let dirty = if is_prunable || wt.is_bare {
            None
        } else {
            is_worktree_dirty_readonly(git, wt)
        };

        let status = format_worktree_status(wt.is_bare, is_prunable, dirty, wt.is_locked);
        let hydrated = fs::symlink_metadata(wt.gitdir.join("grove-hydrated.json")).is_ok();

        let (slot, ports) = if wt.is_bare {
            (None, BTreeMap::new())
        } else if let Some(rid) = repo_id {
            let req = SlotRequest {
                repo_id: rid.to_string(),
                gitdir: wt.gitdir.clone(),
                worktree_path: wt.path.clone(),
                ports_config: effective_cfg.ports.clone(),
                is_primary,
                lock_deadline: None,
            };
            match lookup_existing_slot_readonly(home, &req) {
                Ok(Some(found)) => (Some(found.assignment.slot), found.assignment.vars),
                Ok(None) | Err(_) => (None, BTreeMap::new()),
            }
        } else {
            (None, BTreeMap::new())
        };

        let size_bytes = if size && !wt.is_bare && !is_prunable {
            let self_canon = canonicalize_best_effort(&wt.path);
            let nested_exclude: HashSet<PathBuf> = all_canon_paths
                .iter()
                .filter(|other| *other != &self_canon && other.starts_with(&self_canon))
                .cloned()
                .collect();
            Some(dir_size_readonly_bounded(&self_canon, &nested_exclude, 0))
        } else {
            None
        };

        let branch = wt.short_branch().map(ToString::to_string);
        let pr_info = branch.as_deref().and_then(|b| pr_map.get(b).cloned());

        rows.push(LsWorktreeRow {
            repo_id: repo_id.map(ToString::to_string),
            path: wt.path.clone(),
            gitdir: wt.gitdir.clone(),
            branch,
            head_oid: wt.head_oid.clone(),
            origin,
            is_primary,
            bare: wt.is_bare,
            detached: wt.is_detached,
            prunable: is_prunable,
            locked: wt.is_locked,
            lock_reason: wt.lock_reason.clone(),
            dirty,
            hydrated,
            status,
            slot,
            ports,
            size_bytes,
            pr: pr_info,
        });
    }

    Ok(rows)
}

fn format_worktree_status(
    is_bare: bool,
    is_prunable: bool,
    dirty: Option<bool>,
    is_locked: bool,
) -> String {
    let base = if is_prunable {
        "prunable"
    } else if is_bare {
        "bare"
    } else {
        match dirty {
            Some(true) => "dirty",
            Some(false) => "clean",
            None => "unknown",
        }
    };
    if is_locked {
        format!("{base},locked")
    } else {
        base.to_string()
    }
}

fn discover_common_dir_pretrust(
    git: &GitRunner,
    target_dir: &Path,
) -> Result<Option<PathBuf>, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = out.stdout_lossy();
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(canonicalize_best_effort(Path::new(trimmed))))
}

fn is_worktree_dirty_readonly(git: &GitRunner, wt: &WorktreeInfo) -> Option<bool> {
    let out = git
        .run_with_env_and_stdin(
            GitMode::PreTrust,
            &wt.path,
            &[("GIT_NO_LAZY_FETCH", OsStr::new("1"))],
            &[
                OsStr::new("--git-dir"),
                wt.gitdir.as_os_str(),
                OsStr::new("--work-tree"),
                wt.path.as_os_str(),
                OsStr::new("status"),
                OsStr::new("--porcelain=v1"),
                OsStr::new("-z"),
                OsStr::new("--no-renames"),
                OsStr::new("--untracked-files=normal"),
            ],
            &[],
        )
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(!out.stdout.is_empty())
}

fn resolve_head_oid_no_fetch(git: &GitRunner, common_dir: &Path) -> Option<String> {
    let out = git
        .run_with_env_and_stdin(
            GitMode::ReadOnly,
            common_dir,
            &[("GIT_NO_LAZY_FETCH", OsStr::new("1"))],
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new("HEAD"),
            ],
            &[],
        )
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = out.stdout_lossy().trim().to_string();
    if oid.is_empty() {
        None
    } else {
        Some(oid)
    }
}

fn query_object_format_readonly(git: &GitRunner, common_dir: &Path) -> Option<String> {
    let out = git
        .run(
            GitMode::ReadOnly,
            common_dir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("--show-object-format"),
            ],
        )
        .ok()?;
    if !out.status.success() {
        return Some("sha1".to_string());
    }
    let fmt = out.stdout_lossy().trim().to_string();
    match fmt.as_str() {
        "" | "sha1" => Some("sha1".to_string()),
        "sha256" => Some("sha256".to_string()),
        _ => None,
    }
}

/// Reads tracked `.grove.toml` strictly from the local object store without ever
/// triggering a promisor/lazy fetch or writing objects into `common_dir`.
///
/// Uses an ephemeral isolated bare gitdir under `$TMPDIR` whose `objects/info/alternates`
/// points at `<common_dir>/objects` and whose config has no remotes or
/// `extensions.partialClone`, so lazy fetching is impossible on all supported Git versions
/// (including Git 2.38/2.39, which predate `GIT_NO_LAZY_FETCH`).
fn load_declarative_grove_toml_readonly(
    git: &GitRunner,
    common_dir: &Path,
    baseline_oid: Option<&str>,
) -> Option<RepoGroveToml> {
    let owned_head_oid;
    let commit_oid = match baseline_oid {
        Some(oid) => oid,
        None => {
            owned_head_oid = resolve_head_oid_no_fetch(git, common_dir)?;
            owned_head_oid.as_str()
        }
    };
    if commit_oid.is_empty() || !commit_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let common_objects = canonicalize_best_effort(&common_dir.join("objects"));
    let obj_bytes = common_objects.as_os_str().as_bytes();
    if !obj_bytes.starts_with(b"/")
        || obj_bytes.contains(&b'\n')
        || obj_bytes.contains(&b'\r')
        || obj_bytes.contains(&0)
    {
        return None;
    }

    let object_format = query_object_format_readonly(git, common_dir)?;
    let tmp_bare = PrivateTempDir::new("grove-ls-toml").ok()?;
    let objects_info = tmp_bare.path().join("objects").join("info");
    let refs_dir = tmp_bare.path().join("refs");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&objects_info)
        .ok()?;
    DirBuilder::new().mode(0o700).create(&refs_dir).ok()?;

    let bare_root = SafeRoot::open(tmp_bare.path()).ok()?;
    bare_root
        .write_atomic_replace(Path::new("HEAD"), b"ref: refs/heads/main\n", 0o600, true)
        .ok()?;
    let config_bytes: &[u8] = if object_format == "sha256" {
        b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    } else {
        b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
    };
    bare_root
        .write_atomic_replace(Path::new("config"), config_bytes, 0o600, true)
        .ok()?;
    let mut alternates_payload = obj_bytes.to_vec();
    alternates_payload.push(b'\n');
    bare_root
        .write_atomic_replace(
            Path::new("objects/info/alternates"),
            &alternates_payload,
            0o600,
            true,
        )
        .ok()?;

    let spec = format!("{commit_oid}:.grove.toml");
    let out = git
        .run_with_env_and_stdin(
            GitMode::ReadOnly,
            tmp_bare.path(),
            &[
                ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
                ("GIT_CONFIG_GLOBAL", OsStr::new("/dev/null")),
                ("GIT_CONFIG_NOSYSTEM", OsStr::new("1")),
            ],
            &[
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("-c"),
                OsStr::new("core.pager=cat"),
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                tmp_bare.path().as_os_str(),
                OsStr::new("cat-file"),
                OsStr::new("blob"),
                OsStr::new(&spec),
            ],
            &[],
        )
        .ok()?;
    if !out.status.success() || out.stdout.len() as u64 > MAX_GROVE_TOML_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    RepoGroveToml::parse(text).ok()
}

fn query_repo_prs_batched(
    common_dir: &Path,
    worktrees: &[WorktreeInfo],
    fallback_bins: &[PathBuf],
    err_out: &mut dyn Write,
) -> HashMap<String, PrInfo> {
    let mut repo_roots: Vec<PathBuf> = worktrees
        .iter()
        .filter(|w| !w.is_bare && !w.is_prunable)
        .map(|w| w.path.clone())
        .collect();
    repo_roots.push(common_dir.to_path_buf());
    let tool_env = SanitizedToolEnv::build(
        std::env::var_os("PATH").as_deref(),
        &repo_roots,
        fallback_bins,
    );
    let Some(gh_bin) = tool_env.resolve("gh") else {
        let _ = writeln!(
            err_out,
            "grove: warning: `gh` not found in sanitized PATH; skipping --pr lookup"
        );
        return HashMap::new();
    };

    let probe_dir = worktrees
        .iter()
        .find(|w| !w.is_bare && !w.is_prunable && w.path.exists())
        .map(|w| w.path.as_path())
        .unwrap_or(common_dir);

    let mut cmd = Command::new(&gh_bin);
    scrub_git_command_env(&mut cmd);
    cmd.current_dir(probe_dir)
        .env("PATH", &tool_env.path)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .args([
            "pr",
            "list",
            "--state",
            "all",
            "--limit",
            "200",
            "--json",
            "headRefName,number,state,url",
        ]);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            let _ = writeln!(
                err_out,
                "grove: warning: failed to execute `gh pr list` in {}: {err}",
                probe_dir.display()
            );
            return HashMap::new();
        }
    };
    if !output.status.success() {
        let stderr_msg = String::from_utf8_lossy(&output.stderr);
        let _ = writeln!(
            err_out,
            "grove: warning: `gh pr list` failed in {}: {}",
            probe_dir.display(),
            stderr_msg.trim()
        );
        return HashMap::new();
    }

    let records: Vec<GhPrRecord> = match serde_json::from_slice(&output.stdout) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = writeln!(
                err_out,
                "grove: warning: failed to parse `gh pr list` output: {err}"
            );
            return HashMap::new();
        }
    };

    let mut by_branch: HashMap<String, PrInfo> = HashMap::new();
    for rec in records {
        let candidate = PrInfo {
            number: rec.number,
            state: rec.state,
            url: rec.url,
        };
        let replace = match by_branch.get(&rec.head_ref_name) {
            None => true,
            Some(existing) => pr_rank(&candidate) > pr_rank(existing),
        };
        if replace {
            by_branch.insert(rec.head_ref_name, candidate);
        }
    }
    by_branch
}

fn pr_rank(pr: &PrInfo) -> (u8, u64) {
    let state_rank = match pr.state.to_ascii_uppercase().as_str() {
        "OPEN" => 3,
        "MERGED" => 2,
        "CLOSED" => 1,
        _ => 0,
    };
    (state_rank, pr.number)
}

fn render_ls_table(
    rows: &[LsWorktreeRow],
    saved: &SavedSnapshotsSummary,
    all: bool,
    show_pr: bool,
    show_size: bool,
    out: &mut dyn Write,
) -> Result<(), GroveError> {
    if rows.is_empty() {
        if all {
            writeln!(
                out,
                "No enrolled repositories found (run `grove init` inside a repository)."
            )?;
        } else {
            writeln!(out, "No worktrees found.")?;
        }
    } else {
        let mut headers: Vec<&str> = Vec::new();
        if all {
            headers.push("REPO");
        }
        headers.extend(["BRANCH", "ORIGIN", "STATUS", "SLOT", "PORTS"]);
        if show_size {
            headers.push("SIZE");
        }
        if show_pr {
            headers.push("PR");
        }
        headers.push("PATH");

        let mut table_rows: Vec<Vec<String>> = Vec::with_capacity(rows.len());
        for row in rows {
            let mut cols = Vec::with_capacity(headers.len());
            if all {
                cols.push(row.repo_id.clone().unwrap_or_else(|| "-".to_string()));
            }
            cols.push(format_branch_label(row));
            cols.push(row.origin.as_str().to_string());
            cols.push(row.status.clone());
            cols.push(
                row.slot
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            );
            cols.push(format_ports_summary(&row.ports));
            if show_size {
                cols.push(
                    row.size_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "-".to_string()),
                );
            }
            if show_pr {
                cols.push(match &row.pr {
                    Some(pr) => format!("#{} ({})", pr.number, pr.state),
                    None => "-".to_string(),
                });
            }
            cols.push(row.path.display().to_string());
            table_rows.push(cols);
        }

        let num_cols = headers.len();
        let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
        for r in &table_rows {
            for (idx, cell) in r.iter().enumerate() {
                if cell.len() > widths[idx] {
                    widths[idx] = cell.len();
                }
            }
        }

        write_aligned_row(out, &headers, &widths, num_cols)?;
        for r in &table_rows {
            let refs: Vec<&str> = r.iter().map(String::as_str).collect();
            write_aligned_row(out, &refs, &widths, num_cols)?;
        }
    }

    if saved.is_non_empty() {
        writeln!(
            out,
            "\nSaved snapshots: {} ({}, {} bytes) in {}",
            saved.count,
            format_bytes(saved.total_bytes),
            saved.total_bytes,
            saved.dir.display()
        )?;
    }
    if let Some(ref notice) = saved.retention_notice {
        writeln!(out, "Notice: {notice}")?;
    }

    Ok(())
}

fn write_aligned_row(
    out: &mut dyn Write,
    cells: &[&str],
    widths: &[usize],
    num_cols: usize,
) -> Result<(), GroveError> {
    for (idx, cell) in cells.iter().enumerate() {
        if idx + 1 == num_cols {
            writeln!(out, "{cell}")?;
        } else {
            write!(out, "{:<width$}  ", cell, width = widths[idx])?;
        }
    }
    Ok(())
}

fn format_branch_label(row: &LsWorktreeRow) -> String {
    if let Some(ref branch) = row.branch {
        return branch.clone();
    }
    if row.bare {
        return "(bare)".to_string();
    }
    if row.detached {
        if let Some(ref oid) = row.head_oid {
            let short = &oid[..oid.len().min(7)];
            return format!("(detached {short})");
        }
        return "(detached)".to_string();
    }
    "(unborn)".to_string()
}

fn format_ports_summary(ports: &BTreeMap<String, u16>) -> String {
    if ports.is_empty() {
        return "-".to_string();
    }
    ports
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------------------
// Shared Read-Only Saved-Store Summary & Formatting Helpers (§5.2, §6.2, §6.7)
// ---------------------------------------------------------------------------

/// Summarizes `$GROVE_HOME/saved/` strictly read-only (zero writes, never follows symlinks).
pub(crate) fn summarize_saved_snapshots(home: &GroveHome) -> SavedSnapshotsSummary {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    summarize_saved_snapshots_at(&home.saved_dir(), now_secs)
}

pub(crate) fn summarize_saved_snapshots_at(
    saved_dir: &Path,
    now_epoch_secs: u64,
) -> SavedSnapshotsSummary {
    let total_bytes = dir_size_readonly_bounded(saved_dir, &HashSet::new(), 0);
    let mut count = 0usize;
    let mut older_than_30_days = 0usize;
    let mut oldest_age_secs: Option<u64> = None;

    // Layout: `$GROVE_HOME/saved/<repo-id>/<branch-id>/<snapshot-id>/manifest.json`.
    for repo_dir in read_non_symlink_subdirs(saved_dir) {
        for branch_dir in read_non_symlink_subdirs(&repo_dir) {
            for snap_dir in read_non_symlink_subdirs(&branch_dir) {
                let manifest_path = snap_dir.join("manifest.json");
                let Ok(lmeta) = fs::symlink_metadata(&manifest_path) else {
                    continue;
                };
                if lmeta.file_type().is_symlink() || !lmeta.is_file() {
                    continue;
                }
                let Ok(manifest) = read_json::<SavedManifest>(&manifest_path) else {
                    continue;
                };
                count += 1;

                let created_secs =
                    parse_iso8601_utc_epoch_secs(&manifest.created_at).or_else(|| {
                        lmeta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                    });

                if let Some(created) = created_secs {
                    let age_secs = now_epoch_secs.saturating_sub(created);
                    if age_secs > SAVED_RETENTION_MAX_AGE_SECS {
                        older_than_30_days += 1;
                    }
                    oldest_age_secs = Some(match oldest_age_secs {
                        Some(prev) => prev.max(age_secs),
                        None => age_secs,
                    });
                }
            }
        }
    }

    let mut summary = SavedSnapshotsSummary {
        dir: saved_dir.to_path_buf(),
        count,
        total_bytes,
        older_than_30_days,
        oldest_age_days: oldest_age_secs.map(|s| s / 86_400),
        retention_notice: None,
    };
    summary.retention_notice = summary.compute_retention_notice();
    summary
}

fn read_non_symlink_subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.starts_with(".staging-")) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink() && meta.is_dir() {
            subdirs.push(path);
        }
    }
    subdirs.sort();
    subdirs
}

/// Strictly read-only, bounded recursive regular-file size walk that never follows symlinks
/// and skips any canonical paths in `exclude_dirs`.
pub(crate) fn dir_size_readonly_bounded(
    dir: &Path,
    exclude_dirs: &HashSet<PathBuf>,
    depth: usize,
) -> u64 {
    if depth > MAX_SIZE_WALK_DEPTH {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !exclude_dirs.is_empty() && exclude_dirs.contains(&p) {
                continue;
            }
            total = total.saturating_add(dir_size_readonly_bounded(&p, exclude_dirs, depth + 1));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Formats a byte count into human-readable IEC units (`B`, `KiB`, `MiB`, `GiB`).
pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else if (bytes as f64) < GIB {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else {
        format!("{:.2} GiB", bytes as f64 / GIB)
    }
}

/// Parses an ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`, optional `+/-HH:MM`,
/// or compact `YYYYMMDDTHHMMSSZ`) into UNIX epoch seconds.
pub(crate) fn parse_iso8601_utc_epoch_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if !s.is_ascii() {
        return None;
    }
    let (year, month, day, hour, min, sec, tz_rest) = if s.len() >= 19
        && s.as_bytes().get(4) == Some(&b'-')
        && s.as_bytes().get(7) == Some(&b'-')
        && matches!(s.as_bytes().get(10), Some(b'T' | b't' | b' '))
        && s.as_bytes().get(13) == Some(&b':')
        && s.as_bytes().get(16) == Some(&b':')
    {
        let year: i64 = s[0..4].parse().ok()?;
        let month: u32 = s[5..7].parse().ok()?;
        let day: u32 = s[8..10].parse().ok()?;
        let hour: u32 = s[11..13].parse().ok()?;
        let min: u32 = s[14..16].parse().ok()?;
        let sec: u32 = s[17..19].parse().ok()?;
        (year, month, day, hour, min, sec, &s[19..])
    } else if s.len() >= 15 && matches!(s.as_bytes().get(8), Some(b'T' | b't')) {
        let year: i64 = s[0..4].parse().ok()?;
        let month: u32 = s[4..6].parse().ok()?;
        let day: u32 = s[6..8].parse().ok()?;
        let hour: u32 = s[9..11].parse().ok()?;
        let min: u32 = s[11..13].parse().ok()?;
        let sec: u32 = s[13..15].parse().ok()?;
        (year, month, day, hour, min, sec, &s[15..])
    } else {
        return None;
    };

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    // Skip optional fractional seconds `.123456`.
    let tz = if let Some(after_dot) = tz_rest.strip_prefix('.') {
        after_dot.trim_start_matches(|c: char| c.is_ascii_digit())
    } else {
        tz_rest
    };

    let tz_offset_secs: i64 = if tz.is_empty() || tz.eq_ignore_ascii_case("Z") {
        0
    } else if tz.len() == 6 && matches!(tz.as_bytes()[0], b'+' | b'-') && tz.as_bytes()[3] == b':' {
        let sign = if tz.as_bytes()[0] == b'+' {
            1i64
        } else {
            -1i64
        };
        let oh: i64 = tz[1..3].parse().ok()?;
        let om: i64 = tz[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))?
        .checked_sub(tz_offset_secs)?;
    u64::try_from(secs).ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::write_json_atomic;
    use tempfile::TempDir;

    #[test]
    fn parse_iso8601_utc_epoch_secs_handles_standard_compact_and_offsets() {
        assert_eq!(
            parse_iso8601_utc_epoch_secs("1970-01-01T00:00:00Z"),
            Some(0)
        );
        assert_eq!(
            parse_iso8601_utc_epoch_secs("2000-03-01T00:00:00Z"),
            Some(11_017 * 86_400)
        );
        assert_eq!(
            parse_iso8601_utc_epoch_secs("2026-12-08T12:00:00Z"),
            parse_iso8601_utc_epoch_secs("20261208T120000Z")
        );
        assert_eq!(
            parse_iso8601_utc_epoch_secs("2026-12-08T14:00:00+02:00"),
            parse_iso8601_utc_epoch_secs("2026-12-08T12:00:00Z")
        );
        assert_eq!(
            parse_iso8601_utc_epoch_secs("2026-12-08T12:00:00.123456Z"),
            parse_iso8601_utc_epoch_secs("2026-12-08T12:00:00Z")
        );
        assert_eq!(parse_iso8601_utc_epoch_secs("not-a-timestamp"), None);
        assert_eq!(parse_iso8601_utc_epoch_secs("2025-02-29T00:00:00Z"), None);
    }

    #[test]
    fn parse_iso8601_utc_epoch_secs_rejects_non_ascii_without_panicking() {
        for bad in [
            "202é123T000000Z",
            "202é-12-08T12:00:00Z",
            "2026-12-08T12:00:00é",
            "2026-12-08T12:00:00+02:0é",
            "éééé-éé-ééTéé:éé:ééZ",
        ] {
            assert_eq!(
                parse_iso8601_utc_epoch_secs(bad),
                None,
                "non-ASCII timestamp `{bad}` must return None without panicking"
            );
        }
    }

    #[test]
    fn saved_retention_notice_triggers_over_30_days_or_over_1_gib() {
        let tmp = TempDir::new().expect("tempdir");
        let saved_dir = tmp.path().join("saved");
        let snap_dir = saved_dir
            .join("repo-1")
            .join("feat-x")
            .join("20261101T000000Z-10-abcdef");
        fs::create_dir_all(&snap_dir).expect("mkdir snap");

        let manifest = SavedManifest {
            version: STATE_SCHEMA_VERSION,
            snapshot_id: "20261101T000000Z-10-abcdef".to_string(),
            repo_id: "repo-1".to_string(),
            baseline_remote_url_normalized: None,
            branch: Some("feat/x".to_string()),
            head_sha: None,
            unborn_head: false,
            was_detached: false,
            created_at: "2026-11-01T00:00:00Z".to_string(),
            snapshot_encoding: "git-canonical".to_string(),
            has_git_bundle: false,
            prerequisite_oids: Vec::new(),
            bundle_refs: BTreeMap::new(),
            intent_to_add_paths: Vec::new(),
            lfs_objects: Vec::new(),
            raw_filtered_files: Vec::new(),
            rescued_files: Vec::new(),
            rescued_symlinks: Vec::new(),
            rescued_nested_repos: Vec::new(),
            untrusted_pr: false,
        };
        write_json_atomic(&snap_dir.join("manifest.json"), &manifest, 0o600)
            .expect("write manifest");

        let created = parse_iso8601_utc_epoch_secs("2026-11-01T00:00:00Z").unwrap();

        // Exactly 30 days old: no retention notice yet.
        let at_30d = summarize_saved_snapshots_at(&saved_dir, created + 30 * 86_400);
        assert_eq!(at_30d.count, 1);
        assert_eq!(at_30d.older_than_30_days, 0);
        assert!(at_30d.retention_notice.is_none());

        // 30 days + 1 second old: retention notice fires.
        let over_30d = summarize_saved_snapshots_at(&saved_dir, created + 30 * 86_400 + 1);
        assert_eq!(over_30d.older_than_30_days, 1);
        let notice = over_30d
            .retention_notice
            .as_deref()
            .expect("retention notice expected");
        assert!(notice.contains("grove restore --prune-older-than"));
        assert!(notice.contains("30 days"));

        // Size > 1 GiB triggers retention notice even when age == 0.
        let mut big = SavedSnapshotsSummary {
            dir: saved_dir,
            count: 1,
            total_bytes: SAVED_RETENTION_MAX_BYTES + 1,
            older_than_30_days: 0,
            oldest_age_days: Some(0),
            retention_notice: None,
        };
        big.retention_notice = big.compute_retention_notice();
        let size_notice = big
            .retention_notice
            .as_deref()
            .expect("size retention notice expected");
        assert!(size_notice.contains("1 GiB"));
        assert!(size_notice.contains("grove restore --prune-older-than"));
    }
}
