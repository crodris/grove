use crate::classifier::{
    classify_harness_origin, classify_ignored_files, detect_flagged_edits_with_trust,
    detect_flagged_edits_with_trust_for_dry_run, is_protected_branch, is_protected_worktree,
    ClassifiedIgnored, DisposableMatcher, FlaggedEditsReport, HarnessOrigin, PrivateTempDir,
};
use crate::commands::{enforce_remote_url_pin, require_enrolled_gate0, EnrolledGate0};
use crate::config::{
    read_json_optional, write_json_atomic, CleanupConfig, CliOverrides, EffectiveConfig, GroveHome,
    QuarantineMode, QuarantinePhase, RepoEnrollment, StartMarker, SyncConfig, SyncThrottleState,
    UserConfig, STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::gate::normalize_remote_url;
use crate::git::{
    bare_primary_worktrees, canonicalize_best_effort, is_ancestor_pretrust, list_worktrees,
    resolve_baseline, resolve_head_oid_pretrust, resolved_env_source, GitMode, GitRunner,
    ResolvedBaseline, WorktreeInfo,
};
use crate::hydrate::{
    detect_in_progress_git_op, verify_worktree_identity_locked, SanitizedToolEnv,
};
use crate::locks::{HeldLock, LockManager};
use crate::ports::free_slot_for_gitdir;
use crate::proc_scan::{is_pid_start_alive, scan_open_processes_under, ProcScanResult};
use crate::quarantine::{
    advance_quarantine_phase, enter_quarantine, finalize_quarantine_cleanup,
    is_grove_quarantine_lock, list_quarantine_records, lstat_optional, remove_dir_if_exists,
    rollback_quarantine, try_locked_dead_quarantine_rollback, verify_dir_deletable,
    worktree_quarantine_hash,
};
use crate::rescue::{
    commit_exists, create_and_verify_snapshot, discover_initialized_submodules,
    query_is_partial_clone, query_is_shallow, query_symbolic_head_branch, sweep_dead_tmp_dirs,
    PublishedSnapshot, RescueRequest,
};
use crate::rm::{
    check_index_utf8_and_unmerged, check_prunable_mount_root, ensure_utf8_path,
    find_active_quarantine_for_worktree,
};
use crate::safe_fs::{validate_rel_path, SafeRoot};
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use crate::{home_dir, scrub_git_command_env};
use globset::{GlobBuilder, GlobMatcher};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Options controlling `grove sync` execution (§6.2, §6.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub fetch: Option<bool>,
    pub background: bool,
    pub now: bool,
    pub no_orphans: bool,
    pub include_manual: bool,
    pub stale_empty_hours: Option<u64>,
    pub orphan_idle_hours: Option<u64>,
}

/// Summary of removed, kept, and pruned worktrees returned by [`run_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    pub removed: Vec<PathBuf>,
    pub kept: Vec<(PathBuf, String)>,
    pub pruned: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncActionDetail {
    pub path: PathBuf,
    pub gitdir: PathBuf,
    pub reason: String,
    pub snapshot_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SyncReport {
    pub outcome: SyncOutcome,
    pub removal_details: Vec<SyncActionDetail>,
    pub pruned_details: Vec<SyncActionDetail>,
    pub notices: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrStatus {
    ConfirmedMerged,
    OpenAtTip,
    ClosedUnmerged,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FinishedEvidence {
    PrConfirmedMerge,
    TrueMergeNoFf,
    FastForwardMerge,
    SquashOrRebaseMerge,
    StaleEmptyBranch,
    DetachedOrphan,
}

impl FinishedEvidence {
    fn label(&self) -> &'static str {
        match self {
            Self::PrConfirmedMerge => "PR-confirmed merge",
            Self::TrueMergeNoFf => "merged (--no-ff)",
            Self::FastForwardMerge => "fast-forward merged",
            Self::SquashOrRebaseMerge => "squash/rebase merged",
            Self::StaleEmptyBranch => "stale empty branch",
            Self::DetachedOrphan => "detached orphan",
        }
    }

    fn is_merged(&self) -> bool {
        matches!(
            self,
            Self::PrConfirmedMerge
                | Self::TrueMergeNoFf
                | Self::FastForwardMerge
                | Self::SquashOrRebaseMerge
        )
    }
}

#[derive(Debug, Deserialize)]
struct GhPrItem {
    #[serde(rename = "baseRefName")]
    base_ref_name: String,
    #[serde(rename = "headRefName")]
    head_ref_name: String,
    #[serde(rename = "headRefOid")]
    head_ref_oid: String,
    #[serde(default)]
    state: Option<String>,
}

/// Executes `grove sync` across Grove and configured cross-harness worktrees (§6.2, §6.6).
///
/// Rejects `dry_run && fetch == Some(true)` with [`GroveError::Usage`] (exit `2`).
pub fn run_sync(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &SyncOptions,
) -> Result<SyncOutcome, GroveError> {
    run_sync_with_hook(home, locks, git, repo_path, opts, |_| {})
}

/// Testable entrypoint invoking `before_quarantine_reverify(&quarantine_dir)` right after a
/// candidate enters quarantine and right before post-quarantine Guards 1–6 re-verification.
#[doc(hidden)]
pub fn run_sync_with_hook<F>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &SyncOptions,
    before_quarantine_reverify: F,
) -> Result<SyncOutcome, GroveError>
where
    F: FnMut(&Path),
{
    run_sync_with_report_and_hook(
        home,
        locks,
        git,
        repo_path,
        opts,
        before_quarantine_reverify,
    )
    .map(|r| r.outcome)
}

pub(crate) fn run_sync_with_report<F>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &SyncOptions,
    before_quarantine_reverify: F,
) -> Result<SyncReport, GroveError>
where
    F: FnMut(&Path),
{
    run_sync_with_report_and_hook(
        home,
        locks,
        git,
        repo_path,
        opts,
        before_quarantine_reverify,
    )
}

fn run_sync_with_report_and_hook<F>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &SyncOptions,
    mut before_quarantine_reverify: F,
) -> Result<SyncReport, GroveError>
where
    F: FnMut(&Path),
{
    if opts.dry_run && opts.fetch == Some(true) {
        return Err(GroveError::Usage(
            "cannot combine `--dry-run` with `--fetch`".into(),
        ));
    }

    git.check_version()?;

    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let EnrolledGate0 {
        repo_id,
        enrollment,
        common_dir,
        ..
    } = require_enrolled_gate0(repo_path, &user_config)?;

    enforce_remote_url_pin(git, &common_dir, &enrollment)?;

    let mut cli_overrides = CliOverrides::default();
    if opts.include_manual {
        cli_overrides.sync.include_manual = Some(true);
    }
    if let Some(h) = opts.stale_empty_hours {
        cli_overrides.sync.stale_empty_hours = Some(h);
    }
    if let Some(h) = opts.orphan_idle_hours {
        cli_overrides.sync.orphan_idle_hours = Some(h);
    }
    let effective_cfg = EffectiveConfig::merge(&user_config, Some(&repo_id), None, &cli_overrides);
    let secret_mode = effective_cfg.env.parsed_secret_mode()?;

    let mut baseline = resolve_baseline(git, &common_dir, enrollment.default_branch.as_deref())?;
    let mut report = SyncReport {
        dry_run: opts.dry_run,
        ..SyncReport::default()
    };

    // -----------------------------------------------------------------------
    // Phase 1: Unlocked discovery, optional fetch, temp sweep, dead quarantine rollback
    // -----------------------------------------------------------------------
    let should_fetch = match opts.fetch {
        Some(v) => v,
        None => {
            if opts.background {
                effective_cfg.sync.background_fetch
            } else {
                true
            }
        }
    };

    if !opts.dry_run && should_fetch {
        if let Some(remote) = baseline.remote_name.as_deref() {
            if let Err(msg) = fetch_baseline_remote(git, &common_dir, remote) {
                report.notices.push(msg);
            }
            if enrollment.default_branch.is_none() {
                if let Some(notice) = check_remote_default_branch_rename(
                    git,
                    &common_dir,
                    remote,
                    &baseline.branch_name,
                ) {
                    report.notices.push(notice);
                }
            }
            if let Ok(refreshed) =
                resolve_baseline(git, &common_dir, enrollment.default_branch.as_deref())
            {
                baseline = refreshed;
            }
        }
    }

    if !opts.dry_run {
        if let Err(err) = sweep_dead_tmp_dirs(home) {
            report
                .notices
                .push(format!("failed to sweep dead tmp dirs: {err}"));
        }
        rollback_dead_quarantines_in_phase1(home, locks, git, &repo_id, &mut report);
    }

    let worktrees = list_worktrees(git, &common_dir)?;
    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let bare_primaries =
        bare_primary_worktrees(&worktrees, &baseline, enrollment.env_source.as_deref());
    let is_shallow = query_is_shallow(git, &common_dir)?;
    let is_partial = query_is_partial_clone(git, &common_dir)?;

    let canon_cwd = canonicalize_best_effort(&std::env::current_dir()?);
    let user_home = home_dir();
    let t3_worktrees_dir = std::env::var_os("T3_WORKTREES_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let exclude_matchers = build_exclude_matchers(&effective_cfg.sync.exclude_paths);

    // Pre-filter candidate list for batched `gh pr list` query (strictly skipped in `--dry-run`).
    let mut pr_candidates: Vec<(String, String)> = Vec::new();
    for wt in &worktrees {
        if wt.is_bare
            || wt.is_prunable
            || lstat_optional(&wt.path)?.is_none()
            || is_protected_worktree(wt, &worktrees, env_source.as_deref(), &bare_primaries)
        {
            continue;
        }
        let origin = classify_harness_origin(wt, user_home.as_deref(), t3_worktrees_dir.as_deref());
        if !origin_in_scope(origin, &effective_cfg.sync) {
            continue;
        }
        let canon_wt = canonicalize_best_effort(&wt.path);
        if is_path_excluded(&wt.path, &canon_wt, &exclude_matchers)
            || is_protected_branch(wt.short_branch(), &effective_cfg.sync.protected_branches)
            || canon_cwd.starts_with(&canon_wt)
        {
            continue;
        }
        if let (Some(branch), Some(tip)) = (wt.short_branch(), wt.head_oid.as_deref()) {
            pr_candidates.push((branch.to_string(), tip.to_string()));
        }
    }

    let pr_statuses: HashMap<(String, String), PrStatus> =
        if !opts.dry_run && !is_shallow && !pr_candidates.is_empty() {
            query_github_pr_statuses(
                git,
                &common_dir,
                &baseline,
                &enrollment,
                &effective_cfg.sync,
                &worktrees,
                &pr_candidates,
            )
        } else {
            HashMap::new()
        };

    let registered_paths: Vec<PathBuf> = worktrees
        .iter()
        .filter(|w| !w.is_bare && !w.is_prunable)
        .map(|w| canonicalize_best_effort(&w.path))
        .collect();
    let surviving_refs = collect_surviving_ref_oids_for_sync(git, &common_dir, &baseline.oid)?;

    // -----------------------------------------------------------------------
    // Phase 2: Per-candidate evaluation, quarantine, re-verification & cleanup
    // -----------------------------------------------------------------------
    for wt in &worktrees {
        if wt.is_bare {
            continue;
        }

        let canon_wt = canonicalize_best_effort(&wt.path);
        let wt_missing = wt.is_prunable || lstat_optional(&canon_wt)?.is_none();

        if wt_missing {
            if opts.background {
                // Background `grove sync` NEVER prunes `prunable` registrations (§6.6).
                continue;
            }
            if is_protected_worktree(wt, &worktrees, env_source.as_deref(), &bare_primaries)
                || is_path_excluded(&wt.path, &canon_wt, &exclude_matchers)
            {
                continue;
            }
            evaluate_and_prune_prunable(
                home,
                locks,
                git,
                &repo_id,
                &common_dir,
                &baseline,
                enrollment.baseline_remote_url_normalized.as_deref(),
                wt,
                &canon_wt,
                &effective_cfg,
                secret_mode,
                &registered_paths,
                opts.dry_run,
                &mut report,
            )?;
            continue;
        }

        if is_protected_worktree(wt, &worktrees, env_source.as_deref(), &bare_primaries) {
            continue;
        }

        if is_path_excluded(&wt.path, &canon_wt, &exclude_matchers) {
            report
                .outcome
                .kept
                .push((canon_wt, "kept: excluded by sync.exclude_paths".to_string()));
            continue;
        }

        if is_protected_branch(wt.short_branch(), &effective_cfg.sync.protected_branches) {
            report
                .outcome
                .kept
                .push((canon_wt, "kept: protected branch".to_string()));
            continue;
        }

        if canon_cwd.starts_with(&canon_wt) {
            report
                .outcome
                .kept
                .push((canon_wt, "kept: current working directory".to_string()));
            continue;
        }

        let origin = classify_harness_origin(wt, user_home.as_deref(), t3_worktrees_dir.as_deref());
        match origin {
            HarnessOrigin::Grove => {}
            HarnessOrigin::T3
            | HarnessOrigin::Claude
            | HarnessOrigin::Cursor
            | HarnessOrigin::Codex
            | HarnessOrigin::Fathom => {
                if !effective_cfg.sync.cross_harness {
                    report.outcome.kept.push((
                        canon_wt,
                        format!("kept: cross-harness cleanup disabled ({})", origin.as_str()),
                    ));
                    continue;
                }
            }
            HarnessOrigin::Manual => {
                if !effective_cfg.sync.include_manual {
                    report.outcome.kept.push((
                        canon_wt,
                        "kept: manual worktree (pass --include-manual to clean)".to_string(),
                    ));
                    continue;
                }
            }
        }

        evaluate_live_candidate(
            home,
            locks,
            git,
            &repo_id,
            &common_dir,
            &baseline,
            enrollment.baseline_remote_url_normalized.as_deref(),
            wt,
            &canon_wt,
            origin,
            &worktrees,
            env_source.as_deref(),
            &effective_cfg,
            secret_mode,
            &registered_paths,
            &surviving_refs,
            &pr_statuses,
            is_shallow,
            is_partial,
            opts,
            &mut before_quarantine_reverify,
            &mut report,
        )?;
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_live_candidate<F>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
    baseline_remote_url_normalized: Option<&str>,
    wt: &WorktreeInfo,
    canon_wt: &Path,
    origin: HarnessOrigin,
    all_worktrees: &[WorktreeInfo],
    env_source: Option<&Path>,
    effective_cfg: &EffectiveConfig,
    secret_mode: u32,
    registered_paths: &[PathBuf],
    surviving_refs: &BTreeSet<String>,
    pr_statuses: &HashMap<(String, String), PrStatus>,
    is_shallow: bool,
    is_partial: bool,
    opts: &SyncOptions,
    before_quarantine_reverify: &mut F,
    report: &mut SyncReport,
) -> Result<(), GroveError>
where
    F: FnMut(&Path),
{
    let canon_gitdir = canonicalize_best_effort(&wt.gitdir);
    if canon_gitdir == common_dir || !canon_gitdir.is_dir() {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: invalid worktree gitdir".to_string(),
        ));
        return Ok(());
    }

    // Acquire worktree.lock following §5.2 & §6.6:
    // - `--dry-run`: NEVER create lockfiles; try_acquire_existing_worktree_path ONLY if lockfile already exists.
    // - real run: `try_acquire_worktree_path`, skipping if contended.
    let _wt_lock = match try_acquire_worktree_lock_for_sync(locks, &canon_gitdir, opts.dry_run)? {
        SyncWorktreeLock::Acquired(guard) => guard,
        SyncWorktreeLock::Busy => {
            report.outcome.kept.push((
                canon_wt.to_path_buf(),
                "kept: worktree lock busy".to_string(),
            ));
            return Ok(());
        }
    };

    // Re-check active quarantine record under lock.
    if let Some(aq) = find_active_quarantine_for_worktree(home, repo_id, wt)? {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!(
                "kept: active quarantine record (phase={:?})",
                aq.record.phase
            ),
        ));
        return Ok(());
    }

    if verify_worktree_identity_locked(&canon_gitdir, canon_wt).is_err() {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: worktree identity changed concurrently".to_string(),
        ));
        return Ok(());
    }

    // Shallow clones skip ancestry/squash checks (§4.1).
    if is_shallow {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "shallow clone: run grove rm manually".to_string(),
        ));
        return Ok(());
    }

    // Re-resolve HEAD & branch inside lock.
    let Some(head_oid) = resolve_head_oid_pretrust(git, &canon_gitdir)? else {
        report
            .outcome
            .kept
            .push((canon_wt.to_path_buf(), "kept: unborn HEAD".to_string()));
        return Ok(());
    };
    let current_branch = query_symbolic_head_branch(git, &canon_gitdir)?;
    if is_protected_branch(
        current_branch.as_deref(),
        &effective_cfg.sync.protected_branches,
    ) {
        report
            .outcome
            .kept
            .push((canon_wt.to_path_buf(), "kept: protected branch".to_string()));
        return Ok(());
    }
    let is_detached = current_branch.is_none();

    if is_detached && opts.no_orphans {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: detached orphan (--no-orphans)".to_string(),
        ));
        return Ok(());
    }

    // Update `last_unmerged_sha` in `grove-start.json` strictly inside `worktree.lock` (skipped in `--dry-run`).
    let start_marker = load_and_maybe_update_start_marker(
        git,
        common_dir,
        &canon_gitdir,
        &head_oid,
        current_branch.as_deref(),
        baseline,
        opts.dry_run,
    )?;

    // Compute idle duration from newest mtime across HEAD, index, grove-hydrated.json, root, and non-disposable walk.
    let idle_duration =
        compute_worktree_idle_duration(&canon_gitdir, canon_wt, &effective_cfg.cleanup)?;

    // Check Guard 5 (unreachable detached HEAD) BEFORE idle/tier6 for detached worktrees.
    if is_detached && !is_commit_reachable_from_any_ref(git, common_dir, &head_oid, surviving_refs)?
    {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: unreachable detached HEAD (run `grove rm` manually)".to_string(),
        ));
        return Ok(());
    }

    // Evaluate 6-tier finished evidence precedence (§6.6).
    let pr_status = current_branch
        .as_deref()
        .and_then(|b| pr_statuses.get(&(b.to_string(), head_oid.clone())).copied())
        .unwrap_or(PrStatus::Unknown);

    let evidence = match evaluate_finished_evidence(
        git,
        common_dir,
        &canon_gitdir,
        baseline,
        &head_oid,
        current_branch.as_deref(),
        start_marker.as_ref(),
        pr_status,
        idle_duration,
        &effective_cfg.sync,
        opts,
        is_partial,
    )? {
        Ok(ev) => ev,
        Err(keep_reason) => {
            report
                .outcome
                .kept
                .push((canon_wt.to_path_buf(), keep_reason));
            return Ok(());
        }
    };

    // Enforce idle window floor (§6.6).
    let required_idle = required_idle_duration(&evidence, origin, &effective_cfg.sync, opts);
    if idle_duration < required_idle {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!(
                "kept: idle window not met ({} < {})",
                format_duration_short(idle_duration),
                format_duration_short(required_idle)
            ),
        ));
        return Ok(());
    }

    // Native same-UID open-process / FD / exe check (§6.6).
    match scan_open_processes_under(canon_wt) {
        ProcScanResult::Clear => {}
        ProcScanResult::Busy(hits) => {
            let summary = hits
                .iter()
                .take(3)
                .map(|h| format!("pid={} ({})", h.pid, h.reason))
                .collect::<Vec<_>>()
                .join(", ");
            report.outcome.kept.push((
                canon_wt.to_path_buf(),
                format!("kept: active process holds open reference ({summary})"),
            ));
            return Ok(());
        }
        ProcScanResult::SameUidPermissionDenied(msg) => {
            report.outcome.kept.push((
                canon_wt.to_path_buf(),
                format!("kept: cannot verify open processes ({msg})"),
            ));
            return Ok(());
        }
    }

    let clean_filter_aware = matches!(
        evaluate_trust(&TrustContext {
            git: git.clone(),
            enrolled: true,
            common_dir: common_dir.to_path_buf(),
            worktree_path: canon_wt.to_path_buf(),
            gitdir: canon_gitdir.clone(),
            trust_config: effective_cfg.trust.clone(),
            baseline: baseline.clone(),
            target_head_oid: None,
            current_manifest_hash: None,
            current_grove_toml_hash: None,
            current_worktreeinclude_hash: None,
        })?,
        TrustState::FullTrust { .. }
    );

    // Pre-quarantine Keep Guards 1–6 (§6.6).
    let pre_guards = check_keep_guards(
        git,
        &canon_gitdir,
        canon_wt,
        canon_wt,
        all_worktrees,
        env_source,
        &effective_cfg.cleanup,
        registered_paths,
        surviving_refs,
        &head_oid,
        is_detached,
        false,
        clean_filter_aware,
        opts.dry_run,
    )?;
    if let KeepGuardsResult::Keep(reason) = pre_guards {
        report.outcome.kept.push((canon_wt.to_path_buf(), reason));
        return Ok(());
    }

    // In `--dry-run`: report "would remove" and stop here (ZERO writes!).
    if opts.dry_run {
        report.outcome.removed.push(canon_wt.to_path_buf());
        report.removal_details.push(SyncActionDetail {
            path: canon_wt.to_path_buf(),
            gitdir: canon_gitdir,
            reason: evidence.label().to_string(),
            snapshot_id: None,
        });
        return Ok(());
    }

    // Non-UTF-8 check before rescue manifest creation.
    if ensure_utf8_path(canon_wt, "worktree path").is_err()
        || ensure_utf8_path(&canon_gitdir, "worktree gitdir").is_err()
    {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: non-UTF-8 worktree path".to_string(),
        ));
        return Ok(());
    }

    // Verify deletability of directories BEFORE quarantine (catches root-owned Docker dirs).
    if let Err(err) =
        verify_dir_deletable(canon_wt).and_then(|()| verify_dir_deletable(&canon_gitdir))
    {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!("kept: directory not deletable ({err})"),
        ));
        return Ok(());
    }

    // Atomic Lock-Quarantine-Reverify-Delete (§6.6).
    let mut aq = match enter_quarantine(
        home,
        git,
        repo_id,
        canon_wt,
        &canon_gitdir,
        QuarantineMode::Sync,
        false,
    ) {
        Ok(aq) => aq,
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("rollback failed") {
                return Err(err);
            }
            if msg.contains("process holds open reference")
                || msg.contains("cannot verify absence of open FDs")
            {
                report.outcome.kept.push((
                    canon_wt.to_path_buf(),
                    "kept: modified concurrently".to_string(),
                ));
            } else {
                report
                    .outcome
                    .kept
                    .push((canon_wt.to_path_buf(), format!("kept: {msg}")));
            }
            return Ok(());
        }
    };

    let quarantine_path = PathBuf::from(&aq.record.quarantine_path);
    let admin_backup_dir = PathBuf::from(&aq.record.admin_backup_dir);

    // Invoke test seam right before post-quarantine re-verification.
    before_quarantine_reverify(&quarantine_path);

    let published = match reverify_and_rescue_quarantined(
        home,
        locks,
        git,
        repo_id,
        common_dir,
        baseline,
        baseline_remote_url_normalized,
        canon_wt,
        &canon_gitdir,
        &quarantine_path,
        &admin_backup_dir,
        &head_oid,
        current_branch.as_deref(),
        is_detached,
        env_source,
        &effective_cfg.cleanup,
        secret_mode,
        registered_paths,
        clean_filter_aware,
    ) {
        Ok(PostQuarantineStatus::KeepConcurrentlyModified) => {
            rollback_quarantine(git, &aq)?;
            report.outcome.kept.push((
                canon_wt.to_path_buf(),
                "kept: modified concurrently".to_string(),
            ));
            return Ok(());
        }
        Ok(PostQuarantineStatus::Rescued(pub_opt)) => pub_opt.map(|p| *p),
        Err(err) => {
            return Err(match rollback_quarantine(git, &aq) {
                Ok(()) => err,
                Err(rb_err) => GroveError::SafetyRefusal(format!(
                    "{err}; additionally, quarantine rollback failed ({rb_err}); record retained at {}",
                    aq.record_path.display()
                )),
            });
        }
    };

    let snapshot_id = published.map(|p| p.snapshot_id);
    advance_quarantine_phase(&mut aq, QuarantinePhase::Deleting, snapshot_id.clone())?;

    let wt_hash = worktree_quarantine_hash(&canon_gitdir);
    if let Err(err) = remove_dir_if_exists(&quarantine_path) {
        return Err(deleting_phase_error(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!(
                "failed to remove quarantined directory {}: {err}",
                quarantine_path.display()
            ),
        ));
    }
    if let Err(err) = remove_dir_if_exists(&canon_gitdir) {
        return Err(deleting_phase_error(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!(
                "failed to remove worktree gitdir {}: {err}",
                canon_gitdir.display()
            ),
        ));
    }
    if let Err(err) = finalize_quarantine_cleanup(&aq) {
        return Err(deleting_phase_error(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!("failed to finalize quarantine cleanup: {err}"),
        ));
    }

    free_slot_for_gitdir(home, locks, &canon_gitdir, None)?;
    drop(_wt_lock);

    report.outcome.removed.push(canon_wt.to_path_buf());
    report.removal_details.push(SyncActionDetail {
        path: canon_wt.to_path_buf(),
        gitdir: canon_gitdir,
        reason: evidence.label().to_string(),
        snapshot_id,
    });
    Ok(())
}

enum PostQuarantineStatus {
    KeepConcurrentlyModified,
    Rescued(Option<Box<PublishedSnapshot>>),
}

#[allow(clippy::too_many_arguments)]
fn reverify_and_rescue_quarantined(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
    baseline_remote_url_normalized: Option<&str>,
    canon_wt: &Path,
    canon_gitdir: &Path,
    quarantine_path: &Path,
    admin_backup_dir: &Path,
    head_oid: &str,
    current_branch: Option<&str>,
    is_detached: bool,
    env_source: Option<&Path>,
    cleanup: &CleanupConfig,
    secret_mode: u32,
    registered_paths: &[PathBuf],
    clean_filter_aware: bool,
) -> Result<PostQuarantineStatus, GroveError> {
    if !matches!(
        scan_open_processes_under(quarantine_path),
        ProcScanResult::Clear
    ) {
        return Ok(PostQuarantineStatus::KeepConcurrentlyModified);
    }

    if lstat_optional(canon_wt)?.is_some()
        || !canon_gitdir.is_dir()
        || resolve_head_oid_pretrust(git, canon_gitdir)?.as_deref() != Some(head_oid)
        || query_symbolic_head_branch(git, canon_gitdir)?.as_deref() != current_branch
    {
        return Ok(PostQuarantineStatus::KeepConcurrentlyModified);
    }

    let current_wt_list = list_worktrees(git, common_dir)?;
    // Re-collect surviving ref OIDs AFTER quarantine and BEFORE Guard 5 so any ref
    // deleted concurrently before/during quarantine cannot mask a detached HEAD becoming unreachable.
    let fresh_surviving_refs = if is_detached {
        let live_baseline_oid = resolve_live_baseline_oid(git, common_dir, baseline)?;
        collect_surviving_ref_oids_for_sync(git, common_dir, &live_baseline_oid)?
    } else {
        BTreeSet::new()
    };
    let (q_classified, q_flagged) = match check_keep_guards(
        git,
        canon_gitdir,
        quarantine_path,
        canon_wt,
        &current_wt_list,
        env_source,
        cleanup,
        registered_paths,
        &fresh_surviving_refs,
        head_oid,
        is_detached,
        true,
        clean_filter_aware,
        false,
    )? {
        KeepGuardsResult::Clear(clear) => (clear.classified, clear.flagged),
        KeepGuardsResult::Keep(_) => return Ok(PostQuarantineStatus::KeepConcurrentlyModified),
    };

    let published = create_and_verify_snapshot(&RescueRequest {
        home,
        locks,
        git,
        repo_id,
        common_dir,
        baseline,
        baseline_remote_url_normalized,
        gitdir: canon_gitdir,
        admin_backup_dir: Some(admin_backup_dir),
        work_tree: Some(quarantine_path),
        branch: current_branch,
        cleanup,
        secret_mode,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: registered_paths,
        classified: Some(&q_classified),
        flagged: Some(&q_flagged),
        clean_filter_aware,
        sync_archive_only: true,
    })?;

    Ok(PostQuarantineStatus::Rescued(published.map(Box::new)))
}

// ---------------------------------------------------------------------------
// Single-entry `prunable` evaluation (§6.6)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_and_prune_prunable(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
    baseline_remote_url_normalized: Option<&str>,
    wt: &WorktreeInfo,
    canon_wt: &Path,
    effective_cfg: &EffectiveConfig,
    secret_mode: u32,
    registered_paths: &[PathBuf],
    dry_run: bool,
    report: &mut SyncReport,
) -> Result<(), GroveError> {
    let canon_gitdir = canonicalize_best_effort(&wt.gitdir);
    if canon_gitdir == common_dir || !canon_gitdir.is_dir() {
        return Ok(());
    }

    let _wt_lock = match try_acquire_worktree_lock_for_sync(locks, &canon_gitdir, dry_run)? {
        SyncWorktreeLock::Acquired(guard) => guard,
        SyncWorktreeLock::Busy => {
            report.outcome.kept.push((
                canon_wt.to_path_buf(),
                "kept: prunable worktree lock busy".to_string(),
            ));
            return Ok(());
        }
    };

    // Re-check still missing on disk after lock.
    if lstat_optional(canon_wt)?.is_some() {
        return Ok(());
    }

    // 1. Skip locked entries.
    let is_locked = wt.is_locked
        || SafeRoot::open(&canon_gitdir)?
            .lstat_kind(Path::new("locked"))?
            .is_some();
    if is_locked {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: prunable worktree is locked".to_string(),
        ));
        return Ok(());
    }

    // 2. Skip entries with an active `$GROVE_HOME/quarantine/` record.
    if find_active_quarantine_for_worktree(home, repo_id, wt)?.is_some() {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            "kept: prunable worktree has quarantine record".to_string(),
        ));
        return Ok(());
    }

    // 3. Skip entries whose mount root is absent (protecting unmounted external drives).
    if let Err(err) = check_prunable_mount_root(&wt.path) {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!("kept: prunable mount root absent ({err})"),
        ));
        return Ok(());
    }

    // 4. Skip entries younger than `sync.prune_expire_days` (default 14 days).
    let age = compute_prunable_gitdir_age(&canon_gitdir)?;
    let expire_secs = effective_cfg.sync.prune_expire_days.saturating_mul(86_400);
    if age < Duration::from_secs(expire_secs) {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!(
                "kept: prunable worktree younger than {}d ({})",
                effective_cfg.sync.prune_expire_days,
                format_duration_short(age)
            ),
        ));
        return Ok(());
    }

    if dry_run {
        report.outcome.pruned.push(canon_wt.to_path_buf());
        report.pruned_details.push(SyncActionDetail {
            path: canon_wt.to_path_buf(),
            gitdir: canon_gitdir,
            reason: "expired prunable registration".to_string(),
            snapshot_id: None,
        });
        return Ok(());
    }

    if let Err(err) = verify_dir_deletable(&canon_gitdir) {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!("kept: prunable gitdir not deletable ({err})"),
        ));
        return Ok(());
    }
    if let Err(err) = check_index_utf8_and_unmerged(git, &canon_gitdir, None) {
        report.outcome.kept.push((
            canon_wt.to_path_buf(),
            format!("kept: prunable worktree index check failed ({err})"),
        ));
        return Ok(());
    }

    let published = create_and_verify_snapshot(&RescueRequest {
        home,
        locks,
        git,
        repo_id,
        common_dir,
        baseline,
        baseline_remote_url_normalized,
        gitdir: &canon_gitdir,
        admin_backup_dir: None,
        work_tree: None,
        branch: wt.short_branch(),
        cleanup: &effective_cfg.cleanup,
        secret_mode,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: registered_paths,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })?;

    let snapshot_id = published.map(|p| p.snapshot_id);
    remove_dir_if_exists(&canon_gitdir)?;
    free_slot_for_gitdir(home, locks, &canon_gitdir, None)?;
    drop(_wt_lock);

    report.outcome.pruned.push(canon_wt.to_path_buf());
    report.pruned_details.push(SyncActionDetail {
        path: canon_wt.to_path_buf(),
        gitdir: canon_gitdir,
        reason: "expired prunable registration".to_string(),
        snapshot_id,
    });
    Ok(())
}

enum SyncWorktreeLock {
    Acquired(Option<HeldLock>),
    Busy,
}

fn try_acquire_worktree_lock_for_sync(
    locks: &LockManager,
    canon_gitdir: &Path,
    dry_run: bool,
) -> Result<SyncWorktreeLock, GroveError> {
    if dry_run {
        let lock_path = locks.worktree_lock_path_for_gitdir(canon_gitdir)?;
        if lstat_optional(&lock_path)?.is_some() {
            match locks.try_acquire_existing_worktree_path(canon_gitdir)? {
                Some(guard) => Ok(SyncWorktreeLock::Acquired(Some(guard))),
                None => Ok(SyncWorktreeLock::Busy),
            }
        } else {
            Ok(SyncWorktreeLock::Acquired(None))
        }
    } else {
        match locks.try_acquire_worktree_path(canon_gitdir)? {
            Some(guard) => Ok(SyncWorktreeLock::Acquired(Some(guard))),
            None => Ok(SyncWorktreeLock::Busy),
        }
    }
}

// ---------------------------------------------------------------------------
// 6-Tier Finished Evidence Evaluation (§6.6)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_finished_evidence(
    git: &GitRunner,
    common_dir: &Path,
    gitdir: &Path,
    baseline: &ResolvedBaseline,
    tip: &str,
    branch: Option<&str>,
    start_marker: Option<&StartMarker>,
    pr_status: PrStatus,
    idle_duration: Duration,
    sync_cfg: &SyncConfig,
    opts: &SyncOptions,
    is_partial: bool,
) -> Result<Result<FinishedEvidence, String>, GroveError> {
    let stale_empty_dur = Duration::from_secs(sync_cfg.stale_empty_hours.saturating_mul(3600));
    let orphan_idle_dur = Duration::from_secs(sync_cfg.orphan_idle_hours.saturating_mul(3600));

    let Some(branch_name) = branch else {
        // Detached orphan (already verified reachable from surviving refs).
        if idle_duration >= orphan_idle_dur {
            return Ok(Ok(FinishedEvidence::DetachedOrphan));
        }
        return Ok(Err(format!(
            "kept: detached orphan idle window not met ({} < {})",
            format_duration_short(idle_duration),
            format_duration_short(orphan_idle_dur)
        )));
    };

    // Tier 1: PR-confirmed merge (baseRefName == baseline, headRefName == branch, headRefOid == tip, no open PR at tip).
    if pr_status == PrStatus::ConfirmedMerged {
        return Ok(Ok(FinishedEvidence::PrConfirmedMerge));
    }

    let tip_differs_from_start = match start_marker {
        Some(m) => m.start_sha != tip,
        None => reflog_shows_commit_ancestor(git, gitdir, tip)?,
    };

    let tip_ancestor_of_baseline = is_ancestor_pretrust(git, common_dir, tip, &baseline.oid)?;

    if tip_ancestor_of_baseline {
        let on_first_parent = is_on_baseline_first_parent(git, common_dir, tip, &baseline.oid)?;

        // Tier 2: True merge (`--no-ff`): ancestor of baseline, NOT on `--first-parent`, AND (`tip != start_sha` or idle >= stale_empty_hours).
        if !on_first_parent {
            if tip_differs_from_start || idle_duration >= stale_empty_dur {
                return Ok(Ok(FinishedEvidence::TrueMergeNoFf));
            }
            return Ok(Err(format!(
                "kept: branch HEAD equals start_sha; idle window not met ({} < {})",
                format_duration_short(idle_duration),
                format_duration_short(stale_empty_dur)
            )));
        }

        // Tier 3: Fast-forward merge (`tip` on `baseline`'s `--first-parent` chain).
        let ff_via_last_unmerged = match start_marker.and_then(|m| m.last_unmerged_sha.as_deref()) {
            Some(unmerged) => is_ancestor_pretrust(git, common_dir, unmerged, tip)?,
            None => false,
        };
        let ff_via_reflog = start_marker
            .and_then(|m| m.last_unmerged_sha.as_ref())
            .is_none()
            && tip_differs_from_start
            && reflog_shows_commit_ancestor(git, gitdir, tip)?;

        if ff_via_last_unmerged || ff_via_reflog {
            return Ok(Ok(FinishedEvidence::FastForwardMerge));
        }

        // Tier 5 (before Tier 6): Closed unmerged PR must never be auto-deleted even as empty branch.
        if pr_status == PrStatus::ClosedUnmerged {
            return Ok(Err(format!(
                "kept: unmerged closed PR (run `grove rm {branch_name}` manually)"
            )));
        }
        if pr_status == PrStatus::OpenAtTip {
            return Ok(Err("kept: open PR at HEAD".to_string()));
        }

        // Tier 6: Never-committed / empty branch on baseline -> eligible after stale_empty_hours.
        if !tip_differs_from_start {
            if idle_duration >= stale_empty_dur {
                return Ok(Ok(FinishedEvidence::StaleEmptyBranch));
            }
            return Ok(Err(format!(
                "kept: never-committed branch idle window not met ({} < {})",
                format_duration_short(idle_duration),
                format_duration_short(stale_empty_dur)
            )));
        }

        return Ok(Err(
            "kept: branch commits not proven fast-forward merged".to_string()
        ));
    }

    // Tier 4: Squash/rebase merge via isolated no-fetch bare gitdir & temp `objects`.
    let skip_merge_tree = opts.background && is_partial;
    let mut tier4_missing_objects = false;
    if !skip_merge_tree && pr_status != PrStatus::OpenAtTip {
        match evaluate_tier4_squash_merge(git, common_dir, &baseline.oid, tip)? {
            Tier4Outcome::SquashMerged => {
                if tip_differs_from_start || idle_duration >= stale_empty_dur {
                    return Ok(Ok(FinishedEvidence::SquashOrRebaseMerge));
                }
                return Ok(Err(format!(
                    "kept: branch HEAD equals start_sha; idle window not met ({} < {})",
                    format_duration_short(idle_duration),
                    format_duration_short(stale_empty_dur)
                )));
            }
            Tier4Outcome::CustomMergeDriver => {
                return Ok(Err(
                    "kept: custom merge= driver in .gitattributes skips squash-merge check"
                        .to_string(),
                ));
            }
            Tier4Outcome::MissingLocalObjects => {
                tier4_missing_objects = true;
            }
            Tier4Outcome::NotSquashMerged => {}
        }
    }

    // Tier 5: Unmerged `CLOSED` PRs: never auto-deleted; reported with `grove rm <branch>` hint.
    if pr_status == PrStatus::ClosedUnmerged {
        return Ok(Err(format!(
            "kept: unmerged closed PR (run `grove rm {branch_name}` manually)"
        )));
    }
    if pr_status == PrStatus::OpenAtTip {
        return Ok(Err("kept: open PR at HEAD".to_string()));
    }

    if tier4_missing_objects {
        return Ok(Err(
            "kept: cannot establish squash-merge evidence (missing local objects)".to_string(),
        ));
    }

    Ok(Err("kept: unmerged commits".to_string()))
}

// ---------------------------------------------------------------------------
// Keep Guards 1–6 (§6.6)
// ---------------------------------------------------------------------------

struct KeepGuardsClear {
    classified: ClassifiedIgnored,
    flagged: FlaggedEditsReport,
}

enum KeepGuardsResult {
    Clear(Box<KeepGuardsClear>),
    Keep(String),
}

#[allow(clippy::too_many_arguments)]
fn check_keep_guards(
    git: &GitRunner,
    gitdir: &Path,
    check_wt: &Path,
    orig_wt: &Path,
    all_worktrees: &[WorktreeInfo],
    env_source: Option<&Path>,
    cleanup: &CleanupConfig,
    registered_paths: &[PathBuf],
    surviving_refs: &BTreeSet<String>,
    head_oid: &str,
    is_detached: bool,
    in_quarantine: bool,
    clean_filter_aware: bool,
    dry_run: bool,
) -> Result<KeepGuardsResult, GroveError> {
    // Guard 1: In-progress Git operation or unmerged index conflicts.
    if let Some(op) = detect_in_progress_git_op(gitdir) {
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: in-progress Git operation ({op})"
        )));
    }
    if gitdir.join("index").is_file() {
        let unmerged = git.run_checked(
            GitMode::PreTrust,
            check_wt,
            &[
                OsStr::new("--git-dir"),
                gitdir.as_os_str(),
                OsStr::new("--work-tree"),
                check_wt.as_os_str(),
                OsStr::new("ls-files"),
                OsStr::new("-u"),
                OsStr::new("-z"),
            ],
        )?;
        if !unmerged.stdout.is_empty() {
            return Ok(KeepGuardsResult::Keep(
                "kept: unmerged index conflicts".to_string(),
            ));
        }
    }

    // Guard 2: Dirty working tree or untracked files.
    let status_out = git.run_checked(
        GitMode::PreTrust,
        check_wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            check_wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("status"),
            OsStr::new("--porcelain=v1"),
            OsStr::new("-z"),
            OsStr::new("--untracked-files=all"),
        ],
    )?;
    if !status_out.stdout.is_empty() {
        return Ok(KeepGuardsResult::Keep(
            "kept: dirty working tree or untracked files".to_string(),
        ));
    }

    // Guard 3: Bucket-4 unknown/modified ignored files, symlinks, special files, or non-UTF-8 paths.
    let classified =
        classify_ignored_files(git, gitdir, check_wt, env_source, cleanup, registered_paths)?;
    if !classified.non_utf8_paths.is_empty() {
        let preview = classified
            .non_utf8_paths
            .iter()
            .take(3)
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: non-UTF-8 ignored path(s): {preview}"
        )));
    }
    if !classified.unknown_or_modified_files.is_empty()
        || !classified.unknown_or_modified_symlinks.is_empty()
        || !classified.special_files.is_empty()
    {
        let mut paths = Vec::new();
        for p in classified.unknown_or_modified_files.iter().take(5) {
            paths.push(p.display().to_string());
        }
        for (p, _) in classified.unknown_or_modified_symlinks.iter().take(3) {
            paths.push(p.display().to_string());
        }
        for (p, kind) in classified.special_files.iter().take(3) {
            paths.push(format!("{} ({kind:?})", p.display()));
        }
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: Bucket-4 ignored files present: {}",
            paths.join(", ")
        )));
    }

    // Guard 4: Clean-filter-aware `flagged_edits()` (only on verified FullTrust checkouts).
    let flagged_res = if dry_run {
        detect_flagged_edits_with_trust_for_dry_run(git, gitdir, check_wt, clean_filter_aware)
    } else {
        detect_flagged_edits_with_trust(git, gitdir, check_wt, clean_filter_aware)
    };
    let flagged = match flagged_res {
        Ok(rep) => rep,
        Err(GroveError::SafetyRefusal(reason)) if reason.contains("missing local") => {
            return Ok(KeepGuardsResult::Keep(format!("kept: {reason}")));
        }
        Err(err) => return Err(err),
    };
    if !flagged.is_empty() {
        let format_paths = |iter: std::iter::Take<std::slice::Iter<'_, PathBuf>>| -> String {
            iter.map(|p| {
                let s = p.to_string_lossy();
                if s.chars().any(char::is_control) {
                    s.escape_default().to_string()
                } else {
                    s.into_owned()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
        };
        if !flagged.assume_unchanged_modified.is_empty()
            || !flagged.skip_worktree_modified.is_empty()
            || !flagged.lossy_clean_filter_paths.is_empty()
        {
            let combined: Vec<PathBuf> = flagged
                .assume_unchanged_modified
                .iter()
                .chain(&flagged.skip_worktree_modified)
                .chain(&flagged.lossy_clean_filter_paths)
                .take(5)
                .cloned()
                .collect();
            return Ok(KeepGuardsResult::Keep(format!(
                "kept: flagged working-tree edits: {}",
                format_paths(combined.iter().take(5))
            )));
        }
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: cannot evaluate configured clean filter for flagged file(s) without an isolated write boundary (or indeterminate attribute/pathname): {}",
            format_paths(flagged.indeterminate_filtered.iter().take(5))
        )));
    }

    // Guard 5: Unreachable current detached HEAD.
    if is_detached && !is_commit_reachable_from_any_ref(git, gitdir, head_oid, surviving_refs)? {
        return Ok(KeepGuardsResult::Keep(
            "kept: unreachable detached HEAD (run `grove rm` manually)".to_string(),
        ));
    }

    // Guard 6: Descendant registered linked worktree, nested `.git` repo, initialized submodule, or `git worktree lock`.
    for other in all_worktrees {
        if other.is_bare {
            continue;
        }
        let other_gitdir = canonicalize_best_effort(&other.gitdir);
        if other_gitdir == gitdir {
            continue;
        }
        let other_path = canonicalize_best_effort(&other.path);
        if other_path.starts_with(check_wt) || other_path.starts_with(orig_wt) {
            return Ok(KeepGuardsResult::Keep(format!(
                "kept: contains descendant registered worktree {}",
                other_path.display()
            )));
        }
    }

    if !classified.nested_git_repos.is_empty() {
        let preview = classified
            .nested_git_repos
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: contains nested .git repository: {preview}"
        )));
    }

    let wt_root = SafeRoot::open(check_wt)?;
    let submodules = discover_initialized_submodules(git, gitdir, check_wt, &wt_root)?;
    if !submodules.is_empty() {
        let preview = submodules
            .iter()
            .take(3)
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Ok(KeepGuardsResult::Keep(format!(
            "kept: contains initialized submodule: {preview}"
        )));
    }

    // Also check untracked directories containing `.git`.
    let untracked_dirs_out = git.run_checked(
        GitMode::PreTrust,
        check_wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            check_wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("-z"),
        ],
    )?;
    for raw in untracked_dirs_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(raw) {
            if let Some(trimmed) = s.strip_suffix('/') {
                let rel = Path::new(trimmed);
                if !trimmed.is_empty() && wt_root.lstat_kind(&rel.join(".git"))?.is_some() {
                    return Ok(KeepGuardsResult::Keep(format!(
                        "kept: contains nested .git repository: {trimmed}"
                    )));
                }
            }
        }
    }

    let gitdir_root = SafeRoot::open(gitdir)?;
    if gitdir_root.lstat_kind(Path::new("locked"))?.is_some()
        && (!in_quarantine || !is_grove_quarantine_lock(gitdir, Some(std::process::id())))
    {
        return Ok(KeepGuardsResult::Keep(
            "kept: worktree is locked".to_string(),
        ));
    }

    Ok(KeepGuardsResult::Clear(Box::new(KeepGuardsClear {
        classified,
        flagged,
    })))
}

// ---------------------------------------------------------------------------
// Background Sync Trigger (§6.1, §6.2)
// ---------------------------------------------------------------------------

/// Spawns a detached, stdio-null `grove --repo <common-dir> sync --background` process if the
/// per-repo throttle interval (`auto_sync_interval_minutes`) has elapsed (§6.1, §6.2).
///
/// Honors `GROVE_DISABLE_BG_SYNC=1`, `GROVE_AUTO_SYNC=0`, and `GROVE_SYNC_BACKGROUND=1` opt-outs
/// and never blocks or fails the caller.
pub fn spawn_background_sync_if_due(
    home: &GroveHome,
    repo_id: &str,
    common_dir: &Path,
    interval_minutes: u64,
) {
    if std::env::var_os("GROVE_DISABLE_BG_SYNC").is_some_and(|v| v == "1")
        || std::env::var_os("GROVE_AUTO_SYNC").is_some_and(|v| v == "0")
        || std::env::var_os("GROVE_SYNC_BACKGROUND").is_some_and(|v| v == "1")
    {
        return;
    }

    // Avoid spawning if current process itself was launched with `--background`.
    if std::env::args_os().any(|a| a == "--background") {
        return;
    }

    let Ok(throttle_path) = home.sync_throttle_path(repo_id) else {
        return;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();

    let interval_secs = interval_minutes.saturating_mul(60);
    if let Ok(Some(state)) = read_json_optional::<SyncThrottleState>(&throttle_path) {
        if now_secs.saturating_sub(state.last_run_epoch_secs) < interval_secs {
            return;
        }
    }

    let Some(grove_bin) = resolve_grove_binary_for_bg_sync(home) else {
        return;
    };
    if !is_dir_writable(&home.root) {
        return;
    }

    let canon_common = canonicalize_best_effort(common_dir);
    let mut cmd = Command::new(&grove_bin);
    scrub_git_command_env(&mut cmd);
    cmd.env("GROVE_HOME", &home.root)
        .env("GROVE_SYNC_BACKGROUND", "1")
        .arg("--repo")
        .arg(&canon_common)
        .arg("sync")
        .arg("--background")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // Detach into its own session so hooks / parent terminals never hang on child PGID/stdio.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    if cmd.spawn().is_ok() {
        let updated_state = SyncThrottleState {
            version: STATE_SCHEMA_VERSION,
            last_run_epoch_secs: now_secs,
        };
        let _ = write_json_atomic(&throttle_path, &updated_state, 0o600);
    }
}

fn is_dir_writable(path: &Path) -> bool {
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
}

fn resolve_grove_binary_for_bg_sync(home: &GroveHome) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(name) = exe.file_name().and_then(|n| n.to_str()) {
            if name == "grove" || name == "git-grove" {
                return Some(exe);
            }
        }
    }

    let launcher = home.bin_dir().join("grove");
    if is_executable_regular_file(&launcher) {
        return Some(launcher);
    }

    if let Ok(exe) = std::env::current_exe() {
        if exe
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            == Some("deps")
        {
            if let Some(cand) = exe
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.join("grove"))
            {
                if is_executable_regular_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }

    None
}

fn is_executable_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

// ---------------------------------------------------------------------------
// Git, Merge-Tree, Reflog, Attributes & `gh` Helpers
// ---------------------------------------------------------------------------

fn rollback_dead_quarantines_in_phase1(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    report: &mut SyncReport,
) {
    let records = match list_quarantine_records(home, Some(repo_id)) {
        Ok(r) => r,
        Err(err) => {
            report
                .notices
                .push(format!("failed to inspect quarantine records: {err}"));
            return;
        }
    };

    for aq in records {
        if !matches!(
            aq.record.phase,
            QuarantinePhase::PreRename | QuarantinePhase::Quarantined
        ) {
            continue;
        }
        if is_pid_start_alive(aq.record.pid, &aq.record.started_at_os) {
            continue;
        }
        match try_locked_dead_quarantine_rollback(home, locks, git, &aq, true) {
            Ok(true) => report.notices.push(format!(
                "auto-rolled back dead-PID quarantine for {}",
                aq.record.original_path
            )),
            Ok(false) => {}
            Err(err) => report.notices.push(format!(
                "failed to auto-roll back dead-PID quarantine for {}: {err}",
                aq.record.original_path
            )),
        }
    }
}

fn fetch_baseline_remote(git: &GitRunner, common_dir: &Path, remote: &str) -> Result<(), String> {
    if remote.is_empty() || remote.starts_with('-') {
        return Ok(());
    }
    let out = git
        .run_with_env_and_stdin(
            GitMode::Mutating,
            common_dir,
            &[
                ("GIT_TERMINAL_PROMPT", OsStr::new("0")),
                ("GIT_OPTIONAL_LOCKS", OsStr::new("0")),
            ],
            &[
                OsStr::new("--no-optional-locks"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("fetch"),
                OsStr::new("--no-auto-gc"),
                OsStr::new("--"),
                OsStr::new(remote),
            ],
            &[],
        )
        .map_err(|e| format!("offline/fetch skipped for remote `{remote}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "offline/fetch failed for remote `{remote}` (continuing with local refs): {}",
            out.stderr_lossy().trim()
        ));
    }
    Ok(())
}

fn check_remote_default_branch_rename(
    git: &GitRunner,
    common_dir: &Path,
    remote: &str,
    current_branch: &str,
) -> Option<String> {
    if remote.is_empty() || remote.starts_with('-') {
        return None;
    }
    let out = git
        .run_with_env_and_stdin(
            GitMode::PreTrust,
            common_dir,
            &[("GIT_TERMINAL_PROMPT", OsStr::new("0"))],
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("ls-remote"),
                OsStr::new("--symref"),
                OsStr::new("--"),
                OsStr::new(remote),
                OsStr::new("HEAD"),
            ],
            &[],
        )
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = out.stdout_lossy();
    let mut remote_default: Option<String> = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("ref: ") {
            if let Some((target, sym)) = rest.split_once('\t') {
                if sym.trim() == "HEAD" {
                    if let Some(branch) = target.trim().strip_prefix("refs/heads/") {
                        remote_default = Some(branch.to_string());
                        break;
                    }
                }
            }
        }
    }
    let new_branch = remote_default?;
    if new_branch == current_branch {
        return None;
    }

    let new_remote_ref = format!("refs/remotes/{remote}/{new_branch}");
    let head_ref = format!("refs/remotes/{remote}/HEAD");
    let check_ref = git
        .run(
            GitMode::PreTrust,
            common_dir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(&format!("{new_remote_ref}^{{commit}}")),
            ],
        )
        .ok();
    if check_ref.is_some_and(|o| o.status.success()) {
        let _ = git.run(
            GitMode::Mutating,
            common_dir,
            &[
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("symbolic-ref"),
                OsStr::new(&head_ref),
                OsStr::new(&new_remote_ref),
            ],
        );
    }
    Some(format!(
        "remote `{remote}` default branch changed from `{current_branch}` to `{new_branch}`"
    ))
}

fn resolve_github_repo_slug(
    git: &GitRunner,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
    enrollment: &RepoEnrollment,
    sync_cfg: &SyncConfig,
) -> Option<String> {
    let remote_name = baseline.remote_name.as_deref().unwrap_or("origin");
    let normalized = if !remote_name.starts_with('-') {
        git.run(
            GitMode::PreTrust,
            common_dir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("remote"),
                OsStr::new("get-url"),
                OsStr::new("--"),
                OsStr::new(remote_name),
            ],
        )
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| normalize_remote_url(o.stdout_lossy().trim()))
        .or_else(|| enrollment.baseline_remote_url_normalized.clone())
    } else {
        enrollment.baseline_remote_url_normalized.clone()
    }?;

    let (host, _) = normalized.split_once('/')?;
    let host_allowed = host.eq_ignore_ascii_case("github.com")
        || sync_cfg
            .ghes_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host));
    host_allowed.then_some(normalized)
}

fn query_github_pr_statuses(
    git: &GitRunner,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
    enrollment: &RepoEnrollment,
    sync_cfg: &SyncConfig,
    worktrees: &[WorktreeInfo],
    candidates: &[(String, String)],
) -> HashMap<(String, String), PrStatus> {
    let mut out_map = HashMap::new();
    let Some(repo_slug) = resolve_github_repo_slug(git, common_dir, baseline, enrollment, sync_cfg)
    else {
        return out_map;
    };

    let mut repo_roots: Vec<PathBuf> = worktrees
        .iter()
        .filter(|w| !w.is_bare && !w.is_prunable)
        .map(|w| w.path.clone())
        .collect();
    repo_roots.push(common_dir.to_path_buf());
    if common_dir.file_name() == Some(OsStr::new(".git")) {
        if let Some(parent) = common_dir.parent() {
            repo_roots.push(parent.to_path_buf());
        }
    }

    let tool_env = SanitizedToolEnv::build(
        std::env::var_os("PATH").as_deref(),
        &repo_roots,
        &enrollment.fallback_bin_dirs,
    );
    let Some(gh_bin) = tool_env.resolve("gh") else {
        return out_map;
    };

    // 1. Batched `--state merged --limit 100`.
    let batched_merged = run_gh_pr_list(
        &gh_bin,
        &tool_env,
        common_dir,
        &[
            "pr",
            "list",
            "-R",
            &repo_slug,
            "--state",
            "merged",
            "--limit",
            "100",
            "--json",
            "baseRefName,headRefName,headRefOid",
        ],
    );
    let Some(merged_items) = batched_merged else {
        return out_map;
    };

    let mut merged_set: HashSet<(String, String)> = HashSet::new();
    for item in merged_items {
        if item.base_ref_name == baseline.branch_name {
            merged_set.insert((item.head_ref_name, item.head_ref_oid));
        }
    }

    let mut matched_branches: HashSet<String> = HashSet::new();
    let mut unmatched_candidates: Vec<&(String, String)> = Vec::new();
    for cand in candidates {
        if merged_set.contains(cand) {
            matched_branches.insert(cand.0.clone());
        } else {
            unmatched_candidates.push(cand);
        }
    }

    // 2. Targeted `--head <branch>` fallback for unmatched candidates (catches older merged PRs and CLOSED PRs).
    let mut closed_branches: HashSet<String> = HashSet::new();
    let mut open_at_tip_set: HashSet<(String, String)> = HashSet::new();
    let mut seen_unmatched_branches: HashSet<String> = HashSet::new();
    for (branch, _) in &unmatched_candidates {
        if !seen_unmatched_branches.insert(branch.clone()) {
            continue;
        }
        if let Some(items) = run_gh_pr_list(
            &gh_bin,
            &tool_env,
            common_dir,
            &[
                "pr",
                "list",
                "-R",
                &repo_slug,
                "--state",
                "all",
                "--head",
                branch,
                "--json",
                "baseRefName,headRefName,headRefOid,state",
            ],
        ) {
            for item in items {
                let state = item
                    .state
                    .as_deref()
                    .map(str::to_ascii_uppercase)
                    .unwrap_or_default();
                match state.as_str() {
                    "MERGED" if item.base_ref_name == baseline.branch_name => {
                        merged_set.insert((item.head_ref_name.clone(), item.head_ref_oid.clone()));
                        if candidates
                            .iter()
                            .any(|(b, oid)| b == &item.head_ref_name && oid == &item.head_ref_oid)
                        {
                            matched_branches.insert(item.head_ref_name);
                        }
                    }
                    "OPEN" => {
                        open_at_tip_set.insert((item.head_ref_name, item.head_ref_oid));
                    }
                    "CLOSED" => {
                        closed_branches.insert(item.head_ref_name);
                    }
                    _ => {}
                }
            }
        }
    }

    // 3. Targeted `--state open --head <branch>` verification for matched candidates (§6.6).
    let mut verified_no_open_branches: HashSet<String> = HashSet::new();
    for branch in &matched_branches {
        if let Some(open_items) = run_gh_pr_list(
            &gh_bin,
            &tool_env,
            common_dir,
            &[
                "pr",
                "list",
                "-R",
                &repo_slug,
                "--state",
                "open",
                "--head",
                branch,
                "--json",
                "baseRefName,headRefName,headRefOid",
            ],
        ) {
            verified_no_open_branches.insert(branch.clone());
            for item in open_items {
                open_at_tip_set.insert((item.head_ref_name, item.head_ref_oid));
            }
        }
    }

    for (branch, tip) in candidates {
        let key = (branch.clone(), tip.clone());
        let status = if open_at_tip_set.contains(&key) {
            PrStatus::OpenAtTip
        } else if merged_set.contains(&key) && verified_no_open_branches.contains(branch) {
            PrStatus::ConfirmedMerged
        } else if closed_branches.contains(branch) {
            PrStatus::ClosedUnmerged
        } else {
            PrStatus::Unknown
        };
        out_map.insert(key, status);
    }

    out_map
}

fn run_gh_pr_list(
    gh_bin: &Path,
    tool_env: &SanitizedToolEnv,
    cwd: &Path,
    args: &[&str],
) -> Option<Vec<GhPrItem>> {
    let mut cmd = Command::new(gh_bin);
    scrub_git_command_env(&mut cmd);
    cmd.current_dir(cwd)
        .env("PATH", &tool_env.path)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .args(args);
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice::<Vec<GhPrItem>>(&output.stdout).ok()
}

fn load_and_maybe_update_start_marker(
    git: &GitRunner,
    common_dir: &Path,
    gitdir: &Path,
    head_oid: &str,
    current_branch: Option<&str>,
    baseline: &ResolvedBaseline,
    dry_run: bool,
) -> Result<Option<StartMarker>, GroveError> {
    let start_path = gitdir.join("grove-start.json");
    let Some(mut marker) = read_json_optional::<StartMarker>(&start_path)? else {
        return Ok(None);
    };
    if dry_run {
        return Ok(Some(marker));
    }

    let desired_branch = current_branch.map(ToString::to_string);
    let head_on_baseline = is_ancestor_pretrust(git, common_dir, head_oid, &baseline.oid)?;

    if marker.branch != desired_branch {
        marker.branch = desired_branch;
        marker.start_sha = head_oid.to_string();
        marker.last_unmerged_sha = (!head_on_baseline).then(|| head_oid.to_string());
        write_json_atomic(&start_path, &marker, 0o600)?;
    } else if !head_on_baseline && marker.last_unmerged_sha.as_deref() != Some(head_oid) {
        marker.last_unmerged_sha = Some(head_oid.to_string());
        write_json_atomic(&start_path, &marker, 0o600)?;
    }

    Ok(Some(marker))
}

fn is_on_baseline_first_parent(
    git: &GitRunner,
    common_dir: &Path,
    tip: &str,
    baseline_oid: &str,
) -> Result<bool, GroveError> {
    if tip == baseline_oid {
        return Ok(true);
    }
    let exclude_tip = format!("^{tip}");
    let out = git.run_checked(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("rev-list"),
            OsStr::new("--first-parent"),
            OsStr::new("--format=%P"),
            OsStr::new(baseline_oid),
            OsStr::new(&exclude_tip),
        ],
    )?;
    for line in out.stdout_lossy().lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("commit ") {
            continue;
        }
        if let Some(first_parent) = trimmed.split_whitespace().next() {
            if first_parent == tip {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn reflog_shows_commit_ancestor(
    git: &GitRunner,
    gitdir: &Path,
    tip: &str,
) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("reflog"),
            OsStr::new("show"),
            OsStr::new("--format=%H%x00%gs"),
            OsStr::new("HEAD"),
            OsStr::new("--"),
        ],
    )?;
    if !out.status.success() {
        return Ok(false);
    }
    for line in out.stdout.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |&b| b == 0);
        let (Some(oid_bytes), Some(msg_bytes)) = (parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(oid), Ok(msg)) = (
            std::str::from_utf8(oid_bytes),
            std::str::from_utf8(msg_bytes),
        ) else {
            continue;
        };
        let oid = oid.trim();
        let msg = msg.trim();
        let is_work_commit = msg.starts_with("commit:")
            || msg.starts_with("commit (amend):")
            || msg.starts_with("cherry-pick:");
        if is_work_commit
            && commit_exists(git, gitdir, oid)?
            && is_ancestor_pretrust(git, gitdir, oid, tip)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

const MAX_GITATTRIBUTES_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier4Outcome {
    SquashMerged,
    CustomMergeDriver,
    MissingLocalObjects,
    NotSquashMerged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeAttrCheck {
    Clear,
    CustomMergeDriver,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckAttrParseResult {
    Clear,
    CustomMergeDriver,
    UnexpectedFormat,
}

struct TreeGitattributesBlob {
    rel_path: PathBuf,
    oid: String,
}

enum TreeGitattributesDiscovery {
    Found(Vec<TreeGitattributesBlob>),
    Inconclusive,
}

/// Ephemeral bare gitdir under `$TMPDIR` whose `objects/info/alternates` points at
/// `<common_dir>/objects` and whose config has no remotes or `extensions.partialClone`,
/// making implicit promisor fetches and `.git/objects` writes impossible on all Git 2.38+
/// versions.
struct IsolatedBareRepo<'a> {
    git: &'a GitRunner,
    tmp_bare: PrivateTempDir,
    has_info_attributes: bool,
}

impl<'a> IsolatedBareRepo<'a> {
    fn open(git: &'a GitRunner, common_dir: &Path) -> Result<Option<Self>, GroveError> {
        let common_objects = canonicalize_best_effort(&common_dir.join("objects"));
        let obj_bytes = common_objects.as_os_str().as_bytes();
        if !obj_bytes.starts_with(b"/")
            || obj_bytes.contains(&b'\n')
            || obj_bytes.contains(&b'\r')
            || obj_bytes.contains(&0)
        {
            return Err(GroveError::SafetyRefusal(format!(
                "cannot configure isolated probe alternates for objects path: {}",
                common_objects.display()
            )));
        }

        let Some(object_format) = query_object_format_readonly(git, common_dir) else {
            return Ok(None);
        };

        let tmp_bare = PrivateTempDir::new("grove-sync-probe")?;
        let objects_info = tmp_bare.path().join("objects").join("info");
        let info_dir = tmp_bare.path().join("info");
        let refs_dir = tmp_bare.path().join("refs");
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&objects_info)?;
        DirBuilder::new().mode(0o700).create(&info_dir)?;
        DirBuilder::new().mode(0o700).create(&refs_dir)?;

        let bare_root = SafeRoot::open(tmp_bare.path())?;
        bare_root.write_atomic_replace(
            Path::new("HEAD"),
            b"ref: refs/heads/main\n",
            0o600,
            true,
        )?;
        let config_bytes: &[u8] = if object_format == "sha256" {
            b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        } else {
            b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
        };
        bare_root.write_atomic_replace(Path::new("config"), config_bytes, 0o600, true)?;

        let mut alternates_payload = obj_bytes.to_vec();
        alternates_payload.push(b'\n');
        bare_root.write_atomic_replace(
            Path::new("objects/info/alternates"),
            &alternates_payload,
            0o600,
            true,
        )?;

        let mut has_info_attributes = false;
        let repo_info_attrs = common_dir.join("info/attributes");
        match lstat_optional(&repo_info_attrs)? {
            None => {}
            Some(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Ok(None);
            }
            Some(_) => {
                let common_root = SafeRoot::open(common_dir)?;
                let Ok(bytes) =
                    common_root.read_capped(Path::new("info/attributes"), MAX_GITATTRIBUTES_BYTES)
                else {
                    return Ok(None);
                };
                bare_root.write_atomic_replace(
                    Path::new("info/attributes"),
                    &bytes,
                    0o600,
                    true,
                )?;
                has_info_attributes = true;
            }
        }

        Ok(Some(Self {
            git,
            tmp_bare,
            has_info_attributes,
        }))
    }

    fn run(
        &self,
        work_tree: Option<&Path>,
        args: &[&OsStr],
        stdin: &[u8],
    ) -> Result<crate::git::GitOutput, GroveError> {
        let envs = [
            ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
            ("GIT_CONFIG_GLOBAL", OsStr::new("/dev/null")),
            ("GIT_CONFIG_NOSYSTEM", OsStr::new("1")),
            ("GIT_ATTR_NOSYSTEM", OsStr::new("1")),
        ];
        let mut full_args: Vec<&OsStr> = Vec::with_capacity(args.len() + 20);
        full_args.extend([
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("core.pager=cat"),
            OsStr::new("-c"),
            OsStr::new("core.attributesfile=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("diff.external="),
            OsStr::new("-c"),
            OsStr::new("filter.lfs.smudge=cat"),
            OsStr::new("-c"),
            OsStr::new("filter.lfs.process="),
            OsStr::new("-c"),
            OsStr::new("filter.lfs.clean=cat"),
            OsStr::new("-c"),
            OsStr::new("filter.lfs.required=false"),
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            self.tmp_bare.path().as_os_str(),
        ]);
        if let Some(wt) = work_tree {
            full_args.push(OsStr::new("--work-tree"));
            full_args.push(wt.as_os_str());
        }
        full_args.extend_from_slice(args);
        let cwd = work_tree.unwrap_or(self.tmp_bare.path());
        self.git
            .run_with_env_and_stdin(GitMode::ReadOnly, cwd, &envs, &full_args, stdin)
    }
}

fn query_object_format_readonly(git: &GitRunner, common_dir: &Path) -> Option<String> {
    let out = git
        .run_with_env_and_stdin(
            GitMode::ReadOnly,
            common_dir,
            &[
                ("GIT_NO_LAZY_FETCH", OsStr::new("1")),
                ("GIT_CONFIG_GLOBAL", OsStr::new("/dev/null")),
                ("GIT_CONFIG_NOSYSTEM", OsStr::new("1")),
            ],
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("--show-object-format"),
            ],
            &[],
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

fn validate_oid_arg(oid: &str, label: &str) -> Result<(), GroveError> {
    if oid.is_empty() || oid.starts_with('-') || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing invalid {label} OID: `{oid}`"
        )));
    }
    Ok(())
}

fn evaluate_tier4_squash_merge(
    git: &GitRunner,
    common_dir: &Path,
    baseline_oid: &str,
    tip: &str,
) -> Result<Tier4Outcome, GroveError> {
    validate_oid_arg(baseline_oid, "baseline")?;
    validate_oid_arg(tip, "candidate tip")?;

    let Some(isolated) = IsolatedBareRepo::open(git, common_dir)? else {
        return Ok(Tier4Outcome::MissingLocalObjects);
    };

    let mb_out = isolated.run(
        None,
        &[
            OsStr::new("merge-base"),
            OsStr::new(baseline_oid),
            OsStr::new(tip),
        ],
        &[],
    )?;
    let mb = if mb_out.status.success() {
        let oid = mb_out.stdout_lossy().trim().to_string();
        if oid.is_empty() {
            return Ok(Tier4Outcome::NotSquashMerged);
        }
        oid
    } else if mb_out.status.code() == Some(1)
        && mb_out.stderr.iter().all(|b| b.is_ascii_whitespace())
    {
        return Ok(Tier4Outcome::NotSquashMerged);
    } else {
        return Ok(Tier4Outcome::MissingLocalObjects);
    };

    if mb == tip {
        return Ok(Tier4Outcome::NotSquashMerged);
    }
    validate_oid_arg(&mb, "merge-base")?;

    let Some(mb_tree) = resolve_tree_oid_isolated(&isolated, &mb)? else {
        return Ok(Tier4Outcome::MissingLocalObjects);
    };
    let Some(tip_tree) = resolve_tree_oid_isolated(&isolated, tip)? else {
        return Ok(Tier4Outcome::MissingLocalObjects);
    };
    if mb_tree == tip_tree {
        return Ok(Tier4Outcome::NotSquashMerged);
    }

    let Some(baseline_tree) = resolve_tree_oid_isolated(&isolated, baseline_oid)? else {
        return Ok(Tier4Outcome::MissingLocalObjects);
    };

    let diff_out = isolated.run(
        None,
        &[
            OsStr::new("diff-tree"),
            OsStr::new("-r"),
            OsStr::new("--name-only"),
            OsStr::new("-z"),
            OsStr::new(&mb),
            OsStr::new(tip),
            OsStr::new("--"),
        ],
        &[],
    )?;
    if !diff_out.status.success() {
        return Ok(Tier4Outcome::MissingLocalObjects);
    }
    let changed_paths: Vec<Vec<u8>> = diff_out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_vec())
        .collect();
    if changed_paths.is_empty() {
        return Ok(Tier4Outcome::NotSquashMerged);
    }

    for commit_oid in [baseline_oid, tip] {
        match check_tree_gitattributes_isolated(&isolated, commit_oid, &changed_paths)? {
            TreeAttrCheck::Clear => {}
            TreeAttrCheck::CustomMergeDriver => return Ok(Tier4Outcome::CustomMergeDriver),
            TreeAttrCheck::Inconclusive => return Ok(Tier4Outcome::MissingLocalObjects),
        }
    }

    merge_tree_equals_baseline_isolated(&isolated, baseline_oid, tip, &baseline_tree)
}

fn resolve_tree_oid_isolated(
    isolated: &IsolatedBareRepo<'_>,
    commit_oid: &str,
) -> Result<Option<String>, GroveError> {
    let spec = format!("{commit_oid}^{{tree}}");
    let out = isolated.run(
        None,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new(&spec),
        ],
        &[],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let tree_oid = out.stdout_lossy().trim().to_string();
    if tree_oid.is_empty() {
        return Ok(None);
    }
    let exists_out = isolated.run(
        None,
        &[
            OsStr::new("cat-file"),
            OsStr::new("-e"),
            OsStr::new(&tree_oid),
        ],
        &[],
    )?;
    if !exists_out.status.success() {
        return Ok(None);
    }
    Ok(Some(tree_oid))
}

fn check_tree_gitattributes_isolated(
    isolated: &IsolatedBareRepo<'_>,
    commit_oid: &str,
    changed_paths: &[Vec<u8>],
) -> Result<TreeAttrCheck, GroveError> {
    let ls_out = isolated.run(
        None,
        &[
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("--full-tree"),
            OsStr::new("-z"),
            OsStr::new(commit_oid),
        ],
        &[],
    )?;
    if !ls_out.status.success() {
        return Ok(TreeAttrCheck::Inconclusive);
    }

    let blobs = match parse_ls_tree_gitattributes(&ls_out.stdout) {
        TreeGitattributesDiscovery::Found(b) => b,
        TreeGitattributesDiscovery::Inconclusive => return Ok(TreeAttrCheck::Inconclusive),
    };

    if blobs.is_empty() && !isolated.has_info_attributes {
        return Ok(TreeAttrCheck::Clear);
    }

    let attr_dir = PrivateTempDir::new("grove-attr-wt")?;
    let attr_root = SafeRoot::open(attr_dir.path())?;
    for entry in &blobs {
        let blob_out = isolated.run(
            None,
            &[
                OsStr::new("cat-file"),
                OsStr::new("blob"),
                OsStr::new(&entry.oid),
            ],
            &[],
        )?;
        if !blob_out.status.success() || (blob_out.stdout.len() as u64) > MAX_GITATTRIBUTES_BYTES {
            return Ok(TreeAttrCheck::Inconclusive);
        }
        attr_root.write_atomic_replace(&entry.rel_path, &blob_out.stdout, 0o600, true)?;
    }

    let mut stdin_bytes = Vec::new();
    for path in changed_paths {
        stdin_bytes.extend_from_slice(path);
        stdin_bytes.push(0);
    }

    let attr_out = isolated.run(
        Some(attr_dir.path()),
        &[
            OsStr::new("check-attr"),
            OsStr::new("--stdin"),
            OsStr::new("-z"),
            OsStr::new("merge"),
        ],
        &stdin_bytes,
    )?;
    if !attr_out.status.success() {
        return Ok(TreeAttrCheck::Inconclusive);
    }

    match parse_check_attr_merge_output(&attr_out.stdout, changed_paths) {
        CheckAttrParseResult::Clear => Ok(TreeAttrCheck::Clear),
        CheckAttrParseResult::CustomMergeDriver => Ok(TreeAttrCheck::CustomMergeDriver),
        CheckAttrParseResult::UnexpectedFormat => Ok(TreeAttrCheck::Inconclusive),
    }
}

fn parse_ls_tree_gitattributes(stdout: &[u8]) -> TreeGitattributesDiscovery {
    let mut out = Vec::new();
    for record in stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab_pos) = record.iter().position(|&b| b == b'\t') else {
            return TreeGitattributesDiscovery::Inconclusive;
        };
        let meta_bytes = &record[..tab_pos];
        let path_bytes = &record[tab_pos + 1..];
        let is_gitattributes =
            path_bytes == b".gitattributes" || path_bytes.ends_with(b"/.gitattributes");
        if !is_gitattributes {
            continue;
        }

        let Ok(meta_str) = std::str::from_utf8(meta_bytes) else {
            return TreeGitattributesDiscovery::Inconclusive;
        };
        let mut parts = meta_str.split_whitespace();
        let (Some(mode), Some(obj_type), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return TreeGitattributesDiscovery::Inconclusive;
        };
        if obj_type != "blob" || (mode != "100644" && mode != "100755") {
            return TreeGitattributesDiscovery::Inconclusive;
        }
        if oid.is_empty() || oid.starts_with('-') || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return TreeGitattributesDiscovery::Inconclusive;
        }

        let Ok(path_str) = std::str::from_utf8(path_bytes) else {
            return TreeGitattributesDiscovery::Inconclusive;
        };
        let rel_path = PathBuf::from(path_str);
        let Ok(comps) = validate_rel_path(&rel_path) else {
            return TreeGitattributesDiscovery::Inconclusive;
        };
        if comps.is_empty() || comps.iter().any(|c| c == OsStr::new(".git")) {
            return TreeGitattributesDiscovery::Inconclusive;
        }
        out.push(TreeGitattributesBlob {
            rel_path,
            oid: oid.to_string(),
        });
    }
    TreeGitattributesDiscovery::Found(out)
}

fn parse_check_attr_merge_output(
    stdout: &[u8],
    expected_paths: &[Vec<u8>],
) -> CheckAttrParseResult {
    let Some(without_trailing_nul) = stdout.strip_suffix(b"\0") else {
        return CheckAttrParseResult::UnexpectedFormat;
    };
    let fields: Vec<&[u8]> = without_trailing_nul.split(|&b| b == 0).collect();
    let (chunks, rem) = fields.as_chunks::<3>();
    if !rem.is_empty() || chunks.len() != expected_paths.len() {
        return CheckAttrParseResult::UnexpectedFormat;
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        if chunk[0] != expected_paths[idx].as_slice() || chunk[1] != b"merge" {
            return CheckAttrParseResult::UnexpectedFormat;
        }
        let Ok(val) = std::str::from_utf8(chunk[2]) else {
            return CheckAttrParseResult::UnexpectedFormat;
        };
        if val != "unspecified" && val != "set" {
            return CheckAttrParseResult::CustomMergeDriver;
        }
    }
    CheckAttrParseResult::Clear
}

/// Runs `git merge-tree --write-tree --no-messages <baseline_oid> <tip>` strictly inside
/// the ephemeral [`IsolatedBareRepo`] under `$TMPDIR` with `objects/info/alternates` pointing at
/// `<common-dir>/objects`, guaranteeing zero fetches and zero writes to `.git/objects` (§5.2, §6.6).
fn merge_tree_equals_baseline_isolated(
    isolated: &IsolatedBareRepo<'_>,
    baseline_oid: &str,
    tip: &str,
    baseline_tree_oid: &str,
) -> Result<Tier4Outcome, GroveError> {
    let out = isolated.run(
        None,
        &[
            OsStr::new("merge-tree"),
            OsStr::new("--write-tree"),
            OsStr::new("--no-messages"),
            OsStr::new(baseline_oid),
            OsStr::new(tip),
        ],
        &[],
    )?;

    if out.status.success() {
        let stdout = out.stdout_lossy();
        let merged_tree = stdout.lines().next().unwrap_or("").trim();
        if !merged_tree.is_empty() && merged_tree == baseline_tree_oid {
            return Ok(Tier4Outcome::SquashMerged);
        }
        return Ok(Tier4Outcome::NotSquashMerged);
    }

    if out.status.code() == Some(1) && out.stderr.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(Tier4Outcome::NotSquashMerged);
    }

    Ok(Tier4Outcome::MissingLocalObjects)
}

fn resolve_live_baseline_oid(
    git: &GitRunner,
    common_dir: &Path,
    baseline: &ResolvedBaseline,
) -> Result<String, GroveError> {
    let spec = format!("{}^{{commit}}", baseline.ref_name);
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&spec),
        ],
    )?;
    if out.status.success() {
        let oid = out.stdout_lossy().trim().to_string();
        if !oid.is_empty() {
            return Ok(oid);
        }
    }
    Ok(String::new())
}

fn collect_surviving_ref_oids_for_sync(
    git: &GitRunner,
    common_dir: &Path,
    baseline_oid: &str,
) -> Result<BTreeSet<String>, GroveError> {
    let mut oids = BTreeSet::new();
    if !baseline_oid.is_empty() {
        oids.insert(baseline_oid.to_string());
    }
    let out = git.run_checked(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("for-each-ref"),
            OsStr::new("--format=%(objectname)"),
            OsStr::new("refs/heads"),
            OsStr::new("refs/remotes"),
            OsStr::new("refs/tags"),
        ],
    )?;
    for line in out.stdout_lossy().lines() {
        let oid = line.trim();
        if !oid.is_empty() {
            oids.insert(oid.to_string());
        }
    }
    Ok(oids)
}

fn is_commit_reachable_from_any_ref(
    git: &GitRunner,
    gitdir: &Path,
    candidate_oid: &str,
    surviving_oids: &BTreeSet<String>,
) -> Result<bool, GroveError> {
    if surviving_oids.contains(candidate_oid) {
        return Ok(true);
    }
    if surviving_oids.is_empty() {
        return Ok(false);
    }
    let mut stdin = String::new();
    stdin.push_str(candidate_oid);
    stdin.push('\n');
    for s in surviving_oids {
        stdin.push('^');
        stdin.push_str(s);
        stdin.push('\n');
    }
    let out = git.run_with_stdin(
        GitMode::PreTrust,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("rev-list"),
            OsStr::new("--max-count=1"),
            OsStr::new("--stdin"),
        ],
        stdin.as_bytes(),
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git rev-list reachability check failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().is_empty())
}

// ---------------------------------------------------------------------------
// Idle, Scope, Exclusion & Formatting Helpers
// ---------------------------------------------------------------------------

fn origin_in_scope(origin: HarnessOrigin, sync_cfg: &SyncConfig) -> bool {
    match origin {
        HarnessOrigin::Grove => true,
        HarnessOrigin::T3
        | HarnessOrigin::Claude
        | HarnessOrigin::Cursor
        | HarnessOrigin::Codex
        | HarnessOrigin::Fathom => sync_cfg.cross_harness,
        HarnessOrigin::Manual => sync_cfg.include_manual,
    }
}

fn required_idle_duration(
    evidence: &FinishedEvidence,
    origin: HarnessOrigin,
    sync_cfg: &SyncConfig,
    opts: &SyncOptions,
) -> Duration {
    if !evidence.is_merged() {
        let tier6_secs = match evidence {
            FinishedEvidence::StaleEmptyBranch => sync_cfg.stale_empty_hours.saturating_mul(3600),
            FinishedEvidence::DetachedOrphan => sync_cfg.orphan_idle_hours.saturating_mul(3600),
            _ => unreachable!(),
        };
        if opts.background {
            let harness_floor_secs = match origin {
                HarnessOrigin::Grove => sync_cfg.background_idle_minutes.saturating_mul(60),
                HarnessOrigin::T3
                | HarnessOrigin::Claude
                | HarnessOrigin::Cursor
                | HarnessOrigin::Codex
                | HarnessOrigin::Fathom
                | HarnessOrigin::Manual => sync_cfg.harness_idle_hours.saturating_mul(3600),
            };
            return Duration::from_secs(tier6_secs.max(harness_floor_secs));
        }
        return Duration::from_secs(tier6_secs);
    }

    if opts.background {
        let secs = match origin {
            HarnessOrigin::Grove => sync_cfg.background_idle_minutes.saturating_mul(60),
            HarnessOrigin::T3
            | HarnessOrigin::Claude
            | HarnessOrigin::Cursor
            | HarnessOrigin::Codex
            | HarnessOrigin::Fathom
            | HarnessOrigin::Manual => sync_cfg.harness_idle_hours.saturating_mul(3600),
        };
        Duration::from_secs(secs)
    } else if opts.now {
        Duration::ZERO
    } else {
        Duration::from_secs(sync_cfg.manual_idle_minutes.saturating_mul(60))
    }
}

fn compute_worktree_idle_duration(
    gitdir: &Path,
    wt_path: &Path,
    cleanup: &CleanupConfig,
) -> Result<Duration, GroveError> {
    let mut newest: Option<SystemTime> = None;
    let mut bump = |path: &Path| {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if let Ok(m) = meta.modified() {
                newest = Some(match newest {
                    Some(prev) => prev.max(m),
                    None => m,
                });
            }
        }
    };

    bump(&gitdir.join("HEAD"));
    bump(&gitdir.join("index"));
    bump(&gitdir.join("grove-hydrated.json"));
    bump(wt_path);

    let disposable_matcher = DisposableMatcher::new(&cleanup.disposable_paths);
    let wt_root = SafeRoot::open(wt_path)?;
    let entries = wt_root.walk_subtree_with_kind(Path::new("."), |rel, _kind| {
        Ok(rel.file_name() == Some(OsStr::new(".git")) || disposable_matcher.matches(rel))
    })?;

    for (entry, _) in entries {
        bump(&wt_path.join(&entry.rel_path));
    }

    let now = SystemTime::now();
    Ok(newest
        .and_then(|t| now.duration_since(t).ok())
        .unwrap_or(Duration::ZERO))
}

fn compute_prunable_gitdir_age(gitdir: &Path) -> Result<Duration, GroveError> {
    let mut newest: Option<SystemTime> = None;
    let mut bump = |path: &Path| {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if let Ok(m) = meta.modified() {
                newest = Some(match newest {
                    Some(prev) => prev.max(m),
                    None => m,
                });
            }
        }
    };
    bump(gitdir);
    bump(&gitdir.join("HEAD"));
    bump(&gitdir.join("index"));
    bump(&gitdir.join("gitdir"));
    let now = SystemTime::now();
    Ok(newest
        .and_then(|t| now.duration_since(t).ok())
        .unwrap_or(Duration::ZERO))
}

struct ExcludeMatcher {
    raw_patterns: Vec<String>,
    globs: Vec<GlobMatcher>,
}

fn build_exclude_matchers(patterns: &[String]) -> ExcludeMatcher {
    let mut raw_patterns = Vec::new();
    let mut globs = Vec::new();
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        raw_patterns.push(trimmed.to_string());
        if let Ok(g) = GlobBuilder::new(trimmed).literal_separator(false).build() {
            globs.push(g.compile_matcher());
        }
    }
    ExcludeMatcher {
        raw_patterns,
        globs,
    }
}

fn is_path_excluded(raw_wt: &Path, canon_wt: &Path, matcher: &ExcludeMatcher) -> bool {
    for pat in &matcher.raw_patterns {
        let pat_path = Path::new(pat);
        let pat_canon = canonicalize_best_effort(pat_path);
        if canon_wt == pat_path
            || canon_wt == pat_canon
            || canon_wt.starts_with(pat_path)
            || canon_wt.starts_with(&pat_canon)
            || raw_wt.starts_with(pat_path)
        {
            return true;
        }
    }
    let raw_str = raw_wt.to_string_lossy();
    let canon_str = canon_wt.to_string_lossy();
    matcher
        .globs
        .iter()
        .any(|g| g.is_match(raw_str.as_ref()) || g.is_match(canon_str.as_ref()))
}

fn format_duration_short(dur: Duration) -> String {
    let secs = dur.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

fn deleting_phase_error(wt_hash: &str, snapshot_id: Option<&str>, msg: &str) -> GroveError {
    let apply_hint = snapshot_id
        .map(|sid| format!("; restore archived snapshot via `grove restore --apply {sid}`"))
        .unwrap_or_default();
    GroveError::SafetyRefusal(format!(
        "{msg}; quarantine remains in `deleting` phase — finish cleanup with `grove restore --recover-quarantine {wt_hash} --finish`{apply_hint}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::LockManager;
    use tempfile::TempDir;

    #[test]
    fn run_sync_rejects_dry_run_with_fetch_as_usage_error() {
        let tmp = TempDir::new().unwrap();
        let home = GroveHome::ensure_initialized_at(tmp.path().join(".grove")).unwrap();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();

        let err = run_sync(
            &home,
            &locks,
            &git,
            tmp.path(),
            &SyncOptions {
                dry_run: true,
                fetch: Some(true),
                ..SyncOptions::default()
            },
        )
        .expect_err("dry_run && fetch=Some(true) must fail with Usage");
        assert!(matches!(err, GroveError::Usage(_)));
    }

    #[test]
    fn check_tree_gitattributes_isolated_handles_quoted_patterns_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let repo = canonicalize_best_effort(&tmp.path().join("repo"));
        fs::create_dir_all(&repo).unwrap();
        let git = GitRunner::new();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = git
                .run_with_env_and_stdin(
                    GitMode::Mutating,
                    cwd,
                    &[
                        ("GIT_CONFIG_GLOBAL", OsStr::new("/dev/null")),
                        ("GIT_CONFIG_NOSYSTEM", OsStr::new("1")),
                        ("GIT_AUTHOR_NAME", OsStr::new("Grove Test")),
                        ("GIT_AUTHOR_EMAIL", OsStr::new("grove@example.com")),
                        ("GIT_COMMITTER_NAME", OsStr::new("Grove Test")),
                        ("GIT_COMMITTER_EMAIL", OsStr::new("grove@example.com")),
                    ],
                    &args.iter().map(OsStr::new).collect::<Vec<_>>(),
                    &[],
                )
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                out.stderr_lossy()
            );
            out.stdout_lossy().trim().to_string()
        };

        run_git(&repo, &["init", "-b", "main"]);
        fs::create_dir_all(repo.join("sub")).unwrap();
        fs::write(
            repo.join(".gitattributes"),
            "\"docs/release notes.txt\" merge=custom\n*.bin -merge\n*.norm merge\n*.unset !merge\n",
        )
        .unwrap();
        fs::write(repo.join("sub/.gitattributes"), "*.txt merge=subdrv\n").unwrap();
        run_git(&repo, &["add", ".gitattributes", "sub/.gitattributes"]);
        run_git(&repo, &["commit", "-m", "attrs"]);
        let commit_oid = run_git(&repo, &["rev-parse", "HEAD"]);
        let common_dir = canonicalize_best_effort(&repo.join(".git"));
        let isolated = IsolatedBareRepo::open(&git, &common_dir).unwrap().unwrap();

        assert_eq!(
            check_tree_gitattributes_isolated(
                &isolated,
                &commit_oid,
                &[b"docs/release notes.txt".to_vec()]
            )
            .unwrap(),
            TreeAttrCheck::CustomMergeDriver
        );
        assert_eq!(
            check_tree_gitattributes_isolated(
                &isolated,
                &commit_oid,
                &[b"assets/logo.bin".to_vec()]
            )
            .unwrap(),
            TreeAttrCheck::CustomMergeDriver
        );
        assert_eq!(
            check_tree_gitattributes_isolated(&isolated, &commit_oid, &[b"sub/notes.txt".to_vec()])
                .unwrap(),
            TreeAttrCheck::CustomMergeDriver
        );
        assert_eq!(
            check_tree_gitattributes_isolated(
                &isolated,
                &commit_oid,
                &[
                    b"plain.norm".to_vec(),
                    b"other.unset".to_vec(),
                    b"readme.md".to_vec()
                ]
            )
            .unwrap(),
            TreeAttrCheck::Clear
        );

        // Symlinked `.gitattributes` entry must fail closed (Inconclusive).
        fs::remove_file(repo.join("sub/.gitattributes")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", repo.join("sub/.gitattributes")).unwrap();
        run_git(&repo, &["add", "sub/.gitattributes"]);
        run_git(&repo, &["commit", "-m", "symlink attr"]);
        let sym_commit = run_git(&repo, &["rev-parse", "HEAD"]);
        assert_eq!(
            check_tree_gitattributes_isolated(&isolated, &sym_commit, &[b"sub/notes.txt".to_vec()])
                .unwrap(),
            TreeAttrCheck::Inconclusive
        );
    }
}
