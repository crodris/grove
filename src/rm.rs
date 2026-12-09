use crate::classifier::{
    classify_ignored_files, detect_flagged_edits_with_trust, is_protected_worktree,
    ClassifiedIgnored, FlaggedEditsReport,
};
use crate::commands::{enforce_remote_url_pin, require_enrolled_gate0, EnrolledGate0};
use crate::config::{
    CliOverrides, EffectiveConfig, GroveHome, QuarantineMode, QuarantinePhase, UserConfig,
};
use crate::exit::GroveError;
use crate::git::{
    bare_primary_worktrees, canonicalize_best_effort, list_worktrees, normalize_lexical,
    resolve_baseline, resolve_head_oid_pretrust, resolved_env_source, GitMode, GitRunner,
    WorktreeInfo,
};
use crate::hydrate::{detect_in_progress_git_op, verify_worktree_identity_locked};
use crate::locks::LockManager;
use crate::ports::free_slot_for_gitdir;
use crate::proc_scan::{scan_open_processes_under, ProcScanResult};
use crate::quarantine::{
    advance_quarantine_phase, enter_quarantine, finalize_quarantine_cleanup,
    list_quarantine_records, lstat_optional, remove_dir_if_exists, rollback_quarantine,
    verify_dir_deletable, worktree_quarantine_hash, ActiveQuarantine,
};
use crate::rescue::{
    create_and_verify_snapshot_with_hook, discover_initialized_submodules,
    ensure_nested_repo_clean, resolve_nested_gitdir, RescueRequest,
};
use crate::safe_fs::{SafeFileType, SafeRoot};
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Options controlling `grove rm` execution (§6.2, §6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmOptions {
    pub target: String,
    pub force: bool,
    pub allow_large_rescue: bool,
    pub skip_special_files: bool,
}

/// Summary of a completed `grove rm` operation (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmOutcome {
    pub removed_path: PathBuf,
    pub gitdir: PathBuf,
    pub snapshot_id: Option<String>,
    pub was_prunable: bool,
}

/// Executes the full `grove rm` pipeline (§6.6 Steps 1–5):
/// - Enforces immutable safety refusals (main/`env_source`/bare-primary, active quarantine,
///   caller `cwd` inside target, descendant worktrees, in-progress Git ops/conflicts, dirty
///   submodules/nested repos, dirty/untracked unborn `HEAD`, non-UTF-8 paths, non-deletable dirs).
/// - Acquires Rank 2 `worktree.lock` -> Step 2-3 atomic quarantine + admin backup + `proc_scan` ->
///   Step 4 private verified rescue under Rank 5 `saved.lock` -> Step 5 `deleting` phase,
///   targeted directory/gitdir deletion, quarantine cleanup, and Rank 6 `slots.lock` release.
/// - Never deletes local Git branches.
pub fn run_rm(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &RmOptions,
) -> Result<RmOutcome, GroveError> {
    run_rm_with_prelock_hook(home, locks, git, repo_path, opts, || Ok(()))
}

#[doc(hidden)]
pub fn run_rm_with_prelock_hook<F>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &RmOptions,
    before_lock: F,
) -> Result<RmOutcome, GroveError>
where
    F: FnOnce() -> Result<(), GroveError>,
{
    if opts.target.is_empty() || opts.target.contains('\0') {
        return Err(GroveError::Usage(
            "invalid worktree target: must be non-empty and must not contain NUL bytes".into(),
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
    let baseline = resolve_baseline(git, &common_dir, enrollment.default_branch.as_deref())?;
    let worktrees = list_worktrees(git, &common_dir)?;

    let cwd = std::env::current_dir()?;
    let canon_cwd = canonicalize_best_effort(&cwd);

    let resolved_target = match resolve_target_worktree(&opts.target, &cwd, &worktrees)? {
        Some(rt) => rt,
        None => {
            if let Some(aq) = find_quarantine_for_target(home, &repo_id, &opts.target)? {
                return Err(active_quarantine_refusal(&aq));
            }
            return Err(GroveError::Operational(format!(
                "no registered worktree matching `{}`",
                opts.target
            )));
        }
    };
    let target_match_kind = resolved_target.kind;
    let target_wt = resolved_target.worktree;

    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let bare_primaries =
        bare_primary_worktrees(&worktrees, &baseline, enrollment.env_source.as_deref());

    enforce_prelock_immutable_guards(
        home,
        &repo_id,
        &target_wt,
        &worktrees,
        env_source.as_deref(),
        &bare_primaries,
        &canon_cwd,
    )?;

    let canon_gitdir = canonicalize_best_effort(&target_wt.gitdir);
    let canon_wt = canonicalize_best_effort(&target_wt.path);
    ensure_utf8_path(&canon_wt, "worktree path")?;
    ensure_utf8_path(&canon_gitdir, "worktree gitdir")?;

    if canon_gitdir == common_dir {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to remove repository common gitdir: {}",
            canon_gitdir.display()
        )));
    }
    let orig_gitdir_meta = match fs::symlink_metadata(&canon_gitdir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlinked or non-directory worktree gitdir: {}",
                    canon_gitdir.display()
                )));
            }
            meta
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GroveError::Operational(format!(
                "worktree gitdir does not exist on disk: {}",
                canon_gitdir.display()
            )));
        }
        Err(err) => return Err(err.into()),
    };
    let orig_gitdir_id = (orig_gitdir_meta.dev(), orig_gitdir_meta.ino());
    let orig_wt_id = lstat_optional(&canon_wt)?.map(|meta| (meta.dev(), meta.ino()));

    let effective_cfg =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());
    let secret_mode = effective_cfg.env.parsed_secret_mode()?;

    before_lock()?;

    // Rank 2: acquire per-worktree lock (§5.3) and re-validate state inside lock.
    let wt_lock = locks.acquire_worktree_path(&canon_gitdir, None)?;

    let locked_worktrees = list_worktrees(git, &common_dir)?;
    let locked_wt = locked_worktrees
        .iter()
        .find(|w| canonicalize_best_effort(&w.gitdir) == canon_gitdir)
        .cloned()
        .ok_or_else(|| {
            GroveError::Operational(format!(
                "worktree registration for {} vanished before lock acquisition",
                canon_wt.display()
            ))
        })?;
    let locked_canon_wt = canonicalize_best_effort(&locked_wt.path);
    if locked_canon_wt != canon_wt {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal: worktree path changed while waiting for lock (was {}, now {}); select the target again",
            canon_wt.display(),
            locked_canon_wt.display()
        )));
    }
    match fs::symlink_metadata(&canon_gitdir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing removal: worktree gitdir {} became a symlink or non-directory while waiting for lock; select the target again",
                    canon_gitdir.display()
                )));
            }
            if (meta.dev(), meta.ino()) != orig_gitdir_id {
                return Err(GroveError::SafetyRefusal(format!(
                    "worktree registration was replaced while waiting for lock; select the target again ({})",
                    canon_wt.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GroveError::SafetyRefusal(format!(
                "worktree registration was replaced or vanished while waiting for lock; select the target again ({})",
                canon_wt.display()
            )));
        }
        Err(err) => return Err(err.into()),
    }
    if let Some(expected_wt_id) = orig_wt_id {
        if let Some(wt_meta) = lstat_optional(&canon_wt)? {
            if (wt_meta.dev(), wt_meta.ino()) != expected_wt_id {
                return Err(GroveError::SafetyRefusal(format!(
                    "worktree checkout directory was replaced while waiting for lock; select the target again ({})",
                    canon_wt.display()
                )));
            }
        }
    } else if lstat_optional(&canon_wt)?.is_some() {
        return Err(GroveError::SafetyRefusal(format!(
            "worktree checkout directory appeared while waiting for lock; select the target again ({})",
            canon_wt.display()
        )));
    }
    if target_match_kind == TargetMatchKind::Branch {
        let branch_short = opts
            .target
            .strip_prefix("refs/heads/")
            .unwrap_or(&opts.target);
        let re_resolved = resolve_target_worktree(&opts.target, &cwd, &locked_worktrees)?;
        let still_matches = !locked_wt.is_bare
            && locked_wt.short_branch() == Some(branch_short)
            && matches!(
                re_resolved,
                Some(ref rt)
                    if rt.kind == TargetMatchKind::Branch
                        && canonicalize_best_effort(&rt.worktree.gitdir) == canon_gitdir
                        && canonicalize_best_effort(&rt.worktree.path) == canon_wt
            );
        if !still_matches {
            let now_branch = locked_wt
                .short_branch()
                .map(|b| format!("branch `{b}`"))
                .unwrap_or_else(|| "detached HEAD".to_string());
            return Err(GroveError::SafetyRefusal(format!(
                "refusing removal: worktree {} changed from `{branch_short}` to {now_branch} while waiting for lock; select the target again",
                canon_wt.display()
            )));
        }
    }
    let locked_env_source =
        resolved_env_source(&locked_worktrees, enrollment.env_source.as_deref());
    let locked_bare_primaries = bare_primary_worktrees(
        &locked_worktrees,
        &baseline,
        enrollment.env_source.as_deref(),
    );

    enforce_prelock_immutable_guards(
        home,
        &repo_id,
        &locked_wt,
        &locked_worktrees,
        locked_env_source.as_deref(),
        &locked_bare_primaries,
        &canon_cwd,
    )?;

    let registered_paths: Vec<PathBuf> = locked_worktrees
        .iter()
        .filter(|w| !w.is_bare && !w.is_prunable)
        .map(|w| canonicalize_best_effort(&w.path))
        .collect();

    let baseline_remote_url_normalized = enrollment.baseline_remote_url_normalized.as_deref();

    let wt_missing = lstat_optional(&canon_wt)?.is_none();
    if locked_wt.is_prunable || wt_missing {
        return remove_prunable_worktree(
            home,
            locks,
            git,
            wt_lock,
            &repo_id,
            &common_dir,
            &baseline,
            baseline_remote_url_normalized,
            &locked_wt,
            &canon_wt,
            &canon_gitdir,
            &effective_cfg.cleanup,
            secret_mode,
            &registered_paths,
            opts,
        );
    }

    // Live worktree Step 1 checks under `worktree.lock`.
    verify_worktree_identity_locked(&canon_gitdir, &canon_wt)?;
    let clean_filter_aware = matches!(
        evaluate_trust(&TrustContext {
            git: git.clone(),
            enrolled: true,
            common_dir: common_dir.clone(),
            worktree_path: canon_wt.clone(),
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
    check_live_immutable_guards(
        git,
        &common_dir,
        &canon_gitdir,
        &canon_wt,
        &locked_worktrees,
        locked_env_source.as_deref(),
        &effective_cfg.cleanup,
        &registered_paths,
        clean_filter_aware,
    )?;

    // Overridable Step 1 checks (`--force`).
    let is_locked = locked_wt.is_locked
        || SafeRoot::open(&canon_gitdir)?
            .lstat_kind(Path::new("locked"))?
            .is_some();
    if is_locked && !opts.force {
        let reason_note = locked_wt
            .lock_reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        return Err(GroveError::SafetyRefusal(format!(
            "worktree {} is locked{reason_note}; pass --force to override",
            canon_wt.display()
        )));
    }

    if !opts.force {
        check_open_processes(&canon_wt)?;
    }

    // Special-file refusal (overridden ONLY by `--skip-special-files`, never `--force`).
    if !opts.skip_special_files {
        check_special_files_preflight(
            git,
            &canon_gitdir,
            &canon_wt,
            locked_env_source.as_deref(),
            &effective_cfg.cleanup,
            &registered_paths,
        )?;
    }

    // Steps 2–3: Protect registration, admin backup, stop fsmonitor, atomic quarantine, late-FD scan.
    let mut aq = enter_quarantine(
        home,
        git,
        &repo_id,
        &canon_wt,
        &canon_gitdir,
        QuarantineMode::Rm,
        opts.force,
    )?;

    let quarantine_path = PathBuf::from(&aq.record.quarantine_path);
    let admin_backup_dir = PathBuf::from(&aq.record.admin_backup_dir);

    // Post-quarantine re-verification & Step 4 private rescue inside `<quarantine-dir>`.
    // Records `snapshot_id` into quarantine while `saved-<repo-id>.lock` is still held.
    let published = match verify_and_rescue_quarantined(
        home,
        locks,
        git,
        &repo_id,
        &common_dir,
        &baseline,
        baseline_remote_url_normalized,
        &canon_gitdir,
        &admin_backup_dir,
        &quarantine_path,
        locked_wt.short_branch(),
        locked_env_source.as_deref(),
        &effective_cfg.cleanup,
        secret_mode,
        &registered_paths,
        clean_filter_aware,
        opts,
        &mut aq,
    ) {
        Ok(res) => res,
        Err(rescue_err) => {
            return Err(rollback_and_wrap_error(git, &aq, rescue_err));
        }
    };

    let snapshot_id = published.map(|p| p.snapshot_id);
    if snapshot_id.is_none() {
        if let Err(err) = advance_quarantine_phase(&mut aq, QuarantinePhase::Rescued, None) {
            return Err(rollback_and_wrap_error(git, &aq, err));
        }
    }

    // Step 5: Advance to `deleting` BEFORE first unlink; never roll back past this point.
    advance_quarantine_phase(&mut aq, QuarantinePhase::Deleting, snapshot_id.clone())?;
    let wt_hash = worktree_quarantine_hash(&canon_gitdir);

    if let Err(err) = remove_dir_if_exists(&quarantine_path) {
        return Err(deleting_phase_failure(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!(
                "failed to remove quarantined directory {}: {err}",
                quarantine_path.display()
            ),
        ));
    }

    if let Err(err) = remove_dir_if_exists(&canon_gitdir) {
        return Err(deleting_phase_failure(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!(
                "failed to remove worktree gitdir {}: {err}",
                canon_gitdir.display()
            ),
        ));
    }

    if let Err(err) = finalize_quarantine_cleanup(&aq) {
        return Err(deleting_phase_failure(
            &wt_hash,
            snapshot_id.as_deref(),
            &format!("failed to finalize quarantine cleanup: {err}"),
        ));
    }

    if let Err(slot_err) = free_slot_for_gitdir(home, locks, &canon_gitdir, None) {
        drop(wt_lock);
        return Err(format_post_removal_slot_cleanup_error(
            &format!("worktree {}", canon_wt.display()),
            snapshot_id.as_deref(),
            &slot_err,
        ));
    }
    drop(wt_lock);

    Ok(RmOutcome {
        removed_path: canon_wt,
        gitdir: canon_gitdir,
        snapshot_id,
        was_prunable: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn remove_prunable_worktree(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    wt_lock: crate::locks::HeldLock,
    repo_id: &str,
    common_dir: &Path,
    baseline: &crate::git::ResolvedBaseline,
    baseline_remote_url_normalized: Option<&str>,
    locked_wt: &WorktreeInfo,
    canon_wt: &Path,
    canon_gitdir: &Path,
    cleanup: &crate::config::CleanupConfig,
    secret_mode: u32,
    registered_paths: &[PathBuf],
    opts: &RmOptions,
) -> Result<RmOutcome, GroveError> {
    if !opts.force {
        check_prunable_mount_root(&locked_wt.path)?;
        let is_locked = locked_wt.is_locked
            || SafeRoot::open(canon_gitdir)?
                .lstat_kind(Path::new("locked"))?
                .is_some();
        if is_locked {
            return Err(GroveError::SafetyRefusal(format!(
                "prunable worktree {} is locked; pass --force to override",
                canon_wt.display()
            )));
        }
    }

    if let Some(op) = detect_in_progress_git_op(canon_gitdir) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to remove prunable worktree {} with in-progress Git operation ({op})",
            canon_wt.display()
        )));
    }
    verify_dir_deletable(canon_gitdir)?;
    check_index_utf8_and_unmerged(git, canon_gitdir, None)?;

    let mut gitdir_removed = false;
    let mut published_snapshot_id: Option<String> = None;
    let rescue_res = create_and_verify_snapshot_with_hook(
        &RescueRequest {
            home,
            locks,
            git,
            repo_id,
            common_dir,
            baseline,
            baseline_remote_url_normalized,
            gitdir: canon_gitdir,
            admin_backup_dir: None,
            work_tree: None,
            branch: locked_wt.short_branch(),
            cleanup,
            secret_mode,
            allow_large_rescue: opts.allow_large_rescue,
            skip_special_files: opts.skip_special_files,
            registered_worktree_paths: registered_paths,
            classified: None,
            flagged: None,
            clean_filter_aware: false,
            sync_archive_only: false,
        },
        |snap_id| {
            published_snapshot_id = Some(snap_id.to_string());
            remove_dir_if_exists(canon_gitdir)?;
            gitdir_removed = true;
            Ok(())
        },
    );

    handle_prunable_rescue_outcome(
        home,
        locks,
        wt_lock,
        canon_wt,
        canon_gitdir,
        gitdir_removed,
        published_snapshot_id,
        rescue_res,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_prunable_rescue_outcome(
    home: &GroveHome,
    locks: &LockManager,
    wt_lock: crate::locks::HeldLock,
    canon_wt: &Path,
    canon_gitdir: &Path,
    gitdir_removed: bool,
    published_snapshot_id: Option<String>,
    rescue_res: Result<Option<crate::rescue::PublishedSnapshot>, GroveError>,
) -> Result<RmOutcome, GroveError> {
    let snapshot_id = match rescue_res {
        Ok(published) => published.map(|p| p.snapshot_id).or(published_snapshot_id),
        Err(err) => {
            if gitdir_removed {
                let slot_res = free_slot_for_gitdir(home, locks, canon_gitdir, None);
                drop(wt_lock);
                let sid_note = published_snapshot_id
                    .as_deref()
                    .map(|sid| {
                        format!(
                            "; snapshot {sid} was published — restore via `grove restore --apply {sid}`"
                        )
                    })
                    .unwrap_or_default();
                let slot_note = match slot_res {
                    Ok(_) => String::new(),
                    Err(slot_err) => {
                        format!("; additionally, failed to release port slot ({slot_err})")
                    }
                };
                let msg = format!(
                    "prunable worktree gitdir {} was removed, but post-publication step failed: {err}{sid_note}{slot_note}",
                    canon_gitdir.display()
                );
                return Err(match err {
                    GroveError::SafetyRefusal(_) => GroveError::SafetyRefusal(msg),
                    _ => GroveError::Operational(msg),
                });
            }
            if let Some(sid) = published_snapshot_id.as_deref() {
                let msg = format!(
                    "{err}; snapshot {sid} was published — restore via `grove restore --apply {sid}`"
                );
                return Err(match err {
                    GroveError::SafetyRefusal(_) => GroveError::SafetyRefusal(msg),
                    _ => GroveError::Operational(msg),
                });
            }
            return Err(err);
        }
    };

    if !gitdir_removed {
        remove_dir_if_exists(canon_gitdir)?;
    }
    if let Err(slot_err) = free_slot_for_gitdir(home, locks, canon_gitdir, None) {
        drop(wt_lock);
        return Err(format_post_removal_slot_cleanup_error(
            &format!("prunable worktree {}", canon_wt.display()),
            snapshot_id.as_deref(),
            &slot_err,
        ));
    }
    drop(wt_lock);

    Ok(RmOutcome {
        removed_path: canon_wt.to_path_buf(),
        gitdir: canon_gitdir.to_path_buf(),
        snapshot_id,
        was_prunable: true,
    })
}

fn enforce_prelock_immutable_guards(
    home: &GroveHome,
    repo_id: &str,
    wt: &WorktreeInfo,
    worktrees: &[WorktreeInfo],
    env_source: Option<&Path>,
    bare_primaries: &[PathBuf],
    canon_cwd: &Path,
) -> Result<(), GroveError> {
    if is_protected_worktree(wt, worktrees, env_source, bare_primaries) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to remove protected primary/main/env_source worktree: {}",
            wt.path.display()
        )));
    }

    if let Some(aq) = find_active_quarantine_for_worktree(home, repo_id, wt)? {
        return Err(active_quarantine_refusal(&aq));
    }

    let canon_wt = canonicalize_best_effort(&wt.path);
    if canon_cwd.starts_with(&canon_wt) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to remove worktree containing current working directory ({}): {}",
            canon_cwd.display(),
            canon_wt.display()
        )));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_live_immutable_guards(
    git: &GitRunner,
    common_dir: &Path,
    canon_gitdir: &Path,
    canon_wt: &Path,
    worktrees: &[WorktreeInfo],
    env_source: Option<&Path>,
    cleanup: &crate::config::CleanupConfig,
    registered_paths: &[PathBuf],
    clean_filter_aware: bool,
) -> Result<(), GroveError> {
    let _ = common_dir;
    for other in worktrees {
        if other.is_bare {
            continue;
        }
        let other_gitdir = canonicalize_best_effort(&other.gitdir);
        if other_gitdir == canon_gitdir {
            continue;
        }
        let other_path = canonicalize_best_effort(&other.path);
        if other_path.starts_with(canon_wt) {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing to remove worktree {} containing descendant registered worktree {}",
                canon_wt.display(),
                other_path.display()
            )));
        }
    }

    if let Some(op) = detect_in_progress_git_op(canon_gitdir) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to remove worktree {} with in-progress Git operation ({op})",
            canon_wt.display()
        )));
    }
    check_index_utf8_and_unmerged(git, canon_gitdir, Some(canon_wt))?;
    check_worktree_utf8_paths(git, canon_gitdir, canon_wt)?;

    verify_dir_deletable(canon_wt)?;
    verify_dir_deletable(canon_gitdir)?;

    let classified = classify_ignored_files(
        git,
        canon_gitdir,
        canon_wt,
        env_source,
        cleanup,
        registered_paths,
    )?;
    if let Some(bad) = classified.non_utf8_paths.first() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 ignored path that cannot round-trip in manifest.json: {}",
            bad.to_string_lossy()
        )));
    }

    let flagged = detect_flagged_edits_with_trust(git, canon_gitdir, canon_wt, clean_filter_aware)?;
    validate_flagged_utf8(&flagged)?;

    if resolve_head_oid_pretrust(git, canon_gitdir)?.is_none() {
        check_unborn_head_clean(git, canon_gitdir, canon_wt, &flagged)?;
    }

    verify_nested_repos_clean(git, canon_gitdir, canon_wt, &classified, cleanup)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_and_rescue_quarantined(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    common_dir: &Path,
    baseline: &crate::git::ResolvedBaseline,
    baseline_remote_url_normalized: Option<&str>,
    canon_gitdir: &Path,
    admin_backup_dir: &Path,
    quarantine_path: &Path,
    branch: Option<&str>,
    env_source: Option<&Path>,
    cleanup: &crate::config::CleanupConfig,
    secret_mode: u32,
    registered_paths: &[PathBuf],
    clean_filter_aware: bool,
    opts: &RmOptions,
    aq: &mut ActiveQuarantine,
) -> Result<Option<crate::rescue::PublishedSnapshot>, GroveError> {
    let q_classified = classify_ignored_files(
        git,
        canon_gitdir,
        quarantine_path,
        env_source,
        cleanup,
        registered_paths,
    )?;
    if let Some(bad) = q_classified.non_utf8_paths.first() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 ignored path in quarantined worktree: {}",
            bad.to_string_lossy()
        )));
    }

    let q_flagged =
        detect_flagged_edits_with_trust(git, canon_gitdir, quarantine_path, clean_filter_aware)?;
    validate_flagged_utf8(&q_flagged)?;

    // Re-verify submodule & nested repo cleanliness inside `<quarantine-dir>` before rescue (§6.6).
    verify_nested_repos_clean(git, canon_gitdir, quarantine_path, &q_classified, cleanup)?;

    create_and_verify_snapshot_with_hook(
        &RescueRequest {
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
            branch,
            cleanup,
            secret_mode,
            allow_large_rescue: opts.allow_large_rescue,
            skip_special_files: opts.skip_special_files,
            registered_worktree_paths: registered_paths,
            classified: Some(&q_classified),
            flagged: Some(&q_flagged),
            clean_filter_aware,
            sync_archive_only: false,
        },
        |snap_id| advance_quarantine_phase(aq, QuarantinePhase::Rescued, Some(snap_id.to_string())),
    )
}

fn verify_nested_repos_clean(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    classified: &ClassifiedIgnored,
    cleanup: &crate::config::CleanupConfig,
) -> Result<(), GroveError> {
    let wt_root = SafeRoot::open(wt)?;
    let mut nested_rels: BTreeSet<PathBuf> = BTreeSet::new();

    for sub_rel in discover_initialized_submodules(git, gitdir, wt, &wt_root)? {
        nested_rels.insert(sub_rel);
    }
    for ignored_nested in &classified.nested_git_repos {
        nested_rels.insert(ignored_nested.clone());
    }

    // Also include untracked directories containing `.git`.
    let untracked_out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("-z"),
        ],
    )?;
    for raw in untracked_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 untracked path: {}",
                String::from_utf8_lossy(raw)
            ))
        })?;
        if let Some(trimmed) = s.strip_suffix('/') {
            let rel = Path::new(trimmed);
            if !trimmed.is_empty() && wt_root.lstat_kind(&rel.join(".git"))?.is_some() {
                nested_rels.insert(rel.to_path_buf());
            }
        }
    }

    for rel in nested_rels {
        let rel_str = rel.to_str().ok_or_else(|| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 nested repository path: {}",
                rel.to_string_lossy()
            ))
        })?;
        let Some(sub_gitdir) = resolve_nested_gitdir(wt, &wt_root, &rel)? else {
            continue;
        };
        if !sub_gitdir.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "nested repository `{rel_str}` points to missing gitdir {}",
                sub_gitdir.display()
            )));
        }
        if let Some(op) = detect_in_progress_git_op(&sub_gitdir) {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing removal: nested repository `{rel_str}` has in-progress Git op ({op})"
            )));
        }
        let sub_wt = canonicalize_best_effort(&wt.join(&rel));
        check_index_utf8_and_unmerged(git, &sub_gitdir, Some(&sub_wt))?;
        ensure_nested_repo_clean(git, &sub_gitdir, &sub_wt, rel_str)?;

        // Check nested repo ignored entries for non-UTF-8 paths (and special files preflight is handled later).
        let sub_cls = classify_ignored_files(git, &sub_gitdir, &sub_wt, None, cleanup, &[])?;
        if let Some(bad) = sub_cls.non_utf8_paths.first() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 path inside nested repository `{rel_str}`: {}",
                bad.to_string_lossy()
            )));
        }
    }

    Ok(())
}

fn check_special_files_preflight(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    env_source: Option<&Path>,
    cleanup: &crate::config::CleanupConfig,
    registered_paths: &[PathBuf],
) -> Result<(), GroveError> {
    let classified =
        classify_ignored_files(git, gitdir, wt, env_source, cleanup, registered_paths)?;
    if !classified.special_files.is_empty() {
        let summary: Vec<String> = classified
            .special_files
            .iter()
            .take(5)
            .map(|(p, kind)| format!("{} ({kind:?})", p.display()))
            .collect();
        return Err(GroveError::SafetyRefusal(format!(
            "refusing POSIX special file(s) in worktree (pass --skip-special-files to omit): {}",
            summary.join(", ")
        )));
    }

    let wt_root = SafeRoot::open(wt)?;
    let untracked_out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("ls-files"),
            OsStr::new("--others"),
            OsStr::new("--exclude-standard"),
            OsStr::new("-z"),
        ],
    )?;
    for raw in untracked_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() || raw.ends_with(b"/") {
            continue;
        }
        let rel_str = std::str::from_utf8(raw).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 untracked path: {}",
                String::from_utf8_lossy(raw)
            ))
        })?;
        if matches!(
            wt_root.lstat_kind(Path::new(rel_str))?,
            Some((
                _,
                SafeFileType::Fifo
                    | SafeFileType::Socket
                    | SafeFileType::Device
                    | SafeFileType::Other,
            ))
        ) {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing POSIX special file at {rel_str} (pass --skip-special-files to omit)"
            )));
        }
    }

    Ok(())
}

fn check_unborn_head_clean(
    git: &GitRunner,
    gitdir: &Path,
    wt: &Path,
    flagged: &FlaggedEditsReport,
) -> Result<(), GroveError> {
    if !flagged.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of unborn HEAD worktree {} with flagged edits",
            wt.display()
        )));
    }

    let ls_out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("ls-files"),
            OsStr::new("-z"),
        ],
    )?;
    if !ls_out.stdout.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of unborn HEAD worktree {} with staged index entries",
            wt.display()
        )));
    }

    let status_out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("status.showUntrackedFiles=all"),
            OsStr::new("status"),
            OsStr::new("--porcelain=v1"),
            OsStr::new("-z"),
            OsStr::new("--untracked-files=all"),
        ],
    )?;
    if !status_out.stdout.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of unborn HEAD worktree {} with dirty or untracked files",
            wt.display()
        )));
    }
    Ok(())
}

pub(crate) fn check_index_utf8_and_unmerged(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
) -> Result<(), GroveError> {
    if !gitdir.join("index").is_file() {
        return Ok(());
    }
    let cwd = work_tree.unwrap_or(gitdir);
    let mut unmerged_args = vec![OsStr::new("--git-dir"), gitdir.as_os_str()];
    if let Some(wt) = work_tree {
        unmerged_args.push(OsStr::new("--work-tree"));
        unmerged_args.push(wt.as_os_str());
    }
    unmerged_args.extend([OsStr::new("ls-files"), OsStr::new("-u"), OsStr::new("-z")]);
    let unmerged = git.run_checked(GitMode::PreTrust, cwd, &unmerged_args)?;
    if !unmerged.stdout.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of worktree with unmerged index conflicts in {}",
            gitdir.display()
        )));
    }

    let mut ls_args = vec![OsStr::new("--git-dir"), gitdir.as_os_str()];
    if let Some(wt) = work_tree {
        ls_args.push(OsStr::new("--work-tree"));
        ls_args.push(wt.as_os_str());
    }
    ls_args.extend([OsStr::new("ls-files"), OsStr::new("-z")]);
    let ls_all = git.run_checked(GitMode::PreTrust, cwd, &ls_args)?;
    for raw in ls_all.stdout.split(|&b| b == 0) {
        if !raw.is_empty() && std::str::from_utf8(raw).is_err() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 index path that cannot round-trip in manifest.json: {}",
                String::from_utf8_lossy(raw)
            )));
        }
    }
    Ok(())
}

fn check_worktree_utf8_paths(git: &GitRunner, gitdir: &Path, wt: &Path) -> Result<(), GroveError> {
    for args in [
        &[
            "--git-dir",
            "",
            "--work-tree",
            "",
            "diff-files",
            "--name-only",
            "-z",
        ][..],
        &[
            "--git-dir",
            "",
            "--work-tree",
            "",
            "-c",
            "status.showUntrackedFiles=all",
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
        ][..],
    ] {
        let mut actual: Vec<&OsStr> = Vec::with_capacity(args.len());
        let mut idx = 0;
        while idx < args.len() {
            if args[idx] == "--git-dir" {
                actual.push(OsStr::new("--git-dir"));
                actual.push(gitdir.as_os_str());
                idx += 2;
            } else if args[idx] == "--work-tree" {
                actual.push(OsStr::new("--work-tree"));
                actual.push(wt.as_os_str());
                idx += 2;
            } else {
                actual.push(OsStr::new(args[idx]));
                idx += 1;
            }
        }
        let out = git.run_checked(GitMode::PreTrust, wt, &actual)?;
        for raw in out.stdout.split(|&b| b == 0) {
            if !raw.is_empty() && std::str::from_utf8(raw).is_err() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing non-UTF-8 working-tree path that cannot round-trip in manifest.json: {}",
                    String::from_utf8_lossy(raw)
                )));
            }
        }
    }
    Ok(())
}

fn validate_flagged_utf8(flagged: &FlaggedEditsReport) -> Result<(), GroveError> {
    for path in flagged
        .assume_unchanged_modified
        .iter()
        .chain(&flagged.skip_worktree_modified)
        .chain(&flagged.lossy_clean_filter_paths)
        .chain(&flagged.indeterminate_filtered)
    {
        ensure_utf8_path(path, "flagged working-tree path")?;
    }
    Ok(())
}

pub(crate) fn ensure_utf8_path(path: &Path, label: &str) -> Result<(), GroveError> {
    if path.to_str().is_none() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 {label} that cannot round-trip in manifest.json: {}",
            path.to_string_lossy()
        )));
    }
    Ok(())
}

fn check_open_processes(canon_wt: &Path) -> Result<(), GroveError> {
    match scan_open_processes_under(canon_wt) {
        ProcScanResult::Clear => Ok(()),
        ProcScanResult::Busy(hits) => {
            let summary = hits
                .iter()
                .take(5)
                .map(|h| format!("pid={} ({}: {})", h.pid, h.reason, h.path.display()))
                .collect::<Vec<_>>()
                .join(", ");
            Err(GroveError::SafetyRefusal(format!(
                "refusing removal: active process holds open reference under {}: {summary}; pass --force to override",
                canon_wt.display()
            )))
        }
        ProcScanResult::SameUidPermissionDenied(msg) => Err(GroveError::SafetyRefusal(format!(
            "refusing removal: cannot verify open processes under {} ({msg}); pass --force to override",
            canon_wt.display()
        ))),
    }
}

pub(crate) fn check_prunable_mount_root(wt_path: &Path) -> Result<(), GroveError> {
    if let Some(mount_root) = detect_mount_root(wt_path) {
        let mount_parent = mount_root.parent();
        let mount_meta = lstat_optional(&mount_root)?;
        let Some(meta) = mount_meta else {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing removal of prunable worktree {}: mount root {} is absent (pass --force to override)",
                wt_path.display(),
                mount_root.display()
            )));
        };
        if let Some(parent) = mount_parent {
            if let Some(parent_meta) = lstat_optional(parent)? {
                if meta.is_dir() && meta.dev() == parent_meta.dev() {
                    let is_empty = fs::read_dir(&mount_root)
                        .map(|mut rd| rd.next().is_none())
                        .unwrap_or(false);
                    if is_empty {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing removal of prunable worktree {}: mount root {} appears unmounted (pass --force to override)",
                            wt_path.display(),
                            mount_root.display()
                        )));
                    }
                }
            }
        }
    }

    let Some(parent) = wt_path.parent() else {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of prunable worktree {} without parent directory",
            wt_path.display()
        )));
    };
    if lstat_optional(parent)?.is_none() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing removal of prunable worktree {}: parent/mount root {} is absent (pass --force to override)",
            wt_path.display(),
            parent.display()
        )));
    }
    Ok(())
}

fn detect_mount_root(path: &Path) -> Option<PathBuf> {
    let comps: Vec<&OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if !path.is_absolute() || comps.is_empty() {
        return None;
    }
    if (comps[0] == OsStr::new("Volumes") || comps[0] == OsStr::new("mnt")) && comps.len() >= 2 {
        return Some(Path::new("/").join(comps[0]).join(comps[1]));
    }
    if comps[0] == OsStr::new("media") && comps.len() >= 3 {
        return Some(Path::new("/").join(comps[0]).join(comps[1]).join(comps[2]));
    }
    if comps[0] == OsStr::new("run")
        && comps.get(1) == Some(&OsStr::new("media"))
        && comps.len() >= 4
    {
        return Some(
            Path::new("/")
                .join(comps[0])
                .join(comps[1])
                .join(comps[2])
                .join(comps[3]),
        );
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetMatchKind {
    Path,
    Branch,
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    worktree: WorktreeInfo,
    kind: TargetMatchKind,
}

fn resolve_target_worktree(
    target: &str,
    cwd: &Path,
    worktrees: &[WorktreeInfo],
) -> Result<Option<ResolvedTarget>, GroveError> {
    let raw = Path::new(target);
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    let norm = normalize_lexical(&abs);
    let canon = canonicalize_best_effort(&norm);

    if let Some(by_path) = worktrees.iter().find(|wt| {
        let wt_norm = normalize_lexical(&wt.path);
        let wt_canon = canonicalize_best_effort(&wt_norm);
        wt_canon == canon || wt_norm == norm || wt.path == norm || wt.path == abs
    }) {
        return Ok(Some(ResolvedTarget {
            worktree: by_path.clone(),
            kind: TargetMatchKind::Path,
        }));
    }

    let branch_short = target.strip_prefix("refs/heads/").unwrap_or(target);
    if let Some(by_branch) = worktrees
        .iter()
        .find(|wt| !wt.is_bare && wt.short_branch() == Some(branch_short))
    {
        return Ok(Some(ResolvedTarget {
            worktree: by_branch.clone(),
            kind: TargetMatchKind::Branch,
        }));
    }

    Ok(None)
}

pub(crate) fn find_active_quarantine_for_worktree(
    home: &GroveHome,
    repo_id: &str,
    wt: &WorktreeInfo,
) -> Result<Option<ActiveQuarantine>, GroveError> {
    let canon_gitdir = canonicalize_best_effort(&wt.gitdir);
    let canon_wt = canonicalize_best_effort(&wt.path);
    let expected_hash = worktree_quarantine_hash(&canon_gitdir);
    let expected_name = format!("{expected_hash}.json");

    for aq in list_quarantine_records(home, Some(repo_id))? {
        if aq
            .record_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == expected_name)
        {
            return Ok(Some(aq));
        }
        if canonicalize_best_effort(Path::new(&aq.record.gitdir)) == canon_gitdir {
            return Ok(Some(aq));
        }
        if canonicalize_best_effort(Path::new(&aq.record.original_path)) == canon_wt {
            return Ok(Some(aq));
        }
    }
    Ok(None)
}

fn find_quarantine_for_target(
    home: &GroveHome,
    repo_id: &str,
    target: &str,
) -> Result<Option<ActiveQuarantine>, GroveError> {
    let raw = Path::new(target);
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw)
    };
    let canon = canonicalize_best_effort(&normalize_lexical(&abs));

    for aq in list_quarantine_records(home, Some(repo_id))? {
        if aq
            .record_path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem == target)
        {
            return Ok(Some(aq));
        }
        if canonicalize_best_effort(Path::new(&aq.record.original_path)) == canon {
            return Ok(Some(aq));
        }
    }
    Ok(None)
}

fn active_quarantine_refusal(aq: &ActiveQuarantine) -> GroveError {
    let wt_hash = aq
        .record_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("<wt-hash>");
    GroveError::SafetyRefusal(format!(
        "refusing removal: worktree {} has an active quarantine record at {} (phase={:?}); run `grove restore --recover-quarantine {wt_hash} --rollback` or `--finish`",
        aq.record.original_path,
        aq.record_path.display(),
        aq.record.phase
    ))
}

fn rollback_and_wrap_error(
    git: &GitRunner,
    aq: &ActiveQuarantine,
    cause: GroveError,
) -> GroveError {
    match rollback_quarantine(git, aq) {
        Ok(()) => cause,
        Err(rb_err) => GroveError::SafetyRefusal(format!(
            "{cause}; additionally, quarantine rollback failed ({rb_err}); resolve manually with record at {}",
            aq.record_path.display()
        )),
    }
}

fn deleting_phase_failure(wt_hash: &str, snapshot_id: Option<&str>, msg: &str) -> GroveError {
    let apply_hint = snapshot_id
        .map(|sid| format!("; restore rescued snapshot via `grove restore --apply {sid}`"))
        .unwrap_or_default();
    GroveError::SafetyRefusal(format!(
        "{msg}; quarantine remains in `deleting` phase — finish cleanup with `grove restore --recover-quarantine {wt_hash} --finish`{apply_hint}"
    ))
}

fn format_post_removal_slot_cleanup_error(
    removed_desc: &str,
    snapshot_id: Option<&str>,
    slot_err: &GroveError,
) -> GroveError {
    let msg = match snapshot_id {
        Some(sid) => format!(
            "{removed_desc} removal already completed, and snapshot {sid} was published — restore via `grove restore --apply {sid}`; however, releasing the port slot failed: {slot_err}"
        ),
        None => format!(
            "{removed_desc} removal already completed (no snapshot created); however, releasing the port slot failed: {slot_err}"
        ),
    };
    match slot_err {
        GroveError::SafetyRefusal(_) => GroveError::SafetyRefusal(msg),
        _ => GroveError::Operational(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{read_json, PortsConfig, SlotsState};
    use crate::ports::{allocate_or_get_slot, SlotRequest};
    use tempfile::TempDir;

    #[test]
    fn handle_prunable_rescue_outcome_frees_slot_and_reports_snapshot_if_gitdir_already_removed() {
        let tmp = TempDir::new().expect("tempdir");
        let home = GroveHome::ensure_initialized_at(tmp.path().join("grove-home")).expect("home");
        let locks = LockManager::from_home(&home);
        let wt_path = canonicalize_best_effort(tmp.path()).join("wt-prunable");
        let gitdir_raw =
            canonicalize_best_effort(tmp.path()).join("repo/.git/worktrees/wt-prunable");
        fs::create_dir_all(&gitdir_raw).expect("mkdir gitdir");
        let gitdir = canonicalize_best_effort(&gitdir_raw);

        allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-1".to_string(),
                gitdir: gitdir.clone(),
                worktree_path: wt_path.clone(),
                is_primary: false,
                ports_config: PortsConfig::default(),
                lock_deadline: None,
            },
        )
        .expect("allocate slot");

        let wt_lock = locks
            .acquire_worktree_path(&gitdir, None)
            .expect("acquire wt lock");
        let snap_id = "20261209T000000Z-123-abcdef".to_string();

        // Simulate `on_published` having already deleted `canon_gitdir` before a post-publication error.
        fs::remove_dir_all(&gitdir).expect("remove gitdir");

        // 1. Error AFTER `gitdir_removed == true` must still free the slot and report `snap_id`.
        let err = handle_prunable_rescue_outcome(
            &home,
            &locks,
            wt_lock,
            &wt_path,
            &gitdir,
            true,
            Some(snap_id.clone()),
            Err(GroveError::Operational(
                "post-publication tmp cleanup failed".into(),
            )),
        )
        .expect_err("expected post-publication error");
        let msg = err.to_string();
        assert!(
            msg.contains(&snap_id),
            "error must include snapshot id: {msg}"
        );

        let slots: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(
            !slots.entries.keys().any(
                |k| canonicalize_best_effort(Path::new(k)) == canonicalize_best_effort(&gitdir)
            ),
            "slot must be freed when gitdir was already removed"
        );
        assert!(
            locks
                .try_acquire_worktree_path(&gitdir)
                .expect("try acquire")
                .is_some(),
            "worktree lock must be released after cleanup"
        );

        // 2. Error when `gitdir_removed == false` (gitdir still exists) must NOT free slot,
        //    but still reports `snap_id` when published.
        fs::create_dir_all(&gitdir).expect("recreate gitdir");
        allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-1".to_string(),
                gitdir: gitdir.clone(),
                worktree_path: wt_path.clone(),
                is_primary: false,
                ports_config: PortsConfig::default(),
                lock_deadline: None,
            },
        )
        .expect("reallocate slot");
        let wt_lock2 = locks
            .acquire_worktree_path(&gitdir, None)
            .expect("acquire wt lock 2");
        let err2 = handle_prunable_rescue_outcome(
            &home,
            &locks,
            wt_lock2,
            &wt_path,
            &gitdir,
            false,
            Some(snap_id.clone()),
            Err(GroveError::Operational(
                "remove_dir_if_exists failed".into(),
            )),
        )
        .expect_err("expected deletion failure");
        assert!(err2.to_string().contains(&snap_id));
        let slots2: SlotsState = read_json(&home.slots_path()).expect("read slots 2");
        assert!(
            slots2.entries.keys().any(
                |k| canonicalize_best_effort(Path::new(k)) == canonicalize_best_effort(&gitdir)
            ),
            "slot must remain allocated when gitdir still exists"
        );
    }
}
