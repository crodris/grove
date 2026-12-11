use crate::classifier::{classify_ignored_files, detect_flagged_edits_with_trust, PrivateTempDir};
use crate::commands::ls::parse_iso8601_utc_epoch_secs;
use crate::commands::new::{
    default_worktrees_dir, resolve_worktree_gitdir, sanitize_branch_slug, uses_git_lfs,
};
use crate::config::{
    read_json, read_json_optional, write_json_atomic, CliOverrides, EffectiveConfig, GroveHome,
    QuarantineMode, QuarantinePhase, QuarantineRecord, RescuedSymlink, SavedManifest, StartMarker,
    UserConfig, STATE_SCHEMA_VERSION,
};
use crate::env_sync::is_secret_path;
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, normalize_remote_url, Gate0Result};
use crate::git::{
    canonicalize_best_effort, discover_repo_pretrust, list_worktrees, normalize_lexical,
    resolve_baseline, resolve_head_oid_pretrust, resolve_worktree_root, resolved_env_source,
    validate_branch_name, GitMode, GitRunner, ResolvedBaseline,
};
use crate::hydrate::{detect_in_progress_git_op, verify_worktree_identity_locked};
use crate::locks::{HeldLock, LockManager};
use crate::ports::free_slot_for_gitdir;
use crate::proc_scan::is_pid_start_alive;
use crate::quarantine::{
    advance_quarantine_phase, finalize_quarantine_cleanup, list_quarantine_records, lstat_optional,
    quarantine_referenced_snapshots, reconstruct_gitdir_from_admin_backup, remove_dir_if_exists,
    rollback_quarantine, worktree_quarantine_hash, ActiveQuarantine,
};
use crate::rescue::{
    commit_exists, create_and_verify_snapshot_with_hook, query_is_shallow, sweep_dead_tmp_dirs,
    verify_bundle_deep, RescueRequest,
};
use crate::safe_fs::{validate_rel_path, SafeFileType, SafeRoot, WriteOutcome};
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Options for `grove restore --apply` (§6.2, §6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreApplyOptions {
    pub snapshot_id: String,
    pub repo_id: Option<String>,
    pub path: Option<PathBuf>,
    pub branch: Option<String>,
    pub in_place: bool,
    pub force: bool,
    pub overwrite: bool,
    pub with_nested: bool,
}

/// Outcome returned by [`apply_snapshot`] (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreApplyOutcome {
    pub worktree_path: PathBuf,
    pub conflict_sidecars: Vec<PathBuf>,
    pub rescued_symlinks: Vec<RescuedSymlink>,
    pub unpacked_extra_refs: BTreeMap<String, String>,
}

/// Internal detailed report returned for CLI formatting (`grove hydrate` hint, skipped nested paths).
#[derive(Debug, Clone)]
pub(crate) struct ApplyReport {
    pub outcome: RestoreApplyOutcome,
    pub snapshot_id: String,
    pub snapshot_dir: PathBuf,
    pub unborn_head: bool,
    pub skipped_nested_files: Vec<String>,
}

/// Single listed snapshot entry returned by [`list_snapshots`] (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub repo_id: String,
    pub branch_id: String,
    pub snapshot_dir: PathBuf,
    pub manifest: SavedManifest,
}

/// Parses `--prune-older-than <duration>` strings such as `14d`, `0d`, `24h`, `30m`, `60s`.
pub fn parse_prune_duration(raw: &str) -> Result<Duration, GroveError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.is_ascii() {
        return Err(GroveError::Usage(format!(
            "invalid duration `{raw}`: expected `<N><d|h|m|s>` such as `14d`, `0d`, or `24h`"
        )));
    }
    let (num_str, unit) = trimmed.split_at(trimmed.len() - 1);
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GroveError::Usage(format!(
            "invalid duration `{raw}`: expected non-negative integer followed by d, h, m, or s"
        )));
    }
    let count: u64 = num_str
        .parse()
        .map_err(|_| GroveError::Usage(format!("duration `{raw}` is out of range")))?;
    let multiplier = match unit {
        "d" | "D" => 86_400u64,
        "h" | "H" => 3_600u64,
        "m" | "M" => 60u64,
        "s" | "S" => 1u64,
        _ => {
            return Err(GroveError::Usage(format!(
                "invalid duration unit in `{raw}`: expected d, h, m, or s"
            )));
        }
    };
    let secs = count
        .checked_mul(multiplier)
        .ok_or_else(|| GroveError::Usage(format!("duration `{raw}` overflows u64 seconds")))?;
    Ok(Duration::from_secs(secs))
}

/// Lists saved snapshots under `$GROVE_HOME/saved/`, matching by `repo_id` or
/// `baseline_remote_url_normalized` across re-clones (§6.6).
///
/// Strictly read-only (works against read-only `$GROVE_HOME`).
pub fn list_snapshots(
    home: &GroveHome,
    git: &GitRunner,
    repo_path: Option<&Path>,
    repo_id: Option<&str>,
    all_repos: bool,
    branch_filter: Option<&str>,
) -> Result<Vec<SnapshotEntry>, GroveError> {
    if repo_id.is_some() && all_repos {
        return Err(GroveError::Usage(
            "cannot combine `--repo-id` and `--all-repos`".into(),
        ));
    }

    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let saved_root_dir = home.saved_dir();
    if lstat_optional(&saved_root_dir)?.is_none() {
        return Ok(Vec::new());
    }

    let branch_short = branch_filter.map(|b| b.strip_prefix("refs/heads/").unwrap_or(b));
    let mut results = Vec::new();

    if all_repos {
        for rid in list_non_symlink_subdir_names(&saved_root_dir)? {
            collect_repo_snapshots(&saved_root_dir, &rid, None, branch_short, &mut results)?;
        }
    } else if let Some(explicit_rid) = repo_id {
        validate_single_segment("repo_id", explicit_rid)?;
        collect_repo_snapshots(
            &saved_root_dir,
            explicit_rid,
            None,
            branch_short,
            &mut results,
        )?;
    } else {
        let target = match repo_path {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir()?,
        };
        let identity = resolve_repo_lookup_identity(git, &target, &user_config)?;
        let mut seen: HashSet<(String, String)> = HashSet::new();

        if let Some(ref enrolled_rid) = identity.enrolled_repo_id {
            let mut direct = Vec::new();
            collect_repo_snapshots(
                &saved_root_dir,
                enrolled_rid,
                None,
                branch_short,
                &mut direct,
            )?;
            for entry in direct {
                seen.insert((entry.repo_id.clone(), entry.manifest.snapshot_id.clone()));
                results.push(entry);
            }
        }

        if !identity.normalized_remote_urls.is_empty() {
            for rid in list_non_symlink_subdir_names(&saved_root_dir)? {
                let mut matched = Vec::new();
                collect_repo_snapshots(
                    &saved_root_dir,
                    &rid,
                    Some(&identity.normalized_remote_urls),
                    branch_short,
                    &mut matched,
                )?;
                for entry in matched {
                    if seen.insert((entry.repo_id.clone(), entry.manifest.snapshot_id.clone())) {
                        results.push(entry);
                    }
                }
            }
        }
    }

    results.sort_by(|a, b| {
        b.manifest
            .created_at
            .cmp(&a.manifest.created_at)
            .then_with(|| a.repo_id.cmp(&b.repo_id))
            .then_with(|| a.manifest.snapshot_id.cmp(&b.manifest.snapshot_id))
    });
    Ok(results)
}

/// Applies a saved snapshot into a fresh recovery worktree (detached by default) or
/// `--in-place` (§5.3, §6.6).
pub fn apply_snapshot(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &RestoreApplyOptions,
) -> Result<RestoreApplyOutcome, GroveError> {
    apply_snapshot_with_report(home, locks, git, repo_path, opts).map(|r| r.outcome)
}

pub(crate) fn apply_snapshot_with_report(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_path: &Path,
    opts: &RestoreApplyOptions,
) -> Result<ApplyReport, GroveError> {
    validate_single_segment("snapshot_id", &opts.snapshot_id)?;
    if opts.in_place && (opts.path.is_some() || opts.branch.is_some()) {
        return Err(GroveError::Usage(
            "cannot combine `--in-place` with `--path` or `--branch`".into(),
        ));
    }
    if let Some(ref explicit_rid) = opts.repo_id {
        validate_single_segment("repo_id", explicit_rid)?;
    }
    if let Some(ref branch_name) = opts.branch {
        validate_branch_name(git, branch_name)?;
    }

    git.check_version()?;

    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let identity = resolve_repo_lookup_identity(git, repo_path, &user_config)?;
    let common_dir = identity.common_dir.clone().ok_or_else(|| {
        GroveError::Operational(format!(
            "not inside a Git repository: {}",
            repo_path.display()
        ))
    })?;

    let snapshot_loc =
        find_snapshot_location(home, &identity, opts.repo_id.as_deref(), &opts.snapshot_id)?;
    let snapshot_repo_id = snapshot_loc.repo_id.clone();
    let snapshot_dir = snapshot_loc.snapshot_dir.clone();

    // Acquire locks strictly in §5.3 canonical order:
    // - `--in-place`: Rank 2 (`worktree.lock`) FIRST -> Rank 5 (`saved-<repo-id>.lock`) SECOND.
    // - Fresh recovery worktree: Rank 5 (`saved-<repo-id>.lock`).
    // Never acquires `worktree.lock` while holding `saved.lock`, and never runs `hydrate` under lock.
    let (_wt_lock_guard, target_inplace_ctx): (Option<HeldLock>, Option<(PathBuf, PathBuf)>) =
        if opts.in_place {
            let target_wt = resolve_worktree_root(git, GitMode::PreTrust, repo_path)?;
            let worktrees = list_worktrees(git, &common_dir)?;
            let matched_wt = worktrees
                .iter()
                .find(|w| !w.is_bare && canonicalize_best_effort(&w.path) == target_wt)
                .ok_or_else(|| {
                    GroveError::SafetyRefusal(format!(
                        "refusing `--in-place` on bare or unregistered worktree at {}",
                        target_wt.display()
                    ))
                })?;
            let target_gitdir = canonicalize_best_effort(&matched_wt.gitdir);
            let wt_lock = locks.acquire_worktree_path(&target_gitdir, None)?;
            if target_gitdir != common_dir {
                verify_worktree_identity_locked(&target_gitdir, &target_wt)?;
            } else if !target_wt.join(".git").is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "main checkout .git directory missing at {}",
                    target_wt.display()
                )));
            }
            (Some(wt_lock), Some((target_wt, target_gitdir)))
        } else {
            (None, None)
        };

    let _saved_lock = locks.acquire_saved(&snapshot_repo_id, None)?;

    // Re-read `manifest.json` under `saved.lock` (ensuring snapshot was not pruned concurrently).
    let manifest_path = snapshot_dir.join("manifest.json");
    if lstat_optional(&manifest_path)?.is_none() {
        return Err(GroveError::Operational(format!(
            "snapshot `{}` vanished before restoration at {}",
            opts.snapshot_id,
            manifest_path.display()
        )));
    }
    let manifest: SavedManifest = read_json(&manifest_path)?;

    // Determine effective user-local config (for `secret_mode` / `worktrees_dir` / `trust`).
    let config_repo_id = identity.enrolled_repo_id.as_deref();
    let effective_cfg =
        EffectiveConfig::merge(&user_config, config_repo_id, None, &CliOverrides::default());
    let secret_mode = effective_cfg.env.parsed_secret_mode()?;

    let baseline = resolve_baseline(
        git,
        &common_dir,
        identity
            .enrollment
            .as_ref()
            .and_then(|e| e.default_branch.as_deref()),
    )
    .ok();

    if let Some((ref target_wt, ref target_gitdir)) = target_inplace_ctx {
        // PR content is about to land in this worktree, so it carries the sticky PR flag too.
        if manifest.untrusted_pr {
            mark_untrusted_pr(
                target_gitdir,
                manifest.branch.clone(),
                manifest.head_sha.as_deref(),
            )?;
        }
        let outer_full_trust = evaluate_target_full_trust(
            git,
            &common_dir,
            target_wt,
            target_gitdir,
            &identity,
            &effective_cfg.trust,
            baseline.as_ref(),
            None,
        );
        validate_inplace_target_under_locks(
            git,
            target_wt,
            target_gitdir,
            &manifest,
            outer_full_trust,
            opts.force,
            opts.with_nested,
        )?;
    }

    // Validate required payload directories BEFORE mutating repository or destination checkout.
    validate_snapshot_payload_dirs(&snapshot_dir, &manifest)?;

    // Step 1 — Private Unbundle FIRST (zero shared refs!).
    restore_lfs_objects(home, &snapshot_dir, &common_dir, &manifest)?;
    if manifest.has_git_bundle {
        verify_and_unbundle_snapshot(git, &common_dir, &snapshot_dir, &manifest)?;
    }

    if let Some((ref target_wt, ref target_gitdir)) = target_inplace_ctx {
        if !opts.overwrite && is_unborn_manifest(&manifest) {
            preflight_unborn_worktree_conflicts(git, target_wt, target_gitdir, &manifest)?;
        }
    }

    // Step 2 — Materialize Target Worktree (hooks & filters disabled, detached by default).

    let (dest_wt, dest_gitdir) = if let Some((target_wt, target_gitdir)) = target_inplace_ctx {
        prepare_inplace_target_head(
            git,
            &common_dir,
            &target_wt,
            &target_gitdir,
            &manifest,
            &identity,
            &effective_cfg.trust,
            baseline.as_ref(),
            opts.force,
        )?;
        (target_wt, target_gitdir)
    } else {
        materialize_fresh_recovery_worktree(
            git,
            &common_dir,
            &snapshot_dir,
            &manifest,
            &identity,
            &effective_cfg.trust,
            baseline.as_ref(),
            opts,
        )?
    };

    let is_full_trust = if is_unborn_manifest(&manifest) {
        false
    } else {
        evaluate_target_full_trust(
            git,
            &common_dir,
            &dest_wt,
            &dest_gitdir,
            &identity,
            &effective_cfg.trust,
            baseline.as_ref(),
            manifest.head_sha.as_deref(),
        )
    };

    // Step 3 — Reapply State (nested repos BEFORE `files/`!).
    let mut unpacked_extra_refs = BTreeMap::new();
    let mut conflict_sidecars = Vec::new();
    apply_bundle_worktree_state(
        git,
        &dest_wt,
        &dest_gitdir,
        &snapshot_dir,
        &manifest,
        is_full_trust,
        secret_mode,
        opts.overwrite,
        &mut conflict_sidecars,
        &mut unpacked_extra_refs,
    )?;

    let uninit_nested_prefixes = restore_nested_repos_before_files(
        git,
        &dest_wt,
        &snapshot_dir,
        &manifest,
        is_full_trust,
        opts.force,
        opts.with_nested,
    )?;

    let mut skipped_nested_files = Vec::new();
    copy_rescued_files_safely(
        &snapshot_dir,
        &dest_wt,
        &manifest,
        &uninit_nested_prefixes,
        secret_mode,
        opts.overwrite,
        opts.with_nested,
        &mut conflict_sidecars,
        &mut skipped_nested_files,
    )?;

    let rescued_symlinks = filter_active_symlinks(
        &manifest.rescued_symlinks,
        &uninit_nested_prefixes,
        opts.with_nested,
    );

    Ok(ApplyReport {
        outcome: RestoreApplyOutcome {
            worktree_path: dest_wt,
            conflict_sidecars,
            rescued_symlinks,
            unpacked_extra_refs,
        },
        snapshot_id: manifest.snapshot_id,
        snapshot_dir,
        unborn_head: manifest.unborn_head,
        skipped_nested_files,
    })
}

/// Recovers an interrupted quarantine record under `worktree.lock` (§5.3, §6.6).
pub fn recover_quarantine(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    repo_id: &str,
    wt_hash: Option<&str>,
    rollback: bool,
    finish: bool,
) -> Result<String, GroveError> {
    validate_single_segment("repo_id", repo_id)?;
    if rollback == finish {
        return Err(GroveError::Usage(
            "`--recover-quarantine` requires exactly one of `--rollback` or `--finish`".into(),
        ));
    }
    if let Some(hash) = wt_hash {
        validate_single_segment("wt_hash", hash)?;
    }

    git.check_version()?;

    let records = list_quarantine_records(home, Some(repo_id))?;
    let selected = select_quarantine_record(records, repo_id, wt_hash)?;
    let selected_hash = selected
        .record_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| worktree_quarantine_hash(Path::new(&selected.record.gitdir)));

    if selected.record.pid != std::process::id()
        && is_pid_start_alive(selected.record.pid, &selected.record.started_at_os)
    {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing quarantine recovery for `{selected_hash}`: owning process pid={} is still active",
            selected.record.pid
        )));
    }

    let gitdir_path = PathBuf::from(&selected.record.gitdir);
    let _wt_lock = if lstat_optional(&gitdir_path)?.is_some() {
        Some(locks.acquire_worktree_path(&gitdir_path, None)?)
    } else if selected.record.phase != QuarantinePhase::Deleting
        && lstat_optional(Path::new(&selected.record.admin_backup_dir))?.is_some()
    {
        if lstat_optional(&selected.record_path)?.is_none() {
            return Err(GroveError::Operational(format!(
                "quarantine record {} was already resolved concurrently",
                selected.record_path.display()
            )));
        }
        let pre_reloaded: QuarantineRecord = read_json(&selected.record_path)?;
        if pre_reloaded.phase != QuarantinePhase::Deleting
            && lstat_optional(Path::new(&pre_reloaded.admin_backup_dir))?.is_some()
        {
            reconstruct_gitdir_from_admin_backup(&pre_reloaded)?;
            Some(locks.acquire_worktree_path(&gitdir_path, None)?)
        } else {
            None
        }
    } else {
        None
    };

    if lstat_optional(&selected.record_path)?.is_none() {
        return Err(GroveError::Operational(format!(
            "quarantine record {} was already resolved concurrently",
            selected.record_path.display()
        )));
    }
    let reloaded = read_json(&selected.record_path)?;
    let mut aq = ActiveQuarantine {
        record_path: selected.record_path,
        record: reloaded,
    };

    if rollback {
        rollback_quarantine(git, &aq)?;
        return Ok(format!(
            "rolled back quarantine `{selected_hash}` to {}",
            aq.record.original_path
        ));
    }

    // `--finish`: reconcile disk state and complete deletion safely.
    let orig_path = PathBuf::from(&aq.record.original_path);
    let quar_path = PathBuf::from(&aq.record.quarantine_path);
    let orig_meta = lstat_optional(&orig_path)?;
    let quar_meta = lstat_optional(&quar_path)?;

    match aq.record.phase {
        QuarantinePhase::PreRename | QuarantinePhase::Quarantined | QuarantinePhase::Rescued => {
            match (quar_meta, orig_meta) {
                (Some(_), Some(_)) => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine finish: both original path {} and quarantined directory {} exist on disk; resolve manually while retaining record at {}",
                        orig_path.display(),
                        quar_path.display(),
                        aq.record_path.display()
                    )));
                }
                (None, Some(_)) => {
                    if !aq.record.was_already_locked && lstat_optional(&gitdir_path)?.is_some() {
                        unlock_gitdir_best_effort(git, &gitdir_path, &orig_path)?;
                    }
                    finalize_quarantine_cleanup(&aq)?;
                    return Ok(format!(
                        "cleaned up quarantine `{selected_hash}` (worktree already present at {})",
                        orig_path.display()
                    ));
                }
                (None, None) => {
                    if aq.record.phase != QuarantinePhase::Rescued {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing quarantine finish: neither {} nor {} exists and quarantine `{selected_hash}` has not been rescued yet; retaining record at {} and admin backup at {}",
                            orig_path.display(),
                            quar_path.display(),
                            aq.record_path.display(),
                            aq.record.admin_backup_dir
                        )));
                    }
                }
                (Some(q_m), None) => {
                    if q_m.file_type().is_symlink() || !q_m.is_dir() {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing quarantine finish: quarantined path {} is a symlink or non-directory",
                            quar_path.display()
                        )));
                    }
                    if aq.record.phase != QuarantinePhase::Rescued
                        || (aq.record.mode == QuarantineMode::Sync
                            && aq.record.snapshot_id.is_none())
                    {
                        finish_quarantine_rescue(home, locks, git, &mut aq)?;
                    }
                }
            }

            verify_quarantine_snapshot_present(home, repo_id, aq.record.snapshot_id.as_deref())?;
            let snap_id_copy = aq.record.snapshot_id.clone();
            advance_quarantine_phase(&mut aq, QuarantinePhase::Deleting, snap_id_copy)?;
        }
        QuarantinePhase::Deleting => {
            verify_quarantine_snapshot_present(home, repo_id, aq.record.snapshot_id.as_deref())?;
        }
    }

    // Now in `Deleting` phase with any `snapshot_id` verified in `$GROVE_HOME/saved/`.
    if lstat_optional(&quar_path)?.is_some() {
        remove_dir_if_exists(&quar_path)?;
    }
    if lstat_optional(&gitdir_path)?.is_some() {
        remove_dir_if_exists(&gitdir_path)?;
    }
    let snapshot_id = aq.record.snapshot_id.clone();
    let mode = aq.record.mode;
    finalize_quarantine_cleanup(&aq)?;
    free_slot_for_gitdir(home, locks, &gitdir_path, None)?;
    drop(_wt_lock);

    let mut msg = format!("finished quarantine `{selected_hash}`");
    if let Some(ref sid) = snapshot_id {
        msg.push_str(&format!("; restore with `grove restore --apply {sid}`"));
    } else if mode != QuarantineMode::Sync {
        msg.push_str(" (no uncommitted changes or rescued files needed saving)");
    }
    Ok(msg)
}

/// Prunes saved snapshots for `repo_id` older than `older_than` under `saved-<repo-id>.lock`,
/// protecting any `snapshot_id` referenced by an active `$GROVE_HOME/quarantine/` record and
/// safely deleting `0555` directories via [`SafeRoot::remove_dir_all_beneath`] (§5.3, §6.6).
pub fn prune_saved_snapshots(
    home: &GroveHome,
    locks: &LockManager,
    repo_id: &str,
    older_than: Duration,
) -> Result<usize, GroveError> {
    validate_single_segment("repo_id", repo_id)?;

    let repo_saved_dir = home.saved_repo_dir(repo_id)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let deleted = {
        let _saved_lock = locks.acquire_saved(repo_id, None)?;
        let protected = quarantine_referenced_snapshots(home, Some(repo_id))?;

        let Some(repo_meta) = lstat_optional(&repo_saved_dir)? else {
            return Ok(0);
        };
        if repo_meta.file_type().is_symlink() || !repo_meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "saved repository path is a symlink or non-directory: {}",
                repo_saved_dir.display()
            )));
        }

        let mut pruned_count = 0usize;
        for branch_name in list_non_symlink_subdir_names(&repo_saved_dir)? {
            if branch_name.starts_with(".staging-") {
                continue;
            }
            let branch_dir = repo_saved_dir.join(&branch_name);
            let branch_root = SafeRoot::open(&branch_dir)?;

            for snap_name in list_non_symlink_subdir_names(&branch_dir)? {
                if snap_name.starts_with(".staging-") {
                    continue;
                }
                let snap_dir = branch_dir.join(&snap_name);
                let manifest_path = snap_dir.join("manifest.json");
                let parsed_manifest = match lstat_optional(&manifest_path)? {
                    Some(m) if !m.file_type().is_symlink() && m.is_file() => {
                        read_json::<SavedManifest>(&manifest_path).ok()
                    }
                    _ => None,
                };

                let manifest_sid = parsed_manifest.as_ref().map(|m| m.snapshot_id.as_str());
                if protected.contains(&snap_name)
                    || manifest_sid.is_some_and(|sid| protected.contains(sid))
                {
                    continue;
                }

                let is_expired = if older_than.is_zero() {
                    true
                } else {
                    let created_secs = parsed_manifest
                        .as_ref()
                        .and_then(|m| parse_iso8601_utc_epoch_secs(&m.created_at))
                        .or_else(|| {
                            fs::symlink_metadata(&manifest_path)
                                .or_else(|_| fs::symlink_metadata(&snap_dir))
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                        });
                    created_secs
                        .is_some_and(|ts| now_secs.saturating_sub(ts) >= older_than.as_secs())
                };

                if is_expired {
                    branch_root.remove_dir_all_beneath(Path::new(&snap_name))?;
                    pruned_count += 1;
                }
            }

            if fs::read_dir(&branch_dir)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false)
            {
                let _ = fs::remove_dir(&branch_dir);
            }
        }
        pruned_count
    };

    let _ = sweep_dead_tmp_dirs(home)?;
    Ok(deleted)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

struct RepoLookupIdentity {
    enrolled_repo_id: Option<String>,
    enrollment: Option<crate::config::RepoEnrollment>,
    common_dir: Option<PathBuf>,
    normalized_remote_urls: BTreeSet<String>,
}

fn resolve_repo_lookup_identity(
    git: &GitRunner,
    target_path: &Path,
    user_config: &UserConfig,
) -> Result<RepoLookupIdentity, GroveError> {
    let mut normalized_remote_urls = BTreeSet::new();

    match check_gate0_pure_rust(target_path, user_config)? {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            common_dir,
            ..
        } => {
            if let Some(ref url) = enrollment.baseline_remote_url_normalized {
                normalized_remote_urls.insert(url.to_ascii_lowercase());
            }
            collect_git_remote_normalized_urls(git, &common_dir, &mut normalized_remote_urls);
            Ok(RepoLookupIdentity {
                enrolled_repo_id: Some(repo_id),
                enrollment: Some(enrollment),
                common_dir: Some(common_dir),
                normalized_remote_urls,
            })
        }
        Gate0Result::MovedPath {
            repo_id, actual, ..
        } => {
            let enrollment = user_config.repos.get(&repo_id).cloned();
            if let Some(ref e) = enrollment {
                if let Some(ref url) = e.baseline_remote_url_normalized {
                    normalized_remote_urls.insert(url.to_ascii_lowercase());
                }
            }
            collect_git_remote_normalized_urls(git, &actual, &mut normalized_remote_urls);
            Ok(RepoLookupIdentity {
                enrolled_repo_id: Some(repo_id),
                enrollment,
                common_dir: Some(actual),
                normalized_remote_urls,
            })
        }
        Gate0Result::ForgedBacklink => Err(GroveError::SafetyRefusal(format!(
            "refusing forged or symlinked .git metadata at {}",
            target_path.display()
        ))),
        Gate0Result::Unenrolled => {
            let common_dir = discover_repo_pretrust(git, target_path)?.map(|(cd, _)| cd);
            if let Some(ref cd) = common_dir {
                collect_git_remote_normalized_urls(git, cd, &mut normalized_remote_urls);
            }
            Ok(RepoLookupIdentity {
                enrolled_repo_id: None,
                enrollment: None,
                common_dir,
                normalized_remote_urls,
            })
        }
    }
}

fn collect_git_remote_normalized_urls(
    git: &GitRunner,
    common_dir: &Path,
    out: &mut BTreeSet<String>,
) {
    let Ok(remotes_out) = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("remote"),
        ],
    ) else {
        return;
    };
    if !remotes_out.status.success() {
        return;
    }
    for remote in remotes_out
        .stdout_lossy()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
    {
        if let Ok(url_out) = git.run(
            GitMode::PreTrust,
            common_dir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("remote"),
                OsStr::new("get-url"),
                OsStr::new("--"),
                OsStr::new(remote),
            ],
        ) {
            if url_out.status.success() {
                if let Some(norm) = normalize_remote_url(url_out.stdout_lossy().trim()) {
                    out.insert(norm);
                }
            }
        }
    }
}

fn collect_repo_snapshots(
    saved_root_dir: &Path,
    repo_id: &str,
    required_remote_urls: Option<&BTreeSet<String>>,
    branch_short: Option<&str>,
    out: &mut Vec<SnapshotEntry>,
) -> Result<(), GroveError> {
    let repo_dir = saved_root_dir.join(repo_id);
    match lstat_optional(&repo_dir)? {
        None => return Ok(()),
        Some(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "saved repo path is a symlink or non-directory: {}",
                    repo_dir.display()
                )));
            }
        }
    }

    for branch_id in list_non_symlink_subdir_names(&repo_dir)? {
        if branch_id.starts_with(".staging-") {
            continue;
        }
        let branch_dir = repo_dir.join(&branch_id);
        for snap_id in list_non_symlink_subdir_names(&branch_dir)? {
            if snap_id.starts_with(".staging-") {
                continue;
            }
            let snap_dir = branch_dir.join(&snap_id);
            let manifest_path = snap_dir.join("manifest.json");
            let Some(m_meta) = lstat_optional(&manifest_path)? else {
                continue;
            };
            if m_meta.file_type().is_symlink() || !m_meta.is_file() {
                continue;
            }
            let Ok(manifest) = read_json::<SavedManifest>(&manifest_path) else {
                continue;
            };
            if let Some(filter_urls) = required_remote_urls {
                let matched_remote = manifest
                    .baseline_remote_url_normalized
                    .as_deref()
                    .is_some_and(|u| filter_urls.contains(&u.to_ascii_lowercase()));
                if !matched_remote {
                    continue;
                }
            }
            if let Some(target_branch) = branch_short {
                let snap_branch = manifest
                    .branch
                    .as_deref()
                    .map(|b| b.strip_prefix("refs/heads/").unwrap_or(b));
                if snap_branch != Some(target_branch) {
                    continue;
                }
            }
            out.push(SnapshotEntry {
                repo_id: repo_id.to_string(),
                branch_id: branch_id.clone(),
                snapshot_dir: snap_dir,
                manifest,
            });
        }
    }
    Ok(())
}

fn find_snapshot_location(
    home: &GroveHome,
    identity: &RepoLookupIdentity,
    explicit_repo_id: Option<&str>,
    snapshot_id: &str,
) -> Result<SnapshotEntry, GroveError> {
    let saved_root_dir = home.saved_dir();
    if let Some(rid) = explicit_repo_id {
        let mut entries = Vec::new();
        collect_repo_snapshots(&saved_root_dir, rid, None, None, &mut entries)?;
        return entries
            .into_iter()
            .find(|e| e.manifest.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                GroveError::Operational(format!(
                    "saved snapshot `{snapshot_id}` not found for repository `{rid}`"
                ))
            });
    }

    if let Some(ref enrolled_rid) = identity.enrolled_repo_id {
        let mut direct = Vec::new();
        collect_repo_snapshots(&saved_root_dir, enrolled_rid, None, None, &mut direct)?;
        if let Some(found) = direct
            .into_iter()
            .find(|e| e.manifest.snapshot_id == snapshot_id)
        {
            return Ok(found);
        }
    }

    if !identity.normalized_remote_urls.is_empty() {
        for rid in list_non_symlink_subdir_names(&saved_root_dir)? {
            let mut matched = Vec::new();
            collect_repo_snapshots(
                &saved_root_dir,
                &rid,
                Some(&identity.normalized_remote_urls),
                None,
                &mut matched,
            )?;
            if let Some(found) = matched
                .into_iter()
                .find(|e| e.manifest.snapshot_id == snapshot_id)
            {
                return Ok(found);
            }
        }
    }

    Err(GroveError::Operational(format!(
        "saved snapshot `{snapshot_id}` not found (pass `--repo-id <id>` to restore across repositories)"
    )))
}

fn validate_inplace_target_under_locks(
    git: &GitRunner,
    target_wt: &Path,
    target_gitdir: &Path,
    manifest: &SavedManifest,
    outer_full_trust: bool,
    force: bool,
    with_nested: bool,
) -> Result<(), GroveError> {
    if with_nested {
        for nested in &manifest.rescued_nested_repos {
            let rel = Path::new(&nested.rel_path);
            let _ = validate_rel_path(rel)?;
            ensure_nested_rel_safe(target_wt, rel)?;
        }
    }

    if force {
        return Ok(());
    }

    ensure_worktree_clean(git, target_wt, target_gitdir, "worktree", outer_full_trust)?;

    let cur_head = resolve_head_oid_pretrust(git, target_gitdir)?;
    if manifest.unborn_head {
        if cur_head.is_some() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing `--in-place` restore of unborn-HEAD snapshot into committed worktree {}; pass --force to override",
                target_wt.display()
            )));
        }
    } else if cur_head.as_deref() != manifest.head_sha.as_deref() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing `--in-place` restore into {}: current HEAD ({}) differs from snapshot HEAD ({}); pass --force to override",
            target_wt.display(),
            cur_head.as_deref().unwrap_or("<unborn>"),
            manifest.head_sha.as_deref().unwrap_or("<none>")
        )));
    }

    if with_nested {
        for nested in &manifest.rescued_nested_repos {
            let rel = Path::new(&nested.rel_path);
            let nested_abs = target_wt.join(rel);
            if let Some(nested_gitdir) = resolve_nested_repo_gitdir(&nested_abs)? {
                ensure_worktree_clean(
                    git,
                    &nested_abs,
                    &nested_gitdir,
                    "nested repository",
                    false,
                )?;
            }
        }
    }

    Ok(())
}

fn validate_snapshot_payload_dirs(
    snapshot_dir: &Path,
    manifest: &SavedManifest,
) -> Result<(), GroveError> {
    validate_required_payload_dir(
        snapshot_dir,
        manifest,
        "files",
        !manifest.rescued_files.is_empty(),
    )?;
    validate_required_payload_dir(
        snapshot_dir,
        manifest,
        "raw-filtered",
        !manifest.raw_filtered_files.is_empty(),
    )?;
    validate_required_payload_dir(
        snapshot_dir,
        manifest,
        "lfs",
        !manifest.lfs_objects.is_empty(),
    )?;
    Ok(())
}

fn validate_required_payload_dir(
    snapshot_dir: &Path,
    manifest: &SavedManifest,
    dir_name: &str,
    required: bool,
) -> Result<PathBuf, GroveError> {
    let dir = snapshot_dir.join(dir_name);
    if !required {
        return Ok(dir);
    }
    match lstat_optional(&dir)? {
        None => Err(GroveError::Operational(format!(
            "snapshot `{}` lists `{dir_name}` entries but payload directory {} is missing",
            manifest.snapshot_id,
            dir.display()
        ))),
        Some(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err(GroveError::SafetyRefusal(format!(
                "snapshot `{}` payload directory {} is a symlink or non-directory",
                manifest.snapshot_id,
                dir.display()
            )))
        }
        Some(_) => Ok(dir),
    }
}

fn restore_lfs_objects(
    _home: &GroveHome,
    snapshot_dir: &Path,
    common_dir: &Path,
    manifest: &SavedManifest,
) -> Result<(), GroveError> {
    if manifest.lfs_objects.is_empty() {
        return Ok(());
    }
    let lfs_src_dir = validate_required_payload_dir(snapshot_dir, manifest, "lfs", true)?;
    let lfs_src_root = SafeRoot::open(&lfs_src_dir)?;
    let lfs_dst_dir = common_dir.join("lfs/objects");
    fs::create_dir_all(&lfs_dst_dir)?;
    let lfs_dst_root = SafeRoot::open(&lfs_dst_dir)?;

    let mut copied_bytes = 0u64;
    for oid in &manifest.lfs_objects {
        if oid.len() < 5 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid LFS OID `{oid}` in snapshot manifest"
            )));
        }
        let rel = PathBuf::from(&oid[..2]).join(&oid[2..4]).join(oid);
        let _ = lfs_dst_root.stream_copy_from_root_noreplace(
            &rel,
            &lfs_src_root,
            &rel,
            0o600,
            true,
            &mut copied_bytes,
            None,
            "restore lfs object",
        )?;
    }
    Ok(())
}

fn verify_and_unbundle_snapshot(
    git: &GitRunner,
    common_dir: &Path,
    snapshot_dir: &Path,
    manifest: &SavedManifest,
) -> Result<(), GroveError> {
    let bundle_path = snapshot_dir.join("git-snapshot.bundle");
    if lstat_optional(&bundle_path)?.is_none() {
        return Err(GroveError::Operational(format!(
            "snapshot `{}` declares has_git_bundle=true but {} is missing",
            manifest.snapshot_id,
            bundle_path.display()
        )));
    }

    for prereq in &manifest.prerequisite_oids {
        if !commit_exists(git, common_dir, prereq)? {
            return Err(GroveError::Operational(format!(
                "cannot restore thin snapshot `{}`: missing prerequisite commit `{prereq}` in repository (possibly rewritten or pruned)",
                manifest.snapshot_id
            )));
        }
    }

    let is_shallow = query_is_shallow(git, common_dir)?;
    verify_bundle_deep(
        git,
        common_dir,
        &bundle_path,
        &manifest.bundle_refs,
        &manifest.prerequisite_oids,
        is_shallow,
    )?;

    git.run_checked(
        GitMode::Mutating,
        common_dir,
        &[
            OsStr::new("-c"),
            OsStr::new("transfer.fsckObjects=false"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("bundle"),
            OsStr::new("unbundle"),
            bundle_path.as_os_str(),
        ],
    )?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prepare_inplace_target_head(
    git: &GitRunner,
    common_dir: &Path,
    target_wt: &Path,
    target_gitdir: &Path,
    manifest: &SavedManifest,
    identity: &RepoLookupIdentity,
    trust_cfg: &crate::config::TrustConfig,
    baseline: Option<&ResolvedBaseline>,
    force: bool,
) -> Result<(), GroveError> {
    if !force {
        return Ok(());
    }

    if manifest.unborn_head {
        let orphan_name =
            select_unique_orphan_branch(git, common_dir, manifest.branch.as_deref(), None)?;
        let orphan_ref = format!("refs/heads/{orphan_name}");
        git.run_checked(
            GitMode::Mutating,
            target_wt,
            &[
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("symbolic-ref"),
                OsStr::new("HEAD"),
                OsStr::new(&orphan_ref),
            ],
        )?;
        git.run_checked(
            GitMode::Mutating,
            target_wt,
            &[
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("rm"),
                OsStr::new("-rf"),
                OsStr::new("--cached"),
                OsStr::new("--ignore-unmatch"),
                OsStr::new("."),
            ],
        )?;
        return Ok(());
    }

    let Some(ref head_sha) = manifest.head_sha else {
        return Ok(());
    };
    let full_trust = evaluate_target_full_trust(
        git,
        common_dir,
        target_wt,
        target_gitdir,
        identity,
        trust_cfg,
        baseline,
        Some(head_sha.as_str()),
    );
    run_reset_hard_safely(git, target_wt, head_sha, full_trust, None)?;
    Ok(())
}

/// Sets the sticky untrusted-PR flag in `<gitdir>/grove-start.json`, creating the marker when absent.
fn mark_untrusted_pr(
    gitdir: &Path,
    branch: Option<String>,
    head_sha: Option<&str>,
) -> Result<(), GroveError> {
    let path = gitdir.join("grove-start.json");
    let marker = match read_json_optional::<StartMarker>(&path)? {
        Some(mut marker) => {
            marker.untrusted_pr = true;
            marker
        }
        None => StartMarker {
            version: STATE_SCHEMA_VERSION,
            branch,
            start_sha: head_sha.unwrap_or_default().to_string(),
            start_trusted: false,
            last_unmerged_sha: None,
            untrusted_pr: true,
        },
    };
    write_json_atomic(&path, &marker, 0o600)
}

#[allow(clippy::too_many_arguments)]
fn materialize_fresh_recovery_worktree(
    git: &GitRunner,
    common_dir: &Path,
    _snapshot_dir: &Path,
    manifest: &SavedManifest,
    identity: &RepoLookupIdentity,
    trust_cfg: &crate::config::TrustConfig,
    baseline: Option<&ResolvedBaseline>,
    opts: &RestoreApplyOptions,
) -> Result<(PathBuf, PathBuf), GroveError> {
    let existing_worktrees = list_worktrees(git, common_dir)?;
    let dest_wt_raw = if let Some(ref explicit_path) = opts.path {
        let abs = if explicit_path.is_absolute() {
            explicit_path.clone()
        } else {
            std::env::current_dir()?.join(explicit_path)
        };
        let norm = normalize_lexical(&abs);
        if lstat_optional(&norm)?.is_some() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing restore target {}: destination already exists",
                norm.display()
            )));
        }
        if let Some(parent) = norm.parent() {
            fs::create_dir_all(parent)?;
        }
        norm
    } else {
        let worktrees_dir = identity
            .enrollment
            .as_ref()
            .and_then(|e| e.worktrees_dir.clone())
            .unwrap_or_else(|| default_worktrees_dir(common_dir));
        crate::commands::new::ensure_private_worktrees_dir(&worktrees_dir)?;
        allocate_recovery_worktree_path(
            &worktrees_dir,
            manifest.branch.as_deref(),
            &manifest.snapshot_id,
            &existing_worktrees,
        )
    };

    if manifest.unborn_head {
        let resolved_base = match baseline {
            Some(b) => b.clone(),
            None => match resolve_baseline(
                git,
                common_dir,
                identity
                    .enrollment
                    .as_ref()
                    .and_then(|e| e.default_branch.as_deref()),
            ) {
                Ok(b) => b,
                Err(err) => {
                    if repo_has_zero_commits(git, common_dir)? {
                        return Err(GroveError::Operational(
                            "cannot materialize unborn-HEAD recovery worktree in a repository with zero commits; run `git init` in a new directory or create an initial commit first".into(),
                        ));
                    }
                    return Err(err);
                }
            },
        };

        let orphan_branch = select_unique_orphan_branch(
            git,
            common_dir,
            manifest.branch.as_deref(),
            opts.branch.as_deref(),
        )?;
        let orphan_ref = format!("refs/heads/{orphan_branch}");

        let filter_args = git.disable_all_filter_args(common_dir)?;
        let mut add_args: Vec<OsString> = vec![
            OsString::from("--git-dir"),
            common_dir.as_os_str().to_os_string(),
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
            OsString::from("-c"),
            OsString::from("core.fsmonitor=false"),
            OsString::from("-c"),
            OsString::from("submodule.recurse=false"),
        ];
        for fa in &filter_args {
            add_args.push(OsString::from(fa));
        }
        add_args.extend([
            OsString::from("worktree"),
            OsString::from("add"),
            OsString::from("--no-checkout"),
            OsString::from("--detach"),
            dest_wt_raw.as_os_str().to_os_string(),
            OsString::from(&resolved_base.oid),
        ]);
        let add_refs: Vec<&OsStr> = add_args.iter().map(OsString::as_os_str).collect();
        git.run_checked(GitMode::Mutating, common_dir, &add_refs)?;

        let canon_wt = canonicalize_best_effort(&dest_wt_raw);
        let dest_gitdir = resolve_worktree_gitdir(&canon_wt)?;

        git.run_checked(
            GitMode::Mutating,
            &canon_wt,
            &[
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("symbolic-ref"),
                OsStr::new("HEAD"),
                OsStr::new(&orphan_ref),
            ],
        )?;
        git.run_checked(
            GitMode::Mutating,
            &canon_wt,
            &[
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("rm"),
                OsStr::new("-rf"),
                OsStr::new("--cached"),
                OsStr::new("--ignore-unmatch"),
                OsStr::new("."),
            ],
        )?;

        if manifest.untrusted_pr {
            // The sticky PR flag survives an unborn-HEAD recovery worktree too.
            mark_untrusted_pr(&dest_gitdir, opts.branch.clone(), None)?;
        }
        return Ok((canon_wt, dest_gitdir));
    }

    let head_sha = manifest.head_sha.as_deref().ok_or_else(|| {
        GroveError::Operational(format!(
            "snapshot `{}` has unborn_head=false but missing head_sha",
            manifest.snapshot_id
        ))
    })?;
    if !commit_exists(git, common_dir, head_sha)? {
        return Err(GroveError::Operational(format!(
            "commit `{head_sha}` for snapshot `{}` is not present in repository",
            manifest.snapshot_id
        )));
    }

    let filter_args = git.disable_all_filter_args(common_dir)?;
    let mut add_args: Vec<OsString> = vec![
        OsString::from("--git-dir"),
        common_dir.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.fsmonitor=false"),
        OsString::from("-c"),
        OsString::from("submodule.recurse=false"),
    ];
    for fa in &filter_args {
        add_args.push(OsString::from(fa));
    }
    add_args.extend([
        OsString::from("worktree"),
        OsString::from("add"),
        OsString::from("--no-checkout"),
    ]);

    if let Some(ref branch_name) = opts.branch {
        let full_ref = format!("refs/heads/{branch_name}");
        if ref_resolves(git, common_dir, &full_ref)? {
            let existing_oid = rev_parse_commit(git, common_dir, &full_ref)?;
            if existing_oid.as_deref() != Some(head_sha) {
                return Err(GroveError::SafetyRefusal(format!(
                    "branch `{branch_name}` already exists at a different commit; omit `--branch` for a detached recovery worktree"
                )));
            }
            add_args.push(dest_wt_raw.as_os_str().to_os_string());
            add_args.push(OsString::from(branch_name));
        } else {
            add_args.push(OsString::from("-b"));
            add_args.push(OsString::from(branch_name));
            add_args.push(dest_wt_raw.as_os_str().to_os_string());
            add_args.push(OsString::from(head_sha));
        }
    } else {
        add_args.push(OsString::from("--detach"));
        add_args.push(dest_wt_raw.as_os_str().to_os_string());
        add_args.push(OsString::from(head_sha));
    }

    let add_refs: Vec<&OsStr> = add_args.iter().map(OsString::as_os_str).collect();
    git.run_checked(GitMode::Mutating, common_dir, &add_refs)?;

    let canon_wt = canonicalize_best_effort(&dest_wt_raw);
    let dest_gitdir = resolve_worktree_gitdir(&canon_wt)?;
    if manifest.untrusted_pr {
        // Reapply the sticky PR flag before trust is evaluated for the restored commit.
        mark_untrusted_pr(&dest_gitdir, opts.branch.clone(), Some(head_sha))?;
    }
    let full_trust = evaluate_target_full_trust(
        git,
        common_dir,
        &canon_wt,
        &dest_gitdir,
        identity,
        trust_cfg,
        baseline,
        Some(head_sha),
    );

    run_reset_hard_safely(git, &canon_wt, "HEAD", full_trust, None)?;

    if full_trust && uses_git_lfs(&canon_wt) {
        let _ = git.run_strs(
            GitMode::Mutating,
            &canon_wt,
            &["-c", "core.hooksPath=/dev/null", "lfs", "checkout"],
        );
    }

    Ok((canon_wt, dest_gitdir))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_target_full_trust(
    git: &GitRunner,
    common_dir: &Path,
    wt: &Path,
    gitdir: &Path,
    identity: &RepoLookupIdentity,
    trust_cfg: &crate::config::TrustConfig,
    baseline: Option<&ResolvedBaseline>,
    target_head_oid: Option<&str>,
) -> bool {
    if identity.enrolled_repo_id.is_none() {
        return false;
    }
    let Some(base) = baseline else {
        return false;
    };
    let state = evaluate_trust(&TrustContext {
        git: git.clone(),
        enrolled: true,
        common_dir: common_dir.to_path_buf(),
        worktree_path: wt.to_path_buf(),
        gitdir: gitdir.to_path_buf(),
        trust_config: trust_cfg.clone(),
        baseline: base.clone(),
        target_head_oid: target_head_oid.map(str::to_string),
        current_manifest_hash: None,
        current_grove_toml_hash: None,
        current_worktreeinclude_hash: None,
    });
    matches!(state, Ok(TrustState::FullTrust { .. }))
}

/// `nested_gitdir` pins git to a nested repository's gitdir and work tree (see
/// [`GitRunner::nested_repo_args`]); `None` runs git with the work tree's own discovery.
fn run_reset_hard_safely(
    git: &GitRunner,
    wt: &Path,
    rev: &str,
    full_trust: bool,
    nested_gitdir: Option<&Path>,
) -> Result<(), GroveError> {
    let mut args: Vec<OsString> = nested_gitdir
        .map(|gitdir| GitRunner::nested_repo_args(gitdir, wt))
        .unwrap_or_default();
    args.extend([
        OsString::from("--no-replace-objects"),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.fsmonitor=false"),
        OsString::from("-c"),
        OsString::from("submodule.recurse=false"),
    ]);
    if !full_trust {
        for fa in git.disable_all_filter_args(wt)? {
            args.push(OsString::from(fa));
        }
    }
    args.push(OsString::from("reset"));
    args.push(OsString::from("--hard"));
    args.push(OsString::from(rev));
    let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    if nested_gitdir.is_some() {
        git.without_transports()
            .run_checked(GitMode::Mutating, wt, &refs)?;
    } else {
        git.run_checked(GitMode::Mutating, wt, &refs)?;
    }
    Ok(())
}

fn is_unborn_manifest(manifest: &SavedManifest) -> bool {
    manifest.unborn_head
        || manifest.head_sha.is_none()
        || manifest
            .bundle_refs
            .keys()
            .any(|k| k.starts_with("refs/grove/unborn/") || k == "refs/grove/index")
}

#[allow(clippy::too_many_arguments)]
fn apply_bundle_worktree_state(
    git: &GitRunner,
    dest_wt: &Path,
    dest_gitdir: &Path,
    snapshot_dir: &Path,
    manifest: &SavedManifest,
    full_trust: bool,
    secret_mode: u32,
    overwrite: bool,
    conflict_sidecars: &mut Vec<PathBuf>,
    unpacked_extra_refs: &mut BTreeMap<String, String>,
) -> Result<(), GroveError> {
    let has_unborn_refs = manifest
        .bundle_refs
        .keys()
        .any(|k| k.starts_with("refs/grove/unborn/") || k == "refs/grove/index");
    if manifest.head_sha.is_some() && !has_unborn_refs {
        if let Some(w_oid) = manifest.bundle_refs.get("refs/grove/snapshot") {
            let mut args: Vec<OsString> = vec![
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("submodule.recurse=false"),
            ];
            if !full_trust {
                for fa in git.disable_all_filter_args(dest_wt)? {
                    args.push(OsString::from(fa));
                }
            }
            args.extend([
                OsString::from("stash"),
                OsString::from("apply"),
                OsString::from("--index"),
                OsString::from(w_oid),
            ]);
            let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
            git.run_checked(GitMode::Mutating, dest_wt, &refs)?;
        }
    } else if is_unborn_manifest(manifest) {
        apply_unborn_bundle_state(
            git,
            dest_wt,
            dest_gitdir,
            manifest,
            secret_mode,
            overwrite,
            conflict_sidecars,
        )?;
    }

    if !manifest.intent_to_add_paths.is_empty() {
        let dest_root = SafeRoot::open(dest_wt)?;
        for ita_str in &manifest.intent_to_add_paths {
            let rel = Path::new(ita_str);
            let comps = validate_rel_path(rel)?;
            if comps.is_empty() {
                continue;
            }
            if dest_root.lstat_kind(rel)?.is_some() {
                git.run_checked(
                    GitMode::Mutating,
                    dest_wt,
                    &[
                        OsStr::new("-c"),
                        OsStr::new("core.hooksPath=/dev/null"),
                        OsStr::new("add"),
                        OsStr::new("-N"),
                        OsStr::new("--"),
                        OsStr::new(ita_str),
                    ],
                )?;
            }
        }
    }

    if !manifest.raw_filtered_files.is_empty() {
        let raw_dir = validate_required_payload_dir(snapshot_dir, manifest, "raw-filtered", true)?;
        let src_root = SafeRoot::open(&raw_dir)?;
        let dst_root = SafeRoot::open(dest_wt)?;
        let mut copied = 0u64;
        for rel_str in &manifest.raw_filtered_files {
            let rel = Path::new(rel_str);
            let _ = validate_rel_path(rel)?;
            let is_sec = is_secret_path(rel);
            let mode = if is_sec { secret_mode } else { 0o600 };
            dst_root.stream_copy_from_root(
                rel,
                &src_root,
                rel,
                mode,
                true,
                &mut copied,
                None,
                "raw-filtered restore",
            )?;
        }
    }

    for (refname, oid) in &manifest.bundle_refs {
        if refname.starts_with("refs/grove/reflog/") || refname.starts_with("refs/grove/worktree/")
        {
            unpacked_extra_refs.insert(refname.clone(), oid.clone());
        }
    }

    Ok(())
}

fn list_commit_tree_entries(
    git: &GitRunner,
    gitdir: &Path,
    commit_oid: &str,
) -> Result<Vec<(String, PathBuf)>, GroveError> {
    let out = git.run_checked(
        GitMode::ReadOnly,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("-z"),
            OsStr::new(commit_oid),
        ],
    )?;

    let mut entries = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            return Err(GroveError::Operational(format!(
                "malformed git ls-tree record for {commit_oid}"
            )));
        };
        let meta = std::str::from_utf8(&rec[..tab_pos]).map_err(|_| {
            GroveError::SafetyRefusal(format!("non-UTF-8 ls-tree metadata in {commit_oid}"))
        })?;
        let mode = meta.split_whitespace().next().unwrap_or("").to_string();
        let path_str = std::str::from_utf8(&rec[tab_pos + 1..]).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 path in unborn snapshot tree: {}",
                String::from_utf8_lossy(&rec[tab_pos + 1..])
            ))
        })?;
        let rel = PathBuf::from(path_str);
        let comps = validate_rel_path(&rel)?;
        if comps.is_empty() {
            continue;
        }
        entries.push((mode, rel));
    }
    Ok(entries)
}

fn preflight_unborn_worktree_conflicts(
    git: &GitRunner,
    dest_wt: &Path,
    dest_gitdir: &Path,
    manifest: &SavedManifest,
) -> Result<(), GroveError> {
    let index_oid = manifest
        .bundle_refs
        .get("refs/grove/unborn/index")
        .or_else(|| manifest.bundle_refs.get("refs/grove/index"))
        .map(String::as_str);
    let worktree_oid = manifest
        .bundle_refs
        .get("refs/grove/unborn/worktree")
        .map(String::as_str);
    let Some(tree_commit) = worktree_oid.or(index_oid) else {
        return Ok(());
    };
    let entries = list_commit_tree_entries(git, dest_gitdir, tree_commit)?;
    if entries.is_empty() {
        return Ok(());
    }
    let dest_root = SafeRoot::open(dest_wt)?;
    validate_unborn_checkout_targets(dest_wt, &dest_root, &entries, false)
}

fn validate_unborn_checkout_targets(
    dest_wt: &Path,
    dest_root: &SafeRoot,
    entries: &[(String, PathBuf)],
    overwrite: bool,
) -> Result<(), GroveError> {
    for (mode, rel) in entries {
        if mode == "160000" {
            ensure_nested_rel_safe(dest_wt, rel)?;
            continue;
        }
        ensure_file_rel_ancestors_safe(dest_wt, rel)?;
        if let Some((_, kind)) = dest_root.lstat_kind(rel)? {
            if !overwrite {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing to overwrite existing file `{}` during unborn snapshot restore (pass --overwrite to replace)",
                    rel.display()
                )));
            }
            match kind {
                SafeFileType::Regular => {}
                SafeFileType::Symlink => dest_root.unlink_file_beneath(rel)?,
                SafeFileType::Dir => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to overwrite directory `{}` with file during unborn snapshot restore",
                        rel.display()
                    )));
                }
                SafeFileType::Fifo
                | SafeFileType::Socket
                | SafeFileType::Device
                | SafeFileType::Other => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to overwrite special file `{}` during unborn snapshot restore",
                        rel.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn apply_unborn_bundle_state(
    git: &GitRunner,
    dest_wt: &Path,
    dest_gitdir: &Path,
    manifest: &SavedManifest,
    secret_mode: u32,
    overwrite: bool,
    conflict_sidecars: &mut Vec<PathBuf>,
) -> Result<(), GroveError> {
    let index_oid = manifest
        .bundle_refs
        .get("refs/grove/unborn/index")
        .or_else(|| manifest.bundle_refs.get("refs/grove/index"))
        .map(String::as_str);
    let worktree_oid = manifest
        .bundle_refs
        .get("refs/grove/unborn/worktree")
        .map(String::as_str);
    let untracked_oid = manifest
        .bundle_refs
        .get("refs/grove/unborn/untracked")
        .map(String::as_str);

    let filter_args = git.disable_all_filter_args(dest_wt)?;
    let dest_root = SafeRoot::open(dest_wt)?;

    // 1. Materialize worktree tree (or staged index tree if no separate worktree tree) into `dest_wt`
    // using a temporary index file so the target index is never prematurely mutated.
    if let Some(wt_commit) = worktree_oid.or(index_oid) {
        let wt_entries = list_commit_tree_entries(git, dest_gitdir, wt_commit)?;
        if !wt_entries.is_empty() {
            validate_unborn_checkout_targets(dest_wt, &dest_root, &wt_entries, overwrite)?;

            let tmp_wt_dir = PrivateTempDir::new("grove-unborn-wt")?;
            let tmp_wt_idx = tmp_wt_dir.path().join("idx");
            let envs = [("GIT_INDEX_FILE", tmp_wt_idx.as_os_str())];

            let mut rt_args: Vec<OsString> = vec![
                OsString::from("--no-replace-objects"),
                OsString::from("--git-dir"),
                dest_gitdir.as_os_str().to_os_string(),
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("core.sparseCheckout=false"),
                OsString::from("-c"),
                OsString::from("submodule.recurse=false"),
            ];
            for fa in &filter_args {
                rt_args.push(OsString::from(fa));
            }
            rt_args.extend([OsString::from("read-tree"), OsString::from(wt_commit)]);
            let rt_refs: Vec<&OsStr> = rt_args.iter().map(OsString::as_os_str).collect();
            let rt_out =
                git.run_with_env_and_stdin(GitMode::Mutating, dest_wt, &envs, &rt_refs, &[])?;
            if !rt_out.status.success() {
                return Err(GroveError::Operational(format!(
                    "git read-tree for unborn worktree restore failed: {}",
                    rt_out.stderr_lossy().trim()
                )));
            }

            let mut co_args: Vec<OsString> = vec![
                OsString::from("--no-replace-objects"),
                OsString::from("--git-dir"),
                dest_gitdir.as_os_str().to_os_string(),
                OsString::from("--work-tree"),
                dest_wt.as_os_str().to_os_string(),
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("core.sparseCheckout=false"),
            ];
            for fa in &filter_args {
                co_args.push(OsString::from(fa));
            }
            co_args.extend([OsString::from("checkout-index"), OsString::from("-a")]);
            if overwrite {
                co_args.push(OsString::from("-f"));
            }
            let co_refs: Vec<&OsStr> = co_args.iter().map(OsString::as_os_str).collect();
            let co_out =
                git.run_with_env_and_stdin(GitMode::Mutating, dest_wt, &envs, &co_refs, &[])?;
            if !co_out.status.success() {
                return Err(GroveError::Operational(format!(
                    "git checkout-index for unborn worktree restore failed: {}",
                    co_out.stderr_lossy().trim()
                )));
            }
        }
    }

    // 2. Restore exact staged index state into `<dest_gitdir>/index` (or keep empty index).
    let mut idx_args: Vec<OsString> = vec![
        OsString::from("--no-replace-objects"),
        OsString::from("--git-dir"),
        dest_gitdir.as_os_str().to_os_string(),
        OsString::from("--work-tree"),
        dest_wt.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.fsmonitor=false"),
        OsString::from("-c"),
        OsString::from("core.sparseCheckout=false"),
        OsString::from("-c"),
        OsString::from("submodule.recurse=false"),
    ];
    for fa in &filter_args {
        idx_args.push(OsString::from(fa));
    }
    if let Some(i_oid) = index_oid {
        idx_args.extend([OsString::from("read-tree"), OsString::from(i_oid)]);
    } else {
        idx_args.extend([OsString::from("read-tree"), OsString::from("--empty")]);
    }
    let idx_refs: Vec<&OsStr> = idx_args.iter().map(OsString::as_os_str).collect();
    git.run_checked(GitMode::Mutating, dest_wt, &idx_refs)?;

    // 3. Materialize untracked files via temporary index + staging dir, writing conflict sidecars
    // on `--in-place` collisions when `--overwrite` is false.
    if let Some(u_oid) = untracked_oid {
        let u_entries = list_commit_tree_entries(git, dest_gitdir, u_oid)?;
        if !u_entries.is_empty() {
            let tmp_u_dir = PrivateTempDir::new("grove-unborn-untracked")?;
            let tmp_u_idx = tmp_u_dir.path().join("idx");
            let tmp_u_wt = tmp_u_dir.path().join("wt");
            DirBuilder::new().mode(0o700).create(&tmp_u_wt)?;
            let envs_u = [("GIT_INDEX_FILE", tmp_u_idx.as_os_str())];

            let mut rt_u: Vec<OsString> = vec![
                OsString::from("--no-replace-objects"),
                OsString::from("--git-dir"),
                dest_gitdir.as_os_str().to_os_string(),
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("core.sparseCheckout=false"),
                OsString::from("-c"),
                OsString::from("submodule.recurse=false"),
            ];
            for fa in &filter_args {
                rt_u.push(OsString::from(fa));
            }
            rt_u.extend([OsString::from("read-tree"), OsString::from(u_oid)]);
            let rt_u_refs: Vec<&OsStr> = rt_u.iter().map(OsString::as_os_str).collect();
            let rt_u_out =
                git.run_with_env_and_stdin(GitMode::Mutating, dest_wt, &envs_u, &rt_u_refs, &[])?;
            if !rt_u_out.status.success() {
                return Err(GroveError::Operational(format!(
                    "git read-tree for unborn untracked restore failed: {}",
                    rt_u_out.stderr_lossy().trim()
                )));
            }

            let mut co_u: Vec<OsString> = vec![
                OsString::from("--no-replace-objects"),
                OsString::from("--git-dir"),
                dest_gitdir.as_os_str().to_os_string(),
                OsString::from("--work-tree"),
                tmp_u_wt.as_os_str().to_os_string(),
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("core.sparseCheckout=false"),
            ];
            for fa in &filter_args {
                co_u.push(OsString::from(fa));
            }
            co_u.extend([
                OsString::from("checkout-index"),
                OsString::from("-a"),
                OsString::from("-f"),
            ]);
            let co_u_refs: Vec<&OsStr> = co_u.iter().map(OsString::as_os_str).collect();
            let co_u_out =
                git.run_with_env_and_stdin(GitMode::Mutating, dest_wt, &envs_u, &co_u_refs, &[])?;
            if !co_u_out.status.success() {
                return Err(GroveError::Operational(format!(
                    "git checkout-index for unborn untracked restore failed: {}",
                    co_u_out.stderr_lossy().trim()
                )));
            }

            let tmp_u_root = SafeRoot::open(&tmp_u_wt)?;
            let mut walked = tmp_u_root.walk_subtree_with_kind(Path::new("."), |_, _| Ok(false))?;
            walked.sort_by(|a, b| a.0.rel_path.cmp(&b.0.rel_path));
            let mut running_bytes = 0u64;

            for (entry, kind) in walked {
                if kind == SafeFileType::Dir {
                    continue;
                }
                let rel = &entry.rel_path;
                let _ = validate_rel_path(rel)?;
                match kind {
                    SafeFileType::Regular => {
                        let is_sec = is_secret_path(rel)
                            || rel.ends_with(Path::new(".claude/settings.local.json"));
                        let mode = if is_sec {
                            secret_mode
                        } else if (entry.mode & 0o111) != 0 {
                            0o700
                        } else {
                            0o600
                        };
                        if overwrite {
                            dest_root.stream_copy_from_root(
                                rel,
                                &tmp_u_root,
                                rel,
                                mode,
                                true,
                                &mut running_bytes,
                                None,
                                "restore unborn untracked file",
                            )?;
                        } else {
                            let outcome = dest_root.stream_copy_from_root_noreplace(
                                rel,
                                &tmp_u_root,
                                rel,
                                mode,
                                true,
                                &mut running_bytes,
                                None,
                                "restore unborn untracked file",
                            )?;
                            if outcome == WriteOutcome::AlreadyExists {
                                write_conflict_sidecar_file(
                                    dest_wt,
                                    &dest_root,
                                    &tmp_u_root,
                                    rel,
                                    mode,
                                    &mut running_bytes,
                                    conflict_sidecars,
                                )?;
                            }
                        }
                    }
                    SafeFileType::Symlink => {
                        let target = tmp_u_root.read_symlink(rel)?;
                        restore_unborn_untracked_symlink(
                            dest_wt,
                            &dest_root,
                            rel,
                            &target,
                            overwrite,
                            conflict_sidecars,
                        )?;
                    }
                    _ => {}
                }
            }
        }
    }

    // 4. Clean up any temporary `refs/grove/unborn/*` (or `refs/grove/index`) refs in target gitdir.
    cleanup_temp_unborn_refs(git, dest_gitdir)?;
    Ok(())
}

fn write_conflict_sidecar_file(
    dest_wt: &Path,
    dst_root: &SafeRoot,
    src_root: &SafeRoot,
    rel: &Path,
    mode: u32,
    running_bytes: &mut u64,
    conflict_sidecars: &mut Vec<PathBuf>,
) -> Result<(), GroveError> {
    for n in 1..10_000u32 {
        let sidecar_rel = append_sidecar_suffix(rel, n);
        if dst_root.stream_copy_from_root_noreplace(
            &sidecar_rel,
            src_root,
            rel,
            mode,
            true,
            running_bytes,
            None,
            "restore conflict sidecar",
        )? == WriteOutcome::Created
        {
            conflict_sidecars.push(dest_wt.join(&sidecar_rel));
            return Ok(());
        }
    }
    Err(GroveError::Operational(format!(
        "exhausted conflict sidecar suffixes for {}",
        rel.display()
    )))
}

fn restore_unborn_untracked_symlink(
    dest_wt: &Path,
    dest_root: &SafeRoot,
    rel: &Path,
    target: &Path,
    overwrite: bool,
    conflict_sidecars: &mut Vec<PathBuf>,
) -> Result<(), GroveError> {
    ensure_file_rel_ancestors_safe(dest_wt, rel)?;
    if let Some(parent_rel) = rel.parent() {
        if !parent_rel.as_os_str().is_empty() {
            fs::create_dir_all(dest_wt.join(parent_rel))?;
        }
    }
    if let Some((_, existing_kind)) = dest_root.lstat_kind(rel)? {
        if overwrite {
            match existing_kind {
                SafeFileType::Regular | SafeFileType::Symlink => {
                    dest_root.unlink_file_beneath(rel)?;
                    std::os::unix::fs::symlink(target, dest_wt.join(rel))?;
                    return Ok(());
                }
                SafeFileType::Dir => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to overwrite directory `{}` with symlink",
                        rel.display()
                    )));
                }
                _ => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to overwrite special file `{}` with symlink",
                        rel.display()
                    )));
                }
            }
        }
        for n in 1..10_000u32 {
            let sidecar_rel = append_sidecar_suffix(rel, n);
            if dest_root.lstat_kind(&sidecar_rel)?.is_none() {
                std::os::unix::fs::symlink(target, dest_wt.join(&sidecar_rel))?;
                conflict_sidecars.push(dest_wt.join(&sidecar_rel));
                return Ok(());
            }
        }
        return Err(GroveError::Operational(format!(
            "exhausted conflict sidecar suffixes for {}",
            rel.display()
        )));
    }
    std::os::unix::fs::symlink(target, dest_wt.join(rel))?;
    Ok(())
}

fn cleanup_temp_unborn_refs(git: &GitRunner, dest_gitdir: &Path) -> Result<(), GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        dest_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            dest_gitdir.as_os_str(),
            OsStr::new("for-each-ref"),
            OsStr::new("--format=%(refname)"),
            OsStr::new("refs/grove/unborn"),
            OsStr::new("refs/grove/index"),
        ],
    )?;
    if !out.status.success() {
        return Ok(());
    }
    for refname in out
        .stdout_lossy()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        git.run_checked(
            GitMode::Mutating,
            dest_gitdir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                dest_gitdir.as_os_str(),
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("update-ref"),
                OsStr::new("-d"),
                OsStr::new(refname),
            ],
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn restore_nested_repos_before_files(
    git: &GitRunner,
    dest_wt: &Path,
    snapshot_dir: &Path,
    manifest: &SavedManifest,
    full_trust: bool,
    force: bool,
    with_nested: bool,
) -> Result<Vec<PathBuf>, GroveError> {
    let gitlinks = list_gitlink_paths(git, dest_wt)?;

    if with_nested {
        for nested in &manifest.rescued_nested_repos {
            let rel = Path::new(&nested.rel_path);
            let _ = validate_rel_path(rel)?;
            ensure_nested_rel_safe(dest_wt, rel)?;
            let bundle_rel = Path::new(&nested.bundle);
            let _ = validate_rel_path(bundle_rel)?;
            let bundle_path = snapshot_dir.join(bundle_rel);
            let nested_abs = dest_wt.join(rel);

            if let Some(nested_gitdir) = resolve_nested_repo_gitdir(&nested_abs)? {
                if !force {
                    ensure_worktree_clean(
                        git,
                        &nested_abs,
                        &nested_gitdir,
                        "nested repository",
                        false,
                    )?;
                }
                // Pin git to the nested gitdir and work tree so the nested config's
                // `core.worktree` cannot redirect `reset --hard` outside the destination.
                let mut unbundle_args = GitRunner::nested_repo_args(&nested_gitdir, &nested_abs);
                unbundle_args.extend(
                    [
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "core.fsmonitor=false",
                        "-c",
                        "transfer.fsckObjects=false",
                        "bundle",
                        "unbundle",
                    ]
                    .map(OsString::from),
                );
                unbundle_args.push(bundle_path.as_os_str().to_os_string());
                let unbundle_refs: Vec<&OsStr> =
                    unbundle_args.iter().map(OsString::as_os_str).collect();
                git.without_transports().run_checked(
                    GitMode::Mutating,
                    &nested_abs,
                    &unbundle_refs,
                )?;
                if let Some(bundle_head) = read_bundle_head_oid(git, &bundle_path)? {
                    let mut update_args = GitRunner::nested_repo_args(&nested_gitdir, &nested_abs);
                    update_args.extend(
                        [
                            "-c",
                            "core.hooksPath=/dev/null",
                            "-c",
                            "core.fsmonitor=false",
                            "update-ref",
                            "--no-deref",
                            "HEAD",
                        ]
                        .map(OsString::from),
                    );
                    update_args.push(OsString::from(&bundle_head));
                    let update_refs: Vec<&OsStr> =
                        update_args.iter().map(OsString::as_os_str).collect();
                    git.without_transports().run_checked(
                        GitMode::Mutating,
                        &nested_abs,
                        &update_refs,
                    )?;
                    run_reset_hard_safely(git, &nested_abs, "HEAD", false, Some(&nested_gitdir))?;
                }
                continue;
            }

            ensure_nested_rel_safe(dest_wt, rel)?;
            if let Some(meta) = lstat_optional(&nested_abs)? {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(GroveError::SafetyRefusal(format!(
                        "cannot restore nested repository into non-directory {}",
                        nested_abs.display()
                    )));
                }
                let is_empty = fs::read_dir(&nested_abs)
                    .map(|mut rd| rd.next().is_none())
                    .unwrap_or(false);
                if !is_empty {
                    return Err(GroveError::SafetyRefusal(format!(
                        "cannot clone nested repository into non-empty directory {}",
                        nested_abs.display()
                    )));
                }
            } else if let Some(parent) = nested_abs.parent() {
                fs::create_dir_all(parent)?;
            }

            let mut clone_args: Vec<OsString> = vec![
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
                OsString::from("-c"),
                OsString::from("submodule.recurse=false"),
            ];
            for fa in git.disable_all_filter_args(dest_wt)? {
                clone_args.push(OsString::from(fa));
            }
            clone_args.extend([
                OsString::from("clone"),
                OsString::from("--no-checkout"),
                bundle_path.as_os_str().to_os_string(),
                nested_abs.as_os_str().to_os_string(),
            ]);
            let clone_refs: Vec<&OsStr> = clone_args.iter().map(OsString::as_os_str).collect();
            git.run_checked(GitMode::Mutating, dest_wt, &clone_refs)?;

            if let Some(bundle_head) = read_bundle_head_oid(git, &bundle_path)? {
                let cur_head = resolve_head_oid_pretrust(git, &nested_abs.join(".git"))?;
                if cur_head.as_deref() != Some(bundle_head.as_str()) {
                    git.run_checked(
                        GitMode::Mutating,
                        &nested_abs,
                        &[
                            OsStr::new("-c"),
                            OsStr::new("core.hooksPath=/dev/null"),
                            OsStr::new("fetch"),
                            bundle_path.as_os_str(),
                            OsStr::new("HEAD"),
                        ],
                    )?;
                    git.run_checked(
                        GitMode::Mutating,
                        &nested_abs,
                        &[
                            OsStr::new("-c"),
                            OsStr::new("core.hooksPath=/dev/null"),
                            OsStr::new("update-ref"),
                            OsStr::new("--no-deref"),
                            OsStr::new("HEAD"),
                            OsStr::new(&bundle_head),
                        ],
                    )?;
                }
            }

            run_reset_hard_safely(git, &nested_abs, "HEAD", false, None)?;

            if let Some(ref url) = nested.remote_url {
                let _ = git.run_checked(
                    GitMode::Mutating,
                    &nested_abs,
                    &[
                        OsStr::new("remote"),
                        OsStr::new("set-url"),
                        OsStr::new("--"),
                        OsStr::new("origin"),
                        OsStr::new(url),
                    ],
                );
            } else {
                let _ = git.run(
                    GitMode::Mutating,
                    &nested_abs,
                    &[
                        OsStr::new("remote"),
                        OsStr::new("remove"),
                        OsStr::new("origin"),
                    ],
                );
            }
        }

        // Also initialize any `160000` submodule in `dest_wt` that wasn't exported as a bundle
        // (because all its commits were already on remote) when rescued files live beneath it.
        for sub_rel in &gitlinks {
            ensure_nested_rel_safe(dest_wt, sub_rel)?;
            if dest_wt.join(sub_rel).join(".git").exists() {
                continue;
            }
            let has_rescued_under_sub = manifest
                .rescued_files
                .iter()
                .map(Path::new)
                .any(|p| p.starts_with(sub_rel))
                || manifest
                    .rescued_symlinks
                    .iter()
                    .map(|s| Path::new(&s.rel_path))
                    .any(|p| p.starts_with(sub_rel));
            if !has_rescued_under_sub {
                continue;
            }

            let mut sub_args: Vec<OsString> = vec![
                OsString::from("-c"),
                OsString::from("core.hooksPath=/dev/null"),
                OsString::from("-c"),
                OsString::from("core.fsmonitor=false"),
            ];
            if full_trust {
                sub_args.push(OsString::from("-c"));
                sub_args.push(OsString::from("protocol.file.allow=always"));
            } else {
                for fa in git.disable_all_filter_args(dest_wt)? {
                    sub_args.push(OsString::from(fa));
                }
            }
            sub_args.extend([
                OsString::from("submodule"),
                OsString::from("update"),
                OsString::from("--init"),
                OsString::from("--"),
                sub_rel.as_os_str().to_os_string(),
            ]);
            let sub_refs: Vec<&OsStr> = sub_args.iter().map(OsString::as_os_str).collect();
            git.run_checked(GitMode::Mutating, dest_wt, &sub_refs)?;
        }
    }

    let mut uninit_prefixes = Vec::new();
    for nested in &manifest.rescued_nested_repos {
        let rel = PathBuf::from(&nested.rel_path);
        if !dest_wt.join(&rel).join(".git").exists() && !uninit_prefixes.contains(&rel) {
            uninit_prefixes.push(rel);
        }
    }
    for sub_rel in gitlinks {
        if !dest_wt.join(&sub_rel).join(".git").exists() && !uninit_prefixes.contains(&sub_rel) {
            uninit_prefixes.push(sub_rel);
        }
    }
    Ok(uninit_prefixes)
}

#[allow(clippy::too_many_arguments)]
fn copy_rescued_files_safely(
    snapshot_dir: &Path,
    dest_wt: &Path,
    manifest: &SavedManifest,
    uninit_nested_prefixes: &[PathBuf],
    secret_mode: u32,
    overwrite: bool,
    with_nested: bool,
    conflict_sidecars: &mut Vec<PathBuf>,
    skipped_nested_files: &mut Vec<String>,
) -> Result<(), GroveError> {
    if manifest.rescued_files.is_empty() {
        return Ok(());
    }
    let files_dir = validate_required_payload_dir(snapshot_dir, manifest, "files", true)?;

    let files_root = SafeRoot::open(&files_dir)?;
    let dst_root = SafeRoot::open(dest_wt)?;
    let mut running_bytes = 0u64;

    for rel_str in &manifest.rescued_files {
        let rel = Path::new(rel_str);
        let comps = validate_rel_path(rel)?;
        if comps.is_empty() {
            continue;
        }
        if !with_nested && is_under_any_prefix(rel, uninit_nested_prefixes) {
            skipped_nested_files.push(rel_str.clone());
            continue;
        }

        let is_secret_entry =
            is_secret_path(rel) || rel.ends_with(Path::new(".claude/settings.local.json"));
        let mode = if is_secret_entry { secret_mode } else { 0o600 };

        if overwrite {
            dst_root.stream_copy_from_root(
                rel,
                &files_root,
                rel,
                mode,
                true,
                &mut running_bytes,
                None,
                "restore rescued file",
            )?;
        } else {
            let outcome = dst_root.stream_copy_from_root_noreplace(
                rel,
                &files_root,
                rel,
                mode,
                true,
                &mut running_bytes,
                None,
                "restore rescued file",
            )?;
            if outcome == WriteOutcome::AlreadyExists {
                write_conflict_sidecar_file(
                    dest_wt,
                    &dst_root,
                    &files_root,
                    rel,
                    mode,
                    &mut running_bytes,
                    conflict_sidecars,
                )?;
            }
        }
    }

    Ok(())
}

fn filter_active_symlinks(
    symlinks: &[RescuedSymlink],
    uninit_nested_prefixes: &[PathBuf],
    with_nested: bool,
) -> Vec<RescuedSymlink> {
    if with_nested || uninit_nested_prefixes.is_empty() {
        return symlinks.to_vec();
    }
    symlinks
        .iter()
        .filter(|s| !is_under_any_prefix(Path::new(&s.rel_path), uninit_nested_prefixes))
        .cloned()
        .collect()
}

fn is_under_any_prefix(path: &Path, prefixes: &[PathBuf]) -> bool {
    prefixes.iter().any(|p| path.starts_with(p))
}

fn append_sidecar_suffix(rel: &Path, n: u32) -> PathBuf {
    let mut os = rel.as_os_str().to_os_string();
    os.push(format!(".grove-restored.{n}"));
    PathBuf::from(os)
}

fn ensure_nested_rel_safe(base_dir: &Path, rel: &Path) -> Result<(), GroveError> {
    let comps = validate_rel_path(rel)?;
    let mut cur = base_dir.to_path_buf();
    for comp in comps {
        cur.push(comp.as_os_str());
        match lstat_optional(&cur)? {
            None => break,
            Some(meta) if meta.file_type().is_symlink() => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlinked path component {} beneath {}",
                    cur.display(),
                    base_dir.display()
                )));
            }
            Some(meta) if !meta.is_dir() => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing non-directory path component {} beneath {}",
                    cur.display(),
                    base_dir.display()
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn ensure_file_rel_ancestors_safe(base_dir: &Path, rel: &Path) -> Result<(), GroveError> {
    let comps = validate_rel_path(rel)?;
    if comps.len() <= 1 {
        return Ok(());
    }
    let mut cur = base_dir.to_path_buf();
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp.as_os_str());
        match lstat_optional(&cur)? {
            None => break,
            Some(meta) if meta.file_type().is_symlink() => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlinked ancestor {} beneath {}",
                    cur.display(),
                    base_dir.display()
                )));
            }
            Some(meta) if !meta.is_dir() => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing non-directory ancestor {} beneath {}",
                    cur.display(),
                    base_dir.display()
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn resolve_nested_repo_gitdir(nested_abs: &Path) -> Result<Option<PathBuf>, GroveError> {
    if let Some(wt_meta) = lstat_optional(nested_abs)? {
        if wt_meta.file_type().is_symlink() || !wt_meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlink or non-directory at nested repository {}",
                nested_abs.display()
            )));
        }
    } else {
        return Ok(None);
    }

    let dot_git = nested_abs.join(".git");
    let Some(meta) = lstat_optional(&dot_git)? else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked .git at nested repository {}",
            nested_abs.display()
        )));
    }
    if meta.is_dir() {
        return Ok(Some(canonicalize_best_effort(&dot_git)));
    }
    if meta.is_file() {
        return Ok(Some(resolve_worktree_gitdir(nested_abs)?));
    }
    Err(GroveError::SafetyRefusal(format!(
        "refusing non-regular .git at nested repository {}",
        nested_abs.display()
    )))
}

fn ensure_worktree_clean(
    git: &GitRunner,
    wt: &Path,
    gitdir: &Path,
    label: &str,
    clean_filter_aware: bool,
) -> Result<(), GroveError> {
    if let Some(op) = detect_in_progress_git_op(gitdir) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing `--in-place` restore into {label} {}: in-progress Git operation ({op}); pass --force to override",
            wt.display()
        )));
    }

    let status_out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--no-replace-objects"),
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
            "refusing `--in-place` restore into dirty {label} {}; pass --force to override",
            wt.display()
        )));
    }

    let flagged = detect_flagged_edits_with_trust(git, gitdir, wt, clean_filter_aware)?;
    if !flagged.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing `--in-place` restore into {label} {} with flagged edits; pass --force to override",
            wt.display()
        )));
    }

    Ok(())
}

fn list_gitlink_paths(git: &GitRunner, wt: &Path) -> Result<Vec<PathBuf>, GroveError> {
    let out = git.run_checked(
        GitMode::ReadOnly,
        wt,
        &[
            OsStr::new("ls-files"),
            OsStr::new("--stage"),
            OsStr::new("-z"),
        ],
    )?;
    let mut links = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        if !rec[..tab_pos].starts_with(b"160000 ") {
            continue;
        }
        if let Ok(path_str) = std::str::from_utf8(&rec[tab_pos + 1..]) {
            links.push(PathBuf::from(path_str));
        }
    }
    links.sort();
    links.dedup();
    Ok(links)
}

fn read_bundle_head_oid(git: &GitRunner, bundle_path: &Path) -> Result<Option<String>, GroveError> {
    let out = git.run_checked(
        GitMode::ReadOnly,
        Path::new("/"),
        &[
            OsStr::new("bundle"),
            OsStr::new("list-heads"),
            bundle_path.as_os_str(),
        ],
    )?;
    for line in out.stdout_lossy().lines() {
        let mut parts = line.trim().splitn(2, char::is_whitespace);
        if let (Some(oid), Some(refname)) = (parts.next(), parts.next()) {
            if refname.trim() == "HEAD" {
                return Ok(Some(oid.trim().to_string()));
            }
        }
    }
    Ok(None)
}

fn finish_quarantine_rescue(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    aq: &mut ActiveQuarantine,
) -> Result<(), GroveError> {
    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let enrollment = user_config.repos.get(&aq.record.repo_id);
    let gitdir = PathBuf::from(&aq.record.gitdir);
    let quarantine_path = PathBuf::from(&aq.record.quarantine_path);
    let admin_backup_dir = PathBuf::from(&aq.record.admin_backup_dir);
    let common_dir = resolve_common_dir_for_quarantine(&aq.record, enrollment)?;
    let baseline = resolve_baseline(
        git,
        &common_dir,
        enrollment.and_then(|e| e.default_branch.as_deref()),
    )?;
    let effective_cfg = EffectiveConfig::merge(
        &user_config,
        Some(&aq.record.repo_id),
        None,
        &CliOverrides::default(),
    );
    let secret_mode = effective_cfg.env.parsed_secret_mode()?;

    let worktrees = list_worktrees(git, &common_dir).unwrap_or_default();
    let registered_paths: Vec<PathBuf> = worktrees
        .iter()
        .filter(|w| !w.is_bare && !w.is_prunable)
        .map(|w| canonicalize_best_effort(&w.path))
        .collect();
    let branch = worktrees
        .iter()
        .find(|w| canonicalize_best_effort(&w.gitdir) == canonicalize_best_effort(&gitdir))
        .and_then(|w| w.short_branch().map(ToOwned::to_owned));
    let env_source =
        resolved_env_source(&worktrees, enrollment.and_then(|e| e.env_source.as_deref()));

    let clean_filter_aware = enrollment.is_some()
        && gitdir.join("HEAD").is_file()
        && matches!(
            evaluate_trust(&TrustContext {
                git: git.clone(),
                enrolled: true,
                common_dir: common_dir.clone(),
                worktree_path: quarantine_path.clone(),
                gitdir: gitdir.clone(),
                trust_config: effective_cfg.trust.clone(),
                baseline: baseline.clone(),
                target_head_oid: None,
                current_manifest_hash: None,
                current_grove_toml_hash: None,
                current_worktreeinclude_hash: None,
            }),
            Ok(TrustState::FullTrust { .. })
        );

    let q_classified = classify_ignored_files(
        git,
        &gitdir,
        &quarantine_path,
        env_source.as_deref(),
        &effective_cfg.cleanup,
        &registered_paths,
    )?;
    if let Some(bad) = q_classified.non_utf8_paths.first() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 ignored path in quarantined worktree: {}",
            bad.to_string_lossy()
        )));
    }
    let q_flagged =
        detect_flagged_edits_with_trust(git, &gitdir, &quarantine_path, clean_filter_aware)?;

    let repo_id = aq.record.repo_id.clone();
    let mut rescued_in_hook = false;
    let _published = create_and_verify_snapshot_with_hook(
        &RescueRequest {
            home,
            locks,
            git,
            repo_id: &repo_id,
            common_dir: &common_dir,
            baseline: &baseline,
            baseline_remote_url_normalized: enrollment
                .and_then(|e| e.baseline_remote_url_normalized.as_deref()),
            gitdir: &gitdir,
            admin_backup_dir: Some(&admin_backup_dir),
            work_tree: Some(&quarantine_path),
            branch: branch.as_deref(),
            cleanup: &effective_cfg.cleanup,
            secret_mode,
            allow_large_rescue: false,
            skip_special_files: false,
            registered_worktree_paths: &registered_paths,
            classified: Some(&q_classified),
            flagged: Some(&q_flagged),
            clean_filter_aware,
            sync_archive_only: false,
        },
        |snap_id| {
            advance_quarantine_phase(aq, QuarantinePhase::Rescued, Some(snap_id.to_string()))?;
            rescued_in_hook = true;
            Ok(())
        },
    )?;

    if !rescued_in_hook {
        advance_quarantine_phase(aq, QuarantinePhase::Rescued, None)?;
    }
    Ok(())
}

fn resolve_common_dir_for_quarantine(
    record: &QuarantineRecord,
    enrollment: Option<&crate::config::RepoEnrollment>,
) -> Result<PathBuf, GroveError> {
    if let Some(e) = enrollment {
        return Ok(canonicalize_best_effort(&e.canonical_common_dir));
    }
    for candidate_dir in [
        Path::new(&record.gitdir),
        Path::new(&record.admin_backup_dir),
    ] {
        let commondir_file = candidate_dir.join("commondir");
        if let Ok(bytes) = fs::read(&commondir_file) {
            let trimmed = String::from_utf8_lossy(&bytes);
            let rel = trimmed.trim();
            if !rel.is_empty() {
                let p = Path::new(rel);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    candidate_dir.join(p)
                };
                return Ok(canonicalize_best_effort(&resolved));
            }
        }
    }
    Err(GroveError::Operational(format!(
        "cannot determine common git directory for quarantine repo `{}`",
        record.repo_id
    )))
}

fn verify_quarantine_snapshot_present(
    home: &GroveHome,
    repo_id: &str,
    snapshot_id: Option<&str>,
) -> Result<(), GroveError> {
    let Some(sid) = snapshot_id else {
        return Ok(());
    };
    let saved_root = home.saved_dir();
    let mut entries = Vec::new();
    collect_repo_snapshots(&saved_root, repo_id, None, None, &mut entries)?;
    if !entries.iter().any(|e| e.manifest.snapshot_id == sid) {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing quarantine finish: referenced snapshot `{sid}` is missing from {}",
            home.saved_repo_dir(repo_id)?.display()
        )));
    }
    Ok(())
}

fn select_quarantine_record(
    records: Vec<ActiveQuarantine>,
    repo_id: &str,
    wt_hash: Option<&str>,
) -> Result<ActiveQuarantine, GroveError> {
    if let Some(hash) = wt_hash {
        let trimmed = hash.strip_suffix(".json").unwrap_or(hash);
        return records
            .into_iter()
            .find(|aq| {
                aq.record_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s == trimmed)
                    || worktree_quarantine_hash(Path::new(&aq.record.gitdir)) == trimmed
            })
            .ok_or_else(|| {
                GroveError::Operational(format!(
                    "no quarantine record `{trimmed}` found for repository `{repo_id}`"
                ))
            });
    }

    match records.len() {
        0 => Err(GroveError::Operational(format!(
            "no active quarantine records found for repository `{repo_id}`"
        ))),
        1 => Ok(records.into_iter().next().expect("single record")),
        _ => {
            let hashes: Vec<String> = records
                .iter()
                .filter_map(|aq| {
                    aq.record_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(ToOwned::to_owned)
                })
                .collect();
            Err(GroveError::Usage(format!(
                "multiple quarantine records exist for `{repo_id}`; specify `<wt-hash>` explicitly: {}",
                hashes.join(", ")
            )))
        }
    }
}

fn unlock_gitdir_best_effort(
    git: &GitRunner,
    gitdir: &Path,
    wt_path: &Path,
) -> Result<(), GroveError> {
    let Ok(root) = SafeRoot::open(gitdir) else {
        return Ok(());
    };
    if root.lstat_kind(Path::new("locked"))?.is_none() {
        return Ok(());
    }
    git.run_checked(
        GitMode::Mutating,
        Path::new("/"),
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("worktree"),
            OsStr::new("unlock"),
            OsStr::new("--"),
            wt_path.as_os_str(),
        ],
    )?;
    Ok(())
}

fn select_unique_orphan_branch(
    git: &GitRunner,
    common_dir: &Path,
    manifest_branch: Option<&str>,
    explicit_branch: Option<&str>,
) -> Result<String, GroveError> {
    if let Some(explicit) = explicit_branch {
        let full = format!("refs/heads/{explicit}");
        if ref_resolves(git, common_dir, &full)? {
            return Err(GroveError::SafetyRefusal(format!(
                "branch `{explicit}` already exists; omit `--branch` to use a unique unborn branch name"
            )));
        }
        return Ok(explicit.to_string());
    }

    let base_name = manifest_branch
        .map(|b| b.strip_prefix("refs/heads/").unwrap_or(b))
        .filter(|b| !b.is_empty() && validate_branch_name(git, b).is_ok())
        .unwrap_or("grove-restored-orphan");

    if !ref_resolves(git, common_dir, &format!("refs/heads/{base_name}"))? {
        return Ok(base_name.to_string());
    }

    for n in 1..1000u32 {
        let cand = format!("{base_name}-restored-{n}");
        if !ref_resolves(git, common_dir, &format!("refs/heads/{cand}"))? {
            return Ok(cand);
        }
    }

    Err(GroveError::Operational(
        "failed to allocate unique unborn orphan branch name".into(),
    ))
}

fn repo_has_zero_commits(git: &GitRunner, common_dir: &Path) -> Result<bool, GroveError> {
    let out = git.run_checked(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("for-each-ref"),
            OsStr::new("--count=1"),
            OsStr::new("refs/heads"),
            OsStr::new("refs/remotes"),
        ],
    )?;
    Ok(out.stdout.iter().all(|b| b.is_ascii_whitespace()))
}

fn ref_resolves(git: &GitRunner, common_dir: &Path, full_ref: &str) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("show-ref"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(full_ref),
        ],
    )?;
    Ok(out.status.success())
}

fn rev_parse_commit(
    git: &GitRunner,
    common_dir: &Path,
    rev: &str,
) -> Result<Option<String>, GroveError> {
    let spec = format!("{rev}^{{commit}}");
    let out = git.run(
        GitMode::ReadOnly,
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
    if !out.status.success() {
        return Ok(None);
    }
    let oid = out.stdout_lossy().trim().to_string();
    Ok((!oid.is_empty()).then_some(oid))
}

fn allocate_recovery_worktree_path(
    worktrees_dir: &Path,
    branch: Option<&str>,
    snapshot_id: &str,
    existing_worktrees: &[crate::git::WorktreeInfo],
) -> PathBuf {
    let slug = sanitize_branch_slug(branch.unwrap_or("detached"));
    let short = snapshot_id
        .rsplit('-')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("snap");
    let base_name = format!("{slug}-restored-{short}");
    let cand = worktrees_dir.join(&base_name);
    if !recovery_path_collides(&cand, existing_worktrees) {
        return cand;
    }
    for n in 2..1000u32 {
        let next = worktrees_dir.join(format!("{base_name}-{n}"));
        if !recovery_path_collides(&next, existing_worktrees) {
            return next;
        }
    }
    worktrees_dir.join(format!("{base_name}-{}", std::process::id()))
}

fn recovery_path_collides(cand: &Path, existing_worktrees: &[crate::git::WorktreeInfo]) -> bool {
    if fs::symlink_metadata(cand).is_ok() {
        return true;
    }
    let canon_parent = cand
        .parent()
        .map(canonicalize_best_effort)
        .unwrap_or_default();
    let canon_cand = match cand.file_name() {
        Some(name) => canon_parent.join(name),
        None => cand.to_path_buf(),
    };
    existing_worktrees
        .iter()
        .any(|wt| wt.path == cand || wt.path == canon_cand)
}

fn list_non_symlink_subdir_names(dir: &Path) -> Result<Vec<String>, GroveError> {
    let mut names = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(names),
        Err(err) => return Err(err.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlink inside saved store: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    Ok(names)
}

fn validate_single_segment(kind: &str, segment: &str) -> Result<(), GroveError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
    {
        return Err(GroveError::Usage(format!(
            "invalid {kind} `{segment}`: must be a single path segment"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_prune_duration_accepts_days_hours_minutes_seconds_and_rejects_invalid() {
        assert_eq!(parse_prune_duration("0d").unwrap(), Duration::from_secs(0));
        assert_eq!(
            parse_prune_duration("14d").unwrap(),
            Duration::from_secs(14 * 86_400)
        );
        assert_eq!(
            parse_prune_duration("24h").unwrap(),
            Duration::from_secs(24 * 3_600)
        );
        assert_eq!(
            parse_prune_duration("30m").unwrap(),
            Duration::from_secs(30 * 60)
        );
        assert_eq!(
            parse_prune_duration("15s").unwrap(),
            Duration::from_secs(15)
        );

        for bad in ["", "d", "-1d", "14", "14w", "abc", "1.5d"] {
            let err = parse_prune_duration(bad).expect_err("must reject invalid duration");
            assert!(
                matches!(err, GroveError::Usage(_)),
                "bad={bad:?} err={err:?}"
            );
        }
    }
}
