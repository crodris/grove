use crate::classifier::{has_grove_origin_marker, is_protected_worktree};
use crate::config::{
    read_json, read_json_optional, write_json_atomic, GroveHome, QuarantinePhase, SavedManifest,
    SlotsState, UserConfig,
};
use crate::exit::GroveError;
use crate::gate::{find_enrollment_by_id, read_grove_id};
use crate::git::{
    bare_primary_worktrees, discover_repo_pretrust, list_worktrees, resolve_baseline,
    resolved_env_source, GitRunner, WorktreeInfo,
};
use crate::hooks::{
    discover_common_dir_best_effort, is_grove_launcher_script, remove_claude_session_start,
    remove_skill_files_for_home, restore_or_remove_post_checkout_hook, HookUninstallOutcome,
};
use crate::locks::LockManager;
use crate::proc_scan::is_pid_start_alive;
use crate::quarantine::{
    list_quarantine_records, lstat_optional, try_locked_dead_quarantine_rollback,
};
use crate::rm::{run_rm, RmOptions};
use crate::safe_fs::SafeRoot;
use crate::{canonicalize_best_effort, home_dir, resolve_target_dir};
use fs2::FileExt;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Executes `grove uninstall [repo] [--with-worktrees] [--purge-saved] [--global]` (§5.3, §6.2).
pub fn exec(
    global_repo: Option<&Path>,
    target_repo: Option<&Path>,
    with_worktrees: bool,
    purge_saved: bool,
    global: bool,
) -> Result<(), GroveError> {
    let run_repo_uninstall =
        !global || target_repo.is_some() || global_repo.is_some() || with_worktrees || purge_saved;
    if !run_repo_uninstall {
        return uninstall_global();
    }

    let target_dir = resolve_target_dir(target_repo.or(global_repo))?;

    let common_dir = resolve_common_dir_for_uninstall(&target_dir)?;

    let rescued_in_this_run = if with_worktrees {
        remove_grove_linked_worktrees_before_config_lock(&common_dir)?
    } else {
        Vec::new()
    };

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);

    // Canonical lock ordering (§5.3): Rank 1 (`config`) -> Rank 5 (`saved`) -> Rank 6 (`slots`).
    let _config_lock = locks.acquire_config(None)?;
    let mut user_config = UserConfig::load_or_default(&home.config_path())?;

    let existing_nonce = read_grove_id(&common_dir)?;
    let removed_repo_id =
        find_repo_id_to_remove(&user_config, &common_dir, existing_nonce.as_deref())?;

    // Run fallible snapshot purge and active-quarantine checks BEFORE mutating slots,
    // enrollment, or local repo metadata so failures remain safely retryable.
    if let Some(ref rid) = removed_repo_id {
        if purge_saved {
            let _saved_lock = locks.acquire_saved(rid, None)?;
            purge_saved_snapshots(&home, rid, &rescued_in_this_run)?;
        }

        let remaining_quarantines = list_quarantine_records(&home, Some(rid))?;
        if !remaining_quarantines.is_empty() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing uninstall for `{rid}`: {} active quarantine record(s) remain (resolve with `grove restore --recover-quarantine`)",
                remaining_quarantines.len()
            )));
        }

        let _slots_lock = locks.acquire_slots(None)?;
        prune_repo_slots(&home, rid)?;
    }

    if let Some(ref rid) = removed_repo_id {
        user_config.repos.remove(rid);
        user_config.save_atomic(&home.config_path())?;
        prune_orphaned_worktree_locks(&home, &user_config);
    }

    // Delete `<common-dir>/grove/id` (and empty `grove/` dir if empty).
    let common_root = SafeRoot::open(&common_dir)?;
    if common_root.lstat(Path::new("grove/id"))?.is_some() {
        common_root.unlink_file_beneath(Path::new("grove/id"))?;
        let _ = fs::remove_dir(common_dir.join("grove"));
    }

    // Restore `post-checkout.grove-orig` ONLY if `# grove-managed-hook-v2` sentinel is present.
    let hook_res = restore_or_remove_post_checkout_hook(&common_dir)?;
    match hook_res {
        HookUninstallOutcome::RestoredOrig => {
            eprintln!("grove: restored original post-checkout hook from post-checkout.grove-orig");
        }
        HookUninstallOutcome::RemovedManaged => {
            eprintln!("grove: removed Grove-managed post-checkout hook");
        }
        HookUninstallOutcome::SkippedUserHook => {
            eprintln!(
                "grove: notice: post-checkout hook lacks `# grove-managed-hook-v2` sentinel; leaving user hook untouched"
            );
        }
        HookUninstallOutcome::NotPresent => {}
    }

    if let Some(ref rid) = removed_repo_id {
        eprintln!("grove: unenrolled repository `{rid}`");
    } else {
        eprintln!(
            "grove: cleaned up local Grove metadata at {}",
            common_dir.display()
        );
    }

    if global {
        uninstall_global()?;
    }

    Ok(())
}

fn uninstall_global() -> Result<(), GroveError> {
    let home_ro = GroveHome::resolve_readonly()?;
    let mut failed_skills = Vec::new();
    if let Some(home_dir) = home_dir() {
        let settings_path = home_dir.join(".claude/settings.json");
        if remove_claude_session_start(&settings_path)? {
            eprintln!(
                "grove: removed Claude Code SessionStart hook from {}",
                settings_path.display()
            );
        }
        let skills = remove_skill_files_for_home(&home_dir, &home_ro)?;
        for skill in skills.removed {
            eprintln!("grove: removed {}", skill.display());
        }
        failed_skills = skills.failed;
    }

    let launcher = home_ro.bin_dir().join("grove");
    match fs::symlink_metadata(&launcher) {
        Ok(_) => {
            if is_grove_launcher_script(&launcher) {
                fs::remove_file(&launcher)?;
                eprintln!("grove: removed launcher {}", launcher.display());
            } else {
                eprintln!(
                    "grove: notice: preserved {} because it is not a Grove-managed launcher script",
                    launcher.display()
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    if !failed_skills.is_empty() {
        let paths: Vec<String> = failed_skills
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        return Err(GroveError::Operational(format!(
            "could not remove Grove-managed SKILL.md at: {}",
            paths.join(", ")
        )));
    }

    Ok(())
}

fn resolve_common_dir_for_uninstall(target_dir: &Path) -> Result<PathBuf, GroveError> {
    if let Some(cd) = discover_common_dir_best_effort(target_dir) {
        return Ok(cd);
    }
    let git = GitRunner::new();
    discover_repo_pretrust(&git, target_dir)?
        .map(|(common_dir, _)| common_dir)
        .ok_or_else(|| {
            GroveError::Operational(format!(
                "not inside a Git repository: {}",
                target_dir.display()
            ))
        })
}

fn find_repo_id_to_remove(
    user_config: &UserConfig,
    common_dir: &Path,
    existing_nonce: Option<&str>,
) -> Result<Option<String>, GroveError> {
    if let Some(nonce) = existing_nonce {
        if let Some((repo_id, entry)) = find_enrollment_by_id(user_config, nonce) {
            let expected_canon = canonicalize_best_effort(&entry.canonical_common_dir);
            if expected_canon == common_dir {
                return Ok(Some(repo_id.to_string()));
            }
            // Guard against `cp -R` copies: if the original enrolled `canonical_common_dir`
            // still exists on disk and still carries the same `grove/id`, do NOT unenroll
            // the original repo or touch its slots/saved snapshots. Propagate read/stat errors
            // so an unreadable original `grove/id` is never misclassified as a moved repo.
            match fs::metadata(&expected_canon) {
                Ok(meta) if meta.is_dir() => {
                    if read_grove_id(&expected_canon)?.as_deref() == Some(nonce) {
                        return Ok(None);
                    }
                }
                Ok(_) => {}
                Err(err)
                    if err.kind() == io::ErrorKind::NotFound
                        || err.raw_os_error() == Some(libc::ENOTDIR) => {}
                Err(err) => return Err(err.into()),
            }
            // Original directory is gone (moved repo): safe to unenroll.
            return Ok(Some(repo_id.to_string()));
        }
    }

    Ok(user_config
        .repos
        .iter()
        .find(|(_, v)| canonicalize_best_effort(&v.canonical_common_dir) == common_dir)
        .map(|(k, _)| k.clone()))
}

fn prune_repo_slots(home: &GroveHome, repo_id: &str) -> Result<(), GroveError> {
    let slots_path = home.slots_path();
    let Some(mut state) = read_json_optional::<SlotsState>(&slots_path)? else {
        return Ok(());
    };
    let before = state.entries.len();
    state.entries.retain(|_, entry| entry.repo_id != repo_id);
    if state.entries.len() != before {
        write_json_atomic(&slots_path, &state, 0o600)?;
    }
    Ok(())
}

fn purge_saved_snapshots(
    home: &GroveHome,
    repo_id: &str,
    extra_protected_snapshots: &[String],
) -> Result<(), GroveError> {
    let repo_saved_dir = home.saved_dir().join(repo_id);
    let Some(repo_meta) = lstat_optional(&repo_saved_dir)? else {
        return Ok(());
    };
    if repo_meta.file_type().is_symlink() || !repo_meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "saved repository path is a symlink or non-directory: {}",
            repo_saved_dir.display()
        )));
    }

    // Protect any `snapshot_id` referenced by an active `$GROVE_HOME/quarantine/<repo-id>/` record (§6.6)
    // as well as rescue snapshots created during `--with-worktrees` in this same invocation.
    // Fail closed if any quarantine record cannot be read or parsed before deleting any saved snapshot.
    // Never use a blind `remove_dir_all` fast path so concurrent `.staging-...` directories are preserved.
    let quarantine_protected = collect_quarantine_referenced_snapshots(home, repo_id)?;
    let freshly_rescued: HashSet<&str> = extra_protected_snapshots
        .iter()
        .map(String::as_str)
        .collect();
    let mut protected = quarantine_protected.clone();
    protected.extend(extra_protected_snapshots.iter().cloned());

    for branch_entry in fs::read_dir(&repo_saved_dir)? {
        let branch_entry = branch_entry?;
        let branch_name_os = branch_entry.file_name();
        let Some(branch_name) = branch_name_os.to_str() else {
            continue;
        };
        if branch_name.starts_with(".staging-") {
            continue;
        }
        let branch_path = branch_entry.path();
        let branch_meta = fs::symlink_metadata(&branch_path)?;
        if branch_meta.file_type().is_symlink() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlink inside saved store: {}",
                branch_path.display()
            )));
        }
        if !branch_meta.is_dir() {
            continue;
        }

        let branch_root = SafeRoot::open(&branch_path)?;
        for snap_entry in fs::read_dir(&branch_path)? {
            let snap_entry = snap_entry?;
            let snap_name_os = snap_entry.file_name();
            let Some(snap_name) = snap_name_os.to_str() else {
                continue;
            };
            if snap_name.starts_with(".staging-") {
                continue;
            }
            let snap_path = snap_entry.path();
            let snap_meta = fs::symlink_metadata(&snap_path)?;
            if snap_meta.file_type().is_symlink() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlink inside saved store: {}",
                    snap_path.display()
                )));
            }
            if !snap_meta.is_dir() {
                continue;
            }

            let manifest_path = snap_path.join("manifest.json");
            let parsed_manifest = match lstat_optional(&manifest_path)? {
                Some(m) if !m.file_type().is_symlink() && m.is_file() => {
                    read_json::<SavedManifest>(&manifest_path).ok()
                }
                _ => None,
            };
            let manifest_sid = parsed_manifest.as_ref().map(|m| m.snapshot_id.as_str());
            if protected.contains(snap_name)
                || manifest_sid.is_some_and(|sid| protected.contains(sid))
            {
                let preserved_id = manifest_sid.unwrap_or(snap_name);
                let is_fresh_only = (freshly_rescued.contains(snap_name)
                    || manifest_sid.is_some_and(|sid| freshly_rescued.contains(sid)))
                    && !quarantine_protected.contains(preserved_id);
                if is_fresh_only {
                    eprintln!(
                        "grove: preserved rescue snapshot {preserved_id} created during this uninstall"
                    );
                } else {
                    eprintln!("grove: preserved quarantine-referenced snapshot {preserved_id}");
                }
                continue;
            }

            branch_root.remove_dir_all_beneath(Path::new(snap_name))?;
        }

        if fs::read_dir(&branch_path)
            .map(|mut rd| rd.next().is_none())
            .unwrap_or(false)
        {
            let _ = fs::remove_dir(&branch_path);
        }
    }

    if fs::read_dir(&repo_saved_dir)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
    {
        let _ = fs::remove_dir(&repo_saved_dir);
    }
    Ok(())
}

fn is_worktree_lock_filename(name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix("worktree-")
        .and_then(|s| s.strip_suffix(".lock"))
    else {
        return false;
    };
    if let Some(hex) = rest.strip_prefix("id-") {
        return hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let Some((dev_s, ino_s)) = rest.split_once('-') else {
        return false;
    };
    dev_s.parse::<u64>().is_ok() && ino_s.parse::<u64>().is_ok()
}

fn prune_orphaned_worktree_locks(home: &GroveHome, remaining_config: &UserConfig) {
    let git = GitRunner::new();
    let locks = LockManager::from_home(home);
    let mut live_lock_names: HashSet<String> = HashSet::new();
    for enrollment in remaining_config.repos.values() {
        let Ok(wts) = list_worktrees(&git, &enrollment.canonical_common_dir) else {
            // Skip pruning altogether if any remaining enrolled repository cannot be listed so
            // its live worktree locks are never treated as orphaned.
            return;
        };
        for wt in wts {
            if let Ok(meta) = fs::metadata(&wt.gitdir) {
                if let Some(name) = locks
                    .worktree_lock_path(meta.dev(), meta.ino())
                    .file_name()
                    .and_then(|n| n.to_str())
                {
                    live_lock_names.insert(name.to_string());
                }
            }
            let Ok(stable_path) = locks.worktree_lock_path_for_gitdir(&wt.gitdir) else {
                // Fail closed if any listed worktree's stable lock path cannot be resolved.
                return;
            };
            if let Some(name) = stable_path.file_name().and_then(|n| n.to_str()) {
                live_lock_names.insert(name.to_string());
            }
        }
    }

    let Ok(entries) = fs::read_dir(home.locks_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_worktree_lock_filename(name_str) || live_lock_names.contains(name_str) {
            continue;
        }
        let path = entry.path();
        if let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
        {
            if file.try_lock_exclusive().is_ok() {
                let same_inode = match (file.metadata(), fs::symlink_metadata(&path)) {
                    (Ok(fd_meta), Ok(path_meta)) => {
                        !path_meta.file_type().is_symlink()
                            && path_meta.is_file()
                            && fd_meta.dev() == path_meta.dev()
                            && fd_meta.ino() == path_meta.ino()
                    }
                    _ => false,
                };
                if same_inode {
                    let _ = fs::remove_file(&path);
                }
                let _ = file.unlock();
            }
        }
    }
}

fn collect_quarantine_referenced_snapshots(
    home: &GroveHome,
    repo_id: &str,
) -> Result<HashSet<String>, GroveError> {
    let mut protected = HashSet::new();
    let q_dir = home.quarantine_repo_dir(repo_id)?;
    match lstat_optional(&q_dir)? {
        None => return Ok(protected),
        Some(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GroveError::Operational(format!(
                    "refusing to purge saved snapshots: quarantine path is a symlink or not a directory {}",
                    q_dir.display()
                )));
            }
        }
    }
    let entries = fs::read_dir(&q_dir).map_err(|err| {
        GroveError::Operational(format!(
            "refusing to purge saved snapshots: cannot read quarantine directory {}: {err}",
            q_dir.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            GroveError::Operational(format!(
                "refusing to purge saved snapshots: error reading quarantine directory {}: {err}",
                q_dir.display()
            ))
        })?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|err| {
            GroveError::Operational(format!(
                "refusing to purge saved snapshots: cannot stat quarantine entry {}: {err}",
                p.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(GroveError::Operational(format!(
                "refusing to purge saved snapshots: symlink in quarantine directory {}",
                p.display()
            )));
        }
        if meta.is_dir() {
            // `<wt-hash>-admin/` directories live beside quarantine JSON records (§6.6).
            continue;
        }
        if !meta.is_file() {
            return Err(GroveError::Operational(format!(
                "refusing to purge saved snapshots: unexpected non-regular quarantine entry {}",
                p.display()
            )));
        }
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&p).map_err(|err| {
            GroveError::Operational(format!(
                "refusing to purge saved snapshots: unreadable quarantine record {}: {err}",
                p.display()
            ))
        })?;
        let val: serde_json::Value = serde_json::from_str(&text).map_err(|err| {
            GroveError::Operational(format!(
                "refusing to purge saved snapshots: malformed quarantine record {}: {err}",
                p.display()
            ))
        })?;
        if let Some(ver) = val.get("version") {
            if ver.as_u64() != Some(u64::from(crate::config::STATE_SCHEMA_VERSION)) {
                return Err(GroveError::Operational(format!(
                    "refusing to purge saved snapshots: quarantine record {} has unsupported version {ver}",
                    p.display()
                )));
            }
        }
        let record: crate::config::QuarantineRecord =
            serde_json::from_value(val).map_err(|err| {
                GroveError::Operational(format!(
                    "refusing to purge saved snapshots: quarantine record {} does not match the record schema: {err}",
                    p.display()
                ))
            })?;
        if record.version != crate::config::STATE_SCHEMA_VERSION {
            return Err(GroveError::Operational(format!(
                "refusing to purge saved snapshots: quarantine record {} has unsupported version {}",
                p.display(),
                record.version
            )));
        }
        match record.snapshot_id {
            None => {
                // `pre_rename` phase records legitimately have `snapshot_id: null` (§6.6).
            }
            Some(sid)
                if !sid.is_empty()
                    && sid != "."
                    && sid != ".."
                    && !sid.contains('/')
                    && !sid.contains('\\')
                    && !sid.contains('\0') =>
            {
                protected.insert(sid);
            }
            Some(_) => {
                return Err(GroveError::Operational(format!(
                    "refusing to purge saved snapshots: quarantine record {} has invalid snapshot_id",
                    p.display()
                )));
            }
        }
    }
    Ok(protected)
}

fn remove_grove_linked_worktrees_before_config_lock(
    common_dir: &Path,
) -> Result<Vec<String>, GroveError> {
    let git = GitRunner::new();
    let home_ro = GroveHome::resolve_readonly()?;
    let user_config = UserConfig::load_or_default(&home_ro.config_path())?;
    let existing_nonce = read_grove_id(common_dir)?;
    let matched_repo_id =
        find_repo_id_to_remove(&user_config, common_dir, existing_nonce.as_deref())?;
    let matched_enrollment = matched_repo_id
        .as_deref()
        .and_then(|rid| user_config.repos.get(rid));

    if let Some(ref rid) = matched_repo_id {
        let records = list_quarantine_records(&home_ro, Some(rid))?;
        let dead_records: Vec<_> = records
            .into_iter()
            .filter(|aq| {
                matches!(
                    aq.record.phase,
                    QuarantinePhase::PreRename | QuarantinePhase::Quarantined
                ) && !is_pid_start_alive(aq.record.pid, &aq.record.started_at_os)
            })
            .collect();
        if !dead_records.is_empty() {
            let home = GroveHome::ensure_initialized()?;
            let locks = LockManager::from_home(&home);
            for aq in dead_records {
                if try_locked_dead_quarantine_rollback(&home, &locks, &git, &aq, false)? {
                    eprintln!(
                        "grove: rolled back interrupted dead-PID quarantine for {}",
                        aq.record.original_path
                    );
                }
            }
        }
    }

    let worktrees = list_worktrees(&git, common_dir)?;

    let env_source = resolved_env_source(
        &worktrees,
        matched_enrollment.and_then(|e| e.env_source.as_deref()),
    );
    let bare_primaries = match resolve_baseline(
        &git,
        common_dir,
        matched_enrollment.and_then(|e| e.default_branch.as_deref()),
    ) {
        Ok(baseline) => bare_primary_worktrees(
            &worktrees,
            &baseline,
            matched_enrollment.and_then(|e| e.env_source.as_deref()),
        ),
        Err(_) => Vec::new(),
    };

    let grove_linked: Vec<WorktreeInfo> = worktrees
        .iter()
        .filter(|wt| {
            !wt.is_bare
                && !is_protected_worktree(wt, &worktrees, env_source.as_deref(), &bare_primaries)
                && has_grove_origin_marker(&wt.gitdir)
        })
        .cloned()
        .collect();

    if grove_linked.is_empty() {
        return Ok(Vec::new());
    }

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);
    let mut rescued_snapshots = Vec::new();

    for (idx, wt) in grove_linked.iter().enumerate() {
        let rm_opts = RmOptions {
            target: wt.path.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        };
        match run_rm(&home, &locks, &git, common_dir, &rm_opts) {
            Ok(outcome) => {
                if let Some(sid) = outcome.snapshot_id {
                    eprintln!(
                        "grove: removed worktree {} (rescued snapshot {sid})",
                        wt.path.display()
                    );
                    rescued_snapshots.push(sid);
                } else {
                    eprintln!("grove: removed worktree {}", wt.path.display());
                }
            }
            Err(err) => {
                let remaining: Vec<String> = grove_linked[idx..]
                    .iter()
                    .map(|w| w.path.display().to_string())
                    .collect();
                let msg = format!(
                    "failed to remove Grove worktree {}: {err}; remaining Grove worktree(s): {}",
                    wt.path.display(),
                    remaining.join(", ")
                );
                return Err(match err {
                    GroveError::SafetyRefusal(_) => GroveError::SafetyRefusal(msg),
                    GroveError::TrustRefusal(_) => GroveError::TrustRefusal(msg),
                    GroveError::Usage(_) => GroveError::Usage(msg),
                    _ => GroveError::Operational(msg),
                });
            }
        }
    }

    Ok(rescued_snapshots)
}
