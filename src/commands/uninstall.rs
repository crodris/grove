use crate::classifier::{has_grove_origin_marker, is_protected_worktree};
use crate::config::{read_json_optional, write_json_atomic, GroveHome, SlotsState, UserConfig};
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
use crate::quarantine::lstat_optional;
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
    if global {
        uninstall_global()?;
        if target_repo.is_none() && global_repo.is_none() {
            return Ok(());
        }
    }

    let target_dir = resolve_target_dir(target_repo.or(global_repo))?;

    let common_dir = resolve_common_dir_for_uninstall(&target_dir)?;

    if with_worktrees {
        remove_grove_linked_worktrees_before_config_lock(&common_dir)?;
    }

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);

    // Canonical lock ordering (§5.3): Rank 1 (`config`) -> Rank 5 (`saved`) -> Rank 6 (`slots`).
    let _config_lock = locks.acquire_config(None)?;
    let mut user_config = UserConfig::load_or_default(&home.config_path())?;

    let existing_nonce = read_grove_id(&common_dir)?;
    let removed_repo_id =
        find_repo_id_to_remove(&user_config, &common_dir, existing_nonce.as_deref())?;

    // Run fallible snapshot purge and slot pruning BEFORE mutating enrollment or local
    // repo metadata so a failed `--purge-saved` or slot prune remains retryable.
    if let Some(ref rid) = removed_repo_id {
        if purge_saved {
            let _saved_lock = locks.acquire_saved(rid, None)?;
            purge_saved_snapshots(&home, rid)?;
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

    Ok(())
}

fn uninstall_global() -> Result<(), GroveError> {
    let home_ro = GroveHome::resolve_readonly()?;
    if let Some(home_dir) = home_dir() {
        let settings_path = home_dir.join(".claude/settings.json");
        if remove_claude_session_start(&settings_path)? {
            eprintln!(
                "grove: removed Claude Code SessionStart hook from {}",
                settings_path.display()
            );
        }
        let removed_skills = remove_skill_files_for_home(&home_dir, &home_ro)?;
        for skill in removed_skills {
            eprintln!("grove: removed {}", skill.display());
        }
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

fn purge_saved_snapshots(home: &GroveHome, repo_id: &str) -> Result<(), GroveError> {
    let repo_saved_dir = home.saved_dir().join(repo_id);
    if fs::symlink_metadata(&repo_saved_dir).is_err() {
        return Ok(());
    }

    // Protect any `snapshot_id` referenced by an active `$GROVE_HOME/quarantine/<repo-id>/` record (§6.6).
    // Fail closed if any quarantine record cannot be read or parsed before deleting any saved snapshot.
    let protected = collect_quarantine_referenced_snapshots(home, repo_id)?;
    if protected.is_empty() {
        let saved_root = SafeRoot::open(&home.saved_dir())?;
        saved_root.remove_dir_all_beneath(Path::new(repo_id))?;
        return Ok(());
    }

    let repo_root = SafeRoot::open(&repo_saved_dir)?;
    if let Ok(branch_dirs) = fs::read_dir(&repo_saved_dir) {
        for branch_entry in branch_dirs.flatten() {
            let branch_name = branch_entry.file_name();
            let branch_path = branch_entry.path();
            if !branch_path.is_dir() {
                continue;
            }
            if let Ok(snaps) = fs::read_dir(&branch_path) {
                for snap in snaps.flatten() {
                    let snap_name = snap.file_name();
                    let snap_id = snap_name.to_string_lossy();
                    if protected.contains(snap_id.as_ref()) {
                        eprintln!("grove: preserved quarantine-referenced snapshot {snap_id}");
                        continue;
                    }
                    let rel = Path::new(&branch_name).join(&snap_name);
                    if snap.path().is_dir() {
                        repo_root.remove_dir_all_beneath(&rel)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn prune_orphaned_worktree_locks(home: &GroveHome, remaining_config: &UserConfig) {
    let git = GitRunner::new();
    let mut live_ids: HashSet<(u64, u64)> = HashSet::new();
    for enrollment in remaining_config.repos.values() {
        if let Ok(wts) = list_worktrees(&git, &enrollment.canonical_common_dir) {
            for wt in wts {
                if let Ok(meta) = fs::metadata(&wt.gitdir) {
                    live_ids.insert((meta.dev(), meta.ino()));
                }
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
        let Some(rest) = name_str
            .strip_prefix("worktree-")
            .and_then(|s| s.strip_suffix(".lock"))
        else {
            continue;
        };
        let Some((dev_s, ino_s)) = rest.split_once('-') else {
            continue;
        };
        let (Ok(dev), Ok(ino)) = (dev_s.parse::<u64>(), ino_s.parse::<u64>()) else {
            continue;
        };
        if live_ids.contains(&(dev, ino)) {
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
                let _ = fs::remove_file(&path);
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
        match val.get("snapshot_id") {
            Some(serde_json::Value::Null) => {
                // `pre_rename` phase records legitimately have `snapshot_id: null` (§6.6).
            }
            Some(serde_json::Value::String(sid))
                if !sid.is_empty()
                    && sid != "."
                    && sid != ".."
                    && !sid.contains('/')
                    && !sid.contains('\\')
                    && !sid.contains('\0') =>
            {
                protected.insert(sid.clone());
            }
            _ => {
                return Err(GroveError::Operational(format!(
                    "refusing to purge saved snapshots: quarantine record {} has invalid snapshot_id",
                    p.display()
                )));
            }
        }
    }
    Ok(protected)
}

fn remove_grove_linked_worktrees_before_config_lock(common_dir: &Path) -> Result<(), GroveError> {
    let git = GitRunner::new();
    let worktrees = list_worktrees(&git, common_dir)?;
    let home_ro = GroveHome::resolve_readonly()?;
    let user_config = UserConfig::load_or_default(&home_ro.config_path())?;
    let existing_nonce = read_grove_id(common_dir)?;
    let matched_enrollment =
        find_repo_id_to_remove(&user_config, common_dir, existing_nonce.as_deref())?
            .and_then(|rid| user_config.repos.get(&rid));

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
        return Ok(());
    }

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);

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

    Ok(())
}
