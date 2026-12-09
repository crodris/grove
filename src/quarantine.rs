use crate::config::{
    read_json, write_json_atomic, GroveHome, QuarantineMode, QuarantinePhase, QuarantineRecord,
    STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::git::{canonicalize_best_effort, resolve_head_oid_pretrust, GitMode, GitRunner};
use crate::locks::LockManager;
use crate::proc_scan::{
    current_process_start_id, is_pid_start_alive, scan_open_processes_under, ProcScanResult,
};
use crate::safe_fs::{SafeFileType, SafeRoot};
use crate::{is_access_or_rofs, sha256_hex};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Filename inside `admin_backup_dir` holding the backend-aware `git reflog show` dump.
pub const REFLOG_DUMP_FILENAME: &str = "grove-reflog-HEAD.dump";

/// Filename inside `admin_backup_dir` holding the backend-aware `refs/worktree/*` dump.
pub const WORKTREE_REFS_DUMP_FILENAME: &str = "grove-worktree-refs.dump";

const MAX_LOCK_FILE_BYTES: u64 = 4096;
const MAX_ADMIN_FILE_BYTES: u64 = 256 * 1024 * 1024;
const GROVE_QUARANTINE_LOCK_PREFIX: &str = "grove-quarantine ";

static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Loaded quarantine record paired with its `$GROVE_HOME/quarantine/<repo-id>/<wt-hash>.json` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveQuarantine {
    pub record_path: PathBuf,
    pub record: QuarantineRecord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenameOutcome {
    Renamed,
    AlreadyExists,
}

/// Computes the deterministic 16-hex-character SHA-256 prefix of canonical `gitdir` (§4.1, §5.2).
pub fn worktree_quarantine_hash(gitdir: &Path) -> String {
    let canonical = canonicalize_best_effort(gitdir);
    let hex = sha256_hex(canonical.as_os_str().as_bytes());
    hex[..16].to_string()
}

/// Enters atomic quarantine for `wt_path` / `gitdir` (§6.6 Steps 2–3).
///
/// Caller **MUST** hold the rank-2 worktree lock (`worktree-id-<hash>.lock`) for `gitdir`.
///
/// Sequence:
/// 1. Populates and `fsync`s `admin_backup_dir` (`HEAD`, `index`, `commondir`, `gitdir`,
///    `sharedindex.*`, `refs/worktree/*`, `logs/HEAD`, `reftable/*`, Grove markers, and
///    backend-aware `git reflog show` + `refs/worktree` dumps) **before** writing `pre_rename`,
///    locking `<gitdir>`, or renaming `<wt_path>`.
/// 2. Writes & `fsync`s the `pre_rename` [`QuarantineRecord`].
/// 3. Runs `git worktree lock --reason "grove-quarantine <pid>"` unless already locked.
/// 4. Stops `git fsmonitor--daemon` (best effort).
/// 5. Atomically renames `<wt_path>` to `<parent>/.grove-quarantine-<pid>-<6hex>` via
///    no-replace rename (`renameatx_np(RENAME_EXCL)` on macOS, `renameat2(RENAME_NOREPLACE)`
///    on Linux, refusing with [`GroveError::SafetyRefusal`] if atomic no-replace is unavailable),
///    rolling back cleanly with exit `3` on error.
/// 6. Advances & `fsync`s the record to `quarantined`.
/// 7. Re-checks `<gitdir>` existence (reconstructing & re-locking if externally pruned).
/// 8. Re-runs same-UID `proc_scan` against `<quarantine-dir>` unless `force_ignore_open_fds`,
///    rolling back atomically with exit `3` (`SafetyRefusal`) on any active FD/process hit
///    or same-UID `EPERM`.
pub fn enter_quarantine(
    home: &GroveHome,
    git: &GitRunner,
    repo_id: &str,
    wt_path: &Path,
    gitdir: &Path,
    mode: QuarantineMode,
    force_ignore_open_fds: bool,
) -> Result<ActiveQuarantine, GroveError> {
    let wt_lmeta = fs::symlink_metadata(wt_path).map_err(|err| {
        if is_access_or_rofs(&err) {
            GroveError::SafetyRefusal(format!(
                "cannot inspect worktree path {}: {err}",
                wt_path.display()
            ))
        } else {
            GroveError::Io(err)
        }
    })?;
    if wt_lmeta.file_type().is_symlink() || !wt_lmeta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to quarantine non-directory or symlinked worktree path: {}",
            wt_path.display()
        )));
    }
    let canon_wt_path = fs::canonicalize(wt_path)?;
    let wt_parent = canon_wt_path.parent().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "cannot quarantine root directory without parent: {}",
            canon_wt_path.display()
        ))
    })?;

    let gd_lmeta = fs::symlink_metadata(gitdir).map_err(|err| {
        if is_access_or_rofs(&err) {
            GroveError::SafetyRefusal(format!(
                "cannot inspect worktree gitdir {}: {err}",
                gitdir.display()
            ))
        } else {
            GroveError::Io(err)
        }
    })?;
    if gd_lmeta.file_type().is_symlink() || !gd_lmeta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked or non-directory worktree gitdir: {}",
            gitdir.display()
        )));
    }
    let canon_gitdir = fs::canonicalize(gitdir)?;

    let orig_str = path_to_utf8_string(&canon_wt_path, "worktree path")?;
    let gitdir_str = path_to_utf8_string(&canon_gitdir, "worktree gitdir")?;

    let wt_hash = worktree_quarantine_hash(&canon_gitdir);
    let q_root = home.quarantine_dir();
    ensure_private_dir(&q_root)?;
    let q_repo_dir = home.quarantine_repo_dir(repo_id)?;
    ensure_private_dir(&q_repo_dir)?;

    let record_path = home.quarantine_record_path(repo_id, &wt_hash)?;
    match fs::symlink_metadata(&record_path) {
        Ok(_) => {
            return Err(GroveError::SafetyRefusal(format!(
                "worktree already has an active quarantine record at {}; resolve with `grove restore --recover-quarantine`",
                record_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let admin_backup_dir = home.quarantine_admin_backup_dir(repo_id, &wt_hash)?;
    match fs::symlink_metadata(&admin_backup_dir) {
        Ok(_) => {
            return Err(GroveError::SafetyRefusal(format!(
                "orphaned quarantine admin backup directory already exists at {}; inspect and recover before proceeding",
                admin_backup_dir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let admin_backup_str = path_to_utf8_string(&admin_backup_dir, "admin backup directory")?;

    let gitdir_root = SafeRoot::open(&canon_gitdir)?;
    let was_already_locked = match gitdir_root.lstat_kind(Path::new("locked"))? {
        Some((_, SafeFileType::Regular)) => true,
        Some((_, other)) => {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular lock entry at {}/locked ({other:?})",
                canon_gitdir.display()
            )));
        }
        None => false,
    };

    // Step 1: Populate & fsync complete `admin_backup_dir` BEFORE `pre_rename`, locking, or rename.
    if let Err(err) = snapshot_admin_backup_dir(git, &canon_gitdir, &admin_backup_dir) {
        let _ = remove_dir_if_exists(&admin_backup_dir);
        return Err(err);
    }

    let pid = std::process::id();
    let started_at_os = match current_process_start_id() {
        Ok(id) => id,
        Err(err) => {
            let _ = remove_dir_if_exists(&admin_backup_dir);
            return Err(err);
        }
    };

    let quarantine_path = match allocate_quarantine_path(wt_parent, pid) {
        Ok(p) => p,
        Err(err) => {
            let _ = remove_dir_if_exists(&admin_backup_dir);
            return Err(err);
        }
    };
    let quarantine_str = match path_to_utf8_string(&quarantine_path, "quarantine path") {
        Ok(s) => s,
        Err(err) => {
            let _ = remove_dir_if_exists(&admin_backup_dir);
            return Err(err);
        }
    };

    let mut record = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.to_string(),
        original_path: orig_str,
        quarantine_path: quarantine_str,
        gitdir: gitdir_str,
        admin_backup_dir: admin_backup_str,
        was_already_locked,
        mode,
        phase: QuarantinePhase::PreRename,
        snapshot_id: None,
        pid,
        started_at_os,
    };

    // Step 2: Write & fsync `pre_rename` record while holding Rank 7 `quarantine-prune.lock`
    // so concurrent stale-slot pruning (`slots.lock` -> `quarantine-prune.lock`) cannot
    // observe a missing worktree backlink between record checks and its live check.
    {
        let prune_gate = LockManager::from_home(home);
        let _prune_lock = match prune_gate.acquire_quarantine_prune(None) {
            Ok(lock) => lock,
            Err(err) => {
                let _ = remove_dir_if_exists(&admin_backup_dir);
                return Err(err);
            }
        };
        if let Err(err) = write_json_atomic(&record_path, &record, 0o600) {
            let _ = unlink_if_exists(&record_path);
            let _ = remove_dir_if_exists(&admin_backup_dir);
            return Err(err);
        }
    }

    // Step 3: Lock worktree unless already locked (handling external prune race right before lock).
    if !was_already_locked {
        if let Err(lock_err) = git_worktree_lock(git, &canon_gitdir, &canon_wt_path, pid) {
            match lstat_optional(&canon_gitdir) {
                Ok(None) => {
                    if let Err(rec_err) = reconstruct_gitdir_from_admin_backup(&record) {
                        return Err(GroveError::Operational(format!(
                            "failed to reconstruct externally pruned gitdir {} from backup {} (quarantine record retained at {}): {rec_err}",
                            canon_gitdir.display(),
                            admin_backup_dir.display(),
                            record_path.display()
                        )));
                    }
                    if let Err(retry_err) =
                        git_worktree_lock(git, &canon_gitdir, &canon_wt_path, pid)
                    {
                        let _ = unlink_if_exists(&record_path);
                        let _ = remove_dir_if_exists(&admin_backup_dir);
                        return Err(retry_err);
                    }
                }
                Ok(Some(_)) => {
                    let _ = unlink_if_exists(&record_path);
                    let _ = remove_dir_if_exists(&admin_backup_dir);
                    return Err(lock_err);
                }
                Err(lstat_err) => {
                    let _ = unlink_if_exists(&record_path);
                    let _ = remove_dir_if_exists(&admin_backup_dir);
                    return Err(lstat_err);
                }
            }
        }
    }

    // Step 4: Stop `git fsmonitor--daemon` (best effort).
    stop_fsmonitor_best_effort(git, &canon_gitdir, &canon_wt_path);

    // Step 5: Atomic same-FS no-replace rename `<wt_path>` -> `<quarantine_path>`.
    let mut final_quarantine_path = quarantine_path;
    let mut renamed = false;
    let mut last_rename_err: Option<GroveError> = None;

    for attempt in 0..64 {
        if attempt > 0 {
            final_quarantine_path = match allocate_quarantine_path(wt_parent, pid) {
                Ok(p) => p,
                Err(err) => {
                    last_rename_err = Some(err);
                    break;
                }
            };
            record.quarantine_path =
                match path_to_utf8_string(&final_quarantine_path, "quarantine path") {
                    Ok(s) => s,
                    Err(err) => {
                        last_rename_err = Some(err);
                        break;
                    }
                };
            if let Err(err) = write_json_atomic(&record_path, &record, 0o600) {
                last_rename_err = Some(err);
                break;
            }
        }

        match rename_dir_noreplace(&canon_wt_path, &final_quarantine_path) {
            Ok(RenameOutcome::Renamed) => {
                renamed = true;
                break;
            }
            Ok(RenameOutcome::AlreadyExists) => {
                continue;
            }
            Err(err) => {
                last_rename_err = Some(err);
                break;
            }
        }
    }

    if !renamed {
        if !was_already_locked {
            let _ = unlock_gitdir_if_present(git, &canon_gitdir, &canon_wt_path, Some(pid));
        }
        let _ = unlink_if_exists(&record_path);
        let _ = remove_dir_if_exists(&admin_backup_dir);
        let reason = match last_rename_err {
            Some(err) => format!(
                "failed to quarantine worktree {} to {}: {err}",
                canon_wt_path.display(),
                final_quarantine_path.display()
            ),
            None => format!(
                "failed to allocate unused quarantine directory for {}",
                canon_wt_path.display()
            ),
        };
        return Err(GroveError::SafetyRefusal(reason));
    }

    // Step 6: Advance & fsync record to `quarantined`.
    record.phase = QuarantinePhase::Quarantined;
    if let Err(err) = write_json_atomic(&record_path, &record, 0o600) {
        let aq = ActiveQuarantine {
            record_path,
            record,
        };
        let _ = rollback_quarantine(git, &aq);
        return Err(err);
    }

    let aq = ActiveQuarantine {
        record_path,
        record,
    };

    // Step 7: Re-check `<gitdir>` existence; reconstruct + re-lock if pruned during rename window.
    match fs::symlink_metadata(&canon_gitdir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => {
            let _ = rollback_quarantine(git, &aq);
            return Err(GroveError::SafetyRefusal(format!(
                "worktree gitdir became a symlink or non-directory during quarantine: {}",
                canon_gitdir.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Err(rec_err) = reconstruct_gitdir_from_admin_backup(&aq.record) {
                let _ = rollback_quarantine(git, &aq);
                return Err(rec_err);
            }
            if !was_already_locked {
                if let Err(lock_err) = git_worktree_lock(git, &canon_gitdir, &canon_wt_path, pid) {
                    let _ = rollback_quarantine(git, &aq);
                    return Err(lock_err);
                }
            }
        }
        Err(err) => {
            let _ = rollback_quarantine(git, &aq);
            return Err(err.into());
        }
    }

    // Step 8: Re-run same-UID `proc_scan` against `<quarantine-dir>` unless `--force`.
    if !force_ignore_open_fds {
        match scan_open_processes_under(&final_quarantine_path) {
            ProcScanResult::Clear => {}
            ProcScanResult::Busy(hits) => {
                let hit_summary = hits
                    .iter()
                    .take(5)
                    .map(|h| format!("pid={} ({}: {})", h.pid, h.reason, h.path.display()))
                    .collect::<Vec<_>>()
                    .join(", ");
                return match rollback_quarantine(git, &aq) {
                    Ok(()) => Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine: process holds open reference inside {}: {hit_summary}",
                        canon_wt_path.display()
                    ))),
                    Err(rb_err) => Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine: process holds open reference inside {} ({hit_summary}), and rollback failed ({rb_err}); record retained at {}",
                        canon_wt_path.display(),
                        aq.record_path.display()
                    ))),
                };
            }
            ProcScanResult::SameUidPermissionDenied(msg) => {
                return match rollback_quarantine(git, &aq) {
                    Ok(()) => Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine: cannot verify absence of open FDs under {} ({msg})",
                        canon_wt_path.display()
                    ))),
                    Err(rb_err) => Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine: cannot verify absence of open FDs under {} ({msg}), and rollback failed ({rb_err}); record retained at {}",
                        canon_wt_path.display(),
                        aq.record_path.display()
                    ))),
                };
            }
        }
    }

    Ok(aq)
}

/// Advances a quarantine record's phase and `snapshot_id`, persisting via atomic write + `fsync`.
pub fn advance_quarantine_phase(
    aq: &mut ActiveQuarantine,
    phase: QuarantinePhase,
    snapshot_id: Option<String>,
) -> Result<(), GroveError> {
    if aq.record.phase == QuarantinePhase::Deleting && phase != QuarantinePhase::Deleting {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot transition quarantine record {} out of deleting phase into {phase:?}",
            aq.record_path.display()
        )));
    }
    if let Some(ref sid) = snapshot_id {
        if sid.is_empty()
            || sid == "."
            || sid == ".."
            || sid.contains('/')
            || sid.contains('\\')
            || sid.contains('\0')
        {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid quarantine snapshot_id `{sid}`"
            )));
        }
    }

    let mut candidate = aq.record.clone();
    candidate.phase = phase;
    candidate.snapshot_id = snapshot_id;
    write_json_atomic(&aq.record_path, &candidate, 0o600)?;
    aq.record = candidate;
    Ok(())
}

/// Reconstructs `<gitdir>` from `record.admin_backup_dir` if externally pruned (e.g. Git 2.38+
/// `git worktree prune` racing `git worktree lock`), preserving `HEAD`, `index`, `commondir`,
/// `gitdir`, `sharedindex.*`, `refs/worktree/*`, `logs/HEAD`, `reftable/*`, and Grove markers.
pub fn reconstruct_gitdir_from_admin_backup(record: &QuarantineRecord) -> Result<(), GroveError> {
    let backup_dir = Path::new(&record.admin_backup_dir);
    let backup_lmeta = fs::symlink_metadata(backup_dir).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "cannot inspect quarantine admin backup {}: {err}",
            backup_dir.display()
        ))
    })?;
    if backup_lmeta.file_type().is_symlink() || !backup_lmeta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "quarantine admin backup is a symlink or not a directory: {}",
            backup_dir.display()
        )));
    }

    let backup_root = SafeRoot::open(backup_dir)?;
    for required in ["HEAD", "commondir", "gitdir"] {
        if !matches!(
            backup_root.lstat_kind(Path::new(required))?,
            Some((_, SafeFileType::Regular))
        ) {
            return Err(GroveError::SafetyRefusal(format!(
                "incomplete quarantine admin backup at {}: missing regular file {required}",
                backup_dir.display()
            )));
        }
    }

    let gitdir = Path::new(&record.gitdir);
    let gitdir_parent = gitdir.parent().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir without parent: {}",
            gitdir.display()
        ))
    })?;

    match fs::symlink_metadata(gitdir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "cannot reconstruct over symlink or non-directory gitdir: {}",
                    gitdir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(gitdir_parent)?;
            match DirBuilder::new().mode(0o755).create(gitdir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            fsync_dir_path_best_effort(gitdir_parent);
        }
        Err(err) => return Err(err.into()),
    }

    let dst_root = SafeRoot::open(gitdir)?;
    let entries = backup_root.walk_subtree_with_kind(Path::new("."), |_, _| Ok(false))?;

    for (entry, file_type) in entries {
        if file_type == SafeFileType::Dir {
            continue;
        }
        if file_type != SafeFileType::Regular {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular entry in admin backup at {}/{}",
                backup_dir.display(),
                entry.rel_path.display()
            )));
        }
        if is_backup_metadata_dump(&entry.rel_path) {
            continue;
        }

        // Preserve any already-existing file inside `<gitdir>` (e.g. Grove's own `locked`).
        if dst_root.lstat_kind(&entry.rel_path)?.is_some() {
            continue;
        }

        let bytes = backup_root.read_capped(&entry.rel_path, MAX_ADMIN_FILE_BYTES)?;
        let is_grove_state = entry
            .rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("grove-"));
        let (mode, is_secret) = if is_grove_state {
            (0o600, true)
        } else {
            (0o644, false)
        };
        dst_root.write_atomic_replace(&entry.rel_path, &bytes, mode, is_secret)?;
    }

    fsync_dir_path_best_effort(gitdir);
    fsync_dir_path_best_effort(gitdir_parent);
    Ok(())
}

/// Rolls back an active quarantine in `pre_rename`, `quarantined`, or `rescued` phase (§6.6).
///
/// Always refuses `phase == Deleting` with [`GroveError::SafetyRefusal`] (exit `3`).
/// Reconstructs `<gitdir>` from `admin_backup_dir` before renaming `<quarantine_path>` back,
/// uses atomic no-replace rename (retaining record & backup on `EEXIST`), unlocks `<gitdir>`
/// only if `!record.was_already_locked` and `<gitdir>/locked` exists, then deletes the backup
/// directory and quarantine record.
pub fn rollback_quarantine(git: &GitRunner, aq: &ActiveQuarantine) -> Result<(), GroveError> {
    if aq.record.phase == QuarantinePhase::Deleting {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing rollback for quarantine {} in deleting phase (run `grove restore --recover-quarantine --finish` instead)",
            aq.record_path.display()
        )));
    }

    let orig = Path::new(&aq.record.original_path);
    let quar = Path::new(&aq.record.quarantine_path);
    let gitdir = Path::new(&aq.record.gitdir);

    let orig_meta = lstat_optional(orig)?;
    let quar_meta = lstat_optional(quar)?;

    match (quar_meta, orig_meta) {
        (Some(_), Some(_)) => {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing quarantine rollback: original path {} already exists while quarantined directory {} is still present; resolve manually and retain record at {}",
                orig.display(),
                quar.display(),
                aq.record_path.display()
            )));
        }
        (None, None) => {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing quarantine rollback: neither original path {} nor quarantined directory {} exists on disk; retaining record at {} and admin backup at {}",
                orig.display(),
                quar.display(),
                aq.record_path.display(),
                aq.record.admin_backup_dir
            )));
        }
        (Some(q_meta), None) => {
            if q_meta.file_type().is_symlink() || !q_meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing quarantine rollback: quarantined path {} is a symlink or not a directory",
                    quar.display()
                )));
            }
            // Reconstruct `<gitdir>` BEFORE renaming `<quarantine_path>` back!
            reconstruct_gitdir_from_admin_backup(&aq.record)?;

            match rename_dir_noreplace(quar, orig) {
                Ok(RenameOutcome::Renamed) => {}
                Ok(RenameOutcome::AlreadyExists) => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing quarantine rollback: original path {} was created concurrently; retaining quarantine at {}, record at {}, and admin backup at {}",
                        orig.display(),
                        quar.display(),
                        aq.record_path.display(),
                        aq.record.admin_backup_dir
                    )));
                }
                Err(err) => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "failed to restore quarantined directory {} to {}: {err}; retaining record at {} and admin backup at {}",
                        quar.display(),
                        orig.display(),
                        aq.record_path.display(),
                        aq.record.admin_backup_dir
                    )));
                }
            }

            if let Err(err) = validate_gitdir_intact_for_worktree(gitdir, orig) {
                return Err(GroveError::SafetyRefusal(format!(
                    "quarantine rollback restored worktree at {}, but Git registration {} is invalid ({err}); retaining record at {} and admin backup at {}",
                    orig.display(),
                    gitdir.display(),
                    aq.record_path.display(),
                    aq.record.admin_backup_dir
                )));
            }
        }
        (None, Some(o_meta)) => {
            if o_meta.file_type().is_symlink() || !o_meta.is_dir() {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing quarantine rollback: original path {} is a symlink or not a directory",
                    orig.display()
                )));
            }
            if !is_gitdir_intact_for_worktree(gitdir, orig)? {
                reconstruct_gitdir_from_admin_backup(&aq.record)?;
                if let Err(err) = validate_gitdir_intact_for_worktree(gitdir, orig) {
                    return Err(GroveError::SafetyRefusal(format!(
                        "quarantine rollback could not repair Git registration {} ({err}); retaining record at {} and admin backup at {}",
                        gitdir.display(),
                        aq.record_path.display(),
                        aq.record.admin_backup_dir
                    )));
                }
            }
        }
    }

    if !aq.record.was_already_locked {
        unlock_gitdir_if_present(git, gitdir, orig, None)?;
    }

    finalize_quarantine_cleanup(aq)
}

/// Deletes `aq.record.admin_backup_dir` and `aq.record_path` safely via [`SafeRoot`] after
/// worktree deletion or rollback has completed (§6.6 Step 5).
pub fn finalize_quarantine_cleanup(aq: &ActiveQuarantine) -> Result<(), GroveError> {
    let backup_dir = Path::new(&aq.record.admin_backup_dir);
    if let Some(backup_meta) = lstat_optional(backup_dir)? {
        if backup_meta.file_type().is_symlink() || !backup_meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing cleanup of symlinked or non-directory admin backup {}",
                backup_dir.display()
            )));
        }
        remove_dir_if_exists(backup_dir)?;
    }
    unlink_if_exists(&aq.record_path)?;
    Ok(())
}

/// Lists all quarantine records under `$GROVE_HOME/quarantine/` (or for a single `repo_id`).
///
/// Fails closed if the quarantine directory or any JSON record is symlinked, unreadable, or
/// malformed so callers never miss an active quarantine or `snapshot_id`.
pub fn list_quarantine_records(
    home: &GroveHome,
    repo_id: Option<&str>,
) -> Result<Vec<ActiveQuarantine>, GroveError> {
    let mut records = Vec::new();

    let repo_dirs: Vec<PathBuf> = match repo_id {
        Some(id) => {
            let dir = home.quarantine_repo_dir(id)?;
            match lstat_optional(&dir)? {
                None => return Ok(Vec::new()),
                Some(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(GroveError::SafetyRefusal(format!(
                            "quarantine repo path is a symlink or not a directory: {}",
                            dir.display()
                        )));
                    }
                    vec![dir]
                }
            }
        }
        None => {
            let q_root = home.quarantine_dir();
            match lstat_optional(&q_root)? {
                None => return Ok(Vec::new()),
                Some(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(GroveError::SafetyRefusal(format!(
                            "quarantine root is a symlink or not a directory: {}",
                            q_root.display()
                        )));
                    }
                }
            }
            let mut dirs = Vec::new();
            for entry_res in fs::read_dir(&q_root)? {
                let entry = entry_res?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p)?;
                if meta.file_type().is_symlink() {
                    return Err(GroveError::SafetyRefusal(format!(
                        "symlink in quarantine root: {}",
                        p.display()
                    )));
                }
                if !meta.is_dir() {
                    if meta.is_file() && p.extension() != Some(OsStr::new("json")) {
                        continue;
                    }
                    return Err(GroveError::SafetyRefusal(format!(
                        "unexpected non-directory entry in quarantine root: {}",
                        p.display()
                    )));
                }
                dirs.push(p);
            }
            dirs
        }
    };

    for repo_dir in repo_dirs {
        for entry_res in fs::read_dir(&repo_dir)? {
            let entry = entry_res?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)?;
            if meta.file_type().is_symlink() {
                return Err(GroveError::SafetyRefusal(format!(
                    "symlink in quarantine directory: {}",
                    p.display()
                )));
            }
            if meta.is_dir() {
                // `<wt-hash>-admin/` directories live beside quarantine JSON records.
                continue;
            }
            if !meta.is_file() {
                return Err(GroveError::SafetyRefusal(format!(
                    "unexpected non-regular entry in quarantine directory: {}",
                    p.display()
                )));
            }
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let record: QuarantineRecord = read_json(&p)?;
            records.push(ActiveQuarantine {
                record_path: p,
                record,
            });
        }
    }

    records.sort_by(|a, b| a.record_path.cmp(&b.record_path));
    Ok(records)
}

/// Returns the set of all non-null `snapshot_id`s referenced by quarantine records under
/// `$GROVE_HOME/quarantine/` (failing closed on unreadable/corrupt records).
pub fn quarantine_referenced_snapshots(
    home: &GroveHome,
    repo_id: Option<&str>,
) -> Result<HashSet<String>, GroveError> {
    let records = list_quarantine_records(home, repo_id)?;
    let mut snapshots = HashSet::new();
    for aq in records {
        if let Some(sid) = aq.record.snapshot_id {
            if sid.is_empty()
                || sid == "."
                || sid == ".."
                || sid.contains('/')
                || sid.contains('\\')
                || sid.contains('\0')
            {
                return Err(GroveError::Operational(format!(
                    "quarantine record {} has invalid snapshot_id `{sid}`",
                    aq.record_path.display()
                )));
            }
            snapshots.insert(sid);
        }
    }
    Ok(snapshots)
}

/// Checks for a dead-PID `pre_rename` or `quarantined` quarantine record matching `gitdir`
/// under `repo_id` and rolls it back cleanly (§6.2, §6.6).
///
/// Caller **MUST** hold `worktree.lock` for `gitdir`.
///
/// Returns `Ok(true)` if a dead-PID `pre_rename`/`quarantined` record was rolled back, or
/// `Ok(false)` if no matching record existed, the record is in `rescued`/`deleting` phase,
/// or the owning PID is still alive.
pub fn auto_rollback_dead_quarantines_for_gitdir(
    home: &GroveHome,
    git: &GitRunner,
    repo_id: &str,
    gitdir: &Path,
) -> Result<bool, GroveError> {
    let wt_hash = worktree_quarantine_hash(gitdir);
    let expected_path = home.quarantine_record_path(repo_id, &wt_hash)?;

    let target_aq = match lstat_optional(&expected_path)? {
        Some(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(GroveError::SafetyRefusal(format!(
                    "quarantine record path is a symlink or non-regular file: {}",
                    expected_path.display()
                )));
            }
            Some(ActiveQuarantine {
                record: read_json(&expected_path)?,
                record_path: expected_path,
            })
        }
        None => {
            let canon_target = canonicalize_best_effort(gitdir);
            list_quarantine_records(home, Some(repo_id))?
                .into_iter()
                .find(|aq| canonicalize_best_effort(Path::new(&aq.record.gitdir)) == canon_target)
        }
    };

    let Some(aq) = target_aq else {
        return Ok(false);
    };

    if !matches!(
        aq.record.phase,
        QuarantinePhase::PreRename | QuarantinePhase::Quarantined
    ) {
        return Ok(false);
    }

    if is_pid_start_alive(aq.record.pid, &aq.record.started_at_os) {
        return Ok(false);
    }

    rollback_quarantine(git, &aq)?;
    Ok(true)
}

/// Safely rolls back an interrupted dead-PID `pre_rename` or `quarantined` record under
/// Rank 2 `worktree.lock`, reconstructing `<gitdir>` from `admin_backup_dir` first when
/// `<gitdir>` was externally pruned (§5.3, §6.6).
///
/// Re-reads the on-disk record before reconstructing and again under `worktree.lock` via
/// [`auto_rollback_dead_quarantines_for_gitdir`], returning `Ok(false)` cleanly if the
/// record vanished, transitioned out of `PreRename`/`Quarantined` (e.g. `Deleting`), or
/// belongs to a live PID.
pub fn try_locked_dead_quarantine_rollback(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    aq: &ActiveQuarantine,
    non_blocking: bool,
) -> Result<bool, GroveError> {
    try_locked_dead_quarantine_rollback_with_deadline(home, locks, git, aq, non_blocking, None)
}

/// Variant of [`try_locked_dead_quarantine_rollback`] that bounds blocking `worktree.lock`
/// acquisition by `lock_deadline` (useful for hook budgets).
pub fn try_locked_dead_quarantine_rollback_with_deadline(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    aq: &ActiveQuarantine,
    non_blocking: bool,
    lock_deadline: Option<Instant>,
) -> Result<bool, GroveError> {
    let Some(rec_meta) = lstat_optional(&aq.record_path)? else {
        return Ok(false);
    };
    if rec_meta.file_type().is_symlink() || !rec_meta.is_file() {
        return Err(GroveError::SafetyRefusal(format!(
            "quarantine record path is a symlink or non-regular file: {}",
            aq.record_path.display()
        )));
    }
    let fresh: QuarantineRecord = read_json(&aq.record_path)?;
    if !matches!(
        fresh.phase,
        QuarantinePhase::PreRename | QuarantinePhase::Quarantined
    ) {
        return Ok(false);
    }
    if is_pid_start_alive(fresh.pid, &fresh.started_at_os) {
        return Ok(false);
    }

    let gd = PathBuf::from(&fresh.gitdir);
    if let Some(gd_meta) = lstat_optional(&gd)? {
        if gd_meta.file_type().is_symlink() || !gd_meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "worktree gitdir is a symlink or non-directory: {}",
                gd.display()
            )));
        }
    }

    let lock_res = if non_blocking {
        locks.try_acquire_worktree_path(&gd)
    } else {
        locks.acquire_worktree_path(&gd, lock_deadline).map(Some)
    };
    let _wt_lock = match lock_res? {
        Some(lock) => lock,
        None => return Ok(false),
    };

    auto_rollback_dead_quarantines_for_gitdir(home, git, &fresh.repo_id, &gd)
}

/// Returns `true` if `<gitdir>/locked` is a regular file whose trimmed content matches
/// `"grove-quarantine <pid>"` (and if `expected_pid` is `Some(p)`, `<pid> == p`).
///
/// Used by `grove sync` Guard 6 to exempt Grove's own active quarantine lock (§6.6).
pub fn is_grove_quarantine_lock(gitdir: &Path, expected_pid: Option<u32>) -> bool {
    let Ok(root) = SafeRoot::open(gitdir) else {
        return false;
    };
    let Ok(bytes) = root.read_capped(Path::new("locked"), MAX_LOCK_FILE_BYTES) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    parse_grove_quarantine_lock_content(text, expected_pid)
}

fn parse_grove_quarantine_lock_content(text: &str, expected_pid: Option<u32>) -> bool {
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix(GROVE_QUARANTINE_LOCK_PREFIX) else {
        return false;
    };
    let Ok(pid) = rest.trim().parse::<u32>() else {
        return false;
    };
    if pid == 0 {
        return false;
    }
    match expected_pid {
        Some(expected) => pid == expected,
        None => true,
    }
}

/// Verifies before quarantine that `root` (and every descendant directory beneath it) is
/// deletable by the current effective UID via `rename` + [`SafeRoot::remove_dir_all_beneath`]
/// without touching filesystem state (§6.6).
///
/// Fails closed with [`GroveError::SafetyRefusal`] (exit `3`) for:
/// - Symlinked or non-directory `root`, or mount-boundary crossings inside `root`
/// - Read-only parent directory (`W_OK | X_OK` denied for current `euid`)
/// - Read-only filesystem (`ST_RDONLY` / `EROFS`)
/// - Unreadable or unsearchable subdirectories (`0000`, `0111`, `0444`, etc.)
/// - Directories owned by another UID that cannot be written/unlinked by current `euid`
///   (such as root-owned Docker output directories)
///
/// Permits `0555` directories owned by current `euid` because [`SafeRoot::remove_dir_all_beneath`]
/// explicitly handles `0555` caches via `fchmod(dir_fd, 0o700)`.
pub fn verify_dir_deletable(root: &Path) -> Result<(), GroveError> {
    let root_meta = fs::symlink_metadata(root).map_err(|err| {
        if is_access_or_rofs(&err) {
            GroveError::SafetyRefusal(format!(
                "directory {} is not accessible for deletion: {err}",
                root.display()
            ))
        } else {
            GroveError::Io(err)
        }
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-directory or symlinked root path: {}",
            root.display()
        )));
    }

    let parent = root.parent().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "cannot delete root directory without parent: {}",
            root.display()
        ))
    })?;
    let parent_fd = open_dir_fd(parent).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "parent directory {} of {} is not accessible: {err}",
            parent.display(),
            root.display()
        ))
    })?;
    check_effective_wx_fd(parent_fd.as_raw_fd()).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "parent directory {} of {} is not writable/searchable: {err}",
            parent.display(),
            root.display()
        ))
    })?;

    let root_fd = open_dir_fd_leaf_nofollow(root)?;
    if is_fd_readonly_fs(root_fd.as_raw_fd())? {
        return Err(GroveError::SafetyRefusal(format!(
            "directory {} resides on a read-only filesystem",
            root.display()
        )));
    }

    let euid = unsafe { libc::geteuid() };
    let root_st = fstat_fd(root_fd.as_raw_fd())?;
    verify_dir_stat_deletable(root, root, root_fd.as_raw_fd(), &root_st, euid)?;

    let safe_root = SafeRoot::open(root).map_err(|err| map_walk_err(root, err))?;
    let entries = safe_root
        .walk_subtree_with_kind(Path::new("."), |_, _| Ok(false))
        .map_err(|err| map_walk_err(root, err))?;

    for (entry, file_type) in entries {
        if file_type != SafeFileType::Dir {
            continue;
        }
        let dir_fd = open_dir_fd_beneath(root_fd.as_raw_fd(), &entry.rel_path, root)?;
        let st = fstat_fd(dir_fd.as_raw_fd())?;
        if stat_dev_u64(&st) != stat_dev_u64(&root_st) {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing mount boundary crossing at {}",
                root.join(&entry.rel_path).display()
            )));
        }
        verify_dir_stat_deletable(
            root,
            &root.join(&entry.rel_path),
            dir_fd.as_raw_fd(),
            &st,
            euid,
        )?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Admin backup & gitdir helpers
// ---------------------------------------------------------------------------

fn snapshot_admin_backup_dir(
    git: &GitRunner,
    gitdir: &Path,
    admin_backup_dir: &Path,
) -> Result<(), GroveError> {
    let backup_parent = admin_backup_dir.parent().ok_or_else(|| {
        GroveError::Operational(format!(
            "admin backup dir has no parent: {}",
            admin_backup_dir.display()
        ))
    })?;
    DirBuilder::new().mode(0o700).create(admin_backup_dir)?;

    let gitdir_root = SafeRoot::open(gitdir)?;
    let backup_root = SafeRoot::open(admin_backup_dir)?;

    let entries = gitdir_root.walk_subtree_with_kind(Path::new("."), |rel, file_type| {
        Ok(!should_backup_gitdir_entry(rel, file_type))
    })?;

    for (entry, file_type) in entries {
        if file_type == SafeFileType::Dir {
            continue;
        }
        if file_type != SafeFileType::Regular {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular gitdir entry at {}/{}",
                gitdir.display(),
                entry.rel_path.display()
            )));
        }
        let bytes = gitdir_root.read_capped(&entry.rel_path, MAX_ADMIN_FILE_BYTES)?;
        backup_root.write_atomic_replace(&entry.rel_path, &bytes, 0o600, true)?;
    }

    for required in ["HEAD", "commondir", "gitdir"] {
        if backup_root.lstat_kind(Path::new(required))?.is_none() {
            return Err(GroveError::SafetyRefusal(format!(
                "missing required gitdir file {required} in {}",
                gitdir.display()
            )));
        }
    }

    // Backend-aware `git reflog show` dump (covers both `files` and `reftable` backends).
    let reflog_bytes = dump_head_reflog(git, gitdir)?;
    backup_root.write_atomic_replace(
        Path::new(REFLOG_DUMP_FILENAME),
        &reflog_bytes,
        0o600,
        true,
    )?;

    // Backend-aware `refs/worktree/*` dump (covers `reftable` as well as `files`).
    let wt_refs_bytes = dump_worktree_refs(git, gitdir)?;
    if !wt_refs_bytes.is_empty() {
        backup_root.write_atomic_replace(
            Path::new(WORKTREE_REFS_DUMP_FILENAME),
            &wt_refs_bytes,
            0o600,
            true,
        )?;
    }

    fsync_dir_path_best_effort(admin_backup_dir);
    fsync_dir_path_best_effort(backup_parent);
    Ok(())
}

fn should_backup_gitdir_entry(rel: &Path, file_type: SafeFileType) -> bool {
    let mut comps = rel.components();
    let Some(first) = comps.next() else {
        return false;
    };
    let first_os = first.as_os_str();
    let rest_empty = comps.next().is_none();

    if first_os == OsStr::new("refs") {
        if rest_empty {
            return file_type == SafeFileType::Dir;
        }
        return rel == Path::new("refs/worktree") || rel.starts_with("refs/worktree");
    }
    if first_os == OsStr::new("logs") {
        if rest_empty {
            return file_type == SafeFileType::Dir;
        }
        return rel == Path::new("logs/HEAD");
    }
    if first_os == OsStr::new("reftable") {
        return true;
    }

    if !rest_empty {
        return false;
    }
    let Some(name) = first_os.to_str() else {
        return false;
    };
    matches!(
        name,
        "HEAD"
            | "index"
            | "commondir"
            | "gitdir"
            | "locked"
            | "grove-origin"
            | "grove-start.json"
            | "grove-hydrated.json"
            | "grove-local-sums.json"
            | "grove-trusted.json"
            | "grove-port-targets.json"
            | "grove-port-patch-recovery.json"
    ) || name.starts_with("sharedindex.")
}

fn is_backup_metadata_dump(rel: &Path) -> bool {
    rel == Path::new(REFLOG_DUMP_FILENAME) || rel == Path::new(WORKTREE_REFS_DUMP_FILENAME)
}

fn dump_head_reflog(git: &GitRunner, gitdir: &Path) -> Result<Vec<u8>, GroveError> {
    // On an unborn branch, `git reflog show HEAD` exits non-zero because HEAD has no commits yet.
    if resolve_head_oid_pretrust(git, gitdir)?.is_none() {
        return Ok(Vec::new());
    }
    let out = git.run(
        GitMode::ReadOnly,
        Path::new("/"),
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
    if out.status.success() {
        Ok(out.stdout)
    } else {
        let stderr = out.stderr_lossy();
        if stderr.contains("does not have any commits yet")
            || stderr.contains("bad default revision")
        {
            Ok(Vec::new())
        } else {
            Err(GroveError::Operational(format!(
                "failed to dump HEAD reflog for {}: {}",
                gitdir.display(),
                stderr.trim()
            )))
        }
    }
}

fn dump_worktree_refs(git: &GitRunner, gitdir: &Path) -> Result<Vec<u8>, GroveError> {
    let out = git.run_checked(
        GitMode::ReadOnly,
        Path::new("/"),
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("for-each-ref"),
            OsStr::new("--format=%(objectname)%00%(refname)"),
            OsStr::new("--"),
            OsStr::new("refs/worktree"),
        ],
    )?;
    Ok(out.stdout)
}

fn git_worktree_lock(
    git: &GitRunner,
    gitdir: &Path,
    wt_path: &Path,
    pid: u32,
) -> Result<(), GroveError> {
    let reason = format!("{GROVE_QUARANTINE_LOCK_PREFIX}{pid}");
    git.run_checked(
        GitMode::Mutating,
        Path::new("/"),
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("worktree"),
            OsStr::new("lock"),
            OsStr::new("--reason"),
            OsStr::new(&reason),
            OsStr::new("--"),
            wt_path.as_os_str(),
        ],
    )?;
    Ok(())
}

fn validate_gitdir_intact_for_worktree(
    gitdir: &Path,
    worktree_path: &Path,
) -> Result<(), GroveError> {
    let Some(gd_meta) = lstat_optional(gitdir)? else {
        return Err(GroveError::SafetyRefusal(format!(
            "worktree gitdir {} is missing",
            gitdir.display()
        )));
    };
    if gd_meta.file_type().is_symlink() || !gd_meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing quarantine rollback: worktree gitdir {} is a symlink or not a directory",
            gitdir.display()
        )));
    }
    let gd_root = SafeRoot::open(gitdir)?;
    for required in ["HEAD", "commondir", "gitdir"] {
        match gd_root.lstat_kind(Path::new(required))? {
            Some((_, SafeFileType::Regular)) => {}
            None => {
                return Err(GroveError::SafetyRefusal(format!(
                    "invalid worktree gitdir {}: missing required file {required}",
                    gitdir.display()
                )));
            }
            Some((_, other)) => {
                return Err(GroveError::SafetyRefusal(format!(
                    "invalid worktree gitdir {}: non-regular file {required} ({other:?})",
                    gitdir.display()
                )));
            }
        }
    }
    let head_bytes = gd_root.read_capped(Path::new("HEAD"), MAX_LOCK_FILE_BYTES)?;
    if crate::trim_line_endings(&head_bytes).is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: empty HEAD file",
            gitdir.display()
        )));
    }
    let commondir_bytes = gd_root.read_capped(Path::new("commondir"), MAX_LOCK_FILE_BYTES)?;
    let commondir_trimmed = crate::trim_line_endings(&commondir_bytes);
    let commondir_str = std::str::from_utf8(commondir_trimmed).map_err(|_| {
        GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: non-UTF-8 commondir file",
            gitdir.display()
        ))
    })?;
    if commondir_str.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: empty commondir file",
            gitdir.display()
        )));
    }
    if commondir_str.contains('\0') || commondir_str.contains('\n') || commondir_str.contains('\r')
    {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: malformed commondir file",
            gitdir.display()
        )));
    }
    let commondir_target = Path::new(commondir_str);
    let resolved_commondir = if commondir_target.is_absolute() {
        commondir_target.to_path_buf()
    } else {
        gitdir.join(commondir_target)
    };
    let canon_commondir = fs::canonicalize(&resolved_commondir).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: invalid commondir target {} ({err})",
            gitdir.display(),
            resolved_commondir.display()
        ))
    })?;
    if !canon_commondir.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: commondir target {} is not a directory",
            gitdir.display(),
            canon_commondir.display()
        )));
    }
    let common_root = SafeRoot::open(&canon_commondir).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: commondir target {} is unreadable ({err})",
            gitdir.display(),
            canon_commondir.display()
        ))
    })?;
    let common_head_ok = matches!(
        common_root
            .lstat_kind(Path::new("HEAD"))
            .map_err(|err| GroveError::SafetyRefusal(format!(
                "invalid worktree gitdir {}: failed to inspect commondir {} HEAD ({err})",
                gitdir.display(),
                canon_commondir.display()
            )))?,
        Some((_, SafeFileType::Regular))
    );
    let common_objects_path = canon_commondir.join("objects");
    let common_objects_ok = match fs::metadata(&common_objects_path) {
        Ok(meta) => meta.is_dir(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid worktree gitdir {}: failed to inspect commondir {} objects ({err})",
                gitdir.display(),
                canon_commondir.display()
            )));
        }
    };
    if !common_head_ok || !common_objects_ok {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: commondir target {} is not a valid Git common directory",
            gitdir.display(),
            canon_commondir.display()
        )));
    }
    let canon_gitdir = fs::canonicalize(gitdir).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: cannot canonicalize for commondir verification ({err})",
            gitdir.display()
        ))
    })?;
    if let Some(worktrees_dir) = canon_gitdir.parent() {
        if worktrees_dir.file_name() == Some(OsStr::new("worktrees")) {
            if let Some(expected_common) = worktrees_dir.parent() {
                let canon_expected_common = fs::canonicalize(expected_common).map_err(|err| {
                    GroveError::SafetyRefusal(format!(
                        "invalid worktree gitdir {}: cannot canonicalize expected commondir {} ({err})",
                        gitdir.display(),
                        expected_common.display()
                    ))
                })?;
                if canon_commondir != canon_expected_common {
                    return Err(GroveError::SafetyRefusal(format!(
                        "invalid worktree gitdir {}: commondir mismatch (expected {}, got {})",
                        gitdir.display(),
                        canon_expected_common.display(),
                        canon_commondir.display()
                    )));
                }
            }
        }
    }
    let raw_backlink = gd_root.read_capped(Path::new("gitdir"), MAX_LOCK_FILE_BYTES)?;
    let trimmed = crate::trim_line_endings(&raw_backlink);
    if trimmed.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: empty gitdir backlink file",
            gitdir.display()
        )));
    }
    let target = Path::new(OsStr::from_bytes(trimmed));
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        gitdir.join(target)
    };
    let Some(resolved_meta) = lstat_optional(&resolved)? else {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: missing gitdir backlink target {}",
            gitdir.display(),
            resolved.display()
        )));
    };
    if resolved_meta.file_type().is_symlink() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: gitdir backlink target {} is a symlink",
            gitdir.display(),
            resolved.display()
        )));
    }
    let expected = canonicalize_best_effort(&worktree_path.join(".git"));
    let actual = canonicalize_best_effort(&resolved);
    if actual != expected {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid worktree gitdir {}: gitdir backlink mismatch (expected {}, got {})",
            gitdir.display(),
            expected.display(),
            actual.display()
        )));
    }
    Ok(())
}

fn is_gitdir_intact_for_worktree(gitdir: &Path, worktree_path: &Path) -> Result<bool, GroveError> {
    if let Some(gd_meta) = lstat_optional(gitdir)? {
        if gd_meta.file_type().is_symlink() || !gd_meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing quarantine rollback: worktree gitdir {} is a symlink or not a directory",
                gitdir.display()
            )));
        }
    }
    Ok(validate_gitdir_intact_for_worktree(gitdir, worktree_path).is_ok())
}

fn unlock_gitdir_if_present(
    git: &GitRunner,
    gitdir: &Path,
    wt_path: &Path,
    expected_pid: Option<u32>,
) -> Result<(), GroveError> {
    let Ok(gd_root) = SafeRoot::open(gitdir) else {
        return Ok(());
    };
    let lock_rel = Path::new("locked");
    match gd_root.lstat_kind(lock_rel)? {
        None => return Ok(()),
        Some((entry, SafeFileType::Regular)) => {
            if entry.size > MAX_LOCK_FILE_BYTES {
                return Ok(());
            }
            let bytes = gd_root.read_capped(lock_rel, MAX_LOCK_FILE_BYTES)?;
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return Ok(());
            };
            if !parse_grove_quarantine_lock_content(text, expected_pid) {
                return Ok(());
            }
        }
        Some((_, other)) => {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular lock entry at {}/locked ({other:?})",
                gitdir.display()
            )));
        }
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

fn stop_fsmonitor_best_effort(git: &GitRunner, gitdir: &Path, wt_path: &Path) {
    let _ = git.run(
        GitMode::Mutating,
        Path::new("/"),
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt_path.as_os_str(),
            OsStr::new("fsmonitor--daemon"),
            OsStr::new("stop"),
        ],
    );
}

// ---------------------------------------------------------------------------
// Atomic no-replace directory rename (macOS & Linux)
// ---------------------------------------------------------------------------

pub(crate) fn rename_dir_noreplace(
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<RenameOutcome, GroveError> {
    let (src_parent, src_leaf) = split_parent_and_leaf(src_dir)?;
    let (dst_parent, dst_leaf) = split_parent_and_leaf(dst_dir)?;

    let src_parent_fd = open_dir_fd(src_parent)?;
    let dst_parent_fd = open_dir_fd(dst_parent)?;
    let src_leaf_cstr = os_str_to_cstr(src_leaf)?;
    let dst_leaf_cstr = os_str_to_cstr(dst_leaf)?;

    let src_st = lstat_at(src_parent_fd.as_raw_fd(), &src_leaf_cstr)?;
    let src_kind = src_st.st_mode & libc::S_IFMT;
    if src_kind == libc::S_IFLNK {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked source directory {}",
            src_dir.display()
        )));
    }
    if src_kind != libc::S_IFDIR {
        return Err(GroveError::SafetyRefusal(format!(
            "expected directory at {}",
            src_dir.display()
        )));
    }

    let outcome = rename_dir_noreplace_at(
        src_parent_fd.as_raw_fd(),
        &src_leaf_cstr,
        dst_parent_fd.as_raw_fd(),
        &dst_leaf_cstr,
        src_dir,
        dst_dir,
    )?;

    if outcome == RenameOutcome::Renamed {
        fsync_dir_fd_best_effort(src_parent_fd.as_raw_fd());
        if dst_parent != src_parent {
            fsync_dir_fd_best_effort(dst_parent_fd.as_raw_fd());
        }
    }
    Ok(outcome)
}

fn is_unsupported_noreplace_errno(errno: i32) -> bool {
    errno == libc::ENOSYS
        || errno == libc::EINVAL
        || errno == libc::ENOTSUP
        || errno == libc::EOPNOTSUPP
}

fn classify_noreplace_rename_errno(
    err: io::Error,
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<RenameOutcome, GroveError> {
    match err.raw_os_error() {
        Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => Ok(RenameOutcome::AlreadyExists),
        Some(errno) if is_unsupported_noreplace_errno(errno) => {
            Err(GroveError::SafetyRefusal(format!(
                "filesystem or kernel does not support atomic no-replace directory rename ({} -> {}): {err}",
                src_dir.display(),
                dst_dir.display()
            )))
        }
        _ => Err(err.into()),
    }
}

fn rename_dir_noreplace_at(
    src_parent_fd: RawFd,
    src_leaf: &CStr,
    dst_parent_fd: RawFd,
    dst_leaf: &CStr,
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<RenameOutcome, GroveError> {
    #[cfg(target_os = "macos")]
    {
        let rc = retry_eintr(|| unsafe {
            libc::renameatx_np(
                src_parent_fd,
                src_leaf.as_ptr(),
                dst_parent_fd,
                dst_leaf.as_ptr(),
                libc::RENAME_EXCL,
            )
        });
        if rc == 0 {
            return Ok(RenameOutcome::Renamed);
        }
        classify_noreplace_rename_errno(io::Error::last_os_error(), src_dir, dst_dir)
    }

    #[cfg(target_os = "linux")]
    {
        let rc = retry_syscall_eintr(|| unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                src_parent_fd,
                src_leaf.as_ptr(),
                dst_parent_fd,
                dst_leaf.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        });
        if rc == 0 {
            return Ok(RenameOutcome::Renamed);
        }
        classify_noreplace_rename_errno(io::Error::last_os_error(), src_dir, dst_dir)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (src_parent_fd, src_leaf, dst_parent_fd, dst_leaf);
        Err(GroveError::SafetyRefusal(format!(
            "filesystem or kernel does not support atomic no-replace directory rename ({} -> {}): unsupported platform",
            src_dir.display(),
            dst_dir.display()
        )))
    }
}

// ---------------------------------------------------------------------------
// Filesystem, permission, and path helpers
// ---------------------------------------------------------------------------

fn allocate_quarantine_path(wt_parent: &Path, pid: u32) -> Result<PathBuf, GroveError> {
    for _ in 0..64 {
        let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
        let suffix = (seq.wrapping_mul(0x9e37_79b9) ^ u64::from(pid)) & 0xff_ffff;
        let name = format!(".grove-quarantine-{pid}-{suffix:06x}");
        let cand = wt_parent.join(name);
        if lstat_optional(&cand)?.is_none() {
            return Ok(cand);
        }
    }
    Err(GroveError::Operational(format!(
        "failed to allocate unused quarantine directory under {}",
        wt_parent.display()
    )))
}

fn path_to_utf8_string(path: &Path, label: &str) -> Result<String, GroveError> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| GroveError::SafetyRefusal(format!("non-UTF-8 {label}: {}", path.display())))
}

pub(crate) fn ensure_private_dir(path: &Path) -> Result<(), GroveError> {
    let my_uid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(path) {
        Ok(lmeta) => verify_private_dir_meta(path, &lmeta, my_uid),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
            }
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        fsync_dir_path_best_effort(parent);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
            let lmeta = fs::symlink_metadata(path)?;
            verify_private_dir_meta(path, &lmeta, my_uid)
        }
        Err(err) => Err(err.into()),
    }
}

fn verify_private_dir_meta(
    path: &Path,
    lmeta: &fs::Metadata,
    expected_uid: u32,
) -> Result<(), GroveError> {
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "quarantine directory path is a symlink or not a directory: {}",
            path.display()
        )));
    }
    if lmeta.uid() != expected_uid {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing quarantine directory owned by uid {} (expected {}): {}",
            lmeta.uid(),
            expected_uid,
            path.display()
        )));
    }
    let mode = lmeta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing quarantine directory with group/world permissions {mode:04o} (must be 0700): {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn remove_dir_if_exists(dir: &Path) -> Result<(), GroveError> {
    if lstat_optional(dir)?.is_none() {
        return Ok(());
    }
    let (parent, leaf) = split_parent_and_leaf(dir)?;
    let root = SafeRoot::open(parent)?;
    root.remove_dir_all_beneath(Path::new(leaf))?;
    Ok(())
}

fn unlink_if_exists(path: &Path) -> Result<(), GroveError> {
    if lstat_optional(path)?.is_none() {
        return Ok(());
    }
    let (parent, leaf) = split_parent_and_leaf(path)?;
    let root = SafeRoot::open(parent)?;
    root.unlink_file_beneath(Path::new(leaf))?;
    Ok(())
}

pub(crate) fn lstat_optional(path: &Path) -> Result<Option<fs::Metadata>, GroveError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) if is_access_or_rofs(&err) => Err(GroveError::SafetyRefusal(format!(
            "cannot inspect {}: {err}",
            path.display()
        ))),
        Err(err) => Err(err.into()),
    }
}

fn split_parent_and_leaf(path: &Path) -> Result<(&Path, &OsStr), GroveError> {
    let leaf = path.file_name().ok_or_else(|| {
        GroveError::SafetyRefusal(format!("path has no leaf component: {}", path.display()))
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, leaf))
}

fn os_str_to_cstr(s: &OsStr) -> Result<CString, GroveError> {
    CString::new(s.as_bytes())
        .map_err(|_| GroveError::SafetyRefusal("path contains NUL byte".into()))
}

fn retry_eintr<F>(mut op: F) -> libc::c_int
where
    F: FnMut() -> libc::c_int,
{
    loop {
        let rc = op();
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

#[cfg(target_os = "linux")]
fn retry_syscall_eintr<F>(mut op: F) -> libc::c_long
where
    F: FnMut() -> libc::c_long,
{
    loop {
        let rc = op();
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

fn open_dir_fd(path: &Path) -> Result<OwnedFd, GroveError> {
    open_dir_fd_with_flags(path, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
}

fn open_dir_fd_leaf_nofollow(path: &Path) -> Result<OwnedFd, GroveError> {
    open_dir_fd_with_flags(
        path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
}

fn open_dir_fd_with_flags(path: &Path, flags: libc::c_int) -> Result<OwnedFd, GroveError> {
    let c_path = os_str_to_cstr(path.as_os_str())?;
    let raw_fd = retry_eintr(|| unsafe { libc::open(c_path.as_ptr(), flags) });
    if raw_fd < 0 {
        let err = io::Error::last_os_error();
        if is_access_or_rofs(&err) || err.raw_os_error() == Some(libc::ELOOP) {
            return Err(GroveError::SafetyRefusal(format!(
                "cannot open directory {}: {err}",
                path.display()
            )));
        }
        return Err(err.into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn open_dir_fd_beneath(
    root_fd: RawFd,
    rel_dir: &Path,
    root_display: &Path,
) -> Result<OwnedFd, GroveError> {
    #[cfg(target_os = "macos")]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "macos"))]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let mut cur = dup_cloexec(root_fd)?;
    for comp in rel_dir.components() {
        let std::path::Component::Normal(part) = comp else {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid relative directory component at {}",
                root_display.join(rel_dir).display()
            )));
        };
        let c_part = os_str_to_cstr(part)?;
        let raw_fd =
            retry_eintr(|| unsafe { libc::openat(cur.as_raw_fd(), c_part.as_ptr(), flags) });
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            if is_access_or_rofs(&err) || err.raw_os_error() == Some(libc::ELOOP) {
                return Err(GroveError::SafetyRefusal(format!(
                    "cannot traverse directory {}: {err}",
                    root_display.join(rel_dir).display()
                )));
            }
            return Err(err.into());
        }
        cur = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    }
    Ok(cur)
}

fn dup_cloexec(fd: RawFd) -> Result<OwnedFd, GroveError> {
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
}

fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe { libc::fstat(fd, &mut st) });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn lstat_at(dir_fd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe {
        libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
    });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn check_effective_wx_fd(dir_fd: RawFd) -> io::Result<()> {
    let rc = retry_eintr(|| unsafe {
        libc::faccessat(
            dir_fd,
            c".".as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        )
    });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[allow(clippy::unnecessary_cast)]
fn is_fd_readonly_fs(fd: RawFd) -> io::Result<bool> {
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe { libc::fstatvfs(fd, &mut vfs) });
    if rc < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::ENOTSUP)) {
            return Ok(false);
        }
        return Err(err);
    }
    Ok((vfs.f_flag as u64) & (libc::ST_RDONLY as u64) != 0)
}

fn verify_dir_stat_deletable(
    root: &Path,
    dir_path: &Path,
    dir_fd: RawFd,
    st: &libc::stat,
    euid: libc::uid_t,
) -> Result<(), GroveError> {
    if euid == 0 {
        return Ok(());
    }
    let uid = st.st_uid;
    if uid == euid {
        if (st.st_mode & 0o500) != 0o500 {
            return Err(GroveError::SafetyRefusal(format!(
                "directory {} has mode {:04o} without owner read/execute permissions (beneath {})",
                dir_path.display(),
                stat_mode_u32(st) & 0o7777,
                root.display()
            )));
        }
        return Ok(());
    }

    if (st.st_mode & libc::S_ISVTX) != 0 {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing sticky directory {} owned by uid {} (expected {})",
            dir_path.display(),
            uid,
            euid
        )));
    }
    if check_effective_wx_fd(dir_fd).is_err() {
        return Err(GroveError::SafetyRefusal(format!(
            "directory {} is owned by uid {} (expected {}) and is not writable/deletable",
            dir_path.display(),
            uid,
            euid
        )));
    }
    Ok(())
}

fn map_walk_err(root: &Path, err: GroveError) -> GroveError {
    match err {
        GroveError::Io(io_err) if is_access_or_rofs(&io_err) => GroveError::SafetyRefusal(format!(
            "directory {} contains unreadable/unwritable entry: {io_err}",
            root.display()
        )),
        other => other,
    }
}

#[allow(clippy::unnecessary_cast)]
fn stat_mode_u32(st: &libc::stat) -> u32 {
    st.st_mode as u32
}

#[allow(clippy::unnecessary_cast)]
fn stat_dev_u64(st: &libc::stat) -> u64 {
    st.st_dev as u64
}

fn fsync_dir_fd_best_effort(fd: RawFd) {
    let _ = retry_eintr(|| unsafe { libc::fsync(fd) });
}

fn fsync_dir_path_best_effort(path: &Path) {
    if let Ok(fd) = open_dir_fd(path) {
        fsync_dir_fd_best_effort(fd.as_raw_fd());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify_noreplace_rename_errno, parse_grove_quarantine_lock_content, rename_dir_noreplace,
        RenameOutcome,
    };
    use crate::exit::GroveError;
    use std::fs;
    use std::io;
    use std::path::Path;
    use tempfile::TempDir;

    #[test]
    fn parses_grove_quarantine_lock_reason_strictly() {
        assert!(parse_grove_quarantine_lock_content(
            "grove-quarantine 1234\n",
            None
        ));
        assert!(parse_grove_quarantine_lock_content(
            "grove-quarantine 1234\r\n",
            Some(1234)
        ));
        assert!(!parse_grove_quarantine_lock_content(
            "grove-quarantine 1234\n",
            Some(5678)
        ));
        assert!(!parse_grove_quarantine_lock_content(
            "grove-quarantine 0\n",
            None
        ));
        assert!(!parse_grove_quarantine_lock_content(
            "grove-quarantine abc\n",
            None
        ));
        assert!(!parse_grove_quarantine_lock_content(
            "user maintenance\n",
            None
        ));
        assert!(!parse_grove_quarantine_lock_content("", None));
    }

    #[test]
    fn classify_noreplace_rename_errno_maps_unsupported_and_existing_errnos() {
        let from = Path::new("/tmp/quarantine-src");
        let to = Path::new("/tmp/quarantine-dst");

        for existing_errno in [libc::EEXIST, libc::ENOTEMPTY] {
            let outcome = classify_noreplace_rename_errno(
                io::Error::from_raw_os_error(existing_errno),
                from,
                to,
            )
            .expect("existing destination errno must return Ok(AlreadyExists)");
            assert_eq!(outcome, RenameOutcome::AlreadyExists);
        }

        for unsupported_errno in [libc::ENOSYS, libc::EOPNOTSUPP, libc::ENOTSUP, libc::EINVAL] {
            let err = classify_noreplace_rename_errno(
                io::Error::from_raw_os_error(unsupported_errno),
                from,
                to,
            )
            .expect_err("unsupported atomic no-replace errno must refuse with SafetyRefusal");
            assert!(
                matches!(err, GroveError::SafetyRefusal(_)),
                "errno {unsupported_errno} must yield SafetyRefusal, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("does not support atomic no-replace directory rename")
                    && msg.contains("/tmp/quarantine-src -> /tmp/quarantine-dst"),
                "unexpected refusal message for errno {unsupported_errno}: {msg}"
            );
        }

        let other_err =
            classify_noreplace_rename_errno(io::Error::from_raw_os_error(libc::EACCES), from, to)
                .expect_err("unexpected errno must propagate as Io error");
        assert!(
            matches!(other_err, GroveError::Io(_)),
            "expected GroveError::Io for EACCES, got {other_err:?}"
        );
    }

    #[test]
    fn rename_dir_noreplace_succeeds_on_absent_and_refuses_existing_or_symlink() {
        let tmp = TempDir::new().expect("tempdir");
        let src = tmp.path().join("src-dir");
        let dst = tmp.path().join("dst-dir");
        let dst_new = tmp.path().join("dst-new");
        fs::create_dir_all(&src).expect("create src");
        fs::write(src.join("file.txt"), "hello\n").expect("write src file");
        fs::create_dir_all(&dst).expect("create dst");
        fs::write(dst.join("keep.txt"), "keep\n").expect("write dst file");

        assert_eq!(
            rename_dir_noreplace(&src, &dst).expect("noreplace existing"),
            RenameOutcome::AlreadyExists
        );
        assert!(src.join("file.txt").is_file());
        assert!(dst.join("keep.txt").is_file());

        assert_eq!(
            rename_dir_noreplace(&src, &dst_new).expect("noreplace absent"),
            RenameOutcome::Renamed
        );
        assert!(!src.exists());
        assert!(dst_new.join("file.txt").is_file());

        // Symlink source is refused with SafetyRefusal.
        let link = tmp.path().join("sym-dir");
        std::os::unix::fs::symlink(&dst_new, &link).expect("symlink");
        let err = rename_dir_noreplace(&link, &tmp.path().join("sym-dst"))
            .expect_err("symlink source must fail");
        assert!(matches!(err, GroveError::SafetyRefusal(_)));
    }
}
