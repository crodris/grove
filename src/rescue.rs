use crate::classifier::{
    are_gitattributes_clean_pretrust, classify_ignored_files, detect_flagged_edits_with_trust,
    ClassifiedIgnored, FlaggedEditsReport, PrivateTempDir,
};
use crate::config::{
    read_json_optional, write_json_atomic, CleanupConfig, GroveHome, RescuedNestedRepo,
    RescuedSymlink, SavedManifest, StartMarker, STATE_SCHEMA_VERSION,
};
use crate::env_sync::is_secret_path;
use crate::exit::GroveError;
use crate::git::{
    canonicalize_best_effort, resolve_head_oid_pretrust, resolve_head_oid_pretrust_in_wt, GitMode,
    GitRunner, ResolvedBaseline,
};
use crate::hydrate::is_process_active;
use crate::locks::LockManager;
use crate::quarantine::{
    ensure_private_dir, rename_dir_noreplace, RenameOutcome, REFLOG_DUMP_FILENAME,
    WORKTREE_REFS_DUMP_FILENAME,
};
use crate::safe_fs::{validate_rel_path, SafeFileType, SafeRoot};
use crate::{is_access_or_rofs, sha256_hex, trim_line_endings};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const GROVE_RESCUE_AUTHOR_NAME: &str = "Grove Rescue";
const GROVE_RESCUE_AUTHOR_EMAIL: &str = "grove-rescue@localhost";
const MAX_SHALLOW_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LFS_POINTER_BYTES: u64 = 1024;
const MAX_ADMIN_INDEX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_GITDIR_POINTER_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_PROBE_BYTES: u64 = 16 * 1024 * 1024;

static RESCUE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Inputs for creating and publishing a private, self-contained rescue snapshot (§6.6 Step 4).
#[derive(Debug)]
pub struct RescueRequest<'a> {
    pub home: &'a GroveHome,
    pub locks: &'a LockManager,
    pub git: &'a GitRunner,
    pub repo_id: &'a str,
    pub common_dir: &'a Path,
    pub baseline: &'a ResolvedBaseline,
    pub baseline_remote_url_normalized: Option<&'a str>,
    pub gitdir: &'a Path,
    pub admin_backup_dir: Option<&'a Path>,
    pub work_tree: Option<&'a Path>,
    pub branch: Option<&'a str>,
    pub cleanup: &'a CleanupConfig,
    pub secret_mode: u32,
    pub allow_large_rescue: bool,
    pub skip_special_files: bool,
    pub registered_worktree_paths: &'a [PathBuf],
    pub classified: Option<&'a ClassifiedIgnored>,
    pub flagged: Option<&'a FlaggedEditsReport>,
    pub clean_filter_aware: bool,
    pub sync_archive_only: bool,
}

/// Published snapshot metadata returned by [`create_and_verify_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSnapshot {
    pub snapshot_id: String,
    pub snapshot_dir: PathBuf,
    pub manifest: SavedManifest,
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_dir_if_exists(&self.path);
        }
    }
}

/// Builds, deeply verifies, `fsync`s, and atomically publishes a private rescue snapshot
/// under `$GROVE_HOME/saved/<repo-id>/<branch-id>/<ts>-<pid>-<6hex>/` without writing any
/// refs or objects into the project's shared `.git` directory (§6.6 Step 4).
///
/// Returns `Ok(None)` when nothing needs rescuing (e.g. `sync_archive_only` with no Bucket-3
/// files and no unreachable reflog/`refs/worktree/*` commits, or a clean worktree with no
/// unreachable commits or Bucket-3/4 artifacts).
pub fn create_and_verify_snapshot(
    req: &RescueRequest<'_>,
) -> Result<Option<PublishedSnapshot>, GroveError> {
    create_and_verify_snapshot_with_hook(req, |_| Ok(()))
}

/// Variant of [`create_and_verify_snapshot`] that invokes `on_published(snapshot_id)` while
/// `saved-<repo-id>.lock` is still held immediately after atomic publication.
pub fn create_and_verify_snapshot_with_hook<F>(
    req: &RescueRequest<'_>,
    on_published: F,
) -> Result<Option<PublishedSnapshot>, GroveError>
where
    F: FnOnce(&str) -> Result<(), GroveError>,
{
    if (req.secret_mode & 0o007) != 0 || req.secret_mode > 0o777 {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing invalid or world-accessible secret_mode {:04o}",
            req.secret_mode
        )));
    }

    ensure_private_dir(&req.home.tmp_dir())?;
    ensure_private_dir(&req.home.saved_dir())?;
    let saved_repo_dir = req.home.saved_repo_dir(req.repo_id)?;
    ensure_private_dir(&saved_repo_dir)?;

    let common_dir = canonicalize_best_effort(req.common_dir);
    let common_objects_dir = common_dir.join("objects");
    if !common_objects_dir.is_dir() {
        return Err(GroveError::Operational(format!(
            "missing repository objects directory at {}",
            common_objects_dir.display()
        )));
    }

    let work_tree_canon = req.work_tree.map(canonicalize_best_effort);
    if let Some(ref wt) = work_tree_canon {
        let wt_lmeta = fs::symlink_metadata(wt).map_err(|err| {
            if is_access_or_rofs(&err) {
                GroveError::SafetyRefusal(format!(
                    "cannot inspect worktree directory {}: {err}",
                    wt.display()
                ))
            } else {
                GroveError::Io(err)
            }
        })?;
        if wt_lmeta.file_type().is_symlink() || !wt_lmeta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlinked or non-directory worktree: {}",
                wt.display()
            )));
        }
    }

    let owned_classified: Option<ClassifiedIgnored>;
    let classified_opt: Option<&ClassifiedIgnored> = if let Some(c) = req.classified {
        Some(c)
    } else if let Some(ref wt) = work_tree_canon {
        let active_gd_for_probe = if req.gitdir.join("HEAD").is_file() {
            canonicalize_best_effort(req.gitdir)
        } else {
            // Delay synthetic gitdir creation until tmp-bare exists if gitdir was pruned.
            PathBuf::new()
        };
        if !active_gd_for_probe.as_os_str().is_empty() {
            owned_classified = Some(classify_ignored_files(
                req.git,
                &active_gd_for_probe,
                wt,
                None,
                req.cleanup,
                req.registered_worktree_paths,
            )?);
            owned_classified.as_ref()
        } else {
            None
        }
    } else {
        None
    };

    if let Some(c) = classified_opt {
        validate_classified_preflight(c, req.skip_special_files)?;
    }

    // Create throwaway private bare repo under `$GROVE_HOME/tmp/bundle-<pid>-<6hex>.git`.
    let pid = std::process::id();
    let tmp_bare_dir = create_unique_private_dir(&req.home.tmp_dir(), pid, |hex6| {
        format!("bundle-{pid}-{hex6}.git")
    })?;
    let mut tmp_bare_guard = TempDirGuard::new(tmp_bare_dir.clone());

    let tmp_work_dir =
        create_unique_private_dir(&tmp_bare_dir, pid, |hex6| format!("grove-tmp-{hex6}"))?;

    let object_format = query_object_format(req.git, &common_dir)?;
    let is_partial = query_is_partial_clone(req.git, &common_dir)?;
    init_bare_repo(req.git, &tmp_bare_dir, &object_format)?;
    configure_alternates(&tmp_bare_dir, &common_objects_dir)?;

    let active_gitdir = resolve_or_materialize_admin_gitdir(
        req.gitdir,
        req.admin_backup_dir,
        &common_dir,
        work_tree_canon.as_deref(),
        &tmp_work_dir,
    )?;

    let is_shallow = query_is_shallow(req.git, &active_gitdir)?;
    let shallow_boundaries = if is_shallow {
        copy_and_parse_shallow(req.git, &common_dir, &tmp_bare_dir)?
    } else {
        Vec::new()
    };

    // Re-run classification if `gitdir` was missing and we just materialized synthetic admin dir.
    let late_classified: Option<ClassifiedIgnored>;
    let classified: Option<&ClassifiedIgnored> = if classified_opt.is_some() {
        classified_opt
    } else if let Some(ref wt) = work_tree_canon {
        late_classified = Some(classify_ignored_files(
            req.git,
            &active_gitdir,
            wt,
            None,
            req.cleanup,
            req.registered_worktree_paths,
        )?);
        if let Some(ref c) = late_classified {
            validate_classified_preflight(c, req.skip_special_files)?;
        }
        late_classified.as_ref()
    } else {
        None
    };

    let head_oid = resolve_head_oid_pretrust(req.git, &active_gitdir)?;
    let unborn_head = head_oid.is_none();
    let symbolic_head_branch = query_symbolic_head_branch(req.git, &active_gitdir)?;
    let was_detached = !unborn_head && symbolic_head_branch.is_none();
    let resolved_branch: Option<String> = req.branch.map(str::to_string).or(if was_detached {
        None
    } else {
        symbolic_head_branch
    });

    let (compact_ts, created_at) = utc_timestamps_now()?;
    let provisional_branch_id = encode_branch_id(resolved_branch.as_deref())?;

    let (snapshot_id, staging_dir) = {
        let mut created = None;
        for _ in 0..64 {
            let snap_hex6 = unique_6hex(pid)?;
            let cand_id = format!("{compact_ts}-{pid}-{snap_hex6}");
            let cand_dir = saved_repo_dir.join(format!(".staging-{cand_id}"));
            match create_private_dir_exclusive(&cand_dir) {
                Ok(()) => {
                    created = Some((cand_id, cand_dir));
                    break;
                }
                Err(GroveError::Io(ref err)) if err.kind() == io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        created.ok_or_else(|| {
            GroveError::Operational(format!(
                "exhausted retries creating unique staging directory under {}",
                saved_repo_dir.display()
            ))
        })?
    };
    let mut staging_guard = TempDirGuard::new(staging_dir.clone());
    let staging_root = SafeRoot::open(&staging_dir)?;

    let cap_bytes = if req.allow_large_rescue {
        None
    } else {
        Some(req.cleanup.max_rescue_mib.saturating_mul(1024 * 1024))
    };
    let mut total_rescued_bytes: u64 = 0;

    let surviving_refs = collect_surviving_ref_oids(
        req.git,
        &common_dir,
        &req.baseline.oid,
        if req.sync_archive_only {
            resolved_branch.as_deref()
        } else {
            None
        },
    )?;

    let mut candidate_refs: BTreeMap<String, String> = BTreeMap::new();
    let mut intent_to_add_paths: Vec<String> = Vec::new();
    let mut raw_filtered_files: Vec<String> = Vec::new();
    let mut rescued_files: Vec<String> = Vec::new();
    let mut rescued_symlinks: Vec<RescuedSymlink> = Vec::new();
    let mut rescued_nested_repos: Vec<RescuedNestedRepo> = Vec::new();

    if !req.sync_archive_only {
        if was_detached {
            if let Some(ref head) = head_oid {
                if !is_commit_reachable_from_any(req.git, &tmp_bare_dir, head, &surviving_refs)? {
                    candidate_refs.insert("refs/grove/head".to_string(), head.clone());
                }
            }
        }

        let owned_flagged: Option<FlaggedEditsReport>;
        let flagged_opt: Option<&FlaggedEditsReport> = if let Some(f) = req.flagged {
            Some(f)
        } else if let Some(ref wt) = work_tree_canon {
            owned_flagged = Some(detect_flagged_edits_with_trust(
                req.git,
                &active_gitdir,
                wt,
                req.clean_filter_aware,
            )?);
            owned_flagged.as_ref()
        } else {
            None
        };

        if let Some(flagged) = flagged_opt {
            validate_flagged_utf8(flagged)?;
        }

        let mut extra_nested_repos: Vec<PathBuf> = Vec::new();

        build_index_and_worktree_commits(
            req,
            &active_gitdir,
            &common_objects_dir,
            &tmp_bare_dir,
            &tmp_work_dir,
            work_tree_canon.as_deref(),
            head_oid.as_deref(),
            flagged_opt,
            &staging_root,
            &mut candidate_refs,
            &mut intent_to_add_paths,
            &mut raw_filtered_files,
            &mut extra_nested_repos,
        )?;

        if let Some(ref wt) = work_tree_canon {
            let wt_root = SafeRoot::open(wt)?;

            rescue_submodules_and_nested_repos(
                req,
                &active_gitdir,
                wt,
                &wt_root,
                classified,
                &extra_nested_repos,
                &tmp_work_dir,
                &staging_dir,
                &staging_root,
                &mut total_rescued_bytes,
                cap_bytes,
                &mut rescued_files,
                &mut rescued_symlinks,
                &mut rescued_nested_repos,
            )?;

            if let Some(c) = classified {
                copy_classified_files_and_symlinks(
                    &wt_root,
                    Path::new(""),
                    &c.auto_archivable,
                    &c.unknown_or_modified_files,
                    &c.unknown_or_modified_symlinks,
                    req.secret_mode,
                    &staging_root,
                    &mut total_rescued_bytes,
                    cap_bytes,
                    &mut rescued_files,
                    &mut rescued_symlinks,
                )?;
            }
        }
    } else if let Some(ref wt) = work_tree_canon {
        if let Some(c) = classified {
            let wt_root = SafeRoot::open(wt)?;
            copy_classified_files_and_symlinks(
                &wt_root,
                Path::new(""),
                &c.auto_archivable,
                &[],
                &[],
                req.secret_mode,
                &staging_root,
                &mut total_rescued_bytes,
                cap_bytes,
                &mut rescued_files,
                &mut rescued_symlinks,
            )?;
        }
    }

    // Collect unreachable worktree-local `HEAD` reflog and `refs/worktree/*` commits.
    let mut reflog_surviving = surviving_refs;
    if candidate_refs.contains_key("refs/grove/head") || !was_detached {
        if let Some(ref head) = head_oid {
            reflog_surviving.insert(head.clone());
        }
    }
    collect_unreachable_reflog_and_worktree_refs(
        req.git,
        &active_gitdir,
        req.admin_backup_dir,
        &tmp_bare_dir,
        head_oid.as_deref(),
        &reflog_surviving,
        &mut candidate_refs,
    )?;

    // Determine thin/shallow prerequisites and filter out any ref whose OID is an ancestor
    // of `prerequisite_oids` (§6.6 Step 4).
    let mut prerequisite_oids = if candidate_refs.is_empty() {
        Vec::new()
    } else if is_shallow {
        shallow_boundaries
    } else if let Some(ref head) = head_oid {
        select_baseline_merge_base(req.git, &tmp_bare_dir, head, &req.baseline.oid)?
    } else {
        Vec::new()
    };

    let filtered_refs = if prerequisite_oids.is_empty() {
        candidate_refs
    } else {
        filter_non_ancestor_refs(req.git, &tmp_bare_dir, &candidate_refs, &prerequisite_oids)?
    };

    if filtered_refs.is_empty() {
        prerequisite_oids.clear();
    }

    let mut lfs_objects: Vec<String> = Vec::new();
    let has_git_bundle = if !filtered_refs.is_empty() {
        write_refs_in_bare_repo(req.git, &tmp_bare_dir, &filtered_refs)?;

        let lfs_src_dir = common_dir.join("lfs/objects");
        if lfs_src_dir.is_dir() {
            copy_bundle_lfs_objects(
                req.git,
                &tmp_bare_dir,
                &lfs_src_dir,
                &filtered_refs,
                &prerequisite_oids,
                is_partial,
                &staging_root,
                &mut lfs_objects,
            )?;
        }

        let bundle_path = staging_dir.join("git-snapshot.bundle");
        create_bundle_from_bare(
            req.git,
            &tmp_bare_dir,
            &bundle_path,
            &filtered_refs,
            &prerequisite_oids,
        )?;
        staging_root.fsync_regular_file(Path::new("git-snapshot.bundle"))?;

        verify_bundle_deep(
            req.git,
            &common_dir,
            &bundle_path,
            &filtered_refs,
            &prerequisite_oids,
            is_shallow,
        )?;
        true
    } else {
        false
    };

    rescued_files.sort();
    rescued_files.dedup();
    raw_filtered_files.sort();
    raw_filtered_files.dedup();
    intent_to_add_paths.sort();
    intent_to_add_paths.dedup();
    lfs_objects.sort();
    lfs_objects.dedup();
    rescued_symlinks.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    rescued_nested_repos.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let nothing_to_save = !has_git_bundle
        && rescued_files.is_empty()
        && rescued_symlinks.is_empty()
        && rescued_nested_repos.is_empty()
        && raw_filtered_files.is_empty()
        && lfs_objects.is_empty()
        && intent_to_add_paths.is_empty();

    if nothing_to_save {
        return Ok(None);
    }

    let mut manifest = SavedManifest {
        version: STATE_SCHEMA_VERSION,
        snapshot_id: snapshot_id.clone(),
        repo_id: req.repo_id.to_string(),
        baseline_remote_url_normalized: req.baseline_remote_url_normalized.map(str::to_string),
        branch: resolved_branch.clone(),
        head_sha: head_oid,
        unborn_head,
        was_detached,
        created_at,
        snapshot_encoding: "git-canonical".to_string(),
        has_git_bundle,
        prerequisite_oids,
        bundle_refs: filtered_refs,
        intent_to_add_paths,
        lfs_objects,
        raw_filtered_files,
        rescued_files,
        rescued_symlinks,
        rescued_nested_repos,
        untrusted_pr: read_json_optional::<StartMarker>(&active_gitdir.join("grove-start.json"))?
            .is_some_and(|marker| marker.untrusted_pr),
    };

    let manifest_path = staging_dir.join("manifest.json");
    write_json_atomic(&manifest_path, &manifest, 0o600)?;
    staging_root.fsync_dir_tree()?;

    // Acquire rank-5 `saved-<repo-id>.lock` ONLY for final atomic publication.
    let _saved_lock = req.locks.acquire_saved(req.repo_id, None)?;

    let final_branch_id = resolve_non_colliding_branch_id(
        &saved_repo_dir,
        &provisional_branch_id,
        resolved_branch.as_deref(),
    )?;
    let final_branch_dir = saved_repo_dir.join(&final_branch_id);
    ensure_private_dir(&final_branch_dir)?;

    let mut final_snapshot_id = snapshot_id;
    let mut final_snapshot_dir = final_branch_dir.join(&final_snapshot_id);
    let mut published_rename = false;
    for _ in 0..64 {
        match rename_dir_noreplace(&staging_dir, &final_snapshot_dir)? {
            RenameOutcome::Renamed => {
                published_rename = true;
                break;
            }
            RenameOutcome::AlreadyExists => {
                let retry_hex = unique_6hex(pid)?;
                final_snapshot_id = format!("{compact_ts}-{pid}-{retry_hex}");
                manifest.snapshot_id = final_snapshot_id.clone();
                write_json_atomic(&manifest_path, &manifest, 0o600)?;
                staging_root.fsync_dir_tree()?;
                final_snapshot_dir = final_branch_dir.join(&final_snapshot_id);
            }
        }
    }
    if !published_rename {
        return Err(GroveError::Operational(format!(
            "exhausted retries publishing snapshot under {}",
            final_branch_dir.display()
        )));
    }
    staging_guard.disarm();

    fsync_dir_strict(&final_branch_dir)?;
    fsync_dir_strict(&saved_repo_dir)?;
    on_published(&final_snapshot_id)?;
    drop(_saved_lock);

    tmp_bare_guard.disarm();
    if let Err(err) = remove_dir_if_exists(&tmp_bare_dir) {
        eprintln!(
            "warning: failed to remove temporary rescue directory {}: {err}",
            tmp_bare_dir.display()
        );
    }

    Ok(Some(PublishedSnapshot {
        snapshot_id: final_snapshot_id,
        snapshot_dir: final_snapshot_dir,
        manifest,
    }))
}

/// Deeply verifies a private rescue bundle in a fresh isolated bare repository (§6.6 Step 4):
///
/// 1. `git bundle list-heads <bundle>` matches every expected `bundle_refs` OID.
/// 2. `git -c transfer.fsckObjects=false -c fetch.fsckObjects=false fetch <bundle> '+refs/grove/*:refs/grove/*'`.
/// 3. `git rev-list --objects <bundle-refs> --not <prerequisite_oids> | git cat-file --batch-check`
///    verifying zero non-zero exit statuses and zero `missing` lines (skipping missing promisor blobs
///    only when `common_dir` is a partial/promisor clone).
pub fn verify_bundle_deep(
    git: &GitRunner,
    common_dir: &Path,
    bundle_path: &Path,
    expected_refs: &BTreeMap<String, String>,
    prerequisite_oids: &[String],
    is_shallow: bool,
) -> Result<(), GroveError> {
    if expected_refs.is_empty() {
        return Err(GroveError::Operational(format!(
            "cannot verify bundle {} with empty expected_refs",
            bundle_path.display()
        )));
    }
    let common_canon = canonicalize_best_effort(common_dir);
    let common_objects = common_canon.join("objects");
    let object_format = query_object_format(git, &common_canon)?;
    let is_partial = query_is_partial_clone(git, &common_canon)?;

    let tmp_verify = PrivateTempDir::new("grove-verify")?;
    let verify_bare = tmp_verify.path().join("verify.git");
    create_private_dir_exclusive(&verify_bare)?;
    init_bare_repo(git, &verify_bare, &object_format)?;

    if !prerequisite_oids.is_empty() || is_shallow || is_partial {
        configure_alternates(&verify_bare, &common_objects)?;
    }
    if is_shallow {
        let shallow_src = common_canon.join("shallow");
        if shallow_src.is_file() {
            let common_root = SafeRoot::open(&common_canon)?;
            let bytes = common_root.read_capped(Path::new("shallow"), MAX_SHALLOW_FILE_BYTES)?;
            let verify_root = SafeRoot::open(&verify_bare)?;
            verify_root.write_atomic_replace(Path::new("shallow"), &bytes, 0o600, true)?;
        }
    }

    verify_bundle_in_bare(
        git,
        &verify_bare,
        bundle_path,
        expected_refs,
        prerequisite_oids,
        is_partial,
    )
}

/// Sweeps dead-PID `$GROVE_HOME/tmp/bundle-*` and `.staging-*` directories (both under
/// `$GROVE_HOME/tmp/` and `$GROVE_HOME/saved/<repo>/<branch>/`) using [`SafeRoot`] (§5.2).
pub fn sweep_dead_tmp_dirs(home: &GroveHome) -> Result<usize, GroveError> {
    let mut swept = 0usize;

    let tmp_dir = home.tmp_dir();
    if let Some(tmp_root) = open_optional_private_dir_root(&tmp_dir)? {
        for name in list_direct_dir_names(&tmp_dir)? {
            if !is_real_dir_nofollow(&tmp_dir.join(&name)) {
                continue;
            }
            if let Some(pid) = parse_bundle_or_staging_pid(&name) {
                if is_dead_owner_pid(pid) {
                    tmp_root.remove_dir_all_beneath(Path::new(&name))?;
                    swept += 1;
                }
            }
        }
    }

    let saved_dir = home.saved_dir();
    if is_real_dir_nofollow(&saved_dir) {
        for repo_name in list_direct_dir_names(&saved_dir)? {
            let repo_dir = saved_dir.join(&repo_name);
            if !is_real_dir_nofollow(&repo_dir) {
                continue;
            }
            if let Some(repo_root) = open_optional_private_dir_root(&repo_dir)? {
                for entry_name in list_direct_dir_names(&repo_dir)? {
                    let branch_dir = repo_dir.join(&entry_name);
                    if !is_real_dir_nofollow(&branch_dir) {
                        continue;
                    }
                    if let Some(pid) = parse_staging_dir_pid(&entry_name) {
                        if is_dead_owner_pid(pid) {
                            repo_root.remove_dir_all_beneath(Path::new(&entry_name))?;
                            swept += 1;
                        }
                        continue;
                    }
                    if let Some(branch_root) = open_optional_private_dir_root(&branch_dir)? {
                        for item in list_direct_dir_names(&branch_dir)? {
                            if !is_real_dir_nofollow(&branch_dir.join(&item)) {
                                continue;
                            }
                            if let Some(pid) = parse_staging_dir_pid(&item) {
                                if is_dead_owner_pid(pid) {
                                    branch_root.remove_dir_all_beneath(Path::new(&item))?;
                                    swept += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(swept)
}

// ---------------------------------------------------------------------------
// Preflight & Admin Gitdir Helpers
// ---------------------------------------------------------------------------

fn validate_classified_preflight(
    c: &ClassifiedIgnored,
    skip_special_files: bool,
) -> Result<(), GroveError> {
    if let Some(bad) = c.non_utf8_paths.first() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 path that cannot round-trip in manifest.json: {}",
            bad.to_string_lossy()
        )));
    }
    if !skip_special_files && !c.special_files.is_empty() {
        let summary: Vec<String> = c
            .special_files
            .iter()
            .take(5)
            .map(|(p, kind)| format!("{} ({kind:?})", p.display()))
            .collect();
        return Err(GroveError::SafetyRefusal(format!(
            "refusing POSIX special file(s) in rescue payload (pass --skip-special-files to omit): {}",
            summary.join(", ")
        )));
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
        path_to_utf8_str(path, "flagged path")?;
    }
    Ok(())
}

fn path_to_utf8_str<'a>(path: &'a Path, kind: &str) -> Result<&'a str, GroveError> {
    path.to_str().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "refusing non-UTF-8 {kind} that cannot round-trip in manifest.json: {}",
            path.to_string_lossy()
        ))
    })
}

fn resolve_or_materialize_admin_gitdir(
    gitdir: &Path,
    admin_backup_dir: Option<&Path>,
    common_dir: &Path,
    work_tree: Option<&Path>,
    tmp_work_dir: &Path,
) -> Result<PathBuf, GroveError> {
    if let Ok(meta) = fs::symlink_metadata(gitdir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlinked or non-directory gitdir: {}",
                gitdir.display()
            )));
        }
        if gitdir.join("HEAD").is_file() {
            return Ok(canonicalize_best_effort(gitdir));
        }
    }

    let Some(backup) = admin_backup_dir else {
        return Err(GroveError::Operational(format!(
            "missing worktree gitdir {} and no admin_backup_dir available",
            gitdir.display()
        )));
    };

    let backup_lmeta = fs::symlink_metadata(backup)?;
    if backup_lmeta.file_type().is_symlink() || !backup_lmeta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked or non-directory admin_backup_dir: {}",
            backup.display()
        )));
    }

    let synthetic = tmp_work_dir.join("admin-gitdir");
    create_private_dir_exclusive(&synthetic)?;

    let backup_root = SafeRoot::open(backup)?;
    let dst_root = SafeRoot::open(&synthetic)?;
    let entries = backup_root.walk_subtree_with_kind(Path::new("."), |_, _| Ok(false))?;
    for (entry, kind) in entries {
        if kind == SafeFileType::Dir {
            continue;
        }
        if kind != SafeFileType::Regular {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular file in admin backup: {}",
                entry.rel_path.display()
            )));
        }
        if entry.rel_path == Path::new(REFLOG_DUMP_FILENAME)
            || entry.rel_path == Path::new(WORKTREE_REFS_DUMP_FILENAME)
        {
            continue;
        }
        let bytes = backup_root.read_capped(&entry.rel_path, MAX_ADMIN_INDEX_BYTES)?;
        dst_root.write_atomic_replace(&entry.rel_path, &bytes, 0o600, true)?;
    }

    let common_str = path_to_utf8_str(common_dir, "common_dir")?;
    dst_root.write_atomic_replace(
        Path::new("commondir"),
        format!("{common_str}\n").as_bytes(),
        0o600,
        true,
    )?;

    if let Some(wt) = work_tree {
        let dot_git = wt.join(".git");
        let dot_git_str = path_to_utf8_str(&dot_git, "worktree .git path")?;
        dst_root.write_atomic_replace(
            Path::new("gitdir"),
            format!("{dot_git_str}\n").as_bytes(),
            0o600,
            true,
        )?;
    }

    Ok(synthetic)
}

// ---------------------------------------------------------------------------
// Throwaway Bare Repo & Git Metadata Helpers
// ---------------------------------------------------------------------------

fn query_object_format(git: &GitRunner, repo_gitdir: &Path) -> Result<String, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        repo_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            repo_gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--show-object-format"),
        ],
    )?;
    if out.status.success() {
        let fmt = out.stdout_lossy().trim().to_string();
        if !fmt.is_empty() {
            return Ok(fmt);
        }
    }
    Ok("sha1".to_string())
}

pub(crate) fn query_is_shallow(git: &GitRunner, gitdir: &Path) -> Result<bool, GroveError> {
    query_is_shallow_in_wt(git, gitdir, None)
}

fn query_is_shallow_in_wt(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
) -> Result<bool, GroveError> {
    let cwd = work_tree.unwrap_or(gitdir);
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([
        OsStr::new("rev-parse"),
        OsStr::new("--is-shallow-repository"),
    ]);
    let out = git.run_checked(GitMode::PreTrust, cwd, &args)?;
    Ok(out.stdout_lossy().trim() == "true")
}

pub(crate) fn query_is_partial_clone(
    git: &GitRunner,
    common_dir: &Path,
) -> Result<bool, GroveError> {
    let ext = git.run(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--get"),
            OsStr::new("extensions.partialClone"),
        ],
    )?;
    if ext.status.success() && !ext.stdout_lossy().trim().is_empty() {
        return Ok(true);
    }

    let prom = git.run(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--get-regexp"),
            OsStr::new(r"^remote\..*\.promisor$"),
        ],
    )?;
    if prom.status.success() {
        for line in prom.stdout_lossy().lines() {
            if line
                .split_whitespace()
                .nth(1)
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn init_bare_repo(git: &GitRunner, bare_dir: &Path, object_format: &str) -> Result<(), GroveError> {
    let fmt_arg = format!("--object-format={object_format}");
    git.run_checked(
        GitMode::Mutating,
        bare_dir,
        &[
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("init.templateDir="),
            OsStr::new("init"),
            OsStr::new("--bare"),
            OsStr::new(&fmt_arg),
            OsStr::new("--"),
            bare_dir.as_os_str(),
        ],
    )?;
    Ok(())
}

fn configure_alternates(bare_dir: &Path, objects_dir: &Path) -> Result<(), GroveError> {
    let raw = objects_dir.as_os_str().as_bytes();
    if raw.contains(&b'\n') || raw.contains(&b'\r') || raw.contains(&0) {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot configure objects/info/alternates with newline/NUL in path: {}",
            objects_dir.display()
        )));
    }
    let mut payload = raw.to_vec();
    payload.push(b'\n');
    let bare_root = SafeRoot::open(bare_dir)?;
    bare_root.write_atomic_replace(Path::new("objects/info/alternates"), &payload, 0o600, true)?;
    Ok(())
}

fn copy_and_parse_shallow(
    git: &GitRunner,
    common_dir: &Path,
    tmp_bare_dir: &Path,
) -> Result<Vec<String>, GroveError> {
    let shallow_src = common_dir.join("shallow");
    if !shallow_src.is_file() {
        return Ok(Vec::new());
    }
    let common_root = SafeRoot::open(common_dir)?;
    let bytes = common_root.read_capped(Path::new("shallow"), MAX_SHALLOW_FILE_BYTES)?;
    let bare_root = SafeRoot::open(tmp_bare_dir)?;
    bare_root.write_atomic_replace(Path::new("shallow"), &bytes, 0o600, true)?;

    let text = String::from_utf8(bytes).map_err(|_| {
        GroveError::Operational(format!(
            "invalid UTF-8 in shallow file {}",
            shallow_src.display()
        ))
    })?;
    let mut boundaries = Vec::new();
    for line in text.lines() {
        let oid = line.trim();
        if oid.is_empty() {
            continue;
        }
        if commit_exists(git, tmp_bare_dir, oid)? {
            boundaries.push(oid.to_string());
        }
    }
    boundaries.sort();
    boundaries.dedup();
    Ok(boundaries)
}

pub(crate) fn query_symbolic_head_branch(
    git: &GitRunner,
    gitdir: &Path,
) -> Result<Option<String>, GroveError> {
    query_symbolic_head_branch_in_wt(git, gitdir, None)
}

fn query_symbolic_head_branch_in_wt(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
) -> Result<Option<String>, GroveError> {
    let cwd = work_tree.unwrap_or(gitdir);
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([
        OsStr::new("symbolic-ref"),
        OsStr::new("--quiet"),
        OsStr::new("HEAD"),
    ]);
    let out = git.run(GitMode::ReadOnly, cwd, &args)?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = out.stdout_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(
            trimmed
                .strip_prefix("refs/heads/")
                .unwrap_or(trimmed)
                .to_string(),
        ))
    }
}

pub(crate) fn commit_exists(git: &GitRunner, gitdir: &Path, oid: &str) -> Result<bool, GroveError> {
    commit_exists_in_wt(git, gitdir, None, oid)
}

fn commit_exists_in_wt(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
    oid: &str,
) -> Result<bool, GroveError> {
    if oid.is_empty() || oid.starts_with('-') || oid.bytes().all(|b| b == b'0') {
        return Ok(false);
    }
    let cwd = work_tree.unwrap_or(gitdir);
    let spec = format!("{oid}^{{commit}}");
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([OsStr::new("cat-file"), OsStr::new("-e"), OsStr::new(&spec)]);
    let out = git.run(GitMode::ReadOnly, cwd, &args)?;
    Ok(out.status.success())
}

fn empty_tree_oid(git: &GitRunner, tmp_bare_dir: &Path) -> Result<String, GroveError> {
    let out = git.run_with_stdin(
        GitMode::ReadOnly,
        tmp_bare_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            tmp_bare_dir.as_os_str(),
            OsStr::new("hash-object"),
            OsStr::new("-t"),
            OsStr::new("tree"),
            OsStr::new("--stdin"),
        ],
        &[],
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "failed to compute empty tree OID: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn resolve_tree_oid(
    git: &GitRunner,
    gitdir: &Path,
    commit_oid: &str,
) -> Result<String, GroveError> {
    let spec = format!("{commit_oid}^{{tree}}");
    let out = git.run_checked(
        GitMode::ReadOnly,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new(&spec),
        ],
    )?;
    Ok(out.stdout_lossy().trim().to_string())
}

// ---------------------------------------------------------------------------
// `i_commit`, `u_commit`, `w_commit`, and `raw-filtered/`
// ---------------------------------------------------------------------------

fn private_git_envs<'a>(
    bare_objects_dir: &'a Path,
    common_objects_dir: &'a Path,
    index_file: Option<&'a Path>,
) -> Vec<(&'static str, &'a OsStr)> {
    let mut envs = vec![
        ("GIT_OBJECT_DIRECTORY", bare_objects_dir.as_os_str()),
        ("GIT_AUTHOR_NAME", OsStr::new(GROVE_RESCUE_AUTHOR_NAME)),
        ("GIT_AUTHOR_EMAIL", OsStr::new(GROVE_RESCUE_AUTHOR_EMAIL)),
        ("GIT_COMMITTER_NAME", OsStr::new(GROVE_RESCUE_AUTHOR_NAME)),
        ("GIT_COMMITTER_EMAIL", OsStr::new(GROVE_RESCUE_AUTHOR_EMAIL)),
    ];
    let common_bytes = common_objects_dir.as_os_str().as_bytes();
    if !common_bytes.contains(&b':') && !common_bytes.contains(&b'\n') && !common_bytes.contains(&0)
    {
        envs.push((
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            common_objects_dir.as_os_str(),
        ));
    }
    if let Some(idx) = index_file {
        envs.push(("GIT_INDEX_FILE", idx.as_os_str()));
    }
    envs
}

fn copy_index_with_sharedindex(
    active_gitdir: &Path,
    tmp_work_dir: &Path,
    dst_index_name: &str,
) -> Result<PathBuf, GroveError> {
    let dst_index = tmp_work_dir.join(dst_index_name);
    let gitdir_root = SafeRoot::open(active_gitdir)?;
    let dst_root = SafeRoot::open(tmp_work_dir)?;

    if gitdir_root.lstat_kind(Path::new("index"))?.is_some() {
        let index_bytes = gitdir_root.read_capped(Path::new("index"), MAX_ADMIN_INDEX_BYTES)?;
        dst_root.write_atomic_replace(Path::new(dst_index_name), &index_bytes, 0o600, true)?;
    }

    for name in list_direct_dir_names(active_gitdir)? {
        if name.starts_with("sharedindex.") {
            let rel = Path::new(&name);
            if matches!(
                gitdir_root.lstat_kind(rel)?,
                Some((_, SafeFileType::Regular))
            ) {
                let bytes = gitdir_root.read_capped(rel, MAX_ADMIN_INDEX_BYTES)?;
                dst_root.write_atomic_replace(rel, &bytes, 0o600, true)?;
            }
        }
    }

    Ok(dst_index)
}

#[allow(clippy::too_many_arguments)]
fn build_index_and_worktree_commits(
    req: &RescueRequest<'_>,
    active_gitdir: &Path,
    common_objects_dir: &Path,
    tmp_bare_dir: &Path,
    tmp_work_dir: &Path,
    work_tree: Option<&Path>,
    head_oid: Option<&str>,
    flagged: Option<&FlaggedEditsReport>,
    staging_root: &SafeRoot,
    candidate_refs: &mut BTreeMap<String, String>,
    intent_to_add_paths: &mut Vec<String>,
    raw_filtered_files: &mut Vec<String>,
    extra_nested_repos: &mut Vec<PathBuf>,
) -> Result<(), GroveError> {
    let bare_objects_dir = tmp_bare_dir.join("objects");
    let empty_tree = empty_tree_oid(req.git, tmp_bare_dir)?;
    let base_tree = match head_oid {
        Some(head) => resolve_tree_oid(req.git, tmp_bare_dir, head)?,
        None => empty_tree.clone(),
    };

    let has_index = active_gitdir.join("index").is_file();
    let ita_raw = if has_index {
        detect_intent_to_add_paths(req.git, active_gitdir, &empty_tree)?
    } else {
        Vec::new()
    };
    for p in &ita_raw {
        intent_to_add_paths.push(path_to_utf8_str(p, "intent-to-add path")?.to_string());
    }

    // Build `i_tree` from a copy of `<gitdir>/index` with `CE_INTENT_TO_ADD` entries stripped.
    let i_tree = if has_index {
        let idx_i = copy_index_with_sharedindex(active_gitdir, tmp_work_dir, "idx-i")?;
        if !ita_raw.is_empty() {
            let stdin_ita = encode_nul_paths(&ita_raw);
            let envs_i = private_git_envs(&bare_objects_dir, common_objects_dir, Some(&idx_i));
            let out = req.git.run_with_env_and_stdin(
                GitMode::Mutating,
                active_gitdir,
                &envs_i,
                &[
                    OsStr::new("--no-optional-locks"),
                    OsStr::new("--git-dir"),
                    active_gitdir.as_os_str(),
                    OsStr::new("-c"),
                    OsStr::new("core.splitIndex=false"),
                    OsStr::new("-c"),
                    OsStr::new("core.fsmonitor=false"),
                    OsStr::new("-c"),
                    OsStr::new("core.hooksPath=/dev/null"),
                    OsStr::new("update-index"),
                    OsStr::new("--force-remove"),
                    OsStr::new("-z"),
                    OsStr::new("--stdin"),
                ],
                &stdin_ita,
            )?;
            if !out.status.success() {
                return Err(GroveError::Operational(format!(
                    "git update-index --force-remove for i_commit failed: {}",
                    out.stderr_lossy().trim()
                )));
            }
        }
        run_write_tree(
            req.git,
            active_gitdir,
            &bare_objects_dir,
            common_objects_dir,
            &idx_i,
        )?
    } else {
        empty_tree
    };

    let has_staged_changes = i_tree != base_tree;

    let Some(wt) = work_tree else {
        // Prunable worktree (directory absent on disk): preserve staged-only index state if any.
        if has_staged_changes {
            let i_parents: Vec<&str> = head_oid.into_iter().collect();
            let i_commit = run_commit_tree(
                req.git,
                tmp_bare_dir,
                &bare_objects_dir,
                common_objects_dir,
                &i_tree,
                &i_parents,
                "grove staged index",
            )?;
            if let Some(head) = head_oid {
                let w_commit = run_commit_tree(
                    req.git,
                    tmp_bare_dir,
                    &bare_objects_dir,
                    common_objects_dir,
                    &i_tree,
                    &[head, &i_commit],
                    "grove prunable staged snapshot",
                )?;
                candidate_refs.insert("refs/grove/snapshot".to_string(), w_commit);
            } else {
                candidate_refs.insert("refs/grove/unborn/index".to_string(), i_commit);
            }
        }
        return Ok(());
    };

    let wt_root = SafeRoot::open(wt)?;

    // Preserve raw working-tree bytes for any modified tracked file with a lossy or indeterminate clean filter.
    if let Some(flagged_report) = flagged {
        let mut raw_filtered_bytes = 0u64;
        let raw_filtered_set: BTreeSet<&PathBuf> = flagged_report
            .lossy_clean_filter_paths
            .iter()
            .chain(&flagged_report.indeterminate_filtered)
            .collect();
        for rel in raw_filtered_set {
            let rel_str = path_to_utf8_str(rel, "lossy clean-filter path")?;
            match wt_root.lstat_kind(rel)? {
                Some((_, SafeFileType::Regular)) => {
                    let dst_rel = Path::new("raw-filtered").join(rel);
                    let is_secret = is_secret_path(rel);
                    let mode = if is_secret { req.secret_mode } else { 0o600 };
                    staging_root.stream_copy_from_root(
                        &dst_rel,
                        &wt_root,
                        rel,
                        mode,
                        is_secret,
                        &mut raw_filtered_bytes,
                        None,
                        "raw-filtered payload",
                    )?;
                    raw_filtered_files.push(rel_str.to_string());
                }
                Some((
                    _,
                    SafeFileType::Fifo
                    | SafeFileType::Socket
                    | SafeFileType::Device
                    | SafeFileType::Other,
                )) if !req.skip_special_files => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing POSIX special file at {}",
                        rel.display()
                    )));
                }
                _ => {}
            }
        }
    }

    let use_clean_filters =
        req.clean_filter_aware && are_gitattributes_clean_pretrust(req.git, active_gitdir, wt)?;

    let u_paths = collect_untracked_paths(
        req.git,
        active_gitdir,
        wt,
        &wt_root,
        req.skip_special_files,
        extra_nested_repos,
    )?;

    let diff_files_paths = collect_diff_files_paths(req.git, active_gitdir, wt, use_clean_filters)?;

    let flagged_non_empty = flagged.is_some_and(|f| !f.is_empty());
    let needs_worktree_snapshot = has_staged_changes
        || !ita_raw.is_empty()
        || !diff_files_paths.is_empty()
        || !u_paths.is_empty()
        || flagged_non_empty;

    if !needs_worktree_snapshot {
        return Ok(());
    }

    let filter_disable_args = if use_clean_filters {
        Vec::new()
    } else {
        req.git.disable_all_filter_args(wt)?
    };

    // `u_commit` (optional, parentless)
    let u_commit = if !u_paths.is_empty() {
        let idx_u = tmp_work_dir.join("idx-u");
        let stdin_u = encode_nul_paths(&u_paths);
        let envs_u = private_git_envs(&bare_objects_dir, common_objects_dir, Some(&idx_u));
        let mut u_args: Vec<OsString> = vec![
            OsString::from("--no-optional-locks"),
            OsString::from("--git-dir"),
            active_gitdir.as_os_str().to_os_string(),
            OsString::from("--work-tree"),
            wt.as_os_str().to_os_string(),
            OsString::from("-c"),
            OsString::from("core.splitIndex=false"),
            OsString::from("-c"),
            OsString::from("core.fsmonitor=false"),
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
        ];
        for fa in &filter_disable_args {
            u_args.push(OsString::from(fa));
        }
        u_args.extend([
            OsString::from("update-index"),
            OsString::from("-z"),
            OsString::from("--add"),
            OsString::from("--stdin"),
        ]);
        let u_arg_refs: Vec<&OsStr> = u_args.iter().map(OsString::as_os_str).collect();
        let out = req.git.run_with_env_and_stdin(
            GitMode::Mutating,
            wt,
            &envs_u,
            &u_arg_refs,
            &stdin_u,
        )?;
        if !out.status.success() {
            return Err(GroveError::Operational(format!(
                "git update-index for u_commit failed: {}",
                out.stderr_lossy().trim()
            )));
        }
        let u_tree = run_write_tree(
            req.git,
            active_gitdir,
            &bare_objects_dir,
            common_objects_dir,
            &idx_u,
        )?;
        Some(run_commit_tree(
            req.git,
            tmp_bare_dir,
            &bare_objects_dir,
            common_objects_dir,
            &u_tree,
            &[],
            "grove untracked",
        )?)
    } else {
        None
    };

    // `w_commit`
    let idx_w = copy_index_with_sharedindex(active_gitdir, tmp_work_dir, "idx-w")?;
    if let Some(flagged_report) = flagged {
        let mut clear_assume = Vec::new();
        clear_assume.extend(flagged_report.assume_unchanged_modified.iter().cloned());
        clear_assume.extend(flagged_report.lossy_clean_filter_paths.iter().cloned());
        clear_assume.extend(flagged_report.indeterminate_filtered.iter().cloned());
        clear_assume.sort();
        clear_assume.dedup();
        if !clear_assume.is_empty() {
            clear_index_flag(
                req.git,
                active_gitdir,
                wt,
                &bare_objects_dir,
                common_objects_dir,
                &idx_w,
                "--no-assume-unchanged",
                &clear_assume,
            )?;
        }

        let mut clear_skip = Vec::new();
        clear_skip.extend(flagged_report.skip_worktree_modified.iter().cloned());
        clear_skip.extend(flagged_report.lossy_clean_filter_paths.iter().cloned());
        clear_skip.extend(flagged_report.indeterminate_filtered.iter().cloned());
        clear_skip.sort();
        clear_skip.dedup();
        if !clear_skip.is_empty() {
            clear_index_flag(
                req.git,
                active_gitdir,
                wt,
                &bare_objects_dir,
                common_objects_dir,
                &idx_w,
                "--no-skip-worktree",
                &clear_skip,
            )?;
        }
    }

    let mut w_path_set: BTreeSet<PathBuf> = BTreeSet::new();
    w_path_set.extend(diff_files_paths);
    w_path_set.extend(ita_raw);
    if let Some(flagged_report) = flagged {
        w_path_set.extend(flagged_report.assume_unchanged_modified.iter().cloned());
        w_path_set.extend(flagged_report.skip_worktree_modified.iter().cloned());
        w_path_set.extend(flagged_report.lossy_clean_filter_paths.iter().cloned());
        w_path_set.extend(flagged_report.indeterminate_filtered.iter().cloned());
    }

    let mut w_paths = Vec::with_capacity(w_path_set.len());
    for rel in w_path_set {
        match wt_root.lstat_kind(&rel)? {
            Some((
                _,
                SafeFileType::Fifo
                | SafeFileType::Socket
                | SafeFileType::Device
                | SafeFileType::Other,
            )) => {
                if !req.skip_special_files {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing POSIX special file at {}",
                        rel.display()
                    )));
                }
            }
            _ => w_paths.push(rel),
        }
    }

    if !w_paths.is_empty() {
        let stdin_w = encode_nul_paths(&w_paths);
        let envs_w = private_git_envs(&bare_objects_dir, common_objects_dir, Some(&idx_w));
        let mut w_args: Vec<OsString> = vec![
            OsString::from("--no-optional-locks"),
            OsString::from("--git-dir"),
            active_gitdir.as_os_str().to_os_string(),
            OsString::from("--work-tree"),
            wt.as_os_str().to_os_string(),
            OsString::from("-c"),
            OsString::from("core.splitIndex=false"),
            OsString::from("-c"),
            OsString::from("core.fsmonitor=false"),
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
        ];
        for fa in &filter_disable_args {
            w_args.push(OsString::from(fa));
        }
        w_args.extend([
            OsString::from("update-index"),
            OsString::from("-z"),
            OsString::from("--add"),
            OsString::from("--remove"),
            OsString::from("--stdin"),
        ]);
        let w_arg_refs: Vec<&OsStr> = w_args.iter().map(OsString::as_os_str).collect();
        let out = req.git.run_with_env_and_stdin(
            GitMode::Mutating,
            wt,
            &envs_w,
            &w_arg_refs,
            &stdin_w,
        )?;
        if !out.status.success() {
            return Err(GroveError::Operational(format!(
                "git update-index for w_commit failed: {}",
                out.stderr_lossy().trim()
            )));
        }
    }

    let w_tree = run_write_tree(
        req.git,
        active_gitdir,
        &bare_objects_dir,
        common_objects_dir,
        &idx_w,
    )?;

    if let Some(head) = head_oid {
        let i_commit = run_commit_tree(
            req.git,
            tmp_bare_dir,
            &bare_objects_dir,
            common_objects_dir,
            &i_tree,
            &[head],
            "grove index",
        )?;
        let mut w_parents: Vec<&str> = Vec::with_capacity(3);
        w_parents.push(head);
        w_parents.push(&i_commit);
        if let Some(ref u) = u_commit {
            w_parents.push(u);
        }
        let w_commit = run_commit_tree(
            req.git,
            tmp_bare_dir,
            &bare_objects_dir,
            common_objects_dir,
            &w_tree,
            &w_parents,
            "grove worktree",
        )?;
        candidate_refs.insert("refs/grove/snapshot".to_string(), w_commit);
    } else {
        // Unborn HEAD: emit explicit separate root commits so staged, unstaged worktree,
        // and untracked content are never conflated into a committed-HEAD stash layout.
        if has_staged_changes {
            let i_commit = run_commit_tree(
                req.git,
                tmp_bare_dir,
                &bare_objects_dir,
                common_objects_dir,
                &i_tree,
                &[],
                "grove unborn index",
            )?;
            candidate_refs.insert("refs/grove/unborn/index".to_string(), i_commit);
        }
        if w_tree != i_tree {
            let w_commit = run_commit_tree(
                req.git,
                tmp_bare_dir,
                &bare_objects_dir,
                common_objects_dir,
                &w_tree,
                &[],
                "grove unborn worktree",
            )?;
            candidate_refs.insert("refs/grove/unborn/worktree".to_string(), w_commit);
        }
        if let Some(u) = u_commit {
            candidate_refs.insert("refs/grove/unborn/untracked".to_string(), u);
        }
    }
    Ok(())
}

fn detect_intent_to_add_paths(
    git: &GitRunner,
    active_gitdir: &Path,
    empty_tree: &str,
) -> Result<Vec<PathBuf>, GroveError> {
    let with_ita_out = git.run_checked(
        GitMode::PreTrust,
        active_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("diff-index"),
            OsStr::new("--cached"),
            OsStr::new("--name-only"),
            OsStr::new("-z"),
            OsStr::new(empty_tree),
        ],
    )?;
    let without_ita_out = git.run_checked(
        GitMode::PreTrust,
        active_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("diff-index"),
            OsStr::new("--cached"),
            OsStr::new("--ita-invisible-in-index"),
            OsStr::new("--name-only"),
            OsStr::new("-z"),
            OsStr::new(empty_tree),
        ],
    )?;

    let mut non_ita: HashSet<&[u8]> = HashSet::new();
    for entry in without_ita_out.stdout.split(|&b| b == 0) {
        if !entry.is_empty() {
            non_ita.insert(entry);
        }
    }

    let mut ita_paths = Vec::new();
    for entry in with_ita_out.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(entry).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 index path: {}",
                String::from_utf8_lossy(entry)
            ))
        })?;
        if !non_ita.contains(entry) {
            ita_paths.push(PathBuf::from(s));
        }
    }
    ita_paths.sort();
    ita_paths.dedup();
    Ok(ita_paths)
}

fn collect_untracked_paths(
    git: &GitRunner,
    active_gitdir: &Path,
    wt: &Path,
    wt_root: &SafeRoot,
    skip_special_files: bool,
    extra_nested_repos: &mut Vec<PathBuf>,
) -> Result<Vec<PathBuf>, GroveError> {
    let out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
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

    let mut paths = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 untracked path: {}",
                String::from_utf8_lossy(raw)
            ))
        })?;

        if let Some(dir_trimmed) = s.strip_suffix('/') {
            let dir_rel = Path::new(dir_trimmed);
            if !dir_trimmed.is_empty() && wt_root.lstat_kind(&dir_rel.join(".git"))?.is_some() {
                extra_nested_repos.push(dir_rel.to_path_buf());
            }
            continue;
        }

        let rel = PathBuf::from(s);
        match wt_root.lstat_kind(&rel)? {
            Some((_, SafeFileType::Regular | SafeFileType::Symlink)) => paths.push(rel),
            Some((
                _,
                SafeFileType::Fifo
                | SafeFileType::Socket
                | SafeFileType::Device
                | SafeFileType::Other,
            )) => {
                if !skip_special_files {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing POSIX special file at {}",
                        rel.display()
                    )));
                }
            }
            Some((_, SafeFileType::Dir)) | None => {}
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn collect_diff_files_paths(
    git: &GitRunner,
    active_gitdir: &Path,
    wt: &Path,
    use_clean_filters: bool,
) -> Result<Vec<PathBuf>, GroveError> {
    let mode = if use_clean_filters {
        GitMode::ReadOnly
    } else {
        GitMode::PreTrust
    };
    let out = git.run_checked(
        mode,
        wt,
        &[
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("diff-files"),
            OsStr::new("--name-only"),
            OsStr::new("--ignore-submodules=all"),
            OsStr::new("-z"),
        ],
    )?;

    let mut paths = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 modified tracked path: {}",
                String::from_utf8_lossy(raw)
            ))
        })?;
        paths.push(PathBuf::from(s));
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

#[allow(clippy::too_many_arguments)]
fn clear_index_flag(
    git: &GitRunner,
    active_gitdir: &Path,
    wt: &Path,
    bare_objects_dir: &Path,
    common_objects_dir: &Path,
    idx_file: &Path,
    flag: &str,
    paths: &[PathBuf],
) -> Result<(), GroveError> {
    let stdin = encode_nul_paths(paths);
    let envs = private_git_envs(bare_objects_dir, common_objects_dir, Some(idx_file));
    let out = git.run_with_env_and_stdin(
        GitMode::Mutating,
        wt,
        &envs,
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.splitIndex=false"),
            OsStr::new("-c"),
            OsStr::new("core.fsmonitor=false"),
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("update-index"),
            OsStr::new(flag),
            OsStr::new("-z"),
            OsStr::new("--stdin"),
        ],
        &stdin,
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git update-index {flag} failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(())
}

fn run_write_tree(
    git: &GitRunner,
    active_gitdir: &Path,
    bare_objects_dir: &Path,
    common_objects_dir: &Path,
    idx_file: &Path,
) -> Result<String, GroveError> {
    let envs = private_git_envs(bare_objects_dir, common_objects_dir, Some(idx_file));
    let out = git.run_with_env_and_stdin(
        GitMode::Mutating,
        active_gitdir,
        &envs,
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.splitIndex=false"),
            OsStr::new("-c"),
            OsStr::new("core.fsmonitor=false"),
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("write-tree"),
        ],
        &[],
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git write-tree failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn run_commit_tree(
    git: &GitRunner,
    tmp_bare_dir: &Path,
    bare_objects_dir: &Path,
    common_objects_dir: &Path,
    tree_oid: &str,
    parents: &[&str],
    message: &str,
) -> Result<String, GroveError> {
    let envs = private_git_envs(bare_objects_dir, common_objects_dir, None);
    let mut args: Vec<&OsStr> = vec![
        OsStr::new("--no-optional-locks"),
        OsStr::new("--git-dir"),
        tmp_bare_dir.as_os_str(),
        OsStr::new("-c"),
        OsStr::new("core.fsmonitor=false"),
        OsStr::new("-c"),
        OsStr::new("core.hooksPath=/dev/null"),
        OsStr::new("commit-tree"),
        OsStr::new(tree_oid),
    ];
    for parent in parents {
        args.push(OsStr::new("-p"));
        args.push(OsStr::new(parent));
    }
    args.push(OsStr::new("-m"));
    args.push(OsStr::new(message));

    let out = git.run_with_env_and_stdin(GitMode::Mutating, tmp_bare_dir, &envs, &args, &[])?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git commit-tree failed: {}",
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

fn encode_nul_paths(paths: &[PathBuf]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in paths {
        buf.extend_from_slice(p.as_os_str().as_bytes());
        buf.push(0);
    }
    buf
}

// ---------------------------------------------------------------------------
// Reflog, `refs/worktree/*`, Reachability & Thin Prerequisites
// ---------------------------------------------------------------------------

fn collect_surviving_ref_oids(
    git: &GitRunner,
    common_dir: &Path,
    baseline_oid: &str,
    branch_reflog_name: Option<&str>,
) -> Result<BTreeSet<String>, GroveError> {
    let mut oids = BTreeSet::new();
    oids.insert(baseline_oid.to_string());

    let out = git.run_checked(
        GitMode::ReadOnly,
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

    if let Some(branch) = branch_reflog_name {
        let full_ref = if branch.starts_with("refs/") {
            branch.to_string()
        } else {
            format!("refs/heads/{branch}")
        };
        let reflog_out = git.run(
            GitMode::ReadOnly,
            common_dir,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                common_dir.as_os_str(),
                OsStr::new("reflog"),
                OsStr::new("show"),
                OsStr::new("--format=%H"),
                OsStr::new(&full_ref),
                OsStr::new("--"),
            ],
        )?;
        if reflog_out.status.success() {
            for line in reflog_out.stdout_lossy().lines() {
                let oid = line.trim();
                if commit_exists(git, common_dir, oid)? {
                    oids.insert(oid.to_string());
                }
            }
        }
    }

    Ok(oids)
}

fn is_commit_reachable_from_any(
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
        GitMode::ReadOnly,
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

fn filter_unreachable_commits_in_wt(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
    candidates: &[String],
    surviving_oids: &BTreeSet<String>,
) -> Result<Vec<String>, GroveError> {
    let cwd = work_tree.unwrap_or(gitdir);
    let mut valid_candidates = Vec::new();
    let mut seen = HashSet::new();
    for oid in candidates {
        if seen.insert(oid.clone()) && commit_exists_in_wt(git, gitdir, work_tree, oid)? {
            valid_candidates.push(oid.clone());
        }
    }
    if valid_candidates.is_empty() {
        return Ok(Vec::new());
    }
    if surviving_oids.is_empty() {
        return Ok(valid_candidates);
    }

    let mut stdin = String::new();
    for c in &valid_candidates {
        stdin.push_str(c);
        stdin.push('\n');
    }
    for s in surviving_oids {
        stdin.push('^');
        stdin.push_str(s);
        stdin.push('\n');
    }
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([OsStr::new("rev-list"), OsStr::new("--stdin")]);
    let out = git.run_with_stdin(GitMode::PreTrust, cwd, &args, stdin.as_bytes())?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "git rev-list unreachable filter failed: {}",
            out.stderr_lossy().trim()
        )));
    }

    let unreachable_set: HashSet<String> = out
        .stdout_lossy()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    Ok(valid_candidates
        .into_iter()
        .filter(|c| unreachable_set.contains(c))
        .collect())
}

const REFLOG_REDUCE_CHUNK_SIZE: usize = 200;

fn reduce_independent_tips(
    git: &GitRunner,
    gitdir: &Path,
    commits: &[String],
) -> Result<Vec<String>, GroveError> {
    reduce_independent_tips_with(commits, REFLOG_REDUCE_CHUNK_SIZE, |chunk| {
        run_merge_base_independent(git, gitdir, chunk)
    })
}

fn reduce_independent_tips_with<F>(
    commits: &[String],
    chunk_size: usize,
    mut reduce_chunk: F,
) -> Result<Vec<String>, GroveError>
where
    F: FnMut(&[String]) -> Result<Vec<String>, GroveError>,
{
    let mut current: Vec<String> = commits.to_vec();
    current.sort();
    current.dedup();
    if current.len() <= 1 {
        return Ok(current);
    }
    let chunk_size = chunk_size.max(2);
    while current.len() > chunk_size {
        let prev_len = current.len();
        let mut next = Vec::new();
        for chunk in current.chunks(chunk_size) {
            next.extend(reduce_chunk(chunk)?);
        }
        next.sort();
        next.dedup();
        current = next;
        if current.len() >= prev_len {
            return Ok(current);
        }
    }
    reduce_chunk(&current)
}

fn run_merge_base_independent(
    git: &GitRunner,
    gitdir: &Path,
    commits: &[String],
) -> Result<Vec<String>, GroveError> {
    if commits.len() <= 1 {
        return Ok(commits.to_vec());
    }
    let mut args: Vec<&OsStr> = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
        OsStr::new("merge-base"),
        OsStr::new("--independent"),
    ];
    for c in commits {
        args.push(OsStr::new(c));
    }
    let out = git.run_checked(GitMode::ReadOnly, gitdir, &args)?;
    let mut tips: Vec<String> = out
        .stdout_lossy()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    tips.sort();
    tips.dedup();
    Ok(tips)
}

#[allow(clippy::too_many_arguments)]
fn collect_unreachable_reflog_and_worktree_refs(
    git: &GitRunner,
    active_gitdir: &Path,
    admin_backup_dir: Option<&Path>,
    tmp_bare_dir: &Path,
    head_oid: Option<&str>,
    surviving_oids: &BTreeSet<String>,
    candidate_refs: &mut BTreeMap<String, String>,
) -> Result<(), GroveError> {
    collect_unreachable_reflog_and_worktree_refs_in_wt(
        git,
        active_gitdir,
        None,
        admin_backup_dir,
        tmp_bare_dir,
        head_oid,
        surviving_oids,
        candidate_refs,
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_unreachable_reflog_and_worktree_refs_in_wt(
    git: &GitRunner,
    active_gitdir: &Path,
    work_tree: Option<&Path>,
    admin_backup_dir: Option<&Path>,
    tmp_bare_dir: &Path,
    head_oid: Option<&str>,
    surviving_oids: &BTreeSet<String>,
    candidate_refs: &mut BTreeMap<String, String>,
) -> Result<(), GroveError> {
    let cwd = work_tree.unwrap_or(active_gitdir);
    let mut reflog_candidates = Vec::new();
    if head_oid.is_some() {
        let mut args = vec![
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
        ];
        if let Some(wt) = work_tree {
            args.push(OsStr::new("--work-tree"));
            args.push(wt.as_os_str());
        }
        args.extend([
            OsStr::new("reflog"),
            OsStr::new("show"),
            OsStr::new("--format=%H"),
            OsStr::new("HEAD"),
            OsStr::new("--"),
        ]);
        let out = git.run(GitMode::ReadOnly, cwd, &args)?;
        if out.status.success() {
            for line in out.stdout_lossy().lines() {
                let oid = line.trim();
                if !oid.is_empty() {
                    reflog_candidates.push(oid.to_string());
                }
            }
        }
    }

    let mut worktree_ref_pairs: BTreeMap<String, String> = BTreeMap::new();
    let mut wt_ref_args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        active_gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        wt_ref_args.push(OsStr::new("--work-tree"));
        wt_ref_args.push(wt.as_os_str());
    }
    wt_ref_args.extend([
        OsStr::new("for-each-ref"),
        OsStr::new("--format=%(objectname)%00%(refname)"),
        OsStr::new("refs/worktree"),
    ]);
    let wt_refs_out = git.run(GitMode::ReadOnly, cwd, &wt_ref_args)?;
    if wt_refs_out.status.success() {
        parse_worktree_ref_dump(&wt_refs_out.stdout, &mut worktree_ref_pairs);
    }

    if let Some(backup) = admin_backup_dir {
        if let Ok(backup_root) = SafeRoot::open(backup) {
            if backup_root
                .lstat_kind(Path::new(REFLOG_DUMP_FILENAME))?
                .is_some()
            {
                let bytes = backup_root
                    .read_capped(Path::new(REFLOG_DUMP_FILENAME), MAX_ADMIN_INDEX_BYTES)?;
                for line in bytes.split(|&b| b == b'\n') {
                    let oid_part = line.split(|&b| b == 0).next().unwrap_or(b"");
                    if let Ok(oid) = std::str::from_utf8(oid_part) {
                        let oid = oid.trim();
                        if !oid.is_empty() {
                            reflog_candidates.push(oid.to_string());
                        }
                    }
                }
            }
            if backup_root
                .lstat_kind(Path::new(WORKTREE_REFS_DUMP_FILENAME))?
                .is_some()
            {
                let bytes = backup_root.read_capped(
                    Path::new(WORKTREE_REFS_DUMP_FILENAME),
                    MAX_ADMIN_INDEX_BYTES,
                )?;
                parse_worktree_ref_dump(&bytes, &mut worktree_ref_pairs);
            }
        }
    }

    // Check `refs/worktree/*` first.
    let wt_oids: Vec<String> = worktree_ref_pairs.values().cloned().collect();
    let unreachable_wt_oids: HashSet<String> =
        filter_unreachable_commits_in_wt(git, tmp_bare_dir, None, &wt_oids, surviving_oids)?
            .into_iter()
            .collect();
    for (refname, oid) in worktree_ref_pairs {
        if unreachable_wt_oids.contains(&oid) {
            if let Some(suffix) = refname.strip_prefix("refs/worktree/") {
                let target_ref = format!("refs/grove/worktree/{suffix}");
                if is_valid_refname(git, &target_ref)? {
                    candidate_refs.insert(target_ref, oid);
                }
            }
        }
    }

    // Reflog commits already covered by surviving refs OR unreachable `refs/worktree/*` need no duplicate.
    let mut reflog_excl = surviving_oids.clone();
    for oid in candidate_refs.values() {
        reflog_excl.insert(oid.clone());
    }
    let unreachable_reflog = filter_unreachable_commits_in_wt(
        git,
        tmp_bare_dir,
        None,
        &reflog_candidates,
        &reflog_excl,
    )?;
    let independent_tips = reduce_independent_tips(git, tmp_bare_dir, &unreachable_reflog)?;
    for (idx, tip) in independent_tips.into_iter().enumerate() {
        candidate_refs.insert(format!("refs/grove/reflog/{idx}"), tip);
    }

    Ok(())
}

fn parse_worktree_ref_dump(bytes: &[u8], out: &mut BTreeMap<String, String>) {
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |&b| b == 0);
        let Some(oid_bytes) = parts.next() else {
            continue;
        };
        let Some(ref_bytes) = parts.next() else {
            continue;
        };
        if let (Ok(oid), Ok(refname)) = (
            std::str::from_utf8(oid_bytes),
            std::str::from_utf8(ref_bytes),
        ) {
            let oid = oid.trim();
            let refname = refname.trim();
            if !oid.is_empty() && refname.starts_with("refs/worktree/") {
                out.entry(refname.to_string())
                    .or_insert_with(|| oid.to_string());
            }
        }
    }
}

fn is_valid_refname(git: &GitRunner, refname: &str) -> Result<bool, GroveError> {
    if refname.is_empty() || refname.starts_with('-') || refname.contains('\0') {
        return Ok(false);
    }
    let out = git.run_strs(
        GitMode::ReadOnly,
        Path::new("/"),
        &["check-ref-format", refname],
    )?;
    Ok(out.status.success())
}

fn select_baseline_merge_base(
    git: &GitRunner,
    tmp_bare_dir: &Path,
    head_oid: &str,
    baseline_oid: &str,
) -> Result<Vec<String>, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        tmp_bare_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            tmp_bare_dir.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new(head_oid),
            OsStr::new(baseline_oid),
        ],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mb = out.stdout_lossy().trim().to_string();
    if mb.is_empty() {
        return Ok(Vec::new());
    }
    if is_oid_ancestor(git, tmp_bare_dir, &mb, baseline_oid)? {
        Ok(vec![mb])
    } else {
        Ok(Vec::new())
    }
}

fn is_oid_ancestor(
    git: &GitRunner,
    gitdir: &Path,
    candidate: &str,
    ancestor_of: &str,
) -> Result<bool, GroveError> {
    if candidate == ancestor_of {
        return Ok(true);
    }
    let out = git.run(
        GitMode::ReadOnly,
        gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new("--is-ancestor"),
            OsStr::new(candidate),
            OsStr::new(ancestor_of),
        ],
    )?;
    Ok(out.status.success())
}

fn filter_non_ancestor_refs(
    git: &GitRunner,
    tmp_bare_dir: &Path,
    candidate_refs: &BTreeMap<String, String>,
    prerequisite_oids: &[String],
) -> Result<BTreeMap<String, String>, GroveError> {
    let mut kept = BTreeMap::new();
    for (ref_name, oid) in candidate_refs {
        let mut covered = false;
        for prereq in prerequisite_oids {
            if is_oid_ancestor(git, tmp_bare_dir, oid, prereq)? {
                covered = true;
                break;
            }
        }
        if !covered {
            kept.insert(ref_name.clone(), oid.clone());
        }
    }
    Ok(kept)
}

fn run_git_checked_with_stdin(
    git: &GitRunner,
    mode: GitMode,
    cwd: &Path,
    args: &[&OsStr],
    stdin_bytes: &[u8],
) -> Result<crate::git::GitOutput, GroveError> {
    let output = git.run_with_stdin(mode, cwd, args, stdin_bytes)?;
    if !output.status.success() {
        let rendered_args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        return Err(GroveError::Operational(format!(
            "git {} failed (status={}): {}",
            rendered_args.join(" "),
            output.status,
            output.stderr_lossy().trim()
        )));
    }
    Ok(output)
}

fn build_rev_list_stdin<'a, I>(refs: I, prerequisite_oids: &[String]) -> Result<String, GroveError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut stdin = String::new();
    for r in refs {
        if r.is_empty() || r.starts_with('-') || r.contains(['\n', '\r', '\0']) {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid ref name for rev-list stdin: {r:?}"
            )));
        }
        stdin.push_str(r);
        stdin.push('\n');
    }
    for prereq in prerequisite_oids {
        if prereq.is_empty() || prereq.starts_with('-') || prereq.contains(['\n', '\r', '\0']) {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid prerequisite OID for rev-list stdin: {prereq:?}"
            )));
        }
        stdin.push('^');
        stdin.push_str(prereq);
        stdin.push('\n');
    }
    Ok(stdin)
}

fn write_refs_in_bare_repo(
    git: &GitRunner,
    bare_dir: &Path,
    refs: &BTreeMap<String, String>,
) -> Result<(), GroveError> {
    if refs.is_empty() {
        return Ok(());
    }
    let mut stdin = String::new();
    for (ref_name, oid) in refs {
        if ref_name.is_empty()
            || ref_name.starts_with('-')
            || ref_name.contains(['\n', '\r', '\0', ' '])
            || oid.is_empty()
            || oid.contains(['\n', '\r', '\0', ' '])
        {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid ref update entry: {ref_name:?} -> {oid:?}"
            )));
        }
        stdin.push_str("update ");
        stdin.push_str(ref_name);
        stdin.push(' ');
        stdin.push_str(oid);
        stdin.push('\n');
    }
    run_git_checked_with_stdin(
        git,
        GitMode::Mutating,
        bare_dir,
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("--git-dir"),
            bare_dir.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("update-ref"),
            OsStr::new("--stdin"),
        ],
        stdin.as_bytes(),
    )?;
    Ok(())
}

fn create_bundle_from_bare(
    git: &GitRunner,
    bare_dir: &Path,
    bundle_path: &Path,
    refs: &BTreeMap<String, String>,
    prerequisite_oids: &[String],
) -> Result<(), GroveError> {
    let stdin = build_rev_list_stdin(refs.keys().map(String::as_str), prerequisite_oids)?;
    run_git_checked_with_stdin(
        git,
        GitMode::Mutating,
        bare_dir,
        &[
            OsStr::new("--no-optional-locks"),
            OsStr::new("--git-dir"),
            bare_dir.as_os_str(),
            OsStr::new("-c"),
            OsStr::new("core.hooksPath=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("core.fsmonitor=false"),
            OsStr::new("bundle"),
            OsStr::new("create"),
            OsStr::new("-q"),
            bundle_path.as_os_str(),
            OsStr::new("--stdin"),
        ],
        stdin.as_bytes(),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// LFS Object Copy
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn copy_bundle_lfs_objects(
    git: &GitRunner,
    bare_dir: &Path,
    lfs_src_dir: &Path,
    refs: &BTreeMap<String, String>,
    prerequisite_oids: &[String],
    is_partial: bool,
    staging_root: &SafeRoot,
    out_lfs_objects: &mut Vec<String>,
) -> Result<(), GroveError> {
    let stdin = build_rev_list_stdin(refs.keys().map(String::as_str), prerequisite_oids)?;
    let mut rev_args: Vec<&OsStr> = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        bare_dir.as_os_str(),
        OsStr::new("rev-list"),
        OsStr::new("--objects"),
    ];
    if is_partial {
        rev_args.push(OsStr::new("--missing=print"));
    }
    rev_args.push(OsStr::new("--stdin"));
    let rev_out = run_git_checked_with_stdin(
        git,
        GitMode::ReadOnly,
        bare_dir,
        &rev_args,
        stdin.as_bytes(),
    )?;

    let mut check_stdin = String::new();
    for line in rev_out.stdout_lossy().lines() {
        if line.starts_with('?') {
            continue;
        }
        if let Some(oid) = line.split_whitespace().next() {
            if !oid.is_empty() {
                check_stdin.push_str(oid);
                check_stdin.push('\n');
            }
        }
    }
    if check_stdin.is_empty() {
        return Ok(());
    }

    let check_out = git.run_with_stdin(
        GitMode::ReadOnly,
        bare_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            bare_dir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("--batch-check"),
        ],
        check_stdin.as_bytes(),
    )?;
    if !check_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git cat-file --batch-check for LFS scan failed: {}",
            check_out.stderr_lossy().trim()
        )));
    }

    let mut small_blobs = String::new();
    for line in check_out.stdout_lossy().lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 3 && parts[1] == "blob" {
            if let Ok(size) = parts[2].parse::<u64>() {
                if size <= MAX_LFS_POINTER_BYTES {
                    small_blobs.push_str(parts[0]);
                    small_blobs.push('\n');
                }
            }
        }
    }
    if small_blobs.is_empty() {
        return Ok(());
    }

    let batch_out = git.run_with_stdin(
        GitMode::ReadOnly,
        bare_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            bare_dir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("--batch"),
        ],
        small_blobs.as_bytes(),
    )?;
    if !batch_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git cat-file --batch for LFS scan failed: {}",
            batch_out.stderr_lossy().trim()
        )));
    }

    let lfs_oids = parse_lfs_pointers_from_batch(&batch_out.stdout);
    if lfs_oids.is_empty() {
        return Ok(());
    }

    let lfs_src_root = SafeRoot::open(lfs_src_dir)?;
    for oid in lfs_oids {
        let rel = PathBuf::from(&oid[..2]).join(&oid[2..4]).join(&oid);
        if matches!(
            lfs_src_root.lstat_kind(&rel)?,
            Some((_, SafeFileType::Regular))
        ) {
            let mut ignored_total = 0u64;
            let dst_rel = Path::new("lfs").join(&rel);
            staging_root.stream_copy_from_root(
                &dst_rel,
                &lfs_src_root,
                &rel,
                0o600,
                true,
                &mut ignored_total,
                None,
                "lfs object",
            )?;
            out_lfs_objects.push(oid);
        }
    }
    Ok(())
}

fn parse_lfs_pointers_from_batch(batch_stdout: &[u8]) -> BTreeSet<String> {
    let mut oids = BTreeSet::new();
    let mut pos = 0usize;
    while pos < batch_stdout.len() {
        let Some(nl_rel) = batch_stdout[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let header = &batch_stdout[pos..pos + nl_rel];
        pos += nl_rel + 1;

        let Ok(header_str) = std::str::from_utf8(header) else {
            break;
        };
        let parts: Vec<&str> = header_str.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            continue;
        }
        let Ok(size) = parts[2].parse::<usize>() else {
            break;
        };
        if pos.saturating_add(size) > batch_stdout.len() {
            break;
        }
        let body = &batch_stdout[pos..pos + size];
        pos += size;
        if pos < batch_stdout.len() && batch_stdout[pos] == b'\n' {
            pos += 1;
        }

        if let Ok(text) = std::str::from_utf8(body) {
            if let Some(oid) = extract_lfs_pointer_sha256(text) {
                oids.insert(oid);
            }
        }
    }
    oids
}

fn extract_lfs_pointer_sha256(text: &str) -> Option<String> {
    let mut has_version = false;
    let mut found_oid = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "version https://git-lfs.github.com/spec/v1" {
            has_version = true;
        } else if let Some(hex) = trimmed.strip_prefix("oid sha256:") {
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                found_oid = Some(hex.to_ascii_lowercase());
            }
        }
    }
    if has_version {
        found_oid
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Submodules, Standalone Nested `.git` Repos, and Bucket-3/4 `files/`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NestedKind {
    Submodule,
    Standalone,
}

#[allow(clippy::too_many_arguments)]
fn rescue_submodules_and_nested_repos(
    req: &RescueRequest<'_>,
    active_gitdir: &Path,
    wt: &Path,
    wt_root: &SafeRoot,
    classified: Option<&ClassifiedIgnored>,
    extra_nested_repos: &[PathBuf],
    tmp_work_dir: &Path,
    staging_dir: &Path,
    staging_root: &SafeRoot,
    total_rescued_bytes: &mut u64,
    cap_bytes: Option<u64>,
    rescued_files: &mut Vec<String>,
    rescued_symlinks: &mut Vec<RescuedSymlink>,
    rescued_nested_repos: &mut Vec<RescuedNestedRepo>,
) -> Result<(), GroveError> {
    let mut targets: BTreeMap<PathBuf, NestedKind> = BTreeMap::new();

    for sub_rel in discover_initialized_submodules(req.git, active_gitdir, wt, wt_root)? {
        targets.insert(sub_rel, NestedKind::Submodule);
    }

    if let Some(c) = classified {
        for nested_rel in &c.nested_git_repos {
            targets
                .entry(nested_rel.clone())
                .or_insert(NestedKind::Standalone);
        }
    }
    for nested_rel in extra_nested_repos {
        targets
            .entry(nested_rel.clone())
            .or_insert(NestedKind::Standalone);
    }

    let mut visited_gitdirs = HashSet::new();
    let mut nested_idx = 0usize;

    for (rel, kind) in targets {
        let rel_str = path_to_utf8_str(&rel, "nested repository path")?;
        let Some(sub_gitdir) = resolve_nested_gitdir(wt, wt_root, &rel)? else {
            continue;
        };
        if !sub_gitdir.is_dir() {
            return Err(GroveError::SafetyRefusal(format!(
                "nested repository `{rel_str}` points to missing gitdir {}",
                sub_gitdir.display()
            )));
        }
        if !visited_gitdirs.insert(sub_gitdir.clone()) {
            continue;
        }
        let sub_wt = canonicalize_best_effort(&wt.join(&rel));
        let sub_wt_root = SafeRoot::open(&sub_wt)?;

        ensure_nested_repo_clean(req.git, &sub_gitdir, &sub_wt, rel_str)?;

        let sub_classified =
            classify_ignored_files(req.git, &sub_gitdir, &sub_wt, None, req.cleanup, &[])?;
        validate_classified_preflight(&sub_classified, req.skip_special_files)?;

        copy_classified_files_and_symlinks(
            &sub_wt_root,
            &rel,
            &sub_classified.auto_archivable,
            &sub_classified.unknown_or_modified_files,
            &sub_classified.unknown_or_modified_symlinks,
            req.secret_mode,
            staging_root,
            total_rescued_bytes,
            cap_bytes,
            rescued_files,
            rescued_symlinks,
        )?;

        let remote_url = query_nested_remote_url(req.git, &sub_gitdir, &sub_wt)?;
        let bundle_rel = encode_nested_bundle_rel(rel_str);
        nested_idx += 1;

        let exported = export_and_verify_nested_bundle(
            req.git,
            &sub_gitdir,
            &sub_wt,
            kind,
            tmp_work_dir,
            nested_idx,
            staging_dir,
            staging_root,
            Path::new(&bundle_rel),
        )?;

        if exported {
            rescued_nested_repos.push(RescuedNestedRepo {
                rel_path: rel_str.to_string(),
                bundle: bundle_rel,
                remote_url,
            });
        }
    }

    Ok(())
}

pub(crate) fn discover_initialized_submodules(
    git: &GitRunner,
    active_gitdir: &Path,
    wt: &Path,
    wt_root: &SafeRoot,
) -> Result<Vec<PathBuf>, GroveError> {
    if !active_gitdir.join("index").is_file() {
        return Ok(Vec::new());
    }
    let out = git.run_checked(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("--git-dir"),
            active_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            wt.as_os_str(),
            OsStr::new("ls-files"),
            OsStr::new("--stage"),
            OsStr::new("-z"),
        ],
    )?;

    let mut subs = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = &rec[..tab_pos];
        let path_bytes = &rec[tab_pos + 1..];
        if !meta.starts_with(b"160000 ") {
            continue;
        }
        let path_str = std::str::from_utf8(path_bytes).map_err(|_| {
            GroveError::SafetyRefusal(format!(
                "refusing non-UTF-8 submodule path: {}",
                String::from_utf8_lossy(path_bytes)
            ))
        })?;
        let rel = PathBuf::from(path_str);
        if wt_root.lstat_kind(&rel.join(".git"))?.is_some() {
            subs.push(rel);
        }
    }
    subs.sort();
    subs.dedup();
    Ok(subs)
}

pub(crate) fn resolve_nested_gitdir(
    wt: &Path,
    wt_root: &SafeRoot,
    rel: &Path,
) -> Result<Option<PathBuf>, GroveError> {
    let dot_git_rel = rel.join(".git");
    match wt_root.lstat_kind(&dot_git_rel)? {
        Some((_, SafeFileType::Dir)) => Ok(Some(canonicalize_best_effort(&wt.join(dot_git_rel)))),
        Some((_, SafeFileType::Regular)) => {
            let bytes = wt_root.read_capped(&dot_git_rel, MAX_GITDIR_POINTER_BYTES)?;
            let line = trim_line_endings(&bytes);
            let Some(target_bytes) = line.strip_prefix(b"gitdir:") else {
                return Err(GroveError::SafetyRefusal(format!(
                    "malformed .git pointer file at {}",
                    wt.join(&dot_git_rel).display()
                )));
            };
            let target_str = std::str::from_utf8(target_bytes).map_err(|_| {
                GroveError::SafetyRefusal(format!(
                    "non-UTF-8 gitdir pointer at {}",
                    wt.join(&dot_git_rel).display()
                ))
            })?;
            let target = Path::new(target_str.trim());
            let resolved = if target.is_absolute() {
                target.to_path_buf()
            } else {
                wt.join(rel).join(target)
            };
            Ok(Some(canonicalize_best_effort(&resolved)))
        }
        Some((_, other)) => Err(GroveError::SafetyRefusal(format!(
            "refusing non-regular/non-directory .git entry at {} ({other:?})",
            wt.join(&dot_git_rel).display()
        ))),
        None => Ok(None),
    }
}

pub(crate) fn ensure_nested_repo_clean(
    git: &GitRunner,
    sub_gitdir: &Path,
    sub_wt: &Path,
    rel_display: &str,
) -> Result<(), GroveError> {
    let mut status_args = GitRunner::nested_repo_args(sub_gitdir, sub_wt);
    status_args.extend(
        [
            "-c",
            "status.showUntrackedFiles=all",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ]
        .map(OsString::from),
    );
    let status_refs: Vec<&OsStr> = status_args.iter().map(OsString::as_os_str).collect();
    let status_out =
        git.without_transports()
            .run_checked(GitMode::PreTrust, sub_wt, &status_refs)?;
    if !status_out.stdout.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing rescue: nested repository `{rel_display}` has uncommitted or untracked changes"
        )));
    }
    let flagged = detect_flagged_edits_with_trust(git, sub_gitdir, sub_wt, false)?;
    if !flagged.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing rescue: nested repository `{rel_display}` has modified flagged edits"
        )));
    }
    Ok(())
}

fn query_nested_remote_url(
    git: &GitRunner,
    sub_gitdir: &Path,
    sub_wt: &Path,
) -> Result<Option<String>, GroveError> {
    let origin_out = git.run(
        GitMode::PreTrust,
        sub_wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            sub_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            sub_wt.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--get"),
            OsStr::new("remote.origin.url"),
        ],
    )?;
    if origin_out.status.success() {
        let url = origin_out.stdout_lossy().trim().to_string();
        if !url.is_empty() {
            return Ok(Some(url));
        }
    }

    let remotes_out = git.run(
        GitMode::PreTrust,
        sub_wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            sub_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            sub_wt.as_os_str(),
            OsStr::new("remote"),
        ],
    )?;
    if remotes_out.status.success() {
        if let Some(first_remote) = remotes_out
            .stdout_lossy()
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
        {
            let key = format!("remote.{first_remote}.url");
            let out = git.run(
                GitMode::PreTrust,
                sub_wt,
                &[
                    OsStr::new("--no-replace-objects"),
                    OsStr::new("--git-dir"),
                    sub_gitdir.as_os_str(),
                    OsStr::new("--work-tree"),
                    sub_wt.as_os_str(),
                    OsStr::new("config"),
                    OsStr::new("--get"),
                    OsStr::new(&key),
                ],
            )?;
            if out.status.success() {
                let url = out.stdout_lossy().trim().to_string();
                if !url.is_empty() {
                    return Ok(Some(url));
                }
            }
        }
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn export_and_verify_nested_bundle(
    git: &GitRunner,
    sub_gitdir: &Path,
    sub_wt: &Path,
    kind: NestedKind,
    tmp_work_dir: &Path,
    idx: usize,
    staging_dir: &Path,
    staging_root: &SafeRoot,
    bundle_rel: &Path,
) -> Result<bool, GroveError> {
    let sub_common_out = git.run_checked(
        GitMode::PreTrust,
        sub_wt,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            sub_gitdir.as_os_str(),
            OsStr::new("--work-tree"),
            sub_wt.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    let sub_common_raw = sub_common_out.stdout_lossy();
    let sub_common_dir =
        canonicalize_best_effort(Path::new(sub_common_raw.trim_end_matches(['\r', '\n'])));
    let sub_objects_dir = sub_common_dir.join("objects");

    let sub_head_oid = resolve_head_oid_pretrust_in_wt(git, sub_gitdir, Some(sub_wt))?;
    let sub_refs = list_all_refs_in_repo(git, sub_gitdir, Some(sub_wt))?;

    if kind == NestedKind::Submodule {
        let mut remote_oids = BTreeSet::new();
        let mut local_candidates = Vec::new();
        if let Some(ref h) = sub_head_oid {
            local_candidates.push(h.clone());
        }
        for (refname, oid) in &sub_refs {
            if refname.starts_with("refs/remotes/") {
                remote_oids.insert(oid.clone());
            } else {
                local_candidates.push(oid.clone());
            }
        }
        let reflog_out = git.run(
            GitMode::PreTrust,
            sub_wt,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                sub_gitdir.as_os_str(),
                OsStr::new("--work-tree"),
                sub_wt.as_os_str(),
                OsStr::new("reflog"),
                OsStr::new("show"),
                OsStr::new("--format=%H"),
                OsStr::new("HEAD"),
                OsStr::new("--"),
            ],
        )?;
        if reflog_out.status.success() {
            for line in reflog_out.stdout_lossy().lines() {
                let oid = line.trim();
                if !oid.is_empty() {
                    local_candidates.push(oid.to_string());
                }
            }
        }
        if !remote_oids.is_empty() {
            let unpushed = filter_unreachable_commits_in_wt(
                git,
                sub_gitdir,
                Some(sub_wt),
                &local_candidates,
                &remote_oids,
            )?;
            if unpushed.is_empty() {
                return Ok(false);
            }
        }
    }

    if sub_head_oid.is_none() && sub_refs.is_empty() {
        return Ok(false);
    }

    let object_format = query_object_format(git, &sub_common_dir)?;
    let is_shallow = query_is_shallow_in_wt(git, sub_gitdir, Some(sub_wt))?;
    let is_partial = query_is_partial_clone(git, &sub_common_dir)?;

    let nested_bare = tmp_work_dir.join(format!("nested-{idx}.git"));
    create_private_dir_exclusive(&nested_bare)?;
    init_bare_repo(git, &nested_bare, &object_format)?;
    configure_alternates(&nested_bare, &sub_objects_dir)?;
    if is_shallow {
        let _ = copy_and_parse_shallow(git, &sub_common_dir, &nested_bare)?;
    }

    let mut expected_refs: BTreeMap<String, String> = BTreeMap::new();
    let mut surviving_for_reflog = BTreeSet::new();

    for (refname, oid) in &sub_refs {
        if refname.starts_with("refs/worktree/") {
            continue;
        }
        if commit_exists(git, &nested_bare, oid)? {
            git.run_checked(
                GitMode::Mutating,
                &nested_bare,
                &[
                    OsStr::new("--no-optional-locks"),
                    OsStr::new("--git-dir"),
                    nested_bare.as_os_str(),
                    OsStr::new("-c"),
                    OsStr::new("core.hooksPath=/dev/null"),
                    OsStr::new("update-ref"),
                    OsStr::new(refname),
                    OsStr::new(oid),
                ],
            )?;
            expected_refs.insert(refname.clone(), oid.clone());
            surviving_for_reflog.insert(oid.clone());
        }
    }

    if let Some(ref h) = sub_head_oid {
        if let Some(sym_branch) = query_symbolic_head_branch_in_wt(git, sub_gitdir, Some(sub_wt))? {
            let full_branch = if sym_branch.starts_with("refs/") {
                sym_branch
            } else {
                format!("refs/heads/{sym_branch}")
            };
            if expected_refs.contains_key(&full_branch) {
                git.run_checked(
                    GitMode::Mutating,
                    &nested_bare,
                    &[
                        OsStr::new("--no-optional-locks"),
                        OsStr::new("--git-dir"),
                        nested_bare.as_os_str(),
                        OsStr::new("-c"),
                        OsStr::new("core.hooksPath=/dev/null"),
                        OsStr::new("symbolic-ref"),
                        OsStr::new("HEAD"),
                        OsStr::new(&full_branch),
                    ],
                )?;
                expected_refs.insert("HEAD".to_string(), h.clone());
            } else {
                git.run_checked(
                    GitMode::Mutating,
                    &nested_bare,
                    &[
                        OsStr::new("--no-optional-locks"),
                        OsStr::new("--git-dir"),
                        nested_bare.as_os_str(),
                        OsStr::new("-c"),
                        OsStr::new("core.hooksPath=/dev/null"),
                        OsStr::new("update-ref"),
                        OsStr::new("--no-deref"),
                        OsStr::new("HEAD"),
                        OsStr::new(h),
                    ],
                )?;
                expected_refs.insert("HEAD".to_string(), h.clone());
            }
        } else {
            git.run_checked(
                GitMode::Mutating,
                &nested_bare,
                &[
                    OsStr::new("--no-optional-locks"),
                    OsStr::new("--git-dir"),
                    nested_bare.as_os_str(),
                    OsStr::new("-c"),
                    OsStr::new("core.hooksPath=/dev/null"),
                    OsStr::new("update-ref"),
                    OsStr::new("--no-deref"),
                    OsStr::new("HEAD"),
                    OsStr::new(h),
                ],
            )?;
            expected_refs.insert("HEAD".to_string(), h.clone());
        }
        surviving_for_reflog.insert(h.clone());
    }

    let mut extra_refs = BTreeMap::new();
    collect_unreachable_reflog_and_worktree_refs_in_wt(
        git,
        sub_gitdir,
        Some(sub_wt),
        None,
        &nested_bare,
        sub_head_oid.as_deref(),
        &surviving_for_reflog,
        &mut extra_refs,
    )?;
    for (refname, oid) in extra_refs {
        git.run_checked(
            GitMode::Mutating,
            &nested_bare,
            &[
                OsStr::new("--no-optional-locks"),
                OsStr::new("--git-dir"),
                nested_bare.as_os_str(),
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("update-ref"),
                OsStr::new(&refname),
                OsStr::new(&oid),
            ],
        )?;
        expected_refs.insert(refname, oid);
    }

    if expected_refs.is_empty() {
        return Ok(false);
    }

    let nested_dir = staging_dir.join("nested");
    ensure_private_dir(&nested_dir)?;
    let bundle_path = staging_dir.join(bundle_rel);

    let mut bundle_args: Vec<OsString> = vec![
        OsStr::new("--no-optional-locks").to_os_string(),
        OsStr::new("--git-dir").to_os_string(),
        nested_bare.as_os_str().to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("core.hooksPath=/dev/null").to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("core.fsmonitor=false").to_os_string(),
        OsStr::new("bundle").to_os_string(),
        OsStr::new("create").to_os_string(),
        OsStr::new("-q").to_os_string(),
        bundle_path.as_os_str().to_os_string(),
        OsStr::new("--all").to_os_string(),
    ];
    if expected_refs.contains_key("HEAD") {
        bundle_args.push(OsStr::new("HEAD").to_os_string());
    }
    let arg_refs: Vec<&OsStr> = bundle_args.iter().map(OsString::as_os_str).collect();
    git.run_checked(GitMode::Mutating, &nested_bare, &arg_refs)?;
    staging_root.fsync_regular_file(bundle_rel)?;

    // Deep verify nested bundle against a fresh verify bare repo.
    let tmp_verify = PrivateTempDir::new("grove-verify-nested")?;
    let verify_bare = tmp_verify.path().join("verify-nested.git");
    create_private_dir_exclusive(&verify_bare)?;
    init_bare_repo(git, &verify_bare, &object_format)?;
    if is_shallow || is_partial {
        configure_alternates(&verify_bare, &sub_objects_dir)?;
        if is_shallow {
            let shallow_src = sub_common_dir.join("shallow");
            if shallow_src.is_file() {
                let bytes = SafeRoot::open(&sub_common_dir)?
                    .read_capped(Path::new("shallow"), MAX_SHALLOW_FILE_BYTES)?;
                SafeRoot::open(&verify_bare)?.write_atomic_replace(
                    Path::new("shallow"),
                    &bytes,
                    0o600,
                    true,
                )?;
            }
        }
    }

    verify_bundle_in_bare(
        git,
        &verify_bare,
        &bundle_path,
        &expected_refs,
        &[],
        is_partial,
    )?;

    Ok(true)
}

fn list_all_refs_in_repo(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
) -> Result<BTreeMap<String, String>, GroveError> {
    let cwd = work_tree.unwrap_or(gitdir);
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([
        OsStr::new("for-each-ref"),
        OsStr::new("--format=%(objectname)%00%(refname)"),
    ]);
    let out = git.run_checked(GitMode::PreTrust, cwd, &args)?;
    let mut map = BTreeMap::new();
    for line in out.stdout.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, |&b| b == 0);
        if let (Some(oid_b), Some(ref_b)) = (parts.next(), parts.next()) {
            if let (Ok(oid), Ok(refname)) = (std::str::from_utf8(oid_b), std::str::from_utf8(ref_b))
            {
                let oid = oid.trim();
                let refname = refname.trim();
                if !oid.is_empty() && !refname.is_empty() {
                    map.insert(refname.to_string(), oid.to_string());
                }
            }
        }
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
fn copy_classified_files_and_symlinks(
    src_root: &SafeRoot,
    rel_prefix: &Path,
    bucket3_files: &[PathBuf],
    bucket4_files: &[PathBuf],
    symlinks: &[(PathBuf, PathBuf)],
    secret_mode: u32,
    staging_root: &SafeRoot,
    total_rescued_bytes: &mut u64,
    cap_bytes: Option<u64>,
    out_files: &mut Vec<String>,
    out_symlinks: &mut Vec<RescuedSymlink>,
) -> Result<(), GroveError> {
    for rel in bucket3_files.iter().chain(bucket4_files.iter()) {
        let joined_rel = if rel_prefix.as_os_str().is_empty() {
            rel.clone()
        } else {
            rel_prefix.join(rel)
        };
        let joined_str = path_to_utf8_str(&joined_rel, "rescued file path")?;
        let dst_rel = Path::new("files").join(&joined_rel);
        let is_secret =
            is_secret_path(rel) || rel.ends_with(Path::new(".claude/settings.local.json"));
        let mode = if is_secret { secret_mode } else { 0o600 };

        staging_root.stream_copy_from_root(
            &dst_rel,
            src_root,
            rel,
            mode,
            is_secret,
            total_rescued_bytes,
            cap_bytes,
            "rescue payload",
        )?;
        out_files.push(joined_str.to_string());
    }

    for (rel, target) in symlinks {
        let joined_rel = if rel_prefix.as_os_str().is_empty() {
            rel.clone()
        } else {
            rel_prefix.join(rel)
        };
        let rel_str = path_to_utf8_str(&joined_rel, "rescued symlink path")?;
        let target_str = path_to_utf8_str(target, "rescued symlink target")?;
        out_symlinks.push(RescuedSymlink {
            rel_path: rel_str.to_string(),
            target: target_str.to_string(),
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3-Step Deep Bundle Verifier
// ---------------------------------------------------------------------------

fn verify_bundle_in_bare(
    git: &GitRunner,
    verify_bare: &Path,
    bundle_path: &Path,
    expected_refs: &BTreeMap<String, String>,
    prerequisite_oids: &[String],
    is_partial: bool,
) -> Result<(), GroveError> {
    // Step 1: `git bundle list-heads` matches every expected ref OID.
    let heads_out = git.run_checked(
        GitMode::ReadOnly,
        verify_bare,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            verify_bare.as_os_str(),
            OsStr::new("bundle"),
            OsStr::new("list-heads"),
            bundle_path.as_os_str(),
        ],
    )?;

    let mut actual_heads = BTreeMap::new();
    for line in heads_out.stdout_lossy().lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let (Some(oid), Some(refname)) = (parts.next(), parts.next()) else {
            return Err(GroveError::Operational(format!(
                "malformed `git bundle list-heads` line for {}: {trimmed:?}",
                bundle_path.display()
            )));
        };
        actual_heads.insert(refname.trim().to_string(), oid.trim().to_string());
    }
    if &actual_heads != expected_refs {
        return Err(GroveError::Operational(format!(
            "bundle header mismatch for {}: expected {:?}, got {:?}",
            bundle_path.display(),
            expected_refs,
            actual_heads
        )));
    }

    // Step 2: Explicit fetch with `transfer.fsckObjects=false` and `fetch.fsckObjects=false`.
    let mut fetch_args: Vec<OsString> = vec![
        OsStr::new("--no-optional-locks").to_os_string(),
        OsStr::new("--git-dir").to_os_string(),
        verify_bare.as_os_str().to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("core.hooksPath=/dev/null").to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("core.fsmonitor=false").to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("transfer.fsckObjects=false").to_os_string(),
        OsStr::new("-c").to_os_string(),
        OsStr::new("fetch.fsckObjects=false").to_os_string(),
        OsStr::new("fetch").to_os_string(),
        bundle_path.as_os_str().to_os_string(),
    ];

    let all_grove_refs = expected_refs.keys().all(|r| r.starts_with("refs/grove/"));
    let mut verify_local_refs: Vec<String> = Vec::new();
    if all_grove_refs {
        fetch_args.push(OsStr::new("+refs/grove/*:refs/grove/*").to_os_string());
        verify_local_refs.extend(expected_refs.keys().cloned());
    } else {
        fetch_args.push(OsStr::new("+refs/*:refs/*").to_os_string());
        for refname in expected_refs.keys() {
            if refname == "HEAD" {
                fetch_args.push(OsStr::new("+HEAD:refs/grove-verify/HEAD").to_os_string());
                verify_local_refs.push("refs/grove-verify/HEAD".to_string());
            } else {
                verify_local_refs.push(refname.clone());
            }
        }
    }

    let fetch_refs: Vec<&OsStr> = fetch_args.iter().map(OsString::as_os_str).collect();
    git.run_checked(GitMode::Mutating, verify_bare, &fetch_refs)?;

    let refs_out = git.run_checked(
        GitMode::ReadOnly,
        verify_bare,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            verify_bare.as_os_str(),
            OsStr::new("for-each-ref"),
            OsStr::new("--format=%(refname)%00%(objectname)"),
        ],
    )?;
    let mut resolved_refs = BTreeMap::new();
    for line in refs_out.stdout_lossy().lines() {
        if let Some((name, oid)) = line.split_once('\0') {
            resolved_refs.insert(name.to_string(), oid.trim().to_string());
        }
    }
    for (orig_ref, expected_oid) in expected_refs {
        let local_ref = if orig_ref == "HEAD" && !all_grove_refs {
            "refs/grove-verify/HEAD"
        } else {
            orig_ref.as_str()
        };
        let actual_oid = resolved_refs.get(local_ref).ok_or_else(|| {
            GroveError::Operational(format!(
                "fetched ref `{local_ref}` missing in verify repo (expected `{expected_oid}`)"
            ))
        })?;
        if actual_oid != expected_oid {
            return Err(GroveError::Operational(format!(
                "fetched ref `{local_ref}` in verify repo resolved to `{actual_oid}` (expected `{expected_oid}`)"
            )));
        }
    }

    // Step 3: `git rev-list --objects <bundle-refs> --not <prerequisite_oids> | git cat-file --batch-check`
    // via `--stdin` so large reflog/shallow sets cannot hit OS `E2BIG`.
    let rev_stdin = build_rev_list_stdin(
        verify_local_refs.iter().map(String::as_str),
        prerequisite_oids,
    )?;
    let mut rev_args: Vec<&OsStr> = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        verify_bare.as_os_str(),
        OsStr::new("rev-list"),
        OsStr::new("--objects"),
    ];
    if is_partial {
        rev_args.push(OsStr::new("--missing=print"));
    }
    rev_args.push(OsStr::new("--stdin"));
    let rev_out = run_git_checked_with_stdin(
        git,
        GitMode::ReadOnly,
        verify_bare,
        &rev_args,
        rev_stdin.as_bytes(),
    )?;

    let mut present_oids = BTreeSet::new();
    let mut missing_oids = BTreeSet::new();
    for line in rev_out.stdout_lossy().lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(missing) = trimmed.strip_prefix('?') {
            if !is_partial {
                return Err(GroveError::Operational(format!(
                    "bundle {} is missing object {missing}",
                    bundle_path.display()
                )));
            }
            missing_oids.insert(missing.to_string());
            continue;
        }
        if let Some(oid) = trimmed.split_whitespace().next() {
            if !oid.is_empty() {
                present_oids.insert(oid.to_string());
            }
        }
    }

    if !present_oids.is_empty() {
        let mut batch_in = String::new();
        for oid in &present_oids {
            batch_in.push_str(oid);
            batch_in.push('\n');
        }
        let batch_out = git.run_with_stdin(
            GitMode::ReadOnly,
            verify_bare,
            &[
                OsStr::new("--no-replace-objects"),
                OsStr::new("--git-dir"),
                verify_bare.as_os_str(),
                OsStr::new("cat-file"),
                OsStr::new("--batch-check"),
            ],
            batch_in.as_bytes(),
        )?;
        if !batch_out.status.success() {
            return Err(GroveError::Operational(format!(
                "git cat-file --batch-check failed verifying {}: {}",
                bundle_path.display(),
                batch_out.stderr_lossy().trim()
            )));
        }

        let mut commit_and_tree_oids = Vec::new();
        for line in batch_out.stdout_lossy().lines() {
            let trimmed = line.trim();
            if trimmed.ends_with(" missing") || trimmed.ends_with(" ambiguous") {
                return Err(GroveError::Operational(format!(
                    "bundle {} failed object integrity check: {trimmed}",
                    bundle_path.display()
                )));
            }
            if !missing_oids.is_empty() {
                let mut parts = trimmed.split_whitespace();
                if let (Some(oid), Some(kind)) = (parts.next(), parts.next()) {
                    if kind == "commit" || kind == "tree" {
                        commit_and_tree_oids.push((oid.to_string(), kind.to_string()));
                    }
                }
            }
        }

        if !missing_oids.is_empty() {
            verify_missing_promisor_objects_are_blobs(
                git,
                verify_bare,
                bundle_path,
                &commit_and_tree_oids,
                &missing_oids,
            )?;
        }
    } else if !missing_oids.is_empty() {
        return Err(GroveError::Operational(format!(
            "bundle {} has missing root commit objects: {:?}",
            bundle_path.display(),
            missing_oids
        )));
    }

    Ok(())
}

fn verify_missing_promisor_objects_are_blobs(
    git: &GitRunner,
    verify_bare: &Path,
    bundle_path: &Path,
    commit_and_tree_oids: &[(String, String)],
    missing_oids: &BTreeSet<String>,
) -> Result<(), GroveError> {
    for (oid, kind) in commit_and_tree_oids {
        if kind == "commit" {
            let out = git.run_checked(
                GitMode::ReadOnly,
                verify_bare,
                &[
                    OsStr::new("--no-replace-objects"),
                    OsStr::new("--git-dir"),
                    verify_bare.as_os_str(),
                    OsStr::new("cat-file"),
                    OsStr::new("commit"),
                    OsStr::new(oid),
                ],
            )?;
            for line in out.stdout_lossy().lines() {
                if let Some(tree_oid) = line.strip_prefix("tree ") {
                    if missing_oids.contains(tree_oid.trim()) {
                        return Err(GroveError::Operational(format!(
                            "bundle {} is missing commit root tree {}",
                            bundle_path.display(),
                            tree_oid.trim()
                        )));
                    }
                } else if let Some(parent_oid) = line.strip_prefix("parent ") {
                    if missing_oids.contains(parent_oid.trim()) {
                        return Err(GroveError::Operational(format!(
                            "bundle {} is missing commit parent {}",
                            bundle_path.display(),
                            parent_oid.trim()
                        )));
                    }
                } else if line.is_empty() {
                    break;
                }
            }
        } else if kind == "tree" {
            let out = git.run_checked(
                GitMode::ReadOnly,
                verify_bare,
                &[
                    OsStr::new("--no-replace-objects"),
                    OsStr::new("--git-dir"),
                    verify_bare.as_os_str(),
                    OsStr::new("ls-tree"),
                    OsStr::new("-z"),
                    OsStr::new(oid),
                ],
            )?;
            for rec in out.stdout.split(|&b| b == 0) {
                if rec.is_empty() {
                    continue;
                }
                let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                    continue;
                };
                if let Ok(meta) = std::str::from_utf8(&rec[..tab_pos]) {
                    let parts: Vec<&str> = meta.split_whitespace().collect();
                    if parts.len() == 3 && parts[1] == "tree" && missing_oids.contains(parts[2]) {
                        return Err(GroveError::Operational(format!(
                            "bundle {} is missing subtree object {}",
                            bundle_path.display(),
                            parts[2]
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Snapshot ID, Branch Encoding, Fsync & Dead-PID Sweep Helpers
// ---------------------------------------------------------------------------

fn encode_branch_id(branch: Option<&str>) -> Result<String, GroveError> {
    let (raw, prefix_src) = match branch {
        Some(b) if !b.is_empty() => (b, b),
        _ => ("detached", "detached"),
    };
    let prefix = sanitize_slug(prefix_src, 80, "branch");
    let hash16 = &sha256_hex(raw.as_bytes())[..16];
    let encoded = format!("{prefix}-{hash16}");
    let comps = validate_rel_path(Path::new(&encoded))?;
    if comps.len() != 1 {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid encoded branch_id `{encoded}`"
        )));
    }
    Ok(encoded)
}

fn encode_nested_bundle_rel(rel_path: &str) -> String {
    let prefix = sanitize_slug(rel_path, 60, "nested");
    let hash12 = &sha256_hex(rel_path.as_bytes())[..12];
    format!("nested/{prefix}-{hash12}.bundle")
}

fn sanitize_slug(input: &str, max_len: usize, fallback: &str) -> String {
    let mut sanitized = String::new();
    let mut prev_dash = false;
    for ch in input.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-')
        {
            sanitized.push(lower);
            prev_dash = lower == '-';
        } else if !prev_dash && !sanitized.is_empty() {
            sanitized.push('-');
            prev_dash = true;
        }
        if sanitized.len() >= max_len {
            break;
        }
    }
    let trimmed = sanitized.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_non_colliding_branch_id(
    saved_repo_dir: &Path,
    base_branch_id: &str,
    expected_branch: Option<&str>,
) -> Result<String, GroveError> {
    for suffix_num in 1..1024u32 {
        let candidate = if suffix_num == 1 {
            base_branch_id.to_string()
        } else {
            format!("{base_branch_id}-{suffix_num}")
        };
        let cand_dir = saved_repo_dir.join(&candidate);
        match fs::symlink_metadata(&cand_dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Err(err) => return Err(err.into()),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    continue;
                }
                if branch_dir_belongs_to_same_branch(&cand_dir, expected_branch)? {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(GroveError::Operational(format!(
        "exhausted collision suffixes for branch_id `{base_branch_id}`"
    )))
}

fn branch_dir_belongs_to_same_branch(
    branch_dir: &Path,
    expected_branch: Option<&str>,
) -> Result<bool, GroveError> {
    let branch_root = SafeRoot::open(branch_dir)?;
    for entry_name in list_direct_dir_names(branch_dir)? {
        if entry_name.starts_with(".staging-") {
            continue;
        }
        let manifest_rel = Path::new(&entry_name).join("manifest.json");
        if matches!(
            branch_root.lstat_kind(&manifest_rel)?,
            Some((_, SafeFileType::Regular))
        ) {
            let bytes = branch_root.read_capped(&manifest_rel, MAX_MANIFEST_PROBE_BYTES)?;
            if let Ok(manifest) = serde_json::from_slice::<SavedManifest>(&bytes) {
                return Ok(manifest.branch.as_deref() == expected_branch);
            }
        }
    }
    Ok(true)
}

fn utc_timestamps_now() -> Result<(String, String), GroveError> {
    let secs_u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| GroveError::Operational(format!("system clock before UNIX_EPOCH: {err}")))?
        .as_secs();
    let time_t = libc::time_t::try_from(secs_u64)
        .map_err(|_| GroveError::Operational("timestamp overflow".into()))?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ptr = unsafe { libc::gmtime_r(&time_t, &mut tm) };
    if ptr.is_null() {
        return Err(GroveError::Operational(
            "libc::gmtime_r failed converting UTC timestamp".into(),
        ));
    }
    let year = tm.tm_year + 1900;
    let mon = tm.tm_mon + 1;
    let mday = tm.tm_mday;
    let hour = tm.tm_hour;
    let min = tm.tm_min;
    let sec = tm.tm_sec;
    Ok((
        format!("{year:04}{mon:02}{mday:02}T{hour:02}{min:02}{sec:02}Z"),
        format!("{year:04}-{mon:02}-{mday:02}T{hour:02}:{min:02}:{sec:02}Z"),
    ))
}

fn unique_6hex(pid: u32) -> Result<String, GroveError> {
    let seq = RESCUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 3];
    if let Ok(mut rng) = File::open("/dev/urandom") {
        if rng.read_exact(&mut bytes).is_ok() {
            let mixed =
                ((u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]))
                    ^ ((seq as u32).wrapping_mul(0x9e37_79b9));
            return Ok(format!("{:06x}", mixed & 0xff_ffff));
        }
    }
    let mixed = ((seq as u32).wrapping_mul(0x9e37_79b9) ^ pid) & 0xff_ffff;
    Ok(format!("{mixed:06x}"))
}

fn create_private_dir_exclusive(path: &Path) -> Result<(), GroveError> {
    DirBuilder::new().mode(0o700).create(path).map_err(|err| {
        if is_access_or_rofs(&err) {
            GroveError::Operational(format!(
                "cannot create private directory {}: {err}",
                path.display()
            ))
        } else {
            GroveError::Io(err)
        }
    })
}

fn create_unique_private_dir<F>(
    parent: &Path,
    pid: u32,
    mut build_name: F,
) -> Result<PathBuf, GroveError>
where
    F: FnMut(&str) -> String,
{
    for _ in 0..64 {
        let hex6 = unique_6hex(pid)?;
        let candidate = parent.join(build_name(&hex6));
        match create_private_dir_exclusive(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(GroveError::Io(ref err)) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(GroveError::Operational(format!(
        "exhausted retries creating unique private directory under {}",
        parent.display()
    )))
}

fn is_real_dir_nofollow(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir()
    )
}

fn fsync_dir_strict(path: &Path) -> Result<(), GroveError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| GroveError::SafetyRefusal("path contains NUL byte".into()))?;
    let raw_fd = loop {
        let rc = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    loop {
        let rc = unsafe { libc::fsync(fd.as_raw_fd()) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP)) {
            return Ok(());
        }
        return Err(err.into());
    }
}

fn remove_dir_if_exists(dir: &Path) -> Result<(), GroveError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let leaf = dir.file_name().ok_or_else(|| {
        GroveError::SafetyRefusal(format!("path has no leaf component: {}", dir.display()))
    })?;
    let parent = match dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let root = SafeRoot::open(parent)?;
    root.remove_dir_all_beneath(Path::new(leaf))?;
    Ok(())
}

fn list_direct_dir_names(dir: &Path) -> Result<Vec<String>, GroveError> {
    let mut names = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(names),
        Err(err) => return Err(err.into()),
    };
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(names)
}

fn open_optional_private_dir_root(dir: &Path) -> Result<Option<SafeRoot>, GroveError> {
    match fs::symlink_metadata(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Ok(None);
            }
            Ok(Some(SafeRoot::open(dir)?))
        }
    }
}

fn parse_bundle_or_staging_pid(name: &str) -> Option<u32> {
    if let Some(rest) = name.strip_prefix("bundle-") {
        let pid_str = rest.split('-').next()?;
        let pid: u32 = pid_str.parse().ok()?;
        return (pid > 0).then_some(pid);
    }
    parse_staging_dir_pid(name)
}

fn parse_staging_dir_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(".staging-")?;
    let mut parts = rest.split('-');
    let first = parts.next()?;
    if let Ok(pid) = first.parse::<u32>() {
        return (pid > 0).then_some(pid);
    }
    let second = parts.next()?;
    let pid: u32 = second.parse().ok()?;
    (pid > 0).then_some(pid)
}

fn is_dead_owner_pid(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    !is_process_active(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_id_and_tmp_pid_parsers_work_deterministically() {
        let id1 = encode_branch_id(Some("feat/Foo_Bar.1")).expect("encode branch");
        let id2 = encode_branch_id(Some("feat/Foo_Bar.1")).expect("encode branch");
        let id3 = encode_branch_id(Some("feat-Foo_Bar.1")).expect("encode distinct branch");
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert!(id1.starts_with("feat-foo_bar.1-"));

        let det = encode_branch_id(None).expect("encode detached");
        assert!(det.starts_with("detached-"));

        assert_eq!(
            parse_bundle_or_staging_pid("bundle-12345-a1b2c3.git"),
            Some(12345)
        );
        assert_eq!(
            parse_bundle_or_staging_pid(".staging-20261208T120000Z-54321-abcdef"),
            Some(54321)
        );
        assert_eq!(parse_staging_dir_pid(".staging-999-abcdef"), Some(999));
        assert_eq!(parse_bundle_or_staging_pid("bundle-0-abcdef.git"), None);
        assert_eq!(parse_bundle_or_staging_pid("other-123-abcdef"), None);
    }

    #[test]
    fn lfs_pointer_extractor_matches_spec_v1_pointers_only() {
        let valid = "version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsize 42\n";
        assert_eq!(
            extract_lfs_pointer_sha256(valid).as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(extract_lfs_pointer_sha256("not an lfs pointer\n"), None);
    }

    #[test]
    fn copy_bundle_lfs_objects_skips_missing_promisor_blobs_only_when_partial() {
        let tmp = PrivateTempDir::new("grove-rescue-lfs-partial").expect("tempdir");
        let git = GitRunner::new();

        let seed = tmp.path().join("seed");
        create_private_dir_exclusive(&seed).expect("mkdir seed");
        git.run_strs(GitMode::Mutating, &seed, &["init", "-b", "main"])
            .expect("init seed");
        git.run_strs(GitMode::Mutating, &seed, &["config", "user.name", "Test"])
            .expect("user.name");
        git.run_strs(
            GitMode::Mutating,
            &seed,
            &["config", "user.email", "test@example.com"],
        )
        .expect("user.email");

        let lfs_oid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let ptr_body =
            format!("version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_oid}\nsize 7\n");
        fs::write(seed.join("model.bin"), ptr_body).expect("write model.bin");
        fs::write(seed.join("missing.txt"), "promisor missing blob\n").expect("write missing.txt");
        git.run_strs(GitMode::Mutating, &seed, &["add", "."])
            .expect("add");
        git.run_strs(GitMode::Mutating, &seed, &["commit", "-m", "c0"])
            .expect("commit");

        let head_oid = git
            .run_checked(
                GitMode::ReadOnly,
                &seed,
                &[OsStr::new("rev-parse"), OsStr::new("HEAD")],
            )
            .expect("rev-parse HEAD")
            .stdout_lossy()
            .trim()
            .to_string();
        let missing_blob = git
            .run_checked(
                GitMode::ReadOnly,
                &seed,
                &[OsStr::new("rev-parse"), OsStr::new("HEAD:missing.txt")],
            )
            .expect("rev-parse missing.txt")
            .stdout_lossy()
            .trim()
            .to_string();

        // Remove `missing.txt` loose blob so `rev-list --objects` hits a missing blob.
        let loose_missing = seed
            .join(".git/objects")
            .join(&missing_blob[..2])
            .join(&missing_blob[2..]);
        fs::remove_file(&loose_missing).expect("remove loose blob");

        let bare = tmp.path().join("bare.git");
        create_private_dir_exclusive(&bare).expect("mkdir bare");
        init_bare_repo(&git, &bare, "sha1").expect("init bare");
        configure_alternates(&bare, &seed.join(".git/objects")).expect("alternates");
        let refs = BTreeMap::from([("refs/grove/head".to_string(), head_oid)]);
        write_refs_in_bare_repo(&git, &bare, &refs).expect("write refs");

        let lfs_src_dir = seed.join(".git/lfs/objects");
        let lfs_leaf_dir = lfs_src_dir.join(&lfs_oid[..2]).join(&lfs_oid[2..4]);
        fs::create_dir_all(&lfs_leaf_dir).expect("mkdir lfs");
        fs::write(lfs_leaf_dir.join(lfs_oid), b"payload").expect("write lfs payload");

        let staging = tmp.path().join("staging");
        create_private_dir_exclusive(&staging).expect("mkdir staging");
        let staging_root = SafeRoot::open(&staging).expect("open staging");

        let mut out_non_partial = Vec::new();
        let err = copy_bundle_lfs_objects(
            &git,
            &bare,
            &lfs_src_dir,
            &refs,
            &[],
            false,
            &staging_root,
            &mut out_non_partial,
        )
        .expect_err("non-partial must fail on missing blob");
        assert!(matches!(err, GroveError::Operational(_)));

        let mut out_partial = Vec::new();
        copy_bundle_lfs_objects(
            &git,
            &bare,
            &lfs_src_dir,
            &refs,
            &[],
            true,
            &staging_root,
            &mut out_partial,
        )
        .expect("partial mode must skip missing promisor blob and copy LFS object");
        assert_eq!(out_partial, vec![lfs_oid.to_string()]);
        assert_eq!(
            fs::read(
                staging
                    .join("lfs")
                    .join(&lfs_oid[..2])
                    .join(&lfs_oid[2..4])
                    .join(lfs_oid)
            )
            .expect("read rescued lfs"),
            b"payload"
        );
    }

    #[test]
    fn reduce_independent_tips_terminates_without_truncation_when_pass_makes_no_progress() {
        // 1. Over 200 pairwise-independent commits with the production chunk size (200):
        // must terminate in a single pass and keep all 205 tips.
        let independent_205: Vec<String> = (0..205).map(|i| format!("{i:040x}")).collect();
        let mut calls = 0usize;
        let out_205 =
            reduce_independent_tips_with(&independent_205, REFLOG_REDUCE_CHUNK_SIZE, |chunk| {
                calls += 1;
                Ok(chunk.to_vec())
            })
            .expect("205 independent commits must terminate");
        assert_eq!(calls, 2, "205 items over chunk size 200 = 2 chunk calls");
        let mut expected_205 = independent_205.clone();
        expected_205.sort();
        assert_eq!(out_205, expected_205);

        // 2. Partial reduction in pass 1 (260 -> 205) followed by zero progress in pass 2 (205 -> 205):
        // must terminate after pass 2 while retaining every surviving tip.
        let mut mixed_260 = independent_205.clone();
        for i in 0..55 {
            mixed_260.push(format!("zdrop-{i:034}"));
        }
        let mut pass_chunks = 0usize;
        let out_260 = reduce_independent_tips_with(&mixed_260, REFLOG_REDUCE_CHUNK_SIZE, |chunk| {
            pass_chunks += 1;
            Ok(chunk
                .iter()
                .filter(|oid| !oid.starts_with("zdrop-"))
                .cloned()
                .collect())
        })
        .expect("partial then stalled reduction must terminate");
        assert_eq!(out_260, expected_205);
        assert_eq!(pass_chunks, 4);

        // 3. Real Git `merge-base --independent` with >chunk_size pairwise-independent orphan commits.
        let tmp = PrivateTempDir::new("grove-rescue-reflog-reduce").expect("tempdir");
        let git = GitRunner::new();
        let repo = tmp.path().join("repo");
        create_private_dir_exclusive(&repo).expect("mkdir repo");
        git.run_strs(GitMode::Mutating, &repo, &["init", "-b", "main"])
            .expect("init");
        let empty_tree = empty_tree_oid(&git, &repo.join(".git")).expect("empty tree");
        let mut real_oids = Vec::new();
        for i in 0..5 {
            let oid = run_commit_tree(
                &git,
                &repo.join(".git"),
                &repo.join(".git/objects"),
                &repo.join(".git/objects"),
                &empty_tree,
                &[],
                &format!("independent {i}"),
            )
            .expect("commit-tree");
            real_oids.push(oid);
        }
        let reduced_real = reduce_independent_tips_with(&real_oids, 3, |chunk| {
            run_merge_base_independent(&git, &repo.join(".git"), chunk)
        })
        .expect("real git independent tips must terminate");
        real_oids.sort();
        assert_eq!(reduced_real, real_oids);
    }

    #[test]
    fn bundle_create_and_deep_verify_process_stalled_large_ref_sets_via_bounded_stdin() {
        let tmp = PrivateTempDir::new("grove-rescue-bounded-refs").expect("tempdir");
        let git = GitRunner::new();

        let seed = tmp.path().join("seed");
        create_private_dir_exclusive(&seed).expect("mkdir seed");
        git.run_strs(GitMode::Mutating, &seed, &["init", "-b", "main"])
            .expect("init seed");
        git.run_strs(GitMode::Mutating, &seed, &["config", "user.name", "Test"])
            .expect("user.name");
        git.run_strs(
            GitMode::Mutating,
            &seed,
            &["config", "user.email", "test@example.com"],
        )
        .expect("user.email");
        fs::write(seed.join("base.txt"), "base\n").expect("write base");
        git.run_strs(GitMode::Mutating, &seed, &["add", "base.txt"])
            .expect("add");
        git.run_strs(GitMode::Mutating, &seed, &["commit", "-m", "base"])
            .expect("commit");
        let base_oid = git
            .run_checked(
                GitMode::ReadOnly,
                &seed,
                &[OsStr::new("rev-parse"), OsStr::new("HEAD")],
            )
            .expect("rev-parse HEAD")
            .stdout_lossy()
            .trim()
            .to_string();

        let empty_tree = empty_tree_oid(&git, &seed.join(".git")).expect("empty tree");
        let mut tip_oids = Vec::new();
        for i in 0..16 {
            let oid = run_commit_tree(
                &git,
                &seed.join(".git"),
                &seed.join(".git/objects"),
                &seed.join(".git/objects"),
                &empty_tree,
                &[base_oid.as_str()],
                &format!("tip-{i}"),
            )
            .expect("commit-tree");
            tip_oids.push(oid);
        }

        // Simulate a stalled reflog reduction returning far more than REFLOG_REDUCE_CHUNK_SIZE (200) refs.
        let mut refs = BTreeMap::new();
        for idx in 0..1500usize {
            refs.insert(
                format!("refs/grove/reflog/{idx}"),
                tip_oids[idx % tip_oids.len()].clone(),
            );
        }
        let prereqs = vec![base_oid];

        let stdin = build_rev_list_stdin(refs.keys().map(String::as_str), &prereqs).expect("stdin");
        assert!(stdin.lines().count() == 1501);
        assert!(build_rev_list_stdin(["-bad-ref"], &[]).is_err());

        let bare = tmp.path().join("bare.git");
        create_private_dir_exclusive(&bare).expect("mkdir bare");
        init_bare_repo(&git, &bare, "sha1").expect("init bare");
        configure_alternates(&bare, &seed.join(".git/objects")).expect("alternates");
        write_refs_in_bare_repo(&git, &bare, &refs).expect("write 1500 refs via stdin");

        let staging = tmp.path().join("staging");
        create_private_dir_exclusive(&staging).expect("mkdir staging");
        let staging_root = SafeRoot::open(&staging).expect("open staging");
        let mut lfs_out = Vec::new();
        copy_bundle_lfs_objects(
            &git,
            &bare,
            &seed.join(".git/lfs/objects"),
            &refs,
            &prereqs,
            false,
            &staging_root,
            &mut lfs_out,
        )
        .expect("lfs scan with 1500 refs");

        let bundle_path = staging.join("git-snapshot.bundle");
        create_bundle_from_bare(&git, &bare, &bundle_path, &refs, &prereqs)
            .expect("bundle create with 1500 refs");
        verify_bundle_deep(
            &git,
            &seed.join(".git"),
            &bundle_path,
            &refs,
            &prereqs,
            false,
        )
        .expect("deep verify 1500 refs");
    }
}
