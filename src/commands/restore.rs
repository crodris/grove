use crate::config::{GroveHome, UserConfig};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, Gate0Result};
use crate::git::GitRunner;
use crate::locks::LockManager;
use crate::quarantine::list_quarantine_records;
use crate::resolve_target_dir;
use crate::restore::{
    apply_snapshot_with_report, list_snapshots, parse_prune_duration, prune_saved_snapshots,
    recover_quarantine, RestoreApplyOptions,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Executes `grove restore [branch] [--repo-id <id>] [--all-repos] [--apply <snapshot-id>] [--path <dir>] [--branch <name>] [--in-place] [--force] [--overwrite] [--with-nested] [--recover-quarantine [<id>] --rollback|--finish] [--prune-older-than <Nd>]` (§6.2, §6.6).
#[allow(clippy::too_many_arguments)]
pub fn exec(
    global_repo: Option<&Path>,
    branch_filter: Option<&str>,
    repo_id: Option<&str>,
    all_repos: bool,
    apply: Option<&str>,
    path: Option<&Path>,
    target_branch: Option<&str>,
    in_place: bool,
    force: bool,
    overwrite: bool,
    with_nested: bool,
    recover_quarantine_arg: Option<Option<&str>>,
    rollback: bool,
    finish: bool,
    prune_older_than: Option<&str>,
) -> Result<(), GroveError> {
    let mode_count = usize::from(apply.is_some())
        + usize::from(recover_quarantine_arg.is_some())
        + usize::from(prune_older_than.is_some());
    if mode_count > 1 {
        return Err(GroveError::Usage(
            "cannot combine `--apply`, `--recover-quarantine`, and `--prune-older-than`".into(),
        ));
    }

    let git = GitRunner::new();

    if let Some(snapshot_id) = apply {
        if branch_filter.is_some() || all_repos || rollback || finish {
            return Err(GroveError::Usage(
                "invalid flags combined with `--apply`".into(),
            ));
        }
        if in_place && (path.is_some() || target_branch.is_some()) {
            return Err(GroveError::Usage(
                "cannot combine `--in-place` with `--path` or `--branch`".into(),
            ));
        }

        let home = GroveHome::ensure_initialized()?;
        let locks = LockManager::from_home(&home);
        let repo_path = resolve_target_dir(global_repo)?;

        let report = apply_snapshot_with_report(
            &home,
            &locks,
            &git,
            &repo_path,
            &RestoreApplyOptions {
                snapshot_id: snapshot_id.to_string(),
                repo_id: repo_id.map(str::to_string),
                path: path.map(Path::to_path_buf),
                branch: target_branch.map(str::to_string),
                in_place,
                force,
                overwrite,
                with_nested,
            },
        )?;

        println!(
            "Restored worktree: {}",
            report.outcome.worktree_path.display()
        );

        for sidecar in &report.outcome.conflict_sidecars {
            eprintln!("grove: conflict sidecar written: {}", sidecar.display());
        }
        for sym in &report.outcome.rescued_symlinks {
            eprintln!(
                "grove: rescued symlink notice (not recreated automatically): {} -> {}",
                sym.rel_path, sym.target
            );
        }
        for (refname, oid) in &report.outcome.unpacked_extra_refs {
            println!("Unpacked ref {refname} -> {oid}");
        }
        if !report.skipped_nested_files.is_empty() {
            eprintln!(
                "grove: skipped {} file(s) inside uninitialized nested repositories/submodules (re-run with `--with-nested` or restore manually from {}):",
                report.skipped_nested_files.len(),
                report.snapshot_dir.join("files").display()
            );
            for rel in &report.skipped_nested_files {
                eprintln!("  - {rel}");
            }
            eprintln!(
                "grove: hint: run `grove restore --apply {} --in-place --with-nested` inside {}",
                report.snapshot_id,
                report.outcome.worktree_path.display()
            );
        }
        if !report.unborn_head {
            eprintln!(
                "grove: hint: run `grove hydrate` inside {} to configure ports and dependencies",
                report.outcome.worktree_path.display()
            );
        }
        return Ok(());
    }

    if let Some(opt_wt_hash) = recover_quarantine_arg {
        if rollback == finish {
            return Err(GroveError::Usage(
                "`--recover-quarantine` requires either `--rollback` or `--finish`".into(),
            ));
        }
        if branch_filter.is_some()
            || all_repos
            || path.is_some()
            || target_branch.is_some()
            || in_place
            || force
            || overwrite
            || with_nested
        {
            return Err(GroveError::Usage(
                "invalid flags combined with `--recover-quarantine`".into(),
            ));
        }

        let home = GroveHome::ensure_initialized()?;
        let locks = LockManager::from_home(&home);
        let resolved_repo_id =
            resolve_repo_id_for_quarantine_recovery(&home, global_repo, repo_id, opt_wt_hash)?;

        let summary = recover_quarantine(
            &home,
            &locks,
            &git,
            &resolved_repo_id,
            opt_wt_hash,
            rollback,
            finish,
        )?;
        println!("{summary}");
        return Ok(());
    }

    if let Some(dur_str) = prune_older_than {
        if branch_filter.is_some()
            || path.is_some()
            || target_branch.is_some()
            || in_place
            || force
            || overwrite
            || with_nested
            || rollback
            || finish
        {
            return Err(GroveError::Usage(
                "invalid flags combined with `--prune-older-than`".into(),
            ));
        }
        let older_than = parse_prune_duration(dur_str)?;
        let home = GroveHome::ensure_initialized()?;
        let locks = LockManager::from_home(&home);

        let mut total_pruned = 0usize;
        if all_repos {
            for rid in list_saved_repo_ids(&home)? {
                total_pruned += prune_saved_snapshots(&home, &locks, &rid, older_than)?;
            }
        } else {
            let rid = match repo_id {
                Some(id) => id.to_string(),
                None => resolve_enrolled_repo_id(&home, global_repo)?,
            };
            total_pruned = prune_saved_snapshots(&home, &locks, &rid, older_than)?;
        }

        println!("Pruned {total_pruned} saved snapshot(s)");
        return Ok(());
    }

    // List mode (strictly read-only).
    if path.is_some()
        || target_branch.is_some()
        || in_place
        || force
        || overwrite
        || with_nested
        || rollback
        || finish
    {
        return Err(GroveError::Usage(
            "action flags require `--apply`, `--recover-quarantine`, or `--prune-older-than`"
                .into(),
        ));
    }

    let home = GroveHome::resolve_readonly()?;
    let repo_path: Option<PathBuf> = if repo_id.is_none() && !all_repos {
        Some(resolve_target_dir(global_repo)?)
    } else {
        None
    };

    let entries = list_snapshots(
        &home,
        &git,
        repo_path.as_deref(),
        repo_id,
        all_repos,
        branch_filter,
    )?;

    if entries.is_empty() {
        println!("No saved snapshots found.");
        return Ok(());
    }

    println!(
        "{:<28}  {:<24}  {:<20}  {:<20}  DETAILS",
        "SNAPSHOT_ID", "REPO", "BRANCH", "CREATED_AT"
    );
    for entry in entries {
        let branch_label =
            entry
                .manifest
                .branch
                .as_deref()
                .unwrap_or(if entry.manifest.unborn_head {
                    "(unborn)"
                } else {
                    "(detached)"
                });
        let details = format!(
            "files={}, nested={}, bundle={}",
            entry.manifest.rescued_files.len(),
            entry.manifest.rescued_nested_repos.len(),
            entry.manifest.has_git_bundle
        );
        println!(
            "{:<28}  {:<24}  {:<20}  {:<20}  {details}",
            entry.manifest.snapshot_id, entry.repo_id, branch_label, entry.manifest.created_at
        );
    }

    Ok(())
}

fn resolve_enrolled_repo_id(
    home: &GroveHome,
    global_repo: Option<&Path>,
) -> Result<String, GroveError> {
    let target_dir = resolve_target_dir(global_repo)?;
    let user_config = UserConfig::load_or_default(&home.config_path())?;
    match check_gate0_pure_rust(&target_dir, &user_config)? {
        Gate0Result::Enrolled { repo_id, .. } | Gate0Result::MovedPath { repo_id, .. } => {
            Ok(repo_id)
        }
        Gate0Result::ForgedBacklink => Err(GroveError::SafetyRefusal(format!(
            "refusing forged or symlinked .git metadata at {}",
            target_dir.display()
        ))),
        Gate0Result::Unenrolled => Err(GroveError::Operational(format!(
            "repository at {} is not enrolled with Grove (pass `--repo-id <id>` or run `grove init`)",
            target_dir.display()
        ))),
    }
}

fn resolve_repo_id_for_quarantine_recovery(
    home: &GroveHome,
    global_repo: Option<&Path>,
    explicit_repo_id: Option<&str>,
    opt_wt_hash: Option<&str>,
) -> Result<String, GroveError> {
    if let Some(rid) = explicit_repo_id {
        return Ok(rid.to_string());
    }
    if let Ok(rid) = resolve_enrolled_repo_id(home, global_repo) {
        return Ok(rid);
    }
    if global_repo.is_some() {
        return resolve_enrolled_repo_id(home, global_repo);
    }

    let records = list_quarantine_records(home, None)?;
    if let Some(wt_hash) = opt_wt_hash {
        let trimmed = wt_hash.strip_suffix(".json").unwrap_or(wt_hash);
        let matching_repos: BTreeSet<String> = records
            .iter()
            .filter(|aq| {
                aq.record_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s == trimmed)
            })
            .map(|aq| aq.record.repo_id.clone())
            .collect();
        if matching_repos.len() == 1 {
            return Ok(matching_repos.into_iter().next().expect("single repo"));
        }
    } else {
        let all_repos: BTreeSet<String> =
            records.iter().map(|r| r.record.repo_id.clone()).collect();
        if all_repos.len() == 1 {
            return Ok(all_repos.into_iter().next().expect("single repo"));
        }
    }

    Err(GroveError::Operational(
        "cannot determine repository for `--recover-quarantine`; run inside the repository or pass `--repo-id <id>`".into(),
    ))
}

fn list_saved_repo_ids(home: &GroveHome) -> Result<Vec<String>, GroveError> {
    let saved_dir = home.saved_dir();
    if !saved_dir.exists() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in fs::read_dir(&saved_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_symlink() && meta.is_dir() {
            if let Some(name) = entry.file_name().to_str() {
                ids.push(name.to_string());
            }
        }
    }
    ids.sort();
    Ok(ids)
}
