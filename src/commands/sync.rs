use crate::config::GroveHome;
use crate::exit::GroveError;
use crate::git::GitRunner;
use crate::locks::LockManager;
use crate::resolve_target_dir;
use crate::sync::{run_sync_with_report, SyncOptions};
use std::path::Path;

/// Executes `grove sync [--dry-run] [--fetch|--no-fetch] [--background] [--now] [--no-orphans] [--include-manual] [--stale-empty-hours <N>] [--orphan-idle-hours <N>]` (§6.2, §6.6).
#[allow(clippy::too_many_arguments)]
pub fn exec(
    global_repo: Option<&Path>,
    dry_run: bool,
    fetch: Option<bool>,
    background: bool,
    now: bool,
    no_orphans: bool,
    include_manual: bool,
    stale_empty_hours: Option<u64>,
    orphan_idle_hours: Option<u64>,
) -> Result<(), GroveError> {
    if dry_run && fetch == Some(true) {
        return Err(GroveError::Usage(
            "cannot combine `--dry-run` with `--fetch`".into(),
        ));
    }

    let repo_path = resolve_target_dir(global_repo)?;
    let home = if dry_run {
        GroveHome::resolve_readonly()?
    } else {
        GroveHome::ensure_initialized()?
    };
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    let opts = SyncOptions {
        dry_run,
        fetch,
        background,
        now,
        no_orphans,
        include_manual,
        stale_empty_hours,
        orphan_idle_hours,
    };

    let report = run_sync_with_report(&home, &locks, &git, &repo_path, &opts, |_| {})?;

    if !background {
        for notice in &report.notices {
            eprintln!("grove: {notice}");
        }
        for item in &report.removal_details {
            let verb = if report.dry_run {
                "would remove"
            } else {
                "removed"
            };
            let snap_note = item
                .snapshot_id
                .as_deref()
                .map(|sid| format!(" [archived: {sid}]"))
                .unwrap_or_default();
            println!(
                "{verb}: {} ({}){snap_note}",
                item.path.display(),
                item.reason
            );
        }
        for item in &report.pruned_details {
            let verb = if report.dry_run {
                "would prune"
            } else {
                "pruned"
            };
            let snap_note = item
                .snapshot_id
                .as_deref()
                .map(|sid| format!(" [rescued: {sid}]"))
                .unwrap_or_default();
            println!(
                "{verb}: {} ({}; gitdir: {}){snap_note}",
                item.path.display(),
                item.reason,
                item.gitdir.display()
            );
        }
        for (path, reason) in &report.outcome.kept {
            if reason.starts_with("kept:") {
                println!("{}: {reason}", path.display());
            } else {
                println!("{}: kept: {reason}", path.display());
            }
        }
    }

    Ok(())
}
