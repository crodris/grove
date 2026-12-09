use crate::config::{GroveHome, UserConfig};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, Gate0Result};
use crate::git::{discover_repo_pretrust, GitRunner};
use crate::locks::LockManager;
use crate::resolve_target_dir;
use crate::rm::{run_rm, RmOptions};
use std::path::Path;

/// Executes `grove rm <branch-or-path> [--force] [--allow-large-rescue] [--skip-special-files]` (§6.2, §6.6).
pub fn exec(
    global_repo: Option<&Path>,
    target: &str,
    force: bool,
    allow_large_rescue: bool,
    skip_special_files: bool,
) -> Result<(), GroveError> {
    let git = GitRunner::new();
    git.check_version()?;

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);
    let user_config = UserConfig::load_or_default(&home.config_path())?;

    let mut repo_path = resolve_target_dir(global_repo)?;
    if global_repo.is_none()
        && matches!(
            check_gate0_pure_rust(&repo_path, &user_config)?,
            Gate0Result::Unenrolled
        )
        && discover_repo_pretrust(&git, &repo_path)?.is_none()
    {
        let cand = resolve_target_dir(Some(Path::new(target)))?;
        if cand.exists() {
            repo_path = cand;
        }
    }

    let outcome = run_rm(
        &home,
        &locks,
        &git,
        &repo_path,
        &RmOptions {
            target: target.to_string(),
            force,
            allow_large_rescue,
            skip_special_files,
        },
    )?;

    if outcome.was_prunable {
        println!(
            "Removed prunable worktree registration {}",
            outcome.removed_path.display()
        );
    } else {
        println!("Removed worktree {}", outcome.removed_path.display());
    }
    if let Some(ref sid) = outcome.snapshot_id {
        println!("Saved rescue snapshot: {sid} (restore with `grove restore --apply {sid}`)");
    }

    Ok(())
}
