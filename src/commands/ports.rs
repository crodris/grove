use crate::commands::resolve_worktree_context;
use crate::config::STATE_SCHEMA_VERSION;
use crate::exit::GroveError;
use crate::git::GitRunner;
use crate::locks::LockManager;
use crate::ports::{
    check_external_conflicts, format_shell_exports, get_existing_slot_readonly, reallocate_slot,
    ConflictsReport,
};
use serde_json::json;
use std::path::Path;

/// Executes `grove ports [path] [--json|--shell] [--reallocate]` (§6.2, §6.5).
///
/// Strictly read-only unless `reallocate` is `true`, succeeding inside `chmod -R a-w`
/// `$GROVE_HOME` and `.git` sandboxes and degrading conflict probes cleanly on `EPERM`.
pub fn exec(
    global_repo: Option<&Path>,
    path: Option<&Path>,
    json_out: bool,
    shell_out: bool,
    reallocate: bool,
) -> Result<(), GroveError> {
    let ctx = resolve_worktree_context(path, global_repo, reallocate)?;
    let req = ctx.slot_request(None);

    let assignment = if reallocate {
        let locks = LockManager::from_home(&ctx.home);
        let secret_mode = ctx.effective_config.env.parsed_secret_mode()?;
        let git = GitRunner::new();
        reallocate_slot(&ctx.home, &locks, &git, &req, secret_mode)?
    } else {
        match get_existing_slot_readonly(&ctx.home, &req)? {
            Some(existing) => existing,
            None => {
                return Err(GroveError::Operational(format!(
                    "no port slot assigned for worktree {}; run `grove hydrate` or `grove ports --reallocate`",
                    ctx.worktree_path.display()
                )));
            }
        }
    };

    let conflicts = check_external_conflicts(&assignment);

    if json_out {
        let payload = json!({
            "version": STATE_SCHEMA_VERSION,
            "repo_id": assignment.repo_id,
            "worktree_path": assignment.worktree_path,
            "gitdir": assignment.gitdir,
            "slot": assignment.slot,
            "vars": assignment.vars,
            "ports": assignment.ports,
            "previous_ports": assignment.previous_ports,
            "files": assignment.rendered_files,
            "conflicts": conflicts.to_json_value(),
        });
        let rendered = serde_json::to_string_pretty(&payload).map_err(|err| {
            GroveError::Operational(format!("failed to serialize ports JSON: {err}"))
        })?;
        println!("{rendered}");
        return Ok(());
    }

    if shell_out {
        let shell_vars = assignment.shell_export_vars(&ctx.caller_rel_dir);
        let exports = format_shell_exports(&ctx.worktree_path, &shell_vars)?;
        print!("{exports}");
        return Ok(());
    }

    println!("GROVE_SLOT={}", assignment.slot);
    for (k, v) in &assignment.vars {
        println!("{k}={v}");
    }
    if !assignment.rendered_files.is_empty() {
        for (rel, vars) in &assignment.rendered_files {
            println!("[{rel}]");
            for (k, v) in vars {
                println!("  {k}={v}");
            }
        }
    }
    match conflicts {
        ConflictsReport::Checked(list) if !list.is_empty() => {
            let summary: Vec<String> = list
                .iter()
                .map(|c| format!("{}={}", c.var, c.port))
                .collect();
            eprintln!(
                "grove: warning: external port conflict on {}; run `grove ports --reallocate` to claim a fresh slot",
                summary.join(", ")
            );
        }
        ConflictsReport::Checked(_) => {}
        ConflictsReport::UnavailableSandbox => {
            eprintln!("grove: conflicts: unavailable (sandbox)");
        }
    }

    Ok(())
}
