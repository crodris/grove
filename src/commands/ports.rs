use crate::commands::{collect_stale_exported_keys, resolve_worktree_context};
use crate::config::STATE_SCHEMA_VERSION;
use crate::exit::GroveError;
use crate::git::GitRunner;
use crate::locks::LockManager;
use crate::ports::{
    check_external_conflicts, check_recomputed_slot_against_saved_reservations,
    format_shell_exports, lookup_existing_slot_status, reallocate_slot, ConflictsReport,
    ExistingSlotLookup,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsStr;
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
        let git = GitRunner::new();
        reallocate_slot(&ctx.home, &locks, &git, &req, &ctx.effective_config.env)?
    } else {
        match lookup_existing_slot_status(&ctx.home, &req)? {
            ExistingSlotLookup::Valid(found)
                if found.stored_vars_match && !ctx.requires_baseline_for_stored_match() =>
            {
                found.assignment
            }
            ExistingSlotLookup::Valid(found) => {
                if let Some(err) = ctx.baseline_error() {
                    return Err(err);
                }
                if !found.stored_vars_match {
                    let reason = GroveError::Operational(
                        "recomputed slot conflicts with saved reservations; run `grove hydrate` or `grove ports --reallocate`"
                            .into(),
                    );
                    check_recomputed_slot_against_saved_reservations(
                        &ctx.home,
                        &req,
                        &found.assignment,
                        &reason,
                    )?;
                }
                found.assignment
            }
            ExistingSlotLookup::InvalidSavedSlot(invalid_err) => {
                if let Some(err) = ctx.baseline_error() {
                    return Err(err);
                }
                return Err(invalid_err);
            }
            ExistingSlotLookup::Missing => {
                if let Some(err) = ctx.baseline_error() {
                    return Err(err);
                }
                return Err(GroveError::Operational(format!(
                    "no port slot assigned for worktree {}; run `grove hydrate` or `grove ports --reallocate`",
                    ctx.worktree_path.display()
                )));
            }
        }
    };

    if shell_out {
        let shell_vars = assignment.shell_export_vars(&ctx.caller_rel_dir);
        let prev_wt = std::env::var_os("GROVE_WORKTREE");
        let prev_keys = std::env::var("GROVE_EXPORTED_KEYS").ok();
        let exports = format_shell_exports_for_env(
            &ctx.worktree_path,
            &shell_vars,
            prev_wt.as_deref(),
            prev_keys.as_deref(),
        )?;
        print!("{exports}");
        return Ok(());
    }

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

fn format_shell_exports_for_env(
    worktree_path: &Path,
    shell_vars: &BTreeMap<String, String>,
    prev_worktree: Option<&OsStr>,
    prev_exported_keys: Option<&str>,
) -> Result<String, GroveError> {
    let exports = format_shell_exports(worktree_path, shell_vars)?;
    let stale_keys = collect_stale_exported_keys(prev_worktree, prev_exported_keys, worktree_path);

    let mut out = String::new();
    for key in stale_keys {
        if !shell_vars.contains_key(&key) {
            out.push_str("unset ");
            out.push_str(&key);
            out.push('\n');
        }
    }
    out.push_str(&exports);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_shell_exports_unsets_stale_validated_keys_on_worktree_switch() {
        let wt_a = Path::new("/tmp/grove-wt-a");
        let wt_b = Path::new("/tmp/grove-wt-b");
        let new_vars = BTreeMap::from([
            ("GROVE_SLOT".to_string(), "2".to_string()),
            ("PORT".to_string(), "3002".to_string()),
        ]);

        let rendered = format_shell_exports_for_env(
            wt_b,
            &new_vars,
            Some(wt_a.as_os_str()),
            Some("API_PORT,PORT,PATH,UNRELATED_VAR,BAD;KEY,WORKER_PORT"),
        )
        .expect("format exports");

        assert!(
            rendered.starts_with("unset API_PORT\nunset WORKER_PORT\nexport GROVE_WORKTREE="),
            "expected unset commands for stale validated keys before metadata exports, got:\n{rendered}"
        );
        assert!(!rendered.contains("unset PORT\n"));
        assert!(!rendered.contains("unset GROVE_SLOT\n"));
        assert!(!rendered.contains("unset PATH"));
        assert!(!rendered.contains("unset UNRELATED_VAR"));
        assert!(!rendered.contains("BAD;KEY"));
        assert!(rendered.contains("export GROVE_EXPORTED_KEYS='PORT'\n"));
        assert!(rendered.contains("export PORT='3002'\n"));

        // Same worktree does not emit unset commands.
        let same_wt = format_shell_exports_for_env(
            wt_b,
            &new_vars,
            Some(wt_b.as_os_str()),
            Some("API_PORT,PORT"),
        )
        .expect("format same worktree exports");
        assert!(!same_wt.contains("unset "));
    }
}
