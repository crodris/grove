use crate::commands::{collect_stale_exported_keys, resolve_worktree_context};
use crate::config::GroveHome;
use crate::exit::GroveError;
use crate::git::GitRunner;
use crate::is_access_or_rofs;
use crate::locks::LockManager;
use crate::ports::{
    allocate_or_get_slot, check_external_conflicts,
    check_recomputed_slot_against_saved_reservations, lookup_existing_slot_status, reallocate_slot,
    substitute_argv_placeholders, validate_run_env_file_selection, ConflictsReport,
    ExistingSlotLookup, SlotAssignment, SlotRequest,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

/// Fully prepared direct-exec command produced by [`prepare_run_command`].
#[derive(Debug, Clone)]
pub struct PreparedRunCommand {
    pub program: OsString,
    pub args: Vec<OsString>,
    pub env_remove: Vec<String>,
    pub env_set: BTreeMap<String, String>,
    pub conflicts: ConflictsReport,
}

/// Resolves the target worktree's port assignment, stale-key removals, environment
/// injections, and substituted argument vector without executing the child process.
pub fn prepare_run_command(
    global_repo: Option<&Path>,
    path: Option<&Path>,
    env_file: Option<&Path>,
    reallocate: bool,
    cmd: &[String],
) -> Result<PreparedRunCommand, GroveError> {
    if cmd.is_empty() {
        return Err(GroveError::Usage(
            "missing command to execute after `--`".into(),
        ));
    }

    let ctx = resolve_worktree_context(path, global_repo, reallocate)?;
    if let Err(err) =
        validate_run_env_file_selection(&ctx.effective_config.ports, env_file, &ctx.caller_rel_dir)
    {
        if let Some(baseline_err) = ctx.baseline_error() {
            return Err(baseline_err);
        }
        return Err(err);
    }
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
                if let Some(baseline_err) = ctx.baseline_error() {
                    return Err(baseline_err);
                }
                match allocate_slot_writable(&req) {
                    Ok(updated) => updated,
                    Err(err) if is_readonly_grove_home_error(&err) => {
                        ensure_recomputed_slot_has_no_reservation_conflict(
                            &ctx.home,
                            &req,
                            &found.assignment,
                            &err,
                        )?;
                        found.assignment
                    }
                    Err(err) => return Err(err),
                }
            }
            ExistingSlotLookup::InvalidSavedSlot(invalid_err) => {
                if let Some(baseline_err) = ctx.baseline_error() {
                    return Err(baseline_err);
                }
                match allocate_slot_writable(&req) {
                    Ok(updated) => updated,
                    Err(err) if is_readonly_grove_home_error(&err) => return Err(invalid_err),
                    Err(err) => return Err(err),
                }
            }
            ExistingSlotLookup::Missing => {
                if let Some(baseline_err) = ctx.baseline_error() {
                    return Err(baseline_err);
                }
                allocate_slot_writable(&req)?
            }
        }
    };

    let conflicts = check_external_conflicts(&assignment);
    let injected = assignment.resolve_run_vars(env_file, &ctx.caller_rel_dir)?;

    let wt_str = ctx.worktree_path.to_str().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "non-UTF-8 worktree path: {}",
            ctx.worktree_path.display()
        ))
    })?;

    // Clear stale keys exported by a different worktree's `CLAUDE_ENV_FILE` / `grove run` (§6.1, §6.2).
    let prev_wt = std::env::var_os("GROVE_WORKTREE");
    let prev_keys = std::env::var("GROVE_EXPORTED_KEYS").ok();
    let env_remove: Vec<String> =
        collect_stale_exported_keys(prev_wt.as_deref(), prev_keys.as_deref(), &ctx.worktree_path)
            .into_iter()
            .collect();

    let exported_keys: Vec<&str> = injected.keys().map(String::as_str).collect();
    let mut env_set = BTreeMap::new();
    env_set.insert("GROVE_WORKTREE".to_string(), wt_str.to_string());
    env_set.insert("GROVE_SLOT".to_string(), assignment.slot.to_string());
    env_set.insert("GROVE_EXPORTED_KEYS".to_string(), exported_keys.join(","));
    for (k, v) in &injected {
        env_set.insert(k.clone(), v.clone());
    }

    let mut subst_vars = injected;
    subst_vars.insert("GROVE_SLOT".to_string(), assignment.slot.to_string());

    let program = OsString::from(&cmd[0]);
    let raw_args: Vec<OsString> = cmd[1..].iter().map(OsString::from).collect();
    let args = substitute_argv_placeholders(&raw_args, &subst_vars);

    Ok(PreparedRunCommand {
        program,
        args,
        env_remove,
        env_set,
        conflicts,
    })
}

/// Executes `grove run [--path <wt>] [--env-file <rel>] [--reallocate] -- <cmd> [args...]` (§6.2, §6.5).
///
/// Preserves the caller's full environment and `PATH`, clears stale `GROVE_EXPORTED_KEYS`
/// when `GROVE_WORKTREE != cwd_wt`, injects worktree port variables, substitutes known
/// `{{VAR}}` placeholders in `<args...>`, and performs direct `exec` (zero shell).
pub fn exec(
    global_repo: Option<&Path>,
    path: Option<&Path>,
    env_file: Option<&Path>,
    reallocate: bool,
    cmd: &[String],
) -> Result<(), GroveError> {
    let prepared = prepare_run_command(global_repo, path, env_file, reallocate, cmd)?;

    if let ConflictsReport::Checked(ref list) = prepared.conflicts {
        if !list.is_empty() {
            let summary: Vec<String> = list
                .iter()
                .map(|c| format!("{}={}", c.var, c.port))
                .collect();
            eprintln!(
                "grove: warning: external port conflict on {}; pass `--reallocate` to claim a fresh slot",
                summary.join(", ")
            );
        }
    }

    let mut command = Command::new(&prepared.program);
    for stale_key in &prepared.env_remove {
        command.env_remove(stale_key);
    }
    for (k, v) in &prepared.env_set {
        command.env(k, v);
    }
    command.args(&prepared.args);

    let err = command.exec();
    Err(GroveError::Operational(format!(
        "failed to exec `{}`: {err}",
        prepared.program.to_string_lossy()
    )))
}

fn allocate_slot_writable(req: &SlotRequest) -> Result<SlotAssignment, GroveError> {
    let writable_home = GroveHome::ensure_initialized()?;
    allocate_slot_in_home(&writable_home, req)
}

fn allocate_slot_in_home(
    home: &GroveHome,
    req: &SlotRequest,
) -> Result<SlotAssignment, GroveError> {
    let locks = LockManager::from_home(home);
    // Canonical lock order (§5.3): Rank 2 (Worktree) -> Rank 6 (Slots), keeping slot
    // allocation synchronized with concurrent `grove hydrate` / `grove ports --reallocate` updates.
    let _wt_lock = if req.is_primary {
        None
    } else {
        Some(locks.acquire_worktree_path(&req.gitdir, req.lock_deadline)?)
    };
    allocate_or_get_slot(home, &locks, req)
}

fn ensure_recomputed_slot_has_no_reservation_conflict(
    home: &GroveHome,
    req: &SlotRequest,
    assignment: &SlotAssignment,
    readonly_err: &GroveError,
) -> Result<(), GroveError> {
    check_recomputed_slot_against_saved_reservations(home, req, assignment, readonly_err)
}

fn is_readonly_grove_home_error(err: &GroveError) -> bool {
    match err {
        GroveError::Io(io_err) => is_access_or_rofs(io_err),
        GroveError::Operational(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("permission denied")
                || lower.contains("read-only file system")
                || lower.contains("operation not permitted")
                || lower.contains("eacces")
                || lower.contains("erofs")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::allocate_slot_in_home;
    use crate::config::{read_json_optional, GroveHome, PortsConfig, SlotsState};
    use crate::locks::LockManager;
    use crate::ports::SlotRequest;
    use std::collections::BTreeMap;
    use std::fs;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[test]
    fn allocate_slot_in_home_waits_for_worktree_lock_and_succeeds_after_release() {
        let temp = TempDir::new().expect("create tempdir");
        let root = fs::canonicalize(temp.path()).expect("canonicalize tempdir");
        let home = GroveHome::ensure_initialized_at(root.join("grove-home")).expect("init home");
        let gitdir = root.join("gitdir-wt1");
        let wt_path = root.join("wt1");
        fs::create_dir_all(&gitdir).expect("create gitdir");
        fs::create_dir_all(&wt_path).expect("create wt_path");

        let holder_locks = LockManager::from_home(&home);
        let wt_guard = holder_locks
            .acquire_worktree_path(&gitdir, None)
            .expect("acquire worktree.lock as simulated hydrate holder");

        let ports_config = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 46000)]),
            files: BTreeMap::new(),
        };

        let blocked_req = SlotRequest {
            repo_id: "run-wt-lock-unit".to_string(),
            gitdir: gitdir.clone(),
            worktree_path: wt_path.clone(),
            ports_config: ports_config.clone(),
            is_primary: false,
            lock_deadline: Some(Instant::now() + Duration::from_millis(80)),
        };

        let err = allocate_slot_in_home(&home, &blocked_req)
            .expect_err("allocate_slot_in_home must block/time out while worktree.lock is held");
        assert!(
            err.to_string().contains("timed out waiting for lock"),
            "expected lock timeout error, got: {err}"
        );
        let slots_while_locked =
            read_json_optional::<SlotsState>(&home.slots_path()).expect("read slots");
        assert!(
            slots_while_locked.is_none(),
            "slots.json must not be mutated while worktree.lock is held"
        );

        drop(wt_guard);

        let unblocked_req = SlotRequest {
            lock_deadline: Some(Instant::now() + Duration::from_secs(2)),
            ..blocked_req
        };
        let assignment = allocate_slot_in_home(&home, &unblocked_req)
            .expect("allocate_slot_in_home must succeed once worktree.lock is released");
        assert_eq!(assignment.slot, 1);
        assert_eq!(assignment.vars["PORT"], 46010);
    }
}
