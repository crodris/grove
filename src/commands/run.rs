use crate::commands::resolve_worktree_context;
use crate::config::GroveHome;
use crate::exit::GroveError;
use crate::git::GitRunner;
use crate::locks::LockManager;
use crate::ports::{
    allocate_or_get_slot, check_external_conflicts, lookup_existing_slot_status, reallocate_slot,
    substitute_argv_placeholders, validate_port_env_key, validate_run_env_file_selection,
    ConflictsReport, ExistingSlotLookup, SlotAssignment, SlotRequest,
};
use crate::{canonicalize_best_effort, is_access_or_rofs};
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
    validate_run_env_file_selection(&ctx.effective_config.ports, env_file, &ctx.caller_rel_dir)?;
    let req = ctx.slot_request(None);

    let assignment = if reallocate {
        let locks = LockManager::from_home(&ctx.home);
        let git = GitRunner::new();
        reallocate_slot(&ctx.home, &locks, &git, &req, &ctx.effective_config.env)?
    } else {
        match lookup_existing_slot_status(&ctx.home, &req)? {
            ExistingSlotLookup::Valid(found) if found.stored_vars_match => found.assignment,
            ExistingSlotLookup::Valid(found) => match allocate_slot_writable(&req) {
                Ok(updated) => updated,
                Err(err) if is_readonly_grove_home_error(&err) => found.assignment,
                Err(err) => return Err(err),
            },
            ExistingSlotLookup::InvalidSavedSlot(invalid_err) => match allocate_slot_writable(&req)
            {
                Ok(updated) => updated,
                Err(err) if is_readonly_grove_home_error(&err) => return Err(invalid_err),
                Err(err) => return Err(err),
            },
            ExistingSlotLookup::Missing => allocate_slot_writable(&req)?,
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
    let mut env_remove = Vec::new();
    if let Some(prev_wt) = std::env::var_os("GROVE_WORKTREE") {
        if !prev_wt.is_empty() {
            let prev_canon = canonicalize_best_effort(Path::new(&prev_wt));
            if prev_canon != ctx.worktree_path {
                if let Ok(prev_keys) = std::env::var("GROVE_EXPORTED_KEYS") {
                    for raw_key in prev_keys.split(',') {
                        let key = raw_key.trim();
                        if key.is_empty() {
                            continue;
                        }
                        if key == "GROVE_SLOT" || validate_port_env_key(key).is_ok() {
                            env_remove.push(key.to_string());
                        }
                    }
                }
            }
        }
    }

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
    let locks = LockManager::from_home(&writable_home);
    allocate_or_get_slot(&writable_home, &locks, req)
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
