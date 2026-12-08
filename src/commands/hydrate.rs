use crate::exit::GroveError;
use crate::hooks;
use crate::hydrate::{run_hydrate, HydrateOptions};
use crate::trust::TrustState;
use crate::{resolve_target_dir, stdin_is_tty};
use std::path::{Path, PathBuf};

/// Executes `grove hydrate [path] [--quiet] [--git-post-checkout <prev> <new> <flag>] [--session-start] [--trust] [--allow-dirty]` (§6.2, §6.3).
pub fn exec(
    global_repo: Option<&Path>,
    path: Option<&Path>,
    quiet: bool,
    git_post_checkout: Option<&[String]>,
    session_start: bool,
    trust: bool,
    allow_dirty: bool,
) -> Result<(), GroveError> {
    let parsed_post_checkout = match git_post_checkout {
        Some(args) if args.len() == 3 => Some((args[0].clone(), args[1].clone(), args[2].clone())),
        Some(_) => {
            return Err(GroveError::Usage(
                "--git-post-checkout requires exactly 3 arguments: <PREV> <NEW> <FLAG>".into(),
            ));
        }
        None => None,
    };

    let opts = HydrateOptions {
        target_path: path.map(Path::to_path_buf),
        global_repo: global_repo.map(Path::to_path_buf),
        quiet,
        git_post_checkout: parsed_post_checkout.clone(),
        session_start,
        trust,
        allow_dirty,
    };

    let hook_mode = opts.is_hook_mode();
    let outcome = match run_hydrate(&opts) {
        Ok(outcome) => outcome,
        Err(err) if hook_mode => {
            if !quiet {
                eprintln!("grove: warning: {err}");
            } else if parsed_post_checkout.is_some() && has_orig_post_checkout(path.or(global_repo))
            {
                eprintln!(
                    "grove: warning: skipped post-checkout.grove-orig after hydration error: {err}"
                );
            }
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    if session_start {
        let claude_env_file = std::env::var_os("CLAUDE_ENV_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        if let Err(err) = hooks::emit_session_start_output(&outcome, claude_env_file.as_deref()) {
            if !quiet {
                eprintln!("grove: warning: failed to emit SessionStart output: {err}");
            }
        }
        return Ok(());
    }

    if let Some((prev, new_oid, flag)) = parsed_post_checkout {
        if !quiet {
            for warning in &outcome.warnings {
                eprintln!("grove: {warning}");
            }
        }
        let target_dir = resolve_target_dir(path.or(global_repo)).ok();
        let common_dir = outcome.common_dir.clone().or_else(|| {
            target_dir
                .as_deref()
                .and_then(hooks::discover_common_dir_best_effort)
        });
        if let Some(common_dir) = common_dir {
            let chain_untrusted = outcome
                .effective_config
                .as_ref()
                .is_some_and(|c| c.hooks.chain_untrusted_orig);
            let args = [prev, new_oid, flag];
            match hooks::maybe_chain_orig_post_checkout(
                &common_dir,
                &outcome.trust_state,
                outcome.is_pass_through_skip,
                chain_untrusted,
                &args,
            ) {
                Ok(0) => {}
                Ok(code) => {
                    return Err(GroveError::PassthroughExit(code));
                }
                Err(err) => {
                    if !quiet {
                        eprintln!("grove: warning: {err}");
                    }
                }
            }
        }
        return Ok(());
    }

    // Pass-through skip conditions (unborn HEAD, in-progress Git op, trusted primary checkout)
    // exit 0 immediately on manual CLI as well (§6.3).
    if outcome.is_pass_through_skip {
        if !quiet {
            for warning in &outcome.warnings {
                eprintln!("grove: {warning}");
            }
        }
        return Ok(());
    }

    // Manual CLI invocation: enforce §5.4 exit codes (10 for trust refusals, 1 for operational/install failures).
    match &outcome.trust_state {
        TrustState::UntrustedPr { .. } => {
            return Err(GroveError::TrustRefusal(
                "untrusted PR checkout; skipping secrets and auto-install".into(),
            ));
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            return Err(GroveError::TrustRefusal(format!(
                "BLOCKED_TRUST_DOWNGRADE ({reason}): existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree"
            )));
        }
        TrustState::Unverified { reason } => {
            if stdin_is_tty() {
                return Err(GroveError::TrustRefusal(format!(
                    "unverified checkout ({reason}); skipping secrets and auto-install. Push your branch or run `grove hydrate --trust` on an interactive terminal"
                )));
            }
            return Err(GroveError::TrustRefusal(format!(
                "unverified checkout ({reason}); skipping secrets and auto-install"
            )));
        }
        TrustState::Unenrolled => {
            return Err(GroveError::Operational(
                "repository is not enrolled with Grove; run `grove init` first".into(),
            ));
        }
        TrustState::FullTrust { .. } => {}
    }

    if !quiet {
        for warning in &outcome.warnings {
            eprintln!("grove: {warning}");
        }
    }

    if outcome.timed_out {
        return Err(GroveError::Operational(
            "hydration timed out before completing all ecosystems".into(),
        ));
    }

    if !outcome.failed_ecosystems.is_empty() {
        let summary: Vec<String> = outcome
            .failed_ecosystems
            .iter()
            .map(|(k, msg)| format!("{k}: {msg}"))
            .collect();
        return Err(GroveError::Operational(format!(
            "dependency hydration failed: {}",
            summary.join("; ")
        )));
    }

    if !quiet {
        if let Some(ref slot) = outcome.slot {
            if !outcome.hydrated_ecosystems.is_empty() {
                eprintln!(
                    "grove: hydrated {} (slot {})",
                    outcome.hydrated_ecosystems.join(", "),
                    slot.slot
                );
            }
        }
    }

    Ok(())
}

fn has_orig_post_checkout(target: Option<&Path>) -> bool {
    let Ok(target_dir) = resolve_target_dir(target) else {
        return false;
    };
    let Some(common_dir) = hooks::discover_common_dir_best_effort(&target_dir) else {
        return false;
    };
    std::fs::symlink_metadata(common_dir.join("hooks").join("post-checkout.grove-orig")).is_ok()
}
