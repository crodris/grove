use crate::exit::GroveError;
use crate::hydrate::{run_hydrate, HydrateOptions};
use crate::trust::TrustState;
use std::path::Path;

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
        git_post_checkout: parsed_post_checkout,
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
            }
            return Ok(());
        }
        Err(err) => return Err(err),
    };

    if hook_mode {
        if !quiet {
            for warning in &outcome.warnings {
                eprintln!("grove: {warning}");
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
            let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
            if is_tty {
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
