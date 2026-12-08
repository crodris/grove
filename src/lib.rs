pub mod cli;
pub mod commands;
pub mod config;
pub mod env_sync;
pub mod exit;
pub mod gate;
pub mod git;
pub mod hooks;
pub mod hydrate;
pub mod locks;
pub mod ports;
pub mod safe_fs;
pub mod trust;

use crate::cli::{Cli, Command};
use crate::exit::{ExitCode, GroveError};
use clap::Parser;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Static local-git environment variables scrubbed on startup before any
/// Gate 0 check or Git subprocess invocation (§4.1).
pub const SCRUBBED_GIT_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_SUPER_PREFIX",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_QUARANTINE_PATH",
];

fn scrub_git_env() {
    for var in SCRUBBED_GIT_ENV_VARS {
        std::env::remove_var(var);
    }
}

fn resolve_grove_home() -> Option<PathBuf> {
    if let Some(val) = std::env::var_os("GROVE_HOME") {
        if !val.is_empty() {
            return Some(PathBuf::from(val));
        }
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".grove"))
}

/// Top-level v2 directories inside `$GROVE_HOME` skipped during bounded legacy `.asif` scans.
const GROVE_V2_HOME_SUBDIRS: &[&str] = &["bin", "locks", "saved", "quarantine", "tmp", "logs"];

/// Counts legacy Grove v1 `.asif` files inside `grove_home` up to depth 3
/// (`$GROVE_HOME/*.asif`, `$GROVE_HOME/<key>/*.asif`, `$GROVE_HOME/<key>/workspaces/*.asif`)
/// without following symlinks and skipping v2 subdirectories.
pub fn count_legacy_asif_files(grove_home: &Path) -> usize {
    fn scan(dir: &Path, depth: usize) -> usize {
        if depth > 3 {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut count = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth == 1
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| GROVE_V2_HOME_SUBDIRS.contains(&n))
                {
                    continue;
                }
                if depth < 3 {
                    count += scan(&path, depth + 1);
                }
            } else if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("asif"))
            {
                count += 1;
            }
        }
        count
    }

    scan(grove_home, 1)
}

fn warn_on_legacy_asif() {
    let Some(grove_home) = resolve_grove_home() else {
        return;
    };
    if count_legacy_asif_files(&grove_home) > 0 {
        eprintln!(
            "grove: notice: found legacy v1 .asif file(s) in {}; v2 uses plain directories and leaves them untouched",
            grove_home.display()
        );
    }
}

fn dispatch(cli: Cli) -> Result<(), GroveError> {
    let global_repo = cli.repo.as_deref();
    match cli.command {
        Command::Skill => commands::skill::exec(),
        Command::Init { yes } => commands::init::exec(global_repo, yes),
        Command::New {
            branch,
            base,
            trust,
        } => commands::new::exec(global_repo, &branch, base.as_deref(), trust),
        Command::Doctor { scan } => commands::doctor::exec(global_repo, scan),
        Command::Uninstall {
            target_repo,
            with_worktrees,
            purge_saved,
            global,
        } => commands::uninstall::exec(
            global_repo,
            target_repo.as_deref(),
            with_worktrees,
            purge_saved,
            global,
        ),
        Command::Ports {
            path,
            json,
            shell,
            reallocate,
        } => commands::ports::exec(global_repo, path.as_deref(), json, shell, reallocate),
        Command::Run {
            path,
            env_file,
            reallocate,
            cmd,
        } => commands::run::exec(
            global_repo,
            path.as_deref(),
            env_file.as_deref(),
            reallocate,
            &cmd,
        ),
        Command::Hydrate {
            path,
            quiet,
            git_post_checkout,
            session_start,
            trust,
            allow_dirty,
        } => commands::hydrate::exec(
            global_repo,
            path.as_deref(),
            quiet,
            git_post_checkout.as_deref(),
            session_start,
            trust,
            allow_dirty,
        ),
    }
}

/// Shared CLI entrypoint returning a raw process exit status, preserving exact
/// non-zero exit codes passed through from chained hooks such as `post-checkout.grove-orig` (§6.1).
pub fn run_exit_code<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    scrub_git_env();

    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return match code {
                0 => ExitCode::Success.as_i32(),
                _ => ExitCode::Usage.as_i32(),
            };
        }
    };

    let quiet_hook = matches!(cli.command, Command::Hydrate { quiet: true, .. });
    if !quiet_hook {
        warn_on_legacy_asif();
    }

    match dispatch(cli) {
        Ok(()) => ExitCode::Success.as_i32(),
        Err(GroveError::PassthroughExit(code)) => code,
        Err(err) => {
            eprintln!("grove: {err}");
            err.exit_code().as_i32()
        }
    }
}

/// Shared CLI entrypoint for library callers expecting a typed [`ExitCode`].
pub fn run<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match run_exit_code(args) {
        0 => ExitCode::Success,
        2 => ExitCode::Usage,
        3 => ExitCode::SafetyRefusal,
        10 => ExitCode::TrustRefusal,
        _ => ExitCode::Operational,
    }
}
