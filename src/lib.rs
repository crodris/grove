pub mod classifier;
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
pub mod proc_scan;
pub mod quarantine;
pub mod rescue;
pub mod restore;
pub mod rm;
pub mod safe_fs;
pub mod sync;
pub mod trust;

#[cfg(test)]
mod test_util;

use crate::cli::{Cli, Command};
use crate::exit::{ExitCode, GroveError};
use clap::Parser;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io;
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

/// Removes [`SCRUBBED_GIT_ENV_VARS`] from a child [`std::process::Command`] without
/// mutating the current process environment.
pub fn scrub_git_command_env(cmd: &mut std::process::Command) {
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
}

/// Removes [`SCRUBBED_GIT_ENV_VARS`] from the current process environment during
/// single-threaded CLI binary startup before any threads are spawned.
///
/// # Safety
/// Must only be called before the process spawns any other threads (at the start of
/// `main`) so no concurrent thread can read or mutate the process environment.
#[doc(hidden)]
pub unsafe fn scrub_git_env_for_cli_startup() {
    for var in SCRUBBED_GIT_ENV_VARS {
        std::env::remove_var(var);
    }
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn stdin_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) != 0 }
}

pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn resolve_target_dir(explicit: Option<&Path>) -> Result<PathBuf, GroveError> {
    let cwd = std::env::current_dir()?;
    Ok(match explicit {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => cwd.join(p),
        None => cwd,
    })
}

pub(crate) fn trim_line_endings(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b'\n' || last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

pub(crate) fn is_access_or_rofs(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::EROFS)
        )
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    digest_to_hex(Sha256::digest(bytes))
}

pub(crate) fn digest_to_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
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
    let Ok(grove_home) = config::resolve_grove_home_path() else {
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
        Command::Ls {
            all,
            json,
            pr,
            size,
        } => commands::ls::exec(global_repo, all, json, pr, size),
        Command::Sync {
            dry_run,
            fetch,
            no_fetch,
            background,
            now,
            no_orphans,
            include_manual,
            stale_empty_hours,
            orphan_idle_hours,
        } => {
            let fetch_mode = if fetch {
                Some(true)
            } else if no_fetch {
                Some(false)
            } else {
                None
            };
            commands::sync::exec(
                global_repo,
                dry_run,
                fetch_mode,
                background,
                now,
                no_orphans,
                include_manual,
                stale_empty_hours,
                orphan_idle_hours,
            )
        }
        Command::Rm {
            target,
            force,
            allow_large_rescue,
            skip_special_files,
        } => commands::rm::exec(
            global_repo,
            &target,
            force,
            allow_large_rescue,
            skip_special_files,
        ),
        Command::Restore {
            branch_filter,
            repo_id,
            all_repos,
            apply,
            path,
            target_branch,
            in_place,
            force,
            overwrite,
            with_nested,
            recover_quarantine,
            rollback,
            finish,
            prune_older_than,
        } => commands::restore::exec(
            global_repo,
            branch_filter.as_deref(),
            repo_id.as_deref(),
            all_repos,
            apply.as_deref(),
            path.as_deref(),
            target_branch.as_deref(),
            in_place,
            force,
            overwrite,
            with_nested,
            recover_quarantine.as_ref().map(|opt| opt.as_deref()),
            rollback,
            finish,
            prune_older_than.as_deref(),
        ),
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
