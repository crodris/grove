pub mod doctor;
pub mod hydrate;
pub mod init;
pub mod new;
pub mod ports;
pub mod run;
pub mod skill;
pub mod uninstall;

use crate::config::{
    CliOverrides, EffectiveConfig, GroveHome, RepoEnrollment, RepoGroveToml, UserConfig,
};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolved_env_source, GitMode,
    GitRunner,
};
use crate::ports::{validate_ports_config, validate_ports_files_against_env_config, SlotRequest};
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Resolved repository, worktree, enrollment, and validated configuration context
/// shared across CLI subcommands.
#[derive(Debug, Clone)]
pub struct ResolvedWorktreeContext {
    pub home: GroveHome,
    pub user_config: UserConfig,
    pub repo_id: String,
    pub enrollment: RepoEnrollment,
    pub common_dir: PathBuf,
    pub gitdir: PathBuf,
    pub worktree_path: PathBuf,
    pub is_main: bool,
    pub is_primary: bool,
    pub effective_config: EffectiveConfig,
    pub caller_rel_dir: PathBuf,
}

impl ResolvedWorktreeContext {
    pub fn slot_request(&self, lock_deadline: Option<Instant>) -> SlotRequest {
        SlotRequest {
            repo_id: self.repo_id.clone(),
            gitdir: self.gitdir.clone(),
            worktree_path: self.worktree_path.clone(),
            ports_config: self.effective_config.ports.clone(),
            is_primary: self.is_primary,
            lock_deadline,
        }
    }
}

/// Resolves the enrolled repository and worktree context for `target_path` (or `global_repo`,
/// defaulting to current working directory).
///
/// When `writable_home` is `false`, performs strictly read-only operations with zero writes
/// to `$GROVE_HOME`, `<gitdir>`, `<common-dir>`, or the worktree (§5.2).
pub fn resolve_worktree_context(
    target_path: Option<&Path>,
    global_repo: Option<&Path>,
    writable_home: bool,
) -> Result<ResolvedWorktreeContext, GroveError> {
    let caller_cwd = std::env::current_dir()?;
    let explicit_target = target_path.or(global_repo);
    let target_dir = match explicit_target {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => caller_cwd.join(p),
        None => caller_cwd.clone(),
    };

    let home = if writable_home {
        GroveHome::ensure_initialized()?
    } else {
        GroveHome::resolve_readonly()?
    };

    let user_config = UserConfig::load_or_default(&home.config_path())?;

    let gate0 = check_gate0_pure_rust(&target_dir, &user_config)?;
    let (repo_id, enrollment, common_dir, gitdir, is_main) = match gate0 {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            common_dir,
            gitdir,
            is_main,
        } => (repo_id, enrollment, common_dir, gitdir, is_main),
        Gate0Result::Unenrolled => {
            return Err(GroveError::Operational(format!(
                "repository at {} is not enrolled with Grove; run `grove init` first",
                target_dir.display()
            )));
        }
        Gate0Result::MovedPath {
            expected, actual, ..
        } => {
            return Err(GroveError::Operational(format!(
                "enrolled repository moved from {} to {}; re-run `grove init` to update enrollment",
                expected.display(),
                actual.display()
            )));
        }
        Gate0Result::ForgedBacklink => {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing forged or symlinked .git metadata at {}",
                target_dir.display()
            )));
        }
    };

    let git = GitRunner::new();
    match check_remote_url_pin(&git, &common_dir, &enrollment)? {
        RemotePinStatus::Matched => {}
        RemotePinStatus::AddedRemote { actual } => {
            eprintln!(
                "grove: notice: repository added baseline remote `{actual}`; re-run `grove init` to pin it"
            );
        }
        RemotePinStatus::Changed { expected, actual } => {
            return Err(GroveError::TrustRefusal(format!(
                "baseline remote URL changed from `{expected}` to `{}`; re-run `grove init` to re-enroll",
                actual.as_deref().unwrap_or("<none>")
            )));
        }
    }
    let worktree_path = resolve_worktree_root(&git, &target_dir)?;
    let worktrees = list_worktrees(&git, &common_dir)?;

    let prelim_effective =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());

    let baseline_res = resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref());

    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let mut is_primary = is_main || env_source.as_deref() == Some(worktree_path.as_path());
    if let Ok(ref baseline) = baseline_res {
        let bare_primaries =
            bare_primary_worktrees(&worktrees, baseline, enrollment.env_source.as_deref());
        if bare_primaries.iter().any(|p| p == &worktree_path) {
            is_primary = true;
        }
    }

    let tracked = load_trust_aware_grove_toml(
        &git,
        &common_dir,
        &worktree_path,
        &gitdir,
        &user_config,
        &repo_id,
        &prelim_effective.trust,
        baseline_res.as_ref().ok(),
    )?;

    let effective_config = EffectiveConfig::merge(
        &user_config,
        Some(&repo_id),
        tracked.as_ref(),
        &CliOverrides::default(),
    );
    validate_ports_config(&effective_config.ports)?;
    validate_ports_files_against_env_config(&effective_config.ports, &effective_config.env)?;

    let canon_target = canonicalize_best_effort(&target_dir);
    let canon_wt = canonicalize_best_effort(&worktree_path);
    let caller_rel_dir = if let Ok(rel) = canon_target.strip_prefix(&canon_wt) {
        rel.to_path_buf()
    } else {
        PathBuf::new()
    };

    Ok(ResolvedWorktreeContext {
        home,
        user_config,
        repo_id,
        enrollment,
        common_dir,
        gitdir,
        worktree_path: canon_wt,
        is_main,
        is_primary,
        effective_config,
        caller_rel_dir,
    })
}

fn resolve_worktree_root(git: &GitRunner, target_dir: &Path) -> Result<PathBuf, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--show-toplevel"),
        ],
    )?;
    if out.status.success() {
        let raw = out.stdout_lossy();
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            return Ok(canonicalize_best_effort(Path::new(trimmed)));
        }
    }
    Ok(canonicalize_best_effort(target_dir))
}

#[allow(clippy::too_many_arguments)]
fn load_trust_aware_grove_toml(
    git: &GitRunner,
    common_dir: &Path,
    worktree_path: &Path,
    gitdir: &Path,
    user_config: &UserConfig,
    repo_id: &str,
    trust_config: &crate::config::TrustConfig,
    baseline: Option<&crate::git::ResolvedBaseline>,
) -> Result<Option<RepoGroveToml>, GroveError> {
    let Some(baseline) = baseline else {
        return Ok(None);
    };

    let hashes = crate::hydrate::compute_trust_hashes_for_head(
        git,
        gitdir,
        worktree_path,
        user_config,
        Some(repo_id),
    )
    .ok();

    let trust_state = evaluate_trust(&TrustContext {
        git: git.clone(),
        enrolled: true,
        common_dir: common_dir.to_path_buf(),
        worktree_path: worktree_path.to_path_buf(),
        gitdir: gitdir.to_path_buf(),
        trust_config: trust_config.clone(),
        baseline: baseline.clone(),
        target_head_oid: None,
        current_manifest_hash: hashes.as_ref().map(|h| h.manifest_hash.clone()),
        current_grove_toml_hash: hashes.as_ref().and_then(|h| h.grove_toml_hash.clone()),
        current_worktreeinclude_hash: hashes.as_ref().and_then(|h| h.worktreeinclude_hash.clone()),
    })?;

    let rev_spec = match trust_state {
        TrustState::FullTrust { .. } => Some("HEAD:.grove.toml".to_string()),
        TrustState::UntrustedPr { .. }
        | TrustState::Unverified { .. }
        | TrustState::BlockedTrustDowngrade { .. } => Some(format!("{}:.grove.toml", baseline.oid)),
        TrustState::Unenrolled => None,
    };

    let Some(spec) = rev_spec else {
        return Ok(None);
    };

    let out = git.run(
        GitMode::PreTrust,
        worktree_path,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("show"),
            OsStr::new(&spec),
        ],
    )?;

    if !out.status.success() {
        return Ok(None);
    }

    let text = String::from_utf8(out.stdout).map_err(|err| {
        GroveError::Operational(format!("invalid UTF-8 in tracked {spec}: {err}"))
    })?;
    let parsed = RepoGroveToml::parse(&text)?;
    Ok(Some(parsed))
}

pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
