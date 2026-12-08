pub mod doctor;
pub mod hydrate;
pub mod init;
pub mod ls;
pub mod new;
pub mod ports;
pub mod restore;
pub mod rm;
pub mod run;
pub mod skill;
pub mod sync;
pub mod uninstall;

use crate::config::{
    CliOverrides, EffectiveConfig, GroveHome, RepoEnrollment, RepoGroveToml, UserConfig,
};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolve_worktree_root,
    resolved_env_source, GitMode, GitRunner,
};
use crate::hydrate::load_tracked_grove_toml;
use crate::ports::{
    validate_port_env_key, validate_ports_config, validate_ports_files_against_env_config,
    SlotRequest,
};
use crate::trust::{evaluate_trust, TrustContext};
use crate::{canonicalize_best_effort, resolve_target_dir};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(crate) struct EnrolledGate0 {
    pub repo_id: String,
    pub enrollment: RepoEnrollment,
    pub common_dir: PathBuf,
    pub gitdir: PathBuf,
    pub is_main: bool,
}

pub(crate) fn require_enrolled_gate0(
    target_dir: &Path,
    user_config: &UserConfig,
) -> Result<EnrolledGate0, GroveError> {
    match check_gate0_pure_rust(target_dir, user_config)? {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            common_dir,
            gitdir,
            is_main,
        } => Ok(EnrolledGate0 {
            repo_id,
            enrollment,
            common_dir,
            gitdir,
            is_main,
        }),
        Gate0Result::Unenrolled => Err(GroveError::Operational(format!(
            "repository at {} is not enrolled with Grove; run `grove init` first",
            target_dir.display()
        ))),
        Gate0Result::MovedPath {
            expected, actual, ..
        } => Err(GroveError::Operational(format!(
            "enrolled repository moved from {} to {}; re-run `grove init` to update enrollment",
            expected.display(),
            actual.display()
        ))),
        Gate0Result::ForgedBacklink => Err(GroveError::SafetyRefusal(format!(
            "refusing forged or symlinked .git metadata at {}",
            target_dir.display()
        ))),
    }
}

pub(crate) fn enforce_remote_url_pin(
    git: &GitRunner,
    common_dir: &Path,
    enrollment: &RepoEnrollment,
) -> Result<(), GroveError> {
    match check_remote_url_pin(git, common_dir, enrollment)? {
        RemotePinStatus::Matched => Ok(()),
        RemotePinStatus::AddedRemote { actual } => {
            eprintln!(
                "grove: notice: repository added baseline remote `{actual}`; re-run `grove init` to pin it"
            );
            Ok(())
        }
        RemotePinStatus::Changed { expected, actual } => Err(GroveError::TrustRefusal(format!(
            "baseline remote URL changed from `{expected}` to `{}`; re-run `grove init` to re-enroll",
            actual.as_deref().unwrap_or("<none>")
        ))),
    }
}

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
    pub baseline_error: Option<String>,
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

    pub(crate) fn baseline_error(&self) -> Option<GroveError> {
        self.baseline_error
            .as_ref()
            .map(|msg| GroveError::Operational(msg.clone()))
    }

    /// Returns `true` when baseline resolution failed and a `stored_vars_match` check
    /// alone cannot prove that tracked `.grove.toml` configuration is unnecessary.
    pub(crate) fn requires_baseline_for_stored_match(&self) -> bool {
        self.baseline_error.is_some()
            && (self.is_primary || self.worktree_path.join(".grove.toml").exists())
    }
}

/// Collects validated Grove-exported keys from a prior worktree's `GROVE_WORKTREE` /
/// `GROVE_EXPORTED_KEYS` metadata when switching to a different worktree (§6.1, §6.2).
pub(crate) fn collect_stale_exported_keys(
    prev_worktree: Option<&OsStr>,
    prev_exported_keys: Option<&str>,
    current_worktree: &Path,
) -> BTreeSet<String> {
    let mut stale = BTreeSet::new();
    let Some(prev_wt) = prev_worktree else {
        return stale;
    };
    if prev_wt.is_empty() {
        return stale;
    }
    let prev_canon = canonicalize_best_effort(Path::new(prev_wt));
    if prev_canon == current_worktree {
        return stale;
    }
    if let Some(prev_keys) = prev_exported_keys {
        for raw_key in prev_keys.split(',') {
            let key = raw_key.trim();
            if key.is_empty() {
                continue;
            }
            if key == "GROVE_SLOT" || validate_port_env_key(key).is_ok() {
                stale.insert(key.to_string());
            }
        }
    }
    stale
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
    let target_dir = resolve_target_dir(target_path.or(global_repo))?;

    let home = if writable_home {
        GroveHome::ensure_initialized()?
    } else {
        GroveHome::resolve_readonly()?
    };

    let user_config = UserConfig::load_or_default(&home.config_path())?;
    let EnrolledGate0 {
        repo_id,
        enrollment,
        common_dir,
        gitdir,
        is_main,
    } = require_enrolled_gate0(&target_dir, &user_config)?;

    let git = GitRunner::new();
    enforce_remote_url_pin(&git, &common_dir, &enrollment)?;
    let worktree_path = resolve_worktree_root(&git, GitMode::ReadOnly, &target_dir)?;
    let worktrees = list_worktrees(&git, &common_dir)?;

    let prelim_effective =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());

    let (baseline, baseline_error) =
        match resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref()) {
            Ok(resolved) => (Some(resolved), None),
            Err(err) if writable_home => return Err(err),
            Err(err) => (None, Some(err.to_string())),
        };

    let env_source = resolved_env_source(&worktrees, enrollment.env_source.as_deref());
    let mut is_primary = is_main || env_source.as_deref() == Some(worktree_path.as_path());
    if let Some(ref baseline) = baseline {
        let bare_primaries =
            bare_primary_worktrees(&worktrees, baseline, enrollment.env_source.as_deref());
        if bare_primaries.contains(&worktree_path) {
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
        baseline.as_ref(),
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
        baseline_error,
    })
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

    load_tracked_grove_toml(git, gitdir, worktree_path, &trust_state, baseline)
}
