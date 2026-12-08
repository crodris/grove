use crate::commands::canonicalize_best_effort;
use crate::commands::doctor;
use crate::config::{GroveHome, RepoEnrollment, UserConfig};
use crate::exit::GroveError;
use crate::gate::normalize_remote_url;
use crate::git::{list_worktrees, resolve_baseline, GitMode, GitRunner};
use crate::hooks::{
    install_claude_session_start, install_launcher, install_post_checkout_hook,
    install_skill_files, HookInstallOutcome,
};
use crate::locks::LockManager;
use crate::safe_fs::SafeRoot;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};

const MAX_GROVE_ID_BYTES: u64 = 4096;

/// Executes `grove init [--yes]` (§4.2, §6.1, §6.2).
pub fn exec(global_repo: Option<&Path>, yes: bool) -> Result<(), GroveError> {
    let git = GitRunner::new();
    git.check_version()?;

    let caller_cwd = std::env::current_dir()?;
    let target_dir = match global_repo {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => caller_cwd.join(p),
        None => caller_cwd,
    };

    let (common_dir, worktree_root) = discover_git_repo(&git, &target_dir)?;

    if !yes {
        let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
        if !is_tty {
            return Err(GroveError::Usage(
                "grove init requires `--yes` in non-interactive mode".into(),
            ));
        }
        let mut stderr = io::stderr();
        writeln!(stderr, "Grove v2 will:")?;
        writeln!(
            stderr,
            "  - Enroll repository {} and write <common-dir>/grove/id",
            common_dir.display()
        )?;
        writeln!(stderr, "  - Install/update $GROVE_HOME/bin/grove launcher")?;
        writeln!(
            stderr,
            "  - Install Git post-checkout hook (unless core.hooksPath is set)"
        )?;
        writeln!(
            stderr,
            "  - Wire Claude Code SessionStart hook in ~/.claude/settings.json and install SKILL.md"
        )?;
        write!(stderr, "Proceed? [y/N] ")?;
        stderr.flush()?;

        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        let ans = line.trim().to_ascii_lowercase();
        if ans != "y" && ans != "yes" {
            eprintln!("grove: init cancelled");
            return Ok(());
        }
    }

    let home = GroveHome::ensure_initialized()?;
    let locks = LockManager::from_home(&home);

    // Acquire rank-1 `config.lock` for enrollment mutation (§5.3).
    let (repo_id, nonce_uuid) = {
        let _config_lock = locks.acquire_config(None)?;
        let mut user_config = UserConfig::load_or_default(&home.config_path())?;

        let existing_nonce = read_existing_grove_id(&common_dir)?;
        let (repo_id, nonce_uuid, mut enrollment) =
            resolve_enrollment_identity(&common_dir, &user_config, existing_nonce.as_deref())?;

        // Write `<common-dir>/grove/id` atomically with mode `0600` (§4.2).
        let common_root = SafeRoot::open(&common_dir)?;
        let id_bytes = format!("{nonce_uuid}\n");
        common_root.write_atomic_replace(
            Path::new("grove/id"),
            id_bytes.as_bytes(),
            0o600,
            true,
        )?;

        enrollment.id = nonce_uuid.clone();
        enrollment.canonical_common_dir = common_dir.clone();

        // Resolve baseline ref & normalized remote URL.
        let baseline =
            resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref()).ok();
        let baseline_remote = baseline
            .as_ref()
            .and_then(|b| b.remote_name.clone())
            .unwrap_or_else(|| "origin".to_string());
        enrollment.baseline_ref = baseline.as_ref().map(|b| b.ref_name.clone());
        enrollment.baseline_remote_url_normalized =
            query_normalized_remote_url(&git, &common_dir, &baseline_remote)?;

        // Ensure baseline remote is included in `trusted_remotes` when configuring defaults.
        if enrollment.trust.trusted_remotes.is_none() {
            let mut remotes = vec!["origin".to_string()];
            if !remotes.contains(&baseline_remote) {
                remotes.push(baseline_remote);
            }
            enrollment.trust.trusted_remotes = Some(remotes);
        }

        // Snapshot sanitized non-repo `fallback_bin_dirs` from current PATH (§4.4).
        let worktrees = list_worktrees(&git, &common_dir).unwrap_or_default();
        let mut repo_roots: Vec<PathBuf> = worktrees.iter().map(|w| w.path.clone()).collect();
        repo_roots.push(worktree_root.clone());
        repo_roots.push(common_dir.clone());
        enrollment.fallback_bin_dirs =
            snapshot_fallback_bin_dirs(std::env::var_os("PATH").as_deref(), &repo_roots);

        user_config.repos.insert(repo_id.clone(), enrollment);
        user_config.save_atomic(&home.config_path())?;
        (repo_id, nonce_uuid)
    };

    // Install user-owned launcher `$GROVE_HOME/bin/grove`.
    let launcher_path = install_launcher(&home)?;

    // Install per-repo Git `post-checkout` hook (respecting `core.hooksPath`).
    let hook_outcome = install_post_checkout_hook(&common_dir, &home)?;

    // Install Claude Code `SessionStart` hook & global `SKILL.md`.
    let mut installed_skills = Vec::new();
    let mut settings_installed = None;
    if let Some(home_dir) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
    {
        let settings_path = home_dir.join(".claude/settings.json");
        install_claude_session_start(&settings_path, &home)?;
        settings_installed = Some(settings_path);
        installed_skills = install_skill_files(&home_dir)?;
    }

    eprintln!("grove: enrolled repo `{repo_id}` (id={nonce_uuid})");
    eprintln!("grove: launcher updated at {}", launcher_path.display());
    match hook_outcome {
        HookInstallOutcome::Installed => {
            eprintln!(
                "grove: installed Git post-checkout hook at {}",
                common_dir.join("hooks/post-checkout").display()
            );
        }
        HookInstallOutcome::Updated => {
            eprintln!(
                "grove: updated Git post-checkout hook at {}",
                common_dir.join("hooks/post-checkout").display()
            );
        }
        HookInstallOutcome::InstalledWithBackup { orig_path } => {
            eprintln!(
                "grove: moved prior post-checkout hook to {} and installed Grove wrapper",
                orig_path.display()
            );
        }
        HookInstallOutcome::SkippedCustomHooksPath { hooks_path } => {
            if hooks_path.to_ascii_lowercase().contains("husky") {
                eprintln!(
                    "grove: notice: Husky detected (core.hooksPath = {hooks_path}); did not modify tracked .husky/ files. Claude Code SessionStart + `grove skill` handle hydration (for T3 Code / Fathom, run `grove hydrate --quiet` or invoke it from .husky/post-checkout)."
                );
            } else {
                eprintln!(
                    "grove: notice: custom core.hooksPath = {hooks_path} is set; did not install .git/hooks/post-checkout. Claude Code SessionStart + `grove skill` handle hydration."
                );
            }
        }
        HookInstallOutcome::RefusedOrigExists {
            hook_path,
            orig_path,
        } => {
            eprintln!(
                "grove: warning: {} was replaced by another tool while {} already exists; refusing to clobber backup",
                hook_path.display(),
                orig_path.display()
            );
        }
    }
    if let Some(settings_path) = settings_installed {
        eprintln!(
            "grove: wired Claude Code SessionStart hook in {}",
            settings_path.display()
        );
    }
    if !installed_skills.is_empty() {
        let list: Vec<String> = installed_skills
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        eprintln!("grove: installed SKILL.md to {}", list.join(", "));
    }

    // Run read-only `grove doctor --scan` to surface concrete repo findings immediately (§6.1).
    let mut stderr = io::stderr();
    let _ = doctor::run_doctor_to_writer(Some(&worktree_root), true, &mut stderr);

    Ok(())
}

fn discover_git_repo(git: &GitRunner, target_dir: &Path) -> Result<(PathBuf, PathBuf), GroveError> {
    let common_out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    if !common_out.status.success() {
        return Err(GroveError::Operational(format!(
            "not inside a Git repository: {}",
            target_dir.display()
        )));
    }
    let common_raw = common_out.stdout_lossy();
    let common_dir = canonicalize_best_effort(Path::new(common_raw.trim_end_matches(['\r', '\n'])));

    let top_out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--show-toplevel"),
        ],
    )?;
    let wt_root = if top_out.status.success() {
        let s = top_out.stdout_lossy();
        let trimmed = s.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            canonicalize_best_effort(Path::new(trimmed))
        } else {
            canonicalize_best_effort(target_dir)
        }
    } else {
        canonicalize_best_effort(target_dir)
    };

    Ok((common_dir, wt_root))
}

fn read_existing_grove_id(common_dir: &Path) -> Result<Option<String>, GroveError> {
    let root = SafeRoot::open(common_dir)?;
    match root.read_capped(Path::new("grove/id"), MAX_GROVE_ID_BYTES) {
        Ok(bytes) => {
            let trimmed = String::from_utf8_lossy(&bytes).trim().to_string();
            Ok((!trimmed.is_empty()).then_some(trimmed))
        }
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn resolve_enrollment_identity(
    common_dir: &Path,
    user_config: &UserConfig,
    existing_nonce: Option<&str>,
) -> Result<(String, String, RepoEnrollment), GroveError> {
    if let Some(nonce) = existing_nonce {
        let matched = user_config
            .repos
            .get_key_value(nonce)
            .or_else(|| {
                user_config
                    .repos
                    .iter()
                    .find(|(_, v)| !v.id.is_empty() && v.id == nonce)
            })
            .map(|(k, v)| (k.clone(), v.clone()));

        if let Some((existing_key, existing_entry)) = matched {
            let expected_canon = canonicalize_best_effort(&existing_entry.canonical_common_dir);
            if expected_canon == common_dir {
                // Re-initializing the same enrolled repository.
                let id_val = if existing_entry.id.is_empty() {
                    nonce.to_string()
                } else {
                    existing_entry.id.clone()
                };
                return Ok((existing_key, id_val, existing_entry));
            }

            // Check whether the original `canonical_common_dir` still exists with the same UUID
            // (`cp -R` clone collision guard, §4.2).
            let orig_still_owns_nonce = expected_canon.is_dir()
                && read_existing_grove_id(&expected_canon)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some(nonce);

            if !orig_still_owns_nonce {
                // Enrolled repo was moved/renamed: keep `<repo-id>` so `$GROVE_HOME/saved/<repo-id>/` stays attached.
                let id_val = if existing_entry.id.is_empty() {
                    nonce.to_string()
                } else {
                    existing_entry.id.clone()
                };
                return Ok((existing_key, id_val, existing_entry));
            }
            // Otherwise fall through to generate a brand-new UUID for this `cp -R` copy!
        }
    }

    let uuid = generate_uuid_v4()?;
    let repo_name = derive_sanitized_repo_name(common_dir);
    let repo_id = format!("{repo_name}-{uuid}");
    Ok((repo_id, uuid, RepoEnrollment::default()))
}

fn query_normalized_remote_url(
    git: &GitRunner,
    common_dir: &Path,
    remote_name: &str,
) -> Result<Option<String>, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("remote"),
            OsStr::new("get-url"),
            OsStr::new("--"),
            OsStr::new(remote_name),
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(normalize_remote_url(out.stdout_lossy().trim()))
}

fn snapshot_fallback_bin_dirs(
    inherited_path: Option<&OsStr>,
    repo_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let Some(raw) = inherited_path else {
        return Vec::new();
    };
    let canon_roots: Vec<PathBuf> = repo_roots
        .iter()
        .map(|r| canonicalize_best_effort(r))
        .collect();
    let mut seen = HashSet::new();
    let mut dirs = Vec::new();
    for entry in std::env::split_paths(raw) {
        if !entry.is_absolute()
            || entry.as_os_str().is_empty()
            || entry
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            continue;
        }
        if !entry.is_dir() {
            continue;
        }
        let canon = canonicalize_best_effort(&entry);
        if canon_roots
            .iter()
            .any(|r| entry.starts_with(r) || canon.starts_with(r))
        {
            continue;
        }
        if seen.insert(entry.clone()) {
            dirs.push(entry);
        }
    }
    dirs
}

fn derive_sanitized_repo_name(common_dir: &Path) -> String {
    let raw_name = if common_dir.file_name() == Some(OsStr::new(".git")) {
        common_dir
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
    } else {
        common_dir.file_name().map(|n| {
            let s = n.to_string_lossy();
            s.strip_suffix(".git").unwrap_or(&s).to_string()
        })
    }
    .unwrap_or_else(|| "repo".to_string());

    let mut sanitized = String::new();
    let mut prev_dash = false;
    for ch in raw_name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '.' | '_' | '-')
        {
            sanitized.push(lower);
            prev_dash = lower == '-';
        } else if !prev_dash && !sanitized.is_empty() {
            sanitized.push('-');
            prev_dash = true;
        }
        if sanitized.len() >= 40 {
            break;
        }
    }
    let trimmed = sanitized.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "repo".to_string()
    } else {
        trimmed
    }
}

/// Generates a cryptographically random RFC 4122 UUIDv4 string from `/dev/urandom`.
pub(crate) fn generate_uuid_v4() -> Result<String, GroveError> {
    let mut bytes = [0u8; 16];
    let mut rng = File::open("/dev/urandom").map_err(|err| {
        GroveError::Operational(format!("failed to open /dev/urandom for UUIDv4: {err}"))
    })?;
    rng.read_exact(&mut bytes).map_err(|err| {
        GroveError::Operational(format!("failed to read random bytes for UUIDv4: {err}"))
    })?;

    // Set version 4 (0100) and RFC 4122 variant (10xx).
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}
