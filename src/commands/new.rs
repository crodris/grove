use crate::commands::{enforce_remote_url_pin, require_enrolled_gate0, EnrolledGate0};
use crate::config::{
    write_json_atomic, CliOverrides, EffectiveConfig, GroveHome, StartMarker, UserConfig,
    STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::gate::parse_gitdir_pointer;
use crate::git::{
    is_ancestor_pretrust, list_worktrees, resolve_baseline, resolve_head_oid_pretrust,
    validate_branch_name, GitMode, GitRunner, WorktreeInfo,
};
use crate::hooks::maybe_chain_orig_post_checkout_in_dir;
use crate::hydrate::{run_hydrate, HydrateOptions};
use crate::locks::LockManager;
use crate::safe_fs::SafeRoot;
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use crate::{canonicalize_best_effort, resolve_target_dir, sha256_hex, stdin_is_tty};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

/// Executes `grove new <branch> [base] [--trust]` (§4.1, §6.2).
///
/// Pre-trust safe creation contract:
/// 1. Validates `<branch>` and `[base]`, verifying Gate 0 enrollment.
/// 2. Creates worktree via `git -c core.hooksPath=/dev/null worktree add --no-checkout ...`
///    (with all filters disabled and Git stdout captured so stdout stays pristine).
/// 3. Evaluates trust on the target commit OID BEFORE materializing files.
/// 4. Populates files via `git -C <wt> -c core.hooksPath=/dev/null read-tree --reset -u <head_oid>`
///    (with all smudge/process/clean filters disabled unless `FullTrust`, verifying HEAD did not
///    move concurrently), writes `<gitdir>/grove-origin` and `<gitdir>/grove-start.json` under `worktree.lock`.
/// 5. Runs `run_hydrate` once, chains `post-checkout.grove-orig` ONLY after `FullTrust`,
///    prints **ONLY** the canonical checkout path on stdout, and exits `0` cleanly on
///    untrusted PR checkouts (with a secret-free notice on stderr).
pub fn exec(
    global_repo: Option<&Path>,
    branch: &str,
    base: Option<&str>,
    trust_flag: bool,
) -> Result<(), GroveError> {
    let git = GitRunner::new();
    git.check_version()?;

    validate_branch_name(&git, branch)?;
    if let Some(base_ref) = base {
        if base_ref.is_empty() || base_ref.starts_with('-') || base_ref.contains('\0') {
            return Err(GroveError::Usage(format!(
                "invalid base ref '{base_ref}': must be non-empty and must not start with '-'"
            )));
        }
    }

    if trust_flag && !stdin_is_tty() {
        return Err(GroveError::TrustRefusal(
            "refusing `--trust` on non-interactive stdin (interactive TTY required)".into(),
        ));
    }

    let target_dir = resolve_target_dir(global_repo)?;

    let home = GroveHome::ensure_initialized()?;
    let user_config = UserConfig::load_or_default(&home.config_path())?;

    let EnrolledGate0 {
        repo_id,
        enrollment,
        common_dir,
        gitdir: caller_gitdir,
        ..
    } = require_enrolled_gate0(&target_dir, &user_config)?;

    enforce_remote_url_pin(&git, &common_dir, &enrollment)?;

    let baseline = resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref())?;
    let existing_worktrees = list_worktrees(&git, &common_dir)?;

    let worktrees_dir = enrollment
        .worktrees_dir
        .clone()
        .unwrap_or_else(|| default_worktrees_dir(&common_dir));
    ensure_private_worktrees_dir(&worktrees_dir)?;

    let wt_path = allocate_unique_worktree_path(&worktrees_dir, branch, &existing_worktrees);

    // Determine exact `git worktree add --no-checkout` invocation (§6.2).
    let local_branch_ref = format!("refs/heads/{branch}");
    let remote_origin_ref = format!("refs/remotes/origin/{branch}");

    let filter_args = git.disable_all_filter_args(&common_dir)?;
    let mut add_args: Vec<OsString> = vec![
        OsString::from("--git-dir"),
        common_dir.as_os_str().to_os_string(),
        OsString::from("-c"),
        OsString::from("core.hooksPath=/dev/null"),
        OsString::from("-c"),
        OsString::from("core.fsmonitor=false"),
        OsString::from("-c"),
        OsString::from("submodule.recurse=false"),
    ];
    for fa in &filter_args {
        add_args.push(OsString::from(fa));
    }
    add_args.push(OsString::from("worktree"));
    add_args.push(OsString::from("add"));
    add_args.push(OsString::from("--no-checkout"));

    if ref_resolves_to_commit(&git, &common_dir, &local_branch_ref)? {
        if base.is_some() {
            return Err(GroveError::Usage(format!(
                "local branch '{branch}' already exists; omit `[base]` to attach it"
            )));
        }
        add_args.push(wt_path.as_os_str().to_os_string());
        add_args.push(OsString::from(branch));
    } else if base.is_none() && ref_resolves_to_commit(&git, &common_dir, &remote_origin_ref)? {
        add_args.push(OsString::from("--track"));
        add_args.push(OsString::from("-b"));
        add_args.push(OsString::from(branch));
        add_args.push(wt_path.as_os_str().to_os_string());
        add_args.push(OsString::from(&remote_origin_ref));
    } else {
        let resolved_base_oid = match base {
            Some(base_ref) => {
                resolve_base_commit_oid(&git, &caller_gitdir, base_ref)?.ok_or_else(|| {
                    GroveError::Operational(format!(
                        "base ref '{base_ref}' does not resolve to a commit"
                    ))
                })?
            }
            None => baseline.oid.clone(),
        };
        add_args.push(OsString::from("--no-track"));
        add_args.push(OsString::from("-b"));
        add_args.push(OsString::from(branch));
        add_args.push(wt_path.as_os_str().to_os_string());
        add_args.push(OsString::from(resolved_base_oid));
    }

    let os_refs: Vec<&OsStr> = add_args.iter().map(OsString::as_os_str).collect();
    let add_out = git.run(GitMode::Mutating, &common_dir, &os_refs)?;
    if !add_out.status.success() {
        return Err(GroveError::Operational(format!(
            "git worktree add failed: {}",
            add_out.stderr_lossy().trim()
        )));
    }

    let canon_wt = canonicalize_best_effort(&wt_path);
    let wt_gitdir = resolve_worktree_gitdir(&canon_wt)?;
    let locks = LockManager::from_home(&home);

    let prelim_effective =
        EffectiveConfig::merge(&user_config, Some(&repo_id), None, &CliOverrides::default());

    // Under `worktree.lock`: evaluate trust BEFORE populating files, write `grove-origin`
    // and `grove-start.json`, and materialize working tree via `read-tree --reset -u <head_oid>`.
    let target_head_oid = {
        let _wt_lock = locks.acquire_worktree_path(&wt_gitdir, None)?;

        let head_oid = resolve_head_oid_pretrust(&git, &wt_gitdir)?.ok_or_else(|| {
            GroveError::Operational(format!(
                "failed to resolve HEAD commit in {}",
                wt_gitdir.display()
            ))
        })?;
        let trust_state = evaluate_trust(&TrustContext {
            git: git.clone(),
            enrolled: true,
            common_dir: common_dir.clone(),
            worktree_path: canon_wt.clone(),
            gitdir: wt_gitdir.clone(),
            trust_config: prelim_effective.trust.clone(),
            baseline: baseline.clone(),
            target_head_oid: Some(head_oid.clone()),
            current_manifest_hash: None,
            current_grove_toml_hash: None,
            current_worktreeinclude_hash: None,
        })?;

        let is_full_trust = matches!(trust_state, TrustState::FullTrust { .. });
        let head_on_baseline = is_ancestor_pretrust(&git, &common_dir, &head_oid, &baseline.oid)?;

        // Write `<gitdir>/grove-origin` ("grove") and `<gitdir>/grove-start.json`.
        let gitdir_root = SafeRoot::open(&wt_gitdir)?;
        gitdir_root.write_atomic_replace(Path::new("grove-origin"), b"grove\n", 0o600, true)?;

        let start_marker = StartMarker {
            version: STATE_SCHEMA_VERSION,
            branch: Some(branch.to_string()),
            start_sha: head_oid.clone(),
            start_trusted: is_full_trust,
            last_unmerged_sha: (!head_on_baseline).then(|| head_oid.clone()),
            untrusted_pr: matches!(trust_state, TrustState::UntrustedPr { .. }),
        };
        write_json_atomic(&wt_gitdir.join("grove-start.json"), &start_marker, 0o600)?;

        // Verify HEAD has not moved concurrently before materializing the exact evaluated OID.
        if resolve_head_oid_pretrust(&git, &wt_gitdir)?.as_deref() != Some(head_oid.as_str()) {
            return Err(GroveError::TrustRefusal(
                "branch HEAD changed concurrently during worktree creation".into(),
            ));
        }

        // Populate working tree safely (§4.1, §6.2):
        // - Materialize exact `head_oid` via `read-tree --reset -u <head_oid>` without moving the branch ref.
        // - Always pass `-c core.hooksPath=/dev/null` while holding `worktree.lock`.
        // - Disable `core.fsmonitor`, `submodule.recurse`, and ALL smudge/process/clean filters unless `FullTrust`.
        let mut read_tree_args: Vec<OsString> = vec![
            OsString::from("--no-replace-objects"),
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
        ];
        if !is_full_trust {
            read_tree_args.push(OsString::from("-c"));
            read_tree_args.push(OsString::from("core.fsmonitor=false"));
            read_tree_args.push(OsString::from("-c"));
            read_tree_args.push(OsString::from("submodule.recurse=false"));
            let wt_filters = git.disable_all_filter_args(&canon_wt)?;
            for fa in wt_filters {
                read_tree_args.push(OsString::from(fa));
            }
        }
        read_tree_args.push(OsString::from("read-tree"));
        read_tree_args.push(OsString::from("--reset"));
        read_tree_args.push(OsString::from("-u"));
        read_tree_args.push(OsString::from(&head_oid));

        let read_tree_refs: Vec<&OsStr> = read_tree_args.iter().map(OsString::as_os_str).collect();
        git.run_checked(GitMode::Mutating, &canon_wt, &read_tree_refs)?;

        // Re-verify HEAD did not move concurrently before running `git lfs checkout` or `run_hydrate`.
        if resolve_head_oid_pretrust(&git, &wt_gitdir)?.as_deref() != Some(head_oid.as_str()) {
            return Err(GroveError::TrustRefusal(
                "branch HEAD changed concurrently during worktree creation".into(),
            ));
        }

        // If FullTrust and repo uses Git LFS, run `git lfs checkout` best-effort without hooks.
        if is_full_trust && uses_git_lfs(&canon_wt) {
            let _ = git.run_strs(
                GitMode::Mutating,
                &canon_wt,
                &["-c", "core.hooksPath=/dev/null", "lfs", "checkout"],
            );
        }

        head_oid
    };

    // Hydrate once (Engine 2 + Engine 3 + Engine 1 on FullTrust; secret-free Engine 3 only on UntrustedPr/Unverified).
    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(canon_wt.clone()),
        global_repo: None,
        quiet: false,
        git_post_checkout: None,
        session_start: false,
        trust: trust_flag,
        allow_dirty: false,
    })?;

    for warning in &outcome.warnings {
        eprintln!("grove: {warning}");
    }

    match &outcome.trust_state {
        TrustState::FullTrust { .. } if outcome.trust_evaluated => {
            // Chain preserved `post-checkout.grove-orig` ONLY after evaluated FullTrust (§6.2).
            let hook_args = [
                "0000000000000000000000000000000000000000".to_string(),
                target_head_oid,
                "1".to_string(),
            ];
            match maybe_chain_orig_post_checkout_in_dir(
                &common_dir,
                Some(&canon_wt),
                true,
                &outcome.trust_state,
                false,
                false,
                &hook_args,
            ) {
                Ok(0) => {}
                Ok(code) => {
                    eprintln!("grove: warning: post-checkout.grove-orig exited with code {code}");
                }
                Err(err) => {
                    eprintln!("grove: warning: {err}");
                }
            }

            if outcome.timed_out {
                eprintln!(
                    "grove: created worktree at {} (hydration timed out)",
                    canon_wt.display()
                );
                return Err(GroveError::Operational(
                    "hydration timed out while creating worktree".into(),
                ));
            }
            if !outcome.failed_ecosystems.is_empty() {
                let summary: Vec<String> = outcome
                    .failed_ecosystems
                    .iter()
                    .map(|(k, msg)| format!("{k}: {msg}"))
                    .collect();
                eprintln!(
                    "grove: created worktree at {} (dependency hydration failed)",
                    canon_wt.display()
                );
                return Err(GroveError::Operational(format!(
                    "dependency hydration failed: {}",
                    summary.join("; ")
                )));
            }
        }
        TrustState::UntrustedPr { .. } => {
            eprintln!(
                "grove: created secret-free worktree at {} (untrusted PR; secrets and auto-install skipped)",
                canon_wt.display()
            );
        }
        TrustState::Unverified { .. } => {
            eprintln!(
                "grove: created secret-free worktree at {} (unverified commit; secrets and auto-install skipped)",
                canon_wt.display()
            );
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            eprintln!(
                "grove: warning: BLOCKED_TRUST_DOWNGRADE ({reason}) at {}",
                canon_wt.display()
            );
        }
        TrustState::FullTrust { .. } | TrustState::Unenrolled => {}
    }

    // Print ONLY the canonical checkout path on stdout (§6.2).
    let interval_minutes = outcome
        .effective_config
        .as_ref()
        .map(|c| c.sync.auto_sync_interval_minutes)
        .unwrap_or(prelim_effective.sync.auto_sync_interval_minutes);
    crate::sync::spawn_background_sync_if_due(&home, &repo_id, &common_dir, interval_minutes);

    println!("{}", canon_wt.display());
    Ok(())
}

/// Creates the worktrees directory as `0700` (parents keep the default mode) and refuses an
/// existing path that is a symlink, is world-writable, or is owned by another user, who could
/// otherwise pre-plant entries in it.
pub(crate) fn ensure_private_worktrees_dir(dir: &Path) -> Result<(), GroveError> {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    ensure_private_worktrees_dir_for(dir, euid)
}

fn ensure_private_worktrees_dir_for(dir: &Path, euid: u32) -> Result<(), GroveError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing worktrees directory {}: not a directory (symlinks are not followed)",
            dir.display()
        )));
    }
    if meta.mode() & 0o002 != 0 {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing worktrees directory {}: world-writable",
            dir.display()
        )));
    }
    if meta.uid() != euid {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing worktrees directory {}: not owned by the current user",
            dir.display()
        )));
    }
    Ok(())
}

pub(crate) fn default_worktrees_dir(common_dir: &Path) -> PathBuf {
    if common_dir.file_name() == Some(OsStr::new(".git")) {
        if let Some(repo_dir) = common_dir.parent() {
            let parent = repo_dir.parent().unwrap_or_else(|| Path::new("/"));
            let name = repo_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "repo".to_string());
            return parent.join(format!("{name}-worktrees"));
        }
    }
    let parent = common_dir.parent().unwrap_or_else(|| Path::new("/"));
    let name = common_dir
        .file_name()
        .map(|n| {
            let s = n.to_string_lossy();
            s.strip_suffix(".git").unwrap_or(&s).to_string()
        })
        .unwrap_or_else(|| "repo".to_string());
    parent.join(format!("{name}-worktrees"))
}

pub(crate) fn sanitize_branch_slug(branch: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in branch.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
            prev_dash = ch == '-';
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 80 {
            break;
        }
    }
    let trimmed = out.trim_matches(['-', '.']).to_string();
    if trimmed.is_empty() {
        "worktree".to_string()
    } else {
        trimmed
    }
}

fn allocate_unique_worktree_path(
    worktrees_dir: &Path,
    branch: &str,
    existing_worktrees: &[WorktreeInfo],
) -> PathBuf {
    let slug = sanitize_branch_slug(branch);
    let mut candidate = worktrees_dir.join(&slug);
    if !path_collides(&candidate, existing_worktrees) {
        return candidate;
    }

    let full_hash = sha256_hex(branch.as_bytes());
    let short_hash = &full_hash[..8];
    candidate = worktrees_dir.join(format!("{slug}-{short_hash}"));
    if !path_collides(&candidate, existing_worktrees) {
        return candidate;
    }

    for n in 2..1000u32 {
        let next = worktrees_dir.join(format!("{slug}-{short_hash}-{n}"));
        if !path_collides(&next, existing_worktrees) {
            return next;
        }
    }
    worktrees_dir.join(format!("{slug}-{short_hash}-{}", std::process::id()))
}

fn path_collides(candidate: &Path, existing_worktrees: &[WorktreeInfo]) -> bool {
    if fs::symlink_metadata(candidate).is_ok() {
        return true;
    }
    let canon_parent = candidate
        .parent()
        .map(canonicalize_best_effort)
        .unwrap_or_default();
    let canon_cand = match candidate.file_name() {
        Some(name) => canon_parent.join(name),
        None => candidate.to_path_buf(),
    };
    existing_worktrees
        .iter()
        .any(|wt| wt.path == candidate || wt.path == canon_cand)
}

/// Resolves `rev` against the Gate-0-verified gitdir of the calling worktree (so `FETCH_HEAD`
/// still resolves), never the caller's cwd, which may sit inside untrusted tree content that git
/// would discover as a repository.
fn resolve_base_commit_oid(
    git: &GitRunner,
    caller_gitdir: &Path,
    rev: &str,
) -> Result<Option<String>, GroveError> {
    let spec = format!("{rev}^{{commit}}");
    let out = git.run(
        GitMode::PreTrust,
        caller_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            caller_gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new("--end-of-options"),
            OsStr::new(&spec),
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let oid = out.stdout_lossy().trim().to_string();
    Ok((!oid.is_empty()).then_some(oid))
}

fn ref_resolves_to_commit(
    git: &GitRunner,
    common_dir: &Path,
    rev: &str,
) -> Result<bool, GroveError> {
    let spec = format!("{rev}^{{commit}}");
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&spec),
        ],
    )?;
    Ok(out.status.success())
}

pub(crate) fn resolve_worktree_gitdir(wt_path: &Path) -> Result<PathBuf, GroveError> {
    let wt_root = SafeRoot::open(wt_path)?;
    let raw = wt_root.read_capped(Path::new(".git"), 64 * 1024)?;
    let target = parse_gitdir_pointer(&raw).ok_or_else(|| {
        GroveError::Operational(format!(
            "unexpected .git file format in {}",
            wt_path.display()
        ))
    })?;
    let resolved = if target.is_absolute() {
        target
    } else {
        wt_path.join(target)
    };
    Ok(canonicalize_best_effort(&resolved))
}

pub(crate) fn uses_git_lfs(wt_path: &Path) -> bool {
    let Ok(root) = SafeRoot::open(wt_path) else {
        return false;
    };
    match root.read_capped(Path::new(".gitattributes"), 2 * 1024 * 1024) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).contains("filter=lfs"),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn worktrees_dir_is_created_private_and_foreign_owner_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("repo-worktrees");
        ensure_private_worktrees_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Re-running on the existing, user-owned directory succeeds and leaves it alone.
        ensure_private_worktrees_dir(&dir).unwrap();
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let err = ensure_private_worktrees_dir_for(&dir, euid + 1).unwrap_err();
        assert!(
            err.to_string().contains("not owned by the current user"),
            "{err}"
        );
        // A world-writable or symlinked directory is refused even when the user owns it.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let err = ensure_private_worktrees_dir(&dir).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");
        let link = tmp.path().join("link-worktrees");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let err = ensure_private_worktrees_dir(&link).unwrap_err();
        assert!(
            err.to_string().contains("symlinks are not followed"),
            "{err}"
        );
    }
}
