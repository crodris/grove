use crate::commands::canonicalize_best_effort;
use crate::config::{
    write_json_atomic, CliOverrides, EffectiveConfig, GroveHome, StartMarker, UserConfig,
    STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{
    list_worktrees, resolve_baseline, validate_branch_name, GitMode, GitRunner, WorktreeInfo,
};
use crate::hooks::maybe_chain_orig_post_checkout_in_dir;
use crate::hydrate::{run_hydrate, HydrateOptions};
use crate::locks::LockManager;
use crate::safe_fs::SafeRoot;
use crate::trust::{evaluate_trust, TrustContext, TrustState};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Executes `grove new <branch> [base] [--trust]` (§4.1, §6.2).
///
/// Pre-trust safe creation contract:
/// 1. Validates `<branch>` and `[base]`, verifying Gate 0 enrollment.
/// 2. Creates worktree via `git -c core.hooksPath=/dev/null worktree add --no-checkout ...`
///    (with all filters disabled and Git stdout captured so stdout stays pristine).
/// 3. Evaluates trust on the target commit OID BEFORE materializing files.
/// 4. Populates files via `git -C <wt> -c core.hooksPath=/dev/null reset --hard HEAD`
///    (with all smudge/process/clean filters disabled unless `FullTrust`), writes
///    `<gitdir>/grove-origin` and `<gitdir>/grove-start.json` under `worktree.lock`.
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

    if trust_flag {
        let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };
        if !is_tty {
            return Err(GroveError::TrustRefusal(
                "refusing `--trust` on non-interactive stdin (interactive TTY required)".into(),
            ));
        }
    }

    let caller_cwd = std::env::current_dir()?;
    let target_dir = match global_repo {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => caller_cwd.join(p),
        None => caller_cwd,
    };

    let home = GroveHome::ensure_initialized()?;
    let user_config = UserConfig::load_or_default(&home.config_path())?;

    let (repo_id, enrollment, common_dir) = match check_gate0_pure_rust(&target_dir, &user_config)?
    {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            common_dir,
            ..
        } => (repo_id, enrollment, common_dir),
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

    let baseline = resolve_baseline(&git, &common_dir, enrollment.default_branch.as_deref())?;
    let existing_worktrees = list_worktrees(&git, &common_dir)?;

    let worktrees_dir = enrollment
        .worktrees_dir
        .clone()
        .unwrap_or_else(|| default_worktrees_dir(&common_dir));
    fs::create_dir_all(&worktrees_dir)?;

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
                resolve_base_commit_oid(&git, &target_dir, base_ref)?.ok_or_else(|| {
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
    // and `grove-start.json`, and materialize working tree via `reset --hard HEAD`.
    let target_head_oid = {
        let _wt_lock = locks.acquire_worktree_path(&wt_gitdir, None)?;

        let head_oid = resolve_head_oid(&git, &wt_gitdir)?;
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
        let head_on_baseline = is_ancestor(&git, &common_dir, &head_oid, &baseline.oid)?;

        // Write `<gitdir>/grove-origin` ("grove") and `<gitdir>/grove-start.json`.
        let gitdir_root = SafeRoot::open(&wt_gitdir)?;
        gitdir_root.write_atomic_replace(Path::new("grove-origin"), b"grove\n", 0o600, true)?;

        let start_marker = StartMarker {
            version: STATE_SCHEMA_VERSION,
            branch: Some(branch.to_string()),
            start_sha: head_oid.clone(),
            start_trusted: is_full_trust,
            last_unmerged_sha: (!head_on_baseline).then(|| head_oid.clone()),
        };
        write_json_atomic(&wt_gitdir.join("grove-start.json"), &start_marker, 0o600)?;

        // Populate working tree safely (§4.1, §6.2):
        // - Always pass `-c core.hooksPath=/dev/null` while holding `worktree.lock`.
        // - Disable `core.fsmonitor`, `submodule.recurse`, and ALL smudge/process/clean filters unless `FullTrust`.
        let mut reset_args: Vec<OsString> = vec![
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
        ];
        if !is_full_trust {
            reset_args.push(OsString::from("-c"));
            reset_args.push(OsString::from("core.fsmonitor=false"));
            reset_args.push(OsString::from("-c"));
            reset_args.push(OsString::from("submodule.recurse=false"));
            let wt_filters = git.disable_all_filter_args(&canon_wt)?;
            for fa in wt_filters {
                reset_args.push(OsString::from(fa));
            }
        }
        reset_args.push(OsString::from("reset"));
        reset_args.push(OsString::from("--hard"));
        if !is_full_trust {
            reset_args.push(OsString::from("--no-recurse-submodules"));
        }
        reset_args.push(OsString::from("HEAD"));

        let reset_refs: Vec<&OsStr> = reset_args.iter().map(OsString::as_os_str).collect();
        git.run_checked(GitMode::Mutating, &canon_wt, &reset_refs)?;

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
        TrustState::FullTrust { .. } => {
            // Chain preserved `post-checkout.grove-orig` ONLY after FullTrust (§6.2).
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
        TrustState::Unenrolled => {}
    }

    // Print ONLY the canonical checkout path on stdout (§6.2).
    println!("{}", canon_wt.display());
    Ok(())
}

fn default_worktrees_dir(common_dir: &Path) -> PathBuf {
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

fn sanitize_branch_slug(branch: &str) -> String {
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

    let digest = Sha256::digest(branch.as_bytes());
    let short_hash = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    );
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

fn resolve_base_commit_oid(
    git: &GitRunner,
    cwd: &Path,
    rev: &str,
) -> Result<Option<String>, GroveError> {
    let spec = format!("{rev}^{{commit}}");
    let out = git.run(
        GitMode::PreTrust,
        cwd,
        &[
            OsStr::new("--no-replace-objects"),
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

fn resolve_worktree_gitdir(wt_path: &Path) -> Result<PathBuf, GroveError> {
    let wt_root = SafeRoot::open(wt_path)?;
    let raw = wt_root.read_capped(Path::new(".git"), 64 * 1024)?;
    let first_line = raw.split(|&b| b == b'\n').next().unwrap_or(&raw);
    let trimmed = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let rest = trimmed.strip_prefix(b"gitdir:").ok_or_else(|| {
        GroveError::Operational(format!(
            "unexpected .git file format in {}",
            wt_path.display()
        ))
    })?;
    let mut start = 0;
    while start < rest.len() && (rest[start] == b' ' || rest[start] == b'\t') {
        start += 1;
    }
    let target = Path::new(OsStr::from_bytes(&rest[start..]));
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        wt_path.join(target)
    };
    Ok(canonicalize_best_effort(&resolved))
}

fn resolve_head_oid(git: &GitRunner, wt_gitdir: &Path) -> Result<String, GroveError> {
    let out = git.run_checked(
        GitMode::PreTrust,
        wt_gitdir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            wt_gitdir.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new("HEAD^{commit}"),
        ],
    )?;
    Ok(out.stdout_lossy().trim().to_string())
}

fn is_ancestor(
    git: &GitRunner,
    common_dir: &Path,
    candidate: &str,
    ancestor_of: &str,
) -> Result<bool, GroveError> {
    if candidate == ancestor_of {
        return Ok(true);
    }
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new("--is-ancestor"),
            OsStr::new(candidate),
            OsStr::new(ancestor_of),
        ],
    )?;
    Ok(out.status.success())
}

fn uses_git_lfs(wt_path: &Path) -> bool {
    let Ok(root) = SafeRoot::open(wt_path) else {
        return false;
    };
    match root.read_capped(Path::new(".gitattributes"), 2 * 1024 * 1024) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).contains("filter=lfs"),
        Err(_) => false,
    }
}
