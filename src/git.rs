use crate::exit::GroveError;
use crate::{scrub_git_command_env, trim_line_endings};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

/// Minimum supported Git version required by Grove v2 (§4.1).
pub const MIN_GIT_VERSION: (u32, u32, u32) = (2, 38, 0);

/// `-c` overrides that stop repository config from selecting a program git runs while showing
/// signatures or reading alternates. Applied to every read-only and pre-trust invocation.
const NO_CONFIG_PROGRAM_ARGS: [&str; 10] = [
    "-c",
    "log.showSignature=false",
    "-c",
    "gpg.program=false",
    "-c",
    "gpg.ssh.program=false",
    "-c",
    "gpg.x509.program=false",
    "-c",
    "core.alternateRefsCommand=",
];

/// Execution safety profile for [`GitRunner::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitMode {
    /// Read-only invocation: passes `--no-optional-locks -c core.fsmonitor=false`
    /// and `GIT_OPTIONAL_LOCKS=0` so `.git/index` and read-only sandboxes are untouched.
    ReadOnly,
    /// Pre-trust invocation: extends [`GitMode::ReadOnly`] with disabled hooks,
    /// external diff drivers, custom pager, attributes file, LFS filters, and every
    /// configured custom smudge/process/clean filter driver.
    PreTrust,
    /// Mutating invocation: scrubs local-git env vars and executes explicit argv
    /// without forcing read-only flags.
    Mutating,
}

/// Captured stdout, stderr, and exit status from a Git subprocess.
#[derive(Debug, Clone)]
pub struct GitOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl GitOutput {
    pub fn success(&self) -> bool {
        self.status.success()
    }

    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Subprocess runner enforcing Grove v2 Git hygiene (§4.1): explicit `OsStr` argv
/// arrays (zero shell invocation), defense-in-depth scrubbing of
/// [`SCRUBBED_GIT_ENV_VARS`], read-only lock suppression, and pre-trust filter
/// and hook isolation.
#[derive(Debug, Clone)]
pub struct GitRunner {
    /// `None` when no safe `git` was found; every spawn then fails with an error.
    git_bin: Option<PathBuf>,
    /// Sets `GIT_ALLOW_PROTOCOL=` for every child, so no transport or remote helper starts.
    block_transports: bool,
}

impl Default for GitRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl GitRunner {
    pub fn new() -> Self {
        Self {
            git_bin: resolve_safe_git_binary(),
            block_transports: false,
        }
    }

    pub fn with_binary(git_bin: impl Into<PathBuf>) -> Self {
        Self {
            git_bin: Some(git_bin.into()),
            block_transports: false,
        }
    }

    /// Returns a runner whose children cannot start any transport or remote helper.
    ///
    /// A nested repository's own config can set `protocol.<name>.allow=always` for any name,
    /// including a custom `git-remote-<name>` helper, and that outranks `-c protocol.allow`.
    /// An empty `GIT_ALLOW_PROTOCOL` allows nothing and overrides that config, so use this
    /// runner for every git call that runs inside a nested repository.
    pub fn without_transports(&self) -> Self {
        Self {
            git_bin: self.git_bin.clone(),
            block_transports: true,
        }
    }

    /// The `git` binary this runner spawns, or an error when no safe `git` was found.
    pub fn git_bin(&self) -> Result<&Path, GroveError> {
        self.git_bin.as_deref().ok_or_else(|| {
            GroveError::Operational(
                "no safe git binary found: every `git` on PATH lies inside a repository, and none is installed in /usr/bin, /opt/homebrew/bin, or /usr/local/bin".into(),
            )
        })
    }

    /// Verifies that the default `git` binary meets the minimum version floor (`>= 2.38.0`).
    pub fn check_min_version() -> Result<(u32, u32, u32), GroveError> {
        Self::new().check_version()
    }

    /// Verifies that this runner's `git` binary meets [`MIN_GIT_VERSION`].
    pub fn check_version(&self) -> Result<(u32, u32, u32), GroveError> {
        let output = self.run_strs(GitMode::Mutating, Path::new("/"), &["--version"])?;
        if !output.status.success() {
            return Err(GroveError::Operational(format!(
                "failed to query git version: {}",
                output.stderr_lossy().trim()
            )));
        }
        let version = Self::parse_git_version(&output.stdout_lossy())?;
        if version < MIN_GIT_VERSION {
            return Err(GroveError::Operational(format!(
                "Git {}.{}.{} is too old; Grove v2 requires Git >= {}.{}.{}. Please upgrade Git (for example `brew upgrade git` or via your OS package manager).",
                version.0,
                version.1,
                version.2,
                MIN_GIT_VERSION.0,
                MIN_GIT_VERSION.1,
                MIN_GIT_VERSION.2
            )));
        }
        Ok(version)
    }

    /// Parses a `git --version` output line (e.g. `git version 2.39.5 (Apple Git-154)`)
    /// into `(major, minor, patch)`.
    pub fn parse_git_version(raw: &str) -> Result<(u32, u32, u32), GroveError> {
        let trimmed = raw.trim();
        let token = trimmed
            .split_whitespace()
            .skip_while(|part| !part.eq_ignore_ascii_case("version"))
            .nth(1)
            .ok_or_else(|| {
                GroveError::Operational(format!("unable to parse git version from '{trimmed}'"))
            })?;

        let mut parts = token.split('.');
        let major = parse_leading_u32(parts.next()).ok_or_else(|| {
            GroveError::Operational(format!(
                "unable to parse git major version from '{trimmed}'"
            ))
        })?;
        let minor = parse_leading_u32(parts.next()).ok_or_else(|| {
            GroveError::Operational(format!(
                "unable to parse git minor version from '{trimmed}'"
            ))
        })?;
        let patch = parts
            .next()
            .and_then(|s| parse_leading_u32(Some(s)))
            .unwrap_or(0);

        Ok((major, minor, patch))
    }

    /// Arguments that pin git to a nested repository inside a worktree and keep that repository's
    /// own config from selecting a program to run (`core.sshCommand`, signature programs) or
    /// redirecting writes (`core.worktree`, overridden by the explicit `--work-tree`).
    /// Run these arguments with [`GitRunner::without_transports`], since transports are blocked
    /// through the environment, not through arguments.
    pub fn nested_repo_args(nested_gitdir: &Path, nested_wt: &Path) -> Vec<OsString> {
        let mut args = vec![
            OsString::from("--git-dir"),
            nested_gitdir.as_os_str().to_os_string(),
            OsString::from("--work-tree"),
            nested_wt.as_os_str().to_os_string(),
            OsString::from("-c"),
            OsString::from("core.sshCommand=false"),
        ];
        args.extend(NO_CONFIG_PROGRAM_ARGS.iter().map(OsString::from));
        args
    }

    fn build_command(
        &self,
        mode: GitMode,
        cwd: &Path,
        args: &[&OsStr],
    ) -> Result<Command, GroveError> {
        let mut cmd = Command::new(self.git_bin()?);
        scrub_git_command_env(&mut cmd);
        cmd.current_dir(cwd);
        if self.block_transports {
            cmd.env("GIT_ALLOW_PROTOCOL", "");
        }

        match mode {
            GitMode::ReadOnly => {
                cmd.env("GIT_OPTIONAL_LOCKS", "0");
                cmd.env("GIT_NO_LAZY_FETCH", "1");
                cmd.args(["--no-optional-locks", "-c", "core.fsmonitor=false"]);
                cmd.args(NO_CONFIG_PROGRAM_ARGS);
            }
            GitMode::PreTrust => {
                let filter_args = self.disable_all_filter_args(cwd)?;
                cmd.env_remove("GIT_EXTERNAL_DIFF");
                cmd.env("GIT_OPTIONAL_LOCKS", "0");
                cmd.env("GIT_NO_LAZY_FETCH", "1");
                cmd.args(NO_CONFIG_PROGRAM_ARGS);
                cmd.args([
                    "--no-optional-locks",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "diff.external=",
                    "-c",
                    "core.pager=cat",
                ]);
                cmd.args(&filter_args);
            }
            GitMode::Mutating => {}
        }

        cmd.args(args);
        Ok(cmd)
    }

    /// Executes `git` in `cwd` under the requested [`GitMode`].
    ///
    /// Returns `Ok(GitOutput)` whenever `git` spawned and exited, even on non-zero
    /// exit codes; callers that require exit status 0 can use [`Self::run_checked`].
    pub fn run(&self, mode: GitMode, cwd: &Path, args: &[&OsStr]) -> Result<GitOutput, GroveError> {
        let mut cmd = self.build_command(mode, cwd, args)?;
        let output = cmd.output()?;
        Ok(GitOutput {
            status: output.status,
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Executes `git` in `cwd` under the requested [`GitMode`], piping `stdin_bytes`
    /// to the child's stdin without risk of pipe deadlock.
    pub fn run_with_stdin(
        &self,
        mode: GitMode,
        cwd: &Path,
        args: &[&OsStr],
        stdin_bytes: &[u8],
    ) -> Result<GitOutput, GroveError> {
        let cmd = self.build_command(mode, cwd, args)?;
        spawn_with_stdin(cmd, stdin_bytes)
    }

    /// Executes `git` in `cwd` under `mode` with scrubbed local-git defaults, custom
    /// scoped environment overrides (such as `GIT_OBJECT_DIRECTORY` / `GIT_INDEX_FILE` /
    /// fixed `GIT_AUTHOR_*`), and piped stdin bytes.
    pub(crate) fn run_with_env_and_stdin(
        &self,
        mode: GitMode,
        cwd: &Path,
        envs: &[(&str, &OsStr)],
        args: &[&OsStr],
        stdin_bytes: &[u8],
    ) -> Result<GitOutput, GroveError> {
        let mut cmd = self.build_command(mode, cwd, args)?;
        for (key, val) in envs {
            cmd.env(key, val);
        }
        spawn_with_stdin(cmd, stdin_bytes)
    }

    /// Convenience wrapper around [`Self::run`] accepting UTF-8 `&str` arguments.
    pub fn run_strs(
        &self,
        mode: GitMode,
        cwd: &Path,
        args: &[&str],
    ) -> Result<GitOutput, GroveError> {
        let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        self.run(mode, cwd, &os_args)
    }

    /// Like [`Self::run`], returning [`GroveError::Operational`] if `git` exits non-zero.
    pub fn run_checked(
        &self,
        mode: GitMode,
        cwd: &Path,
        args: &[&OsStr],
    ) -> Result<GitOutput, GroveError> {
        let output = self.run(mode, cwd, args)?;
        if !output.status.success() {
            let rendered_args: Vec<String> = args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return Err(GroveError::Operational(format!(
                "git {} failed (status={}): {}",
                rendered_args.join(" "),
                output.status,
                output.stderr_lossy().trim()
            )));
        }
        Ok(output)
    }

    /// Queries configured filter drivers (`filter.<name>.{smudge,process,clean}`) and
    /// returns `-c` key/value pairs disabling `core.attributesfile`, LFS, and every
    /// discovered custom driver (§4.1).
    pub fn disable_all_filter_args(
        &self,
        repo_or_git_dir: &Path,
    ) -> Result<Vec<String>, GroveError> {
        let mut args: Vec<&std::ffi::OsStr> = Vec::with_capacity(7);
        if repo_or_git_dir.join(".git").exists() {
            args.push(std::ffi::OsStr::new("--work-tree"));
            args.push(repo_or_git_dir.as_os_str());
        }
        args.extend([
            std::ffi::OsStr::new("config"),
            std::ffi::OsStr::new("--name-only"),
            std::ffi::OsStr::new("-z"),
            std::ffi::OsStr::new("--get-regexp"),
            std::ffi::OsStr::new(r"^filter\..*\.(smudge|process|clean)$"),
        ]);
        let output = self.run(GitMode::ReadOnly, repo_or_git_dir, &args)?;

        let mut drivers = BTreeSet::new();
        match output.status.code() {
            Some(0) => {
                for raw_key in output.stdout.split(|&b| b == 0) {
                    if raw_key.is_empty() {
                        continue;
                    }
                    let key = std::str::from_utf8(raw_key).map_err(|_| {
                        GroveError::Operational(format!(
                            "refusing pre-trust git filter isolation in {}: discovered non-UTF-8 filter config key that cannot be safely overridden with `git -c`",
                            repo_or_git_dir.display()
                        ))
                    })?;
                    if let Some(driver) = extract_filter_driver_name(key) {
                        validate_filter_driver_name(driver)?;
                        drivers.insert(driver.to_string());
                    }
                }
            }
            Some(1) => {
                // Exit code 1 from `git config --get-regexp` means no matching keys.
            }
            _ => {
                return Err(GroveError::Operational(format!(
                    "failed to enumerate git filter drivers in {}: {}",
                    repo_or_git_dir.display(),
                    output.stderr_lossy().trim()
                )));
            }
        }

        drivers.insert("lfs".to_string());
        let mut args = vec![
            "-c".to_string(),
            "core.attributesfile=/dev/null".to_string(),
        ];

        for name in drivers {
            args.push("-c".to_string());
            args.push(format!("filter.{name}.smudge=cat"));
            args.push("-c".to_string());
            args.push(format!("filter.{name}.process="));
            args.push("-c".to_string());
            args.push(format!("filter.{name}.clean=cat"));
            args.push("-c".to_string());
            args.push(format!("filter.{name}.required=false"));
        }

        Ok(args)
    }
}

/// Metadata for a registered Git worktree parsed from `git worktree list --porcelain -z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeInfo {
    pub path: PathBuf,
    pub gitdir: PathBuf,
    pub head_oid: Option<String>,
    pub branch: Option<String>,
    pub is_bare: bool,
    pub is_detached: bool,
    pub is_prunable: bool,
    pub is_locked: bool,
    pub lock_reason: Option<String>,
}

impl WorktreeInfo {
    /// Returns the short local branch name (stripping a leading `refs/heads/` if present).
    pub fn short_branch(&self) -> Option<&str> {
        self.branch
            .as_deref()
            .map(|b| b.strip_prefix("refs/heads/").unwrap_or(b))
    }

    /// Returns the fully qualified branch ref (`refs/heads/<branch>`).
    pub fn branch_ref(&self) -> Option<String> {
        self.branch.as_deref().map(|b| {
            if b.starts_with("refs/") {
                b.to_string()
            } else {
                format!("refs/heads/{b}")
            }
        })
    }
}

/// Resolved baseline branch and verified commit OID returned by [`resolve_baseline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBaseline {
    pub ref_name: String,
    pub branch_name: String,
    pub remote_name: Option<String>,
    pub oid: String,
}

/// Lists all registered worktrees for `repo_path` via
/// `git --no-optional-locks -c core.fsmonitor=false worktree list --porcelain -z`,
/// resolving `<gitdir>` cleanly even for `prunable` worktrees whose directories no longer exist.
pub fn list_worktrees(git: &GitRunner, repo_path: &Path) -> Result<Vec<WorktreeInfo>, GroveError> {
    let common_out = git.run_checked(
        GitMode::ReadOnly,
        repo_path,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    let common_dir_raw = bytes_to_trimmed_path(&common_out.stdout);
    let common_dir = canonicalize_best_effort(&common_dir_raw);
    let admin_map = scan_worktree_admin_dirs(&common_dir);

    let wt_out = git.run_checked(
        GitMode::ReadOnly,
        repo_path,
        &[
            OsStr::new("worktree"),
            OsStr::new("list"),
            OsStr::new("--porcelain"),
            OsStr::new("-z"),
        ],
    )?;

    let mut worktrees = Vec::new();
    let mut current: Option<RawWorktreeRecord> = None;

    for token in wt_out.stdout.split(|&b| b == 0) {
        if token.is_empty() {
            if let Some(rec) = current.take() {
                worktrees.push(finalize_worktree_record(rec, &admin_map));
            }
            continue;
        }

        if let Some(rest) = token.strip_prefix(b"worktree ") {
            if let Some(rec) = current.take() {
                worktrees.push(finalize_worktree_record(rec, &admin_map));
            }
            current = Some(RawWorktreeRecord {
                raw_path: PathBuf::from(OsStr::from_bytes(rest)),
                head_oid: None,
                branch: None,
                is_bare: false,
                is_detached: false,
                is_prunable: false,
                is_locked: false,
                lock_reason: None,
            });
            continue;
        }

        let Some(rec) = current.as_mut() else {
            continue;
        };

        if token == b"bare" {
            rec.is_bare = true;
        } else if token == b"detached" {
            rec.is_detached = true;
        } else if token == b"locked" {
            rec.is_locked = true;
        } else if let Some(reason) = token.strip_prefix(b"locked ") {
            rec.is_locked = true;
            if !reason.is_empty() {
                rec.lock_reason = Some(String::from_utf8_lossy(reason).into_owned());
            }
        } else if token == b"prunable" || token.starts_with(b"prunable ") {
            rec.is_prunable = true;
        } else if let Some(oid_bytes) = token.strip_prefix(b"HEAD ") {
            let oid = String::from_utf8_lossy(oid_bytes).into_owned();
            if !oid.is_empty() && !oid.bytes().all(|b| b == b'0') {
                rec.head_oid = Some(oid);
            }
        } else if let Some(ref_bytes) = token.strip_prefix(b"branch ") {
            let full = String::from_utf8_lossy(ref_bytes);
            let short = full.strip_prefix("refs/heads/").unwrap_or(&full);
            rec.branch = Some(short.to_string());
        }
    }

    if let Some(rec) = current.take() {
        worktrees.push(finalize_worktree_record(rec, &admin_map));
    }

    Ok(worktrees)
}

/// Resolves the repository baseline branch following §4.2's strict 4-step precedence,
/// verifying every candidate via `git rev-parse --verify <ref>^{commit}`:
///
/// 1. User-local `override_branch` (`[repos.<id>] default_branch`).
/// 2. If `refs/remotes/origin/*` exists: `refs/remotes/origin/HEAD` → `refs/remotes/origin/main` → `refs/remotes/origin/master` (else fail closed).
/// 3. Bare repo with no `refs/remotes/origin/*`: bare repo's `HEAD` symref.
/// 4. Non-bare repo with no `refs/remotes/origin/*`: `refs/heads/main` → `refs/heads/master` (else fail closed; never arbitrary `HEAD`).
pub fn resolve_baseline(
    git: &GitRunner,
    common_dir: &Path,
    override_branch: Option<&str>,
) -> Result<ResolvedBaseline, GroveError> {
    let git_dir = resolve_git_dir_arg(git, common_dir)?;

    // Step 1: explicit user-local override_branch
    if let Some(override_raw) = override_branch {
        return resolve_override_baseline(git, &git_dir, override_raw);
    }

    // Step 2: refs/remotes/origin/*
    if has_origin_remote_refs(git, &git_dir)? {
        if let Some(oid) = verify_commit(git, &git_dir, "refs/remotes/origin/HEAD")? {
            if let Some(target) = symbolic_ref(git, &git_dir, "refs/remotes/origin/HEAD")? {
                if let Some((remote, branch)) = split_remote_ref(&target) {
                    let remote_name = Some(remote.to_string());
                    let branch_name = branch.to_string();
                    return Ok(ResolvedBaseline {
                        ref_name: target,
                        branch_name,
                        remote_name,
                        oid,
                    });
                }
            }
            return Ok(ResolvedBaseline {
                ref_name: "refs/remotes/origin/HEAD".to_string(),
                branch_name: "HEAD".to_string(),
                remote_name: Some("origin".to_string()),
                oid,
            });
        }

        for branch in ["main", "master"] {
            let ref_name = format!("refs/remotes/origin/{branch}");
            if let Some(oid) = verify_commit(git, &git_dir, &ref_name)? {
                return Ok(ResolvedBaseline {
                    ref_name,
                    branch_name: branch.to_string(),
                    remote_name: Some("origin".to_string()),
                    oid,
                });
            }
        }

        return Err(GroveError::Operational(
            "could not resolve baseline branch under refs/remotes/origin/* (origin/HEAD, origin/main, and origin/master do not resolve to a commit); set [repos.<id>] default_branch in $GROVE_HOME/config.toml or run `git remote set-head origin <branch>`".to_string(),
        ));
    }

    // Step 3: bare repo without refs/remotes/origin/* -> bare HEAD symref
    if is_bare_repo(git, &git_dir)? {
        if let Some(target) = symbolic_ref(git, &git_dir, "HEAD")? {
            if let Some(oid) = verify_commit(git, &git_dir, &target)? {
                let branch_name = target
                    .strip_prefix("refs/heads/")
                    .unwrap_or(&target)
                    .to_string();
                return Ok(ResolvedBaseline {
                    ref_name: target,
                    branch_name,
                    remote_name: None,
                    oid,
                });
            }
        }
        return Err(GroveError::Operational(
            "bare repository HEAD symref does not resolve to a commit; set [repos.<id>] default_branch in $GROVE_HOME/config.toml".to_string(),
        ));
    }

    // Step 4: non-bare repo without refs/remotes/origin/* -> refs/heads/main -> refs/heads/master
    for branch in ["main", "master"] {
        let ref_name = format!("refs/heads/{branch}");
        if let Some(oid) = verify_commit(git, &git_dir, &ref_name)? {
            return Ok(ResolvedBaseline {
                ref_name,
                branch_name: branch.to_string(),
                remote_name: None,
                oid,
            });
        }
    }

    Err(GroveError::Operational(
        "could not resolve local baseline branch (neither refs/heads/main nor refs/heads/master resolves to a commit); set [repos.<id>] default_branch in $GROVE_HOME/config.toml".to_string(),
    ))
}

/// Returns the validated `<env_source>` checkout path (§4.2):
/// - Non-bare repo: main checkout path (or validated registered `configured_env_source` worktree).
/// - Bare repo: validated registered `configured_env_source` worktree path, or `None`.
pub fn resolved_env_source(
    worktrees: &[WorktreeInfo],
    configured_env_source: Option<&Path>,
) -> Option<PathBuf> {
    let first = worktrees.first()?;

    if let Some(cfg_path) = configured_env_source {
        if let Some(matched) = find_registered_worktree(worktrees, cfg_path) {
            return Some(matched.path.clone());
        }
        if first.is_bare {
            return None;
        }
    }

    if !first.is_bare && !first.is_prunable {
        Some(first.path.clone())
    } else {
        None
    }
}

/// Returns the primary worktree paths for a bare repository (§4.2):
/// the registered linked worktree checked out on `baseline.branch_name`, plus any
/// validated user-configured `env_source` worktree (deduplicated).
///
/// Returns an empty vector for non-bare repositories.
pub fn bare_primary_worktrees(
    worktrees: &[WorktreeInfo],
    baseline: &ResolvedBaseline,
    configured_env_source: Option<&Path>,
) -> Vec<PathBuf> {
    if !worktrees.first().is_some_and(|wt| wt.is_bare) {
        return Vec::new();
    }

    let mut primary = Vec::new();
    for wt in worktrees {
        if !wt.is_bare
            && !wt.is_prunable
            && !wt.is_detached
            && wt.short_branch() == Some(baseline.branch_name.as_str())
            && !primary.contains(&wt.path)
        {
            primary.push(wt.path.clone());
        }
    }

    if let Some(env_wt) = resolved_env_source(worktrees, configured_env_source) {
        if !primary.contains(&env_wt) {
            primary.push(env_wt);
        }
    }

    primary
}

/// Validates a Git branch name by rejecting empty names, leading `-`, embedded NULs,
/// and running `git check-ref-format --branch <name>` (§4.1).
pub fn validate_branch_name(git: &GitRunner, name: &str) -> Result<(), GroveError> {
    if name.is_empty() || name.starts_with('-') || name.contains('\0') {
        return Err(GroveError::Usage(format!(
            "invalid branch name '{name}': must be non-empty and must not start with '-'"
        )));
    }

    let output = git.run_strs(
        GitMode::ReadOnly,
        Path::new("/"),
        &["check-ref-format", "--branch", name],
    )?;

    let normalized = output.stdout_lossy();
    if !output.status.success() || normalized.trim_end_matches(&['\r', '\n'][..]) != name {
        return Err(GroveError::Usage(format!("invalid branch name '{name}'")));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

struct RawWorktreeRecord {
    raw_path: PathBuf,
    head_oid: Option<String>,
    branch: Option<String>,
    is_bare: bool,
    is_detached: bool,
    is_prunable: bool,
    is_locked: bool,
    lock_reason: Option<String>,
}

fn finalize_worktree_record(
    rec: RawWorktreeRecord,
    admin_map: &HashMap<PathBuf, PathBuf>,
) -> WorktreeInfo {
    let path = canonicalize_best_effort(&rec.raw_path);
    let gitdir = if rec.is_bare {
        path.clone()
    } else if let Some(admin_dir) = admin_map
        .get(&path)
        .or_else(|| admin_map.get(&rec.raw_path))
    {
        admin_dir.clone()
    } else if !rec.is_prunable {
        resolve_live_worktree_gitdir(&path)
    } else {
        canonicalize_best_effort(&path.join(".git"))
    };

    WorktreeInfo {
        path,
        gitdir,
        head_oid: rec.head_oid,
        branch: rec.branch,
        is_bare: rec.is_bare,
        is_detached: rec.is_detached,
        is_prunable: rec.is_prunable,
        is_locked: rec.is_locked,
        lock_reason: rec.lock_reason,
    }
}

fn scan_worktree_admin_dirs(common_dir: &Path) -> HashMap<PathBuf, PathBuf> {
    let mut map = HashMap::new();
    let worktrees_dir = common_dir.join("worktrees");
    let Ok(entries) = fs::read_dir(&worktrees_dir) else {
        return map;
    };

    for entry in entries.flatten() {
        let admin_dir = canonicalize_best_effort(&entry.path());
        let gitdir_file = admin_dir.join("gitdir");
        let Ok(raw_bytes) = fs::read(&gitdir_file) else {
            continue;
        };
        let target = bytes_to_trimmed_path(&raw_bytes);
        if target.as_os_str().is_empty() {
            continue;
        }
        let abs_dot_git = if target.is_absolute() {
            target
        } else {
            normalize_lexical(&admin_dir.join(target))
        };
        let wt_root = if abs_dot_git.file_name() == Some(OsStr::new(".git")) {
            abs_dot_git
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or(abs_dot_git)
        } else {
            abs_dot_git
        };
        let wt_root_canon = canonicalize_best_effort(&wt_root);
        map.insert(wt_root, admin_dir.clone());
        map.insert(wt_root_canon, admin_dir);
    }

    map
}

fn resolve_live_worktree_gitdir(wt_path: &Path) -> PathBuf {
    let dot_git = wt_path.join(".git");
    if dot_git.is_dir() {
        return canonicalize_best_effort(&dot_git);
    }
    if let Ok(raw_bytes) = fs::read(&dot_git) {
        let line = trim_line_endings(&raw_bytes);
        if let Some(target_bytes) = line.strip_prefix(b"gitdir: ") {
            let target = Path::new(OsStr::from_bytes(target_bytes));
            let resolved = if target.is_absolute() {
                target.to_path_buf()
            } else {
                wt_path.join(target)
            };
            return canonicalize_best_effort(&resolved);
        }
    }
    canonicalize_best_effort(&dot_git)
}

/// Canonicalizes `path` when it exists; otherwise canonicalizes the deepest existing
/// ancestor prefix and reattaches remaining components so deleted (`prunable`) paths
/// never fail with `ENOENT`.
pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut base) = fs::canonicalize(parent) {
            for comp in suffix.into_iter().rev() {
                base.push(comp);
            }
            return base;
        }
        cur = parent;
    }

    path.to_path_buf()
}

fn find_registered_worktree<'a>(
    worktrees: &'a [WorktreeInfo],
    target: &Path,
) -> Option<&'a WorktreeInfo> {
    let target_canon = canonicalize_best_effort(target);
    worktrees.iter().find(|wt| {
        !wt.is_bare
            && !wt.is_prunable
            && (wt.path == target
                || wt.path == target_canon
                || canonicalize_best_effort(&wt.path) == target_canon)
    })
}

fn resolve_git_dir_arg(git: &GitRunner, common_dir: &Path) -> Result<PathBuf, GroveError> {
    if common_dir.join("HEAD").is_file() {
        return Ok(canonicalize_best_effort(common_dir));
    }
    let out = git.run_checked(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    Ok(canonicalize_best_effort(&bytes_to_trimmed_path(
        &out.stdout,
    )))
}

fn run_with_git_dir(
    git: &GitRunner,
    git_dir: &Path,
    extra_args: &[&str],
) -> Result<GitOutput, GroveError> {
    let mut args: Vec<&OsStr> = Vec::with_capacity(extra_args.len() + 2);
    args.push(OsStr::new("--git-dir"));
    args.push(git_dir.as_os_str());
    for a in extra_args {
        args.push(OsStr::new(a));
    }
    git.run(GitMode::ReadOnly, git_dir, &args)
}

fn verify_commit(
    git: &GitRunner,
    git_dir: &Path,
    ref_name: &str,
) -> Result<Option<String>, GroveError> {
    let spec = format!("{ref_name}^{{commit}}");
    let out = run_with_git_dir(git, git_dir, &["rev-parse", "--verify", "--quiet", &spec])?;
    if !out.status.success() {
        return Ok(None);
    }
    let oid = out.stdout_lossy().trim().to_string();
    if oid.is_empty() {
        Ok(None)
    } else {
        Ok(Some(oid))
    }
}

fn symbolic_ref(
    git: &GitRunner,
    git_dir: &Path,
    ref_name: &str,
) -> Result<Option<String>, GroveError> {
    let out = run_with_git_dir(git, git_dir, &["symbolic-ref", "--quiet", ref_name])?;
    if !out.status.success() {
        return Ok(None);
    }
    let target = out.stdout_lossy().trim().to_string();
    if target.is_empty() {
        Ok(None)
    } else {
        Ok(Some(target))
    }
}

fn has_origin_remote_refs(git: &GitRunner, git_dir: &Path) -> Result<bool, GroveError> {
    let out = run_with_git_dir(
        git,
        git_dir,
        &["for-each-ref", "--count=1", "refs/remotes/origin"],
    )?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "failed to inspect origin refs in {}: {}",
            git_dir.display(),
            out.stderr_lossy().trim()
        )));
    }
    Ok(!out.stdout.iter().all(|b| b.is_ascii_whitespace()))
}

fn is_bare_repo(git: &GitRunner, git_dir: &Path) -> Result<bool, GroveError> {
    let out = run_with_git_dir(git, git_dir, &["rev-parse", "--is-bare-repository"])?;
    if !out.status.success() {
        return Err(GroveError::Operational(format!(
            "failed to check bare repository state in {}: {}",
            git_dir.display(),
            out.stderr_lossy().trim()
        )));
    }
    Ok(out.stdout_lossy().trim() == "true")
}

fn resolve_override_baseline(
    git: &GitRunner,
    git_dir: &Path,
    override_raw: &str,
) -> Result<ResolvedBaseline, GroveError> {
    if override_raw.is_empty() || override_raw.starts_with('-') || override_raw.contains('\0') {
        return Err(GroveError::Operational(format!(
            "invalid configured default_branch '{override_raw}'"
        )));
    }

    if let Some((remote, branch)) = split_remote_ref(override_raw) {
        if let Some(oid) = verify_commit(git, git_dir, override_raw)? {
            return Ok(ResolvedBaseline {
                ref_name: override_raw.to_string(),
                branch_name: branch.to_string(),
                remote_name: Some(remote.to_string()),
                oid,
            });
        }
    } else if let Some(branch) = override_raw.strip_prefix("refs/heads/") {
        if let Some(oid) = verify_commit(git, git_dir, override_raw)? {
            return Ok(ResolvedBaseline {
                ref_name: override_raw.to_string(),
                branch_name: branch.to_string(),
                remote_name: None,
                oid,
            });
        }
    } else {
        let origin_ref = format!("refs/remotes/origin/{override_raw}");
        if let Some(oid) = verify_commit(git, git_dir, &origin_ref)? {
            return Ok(ResolvedBaseline {
                ref_name: origin_ref,
                branch_name: override_raw.to_string(),
                remote_name: Some("origin".to_string()),
                oid,
            });
        }

        let local_ref = format!("refs/heads/{override_raw}");
        if let Some(oid) = verify_commit(git, git_dir, &local_ref)? {
            return Ok(ResolvedBaseline {
                ref_name: local_ref,
                branch_name: override_raw.to_string(),
                remote_name: None,
                oid,
            });
        }

        if let Some((remote, branch)) = override_raw.split_once('/') {
            let remote_ref = format!("refs/remotes/{override_raw}");
            if let Some(oid) = verify_commit(git, git_dir, &remote_ref)? {
                return Ok(ResolvedBaseline {
                    ref_name: remote_ref,
                    branch_name: branch.to_string(),
                    remote_name: Some(remote.to_string()),
                    oid,
                });
            }
        }
    }

    Err(GroveError::Operational(format!(
        "configured default_branch '{override_raw}' does not resolve to a commit in {}",
        git_dir.display()
    )))
}

pub(crate) fn parse_nul_paths(stdout: &[u8]) -> HashSet<PathBuf> {
    stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| PathBuf::from(OsStr::from_bytes(slice)))
        .collect()
}

pub(crate) fn resolve_worktree_root(
    git: &GitRunner,
    mode: GitMode,
    target_dir: &Path,
) -> Result<PathBuf, GroveError> {
    let out = git.run(
        mode,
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
            return Ok(crate::canonicalize_best_effort(Path::new(trimmed)));
        }
    }
    Ok(crate::canonicalize_best_effort(target_dir))
}

pub(crate) fn discover_repo_pretrust(
    git: &GitRunner,
    target_dir: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, GroveError> {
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
        return Ok(None);
    }
    let common_raw = common_out.stdout_lossy();
    let common_trimmed = common_raw.trim_end_matches(['\r', '\n']);
    if common_trimmed.is_empty() {
        return Ok(None);
    }
    let common_dir = crate::canonicalize_best_effort(Path::new(common_trimmed));
    let wt_root = resolve_worktree_root(git, GitMode::PreTrust, target_dir)?;
    Ok(Some((common_dir, wt_root)))
}

pub(crate) fn resolve_head_oid_pretrust(
    git: &GitRunner,
    gitdir: &Path,
) -> Result<Option<String>, GroveError> {
    resolve_head_oid_pretrust_in_wt(git, gitdir, None)
}

pub(crate) fn resolve_head_oid_pretrust_in_wt(
    git: &GitRunner,
    gitdir: &Path,
    work_tree: Option<&Path>,
) -> Result<Option<String>, GroveError> {
    let cwd = work_tree.unwrap_or(gitdir);
    let mut args = vec![
        OsStr::new("--no-replace-objects"),
        OsStr::new("--git-dir"),
        gitdir.as_os_str(),
    ];
    if let Some(wt) = work_tree {
        args.push(OsStr::new("--work-tree"));
        args.push(wt.as_os_str());
    }
    args.extend([
        OsStr::new("rev-parse"),
        OsStr::new("--verify"),
        OsStr::new("--quiet"),
        OsStr::new("HEAD^{commit}"),
    ]);
    let out = git.run(GitMode::PreTrust, cwd, &args)?;
    if !out.status.success() {
        return Ok(None);
    }
    let oid = out.stdout_lossy().trim().to_string();
    Ok((!oid.is_empty()).then_some(oid))
}

pub(crate) fn is_ancestor_pretrust(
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

pub(crate) fn split_remote_ref(full_ref: &str) -> Option<(&str, &str)> {
    let rest = full_ref.strip_prefix("refs/remotes/")?;
    let (remote, branch) = rest.split_once('/')?;
    if remote.is_empty() || branch.is_empty() {
        return None;
    }
    Some((remote, branch))
}

fn extract_filter_driver_name(config_key: &str) -> Option<&str> {
    let rest = config_key.strip_prefix("filter.")?;
    let (name, op) = rest.rsplit_once('.')?;
    if name.is_empty() || !matches!(op, "smudge" | "process" | "clean") {
        return None;
    }
    Some(name)
}

fn validate_filter_driver_name(name: &str) -> Result<(), GroveError> {
    if name.contains(['=', '\n', '\r', '\0']) {
        return Err(GroveError::Operational(format!(
            "refusing pre-trust git filter isolation: filter driver {name:?} contains `=`, newline, or NUL and cannot be safely overridden via `git -c`"
        )));
    }
    Ok(())
}

fn parse_leading_u32(segment: Option<&str>) -> Option<u32> {
    let seg = segment?;
    let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Returns `true` when `dir` lies inside a repository checkout, a `.git` directory, or a bare
/// repository, whose tracked files (including a file named `git`) are untrusted content.
fn path_entry_inside_repo(dir: &Path) -> bool {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    canon.ancestors().any(|ancestor| {
        fs::symlink_metadata(ancestor.join(".git")).is_ok()
            || (ancestor.join("HEAD").is_file() && ancestor.join("objects").is_dir())
    })
}

/// Returns `true` when `cand` is a symlink whose resolved target sits inside a repository.
fn symlink_target_inside_repo(cand: &Path) -> bool {
    match fs::canonicalize(cand) {
        Ok(target) => target.parent().is_some_and(path_entry_inside_repo),
        Err(_) => true,
    }
}

fn resolve_safe_git_binary() -> Option<PathBuf> {
    resolve_safe_git_binary_from(std::env::var_os("PATH").as_deref())
}

/// Fixed install directories for `git`. A `PATH` entry here is accepted even when an ancestor is a
/// repository, since Homebrew keeps its prefix (`/opt/homebrew`) under git.
const SYSTEM_GIT_DIRS: [&str; 3] = ["/usr/bin", "/opt/homebrew/bin", "/usr/local/bin"];

fn resolve_safe_git_binary_from(path_var: Option<&OsStr>) -> Option<PathBuf> {
    resolve_git_binary_with(path_var, &SYSTEM_GIT_DIRS)
}

fn resolve_git_binary_with(path_var: Option<&OsStr>, system_dirs: &[&str]) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Component;
    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var) {
            if !dir.is_absolute()
                || dir.components().any(|c| matches!(c, Component::ParentDir))
                || (path_entry_inside_repo(&dir)
                    && !system_dirs.iter().any(|s| dir == Path::new(s)))
            {
                continue;
            }
            let cand = dir.join("git");
            if let Ok(meta) = fs::metadata(&cand) {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    // A symlink in a safe directory can still point into a repository. Listed
                    // system directories stay exempt, since Homebrew links into its own prefix.
                    let listed = system_dirs.iter().any(|s| dir == Path::new(s));
                    if !listed && symlink_target_inside_repo(&cand) {
                        continue;
                    }
                    return Some(cand);
                }
            }
        }
    }
    for fallback in system_dirs {
        let p = Path::new(fallback).join("git");
        let p = p.as_path();
        if let Ok(meta) = fs::metadata(p) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(p.to_path_buf());
            }
        }
    }
    // No safe candidate: fail closed. A bare `git` would make `Command` search the unchanged
    // PATH and run the repository-controlled binary this function just rejected.
    None
}

fn spawn_with_stdin(mut cmd: Command, stdin_bytes: &[u8]) -> Result<GitOutput, GroveError> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let mut stdin_pipe = child.stdin.take();
    let output = std::thread::scope(|s| -> std::io::Result<std::process::Output> {
        let writer = s.spawn(move || -> std::io::Result<()> {
            if let Some(mut pipe) = stdin_pipe.take() {
                pipe.write_all(stdin_bytes)?;
            }
            Ok(())
        });
        let output = child.wait_with_output()?;
        let write_res = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer thread panicked")));
        if let Err(err) = write_res {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(err);
            }
        }
        Ok(output)
    })?;
    Ok(GitOutput {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

fn bytes_to_trimmed_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(trim_line_endings(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SCRUBBED_GIT_ENV_VARS;
    use tempfile::TempDir;
    #[test]
    fn nested_repo_args_pin_work_tree_and_block_program_and_transport_config() {
        let args: Vec<String> = GitRunner::nested_repo_args(Path::new("/g"), Path::new("/w"))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let joined = args.join(" ");
        for needle in [
            "--git-dir /g",
            "--work-tree /w",
            "core.sshCommand=false",
            "gpg.program=false",
        ] {
            assert!(joined.contains(needle), "missing {needle} in {joined}");
        }
    }

    #[test]
    fn git_binary_resolution_skips_path_entries_inside_a_repository() {
        use std::os::unix::fs::PermissionsExt;
        let repo = TempDir::new().expect("tempdir");
        fs::create_dir_all(repo.path().join(".git")).unwrap();
        let bin = repo.path().join("tools");
        fs::create_dir_all(&bin).unwrap();
        let planted = bin.join("git");
        fs::write(&planted, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();

        let path = std::env::join_paths([bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();
        let resolved = resolve_safe_git_binary_from(Some(path.as_os_str()));
        assert_ne!(
            resolved.as_deref(),
            Some(planted.as_path()),
            "a git inside a repository must not be used"
        );

        // A listed system directory is accepted even inside a repository (Homebrew's prefix).
        let system = bin.to_string_lossy().into_owned();
        let resolved = resolve_git_binary_with(Some(path.as_os_str()), &[system.as_str()]);
        assert_eq!(
            resolved.as_deref(),
            Some(planted.as_path()),
            "a listed system dir inside a repo is trusted"
        );
    }

    #[test]
    fn git_binary_resolution_fails_closed_when_only_repo_candidates_exist() {
        use std::os::unix::fs::PermissionsExt;
        let repo = TempDir::new().expect("tempdir");
        fs::create_dir_all(repo.path().join(".git")).unwrap();
        let bin = repo.path().join("tools");
        fs::create_dir_all(&bin).unwrap();
        let planted = bin.join("git");
        fs::write(&planted, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();

        let path = std::env::join_paths([bin.as_path()]).unwrap();
        let resolved = resolve_git_binary_with(Some(path.as_os_str()), &[]);
        assert_eq!(
            resolved, None,
            "with no safe git there is no binary to spawn, not a PATH lookup"
        );
    }

    #[test]
    fn runner_without_a_safe_git_returns_an_error_instead_of_spawning() {
        let runner = GitRunner {
            git_bin: None,
            block_transports: false,
        };
        let res = runner.run_strs(GitMode::Mutating, Path::new("/"), &["--version"]);
        assert!(
            matches!(res, Err(GroveError::Operational(ref m)) if m.contains("no safe git")),
            "expected an Operational error, got {res:?}"
        );
    }

    #[test]
    fn git_binary_resolution_follows_symlinks_into_repositories() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let repo = TempDir::new().expect("tempdir");
        fs::create_dir_all(repo.path().join(".git")).unwrap();
        let planted = repo.path().join("git-real");
        fs::write(&planted, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();

        // A safe directory outside any repository holds one link into the repo and one link out.
        let safe = TempDir::new().expect("tempdir");
        let bad_dir = safe.path().join("bad");
        let good_dir = safe.path().join("good");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::create_dir_all(&good_dir).unwrap();
        symlink(&planted, bad_dir.join("git")).unwrap();
        let outside = good_dir.join("git-real");
        fs::write(&outside, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, good_dir.join("git")).unwrap();

        let path = std::env::join_paths([bad_dir.as_path(), good_dir.as_path()]).unwrap();
        let resolved = resolve_git_binary_with(Some(path.as_os_str()), &[]);
        assert_eq!(
            resolved,
            Some(good_dir.join("git")),
            "a link into a repository is skipped and a link to a safe executable is kept"
        );
    }

    #[test]
    fn validate_filter_driver_name_rejects_equals_newlines_and_nul() {
        assert!(validate_filter_driver_name("custom").is_ok());
        assert!(validate_filter_driver_name("my.dotted-driver_1").is_ok());

        for bad in ["a=b", "a\nb", "a\rb", "a\0b"] {
            assert!(
                matches!(
                    validate_filter_driver_name(bad),
                    Err(GroveError::Operational(_))
                ),
                "expected Operational error for {bad:?}"
            );
        }
    }

    #[test]
    fn git_runner_scrubs_all_git_env_vars_for_every_mode() {
        let tmp = TempDir::new().expect("tempdir");
        let runner = GitRunner::new();
        let init = runner
            .run_strs(GitMode::Mutating, tmp.path(), &["init", "-b", "main"])
            .expect("git init");
        assert!(
            init.status.success(),
            "git init failed: {}",
            init.stderr_lossy()
        );

        for mode in [GitMode::ReadOnly, GitMode::PreTrust, GitMode::Mutating] {
            let cmd = runner
                .build_command(mode, tmp.path(), &[OsStr::new("status")])
                .expect("build_command");
            let envs: HashMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
            for var in SCRUBBED_GIT_ENV_VARS {
                assert_eq!(
                    envs.get(OsStr::new(var)),
                    Some(&None),
                    "GitRunner mode {mode:?} must remove inherited {var} from child Command"
                );
            }
        }
    }
}
