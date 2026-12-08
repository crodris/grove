use crate::config::{RepoEnrollment, UserConfig};
use crate::exit::GroveError;
use crate::git::{GitMode, GitRunner};
use crate::safe_fs::SafeRoot;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Maximum bytes read from `.git`, `<gitdir>/gitdir`, or `<gitdir>/commondir` pointer files.
const MAX_GIT_POINTER_BYTES: u64 = 64 * 1024;

/// Maximum bytes read from `<common-dir>/grove/id`.
const MAX_GROVE_ID_BYTES: u64 = 4096;

/// Outcome of the zero-exec pure-Rust Gate 0 enrollment check (§4.2, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Gate0Result {
    Enrolled {
        repo_id: String,
        enrollment: RepoEnrollment,
        common_dir: PathBuf,
        gitdir: PathBuf,
        is_main: bool,
    },
    Unenrolled,
    MovedPath {
        repo_id: String,
        expected: PathBuf,
        actual: PathBuf,
    },
    ForgedBacklink,
}

/// Result of post-Gate-0 remote URL pin verification (§4.2, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemotePinStatus {
    /// Effective remote URL matches the pinned normalized URL (or both are absent/local-only).
    Matched,
    /// Repo was enrolled as local-only (`baseline_remote_url_normalized = None`),
    /// and now has a normalized baseline remote URL.
    AddedRemote { actual: String },
    /// Pinned baseline remote URL changed or was removed since `grove init`.
    Changed {
        expected: String,
        actual: Option<String>,
    },
}

enum DiscoveredRepo {
    Found {
        common_dir: PathBuf,
        gitdir: PathBuf,
        is_main: bool,
    },
    None,
    ForgedBacklink,
}

/// Performs Gate 0 enrollment verification strictly in pure Rust with ZERO `git` subprocesses (§4.2).
///
/// Walks upward from `cwd` to locate `.git` (file or directory) or a bare repository root,
/// validates `<gitdir>/gitdir` back-links for linked worktrees (blocking forged `.git` pointer
/// files and `.git` symlinks), resolves `commondir`, reads `<common-dir>/grove/id`, and matches
/// it against `config.repos` while detecting moved vs. replaced repositories.
pub fn check_gate0_pure_rust(cwd: &Path, config: &UserConfig) -> Result<Gate0Result, GroveError> {
    let start = match fs::canonicalize(cwd) {
        Ok(p) => p,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Gate0Result::Unenrolled),
        Err(err) => return Err(err.into()),
    };

    let start_dir = if start.is_dir() {
        start
    } else if let Some(parent) = start.parent() {
        parent.to_path_buf()
    } else {
        return Ok(Gate0Result::Unenrolled);
    };

    let (common_dir, gitdir, is_main) = match discover_repo_pure_rust(&start_dir, config)? {
        DiscoveredRepo::Found {
            common_dir,
            gitdir,
            is_main,
        } => (common_dir, gitdir, is_main),
        DiscoveredRepo::None => return Ok(Gate0Result::Unenrolled),
        DiscoveredRepo::ForgedBacklink => return Ok(Gate0Result::ForgedBacklink),
    };

    // Read `<common-dir>/grove/id` via SafeRoot (refusing symlinks inside `<common-dir>/grove`).
    let common_root = SafeRoot::open(&common_dir)?;
    let raw_id = match common_root.read_capped(Path::new("grove/id"), MAX_GROVE_ID_BYTES) {
        Ok(bytes) => bytes,
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(Gate0Result::Unenrolled);
        }
        Err(GroveError::SafetyRefusal(_)) => return Ok(Gate0Result::ForgedBacklink),
        Err(err) => return Err(err),
    };

    let Ok(id_str) = std::str::from_utf8(&raw_id) else {
        return Ok(Gate0Result::Unenrolled);
    };
    let nonce_id = id_str.trim();
    if nonce_id.is_empty() {
        return Ok(Gate0Result::Unenrolled);
    }

    let matched = find_enrollment_by_id(config, nonce_id);
    let Some((repo_id, enrollment)) = matched else {
        return Ok(Gate0Result::Unenrolled);
    };

    let expected_canon = fs::canonicalize(&enrollment.canonical_common_dir)
        .unwrap_or_else(|_| enrollment.canonical_common_dir.clone());
    if expected_canon != common_dir {
        return Ok(Gate0Result::MovedPath {
            repo_id: repo_id.to_string(),
            expected: enrollment.canonical_common_dir.clone(),
            actual: common_dir,
        });
    }

    Ok(Gate0Result::Enrolled {
        repo_id: repo_id.to_string(),
        enrollment: enrollment.clone(),
        common_dir,
        gitdir,
        is_main,
    })
}

fn discover_repo_pure_rust(
    start_dir: &Path,
    config: &UserConfig,
) -> Result<DiscoveredRepo, GroveError> {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(DiscoveredRepo::ForgedBacklink);
                }
                if meta.is_dir() {
                    let canon_gitdir = fs::canonicalize(&dot_git)?;
                    // A main checkout's `.git/` directory must never delegate via `commondir`
                    // to an external repository directory (blocks forged `.git/commondir`).
                    match resolve_commondir_checked(&canon_gitdir)? {
                        CommondirOutcome::SameDir => {
                            return Ok(DiscoveredRepo::Found {
                                common_dir: canon_gitdir.clone(),
                                gitdir: canon_gitdir,
                                is_main: true,
                            });
                        }
                        CommondirOutcome::External(_) | CommondirOutcome::Invalid => {
                            return Ok(DiscoveredRepo::ForgedBacklink);
                        }
                    }
                }
                if meta.is_file() {
                    return resolve_dot_git_file_pure_rust(dir, config);
                }
                return Ok(DiscoveredRepo::None);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if is_bare_git_dir(dir) {
                    let canon = fs::canonicalize(dir)?;
                    match resolve_commondir_checked(&canon)? {
                        CommondirOutcome::SameDir => {
                            return Ok(DiscoveredRepo::Found {
                                common_dir: canon.clone(),
                                gitdir: canon,
                                is_main: true,
                            });
                        }
                        CommondirOutcome::External(_) | CommondirOutcome::Invalid => {
                            return Ok(DiscoveredRepo::ForgedBacklink);
                        }
                    }
                }
            }
            Err(err) => return Err(err.into()),
        }
        cur = dir.parent();
    }
    Ok(DiscoveredRepo::None)
}

fn resolve_dot_git_file_pure_rust(
    worktree_dir: &Path,
    config: &UserConfig,
) -> Result<DiscoveredRepo, GroveError> {
    let wt_root = SafeRoot::open(worktree_dir)?;
    let bytes = match wt_root.read_capped(Path::new(".git"), MAX_GIT_POINTER_BYTES) {
        Ok(b) => b,
        Err(GroveError::SafetyRefusal(_)) => return Ok(DiscoveredRepo::ForgedBacklink),
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(DiscoveredRepo::None);
        }
        Err(err) => return Err(err),
    };

    let Some(raw_target) = parse_gitdir_pointer(&bytes) else {
        return Ok(DiscoveredRepo::None);
    };

    let resolved_gitdir = if raw_target.is_absolute() {
        raw_target
    } else {
        worktree_dir.join(raw_target)
    };
    let Ok(canon_gitdir) = fs::canonicalize(&resolved_gitdir) else {
        return Ok(DiscoveredRepo::None);
    };
    if !canon_gitdir.is_dir() {
        return Ok(DiscoveredRepo::None);
    }

    // Resolve `commondir` first so we can verify `canon_gitdir` is a genuine registered
    // worktree admin directory `<canon_common_dir>/worktrees/<wt_name>` (blocking attacker-
    // controlled gitdirs with forged `gitdir` + `commondir` files).
    let canon_common_dir = match resolve_commondir_checked(&canon_gitdir)? {
        CommondirOutcome::SameDir => canon_gitdir.clone(),
        CommondirOutcome::External(p) => p,
        CommondirOutcome::Invalid => return Ok(DiscoveredRepo::ForgedBacklink),
    };

    let expected_worktrees_parent = canon_common_dir.join("worktrees");
    let wt_name = match (canon_gitdir.parent(), canon_gitdir.file_name()) {
        (Some(parent), Some(name)) if parent == expected_worktrees_parent => name,
        _ => {
            // Outside `<common-dir>/worktrees/<name>`: forged whenever the target belongs to
            // an enrolled repo OR has a forged `<gitdir>/gitdir` backlink file.
            if target_looks_enrolled(&canon_common_dir, config)
                || fs::symlink_metadata(canon_gitdir.join("gitdir")).is_ok()
            {
                return Ok(DiscoveredRepo::ForgedBacklink);
            }
            return Ok(DiscoveredRepo::None);
        }
    };

    // Read `<common-dir>/worktrees/<wt_name>/gitdir` strictly through SafeRoot rooted at
    // `<canon_common_dir>` so none of `worktrees`, `<wt_name>`, or `gitdir` can be a symlink.
    let expected_dot_git = worktree_dir.join(".git");
    let common_root = SafeRoot::open(&canon_common_dir)?;
    let rel_backlink = Path::new("worktrees").join(wt_name).join("gitdir");
    let backlink_bytes = match common_root.read_capped(&rel_backlink, MAX_GIT_POINTER_BYTES) {
        Ok(b) => b,
        Err(GroveError::SafetyRefusal(_)) => return Ok(DiscoveredRepo::ForgedBacklink),
        Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            if target_looks_enrolled(&canon_common_dir, config) {
                return Ok(DiscoveredRepo::ForgedBacklink);
            }
            return Ok(DiscoveredRepo::None);
        }
        Err(err) => return Err(err),
    };

    let target = bytes_to_trimmed_path(&backlink_bytes);
    if target.as_os_str().is_empty() {
        return Ok(DiscoveredRepo::ForgedBacklink);
    }
    let backlink_abs = if target.is_absolute() {
        target
    } else {
        canon_gitdir.join(target)
    };
    let Ok(canon_backlink) = fs::canonicalize(&backlink_abs) else {
        return Ok(DiscoveredRepo::ForgedBacklink);
    };
    if canon_backlink != expected_dot_git {
        return Ok(DiscoveredRepo::ForgedBacklink);
    }

    Ok(DiscoveredRepo::Found {
        common_dir: canon_common_dir,
        gitdir: canon_gitdir,
        is_main: false,
    })
}

fn target_looks_enrolled(common_dir: &Path, config: &UserConfig) -> bool {
    if fs::symlink_metadata(common_dir.join("grove").join("id")).is_ok() {
        return true;
    }
    config.repos.values().any(|e| {
        let exp = fs::canonicalize(&e.canonical_common_dir)
            .unwrap_or_else(|_| e.canonical_common_dir.clone());
        exp == common_dir
    })
}

enum CommondirOutcome {
    SameDir,
    External(PathBuf),
    Invalid,
}

fn resolve_commondir_checked(canon_gitdir: &Path) -> Result<CommondirOutcome, GroveError> {
    let commondir_file = canon_gitdir.join("commondir");
    match fs::symlink_metadata(&commondir_file) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
            let root = SafeRoot::open(canon_gitdir)?;
            let bytes = match root.read_capped(Path::new("commondir"), MAX_GIT_POINTER_BYTES) {
                Ok(b) => b,
                Err(GroveError::SafetyRefusal(_)) => return Ok(CommondirOutcome::Invalid),
                Err(err) => return Err(err),
            };
            let rel = bytes_to_trimmed_path(&bytes);
            if rel.as_os_str().is_empty() {
                return Ok(CommondirOutcome::Invalid);
            }
            let joined = if rel.is_absolute() {
                rel
            } else {
                canon_gitdir.join(rel)
            };
            let Ok(canon_common) = fs::canonicalize(&joined) else {
                return Ok(CommondirOutcome::Invalid);
            };
            if !canon_common.is_dir() {
                return Ok(CommondirOutcome::Invalid);
            }
            if canon_common == canon_gitdir {
                Ok(CommondirOutcome::SameDir)
            } else {
                Ok(CommondirOutcome::External(canon_common))
            }
        }
        Ok(_) => Ok(CommondirOutcome::Invalid),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(CommondirOutcome::SameDir),
        Err(err) => Err(err.into()),
    }
}

fn is_bare_git_dir(dir: &Path) -> bool {
    let head_ok = fs::symlink_metadata(dir.join("HEAD")).is_ok_and(|m| m.is_file());
    let objects_ok = fs::symlink_metadata(dir.join("objects")).is_ok_and(|m| m.is_dir());
    let config_ok = fs::symlink_metadata(dir.join("config")).is_ok_and(|m| m.is_file());
    head_ok && objects_ok && config_ok
}

fn parse_gitdir_pointer(bytes: &[u8]) -> Option<PathBuf> {
    let first_line = bytes.split(|&b| b == b'\n').next()?;
    let trimmed_line = trim_line_endings(first_line);
    let rest = trimmed_line.strip_prefix(b"gitdir:")?;
    let mut start = 0;
    while start < rest.len() && (rest[start] == b' ' || rest[start] == b'\t') {
        start += 1;
    }
    let path_bytes = &rest[start..];
    if path_bytes.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(path_bytes)))
}

fn find_enrollment_by_id<'a>(
    config: &'a UserConfig,
    nonce_id: &str,
) -> Option<(&'a str, &'a RepoEnrollment)> {
    if let Some((k, v)) = config.repos.get_key_value(nonce_id) {
        return Some((k.as_str(), v));
    }
    config
        .repos
        .iter()
        .find(|(_, v)| !v.id.is_empty() && v.id == nonce_id)
        .map(|(k, v)| (k.as_str(), v))
}

/// Normalizes SSH (`git@host:org/repo(.git)`, `ssh://user@host[:port]/org/repo(.git)`)
/// and HTTP(S)/Git (`https://host/org/repo(.git)`) remote URLs into lowercase `host/org/repo` (§4.2).
///
/// Returns `None` for empty strings, `file://` URLs, or local filesystem paths.
pub fn normalize_remote_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (host, path) = if let Some(scheme_pos) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_pos];
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "ssh" | "git"
        ) {
            return None;
        }
        let after_scheme = &trimmed[scheme_pos + 3..];
        let (authority, rest_path) = after_scheme.split_once('/')?;
        let host = extract_host_from_authority(authority)?;
        (host, rest_path)
    } else {
        // SCP-like syntax: `[user@]host:org/repo(.git)`.
        // Must have a colon before any slash (rejecting local paths like `/tmp/a:b` or `./a:b`).
        let colon_pos = trimmed.find(':')?;
        let before_colon = &trimmed[..colon_pos];
        if before_colon.contains('/') || before_colon.contains('\\') {
            return None;
        }
        let after_colon = &trimmed[colon_pos + 1..];
        // Reject Windows drive letters like `C:\foo`.
        if before_colon.len() == 1 && after_colon.starts_with('\\') {
            return None;
        }
        let host = extract_host_from_authority(before_colon)?;
        (host, after_colon)
    };

    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\')
    {
        return None;
    }

    // Strip optional query/fragment, lowercase, trim leading/trailing `/`, and strip `.git`.
    let path_no_query = path.split(['?', '#']).next().unwrap_or(path);
    let mut path_lower = path_no_query.trim_matches('/').to_ascii_lowercase();
    if let Some(stripped) = path_lower.strip_suffix(".git") {
        path_lower = stripped.trim_end_matches('/').to_string();
    }
    if path_lower.is_empty() || path_lower.contains('\\') {
        return None;
    }

    Some(format!("{host_lower}/{path_lower}"))
}

fn extract_host_from_authority(authority: &str) -> Option<&str> {
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(&host_port[..=end])
    } else {
        let host = match host_port.split_once(':') {
            Some((h, _port)) => h,
            None => host_port,
        };
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    }
}

/// Verifies the baseline remote's effective URL (after `insteadOf` / `include` expansion)
/// against `enrollment.baseline_remote_url_normalized` strictly post-Gate-0 (§4.2, §6.4).
pub fn check_remote_url_pin(
    git: &GitRunner,
    common_dir: &Path,
    enrollment: &RepoEnrollment,
) -> Result<RemotePinStatus, GroveError> {
    let remote_name = baseline_remote_name(enrollment);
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
            OsStr::new(&remote_name),
        ],
    )?;

    let actual_normalized = if out.status.success() {
        normalize_remote_url(out.stdout_lossy().trim())
    } else {
        None
    };

    match (
        enrollment.baseline_remote_url_normalized.as_deref(),
        actual_normalized.as_deref(),
    ) {
        (Some(expected), Some(actual)) if expected.eq_ignore_ascii_case(actual) => {
            Ok(RemotePinStatus::Matched)
        }
        (Some(expected), actual) => Ok(RemotePinStatus::Changed {
            expected: expected.to_string(),
            actual: actual.map(ToString::to_string),
        }),
        (None, Some(actual)) => Ok(RemotePinStatus::AddedRemote {
            actual: actual.to_string(),
        }),
        (None, None) => Ok(RemotePinStatus::Matched),
    }
}

fn baseline_remote_name(enrollment: &RepoEnrollment) -> String {
    if let Some(ref_name) = enrollment.baseline_ref.as_deref() {
        if let Some(rest) = ref_name.strip_prefix("refs/remotes/") {
            if let Some((remote, _)) = rest.split_once('/') {
                if !remote.is_empty() {
                    return remote.to_string();
                }
            }
        }
    }
    "origin".to_string()
}

fn trim_line_endings(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b'\n' || last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn bytes_to_trimmed_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(trim_line_endings(bytes)))
}
