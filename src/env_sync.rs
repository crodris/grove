use crate::config::{
    read_json_optional, write_json_atomic, EnvConfig, LocalSumEntry, LocalSums, VersionedState,
    STATE_SCHEMA_VERSION,
};
use crate::exit::GroveError;
use crate::git::{list_worktrees, parse_nul_paths, GitMode, GitRunner};
use crate::safe_fs::{SafeRoot, WriteOutcome};
use crate::trust::TrustState;
use crate::{canonicalize_best_effort, digest_to_hex, trim_line_endings};
use globset::GlobBuilder;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Maximum size of a single `.env*`, certificate, or `.worktreeinclude` file synced by Engine 2 (16 MiB).
const MAX_ENV_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum size of a `.worktreeinclude` rule file (1 MiB).
const MAX_WORKTREEINCLUDE_BYTES: u64 = 1024 * 1024;

/// Maximum path arguments per `git ls-files -z -- ...` chunk.
const LS_FILES_CHUNK_SIZE: usize = 512;

/// Managed port block start marker (§6.5).
pub const PORT_BLOCK_START: &[u8] = b"# >>> grove managed ports >>>";

/// Managed port block end marker (§6.5).
pub const PORT_BLOCK_END: &[u8] = b"# <<< grove managed ports <<<";

/// Prefix used to shadow duplicate env assignments below the managed port block (§6.5).
pub const SHADOWED_LINE_PREFIX: &[u8] = b"# [grove-shadowed] ";

/// Crash-recovery journal filename stored under `<gitdir>` for in-flight env-sync refreshes.
const PENDING_REFRESH_FILE: &str = "grove-local-sums-pending.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingRefreshEntry {
    pub old_normalized_sha256: String,
    pub target_normalized_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingLocalRefreshes {
    pub version: u32,
    #[serde(default)]
    pub files: BTreeMap<String, PendingRefreshEntry>,
}

impl Default for PendingLocalRefreshes {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            files: BTreeMap::new(),
        }
    }
}

impl VersionedState for PendingLocalRefreshes {
    const SCHEMA_NAME: &'static str = PENDING_REFRESH_FILE;
    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// Heavy gitignored build / package-store directory names pruned during `<env_source>` walks (§6.4).
const PRUNED_BUILD_DIRS: &[&str] = &[
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".cache",
    "dist",
    "build",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gradle",
    ".dart_tool",
    "coverage",
    ".nyc_output",
];

/// Heavy nested build / package-store relative paths pruned during `<env_source>` walks.
const PRUNED_NESTED_DIRS: &[&str] = &["vendor/bundle", ".yarn/cache", ".yarn/unplugged"];

/// Exact sensitive sub-tokens checked against every path component (§6.4).
const SENSITIVE_TOKENS: &[&str] = &[
    "prod",
    "production",
    "prd",
    "live",
    "secret",
    "secrets",
    "vault",
    "keys",
];

/// Result of evaluating a repo-relative path against the Engine 2 hard security denylist (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenylistVerdict {
    Allowed,
    BlockedImmutable(String),
    BlockedOverridable(String),
}

/// Input parameters for [`sync_local_files`].
#[derive(Debug, Clone)]
pub struct EnvSyncParams {
    pub git: GitRunner,
    pub trust_state: TrustState,
    pub env_source: Option<PathBuf>,
    pub worktree_path: PathBuf,
    pub gitdir: PathBuf,
    pub env_config: EnvConfig,
}

/// Summary of actions taken by [`sync_local_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvSyncReport {
    pub copied: Vec<PathBuf>,
    pub refreshed: Vec<PathBuf>,
    pub adopted: Vec<PathBuf>,
    pub unchanged: Vec<PathBuf>,
    pub kept_edited: Vec<PathBuf>,
    pub blocked: Vec<(PathBuf, DenylistVerdict)>,
    pub skipped_symlinks: Vec<PathBuf>,
}

/// Evaluates `rel_path` against the Engine 2 hard security denylist (§6.4).
///
/// Normalizes the path to Unicode NFC lowercase, splits on `/`, and splits every component
/// into sub-tokens on `[._-]+`. Immutable rules (`.envrc*`, `.env.me`, `.env.sentry-build-plugin`,
/// `*.bak*`, `*.backup*`, `*.orig`, sensitive basename tokens other than `live`, and user-local
/// `deny_extra`) cannot be overridden by `[repos.<id>.env] allow`.
pub fn check_denylist(rel_path: &Path, env_cfg: &EnvConfig) -> DenylistVerdict {
    let normalized = normalize_path_nfc_lower(rel_path);
    let components: Vec<&str> = normalized.split('/').filter(|c| !c.is_empty()).collect();
    if components.is_empty() {
        return DenylistVerdict::BlockedImmutable("empty relative path".into());
    }

    let canonical_normalized = components.join("/");
    let (dir_components, basename) = (
        &components[..components.len() - 1],
        components[components.len() - 1],
    );

    // 1. Immutable filename & glob denials (never overridable by `allow`).
    if basename.starts_with(".envrc") {
        return DenylistVerdict::BlockedImmutable(format!(
            "immutable denylist filename '{basename}' (.envrc*)"
        ));
    }
    if basename == ".env.me" {
        return DenylistVerdict::BlockedImmutable("immutable denylist filename '.env.me'".into());
    }
    if basename == ".env.sentry-build-plugin" {
        return DenylistVerdict::BlockedImmutable(
            "immutable denylist filename '.env.sentry-build-plugin'".into(),
        );
    }
    if basename.contains(".bak") {
        return DenylistVerdict::BlockedImmutable(format!(
            "immutable backup filename '{basename}' (*.bak*)"
        ));
    }
    if basename.contains(".backup") {
        return DenylistVerdict::BlockedImmutable(format!(
            "immutable backup filename '{basename}' (*.backup*)"
        ));
    }
    if basename.ends_with(".orig") {
        return DenylistVerdict::BlockedImmutable(format!(
            "immutable backup filename '{basename}' (*.orig)"
        ));
    }

    // 2. Immutable sensitive basename tokens (every sensitive token except `live`).
    for tok in split_component_tokens(basename) {
        if is_sensitive_token(tok) && tok != "live" {
            return DenylistVerdict::BlockedImmutable(format!(
                "immutable sensitive basename token '{tok}' in '{basename}'"
            ));
        }
    }

    // 3. User-local `deny_extra` (takes precedence over `allow`).
    if let Some(matched_pat) = find_matching_pattern(&canonical_normalized, &env_cfg.deny_extra) {
        return DenylistVerdict::BlockedImmutable(format!(
            "matched user deny_extra pattern '{matched_pat}'"
        ));
    }

    // 4. Overridable denials: basename `live` token or any directory-name sensitive token.
    let mut overridable_reason: Option<String> = None;

    for tok in split_component_tokens(basename) {
        if tok == "live" {
            overridable_reason = Some(format!("sensitive basename token 'live' in '{basename}'"));
            break;
        }
    }

    if overridable_reason.is_none() {
        'dirs: for dir in dir_components {
            for tok in split_component_tokens(dir) {
                if is_sensitive_token(tok) {
                    overridable_reason = Some(format!(
                        "sensitive directory token '{tok}' in component '{dir}'"
                    ));
                    break 'dirs;
                }
            }
        }
    }

    if let Some(reason) = overridable_reason {
        if find_matching_pattern(&canonical_normalized, &env_cfg.allow).is_some() {
            return DenylistVerdict::Allowed;
        }
        return DenylistVerdict::BlockedOverridable(reason);
    }

    DenylistVerdict::Allowed
}

/// Strips `# >>> grove managed ports >>>` ... `# <<< grove managed ports <<<` blocks
/// (and a single blank separator line after each end marker), returning the remaining
/// line slices and whether any managed block was stripped.
///
/// Tracks dotenv multiline quote state so marker lines appearing inside quoted values
/// are preserved verbatim rather than stripped.
pub(crate) fn strip_managed_port_blocks(bytes: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut just_exited_block = false;
    let mut stripped_any = false;
    let mut in_quote: Option<u8> = None;
    let mut pending: Vec<&[u8]> = Vec::new();

    for line in bytes.split_inclusive(|&b| b == b'\n') {
        let trimmed = trim_line_endings(line);
        if in_quote.is_some() {
            out.push(line);
            advance_dotenv_quote_state(trimmed, &mut in_quote);
            continue;
        }
        if !in_block && trimmed == PORT_BLOCK_START {
            in_block = true;
            just_exited_block = false;
            pending.push(line);
            continue;
        }
        if in_block {
            if trimmed == PORT_BLOCK_END {
                pending.clear();
                in_block = false;
                just_exited_block = true;
                stripped_any = true;
            } else {
                pending.push(line);
            }
            continue;
        }
        if just_exited_block {
            just_exited_block = false;
            if trimmed.is_empty() {
                continue;
            }
        }
        out.push(line);
        if let Some((_, val)) = parse_env_assignment(line) {
            advance_dotenv_quote_state(val, &mut in_quote);
        }
    }

    if in_block {
        out.extend(pending);
    }

    if stripped_any && out.iter().all(|l| trim_line_endings(l).is_empty()) {
        out.clear();
    }

    (out, stripped_any)
}

/// Parses a dotenv assignment line (`KEY=value` or `export KEY=value`), returning the
/// identifier key and the raw value slice (with trailing `\r`/`\n` stripped).
pub(crate) fn parse_env_assignment(line: &[u8]) -> Option<(&str, &[u8])> {
    let body = trim_line_endings(line);
    let trimmed = trim_ascii_hspace_start(body);
    if trimmed.is_empty() || trimmed[0] == b'#' {
        return None;
    }

    let after_export = if let Some(rest) = trimmed.strip_prefix(b"export") {
        if rest.first().is_some_and(|&b| b == b' ' || b == b'\t') {
            trim_ascii_hspace_start(rest)
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let eq_pos = after_export.iter().position(|&b| b == b'=')?;
    let key_bytes = trim_ascii_hspace_end(&after_export[..eq_pos]);
    if key_bytes.is_empty()
        || key_bytes[0].is_ascii_digit()
        || !key_bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let key = std::str::from_utf8(key_bytes).ok()?;
    let value = &after_export[eq_pos + 1..];
    Some((key, value))
}

/// Advances multiline dotenv quote state (`"`, `'`, `` ` ``) across `bytes`:
/// - When `*in_quote` is `None`, `bytes` is the raw value part after `KEY=`. Dotenv only opens
///   a quoted value if the first non-blank byte is `"`, `'`, or `` ` ``; quotes appearing inside
///   an unquoted value (such as `APP_NAME=Bob's App` or `SECRET=ab"cd`) are literal characters.
/// - Inside `"` and `` ` ``, `\` escapes the next byte. Inside `'`, all characters are literal.
/// - Once the matching closing quote is reached, `*in_quote` becomes `None` and scanning stops
///   so trailing comments or punctuation on that line never open a new multiline quote.
pub(crate) fn advance_dotenv_quote_state(bytes: &[u8], in_quote: &mut Option<u8>) {
    let (q, scan) = match *in_quote {
        Some(q) => (q, bytes),
        None => {
            let trimmed = trim_ascii_hspace_start(bytes);
            let Some(&first) = trimmed.first() else {
                return;
            };
            if matches!(first, b'"' | b'\'' | b'`') {
                *in_quote = Some(first);
                (first, &trimmed[1..])
            } else {
                return;
            }
        }
    };

    let mut i = 0;
    while i < scan.len() {
        let b = scan[i];
        if q != b'\'' && b == b'\\' {
            i += 2;
            continue;
        }
        if b == q {
            *in_quote = None;
            return;
        }
        i += 1;
    }
}

fn trim_ascii_hspace_start(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

fn trim_ascii_hspace_end(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Normalizes `.env*` bytes for checksum comparison (§6.4, §6.5):
/// - Strips `# >>> grove managed ports >>>` ... `# <<< grove managed ports <<<` blocks
///   (and a single separator newline immediately following the end marker).
/// - Restores top-level lines shadowed with `# [grove-shadowed] ` while respecting
///   multiline quoted dotenv values.
/// - Trims empty-block newlines so synthesized port-only files normalize to `b""` (`sha256("")`).
pub fn normalize_env_bytes(bytes: &[u8]) -> Vec<u8> {
    let (lines, stripped_any) = strip_managed_port_blocks(bytes);
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_quote: Option<u8> = None;
    let mut in_shadowed_quote: Option<u8> = None;

    for line in lines {
        if in_quote.is_some() {
            out.extend_from_slice(line);
            advance_dotenv_quote_state(trim_line_endings(line), &mut in_quote);
            continue;
        }

        if in_shadowed_quote.is_some() {
            if let Some(rest) = line.strip_prefix(SHADOWED_LINE_PREFIX) {
                out.extend_from_slice(rest);
                advance_dotenv_quote_state(trim_line_endings(rest), &mut in_shadowed_quote);
                continue;
            }
            in_shadowed_quote = None;
        }

        if let Some(rest) = line.strip_prefix(SHADOWED_LINE_PREFIX) {
            if let Some((_, val)) = parse_env_assignment(rest) {
                out.extend_from_slice(rest);
                advance_dotenv_quote_state(val, &mut in_shadowed_quote);
            } else {
                out.extend_from_slice(line);
            }
        } else {
            out.extend_from_slice(line);
            if let Some((_, val)) = parse_env_assignment(line) {
                advance_dotenv_quote_state(val, &mut in_quote);
            }
        }
    }
    if stripped_any && out.iter().all(|&b| b == b'\n' || b == b'\r') {
        out.clear();
    }
    out
}

/// Synchronizes untracked+gitignored `.env*`, `**/certificates/*.pem`,
/// `.claude/settings.local.json`, and `.worktreeinclude` files from `<env_source>` into
/// the target worktree, adopting matching pre-existing copies and drift-refreshing
/// unedited copies (§6.4).
///
/// Fails closed with [`GroveError::TrustRefusal`] unless `params.trust_state` is
/// [`TrustState::FullTrust`].
pub fn sync_local_files(params: &EnvSyncParams) -> Result<EnvSyncReport, GroveError> {
    if !matches!(params.trust_state, TrustState::FullTrust { .. }) {
        return Err(GroveError::TrustRefusal(format!(
            "refusing local file sync without FullTrust (state: {:?})",
            params.trust_state
        )));
    }

    let secret_mode = params.env_config.parsed_secret_mode()?;

    let Some(env_source_raw) = params.env_source.as_ref() else {
        return Ok(EnvSyncReport::default());
    };

    let env_source_canon = canonicalize_best_effort(env_source_raw);
    let target_canon = canonicalize_best_effort(&params.worktree_path);
    if env_source_canon == target_canon {
        return Ok(EnvSyncReport::default());
    }

    let source_root = SafeRoot::open(&env_source_canon)?;
    let target_root = SafeRoot::open(&target_canon)?;

    let worktreeinclude =
        load_worktreeinclude(&params.git, &target_canon, &source_root, &env_source_canon)?;

    let nested_worktrees = collect_nested_worktree_rels(&params.git, &env_source_canon)?;

    let walked = source_root.walk_files_with_kind(&|rel, is_dir| {
        should_prune_entry(rel, is_dir, &nested_worktrees, &source_root)
    })?;

    let mut candidates = Vec::new();
    for entry in walked {
        if entry.is_dir {
            continue;
        }
        if is_sync_candidate(&entry.rel_path, worktreeinclude.as_ref()) {
            candidates.push(entry);
        }
    }

    if candidates.is_empty() {
        let pending_path = params.gitdir.join(PENDING_REFRESH_FILE);
        if pending_path.exists() {
            let empty_pending = PendingLocalRefreshes::default();
            save_pending_refreshes(&params.gitdir, &pending_path, &empty_pending)?;
        }
        return Ok(EnvSyncReport::default());
    }

    let candidate_paths: Vec<PathBuf> = candidates.iter().map(|e| e.rel_path.clone()).collect();
    let ignored_in_source = batch_check_ignore(&params.git, &env_source_canon, &candidate_paths)?;
    let ignored_in_target = batch_check_ignore(&params.git, &target_canon, &candidate_paths)?;
    let tracked_in_source = batch_tracked_files(&params.git, &env_source_canon, &candidate_paths)?;
    let tracked_in_target = batch_tracked_files(&params.git, &target_canon, &candidate_paths)?;

    let sums_path = params.gitdir.join("grove-local-sums.json");
    let pending_path = params.gitdir.join(PENDING_REFRESH_FILE);
    let mut sums = read_json_optional::<LocalSums>(&sums_path)?.unwrap_or_default();
    let mut pending =
        read_json_optional::<PendingLocalRefreshes>(&pending_path)?.unwrap_or_default();
    let mut report = EnvSyncReport::default();

    for entry in candidates {
        let rel = &entry.rel_path;
        if !ignored_in_source.contains(rel)
            || !ignored_in_target.contains(rel)
            || tracked_in_source.contains(rel)
            || tracked_in_target.contains(rel)
        {
            continue;
        }

        let verdict = check_denylist(rel, &params.env_config);
        if verdict != DenylistVerdict::Allowed {
            report.blocked.push((rel.clone(), verdict));
            continue;
        }

        let (src_bytes, src_mode, target_is_secret) = if entry.is_symlink {
            match read_allowed_external_symlink(
                &source_root,
                &env_source_canon,
                rel,
                &params.env_config,
            )? {
                SymlinkReadOutcome::Allowed {
                    bytes,
                    mode,
                    target_is_secret,
                } => (bytes, mode, target_is_secret),
                SymlinkReadOutcome::Blocked(v) => {
                    report.blocked.push((rel.clone(), v));
                    continue;
                }
                SymlinkReadOutcome::Skipped => {
                    report.skipped_symlinks.push(rel.clone());
                    continue;
                }
            }
        } else {
            let bytes = source_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
            (bytes, entry.mode, false)
        };

        let is_secret = is_secret_path(rel) || target_is_secret;
        let write_mode = if is_secret {
            secret_mode
        } else {
            src_mode & 0o755
        };

        // Created parent directories carry the mode of the matching source directory, one per
        // ancestor, so a private source directory (for example `0700`) is not recreated
        // world-readable in the worktree. The owner keeps rwx so the file write that follows can
        // enter each new directory.
        let mut parent_dir_modes = Vec::new();
        let mut ancestor = PathBuf::new();
        for comp in rel.parent().into_iter().flat_map(Path::components) {
            ancestor.push(comp);
            parent_dir_modes.push(
                source_root
                    .lstat(&ancestor)?
                    .map_or(0o755, |entry| (entry.mode & 0o755) | 0o700),
            );
        }

        let src_norm_sha = normalized_sha256_hex(rel, &src_bytes);
        let rel_key = rel_path_key(rel)?;

        match target_root.lstat(rel)? {
            None => {
                match target_root.write_atomic_noreplace_reporting_sync(
                    rel,
                    &src_bytes,
                    write_mode,
                    is_secret,
                    &parent_dir_modes,
                )? {
                    (WriteOutcome::Created, sync_err) => {
                        sums.files.insert(
                            rel_key.clone(),
                            LocalSumEntry {
                                normalized_sha256: src_norm_sha,
                                synthesized: false,
                            },
                        );
                        if let Some(err) = sync_err {
                            let _ = write_json_atomic(&sums_path, &sums, 0o600);
                            return Err(err.into());
                        }
                        write_json_atomic(&sums_path, &sums, 0o600)?;
                        if pending.files.remove(&rel_key).is_some() {
                            save_pending_refreshes(&params.gitdir, &pending_path, &pending)?;
                        }
                        report.copied.push(rel.clone());
                    }
                    (WriteOutcome::AlreadyExists, _) => {
                        let mut ledger = RefreshLedger {
                            gitdir: &params.gitdir,
                            sums_path: &sums_path,
                            pending_path: &pending_path,
                            sums: &mut sums,
                            pending: &mut pending,
                        };
                        handle_existing_target(
                            &target_root,
                            rel,
                            &rel_key,
                            &src_bytes,
                            &src_norm_sha,
                            write_mode,
                            is_secret,
                            &mut ledger,
                            &mut report,
                        )?;
                    }
                }
            }
            Some(target_entry) => {
                if target_entry.is_symlink {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing symlink at target worktree path {}",
                        rel.display()
                    )));
                }
                if target_entry.is_dir {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing directory at target worktree file path {}",
                        rel.display()
                    )));
                }
                let mut ledger = RefreshLedger {
                    gitdir: &params.gitdir,
                    sums_path: &sums_path,
                    pending_path: &pending_path,
                    sums: &mut sums,
                    pending: &mut pending,
                };
                handle_existing_target(
                    &target_root,
                    rel,
                    &rel_key,
                    &src_bytes,
                    &src_norm_sha,
                    write_mode,
                    is_secret,
                    &mut ledger,
                    &mut report,
                )?;
            }
        }
    }

    if !pending.files.is_empty() {
        pending.files.clear();
        save_pending_refreshes(&params.gitdir, &pending_path, &pending)?;
    }

    Ok(report)
}

struct RefreshLedger<'a> {
    gitdir: &'a Path,
    sums_path: &'a Path,
    pending_path: &'a Path,
    sums: &'a mut LocalSums,
    pending: &'a mut PendingLocalRefreshes,
}

fn save_pending_refreshes(
    gitdir: &Path,
    pending_path: &Path,
    pending: &PendingLocalRefreshes,
) -> Result<(), GroveError> {
    if pending.files.is_empty() {
        let gitdir_root = SafeRoot::open(gitdir)?;
        gitdir_root.unlink_file_beneath(Path::new(PENDING_REFRESH_FILE))?;
        Ok(())
    } else {
        write_json_atomic(pending_path, pending, 0o600)
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_and_commit_refresh(
    target_root: &SafeRoot,
    rel: &Path,
    rel_key: &str,
    src_bytes: &[u8],
    src_norm_sha: &str,
    write_mode: u32,
    is_secret: bool,
    ledger: &mut RefreshLedger<'_>,
) -> Result<(), GroveError> {
    publish_and_commit_refresh_with(
        rel_key,
        src_norm_sha,
        ledger,
        || target_root.write_atomic_replace_reporting_sync(rel, src_bytes, write_mode, is_secret),
        |sums_path, sums| write_json_atomic(sums_path, sums, 0o600),
    )
}

fn publish_and_commit_refresh_with<FPublish, FCommit>(
    rel_key: &str,
    src_norm_sha: &str,
    ledger: &mut RefreshLedger<'_>,
    publish: FPublish,
    commit_ledger: FCommit,
) -> Result<(), GroveError>
where
    FPublish: FnOnce() -> Result<Option<std::io::Error>, GroveError>,
    FCommit: FnOnce(&Path, &LocalSums) -> Result<(), GroveError>,
{
    let sync_err = publish()?;
    if let Some(err) = sync_err {
        // Preserve the pending refresh record on disk so a retry reconciles whether
        // the old or new target version survived after a directory-sync failure.
        return Err(err.into());
    }

    let prev_entry = ledger.sums.files.insert(
        rel_key.to_string(),
        LocalSumEntry {
            normalized_sha256: src_norm_sha.to_string(),
            synthesized: false,
        },
    );
    if let Err(err) = commit_ledger(ledger.sums_path, ledger.sums) {
        match prev_entry {
            Some(old) => {
                ledger.sums.files.insert(rel_key.to_string(), old);
            }
            None => {
                ledger.sums.files.remove(rel_key);
            }
        }
        return Err(err);
    }

    ledger.pending.files.remove(rel_key);
    save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_existing_target(
    target_root: &SafeRoot,
    rel: &Path,
    rel_key: &str,
    src_bytes: &[u8],
    src_norm_sha: &str,
    write_mode: u32,
    is_secret: bool,
    ledger: &mut RefreshLedger<'_>,
    report: &mut EnvSyncReport,
) -> Result<(), GroveError> {
    let target_bytes = target_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
    let target_norm_sha = normalized_sha256_hex(rel, &target_bytes);
    let pending_entry = ledger.pending.files.get(rel_key).cloned();

    match ledger.sums.files.get(rel_key).cloned() {
        Some(existing) => {
            if let Some(pending) = pending_entry {
                let is_known = |sha: &str| {
                    sha == existing.normalized_sha256
                        || sha == pending.old_normalized_sha256
                        || sha == pending.target_normalized_sha256
                };
                if !is_known(&target_norm_sha) {
                    ledger.pending.files.remove(rel_key);
                    save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
                    report.kept_edited.push(rel.to_path_buf());
                    return Ok(());
                }

                // Re-verify target checksum immediately before reconciling / replacing (§4.3, §6.4).
                let recheck_bytes = target_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
                let recheck_norm_sha = normalized_sha256_hex(rel, &recheck_bytes);
                if !is_known(&recheck_norm_sha) {
                    ledger.pending.files.remove(rel_key);
                    save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
                    report.kept_edited.push(rel.to_path_buf());
                    return Ok(());
                }

                if recheck_norm_sha == src_norm_sha && existing.normalized_sha256 == src_norm_sha {
                    if recheck_bytes == src_bytes {
                        let sync_err = target_root.write_atomic_replace_reporting_sync(
                            rel, src_bytes, write_mode, is_secret,
                        )?;
                        if let Some(err) = sync_err {
                            return Err(err.into());
                        }
                    }
                    ledger.pending.files.remove(rel_key);
                    save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
                    report.unchanged.push(rel.to_path_buf());
                    return Ok(());
                }

                if pending.target_normalized_sha256 != src_norm_sha {
                    ledger.pending.files.insert(
                        rel_key.to_string(),
                        PendingRefreshEntry {
                            old_normalized_sha256: recheck_norm_sha,
                            target_normalized_sha256: src_norm_sha.to_string(),
                        },
                    );
                    save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
                }

                publish_and_commit_refresh(
                    target_root,
                    rel,
                    rel_key,
                    src_bytes,
                    src_norm_sha,
                    write_mode,
                    is_secret,
                    ledger,
                )?;
                report.refreshed.push(rel.to_path_buf());
                return Ok(());
            }

            if target_norm_sha != existing.normalized_sha256 {
                report.kept_edited.push(rel.to_path_buf());
                return Ok(());
            }
            if src_norm_sha == existing.normalized_sha256 {
                report.unchanged.push(rel.to_path_buf());
                return Ok(());
            }

            // Re-verify target checksum immediately before atomic replacement (§4.3, §6.4).
            let recheck_bytes = target_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
            if normalized_sha256_hex(rel, &recheck_bytes) != existing.normalized_sha256 {
                report.kept_edited.push(rel.to_path_buf());
                return Ok(());
            }

            // Persist a pending refresh record containing old and intended checksums before
            // publishing the replacement file so any post-publish ledger or dir-sync failure
            // reconciles cleanly on retry.
            ledger.pending.files.insert(
                rel_key.to_string(),
                PendingRefreshEntry {
                    old_normalized_sha256: existing.normalized_sha256,
                    target_normalized_sha256: src_norm_sha.to_string(),
                },
            );
            save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;

            publish_and_commit_refresh(
                target_root,
                rel,
                rel_key,
                src_bytes,
                src_norm_sha,
                write_mode,
                is_secret,
                ledger,
            )?;
            report.refreshed.push(rel.to_path_buf());
        }
        None => {
            if pending_entry.is_some() {
                ledger.pending.files.remove(rel_key);
                save_pending_refreshes(ledger.gitdir, ledger.pending_path, ledger.pending)?;
            }
            if target_norm_sha == src_norm_sha {
                // Adopt pre-existing copy matching `<env_source>` (e.g. Claude-copied `.worktreeinclude`).
                ledger.sums.files.insert(
                    rel_key.to_string(),
                    LocalSumEntry {
                        normalized_sha256: src_norm_sha.to_string(),
                        synthesized: false,
                    },
                );
                write_json_atomic(ledger.sums_path, ledger.sums, 0o600)?;
                report.adopted.push(rel.to_path_buf());
            } else {
                report.kept_edited.push(rel.to_path_buf());
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Denylist & Normalization Helpers
// ---------------------------------------------------------------------------

fn normalize_path_nfc_lower(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_start_matches("./").trim_start_matches('/');
    trimmed.nfc().collect::<String>().to_lowercase()
}

fn split_component_tokens(component: &str) -> impl Iterator<Item = &str> {
    component
        .split(['.', '_', '-'])
        .filter(|tok| !tok.is_empty())
}

fn is_sensitive_token(tok: &str) -> bool {
    if SENSITIVE_TOKENS.contains(&tok) {
        return true;
    }
    if let Some(rest) = tok.strip_prefix("prod") {
        if rest == "db"
            || rest == "local"
            || (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

fn find_matching_pattern<'a>(normalized_path: &str, patterns: &'a [String]) -> Option<&'a str> {
    for pat in patterns {
        let norm_pat = normalize_pattern_nfc_lower(pat);
        if norm_pat.is_empty() {
            continue;
        }
        if norm_pat == normalized_path {
            return Some(pat.as_str());
        }
        if let Some(prefix) = norm_pat.strip_suffix('/') {
            if normalized_path == prefix
                || normalized_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return Some(pat.as_str());
            }
        }
        if let Ok(glob) = GlobBuilder::new(&norm_pat).literal_separator(true).build() {
            if glob.compile_matcher().is_match(normalized_path) {
                return Some(pat.as_str());
            }
        }
    }
    None
}

fn normalize_pattern_nfc_lower(pat: &str) -> String {
    let trimmed = pat.trim().trim_start_matches("./").trim_start_matches('/');
    trimmed.nfc().collect::<String>().to_lowercase()
}

pub(crate) fn normalized_sha256_hex(rel: &Path, bytes: &[u8]) -> String {
    if is_dotenv_file(rel) {
        let normalized = normalize_env_bytes(bytes);
        digest_to_hex(Sha256::digest(&normalized))
    } else {
        digest_to_hex(Sha256::digest(bytes))
    }
}

// ---------------------------------------------------------------------------
// Candidate Discovery, Pruning & `.worktreeinclude`
// ---------------------------------------------------------------------------

pub(crate) fn is_sync_candidate(rel_path: &Path, worktreeinclude: Option<&Gitignore>) -> bool {
    if is_dotenv_file(rel_path) {
        return true;
    }
    if is_certificate_pem(rel_path) {
        return true;
    }
    if rel_path == Path::new(".claude/settings.local.json") {
        return true;
    }
    if let Some(matcher) = worktreeinclude {
        if matcher
            .matched_path_or_any_parents(rel_path, false)
            .is_ignore()
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_dotenv_file(rel_path: &Path) -> bool {
    rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().starts_with(".env"))
}

fn is_certificate_pem(rel_path: &Path) -> bool {
    let parent_is_certs = rel_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "certificates");
    let is_pem = rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".pem"));
    parent_is_certs && is_pem
}

pub(crate) fn is_secret_path(rel_path: &Path) -> bool {
    if is_dotenv_file(rel_path) {
        return true;
    }
    if rel_path == Path::new(".claude/settings.local.json") {
        return true;
    }
    rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".pem") || lower.ends_with(".key")
        })
}

fn collect_nested_worktree_rels(
    git: &GitRunner,
    env_source_canon: &Path,
) -> Result<HashSet<PathBuf>, GroveError> {
    let worktrees = list_worktrees(git, env_source_canon)?;
    let mut nested = HashSet::new();
    for wt in worktrees {
        if wt.is_bare || wt.is_prunable {
            continue;
        }
        let wt_canon = canonicalize_best_effort(&wt.path);
        if wt_canon != env_source_canon {
            if let Ok(rel) = wt_canon.strip_prefix(env_source_canon) {
                if !rel.as_os_str().is_empty() {
                    nested.insert(rel.to_path_buf());
                }
            }
        }
    }
    Ok(nested)
}

fn should_prune_entry(
    rel: &Path,
    is_dir: bool,
    nested_worktrees: &HashSet<PathBuf>,
    source_root: &SafeRoot,
) -> bool {
    if let Some(name) = rel.file_name() {
        if name == OsStr::new(".git") {
            return true;
        }
        if name.as_bytes().starts_with(b".grove-") {
            return true;
        }
        if is_dir {
            if let Some(name_str) = name.to_str() {
                if PRUNED_BUILD_DIRS.contains(&name_str) {
                    return true;
                }
            }
        }
    }

    if !is_dir {
        return false;
    }

    if PRUNED_NESTED_DIRS
        .iter()
        .any(|nested| rel.ends_with(nested))
    {
        return true;
    }

    if nested_worktrees.contains(rel) {
        return true;
    }

    // Prune any directory containing a `.git` file or directory.
    matches!(source_root.lstat(&rel.join(".git")), Ok(Some(_)))
}

fn load_worktreeinclude(
    git: &GitRunner,
    target_worktree: &Path,
    source_root: &SafeRoot,
    env_source_canon: &Path,
) -> Result<Option<Gitignore>, GroveError> {
    // Under FullTrust: read tracked `.worktreeinclude` from `HEAD:.worktreeinclude` first.
    let show_out = git.run_strs(
        GitMode::ReadOnly,
        target_worktree,
        &["show", "HEAD:.worktreeinclude"],
    )?;

    let raw_bytes = if show_out.status.success() {
        Some(show_out.stdout)
    } else {
        read_untracked_env_source_worktreeinclude(git, source_root, env_source_canon)?
    };

    raw_bytes
        .as_deref()
        .map(compile_worktreeinclude)
        .transpose()
}

/// Strictly read-only `.worktreeinclude` loader using explicit `--git-dir` so it works
/// on both live and quarantined worktrees without touching `.git` or `<worktree>`.
pub(crate) fn load_worktreeinclude_readonly(
    git: &GitRunner,
    gitdir: &Path,
    env_source_root: Option<&SafeRoot>,
    env_source_canon: Option<&Path>,
) -> Result<Option<Gitignore>, GroveError> {
    let show_out = git.run(
        GitMode::ReadOnly,
        gitdir,
        &[
            OsStr::new("--git-dir"),
            gitdir.as_os_str(),
            OsStr::new("show"),
            OsStr::new("HEAD:.worktreeinclude"),
        ],
    )?;

    let raw_bytes = if show_out.status.success() {
        Some(show_out.stdout)
    } else if let (Some(src_root), Some(src_canon)) = (env_source_root, env_source_canon) {
        read_untracked_env_source_worktreeinclude(git, src_root, src_canon)?
    } else {
        None
    };

    raw_bytes
        .as_deref()
        .map(compile_worktreeinclude)
        .transpose()
}

fn read_untracked_env_source_worktreeinclude(
    git: &GitRunner,
    source_root: &SafeRoot,
    env_source_canon: &Path,
) -> Result<Option<Vec<u8>>, GroveError> {
    // Fallback: untracked `.worktreeinclude` in `<env_source>` read via `SafeRoot`.
    let rel = Path::new(".worktreeinclude");
    match source_root.lstat(rel)? {
        Some(entry) if !entry.is_dir && !entry.is_symlink => {
            let tracked = batch_tracked_files(git, env_source_canon, &[rel.to_path_buf()])?;
            if tracked.contains(rel) {
                Ok(None)
            } else {
                Ok(Some(
                    source_root.read_capped(rel, MAX_WORKTREEINCLUDE_BYTES)?,
                ))
            }
        }
        _ => Ok(None),
    }
}

fn compile_worktreeinclude(bytes: &[u8]) -> Result<Gitignore, GroveError> {
    let content = String::from_utf8_lossy(bytes);
    let mut builder = GitignoreBuilder::new("");
    for line in content.lines() {
        let _ = builder.add_line(None, line);
    }
    builder.build().map_err(|err| {
        GroveError::Operational(format!(
            "failed to compile .worktreeinclude patterns: {err}"
        ))
    })
}

// ---------------------------------------------------------------------------
// External Source Symlink Resolution
// ---------------------------------------------------------------------------

enum SymlinkReadOutcome {
    Allowed {
        bytes: Vec<u8>,
        mode: u32,
        target_is_secret: bool,
    },
    Blocked(DenylistVerdict),
    Skipped,
}

fn read_allowed_external_symlink(
    source_root: &SafeRoot,
    env_source_canon: &Path,
    rel: &Path,
    env_cfg: &EnvConfig,
) -> Result<SymlinkReadOutcome, GroveError> {
    if env_cfg.allow_external_symlink_roots.is_empty() {
        return Ok(SymlinkReadOutcome::Skipped);
    }

    let link_target = source_root.read_symlink(rel)?;
    let abs_target = if link_target.is_absolute() {
        link_target
    } else {
        let parent = env_source_canon
            .join(rel)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| env_source_canon.to_path_buf());
        parent.join(link_target)
    };

    let Ok(canon_target) = fs::canonicalize(&abs_target) else {
        return Ok(SymlinkReadOutcome::Skipped);
    };

    for allowed_root in &env_cfg.allow_external_symlink_roots {
        let Ok(canon_root) = fs::canonicalize(allowed_root) else {
            continue;
        };
        if let Ok(rel_to_root) = canon_target.strip_prefix(&canon_root) {
            if rel_to_root.as_os_str().is_empty() {
                continue;
            }
            let target_verdict = check_denylist(rel_to_root, env_cfg);
            if target_verdict != DenylistVerdict::Allowed {
                return Ok(SymlinkReadOutcome::Blocked(target_verdict));
            }
            let allowed_safe = SafeRoot::open(&canon_root)?;
            let Some(meta) = allowed_safe.lstat(rel_to_root)? else {
                return Ok(SymlinkReadOutcome::Skipped);
            };
            if meta.is_dir || meta.is_symlink {
                return Ok(SymlinkReadOutcome::Skipped);
            }
            let bytes = allowed_safe.read_capped(rel_to_root, MAX_ENV_FILE_BYTES)?;
            return Ok(SymlinkReadOutcome::Allowed {
                bytes,
                mode: meta.mode,
                target_is_secret: is_secret_path(rel_to_root),
            });
        }
    }

    Ok(SymlinkReadOutcome::Skipped)
}

// ---------------------------------------------------------------------------
// Batched Git Ignore & Tracked Checks
// ---------------------------------------------------------------------------

fn batch_check_ignore(
    git: &GitRunner,
    repo_dir: &Path,
    paths: &[PathBuf],
) -> Result<HashSet<PathBuf>, GroveError> {
    if paths.is_empty() {
        return Ok(HashSet::new());
    }

    let mut stdin = Vec::new();
    for p in paths {
        stdin.extend_from_slice(p.as_os_str().as_bytes());
        stdin.push(0);
    }

    let out = git.run_with_stdin(
        GitMode::ReadOnly,
        repo_dir,
        &[
            OsStr::new("check-ignore"),
            OsStr::new("--stdin"),
            OsStr::new("-z"),
        ],
        &stdin,
    )?;

    match out.status.code() {
        Some(0) => Ok(parse_nul_paths(&out.stdout)),
        Some(1) => Ok(HashSet::new()),
        _ => Err(GroveError::Operational(format!(
            "git check-ignore failed in {} (status={}): {}",
            repo_dir.display(),
            out.status,
            out.stderr_lossy().trim()
        ))),
    }
}

fn batch_tracked_files(
    git: &GitRunner,
    repo_dir: &Path,
    paths: &[PathBuf],
) -> Result<HashSet<PathBuf>, GroveError> {
    let mut tracked = HashSet::new();
    for chunk in paths.chunks(LS_FILES_CHUNK_SIZE) {
        let mut args: Vec<&OsStr> = Vec::with_capacity(chunk.len() + 4);
        args.push(OsStr::new("--literal-pathspecs"));
        args.push(OsStr::new("ls-files"));
        args.push(OsStr::new("-z"));
        args.push(OsStr::new("--"));
        for p in chunk {
            args.push(p.as_os_str());
        }
        let out = git.run_checked(GitMode::ReadOnly, repo_dir, &args)?;
        tracked.extend(parse_nul_paths(&out.stdout));
    }
    Ok(tracked)
}

fn rel_path_key(rel: &Path) -> Result<String, GroveError> {
    rel.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| GroveError::SafetyRefusal("non-UTF-8 relative path in env sync".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn strip_managed_port_blocks_preserves_markers_inside_multiline_quotes() {
        let content = concat!(
            "# >>> grove managed ports >>>\n",
            "PORT=3001\n",
            "# <<< grove managed ports <<<\n\n",
            "DOC=\"before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_DOUBLE=1\n",
            "# <<< grove managed ports <<<\n",
            "after\"\n",
            "SINGLE='before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_SINGLE=1\n",
            "# <<< grove managed ports <<<\n",
            "after'\n",
            "BACKTICK=`before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_BACKTICK=1\n",
            "# <<< grove managed ports <<<\n",
            "after`\n",
        );

        let (lines, stripped_any) = strip_managed_port_blocks(content.as_bytes());
        assert!(stripped_any);
        let joined: Vec<u8> = lines.into_iter().flatten().copied().collect();
        let expected = concat!(
            "DOC=\"before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_DOUBLE=1\n",
            "# <<< grove managed ports <<<\n",
            "after\"\n",
            "SINGLE='before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_SINGLE=1\n",
            "# <<< grove managed ports <<<\n",
            "after'\n",
            "BACKTICK=`before\n",
            "# >>> grove managed ports >>>\n",
            "KEEP_BACKTICK=1\n",
            "# <<< grove managed ports <<<\n",
            "after`\n",
        );
        assert_eq!(String::from_utf8(joined).unwrap(), expected);
    }

    #[test]
    fn publish_and_commit_refresh_keeps_pending_record_on_ledger_and_dir_sync_failures() {
        let tmp = TempDir::new().expect("tempdir");
        let gitdir = tmp.path().join("gitdir");
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&gitdir).expect("mkdir gitdir");
        fs::create_dir_all(&wt).expect("mkdir wt");

        let rel = Path::new(".env.local");
        let rel_key = ".env.local";
        let v1 = b"API_KEY=v1\n";
        let v2 = b"API_KEY=v2\n";
        let v1_sha = normalized_sha256_hex(rel, v1);
        let v2_sha = normalized_sha256_hex(rel, v2);

        fs::write(wt.join(rel), v1).expect("write v1");
        let sums_path = gitdir.join("grove-local-sums.json");
        let pending_path = gitdir.join(PENDING_REFRESH_FILE);

        let mut sums = LocalSums::default();
        sums.files.insert(
            rel_key.to_string(),
            LocalSumEntry {
                normalized_sha256: v1_sha.clone(),
                synthesized: false,
            },
        );
        write_json_atomic(&sums_path, &sums, 0o600).expect("write v1 sums");

        let mut pending = PendingLocalRefreshes::default();
        pending.files.insert(
            rel_key.to_string(),
            PendingRefreshEntry {
                old_normalized_sha256: v1_sha.clone(),
                target_normalized_sha256: v2_sha.clone(),
            },
        );
        save_pending_refreshes(&gitdir, &pending_path, &pending).expect("write pending");

        let target_root = SafeRoot::open(&wt).expect("open wt");

        // 1. Simulate file published (v2) + ledger commit failure.
        {
            let mut ledger = RefreshLedger {
                gitdir: &gitdir,
                sums_path: &sums_path,
                pending_path: &pending_path,
                sums: &mut sums,
                pending: &mut pending,
            };
            let err = publish_and_commit_refresh_with(
                rel_key,
                &v2_sha,
                &mut ledger,
                || target_root.write_atomic_replace_reporting_sync(rel, v2, 0o600, true),
                |_, _| {
                    Err(GroveError::Operational(
                        "simulated ledger write failure".into(),
                    ))
                },
            )
            .expect_err("ledger failure must propagate");
            assert!(err.to_string().contains("simulated ledger write failure"));
        }

        // File is v2, ledger is still v1, and pending record remains on disk.
        assert_eq!(fs::read(wt.join(rel)).unwrap(), v2);
        let persisted_sums: LocalSums =
            read_json_optional(&sums_path).unwrap().expect("sums exist");
        assert_eq!(persisted_sums.files[rel_key].normalized_sha256, v1_sha);
        assert!(pending_path.exists());

        // Retry via handle_existing_target reconciles v2 without treating it as a user edit.
        let mut report = EnvSyncReport::default();
        {
            let mut ledger = RefreshLedger {
                gitdir: &gitdir,
                sums_path: &sums_path,
                pending_path: &pending_path,
                sums: &mut sums,
                pending: &mut pending,
            };
            handle_existing_target(
                &target_root,
                rel,
                rel_key,
                v2,
                &v2_sha,
                0o600,
                true,
                &mut ledger,
                &mut report,
            )
            .expect("retry after ledger failure");
        }
        assert_eq!(report.refreshed, vec![rel.to_path_buf()]);
        assert!(report.kept_edited.is_empty());
        assert!(!pending_path.exists());

        // 2. Simulate target-directory sync failure during v2 -> v3 refresh.
        let v3 = b"API_KEY=v3\n";
        let v3_sha = normalized_sha256_hex(rel, v3);
        pending.files.insert(
            rel_key.to_string(),
            PendingRefreshEntry {
                old_normalized_sha256: v2_sha.clone(),
                target_normalized_sha256: v3_sha.clone(),
            },
        );
        save_pending_refreshes(&gitdir, &pending_path, &pending).expect("write v2->v3 pending");

        {
            let mut ledger = RefreshLedger {
                gitdir: &gitdir,
                sums_path: &sums_path,
                pending_path: &pending_path,
                sums: &mut sums,
                pending: &mut pending,
            };
            let err = publish_and_commit_refresh_with(
                rel_key,
                &v3_sha,
                &mut ledger,
                || Ok(Some(std::io::Error::other("simulated dir fsync failure"))),
                |sums_path, sums| write_json_atomic(sums_path, sums, 0o600),
            )
            .expect_err("dir sync failure must propagate");
            assert!(err.to_string().contains("simulated dir fsync failure"));
        }
        assert!(pending_path.exists());
        assert_eq!(sums.files[rel_key].normalized_sha256, v2_sha);
    }
}
