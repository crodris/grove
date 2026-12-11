use crate::config::{
    read_json, read_json_optional, write_json_atomic, EnvConfig, GroveHome, LocalSumEntry,
    LocalSums, PortsConfig, QuarantineRecord, SlotEntry, SlotsState, VersionedState,
    STATE_SCHEMA_VERSION,
};
use crate::env_sync::{
    advance_dotenv_quote_state, check_denylist, normalize_env_bytes, parse_env_assignment,
    strip_managed_port_blocks, DenylistVerdict, PORT_BLOCK_END, PORT_BLOCK_START,
    SHADOWED_LINE_PREFIX,
};
use crate::exit::GroveError;
use crate::git::{GitMode, GitRunner};
use crate::locks::LockManager;
use crate::safe_fs::{validate_rel_path, SafeRoot, WriteOutcome};
use crate::{canonicalize_best_effort, sha256_hex, trim_line_endings};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use url::Url;

/// Complete WHATWG / Chromium Fetch restricted port list `>= 1024` (§6.5).
pub const RESTRICTED_PORTS: &[u16] = &[
    1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
    6679, 6697, 10080,
];

/// Minimum allocated positive slot for linked worktrees (`0` is reserved for primary checkouts).
pub const MIN_SLOT: u16 = 1;

/// Maximum allocated positive slot for linked worktrees (§6.5).
pub const MAX_SLOT: u16 = 999;

/// Minimum allowed non-privileged base and derived port (§6.5).
pub const MIN_PORT: u16 = 1024;

/// Maximum size of a `.env*` file read by [`patch_managed_env_file`] (16 MiB).
const MAX_ENV_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum serialized size of `<gitdir>/grove-port-patch-recovery.json` (16 MiB).
/// Matches both `read_optional_recovery_journal_bytes` and `config::read_json` so every
/// recovery journal written by Grove is guaranteed readable on retry.
const MAX_RECOVERY_JOURNAL_BYTES: u64 = MAX_ENV_FILE_BYTES;

/// Connect timeout used for loopback port probing (§6.5).
const LOOPBACK_PROBE_TIMEOUT: Duration = Duration::from_millis(50);

/// Allowed key tokens matching `^([A-Z0-9_]*_)?(TOKEN)(_[A-Z0-9_]+)?$` (§6.5).
const ALLOWED_KEY_TOKENS: &[&str] = &[
    "PORT", "URL", "HOST", "ORIGIN", "URI", "ADDR", "ENDPOINT", "SCHEMA", "DB", "DATABASE",
];

/// Reserved/sensitive key prefixes excluded from `[ports]` (§6.5).
const EXCLUDED_KEY_PREFIXES: &[&str] = &[
    "GROVE_",
    "GIT_",
    "NPM_CONFIG_",
    "PNPM_",
    "BUN_",
    "YARN_",
    "COREPACK_",
    "PIP_",
    "UV_",
    "DOCKER_",
    "AWS_ENDPOINT_URL",
    "LD_",
    "DYLD_",
];

/// Reserved/sensitive key suffixes excluded from `[ports]` (§6.5).
const EXCLUDED_KEY_SUFFIXES: &[&str] = &["_PROXY", "_CA_BUNDLE"];

/// Exact reserved/sensitive keys excluded from `[ports]` (§6.5).
const EXCLUDED_EXACT_KEYS: &[&str] = &["OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PROXY", "PATH"];

/// Allowed URL schemes for `[ports.files]` templates (§6.5).
const ALLOWED_URL_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "postgres",
    "postgresql",
    "redis",
];

/// Result of probing a single loopback port on `127.0.0.1` and `[::1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortProbeStatus {
    Available,
    InUse,
    UnavailableSandbox,
}

/// Detected external listener conflict on an assigned worktree port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConflict {
    pub var: String,
    pub port: u16,
}

/// External conflict probe outcome for `grove ports` and `grove run` (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictsReport {
    Checked(Vec<PortConflict>),
    UnavailableSandbox,
}

impl ConflictsReport {
    /// Serializes conflicts for `grove ports --json`: either an array of conflicts
    /// or the literal `"unavailable (sandbox)"` string specified by §6.5.
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::Checked(list) => serde_json::to_value(list).unwrap_or(serde_json::Value::Null),
            Self::UnavailableSandbox => serde_json::Value::String("unavailable (sandbox)".into()),
        }
    }
}

/// Request parameters for slot allocation or reallocation.
#[derive(Debug, Clone)]
pub struct SlotRequest {
    pub repo_id: String,
    pub gitdir: PathBuf,
    pub worktree_path: PathBuf,
    pub ports_config: PortsConfig,
    /// `true` for main checkout, `env_source`, or bare primary checkout (pinned to slot `0`).
    pub is_primary: bool,
    pub lock_deadline: Option<Instant>,
}

/// Concrete port slot assignment and rendered `[ports.files]` mappings for a worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotAssignment {
    pub repo_id: String,
    pub gitdir: PathBuf,
    pub worktree_path: PathBuf,
    pub slot: u16,
    /// Slot-derived numeric port variables (`[ports.vars]`).
    pub vars: BTreeMap<String, u16>,
    /// Sorted unique slot-derived ports claimed in `slots.json`.
    pub ports: Vec<u16>,
    /// Live ports retained from a prior slot during `--reallocate`.
    pub previous_ports: Vec<u16>,
    /// Rendered `[ports.files]` templates keyed by normalized repo-relative file path.
    pub rendered_files: BTreeMap<String, BTreeMap<String, String>>,
}

impl SlotAssignment {
    /// Returns `[ports.vars]` with stringified numeric values.
    pub fn vars_as_strings(&self) -> BTreeMap<String, String> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect()
    }

    /// Resolves the managed environment variables to inject for `grove run` (§6.2):
    /// starts with `[ports.vars]` and overlays either the explicit `--env-file` entry
    /// or matching `[ports.files]` entries along `caller_rel_dir` (leaving subdir-scoped
    /// entries untouched when running from repo root without `--env-file`).
    pub fn resolve_run_vars(
        &self,
        env_file: Option<&Path>,
        caller_rel_dir: &Path,
    ) -> Result<BTreeMap<String, String>, GroveError> {
        let mut injected = self.vars_as_strings();

        if let Some(rel) = env_file {
            let norm_key = normalize_rel_key(rel)?;
            if let Some(file_vars) = self.rendered_files.get(&norm_key) {
                for (k, v) in file_vars {
                    injected.insert(k.clone(), v.clone());
                }
            } else if self.rendered_files.is_empty() && norm_key == ".env.local" {
                // Zero-config default `.env.local` carries `[ports.vars]` directly.
            } else {
                return Err(GroveError::Usage(format!(
                    "env file '{}' is not configured under [ports.files]",
                    rel.display()
                )));
            }
            return Ok(injected);
        }

        let caller_comps = normalize_dir_components(caller_rel_dir);
        let mut matched: Vec<(usize, &str, &BTreeMap<String, String>)> = Vec::new();

        for (file_rel, file_vars) in &self.rendered_files {
            let parent_comps = parent_dir_components(Path::new(file_rel));
            if is_dir_prefix(&parent_comps, &caller_comps) {
                matched.push((parent_comps.len(), file_rel.as_str(), file_vars));
            }
        }

        // Shallowest (root) applies first; deepest (closest to caller subdir) wins.
        matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        for (_, _, file_vars) in matched {
            for (k, v) in file_vars {
                injected.insert(k.clone(), v.clone());
            }
        }

        Ok(injected)
    }

    /// Builds the variable map passed to [`format_shell_exports`] for `grove ports --shell`
    /// and `CLAUDE_ENV_FILE`, including `GROVE_SLOT` plus `[ports.vars]` and matching files.
    pub fn shell_export_vars(&self, caller_rel_dir: &Path) -> BTreeMap<String, String> {
        let mut out = self
            .resolve_run_vars(None, caller_rel_dir)
            .unwrap_or_else(|_| self.vars_as_strings());
        out.insert("GROVE_SLOT".to_string(), self.slot.to_string());
        out
    }
}

/// Result of patching a managed `.env*` file via [`patch_managed_env_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchOutcome {
    pub path: PathBuf,
    pub created_new: bool,
    pub changed: bool,
    pub normalized_sha256: String,
    pub shadowed_keys: Vec<String>,
    pub unshadowed_keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// Validation (§6.5)
// ---------------------------------------------------------------------------

/// Validates an environment variable key against §6.5's port/endpoint allowlist
/// and reserved/proxy/registry exclusion list.
pub fn validate_port_env_key(key: &str) -> Result<(), GroveError> {
    if key.is_empty()
        || key.as_bytes()[0].is_ascii_digit()
        || !key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid [ports] environment variable key '{key}': must match uppercase POSIX identifier"
        )));
    }

    if EXCLUDED_EXACT_KEYS.contains(&key)
        || EXCLUDED_KEY_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
        || EXCLUDED_KEY_SUFFIXES
            .iter()
            .any(|suffix| key.ends_with(suffix))
    {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed reserved/sensitive [ports] environment variable key '{key}'"
        )));
    }

    if key == "PGPORT" || matches_allowed_port_key_pattern(key) {
        return Ok(());
    }

    Err(GroveError::SafetyRefusal(format!(
        "disallowed [ports] environment variable key '{key}': not in port/endpoint allowlist"
    )))
}

fn matches_allowed_port_key_pattern(key: &str) -> bool {
    // Exact equivalent of:
    // ^([A-Z0-9_]*_)?(PORT|URL|HOST|ORIGIN|URI|ADDR|ENDPOINT|SCHEMA|DB|DATABASE)(_[A-Z0-9_]+)?$
    for &tok in ALLOWED_KEY_TOKENS {
        let mut search_from = 0;
        while let Some(rel_pos) = key[search_from..].find(tok) {
            let pos = search_from + rel_pos;
            let prefix = &key[..pos];
            let suffix = &key[pos + tok.len()..];
            let prefix_ok = prefix.is_empty() || prefix.ends_with('_');
            let suffix_ok = suffix.is_empty() || (suffix.starts_with('_') && suffix.len() > 1);
            if prefix_ok && suffix_ok {
                return true;
            }
            search_from = pos + 1;
        }
    }
    false
}

/// Validates a complete [`PortsConfig`] according to §6.5:
/// - `base_stride >= 1`
/// - Every `[ports.vars]` key passes the allowlist/exclusion check, base port is in
///   `1024..=65535`, and slot-1 derived port is within `1024..=65535`
/// - Every `[ports.files]` path is a valid safe relative file path
/// - Every `[ports.files]` key passes the allowlist/exclusion check
/// - Every `[ports.files]` value contains at least one `{{VAR}}` placeholder referencing
///   `[ports.vars]` or `GROVE_SLOT`, and its rendered value matches the strict integer,
///   RFC-3986 loopback URL, loopback `host:port`, or safe identifier grammar with zero
///   whitespace, control characters, quotes, or shell metacharacters.
pub fn validate_ports_config(cfg: &PortsConfig) -> Result<(), GroveError> {
    if cfg.base_stride < 1 {
        return Err(GroveError::SafetyRefusal(
            "[ports] base_stride must be >= 1".into(),
        ));
    }

    let mut sample_vars = BTreeMap::new();
    sample_vars.insert("GROVE_SLOT".to_string(), "1".to_string());

    for (key, &base) in &cfg.vars {
        validate_port_env_key(key)?;
        if base < MIN_PORT {
            return Err(GroveError::SafetyRefusal(format!(
                "[ports.vars] `{key}` base port {base} must be in {MIN_PORT}..={}",
                u16::MAX
            )));
        }
        let derived = u32::from(base) + u32::from(cfg.base_stride);
        if derived < u32::from(MIN_PORT) || derived > u32::from(u16::MAX) {
            return Err(GroveError::SafetyRefusal(format!(
                "[ports.vars] `{key}` derived port {derived} (base={base}, stride={}) exceeds {MIN_PORT}..={}",
                cfg.base_stride,
                u16::MAX
            )));
        }
        sample_vars.insert(key.clone(), derived.to_string());
    }

    for (rel_str, entries) in &cfg.files {
        validate_ports_file_path(Path::new(rel_str), None)?;

        for (key, template) in entries {
            validate_port_env_key(key)?;
            let rendered = render_file_template(template, &sample_vars, &cfg.vars)?;
            validate_rendered_port_value(key, &rendered)?;
        }
    }

    Ok(())
}

/// Validates every `[ports.files]` target path against the repository's full [`EnvConfig`]
/// denylist (including user-local `allow` and `deny_extra`) in addition to the immutable
/// `.env*` / `.git` / path-traversal checks.
pub fn validate_ports_files_against_env_config(
    cfg: &PortsConfig,
    env_cfg: &EnvConfig,
) -> Result<(), GroveError> {
    for rel_str in cfg.files.keys() {
        validate_ports_file_path(Path::new(rel_str), Some(env_cfg))?;
    }
    Ok(())
}

fn validate_ports_file_path(rel: &Path, env_cfg: Option<&EnvConfig>) -> Result<(), GroveError> {
    let comps = validate_rel_path(rel)?;
    if comps.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid [ports.files] target path '{}': must name a file",
            rel.display()
        )));
    }

    if comps
        .iter()
        .any(|c| c.to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed [ports.files] target path '{}': must not reference .git metadata",
            rel.display()
        )));
    }

    let is_dotenv = comps
        .last()
        .and_then(|c| c.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().starts_with(".env"));
    if !is_dotenv {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed [ports.files] target path '{}': target basename must start with '.env'",
            rel.display()
        )));
    }

    let norm_rel: PathBuf = comps.iter().collect();
    match env_cfg {
        Some(cfg) => match check_denylist(&norm_rel, cfg) {
            DenylistVerdict::Allowed => Ok(()),
            DenylistVerdict::BlockedImmutable(reason)
            | DenylistVerdict::BlockedOverridable(reason) => {
                Err(GroveError::SafetyRefusal(format!(
                    "disallowed [ports.files] target path '{}': {reason}",
                    rel.display()
                )))
            }
        },
        None => match check_denylist(&norm_rel, &EnvConfig::default()) {
            DenylistVerdict::BlockedImmutable(reason) => Err(GroveError::SafetyRefusal(format!(
                "disallowed [ports.files] target path '{}': {reason}",
                rel.display()
            ))),
            DenylistVerdict::Allowed | DenylistVerdict::BlockedOverridable(_) => Ok(()),
        },
    }
}

/// Validates an explicit `--env-file` selection against `ports_config` before any slot
/// allocation or reallocation mutates on-disk state (§6.2).
pub fn validate_run_env_file_selection(
    ports_config: &PortsConfig,
    env_file: Option<&Path>,
    _caller_rel_dir: &Path,
) -> Result<(), GroveError> {
    let Some(rel) = env_file else {
        return Ok(());
    };
    let norm_key = normalize_rel_key(rel)?;
    if ports_config.files.is_empty() {
        if norm_key == ".env.local" {
            return Ok(());
        }
    } else {
        for configured_rel in ports_config.files.keys() {
            if normalize_rel_key(Path::new(configured_rel))? == norm_key {
                return Ok(());
            }
        }
    }
    Err(GroveError::Usage(format!(
        "env file '{}' is not configured under [ports.files]",
        rel.display()
    )))
}

fn render_file_template(
    template: &str,
    values: &BTreeMap<String, String>,
    allowed_vars: &BTreeMap<String, u16>,
) -> Result<String, GroveError> {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0;
    let mut placeholders = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{") {
            let rest = &template[i + 2..];
            let Some(rel_close) = rest.find("}}") else {
                return Err(GroveError::SafetyRefusal(format!(
                    "unclosed '{{{{' placeholder in [ports.files] template '{template}'"
                )));
            };
            let var_name = &rest[..rel_close];
            if var_name.is_empty()
                || !var_name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(GroveError::SafetyRefusal(format!(
                    "invalid placeholder '{{{{{var_name}}}}}' in [ports.files] template '{template}'"
                )));
            }
            if var_name != "GROVE_SLOT" && !allowed_vars.contains_key(var_name) {
                return Err(GroveError::SafetyRefusal(format!(
                    "placeholder '{{{{{var_name}}}}}' does not reference a configured [ports.vars] key or GROVE_SLOT"
                )));
            }
            let val = values.get(var_name).ok_or_else(|| {
                GroveError::Operational(format!(
                    "missing value for placeholder '{{{{{var_name}}}}}'"
                ))
            })?;
            out.push_str(val);
            placeholders += 1;
            i += 2 + rel_close + 2;
        } else if bytes[i] == b'{' || bytes[i] == b'}' {
            return Err(GroveError::SafetyRefusal(format!(
                "stray brace / shell metacharacter in [ports.files] template '{template}'"
            )));
        } else {
            let ch = template[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    if placeholders == 0 {
        return Err(GroveError::SafetyRefusal(format!(
            "[ports.files] template '{template}' must contain at least one {{{{VAR}}}} placeholder"
        )));
    }

    Ok(out)
}

fn validate_rendered_port_value(key: &str, value: &str) -> Result<(), GroveError> {
    if value.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "rendered [ports.files] value for '{key}' must not be empty"
        )));
    }

    if contains_disallowed_shell_chars(value) {
        return Err(GroveError::SafetyRefusal(format!(
            "rendered [ports.files] value for '{key}' contains whitespace, control characters, quotes, or shell metacharacters"
        )));
    }

    // Grammar (1): integer `^\d+$`
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }

    // Grammar (2): strict RFC-3986 loopback URL
    if value.contains("://") {
        return validate_loopback_url(key, value);
    }

    // Grammar (3): loopback `host:port`
    if is_loopback_host_port(value) {
        return Ok(());
    }

    // Grammar (4): safe identifier `^[A-Za-z0-9_-]+$`
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Ok(());
    }

    Err(GroveError::SafetyRefusal(format!(
        "rendered [ports.files] value '{value}' for '{key}' does not match allowed integer, loopback URL, loopback host:port, or safe identifier grammar"
    )))
}

fn contains_disallowed_shell_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '$'
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '\\'
                    | '*'
                    | '?'
                    | '!'
                    | '~'
                    | '#'
            )
    })
}

fn validate_loopback_url(key: &str, value: &str) -> Result<(), GroveError> {
    let parsed = Url::parse(value).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "invalid RFC-3986 URL '{value}' for [ports.files] key '{key}': {err}"
        ))
    })?;

    if parsed.cannot_be_a_base() {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid authority URL '{value}' for [ports.files] key '{key}'"
        )));
    }

    let scheme = parsed.scheme();
    if !ALLOWED_URL_SCHEMES.contains(&scheme) {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed URL scheme '{scheme}' in [ports.files] key '{key}'"
        )));
    }

    // Inspect raw authority directly to prevent IP-encoding normalization tricks (e.g. 2130706433)
    // and ensure empty `@` userinfo is caught for http/ws schemes.
    let scheme_sep = value
        .find("://")
        .ok_or_else(|| GroveError::SafetyRefusal(format!("missing '://' in URL '{value}'")))?;
    let after_scheme = &value[scheme_sep + 3..];
    let authority = after_scheme
        .split_once('/')
        .map(|(auth, _)| auth)
        .unwrap_or(after_scheme);
    if authority.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "empty URL authority in [ports.files] key '{key}'"
        )));
    }

    let allow_userinfo = matches!(scheme, "postgres" | "postgresql" | "redis");
    let raw_host_port = if let Some((userinfo, host_port)) = authority.split_once('@') {
        if !allow_userinfo {
            return Err(GroveError::SafetyRefusal(format!(
                "userinfo is disallowed for {scheme}:// URL in [ports.files] key '{key}'"
            )));
        }
        if host_port.contains('@') {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid repeated '@' in URL authority for [ports.files] key '{key}'"
            )));
        }
        if userinfo.is_empty()
            || !userinfo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(GroveError::SafetyRefusal(format!(
                "invalid userinfo in {scheme}:// URL for [ports.files] key '{key}'"
            )));
        }
        host_port
    } else {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(GroveError::SafetyRefusal(format!(
                "unexpected userinfo in URL for [ports.files] key '{key}'"
            )));
        }
        authority
    };

    let (raw_host, raw_port) = split_raw_host_port(raw_host_port).ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "invalid host[:port] '{raw_host_port}' in URL for [ports.files] key '{key}'"
        ))
    })?;

    if let Some(port_str) = raw_port {
        parse_valid_nonzero_port(port_str).ok_or_else(|| {
            GroveError::SafetyRefusal(format!(
                "invalid port '{port_str}' in URL for [ports.files] key '{key}'"
            ))
        })?;
    }

    if !is_loopback_host(raw_host) {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed non-loopback URL host '{raw_host}' in [ports.files] key '{key}'"
        )));
    }

    let Some(parsed_host) = parsed.host_str() else {
        return Err(GroveError::SafetyRefusal(format!(
            "missing URL host in [ports.files] key '{key}'"
        )));
    };
    if !is_loopback_host(parsed_host) {
        return Err(GroveError::SafetyRefusal(format!(
            "disallowed non-loopback parsed URL host '{parsed_host}' in [ports.files] key '{key}'"
        )));
    }

    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]"
    )
}

fn is_loopback_host_port(value: &str) -> bool {
    let Some((host, Some(port_str))) = split_raw_host_port(value) else {
        return false;
    };
    is_loopback_host(host) && parse_valid_nonzero_port(port_str).is_some()
}

fn split_raw_host_port(host_port: &str) -> Option<(&str, Option<&str>)> {
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        let host = &host_port[..=close];
        let rest = &host_port[close + 1..];
        if rest.is_empty() {
            Some((host, None))
        } else if let Some(port_str) = rest.strip_prefix(':') {
            Some((host, Some(port_str)))
        } else {
            None
        }
    } else if let Some((host, port_str)) = host_port.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        Some((host, Some(port_str)))
    } else {
        Some((host_port, None))
    }
}

fn parse_valid_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port >= 1).then_some(port)
}

// ---------------------------------------------------------------------------
// Loopback-Only Port Probing & Sandbox Degradation (§6.5)
// ---------------------------------------------------------------------------

/// Probes `port` strictly on loopback interfaces (`127.0.0.1` and `[::1]`) using
/// `50ms` `TcpStream::connect_timeout` and `socket2::Socket` with `SO_REUSEADDR=false`.
///
/// Gracefully skips IPv6 when unavailable (`EADDRNOTAVAIL` / `EAFNOSUPPORT`) and
/// degrades to [`PortProbeStatus::UnavailableSandbox`] on sandbox `EPERM`/`EACCES`.
pub fn probe_loopback_port(port: u16) -> PortProbeStatus {
    let mut saw_sandbox_eperm = false;

    // 1. IPv4 loopback (`127.0.0.1`)
    let v4_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    match TcpStream::connect_timeout(&SocketAddr::V4(v4_addr), LOOPBACK_PROBE_TIMEOUT) {
        Ok(_stream) => return PortProbeStatus::InUse,
        Err(err) if is_sandbox_eperm(&err) => {
            saw_sandbox_eperm = true;
        }
        Err(_) => {}
    }

    match probe_bind(SocketAddr::V4(v4_addr)) {
        PortProbeStatus::InUse => return PortProbeStatus::InUse,
        PortProbeStatus::UnavailableSandbox => saw_sandbox_eperm = true,
        PortProbeStatus::Available => {}
    }

    // 2. IPv6 loopback (`[::1]`) — gracefully skipped if IPv6 is disabled on host
    let v6_addr = SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
    match TcpStream::connect_timeout(&SocketAddr::V6(v6_addr), LOOPBACK_PROBE_TIMEOUT) {
        Ok(_stream) => return PortProbeStatus::InUse,
        Err(err) if is_ipv6_unsupported(&err) => {
            return if saw_sandbox_eperm {
                PortProbeStatus::UnavailableSandbox
            } else {
                PortProbeStatus::Available
            };
        }
        Err(err) if is_sandbox_eperm(&err) => {
            saw_sandbox_eperm = true;
        }
        Err(_) => {}
    }

    match probe_bind(SocketAddr::V6(v6_addr)) {
        PortProbeStatus::InUse => return PortProbeStatus::InUse,
        PortProbeStatus::UnavailableSandbox => saw_sandbox_eperm = true,
        PortProbeStatus::Available => {}
    }

    if saw_sandbox_eperm {
        PortProbeStatus::UnavailableSandbox
    } else {
        PortProbeStatus::Available
    }
}

fn probe_bind(addr: SocketAddr) -> PortProbeStatus {
    let is_v6 = addr.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(err) if is_v6 && is_ipv6_unsupported(&err) => return PortProbeStatus::Available,
        Err(_) => return PortProbeStatus::UnavailableSandbox,
    };
    let _ = socket.set_reuse_address(false);
    if is_v6 {
        let _ = socket.set_only_v6(true);
    }
    match socket.bind(&SockAddr::from(addr)) {
        Ok(()) => PortProbeStatus::Available,
        Err(err) if is_v6 && is_ipv6_unsupported(&err) => PortProbeStatus::Available,
        Err(err) if is_addr_in_use(&err) => PortProbeStatus::InUse,
        Err(_) => PortProbeStatus::UnavailableSandbox,
    }
}

fn is_addr_in_use(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AddrInUse || err.raw_os_error() == Some(libc::EADDRINUSE)
}

fn is_sandbox_eperm(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES))
}

fn is_ipv6_unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENETUNREACH)
    )
}

/// Checks whether any port in `assignment` has an external listener conflict,
/// filtering out processes whose `cwd` resides inside `assignment.worktree_path`
/// and degrading cleanly to [`ConflictsReport::UnavailableSandbox`] on `EPERM` (§6.5).
pub fn check_external_conflicts(assignment: &SlotAssignment) -> ConflictsReport {
    let mut conflicts = Vec::new();
    let wt_canon = canonicalize_best_effort(&assignment.worktree_path);

    for (var, &port) in &assignment.vars {
        match probe_loopback_port(port) {
            PortProbeStatus::Available => {}
            PortProbeStatus::UnavailableSandbox => return ConflictsReport::UnavailableSandbox,
            PortProbeStatus::InUse => match is_port_listener_in_worktree(port, &wt_canon) {
                ListenerOwnership::OwnedByWorktree => {}
                ListenerOwnership::External => {
                    conflicts.push(PortConflict {
                        var: var.clone(),
                        port,
                    });
                }
                ListenerOwnership::UnavailableSandbox => {
                    return ConflictsReport::UnavailableSandbox;
                }
            },
        }
    }

    ConflictsReport::Checked(conflicts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerOwnership {
    OwnedByWorktree,
    External,
    UnavailableSandbox,
}

#[cfg(target_os = "linux")]
fn is_port_listener_in_worktree(port: u16, wt_canon: &Path) -> ListenerOwnership {
    let inodes = match linux_listening_socket_inodes(port) {
        Ok(set) => set,
        Err(err) if is_sandbox_eperm(&err) => return ListenerOwnership::UnavailableSandbox,
        Err(_) => return ListenerOwnership::External,
    };
    if inodes.is_empty() {
        return ListenerOwnership::External;
    }

    let my_uid = unsafe { libc::geteuid() };
    let proc_entries = match fs::read_dir("/proc") {
        Ok(rd) => rd,
        Err(err) if is_sandbox_eperm(&err) => return ListenerOwnership::UnavailableSandbox,
        Err(_) => return ListenerOwnership::External,
    };

    let self_fd_readable = fs::read_dir("/proc/self/fd").is_ok();
    let mut saw_fd_eperm = false;
    let mut any_fd_readable = false;
    let mut found_listener_pid = false;
    let mut all_in_worktree = true;

    for entry in proc_entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid_dir = entry.path();
        let Ok(meta) = fs::metadata(&pid_dir) else {
            continue;
        };
        if meta.uid() != my_uid {
            continue;
        }

        let fd_dir = pid_dir.join("fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(rd) => {
                any_fd_readable = true;
                rd
            }
            Err(err) if is_sandbox_eperm(&err) => {
                saw_fd_eperm = true;
                continue;
            }
            Err(_) => continue,
        };

        let mut pid_matches = false;
        for fd_entry in fds.flatten() {
            if let Ok(target) = fs::read_link(fd_entry.path()) {
                if let Some(s) = target.to_str() {
                    if let Some(ino_str) =
                        s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
                    {
                        if let Ok(ino) = ino_str.parse::<u64>() {
                            if inodes.contains(&ino) {
                                pid_matches = true;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if pid_matches {
            found_listener_pid = true;
            match fs::read_link(pid_dir.join("cwd")) {
                Ok(cwd) => {
                    let cwd_canon = canonicalize_best_effort(&cwd);
                    if !cwd_canon.starts_with(wt_canon) {
                        all_in_worktree = false;
                    }
                }
                Err(err) if is_sandbox_eperm(&err) => {
                    return ListenerOwnership::UnavailableSandbox;
                }
                Err(_) => all_in_worktree = false,
            }
        }
    }

    if found_listener_pid {
        if all_in_worktree {
            ListenerOwnership::OwnedByWorktree
        } else {
            ListenerOwnership::External
        }
    } else if saw_fd_eperm && (!self_fd_readable || !any_fd_readable) {
        ListenerOwnership::UnavailableSandbox
    } else {
        ListenerOwnership::External
    }
}

#[cfg(target_os = "linux")]
fn linux_listening_socket_inodes(port: u16) -> io::Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let content = match fs::read_to_string(proc_file) {
            Ok(c) => c,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // State "0A" == TCP_LISTEN
            if cols[3] != "0A" {
                continue;
            }
            let Some((_, hex_port)) = cols[1].split_once(':') else {
                continue;
            };
            if u16::from_str_radix(hex_port, 16).ok() == Some(port) {
                if let Ok(ino) = cols[9].parse::<u64>() {
                    inodes.insert(ino);
                }
            }
        }
    }
    Ok(inodes)
}

#[cfg(not(target_os = "linux"))]
fn is_port_listener_in_worktree(port: u16, wt_canon: &Path) -> ListenerOwnership {
    use std::process::Command;

    // Best-effort macOS/BSD check scoped strictly to processes already found listening on `port`.
    let pids_out = match Command::new("/usr/sbin/lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fp"])
        .output()
    {
        Ok(o) => o,
        Err(err) if is_sandbox_eperm(&err) => return ListenerOwnership::UnavailableSandbox,
        Err(_) => return ListenerOwnership::External,
    };

    if !pids_out.status.success() {
        let stderr = String::from_utf8_lossy(&pids_out.stderr);
        if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
            return ListenerOwnership::UnavailableSandbox;
        }
    }

    let pids: Vec<u32> = String::from_utf8_lossy(&pids_out.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix('p')?.parse::<u32>().ok())
        .collect();
    if pids.is_empty() {
        return ListenerOwnership::External;
    }

    for pid in pids {
        let cwd_out = match Command::new("/usr/sbin/lsof")
            .args(["-a", "-p", &pid.to_string(), "-d", "cwd", "-Fn"])
            .output()
        {
            Ok(o) => o,
            Err(err) if is_sandbox_eperm(&err) => return ListenerOwnership::UnavailableSandbox,
            Err(_) => return ListenerOwnership::External,
        };
        if !cwd_out.status.success() {
            let stderr = String::from_utf8_lossy(&cwd_out.stderr);
            if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
                return ListenerOwnership::UnavailableSandbox;
            }
        }
        let cwd = String::from_utf8_lossy(&cwd_out.stdout)
            .lines()
            .find_map(|line| line.strip_prefix('n'))
            .map(PathBuf::from);
        match cwd {
            Some(p) if canonicalize_best_effort(&p).starts_with(wt_canon) => {}
            _ => return ListenerOwnership::External,
        }
    }

    ListenerOwnership::OwnedByWorktree
}

// ---------------------------------------------------------------------------
// Slot Allocator & Reallocator (§6.5)
// ---------------------------------------------------------------------------

/// Result of a read-only slot lookup, indicating whether the persisted `slots.json`
/// entry still matches the currently computed `[ports.vars]` / derived `ports`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadonlySlotLookup {
    pub assignment: SlotAssignment,
    pub stored_vars_match: bool,
}

/// Detailed outcome of a read-only slot lookup distinguishing a missing saved slot
/// from a saved slot that is no longer valid under the current `[ports]` configuration.
#[derive(Debug)]
pub enum ExistingSlotLookup {
    Valid(ReadonlySlotLookup),
    InvalidSavedSlot(GroveError),
    Missing,
}

/// Reads an existing slot assignment strictly read-only (zero writes, zero lockfile creation),
/// distinguishing a missing entry from a saved slot that fails rendering/validation under
/// `req.ports_config`.
pub fn lookup_existing_slot_status(
    home: &GroveHome,
    req: &SlotRequest,
) -> Result<ExistingSlotLookup, GroveError> {
    validate_ports_config(&req.ports_config)?;
    let canon_gitdir = canonicalize_best_effort(&req.gitdir);
    let canon_wt = canonicalize_best_effort(&req.worktree_path);

    if req.is_primary {
        return Ok(ExistingSlotLookup::Valid(ReadonlySlotLookup {
            assignment: build_primary_assignment(
                &req.repo_id,
                &canon_gitdir,
                &canon_wt,
                &req.ports_config,
            )?,
            stored_vars_match: true,
        }));
    }

    let gitdir_key = path_to_utf8_key(&canon_gitdir)?;
    let slots = read_json_optional::<SlotsState>(&home.slots_path())?.unwrap_or_default();
    let Some(entry) = slots.entries.get(&gitdir_key) else {
        return Ok(ExistingSlotLookup::Missing);
    };

    if !(MIN_SLOT..=MAX_SLOT).contains(&entry.slot) {
        return Ok(ExistingSlotLookup::InvalidSavedSlot(
            GroveError::Operational(format!(
                "saved slot {} is out of valid range {MIN_SLOT}..={MAX_SLOT} for repository '{}'",
                entry.slot, req.repo_id
            )),
        ));
    }

    let assignment = match build_assignment_for_slot(
        &req.repo_id,
        &canon_gitdir,
        &canon_wt,
        entry.slot,
        &req.ports_config,
        entry.previous_ports.clone(),
    ) {
        Ok(assignment) => assignment,
        Err(err) => return Ok(ExistingSlotLookup::InvalidSavedSlot(err)),
    };
    let stored_vars_match = entry.vars == assignment.vars && entry.ports == assignment.ports;
    Ok(ExistingSlotLookup::Valid(ReadonlySlotLookup {
        assignment,
        stored_vars_match,
    }))
}

/// Reads an existing slot assignment strictly read-only (zero writes, zero lockfile creation),
/// also reporting whether the stored `slots.json` `vars`/`ports` match `req.ports_config`.
pub fn lookup_existing_slot_readonly(
    home: &GroveHome,
    req: &SlotRequest,
) -> Result<Option<ReadonlySlotLookup>, GroveError> {
    match lookup_existing_slot_status(home, req)? {
        ExistingSlotLookup::Valid(found) => Ok(Some(found)),
        ExistingSlotLookup::InvalidSavedSlot(err) => Err(err),
        ExistingSlotLookup::Missing => Ok(None),
    }
}

/// Reads an existing slot assignment strictly read-only (zero writes, zero lockfile creation).
///
/// Primary checkouts always resolve to slot `0` with base ports without consulting `slots.json`.
/// Linked worktrees return `Ok(Some(assignment))` if already recorded in `$GROVE_HOME/slots.json`,
/// or `Ok(None)` if no slot has been assigned yet.
pub fn get_existing_slot_readonly(
    home: &GroveHome,
    req: &SlotRequest,
) -> Result<Option<SlotAssignment>, GroveError> {
    Ok(lookup_existing_slot_readonly(home, req)?.map(|found| found.assignment))
}

/// Allocates a deterministic positive slot (`1..=999`) for a linked worktree (or returns
/// its existing valid slot; primary checkouts receive reserved slot `0`).
///
/// Records ONLY slot-derived ports in `$GROVE_HOME/slots.json`'s `ports` set, skipping
/// `RESTRICTED_PORTS`, active `ports` + `previous_ports`, slot-0 base ports, and
/// loopback-only probes while skipping probes on ports already owned by the same `<gitdir>`.
///
/// Callers mutating a linked worktree's slot should hold Rank 2 `worktree.lock` before
/// invoking this function (which acquires Rank 6 `slots.lock`) so slot allocation stays
/// synchronized with concurrent dotenv updates.
pub fn allocate_or_get_slot(
    home: &GroveHome,
    locks: &LockManager,
    req: &SlotRequest,
) -> Result<SlotAssignment, GroveError> {
    allocate_or_get_slot_with_probe(home, locks, req, probe_loopback_port)
}

fn allocate_or_get_slot_with_probe<FProbe>(
    home: &GroveHome,
    locks: &LockManager,
    req: &SlotRequest,
    probe: FProbe,
) -> Result<SlotAssignment, GroveError>
where
    FProbe: FnMut(u16) -> PortProbeStatus,
{
    allocate_or_get_slot_with_probe_and_prune_hook(home, locks, req, probe, |_| {})
}

fn allocate_or_get_slot_with_probe_and_prune_hook<FProbe, FBeforeLiveCheck>(
    home: &GroveHome,
    locks: &LockManager,
    req: &SlotRequest,
    mut probe: FProbe,
    mut before_live_check: FBeforeLiveCheck,
) -> Result<SlotAssignment, GroveError>
where
    FProbe: FnMut(u16) -> PortProbeStatus,
    FBeforeLiveCheck: FnMut(&str),
{
    validate_ports_config(&req.ports_config)?;
    let canon_gitdir = canonicalize_best_effort(&req.gitdir);
    let canon_wt = canonicalize_best_effort(&req.worktree_path);

    if req.is_primary {
        return build_primary_assignment(&req.repo_id, &canon_gitdir, &canon_wt, &req.ports_config);
    }

    let gitdir_key = path_to_utf8_key(&canon_gitdir)?;
    let _slots_lock = locks.acquire_slots(req.lock_deadline)?;

    let mut slots = read_json_optional::<SlotsState>(&home.slots_path())?.unwrap_or_default();
    let mut pending = load_pending_slots(home)?;
    let mut dirty = prune_stale_slots_with_hook(
        home,
        locks,
        &mut slots,
        Some(&gitdir_key),
        req.lock_deadline,
        &mut before_live_check,
    );
    let pending_dirty = prune_stale_pending_slots_with_hook(
        home,
        locks,
        &mut pending,
        Some(&gitdir_key),
        req.lock_deadline,
        &mut before_live_check,
    );
    if refresh_previous_ports_with_probe(&mut slots, &mut probe) {
        dirty = true;
    }

    let existing = slots.entries.get(&gitdir_key).cloned();
    let prior_pending = pending.entries.get(&gitdir_key).cloned();
    if let Some(ref entry) = existing {
        if (MIN_SLOT..=MAX_SLOT).contains(&entry.slot) {
            if let Some((vars, ports)) = compute_slot_vars(&req.ports_config, entry.slot) {
                if let Ok(rendered_files) = render_ports_files(&req.ports_config, entry.slot, &vars)
                {
                    let reserved = collect_reserved_ports(
                        &slots,
                        &pending,
                        Some(&gitdir_key),
                        &req.ports_config,
                        &entry.previous_ports,
                    );
                    let repo_slot_taken = slots.entries.iter().any(|(k, e)| {
                        k != &gitdir_key && e.repo_id == req.repo_id && e.slot == entry.slot
                    }) || pending.entries.iter().any(|(k, e)| {
                        k != &gitdir_key && e.repo_id == req.repo_id && e.reserves_slot(entry.slot)
                    });
                    let owned: HashSet<u16> = entry.ports.iter().copied().collect();

                    let no_reserved_collision =
                        !repo_slot_taken && ports.iter().all(|p| !reserved.contains(p));
                    let new_ports_free = no_reserved_collision
                        && ports
                            .iter()
                            .filter(|p| !owned.contains(p))
                            .all(|&p| probe(p) != PortProbeStatus::InUse);

                    if no_reserved_collision && new_ports_free {
                        let wt_str = path_to_utf8_key(&canon_wt)?;
                        let dropped_old_ports: Vec<u16> = entry
                            .ports
                            .iter()
                            .copied()
                            .filter(|p| !ports.contains(p))
                            .collect();
                        let mut updated_previous_ports: BTreeSet<u16> =
                            entry.previous_ports.iter().copied().collect();
                        for &p in &dropped_old_ports {
                            if probe(p) != PortProbeStatus::Available {
                                updated_previous_ports.insert(p);
                            }
                        }
                        let updated_previous_ports: Vec<u16> =
                            updated_previous_ports.into_iter().collect();
                        let needs_pending_reservation =
                            entry.repo_id != req.repo_id || !dropped_old_ports.is_empty();
                        let updated_entry = SlotEntry {
                            repo_id: req.repo_id.clone(),
                            worktree_path: wt_str,
                            slot: entry.slot,
                            vars: vars.clone(),
                            ports: ports.clone(),
                            previous_ports: updated_previous_ports.clone(),
                        };
                        if updated_entry != *entry {
                            slots.entries.insert(gitdir_key.clone(), updated_entry);
                            dirty = true;
                        }
                        if needs_pending_reservation {
                            pending.entries.insert(
                                gitdir_key.clone(),
                                merge_pending_slot_reservation(entry, prior_pending.as_ref()),
                            );
                            save_pending_slots(home, &pending)?;
                            publish_slots_after_pending_save(
                                home,
                                &slots,
                                &mut pending,
                                &gitdir_key,
                                prior_pending.as_ref(),
                                entry.slot,
                                publish_slots_json_reporting_sync,
                            )?;
                        } else {
                            if dirty {
                                write_json_atomic(&home.slots_path(), &slots, 0o600)?;
                            }
                            if pending_dirty {
                                save_pending_slots(home, &pending)?;
                            }
                        }
                        return Ok(SlotAssignment {
                            repo_id: req.repo_id.clone(),
                            gitdir: canon_gitdir,
                            worktree_path: canon_wt,
                            slot: entry.slot,
                            vars,
                            ports,
                            previous_ports: updated_previous_ports,
                            rendered_files,
                        });
                    }
                }
            }
        }
    }

    // Existing slot missing or invalidated by config change: preserve any still-live old ports.
    let mut old_candidates: BTreeSet<u16> = BTreeSet::new();
    if let Some(ref entry) = existing {
        old_candidates.extend(entry.previous_ports.iter().copied());
        old_candidates.extend(entry.ports.iter().copied());
    }
    if let Some(ref prev_pending) = prior_pending {
        old_candidates.extend(prev_pending.ports.iter().copied());
    }
    let mut previous_ports = Vec::new();
    for p in old_candidates {
        if probe(p) != PortProbeStatus::Available {
            previous_ports.push(p);
        }
    }
    let owned: HashSet<u16> = existing
        .as_ref()
        .map(|e| e.ports.iter().copied().collect())
        .unwrap_or_default();
    let exclude_slots: Vec<u16> = existing.iter().map(|e| e.slot).collect();

    let lookup_ctx = SlotLookupContext {
        slots: &slots,
        pending: &pending,
        self_gitdir_key: Some(&gitdir_key),
        repo_id: &req.repo_id,
        ports_config: &req.ports_config,
    };
    let chosen = find_available_slot_with_probe(
        &lookup_ctx,
        &previous_ports,
        &owned,
        &exclude_slots,
        &mut probe,
    )?;

    let wt_str = path_to_utf8_key(&canon_wt)?;
    slots.entries.insert(
        gitdir_key.clone(),
        SlotEntry {
            repo_id: req.repo_id.clone(),
            worktree_path: wt_str,
            slot: chosen.slot,
            vars: chosen.vars.clone(),
            ports: chosen.ports.clone(),
            previous_ports: previous_ports.clone(),
        },
    );
    if let Some(ref old) = existing {
        // Keep the replaced saved slot (plus any earlier unresolved pending slots) and all
        // their ports reserved in `slots-pending.json` BEFORE publishing the new slot in
        // `slots.json`, so sibling worktrees cannot claim a slot still referenced by this
        // worktree's `.env*` files until dotenv reconciliation commits and clears the entry.
        pending.entries.insert(
            gitdir_key.clone(),
            merge_pending_slot_reservation(old, prior_pending.as_ref()),
        );
        save_pending_slots(home, &pending)?;
        publish_slots_after_pending_save(
            home,
            &slots,
            &mut pending,
            &gitdir_key,
            prior_pending.as_ref(),
            chosen.slot,
            publish_slots_json_reporting_sync,
        )?;
    } else {
        write_json_atomic(&home.slots_path(), &slots, 0o600)?;
        if pending_dirty {
            save_pending_slots(home, &pending)?;
        }
    }

    Ok(SlotAssignment {
        repo_id: req.repo_id.clone(),
        gitdir: canon_gitdir,
        worktree_path: canon_wt,
        slot: chosen.slot,
        vars: chosen.vars,
        ports: chosen.ports,
        previous_ports,
        rendered_files: chosen.rendered_files,
    })
}

/// Safely reallocates a linked worktree to a fresh port slot (§6.5):
/// 1. Acquires locks in canonical ascending [`LockRank`] order (`worktree.lock` → `slots.lock`).
/// 2. Moves any currently bound old ports into `previous_ports` so live listeners are never
///    double-assigned to sibling worktrees, and holds the prior slot + ports in
///    `$GROVE_HOME/slots-pending.json` until patching commits or rollback completes so no
///    sibling worktree can steal the old slot while `slots.lock` is released.
/// 3. Preflights all managed `.env*` targets, then claims a fresh slot (never reusing the prior
///    slot) and atomically writes `slots.json`.
/// 4. Stages and patches managed `.env*` files with a recovery journal so partial multi-target
///    failures roll back completed dotenv writes before restoring `slots.json`, never restoring
///    the old reservation while leaving any dotenv file published on the new assignment.
pub fn reallocate_slot(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    req: &SlotRequest,
    env_config: &EnvConfig,
) -> Result<SlotAssignment, GroveError> {
    reallocate_slot_with_hooks(home, locks, git, req, env_config, || {}, |_| {})
}

fn reallocate_slot_with_hooks<FBeforePatch, FAfterTarget>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    req: &SlotRequest,
    env_config: &EnvConfig,
    before_patch: FBeforePatch,
    after_each_target_publish: FAfterTarget,
) -> Result<SlotAssignment, GroveError>
where
    FBeforePatch: FnOnce(),
    FAfterTarget: FnMut(&Path),
{
    reallocate_slot_with_publish_and_hooks(
        home,
        locks,
        git,
        req,
        env_config,
        publish_slots_json_reporting_sync,
        before_patch,
        after_each_target_publish,
    )
}

fn publish_slots_json_reporting_sync(
    home: &GroveHome,
    slots: &SlotsState,
) -> Result<Option<io::Error>, GroveError> {
    let slots_path = home.slots_path();
    if slots.schema_version() != SlotsState::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "refusing to write unsupported {} schema version {} to {} (expected {})",
            SlotsState::SCHEMA_NAME,
            slots.schema_version(),
            slots_path.display(),
            SlotsState::EXPECTED_VERSION
        )));
    }
    let mut slots_bytes = serde_json::to_vec_pretty(slots).map_err(|err| {
        GroveError::Operational(format!(
            "failed to serialize {} for {}: {err}",
            SlotsState::SCHEMA_NAME,
            slots_path.display()
        ))
    })?;
    slots_bytes.push(b'\n');
    let home_root = SafeRoot::open(&home.root)?;
    home_root.write_atomic_replace_reporting_sync(
        Path::new("slots.json"),
        &slots_bytes,
        0o600,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn reallocate_slot_with_publish_and_hooks<FPublishSlots, FBeforePatch, FAfterTarget>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    req: &SlotRequest,
    env_config: &EnvConfig,
    publish_slots: FPublishSlots,
    before_patch: FBeforePatch,
    after_each_target_publish: FAfterTarget,
) -> Result<SlotAssignment, GroveError>
where
    FPublishSlots: FnOnce(&GroveHome, &SlotsState) -> Result<Option<io::Error>, GroveError>,
    FBeforePatch: FnOnce(),
    FAfterTarget: FnMut(&Path),
{
    reallocate_slot_with_all_hooks(
        home,
        locks,
        git,
        req,
        env_config,
        publish_slots,
        before_patch,
        after_each_target_publish,
        save_port_managed_targets_with_tx,
        |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
    )
}

#[allow(clippy::too_many_arguments)]
fn reallocate_slot_with_all_hooks<
    FPublishSlots,
    FBeforePatch,
    FAfterTarget,
    FSaveManagedTargets,
    FUnlinkRecovery,
>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    req: &SlotRequest,
    env_config: &EnvConfig,
    publish_slots: FPublishSlots,
    before_patch: FBeforePatch,
    after_each_target_publish: FAfterTarget,
    save_managed_targets: FSaveManagedTargets,
    unlink_recovery_journal: FUnlinkRecovery,
) -> Result<SlotAssignment, GroveError>
where
    FPublishSlots: FnOnce(&GroveHome, &SlotsState) -> Result<Option<io::Error>, GroveError>,
    FBeforePatch: FnOnce(),
    FAfterTarget: FnMut(&Path),
    FSaveManagedTargets: FnOnce(&Path, BTreeSet<String>, Option<String>) -> Result<(), GroveError>,
    FUnlinkRecovery: FnOnce(&SafeRoot) -> Result<(), GroveError>,
{
    reallocate_slot_with_pre_ledger_hook(
        home,
        locks,
        git,
        req,
        env_config,
        publish_slots,
        before_patch,
        after_each_target_publish,
        || {},
        save_managed_targets,
        unlink_recovery_journal,
    )
}

#[allow(clippy::too_many_arguments)]
fn reallocate_slot_with_pre_ledger_hook<
    FPublishSlots,
    FBeforePatch,
    FAfterTarget,
    FBeforeLedgerCommit,
    FSaveManagedTargets,
    FUnlinkRecovery,
>(
    home: &GroveHome,
    locks: &LockManager,
    git: &GitRunner,
    req: &SlotRequest,
    env_config: &EnvConfig,
    publish_slots: FPublishSlots,
    before_patch: FBeforePatch,
    after_each_target_publish: FAfterTarget,
    before_ledger_commit: FBeforeLedgerCommit,
    save_managed_targets: FSaveManagedTargets,
    unlink_recovery_journal: FUnlinkRecovery,
) -> Result<SlotAssignment, GroveError>
where
    FPublishSlots: FnOnce(&GroveHome, &SlotsState) -> Result<Option<io::Error>, GroveError>,
    FBeforePatch: FnOnce(),
    FAfterTarget: FnMut(&Path),
    FBeforeLedgerCommit: FnOnce(),
    FSaveManagedTargets: FnOnce(&Path, BTreeSet<String>, Option<String>) -> Result<(), GroveError>,
    FUnlinkRecovery: FnOnce(&SafeRoot) -> Result<(), GroveError>,
{
    validate_ports_config(&req.ports_config)?;
    validate_ports_files_against_env_config(&req.ports_config, env_config)?;
    if req.is_primary {
        return Err(GroveError::SafetyRefusal(
            "cannot reallocate port slot for primary checkout (pinned to slot 0)".into(),
        ));
    }

    let canon_gitdir = canonicalize_best_effort(&req.gitdir);
    let canon_wt = canonicalize_best_effort(&req.worktree_path);
    let gitdir_key = path_to_utf8_key(&canon_gitdir)?;

    // Canonical lock order (§5.3): Rank 2 (Worktree) -> Rank 6 (Slots).
    let _wt_lock = locks.acquire_worktree_path(&canon_gitdir, req.lock_deadline)?;
    // Re-verify `<gitdir>` and worktree identity inside `worktree.lock` (§5.3).
    crate::hydrate::verify_worktree_identity_locked(&canon_gitdir, &canon_wt)?;

    let (assignment, old_entry, prior_pending, has_pending_entry) = {
        let _slots_lock = locks.acquire_slots(req.lock_deadline)?;
        let mut slots = read_json_optional::<SlotsState>(&home.slots_path())?.unwrap_or_default();
        let mut pending = load_pending_slots(home)?;
        let _ = prune_stale_slots(
            home,
            locks,
            &mut slots,
            Some(&gitdir_key),
            req.lock_deadline,
        );
        let _ = prune_stale_pending_slots(
            home,
            locks,
            &mut pending,
            Some(&gitdir_key),
            req.lock_deadline,
        );
        let _ = refresh_previous_ports(&mut slots);

        let existing = slots.entries.get(&gitdir_key).cloned();
        let prior_pending = pending.entries.get(&gitdir_key).cloned();

        let mut excluded_slots = Vec::new();
        if let Some(ref entry) = existing {
            excluded_slots.push(entry.slot);
        }
        if let Some(ref prev_pending) = prior_pending {
            for slot in prev_pending.all_slots() {
                if !excluded_slots.contains(&slot) {
                    excluded_slots.push(slot);
                }
            }
        }

        let mut new_previous_ports = BTreeSet::new();
        let mut excluded_old_ports = BTreeSet::new();
        if let Some(ref entry) = existing {
            for &p in entry.ports.iter().chain(entry.previous_ports.iter()) {
                excluded_old_ports.insert(p);
                if probe_loopback_port(p) != PortProbeStatus::Available {
                    new_previous_ports.insert(p);
                }
            }
        }
        if let Some(ref prev_pending) = prior_pending {
            for &p in &prev_pending.ports {
                excluded_old_ports.insert(p);
                if probe_loopback_port(p) != PortProbeStatus::Available {
                    new_previous_ports.insert(p);
                }
            }
        }
        let previous_ports: Vec<u16> = new_previous_ports.into_iter().collect();
        let extra_excluded: Vec<u16> = excluded_old_ports.iter().copied().collect();

        // During `--reallocate`, probe all candidate ports (pass empty `owned` set)
        // and exclude the old slot + old ports so a genuinely fresh slot is chosen.
        let lookup_ctx = SlotLookupContext {
            slots: &slots,
            pending: &pending,
            self_gitdir_key: Some(&gitdir_key),
            repo_id: &req.repo_id,
            ports_config: &req.ports_config,
        };
        let chosen = find_available_slot(
            &lookup_ctx,
            &extra_excluded,
            &HashSet::new(),
            &excluded_slots,
        )?;

        let assignment = SlotAssignment {
            repo_id: req.repo_id.clone(),
            gitdir: canon_gitdir.clone(),
            worktree_path: canon_wt.clone(),
            slot: chosen.slot,
            vars: chosen.vars.clone(),
            ports: chosen.ports.clone(),
            previous_ports: previous_ports.clone(),
            rendered_files: chosen.rendered_files,
        };

        // Preflight all managed dotenv targets before mutating `slots.json`.
        preflight_patch_worktree_env_files(git, &canon_wt, &canon_gitdir, &assignment, env_config)?;

        // Keep the old slot (plus any earlier unresolved pending slots from a prior failed
        // rollback) and all their ports reserved in `slots-pending.json` BEFORE publishing
        // the new slot in `slots.json`, so sibling worktrees cannot claim any unresolved
        // slot while `slots.lock` is released for dotenv patching.
        let has_pending_entry = if let Some(ref old) = existing {
            pending.entries.insert(
                gitdir_key.clone(),
                merge_pending_slot_reservation(old, prior_pending.as_ref()),
            );
            save_pending_slots(home, &pending)?;
            true
        } else {
            prior_pending.is_some()
        };

        let wt_str = path_to_utf8_key(&canon_wt)?;
        slots.entries.insert(
            gitdir_key.clone(),
            SlotEntry {
                repo_id: req.repo_id.clone(),
                worktree_path: wt_str,
                slot: chosen.slot,
                vars: chosen.vars,
                ports: chosen.ports,
                previous_ports,
            },
        );
        if existing.is_some() {
            publish_slots_after_pending_save(
                home,
                &slots,
                &mut pending,
                &gitdir_key,
                prior_pending.as_ref(),
                assignment.slot,
                publish_slots,
            )?;
        } else {
            match publish_slots(home, &slots) {
                Ok(None) => {}
                Ok(Some(sync_err)) => {
                    if has_pending_entry {
                        return Err(GroveError::Operational(format!(
                            "published slot {} to {} but failed to sync parent directory ({sync_err}); old slot reservation remains held in {} until slots.json and dotenv files agree (run `grove hydrate` to reconcile)",
                            assignment.slot,
                            home.slots_path().display(),
                            pending_slots_path(home).display()
                        )));
                    }
                    return Err(GroveError::Operational(format!(
                        "published slot {} to {} but failed to sync parent directory ({sync_err}); dotenv files were not updated yet (run `grove hydrate` to reconcile)",
                        assignment.slot,
                        home.slots_path().display()
                    )));
                }
                Err(err) => return Err(err),
            }
        }

        (assignment, existing, prior_pending, has_pending_entry)
    };

    before_patch();

    // Still holding `worktree.lock` (after releasing `slots.lock`): patch `.env*` & sums
    // transactionally with snapshot rollback and recovery journal.
    match patch_worktree_env_files_transactional_with_pre_ledger_hook(
        git,
        &canon_wt,
        &canon_gitdir,
        &assignment,
        env_config,
        after_each_target_publish,
        before_ledger_commit,
        save_managed_targets,
        unlink_recovery_journal,
    ) {
        Ok(_outcomes) => {
            if has_pending_entry {
                let cleanup_res: Result<(), GroveError> = (|| {
                    let _slots_lock = locks.acquire_slots(req.lock_deadline)?;
                    let mut pending = load_pending_slots(home)?;
                    if pending.entries.remove(&gitdir_key).is_some() {
                        save_pending_slots(home, &pending)?;
                    }
                    Ok(())
                })();
                if let Err(cleanup_err) = cleanup_res {
                    return Err(GroveError::Operational(format!(
                        "reallocation to slot {} already committed (slots.json and dotenv files are updated), but clearing the prior pending reservation in {} failed ({cleanup_err}); run `grove hydrate` (or clear_pending_slot_reservation) to release it without selecting another slot",
                        assignment.slot,
                        pending_slots_path(home).display()
                    )));
                }
            }
            Ok(assignment)
        }
        Err(PatchRollbackError::CommittedJournalCleanupFailed {
            cause,
            recovery_path,
        }) => {
            let pending_cleanup_err = if has_pending_entry {
                let cleanup_res: Result<(), GroveError> = (|| {
                    let _slots_lock = locks.acquire_slots(req.lock_deadline)?;
                    let mut pending = load_pending_slots(home)?;
                    if pending.entries.remove(&gitdir_key).is_some() {
                        save_pending_slots(home, &pending)?;
                    }
                    Ok(())
                })();
                cleanup_res.err()
            } else {
                None
            };
            match pending_cleanup_err {
                Some(pending_err) => Err(GroveError::Operational(format!(
                    "reallocation to slot {} already committed (slots.json, dotenv files, and {} are updated), but removing the recovery journal {} failed ({cause}) and clearing the prior pending reservation in {} also failed ({pending_err}); retry `grove hydrate` to finish cleanup without rolling back or selecting another slot",
                    assignment.slot,
                    PORT_TARGETS_FILE,
                    recovery_path.display(),
                    pending_slots_path(home).display()
                ))),
                None => Err(GroveError::Operational(format!(
                    "reallocation to slot {} already committed (slots.json, dotenv files, and {} are updated), but removing the recovery journal {} failed ({cause}); retry `grove hydrate` to finish journal cleanup without rolling back or selecting another slot",
                    assignment.slot,
                    PORT_TARGETS_FILE,
                    recovery_path.display()
                ))),
            }
        }
        Err(PatchRollbackError::RolledBack { cause }) => {
            match locks.acquire_slots(req.lock_deadline) {
                Ok(_slots_lock) => {
                    let mut restored =
                        read_json_optional::<SlotsState>(&home.slots_path())?.unwrap_or_default();
                    let mut pending = load_pending_slots(home)?;
                    match prior_pending {
                        Some(ref prev_pending) => {
                            pending
                                .entries
                                .insert(gitdir_key.clone(), prev_pending.clone());
                        }
                        None => {
                            pending.entries.remove(&gitdir_key);
                        }
                    }
                    match old_entry {
                        Some(ref prev_entry) => {
                            if entry_conflicts_with_other_reservations(
                                &restored,
                                &pending,
                                &gitdir_key,
                                prev_entry,
                            ) {
                                return Err(GroveError::Operational(format!(
                                    "reallocation failed ({cause}) and previous slot {} is already claimed by another worktree; keeping slots.json on slot {} to avoid collision",
                                    prev_entry.slot, assignment.slot
                                )));
                            }
                            restored
                                .entries
                                .insert(gitdir_key.clone(), prev_entry.clone());
                        }
                        None => {
                            restored.entries.remove(&gitdir_key);
                        }
                    }
                    write_json_atomic(&home.slots_path(), &restored, 0o600)?;
                    Err(report_rollback_pending_save_error(
                        cause,
                        &pending_slots_path(home),
                        save_pending_slots(home, &pending),
                    ))
                }
                Err(lock_err) => Err(GroveError::Operational(format!(
                    "reallocation failed ({cause}) and failed to re-acquire slots.lock to restore previous slot ({lock_err})"
                ))),
            }
        }
        Err(PatchRollbackError::RollbackFailed {
            cause,
            rollback_errors,
            recovery_path,
        }) => Err(GroveError::Operational(format!(
            "reallocation dotenv patch failed ({cause}) and rolling back already-updated dotenv files failed ({}); kept slots.json on slot {} with recovery state at {} so slots.json does not diverge from published dotenv files",
            rollback_errors.join("; "),
            assignment.slot,
            recovery_path.display()
        ))),
    }
}

struct SelectedSlot {
    slot: u16,
    vars: BTreeMap<String, u16>,
    ports: Vec<u16>,
    rendered_files: BTreeMap<String, BTreeMap<String, String>>,
}

struct SlotLookupContext<'a> {
    slots: &'a SlotsState,
    pending: &'a PendingSlotsState,
    self_gitdir_key: Option<&'a str>,
    repo_id: &'a str,
    ports_config: &'a PortsConfig,
}

fn find_available_slot(
    ctx: &SlotLookupContext<'_>,
    extra_reserved_ports: &[u16],
    owned_ports: &HashSet<u16>,
    exclude_slots: &[u16],
) -> Result<SelectedSlot, GroveError> {
    find_available_slot_with_probe(
        ctx,
        extra_reserved_ports,
        owned_ports,
        exclude_slots,
        &mut probe_loopback_port,
    )
}

fn find_available_slot_with_probe<FProbe>(
    ctx: &SlotLookupContext<'_>,
    extra_reserved_ports: &[u16],
    owned_ports: &HashSet<u16>,
    exclude_slots: &[u16],
    probe: &mut FProbe,
) -> Result<SelectedSlot, GroveError>
where
    FProbe: FnMut(u16) -> PortProbeStatus,
{
    let reserved = collect_reserved_ports(
        ctx.slots,
        ctx.pending,
        ctx.self_gitdir_key,
        ctx.ports_config,
        extra_reserved_ports,
    );

    let taken_repo_slots: HashSet<u16> = ctx
        .slots
        .entries
        .iter()
        .filter(|(k, e)| {
            ctx.self_gitdir_key.is_none_or(|sk| k.as_str() != sk) && e.repo_id == ctx.repo_id
        })
        .map(|(_, e)| e.slot)
        .chain(
            ctx.pending
                .entries
                .iter()
                .filter(|(k, e)| {
                    ctx.self_gitdir_key.is_none_or(|sk| k.as_str() != sk)
                        && e.repo_id == ctx.repo_id
                })
                .flat_map(|(_, e)| e.all_slots()),
        )
        .collect();

    for slot in MIN_SLOT..=MAX_SLOT {
        if exclude_slots.contains(&slot) || taken_repo_slots.contains(&slot) {
            continue;
        }
        let Some((vars, ports)) = compute_slot_vars(ctx.ports_config, slot) else {
            // Higher slots will only increase derived ports further above 65535.
            break;
        };
        if ports.iter().any(|p| reserved.contains(p)) {
            continue;
        }
        let Ok(rendered_files) = render_ports_files(ctx.ports_config, slot, &vars) else {
            continue;
        };
        let all_free = ports
            .iter()
            .filter(|p| !owned_ports.contains(p))
            .all(|&p| probe(p) != PortProbeStatus::InUse);
        if all_free {
            return Ok(SelectedSlot {
                slot,
                vars,
                ports,
                rendered_files,
            });
        }
    }

    Err(GroveError::Operational(format!(
        "no available port slot in {MIN_SLOT}..={MAX_SLOT} for repository '{}'",
        ctx.repo_id
    )))
}

fn collect_reserved_ports(
    slots: &SlotsState,
    pending: &PendingSlotsState,
    self_gitdir_key: Option<&str>,
    ports_config: &PortsConfig,
    extra_reserved: &[u16],
) -> HashSet<u16> {
    let mut reserved: HashSet<u16> = RESTRICTED_PORTS.iter().copied().collect();
    // Reserve repo's own slot-0 base ports (§6.5).
    reserved.extend(ports_config.vars.values().copied());
    reserved.extend(extra_reserved.iter().copied());

    for (k, entry) in &slots.entries {
        if self_gitdir_key.is_some_and(|sk| k.as_str() == sk) {
            continue;
        }
        reserved.extend(entry.ports.iter().copied());
        reserved.extend(entry.previous_ports.iter().copied());
    }

    for (k, entry) in &pending.entries {
        if self_gitdir_key.is_some_and(|sk| k.as_str() == sk) {
            continue;
        }
        reserved.extend(entry.ports.iter().copied());
    }

    reserved
}

const PENDING_SLOTS_FILE: &str = "slots-pending.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingSlotsState {
    pub version: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, PendingSlotReservation>,
}

impl Default for PendingSlotsState {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl VersionedState for PendingSlotsState {
    const SCHEMA_NAME: &'static str = PENDING_SLOTS_FILE;
    fn schema_version(&self) -> u32 {
        self.version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingSlotReservation {
    pub repo_id: String,
    pub worktree_path: String,
    pub slot: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_slots: Vec<u16>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

impl PendingSlotReservation {
    fn all_slots(&self) -> impl Iterator<Item = u16> + '_ {
        std::iter::once(self.slot).chain(self.extra_slots.iter().copied())
    }

    fn reserves_slot(&self, slot: u16) -> bool {
        self.slot == slot || self.extra_slots.contains(&slot)
    }
}

fn merge_pending_slot_reservation(
    old: &SlotEntry,
    prior_pending: Option<&PendingSlotReservation>,
) -> PendingSlotReservation {
    let mut reserved_old_ports: BTreeSet<u16> = old.ports.iter().copied().collect();
    reserved_old_ports.extend(old.previous_ports.iter().copied());
    let mut extra_slots = BTreeSet::new();
    if let Some(prev_pending) = prior_pending {
        reserved_old_ports.extend(prev_pending.ports.iter().copied());
        for s in prev_pending.all_slots() {
            if s != old.slot {
                extra_slots.insert(s);
            }
        }
    }
    PendingSlotReservation {
        repo_id: old.repo_id.clone(),
        worktree_path: old.worktree_path.clone(),
        slot: old.slot,
        extra_slots: extra_slots.into_iter().collect(),
        ports: reserved_old_ports.into_iter().collect(),
    }
}

fn publish_slots_after_pending_save<FPublishSlots>(
    home: &GroveHome,
    slots: &SlotsState,
    pending: &mut PendingSlotsState,
    gitdir_key: &str,
    prior_pending: Option<&PendingSlotReservation>,
    new_slot: u16,
    publish_slots: FPublishSlots,
) -> Result<(), GroveError>
where
    FPublishSlots: FnOnce(&GroveHome, &SlotsState) -> Result<Option<io::Error>, GroveError>,
{
    match publish_slots(home, slots) {
        Ok(None) => Ok(()),
        Ok(Some(sync_err)) => {
            // `renameat` already published the new slot in `slots.json` on disk; keep the
            // old slot reserved in `slots-pending.json` until `slots.json` and dotenv files
            // agree so no sibling worktree can steal a slot still in use by `.env*` files.
            Err(GroveError::Operational(format!(
                "published slot {new_slot} to {} but failed to sync parent directory ({sync_err}); old slot reservation remains held in {} until slots.json and dotenv files agree (run `grove hydrate` to reconcile)",
                home.slots_path().display(),
                pending_slots_path(home).display()
            )))
        }
        Err(err) => {
            match prior_pending {
                Some(prev) => {
                    pending.entries.insert(gitdir_key.to_string(), prev.clone());
                }
                None => {
                    pending.entries.remove(gitdir_key);
                }
            }
            if let Err(pending_err) = save_pending_slots(home, pending) {
                return Err(GroveError::Operational(format!(
                    "failed to update slots.json ({err}) and failed to restore {} ({pending_err}); run `grove hydrate` (or clear_pending_slot_reservation) to retry pending-reservation cleanup without moving slots",
                    pending_slots_path(home).display()
                )));
            }
            Err(err)
        }
    }
}

fn pending_slots_path(home: &GroveHome) -> PathBuf {
    home.root.join(PENDING_SLOTS_FILE)
}

fn load_pending_slots(home: &GroveHome) -> Result<PendingSlotsState, GroveError> {
    Ok(read_json_optional::<PendingSlotsState>(&pending_slots_path(home))?.unwrap_or_default())
}

fn save_pending_slots(home: &GroveHome, pending: &PendingSlotsState) -> Result<(), GroveError> {
    let path = pending_slots_path(home);
    if pending.entries.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    } else {
        write_json_atomic(&path, pending, 0o600)
    }
}

fn report_rollback_pending_save_error(
    cause: GroveError,
    pending_path: &Path,
    save_res: Result<(), GroveError>,
) -> GroveError {
    match save_res {
        Ok(()) => cause,
        Err(pending_err) => GroveError::Operational(format!(
            "reallocation failed ({cause}) and slots.json was restored, but updating {} failed ({pending_err}); run `grove hydrate` (or clear_pending_slot_reservation) to retry pending-reservation cleanup without moving slots",
            pending_path.display()
        )),
    }
}

/// Clears any stale pending reallocation reservation for `gitdir` after dotenv files
/// have been reconciled to the committed `slots.json` assignment (e.g. after `grove hydrate`
/// recovers from a crashed or partially failed reallocation).
pub fn clear_pending_slot_reservation(
    home: &GroveHome,
    locks: &LockManager,
    gitdir: &Path,
    lock_deadline: Option<std::time::Instant>,
) -> Result<(), GroveError> {
    // `slots-pending.json` is written atomically via rename, so an unlocked pre-check
    // safely avoids waiting on `slots.lock` when no entry exists for this worktree.
    let pending_snapshot = match load_pending_slots(home) {
        Ok(state) => state,
        Err(GroveError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if pending_snapshot.entries.is_empty() {
        return Ok(());
    }
    let canon_gitdir = canonicalize_best_effort(gitdir);
    let gitdir_key = canon_gitdir.to_str().ok_or_else(|| {
        GroveError::SafetyRefusal(format!("non-UTF-8 gitdir path: {}", canon_gitdir.display()))
    })?;
    if !pending_snapshot.entries.contains_key(gitdir_key) {
        return Ok(());
    }
    let _slots_lock = locks.acquire_slots(lock_deadline)?;
    let mut pending = load_pending_slots(home)?;
    if pending.entries.remove(gitdir_key).is_some() {
        save_pending_slots(home, &pending)?;
    }
    Ok(())
}

/// Removes `gitdir` from `$GROVE_HOME/slots.json` and `$GROVE_HOME/slots-pending.json`
/// under Rank 6 `slots.lock`, matching both raw and canonicalized path keys even after
/// `<gitdir>` has already been deleted from disk (§6.5, §6.6).
///
/// Returns `Ok(true)` if an entry was removed from either file, or `Ok(false)` if no
/// matching reservation existed.
pub fn free_slot_for_gitdir(
    home: &GroveHome,
    locks: &LockManager,
    gitdir: &Path,
    lock_deadline: Option<Instant>,
) -> Result<bool, GroveError> {
    let raw_key = path_to_utf8_key(gitdir)?;
    let canon_gitdir = canonicalize_with_existing_ancestor(gitdir);
    let canon_key = path_to_utf8_key(&canon_gitdir)?;

    let _slots_lock = locks.acquire_slots(lock_deadline)?;

    if is_gitdir_protected_from_slot_release(home, gitdir, &canon_gitdir, &[&raw_key, &canon_key])?
    {
        return Ok(false);
    }

    let mut removed_slots = false;
    if let Some(mut slots) = read_json_optional::<SlotsState>(&home.slots_path())? {
        let before = slots.entries.len();
        slots
            .entries
            .retain(|k, _| !matches_gitdir_key(k, &raw_key, &canon_key, &canon_gitdir));
        if slots.entries.len() != before {
            write_json_atomic(&home.slots_path(), &slots, 0o600)?;
            removed_slots = true;
        }
    }

    let mut removed_pending = false;
    let mut pending = load_pending_slots(home)?;
    let before_pending = pending.entries.len();
    pending
        .entries
        .retain(|k, _| !matches_gitdir_key(k, &raw_key, &canon_key, &canon_gitdir));
    if pending.entries.len() != before_pending {
        save_pending_slots(home, &pending)?;
        removed_pending = true;
    }

    Ok(removed_slots || removed_pending)
}

fn matches_gitdir_key(key: &str, raw_key: &str, canon_key: &str, canon_gitdir: &Path) -> bool {
    key == raw_key
        || key == canon_key
        || canonicalize_with_existing_ancestor(Path::new(key)) == canon_gitdir
}

fn is_gitdir_protected_from_slot_release(
    home: &GroveHome,
    raw_gitdir: &Path,
    canon_gitdir: &Path,
    gitdir_keys: &[&str],
) -> Result<bool, GroveError> {
    for path in [canon_gitdir, raw_gitdir] {
        match fs::symlink_metadata(path) {
            Ok(_) => return Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) if crate::is_access_or_rofs(&err) => {
                return Err(GroveError::Operational(format!(
                    "cannot inspect worktree gitdir {}: {err}",
                    path.display()
                )));
            }
            Err(err) => return Err(err.into()),
        }
    }

    match collect_quarantined_gitdirs(home) {
        QuarantinedGitdirs::UnsafeToPrune => Ok(true),
        QuarantinedGitdirs::Known(quarantined) => Ok(gitdir_keys
            .iter()
            .any(|k| is_gitdir_quarantined(k, &quarantined))),
    }
}

/// Read-only conflict check for `grove run`'s read-only `$GROVE_HOME` fallback path.
///
/// Verifies that a recomputed assignment does not collide with sibling reservations in
/// either `slots.json` or `slots-pending.json`, slot-0 base ports, own `previous_ports`,
/// or `RESTRICTED_PORTS`.
pub(crate) fn check_recomputed_slot_against_saved_reservations(
    home: &GroveHome,
    req: &SlotRequest,
    assignment: &SlotAssignment,
    readonly_err: &GroveError,
) -> Result<(), GroveError> {
    let canon_gitdir = canonicalize_best_effort(&req.gitdir);
    let self_gitdir_key = canon_gitdir.to_str().ok_or_else(|| {
        GroveError::SafetyRefusal(format!("non-UTF-8 gitdir path: {}", canon_gitdir.display()))
    })?;
    let slots = read_json_optional::<SlotsState>(&home.slots_path())?.unwrap_or_default();
    let pending = load_pending_slots(home)?;

    let mut reserved: HashSet<u16> = RESTRICTED_PORTS.iter().copied().collect();
    reserved.extend(req.ports_config.vars.values().copied());
    reserved.extend(assignment.previous_ports.iter().copied());

    let mut repo_slot_taken = false;
    for (k, entry) in &slots.entries {
        if k == self_gitdir_key {
            continue;
        }
        if entry.repo_id == req.repo_id && entry.slot == assignment.slot {
            repo_slot_taken = true;
        }
        reserved.extend(entry.ports.iter().copied());
        reserved.extend(entry.previous_ports.iter().copied());
    }
    for (k, entry) in &pending.entries {
        if k == self_gitdir_key {
            continue;
        }
        if entry.repo_id == req.repo_id && entry.reserves_slot(assignment.slot) {
            repo_slot_taken = true;
        }
        reserved.extend(entry.ports.iter().copied());
    }

    let overlapping_ports: Vec<String> = assignment
        .ports
        .iter()
        .filter(|p| reserved.contains(p))
        .map(u16::to_string)
        .collect();

    if !overlapping_ports.is_empty() {
        return Err(GroveError::Operational(format!(
            "recomputed port assignment for slot {} overlaps reserved port(s) ({}) and requires a writable GROVE_HOME to repair slots.json: {readonly_err}",
            assignment.slot,
            overlapping_ports.join(", ")
        )));
    }
    if repo_slot_taken {
        return Err(GroveError::Operational(format!(
            "recomputed slot {} conflicts with another saved worktree slot in repository '{}' and requires a writable GROVE_HOME to repair slots.json: {readonly_err}",
            assignment.slot, req.repo_id
        )));
    }

    Ok(())
}

fn prune_stale_pending_slots(
    home: &GroveHome,
    locks: &LockManager,
    pending: &mut PendingSlotsState,
    preserve_gitdir_key: Option<&str>,
    lock_deadline: Option<Instant>,
) -> bool {
    prune_stale_pending_slots_with_hook(
        home,
        locks,
        pending,
        preserve_gitdir_key,
        lock_deadline,
        &mut |_| {},
    )
}

fn prune_stale_pending_slots_with_hook<FBeforeLiveCheck>(
    home: &GroveHome,
    locks: &LockManager,
    pending: &mut PendingSlotsState,
    preserve_gitdir_key: Option<&str>,
    lock_deadline: Option<Instant>,
    before_live_check: &mut FBeforeLiveCheck,
) -> bool
where
    FBeforeLiveCheck: FnMut(&str),
{
    prune_stale_entries_with_hook(
        home,
        locks,
        &mut pending.entries,
        preserve_gitdir_key,
        lock_deadline,
        before_live_check,
    )
}

fn entry_conflicts_with_other_reservations(
    slots: &SlotsState,
    pending: &PendingSlotsState,
    self_gitdir_key: &str,
    candidate: &SlotEntry,
) -> bool {
    let candidate_ports: HashSet<u16> = candidate.ports.iter().copied().collect();
    let slots_conflict = slots.entries.iter().any(|(k, other)| {
        k != self_gitdir_key
            && ((other.repo_id == candidate.repo_id && other.slot == candidate.slot)
                || other
                    .ports
                    .iter()
                    .chain(other.previous_ports.iter())
                    .any(|p| candidate_ports.contains(p)))
    });
    if slots_conflict {
        return true;
    }
    pending.entries.iter().any(|(k, other)| {
        k != self_gitdir_key
            && ((other.repo_id == candidate.repo_id && other.reserves_slot(candidate.slot))
                || other.ports.iter().any(|p| candidate_ports.contains(p)))
    })
}

fn compute_slot_vars(
    ports_config: &PortsConfig,
    slot: u16,
) -> Option<(BTreeMap<String, u16>, Vec<u16>)> {
    let mut vars = BTreeMap::new();
    let mut ports_set = BTreeSet::new();

    for (key, &base) in &ports_config.vars {
        let derived = u32::from(base) + u32::from(slot) * u32::from(ports_config.base_stride);
        if derived < u32::from(MIN_PORT) || derived > u32::from(u16::MAX) {
            return None;
        }
        let port = derived as u16;
        vars.insert(key.clone(), port);
        ports_set.insert(port);
    }

    Some((vars, ports_set.into_iter().collect()))
}

fn build_primary_assignment(
    repo_id: &str,
    canon_gitdir: &Path,
    canon_wt: &Path,
    ports_config: &PortsConfig,
) -> Result<SlotAssignment, GroveError> {
    build_assignment_for_slot(repo_id, canon_gitdir, canon_wt, 0, ports_config, Vec::new())
}

fn render_ports_files(
    ports_config: &PortsConfig,
    slot: u16,
    vars: &BTreeMap<String, u16>,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, GroveError> {
    let mut template_values: BTreeMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.clone(), v.to_string()))
        .collect();
    template_values.insert("GROVE_SLOT".to_string(), slot.to_string());

    let mut rendered_files = BTreeMap::new();
    for (rel_raw, entries) in &ports_config.files {
        let rel_key = normalize_rel_key(Path::new(rel_raw))?;
        let mut rendered_entries = BTreeMap::new();
        for (k, tmpl) in entries {
            let rendered = render_file_template(tmpl, &template_values, &ports_config.vars)?;
            validate_rendered_port_value(k, &rendered)?;
            rendered_entries.insert(k.clone(), rendered);
        }
        rendered_files.insert(rel_key, rendered_entries);
    }
    Ok(rendered_files)
}

fn build_assignment_for_slot(
    repo_id: &str,
    canon_gitdir: &Path,
    canon_wt: &Path,
    slot: u16,
    ports_config: &PortsConfig,
    previous_ports: Vec<u16>,
) -> Result<SlotAssignment, GroveError> {
    let (vars, ports) = compute_slot_vars(ports_config, slot).ok_or_else(|| {
        GroveError::Operational(format!(
            "slot {slot} produces out-of-range derived ports for repository '{repo_id}'"
        ))
    })?;

    let rendered_files = render_ports_files(ports_config, slot, &vars)?;

    Ok(SlotAssignment {
        repo_id: repo_id.to_string(),
        gitdir: canon_gitdir.to_path_buf(),
        worktree_path: canon_wt.to_path_buf(),
        slot,
        vars,
        ports,
        previous_ports,
        rendered_files,
    })
}

fn prune_stale_slots(
    home: &GroveHome,
    locks: &LockManager,
    slots: &mut SlotsState,
    preserve_gitdir_key: Option<&str>,
    lock_deadline: Option<Instant>,
) -> bool {
    prune_stale_slots_with_hook(
        home,
        locks,
        slots,
        preserve_gitdir_key,
        lock_deadline,
        &mut |_| {},
    )
}

fn prune_stale_slots_with_hook<FBeforeLiveCheck>(
    home: &GroveHome,
    locks: &LockManager,
    slots: &mut SlotsState,
    preserve_gitdir_key: Option<&str>,
    lock_deadline: Option<Instant>,
    before_live_check: &mut FBeforeLiveCheck,
) -> bool
where
    FBeforeLiveCheck: FnMut(&str),
{
    prune_stale_entries_with_hook(
        home,
        locks,
        &mut slots.entries,
        preserve_gitdir_key,
        lock_deadline,
        before_live_check,
    )
}

fn prune_stale_entries_with_hook<V, FBeforeLiveCheck>(
    home: &GroveHome,
    locks: &LockManager,
    entries: &mut BTreeMap<String, V>,
    preserve_gitdir_key: Option<&str>,
    lock_deadline: Option<Instant>,
    before_live_check: &mut FBeforeLiveCheck,
) -> bool
where
    FBeforeLiveCheck: FnMut(&str),
{
    let Ok(_prune_lock) = locks.acquire_quarantine_prune(lock_deadline) else {
        // Fail closed if we cannot serialize with quarantine `PreRename` publication.
        return false;
    };
    let QuarantinedGitdirs::Known(quarantined) = collect_quarantined_gitdirs(home) else {
        return false;
    };
    let before = entries.len();
    entries.retain(|gitdir_key, _| {
        if preserve_gitdir_key.is_some_and(|pk| pk == gitdir_key) {
            return true;
        }
        let gitdir = Path::new(gitdir_key);
        // Never prune entries with an active quarantine record or locked worktrees (§6.5).
        if is_gitdir_quarantined(gitdir_key, &quarantined) {
            return true;
        }
        if has_or_uninspectable_lock_marker(gitdir) {
            return true;
        }
        before_live_check(gitdir_key);
        if is_gitdir_live(gitdir) {
            return true;
        }
        // Backlink appeared missing: recheck lock state and on-disk quarantine records
        // (written & fsynced before rename), then recheck live state in case a concurrent
        // rollback finished after the first check.
        if has_or_uninspectable_lock_marker(gitdir) {
            return true;
        }
        match collect_quarantined_gitdirs(home) {
            QuarantinedGitdirs::Known(refreshed) => {
                if is_gitdir_quarantined(gitdir_key, &refreshed) {
                    return true;
                }
            }
            QuarantinedGitdirs::UnsafeToPrune => return true,
        }
        is_gitdir_live(gitdir)
    });
    entries.len() != before
}

fn has_or_uninspectable_lock_marker(gitdir: &Path) -> bool {
    match fs::symlink_metadata(gitdir.join("locked")) {
        Ok(_) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

enum QuarantinedGitdirs {
    Known(HashSet<String>),
    UnsafeToPrune,
}

/// Scans `$GROVE_HOME/quarantine/*/*.json` read-only and returns all `gitdir` paths
/// (both raw and canonicalized) referenced by active quarantine records.
///
/// Fails closed (`QuarantinedGitdirs::UnsafeToPrune`) if the quarantine directory or any
/// quarantine JSON file cannot be read or parsed so stale-slot pruning never drops a
/// quarantined worktree's slot (§6.5).
fn collect_quarantined_gitdirs(home: &GroveHome) -> QuarantinedGitdirs {
    let quarantine_root = home.quarantine_dir();
    match fs::symlink_metadata(&quarantine_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return QuarantinedGitdirs::UnsafeToPrune;
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return QuarantinedGitdirs::Known(HashSet::new());
        }
        Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
    }

    let repo_dirs = match fs::read_dir(&quarantine_root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return QuarantinedGitdirs::Known(HashSet::new());
        }
        Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
    };

    let mut quarantined = HashSet::new();
    for repo_entry in repo_dirs {
        let Ok(repo_entry) = repo_entry else {
            return QuarantinedGitdirs::UnsafeToPrune;
        };
        let repo_path = repo_entry.path();
        let repo_meta = match fs::symlink_metadata(&repo_path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
        };
        if repo_meta.file_type().is_symlink() {
            return QuarantinedGitdirs::UnsafeToPrune;
        }
        if !repo_meta.is_dir() {
            if repo_path.extension() == Some(OsStr::new("json")) {
                return QuarantinedGitdirs::UnsafeToPrune;
            }
            continue;
        }

        let files = match fs::read_dir(&repo_path) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
        };
        for file_entry in files {
            let Ok(file_entry) = file_entry else {
                return QuarantinedGitdirs::UnsafeToPrune;
            };
            let file_path = file_entry.path();
            if file_path.extension() != Some(OsStr::new("json")) {
                continue;
            }
            match fs::symlink_metadata(&file_path) {
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    return QuarantinedGitdirs::UnsafeToPrune;
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
            }
            match read_json::<QuarantineRecord>(&file_path) {
                Ok(record) => {
                    let canon = canonicalize_with_existing_ancestor(Path::new(&record.gitdir));
                    if let Some(canon_str) = canon.to_str() {
                        quarantined.insert(canon_str.to_string());
                    }
                    quarantined.insert(record.gitdir);
                }
                Err(GroveError::Io(ref err)) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return QuarantinedGitdirs::UnsafeToPrune,
            }
        }
    }

    QuarantinedGitdirs::Known(quarantined)
}

fn is_gitdir_quarantined(gitdir_key: &str, quarantined: &HashSet<String>) -> bool {
    if quarantined.contains(gitdir_key) {
        return true;
    }
    let canon = canonicalize_with_existing_ancestor(Path::new(gitdir_key));
    canon
        .to_str()
        .is_some_and(|canon_str| quarantined.contains(canon_str))
}

fn canonicalize_with_existing_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            break;
        }
        if let Ok(mut canon_parent) = fs::canonicalize(parent) {
            for part in suffix.into_iter().rev() {
                canon_parent.push(part);
            }
            return canon_parent;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn is_gitdir_live(gitdir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(gitdir) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }

    let gitdir_file = gitdir.join("gitdir");
    let Ok(bytes) = fs::read(&gitdir_file) else {
        return false;
    };
    let trimmed = trim_line_endings(&bytes);
    if trimmed.is_empty() {
        return false;
    }
    let target = Path::new(OsStr::from_bytes(trimmed));
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        gitdir.join(target)
    };
    fs::symlink_metadata(&resolved).is_ok()
}

fn refresh_previous_ports(slots: &mut SlotsState) -> bool {
    refresh_previous_ports_with_probe(slots, &mut probe_loopback_port)
}

fn refresh_previous_ports_with_probe<FProbe>(slots: &mut SlotsState, probe: &mut FProbe) -> bool
where
    FProbe: FnMut(u16) -> PortProbeStatus,
{
    let mut changed = false;
    for entry in slots.entries.values_mut() {
        if entry.previous_ports.is_empty() {
            continue;
        }
        let before = entry.previous_ports.len();
        entry
            .previous_ports
            .retain(|&p| probe(p) != PortProbeStatus::Available);
        if entry.previous_ports.len() != before {
            changed = true;
        }
    }
    changed
}

// ---------------------------------------------------------------------------
// `.env*` Managed Port Block Patching (§6.5)
// ---------------------------------------------------------------------------

const PORT_TARGETS_FILE: &str = "grove-port-targets.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PortManagedTargets {
    pub version: u32,
    #[serde(default)]
    pub files: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_tx_id: Option<String>,
}

impl Default for PortManagedTargets {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            files: BTreeSet::new(),
            committed_tx_id: None,
        }
    }
}

impl VersionedState for PortManagedTargets {
    const SCHEMA_NAME: &'static str = PORT_TARGETS_FILE;
    fn schema_version(&self) -> u32 {
        self.version
    }
}

#[derive(Deserialize)]
struct StateVersionEnvelope {
    version: u32,
}

struct PortManagedTargetsSnapshot {
    files: BTreeSet<String>,
    committed_tx_id: Option<String>,
    raw_bytes: Option<Vec<u8>>,
}

fn read_port_managed_targets_snapshot(
    gitdir_root: &SafeRoot,
    gitdir: &Path,
) -> Result<PortManagedTargetsSnapshot, GroveError> {
    let rel = Path::new(PORT_TARGETS_FILE);
    let path = gitdir.join(PORT_TARGETS_FILE);
    let Some(entry) = gitdir_root.lstat(rel)? else {
        return Ok(PortManagedTargetsSnapshot {
            files: BTreeSet::new(),
            committed_tx_id: None,
            raw_bytes: None,
        });
    };
    if entry.is_symlink || entry.is_dir {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-regular {} at {}",
            PORT_TARGETS_FILE,
            path.display()
        )));
    }
    let bytes = gitdir_root.read_capped(rel, MAX_RECOVERY_JOURNAL_BYTES)?;
    if let Ok(env) = serde_json::from_slice::<StateVersionEnvelope>(&bytes) {
        if env.version != PortManagedTargets::EXPECTED_VERSION {
            return Err(GroveError::Operational(format!(
                "unsupported {} schema version {} at {} (expected {})",
                PortManagedTargets::SCHEMA_NAME,
                env.version,
                path.display(),
                PortManagedTargets::EXPECTED_VERSION
            )));
        }
    }
    let state: PortManagedTargets = serde_json::from_slice(&bytes).map_err(|err| {
        GroveError::Operational(format!(
            "invalid {} JSON at {}: {err}",
            PortManagedTargets::SCHEMA_NAME,
            path.display()
        ))
    })?;
    if state.schema_version() != PortManagedTargets::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "unsupported {} schema version {} at {} (expected {})",
            PortManagedTargets::SCHEMA_NAME,
            state.schema_version(),
            path.display(),
            PortManagedTargets::EXPECTED_VERSION
        )));
    }
    Ok(PortManagedTargetsSnapshot {
        files: state.files,
        committed_tx_id: state.committed_tx_id,
        raw_bytes: Some(bytes),
    })
}

#[cfg(test)]
fn save_port_managed_targets(gitdir: &Path, files: BTreeSet<String>) -> Result<(), GroveError> {
    save_port_managed_targets_with_tx(gitdir, files, None)
}

fn save_port_managed_targets_with_tx(
    gitdir: &Path,
    files: BTreeSet<String>,
    committed_tx_id: Option<String>,
) -> Result<(), GroveError> {
    let path = gitdir.join(PORT_TARGETS_FILE);
    let state = PortManagedTargets {
        version: STATE_SCHEMA_VERSION,
        files,
        committed_tx_id,
    };
    write_json_atomic(&path, &state, 0o600)
}

struct PatchedEnvResult {
    new_bytes: Vec<u8>,
    shadowed_keys: Vec<String>,
    unshadowed_keys: Vec<String>,
}

fn compute_patched_env_bytes(
    existing_bytes: &[u8],
    rel: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<PatchedEnvResult, GroveError> {
    let (body_lines, _) = strip_managed_port_blocks(existing_bytes);
    let mut processed_body = Vec::with_capacity(existing_bytes.len());
    let mut shadowed_keys = Vec::new();
    let mut unshadowed_keys = Vec::new();
    let mut in_quote: Option<u8> = None;
    let mut shadowed_multiline: Option<(u8, bool)> = None;
    let mut shadowing_new_multiline: Option<u8> = None;

    for line in body_lines {
        if in_quote.is_some() {
            processed_body.extend_from_slice(line);
            advance_dotenv_quote_state(trim_line_endings(line), &mut in_quote);
            continue;
        }

        if let Some((q, keep_shadowed)) = shadowed_multiline {
            if let Some(orig) = line.strip_prefix(SHADOWED_LINE_PREFIX) {
                let mut q_opt = Some(q);
                advance_dotenv_quote_state(trim_line_endings(orig), &mut q_opt);
                shadowed_multiline = q_opt.map(|next_q| (next_q, keep_shadowed));
                if keep_shadowed {
                    processed_body.extend_from_slice(line);
                } else {
                    processed_body.extend_from_slice(orig);
                }
                continue;
            } else {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing to patch {} with unclosed multiline quote",
                    rel.display()
                )));
            }
        }

        if shadowing_new_multiline.is_some() {
            processed_body.extend_from_slice(SHADOWED_LINE_PREFIX);
            processed_body.extend_from_slice(line);
            advance_dotenv_quote_state(trim_line_endings(line), &mut shadowing_new_multiline);
            continue;
        }

        if let Some(orig) = line.strip_prefix(SHADOWED_LINE_PREFIX) {
            if let Some((key, val)) = parse_env_assignment(orig) {
                let mut q_opt = None;
                advance_dotenv_quote_state(val, &mut q_opt);
                if vars.contains_key(key) {
                    processed_body.extend_from_slice(line);
                    shadowed_keys.push(key.to_string());
                    shadowed_multiline = q_opt.map(|q| (q, true));
                } else {
                    processed_body.extend_from_slice(orig);
                    unshadowed_keys.push(key.to_string());
                    shadowed_multiline = q_opt.map(|q| (q, false));
                }
            } else {
                processed_body.extend_from_slice(line);
            }
        } else if let Some((key, val)) = parse_env_assignment(line) {
            let mut q_opt = None;
            advance_dotenv_quote_state(val, &mut q_opt);
            if vars.contains_key(key) {
                processed_body.extend_from_slice(SHADOWED_LINE_PREFIX);
                processed_body.extend_from_slice(line);
                shadowed_keys.push(key.to_string());
                shadowing_new_multiline = q_opt;
            } else {
                processed_body.extend_from_slice(line);
                in_quote = q_opt;
            }
        } else {
            processed_body.extend_from_slice(line);
        }
    }

    if in_quote.is_some() || shadowed_multiline.is_some() || shadowing_new_multiline.is_some() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to patch {} with unclosed multiline quote",
            rel.display()
        )));
    }

    let mut new_bytes = Vec::with_capacity(processed_body.len() + 128);
    if !vars.is_empty() {
        new_bytes.extend_from_slice(PORT_BLOCK_START);
        new_bytes.push(b'\n');
        for (k, v) in vars {
            new_bytes.extend_from_slice(k.as_bytes());
            new_bytes.push(b'=');
            new_bytes.extend_from_slice(v.as_bytes());
            new_bytes.push(b'\n');
        }
        new_bytes.extend_from_slice(PORT_BLOCK_END);
        new_bytes.push(b'\n');
        if !processed_body.is_empty() {
            new_bytes.push(b'\n');
            new_bytes.extend_from_slice(&processed_body);
        }
    } else {
        new_bytes.extend_from_slice(&processed_body);
    }

    Ok(PatchedEnvResult {
        new_bytes,
        shadowed_keys,
        unshadowed_keys,
    })
}

fn worktree_patch_targets(assignment: &SlotAssignment) -> Vec<(PathBuf, BTreeMap<String, String>)> {
    if assignment.rendered_files.is_empty() {
        vec![(PathBuf::from(".env.local"), assignment.vars_as_strings())]
    } else {
        assignment
            .rendered_files
            .iter()
            .map(|(rel, vars)| (PathBuf::from(rel), vars.clone()))
            .collect()
    }
}

fn preflight_patch_worktree_env_files(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
) -> Result<(), GroveError> {
    let _ = plan_worktree_env_patch(git, worktree_path, gitdir, assignment, env_config)?;
    Ok(())
}

/// Patches a `.env*` file beneath `root` via [`SafeRoot`] (`is_secret: true` with `secret_mode`):
/// - Top-inserts `# >>> grove managed ports >>> ... # <<< grove managed ports <<<`
/// - Shadows conflicting `KEY=...` and `export KEY=...` lines below as
///   `# [grove-shadowed] <original line>` (respecting multiline quoted dotenv values)
/// - Uncomments previously shadowed lines when a key leaves `vars`
/// - Preserves normalized SHA-256 (patching a missing file yields `sha256("")`).
pub fn patch_managed_env_file(
    root: &SafeRoot,
    rel: &Path,
    vars: &BTreeMap<String, String>,
    secret_mode: u32,
) -> Result<PatchOutcome, GroveError> {
    for (k, v) in vars {
        validate_port_env_key(k)?;
        if v.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
            return Err(GroveError::SafetyRefusal(format!(
                "managed env value for '{k}' contains newline or NUL byte"
            )));
        }
    }

    let (created_new, existing_bytes) = match root.lstat(rel)? {
        None => (true, Vec::new()),
        Some(entry) => {
            if entry.is_symlink {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlink at managed env file {}",
                    rel.display()
                )));
            }
            if entry.is_dir {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing directory at managed env file {}",
                    rel.display()
                )));
            }
            (false, root.read_capped(rel, MAX_ENV_FILE_BYTES)?)
        }
    };

    let PatchedEnvResult {
        new_bytes,
        shadowed_keys,
        unshadowed_keys,
    } = compute_patched_env_bytes(&existing_bytes, rel, vars)?;

    let changed = created_new || new_bytes != existing_bytes;
    if changed {
        root.write_atomic_replace(rel, &new_bytes, secret_mode, true)?;
    }

    let normalized = normalize_env_bytes(&new_bytes);
    let normalized_sha256 = sha256_hex(&normalized);

    Ok(PatchOutcome {
        path: rel.to_path_buf(),
        created_new,
        changed,
        normalized_sha256,
        shadowed_keys,
        unshadowed_keys,
    })
}

const PORT_PATCH_RECOVERY_FILE: &str = "grove-port-patch-recovery.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PortPatchRecoveryJournal {
    pub version: u32,
    pub target_slot: u16,
    #[serde(default)]
    pub entries: Vec<PortPatchRecoveryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub synthesized_managed_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PortPatchRecoveryEntry {
    pub rel_key: String,
    pub existed: bool,
    pub secret_mode: u32,
    #[serde(default)]
    pub original_bytes_hex: Option<String>,
    pub new_bytes_hex: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cleanup: bool,
}

impl VersionedState for PortPatchRecoveryJournal {
    const SCHEMA_NAME: &'static str = PORT_PATCH_RECOVERY_FILE;
    fn schema_version(&self) -> u32 {
        self.version
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlannedEnvAction {
    Write,
    Unlink,
}

struct PlannedEnvWrite {
    rel: PathBuf,
    rel_key: String,
    action: PlannedEnvAction,
    created_new: bool,
    changed: bool,
    original_bytes: Option<Vec<u8>>,
    new_bytes: Vec<u8>,
    normalized_sha256: String,
    shadowed_keys: Vec<String>,
    unshadowed_keys: Vec<String>,
    is_active_target: bool,
}

struct PlannedWorktreeEnvPatch {
    secret_mode: u32,
    wt_root: SafeRoot,
    gitdir_root: SafeRoot,
    recovery_path: PathBuf,
    prior_recovery_bytes: Option<Vec<u8>>,
    orig_sums_opt: Option<LocalSums>,
    prev_managed: BTreeSet<String>,
    prior_managed_targets_bytes: Option<Vec<u8>>,
    active_managed: BTreeSet<String>,
    planned: Vec<PlannedEnvWrite>,
    skipped_clean_retired_targets: Vec<PathBuf>,
    tx_id: Option<String>,
    recovery_journal_bytes: Option<Vec<u8>>,
}

enum PatchRollbackError {
    RolledBack {
        cause: GroveError,
    },
    RollbackFailed {
        cause: GroveError,
        rollback_errors: Vec<String>,
        recovery_path: PathBuf,
    },
    CommittedJournalCleanupFailed {
        cause: GroveError,
        recovery_path: PathBuf,
    },
}

fn next_recovery_tx_id() -> String {
    static TX_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = TX_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}-{:x}-{:x}", std::process::id(), nanos, seq)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, GroveError> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(GroveError::Operational(
            "invalid recovery journal hex length (odd number of hex digits)".into(),
        ));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = decode_hex_nibble(hi_b)?;
        let lo = decode_hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, GroveError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(GroveError::Operational(format!(
            "invalid hex byte 0x{b:02x} in recovery journal"
        ))),
    }
}

fn serialize_recovery_journal(
    journal: &PortPatchRecoveryJournal,
    recovery_path: &Path,
) -> Result<Vec<u8>, GroveError> {
    if journal.schema_version() != PortPatchRecoveryJournal::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "refusing to write unsupported {} schema version {} to {} (expected {})",
            PortPatchRecoveryJournal::SCHEMA_NAME,
            journal.schema_version(),
            recovery_path.display(),
            PortPatchRecoveryJournal::EXPECTED_VERSION
        )));
    }
    let mut bytes = serde_json::to_vec_pretty(journal).map_err(|err| {
        GroveError::Operational(format!(
            "failed to serialize {} for {}: {err}",
            PortPatchRecoveryJournal::SCHEMA_NAME,
            recovery_path.display()
        ))
    })?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_RECOVERY_JOURNAL_BYTES {
        return Err(GroveError::Operational(format!(
            "planned recovery journal {} is {} bytes, exceeding the {} byte safety cap; aborting before modifying any dotenv file",
            recovery_path.display(),
            bytes.len(),
            MAX_RECOVERY_JOURNAL_BYTES
        )));
    }
    Ok(bytes)
}

fn parse_recovery_journal(
    bytes: &[u8],
    recovery_path: &Path,
) -> Result<PortPatchRecoveryJournal, GroveError> {
    let journal: PortPatchRecoveryJournal = serde_json::from_slice(bytes).map_err(|err| {
        GroveError::Operational(format!(
            "invalid {} JSON at {}: {err}",
            PortPatchRecoveryJournal::SCHEMA_NAME,
            recovery_path.display()
        ))
    })?;
    if journal.schema_version() != PortPatchRecoveryJournal::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "unsupported {} schema version {} at {} (expected {})",
            PortPatchRecoveryJournal::SCHEMA_NAME,
            journal.schema_version(),
            recovery_path.display(),
            PortPatchRecoveryJournal::EXPECTED_VERSION
        )));
    }
    Ok(journal)
}

fn plan_managed_env_write(
    root: &SafeRoot,
    rel: PathBuf,
    rel_key: String,
    vars: &BTreeMap<String, String>,
    is_active_target: bool,
) -> Result<PlannedEnvWrite, GroveError> {
    for (k, v) in vars {
        validate_port_env_key(k)?;
        if v.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
            return Err(GroveError::SafetyRefusal(format!(
                "managed env value for '{k}' contains newline or NUL byte"
            )));
        }
    }

    let (created_new, original_bytes, existing_bytes) = match root.lstat(&rel)? {
        None => (true, None, Vec::new()),
        Some(entry) => {
            if entry.is_symlink {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing symlink at managed env file {}",
                    rel.display()
                )));
            }
            if entry.is_dir {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing directory at managed env file {}",
                    rel.display()
                )));
            }
            let bytes = root.read_capped(&rel, MAX_ENV_FILE_BYTES)?;
            (false, Some(bytes.clone()), bytes)
        }
    };

    let PatchedEnvResult {
        new_bytes,
        shadowed_keys,
        unshadowed_keys,
    } = compute_patched_env_bytes(&existing_bytes, &rel, vars)?;

    let changed = created_new || new_bytes != existing_bytes;
    let normalized = normalize_env_bytes(&new_bytes);
    let normalized_sha256 = sha256_hex(&normalized);

    Ok(PlannedEnvWrite {
        rel,
        rel_key,
        action: PlannedEnvAction::Write,
        created_new,
        changed,
        original_bytes,
        new_bytes,
        normalized_sha256,
        shadowed_keys,
        unshadowed_keys,
        is_active_target,
    })
}

fn plan_incoming_journal_reconciliation(
    git: &GitRunner,
    worktree_path: &Path,
    wt_root: &SafeRoot,
    rel_key: &str,
    entry: &PortPatchRecoveryEntry,
    env_config: &EnvConfig,
) -> Result<Option<PlannedEnvWrite>, GroveError> {
    let rel = PathBuf::from(rel_key);
    validate_ports_file_path(&rel, Some(env_config)).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal target {}: {err}",
            rel.display()
        ))
    })?;

    let original_bytes = match (entry.existed, entry.original_bytes_hex.as_deref()) {
        (true, Some(hex)) => Some(hex_to_bytes(hex)?),
        (false, None) => None,
        (true, None) => {
            return Err(GroveError::Operational(format!(
                "invalid recovery journal entry for {}: existed=true without original_bytes_hex",
                rel.display()
            )));
        }
        (false, Some(_)) => {
            return Err(GroveError::Operational(format!(
                "invalid recovery journal entry for {}: existed=false with original_bytes_hex",
                rel.display()
            )));
        }
    };
    let journal_new_bytes = hex_to_bytes(&entry.new_bytes_hex)?;

    let Some(stat) = wt_root.lstat(&rel)? else {
        // Target no longer exists on disk, so it cannot reference any unresolved slot.
        return Ok(None);
    };
    if stat.is_symlink {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal target {}: target is a symlink",
            rel.display()
        )));
    }
    if stat.is_dir {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal target {}: target is a directory",
            rel.display()
        )));
    }
    if is_tracked_in_worktree(git, worktree_path, &rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal target {}: file is tracked in Git",
            rel.display()
        )));
    }
    if !is_gitignored_in_worktree(git, worktree_path, &rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal target {}: file is not gitignored",
            rel.display()
        )));
    }

    let current_bytes = wt_root.read_capped(&rel, MAX_ENV_FILE_BYTES)?;
    let (_, has_managed_block) = strip_managed_port_blocks(&current_bytes);

    // 1. Exact match to a Grove-created file from the unresolved transaction: unlink it.
    if !entry.existed && !entry.removed && !entry.cleanup && current_bytes == journal_new_bytes {
        return Ok(Some(PlannedEnvWrite {
            rel,
            rel_key: rel_key.to_string(),
            action: PlannedEnvAction::Unlink,
            created_new: false,
            changed: true,
            original_bytes: Some(current_bytes),
            new_bytes: Vec::new(),
            normalized_sha256: sha256_hex(b""),
            shadowed_keys: Vec::new(),
            unshadowed_keys: Vec::new(),
            is_active_target: false,
        }));
    }

    // 2. File still carries a Grove managed port block: strip it (or unlink if Grove created
    //    the file and only the managed block remained).
    if has_managed_block {
        let PatchedEnvResult {
            new_bytes,
            shadowed_keys,
            unshadowed_keys,
        } = compute_patched_env_bytes(&current_bytes, &rel, &BTreeMap::new())?;
        if (!entry.existed || entry.removed) && new_bytes.is_empty() {
            return Ok(Some(PlannedEnvWrite {
                rel,
                rel_key: rel_key.to_string(),
                action: PlannedEnvAction::Unlink,
                created_new: false,
                changed: true,
                original_bytes: Some(current_bytes),
                new_bytes: Vec::new(),
                normalized_sha256: sha256_hex(b""),
                shadowed_keys,
                unshadowed_keys,
                is_active_target: false,
            }));
        }
        let normalized = normalize_env_bytes(&new_bytes);
        let normalized_sha256 = sha256_hex(&normalized);
        return Ok(Some(PlannedEnvWrite {
            rel,
            rel_key: rel_key.to_string(),
            action: PlannedEnvAction::Write,
            created_new: false,
            changed: true,
            original_bytes: Some(current_bytes),
            new_bytes,
            normalized_sha256,
            shadowed_keys,
            unshadowed_keys,
            is_active_target: false,
        }));
    }

    // 3. Completed cleanup write whose journal had not yet been removed before interruption.
    if entry.cleanup && !entry.removed && current_bytes == journal_new_bytes {
        return Ok(None);
    }

    // 4. Pre-existing file with no managed port block that already matches pre-patch bytes.
    if entry.existed
        && !entry.removed
        && original_bytes.as_deref() == Some(current_bytes.as_slice())
    {
        return Ok(None);
    }

    // 5. Externally modified beyond what Grove can safely reconcile: retain journal & slots.
    Err(GroveError::Operational(format!(
        "cannot safely reconcile recovery journal target {}: file was modified externally and no longer has a Grove managed port block; retaining recovery state and pending slot reservations",
        rel.display()
    )))
}

fn plan_incoming_managed_target_reconciliation(
    git: &GitRunner,
    worktree_path: &Path,
    wt_root: &SafeRoot,
    rel_key: &str,
    orig_sums: Option<&LocalSums>,
    incoming_synthesized_targets: &BTreeSet<String>,
    env_config: &EnvConfig,
) -> Result<Option<PlannedEnvWrite>, GroveError> {
    let rel = PathBuf::from(rel_key);
    validate_ports_file_path(&rel, Some(env_config)).map_err(|err| {
        GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal managed target {}: {err}",
            rel.display()
        ))
    })?;

    let Some(stat) = wt_root.lstat(&rel)? else {
        return Ok(None);
    };
    if stat.is_symlink {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal managed target {}: target is a symlink",
            rel.display()
        )));
    }
    if stat.is_dir {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal managed target {}: target is a directory",
            rel.display()
        )));
    }
    if is_tracked_in_worktree(git, worktree_path, &rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal managed target {}: file is tracked in Git",
            rel.display()
        )));
    }
    if !is_gitignored_in_worktree(git, worktree_path, &rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "cannot safely reconcile recovery journal managed target {}: file is not gitignored",
            rel.display()
        )));
    }

    let current_bytes = wt_root.read_capped(&rel, MAX_ENV_FILE_BYTES)?;
    let (_, has_managed_block) = strip_managed_port_blocks(&current_bytes);
    if !has_managed_block {
        return Ok(None);
    }

    let PatchedEnvResult {
        new_bytes,
        shadowed_keys,
        unshadowed_keys,
    } = compute_patched_env_bytes(&current_bytes, &rel, &BTreeMap::new())?;
    let known_synthesized = incoming_synthesized_targets.contains(rel_key)
        || orig_sums
            .and_then(|s| s.files.get(rel_key))
            .is_some_and(|entry| entry.synthesized);
    if new_bytes.is_empty() && known_synthesized {
        return Ok(Some(PlannedEnvWrite {
            rel,
            rel_key: rel_key.to_string(),
            action: PlannedEnvAction::Unlink,
            created_new: false,
            changed: true,
            original_bytes: Some(current_bytes),
            new_bytes: Vec::new(),
            normalized_sha256: sha256_hex(b""),
            shadowed_keys,
            unshadowed_keys,
            is_active_target: false,
        }));
    }
    let normalized = normalize_env_bytes(&new_bytes);
    let normalized_sha256 = sha256_hex(&normalized);
    Ok(Some(PlannedEnvWrite {
        rel,
        rel_key: rel_key.to_string(),
        action: PlannedEnvAction::Write,
        created_new: false,
        changed: true,
        original_bytes: Some(current_bytes),
        new_bytes,
        normalized_sha256,
        shadowed_keys,
        unshadowed_keys,
        is_active_target: false,
    }))
}

fn plan_worktree_env_patch(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
) -> Result<PlannedWorktreeEnvPatch, GroveError> {
    let secret_mode = env_config.parsed_secret_mode()?;
    let wt_root = SafeRoot::open(worktree_path)?;
    let gitdir_root = SafeRoot::open(gitdir)?;
    let sums_path = gitdir.join("grove-local-sums.json");
    let orig_sums_opt = read_json_optional::<LocalSums>(&sums_path)?;
    let recovery_path = gitdir.join(PORT_PATCH_RECOVERY_FILE);
    let prior_recovery_bytes = read_optional_recovery_journal_bytes(&gitdir_root)?;

    let PortManagedTargetsSnapshot {
        files: prev_managed,
        committed_tx_id: prev_committed_tx_id,
        raw_bytes: prior_managed_targets_bytes,
    } = read_port_managed_targets_snapshot(&gitdir_root, gitdir)?;

    let incoming_journal = match prior_recovery_bytes.as_deref() {
        Some(bytes) => Some(parse_recovery_journal(bytes, &recovery_path)?),
        None => None,
    };
    let incoming_journal_committed = incoming_journal.as_ref().is_some_and(|journal| {
        journal.committed || (journal.tx_id.is_some() && journal.tx_id == prev_committed_tx_id)
    });
    let mut incoming_entries: BTreeMap<String, &PortPatchRecoveryEntry> = BTreeMap::new();
    let mut incoming_managed_targets: BTreeSet<String> = BTreeSet::new();
    let mut incoming_synthesized_targets: BTreeSet<String> = BTreeSet::new();
    if let Some(ref journal) = incoming_journal {
        if !incoming_journal_committed {
            for entry in &journal.entries {
                let norm_key = normalize_rel_key(Path::new(&entry.rel_key))?;
                if incoming_entries.insert(norm_key.clone(), entry).is_some() {
                    return Err(GroveError::Operational(format!(
                        "invalid recovery journal at {}: duplicate entry for '{}'",
                        recovery_path.display(),
                        norm_key
                    )));
                }
                if !entry.existed || entry.removed {
                    incoming_synthesized_targets.insert(norm_key.clone());
                }
                incoming_managed_targets.insert(norm_key);
            }
            for target in &journal.managed_targets {
                let norm_key = normalize_rel_key(Path::new(target))?;
                incoming_managed_targets.insert(norm_key);
            }
            for target in &journal.synthesized_managed_targets {
                let norm_key = normalize_rel_key(Path::new(target))?;
                incoming_synthesized_targets.insert(norm_key);
            }
        }
    }

    let mut active_managed = BTreeSet::new();
    let mut planned = Vec::new();
    let mut skipped_clean_retired_targets = Vec::new();

    for (rel, vars) in worktree_patch_targets(assignment) {
        validate_ports_file_path(&rel, Some(env_config))?;

        if is_tracked_in_worktree(git, worktree_path, &rel)? {
            continue;
        }
        if !is_gitignored_in_worktree(git, worktree_path, &rel)? {
            continue;
        }

        let rel_key = normalize_rel_key(&rel)?;
        let item = plan_managed_env_write(&wt_root, rel, rel_key.clone(), &vars, true)?;
        active_managed.insert(rel_key);
        planned.push(item);
    }

    for old_key in &prev_managed {
        if active_managed.contains(old_key) || incoming_managed_targets.contains(old_key) {
            continue;
        }
        let old_rel = PathBuf::from(old_key);
        let Some(entry) = wt_root.lstat(&old_rel)? else {
            skipped_clean_retired_targets.push(old_rel);
            continue;
        };
        let cleanup_blocked_reason = if entry.is_symlink {
            Some("target is now a symlink")
        } else if entry.is_dir {
            Some("target is now a directory")
        } else if validate_ports_file_path(&old_rel, Some(env_config)).is_err() {
            Some("target is now blocked by denylist or invalid path")
        } else if is_tracked_in_worktree(git, worktree_path, &old_rel)? {
            Some("target is now tracked in Git")
        } else if !is_gitignored_in_worktree(git, worktree_path, &old_rel)? {
            Some("target is no longer gitignored")
        } else {
            None
        };
        if let Some(reason) = cleanup_blocked_reason {
            if entry.is_symlink || entry.is_dir {
                return Err(GroveError::Operational(format!(
                    "cannot clean formerly managed port target `{old_key}` ({reason}); keeping prior slot reservation until resolved"
                )));
            }
            let current_bytes = wt_root.read_capped(&old_rel, MAX_ENV_FILE_BYTES)?;
            let (_, has_managed_block) = strip_managed_port_blocks(&current_bytes);
            if has_managed_block {
                return Err(GroveError::Operational(format!(
                    "cannot clean formerly managed port target `{old_key}` ({reason}) while it still contains a Grove managed port block; untrack/ignore or remove the managed block before releasing the old slot"
                )));
            }
            skipped_clean_retired_targets.push(old_rel);
            continue;
        }
        let item =
            plan_managed_env_write(&wt_root, old_rel, old_key.clone(), &BTreeMap::new(), false)?;
        if !item.changed {
            skipped_clean_retired_targets.push(item.rel.clone());
        }
        planned.push(item);
    }

    // Reconcile any targets recorded in an incoming recovery journal that are not already
    // actively managed by the current assignment before allowing recovery state or old
    // pending slots to be cleared.
    for (journal_key, entry) in &incoming_entries {
        if active_managed.contains(journal_key) {
            continue;
        }
        match plan_incoming_journal_reconciliation(
            git,
            worktree_path,
            &wt_root,
            journal_key,
            entry,
            env_config,
        )? {
            Some(item) => {
                if !item.changed {
                    skipped_clean_retired_targets.push(item.rel.clone());
                }
                planned.push(item);
            }
            None => {
                skipped_clean_retired_targets.push(PathBuf::from(journal_key));
            }
        }
    }
    for managed_key in &incoming_managed_targets {
        if active_managed.contains(managed_key) || incoming_entries.contains_key(managed_key) {
            continue;
        }
        match plan_incoming_managed_target_reconciliation(
            git,
            worktree_path,
            &wt_root,
            managed_key,
            orig_sums_opt.as_ref(),
            &incoming_synthesized_targets,
            env_config,
        )? {
            Some(item) => {
                if !item.changed {
                    skipped_clean_retired_targets.push(item.rel.clone());
                }
                planned.push(item);
            }
            None => {
                skipped_clean_retired_targets.push(PathBuf::from(managed_key));
            }
        }
    }

    let recovery_entries: Vec<PortPatchRecoveryEntry> = planned
        .iter()
        .filter(|item| item.changed)
        .map(|item| PortPatchRecoveryEntry {
            rel_key: item.rel_key.clone(),
            existed: !item.created_new,
            secret_mode,
            original_bytes_hex: item.original_bytes.as_deref().map(bytes_to_hex),
            new_bytes_hex: bytes_to_hex(&item.new_bytes),
            removed: item.action == PlannedEnvAction::Unlink,
            cleanup: !item.is_active_target,
        })
        .collect();
    let mut journal_managed_targets: BTreeSet<String> = active_managed.clone();
    journal_managed_targets.extend(incoming_managed_targets);
    let mut journal_synthesized_managed_targets: BTreeSet<String> = BTreeSet::new();
    for item in &planned {
        if item.created_new || item.action == PlannedEnvAction::Unlink {
            journal_synthesized_managed_targets.insert(item.rel_key.clone());
        }
    }
    for key in &journal_managed_targets {
        if incoming_synthesized_targets.contains(key)
            || orig_sums_opt
                .as_ref()
                .and_then(|s| s.files.get(key))
                .is_some_and(|e| e.synthesized)
        {
            journal_synthesized_managed_targets.insert(key.clone());
        }
    }
    let managed_targets_changed = active_managed != prev_managed;
    let has_uncommitted_prior_recovery =
        prior_recovery_bytes.is_some() && !incoming_journal_committed;

    let (tx_id, recovery_journal_bytes) = if recovery_entries.is_empty()
        && !has_uncommitted_prior_recovery
        && !managed_targets_changed
    {
        (None, None)
    } else {
        let tx_id = next_recovery_tx_id();
        let journal = PortPatchRecoveryJournal {
            version: STATE_SCHEMA_VERSION,
            target_slot: assignment.slot,
            entries: recovery_entries,
            managed_targets: journal_managed_targets.into_iter().collect(),
            synthesized_managed_targets: journal_synthesized_managed_targets.into_iter().collect(),
            committed: false,
            tx_id: Some(tx_id.clone()),
        };
        (
            Some(tx_id),
            Some(serialize_recovery_journal(&journal, &recovery_path)?),
        )
    };

    Ok(PlannedWorktreeEnvPatch {
        secret_mode,
        wt_root,
        gitdir_root,
        recovery_path,
        prior_recovery_bytes,
        orig_sums_opt,
        prev_managed,
        prior_managed_targets_bytes,
        active_managed,
        planned,
        skipped_clean_retired_targets,
        tx_id,
        recovery_journal_bytes,
    })
}

fn rollback_published_env_writes(
    git: &GitRunner,
    worktree_path: &Path,
    wt_root: &SafeRoot,
    planned: &[PlannedEnvWrite],
    published_indices: &[usize],
    secret_mode: u32,
) -> Vec<String> {
    let mut errors = Vec::new();
    for &idx in published_indices.iter().rev() {
        let item = &planned[idx];
        match item.action {
            PlannedEnvAction::Write => {
                // Verify the on-disk target still matches the exact bytes published by this
                // transaction before restoring or unlinking it so external edits made after
                // publication are never overwritten or deleted.
                let current = match wt_root.lstat(&item.rel) {
                    Ok(Some(entry)) if entry.is_symlink => {
                        errors.push(format!(
                            "{}: target became a symlink after publication; leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                    Ok(Some(entry)) if entry.is_dir => {
                        errors.push(format!(
                            "{}: target became a directory after publication; leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                    Ok(Some(_)) => match wt_root.read_capped(&item.rel, MAX_ENV_FILE_BYTES) {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            errors.push(format!(
                                "{}: could not verify published content before rollback ({err}); leaving unresolved",
                                item.rel.display()
                            ));
                            continue;
                        }
                    },
                    Ok(None) => {
                        errors.push(format!(
                            "{}: target was removed after publication; leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                    Err(err) => {
                        errors.push(format!(
                            "{}: could not inspect target before rollback ({err}); leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                };
                if current != item.new_bytes {
                    errors.push(format!(
                        "{}: target was modified externally after publication; refusing to overwrite or unlink and leaving unresolved",
                        item.rel.display()
                    ));
                    continue;
                }
                if let Err(err) = verify_target_git_eligible(git, worktree_path, &item.rel) {
                    errors.push(format!("{}: {err}; leaving unresolved", item.rel.display()));
                    continue;
                }
                // POSIX `renameat`/`unlinkat` cannot atomically combine the verification read above
                // with the subsequent restore/unlink against a concurrent external editor save landing
                // in the narrow window between them; this check protects against edits observed before
                // rollback executes.
                let res = match item.original_bytes.as_ref() {
                    Some(orig) => wt_root.write_atomic_replace(&item.rel, orig, secret_mode, true),
                    None => wt_root.unlink_file_beneath(&item.rel),
                };
                if let Err(err) = res {
                    errors.push(format!("{}: {err}", item.rel.display()));
                }
            }
            PlannedEnvAction::Unlink => {
                // Verify the unlinked target is still absent before restoring its pre-unlink
                // bytes so a concurrently recreated file is never overwritten.
                match wt_root.lstat(&item.rel) {
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        errors.push(format!(
                            "{}: target was recreated after unlink; refusing to overwrite and leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                    Err(err) => {
                        errors.push(format!(
                            "{}: could not inspect unlinked target before rollback ({err}); leaving unresolved",
                            item.rel.display()
                        ));
                        continue;
                    }
                }
                let Some(orig) = item.original_bytes.as_ref() else {
                    errors.push(format!(
                        "{}: missing original bytes for unlinked target; leaving unresolved",
                        item.rel.display()
                    ));
                    continue;
                };
                if let Err(err) = verify_target_git_eligible(git, worktree_path, &item.rel) {
                    errors.push(format!("{}: {err}; leaving unresolved", item.rel.display()));
                    continue;
                }
                match wt_root.write_atomic_noreplace(&item.rel, orig, secret_mode, true) {
                    Ok(WriteOutcome::Created) => {}
                    Ok(WriteOutcome::AlreadyExists) => {
                        errors.push(format!(
                            "{}: target was concurrently recreated during rollback; leaving unresolved",
                            item.rel.display()
                        ));
                    }
                    Err(err) => {
                        errors.push(format!("{}: {err}", item.rel.display()));
                    }
                }
            }
        }
    }
    errors
}

fn read_optional_recovery_journal_bytes(
    gitdir_root: &SafeRoot,
) -> Result<Option<Vec<u8>>, GroveError> {
    let rel = Path::new(PORT_PATCH_RECOVERY_FILE);
    match gitdir_root.lstat(rel)? {
        None => Ok(None),
        Some(entry) => {
            if entry.is_symlink || entry.is_dir {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing non-regular recovery journal at {}",
                    gitdir_root.root_path().join(rel).display()
                )));
            }
            Ok(Some(
                gitdir_root.read_capped(rel, MAX_RECOVERY_JOURNAL_BYTES)?,
            ))
        }
    }
}

fn finalize_rollback_recovery_journal(
    gitdir_root: &SafeRoot,
    recovery_path: &Path,
    wrote_recovery_journal: bool,
    prior_recovery_bytes: Option<&[u8]>,
    rollback_errors: &mut Vec<String>,
) {
    if !rollback_errors.is_empty() || !wrote_recovery_journal {
        return;
    }
    match prior_recovery_bytes {
        Some(orig_bytes) => {
            if let Err(err) = gitdir_root.write_atomic_replace(
                Path::new(PORT_PATCH_RECOVERY_FILE),
                orig_bytes,
                0o600,
                true,
            ) {
                rollback_errors.push(format!("{}: {err}", recovery_path.display()));
            }
        }
        None => {
            if let Err(err) = gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)) {
                rollback_errors.push(format!("{}: {err}", recovery_path.display()));
            }
        }
    }
}

fn verify_target_git_eligible(
    git: &GitRunner,
    worktree_path: &Path,
    rel: &Path,
) -> Result<(), GroveError> {
    if is_tracked_in_worktree(git, worktree_path, rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to modify {}: target became tracked in Git after planning",
            rel.display()
        )));
    }
    if !is_gitignored_in_worktree(git, worktree_path, rel)? {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to modify {}: target is no longer gitignored after planning",
            rel.display()
        )));
    }
    Ok(())
}

fn verify_existing_target_unchanged(
    wt_root: &SafeRoot,
    rel: &Path,
    expected_bytes: &[u8],
) -> Result<(), GroveError> {
    match wt_root.lstat(rel)? {
        Some(entry) if entry.is_symlink => Err(GroveError::SafetyRefusal(format!(
            "refusing to replace {}: target changed to a symlink after planning",
            rel.display()
        ))),
        Some(entry) if entry.is_dir => Err(GroveError::SafetyRefusal(format!(
            "refusing to replace {}: target changed to a directory after planning",
            rel.display()
        ))),
        Some(_) => {
            let current = wt_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
            if current != expected_bytes {
                return Err(GroveError::Operational(format!(
                    "refusing to replace {}: target changed after planning",
                    rel.display()
                )));
            }
            Ok(())
        }
        None => Err(GroveError::Operational(format!(
            "refusing to replace {}: target was removed after planning",
            rel.display()
        ))),
    }
}

fn verify_active_target_still_matches(
    git: &GitRunner,
    worktree_path: &Path,
    wt_root: &SafeRoot,
    rel: &Path,
    expected_bytes: &[u8],
) -> Result<(), GroveError> {
    match wt_root.lstat(rel)? {
        None => Err(GroveError::Operational(format!(
            "cannot commit managed port target `{}`: target was removed after planning; preserving recovery state until resolved",
            rel.display()
        ))),
        Some(entry) if entry.is_symlink => Err(GroveError::SafetyRefusal(format!(
            "cannot commit managed port target `{}`: target became a symlink after planning; preserving recovery state until resolved",
            rel.display()
        ))),
        Some(entry) if entry.is_dir => Err(GroveError::SafetyRefusal(format!(
            "cannot commit managed port target `{}`: target became a directory after planning; preserving recovery state until resolved",
            rel.display()
        ))),
        Some(_) => {
            verify_target_git_eligible(git, worktree_path, rel)?;
            let current_bytes = wt_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
            if current_bytes != expected_bytes {
                return Err(GroveError::Operational(format!(
                    "cannot commit managed port target `{}`: target changed after planning and no longer matches the planned port assignment; preserving recovery state until resolved",
                    rel.display()
                )));
            }
            Ok(())
        }
    }
}

fn verify_retired_target_still_clean(wt_root: &SafeRoot, rel: &Path) -> Result<(), GroveError> {
    match wt_root.lstat(rel)? {
        None => Ok(()),
        Some(entry) if entry.is_symlink => Err(GroveError::Operational(format!(
            "cannot drop formerly managed port target `{}`: target became a symlink after planning; keeping prior slot reservation until resolved",
            rel.display()
        ))),
        Some(entry) if entry.is_dir => Err(GroveError::Operational(format!(
            "cannot drop formerly managed port target `{}`: target became a directory after planning; keeping prior slot reservation until resolved",
            rel.display()
        ))),
        Some(_) => {
            let current_bytes = wt_root.read_capped(rel, MAX_ENV_FILE_BYTES)?;
            let (_, has_managed_block) = strip_managed_port_blocks(&current_bytes);
            if has_managed_block {
                return Err(GroveError::Operational(format!(
                    "cannot drop formerly managed port target `{}`: a Grove managed port block reappeared after planning; untrack/ignore or remove the managed block before releasing the old slot",
                    rel.display()
                )));
            }
            Ok(())
        }
    }
}

fn verify_unlinked_cleanup_target_still_absent(
    wt_root: &SafeRoot,
    rel: &Path,
) -> Result<(), GroveError> {
    match wt_root.lstat(rel)? {
        None => Ok(()),
        Some(entry) if entry.is_symlink => Err(GroveError::Operational(format!(
            "cannot drop formerly managed port target `{}`: target reappeared as a symlink after cleanup unlink; keeping prior slot reservation until resolved",
            rel.display()
        ))),
        Some(entry) if entry.is_dir => Err(GroveError::Operational(format!(
            "cannot drop formerly managed port target `{}`: target reappeared as a directory after cleanup unlink; keeping prior slot reservation until resolved",
            rel.display()
        ))),
        Some(_) => Err(GroveError::Operational(format!(
            "cannot drop formerly managed port target `{}`: target reappeared after cleanup unlink; keeping prior slot reservation until resolved",
            rel.display()
        ))),
    }
}

/// Patches all managed `.env*` files for `assignment` in `worktree_path` and updates
/// `<gitdir>/grove-local-sums.json` (§6.5).
///
/// - Enforces Engine 2's full denylist (`check_denylist` with `env_config`), `.env*` basename,
///   and non-`.git` path checks on every target.
/// - Only patches files that are untracked AND gitignored so Grove never dirties tracked files
///   or creates untracked non-gitignored files that pollute `git status`.
/// - Strips Grove's managed port block and restores shadowed assignments from any previously
///   managed target removed from `[ports.files]`.
/// - Stages all planned updates and writes a recovery journal before publishing so any
///   mid-patch failure rolls back completed replacements to their pre-patch content.
/// - Never overwrites `normalized_sha256` or `synthesized` on existing `grove-local-sums.json`
///   entries so user edits to copied or synthesized files remain detectable.
pub fn patch_worktree_env_files(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
) -> Result<Vec<PatchOutcome>, GroveError> {
    match patch_worktree_env_files_transactional(
        git,
        worktree_path,
        gitdir,
        assignment,
        env_config,
        |_| {},
    ) {
        Ok(outcomes) => Ok(outcomes),
        Err(PatchRollbackError::RolledBack { cause }) => Err(cause),
        Err(PatchRollbackError::RollbackFailed {
            cause,
            rollback_errors,
            recovery_path,
        }) => Err(GroveError::Operational(format!(
            "dotenv patch failed ({cause}) and rolling back already-updated files also failed ({}); recovery state retained at {}",
            rollback_errors.join("; "),
            recovery_path.display()
        ))),
        Err(PatchRollbackError::CommittedJournalCleanupFailed {
            cause,
            recovery_path,
        }) => Err(GroveError::Operational(format!(
            "dotenv patch already committed (dotenv files and {} are updated), but removing the recovery journal {} failed ({cause}); retry `grove hydrate` to finish journal cleanup without rolling back",
            PORT_TARGETS_FILE,
            recovery_path.display()
        ))),
    }
}

fn patch_worktree_env_files_transactional<FAfterTarget>(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
    after_each_target_publish: FAfterTarget,
) -> Result<Vec<PatchOutcome>, PatchRollbackError>
where
    FAfterTarget: FnMut(&Path),
{
    patch_worktree_env_files_transactional_with_all_hooks(
        git,
        worktree_path,
        gitdir,
        assignment,
        env_config,
        after_each_target_publish,
        save_port_managed_targets_with_tx,
        |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
    )
}

#[cfg(test)]
fn patch_worktree_env_files_transactional_with_hooks<FAfterTarget, FSaveManagedTargets>(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
    after_each_target_publish: FAfterTarget,
    save_managed_targets: FSaveManagedTargets,
) -> Result<Vec<PatchOutcome>, PatchRollbackError>
where
    FAfterTarget: FnMut(&Path),
    FSaveManagedTargets: FnOnce(&Path, BTreeSet<String>) -> Result<(), GroveError>,
{
    patch_worktree_env_files_transactional_with_all_hooks(
        git,
        worktree_path,
        gitdir,
        assignment,
        env_config,
        after_each_target_publish,
        |gd, files, _tx_id| save_managed_targets(gd, files),
        |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
    )
}

fn verify_planned_targets_ready_to_commit(
    git: &GitRunner,
    worktree_path: &Path,
    wt_root: &SafeRoot,
    planned: &[PlannedEnvWrite],
    skipped_clean_retired_targets: &[PathBuf],
) -> Result<(), GroveError> {
    for item in planned {
        if item.is_active_target {
            verify_active_target_still_matches(
                git,
                worktree_path,
                wt_root,
                &item.rel,
                &item.new_bytes,
            )?;
        } else if !item.changed {
            // Verified via `skipped_clean_retired_targets` below.
            continue;
        } else {
            match item.action {
                PlannedEnvAction::Unlink => {
                    verify_unlinked_cleanup_target_still_absent(wt_root, &item.rel)?;
                }
                PlannedEnvAction::Write => {
                    verify_retired_target_still_clean(wt_root, &item.rel)?;
                }
            }
        }
    }
    for rel in skipped_clean_retired_targets {
        verify_retired_target_still_clean(wt_root, rel)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn patch_worktree_env_files_transactional_with_all_hooks<
    FAfterTarget,
    FSaveManagedTargets,
    FUnlinkRecovery,
>(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
    after_each_target_publish: FAfterTarget,
    save_managed_targets: FSaveManagedTargets,
    unlink_recovery_journal: FUnlinkRecovery,
) -> Result<Vec<PatchOutcome>, PatchRollbackError>
where
    FAfterTarget: FnMut(&Path),
    FSaveManagedTargets: FnOnce(&Path, BTreeSet<String>, Option<String>) -> Result<(), GroveError>,
    FUnlinkRecovery: FnOnce(&SafeRoot) -> Result<(), GroveError>,
{
    patch_worktree_env_files_transactional_with_pre_ledger_hook(
        git,
        worktree_path,
        gitdir,
        assignment,
        env_config,
        after_each_target_publish,
        || {},
        save_managed_targets,
        unlink_recovery_journal,
    )
}

#[allow(clippy::too_many_arguments)]
fn patch_worktree_env_files_transactional_with_pre_ledger_hook<
    FAfterTarget,
    FBeforeLedgerCommit,
    FSaveManagedTargets,
    FUnlinkRecovery,
>(
    git: &GitRunner,
    worktree_path: &Path,
    gitdir: &Path,
    assignment: &SlotAssignment,
    env_config: &EnvConfig,
    mut after_each_target_publish: FAfterTarget,
    before_ledger_commit: FBeforeLedgerCommit,
    save_managed_targets: FSaveManagedTargets,
    unlink_recovery_journal: FUnlinkRecovery,
) -> Result<Vec<PatchOutcome>, PatchRollbackError>
where
    FAfterTarget: FnMut(&Path),
    FBeforeLedgerCommit: FnOnce(),
    FSaveManagedTargets: FnOnce(&Path, BTreeSet<String>, Option<String>) -> Result<(), GroveError>,
    FUnlinkRecovery: FnOnce(&SafeRoot) -> Result<(), GroveError>,
{
    let sums_path = gitdir.join("grove-local-sums.json");

    // Phase 1: plan & snapshot all targets (including formerly managed and incoming recovery
    // journal targets) and pre-serialize the recovery journal under MAX_RECOVERY_JOURNAL_BYTES
    // before mutating any file on disk.
    let PlannedWorktreeEnvPatch {
        secret_mode,
        wt_root,
        gitdir_root,
        recovery_path,
        prior_recovery_bytes,
        orig_sums_opt,
        prev_managed,
        prior_managed_targets_bytes,
        active_managed,
        planned,
        skipped_clean_retired_targets,
        tx_id,
        recovery_journal_bytes,
    } = plan_worktree_env_patch(git, worktree_path, gitdir, assignment, env_config)
        .map_err(|cause| PatchRollbackError::RolledBack { cause })?;
    let mut sums = orig_sums_opt.clone().unwrap_or_default();
    let mut sums_dirty = false;

    // Phase 2: persist the pre-serialized recovery journal atomically before publishing any
    // changed dotenv file or updating `grove-port-targets.json`, guaranteeing every active
    // and incoming target remains named until the ledger save succeeds.
    let wrote_recovery_journal = recovery_journal_bytes.is_some();
    if let Some(ref journal_bytes) = recovery_journal_bytes {
        gitdir_root
            .write_atomic_replace(
                Path::new(PORT_PATCH_RECOVERY_FILE),
                journal_bytes,
                0o600,
                true,
            )
            .map_err(|cause| PatchRollbackError::RolledBack { cause })?;
    }

    // Phase 3: publish changed targets while recording every published index for rollback.
    let mut published_indices = Vec::new();
    let mut publish_err: Option<GroveError> = None;

    for (idx, item) in planned.iter().enumerate() {
        if !item.changed {
            continue;
        }
        // Recheck Git eligibility (untracked + gitignored) immediately before publication so
        // a target staged or unignored after planning is never modified.
        if let Err(err) = verify_target_git_eligible(git, worktree_path, &item.rel) {
            publish_err = Some(err);
            break;
        }
        match item.action {
            PlannedEnvAction::Unlink => {
                let Some(orig) = item.original_bytes.as_deref() else {
                    publish_err = Some(GroveError::Operational(format!(
                        "internal error: planned unlink of {} missing snapshot bytes",
                        item.rel.display()
                    )));
                    break;
                };
                if let Err(err) = verify_existing_target_unchanged(&wt_root, &item.rel, orig) {
                    publish_err = Some(err);
                    break;
                }
                match wt_root.unlink_file_beneath(&item.rel) {
                    Ok(()) => {
                        published_indices.push(idx);
                        after_each_target_publish(&item.rel);
                    }
                    Err(err) => {
                        if matches!(wt_root.lstat(&item.rel), Ok(None)) {
                            published_indices.push(idx);
                        }
                        publish_err = Some(err);
                        break;
                    }
                }
            }
            PlannedEnvAction::Write => match item.original_bytes.as_deref() {
                None => match wt_root.write_atomic_noreplace_reporting_sync(
                    &item.rel,
                    &item.new_bytes,
                    secret_mode,
                    true,
                    0o755,
                ) {
                    Ok((WriteOutcome::Created, None)) => {
                        published_indices.push(idx);
                        after_each_target_publish(&item.rel);
                    }
                    Ok((WriteOutcome::Created, Some(sync_err))) => {
                        // Atomic creation already published the new file; include it in rollback!
                        published_indices.push(idx);
                        publish_err = Some(sync_err.into());
                        break;
                    }
                    Ok((WriteOutcome::AlreadyExists, _)) => {
                        publish_err = Some(GroveError::Operational(format!(
                            "refusing to overwrite {}: target was concurrently created after planning",
                            item.rel.display()
                        )));
                        break;
                    }
                    Err(err) => {
                        publish_err = Some(err);
                        break;
                    }
                },
                Some(orig) => {
                    // Re-verify on-disk contents immediately before replacement so edits made
                    // after planning are rejected instead of clobbered. Note that POSIX `renameat`
                    // cannot make this pre-check and the replacement atomic against a concurrent
                    // external editor save landing between the check and `renameat`, so this check
                    // is best-effort for existing files while absent targets above use true atomic
                    // no-replace creation.
                    if let Err(err) = verify_existing_target_unchanged(&wt_root, &item.rel, orig) {
                        publish_err = Some(err);
                        break;
                    }
                    match wt_root.write_atomic_replace_reporting_sync(
                        &item.rel,
                        &item.new_bytes,
                        secret_mode,
                        true,
                    ) {
                        Ok(None) => {
                            published_indices.push(idx);
                            after_each_target_publish(&item.rel);
                        }
                        Ok(Some(sync_err)) => {
                            // `renameat` already published the new file; include it in rollback!
                            published_indices.push(idx);
                            publish_err = Some(sync_err.into());
                            break;
                        }
                        Err(err) => {
                            publish_err = Some(err);
                            break;
                        }
                    }
                }
            },
        }
    }

    // Recheck every planned target (both active and published cleanup targets) and every
    // retired target skipped as already clean during planning before Phase 4 writes metadata,
    // so mid-transaction edits (such as an external editor restoring an old slot's managed block,
    // recreating an unlinked cleanup target, `git restore`, or replacement with a symlink/directory)
    // abort and roll back untouched Phase 3 writes while preserving recovery state and prior slot
    // reservations without overwriting external edits.
    if publish_err.is_none() {
        if let Err(err) = verify_planned_targets_ready_to_commit(
            git,
            worktree_path,
            &wt_root,
            &planned,
            &skipped_clean_retired_targets,
        ) {
            publish_err = Some(err);
        }
    }

    if let Some(cause) = publish_err {
        let mut rollback_errors = rollback_published_env_writes(
            git,
            worktree_path,
            &wt_root,
            &planned,
            &published_indices,
            secret_mode,
        );
        finalize_rollback_recovery_journal(
            &gitdir_root,
            &recovery_path,
            wrote_recovery_journal,
            prior_recovery_bytes.as_deref(),
            &mut rollback_errors,
        );
        if rollback_errors.is_empty() {
            return Err(PatchRollbackError::RolledBack { cause });
        }
        return Err(PatchRollbackError::RollbackFailed {
            cause,
            rollback_errors,
            recovery_path,
        });
    }

    // Phase 4: update worktree metadata (`grove-local-sums.json` & `grove-port-targets.json`).
    for item in &planned {
        if item.is_active_target && item.created_new {
            sums.files.insert(
                item.rel_key.clone(),
                LocalSumEntry {
                    normalized_sha256: item.normalized_sha256.clone(),
                    synthesized: true,
                },
            );
            sums_dirty = true;
        } else if item.action == PlannedEnvAction::Unlink
            && sums.files.remove(&item.rel_key).is_some()
        {
            sums_dirty = true;
        }
    }

    let mut sums_written = false;
    let mut managed_targets_written = false;
    let managed_targets_path = gitdir.join(PORT_TARGETS_FILE);
    let need_save_managed_targets = active_managed != prev_managed || tx_id.is_some();
    let meta_result: Result<(), GroveError> = (|| {
        if sums_dirty {
            sums_written = true;
            write_json_atomic(&sums_path, &sums, 0o600)?;
        }
        before_ledger_commit();
        // Revalidate every active and retired target immediately before the Phase 4 ledger
        // commit so an edit landing after the Phase 3 check (including while writing
        // `grove-local-sums.json`) aborts and rolls back both `sums` and untouched Phase 3
        // writes without releasing any pending slot reservation.
        verify_planned_targets_ready_to_commit(
            git,
            worktree_path,
            &wt_root,
            &planned,
            &skipped_clean_retired_targets,
        )?;
        if need_save_managed_targets {
            managed_targets_written = true;
            save_managed_targets(gitdir, active_managed, tx_id.clone())?;
        }
        Ok(())
    })();

    if let Err(cause) = meta_result {
        let mut rollback_errors = Vec::new();
        let mut ledger_still_commits_tx = false;
        if managed_targets_written {
            let restore_targets = match prior_managed_targets_bytes.as_deref() {
                Some(orig_bytes) => gitdir_root.write_atomic_replace(
                    Path::new(PORT_TARGETS_FILE),
                    orig_bytes,
                    0o600,
                    true,
                ),
                None => gitdir_root.unlink_file_beneath(Path::new(PORT_TARGETS_FILE)),
            };
            if let Err(err) = restore_targets {
                rollback_errors.push(format!("{}: {err}", managed_targets_path.display()));
                if let Some(ref current_tx_id) = tx_id {
                    ledger_still_commits_tx = match read_port_managed_targets_snapshot(
                        &gitdir_root,
                        gitdir,
                    ) {
                        Ok(snap) => snap.committed_tx_id.as_deref() == Some(current_tx_id.as_str()),
                        Err(read_err) => {
                            rollback_errors.push(format!(
                                    "{}: cannot verify whether committed_tx_id `{current_tx_id}` was published after ledger restore failed ({read_err}); leaving dotenv files, local sums, recovery journal, and slot reservations untouched",
                                    managed_targets_path.display()
                                ));
                            true
                        }
                    };
                }
            }
        }
        if !ledger_still_commits_tx {
            rollback_errors.extend(rollback_published_env_writes(
                git,
                worktree_path,
                &wt_root,
                &planned,
                &published_indices,
                secret_mode,
            ));
            if sums_written {
                let restore_sums = match orig_sums_opt.as_ref() {
                    Some(orig) => write_json_atomic(&sums_path, orig, 0o600),
                    None => gitdir_root.unlink_file_beneath(Path::new("grove-local-sums.json")),
                };
                if let Err(err) = restore_sums {
                    rollback_errors.push(format!("{}: {err}", sums_path.display()));
                }
            }
        }
        finalize_rollback_recovery_journal(
            &gitdir_root,
            &recovery_path,
            wrote_recovery_journal,
            prior_recovery_bytes.as_deref(),
            &mut rollback_errors,
        );
        if rollback_errors.is_empty() {
            return Err(PatchRollbackError::RolledBack { cause });
        }
        return Err(PatchRollbackError::RollbackFailed {
            cause,
            rollback_errors,
            recovery_path,
        });
    }

    // All active, formerly managed, and incoming-journal targets and metadata committed
    // cleanly; remove any active or stale recovery journal strictly AFTER
    // `save_port_managed_targets` has succeeded.
    if wrote_recovery_journal || prior_recovery_bytes.is_some() {
        if let Err(unlink_err) = unlink_recovery_journal(&gitdir_root) {
            // Best-effort mark any remaining recovery journal as committed (clearing replay
            // entries) so a retry cleans it up without replaying the committed transaction.
            // Even if this write also fails (e.g. read-only gitdir), `grove-port-targets.json`
            // already carries `committed_tx_id` matching `tx_id` so the next run recognizes
            // the transaction as committed without replaying stale cleanup entries.
            if matches!(
                gitdir_root.lstat(Path::new(PORT_PATCH_RECOVERY_FILE)),
                Ok(Some(_))
            ) {
                let committed_journal = PortPatchRecoveryJournal {
                    version: STATE_SCHEMA_VERSION,
                    target_slot: assignment.slot,
                    entries: Vec::new(),
                    managed_targets: Vec::new(),
                    synthesized_managed_targets: Vec::new(),
                    committed: true,
                    tx_id,
                };
                if let Ok(committed_bytes) =
                    serialize_recovery_journal(&committed_journal, &recovery_path)
                {
                    let _ = gitdir_root.write_atomic_replace(
                        Path::new(PORT_PATCH_RECOVERY_FILE),
                        &committed_bytes,
                        0o600,
                        true,
                    );
                }
            }
            return Err(PatchRollbackError::CommittedJournalCleanupFailed {
                cause: unlink_err,
                recovery_path,
            });
        }
    }

    let mut outcomes = Vec::new();
    for item in planned {
        if item.is_active_target || item.changed {
            outcomes.push(PatchOutcome {
                path: item.rel,
                created_new: item.created_new,
                changed: item.changed,
                normalized_sha256: item.normalized_sha256,
                shadowed_keys: item.shadowed_keys,
                unshadowed_keys: item.unshadowed_keys,
            });
        }
    }

    Ok(outcomes)
}

fn is_tracked_in_worktree(git: &GitRunner, wt: &Path, rel: &Path) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        wt,
        &[
            OsStr::new("ls-files"),
            OsStr::new("--error-unmatch"),
            OsStr::new("--"),
            rel.as_os_str(),
        ],
    )?;
    Ok(out.status.success())
}

fn is_gitignored_in_worktree(git: &GitRunner, wt: &Path, rel: &Path) -> Result<bool, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        wt,
        &[
            OsStr::new("check-ignore"),
            OsStr::new("-q"),
            OsStr::new("--"),
            rel.as_os_str(),
        ],
    )?;
    Ok(out.status.success())
}

// ---------------------------------------------------------------------------
// Shell Exports (`grove ports --shell` & `CLAUDE_ENV_FILE`) & Argv Substitution
// ---------------------------------------------------------------------------

/// Formats strictly POSIX single-quoted `export` lines for `grove ports --shell` and
/// `CLAUDE_ENV_FILE` (§6.1, §6.5).
///
/// Always emits `GROVE_WORKTREE`, `GROVE_EXPORTED_KEYS`, `GROVE_SLOT` (when present in
/// `vars`), and every validated port/endpoint variable in deterministic sorted order.
pub fn format_shell_exports(
    wt: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<String, GroveError> {
    let wt_str = path_to_utf8_key(wt)?;
    if wt_str.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(GroveError::SafetyRefusal(
            "worktree path contains NUL or newline and cannot be safely exported".into(),
        ));
    }

    let mut exported_keys = Vec::new();
    let mut slot_val: Option<&str> = None;

    for (k, v) in vars {
        if v.chars().any(|c| c.is_control()) {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing shell export for '{k}': value contains control character or newline"
            )));
        }
        if k == "GROVE_SLOT" {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(GroveError::SafetyRefusal(format!(
                    "invalid GROVE_SLOT value '{v}'"
                )));
            }
            slot_val = Some(v.as_str());
        } else {
            validate_port_env_key(k)?;
            exported_keys.push(k.as_str());
        }
    }

    let mut out = String::new();
    out.push_str("export GROVE_WORKTREE=");
    out.push_str(&posix_single_quote(&wt_str));
    out.push('\n');

    out.push_str("export GROVE_EXPORTED_KEYS=");
    out.push_str(&posix_single_quote(&exported_keys.join(",")));
    out.push('\n');

    if let Some(slot) = slot_val {
        out.push_str("export GROVE_SLOT=");
        out.push_str(&posix_single_quote(slot));
        out.push('\n');
    }

    for key in exported_keys {
        let val = &vars[key];
        out.push_str("export ");
        out.push_str(key);
        out.push('=');
        out.push_str(&posix_single_quote(val));
        out.push('\n');
    }

    Ok(out)
}

/// Appends validated POSIX single-quoted exports to `$CLAUDE_ENV_FILE` (§6.1).
///
/// Opens strictly with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, refusing symlinks (`ELOOP`),
/// FIFOs/devices (`ENXIO` / non-regular `fstat`), directories (`EISDIR`), and files owned by
/// another UID. Prepends a newline if an existing non-empty file does not end with `\n`.
pub fn append_claude_env_file(
    claude_env_file: &Path,
    wt: &Path,
    vars: &BTreeMap<String, String>,
) -> Result<(), GroveError> {
    let content = format_shell_exports(wt, vars)?;
    let mut file = OpenOptions::new()
        .read(true)
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(claude_env_file)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ELOOP) => GroveError::SafetyRefusal(format!(
                "refusing symlinked CLAUDE_ENV_FILE {}",
                claude_env_file.display()
            )),
            Some(libc::ENXIO | libc::EISDIR | libc::EOPNOTSUPP) => {
                GroveError::SafetyRefusal(format!(
                    "refusing non-regular CLAUDE_ENV_FILE {}",
                    claude_env_file.display()
                ))
            }
            _ => GroveError::Io(err),
        })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-regular CLAUDE_ENV_FILE {}",
            claude_env_file.display()
        )));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing CLAUDE_ENV_FILE owned by uid {} (expected {}): {}",
            meta.uid(),
            my_uid,
            claude_env_file.display()
        )));
    }

    let mut needs_leading_newline = false;
    if meta.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last_byte = [0u8; 1];
        file.read_exact(&mut last_byte)?;
        if last_byte[0] != b'\n' {
            needs_leading_newline = true;
        }
    }

    if needs_leading_newline {
        let mut prefixed = String::with_capacity(content.len() + 1);
        prefixed.push('\n');
        prefixed.push_str(&content);
        file.write_all(prefixed.as_bytes())?;
    } else {
        file.write_all(content.as_bytes())?;
    }
    file.sync_all()?;
    Ok(())
}

/// Strictly POSIX single-quotes `s` (`'...'`, escaping internal `'` as `'\''`).
pub fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Substitutes `{{VAR}}` placeholders in `args` in a single left-to-right pass (§6.2):
/// - Replaces `{{VAR}}` ONLY when `VAR` is present in `vars`.
/// - Unescapes `{{{VAR}}}` to literal `{{VAR}}` without double-substituting.
/// - Leaves unknown `{{FOO}}` placeholders completely untouched.
pub fn substitute_argv_placeholders(
    args: &[OsString],
    vars: &BTreeMap<String, String>,
) -> Vec<OsString> {
    args.iter()
        .map(|arg| substitute_single_arg(arg, vars))
        .collect()
}

fn substitute_single_arg(arg: &OsString, vars: &BTreeMap<String, String>) -> OsString {
    let bytes = arg.as_bytes();
    if !bytes.windows(2).any(|w| w == b"{{") {
        return arg.clone();
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{{") {
            if let Some(rel_end) = find_bytes(&bytes[i + 3..], b"}}}") {
                let name_bytes = &bytes[i + 3..i + 3 + rel_end];
                if let Some(name) = valid_placeholder_name(name_bytes) {
                    if vars.contains_key(name) {
                        out.extend_from_slice(b"{{");
                        out.extend_from_slice(name_bytes);
                        out.extend_from_slice(b"}}");
                        i += 3 + rel_end + 3;
                        continue;
                    }
                }
            }
        }

        if bytes[i..].starts_with(b"{{") {
            if let Some(rel_end) = find_bytes(&bytes[i + 2..], b"}}") {
                let name_bytes = &bytes[i + 2..i + 2 + rel_end];
                if let Some(name) = valid_placeholder_name(name_bytes) {
                    if let Some(val) = vars.get(name) {
                        out.extend_from_slice(val.as_bytes());
                        i += 2 + rel_end + 2;
                        continue;
                    }
                }
            }
        }

        out.push(bytes[i]);
        i += 1;
    }

    OsString::from(OsStr::from_bytes(&out))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn valid_placeholder_name(bytes: &[u8]) -> Option<&str> {
    if bytes.is_empty() {
        return None;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    std::str::from_utf8(bytes).ok()
}

// ---------------------------------------------------------------------------
// Path & Digest Helpers
// ---------------------------------------------------------------------------

fn normalize_rel_key(rel: &Path) -> Result<String, GroveError> {
    let comps = validate_rel_path(rel)?;
    if comps.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "expected file path, got '{}'",
            rel.display()
        )));
    }
    let mut parts = Vec::with_capacity(comps.len());
    for comp in comps {
        let s = comp.to_str().ok_or_else(|| {
            GroveError::SafetyRefusal(format!("non-UTF-8 relative path: {}", rel.display()))
        })?;
        parts.push(s.to_string());
    }
    Ok(parts.join("/"))
}

fn normalize_dir_components(rel: &Path) -> Vec<OsString> {
    validate_rel_path(rel).unwrap_or_default()
}

fn parent_dir_components(rel_file: &Path) -> Vec<OsString> {
    let mut comps = validate_rel_path(rel_file).unwrap_or_default();
    if !comps.is_empty() {
        comps.pop();
    }
    comps
}

fn is_dir_prefix(prefix: &[OsString], target: &[OsString]) -> bool {
    prefix.len() <= target.len() && prefix.iter().zip(target.iter()).all(|(a, b)| a == b)
}

fn path_to_utf8_key(path: &Path) -> Result<String, GroveError> {
    path.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| GroveError::SafetyRefusal(format!("non-UTF-8 path: {}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::{
        allocate_or_get_slot, allocate_or_get_slot_with_probe,
        allocate_or_get_slot_with_probe_and_prune_hook, bytes_to_hex,
        check_recomputed_slot_against_saved_reservations, clear_pending_slot_reservation,
        finalize_rollback_recovery_journal, patch_worktree_env_files,
        patch_worktree_env_files_transactional_with_hooks, pending_slots_path,
        publish_slots_json_reporting_sync, reallocate_slot_with_all_hooks,
        reallocate_slot_with_hooks, reallocate_slot_with_pre_ledger_hook,
        reallocate_slot_with_publish_and_hooks, report_rollback_pending_save_error,
        save_pending_slots, save_port_managed_targets, save_port_managed_targets_with_tx,
        PatchRollbackError, PendingSlotReservation, PendingSlotsState, PortManagedTargets,
        PortPatchRecoveryEntry, PortPatchRecoveryJournal, PortProbeStatus, SlotAssignment,
        SlotRequest, PORT_PATCH_RECOVERY_FILE, PORT_TARGETS_FILE,
    };
    use crate::config::{
        read_json, write_json_atomic, EnvConfig, GroveHome, LocalSums, PortsConfig, SlotsState,
        STATE_SCHEMA_VERSION,
    };
    use crate::exit::GroveError;
    use crate::git::GitRunner;
    use crate::locks::LockManager;
    use crate::safe_fs::SafeRoot;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::io;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn git_ok(cwd: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Grove Test")
            .env("GIT_AUTHOR_EMAIL", "test@grove.local")
            .env("GIT_COMMITTER_NAME", "Grove Test")
            .env("GIT_COMMITTER_EMAIL", "test@grove.local")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn setup_repo_with_two_worktrees() -> (TempDir, GroveHome, PathBuf, PathBuf, PathBuf, PathBuf) {
        let temp = TempDir::new().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let home = GroveHome::ensure_initialized_at(base.join("grove-home")).unwrap();
        let main_wt = base.join("repo");
        fs::create_dir_all(&main_wt).unwrap();
        git_ok(&main_wt, &["init", "-b", "main"]);
        fs::write(main_wt.join(".gitignore"), "**/.env*\n.env*\n").unwrap();
        fs::write(main_wt.join("README.md"), "hello\n").unwrap();
        git_ok(&main_wt, &["add", "."]);
        git_ok(&main_wt, &["commit", "-m", "init"]);

        let wt1 = base.join("wt1");
        let wt2 = base.join("wt2");
        git_ok(
            &main_wt,
            &["worktree", "add", "-b", "feat/wt1", wt1.to_str().unwrap()],
        );
        git_ok(
            &main_wt,
            &["worktree", "add", "-b", "feat/wt2", wt2.to_str().unwrap()],
        );
        let gd1 = fs::canonicalize(git_ok(
            &wt1,
            &["rev-parse", "--path-format=absolute", "--git-dir"],
        ))
        .unwrap();
        let gd2 = fs::canonicalize(git_ok(
            &wt2,
            &["rev-parse", "--path-format=absolute", "--git-dir"],
        ))
        .unwrap();
        (temp, home, wt1, gd1, wt2, gd2)
    }

    struct ModeRestoreGuard {
        paths: Vec<(PathBuf, u32)>,
    }

    impl Drop for ModeRestoreGuard {
        fn drop(&mut self) {
            for (path, mode) in &self.paths {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(*mode));
            }
        }
    }

    #[test]
    fn reallocate_keeps_old_slot_reserved_while_slots_lock_released_and_rolls_back_without_collision(
    ) {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let sub_dir = wt1.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(sub_dir.join(".env.local"), "PORT=32100\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32100)]),
            files: BTreeMap::from([(
                "sub/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            )]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-race".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        let mut _guard = ModeRestoreGuard { paths: Vec::new() };
        let sibling_slot = Arc::new(Mutex::new(None));
        let sibling_slot_hook = Arc::clone(&sibling_slot);

        let home_hook = home.clone();
        let locks_hook = LockManager::from_home(&home);
        let ports_cfg_hook = ports_cfg.clone();
        let wt2_hook = wt2.clone();
        let gd2_hook = gd2.clone();
        let sub_dir_hook = sub_dir.clone();

        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            move || {
                // While `slots.lock` is released and `wt1` is about to patch dotenv files,
                // a sibling worktree allocates a slot. `wt1`'s old slot 1 MUST stay reserved.
                let a2 = allocate_or_get_slot(
                    &home_hook,
                    &locks_hook,
                    &SlotRequest {
                        repo_id: "repo-race".to_string(),
                        gitdir: gd2_hook,
                        worktree_path: wt2_hook,
                        ports_config: ports_cfg_hook,
                        is_primary: false,
                        lock_deadline: None,
                    },
                )
                .unwrap();
                *sibling_slot_hook.lock().unwrap() = Some(a2.slot);

                // Force `wt1`'s dotenv patch to fail so `reallocate_slot` rolls back to slot 1.
                fs::set_permissions(&sub_dir_hook, fs::Permissions::from_mode(0o555)).unwrap();
            },
            |_| {},
        )
        .expect_err("reallocation must fail when sub/ is read-only");
        _guard.paths.push((sub_dir.clone(), 0o755));
        let _ = fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755));

        assert!(!err.to_string().is_empty());
        let wt2_slot = sibling_slot.lock().unwrap().expect("sibling allocated");
        assert_ne!(
            wt2_slot, 1,
            "sibling worktree must not steal old slot 1 while reallocation is in flight"
        );
        assert_eq!(
            wt2_slot, 3,
            "slot 1 (pending) and slot 2 (new) are reserved"
        );

        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        let gd1_key = gd1.to_str().unwrap();
        let gd2_key = gd2.to_str().unwrap();
        assert_eq!(persisted.entries[gd1_key].slot, 1);
        assert_eq!(persisted.entries[gd2_key].slot, wt2_slot);
        assert!(
            !pending_slots_path(&home).exists(),
            "slots-pending.json must be cleaned up after rollback"
        );
    }

    #[test]
    fn reallocate_keeps_new_slot_and_recovery_journal_when_dotenv_rollback_fails() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=32300\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=32300\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32300)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-rollback-fail".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Make `b/` read-only so target 2 fails after target 1 (`a/.env.local`) succeeds.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };

        let dir_a_hook = dir_a.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    // Prevent rollback of `a/.env.local` too!
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("must surface explicit error when dotenv rollback fails");

        let msg = err.to_string();
        assert!(
            msg.contains("rolling back") && msg.contains("recovery state"),
            "unexpected error message: {msg}"
        );

        // `a/.env.local` was published on slot 2 (32302); `slots.json` MUST NOT revert to slot 1.
        let a_body = fs::read_to_string(dir_a.join(".env.local")).unwrap();
        assert!(a_body.contains("PORT=32302"), "got:\n{a_body}");
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(
            persisted.entries[gd1.to_str().unwrap()].slot,
            2,
            "slots.json must remain on slot 2 when dotenv rollback fails"
        );

        // Recovery journal must be retained with original & new snapshots.
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        assert!(recovery_path.exists(), "recovery journal must be retained");
        let journal: PortPatchRecoveryJournal = read_json(&recovery_path).unwrap();
        assert_eq!(journal.target_slot, 2);
        assert_eq!(journal.entries.len(), 2);

        // Old slot 1 must remain reserved in `slots-pending.json` while `b/.env.local` is still on slot 1.
        let a2 = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-rollback-fail".to_string(),
                gitdir: gd2.clone(),
                worktree_path: wt2.clone(),
                ports_config: ports_cfg,
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(a2.slot, 3);

        // Once permissions are restored, a subsequent `reallocate_slot` self-heals cleanly.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req1, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 4);
        assert!(fs::read_to_string(dir_a.join(".env.local"))
            .unwrap()
            .contains("PORT=32304"));
        assert!(fs::read_to_string(dir_b.join(".env.local"))
            .unwrap()
            .contains("PORT=32304"));
        assert!(!recovery_path.exists());
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn retry_preserves_earlier_unresolved_slot_ids_with_zero_numeric_ports() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();
        fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

        // Zero numeric ports: relies strictly on `{{GROVE_SLOT}}` slot IDs.
        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-slot-only".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        assert!(a1.ports.is_empty());
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // First reallocation fails rollback: `a/` on slot 2, `b/` still on slot 1.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("first reallocation must fail rollback");

        // First reallocation reserves a single prior slot without serializing `extra_slots`.
        let pending_raw = fs::read_to_string(pending_slots_path(&home)).unwrap();
        assert!(
            !pending_raw.contains("extra_slots"),
            "first reallocation should keep compact single-slot JSON: {pending_raw}"
        );
        let pending_before_retry: PendingSlotsState =
            read_json(&pending_slots_path(&home)).unwrap();
        let gd1_key = gd1.to_str().unwrap();
        assert_eq!(pending_before_retry.entries[gd1_key].slot, 1);
        assert!(pending_before_retry.entries[gd1_key].extra_slots.is_empty());

        // Restore `a/` so retry can publish `a/` and then roll back cleanly when `b/` still fails.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();

        let observed_sibling_slot = Arc::new(Mutex::new(None));
        let observed_sibling_slot_hook = Arc::clone(&observed_sibling_slot);
        let observed_pending_slots = Arc::new(Mutex::new(Vec::new()));
        let observed_pending_slots_hook = Arc::clone(&observed_pending_slots);
        let observed_recomputed_err = Arc::new(Mutex::new(None));
        let observed_recomputed_err_hook = Arc::clone(&observed_recomputed_err);

        let home_hook = home.clone();
        let locks_hook = LockManager::from_home(&home);
        let ports_cfg_hook = ports_cfg.clone();
        let wt2_hook = wt2.clone();
        let gd2_hook = gd2.clone();
        let gd1_key_hook = gd1_key.to_string();

        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            move || {
                let pending_during: PendingSlotsState =
                    read_json(&pending_slots_path(&home_hook)).unwrap();
                let entry = &pending_during.entries[&gd1_key_hook];
                let mut all: Vec<u16> = entry.all_slots().collect();
                all.sort_unstable();
                *observed_pending_slots_hook.lock().unwrap() = all;

                // Read-only recomputed check must also see slot 1 inside `extra_slots`.
                let req2 = SlotRequest {
                    repo_id: "repo-slot-only".to_string(),
                    gitdir: gd2_hook.clone(),
                    worktree_path: wt2_hook.clone(),
                    ports_config: ports_cfg_hook.clone(),
                    is_primary: false,
                    lock_deadline: None,
                };
                let fake_recomputed = SlotAssignment {
                    repo_id: "repo-slot-only".to_string(),
                    gitdir: gd2_hook.clone(),
                    worktree_path: wt2_hook.clone(),
                    slot: 1,
                    vars: BTreeMap::new(),
                    ports: Vec::new(),
                    previous_ports: Vec::new(),
                    rendered_files: BTreeMap::new(),
                };
                let check = check_recomputed_slot_against_saved_reservations(
                    &home_hook,
                    &req2,
                    &fake_recomputed,
                    &GroveError::Operational("readonly".into()),
                );
                *observed_recomputed_err_hook.lock().unwrap() = check.err().map(|e| e.to_string());

                // Sibling allocating while retry is in flight must not steal slot 1, 2, or 3.
                let a2 = allocate_or_get_slot(&home_hook, &locks_hook, &req2).unwrap();
                *observed_sibling_slot_hook.lock().unwrap() = Some(a2.slot);
            },
            |_| {},
        )
        .expect_err("retry must fail while b/ is read-only");

        assert_eq!(
            *observed_pending_slots.lock().unwrap(),
            vec![1, 2],
            "retry must retain both earlier slot 1 and current slot 2 in slots-pending.json"
        );
        assert!(
            observed_recomputed_err
                .lock()
                .unwrap()
                .as_deref()
                .is_some_and(|m| m.contains("slot 1")),
            "read-only check must reject slot 1 held in extra_slots"
        );
        assert_eq!(
            *observed_sibling_slot.lock().unwrap(),
            Some(4),
            "sibling must skip slot 1 (extra_slots), slot 2 (pending), and slot 3 (retry target)"
        );
    }

    #[test]
    fn retry_clean_rollback_restores_incoming_pending_reservation_and_recovery_journal() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=32600\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=32600\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32600)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-retry-rollback".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Trigger initial rollback failure: `a/` moves to slot 2 while `b/` stays on slot 1.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("initial reallocation must fail rollback");

        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let incoming_journal_bytes = fs::read(&recovery_path).unwrap();
        let incoming_pending: PendingSlotsState = read_json(&pending_slots_path(&home)).unwrap();
        let gd1_key = gd1.to_str().unwrap();
        assert_eq!(incoming_pending.entries[gd1_key].slot, 1);

        // Restore `a/` so the retry publishes `a/` (slot 3), fails on `b/`, and rolls back `a/` cleanly.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        reallocate_slot_with_hooks(&home, &locks, &git, &req1, &env_cfg, || {}, |_| {})
            .expect_err("retry must still fail on read-only b/");

        // Files return to mixed state (a=slot 2, b=slot 1); incoming recovery state MUST be intact!
        assert!(fs::read_to_string(dir_a.join(".env.local"))
            .unwrap()
            .contains("PORT=32602"));
        assert!(fs::read_to_string(dir_b.join(".env.local"))
            .unwrap()
            .contains("PORT=32601"));
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1_key].slot, 2);
        assert_eq!(
            fs::read(&recovery_path).unwrap(),
            incoming_journal_bytes,
            "clean rollback of retry must restore exact incoming recovery journal"
        );
        let restored_pending: PendingSlotsState = read_json(&pending_slots_path(&home)).unwrap();
        assert_eq!(
            restored_pending, incoming_pending,
            "clean rollback of retry must restore incoming pending reservation"
        );

        // Sibling worktree must STILL be unable to claim slot 1 while `b/` remains on slot 1.
        let a2 = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-retry-rollback".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: ports_cfg,
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            a2.slot, 3,
            "slot 1 (pending) and slot 2 (saved) must stay reserved"
        );

        // Once `b/` is writable again, a successful retry clears both pending reservation and journal.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req1, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 4);
        assert!(!recovery_path.exists());
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn rollback_refuses_to_overwrite_or_unlink_externally_edited_published_target() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=32700\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=32700\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32700)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-ext-edit-rollback".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Case A: existing target 1 is edited externally after publication before target 2 fails.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_b.clone(), 0o755)],
        };
        let a_file = dir_a.join(".env.local");
        let a_file_hook = a_file.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    let mut body = fs::read_to_string(&a_file_hook).unwrap();
                    body.push_str("USER_EDIT=preserve_me\n");
                    fs::write(&a_file_hook, body).unwrap();
                }
            },
        )
        .expect_err("must report RollbackFailed when published target was externally edited");

        let msg = err.to_string();
        assert!(
            msg.contains("a/.env.local") && msg.contains("unresolved"),
            "error must report edited target as unresolved: {msg}"
        );
        let a_after = fs::read_to_string(&a_file).unwrap();
        assert!(
            a_after.contains("USER_EDIT=preserve_me") && a_after.contains("PORT=32702"),
            "rollback must NOT overwrite external edit: {a_after}"
        );
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 2);
        assert!(gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home).exists());

        // Case B: newly created target 1 is edited externally after publication before target 2 fails.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let (_temp2, home2, wt1_b, gd1_b, _wt2_b, _gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let dir_a2 = wt1_b.join("a");
        let dir_b2 = wt1_b.join("b");
        fs::create_dir_all(&dir_a2).unwrap();
        fs::create_dir_all(&dir_b2).unwrap();
        fs::write(dir_b2.join(".env.local"), "PORT=32700\n").unwrap();

        let req2 = SlotRequest {
            repo_id: "repo-ext-edit-new".to_string(),
            gitdir: gd1_b.clone(),
            worktree_path: wt1_b.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let b1 = allocate_or_get_slot(&home2, &locks2, &req2).unwrap();
        assert_eq!(b1.slot, 1);
        patch_worktree_env_files(&git, &wt1_b, &gd1_b, &b1, &env_cfg).unwrap();
        // Remove `a/.env.local` so reallocation plans to create it fresh (`original_bytes = None`).
        fs::remove_file(dir_a2.join(".env.local")).unwrap();

        fs::set_permissions(&dir_b2, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard2 = ModeRestoreGuard {
            paths: vec![(dir_b2.clone(), 0o755)],
        };
        let a2_file = dir_a2.join(".env.local");
        let a2_file_hook = a2_file.clone();
        let err2 = reallocate_slot_with_hooks(
            &home2,
            &locks2,
            &git,
            &req2,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    let mut body = fs::read_to_string(&a2_file_hook).unwrap();
                    body.push_str("CREATED_EDIT=do_not_unlink\n");
                    fs::write(&a2_file_hook, body).unwrap();
                }
            },
        )
        .expect_err("must report RollbackFailed when newly created target was externally edited");

        let msg2 = err2.to_string();
        assert!(
            msg2.contains("a/.env.local") && msg2.contains("unresolved"),
            "error must report edited created target as unresolved: {msg2}"
        );
        assert!(
            a2_file.exists(),
            "rollback must NOT unlink a newly created target after an external edit"
        );
        assert!(fs::read_to_string(&a2_file)
            .unwrap()
            .contains("CREATED_EDIT=do_not_unlink"));
        assert!(gd1_b.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home2).exists());
    }

    #[test]
    fn publication_rejects_target_modified_or_created_after_planning_and_rolls_back_prior_target() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=32800\nCUSTOM_A=keep\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=32800\nCUSTOM_B=before\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32800)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-concurrent-plan".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let pre_a = fs::read_to_string(dir_a.join(".env.local")).unwrap();

        // Case A: existing target 2 is modified after planning (between publishing target 1 and target 2).
        let b_file = dir_b.join(".env.local");
        let b_file_hook = b_file.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::write(&b_file_hook, "PORT=32801\nCUSTOM_B=edited_after_plan\n").unwrap();
                }
            },
        )
        .expect_err("must abort publication when target 2 changed after planning");

        assert!(
            err.to_string().contains("changed after planning"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read_to_string(dir_a.join(".env.local")).unwrap(),
            pre_a,
            "target 1 must be rolled back cleanly"
        );
        assert_eq!(
            fs::read_to_string(&b_file).unwrap(),
            "PORT=32801\nCUSTOM_B=edited_after_plan\n",
            "concurrent edit to target 2 must be preserved"
        );
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 1);
        assert!(!pending_slots_path(&home).exists());
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());

        // Case B: absent target 2 is concurrently created after planning.
        fs::remove_file(&b_file).unwrap();
        let b_file_hook2 = b_file.clone();
        let err2 = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::write(&b_file_hook2, "CUSTOM_B=created_concurrently\n").unwrap();
                }
            },
        )
        .expect_err("must abort publication when absent target 2 was concurrently created");

        assert!(
            err2.to_string().contains("concurrently created"),
            "unexpected error: {err2}"
        );
        assert_eq!(
            fs::read_to_string(dir_a.join(".env.local")).unwrap(),
            pre_a,
            "target 1 must be rolled back cleanly"
        );
        assert_eq!(
            fs::read_to_string(&b_file).unwrap(),
            "CUSTOM_B=created_concurrently\n",
            "concurrently created target 2 must not be overwritten"
        );
        let persisted2: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted2.entries[gd1.to_str().unwrap()].slot, 1);
        assert!(!pending_slots_path(&home).exists());
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
    }

    #[test]
    fn oversized_planned_recovery_journal_aborts_before_writing_journal_or_mutating_targets() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let orig_a = "PORT=32900\nSMALL=1\n";
        fs::write(dir_a.join(".env.local"), orig_a).unwrap();
        // ~4.5 MiB valid dotenv file (under 16 MiB MAX_ENV_FILE_BYTES), whose hex-encoded
        // original + replacement snapshots exceed 16 MiB MAX_RECOVERY_JOURNAL_BYTES.
        let mut big_b = String::from("PORT=32900\nBIG=");
        big_b.push_str(&"x".repeat(4_500_000));
        big_b.push('\n');
        fs::write(dir_b.join(".env.local"), &big_b).unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 32900)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-oversized-journal".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);

        let err = patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg)
            .expect_err("oversized planned recovery journal must abort cleanly");
        assert!(
            err.to_string().contains("exceeding the") && err.to_string().contains("safety cap"),
            "unexpected error: {err}"
        );

        // Neither target nor the recovery journal may be written on abort.
        assert_eq!(
            fs::read_to_string(dir_a.join(".env.local")).unwrap(),
            orig_a
        );
        assert_eq!(fs::read_to_string(dir_b.join(".env.local")).unwrap(), big_b);
        assert!(
            !gd1.join(PORT_PATCH_RECOVERY_FILE).exists(),
            "oversized recovery journal must never be written to disk"
        );

        // Reallocation must also abort cleanly without mutating slots.json or leaving pending state.
        let err_realloc =
            reallocate_slot_with_hooks(&home, &locks, &git, &req1, &env_cfg, || {}, |_| {})
                .expect_err(
                "reallocate_slot must reject oversized recovery journal before mutating targets",
            );
        assert!(err_realloc.to_string().contains("safety cap"));
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 1);
        assert!(!pending_slots_path(&home).exists());
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
    }

    #[test]
    fn retry_reconciles_leftover_incoming_journal_target_or_retains_recovery_and_slots() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        // Initial slot 1 manages ONLY `b/.env.local`; `a/.env.local` is absent and NOT in
        // `grove-port-targets.json`.
        let req_b_only = SlotRequest {
            repo_id: "repo-journal-reconcile".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_b_only).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(!dir_a.join(".env.local").exists());

        // Failed reallocation with A+B creates `a/.env.local` (`DB_SCHEMA=schema_2`) and then
        // fails rollback (leaving `a/.env.local` on slot 2, `b/.env.local` on slot 1, and
        // `a/.env.local` recorded ONLY in the recovery journal, not in `grove-port-targets.json`).
        let req_a_and_b = SlotRequest {
            ports_config: cfg_a_and_b,
            ..req_b_only.clone()
        };
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_a_and_b,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("initial reallocation must fail rollback");

        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let gd1_key = gd1.to_str().unwrap();
        let grove_created_a = fs::read(&a_file).unwrap();
        assert!(String::from_utf8_lossy(&grove_created_a).contains("DB_SCHEMA=schema_2"));
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));
        assert!(recovery_path.exists());
        assert!(pending_slots_path(&home).exists());

        // User removes `a/.env.local` from config and makes `b/` writable, while `a/` is still
        // read-only (unwritable): retry MUST fail and retain BOTH recovery journal and slots 1 & 2.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
            .expect_err("retry must fail when leftover journal target a/.env.local is unwritable");
        assert!(recovery_path.exists());
        assert!(pending_slots_path(&home).exists());
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));
        let persisted_ro: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_ro.entries[gd1_key].slot, 2);

        // If `a/.env.local` is externally modified without a Grove managed port block, retry
        // MUST refuse to clear the recovery journal or release slot 2.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&a_file, "DB_SCHEMA=schema_2\nUSER_EDITED=1\n").unwrap();
        let err_mod =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
                .expect_err(
                    "retry must refuse externally modified leftover target without managed block",
                );
        assert!(
            err_mod.to_string().contains("cannot safely reconcile"),
            "unexpected error: {err_mod}"
        );
        assert!(recovery_path.exists());
        assert!(pending_slots_path(&home).exists());
        let persisted_mod: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_mod.entries[gd1_key].slot, 2);

        // If `a/.env.local` becomes tracked in Git, retry MUST refuse and retain recovery state.
        fs::write(&a_file, &grove_created_a).unwrap();
        git_ok(&wt1, &["add", "-f", "a/.env.local"]);
        let err_tracked =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
                .expect_err("retry must refuse tracked leftover journal target");
        assert!(err_tracked.to_string().contains("tracked in Git"));
        assert!(recovery_path.exists());
        assert!(pending_slots_path(&home).exists());
        git_ok(&wt1, &["rm", "--cached", "a/.env.local"]);

        // If `a/.env.local` is replaced by a symlink, retry MUST refuse and retain recovery state.
        let decoy = wt1.join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        fs::remove_file(&a_file).unwrap();
        symlink(&decoy, &a_file).unwrap();
        let err_symlink =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
                .expect_err("retry must refuse symlinked leftover journal target");
        assert!(err_symlink.to_string().contains("symlink"));
        assert!(recovery_path.exists());
        assert!(pending_slots_path(&home).exists());
        fs::remove_file(&a_file).unwrap();
        fs::remove_file(&decoy).unwrap();

        // Sibling worktree allocating while `a/.env.local` is unresolved MUST NOT claim slot 1 or 2.
        let sibling_while_unresolved = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-journal-reconcile".to_string(),
                gitdir: gd2.clone(),
                worktree_path: wt2.clone(),
                ports_config: cfg_b_only.clone(),
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sibling_while_unresolved.slot, 3,
            "slots 1 (pending) and 2 (unresolved) must both remain protected from siblings"
        );

        // Restore the exact Grove-created `a/.env.local` (with `DB_SCHEMA=schema_2`).
        // Retry with config removing A MUST unlink `a/.env.local`, update `b/.env.local`,
        // and clear both the recovery journal and pending slot reservation!
        fs::write(&a_file, &grove_created_a).unwrap();
        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 4);
        assert!(
            !a_file.exists(),
            "Grove-created leftover journal target a/.env.local must be removed on retry"
        );
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_4"));
        assert!(!recovery_path.exists());
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn retry_strips_managed_block_from_leftover_journal_target_with_user_content() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        let req_b_only = SlotRequest {
            repo_id: "repo-journal-strip-user".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_b_only).unwrap();
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        let req_a_and_b = SlotRequest {
            ports_config: cfg_a_and_b,
            ..req_b_only.clone()
        };
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_a_and_b,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("initial reallocation must fail rollback");

        // User restores permissions, adds custom content below the Grove managed block in
        // `a/.env.local`, removes A from config, and retries.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let a_file = dir_a.join(".env.local");
        let mut a_with_user = fs::read_to_string(&a_file).unwrap();
        a_with_user.push_str("\nUSER_KEEP=preserve_me\n");
        fs::write(&a_file, a_with_user).unwrap();

        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b_only, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 3);
        let a_after = fs::read_to_string(&a_file).unwrap();
        assert!(
            !a_after.contains("DB_SCHEMA=schema_2") && a_after.contains("USER_KEEP=preserve_me"),
            "retry must strip stale managed port block while preserving user content:\n{a_after}"
        );
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn clear_pending_slot_reservation_skips_slots_lock_when_gitdir_has_no_entry() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let gd2_key = gd2.to_str().unwrap().to_string();

        // Populate `slots-pending.json` with an entry ONLY for sibling `gd2`.
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd2_key.clone(),
            PendingSlotReservation {
                repo_id: "repo-pending-fastpath".to_string(),
                worktree_path: wt2.to_str().unwrap().to_string(),
                slot: 2,
                extra_slots: Vec::new(),
                ports: vec![33102],
            },
        );
        save_pending_slots(&home, &pending).unwrap();

        // Hold `slots.lock` and pass an already-expired deadline.
        let held_lock = locks.acquire_slots(None).unwrap();
        let expired = Instant::now().checked_sub(Duration::from_secs(1));

        // `gd1` has no entry in `slots-pending.json` -> MUST return Ok(()) immediately without
        // waiting on `slots.lock`.
        clear_pending_slot_reservation(&home, &locks, &gd1, expired)
            .expect("worktree without a pending entry must not wait on slots.lock");

        // `gd2` DOES have an entry -> MUST attempt to acquire `slots.lock` and honor the deadline.
        let err = clear_pending_slot_reservation(&home, &locks, &gd2, expired)
            .expect_err("worktree with a pending entry must still acquire slots.lock");
        assert!(
            matches!(err, GroveError::Operational(_))
                && err.to_string().to_ascii_lowercase().contains("lock"),
            "expected lock error, got {err:?}"
        );

        // Once `slots.lock` is released, `gd2` clears its entry cleanly without moving `wt1`.
        drop(held_lock);
        clear_pending_slot_reservation(&home, &locks, &gd2, None).unwrap();
        assert!(!pending_slots_path(&home).exists());
        let _ = wt1;
    }

    #[test]
    fn rollback_pending_save_error_reports_both_failures_and_preserves_cause_on_ok() {
        let pending_path = Path::new("/tmp/grove/slots-pending.json");

        let ok_err = report_rollback_pending_save_error(
            GroveError::Operational("original patch failed".into()),
            pending_path,
            Ok(()),
        );
        assert_eq!(ok_err.to_string(), "original patch failed");

        let combined = report_rollback_pending_save_error(
            GroveError::Operational("original patch failed".into()),
            pending_path,
            Err(GroveError::Operational("disk full writing pending".into())),
        );
        let msg = combined.to_string();
        assert!(
            msg.contains("original patch failed")
                && msg.contains("disk full writing pending")
                && msg.contains("grove hydrate"),
            "combined error must report both failures and retry guidance: {msg}"
        );
    }

    #[test]
    fn publication_rechecks_git_eligibility_before_writing_each_target_and_rolls_back() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=33200\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=33200\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33200)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-git-recheck".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let pre_a = fs::read_to_string(dir_a.join(".env.local")).unwrap();
        let pre_b = fs::read_to_string(dir_b.join(".env.local")).unwrap();

        // Case A: `b/.env.local` is force-staged after planning (bytes unchanged).
        let wt1_hook = wt1.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    git_ok(&wt1_hook, &["add", "-f", "b/.env.local"]);
                }
            },
        )
        .expect_err("must abort publication when target 2 becomes tracked after planning");
        assert!(
            err.to_string().contains("tracked in Git after planning"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_to_string(dir_a.join(".env.local")).unwrap(), pre_a);
        assert_eq!(fs::read_to_string(dir_b.join(".env.local")).unwrap(), pre_b);
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 1);
        assert!(!pending_slots_path(&home).exists());
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());

        // Unstage `b/.env.local` and verify Case B: `.gitignore` stops ignoring `b/.env.local`
        // after planning (bytes unchanged).
        git_ok(&wt1, &["rm", "--cached", "b/.env.local"]);
        let gitignore_path = wt1.join(".gitignore");
        let orig_gitignore = fs::read_to_string(&gitignore_path).unwrap();
        let gitignore_hook = gitignore_path.clone();
        let err2 = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::write(&gitignore_hook, "a/.env*\n").unwrap();
                }
            },
        )
        .expect_err("must abort publication when target 2 stops being gitignored after planning");
        fs::write(&gitignore_path, orig_gitignore).unwrap();
        assert!(
            err2.to_string()
                .contains("no longer gitignored after planning"),
            "unexpected error: {err2}"
        );
        assert_eq!(fs::read_to_string(dir_a.join(".env.local")).unwrap(), pre_a);
        assert_eq!(fs::read_to_string(dir_b.join(".env.local")).unwrap(), pre_b);
        let persisted2: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted2.entries[gd1.to_str().unwrap()].slot, 1);
        assert!(!pending_slots_path(&home).exists());
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
    }

    #[test]
    fn reallocate_keeps_pending_slot_reserved_on_post_publication_slots_sync_failure() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                ".env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let req1 = SlotRequest {
            repo_id: "repo-slots-sync-fail".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(fs::read_to_string(wt1.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));

        // Case A: Pre-publication failure (`Err`) leaves `slots.json` on slot 1 and cleans up
        // `slots-pending.json`.
        let pre_err = reallocate_slot_with_publish_and_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            |_home, _slots| {
                Err(GroveError::Operational(
                    "simulated pre-rename failure".into(),
                ))
            },
            || {},
            |_| {},
        )
        .expect_err("pre-publication failure must return error");
        assert!(pre_err.to_string().contains("simulated pre-rename failure"));
        let persisted_pre: SlotsState = read_json(&home.slots_path()).unwrap();
        let gd1_key = gd1.to_str().unwrap();
        assert_eq!(persisted_pre.entries[gd1_key].slot, 1);
        assert!(
            !pending_slots_path(&home).exists(),
            "pre-publication slots.json error must remove slots-pending.json"
        );

        // Case B: Post-publication directory `fsync` failure (`Ok(Some(sync_err))`) already
        // published slot 2 to `slots.json` on disk; `slots-pending.json` MUST retain slot 1!
        let sync_err = reallocate_slot_with_publish_and_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            |home_arg, slots_arg| {
                assert!(publish_slots_json_reporting_sync(home_arg, slots_arg)?.is_none());
                Ok(Some(io::Error::other("simulated parent dir fsync EIO")))
            },
            || {},
            |_| {},
        )
        .expect_err("post-publication sync failure must return error");
        let sync_msg = sync_err.to_string();
        assert!(
            sync_msg.contains("sync")
                && sync_msg.contains("slots-pending.json")
                && sync_msg.contains("grove hydrate"),
            "unexpected post-publication sync error: {sync_msg}"
        );

        let persisted_post: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(
            persisted_post.entries[gd1_key].slot, 2,
            "slots.json already contains published slot 2"
        );
        let pending_after: PendingSlotsState = read_json(&pending_slots_path(&home)).unwrap();
        assert_eq!(
            pending_after.entries[gd1_key].slot, 1,
            "old slot 1 must remain reserved in slots-pending.json after post-publication sync failure"
        );
        assert!(
            fs::read_to_string(wt1.join(".env.local"))
                .unwrap()
                .contains("DB_SCHEMA=schema_1"),
            "wt1 .env.local still references old slot 1 before dotenv patching runs"
        );

        // Sibling worktree MUST NOT steal slot 1 while wt1's `.env.local` still uses slot 1.
        let a2 = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-slots-sync-fail".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: ports_cfg,
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            a2.slot, 3,
            "sibling must skip both reserved old slot 1 and published slot 2"
        );
    }

    #[test]
    fn reallocate_first_allocation_sync_error_only_mentions_pending_reservation_when_present() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        fs::write(wt1.join(".env.local"), "USER_KEY=keep\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                ".env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let req1 = SlotRequest {
            repo_id: "repo-first-alloc-sync-fail".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };

        // Case A: First allocation (`existing == None`, `prior_pending == None`): post-publication
        // directory sync failure publishes slot 1 without creating `slots-pending.json`, so the
        // error must keep the sync context and `grove hydrate` guidance without claiming an old
        // slot reservation remains in `slots-pending.json`.
        let first_err = reallocate_slot_with_publish_and_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            |home_arg, slots_arg| {
                assert!(publish_slots_json_reporting_sync(home_arg, slots_arg)?.is_none());
                Ok(Some(io::Error::other("simulated parent dir fsync EIO")))
            },
            || {},
            |_| {},
        )
        .expect_err("post-publication sync failure on first allocation must return error");
        let first_msg = first_err.to_string();
        assert!(
            first_msg.contains("published slot 1")
                && first_msg.contains("simulated parent dir fsync EIO")
                && first_msg.contains("grove hydrate"),
            "unexpected first-allocation sync error: {first_msg}"
        );
        assert!(
            !first_msg.contains("old slot reservation")
                && !first_msg.contains("slots-pending.json"),
            "first-allocation sync error must not claim a pending reservation exists: {first_msg}"
        );
        let gd1_key = gd1.to_str().unwrap();
        let persisted_first: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_first.entries[gd1_key].slot, 1);
        assert!(
            !pending_slots_path(&home).exists(),
            "first allocation must not create slots-pending.json"
        );

        // Case B: No saved entry in `slots.json` (`existing == None`), but an earlier pending
        // reservation already exists in `slots-pending.json` (`prior_pending == Some(...)`):
        // post-publication sync failure MUST still report the held pending reservation.
        fs::remove_file(home.slots_path()).unwrap();
        let mut prior_pending_state = PendingSlotsState::default();
        prior_pending_state.entries.insert(
            gd1_key.to_string(),
            PendingSlotReservation {
                repo_id: "repo-first-alloc-sync-fail".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 1,
                extra_slots: Vec::new(),
                ports: Vec::new(),
            },
        );
        save_pending_slots(&home, &prior_pending_state).unwrap();

        let pending_err = reallocate_slot_with_publish_and_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            |home_arg, slots_arg| {
                assert!(publish_slots_json_reporting_sync(home_arg, slots_arg)?.is_none());
                Ok(Some(io::Error::other("simulated parent dir fsync EIO")))
            },
            || {},
            |_| {},
        )
        .expect_err("post-publication sync failure with prior_pending must return error");
        let pending_msg = pending_err.to_string();
        assert!(
            pending_msg.contains("published slot 2")
                && pending_msg.contains("simulated parent dir fsync EIO")
                && pending_msg.contains("old slot reservation")
                && pending_msg.contains("slots-pending.json")
                && pending_msg.contains("grove hydrate"),
            "expected held pending reservation guidance when prior_pending exists: {pending_msg}"
        );
        let persisted_second: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_second.entries[gd1_key].slot, 2);
        let pending_after: PendingSlotsState = read_json(&pending_slots_path(&home)).unwrap();
        assert_eq!(pending_after.entries[gd1_key].slot, 1);
    }

    #[test]
    fn reallocate_distinguishes_committed_reallocation_from_pending_cleanup_failure() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                ".env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let req1 = SlotRequest {
            repo_id: "repo-commit-cleanup-fail".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        let held_slots_lock = Arc::new(Mutex::new(None));
        let held_slots_lock_hook = Arc::clone(&held_slots_lock);
        let locks_hook = LockManager::from_home(&home);

        let req_with_deadline = SlotRequest {
            lock_deadline: Some(Instant::now() + Duration::from_millis(150)),
            ..req1
        };
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_with_deadline,
            &env_cfg,
            || {},
            move |_| {
                // Hold `slots.lock` right after the dotenv target commits so the post-commit
                // pending-reservation cleanup hits the lock deadline.
                let guard = locks_hook.acquire_slots(None).unwrap();
                *held_slots_lock_hook.lock().unwrap() = Some(guard);
            },
        )
        .expect_err("must report error when post-commit pending cleanup cannot acquire slots.lock");

        let msg = err.to_string();
        assert!(
            msg.contains("reallocation to slot 2 already committed")
                && msg.contains("clear_pending_slot_reservation")
                && msg.contains("without selecting another slot"),
            "unexpected error message: {msg}"
        );

        // Both `slots.json` and `.env.local` are already committed on slot 2.
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 2);
        assert!(fs::read_to_string(wt1.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(pending_slots_path(&home).exists());

        // Releasing `slots.lock` lets `clear_pending_slot_reservation` finish cleanup without
        // moving the committed slot.
        held_slots_lock.lock().unwrap().take();
        clear_pending_slot_reservation(&home, &locks, &gd1, None).unwrap();
        assert!(!pending_slots_path(&home).exists());
        let persisted_after: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_after.entries[gd1.to_str().unwrap()].slot, 2);
    }

    #[test]
    fn incoming_journal_recognizes_completed_cleanup_write_and_rejects_different_bytes() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let orig_a_user = "CUSTOM_A=keep\nPORT=33500\n";
        fs::write(dir_a.join(".env.local"), orig_a_user).unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=33500\n").unwrap();

        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33500)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33500)]),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            )]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-cleanup-journal".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_a_and_b,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Simulate an interrupted cleanup run after removing `a/.env.local` from config:
        // Grove stripped the managed block from `a/.env.local` (leaving `orig_a_user`) and
        // stopped before removing the journal.
        let a_file = dir_a.join(".env.local");
        let patched_a_bytes = fs::read(&a_file).unwrap();
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let cleanup_journal = PortPatchRecoveryJournal {
            version: STATE_SCHEMA_VERSION,
            target_slot: 1,
            entries: vec![PortPatchRecoveryEntry {
                rel_key: "a/.env.local".to_string(),
                existed: true,
                secret_mode: 0o600,
                original_bytes_hex: Some(bytes_to_hex(&patched_a_bytes)),
                new_bytes_hex: bytes_to_hex(orig_a_user.as_bytes()),
                removed: false,
                cleanup: true,
            }],
            managed_targets: vec!["a/.env.local".to_string(), "b/.env.local".to_string()],
            synthesized_managed_targets: Vec::new(),
            committed: false,
            tx_id: None,
        };
        write_json_atomic(&recovery_path, &cleanup_journal, 0o600).unwrap();

        let req_b_only = SlotRequest {
            ports_config: cfg_b_only,
            ..req_both
        };
        let a1_b_only = allocate_or_get_slot(&home, &locks, &req_b_only).unwrap();

        // Different bytes without a managed block MUST still be rejected and retain the journal.
        fs::write(&a_file, "CUSTOM_A=keep\nPORT=33501\nEXTERNAL=1\n").unwrap();
        let err = patch_worktree_env_files(&git, &wt1, &gd1, &a1_b_only, &env_cfg)
            .expect_err("different bytes without managed block must still fail reconciliation");
        assert!(err.to_string().contains("cannot safely reconcile"));
        assert!(recovery_path.exists());

        // Exact match to the interrupted cleanup write's `new_bytes` MUST be accepted as already
        // reconciled and clear the journal!
        fs::write(&a_file, orig_a_user).unwrap();
        patch_worktree_env_files(&git, &wt1, &gd1, &a1_b_only, &env_cfg).unwrap();
        assert_eq!(fs::read_to_string(&a_file).unwrap(), orig_a_user);
        assert!(
            !recovery_path.exists(),
            "recovery journal must be cleared once completed cleanup write is recognized"
        );
    }

    #[test]
    fn rollback_refuses_to_overwrite_or_unlink_target_staged_after_publication() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=33600\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=33600\n").unwrap();

        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33600)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };

        let req1 = SlotRequest {
            repo_id: "repo-rollback-git-recheck".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: ports_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Case A: Existing `a/.env.local` is force-staged (`git add -f`) after publication,
        // before `b/.env.local` fails (read-only `b/`). Rollback must refuse to overwrite A.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_b.clone(), 0o755)],
        };
        let wt1_hook = wt1.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req1,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    git_ok(&wt1_hook, &["add", "-f", "a/.env.local"]);
                }
            },
        )
        .expect_err("rollback must refuse to overwrite a target staged after publication");
        let msg = err.to_string();
        assert!(
            msg.contains("a/.env.local")
                && msg.contains("tracked in Git")
                && msg.contains("recovery state"),
            "unexpected error: {msg}"
        );
        // `a/.env.local` still holds slot 2 (was NOT overwritten by rollback).
        assert!(fs::read_to_string(dir_a.join(".env.local"))
            .unwrap()
            .contains("PORT=33602"));
        assert!(gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home).exists());

        // Case B: Newly created `a/.env.local` is force-staged after publication, before `b/`
        // fails. Rollback must refuse to unlink the staged file.
        let (_temp2, home2, wt1_b, gd1_b, _wt2_b, _gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let dir_a2 = wt1_b.join("a");
        let dir_b2 = wt1_b.join("b");
        fs::create_dir_all(&dir_a2).unwrap();
        fs::create_dir_all(&dir_b2).unwrap();
        fs::write(dir_b2.join(".env.local"), "PORT=33600\n").unwrap();

        let req2 = SlotRequest {
            repo_id: "repo-rollback-git-recheck-new".to_string(),
            gitdir: gd1_b.clone(),
            worktree_path: wt1_b.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let b1 = allocate_or_get_slot(&home2, &locks2, &req2).unwrap();
        patch_worktree_env_files(&git, &wt1_b, &gd1_b, &b1, &env_cfg).unwrap();
        fs::remove_file(dir_a2.join(".env.local")).unwrap();

        fs::set_permissions(&dir_b2, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard2 = ModeRestoreGuard {
            paths: vec![(dir_b2.clone(), 0o755)],
        };
        let wt1_b_hook = wt1_b.clone();
        let err2 = reallocate_slot_with_hooks(
            &home2,
            &locks2,
            &git,
            &req2,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    git_ok(&wt1_b_hook, &["add", "-f", "a/.env.local"]);
                }
            },
        )
        .expect_err(
            "rollback must refuse to unlink a newly created target staged after publication",
        );
        assert!(err2.to_string().contains("tracked in Git"));
        assert!(
            dir_a2.join(".env.local").exists(),
            "rollback must NOT unlink staged a/.env.local"
        );
        assert!(gd1_b.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home2).exists());
    }

    #[test]
    fn finalize_rollback_recovery_journal_reports_unlink_error_and_accepts_not_found() {
        let temp = TempDir::new().unwrap();
        let gitdir = fs::canonicalize(temp.path()).unwrap().join("gitdir");
        fs::create_dir_all(&gitdir).unwrap();
        let gitdir_root = SafeRoot::open(&gitdir).unwrap();
        let recovery_path = gitdir.join(PORT_PATCH_RECOVERY_FILE);

        // Absent journal (`NotFound`) must succeed with zero rollback errors.
        let mut errors_missing = Vec::new();
        finalize_rollback_recovery_journal(
            &gitdir_root,
            &recovery_path,
            true,
            None,
            &mut errors_missing,
        );
        assert!(
            errors_missing.is_empty(),
            "NotFound must be treated as success, got: {errors_missing:?}"
        );

        // Unlink failure on read-only gitdir must be recorded in `rollback_errors`.
        fs::write(&recovery_path, "{}\n").unwrap();
        fs::set_permissions(&gitdir, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(gitdir.clone(), 0o755)],
        };
        let mut errors_ro = Vec::new();
        finalize_rollback_recovery_journal(
            &gitdir_root,
            &recovery_path,
            true,
            None,
            &mut errors_ro,
        );
        fs::set_permissions(&gitdir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            errors_ro.len(),
            1,
            "failed journal unlink must be pushed to rollback_errors: {errors_ro:?}"
        );
        assert!(
            errors_ro[0].contains(PORT_PATCH_RECOVERY_FILE),
            "error must name recovery journal path: {}",
            errors_ro[0]
        );
        assert!(
            recovery_path.exists(),
            "journal remains on disk when unlink failed"
        );
    }

    #[test]
    fn interrupted_retry_retains_unchanged_active_target_in_recovery_journal_managed_targets() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        // Initial patch manages ONLY `b/.env.local` in `grove-port-targets.json`.
        let req_b = SlotRequest {
            repo_id: "repo-unchanged-managed".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_b).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Failed reallocation to slot 2 creates `a/.env.local` (slot 2) and fails rollback on A
        // while `b/.env.local` stays on slot 1 (`grove-port-targets.json` still only lists B).
        let req_both = SlotRequest {
            ports_config: cfg_a_and_b,
            ..req_b.clone()
        };
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_both,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("initial reallocation must fail rollback");

        // Now restore permissions and run a retry for slot 2 (e.g., `grove hydrate`), where
        // `a/.env.local` is ALREADY on slot 2 (unchanged active target!) and only `b/.env.local`
        // changes. Capture the recovery journal written BEFORE `save_port_managed_targets`, and
        // simulate a crash right before `grove-port-targets.json` is written!
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let slot2_assignment = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(slot2_assignment.slot, 2);

        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let captured_retry_journal = Arc::new(Mutex::new(None));
        let captured_retry_journal_hook = Arc::clone(&captured_retry_journal);
        let recovery_path_hook = recovery_path.clone();

        let _ = patch_worktree_env_files_transactional_with_hooks(
            &git,
            &wt1,
            &gd1,
            &slot2_assignment,
            &env_cfg,
            move |_rel| {
                // Capture the journal written during Phase 2 before Phase 4 runs.
                *captured_retry_journal_hook.lock().unwrap() =
                    Some(fs::read(&recovery_path_hook).unwrap());
            },
            |_gitdir, _files| {
                Err(GroveError::Operational(
                    "simulated crash before save_port_managed_targets".into(),
                ))
            },
        );

        let retry_journal_bytes = captured_retry_journal
            .lock()
            .unwrap()
            .clone()
            .expect("retry must write recovery journal");
        let retry_journal: PortPatchRecoveryJournal =
            serde_json::from_slice(&retry_journal_bytes).unwrap();
        // `a/.env.local` was unchanged during the retry, so it is NOT in `entries`,
        // yet it MUST remain named in `managed_targets`!
        assert!(
            retry_journal
                .entries
                .iter()
                .all(|e| e.rel_key != "a/.env.local"),
            "unchanged active target a/.env.local should not be in entries: {retry_journal:?}"
        );
        assert!(
            retry_journal
                .managed_targets
                .contains(&"a/.env.local".to_string()),
            "unchanged active target a/.env.local must remain in managed_targets: {retry_journal:?}"
        );

        // Simulate the crash state directly: `grove-port-targets.json` still only lists B,
        // `grove-port-patch-recovery.json` holds the retry journal (where A is ONLY in
        // `managed_targets`), and `a/.env.local` still has slot 2's managed port block.
        fs::write(&recovery_path, &retry_journal_bytes).unwrap();
        let ledger: PortManagedTargets = read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert!(!ledger.files.contains("a/.env.local"));

        // User removes `a/.env.local` from config and runs next retry/reallocation:
        // Grove MUST still reconcile and remove `a/.env.local` using `managed_targets`!
        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 3);
        assert!(
            !dir_a.join(".env.local").exists(),
            "unchanged active target named only in recovery managed_targets must be reconciled on retry"
        );
        assert!(fs::read_to_string(dir_b.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_3"));
        assert!(!recovery_path.exists());
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn metadata_rollback_restores_or_unlinks_managed_targets_after_post_rename_save_failure() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::write(dir_a.join(".env.local"), "PORT=33700\n").unwrap();
        fs::write(dir_b.join(".env.local"), "PORT=33700\n").unwrap();

        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33700)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 33700)]),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            )]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-targets-rollback".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_a_and_b,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        let targets_path = gd1.join(PORT_TARGETS_FILE);
        assert!(!targets_path.exists());

        // Case A: No prior `grove-port-targets.json` existed; `save_port_managed_targets`
        // publishes the new ledger and then fails (post-rename dir sync error). Rollback MUST
        // unlink `grove-port-targets.json` rather than leaving a newly created ledger behind.
        let res_no_prior = patch_worktree_env_files_transactional_with_hooks(
            &git,
            &wt1,
            &gd1,
            &a1,
            &env_cfg,
            |_| {},
            |gd, files| {
                save_port_managed_targets(gd, files)?;
                Err(GroveError::Io(io::Error::other(
                    "simulated post-rename dir sync failure",
                )))
            },
        );
        assert!(
            matches!(res_no_prior, Err(PatchRollbackError::RolledBack { .. })),
            "expected clean rollback when no prior ledger existed"
        );
        assert!(
            !targets_path.exists(),
            "rollback must unlink grove-port-targets.json when none existed beforehand"
        );
        assert_eq!(
            fs::read_to_string(dir_a.join(".env.local")).unwrap(),
            "PORT=33700\n"
        );
        assert_eq!(
            fs::read_to_string(dir_b.join(".env.local")).unwrap(),
            "PORT=33700\n"
        );

        // Commit initial A+B cleanly so `grove-port-targets.json` exists with {a, b}.
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let prior_targets_bytes = fs::read(&targets_path).unwrap();
        let prior_ledger: PortManagedTargets = read_json(&targets_path).unwrap();
        assert_eq!(
            prior_ledger.files,
            BTreeSet::from(["a/.env.local".to_string(), "b/.env.local".to_string()])
        );
        let pre_a = fs::read_to_string(dir_a.join(".env.local")).unwrap();
        let pre_b = fs::read_to_string(dir_b.join(".env.local")).unwrap();

        // Case B: Config removes `a/.env.local`; `save_port_managed_targets` publishes {b} and
        // fails post-rename. Rollback MUST restore the exact prior `grove-port-targets.json`
        // (still listing both `a/.env.local` and `b/.env.local`) along with the dotenv files!
        let req_b = SlotRequest {
            ports_config: cfg_b_only,
            ..req_both
        };
        let a1_b = allocate_or_get_slot(&home, &locks, &req_b).unwrap();
        let res_with_prior = patch_worktree_env_files_transactional_with_hooks(
            &git,
            &wt1,
            &gd1,
            &a1_b,
            &env_cfg,
            |_| {},
            |gd, files| {
                save_port_managed_targets(gd, files)?;
                Err(GroveError::Io(io::Error::other(
                    "simulated post-rename dir sync failure",
                )))
            },
        );
        assert!(
            matches!(res_with_prior, Err(PatchRollbackError::RolledBack { .. })),
            "expected clean rollback restoring prior ledger"
        );
        assert_eq!(
            fs::read(&targets_path).unwrap(),
            prior_targets_bytes,
            "rollback must restore exact prior grove-port-targets.json bytes"
        );
        assert_eq!(fs::read_to_string(dir_a.join(".env.local")).unwrap(), pre_a);
        assert_eq!(fs::read_to_string(dir_b.join(".env.local")).unwrap(), pre_b);
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
    }

    #[test]
    fn reallocate_refuses_to_release_old_slot_when_formerly_managed_target_is_staged_with_managed_block(
    ) {
        use crate::canonicalize_best_effort;
        use crate::git::GitMode;
        use crate::ports::reallocate_slot;

        let tmp = tempfile::tempdir().unwrap();
        let home = GroveHome::ensure_initialized_at(tmp.path().join("grove-home")).unwrap();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::default();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = git.run_strs(GitMode::Mutating, cwd, args).unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                out.stderr_lossy()
            );
        };
        run_git(&repo, &["init", "-b", "main"]);
        run_git(&repo, &["config", "user.email", "t@example.com"]);
        run_git(&repo, &["config", "user.name", "Test"]);
        fs::write(repo.join(".gitignore"), ".env.local\n**/.env.local\n").unwrap();
        fs::write(repo.join("README.md"), "hi\n").unwrap();
        run_git(&repo, &["add", ".gitignore", "README.md"]);
        run_git(&repo, &["commit", "-m", "init"]);

        let wt1 = tmp.path().join("wt1");
        let wt2 = tmp.path().join("wt2");
        run_git(
            &repo,
            &["worktree", "add", "-b", "b1", wt1.to_str().unwrap()],
        );
        run_git(
            &repo,
            &["worktree", "add", "-b", "b2", wt2.to_str().unwrap()],
        );
        let gd1 = canonicalize_best_effort(&PathBuf::from(
            git.run_strs(GitMode::ReadOnly, &wt1, &["rev-parse", "--git-dir"])
                .unwrap()
                .stdout_lossy()
                .trim(),
        ));
        let gd2 = canonicalize_best_effort(&PathBuf::from(
            git.run_strs(GitMode::ReadOnly, &wt2, &["rev-parse", "--git-dir"])
                .unwrap()
                .stdout_lossy()
                .trim(),
        ));

        fs::create_dir_all(wt1.join("a")).unwrap();
        fs::create_dir_all(wt1.join("b")).unwrap();
        let env_cfg = EnvConfig::default();

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let req_both = SlotRequest {
            repo_id: "repo-staged-retired".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(fs::read_to_string(wt1.join("a/.env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));

        // User force-stages `a/.env.local` while it still contains the Grove managed block
        // (`DB_SCHEMA=schema_1`), then removes `a/.env.local` from config and reallocates.
        run_git(&wt1, &["add", "-f", "a/.env.local"]);

        let cfg_b_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let req_b = SlotRequest {
            ports_config: cfg_b_only,
            ..req_both
        };

        let err = reallocate_slot(&home, &locks, &git, &req_b, &env_cfg)
            .expect_err("must refuse reallocation when staged formerly-managed target still holds managed block");
        assert!(
            err.to_string().contains("a/.env.local") && err.to_string().contains("tracked"),
            "unexpected error: {err}"
        );

        // Slot 1 MUST remain reserved for wt1 (sibling wt2 cannot claim slot 1!).
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-staged-retired".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(sib.slot, 2, "sibling must not claim wt1's retained slot 1");

        // Once the user removes the managed block from the tracked file, reallocation succeeds
        // and releases slot 1 cleanly.
        fs::write(wt1.join("a/.env.local"), "USER_ONLY=1\n").unwrap();
        let moved = reallocate_slot(&home, &locks, &git, &req_b, &env_cfg)
            .expect("reallocation succeeds once tracked file no longer has managed block");
        assert_ne!(moved.slot, 1);
    }

    #[test]
    fn incoming_managed_target_preserves_preexisting_empty_file_when_origin_unknown() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        // Pre-existing empty `a/.env.local` with NO `grove-local-sums.json` entry.
        let a_file = dir_a.join(".env.local");
        fs::write(&a_file, "").unwrap();
        fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        // Initial patch manages ONLY `b/.env.local`.
        let req_b = SlotRequest {
            repo_id: "repo-preexisting-empty-origin".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_b).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(!gd1.join("grove-local-sums.json").exists());

        // Failed reallocation to slot 2 adds a managed block to the pre-existing empty
        // `a/.env.local` (`existed: true`) and fails rollback on A while B stays on slot 1.
        let req_both = SlotRequest {
            ports_config: cfg_a_and_b,
            ..req_b.clone()
        };
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let _guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_both,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("initial reallocation must fail rollback");

        // Interrupted retry for slot 2 replaces A's detailed journal entry with name-only
        // `managed_targets` before crashing prior to `save_port_managed_targets`.
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let slot2_assignment = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(slot2_assignment.slot, 2);

        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let captured_retry_journal = Arc::new(Mutex::new(None));
        let captured_retry_journal_hook = Arc::clone(&captured_retry_journal);
        let recovery_path_hook = recovery_path.clone();

        let _ = patch_worktree_env_files_transactional_with_hooks(
            &git,
            &wt1,
            &gd1,
            &slot2_assignment,
            &env_cfg,
            move |_rel| {
                *captured_retry_journal_hook.lock().unwrap() =
                    Some(fs::read(&recovery_path_hook).unwrap());
            },
            |_gitdir, _files| {
                Err(GroveError::Operational(
                    "simulated crash before save_port_managed_targets".into(),
                ))
            },
        );

        let retry_journal_bytes = captured_retry_journal
            .lock()
            .unwrap()
            .clone()
            .expect("retry must write recovery journal");
        let retry_journal: PortPatchRecoveryJournal =
            serde_json::from_slice(&retry_journal_bytes).unwrap();
        assert!(retry_journal
            .entries
            .iter()
            .all(|e| e.rel_key != "a/.env.local"));
        assert!(retry_journal
            .managed_targets
            .contains(&"a/.env.local".to_string()));
        assert!(
            !retry_journal
                .synthesized_managed_targets
                .contains(&"a/.env.local".to_string()),
            "pre-existing empty a/.env.local must NOT be marked synthesized: {retry_journal:?}"
        );

        // Put the interrupted retry journal on disk, then remove `a/.env.local` from config.
        fs::write(&recovery_path, &retry_journal_bytes).unwrap();
        let healed =
            reallocate_slot_with_hooks(&home, &locks, &git, &req_b, &env_cfg, || {}, |_| {})
                .unwrap();
        assert_eq!(healed.slot, 3);
        assert!(
            a_file.exists(),
            "pre-existing empty a/.env.local must be preserved (NOT unlinked)"
        );
        assert_eq!(
            fs::read_to_string(&a_file).unwrap(),
            "",
            "managed port block must be stripped while preserving the pre-existing empty file"
        );
        assert!(fs::read_to_string(dir_b.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_3"));
        assert!(!recovery_path.exists());
        assert!(!pending_slots_path(&home).exists());

        // Case B: Older name-only journal (no `synthesized_managed_targets`, no local-sums entry)
        // must also preserve the file and strip only the managed block.
        fs::write(
            &a_file,
            "# >>> grove managed ports >>>\nDB_SCHEMA=schema_9\n# <<< grove managed ports <<<\n",
        )
        .unwrap();
        let legacy_journal = PortPatchRecoveryJournal {
            version: STATE_SCHEMA_VERSION,
            target_slot: 3,
            entries: Vec::new(),
            managed_targets: vec!["a/.env.local".to_string(), "b/.env.local".to_string()],
            synthesized_managed_targets: Vec::new(),
            committed: false,
            tx_id: None,
        };
        write_json_atomic(&recovery_path, &legacy_journal, 0o600).unwrap();
        patch_worktree_env_files(&git, &wt1, &gd1, &healed, &env_cfg).unwrap();
        assert!(
            a_file.exists(),
            "file with unknown origin in legacy name-only journal must NOT be unlinked"
        );
        assert_eq!(fs::read_to_string(&a_file).unwrap(), "");
        assert!(!recovery_path.exists());
    }

    #[test]
    fn committed_patch_reports_journal_unlink_failure_and_retries_without_replaying() {
        let (_temp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_a_and_b = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-committed-journal-unlink".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_a_and_b,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

        // Case A: Reallocate after removing `a/.env.local` from config, and inject an unlink
        // failure on `grove-port-patch-recovery.json` AFTER `grove-port-targets.json` commits.
        let req_b = SlotRequest {
            ports_config: cfg_b_only,
            ..req_both.clone()
        };
        let err = reallocate_slot_with_all_hooks(
            &home,
            &locks,
            &git,
            &req_b,
            &env_cfg,
            publish_slots_json_reporting_sync,
            || {},
            |_| {},
            save_port_managed_targets_with_tx,
            |_gitdir_root| {
                Err(GroveError::Io(io::Error::other(
                    "simulated recovery journal unlink failure",
                )))
            },
        )
        .expect_err("post-commit journal unlink failure must be reported");

        let msg = err.to_string();
        assert!(
            msg.contains("reallocation to slot 2 already committed")
                && msg.contains(PORT_PATCH_RECOVERY_FILE)
                && msg.contains("without rolling back"),
            "unexpected error message: {msg}"
        );

        // Neither `slots.json`, `grove-port-targets.json`, nor dotenv files were rolled back.
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 2);
        assert_eq!(fs::read_to_string(&a_file).unwrap(), "CUSTOM_A=keep\n");
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        let ledger: PortManagedTargets = read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(ledger.files, BTreeSet::from(["b/.env.local".to_string()]));
        assert!(!pending_slots_path(&home).exists());

        // The leftover journal on disk was marked `committed: true` with empty entries.
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        assert!(recovery_path.exists());
        let leftover_journal: PortPatchRecoveryJournal = read_json(&recovery_path).unwrap();
        assert!(leftover_journal.committed);
        assert!(leftover_journal.entries.is_empty());

        // User edits the already-cleaned inactive file `a/.env.local`, then retries hydration
        // (`allocate_or_get_slot` + `patch_worktree_env_files`). Retry must keep slot 2, must NOT
        // replay or reject the edit on `a/.env.local`, and must unlink the stale journal.
        let user_edited_a = "CUSTOM_A=keep\nUSER_POST_CLEANUP_EDIT=1\n";
        fs::write(&a_file, user_edited_a).unwrap();
        let retry_assignment = allocate_or_get_slot(&home, &locks, &req_b).unwrap();
        assert_eq!(retry_assignment.slot, 2);
        patch_worktree_env_files(&git, &wt1, &gd1, &retry_assignment, &env_cfg).unwrap();
        assert_eq!(fs::read_to_string(&a_file).unwrap(), user_edited_a);
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(
            !recovery_path.exists(),
            "retry must unlink stale committed journal"
        );

        // Case B: Even when `<gitdir>` becomes read-only (`0o555`) immediately after
        // `save_port_managed_targets_with_tx` so BOTH journal unlink AND marking `committed: true`
        // fail, `grove-port-targets.json`'s `committed_tx_id` still lets retry skip replaying the
        // stale cleanup entry after permissions are restored and the user edits `a/.env.local`.
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        let a2_both = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a2_both.slot, 2);
        patch_worktree_env_files(&git, &wt1, &gd1, &a2_both, &env_cfg).unwrap();

        let _guard = ModeRestoreGuard {
            paths: vec![(gd1.clone(), 0o755)],
        };
        let gd1_hook = gd1.clone();
        let err_ro = reallocate_slot_with_all_hooks(
            &home,
            &locks,
            &git,
            &req_b,
            &env_cfg,
            publish_slots_json_reporting_sync,
            || {},
            |_| {},
            move |gd, files, tx_id| {
                save_port_managed_targets_with_tx(gd, files, tx_id)?;
                fs::set_permissions(&gd1_hook, fs::Permissions::from_mode(0o555)).unwrap();
                Ok(())
            },
            |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
        )
        .expect_err("read-only gitdir journal unlink failure must be reported");
        fs::set_permissions(&gd1, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            err_ro
                .to_string()
                .contains("reallocation to slot 1 already committed"),
            "unexpected error: {err_ro}"
        );
        let persisted_ro: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_ro.entries[gd1.to_str().unwrap()].slot, 1);
        assert_eq!(fs::read_to_string(&a_file).unwrap(), "CUSTOM_A=keep\n");
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));
        let ro_journal: PortPatchRecoveryJournal = read_json(&recovery_path).unwrap();
        assert!(
            !ro_journal.committed && !ro_journal.entries.is_empty(),
            "read-only gitdir prevented overwriting journal with committed=true"
        );
        let ro_ledger: PortManagedTargets = read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(ro_ledger.committed_tx_id, ro_journal.tx_id);

        let user_edited_a_ro = "CUSTOM_A=keep\nUSER_EDIT_AFTER_RO_DIR=1\n";
        fs::write(&a_file, user_edited_a_ro).unwrap();
        let retry_ro = allocate_or_get_slot(&home, &locks, &req_b).unwrap();
        assert_eq!(retry_ro.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &retry_ro, &env_cfg).unwrap();
        assert_eq!(fs::read_to_string(&a_file).unwrap(), user_edited_a_ro);
        assert!(!recovery_path.exists());
    }

    #[test]
    fn commit_check_aborts_and_rolls_back_when_skipped_retired_target_regains_managed_block() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-skipped-retired-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let orig_b_content = fs::read_to_string(&b_file).unwrap();
        assert!(orig_b_content.contains("DB_SCHEMA=schema_1"));
        assert!(fs::read_to_string(&a_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));

        // Stage `a/.env.local` while it still holds `DB_SCHEMA=schema_1`, then strip the managed
        // block from the working copy so the planner skips `a/.env.local` as a clean tracked file.
        git_ok(&wt1, &["add", "-f", "a/.env.local"]);
        fs::write(&a_file, "USER_ONLY=1\n").unwrap();

        let req_b = SlotRequest {
            ports_config: cfg_b_only,
            ..req_both
        };

        // Case A: Mid-transaction `git restore -- a/.env.local` right after `b/.env.local`
        // publishes restores the staged managed block to `a/.env.local`. The commit check MUST
        // catch it, roll back `b/.env.local`, leave `a/.env.local` in `grove-port-targets.json`,
        // and keep slot 1 reserved for `wt1`.
        let wt1_hook = wt1.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_b,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("b/.env.local") {
                    git_ok(&wt1_hook, &["restore", "--", "a/.env.local"]);
                }
            },
        )
        .expect_err("commit check must abort when skipped retired target regains managed block");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("a/.env.local") && err_msg.contains("managed port block"),
            "unexpected error message: {err_msg}"
        );
        assert_eq!(
            fs::read_to_string(&b_file).unwrap(),
            orig_b_content,
            "b/.env.local must be rolled back to slot 1"
        );
        let ledger_after_abort: PortManagedTargets =
            read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(
            ledger_after_abort.files,
            BTreeSet::from(["a/.env.local".to_string(), "b/.env.local".to_string()]),
            "grove-port-targets.json must still retain a/.env.local after rollback"
        );
        assert!(!gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        let persisted_after_abort: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_after_abort.entries[gd1.to_str().unwrap()].slot, 1);

        // Sibling worktree MUST NOT be able to claim wt1's retained slot 1.
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-skipped-retired-commit-check".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(sib.slot, 2, "sibling must not steal wt1's retained slot 1");

        // Case B: Mid-transaction replacement of `a/.env.local` with a symlink MUST also abort,
        // roll back `b/.env.local`, and keep slot 1 reserved.
        fs::write(&a_file, "USER_ONLY=1\n").unwrap();
        let external_target = wt1.join("outside.txt");
        fs::write(&external_target, "EXTERNAL=1\n").unwrap();
        let a_file_hook = a_file.clone();
        let external_target_hook = external_target.clone();
        let err_symlink = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_b,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("b/.env.local") {
                    fs::remove_file(&a_file_hook).unwrap();
                    symlink(&external_target_hook, &a_file_hook).unwrap();
                }
            },
        )
        .expect_err("commit check must abort when skipped retired target becomes a symlink");
        assert!(
            err_symlink.to_string().contains("symlink"),
            "unexpected symlink error: {err_symlink}"
        );
        assert_eq!(fs::read_to_string(&b_file).unwrap(), orig_b_content);
        let persisted_after_symlink: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(
            persisted_after_symlink.entries[gd1.to_str().unwrap()].slot,
            1
        );

        // Case C: When `a/.env.local` remains block-free through commit, reallocation succeeds
        // cleanly, moves `wt1` off slot 1, and leaves `a/.env.local` untouched.
        fs::remove_file(&a_file).unwrap();
        fs::write(&a_file, "USER_ONLY=1\n").unwrap();
        let moved = super::reallocate_slot(&home, &locks, &git, &req_b, &env_cfg)
            .expect("reallocation must succeed when skipped retired target stays block-free");
        assert_ne!(moved.slot, 1);
        assert_eq!(
            fs::read_to_string(&a_file).unwrap(),
            "USER_ONLY=1\n",
            "block-free tracked a/.env.local must remain untouched"
        );
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains(&format!("DB_SCHEMA=schema_{}", moved.slot)));
        let ledger_after_move: PortManagedTargets =
            read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(
            ledger_after_move.files,
            BTreeSet::from(["b/.env.local".to_string()])
        );
    }

    #[test]
    fn metadata_rollback_fails_closed_when_ledger_commit_state_is_unreadable() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();

        let cfg_a_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "a/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };

        let req_a = SlotRequest {
            repo_id: "repo-unreadable-ledger-rollback".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_a_only,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_a).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(fs::read_to_string(&a_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_1"));
        assert!(!b_file.exists());
        assert!(!gd1.join("grove-local-sums.json").exists());

        // Case A: Reallocate from `a/.env.local` (slot 1) to newly synthesized `b/.env.local`
        // (slot 2), injecting a post-rename `save_port_managed_targets` failure where restoring
        // the prior ledger fails (`gd1` becomes `0o555`) AND `grove-port-targets.json` becomes
        // unreadable (`0o000`). Rollback MUST fail closed and leave dotenv files,
        // `grove-local-sums.json`, recovery journal, and slot reservations untouched!
        let targets_path = gd1.join(PORT_TARGETS_FILE);
        let sums_path = gd1.join("grove-local-sums.json");
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        let _guard = ModeRestoreGuard {
            paths: vec![(gd1.clone(), 0o755), (targets_path.clone(), 0o600)],
        };

        let req_b = SlotRequest {
            ports_config: cfg_b_only,
            ..req_a
        };
        let err = reallocate_slot_with_all_hooks(
            &home,
            &locks,
            &git,
            &req_b,
            &env_cfg,
            publish_slots_json_reporting_sync,
            || {},
            |_| {},
            |gd, files, tx_id| {
                save_port_managed_targets_with_tx(gd, files, tx_id)?;
                fs::set_permissions(
                    gd.join(PORT_TARGETS_FILE),
                    fs::Permissions::from_mode(0o000),
                )
                .unwrap();
                fs::set_permissions(gd, fs::Permissions::from_mode(0o555)).unwrap();
                Err(GroveError::Io(io::Error::other(
                    "simulated post-rename dir sync failure",
                )))
            },
            |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
        )
        .expect_err("unreadable ledger after restore failure must fail closed");

        fs::set_permissions(&gd1, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&targets_path, fs::Permissions::from_mode(0o600)).unwrap();

        let msg = err.to_string();
        assert!(
            msg.contains("cannot verify whether committed_tx_id")
                && msg.contains("rolling back already-updated dotenv files failed"),
            "unexpected fail-closed error: {msg}"
        );
        assert_eq!(
            fs::read_to_string(&a_file).unwrap(),
            "CUSTOM_A=keep\n",
            "retired a/.env.local must NOT be rolled back when ledger commit state is unknown"
        );
        assert!(
            b_file.exists()
                && fs::read_to_string(&b_file)
                    .unwrap()
                    .contains("DB_SCHEMA=schema_2"),
            "published b/.env.local must NOT be rolled back when ledger commit state is unknown"
        );
        let sums_after: super::LocalSums = read_json(&sums_path).unwrap();
        assert!(
            sums_after.files.contains_key("b/.env.local"),
            "grove-local-sums.json must NOT be rolled back when ledger commit state is unknown"
        );
        assert!(
            recovery_path.exists(),
            "recovery journal must remain intact when ledger commit state is unknown"
        );
        let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted.entries[gd1.to_str().unwrap()].slot, 2);
        assert!(
            pending_slots_path(&home).exists(),
            "old slot 1 reservation must remain in slots-pending.json"
        );

        // Sibling `wt2` must not claim either slot 1 (pending) or slot 2 (active).
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-unreadable-ledger-rollback".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib.slot, 3,
            "sibling must skip both pending slot 1 and active slot 2"
        );

        // Case B: When ledger restore fails (`gd1` is `0o555`) BUT `grove-port-targets.json` is
        // readable and verified NOT to carry the new `tx_id`, rollback MUST proceed on dotenv
        // files and `grove-local-sums.json` while still reporting `RollbackFailed`.
        let (_temp2, home2, wt2_a, gd2_a, _wt2_b, _gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let dir2_a = wt2_a.join("a");
        let dir2_b = wt2_a.join("b");
        fs::create_dir_all(&dir2_a).unwrap();
        fs::create_dir_all(&dir2_b).unwrap();
        let a2_file = dir2_a.join(".env.local");
        let b2_file = dir2_b.join(".env.local");
        fs::write(&a2_file, "CUSTOM_A=keep\n").unwrap();

        let req2_a = SlotRequest {
            repo_id: "repo-verified-nonmatching-tx".to_string(),
            gitdir: gd2_a.clone(),
            worktree_path: wt2_a.clone(),
            ports_config: PortsConfig {
                base_stride: 10,
                vars: BTreeMap::new(),
                files: BTreeMap::from([(
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                )]),
            },
            is_primary: false,
            lock_deadline: None,
        };
        let s1 = allocate_or_get_slot(&home2, &locks2, &req2_a).unwrap();
        patch_worktree_env_files(&git, &wt2_a, &gd2_a, &s1, &env_cfg).unwrap();
        let orig_a2 = fs::read_to_string(&a2_file).unwrap();

        let _guard2 = ModeRestoreGuard {
            paths: vec![(gd2_a.clone(), 0o755)],
        };
        let err_nonmatching = super::patch_worktree_env_files_transactional_with_all_hooks(
            &git,
            &wt2_a,
            &gd2_a,
            &SlotAssignment {
                slot: 2,
                rendered_files: BTreeMap::from([(
                    "b/.env.local".to_string(),
                    BTreeMap::from([("DB_SCHEMA".to_string(), "schema_2".to_string())]),
                )]),
                ..s1
            },
            &env_cfg,
            |_| {},
            |gd, _files, _tx_id| {
                // Fail BEFORE writing the new ledger, and make `gd` read-only so restore fails
                // while the old readable ledger clearly carries a non-matching `committed_tx_id`.
                fs::set_permissions(gd, fs::Permissions::from_mode(0o555)).unwrap();
                Err(GroveError::Io(io::Error::other(
                    "simulated pre-rename ledger failure",
                )))
            },
            |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
        );
        fs::set_permissions(&gd2_a, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(
                err_nonmatching,
                Err(PatchRollbackError::RollbackFailed { .. })
            ),
            "expected RollbackFailed when restore_targets fails on read-only gitdir"
        );
        assert_eq!(
            fs::read_to_string(&a2_file).unwrap(),
            orig_a2,
            "a/.env.local must be rolled back when ledger is readable with non-matching tx_id"
        );
        assert!(
            !b2_file.exists(),
            "synthesized b/.env.local must be unlinked on verified non-matching tx_id rollback"
        );
    }

    #[test]
    fn commit_check_aborts_and_rolls_back_when_unchanged_active_target_changes_during_recovery() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-unchanged-active-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let a_slot1_bytes = fs::read(&a_file).unwrap();
        let b_slot1_bytes = fs::read(&b_file).unwrap();
        assert!(String::from_utf8_lossy(&a_slot1_bytes).contains("DB_SCHEMA=schema_1"));
        assert!(String::from_utf8_lossy(&b_slot1_bytes).contains("DB_SCHEMA=schema_1"));

        // Create a real partial-migration recovery state for slot 2:
        // `a/.env.local` publishes slot 2, then both `dir_a` and `dir_b` become read-only so
        // publishing `b/.env.local` and rolling back `a/.env.local` both fail. This leaves
        // `a/.env.local` at slot 2, `b/.env.local` at slot 1, `slots.json` on slot 2,
        // `slots-pending.json` retaining slot 1, and an uncommitted recovery journal in `gd1`.
        let _perm_guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        let dir_b_hook = dir_b.clone();
        let _partial_err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_both,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::set_permissions(&dir_b_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("partial reallocation must fail when b/.env.local cannot publish");

        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();

        let a_slot2_bytes = fs::read(&a_file).unwrap();
        assert!(String::from_utf8_lossy(&a_slot2_bytes).contains("DB_SCHEMA=schema_2"));
        assert_eq!(fs::read(&b_file).unwrap(), b_slot1_bytes);
        let recovery_path = gd1.join(PORT_PATCH_RECOVERY_FILE);
        assert!(
            recovery_path.exists(),
            "uncommitted recovery journal must exist after partial failure"
        );
        let prior_recovery_bytes = fs::read(&recovery_path).unwrap();
        assert!(
            pending_slots_path(&home).exists(),
            "slots-pending.json must retain slot 1 after partial failure"
        );

        let recovery_assignment = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(recovery_assignment.slot, 2);

        // Case A: During recovery to slot 2, `a/.env.local` is planned unchanged (already slot 2)
        // while `b/.env.local` transitions from slot 1 -> slot 2. An external editor restores
        // slot 1 into `a/.env.local` right after `b/.env.local` publishes. The final commit check
        // MUST abort, roll back `b/.env.local`, preserve the recovery journal, and keep slot 1
        // reserved in `slots-pending.json`.
        let a_file_hook = a_file.clone();
        let a_slot1_hook = a_slot1_bytes.clone();
        let err_edit = super::patch_worktree_env_files_transactional(
            &git,
            &wt1,
            &gd1,
            &recovery_assignment,
            &env_cfg,
            move |rel| {
                if rel == Path::new("b/.env.local") {
                    fs::write(&a_file_hook, &a_slot1_hook).unwrap();
                }
            },
        );
        let Err(PatchRollbackError::RolledBack { cause }) = err_edit else {
            panic!("expected RolledBack when unchanged active target is externally edited");
        };
        let err_msg = cause.to_string();
        assert!(
            err_msg.contains("a/.env.local") && err_msg.contains("changed after planning"),
            "unexpected commit check error: {err_msg}"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "b/.env.local must be rolled back to slot 1"
        );
        assert_eq!(
            fs::read(&recovery_path).unwrap(),
            prior_recovery_bytes,
            "prior uncommitted recovery journal must be preserved after abort"
        );
        let persisted_after_edit: SlotsState = read_json(&home.slots_path()).unwrap();
        assert_eq!(persisted_after_edit.entries[gd1.to_str().unwrap()].slot, 2);
        assert!(
            pending_slots_path(&home).exists(),
            "slots-pending.json must remain intact after recovery abort"
        );

        // Sibling `wt2` must not claim either pending slot 1 or active slot 2.
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-unchanged-active-commit-check".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib.slot, 3,
            "sibling must skip both retained pending slot 1 and active slot 2"
        );

        // Case B: Mid-transaction replacement of unchanged active target `a/.env.local` with a
        // symlink MUST also abort, roll back `b/.env.local`, and preserve the recovery journal.
        fs::write(&a_file, &a_slot2_bytes).unwrap();
        let external_target = wt1.join("outside.txt");
        fs::write(&external_target, "EXTERNAL=1\n").unwrap();
        let a_file_symlink_hook = a_file.clone();
        let external_target_hook = external_target.clone();
        let err_symlink = super::patch_worktree_env_files_transactional(
            &git,
            &wt1,
            &gd1,
            &recovery_assignment,
            &env_cfg,
            move |rel| {
                if rel == Path::new("b/.env.local") {
                    fs::remove_file(&a_file_symlink_hook).unwrap();
                    symlink(&external_target_hook, &a_file_symlink_hook).unwrap();
                }
            },
        );
        let Err(PatchRollbackError::RolledBack {
            cause: symlink_cause,
        }) = err_symlink
        else {
            panic!("expected RolledBack when unchanged active target becomes a symlink");
        };
        assert!(
            symlink_cause.to_string().contains("symlink"),
            "unexpected symlink error: {symlink_cause}"
        );
        assert_eq!(fs::read(&b_file).unwrap(), b_slot1_bytes);
        assert_eq!(fs::read(&recovery_path).unwrap(), prior_recovery_bytes);

        // Case C: When unchanged active target `a/.env.local` stays at slot 2 untouched, recovery
        // succeeds, updates `b/.env.local` to slot 2, removes the recovery journal, and allows
        // clearing the pending slot 1 reservation.
        fs::remove_file(&a_file).unwrap();
        fs::write(&a_file, &a_slot2_bytes).unwrap();
        patch_worktree_env_files(&git, &wt1, &gd1, &recovery_assignment, &env_cfg)
            .expect("recovery must succeed when unchanged active target stays intact");
        assert_eq!(fs::read(&a_file).unwrap(), a_slot2_bytes);
        assert!(fs::read_to_string(&b_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(
            !recovery_path.exists(),
            "recovery journal must be removed after clean recovery commit"
        );
        clear_pending_slot_reservation(&home, &locks, &gd1, None).unwrap();
        let pending_after_clear = super::load_pending_slots(&home).unwrap();
        assert!(!pending_after_clear
            .entries
            .contains_key(gd1.to_str().unwrap()));
    }

    #[test]
    fn allocate_or_get_slot_reserves_replaced_slot_and_ports_until_reconciled() {
        // Case A: Config change invalidates worktree A's saved slot 1 so `allocate_or_get_slot`
        // moves A to slot 2. Slot 1 (and its ports) MUST be reserved in `slots-pending.json`
        // before `slots.json` is updated, remain reserved if `patch_worktree_env_files` fails
        // (rolling `.env.local` back to slot 1), block sibling worktrees from claiming slot 1 or
        // slot 2, and release slot 1 only after dotenv reconciliation commits and
        // `clear_pending_slot_reservation` runs.
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let initial_cfg = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 40000)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
                ),
            ]),
        };
        let req1_initial = SlotRequest {
            repo_id: "repo-replace-pending".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: initial_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot_with_probe(&home, &locks, &req1_initial, |_| {
            PortProbeStatus::Available
        })
        .unwrap();
        assert_eq!(a1.slot, 1);
        assert_eq!(a1.ports, vec![40010]);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let a_slot1_bytes = fs::read(&a_file).unwrap();
        let b_slot1_bytes = fs::read(&b_file).unwrap();
        assert!(String::from_utf8_lossy(&a_slot1_bytes).contains("PORT=40010"));
        assert!(!pending_slots_path(&home).exists());

        // Adding base `API_PORT = 40010` collides with slot 1's `PORT = 40010` (slot-0 base port),
        // invalidating saved slot 1 and forcing `allocate_or_get_slot` to move `wt1` to slot 2.
        let colliding_cfg = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 40000), ("API_PORT".to_string(), 40010)]),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([
                        ("PORT".to_string(), "{{PORT}}".to_string()),
                        ("API_PORT".to_string(), "{{API_PORT}}".to_string()),
                    ]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([
                        ("PORT".to_string(), "{{PORT}}".to_string()),
                        ("API_PORT".to_string(), "{{API_PORT}}".to_string()),
                    ]),
                ),
            ]),
        };
        let req1_new = SlotRequest {
            repo_id: "repo-replace-pending".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: colliding_cfg,
            is_primary: false,
            lock_deadline: None,
        };
        let a2 = allocate_or_get_slot_with_probe(&home, &locks, &req1_new, |_| {
            PortProbeStatus::Available
        })
        .unwrap();
        assert_eq!(a2.slot, 2);
        assert_eq!(a2.ports, vec![40020, 40030]);

        // Immediately after `allocate_or_get_slot`, `slots-pending.json` MUST reserve old slot 1
        // and its old port 40010.
        let pending_after_alloc = super::load_pending_slots(&home).unwrap();
        let gd1_key = gd1.to_str().unwrap();
        let pending_entry = pending_after_alloc
            .entries
            .get(gd1_key)
            .expect("replaced slot 1 must be recorded in slots-pending.json");
        assert_eq!(pending_entry.slot, 1);
        assert_eq!(pending_entry.ports, vec![40010]);

        // Simulate `patch_worktree_env_files` failing (read-only `dir_b` forces rollback of
        // `a/.env.local` back to slot 1). Because patch fails, `clear_pending_slot_reservation`
        // is NOT called and slot 1 remains reserved in `slots-pending.json`.
        let _perm_guard = ModeRestoreGuard {
            paths: vec![(dir_b.clone(), 0o755)],
        };
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o555)).unwrap();
        let patch_err = patch_worktree_env_files(&git, &wt1, &gd1, &a2, &env_cfg)
            .expect_err("patch must fail when dir_b is read-only");
        assert!(!patch_err.to_string().is_empty());
        assert_eq!(
            fs::read(&a_file).unwrap(),
            a_slot1_bytes,
            "a/.env.local must roll back to slot 1"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "b/.env.local must remain at slot 1"
        );

        // Sibling `wt2` (even using `initial_cfg` where slot 1 would otherwise be valid) MUST NOT
        // claim slot 1 (pending) or slot 2 (active) or port 40010/40020/40030.
        let sib_while_pending = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-replace-pending".to_string(),
                gitdir: gd2.clone(),
                worktree_path: wt2.clone(),
                ports_config: initial_cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_ne!(sib_while_pending.slot, 1);
        assert_ne!(sib_while_pending.slot, 2);
        assert_eq!(
            sib_while_pending.slot, 4,
            "sibling must skip pending slot 1 (40010), active slot 2 (40020/40030), and slot 3 (colliding with 40030)"
        );

        // Once `dir_b` is writable again, `wt1` reconciles cleanly and clears its pending entry.
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let a2_retry = allocate_or_get_slot_with_probe(&home, &locks, &req1_new, |_| {
            PortProbeStatus::Available
        })
        .unwrap();
        assert_eq!(a2_retry.slot, 2);
        patch_worktree_env_files(&git, &wt1, &gd1, &a2_retry, &env_cfg).unwrap();
        clear_pending_slot_reservation(&home, &locks, &gd1, None).unwrap();
        assert!(
            !pending_slots_path(&home).exists(),
            "slots-pending.json must be removed after reconciliation and clear"
        );
        assert!(fs::read_to_string(&a_file).unwrap().contains("PORT=40020"));
        assert!(fs::read_to_string(&b_file).unwrap().contains("PORT=40020"));

        // After slot 1 is cleared, a new sibling can cleanly claim slot 1 (40010).
        let wt3 = _temp.path().join("wt3");
        let repo_root = _temp.path().join("repo");
        assert!(Command::new("git")
            .current_dir(&repo_root)
            .args(["worktree", "add", "-b", "feat/wt3", wt3.to_str().unwrap()])
            .status()
            .unwrap()
            .success());
        let wt3 = fs::canonicalize(&wt3).unwrap();
        let gd3 = fs::canonicalize(PathBuf::from(
            String::from_utf8(
                Command::new("git")
                    .current_dir(&wt3)
                    .args(["rev-parse", "--git-dir"])
                    .output()
                    .unwrap()
                    .stdout,
            )
            .unwrap()
            .trim(),
        ))
        .unwrap();
        let sib_after_clear = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-replace-pending".to_string(),
                gitdir: gd3,
                worktree_path: wt3,
                ports_config: initial_cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_eq!(
            sib_after_clear.slot, 1,
            "slot 1 must become available after reconciliation clears slots-pending.json"
        );

        // Case B: Fast path keeping the same slot 1 while changing port numbers via base edit
        // (40510 -> 41510) MUST also reserve the dropped old port (40510) in `slots-pending.json`
        // until reconciled, AND a subsequent slot replacement MUST merge any prior pending slots.
        let (_temp2, home2, wt2_a, gd2_a, wt2_b, gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let base_cfg_1 = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 40500)]),
            files: BTreeMap::new(),
        };
        let s1 = allocate_or_get_slot_with_probe(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-fast-path-port-change".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: base_cfg_1.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_eq!(s1.slot, 1);
        assert_eq!(s1.ports, vec![40510]);

        let base_cfg_2 = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 41500)]),
            files: BTreeMap::new(),
        };
        let s1_shifted = allocate_or_get_slot_with_probe(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-fast-path-port-change".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: base_cfg_2,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_eq!(s1_shifted.slot, 1);
        assert_eq!(s1_shifted.ports, vec![41510]);
        let pending_fast = super::load_pending_slots(&home2).unwrap();
        let pending_fast_entry = pending_fast
            .entries
            .get(gd2_a.to_str().unwrap())
            .expect("fast-path dropped port must be reserved in slots-pending.json");
        assert_eq!(pending_fast_entry.slot, 1);
        assert_eq!(pending_fast_entry.ports, vec![40510]);

        // Another repo's worktree whose slot 1 would land on 40510 must skip 40510 while pending.
        let other_repo_sib = allocate_or_get_slot_with_probe(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "other-repo-fast-path".to_string(),
                gitdir: gd2_b,
                worktree_path: wt2_b,
                ports_config: base_cfg_1,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_eq!(
            other_repo_sib.slot, 2,
            "other repo must not claim dropped old port 40510 while still pending"
        );
        assert_eq!(other_repo_sib.ports, vec![40520]);

        // Now invalidate slot 1 (41510 collides with base API_PORT = 41510) while pending already
        // reserves 40510, then invalidate slot 2 as well so we verify merging prior pending slots.
        let invalidate_slot1 = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 41500), ("API_PORT".to_string(), 41510)]),
            files: BTreeMap::new(),
        };
        let s2 = allocate_or_get_slot_with_probe(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-fast-path-port-change".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: invalidate_slot1,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_eq!(s2.slot, 2);
        assert_eq!(s2.ports, vec![41520, 41530]);
        let pending_merged_1 = super::load_pending_slots(&home2).unwrap();
        let merged_1 = &pending_merged_1.entries[gd2_a.to_str().unwrap()];
        assert_eq!(merged_1.slot, 1);
        assert_eq!(merged_1.ports, vec![40510, 41510]);

        let invalidate_slot2 = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::from([("PORT".to_string(), 41500), ("API_PORT".to_string(), 41520)]),
            files: BTreeMap::new(),
        };
        let s3 = allocate_or_get_slot_with_probe(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-fast-path-port-change".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a,
                ports_config: invalidate_slot2,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .unwrap();
        assert_ne!(s3.slot, 2);
        let pending_merged_2 = super::load_pending_slots(&home2).unwrap();
        let merged_2 = &pending_merged_2.entries[gd2_a.to_str().unwrap()];
        assert!(
            merged_2.reserves_slot(1),
            "prior pending slot 1 must stay reserved"
        );
        assert!(
            merged_2.reserves_slot(2),
            "replaced slot 2 must be reserved"
        );
        for expected_port in [40510, 41510, 41520, 41530] {
            assert!(
                merged_2.ports.contains(&expected_port),
                "merged pending ports must retain {expected_port}: {:?}",
                merged_2.ports
            );
        }
    }

    #[test]
    fn commit_check_aborts_when_published_cleanup_write_regains_managed_block() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-cleanup-write-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let a_slot1_bytes = fs::read(&a_file).unwrap();
        let b_slot1_bytes = fs::read(&b_file).unwrap();
        assert!(String::from_utf8_lossy(&a_slot1_bytes).contains("DB_SCHEMA=schema_1"));
        assert!(String::from_utf8_lossy(&b_slot1_bytes).contains("DB_SCHEMA=schema_1"));

        // Case A: Remove `a/.env.local` from config and reallocate to slot 2. Immediately after
        // `a/.env.local` is cleaned via `Write` (managed block stripped, `CUSTOM_A=keep` kept),
        // an external editor restores `a_slot1_bytes` (with slot 1's managed block). The final
        // commit check MUST abort with `RollbackFailed`, NOT overwrite `a/.env.local`'s external
        // edit, roll back `b/.env.local` to slot 1, and retain the recovery journal and pending
        // slot-1 reservation.
        let req_b_only = SlotRequest {
            repo_id: "repo-cleanup-write-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let a_file_hook = a_file.clone();
        let a_slot1_hook = a_slot1_bytes.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_b_only,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    assert_eq!(
                        fs::read_to_string(&a_file_hook).unwrap(),
                        "CUSTOM_A=keep\n",
                        "a/.env.local must have been cleaned via Write before external edit"
                    );
                    fs::write(&a_file_hook, &a_slot1_hook).unwrap();
                }
            },
        )
        .expect_err("reallocation must abort when published cleanup write regains managed block");
        let msg = err.to_string();
        assert!(
            msg.contains("a/.env.local")
                && msg.contains("managed port block reappeared")
                && msg.contains("rolling back already-updated dotenv files failed"),
            "unexpected error message: {msg}"
        );
        assert_eq!(
            fs::read(&a_file).unwrap(),
            a_slot1_bytes,
            "external edit to a/.env.local must not be overwritten"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "b/.env.local must be rolled back to slot 1"
        );
        assert!(
            gd1.join(PORT_PATCH_RECOVERY_FILE).exists(),
            "recovery journal must be retained when cleanup target regains managed block"
        );
        assert!(
            pending_slots_path(&home).exists(),
            "slots-pending.json must retain slot 1 reservation"
        );

        // Sibling `wt2` must not steal slot 1 (pending) or slot 2 (active).
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-cleanup-write-commit-check".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib.slot, 3,
            "sibling must skip both retained pending slot 1 and active slot 2"
        );

        // Case B: If an external editor adds a normal non-managed env var to a cleaned-up target
        // (keeping it block-free), commit MUST succeed and preserve the user's edit.
        let (_temp2, home2, wt2_a, gd2_a, _wt2_b, _gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let dir2_a = wt2_a.join("a");
        let dir2_b = wt2_a.join("b");
        fs::create_dir_all(&dir2_a).unwrap();
        fs::create_dir_all(&dir2_b).unwrap();
        let a2_file = dir2_a.join(".env.local");
        let b2_file = dir2_b.join(".env.local");
        fs::write(&a2_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b2_file, "CUSTOM_B=keep\n").unwrap();

        let req2_both = SlotRequest {
            repo_id: "repo-cleanup-write-benign-edit".to_string(),
            gitdir: gd2_a.clone(),
            worktree_path: wt2_a.clone(),
            ports_config: PortsConfig {
                base_stride: 10,
                vars: BTreeMap::new(),
                files: BTreeMap::from([
                    (
                        "a/.env.local".to_string(),
                        BTreeMap::from([(
                            "DB_SCHEMA".to_string(),
                            "schema_{{GROVE_SLOT}}".to_string(),
                        )]),
                    ),
                    (
                        "b/.env.local".to_string(),
                        BTreeMap::from([(
                            "DB_SCHEMA".to_string(),
                            "schema_{{GROVE_SLOT}}".to_string(),
                        )]),
                    ),
                ]),
            },
            is_primary: false,
            lock_deadline: None,
        };
        let s1 = allocate_or_get_slot(&home2, &locks2, &req2_both).unwrap();
        patch_worktree_env_files(&git, &wt2_a, &gd2_a, &s1, &env_cfg).unwrap();

        let a2_hook = a2_file.clone();
        let reallocated = reallocate_slot_with_hooks(
            &home2,
            &locks2,
            &git,
            &SlotRequest {
                repo_id: "repo-cleanup-write-benign-edit".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: cfg_b_only,
                is_primary: false,
                lock_deadline: None,
            },
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::write(&a2_hook, "CUSTOM_A=keep\nUSER_ADDED=1\n").unwrap();
                }
            },
        )
        .expect("block-free external edit to cleaned-up retired target must commit cleanly");
        assert_eq!(reallocated.slot, 2);
        assert_eq!(
            fs::read_to_string(&a2_file).unwrap(),
            "CUSTOM_A=keep\nUSER_ADDED=1\n"
        );
        assert!(fs::read_to_string(&b2_file)
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(!gd2_a.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(!pending_slots_path(&home2).exists());
    }

    #[test]
    fn commit_check_aborts_when_published_cleanup_unlink_target_reappears() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        // Only `b/.env.local` pre-exists; `a/.env.local` will be synthesized by Grove.
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let cfg_b_only = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([(
                "b/.env.local".to_string(),
                BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
            )]),
        };

        let req_b_only = SlotRequest {
            repo_id: "repo-cleanup-unlink-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_b_only.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let req_both = SlotRequest {
            repo_id: "repo-cleanup-unlink-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_b_only).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        assert!(!a_file.exists(), "a/.env.local must not exist at slot 1");
        let b_slot1_bytes = fs::read(&b_file).unwrap();
        assert!(String::from_utf8_lossy(&b_slot1_bytes).contains("DB_SCHEMA=schema_1"));

        // Create a real unresolved partial-reallocation recovery state where `a/.env.local` is
        // newly synthesized at slot 2 (`existed: false` in the recovery journal) while
        // `b/.env.local` fails to publish and rollback fails, leaving `slots.json` on slot 2,
        // `slots-pending.json` retaining slot 1, and an uncommitted recovery journal naming
        // newly synthesized `a/.env.local`.
        let _perm_guard = ModeRestoreGuard {
            paths: vec![(dir_a.clone(), 0o755), (dir_b.clone(), 0o755)],
        };
        let dir_a_hook = dir_a.clone();
        let dir_b_hook = dir_b.clone();
        let _partial_err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_both,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    fs::set_permissions(&dir_a_hook, fs::Permissions::from_mode(0o555)).unwrap();
                    fs::set_permissions(&dir_b_hook, fs::Permissions::from_mode(0o555)).unwrap();
                }
            },
        )
        .expect_err("partial reallocation must fail when dir_b is read-only");
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755)).unwrap();
        let a_synthesized_bytes = fs::read(&a_file).unwrap();
        assert!(String::from_utf8_lossy(&a_synthesized_bytes).contains("DB_SCHEMA=schema_2"));
        assert!(gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home).exists());

        // Now remove synthesized `a/.env.local` from config and reconcile on slot 2:
        // `plan_worktree_env_patch` plans `Write` for `b/.env.local` and `Unlink` for retired
        // synthesized `a/.env.local`. Immediately after `a/.env.local` is unlinked in Phase 3,
        // an external editor recreates `a/.env.local` with a slot-1 managed block.
        let recovery_assignment = allocate_or_get_slot(&home, &locks, &req_b_only).unwrap();
        assert_eq!(recovery_assignment.slot, 2);

        let recreated_a_bytes = String::from_utf8(a_synthesized_bytes)
            .unwrap()
            .replace("schema_2", "schema_1")
            .into_bytes();

        let a_file_hook = a_file.clone();
        let recreated_a_hook = recreated_a_bytes.clone();
        let res = super::patch_worktree_env_files_transactional(
            &git,
            &wt1,
            &gd1,
            &recovery_assignment,
            &env_cfg,
            move |rel| {
                if rel == Path::new("a/.env.local") {
                    assert!(
                        !a_file_hook.exists(),
                        "synthesized retired a/.env.local must have been unlinked before hook"
                    );
                    fs::write(&a_file_hook, &recreated_a_hook).unwrap();
                }
            },
        );
        let Err(PatchRollbackError::RollbackFailed {
            cause,
            rollback_errors,
            recovery_path,
        }) = res
        else {
            panic!("expected RollbackFailed when unlinked cleanup target reappears");
        };
        assert!(
            cause.to_string().contains("a/.env.local")
                && cause
                    .to_string()
                    .contains("reappeared after cleanup unlink"),
            "unexpected cause: {cause}"
        );
        assert!(
            rollback_errors
                .iter()
                .any(|e| e.contains("a/.env.local") && e.contains("recreated after unlink")),
            "expected rollback error refusing to overwrite recreated file: {rollback_errors:?}"
        );
        assert_eq!(
            fs::read(&a_file).unwrap(),
            recreated_a_bytes,
            "recreated a/.env.local must NOT be deleted or overwritten"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "b/.env.local must be rolled back to slot 1"
        );
        assert!(
            recovery_path.exists(),
            "recovery journal must be retained when unlinked target reappears"
        );
        assert!(
            pending_slots_path(&home).exists(),
            "slots-pending.json must retain slot 1 reservation"
        );

        // Sibling `wt2` must not claim either pending slot 1 or active slot 2.
        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-cleanup-unlink-commit-check".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib.slot, 3,
            "sibling must skip both retained pending slot 1 and active slot 2"
        );
    }

    #[test]
    fn commit_check_aborts_when_published_active_target_is_modified_after_publication() {
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_both = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        let req_both = SlotRequest {
            repo_id: "repo-published-active-commit-check".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_both,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_both).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let a_slot1_bytes = fs::read(&a_file).unwrap();
        let b_slot1_bytes = fs::read(&b_file).unwrap();

        // Both `a/.env.local` and `b/.env.local` transition from slot 1 -> slot 2. Right after
        // `b/.env.local` publishes, an external editor overwrites already-published `a/.env.local`
        // back to `a_slot1_bytes`. Final verification MUST catch it, roll back `b/.env.local`,
        // refuse to overwrite `a/.env.local`, and retain recovery journal + pending slot 1.
        let a_file_hook = a_file.clone();
        let a_slot1_hook = a_slot1_bytes.clone();
        let err = reallocate_slot_with_hooks(
            &home,
            &locks,
            &git,
            &req_both,
            &env_cfg,
            || {},
            move |rel| {
                if rel == Path::new("b/.env.local") {
                    fs::write(&a_file_hook, &a_slot1_hook).unwrap();
                }
            },
        )
        .expect_err("reallocation must abort when earlier published active target is modified");
        let msg = err.to_string();
        assert!(
            msg.contains("a/.env.local")
                && msg.contains("changed after planning")
                && msg.contains("rolling back already-updated dotenv files failed"),
            "unexpected error: {msg}"
        );
        assert_eq!(
            fs::read(&a_file).unwrap(),
            a_slot1_bytes,
            "external edit to a/.env.local must not be overwritten"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "b/.env.local must be rolled back to slot 1"
        );
        assert!(gd1.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(pending_slots_path(&home).exists());

        let sib = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-published-active-commit-check".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(sib.slot, 3);
    }

    #[test]
    fn pre_ledger_revalidation_aborts_after_sums_write_and_commits_when_clean() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Case A: An external edit lands on an active target AFTER the initial Phase 3 check and
        // AFTER `grove-local-sums.json` is written, immediately before `save_managed_targets`.
        // The final pre-ledger revalidation MUST abort before calling `save_managed_targets`,
        // roll back untouched targets AND `grove-local-sums.json`, preserve the external edit,
        // and retain both the recovery journal and the old pending slot reservation.
        let (_temp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let env_cfg = EnvConfig::default();

        let dir_a = wt1.join("a");
        let dir_b = wt1.join("b");
        let dir_c = wt1.join("c");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&dir_c).unwrap();
        let a_file = dir_a.join(".env.local");
        let b_file = dir_b.join(".env.local");
        let c_file = dir_c.join(".env.local");
        fs::write(&a_file, "CUSTOM_A=keep\n").unwrap();
        fs::write(&b_file, "CUSTOM_B=keep\n").unwrap();

        let cfg_ab = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };
        let cfg_abc = PortsConfig {
            base_stride: 10,
            vars: BTreeMap::new(),
            files: BTreeMap::from([
                (
                    "a/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "b/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
                (
                    "c/.env.local".to_string(),
                    BTreeMap::from([(
                        "DB_SCHEMA".to_string(),
                        "schema_{{GROVE_SLOT}}".to_string(),
                    )]),
                ),
            ]),
        };

        let req_ab = SlotRequest {
            repo_id: "repo-pre-ledger-recheck".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_ab,
            is_primary: false,
            lock_deadline: None,
        };
        let a1 = allocate_or_get_slot(&home, &locks, &req_ab).unwrap();
        assert_eq!(a1.slot, 1);
        patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();
        let a_slot1_bytes = fs::read(&a_file).unwrap();
        let b_slot1_bytes = fs::read(&b_file).unwrap();
        assert!(!c_file.exists());
        assert!(!gd1.join("grove-local-sums.json").exists());

        let req_abc = SlotRequest {
            repo_id: "repo-pre-ledger-recheck".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg_abc.clone(),
            is_primary: false,
            lock_deadline: None,
        };
        let ledger_save_called = Arc::new(AtomicBool::new(false));
        let ledger_save_called_for_hook = Arc::clone(&ledger_save_called);
        let ledger_save_called_for_save = Arc::clone(&ledger_save_called);
        let a_file_hook = a_file.clone();
        let a_slot1_hook = a_slot1_bytes.clone();
        let sums_path_hook = gd1.join("grove-local-sums.json");

        let err = reallocate_slot_with_pre_ledger_hook(
            &home,
            &locks,
            &git,
            &req_abc,
            &env_cfg,
            publish_slots_json_reporting_sync,
            || {},
            |_| {},
            move || {
                // Verify Phase 4 already wrote `grove-local-sums.json` for synthesized `c/.env.local`
                // and has NOT called `save_managed_targets` yet.
                let written_sums: LocalSums = read_json(&sums_path_hook).unwrap();
                assert!(
                    written_sums.files.contains_key("c/.env.local"),
                    "sums must be written before the pre-ledger hook runs"
                );
                assert!(
                    !ledger_save_called_for_hook.load(Ordering::SeqCst),
                    "ledger must not be saved before pre-ledger revalidation"
                );
                // Simulate an external edit restoring slot 1's managed block right before commit.
                fs::write(&a_file_hook, &a_slot1_hook).unwrap();
            },
            move |gd, files, tx_id| {
                ledger_save_called_for_save.store(true, Ordering::SeqCst);
                save_port_managed_targets_with_tx(gd, files, tx_id)
            },
            |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
        )
        .expect_err(
            "pre-ledger revalidation must abort when an active target changes after sums write",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("a/.env.local")
                && msg.contains("changed after planning")
                && msg.contains("rolling back already-updated dotenv files failed"),
            "unexpected pre-ledger abort error: {msg}"
        );
        assert!(
            !ledger_save_called.load(Ordering::SeqCst),
            "save_managed_targets must NOT be called when pre-ledger revalidation fails"
        );
        let ledger_after_abort: PortManagedTargets =
            read_json(&gd1.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(
            ledger_after_abort.files,
            BTreeSet::from(["a/.env.local".to_string(), "b/.env.local".to_string()]),
            "grove-port-targets.json must remain on its pre-transaction targets"
        );
        assert!(
            !gd1.join("grove-local-sums.json").exists(),
            "grove-local-sums.json must be rolled back when pre-ledger revalidation aborts"
        );
        assert_eq!(
            fs::read(&a_file).unwrap(),
            a_slot1_bytes,
            "external edit to a/.env.local must not be overwritten"
        );
        assert_eq!(
            fs::read(&b_file).unwrap(),
            b_slot1_bytes,
            "untouched b/.env.local must roll back to slot 1"
        );
        assert!(
            !c_file.exists(),
            "untouched synthesized c/.env.local must be unlinked during rollback"
        );
        assert!(
            gd1.join(PORT_PATCH_RECOVERY_FILE).exists(),
            "recovery journal must be preserved after external edit"
        );
        assert!(
            pending_slots_path(&home).exists(),
            "slots-pending.json must keep slot 1 reserved"
        );

        let sib_blocked = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-pre-ledger-recheck".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib_blocked.slot, 3,
            "sibling must skip both pending slot 1 and active slot 2"
        );

        // Case B: With no external edit before ledger commit, the final revalidation succeeds,
        // `save_managed_targets` runs, and all metadata + pending cleanup commit cleanly.
        let (_temp2, home2, wt2_a, gd2_a, wt2_b, gd2_b) = setup_repo_with_two_worktrees();
        let locks2 = LockManager::from_home(&home2);
        let dir2_a = wt2_a.join("a");
        let dir2_b = wt2_a.join("b");
        let dir2_c = wt2_a.join("c");
        fs::create_dir_all(&dir2_a).unwrap();
        fs::create_dir_all(&dir2_b).unwrap();
        fs::create_dir_all(&dir2_c).unwrap();
        fs::write(dir2_a.join(".env.local"), "CUSTOM_A=keep\n").unwrap();
        fs::write(dir2_b.join(".env.local"), "CUSTOM_B=keep\n").unwrap();

        let s1 = allocate_or_get_slot(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-pre-ledger-clean".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::from([
                        (
                            "a/.env.local".to_string(),
                            BTreeMap::from([(
                                "DB_SCHEMA".to_string(),
                                "schema_{{GROVE_SLOT}}".to_string(),
                            )]),
                        ),
                        (
                            "b/.env.local".to_string(),
                            BTreeMap::from([(
                                "DB_SCHEMA".to_string(),
                                "schema_{{GROVE_SLOT}}".to_string(),
                            )]),
                        ),
                    ]),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        patch_worktree_env_files(&git, &wt2_a, &gd2_a, &s1, &env_cfg).unwrap();

        let clean_ledger_called = Arc::new(AtomicBool::new(false));
        let clean_ledger_called_save = Arc::clone(&clean_ledger_called);
        let clean_sums_path = gd2_a.join("grove-local-sums.json");
        let committed = reallocate_slot_with_pre_ledger_hook(
            &home2,
            &locks2,
            &git,
            &SlotRequest {
                repo_id: "repo-pre-ledger-clean".to_string(),
                gitdir: gd2_a.clone(),
                worktree_path: wt2_a.clone(),
                ports_config: cfg_abc,
                is_primary: false,
                lock_deadline: None,
            },
            &env_cfg,
            publish_slots_json_reporting_sync,
            || {},
            |_| {},
            move || {
                let written_sums: LocalSums = read_json(&clean_sums_path).unwrap();
                assert!(written_sums.files.contains_key("c/.env.local"));
            },
            move |gd, files, tx_id| {
                clean_ledger_called_save.store(true, Ordering::SeqCst);
                save_port_managed_targets_with_tx(gd, files, tx_id)
            },
            |gitdir_root| gitdir_root.unlink_file_beneath(Path::new(PORT_PATCH_RECOVERY_FILE)),
        )
        .expect("reallocation with no external edit must commit cleanly");
        assert_eq!(committed.slot, 2);
        assert!(clean_ledger_called.load(Ordering::SeqCst));
        assert!(fs::read_to_string(dir2_a.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(fs::read_to_string(dir2_b.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        assert!(fs::read_to_string(dir2_c.join(".env.local"))
            .unwrap()
            .contains("DB_SCHEMA=schema_2"));
        let committed_sums: LocalSums = read_json(&gd2_a.join("grove-local-sums.json")).unwrap();
        assert!(committed_sums.files.contains_key("c/.env.local"));
        let committed_ledger: PortManagedTargets =
            read_json(&gd2_a.join(PORT_TARGETS_FILE)).unwrap();
        assert_eq!(
            committed_ledger.files,
            BTreeSet::from([
                "a/.env.local".to_string(),
                "b/.env.local".to_string(),
                "c/.env.local".to_string(),
            ])
        );
        assert!(!gd2_a.join(PORT_PATCH_RECOVERY_FILE).exists());
        assert!(!pending_slots_path(&home2).exists());

        let sib_reused = allocate_or_get_slot(
            &home2,
            &locks2,
            &SlotRequest {
                repo_id: "repo-pre-ledger-clean".to_string(),
                gitdir: gd2_b,
                worktree_path: wt2_b,
                ports_config: PortsConfig {
                    base_stride: 10,
                    vars: BTreeMap::new(),
                    files: BTreeMap::new(),
                },
                is_primary: false,
                lock_deadline: None,
            },
        )
        .unwrap();
        assert_eq!(
            sib_reused.slot, 1,
            "clean commit must release slot 1 for sibling worktrees"
        );
    }

    #[test]
    fn prune_stale_slots_preserves_slot_with_active_quarantine_record_and_free_slot_releases_it() {
        use super::free_slot_for_gitdir;
        use crate::config::{QuarantineMode, QuarantinePhase, QuarantineRecord};
        use crate::sha256_hex;

        let (_tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38200)]),
            files: BTreeMap::new(),
        };

        // Allocate slot 1 for wt1.
        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-quar".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        // Also seed a matching pending slot entry for gd1 to verify both slots.json and
        // slots-pending.json are preserved while quarantined and freed together.
        let gd1_key = gd1.to_str().unwrap().to_string();
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd1_key.clone(),
            PendingSlotReservation {
                repo_id: "repo-quar".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 1,
                extra_slots: Vec::new(),
                ports: vec![38201],
            },
        );
        save_pending_slots(&home, &pending).expect("save pending");

        // Remove both wt1 AND its `<gitdir>` from disk so it looks stale without quarantine.
        fs::remove_dir_all(&wt1).expect("remove wt1");
        fs::remove_dir_all(&gd1).expect("remove gd1");

        // Write a matching QuarantineRecord under `$GROVE_HOME/quarantine/<repo-id>/<wt-hash>.json`.
        let wt_hash = &sha256_hex(gd1_key.as_bytes())[..16];
        let q_dir = home.quarantine_repo_dir("repo-quar").expect("q repo dir");
        fs::create_dir_all(&q_dir).expect("mkdir quarantine repo dir");
        let q_path = home
            .quarantine_record_path("repo-quar", wt_hash)
            .expect("q record path");
        let record = QuarantineRecord {
            version: STATE_SCHEMA_VERSION,
            repo_id: "repo-quar".to_string(),
            original_path: wt1.to_str().unwrap().to_string(),
            quarantine_path: wt1
                .parent()
                .unwrap()
                .join(".grove-quarantine-999-abcdef")
                .to_str()
                .unwrap()
                .to_string(),
            gitdir: gd1_key.clone(),
            admin_backup_dir: home
                .quarantine_admin_backup_dir("repo-quar", wt_hash)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            was_already_locked: false,
            mode: QuarantineMode::Rm,
            phase: QuarantinePhase::Deleting,
            snapshot_id: Some("20261208T120000Z-999-abcdef".to_string()),
            pid: 999,
            started_at_os: "1733600000:0".to_string(),
        };
        write_json_atomic(&q_path, &record, 0o600).expect("write quarantine record");

        // Allocating sibling wt2 MUST NOT prune or steal wt1's slot 1 while quarantine exists.
        let a2 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-quar".to_string(),
                gitdir: gd2.clone(),
                worktree_path: wt2.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt2");
        assert_eq!(a2.slot, 2, "quarantined slot 1 must not be stolen");
        let slots_during: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(
            slots_during.entries.contains_key(&gd1_key),
            "slots.json must retain quarantined gitdir"
        );
        let pending_during: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");
        assert!(
            pending_during.entries.contains_key(&gd1_key),
            "slots-pending.json must retain quarantined gitdir"
        );

        // Remove the quarantine record and call free_slot_for_gitdir: must release both entries.
        fs::remove_file(&q_path).expect("remove quarantine record");
        let freed = free_slot_for_gitdir(&home, &locks, &gd1, None).expect("free slot");
        assert!(
            freed,
            "free_slot_for_gitdir must report true when entry removed"
        );

        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots after");
        assert!(
            !slots_after.entries.contains_key(&gd1_key),
            "slots.json entry must be removed by free_slot_for_gitdir"
        );
        assert!(
            !pending_slots_path(&home).exists(),
            "slots-pending.json must be removed once empty"
        );

        // Second call is an idempotent no-op returning Ok(false).
        let freed_again =
            free_slot_for_gitdir(&home, &locks, &gd1, None).expect("free slot idempotent");
        assert!(!freed_again);
    }

    #[test]
    fn prune_stale_slots_matches_quarantine_record_across_symlinked_gitdir_and_free_slot_works() {
        use super::free_slot_for_gitdir;
        use crate::config::{QuarantineMode, QuarantinePhase, QuarantineRecord};
        use crate::sha256_hex;

        let (tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38400)]),
            files: BTreeMap::new(),
        };

        // Create a symlink alias pointing to the repo's `.git/worktrees` parent dir.
        let worktrees_parent = gd1.parent().unwrap().to_path_buf();
        let symlink_alias = tmp.path().join("worktrees-alias");
        symlink(&worktrees_parent, &symlink_alias).expect("symlink alias");
        let aliased_gd1 = symlink_alias.join(gd1.file_name().unwrap());

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-sym".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        // Delete wt1 and gd1; record the non-canonical symlinked path in QuarantineRecord.
        fs::remove_dir_all(&wt1).expect("rm wt1");
        fs::remove_dir_all(&gd1).expect("rm gd1");

        let aliased_str = aliased_gd1.to_str().unwrap().to_string();
        let wt_hash = &sha256_hex(aliased_str.as_bytes())[..16];
        let q_dir = home.quarantine_repo_dir("repo-sym").expect("q dir");
        fs::create_dir_all(&q_dir).expect("mkdir q dir");
        let q_path = home
            .quarantine_record_path("repo-sym", wt_hash)
            .expect("q path");
        let record = QuarantineRecord {
            version: STATE_SCHEMA_VERSION,
            repo_id: "repo-sym".to_string(),
            original_path: wt1.to_str().unwrap().to_string(),
            quarantine_path: wt1
                .parent()
                .unwrap()
                .join(".grove-quarantine-777-fedcba")
                .to_str()
                .unwrap()
                .to_string(),
            gitdir: aliased_str,
            admin_backup_dir: home
                .quarantine_admin_backup_dir("repo-sym", wt_hash)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            was_already_locked: false,
            mode: QuarantineMode::Sync,
            phase: QuarantinePhase::Quarantined,
            snapshot_id: None,
            pid: 777,
            started_at_os: "1733600000:1".to_string(),
        };
        write_json_atomic(&q_path, &record, 0o600).expect("write quarantine record");

        let a2 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-sym".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt2");
        assert_eq!(
            a2.slot, 2,
            "symlinked QuarantineRecord gitdir must still protect canonical slots.json entry"
        );

        fs::remove_file(&q_path).expect("remove quarantine record");
        let freed = free_slot_for_gitdir(&home, &locks, &aliased_gd1, None)
            .expect("free via aliased gitdir");
        assert!(
            freed,
            "free_slot_for_gitdir must match canonical entry via symlinked gitdir"
        );
        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(!slots_after.entries.contains_key(gd1.to_str().unwrap()));
    }

    #[test]
    fn prune_stale_slots_fails_closed_on_corrupt_quarantine_record() {
        let (_tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38300)]),
            files: BTreeMap::new(),
        };

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-corrupt".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        // Remove wt1 + gd1, then place a corrupt quarantine JSON under another repo dir.
        fs::remove_dir_all(&wt1).expect("rm wt1");
        fs::remove_dir_all(&gd1).expect("rm gd1");
        let corrupt_dir = home.quarantine_dir().join("other-repo");
        fs::create_dir_all(&corrupt_dir).expect("mkdir corrupt dir");
        let corrupt_file = corrupt_dir.join("deadbeef.json");
        fs::write(&corrupt_file, b"{not valid json\n").expect("write corrupt json");

        // Fail closed: wt1's stale slot must NOT be pruned while corrupt quarantine JSON exists.
        let a2 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-corrupt".to_string(),
                gitdir: gd2.clone(),
                worktree_path: wt2.clone(),
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt2");
        assert_eq!(
            a2.slot, 2,
            "corrupt quarantine record must fail closed and skip pruning slot 1"
        );
        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(slots_after.entries.contains_key(gd1.to_str().unwrap()));
    }

    #[test]
    fn free_slot_for_gitdir_does_not_drop_replacement_worktree_reservation() {
        use super::free_slot_for_gitdir;

        let (_tmp, home, wt1, gd1, _wt2, _gd2) = setup_repo_with_two_worktrees();
        let main_repo = wt1.parent().unwrap().join("repo");
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38500)]),
            files: BTreeMap::new(),
        };

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-repl".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc initial wt1");
        assert_eq!(a1.slot, 1);

        // Simulate `rm` deleting `wt1` + `gd1` and releasing `wt_lock` before `free_slot_for_gitdir`.
        fs::remove_dir_all(&wt1).expect("remove old wt1");
        fs::remove_dir_all(&gd1).expect("remove old gd1");

        // Before `free_slot_for_gitdir` acquires `slots.lock`, Git reuses the exact same `wt1`
        // worktree name and `gd1` path for a replacement worktree and allocates a new slot.
        git_ok(
            &main_repo,
            &[
                "worktree",
                "add",
                "-b",
                "feat/wt1-repl",
                wt1.to_str().unwrap(),
            ],
        );
        let repl_gd = fs::canonicalize(git_ok(
            &wt1,
            &["rev-parse", "--path-format=absolute", "--git-dir"],
        ))
        .expect("canonical replacement gitdir");
        assert_eq!(repl_gd, gd1, "replacement must reuse exact gitdir path");

        let a_repl = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-repl".to_string(),
                gitdir: repl_gd.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("allocate slot for replacement worktree");
        assert_eq!(a_repl.slot, 1);

        // Also place a pending reallocation entry for the replacement worktree to verify
        // both `slots.json` and `slots-pending.json` are protected from delayed release.
        let gd1_key = gd1.to_str().unwrap();
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd1_key.to_string(),
            PendingSlotReservation {
                repo_id: "repo-repl".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 2,
                extra_slots: Vec::new(),
                ports: vec![38502],
            },
        );
        save_pending_slots(&home, &pending).expect("save pending");

        // Delayed `free_slot_for_gitdir` from the old `rm` MUST NOT drop the replacement's slot
        // or its pending reservation in `slots-pending.json`.
        let freed = free_slot_for_gitdir(&home, &locks, &gd1, None)
            .expect("free_slot_for_gitdir while replacement live");
        assert!(
            !freed,
            "free_slot_for_gitdir must refuse to free a live replacement worktree's reservation"
        );
        let slots_during: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert_eq!(
            slots_during.entries.get(gd1_key).map(|e| e.slot),
            Some(1),
            "replacement reservation in slots.json must remain intact"
        );
        let pending_during: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");
        assert!(
            pending_during.entries.contains_key(gd1_key),
            "replacement reservation in slots-pending.json must remain intact"
        );

        // Once the replacement worktree is also removed, `free_slot_for_gitdir` frees both ledgers.
        fs::remove_dir_all(&wt1).expect("remove replacement wt1");
        fs::remove_dir_all(&gd1).expect("remove replacement gd1");
        let freed_after = free_slot_for_gitdir(&home, &locks, &gd1, None)
            .expect("free_slot_for_gitdir after replacement removed");
        assert!(freed_after);
        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots after");
        assert!(!slots_after.entries.contains_key(gd1_key));
        assert!(!pending_slots_path(&home).exists());
    }

    #[test]
    fn prune_stale_slots_and_pending_recheck_quarantine_published_after_initial_scan() {
        use super::{prune_stale_pending_slots_with_hook, prune_stale_slots_with_hook};
        use crate::config::{QuarantineMode, QuarantinePhase, QuarantineRecord};
        use crate::sha256_hex;

        let (_tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38600)]),
            files: BTreeMap::new(),
        };

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-race".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        let gd1_key = gd1.to_str().unwrap().to_string();
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd1_key.clone(),
            PendingSlotReservation {
                repo_id: "repo-race".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 1,
                extra_slots: Vec::new(),
                ports: vec![38601],
            },
        );
        save_pending_slots(&home, &pending).expect("save pending");

        // Publish quarantine record + delete wt1 ONLY inside `before_live_check`, i.e., AFTER
        // the allocator's initial quarantine scan and `<gitdir>/locked` check, and BEFORE `is_gitdir_live`.
        let published = Arc::new(Mutex::new(false));
        let published_hook = Arc::clone(&published);
        let home_hook = home.clone();
        let wt1_hook = wt1.clone();
        let gd1_key_hook = gd1_key.clone();

        let a2 = allocate_or_get_slot_with_probe_and_prune_hook(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-race".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
            move |checked_key| {
                if checked_key == gd1_key_hook {
                    let mut done = published_hook.lock().unwrap();
                    if !*done {
                        let wt_hash = &sha256_hex(gd1_key_hook.as_bytes())[..16];
                        let q_dir = home_hook
                            .quarantine_repo_dir("repo-race")
                            .expect("q repo dir");
                        fs::create_dir_all(&q_dir).expect("mkdir q dir");
                        let q_path = home_hook
                            .quarantine_record_path("repo-race", wt_hash)
                            .expect("q path");
                        let record = QuarantineRecord {
                            version: STATE_SCHEMA_VERSION,
                            repo_id: "repo-race".to_string(),
                            original_path: wt1_hook.to_str().unwrap().to_string(),
                            quarantine_path: wt1_hook
                                .parent()
                                .unwrap()
                                .join(".grove-quarantine-555-123456")
                                .to_str()
                                .unwrap()
                                .to_string(),
                            gitdir: gd1_key_hook.clone(),
                            admin_backup_dir: home_hook
                                .quarantine_admin_backup_dir("repo-race", wt_hash)
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .to_string(),
                            was_already_locked: false,
                            mode: QuarantineMode::Rm,
                            phase: QuarantinePhase::Quarantined,
                            snapshot_id: None,
                            pid: 555,
                            started_at_os: "1733600000:5".to_string(),
                        };
                        write_json_atomic(&q_path, &record, 0o600).expect("write quarantine");
                        // Deliberately omit `<gitdir>/locked` here to verify the quarantine
                        // recheck alone protects both `slots.json` and `slots-pending.json`.
                        fs::remove_dir_all(&wt1_hook).expect("simulate rename removing wt1");
                        *done = true;
                    }
                }
            },
        )
        .expect("alloc wt2");

        assert!(*published.lock().unwrap(), "hook must have fired");
        assert_eq!(
            a2.slot, 2,
            "sibling allocator must not steal slot 1 quarantined after initial scan"
        );
        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(
            slots_after.entries.contains_key(&gd1_key),
            "slots.json must retain wt1 after quarantine recheck"
        );
        let pending_after: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");
        assert!(
            pending_after.entries.contains_key(&gd1_key),
            "slots-pending.json must retain wt1 after quarantine recheck"
        );

        // Once the quarantine record is removed (genuinely stale without lock or quarantine),
        // both prune helpers drop the stale entry cleanly.
        let wt_hash = &sha256_hex(gd1_key.as_bytes())[..16];
        fs::remove_file(
            home.quarantine_record_path("repo-race", wt_hash)
                .expect("q path"),
        )
        .expect("remove quarantine record");
        let mut slots_stale: SlotsState = read_json(&home.slots_path()).unwrap();
        let mut pending_stale: PendingSlotsState = read_json(&pending_slots_path(&home)).unwrap();
        assert!(prune_stale_slots_with_hook(
            &home,
            &locks,
            &mut slots_stale,
            None,
            None,
            &mut |_| {}
        ));
        assert!(prune_stale_pending_slots_with_hook(
            &home,
            &locks,
            &mut pending_stale,
            None,
            None,
            &mut |_| {}
        ));
        assert!(!slots_stale.entries.contains_key(&gd1_key));
        assert!(!pending_stale.entries.contains_key(&gd1_key));
    }

    #[test]
    fn enter_quarantine_blocks_while_slot_pruning_runs_preventing_aba_slot_theft() {
        use crate::config::QuarantineMode;
        use crate::quarantine::{enter_quarantine, list_quarantine_records, rollback_quarantine};
        use std::sync::atomic::{AtomicBool, Ordering};

        let (_tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let git = GitRunner::new();
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38700)]),
            files: BTreeMap::new(),
        };

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-aba".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        let gd1_key = gd1.to_str().unwrap().to_string();
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd1_key.clone(),
            PendingSlotReservation {
                repo_id: "repo-aba".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 1,
                extra_slots: Vec::new(),
                ports: vec![38701],
            },
        );
        save_pending_slots(&home, &pending).expect("save pending");

        // Quarantine 1 followed by Rollback 1 leaves wt1 live without a record or lock marker.
        let aq1 = enter_quarantine(
            &home,
            &git,
            "repo-aba",
            &wt1,
            &gd1,
            QuarantineMode::Rm,
            false,
        )
        .expect("quarantine 1");
        rollback_quarantine(&git, &aq1).expect("rollback 1");
        assert!(wt1.is_dir());
        assert!(!gd1.join("locked").exists());
        assert!(list_quarantine_records(&home, Some("repo-aba"))
            .unwrap()
            .is_empty());

        // Inside `before_live_check` during `prune_stale_slots_with_hook`, attempt Quarantine 2
        // via real `enter_quarantine`. Because pruning holds `quarantine-prune.lock` (Rank 7
        // acquired inside `slots.lock`), Quarantine 2 MUST block before writing `PreRename` or
        // moving `wt1`, keeping `wt1` live across the prune check!
        let spawned = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let handle = Arc::new(Mutex::new(None));

        let spawned_hook = Arc::clone(&spawned);
        let started_hook = Arc::clone(&started);
        let finished_hook = Arc::clone(&finished);
        let handle_hook = Arc::clone(&handle);
        let home_hook = home.clone();
        let wt1_hook = wt1.clone();
        let gd1_hook = gd1.clone();
        let gd1_key_hook = gd1_key.clone();

        let a2 = allocate_or_get_slot_with_probe_and_prune_hook(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-aba".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
            move |checked_key| {
                if checked_key == gd1_key_hook && !spawned_hook.swap(true, Ordering::SeqCst) {
                    let home_bg = home_hook.clone();
                    let wt1_bg = wt1_hook.clone();
                    let gd1_bg = gd1_hook.clone();
                    let started_bg = Arc::clone(&started_hook);
                    let finished_bg = Arc::clone(&finished_hook);
                    let jh = std::thread::spawn(move || {
                        let locks_bg = LockManager::from_home(&home_bg);
                        let git_bg = GitRunner::new();
                        let _wt_lock = locks_bg
                            .acquire_worktree_path(&gd1_bg, None)
                            .expect("acquire wt1 lock for quarantine 2");
                        started_bg.store(true, Ordering::SeqCst);
                        let res = enter_quarantine(
                            &home_bg,
                            &git_bg,
                            "repo-aba",
                            &wt1_bg,
                            &gd1_bg,
                            QuarantineMode::Rm,
                            false,
                        );
                        finished_bg.store(true, Ordering::SeqCst);
                        res
                    });

                    while !started_hook.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    std::thread::sleep(Duration::from_millis(80));
                    assert!(
                        !finished_hook.load(Ordering::SeqCst),
                        "enter_quarantine (Quarantine 2) must block while pruning holds prune lock"
                    );
                    assert!(
                        wt1_hook.is_dir(),
                        "wt1 must stay live at original path while enter_quarantine is blocked"
                    );
                    assert!(
                        list_quarantine_records(&home_hook, Some("repo-aba"))
                            .unwrap()
                            .is_empty(),
                        "Quarantine 2 must not publish PreRename while pruning holds prune lock"
                    );
                    *handle_hook.lock().unwrap() = Some(jh);
                }
            },
        )
        .expect("alloc wt2");

        let aq2 = handle
            .lock()
            .unwrap()
            .take()
            .expect("quarantine 2 thread must have spawned")
            .join()
            .expect("join quarantine 2 thread")
            .expect("quarantine 2 must succeed once prune releases lock");
        assert!(finished.load(Ordering::SeqCst));
        assert!(!wt1.exists(), "Quarantine 2 must move wt1 after prune");

        assert_eq!(
            a2.slot, 2,
            "sibling allocator must not steal slot 1 across Quarantine 1 -> Rollback 1 -> Quarantine 2"
        );
        let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
        assert!(
            slots_after.entries.contains_key(&gd1_key),
            "slots.json must retain wt1"
        );
        let pending_after: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");
        assert!(
            pending_after.entries.contains_key(&gd1_key),
            "slots-pending.json must retain wt1"
        );

        rollback_quarantine(&git, &aq2).expect("cleanup quarantine 2");
    }

    #[test]
    fn prune_stale_slots_and_allocation_honor_lock_deadline_when_prune_lock_contended() {
        use super::{prune_stale_pending_slots, prune_stale_slots};

        let (_tmp, home, wt1, gd1, wt2, gd2) = setup_repo_with_two_worktrees();
        let locks = LockManager::from_home(&home);
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 38800)]),
            files: BTreeMap::new(),
        };

        let a1 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-deadline".to_string(),
                gitdir: gd1.clone(),
                worktree_path: wt1.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
            |_| PortProbeStatus::Available,
        )
        .expect("alloc wt1");
        assert_eq!(a1.slot, 1);

        let gd1_key = gd1.to_str().unwrap().to_string();
        let mut pending = PendingSlotsState::default();
        pending.entries.insert(
            gd1_key.clone(),
            PendingSlotReservation {
                repo_id: "repo-deadline".to_string(),
                worktree_path: wt1.to_str().unwrap().to_string(),
                slot: 1,
                extra_slots: Vec::new(),
                ports: vec![38801],
            },
        );
        save_pending_slots(&home, &pending).expect("save pending");

        // Make wt1 appear stale on disk so pruning would drop gd1 if the prune lock succeeded.
        fs::remove_dir_all(&wt1).expect("remove wt1");
        fs::remove_dir_all(&gd1).expect("remove gd1");

        // Hold `quarantine-prune.lock` in another thread until after the deadline-bounded calls return.
        let home_bg = home.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let guard = LockManager::from_home(&home_bg)
                .acquire_quarantine_prune(None)
                .expect("acquire quarantine-prune lock in background");
            ready_tx.send(()).expect("signal ready");
            let timed_out = matches!(
                release_rx.recv_timeout(Duration::from_secs(5)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            );
            drop(guard);
            timed_out
        });
        ready_rx.recv().expect("wait for background lock holder");

        let mut slots_copy: SlotsState = read_json(&home.slots_path()).expect("read slots");
        let mut pending_copy: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");

        let start = Instant::now();
        assert!(!prune_stale_slots(
            &home,
            &locks,
            &mut slots_copy,
            None,
            Some(Instant::now() + Duration::from_millis(50)),
        ));
        assert!(!prune_stale_pending_slots(
            &home,
            &locks,
            &mut pending_copy,
            None,
            Some(Instant::now() + Duration::from_millis(50)),
        ));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "stale-slot pruning must honor lock_deadline rather than stalling"
        );
        assert!(
            slots_copy.entries.contains_key(&gd1_key),
            "slots.json entries must be retained when prune lock times out"
        );
        assert!(
            pending_copy.entries.contains_key(&gd1_key),
            "slots-pending.json entries must be retained when prune lock times out"
        );

        let alloc_start = Instant::now();
        let a2 = allocate_or_get_slot_with_probe(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "repo-deadline".to_string(),
                gitdir: gd2,
                worktree_path: wt2,
                ports_config: cfg,
                is_primary: false,
                lock_deadline: Some(Instant::now() + Duration::from_millis(50)),
            },
            |_| PortProbeStatus::Available,
        )
        .expect("slot allocation must complete within deadline even when prune lock is contended");
        assert!(
            alloc_start.elapsed() < Duration::from_secs(2),
            "slot allocation must return promptly past prune lock deadline"
        );
        assert_eq!(
            a2.slot, 2,
            "slot allocation must retain unpruned gd1 slot 1 and allocate slot 2"
        );

        let slots_on_disk: SlotsState = read_json(&home.slots_path()).expect("read slots after");
        assert!(
            slots_on_disk.entries.contains_key(&gd1_key),
            "slots.json on disk must retain gd1 when prune lock timed out"
        );
        let pending_on_disk: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending after");
        assert!(
            pending_on_disk.entries.contains_key(&gd1_key),
            "slots-pending.json on disk must retain gd1 when prune lock timed out"
        );

        let _ = release_tx.send(());
        let holder_timed_out = holder.join().expect("join background lock holder");
        assert!(
            !holder_timed_out,
            "background prune-lock holder should not time out before deadline-bounded calls return"
        );

        // Once the prune lock is released, stale pruning works normally.
        let mut slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
        let mut pending_after: PendingSlotsState =
            read_json(&pending_slots_path(&home)).expect("read pending");
        assert!(prune_stale_slots(
            &home,
            &locks,
            &mut slots_after,
            None,
            Some(Instant::now() + Duration::from_secs(1)),
        ));
        assert!(prune_stale_pending_slots(
            &home,
            &locks,
            &mut pending_after,
            None,
            Some(Instant::now() + Duration::from_secs(1)),
        ));
        assert!(!slots_after.entries.contains_key(&gd1_key));
        assert!(!pending_after.entries.contains_key(&gd1_key));
    }
}
