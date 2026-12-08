use crate::exit::GroveError;
use crate::safe_fs::SafeRoot;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::DirBuilder;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Supported schema version for `$GROVE_HOME/config.toml` and `.grove.toml` (§5.1).
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Supported schema version for all Grove JSON state files (§5.2).
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Maximum JSON state file size read by [`read_json`] (16 MiB).
const MAX_STATE_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Built-in disposable regenerable artifacts list from §4.5.
pub const BUILTIN_DISPOSABLE_PATHS: &[&str] = &[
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
    ".DS_Store",
    "*.tsbuildinfo",
    "*.pyc",
    ".pnp.cjs",
    ".pnp.loader.mjs",
    ".yarn/cache",
    ".yarn/unplugged",
    ".yarn/install-state.gz",
    "vendor/bundle",
    ".husky/_",
    "*.egg-info",
    "next-env.d.ts",
    ".eslintcache",
    "test-results",
    "log/*.log",
    "tmp/cache",
    "tmp/pids",
    "tmp/sockets",
    "tmp/local_secret.txt",
    "tmp/restart.txt",
    "tmp/screenshots",
    "tmp/storage",
];

const fn default_config_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

/// Resolved `$GROVE_HOME` directory handle (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroveHome {
    pub root: PathBuf,
}

impl GroveHome {
    /// Resolves `$GROVE_HOME` (defaulting to `~/.grove`) without creating any
    /// directories. If `$GROVE_HOME` already exists, verifies that it is a
    /// directory owned by the current effective UID with zero group/world
    /// permission bits (`(mode & 0o077) == 0`).
    pub fn resolve_readonly() -> Result<Self, GroveError> {
        let root = resolve_grove_home_path()?;
        Self::resolve_readonly_at(root)
    }

    /// Resolves a specific `$GROVE_HOME` root path in read-only mode.
    pub fn resolve_readonly_at(root: PathBuf) -> Result<Self, GroveError> {
        match std::fs::symlink_metadata(&root) {
            Ok(lmeta) => {
                verify_private_dir(&root, &lmeta)?;
                Ok(Self { root })
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self { root }),
            Err(err) => Err(map_io_err_for_path("cannot inspect", &root, err)),
        }
    }

    /// Resolves `$GROVE_HOME` (defaulting to `~/.grove`), creating `$GROVE_HOME`,
    /// `$GROVE_HOME/locks`, and `$GROVE_HOME/bin` with mode `0700` if missing,
    /// and verifying UID + `(mode & 0o077) == 0`.
    pub fn ensure_initialized() -> Result<Self, GroveError> {
        let root = resolve_grove_home_path()?;
        Self::ensure_initialized_at(root)
    }

    /// Initializes a specific `$GROVE_HOME` root path with mode `0700` and
    /// verifies ownership and permissions.
    pub fn ensure_initialized_at(root: PathBuf) -> Result<Self, GroveError> {
        ensure_private_dir(&root)?;
        let home = Self { root };
        ensure_private_dir(&home.locks_dir())?;
        ensure_private_dir(&home.bin_dir())?;
        Ok(home)
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn slots_path(&self) -> PathBuf {
        self.root.join("slots.json")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }

    pub fn saved_dir(&self) -> PathBuf {
        self.root.join("saved")
    }

    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join("quarantine")
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }
}

fn resolve_grove_home_path() -> Result<PathBuf, GroveError> {
    if let Some(val) = std::env::var_os("GROVE_HOME") {
        if !val.is_empty() {
            return Ok(PathBuf::from(val));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".grove"));
        }
    }
    Err(GroveError::Operational(
        "unable to resolve GROVE_HOME or HOME environment variable".into(),
    ))
}

fn verify_private_dir(path: &Path, lmeta: &std::fs::Metadata) -> Result<(), GroveError> {
    let my_uid = unsafe { libc::geteuid() };

    let meta = if lmeta.file_type().is_symlink() {
        if lmeta.uid() != my_uid {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing GROVE_HOME symlink owned by uid {} (expected {}): {}",
                lmeta.uid(),
                my_uid,
                path.display()
            )));
        }
        match std::fs::metadata(path) {
            Ok(target) => target,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing dangling GROVE_HOME symlink: {}",
                    path.display()
                )));
            }
            Err(err) => return Err(map_io_err_for_path("cannot inspect", path, err)),
        }
    } else {
        lmeta.clone()
    };

    if !meta.is_dir() {
        return Err(GroveError::SafetyRefusal(format!(
            "GROVE_HOME path is not a directory: {}",
            path.display()
        )));
    }
    if meta.uid() != my_uid {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing GROVE_HOME directory owned by uid {} (expected {}): {}",
            meta.uid(),
            my_uid,
            path.display()
        )));
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing GROVE_HOME directory with group/world permissions {:04o} (must be 0700): {}",
            mode,
            path.display()
        )));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<(), GroveError> {
    match std::fs::symlink_metadata(path) {
        Ok(lmeta) => verify_private_dir(path, &lmeta),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| map_io_err_for_path("cannot create directory", path, e))?;
                }
            }
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(map_io_err_for_path("cannot create directory", path, e)),
            }
            let lmeta = std::fs::symlink_metadata(path)
                .map_err(|e| map_io_err_for_path("cannot inspect", path, e))?;
            verify_private_dir(path, &lmeta)
        }
        Err(err) => Err(map_io_err_for_path("cannot inspect", path, err)),
    }
}

fn is_access_or_rofs(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::EROFS)
        )
}

fn map_io_err_for_path(action: &str, path: &Path, err: io::Error) -> GroveError {
    if is_access_or_rofs(&err) {
        GroveError::Operational(format!("{action} {}: {err}", path.display()))
    } else {
        GroveError::Io(err)
    }
}

fn map_grove_err_for_path(action: &str, path: &Path, err: GroveError) -> GroveError {
    match err {
        GroveError::Io(io_err) => map_io_err_for_path(action, path, io_err),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Configuration Schemas (§5.1)
// ---------------------------------------------------------------------------

/// Top-level user configuration stored in `$GROVE_HOME/config.toml` (§5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default)]
    pub hydrate: HydrateConfigPatch,
    #[serde(default)]
    pub sync: SyncConfigPatch,
    #[serde(default)]
    pub cleanup: CleanupConfigPatch,
    #[serde(default)]
    pub ports: PortsConfigPatch,
    #[serde(default)]
    pub repos: BTreeMap<String, RepoEnrollment>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            hydrate: HydrateConfigPatch::default(),
            sync: SyncConfigPatch::default(),
            cleanup: CleanupConfigPatch::default(),
            ports: PortsConfigPatch::default(),
            repos: BTreeMap::new(),
        }
    }
}

impl UserConfig {
    /// Parses `$GROVE_HOME/config.toml` and validates its schema version.
    pub fn parse(input: &str) -> Result<Self, GroveError> {
        let cfg: Self = toml::from_str(input)
            .map_err(|err| GroveError::Operational(format!("invalid config.toml: {err}")))?;
        if cfg.version != CONFIG_SCHEMA_VERSION {
            return Err(GroveError::Operational(format!(
                "unsupported config.toml schema version {} (expected {})",
                cfg.version, CONFIG_SCHEMA_VERSION
            )));
        }
        Ok(cfg)
    }

    /// Reads and parses `$GROVE_HOME/config.toml` from `path`.
    pub fn load(path: &Path) -> Result<Self, GroveError> {
        let bytes = read_file_bytes(path, MAX_STATE_JSON_BYTES)?;
        let text = String::from_utf8(bytes).map_err(|err| {
            GroveError::Operational(format!("invalid UTF-8 in {}: {err}", path.display()))
        })?;
        Self::parse(&text)
    }

    /// Reads `$GROVE_HOME/config.toml`, returning [`UserConfig::default`] if the file does not exist.
    pub fn load_or_default(path: &Path) -> Result<Self, GroveError> {
        match Self::load(path) {
            Ok(cfg) => Ok(cfg),
            Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(err) => Err(err),
        }
    }

    /// Atomically writes this user configuration to `path` with mode `0600`.
    pub fn save_atomic(&self, path: &Path) -> Result<(), GroveError> {
        if self.version != CONFIG_SCHEMA_VERSION {
            return Err(GroveError::Operational(format!(
                "refusing to save unsupported config.toml schema version {} (expected {})",
                self.version, CONFIG_SCHEMA_VERSION
            )));
        }
        let body = toml::to_string_pretty(self).map_err(|err| {
            GroveError::Operational(format!("failed to serialize config.toml: {err}"))
        })?;
        write_bytes_atomic(path, body.as_bytes(), 0o600)
    }
}

/// Per-repository enrollment and overrides under `[repos.<id>]` in `$GROVE_HOME/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoEnrollment {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub canonical_common_dir: PathBuf,
    #[serde(default)]
    pub baseline_ref: Option<String>,
    #[serde(default)]
    pub baseline_remote_url_normalized: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub env_source: Option<PathBuf>,
    #[serde(default)]
    pub worktrees_dir: Option<PathBuf>,
    #[serde(default)]
    pub fallback_bin_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub trust: TrustConfigPatch,
    #[serde(default)]
    pub env: EnvConfigPatch,
    #[serde(default)]
    pub hooks: HooksConfigPatch,
    #[serde(default)]
    pub hydrate: HydrateConfigPatch,
    #[serde(default)]
    pub sync: SyncConfigPatch,
    #[serde(default)]
    pub cleanup: CleanupConfigPatch,
    #[serde(default)]
    pub ports: PortsConfigPatch,
    #[serde(default)]
    pub pool: PoolConfigPatch,
    #[serde(default)]
    pub caches: CachesConfigPatch,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustConfigPatch {
    pub trusted_remotes: Option<Vec<String>>,
    pub remote_branches: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfigPatch {
    pub allow: Option<Vec<String>>,
    pub deny_extra: Option<Vec<String>>,
    pub allow_external_symlink_roots: Option<Vec<PathBuf>>,
    pub secret_mode: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfigPatch {
    pub chain_untrusted_orig: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrateConfigPatch {
    pub on_switch: Option<bool>,
    pub offline_only: Option<bool>,
    pub post_checkout_timeout_secs: Option<u64>,
    pub session_start_timeout_secs: Option<u64>,
    pub manual_timeout_secs: Option<u64>,
    pub dirs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConfigPatch {
    pub cross_harness: Option<bool>,
    pub include_manual: Option<bool>,
    pub protected_branches: Option<Vec<String>>,
    pub background_fetch: Option<bool>,
    pub manual_idle_minutes: Option<u64>,
    pub background_idle_minutes: Option<u64>,
    pub harness_idle_hours: Option<u64>,
    pub orphan_idle_hours: Option<u64>,
    pub stale_empty_hours: Option<u64>,
    pub prune_expire_days: Option<u64>,
    pub ghes_hosts: Option<Vec<String>>,
    pub exclude_paths: Option<Vec<String>>,
    pub auto_sync_interval_minutes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupConfigPatch {
    pub disposable_paths: Option<Vec<String>>,
    pub ignore_protected_leaves: Option<Vec<String>>,
    pub archive_on_sync: Option<Vec<String>>,
    pub max_rescue_mib: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortsConfigPatch {
    pub base_stride: Option<u16>,
    pub vars: Option<BTreeMap<String, u16>>,
    pub files: Option<BTreeMap<String, BTreeMap<String, String>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfigPatch {
    pub enabled: Option<bool>,
    pub pool_size: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachesConfigPatch {
    pub enabled: Option<bool>,
    pub cow: Option<Vec<String>>,
}

/// Strictly declarative subset allowed inside tracked `.grove.toml` (§5.1).
///
/// Only `version`, `[hydrate] dirs`, `[ports]` (`base_stride`, `vars`, `files`),
/// and suggestion-only `[caches] cow` are accepted. Every other key is ignored
/// and recorded in [`RepoGroveToml::warnings`] for `grove doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoGroveToml {
    pub version: u32,
    pub hydrate_dirs: Option<Vec<String>>,
    pub ports: PortsConfigPatch,
    pub suggested_cow_caches: Vec<String>,
    pub warnings: Vec<String>,
}

impl Default for RepoGroveToml {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            hydrate_dirs: None,
            ports: PortsConfigPatch::default(),
            suggested_cow_caches: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

impl RepoGroveToml {
    /// Parses a tracked `.grove.toml` via raw [`toml::Value`], extracting only
    /// the allowed declarative subset and recording every disallowed key in `warnings`.
    pub fn parse(input: &str) -> Result<Self, GroveError> {
        let value: toml::Value = toml::from_str(input)
            .map_err(|err| GroveError::Operational(format!("invalid .grove.toml: {err}")))?;
        let Some(root) = value.as_table() else {
            return Err(GroveError::Operational(
                "invalid .grove.toml: expected top-level table".into(),
            ));
        };

        let mut out = Self::default();
        let mut keys: Vec<&String> = root.keys().collect();
        keys.sort();

        for key in keys {
            let val = &root[key];
            match key.as_str() {
                "version" => {
                    let v = parse_u32_field("version", val)?;
                    if v != CONFIG_SCHEMA_VERSION {
                        return Err(GroveError::Operational(format!(
                            "unsupported .grove.toml schema version {v} (expected {CONFIG_SCHEMA_VERSION})"
                        )));
                    }
                    out.version = v;
                }
                "hydrate" => {
                    let tbl = expect_table("hydrate", val)?;
                    let mut sub_keys: Vec<&String> = tbl.keys().collect();
                    sub_keys.sort();
                    for sub_key in sub_keys {
                        let sub_val = &tbl[sub_key];
                        if sub_key == "dirs" {
                            out.hydrate_dirs = Some(parse_string_vec("hydrate.dirs", sub_val)?);
                        } else {
                            collect_disallowed_keys(
                                &format!("hydrate.{sub_key}"),
                                sub_val,
                                &mut out.warnings,
                            );
                        }
                    }
                }
                "ports" => {
                    let tbl = expect_table("ports", val)?;
                    let mut sub_keys: Vec<&String> = tbl.keys().collect();
                    sub_keys.sort();
                    for sub_key in sub_keys {
                        let sub_val = &tbl[sub_key];
                        match sub_key.as_str() {
                            "base_stride" => {
                                out.ports.base_stride =
                                    Some(parse_u16_field("ports.base_stride", sub_val)?);
                            }
                            "vars" => {
                                out.ports.vars = Some(parse_port_vars("ports.vars", sub_val)?);
                            }
                            "files" => {
                                out.ports.files = Some(parse_port_files("ports.files", sub_val)?);
                            }
                            _ => {
                                collect_disallowed_keys(
                                    &format!("ports.{sub_key}"),
                                    sub_val,
                                    &mut out.warnings,
                                );
                            }
                        }
                    }
                }
                "caches" => {
                    let tbl = expect_table("caches", val)?;
                    let mut sub_keys: Vec<&String> = tbl.keys().collect();
                    sub_keys.sort();
                    for sub_key in sub_keys {
                        let sub_val = &tbl[sub_key];
                        if sub_key == "cow" {
                            out.suggested_cow_caches = parse_string_vec("caches.cow", sub_val)?;
                        } else {
                            collect_disallowed_keys(
                                &format!("caches.{sub_key}"),
                                sub_val,
                                &mut out.warnings,
                            );
                        }
                    }
                }
                _ => {
                    collect_disallowed_keys(key, val, &mut out.warnings);
                }
            }
        }

        Ok(out)
    }
}

fn collect_disallowed_keys(prefix: &str, val: &toml::Value, warnings: &mut Vec<String>) {
    if let Some(tbl) = val.as_table() {
        if !tbl.is_empty() {
            let mut keys: Vec<&String> = tbl.keys().collect();
            keys.sort();
            for key in keys {
                collect_disallowed_keys(&format!("{prefix}.{key}"), &tbl[key], warnings);
            }
            return;
        }
    }
    warnings.push(format!("disallowed key in .grove.toml ignored: {prefix}"));
}

fn expect_table<'a>(field: &str, val: &'a toml::Value) -> Result<&'a toml::Table, GroveError> {
    val.as_table().ok_or_else(|| {
        GroveError::Operational(format!("invalid .grove.toml: `{field}` must be a table"))
    })
}

fn parse_u32_field(field: &str, val: &toml::Value) -> Result<u32, GroveError> {
    let raw = val.as_integer().ok_or_else(|| {
        GroveError::Operational(format!("invalid .grove.toml: `{field}` must be an integer"))
    })?;
    u32::try_from(raw).map_err(|_| {
        GroveError::Operational(format!(
            "invalid .grove.toml: `{field}` out of range: {raw}"
        ))
    })
}

fn parse_u16_field(field: &str, val: &toml::Value) -> Result<u16, GroveError> {
    let raw = val.as_integer().ok_or_else(|| {
        GroveError::Operational(format!("invalid .grove.toml: `{field}` must be an integer"))
    })?;
    u16::try_from(raw).map_err(|_| {
        GroveError::Operational(format!(
            "invalid .grove.toml: `{field}` out of range: {raw}"
        ))
    })
}

fn parse_string_vec(field: &str, val: &toml::Value) -> Result<Vec<String>, GroveError> {
    let arr = val.as_array().ok_or_else(|| {
        GroveError::Operational(format!("invalid .grove.toml: `{field}` must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            GroveError::Operational(format!(
                "invalid .grove.toml: `{field}` entries must be strings"
            ))
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_port_vars(field: &str, val: &toml::Value) -> Result<BTreeMap<String, u16>, GroveError> {
    let tbl = expect_table(field, val)?;
    let mut out = BTreeMap::new();
    for (k, v) in tbl {
        let port = parse_u16_field(&format!("{field}.{k}"), v)?;
        out.insert(k.clone(), port);
    }
    Ok(out)
}

fn parse_port_files(
    field: &str,
    val: &toml::Value,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, GroveError> {
    let tbl = expect_table(field, val)?;
    let mut out = BTreeMap::new();
    for (rel_path, entries_val) in tbl {
        let entries_tbl = expect_table(&format!("{field}.{rel_path}"), entries_val)?;
        let mut entries = BTreeMap::new();
        for (k, v) in entries_tbl {
            let s = v.as_str().ok_or_else(|| {
                GroveError::Operational(format!(
                    "invalid .grove.toml: `{field}.{rel_path}.{k}` must be a string"
                ))
            })?;
            entries.insert(k.clone(), s.to_string());
        }
        out.insert(rel_path.clone(), entries);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Resolved Effective Configuration (§5.1 Defaults & Precedence)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustConfig {
    pub trusted_remotes: Vec<String>,
    pub remote_branches: bool,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            trusted_remotes: vec!["origin".to_string()],
            remote_branches: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvConfig {
    pub allow: Vec<String>,
    pub deny_extra: Vec<String>,
    pub allow_external_symlink_roots: Vec<PathBuf>,
    pub secret_mode: String,
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny_extra: Vec::new(),
            allow_external_symlink_roots: Vec::new(),
            secret_mode: "0600".to_string(),
        }
    }
}

impl EnvConfig {
    /// Parses `secret_mode` as an octal file mode and enforces `(mode & 0o007) == 0`.
    pub fn parsed_secret_mode(&self) -> Result<u32, GroveError> {
        let trimmed = self.secret_mode.trim();
        let mode = u32::from_str_radix(trimmed, 8).map_err(|_| {
            GroveError::Operational(format!(
                "invalid octal env.secret_mode `{}`",
                self.secret_mode
            ))
        })?;
        if (mode & 0o007) != 0 {
            return Err(GroveError::SafetyRefusal(format!(
                "env.secret_mode `{}` grants world permissions (world bits must be 0)",
                self.secret_mode
            )));
        }
        if mode > 0o777 {
            return Err(GroveError::Operational(format!(
                "invalid env.secret_mode `{}`: exceeds 0777",
                self.secret_mode
            )));
        }
        Ok(mode)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HooksConfig {
    pub chain_untrusted_orig: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrateConfig {
    pub on_switch: bool,
    pub offline_only: bool,
    pub post_checkout_timeout_secs: u64,
    pub session_start_timeout_secs: u64,
    pub manual_timeout_secs: u64,
    pub dirs: Vec<String>,
}

impl Default for HydrateConfig {
    fn default() -> Self {
        Self {
            on_switch: false,
            offline_only: false,
            post_checkout_timeout_secs: 60,
            session_start_timeout_secs: 240,
            manual_timeout_secs: 300,
            dirs: vec![".".to_string()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConfig {
    pub cross_harness: bool,
    pub include_manual: bool,
    pub protected_branches: Vec<String>,
    pub background_fetch: bool,
    pub manual_idle_minutes: u64,
    pub background_idle_minutes: u64,
    pub harness_idle_hours: u64,
    pub orphan_idle_hours: u64,
    pub stale_empty_hours: u64,
    pub prune_expire_days: u64,
    pub ghes_hosts: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub auto_sync_interval_minutes: u64,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            cross_harness: true,
            include_manual: false,
            protected_branches: vec![
                "main".to_string(),
                "master".to_string(),
                "develop".to_string(),
                "release/*".to_string(),
            ],
            background_fetch: false,
            manual_idle_minutes: 5,
            background_idle_minutes: 30,
            harness_idle_hours: 24,
            orphan_idle_hours: 24,
            stale_empty_hours: 72,
            prune_expire_days: 14,
            ghes_hosts: Vec::new(),
            exclude_paths: Vec::new(),
            auto_sync_interval_minutes: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupConfig {
    pub disposable_paths: Vec<String>,
    pub ignore_protected_leaves: Vec<String>,
    pub archive_on_sync: Vec<String>,
    pub max_rescue_mib: u64,
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            disposable_paths: BUILTIN_DISPOSABLE_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            ignore_protected_leaves: Vec::new(),
            archive_on_sync: vec![".claude/settings.local.json".to_string()],
            max_rescue_mib: 500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortsConfig {
    pub base_stride: u16,
    pub vars: BTreeMap<String, u16>,
    pub files: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 3000)]),
            files: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    pub enabled: bool,
    pub pool_size: u32,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pool_size: 1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CachesConfig {
    pub enabled: bool,
    pub cow: Vec<String>,
}

/// Highest-precedence CLI flag overrides passed into [`EffectiveConfig::merge`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub trust: TrustConfigPatch,
    pub env: EnvConfigPatch,
    pub hooks: HooksConfigPatch,
    pub hydrate: HydrateConfigPatch,
    pub sync: SyncConfigPatch,
    pub cleanup: CleanupConfigPatch,
    pub ports: PortsConfigPatch,
    pub pool: PoolConfigPatch,
    pub caches: CachesConfigPatch,
}

/// Merged runtime configuration obeying §5.1 precedence:
/// `CLI > [repos.<id>.<sec>] > global [<sec>] > trusted .grove.toml > built-in defaults`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveConfig {
    pub trust: TrustConfig,
    pub env: EnvConfig,
    pub hooks: HooksConfig,
    pub hydrate: HydrateConfig,
    pub sync: SyncConfig,
    pub cleanup: CleanupConfig,
    pub ports: PortsConfig,
    pub pool: PoolConfig,
    pub caches: CachesConfig,
    pub suggested_cow_caches: Vec<String>,
    pub warnings: Vec<String>,
}

impl EffectiveConfig {
    /// Merges all configuration layers in exact §5.1 precedence order.
    pub fn merge(
        user: &UserConfig,
        repo_id: Option<&str>,
        tracked: Option<&RepoGroveToml>,
        cli: &CliOverrides,
    ) -> Self {
        let mut trust = TrustConfig::default();
        let mut env = EnvConfig::default();
        let mut hooks = HooksConfig::default();
        let mut hydrate = HydrateConfig::default();
        let mut sync = SyncConfig::default();
        let mut cleanup = CleanupConfig::default();
        let mut ports_base_stride = 1u16;
        let mut ports_vars: Option<BTreeMap<String, u16>> = None;
        let mut ports_files: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut pool = PoolConfig::default();
        let mut caches = CachesConfig::default();
        let mut suggested_cow_caches = Vec::new();
        let mut warnings = Vec::new();

        // Layer 1 (above defaults): trusted .grove.toml (strictly allowed keys only).
        if let Some(repo_toml) = tracked {
            if let Some(dirs) = &repo_toml.hydrate_dirs {
                hydrate.dirs = dirs.clone();
            }
            apply_ports_patch(
                &mut ports_base_stride,
                &mut ports_vars,
                &mut ports_files,
                &repo_toml.ports,
            );
            suggested_cow_caches = repo_toml.suggested_cow_caches.clone();
            warnings = repo_toml.warnings.clone();
        }

        // Layer 2: global [<section>] in $GROVE_HOME/config.toml.
        apply_hydrate_patch(&mut hydrate, &user.hydrate);
        apply_sync_patch(&mut sync, &user.sync);
        apply_cleanup_patch(&mut cleanup, &user.cleanup);
        apply_ports_patch(
            &mut ports_base_stride,
            &mut ports_vars,
            &mut ports_files,
            &user.ports,
        );

        // Layer 3: per-repo [repos.<id>.<section>] in $GROVE_HOME/config.toml.
        if let Some(repo) = repo_id.and_then(|id| user.repos.get(id)) {
            apply_trust_patch(&mut trust, &repo.trust);
            apply_env_patch(&mut env, &repo.env);
            apply_hooks_patch(&mut hooks, &repo.hooks);
            apply_hydrate_patch(&mut hydrate, &repo.hydrate);
            apply_sync_patch(&mut sync, &repo.sync);
            apply_cleanup_patch(&mut cleanup, &repo.cleanup);
            apply_ports_patch(
                &mut ports_base_stride,
                &mut ports_vars,
                &mut ports_files,
                &repo.ports,
            );
            apply_pool_patch(&mut pool, &repo.pool);
            apply_caches_patch(&mut caches, &repo.caches);
        }

        // Layer 4 (highest): CLI overrides.
        apply_trust_patch(&mut trust, &cli.trust);
        apply_env_patch(&mut env, &cli.env);
        apply_hooks_patch(&mut hooks, &cli.hooks);
        apply_hydrate_patch(&mut hydrate, &cli.hydrate);
        apply_sync_patch(&mut sync, &cli.sync);
        apply_cleanup_patch(&mut cleanup, &cli.cleanup);
        apply_ports_patch(
            &mut ports_base_stride,
            &mut ports_vars,
            &mut ports_files,
            &cli.ports,
        );
        apply_pool_patch(&mut pool, &cli.pool);
        apply_caches_patch(&mut caches, &cli.caches);

        let ports = PortsConfig {
            base_stride: ports_base_stride,
            vars: ports_vars.unwrap_or_else(|| BTreeMap::from([("PORT".to_string(), 3000)])),
            files: ports_files,
        };

        Self {
            trust,
            env,
            hooks,
            hydrate,
            sync,
            cleanup,
            ports,
            pool,
            caches,
            suggested_cow_caches,
            warnings,
        }
    }
}

fn apply_trust_patch(dst: &mut TrustConfig, src: &TrustConfigPatch) {
    if let Some(v) = &src.trusted_remotes {
        dst.trusted_remotes = v.clone();
    }
    if let Some(v) = src.remote_branches {
        dst.remote_branches = v;
    }
}

fn apply_env_patch(dst: &mut EnvConfig, src: &EnvConfigPatch) {
    if let Some(v) = &src.allow {
        dst.allow = v.clone();
    }
    if let Some(v) = &src.deny_extra {
        dst.deny_extra = v.clone();
    }
    if let Some(v) = &src.allow_external_symlink_roots {
        dst.allow_external_symlink_roots = v.clone();
    }
    if let Some(v) = &src.secret_mode {
        dst.secret_mode = v.clone();
    }
}

fn apply_hooks_patch(dst: &mut HooksConfig, src: &HooksConfigPatch) {
    if let Some(v) = src.chain_untrusted_orig {
        dst.chain_untrusted_orig = v;
    }
}

fn apply_hydrate_patch(dst: &mut HydrateConfig, src: &HydrateConfigPatch) {
    if let Some(v) = src.on_switch {
        dst.on_switch = v;
    }
    if let Some(v) = src.offline_only {
        dst.offline_only = v;
    }
    if let Some(v) = src.post_checkout_timeout_secs {
        dst.post_checkout_timeout_secs = v;
    }
    if let Some(v) = src.session_start_timeout_secs {
        dst.session_start_timeout_secs = v;
    }
    if let Some(v) = src.manual_timeout_secs {
        dst.manual_timeout_secs = v;
    }
    if let Some(v) = &src.dirs {
        dst.dirs = v.clone();
    }
}

fn apply_sync_patch(dst: &mut SyncConfig, src: &SyncConfigPatch) {
    if let Some(v) = src.cross_harness {
        dst.cross_harness = v;
    }
    if let Some(v) = src.include_manual {
        dst.include_manual = v;
    }
    if let Some(v) = &src.protected_branches {
        dst.protected_branches = v.clone();
    }
    if let Some(v) = src.background_fetch {
        dst.background_fetch = v;
    }
    if let Some(v) = src.manual_idle_minutes {
        dst.manual_idle_minutes = v;
    }
    if let Some(v) = src.background_idle_minutes {
        dst.background_idle_minutes = v;
    }
    if let Some(v) = src.harness_idle_hours {
        dst.harness_idle_hours = v;
    }
    if let Some(v) = src.orphan_idle_hours {
        dst.orphan_idle_hours = v;
    }
    if let Some(v) = src.stale_empty_hours {
        dst.stale_empty_hours = v;
    }
    if let Some(v) = src.prune_expire_days {
        dst.prune_expire_days = v;
    }
    if let Some(v) = &src.ghes_hosts {
        dst.ghes_hosts = v.clone();
    }
    if let Some(v) = &src.exclude_paths {
        dst.exclude_paths = v.clone();
    }
    if let Some(v) = src.auto_sync_interval_minutes {
        dst.auto_sync_interval_minutes = v;
    }
}

fn apply_cleanup_patch(dst: &mut CleanupConfig, src: &CleanupConfigPatch) {
    if let Some(v) = &src.disposable_paths {
        dst.disposable_paths = v.clone();
    }
    if let Some(v) = &src.ignore_protected_leaves {
        dst.ignore_protected_leaves = v.clone();
    }
    if let Some(v) = &src.archive_on_sync {
        dst.archive_on_sync = v.clone();
    }
    if let Some(v) = src.max_rescue_mib {
        dst.max_rescue_mib = v;
    }
}

fn apply_ports_patch(
    base_stride: &mut u16,
    vars: &mut Option<BTreeMap<String, u16>>,
    files: &mut BTreeMap<String, BTreeMap<String, String>>,
    src: &PortsConfigPatch,
) {
    if let Some(v) = src.base_stride {
        *base_stride = v;
    }
    if let Some(src_vars) = &src.vars {
        let dst_vars = vars.get_or_insert_with(BTreeMap::new);
        for (k, v) in src_vars {
            dst_vars.insert(k.clone(), *v);
        }
    }
    if let Some(src_files) = &src.files {
        for (rel_path, src_entries) in src_files {
            let dst_entries = files.entry(rel_path.clone()).or_default();
            for (k, v) in src_entries {
                dst_entries.insert(k.clone(), v.clone());
            }
        }
    }
}

fn apply_pool_patch(dst: &mut PoolConfig, src: &PoolConfigPatch) {
    if let Some(v) = src.enabled {
        dst.enabled = v;
    }
    if let Some(v) = src.pool_size {
        dst.pool_size = v;
    }
}

fn apply_caches_patch(dst: &mut CachesConfig, src: &CachesConfigPatch) {
    if let Some(v) = src.enabled {
        dst.enabled = v;
    }
    if let Some(v) = &src.cow {
        dst.cow = v.clone();
    }
}

// ---------------------------------------------------------------------------
// Versioned JSON State Schemas (§5.2)
// ---------------------------------------------------------------------------

/// Trait implemented by all versioned Grove JSON state structs (`"version": 1`).
pub trait VersionedState: Serialize + DeserializeOwned {
    const EXPECTED_VERSION: u32 = STATE_SCHEMA_VERSION;
    const SCHEMA_NAME: &'static str;
    fn schema_version(&self) -> u32;
}

/// `$GROVE_HOME/slots.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotsState {
    pub version: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, SlotEntry>,
}

impl Default for SlotsState {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl VersionedState for SlotsState {
    const SCHEMA_NAME: &'static str = "slots.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotEntry {
    pub repo_id: String,
    pub worktree_path: String,
    pub slot: u16,
    #[serde(default)]
    pub vars: BTreeMap<String, u16>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub previous_ports: Vec<u16>,
}

/// `<gitdir>/grove-start.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMarker {
    pub version: u32,
    pub branch: Option<String>,
    pub start_sha: String,
    pub start_trusted: bool,
    #[serde(default)]
    pub last_unmerged_sha: Option<String>,
}

impl VersionedState for StartMarker {
    const SCHEMA_NAME: &'static str = "grove-start.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// `<gitdir>/grove-hydrated.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydratedMarker {
    pub version: u32,
    #[serde(default)]
    pub ecosystem_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub ports_config_hash: String,
    #[serde(default)]
    pub installed_paths: BTreeMap<String, Vec<String>>,
}

impl Default for HydratedMarker {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            ecosystem_hashes: BTreeMap::new(),
            ports_config_hash: String::new(),
            installed_paths: BTreeMap::new(),
        }
    }
}

impl VersionedState for HydratedMarker {
    const SCHEMA_NAME: &'static str = "grove-hydrated.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// `<gitdir>/grove-trusted.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedReceipt {
    pub version: u32,
    pub head_sha: String,
    pub manifest_hash: String,
    pub pr_confirmed: bool,
    #[serde(default)]
    pub grove_toml_hash: Option<String>,
    #[serde(default)]
    pub worktreeinclude_hash: Option<String>,
}

impl VersionedState for TrustedReceipt {
    const SCHEMA_NAME: &'static str = "grove-trusted.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// `<gitdir>/grove-local-sums.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSums {
    pub version: u32,
    #[serde(default)]
    pub files: BTreeMap<String, LocalSumEntry>,
}

impl Default for LocalSums {
    fn default() -> Self {
        Self {
            version: STATE_SCHEMA_VERSION,
            files: BTreeMap::new(),
        }
    }
}

impl VersionedState for LocalSums {
    const SCHEMA_NAME: &'static str = "grove-local-sums.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSumEntry {
    pub normalized_sha256: String,
    pub synthesized: bool,
}

/// `<gitdir>/grove-active-install.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveInstall {
    pub version: u32,
    pub pgid: u32,
    pub started_at_os: String,
}

impl VersionedState for ActiveInstall {
    const SCHEMA_NAME: &'static str = "grove-active-install.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

/// Crash-recovery phase for `<gitdir>/grove-npm-backup.json` (§5.2, §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NpmBackupPhase {
    BackingUp,
    Installing,
    Committing,
}

/// Single backed-up `node_modules` entry inside [`NpmBackupJournal`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpmBackupEntry {
    pub rel_path: String,
    pub backup_name: String,
}

/// `<gitdir>/grove-npm-backup.json` (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NpmBackupJournal {
    pub version: u32,
    pub phase: NpmBackupPhase,
    pub backup_dir: String,
    #[serde(default)]
    pub entries: Vec<NpmBackupEntry>,
}

impl VersionedState for NpmBackupJournal {
    const SCHEMA_NAME: &'static str = "grove-npm-backup.json";
    fn schema_version(&self) -> u32 {
        self.version
    }
}

// ---------------------------------------------------------------------------
// Atomic JSON Read / Write Helpers (§5.2)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct VersionEnvelope {
    version: u32,
}

/// Reads and validates a versioned JSON state file at `path`.
///
/// Rejects unsupported schema versions cleanly with [`GroveError::Operational`],
/// and maps `EACCES`/`EROFS` to [`GroveError::Operational`] naming `path`.
pub fn read_json<T: VersionedState>(path: &Path) -> Result<T, GroveError> {
    let bytes = read_file_bytes(path, MAX_STATE_JSON_BYTES)?;
    if let Ok(env) = serde_json::from_slice::<VersionEnvelope>(&bytes) {
        if env.version != T::EXPECTED_VERSION {
            return Err(GroveError::Operational(format!(
                "unsupported {} schema version {} at {} (expected {})",
                T::SCHEMA_NAME,
                env.version,
                path.display(),
                T::EXPECTED_VERSION
            )));
        }
    }
    let value: T = serde_json::from_slice(&bytes).map_err(|err| {
        GroveError::Operational(format!(
            "invalid {} JSON at {}: {err}",
            T::SCHEMA_NAME,
            path.display()
        ))
    })?;
    if value.schema_version() != T::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "unsupported {} schema version {} at {} (expected {})",
            T::SCHEMA_NAME,
            value.schema_version(),
            path.display(),
            T::EXPECTED_VERSION
        )));
    }
    Ok(value)
}

/// Atomically writes a versioned JSON state file via sibling temp file + `fsync` + rename.
///
/// Maps `EACCES`/`EPERM`/`EROFS` to [`GroveError::Operational`] naming the exact denied path.
pub fn write_json_atomic<T: VersionedState>(
    path: &Path,
    value: &T,
    mode: u32,
) -> Result<(), GroveError> {
    if value.schema_version() != T::EXPECTED_VERSION {
        return Err(GroveError::Operational(format!(
            "refusing to write unsupported {} schema version {} to {} (expected {})",
            T::SCHEMA_NAME,
            value.schema_version(),
            path.display(),
            T::EXPECTED_VERSION
        )));
    }
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|err| {
        GroveError::Operational(format!(
            "failed to serialize {} for {}: {err}",
            T::SCHEMA_NAME,
            path.display()
        ))
    })?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, mode)
}

fn split_parent_and_name(path: &Path) -> Result<(&Path, &Path), GroveError> {
    let file_name = path.file_name().ok_or_else(|| {
        GroveError::Operational(format!("target path has no file name: {}", path.display()))
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, Path::new(file_name)))
}

fn read_file_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, GroveError> {
    let (parent, leaf) = split_parent_and_name(path)?;
    let root =
        SafeRoot::open(parent).map_err(|err| map_grove_err_for_path("cannot read", path, err))?;
    root.read_capped(leaf, max_bytes)
        .map_err(|err| map_grove_err_for_path("cannot read", path, err))
}

fn write_bytes_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), GroveError> {
    let (parent, leaf) = split_parent_and_name(path)?;
    let root =
        SafeRoot::open(parent).map_err(|err| map_grove_err_for_path("cannot write", path, err))?;
    let is_secret = (mode & 0o007) == 0;
    root.write_atomic_replace(leaf, bytes, mode, is_secret)
        .map_err(|err| map_grove_err_for_path("cannot write", path, err))
}
