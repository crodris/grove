use crate::commands::skill::BUNDLED_SKILL_MD;
use crate::config::GroveHome;
use crate::exit::GroveError;
use crate::gate::parse_gitdir_pointer;
use crate::git::{GitMode, GitRunner};
use crate::hydrate::HydrateOutcome;
use crate::ports::{append_claude_env_file, posix_single_quote};
use crate::trust::TrustState;
use crate::{canonicalize_best_effort, home_dir, sha256_hex, trim_line_endings};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, DirBuilder};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Sentinel line embedded in every Grove v2-managed Git `post-checkout` hook (§6.1).
pub const GROVE_HOOK_SENTINEL: &str = "# grove-managed-hook-v2";

/// Sentinel line embedded in every Grove v2-managed launcher script (`$GROVE_HOME/bin/grove`).
pub const GROVE_LAUNCHER_SENTINEL: &str = "# grove-launcher-v2";

/// Sentinel line embedded in the bundled `assets/SKILL.md`.
pub const GROVE_SKILL_SENTINEL: &str = "<!-- grove-managed-skill-v2 -->";

/// Claude Code `SessionStart` hook matcher installed by `grove init` (§6.1).
pub const SESSION_START_MATCHER: &str = "startup|resume|clear|compact";

/// Claude Code `SessionStart` hook timeout in seconds (§6.1).
pub const SESSION_START_TIMEOUT: u64 = 300;

/// Hard upper bound in UTF-8 bytes for `SessionStart` `additionalContext` (§6.1).
pub const MAX_ADDITIONAL_CONTEXT_BYTES: usize = 2048;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static SETTINGS_WRITE_LOCK: Mutex<()> = Mutex::new(());
const SETTINGS_CAS_MAX_ATTEMPTS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSnapshot {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    content_sha256: String,
}

/// Result of attempting to install or update `<common-dir>/hooks/post-checkout` (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookInstallOutcome {
    /// Installed fresh Grove-managed `post-checkout` hook.
    Installed,
    /// Updated an existing Grove-managed `post-checkout` hook in place.
    Updated,
    /// Moved a pre-existing non-Grove `post-checkout` hook once to `post-checkout.grove-orig`
    /// and installed the Grove-managed wrapper.
    InstalledWithBackup { orig_path: PathBuf },
    /// Skipped installation because `core.hooksPath` is configured (e.g., Husky v9 `.husky/_`).
    SkippedCustomHooksPath { hooks_path: String },
    /// Refused to clobber an already-existing `post-checkout.grove-orig` because a third-party
    /// tool replaced `post-checkout` without the Grove sentinel.
    RefusedOrigExists {
        hook_path: PathBuf,
        orig_path: PathBuf,
    },
}

/// Result of uninstalling `<common-dir>/hooks/post-checkout` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookUninstallOutcome {
    /// No `post-checkout` hook existed.
    NotPresent,
    /// Removed Grove-managed `post-checkout` hook (no `.grove-orig` existed).
    RemovedManaged,
    /// Restored `post-checkout.grove-orig` back to `post-checkout`.
    RestoredOrig,
    /// Left `post-checkout` untouched because it does not contain [`GROVE_HOOK_SENTINEL`].
    SkippedUserHook,
}

/// Installs or atomically updates the user-owned launcher at `$GROVE_HOME/bin/grove` (`0700`, §4.4, §6.1).
///
/// The launcher invokes the canonical `current_exe()` binary and exports the initialized
/// `GROVE_HOME` if the calling GUI harness did not inherit it.
pub fn install_launcher(home: &GroveHome) -> Result<PathBuf, GroveError> {
    let home = GroveHome::ensure_initialized_at(home.root.clone())?;
    let exe = std::env::current_exe().map_err(|err| {
        GroveError::Operational(format!("failed to locate current grove executable: {err}"))
    })?;
    let canon_exe = fs::canonicalize(&exe).unwrap_or(exe);
    let canon_home = fs::canonicalize(&home.root).unwrap_or_else(|_| home.root.clone());

    let exe_str = path_to_utf8(&canon_exe)?;
    let home_str = path_to_utf8(&canon_home)?;

    let launcher_path = home.bin_dir().join("grove");
    if is_same_file_or_path(&canon_exe, &launcher_path) {
        return Ok(launcher_path);
    }
    match fs::symlink_metadata(&launcher_path) {
        Ok(_) => {
            if !is_grove_launcher_script(&launcher_path) {
                return Err(GroveError::SafetyRefusal(format!(
                    "refusing to overwrite non-Grove file at {}",
                    launcher_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let script = format!(
        "#!/bin/sh\n{GROVE_LAUNCHER_SENTINEL}\nif [ -z \"${{GROVE_HOME:-}}\" ]; then\n  export GROVE_HOME={}\nfi\nexec {} \"$@\"\n",
        posix_single_quote(home_str),
        posix_single_quote(exe_str),
    );

    write_file_atomic_direct(&launcher_path, script.as_bytes(), 0o700, true)?;
    Ok(launcher_path)
}

/// Returns true iff `path` is a non-symlink regular file containing `GROVE_LAUNCHER_SENTINEL`.
pub fn is_grove_launcher_script(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return false;
    }
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    text.starts_with("#!") && text.lines().any(|l| l.trim() == GROVE_LAUNCHER_SENTINEL)
}

fn is_same_file_or_path(canon_a: &Path, b: &Path) -> bool {
    let canon_b = fs::canonicalize(b).unwrap_or_else(|_| canonicalize_best_effort(b));
    if canon_a == canon_b {
        return true;
    }
    match (fs::metadata(canon_a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

/// Installs or updates Grove's Claude Code `SessionStart` hook in `settings_path` (§6.1).
///
/// - Preserves symlinked `settings.json` by resolving the symlink chain and atomically
///   replacing the resolved target in its own parent directory.
/// - Sets matcher `"startup|resume|clear|compact"` and timeout `300`.
/// - Probes `"${GROVE_HOME:-$HOME/.grove}/bin/grove"` FIRST with `--grove-v2` (never `$PATH`).
/// - Idempotent on repeated invocations and preserves all other settings and hooks.
/// - Serializes concurrent Grove writers across processes via an advisory `flock` on the
///   resolved target's parent directory (creating no lockfiles in `~/.claude`).
/// - Uses a best-effort pre-rename snapshot comparison and retry loop to detect concurrent
///   edits from external editors that do not participate in Grove's directory lock. Because
///   POSIX `renameat` cannot be made atomic with a preceding content comparison against
///   non-participating writers, this check narrows the race window rather than guaranteeing
///   that an external save landing immediately before `renameat` will not be overwritten.
pub fn install_claude_session_start(
    settings_path: &Path,
    home: &GroveHome,
) -> Result<(), GroveError> {
    install_claude_session_start_with_hooks(settings_path, home, || {}, || {})
}

fn install_claude_session_start_with_hooks<F1, F2>(
    settings_path: &Path,
    home: &GroveHome,
    mut after_open_before_lock: F1,
    mut before_commit: F2,
) -> Result<(), GroveError>
where
    F1: FnMut(),
    F2: FnMut(),
{
    let _write_guard = SETTINGS_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let new_entry = build_session_start_entry(home)?;

    for _attempt in 0..SETTINGS_CAS_MAX_ATTEMPTS {
        let target_path = resolve_symlink_target(settings_path)?;
        let (parent, file_name) = split_target_parent_and_name(&target_path)?;
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
        let dir_fd = open_dir_fd(parent)?;
        after_open_before_lock();
        let _dir_lock = acquire_dir_flock_exclusive(&dir_fd)?;
        if !configured_path_resolves_to_dir(settings_path, &dir_fd, file_name)? {
            continue;
        }

        let existing_mode = existing_file_mode_in_dir(&dir_fd, file_name).unwrap_or(0o644);
        let before = match read_file_snapshot_in_dir(&dir_fd, file_name)? {
            DirSnapshot::Missing => None,
            DirSnapshot::File(snap, raw) => Some((snap, raw)),
            DirSnapshot::Symlink => continue,
        };
        let before_snap = before.as_ref().map(|(s, _)| s.clone());

        let mut root_val =
            parse_json_object_or_empty(&target_path, before.as_ref().map(|(_, b)| b.as_slice()))?;
        let root_obj = root_val.as_object_mut().ok_or_else(|| {
            GroveError::Operational(format!("expected JSON object in {}", target_path.display()))
        })?;

        let hooks_val = root_obj
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
            GroveError::Operational(format!(
                "expected `hooks` to be a JSON object in {}",
                target_path.display()
            ))
        })?;

        let session_start_val = hooks_obj
            .entry("SessionStart".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let session_start_arr = session_start_val.as_array_mut().ok_or_else(|| {
            GroveError::Operational(format!(
                "expected `hooks.SessionStart` to be a JSON array in {}",
                target_path.display()
            ))
        })?;

        let mut inserted_grove = false;
        let mut updated = Vec::with_capacity(session_start_arr.len() + 1);
        for mut entry in session_start_arr.drain(..) {
            if is_grove_session_start_entry(&entry) {
                if let Some(inner) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                    inner.retain(|h| !is_grove_session_start_hook(h));
                    if !inner.is_empty() {
                        // Preserve non-Grove user hooks that shared the same matcher entry.
                        updated.push(entry);
                    } else if !inserted_grove {
                        updated.push(new_entry.clone());
                        inserted_grove = true;
                    }
                }
            } else {
                updated.push(entry);
            }
        }
        if !inserted_grove {
            updated.push(new_entry.clone());
        }
        *session_start_arr = updated;

        before_commit();

        if write_json_value_atomic_if_unchanged_in_dir(
            &dir_fd,
            settings_path,
            &target_path,
            file_name,
            &root_val,
            existing_mode,
            before_snap.as_ref(),
        )? {
            return Ok(());
        }
    }

    Err(GroveError::Operational(
        "settings.json changed concurrently during hook update; please retry".into(),
    ))
}

/// Removes Grove's `SessionStart` hook entry from `settings_path`, preserving symlinks
/// and all other user settings and hooks (§6.2).
///
/// Serializes concurrent Grove writers across processes via an advisory `flock` on the
/// resolved target's parent directory (creating no lockfiles in `~/.claude`), and uses
/// a best-effort pre-rename snapshot comparison with retries to detect concurrent edits
/// from non-participating external editors (without guaranteeing that an external save
/// landing immediately before `renameat` cannot be overwritten).
///
/// Returns `Ok(true)` if an entry was removed, `Ok(false)` if none existed.
pub fn remove_claude_session_start(settings_path: &Path) -> Result<bool, GroveError> {
    remove_claude_session_start_with_hooks(settings_path, || {}, || {})
}

fn remove_claude_session_start_with_hooks<F1, F2>(
    settings_path: &Path,
    mut after_open_before_lock: F1,
    mut before_commit: F2,
) -> Result<bool, GroveError>
where
    F1: FnMut(),
    F2: FnMut(),
{
    let _write_guard = SETTINGS_WRITE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    for _attempt in 0..SETTINGS_CAS_MAX_ATTEMPTS {
        if fs::symlink_metadata(settings_path).is_err() {
            return Ok(false);
        }
        let target_path = resolve_symlink_target(settings_path)?;
        let (parent, file_name) = split_target_parent_and_name(&target_path)?;
        let dir_fd = match open_dir_fd(parent) {
            Ok(fd) => fd,
            Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        after_open_before_lock();
        let _dir_lock = acquire_dir_flock_exclusive(&dir_fd)?;
        if !configured_path_resolves_to_dir(settings_path, &dir_fd, file_name)? {
            continue;
        }

        let (before_snap, raw) = match read_file_snapshot_in_dir(&dir_fd, file_name)? {
            DirSnapshot::File(snap, raw) => (snap, raw),
            DirSnapshot::Missing => return Ok(false),
            DirSnapshot::Symlink => continue,
        };
        let existing_mode = existing_file_mode_in_dir(&dir_fd, file_name).unwrap_or(0o644);

        let mut root_val = parse_json_object_or_empty(&target_path, Some(&raw))?;
        let Some(root_obj) = root_val.as_object_mut() else {
            return Ok(false);
        };
        let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
            return Ok(false);
        };
        let Some(session_arr) = hooks_obj
            .get_mut("SessionStart")
            .and_then(Value::as_array_mut)
        else {
            return Ok(false);
        };

        let mut changed = false;
        let mut kept = Vec::with_capacity(session_arr.len());
        for mut entry in session_arr.drain(..) {
            if is_grove_session_start_entry(&entry) {
                // If the matcher entry only contains Grove hooks, drop the whole entry;
                // otherwise strip only the Grove command(s) inside `entry.hooks`.
                if let Some(inner) = entry.get_mut("hooks").and_then(Value::as_array_mut) {
                    let before = inner.len();
                    inner.retain(|h| !is_grove_session_start_hook(h));
                    if inner.len() != before {
                        changed = true;
                    }
                    if !inner.is_empty() {
                        kept.push(entry);
                    }
                } else {
                    changed = true;
                }
            } else {
                kept.push(entry);
            }
        }

        if !changed {
            return Ok(false);
        }

        *session_arr = kept;

        before_commit();

        if write_json_value_atomic_if_unchanged_in_dir(
            &dir_fd,
            settings_path,
            &target_path,
            file_name,
            &root_val,
            existing_mode,
            Some(&before_snap),
        )? {
            return Ok(true);
        }
    }

    Err(GroveError::Operational(
        "settings.json changed concurrently during hook update; please retry".into(),
    ))
}

/// Returns `true` (strictly read-only) if `settings_path` currently has a Grove v2
/// `SessionStart` hook installed.
pub fn has_claude_session_start(settings_path: &Path) -> bool {
    let Ok(target) = resolve_symlink_target(settings_path) else {
        return false;
    };
    let Ok(val) = read_json_object_or_empty(&target) else {
        return false;
    };
    val.get("hooks")
        .and_then(|h| h.get("SessionStart"))
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(is_grove_session_start_entry))
}

/// Returns `true` (strictly read-only) if `settings_path` references legacy `worktree-setup/setup.sh`.
pub fn detect_legacy_worktree_setup(settings_path: &Path) -> bool {
    let Ok(target) = resolve_symlink_target(settings_path) else {
        return false;
    };
    fs::read_to_string(&target)
        .map(|s| s.contains("worktree-setup/setup.sh"))
        .unwrap_or(false)
}

/// Queries the effective `core.hooksPath` for `common_dir` strictly read-only without
/// passing `-c core.hooksPath=/dev/null` (so real repo/global config is visible).
pub fn query_core_hooks_path(
    git: &GitRunner,
    common_dir: &Path,
) -> Result<Option<String>, GroveError> {
    let out = git.run(
        GitMode::ReadOnly,
        common_dir,
        &[
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("config"),
            OsStr::new("--get"),
            OsStr::new("core.hooksPath"),
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let val = out.stdout_lossy().trim().to_string();
    Ok((!val.is_empty()).then_some(val))
}

/// Installs the Grove-managed `post-checkout` wrapper under `<common_dir>/hooks/post-checkout` (§6.1).
///
/// - Respects `core.hooksPath` (never modifies `.husky/`, `.githooks/`, or global config).
/// - Moves a pre-existing non-Grove `post-checkout` hook ONCE to `post-checkout.grove-orig`
///   in the same directory (preserving relative symlinks and `dirname "$0"`).
/// - Refuses to clobber `post-checkout.grove-orig` if it already exists while `post-checkout`
///   lacks the `# grove-managed-hook-v2` sentinel.
pub fn install_post_checkout_hook(
    common_dir: &Path,
    home: &GroveHome,
) -> Result<HookInstallOutcome, GroveError> {
    let git = GitRunner::new();
    if let Some(hooks_path) = query_core_hooks_path(&git, common_dir)? {
        return Ok(HookInstallOutcome::SkippedCustomHooksPath { hooks_path });
    }

    let hooks_dir = common_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)?;

    let hook_path = hooks_dir.join("post-checkout");
    let orig_path = hooks_dir.join("post-checkout.grove-orig");
    let wrapper = build_post_checkout_wrapper(home)?;

    match fs::symlink_metadata(&hook_path) {
        Ok(meta) => {
            if is_grove_managed_hook(&hook_path, &meta) {
                write_file_atomic_direct(&hook_path, wrapper.as_bytes(), 0o755, false)?;
                return Ok(HookInstallOutcome::Updated);
            }

            // Pre-existing non-Grove hook (regular file or symlink).
            if fs::symlink_metadata(&orig_path).is_ok() {
                return Ok(HookInstallOutcome::RefusedOrigExists {
                    hook_path,
                    orig_path,
                });
            }

            install_post_checkout_with_backup_hooks(
                &hooks_dir,
                &hook_path,
                &orig_path,
                &wrapper,
                || {},
                || {},
            )
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let dir_fd = open_dir_fd(&hooks_dir)?;
            let hook_cstr = os_str_to_cstring(OsStr::new("post-checkout"))?;
            let tmp_cstr = stage_temp_file_in_dir(
                &dir_fd,
                OsStr::new("post-checkout"),
                wrapper.as_bytes(),
                0o755,
            )?;
            let published = match rename_noreplace_in_dir(&dir_fd, &tmp_cstr, &hook_cstr) {
                Ok(published) => published,
                Err(err) => {
                    unsafe {
                        libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
                    }
                    return Err(err);
                }
            };
            if !published {
                unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
                }
                return Err(GroveError::Operational(format!(
                    "refusing to replace concurrently installed hook at {}",
                    hook_path.display()
                )));
            }
            unsafe {
                libc::fsync(dir_fd.as_raw_fd());
            }
            Ok(HookInstallOutcome::Installed)
        }
        Err(err) => Err(err.into()),
    }
}

/// Stages the Grove `post-checkout` wrapper and publishes both the backup move
/// (`post-checkout` -> `post-checkout.grove-orig`) and the wrapper installation
/// (`tmp` -> `post-checkout`) using no-replace directory operations so concurrent
/// hook managers can never have their hooks overwritten.
fn install_post_checkout_with_backup_hooks<F1, F2>(
    hooks_dir: &Path,
    hook_path: &Path,
    orig_path: &Path,
    wrapper: &str,
    before_backup_move: F1,
    before_wrapper_publish: F2,
) -> Result<HookInstallOutcome, GroveError>
where
    F1: FnOnce(),
    F2: FnOnce(),
{
    let dir_fd = open_dir_fd(hooks_dir)?;
    let hook_cstr = os_str_to_cstring(OsStr::new("post-checkout"))?;
    let orig_cstr = os_str_to_cstring(OsStr::new("post-checkout.grove-orig"))?;
    let tmp_cstr = stage_temp_file_in_dir(
        &dir_fd,
        OsStr::new("post-checkout"),
        wrapper.as_bytes(),
        0o755,
    )?;

    before_backup_move();

    let backup_moved = match rename_noreplace_in_dir(&dir_fd, &hook_cstr, &orig_cstr) {
        Ok(moved) => moved,
        Err(err) => {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err);
        }
    };
    if !backup_moved {
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            libc::fsync(dir_fd.as_raw_fd());
        }
        return Err(GroveError::Operational(format!(
            "refusing to replace concurrently created backup hook at {}; preserved both {} and {}",
            orig_path.display(),
            hook_path.display(),
            orig_path.display()
        )));
    }

    before_wrapper_publish();

    match rename_noreplace_in_dir(&dir_fd, &tmp_cstr, &hook_cstr) {
        Ok(true) => {
            unsafe {
                libc::fsync(dir_fd.as_raw_fd());
            }
            Ok(HookInstallOutcome::InstalledWithBackup {
                orig_path: orig_path.to_path_buf(),
            })
        }
        Ok(false) => {
            // Another writer installed `post-checkout` after we moved the original to
            // `post-checkout.grove-orig`. Remove only our staged wrapper and retain BOTH
            // the concurrent `post-checkout` and the saved `post-checkout.grove-orig`.
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
                libc::fsync(dir_fd.as_raw_fd());
            }
            Err(GroveError::Operational(format!(
                "refusing to replace concurrently installed hook at {}; preserved both {} and saved backup {}",
                hook_path.display(),
                hook_path.display(),
                orig_path.display()
            )))
        }
        Err(err) => {
            // Non-conflict publish error: attempt no-replace rollback of the backup back to
            // `post-checkout` without clobbering any concurrent hook.
            let _ = rename_noreplace_in_dir(&dir_fd, &orig_cstr, &hook_cstr);
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
                libc::fsync(dir_fd.as_raw_fd());
            }
            Err(err)
        }
    }
}

/// Restores `post-checkout.grove-orig` or removes the Grove-managed `post-checkout` hook,
/// strictly verifying [`GROVE_HOOK_SENTINEL`] first so a user-replaced hook is NEVER overwritten (§6.2).
pub fn restore_or_remove_post_checkout_hook(
    common_dir: &Path,
) -> Result<HookUninstallOutcome, GroveError> {
    let hooks_dir = common_dir.join("hooks");
    let hook_path = hooks_dir.join("post-checkout");
    let orig_path = hooks_dir.join("post-checkout.grove-orig");

    let meta = match fs::symlink_metadata(&hook_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(HookUninstallOutcome::NotPresent);
        }
        Err(err) => return Err(err.into()),
    };

    if !is_grove_managed_hook(&hook_path, &meta) {
        return Ok(HookUninstallOutcome::SkippedUserHook);
    }

    if fs::symlink_metadata(&orig_path).is_ok() {
        fs::rename(&orig_path, &hook_path)?;
        Ok(HookUninstallOutcome::RestoredOrig)
    } else {
        fs::remove_file(&hook_path)?;
        Ok(HookUninstallOutcome::RemovedManaged)
    }
}

/// Grove-owned chaining decision for `<common-dir>/hooks/post-checkout.grove-orig` (§6.1).
///
/// Chains ONLY when:
/// - `trust` is [`TrustState::FullTrust`] (including pass-through skips such as a `flag=0` file
///   checkout or an in-progress Git op, which evaluate trust first), OR
/// - `is_pass_through == true` and `trust` is [`TrustState::Unenrolled`] (a repository Grove does
///   not manage; forged-backlink and remote-pin refusals are not pass-through and never chain), OR
/// - `chain_untrusted == true` (`[repos.<id>.hooks] chain_untrusted_orig = true`).
///
/// Blocks chaining on `UntrustedPr`, `Unverified`, and `BlockedTrustDowngrade` unless `chain_untrusted == true`.
/// Returns the child's exit code (or `0` when skipped / not present).
pub fn maybe_chain_orig_post_checkout(
    common_dir: &Path,
    trust: &TrustState,
    is_pass_through: bool,
    chain_untrusted: bool,
    args: &[String; 3],
) -> Result<i32, GroveError> {
    maybe_chain_orig_post_checkout_in_dir(
        common_dir,
        None,
        false,
        trust,
        is_pass_through,
        chain_untrusted,
        args,
    )
}

/// Variant of [`maybe_chain_orig_post_checkout`] running `post-checkout.grove-orig` in `cwd`
/// when provided (used by `grove new` to execute in the newly created worktree directory
/// with `redirect_stdout_to_stderr = true` so `grove new` stdout stays strictly path-only).
pub fn maybe_chain_orig_post_checkout_in_dir(
    common_dir: &Path,
    cwd: Option<&Path>,
    redirect_stdout_to_stderr: bool,
    trust: &TrustState,
    is_pass_through: bool,
    chain_untrusted: bool,
    args: &[String; 3],
) -> Result<i32, GroveError> {
    let allow_chain = matches!(trust, TrustState::FullTrust { .. })
        || (is_pass_through && matches!(trust, TrustState::Unenrolled))
        || chain_untrusted;
    if !allow_chain {
        return Ok(0);
    }

    let orig_path = common_dir.join("hooks").join("post-checkout.grove-orig");
    let meta = match fs::metadata(&orig_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return Ok(0);
    }

    let mut cmd = Command::new(&orig_path);
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    if redirect_stdout_to_stderr {
        let dup_fd = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd >= 0 {
            let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
            cmd.stdout(Stdio::from(owned));
        } else {
            cmd.stdout(Stdio::null());
        }
    }
    let status = cmd.status().map_err(|err| {
        GroveError::Operational(format!(
            "failed to execute chained hook {}: {err}",
            orig_path.display()
        ))
    })?;

    Ok(status.code().unwrap_or(1))
}

/// Formats the Claude Code `SessionStart` JSON envelope (`hookSpecificOutput`) for `outcome` (§6.1).
///
/// Returns `Ok(None)` for silent unenrolled pass-throughs (no slot and no notices).
/// Guarantees `additionalContext` is properly JSON-escaped, capped at `<= 2048` UTF-8 bytes,
/// and NEVER contains `--trust`.
pub fn format_session_start_json(outcome: &HydrateOutcome) -> Result<Option<String>, GroveError> {
    let mut parts: Vec<String> = Vec::new();

    if let Some(ref slot) = outcome.slot {
        let mut var_bits: Vec<String> = Vec::with_capacity(slot.vars.len() + 1);
        var_bits.push(format!("GROVE_SLOT={}", slot.slot));
        for (k, v) in &slot.vars {
            var_bits.push(format!("{k}={v}"));
        }
        parts.push(format!(
            "Grove ports: {}. Start servers with `grove run -- <cmd>`.",
            var_bits.join(" ")
        ));
    }

    match &outcome.trust_state {
        TrustState::UntrustedPr { .. } => {
            parts.push("untrusted PR checkout; skipping secrets and auto-install.".to_string());
        }
        TrustState::Unverified { .. } => {
            parts.push("unverified checkout; skipping secrets and auto-install.".to_string());
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            if reason.is_empty() {
                parts.push(
                    "BLOCKED_TRUST_DOWNGRADE: existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree."
                        .to_string(),
                );
            } else {
                parts.push(format!(
                    "BLOCKED_TRUST_DOWNGRADE ({reason}): existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree."
                ));
            }
        }
        TrustState::FullTrust { .. } | TrustState::Unenrolled => {}
    }

    // Surface Husky / custom `core.hooksPath` notice in SessionStart (§6.1).
    if !matches!(outcome.trust_state, TrustState::Unenrolled) {
        if let Some(ref common_dir) = outcome.common_dir {
            if let Ok(Some(hooks_path)) = query_core_hooks_path(&GitRunner::new(), common_dir) {
                let lower = hooks_path.to_ascii_lowercase();
                if lower.contains("husky") {
                    parts.push(format!(
                        "Husky detected (core.hooksPath={hooks_path}); Git post-checkout hook skipped. Claude SessionStart + grove skill handle hydration (T3/Fathom worktrees should run `grove hydrate --quiet`)."
                    ));
                } else {
                    parts.push(format!(
                        "Custom core.hooksPath={hooks_path}; Git post-checkout hook skipped. Claude SessionStart + grove skill handle hydration."
                    ));
                }
            }
        }
    }

    for warning in &outcome.warnings {
        let cleaned = sanitize_context_piece(warning);
        if cleaned.is_empty() {
            continue;
        }
        // Avoid duplicating the trust summary already added above.
        if parts.iter().any(|existing| existing.contains(&cleaned))
            || (matches!(
                outcome.trust_state,
                TrustState::BlockedTrustDowngrade { .. }
            ) && cleaned.starts_with("BLOCKED_TRUST_DOWNGRADE"))
        {
            continue;
        }
        parts.push(cleaned);
    }

    if parts.is_empty() {
        return Ok(None);
    }

    let joined = parts.join(" ");
    let sanitized = strip_trust_flag_hints(&sanitize_context_piece(&joined));
    let capped = truncate_utf8_bytes(&sanitized, MAX_ADDITIONAL_CONTEXT_BYTES);

    let payload = json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": capped,
        }
    });

    let serialized = serde_json::to_string(&payload).map_err(|err| {
        GroveError::Operational(format!("failed to serialize SessionStart JSON: {err}"))
    })?;
    Ok(Some(serialized))
}

/// Handles Claude Code `SessionStart` outputs (§6.1):
/// 1. Appends validated POSIX single-quoted port exports to `claude_env_file` when a slot is assigned.
/// 2. Emits strictly valid `hookSpecificOutput` JSON to stdout (capped at `<= 2 KiB`, zero `--trust` hints).
pub fn emit_session_start_output(
    outcome: &HydrateOutcome,
    claude_env_file: Option<&Path>,
) -> Result<(), GroveError> {
    let mut env_file_err: Option<GroveError> = None;
    if let (Some(ref slot), Some(env_file)) = (&outcome.slot, claude_env_file) {
        if !env_file.as_os_str().is_empty() {
            let caller_rel_dir = std::env::current_dir()
                .ok()
                .and_then(|cwd| {
                    let canon_cwd = fs::canonicalize(&cwd).unwrap_or(cwd);
                    let canon_wt = fs::canonicalize(&slot.worktree_path)
                        .unwrap_or_else(|_| slot.worktree_path.clone());
                    canon_cwd
                        .strip_prefix(&canon_wt)
                        .ok()
                        .map(Path::to_path_buf)
                })
                .unwrap_or_default();
            let vars = slot.shell_export_vars(&caller_rel_dir);
            if let Err(err) = append_claude_env_file(env_file, &slot.worktree_path, &vars) {
                env_file_err = Some(err);
            }
        }
    }

    // Always emit SessionStart JSON to stdout even if `CLAUDE_ENV_FILE` append failed.
    if let Some(json_line) = format_session_start_json(outcome)? {
        println!("{json_line}");
    }

    if let Some(err) = env_file_err {
        return Err(err);
    }
    Ok(())
}

/// Persisted content digests for Grove-installed global `SKILL.md` files (`$GROVE_HOME/installed-skills.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct InstalledSkillsReceipt {
    version: u32,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

fn installed_skills_receipt_path(home: &GroveHome) -> PathBuf {
    home.root.join("installed-skills.json")
}

fn load_installed_skills_receipt(home: &GroveHome) -> InstalledSkillsReceipt {
    let path = installed_skills_receipt_path(home);
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<InstalledSkillsReceipt>(&bytes).ok())
        .filter(|r| r.version == 1)
        .unwrap_or_else(|| InstalledSkillsReceipt {
            version: 1,
            files: BTreeMap::new(),
        })
}

fn save_installed_skills_receipt(
    home: &GroveHome,
    receipt: &InstalledSkillsReceipt,
) -> Result<(), GroveError> {
    let path = installed_skills_receipt_path(home);
    if receipt.files.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
    let bytes = serde_json::to_vec_pretty(receipt).map_err(|err| {
        GroveError::Operational(format!("failed to serialize skill receipt: {err}"))
    })?;
    write_file_atomic_direct(&path, &bytes, 0o600, true)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

fn skill_receipt_key(path: &Path) -> String {
    canonicalize_best_effort(path)
        .to_string_lossy()
        .into_owned()
}

/// Status of one candidate global `SKILL.md` path inspected by `grove doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillFileStatus {
    ManagedCurrent,
    ManagedOutdated,
    UserAuthored,
    Blocked,
    Missing,
}

fn is_missing_or_not_dir(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ENOTDIR)
}

/// Inspects each global `SKILL.md` candidate path against `$GROVE_HOME/installed-skills.json`
/// and the bundled skill digest so `grove doctor` reports ownership and freshness accurately.
/// A legacy Cursor/Codex copy counts as managed only with a matching receipt entry, matching
/// what `init` and `uninstall --global` treat as Grove's.
pub fn inspect_skill_files(
    home_dir: &Path,
    grove_home: &GroveHome,
) -> Vec<(PathBuf, SkillFileStatus)> {
    let receipt = load_installed_skills_receipt(grove_home);
    let bundled_hash = sha256_bytes(BUNDLED_SKILL_MD.as_bytes());
    let mut results = Vec::new();
    for (index, path) in skill_candidate_paths(home_dir).into_iter().enumerate() {
        let is_install_target = index < SKILL_INSTALL_TARGET_COUNT;
        let key = skill_receipt_key(&path);
        let status = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => match fs::metadata(&path) {
                Ok(target_meta) if target_meta.is_file() => SkillFileStatus::UserAuthored,
                _ => SkillFileStatus::Blocked,
            },
            Ok(meta) if !meta.is_file() => SkillFileStatus::Blocked,
            Ok(_) => match fs::read(&path) {
                Ok(bytes) => {
                    let hash = sha256_bytes(&bytes);
                    let owned = receipt
                        .files
                        .get(&key)
                        .is_some_and(|recorded| recorded == &hash)
                        || (is_install_target && hash == bundled_hash);
                    if !owned {
                        SkillFileStatus::UserAuthored
                    } else if hash == bundled_hash {
                        SkillFileStatus::ManagedCurrent
                    } else {
                        SkillFileStatus::ManagedOutdated
                    }
                }
                Err(_) => SkillFileStatus::Blocked,
            },
            Err(err) if err.raw_os_error() == Some(libc::ENOTDIR) => SkillFileStatus::Blocked,
            Err(err) if err.kind() == io::ErrorKind::NotFound => SkillFileStatus::Missing,
            Err(_) => SkillFileStatus::Blocked,
        };
        results.push((path, status));
    }
    results
}

/// Number of leading [`skill_candidate_paths`] entries that `init` installs (`~/.claude`,
/// `~/.agents`). The rest are legacy Cursor/Codex locations.
const SKILL_INSTALL_TARGET_COUNT: usize = 2;

/// All global `SKILL.md` locations Grove may manage or clean up across supported agent harnesses.
pub fn skill_candidate_paths(home_dir: &Path) -> [PathBuf; 4] {
    [
        home_dir.join(".claude/skills/grove/SKILL.md"),
        home_dir.join(".agents/skills/grove/SKILL.md"),
        home_dir.join(".cursor/skills/grove/SKILL.md"),
        home_dir.join(".codex/skills/grove/SKILL.md"),
    ]
}

fn skill_install_targets(home_dir: &Path) -> Vec<PathBuf> {
    skill_candidate_paths(home_dir)
        .into_iter()
        .take(SKILL_INSTALL_TARGET_COUNT)
        .collect()
}

/// Installs Grove's bundled `SKILL.md` into `~/.claude/skills/grove/SKILL.md` and
/// `~/.agents/skills/grove/SKILL.md`, recording installed content digests in
/// `$GROVE_HOME/installed-skills.json` so subsequent `init` and `uninstall --global`
/// runs preserve user-authored or user-edited skill files.
///
/// If an individual target is blocked (for example, a regular file at `~/.agents`), logs
/// a warning to stderr, continues installing remaining targets, and persists successful
/// receipts.
pub fn install_skill_files_for_home(
    home_dir: &Path,
    grove_home: &GroveHome,
) -> Result<Vec<PathBuf>, GroveError> {
    let targets = skill_install_targets(home_dir);
    let mut receipt = load_installed_skills_receipt(grove_home);
    let bundled_bytes = BUNDLED_SKILL_MD.as_bytes();
    let bundled_hash = sha256_bytes(bundled_bytes);

    let mut installed = Vec::with_capacity(targets.len());
    let mut receipt_dirty = false;
    for target in targets {
        let key = skill_receipt_key(&target);
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let existing_bytes = match fs::read(&target) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        eprintln!(
                            "grove: warning: skipped SKILL.md at {}: {err}",
                            target.display()
                        );
                        continue;
                    }
                };
                let existing_hash = sha256_bytes(&existing_bytes);
                let owned_by_grove = receipt
                    .files
                    .get(&key)
                    .is_some_and(|recorded| recorded == &existing_hash)
                    || existing_hash == bundled_hash;
                if !owned_by_grove {
                    continue;
                }
                if existing_hash != bundled_hash {
                    if let Err(err) = write_file_atomic_direct(&target, bundled_bytes, 0o644, false)
                    {
                        eprintln!(
                            "grove: warning: could not update SKILL.md at {}: {err}",
                            target.display()
                        );
                        continue;
                    }
                }
                if receipt.files.get(&key) != Some(&bundled_hash) {
                    receipt.files.insert(key, bundled_hash.clone());
                    receipt_dirty = true;
                }
                installed.push(target);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = target.parent() {
                    if let Err(create_err) = fs::create_dir_all(parent) {
                        eprintln!(
                            "grove: warning: could not install SKILL.md at {}: {create_err}",
                            target.display()
                        );
                        continue;
                    }
                }
                if let Err(write_err) =
                    write_file_atomic_direct(&target, bundled_bytes, 0o644, false)
                {
                    eprintln!(
                        "grove: warning: could not install SKILL.md at {}: {write_err}",
                        target.display()
                    );
                    continue;
                }
                let post_key = skill_receipt_key(&target);
                receipt.files.insert(post_key, bundled_hash.clone());
                receipt_dirty = true;
                installed.push(target);
            }
            Err(err) => {
                eprintln!(
                    "grove: warning: could not install SKILL.md at {}: {err}",
                    target.display()
                );
            }
        }
    }
    // Remove unmodified legacy Cursor/Codex skill copies that Grove's receipt says it installed, so
    // re-running `grove init --yes` never leaves outdated rules behind next to
    // `~/.agents/skills/grove`. A copy with no receipt entry is the user's, even if it matches.
    // A legacy path can resolve to a current target (for example `~/.codex/skills` symlinked to
    // `~/.agents/skills`), so compare resolved paths, and retire legacy copies only once the shared
    // `~/.agents` copy is in place.
    let [_claude, agents, legacy_cursor, legacy_codex] = skill_candidate_paths(home_dir);
    let installed_resolved: Vec<PathBuf> = installed
        .iter()
        .filter_map(|path| fs::canonicalize(path).ok())
        .collect();
    let shared_installed = installed.contains(&agents);
    for legacy in [legacy_cursor, legacy_codex] {
        if !shared_installed {
            break;
        }
        if fs::canonicalize(&legacy).is_ok_and(|resolved| installed_resolved.contains(&resolved)) {
            continue;
        }
        let key = skill_receipt_key(&legacy);
        if let Ok(meta) = fs::symlink_metadata(&legacy) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                if let Ok(bytes) = fs::read(&legacy) {
                    let hash = sha256_bytes(&bytes);
                    let owned_by_grove = receipt
                        .files
                        .get(&key)
                        .is_some_and(|recorded| recorded == &hash);
                    if owned_by_grove && fs::remove_file(&legacy).is_ok() {
                        eprintln!(
                            "grove: removed legacy {} (now served from {})",
                            legacy.display(),
                            agents.display()
                        );
                        if receipt.files.remove(&key).is_some() {
                            receipt_dirty = true;
                        }
                        if let Some(parent) = legacy.parent() {
                            let _ = fs::remove_dir(parent);
                            if let Some(skills_dir) = parent.parent() {
                                let _ = fs::remove_dir(skills_dir);
                            }
                        }
                    }
                }
            }
        }
    }

    if receipt_dirty {
        save_installed_skills_receipt(grove_home, &receipt)?;
    }
    Ok(installed)
}

/// Removes Grove's unmodified installed global `SKILL.md` files verified against
/// `$GROVE_HOME/installed-skills.json` digests, preserving any user-authored or edited file.
///
/// A file byte-identical to the bundled skill also counts as Grove's at the `~/.claude` and
/// `~/.agents` install targets, which Grove versions before the receipt installed. A legacy
/// Cursor/Codex copy is removed only with a matching receipt entry, since `init` treats a
/// receipt-less copy there as the user's.
///
/// A missing path (`ENOENT` or `ENOTDIR`) is skipped. Any other per-path error is warned about,
/// the remaining paths are still processed, and the path is reported in `failed` so the caller
/// can exit non-zero after finishing its other cleanup.
pub fn remove_skill_files_for_home(
    home_dir: &Path,
    grove_home: &GroveHome,
) -> Result<SkillRemoval, GroveError> {
    let candidates = skill_candidate_paths(home_dir);
    let mut receipt = load_installed_skills_receipt(grove_home);
    let bundled_hash = sha256_bytes(BUNDLED_SKILL_MD.as_bytes());
    let mut receipt_dirty = false;
    let mut removed = Vec::new();
    let mut failed = Vec::new();

    for (index, path) in candidates.into_iter().enumerate() {
        let is_install_target = index < SKILL_INSTALL_TARGET_COUNT;
        let key = skill_receipt_key(&path);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let existing_bytes = match fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        eprintln!(
                            "grove: warning: skipped removing SKILL.md at {}: {err}",
                            path.display()
                        );
                        failed.push(path.clone());
                        continue;
                    }
                };
                let existing_hash = sha256_bytes(&existing_bytes);
                let owned_and_unedited = receipt
                    .files
                    .get(&key)
                    .is_some_and(|recorded| recorded == &existing_hash)
                    || (is_install_target && existing_hash == bundled_hash);
                if !owned_and_unedited {
                    if receipt.files.remove(&key).is_some() {
                        receipt_dirty = true;
                    }
                    continue;
                }
                if let Err(err) = fs::remove_file(&path) {
                    eprintln!(
                        "grove: warning: could not remove SKILL.md at {}: {err}",
                        path.display()
                    );
                    failed.push(path.clone());
                    continue;
                }
                if receipt.files.remove(&key).is_some() {
                    receipt_dirty = true;
                }
                removed.push(path.clone());
                if let Some(parent) = path.parent() {
                    let _ = fs::remove_dir(parent);
                    if let Some(skills_dir) = parent.parent() {
                        let _ = fs::remove_dir(skills_dir);
                    }
                }
            }
            Err(err) if is_missing_or_not_dir(&err) => {
                if receipt.files.remove(&key).is_some() {
                    receipt_dirty = true;
                }
            }
            Err(err) => {
                eprintln!(
                    "grove: warning: skipped SKILL.md at {}: {err}",
                    path.display()
                );
                failed.push(path.clone());
            }
        }
    }
    if receipt_dirty {
        save_installed_skills_receipt(grove_home, &receipt)?;
    }
    Ok(SkillRemoval { removed, failed })
}

/// Result of [`remove_skill_files_for_home`].
pub struct SkillRemoval {
    pub removed: Vec<PathBuf>,
    pub failed: Vec<PathBuf>,
}

/// Pure-Rust best-effort `<git-common-dir>` discovery for unenrolled `--git-post-checkout`
/// pass-through chaining without spawning `git`.
pub fn discover_common_dir_best_effort(cwd: &Path) -> Option<PathBuf> {
    let start = fs::canonicalize(cwd).ok()?;
    let mut cur = if start.is_dir() {
        Some(start.as_path())
    } else {
        start.parent()
    };

    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return fs::canonicalize(&dot_git).ok();
            }
            if meta.is_file() && !meta.file_type().is_symlink() {
                let raw = fs::read(&dot_git).ok()?;
                let gitdir_rel = parse_gitdir_pointer(&raw)?;
                let gitdir = if gitdir_rel.is_absolute() {
                    gitdir_rel
                } else {
                    dir.join(gitdir_rel)
                };
                let canon_gitdir = fs::canonicalize(&gitdir).ok()?;
                let commondir_file = canon_gitdir.join("commondir");
                if let Ok(cd_bytes) = fs::read(&commondir_file) {
                    let cd_path = Path::new(OsStr::from_bytes(trim_line_endings(&cd_bytes)));
                    let resolved = if cd_path.is_absolute() {
                        cd_path.to_path_buf()
                    } else {
                        canon_gitdir.join(cd_path)
                    };
                    return fs::canonicalize(&resolved).ok();
                }
                return Some(canon_gitdir);
            }
        } else if dir.join("HEAD").is_file()
            && dir.join("objects").is_dir()
            && dir.join("config").is_file()
        {
            return fs::canonicalize(dir).ok();
        }
        cur = dir.parent();
    }
    None
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn build_launcher_probe_list(home: &GroveHome) -> Result<Vec<String>, GroveError> {
    let mut candidates = Vec::new();
    // 1. User-owned launcher under $GROVE_HOME/bin/grove FIRST (§4.4).
    candidates.push("\"${GROVE_HOME:-$HOME/.grove}/bin/grove\"".to_string());

    let canon_home = canonicalize_best_effort(&home.root);
    let explicit_launcher = canon_home.join("bin").join("grove");
    let default_grove_home = home_dir().map(|h| canonicalize_best_effort(&h.join(".grove")));
    if default_grove_home.as_deref() != Some(canon_home.as_path()) {
        candidates.push(posix_single_quote(path_to_utf8(&explicit_launcher)?));
    }

    // 2. Standard absolute bin dirs (never raw $PATH).
    candidates.push("/opt/homebrew/bin/grove".to_string());
    candidates.push("/usr/local/bin/grove".to_string());
    candidates.push("\"$HOME/.local/bin/grove\"".to_string());
    candidates.push("\"$HOME/.cargo/bin/grove\"".to_string());

    // 3. Recorded absolute `current_exe()` from `grove init`.
    if let Ok(exe) = std::env::current_exe() {
        let canon_exe = fs::canonicalize(&exe).unwrap_or(exe);
        if let Ok(s) = path_to_utf8(&canon_exe) {
            let quoted = posix_single_quote(s);
            if !candidates.contains(&quoted) {
                candidates.push(quoted);
            }
        }
    }

    Ok(candidates)
}

fn build_session_start_entry(home: &GroveHome) -> Result<Value, GroveError> {
    let candidates = build_launcher_probe_list(home)?;
    let cmd = format!(
        "for g in {}; do if [ -f \"$g\" ] && [ -x \"$g\" ] && \"$g\" --grove-v2 --version >/dev/null 2>&1; then exec \"$g\" --grove-v2 hydrate --quiet --session-start; fi; done; exit 0",
        candidates.join(" ")
    );
    Ok(json!({
        "matcher": SESSION_START_MATCHER,
        "hooks": [
            {
                "type": "command",
                "command": cmd,
                "timeout": SESSION_START_TIMEOUT
            }
        ]
    }))
}

fn build_post_checkout_wrapper(home: &GroveHome) -> Result<String, GroveError> {
    let candidates = build_launcher_probe_list(home)?;
    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    out.push_str(GROVE_HOOK_SENTINEL);
    out.push('\n');
    out.push_str("# Installed by Grove v2. Keep the sentinel line above so `grove uninstall` can safely restore post-checkout.grove-orig.\n");
    out.push_str("for _grove_bin in");
    for c in &candidates {
        out.push_str(" \\\n  ");
        out.push_str(c);
    }
    out.push_str("; do\n");
    out.push_str("  if [ -f \"$_grove_bin\" ] && [ -x \"$_grove_bin\" ]; then\n");
    out.push_str("    if \"$_grove_bin\" --grove-v2 --version >/dev/null 2>&1; then\n");
    out.push_str("      exec \"$_grove_bin\" --grove-v2 hydrate --quiet --git-post-checkout \"$1\" \"$2\" \"$3\"\n");
    out.push_str("    fi\n");
    out.push_str("  fi\n");
    out.push_str("done\n");
    out.push_str("_grove_orig=\"$(dirname \"$0\")/post-checkout.grove-orig\"\n");
    out.push_str("if [ -f \"$_grove_orig\" ] && [ -x \"$_grove_orig\" ]; then\n");
    out.push_str("  exec \"$_grove_orig\" \"$1\" \"$2\" \"$3\"\n");
    out.push_str("fi\n");
    out.push_str("exit 0\n");
    Ok(out)
}

fn is_grove_session_start_hook(hook: &Value) -> bool {
    hook.get("command")
        .and_then(Value::as_str)
        .is_some_and(|cmd| cmd.contains("--grove-v2") && cmd.contains("--session-start"))
}

fn is_grove_session_start_entry(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hooks| hooks.iter().any(is_grove_session_start_hook))
}

/// Resolves a symlink chain (even if the final target does not exist yet) without
/// clobbering the symlink itself on atomic replacement.
fn resolve_symlink_target(path: &Path) -> Result<PathBuf, GroveError> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&current)?;
                current = if link_target.is_absolute() {
                    link_target
                } else {
                    current
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(link_target)
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(current),
            Err(err) => return Err(err.into()),
        }
    }
    Err(GroveError::SafetyRefusal(format!(
        "symlink loop while resolving {}",
        path.display()
    )))
}

enum DirSnapshot {
    Missing,
    File(FileSnapshot, Vec<u8>),
    Symlink,
}

#[allow(clippy::unnecessary_cast)]
fn stat_mode_u32(st: &libc::stat) -> u32 {
    st.st_mode as u32
}

#[allow(clippy::unnecessary_cast)]
fn stat_dev_u64(st: &libc::stat) -> u64 {
    st.st_dev as u64
}

#[allow(clippy::unnecessary_cast)]
fn stat_ino_u64(st: &libc::stat) -> u64 {
    st.st_ino as u64
}

fn fstatat_nofollow_in_dir(
    dir_fd: &OwnedFd,
    leaf_cstr: &CStr,
) -> Result<Option<libc::stat>, GroveError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            leaf_cstr.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        return Ok(Some(st));
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(err.into())
    }
}

fn existing_file_mode_in_dir(dir_fd: &OwnedFd, file_name: &OsStr) -> Option<u32> {
    let leaf_cstr = os_str_to_cstring(file_name).ok()?;
    let st = fstatat_nofollow_in_dir(dir_fd, &leaf_cstr).ok()??;
    if (st.st_mode & libc::S_IFMT) == libc::S_IFREG {
        Some(stat_mode_u32(&st) & 0o777)
    } else {
        None
    }
}

fn read_file_snapshot_in_dir(
    dir_fd: &OwnedFd,
    file_name: &OsStr,
) -> Result<DirSnapshot, GroveError> {
    let leaf_cstr = os_str_to_cstring(file_name)?;
    let raw_fd = loop {
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                leaf_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(DirSnapshot::Missing);
        }
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Ok(DirSnapshot::Symlink);
        }
        return Err(err.into());
    };

    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut file = fs::File::from(owned);
    let meta = file.metadata()?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    let snap = FileSnapshot {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        content_sha256: sha256_hex(&raw),
    };
    Ok(DirSnapshot::File(snap, raw))
}

fn dir_fd_identity(dir_fd: &OwnedFd) -> Result<(u64, u64), GroveError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut st) };
    if rc < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok((stat_dev_u64(&st), stat_ino_u64(&st)))
}

fn path_dir_identity(dir: &Path) -> Result<Option<(u64, u64)>, GroveError> {
    let effective_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let dir_cstr = os_str_to_cstring(effective_dir.as_os_str())?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::stat(dir_cstr.as_ptr(), &mut st) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ENOTDIR) {
            return Ok(None);
        }
        return Err(err.into());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Ok(None);
    }
    Ok(Some((stat_dev_u64(&st), stat_ino_u64(&st))))
}

fn configured_path_resolves_to_dir(
    configured_settings_path: &Path,
    dir_fd: &OwnedFd,
    expected_file_name: &OsStr,
) -> Result<bool, GroveError> {
    let resolved = resolve_symlink_target(configured_settings_path)?;
    let (parent, file_name) = split_target_parent_and_name(&resolved)?;
    if file_name != expected_file_name {
        return Ok(false);
    }
    let expected_id = dir_fd_identity(dir_fd)?;
    let Some(current_id) = path_dir_identity(parent)? else {
        return Ok(false);
    };
    Ok(current_id == expected_id)
}

fn parse_json_object_or_empty(path: &Path, raw: Option<&[u8]>) -> Result<Value, GroveError> {
    let Some(bytes) = raw else {
        return Ok(Value::Object(Map::new()));
    };
    let text = std::str::from_utf8(bytes).map_err(|err| {
        GroveError::Operational(format!("invalid UTF-8 in {}: {err}", path.display()))
    })?;
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_str(text).map_err(|err| {
        GroveError::Operational(format!("invalid JSON in {}: {err}", path.display()))
    })
}

fn read_json_object_or_empty(path: &Path) -> Result<Value, GroveError> {
    match fs::read(path) {
        Ok(bytes) => parse_json_object_or_empty(path, Some(&bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Value::Object(Map::new())),
        Err(err) => Err(err.into()),
    }
}

fn os_str_to_cstring(s: &OsStr) -> Result<CString, GroveError> {
    CString::new(s.as_bytes())
        .map_err(|_| GroveError::SafetyRefusal("path contains embedded NUL byte".to_string()))
}

fn open_dir_fd(dir: &Path) -> Result<OwnedFd, GroveError> {
    let effective_dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let dir_cstr = os_str_to_cstring(effective_dir.as_os_str())?;
    loop {
        let fd = unsafe {
            libc::open(
                dir_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err.into());
    }
}

fn stage_temp_file_in_dir(
    dir_fd: &OwnedFd,
    leaf_name: &OsStr,
    bytes: &[u8],
    mode: u32,
) -> Result<CString, GroveError> {
    let pid = std::process::id();
    let mut last_err: Option<io::Error> = None;
    for _ in 0..32 {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{}.grove-tmp-{pid}-{seq}", leaf_name.to_string_lossy());
        let tmp_cstr = CString::new(tmp_name)
            .map_err(|_| GroveError::Operational("invalid temp filename".to_string()))?;
        let raw_fd = loop {
            let fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    tmp_cstr.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode as libc::c_uint,
                )
            };
            if fd >= 0 {
                break fd;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::AlreadyExists {
                last_err = Some(err);
                break -1;
            }
            return Err(err.into());
        };
        if raw_fd < 0 {
            continue;
        }

        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut file = fs::File::from(owned);
        let write_res = (|| -> io::Result<()> {
            file.write_all(bytes)?;
            let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err.into());
        }
        return Ok(tmp_cstr);
    }

    Err(GroveError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "failed to create temp file")
    })))
}

/// Atomically writes `bytes` to `target_path` anchored to a single parent directory fd
/// via `openat(O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC)` + `fchmod` + `fsync` + `renameat`
/// + `fsync(dir_fd)`.
fn write_file_atomic_direct(
    target_path: &Path,
    bytes: &[u8],
    mode: u32,
    enforce_private: bool,
) -> Result<(), GroveError> {
    let parent = target_path.parent().ok_or_else(|| {
        GroveError::Operational(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;
    let file_name = target_path.file_name().ok_or_else(|| {
        GroveError::Operational(format!(
            "target path has no file name: {}",
            target_path.display()
        ))
    })?;

    if !parent.as_os_str().is_empty() && !parent.exists() {
        if enforce_private {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        } else {
            fs::create_dir_all(parent)?;
        }
    }

    let dir_fd = open_dir_fd(parent)?;
    let leaf_cstr = os_str_to_cstring(file_name)?;
    let tmp_cstr = stage_temp_file_in_dir(&dir_fd, file_name, bytes, mode)?;

    let rename_rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            tmp_cstr.as_ptr(),
            dir_fd.as_raw_fd(),
            leaf_cstr.as_ptr(),
        )
    };
    if rename_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
        }
        return Err(err.into());
    }
    unsafe {
        libc::fsync(dir_fd.as_raw_fd());
    }
    Ok(())
}

fn is_grove_managed_hook(hook_path: &Path, meta: &fs::Metadata) -> bool {
    !meta.file_type().is_symlink()
        && meta.is_file()
        && fs::read_to_string(hook_path)
            .map(|body| body.contains(GROVE_HOOK_SENTINEL))
            .unwrap_or(false)
}

fn split_target_parent_and_name(target_path: &Path) -> Result<(&Path, &OsStr), GroveError> {
    let parent = target_path.parent().ok_or_else(|| {
        GroveError::Operational(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;
    let file_name = target_path.file_name().ok_or_else(|| {
        GroveError::Operational(format!(
            "target path has no file name: {}",
            target_path.display()
        ))
    })?;
    Ok((parent, file_name))
}

struct DirFlockGuard<'a> {
    dir_fd: &'a OwnedFd,
    locked: bool,
}

impl Drop for DirFlockGuard<'_> {
    fn drop(&mut self) {
        if self.locked {
            unsafe {
                libc::flock(self.dir_fd.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Acquires an exclusive cross-process advisory `flock` on `dir_fd` to serialize
/// concurrent Grove writers without creating lockfiles inside user directories.
fn acquire_dir_flock_exclusive(dir_fd: &OwnedFd) -> Result<DirFlockGuard<'_>, GroveError> {
    loop {
        let rc = unsafe { libc::flock(dir_fd.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(DirFlockGuard {
                dir_fd,
                locked: true,
            });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS) | Some(libc::ENOLCK)
        ) {
            return Ok(DirFlockGuard {
                dir_fd,
                locked: false,
            });
        }
        return Err(err.into());
    }
}

/// Moves `src` to `dst` within `dir_fd` without replacing an existing `dst`.
///
/// Returns `Ok(true)` if `src` was moved to `dst`, `Ok(false)` if `dst` already
/// existed (`EEXIST`), or `Err(...)` for any other OS error.
fn rename_noreplace_in_dir(dir_fd: &OwnedFd, src: &CStr, dst: &CStr) -> Result<bool, GroveError> {
    let raw_fd = dir_fd.as_raw_fd();

    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(
                raw_fd,
                src.as_ptr(),
                raw_fd,
                dst.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => Ok(false),
            Some(libc::ENOTSUP) | Some(libc::EINVAL) | Some(libc::ENOSYS) => {
                linkat_unlink_noreplace(raw_fd, src, dst)
            }
            _ => Err(err.into()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let rc = loop {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    raw_fd,
                    src.as_ptr(),
                    raw_fd,
                    dst.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break rc;
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => Ok(false),
            Some(libc::ENOSYS)
            | Some(libc::EINVAL)
            | Some(libc::EOPNOTSUPP)
            | Some(libc::EPERM) => linkat_unlink_noreplace(raw_fd, src, dst),
            _ => Err(err.into()),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        linkat_unlink_noreplace(raw_fd, src, dst)
    }
}

fn linkat_unlink_noreplace(dir_fd: RawFd, src: &CStr, dst: &CStr) -> Result<bool, GroveError> {
    let rc = unsafe { libc::linkat(dir_fd, src.as_ptr(), dir_fd, dst.as_ptr(), 0) };
    if rc == 0 {
        let unlink_rc = unsafe { libc::unlinkat(dir_fd, src.as_ptr(), 0) };
        if unlink_rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            Ok(false)
        } else {
            Err(err.into())
        }
    }
}

/// Atomically replaces `file_name` inside `dir_fd` after a best-effort snapshot check
/// relative to `dir_fd` and a directory-identity check against `configured_settings_path`.
///
/// Concurrent Grove writers are serialized by the caller's directory `flock`; the
/// pre-rename snapshot comparison additionally catches edits made by external writers
/// before the check, and the `(st_dev, st_ino)` directory check ensures that a moved or
/// replaced settings directory triggers a retry from path resolution instead of writing
/// into a stale directory descriptor. POSIX `renameat` still cannot make these checks
/// atomic against a non-participating external mutation landing immediately before `renameat`.
fn write_json_value_atomic_if_unchanged_in_dir(
    dir_fd: &OwnedFd,
    configured_settings_path: &Path,
    target_path: &Path,
    file_name: &OsStr,
    value: &Value,
    mode: u32,
    expected_snapshot: Option<&FileSnapshot>,
) -> Result<bool, GroveError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|err| {
        GroveError::Operational(format!(
            "failed to serialize {}: {err}",
            target_path.display()
        ))
    })?;
    bytes.push(b'\n');

    let leaf_cstr = os_str_to_cstring(file_name)?;
    let tmp_cstr = stage_temp_file_in_dir(dir_fd, file_name, &bytes, mode)?;

    // Best-effort check for external writers that do not take Grove's directory flock,
    // read strictly relative to `dir_fd` so a snapshot from another directory can never
    // authorize a rename into `dir_fd`.
    let current_snap = match read_file_snapshot_in_dir(dir_fd, file_name) {
        Ok(DirSnapshot::Missing) => None,
        Ok(DirSnapshot::File(s, _)) => Some(s),
        Ok(DirSnapshot::Symlink) => {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Ok(false);
        }
        Err(err) => {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err);
        }
    };
    if current_snap.as_ref() != expected_snapshot {
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
        }
        return Ok(false);
    }

    // Immediately before publishing via `renameat`, confirm the configured settings path
    // still resolves to the exact same `(st_dev, st_ino)` directory and leaf name as `dir_fd`.
    match configured_path_resolves_to_dir(configured_settings_path, dir_fd, file_name) {
        Ok(true) => {}
        Ok(false) => {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Ok(false);
        }
        Err(err) => {
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
            }
            return Err(err);
        }
    }

    let rename_rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            tmp_cstr.as_ptr(),
            dir_fd.as_raw_fd(),
            leaf_cstr.as_ptr(),
        )
    };
    if rename_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::unlinkat(dir_fd.as_raw_fd(), tmp_cstr.as_ptr(), 0);
        }
        return Err(err.into());
    }
    unsafe {
        libc::fsync(dir_fd.as_raw_fd());
    }
    Ok(true)
}

fn path_to_utf8(path: &Path) -> Result<&str, GroveError> {
    path.to_str()
        .ok_or_else(|| GroveError::SafetyRefusal(format!("non-UTF-8 path: {}", path.display())))
}

fn sanitize_context_piece(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

/// Belt-and-suspenders filter guaranteeing `SessionStart` `additionalContext`
/// NEVER emits `--trust` hints (§6.1, §6.4).
fn strip_trust_flag_hints(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    if !lower.contains("--trust") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for (idx, _) in lower.match_indices("--trust") {
        out.push_str(&s[last..idx]);
        out.push_str("[redacted]");
        last = idx + "--trust".len();
    }
    out.push_str(&s[last..]);
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let ellipsis = "...";
    if max_bytes <= ellipsis.len() {
        return String::new();
    }
    let limit = max_bytes - ellipsis.len();
    let mut end = limit;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + ellipsis.len());
    out.push_str(&s[..end]);
    out.push_str(ellipsis);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        acquire_dir_flock_exclusive, has_claude_session_start,
        install_claude_session_start_with_hooks, install_post_checkout_with_backup_hooks,
        open_dir_fd, read_file_snapshot_in_dir, remove_claude_session_start_with_hooks,
        write_json_value_atomic_if_unchanged_in_dir, DirSnapshot, GROVE_HOOK_SENTINEL,
    };
    use crate::config::GroveHome;
    use serde_json::json;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    fn list_temp_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".grove-tmp-"))
            .collect()
    }

    #[test]
    fn backup_move_does_not_replace_concurrently_created_grove_orig() {
        let temp = TempDir::new().unwrap();
        let hooks_dir = temp.path().join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook_path = hooks_dir.join("post-checkout");
        let orig_path = hooks_dir.join("post-checkout.grove-orig");

        let original_hook = "#!/bin/sh\necho original-user-hook\n";
        let concurrent_orig = "#!/bin/sh\necho concurrent-backup-hook\n";
        let wrapper = format!("#!/bin/sh\n{GROVE_HOOK_SENTINEL}\nexit 0\n");
        fs::write(&hook_path, original_hook).unwrap();

        let err = install_post_checkout_with_backup_hooks(
            &hooks_dir,
            &hook_path,
            &orig_path,
            &wrapper,
            || {
                fs::write(&orig_path, concurrent_orig).unwrap();
            },
            || {},
        )
        .expect_err("must refuse to overwrite concurrently created post-checkout.grove-orig");

        assert!(
            err.to_string().contains("post-checkout.grove-orig"),
            "unexpected error: {err}"
        );
        assert_eq!(fs::read_to_string(&hook_path).unwrap(), original_hook);
        assert_eq!(fs::read_to_string(&orig_path).unwrap(), concurrent_orig);
        assert!(
            list_temp_files(&hooks_dir).is_empty(),
            "staged temp wrapper must be cleaned up on conflict"
        );
    }

    #[test]
    fn wrapper_publish_does_not_replace_concurrently_installed_hook() {
        let temp = TempDir::new().unwrap();
        let hooks_dir = temp.path().join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();
        let hook_path = hooks_dir.join("post-checkout");
        let orig_path = hooks_dir.join("post-checkout.grove-orig");

        let original_hook = "#!/bin/sh\necho original-user-hook\n";
        let concurrent_hook = "#!/bin/sh\necho concurrent-manager-hook\n";
        let wrapper = format!("#!/bin/sh\n{GROVE_HOOK_SENTINEL}\nexit 0\n");
        fs::write(&hook_path, original_hook).unwrap();

        let err = install_post_checkout_with_backup_hooks(
            &hooks_dir,
            &hook_path,
            &orig_path,
            &wrapper,
            || {},
            || {
                fs::write(&hook_path, concurrent_hook).unwrap();
            },
        )
        .expect_err("must refuse to overwrite concurrently installed post-checkout");

        assert!(
            err.to_string().contains("post-checkout"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read_to_string(&hook_path).unwrap(),
            concurrent_hook,
            "concurrent post-checkout must be preserved"
        );
        assert_eq!(
            fs::read_to_string(&orig_path).unwrap(),
            original_hook,
            "saved post-checkout.grove-orig must be preserved"
        );
        assert!(
            list_temp_files(&hooks_dir).is_empty(),
            "staged temp wrapper must be cleaned up on conflict"
        );
    }

    #[test]
    fn settings_dir_flock_serializes_writers_without_stray_lockfiles() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("claude");
        fs::create_dir_all(&dir).unwrap();

        let fd1 = open_dir_fd(&dir).unwrap();
        let guard1 = acquire_dir_flock_exclusive(&fd1).unwrap();
        assert!(guard1.locked, "directory flock should succeed on local fs");

        // Non-blocking flock on a separate open file description must report EWOULDBLOCK.
        let fd2 = open_dir_fd(&dir).unwrap();
        let nonblock_rc = unsafe { libc::flock(fd2.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert!(
            nonblock_rc < 0,
            "second open fd must not acquire exclusive dir flock while first holds it"
        );
        drop(fd2);

        // Blocking acquire in another thread must wait until guard1 drops.
        let (tx, rx) = mpsc::channel();
        let dir_clone = dir.clone();
        let waiter = thread::spawn(move || {
            let fd = open_dir_fd(&dir_clone).unwrap();
            let _guard = acquire_dir_flock_exclusive(&fd).unwrap();
            tx.send(()).unwrap();
        });

        assert!(
            rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "second writer must block while first holds directory flock"
        );

        drop(guard1);
        drop(fd1);

        rx.recv_timeout(Duration::from_secs(2))
            .expect("second writer must acquire flock after first releases");
        waiter.join().unwrap();

        let entries: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert!(
            entries.is_empty(),
            "directory flock must not create any lockfiles"
        );
    }

    #[test]
    fn settings_snapshot_check_detects_external_edit_before_rename() {
        let temp = TempDir::new().unwrap();
        let settings_path = temp.path().join("settings.json");
        fs::write(&settings_path, "{\"theme\":\"light\"}\n").unwrap();

        let dir_fd = open_dir_fd(temp.path()).unwrap();
        let before_snap =
            match read_file_snapshot_in_dir(&dir_fd, OsStr::new("settings.json")).unwrap() {
                DirSnapshot::File(snap, _) => snap,
                _ => panic!("expected regular file snapshot"),
            };

        // Simulate an external editor saving settings.json before our commit check.
        let external_body = "{\"theme\":\"dark\",\"editor\":\"external\"}\n";
        fs::write(&settings_path, external_body).unwrap();

        let committed = write_json_value_atomic_if_unchanged_in_dir(
            &dir_fd,
            &settings_path,
            &settings_path,
            OsStr::new("settings.json"),
            &json!({"theme": "light", "hooks": {}}),
            0o644,
            Some(&before_snap),
        )
        .unwrap();

        assert!(
            !committed,
            "snapshot mismatch must abort rename and request retry"
        );
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), external_body);
        assert!(list_temp_files(temp.path()).is_empty());
    }

    #[test]
    fn settings_dir_replacement_aborts_stale_dir_fd_and_retries_from_path_resolution() {
        let temp = TempDir::new().unwrap();
        let claude_dir = temp.path().join("claude");
        let old_dir = temp.path().join("claude-old");
        fs::create_dir_all(&claude_dir).unwrap();

        let settings_path = claude_dir.join("settings.json");
        let old_body = "{\"dir\":\"old\",\"theme\":\"light\"}\n";
        let new_body = "{\"dir\":\"new\",\"theme\":\"dark\"}\n";
        fs::write(&settings_path, old_body).unwrap();

        // 1. Direct write_json_value_atomic_if_unchanged_in_dir check:
        //    Even though `dir_fd`'s own file still matches `before_snap`, replacing
        //    `claude_dir` must cause publication to abort and clean up its temp file.
        let stale_dir_fd = open_dir_fd(&claude_dir).unwrap();
        let before_snap =
            match read_file_snapshot_in_dir(&stale_dir_fd, OsStr::new("settings.json")).unwrap() {
                DirSnapshot::File(snap, _) => snap,
                _ => panic!("expected regular file snapshot in old dir"),
            };

        fs::rename(&claude_dir, &old_dir).unwrap();
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(&settings_path, new_body).unwrap();

        let committed = write_json_value_atomic_if_unchanged_in_dir(
            &stale_dir_fd,
            &settings_path,
            &settings_path,
            OsStr::new("settings.json"),
            &json!({"dir": "old", "theme": "light", "hooks": {}}),
            0o644,
            Some(&before_snap),
        )
        .unwrap();

        assert!(
            !committed,
            "directory replacement must abort rename into stale dir_fd and request retry"
        );
        assert_eq!(
            fs::read_to_string(old_dir.join("settings.json")).unwrap(),
            old_body,
            "old directory settings.json must remain untouched"
        );
        assert_eq!(
            fs::read_to_string(&settings_path).unwrap(),
            new_body,
            "new directory settings.json must remain untouched"
        );
        assert!(list_temp_files(&old_dir).is_empty());
        assert!(list_temp_files(&claude_dir).is_empty());
        drop(stale_dir_fd);

        // 2. End-to-end CAS retry when settings directory is replaced right before commit:
        let grove_home = GroveHome::ensure_initialized_at(temp.path().join("grove-home")).unwrap();
        let old_dir_2 = temp.path().join("claude-old-2");
        let new_body_2 = "{\"dir\":\"replaced-before-commit\",\"keep\":true}\n";
        let mut swapped_before_commit = false;

        install_claude_session_start_with_hooks(
            &settings_path,
            &grove_home,
            || {},
            || {
                if !swapped_before_commit {
                    swapped_before_commit = true;
                    fs::rename(&claude_dir, &old_dir_2).unwrap();
                    fs::create_dir_all(&claude_dir).unwrap();
                    fs::write(&settings_path, new_body_2).unwrap();
                }
            },
        )
        .expect("install must retry from path resolution and succeed in new dir");

        assert!(swapped_before_commit);
        assert_eq!(
            fs::read_to_string(old_dir_2.join("settings.json")).unwrap(),
            new_body,
            "replaced old directory must never receive hook write"
        );
        assert!(list_temp_files(&old_dir_2).is_empty());

        let installed_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(installed_val["dir"], "replaced-before-commit");
        assert_eq!(installed_val["keep"], true);
        assert!(has_claude_session_start(&settings_path));

        // 3. End-to-end CAS retry when settings directory is replaced while waiting for lock
        //    (after open_dir_fd, before flock):
        let old_dir_3 = temp.path().join("claude-old-3");
        let new_body_3 = "{\"dir\":\"replaced-before-lock\",\"preserve\":42}\n";
        let mut swapped_before_lock = false;

        install_claude_session_start_with_hooks(
            &settings_path,
            &grove_home,
            || {
                if !swapped_before_lock {
                    swapped_before_lock = true;
                    fs::rename(&claude_dir, &old_dir_3).unwrap();
                    fs::create_dir_all(&claude_dir).unwrap();
                    fs::write(&settings_path, new_body_3).unwrap();
                }
            },
            || {},
        )
        .expect("install must detect directory replacement after lock acquisition and retry");

        assert!(swapped_before_lock);
        assert!(list_temp_files(&old_dir_3).is_empty());
        let old_3_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(old_dir_3.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(old_3_val["dir"], "replaced-before-commit");

        let new_3_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(new_3_val["dir"], "replaced-before-lock");
        assert_eq!(new_3_val["preserve"], 42);
        assert!(has_claude_session_start(&settings_path));

        // 4. End-to-end CAS retry on remove_claude_session_start when directory is replaced:
        let old_dir_4 = temp.path().join("claude-old-4");
        let before_remove_snapshot = fs::read_to_string(&settings_path).unwrap();
        let mut swapped_on_remove = false;

        let removed = remove_claude_session_start_with_hooks(
            &settings_path,
            || {},
            || {
                if !swapped_on_remove {
                    swapped_on_remove = true;
                    fs::rename(&claude_dir, &old_dir_4).unwrap();
                    fs::create_dir_all(&claude_dir).unwrap();
                    fs::write(&settings_path, &before_remove_snapshot).unwrap();
                }
            },
        )
        .expect("remove must retry from path resolution and succeed in new dir");

        assert!(swapped_on_remove);
        assert!(removed);
        assert!(
            has_claude_session_start(&old_dir_4.join("settings.json")),
            "old directory settings.json must not have its hook removed"
        );
        assert!(
            !has_claude_session_start(&settings_path),
            "new directory settings.json must have its hook removed"
        );
        assert!(list_temp_files(&old_dir_4).is_empty());
        assert!(list_temp_files(&claude_dir).is_empty());
    }
}
