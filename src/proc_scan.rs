use crate::exit::GroveError;
use crate::hydrate::{is_process_instance_active, query_process_start_id};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// A same-UID live process holding a `cwd`, open file descriptor, or executable under a target directory (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveProcessHit {
    pub pid: u32,
    pub reason: String,
    pub path: PathBuf,
}

/// Outcome of scanning same-UID processes for open references inside a target worktree (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcScanResult {
    Clear,
    Busy(Vec<ActiveProcessHit>),
    SameUidPermissionDenied(String),
}

/// Returns the platform-native start-time identity for the current process (§5.2),
/// matching [`crate::hydrate::query_process_start_id`].
pub fn current_process_start_id() -> Result<String, GroveError> {
    let pid = std::process::id();
    query_process_start_id(pid).ok_or_else(|| {
        GroveError::Operational(format!(
            "failed to query platform-native start identifier for current process {pid}"
        ))
    })
}

/// Returns `true` if `pid` is still active and its OS-native start-time identity matches
/// `expected_start_id` (§5.2), sharing the exact format and zombie checks in `src/hydrate.rs`.
pub fn is_pid_start_alive(pid: u32, expected_start_id: &str) -> bool {
    if pid == 0 || expected_start_id.is_empty() {
        return false;
    }
    is_process_instance_active(pid, expected_start_id)
}

/// Scans live processes owned by the current effective UID (`euid`) for any `cwd`, open vnode FD,
/// or executable path under canonicalized `target_dir` (§6.6).
///
/// Ignores `self` PID, other-UID processes (including root daemons), `ENOENT`/`ESRCH` exit races,
/// `git fsmonitor--daemon`, and live same-UID processes whose `EPERM`/`EACCES` the kernel's ptrace
/// rules explain and grove can verify (extra capabilities or non-dumpable, for example WSL2's
/// `systemd --user` and `(sd-pam)`). On Linux, a denial that is not explained is read again once
/// after a short pause, since a process in the middle of `exec` or exit is briefly unreadable.
/// Fails safe with [`ProcScanResult::SameUidPermissionDenied`] when inspecting any other same-UID
/// process still returns `EPERM`/`EACCES`.
pub fn scan_open_processes_under(target_dir: &Path) -> ProcScanResult {
    let canonical_target = match canonicalize_target_dir(target_dir) {
        Ok(path) => path,
        Err(err) if is_permission_denied(&err) => {
            return ProcScanResult::SameUidPermissionDenied(format!(
                "permission denied inspecting target directory {}: {err}",
                target_dir.display()
            ));
        }
        Err(err) => {
            return ProcScanResult::SameUidPermissionDenied(format!(
                "failed to resolve target directory {}: {err}",
                target_dir.display()
            ));
        }
    };

    scan_open_processes_under_canonical(&canonical_target)
}

fn is_permission_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

#[cfg(any(target_os = "linux", test))]
fn is_not_found_or_esrch(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH)
}

fn canonicalize_target_dir(target_dir: &Path) -> Result<PathBuf, io::Error> {
    let abs = if target_dir.is_absolute() {
        target_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(target_dir)
    };

    match fs::canonicalize(&abs) {
        Ok(canonical) => Ok(canonical),
        Err(err) if is_permission_denied(&err) => Err(err),
        Err(_) => {
            // If a leaf directory does not exist yet (e.g., deleted or non-existent target),
            // canonicalize the deepest existing ancestor so symlinks like `/var` -> `/private/var`
            // still align with kernel paths returned by `libproc` and `/proc`.
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            let mut cursor = abs.as_path();
            while let Some(parent) = cursor.parent() {
                if let Some(name) = cursor.file_name() {
                    tail.push(name.to_os_string());
                }
                cursor = parent;
                match fs::canonicalize(cursor) {
                    Ok(mut base) => {
                        for component in tail.into_iter().rev() {
                            base.push(component);
                        }
                        return Ok(lexical_normalize(&base));
                    }
                    Err(err) if is_permission_denied(&err) => return Err(err),
                    Err(_) => continue,
                }
            }
            Ok(lexical_normalize(&abs))
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn strip_linux_deleted_suffix(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    if let Some(stripped) = bytes.strip_suffix(b" (deleted)") {
        if !stripped.is_empty() {
            return PathBuf::from(OsStr::from_bytes(stripped));
        }
    }
    path.to_path_buf()
}

fn path_matches_target(candidate: &Path, canonical_target: &Path, strip_deleted: bool) -> bool {
    if candidate.starts_with(canonical_target) {
        return true;
    }
    #[cfg(any(target_os = "linux", test))]
    if strip_deleted {
        return strip_linux_deleted_suffix(candidate).starts_with(canonical_target);
    }
    #[cfg(not(any(target_os = "linux", test)))]
    let _ = strip_deleted;
    false
}

fn path_basename_bytes(path: &Path) -> Option<&[u8]> {
    path.file_name().map(OsStr::as_bytes)
}

fn is_git_fsmonitor_daemon_cmdline(exe: Option<&Path>, argv: &[&[u8]]) -> bool {
    let exe_base = exe.and_then(path_basename_bytes);
    if exe_base == Some(b"git-fsmonitor--daemon") {
        return true;
    }
    let argv0_base = argv
        .first()
        .copied()
        .and_then(|a| Path::new(OsStr::from_bytes(a)).file_name())
        .map(OsStr::as_bytes);
    if argv0_base == Some(b"git-fsmonitor--daemon") {
        return true;
    }
    if exe_base != Some(b"git") && argv0_base != Some(b"git") {
        return false;
    }

    let mut i = 1usize;
    while i < argv.len() {
        let arg = argv[i];
        if arg == b"--" {
            return argv.get(i + 1).copied() == Some(b"fsmonitor--daemon");
        }
        if matches!(
            arg,
            b"-C"
                | b"-c"
                | b"--git-dir"
                | b"--work-tree"
                | b"--namespace"
                | b"--super-prefix"
                | b"--config-env"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with(b"-") {
            i += 1;
            continue;
        }
        return arg == b"fsmonitor--daemon";
    }
    false
}

#[derive(Default)]
struct ScanCollector {
    hits: Vec<ActiveProcessHit>,
    seen: HashSet<(u32, String, PathBuf)>,
    /// First EPERM/EACCES denial on a same-UID process. The Linux wrapper may forgive it when the
    /// kernel provably caused it.
    permission_denied: Option<String>,
    /// First other read failure (EMFILE, ENOMEM, ...). Never forgiven, so the scan fails closed.
    failure: Option<String>,
}

impl ScanCollector {
    fn record_hit(&mut self, pid: u32, reason: &str, path: PathBuf) {
        let key = (pid, reason.to_string(), path.clone());
        if self.seen.insert(key) {
            self.hits.push(ActiveProcessHit {
                pid,
                reason: reason.to_string(),
                path,
            });
        }
    }

    fn record_permission_denied(&mut self, msg: String) {
        if self.permission_denied.is_none() {
            self.permission_denied = Some(msg);
        }
    }

    // Only the Linux scanner (and tests) report read failures, so macOS builds would flag it as dead code.
    #[cfg(any(target_os = "linux", test))]
    fn record_failure(&mut self, msg: String) {
        if self.failure.is_none() {
            self.failure = Some(msg);
        }
    }

    fn finish(mut self) -> ProcScanResult {
        if !self.hits.is_empty() {
            self.hits
                .sort_by(|a, b| (a.pid, &a.reason, &a.path).cmp(&(b.pid, &b.reason, &b.path)));
            ProcScanResult::Busy(self.hits)
        } else if let Some(msg) = self.failure.or(self.permission_denied) {
            ProcScanResult::SameUidPermissionDenied(msg)
        } else {
            ProcScanResult::Clear
        }
    }
}

// ---------------------------------------------------------------------------
// macOS (`libproc` + `KERN_PROCARGS2`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
const PROC_UID_ONLY: u32 = 4;

#[cfg(target_os = "macos")]
const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;

#[cfg(target_os = "macos")]
const MAX_MACOS_PROCARGS2_BYTES: usize = 2 * 1024 * 1024;

#[cfg(target_os = "macos")]
#[repr(C)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct VnodeFdInfoWithPath {
    pfi: ProcFileInfo,
    pvip: libc::vnode_info_path,
}

#[cfg(target_os = "macos")]
fn clear_errno() {
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(target_os = "macos")]
fn vip_path_to_pathbuf(vip_path: &[[libc::c_char; 32]; 32]) -> Option<PathBuf> {
    let flat: &[u8; 1024] =
        unsafe { &*(vip_path as *const [[libc::c_char; 32]; 32] as *const [u8; 1024]) };
    let end = flat.iter().position(|&b| b == 0).unwrap_or(flat.len());
    if end == 0 {
        None
    } else {
        Some(PathBuf::from(OsStr::from_bytes(&flat[..end])))
    }
}

#[cfg(target_os = "macos")]
fn c_bytes_until_nul(chars: &[libc::c_char]) -> &[u8] {
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(chars.as_ptr().cast::<u8>(), chars.len()) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_procargs2_argv(buf: &[u8]) -> Option<(PathBuf, Vec<&[u8]>)> {
    let int_size = std::mem::size_of::<libc::c_int>();
    if buf.len() < int_size {
        return None;
    }
    let mut argc_bytes = [0u8; std::mem::size_of::<libc::c_int>()];
    argc_bytes.copy_from_slice(&buf[..int_size]);
    let argc = libc::c_int::from_ne_bytes(argc_bytes);
    if argc < 0 {
        return None;
    }
    let mut pos = int_size;
    let exec_end = buf[pos..].iter().position(|&b| b == 0)?;
    let exec_path = PathBuf::from(OsStr::from_bytes(&buf[pos..pos + exec_end]));
    pos += exec_end + 1;
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let mut argv = Vec::with_capacity((argc as usize).min(64));
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let arg_end = buf[pos..].iter().position(|&b| b == 0)?;
        argv.push(&buf[pos..pos + arg_end]);
        pos += arg_end + 1;
    }
    Some((exec_path, argv))
}

#[cfg(target_os = "macos")]
fn list_same_uid_pids_macos(euid: libc::uid_t) -> Result<Vec<libc::pid_t>, String> {
    clear_errno();
    let approx_bytes = unsafe { libc::proc_listpids(PROC_UID_ONLY, euid, std::ptr::null_mut(), 0) };
    let approx_err = io::Error::last_os_error();
    if approx_bytes < 0
        || (approx_bytes == 0 && approx_err.raw_os_error().is_some_and(|code| code != 0))
    {
        if is_permission_denied(&approx_err) {
            return Err(format!(
                "permission denied listing same-UID processes via proc_listpids: {approx_err}"
            ));
        }
        return Err(format!(
            "failed to list same-UID processes via proc_listpids: {approx_err}"
        ));
    }

    let pid_size = std::mem::size_of::<libc::pid_t>();
    let mut cap = ((approx_bytes.max(0) as usize) / pid_size)
        .saturating_add(64)
        .clamp(128, 1_048_576);

    for _attempt in 0..6 {
        let mut pids = vec![0 as libc::pid_t; cap];
        let buf_bytes =
            libc::c_int::try_from(pids.len().saturating_mul(pid_size)).unwrap_or(libc::c_int::MAX);
        clear_errno();
        let bytes = unsafe {
            libc::proc_listpids(
                PROC_UID_ONLY,
                euid,
                pids.as_mut_ptr().cast::<libc::c_void>(),
                buf_bytes,
            )
        };
        let err = io::Error::last_os_error();
        if bytes < 0 || (bytes == 0 && err.raw_os_error().is_some_and(|code| code != 0)) {
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(Vec::new());
            }
            if is_permission_denied(&err) {
                return Err(format!(
                    "permission denied listing same-UID processes via proc_listpids: {err}"
                ));
            }
            return Err(format!(
                "failed to list same-UID processes via proc_listpids: {err}"
            ));
        }
        let count = (bytes as usize) / pid_size;
        if count < pids.len() || cap >= 1_048_576 {
            pids.truncate(count);
            pids.retain(|&p| p > 0);
            pids.sort_unstable();
            pids.dedup();
            return Ok(pids);
        }
        cap = cap.saturating_mul(2).min(1_048_576);
    }

    Err("proc_listpids exceeded maximum buffer growth attempts".to_string())
}

#[cfg(target_os = "macos")]
fn query_macos_procargs2_raw(pid_int: libc::c_int) -> Result<Option<Vec<u8>>, io::Error> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_int];
    for _attempt in 0..3 {
        let mut size: libc::size_t = 0;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH | libc::ENOENT | libc::EINVAL) => Ok(None),
                Some(libc::EPERM | libc::EACCES) => Err(err),
                _ => Ok(None),
            };
        }
        if size == 0 || size > MAX_MACOS_PROCARGS2_BYTES {
            return Ok(None);
        }
        let mut buf = vec![0u8; size];
        let mut actual_size = size;
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut actual_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual_size);
            return Ok(Some(buf));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOMEM) {
            continue;
        }
        return match err.raw_os_error() {
            Some(libc::ESRCH | libc::ENOENT | libc::EINVAL) => Ok(None),
            Some(libc::EPERM | libc::EACCES) => Err(err),
            _ => Ok(None),
        };
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn list_process_fds_macos(
    pid_int: libc::c_int,
) -> Result<Option<Vec<libc::proc_fdinfo>>, io::Error> {
    clear_errno();
    let approx_bytes =
        unsafe { libc::proc_pidinfo(pid_int, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    let approx_err = io::Error::last_os_error();
    if approx_bytes < 0
        || (approx_bytes == 0 && approx_err.raw_os_error().is_some_and(|code| code != 0))
    {
        return match approx_err.raw_os_error() {
            Some(libc::ESRCH | libc::ENOENT) => Ok(None),
            Some(libc::EPERM | libc::EACCES) => Err(approx_err),
            _ => Ok(None),
        };
    }
    if approx_bytes == 0 {
        return Ok(Some(Vec::new()));
    }

    let fd_size = std::mem::size_of::<libc::proc_fdinfo>();
    let mut cap = ((approx_bytes as usize) / fd_size)
        .saturating_add(16)
        .clamp(32, 262_144);

    for _attempt in 0..5 {
        let mut fds = vec![
            libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            cap
        ];
        let buf_bytes =
            libc::c_int::try_from(fds.len().saturating_mul(fd_size)).unwrap_or(libc::c_int::MAX);
        clear_errno();
        let actual_bytes = unsafe {
            libc::proc_pidinfo(
                pid_int,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<libc::c_void>(),
                buf_bytes,
            )
        };
        let err = io::Error::last_os_error();
        if actual_bytes < 0
            || (actual_bytes == 0 && err.raw_os_error().is_some_and(|code| code != 0))
        {
            return match err.raw_os_error() {
                Some(libc::ESRCH | libc::ENOENT) => Ok(None),
                Some(libc::EPERM | libc::EACCES) => Err(err),
                _ => Ok(None),
            };
        }
        let count = (actual_bytes as usize) / fd_size;
        if count < fds.len() || cap >= 262_144 {
            fds.truncate(count);
            return Ok(Some(fds));
        }
        cap = cap.saturating_mul(2).min(262_144);
    }

    Ok(None)
}

#[cfg(target_os = "macos")]
fn is_macos_git_fsmonitor_daemon(
    pid_int: libc::c_int,
    bsd: &libc::proc_bsdinfo,
    exe: Option<&Path>,
) -> Result<bool, io::Error> {
    let exe_base = exe.and_then(path_basename_bytes);
    if exe_base == Some(b"git-fsmonitor--daemon") {
        return Ok(true);
    }
    let name_bytes = c_bytes_until_nul(&bsd.pbi_name);
    let comm_bytes = c_bytes_until_nul(&bsd.pbi_comm);
    let maybe_git = exe_base == Some(b"git")
        || name_bytes == b"git"
        || comm_bytes == b"git"
        || name_bytes.starts_with(b"git-fsmonitor--")
        || comm_bytes.starts_with(b"git-fsmonitor--");
    if !maybe_git {
        return Ok(false);
    }

    let Some(raw) = query_macos_procargs2_raw(pid_int)? else {
        return Ok(false);
    };
    let Some((arg_exec, argv)) = parse_macos_procargs2_argv(&raw) else {
        return Ok(false);
    };
    let effective_exe = exe.or(Some(arg_exec.as_path()));
    Ok(is_git_fsmonitor_daemon_cmdline(effective_exe, &argv))
}

#[cfg(target_os = "macos")]
fn query_macos_exe_path(pid_int: libc::c_int) -> Result<Option<PathBuf>, io::Error> {
    let mut exe_buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    clear_errno();
    let exe_rc = unsafe {
        libc::proc_pidpath(
            pid_int,
            exe_buf.as_mut_ptr().cast::<libc::c_void>(),
            exe_buf.len() as u32,
        )
    };
    if exe_rc > 0 {
        let len = (exe_rc as usize).min(exe_buf.len());
        let nul = exe_buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
        return Ok(Some(PathBuf::from(OsStr::from_bytes(&exe_buf[..nul]))));
    }
    let err = io::Error::last_os_error();
    if is_permission_denied(&err) || err.raw_os_error() == Some(libc::ESRCH) {
        return Err(err);
    }
    // ENOENT occurs legitimately if a running binary was unlinked/updated on disk.
    Ok(None)
}

#[cfg(target_os = "macos")]
fn confirm_same_uid_alive_macos(pid_int: libc::c_int, euid: libc::uid_t) -> bool {
    let in_uid_list = list_same_uid_pids_macos(euid)
        .map(|fresh| fresh.binary_search(&pid_int).is_ok())
        .unwrap_or(true);
    if !in_uid_list {
        return false;
    }

    // Re-check PROC_PIDTBSDINFO so a process that exited/turned zombie or changed UID in the
    // microsecond after PROC_UID_ONLY is ignored, while genuine same-UID denial still fails safe.
    let bsd_expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    clear_errno();
    let bsd_ret = unsafe {
        libc::proc_pidinfo(
            pid_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut bsd as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            bsd_expected,
        )
    };
    if bsd_ret == bsd_expected {
        bsd.pbi_uid == euid && bsd.pbi_status != libc::SZOMB
    } else {
        let err = io::Error::last_os_error();
        is_permission_denied(&err)
    }
}

#[cfg(target_os = "macos")]
fn record_macos_perm_if_same_uid(
    pid_int: libc::c_int,
    euid: libc::uid_t,
    what: &str,
    err: &io::Error,
    collector: &mut ScanCollector,
) {
    if confirm_same_uid_alive_macos(pid_int, euid) {
        let pid = pid_int as u32;
        collector.record_permission_denied(format!(
            "permission denied reading {what} for same-UID pid {pid}: {err}"
        ));
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos_pid(
    pid_int: libc::c_int,
    euid: libc::uid_t,
    canonical_target: &Path,
    collector: &mut ScanCollector,
) {
    let pid = pid_int as u32;
    let bsd_expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    clear_errno();
    let bsd_ret = unsafe {
        libc::proc_pidinfo(
            pid_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut bsd as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            bsd_expected,
        )
    };
    if bsd_ret != bsd_expected {
        let err = io::Error::last_os_error();
        if is_permission_denied(&err) {
            record_macos_perm_if_same_uid(pid_int, euid, "PROC_PIDTBSDINFO", &err, collector);
        }
        return;
    }

    if bsd.pbi_uid != euid || bsd.pbi_status == libc::SZOMB {
        return;
    }

    let exe = match query_macos_exe_path(pid_int) {
        Ok(exe) => exe,
        Err(err) => {
            if is_permission_denied(&err) {
                record_macos_perm_if_same_uid(pid_int, euid, "proc_pidpath", &err, collector);
            }
            return;
        }
    };

    match is_macos_git_fsmonitor_daemon(pid_int, &bsd, exe.as_deref()) {
        Ok(true) => return,
        Ok(false) => {}
        Err(err) => {
            if is_permission_denied(&err) {
                record_macos_perm_if_same_uid(pid_int, euid, "KERN_PROCARGS2", &err, collector);
            }
            return;
        }
    }

    if let Some(ref exe_path) = exe {
        if path_matches_target(exe_path, canonical_target, false) {
            collector.record_hit(pid, "exe", exe_path.clone());
        }
    }

    let vpi_expected = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
    let mut vpi: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    clear_errno();
    let vpi_ret = unsafe {
        libc::proc_pidinfo(
            pid_int,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut vpi as *mut libc::proc_vnodepathinfo).cast::<libc::c_void>(),
            vpi_expected,
        )
    };
    if vpi_ret == vpi_expected {
        if let Some(cwd_path) = vip_path_to_pathbuf(&vpi.pvi_cdir.vip_path) {
            if path_matches_target(&cwd_path, canonical_target, false) {
                collector.record_hit(pid, "cwd", cwd_path);
            }
        }
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return;
        }
        if is_permission_denied(&err) {
            record_macos_perm_if_same_uid(pid_int, euid, "PROC_PIDVNODEPATHINFO", &err, collector);
            return;
        }
    }

    let fds = match list_process_fds_macos(pid_int) {
        Ok(Some(fds)) => fds,
        Ok(None) => return,
        Err(err) => {
            if is_permission_denied(&err) {
                record_macos_perm_if_same_uid(pid_int, euid, "PROC_PIDLISTFDS", &err, collector);
            }
            return;
        }
    };

    let fdv_expected = std::mem::size_of::<VnodeFdInfoWithPath>() as libc::c_int;
    for fd_info in fds {
        if fd_info.proc_fdtype != libc::PROX_FDTYPE_VNODE as u32 {
            continue;
        }
        let mut fdv: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
        clear_errno();
        let frc = unsafe {
            libc::proc_pidfdinfo(
                pid_int,
                fd_info.proc_fd,
                PROC_PIDFDVNODEPATHINFO,
                (&mut fdv as *mut VnodeFdInfoWithPath).cast::<libc::c_void>(),
                fdv_expected,
            )
        };
        if frc == fdv_expected {
            if let Some(fd_path) = vip_path_to_pathbuf(&fdv.pvip.vip_path) {
                if path_matches_target(&fd_path, canonical_target, false) {
                    collector.record_hit(pid, "fd", fd_path);
                }
            }
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            // On macOS, SIP DataVault and TCC-protected vnodes held by same-UID Apple
            // agents (e.g., lsd, routined, ScreenTimeAgent, UserEventAgent) return EPERM
            // from proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO) unless the caller has private
            // com.apple.rootless.datavault.metadata entitlements. Process-level sandbox
            // denials already fail PROC_PIDLISTFDS / PROC_PIDVNODEPATHINFO above, and
            // target_dir access is already verified by canonicalize_target_dir.
            let _ = err;
        }
    }
}

#[cfg(target_os = "macos")]
fn scan_open_processes_under_canonical(canonical_target: &Path) -> ProcScanResult {
    let euid = unsafe { libc::geteuid() };
    let Ok(self_pid) = libc::pid_t::try_from(std::process::id()) else {
        return ProcScanResult::SameUidPermissionDenied(
            "current PID exceeds libc::pid_t range".to_string(),
        );
    };

    let pids = match list_same_uid_pids_macos(euid) {
        Ok(pids) => pids,
        Err(msg) => return ProcScanResult::SameUidPermissionDenied(msg),
    };

    let mut collector = ScanCollector::default();
    for pid_int in pids {
        if pid_int <= 0 || pid_int == self_pid {
            continue;
        }
        inspect_macos_pid(pid_int, euid, canonical_target, &mut collector);
    }

    collector.finish()
}

// ---------------------------------------------------------------------------
// Linux (`/proc/<pid>`)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
const LINUX_PF_EXITING: u64 = 0x0000_0004;

#[cfg(any(target_os = "linux", test))]
const LINUX_EXITING_WAIT_ATTEMPTS: usize = 25;

#[cfg(any(target_os = "linux", test))]
const LINUX_EXITING_WAIT_STEP: std::time::Duration = std::time::Duration::from_millis(2);

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_info_bytes(stat: &[u8]) -> Option<(char, Option<u64>)> {
    // Linux `/proc/<pid>/stat` encloses `comm` in `(...)`, and `comm` can contain
    // spaces, parentheses, and arbitrary non-UTF-8 bytes. Find the LAST `')'` so
    // any embedded parens inside `comm` are skipped, then read:
    //   field 3 (index 0): state
    //   field 4..8 (indices 1..=5): ppid, pgrp, session, tty_nr, tpgid
    //   field 9 (index 6): flags (bitmask including PF_EXITING = 0x4)
    let close_paren = stat.iter().rposition(|&b| b == b')')?;
    let after_paren = &stat[close_paren + 1..];
    if !after_paren.first().is_some_and(u8::is_ascii_whitespace) {
        return None;
    }
    let mut fields = after_paren
        .split(u8::is_ascii_whitespace)
        .filter(|tok| !tok.is_empty());
    let state_tok = fields.next()?;
    if state_tok.len() != 1 || !state_tok[0].is_ascii_alphabetic() {
        return None;
    }
    let state = state_tok[0] as char;
    let flags = fields
        .nth(5)
        .and_then(|tok| std::str::from_utf8(tok).ok())
        .and_then(|s| s.parse::<u64>().ok());
    Some((state, flags))
}

#[cfg(test)]
fn parse_linux_proc_stat_state_bytes(stat: &[u8]) -> Option<char> {
    parse_linux_proc_stat_info_bytes(stat).map(|(state, _)| state)
}

#[cfg(test)]
fn parse_linux_proc_stat_state(stat: &str) -> Option<char> {
    parse_linux_proc_stat_state_bytes(stat.as_bytes())
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_zombie_or_dead_state(state: char) -> bool {
    matches!(state, 'Z' | 'X' | 'x')
}

#[cfg(any(target_os = "linux", test))]
enum LinuxStatRead {
    DeadOrZombie,
    Exiting,
    Live,
    NotFound,
    Error(io::Error),
}

#[cfg(any(target_os = "linux", test))]
fn read_linux_stat_state(stat_path: &Path) -> LinuxStatRead {
    match fs::read(stat_path) {
        Ok(bytes) => match parse_linux_proc_stat_info_bytes(&bytes) {
            Some((state, _)) if is_linux_zombie_or_dead_state(state) => LinuxStatRead::DeadOrZombie,
            Some((_, Some(flags))) if (flags & LINUX_PF_EXITING) != 0 => LinuxStatRead::Exiting,
            // Fail closed on unparseable stat contents by treating as live.
            Some(_) | None => LinuxStatRead::Live,
        },
        Err(err) if is_not_found_or_esrch(&err) => LinuxStatRead::NotFound,
        Err(err) => LinuxStatRead::Error(err),
    }
}

/// If a task is mid-`do_exit()` (`PF_EXITING` set, where `exit_mm()` has already
/// cleared `mm = NULL` so `/proc/<pid>/fd` is owned by root and returns `EACCES`,
/// while `exit_notify()` has not yet marked the state `'Z'`), wait briefly for
/// `exit_files()` + `exit_notify()` to complete so we only treat the task as dead
/// once the kernel confirms `DeadOrZombie` or `NotFound`.
#[cfg(test)]
type ExitingWaitHook = Box<dyn FnMut(&Path, usize)>;

#[cfg(test)]
std::thread_local! {
    static LINUX_EXITING_WAIT_HOOK: std::cell::RefCell<Option<ExitingWaitHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(any(target_os = "linux", test))]
fn wait_if_linux_stat_exiting(stat_path: &Path) -> LinuxStatRead {
    let mut state = read_linux_stat_state(stat_path);
    if !matches!(state, LinuxStatRead::Exiting) {
        return state;
    }
    for attempt in 0..LINUX_EXITING_WAIT_ATTEMPTS {
        #[cfg(test)]
        {
            let mut hook = LINUX_EXITING_WAIT_HOOK.with(|cell| cell.borrow_mut().take());
            if let Some(ref mut cb) = hook {
                cb(stat_path, attempt);
                LINUX_EXITING_WAIT_HOOK.with(|cell| {
                    let mut slot = cell.borrow_mut();
                    if slot.is_none() {
                        *slot = hook;
                    }
                });
            } else {
                std::thread::sleep(LINUX_EXITING_WAIT_STEP);
            }
        }
        #[cfg(not(test))]
        {
            let _ = attempt;
            std::thread::sleep(LINUX_EXITING_WAIT_STEP);
        }
        state = read_linux_stat_state(stat_path);
        if !matches!(state, LinuxStatRead::Exiting) {
            return state;
        }
    }
    state
}

#[cfg(any(target_os = "linux", test))]
fn linux_stat_diag_suffix(stat_path: &Path) -> String {
    match fs::read(stat_path) {
        Ok(bytes) => match parse_linux_proc_stat_info_bytes(&bytes) {
            Some((state, Some(flags))) => format!(" [stat state={state} flags=0x{flags:x}]"),
            Some((state, None)) => format!(" [stat state={state}]"),
            None => " [stat unparseable]".to_string(),
        },
        Err(err) => format!(" [stat err={err}]"),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_cmdline_args(cmdline: &[u8]) -> Vec<&[u8]> {
    let mut args: Vec<&[u8]> = cmdline.split(|&b| b == 0).collect();
    while matches!(args.last(), Some(last) if last.is_empty()) {
        args.pop();
    }
    args
}

/// Permitted and effective capability masks from a `/proc/<pid>/status` file.
#[cfg(any(target_os = "linux", test))]
struct LinuxCaps {
    permitted: u64,
    effective: u64,
}

#[cfg(any(target_os = "linux", test))]
const LINUX_CAP_SYS_PTRACE: u64 = 1 << 19;

#[cfg(any(target_os = "linux", test))]
fn read_linux_caps(status_path: &Path) -> Option<LinuxCaps> {
    let bytes = fs::read(status_path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
    };
    Some(LinuxCaps {
        permitted: field("CapPrm:")?,
        effective: field("CapEff:")?,
    })
}

/// True when the kernel's `ptrace_may_access` rules would deny a same-UID reader the links under
/// `/proc/<pid>` (`exe`, `cwd`, `fd`), for a reason grove can verify from `status`. Call it only
/// after a real denial, since a process can hold such capabilities and still be readable:
/// - the process holds permitted capabilities missing from the scanner's effective set (WSL2's
///   `systemd --user` has `CAP_WAKE_ALARM`), or
/// - the process is non-dumpable (it changed credentials, like `(sd-pam)`), which makes the kernel
///   give its `/proc/<pid>/*` files to root instead of the process owner.
///
/// A scanner holding `CAP_SYS_PTRACE` bypasses both rules, so it never skips. When the scanner's
/// capabilities or the process's `status` cannot be read, this returns false and the scan keeps
/// failing closed.
#[cfg(any(target_os = "linux", test))]
fn linux_kernel_hides_process(own: Option<&LinuxCaps>, proc_dir: &Path, euid: u32) -> bool {
    let Some(own) = own else { return false };
    if own.effective & LINUX_CAP_SYS_PTRACE != 0 {
        return false;
    }
    let status_path = proc_dir.join("status");
    let status_owner = fs::metadata(&status_path).ok().map(|meta| meta.uid());
    ptrace_read_denied_by_kernel_rules(own, read_linux_caps(&status_path), status_owner, euid)
}

#[cfg(any(target_os = "linux", test))]
fn ptrace_read_denied_by_kernel_rules(
    own: &LinuxCaps,
    target: Option<LinuxCaps>,
    status_owner: Option<u32>,
    euid: u32,
) -> bool {
    // Both explanations come from the same status file, so a status whose contents cannot be
    // read proves nothing, even when its owner looks wrong.
    let Some(target) = target else { return false };
    let non_dumpable = status_owner.is_some_and(|uid| uid != euid);
    // /proc link reads use PTRACE_MODE_READ_FSCREDS, so the kernel compares the target's permitted
    // set with the scanner's effective set.
    let holds_caps_we_lack = target.permitted & !own.effective != 0;
    non_dumpable || holds_caps_we_lack
}

#[cfg(any(target_os = "linux", test))]
fn confirm_same_uid_linux(proc_dir: &Path, euid: u32) -> bool {
    match fs::metadata(proc_dir) {
        Ok(meta) => meta.uid() == euid,
        Err(_) => false,
    }
}

#[cfg(any(target_os = "linux", test))]
fn record_linux_perm_if_same_uid(
    proc_dir: &Path,
    pid: u32,
    euid: u32,
    what: &str,
    err: &io::Error,
    collector: &mut ScanCollector,
) {
    if confirm_same_uid_linux(proc_dir, euid) {
        collector.record_permission_denied(format!(
            "permission denied reading /proc/{pid}/{what} for same-UID process: {err}"
        ));
    }
}

#[cfg(any(target_os = "linux", test))]
fn confirm_linux_task_live_same_uid(proc_dir: &Path, task_dir: &Path, euid: u32) -> bool {
    match wait_if_linux_stat_exiting(&task_dir.join("stat")) {
        LinuxStatRead::DeadOrZombie | LinuxStatRead::NotFound => false,
        LinuxStatRead::Live | LinuxStatRead::Exiting | LinuxStatRead::Error(_) => {
            confirm_same_uid_linux(task_dir, euid) || confirm_same_uid_linux(proc_dir, euid)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
enum LinuxFdCheckOutcome {
    Done,
    NotFound,
    PermissionDenied(io::Error),
    OtherError(io::Error),
}

#[cfg(any(target_os = "linux", test))]
fn scan_linux_fd_dir(
    fd_dir: &Path,
    pid: u32,
    canonical_target: &Path,
    collector: &mut ScanCollector,
) -> LinuxFdCheckOutcome {
    let fd_entries = match fs::read_dir(fd_dir) {
        Ok(rd) => rd,
        Err(err) if is_not_found_or_esrch(&err) => return LinuxFdCheckOutcome::NotFound,
        Err(err) if is_permission_denied(&err) => {
            return LinuxFdCheckOutcome::PermissionDenied(err);
        }
        Err(err) => return LinuxFdCheckOutcome::OtherError(err),
    };

    let mut first_other_err: Option<io::Error> = None;
    for fd_res in fd_entries {
        let fd_entry = match fd_res {
            Ok(e) => e,
            Err(err) if is_not_found_or_esrch(&err) => continue,
            Err(err) if is_permission_denied(&err) => {
                return LinuxFdCheckOutcome::PermissionDenied(err);
            }
            Err(err) => return LinuxFdCheckOutcome::OtherError(err),
        };

        match fs::read_link(fd_entry.path()) {
            Ok(fd_path) => {
                if path_matches_target(&fd_path, canonical_target, true) {
                    collector.record_hit(pid, "fd", fd_path);
                }
            }
            Err(err) if is_not_found_or_esrch(&err) => continue,
            Err(err) if is_permission_denied(&err) => {
                return LinuxFdCheckOutcome::PermissionDenied(err);
            }
            Err(err) => {
                if first_other_err.is_none() {
                    first_other_err = Some(err);
                }
            }
        }
    }

    match first_other_err {
        Some(err) => LinuxFdCheckOutcome::OtherError(err),
        None => LinuxFdCheckOutcome::Done,
    }
}

#[cfg(any(target_os = "linux", test))]
struct LinuxScanTarget<'a> {
    proc_dir: &'a Path,
    pid: u32,
    euid: u32,
    canonical_target: &'a Path,
}

#[cfg(any(target_os = "linux", test))]
enum LeaderFallbackReason<'a> {
    DeadOrNotFound,
    LeaderDone,
    PermissionDenied { what: &'a str, err: &'a io::Error },
}

#[cfg(any(target_os = "linux", test))]
fn record_missing_or_empty_tasks_fallback(
    target: &LinuxScanTarget<'_>,
    leader_confirmed_dead: bool,
    fallback_reason: &LeaderFallbackReason<'_>,
    collector: &mut ScanCollector,
) {
    if leader_confirmed_dead {
        return;
    }
    if let LeaderFallbackReason::PermissionDenied { what, err } = fallback_reason {
        if !matches!(
            wait_if_linux_stat_exiting(&target.proc_dir.join("stat")),
            LinuxStatRead::DeadOrZombie
        ) {
            record_linux_perm_if_same_uid(
                target.proc_dir,
                target.pid,
                target.euid,
                what,
                err,
                collector,
            );
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_linux_task_cmdline(
    target: &LinuxScanTarget<'_>,
    task_dir: &Path,
    tid: u32,
    leader_cmdline_checked: bool,
    collector: &mut ScanCollector,
) -> Option<Vec<u8>> {
    if leader_cmdline_checked {
        return None;
    }
    match fs::read(task_dir.join("cmdline")) {
        Ok(bytes) if !bytes.is_empty() => return Some(bytes),
        Ok(_) => {}
        Err(err) if is_not_found_or_esrch(&err) => {}
        Err(err) if is_permission_denied(&err) => {
            if confirm_linux_task_live_same_uid(target.proc_dir, task_dir, target.euid) {
                collector.record_permission_denied(format!(
                    "permission denied reading /proc/{}/task/{tid}/cmdline for same-UID process: {err}",
                    target.pid
                ));
            }
            return None;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{}/task/{tid}/cmdline for same-UID process: {err}",
                target.pid
            ));
            return None;
        }
    }

    match fs::read(target.proc_dir.join("cmdline")) {
        Ok(bytes) if !bytes.is_empty() => Some(bytes),
        Ok(_) => None,
        Err(err) if is_not_found_or_esrch(&err) => None,
        Err(err) if is_permission_denied(&err) => {
            if confirm_linux_task_live_same_uid(target.proc_dir, task_dir, target.euid) {
                collector.record_permission_denied(format!(
                    "permission denied reading /proc/{}/cmdline for same-UID process: {err}",
                    target.pid
                ));
            }
            None
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{}/cmdline for same-UID process: {err}",
                target.pid
            ));
            None
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn inspect_linux_live_task(
    target: &LinuxScanTarget<'_>,
    task_dir: &Path,
    tid: u32,
    leader_exe: Option<&Path>,
    leader_cmdline_checked: bool,
    collector: &mut ScanCollector,
) {
    let pid = target.pid;
    let euid = target.euid;
    match read_linux_stat_state(&task_dir.join("stat")) {
        LinuxStatRead::DeadOrZombie | LinuxStatRead::NotFound => return,
        LinuxStatRead::Live | LinuxStatRead::Exiting => {}
        LinuxStatRead::Error(err) => {
            if is_permission_denied(&err) {
                if confirm_same_uid_linux(task_dir, euid)
                    || confirm_same_uid_linux(target.proc_dir, euid)
                {
                    collector.record_permission_denied(format!(
                        "permission denied reading /proc/{pid}/task/{tid}/stat for same-UID process: {err}"
                    ));
                }
            } else {
                collector.record_failure(format!(
                    "failed to read /proc/{pid}/task/{tid}/stat for same-UID process: {err}"
                ));
            }
            return;
        }
    }

    let task_exe = match fs::read_link(task_dir.join("exe")) {
        Ok(path) => Some(path),
        Err(err) if is_not_found_or_esrch(&err) => leader_exe.map(Path::to_path_buf),
        Err(err) if is_permission_denied(&err) => {
            if confirm_linux_task_live_same_uid(target.proc_dir, task_dir, euid) {
                collector.record_permission_denied(format!(
                    "permission denied reading /proc/{pid}/task/{tid}/exe for same-UID process: {err}"
                ));
            }
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/task/{tid}/exe for same-UID process: {err}"
            ));
            None
        }
    };

    if let Some(cmdline_bytes) =
        read_linux_task_cmdline(target, task_dir, tid, leader_cmdline_checked, collector)
    {
        let args = parse_linux_cmdline_args(&cmdline_bytes);
        if is_git_fsmonitor_daemon_cmdline(task_exe.as_deref(), &args) {
            return;
        }
    }

    if let Some(ref exe_path) = task_exe {
        if path_matches_target(exe_path, target.canonical_target, true) {
            collector.record_hit(pid, "exe", exe_path.clone());
        }
    }

    match fs::read_link(task_dir.join("cwd")) {
        Ok(cwd_path) => {
            if path_matches_target(&cwd_path, target.canonical_target, true) {
                collector.record_hit(pid, "cwd", cwd_path);
            }
        }
        Err(err) if is_not_found_or_esrch(&err) => {}
        Err(err) if is_permission_denied(&err) => {
            if confirm_linux_task_live_same_uid(target.proc_dir, task_dir, euid) {
                collector.record_permission_denied(format!(
                    "permission denied reading /proc/{pid}/task/{tid}/cwd for same-UID process: {err}"
                ));
            }
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/task/{tid}/cwd for same-UID process: {err}"
            ));
        }
    }

    match scan_linux_fd_dir(
        &task_dir.join("fd"),
        pid,
        target.canonical_target,
        collector,
    ) {
        LinuxFdCheckOutcome::Done | LinuxFdCheckOutcome::NotFound => {}
        LinuxFdCheckOutcome::PermissionDenied(err) => {
            if confirm_linux_task_live_same_uid(target.proc_dir, task_dir, euid) {
                let diag = linux_stat_diag_suffix(&task_dir.join("stat"));
                collector.record_permission_denied(format!(
                    "permission denied reading /proc/{pid}/task/{tid}/fd for same-UID process: {err}{diag}"
                ));
            }
        }
        LinuxFdCheckOutcome::OtherError(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/task/{tid}/fd for same-UID process: {err}"
            ));
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
fn inspect_linux_tasks(
    target: &LinuxScanTarget<'_>,
    leader_confirmed_dead: bool,
    skip_leader_tid: bool,
    leader_exe: Option<&Path>,
    leader_cmdline_checked: bool,
    fallback_reason: LeaderFallbackReason<'_>,
    collector: &mut ScanCollector,
) {
    let pid = target.pid;
    let euid = target.euid;
    let task_entries = match fs::read_dir(target.proc_dir.join("task")) {
        Ok(rd) => rd,
        Err(err) if is_not_found_or_esrch(&err) => {
            record_missing_or_empty_tasks_fallback(
                target,
                leader_confirmed_dead,
                &fallback_reason,
                collector,
            );
            return;
        }
        Err(err) if is_permission_denied(&err) => {
            record_linux_perm_if_same_uid(target.proc_dir, pid, euid, "task", &err, collector);
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/task for same-UID process: {err}"
            ));
            return;
        }
    };

    let mut saw_task_entry = false;
    for task_res in task_entries {
        let task_entry = match task_res {
            Ok(e) => e,
            Err(err) if is_not_found_or_esrch(&err) => continue,
            Err(err) if is_permission_denied(&err) => {
                record_linux_perm_if_same_uid(target.proc_dir, pid, euid, "task", &err, collector);
                return;
            }
            Err(err) => {
                collector.record_failure(format!(
                    "failed enumerating /proc/{pid}/task for same-UID process: {err}"
                ));
                return;
            }
        };

        let Some(tid) = task_entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if tid == 0 {
            continue;
        }
        saw_task_entry = true;
        if skip_leader_tid && tid == pid {
            continue;
        }
        inspect_linux_live_task(
            target,
            &task_entry.path(),
            tid,
            leader_exe,
            leader_cmdline_checked,
            collector,
        );
    }

    if !saw_task_entry {
        record_missing_or_empty_tasks_fallback(
            target,
            leader_confirmed_dead,
            &fallback_reason,
            collector,
        );
    }
}

#[cfg(any(target_os = "linux", test))]
fn handle_linux_leader_fd_outcome(
    target: &LinuxScanTarget<'_>,
    leader_exe: Option<&Path>,
    leader_cmdline_checked: bool,
    outcome: LinuxFdCheckOutcome,
    collector: &mut ScanCollector,
) {
    match outcome {
        LinuxFdCheckOutcome::Done => {
            // A worker thread created without CLONE_FILES/CLONE_FS (or after unshare)
            // can hold its own open FDs or cwd even when the leader's probes are clean.
            inspect_linux_tasks(
                target,
                false,
                true,
                leader_exe,
                leader_cmdline_checked,
                LeaderFallbackReason::LeaderDone,
                collector,
            );
        }
        LinuxFdCheckOutcome::NotFound => {
            inspect_linux_tasks(
                target,
                false,
                false,
                leader_exe,
                leader_cmdline_checked,
                LeaderFallbackReason::DeadOrNotFound,
                collector,
            );
        }
        LinuxFdCheckOutcome::PermissionDenied(err) => {
            inspect_linux_tasks(
                target,
                false,
                false,
                leader_exe,
                leader_cmdline_checked,
                LeaderFallbackReason::PermissionDenied {
                    what: "fd",
                    err: &err,
                },
                collector,
            );
        }
        LinuxFdCheckOutcome::OtherError(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{}/fd for same-UID process: {err}",
                target.pid
            ));
            inspect_linux_tasks(
                target,
                false,
                true,
                leader_exe,
                leader_cmdline_checked,
                LeaderFallbackReason::LeaderDone,
                collector,
            );
        }
    }
}

/// Inspects one `/proc/<pid>` entry. A permission denial on a live same-UID process is forgiven
/// only when [`linux_kernel_hides_process`] proves the kernel caused it, and never before the
/// denial happened: a same-UID process in a child user namespace shows capabilities the scanner
/// lacks yet stays readable, so it must still be inspected. A zombie or exiting leader is
/// excluded too, since the kernel gives its `/proc` files to root and its worker threads must
/// still be read.
#[cfg(any(target_os = "linux", test))]
fn inspect_linux_proc_dir(
    proc_dir: &Path,
    pid: u32,
    euid: u32,
    own_caps: Option<&LinuxCaps>,
    canonical_target: &Path,
    collector: &mut ScanCollector,
) {
    let denied_before = collector.permission_denied.clone();
    inspect_same_uid_linux_process(proc_dir, pid, euid, canonical_target, collector);
    // Read the leader's state after the ownership evidence, so a leader that exits in between
    // (and turns its /proc files root-owned) is not mistaken for a hidden process.
    if collector.permission_denied != denied_before
        && linux_kernel_hides_process(own_caps, proc_dir, euid)
        && matches!(
            read_linux_stat_state(&proc_dir.join("stat")),
            LinuxStatRead::Live
        )
    {
        collector.permission_denied = denied_before;
    }
}

#[cfg(any(target_os = "linux", test))]
fn inspect_same_uid_linux_process(
    proc_dir: &Path,
    pid: u32,
    euid: u32,
    canonical_target: &Path,
    collector: &mut ScanCollector,
) {
    let meta = match fs::metadata(proc_dir) {
        Ok(m) => m,
        Err(err) if is_not_found_or_esrch(&err) || is_permission_denied(&err) => {
            // Skip exited processes (ENOENT/ESRCH) or entries whose owner cannot be verified
            // as same-UID (for example, restricted PID 1 / other-UID entries in containers).
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to stat /proc/{pid} for same-UID process: {err}"
            ));
            return;
        }
    };
    if meta.uid() != euid {
        return;
    }
    let target = LinuxScanTarget {
        proc_dir,
        pid,
        euid,
        canonical_target,
    };

    match read_linux_stat_state(&proc_dir.join("stat")) {
        LinuxStatRead::DeadOrZombie => {
            inspect_linux_tasks(
                &target,
                true,
                false,
                None,
                false,
                LeaderFallbackReason::DeadOrNotFound,
                collector,
            );
            return;
        }
        LinuxStatRead::Error(err) => {
            if is_permission_denied(&err) {
                record_linux_perm_if_same_uid(proc_dir, pid, euid, "stat", &err, collector);
            } else {
                collector.record_failure(format!(
                    "failed to read /proc/{pid}/stat for same-UID process: {err}"
                ));
            }
            return;
        }
        LinuxStatRead::Live | LinuxStatRead::Exiting | LinuxStatRead::NotFound => {}
    }

    let exe = match fs::read_link(proc_dir.join("exe")) {
        Ok(path) => Some(path),
        Err(err) if is_not_found_or_esrch(&err) => None,
        Err(err) if is_permission_denied(&err) => {
            inspect_linux_tasks(
                &target,
                false,
                false,
                None,
                false,
                LeaderFallbackReason::PermissionDenied {
                    what: "exe",
                    err: &err,
                },
                collector,
            );
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/exe for same-UID process: {err}"
            ));
            None
        }
    };

    let leader_cmdline_checked = match fs::read(proc_dir.join("cmdline")) {
        Ok(cmdline) => {
            if !cmdline.is_empty() {
                let args = parse_linux_cmdline_args(&cmdline);
                if is_git_fsmonitor_daemon_cmdline(exe.as_deref(), &args) {
                    return;
                }
                true
            } else {
                false
            }
        }
        Err(err) if is_not_found_or_esrch(&err) => {
            inspect_linux_tasks(
                &target,
                false,
                false,
                exe.as_deref(),
                false,
                LeaderFallbackReason::DeadOrNotFound,
                collector,
            );
            return;
        }
        Err(err) if is_permission_denied(&err) => {
            inspect_linux_tasks(
                &target,
                false,
                false,
                exe.as_deref(),
                false,
                LeaderFallbackReason::PermissionDenied {
                    what: "cmdline",
                    err: &err,
                },
                collector,
            );
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/cmdline for same-UID process: {err}"
            ));
            false
        }
    };

    if let Some(ref exe_path) = exe {
        if path_matches_target(exe_path, canonical_target, true) {
            collector.record_hit(pid, "exe", exe_path.clone());
        }
    }

    match fs::read_link(proc_dir.join("cwd")) {
        Ok(cwd_path) => {
            if path_matches_target(&cwd_path, canonical_target, true) {
                collector.record_hit(pid, "cwd", cwd_path);
            }
        }
        Err(err) if is_not_found_or_esrch(&err) => {
            inspect_linux_tasks(
                &target,
                false,
                false,
                exe.as_deref(),
                leader_cmdline_checked,
                LeaderFallbackReason::DeadOrNotFound,
                collector,
            );
            return;
        }
        Err(err) if is_permission_denied(&err) => {
            inspect_linux_tasks(
                &target,
                false,
                false,
                exe.as_deref(),
                leader_cmdline_checked,
                LeaderFallbackReason::PermissionDenied {
                    what: "cwd",
                    err: &err,
                },
                collector,
            );
            return;
        }
        Err(err) => {
            collector.record_failure(format!(
                "failed to read /proc/{pid}/cwd for same-UID process: {err}"
            ));
        }
    }

    let fd_outcome = scan_linux_fd_dir(&proc_dir.join("fd"), pid, canonical_target, collector);
    handle_linux_leader_fd_outcome(
        &target,
        exe.as_deref(),
        leader_cmdline_checked,
        fd_outcome,
        collector,
    );
}

#[cfg(any(target_os = "linux", test))]
fn scan_linux_proc_root(
    proc_root: &Path,
    euid: u32,
    self_pid: u32,
    canonical_target: &Path,
) -> ProcScanResult {
    // A process mid-`exec` or mid-exit is unreadable for far less than this.
    scan_linux_proc_root_with_pause(proc_root, euid, self_pid, canonical_target, &mut || {
        std::thread::sleep(std::time::Duration::from_millis(50))
    })
}

#[cfg(any(target_os = "linux", test))]
fn scan_linux_proc_root_with_pause(
    proc_root: &Path,
    euid: u32,
    self_pid: u32,
    canonical_target: &Path,
    pause: &mut dyn FnMut(),
) -> ProcScanResult {
    let entries = match fs::read_dir(proc_root) {
        Ok(rd) => rd,
        Err(err) => {
            return ProcScanResult::SameUidPermissionDenied(format!(
                "failed to read {} for same-UID process scan: {err}",
                proc_root.display()
            ));
        }
    };

    let own_caps = read_linux_caps(&proc_root.join("self/status"));
    // A denied process may be mid-`exec` or mid-exit, so it is read once more after `pause`.
    // Unreadable scanner caps prove nothing and CAP_SYS_PTRACE bypasses the ptrace rules, so
    // neither retries. Non-permission failures stay in `failure`, which no retry clears.
    let retry_denials = own_caps
        .as_ref()
        .is_some_and(|caps| caps.effective & LINUX_CAP_SYS_PTRACE == 0);
    let mut collector = ScanCollector::default();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) if is_not_found_or_esrch(&err) => continue,
            Err(err) if is_permission_denied(&err) => {
                collector.record_permission_denied(format!(
                    "permission denied enumerating {} entries: {err}",
                    proc_root.display()
                ));
                continue;
            }
            Err(err) => {
                collector.record_failure(format!(
                    "failed enumerating {} entries: {err}",
                    proc_root.display()
                ));
                continue;
            }
        };

        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == 0 || pid == self_pid {
            continue;
        }

        let proc_dir = entry.path();
        let clear_before = collector.permission_denied.is_none();
        inspect_linux_proc_dir(
            &proc_dir,
            pid,
            euid,
            own_caps.as_ref(),
            canonical_target,
            &mut collector,
        );
        if retry_denials && clear_before && collector.permission_denied.is_some() {
            collector.permission_denied = None;
            pause();
            inspect_linux_proc_dir(
                &proc_dir,
                pid,
                euid,
                own_caps.as_ref(),
                canonical_target,
                &mut collector,
            );
        }
    }

    collector.finish()
}

#[cfg(target_os = "linux")]
fn scan_open_processes_under_canonical(canonical_target: &Path) -> ProcScanResult {
    let euid: u32 = unsafe { libc::geteuid() };
    let self_pid = std::process::id();
    scan_linux_proc_root(Path::new("/proc"), euid, self_pid, canonical_target)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn scan_open_processes_under_canonical(_canonical_target: &Path) -> ProcScanResult {
    ProcScanResult::SameUidPermissionDenied(
        "same-UID open-process scanning is unsupported on this OS".to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    #[test]
    fn is_git_fsmonitor_daemon_cmdline_matches_all_forms_and_rejects_unrelated() {
        assert!(is_git_fsmonitor_daemon_cmdline(
            Some(Path::new("/opt/homebrew/Cellar/git/2.50.0/bin/git")),
            &[
                b"/opt/homebrew/opt/git/libexec/git-core/git",
                b"fsmonitor--daemon",
                b"run",
                b"--detach",
            ],
        ));
        assert!(is_git_fsmonitor_daemon_cmdline(
            Some(Path::new("/usr/bin/git")),
            &[
                b"git",
                b"-C",
                b"/tmp/wt",
                b"--no-optional-locks",
                b"fsmonitor--daemon",
                b"run",
            ],
        ));
        assert!(is_git_fsmonitor_daemon_cmdline(
            Some(Path::new("/usr/lib/git-core/git-fsmonitor--daemon")),
            &[b"git-fsmonitor--daemon", b"run"],
        ));
        assert!(!is_git_fsmonitor_daemon_cmdline(
            Some(Path::new("/usr/bin/git")),
            &[b"git", b"commit", b"-m", b"fsmonitor--daemon"],
        ));
        assert!(!is_git_fsmonitor_daemon_cmdline(
            Some(Path::new("/bin/sleep")),
            &[b"sleep", b"fsmonitor--daemon"],
        ));
    }

    #[test]
    fn strip_linux_deleted_suffix_and_prefix_matching() {
        let target = Path::new("/tmp/repo-wt");
        assert!(path_matches_target(
            Path::new("/tmp/repo-wt/file.txt (deleted)"),
            target,
            true
        ));
        assert!(path_matches_target(
            Path::new("/tmp/repo-wt (deleted)"),
            target,
            true
        ));
        assert!(!path_matches_target(
            Path::new("/tmp/repo-wt-other (deleted)"),
            target,
            true
        ));
        assert!(!path_matches_target(
            Path::new("/tmp/repo-wt-other/file.txt"),
            target,
            true
        ));
        assert_eq!(
            strip_linux_deleted_suffix(Path::new("/tmp/repo-wt (deleted)")),
            PathBuf::from("/tmp/repo-wt")
        );
    }

    #[test]
    fn parse_linux_cmdline_args_splits_nuls_and_trims_trailing() {
        let raw = b"/usr/bin/git\0fsmonitor--daemon\0run\0--detach\0";
        assert_eq!(
            parse_linux_cmdline_args(raw),
            vec![
                b"/usr/bin/git".as_slice(),
                b"fsmonitor--daemon".as_slice(),
                b"run".as_slice(),
                b"--detach".as_slice(),
            ]
        );
        assert!(parse_linux_cmdline_args(b"").is_empty());
    }

    #[test]
    fn parse_macos_procargs2_argv_extracts_exec_and_argv() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(2 as libc::c_int).to_ne_bytes());
        buf.extend_from_slice(b"/usr/bin/git\0\0\0");
        buf.extend_from_slice(b"/usr/bin/git\0fsmonitor--daemon\0HOME=/tmp\0");
        let (exec_path, argv) = parse_macos_procargs2_argv(&buf).expect("parsed procargs2");
        assert_eq!(exec_path, PathBuf::from("/usr/bin/git"));
        assert_eq!(
            argv,
            vec![b"/usr/bin/git".as_slice(), b"fsmonitor--daemon".as_slice()]
        );
    }

    #[test]
    fn canonicalize_target_dir_resolves_nonexistent_leaf_under_existing_parent() {
        let temp = TempDir::new().expect("tempdir");
        let canonical_parent = fs::canonicalize(temp.path()).expect("canonical tempdir");
        let non_existent = temp.path().join("missing-subdir").join("nested");
        let resolved = canonicalize_target_dir(&non_existent).expect("resolve non-existent");
        assert_eq!(
            resolved,
            canonical_parent.join("missing-subdir").join("nested")
        );
    }

    #[test]
    fn synthetic_linux_proc_root_detects_deleted_hits_skips_fsmonitor_and_self() {
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&proc_root).expect("proc_root");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");
        let euid: u32 = unsafe { libc::geteuid() };

        // Self PID should be skipped even when referencing target.
        let self_pid = 100u32;
        let self_dir = proc_root.join(self_pid.to_string());
        fs::create_dir_all(self_dir.join("fd")).expect("self fd");
        fs::write(self_dir.join("cmdline"), b"grove\0").expect("self cmdline");
        symlink(&canonical_target, self_dir.join("cwd")).expect("self cwd");

        // git fsmonitor--daemon should be skipped even when holding cwd/fd inside target.
        let fsmon_dir = proc_root.join("200");
        fs::create_dir_all(fsmon_dir.join("fd")).expect("fsmon fd");
        fs::write(
            fsmon_dir.join("cmdline"),
            b"/usr/bin/git\0fsmonitor--daemon\0run\0",
        )
        .expect("fsmon cmdline");
        symlink("/usr/bin/git", fsmon_dir.join("exe")).expect("fsmon exe");
        symlink(&canonical_target, fsmon_dir.join("cwd")).expect("fsmon cwd");

        // Live same-UID process with deleted fd and deleted cwd under target should hit.
        let busy_dir = proc_root.join("300");
        fs::create_dir_all(busy_dir.join("fd")).expect("busy fd");
        fs::write(busy_dir.join("cmdline"), b"sleep\x0030\0").expect("busy cmdline");
        symlink("/bin/sleep", busy_dir.join("exe")).expect("busy exe");
        symlink(
            PathBuf::from(format!("{} (deleted)", canonical_target.display())),
            busy_dir.join("cwd"),
        )
        .expect("busy cwd");
        symlink(
            PathBuf::from(format!("{}/held.txt (deleted)", canonical_target.display())),
            busy_dir.join("fd/3"),
        )
        .expect("busy fd");

        // Other UID simulation via mismatched euid check.
        let res = scan_linux_proc_root(&proc_root, euid, self_pid, &canonical_target);
        assert_eq!(
            res,
            ProcScanResult::Busy(vec![
                ActiveProcessHit {
                    pid: 300,
                    reason: "cwd".to_string(),
                    path: PathBuf::from(format!("{} (deleted)", canonical_target.display())),
                },
                ActiveProcessHit {
                    pid: 300,
                    reason: "fd".to_string(),
                    path: PathBuf::from(format!(
                        "{}/held.txt (deleted)",
                        canonical_target.display()
                    )),
                },
            ])
        );
        assert_eq!(
            scan_linux_proc_root(
                &proc_root,
                euid.wrapping_add(1),
                self_pid,
                &canonical_target
            ),
            ProcScanResult::Clear
        );
    }

    struct ChmodRestore(PathBuf);

    impl Drop for ChmodRestore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn parse_linux_proc_stat_state_handles_spaces_parens_and_non_utf8() {
        assert_eq!(
            parse_linux_proc_stat_state("1234 (git) S 1 1234 1234 0 -1 4194304"),
            Some('S')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (npm (ci) worker) R 1 1234 1234"),
            Some('R')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (foo) ) bar) Z 100 1234 1234"),
            Some('Z')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (weird ) X ) x 100 1234"),
            Some('x')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (dead) X 100 1234"),
            Some('X')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (kworker/0:1-events) I 2 0"),
            Some('I')
        );
        assert_eq!(
            parse_linux_proc_stat_state("1234 (stopped) T 1 1234"),
            Some('T')
        );
        assert_eq!(
            parse_linux_proc_stat_state_bytes(b"1234 (bad-\xff-\xfe) ) Z 1 2"),
            Some('Z')
        );

        assert_eq!(parse_linux_proc_stat_state(""), None);
        assert_eq!(parse_linux_proc_stat_state("corrupt"), None);
        assert_eq!(parse_linux_proc_stat_state("1234 (unterminated S 1"), None);
        assert_eq!(parse_linux_proc_stat_state("1234 (no-space)Z 1"), None);
        assert_eq!(parse_linux_proc_stat_state("1234 (comm)   "), None);
        assert_eq!(parse_linux_proc_stat_state("1234 (comm) 123"), None);
        assert_eq!(parse_linux_proc_stat_state("1234 (comm) ZZ 1"), None);

        assert!(is_linux_zombie_or_dead_state('Z'));
        assert!(is_linux_zombie_or_dead_state('X'));
        assert!(is_linux_zombie_or_dead_state('x'));
        for live in ['R', 'S', 'D', 'T', 't', 'I', 'W', 'P'] {
            assert!(
                !is_linux_zombie_or_dead_state(live),
                "state {live} must be classified as live"
            );
        }
    }

    #[test]
    fn synthetic_linux_proc_root_reports_same_uid_permission_denied() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        let pid_dir = proc_root.join("400");
        let fd_dir = pid_dir.join("fd");
        fs::create_dir_all(&fd_dir).expect("fd_dir");
        fs::write(pid_dir.join("cmdline"), b"sleep\x0030\0").expect("cmdline");
        symlink("/bin/sleep", pid_dir.join("exe")).expect("exe");
        symlink("/", pid_dir.join("cwd")).expect("cwd");
        fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let _restore = ChmodRestore(fd_dir.clone());

        let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "expected SameUidPermissionDenied, got {res:?}"
        );
    }

    #[test]
    fn ptrace_denial_rules_cover_extra_caps_and_non_dumpable_only() {
        let own = LinuxCaps {
            permitted: 0,
            effective: 0,
        };
        let caps = |permitted| LinuxCaps {
            permitted,
            effective: permitted,
        };
        // Non-dumpable: the kernel gives the process's status file to root, not to euid 1000.
        assert!(ptrace_read_denied_by_kernel_rules(
            &own,
            Some(caps(0)),
            Some(0),
            1000
        ));
        // Dumpable, no extra caps: a denial has some other cause, so it must not be explained away.
        assert!(!ptrace_read_denied_by_kernel_rules(
            &own,
            Some(caps(0)),
            Some(1000),
            1000
        ));
        // Unreadable status: nothing is proven, even when the file's owner looks non-dumpable.
        assert!(!ptrace_read_denied_by_kernel_rules(&own, None, None, 1000));
        assert!(!ptrace_read_denied_by_kernel_rules(
            &own,
            None,
            Some(0),
            1000
        ));
        // The kernel compares the target's permitted set with the scanner's effective set, so a
        // scanner whose capability is only permitted still cannot read the target.
        let permitted_only = LinuxCaps {
            permitted: 1 << 35,
            effective: 0,
        };
        assert!(ptrace_read_denied_by_kernel_rules(
            &permitted_only,
            Some(caps(1 << 35)),
            Some(1000),
            1000
        ));
    }

    /// Builds a synthetic `/proc` with one same-UID process (pid 500) whose `fd` directory is
    /// unreadable, which makes the scan report `SameUidPermissionDenied` unless the process is
    /// skipped. `/proc/self/status` and pid 500's `status` carry the given capability masks.
    fn proc_root_with_unreadable_process(
        temp: &TempDir,
        self_caps: &str,
        target_caps: &str,
    ) -> (PathBuf, PathBuf, ChmodRestore) {
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        fs::create_dir_all(proc_root.join("self")).expect("self dir");
        fs::write(proc_root.join("self/status"), self_caps).expect("self status");

        let pid_dir = proc_root.join("500");
        let fd_dir = pid_dir.join("fd");
        fs::create_dir_all(&fd_dir).expect("fd_dir");
        fs::write(pid_dir.join("cmdline"), b"systemd\0--user\0").expect("cmdline");
        fs::write(pid_dir.join("status"), target_caps).expect("target status");
        fs::write(pid_dir.join("stat"), "500 (systemd) S 1 500 500\n").expect("stat");
        symlink("/bin/sleep", pid_dir.join("exe")).expect("exe");
        symlink("/", pid_dir.join("cwd")).expect("cwd");
        fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        (proc_root, canonical_target, ChmodRestore(fd_dir))
    }

    // WSL2's `systemd --user` holds CAP_WAKE_ALARM, so the kernel refuses `/proc/<pid>/{exe,cwd,fd}`
    // to a same-UID reader without that capability. Such a process is skipped, not treated as
    // unverifiable, only when its permitted caps are provably not a subset of our effective caps.
    #[test]
    fn synthetic_linux_proc_root_skips_same_uid_process_holding_caps_we_lack() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, _restore) = proc_root_with_unreadable_process(
            &temp,
            "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n",
            "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
        );
        assert_eq!(
            scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
            ProcScanResult::Clear
        );
    }

    #[test]
    fn synthetic_linux_proc_root_still_refuses_unreadable_process_when_caps_do_not_explain_it() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let cases = [
            // Target caps are a subset of our effective caps: the denial has another cause.
            (
                "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
                "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
            ),
            // We hold CAP_SYS_PTRACE (bit 19), so caps cannot explain the denial.
            (
                "CapPrm:\t0000000000080000\nCapEff:\t0000000000080000\n",
                "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
            ),
            // Unreadable or malformed status: cannot prove anything, so fail closed.
            ("", "garbage"),
        ];
        for (self_caps, target_caps) in cases {
            let temp = TempDir::new().expect("tempdir");
            let (proc_root, canonical_target, _restore) =
                proc_root_with_unreadable_process(&temp, self_caps, target_caps);
            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "self={self_caps:?} target={target_caps:?}: got {res:?}"
            );
        }
    }

    // A process that is mid-exec or mid-exit is briefly unreadable. A denial that no kernel rule
    // explains is therefore read a second time after a pause, and the second read decides.
    const NO_CAPS: &str = "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";

    fn scan_counting_pauses(
        proc_root: &Path,
        euid: u32,
        canonical_target: &Path,
        mut on_pause: impl FnMut(),
    ) -> (ProcScanResult, u32) {
        let mut pauses = 0;
        let res =
            scan_linux_proc_root_with_pause(proc_root, euid, 100, canonical_target, &mut || {
                pauses += 1;
                on_pause();
            });
        (res, pauses)
    }

    #[test]
    fn synthetic_linux_proc_root_accepts_denied_process_that_becomes_readable_on_retry() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) =
            proc_root_with_unreadable_process(&temp, NO_CAPS, NO_CAPS);
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {
            fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755)).expect("chmod");
        });
        assert_eq!(res, ProcScanResult::Clear);
        assert_eq!(pauses, 1);
    }

    #[test]
    fn synthetic_linux_proc_root_accepts_denied_process_that_exits_before_retry() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) =
            proc_root_with_unreadable_process(&temp, NO_CAPS, NO_CAPS);
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {
            fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::remove_dir_all(proc_root.join("500")).expect("remove process");
        });
        assert_eq!(res, ProcScanResult::Clear);
        assert_eq!(pauses, 1);
    }

    #[test]
    fn synthetic_linux_proc_root_retry_still_reports_process_holding_target() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) =
            proc_root_with_unreadable_process(&temp, NO_CAPS, NO_CAPS);
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {
            fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::remove_file(proc_root.join("500/cwd")).expect("remove cwd");
            symlink(&canonical_target, proc_root.join("500/cwd")).expect("cwd in target");
        });
        assert!(matches!(res, ProcScanResult::Busy(_)), "got {res:?}");
        assert_eq!(pauses, 1);
    }

    #[test]
    fn synthetic_linux_proc_root_retries_a_persistent_denial_once_then_refuses() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, _restore) =
            proc_root_with_unreadable_process(&temp, NO_CAPS, NO_CAPS);
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {});
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "got {res:?}"
        );
        assert_eq!(pauses, 1);
    }

    // A recorded denial is never cleared by a later process's retry. With two persistently denied
    // processes only the first is re-read, so the scan pauses once whatever order `read_dir` uses.
    #[test]
    fn synthetic_linux_proc_root_retries_only_the_first_denied_process() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, _restore) =
            proc_root_with_unreadable_process(&temp, NO_CAPS, NO_CAPS);
        let second = proc_root.join("501");
        let second_fd = second.join("fd");
        fs::create_dir_all(&second_fd).expect("second fd dir");
        fs::write(second.join("cmdline"), b"systemd\0--user\0").expect("cmdline");
        fs::write(second.join("status"), NO_CAPS).expect("status");
        fs::write(second.join("stat"), "501 (systemd) S 1 501 501\n").expect("stat");
        symlink("/bin/sleep", second.join("exe")).expect("exe");
        symlink("/", second.join("cwd")).expect("cwd");
        fs::set_permissions(&second_fd, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let _restore_second = ChmodRestore(second_fd);
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {});
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "got {res:?}"
        );
        assert_eq!(pauses, 1);
    }

    #[test]
    fn synthetic_linux_proc_root_does_not_retry_when_a_denial_cannot_be_transient() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        // (scanner status, why the retry must not run)
        let cases = [
            // The scanner holds CAP_SYS_PTRACE (bit 19), so the ptrace rules do not apply.
            (
                "CapPrm:\t0000000000080000\nCapEff:\t0000000000080000\n",
                "scanner holds CAP_SYS_PTRACE",
            ),
            // Unreadable scanner capabilities prove nothing about the denial.
            ("", "scanner capabilities unreadable"),
        ];
        for (self_caps, why) in cases {
            let temp = TempDir::new().expect("tempdir");
            let (proc_root, canonical_target, restore) =
                proc_root_with_unreadable_process(&temp, self_caps, NO_CAPS);
            let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {
                fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755)).expect("chmod");
            });
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "{why}: got {res:?}"
            );
            assert_eq!(pauses, 0, "{why}");
        }
    }

    // A failure that is not EPERM or EACCES (here ENOTDIR on `fd`, standing in for EMFILE or
    // ENOMEM) says nothing about kernel hiding, so a process holding caps we lack cannot excuse it.
    #[test]
    fn synthetic_linux_proc_root_does_not_forgive_non_permission_failures() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) = proc_root_with_unreadable_process(
            &temp,
            "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n",
            "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
        );
        fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755)).expect("chmod fd");
        fs::remove_dir(&restore.0).expect("remove fd dir");
        fs::write(proc_root.join("500/fd"), "").expect("fd as a file");
        let (res, pauses) = scan_counting_pauses(&proc_root, euid, &canonical_target, || {});
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "got {res:?}"
        );
        assert_eq!(pauses, 0, "a non-permission failure must not be retried");
    }

    // A same-UID process in a child user namespace (`unshare -Ur`, rootless containers) shows
    // capabilities the scanner lacks, yet the kernel lets the scanner read it. With no denial there
    // is nothing to forgive, so its cwd inside the target must still be reported.
    #[test]
    fn synthetic_linux_proc_root_still_reports_readable_process_holding_caps_we_lack() {
        let euid: u32 = unsafe { libc::geteuid() };
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) = proc_root_with_unreadable_process(
            &temp,
            "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n",
            "CapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\n",
        );
        fs::set_permissions(&restore.0, fs::Permissions::from_mode(0o755))
            .expect("make fd readable");
        fs::remove_file(proc_root.join("500/cwd")).expect("remove cwd");
        symlink(&canonical_target, proc_root.join("500/cwd")).expect("cwd in target");
        assert!(
            matches!(
                scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
                ProcScanResult::Busy(_)
            ),
            "a readable process must be inspected even when it holds capabilities we lack"
        );
    }

    // The kernel hands `/proc/<pid>/*` of a zombie or exiting leader to root, which looks like the
    // non-dumpable case. A denial under a zombie leader must not be forgiven, because its live
    // worker threads may still hold the target.
    #[test]
    fn synthetic_linux_proc_root_does_not_forgive_denial_under_zombie_leader() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let (proc_root, canonical_target, restore) = proc_root_with_unreadable_process(
            &temp,
            "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n",
            "CapPrm:\t0000000800000000\nCapEff:\t0000000800000000\n",
        );
        let pid_dir = proc_root.join("500");
        fs::write(pid_dir.join("stat"), "500 (systemd) Z 1 500 500\n").expect("zombie stat");
        fs::create_dir_all(pid_dir.join("task/501")).expect("worker task");
        fs::write(pid_dir.join("task/501/stat"), "501 (worker) S 1 500 500\n")
            .expect("worker stat");
        fs::write(pid_dir.join("task/501/cmdline"), b"worker\0").expect("worker cmdline");
        symlink("/bin/sleep", pid_dir.join("task/501/exe")).expect("worker exe");
        symlink("/", pid_dir.join("task/501/cwd")).expect("worker cwd");
        let worker_fd = pid_dir.join("task/501/fd");
        fs::create_dir_all(&worker_fd).expect("worker fd");
        fs::set_permissions(&worker_fd, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let _worker_restore = ChmodRestore(worker_fd);
        drop(restore);
        let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "got {res:?}"
        );
    }

    #[test]
    fn synthetic_linux_proc_root_ignores_zombie_and_dead_processes_even_with_eacces() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        let mut guards = Vec::new();
        for (pid, state) in [(401u32, "Z"), (402u32, "X"), (403u32, "x")] {
            let pid_dir = proc_root.join(pid.to_string());
            let fd_dir = pid_dir.join("fd");
            let task_dir = pid_dir.join("task").join(pid.to_string());
            fs::create_dir_all(&fd_dir).expect("fd_dir");
            fs::create_dir_all(&task_dir).expect("task_dir");
            let stat_line = format!("{pid} (git (sub) ) helper) {state} 100 {pid} {pid} 0 -1\n");
            fs::write(pid_dir.join("stat"), &stat_line).expect("leader stat");
            fs::write(task_dir.join("stat"), &stat_line).expect("task stat");
            fs::write(pid_dir.join("cmdline"), b"").expect("cmdline");
            fs::set_permissions(&fd_dir, fs::Permissions::from_mode(0o000)).expect("chmod fd 000");
            guards.push(ChmodRestore(fd_dir));
        }

        // Also test race where leader stat starts Live ('S'), fd is unreadable, and task stat is 'Z'.
        let race_pid_dir = proc_root.join("404");
        let race_fd_dir = race_pid_dir.join("fd");
        let race_task_dir = race_pid_dir.join("task").join("404");
        fs::create_dir_all(&race_fd_dir).expect("race fd_dir");
        fs::create_dir_all(&race_task_dir).expect("race task_dir");
        fs::write(race_pid_dir.join("stat"), "404 (git) S 100 404 404\n").expect("race stat");
        fs::write(race_task_dir.join("stat"), "404 (git) Z 100 404 404\n").expect("race task stat");
        fs::write(race_pid_dir.join("cmdline"), b"git\0status\0").expect("race cmdline");
        symlink("/usr/bin/git", race_pid_dir.join("exe")).expect("race exe");
        symlink("/", race_pid_dir.join("cwd")).expect("race cwd");
        fs::set_permissions(&race_fd_dir, fs::Permissions::from_mode(0o000))
            .expect("chmod race fd 000");
        guards.push(ChmodRestore(race_fd_dir));

        assert_eq!(
            scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
            ProcScanResult::Clear,
            "confirmed zombie/dead single-thread processes must not trigger SameUidPermissionDenied"
        );
    }

    #[test]
    fn synthetic_linux_proc_root_detects_live_worker_tasks_when_leader_exited_or_missing_cwd() {
        let euid: u32 = unsafe { libc::geteuid() };
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        // Case 1: Leader is zombie ('Z') with missing leader cwd/fd, while worker task 502 is live ('S')
        // and holds an open FD under target.
        let pid1 = proc_root.join("501");
        fs::create_dir_all(pid1.join("task/501")).expect("501 task");
        fs::create_dir_all(pid1.join("task/502/fd")).expect("502 fd");
        fs::write(pid1.join("stat"), "501 (worker (main)) Z 1 501 501\n").expect("501 stat");
        fs::write(
            pid1.join("task/501/stat"),
            "501 (worker (main)) Z 1 501 501\n",
        )
        .expect("501 task stat");
        fs::write(pid1.join("task/502/stat"), "502 (worker-bg) S 1 501 501\n")
            .expect("502 task stat");
        fs::write(pid1.join("task/502/cmdline"), b"worker\0--bg\0").expect("502 cmdline");
        symlink("/usr/bin/worker", pid1.join("task/502/exe")).expect("502 exe");
        symlink("/", pid1.join("task/502/cwd")).expect("502 cwd");
        symlink(
            canonical_target.join("held.txt"),
            pid1.join("task/502/fd/7"),
        )
        .expect("502 fd");

        // Case 2: Leader is live ('S') but leader cwd returns ENOENT (Major #10), while worker task 602
        // holds cwd inside target.
        let pid2 = proc_root.join("601");
        fs::create_dir_all(pid2.join("fd")).expect("601 fd");
        fs::create_dir_all(pid2.join("task/601/fd")).expect("601 task fd");
        fs::create_dir_all(pid2.join("task/602/fd")).expect("602 task fd");
        fs::write(pid2.join("stat"), "601 (app) S 1 601 601\n").expect("601 stat");
        fs::write(pid2.join("cmdline"), b"app\0").expect("601 cmdline");
        symlink("/usr/bin/app", pid2.join("exe")).expect("601 exe");
        // Intentionally omit pid2/cwd to simulate ENOENT on leader cwd.
        fs::write(pid2.join("task/601/stat"), "601 (app) Z 1 601 601\n").expect("601 task stat");
        fs::write(pid2.join("task/602/stat"), "602 (app-io) S 1 601 601\n").expect("602 task stat");
        symlink(&canonical_target, pid2.join("task/602/cwd")).expect("602 cwd");

        // Case 3: Leader is live ('S') with outer cwd `/`, but leader fd returns ENOENT while
        // worker task 652 holds an open FD inside target.
        let pid3 = proc_root.join("651");
        fs::create_dir_all(pid3.join("task/651")).expect("651 task");
        fs::create_dir_all(pid3.join("task/652/fd")).expect("652 fd");
        fs::write(pid3.join("stat"), "651 (app-fd) S 1 651 651\n").expect("651 stat");
        fs::write(pid3.join("cmdline"), b"app-fd\0").expect("651 cmdline");
        symlink("/usr/bin/app", pid3.join("exe")).expect("651 exe");
        symlink("/", pid3.join("cwd")).expect("651 cwd");
        // Intentionally omit pid3/fd to simulate ENOENT on leader fd.
        fs::write(pid3.join("task/651/stat"), "651 (app-fd) Z 1 651 651\n").expect("651 task stat");
        fs::write(pid3.join("task/652/stat"), "652 (app-fd-io) S 1 651 651\n")
            .expect("652 task stat");
        symlink("/", pid3.join("task/652/cwd")).expect("652 cwd");
        symlink(
            canonical_target.join("worker.lock"),
            pid3.join("task/652/fd/9"),
        )
        .expect("652 fd");

        // Case 4: Leader is zombie ('Z') for git fsmonitor--daemon with a live worker task -> must still skip.
        let pid4 = proc_root.join("701");
        fs::create_dir_all(pid4.join("task/701")).expect("701 task");
        fs::create_dir_all(pid4.join("task/702/fd")).expect("702 fd");
        fs::write(pid4.join("stat"), "701 (git) Z 1 701 701\n").expect("701 stat");
        fs::write(pid4.join("task/701/stat"), "701 (git) Z 1 701 701\n").expect("701 task stat");
        fs::write(pid4.join("task/702/stat"), "702 (git-fsmon) S 1 701 701\n")
            .expect("702 task stat");
        fs::write(
            pid4.join("task/702/cmdline"),
            b"/usr/bin/git\0fsmonitor--daemon\0run\0",
        )
        .expect("702 cmdline");
        symlink("/usr/bin/git", pid4.join("task/702/exe")).expect("702 exe");
        symlink(&canonical_target, pid4.join("task/702/cwd")).expect("702 cwd");

        assert_eq!(
            scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
            ProcScanResult::Busy(vec![
                ActiveProcessHit {
                    pid: 501,
                    reason: "fd".to_string(),
                    path: canonical_target.join("held.txt"),
                },
                ActiveProcessHit {
                    pid: 601,
                    reason: "cwd".to_string(),
                    path: canonical_target.clone(),
                },
                ActiveProcessHit {
                    pid: 651,
                    reason: "fd".to_string(),
                    path: canonical_target.join("worker.lock"),
                },
            ])
        );
    }

    #[test]
    fn synthetic_linux_proc_root_refuses_clearance_on_live_worker_task_eacces() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        let pid_dir = proc_root.join("801");
        let worker_fd_dir = pid_dir.join("task/802/fd");
        fs::create_dir_all(pid_dir.join("task/801")).expect("801 task");
        fs::create_dir_all(&worker_fd_dir).expect("802 fd");
        fs::write(pid_dir.join("stat"), "801 (main) Z 1 801 801\n").expect("801 stat");
        fs::write(pid_dir.join("task/801/stat"), "801 (main) Z 1 801 801\n")
            .expect("801 task stat");
        fs::write(pid_dir.join("task/802/stat"), "802 (worker) S 1 801 801\n")
            .expect("802 task stat");
        fs::write(pid_dir.join("task/802/cmdline"), b"worker\0").expect("802 cmdline");
        symlink("/usr/bin/worker", pid_dir.join("task/802/exe")).expect("802 exe");
        symlink("/", pid_dir.join("task/802/cwd")).expect("802 cwd");
        fs::set_permissions(&worker_fd_dir, fs::Permissions::from_mode(0o000))
            .expect("chmod 802 fd 000");
        let _restore = ChmodRestore(worker_fd_dir);

        let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
        assert!(
            matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
            "live worker task permission denial must refuse clearance, got {res:?}"
        );
    }

    #[test]
    fn synthetic_linux_proc_root_refuses_clearance_on_non_exit_fd_cwd_and_task_errors() {
        let euid: u32 = unsafe { libc::geteuid() };
        let temp = TempDir::new().expect("tempdir");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        // 1. Leader `fd` cannot be enumerated (regular file -> ENOTDIR).
        {
            let proc_root = temp.path().join("proc-fd-notdir");
            let pid_dir = proc_root.join("901");
            fs::create_dir_all(&pid_dir).expect("pid_dir");
            fs::write(pid_dir.join("stat"), "901 (sleep) S 1 901 901\n").expect("stat");
            fs::write(pid_dir.join("cmdline"), b"sleep\x0030\0").expect("cmdline");
            symlink("/bin/sleep", pid_dir.join("exe")).expect("exe");
            symlink("/", pid_dir.join("cwd")).expect("cwd");
            fs::write(pid_dir.join("fd"), b"not-a-dir").expect("fd regular file");

            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "non-exit error opening fd dir must refuse clearance, got {res:?}"
            );
        }

        // 2. Individual `fd/3` read_link fails with non-exit error (regular file -> EINVAL).
        {
            let proc_root = temp.path().join("proc-fd-link-err");
            let pid_dir = proc_root.join("902");
            fs::create_dir_all(pid_dir.join("fd")).expect("fd_dir");
            fs::write(pid_dir.join("stat"), "902 (sleep) S 1 902 902\n").expect("stat");
            fs::write(pid_dir.join("cmdline"), b"sleep\x0030\0").expect("cmdline");
            symlink("/bin/sleep", pid_dir.join("exe")).expect("exe");
            symlink("/", pid_dir.join("cwd")).expect("cwd");
            fs::write(pid_dir.join("fd/3"), b"not-a-symlink").expect("fd/3 regular file");

            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "non-exit error reading fd symlink must refuse clearance, got {res:?}"
            );

            // Confirmed hit on another FD still yields Busy rather than hiding the hit.
            symlink(canonical_target.join("held.txt"), pid_dir.join("fd/4")).expect("fd/4 hit");
            assert_eq!(
                scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
                ProcScanResult::Busy(vec![ActiveProcessHit {
                    pid: 902,
                    reason: "fd".to_string(),
                    path: canonical_target.join("held.txt"),
                }])
            );
        }

        // 3. Leader `cwd` read_link fails with non-exit error (regular file -> EINVAL).
        {
            let proc_root = temp.path().join("proc-cwd-err");
            let pid_dir = proc_root.join("903");
            fs::create_dir_all(pid_dir.join("fd")).expect("fd_dir");
            fs::write(pid_dir.join("stat"), "903 (sleep) S 1 903 903\n").expect("stat");
            fs::write(pid_dir.join("cmdline"), b"sleep\x0030\0").expect("cmdline");
            symlink("/bin/sleep", pid_dir.join("exe")).expect("exe");
            fs::write(pid_dir.join("cwd"), b"not-a-symlink").expect("cwd regular file");

            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "non-exit error reading cwd symlink must refuse clearance, got {res:?}"
            );
        }

        // 4. Zombie leader where `task` cannot be enumerated (regular file -> ENOTDIR).
        {
            let proc_root = temp.path().join("proc-task-notdir");
            let pid_dir = proc_root.join("904");
            fs::create_dir_all(&pid_dir).expect("pid_dir");
            fs::write(pid_dir.join("stat"), "904 (app) Z 1 904 904\n").expect("stat");
            fs::write(pid_dir.join("task"), b"not-a-dir").expect("task regular file");

            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "non-exit error reading task dir must refuse clearance, got {res:?}"
            );
        }

        // 4b. Zombie leader with live worker task whose `fd` cannot be enumerated (regular file -> ENOTDIR).
        {
            let proc_root = temp.path().join("proc-worker-fd-notdir");
            let pid_dir = proc_root.join("906");
            fs::create_dir_all(pid_dir.join("task/906")).expect("906 task");
            fs::create_dir_all(pid_dir.join("task/907")).expect("907 task");
            fs::write(pid_dir.join("stat"), "906 (app) Z 1 906 906\n").expect("stat");
            fs::write(pid_dir.join("task/906/stat"), "906 (app) Z 1 906 906\n").expect("906 stat");
            fs::write(pid_dir.join("task/907/stat"), "907 (bg) S 1 906 906\n").expect("907 stat");
            fs::write(pid_dir.join("task/907/cmdline"), b"app\0").expect("907 cmdline");
            symlink("/usr/bin/app", pid_dir.join("task/907/exe")).expect("907 exe");
            symlink("/", pid_dir.join("task/907/cwd")).expect("907 cwd");
            fs::write(pid_dir.join("task/907/fd"), b"not-a-dir").expect("907 fd regular file");

            let res = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
            assert!(
                matches!(res, ProcScanResult::SameUidPermissionDenied(_)),
                "non-exit error reading live worker task fd dir must refuse clearance, got {res:?}"
            );
        }

        // 5. Direct EMFILE / ENFILE / ENOMEM / EIO FD-enumeration error outcomes refuse clearance.
        let dummy_dir = temp.path().join("dummy-proc");
        fs::create_dir_all(&dummy_dir).expect("dummy_dir");
        let scan_target = LinuxScanTarget {
            proc_dir: &dummy_dir,
            pid: 905,
            euid,
            canonical_target: &canonical_target,
        };
        for raw_err in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EIO] {
            let mut collector = ScanCollector::default();
            handle_linux_leader_fd_outcome(
                &scan_target,
                None,
                true,
                LinuxFdCheckOutcome::OtherError(io::Error::from_raw_os_error(raw_err)),
                &mut collector,
            );
            assert!(
                matches!(
                    collector.finish(),
                    ProcScanResult::SameUidPermissionDenied(_)
                ),
                "errno {raw_err} on /proc/<pid>/fd must refuse clearance"
            );
        }

        // Confirmed hit wins over EMFILE, while NotFound on exited process returns Clear.
        let mut busy_collector = ScanCollector::default();
        busy_collector.record_hit(905, "cwd", canonical_target.clone());
        handle_linux_leader_fd_outcome(
            &scan_target,
            None,
            true,
            LinuxFdCheckOutcome::OtherError(io::Error::from_raw_os_error(libc::EMFILE)),
            &mut busy_collector,
        );
        assert!(matches!(busy_collector.finish(), ProcScanResult::Busy(_)));

        let mut exited_collector = ScanCollector::default();
        handle_linux_leader_fd_outcome(
            &scan_target,
            None,
            true,
            LinuxFdCheckOutcome::NotFound,
            &mut exited_collector,
        );
        assert_eq!(exited_collector.finish(), ProcScanResult::Clear);
    }

    struct ExitingWaitHookGuard;

    impl ExitingWaitHookGuard {
        fn install(hook: ExitingWaitHook) -> Self {
            LINUX_EXITING_WAIT_HOOK.with(|cell| {
                *cell.borrow_mut() = Some(hook);
            });
            Self
        }
    }

    impl Drop for ExitingWaitHookGuard {
        fn drop(&mut self) {
            LINUX_EXITING_WAIT_HOOK.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }

    #[test]
    fn synthetic_linux_proc_root_detects_live_worker_tasks_when_leader_is_readable_and_clear() {
        let euid: u32 = unsafe { libc::geteuid() };
        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        // 1. Readable, clear leader (pid=750) with outer cwd and non-target FD, while
        //    worker task 751 holds an open FD inside target (unshared CLONE_FILES).
        let pid1 = proc_root.join("750");
        fs::create_dir_all(pid1.join("fd")).expect("750 fd");
        fs::create_dir_all(pid1.join("task/750/fd")).expect("750 task fd");
        fs::create_dir_all(pid1.join("task/751/fd")).expect("751 task fd");
        fs::write(pid1.join("stat"), "750 (app) S 1 750 750\n").expect("750 stat");
        fs::write(pid1.join("cmdline"), b"app\0--serve\0").expect("750 cmdline");
        symlink("/usr/bin/app", pid1.join("exe")).expect("750 exe");
        symlink("/", pid1.join("cwd")).expect("750 cwd");
        symlink("/dev/null", pid1.join("fd/3")).expect("750 fd/3");
        fs::write(pid1.join("task/750/stat"), "750 (app) S 1 750 750\n").expect("750 task stat");
        symlink("/", pid1.join("task/750/cwd")).expect("750 task cwd");
        fs::write(pid1.join("task/751/stat"), "751 (app-worker) S 1 750 750\n")
            .expect("751 task stat");
        symlink("/", pid1.join("task/751/cwd")).expect("751 cwd");
        symlink(
            canonical_target.join("worker-held.txt"),
            pid1.join("task/751/fd/8"),
        )
        .expect("751 fd/8");

        // 2. Readable, clear leader (pid=760) with outer cwd and empty fd/, while
        //    worker task 761 holds cwd inside target (unshared CLONE_FS).
        let pid2 = proc_root.join("760");
        fs::create_dir_all(pid2.join("fd")).expect("760 fd");
        fs::create_dir_all(pid2.join("task/760/fd")).expect("760 task fd");
        fs::create_dir_all(pid2.join("task/761/fd")).expect("761 task fd");
        fs::write(pid2.join("stat"), "760 (fs-worker) S 1 760 760\n").expect("760 stat");
        fs::write(pid2.join("cmdline"), b"fs-worker\0").expect("760 cmdline");
        symlink("/usr/bin/fs-worker", pid2.join("exe")).expect("760 exe");
        symlink("/", pid2.join("cwd")).expect("760 cwd");
        fs::write(pid2.join("task/760/stat"), "760 (fs-worker) S 1 760 760\n")
            .expect("760 task stat");
        symlink("/", pid2.join("task/760/cwd")).expect("760 task cwd");
        fs::write(pid2.join("task/761/stat"), "761 (fs-io) S 1 760 760\n").expect("761 task stat");
        symlink(&canonical_target, pid2.join("task/761/cwd")).expect("761 cwd");

        // 3. Single-threaded readable, clear leader (pid=770) with only tid==pid -> Clear.
        let pid3 = proc_root.join("770");
        fs::create_dir_all(pid3.join("fd")).expect("770 fd");
        fs::create_dir_all(pid3.join("task/770/fd")).expect("770 task fd");
        fs::write(pid3.join("stat"), "770 (clean) S 1 770 770\n").expect("770 stat");
        fs::write(pid3.join("cmdline"), b"clean\0").expect("770 cmdline");
        symlink("/usr/bin/clean", pid3.join("exe")).expect("770 exe");
        symlink("/", pid3.join("cwd")).expect("770 cwd");
        fs::write(pid3.join("task/770/stat"), "770 (clean) S 1 770 770\n").expect("770 task stat");
        symlink("/", pid3.join("task/770/cwd")).expect("770 task cwd");

        assert_eq!(
            scan_linux_proc_root(&proc_root, euid, 100, &canonical_target),
            ProcScanResult::Busy(vec![
                ActiveProcessHit {
                    pid: 750,
                    reason: "fd".to_string(),
                    path: canonical_target.join("worker-held.txt"),
                },
                ActiveProcessHit {
                    pid: 760,
                    reason: "cwd".to_string(),
                    path: canonical_target.clone(),
                },
            ])
        );

        // 4. Readable, clear leader whose `task/` directory fails with EACCES / non-exit error
        //    must fail closed rather than returning Clear.
        let proc_task_err = temp.path().join("proc-clear-leader-task-err");
        let pid4 = proc_task_err.join("780");
        fs::create_dir_all(pid4.join("fd")).expect("780 fd");
        fs::write(pid4.join("stat"), "780 (app) S 1 780 780\n").expect("780 stat");
        fs::write(pid4.join("cmdline"), b"app\0").expect("780 cmdline");
        symlink("/usr/bin/app", pid4.join("exe")).expect("780 exe");
        symlink("/", pid4.join("cwd")).expect("780 cwd");
        fs::write(pid4.join("task"), b"not-a-dir").expect("780 task regular file");
        let res_err = scan_linux_proc_root(&proc_task_err, euid, 100, &canonical_target);
        assert!(
            matches!(res_err, ProcScanResult::SameUidPermissionDenied(_)),
            "unreadable task dir with clear leader must fail closed, got {res_err:?}"
        );
    }

    #[test]
    fn synthetic_linux_pf_exiting_waits_for_exit_completion_and_fails_closed_when_stuck() {
        let euid: u32 = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        assert_eq!(
            parse_linux_proc_stat_info_bytes(b"42 (git (helper)) R 1 2 3 0 -1 4194308 0 0"),
            Some(('R', Some(4_194_308)))
        );
        assert_ne!(4_194_308 & LINUX_PF_EXITING, 0);

        let temp = TempDir::new().expect("tempdir");
        let proc_root = temp.path().join("proc");
        let target = temp.path().join("wt");
        fs::create_dir_all(&proc_root).expect("proc_root");
        fs::create_dir_all(&target).expect("target");
        let canonical_target = fs::canonicalize(&target).expect("canonical target");

        // 1. Mid-do_exit() process: PF_EXITING set (0x4), state still 'R', fd returns EACCES,
        //    and transitions to 'Z' synchronously on the scanner's first retry after observing Exiting.
        let pid_dir = proc_root.join("950");
        let task_dir = pid_dir.join("task/950");
        let leader_fd = pid_dir.join("fd");
        let task_fd = task_dir.join("fd");
        fs::create_dir_all(&leader_fd).expect("leader fd");
        fs::create_dir_all(&task_fd).expect("task fd");
        let exiting_stat = b"950 (git) R 1 2 3 0 -1 4194308 0 0\n";
        fs::write(pid_dir.join("stat"), exiting_stat).expect("leader stat");
        fs::write(task_dir.join("stat"), exiting_stat).expect("task stat");
        fs::set_permissions(&leader_fd, fs::Permissions::from_mode(0o000)).expect("chmod leader");
        fs::set_permissions(&task_fd, fs::Permissions::from_mode(0o000)).expect("chmod task");
        let _restore_leader = ChmodRestore(leader_fd);
        let _restore_task = ChmodRestore(task_fd);

        let task_stat_path = task_dir.join("stat");
        let leader_stat_path = pid_dir.join("stat");
        let retry_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_count_hook = std::sync::Arc::clone(&retry_count);
        let expected_stat_path = task_stat_path.clone();
        let res = {
            let _hook_guard = ExitingWaitHookGuard::install(Box::new(move |stat_path, attempt| {
                assert_eq!(stat_path, expected_stat_path);
                retry_count_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if attempt == 0 {
                    let zombie_stat = b"950 (git) Z 1 2 3 0 -1 4194308 0 0\n";
                    fs::write(&task_stat_path, zombie_stat).expect("write zombie task stat");
                    fs::write(&leader_stat_path, zombie_stat).expect("write zombie leader stat");
                }
            }));
            scan_linux_proc_root(&proc_root, euid, 100, &canonical_target)
        };
        assert_eq!(
            retry_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "scanner must observe Exiting and perform exactly one synchronized retry"
        );
        assert_eq!(
            res,
            ProcScanResult::Clear,
            "mid-do_exit() PF_EXITING task that finishes exiting must return Clear"
        );

        // 2. Stuck PF_EXITING process (never transitions to Z/NotFound) must fail closed.
        let stuck_stat = b"950 (git) D 1 2 3 0 -1 4194308 0 0\n";
        fs::write(pid_dir.join("stat"), stuck_stat).expect("stuck leader stat");
        fs::write(task_dir.join("stat"), stuck_stat).expect("stuck task stat");
        let res_stuck = scan_linux_proc_root(&proc_root, euid, 100, &canonical_target);
        assert!(
            matches!(res_stuck, ProcScanResult::SameUidPermissionDenied(_)),
            "stuck PF_EXITING task must fail closed, got {res_stuck:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_vnode_fdinfowithpath_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<ProcFileInfo>(), 24);
        assert_eq!(std::mem::size_of::<VnodeFdInfoWithPath>(), 1200);
        assert_eq!(std::mem::offset_of!(VnodeFdInfoWithPath, pvip), 24);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_confirm_same_uid_alive_handles_live_self_reaped_and_other_uid() {
        let euid = unsafe { libc::geteuid() };
        let self_pid = std::process::id() as libc::c_int;
        assert!(confirm_same_uid_alive_macos(self_pid, euid));
        if euid != 0 {
            assert!(!confirm_same_uid_alive_macos(1, euid));
        }

        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("spawn /usr/bin/true");
        let dead_pid = child.id() as libc::c_int;
        let _ = child.wait();
        assert!(!confirm_same_uid_alive_macos(dead_pid, euid));

        let err = io::Error::from_raw_os_error(libc::EPERM);
        let mut collector = ScanCollector::default();
        record_macos_perm_if_same_uid(
            dead_pid,
            euid,
            "PROC_PIDVNODEPATHINFO",
            &err,
            &mut collector,
        );
        assert_eq!(collector.finish(), ProcScanResult::Clear);

        let mut live_collector = ScanCollector::default();
        record_macos_perm_if_same_uid(
            self_pid,
            euid,
            "PROC_PIDVNODEPATHINFO",
            &err,
            &mut live_collector,
        );
        assert!(matches!(
            live_collector.finish(),
            ProcScanResult::SameUidPermissionDenied(_)
        ));
    }
}
