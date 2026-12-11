use crate::exit::GroveError;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome of an atomic no-replace file publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    Created,
    AlreadyExists,
}

/// File type classification returned by [`SafeRoot::lstat_kind`] and
/// [`SafeRoot::walk_subtree_with_kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeFileType {
    Regular,
    Dir,
    Symlink,
    Fifo,
    Socket,
    Device,
    Other,
}

/// Metadata for a single entry returned by [`SafeRoot::walk_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeEntry {
    pub rel_path: PathBuf,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub mode: u32,
    pub size: u64,
}

/// Descriptor-relative filesystem root handle pinned by `(st_dev, st_ino)`
/// and Linux `mnt_id` to prevent symlink escapes, FIFO hangs, and mount crossings.
#[derive(Debug)]
pub struct SafeRoot {
    root_path: PathBuf,
    dir_fd: OwnedFd,
    root_dev: u64,
    root_ino: u64,
    #[cfg(target_os = "linux")]
    root_mnt_id: Option<u64>,
}

impl SafeRoot {
    /// Opens `path` as a descriptor-relative root directory handle (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`)
    /// and records its device, inode, and mount identity.
    pub fn open(path: &Path) -> Result<Self, GroveError> {
        let c_path = os_str_to_cstr(path.as_os_str())?;
        let raw_fd = retry_eintr(|| unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        });
        if raw_fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let st = fstat_fd(dir_fd.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(GroveError::SafetyRefusal(format!(
                "root path is not a directory: {}",
                path.display()
            )));
        }

        #[cfg(target_os = "linux")]
        let root_mnt_id = query_mnt_id(dir_fd.as_raw_fd());

        Ok(Self {
            root_path: path.to_path_buf(),
            dir_fd,
            root_dev: stat_dev_u64(&st),
            root_ino: stat_ino_u64(&st),
            #[cfg(target_os = "linux")]
            root_mnt_id,
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn root_dev(&self) -> u64 {
        self.root_dev
    }

    pub fn root_ino(&self) -> u64 {
        self.root_ino
    }

    /// Opens a regular file beneath the root without following symlinks, crossing mounts,
    /// or blocking on special files such as FIFOs.
    pub fn open_regular_file(&self, rel: &Path) -> Result<File, GroveError> {
        let components = validate_non_empty_rel_path(rel)?;
        let owned_fd = self.open_leaf_file(&components, rel)?;
        let st = fstat_fd(owned_fd.as_raw_fd())?;
        self.verify_fd_mount(owned_fd.as_raw_fd(), &st, false, rel)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing non-regular file at {}",
                rel.display()
            )));
        }
        clear_nonblock(owned_fd.as_raw_fd())?;
        Ok(File::from(owned_fd))
    }

    /// Reads a regular file beneath the root, refusing files larger than `max_bytes`.
    pub fn read_capped(&self, rel: &Path, max_bytes: u64) -> Result<Vec<u8>, GroveError> {
        let file = self.open_regular_file(rel)?;
        let meta = file.metadata()?;
        if meta.len() > max_bytes {
            return Err(GroveError::SafetyRefusal(format!(
                "{} exceeds max read cap of {} bytes",
                rel.display(),
                max_bytes
            )));
        }
        let mut buf = Vec::with_capacity(meta.len().min(max_bytes).min(1024 * 1024) as usize);
        let limit = max_bytes.saturating_add(1);
        file.take(limit).read_to_end(&mut buf)?;
        if (buf.len() as u64) > max_bytes {
            return Err(GroveError::SafetyRefusal(format!(
                "{} exceeds max read cap of {} bytes",
                rel.display(),
                max_bytes
            )));
        }
        Ok(buf)
    }

    /// Atomically creates `rel` without overwriting an existing regular file.
    ///
    /// When `is_secret` is `true`, rejects any world permission bits (`mode & 0o007 != 0`)
    /// and calls `fchmod` so group bits such as `0o640` survive restrictive process `umask`s.
    /// When `is_secret` is `false`, masks `mode` with `0o755` without widening past `umask`.
    pub fn write_atomic_noreplace(
        &self,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        is_secret: bool,
    ) -> Result<WriteOutcome, GroveError> {
        let (outcome, sync_err) =
            self.write_atomic_noreplace_reporting_sync(rel, bytes, mode, is_secret, &[])?;
        if let Some(err) = sync_err {
            return Err(err.into());
        }
        Ok(outcome)
    }

    /// Atomically creates `rel` without overwriting an existing regular file,
    /// distinguishing post-publication directory `fsync` failure from pre-publication errors.
    ///
    /// When `WriteOutcome::Created` is returned with `Some(err)`, the file has already been
    /// published on disk and only the parent-directory `fsync` failed.
    ///
    /// Missing parent directories are created with `parent_dir_modes[i]` for the i-th parent
    /// component, or `0o755` when the slice is shorter (subject to `umask`).
    pub fn write_atomic_noreplace_reporting_sync(
        &self,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        is_secret: bool,
        parent_dir_modes: &[u32],
    ) -> Result<(WriteOutcome, Option<io::Error>), GroveError> {
        let effective_mode = validate_write_mode(mode, is_secret)?;
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.ensure_parent_dirs(parents, rel, parent_dir_modes)?;
        let leaf_cstr = os_str_to_cstr(leaf)?;

        let (tmp_cstr, mut guard) =
            self.write_staged_temp(parent_fd.as_raw_fd(), bytes, effective_mode, is_secret)?;

        let created = rename_noreplace_at(parent_fd.as_raw_fd(), &tmp_cstr, &leaf_cstr)?;
        if created {
            guard.disarm();
            let sync_err = fsync_dir_fd(parent_fd.as_raw_fd()).err();
            return Ok((WriteOutcome::Created, sync_err));
        }

        drop(guard);
        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => {
                let kind = st.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK {
                    Err(GroveError::SafetyRefusal(format!(
                        "refusing existing symlink at {}",
                        rel.display()
                    )))
                } else if kind != libc::S_IFREG {
                    Err(GroveError::SafetyRefusal(format!(
                        "refusing existing non-regular entry at {}",
                        rel.display()
                    )))
                } else {
                    Ok((WriteOutcome::AlreadyExists, None))
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                Ok((WriteOutcome::AlreadyExists, None))
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Atomically writes and replaces `rel` via a sibling staged temp file + `fsync` + `renameat`.
    pub fn write_atomic_replace(
        &self,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        is_secret: bool,
    ) -> Result<(), GroveError> {
        match self.write_atomic_replace_reporting_sync(rel, bytes, mode, is_secret)? {
            None => Ok(()),
            Some(err) => Err(err.into()),
        }
    }

    /// Atomically writes and replaces `rel` via a sibling staged temp file + `fsync` + `renameat`,
    /// distinguishing post-publication directory `fsync` failure from pre-publication errors.
    ///
    /// Returns `Ok(None)` when the replacement and parent-directory `fsync` both succeed,
    /// `Ok(Some(err))` when `renameat` already published the file on disk and only the
    /// parent-directory `fsync` failed, and `Err(...)` if the write failed before publication.
    pub fn write_atomic_replace_reporting_sync(
        &self,
        rel: &Path,
        bytes: &[u8],
        mode: u32,
        is_secret: bool,
    ) -> Result<Option<io::Error>, GroveError> {
        let effective_mode = validate_write_mode(mode, is_secret)?;
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.ensure_parent_dirs(parents, rel, &[])?;
        let leaf_cstr = os_str_to_cstr(leaf)?;

        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => {
                let kind = st.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to replace symlink at {}",
                        rel.display()
                    )));
                }
                if kind != libc::S_IFREG {
                    return Err(GroveError::SafetyRefusal(format!(
                        "refusing to replace non-regular entry at {}",
                        rel.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let (tmp_cstr, mut guard) =
            self.write_staged_temp(parent_fd.as_raw_fd(), bytes, effective_mode, is_secret)?;
        let rc = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                tmp_cstr.as_ptr(),
                parent_fd.as_raw_fd(),
                leaf_cstr.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        guard.disarm();
        match fsync_dir_fd(parent_fd.as_raw_fd()) {
            Ok(()) => Ok(None),
            Err(err) => Ok(Some(err)),
        }
    }

    /// Streams a regular file from `src_root/src_rel` into `self/dst_rel` via a staged temp
    /// file + `fsync` + `renameat`, enforcing `cap_bytes` incrementally as bytes are read so
    /// oversized/growing files fail fast without loading the payload into memory.
    #[allow(clippy::too_many_arguments)]
    pub fn stream_copy_from_root(
        &self,
        dst_rel: &Path,
        src_root: &SafeRoot,
        src_rel: &Path,
        mode: u32,
        is_secret: bool,
        running_total: &mut u64,
        cap_bytes: Option<u64>,
        cap_description: &str,
    ) -> Result<u64, GroveError> {
        let mut src_file = src_root.open_regular_file(src_rel)?;
        let effective_mode = validate_write_mode(mode, is_secret)?;
        let components = validate_non_empty_rel_path(dst_rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.ensure_parent_dirs(parents, dst_rel, &[])?;
        let leaf_cstr = os_str_to_cstr(leaf)?;

        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => ensure_regular_lstat(&st, dst_rel, "replace")?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let (tmp_cstr, copied, mut guard) = self.stream_to_staged_temp(
            parent_fd.as_raw_fd(),
            &mut src_file,
            effective_mode,
            is_secret,
            running_total,
            cap_bytes,
            cap_description,
        )?;

        let rc = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                tmp_cstr.as_ptr(),
                parent_fd.as_raw_fd(),
                leaf_cstr.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        guard.disarm();
        fsync_dir_fd(parent_fd.as_raw_fd())?;
        Ok(copied)
    }

    /// Streams a regular file from `src_root/src_rel` into `self/dst_rel` via an `O_CREAT | O_EXCL`
    /// staged temp file + `fsync` + atomic no-replace rename without overwriting existing entries.
    #[allow(clippy::too_many_arguments)]
    pub fn stream_copy_from_root_noreplace(
        &self,
        dst_rel: &Path,
        src_root: &SafeRoot,
        src_rel: &Path,
        mode: u32,
        is_secret: bool,
        running_total: &mut u64,
        cap_bytes: Option<u64>,
        cap_description: &str,
    ) -> Result<WriteOutcome, GroveError> {
        let mut src_file = src_root.open_regular_file(src_rel)?;
        let effective_mode = validate_write_mode(mode, is_secret)?;
        let components = validate_non_empty_rel_path(dst_rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.ensure_parent_dirs(parents, dst_rel, &[])?;
        let leaf_cstr = os_str_to_cstr(leaf)?;

        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => {
                ensure_regular_lstat(&st, dst_rel, "replace")?;
                return Ok(WriteOutcome::AlreadyExists);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let (tmp_cstr, _copied, mut guard) = self.stream_to_staged_temp(
            parent_fd.as_raw_fd(),
            &mut src_file,
            effective_mode,
            is_secret,
            running_total,
            cap_bytes,
            cap_description,
        )?;

        if rename_noreplace_at(parent_fd.as_raw_fd(), &tmp_cstr, &leaf_cstr)? {
            guard.disarm();
            fsync_dir_fd(parent_fd.as_raw_fd())?;
            return Ok(WriteOutcome::Created);
        }

        drop(guard);
        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => {
                ensure_regular_lstat(&st, dst_rel, "replace")?;
                Ok(WriteOutcome::AlreadyExists)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(WriteOutcome::AlreadyExists),
            Err(err) => Err(err.into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_to_staged_temp(
        &self,
        parent_fd: RawFd,
        src_file: &mut File,
        effective_mode: u32,
        is_secret: bool,
        running_total: &mut u64,
        cap_bytes: Option<u64>,
        cap_description: &str,
    ) -> Result<(CString, u64, TempFileGuard), GroveError> {
        let (tmp_cstr, mut dst_file, guard) =
            self.open_staged_temp_writer(parent_fd, effective_mode, is_secret)?;
        let mut buf = [0u8; 64 * 1024];
        let mut copied = 0u64;
        loop {
            let n = src_file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk_len = n as u64;
            *running_total = running_total.saturating_add(chunk_len);
            if let Some(cap) = cap_bytes {
                if *running_total > cap {
                    return Err(GroveError::SafetyRefusal(format!(
                        "{cap_description} ({} exceeds limit of {cap} bytes); re-run with --allow-large-rescue",
                        *running_total
                    )));
                }
            }
            dst_file.write_all(&buf[..n])?;
            copied = copied.saturating_add(chunk_len);
        }

        fsync_file_fd(dst_file.as_raw_fd())?;
        drop(dst_file);
        Ok((tmp_cstr, copied, guard))
    }

    /// Calls `fsync()` on a regular file beneath the root without following symlinks.
    pub fn fsync_regular_file(&self, rel: &Path) -> Result<(), GroveError> {
        let file = self.open_regular_file(rel)?;
        fsync_file_fd(file.as_raw_fd())?;
        Ok(())
    }

    /// Recursively `fsync()`s all subdirectories beneath the root (bottom-up) and the root itself.
    pub fn fsync_dir_tree(&self) -> Result<(), GroveError> {
        self.fsync_dir_recursive(self.dir_fd.as_raw_fd(), Path::new(""))
    }

    fn fsync_dir_recursive(&self, dir_fd: RawFd, rel_dir: &Path) -> Result<(), GroveError> {
        let mut subdirs = Vec::new();
        {
            let stream = DirStream::open_reopened(dir_fd)?;
            for entry_res in stream {
                let (name_cstr, d_type) = entry_res?;
                if is_dot_or_dotdot(&name_cstr) {
                    continue;
                }
                let is_dir = match d_type {
                    libc::DT_DIR => true,
                    libc::DT_UNKNOWN => {
                        let st = lstat_at(dir_fd, &name_cstr)?;
                        (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                    }
                    _ => false,
                };
                if is_dir {
                    subdirs.push(name_cstr);
                }
            }
        }
        subdirs.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        for name_cstr in subdirs {
            let name_os = OsStr::from_bytes(name_cstr.as_bytes());
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(name_os)
            } else {
                rel_dir.join(name_os)
            };
            let child_fd = self.open_child_dir(dir_fd, &name_cstr, false, &child_rel)?;
            self.fsync_dir_recursive(child_fd.as_raw_fd(), &child_rel)?;
        }
        fsync_dir_fd(dir_fd)?;
        Ok(())
    }

    /// Recursively removes a directory tree beneath `rel` without following symlinks
    /// or crossing mount boundaries.
    ///
    /// Calls `fchmod(dir_fd, 0o700)` on read-only directories (`0555` caches) so
    /// entries can be unlinked, and **never** calls `chmod` on regular files.
    pub fn remove_dir_all_beneath(&self, rel: &Path) -> Result<(), GroveError> {
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, target) = split_parent_leaf(&components);
        let parent_fd = self.traverse_dirs(parents, true, rel)?;
        let target_cstr = os_str_to_cstr(target)?;

        let root_dir_fd = self.open_child_dir(parent_fd.as_raw_fd(), &target_cstr, true, rel)?;

        struct RemoveFrame {
            dir_fd: OwnedFd,
            name: CString,
            scanned: bool,
            pending_subdirs: Vec<CString>,
        }

        ensure_dir_writable(root_dir_fd.as_raw_fd())?;
        let mut stack = vec![RemoveFrame {
            dir_fd: root_dir_fd,
            name: target_cstr,
            scanned: false,
            pending_subdirs: Vec::new(),
        }];

        while let Some(frame) = stack.last_mut() {
            if !frame.scanned {
                frame.scanned = true;
                let mut files_to_unlink = Vec::new();
                {
                    let stream = DirStream::open_reopened(frame.dir_fd.as_raw_fd())?;
                    for entry_res in stream {
                        let (name_cstr, d_type) = entry_res?;
                        if is_dot_or_dotdot(&name_cstr) {
                            continue;
                        }
                        let is_dir = match d_type {
                            libc::DT_DIR => true,
                            libc::DT_UNKNOWN => {
                                let st = lstat_at(frame.dir_fd.as_raw_fd(), &name_cstr)?;
                                (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                            }
                            _ => false,
                        };
                        if is_dir {
                            frame.pending_subdirs.push(name_cstr);
                        } else {
                            files_to_unlink.push(name_cstr);
                        }
                    }
                }
                for name_cstr in files_to_unlink {
                    let rc =
                        unsafe { libc::unlinkat(frame.dir_fd.as_raw_fd(), name_cstr.as_ptr(), 0) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::NotFound {
                            return Err(err.into());
                        }
                    }
                }
            }

            if let Some(sub_name) = frame.pending_subdirs.pop() {
                let sub_fd = self.open_child_dir(frame.dir_fd.as_raw_fd(), &sub_name, true, rel)?;
                ensure_dir_writable(sub_fd.as_raw_fd())?;
                stack.push(RemoveFrame {
                    dir_fd: sub_fd,
                    name: sub_name,
                    scanned: false,
                    pending_subdirs: Vec::new(),
                });
            } else {
                let finished = stack.pop().expect("non-empty removal stack");
                let enclosing_fd = stack
                    .last()
                    .map(|f| f.dir_fd.as_raw_fd())
                    .unwrap_or_else(|| parent_fd.as_raw_fd());
                drop(finished.dir_fd);
                let rc = unsafe {
                    libc::unlinkat(enclosing_fd, finished.name.as_ptr(), libc::AT_REMOVEDIR)
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::NotFound {
                        return Err(err.into());
                    }
                }
            }
        }

        Ok(())
    }

    /// Unlinks a single non-directory entry beneath `rel` without following symlinks.
    pub fn unlink_file_beneath(&self, rel: &Path) -> Result<(), GroveError> {
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.traverse_dirs(parents, true, rel)?;
        let leaf_cstr = os_str_to_cstr(leaf)?;
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_cstr.as_ptr(), 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        fsync_dir_fd(parent_fd.as_raw_fd())?;
        Ok(())
    }

    /// Descriptor-relatively moves a non-symlink directory `src_rel` beneath `src_root`
    /// to non-existent `dst_rel` beneath `self` via `renameat`, validating all parent
    /// components with `O_NOFOLLOW` and mount-boundary confinement (§4.3, §6.3).
    pub fn rename_dir_from(
        &self,
        src_root: &SafeRoot,
        src_rel: &Path,
        dst_rel: &Path,
    ) -> Result<(), GroveError> {
        let src_comps = validate_non_empty_rel_path(src_rel)?;
        let (src_parents, src_leaf) = split_parent_leaf(&src_comps);
        let src_parent_fd = src_root.traverse_dirs(src_parents, true, src_rel)?;
        let src_leaf_cstr = os_str_to_cstr(src_leaf)?;

        let src_st = lstat_at(src_parent_fd.as_raw_fd(), &src_leaf_cstr)?;
        let src_kind = src_st.st_mode & libc::S_IFMT;
        if src_kind == libc::S_IFLNK {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing symlinked source directory at {}",
                src_rel.display()
            )));
        }
        if src_kind != libc::S_IFDIR {
            return Err(GroveError::SafetyRefusal(format!(
                "expected directory at {}",
                src_rel.display()
            )));
        }

        let dst_comps = validate_non_empty_rel_path(dst_rel)?;
        let (dst_parents, dst_leaf) = split_parent_leaf(&dst_comps);
        let dst_parent_fd = self.ensure_parent_dirs(dst_parents, dst_rel, &[])?;
        let dst_leaf_cstr = os_str_to_cstr(dst_leaf)?;

        match lstat_at(dst_parent_fd.as_raw_fd(), &dst_leaf_cstr) {
            Ok(_) => {
                return Err(GroveError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("destination already exists at {}", dst_rel.display()),
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let rc = unsafe {
            libc::renameat(
                src_parent_fd.as_raw_fd(),
                src_leaf_cstr.as_ptr(),
                dst_parent_fd.as_raw_fd(),
                dst_leaf_cstr.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }

        fsync_dir_fd(src_parent_fd.as_raw_fd())?;
        fsync_dir_fd(dst_parent_fd.as_raw_fd())?;
        Ok(())
    }

    /// Reads a symlink target beneath the root without following the leaf symlink itself.
    pub fn read_symlink(&self, rel: &Path) -> Result<PathBuf, GroveError> {
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = self.traverse_dirs(parents, false, rel)?;
        let leaf_cstr = os_str_to_cstr(leaf)?;
        let st = lstat_at(parent_fd.as_raw_fd(), &leaf_cstr)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK {
            return Err(GroveError::SafetyRefusal(format!(
                "expected symlink at {}",
                rel.display()
            )));
        }

        let mut buf = vec![0u8; 256];
        loop {
            let n = unsafe {
                libc::readlinkat(
                    parent_fd.as_raw_fd(),
                    leaf_cstr.as_ptr(),
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let n = n as usize;
            if n < buf.len() {
                return Ok(PathBuf::from(OsStr::from_bytes(&buf[..n])));
            }
            if buf.len() >= 64 * 1024 {
                return Err(GroveError::SafetyRefusal(format!(
                    "symlink target exceeds 64 KiB at {}",
                    rel.display()
                )));
            }
            buf.resize(buf.len() * 2, 0);
        }
    }

    /// Inspects metadata of an entry beneath the root without following a leaf symlink.
    ///
    /// Returns `Ok(None)` if the entry (or a missing intermediate directory) does not exist.
    pub fn lstat(&self, rel: &Path) -> Result<Option<SafeEntry>, GroveError> {
        Ok(self.lstat_kind(rel)?.map(|(entry, _)| entry))
    }

    /// Inspects metadata and exact POSIX file type of an entry beneath the root without
    /// following a leaf symlink or opening special files.
    ///
    /// Returns `Ok(None)` if the entry (or a missing intermediate directory) does not exist.
    pub fn lstat_kind(&self, rel: &Path) -> Result<Option<(SafeEntry, SafeFileType)>, GroveError> {
        let components = validate_non_empty_rel_path(rel)?;
        let (parents, leaf) = split_parent_leaf(&components);
        let parent_fd = match self.traverse_dirs(parents, false, rel) {
            Ok(fd) => fd,
            Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let leaf_cstr = os_str_to_cstr(leaf)?;
        match lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
            Ok(st) => {
                let file_type = stat_file_type(&st);
                let entry = SafeEntry {
                    rel_path: rel.to_path_buf(),
                    is_dir: file_type == SafeFileType::Dir,
                    is_symlink: file_type == SafeFileType::Symlink,
                    mode: stat_mode_u32(&st) & 0o7777,
                    size: st.st_size as u64,
                };
                Ok(Some((entry, file_type)))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Walks all entries (including regular files, directories, symlinks, and special files
    /// such as FIFOs, sockets, and devices) beneath `rel_dir` without following symlinks,
    /// opening special files, or crossing mount boundaries.
    pub fn walk_subtree_with_kind<F>(
        &self,
        rel_dir: &Path,
        mut prune: F,
    ) -> Result<Vec<(SafeEntry, SafeFileType)>, GroveError>
    where
        F: FnMut(&Path, SafeFileType) -> Result<bool, GroveError>,
    {
        let components = validate_rel_path(rel_dir)?;
        let mut results = Vec::new();
        if components.is_empty() {
            self.walk_dir_typed(
                self.dir_fd.as_raw_fd(),
                Path::new(""),
                &mut prune,
                &mut results,
            )?;
        } else {
            let start_fd = self.traverse_dirs(&components, false, rel_dir)?;
            let mut normalized_rel = PathBuf::new();
            for comp in &components {
                normalized_rel.push(comp);
            }
            self.walk_dir_typed(
                start_fd.as_raw_fd(),
                &normalized_rel,
                &mut prune,
                &mut results,
            )?;
        }
        Ok(results)
    }

    fn walk_dir_typed<F>(
        &self,
        dir_fd: RawFd,
        rel_dir: &Path,
        prune: &mut F,
        results: &mut Vec<(SafeEntry, SafeFileType)>,
    ) -> Result<(), GroveError>
    where
        F: FnMut(&Path, SafeFileType) -> Result<bool, GroveError>,
    {
        let mut names = Vec::new();
        {
            let stream = DirStream::open_reopened(dir_fd)?;
            for entry_res in stream {
                let (name_cstr, _d_type) = entry_res?;
                if is_dot_or_dotdot(&name_cstr) {
                    continue;
                }
                names.push(name_cstr);
            }
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        for name_cstr in names {
            let name_os = OsStr::from_bytes(name_cstr.as_bytes());
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(name_os)
            } else {
                rel_dir.join(name_os)
            };

            let st = match lstat_at(dir_fd, &name_cstr) {
                Ok(st) => st,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };

            let file_type = stat_file_type(&st);
            let mode = stat_mode_u32(&st) & 0o7777;
            let size = st.st_size as u64;

            if prune(&child_rel, file_type)? {
                continue;
            }

            match file_type {
                SafeFileType::Dir => {
                    if stat_dev_u64(&st) != self.root_dev {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing mount boundary crossing at {}",
                            child_rel.display()
                        )));
                    }
                    let child_fd = self.open_child_dir(dir_fd, &name_cstr, false, &child_rel)?;
                    results.push((
                        SafeEntry {
                            rel_path: child_rel.clone(),
                            is_dir: true,
                            is_symlink: false,
                            mode,
                            size,
                        },
                        SafeFileType::Dir,
                    ));
                    self.walk_dir_typed(child_fd.as_raw_fd(), &child_rel, prune, results)?;
                }
                SafeFileType::Regular => {
                    if stat_dev_u64(&st) != self.root_dev {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing mount boundary crossing at {}",
                            child_rel.display()
                        )));
                    }
                    results.push((
                        SafeEntry {
                            rel_path: child_rel,
                            is_dir: false,
                            is_symlink: false,
                            mode,
                            size,
                        },
                        SafeFileType::Regular,
                    ));
                }
                SafeFileType::Symlink
                | SafeFileType::Fifo
                | SafeFileType::Socket
                | SafeFileType::Device
                | SafeFileType::Other => {
                    results.push((
                        SafeEntry {
                            rel_path: child_rel,
                            is_dir: false,
                            is_symlink: file_type == SafeFileType::Symlink,
                            mode,
                            size,
                        },
                        file_type,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Walks all regular files, symlinks, and non-pruned directories beneath the root,
    /// enforcing mount confinement and never following symlinks.
    pub fn walk_files(&self, prune: &dyn Fn(&Path) -> bool) -> Result<Vec<SafeEntry>, GroveError> {
        self.walk_files_with_kind(&|rel, _is_dir| prune(rel))
    }

    /// Walks all regular files, symlinks, and non-pruned directories beneath the root,
    /// passing `(rel_path, is_dir)` to `prune`, enforcing mount confinement and never
    /// following symlinks.
    pub fn walk_files_with_kind(
        &self,
        prune: &dyn Fn(&Path, bool) -> bool,
    ) -> Result<Vec<SafeEntry>, GroveError> {
        let mut results = Vec::new();
        self.walk_dir(self.dir_fd.as_raw_fd(), Path::new(""), prune, &mut results)?;
        Ok(results)
    }

    fn walk_dir(
        &self,
        dir_fd: RawFd,
        rel_dir: &Path,
        prune: &dyn Fn(&Path, bool) -> bool,
        results: &mut Vec<SafeEntry>,
    ) -> Result<(), GroveError> {
        let mut names = Vec::new();
        {
            let stream = DirStream::open_reopened(dir_fd)?;
            for entry_res in stream {
                let (name_cstr, _d_type) = entry_res?;
                if is_dot_or_dotdot(&name_cstr) {
                    continue;
                }
                names.push(name_cstr);
            }
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        for name_cstr in names {
            let name_os = OsStr::from_bytes(name_cstr.as_bytes());
            let child_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(name_os)
            } else {
                rel_dir.join(name_os)
            };

            let st = match lstat_at(dir_fd, &name_cstr) {
                Ok(st) => st,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };

            let kind = st.st_mode & libc::S_IFMT;
            let mode = stat_mode_u32(&st) & 0o7777;
            let size = st.st_size as u64;

            match kind {
                libc::S_IFDIR => {
                    if prune(&child_rel, true) {
                        continue;
                    }
                    if stat_dev_u64(&st) != self.root_dev {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing mount boundary crossing at {}",
                            child_rel.display()
                        )));
                    }
                    let child_fd = self.open_child_dir(dir_fd, &name_cstr, false, &child_rel)?;
                    results.push(SafeEntry {
                        rel_path: child_rel.clone(),
                        is_dir: true,
                        is_symlink: false,
                        mode,
                        size,
                    });
                    self.walk_dir(child_fd.as_raw_fd(), &child_rel, prune, results)?;
                }
                libc::S_IFLNK => {
                    if prune(&child_rel, false) {
                        continue;
                    }
                    results.push(SafeEntry {
                        rel_path: child_rel,
                        is_dir: false,
                        is_symlink: true,
                        mode,
                        size,
                    });
                }
                libc::S_IFREG => {
                    if prune(&child_rel, false) {
                        continue;
                    }
                    if stat_dev_u64(&st) != self.root_dev {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing mount boundary crossing at {}",
                            child_rel.display()
                        )));
                    }
                    results.push(SafeEntry {
                        rel_path: child_rel,
                        is_dir: false,
                        is_symlink: false,
                        mode,
                        size,
                    });
                }
                _ => {
                    // Skip special files (FIFOs, sockets, devices) during directory walks.
                }
            }
        }
        Ok(())
    }

    fn traverse_dirs(
        &self,
        parents: &[OsString],
        require_mnt_id_on_fallback: bool,
        full_rel: &Path,
    ) -> Result<OwnedFd, GroveError> {
        let mut cur_fd = dup_cloexec(self.dir_fd.as_raw_fd())?;
        for comp in parents {
            let c_comp = os_str_to_cstr(comp)?;
            cur_fd = self.open_child_dir(
                cur_fd.as_raw_fd(),
                &c_comp,
                require_mnt_id_on_fallback,
                full_rel,
            )?;
        }
        Ok(cur_fd)
    }

    fn ensure_parent_dirs(
        &self,
        parents: &[OsString],
        full_rel: &Path,
        dir_modes: &[u32],
    ) -> Result<OwnedFd, GroveError> {
        let mut cur_fd = dup_cloexec(self.dir_fd.as_raw_fd())?;
        for (idx, comp) in parents.iter().enumerate() {
            let dir_mode = dir_modes.get(idx).copied().unwrap_or(0o755);
            let c_comp = os_str_to_cstr(comp)?;
            match self.open_child_dir(cur_fd.as_raw_fd(), &c_comp, false, full_rel) {
                Ok(next_fd) => {
                    cur_fd = next_fd;
                }
                Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                    let rc = unsafe {
                        libc::mkdirat(
                            cur_fd.as_raw_fd(),
                            c_comp.as_ptr(),
                            dir_mode as libc::mode_t,
                        )
                    };
                    if rc < 0 {
                        let mk_err = io::Error::last_os_error();
                        if mk_err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(mk_err.into());
                        }
                    } else {
                        fsync_dir_fd(cur_fd.as_raw_fd())?;
                    }
                    cur_fd = self.open_child_dir(cur_fd.as_raw_fd(), &c_comp, false, full_rel)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(cur_fd)
    }

    fn open_child_dir(
        &self,
        parent_fd: RawFd,
        name: &CStr,
        require_mnt_id_on_fallback: bool,
        rel_for_err: &Path,
    ) -> Result<OwnedFd, GroveError> {
        #[cfg(target_os = "macos")]
        let open_flags =
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC;
        #[cfg(not(target_os = "macos"))]
        let open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

        #[cfg(target_os = "linux")]
        {
            match unsafe { openat2_beneath(parent_fd, name, open_flags) } {
                Openat2Outcome::Opened(fd) => {
                    let st = fstat_fd(fd.as_raw_fd())?;
                    self.verify_fd_mount(fd.as_raw_fd(), &st, false, rel_for_err)?;
                    return Ok(fd);
                }
                Openat2Outcome::Err(err) => {
                    return Err(map_dir_open_err(parent_fd, name, err, rel_for_err));
                }
                Openat2Outcome::Fallback => {}
            }
        }

        let raw_fd = retry_eintr(|| unsafe { libc::openat(parent_fd, name.as_ptr(), open_flags) });
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(map_dir_open_err(parent_fd, name, err, rel_for_err));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let st = fstat_fd(fd.as_raw_fd())?;
        self.verify_fd_mount(fd.as_raw_fd(), &st, require_mnt_id_on_fallback, rel_for_err)?;
        Ok(fd)
    }

    fn open_leaf_file(&self, components: &[OsString], rel: &Path) -> Result<OwnedFd, GroveError> {
        #[cfg(target_os = "macos")]
        let open_flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC;
        #[cfg(not(target_os = "macos"))]
        let open_flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;

        #[cfg(target_os = "linux")]
        {
            let joined = join_components_bytes(components);
            let c_joined = CString::new(joined)
                .map_err(|_| GroveError::SafetyRefusal("path contains NUL byte".into()))?;
            match unsafe { openat2_beneath(self.dir_fd.as_raw_fd(), &c_joined, open_flags) } {
                Openat2Outcome::Opened(fd) => return Ok(fd),
                Openat2Outcome::Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENXIO) | Some(libc::EOPNOTSUPP)
                    ) => {}
                Openat2Outcome::Err(err) => {
                    return Err(map_leaf_open_err(err, rel));
                }
                Openat2Outcome::Fallback => {}
            }
        }

        let (parents, leaf) = split_parent_leaf(components);
        let parent_fd = self.traverse_dirs(parents, false, rel)?;
        let leaf_cstr = os_str_to_cstr(leaf)?;

        let raw_fd = retry_eintr(|| unsafe {
            libc::openat(parent_fd.as_raw_fd(), leaf_cstr.as_ptr(), open_flags)
        });
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::ENXIO) | Some(libc::EOPNOTSUPP)
            ) {
                if let Ok(st) = lstat_at(parent_fd.as_raw_fd(), &leaf_cstr) {
                    let kind = st.st_mode & libc::S_IFMT;
                    if kind == libc::S_IFLNK {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing to follow symlink at {}",
                            rel.display()
                        )));
                    }
                    if kind != libc::S_IFREG {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing non-regular file at {}",
                            rel.display()
                        )));
                    }
                }
            }
            return Err(map_leaf_open_err(err, rel));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    fn verify_fd_mount(
        &self,
        fd: RawFd,
        st: &libc::stat,
        require_mnt_id: bool,
        rel_for_err: &Path,
    ) -> Result<(), GroveError> {
        if stat_dev_u64(st) != self.root_dev {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing mount boundary crossing at {}",
                rel_for_err.display()
            )));
        }

        #[cfg(target_os = "linux")]
        {
            match (self.root_mnt_id, query_mnt_id(fd)) {
                (Some(expected), Some(actual)) => {
                    if actual != expected {
                        return Err(GroveError::SafetyRefusal(format!(
                            "refusing mount boundary crossing at {}",
                            rel_for_err.display()
                        )));
                    }
                }
                _ if require_mnt_id => {
                    return Err(GroveError::SafetyRefusal(format!(
                        "cannot verify mount boundary at {}",
                        rel_for_err.display()
                    )));
                }
                _ => {}
            }
        }

        #[cfg(not(target_os = "linux"))]
        let _ = (fd, require_mnt_id);

        Ok(())
    }

    fn open_staged_temp_writer(
        &self,
        parent_fd: RawFd,
        effective_mode: u32,
        is_secret: bool,
    ) -> Result<(CString, File, TempFileGuard), GroveError> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".grove-tmp.{pid}.{seq}");
            let tmp_cstr = CString::new(tmp_name)
                .map_err(|_| GroveError::Operational("invalid temp filename".into()))?;
            let raw_fd = retry_eintr(|| unsafe {
                libc::openat(
                    parent_fd,
                    tmp_cstr.as_ptr(),
                    libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_WRONLY
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    effective_mode as libc::c_uint,
                )
            });
            if raw_fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(err.into());
            }

            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let guard = TempFileGuard {
                parent_fd,
                name: tmp_cstr.clone(),
                armed: true,
            };

            if is_secret {
                let rc = unsafe { libc::fchmod(owned.as_raw_fd(), effective_mode as libc::mode_t) };
                if rc < 0 {
                    return Err(io::Error::last_os_error().into());
                }
            }

            return Ok((tmp_cstr, File::from(owned), guard));
        }

        Err(GroveError::Operational(
            "failed to allocate unique temp filename after 64 attempts".into(),
        ))
    }

    fn write_staged_temp(
        &self,
        parent_fd: RawFd,
        bytes: &[u8],
        effective_mode: u32,
        is_secret: bool,
    ) -> Result<(CString, TempFileGuard), GroveError> {
        let (tmp_cstr, mut file, guard) =
            self.open_staged_temp_writer(parent_fd, effective_mode, is_secret)?;
        file.write_all(bytes)?;
        fsync_file_fd(file.as_raw_fd())?;
        drop(file);
        Ok((tmp_cstr, guard))
    }
}

/// Validates a relative path pre-syscall across all platforms, rejecting `..`,
/// leading `/`, prefix components, backslashes, NUL bytes, and empty paths.
///
/// Accepts `"."` and resolves it to an empty component vector (`vec![]`) so
/// root-relative config entries such as `[hydrate] dirs = ["."]` validate cleanly.
pub fn validate_rel_path(rel: &Path) -> Result<Vec<OsString>, GroveError> {
    let raw = rel.as_os_str().as_bytes();
    if raw.is_empty() {
        return Err(GroveError::SafetyRefusal("empty relative path".into()));
    }
    if raw.contains(&0) {
        return Err(GroveError::SafetyRefusal("path contains NUL byte".into()));
    }
    if raw.contains(&b'\\') {
        return Err(GroveError::SafetyRefusal(format!(
            "path contains backslash: {}",
            rel.display()
        )));
    }

    let mut out = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => out.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(GroveError::SafetyRefusal(format!(
                    "path contains parent directory traversal (..): {}",
                    rel.display()
                )));
            }
            Component::RootDir => {
                return Err(GroveError::SafetyRefusal(format!(
                    "path must be relative, got absolute path: {}",
                    rel.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(GroveError::SafetyRefusal(format!(
                    "path contains disallowed prefix component: {}",
                    rel.display()
                )));
            }
        }
    }
    Ok(out)
}

fn validate_non_empty_rel_path(rel: &Path) -> Result<Vec<OsString>, GroveError> {
    let components = validate_rel_path(rel)?;
    if components.is_empty() {
        return Err(GroveError::SafetyRefusal(format!(
            "path must name a child entry beneath root: {}",
            rel.display()
        )));
    }
    Ok(components)
}

fn ensure_regular_lstat(st: &libc::stat, rel: &Path, verb: &str) -> Result<(), GroveError> {
    let kind = st.st_mode & libc::S_IFMT;
    if kind == libc::S_IFLNK {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to {verb} symlink at {}",
            rel.display()
        )));
    }
    if kind != libc::S_IFREG {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing to {verb} non-regular entry at {}",
            rel.display()
        )));
    }
    Ok(())
}

fn validate_write_mode(mode: u32, is_secret: bool) -> Result<u32, GroveError> {
    if is_secret {
        if (mode & 0o007) != 0 {
            return Err(GroveError::SafetyRefusal(format!(
                "refusing world-accessible secret mode {:04o}",
                mode & 0o7777
            )));
        }
        Ok(mode & 0o770)
    } else {
        Ok(mode & 0o755)
    }
}

fn split_parent_leaf(components: &[OsString]) -> (&[OsString], &OsStr) {
    let (leaf, parents) = components
        .split_last()
        .expect("validated non-empty component slice");
    (parents, leaf.as_os_str())
}

fn os_str_to_cstr(s: &OsStr) -> Result<CString, GroveError> {
    CString::new(s.as_bytes())
        .map_err(|_| GroveError::SafetyRefusal("path contains NUL byte".into()))
}

fn retry_eintr<F>(mut op: F) -> libc::c_int
where
    F: FnMut() -> libc::c_int,
{
    loop {
        let rc = op();
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

#[cfg(target_os = "linux")]
fn retry_syscall_eintr<F>(mut op: F) -> libc::c_long
where
    F: FnMut() -> libc::c_long,
{
    loop {
        let rc = op();
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

fn dup_cloexec(fd: RawFd) -> Result<OwnedFd, GroveError> {
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup_fd) })
}

fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe { libc::fstat(fd, &mut st) });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn lstat_at(dir_fd: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe {
        libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
    });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn ensure_dir_writable(dir_fd: RawFd) -> io::Result<()> {
    let st = fstat_fd(dir_fd)?;
    if (st.st_mode & 0o700) != 0o700 {
        let rc = unsafe { libc::fchmod(dir_fd, 0o700) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn clear_nonblock(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) != 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn fsync_file_fd(fd: RawFd) -> io::Result<()> {
    let rc = retry_eintr(|| unsafe { libc::fsync(fd) });
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fsync_dir_fd(fd: RawFd) -> io::Result<()> {
    let rc = retry_eintr(|| unsafe { libc::fsync(fd) });
    if rc < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOTSUP)) {
            return Ok(());
        }
        Err(err)
    } else {
        Ok(())
    }
}

fn map_dir_open_err(parent_fd: RawFd, name: &CStr, err: io::Error, rel: &Path) -> GroveError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => {
            GroveError::SafetyRefusal(format!("refusing to follow symlink at {}", rel.display()))
        }
        Some(libc::EXDEV) => GroveError::SafetyRefusal(format!(
            "refusing mount boundary crossing at {}",
            rel.display()
        )),
        Some(libc::ENOTDIR) => {
            if let Ok(st) = lstat_at(parent_fd, name) {
                if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                    return GroveError::SafetyRefusal(format!(
                        "refusing to follow symlink at {}",
                        rel.display()
                    ));
                }
            }
            GroveError::Io(err)
        }
        _ => GroveError::Io(err),
    }
}

fn map_leaf_open_err(err: io::Error, rel: &Path) -> GroveError {
    match err.raw_os_error() {
        Some(libc::ELOOP) => {
            GroveError::SafetyRefusal(format!("refusing to follow symlink at {}", rel.display()))
        }
        Some(libc::EXDEV) => GroveError::SafetyRefusal(format!(
            "refusing mount boundary crossing at {}",
            rel.display()
        )),
        _ => GroveError::Io(err),
    }
}

fn rename_noreplace_at(parent_fd: RawFd, tmp: &CStr, leaf: &CStr) -> Result<bool, GroveError> {
    #[cfg(target_os = "macos")]
    {
        let rc = unsafe {
            libc::renameatx_np(
                parent_fd,
                tmp.as_ptr(),
                parent_fd,
                leaf.as_ptr(),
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
                linkat_unlink_fallback(parent_fd, tmp, leaf)
            }
            _ => Err(err.into()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let rc = retry_syscall_eintr(|| unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parent_fd,
                tmp.as_ptr(),
                parent_fd,
                leaf.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        });
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EEXIST) => Ok(false),
            Some(libc::ENOSYS)
            | Some(libc::EINVAL)
            | Some(libc::EOPNOTSUPP)
            | Some(libc::EPERM) => linkat_unlink_fallback(parent_fd, tmp, leaf),
            _ => Err(err.into()),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        linkat_unlink_fallback(parent_fd, tmp, leaf)
    }
}

fn linkat_unlink_fallback(parent_fd: RawFd, tmp: &CStr, leaf: &CStr) -> Result<bool, GroveError> {
    let rc = unsafe { libc::linkat(parent_fd, tmp.as_ptr(), parent_fd, leaf.as_ptr(), 0) };
    if rc == 0 {
        let unlink_rc = unsafe { libc::unlinkat(parent_fd, tmp.as_ptr(), 0) };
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

fn is_dot_or_dotdot(name: &CStr) -> bool {
    matches!(name.to_bytes(), b"." | b"..")
}

struct TempFileGuard {
    parent_fd: RawFd,
    name: CString,
    armed: bool,
}

impl TempFileGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            unsafe {
                libc::unlinkat(self.parent_fd, self.name.as_ptr(), 0);
            }
        }
    }
}

struct DirStream {
    ptr: *mut libc::DIR,
}

impl DirStream {
    fn open_reopened(dir_fd: RawFd) -> io::Result<Self> {
        // Re-open "." to get an independent open file description positioned at offset 0
        // instead of sharing dir_fd's seek cursor via fcntl(F_DUPFD_CLOEXEC).
        let fresh_fd = retry_eintr(|| unsafe {
            libc::openat(
                dir_fd,
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        });
        if fresh_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let ptr = unsafe { libc::fdopendir(fresh_fd) };
        if ptr.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(fresh_fd);
            }
            return Err(err);
        }
        Ok(Self { ptr })
    }
}

impl Iterator for DirStream {
    type Item = io::Result<(CString, u8)>;

    fn next(&mut self) -> Option<Self::Item> {
        unsafe {
            clear_errno();
            let entry = libc::readdir(self.ptr);
            if entry.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) == 0 {
                    None
                } else {
                    Some(Err(err))
                }
            } else {
                let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_owned();
                let d_type = (*entry).d_type;
                Some(Ok((name, d_type)))
            }
        }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.ptr);
        }
    }
}

fn stat_file_type(st: &libc::stat) -> SafeFileType {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => SafeFileType::Regular,
        libc::S_IFDIR => SafeFileType::Dir,
        libc::S_IFLNK => SafeFileType::Symlink,
        libc::S_IFIFO => SafeFileType::Fifo,
        libc::S_IFSOCK => SafeFileType::Socket,
        libc::S_IFBLK | libc::S_IFCHR => SafeFileType::Device,
        _ => SafeFileType::Other,
    }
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

unsafe fn clear_errno() {
    #[cfg(target_os = "macos")]
    {
        *libc::__error() = 0;
    }
    #[cfg(target_os = "linux")]
    {
        *libc::__errno_location() = 0;
    }
}

#[cfg(target_os = "linux")]
enum Openat2Outcome {
    Opened(OwnedFd),
    Fallback,
    Err(io::Error),
}

#[cfg(target_os = "linux")]
unsafe fn openat2_beneath(dir_fd: RawFd, path: &CStr, flags: libc::c_int) -> Openat2Outcome {
    let mut how: libc::open_how = std::mem::zeroed();
    how.flags = u64::from(flags as libc::c_uint);
    how.mode = 0;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = retry_syscall_eintr(|| {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd,
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    });
    if fd >= 0 {
        return Openat2Outcome::Opened(OwnedFd::from_raw_fd(fd as RawFd));
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EPERM)) {
        Openat2Outcome::Fallback
    } else {
        Openat2Outcome::Err(err)
    }
}

#[cfg(target_os = "linux")]
fn join_components_bytes(components: &[OsString]) -> Vec<u8> {
    let mut joined = Vec::new();
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 {
            joined.push(b'/');
        }
        joined.extend_from_slice(comp.as_bytes());
    }
    joined
}

#[cfg(target_os = "linux")]
fn query_mnt_id(fd: RawFd) -> Option<u64> {
    let empty = b"\0";
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = retry_syscall_eintr(|| unsafe {
        libc::syscall(
            libc::SYS_statx,
            fd,
            empty.as_ptr().cast::<libc::c_char>(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stx as *mut libc::statx,
        )
    });
    if rc == 0 && (stx.stx_mask & libc::STATX_MNT_ID) != 0 {
        return Some(stx.stx_mnt_id);
    }
    let fdinfo_path = format!("/proc/self/fdinfo/{fd}");
    let contents = std::fs::read_to_string(fdinfo_path).ok()?;
    parse_mnt_id_from_fdinfo(&contents)
}

#[allow(dead_code)]
fn parse_mnt_id_from_fdinfo(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:") {
            return rest.trim().parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{fstat_fd, parse_mnt_id_from_fdinfo, validate_write_mode, SafeRoot};
    use crate::exit::GroveError;
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use tempfile::TempDir;

    #[test]
    fn parses_mnt_id_from_proc_fdinfo_output() {
        let sample = "pos:\t0\nflags:\t02100000\nmnt_id:\t42\nino:\t12345\n";
        assert_eq!(parse_mnt_id_from_fdinfo(sample), Some(42));
        assert_eq!(
            parse_mnt_id_from_fdinfo("pos:\t0\nflags:\t02100000\n"),
            None
        );
    }

    #[test]
    fn validate_write_mode_enforces_secret_and_non_secret_masks() {
        assert_eq!(validate_write_mode(0o600, true).unwrap(), 0o600);
        assert_eq!(validate_write_mode(0o640, true).unwrap(), 0o640);
        assert!(matches!(
            validate_write_mode(0o644, true),
            Err(GroveError::SafetyRefusal(_))
        ));
        assert!(matches!(
            validate_write_mode(0o601, true),
            Err(GroveError::SafetyRefusal(_))
        ));
        assert_eq!(validate_write_mode(0o777, false).unwrap(), 0o755);
        assert_eq!(validate_write_mode(0o666, false).unwrap(), 0o644);
    }

    #[test]
    fn verify_fd_mount_refuses_device_mismatch() {
        let temp = TempDir::new().unwrap();
        let mut safe = SafeRoot::open(temp.path()).unwrap();
        let st = fstat_fd(safe.dir_fd.as_raw_fd()).unwrap();
        safe.root_dev = safe.root_dev.wrapping_add(1);
        let err = safe
            .verify_fd_mount(safe.dir_fd.as_raw_fd(), &st, false, Path::new("sub"))
            .unwrap_err();
        assert!(matches!(err, GroveError::SafetyRefusal(_)));
    }
}
