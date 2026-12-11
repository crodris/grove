use crate::config::GroveHome;
use crate::exit::GroveError;
use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;

const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_millis(200);
const MAX_LOCK_IDENTITY_RETRIES: usize = 32;

/// Canonical global lock ordering ranks (§5.3).
///
/// Commands acquiring multiple locks must acquire them in strictly ascending
/// `LockRank` order, and multiple [`LockRank::Worktree`] locks in strictly
/// ascending lock-key order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LockRank {
    Config = 1,
    Worktree = 2,
    Saved = 5,
    Slots = 6,
    QuarantinePrune = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum WorktreeLockKey {
    DevIno(u64, u64),
    Stable([u8; 16]),
}

impl fmt::Display for WorktreeLockKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DevIno(dev, ino) => write!(f, "({dev}, {ino})"),
            Self::Stable(id) => write!(f, "id-{}", crate::digest_to_hex(id)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldKey {
    token: u64,
    rank: LockRank,
    worktree_key: Option<WorktreeLockKey>,
}

#[derive(Debug, Default)]
struct LockTracker {
    next_token: u64,
    held: Vec<HeldKey>,
}

impl LockTracker {
    fn check_order(
        &self,
        rank: LockRank,
        worktree_key: Option<WorktreeLockKey>,
    ) -> Result<(), GroveError> {
        if rank == LockRank::Worktree && worktree_key.is_none() {
            return Err(GroveError::Operational(
                "worktree lock requires worktree identity".into(),
            ));
        }

        for held in &self.held {
            if rank < held.rank {
                return Err(GroveError::Operational(format!(
                    "lock order violation: cannot acquire {:?} ({}) while holding {:?} ({})",
                    rank, rank as u8, held.rank, held.rank as u8
                )));
            }
            if rank == held.rank {
                if rank == LockRank::Worktree {
                    let new_id = worktree_key.expect("checked above");
                    let held_id = held.worktree_key.expect("worktree lock always has id");
                    if new_id <= held_id {
                        return Err(GroveError::Operational(format!(
                            "lock order violation: cannot acquire Worktree {new_id} while holding Worktree {held_id}"
                        )));
                    }
                } else {
                    return Err(GroveError::Operational(format!(
                        "lock order violation: cannot acquire {:?} ({}) while already holding {:?} ({})",
                        rank, rank as u8, held.rank, held.rank as u8
                    )));
                }
            }
        }
        Ok(())
    }

    fn register(
        &mut self,
        rank: LockRank,
        worktree_key: Option<WorktreeLockKey>,
    ) -> Result<u64, GroveError> {
        self.check_order(rank, worktree_key)?;
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        self.held.push(HeldKey {
            token,
            rank,
            worktree_key,
        });
        Ok(token)
    }

    fn release(&mut self, token: u64) {
        if let Some(idx) = self.held.iter().position(|k| k.token == token) {
            self.held.swap_remove(idx);
        }
    }
}

/// Manages persistent lockfiles under `$GROVE_HOME/locks/` and enforces
/// canonical [`LockRank`] ordering across all live [`HeldLock`] guards (§5.3).
#[derive(Debug, Clone)]
pub struct LockManager {
    locks_dir: PathBuf,
    tracker: Arc<Mutex<LockTracker>>,
}

impl LockManager {
    pub fn new(locks_dir: PathBuf) -> Self {
        Self {
            locks_dir,
            tracker: Arc::new(Mutex::new(LockTracker::default())),
        }
    }

    pub fn from_home(home: &GroveHome) -> Self {
        Self::new(home.locks_dir())
    }

    pub fn locks_dir(&self) -> &Path {
        &self.locks_dir
    }

    pub fn config_lock_path(&self) -> PathBuf {
        self.locks_dir.join("config.lock")
    }

    pub fn worktree_lock_path(&self, dev: u64, ino: u64) -> PathBuf {
        self.locks_dir.join(format!("worktree-{dev}-{ino}.lock"))
    }

    /// Computes the stable, reconstruction-invariant rank-2 worktree lockfile path
    /// (`worktree-id-<32hex>.lock`) for `gitdir`, keyed on `(parent_dev, parent_ino, normalized_basename)`.
    pub fn worktree_lock_path_for_gitdir(&self, gitdir: &Path) -> Result<PathBuf, GroveError> {
        let (path, _) = self.resolve_stable_worktree_lock(gitdir)?;
        Ok(path)
    }

    pub fn saved_lock_path(&self, repo_id: &str) -> Result<PathBuf, GroveError> {
        validate_lock_segment(repo_id)?;
        Ok(self.locks_dir.join(format!("saved-{repo_id}.lock")))
    }

    pub fn slots_lock_path(&self) -> PathBuf {
        self.locks_dir.join("slots.lock")
    }

    pub fn quarantine_prune_lock_path(&self) -> PathBuf {
        self.locks_dir.join("quarantine-prune.lock")
    }

    /// Acquires rank-1 `config.lock`.
    pub fn acquire_config(&self, deadline: Option<Instant>) -> Result<HeldLock, GroveError> {
        let path = self.config_lock_path();
        self.acquire_with_key_and_deadline(LockRank::Config, &path, None, deadline)
    }

    /// Acquires rank-2 `worktree-<dev>-<ino>.lock`.
    pub fn acquire_worktree(
        &self,
        dev: u64,
        ino: u64,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let path = self.worktree_lock_path(dev, ino);
        self.acquire_with_key_and_deadline(
            LockRank::Worktree,
            &path,
            Some(WorktreeLockKey::DevIno(dev, ino)),
            deadline,
        )
    }

    /// Resolves a stable parent-anchored worktree lock identity for `gitdir` and acquires its
    /// rank-2 worktree lock (`worktree-id-<32hex>.lock`).
    pub fn acquire_worktree_path(
        &self,
        gitdir: &Path,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let (lock_path, stable_id) = self.resolve_stable_worktree_lock(gitdir)?;
        self.acquire_with_key_and_deadline(
            LockRank::Worktree,
            &lock_path,
            Some(WorktreeLockKey::Stable(stable_id)),
            deadline,
        )
    }

    /// Non-blocking `try_lock` for a rank-2 worktree lock (creating the lockfile if absent).
    /// Returns `Ok(None)` if another process currently holds the lock.
    pub fn try_acquire_worktree_path(&self, gitdir: &Path) -> Result<Option<HeldLock>, GroveError> {
        let (lock_path, stable_id) = self.resolve_stable_worktree_lock(gitdir)?;
        self.try_acquire_with_key(
            LockRank::Worktree,
            &lock_path,
            Some(WorktreeLockKey::Stable(stable_id)),
            true,
        )
    }

    /// Non-creating `try_lock` for an existing rank-2 worktree lock (for read-only / `--dry-run` paths).
    /// Returns `Ok(None)` if the lockfile does not exist or is currently contended.
    pub fn try_acquire_existing_worktree_path(
        &self,
        gitdir: &Path,
    ) -> Result<Option<HeldLock>, GroveError> {
        let (lock_path, stable_id) = self.resolve_stable_worktree_lock(gitdir)?;
        self.try_acquire_with_key(
            LockRank::Worktree,
            &lock_path,
            Some(WorktreeLockKey::Stable(stable_id)),
            false,
        )
    }

    /// Acquires rank-5 `saved-<repo-id>.lock`.
    pub fn acquire_saved(
        &self,
        repo_id: &str,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let path = self.saved_lock_path(repo_id)?;
        self.acquire_with_key_and_deadline(LockRank::Saved, &path, None, deadline)
    }

    /// Acquires rank-6 `slots.lock`.
    pub fn acquire_slots(&self, deadline: Option<Instant>) -> Result<HeldLock, GroveError> {
        let path = self.slots_lock_path();
        self.acquire_with_key_and_deadline(LockRank::Slots, &path, None, deadline)
    }

    /// Acquires rank-7 `quarantine-prune.lock`, serializing quarantine `PreRename` publication
    /// against stale-slot pruning without inverting `Worktree (2) -> Slots (6)` lock order.
    pub fn acquire_quarantine_prune(
        &self,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let path = self.quarantine_prune_lock_path();
        self.acquire_with_key_and_deadline(LockRank::QuarantinePrune, &path, None, deadline)
    }

    /// Acquires an exclusive lock on `lock_path` while enforcing canonical lock ordering
    /// and polling `try_lock_exclusive` with 10ms → 200ms exponential backoff up to `deadline`.
    pub fn acquire_with_deadline(
        &self,
        rank: LockRank,
        lock_path: &Path,
        worktree_id: Option<(u64, u64)>,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        self.acquire_with_key_and_deadline(
            rank,
            lock_path,
            worktree_id.map(|(dev, ino)| WorktreeLockKey::DevIno(dev, ino)),
            deadline,
        )
    }

    /// Non-creating best-effort lock attempt for read-only / `--dry-run` paths (§5.2).
    ///
    /// Returns `Ok(None)` if `lock_path` does not exist or is currently contended,
    /// never creating new lockfiles.
    pub fn try_acquire_existing(
        &self,
        rank: LockRank,
        lock_path: &Path,
        worktree_id: Option<(u64, u64)>,
    ) -> Result<Option<HeldLock>, GroveError> {
        self.try_acquire_with_key(
            rank,
            lock_path,
            worktree_id.map(|(dev, ino)| WorktreeLockKey::DevIno(dev, ino)),
            false,
        )
    }

    fn resolve_stable_worktree_lock(
        &self,
        gitdir: &Path,
    ) -> Result<(PathBuf, [u8; 16]), GroveError> {
        let id = match resolve_stable_lock_anchor(gitdir)? {
            StableLockAnchor::WorktreeUnderCommonDir { common_dir, name } => {
                let common_meta = std::fs::metadata(&common_dir)
                    .map_err(|err| map_gitdir_resolve_err(&common_dir, err))?;
                if !common_meta.is_dir() {
                    return Err(GroveError::SafetyRefusal(format!(
                        "worktree common directory is not a directory: {}",
                        common_dir.display()
                    )));
                }
                let case_insensitive = is_dir_case_insensitive(&common_dir)?;
                let normalized_name = normalize_lock_leaf(&name, case_insensitive);
                compute_common_dir_worktree_lock_id(
                    common_meta.dev(),
                    common_meta.ino(),
                    &normalized_name,
                )
            }
            StableLockAnchor::ParentAndLeaf { parent_dir, leaf } => {
                let parent_meta = std::fs::metadata(&parent_dir)
                    .map_err(|err| map_gitdir_resolve_err(&parent_dir, err))?;
                if !parent_meta.is_dir() {
                    return Err(GroveError::SafetyRefusal(format!(
                        "worktree gitdir parent is not a directory: {}",
                        parent_dir.display()
                    )));
                }
                let case_insensitive = is_dir_case_insensitive(&parent_dir)?;
                let normalized_leaf = normalize_lock_leaf(&leaf, case_insensitive);
                compute_stable_worktree_lock_id(
                    parent_meta.dev(),
                    parent_meta.ino(),
                    &normalized_leaf,
                )
            }
        };
        let path = self
            .locks_dir
            .join(format!("worktree-id-{}.lock", crate::digest_to_hex(id)));
        Ok((path, id))
    }

    fn acquire_with_key_and_deadline(
        &self,
        rank: LockRank,
        lock_path: &Path,
        worktree_key: Option<WorktreeLockKey>,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        // Validate rank order before touching the filesystem or blocking.
        {
            let guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.check_order(rank, worktree_key)?;
        }

        let mut file = open_lock_file(lock_path, true)?;
        let mut backoff = INITIAL_BACKOFF;
        let mut identity_retries = 0usize;

        loop {
            match file.try_lock_exclusive() {
                Ok(()) => match verify_locked_file_identity(&file, lock_path) {
                    Ok(LockedFileIdentity::Matched) => {
                        return self.register_and_wrap(file, lock_path, rank, worktree_key);
                    }
                    Ok(LockedFileIdentity::UnlinkedOrReplaced) => {
                        let _ = file.unlock();
                        drop(file);
                        identity_retries += 1;
                        if identity_retries >= MAX_LOCK_IDENTITY_RETRIES {
                            return Err(GroveError::Operational(format!(
                                "lockfile {} changed repeatedly during acquisition",
                                lock_path.display()
                            )));
                        }
                        if let Some(dl) = deadline {
                            if Instant::now() >= dl {
                                return Err(GroveError::Operational(format!(
                                    "timed out waiting for lock {}",
                                    lock_path.display()
                                )));
                            }
                        }
                        file = open_lock_file(lock_path, true)?;
                        continue;
                    }
                    Err(err) => {
                        let _ = file.unlock();
                        return Err(err);
                    }
                },
                Err(err) if is_lock_contended(&err) => {
                    if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            return Err(GroveError::Operational(format!(
                                "timed out waiting for lock {}",
                                lock_path.display()
                            )));
                        }
                        let remaining = dl.saturating_duration_since(now);
                        std::thread::sleep(backoff.min(remaining));
                    } else {
                        std::thread::sleep(backoff);
                    }
                    backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
                }
                Err(err) => {
                    return Err(GroveError::Operational(format!(
                        "failed to lock {}: {err}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    fn try_acquire_with_key(
        &self,
        rank: LockRank,
        lock_path: &Path,
        worktree_key: Option<WorktreeLockKey>,
        create: bool,
    ) -> Result<Option<HeldLock>, GroveError> {
        {
            let guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.check_order(rank, worktree_key)?;
        }

        for _ in 0..MAX_LOCK_IDENTITY_RETRIES {
            let file = match open_lock_file(lock_path, create) {
                Ok(f) => f,
                Err(GroveError::Io(err)) if !create && err.kind() == io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(err) => return Err(err),
            };

            match file.try_lock_exclusive() {
                Ok(()) => match verify_locked_file_identity(&file, lock_path) {
                    Ok(LockedFileIdentity::Matched) => {
                        return self
                            .register_and_wrap(file, lock_path, rank, worktree_key)
                            .map(Some);
                    }
                    Ok(LockedFileIdentity::UnlinkedOrReplaced) => {
                        let _ = file.unlock();
                        drop(file);
                        continue;
                    }
                    Err(err) => {
                        let _ = file.unlock();
                        return Err(err);
                    }
                },
                Err(err) if is_lock_contended(&err) => return Ok(None),
                Err(err) => {
                    return Err(GroveError::Operational(format!(
                        "failed to lock {}: {err}",
                        lock_path.display()
                    )));
                }
            }
        }

        Err(GroveError::Operational(format!(
            "lockfile {} changed repeatedly during acquisition",
            lock_path.display()
        )))
    }

    fn register_and_wrap(
        &self,
        file: File,
        lock_path: &Path,
        rank: LockRank,
        worktree_key: Option<WorktreeLockKey>,
    ) -> Result<HeldLock, GroveError> {
        let token = {
            let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            match guard.register(rank, worktree_key) {
                Ok(token) => token,
                Err(err) => {
                    let _ = file.unlock();
                    return Err(err);
                }
            }
        };
        Ok(HeldLock {
            file,
            path: lock_path.to_path_buf(),
            rank,
            worktree_key,
            token,
            tracker: Arc::clone(&self.tracker),
        })
    }
}

/// Active exclusive lock guard. Releases the `flock` and its rank registration on drop.
/// Persistent lockfiles are never unlinked on drop (§5.3).
#[derive(Debug)]
pub struct HeldLock {
    file: File,
    path: PathBuf,
    rank: LockRank,
    worktree_key: Option<WorktreeLockKey>,
    token: u64,
    tracker: Arc<Mutex<LockTracker>>,
}

impl HeldLock {
    pub const fn rank(&self) -> LockRank {
        self.rank
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn worktree_id(&self) -> Option<(u64, u64)> {
        match self.worktree_key {
            Some(WorktreeLockKey::DevIno(dev, ino)) => Some((dev, ino)),
            _ => None,
        }
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.release(self.token);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StableLockAnchor {
    WorktreeUnderCommonDir { common_dir: PathBuf, name: OsString },
    ParentAndLeaf { parent_dir: PathBuf, leaf: OsString },
}

fn anchor_from_canonical_parent_and_leaf(parent_dir: PathBuf, leaf: OsString) -> StableLockAnchor {
    if parent_dir.file_name() == Some(OsStr::new("worktrees")) {
        if let Some(common_dir) = parent_dir.parent() {
            if !common_dir.as_os_str().is_empty() {
                return StableLockAnchor::WorktreeUnderCommonDir {
                    common_dir: common_dir.to_path_buf(),
                    name: leaf,
                };
            }
        }
    }
    StableLockAnchor::ParentAndLeaf { parent_dir, leaf }
}

fn resolve_stable_lock_anchor(gitdir: &Path) -> Result<StableLockAnchor, GroveError> {
    match std::fs::canonicalize(gitdir) {
        Ok(canon) => {
            let (canon_parent, leaf) = split_canonical_parent_and_leaf(&canon, gitdir)?;
            Ok(anchor_from_canonical_parent_and_leaf(canon_parent, leaf))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Do not silently lock a parent/name when `gitdir` itself is a broken symlink.
            if let Ok(lmeta) = std::fs::symlink_metadata(gitdir) {
                if lmeta.file_type().is_symlink() {
                    return Err(GroveError::Io(err));
                }
            }
            let leaf = gitdir.file_name().ok_or_else(|| {
                GroveError::SafetyRefusal(format!(
                    "worktree gitdir path has no leaf component: {}",
                    gitdir.display()
                ))
            })?;
            let raw_parent = match gitdir.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            match std::fs::canonicalize(raw_parent) {
                Ok(canon_parent) => Ok(anchor_from_canonical_parent_and_leaf(
                    canon_parent,
                    leaf.to_os_string(),
                )),
                Err(parent_err) if parent_err.kind() == io::ErrorKind::NotFound => {
                    // Reject broken symlink at `worktrees` parent directory as well.
                    if let Ok(lmeta) = std::fs::symlink_metadata(raw_parent) {
                        if lmeta.file_type().is_symlink() {
                            return Err(GroveError::Io(parent_err));
                        }
                    }
                    // Git 2.38+ can remove `<common_dir>/worktrees` after pruning the last
                    // linked worktree; anchor on canonical `<common_dir>` when `raw_parent`
                    // has the `<common_dir>/worktrees` layout.
                    if raw_parent.file_name() == Some(OsStr::new("worktrees")) {
                        let raw_common = match raw_parent.parent() {
                            Some(gp) if !gp.as_os_str().is_empty() => gp,
                            _ => Path::new("."),
                        };
                        let canon_common = std::fs::canonicalize(raw_common)
                            .map_err(|common_err| map_gitdir_resolve_err(raw_common, common_err))?;
                        return Ok(StableLockAnchor::WorktreeUnderCommonDir {
                            common_dir: canon_common,
                            name: leaf.to_os_string(),
                        });
                    }
                    Err(map_gitdir_resolve_err(raw_parent, parent_err))
                }
                Err(parent_err) => Err(map_gitdir_resolve_err(raw_parent, parent_err)),
            }
        }
        Err(err) => Err(map_gitdir_resolve_err(gitdir, err)),
    }
}

fn split_canonical_parent_and_leaf(
    canon: &Path,
    orig: &Path,
) -> Result<(PathBuf, OsString), GroveError> {
    let leaf = canon.file_name().ok_or_else(|| {
        GroveError::SafetyRefusal(format!(
            "worktree gitdir path has no leaf component: {}",
            orig.display()
        ))
    })?;
    let parent = match canon.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((parent, leaf.to_os_string()))
}

fn map_gitdir_resolve_err(path: &Path, err: io::Error) -> GroveError {
    if crate::is_access_or_rofs(&err) {
        GroveError::Operational(format!("cannot stat {}: {err}", path.display()))
    } else {
        GroveError::Io(err)
    }
}

fn is_dir_case_insensitive(dir: &Path) -> Result<bool, GroveError> {
    #[cfg(target_os = "macos")]
    {
        let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| GroveError::SafetyRefusal("path contains NUL byte".into()))?;
        let rc = unsafe { libc::pathconf(c_path.as_ptr(), libc::_PC_CASE_SENSITIVE) };
        Ok(rc == 0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dir;
        Ok(false)
    }
}

fn normalize_lock_leaf(leaf: &OsStr, case_insensitive: bool) -> Vec<u8> {
    if !case_insensitive {
        return leaf.as_bytes().to_vec();
    }
    match leaf.to_str() {
        Some(s) => s.nfc().collect::<String>().to_lowercase().into_bytes(),
        None => leaf.as_bytes().iter().map(u8::to_ascii_lowercase).collect(),
    }
}

fn compute_common_dir_worktree_lock_id(
    common_dev: u64,
    common_ino: u64,
    normalized_name: &[u8],
) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"grove-worktree-lock-v2\0");
    hasher.update(common_dev.to_le_bytes());
    hasher.update(common_ino.to_le_bytes());
    hasher.update(b"worktrees\0");
    hasher.update((normalized_name.len() as u64).to_le_bytes());
    hasher.update(normalized_name);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn compute_stable_worktree_lock_id(
    parent_dev: u64,
    parent_ino: u64,
    normalized_leaf: &[u8],
) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"grove-worktree-lock-v1\0");
    hasher.update(parent_dev.to_le_bytes());
    hasher.update(parent_ino.to_le_bytes());
    hasher.update((normalized_leaf.len() as u64).to_le_bytes());
    hasher.update(normalized_leaf);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockedFileIdentity {
    Matched,
    UnlinkedOrReplaced,
}

fn verify_locked_file_identity(
    file: &File,
    lock_path: &Path,
) -> Result<LockedFileIdentity, GroveError> {
    let fd_meta = file.metadata()?;
    let path_meta = match std::fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(LockedFileIdentity::UnlinkedOrReplaced);
        }
        Err(err) => return Err(map_open_lock_err(lock_path, err)),
    };
    if path_meta.file_type().is_symlink() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing symlinked lockfile {}",
            lock_path.display()
        )));
    }
    if !path_meta.is_file() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-regular lockfile {}",
            lock_path.display()
        )));
    }
    if fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino() {
        Ok(LockedFileIdentity::Matched)
    } else {
        Ok(LockedFileIdentity::UnlinkedOrReplaced)
    }
}

fn validate_lock_segment(segment: &str) -> Result<(), GroveError> {
    if segment.is_empty()
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains('\0')
        || segment == "."
        || segment == ".."
    {
        return Err(GroveError::SafetyRefusal(format!(
            "invalid lock identifier segment: `{segment}`"
        )));
    }
    Ok(())
}

fn open_lock_file(lock_path: &Path, create: bool) -> Result<File, GroveError> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(err)
            if !create
                && (err.kind() == io::ErrorKind::PermissionDenied
                    || matches!(
                        err.raw_os_error(),
                        Some(libc::EACCES | libc::EPERM | libc::EROFS)
                    )) =>
        {
            // Read-only sandboxes / `chmod a-w` lockfiles can still be inspected and
            // `flock(2)`-checked via an `O_RDONLY` descriptor without writing any bytes.
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(lock_path)
                .map_err(|ro_err| map_open_lock_err(lock_path, ro_err))?
        }
        Err(err) => return Err(map_open_lock_err(lock_path, err)),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(GroveError::SafetyRefusal(format!(
            "refusing non-regular lockfile {}",
            lock_path.display()
        )));
    }

    Ok(file)
}

fn map_open_lock_err(lock_path: &Path, err: io::Error) -> GroveError {
    if err.raw_os_error() == Some(libc::ELOOP) {
        return GroveError::SafetyRefusal(format!(
            "refusing symlinked lockfile {}",
            lock_path.display()
        ));
    }
    if crate::is_access_or_rofs(&err) {
        return GroveError::Operational(format!(
            "cannot open lockfile {}: {err}",
            lock_path.display()
        ));
    }
    GroveError::Io(err)
}

fn is_lock_contended(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock
        || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        || err.raw_os_error() == Some(libc::EAGAIN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn stable_worktree_lock_survives_gitdir_delete_recreate_and_symlink_aliases() {
        let tmp = TempDir::new().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical root");
        let home = GroveHome::ensure_initialized_at(root.join("grove-home")).expect("init home");
        let locks1 = LockManager::from_home(&home);
        let locks2 = LockManager::from_home(&home);

        let worktrees_dir = root.join("repo/.git/worktrees");
        fs::create_dir_all(&worktrees_dir).expect("mkdir worktrees");
        let gd1 = worktrees_dir.join("wt1");
        let gd2 = worktrees_dir.join("wt2");
        fs::create_dir_all(&gd1).expect("mkdir gd1");
        fs::create_dir_all(&gd2).expect("mkdir gd2");

        let alias_parent = root.join("worktrees-alias");
        symlink(&worktrees_dir, &alias_parent).expect("symlink parent");
        let aliased_gd1 = alias_parent.join("wt1");

        let lock_path_before = locks1
            .worktree_lock_path_for_gitdir(&gd1)
            .expect("lock path before");
        assert_eq!(
            lock_path_before,
            locks1
                .worktree_lock_path_for_gitdir(&aliased_gd1)
                .expect("lock path via symlinked parent"),
            "symlinked parent alias must resolve to identical lockfile"
        );
        assert_ne!(
            lock_path_before,
            locks1
                .worktree_lock_path_for_gitdir(&gd2)
                .expect("lock path gd2"),
            "independent worktrees must use separate lockfiles"
        );

        let held1 = locks1
            .acquire_worktree_path(&gd1, None)
            .expect("acquire gd1 lock");
        assert_eq!(held1.path(), lock_path_before);

        // Delete gd1 and recreate with a new inode: lock must stay contended!
        fs::remove_dir_all(&gd1).expect("delete gd1");
        assert_eq!(
            locks2
                .worktree_lock_path_for_gitdir(&gd1)
                .expect("lock path while missing"),
            lock_path_before,
            "missing gitdir with existing parent must resolve to identical lockfile"
        );
        assert!(
            locks2
                .try_acquire_worktree_path(&gd1)
                .expect("try_acquire while missing")
                .is_none(),
            "held lock must still contend while gitdir is deleted"
        );

        // Recreate gd1 (potentially different inode, plus write sentinel to avoid inode reuse).
        let placeholder = worktrees_dir.join("placeholder");
        fs::create_dir_all(&placeholder).expect("mkdir placeholder");
        fs::create_dir_all(&gd1).expect("recreate gd1");

        assert!(
            locks2
                .try_acquire_worktree_path(&gd1)
                .expect("try_acquire after recreate")
                .is_none(),
            "held lock must still contend after gitdir is recreated with new inode"
        );
        assert!(locks2
            .try_acquire_existing_worktree_path(&gd1)
            .expect("try_acquire_existing after recreate")
            .is_none());

        // Independent second worktree remains independently lockable.
        let held2 = locks2
            .try_acquire_worktree_path(&gd2)
            .expect("try_acquire gd2")
            .expect("gd2 must remain independently lockable");
        drop(held2);
        drop(held1);

        // After releasing held1, peer acquires gd1 cleanly.
        let reacquired = locks2
            .try_acquire_worktree_path(&gd1)
            .expect("try_acquire after release")
            .expect("lock must be acquirable once released");
        drop(reacquired);

        // Missing gitdir whose parent ALSO does not exist must still fail cleanly.
        let missing_parent = root.join("no-such-parent/wt-missing");
        assert!(locks1.acquire_worktree_path(&missing_parent, None).is_err());

        // Same-process ordering for independent stable worktree locks enforces strictly ascending order.
        let path_a = locks1.worktree_lock_path_for_gitdir(&gd1).unwrap();
        let path_b = locks1.worktree_lock_path_for_gitdir(&gd2).unwrap();
        let (first, second) = if path_a < path_b {
            (&gd1, &gd2)
        } else {
            (&gd2, &gd1)
        };
        let _lk_first = locks1
            .acquire_worktree_path(first, None)
            .expect("acquire lower key");
        let _lk_second = locks1
            .acquire_worktree_path(second, None)
            .expect("acquire higher key");
        drop(_lk_second);
        drop(_lk_first);

        let _lk_high = locks1
            .acquire_worktree_path(second, None)
            .expect("acquire higher key first");
        let desc_err = locks1
            .acquire_worktree_path(first, None)
            .expect_err("descending stable worktree lock order must fail");
        assert!(desc_err.to_string().contains("lock order violation"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn case_insensitive_apfs_normalizes_worktree_lock_basename() {
        let tmp = TempDir::new().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical root");
        let home = GroveHome::ensure_initialized_at(root.join("grove-home")).expect("init home");
        let locks = LockManager::from_home(&home);
        let worktrees_dir = root.join("repo/.git/worktrees");
        fs::create_dir_all(&worktrees_dir).expect("mkdir worktrees");

        if is_dir_case_insensitive(&worktrees_dir).expect("pathconf check") {
            let upper = worktrees_dir.join("WtCase");
            let lower = worktrees_dir.join("wtcase");
            fs::create_dir_all(&upper).expect("mkdir WtCase");
            assert_eq!(
                locks.worktree_lock_path_for_gitdir(&upper).unwrap(),
                locks.worktree_lock_path_for_gitdir(&lower).unwrap(),
                "case-insensitive APFS must map WtCase and wtcase to identical lockfile"
            );
        }
    }

    #[test]
    fn sole_worktree_lock_remains_stable_when_worktrees_parent_dir_removed_and_recreated() {
        let tmp = TempDir::new().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical root");
        let home = GroveHome::ensure_initialized_at(root.join("grove-home")).expect("init home");
        let locks1 = LockManager::from_home(&home);
        let locks2 = LockManager::from_home(&home);

        let common_dir = root.join("repo/.git");
        let worktrees_dir = common_dir.join("worktrees");
        let only_wt = worktrees_dir.join("only-wt");
        let other_wt = worktrees_dir.join("other-wt");
        fs::create_dir_all(&only_wt).expect("mkdir only-wt");

        let lock_path_before = locks1
            .worktree_lock_path_for_gitdir(&only_wt)
            .expect("lock path before");
        let other_path_before = locks1
            .worktree_lock_path_for_gitdir(&other_wt)
            .expect("other lock path before");
        assert_ne!(
            lock_path_before, other_path_before,
            "distinct worktree names must keep distinct lockfiles"
        );

        let wt_lock = locks1
            .acquire_worktree_path(&only_wt, None)
            .expect("acquire only-wt lock");
        let orig_worktrees_ino = fs::metadata(&worktrees_dir).expect("stat worktrees").ino();

        // Simulate Git 2.38+ `git worktree prune` deleting both `only-wt` AND `.git/worktrees`.
        fs::remove_dir_all(&worktrees_dir).expect("remove entire worktrees dir");
        assert!(!only_wt.exists());
        assert!(!worktrees_dir.exists());

        assert_eq!(
            locks2
                .worktree_lock_path_for_gitdir(&only_wt)
                .expect("resolve while worktrees dir absent"),
            lock_path_before,
            "removing entire worktrees dir must not change worktree lock key"
        );
        assert!(
            locks2
                .try_acquire_worktree_path(&only_wt)
                .expect("try_acquire while worktrees absent")
                .is_none(),
            "held lock must stay contended while worktrees dir is absent"
        );

        // Recreate `.git/worktrees` and `only-wt` with brand-new inodes.
        // Filesystems such as ext4 reuse a freed inode number at once, so keep creating
        // directories until the recreated `.git/worktrees` really has a new inode.
        for n in 0..64 {
            fs::create_dir_all(common_dir.join(format!("inode-bump-{n}"))).expect("bump inode");
            fs::create_dir_all(&worktrees_dir).expect("recreate worktrees dir");
            if fs::metadata(&worktrees_dir)
                .expect("stat recreated worktrees")
                .ino()
                != orig_worktrees_ino
            {
                break;
            }
            fs::remove_dir(&worktrees_dir).expect("retry with a fresh inode");
        }
        let new_worktrees_ino = fs::metadata(&worktrees_dir)
            .expect("stat recreated worktrees")
            .ino();
        assert_ne!(
            new_worktrees_ino, orig_worktrees_ino,
            "recreated worktrees dir must have a fresh inode"
        );
        for n in 0..64 {
            fs::create_dir_all(worktrees_dir.join(format!("inode-bump-leaf-{n}")))
                .expect("bump leaf inode");
        }
        fs::create_dir_all(&only_wt).expect("recreate only-wt");

        assert_eq!(
            locks2
                .worktree_lock_path_for_gitdir(&only_wt)
                .expect("resolve after recreate"),
            lock_path_before,
            "recreated worktrees + only-wt must keep exact same lock path"
        );
        assert!(
            locks2
                .try_acquire_worktree_path(&only_wt)
                .expect("try_acquire after recreate")
                .is_none(),
            "held lock must remain contended after recreating worktrees dir with new inodes"
        );
        assert!(locks2
            .try_acquire_existing_worktree_path(&only_wt)
            .expect("try_acquire_existing after recreate")
            .is_none());

        // Different registration name remains independently lockable.
        let other_guard = locks2
            .try_acquire_worktree_path(&other_wt)
            .expect("try_acquire other-wt")
            .expect("other-wt must remain independently lockable");
        drop(other_guard);

        // Broken symlink at `worktrees` or `only-wt` must be rejected even when target is absent.
        let broken_parent_root = root.join("broken-repo/.git");
        fs::create_dir_all(&broken_parent_root).expect("mkdir broken-repo .git");
        symlink(
            root.join("nonexistent-worktrees"),
            broken_parent_root.join("worktrees"),
        )
        .expect("broken worktrees symlink");
        assert!(locks1
            .worktree_lock_path_for_gitdir(&broken_parent_root.join("worktrees/wt"))
            .is_err());

        drop(wt_lock);
        let reacquired = locks2
            .try_acquire_worktree_path(&only_wt)
            .expect("reacquire after drop")
            .expect("only-wt must be acquirable after guard dropped");
        drop(reacquired);
    }
}
