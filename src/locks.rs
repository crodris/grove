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
        let (canon_parent, leaf) = resolve_canonical_parent_and_leaf(gitdir)?;
        let parent_meta = std::fs::metadata(&canon_parent)
            .map_err(|err| map_gitdir_resolve_err(&canon_parent, err))?;
        let case_insensitive = is_dir_case_insensitive(&canon_parent)?;
        let normalized_leaf = normalize_lock_leaf(&leaf, case_insensitive);
        let id =
            compute_stable_worktree_lock_id(parent_meta.dev(), parent_meta.ino(), &normalized_leaf);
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

        let file = open_lock_file(lock_path, true)?;
        let mut backoff = INITIAL_BACKOFF;

        loop {
            match file.try_lock_exclusive() {
                Ok(()) => {
                    return self.register_and_wrap(file, lock_path, rank, worktree_key);
                }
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

        let file = match open_lock_file(lock_path, create) {
            Ok(f) => f,
            Err(GroveError::Io(err)) if !create && err.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };

        match file.try_lock_exclusive() {
            Ok(()) => self
                .register_and_wrap(file, lock_path, rank, worktree_key)
                .map(Some),
            Err(err) if is_lock_contended(&err) => Ok(None),
            Err(err) => Err(GroveError::Operational(format!(
                "failed to lock {}: {err}",
                lock_path.display()
            ))),
        }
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

fn resolve_canonical_parent_and_leaf(gitdir: &Path) -> Result<(PathBuf, OsString), GroveError> {
    match std::fs::canonicalize(gitdir) {
        Ok(canon) => split_canonical_parent_and_leaf(&canon, gitdir),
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
            let canon_parent = std::fs::canonicalize(raw_parent)
                .map_err(|parent_err| map_gitdir_resolve_err(raw_parent, parent_err))?;
            Ok((canon_parent, leaf.to_os_string()))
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
}
