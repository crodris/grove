use crate::config::GroveHome;
use crate::exit::GroveError;
use fs2::FileExt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_millis(200);

/// Canonical global lock ordering ranks (§5.3).
///
/// Commands acquiring multiple locks must acquire them in strictly ascending
/// `LockRank` order, and multiple [`LockRank::Worktree`] locks in strictly
/// ascending `(st_dev, st_ino)` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LockRank {
    Config = 1,
    Worktree = 2,
    Saved = 5,
    Slots = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeldKey {
    token: u64,
    rank: LockRank,
    worktree_id: Option<(u64, u64)>,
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
        worktree_id: Option<(u64, u64)>,
    ) -> Result<(), GroveError> {
        if rank == LockRank::Worktree && worktree_id.is_none() {
            return Err(GroveError::Operational(
                "worktree lock requires (st_dev, st_ino) identity".into(),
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
                    let new_id = worktree_id.expect("checked above");
                    let held_id = held.worktree_id.expect("worktree lock always has id");
                    if new_id <= held_id {
                        return Err(GroveError::Operational(format!(
                            "lock order violation: cannot acquire Worktree ({}, {}) while holding Worktree ({}, {})",
                            new_id.0, new_id.1, held_id.0, held_id.1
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
        worktree_id: Option<(u64, u64)>,
    ) -> Result<u64, GroveError> {
        self.check_order(rank, worktree_id)?;
        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1);
        self.held.push(HeldKey {
            token,
            rank,
            worktree_id,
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
        self.acquire_with_deadline(LockRank::Config, &path, None, deadline)
    }

    /// Acquires rank-2 `worktree-<dev>-<ino>.lock`.
    pub fn acquire_worktree(
        &self,
        dev: u64,
        ino: u64,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let path = self.worktree_lock_path(dev, ino);
        self.acquire_with_deadline(LockRank::Worktree, &path, Some((dev, ino)), deadline)
    }

    /// Resolves `(st_dev, st_ino)` for `gitdir` and acquires its rank-2 worktree lock.
    pub fn acquire_worktree_path(
        &self,
        gitdir: &Path,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let meta = std::fs::metadata(gitdir).map_err(|err| {
            if crate::is_access_or_rofs(&err) {
                GroveError::Operational(format!("cannot stat {}: {err}", gitdir.display()))
            } else {
                GroveError::Io(err)
            }
        })?;
        self.acquire_worktree(meta.dev(), meta.ino(), deadline)
    }

    /// Non-blocking `try_lock` for a rank-2 worktree lock (creating the lockfile if absent).
    /// Returns `Ok(None)` if another process currently holds the lock.
    pub fn try_acquire_worktree_path(&self, gitdir: &Path) -> Result<Option<HeldLock>, GroveError> {
        let meta = std::fs::metadata(gitdir).map_err(|err| {
            if crate::is_access_or_rofs(&err) {
                GroveError::Operational(format!("cannot stat {}: {err}", gitdir.display()))
            } else {
                GroveError::Io(err)
            }
        })?;
        let dev = meta.dev();
        let ino = meta.ino();
        let lock_path = self.worktree_lock_path(dev, ino);
        {
            let guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.check_order(LockRank::Worktree, Some((dev, ino)))?;
        }
        let file = open_lock_file(&lock_path, true)?;
        match file.try_lock_exclusive() {
            Ok(()) => self
                .register_and_wrap(file, &lock_path, LockRank::Worktree, Some((dev, ino)))
                .map(Some),
            Err(err) if is_lock_contended(&err) => Ok(None),
            Err(err) => Err(GroveError::Operational(format!(
                "failed to lock {}: {err}",
                lock_path.display()
            ))),
        }
    }

    /// Acquires rank-5 `saved-<repo-id>.lock`.
    pub fn acquire_saved(
        &self,
        repo_id: &str,
        deadline: Option<Instant>,
    ) -> Result<HeldLock, GroveError> {
        let path = self.saved_lock_path(repo_id)?;
        self.acquire_with_deadline(LockRank::Saved, &path, None, deadline)
    }

    /// Acquires rank-6 `slots.lock`.
    pub fn acquire_slots(&self, deadline: Option<Instant>) -> Result<HeldLock, GroveError> {
        let path = self.slots_lock_path();
        self.acquire_with_deadline(LockRank::Slots, &path, None, deadline)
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
        // Validate rank order before touching the filesystem or blocking.
        {
            let guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.check_order(rank, worktree_id)?;
        }

        let file = open_lock_file(lock_path, true)?;
        let mut backoff = INITIAL_BACKOFF;

        loop {
            match file.try_lock_exclusive() {
                Ok(()) => {
                    return self.register_and_wrap(file, lock_path, rank, worktree_id);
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
        {
            let guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            guard.check_order(rank, worktree_id)?;
        }

        let file = match open_lock_file(lock_path, false) {
            Ok(f) => f,
            Err(GroveError::Io(err)) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };

        match file.try_lock_exclusive() {
            Ok(()) => self
                .register_and_wrap(file, lock_path, rank, worktree_id)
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
        worktree_id: Option<(u64, u64)>,
    ) -> Result<HeldLock, GroveError> {
        let token = {
            let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
            match guard.register(rank, worktree_id) {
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
            worktree_id,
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
    worktree_id: Option<(u64, u64)>,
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
        self.worktree_id
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.release(self.token);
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
