use grove::exit::GroveError;
use grove::safe_fs::{validate_rel_path, SafeEntry, SafeRoot, WriteOutcome};
use std::ffi::{CString, OsString};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tempfile::TempDir;

static UMASK_LOCK: Mutex<()> = Mutex::new(());

struct UmaskGuard {
    previous: libc::mode_t,
}

impl UmaskGuard {
    fn set(new_mask: libc::mode_t) -> Self {
        let previous = unsafe { libc::umask(new_mask) };
        Self { previous }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.previous);
        }
    }
}

fn mode_bits(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn rejects_parent_dir_absolute_backslash_and_nul_before_syscall() {
    for bad in [
        "../outside/.env.local",
        "a/../b",
        "..",
        "/etc/passwd",
        "/",
        "a\\b",
        "\\secret",
        "",
    ] {
        let err = validate_rel_path(Path::new(bad)).unwrap_err();
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for {bad:?}, got {err:?}"
        );
    }

    let nul_os = unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(b"a\0b") };
    let err = validate_rel_path(Path::new(nul_os)).unwrap_err();
    assert!(matches!(err, GroveError::SafetyRefusal(_)));

    assert_eq!(
        validate_rel_path(Path::new(".")).unwrap(),
        Vec::<OsString>::new()
    );
    assert_eq!(
        validate_rel_path(Path::new("./apps/web/.env.local")).unwrap(),
        vec![
            OsString::from("apps"),
            OsString::from("web"),
            OsString::from(".env.local"),
        ]
    );
    assert_eq!(
        validate_rel_path(Path::new("..env")).unwrap(),
        vec![OsString::from("..env")]
    );

    let temp = TempDir::new().unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join(".env.local"), b"SECRET=1\n").unwrap();

    let root_dir = temp.path().join("worktree");
    fs::create_dir_all(&root_dir).unwrap();
    let safe = SafeRoot::open(&root_dir).unwrap();

    assert!(matches!(
        safe.open_regular_file(Path::new("../outside/.env.local")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.read_capped(Path::new("/etc/passwd"), 1024),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.write_atomic_noreplace(Path::new("../outside/pwned"), b"x", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(!outside.join("pwned").exists());
    assert!(matches!(
        safe.write_atomic_replace(Path::new("a\\b"), b"x", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.remove_dir_all_beneath(Path::new(".")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.remove_dir_all_beneath(Path::new("../outside")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(outside.join(".env.local").exists());
}

#[test]
fn rejects_symlink_at_leaf_and_parent_component() {
    let temp = TempDir::new().unwrap();
    let external = temp.path().join("external");
    let root_dir = temp.path().join("root");
    fs::create_dir_all(&external).unwrap();
    fs::create_dir_all(root_dir.join("public")).unwrap();
    fs::write(external.join("secret"), b"TOP_SECRET\n").unwrap();

    symlink(&external, root_dir.join("link_dir")).unwrap();
    symlink(root_dir.join("public"), root_dir.join("internal_link")).unwrap();
    symlink(external.join("secret"), root_dir.join("leaf_link")).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();

    assert!(matches!(
        safe.open_regular_file(Path::new("link_dir/secret")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.write_atomic_noreplace(Path::new("link_dir/.env"), b"A=1", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(!external.join(".env").exists());

    assert!(matches!(
        safe.write_atomic_noreplace(Path::new("internal_link/.env"), b"A=1", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(!root_dir.join("public/.env").exists());

    assert!(matches!(
        safe.open_regular_file(Path::new("leaf_link")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.write_atomic_noreplace(Path::new("leaf_link"), b"OVERWRITE", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.write_atomic_replace(Path::new("leaf_link"), b"OVERWRITE", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert_eq!(fs::read(external.join("secret")).unwrap(), b"TOP_SECRET\n");

    assert!(matches!(
        safe.remove_dir_all_beneath(Path::new("link_dir")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(external.join("secret").exists());
}

#[test]
fn rejects_fifo_without_hanging() {
    let temp = TempDir::new().unwrap();
    let root_dir = temp.path().join("root");
    fs::create_dir_all(&root_dir).unwrap();

    let pipe_path = root_dir.join("pipe");
    let c_pipe = CString::new(pipe_path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_pipe.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let sock_path = root_dir.join("sock");
    let _listener = UnixListener::bind(&sock_path).unwrap();

    fs::create_dir_all(root_dir.join("subdir")).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();

    let start = Instant::now();
    let pipe_res = safe.open_regular_file(Path::new("pipe"));
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "opening FIFO blocked for too long"
    );
    assert!(matches!(pipe_res, Err(GroveError::SafetyRefusal(_))));

    assert!(matches!(
        safe.open_regular_file(Path::new("sock")),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(matches!(
        safe.open_regular_file(Path::new("subdir")),
        Err(GroveError::SafetyRefusal(_))
    ));
}

#[test]
fn write_atomic_noreplace_preserves_concurrent_file_and_applies_secret_mode() {
    let _lock = UMASK_LOCK.lock().unwrap();
    let temp = TempDir::new().unwrap();
    let root_dir = temp.path().join("root");
    fs::create_dir_all(&root_dir).unwrap();
    let safe = SafeRoot::open(&root_dir).unwrap();

    // World-readable secret modes must be refused pre-write without creating parent dirs.
    assert!(matches!(
        safe.write_atomic_noreplace(Path::new("blocked/.env"), b"X=1", 0o644, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert!(!root_dir.join("blocked").exists());
    assert!(matches!(
        safe.write_atomic_replace(Path::new("blocked/.env"), b"X=1", 0o601, true),
        Err(GroveError::SafetyRefusal(_))
    ));

    // Secret 0o600 write creates missing parents and writes exact bytes.
    let outcome = safe
        .write_atomic_noreplace(
            Path::new("nested/dir/.env.local"),
            b"FIRST=1\n",
            0o600,
            true,
        )
        .unwrap();
    assert_eq!(outcome, WriteOutcome::Created);
    assert_eq!(mode_bits(&root_dir.join("nested/dir/.env.local")), 0o600);

    // Concurrent second noreplace must return AlreadyExists and keep original bytes.
    let outcome2 = safe
        .write_atomic_noreplace(
            Path::new("nested/dir/.env.local"),
            b"SECOND=2\n",
            0o600,
            true,
        )
        .unwrap();
    assert_eq!(outcome2, WriteOutcome::AlreadyExists);
    assert_eq!(
        safe.read_capped(Path::new("nested/dir/.env.local"), 1024)
            .unwrap(),
        b"FIRST=1\n"
    );

    // Group-readable secret mode 0o640 must survive umask 0o077 via fchmod.
    {
        let _umask = UmaskGuard::set(0o077);
        let outcome3 = safe
            .write_atomic_noreplace(
                Path::new("nested/dir/.env.group"),
                b"GROUP=1\n",
                0o640,
                true,
            )
            .unwrap();
        assert_eq!(outcome3, WriteOutcome::Created);
        assert_eq!(mode_bits(&root_dir.join("nested/dir/.env.group")), 0o640);

        // Non-secret write under umask 0o077 masks with 0o755 and never widens past umask.
        let outcome4 = safe
            .write_atomic_noreplace(
                Path::new("nested/dir/script.sh"),
                b"#!/bin/sh\n",
                0o777,
                false,
            )
            .unwrap();
        assert_eq!(outcome4, WriteOutcome::Created);
        assert_eq!(mode_bits(&root_dir.join("nested/dir/script.sh")), 0o700);
    }

    // Non-secret write under umask 0o022 preserves 0o755 & drops world/group write bits.
    {
        let _umask = UmaskGuard::set(0o022);
        let outcome5 = safe
            .write_atomic_noreplace(
                Path::new("nested/dir/tool.sh"),
                b"#!/bin/sh\n",
                0o777,
                false,
            )
            .unwrap();
        assert_eq!(outcome5, WriteOutcome::Created);
        assert_eq!(mode_bits(&root_dir.join("nested/dir/tool.sh")), 0o755);
    }

    // Atomic replace updates content and preserves secret mode under umask 0o077.
    {
        let _umask = UmaskGuard::set(0o077);
        safe.write_atomic_replace(
            Path::new("nested/dir/.env.local"),
            b"REPLACED=1\n",
            0o640,
            true,
        )
        .unwrap();
        assert_eq!(
            safe.read_capped(Path::new("nested/dir/.env.local"), 1024)
                .unwrap(),
            b"REPLACED=1\n"
        );
        assert_eq!(mode_bits(&root_dir.join("nested/dir/.env.local")), 0o640);
    }
}

#[test]
fn remove_dir_all_beneath_handles_readonly_dirs_without_chmodding_hardlinked_0444_files() {
    let _lock = UMASK_LOCK.lock().unwrap();
    let _umask = UmaskGuard::set(0o022);

    let temp = TempDir::new().unwrap();
    let store_dir = temp.path().join("store");
    let root_dir = temp.path().join("root");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(root_dir.join("ro_dir/nested")).unwrap();

    let store_file = store_dir.join("pkg.tar");
    fs::write(&store_file, b"immutable store bytes").unwrap();
    fs::set_permissions(&store_file, fs::Permissions::from_mode(0o444)).unwrap();

    let linked_file = root_dir.join("ro_dir/nested/pkg.tar");
    fs::hard_link(&store_file, &linked_file).unwrap();

    let ro_regular = root_dir.join("ro_dir/nested/readme.txt");
    fs::write(&ro_regular, b"read only").unwrap();
    fs::set_permissions(&ro_regular, fs::Permissions::from_mode(0o444)).unwrap();

    // Symlink inside removed tree must be unlinked without following target.
    let outside_dir = temp.path().join("outside_target");
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_canary = outside_dir.join("canary.txt");
    fs::write(&outside_canary, b"must remain").unwrap();
    symlink(&outside_dir, root_dir.join("ro_dir/nested/ext_link")).unwrap();

    // Make nested and parent directories read-only (0o555 like Go/Bazel module caches).
    fs::set_permissions(
        root_dir.join("ro_dir/nested"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    fs::set_permissions(root_dir.join("ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();
    safe.remove_dir_all_beneath(Path::new("ro_dir")).unwrap();

    assert!(!root_dir.join("ro_dir").exists());
    assert!(outside_canary.exists());
    assert_eq!(fs::read(&store_file).unwrap(), b"immutable store bytes");
    assert_eq!(
        mode_bits(&store_file),
        0o444,
        "hardlinked 0444 store file mode must never be modified"
    );
}

#[test]
fn read_capped_and_walk_files_enforce_caps_prune_and_metadata() {
    let _lock = UMASK_LOCK.lock().unwrap();
    let _umask = UmaskGuard::set(0o022);

    let temp = TempDir::new().unwrap();
    let external = temp.path().join("external");
    let root_dir = temp.path().join("root");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("secret.env"), b"SHOULD_NOT_WALK").unwrap();

    fs::create_dir_all(root_dir.join("apps/web")).unwrap();
    fs::create_dir_all(root_dir.join("node_modules/pkg")).unwrap();
    fs::write(root_dir.join(".env.local"), b"PORT=3000\n").unwrap();
    fs::set_permissions(
        root_dir.join(".env.local"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(root_dir.join("apps/web/run.sh"), b"echo hi\n").unwrap();
    fs::set_permissions(
        root_dir.join("apps/web/run.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(root_dir.join("node_modules/pkg/.npmrc"), b"ignored").unwrap();
    symlink(&external, root_dir.join("ext_link")).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();
    assert_eq!(safe.root_path(), root_dir.as_path());
    assert_ne!(safe.root_ino(), 0);

    // read_capped exact limit passes; limit - 1 fails with SafetyRefusal; missing returns NotFound.
    assert_eq!(
        safe.read_capped(Path::new(".env.local"), 10).unwrap(),
        b"PORT=3000\n"
    );
    assert!(matches!(
        safe.read_capped(Path::new(".env.local"), 9),
        Err(GroveError::SafetyRefusal(_))
    ));
    match safe.read_capped(Path::new("does_not_exist"), 100) {
        Err(GroveError::Io(e)) if e.kind() == ErrorKind::NotFound => {}
        other => panic!("expected NotFound Io error, got {other:?}"),
    }

    let entries = safe
        .walk_files(&|rel| rel == Path::new("node_modules"))
        .unwrap();

    assert!(
        !entries
            .iter()
            .any(|e| e.rel_path.starts_with(Path::new("node_modules"))),
        "pruned node_modules subtree should not appear"
    );
    assert!(
        !entries
            .iter()
            .any(|e| e.rel_path.to_string_lossy().contains("secret.env")),
        "external symlink must not be traversed"
    );

    let env_entry = entries
        .iter()
        .find(|e| e.rel_path == Path::new(".env.local"))
        .expect(".env.local entry");
    assert_eq!(
        env_entry,
        &SafeEntry {
            rel_path: PathBuf::from(".env.local"),
            is_dir: false,
            is_symlink: false,
            mode: 0o600,
            size: 10,
        }
    );

    let script_entry = entries
        .iter()
        .find(|e| e.rel_path == Path::new("apps/web/run.sh"))
        .expect("apps/web/run.sh entry");
    assert_eq!(script_entry.mode, 0o755);
    assert!(!script_entry.is_dir);
    assert!(!script_entry.is_symlink);

    let link_entry = entries
        .iter()
        .find(|e| e.rel_path == Path::new("ext_link"))
        .expect("ext_link entry");
    assert!(link_entry.is_symlink);
    assert!(!link_entry.is_dir);

    let dir_entry = entries
        .iter()
        .find(|e| e.rel_path == Path::new("apps/web"))
        .expect("apps/web dir entry");
    assert!(dir_entry.is_dir);
    assert!(!dir_entry.is_symlink);

    // lstat and read_symlink inspect entries without following leaf symlinks.
    assert_eq!(safe.read_symlink(Path::new("ext_link")).unwrap(), external);
    assert!(matches!(
        safe.read_symlink(Path::new(".env.local")),
        Err(GroveError::SafetyRefusal(_))
    ));
    let lstat_link = safe.lstat(Path::new("ext_link")).unwrap().unwrap();
    assert!(lstat_link.is_symlink);
    assert!(safe
        .lstat(Path::new("missing/nested/file"))
        .unwrap()
        .is_none());
}

#[test]
fn walk_files_returns_identical_entries_across_repeated_calls() {
    let temp = TempDir::new().unwrap();
    let root_dir = temp.path().join("root");
    fs::create_dir_all(root_dir.join("apps/web")).unwrap();
    fs::write(root_dir.join(".env.local"), b"PORT=3000\n").unwrap();
    fs::write(root_dir.join("apps/web/index.ts"), b"export {};\n").unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();
    let first = safe.walk_files(&|_| false).unwrap();
    let second = safe.walk_files(&|_| false).unwrap();

    assert!(!first.is_empty());
    assert_eq!(first, second);
}

#[test]
fn remove_dir_all_beneath_handles_many_files_in_readonly_dir_across_readdir_chunks() {
    let _lock = UMASK_LOCK.lock().unwrap();
    let _umask = UmaskGuard::set(0o022);

    let temp = TempDir::new().unwrap();
    let store_dir = temp.path().join("store");
    let root_dir = temp.path().join("root");
    let target_dir = root_dir.join("many_files");
    fs::create_dir_all(&store_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let store_file = store_dir.join("shared.bin");
    fs::write(&store_file, b"store-payload").unwrap();
    fs::set_permissions(&store_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::hard_link(&store_file, target_dir.join("hardlinked_0444.bin")).unwrap();

    for i in 0..600 {
        let p = target_dir.join(format!("entry_{i:03}.txt"));
        fs::write(&p, format!("payload-{i}")).unwrap();
        if i % 2 == 0 {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
        }
    }
    fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();
    safe.remove_dir_all_beneath(Path::new("many_files"))
        .unwrap();

    assert!(!target_dir.exists());
    assert_eq!(fs::read(&store_file).unwrap(), b"store-payload");
    assert_eq!(mode_bits(&store_file), 0o444);
}

#[test]
fn write_atomic_replace_reporting_sync_publishes_and_refuses_symlinks() {
    let temp = TempDir::new().unwrap();
    let root_dir = temp.path().join("root");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&root_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"ORIG\n").unwrap();
    symlink(outside.join("secret"), root_dir.join("leaf_link")).unwrap();

    let safe = SafeRoot::open(&root_dir).unwrap();

    let sync_err = safe
        .write_atomic_replace_reporting_sync(Path::new(".env.local"), b"FIRST=1\n", 0o600, true)
        .unwrap();
    assert!(sync_err.is_none());
    assert_eq!(fs::read(root_dir.join(".env.local")).unwrap(), b"FIRST=1\n");
    assert_eq!(mode_bits(&root_dir.join(".env.local")), 0o600);

    let sync_err2 = safe
        .write_atomic_replace_reporting_sync(Path::new(".env.local"), b"SECOND=2\n", 0o600, true)
        .unwrap();
    assert!(sync_err2.is_none());
    assert_eq!(
        fs::read(root_dir.join(".env.local")).unwrap(),
        b"SECOND=2\n"
    );

    assert!(matches!(
        safe.write_atomic_replace_reporting_sync(Path::new("leaf_link"), b"PWNED\n", 0o600, true),
        Err(GroveError::SafetyRefusal(_))
    ));
    assert_eq!(fs::read(outside.join("secret")).unwrap(), b"ORIG\n");
}
