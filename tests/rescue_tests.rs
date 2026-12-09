mod support;

use grove::classifier::{ClassifiedIgnored, FlaggedEditsReport};
use grove::config::{read_json, CleanupConfig, GroveHome, RescuedSymlink, SavedManifest};
use grove::exit::ExitCode;
use grove::git::{list_worktrees, resolve_baseline, GitRunner};
use grove::locks::LockManager;
use grove::rescue::{
    create_and_verify_snapshot, sweep_dead_tmp_dirs, verify_bundle_deep, PublishedSnapshot,
    RescueRequest,
};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use support::{canonical, git_cmd, git_ok, TestRepo};
use tempfile::TempDir;

fn init_test_home() -> (TempDir, GroveHome, LockManager) {
    let tmp = TempDir::new().expect("create grove home tempdir");
    let root = canonical(tmp.path()).join("grove-home");
    let home = GroveHome::ensure_initialized_at(root).expect("ensure GroveHome");
    let locks = LockManager::from_home(&home);
    (tmp, home, locks)
}

fn find_worktree_gitdir(git: &GitRunner, repo_path: &Path, wt_path: &Path) -> PathBuf {
    let wt_canon = canonical(wt_path);
    list_worktrees(git, repo_path)
        .expect("list_worktrees")
        .into_iter()
        .find(|wt| wt.path == wt_canon)
        .expect("find registered worktree")
        .gitdir
}

fn snapshot_tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for p in entries {
            let meta = fs::symlink_metadata(&p).expect("lstat");
            let rel = p.strip_prefix(base).expect("strip_prefix").to_path_buf();
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.file_type().is_symlink() {
                let target = fs::read_link(&p).expect("read_link");
                out.insert(rel, target.as_os_str().as_bytes().to_vec());
            } else {
                out.insert(rel, fs::read(&p).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn mkfifo_at(path: &Path) {
    use std::ffi::CString;
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("cstr path");
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo failed at {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

#[test]
fn rescue_builds_private_bundle_without_touching_shared_refs_or_objects() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();

    // Commit baseline tracked files so `assume-unchanged` and `rm --cached` can be tested.
    repo.commit_file("assume.txt", "original assume\n", "add assume.txt");
    repo.commit_file("rm_cached.txt", "kept on disk\n", "add rm_cached.txt");
    repo.commit_file(
        ".gitignore",
        "prisma/\nlocal-link\n",
        "ignore bucket 4 artifacts",
    );
    git_ok(&repo.path, &["push", "origin", "main"]);

    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");

    // Create a detached linked worktree and add an unreachable detached commit.
    let wt_path = repo.add_worktree_detached("wt-dirty", "HEAD");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);
    fs::write(wt_path.join("detached.txt"), "detached commit payload\n").expect("write detached");
    git_ok(&wt_path, &["add", "detached.txt"]);
    git_ok(&wt_path, &["commit", "-m", "unreachable detached commit"]);
    let detached_head = git_ok(&wt_path, &["rev-parse", "HEAD"]);

    // 1. Staged edit
    fs::write(wt_path.join("staged.txt"), "staged file content\n").expect("write staged");
    git_ok(&wt_path, &["add", "staged.txt"]);

    // 2. Unstaged edit
    fs::write(wt_path.join("README.md"), "# unstaged modification\n").expect("modify README");

    // 3. Intent-to-add (`git add -N`)
    fs::write(wt_path.join("ita.txt"), "intent to add payload\n").expect("write ita");
    git_ok(&wt_path, &["add", "-N", "ita.txt"]);

    // 4. `git rm --cached` (staged removal, file kept on disk -> u_tree only)
    git_ok(&wt_path, &["rm", "--cached", "rm_cached.txt"]);

    // 5. Untracked file
    fs::write(wt_path.join("untracked.txt"), "untracked payload\n").expect("write untracked");

    // 6. `assume-unchanged` edit
    git_ok(
        &wt_path,
        &["update-index", "--assume-unchanged", "assume.txt"],
    );
    fs::write(wt_path.join("assume.txt"), "hidden assume edit\n").expect("modify assume");

    // 7. Bucket-4 file `prisma/dev.db` + Bucket-4 symlink
    let dev_db_bytes = b"SQLite format 3\x00binary-payload-1234";
    fs::create_dir_all(wt_path.join("prisma")).expect("mkdir prisma");
    fs::write(wt_path.join("prisma/dev.db"), dev_db_bytes).expect("write dev.db");
    std::os::unix::fs::symlink("../outside", wt_path.join("local-link")).expect("create symlink");

    // Snapshot shared `.git/refs` and `.git/objects` BEFORE rescue.
    let refs_before = snapshot_tree_bytes(&common_dir.join("refs"));
    let objects_before = snapshot_tree_bytes(&common_dir.join("objects"));

    let cleanup = CleanupConfig::default();
    let registered = vec![repo.path.clone(), wt_path.clone()];

    let published: PublishedSnapshot = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-1234",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: Some("local/origin"),
        gitdir: &gitdir,
        admin_backup_dir: None,
        work_tree: Some(&wt_path),
        branch: None,
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("create_and_verify_snapshot")
    .expect("snapshot must be published");

    // CRITICAL: Project `.git/refs` and `.git/objects` MUST be byte-for-byte untouched!
    assert_eq!(
        snapshot_tree_bytes(&common_dir.join("refs")),
        refs_before,
        "shared .git/refs was mutated by private rescue"
    );
    assert_eq!(
        snapshot_tree_bytes(&common_dir.join("objects")),
        objects_before,
        "shared .git/objects was mutated by private rescue"
    );

    // Verify manifest.json fields
    let manifest_path = published.snapshot_dir.join("manifest.json");
    assert!(manifest_path.is_file(), "manifest.json must exist");
    let loaded: SavedManifest = read_json(&manifest_path).expect("read manifest.json");
    assert_eq!(loaded, published.manifest);
    assert_eq!(loaded.repo_id, "demo-1234");
    assert_eq!(loaded.head_sha.as_deref(), Some(detached_head.as_str()));
    assert!(!loaded.unborn_head);
    assert!(loaded.was_detached);
    assert_eq!(loaded.snapshot_encoding, "git-canonical");
    assert!(loaded.has_git_bundle);
    assert_eq!(loaded.intent_to_add_paths, vec!["ita.txt".to_string()]);
    assert_eq!(loaded.rescued_files, vec!["prisma/dev.db".to_string()]);
    assert_eq!(
        loaded.rescued_symlinks,
        vec![RescuedSymlink {
            rel_path: "local-link".to_string(),
            target: "../outside".to_string(),
        }]
    );
    assert!(loaded.bundle_refs.contains_key("refs/grove/snapshot"));
    assert_eq!(
        loaded
            .bundle_refs
            .get("refs/grove/head")
            .map(String::as_str),
        Some(detached_head.as_str())
    );

    // Verify `git-snapshot.bundle` passes `verify_bundle_deep`
    let bundle_path = published.snapshot_dir.join("git-snapshot.bundle");
    verify_bundle_deep(
        &git,
        &common_dir,
        &bundle_path,
        &loaded.bundle_refs,
        &loaded.prerequisite_oids,
        false,
    )
    .expect("verify_bundle_deep must pass");

    // Verify rescued Bucket-4 file byte-for-byte & private mode
    let rescued_db = published.snapshot_dir.join("files/prisma/dev.db");
    assert_eq!(
        fs::read(&rescued_db).expect("read rescued dev.db"),
        dev_db_bytes
    );
    let rescued_mode = fs::metadata(&rescued_db)
        .expect("stat rescued dev.db")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(rescued_mode, 0o600);

    // Verify unbundle + `stash apply --index` reproduces all staged, unstaged, untracked,
    // `assume-unchanged`, and `rm --cached` state accurately!
    let verify_clone_tmp = TempDir::new().expect("tempdir unbundle verify");
    let v_clone = verify_clone_tmp.path().join("clone");
    git_ok(
        verify_clone_tmp.path(),
        &[
            "clone",
            repo.path.to_str().unwrap(),
            v_clone.to_str().unwrap(),
        ],
    );
    git_ok(
        &v_clone,
        &["fetch", repo.path.to_str().unwrap(), &detached_head],
    );
    git_ok(&v_clone, &["checkout", "--detach", &detached_head]);
    git_ok(
        &v_clone,
        &["bundle", "unbundle", bundle_path.to_str().unwrap()],
    );
    let w_oid = loaded
        .bundle_refs
        .get("refs/grove/snapshot")
        .expect("snapshot oid");
    git_ok(&v_clone, &["stash", "apply", "--index", w_oid]);
    let restored_status_raw =
        String::from_utf8_lossy(&git_cmd(&v_clone, &["status", "--porcelain=v1"]).stdout)
            .into_owned();
    assert!(
        restored_status_raw.contains("A  staged.txt"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains(" M README.md"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains(" M assume.txt"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains("D  rm_cached.txt"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains("?? rm_cached.txt"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains("?? untracked.txt"),
        "status={restored_status_raw:?}"
    );
    assert!(
        restored_status_raw.contains("?? ita.txt"),
        "status={restored_status_raw:?}"
    );
    assert_eq!(
        fs::read_to_string(v_clone.join("assume.txt")).unwrap(),
        "hidden assume edit\n"
    );
    assert_eq!(
        fs::read_to_string(v_clone.join("rm_cached.txt")).unwrap(),
        "kept on disk\n"
    );

    // Verify zero leftover temp/staging directories
    let tmp_entries: Vec<_> = fs::read_dir(home.tmp_dir()).into_iter().flatten().collect();
    assert!(
        tmp_entries.is_empty(),
        "leftover entries in tmp_dir: {tmp_entries:?}"
    );
}

#[test]
fn rescue_handles_head_equals_merge_base_thin_bundle_and_lossy_clean_filter() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();

    // Configure a lossy clean filter on `*.env.clean`
    repo.git(&["config", "filter.stripsecret.clean", "grep -v '^SECRET='"]);
    repo.git(&["config", "filter.stripsecret.smudge", "cat"]);
    repo.commit_file(
        ".gitattributes",
        "*.env.clean filter=stripsecret\n",
        "add gitattributes",
    );
    repo.commit_file("app.env.clean", "PUBLIC=1\n", "add clean file");
    repo.git(&["push", "origin", "main"]);
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");

    // Worktree starts at `origin/main` so `HEAD == merge-base(HEAD, baseline)`!
    let wt_path = repo.add_worktree("wt-thin", "feat/thin-filter");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);
    let head_sha = git_ok(&wt_path, &["rev-parse", "HEAD"]);
    assert_eq!(head_sha, baseline.oid);

    // Write raw working-tree bytes containing a line stripped by the clean filter.
    let raw_content = b"PUBLIC=1\nSECRET=topsecret\n";
    fs::write(wt_path.join("app.env.clean"), raw_content).expect("write lossy filtered file");

    let cleanup = CleanupConfig::default();
    let registered = vec![repo.path.clone(), wt_path.clone()];

    let published = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-filter",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir,
        admin_backup_dir: None,
        work_tree: Some(&wt_path),
        branch: Some("feat/thin-filter"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: true,
        sync_archive_only: false,
    })
    .expect("create_and_verify_snapshot")
    .expect("snapshot must be published");

    assert_eq!(published.manifest.prerequisite_oids, vec![head_sha.clone()]);
    assert!(
        !published
            .manifest
            .bundle_refs
            .contains_key("refs/grove/head"),
        "ancestor ref `refs/grove/head` must be excluded when HEAD == merge-base"
    );
    assert!(published
        .manifest
        .bundle_refs
        .contains_key("refs/grove/snapshot"));
    assert_eq!(
        published.manifest.raw_filtered_files,
        vec!["app.env.clean".to_string()]
    );
    assert_eq!(
        fs::read(published.snapshot_dir.join("raw-filtered/app.env.clean"))
            .expect("read raw-filtered file"),
        raw_content
    );

    verify_bundle_deep(
        &git,
        &common_dir,
        &published.snapshot_dir.join("git-snapshot.bundle"),
        &published.manifest.bundle_refs,
        &published.manifest.prerequisite_oids,
        false,
    )
    .expect("thin bundle with excluded ancestor ref must pass deep verify");
}

#[test]
fn rescue_enforces_500mib_cap_special_file_refusal_and_non_utf8_refusal() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();
    repo.commit_file(".gitignore", "ignored/\n", "ignore ignored dir");
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");

    // 1. Default CleanupConfig cap is 500 MiB
    assert_eq!(CleanupConfig::default().max_rescue_mib, 500);

    // 2. Bucket-4 FIFO special file refusal (exit 3) unless `skip_special_files = true`
    let wt_fifo = repo.add_worktree("wt-fifo", "feat/fifo");
    let gitdir_fifo = find_worktree_gitdir(&git, &repo.path, &wt_fifo);
    fs::create_dir_all(wt_fifo.join("ignored")).expect("mkdir ignored");
    fs::write(wt_fifo.join("ignored/keep.txt"), "keep\n").expect("write keep.txt");
    mkfifo_at(&wt_fifo.join("ignored/pipe.fifo"));

    let cleanup = CleanupConfig::default();
    let registered = vec![repo.path.clone(), wt_fifo.clone()];

    let err = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-caps",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir_fifo,
        admin_backup_dir: None,
        work_tree: Some(&wt_fifo),
        branch: Some("feat/fifo"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect_err("FIFO must refuse without --skip-special-files");
    assert_eq!(err.exit_code(), ExitCode::SafetyRefusal);

    let ok_fifo = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-caps",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir_fifo,
        admin_backup_dir: None,
        work_tree: Some(&wt_fifo),
        branch: Some("feat/fifo"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: true,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("skip_special_files = true must succeed")
    .expect("keep.txt must be rescued");
    assert_eq!(
        ok_fifo.manifest.rescued_files,
        vec!["ignored/keep.txt".to_string()]
    );

    // 3. `max_rescue_mib` cap refusal (exit 3) unless `allow_large_rescue = true`
    let wt_large = repo.add_worktree("wt-large", "feat/large");
    let gitdir_large = find_worktree_gitdir(&git, &repo.path, &wt_large);
    fs::create_dir_all(wt_large.join("ignored")).expect("mkdir ignored");
    let big_bytes = vec![b'X'; 1_300_000];
    fs::write(wt_large.join("ignored/big.bin"), &big_bytes).expect("write 1.3MB bin");

    let small_cap = CleanupConfig {
        max_rescue_mib: 1,
        ..CleanupConfig::default()
    };
    let registered_large = vec![repo.path.clone(), wt_large.clone()];
    let err_cap = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-caps",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir_large,
        admin_backup_dir: None,
        work_tree: Some(&wt_large),
        branch: Some("feat/large"),
        cleanup: &small_cap,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered_large,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect_err("large rescue over cap must fail with exit 3");
    assert_eq!(err_cap.exit_code(), ExitCode::SafetyRefusal);

    let ok_large = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-caps",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir_large,
        admin_backup_dir: None,
        work_tree: Some(&wt_large),
        branch: Some("feat/large"),
        cleanup: &small_cap,
        secret_mode: 0o600,
        allow_large_rescue: true,
        skip_special_files: false,
        registered_worktree_paths: &registered_large,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("allow_large_rescue = true must succeed")
    .expect("big.bin rescued");
    assert_eq!(
        fs::read(ok_large.snapshot_dir.join("files/ignored/big.bin")).expect("read big.bin"),
        big_bytes
    );

    // 4. Non-UTF-8 path refusal (exit 3)
    let non_utf8 = ClassifiedIgnored {
        non_utf8_paths: vec![PathBuf::from(OsStr::from_bytes(b"ignored/bad-\xff.txt"))],
        ..ClassifiedIgnored::default()
    };
    let err_utf8 = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-caps",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir_large,
        admin_backup_dir: None,
        work_tree: Some(&wt_large),
        branch: Some("feat/large"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered_large,
        classified: Some(&non_utf8),
        flagged: Some(&FlaggedEditsReport::default()),
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect_err("non-UTF-8 path must refuse with exit 3");
    assert_eq!(err_utf8.exit_code(), ExitCode::SafetyRefusal);

    // 5. Concurrent rescue of two worktrees in parallel threads (zero ref/object collisions)
    let wt_a = repo.add_worktree("wt-par-a", "feat/par-a");
    let wt_b = repo.add_worktree("wt-par-b", "feat/par-b");
    let gd_a = find_worktree_gitdir(&git, &repo.path, &wt_a);
    let gd_b = find_worktree_gitdir(&git, &repo.path, &wt_b);
    fs::write(wt_a.join("a.txt"), "parallel a\n").expect("write a");
    fs::write(wt_b.join("b.txt"), "parallel b\n").expect("write b");

    let refs_before = snapshot_tree_bytes(&common_dir.join("refs"));
    let objects_before = snapshot_tree_bytes(&common_dir.join("objects"));
    let reg_par = vec![repo.path.clone(), wt_a.clone(), wt_b.clone()];

    let (res_a, res_b) = std::thread::scope(|s| {
        let h_a = s.spawn(|| {
            let locks_a = LockManager::from_home(&home);
            create_and_verify_snapshot(&RescueRequest {
                home: &home,
                locks: &locks_a,
                git: &git,
                repo_id: "demo-par",
                common_dir: &common_dir,
                baseline: &baseline,
                baseline_remote_url_normalized: None,
                gitdir: &gd_a,
                admin_backup_dir: None,
                work_tree: Some(&wt_a),
                branch: Some("feat/par-a"),
                cleanup: &cleanup,
                secret_mode: 0o600,
                allow_large_rescue: false,
                skip_special_files: false,
                registered_worktree_paths: &reg_par,
                classified: None,
                flagged: None,
                clean_filter_aware: false,
                sync_archive_only: false,
            })
        });
        let h_b = s.spawn(|| {
            let locks_b = LockManager::from_home(&home);
            create_and_verify_snapshot(&RescueRequest {
                home: &home,
                locks: &locks_b,
                git: &git,
                repo_id: "demo-par",
                common_dir: &common_dir,
                baseline: &baseline,
                baseline_remote_url_normalized: None,
                gitdir: &gd_b,
                admin_backup_dir: None,
                work_tree: Some(&wt_b),
                branch: Some("feat/par-b"),
                cleanup: &cleanup,
                secret_mode: 0o600,
                allow_large_rescue: false,
                skip_special_files: false,
                registered_worktree_paths: &reg_par,
                classified: None,
                flagged: None,
                clean_filter_aware: false,
                sync_archive_only: false,
            })
        });
        (
            h_a.join().expect("join thread a"),
            h_b.join().expect("join thread b"),
        )
    });

    let snap_a = res_a.expect("thread a ok").expect("snap a");
    let snap_b = res_b.expect("thread b ok").expect("snap b");
    assert_ne!(snap_a.snapshot_id, snap_b.snapshot_id);
    assert_ne!(snap_a.snapshot_dir, snap_b.snapshot_dir);
    assert_eq!(snapshot_tree_bytes(&common_dir.join("refs")), refs_before);
    assert_eq!(
        snapshot_tree_bytes(&common_dir.join("objects")),
        objects_before
    );

    // 6. Dead-PID tmp & staging dir sweep
    let dead_bundle = home.tmp_dir().join("bundle-9999999-abcdef.git");
    let live_pid = std::process::id();
    let live_bundle = home.tmp_dir().join(format!("bundle-{live_pid}-123456.git"));
    let staging_parent = home.saved_dir().join("demo-par/feat-par-a");
    let dead_staging = staging_parent.join(".staging-20261208T120000Z-9999999-abcdef");
    let live_staging = staging_parent.join(format!(".staging-20261208T120000Z-{live_pid}-123456"));
    for d in [&dead_bundle, &live_bundle, &dead_staging, &live_staging] {
        fs::create_dir_all(d).expect("mkdir tmp/staging fixture");
        fs::write(d.join("marker"), "x").expect("write marker");
    }
    // Non-directory entries matching bundle-/staging- patterns must be skipped cleanly without error.
    let non_dir_bundle = home.tmp_dir().join("bundle-9999999-nondir.git");
    let non_dir_staging = staging_parent.join(".staging-20261208T120000Z-9999999-nondir");
    fs::write(&non_dir_bundle, "file").expect("write non-dir bundle");
    fs::write(&non_dir_staging, "file").expect("write non-dir staging");

    let swept = sweep_dead_tmp_dirs(&home).expect("sweep_dead_tmp_dirs");
    assert_eq!(swept, 2);
    assert!(!dead_bundle.exists());
    assert!(!dead_staging.exists());
    assert!(live_bundle.exists());
    assert!(live_staging.exists());
    assert!(non_dir_bundle.is_file());
    assert!(non_dir_staging.is_file());
}

#[test]
fn rescue_bundles_clean_submodule_and_nested_repo_and_rescues_submodule_bucket4_data() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();

    // Create two upstream submodule source repos
    let sub_src = repo.root.join("sub_src");
    fs::create_dir_all(&sub_src).expect("mkdir sub_src");
    git_ok(&sub_src, &["init", "-b", "main"]);
    git_ok(&sub_src, &["config", "user.name", "Grove Test"]);
    git_ok(
        &sub_src,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&sub_src, &["config", "commit.gpgsign", "false"]);
    fs::write(sub_src.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").expect("write lib.rs");
    fs::write(sub_src.join(".gitignore"), "dev.sqlite\n").expect("write sub .gitignore");
    git_ok(&sub_src, &["add", "."]);
    git_ok(&sub_src, &["commit", "-m", "sub init"]);

    let sub_clean_src = repo.root.join("sub_clean_src");
    fs::create_dir_all(&sub_clean_src).expect("mkdir sub_clean_src");
    git_ok(&sub_clean_src, &["init", "-b", "main"]);
    git_ok(&sub_clean_src, &["config", "user.name", "Grove Test"]);
    git_ok(
        &sub_clean_src,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&sub_clean_src, &["config", "commit.gpgsign", "false"]);
    fs::write(sub_clean_src.join("mod.rs"), "pub const X: u32 = 1;\n").expect("write mod.rs");
    git_ok(&sub_clean_src, &["add", "."]);
    git_ok(&sub_clean_src, &["commit", "-m", "clean sub init"]);

    // Add both submodules to parent repo
    git_ok(
        &repo.path,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_src.to_str().unwrap(),
            "submod",
        ],
    );
    git_ok(
        &repo.path,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_clean_src.to_str().unwrap(),
            "submod_clean",
        ],
    );
    fs::write(repo.path.join(".gitignore"), "tools/local-repo/\n").expect("write parent gitignore");
    git_ok(&repo.path, &["add", ".gitignore"]);
    git_ok(&repo.path, &["commit", "-m", "add submodules"]);
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");

    // Linked worktree with initialized submodules
    let wt_path = repo.add_worktree("wt-sub", "feat/sub");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);
    git_ok(
        &wt_path,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
            "--recursive",
        ],
    );

    // 1. Inside `submod`: make an unpushed commit (clean working tree) + gitignored `dev.sqlite`
    let submod_wt = wt_path.join("submod");
    git_ok(&submod_wt, &["config", "user.name", "Grove Test"]);
    git_ok(
        &submod_wt,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&submod_wt, &["config", "commit.gpgsign", "false"]);
    fs::write(submod_wt.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").expect("update lib.rs");
    git_ok(&submod_wt, &["add", "lib.rs"]);
    git_ok(&submod_wt, &["commit", "-m", "unpushed submod commit"]);
    let unpushed_sub_commit = git_ok(&submod_wt, &["rev-parse", "HEAD"]);
    let sub_sqlite_bytes = b"sqlite-submodule-data-bytes";
    fs::write(submod_wt.join("dev.sqlite"), sub_sqlite_bytes).expect("write submod dev.sqlite");

    // 2. Inside `tools/local-repo`: standalone clean nested `.git` repo
    let nested_wt = wt_path.join("tools/local-repo");
    fs::create_dir_all(&nested_wt).expect("mkdir nested_wt");
    git_ok(&nested_wt, &["init", "-b", "main"]);
    git_ok(&nested_wt, &["config", "user.name", "Grove Test"]);
    git_ok(
        &nested_wt,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&nested_wt, &["config", "commit.gpgsign", "false"]);
    fs::write(nested_wt.join("tool.txt"), "standalone tool\n").expect("write tool.txt");
    git_ok(&nested_wt, &["add", "tool.txt"]);
    git_ok(&nested_wt, &["commit", "-m", "standalone nested commit"]);
    let nested_head = git_ok(&nested_wt, &["rev-parse", "HEAD"]);

    let cleanup = CleanupConfig::default();
    let registered = vec![repo.path.clone(), wt_path.clone()];

    let published = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-nested",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir,
        admin_backup_dir: None,
        work_tree: Some(&wt_path),
        branch: Some("feat/sub"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("create_and_verify_snapshot")
    .expect("snapshot must be published");

    // Submodule Bucket-4 file `submod/dev.sqlite` must be rescued under `files/submod/dev.sqlite`.
    assert!(published
        .manifest
        .rescued_files
        .contains(&"submod/dev.sqlite".to_string()));
    assert_eq!(
        fs::read(published.snapshot_dir.join("files/submod/dev.sqlite"))
            .expect("read rescued submod dev.sqlite"),
        sub_sqlite_bytes
    );

    // `submod` (unpushed commit) and `tools/local-repo` (standalone nested) must be in `rescued_nested_repos`;
    // `submod_clean` (all commits reachable from its remote-tracking refs) must be skipped!
    assert!(
        published
            .manifest
            .rescued_nested_repos
            .iter()
            .all(|n| n.rel_path != "submod_clean"),
        "clean submodule reachable from remote must be skipped: {:?}",
        published.manifest.rescued_nested_repos
    );

    let submod_entry = published
        .manifest
        .rescued_nested_repos
        .iter()
        .find(|n| n.rel_path == "submod")
        .expect("submod bundle entry");
    assert!(submod_entry.remote_url.is_some());
    let submod_bundle = published.snapshot_dir.join(&submod_entry.bundle);
    assert!(submod_bundle.is_file());

    // Verify `submod` bundle can restore the unpushed commit into a fresh clone!
    let verify_sub_clone = TempDir::new().expect("tempdir sub verify");
    let sub_clone_dir = verify_sub_clone.path().join("sub");
    let clone_sub = git_cmd(
        verify_sub_clone.path(),
        &[
            "clone",
            submod_bundle.to_str().unwrap(),
            sub_clone_dir.to_str().unwrap(),
        ],
    );
    assert!(
        clone_sub.status.success(),
        "cloning submod bundle failed: {}",
        String::from_utf8_lossy(&clone_sub.stderr)
    );
    let cloned_sub_heads = git_ok(&sub_clone_dir, &["rev-list", "--all"]);
    assert!(cloned_sub_heads.contains(&unpushed_sub_commit));

    let nested_entry = published
        .manifest
        .rescued_nested_repos
        .iter()
        .find(|n| n.rel_path == "tools/local-repo")
        .expect("tools/local-repo bundle entry");
    assert_eq!(nested_entry.remote_url, None);
    let nested_bundle = published.snapshot_dir.join(&nested_entry.bundle);
    assert!(nested_bundle.is_file());

    let verify_nested_clone = TempDir::new().expect("tempdir nested verify");
    let nested_clone_dir = verify_nested_clone.path().join("nested");
    let clone_nested = git_cmd(
        verify_nested_clone.path(),
        &[
            "clone",
            nested_bundle.to_str().unwrap(),
            nested_clone_dir.to_str().unwrap(),
        ],
    );
    assert!(
        clone_nested.status.success(),
        "cloning nested bundle failed: {}",
        String::from_utf8_lossy(&clone_nested.stderr)
    );
    assert_eq!(
        git_ok(&nested_clone_dir, &["rev-parse", "HEAD"]),
        nested_head
    );
}

#[test]
fn rescue_prunable_worktree_captures_detached_commit_and_staged_index_without_worktree_dir() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");

    let wt_path = repo.add_worktree_detached("wt-prunable", "HEAD");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);

    // Create a detached commit + per-worktree ref + staged-only index change
    fs::write(wt_path.join("detached.txt"), "detached prunable\n").expect("write detached");
    git_ok(&wt_path, &["add", "detached.txt"]);
    git_ok(&wt_path, &["commit", "-m", "detached prunable commit"]);
    let detached_head = git_ok(&wt_path, &["rev-parse", "HEAD"]);
    git_ok(&wt_path, &["update-ref", "refs/worktree/wip", "HEAD"]);

    fs::write(wt_path.join("staged-only.txt"), "staged before vanish\n")
        .expect("write staged-only");
    git_ok(&wt_path, &["add", "staged-only.txt"]);

    // Delete the worktree directory (making it `prunable`) while `<gitdir>` remains!
    fs::remove_dir_all(&wt_path).expect("delete worktree dir");
    assert!(!wt_path.exists());

    let cleanup = CleanupConfig::default();
    let registered = vec![repo.path.clone()];

    let published = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-prunable",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gitdir,
        admin_backup_dir: None,
        work_tree: None,
        branch: None,
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &registered,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("create_and_verify_snapshot for prunable")
    .expect("prunable worktree with detached commit and staged index must publish snapshot");

    assert!(published.manifest.was_detached);
    assert_eq!(
        published.manifest.head_sha.as_deref(),
        Some(detached_head.as_str())
    );
    assert!(published.manifest.has_git_bundle);
    assert_eq!(
        published
            .manifest
            .bundle_refs
            .get("refs/grove/head")
            .map(String::as_str),
        Some(detached_head.as_str())
    );
    assert!(published
        .manifest
        .bundle_refs
        .contains_key("refs/grove/snapshot"));

    let bundle_path = published.snapshot_dir.join("git-snapshot.bundle");
    verify_bundle_deep(
        &git,
        &common_dir,
        &bundle_path,
        &published.manifest.bundle_refs,
        &published.manifest.prerequisite_oids,
        false,
    )
    .expect("prunable bundle must pass verify_bundle_deep");

    // Verify `i_commit` inside the bundle contains `staged-only.txt`
    let verify_repo = TempDir::new().expect("tempdir verify");
    let v_clone = verify_repo.path().join("v");
    git_ok(
        verify_repo.path(),
        &[
            "clone",
            repo.path.to_str().unwrap(),
            v_clone.to_str().unwrap(),
        ],
    );
    git_ok(
        &v_clone,
        &["bundle", "unbundle", bundle_path.to_str().unwrap()],
    );
    let snap_oid = published
        .manifest
        .bundle_refs
        .get("refs/grove/snapshot")
        .expect("snapshot oid");
    git_ok(&v_clone, &["checkout", "--detach", &detached_head]);
    git_ok(&v_clone, &["stash", "apply", "--index", snap_oid]);
    let status = git_ok(&v_clone, &["status", "--porcelain=v1"]);
    assert!(
        status.contains("A  staged-only.txt"),
        "expected staged-only.txt in index, got: {status:?}"
    );
    assert_eq!(
        fs::read_to_string(v_clone.join("staged-only.txt")).expect("read staged-only.txt"),
        "staged before vanish\n"
    );
}

#[test]
fn rescue_handles_skip_worktree_sync_archive_only_shallow_clone_and_admin_backup_fallback() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();
    repo.commit_file("skip.txt", "orig skip\n", "add skip.txt");
    repo.commit_file(".gitignore", ".claude/\n.env*\n", "ignore claude & env");
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");
    let cleanup = CleanupConfig::default();

    // 1. `skip-worktree` edit alongside `secret_mode: 0o640`
    let wt_sw = repo.add_worktree("wt-skip", "feat/skip");
    let gd_sw = find_worktree_gitdir(&git, &repo.path, &wt_sw);
    git_ok(&wt_sw, &["update-index", "--skip-worktree", "skip.txt"]);
    fs::write(wt_sw.join("skip.txt"), "modified skip\n").expect("write skip.txt");
    fs::write(wt_sw.join(".env.local"), "TOKEN=abc\n").expect("write .env.local");

    let reg_sw = vec![repo.path.clone(), wt_sw.clone()];
    let snap_sw = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-extra",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_sw,
        admin_backup_dir: None,
        work_tree: Some(&wt_sw),
        branch: Some("feat/skip"),
        cleanup: &cleanup,
        secret_mode: 0o640,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_sw,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("skip-worktree rescue ok")
    .expect("snapshot published");

    let sec_mode = fs::metadata(snap_sw.snapshot_dir.join("files/.env.local"))
        .expect("stat .env.local")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sec_mode, 0o640);

    // Verify skip-worktree modification is captured in `w_commit`
    let v_tmp = TempDir::new().expect("tempdir");
    let v_clone = v_tmp.path().join("v");
    git_ok(
        v_tmp.path(),
        &[
            "clone",
            repo.path.to_str().unwrap(),
            v_clone.to_str().unwrap(),
        ],
    );
    git_ok(
        &v_clone,
        &[
            "bundle",
            "unbundle",
            snap_sw
                .snapshot_dir
                .join("git-snapshot.bundle")
                .to_str()
                .unwrap(),
        ],
    );
    git_ok(
        &v_clone,
        &[
            "stash",
            "apply",
            "--index",
            snap_sw
                .manifest
                .bundle_refs
                .get("refs/grove/snapshot")
                .unwrap(),
        ],
    );
    assert_eq!(
        fs::read_to_string(v_clone.join("skip.txt")).unwrap(),
        "modified skip\n"
    );

    // 2. `sync_archive_only: true` returns `Ok(None)` when clean and archives only Bucket-3 + reflog when present
    let wt_sync = repo.add_worktree("wt-sync", "feat/sync");
    let gd_sync = find_worktree_gitdir(&git, &repo.path, &wt_sync);
    let reg_sync = vec![repo.path.clone(), wt_sync.clone()];
    let none_res = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-extra",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_sync,
        admin_backup_dir: None,
        work_tree: Some(&wt_sync),
        branch: Some("feat/sync"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_sync,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: true,
    })
    .expect("clean sync_archive_only ok");
    assert!(none_res.is_none());
    assert!(
        !home.saved_repo_dir("demo-extra").unwrap().join("feat-sync").exists(),
        "clean Ok(None) run must not leave empty provisional branch directory under $GROVE_HOME/saved"
    );

    fs::create_dir_all(wt_sync.join(".claude")).expect("mkdir .claude");
    fs::write(
        wt_sync.join(".claude/settings.local.json"),
        "{\"model\":\"test\"}\n",
    )
    .expect("write settings");
    let sync_snap = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-extra",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_sync,
        admin_backup_dir: None,
        work_tree: Some(&wt_sync),
        branch: Some("feat/sync"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_sync,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: true,
    })
    .expect("sync_archive_only ok")
    .expect("bucket-3 snapshot must publish");
    assert!(!sync_snap.manifest.has_git_bundle);
    assert_eq!(
        sync_snap.manifest.rescued_files,
        vec![".claude/settings.local.json".to_string()]
    );

    // 3. Shallow clone rescue records boundary commit in `prerequisite_oids`
    let full_src = TempDir::new().expect("full src");
    let full_dir = canonical(full_src.path()).join("full");
    fs::create_dir_all(&full_dir).expect("mkdir full");
    git_ok(&full_dir, &["init", "-b", "main"]);
    git_ok(&full_dir, &["config", "user.name", "Grove Test"]);
    git_ok(
        &full_dir,
        &["config", "user.email", "grove-test@example.com"],
    );
    for i in 0..3 {
        fs::write(full_dir.join(format!("f{i}.txt")), format!("{i}\n")).expect("write f");
        git_ok(&full_dir, &["add", "."]);
        git_ok(&full_dir, &["commit", "-m", &format!("c{i}")]);
    }
    let shallow_dir = canonical(full_src.path()).join("shallow");
    let file_url = format!("file://{}", full_dir.display());
    git_ok(
        full_src.path(),
        &[
            "clone",
            "--depth=2",
            &file_url,
            shallow_dir.to_str().unwrap(),
        ],
    );
    git_ok(&shallow_dir, &["config", "user.name", "Grove Test"]);
    git_ok(
        &shallow_dir,
        &["config", "user.email", "grove-test@example.com"],
    );
    let shallow_common = canonical(&shallow_dir.join(".git"));
    let shallow_boundary = fs::read_to_string(shallow_common.join("shallow"))
        .expect("read shallow")
        .trim()
        .to_string();
    let shallow_baseline = resolve_baseline(&git, &shallow_common, None).expect("shallow baseline");
    let wt_sh = canonical(full_src.path()).join("wt-shallow");
    git_ok(
        &shallow_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat/shallow",
            wt_sh.to_str().unwrap(),
        ],
    );
    let gd_sh = find_worktree_gitdir(&git, &shallow_dir, &wt_sh);
    fs::write(wt_sh.join("dirty.txt"), "shallow dirty\n").expect("write dirty");
    let reg_sh = vec![shallow_dir.clone(), wt_sh.clone()];
    let snap_sh = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-shallow",
        common_dir: &shallow_common,
        baseline: &shallow_baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_sh,
        admin_backup_dir: None,
        work_tree: Some(&wt_sh),
        branch: Some("feat/shallow"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_sh,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("shallow rescue ok")
    .expect("shallow snapshot");
    assert_eq!(snap_sh.manifest.prerequisite_oids, vec![shallow_boundary]);
    verify_bundle_deep(
        &git,
        &shallow_common,
        &snap_sh.snapshot_dir.join("git-snapshot.bundle"),
        &snap_sh.manifest.bundle_refs,
        &snap_sh.manifest.prerequisite_oids,
        true,
    )
    .expect("shallow deep verify must pass");

    // 4. `admin_backup_dir` fallback when `<gitdir>` was externally pruned
    let backup_dir = canonical(v_tmp.path()).join("admin-backup");
    fs::create_dir_all(&backup_dir).expect("mkdir admin backup");
    for f in ["HEAD", "index", "commondir", "gitdir"] {
        let p = gd_sw.join(f);
        if p.is_file() {
            fs::copy(&p, backup_dir.join(f)).expect("copy admin file");
        }
    }
    let missing_gd = v_tmp.path().join("pruned-gitdir-missing");
    let snap_fb = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-extra",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &missing_gd,
        admin_backup_dir: Some(&backup_dir),
        work_tree: Some(&wt_sw),
        branch: Some("feat/skip"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_sw,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("admin_backup_dir fallback rescue ok")
    .expect("fallback snapshot");
    assert!(snap_fb.manifest.has_git_bundle);

    // 5. `sync_archive_only: true` with unreachable worktree-only reflog commit
    let wt_reflog = repo.add_worktree("wt-sync-reflog", "feat/sync-reflog");
    let gd_reflog = find_worktree_gitdir(&git, &repo.path, &wt_reflog);
    let saved_branch_head = git_ok(&wt_reflog, &["rev-parse", "HEAD"]);
    git_ok(&wt_reflog, &["checkout", "--detach", &saved_branch_head]);
    fs::write(wt_reflog.join("orphan-wip.txt"), "wip reflog\n").expect("write orphan-wip");
    git_ok(&wt_reflog, &["add", "orphan-wip.txt"]);
    git_ok(&wt_reflog, &["commit", "-m", "worktree-only reflog commit"]);
    let unreachable_reflog_oid = git_ok(&wt_reflog, &["rev-parse", "HEAD"]);
    git_ok(&wt_reflog, &["checkout", "feat/sync-reflog"]);
    let reg_reflog = vec![repo.path.clone(), wt_reflog.clone()];
    let snap_reflog = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-extra",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_reflog,
        admin_backup_dir: None,
        work_tree: Some(&wt_reflog),
        branch: Some("feat/sync-reflog"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_reflog,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: true,
    })
    .expect("sync_archive_only reflog ok")
    .expect("reflog snapshot must publish");
    assert!(snap_reflog.manifest.has_git_bundle);
    assert_eq!(
        snap_reflog
            .manifest
            .bundle_refs
            .get("refs/grove/reflog/0")
            .map(String::as_str),
        Some(unreachable_reflog_oid.as_str())
    );

    // 6. Colon in repo path + LFS pointer object copying
    let colon_tmp = TempDir::new().expect("colon tempdir");
    let colon_repo = canonical(colon_tmp.path()).join("repo:colon");
    fs::create_dir_all(&colon_repo).expect("mkdir repo:colon");
    git_ok(&colon_repo, &["init", "-b", "main"]);
    git_ok(&colon_repo, &["config", "user.name", "Grove Test"]);
    git_ok(
        &colon_repo,
        &["config", "user.email", "grove-test@example.com"],
    );
    fs::write(colon_repo.join("README.md"), "colon\n").expect("write README");
    git_ok(&colon_repo, &["add", "README.md"]);
    git_ok(&colon_repo, &["commit", "-m", "init"]);
    let colon_common = canonical(&colon_repo.join(".git"));
    let colon_baseline = resolve_baseline(&git, &colon_common, None).expect("colon baseline");

    let wt_colon = canonical(colon_tmp.path()).join("wt:colon");
    git_ok(
        &colon_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat/colon",
            wt_colon.to_str().unwrap(),
        ],
    );
    let gd_colon = find_worktree_gitdir(&git, &colon_repo, &wt_colon);
    let lfs_oid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let lfs_obj_dir = colon_common
        .join("lfs/objects")
        .join(&lfs_oid[..2])
        .join(&lfs_oid[2..4]);
    fs::create_dir_all(&lfs_obj_dir).expect("mkdir lfs/objects");
    fs::write(lfs_obj_dir.join(lfs_oid), b"lfs-binary-payload").expect("write lfs object");
    let pointer_body =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_oid}\nsize 18\n");
    fs::write(wt_colon.join("model.bin"), pointer_body).expect("write lfs pointer");
    git_ok(&wt_colon, &["add", "model.bin"]);

    let reg_colon = vec![colon_repo.clone(), wt_colon.clone()];
    let snap_colon = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-colon",
        common_dir: &colon_common,
        baseline: &colon_baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_colon,
        admin_backup_dir: None,
        work_tree: Some(&wt_colon),
        branch: Some("feat/colon"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_colon,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("colon + LFS rescue ok")
    .expect("colon + LFS snapshot");
    assert_eq!(snap_colon.manifest.lfs_objects, vec![lfs_oid.to_string()]);
    assert_eq!(
        fs::read(
            snap_colon
                .snapshot_dir
                .join("lfs")
                .join(&lfs_oid[..2])
                .join(&lfs_oid[2..4])
                .join(lfs_oid)
        )
        .expect("read rescued lfs object"),
        b"lfs-binary-payload"
    );
}

#[test]
fn rescue_handles_partial_promisor_clone_with_lfs_objects_and_missing_blob() {
    let (_home_tmp, home, locks) = init_test_home();
    let git = GitRunner::new();
    let cleanup = CleanupConfig::default();

    let tmp = TempDir::new().expect("partial tempdir");
    let root = canonical(tmp.path());
    let srv = root.join("srv.git");
    let seed = root.join("seed");
    let partial = root.join("partial");
    fs::create_dir_all(&srv).expect("mkdir srv");
    fs::create_dir_all(&seed).expect("mkdir seed");

    git_ok(&srv, &["init", "--bare", "-b", "main"]);
    git_ok(&srv, &["config", "uploadpack.allowFilter", "true"]);

    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "Grove Test"]);
    git_ok(&seed, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&seed, &["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(seed.join("dir1")).expect("mkdir dir1");
    fs::create_dir_all(seed.join("dir2")).expect("mkdir dir2");
    fs::write(seed.join("dir1/keep.txt"), "keep\n").expect("write keep.txt");
    fs::write(
        seed.join("dir2/unfetched.txt"),
        "promisor missing blob payload\n",
    )
    .expect("write unfetched.txt");
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "c0"]);
    let missing_blob_oid = git_ok(&seed, &["rev-parse", "HEAD:dir2/unfetched.txt"]);
    git_ok(
        &seed,
        &["push", srv.to_str().unwrap(), "HEAD:refs/heads/main"],
    );

    let srv_url = format!("file://{}", srv.display());
    git_ok(
        &root,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            &srv_url,
            partial.to_str().unwrap(),
        ],
    );
    git_ok(&partial, &["config", "user.name", "Grove Test"]);
    git_ok(
        &partial,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&partial, &["config", "commit.gpgsign", "false"]);
    git_ok(&partial, &["sparse-checkout", "set", "dir1"]);

    // Add a linked worktree checked out sparsely to `dir1`, then delete `srv.git`
    // so `dir2/unfetched.txt` remains an unfetchable missing promisor blob.
    let wt_partial = root.join("wt-partial");
    git_ok(
        &partial,
        &[
            "worktree",
            "add",
            "--no-checkout",
            "-b",
            "feat/partial",
            wt_partial.to_str().unwrap(),
        ],
    );
    git_ok(
        &wt_partial,
        &["config", "extensions.worktreeConfig", "true"],
    );
    git_ok(&wt_partial, &["sparse-checkout", "set", "dir1"]);
    git_ok(&wt_partial, &["checkout"]);
    fs::remove_dir_all(&srv).expect("remove srv.git");

    assert!(
        !git_cmd(&partial, &["cat-file", "-e", &missing_blob_oid])
            .status
            .success(),
        "promisor blob {missing_blob_oid} must be absent locally"
    );

    let partial_common = canonical(&partial.join(".git"));
    let gd_partial = find_worktree_gitdir(&git, &partial, &wt_partial);
    let baseline = resolve_baseline(&git, &partial_common, None).expect("resolve baseline");

    // Stage a local LFS pointer file + corresponding object in `<common_dir>/lfs/objects/`,
    // plus an unstaged edit in `dir1/keep.txt`.
    let lfs_oid = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let lfs_obj_dir = partial_common
        .join("lfs/objects")
        .join(&lfs_oid[..2])
        .join(&lfs_oid[2..4]);
    fs::create_dir_all(&lfs_obj_dir).expect("mkdir lfs/objects");
    fs::write(lfs_obj_dir.join(lfs_oid), b"partial-lfs-bytes").expect("write lfs obj");

    fs::write(
        wt_partial.join("dir1/model.bin"),
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_oid}\nsize 17\n"),
    )
    .expect("write model.bin");
    git_ok(&wt_partial, &["add", "dir1/model.bin"]);
    fs::write(wt_partial.join("dir1/keep.txt"), "modified in partial wt\n")
        .expect("modify dir1/keep.txt");

    let reg_partial = vec![partial.clone(), wt_partial.clone()];
    let snap = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-partial",
        common_dir: &partial_common,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_partial,
        admin_backup_dir: None,
        work_tree: Some(&wt_partial),
        branch: Some("feat/partial"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_partial,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("partial clone rescue must succeed")
    .expect("partial clone snapshot must publish");

    assert!(snap.manifest.has_git_bundle);
    assert_eq!(snap.manifest.lfs_objects, vec![lfs_oid.to_string()]);
    assert_eq!(
        fs::read(
            snap.snapshot_dir
                .join("lfs")
                .join(&lfs_oid[..2])
                .join(&lfs_oid[2..4])
                .join(lfs_oid)
        )
        .expect("read rescued lfs object"),
        b"partial-lfs-bytes"
    );

    let bundle_path = snap.snapshot_dir.join("git-snapshot.bundle");
    // Exercise `verify_bundle_deep` walking through `c0` onto the missing promisor blob (`?oid`).
    verify_bundle_deep(
        &git,
        &partial_common,
        &bundle_path,
        &snap.manifest.bundle_refs,
        &[],
        false,
    )
    .expect("verify_bundle_deep must skip missing promisor blob on partial clone");

    // Flip `remote.origin.promisor` off -> `verify_bundle_deep` without prerequisites MUST fail
    // because missing blobs are only allowed on partial/promisor clones.
    git_ok(&partial, &["config", "--unset", "remote.origin.promisor"]);
    let non_partial_err = verify_bundle_deep(
        &git,
        &partial_common,
        &bundle_path,
        &snap.manifest.bundle_refs,
        &[],
        false,
    )
    .expect_err("non-partial repo must reject missing blob");
    assert_eq!(non_partial_err.exit_code(), ExitCode::Operational);
}

#[test]
fn rescue_unborn_head_uses_separate_unborn_refs_for_staged_worktree_and_untracked() {
    let (_home_tmp, home, locks) = init_test_home();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    let common_dir = repo.common_dir();
    let baseline = resolve_baseline(&git, &common_dir, None).expect("resolve baseline");
    let cleanup = CleanupConfig::default();

    // 1. Unborn HEAD with staged-only change (`A  staged_only.txt`)
    let wt_staged = repo.add_worktree("wt-unborn-staged", "feat/unborn-tmp-1");
    git_ok(&wt_staged, &["checkout", "--orphan", "feat/unborn-staged"]);
    git_ok(&wt_staged, &["rm", "-rf", "."]);
    let gd_staged = find_worktree_gitdir(&git, &repo.path, &wt_staged);
    fs::write(wt_staged.join("staged_only.txt"), "staged v1\n").expect("write staged_only");
    git_ok(&wt_staged, &["add", "staged_only.txt"]);

    let reg_staged = vec![repo.path.clone(), wt_staged.clone()];
    let snap_staged = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-unborn",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_staged,
        admin_backup_dir: None,
        work_tree: Some(&wt_staged),
        branch: Some("feat/unborn-staged"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_staged,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("unborn staged rescue ok")
    .expect("unborn staged snapshot must publish");

    assert!(snap_staged.manifest.unborn_head);
    assert_eq!(snap_staged.manifest.head_sha, None);
    assert!(snap_staged.manifest.has_git_bundle);
    assert!(
        snap_staged
            .manifest
            .bundle_refs
            .contains_key("refs/grove/unborn/index"),
        "expected refs/grove/unborn/index in {:?}",
        snap_staged.manifest.bundle_refs
    );
    assert!(
        !snap_staged
            .manifest
            .bundle_refs
            .contains_key("refs/grove/snapshot"),
        "unborn snapshot must never use committed-HEAD refs/grove/snapshot: {:?}",
        snap_staged.manifest.bundle_refs
    );
    assert!(!snap_staged
        .manifest
        .bundle_refs
        .contains_key("refs/grove/unborn/worktree"));
    assert!(!snap_staged
        .manifest
        .bundle_refs
        .contains_key("refs/grove/unborn/untracked"));

    verify_bundle_deep(
        &git,
        &common_dir,
        &snap_staged.snapshot_dir.join("git-snapshot.bundle"),
        &snap_staged.manifest.bundle_refs,
        &snap_staged.manifest.prerequisite_oids,
        false,
    )
    .expect("unborn staged bundle must pass verify_bundle_deep");

    // 2. Unborn HEAD with staged file + unstaged edit to that staged file + staged-then-deleted +
    //    intent-to-add + untracked file
    let wt_mix = repo.add_worktree("wt-unborn-mix", "feat/unborn-tmp-2");
    git_ok(&wt_mix, &["checkout", "--orphan", "feat/unborn-mix"]);
    git_ok(&wt_mix, &["rm", "-rf", "."]);
    let gd_mix = find_worktree_gitdir(&git, &repo.path, &wt_mix);

    fs::write(wt_mix.join("a.txt"), "staged a\n").expect("write staged a");
    fs::write(wt_mix.join("deleted_after_stage.txt"), "staged del\n").expect("write del");
    git_ok(&wt_mix, &["add", "a.txt", "deleted_after_stage.txt"]);
    fs::write(wt_mix.join("a.txt"), "unstaged a\n").expect("modify a on disk");
    fs::remove_file(wt_mix.join("deleted_after_stage.txt")).expect("delete staged file on disk");
    fs::write(wt_mix.join("ita.txt"), "ita payload\n").expect("write ita");
    git_ok(&wt_mix, &["add", "-N", "ita.txt"]);
    fs::write(wt_mix.join("u.txt"), "untracked u\n").expect("write untracked u");

    let reg_mix = vec![repo.path.clone(), wt_mix.clone()];
    let snap_mix = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: "demo-unborn",
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_mix,
        admin_backup_dir: None,
        work_tree: Some(&wt_mix),
        branch: Some("feat/unborn-mix"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &reg_mix,
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("unborn mix rescue ok")
    .expect("unborn mix snapshot must publish");

    assert!(snap_mix.manifest.unborn_head);
    assert_eq!(snap_mix.manifest.head_sha, None);
    assert!(snap_mix.manifest.has_git_bundle);
    assert!(!snap_mix
        .manifest
        .bundle_refs
        .contains_key("refs/grove/snapshot"));
    assert!(snap_mix
        .manifest
        .bundle_refs
        .contains_key("refs/grove/unborn/index"));
    assert!(snap_mix
        .manifest
        .bundle_refs
        .contains_key("refs/grove/unborn/worktree"));
    assert!(snap_mix
        .manifest
        .bundle_refs
        .contains_key("refs/grove/unborn/untracked"));
    assert_eq!(
        snap_mix.manifest.intent_to_add_paths,
        vec!["ita.txt".to_string()]
    );

    verify_bundle_deep(
        &git,
        &common_dir,
        &snap_mix.snapshot_dir.join("git-snapshot.bundle"),
        &snap_mix.manifest.bundle_refs,
        &snap_mix.manifest.prerequisite_oids,
        false,
    )
    .expect("unborn mix bundle must pass verify_bundle_deep");
}
