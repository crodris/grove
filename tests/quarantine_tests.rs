mod support;

use grove::config::{
    read_json, write_json_atomic, GroveHome, QuarantineMode, QuarantinePhase, QuarantineRecord,
    STATE_SCHEMA_VERSION,
};
use grove::exit::{ExitCode, GroveError};
use grove::git::{list_worktrees, GitRunner};
use grove::locks::LockManager;
use grove::proc_scan::current_process_start_id;
use grove::quarantine::{
    advance_quarantine_phase, auto_rollback_dead_quarantines_for_gitdir, enter_quarantine,
    finalize_quarantine_cleanup, is_grove_quarantine_lock, list_quarantine_records,
    quarantine_referenced_snapshots, reconstruct_gitdir_from_admin_backup, rollback_quarantine,
    try_locked_dead_quarantine_rollback, verify_dir_deletable, worktree_quarantine_hash,
    ActiveQuarantine,
};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use support::{canonical, git_ok, TestRepo};
use tempfile::TempDir;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn spawn_ready_sleep_child(cwd: &Path, stdin: Stdio) -> ChildGuard {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("printf 'ready\\n'; exec sleep 30")
        .current_dir(cwd)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn sleep child");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).expect("read ready line");
    assert!(
        bytes > 0 && line.trim() == "ready",
        "unexpected child output: {line:?}"
    );
    ChildGuard::new(child)
}

fn init_test_home() -> (TempDir, GroveHome) {
    let tmp = TempDir::new().expect("create grove home tempdir");
    let root = canonical(tmp.path()).join("grove-home");
    let home = GroveHome::ensure_initialized_at(root).expect("ensure GroveHome");
    (tmp, home)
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

#[test]
fn quarantine_creates_complete_admin_backup_and_reconstructs_externally_pruned_gitdir() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt_path = repo.add_worktree("wt-prune-race", "feat/prune-race");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);

    // Stage a file, create a per-worktree ref, ensure a HEAD reflog entry exists, and write Grove markers.
    fs::write(wt_path.join("staged.txt"), "staged payload\n").expect("write staged file");
    git_ok(&wt_path, &["add", "staged.txt"]);
    git_ok(&wt_path, &["update-ref", "refs/worktree/custom", "HEAD"]);
    fs::write(gitdir.join("grove-origin"), "grove\n").expect("write grove-origin");
    fs::write(gitdir.join("grove-start.json"), "{\"version\":1}\n").expect("write grove-start");
    fs::write(gitdir.join("grove-hydrated.json"), "{\"version\":1}\n")
        .expect("write grove-hydrated");
    fs::write(gitdir.join("grove-local-sums.json"), "{\"version\":1}\n")
        .expect("write grove-local-sums");
    fs::write(
        gitdir.join("sharedindex.0123456789abcdef"),
        "sharedindex-placeholder\n",
    )
    .expect("write sharedindex");

    let aq = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt_path,
        &gitdir,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter_quarantine");

    assert!(!wt_path.exists(), "original worktree path must be moved");
    let q_path = PathBuf::from(&aq.record.quarantine_path);
    assert!(q_path.is_dir(), "quarantine_path must exist");
    assert_eq!(aq.record.phase, QuarantinePhase::Quarantined);
    assert_eq!(aq.record.mode, QuarantineMode::Rm);
    assert!(!aq.record.was_already_locked);
    assert!(
        is_grove_quarantine_lock(&gitdir, Some(std::process::id())),
        "worktree must carry grove-quarantine lock for current PID"
    );

    let backup_dir = PathBuf::from(&aq.record.admin_backup_dir);
    for required in [
        "HEAD",
        "index",
        "commondir",
        "gitdir",
        "refs/worktree/custom",
        "logs/HEAD",
        "grove-origin",
        "grove-start.json",
        "grove-hydrated.json",
        "grove-local-sums.json",
        "sharedindex.0123456789abcdef",
    ] {
        assert!(
            backup_dir.join(required).is_file(),
            "admin_backup_dir missing {required}"
        );
    }

    // Verify backend-aware reflog dump exists and contains HEAD reflog information.
    let dump_files: Vec<PathBuf> = fs::read_dir(&backup_dir)
        .expect("read backup_dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("reflog"))
        })
        .collect();
    assert!(
        !dump_files.is_empty(),
        "admin_backup_dir must contain a git reflog show dump file"
    );
    let dump_text = fs::read_to_string(&dump_files[0]).expect("read reflog dump");
    assert!(
        !dump_text.trim().is_empty(),
        "reflog dump must capture worktree HEAD reflog"
    );

    // Simulate external `git worktree prune` deleting `<gitdir>` (Git 2.38 prune race!).
    fs::remove_dir_all(&gitdir).expect("simulate external git worktree prune");
    assert!(!gitdir.exists());

    // Roll back quarantine: must reconstruct `<gitdir>`, rename back, unlock if needed, and clean up.
    rollback_quarantine(&git, &aq).expect("rollback_quarantine");

    assert!(wt_path.is_dir(), "original worktree path must be restored");
    assert!(!q_path.exists(), "quarantine_path must be moved back");
    assert!(
        gitdir.is_dir(),
        "externally pruned gitdir must be reconstructed"
    );
    assert!(
        !gitdir.join("locked").exists(),
        "gitdir must not remain locked after rollback when it was not previously locked"
    );
    assert!(
        !aq.record_path.exists(),
        "quarantine record must be deleted after rollback"
    );
    assert!(
        !backup_dir.exists(),
        "admin_backup_dir must be deleted after rollback"
    );

    // Verify staged index, refs/worktree/*, reflog, and grove markers survived reconstruction.
    let staged = git_ok(&wt_path, &["diff", "--cached", "--name-only"]);
    assert_eq!(staged, "staged.txt");
    let custom_ref = git_ok(&wt_path, &["rev-parse", "--verify", "refs/worktree/custom"]);
    assert_eq!(custom_ref, git_ok(&wt_path, &["rev-parse", "HEAD"]));
    assert!(gitdir.join("grove-origin").is_file());
    assert!(gitdir.join("grove-start.json").is_file());
    assert!(gitdir.join("grove-hydrated.json").is_file());
    assert!(gitdir.join("grove-local-sums.json").is_file());
    assert!(gitdir.join("sharedindex.0123456789abcdef").is_file());
}

#[test]
fn quarantine_rolls_back_when_open_fd_retained_across_rename() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt_path = repo.add_worktree("wt-open-fd", "feat/open-fd");
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt_path);
    let outside = repo.root.join("outside");
    fs::create_dir_all(&outside).expect("create outside dir");

    let held_file = wt_path.join("held.txt");
    fs::write(&held_file, "active fd\n").expect("write held file");
    let file = File::open(&held_file).expect("open held file");
    let mut guard = spawn_ready_sleep_child(&outside, Stdio::from(file));

    let err = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt_path,
        &gitdir,
        QuarantineMode::Rm,
        false,
    )
    .expect_err("open FD retained across rename must fail closed");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err:?}"
    );
    assert_eq!(err.exit_code(), ExitCode::SafetyRefusal);

    // Must have cleanly rolled back everything.
    assert!(
        wt_path.is_dir(),
        "worktree path must be atomically restored"
    );
    assert!(
        !gitdir.join("locked").exists(),
        "worktree lock must be released after rollback"
    );
    let q_leftovers: Vec<_> = fs::read_dir(repo.root)
        .expect("read repo root")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".grove-quarantine-"))
        })
        .collect();
    assert!(
        q_leftovers.is_empty(),
        "no .grove-quarantine-* directory may remain: {q_leftovers:?}"
    );
    assert!(
        list_quarantine_records(&home, Some("repo1"))
            .expect("list records")
            .is_empty(),
        "quarantine record must be deleted on open-FD rollback"
    );
    let wt_hash = worktree_quarantine_hash(&gitdir);
    assert!(
        !home
            .quarantine_admin_backup_dir("repo1", &wt_hash)
            .expect("backup path")
            .exists(),
        "admin_backup_dir must be deleted on open-FD rollback"
    );

    // force_ignore_open_fds = true skips the post-rename open FD refusal.
    let aq_forced = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt_path,
        &gitdir,
        QuarantineMode::Rm,
        true,
    )
    .expect("force_ignore_open_fds=true must enter quarantine");
    guard.kill_and_wait();
    rollback_quarantine(&git, &aq_forced).expect("rollback forced quarantine");
}

#[test]
fn quarantine_rollback_refuses_deleting_phase_and_refuses_clobbering_recreated_original_path() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Deleting phase refuses rollback (exit 3) and protects snapshot_id.
    let wt1 = repo.add_worktree("wt-deleting", "feat/deleting");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let mut aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");

    advance_quarantine_phase(
        &mut aq1,
        QuarantinePhase::Rescued,
        Some("20261208T120000Z-111-abcdef".to_string()),
    )
    .expect("advance to Rescued");
    advance_quarantine_phase(
        &mut aq1,
        QuarantinePhase::Deleting,
        Some("20261208T120000Z-111-abcdef".to_string()),
    )
    .expect("advance to Deleting");

    let snaps = quarantine_referenced_snapshots(&home, Some("repo1"))
        .expect("quarantine_referenced_snapshots");
    assert_eq!(
        snaps,
        HashSet::from(["20261208T120000Z-111-abcdef".to_string()])
    );

    let err_del = rollback_quarantine(&git, &aq1).expect_err("Deleting phase must refuse rollback");
    assert!(matches!(err_del, GroveError::SafetyRefusal(_)));
    assert_eq!(err_del.exit_code(), ExitCode::SafetyRefusal);
    assert!(aq1.record_path.is_file(), "record must remain intact");
    assert!(
        Path::new(&aq1.record.admin_backup_dir).is_dir(),
        "admin_backup_dir must remain intact"
    );

    // Case 2: Recreated original_path refuses clobbering (exit 3) and retains record + backup.
    let wt2 = repo.add_worktree("wt-recreated", "feat/recreated");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let aq2 = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt2,
        &gd2,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter quarantine 2");

    fs::create_dir_all(&wt2).expect("simulate external process recreating original_path");
    fs::write(wt2.join("concurrent.txt"), "do not clobber\n").expect("write concurrent file");

    let err_clobber =
        rollback_quarantine(&git, &aq2).expect_err("recreated original_path must refuse rollback");
    assert!(matches!(err_clobber, GroveError::SafetyRefusal(_)));
    assert_eq!(err_clobber.exit_code(), ExitCode::SafetyRefusal);
    assert!(
        wt2.join("concurrent.txt").is_file(),
        "recreated original_path must not be clobbered"
    );
    assert!(
        Path::new(&aq2.record.quarantine_path).is_dir(),
        "quarantine_path must remain intact"
    );
    assert!(
        aq2.record_path.is_file(),
        "quarantine record must be retained"
    );
    assert!(
        Path::new(&aq2.record.admin_backup_dir).is_dir(),
        "admin_backup_dir must be retained"
    );
}

#[test]
fn auto_rollback_dead_quarantines_recovers_dead_pid_pre_rename_and_quarantined_but_skips_live_pid()
{
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // 1. Dead-PID Quarantined record -> auto-rolled back cleanly.
    let wt1 = repo.add_worktree("wt-dead-quar", "feat/dead-quar");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let mut aq1 = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt1,
        &gd1,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter quarantine 1");
    aq1.record.pid = 999_999;
    aq1.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq1.record_path, &aq1.record, 0o600).expect("rewrite dead pid record");

    let recovered1 = auto_rollback_dead_quarantines_for_gitdir(&home, &git, "repo1", &gd1)
        .expect("auto rollback dead quarantined");
    assert!(recovered1, "dead-PID quarantined record must auto-rollback");
    assert!(wt1.is_dir(), "wt1 must be restored");
    assert!(!aq1.record_path.exists(), "record must be removed");
    assert!(!gd1.join("locked").exists(), "gitdir must be unlocked");

    // 2. Dead-PID PreRename record (crash after rename before Quarantined fsync) -> auto-rolled back cleanly.
    let wt2 = repo.add_worktree("wt-dead-pre", "feat/dead-pre");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let mut aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");
    aq2.record.phase = QuarantinePhase::PreRename;
    aq2.record.pid = 999_998;
    aq2.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq2.record_path, &aq2.record, 0o600).expect("rewrite dead pre_rename");

    let recovered2 = auto_rollback_dead_quarantines_for_gitdir(&home, &git, "repo1", &gd2)
        .expect("auto rollback dead pre_rename");
    assert!(recovered2, "dead-PID pre_rename record must auto-rollback");
    assert!(wt2.is_dir(), "wt2 must be restored");
    assert!(!aq2.record_path.exists(), "record must be removed");

    // 2b. Dead-PID PreRename record where crash happened BEFORE rename() -> auto-rolled back cleanly.
    let wt2b = repo.add_worktree("wt-dead-pre-before-rename", "feat/dead-pre-before");
    let gd2b = find_worktree_gitdir(&git, &repo.path, &wt2b);
    let mut aq2b = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt2b,
        &gd2b,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter quarantine 2b");
    fs::rename(&aq2b.record.quarantine_path, &wt2b).expect("simulate crash before rename");
    aq2b.record.phase = QuarantinePhase::PreRename;
    aq2b.record.pid = 999_996;
    aq2b.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq2b.record_path, &aq2b.record, 0o600).expect("rewrite pre_rename pre-mv");

    let recovered2b = auto_rollback_dead_quarantines_for_gitdir(&home, &git, "repo1", &gd2b)
        .expect("auto rollback dead pre_rename before rename");
    assert!(recovered2b);
    assert!(wt2b.is_dir());
    assert!(!gd2b.join("locked").exists());
    assert!(!aq2b.record_path.exists());

    // 3. Dead-PID Rescued record -> NOT auto-rolled back (requires explicit restore --recover-quarantine).
    let wt3 = repo.add_worktree("wt-dead-rescued", "feat/dead-rescued");
    let gd3 = find_worktree_gitdir(&git, &repo.path, &wt3);
    let mut aq3 = enter_quarantine(&home, &git, "repo1", &wt3, &gd3, QuarantineMode::Rm, false)
        .expect("enter quarantine 3");
    advance_quarantine_phase(
        &mut aq3,
        QuarantinePhase::Rescued,
        Some("20261208T120000Z-333-deadbe".to_string()),
    )
    .expect("advance to Rescued");
    aq3.record.pid = 999_997;
    aq3.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq3.record_path, &aq3.record, 0o600).expect("rewrite dead rescued");

    let recovered3 = auto_rollback_dead_quarantines_for_gitdir(&home, &git, "repo1", &gd3)
        .expect("auto rollback skips Rescued");
    assert!(!recovered3, "Rescued record must not auto-rollback");
    assert!(aq3.record_path.is_file());

    // 4. Live-PID Quarantined record -> left untouched.
    let wt4 = repo.add_worktree("wt-live", "feat/live");
    let gd4 = find_worktree_gitdir(&git, &repo.path, &wt4);
    let mut aq4 = enter_quarantine(&home, &git, "repo1", &wt4, &gd4, QuarantineMode::Rm, false)
        .expect("enter quarantine 4");
    aq4.record.pid = std::process::id();
    aq4.record.started_at_os = current_process_start_id().expect("self start id");
    write_json_atomic(&aq4.record_path, &aq4.record, 0o600).expect("rewrite live pid");

    let recovered4 = auto_rollback_dead_quarantines_for_gitdir(&home, &git, "repo1", &gd4)
        .expect("auto rollback skips live PID");
    assert!(!recovered4, "live-PID record must be skipped");
    assert!(aq4.record_path.is_file());
    assert!(Path::new(&aq4.record.quarantine_path).is_dir());

    rollback_quarantine(&git, &aq4).expect("cleanup wt4");
    rollback_quarantine(&git, &aq3).expect("cleanup wt3");
}

#[test]
fn quarantine_preserves_preexisting_user_lock_and_checks_lock_reason_helper() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt = repo.add_worktree("wt-user-locked", "feat/user-locked");
    let gd = find_worktree_gitdir(&git, &repo.path, &wt);
    git_ok(
        &repo.path,
        &[
            "worktree",
            "lock",
            "--reason",
            "user maintenance",
            wt.to_str().unwrap(),
        ],
    );
    assert!(!is_grove_quarantine_lock(&gd, None));

    let aq = enter_quarantine(&home, &git, "repo1", &wt, &gd, QuarantineMode::Rm, false)
        .expect("enter quarantine on already-locked worktree");
    assert!(aq.record.was_already_locked);
    assert!(!is_grove_quarantine_lock(&gd, None));

    rollback_quarantine(&git, &aq).expect("rollback preserves user lock");
    assert!(
        gd.join("locked").is_file(),
        "pre-existing user lock must remain intact after rollback"
    );
    assert_eq!(
        fs::read_to_string(gd.join("locked")).unwrap().trim(),
        "user maintenance"
    );
}

#[test]
fn verify_dir_deletable_allows_0555_same_uid_cache_and_refuses_unreadable_or_readonly_parent() {
    let tmp = TempDir::new().expect("tempdir");
    let base = canonical(tmp.path());

    // 1. Worktree containing a 0555 same-UID cache dir (Go/Bazel) is deletable via SafeRoot.
    let wt_ok = base.join("wt-cache");
    let cache = wt_ok.join(".cache/go-mod");
    fs::create_dir_all(&cache).expect("create cache dir");
    fs::write(cache.join("mod.go"), "package mod\n").expect("write mod.go");
    fs::set_permissions(cache.join("mod.go"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o555)).unwrap();

    let res_ok = verify_dir_deletable(&wt_ok);
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        res_ok.is_ok(),
        "0555 same-UID cache dir must be deletable, got {res_ok:?}"
    );

    if unsafe { libc::geteuid() } != 0 {
        // 2. Unreadable 0000 subdir fails closed with SafetyRefusal.
        let wt_unreadable = base.join("wt-unreadable");
        let locked_sub = wt_unreadable.join("docker-out");
        fs::create_dir_all(&locked_sub).expect("create locked sub");
        fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();
        let res_unreadable = verify_dir_deletable(&wt_unreadable);
        fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(res_unreadable, Err(GroveError::SafetyRefusal(_))),
            "expected SafetyRefusal on 0000 dir, got {res_unreadable:?}"
        );

        // 3. Read-only 0555 parent directory fails closed with SafetyRefusal.
        let ro_parent = base.join("ro-parent");
        let wt_child = ro_parent.join("wt-child");
        fs::create_dir_all(&wt_child).expect("create child under ro_parent");
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let res_parent = verify_dir_deletable(&wt_child);
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(res_parent, Err(GroveError::SafetyRefusal(_))),
            "expected SafetyRefusal on 0555 parent dir, got {res_parent:?}"
        );
    }

    // 4. Symlinked root is refused with SafetyRefusal.
    let sym_root = base.join("wt-symlink");
    std::os::unix::fs::symlink(&wt_ok, &sym_root).expect("create symlink root");
    let res_sym = verify_dir_deletable(&sym_root);
    assert!(
        matches!(res_sym, Err(GroveError::SafetyRefusal(_))),
        "expected SafetyRefusal on symlink root, got {res_sym:?}"
    );
}

#[test]
fn reconstruct_and_finalize_cleanup_and_corrupt_record_handling() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt = repo.add_worktree("wt-final", "feat/final");
    let gd = find_worktree_gitdir(&git, &repo.path, &wt);

    let aq = enter_quarantine(&home, &git, "repo1", &wt, &gd, QuarantineMode::Sync, false)
        .expect("enter quarantine");

    // Simulate deleting quarantine dir & gitdir, then finalize_quarantine_cleanup.
    fs::remove_dir_all(&aq.record.quarantine_path).expect("remove quarantine dir");
    fs::remove_dir_all(&gd).expect("remove gitdir");

    // Verify reconstruct_gitdir_from_admin_backup works directly too if called before deletion.
    reconstruct_gitdir_from_admin_backup(&aq.record).expect("reconstruct gitdir directly");
    assert!(gd.join("HEAD").is_file());
    assert!(gd.join("commondir").is_file());
    assert!(gd.join("gitdir").is_file());
    fs::remove_dir_all(&gd).expect("remove reconstructed gitdir");

    finalize_quarantine_cleanup(&aq).expect("finalize_quarantine_cleanup");
    assert!(!aq.record_path.exists());
    assert!(!Path::new(&aq.record.admin_backup_dir).exists());

    // Corrupt quarantine JSON fails closed in list_quarantine_records / quarantine_referenced_snapshots.
    let q_repo = home.quarantine_repo_dir("repo1").expect("q repo dir");
    fs::create_dir_all(&q_repo).expect("create q repo dir");
    let corrupt_path = q_repo.join("deadbeef00001111.json");
    fs::write(&corrupt_path, "{not valid json").expect("write corrupt json");
    assert!(list_quarantine_records(&home, Some("repo1")).is_err());
    assert!(quarantine_referenced_snapshots(&home, Some("repo1")).is_err());
    let _ = fs::remove_file(&corrupt_path);
}

#[test]
fn quarantine_hash_and_record_roundtrip_smoke() {
    let tmp = TempDir::new().expect("tempdir");
    let p1 = canonical(tmp.path()).join("repo/.git/worktrees/wt1");
    let p2 = canonical(tmp.path()).join("repo/.git/worktrees/wt2");
    let h1 = worktree_quarantine_hash(&p1);
    let h2 = worktree_quarantine_hash(&p2);
    assert_eq!(h1.len(), 16);
    assert!(h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(h1, h2);
    assert_eq!(h1, worktree_quarantine_hash(&p1));

    // Sanity check ActiveQuarantine + read_json compatibility.
    let rec = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: "repo1".to_string(),
        original_path: "/tmp/wt1".to_string(),
        quarantine_path: "/tmp/.grove-quarantine-1-abcdef".to_string(),
        gitdir: p1.to_string_lossy().into_owned(),
        admin_backup_dir: "/tmp/backup".to_string(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Quarantined,
        snapshot_id: None,
        pid: 1,
        started_at_os: "1:0".to_string(),
    };
    let rec_path = tmp.path().join("rec.json");
    write_json_atomic(&rec_path, &rec, 0o600).expect("write rec");
    let loaded: QuarantineRecord = read_json(&rec_path).expect("read rec");
    let aq = ActiveQuarantine {
        record_path: rec_path,
        record: loaded,
    };
    assert_eq!(aq.record, rec);
}

#[test]
fn rollback_quarantine_recovers_after_crash_between_backup_removal_and_record_unlink() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Crash after rename-back and admin_backup_dir deletion, while `<gitdir>/locked` still exists.
    let wt1 = repo.add_worktree("wt-crash-locked", "feat/crash-locked");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");
    fs::rename(&aq1.record.quarantine_path, &wt1).expect("simulate rename-back");
    fs::remove_dir_all(&aq1.record.admin_backup_dir).expect("simulate backup deleted before crash");
    assert!(gd1.join("locked").is_file());
    assert!(aq1.record_path.is_file());

    rollback_quarantine(&git, &aq1)
        .expect("rollback_quarantine must recover cleanly when admin_backup_dir already removed");
    assert!(wt1.is_dir());
    assert!(!gd1.join("locked").exists());
    assert!(!aq1.record_path.exists());

    // Case 2: Crash right before `unlink_if_exists(&aq.record_path)` after unlock & backup removal.
    let wt2 = repo.add_worktree("wt-crash-unlocked", "feat/crash-unlocked");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let aq2 = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt2,
        &gd2,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter quarantine 2");
    fs::rename(&aq2.record.quarantine_path, &wt2).expect("simulate rename-back");
    git_ok(&repo.path, &["worktree", "unlock", wt2.to_str().unwrap()]);
    fs::remove_dir_all(&aq2.record.admin_backup_dir).expect("simulate backup deleted before crash");
    assert!(!gd2.join("locked").exists());

    rollback_quarantine(&git, &aq2).expect(
        "rollback_quarantine must succeed even if unlock and backup deletion already finished",
    );
    assert!(wt2.is_dir());
    assert!(!aq2.record_path.exists());
}

#[test]
fn try_locked_dead_quarantine_rollback_with_pruned_gitdir_respects_lock_and_deleting_phase() {
    let (_home_tmp, home) = init_test_home();
    let locks = LockManager::from_home(&home);
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // 1. Pruned `<gitdir>`, stale in-memory `Quarantined` record, while on-disk record transitioned to `Deleting`:
    //    MUST NOT reconstruct `<gitdir>` or roll back `quarantine_path`.
    let wt1 = repo.add_worktree("wt-pruned-deleting", "feat/pruned-deleting");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let mut stale_aq1 = enter_quarantine(
        &home,
        &git,
        "repo1",
        &wt1,
        &gd1,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter quarantine 1");
    stale_aq1.record.pid = 999_991;
    stale_aq1.record.started_at_os = "1:0".to_string();
    write_json_atomic(&stale_aq1.record_path, &stale_aq1.record, 0o600).expect("write dead pid");

    // Simulate concurrent process advancing to `Deleting` and removing `<gitdir>`.
    let mut disk_aq1 = stale_aq1.clone();
    advance_quarantine_phase(
        &mut disk_aq1,
        QuarantinePhase::Deleting,
        Some("20261208T120000Z-999991-abcdef".to_string()),
    )
    .expect("advance on-disk to Deleting");
    fs::remove_dir_all(&gd1).expect("simulate pruned/deleted gitdir");

    let rolled1 = try_locked_dead_quarantine_rollback(&home, &locks, &git, &stale_aq1, false)
        .expect("must skip cleanly instead of rolling back Deleting");
    assert!(!rolled1, "must never roll back Deleting record");
    assert!(
        !gd1.exists(),
        "must not reconstruct gitdir for Deleting record"
    );
    assert!(
        !wt1.exists() && Path::new(&stale_aq1.record.quarantine_path).is_dir(),
        "quarantine directory must remain untouched when record advanced to Deleting"
    );

    // 2. Pruned `<gitdir>` with dead-PID `Quarantined` record respects `worktree.lock` in non-blocking mode
    //    and recovers cleanly once unlocked.
    let wt2 = repo.add_worktree("wt-pruned-locked", "feat/pruned-locked");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let mut aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");
    aq2.record.pid = 999_992;
    aq2.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq2.record_path, &aq2.record, 0o600).expect("write dead pid 2");

    // External prune removes `<gitdir>`, then a recovery holder reconstructs & locks `<gitdir>` in a separate LockManager.
    fs::remove_dir_all(&gd2).expect("externally prune gitdir 2");
    reconstruct_gitdir_from_admin_backup(&aq2.record).expect("reconstruct for lock holder");
    let peer_locks = LockManager::new(home.locks_dir());
    let held_peer_lock = peer_locks
        .acquire_worktree_path(&gd2, None)
        .expect("peer acquire worktree.lock");

    let skipped_busy = try_locked_dead_quarantine_rollback(&home, &locks, &git, &aq2, true)
        .expect("non-blocking rollback must skip when lock contended");
    assert!(!skipped_busy, "contended worktree.lock must skip safely");
    assert!(
        aq2.record_path.is_file() && Path::new(&aq2.record.quarantine_path).is_dir(),
        "contended lock must leave quarantine intact"
    );

    drop(held_peer_lock);
    // Re-prune `<gitdir>` so the helper exercises full reconstruction + locking + rollback end-to-end.
    fs::remove_dir_all(&gd2).expect("prune gitdir 2 again");
    let rolled2 = try_locked_dead_quarantine_rollback(&home, &locks, &git, &aq2, true)
        .expect("unlocked pruned gitdir rollback succeeds");
    assert!(
        rolled2,
        "dead-PID pruned gitdir must roll back once unlocked"
    );
    assert!(wt2.is_dir(), "wt2 must be restored");
    assert!(gd2.is_dir(), "gd2 must be reconstructed");
    assert!(!gd2.join("locked").exists(), "gd2 must be unlocked");
    assert!(!aq2.record_path.exists(), "record must be cleaned up");
}

#[test]
fn worktree_lock_remains_valid_across_gitdir_prune_and_reconstruction() {
    let (_home_tmp, home) = init_test_home();
    let locks = LockManager::from_home(&home);
    let peer_locks = LockManager::new(home.locks_dir());
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt1 = repo.add_worktree("wt-lock-stable", "feat/lock-stable");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let wt2 = repo.add_worktree("wt-lock-other", "feat/lock-other");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);

    let wt_lock = locks
        .acquire_worktree_path(&gd1, None)
        .expect("acquire initial worktree lock");
    let orig_ino = fs::metadata(&gd1).expect("stat orig gd1").ino();

    let aq = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine");

    // Simulate external `git worktree prune` removing `<gitdir>`, plus a sibling dir so
    // the reconstructed `<gitdir>` gets a fresh inode.
    fs::remove_dir_all(&gd1).expect("simulate external git worktree prune");
    // Filesystems such as ext4 reuse a freed inode number at once, so create siblings and
    // reconstruct again until the gitdir really has a new inode.
    let mut new_ino = orig_ino;
    for round in 0..16 {
        for n in 0..16 {
            fs::create_dir_all(
                gd1.parent()
                    .unwrap()
                    .join(format!("inode-bump-{round}-{n}")),
            )
            .expect("create inode bump");
        }
        reconstruct_gitdir_from_admin_backup(&aq.record).expect("reconstruct gitdir");
        new_ino = fs::metadata(&gd1).expect("stat reconstructed gd1").ino();
        if new_ino != orig_ino {
            break;
        }
        fs::remove_dir_all(&gd1).expect("retry with a fresh inode");
    }
    assert_ne!(
        new_ino, orig_ino,
        "reconstructed gitdir must have new inode"
    );

    // Peer process MUST still see contention on `gd1` while `wt_lock` is held!
    assert!(
        peer_locks
            .try_acquire_worktree_path(&gd1)
            .expect("peer try_acquire gd1")
            .is_none(),
        "worktree lock must stay contended after gitdir prune and reconstruction"
    );

    // Independent second worktree remains independently lockable.
    let other_lock = peer_locks
        .try_acquire_worktree_path(&gd2)
        .expect("peer try_acquire gd2")
        .expect("independent second worktree must remain lockable");
    drop(other_lock);

    // After releasing `wt_lock`, peer can acquire `gd1` cleanly and roll back.
    drop(wt_lock);
    let reacquired = peer_locks
        .try_acquire_worktree_path(&gd1)
        .expect("peer re-acquire gd1")
        .expect("gd1 lock must succeed after release");
    drop(reacquired);

    rollback_quarantine(&git, &aq).expect("rollback quarantine");
    assert!(wt1.is_dir());
}

#[test]
fn rollback_resumes_after_partial_backup_removal_when_gitdir_intact_but_refuses_when_gitdir_missing(
) {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Original worktree restored and gitdir intact; admin backup partially removed
    // (`admin_backup_dir/HEAD` already deleted before crash). Retry MUST succeed and clean up.
    let wt1 = repo.add_worktree("wt-partial-ok", "feat/partial-ok");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");

    fs::rename(&aq1.record.quarantine_path, &wt1).expect("simulate rename-back");
    git_ok(&repo.path, &["worktree", "unlock", wt1.to_str().unwrap()]);
    let backup1 = PathBuf::from(&aq1.record.admin_backup_dir);
    fs::remove_file(backup1.join("HEAD")).expect("simulate partial admin backup deletion");
    assert!(backup1.is_dir(), "backup dir itself still exists partially");

    rollback_quarantine(&git, &aq1)
        .expect("rollback must resume cleanup when restored worktree and gitdir are intact");
    assert!(wt1.is_dir());
    assert!(
        !backup1.exists(),
        "partial admin backup dir must be cleaned up"
    );
    assert!(
        !aq1.record_path.exists(),
        "quarantine record must be removed"
    );

    // Case 2: Same partial backup (`HEAD` deleted) PLUS missing `<gitdir>` -> reconstruction IS
    // required and MUST fail closed because the backup is incomplete.
    let wt2 = repo.add_worktree("wt-partial-missing-gd", "feat/partial-missing-gd");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");

    fs::rename(&aq2.record.quarantine_path, &wt2).expect("simulate rename-back 2");
    fs::remove_dir_all(&gd2).expect("remove gitdir so reconstruction is required");
    let backup2 = PathBuf::from(&aq2.record.admin_backup_dir);
    fs::remove_file(backup2.join("HEAD")).expect("corrupt admin backup 2");

    let err = rollback_quarantine(&git, &aq2).expect_err(
        "incomplete admin backup must fail closed when gitdir reconstruction is needed",
    );
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err:?}"
    );
    assert!(
        aq2.record_path.is_file(),
        "record must be retained on error"
    );
}

#[test]
fn rollback_preserves_user_lock_added_after_pre_rename_while_removing_grove_lock() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Stop after writing PreRename (was_already_locked = false), user adds a custom lock
    // with reason, then rollback runs -> user lock MUST be preserved.
    let wt1 = repo.add_worktree("wt-user-post-prerename", "feat/user-post-prerename");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let mut aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");
    assert!(!aq1.record.was_already_locked);
    assert!(is_grove_quarantine_lock(&gd1, Some(std::process::id())));

    // Simulate crash right after writing PreRename before Grove locked or renamed:
    fs::rename(&aq1.record.quarantine_path, &wt1).expect("undo rename");
    git_ok(&repo.path, &["worktree", "unlock", wt1.to_str().unwrap()]);
    aq1.record.phase = QuarantinePhase::PreRename;
    write_json_atomic(&aq1.record_path, &aq1.record, 0o600).expect("write pre_rename");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "lock",
            "--reason",
            "user added after pre_rename",
            wt1.to_str().unwrap(),
        ],
    );

    rollback_quarantine(&git, &aq1).expect("rollback preserves user lock");
    assert!(
        gd1.join("locked").is_file(),
        "user lock added after PreRename must be preserved on rollback"
    );
    assert_eq!(
        fs::read_to_string(gd1.join("locked")).unwrap().trim(),
        "user added after pre_rename"
    );
    assert!(!aq1.record_path.exists());

    // Case 2: Empty user lock (`git worktree lock` without `--reason`) added after PreRename
    // MUST also be preserved on rollback.
    let wt2 = repo.add_worktree("wt-user-empty-lock", "feat/user-empty-lock");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let mut aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");
    fs::rename(&aq2.record.quarantine_path, &wt2).expect("undo rename 2");
    git_ok(&repo.path, &["worktree", "unlock", wt2.to_str().unwrap()]);
    aq2.record.phase = QuarantinePhase::PreRename;
    write_json_atomic(&aq2.record_path, &aq2.record, 0o600).expect("write pre_rename 2");
    git_ok(&repo.path, &["worktree", "lock", wt2.to_str().unwrap()]);

    rollback_quarantine(&git, &aq2).expect("rollback preserves empty user lock");
    assert!(
        gd2.join("locked").is_file(),
        "empty user lock added after PreRename must be preserved on rollback"
    );

    // Case 3: Grove's own quarantine lock IS removed on normal rollback.
    let wt3 = repo.add_worktree("wt-grove-own-lock", "feat/grove-own-lock");
    let gd3 = find_worktree_gitdir(&git, &repo.path, &wt3);
    let aq3 = enter_quarantine(&home, &git, "repo1", &wt3, &gd3, QuarantineMode::Rm, false)
        .expect("enter quarantine 3");
    assert!(is_grove_quarantine_lock(&gd3, Some(std::process::id())));
    rollback_quarantine(&git, &aq3).expect("rollback removes Grove's own lock");
    assert!(
        !gd3.join("locked").exists(),
        "Grove's own quarantine lock must be removed on rollback"
    );
}

#[test]
fn quarantine_backs_up_and_restores_port_recovery_metadata_across_gitdir_prune() {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let wt = repo.add_worktree("wt-port-recovery", "feat/port-recovery");
    let gd = find_worktree_gitdir(&git, &repo.path, &wt);

    let targets_payload =
        "{\n  \"version\": 1,\n  \"files\": [\".env.local\", \"retired/.env\"]\n}\n";
    let recovery_payload = "{\n  \"version\": 1,\n  \"target_slot\": 2,\n  \"entries\": [],\n  \"managed_targets\": [\"retired/.env\"]\n}\n";
    fs::write(gd.join("grove-port-targets.json"), targets_payload)
        .expect("write grove-port-targets.json");
    fs::write(gd.join("grove-port-patch-recovery.json"), recovery_payload)
        .expect("write grove-port-patch-recovery.json");

    let aq = enter_quarantine(&home, &git, "repo1", &wt, &gd, QuarantineMode::Rm, false)
        .expect("enter quarantine");
    let backup_dir = PathBuf::from(&aq.record.admin_backup_dir);
    assert_eq!(
        fs::read_to_string(backup_dir.join("grove-port-targets.json")).unwrap(),
        targets_payload
    );
    assert_eq!(
        fs::read_to_string(backup_dir.join("grove-port-patch-recovery.json")).unwrap(),
        recovery_payload
    );

    // Externally prune `<gitdir>`, then roll back: both port recovery files must be restored.
    fs::remove_dir_all(&gd).expect("externally prune gitdir");
    rollback_quarantine(&git, &aq).expect("rollback reconstructs gitdir with port metadata");

    let restored_targets = gd.join("grove-port-targets.json");
    let restored_recovery = gd.join("grove-port-patch-recovery.json");
    assert_eq!(
        fs::read_to_string(&restored_targets).unwrap(),
        targets_payload
    );
    assert_eq!(
        fs::read_to_string(&restored_recovery).unwrap(),
        recovery_payload
    );
    assert_eq!(
        fs::metadata(&restored_targets)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&restored_recovery)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn sole_worktree_lock_survives_removing_and_recreating_entire_worktrees_dir() {
    let (_home_tmp, home) = init_test_home();
    let locks = LockManager::from_home(&home);
    let peer_locks = LockManager::new(home.locks_dir());
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let only_wt = repo.add_worktree("only-wt", "feat/only-wt");
    let only_gd = find_worktree_gitdir(&git, &repo.path, &only_wt);
    let worktrees_dir = only_gd.parent().unwrap().to_path_buf();
    let other_gd = worktrees_dir.join("other-wt");

    let lock_path_before = locks
        .worktree_lock_path_for_gitdir(&only_gd)
        .expect("lock path before");
    let wt_lock = locks
        .acquire_worktree_path(&only_gd, None)
        .expect("acquire sole-worktree lock");
    let orig_worktrees_ino = fs::metadata(&worktrees_dir).expect("stat worktrees").ino();
    let orig_gd_ino = fs::metadata(&only_gd).expect("stat only_gd").ino();

    let aq = enter_quarantine(
        &home,
        &git,
        "repo1",
        &only_wt,
        &only_gd,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter quarantine");

    // Simulate Git 2.38+ pruning the sole worktree AND removing `.git/worktrees` completely.
    fs::remove_dir_all(&worktrees_dir).expect("remove entire .git/worktrees");
    assert!(!worktrees_dir.exists());
    assert!(!only_gd.exists());

    assert_eq!(
        peer_locks
            .worktree_lock_path_for_gitdir(&only_gd)
            .expect("lock path while worktrees dir missing"),
        lock_path_before,
        "worktree lock path must remain identical when .git/worktrees is absent"
    );
    assert!(
        peer_locks
            .try_acquire_worktree_path(&only_gd)
            .expect("try_acquire while worktrees absent")
            .is_none(),
        "held lock must contend even while .git/worktrees is missing"
    );

    // Recreate `.git/worktrees` and `only-wt` with fresh inodes on both dirs.
    // Filesystems such as ext4 reuse a freed inode number at once, so keep creating directories
    // until the recreated `.git/worktrees` really has a new inode.
    for n in 0..64 {
        fs::create_dir_all(repo.common_dir().join(format!("inode-bump-{n}")))
            .expect("bump parent inode");
        fs::create_dir_all(&worktrees_dir).expect("recreate .git/worktrees");
        if fs::metadata(&worktrees_dir).unwrap().ino() != orig_worktrees_ino {
            break;
        }
        fs::remove_dir(&worktrees_dir).expect("retry with a fresh inode");
    }
    for n in 0..64 {
        fs::create_dir_all(worktrees_dir.join(format!("inode-bump-leaf-{n}")))
            .expect("bump leaf inode");
    }
    reconstruct_gitdir_from_admin_backup(&aq.record).expect("reconstruct only_gd");
    assert_ne!(
        fs::metadata(&worktrees_dir).unwrap().ino(),
        orig_worktrees_ino
    );
    assert_ne!(fs::metadata(&only_gd).unwrap().ino(), orig_gd_ino);

    assert!(
        peer_locks
            .try_acquire_worktree_path(&only_gd)
            .expect("peer try_acquire after recreate")
            .is_none(),
        "original guard must still contend after .git/worktrees and gitdir are recreated with new inodes"
    );
    let other_lock = peer_locks
        .try_acquire_worktree_path(&other_gd)
        .expect("peer try_acquire other-wt")
        .expect("distinct registration name must remain independently lockable");
    drop(other_lock);

    drop(wt_lock);
    let reacquired = peer_locks
        .try_acquire_worktree_path(&only_gd)
        .expect("peer re-acquire only_gd")
        .expect("sole worktree lock must be acquirable once released");
    drop(reacquired);

    rollback_quarantine(&git, &aq).expect("rollback quarantine");
    assert!(only_wt.is_dir());
}

#[test]
fn dead_quarantine_rollback_does_not_reconstruct_absent_worktrees_dir_under_contended_lock() {
    let (_home_tmp, home) = init_test_home();
    let locks = LockManager::from_home(&home);
    let peer_locks = LockManager::new(home.locks_dir());
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    let only_wt = repo.add_worktree("only-dead-wt", "feat/only-dead");
    let only_gd = find_worktree_gitdir(&git, &repo.path, &only_wt);
    let worktrees_dir = only_gd.parent().unwrap().to_path_buf();

    let mut aq = enter_quarantine(
        &home,
        &git,
        "repo1",
        &only_wt,
        &only_gd,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter quarantine");
    aq.record.pid = 999_990;
    aq.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq.record_path, &aq.record, 0o600).expect("write dead pid record");
    let record_bytes_before = fs::read(&aq.record_path).expect("read record before");

    // Hold `worktree.lock` on peer BEFORE deleting both `only_gd` and `.git/worktrees`.
    let held_lock = peer_locks
        .acquire_worktree_path(&only_gd, None)
        .expect("peer hold worktree.lock");
    fs::remove_dir_all(&worktrees_dir).expect("delete both only_gd and .git/worktrees");
    assert!(!worktrees_dir.exists());
    assert!(!only_gd.exists());

    // Non-blocking dead-quarantine rollback MUST see contention, return Ok(false),
    // and leave `.git/worktrees`, `<gitdir>`, and the quarantine record untouched!
    let contended = try_locked_dead_quarantine_rollback(&home, &locks, &git, &aq, true)
        .expect("contended rollback returns Ok(false)");
    assert!(!contended, "contended worktree.lock must return Ok(false)");
    assert!(
        !worktrees_dir.exists(),
        ".git/worktrees must NOT be reconstructed after failed/contended lock acquisition"
    );
    assert!(
        !only_gd.exists(),
        "gitdir must NOT be reconstructed after failed/contended lock acquisition"
    );
    assert_eq!(
        fs::read(&aq.record_path).expect("record must remain"),
        record_bytes_before,
        "quarantine record must remain untouched on contention"
    );

    // Release `worktree.lock` and retry: must acquire lock, reconstruct, and cleanly recover.
    drop(held_lock);
    let recovered = try_locked_dead_quarantine_rollback(&home, &locks, &git, &aq, true)
        .expect("unlocked rollback must succeed");
    assert!(
        recovered,
        "dead-PID quarantine must recover once lock is released"
    );
    assert!(only_wt.is_dir(), "worktree path must be restored");
    assert!(only_gd.is_dir(), "gitdir must be reconstructed");
    assert!(!only_gd.join("locked").exists(), "gitdir lock must clear");
    assert!(
        !aq.record_path.exists(),
        "quarantine record must be removed"
    );
    assert!(
        !Path::new(&aq.record.admin_backup_dir).exists(),
        "admin backup must be removed"
    );
}

#[test]
fn rollback_quarantine_retains_backup_and_record_if_reconstruction_leaves_corrupt_head_but_restores_missing_head(
) {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Worktree already at `original_path`, `<gitdir>/HEAD` is 0 bytes (corrupt/empty),
    // while `admin_backup_dir/HEAD` has the good `HEAD`. Rollback MUST return Err naming `HEAD`
    // and MUST retain both `admin_backup_dir` and `record_path`.
    let wt1 = repo.add_worktree("wt-empty-head", "feat/empty-head");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");

    fs::rename(&aq1.record.quarantine_path, &wt1).expect("move wt1 back to original_path");
    fs::write(gd1.join("HEAD"), b"").expect("corrupt HEAD to 0 bytes");
    let backup_head1 = Path::new(&aq1.record.admin_backup_dir).join("HEAD");
    assert!(
        fs::metadata(&backup_head1).unwrap().len() > 0,
        "admin backup must hold valid non-empty HEAD"
    );

    let err = rollback_quarantine(&git, &aq1).expect_err(
        "rollback must fail when 0-byte HEAD leaves gitdir invalid after reconstruction",
    );
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HEAD"),
        "error must name invalid HEAD file, got: {err_msg}"
    );
    assert!(
        aq1.record_path.is_file(),
        "quarantine record must be retained when gitdir remains invalid"
    );
    assert!(
        Path::new(&aq1.record.admin_backup_dir).is_dir() && backup_head1.is_file(),
        "admin_backup_dir and its good HEAD must be retained when gitdir remains invalid"
    );

    // Removing the corrupt 0-byte HEAD allows retry reconstruction + cleanup to succeed.
    fs::remove_file(gd1.join("HEAD")).expect("remove corrupt 0-byte HEAD");
    rollback_quarantine(&git, &aq1).expect("retry after removing corrupt HEAD succeeds");
    assert!(!aq1.record_path.exists());
    assert!(!Path::new(&aq1.record.admin_backup_dir).exists());

    // Case 2: Worktree already at `original_path`, `<gitdir>/HEAD` is missing (deleted) ->
    // reconstruction restores `HEAD`, re-validation passes, and cleanup succeeds.
    let wt2 = repo.add_worktree("wt-missing-head", "feat/missing-head");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");

    fs::rename(&aq2.record.quarantine_path, &wt2).expect("move wt2 back to original_path");
    fs::remove_file(gd2.join("HEAD")).expect("delete HEAD");

    rollback_quarantine(&git, &aq2)
        .expect("missing HEAD must be reconstructed from backup and cleaned up");
    assert!(wt2.is_dir());
    assert!(gd2.join("HEAD").is_file());
    assert!(
        !fs::read(gd2.join("HEAD")).unwrap().is_empty(),
        "restored HEAD must be non-empty"
    );
    assert!(!gd2.join("locked").exists());
    assert!(!aq2.record_path.exists());
    assert!(!Path::new(&aq2.record.admin_backup_dir).exists());
}

#[test]
fn rollback_quarantine_retains_backup_and_record_if_commondir_invalid_but_restores_missing_commondir(
) {
    let (_home_tmp, home) = init_test_home();
    let repo = TestRepo::new_local("main");
    let other_repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Case 1: Worktree already at `original_path`, `<gitdir>/commondir` points to a missing
    // directory while `admin_backup_dir/commondir` has the real `../..`. Rollback MUST fail
    // naming `commondir` and MUST retain both `admin_backup_dir` and `record_path`.
    let wt1 = repo.add_worktree("wt-missing-common-target", "feat/missing-common-target");
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    let aq1 = enter_quarantine(&home, &git, "repo1", &wt1, &gd1, QuarantineMode::Rm, false)
        .expect("enter quarantine 1");

    fs::rename(&aq1.record.quarantine_path, &wt1).expect("move wt1 back to original_path");
    fs::write(gd1.join("commondir"), "../../missing-common-dir\n")
        .expect("point commondir at missing directory");
    let backup_commondir1 = Path::new(&aq1.record.admin_backup_dir).join("commondir");
    assert_eq!(
        fs::read_to_string(&backup_commondir1).unwrap().trim(),
        "../.."
    );

    let err1 = rollback_quarantine(&git, &aq1)
        .expect_err("rollback must fail when commondir points to missing directory");
    assert!(
        err1.to_string().contains("commondir"),
        "error must name commondir, got: {err1}"
    );
    assert!(
        aq1.record_path.is_file(),
        "quarantine record must be retained when commondir is broken"
    );
    assert!(
        Path::new(&aq1.record.admin_backup_dir).is_dir() && backup_commondir1.is_file(),
        "admin_backup_dir and its good commondir must be retained when commondir is broken"
    );

    // Removing the broken commondir allows retry reconstruction + cleanup to succeed.
    fs::remove_file(gd1.join("commondir")).expect("remove broken commondir");
    rollback_quarantine(&git, &aq1).expect("retry after removing broken commondir succeeds");
    assert!(!aq1.record_path.exists());
    assert!(!Path::new(&aq1.record.admin_backup_dir).exists());

    // Case 2: `<gitdir>/commondir` points to a different real Git repo's common directory ->
    // rollback MUST fail naming `commondir` and retain `admin_backup_dir` and `record_path`.
    let wt2 = repo.add_worktree("wt-wrong-common-repo", "feat/wrong-common-repo");
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    let aq2 = enter_quarantine(&home, &git, "repo1", &wt2, &gd2, QuarantineMode::Rm, false)
        .expect("enter quarantine 2");

    fs::rename(&aq2.record.quarantine_path, &wt2).expect("move wt2 back to original_path");
    let other_common = other_repo.common_dir();
    fs::write(
        gd2.join("commondir"),
        format!("{}\n", other_common.display()),
    )
    .expect("point commondir at wrong repo");
    let backup_commondir2 = Path::new(&aq2.record.admin_backup_dir).join("commondir");

    let err2 = rollback_quarantine(&git, &aq2)
        .expect_err("rollback must fail when commondir points to wrong repository");
    assert!(
        err2.to_string().contains("commondir"),
        "error must name commondir, got: {err2}"
    );
    assert!(
        aq2.record_path.is_file(),
        "quarantine record must be retained when commondir points to wrong repository"
    );
    assert!(
        Path::new(&aq2.record.admin_backup_dir).is_dir() && backup_commondir2.is_file(),
        "admin_backup_dir must be retained when commondir points to wrong repository"
    );

    fs::remove_file(gd2.join("commondir")).expect("remove wrong commondir");
    rollback_quarantine(&git, &aq2).expect("retry after removing wrong commondir succeeds");
    assert!(!aq2.record_path.exists());
    assert!(!Path::new(&aq2.record.admin_backup_dir).exists());

    // Case 3: Missing `<gitdir>/commondir` is restored from backup and cleans up cleanly.
    let wt3 = repo.add_worktree("wt-missing-commondir-file", "feat/missing-commondir-file");
    let gd3 = find_worktree_gitdir(&git, &repo.path, &wt3);
    let aq3 = enter_quarantine(&home, &git, "repo1", &wt3, &gd3, QuarantineMode::Rm, false)
        .expect("enter quarantine 3");

    fs::rename(&aq3.record.quarantine_path, &wt3).expect("move wt3 back to original_path");
    fs::remove_file(gd3.join("commondir")).expect("delete commondir");

    rollback_quarantine(&git, &aq3)
        .expect("missing commondir must be reconstructed from backup and cleaned up");
    assert!(wt3.is_dir());
    assert_eq!(
        fs::read_to_string(gd3.join("commondir")).unwrap().trim(),
        "../.."
    );
    assert!(!gd3.join("locked").exists());
    assert!(!aq3.record_path.exists());
    assert!(!Path::new(&aq3.record.admin_backup_dir).exists());
}
