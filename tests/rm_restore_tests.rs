mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    read_json, write_json_atomic, CleanupConfig, GroveHome, QuarantineMode, QuarantinePhase,
    QuarantineRecord, SavedManifest, SlotsState, UserConfig, STATE_SCHEMA_VERSION,
};
use grove::exit::GroveError;
use grove::git::{list_worktrees, resolve_baseline, GitRunner};
use grove::locks::LockManager;
use grove::ports::free_slot_for_gitdir;
use grove::quarantine::{advance_quarantine_phase, enter_quarantine, worktree_quarantine_hash};
use grove::rescue::{
    create_and_verify_snapshot, create_and_verify_snapshot_with_hook, RescueRequest,
};
use grove::restore::{
    apply_snapshot, list_snapshots, prune_saved_snapshots, recover_quarantine, RestoreApplyOptions,
};
use grove::rm::{run_rm, run_rm_with_prelock_hook, RmOptions};
use grove::SCRUBBED_GIT_ENV_VARS;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::Duration;
use support::{canonical, git_cmd, git_ok, TestRepo};
use tempfile::TempDir;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct ModeGuard {
    path: PathBuf,
    orig_mode: u32,
}

impl ModeGuard {
    fn chmod(path: &Path, new_mode: u32) -> Self {
        let orig_mode = fs::metadata(path).expect("stat").permissions().mode() & 0o7777;
        fs::set_permissions(path, fs::Permissions::from_mode(new_mode)).expect("chmod");
        Self {
            path: path.to_path_buf(),
            orig_mode,
        }
    }
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.orig_mode));
    }
}

fn spawn_ready_sleep_child(cwd: &Path) -> ChildGuard {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("printf 'ready\\n'; exec sleep 30")
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn sleep child");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read ready");
    assert!(n > 0 && line.trim() == "ready", "unexpected line: {line:?}");
    ChildGuard::new(child)
}

fn grove_cmd(home_dir: &Path, grove_home: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env_remove("T3_WORKTREES_DIR")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Grove Test")
        .env("GIT_AUTHOR_EMAIL", "grove-test@example.com")
        .env("GIT_COMMITTER_NAME", "Grove Test")
        .env("GIT_COMMITTER_EMAIL", "grove-test@example.com")
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(cwd);
    cmd
}

fn init_env() -> (TempDir, PathBuf, PathBuf, GroveHome, LockManager) {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = canonical(tmp.path());
    let grove_home = home_dir.join(".grove");
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).expect("init GroveHome");
    let locks = LockManager::from_home(&home);
    (tmp, home_dir, grove_home, home, locks)
}

fn enrolled_repo_id(grove_home: &Path, common_dir: &Path) -> String {
    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let canon_common = canonical(common_dir);
    cfg.repos
        .iter()
        .find(|(_, e)| canonical(&e.canonical_common_dir) == canon_common)
        .map(|(id, _)| id.clone())
        .expect("enrolled repo id")
}

fn find_worktree_gitdir(git: &GitRunner, repo_path: &Path, wt_path: &Path) -> PathBuf {
    let canon_wt = canonical(wt_path);
    list_worktrees(git, repo_path)
        .expect("list_worktrees")
        .into_iter()
        .find(|w| w.path == canon_wt)
        .expect("find registered worktree")
        .gitdir
}

fn snapshot_tree_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for p in entries {
            let meta = fs::symlink_metadata(&p).expect("lstat");
            let rel = p.strip_prefix(base).expect("strip").to_path_buf();
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.file_type().is_symlink() {
                out.insert(
                    rel,
                    fs::read_link(&p)
                        .expect("read_link")
                        .as_os_str()
                        .as_bytes()
                        .to_vec(),
                );
            } else {
                out.insert(rel, fs::read(&p).expect("read"));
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
    let c = CString::new(path.as_os_str().as_bytes()).expect("cstr");
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
}

#[test]
fn rm_refuses_immutable_targets_even_with_force() {
    let (_tmp, home_dir, grove_home, _home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    // Enroll non-bare repo.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // 1. `grove rm main --force` refused (exit 3)
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "main", "--force"])
        .assert()
        .code(3);
    assert!(repo.path.is_dir());

    // 2. Caller's `cwd` inside target worktree refused even with `--force` (exit 3)
    let wt_cwd = repo.add_worktree("wt-cwd", "feat/cwd");
    grove_cmd(&home_dir, &grove_home, &wt_cwd)
        .args(["rm", "feat/cwd", "--force"])
        .assert()
        .code(3);
    assert!(wt_cwd.is_dir());

    // 3. Descendant registered linked worktree refused even with `--force` (exit 3)
    let wt_parent = repo.add_worktree("wt-parent", "feat/parent");
    let wt_child_raw = wt_parent.join("nested-wt");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/child",
        wt_child_raw.to_str().unwrap(),
    ]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/parent", "--force"])
        .assert()
        .code(3);
    assert!(wt_parent.is_dir());

    // 4. In-progress Git op (MERGE_HEAD) refused even with `--force` (exit 3)
    let wt_merge = repo.add_worktree("wt-merge", "feat/merge");
    let wt_merge_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_merge);
    fs::write(
        wt_merge_gitdir.join("MERGE_HEAD"),
        format!("{}\n", repo.head_oid()),
    )
    .expect("write MERGE_HEAD");
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/merge", "--force"])
        .assert()
        .code(3);
    assert!(wt_merge.is_dir());

    // 5. Dirty submodule refused even with `--force` (exit 3)
    let sub_origin = repo.root.join("sub-origin");
    fs::create_dir_all(&sub_origin).unwrap();
    git_ok(&sub_origin, &["init", "-b", "main"]);
    git_ok(&sub_origin, &["config", "user.name", "Test"]);
    git_ok(&sub_origin, &["config", "user.email", "test@example.com"]);
    fs::write(sub_origin.join("lib.rs"), "pub fn x() {}\n").unwrap();
    git_ok(&sub_origin, &["add", "lib.rs"]);
    git_ok(&sub_origin, &["commit", "-m", "sub init"]);

    repo.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        sub_origin.to_str().unwrap(),
        "submod",
    ]);
    repo.git(&["commit", "-m", "add submod"]);
    repo.git(&["push", "origin", "main"]);

    let wt_dirty_sub = repo.add_worktree("wt-dirty-sub", "feat/dirty-sub");
    git_ok(
        &wt_dirty_sub,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
        ],
    );
    fs::write(wt_dirty_sub.join("submod/untracked.txt"), "dirty\n").unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/dirty-sub", "--force"])
        .assert()
        .code(3);
    assert!(wt_dirty_sub.is_dir());

    // 6. Unborn HEAD with dirty/untracked files refused even with `--force` (exit 3)
    let wt_unborn = repo.add_worktree("wt-unborn", "feat/unborn-tmp");
    git_ok(&wt_unborn, &["checkout", "--orphan", "feat/unborn-dirty"]);
    git_ok(&wt_unborn, &["rm", "-rf", "."]);
    fs::write(wt_unborn.join("dirty-unborn.txt"), "untracked on unborn\n").unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/unborn-dirty", "--force"])
        .assert()
        .code(3);
    assert!(wt_unborn.is_dir());

    // 7. Unreadable `0000` directory refused even with `--force` (exit 3)
    let wt_unreadable = repo.add_worktree("wt-unreadable", "feat/unreadable");
    let locked_sub = wt_unreadable.join("locked-dir");
    fs::create_dir_all(&locked_sub).unwrap();
    fs::write(locked_sub.join("secret.txt"), "data\n").unwrap();
    {
        let _guard = ModeGuard::chmod(&locked_sub, 0o000);
        grove_cmd(&home_dir, &grove_home, &repo.path)
            .args(["rm", "feat/unreadable", "--force"])
            .assert()
            .code(3);
        assert!(wt_unreadable.is_dir());
    }

    // 8. Active quarantine record refused even with `--force` (exit 3)
    let wt_quar = repo.add_worktree("wt-quar", "feat/quar");
    let wt_quar_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_quar);
    let wt_hash = worktree_quarantine_hash(&wt_quar_gitdir);
    let q_rec = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: wt_quar.to_string_lossy().into_owned(),
        quarantine_path: repo
            .root
            .join(".grove-quarantine-999-abcdef")
            .to_string_lossy()
            .into_owned(),
        gitdir: wt_quar_gitdir.to_string_lossy().into_owned(),
        admin_backup_dir: grove_home
            .join("quarantine")
            .join(&repo_id)
            .join(format!("{wt_hash}-admin"))
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Quarantined,
        snapshot_id: None,
        pid: 999_999,
        started_at_os: "12345".to_string(),
    };
    let q_parent = grove_home.join("quarantine");
    fs::create_dir_all(&q_parent).unwrap();
    fs::set_permissions(&q_parent, fs::Permissions::from_mode(0o700)).unwrap();
    let q_repo_dir = q_parent.join(&repo_id);
    fs::create_dir_all(&q_repo_dir).unwrap();
    fs::set_permissions(&q_repo_dir, fs::Permissions::from_mode(0o700)).unwrap();
    write_json_atomic(&q_repo_dir.join(format!("{wt_hash}.json")), &q_rec, 0o600).unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/quar", "--force"])
        .assert()
        .code(3);

    // 9. Bare repo: bare-primary checkout AND configured `env_source` refused even with `--force` (exit 3)
    let bare = support::BareTestRepo::new("main");
    let bare_primary = bare.add_worktree_existing("primary-main", "main");
    let bare_env_wt = bare.add_worktree_new_branch("env-wt", "feat/env-src", "main");
    let bare_other = bare.add_worktree_new_branch("other-wt", "feat/other", "main");

    grove_cmd(&home_dir, &grove_home, &bare_primary)
        .args(["init", "--yes"])
        .assert()
        .success();
    let bare_repo_id = enrolled_repo_id(&grove_home, &bare.bare_path);
    {
        let mut cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
        cfg.repos.get_mut(&bare_repo_id).unwrap().env_source = Some(bare_env_wt.clone());
        cfg.save_atomic(&grove_home.join("config.toml")).unwrap();
    }

    grove_cmd(&home_dir, &grove_home, &bare_other)
        .args(["rm", "main", "--force"])
        .assert()
        .code(3);
    assert!(bare_primary.is_dir());

    grove_cmd(&home_dir, &grove_home, &bare_other)
        .args(["rm", bare_env_wt.to_str().unwrap(), "--force"])
        .assert()
        .code(3);
    assert!(bare_env_wt.is_dir());

    // 10. Overridable & special-flag gates: locked / open process / FIFO / max_rescue_mib
    let wt_overridable = repo.add_worktree("wt-overridable", "feat/overridable");
    repo.git(&["worktree", "lock", wt_overridable.to_str().unwrap()]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/overridable"])
        .assert()
        .code(3);
    {
        let _child = spawn_ready_sleep_child(&wt_overridable);
        // Even if unlocked, open process refuses without `--force`.
        repo.git(&["worktree", "unlock", wt_overridable.to_str().unwrap()]);
        grove_cmd(&home_dir, &grove_home, &repo.path)
            .args(["rm", "feat/overridable"])
            .assert()
            .code(3);
    }
    // Special file (FIFO) refuses even with `--force` unless `--skip-special-files`!
    let fifo_path = wt_overridable.join("pipe.sock");
    mkfifo_at(&fifo_path);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/overridable", "--force"])
        .assert()
        .code(3);
    assert!(wt_overridable.is_dir());

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/overridable", "--force", "--skip-special-files"])
        .assert()
        .success();
    assert!(!wt_overridable.exists());

    // Large rescue cap (`max_rescue_mib = 0` or `1` with 2 MiB ignored file) refuses even with `--force` unless `--allow-large-rescue`!
    let wt_big = repo.add_worktree("wt-big", "feat/big");
    fs::write(wt_big.join("big.sqlite"), vec![b'B'; 2 * 1024 * 1024]).unwrap();
    repo.commit_file(".gitignore", "*.sqlite\n", "ignore sqlite");
    fs::write(wt_big.join(".gitignore"), "*.sqlite\n").unwrap();
    {
        let mut cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
        cfg.repos.get_mut(&repo_id).unwrap().cleanup.max_rescue_mib = Some(1);
        cfg.save_atomic(&grove_home.join("config.toml")).unwrap();
    }
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/big", "--force"])
        .assert()
        .code(3);
    assert!(wt_big.is_dir());

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/big", "--allow-large-rescue"])
        .assert()
        .success();
    assert!(!wt_big.exists());
}

#[test]
fn rm_then_restore_apply_roundtrips_dirty_worktree_without_polluting_shared_refs() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    // Commit baseline tracked files + `.gitignore` before enrolling.
    repo.commit_file("assume.txt", "original assume\n", "add assume.txt");
    repo.commit_file(
        ".gitignore",
        "prisma/\nlocal-link\n.env.rescue\nnested-repo/\n",
        "gitignore",
    );

    // Add submodule `submod` with Bucket-4 `dev.sqlite`.
    let sub_origin = repo.root.join("sub-origin.git");
    let sub_seed = repo.root.join("sub-seed");
    fs::create_dir_all(&sub_origin).unwrap();
    fs::create_dir_all(&sub_seed).unwrap();
    git_ok(&sub_origin, &["init", "--bare", "-b", "main"]);
    git_ok(&sub_seed, &["init", "-b", "main"]);
    git_ok(&sub_seed, &["config", "user.name", "Test"]);
    git_ok(&sub_seed, &["config", "user.email", "test@example.com"]);
    fs::write(sub_seed.join(".gitignore"), "*.sqlite\n").unwrap();
    fs::write(sub_seed.join("mod.rs"), "pub fn sub() -> i32 { 7 }\n").unwrap();
    git_ok(&sub_seed, &["add", "."]);
    git_ok(&sub_seed, &["commit", "-m", "sub init"]);
    git_ok(
        &sub_seed,
        &["push", sub_origin.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    fs::remove_dir_all(&sub_seed).unwrap();

    repo.git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        sub_origin.to_str().unwrap(),
        "submod",
    ]);
    repo.git(&["commit", "-m", "add submod"]);
    repo.git(&["push", "origin", "main"]);

    // Enroll repository and set `secret_mode = "0640"`.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    {
        let mut cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
        cfg.repos.get_mut(&repo_id).unwrap().env.secret_mode = Some("0640".to_string());
        cfg.save_atomic(&grove_home.join("config.toml")).unwrap();
    }

    // Install a hook sentinel in `.git/hooks/post-checkout` (after `grove init`) to verify
    // `grove restore --apply` disables hooks during restoration.
    let hook_sentinel = repo.root.join("hook-ran.sentinel");
    let hook_path = repo.common_dir().join("hooks/post-checkout");
    support::write_executable_script(
        &hook_path,
        &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", hook_sentinel.display()),
    );

    // Create target worktree via `grove new feat/dirty` (allocates a slot).
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/dirty"])
        .output()
        .expect("grove new");
    assert!(
        new_out.status.success(),
        "grove new failed: {}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
    let _ = fs::remove_file(&hook_sentinel);

    // Verify a port slot was allocated for `wt_gitdir`.
    let slots_before: SlotsState = read_json(&home.slots_path()).expect("read slots");
    assert!(
        slots_before
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == wt_gitdir),
        "expected slot allocated for {}",
        wt_gitdir.display()
    );

    // Initialize submodule with `submod/dev.sqlite`.
    git_ok(
        &wt,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
        ],
    );
    let sub_db_bytes = b"SQLite submod data\x00\x01\x02";
    fs::write(wt.join("submod/dev.sqlite"), sub_db_bytes).unwrap();

    // Create standalone clean nested `.git` repo (`nested-repo/`).
    let nested = wt.join("nested-repo");
    fs::create_dir_all(&nested).unwrap();
    git_ok(&nested, &["init", "-b", "main"]);
    git_ok(&nested, &["config", "user.name", "Test"]);
    git_ok(&nested, &["config", "user.email", "test@example.com"]);
    fs::write(nested.join("inner.txt"), "nested tracked\n").unwrap();
    git_ok(&nested, &["add", "inner.txt"]);
    git_ok(&nested, &["commit", "-m", "nested commit"]);

    // Populate dirty worktree state: staged, unstaged, untracked, `git add -N`, `assume-unchanged`,
    // Bucket-4 `prisma/dev.db`, secret `.env.rescue`, and Bucket-4 symlink.
    fs::write(wt.join("staged.txt"), "staged payload\n").unwrap();
    git_ok(&wt, &["add", "staged.txt"]);
    fs::write(wt.join("README.md"), "# unstaged edit\n").unwrap();
    fs::write(wt.join("untracked.txt"), "untracked payload\n").unwrap();
    fs::write(wt.join("ita.txt"), "intent to add payload\n").unwrap();
    git_ok(&wt, &["add", "-N", "ita.txt"]);
    git_ok(&wt, &["update-index", "--assume-unchanged", "assume.txt"]);
    fs::write(wt.join("assume.txt"), "hidden assume edit\n").unwrap();

    let prisma_bytes = b"SQLite format 3\x00prisma-db-bytes";
    fs::create_dir_all(wt.join("prisma")).unwrap();
    fs::write(wt.join("prisma/dev.db"), prisma_bytes).unwrap();
    fs::write(wt.join(".env.rescue"), "API_KEY=secret123\n").unwrap();
    std::os::unix::fs::symlink("../outside", wt.join("local-link")).unwrap();

    // Snapshot `.git/refs` and `.git/objects` BEFORE `grove rm`.
    let refs_before = snapshot_tree_bytes(&repo.common_dir().join("refs"));
    let objects_before = snapshot_tree_bytes(&repo.common_dir().join("objects"));

    // Run `grove rm feat/dirty` via CLI.
    let rm_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/dirty"])
        .output()
        .expect("run grove rm");
    assert!(
        rm_out.status.success(),
        "grove rm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rm_out.stdout),
        String::from_utf8_lossy(&rm_out.stderr)
    );

    assert!(!wt.exists(), "worktree directory must be removed");
    assert!(!wt_gitdir.exists(), "worktree gitdir must be removed");
    assert_eq!(
        snapshot_tree_bytes(&repo.common_dir().join("refs")),
        refs_before,
        "grove rm must leave .git/refs untouched and never delete local branches"
    );
    assert_eq!(
        snapshot_tree_bytes(&repo.common_dir().join("objects")),
        objects_before,
        "grove rm must leave .git/objects untouched"
    );

    let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots");
    assert!(
        !slots_after
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == wt_gitdir),
        "port slot must be freed after grove rm"
    );
    assert!(
        repo.common_dir().join("refs/heads/feat/dirty").is_file()
            || !git_ok(
                &repo.path,
                &["rev-parse", "--verify", "refs/heads/feat/dirty"]
            )
            .is_empty(),
        "local branch feat/dirty must still exist"
    );

    // Find the snapshot ID via `list_snapshots`.
    let snapshots =
        list_snapshots(&home, &git, Some(&repo.path), None, false, None).expect("list_snapshots");
    assert_eq!(snapshots.len(), 1);
    let snap_id = snapshots[0].manifest.snapshot_id.clone();

    // Run `grove restore --apply <id> --with-nested` via CLI.
    let _ = fs::remove_file(&hook_sentinel);
    let restore_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", &snap_id, "--with-nested"])
        .output()
        .expect("run grove restore --apply");
    assert!(
        restore_out.status.success(),
        "grove restore --apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );

    // Zero shared recovery branches created, hooks never ran!
    assert_eq!(
        snapshot_tree_bytes(&repo.common_dir().join("refs")),
        refs_before,
        "restore --apply must not create shared recovery branches in .git/refs"
    );
    assert!(
        !hook_sentinel.exists(),
        "post-checkout hook must stay disabled during restore --apply"
    );

    // Locate the restored worktree (must be detached!).
    let wts_after = list_worktrees(&git, &repo.path).expect("list_worktrees");
    let restored_wt = wts_after
        .iter()
        .find(|w| !w.is_bare && w.path != repo.path && w.is_detached)
        .expect("detached recovery worktree must exist");
    let r_path = &restored_wt.path;

    // Verify nested repo & submodule were restored BEFORE `files/`.
    assert!(r_path.join("nested-repo/.git").exists());
    assert_eq!(
        fs::read_to_string(r_path.join("nested-repo/inner.txt")).unwrap(),
        "nested tracked\n"
    );
    assert!(r_path.join("submod/.git").exists());
    assert_eq!(
        fs::read(r_path.join("submod/dev.sqlite")).unwrap(),
        sub_db_bytes
    );
    assert_eq!(
        fs::read(r_path.join("prisma/dev.db")).unwrap(),
        prisma_bytes
    );

    let sub_db_mode = fs::metadata(r_path.join("submod/dev.sqlite"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let prisma_mode = fs::metadata(r_path.join("prisma/dev.db"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let env_mode = fs::metadata(r_path.join(".env.rescue"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sub_db_mode & 0o077, 0);
    assert_eq!(prisma_mode & 0o077, 0);
    assert_eq!(
        env_mode, 0o640,
        "secret_mode 0640 must be applied via fchmod"
    );

    // Verify git status reproduces staged, unstaged, untracked, ita, assume-unchanged.
    let status = String::from_utf8_lossy(&git_cmd(r_path, &["status", "--porcelain=v1"]).stdout)
        .into_owned();
    assert!(status.contains("A  staged.txt"), "status={status:?}");
    assert!(status.contains(" M README.md"), "status={status:?}");
    assert!(status.contains(" M assume.txt"), "status={status:?}");
    assert!(status.contains("?? untracked.txt"), "status={status:?}");
    assert!(status.contains(" A ita.txt"), "status={status:?}");
    assert_eq!(
        fs::read_to_string(r_path.join("ita.txt")).unwrap(),
        "intent to add payload\n"
    );
    assert_eq!(
        fs::read_to_string(r_path.join("assume.txt")).unwrap(),
        "hidden assume edit\n"
    );
    let restore_msg = format!(
        "{}\n{}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert!(
        restore_msg.contains("local-link") && restore_msg.contains("../outside"),
        "expected symlink rescue notice in output: {restore_msg}"
    );

    // Without `--with-nested`, `files/submod/dev.sqlite` is skipped and instructions printed.
    let no_nested_dest = repo.root.join("restore-no-nested");
    let no_nested_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--path",
            no_nested_dest.to_str().unwrap(),
        ])
        .output()
        .expect("restore without --with-nested");
    assert!(no_nested_out.status.success());
    assert!(
        !no_nested_dest.join("submod/dev.sqlite").exists(),
        "must not overlay files/<submod>/ onto uninitialized submodule without --with-nested"
    );
    let combined_msg = format!(
        "{}\n{}",
        String::from_utf8_lossy(&no_nested_out.stdout),
        String::from_utf8_lossy(&no_nested_out.stderr)
    );
    assert!(
        combined_msg.contains("--with-nested"),
        "expected restore instructions mentioning --with-nested: {combined_msg}"
    );
}

/// `grove restore` must reapply the sticky untrusted-PR flag: the restored detached worktree
/// otherwise evaluates as a plain unverified checkout with the weaker `y` prompt.
#[test]
fn restore_apply_reapplies_sticky_untrusted_pr_flag() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt = repo.add_worktree("wt-pr-restore", "pr-restore");
    fs::write(wt.join("pr.txt"), "fork change\n").unwrap();
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "fork commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-restore.github-pr-owner-number",
            "fork#9",
        ],
    );
    // First evaluation records the sticky flag (exit 10: untrusted PR).
    let hydrate = grove_cmd(&home_dir, &grove_home, &wt)
        .args(["hydrate"])
        .output()
        .expect("grove hydrate");
    assert_eq!(hydrate.status.code(), Some(10));
    fs::write(wt.join("scratch.txt"), "unsaved work\n").unwrap();

    let rm_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", wt.to_str().unwrap()])
        .output()
        .expect("grove rm");
    assert!(
        rm_out.status.success(),
        "grove rm failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    let snapshots =
        list_snapshots(&home, &git, Some(&repo.path), None, false, None).expect("list_snapshots");
    assert_eq!(snapshots.len(), 1);
    assert!(snapshots[0].manifest.untrusted_pr);
    let snap_id = snapshots[0].manifest.snapshot_id.clone();

    let restore_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", &snap_id])
        .output()
        .expect("grove restore --apply");
    assert!(
        restore_out.status.success(),
        "grove restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restored = list_worktrees(&git, &repo.path)
        .expect("list_worktrees")
        .into_iter()
        .find(|w| !w.is_bare && w.path != repo.path && w.is_detached)
        .expect("detached recovery worktree");

    let rehydrate = grove_cmd(&home_dir, &grove_home, &restored.path)
        .args(["hydrate"])
        .output()
        .expect("grove hydrate on restored worktree");
    let stderr = String::from_utf8_lossy(&rehydrate.stderr);
    assert_eq!(rehydrate.status.code(), Some(10), "stderr={stderr}");
    assert!(
        stderr.contains("untrusted PR"),
        "restored PR worktree must stay an untrusted PR, stderr={stderr}"
    );
}

/// An unborn-HEAD recovery worktree must keep the sticky untrusted-PR flag from the snapshot.
#[test]
fn restore_apply_reapplies_sticky_untrusted_pr_flag_on_unborn_head() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file(".gitignore", "orphan-notes.db\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt = repo.add_worktree("wt-unborn-pr", "feat/unborn-pr-tmp");
    git_ok(&wt, &["checkout", "--orphan", "feat/unborn-pr"]);
    git_ok(&wt, &["rm", "-rf", "."]);
    fs::write(repo.common_dir().join("info/exclude"), "orphan-notes.db\n").unwrap();
    fs::write(wt.join("orphan-notes.db"), b"unborn-db-payload").unwrap();
    let gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
    fs::write(
        gitdir.join("grove-start.json"),
        r#"{"version":1,"branch":null,"start_sha":"","start_trusted":false,"untrusted_pr":true}"#,
    )
    .unwrap();

    let rm_out = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm unborn PR worktree");
    let snap_id = rm_out.snapshot_id.expect("snapshot id");

    let dest = repo.root.join("restored-unborn-pr");
    apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_id,
            repo_id: None,
            path: Some(dest.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("apply unborn PR snapshot");

    let restored_gitdir = find_worktree_gitdir(&git, &repo.path, &dest);
    let marker = fs::read_to_string(restored_gitdir.join("grove-start.json"))
        .expect("restored unborn worktree must carry grove-start.json");
    assert!(
        marker.contains("\"untrusted_pr\": true") || marker.contains("\"untrusted_pr\":true"),
        "sticky flag lost on unborn-HEAD restore: {marker}"
    );
}

#[test]
fn restore_apply_handles_unborn_head_in_place_lock_order_conflict_sidecars_and_recloned_repo() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    repo.commit_file(".gitignore", "prisma/\norphan-notes.db\n", "gitignore");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // 1. Clean unborn-HEAD worktree with Bucket-4 `orphan-notes.db`
    let wt_unborn = repo.add_worktree("wt-unborn-clean", "feat/unborn-tmp");
    git_ok(&wt_unborn, &["checkout", "--orphan", "feat/clean-orphan"]);
    git_ok(&wt_unborn, &["rm", "-rf", "."]);
    fs::write(repo.common_dir().join("info/exclude"), "orphan-notes.db\n").unwrap();
    fs::write(wt_unborn.join("orphan-notes.db"), b"unborn-db-payload").unwrap();

    let rm_unborn = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt_unborn.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm clean unborn HEAD");
    let unborn_snap_id = rm_unborn.snapshot_id.expect("unborn snapshot id");

    let unborn_dest = repo.root.join("restored-unborn");
    let unborn_out = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: unborn_snap_id,
            repo_id: None,
            path: Some(unborn_dest.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("apply unborn snapshot");
    assert_eq!(unborn_out.worktree_path, canonical(&unborn_dest));
    // Verify HEAD is unborn and index is empty!
    let head_check = git_cmd(&unborn_dest, &["rev-parse", "--verify", "HEAD"]);
    assert!(
        !head_check.status.success(),
        "restored unborn worktree must have unborn HEAD"
    );
    assert!(git_ok(&unborn_dest, &["ls-files"]).is_empty());
    assert_eq!(
        fs::read(unborn_dest.join("orphan-notes.db")).unwrap(),
        b"unborn-db-payload"
    );

    // 2. `--in-place` cleanliness, lock ordering (`worktree.lock` BEFORE `saved.lock`), & conflict sidecars
    let wt_src = repo.add_worktree("wt-src", "feat/inplace-src");
    let base_head = git_ok(&wt_src, &["rev-parse", "HEAD"]);
    fs::create_dir_all(wt_src.join("prisma")).unwrap();
    fs::write(wt_src.join("prisma/dev.db"), b"rescued-db-v1").unwrap();
    fs::write(wt_src.join("README.md"), "# rescued edit\n").unwrap();
    let rm_src = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/inplace-src".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt-src");
    let snap_id = rm_src.snapshot_id.expect("snap_id");

    let wt_target = repo.add_worktree("wt-target", "feat/inplace-target");
    let wt_target_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_target);

    // Dirty target refused without `--force` (exit 3)
    fs::write(wt_target.join("dirty.txt"), "uncommitted\n").unwrap();
    let err_dirty = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_target,
        &RestoreApplyOptions {
            snapshot_id: snap_id.clone(),
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err("dirty --in-place must refuse");
    assert!(matches!(err_dirty, GroveError::SafetyRefusal(_)));
    fs::remove_file(wt_target.join("dirty.txt")).unwrap();

    // Wrong HEAD refused without `--force` (exit 3)
    fs::write(wt_target.join("other.txt"), "ahead commit\n").unwrap();
    git_ok(&wt_target, &["add", "other.txt"]);
    git_ok(&wt_target, &["commit", "-m", "move HEAD"]);
    let err_head = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_target,
        &RestoreApplyOptions {
            snapshot_id: snap_id.clone(),
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err("mismatched HEAD --in-place must refuse");
    assert!(matches!(err_head, GroveError::SafetyRefusal(_)));
    git_ok(&wt_target, &["reset", "--hard", &base_head]);

    // Verify canonical lock ordering on `--in-place`: `worktree.lock` (Rank 2) acquired BEFORE `saved.lock` (Rank 5)!
    // Hold `worktree.lock` in this thread while another thread enters `apply_snapshot(--in-place)`.
    // Then acquire `saved.lock` in this thread — if `apply_snapshot` tried to take `saved.lock` first,
    // either `LockManager` would reject it or `acquire_saved` here would deadlock!
    {
        let home_bg = home.clone();
        let wt_bg = wt_target.clone();
        let snap_bg = snap_id.clone();

        let held_wt = locks
            .acquire_worktree_path(&wt_target_gitdir, None)
            .expect("hold worktree lock");
        let barrier = Arc::new(Barrier::new(2));
        let barrier_bg = Arc::clone(&barrier);

        let handle = std::thread::spawn(move || {
            let locks_bg = LockManager::from_home(&home_bg);
            let git_bg = GitRunner::new();
            barrier_bg.wait();
            apply_snapshot(
                &home_bg,
                &locks_bg,
                &git_bg,
                &wt_bg,
                &RestoreApplyOptions {
                    snapshot_id: snap_bg,
                    repo_id: None,
                    path: None,
                    branch: None,
                    in_place: true,
                    force: false,
                    overwrite: false,
                    with_nested: false,
                },
            )
        });

        barrier.wait();
        std::thread::sleep(Duration::from_millis(80));
        // Must succeed immediately without waiting on background `apply_snapshot`!
        let _saved_lock = locks
            .acquire_saved(
                &repo_id,
                Some(std::time::Instant::now() + Duration::from_secs(2)),
            )
            .expect("saved.lock must still be free while apply_snapshot(--in-place) waits on worktree.lock");
        drop(_saved_lock);
        drop(held_wt);

        let bg_res = handle
            .join()
            .expect("join thread")
            .expect("bg apply_snapshot");
        assert_eq!(bg_res.worktree_path, wt_target);
    }

    // Conflict sidecars without `--overwrite`:
    // Reset README.md so `stash apply` cleanly re-applies, keep `prisma/dev.db` as existing file!
    git_ok(&wt_target, &["checkout", "--", "README.md"]);
    fs::write(wt_target.join("prisma/dev.db"), b"existing-user-db").unwrap();

    let sidecar_out = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_target,
        &RestoreApplyOptions {
            snapshot_id: snap_id.clone(),
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("in-place conflict sidecar 1");
    assert_eq!(
        fs::read(wt_target.join("prisma/dev.db")).unwrap(),
        b"existing-user-db"
    );
    assert_eq!(sidecar_out.conflict_sidecars.len(), 1);
    assert!(sidecar_out.conflict_sidecars[0]
        .to_string_lossy()
        .ends_with("prisma/dev.db.grove-restored.1"));
    assert_eq!(
        fs::read(&sidecar_out.conflict_sidecars[0]).unwrap(),
        b"rescued-db-v1"
    );

    // With `--overwrite`, existing file is replaced cleanly.
    git_ok(&wt_target, &["checkout", "--", "README.md"]);
    let overwrite_out = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_target,
        &RestoreApplyOptions {
            snapshot_id: snap_id.clone(),
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: true,
            with_nested: false,
        },
    )
    .expect("in-place with --overwrite");
    assert!(overwrite_out.conflict_sidecars.is_empty());
    assert_eq!(
        fs::read(wt_target.join("prisma/dev.db")).unwrap(),
        b"rescued-db-v1"
    );

    // 3. Re-cloned repo lookup via `baseline_remote_url_normalized`
    let origin = repo.origin.as_ref().unwrap();
    let reclone_parent = TempDir::new().unwrap();
    let reclone = canonical(reclone_parent.path()).join("reclone");
    git_ok(
        reclone_parent.path(),
        &["clone", origin.to_str().unwrap(), reclone.to_str().unwrap()],
    );
    // Set HTTPS URL on `repo` + `repo_id` enrollment/manifest, and SSH URL on `reclone`!
    repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/acme/widget-reclone.git",
    ]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt_reclone_src = repo.add_worktree("wt-reclone-src", "feat/reclone-src");
    fs::write(wt_reclone_src.join("README.md"), "# reclone rescue\n").unwrap();
    let rm_reclone = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/reclone-src".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt_reclone_src");
    let reclone_snap = rm_reclone.snapshot_id.expect("reclone snapshot");

    // Configure matching SSH remote URL on `reclone` (still unenrolled!).
    git_ok(
        &reclone,
        &[
            "remote",
            "set-url",
            "origin",
            "git@github.com:acme/widget-reclone.git",
        ],
    );
    let found = list_snapshots(&home, &git, Some(&reclone), None, false, None)
        .expect("list_snapshots from reclone");
    assert!(
        found.iter().any(|s| s.manifest.snapshot_id == reclone_snap),
        "recloned repo must discover snapshot via baseline_remote_url_normalized"
    );
    let reclone_dest = canonical(reclone_parent.path()).join("reclone-restored");
    grove_cmd(&home_dir, &grove_home, &reclone)
        .args([
            "restore",
            "--apply",
            &reclone_snap,
            "--path",
            reclone_dest.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(reclone_dest.join("README.md")).unwrap(),
        "# reclone rescue\n"
    );
}

#[test]
fn restore_recover_quarantine_handles_rollback_and_finish_across_all_phases() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Validate runtime CLI mode conflicts exit 2
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", "s1", "--in-place", "--path", "/tmp/x"])
        .assert()
        .code(2);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", "s1", "--in-place", "--branch", "b"])
        .assert()
        .code(2);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--recover-quarantine"])
        .assert()
        .code(2);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", "s1", "--prune-older-than", "0d"])
        .assert()
        .code(2);

    // 1. `--rollback` in `pre_rename`, `quarantined`, and `rescued`
    for (idx, phase) in [
        QuarantinePhase::PreRename,
        QuarantinePhase::Quarantined,
        QuarantinePhase::Rescued,
    ]
    .into_iter()
    .enumerate()
    {
        let wt = repo.add_worktree(&format!("wt-rb-{idx}"), &format!("feat/rb-{idx}"));
        let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
        let wt_hash = worktree_quarantine_hash(&wt_gitdir);
        let mut aq = enter_quarantine(
            &home,
            &git,
            &repo_id,
            &wt,
            &wt_gitdir,
            QuarantineMode::Rm,
            false,
        )
        .expect("enter_quarantine");

        if phase == QuarantinePhase::PreRename {
            let mut rec = aq.record.clone();
            rec.phase = QuarantinePhase::PreRename;
            rec.pid = 999_999;
            write_json_atomic(&aq.record_path, &rec, 0o600).unwrap();
        } else if phase == QuarantinePhase::Rescued {
            advance_quarantine_phase(&mut aq, QuarantinePhase::Rescued, Some("dummy-snap".into()))
                .unwrap();
            let mut rec = aq.record.clone();
            rec.pid = 999_999;
            write_json_atomic(&aq.record_path, &rec, 0o600).unwrap();
        } else {
            let mut rec = aq.record.clone();
            rec.pid = 999_999;
            write_json_atomic(&aq.record_path, &rec, 0o600).unwrap();
        }
        // Also prune `<gitdir>` externally to ensure rollback reconstructs from `admin_backup_dir`.
        fs::remove_dir_all(&wt_gitdir).unwrap();

        grove_cmd(&home_dir, &grove_home, &repo.path)
            .args(["restore", "--recover-quarantine", &wt_hash, "--rollback"])
            .assert()
            .success();

        assert!(wt.is_dir(), "rollback must restore {wt:?}");
        assert!(wt_gitdir.is_dir(), "rollback must reconstruct gitdir");
        assert!(!wt_gitdir.join("locked").exists(), "must unlock");
        assert!(!aq.record_path.exists(), "record must be removed");
    }

    // 2. `deleting` phase: `--rollback` MUST refuse (exit 3); `--finish` completes deletion
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/del-phase"])
        .output()
        .expect("grove new");
    assert!(new_out.status.success());
    let wt_del = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    let wt_del_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_del);
    let wt_del_hash = worktree_quarantine_hash(&wt_del_gitdir);

    let mut aq_del = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_del,
        &wt_del_gitdir,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter_quarantine");

    // Advance to `deleting` with a non-existent `snapshot_id`: `--finish` must refuse (exit 3)!
    advance_quarantine_phase(
        &mut aq_del,
        QuarantinePhase::Deleting,
        Some("missing-snap-id".into()),
    )
    .unwrap();
    {
        let mut rec = aq_del.record.clone();
        rec.pid = 999_999;
        write_json_atomic(&aq_del.record_path, &rec, 0o600).unwrap();
    }

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args([
            "restore",
            "--recover-quarantine",
            &wt_del_hash,
            "--rollback",
        ])
        .assert()
        .code(3);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--recover-quarantine", &wt_del_hash, "--finish"])
        .assert()
        .code(3);

    // Create valid snapshot manifest for `missing-snap-id` in `$GROVE_HOME/saved/<repo_id>/`
    let snap_dir = home
        .saved_repo_dir(&repo_id)
        .unwrap()
        .join("feat-del-phase-0000000000000000")
        .join("missing-snap-id");
    fs::create_dir_all(&snap_dir).unwrap();
    let manifest = SavedManifest {
        version: STATE_SCHEMA_VERSION,
        snapshot_id: "missing-snap-id".to_string(),
        repo_id: repo_id.clone(),
        baseline_remote_url_normalized: None,
        branch: Some("feat/del-phase".to_string()),
        head_sha: None,
        unborn_head: false,
        was_detached: false,
        created_at: "2026-12-08T00:00:00Z".to_string(),
        snapshot_encoding: "git-canonical".to_string(),
        has_git_bundle: false,
        prerequisite_oids: Vec::new(),
        bundle_refs: BTreeMap::new(),
        intent_to_add_paths: Vec::new(),
        lfs_objects: Vec::new(),
        raw_filtered_files: Vec::new(),
        rescued_files: Vec::new(),
        rescued_symlinks: Vec::new(),
        rescued_nested_repos: Vec::new(),
        untrusted_pr: false,
    };
    write_json_atomic(&snap_dir.join("manifest.json"), &manifest, 0o600).unwrap();

    let finish_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--recover-quarantine", &wt_del_hash, "--finish"])
        .output()
        .expect("finish deleting");
    assert!(finish_out.status.success());
    let finish_msg = format!(
        "{}\n{}",
        String::from_utf8_lossy(&finish_out.stdout),
        String::from_utf8_lossy(&finish_out.stderr)
    );
    assert!(finish_msg.contains("grove restore --apply missing-snap-id"));
    assert!(!Path::new(&aq_del.record.quarantine_path).exists());
    assert!(!wt_del_gitdir.exists());
    assert!(!aq_del.record_path.exists());

    // Sync-mode deleting with `snapshot_id: None` omits `grove restore --apply` hint.
    let wt_sync = repo.add_worktree("wt-sync-del", "feat/sync-del");
    let wt_sync_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_sync);
    let wt_sync_hash = worktree_quarantine_hash(&wt_sync_gitdir);
    let mut aq_sync = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_sync,
        &wt_sync_gitdir,
        QuarantineMode::Sync,
        false,
    )
    .unwrap();
    advance_quarantine_phase(&mut aq_sync, QuarantinePhase::Deleting, None).unwrap();
    let sync_msg = recover_quarantine(
        &home,
        &locks,
        &git,
        &repo_id,
        Some(&wt_sync_hash),
        false,
        true,
    )
    .expect("finish sync deleting");
    assert!(!sync_msg.contains("grove restore --apply"));
}

#[test]
fn restore_prune_older_than_protects_quarantine_referenced_snapshots_and_deletes_0555_dirs() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    let branch_dir = home
        .saved_repo_dir(&repo_id)
        .unwrap()
        .join("feat-prune-0123456789abcdef");

    let snap_protected = "20200101T000000Z-100-aaaaaa";
    let snap_readonly = "20200101T000000Z-101-bbbbbb";
    let snap_fresh = "20990101T000000Z-102-cccccc";

    for (sid, created_at) in [
        (snap_protected, "2020-01-01T00:00:00Z"),
        (snap_readonly, "2020-01-01T00:00:00Z"),
        (snap_fresh, "2099-01-01T00:00:00Z"),
    ] {
        let dir = branch_dir.join(sid);
        fs::create_dir_all(dir.join("files")).unwrap();
        let manifest = SavedManifest {
            version: STATE_SCHEMA_VERSION,
            snapshot_id: sid.to_string(),
            repo_id: repo_id.clone(),
            baseline_remote_url_normalized: None,
            branch: Some("feat/prune".to_string()),
            head_sha: None,
            unborn_head: false,
            was_detached: false,
            created_at: created_at.to_string(),
            snapshot_encoding: "git-canonical".to_string(),
            has_git_bundle: false,
            prerequisite_oids: Vec::new(),
            bundle_refs: BTreeMap::new(),
            intent_to_add_paths: Vec::new(),
            lfs_objects: Vec::new(),
            raw_filtered_files: Vec::new(),
            rescued_files: Vec::new(),
            rescued_symlinks: Vec::new(),
            rescued_nested_repos: Vec::new(),
            untrusted_pr: false,
        };
        write_json_atomic(&dir.join("manifest.json"), &manifest, 0o600).unwrap();
    }

    // Add `0555` read-only directory containing `0444` file inside `snap_readonly`!
    let ro_parent = branch_dir.join(snap_readonly).join("files/go-cache");
    let ro_sub = ro_parent.join("pkg");
    fs::create_dir_all(&ro_sub).unwrap();
    fs::write(ro_sub.join("mod.go"), "package pkg\n").unwrap();
    fs::set_permissions(ro_sub.join("mod.go"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();

    // Reference `snap_protected` in an active quarantine record.
    let q_dir = home.quarantine_repo_dir(&repo_id).unwrap();
    fs::create_dir_all(&q_dir).unwrap();
    let q_rec = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: "/tmp/wt-prot".to_string(),
        quarantine_path: "/tmp/.grove-quarantine-1-abc".to_string(),
        gitdir: "/tmp/repo/.git/worktrees/prot".to_string(),
        admin_backup_dir: q_dir
            .join("1111222233334444-admin")
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Deleting,
        snapshot_id: Some(snap_protected.to_string()),
        pid: 999_999,
        started_at_os: "123".to_string(),
    };
    write_json_atomic(&q_dir.join("1111222233334444.json"), &q_rec, 0o600).unwrap();

    // Invalid duration exits 2.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--prune-older-than", "not-a-dur"])
        .assert()
        .code(2);

    // Prune `14d`: deletes `snap_readonly` (`0555` dir!), keeps `snap_protected` and `snap_fresh`.
    let pruned_14d =
        prune_saved_snapshots(&home, &locks, &repo_id, Duration::from_secs(14 * 86_400))
            .expect("prune 14d");
    assert_eq!(pruned_14d, 1);
    assert!(branch_dir.join(snap_protected).is_dir());
    assert!(!branch_dir.join(snap_readonly).exists());
    assert!(branch_dir.join(snap_fresh).is_dir());

    // Prune `0d` via CLI: deletes `snap_fresh`, STILL preserves `snap_protected`!
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--prune-older-than", "0d"])
        .assert()
        .success();
    assert!(branch_dir.join(snap_protected).is_dir());
    assert!(!branch_dir.join(snap_fresh).exists());
}

#[test]
fn rm_prunable_worktree_refuses_unmounted_mount_root_and_rescues_staged_index() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Prunable worktree with missing mount root (parent directory removed)
    let mount_root = repo.root.join("external-mount");
    DirBuilder::new().mode(0o755).create(&mount_root).unwrap();
    let mounted_wt = mount_root.join("wt-mounted");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/mounted",
        mounted_wt.to_str().unwrap(),
    ]);
    let mounted_gitdir = find_worktree_gitdir(&git, &repo.path, &mounted_wt);
    // Simulate unmounted drive by removing `external-mount` completely.
    fs::remove_dir_all(&mount_root).unwrap();

    // Refuses without `--force` (exit 3)
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/mounted"])
        .assert()
        .code(3);
    assert!(
        mounted_gitdir.is_dir(),
        "gitdir must survive unmounted refusal"
    );

    // Succeeds WITH `--force`
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/mounted", "--force"])
        .assert()
        .success();
    assert!(!mounted_gitdir.exists());

    // 2. Prunable worktree (parent exists) with unreachable detached commit AND staged index changes
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/prunable-rescue"])
        .output()
        .expect("grove new");
    assert!(new_out.status.success());
    let wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);

    // Detach, create an unreachable commit, and stage a new file in the index.
    git_ok(&wt, &["checkout", "--detach"]);
    fs::write(wt.join("detached_commit.txt"), "unreachable commit data\n").unwrap();
    git_ok(&wt, &["add", "detached_commit.txt"]);
    git_ok(&wt, &["commit", "-m", "unreachable detached commit"]);
    let unreachable_head = git_ok(&wt, &["rev-parse", "HEAD"]);

    fs::write(wt.join("staged_only.txt"), "staged before dir deleted\n").unwrap();
    git_ok(&wt, &["add", "staged_only.txt"]);

    // Delete ONLY the worktree directory (`wt`), leaving its parent directory intact.
    fs::remove_dir_all(&wt).unwrap();

    let outcome = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm prunable with staged index & detached commit");
    assert!(outcome.was_prunable);
    let snap_id = outcome.snapshot_id.expect("snapshot must be created");
    assert!(!wt_gitdir.exists(), "gitdir must be deleted");

    let slots_after: SlotsState = read_json(&home.slots_path()).expect("slots");
    assert!(
        !slots_after
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == wt_gitdir),
        "slot must be freed"
    );

    // Restore the rescued snapshot and verify BOTH unreachable commit and staged index survived!
    let restored = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore prunable snapshot");
    assert_eq!(
        git_ok(&restored.worktree_path, &["rev-parse", "HEAD"]),
        unreachable_head
    );
    let status = String::from_utf8_lossy(
        &git_cmd(&restored.worktree_path, &["status", "--porcelain=v1"]).stdout,
    )
    .into_owned();
    assert!(
        status.contains("A  staged_only.txt"),
        "expected staged_only.txt in status={status:?}"
    );
    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("staged_only.txt")).unwrap(),
        "staged before dir deleted\n"
    );
}

#[test]
fn restore_apply_in_place_force_disables_filters_when_restoring_untrusted_snapshot_onto_trusted_worktree(
) {
    let (_tmp, home_dir, grove_home, _home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let sentinel = repo.root.join("evil-smudge-ran");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Configure an evil smudge filter on the repository config.
    let smudge_cmd = format!("sh -c 'touch \"{}\" && cat'", sentinel.display());
    repo.git(&["config", "filter.evil.clean", "cat"]);
    repo.git(&["config", "filter.evil.smudge", &smudge_cmd]);
    repo.git(&["config", "filter.evil.required", "true"]);

    // Trusted worktree on `main` (FullTrust).
    let trusted_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/trusted"])
        .output()
        .expect("grove new feat/trusted");
    assert!(trusted_out.status.success());
    let wt_trusted = canonical(Path::new(
        String::from_utf8_lossy(&trusted_out.stdout).trim(),
    ));

    // Create a second worktree with an untrusted orphan commit carrying `.gitattributes` (`filter=evil`).
    let pr_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/untrusted-pr"])
        .output()
        .expect("grove new feat/untrusted-pr");
    assert!(pr_out.status.success());
    let wt_pr = canonical(Path::new(String::from_utf8_lossy(&pr_out.stdout).trim()));

    git_ok(&wt_pr, &["checkout", "--orphan", "untrusted-pr-branch"]);
    git_ok(&wt_pr, &["rm", "-rf", "."]);
    fs::write(wt_pr.join(".gitattributes"), "payload.txt filter=evil\n").unwrap();
    fs::write(wt_pr.join("payload.txt"), "untrusted payload\n").unwrap();
    git_ok(&wt_pr, &["add", ".gitattributes", "payload.txt"]);
    git_ok(
        &wt_pr,
        &[
            "-c",
            "filter.evil.smudge=cat",
            "commit",
            "-m",
            "untrusted commit",
        ],
    );
    let untrusted_sha = git_ok(&wt_pr, &["rev-parse", "HEAD"]);
    repo.git(&["update-ref", "refs/pull/42/head", &untrusted_sha]);
    git_ok(
        &wt_pr,
        &["-c", "filter.evil.smudge=cat", "checkout", "--detach"],
    );
    repo.git(&["branch", "-D", "untrusted-pr-branch"]);
    fs::write(wt_pr.join("dirty.txt"), "ensure snapshot created\n").unwrap();

    let rm_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", wt_pr.to_str().unwrap()])
        .output()
        .expect("grove rm wt_pr");
    assert!(
        rm_out.status.success(),
        "grove rm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rm_out.stdout),
        String::from_utf8_lossy(&rm_out.stderr)
    );

    let git = GitRunner::new();
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let untrusted_snap = snaps
        .iter()
        .find(|s| s.manifest.head_sha.as_deref() == Some(untrusted_sha.as_str()))
        .expect("untrusted snapshot present")
        .manifest
        .snapshot_id
        .clone();

    if sentinel.exists() {
        panic!("evil smudge filter executed during `grove rm` on untrusted PR");
    }

    // Restore untrusted snapshot `--in-place --force` onto the formerly trusted worktree.
    grove_cmd(&home_dir, &grove_home, &wt_trusted)
        .args([
            "restore",
            "--apply",
            &untrusted_snap,
            "--in-place",
            "--force",
        ])
        .assert()
        .success();

    assert_eq!(git_ok(&wt_trusted, &["rev-parse", "HEAD"]), untrusted_sha);
    assert_eq!(
        fs::read_to_string(wt_trusted.join("payload.txt")).unwrap(),
        "untrusted payload\n"
    );
    assert!(
        !sentinel.exists(),
        "evil smudge filter executed during `--in-place --force` reset onto trusted worktree"
    );
}

#[test]
fn restore_apply_in_place_with_nested_updates_existing_nested_repo_head_and_overlays_files() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", "nested-repo/\n", "ignore nested repo");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Seed bare repo containing commit C1 for `nested-repo`.
    let nested_seed = repo.root.join("nested-seed.git");
    git_ok(
        &repo.root,
        &[
            "init",
            "--bare",
            "-b",
            "main",
            nested_seed.to_str().unwrap(),
        ],
    );
    let nested_tmp = repo.root.join("nested-work");
    git_ok(
        &repo.root,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            nested_tmp.to_str().unwrap(),
        ],
    );
    git_ok(&nested_tmp, &["config", "user.name", "Test"]);
    git_ok(&nested_tmp, &["config", "user.email", "test@example.com"]);
    fs::write(nested_tmp.join(".gitignore"), "*.db\n").unwrap();
    fs::write(nested_tmp.join("tracked.txt"), "v1\n").unwrap();
    git_ok(&nested_tmp, &["add", ".gitignore", "tracked.txt"]);
    git_ok(&nested_tmp, &["commit", "-m", "nested c1"]);
    git_ok(&nested_tmp, &["push", "origin", "main"]);
    let c1_sha = git_ok(&nested_tmp, &["rev-parse", "HEAD"]);

    // Source worktree clones C1, adds unpushed commit C2 + ignored `local.db`, then is removed.
    let src_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-src"])
        .output()
        .expect("grove new src");
    assert!(src_out.status.success());
    let wt_src = canonical(Path::new(String::from_utf8_lossy(&src_out.stdout).trim()));
    let src_nested = wt_src.join("nested-repo");
    git_ok(
        &wt_src,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            src_nested.to_str().unwrap(),
        ],
    );
    git_ok(&src_nested, &["config", "user.name", "Test"]);
    git_ok(&src_nested, &["config", "user.email", "test@example.com"]);
    fs::write(src_nested.join("tracked.txt"), "v2\n").unwrap();
    fs::write(src_nested.join("added_in_c2.txt"), "from c2\n").unwrap();
    git_ok(&src_nested, &["add", "tracked.txt", "added_in_c2.txt"]);
    git_ok(&src_nested, &["commit", "-m", "nested unpushed c2"]);
    let c2_sha = git_ok(&src_nested, &["rev-parse", "HEAD"]);
    let local_db_bytes = b"sqlite-nested-payload";
    fs::write(src_nested.join("local.db"), local_db_bytes).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/nested-src"])
        .assert()
        .success();

    let git = GitRunner::new();
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    assert_eq!(snaps.len(), 1);
    let snap_id = snaps[0].manifest.snapshot_id.clone();

    // Target worktree has `nested-repo` ALREADY initialized at stale commit C1 + post-checkout hook.
    let dst_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-dst"])
        .output()
        .expect("grove new dst");
    assert!(dst_out.status.success());
    let wt_dst = canonical(Path::new(String::from_utf8_lossy(&dst_out.stdout).trim()));
    let dst_nested = wt_dst.join("nested-repo");
    git_ok(
        &wt_dst,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            dst_nested.to_str().unwrap(),
        ],
    );
    assert_eq!(git_ok(&dst_nested, &["rev-parse", "HEAD"]), c1_sha);

    let hook_sentinel = repo.root.join("nested-hook-ran");
    let hooks_dir = dst_nested.join(".git/hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join("post-checkout");
    support::write_executable_script(
        &hook_path,
        &format!("#!/bin/sh\ntouch \"{}\"\n", hook_sentinel.display()),
    );

    // Dirty nested repo without `--force` must be refused with exit 3 cleanly.
    fs::write(dst_nested.join("dirty.txt"), "unsaved\n").unwrap();
    grove_cmd(&home_dir, &grove_home, &wt_dst)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--in-place",
            "--with-nested",
        ])
        .assert()
        .code(3);
    assert_eq!(git_ok(&dst_nested, &["rev-parse", "HEAD"]), c1_sha);
    assert!(dst_nested.join("dirty.txt").exists());
    fs::remove_file(dst_nested.join("dirty.txt")).unwrap();

    // Clean nested repo with `--in-place --with-nested` updates HEAD to C2 BEFORE copying `files/`.
    grove_cmd(&home_dir, &grove_home, &wt_dst)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--in-place",
            "--with-nested",
        ])
        .assert()
        .success();

    assert_eq!(git_ok(&dst_nested, &["rev-parse", "HEAD"]), c2_sha);
    assert_eq!(
        fs::read_to_string(dst_nested.join("tracked.txt")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        fs::read_to_string(dst_nested.join("added_in_c2.txt")).unwrap(),
        "from c2\n"
    );
    assert_eq!(
        fs::read(dst_nested.join("local.db")).unwrap(),
        local_db_bytes
    );
    assert!(
        !hook_sentinel.exists(),
        "nested post-checkout hook must not run during `--in-place --with-nested`"
    );

    // Dirty nested repo WITH `--force` (no `--overwrite`) resets C2 and writes sidecar for `local.db`.
    fs::write(dst_nested.join("tracked.txt"), "dirty modification\n").unwrap();
    fs::write(dst_nested.join("local.db"), b"existing-local-db").unwrap();
    grove_cmd(&home_dir, &grove_home, &wt_dst)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--in-place",
            "--with-nested",
            "--force",
        ])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(dst_nested.join("tracked.txt")).unwrap(),
        "v2\n"
    );
    assert_eq!(
        fs::read(dst_nested.join("local.db")).unwrap(),
        b"existing-local-db"
    );
    assert_eq!(
        fs::read(dst_nested.join("local.db.grove-restored.1")).unwrap(),
        local_db_bytes
    );
    assert!(!hook_sentinel.exists());
}

/// A nested repository's own config must not start a program (`core.sshCommand` through a
/// promisor lazy fetch) when `grove rm` checks it, nor redirect `restore --with-nested` writes
/// outside the destination through `core.worktree`.
#[test]
fn nested_repo_config_cannot_run_programs_or_redirect_restore_writes() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", "nested-repo/\n", "ignore nested repo");
    repo.git(&["push", "origin", "main"]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let git = GitRunner::new();

    // 1. Plain-text nested `.git` whose config runs `core.sshCommand` on a lazy fetch.
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/planted"])
        .output()
        .expect("grove new planted");
    assert!(new_out.status.success());
    let wt_planted = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    let marker = repo.root.join("ssh-command-ran");
    let planted_git = wt_planted.join("vendor/x/.git");
    fs::create_dir_all(planted_git.join("refs/heads")).unwrap();
    fs::create_dir_all(planted_git.join("objects/info")).unwrap();
    fs::write(planted_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        planted_git.join("refs/heads/main"),
        "1111111111111111111111111111111111111111\n",
    )
    .unwrap();
    fs::write(planted_git.join("objects/info/alternates"), "").unwrap();
    fs::write(
        planted_git.join("config"),
        format!(
            "[core]\n\trepositoryformatversion = 1\n\tbare = false\n\tsshCommand = touch '{}'; false\n[extensions]\n\tpartialClone = origin\n[remote \"origin\"]\n\turl = ssh://dummy.invalid/x\n\tpromisor = true\n\tpartialclonefilter = blob:none\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(wt_planted.join("vendor/x/README"), "planted\n").unwrap();
    let _ = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/planted"])
        .output()
        .expect("grove rm planted");
    assert!(
        !marker.exists(),
        "nested repo core.sshCommand must never run during grove rm"
    );

    // 2. Nested repo whose `core.worktree` points outside the restore destination.
    let nested_seed = repo.root.join("nested-seed.git");
    git_ok(
        &repo.root,
        &[
            "init",
            "--bare",
            "-b",
            "main",
            nested_seed.to_str().unwrap(),
        ],
    );
    let nested_tmp = repo.root.join("nested-work");
    git_ok(
        &repo.root,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            nested_tmp.to_str().unwrap(),
        ],
    );
    git_ok(&nested_tmp, &["config", "user.name", "Test"]);
    git_ok(&nested_tmp, &["config", "user.email", "test@example.com"]);
    fs::write(nested_tmp.join("tracked.txt"), "v1\n").unwrap();
    git_ok(&nested_tmp, &["add", "tracked.txt"]);
    git_ok(&nested_tmp, &["commit", "-m", "nested c1"]);
    git_ok(&nested_tmp, &["push", "origin", "main"]);

    let src_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-src2"])
        .output()
        .expect("grove new src");
    assert!(src_out.status.success());
    let wt_src = canonical(Path::new(String::from_utf8_lossy(&src_out.stdout).trim()));
    let src_nested = wt_src.join("nested-repo");
    git_ok(
        &wt_src,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            src_nested.to_str().unwrap(),
        ],
    );
    git_ok(&src_nested, &["config", "user.name", "Test"]);
    git_ok(&src_nested, &["config", "user.email", "test@example.com"]);
    fs::write(src_nested.join("tracked.txt"), "v2\n").unwrap();
    git_ok(&src_nested, &["add", "tracked.txt"]);
    git_ok(&src_nested, &["commit", "-m", "nested unpushed c2"]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/nested-src2"])
        .assert()
        .success();
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let snap_id = snaps
        .iter()
        .find(|s| !s.manifest.rescued_nested_repos.is_empty())
        .expect("snapshot with nested repo")
        .manifest
        .snapshot_id
        .clone();

    let dst_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-dst2"])
        .output()
        .expect("grove new dst");
    assert!(dst_out.status.success());
    let wt_dst = canonical(Path::new(String::from_utf8_lossy(&dst_out.stdout).trim()));
    let dst_nested = wt_dst.join("nested-repo");
    git_ok(
        &wt_dst,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            dst_nested.to_str().unwrap(),
        ],
    );
    let outside = repo.root.join("outside-dir");
    fs::create_dir_all(&outside).unwrap();
    git_ok(
        &dst_nested,
        &["config", "core.worktree", outside.to_str().unwrap()],
    );
    let _ = grove_cmd(&home_dir, &grove_home, &wt_dst)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--in-place",
            "--with-nested",
        ])
        .output()
        .expect("grove restore");
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "restore --with-nested must not write through the nested core.worktree"
    );
}

/// Files written under a gitlink directory that holds no repository are invisible to git, so
/// `grove rm` must still rescue them instead of deleting them with no snapshot.
#[test]
fn rm_rescues_files_under_uninitialized_gitlink_directory() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let head = repo.head_oid();
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{head},notes"),
    ]);
    repo.git(&["commit", "-m", "add gitlink without .gitmodules"]);
    repo.git(&["push", "origin", "main"]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/gitlink"])
        .output()
        .expect("grove new");
    assert!(
        new_out.status.success(),
        "{}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    assert!(
        wt.join("notes").is_dir(),
        "checkout creates an empty gitlink dir"
    );
    fs::write(wt.join("notes/todo.txt"), "do not lose me\n").unwrap();

    let rm_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/gitlink"])
        .output()
        .expect("grove rm");
    let rm_ok = rm_out.status.success();
    let git = GitRunner::new();
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let rescued = snaps.iter().any(|s| {
        s.manifest
            .rescued_files
            .iter()
            .any(|f| f == "notes/todo.txt")
    });
    assert!(
        rescued || (!rm_ok && wt.join("notes/todo.txt").exists()),
        "grove rm must rescue or refuse, not delete: ok={rm_ok}, stderr={}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
}

/// A gitlink whose path fails validation (a backslash here) cannot be walked. The classifier's
/// nested-repository probe refuses it, so `grove rm` must not delete its files with no snapshot.
#[test]
fn rm_refuses_when_a_gitlink_path_fails_validation() {
    let (_tmp, home_dir, grove_home, _home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let head = repo.head_oid();
    repo.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("160000,{head},mod\\name"),
    ]);
    repo.git(&["commit", "-m", "add gitlink with backslash name"]);
    repo.git(&["push", "origin", "main"]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/badlink"])
        .output()
        .expect("grove new");
    assert!(
        new_out.status.success(),
        "{}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    fs::write(wt.join("mod\\name/todo.txt"), "do not lose me\n").unwrap();

    let rm_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/badlink"])
        .output()
        .expect("grove rm");
    assert!(
        !rm_out.status.success(),
        "grove rm must refuse a gitlink path it cannot validate: {}",
        String::from_utf8_lossy(&rm_out.stdout)
    );
    assert!(wt.join("mod\\name/todo.txt").exists());
}

#[test]
fn nested_repo_never_runs_clean_or_smudge_filters_during_rm_or_restore_with_nested() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", "nested-repo/\n", "ignore nested repo");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let clean_sentinel = repo.root.join("nested-clean-ran");
    let smudge_sentinel = repo.root.join("nested-smudge-ran");

    // Seed upstream bare repo for `nested-repo` (without evil filters in bare config).
    let nested_seed = repo.root.join("nested-filter-seed.git");
    git_ok(
        &repo.root,
        &[
            "init",
            "--bare",
            "-b",
            "main",
            nested_seed.to_str().unwrap(),
        ],
    );
    let nested_tmp = repo.root.join("nested-filter-seed-work");
    git_ok(
        &repo.root,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            nested_tmp.to_str().unwrap(),
        ],
    );
    git_ok(&nested_tmp, &["config", "user.name", "Test"]);
    git_ok(&nested_tmp, &["config", "user.email", "test@example.com"]);
    fs::write(
        nested_tmp.join(".gitattributes"),
        "payload.txt filter=evil\nstatus_racy.txt filter=evil\n",
    )
    .unwrap();
    fs::write(nested_tmp.join("payload.txt"), "nested payload v1\n").unwrap();
    fs::write(nested_tmp.join("status_racy.txt"), "nested status v1\n").unwrap();
    git_ok(
        &nested_tmp,
        &["add", ".gitattributes", "payload.txt", "status_racy.txt"],
    );
    git_ok(&nested_tmp, &["commit", "-m", "nested v1"]);
    git_ok(&nested_tmp, &["push", "origin", "main"]);

    // FullTrust outer worktree `wt_src` with a nested repo configuring BOTH evil clean & smudge filters.
    let src_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-filter-src"])
        .output()
        .expect("grove new src");
    assert!(src_out.status.success());
    let wt_src = canonical(Path::new(String::from_utf8_lossy(&src_out.stdout).trim()));
    let src_nested = wt_src.join("nested-repo");
    git_ok(
        &wt_src,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            src_nested.to_str().unwrap(),
        ],
    );
    git_ok(&src_nested, &["config", "user.name", "Test"]);
    git_ok(&src_nested, &["config", "user.email", "test@example.com"]);
    fs::write(src_nested.join("extra.txt"), "nested unpushed v2\n").unwrap();
    git_ok(&src_nested, &["add", "extra.txt"]);
    git_ok(&src_nested, &["commit", "-m", "nested unpushed v2"]);

    // Mark `payload.txt` assume-unchanged BEFORE configuring `filter.evil.*` so test setup never
    // runs the clean filter during racy-git re-hash, then configure evil clean & smudge filters
    // and touch both `payload.txt` and `status_racy.txt` with identical bytes so an unisolated
    // `git status` or `detect_flagged_edits_with_trust(..., true)` would execute `filter.evil.clean`.
    git_ok(
        &src_nested,
        &["update-index", "--assume-unchanged", "payload.txt"],
    );
    let clean_cmd = format!("sh -c 'touch \"{}\" && cat'", clean_sentinel.display());
    let smudge_cmd = format!("sh -c 'touch \"{}\" && cat'", smudge_sentinel.display());
    git_ok(&src_nested, &["config", "filter.evil.clean", &clean_cmd]);
    git_ok(&src_nested, &["config", "filter.evil.smudge", &smudge_cmd]);
    git_ok(&src_nested, &["config", "filter.evil.required", "true"]);
    fs::write(src_nested.join("payload.txt"), "nested payload v1\n").unwrap();
    fs::write(src_nested.join("status_racy.txt"), "nested status v1\n").unwrap();
    assert!(!clean_sentinel.exists() && !smudge_sentinel.exists());

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", "feat/nested-filter-src"])
        .assert()
        .success();
    assert!(
        !clean_sentinel.exists(),
        "nested filter.evil.clean executed during `grove rm`"
    );
    assert!(
        !smudge_sentinel.exists(),
        "nested filter.evil.smudge executed during `grove rm`"
    );

    let git = GitRunner::new();
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let snap_id = snaps[0].manifest.snapshot_id.clone();

    // 1. Fresh `grove restore --apply <snap> --with-nested`: filters in outer/global config or nested
    //    repo must never execute during nested clone/reset.
    let restore_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["restore", "--apply", &snap_id, "--with-nested"])
        .output()
        .expect("restore --apply --with-nested");
    assert!(
        restore_out.status.success(),
        "restore --apply --with-nested failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert!(!clean_sentinel.exists());
    assert!(!smudge_sentinel.exists());

    // 2. `grove restore --apply <snap> --in-place --with-nested` onto a FullTrust worktree whose
    //    existing nested repo has evil clean/smudge filters and a post-checkout hook.
    let dst_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/nested-filter-dst"])
        .output()
        .expect("grove new dst");
    assert!(dst_out.status.success());
    let wt_dst = canonical(Path::new(String::from_utf8_lossy(&dst_out.stdout).trim()));
    let dst_nested = wt_dst.join("nested-repo");
    git_ok(
        &wt_dst,
        &[
            "clone",
            nested_seed.to_str().unwrap(),
            dst_nested.to_str().unwrap(),
        ],
    );
    git_ok(
        &dst_nested,
        &["update-index", "--assume-unchanged", "payload.txt"],
    );
    git_ok(&dst_nested, &["config", "filter.evil.clean", &clean_cmd]);
    git_ok(&dst_nested, &["config", "filter.evil.smudge", &smudge_cmd]);
    git_ok(&dst_nested, &["config", "filter.evil.required", "true"]);
    fs::write(dst_nested.join("payload.txt"), "nested payload v1\n").unwrap();
    fs::write(dst_nested.join("status_racy.txt"), "nested status v1\n").unwrap();
    assert!(!clean_sentinel.exists() && !smudge_sentinel.exists());

    let hook_sentinel = repo.root.join("nested-filter-hook-ran");
    let hook_path = dst_nested.join(".git/hooks/post-checkout");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    support::write_executable_script(
        &hook_path,
        &format!("#!/bin/sh\ntouch \"{}\"\n", hook_sentinel.display()),
    );

    grove_cmd(&home_dir, &grove_home, &wt_dst)
        .args([
            "restore",
            "--apply",
            &snap_id,
            "--in-place",
            "--with-nested",
        ])
        .assert()
        .success();

    assert!(
        !clean_sentinel.exists(),
        "nested filter.evil.clean executed during `grove restore --in-place --with-nested`"
    );
    assert!(
        !smudge_sentinel.exists(),
        "nested filter.evil.smudge executed during `grove restore --in-place --with-nested`"
    );
    assert!(
        !hook_sentinel.exists(),
        "nested post-checkout hook executed during `grove restore --in-place --with-nested`"
    );
    assert_eq!(
        fs::read_to_string(dst_nested.join("extra.txt")).unwrap(),
        "nested unpushed v2\n"
    );
}

#[test]
fn rm_resolves_deleted_prunable_worktree_via_symlinked_parent_and_filters_bare_in_branch_lookup() {
    let (_tmp, home_dir, grove_home, _home, _locks) = init_env();
    let bare = support::BareTestRepo::new("main");
    let bare_primary = bare.add_worktree_existing("primary-main", "main");
    let wt_dir_real = bare.root.join("real-wts/wt-sym-del");
    fs::create_dir_all(wt_dir_real.parent().unwrap()).unwrap();
    let alias_parent = bare.root.join("alias-wts");
    std::os::unix::fs::symlink(bare.root.join("real-wts"), &alias_parent).unwrap();
    let wt_alias = alias_parent.join("wt-sym-del");
    git_ok(
        &bare_primary,
        &[
            "worktree",
            "add",
            "-b",
            "feat/prunable-sym",
            wt_alias.to_str().unwrap(),
            "main",
        ],
    );

    grove_cmd(&home_dir, &grove_home, &bare_primary)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Remove the prunable worktree directory on disk, then remove via the symlinked alias path!
    fs::remove_dir_all(&wt_dir_real).unwrap();
    let rm_out = grove_cmd(&home_dir, &grove_home, &bare_primary)
        .args(["rm", wt_alias.to_str().unwrap()])
        .output()
        .expect("grove rm deleted prunable via symlink alias");
    assert!(
        rm_out.status.success(),
        "expected grove rm on deleted prunable via symlinked parent to succeed; stderr={}",
        String::from_utf8_lossy(&rm_out.stderr)
    );

    // Branch lookup on bare repo must resolve the checked-out `primary-main` (and refuse as protected),
    // never matching the bare entry itself.
    grove_cmd(&home_dir, &grove_home, &bare_primary)
        .args(["rm", "main"])
        .assert()
        .code(3);
}

#[test]
fn restore_apply_unborn_head_preserves_staged_unstaged_deleted_and_untracked_separately() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file(".gitignore", "ignored-existing.txt\n", "gitignore");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let common_dir = repo.common_dir();
    let baseline = resolve_baseline(&git, &common_dir, None).expect("baseline");
    let cleanup = CleanupConfig::default();

    // 1. Staged-only unborn HEAD -> rescue & restore (fresh worktree)
    let wt_staged = repo.add_worktree("wt-unborn-staged-only", "feat/unborn-staged-tmp");
    git_ok(&wt_staged, &["checkout", "--orphan", "feat/unborn-staged"]);
    git_ok(&wt_staged, &["rm", "-rf", "."]);
    let gd_staged = find_worktree_gitdir(&git, &repo.path, &wt_staged);
    fs::write(wt_staged.join("staged_only.txt"), "staged v1\n").unwrap();
    git_ok(&wt_staged, &["add", "staged_only.txt"]);

    let snap_staged = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: &repo_id,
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
        registered_worktree_paths: &[repo.path.clone(), wt_staged.clone()],
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("rescue staged unborn")
    .expect("snapshot");

    let dest_staged = repo.root.join("restored-unborn-staged");
    apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_staged.manifest.snapshot_id,
            repo_id: None,
            path: Some(dest_staged.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore staged unborn");

    assert!(!git_cmd(&dest_staged, &["rev-parse", "--verify", "HEAD"])
        .status
        .success());
    assert_eq!(
        git_ok(&dest_staged, &["diff", "--cached", "--name-only"]),
        "staged_only.txt"
    );
    assert_eq!(
        git_ok(&dest_staged, &["show", ":staged_only.txt"]),
        "staged v1"
    );
    assert_eq!(
        fs::read_to_string(dest_staged.join("staged_only.txt")).unwrap(),
        "staged v1\n"
    );
    let status_staged =
        String::from_utf8_lossy(&git_cmd(&dest_staged, &["status", "--porcelain=v1"]).stdout)
            .into_owned();
    assert!(
        status_staged.contains("A  staged_only.txt"),
        "status_staged={status_staged:?}"
    );

    // 2. Unborn HEAD with staged + unstaged edit + staged-then-deleted + untracked + intent-to-add
    let wt_mix = repo.add_worktree("wt-unborn-mix-restore", "feat/unborn-mix-tmp");
    git_ok(&wt_mix, &["checkout", "--orphan", "feat/unborn-mix-r"]);
    git_ok(&wt_mix, &["rm", "-rf", "."]);
    let gd_mix = find_worktree_gitdir(&git, &repo.path, &wt_mix);

    fs::write(wt_mix.join("a.txt"), "staged a\n").unwrap();
    fs::write(wt_mix.join("deleted_after_stage.txt"), "staged del\n").unwrap();
    git_ok(&wt_mix, &["add", "a.txt", "deleted_after_stage.txt"]);
    fs::write(wt_mix.join("a.txt"), "unstaged a\n").unwrap();
    fs::remove_file(wt_mix.join("deleted_after_stage.txt")).unwrap();
    fs::write(wt_mix.join("ita.txt"), "ita payload\n").unwrap();
    git_ok(&wt_mix, &["add", "-N", "ita.txt"]);
    fs::write(wt_mix.join("u.txt"), "untracked u\n").unwrap();

    let snap_mix = create_and_verify_snapshot(&RescueRequest {
        home: &home,
        locks: &locks,
        git: &git,
        repo_id: &repo_id,
        common_dir: &common_dir,
        baseline: &baseline,
        baseline_remote_url_normalized: None,
        gitdir: &gd_mix,
        admin_backup_dir: None,
        work_tree: Some(&wt_mix),
        branch: Some("feat/unborn-mix-r"),
        cleanup: &cleanup,
        secret_mode: 0o600,
        allow_large_rescue: false,
        skip_special_files: false,
        registered_worktree_paths: &[repo.path.clone(), wt_mix.clone()],
        classified: None,
        flagged: None,
        clean_filter_aware: false,
        sync_archive_only: false,
    })
    .expect("rescue mixed unborn")
    .expect("mixed snapshot");

    let dest_mix = repo.root.join("restored-unborn-mix");
    apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_mix.manifest.snapshot_id.clone(),
            repo_id: None,
            path: Some(dest_mix.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore mixed unborn");

    assert!(!git_cmd(&dest_mix, &["rev-parse", "--verify", "HEAD"])
        .status
        .success());
    assert_eq!(git_ok(&dest_mix, &["show", ":a.txt"]), "staged a");
    assert_eq!(
        fs::read_to_string(dest_mix.join("a.txt")).unwrap(),
        "unstaged a\n"
    );
    assert_eq!(
        git_ok(&dest_mix, &["show", ":deleted_after_stage.txt"]),
        "staged del"
    );
    assert!(!dest_mix.join("deleted_after_stage.txt").exists());
    assert_eq!(
        fs::read_to_string(dest_mix.join("u.txt")).unwrap(),
        "untracked u\n"
    );
    assert_eq!(
        fs::read_to_string(dest_mix.join("ita.txt")).unwrap(),
        "ita payload\n"
    );

    let status_mix =
        String::from_utf8_lossy(&git_cmd(&dest_mix, &["status", "--porcelain=v1"]).stdout)
            .into_owned();
    assert!(
        status_mix.contains("AM a.txt"),
        "expected AM a.txt in status={status_mix:?}"
    );
    assert!(
        status_mix.contains("AD deleted_after_stage.txt"),
        "expected AD deleted_after_stage.txt in status={status_mix:?}"
    );
    assert!(
        status_mix.contains(" A ita.txt"),
        "expected ' A ita.txt' in status={status_mix:?}"
    );
    assert!(
        status_mix.contains("?? u.txt"),
        "expected '?? u.txt' in status={status_mix:?}"
    );
    assert!(
        git_ok(&dest_mix, &["for-each-ref", "refs/grove/"]).is_empty(),
        "temporary refs/grove/* must not remain in target gitdir"
    );

    // 3. `--in-place` conflict handling on unborn target: never silently overwrite existing files
    let wt_inplace = repo.add_worktree("wt-unborn-inplace", "feat/unborn-inplace-tmp");
    git_ok(
        &wt_inplace,
        &["checkout", "--orphan", "feat/unborn-inplace"],
    );
    git_ok(&wt_inplace, &["rm", "-rf", "."]);
    // Ignore `a.txt` and `u.txt` in target's local exclude so target looks clean while files exist on disk.
    fs::write(common_dir.join("info/exclude"), "a.txt\nu.txt\n").unwrap();
    fs::write(wt_inplace.join("a.txt"), "existing unrelated a\n").unwrap();

    let collision_err = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_inplace,
        &RestoreApplyOptions {
            snapshot_id: snap_mix.manifest.snapshot_id.clone(),
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err(
        "unborn --in-place must refuse overwriting existing file a.txt without --overwrite",
    );
    assert!(matches!(collision_err, GroveError::SafetyRefusal(_)));
    assert_eq!(
        fs::read_to_string(wt_inplace.join("a.txt")).unwrap(),
        "existing unrelated a\n"
    );

    // Remove `a.txt`, leave `u.txt` on disk -> untracked file gets conflict sidecar without overwriting `u.txt`.
    fs::remove_file(wt_inplace.join("a.txt")).unwrap();
    fs::write(wt_inplace.join("u.txt"), "existing unrelated u\n").unwrap();
    let inplace_ok = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_inplace,
        &RestoreApplyOptions {
            snapshot_id: snap_mix.manifest.snapshot_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("unborn --in-place with untracked sidecar");
    assert_eq!(
        fs::read_to_string(wt_inplace.join("u.txt")).unwrap(),
        "existing unrelated u\n"
    );
    assert_eq!(inplace_ok.conflict_sidecars.len(), 1);
    assert!(inplace_ok.conflict_sidecars[0]
        .to_string_lossy()
        .ends_with("u.txt.grove-restored.1"));
    assert_eq!(
        fs::read_to_string(&inplace_ok.conflict_sidecars[0]).unwrap(),
        "untracked u\n"
    );
}

#[test]
fn rm_prunable_refuses_in_progress_git_op_even_with_force() {
    let (_tmp, home_dir, grove_home, _home, _locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt = repo.add_worktree("wt-rebase-prunable", "feat/rebase-prunable");
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);

    // Create 2 commits and start an interactive rebase stopped for `edit` (zero unmerged entries!).
    fs::write(wt.join("f1.txt"), "one\n").unwrap();
    git_ok(&wt, &["add", "f1.txt"]);
    git_ok(&wt, &["commit", "-m", "commit 1"]);
    fs::write(wt.join("f2.txt"), "two\n").unwrap();
    git_ok(&wt, &["add", "f2.txt"]);
    git_ok(&wt, &["commit", "-m", "commit 2"]);

    let rebase_status = Command::new("git")
        .current_dir(&wt)
        .env("GIT_SEQUENCE_EDITOR", "sed -i.bak '1s/^pick/edit/'")
        .args(["rebase", "-i", "HEAD~2"])
        .output()
        .expect("run git rebase -i");
    assert!(
        rebase_status.status.success(),
        "rebase -i failed: {}",
        String::from_utf8_lossy(&rebase_status.stderr)
    );
    assert!(wt_gitdir.join("rebase-merge").is_dir());
    assert!(git_ok(&wt, &["ls-files", "-u"]).is_empty());

    // Delete checkout directory so the registration is now `prunable`.
    fs::remove_dir_all(&wt).unwrap();

    // `grove rm --force` must refuse with exit code 3 and leave `rebase-merge` intact.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["rm", wt.to_str().unwrap(), "--force"])
        .assert()
        .code(3);
    assert!(
        wt_gitdir.join("rebase-merge").is_dir(),
        "rebase-merge administrative state must not be deleted"
    );
}

#[test]
fn rm_refuses_when_worktree_path_moved_while_waiting_for_lock() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt_a = repo.add_worktree("wt-move-a", "feat/move-race");
    let wt_b = repo.root.join("wt-move-b");
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_a);
    fs::write(wt_a.join("wip.txt"), "keep me\n").unwrap();

    let repo_move = repo.path.clone();
    let wt_a_move = wt_a.clone();
    let wt_b_move = wt_b.clone();
    let err = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt_a.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(
                &repo_move,
                &[
                    "worktree",
                    "move",
                    wt_a_move.to_str().unwrap(),
                    wt_b_move.to_str().unwrap(),
                ],
            );
            Ok(())
        },
    )
    .expect_err("rm must refuse when worktree moved before lock acquisition");

    assert!(matches!(err, GroveError::SafetyRefusal(_)), "err={err:?}");
    assert!(
        wt_b.is_dir() && wt_gitdir.is_dir(),
        "moved worktree at B and its gitdir must survive"
    );
    assert_eq!(
        fs::read_to_string(wt_b.join("wip.txt")).unwrap(),
        "keep me\n"
    );
}

#[test]
fn rm_protects_snapshot_while_saved_lock_held_and_frees_slot_before_dropping_worktree_lock() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file("README.md", "base\n", "base");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let common_dir = repo.common_dir();
    let baseline = resolve_baseline(&git, &common_dir, None).expect("baseline");
    let cleanup = CleanupConfig::default();

    // 1. Verify `create_and_verify_snapshot_with_hook` holds `saved.lock` across `on_published` so
    //    recording `snapshot_id` in quarantine prevents a concurrent `prune --older-than 0d` from deleting it.
    let wt_hook = repo.add_worktree("wt-hook-prot", "feat/hook-prot");
    let gd_hook = find_worktree_gitdir(&git, &repo.path, &wt_hook);
    fs::write(wt_hook.join("unsaved.txt"), "protected edit\n").unwrap();

    let mut aq = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_hook,
        &gd_hook,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter quarantine");
    let q_path = PathBuf::from(&aq.record.quarantine_path);
    let q_admin = PathBuf::from(&aq.record.admin_backup_dir);

    let prune_started = Arc::new(Barrier::new(2));
    let prune_started_bg = Arc::clone(&prune_started);
    let home_bg = home.clone();
    let repo_id_bg = repo_id.clone();

    let mut prune_handle: Option<std::thread::JoinHandle<usize>> = None;
    let published = create_and_verify_snapshot_with_hook(
        &RescueRequest {
            home: &home,
            locks: &locks,
            git: &git,
            repo_id: &repo_id,
            common_dir: &common_dir,
            baseline: &baseline,
            baseline_remote_url_normalized: None,
            gitdir: &gd_hook,
            admin_backup_dir: Some(&q_admin),
            work_tree: Some(&q_path),
            branch: Some("feat/hook-prot"),
            cleanup: &cleanup,
            secret_mode: 0o600,
            allow_large_rescue: false,
            skip_special_files: false,
            registered_worktree_paths: &[repo.path.clone(), wt_hook.clone()],
            classified: None,
            flagged: None,
            clean_filter_aware: false,
            sync_archive_only: false,
        },
        |snap_id| {
            // Spawn `prune_saved_snapshots(..., 0d)` while `saved.lock` is still held by rescue!
            let h = std::thread::spawn(move || {
                let locks_bg = LockManager::from_home(&home_bg);
                prune_started_bg.wait();
                prune_saved_snapshots(&home_bg, &locks_bg, &repo_id_bg, Duration::ZERO)
                    .expect("prune 0d")
            });
            prune_started.wait();
            std::thread::sleep(Duration::from_millis(60));
            advance_quarantine_phase(&mut aq, QuarantinePhase::Rescued, Some(snap_id.to_string()))?;
            prune_handle = Some(h);
            Ok(())
        },
    )
    .expect("rescue with hook")
    .expect("published snapshot");

    let pruned = prune_handle
        .expect("prune spawned")
        .join()
        .expect("join prune");
    assert_eq!(
        pruned, 0,
        "concurrent prune 0d must not delete protected snapshot"
    );
    assert!(
        published.snapshot_dir.join("manifest.json").is_file(),
        "snapshot must still exist on disk"
    );

    // Clean up quarantine manually so we can test `run_rm` slot-lock ordering cleanly.
    grove::quarantine::rollback_quarantine(&git, &aq).expect("rollback test quarantine");

    // 2. Verify live `run_rm` calls `free_slot_for_gitdir` BEFORE dropping `worktree.lock`:
    //    Hold `slots.lock`, run `run_rm` in bg until `gd_live` is removed, and assert `worktree.lock` is STILL held.
    let wt_live_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/slot-order-live"])
        .output()
        .expect("grove new live");
    assert!(wt_live_out.status.success());
    let wt_live = canonical(Path::new(
        String::from_utf8_lossy(&wt_live_out.stdout).trim(),
    ));
    let gd_live = find_worktree_gitdir(&git, &repo.path, &wt_live);

    let slots_guard = locks.acquire_slots(None).expect("hold slots lock");
    let home_rm = home.clone();
    let repo_rm = repo.path.clone();
    let wt_live_rm = wt_live.clone();
    let rm_thread = std::thread::spawn(move || {
        let locks_rm = LockManager::from_home(&home_rm);
        let git_rm = GitRunner::new();
        run_rm(
            &home_rm,
            &locks_rm,
            &git_rm,
            &repo_rm,
            &RmOptions {
                target: wt_live_rm.to_string_lossy().into_owned(),
                force: false,
                allow_large_rescue: false,
                skip_special_files: false,
            },
        )
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while gd_live.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for rm to delete gitdir"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // Give `run_rm` a moment to reach `free_slot_for_gitdir` (blocked on `slots_guard`).
    std::thread::sleep(Duration::from_millis(50));
    let probe_locks = LockManager::from_home(&home);
    assert!(
        probe_locks
            .try_acquire_worktree_path(&gd_live)
            .expect("try_acquire_worktree_path")
            .is_none(),
        "worktree.lock must STILL be held while free_slot_for_gitdir waits on slots.lock"
    );
    drop(slots_guard);

    rm_thread
        .join()
        .expect("join rm_thread")
        .expect("run_rm live ok");
    let slots_after: SlotsState = read_json(&home.slots_path()).expect("slots after live rm");
    assert!(
        !slots_after
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == gd_live),
        "slot must be released after live rm"
    );

    // 3. Verify prunable `run_rm` ALSO holds `worktree.lock` across `free_slot_for_gitdir` and removes
    //    `canon_gitdir` before releasing `saved.lock`.
    let wt_prun_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/slot-order-prunable"])
        .output()
        .expect("grove new prunable");
    assert!(wt_prun_out.status.success());
    let wt_prun = canonical(Path::new(
        String::from_utf8_lossy(&wt_prun_out.stdout).trim(),
    ));
    let gd_prun = find_worktree_gitdir(&git, &repo.path, &wt_prun);
    fs::write(wt_prun.join("staged_prun.txt"), "staged\n").unwrap();
    git_ok(&wt_prun, &["add", "staged_prun.txt"]);
    fs::remove_dir_all(&wt_prun).unwrap();

    let slots_guard2 = locks.acquire_slots(None).expect("hold slots lock 2");
    let home_pr = home.clone();
    let repo_pr = repo.path.clone();
    let wt_prun_target = wt_prun.clone();
    let pr_thread = std::thread::spawn(move || {
        let locks_pr = LockManager::from_home(&home_pr);
        let git_pr = GitRunner::new();
        run_rm(
            &home_pr,
            &locks_pr,
            &git_pr,
            &repo_pr,
            &RmOptions {
                target: wt_prun_target.to_string_lossy().into_owned(),
                force: false,
                allow_large_rescue: false,
                skip_special_files: false,
            },
        )
    });

    let deadline2 = std::time::Instant::now() + Duration::from_secs(10);
    while gd_prun.exists() {
        assert!(
            std::time::Instant::now() < deadline2,
            "timed out waiting for prunable rm to delete gitdir"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    let probe_locks2 = LockManager::from_home(&home);
    assert!(
        probe_locks2
            .try_acquire_worktree_path(&gd_prun)
            .expect("try_acquire_worktree_path prunable")
            .is_none(),
        "worktree.lock must STILL be held while prunable free_slot_for_gitdir waits on slots.lock"
    );
    drop(slots_guard2);

    let pr_outcome = pr_thread
        .join()
        .expect("join pr_thread")
        .expect("run_rm prunable ok");
    assert!(pr_outcome.was_prunable);
    assert!(pr_outcome.snapshot_id.is_some());
    let slots_after2: SlotsState = read_json(&home.slots_path()).expect("slots after prunable rm");
    assert!(
        !slots_after2
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == gd_prun),
        "slot must be released after prunable rm"
    );
}

#[test]
fn restore_apply_fails_when_manifest_lists_files_or_raw_filtered_but_payload_dir_missing() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    repo.git(&["config", "filter.stripsecret.clean", "grep -v '^SECRET='"]);
    repo.git(&["config", "filter.stripsecret.smudge", "cat"]);
    repo.commit_file(".gitignore", "prisma/\n", "gitignore");
    repo.commit_file(
        ".gitattributes",
        "*.env.clean filter=stripsecret\n",
        "attrs",
    );
    repo.commit_file("app.env.clean", "PUBLIC=1\n", "clean file");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Snapshot with rescued `files/` entry (`prisma/dev.db`)
    let wt_files = repo.add_worktree("wt-missing-files", "feat/missing-files");
    fs::create_dir_all(wt_files.join("prisma")).unwrap();
    fs::write(wt_files.join("prisma/dev.db"), b"db-bytes").unwrap();
    let rm_files = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/missing-files".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt_files");
    let snap_files_id = rm_files.snapshot_id.expect("snap_files_id");

    let snap_files_entry = list_snapshots(&home, &git, Some(&repo.path), None, false, None)
        .unwrap()
        .into_iter()
        .find(|s| s.manifest.snapshot_id == snap_files_id)
        .unwrap();
    assert_eq!(
        snap_files_entry.manifest.rescued_files,
        vec!["prisma/dev.db".to_string()]
    );
    fs::remove_dir_all(snap_files_entry.snapshot_dir.join("files")).unwrap();

    let fresh_files_dest = repo.root.join("fresh-missing-files");
    let err_files_fresh = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_files_id.clone(),
            repo_id: None,
            path: Some(fresh_files_dest.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err("restore must fail when files/ is missing with non-empty rescued_files");
    assert!(matches!(err_files_fresh, GroveError::Operational(_)));
    assert!(
        !fresh_files_dest.exists(),
        "destination must not be created on missing files/ error"
    );

    let wt_inplace = repo.add_worktree("wt-missing-inplace", "feat/missing-inplace");
    let inplace_head_before = git_ok(&wt_inplace, &["rev-parse", "HEAD"]);
    let err_files_inplace = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_inplace,
        &RestoreApplyOptions {
            snapshot_id: snap_files_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err("in-place restore must fail when files/ is missing");
    assert!(matches!(err_files_inplace, GroveError::Operational(_)));
    assert_eq!(
        git_ok(&wt_inplace, &["rev-parse", "HEAD"]),
        inplace_head_before
    );
    assert!(git_ok(&wt_inplace, &["status", "--porcelain=v1"]).is_empty());

    // 2. Snapshot with `raw-filtered/` entry (`app.env.clean`)
    let wt_raw = repo.add_worktree("wt-missing-raw", "feat/missing-raw");
    fs::write(wt_raw.join("app.env.clean"), "PUBLIC=1\nSECRET=topsecret\n").unwrap();
    let rm_raw = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/missing-raw".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt_raw");
    let snap_raw_id = rm_raw.snapshot_id.expect("snap_raw_id");

    let snap_raw_entry = list_snapshots(&home, &git, Some(&repo.path), None, false, None)
        .unwrap()
        .into_iter()
        .find(|s| s.manifest.snapshot_id == snap_raw_id)
        .unwrap();
    assert_eq!(
        snap_raw_entry.manifest.raw_filtered_files,
        vec!["app.env.clean".to_string()]
    );
    fs::remove_dir_all(snap_raw_entry.snapshot_dir.join("raw-filtered")).unwrap();

    let fresh_raw_dest = repo.root.join("fresh-missing-raw");
    let err_raw_fresh = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_raw_id.clone(),
            repo_id: None,
            path: Some(fresh_raw_dest.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err(
        "restore must fail when raw-filtered/ is missing with non-empty raw_filtered_files",
    );
    assert!(matches!(err_raw_fresh, GroveError::Operational(_)));
    assert!(
        !fresh_raw_dest.exists(),
        "destination must not be created on missing raw-filtered/ error"
    );

    let err_raw_inplace = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_inplace,
        &RestoreApplyOptions {
            snapshot_id: snap_raw_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect_err("in-place restore must fail when raw-filtered/ is missing");
    assert!(matches!(err_raw_inplace, GroveError::Operational(_)));
    assert_eq!(
        fs::read_to_string(wt_inplace.join("app.env.clean")).unwrap(),
        "PUBLIC=1\n"
    );
    assert!(git_ok(&wt_inplace, &["status", "--porcelain=v1"]).is_empty());

    // 3. Snapshot with empty `rescued_files` and `raw_filtered_files` succeeds when those dirs are absent.
    let wt_empty_dirs = repo.add_worktree("wt-empty-payload-dirs", "feat/empty-payload-dirs");
    fs::write(wt_empty_dirs.join("README.md"), "# just tracked edit\n").unwrap();
    let rm_empty = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/empty-payload-dirs".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt_empty_dirs");
    let snap_empty_id = rm_empty.snapshot_id.expect("snap_empty_id");
    let snap_empty_entry = list_snapshots(&home, &git, Some(&repo.path), None, false, None)
        .unwrap()
        .into_iter()
        .find(|s| s.manifest.snapshot_id == snap_empty_id)
        .unwrap();
    assert!(snap_empty_entry.manifest.rescued_files.is_empty());
    assert!(snap_empty_entry.manifest.raw_filtered_files.is_empty());
    assert!(!snap_empty_entry.snapshot_dir.join("files").exists());
    assert!(!snap_empty_entry.snapshot_dir.join("raw-filtered").exists());

    let ok_empty = apply_snapshot(
        &home,
        &locks,
        &git,
        &wt_inplace,
        &RestoreApplyOptions {
            snapshot_id: snap_empty_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: true,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("empty manifest lists must allow missing files/ and raw-filtered/ dirs");
    assert_eq!(
        fs::read_to_string(ok_empty.worktree_path.join("README.md")).unwrap(),
        "# just tracked edit\n"
    );
}

#[test]
fn restore_apply_with_nested_refuses_symlinked_ancestor_without_writing_outside_checkout() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file(".gitignore", "tools/\n", "ignore tools");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Source worktree with nested repo at `tools/local-repo`
    let wt_src = repo.add_worktree("wt-nested-src", "feat/nested-sym-src");
    let nested_src = wt_src.join("tools/local-repo");
    fs::create_dir_all(&nested_src).unwrap();
    git_ok(&nested_src, &["init", "-b", "main"]);
    git_ok(&nested_src, &["config", "user.name", "Test"]);
    git_ok(&nested_src, &["config", "user.email", "test@example.com"]);
    fs::write(nested_src.join("tool.txt"), "nested tool\n").unwrap();
    git_ok(&nested_src, &["add", "tool.txt"]);
    git_ok(&nested_src, &["commit", "-m", "nested init"]);

    let rm_out = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/nested-sym-src".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect("rm wt_src");
    let snap_id = rm_out.snapshot_id.expect("snap_id");

    // Target worktree where `tools` is a symlink pointing to an external directory outside checkout!
    let wt_dst = repo.add_worktree("wt-nested-dst", "feat/nested-sym-dst");
    let outside_dir = repo.root.join("outside-target");
    fs::create_dir_all(&outside_dir).unwrap();
    std::os::unix::fs::symlink(&outside_dir, wt_dst.join("tools")).unwrap();

    for force in [false, true] {
        let err = apply_snapshot(
            &home,
            &locks,
            &git,
            &wt_dst,
            &RestoreApplyOptions {
                snapshot_id: snap_id.clone(),
                repo_id: None,
                path: None,
                branch: None,
                in_place: true,
                force,
                overwrite: false,
                with_nested: true,
            },
        )
        .expect_err("restore --with-nested must refuse symlinked ancestor");
        assert!(matches!(err, GroveError::SafetyRefusal(_)), "err={err:?}");
        assert!(
            !outside_dir.join("local-repo").exists(),
            "nested restore must never write outside checkout through symlinked ancestor"
        );
    }
}

#[test]
fn restore_recover_quarantine_finish_captures_late_tracked_edit_in_sync_quarantine() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // 1. Interrupted `QuarantineMode::Sync` in `Quarantined` phase with a late tracked edit and untracked file.
    let wt_sync = repo.add_worktree("wt-sync-late", "feat/sync-late");
    let wt_sync_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_sync);
    let wt_sync_hash = worktree_quarantine_hash(&wt_sync_gitdir);

    let aq = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_sync,
        &wt_sync_gitdir,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter sync quarantine");
    assert_eq!(aq.record.phase, QuarantinePhase::Quarantined);
    {
        let mut rec = aq.record.clone();
        rec.pid = 999_999;
        write_json_atomic(&aq.record_path, &rec, 0o600).unwrap();
    }

    let quar_path = PathBuf::from(&aq.record.quarantine_path);
    fs::write(
        quar_path.join("README.md"),
        "# late tracked edit after quarantine\n",
    )
    .unwrap();
    fs::write(
        quar_path.join("late-untracked.txt"),
        "late untracked payload\n",
    )
    .unwrap();

    let finish_msg = recover_quarantine(
        &home,
        &locks,
        &git,
        &repo_id,
        Some(&wt_sync_hash),
        false,
        true,
    )
    .expect("finish sync quarantine with late edit");

    assert!(
        finish_msg.contains("grove restore --apply "),
        "expected snapshot restore hint in finish_msg={finish_msg:?}"
    );
    let snap_id = finish_msg
        .split("grove restore --apply ")
        .nth(1)
        .expect("snapshot id in message")
        .trim()
        .trim_end_matches('`')
        .to_string();

    assert!(!quar_path.exists());
    assert!(!wt_sync_gitdir.exists());
    assert!(!aq.record_path.exists());

    let restored = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("apply snapshot captured by sync --finish");

    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("README.md")).unwrap(),
        "# late tracked edit after quarantine\n"
    );
    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("late-untracked.txt")).unwrap(),
        "late untracked payload\n"
    );

    // 2. Interrupted `QuarantineMode::Sync` in `Quarantined` phase that is genuinely clean still cleans up without a snapshot.
    let wt_clean = repo.add_worktree("wt-sync-clean", "feat/sync-clean");
    let wt_clean_gitdir = find_worktree_gitdir(&git, &repo.path, &wt_clean);
    let wt_clean_hash = worktree_quarantine_hash(&wt_clean_gitdir);

    let aq_clean = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_clean,
        &wt_clean_gitdir,
        QuarantineMode::Sync,
        false,
    )
    .expect("enter clean sync quarantine");
    {
        let mut rec = aq_clean.record.clone();
        rec.pid = 999_999;
        write_json_atomic(&aq_clean.record_path, &rec, 0o600).unwrap();
    }

    let clean_msg = recover_quarantine(
        &home,
        &locks,
        &git,
        &repo_id,
        Some(&wt_clean_hash),
        false,
        true,
    )
    .expect("finish genuinely clean sync quarantine");
    assert!(!clean_msg.contains("grove restore --apply"));
    assert!(!Path::new(&aq_clean.record.quarantine_path).exists());
    assert!(!wt_clean_gitdir.exists());
    assert!(!aq_clean.record_path.exists());
}

#[test]
fn rm_branch_selector_refuses_when_branch_changed_while_waiting_for_lock() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Worktree switches from `feat/branch-race-a` to `feat/branch-race-b` while waiting for lock.
    let wt = repo.add_worktree("wt-branch-race", "feat/branch-race-a");
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
    fs::write(wt.join("wip.txt"), "do not delete feat/branch-race-b\n").unwrap();

    let wt_hook = wt.clone();
    let err = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/branch-race-a".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(&wt_hook, &["checkout", "-b", "feat/branch-race-b"]);
            Ok(())
        },
    )
    .expect_err("branch selector rm must refuse when branch changed before lock");

    assert!(matches!(err, GroveError::SafetyRefusal(_)), "err={err:?}");
    assert!(wt.is_dir() && wt_gitdir.is_dir());
    assert_eq!(
        git_ok(&wt, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "feat/branch-race-b"
    );
    assert_eq!(
        fs::read_to_string(wt.join("wip.txt")).unwrap(),
        "do not delete feat/branch-race-b\n"
    );

    // 2. Even if another worktree checks out `feat/branch-race-a` after `wt` switches away,
    //    `run_rm` must refuse because `feat/branch-race-a` no longer resolves to the locked checkout.
    let wt2 = repo.root.join("wt-branch-race-rebound");
    let wt_hook2 = wt.clone();
    let repo_hook2 = repo.path.clone();
    let wt2_hook = wt2.clone();
    git_ok(&wt, &["checkout", "feat/branch-race-a"]);
    let err2 = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/branch-race-a".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(&wt_hook2, &["checkout", "feat/branch-race-b"]);
            git_ok(
                &repo_hook2,
                &[
                    "worktree",
                    "add",
                    wt2_hook.to_str().unwrap(),
                    "feat/branch-race-a",
                ],
            );
            Ok(())
        },
    )
    .expect_err("branch selector rm must refuse when branch moved to another worktree");
    assert!(
        matches!(err2, GroveError::SafetyRefusal(_)),
        "err2={err2:?}"
    );
    assert!(wt.is_dir() && wt_gitdir.is_dir());
    assert!(wt2.is_dir());

    // 3. Worktree switches to detached HEAD while waiting for lock -> refuse.
    let wt_det = repo.add_worktree("wt-branch-detach", "feat/branch-detach");
    let wt_det_gd = find_worktree_gitdir(&git, &repo.path, &wt_det);
    let wt_det_hook = wt_det.clone();
    let err3 = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "refs/heads/feat/branch-detach".to_string(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(&wt_det_hook, &["checkout", "--detach"]);
            Ok(())
        },
    )
    .expect_err("branch selector rm must refuse when worktree detached before lock");
    assert!(
        matches!(err3, GroveError::SafetyRefusal(_)),
        "err3={err3:?}"
    );
    assert!(wt_det.is_dir() && wt_det_gd.is_dir());
}

#[test]
fn rm_path_selector_succeeds_when_branch_changed_while_waiting_for_lock() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt = repo.add_worktree("wt-path-race", "feat/path-race-a");
    let wt_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
    fs::write(wt.join("wip.txt"), "preserve across branch switch\n").unwrap();

    let wt_hook = wt.clone();
    let outcome = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(&wt_hook, &["checkout", "-b", "feat/path-race-b"]);
            Ok(())
        },
    )
    .expect("path selector rm must succeed when only branch changed before lock");

    assert!(!wt.exists(), "worktree directory must be removed");
    assert!(!wt_gitdir.exists(), "worktree gitdir must be removed");
    let snap_id = outcome.snapshot_id.expect("snapshot must be created");
    let snaps = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let snap = snaps
        .into_iter()
        .find(|s| s.manifest.snapshot_id == snap_id)
        .expect("saved snapshot present");
    assert_eq!(snap.manifest.branch.as_deref(), Some("feat/path-race-b"));

    let restored = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore rescued snapshot");
    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("wip.txt")).unwrap(),
        "preserve across branch switch\n"
    );
}

#[test]
fn rescue_post_publication_tmp_cleanup_failure_still_returns_snapshot_and_allows_slot_cleanup() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let common_dir = repo.common_dir();
    let baseline = resolve_baseline(&git, &common_dir, None).expect("baseline");
    let cleanup = CleanupConfig::default();

    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/prun-tmp-cleanup"])
        .output()
        .expect("grove new");
    assert!(new_out.status.success());
    let wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));
    let gd = find_worktree_gitdir(&git, &repo.path, &wt);

    fs::write(
        wt.join("staged_rescue.txt"),
        "must survive tmp cleanup err\n",
    )
    .unwrap();
    git_ok(&wt, &["add", "staged_rescue.txt"]);
    fs::remove_dir_all(&wt).unwrap();

    let mut tmp_ro_guard: Option<ModeGuard> = None;
    let mut hook_snap_id: Option<String> = None;
    let published = create_and_verify_snapshot_with_hook(
        &RescueRequest {
            home: &home,
            locks: &locks,
            git: &git,
            repo_id: &repo_id,
            common_dir: &common_dir,
            baseline: &baseline,
            baseline_remote_url_normalized: None,
            gitdir: &gd,
            admin_backup_dir: None,
            work_tree: None,
            branch: Some("feat/prun-tmp-cleanup"),
            cleanup: &cleanup,
            secret_mode: 0o600,
            allow_large_rescue: false,
            skip_special_files: false,
            registered_worktree_paths: std::slice::from_ref(&repo.path),
            classified: None,
            flagged: None,
            clean_filter_aware: false,
            sync_archive_only: false,
        },
        |snap_id| {
            hook_snap_id = Some(snap_id.to_string());
            fs::remove_dir_all(&gd)?;
            // Make `$GROVE_HOME/tmp` read-only so `remove_dir_if_exists(&tmp_bare_dir)` fails
            // right after `on_published` returns.
            tmp_ro_guard = Some(ModeGuard::chmod(&home.tmp_dir(), 0o555));
            Ok(())
        },
    )
    .expect("post-publication tmp cleanup failure must be nonfatal")
    .expect("published snapshot");

    drop(tmp_ro_guard);
    assert_eq!(
        Some(published.snapshot_id.as_str()),
        hook_snap_id.as_deref()
    );
    assert!(!gd.exists(), "prunable gitdir must be deleted");
    assert!(published.snapshot_dir.join("manifest.json").is_file());

    free_slot_for_gitdir(&home, &locks, &gd, None).expect("free slot");
    let slots_after: SlotsState = read_json(&home.slots_path()).expect("slots");
    assert!(
        !slots_after
            .entries
            .keys()
            .any(|k| canonical(Path::new(k)) == gd),
        "slot must be released"
    );

    let restored = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: published.snapshot_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore snapshot after tmp cleanup error");
    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("staged_rescue.txt")).unwrap(),
        "must survive tmp cleanup err\n"
    );
}

#[test]
fn rm_refuses_replacement_registration_reusing_same_worktree_gitdir_and_branch() {
    use std::os::unix::fs::MetadataExt;

    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Branch selector: while `rm` waits for `worktree.lock`, delete and recreate the
    //    worktree at the EXACT SAME worktree path, gitdir path, and branch.
    let wt = repo.root.join("wt-same-path-race");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            wt.to_str().unwrap(),
            "-b",
            "feat/same-path-race",
        ],
    );
    let orig_gitdir = find_worktree_gitdir(&git, &repo.path, &wt);
    let orig_gd_ino = fs::metadata(&orig_gitdir).unwrap().ino();
    // An open handle keeps the removed gitdir's inode allocated, so the replacement cannot get the
    // same number. Creating other directories first does not guarantee that under parallel load.
    let _hold_original_gitdir = fs::File::open(&orig_gitdir).unwrap();
    fs::write(wt.join("old.txt"), "old registration\n").unwrap();

    let repo_hook = repo.path.clone();
    let common_hook = repo.common_dir();
    let wt_hook = wt.clone();
    let orig_gd_hook = orig_gitdir.clone();
    let err_branch = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: "feat/same-path-race".to_string(),
            force: true,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(
                &repo_hook,
                &["worktree", "remove", "--force", wt_hook.to_str().unwrap()],
            );
            // Bump inodes before recreating at the exact same paths to prevent OS inode reuse.
            fs::create_dir_all(common_hook.join("inode-bump-1")).unwrap();
            fs::create_dir_all(wt_hook.parent().unwrap().join(".inode-bump-1")).unwrap();
            git_ok(
                &repo_hook,
                &[
                    "worktree",
                    "add",
                    wt_hook.to_str().unwrap(),
                    "feat/same-path-race",
                ],
            );
            assert!(
                orig_gd_hook.is_dir(),
                "replacement must reuse exact gitdir path"
            );
            fs::write(wt_hook.join("replacement.txt"), "must survive\n").unwrap();
            Ok(())
        },
    )
    .expect_err("rm by branch must refuse replacement registration reusing both paths");

    assert!(
        matches!(err_branch, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err_branch:?}"
    );
    assert_ne!(
        fs::metadata(&orig_gitdir).unwrap().ino(),
        orig_gd_ino,
        "replacement gitdir should have a fresh inode"
    );
    assert!(wt.is_dir() && orig_gitdir.is_dir());
    assert_eq!(
        fs::read_to_string(wt.join("replacement.txt")).unwrap(),
        "must survive\n"
    );

    // 2. Path selector: same replacement race must also be refused.
    // Phase 1's replacement is removed and recreated below, so hold its gitdir and checkout
    // directory open to keep their inode numbers from being reused.
    let _hold_replacement_gitdir = fs::File::open(&orig_gitdir).unwrap();
    let _hold_replacement_wt = fs::File::open(&wt).unwrap();
    let wt_path_target = wt.to_string_lossy().into_owned();
    let repo_hook2 = repo.path.clone();
    let common_hook2 = repo.common_dir();
    let wt_hook2 = wt.clone();
    let orig_gd_hook2 = orig_gitdir.clone();
    let err_path = run_rm_with_prelock_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt_path_target,
            force: true,
            allow_large_rescue: false,
            skip_special_files: false,
        },
        move || {
            git_ok(
                &repo_hook2,
                &["worktree", "remove", "--force", wt_hook2.to_str().unwrap()],
            );
            fs::create_dir_all(common_hook2.join("inode-bump-2")).unwrap();
            fs::create_dir_all(wt_hook2.parent().unwrap().join(".inode-bump-2")).unwrap();
            git_ok(
                &repo_hook2,
                &[
                    "worktree",
                    "add",
                    wt_hook2.to_str().unwrap(),
                    "feat/same-path-race",
                ],
            );
            assert!(
                orig_gd_hook2.is_dir(),
                "replacement must reuse exact gitdir path"
            );
            fs::write(wt_hook2.join("replacement2.txt"), "must also survive\n").unwrap();
            Ok(())
        },
    )
    .expect_err("rm by path must refuse replacement registration reusing both paths");

    assert!(
        matches!(err_path, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err_path:?}"
    );
    assert!(wt.is_dir() && orig_gitdir.is_dir());
    assert_eq!(
        fs::read_to_string(wt.join("replacement2.txt")).unwrap(),
        "must also survive\n"
    );
}

#[test]
fn rm_reports_published_snapshot_and_completion_when_slot_cleanup_fails_on_malformed_slots_json() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file("README.md", "base\n", "base");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Prunable removal WITH a rescued snapshot and malformed slots.json.
    let new1 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/slot-fail-prunable-snap"])
        .output()
        .expect("grove new 1");
    assert!(new1.status.success());
    let wt1 = canonical(Path::new(String::from_utf8_lossy(&new1.stdout).trim()));
    let gd1 = find_worktree_gitdir(&git, &repo.path, &wt1);
    fs::write(wt1.join("staged.txt"), "rescue me across slot error\n").unwrap();
    git_ok(&wt1, &["add", "staged.txt"]);
    fs::remove_dir_all(&wt1).unwrap();

    fs::write(home.slots_path(), "{not valid json\n").unwrap();
    let err1 = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt1.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect_err("malformed slots.json must fail slot cleanup");

    assert!(!gd1.exists(), "prunable gitdir must already be removed");
    let snaps1 = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    assert_eq!(snaps1.len(), 1, "snapshot must have been published");
    let snap1_id = snaps1[0].manifest.snapshot_id.clone();

    let msg1 = err1.to_string();
    assert!(
        msg1.contains("removal already completed"),
        "error must report removal completed: {msg1}"
    );
    assert!(
        msg1.contains(&snap1_id) && msg1.contains(&format!("grove restore --apply {snap1_id}")),
        "error must include snapshot id and exact restore command: {msg1}"
    );
    assert!(
        msg1.contains("slots.json"),
        "error must name slot cleanup failure: {msg1}"
    );

    // Fix malformed slots.json and confirm the rescued snapshot restores cleanly.
    fs::remove_file(home.slots_path()).unwrap();
    let restored = apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap1_id,
            repo_id: None,
            path: None,
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore snapshot published before slot cleanup failure");
    assert_eq!(
        fs::read_to_string(restored.worktree_path.join("staged.txt")).unwrap(),
        "rescue me across slot error\n"
    );

    // 2. Prunable removal WITHOUT a snapshot and malformed slots.json.
    let new2 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/slot-fail-prunable-clean"])
        .output()
        .expect("grove new 2");
    assert!(new2.status.success());
    let wt2 = canonical(Path::new(String::from_utf8_lossy(&new2.stdout).trim()));
    let gd2 = find_worktree_gitdir(&git, &repo.path, &wt2);
    fs::remove_dir_all(&wt2).unwrap();

    fs::write(home.slots_path(), "{not valid json\n").unwrap();
    let err2 = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt2.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect_err("malformed slots.json must fail slot cleanup without snapshot");

    assert!(
        !gd2.exists(),
        "clean prunable gitdir must already be removed"
    );
    let msg2 = err2.to_string();
    assert!(
        msg2.contains("removal already completed"),
        "error must report removal completed: {msg2}"
    );
    assert!(
        msg2.contains("slots.json"),
        "error must name slot cleanup failure: {msg2}"
    );
    assert!(
        !msg2.contains("grove restore --apply"),
        "error without snapshot must not claim a restore command: {msg2}"
    );

    // 3. Live removal WITH a rescued snapshot and malformed slots.json.
    fs::remove_file(home.slots_path()).unwrap();
    let new3 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/slot-fail-live-snap"])
        .output()
        .expect("grove new 3");
    assert!(new3.status.success());
    let wt3 = canonical(Path::new(String::from_utf8_lossy(&new3.stdout).trim()));
    let gd3 = find_worktree_gitdir(&git, &repo.path, &wt3);
    fs::write(wt3.join("live_dirty.txt"), "live dirty edit\n").unwrap();

    fs::write(home.slots_path(), "{not valid json\n").unwrap();
    let err3 = run_rm(
        &home,
        &locks,
        &git,
        &repo.path,
        &RmOptions {
            target: wt3.to_string_lossy().into_owned(),
            force: false,
            allow_large_rescue: false,
            skip_special_files: false,
        },
    )
    .expect_err("malformed slots.json must fail slot cleanup on live rm");

    assert!(
        !wt3.exists() && !gd3.exists(),
        "live removal must already be completed"
    );
    let snaps3 = list_snapshots(&home, &git, Some(&repo.path), None, false, None).unwrap();
    let snap3_id = snaps3
        .iter()
        .find(|s| s.manifest.branch.as_deref() == Some("feat/slot-fail-live-snap"))
        .expect("live snapshot must be published")
        .manifest
        .snapshot_id
        .clone();

    let msg3 = err3.to_string();
    assert!(
        msg3.contains("removal already completed"),
        "live rm error must report removal completed: {msg3}"
    );
    assert!(
        msg3.contains(&snap3_id) && msg3.contains(&format!("grove restore --apply {snap3_id}")),
        "live rm error must include snapshot id and exact restore command: {msg3}"
    );
    assert!(
        msg3.contains("slots.json"),
        "live rm error must name slot cleanup failure: {msg3}"
    );
}
