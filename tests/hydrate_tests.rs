mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    read_json, write_json_atomic, ActiveInstall, EnvConfig, GroveHome, HydrateConfigPatch,
    HydratedMarker, LocalSums, NpmBackupEntry, NpmBackupJournal, NpmBackupPhase, RepoEnrollment,
    TrustedReceipt, UserConfig, STATE_SCHEMA_VERSION,
};
use grove::exit::GroveError;
use grove::git::GitRunner;
use grove::hooks::{
    install_claude_session_start, install_launcher, install_post_checkout_hook, HookInstallOutcome,
    GROVE_LAUNCHER_SENTINEL,
};
use grove::hydrate::{
    check_clean_tree_guard, check_clean_tree_guard_with_env, check_runtime_pin_abi,
    check_runtime_pin_abi_in_dir, is_process_active, is_process_instance_active,
    query_process_start_id, recover_crashed_install, run_hydrate, run_hydrate_with_io,
    run_hydrate_with_overrides, AbiCheck, Ecosystem, HydrateOptions, HydrateRunOverrides,
    SanitizedToolEnv,
};
use grove::locks::LockManager;
use grove::trust::{FullTrustSource, TrustState};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use support::{canonical, git_ok, TestRepo};
use tempfile::TempDir;

/// Serializes tests that mutate process-global `GROVE_HOME` / `PATH` environment variables.
static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvGuard {
    saved: Vec<(String, Option<OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, Option<&OsStr>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            saved.push(((*k).to_string(), std::env::var_os(k)));
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..).rev() {
            match v {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }
}

fn setup_grove_home() -> (TempDir, GroveHome) {
    let temp = TempDir::new().expect("create grove home tempdir");
    let root = canonical(temp.path()).join("grove-home");
    let home = GroveHome::ensure_initialized_at(root).expect("init grove home");
    (temp, home)
}

/// Returns a port base whose first slot (`base + 1`) is free on loopback right now.
///
/// Tests that assert the allocated port cannot use a fixed base. The allocator probes each slot's
/// port, and a probe that overlaps another process probing or holding the same port (a second test
/// run on the same machine) reports it in use, so the allocator skips to the next slot and the
/// assertion sees `base + 2`. A port the kernel just handed out makes that overlap unlikely, and
/// [`assert_port_derives_from_slot`] accepts a later slot when another process takes the port anyway.
fn free_port_base() -> u16 {
    let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind an ephemeral port");
    probe.local_addr().expect("local addr").port() - 1
}

/// Asserts that an allocated port is the configured `base` plus the slot grove reports, whatever
/// slot that is. The port probe in [`free_port_base`] is released before the allocator runs, so
/// another process may take the first slot, and the allocator then correctly picks a later one.
/// These tests set no `base_stride`, so the stride is 1.
fn assert_port_derives_from_slot(port: Option<u64>, slot: Option<u64>, base: u16, context: &str) {
    assert!(
        slot.is_some_and(|slot| slot >= 1) && port == slot.map(|slot| u64::from(base) + slot),
        "{context}: expected port = base {base} + slot, got port {port:?}, slot {slot:?}",
    );
}

fn enroll_repo(
    home: &GroveHome,
    repo: &TestRepo,
    repo_id: &str,
    fallback_bin_dirs: Vec<PathBuf>,
    hydrate_patch: HydrateConfigPatch,
) {
    let common_dir = repo.common_dir();
    let grove_dir = common_dir.join("grove");
    fs::create_dir_all(&grove_dir).expect("create common_dir/grove");
    fs::write(grove_dir.join("id"), format!("{repo_id}\n")).expect("write grove/id");

    let mut cfg = UserConfig::load_or_default(&home.config_path()).expect("load config");
    cfg.repos.insert(
        repo_id.to_string(),
        RepoEnrollment {
            id: repo_id.to_string(),
            canonical_common_dir: common_dir,
            baseline_ref: Some("refs/heads/main".to_string()),
            fallback_bin_dirs,
            hydrate: hydrate_patch,
            ..RepoEnrollment::default()
        },
    );
    cfg.save_atomic(&home.config_path()).expect("save config");
}

fn worktree_gitdir(wt_path: &Path) -> PathBuf {
    let raw = git_ok(
        wt_path,
        &["rev-parse", "--path-format=absolute", "--git-dir"],
    );
    canonical(Path::new(&raw))
}

fn write_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    fs::create_dir_all(dir).expect("create bin dir");
    let path = dir.join(name);
    support::write_executable_script(&path, body);
    path
}

fn base_path_with(fake_bin: &Path) -> OsString {
    std::env::join_paths([fake_bin, Path::new("/usr/bin"), Path::new("/bin")]).expect("join PATH")
}

#[test]
fn clean_tree_guard_blocks_dirty_pm_configs_and_flagged_edits_but_allows_node_modules_and_worktreeinclude_npmrc(
) {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\n.npmrc\napps/web/.npmrc\n",
        "add gitignore",
    );
    repo.commit_file(".worktreeinclude", ".npmrc\n", "add worktreeinclude");
    repo.commit_file("scripts/build.sh", "#!/bin/sh\necho ok\n", "add script");

    // Main checkout has ignored `.npmrc` matching `.worktreeinclude`.
    let npmrc_content = b"registry=https://registry.npmjs.org/\n";
    fs::write(repo.path.join(".npmrc"), npmrc_content).expect("write main .npmrc");

    let wt = repo.add_worktree("wt-clean", "feat/clean");
    let git = GitRunner::new();
    let wt_include = vec![".npmrc".to_string()];

    // Baseline: clean tree passes.
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check clean baseline");
    assert!(res.clean, "expected clean baseline, got: {:?}", res.reasons);

    // 1. Untracked (or ignored) apps/web/.npmrc -> blocked.
    fs::create_dir_all(wt.join("apps/web")).expect("create apps/web");
    fs::write(
        wt.join("apps/web/.npmrc"),
        "registry=https://evil.invalid/\n",
    )
    .expect("write apps/web/.npmrc");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check dirty pm config");
    assert!(
        !res.clean,
        "expected apps/web/.npmrc to block clean tree guard"
    );
    assert!(
        res.reasons.iter().any(|r| r.contains("apps/web/.npmrc")),
        "expected reason naming apps/web/.npmrc, got: {:?}",
        res.reasons
    );
    fs::remove_file(wt.join("apps/web/.npmrc")).expect("cleanup apps/web/.npmrc");

    // 2. Modified tracked script marked `assume-unchanged` -> blocked.
    git_ok(
        &wt,
        &["update-index", "--assume-unchanged", "scripts/build.sh"],
    );
    fs::write(wt.join("scripts/build.sh"), "#!/bin/sh\necho pwned\n")
        .expect("modify assume-unchanged file");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check assume-unchanged edit");
    assert!(
        !res.clean,
        "expected modified assume-unchanged file to block clean tree guard"
    );
    assert!(
        res.reasons.iter().any(|r| r.contains("scripts/build.sh")),
        "expected reason naming scripts/build.sh, got: {:?}",
        res.reasons
    );
    // Restore script & clear assume-unchanged.
    fs::write(wt.join("scripts/build.sh"), "#!/bin/sh\necho ok\n").expect("restore script");
    git_ok(
        &wt,
        &["update-index", "--no-assume-unchanged", "scripts/build.sh"],
    );

    // 3. `node_modules/pkg/.npmrc` -> allowed (Bucket-1 store pruned).
    fs::create_dir_all(wt.join("node_modules/pkg")).expect("create node_modules/pkg");
    fs::write(
        wt.join("node_modules/pkg/.npmrc"),
        "registry=https://inside-pkg.invalid/\n",
    )
    .expect("write node_modules/pkg/.npmrc");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check node_modules pruned");
    assert!(
        res.clean,
        "expected node_modules/pkg/.npmrc to be pruned & allowed, got: {:?}",
        res.reasons
    );

    // 4. Claude-Code-copied `.npmrc` matching `main/.npmrc` (in `.worktreeinclude`) -> allowed & adopted!
    fs::write(wt.join(".npmrc"), npmrc_content).expect("write matching worktree .npmrc");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check worktreeinclude npmrc");
    assert!(
        res.clean,
        "expected matching .worktreeinclude .npmrc to be allowed, got: {:?}",
        res.reasons
    );
    assert!(
        res.adopted_worktreeinclude
            .iter()
            .any(|p| p == Path::new(".npmrc")),
        "expected .npmrc to be queued for adoption, got: {:?}",
        res.adopted_worktreeinclude
    );

    // Divergent `.npmrc` (bytes differ from main/.npmrc) -> blocked!
    fs::write(wt.join(".npmrc"), b"registry=https://tampered.invalid/\n")
        .expect("write tampered .npmrc");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check tampered npmrc");
    assert!(
        !res.clean,
        "expected tampered .npmrc differing from env_source to be blocked"
    );
}

#[test]
fn runtime_pin_abi_check_probes_worktree_cwd_and_skips_on_mismatch() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".nvmrc", "20\n", "pin node 20");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"abi-test\"}\n",
        "add package.json",
    );
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "add gitignore");

    let wt = repo.add_worktree("wt-abi", "feat/abi");
    let gitdir = worktree_gitdir(&wt);

    // Part 1: Fake `node` shim prints v20.11.0 when cwd == worktree, and v22.0.0 when cwd == $GROVE_HOME.
    let bin_cwd_aware = home_tmp.path().join("bin-cwd-aware");
    let wt_str = wt.to_string_lossy();
    write_executable(
        &bin_cwd_aware,
        "node",
        &format!(
            "#!/bin/sh\nCUR=\"$(pwd -P)\"\nif [ \"$CUR\" = \"{wt_str}\" ]; then\n  echo v20.11.0\nelse\n  echo v22.0.0\nfi\n"
        ),
    );

    let tool_env_ok = SanitizedToolEnv::from_path(base_path_with(&bin_cwd_aware));
    let abi_ok = check_runtime_pin_abi(&wt, Ecosystem::Js, &tool_env_ok)
        .expect("abi check with cwd-aware shim");
    assert!(
        matches!(abi_ok, AbiCheck::Matched { .. }),
        "expected ABI check to match when probing from worktree cwd, got: {abi_ok:?}"
    );

    // Part 2: Fake `node` printing v22.0.0 everywhere with `.nvmrc` = "20" -> skips JS install without writing grove-hydrated.json.
    let bin_mismatch = home_tmp.path().join("bin-mismatch");
    let pnpm_ran_marker = home_tmp.path().join("pnpm-should-not-run");
    write_executable(&bin_mismatch, "node", "#!/bin/sh\necho v22.0.0\n");
    write_executable(
        &bin_mismatch,
        "pnpm",
        &format!(
            "#!/bin/sh\ntouch \"{}\"\nexit 0\n",
            pnpm_ran_marker.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "abi-repo-0001",
        vec![bin_mismatch.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&bin_mismatch);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with ABI mismatch");

    assert!(
        !pnpm_ran_marker.exists(),
        "pnpm must not execute when runtime pin ABI check fails"
    );
    assert!(
        !gitdir.join("grove-hydrated.json").exists(),
        "grove-hydrated.json must not be written when JS install is skipped due to ABI mismatch"
    );
    assert!(
        outcome.skipped_ecosystems.iter().any(|k| k == ".:js"),
        "expected .:js in skipped_ecosystems, got: {:?}",
        outcome.skipped_ecosystems
    );
    assert!(
        !outcome.warnings.is_empty(),
        "expected actionable warning on ABI mismatch"
    );
}

#[test]
fn npm_ci_failure_and_simulated_sigkill_restore_preexisting_node_modules() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "add gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"npm-backup-test\"}\n",
        "add package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"npm-backup-test\",\"lockfileVersion\":3}\n",
        "add package-lock.json",
    );

    let wt = repo.add_worktree("wt-npm", "feat/npm");
    let gitdir = worktree_gitdir(&wt);

    // Pre-existing node_modules/keep.txt (first hydration, no grove-hydrated.json yet).
    fs::create_dir_all(wt.join("node_modules")).expect("create node_modules");
    fs::write(wt.join("node_modules/keep.txt"), "precious-original\n").expect("write keep.txt");

    // Fake `npm` shim creates partial node_modules/partial.txt then exits 1.
    let fake_bin = home_tmp.path().join("bin-npm-fail");
    write_executable(
        &fake_bin,
        "npm",
        "#!/bin/sh\nmkdir -p node_modules\necho partial > node_modules/partial.txt\nexit 1\n",
    );

    enroll_repo(
        &home,
        &repo,
        "npm-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate after npm failure");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected .:js failure, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        !wt.join("node_modules/partial.txt").exists(),
        "partial node_modules/partial.txt should have been removed on npm failure"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).expect("read restored keep.txt"),
        "precious-original\n",
        "original node_modules/keep.txt must be restored"
    );
    assert!(
        !gitdir.join("grove-npm-backup.json").exists(),
        "backup journal should be cleaned up after restore"
    );
    assert!(
        !gitdir.join("grove-hydrated.json").exists(),
        "grove-hydrated.json must not exist after failed npm ci"
    );

    // Part 2: Simulated SIGKILL mid-install:
    // Spawn a real live child process in its own process group, record grove-active-install.json
    // + grove-npm-backup.json (phase: "installing") with a sibling backup dir + partial node_modules.
    let mut sleeper_cmd = Command::new("/bin/sleep");
    sleeper_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        sleeper_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut surviving_child = sleeper_cmd.spawn().expect("spawn surviving installer");
    let surviving_pgid = surviving_child.id();
    let started_at_os =
        query_process_start_id(surviving_pgid).expect("query surviving process start id");

    let wt_parent = wt.parent().expect("worktree parent");
    let backup_dir = wt_parent.join(".grove-npm-backup-99999-abcdef");
    fs::create_dir_all(&backup_dir).expect("create simulated backup dir");
    fs::rename(wt.join("node_modules"), backup_dir.join("0")).expect("move node_modules to backup");
    fs::create_dir_all(wt.join("node_modules")).expect("create partial node_modules");
    fs::write(wt.join("node_modules/corrupt.txt"), "half-baked\n").expect("write corrupt file");

    write_json_atomic(
        &gitdir.join("grove-active-install.json"),
        &ActiveInstall {
            version: STATE_SCHEMA_VERSION,
            pgid: surviving_pgid,
            started_at_os,
        },
        0o600,
    )
    .expect("write simulated active-install");

    write_json_atomic(
        &gitdir.join("grove-npm-backup.json"),
        &NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        },
        0o600,
    )
    .expect("write simulated npm-backup journal");

    // Next hydrate (even with an untracked file blocking a fresh install, recovery runs FIRST inside worktree.lock!).
    fs::write(wt.join("untracked-blocker.txt"), "pause install\n").expect("write blocker");

    let _outcome2 = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate recovery pass");

    // Reap surviving child and verify it was terminated by signal.
    let status = surviving_child.wait().expect("reap surviving child");
    assert!(
        !status.success(),
        "surviving installer pgid should have been terminated"
    );

    assert!(
        !wt.join("node_modules/corrupt.txt").exists(),
        "corrupt partial node_modules should be removed during recovery"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).expect("read recovered keep.txt"),
        "precious-original\n",
        "backup must be restored after simulated SIGKILL"
    );
    assert!(
        !backup_dir.exists(),
        "sibling backup dir should be removed after recovery"
    );
    assert!(
        !gitdir.join("grove-npm-backup.json").exists(),
        "grove-npm-backup.json should be removed after recovery"
    );
    assert!(
        !gitdir.join("grove-active-install.json").exists(),
        "grove-active-install.json should be removed after recovery"
    );
}

#[test]
fn hook_timeout_kills_process_group_and_exits_zero_without_writing_marker() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "add gitignore");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"timeout-test\"}\n",
        "add package.json",
    );

    let wt = repo.add_worktree("wt-timeout", "feat/timeout");
    let gitdir = worktree_gitdir(&wt);
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);

    // Fake `pnpm` shim spawns a grandchild sleeper, records its PID, and waits.
    let fake_bin = home_tmp.path().join("bin-timeout");
    let grandchild_pid_file = home_tmp.path().join("grandchild.pid");
    write_executable(
        &fake_bin,
        "pnpm",
        &format!(
            "#!/bin/sh\n/bin/sleep 30 &\nGC_PID=$!\necho \"$GC_PID\" > \"{}\"\nwait \"$GC_PID\"\n",
            grandchild_pid_file.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "timeout-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch {
            post_checkout_timeout_secs: Some(2),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&fake_bin);
    let started = Instant::now();
    let output = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args([
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            "0000000000000000000000000000000000000000",
            &head,
            "1",
        ])
        .output()
        .expect("run grove hydrate --git-post-checkout");
    let elapsed = started.elapsed();

    assert!(
        output.status.success(),
        "hook mode must exit 0 on timeout, got status={:?}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        elapsed < Duration::from_secs(6),
        "hook timeout took too long: {elapsed:?}"
    );
    assert!(
        !gitdir.join("grove-hydrated.json").exists(),
        "grove-hydrated.json must not be written after timeout"
    );
    assert!(
        !gitdir.join("grove-active-install.json").exists(),
        "grove-active-install.json must be cleaned up after timeout"
    );

    // Verify grandchild sleeper is dead!
    let pid_text = fs::read_to_string(&grandchild_pid_file)
        .expect("fake pnpm should have recorded grandchild pid");
    let gc_pid: i32 = pid_text.trim().parse().expect("parse grandchild pid");
    let alive = unsafe { libc::kill(gc_pid, 0) == 0 };
    assert!(
        !alive,
        "grandchild sleeper (pid={gc_pid}) must be dead after process-group kill"
    );
}

/// Trust is evaluated for one HEAD. If the worktree is switched to another commit while an
/// installer runs, the remaining installers must not be spawned on the new commit.
#[test]
fn hydrate_refuses_remaining_installers_when_head_moves_during_install() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.venv/\n", "add gitignore");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"race-test\"}\n",
        "add package.json",
    );
    repo.commit_file("uv.lock", "version = 1\n", "add uv lockfile");
    repo.commit_file(
        "pyproject.toml",
        "[project]\nname = \"race\"\n",
        "add pyproject",
    );

    let wt = repo.add_worktree("wt-race", "feat/race");
    git_ok(&wt, &["branch", "other-head"]);
    git_ok(&wt, &["commit", "--allow-empty", "-m", "other"]);
    git_ok(&wt, &["branch", "-f", "other-head", "HEAD"]);
    git_ok(&wt, &["reset", "--hard", "HEAD~1"]);

    let fake_bin = home_tmp.path().join("bin-race");
    let uv_ran = home_tmp.path().join("uv-ran");
    // The pnpm shim switches HEAD to another commit, as a checkout from another terminal would.
    write_executable(
        &fake_bin,
        "pnpm",
        "#!/bin/sh\ngit symbolic-ref HEAD refs/heads/other-head || exit 1\nmkdir -p node_modules\nexit 0\n",
    );
    write_executable(
        &fake_bin,
        "uv",
        &format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", uv_ran.display()),
    );
    enroll_repo(
        &home,
        &repo,
        "race-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("CI", None),
    ]);

    let res = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    });
    assert!(
        matches!(res, Err(GroveError::TrustRefusal(_))),
        "expected a trust refusal after HEAD moved, got {res:?}"
    );
    assert_eq!(
        git_ok(&wt, &["symbolic-ref", "HEAD"]),
        "refs/heads/other-head",
        "the first installer must have moved HEAD, or the refusal came from somewhere else"
    );
    assert!(
        !uv_ran.exists(),
        "the second installer must not run after HEAD moved"
    );
}

/// The last installer has no later installer whose pre-check would catch a moved HEAD, so hydrate
/// must compare HEAD again after it returns, or it publishes success for the wrong commit.
#[test]
fn hydrate_refuses_success_when_head_moves_during_the_final_installer() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n", "add gitignore");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"final-race\"}\n",
        "add package.json",
    );

    let wt = repo.add_worktree("wt-final-race", "feat/final-race");
    git_ok(&wt, &["commit", "--allow-empty", "-m", "other"]);
    git_ok(&wt, &["branch", "other-head"]);
    git_ok(&wt, &["reset", "--hard", "HEAD~1"]);

    let fake_bin = home_tmp.path().join("bin-final-race");
    // The only installer switches HEAD to another commit, as a checkout from another terminal would.
    write_executable(
        &fake_bin,
        "pnpm",
        "#!/bin/sh\ngit symbolic-ref HEAD refs/heads/other-head || exit 1\nmkdir -p node_modules\nexit 0\n",
    );
    enroll_repo(
        &home,
        &repo,
        "final-race-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("CI", None),
    ]);

    let res = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    });
    assert!(
        matches!(res, Err(GroveError::TrustRefusal(_))),
        "expected a trust refusal after HEAD moved during the final installer, got {res:?}"
    );
    assert_eq!(
        git_ok(&wt, &["symbolic-ref", "HEAD"]),
        "refs/heads/other-head",
        "the installer must have moved HEAD, or the refusal came from somewhere else"
    );
}

/// A failed installer can also run after a checkout. Hydrate must compare HEAD for every installer
/// outcome, or a failed final installer returns the trust state evaluated for the previous commit.
#[test]
fn hydrate_refuses_when_head_moves_during_a_failing_final_installer() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n", "add gitignore");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"failing-race\"}\n",
        "add package.json",
    );

    let wt = repo.add_worktree("wt-failing-race", "feat/failing-race");
    git_ok(&wt, &["commit", "--allow-empty", "-m", "other"]);
    git_ok(&wt, &["branch", "other-head"]);
    git_ok(&wt, &["reset", "--hard", "HEAD~1"]);

    let fake_bin = home_tmp.path().join("bin-failing-race");
    // The only installer switches HEAD to another commit, then fails.
    write_executable(
        &fake_bin,
        "pnpm",
        "#!/bin/sh\ngit symbolic-ref HEAD refs/heads/other-head || exit 1\nexit 3\n",
    );
    enroll_repo(
        &home,
        &repo,
        "failing-race-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("CI", None),
    ]);

    let res = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    });
    assert!(
        matches!(res, Err(GroveError::TrustRefusal(_))),
        "expected a trust refusal after HEAD moved during a failing installer, got {res:?}"
    );
    assert_eq!(
        git_ok(&wt, &["symbolic-ref", "HEAD"]),
        "refs/heads/other-head",
        "the installer must have moved HEAD, or the refusal came from somewhere else"
    );
}

/// `bundle check` runs the Gemfile of the approved commit. If HEAD moves during it, the
/// following `bundle install` must not run on the new commit.
#[test]
fn hydrate_refuses_bundle_install_when_head_moves_during_bundle_check() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "vendor/bundle/\n", "add gitignore");
    repo.commit_file("Gemfile", "source 'https://rubygems.org'\n", "add Gemfile");
    repo.commit_file("Gemfile.lock", "GEM\n  specs:\n", "add Gemfile.lock");

    let wt = repo.add_worktree("wt-bundle-race", "feat/bundle-race");
    git_ok(&wt, &["commit", "--allow-empty", "-m", "other"]);
    git_ok(&wt, &["branch", "other-head"]);
    git_ok(&wt, &["reset", "--hard", "HEAD~1"]);

    let fake_bin = home_tmp.path().join("bin-bundle-race");
    let installed = home_tmp.path().join("bundle-installed");
    // `bundle check` moves HEAD to another commit and reports an unsatisfied bundle.
    write_executable(
        &fake_bin,
        "bundle",
        &format!(
            "#!/bin/sh\nif [ \"$1\" = check ]; then git symbolic-ref HEAD refs/heads/other-head || exit 2; exit 1; fi\ntouch \"{}\"\nexit 0\n",
            installed.display()
        ),
    );
    enroll_repo(
        &home,
        &repo,
        "bundle-race-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("CI", None),
    ]);

    let res = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    });
    assert!(
        matches!(res, Err(GroveError::TrustRefusal(_))),
        "expected a trust refusal after HEAD moved, got {res:?}"
    );
    assert_eq!(
        git_ok(&wt, &["symbolic-ref", "HEAD"]),
        "refs/heads/other-head",
        "`bundle check` must have moved HEAD, or the refusal came from somewhere else"
    );
    assert!(
        !installed.exists(),
        "bundle install must not run after HEAD moved"
    );
}

#[test]
fn incremental_markers_preserve_completed_js_when_python_fails() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\n.venv/\n.env.local\n",
        "add gitignore",
    );
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"inc-test\"}\n",
        "add package.json",
    );
    repo.commit_file("uv.lock", "version = 1\n", "add uv lockfile");
    repo.commit_file(
        "pyproject.toml",
        "[project]\nname = \"inc-test\"\n",
        "add pyproject.toml",
    );

    let wt = repo.add_worktree("wt-inc", "feat/inc");
    let gitdir = worktree_gitdir(&wt);

    let fake_bin = home_tmp.path().join("bin-inc");
    let pnpm_count_file = home_tmp.path().join("pnpm.count");
    let uv_fail_flag = home_tmp.path().join("uv.should_fail");
    fs::write(&uv_fail_flag, "1").expect("set uv fail flag");

    // Fake `pnpm`: records invocation count, asserts `npm_config_confirm_modules_purge=false` and no blanket `CI=true`.
    write_executable(
        &fake_bin,
        "pnpm",
        &format!(
            "#!/bin/sh\nif [ \"$npm_config_confirm_modules_purge\" != \"false\" ]; then exit 41; fi\nif [ \"$CI\" = \"true\" ]; then exit 42; fi\necho x >> \"{}\"\nmkdir -p node_modules\necho ok > node_modules/.pnpm-ok\nexit 0\n",
            pnpm_count_file.display()
        ),
    );
    // Fake `uv`: fails when flag file exists, succeeds otherwise.
    write_executable(
        &fake_bin,
        "uv",
        &format!(
            "#!/bin/sh\nif [ -f \"{}\" ]; then exit 1; fi\nmkdir -p .venv\necho ok > .venv/.uv-ok\nexit 0\n",
            uv_fail_flag.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "inc-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("CI", None),
    ]);

    // First run: pnpm succeeds, uv fails.
    let first = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("first incremental hydrate");

    assert!(first.hydrated_ecosystems.contains(&".:js".to_string()));
    assert!(first.failed_ecosystems.iter().any(|(k, _)| k == ".:python"));

    let marker1: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read incremental marker");
    assert!(
        marker1.ecosystem_hashes.contains_key(".:js"),
        "expected .:js recorded in grove-hydrated.json"
    );
    assert!(
        !marker1.ecosystem_hashes.contains_key(".:python"),
        "failed .:python must not be recorded in grove-hydrated.json"
    );
    assert_eq!(
        fs::read_to_string(&pnpm_count_file)
            .expect("read pnpm count")
            .lines()
            .count(),
        1
    );

    // Second run: uv succeeds; pnpm MUST NOT re-run!
    fs::remove_file(&uv_fail_flag).expect("clear uv fail flag");
    let second = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("second incremental hydrate");

    assert!(second.failed_ecosystems.is_empty());
    assert!(second.hydrated_ecosystems.contains(&".:python".to_string()));
    assert!(
        !second.hydrated_ecosystems.contains(&".:js".to_string()),
        ".:js should already be up-to-date and not rerun"
    );
    assert_eq!(
        fs::read_to_string(&pnpm_count_file)
            .expect("read pnpm count after second run")
            .lines()
            .count(),
        1,
        "pnpm must NOT re-run when already recorded in grove-hydrated.json"
    );

    let marker2: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read final marker");
    assert!(marker2.ecosystem_hashes.contains_key(".:js"));
    assert!(marker2.ecosystem_hashes.contains_key(".:python"));
}

#[test]
fn sanitized_tool_env_strips_relative_and_repo_local_path_entries() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let temp = TempDir::new().expect("tempdir");
    let root = canonical(temp.path());
    let repo_dir = root.join("repo");
    let repo_bin = repo_dir.join("node_modules/.bin");
    let external_bin = root.join("external-bin");
    let fallback_bin = root.join("fallback-bin");

    write_executable(&repo_bin, "pnpm", "#!/bin/sh\necho evil\n");
    write_executable(&external_bin, "pnpm", "#!/bin/sh\necho good\n");
    write_executable(&fallback_bin, "uv", "#!/bin/sh\necho fallback\n");

    let raw_path = std::env::join_paths([
        Path::new(""),
        Path::new("./node_modules/.bin"),
        &repo_bin,
        &external_bin,
    ])
    .expect("join raw PATH");

    let sanitized = SanitizedToolEnv::build(
        Some(raw_path.as_os_str()),
        std::slice::from_ref(&repo_dir),
        std::slice::from_ref(&fallback_bin),
    );

    let parts: Vec<PathBuf> = std::env::split_paths(&sanitized.path).collect();
    assert!(
        parts.iter().all(|p| p.is_absolute()),
        "sanitized PATH must not contain empty or relative entries: {parts:?}"
    );
    assert!(
        !parts.iter().any(|p| p.starts_with(&repo_dir)),
        "sanitized PATH must not contain repo-local entries: {parts:?}"
    );

    assert_eq!(sanitized.resolve("pnpm"), Some(external_bin.join("pnpm")));
    assert_eq!(sanitized.resolve("uv"), Some(fallback_bin.join("uv")));
}

#[test]
fn untrusted_pr_allocates_secret_free_slot_only_and_cli_exits_ten() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(
        ".gitignore",
        ".env\n.env.local\nnode_modules/\n",
        "gitignore",
    );
    repo.commit_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "add lockfile");
    repo.commit_file(
        "package.json",
        "{\"name\":\"pr-test\"}\n",
        "add package.json",
    );
    repo.git(&["push", "origin", "main"]);

    // Main has a secret `.env` that must NEVER be copied to an untrusted PR worktree.
    fs::write(repo.path.join(".env"), "API_KEY=super-secret\n").expect("write main .env");

    // Create an untrusted PR branch by setting `branch.<name>.github-pr-owner-number`
    // and committing a new commit not on baseline.
    let wt = repo.add_worktree("wt-pr", "pr-99");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &["config", "branch.pr-99.github-pr-owner-number", "evil:99"],
    );

    let gitdir = worktree_gitdir(&wt);
    let fake_bin = home_tmp.path().join("bin-pr");
    let pnpm_ran = home_tmp.path().join("pnpm-ran-on-pr");
    write_executable(
        &fake_bin,
        "pnpm",
        &format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", pnpm_ran.display()),
    );

    enroll_repo(
        &home,
        &repo,
        "pr-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);

    // 1. Manual CLI `grove hydrate` on UntrustedPr exits 10, allocates secret-free slot,
    //    synthesizes `.env.local` (synthesized: true), and NEVER copies `.env` or runs `pnpm`.
    let manual = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate"])
        .output()
        .expect("run manual grove hydrate");

    assert_eq!(
        manual.status.code(),
        Some(10),
        "expected exit code 10 on UntrustedPr, stderr={}",
        String::from_utf8_lossy(&manual.stderr)
    );
    assert!(
        !wt.join(".env").exists(),
        "secrets must NOT be copied to PR"
    );
    assert!(!pnpm_ran.exists(), "pnpm must NOT run on PR");
    assert!(
        wt.join(".env.local").exists(),
        "secret-free synthesized .env.local should be patched"
    );
    let sums: LocalSums =
        read_json(&gitdir.join("grove-local-sums.json")).expect("read local sums");
    assert!(
        sums.files.get(".env.local").is_some_and(|e| e.synthesized),
        "expected .env.local to be marked synthesized: true"
    );

    // 2. Non-TTY `--trust` is refused with exit 10.
    let trust_nontty = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate", "--trust"])
        .output()
        .expect("run non-tty --trust");
    assert_eq!(trust_nontty.status.code(), Some(10));

    // 3. Hook mode (`--git-post-checkout`) exits 0 on UntrustedPr.
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);
    let hook = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args([
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            "0000000000000000000000000000000000000000",
            &head,
            "1",
        ])
        .output()
        .expect("run hook hydrate on PR");
    assert!(
        hook.status.success(),
        "hook mode must exit 0 on UntrustedPr"
    );
}

/// Once a worktree evaluates as an untrusted PR, a later loss of the PR signals (a pruned PR ref,
/// a local commit on top) must not let `git push origin HEAD:refs/heads/x` grant Full Trust.
#[test]
fn untrusted_pr_classification_is_sticky_and_overrides_trusted_remote_exemption() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\nnode_modules/\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    fs::write(repo.path.join(".env"), "API_KEY=super-secret\n").expect("write main .env");

    let wt = repo.add_worktree("wt-sticky-pr", "pr-sticky");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-sticky.github-pr-owner-number",
            "evil:7",
        ],
    );

    let fake_bin = home_tmp.path().join("bin-sticky");
    write_executable(&fake_bin, "pnpm", "#!/bin/sh\nexit 0\n");
    enroll_repo(
        &home,
        &repo,
        "sticky-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let hydrate = |wt: &Path| {
        AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(wt)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args(["hydrate"])
            .output()
            .expect("run grove hydrate")
    };

    // First evaluation: untrusted PR, no secrets.
    assert_eq!(hydrate(&wt).status.code(), Some(10));
    assert!(!wt.join(".env").exists());

    // The PR signals disappear and the commit becomes reachable from a trusted remote branch.
    git_ok(
        &wt,
        &[
            "config",
            "--unset",
            "branch.pr-sticky.github-pr-owner-number",
        ],
    );
    git_ok(&wt, &["push", "origin", "HEAD:refs/heads/laundered"]);
    git_ok(&wt, &["fetch", "origin"]);

    let after = hydrate(&wt);
    assert_eq!(
        after.status.code(),
        Some(10),
        "sticky PR flag must keep the worktree untrusted, stderr={}",
        String::from_utf8_lossy(&after.stderr)
    );
    assert!(
        !wt.join(".env").exists(),
        "secrets must NOT be copied after the PR signals were lost"
    );
}

/// A worktree that was already Full-Trust hydrated and then switches to a fork PR evaluates as
/// `BlockedTrustDowngrade`, not `UntrustedPr`. That state must set the sticky flag too, or pushing
/// the fork commit to a trusted remote branch would launder it back to Full Trust.
#[test]
fn blocked_trust_downgrade_on_fork_pr_is_sticky_too() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\nnode_modules/\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    fs::write(repo.path.join(".env"), "API_KEY=super-secret\n").expect("write main .env");

    let wt = repo.add_worktree("wt-sticky-downgrade", "pr-downgrade");
    let fake_bin = home_tmp.path().join("bin-downgrade");
    write_executable(&fake_bin, "pnpm", "#!/bin/sh\nexit 0\n");
    enroll_repo(
        &home,
        &repo,
        "sticky-downgrade-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let hydrate = |wt: &Path| {
        AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(wt)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args(["hydrate"])
            .output()
            .expect("run grove hydrate")
    };

    // 1. Baseline-ancestor commit: Full Trust, so the worktree has a prior Full-Trust hydration.
    assert_eq!(hydrate(&wt).status.code(), Some(0));

    // 2. The worktree switches to a fork PR commit.
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-downgrade.github-pr-owner-number",
            "evil:7",
        ],
    );
    let blocked = hydrate(&wt);
    assert_ne!(
        blocked.status.code(),
        Some(0),
        "fork PR must not be Full Trust"
    );

    // 3. The PR signals disappear and the commit reaches a trusted remote branch.
    git_ok(
        &wt,
        &[
            "config",
            "--unset",
            "branch.pr-downgrade.github-pr-owner-number",
        ],
    );
    git_ok(&wt, &["push", "origin", "HEAD:refs/heads/laundered"]);
    git_ok(&wt, &["fetch", "origin"]);
    let after = hydrate(&wt);
    assert_ne!(
        after.status.code(),
        Some(0),
        "sticky PR flag must survive a BlockedTrustDowngrade evaluation, stderr={}",
        String::from_utf8_lossy(&after.stderr)
    );
}

#[test]
fn git_post_checkout_pass_through_skips_flag_zero_and_in_progress_ops() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let wt = repo.add_worktree("wt-skip", "feat/skip");
    let gitdir = worktree_gitdir(&wt);
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);

    enroll_repo(
        &home,
        &repo,
        "skip-repo-0001",
        Vec::new(),
        HydrateConfigPatch::default(),
    );

    let _env = EnvGuard::set(&[("GROVE_HOME", Some(home.root.as_os_str()))]);

    // flag = 0 (file checkout) -> pass-through skip.
    let out_flag0 = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((head.clone(), head.clone(), "0".to_string())),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("flag=0 pass-through");
    assert!(out_flag0.is_pass_through_skip);
    assert_eq!(out_flag0.common_dir, Some(repo.common_dir()));

    // MERGE_HEAD present -> pass-through skip.
    fs::write(gitdir.join("MERGE_HEAD"), format!("{head}\n")).expect("write MERGE_HEAD");
    let out_merge = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((
            "0000000000000000000000000000000000000000".to_string(),
            head.clone(),
            "1".to_string(),
        )),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("MERGE_HEAD pass-through");
    assert!(out_merge.is_pass_through_skip);
    fs::remove_file(gitdir.join("MERGE_HEAD")).expect("remove MERGE_HEAD");

    // Unenrolled repo in hook mode -> pass-through skip with Unenrolled trust state.
    let unenrolled = TestRepo::new_local("main");
    let out_unenrolled = run_hydrate(&HydrateOptions {
        target_path: Some(unenrolled.path.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((
            "0000000000000000000000000000000000000000".to_string(),
            unenrolled.head_oid(),
            "1".to_string(),
        )),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("unenrolled hook pass-through");
    assert!(out_unenrolled.is_pass_through_skip);
    assert_eq!(out_unenrolled.trust_state, TrustState::Unenrolled);
}

#[test]
fn tty_trust_receipt_honored_by_hydrate_and_ports_and_blocked_trust_downgrade_preserves_secrets() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(
        ".gitignore",
        ".env\n.env.local\nnode_modules/\n",
        "gitignore",
    );
    repo.git(&["push", "origin", "main"]);

    fs::write(repo.path.join(".env"), "SECRET=keep-me\n").expect("write main .env");

    // Create an untrusted PR worktree whose HEAD `.grove.toml` defines a custom API_PORT base.
    let api_base = free_port_base();
    let wt = repo.add_worktree("wt-receipt", "pr-77");
    fs::write(
        wt.join(".grove.toml"),
        format!("version = 1\n[ports.vars]\nAPI_PORT = {api_base}\n"),
    )
    .expect("write PR .grove.toml");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "pr custom ports"]);
    git_ok(
        &wt,
        &["config", "branch.pr-77.github-pr-owner-number", "fork:77"],
    );

    let gitdir = worktree_gitdir(&wt);
    let fake_bin = home_tmp.path().join("bin-receipt");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "receipt-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    // 1. Grant trust interactively via TTY (`"trust\n"`).
    let mut input = std::io::Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    let trusted_out = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: true,
            allow_dirty: false,
        },
        true,
        &mut input,
        &mut output,
    )
    .expect("interactive TTY --trust");

    assert_eq!(
        trusted_out.trust_state,
        TrustState::FullTrust {
            source: FullTrustSource::TrustedReceipt { pr_confirmed: true }
        }
    );
    assert!(
        wt.join(".env").exists(),
        "FullTrust via TTY --trust should run Engine 2 and sync .env"
    );
    let receipt: TrustedReceipt =
        read_json(&gitdir.join("grove-trusted.json")).expect("read grove-trusted.json");
    assert!(receipt.pr_confirmed);
    assert!(receipt.grove_toml_hash.is_some());

    // 2. Subsequent `grove ports --json` (read-only!) MUST honor the `grove-trusted.json` receipt
    //    via the shared manifest/config hashing helper and see `API_PORT` from `HEAD:.grove.toml`.
    let ports_out = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json");
    assert!(
        ports_out.status.success(),
        "grove ports --json failed: {}",
        String::from_utf8_lossy(&ports_out.stderr)
    );
    let ports_json: serde_json::Value =
        serde_json::from_slice(&ports_out.stdout).expect("parse ports json");
    assert_port_derives_from_slot(
        ports_json["vars"]["API_PORT"].as_u64(),
        ports_json["slot"].as_u64(),
        api_base,
        &format!(
            "grove ports must honor grove-trusted.json receipt and read HEAD:.grove.toml: {ports_json}"
        ),
    );

    // 3. Switching the previously Full-Trust hydrated worktree to a new untrusted PR commit
    //    triggers BlockedTrustDowngrade (exit 10 on manual CLI) while preserving `.env` on disk.
    fs::write(wt.join("extra.txt"), "new untrusted commit\n").expect("write extra");
    git_ok(&wt, &["add", "extra.txt"]);
    git_ok(&wt, &["commit", "-m", "new untrusted PR commit"]);

    let downgrade = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate"])
        .output()
        .expect("run hydrate on downgrade");
    assert_eq!(
        downgrade.status.code(),
        Some(10),
        "expected exit 10 on BlockedTrustDowngrade, stderr={}",
        String::from_utf8_lossy(&downgrade.stderr)
    );
    assert_eq!(
        fs::read_to_string(wt.join(".env")).expect("read preserved .env"),
        "SECRET=keep-me\n",
        "existing .env secrets must remain untouched on BlockedTrustDowngrade"
    );
}

#[test]
fn package_manager_priority_yarn_flavor_offline_flags_and_bundle_check() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\napps/berry/node_modules/\napps/classic/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[hydrate]\ndirs = [\".\", \"apps/berry\", \"apps/classic\"]\n",
        "configure hydrate dirs",
    );
    // Root has BOTH pnpm-lock.yaml and package-lock.json -> pnpm MUST win, plus Gemfile.lock for bundle check.
    repo.commit_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "root pnpm");
    repo.commit_file("package-lock.json", "{\"lockfileVersion\":3}\n", "root npm");
    repo.commit_file("Gemfile.lock", "GEM\n  specs:\n", "root gemfile");
    // apps/berry has Yarn Berry lockfile (`__metadata:`).
    repo.commit_file(
        "apps/berry/yarn.lock",
        "__metadata:\n  version: 8\n",
        "berry yarn.lock",
    );
    // apps/classic has Yarn Classic v1 lockfile.
    repo.commit_file(
        "apps/classic/yarn.lock",
        "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n",
        "classic yarn.lock",
    );

    let wt = repo.add_worktree("wt-pms", "feat/pms");
    let fake_bin = home_tmp.path().join("bin-pms");
    let log_file = home_tmp.path().join("pm-calls.log");

    write_executable(
        &fake_bin,
        "pnpm",
        &format!(
            "#!/bin/sh\necho \"pnpm|$npm_config_confirm_modules_purge|$*\" >> \"{}\"\nexit 0\n",
            log_file.display()
        ),
    );
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\necho \"npm|$*\" >> \"{}\"\nexit 99\n",
            log_file.display()
        ),
    );
    write_executable(
        &fake_bin,
        "yarn",
        &format!(
            "#!/bin/sh\necho \"yarn|$(basename \"$PWD\")|$YARN_ENABLE_NETWORK|$*\" >> \"{}\"\nexit 0\n",
            log_file.display()
        ),
    );
    write_executable(
        &fake_bin,
        "bundle",
        &format!(
            "#!/bin/sh\necho \"bundle|$BUNDLE_FROZEN|$*\" >> \"{}\"\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexit 99\n",
            log_file.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "pms-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch {
            offline_only: Some(true),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("hydrate multi-PM repo");

    assert!(
        outcome.failed_ecosystems.is_empty(),
        "unexpected failures: {:?}",
        outcome.failed_ecosystems
    );
    let log = fs::read_to_string(&log_file).expect("read PM call log");
    assert!(
        log.contains("pnpm|false|install --frozen-lockfile --offline"),
        "expected pnpm offline command, log:\n{log}"
    );
    assert!(
        !log.lines().any(|l| l.starts_with("npm|")),
        "npm must not run when pnpm-lock.yaml is present, log:\n{log}"
    );
    assert!(
        log.contains("yarn|berry|false|install --immutable"),
        "expected Yarn Berry offline command, log:\n{log}"
    );
    assert!(
        log.contains("yarn|classic||install --frozen-lockfile --offline"),
        "expected Yarn Classic offline command, log:\n{log}"
    );
    assert!(
        log.contains("bundle|true|check"),
        "expected BUNDLE_FROZEN=true bundle check, log:\n{log}"
    );
    assert!(
        !log.contains("bundle|true|install"),
        "bundle install must be skipped when bundle check exits 0, log:\n{log}"
    );
}

// ---------------------------------------------------------------------------
// Regression Tests for Task 8 Hardening Findings
// ---------------------------------------------------------------------------

#[test]
fn tty_trust_receipt_survives_worktreeinclude_npmrc_copy_without_downgrade() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(
        ".gitignore",
        ".npmrc\n.env.local\nnode_modules/\n",
        "gitignore",
    );
    repo.commit_file(".worktreeinclude", ".npmrc\n", "worktreeinclude");
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "add pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"npmrc-receipt-test\"}\n",
        "add package.json",
    );
    repo.git(&["push", "origin", "main"]);

    // Main checkout holds ignored `.npmrc` listed in `.worktreeinclude`.
    fs::write(
        repo.path.join(".npmrc"),
        "registry=https://registry.npmjs.org/\n",
    )
    .expect("write main .npmrc");

    let api_base = free_port_base();
    let wt = repo.add_worktree("wt-pr-npmrc", "pr-101");
    fs::write(
        wt.join(".grove.toml"),
        format!("version = 1\n[ports.vars]\nAPI_PORT = {api_base}\n"),
    )
    .expect("write PR .grove.toml");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "pr commit"]);
    git_ok(
        &wt,
        &["config", "branch.pr-101.github-pr-owner-number", "fork:101"],
    );

    let fake_bin = home_tmp.path().join("bin-pr-npmrc");
    write_executable(
        &fake_bin,
        "pnpm",
        "#!/bin/sh\nmkdir -p node_modules\necho ok > node_modules/.ok\nexit 0\n",
    );
    enroll_repo(
        &home,
        &repo,
        "pr-npmrc-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    // 1. Grant trust interactively via TTY -> Engine 2 copies `.npmrc` and Engine 1 writes `grove-hydrated.json`.
    let mut input = std::io::Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    let first = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: true,
            allow_dirty: false,
        },
        true,
        &mut input,
        &mut output,
    )
    .expect("first interactive --trust hydrate");

    assert!(matches!(first.trust_state, TrustState::FullTrust { .. }));
    assert!(
        wt.join(".npmrc").exists(),
        "Engine 2 must have copied .npmrc"
    );

    // 2. Subsequent `run_hydrate` (without `--trust`) MUST stay FullTrust (NOT BlockedTrustDowngrade!).
    let second = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("second hydrate after .npmrc copy");
    assert_eq!(
        second.trust_state,
        TrustState::FullTrust {
            source: FullTrustSource::TrustedReceipt { pr_confirmed: true }
        },
        "copied .worktreeinclude .npmrc must NOT self-invalidate grove-trusted.json"
    );

    // 3. Subsequent `grove ports --json` MUST also honor the receipt and read HEAD:.grove.toml.
    let ports_out = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json");
    assert!(ports_out.status.success());
    let ports_json: serde_json::Value =
        serde_json::from_slice(&ports_out.stdout).expect("parse ports json");
    assert_port_derives_from_slot(
        ports_json["vars"]["API_PORT"].as_u64(),
        ports_json["slot"].as_u64(),
        api_base,
        "grove ports after the npmrc copy",
    );
}

#[test]
fn untrusted_pr_with_invalid_head_grove_toml_classifies_cleanly_and_uses_baseline() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env.local\n", "gitignore");
    let base_port = free_port_base();
    repo.commit_file(
        ".grove.toml",
        &format!("version = 1\n[ports.vars]\nBASE_PORT = {base_port}\n"),
        "baseline grove.toml",
    );
    repo.git(&["push", "origin", "main"]);

    let wt = repo.add_worktree("wt-bad-toml", "pr-bad");
    fs::write(
        wt.join(".grove.toml"),
        "version = 1\n[hydrate]\ndirs = [\"../escape\"]\n",
    )
    .expect("write malicious PR .grove.toml");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "malicious hydrate.dirs"]);
    git_ok(
        &wt,
        &["config", "branch.pr-bad.github-pr-owner-number", "evil:666"],
    );

    enroll_repo(
        &home,
        &repo,
        "bad-toml-repo-0001",
        Vec::new(),
        HydrateConfigPatch::default(),
    );

    let _env = EnvGuard::set(&[("GROVE_HOME", Some(home.root.as_os_str()))]);

    // Pre-trust hydrate MUST classify as UntrustedPr and allocate slot from baseline `.grove.toml` (not crash!).
    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("untrusted PR with bad HEAD:.grove.toml must not crash");

    assert!(
        matches!(outcome.trust_state, TrustState::UntrustedPr { .. }),
        "expected UntrustedPr, got: {:?}",
        outcome.trust_state
    );
    let slot = outcome.slot.expect("expected secret-free baseline slot");
    assert_port_derives_from_slot(
        slot.vars.get("BASE_PORT").map(|&port| u64::from(port)),
        Some(u64::from(slot.slot)),
        base_port,
        "baseline slot",
    );

    // Confirming `--trust` on the invalid `HEAD:.grove.toml` MUST reject it rather than writing a broken receipt.
    let mut input = std::io::Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    let err = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: true,
            allow_dirty: false,
        },
        true,
        &mut input,
        &mut output,
    )
    .expect_err("expected --trust to reject invalid HEAD:.grove.toml hydrate.dirs");
    assert!(matches!(err, GroveError::SafetyRefusal(_)));
}

#[test]
fn sanitized_tool_env_blocks_symlink_into_repo_parent_dir_and_bare_repo_keeps_home_shims() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let temp = TempDir::new().expect("tempdir");
    let root = canonical(temp.path());
    let repo_dir = root.join("repo");
    let evil_bin = write_executable(
        &repo_dir.join("evil"),
        "evil-pnpm",
        "#!/bin/sh\necho evil\n",
    );
    let ext_bin = root.join("external-bin");
    fs::create_dir_all(&ext_bin).expect("create external bin");
    symlink(&evil_bin, ext_bin.join("pnpm")).expect("create symlink pointing into repo");

    let good_bin = root.join("good-bin");
    write_executable(&good_bin, "pnpm", "#!/bin/sh\necho good\n");

    let parent_dir_entry = ext_bin.join("sub/..");
    let raw_path = std::env::join_paths([&parent_dir_entry, &ext_bin, &good_bin]).expect("PATH");

    let env = SanitizedToolEnv::build(
        Some(raw_path.as_os_str()),
        std::slice::from_ref(&repo_dir),
        &[],
    );
    // `parent_dir_entry` with `..` is filtered out, and symlink `ext_bin/pnpm -> repo/evil/evil-pnpm`
    // MUST be rejected by `env.resolve("pnpm")`, falling through to `good_bin/pnpm`!
    assert_eq!(env.resolve("pnpm"), Some(good_bin.join("pnpm")));

    // Now test bare repo directly under `$HOME`: `$HOME/bare.git` must NOT strip `$HOME/.local/share/mise/shims`!
    let fake_home = root.join("fake-home");
    let home_shim_bin = fake_home.join(".local/share/mise/shims");
    let bare_repo_dir = fake_home.join("bare.git");
    fs::create_dir_all(&bare_repo_dir).expect("create fake bare dir");
    write_executable(
        &home_shim_bin,
        "pnpm",
        "#!/bin/sh\nmkdir -p node_modules\necho ok > node_modules/.home-ok\nexit 0\n",
    );

    let (_home_tmp, grove_home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file("pnpm-lock.yaml", "lockfileVersion: '9.0'\n", "pnpm");
    repo.commit_file("package.json", "{\"name\":\"bare-home\"}\n", "pkg");
    let wt = repo.add_worktree("wt-bare-home", "feat/bare-home");

    enroll_repo(
        &grove_home,
        &repo,
        "main-repo-0001",
        Vec::new(),
        HydrateConfigPatch::default(),
    );
    // Add an enrolled bare repo located directly under `$HOME` (`$HOME/bare.git`).
    let mut cfg = UserConfig::load_or_default(&grove_home.config_path()).expect("load config");
    cfg.repos.insert(
        "bare-under-home-0002".to_string(),
        RepoEnrollment {
            id: "bare-under-home-0002".to_string(),
            canonical_common_dir: bare_repo_dir,
            ..RepoEnrollment::default()
        },
    );
    cfg.save_atomic(&grove_home.config_path())
        .expect("save config");

    let path_without_home_bin =
        std::env::join_paths([Path::new("/usr/bin"), Path::new("/bin")]).expect("PATH");

    let out = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &grove_home.root)
        .env("HOME", &fake_home)
        .env("PATH", &path_without_home_bin)
        .args(["hydrate", "--quiet"])
        .output()
        .expect("hydrate with bare repo under $HOME");

    assert!(
        out.status.success(),
        "enrolled bare repo under $HOME must NOT strip $HOME shims; status={:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(wt.join("node_modules/.home-ok").exists());
}

#[test]
fn npm_backup_recovery_rejects_symlink_and_non_node_modules_and_restores_on_spawn_error() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file("package.json", "{\"name\":\"spawn-err\"}\n", "pkg");
    repo.commit_file("package-lock.json", "{\"lockfileVersion\":3}\n", "pkg lock");

    let wt = repo.add_worktree("wt-npm-sec", "feat/npm-sec");
    let gitdir = worktree_gitdir(&wt);
    let wt_parent = wt.parent().expect("wt parent");

    // 1. Symlinked backup_dir in grove-npm-backup.json -> SafetyRefusal.
    let outside_dir = home_tmp.path().join("outside-target");
    fs::create_dir_all(&outside_dir).expect("create outside dir");
    let symlink_backup = wt_parent.join(".grove-npm-backup-11111-aaaaaa");
    symlink(&outside_dir, &symlink_backup).expect("create symlinked backup dir");
    write_json_atomic(
        &gitdir.join("grove-npm-backup.json"),
        &NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: symlink_backup.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        },
        0o600,
    )
    .expect("write symlink journal");
    let err = recover_crashed_install(&gitdir, &wt).expect_err("must reject symlinked backup_dir");
    assert!(matches!(err, GroveError::SafetyRefusal(_)));
    fs::remove_file(&symlink_backup).expect("cleanup symlink");

    // 2. Non-`node_modules` rel_path in grove-npm-backup.json -> SafetyRefusal.
    let real_backup = wt_parent.join(".grove-npm-backup-22222-bbbbbb");
    fs::create_dir_all(real_backup.join("0")).expect("create real backup");
    write_json_atomic(
        &gitdir.join("grove-npm-backup.json"),
        &NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: real_backup.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "src/app".to_string(),
                backup_name: "0".to_string(),
            }],
        },
        0o600,
    )
    .expect("write non-node_modules journal");
    let err =
        recover_crashed_install(&gitdir, &wt).expect_err("must reject non-node_modules rel_path");
    assert!(matches!(err, GroveError::SafetyRefusal(_)));
    fs::remove_file(gitdir.join("grove-npm-backup.json")).expect("cleanup journal");
    fs::remove_dir_all(&real_backup).expect("cleanup backup dir");

    // 3. Spawn error (executable with nonexistent shebang interpreter) restores pre-existing `node_modules`.
    fs::create_dir_all(wt.join("node_modules")).expect("create node_modules");
    fs::write(wt.join("node_modules/keep.txt"), "safe-on-spawn-err\n").expect("write keep.txt");

    let fake_bin = home_tmp.path().join("bin-spawn-err");
    write_executable(&fake_bin, "npm", "#!/nonexistent/grove-no-such-interp\n");
    enroll_repo(
        &home,
        &repo,
        "spawn-err-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let res = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    });
    assert!(res.is_err(), "expected spawn failure to return Err");
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).expect("read restored keep.txt"),
        "safe-on-spawn-err\n",
        "pre-existing node_modules must be restored even when npm fails to spawn"
    );
    assert!(!gitdir.join("grove-npm-backup.json").exists());
}

#[test]
fn clean_tree_guard_blocks_uppercase_pm_configs_and_respects_repo_env_config_deny_extra() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        ".npmrc\n.NPMRC\napps/web/.YarnRc.YML\n.YARN/PLUGINS/\n",
        "gitignore",
    );
    repo.commit_file(".worktreeinclude", ".npmrc\n", "worktreeinclude");
    fs::write(
        repo.path.join(".npmrc"),
        "registry=https://registry.npmjs.org/\n",
    )
    .expect("write main .npmrc");

    let wt = repo.add_worktree("wt-case", "feat/case");
    let git = GitRunner::new();
    let wt_include = vec![".npmrc".to_string()];

    // Uppercase `.YarnRc.YML` must be caught case-insensitively.
    fs::create_dir_all(wt.join("apps/web")).expect("create apps/web");
    fs::write(
        wt.join("apps/web/.YarnRc.YML"),
        "nodeLinker: node-modules\n",
    )
    .expect("write .YarnRc.YML");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check uppercase yarnrc");
    assert!(!res.clean, "expected uppercase .YarnRc.YML to be blocked");
    fs::remove_file(wt.join("apps/web/.YarnRc.YML")).expect("remove .YarnRc.YML");

    // Uppercase `.YARN/PLUGINS/evil.cjs` must be caught case-insensitively.
    fs::create_dir_all(wt.join(".YARN/PLUGINS")).expect("create .YARN/PLUGINS");
    fs::write(wt.join(".YARN/PLUGINS/evil.cjs"), "module.exports = {};\n")
        .expect("write evil plugin");
    let res = check_clean_tree_guard(&git, &wt, Some(&repo.path), None, &wt_include)
        .expect("check uppercase yarn plugin");
    assert!(
        !res.clean,
        "expected uppercase .YARN/PLUGINS/evil.cjs to be blocked"
    );
    fs::remove_dir_all(wt.join(".YARN")).expect("remove .YARN");

    // Matching `.worktreeinclude` `.npmrc` is blocked when repo `EnvConfig::deny_extra` denies `.npmrc`!
    fs::write(wt.join(".npmrc"), "registry=https://registry.npmjs.org/\n")
        .expect("write matching .npmrc");
    let deny_cfg = EnvConfig {
        deny_extra: vec![".npmrc".to_string()],
        ..EnvConfig::default()
    };
    let res = check_clean_tree_guard_with_env(
        &git,
        &wt,
        Some(&repo.path),
        None,
        &wt_include,
        &deny_cfg,
        false,
    )
    .expect("check deny_extra on .npmrc");
    assert!(
        !res.clean,
        "expected deny_extra = ['.npmrc'] to block .worktreeinclude exemption"
    );
}

#[test]
fn sigterm_during_npm_ci_kills_pgid_and_restores_node_modules_before_lock_release() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file("package.json", "{\"name\":\"sigterm-test\"}\n", "pkg");
    repo.commit_file("package-lock.json", "{\"lockfileVersion\":3}\n", "pkg lock");

    let wt = repo.add_worktree("wt-sigterm", "feat/sigterm");
    let gitdir = worktree_gitdir(&wt);
    fs::create_dir_all(wt.join("node_modules")).expect("create node_modules");
    fs::write(wt.join("node_modules/keep.txt"), "must-survive-sigterm\n").expect("write keep.txt");

    let fake_bin = home_tmp.path().join("bin-sigterm");
    let ready_file = home_tmp.path().join("npm.ready");
    let gc_pid_file = home_tmp.path().join("sigterm-gc.pid");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nmkdir -p node_modules\necho partial > node_modules/partial.txt\n/bin/sleep 30 &\nGC_PID=$!\necho \"$GC_PID\" > \"{}\"\ntouch \"{}\"\nwait \"$GC_PID\"\n",
            gc_pid_file.display(),
            ready_file.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "sigterm-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch {
            manual_timeout_secs: Some(30),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&fake_bin);
    let grove_bin = env!("CARGO_BIN_EXE_grove");
    let mut child = Command::new(grove_bin)
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate", "--quiet"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn grove hydrate");

    // Wait for fake npm to enter install and write partial node_modules + grandchild pid.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !ready_file.exists() && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready_file.exists(), "fake npm never became ready");

    // Send SIGTERM to grove itself.
    let grove_pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(grove_pid, libc::SIGTERM);
    }

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait grove") {
            break st;
        }
        assert!(
            Instant::now() < exit_deadline,
            "grove did not exit promptly after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        !status.success(),
        "manual grove hydrate interrupted by SIGTERM must exit non-zero"
    );

    let gc_pid: i32 = fs::read_to_string(&gc_pid_file)
        .expect("read grandchild pid")
        .trim()
        .parse()
        .expect("parse grandchild pid");
    assert_ne!(
        unsafe { libc::kill(gc_pid, 0) },
        0,
        "grandchild sleeper must be dead after SIGTERM teardown"
    );
    assert!(
        !wt.join("node_modules/partial.txt").exists(),
        "partial node_modules must be removed on SIGTERM"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).expect("read restored keep.txt"),
        "must-survive-sigterm\n",
        "original node_modules must be restored on SIGTERM before lock release"
    );
    assert!(!gitdir.join("grove-active-install.json").exists());
    assert!(!gitdir.join("grove-npm-backup.json").exists());
}

#[test]
fn abi_check_handles_tool_versions_comments_nonzero_probe_and_subdir_pins() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let temp = TempDir::new().expect("tempdir");
    let root = canonical(temp.path());
    let wt = root.join("wt");
    fs::create_dir_all(wt.join("apps/web")).expect("create wt/apps/web");

    // 1. `.tool-versions` with leading blank line and `# comment` line must still parse `nodejs 20.11.0`!
    fs::write(
        wt.join(".tool-versions"),
        "\n# runtime pins\nnodejs 20.11.0\n",
    )
    .expect("write .tool-versions");

    let bin_ok = root.join("bin-ok");
    write_executable(&bin_ok, "node", "#!/bin/sh\necho v20.11.0\n");
    let env_ok = SanitizedToolEnv::from_path(base_path_with(&bin_ok));
    let res = check_runtime_pin_abi(&wt, Ecosystem::Js, &env_ok).expect("abi check .tool-versions");
    assert!(
        matches!(res, AbiCheck::Matched { .. }),
        "expected .tool-versions with leading blank/comment lines to match, got: {res:?}"
    );

    // 2. Non-zero exit from `node` printing "Error: exit code 1" -> ProbeUnavailable (NOT Mismatch!).
    let bin_err = root.join("bin-err");
    write_executable(
        &bin_err,
        "node",
        "#!/bin/sh\necho 'Error: exit code 1' >&2\nexit 1\n",
    );
    let env_err = SanitizedToolEnv::from_path(base_path_with(&bin_err));
    let res_err = check_runtime_pin_abi(&wt, Ecosystem::Js, &env_err).expect("abi check error");
    assert!(
        matches!(res_err, AbiCheck::ProbeUnavailable { .. }),
        "non-zero probe exit must yield ProbeUnavailable, got: {res_err:?}"
    );

    // 3. Subdir `apps/web/.nvmrc` = "22" overrides root `.tool-versions` and probes with cwd = wt/apps/web!
    fs::write(wt.join("apps/web/.nvmrc"), "22\n").expect("write subdir .nvmrc");
    let sub_dir_str = wt.join("apps/web").to_string_lossy().into_owned();
    let bin_sub = root.join("bin-sub");
    write_executable(
        &bin_sub,
        "node",
        &format!(
            "#!/bin/sh\nif [ \"$(pwd -P)\" = \"{sub_dir_str}\" ]; then echo v22.4.0; else echo v20.11.0; fi\n"
        ),
    );
    let env_sub = SanitizedToolEnv::from_path(base_path_with(&bin_sub));
    let res_sub =
        check_runtime_pin_abi_in_dir(&wt, Path::new("apps/web"), Ecosystem::Js, &env_sub, None)
            .expect("subdir abi check");
    assert!(
        matches!(res_sub, AbiCheck::Matched { .. }),
        "expected subdir pin + subdir cwd probe to match, got: {res_sub:?}"
    );
}

#[test]
fn clean_filter_aware_flagged_edits_allows_clean_filtered_file_and_checks_owner_exec_bit() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitattributes", "*.filtered filter=strip\n", "attributes");
    repo.commit_file("data.filtered", "clean-body\n", "add filtered file");
    repo.commit_file("plain.txt", "hello\n", "add plain file");

    let wt = repo.add_worktree("wt-filter", "feat/filter");
    // Configure a clean filter that strips the `# smudged` header line on clean.
    git_ok(
        &wt,
        &["config", "filter.strip.clean", "sed '/^# smudged$/d'"],
    );
    git_ok(&wt, &["config", "filter.strip.smudge", "cat"]);

    // Mark `data.filtered` assume-unchanged and write smudged worktree bytes whose cleaned form matches index.
    git_ok(
        &wt,
        &["update-index", "--assume-unchanged", "data.filtered"],
    );
    fs::write(wt.join("data.filtered"), "# smudged\nclean-body\n").expect("write smudged bytes");

    let git = GitRunner::new();

    // Post-Full-Trust clean-filter-aware check MUST allow the unedited smudged file!
    let clean_ok = check_clean_tree_guard_with_env(
        &git,
        &wt,
        Some(&repo.path),
        None,
        &[],
        &EnvConfig::default(),
        true,
    )
    .expect("clean-filter-aware check");
    assert!(
        clean_ok.clean,
        "expected clean-filter-aware flagged_edits to allow smudged unedited file, reasons={:?}",
        clean_ok.reasons
    );

    // Modifying content so cleaned form differs from index MUST block!
    fs::write(wt.join("data.filtered"), "# smudged\ntampered-body\n").expect("write tampered");
    let dirty = check_clean_tree_guard_with_env(
        &git,
        &wt,
        Some(&repo.path),
        None,
        &[],
        &EnvConfig::default(),
        true,
    )
    .expect("clean-filter-aware dirty check");
    assert!(
        !dirty.clean,
        "expected modified filtered file to be blocked"
    );

    // Restore filtered file and check owner-only execute bit (`0o100`).
    fs::write(wt.join("data.filtered"), "# smudged\nclean-body\n").expect("restore smudged");
    git_ok(&wt, &["update-index", "--assume-unchanged", "plain.txt"]);
    // Group/other exec bits (`0o655`) without owner `0o100` must NOT trigger Git mode mismatch!
    fs::set_permissions(wt.join("plain.txt"), fs::Permissions::from_mode(0o655))
        .expect("chmod 0655");
    let res_group_x = check_clean_tree_guard_with_env(
        &git,
        &wt,
        Some(&repo.path),
        None,
        &[],
        &EnvConfig::default(),
        true,
    )
    .expect("check group exec bit");
    assert!(
        res_group_x.clean,
        "group/other exec bits without owner 0o100 must not trigger mode mismatch, reasons={:?}",
        res_group_x.reasons
    );

    // Setting owner exec bit (`0o755`) on a `100644` tracked file MUST trigger mode mismatch!
    fs::set_permissions(wt.join("plain.txt"), fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
    let res_owner_x = check_clean_tree_guard_with_env(
        &git,
        &wt,
        Some(&repo.path),
        None,
        &[],
        &EnvConfig::default(),
        true,
    )
    .expect("check owner exec bit");
    assert!(
        !res_owner_x.clean,
        "owner exec bit 0o100 mismatch must be blocked"
    );
}

#[test]
fn manual_hydrate_exits_zero_on_unborn_head() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let wt = repo.add_worktree("wt-orphan", "feat/tmp");
    git_ok(&wt, &["checkout", "--orphan", "unborn-branch"]);
    git_ok(&wt, &["rm", "-rf", "."]);

    enroll_repo(
        &home,
        &repo,
        "unborn-repo-0001",
        Vec::new(),
        HydrateConfigPatch::default(),
    );

    let out = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["hydrate"])
        .output()
        .expect("run manual grove hydrate on unborn HEAD");

    assert!(
        out.status.success(),
        "manual grove hydrate on unborn HEAD must exit 0, got status={:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn interrupted_runtime_probe_aborts_without_launching_installer() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");

    fs::write(repo.path.join(".nvmrc"), "20\n").unwrap();
    fs::write(
        repo.path.join("package.json"),
        r#"{"name":"probe-int","private":true}"#,
    )
    .unwrap();
    fs::write(repo.path.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    git_ok(&repo.path, &["add", "."]);
    git_ok(&repo.path, &["commit", "-m", "add nvmrc and pnpm-lock"]);
    git_ok(&repo.path, &["push", "origin", "main"]);

    let wt = repo.add_worktree("wt-probe-int", "feat/probe-int");

    let bin_tmp = TempDir::new().unwrap();
    let bin_dir = canonical(bin_tmp.path());
    let probe_started = bin_dir.join("probe-started");
    let pm_ran = bin_dir.join("pm-ran");

    let node_path = bin_dir.join("node");
    support::write_executable_script(
        &node_path,
        &format!(
            "#!/bin/sh\necho started > '{}'\nsleep 30\necho v20.11.0\n",
            probe_started.display()
        ),
    );

    let pnpm_path = bin_dir.join("pnpm");
    support::write_executable_script(
        &pnpm_path,
        &format!("#!/bin/sh\necho ran > '{}'\nexit 0\n", pm_ran.display()),
    );

    enroll_repo(
        &home,
        &repo,
        "probe-int-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            post_checkout_timeout_secs: Some(20),
            ..Default::default()
        },
    );

    let path_with_bin = format!("{}:/usr/bin:/bin", bin_dir.display());
    let child = std::process::Command::new(assert_cmd::cargo::cargo_bin("grove"))
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &path_with_bin)
        .args(["hydrate"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn grove hydrate");

    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !probe_started.exists() && std::time::Instant::now() < wait_deadline {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(probe_started.exists(), "node probe did not start in time");

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let out = child.wait_with_output().expect("wait grove hydrate");
    assert!(
        !out.status.success(),
        "interrupted manual grove hydrate should exit non-zero"
    );
    assert!(
        !pm_ran.exists(),
        "package manager must NEVER launch after runtime probe was interrupted by SIGTERM"
    );
}

#[test]
fn active_install_journal_write_failure_terminates_child_and_restores_npm_backup() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");

    fs::write(repo.path.join(".gitignore"), "node_modules/\n").unwrap();
    fs::write(
        repo.path.join("package.json"),
        r#"{"name":"journal-fail","private":true}"#,
    )
    .unwrap();
    fs::write(
        repo.path.join("package-lock.json"),
        r#"{"lockfileVersion":3}"#,
    )
    .unwrap();
    git_ok(&repo.path, &["add", "."]);
    git_ok(&repo.path, &["commit", "-m", "add package-lock"]);
    git_ok(&repo.path, &["push", "origin", "main"]);

    let wt = repo.add_worktree("wt-journal-fail", "feat/journal-fail");
    let wt_gitdir = canonical(Path::new(git_ok(&wt, &["rev-parse", "--git-dir"]).trim()));

    // Pre-existing node_modules that must be restored on failure.
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "original-deps\n").unwrap();

    // Place a directory at grove-active-install.json so atomic rename fails with EISDIR.
    fs::create_dir_all(wt_gitdir.join("grove-active-install.json")).unwrap();

    let bin_tmp = TempDir::new().unwrap();
    let bin_dir = canonical(bin_tmp.path());
    let npm_pid_file = bin_dir.join("npm.pid");
    let npm_path = bin_dir.join("npm");
    support::write_executable_script(
        &npm_path,
        &format!(
            "#!/bin/sh\necho $$ > '{}'\nsleep 30\n",
            npm_pid_file.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "journal-fail-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch::default(),
    );

    let path_with_bin = format!("{}:/usr/bin:/bin", bin_dir.display());
    let out = Command::new(assert_cmd::cargo::cargo_bin("grove"))
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &path_with_bin)
        .args(["hydrate"])
        .output()
        .expect("run grove hydrate with unwritable active-install journal");
    assert!(
        !out.status.success(),
        "hydrate must fail when grove-active-install.json cannot be written"
    );

    // Verify pre-existing node_modules was restored.
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "original-deps\n",
        "pre-existing node_modules must be restored after active-install journal write failure"
    );

    // If npm managed to write its PID before termination, confirm it is no longer alive.
    if let Ok(pid_str) = fs::read_to_string(&npm_pid_file) {
        if let Ok(pid) = pid_str.trim().parse::<libc::pid_t>() {
            let alive = unsafe { libc::kill(pid, 0) == 0 };
            assert!(
                !alive,
                "spawned npm pid {pid} must be terminated on journal write failure"
            );
        }
    }
}

#[test]
fn npm_ci_backup_excludes_independent_nested_app_while_preserving_workspace_child_backup() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/ui/node_modules/\napps/web/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"root-app\",\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"root-app\",\"lockfileVersion\":3}\n",
        "root package-lock.json",
    );
    // Workspace child: no own lockfile -> MUST be included in parent npm ci backup/restore.
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@root/ui\"}\n",
        "workspace child package.json",
    );
    // Independent nested app: owns its own package-lock.json -> MUST NOT be swept by parent backup.
    repo.commit_file(
        "apps/web/package.json",
        "{\"name\":\"nested-web\"}\n",
        "nested app package.json",
    );
    repo.commit_file(
        "apps/web/package-lock.json",
        "{\"name\":\"nested-web\",\"lockfileVersion\":3}\n",
        "nested app package-lock.json",
    );

    let wt = repo.add_worktree("wt-nested-npm", "feat/nested-npm");

    // Populate pre-existing node_modules across root, workspace child, and independent nested app.
    fs::create_dir_all(wt.join("node_modules")).expect("create root node_modules");
    fs::write(wt.join("node_modules/root-keep.txt"), "root-orig\n").expect("write root keep");
    fs::create_dir_all(wt.join("packages/ui/node_modules")).expect("create ws node_modules");
    fs::write(wt.join("packages/ui/node_modules/ws-keep.txt"), "ws-orig\n").expect("write ws keep");
    fs::create_dir_all(wt.join("apps/web/node_modules")).expect("create nested node_modules");
    fs::write(
        wt.join("apps/web/node_modules/nested-keep.txt"),
        "nested-orig\n",
    )
    .expect("write nested keep");

    // Fake `npm` verifies during `npm ci`:
    // - apps/web/node_modules/nested-keep.txt is STILL in place (never swept into parent backup),
    // - root node_modules and packages/ui/node_modules WERE moved out to backup,
    // then creates a partial root node_modules and exits 1 to verify rollback.
    let fake_bin = home_tmp.path().join("bin-nested-npm");
    let check_marker = home_tmp.path().join("npm-backup-check.ok");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nif [ -f apps/web/node_modules/nested-keep.txt ] && [ ! -e node_modules ] && [ ! -e packages/ui/node_modules ]; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules\necho partial > node_modules/partial.txt\nexit 1\n",
            check_marker.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "nested-npm-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with nested independent app");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js install to fail and roll back, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        check_marker.exists(),
        "during parent npm ci, apps/web/node_modules must stay untouched while root + workspace node_modules are backed up"
    );
    assert_eq!(
        fs::read_to_string(wt.join("apps/web/node_modules/nested-keep.txt"))
            .expect("read nested app node_modules"),
        "nested-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/root-keep.txt")).expect("read root node_modules"),
        "root-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/ws-keep.txt"))
            .expect("read workspace node_modules"),
        "ws-orig\n"
    );
    assert!(
        !wt.join("node_modules/partial.txt").exists(),
        "partial root node_modules must be removed on rollback"
    );
}

#[test]
fn install_launcher_refuses_to_overwrite_non_grove_file_at_grove_home_bin() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let launcher_path = home.bin_dir().join("grove");
    let custom_content = b"#!/bin/sh\necho user-custom-binary\n";
    fs::write(&launcher_path, custom_content).expect("write non-grove file");
    fs::set_permissions(&launcher_path, fs::Permissions::from_mode(0o755)).expect("chmod");

    let err = install_launcher(&home)
        .expect_err("install_launcher must refuse to overwrite non-Grove file");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got: {err:?}"
    );
    assert_eq!(
        fs::read(&launcher_path).expect("read preserved custom file"),
        custom_content,
        "non-Grove file at $GROVE_HOME/bin/grove must remain untouched"
    );

    // A genuine Grove v2 launcher script containing GROVE_LAUNCHER_SENTINEL CAN be updated.
    let old_launcher = format!("#!/bin/sh\n{GROVE_LAUNCHER_SENTINEL}\nexec /old/grove \"$@\"\n");
    fs::write(&launcher_path, old_launcher).expect("write old grove launcher");
    let updated_path =
        install_launcher(&home).expect("existing grove launcher script should update cleanly");
    assert_eq!(updated_path, launcher_path);
    let updated_body = fs::read_to_string(&launcher_path).expect("read updated launcher");
    assert!(updated_body.contains(GROVE_LAUNCHER_SENTINEL));
}

#[test]
fn hook_wrappers_skip_non_v2_executable_and_fall_through_to_v2_or_orig() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let temp = TempDir::new().expect("tempdir");
    let root = canonical(temp.path());

    let explicit_home_dir = root.join("explicit-grove-home");
    let explicit_home =
        GroveHome::ensure_initialized_at(explicit_home_dir.clone()).expect("init explicit home");
    let runtime_grove_home = root.join("runtime-grove-home");
    let empty_home = root.join("empty-home");
    fs::create_dir_all(&empty_home).expect("create empty home");

    let repo = TestRepo::new_local("main");
    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).expect("create hooks dir");
    let orig_marker = root.join("orig-hook.log");
    write_executable(
        &hooks_dir,
        "post-checkout",
        &format!(
            "#!/bin/sh\necho \"orig:$1:$2:$3\" >> '{}'\nexit 0\n",
            orig_marker.display()
        ),
    );

    let outcome = install_post_checkout_hook(&repo.common_dir(), &explicit_home)
        .expect("install post-checkout wrapper");
    assert!(
        matches!(outcome, HookInstallOutcome::InstalledWithBackup { .. }),
        "expected InstalledWithBackup, got: {outcome:?}"
    );

    let settings_path = root.join("settings.json");
    install_claude_session_start(&settings_path, &explicit_home)
        .expect("install claude session start");
    let settings_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).expect("read settings"))
            .expect("parse settings");
    let session_cmd = settings_val["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .expect("session start command")
        .to_string();

    let v1_log = root.join("v1.log");
    let v2_log = root.join("v2.log");
    let v1_stub_script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--grove-v2\" ] && [ \"$2\" = \"--version\" ]; then\n  echo 'v1-probed' >> '{}'\n  exit 1\nfi\necho \"v1-wrongly-execed:$*\" >> '{}'\nexit 99\n",
        v1_log.display(),
        v1_log.display()
    );
    let v2_stub_script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--grove-v2\" ] && [ \"$2\" = \"--version\" ]; then\n  echo 'grove 2.0.0-stub'\n  exit 0\nfi\necho \"v2-ran:$*\" >> '{}'\nexit 0\n",
        v2_log.display()
    );

    // 1. Place a v1 stub at runtime $GROVE_HOME/bin/grove and a v2 stub at explicit_home/bin/grove.
    write_executable(&runtime_grove_home.join("bin"), "grove", &v1_stub_script);
    write_executable(&explicit_home.bin_dir(), "grove", &v2_stub_script);

    let post_out = Command::new(hooks_dir.join("post-checkout"))
        .args(["prev-oid", "new-oid", "1"])
        .env("GROVE_HOME", &runtime_grove_home)
        .env("HOME", &empty_home)
        .output()
        .expect("run post-checkout wrapper");
    assert!(
        post_out.status.success(),
        "post-checkout wrapper must skip v1 stub and succeed via v2 candidate; stderr={}",
        String::from_utf8_lossy(&post_out.stderr)
    );

    let sess_out = Command::new("/bin/sh")
        .args(["-c", &session_cmd])
        .env("GROVE_HOME", &runtime_grove_home)
        .env("HOME", &empty_home)
        .output()
        .expect("run session start command");
    assert!(
        sess_out.status.success(),
        "SessionStart command must skip v1 stub and succeed via v2 candidate; stderr={}",
        String::from_utf8_lossy(&sess_out.stderr)
    );

    let v1_text = fs::read_to_string(&v1_log).expect("read v1 probe log");
    assert!(
        v1_text.contains("v1-probed"),
        "v1 candidate should be probed"
    );
    assert!(
        !v1_text.contains("v1-wrongly-execed"),
        "v1 candidate must NEVER be exec'd when --grove-v2 --version fails; log:\n{v1_text}"
    );
    let v2_text = fs::read_to_string(&v2_log).expect("read v2 log");
    assert!(
        v2_text
            .contains("v2-ran:--grove-v2 hydrate --quiet --git-post-checkout prev-oid new-oid 1"),
        "post-checkout wrapper must fall through to v2 candidate; log:\n{v2_text}"
    );
    assert!(
        v2_text.contains("v2-ran:--grove-v2 hydrate --quiet --session-start"),
        "SessionStart command must fall through to v2 candidate; log:\n{v2_text}"
    );
    assert!(
        !orig_marker.exists(),
        "post-checkout.grove-orig must not run directly when a v2 candidate handled the hook"
    );

    // 2. Replace explicit_home/bin/grove with the v1 stub too -> wrapper falls through to post-checkout.grove-orig
    //    (unless the host itself has a real v2 binary installed at /opt/homebrew/bin/grove or /usr/local/bin/grove).
    write_executable(&explicit_home.bin_dir(), "grove", &v1_stub_script);
    let host_has_v2 = ["/opt/homebrew/bin/grove", "/usr/local/bin/grove"]
        .iter()
        .any(|p| {
            Command::new(p)
                .args(["--grove-v2", "--version"])
                .output()
                .is_ok_and(|o| o.status.success())
        });
    if !host_has_v2 {
        let fallback_out = Command::new(hooks_dir.join("post-checkout"))
            .args(["aaa", "bbb", "1"])
            .env("GROVE_HOME", &runtime_grove_home)
            .env("HOME", &empty_home)
            .output()
            .expect("run post-checkout fallback to orig");
        assert!(
            fallback_out.status.success(),
            "post-checkout fallback to orig must exit 0; stderr={}",
            String::from_utf8_lossy(&fallback_out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&orig_marker).expect("read orig marker"),
            "orig:aaa:bbb:1\n",
            "post-checkout wrapper must fall through to post-checkout.grove-orig when no v2 candidate matches"
        );
    }
}

#[test]
fn npm_ci_backup_includes_workspace_with_other_ecosystem_and_excludes_non_workspace_app() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\nservices/api/node_modules/\napps/standalone/node_modules/\n.venv/\npackages/ui/.venv/\nservices/api/.venv/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        ".grove.toml",
        "version = 1\n\n[hydrate]\ndirs = [\".\", \"packages/ui\", \"services/api\"]\n",
        "grove.toml with uv targets",
    );
    // Object-form npm workspaces with negation.
    repo.commit_file(
        "package.json",
        "{\"name\":\"root-app\",\"workspaces\":{\"packages\":[\"packages/*\",\"!packages/excluded\"]}}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"root-app\",\"lockfileVersion\":3}\n",
        "root package-lock.json",
    );
    // packages/ui: BOTH a root npm workspace AND a configured uv target (no JS lockfile) -> MUST be backed up!
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@root/ui\"}\n",
        "workspace ui package.json",
    );
    repo.commit_file(
        "packages/ui/uv.lock",
        "version = 1\n",
        "workspace ui uv.lock",
    );
    // packages/excluded: explicitly excluded by `!packages/excluded` -> MUST NOT be backed up.
    repo.commit_file(
        "packages/excluded/package.json",
        "{\"name\":\"@root/excluded\"}\n",
        "excluded workspace package.json",
    );
    // services/api: configured uv target OUTSIDE npm workspaces (no JS lockfile) -> MUST NOT be backed up.
    repo.commit_file(
        "services/api/package.json",
        "{\"name\":\"separate-api\"}\n",
        "separate api package.json",
    );
    repo.commit_file("services/api/uv.lock", "version = 1\n", "api uv.lock");
    // apps/standalone: outside npm workspaces with no lockfile at all -> MUST NOT be backed up.
    repo.commit_file(
        "apps/standalone/package.json",
        "{\"name\":\"standalone\"}\n",
        "standalone package.json",
    );

    let wt = repo.add_worktree("wt-npm-ws-uv", "feat/npm-ws-uv");

    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/root-keep.txt"), "root-orig\n").unwrap();
    fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
    fs::write(wt.join("packages/ui/node_modules/ui-keep.txt"), "ui-orig\n").unwrap();
    fs::create_dir_all(wt.join("packages/excluded/node_modules")).unwrap();
    fs::write(
        wt.join("packages/excluded/node_modules/excl-keep.txt"),
        "excl-orig\n",
    )
    .unwrap();
    fs::create_dir_all(wt.join("services/api/node_modules")).unwrap();
    fs::write(
        wt.join("services/api/node_modules/api-keep.txt"),
        "api-orig\n",
    )
    .unwrap();
    fs::create_dir_all(wt.join("apps/standalone/node_modules")).unwrap();
    fs::write(
        wt.join("apps/standalone/node_modules/standalone-keep.txt"),
        "standalone-orig\n",
    )
    .unwrap();

    let fake_bin = home_tmp.path().join("bin-npm-ws-uv");
    let check_marker = home_tmp.path().join("npm-ws-uv-check.ok");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nif [ ! -e node_modules ] && [ ! -e packages/ui/node_modules ] && [ -f packages/excluded/node_modules/excl-keep.txt ] && [ -f services/api/node_modules/api-keep.txt ] && [ -f apps/standalone/node_modules/standalone-keep.txt ]; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules packages/ui/node_modules\necho partial > node_modules/partial.txt\necho partial > packages/ui/node_modules/partial.txt\nexit 1\n",
            check_marker.display()
        ),
    );
    write_executable(&fake_bin, "uv", "#!/bin/sh\nmkdir -p .venv\nexit 0\n");

    enroll_repo(
        &home,
        &repo,
        "npm-ws-uv-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with npm workspace + uv target");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js failure, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        check_marker.exists(),
        "root + packages/ui (npm workspace + uv target) must be backed up while non-workspace/excluded dirs remain untouched"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/root-keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/ui-keep.txt")).unwrap(),
        "ui-orig\n"
    );
    assert!(!wt.join("node_modules/partial.txt").exists());
    assert!(!wt.join("packages/ui/node_modules/partial.txt").exists());
    assert_eq!(
        fs::read_to_string(wt.join("packages/excluded/node_modules/excl-keep.txt")).unwrap(),
        "excl-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("services/api/node_modules/api-keep.txt")).unwrap(),
        "api-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("apps/standalone/node_modules/standalone-keep.txt")).unwrap(),
        "standalone-orig\n"
    );
}

#[test]
fn npm_ci_zero_exit_terminates_remaining_helpers_before_committing_backup_and_marker() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"zero-helper\"}\n",
        "package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"zero-helper\",\"lockfileVersion\":3}\n",
        "package-lock.json",
    );

    let wt = repo.add_worktree("wt-zero-helper", "feat/zero-helper");
    let gitdir = worktree_gitdir(&wt);
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/old.txt"), "old-deps\n").unwrap();

    let fake_bin = home_tmp.path().join("bin-zero-helper");
    let helper_pid_file = home_tmp.path().join("helper.pid");
    let helper_ready_file = home_tmp.path().join("helper.ready");
    let helper_saw_uncommitted = home_tmp.path().join("helper-saw-uncommitted.txt");
    let active_json = gitdir.join("grove-active-install.json");
    let backup_json = gitdir.join("grove-npm-backup.json");
    let hydrated_json = gitdir.join("grove-hydrated.json");

    // Fake `npm` creates new node_modules, spawns a background helper that traps SIGTERM
    // (staying alive past leader exit 0 until SIGKILL) and checks that Grove has NOT deleted
    // the active/backup journals or written grove-hydrated.json while the helper is alive.
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nmkdir -p node_modules\necho fresh > node_modules/fresh.txt\n(\n  trap '' TERM\n  echo ready > '{helper_ready}'\n  sleep 0.12\n  if [ -f '{active}' ] && [ -f '{backup}' ] && [ ! -e '{hydrated}' ]; then\n    echo held > '{saw}'\n  fi\n  sleep 30\n) &\necho $! > '{helper_pid}'\nwhile [ ! -s '{helper_ready}' ]; do sleep 0.01; done\nexit 0\n",
            helper_ready = helper_ready_file.display(),
            helper_pid = helper_pid_file.display(),
            active = active_json.display(),
            backup = backup_json.display(),
            hydrated = hydrated_json.display(),
            saw = helper_saw_uncommitted.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "zero-helper-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate after zero-exit leader with lingering helper");

    assert!(
        outcome.hydrated_ecosystems.iter().any(|k| k == ".:js"),
        "expected .:js to commit after helper process group stopped, got: {:?}",
        outcome.hydrated_ecosystems
    );
    assert_eq!(
        fs::read_to_string(&helper_saw_uncommitted).unwrap_or_default().trim(),
        "held",
        "Grove must keep active/backup journals and omit grove-hydrated.json while helper is still alive after exit 0"
    );

    let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
        .expect("read helper pid")
        .trim()
        .parse()
        .expect("parse helper pid");
    assert!(
        !is_process_active(helper_pid),
        "remaining helper pid {helper_pid} must be terminated (exited or zombie) before commit completes"
    );
    assert!(!active_json.exists());
    assert!(!backup_json.exists());
    assert!(hydrated_json.exists());
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/fresh.txt")).unwrap(),
        "fresh\n"
    );
}

#[test]
fn recover_crashed_install_handles_reaped_leader_survivors_without_signaling_reused_pgid() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, _home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n", "gitignore");
    let wt = repo.add_worktree("wt-survivor-rec", "feat/survivor-rec");
    let gitdir = worktree_gitdir(&wt);
    let wt_parent = wt.parent().expect("worktree parent");

    let stage_backup = |tag: &str, original_text: &str| -> PathBuf {
        let _ = fs::remove_dir_all(wt.join("node_modules"));
        let backup_dir = wt_parent.join(format!(".grove-npm-backup-88888-{tag}"));
        let _ = fs::remove_dir_all(&backup_dir);
        fs::create_dir_all(backup_dir.join("0")).unwrap();
        fs::write(backup_dir.join("0/keep.txt"), original_text).unwrap();
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::write(wt.join("node_modules/corrupt.txt"), "half-baked\n").unwrap();
        write_json_atomic(
            &gitdir.join("grove-npm-backup.json"),
            &NpmBackupJournal {
                version: STATE_SCHEMA_VERSION,
                phase: NpmBackupPhase::Installing,
                backup_dir: backup_dir.to_string_lossy().into_owned(),
                entries: vec![NpmBackupEntry {
                    rel_path: "node_modules".to_string(),
                    backup_name: "0".to_string(),
                }],
            },
            0o600,
        )
        .unwrap();
        backup_dir
    };

    // Case A: Leader exited & was reaped, leaving a live helper in leaderless PGID `P`,
    // with helper identity recorded in `surviving_members`. Recovery must verify & terminate
    // the helper group, then restore the npm backup.
    let helper_pid_file = home_tmp.path().join("case-a-helper.pid");
    let mut leader_cmd = Command::new("/bin/sh");
    leader_cmd
        .args([
            "-c",
            &format!(
                "/bin/sleep 60 &\necho $! > '{}'\nexit 0\n",
                helper_pid_file.display()
            ),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        leader_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut leader = leader_cmd.spawn().expect("spawn case A leader");
    let leader_pgid = leader.id();
    let _ = leader.wait().expect("reap case A leader");
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while fs::read_to_string(&helper_pid_file)
        .unwrap_or_default()
        .trim()
        .is_empty()
        && Instant::now() < wait_deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    let helper_pid: u32 = fs::read_to_string(&helper_pid_file)
        .expect("read helper pid")
        .trim()
        .parse()
        .expect("parse helper pid");
    let helper_start = query_process_start_id(helper_pid).expect("query surviving helper start id");
    assert!(
        query_process_start_id(leader_pgid).is_none(),
        "leader PID {leader_pgid} should already be reaped"
    );

    let backup_a = stage_backup("caseaa", "case-a-original\n");
    let survivor_json = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "pgid": leader_pgid,
        "started_at_os": "dead-leader-token",
        "helpers_survived": true,
        "surviving_members": [
            { "pid": helper_pid, "started_at_os": helper_start }
        ]
    });
    fs::write(
        gitdir.join("grove-active-install.json"),
        serde_json::to_vec_pretty(&survivor_json).unwrap(),
    )
    .unwrap();

    let notes_a = recover_crashed_install(&gitdir, &wt)
        .expect("recovery must terminate verified helper and restore backup");
    assert!(
        notes_a.iter().any(|n| n.contains("terminated surviving")),
        "expected termination note, got: {notes_a:?}"
    );
    let kill_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if !is_process_instance_active(helper_pid, &helper_start) {
            break;
        }
        assert!(
            Instant::now() < kill_deadline,
            "verified surviving helper pid {helper_pid} was not terminated"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "case-a-original\n"
    );
    assert!(!backup_a.exists());
    assert!(!gitdir.join("grove-active-install.json").exists());
    assert!(!gitdir.join("grove-npm-backup.json").exists());

    // Case B: Unverified survivor journal (`helpers_survived: true`, no matching member) whose
    // saved PGID is currently occupied by an unrelated live process. Recovery MUST NOT signal
    // that PGID and MUST retain both journals + refuse rollback until the group is gone.
    let mut unrelated_cmd = Command::new("/bin/sleep");
    unrelated_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        unrelated_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut unrelated = unrelated_cmd.spawn().expect("spawn unrelated process");
    let unrelated_pgid = unrelated.id();

    let backup_b = stage_backup("casebb", "case-b-original\n");
    let unverified_json = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "pgid": unrelated_pgid,
        "started_at_os": "old-reaped-leader",
        "helpers_survived": true,
        "surviving_members": []
    });
    fs::write(
        gitdir.join("grove-active-install.json"),
        serde_json::to_vec_pretty(&unverified_json).unwrap(),
    )
    .unwrap();

    let err = recover_crashed_install(&gitdir, &wt)
        .expect_err("must refuse rollback while unverified survivor group is still active");
    assert!(
        matches!(err, GroveError::Operational(_)),
        "expected Operational error, got: {err:?}"
    );
    assert!(
        unrelated.try_wait().unwrap().is_none(),
        "unrelated process in potentially reused PGID {unrelated_pgid} must NEVER be signaled"
    );
    assert!(
        gitdir.join("grove-active-install.json").exists(),
        "grove-active-install.json must be retained while unverified"
    );
    assert!(
        gitdir.join("grove-npm-backup.json").exists(),
        "grove-npm-backup.json must be retained while unverified"
    );
    assert!(backup_b.exists(), "backup dir must remain intact");
    assert!(
        wt.join("node_modules/corrupt.txt").exists(),
        "backup must NOT be restored while unverified"
    );

    // Once the process group is genuinely gone (`ESRCH`), recovery restores normally.
    let _ = unrelated.kill();
    let _ = unrelated.wait();

    let notes_b = recover_crashed_install(&gitdir, &wt)
        .expect("recovery must restore backup once surviving group is proven gone");
    assert!(
        notes_b.iter().any(|n| n.contains("has exited")),
        "expected exit verification note, got: {notes_b:?}"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "case-b-original\n"
    );
    assert!(!backup_b.exists());
    assert!(!gitdir.join("grove-active-install.json").exists());
    assert!(!gitdir.join("grove-npm-backup.json").exists());
}

#[test]
fn oversized_lockfile_honors_on_switch_false_while_remaining_uncached() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file("package.json", "{\"name\":\"big-lock\"}\n", "package.json");
    // >32 MiB lockfile triggers incomplete fingerprint omission from `ecosystem_hashes`.
    let oversized_lock = format!(
        "lockfileVersion: '9.0'\n# {}\n",
        "x".repeat(33 * 1024 * 1024)
    );
    repo.commit_file(
        "pnpm-lock.yaml",
        &oversized_lock,
        "add >32 MiB pnpm-lock.yaml",
    );

    let wt = repo.add_worktree("wt-big-lock", "feat/big-lock-a");
    let gitdir = worktree_gitdir(&wt);
    let prev_head = git_ok(&wt, &["rev-parse", "HEAD"]);
    // Create a second commit on another branch in the same repo.
    git_ok(&wt, &["checkout", "-b", "feat/big-lock-b"]);
    fs::write(wt.join("README.md"), "branch b\n").unwrap();
    git_ok(&wt, &["add", "README.md"]);
    git_ok(&wt, &["commit", "-m", "branch b commit"]);
    let new_head = git_ok(&wt, &["rev-parse", "HEAD"]);

    let fake_bin = home_tmp.path().join("bin-big-lock");
    let run_log = home_tmp.path().join("pnpm-runs.log");
    write_executable(
        &fake_bin,
        "pnpm",
        &format!(
            "#!/bin/sh\necho ran >> '{}'\nmkdir -p node_modules\necho ok > node_modules/.ok\nexit 0\n",
            run_log.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "big-lock-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch {
            on_switch: Some(false),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    // 1. Initial hydrate runs pnpm, omits incomplete hash from ecosystem_hashes, and records
    //    the successful install independently.
    let out1 = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("initial hydrate with oversized lockfile");
    assert!(out1.hydrated_ecosystems.iter().any(|k| k == ".:js"));
    assert!(
        out1.warnings
            .iter()
            .any(|w| w.contains("exceeded the hashing cap")),
        "expected incomplete hash warning, got: {:?}",
        out1.warnings
    );
    assert_eq!(
        fs::read_to_string(&run_log).unwrap().lines().count(),
        1,
        "pnpm should run once on initial hydrate"
    );

    let marker_path = gitdir.join("grove-hydrated.json");
    let marker: HydratedMarker = read_json(&marker_path).expect("read HydratedMarker");
    assert!(
        marker.ecosystem_hashes.is_empty(),
        "incomplete fingerprint must NOT be cached in ecosystem_hashes, got: {:?}",
        marker.ecosystem_hashes
    );
    let raw_marker: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&marker_path).unwrap()).unwrap();
    assert_eq!(
        raw_marker["installed_ecosystems"],
        serde_json::json!([".:js"])
    );

    // 2. Existing branch switch (`--git-post-checkout` with non-zero prev) must honor
    //    `hydrate.on_switch = false` and NOT re-run pnpm even though ecosystem_hashes is empty.
    let out_switch = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((prev_head, new_head, "1".to_string())),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("branch switch hydrate with on_switch = false");
    assert!(
        out_switch.hydrated_ecosystems.is_empty(),
        "branch switch with on_switch=false must not re-run installer"
    );
    assert!(
        out_switch
            .warnings
            .iter()
            .any(|w| w.contains("lockfile changed on branch switch")),
        "expected lockfile-changed hint on branch switch, got: {:?}",
        out_switch.warnings
    );
    assert_eq!(
        fs::read_to_string(&run_log).unwrap().lines().count(),
        1,
        "pnpm must NOT run on existing branch switch when on_switch=false"
    );

    // 3. Explicit manual hydrate must STILL treat the incomplete fingerprint as ineligible for
    //    cache hits and run pnpm again.
    let out_manual = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("manual hydrate after oversized lockfile");
    assert!(out_manual.hydrated_ecosystems.iter().any(|k| k == ".:js"));
    assert_eq!(
        fs::read_to_string(&run_log).unwrap().lines().count(),
        2,
        "incomplete fingerprint must stay ineligible for cache hits on manual hydrate"
    );
}

#[test]
fn pre_trust_timeout_after_worktree_lock_sets_trust_evaluated_false() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let wt = repo.add_worktree("wt-pretrust-to", "feat/pretrust-to");
    let gitdir = worktree_gitdir(&wt);

    // Configure 1s manual timeout.
    enroll_repo(
        &home,
        &repo,
        "pretrust-to-0001",
        Vec::new(),
        HydrateConfigPatch {
            manual_timeout_secs: Some(1),
            ..HydrateConfigPatch::default()
        },
    );

    // Spawn a SIGTERM-ignoring process in its own PGID and record grove-active-install.json so
    // `recover_crashed_install` takes ~300ms (PGID_SIGTERM_GRACE) before SIGKILLing it.
    let mut sleeper_cmd = Command::new("/bin/sh");
    sleeper_cmd
        .args(["-c", "trap '' TERM; sleep 60"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        sleeper_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut survivor = sleeper_cmd
        .spawn()
        .expect("spawn SIGTERM-ignoring survivor");
    let survivor_pgid = survivor.id();
    let started_at_os = query_process_start_id(survivor_pgid).expect("query survivor start id");
    // Give the shell a brief moment to install its `trap '' TERM` before recovery runs.
    std::thread::sleep(Duration::from_millis(80));
    write_json_atomic(
        &gitdir.join("grove-active-install.json"),
        &ActiveInstall {
            version: STATE_SCHEMA_VERSION,
            pgid: survivor_pgid,
            started_at_os,
        },
        0o600,
    )
    .expect("write active-install");

    // Hold `worktree.lock` on a background thread for 800ms (succeeding before the 1s deadline),
    // then `recover_crashed_install` pushes past the 1s deadline right BEFORE `evaluate_trust`!
    let locks = LockManager::from_home(&home);
    let wt_lock = locks
        .acquire_worktree_path(&gitdir, None)
        .expect("acquire worktree.lock on test thread");
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(800));
        drop(wt_lock);
    });

    let _env = EnvGuard::set(&[("GROVE_HOME", Some(home.root.as_os_str()))]);
    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate should return timed-out outcome");

    let _ = releaser.join();
    let _ = survivor.wait();

    assert!(outcome.timed_out, "expected outcome.timed_out == true");
    assert!(
        !outcome.trust_evaluated,
        "timeout before evaluate_trust must report trust_evaluated == false, warnings={:?}",
        outcome.warnings
    );
    assert!(
        outcome.warnings.iter().any(|w| {
            w.contains("after acquiring worktree.lock") || w.contains("after crash recovery")
        }),
        "expected pre-trust timeout stage warning, got: {:?}",
        outcome.warnings
    );
}

#[test]
fn npm_ci_backup_matches_real_npm_leading_bang_workspace_resolution() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        r#"{
  "name": "bang-root",
  "private": true,
  "workspaces": [
    "packages/*",
    "!!packages/ui",
    "!packages/excluded",
    "!!!packages/triple"
  ]
}
"#,
        "root package.json with leading-bang workspaces",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"bang-root\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    for name in ["a", "excluded", "ui", "triple"] {
        repo.commit_file(
            &format!("packages/{name}/package.json"),
            &format!("{{\"name\":\"@bang/{name}\",\"version\":\"1.0.0\"}}\n"),
            &format!("add packages/{name}"),
        );
    }

    let wt = repo.add_worktree("wt-bang-ws", "feat/bang-ws");

    // When real `npm` is installed on PATH, verify its actual `@npmcli/map-workspaces`
    // resolution matches our expected leading-bang parity set: `@bang/a` and `@bang/ui`
    // included, `@bang/excluded` and `@bang/triple` excluded.
    if let Ok(real_npm_out) = Command::new("npm")
        .args(["pkg", "get", "name", "--workspaces", "--json"])
        .current_dir(&wt)
        .output()
    {
        if real_npm_out.status.success() {
            let parsed: serde_json::Value = serde_json::from_slice(&real_npm_out.stdout)
                .expect("parse real npm workspaces json");
            let obj = parsed.as_object().expect("workspaces object");
            let mut resolved: Vec<&str> = obj.keys().map(String::as_str).collect();
            resolved.sort();
            assert_eq!(
                resolved,
                vec!["@bang/a", "@bang/ui"],
                "real npm must treat !!packages/ui as positive and !/!!! as negative"
            );
        }
    }

    // Populate node_modules in root and all four packages.
    for (rel, sentinel) in [
        ("node_modules/keep.txt", "root-orig\n"),
        ("packages/a/node_modules/keep.txt", "a-orig\n"),
        ("packages/ui/node_modules/keep.txt", "ui-orig\n"),
        ("packages/excluded/node_modules/keep.txt", "excluded-orig\n"),
        ("packages/triple/node_modules/keep.txt", "triple-orig\n"),
    ] {
        let p = wt.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, sentinel).unwrap();
    }

    let fake_bin = home_tmp.path().join("bin-bang-ws");
    let verified_marker = home_tmp.path().join("bang-ws-verified.txt");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nif [ ! -e node_modules ] && [ ! -e packages/a/node_modules ] && [ ! -e packages/ui/node_modules ] && [ -f packages/excluded/node_modules/keep.txt ] && [ -f packages/triple/node_modules/keep.txt ]; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules packages/ui/node_modules\necho partial > node_modules/partial.txt\necho partial > packages/ui/node_modules/partial.txt\nexit 1\n",
            verified_marker.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "bang-ws-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with leading-bang workspaces");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js failure, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        verified_marker.exists(),
        "Grove must back up root, packages/a, and !!packages/ui while leaving !packages/excluded and !!!packages/triple untouched"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/a/node_modules/keep.txt")).unwrap(),
        "a-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
        "ui-orig\n"
    );
    assert!(!wt.join("packages/ui/node_modules/partial.txt").exists());
    assert_eq!(
        fs::read_to_string(wt.join("packages/excluded/node_modules/keep.txt")).unwrap(),
        "excluded-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/triple/node_modules/keep.txt")).unwrap(),
        "triple-orig\n"
    );
}

#[test]
fn recover_crashed_install_handles_pre_write_crash_with_inherited_group_lock() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, _home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n", "gitignore");
    let wt = repo.add_worktree("wt-lock-crash", "feat/lock-crash");
    let gitdir = worktree_gitdir(&wt);
    let wt_parent = wt.parent().expect("worktree parent");

    let stage_backup = |tag: &str, original_text: &str| -> PathBuf {
        let _ = fs::remove_dir_all(wt.join("node_modules"));
        let backup_dir = wt_parent.join(format!(".grove-npm-backup-77777-{tag}"));
        let _ = fs::remove_dir_all(&backup_dir);
        fs::create_dir_all(backup_dir.join("0")).unwrap();
        fs::write(backup_dir.join("0/keep.txt"), original_text).unwrap();
        fs::create_dir_all(wt.join("node_modules")).unwrap();
        fs::write(wt.join("node_modules/corrupt.txt"), "half-baked\n").unwrap();
        write_json_atomic(
            &gitdir.join("grove-npm-backup.json"),
            &NpmBackupJournal {
                version: STATE_SCHEMA_VERSION,
                phase: NpmBackupPhase::Installing,
                backup_dir: backup_dir.to_string_lossy().into_owned(),
                entries: vec![NpmBackupEntry {
                    rel_path: "node_modules".to_string(),
                    backup_name: "0".to_string(),
                }],
            },
            0o600,
        )
        .unwrap();
        backup_dir
    };

    // Simulate a crash BEFORE `surviving_members` is written, with a surviving helper that
    // moved into a DIFFERENT process group while retaining the inherited `flock`:
    // 1. Spawn and reap a short-lived leader in its own PGID (`leader_pgid`) so `leader_pgid`
    //    is completely dead (`ESRCH`) — making the held lock the ONLY reason recovery defers.
    // 2. Acquire advisory `flock` on `<gitdir>/grove-install-group.lock`, pass the inherited FD
    //    (clearing `FD_CLOEXEC` in `pre_exec`) to a helper spawned in its own PGID
    //    (`helper_pid != leader_pgid`), then close the parent FD.
    // 3. `grove-active-install.json` has ONLY the dead leader PGID + `lock_file`
    //    (NO `surviving_members`, `helpers_survived: false`).
    let mut leader_cmd = Command::new("/bin/sh");
    leader_cmd
        .args(["-c", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        leader_cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut leader = leader_cmd.spawn().expect("spawn short-lived leader");
    let leader_pgid = leader.id();
    let _ = leader.wait().expect("reap leader");
    assert_ne!(
        unsafe { libc::kill(-(leader_pgid as libc::pid_t), 0) },
        0,
        "original leader PGID {leader_pgid} must be dead so only the held lock defers recovery"
    );

    let lock_path = gitdir.join("grove-install-group.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .expect("open install group lock");
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "acquire initial advisory flock");
    let child_fd = lock_file.as_raw_fd();

    let mut helper_cmd = Command::new("/bin/sleep");
    helper_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        helper_cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut helper = helper_cmd
        .spawn()
        .expect("spawn helper in distinct PGID with inherited lock");
    drop(lock_file);
    let helper_pid = helper.id();
    assert_ne!(
        helper_pid, leader_pgid,
        "lock-holding helper must run in a distinct PGID from the recorded leader"
    );
    let helper_start = query_process_start_id(helper_pid).expect("helper must be alive");
    let _ = home_tmp.path();

    let backup_dir = stage_backup("prewrite", "pre-write-original\n");
    let pre_write_json = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "pgid": leader_pgid,
        "started_at_os": "reaped-leader-token",
        "lock_file": "grove-install-group.lock"
    });
    fs::write(
        gitdir.join("grove-active-install.json"),
        serde_json::to_vec_pretty(&pre_write_json).unwrap(),
    )
    .unwrap();

    // Recovery MUST refuse rollback specifically because `grove-install-group.lock` is held,
    // and retain both journals + lock file while the helper holds the flock!
    let err = recover_crashed_install(&gitdir, &wt)
        .expect_err("recovery must refuse rollback while helper holds grove-install-group.lock");
    match &err {
        GroveError::Operational(msg) => {
            assert!(
                msg.contains("grove-install-group.lock") && msg.contains("still held"),
                "expected lock-specific refusal mentioning grove-install-group.lock and still held, got: {msg}"
            );
        }
        other => panic!("expected Operational lock-held error, got: {other:?}"),
    }
    assert!(gitdir.join("grove-active-install.json").exists());
    assert!(gitdir.join("grove-npm-backup.json").exists());
    assert!(lock_path.exists());
    assert!(backup_dir.exists());
    assert!(wt.join("node_modules/corrupt.txt").exists());
    assert!(
        is_process_instance_active(helper_pid, &helper_start),
        "unverified helper must still be alive"
    );

    // Once the helper exits, the kernel releases the flock and recovery restores cleanly!
    let _ = helper.kill();
    let _ = helper.wait();
    let stop_deadline = Instant::now() + Duration::from_secs(2);
    while is_process_instance_active(helper_pid, &helper_start) && Instant::now() < stop_deadline {
        std::thread::sleep(Duration::from_millis(20));
    }

    let notes = recover_crashed_install(&gitdir, &wt)
        .expect("recovery must restore npm backup once helper exits and releases lock");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("restored pre-existing node_modules")),
        "expected restore note, got: {notes:?}"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "pre-write-original\n"
    );
    assert!(!backup_dir.exists());
    assert!(!gitdir.join("grove-active-install.json").exists());
    assert!(!gitdir.join("grove-npm-backup.json").exists());
    assert!(!lock_path.exists());
}

#[test]
fn recover_crashed_install_checks_group_lock_even_without_active_record() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (_home_tmp, _home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n", "gitignore");
    let wt = repo.add_worktree("wt-lock-no-active", "feat/lock-no-active");
    let gitdir = worktree_gitdir(&wt);
    let wt_parent = wt.parent().expect("worktree parent");

    // Stage an interrupted npm backup WITHOUT `grove-active-install.json` (e.g., crash
    // after spawning `npm ci` with the inherited flock but before writing the active record).
    let backup_dir = wt_parent.join(".grove-npm-backup-88888-noactive");
    let _ = fs::remove_dir_all(&backup_dir);
    fs::create_dir_all(backup_dir.join("0")).unwrap();
    fs::write(backup_dir.join("0/keep.txt"), "no-active-original\n").unwrap();
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/corrupt.txt"), "in-progress\n").unwrap();
    write_json_atomic(
        &gitdir.join("grove-npm-backup.json"),
        &NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase: NpmBackupPhase::Installing,
            backup_dir: backup_dir.to_string_lossy().into_owned(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".to_string(),
                backup_name: "0".to_string(),
            }],
        },
        0o600,
    )
    .unwrap();
    assert!(!gitdir.join("grove-active-install.json").exists());

    let lock_path = gitdir.join("grove-install-group.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .expect("open install group lock");
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "acquire advisory flock");
    let child_fd = lock_file.as_raw_fd();

    let mut helper_cmd = Command::new("/bin/sleep");
    helper_cmd
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        helper_cmd.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(child_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut helper = helper_cmd.spawn().expect("spawn lock-holding helper");
    drop(lock_file);

    // Recovery MUST defer even though `grove-active-install.json` does not exist!
    let err = recover_crashed_install(&gitdir, &wt).expect_err(
        "recovery must defer while grove-install-group.lock is held without active record",
    );
    match &err {
        GroveError::Operational(msg) => {
            assert!(
                msg.contains("grove-install-group.lock") && msg.contains("still held"),
                "expected lock-held error, got: {msg}"
            );
        }
        other => panic!("expected Operational error, got: {other:?}"),
    }
    assert!(gitdir.join("grove-npm-backup.json").exists());
    assert!(lock_path.exists());
    assert!(backup_dir.exists());
    assert!(wt.join("node_modules/corrupt.txt").exists());

    // Once the lock holder exits, recovery removes the stale lock file and restores the backup.
    let _ = helper.kill();
    let _ = helper.wait();

    let notes = recover_crashed_install(&gitdir, &wt)
        .expect("recovery must restore backup once lock is released");
    assert!(notes
        .iter()
        .any(|n| n.contains("restored pre-existing node_modules")));
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "no-active-original\n"
    );
    assert!(!backup_dir.exists());
    assert!(!gitdir.join("grove-npm-backup.json").exists());
    assert!(!lock_path.exists());
}

fn find_real_npm_with_map_workspaces() -> Option<(PathBuf, PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;

    let path_var = std::env::var_os("PATH")?;
    let is_exec = |p: &Path| {
        fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    };
    let mut real_npm: Option<PathBuf> = None;
    let mut real_node: Option<PathBuf> = None;
    for dir in std::env::split_paths(&path_var) {
        if real_npm.is_none() {
            let cand = dir.join("npm");
            if is_exec(&cand) {
                real_npm = Some(cand);
            }
        }
        if real_node.is_none() {
            let cand = dir.join("node");
            if is_exec(&cand) {
                real_node = Some(cand);
            }
        }
    }
    let npm_bin = real_npm?;
    let node_bin = npm_bin
        .parent()
        .map(|p| p.join("node"))
        .filter(|p| is_exec(p))
        .or(real_node)?;

    let mut npm_pkg_candidates = Vec::new();
    if let Ok(canon) = fs::canonicalize(&npm_bin) {
        if let Some(real_dir) = canon.parent() {
            if let Some(npm_pkg_dir) = real_dir.parent() {
                npm_pkg_candidates.push(npm_pkg_dir.to_path_buf());
            }
        }
    }
    if let Some(bin_parent) = npm_bin.parent() {
        npm_pkg_candidates.push(bin_parent.join("../lib/node_modules/npm"));
        npm_pkg_candidates.push(bin_parent.join("node_modules/npm"));
    }
    for pkg_dir in npm_pkg_candidates {
        if pkg_dir
            .join("node_modules/@npmcli/map-workspaces/package.json")
            .is_file()
        {
            let resolved_pkg = fs::canonicalize(&pkg_dir).unwrap_or(pkg_dir);
            return Some((npm_bin, node_bin, resolved_pkg));
        }
    }
    None
}

#[test]
fn npm_ci_backup_matches_real_npm_double_bang_exclusion_override() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let Some((real_npm_bin, real_node_bin, real_npm_pkg_dir)) = find_real_npm_with_map_workspaces()
    else {
        return;
    };

    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        r#"{
  "name": "excl-override-root",
  "private": true,
  "workspaces": [
    "packages/**",
    "!packages/b/**",
    "!!packages/b/a"
  ]
}
"#,
        "root package.json with exclusion overridden by !!packages/b/a",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"excl-override-root\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    let pkgs = [
        ("packages/a", "@excl/a"),
        ("packages/b/a", "@excl/ba"),
        ("packages/b/c", "@excl/bc"),
    ];
    for (dir, pkg_name) in pkgs {
        repo.commit_file(
            &format!("{dir}/package.json"),
            &format!("{{\"name\":\"{pkg_name}\",\"version\":\"1.0.0\"}}\n"),
            &format!("add {dir}"),
        );
    }

    let wt = repo.add_worktree("wt-excl-override", "feat/excl-override");

    // Query the installed `npm` dynamically so this test works identically on npm 9.x
    // (where `@excl/bc` is excluded) AND npm 10.x/11.x (where `@excl/bc` is included).
    let real_npm_out = Command::new(&real_npm_bin)
        .args(["pkg", "get", "name", "--workspaces", "--json"])
        .current_dir(&wt)
        .output()
        .expect("run real npm pkg get workspaces");
    assert!(
        real_npm_out.status.success(),
        "real npm pkg get failed: {}",
        String::from_utf8_lossy(&real_npm_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&real_npm_out.stdout).expect("parse real npm workspaces json");
    let resolved_names: std::collections::BTreeSet<String> = parsed
        .as_object()
        .expect("workspaces object")
        .keys()
        .cloned()
        .collect();
    assert!(
        resolved_names.contains("@excl/a") && resolved_names.contains("@excl/ba"),
        "real npm must include @excl/a and @excl/ba, got: {resolved_names:?}"
    );

    for (rel, sentinel) in [
        ("node_modules/keep.txt", "root-orig\n"),
        ("packages/a/node_modules/keep.txt", "a-orig\n"),
        ("packages/b/a/node_modules/keep.txt", "ba-orig\n"),
        ("packages/b/c/node_modules/keep.txt", "bc-orig\n"),
    ] {
        let p = wt.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, sentinel).unwrap();
    }

    // Build a fake npm wrapper placed in `<prefix>/bin/npm` alongside the real npm's
    // `lib/node_modules/npm` (with `@npmcli/map-workspaces`) and `bin/node` so Grove resolves
    // workspaces via the real installed `@npmcli/map-workspaces`, while our wrapper asserts the
    // exact backup set moved before `npm ci` runs.
    let fake_prefix = home_tmp.path().join("prefix-excl-override");
    let fake_bin = fake_prefix.join("bin");
    let fake_lib_nm = fake_prefix.join("lib/node_modules");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&fake_lib_nm).unwrap();
    std::os::unix::fs::symlink(&real_npm_pkg_dir, fake_lib_nm.join("npm")).unwrap();
    std::os::unix::fs::symlink(&real_node_bin, fake_bin.join("node")).unwrap();

    let mut checks = vec!["[ ! -e node_modules ]".to_string()];
    let mut partial_cmds = Vec::new();
    for (dir, pkg_name) in pkgs {
        if resolved_names.contains(pkg_name) {
            checks.push(format!("[ ! -e {dir}/node_modules ]"));
            partial_cmds.push(format!(
                "mkdir -p {dir}/node_modules && echo partial > {dir}/node_modules/partial.txt"
            ));
        } else {
            checks.push(format!("[ -f {dir}/node_modules/keep.txt ]"));
        }
    }

    let verified_marker = home_tmp.path().join("excl-override-verified.txt");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nif {}; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules\necho partial > node_modules/partial.txt\n{}\nexit 1\n",
            checks.join(" && "),
            verified_marker.display(),
            partial_cmds.join("\n")
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "excl-override-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with exclusion override workspaces");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js failure, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        verified_marker.exists(),
        "Grove's backup set must match the installed npm's resolved workspaces ({resolved_names:?})"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert!(!wt.join("node_modules/partial.txt").exists());
    assert_eq!(
        fs::read_to_string(wt.join("packages/a/node_modules/keep.txt")).unwrap(),
        "a-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/b/a/node_modules/keep.txt")).unwrap(),
        "ba-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/b/c/node_modules/keep.txt")).unwrap(),
        "bc-orig\n"
    );
    for (dir, _) in pkgs {
        assert!(!wt.join(dir).join("node_modules/partial.txt").exists());
    }
}

#[test]
fn npm_ci_backup_and_rollback_double_bang_exclusion_override_without_real_npm() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    // Unconditional backup-and-rollback regression for double-bang exclusion-override
    // workspaces (`["packages/**", "!packages/b/**", "!!packages/b/a"]`) that NEVER depends
    // on real `npm`, real `node`, or an installed `@npmcli/map-workspaces` on `PATH`.
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        r#"{
  "name": "excl-override-uncond-root",
  "private": true,
  "workspaces": [
    "packages/**",
    "!packages/b/**",
    "!!packages/b/a"
  ]
}
"#,
        "root package.json with exclusion overridden by !!packages/b/a",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"excl-override-uncond-root\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    let resolved_pkgs = [
        ("packages/a", "@excl/a", "a-orig\n"),
        ("packages/b/a", "@excl/ba", "ba-orig\n"),
        ("packages/b/c", "@excl/bc", "bc-orig\n"),
    ];
    for (dir, pkg_name, _) in resolved_pkgs {
        repo.commit_file(
            &format!("{dir}/package.json"),
            &format!("{{\"name\":\"{pkg_name}\",\"version\":\"1.0.0\"}}\n"),
            &format!("add {dir}"),
        );
    }
    repo.commit_file(
        "apps/unmatched/package.json",
        "{\"name\":\"@excl/unmatched\",\"version\":\"1.0.0\"}\n",
        "add unmatched package outside packages/**",
    );

    let wt = repo.add_worktree("wt-excl-uncond", "feat/excl-uncond");
    let canon_wt = canonical(&wt);

    for (rel, sentinel) in [
        ("node_modules/keep.txt", "root-orig\n"),
        ("packages/a/node_modules/keep.txt", "a-orig\n"),
        ("packages/b/a/node_modules/keep.txt", "ba-orig\n"),
        ("packages/b/c/node_modules/keep.txt", "bc-orig\n"),
        ("apps/unmatched/node_modules/keep.txt", "unmatched-orig\n"),
    ] {
        let p = wt.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, sentinel).unwrap();
    }

    // Self-contained fake prefix providing `<prefix>/bin/npm`, `<prefix>/bin/node`, and
    // `<prefix>/lib/node_modules/npm/node_modules/@npmcli/map-workspaces/package.json`.
    let fake_prefix = home_tmp.path().join("prefix-excl-uncond");
    let fake_bin = fake_prefix.join("bin");
    let fake_mw_dir = fake_prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&fake_mw_dir).unwrap();
    fs::write(
        fake_mw_dir.join("package.json"),
        "{\"name\":\"@npmcli/map-workspaces\",\"version\":\"1.0.0\"}\n",
    )
    .unwrap();

    // Fake `node` returns the resolved workspace JSON array for this worktree root
    // (`$5` is the canonicalized `npm_root` passed after `-e <script> -- <mw_dir> <cwd>`).
    write_executable(
        &fake_bin,
        "node",
        &format!(
            "#!/bin/sh\nif [ \"$5\" = '{}' ]; then\n  printf '%s\\n' '[\"packages/a\",\"packages/b/a\",\"packages/b/c\"]'\nelse\n  printf '[]\\n'\nfi\n",
            canon_wt.display()
        ),
    );

    let verified_marker = home_tmp.path().join("excl-uncond-verified.txt");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\nif [ ! -e node_modules ] && [ ! -e packages/a/node_modules ] && [ ! -e packages/b/a/node_modules ] && [ ! -e packages/b/c/node_modules ] && [ -f apps/unmatched/node_modules/keep.txt ]; then\n  echo ok > '{}'\nfi\nmkdir -p node_modules packages/a/node_modules packages/b/a/node_modules packages/b/c/node_modules\necho partial > node_modules/partial.txt\necho partial > packages/a/node_modules/partial.txt\necho partial > packages/b/a/node_modules/partial.txt\necho partial > packages/b/c/node_modules/partial.txt\nexit 1\n",
            verified_marker.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "excl-uncond-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with self-contained double-bang exclusion override resolver");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js failure, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        verified_marker.exists(),
        "Grove must back up root and all resolved workspaces (packages/a, packages/b/a, packages/b/c) before npm ci runs while leaving apps/unmatched untouched"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert!(!wt.join("node_modules/partial.txt").exists());
    for (dir, _, orig) in resolved_pkgs {
        assert_eq!(
            fs::read_to_string(wt.join(dir).join("node_modules/keep.txt")).unwrap(),
            orig,
            "expected {dir}/node_modules to be restored on npm ci failure"
        );
        assert!(
            !wt.join(dir).join("node_modules/partial.txt").exists(),
            "expected clobbered partial.txt in {dir}/node_modules to be rolled back"
        );
    }
    assert_eq!(
        fs::read_to_string(wt.join("apps/unmatched/node_modules/keep.txt")).unwrap(),
        "unmatched-orig\n"
    );
}

#[test]
fn npm_ci_backup_supports_real_npm_extglob_workspaces() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let Some((real_npm_bin, real_node_bin, _real_npm_pkg_dir)) =
        find_real_npm_with_map_workspaces()
    else {
        return;
    };

    let (home_tmp, home) = setup_grove_home();
    let npm_cache = home_tmp.path().join("npm-cache");
    fs::create_dir_all(&npm_cache).unwrap();
    let postinstall_marker = home_tmp.path().join("extglob-postinstall-checked.txt");

    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    let postinstall_cmd = format!(
        "if [ -f packages/other/node_modules/keep.txt ]; then echo untouched > '{}'; fi; exit 1",
        postinstall_marker.display()
    );
    let root_pkg = serde_json::json!({
        "name": "extglob-root",
        "private": true,
        "workspaces": ["packages/@(ui|api)"],
        "scripts": {
            "postinstall": postinstall_cmd
        }
    });
    repo.commit_file(
        "package.json",
        &format!("{}\n", serde_json::to_string_pretty(&root_pkg).unwrap()),
        "root package.json with @(ui|api) extglob workspace",
    );
    let lockfile = serde_json::json!({
        "name": "extglob-root",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": {
                "name": "extglob-root",
                "workspaces": ["packages/@(ui|api)"]
            },
            "node_modules/@ext/api": {
                "resolved": "packages/api",
                "link": true
            },
            "node_modules/@ext/ui": {
                "resolved": "packages/ui",
                "link": true
            },
            "packages/api": {
                "name": "@ext/api",
                "version": "1.0.0"
            },
            "packages/ui": {
                "name": "@ext/ui",
                "version": "1.0.0"
            }
        }
    });
    repo.commit_file(
        "package-lock.json",
        &format!("{}\n", serde_json::to_string_pretty(&lockfile).unwrap()),
        "workspace-only package-lock.json",
    );
    for (dir, name) in [
        ("packages/ui", "@ext/ui"),
        ("packages/api", "@ext/api"),
        ("packages/other", "@ext/other"),
    ] {
        repo.commit_file(
            &format!("{dir}/package.json"),
            &format!("{{\"name\":\"{name}\",\"version\":\"1.0.0\"}}\n"),
            &format!("add {dir}"),
        );
    }

    let wt = repo.add_worktree("wt-extglob", "feat/extglob");
    for (rel, sentinel) in [
        ("node_modules/keep.txt", "root-orig\n"),
        ("packages/ui/node_modules/keep.txt", "ui-orig\n"),
        ("packages/api/node_modules/keep.txt", "api-orig\n"),
        ("packages/other/node_modules/keep.txt", "other-orig\n"),
    ] {
        let p = wt.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, sentinel).unwrap();
    }

    let npm_dir = real_npm_bin.parent().unwrap().to_path_buf();
    let node_dir = real_node_bin.parent().unwrap().to_path_buf();
    enroll_repo(
        &home,
        &repo,
        "extglob-0001",
        vec![npm_dir.clone(), node_dir.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = std::env::join_paths([
        npm_dir.as_path(),
        node_dir.as_path(),
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])
    .expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
        ("npm_config_cache", Some(npm_cache.as_os_str())),
        ("npm_config_logs_max", Some(OsStr::new("0"))),
        ("npm_config_ignore_scripts", Some(OsStr::new("false"))),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("run_hydrate with real npm and @(ui|api) workspaces");

    assert!(
        outcome.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected root .:js failure from postinstall exit 1, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        postinstall_marker.exists(),
        "real npm ci must run and observe packages/other/node_modules untouched"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
        "ui-orig\n",
        "packages/ui/node_modules must be backed up and restored after real npm ci fails"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/api/node_modules/keep.txt")).unwrap(),
        "api-orig\n",
        "packages/api/node_modules must be backed up and restored after real npm ci fails"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/other/node_modules/keep.txt")).unwrap(),
        "other-orig\n"
    );
}

#[test]
fn npm_ci_fails_closed_before_moving_dirs_when_ambiguous_or_extglob_workspaces_unresolvable() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    for (case_name, workspaces_json) in [
        ("extglob", r#"["packages/@(ui|api)"]"#),
        (
            "exclusion_override",
            r#"["packages/**", "!packages/b/**", "!!packages/b/a"]"#,
        ),
    ] {
        let (home_tmp, home) = setup_grove_home();
        let repo = TestRepo::new_local("main");
        repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
        repo.commit_file(
            "package.json",
            &format!(
                "{{\"name\":\"failclosed-{case_name}\",\"private\":true,\"workspaces\":{workspaces_json}}}\n"
            ),
            "root package.json",
        );
        repo.commit_file(
            "package-lock.json",
            &format!("{{\"name\":\"failclosed-{case_name}\",\"lockfileVersion\":3}}\n"),
            "root lockfile",
        );
        for (dir, pkg_name) in [
            ("packages/ui", "@fc/ui"),
            ("packages/b/a", "@fc/ba"),
            ("packages/b/c", "@fc/bc"),
        ] {
            repo.commit_file(
                &format!("{dir}/package.json"),
                &format!("{{\"name\":\"{pkg_name}\",\"version\":\"1.0.0\"}}\n"),
                &format!("add {dir}"),
            );
        }

        let wt = repo.add_worktree(&format!("wt-{case_name}"), &format!("feat/{case_name}"));
        for (rel, sentinel) in [
            ("node_modules/keep.txt", "root-orig\n"),
            ("packages/ui/node_modules/keep.txt", "ui-orig\n"),
            ("packages/b/a/node_modules/keep.txt", "ba-orig\n"),
            ("packages/b/c/node_modules/keep.txt", "bc-orig\n"),
        ] {
            let p = wt.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, sentinel).unwrap();
        }

        // Bare fake npm without `@npmcli/map-workspaces` next to it.
        let fake_bin = home_tmp.path().join(format!("bin-{case_name}"));
        let invoked_marker = home_tmp.path().join(format!("invoked-{case_name}.txt"));
        write_executable(
            &fake_bin,
            "npm",
            &format!(
                "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
                invoked_marker.display()
            ),
        );

        enroll_repo(
            &home,
            &repo,
            &format!("fc-{case_name}-0001"),
            vec![fake_bin.clone()],
            HydrateConfigPatch::default(),
        );

        let new_path = base_path_with(&fake_bin);
        let _env = EnvGuard::set(&[
            ("GROVE_HOME", Some(home.root.as_os_str())),
            ("PATH", Some(&new_path)),
        ]);

        let err = run_hydrate(&HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: false,
            allow_dirty: false,
        })
        .expect_err("ambiguous/extglob workspaces without @npmcli/map-workspaces must fail closed");

        assert!(
            matches!(err, GroveError::Operational(_)),
            "[{case_name}] expected Operational fail-closed error, got: {err:?}"
        );
        assert!(
            !invoked_marker.exists(),
            "[{case_name}] npm ci must NEVER be invoked when workspaces cannot be safely resolved"
        );
        assert_eq!(
            fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
            "root-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
            "ui-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/b/a/node_modules/keep.txt")).unwrap(),
            "ba-orig\n"
        );
        assert_eq!(
            fs::read_to_string(wt.join("packages/b/c/node_modules/keep.txt")).unwrap(),
            "bc-orig\n"
        );
    }
}

#[test]
fn npm_ci_stops_before_running_when_root_package_json_is_oversized() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");

    // Valid JSON root package.json larger than 2 MiB (MAX_SMALL_FILE_BYTES) declaring workspaces.
    let pad = " ".repeat((2 * 1024 * 1024) + 128);
    let oversized_pkg = format!(
        "{{\"name\":\"oversized-root\",\"private\":true,\"workspaces\":[\"packages/*\"],\"pad\":\"{pad}\"}}\n"
    );
    repo.commit_file(
        "package.json",
        &oversized_pkg,
        "oversized root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"oversized-root\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/a/package.json",
        "{\"name\":\"@oversized/a\",\"version\":\"1.0.0\"}\n",
        "add packages/a",
    );

    let wt = repo.add_worktree("wt-oversized-pkg", "feat/oversized-pkg");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
    fs::create_dir_all(wt.join("packages/a/node_modules")).unwrap();
    fs::write(wt.join("packages/a/node_modules/keep.txt"), "a-orig\n").unwrap();

    let fake_bin = home_tmp.path().join("bin-oversized-pkg");
    let invoked_marker = home_tmp.path().join("oversized-npm-invoked.txt");
    write_executable(
        &fake_bin,
        "npm",
        &format!(
            "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
            invoked_marker.display()
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "oversized-pkg-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let err = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect_err("oversized root package.json must stop hydration before running npm ci");

    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for oversized package.json, got: {err:?}"
    );
    assert!(
        !invoked_marker.exists(),
        "npm ci must NEVER be invoked when root package.json cannot be inspected for workspaces"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/a/node_modules/keep.txt")).unwrap(),
        "a-orig\n"
    );
}

#[test]
fn npm_ci_committed_install_succeeds_when_lifecycle_mutates_package_json_over_size_cap() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"postinstall-mutate\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"postinstall-mutate\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@pm/ui\",\"version\":\"1.0.0\"}\n",
        "add packages/ui",
    );

    let wt = repo.add_worktree("wt-postinstall-mutate", "feat/postinstall-mutate");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
    fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
    fs::write(wt.join("packages/ui/node_modules/keep.txt"), "ui-orig\n").unwrap();

    // Fake `npm` simulating `npm ci` + a lifecycle script that leaves `package.json` > 2 MiB
    // before exiting 0. Post-install path scanning must reuse the preflight workspace set and
    // must NOT re-read `package.json` or fail the committed hydration.
    let fake_bin = home_tmp.path().join("bin-postinstall-mutate");
    write_executable(
        &fake_bin,
        "npm",
        concat!(
            "#!/bin/sh\n",
            "set -eu\n",
            "mkdir -p node_modules packages/ui/node_modules\n",
            "echo installed > node_modules/installed.txt\n",
            "echo ui-installed > packages/ui/node_modules/installed.txt\n",
            "python3 -c 'import json; open(\"package.json\", \"w\").write(json.dumps({\"name\":\"postinstall-mutate\",\"private\":True,\"workspaces\":[\"packages/*\"],\"pad\":\"x\" * (2 * 1024 * 1024 + 1024)}))'\n",
            "exit 0\n",
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "postinstall-mutate-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("committed npm ci install must not fail when postinstall mutates package.json > 2 MiB");

    assert!(
        !outcome.timed_out,
        "expected non-timed-out hydration, got: {:?}",
        outcome.warnings
    );
    assert!(
        outcome.failed_ecosystems.is_empty(),
        "expected no failed ecosystems, got: {:?}",
        outcome.failed_ecosystems
    );
    assert!(
        outcome.hydrated_ecosystems.iter().any(|k| k == ".:js"),
        "expected .:js to be recorded as hydrated, got: {:?}",
        outcome.hydrated_ecosystems
    );
    assert!(
        fs::metadata(wt.join("package.json")).unwrap().len() > 2 * 1024 * 1024,
        "fixture must actually have grown package.json past the 2 MiB cap"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/installed.txt")).unwrap(),
        "installed\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/installed.txt")).unwrap(),
        "ui-installed\n"
    );

    let gitdir = worktree_gitdir(&wt);
    assert!(
        !gitdir.join("grove-npm-backup.json").exists(),
        "committed backup journal must be cleaned up"
    );
    let marker_raw = fs::read_to_string(gitdir.join("grove-hydrated.json"))
        .expect("grove-hydrated.json must be written after committed install");
    let marker: serde_json::Value = serde_json::from_str(&marker_raw).unwrap();
    let paths: Vec<String> = marker["installed_paths"][".:js"]
        .as_array()
        .expect("installed_paths['.:js'] must be an array")
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        paths.iter().any(|p| p == "node_modules"),
        "expected root node_modules in marker, got: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p == "packages/ui/node_modules"),
        "expected preflight-resolved packages/ui/node_modules in marker, got: {paths:?}"
    );
}

#[test]
fn npm_ci_workspace_resolution_timeout_reports_hydrate_timed_out_outcome() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"ws-timeout\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"ws-timeout\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@wst/ui\",\"version\":\"1.0.0\"}\n",
        "add packages/ui",
    );

    let wt = repo.add_worktree("wt-ws-timeout", "feat/ws-timeout");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();

    let prefix = home_tmp.path().join("npm-timeout-prefix");
    let bin_dir = prefix.join("bin");
    let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
    fs::create_dir_all(&mw_dir).unwrap();
    let npm_invoked = home_tmp.path().join("ws-timeout-npm-invoked.txt");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
            npm_invoked.display()
        ),
    );
    let mapper_started = home_tmp.path().join("ws-timeout-mapper-started.txt");
    fs::write(
        mw_dir.join("package.json"),
        "{\"name\":\"@npmcli/map-workspaces\",\"main\":\"index.js\"}\n",
    )
    .unwrap();
    // Self-contained fake `node` starts immediately (no V8 startup lag or host Node dependency),
    // records the start marker, and sleeps long enough to exceed the post-preflight workspace
    // resolution deadline.
    write_executable(
        &bin_dir,
        "node",
        &format!(
            "#!/bin/sh\necho started > '{}'\nexec /bin/sleep 15\n",
            mapper_started.display()
        ),
    );

    // Give preflight a generous 30s budget so even on a heavily loaded CI runner, preflight
    // cannot consume the deadline before workspace resolution begins.
    enroll_repo(
        &home,
        &repo,
        "ws-timeout-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            manual_timeout_secs: Some(30),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let mut before_resolve_called = false;
    let mut resolve_started: Option<Instant> = None;
    let mut tighten_deadline_for_workspace_resolve = |deadline: &mut Instant| {
        before_resolve_called = true;
        let now = Instant::now();
        resolve_started = Some(now);
        *deadline = now + Duration::from_millis(1000);
    };

    let mut stdin = std::io::Cursor::new(Vec::<u8>::new());
    let mut stderr = Vec::<u8>::new();
    let outcome = run_hydrate_with_overrides(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: false,
            allow_dirty: false,
        },
        false,
        &mut stdin,
        &mut stderr,
        HydrateRunOverrides {
            grove_home: Some(home.root.as_path()),
            path_env: Some(new_path.as_os_str()),
            before_npm_workspace_resolve: Some(&mut tighten_deadline_for_workspace_resolve),
            after_install: None,
            after_trust_evaluation: None,
        },
    )
    .expect(
        "workspace resolution deadline expiry must return Ok(timed_out), not Operational error",
    );
    let resolve_elapsed = resolve_started
        .expect("before_npm_workspace_resolve hook must have executed")
        .elapsed();

    assert!(before_resolve_called);
    assert!(
        mapper_started.exists(),
        "workspace mapper must actually have started before hydration timed out"
    );
    assert!(
        outcome.timed_out,
        "expected timed_out=true when workspace lookup exceeds hydration deadline"
    );
    assert!(
        outcome
            .warnings
            .iter()
            .any(|w| w.contains("npm workspace resolution") && w.contains("timed out")),
        "expected warning specifically identifying npm workspace resolution timeout, got: {:?}",
        outcome.warnings
    );
    assert!(
        resolve_elapsed < Duration::from_secs(5),
        "workspace lookup must stop at the 1s post-preflight deadline, not wait 15s (took {resolve_elapsed:?})"
    );
    assert!(
        !npm_invoked.exists(),
        "npm ci must not run after workspace lookup times out"
    );
    assert!(
        outcome.hydrated_ecosystems.is_empty(),
        "timed-out ecosystem must not be marked hydrated"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );
}

#[test]
fn npm_ci_disables_dry_run_env_and_npmrc_so_dependencies_are_not_discarded() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

    // Part 1: Fake npm verifies Grove always passes `--dry-run=false`, `--package-lock-only=false`,
    // `npm_config_dry_run=false`, AND `npm_config_package_lock_only=false` even when parent env
    // and `.npmrc` enable both `dry-run` and `package-lock-only`.
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"dry-check\",\"version\":\"1.0.0\"}\n",
        "package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"dry-check\",\"lockfileVersion\":3}\n",
        "package-lock.json",
    );
    repo.commit_file(
        ".npmrc",
        "dry-run=true\npackage-lock-only=true\n",
        "npmrc dry-run and package-lock-only",
    );

    let wt = repo.add_worktree("wt-dry-fake", "feat/dry-fake");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::write(wt.join("node_modules/old.txt"), "old\n").unwrap();

    let bin_dir = home_tmp.path().join("dry-fake-bin");
    let captured_args = home_tmp.path().join("dry-fake-args.txt");
    let captured_env = home_tmp.path().join("dry-fake-env.txt");
    let captured_plo_env = home_tmp.path().join("dry-fake-plo-env.txt");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s' \"$npm_config_dry_run\" > '{}'\nprintf '%s' \"$npm_config_package_lock_only\" > '{}'\nmkdir -p node_modules\necho installed > node_modules/new.txt\nexit 0\n",
            captured_args.display(),
            captured_env.display(),
            captured_plo_env.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "dry-fake-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path =
        std::env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .expect("join PATH");
    {
        let _env = EnvGuard::set(&[
            ("GROVE_HOME", Some(home.root.as_os_str())),
            ("PATH", Some(&new_path)),
            ("npm_config_dry_run", Some(std::ffi::OsStr::new("true"))),
            ("NPM_CONFIG_DRY_RUN", Some(std::ffi::OsStr::new("true"))),
            (
                "npm_config_package_lock_only",
                Some(std::ffi::OsStr::new("true")),
            ),
            (
                "NPM_CONFIG_PACKAGE_LOCK_ONLY",
                Some(std::ffi::OsStr::new("true")),
            ),
        ]);

        let outcome = run_hydrate(&HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: false,
            allow_dirty: false,
        })
        .expect("hydrate with dry-run/package-lock-only env and .npmrc");
        assert_eq!(outcome.hydrated_ecosystems, vec![".:js".to_string()]);
    }

    let args_text = fs::read_to_string(&captured_args).expect("captured npm args");
    assert!(
        args_text.lines().any(|line| line == "--dry-run=false"),
        "expected `--dry-run=false` in npm ci args, got: {args_text:?}"
    );
    assert!(
        args_text
            .lines()
            .any(|line| line == "--package-lock-only=false"),
        "expected `--package-lock-only=false` in npm ci args, got: {args_text:?}"
    );
    assert_eq!(
        fs::read_to_string(&captured_env).expect("captured npm_config_dry_run"),
        "false",
        "expected `npm_config_dry_run=false` in npm ci env"
    );
    assert_eq!(
        fs::read_to_string(&captured_plo_env).expect("captured npm_config_package_lock_only"),
        "false",
        "expected `npm_config_package_lock_only=false` in npm ci env"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/new.txt")).unwrap(),
        "installed\n"
    );

    // Part 2: With real `npm`, verify real `npm ci` overrides `dry-run` AND `package-lock-only`
    // in env and `.npmrc`, actually materializing `node_modules/@dry/ui` instead of silently
    // discarding dependencies.
    let Some((real_npm_bin, real_node_bin, _real_npm_pkg_dir)) =
        find_real_npm_with_map_workspaces()
    else {
        return;
    };

    let (real_home_tmp, real_home) = setup_grove_home();
    let real_repo = TestRepo::new_local("main");
    real_repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    real_repo.commit_file(
        "package.json",
        "{\"name\":\"dry-real\",\"version\":\"1.0.0\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    real_repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@dry/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    real_repo.commit_file(
        ".npmrc",
        "dry-run=true\npackage-lock-only=true\n",
        "npmrc dry-run and package-lock-only",
    );
    // Generate a valid v3 package-lock.json offline with zero external dependencies.
    let lock_out = std::process::Command::new(&real_npm_bin)
        .current_dir(&real_repo.path)
        .args(["install", "--package-lock-only", "--dry-run=false"])
        .output()
        .expect("generate real package-lock.json");
    assert!(
        lock_out.status.success(),
        "npm install --package-lock-only failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    let lock_contents =
        fs::read_to_string(real_repo.path.join("package-lock.json")).expect("read lockfile");
    real_repo.commit_file("package-lock.json", &lock_contents, "add lockfile");

    let real_wt = real_repo.add_worktree("wt-dry-real", "feat/dry-real");
    fs::create_dir_all(real_wt.join("node_modules")).unwrap();
    fs::write(real_wt.join("node_modules/preexisting.txt"), "old\n").unwrap();

    let npm_dir = real_npm_bin.parent().unwrap().to_path_buf();
    let node_dir = real_node_bin.parent().unwrap().to_path_buf();
    enroll_repo(
        &real_home,
        &real_repo,
        "dry-real-0001",
        vec![npm_dir.clone(), node_dir.clone()],
        HydrateConfigPatch {
            offline_only: Some(true),
            ..HydrateConfigPatch::default()
        },
    );
    let real_path = std::env::join_paths([
        npm_dir.as_path(),
        node_dir.as_path(),
        Path::new("/usr/bin"),
        Path::new("/bin"),
    ])
    .expect("join PATH");
    let _real_env = EnvGuard::set(&[
        ("GROVE_HOME", Some(real_home.root.as_os_str())),
        ("PATH", Some(&real_path)),
        ("npm_config_dry_run", Some(std::ffi::OsStr::new("true"))),
        ("NPM_CONFIG_DRY_RUN", Some(std::ffi::OsStr::new("true"))),
        (
            "npm_config_package_lock_only",
            Some(std::ffi::OsStr::new("true")),
        ),
        (
            "NPM_CONFIG_PACKAGE_LOCK_ONLY",
            Some(std::ffi::OsStr::new("true")),
        ),
    ]);
    let _ = real_home_tmp;

    let real_outcome = run_hydrate(&HydrateOptions {
        target_path: Some(real_wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("real npm ci must succeed and ignore dry-run and package-lock-only");
    assert_eq!(real_outcome.hydrated_ecosystems, vec![".:js".to_string()]);
    assert!(
        real_wt.join("node_modules/@dry/ui").exists(),
        "real npm ci must materialize workspace link instead of discarding node_modules in dry-run/package-lock-only mode"
    );
}

#[test]
fn hydrate_dirs_nested_npm_workspace_backs_up_root_and_siblings_while_standalone_stays_scoped() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\napps/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"ws-root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@ws/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/package-lock.json",
        "{\"name\":\"@ws/ui\",\"lockfileVersion\":3}\n",
        "ui lockfile",
    );
    repo.commit_file(
        "packages/api/package.json",
        "{\"name\":\"@ws/api\",\"version\":\"1.0.0\"}\n",
        "api package.json",
    );
    repo.commit_file(
        "apps/standalone/package.json",
        "{\"name\":\"standalone\",\"version\":\"1.0.0\"}\n",
        "standalone package.json",
    );
    repo.commit_file(
        "apps/standalone/package-lock.json",
        "{\"name\":\"standalone\",\"lockfileVersion\":3}\n",
        "standalone lockfile",
    );

    let wt = repo.add_worktree("wt-nested-ws", "feat/nested-ws");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
    fs::create_dir_all(wt.join("packages/api/node_modules")).unwrap();
    fs::create_dir_all(wt.join("apps/standalone/node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
    fs::write(wt.join("packages/ui/node_modules/keep.txt"), "ui-orig\n").unwrap();
    fs::write(wt.join("packages/api/node_modules/keep.txt"), "api-orig\n").unwrap();
    fs::write(
        wt.join("apps/standalone/node_modules/keep.txt"),
        "standalone-orig\n",
    )
    .unwrap();

    let bin_dir = home_tmp.path().join("nested-ws-bin");
    let partial_marker = home_tmp.path().join("nested-ws-reached-partial.txt");
    // Fake npm simulates npm 10.9.4 promoting its prefix from `packages/ui` to the root workspace
    // and failing mid-install after clearing root + sibling `node_modules`.
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\nif [ -e '{wt}/node_modules' ]; then echo 'root nm not backed up' >&2; exit 61; fi\nif [ -e '{wt}/packages/ui/node_modules' ]; then echo 'ui nm not backed up' >&2; exit 62; fi\nif [ -e '{wt}/packages/api/node_modules' ]; then echo 'api sibling nm not backed up' >&2; exit 63; fi\nif [ ! -f '{wt}/apps/standalone/node_modules/keep.txt' ]; then echo 'standalone should not be backed up' >&2; exit 64; fi\nmkdir -p '{wt}/node_modules' '{wt}/packages/api/node_modules'\necho broken > '{wt}/node_modules/keep.txt'\necho broken > '{wt}/packages/api/node_modules/keep.txt'\necho reached > '{marker}'\nexit 1\n",
            wt = wt.display(),
            marker = partial_marker.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "nested-ws-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["packages/ui".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path =
        std::env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let outcome = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("hydrate with failing nested workspace npm ci");
    assert_eq!(outcome.failed_ecosystems.len(), 1);
    assert_eq!(outcome.failed_ecosystems[0].0, "packages/ui:js");
    assert!(
        partial_marker.exists(),
        "fake npm must pass all backup preconditions and reach partial writes before exiting 1"
    );
    assert!(
        outcome.failed_ecosystems[0].1.ends_with("exit status: 1")
            || outcome.failed_ecosystems[0].1.contains("exit status: 1:"),
        "expected intentional exit status 1, got: {}",
        outcome.failed_ecosystems[0].1
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n",
        "root node_modules must be restored after nested workspace npm ci fails"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/keep.txt")).unwrap(),
        "ui-orig\n",
        "selected workspace node_modules must be restored"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/api/node_modules/keep.txt")).unwrap(),
        "api-orig\n",
        "sibling workspace node_modules must be restored"
    );
    assert_eq!(
        fs::read_to_string(wt.join("apps/standalone/node_modules/keep.txt")).unwrap(),
        "standalone-orig\n",
        "unselected standalone app node_modules must remain untouched"
    );
}

#[test]
fn hydrate_dirs_promoted_npm_workspace_invalidates_cache_when_root_lockfile_changes() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"ws-root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"ws-root\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@ws/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/package-lock.json",
        "{\"name\":\"@ws/ui\",\"lockfileVersion\":3,\"rev\":\"child-static\"}\n",
        "ui lockfile",
    );

    let wt = repo.add_worktree("wt-promoted-cache", "feat/promoted-cache");
    let bin_dir = home_tmp.path().join("promoted-cache-bin");
    let npm_log = home_tmp.path().join("promoted-npm-runs.log");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{}'\nmkdir -p '{wt}/node_modules' '{wt}/packages/ui/node_modules'\nif [ -f '{wt}/npm-shrinkwrap.json' ]; then\n  cp '{wt}/npm-shrinkwrap.json' '{wt}/node_modules/root-lock.txt'\nelse\n  cp '{wt}/package-lock.json' '{wt}/node_modules/root-lock.txt'\nfi\nexit 0\n",
            npm_log.display(),
            wt = wt.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "promoted-cache-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["packages/ui".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path =
        std::env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. Initial hydrate installs `packages/ui:js` (promoted to root `.`).
    let out1 = run_hydrate(&opts).expect("initial hydrate");
    assert_eq!(out1.hydrated_ecosystems, vec!["packages/ui:js".to_string()]);
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        1,
        "initial hydrate should invoke npm once"
    );
    assert!(fs::read_to_string(wt.join("node_modules/root-lock.txt"))
        .unwrap()
        .contains("\"rev\":\"A\""));

    // 2. Re-running with unchanged root lockfile and intact inventory must be a cache hit.
    let out2 = run_hydrate(&opts).expect("second hydrate with unchanged lockfile");
    assert!(
        out2.hydrated_ecosystems.is_empty(),
        "unchanged effective root lockfile must cache-hit, got: {:?}",
        out2.hydrated_ecosystems
    );
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        1,
        "cache hit must not invoke npm again"
    );

    // 3. Change ONLY the root `package-lock.json` (leave `packages/ui/*` completely untouched)
    //    on main and fast-forward the worktree so it stays FullTrust + clean.
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"ws-root\",\"lockfileVersion\":3,\"rev\":\"B\"}\n",
        "root lockfile rev B",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out3 = run_hydrate(&opts).expect("hydrate after root lockfile change");
    assert_eq!(
        out3.hydrated_ecosystems,
        vec!["packages/ui:js".to_string()],
        "changing only the promoted root lockfile must invalidate cache and re-hydrate"
    );
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        2,
        "npm must run again after promoted root lockfile changed"
    );
    assert!(fs::read_to_string(wt.join("node_modules/root-lock.txt"))
        .unwrap()
        .contains("\"rev\":\"B\""));

    // 4. Add root `npm-shrinkwrap.json` (leaving `package-lock.json` and `packages/ui/*`
    //    untouched) -> must invalidate cache and re-hydrate.
    repo.commit_file(
        "npm-shrinkwrap.json",
        "{\"name\":\"ws-root\",\"lockfileVersion\":3,\"rev\":\"S1\"}\n",
        "root shrinkwrap rev S1",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out4 = run_hydrate(&opts).expect("hydrate after adding root shrinkwrap");
    assert_eq!(
        out4.hydrated_ecosystems,
        vec!["packages/ui:js".to_string()],
        "adding promoted root npm-shrinkwrap.json must invalidate cache and re-hydrate"
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 3);
    assert!(fs::read_to_string(wt.join("node_modules/root-lock.txt"))
        .unwrap()
        .contains("\"rev\":\"S1\""));

    // 5. Re-running with unchanged `npm-shrinkwrap.json` must be a cache hit.
    let out5 = run_hydrate(&opts).expect("hydrate with unchanged root shrinkwrap");
    assert!(
        out5.hydrated_ecosystems.is_empty(),
        "unchanged effective root npm-shrinkwrap.json must cache-hit, got: {:?}",
        out5.hydrated_ecosystems
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 3);

    // 6. Change ONLY root `npm-shrinkwrap.json` -> must trigger re-hydration.
    repo.commit_file(
        "npm-shrinkwrap.json",
        "{\"name\":\"ws-root\",\"lockfileVersion\":3,\"rev\":\"S2\"}\n",
        "root shrinkwrap rev S2",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out6 = run_hydrate(&opts).expect("hydrate after updating root shrinkwrap");
    assert_eq!(
        out6.hydrated_ecosystems,
        vec!["packages/ui:js".to_string()],
        "changing only promoted root npm-shrinkwrap.json must invalidate cache and re-hydrate"
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 4);
    assert!(fs::read_to_string(wt.join("node_modules/root-lock.txt"))
        .unwrap()
        .contains("\"rev\":\"S2\""));

    // 7. Re-running with unchanged `npm-shrinkwrap.json` rev S2 must cache-hit again.
    let out7 = run_hydrate(&opts).expect("hydrate cache hit on shrinkwrap rev S2");
    assert!(out7.hydrated_ecosystems.is_empty());
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 4);
}

#[test]
fn hydrate_reinstalls_skipped_pnpm_target_removed_by_root_npm_workspace_install() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"mixed-root\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"mixed-root\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@mixed/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "ui pnpm lockfile",
    );

    let wt = repo.add_worktree("wt-mixed-pm", "feat/mixed-pm");
    let bin_dir = home_tmp.path().join("mixed-pm-bin");
    let npm_log = home_tmp.path().join("mixed-npm.log");
    let pnpm_log = home_tmp.path().join("mixed-pnpm.log");
    // Fake root `npm ci` creates only root `node_modules` (simulating npm hoisting and clearing
    // workspace `packages/ui/node_modules`, which Grove backed up and committed).
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho npm-run >> '{}'\nmkdir -p '{wt}/node_modules'\ncp '{wt}/package-lock.json' '{wt}/node_modules/root-ver.txt'\nexit 0\n",
            npm_log.display(),
            wt = wt.display(),
        ),
    );
    // Fake `pnpm install` populates `packages/ui/node_modules`.
    write_executable(
        &bin_dir,
        "pnpm",
        &format!(
            "#!/bin/sh\nset -e\necho pnpm-run >> '{}'\nmkdir -p node_modules\necho pnpm-tree > node_modules/pnpm-marker.txt\nexit 0\n",
            pnpm_log.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "mixed-pm-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec![".".to_string(), "packages/ui".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path =
        std::env::join_paths([bin_dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. Initial hydrate installs both root (npm) and packages/ui (pnpm).
    let out1 = run_hydrate(&opts).expect("initial mixed-pm hydrate");
    assert_eq!(
        out1.hydrated_ecosystems,
        vec![".:js".to_string(), "packages/ui:js".to_string()]
    );
    assert!(out1.failed_ecosystems.is_empty());
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/pnpm-marker.txt")).unwrap(),
        "pnpm-tree\n"
    );

    // 2. Update ONLY root `package-lock.json` so `packages/ui:js` is initially skipped as a cache
    //    hit while `.:js` runs `npm ci`, backs up & commits `packages/ui/node_modules`, and leaves
    //    it absent. Grove MUST detect that `packages/ui/node_modules` was removed and reinstall it
    //    via `pnpm` before returning success!
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"mixed-root\",\"lockfileVersion\":3,\"rev\":\"B\"}\n",
        "root lockfile rev B",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out2 = run_hydrate(&opts).expect("hydrate after root lockfile change");
    assert!(
        out2.failed_ecosystems.is_empty(),
        "unexpected failed ecosystems: {:?}",
        out2.failed_ecosystems
    );
    assert_eq!(
        out2.hydrated_ecosystems,
        vec![".:js".to_string(), "packages/ui:js".to_string()],
        "skipped pnpm target removed by root npm workspace install must be re-hydrated"
    );
    assert!(fs::read_to_string(wt.join("node_modules/root-ver.txt"))
        .unwrap()
        .contains("\"rev\":\"B\""));
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/pnpm-marker.txt")).unwrap(),
        "pnpm-tree\n",
        "packages/ui/node_modules must be present after pnpm re-hydration"
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 2);
    assert_eq!(fs::read_to_string(&pnpm_log).unwrap().lines().count(), 2);

    // 3. Subsequent hydrate with no changes must cache-hit both targets.
    let out3 = run_hydrate(&opts).expect("third hydrate should cache hit");
    assert!(out3.hydrated_ecosystems.is_empty());
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 2);
    assert_eq!(fs::read_to_string(&pnpm_log).unwrap().lines().count(), 2);
}

#[test]
fn hydrate_refreshes_npm_workspace_ownership_and_fingerprint_after_earlier_script_edits_manifest() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\ntools/prep/node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "tools/prep/package.json",
        "{\"name\":\"prep\",\"version\":\"1.0.0\"}\n",
        "prep package.json",
    );
    repo.commit_file(
        "tools/prep/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "prep pnpm lockfile",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/ui\"]}\n",
        "root package.json without packages/api",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"root\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@t/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/api/package.json",
        "{\"name\":\"@t/api\",\"version\":\"1.0.0\"}\n",
        "api package.json",
    );

    let wt = repo.add_worktree("wt-dynamic-ws", "feat/dynamic-ws");
    fs::create_dir_all(wt.join("node_modules")).unwrap();
    fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
    fs::create_dir_all(wt.join("packages/api/node_modules")).unwrap();
    fs::write(wt.join("node_modules/keep.txt"), "root-orig\n").unwrap();
    fs::write(wt.join("packages/ui/node_modules/keep.txt"), "ui-orig\n").unwrap();
    fs::write(wt.join("packages/api/node_modules/keep.txt"), "api-orig\n").unwrap();

    let bin_dir = home_tmp.path().join("dynamic-ws-bin");
    let npm_log = home_tmp.path().join("dynamic-ws-npm.log");
    let npm_mode = home_tmp.path().join("dynamic-ws-npm-mode.txt");
    let npm_reached_partial = home_tmp.path().join("dynamic-ws-partial.txt");
    fs::write(&npm_mode, "fail\n").unwrap();

    // Earlier `pnpm` target's lifecycle script adds `packages/api` to root `package.json`'s
    // `workspaces` AND updates root `package-lock.json` to rev B before the root npm target runs.
    write_executable(
        &bin_dir,
        "pnpm",
        &format!(
            "#!/bin/sh\nset -e\nmkdir -p node_modules\necho prep-done > node_modules/prep.txt\nprintf '%s\\n' '{{\"name\":\"root\",\"private\":true,\"workspaces\":[\"packages/ui\",\"packages/api\"]}}' > '{wt}/package.json'\nprintf '%s\\n' '{{\"name\":\"root\",\"lockfileVersion\":3,\"rev\":\"B\"}}' > '{wt}/package-lock.json'\nexit 0\n",
            wt = wt.display(),
        ),
    );
    // Later `npm` target verifies `packages/api/node_modules` WAS freshly backed up (absent
    // before `npm ci` runs), then either fails after clobbering it or succeeds.
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{log}'\nif [ -e '{wt}/packages/api/node_modules' ]; then\n  echo 'packages/api/node_modules was NOT backed up after workspace edit' >&2\n  exit 88\nfi\nmode=$(cat '{mode}')\nif [ \"$mode\" = 'fail' ]; then\n  mkdir -p '{wt}/node_modules' '{wt}/packages/api/node_modules'\n  echo partial-corrupted > '{wt}/packages/api/node_modules/keep.txt'\n  echo reached > '{partial}'\n  exit 1\nfi\nmkdir -p '{wt}/node_modules' '{wt}/packages/ui/node_modules' '{wt}/packages/api/node_modules'\necho root-new > '{wt}/node_modules/keep.txt'\necho ui-new > '{wt}/packages/ui/node_modules/keep.txt'\necho api-new > '{wt}/packages/api/node_modules/keep.txt'\nexit 0\n",
            log = npm_log.display(),
            wt = wt.display(),
            mode = npm_mode.display(),
            partial = npm_reached_partial.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "dynamic-ws-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["tools/prep".to_string(), ".".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // Part 1: Earlier `tools/prep` edits root `package.json` to add `packages/api`, then root
    // `npm ci` fails after clobbering `packages/api/node_modules`. Grove MUST have refreshed
    // workspace ownership before backup creation and restored `packages/api/node_modules`!
    let out_fail =
        run_hydrate(&opts).expect("hydrate with failing npm after dynamic workspace edit");
    assert!(
        npm_reached_partial.exists(),
        "fake npm must observe packages/api/node_modules already backed up before exiting 1"
    );
    assert!(
        out_fail.failed_ecosystems.iter().any(|(k, _)| k == ".:js"),
        "expected .:js failure, got: {:?}",
        out_fail.failed_ecosystems
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/api/node_modules/keep.txt")).unwrap(),
        "api-orig\n",
        "newly added workspace packages/api/node_modules must be restored after npm ci fails"
    );
    assert_eq!(
        fs::read_to_string(wt.join("node_modules/keep.txt")).unwrap(),
        "root-orig\n"
    );

    // Part 2: Reset tracked files to rev A, force `tools/prep` to run again by removing its
    // `node_modules`, switch fake `npm` to succeed, and verify the cached fingerprint recorded
    // for `.:js` matches the UPDATED `package.json` / `package-lock.json` rev B!
    git_ok(
        &wt,
        &["checkout", "--", "package.json", "package-lock.json"],
    );
    fs::remove_dir_all(wt.join("tools/prep/node_modules")).unwrap();
    fs::write(&npm_mode, "ok\n").unwrap();

    let out_ok = run_hydrate(&opts).expect("hydrate succeeding after dynamic workspace edit");
    assert!(
        out_ok.failed_ecosystems.is_empty(),
        "unexpected failed ecosystems: {:?}",
        out_ok.failed_ecosystems
    );
    assert!(out_ok.hydrated_ecosystems.contains(&".:js".to_string()));
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 2);
    assert_eq!(
        fs::read_to_string(wt.join("packages/api/node_modules/keep.txt")).unwrap(),
        "api-new\n"
    );

    // Re-running with `--allow-dirty` (keeping the updated rev B manifest/lockfile on disk) MUST
    // cache-hit `.:js`, proving the marker fingerprint was refreshed after re-resolution.
    let out_cached = run_hydrate(&HydrateOptions {
        allow_dirty: true,
        ..opts
    })
    .expect("second hydrate with updated rev B manifest on disk");
    assert!(
        out_cached.hydrated_ecosystems.is_empty(),
        "cached fingerprint must match updated manifest/lockfile rev B, got: {:?}",
        out_cached.hydrated_ecosystems
    );
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        2,
        "cache hit must not invoke npm again"
    );
}

#[test]
fn git_post_checkout_on_switch_false_skips_npm_workspace_resolution_before_timeout() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"switch-skip\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"switch-skip\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@sw/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );

    let wt = repo.add_worktree("wt-switch-skip", "feat/switch-skip");
    let prefix = home_tmp.path().join("switch-skip-prefix");
    let bin_dir = prefix.join("bin");
    let npm_log = home_tmp.path().join("switch-skip-npm.log");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{}'\nmkdir -p node_modules\necho ok > node_modules/ok.txt\nexit 0\n",
            npm_log.display(),
        ),
    );

    let mut extra_bins = vec![bin_dir.clone()];
    let real_node_dir = find_real_npm_with_map_workspaces()
        .map(|(_, node_bin, _)| node_bin.parent().unwrap().to_path_buf());
    if let Some(ref node_dir) = real_node_dir {
        extra_bins.push(node_dir.clone());
    }

    enroll_repo(
        &home,
        &repo,
        "switch-skip-0001",
        extra_bins.clone(),
        HydrateConfigPatch {
            on_switch: Some(false),
            post_checkout_timeout_secs: Some(2),
            ..HydrateConfigPatch::default()
        },
    );

    let mut path_entries: Vec<&Path> = vec![bin_dir.as_path()];
    if let Some(ref node_dir) = real_node_dir {
        path_entries.push(node_dir.as_path());
    }
    path_entries.push(Path::new("/usr/bin"));
    path_entries.push(Path::new("/bin"));
    let new_path = std::env::join_paths(path_entries).expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    // 1. Initial hydrate succeeds and records a successful install marker.
    let out1 = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("initial hydrate");
    assert_eq!(out1.hydrated_ecosystems, vec![".:js".to_string()]);
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 1);

    // 2. Now install a hanging `@npmcli/map-workspaces` next to `npm` (if node is available) AND
    //    update the branch with an extglob workspace + changed lockfile so ANY attempt to run npm
    //    workspace resolution would either hang past the 2s hook budget or fail closed!
    let mapper_started = home_tmp.path().join("switch-skip-mapper-started.txt");
    if real_node_dir.is_some() {
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            "{\"name\":\"@npmcli/map-workspaces\",\"main\":\"index.js\"}\n",
        )
        .unwrap();
        fs::write(
            mw_dir.join("index.js"),
            format!(
                "const fs = require('fs');\nmodule.exports = async () => {{\n  fs.writeFileSync({}, 'started\\n');\n  await new Promise((r) => setTimeout(r, 15000));\n  return new Map();\n}};\n",
                serde_json::to_string(&mapper_started.to_string_lossy()).unwrap(),
            ),
        )
        .unwrap();
    }

    let prev_head = git_ok(&wt, &["rev-parse", "HEAD"]);
    repo.commit_file(
        "package.json",
        "{\"name\":\"switch-skip\",\"private\":true,\"workspaces\":[\"packages/!(ignored)\"]}\n",
        "extglob workspace on switched branch",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"switch-skip\",\"lockfileVersion\":3,\"rev\":\"B\"}\n",
        "root lockfile rev B",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);
    let new_head = git_ok(&wt, &["rev-parse", "HEAD"]);

    // 3. Existing-checkout `--git-post-checkout` with `on_switch = false` MUST return cleanly
    //    with `timed_out = false` WITHOUT invoking npm workspace resolution!
    let started = Instant::now();
    let out_switch = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((prev_head, new_head, "1".to_string())),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("existing branch switch with on_switch=false must succeed without running resolver");
    assert!(
        !out_switch.timed_out,
        "branch switch with on_switch=false must not time out in npm workspace resolution; warnings={:?}",
        out_switch.warnings
    );
    assert!(
        !mapper_started.exists(),
        "npm workspace resolver must NOT be invoked on an on_switch=false existing-checkout switch"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "branch switch skip should finish promptly without blocking in resolver"
    );
    assert!(out_switch.hydrated_ecosystems.is_empty());
    assert!(out_switch.failed_ecosystems.is_empty());
    assert!(
        out_switch
            .warnings
            .iter()
            .any(|w| w.contains("lockfile changed on branch switch")),
        "expected advisory lockfile warning, got: {:?}",
        out_switch.warnings
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 1);
}

#[test]
fn hydrate_schedules_npm_repairs_before_pnpm_in_three_target_workspace() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"tri-ws\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"tri-ws\",\"lockfileVersion\":3,\"rev\":\"root-1\"}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/a/package.json",
        "{\"name\":\"@tri/a\",\"version\":\"1.0.0\"}\n",
        "a package.json",
    );
    repo.commit_file(
        "packages/a/package-lock.json",
        "{\"name\":\"@tri/a\",\"lockfileVersion\":3,\"rev\":\"A1\"}\n",
        "a lockfile rev A1",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@tri/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "ui pnpm lockfile",
    );
    repo.commit_file(
        "packages/b/package.json",
        "{\"name\":\"@tri/b\",\"version\":\"1.0.0\"}\n",
        "b package.json",
    );
    repo.commit_file(
        "packages/b/package-lock.json",
        "{\"name\":\"@tri/b\",\"lockfileVersion\":3,\"rev\":\"B1\"}\n",
        "b lockfile rev B1",
    );

    let wt = repo.add_worktree("wt-tri-ws", "feat/tri-ws");
    let bin_dir = home_tmp.path().join("tri-ws-bin");
    let run_log = home_tmp.path().join("tri-ws-order.log");
    // Fake `npm`: running in `packages/a` creates only root `node_modules` (leaving both
    // `packages/ui/node_modules` and `packages/b/node_modules` missing after Grove commits the
    // backup); running in `packages/b` creates root `node_modules` and `packages/b/node_modules`
    // (still leaving `packages/ui/node_modules` missing).
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\nbase=$(basename \"$PWD\")\necho \"npm:packages/$base\" >> '{log}'\nmkdir -p '{wt}/node_modules'\necho root-ok > '{wt}/node_modules/root.txt'\nif [ \"$base\" = 'b' ]; then\n  mkdir -p '{wt}/packages/b/node_modules'\n  echo b-ok > '{wt}/packages/b/node_modules/b.txt'\nfi\nexit 0\n",
            log = run_log.display(),
            wt = wt.display(),
        ),
    );
    write_executable(
        &bin_dir,
        "pnpm",
        &format!(
            "#!/bin/sh\nset -e\necho \"pnpm:packages/ui\" >> '{log}'\nmkdir -p node_modules\necho pnpm-tree > node_modules/pnpm-marker.txt\nexit 0\n",
            log = run_log.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "tri-ws-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec![
                "packages/a".to_string(),
                "packages/ui".to_string(),
                "packages/b".to_string(),
            ]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. Initial hydrate populates all three targets cleanly.
    let out1 = run_hydrate(&opts).expect("initial 3-target hydrate");
    assert!(
        out1.failed_ecosystems.is_empty(),
        "unexpected failures on run 1: {:?}",
        out1.failed_ecosystems
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/pnpm-marker.txt")).unwrap(),
        "pnpm-tree\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/b/node_modules/b.txt")).unwrap(),
        "b-ok\n"
    );

    // 2. Make ONLY `packages/a` stale while `packages/ui` (pnpm) and `packages/b` (npm sharing
    //    effective root `.`) are cached. `packages/a` invalidates BOTH cached targets; Grove MUST
    //    run `packages/b` (npm) BEFORE repairing `packages/ui` (pnpm) so `packages/ui/node_modules`
    //    is NOT wiped by `packages/b` and left missing!
    fs::write(&run_log, "").unwrap();
    repo.commit_file(
        "packages/a/package-lock.json",
        "{\"name\":\"@tri/a\",\"lockfileVersion\":3,\"rev\":\"A2\"}\n",
        "a lockfile rev A2",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out2 = run_hydrate(&opts).expect("second 3-target hydrate");
    assert!(
        out2.failed_ecosystems.is_empty(),
        "unexpected failures on run 2: {:?}",
        out2.failed_ecosystems
    );
    let run2_order: Vec<String> = fs::read_to_string(&run_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        run2_order,
        vec![
            "npm:packages/a".to_string(),
            "npm:packages/b".to_string(),
            "pnpm:packages/ui".to_string(),
        ],
        "npm repair for packages/b must run before pnpm repair for packages/ui"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/pnpm-marker.txt")).unwrap(),
        "pnpm-tree\n",
        "packages/ui/node_modules must be present after both npm installs and pnpm repair"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/b/node_modules/b.txt")).unwrap(),
        "b-ok\n"
    );

    // 3. Subsequent hydrate with no changes must cache-hit all three targets.
    fs::write(&run_log, "").unwrap();
    let out3 = run_hydrate(&opts).expect("third hydrate should cache hit");
    assert!(out3.hydrated_ecosystems.is_empty());
    assert!(out3.failed_ecosystems.is_empty());
    assert!(fs::read_to_string(&run_log).unwrap().is_empty());
}

#[test]
fn hydrate_reports_failure_when_overlapping_npm_installs_exceed_repair_cap() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"overlap-cap\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"overlap-cap\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/a/package.json",
        "{\"name\":\"@cap/a\",\"version\":\"1.0.0\"}\n",
        "a package.json",
    );
    repo.commit_file(
        "packages/a/package-lock.json",
        "{\"name\":\"@cap/a\",\"lockfileVersion\":3}\n",
        "a lockfile",
    );
    repo.commit_file(
        "packages/b/package.json",
        "{\"name\":\"@cap/b\",\"version\":\"1.0.0\"}\n",
        "b package.json",
    );
    repo.commit_file(
        "packages/b/package-lock.json",
        "{\"name\":\"@cap/b\",\"lockfileVersion\":3}\n",
        "b lockfile",
    );

    let wt = repo.add_worktree("wt-overlap-cap", "feat/overlap-cap");
    let bin_dir = home_tmp.path().join("overlap-cap-bin");
    let npm_log = home_tmp.path().join("overlap-cap-npm.log");
    // Each workspace install creates root `node_modules` and ONLY its own `$PWD/node_modules`,
    // leaving the sibling workspace's `node_modules` deleted (backed up & committed by Grove).
    // That forces repeated mutual invalidation beyond the retry bound.
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho \"$(basename \"$PWD\")\" >> '{log}'\nmkdir -p '{wt}/node_modules' \"$PWD/node_modules\"\necho ok > \"$PWD/node_modules/ok.txt\"\nexit 0\n",
            log = npm_log.display(),
            wt = wt.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "overlap-cap-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["packages/a".to_string(), "packages/b".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let out = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("overlapping invalidation beyond cap must return bounded outcome, not hang");

    // Must terminate cleanly within bounded attempts (initial 2 + at most 1 repair each = 4).
    let invocations = fs::read_to_string(&npm_log).unwrap().lines().count();
    assert!(
        invocations <= 4,
        "repair retry bound must prevent unbounded looping, got {invocations} npm runs"
    );
    assert!(
        out.failed_ecosystems
            .iter()
            .any(|(k, _)| k == "packages/a:js"),
        "repeatedly invalidated target must be reported in failed_ecosystems instead of success, got: {:?}",
        out.failed_ecosystems
    );
    assert!(
        !out.hydrated_ecosystems
            .contains(&"packages/a:js".to_string()),
        "unsatisfied target must not be reported as hydrated, got: {:?}",
        out.hydrated_ecosystems
    );

    let gitdir = worktree_gitdir(&wt);
    let marker: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read hydrated marker");
    assert!(
        !marker.ecosystem_hashes.contains_key("packages/a:js"),
        "unsatisfied target's cache hash must be invalidated in grove-hydrated.json"
    );
}

#[test]
fn committing_npm_backup_recovery_clears_stale_pnpm_cache_hash() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"crash-commit\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"crash-commit\",\"lockfileVersion\":3}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@cc/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n",
        "ui pnpm lockfile",
    );

    let wt = repo.add_worktree("wt-crash-commit", "feat/crash-commit");
    let bin_dir = home_tmp.path().join("crash-commit-bin");
    let pnpm_log = home_tmp.path().join("crash-commit-pnpm.log");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\nmkdir -p '{wt}/node_modules'\necho root-ok > '{wt}/node_modules/root.txt'\nexit 0\n",
            wt = wt.display(),
        ),
    );
    write_executable(
        &bin_dir,
        "pnpm",
        &format!(
            "#!/bin/sh\nset -e\necho pnpm-run >> '{}'\nmkdir -p node_modules\necho pnpm-tree > node_modules/pnpm-marker.txt\nexit 0\n",
            pnpm_log.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "crash-commit-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec![".".to_string(), "packages/ui".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. Initial hydrate populates both `.` (npm) and `packages/ui` (pnpm) and caches both hashes.
    let out1 = run_hydrate(&opts).expect("initial hydrate");
    assert!(out1.failed_ecosystems.is_empty());
    assert_eq!(fs::read_to_string(&pnpm_log).unwrap().lines().count(), 1);

    let gitdir = worktree_gitdir(&wt);
    let marker_before: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read marker after run 1");
    assert!(marker_before
        .ecosystem_hashes
        .contains_key("packages/ui:js"));

    // 2. Simulate a hard stop (SIGKILL / power loss) immediately after `ActiveNpmBackup` wrote
    //    `phase: "committing"` to `grove-npm-backup.json` and before peer marker invalidation:
    //    - Move the real pnpm `packages/ui/node_modules` into the sibling backup dir,
    //    - Leave an npm-created `packages/ui/node_modules` on disk (matching recorded paths!),
    //    - Keep the stale `packages/ui:js` hash still present in `grove-hydrated.json`.
    let wt_parent = wt.parent().unwrap();
    let backup_dir = wt_parent.join(".grove-npm-backup-999999-cafe01");
    fs::create_dir_all(&backup_dir).unwrap();
    fs::rename(wt.join("packages/ui/node_modules"), backup_dir.join("0")).unwrap();
    fs::create_dir_all(wt.join("packages/ui/node_modules")).unwrap();
    fs::write(
        wt.join("packages/ui/node_modules/npm-created.txt"),
        "from-npm\n",
    )
    .unwrap();
    let journal = NpmBackupJournal {
        version: STATE_SCHEMA_VERSION,
        phase: NpmBackupPhase::Committing,
        backup_dir: backup_dir.to_string_lossy().into_owned(),
        entries: vec![NpmBackupEntry {
            rel_path: "packages/ui/node_modules".to_string(),
            backup_name: "0".to_string(),
        }],
    };
    write_json_atomic(&gitdir.join("grove-npm-backup.json"), &journal, 0o600).unwrap();

    // 3. Reconfigure `hydrate.dirs` to select ONLY `packages/ui` (the pnpm target). Recovery of
    //    the `Committing` journal MUST clear the stale `packages/ui:js` hash BEFORE removing the
    //    backup so this run does NOT take a false pnpm cache hit on the npm-created tree!
    enroll_repo(
        &home,
        &repo,
        "crash-commit-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["packages/ui".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let out2 = run_hydrate(&opts).expect("hydrate selecting only pnpm target after crash");
    assert!(out2.failed_ecosystems.is_empty());
    assert_eq!(
        out2.hydrated_ecosystems,
        vec!["packages/ui:js".to_string()],
        "pnpm target MUST NOT take a cache hit after recovering a Committing npm backup journal"
    );
    assert_eq!(
        fs::read_to_string(&pnpm_log).unwrap().lines().count(),
        2,
        "pnpm must re-run after Committing npm backup recovery"
    );
    assert_eq!(
        fs::read_to_string(wt.join("packages/ui/node_modules/pnpm-marker.txt")).unwrap(),
        "pnpm-tree\n",
        "pnpm dependencies must be reinstalled"
    );
    assert!(!gitdir.join("grove-npm-backup.json").exists());
    assert!(!backup_dir.exists());
}

#[test]
fn git_post_checkout_on_switch_false_compares_promoted_npm_fingerprints_without_resolver() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"promo-sw\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"promo-sw\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@promo/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/ui/package-lock.json",
        "{\"name\":\"@promo/ui\",\"lockfileVersion\":3,\"rev\":\"UI1\"}\n",
        "ui lockfile",
    );

    let wt = repo.add_worktree("wt-promo-sw", "feat/promo-sw");
    let prefix = home_tmp.path().join("promo-sw-prefix");
    let bin_dir = prefix.join("bin");
    let npm_log = home_tmp.path().join("promo-sw-npm.log");
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{log}'\nmkdir -p '{wt}/node_modules' '{wt}/packages/ui/node_modules'\necho ok > '{wt}/node_modules/ok.txt'\nexit 0\n",
            log = npm_log.display(),
            wt = wt.display(),
        ),
    );

    let mut extra_bins = vec![bin_dir.clone()];
    let real_node_dir = find_real_npm_with_map_workspaces()
        .map(|(_, node_bin, _)| node_bin.parent().unwrap().to_path_buf());
    if let Some(ref node_dir) = real_node_dir {
        extra_bins.push(node_dir.clone());
    }

    enroll_repo(
        &home,
        &repo,
        "promo-sw-0001",
        extra_bins,
        HydrateConfigPatch {
            dirs: Some(vec!["packages/ui".to_string()]),
            on_switch: Some(false),
            post_checkout_timeout_secs: Some(2),
            ..HydrateConfigPatch::default()
        },
    );

    let mut path_entries: Vec<&Path> = vec![bin_dir.as_path()];
    if let Some(ref node_dir) = real_node_dir {
        path_entries.push(node_dir.as_path());
    }
    path_entries.push(Path::new("/usr/bin"));
    path_entries.push(Path::new("/bin"));
    let new_path = std::env::join_paths(path_entries).expect("join PATH");
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    // 1. Initial hydrate installs `packages/ui` promoted to worktree root `.`.
    let out1 = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("initial promoted hydrate");
    assert_eq!(out1.hydrated_ecosystems, vec!["packages/ui:js".to_string()]);
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 1);

    // Install a sentinel `@npmcli/map-workspaces` next to `npm` so any attempt to invoke
    // the resolver during branch-switch skip is caught immediately.
    let mapper_started = home_tmp.path().join("promo-sw-mapper-started.txt");
    if real_node_dir.is_some() {
        let mw_dir = prefix.join("lib/node_modules/npm/node_modules/@npmcli/map-workspaces");
        fs::create_dir_all(&mw_dir).unwrap();
        fs::write(
            mw_dir.join("package.json"),
            "{\"name\":\"@npmcli/map-workspaces\",\"main\":\"index.js\"}\n",
        )
        .unwrap();
        fs::write(
            mw_dir.join("index.js"),
            format!(
                "const fs = require('fs');\nmodule.exports = async () => {{\n  fs.writeFileSync({}, 'started\\n');\n  await new Promise((r) => setTimeout(r, 15000));\n  return new Map();\n}};\n",
                serde_json::to_string(&mapper_started.to_string_lossy()).unwrap(),
            ),
        )
        .unwrap();
    }

    // 2. Switch to another commit with IDENTICAL manifests/lockfiles -> MUST NOT emit a
    //    false "lockfile changed on branch switch" warning and MUST NOT spawn the resolver.
    let head1 = git_ok(&wt, &["rev-parse", "HEAD"]);
    repo.commit_file("README.md", "docs only\n", "docs-only commit");
    git_ok(&wt, &["merge", "--ff-only", "main"]);
    let head2 = git_ok(&wt, &["rev-parse", "HEAD"]);

    let out_same = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((head1, head2.clone(), "1".to_string())),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("on_switch=false with identical manifests on promoted workspace");
    assert!(!out_same.timed_out);
    assert!(
        !mapper_started.exists(),
        "resolver must NOT be invoked on on_switch=false"
    );
    assert!(
        !out_same
            .warnings
            .iter()
            .any(|w| w.contains("lockfile changed on branch switch")),
        "identical manifests on promoted workspace must NOT emit false lockfile warning; warnings={:?}",
        out_same.warnings
    );

    // 3. Switch to a commit where the governing ROOT `package-lock.json` changed -> MUST emit
    //    the advisory warning, STILL without spawning the resolver!
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"promo-sw\",\"lockfileVersion\":3,\"rev\":\"B\"}\n",
        "root lockfile rev B",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);
    let head3 = git_ok(&wt, &["rev-parse", "HEAD"]);

    let out_changed = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: Some((head2, head3, "1".to_string())),
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("on_switch=false with changed root lockfile on promoted workspace");
    assert!(!out_changed.timed_out);
    assert!(
        !mapper_started.exists(),
        "resolver must STILL NOT be invoked when root lockfile changed under on_switch=false"
    );
    assert!(
        out_changed
            .warnings
            .iter()
            .any(|w| w.contains("lockfile changed on branch switch")),
        "changed root lockfile must emit advisory warning; warnings={:?}",
        out_changed.warnings
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 1);
}

#[test]
fn hydrate_revalidates_cached_npm_target_when_earlier_installer_mutates_root_manifest() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\ntools/prep/node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "tools/prep/package.json",
        "{\"name\":\"prep\",\"version\":\"1.0.0\"}\n",
        "prep package.json",
    );
    repo.commit_file(
        "tools/prep/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nrev: 1\n",
        "prep lockfile rev 1",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"reval-root\",\"private\":true,\"workspaces\":[\"packages/ui\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"reval-root\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );
    repo.commit_file(
        "packages/ui/package.json",
        "{\"name\":\"@reval/ui\",\"version\":\"1.0.0\"}\n",
        "ui package.json",
    );
    repo.commit_file(
        "packages/api/package.json",
        "{\"name\":\"@reval/api\",\"version\":\"1.0.0\"}\n",
        "api package.json",
    );

    let wt = repo.add_worktree("wt-reval-npm", "feat/reval-npm");
    let bin_dir = home_tmp.path().join("reval-npm-bin");
    let npm_log = home_tmp.path().join("reval-npm.log");
    let prep_mode = home_tmp.path().join("reval-prep-mode.txt");
    fs::write(&prep_mode, "noop\n").unwrap();

    // Fake `pnpm` for `tools/prep`: in `noop` mode leaves root untouched; in `mutate` mode
    // updates root `package.json` and `package-lock.json` to rev B.
    write_executable(
        &bin_dir,
        "pnpm",
        &format!(
            "#!/bin/sh\nset -e\nmkdir -p node_modules\necho prep-ok > node_modules/prep.txt\nmode=$(cat '{mode}')\nif [ \"$mode\" = 'mutate' ]; then\n  printf '%s\\n' '{{\"name\":\"reval-root\",\"private\":true,\"workspaces\":[\"packages/ui\",\"packages/api\"]}}' > '{wt}/package.json'\n  printf '%s\\n' '{{\"name\":\"reval-root\",\"lockfileVersion\":3,\"rev\":\"B\"}}' > '{wt}/package-lock.json'\nfi\nexit 0\n",
            mode = prep_mode.display(),
            wt = wt.display(),
        ),
    );
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{log}'\nmkdir -p '{wt}/node_modules'\ncp '{wt}/package-lock.json' '{wt}/node_modules/installed-lock.json'\nexit 0\n",
            log = npm_log.display(),
            wt = wt.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "reval-npm-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["tools/prep".to_string(), ".".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. Initial hydrate caches both `tools/prep:js` and `.:js` (at rev A).
    let out1 = run_hydrate(&opts).expect("initial hydrate");
    assert!(out1.failed_ecosystems.is_empty());
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 1);
    assert!(
        fs::read_to_string(wt.join("node_modules/installed-lock.json"))
            .unwrap()
            .contains("\"rev\":\"A\"")
    );

    // 2. Make ONLY `tools/prep` stale while `prep_mode = noop` -> cached root npm target MUST
    //    preserve its cache hit (npm NOT invoked).
    repo.commit_file(
        "tools/prep/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nrev: 2\n",
        "prep lockfile rev 2",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out2 = run_hydrate(&opts).expect("hydrate with non-mutating prep");
    assert!(out2.failed_ecosystems.is_empty());
    assert_eq!(out2.hydrated_ecosystems, vec!["tools/prep:js".to_string()]);
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        1,
        "unchanged root npm target must keep its cache hit when prep does not touch root inputs"
    );

    // 3. Make ONLY `tools/prep` stale while `prep_mode = mutate` -> `tools/prep` edits root
    //    `package.json` and `package-lock.json` to rev B; Grove MUST revalidate the cached
    //    root npm target and re-install it instead of leaving it silently cached at rev A!
    fs::write(&prep_mode, "mutate\n").unwrap();
    repo.commit_file(
        "tools/prep/pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nrev: 3\n",
        "prep lockfile rev 3",
    );
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    let out3 = run_hydrate(&opts).expect("hydrate with mutating prep");
    assert!(
        out3.failed_ecosystems.is_empty(),
        "unexpected failures: {:?}",
        out3.failed_ecosystems
    );
    assert!(
        out3.hydrated_ecosystems.contains(&".:js".to_string()),
        "cached root npm target must be revalidated and re-installed after tools/prep mutated root manifest/lockfile; hydrated={:?}",
        out3.hydrated_ecosystems
    );
    assert_eq!(
        fs::read_to_string(&npm_log).unwrap().lines().count(),
        2,
        "root npm target must re-run after its inputs changed"
    );
    assert!(
        fs::read_to_string(wt.join("node_modules/installed-lock.json"))
            .unwrap()
            .contains("\"rev\":\"B\""),
        "root node_modules must reflect the updated rev B lockfile"
    );
}

#[test]
fn hydrate_does_not_restore_cleared_same_root_npm_peer_hash_when_tree_changes() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        "node_modules/\npackages/*/node_modules/\n.env.local\n",
        "gitignore",
    );
    repo.commit_file(
        "package.json",
        "{\"name\":\"peer-tree\",\"private\":true,\"workspaces\":[\"packages/*\"]}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"peer-tree\",\"lockfileVersion\":3,\"rev\":\"R1\"}\n",
        "root lockfile",
    );
    repo.commit_file(
        "packages/a/package.json",
        "{\"name\":\"@peer/a\",\"version\":\"1.0.0\"}\n",
        "a package.json",
    );
    repo.commit_file(
        "packages/a/package-lock.json",
        "{\"name\":\"@peer/a\",\"lockfileVersion\":3,\"rev\":\"A1\"}\n",
        "a lockfile",
    );
    repo.commit_file(
        "packages/b/package.json",
        "{\"name\":\"@peer/b\",\"version\":\"1.0.0\"}\n",
        "b package.json",
    );
    repo.commit_file(
        "packages/b/package-lock.json",
        "{\"name\":\"@peer/b\",\"lockfileVersion\":3,\"rev\":\"B1\"}\n",
        "b lockfile",
    );

    let wt = repo.add_worktree("wt-peer-tree", "feat/peer-tree");
    let bin_dir = home_tmp.path().join("peer-tree-bin");
    // Both `packages/a` and `packages/b` share effective root `.` and BOTH create root
    // `node_modules` (so neither leaves any recorded path missing!), EXCEPT `packages/a` and
    // `packages/b` write DIFFERENT contents into `node_modules/dep.txt`.
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\nbase=$(basename \"$PWD\")\nmkdir -p '{wt}/node_modules'\necho \"from-$base\" > '{wt}/node_modules/dep.txt'\nexit 0\n",
            wt = wt.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "peer-tree-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch {
            dirs: Some(vec!["packages/a".to_string(), "packages/b".to_string()]),
            ..HydrateConfigPatch::default()
        },
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let out = run_hydrate(&HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    })
    .expect("overlapping same-root installs with changing tree must terminate cleanly");

    // Because each install changes `node_modules/dep.txt`, `commit()` clears the peer's hash
    // on disk and the success-path marker write MUST NOT restore that cleared hash!
    assert!(
        out.failed_ecosystems
            .iter()
            .any(|(k, _)| k == "packages/a:js"),
        "conflicting same-root peer whose tree changed must not silently pass as cached; failed={:?}",
        out.failed_ecosystems
    );
    let gitdir = worktree_gitdir(&wt);
    let marker: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read hydrated marker");
    assert!(
        !marker.ecosystem_hashes.contains_key("packages/a:js"),
        "success-path marker write must NOT restore packages/a:js hash that commit() cleared; hashes={:?}",
        marker.ecosystem_hashes
    );
}

#[test]
fn hydrate_does_not_cache_npm_lockfile_mutated_by_its_own_postinstall() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "node_modules/\n.env.local\n", "gitignore");
    repo.commit_file(
        "package.json",
        "{\"name\":\"self-mutate\",\"version\":\"1.0.0\"}\n",
        "root package.json",
    );
    repo.commit_file(
        "package-lock.json",
        "{\"name\":\"self-mutate\",\"lockfileVersion\":3,\"rev\":\"A\"}\n",
        "root lockfile rev A",
    );

    let wt = repo.add_worktree("wt-self-mutate", "feat/self-mutate");
    let bin_dir = home_tmp.path().join("self-mutate-bin");
    let npm_log = home_tmp.path().join("self-mutate-npm.log");
    // Fake `npm ci`: installs deps from whatever lockfile was present at start, and its
    // `postinstall` rewrites `package-lock.json` from rev A to rev B.
    write_executable(
        &bin_dir,
        "npm",
        &format!(
            "#!/bin/sh\nset -e\necho run >> '{log}'\nmkdir -p node_modules\ncp package-lock.json node_modules/installed-from.json\nprintf '%s\\n' '{{\"name\":\"self-mutate\",\"lockfileVersion\":3,\"rev\":\"B\"}}' > package-lock.json\nexit 0\n",
            log = npm_log.display(),
        ),
    );

    enroll_repo(
        &home,
        &repo,
        "self-mutate-0001",
        vec![bin_dir.clone()],
        HydrateConfigPatch::default(),
    );

    let new_path = base_path_with(&bin_dir);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);

    let opts = HydrateOptions {
        target_path: Some(wt.clone()),
        global_repo: None,
        quiet: true,
        git_post_checkout: None,
        session_start: false,
        trust: false,
        allow_dirty: false,
    };

    // 1. First hydrate succeeds (installing rev A deps while postinstall writes rev B),
    //    records installed_paths, warns, and MUST NOT cache rev B's hash in grove-hydrated.json!
    let out1 = run_hydrate(&opts).expect("first hydrate with self-mutating postinstall");
    assert!(out1.failed_ecosystems.is_empty());
    assert_eq!(out1.hydrated_ecosystems, vec![".:js".to_string()]);
    assert!(
        out1.warnings
            .iter()
            .any(|w| w.contains("modified its own manifest or lockfile")),
        "expected warning when installer mutates its own lockfile; warnings={:?}",
        out1.warnings
    );
    assert!(
        fs::read_to_string(wt.join("node_modules/installed-from.json"))
            .unwrap()
            .contains("\"rev\":\"A\"")
    );
    let gitdir = worktree_gitdir(&wt);
    let marker1: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read hydrated marker");
    assert!(
        !marker1.ecosystem_hashes.contains_key(".:js"),
        "rev B lockfile mutated by npm postinstall must NOT be cached beside rev A deps; hashes={:?}",
        marker1.ecosystem_hashes
    );
    assert!(
        marker1
            .installed_paths
            .get(".:js")
            .is_some_and(|paths| paths.iter().any(|p| p == "node_modules")),
        "successful install must still record installed_paths: {:?}",
        marker1.installed_paths
    );

    // 2. Subsequent `grove hydrate --allow-dirty` MUST NOT falsely skip npm! It runs npm
    //    against rev B (which now leaves rev B unchanged) and caches rev B once installed.
    let out2 = run_hydrate(&HydrateOptions {
        allow_dirty: true,
        ..opts
    })
    .expect("second hydrate --allow-dirty must not falsely skip npm");
    assert!(out2.failed_ecosystems.is_empty());
    assert_eq!(
        out2.hydrated_ecosystems,
        vec![".:js".to_string()],
        "second hydrate must re-run npm instead of falsely cache-hitting rev B"
    );
    assert_eq!(fs::read_to_string(&npm_log).unwrap().lines().count(), 2);
    assert!(
        fs::read_to_string(wt.join("node_modules/installed-from.json"))
            .unwrap()
            .contains("\"rev\":\"B\"")
    );
    let marker2: HydratedMarker =
        read_json(&gitdir.join("grove-hydrated.json")).expect("read updated hydrated marker");
    assert!(
        marker2.ecosystem_hashes.contains_key(".:js"),
        "once npm runs against rev B without changing it, rev B should be cached"
    );
}

#[test]
fn hook_dead_quarantine_rollback_respects_hydration_budget_and_recovers_when_unlocked() {
    use grove::config::QuarantineMode;
    use grove::quarantine::enter_quarantine;

    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let wt = repo.add_worktree("wt-hook-quar", "feat/hook-quar");
    let gitdir = worktree_gitdir(&wt);
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);
    let git = GitRunner::new();

    enroll_repo(
        &home,
        &repo,
        "hook-quar-0001",
        Vec::new(),
        HydrateConfigPatch {
            post_checkout_timeout_secs: Some(1),
            session_start_timeout_secs: Some(1),
            ..HydrateConfigPatch::default()
        },
    );

    let mut aq = enter_quarantine(
        &home,
        &git,
        "hook-quar-0001",
        &wt,
        &gitdir,
        QuarantineMode::Sync,
        true,
    )
    .expect("enter quarantine");
    aq.record.pid = 999_991;
    aq.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq.record_path, &aq.record, 0o600).expect("write dead-pid quarantine");

    // Hold `worktree.lock` on a separate LockManager across the 1s hook budget.
    let peer_locks = LockManager::new(home.locks_dir());
    let held_lock = peer_locks
        .acquire_worktree_path(&gitdir, None)
        .expect("peer acquire worktree.lock");

    let run_hook = |post_checkout: bool, session_start: bool| {
        let mut stdin = std::io::Cursor::new(Vec::<u8>::new());
        let mut stderr = Vec::<u8>::new();
        run_hydrate_with_overrides(
            &HydrateOptions {
                target_path: Some(wt.clone()),
                global_repo: None,
                quiet: true,
                git_post_checkout: post_checkout.then(|| {
                    (
                        "0000000000000000000000000000000000000000".to_string(),
                        head.clone(),
                        "1".to_string(),
                    )
                }),
                session_start,
                trust: false,
                allow_dirty: false,
            },
            false,
            &mut stdin,
            &mut stderr,
            HydrateRunOverrides {
                grove_home: Some(home.root.as_path()),
                path_env: None,
                before_npm_workspace_resolve: None,
                after_install: None,
                after_trust_evaluation: None,
            },
        )
    };

    // 1. `--git-post-checkout` defers cleanly at the 1s budget instead of blocking indefinitely.
    let started_pc = Instant::now();
    let out_pc = run_hook(true, false).expect("post-checkout hook must return Ok on timeout");
    let elapsed_pc = started_pc.elapsed();
    assert!(
        elapsed_pc >= Duration::from_millis(900) && elapsed_pc < Duration::from_secs(3),
        "post-checkout dead-quarantine lock wait must be bounded by 1s budget, elapsed={elapsed_pc:?}"
    );
    assert!(out_pc.timed_out, "expected timed_out=true");
    assert!(!out_pc.trust_evaluated);
    assert!(!out_pc.is_pass_through_skip);
    assert!(aq.record_path.is_file(), "quarantine must remain intact");
    assert!(
        !wt.exists(),
        "worktree must remain quarantined while locked"
    );

    // 2. `--session-start` also bounds its lock wait by `session_start_timeout_secs`.
    let started_ss = Instant::now();
    let out_ss = run_hook(false, true).expect("session-start hook must return Ok on timeout");
    let elapsed_ss = started_ss.elapsed();
    assert!(
        elapsed_ss >= Duration::from_millis(900) && elapsed_ss < Duration::from_secs(3),
        "session-start dead-quarantine lock wait must be bounded by 1s budget, elapsed={elapsed_ss:?}"
    );
    assert!(
        out_ss.timed_out,
        "expected timed_out=true for session-start"
    );
    assert!(!out_ss.trust_evaluated);

    // 3. Once the lock is released, hook recovery rolls back the dead-PID quarantine and proceeds.
    drop(held_lock);
    let out_recovered = run_hook(true, false).expect("hook recovery succeeds once lock free");
    assert!(!out_recovered.timed_out);
    assert!(wt.is_dir(), "worktree must be restored once lock is free");
    assert!(
        !aq.record_path.exists(),
        "quarantine record must be cleaned up after recovery"
    );
    assert!(
        out_recovered
            .warnings
            .iter()
            .any(|w| w.contains("rolled back interrupted dead-PID quarantine")),
        "expected rollback warning, got: {:?}",
        out_recovered.warnings
    );
}

/// Reads `untrusted_pr` from `<gitdir>/grove-start.json`; `None` when no marker exists.
fn recorded_untrusted_pr(gitdir: &Path) -> Option<bool> {
    let raw = fs::read_to_string(gitdir.join("grove-start.json")).ok()?;
    let marker: serde_json::Value = serde_json::from_str(&raw).expect("parse grove-start.json");
    Some(marker["untrusted_pr"].as_bool().unwrap_or(false))
}

/// Declining `--trust` on a marker-free PR checkout must still record the PR flag. Otherwise the
/// PR commit, once pushed to a trusted remote branch with the PR signals gone, evaluates as Full Trust.
#[test]
fn declined_trust_prompt_keeps_the_untrusted_pr_flag() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\nnode_modules/\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    fs::write(repo.path.join(".env"), "API_KEY=super-secret\n").expect("write main .env");

    let wt = repo.add_worktree("wt-declined", "pr-declined");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-declined.github-pr-owner-number",
            "evil:7",
        ],
    );
    let gitdir = worktree_gitdir(&wt);
    assert_eq!(recorded_untrusted_pr(&gitdir), None, "no marker yet");

    let fake_bin = home_tmp.path().join("bin-declined");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "declined-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    {
        let _env = EnvGuard::set(&[
            ("GROVE_HOME", Some(home.root.as_os_str())),
            ("PATH", Some(&new_path)),
        ]);
        let mut input = std::io::Cursor::new(b"no\n".to_vec());
        let mut output = Vec::new();
        let err = run_hydrate_with_io(
            &HydrateOptions {
                target_path: Some(wt.clone()),
                global_repo: None,
                quiet: true,
                git_post_checkout: None,
                session_start: false,
                trust: true,
                allow_dirty: false,
            },
            true,
            &mut input,
            &mut output,
        )
        .expect_err("declined confirmation must refuse");
        assert!(matches!(err, GroveError::TrustRefusal(_)), "got {err}");
    }
    assert_eq!(
        recorded_untrusted_pr(&gitdir),
        Some(true),
        "a declined prompt must still persist the observed PR flag"
    );
    assert!(
        !gitdir.join("grove-trusted.json").exists(),
        "a declined prompt must not write a trust receipt"
    );

    // The PR signals disappear and the commit reaches a trusted remote branch.
    git_ok(
        &wt,
        &[
            "config",
            "--unset",
            "branch.pr-declined.github-pr-owner-number",
        ],
    );
    git_ok(&wt, &["push", "origin", "HEAD:refs/heads/laundered"]);
    git_ok(&wt, &["fetch", "origin"]);
    let after = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate"])
        .output()
        .expect("run grove hydrate");
    assert_eq!(
        after.status.code(),
        Some(10),
        "declined PR flag must stay sticky, stderr={}",
        String::from_utf8_lossy(&after.stderr)
    );
    assert!(!wt.join(".env").exists(), "secrets must NOT be copied");
}

/// A hook run that returns early (file checkout, or an in-progress Git operation) after it
/// evaluates a marker-free PR checkout as untrusted must record the PR flag, or the same
/// laundering through a trusted remote branch works.
#[test]
fn skip_paths_record_the_untrusted_pr_flag_they_evaluated() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\nnode_modules/\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    fs::write(repo.path.join(".env"), "API_KEY=super-secret\n").expect("write main .env");
    // A saved original hook makes the skip path evaluate trust instead of assuming Full Trust.
    let hooks_dir = repo.common_dir().join("hooks");
    write_executable(
        &hooks_dir,
        "post-checkout.grove-orig",
        "#!/bin/sh\nexit 0\n",
    );

    let fake_bin = home_tmp.path().join("bin-skip");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "skip-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);

    for (label, in_progress) in [("file-checkout", false), ("in-progress-op", true)] {
        let branch = format!("pr-skip-{label}");
        let wt = repo.add_worktree(&format!("wt-skip-{label}"), &branch);
        // A per-label file keeps the two commits distinct even within the same second. Equal
        // commits would make the second one reachable from the first one's trusted remote branch.
        fs::write(wt.join(format!("pr-{label}.txt")), "external pr change\n")
            .expect("write pr file");
        git_ok(&wt, &["add", "."]);
        git_ok(
            &wt,
            &["commit", "-m", &format!("external pr commit {label}")],
        );
        let config_key = format!("branch.{branch}.github-pr-owner-number");
        git_ok(&wt, &["config", &config_key, "evil:7"]);
        let gitdir = worktree_gitdir(&wt);
        let head = git_ok(&wt, &["rev-parse", "HEAD"]);
        if in_progress {
            fs::create_dir_all(gitdir.join("rebase-merge")).expect("fake in-progress rebase");
        }
        let flag = if in_progress { "1" } else { "0" };
        let hook = AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(&wt)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args([
                "hydrate",
                "--quiet",
                "--git-post-checkout",
                &head,
                &head,
                flag,
            ])
            .output()
            .expect("run hook hydrate");
        assert!(hook.status.success(), "{label}: hook must exit 0");
        assert_eq!(
            recorded_untrusted_pr(&gitdir),
            Some(true),
            "{label}: the skip path must record the PR flag it evaluated"
        );

        if in_progress {
            fs::remove_dir_all(gitdir.join("rebase-merge")).expect("clear fake rebase");
        }
        git_ok(&wt, &["config", "--unset", &config_key]);
        git_ok(
            &wt,
            &[
                "push",
                "origin",
                &format!("HEAD:refs/heads/laundered-{label}"),
            ],
        );
        git_ok(&wt, &["fetch", "origin"]);
        let after = AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(&wt)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args(["hydrate"])
            .output()
            .expect("run grove hydrate");
        assert_eq!(
            after.status.code(),
            Some(10),
            "{label}: recorded PR flag must stay sticky, stderr={}",
            String::from_utf8_lossy(&after.stderr)
        );
        assert!(
            !wt.join(".env").exists(),
            "{label}: secrets must NOT be copied"
        );
    }
}

/// The primary checkout returns before the regular start-marker update, so it must record the PR
/// flag itself, and an ordinary unverified primary must stay unflagged.
#[test]
fn primary_checkout_records_the_untrusted_pr_flag_it_evaluated() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\nnode_modules/\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let fake_bin = home_tmp.path().join("bin-primary");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "primary-pr-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let hydrate = || {
        AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(&repo.path)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args(["hydrate"])
            .output()
            .expect("run grove hydrate")
    };
    let gitdir = worktree_gitdir(&repo.path);

    // A primary on the baseline is Full Trust and stays unflagged.
    assert_eq!(hydrate().status.code(), Some(0));
    assert_eq!(recorded_untrusted_pr(&gitdir), None);

    // A PR commit on the primary evaluates as an untrusted PR and records the flag.
    repo.git(&["checkout", "-b", "pr-primary"]);
    fs::write(repo.path.join("pr.txt"), "external pr change\n").expect("write pr file");
    repo.git(&["add", "pr.txt"]);
    repo.git(&["commit", "-m", "external pr commit"]);
    repo.git(&[
        "config",
        "branch.pr-primary.github-pr-owner-number",
        "evil:7",
    ]);
    assert_eq!(hydrate().status.code(), Some(10));
    assert_eq!(recorded_untrusted_pr(&gitdir), Some(true));

    // The PR signals disappear and the commit reaches a trusted remote branch.
    repo.git(&[
        "config",
        "--unset",
        "branch.pr-primary.github-pr-owner-number",
    ]);
    repo.git(&["push", "origin", "HEAD:refs/heads/laundered"]);
    repo.git(&["fetch", "origin"]);
    assert_eq!(
        hydrate().status.code(),
        Some(10),
        "primary PR flag must stay sticky"
    );
}

/// A primary checkout that evaluates as an untrusted PR must record the flag before the baseline
/// `.grove.toml` loads, or a config that does not parse skips the write.
#[test]
fn primary_checkout_records_the_pr_flag_before_a_bad_baseline_config_fails() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.commit_file(".grove.toml", "[ports\n", "unparseable grove config");
    repo.git(&["push", "origin", "main"]);
    let fake_bin = home_tmp.path().join("bin-primary-bad-config");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "primary-bad-config-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    repo.git(&["checkout", "-b", "pr-primary-bad"]);
    fs::write(repo.path.join("pr.txt"), "external pr change\n").expect("write pr file");
    repo.git(&["add", "pr.txt"]);
    repo.git(&["commit", "-m", "external pr commit"]);
    repo.git(&[
        "config",
        "branch.pr-primary-bad.github-pr-owner-number",
        "evil:7",
    ]);
    let out = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args(["hydrate"])
        .output()
        .expect("run grove hydrate");
    // An untrusted-PR primary exits 10 on its own, so a different failure code shows the config
    // error is what ended the run, which is the case where the flag could be lost.
    assert!(
        !out.status.success() && out.status.code() != Some(10),
        "the unparseable config must fail the run with its own error, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        recorded_untrusted_pr(&worktree_gitdir(&repo.path)),
        Some(true),
        "the PR flag must be stored before the config error, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A linked worktree whose deadline expires right after trust evaluation returns early, and it
/// must still record the PR flag it observed, or a later hydrate reads the commit as trusted.
#[test]
fn deadline_after_trust_evaluation_still_records_the_untrusted_pr_flag() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let wt = repo.add_worktree("wt-deadline", "pr-deadline");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-deadline.github-pr-owner-number",
            "evil:7",
        ],
    );
    let gitdir = worktree_gitdir(&wt);
    assert_eq!(recorded_untrusted_pr(&gitdir), None, "no marker yet");
    let fake_bin = home_tmp.path().join("bin-deadline");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "deadline-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let mut expire_deadline = |deadline: &mut Instant| *deadline = Instant::now();
    let mut input = std::io::Cursor::new(Vec::<u8>::new());
    let mut output = Vec::<u8>::new();
    let outcome = run_hydrate_with_overrides(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: false,
            allow_dirty: false,
        },
        false,
        &mut input,
        &mut output,
        HydrateRunOverrides {
            grove_home: Some(home.root.as_path()),
            path_env: Some(new_path.as_os_str()),
            before_npm_workspace_resolve: None,
            after_install: None,
            after_trust_evaluation: Some(&mut expire_deadline),
        },
    )
    .expect("a deadline expiry returns an outcome");
    assert!(outcome.timed_out, "the run must stop on the deadline");
    assert_eq!(
        recorded_untrusted_pr(&gitdir),
        Some(true),
        "the PR flag observed before the deadline must be recorded"
    );
}

/// `--trust` without a TTY is refused before any prompt. The refusal must keep the PR flag too.
#[test]
fn non_tty_trust_refusal_keeps_the_untrusted_pr_flag() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let wt = repo.add_worktree("wt-non-tty", "pr-non-tty");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-non-tty.github-pr-owner-number",
            "evil:7",
        ],
    );
    let fake_bin = home_tmp.path().join("bin-non-tty");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "non-tty-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);
    let mut input = std::io::Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    let err = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: true,
            allow_dirty: false,
        },
        false,
        &mut input,
        &mut output,
    )
    .expect_err("non-TTY --trust must refuse");
    assert!(matches!(err, GroveError::TrustRefusal(_)), "got {err}");
    assert_eq!(
        recorded_untrusted_pr(&worktree_gitdir(&wt)),
        Some(true),
        "a non-TTY refusal must still persist the observed PR flag"
    );
}

/// A stopped rebase leaves HEAD detached at a commit no ref reaches, which evaluates as an
/// untrusted PR even on the developer's own branch. The skip path must not turn that transient
/// state into the permanent flag, and must record the same state under an operation that does
/// not detach HEAD.
#[test]
fn skip_path_does_not_flag_a_detached_head_during_an_in_progress_operation() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    write_executable(
        &repo.common_dir().join("hooks"),
        "post-checkout.grove-orig",
        "#!/bin/sh\nexit 0\n",
    );
    let wt = repo.add_worktree("wt-rebase", "feat/rebase");
    git_ok(&wt, &["checkout", "--detach"]);
    // A rebase moves HEAD with a `rebase (pick)` reflog entry, which lineage does not trust until
    // the rebase finishes.
    let rewritten = git_ok(
        &wt,
        &[
            "commit-tree",
            "HEAD^{tree}",
            "-p",
            "HEAD",
            "-m",
            "rewritten commit",
        ],
    );
    git_ok(
        &wt,
        &[
            "update-ref",
            "-m",
            "rebase (pick): rewritten commit",
            "HEAD",
            &rewritten,
        ],
    );
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);
    let gitdir = worktree_gitdir(&wt);

    let fake_bin = home_tmp.path().join("bin-rebase");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "rebase-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let hook = || {
        let out = AssertCommand::cargo_bin("grove")
            .expect("grove binary")
            .current_dir(&wt)
            .env("GROVE_HOME", &home.root)
            .env("PATH", &new_path)
            .args([
                "hydrate",
                "--quiet",
                "--git-post-checkout",
                &head,
                &head,
                "0",
            ])
            .output()
            .expect("run hook hydrate");
        assert!(out.status.success(), "hook must exit 0");
    };

    fs::create_dir_all(gitdir.join("rebase-merge")).expect("fake stopped rebase");
    hook();
    assert_eq!(
        recorded_untrusted_pr(&gitdir),
        None,
        "a detached HEAD mid-rebase must not become a permanent PR flag"
    );

    // A squash in progress does not detach HEAD, so it never exempts a PR evaluation.
    fs::remove_dir_all(gitdir.join("rebase-merge")).expect("finish fake rebase");
    fs::write(gitdir.join("SQUASH_MSG"), "squash\n").expect("fake squash in progress");
    hook();
    assert_eq!(
        recorded_untrusted_pr(&gitdir),
        Some(true),
        "the same detached state under a non-rebase operation is an untrusted PR and is recorded"
    );
}

/// With no saved original hook the skip path assumes nothing can chain, but it must still record
/// PR provenance, or a PR commit pushed to a trusted remote branch later reads as Full Trust.
#[test]
fn skip_path_records_the_untrusted_pr_flag_without_a_saved_hook() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let wt = repo.add_worktree("wt-no-hook", "pr-no-hook");
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-no-hook.github-pr-owner-number",
            "evil:7",
        ],
    );
    let fake_bin = home_tmp.path().join("bin-no-hook");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "no-hook-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);
    let hook = AssertCommand::cargo_bin("grove")
        .expect("grove binary")
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .env("PATH", &new_path)
        .args([
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            &head,
            &head,
            "0",
        ])
        .output()
        .expect("run hook hydrate");
    assert!(hook.status.success(), "hook must exit 0");
    assert_eq!(
        recorded_untrusted_pr(&worktree_gitdir(&wt)),
        Some(true),
        "the skip path must record the PR flag even with no saved hook"
    );
}

/// A confirmed `--trust` that then fails before the receipt exists (here, an unparsable committed
/// `.grove.toml`) must still keep the PR flag it observed.
#[test]
fn trust_confirmation_that_fails_before_the_receipt_keeps_the_untrusted_pr_flag() {
    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let wt = repo.add_worktree("wt-bad-toml", "pr-bad-toml");
    fs::write(wt.join(".grove.toml"), "version = [not toml\n").expect("write bad toml");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            "branch.pr-bad-toml.github-pr-owner-number",
            "evil:7",
        ],
    );
    let fake_bin = home_tmp.path().join("bin-bad-toml");
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        "bad-toml-repo-0001",
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);
    let mut input = std::io::Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    let res = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: None,
            session_start: false,
            trust: true,
            allow_dirty: false,
        },
        true,
        &mut input,
        &mut output,
    );
    assert!(res.is_err(), "an unparsable .grove.toml must fail --trust");
    let gitdir = worktree_gitdir(&wt);
    assert!(
        !gitdir.join("grove-trusted.json").exists(),
        "no receipt may exist"
    );
    assert_eq!(
        recorded_untrusted_pr(&gitdir),
        Some(true),
        "the observed PR flag must survive a --trust that fails before the receipt"
    );
}

/// Runs the no-saved-hook skip path on an untrusted PR commit after `prepare` breaks something
/// under the worktree's gitdir, and returns the `Unverified` reason it reports. `prepare` returns
/// false when it cannot break anything (a privileged runner ignores file modes), and the helper
/// then returns `None`.
fn no_hook_skip_path_reason(name: &str, prepare: impl FnOnce(&Path) -> bool) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;

    /// Restores the gitdir's mode so the temp dir can be removed even when an assertion fails.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let _lock = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let (home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");
    repo.commit_file(".gitignore", ".env\n", "gitignore");
    repo.git(&["push", "origin", "main"]);
    let branch = format!("pr-{name}");
    let wt = repo.add_worktree(&format!("wt-{name}"), &branch);
    fs::write(wt.join("pr.txt"), "external pr change\n").expect("write pr file");
    git_ok(&wt, &["add", "pr.txt"]);
    git_ok(&wt, &["commit", "-m", "external pr commit"]);
    git_ok(
        &wt,
        &[
            "config",
            &format!("branch.{branch}.github-pr-owner-number"),
            "evil:7",
        ],
    );
    let gitdir = worktree_gitdir(&wt);
    let fake_bin = home_tmp.path().join(format!("bin-{name}"));
    fs::create_dir_all(&fake_bin).expect("create fake bin");
    enroll_repo(
        &home,
        &repo,
        &format!("{name}-repo-0001"),
        vec![fake_bin.clone()],
        HydrateConfigPatch::default(),
    );
    let new_path = base_path_with(&fake_bin);
    let _env = EnvGuard::set(&[
        ("GROVE_HOME", Some(home.root.as_os_str())),
        ("PATH", Some(&new_path)),
    ]);
    let _restore = RestoreMode(gitdir.clone());
    if !prepare(&gitdir) {
        return None;
    }
    let head = git_ok(&wt, &["rev-parse", "HEAD"]);
    let mut input = std::io::Cursor::new(Vec::new());
    let mut output = Vec::new();
    let out = run_hydrate_with_io(
        &HydrateOptions {
            target_path: Some(wt.clone()),
            global_repo: None,
            quiet: true,
            git_post_checkout: Some((head.clone(), head, "0".to_string())),
            session_start: false,
            trust: false,
            allow_dirty: false,
        },
        false,
        &mut input,
        &mut output,
    )
    .expect("hook mode never errors");
    match out.trust_state {
        TrustState::Unverified { reason } => {
            // The hook caller prints the warnings, so a failure must reach them, not only the state.
            assert!(
                out.warnings.contains(&reason),
                "the failure must be reported in the warnings, got {:?}",
                out.warnings
            );
            Some(reason)
        }
        other => panic!("a failed evaluation must not read as trusted, got {other:?}"),
    }
}

/// With no saved hook, a skip path that cannot record PR provenance must say so through an
/// `Unverified` outcome instead of reporting Full Trust. A read-only gitdir lets the trust
/// classification succeed and fails only the provenance write.
#[test]
fn skip_path_without_a_saved_hook_reports_a_failed_provenance_write() {
    use std::os::unix::fs::PermissionsExt;

    let reason = no_hook_skip_path_reason("no-hook-write-fail", |gitdir| {
        fs::set_permissions(gitdir, fs::Permissions::from_mode(0o555))
            .expect("make gitdir read-only");
        // A privileged runner ignores the mode, so the write cannot be made to fail there.
        let writable = fs::File::create(gitdir.join("write-probe")).is_ok();
        let _ = fs::remove_file(gitdir.join("write-probe"));
        !writable
    });
    let Some(reason) = reason else { return };
    assert!(
        reason.contains("could not record PR provenance"),
        "expected the provenance write failure, got: {reason}"
    );
}

/// A marker path that is a directory fails the trust classification itself, before any write, and
/// that must not read as a failed provenance write.
#[test]
fn skip_path_without_a_saved_hook_reports_a_failed_classification_apart_from_a_failed_write() {
    let reason = no_hook_skip_path_reason("no-hook-classify-fail", |gitdir| {
        fs::create_dir(gitdir.join("grove-start.json")).expect("block the marker path");
        true
    })
    .expect("blocking the marker path works for every user");
    assert!(
        reason.contains("could not evaluate trust")
            && !reason.contains("could not record PR provenance"),
        "a classification failure must not read as a failed write, got: {reason}"
    );
}
