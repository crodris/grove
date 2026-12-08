mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    read_json, write_json_atomic, ActiveInstall, GroveHome, HydrateConfigPatch, HydratedMarker,
    LocalSums, NpmBackupEntry, NpmBackupJournal, NpmBackupPhase, RepoEnrollment, TrustedReceipt,
    UserConfig, STATE_SCHEMA_VERSION,
};
use grove::git::GitRunner;
use grove::hydrate::{
    check_clean_tree_guard, check_runtime_pin_abi, query_process_start_id, run_hydrate,
    run_hydrate_with_io, AbiCheck, Ecosystem, HydrateOptions, SanitizedToolEnv,
};
use grove::trust::{FullTrustSource, TrustState};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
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
    fs::write(&path, body).expect("write executable");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    path
}

fn base_path_with(fake_bin: &Path) -> OsString {
    std::env::join_paths([fake_bin, Path::new("/usr/bin"), Path::new("/bin")]).expect("join PATH")
}

#[test]
fn clean_tree_guard_blocks_dirty_pm_configs_and_flagged_edits_but_allows_node_modules_and_worktreeinclude_npmrc(
) {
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

    let tool_env_ok = SanitizedToolEnv {
        path: base_path_with(&bin_cwd_aware),
    };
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

    // Create an untrusted PR worktree whose HEAD `.grove.toml` defines a custom API_PORT = 4500.
    let wt = repo.add_worktree("wt-receipt", "pr-77");
    fs::write(
        wt.join(".grove.toml"),
        "version = 1\n[ports.vars]\nAPI_PORT = 4500\n",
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
    assert_eq!(
        ports_json["vars"]["API_PORT"].as_u64(),
        Some(4501),
        "grove ports must honor grove-trusted.json receipt and read HEAD:.grove.toml: {ports_json}"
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
