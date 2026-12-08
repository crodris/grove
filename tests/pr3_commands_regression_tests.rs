mod support;

use assert_cmd::Command;
use grove::config::{read_json, GroveHome, PortsConfig, RepoEnrollment, SlotsState, UserConfig};
use grove::env_sync::normalize_env_bytes;
use grove::locks::LockManager;
use grove::ports::{allocate_or_get_slot, patch_managed_env_file, SlotRequest};
use grove::safe_fs::SafeRoot;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

fn setup_grove_home() -> (TempDir, GroveHome) {
    let temp = TempDir::new().expect("create grove home tempdir");
    let root = canonical(temp.path()).join("grove-home");
    let home = GroveHome::ensure_initialized_at(root).expect("init grove home");
    (temp, home)
}

fn enroll_repo(home: &GroveHome, repo: &TestRepo, repo_id: &str) {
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

#[test]
fn plain_grove_run_returns_baseline_error_without_overwriting_saved_slot_or_drifting() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 10\n[ports.vars]\nPORT = 44000\nAPI_PORT = 45000\n",
        "configure custom ports in .grove.toml",
    );
    enroll_repo(&home, &repo, "baseline-fail-repo");

    let wt = repo.add_worktree("wt-saved", "feat/saved");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let cfg = PortsConfig {
        base_stride: 10,
        vars: BTreeMap::from([("PORT".to_string(), 44000), ("API_PORT".to_string(), 45000)]),
        files: BTreeMap::new(),
    };
    let allocated = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "baseline-fail-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate initial slot");
    assert_eq!(allocated.slot, 1);
    assert_eq!(allocated.vars["PORT"], 44010);
    assert_eq!(allocated.vars["API_PORT"], 45010);

    let slots_before: SlotsState = read_json(&home.slots_path()).expect("read slots before");

    // Break baseline resolution by configuring an unresolvable default_branch.
    let mut user_cfg = UserConfig::load_or_default(&home.config_path()).expect("load config");
    user_cfg
        .repos
        .get_mut("baseline-fail-repo")
        .expect("repo enrollment")
        .default_branch = Some("missing-baseline-branch".to_string());
    user_cfg
        .save_atomic(&home.config_path())
        .expect("save broken default_branch");

    // 1. Writable GROVE_HOME: plain `grove run` must return the baseline error and NOT rewrite slots.json.
    let writable_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run writable grove run with broken baseline");
    assert!(
        !writable_out.status.success(),
        "plain grove run must fail when baseline cannot resolve; stdout={}",
        String::from_utf8_lossy(&writable_out.stdout)
    );
    let writable_stderr = String::from_utf8_lossy(&writable_out.stderr);
    assert!(
        writable_stderr.contains("missing-baseline-branch") || writable_stderr.contains("baseline"),
        "expected baseline error message, got: {writable_stderr}"
    );
    let slots_after_writable: SlotsState =
        read_json(&home.slots_path()).expect("read slots after writable run");
    assert_eq!(
        slots_after_writable, slots_before,
        "plain grove run must not overwrite saved slot when baseline fails"
    );

    // 2. Read-only GROVE_HOME: plain `grove run` must still return the baseline error and NOT inject default ports.
    {
        let _ro_home = ReadOnlyGuard::make_readonly_recursive(&home.root);
        let ro_out = Command::cargo_bin("grove")
            .unwrap()
            .current_dir(&wt)
            .env("GROVE_HOME", &home.root)
            .args(["run", "--", "env"])
            .output()
            .expect("run read-only grove run with broken baseline");
        assert!(
            !ro_out.status.success(),
            "read-only plain grove run must fail instead of injecting default ports; stdout={}",
            String::from_utf8_lossy(&ro_out.stdout)
        );
        let ro_stderr = String::from_utf8_lossy(&ro_out.stderr);
        assert!(
            ro_stderr.contains("missing-baseline-branch") || ro_stderr.contains("baseline"),
            "expected baseline error message under read-only home, got: {ro_stderr}"
        );
    }

    // 3. Read-only `grove ports` must also fail instead of printing drifted default ports.
    let ports_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports with broken baseline");
    assert!(
        !ports_out.status.success(),
        "grove ports must fail when baseline fails and saved slot cannot be reproduced"
    );
}

#[test]
fn grove_ports_shell_unsets_stale_exported_keys_on_worktree_switch() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 10\n[ports.vars]\nPORT = 44200\n",
        "base .grove.toml with PORT only",
    );
    enroll_repo(&home, &repo, "shell-switch-repo");

    // Worktree A configures both PORT and API_PORT.
    let wt_a = repo.add_worktree("wt-a", "feat/wt-a");
    fs::write(
        wt_a.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 10\n[ports.vars]\nPORT = 44200\nAPI_PORT = 44300\n",
    )
    .expect("write wt_a .grove.toml");
    git_ok(&wt_a, &["add", ".grove.toml"]);
    git_ok(&wt_a, &["commit", "-m", "add API_PORT in wt-a"]);

    // Worktree B only has PORT.
    let wt_b = repo.add_worktree("wt-b", "feat/wt-b");

    // Allocate slots for both A and B via `grove run`.
    for wt in [&wt_a, &wt_b] {
        let out = Command::cargo_bin("grove")
            .unwrap()
            .current_dir(wt)
            .env("GROVE_HOME", &home.root)
            .args(["run", "--", "true"])
            .output()
            .expect("allocate slot");
        assert!(
            out.status.success(),
            "grove run failed in {}: {}",
            wt.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let grove_bin = assert_cmd::cargo::cargo_bin("grove");

    // Simulate a real POSIX shell switching from worktree A -> worktree B via `eval "$(grove ports --shell)"`
    // and then running `grove run -- env` in worktree B.
    let script = r#"
set -eu
export UNRELATED_KEEP="stay-intact"
cd "$WT_A"
eval "$("$GROVE_BIN" ports --shell)"
test -n "${API_PORT:-}"
test "$UNRELATED_KEEP" = "stay-intact"
cd "$WT_B"
B_EXPORT="$("$GROVE_BIN" ports --shell)"
printf '%s\n' "$B_EXPORT" | grep -q '^unset API_PORT$'
eval "$B_EXPORT"
if [ -n "${API_PORT+x}" ]; then
  echo "ERROR: API_PORT remained set: $API_PORT" >&2
  exit 1
fi
test "$UNRELATED_KEEP" = "stay-intact"
"$GROVE_BIN" run -- env
"#;

    let sh_out = std::process::Command::new("/bin/sh")
        .args(["-c", script])
        .env("GROVE_HOME", &home.root)
        .env("GROVE_BIN", &grove_bin)
        .env("WT_A", &wt_a)
        .env("WT_B", &wt_b)
        .env_remove("GROVE_WORKTREE")
        .env_remove("GROVE_EXPORTED_KEYS")
        .env_remove("GROVE_SLOT")
        .env_remove("PORT")
        .env_remove("API_PORT")
        .output()
        .expect("run shell switch script");

    assert!(
        sh_out.status.success(),
        "shell switch script failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&sh_out.stdout),
        String::from_utf8_lossy(&sh_out.stderr)
    );

    let child_env = String::from_utf8_lossy(&sh_out.stdout);
    assert!(
        !child_env.lines().any(|l| l.starts_with("API_PORT=")),
        "subsequent `grove run` in wt-b must not inherit wt-a's API_PORT:\n{child_env}"
    );
    assert!(
        child_env.lines().any(|l| l == "UNRELATED_KEEP=stay-intact"),
        "unrelated env var must remain intact:\n{child_env}"
    );
    assert!(
        child_env.lines().any(|l| l == "GROVE_EXPORTED_KEYS=PORT"),
        "GROVE_EXPORTED_KEYS must reflect wt-b only:\n{child_env}"
    );
    assert!(
        child_env.lines().any(|l| l == "PORT=44220"),
        "wt-b PORT must be exported (slot 2 -> 44220):\n{child_env}"
    );
}

#[test]
fn readonly_grove_run_blocks_overlapping_recomputed_slot_and_allows_non_overlapping() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 45000\n",
        "base=45000 stride=100",
    );
    enroll_repo(&home, &repo, "ro-overlap-repo");

    let wt_a = repo.add_worktree("wt-a", "feat/ro-a");
    let wt_b = repo.add_worktree("wt-b", "feat/ro-b");
    let gd_a = worktree_gitdir(&wt_a);
    let gd_b = worktree_gitdir(&wt_b);
    let locks = LockManager::from_home(&home);
    let base_cfg = PortsConfig {
        base_stride: 100,
        vars: BTreeMap::from([("PORT".to_string(), 45000)]),
        files: BTreeMap::new(),
    };

    // Allocate A at slot 1 (45100) and B at slot 2 (45200).
    let a = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "ro-overlap-repo".to_string(),
            gitdir: gd_a,
            worktree_path: wt_a.clone(),
            ports_config: base_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc A");
    let b = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "ro-overlap-repo".to_string(),
            gitdir: gd_b,
            worktree_path: wt_b,
            ports_config: base_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc B");
    assert_eq!(a.slot, 1);
    assert_eq!(a.vars["PORT"], 45100);
    assert_eq!(b.slot, 2);
    assert_eq!(b.vars["PORT"], 45200);

    // 1. Overlapping change: A changes base to 45100 -> recomputed slot 1 port is 45200 (B's saved port!).
    fs::write(
        wt_a.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 45100\n",
    )
    .expect("update wt_a base to 45100");
    git_ok(&wt_a, &["add", ".grove.toml"]);
    git_ok(&wt_a, &["commit", "-m", "shift base to 45100"]);

    {
        let _ro_home = ReadOnlyGuard::make_readonly_recursive(&home.root);
        let overlap_out = Command::cargo_bin("grove")
            .unwrap()
            .current_dir(&wt_a)
            .env("GROVE_HOME", &home.root)
            .args(["run", "--", "env"])
            .output()
            .expect("run read-only grove run on overlapping recomputed slot");
        assert!(
            !overlap_out.status.success(),
            "read-only fallback must reject recomputed slot overlapping sibling B (45200); stdout={}",
            String::from_utf8_lossy(&overlap_out.stdout)
        );
        let stderr = String::from_utf8_lossy(&overlap_out.stderr);
        assert!(
            stderr.contains("45200") && stderr.contains("writable"),
            "expected writable repair error mentioning 45200, got: {stderr}"
        );
    }

    // 2. Non-overlapping change: A keeps PORT=45000 (45100) and adds API_PORT=46000 (46100).
    fs::write(
        wt_a.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 45000\nAPI_PORT = 46000\n",
    )
    .expect("update wt_a non-overlapping config");
    git_ok(&wt_a, &["add", ".grove.toml"]);
    git_ok(&wt_a, &["commit", "-m", "add non-overlapping API_PORT"]);

    {
        let _ro_home = ReadOnlyGuard::make_readonly_recursive(&home.root);
        let ok_out = Command::cargo_bin("grove")
            .unwrap()
            .current_dir(&wt_a)
            .env("GROVE_HOME", &home.root)
            .args(["run", "--", "env"])
            .output()
            .expect("run read-only grove run on non-overlapping change");
        assert!(
            ok_out.status.success(),
            "read-only fallback must still allow non-overlapping config change: {}",
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&ok_out.stdout);
        assert!(stdout.contains("PORT=45100\n"), "got:\n{stdout}");
        assert!(stdout.contains("API_PORT=46100\n"), "got:\n{stdout}");
    }
}

#[test]
fn patch_managed_env_file_preserves_grove_markers_inside_multiline_quoted_values() {
    let temp = TempDir::new().expect("tempdir");
    let root_path = canonical(temp.path());
    let root = SafeRoot::open(&root_path).expect("open SafeRoot");

    let initial = concat!(
        "DOC=\"header\n",
        "# >>> grove managed ports >>>\n",
        "KEEP_IN_DOUBLE=yes\n",
        "# <<< grove managed ports <<<\n",
        "footer\"\n",
        "SINGLE='s1\n",
        "# >>> grove managed ports >>>\n",
        "KEEP_IN_SINGLE=yes\n",
        "# <<< grove managed ports <<<\n",
        "s2'\n",
        "BACKTICK=`b1\n",
        "# >>> grove managed ports >>>\n",
        "KEEP_IN_BACKTICK=yes\n",
        "# <<< grove managed ports <<<\n",
        "b2`\n",
        "PORT=3000\n",
    );
    fs::write(root_path.join(".env.local"), initial).expect("write initial .env.local");

    let vars_1 = BTreeMap::from([("PORT".to_string(), "3001".to_string())]);
    let o1 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_1, 0o600)
        .expect("first patch");
    assert!(o1.changed);

    let patched_1 = fs::read_to_string(root_path.join(".env.local")).expect("read patched 1");
    assert!(patched_1.starts_with(
        "# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n\n"
    ));
    assert!(patched_1.contains("KEEP_IN_DOUBLE=yes\n"));
    assert!(patched_1.contains("KEEP_IN_SINGLE=yes\n"));
    assert!(patched_1.contains("KEEP_IN_BACKTICK=yes\n"));
    assert_eq!(
        normalize_env_bytes(patched_1.as_bytes()),
        initial.as_bytes()
    );

    // Re-patching with a new port strips ONLY the real top-level managed block and preserves all quoted blocks.
    let vars_2 = BTreeMap::from([("PORT".to_string(), "3002".to_string())]);
    let o2 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_2, 0o600)
        .expect("second patch");
    assert!(o2.changed);

    let patched_2 = fs::read_to_string(root_path.join(".env.local")).expect("read patched 2");
    assert!(patched_2.starts_with(
        "# >>> grove managed ports >>>\nPORT=3002\n# <<< grove managed ports <<<\n\n"
    ));
    assert!(!patched_2.contains("PORT=3001\n"));
    assert!(patched_2.contains("KEEP_IN_DOUBLE=yes\n"));
    assert!(patched_2.contains("KEEP_IN_SINGLE=yes\n"));
    assert!(patched_2.contains("KEEP_IN_BACKTICK=yes\n"));
    assert_eq!(
        normalize_env_bytes(patched_2.as_bytes()),
        initial.as_bytes()
    );
}

#[test]
fn grove_ports_shell_rejects_overlapping_recomputed_slot_and_allows_matching_and_non_overlapping() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 47000\n",
        "base=47000 stride=100",
    );
    enroll_repo(&home, &repo, "ports-shell-overlap-repo");

    let wt_a = repo.add_worktree("wt-a", "feat/ports-a");
    let wt_b = repo.add_worktree("wt-b", "feat/ports-b");
    let gd_a = worktree_gitdir(&wt_a);
    let gd_b = worktree_gitdir(&wt_b);
    let locks = LockManager::from_home(&home);
    let base_cfg = PortsConfig {
        base_stride: 100,
        vars: BTreeMap::from([("PORT".to_string(), 47000)]),
        files: BTreeMap::new(),
    };

    // Allocate A at slot 1 (47100) and B at slot 2 (47200).
    let a = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "ports-shell-overlap-repo".to_string(),
            gitdir: gd_a,
            worktree_path: wt_a.clone(),
            ports_config: base_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc A");
    let b = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "ports-shell-overlap-repo".to_string(),
            gitdir: gd_b.clone(),
            worktree_path: wt_b.clone(),
            ports_config: base_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc B");
    assert_eq!(a.slot, 1);
    assert_eq!(a.vars["PORT"], 47100);
    assert_eq!(b.slot, 2);
    assert_eq!(b.vars["PORT"], 47200);

    // 1. Matching saved assignment succeeds and exports A's saved port.
    let match_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_a)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .output()
        .expect("run grove ports --shell on matching assignment");
    assert!(
        match_out.status.success(),
        "matching saved assignment must succeed: {}",
        String::from_utf8_lossy(&match_out.stderr)
    );
    let match_stdout = String::from_utf8_lossy(&match_out.stdout);
    assert!(
        match_stdout.contains("export PORT='47100'\n"),
        "expected PORT='47100', got:\n{match_stdout}"
    );

    // 2. Overlapping recomputed assignment against sibling B in slots.json:
    // A changes base to 47100 with stride 100 -> recomputed slot 1 port is 47200 (B's reserved port).
    fs::write(
        wt_a.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 47100\n",
    )
    .expect("update wt_a base to 47100");
    git_ok(&wt_a, &["add", ".grove.toml"]);
    git_ok(&wt_a, &["commit", "-m", "shift base to overlap sibling B"]);

    let overlap_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_a)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .output()
        .expect("run grove ports --shell on overlapping recomputed slot");
    assert!(
        !overlap_out.status.success(),
        "grove ports --shell must reject recomputed slot overlapping sibling B (47200); stdout={}",
        String::from_utf8_lossy(&overlap_out.stdout)
    );
    let overlap_stderr = String::from_utf8_lossy(&overlap_out.stderr);
    assert!(
        overlap_stderr.contains("47200"),
        "expected overlap error mentioning 47200, got: {overlap_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&overlap_out.stdout).contains("47200"),
        "must not export sibling port 47200"
    );

    // 3. Overlapping recomputed assignment against a sibling pending reservation in slots-pending.json:
    // Seed a pending reservation for sibling B holding port 47600.
    let pending_json = serde_json::json!({
        "version": 1,
        "entries": {
            gd_b.to_string_lossy().as_ref(): {
                "repo_id": "ports-shell-overlap-repo",
                "worktree_path": wt_b.to_string_lossy().as_ref(),
                "slot": 2,
                "ports": [47600]
            }
        }
    });
    fs::write(
        home.root.join("slots-pending.json"),
        serde_json::to_vec_pretty(&pending_json).expect("serialize pending slots"),
    )
    .expect("write slots-pending.json");

    fs::write(
        wt_a.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 100\n[ports.vars]\nPORT = 47000\nAPI_PORT = 47500\n",
    )
    .expect("update wt_a to overlap pending port 47600");
    git_ok(&wt_a, &["add", ".grove.toml"]);
    git_ok(&wt_a, &["commit", "-m", "add API_PORT overlapping pending"]);

    let pending_overlap_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_a)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .output()
        .expect("run grove ports --shell on pending overlap");
    assert!(
        !pending_overlap_out.status.success(),
        "grove ports --shell must reject recomputed slot overlapping slots-pending.json (47600); stdout={}",
        String::from_utf8_lossy(&pending_overlap_out.stdout)
    );
    let pending_stderr = String::from_utf8_lossy(&pending_overlap_out.stderr);
    assert!(
        pending_stderr.contains("47600"),
        "expected overlap error mentioning pending port 47600, got: {pending_stderr}"
    );

    // 4. Non-overlapping recomputed assignment succeeds once pending reservation no longer overlaps.
    fs::remove_file(home.root.join("slots-pending.json")).expect("remove slots-pending.json");

    let ok_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_a)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .output()
        .expect("run grove ports --shell on non-overlapping recomputation");
    assert!(
        ok_out.status.success(),
        "grove ports --shell must allow non-overlapping recomputed assignment: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        ok_stdout.contains("export PORT='47100'\n"),
        "expected PORT='47100', got:\n{ok_stdout}"
    );
    assert!(
        ok_stdout.contains("export API_PORT='47600'\n"),
        "expected API_PORT='47600', got:\n{ok_stdout}"
    );
}

#[test]
fn grove_run_blocks_on_worktree_lock_before_allocating_or_rewriting_slot() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 1\n[ports.vars]\nPORT = 65533\n",
        "configure base=65533 stride=1",
    );
    enroll_repo(&home, &repo, "run-wt-lock-repo");

    // Allocate slot 1 to a temporary worktree and slot 2 to `wt_target`, then remove the
    // temporary worktree so slot 1 becomes reclaimable while `wt_target` holds slot 2.
    let wt_tmp = repo.add_worktree("wt-tmp", "feat/run-lock-tmp");
    let wt_target = repo.add_worktree("wt-target", "feat/run-lock-target");
    let gd_tmp = worktree_gitdir(&wt_tmp);
    let gd_target = worktree_gitdir(&wt_target);
    let locks = LockManager::from_home(&home);
    let initial_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 65533)]),
        files: BTreeMap::new(),
    };
    let a_tmp = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "run-wt-lock-repo".to_string(),
            gitdir: gd_tmp,
            worktree_path: wt_tmp.clone(),
            ports_config: initial_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate slot 1 for temp worktree");
    assert_eq!(a_tmp.slot, 1);

    let a_target = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "run-wt-lock-repo".to_string(),
            gitdir: gd_target.clone(),
            worktree_path: wt_target.clone(),
            ports_config: initial_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate slot 2 for target worktree");
    assert_eq!(a_target.slot, 2);

    git_ok(
        &repo.path,
        &["worktree", "remove", "--force", wt_tmp.to_str().unwrap()],
    );

    // Change `wt_target`'s effective ports config so saved slot 2 overflows (`65534 + 2 = 65536`),
    // forcing `grove run` onto the writable slot-reallocation path while slot 1 (`65535`) is valid.
    fs::write(
        wt_target.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 1\n[ports.vars]\nPORT = 65534\n",
    )
    .expect("update .grove.toml to invalidate slot 2");
    git_ok(&wt_target, &["add", ".grove.toml"]);
    git_ok(&wt_target, &["commit", "-m", "shift base to 65534"]);

    // Hold `worktree.lock` for `wt_target` (simulating an in-flight `grove hydrate`).
    let wt_guard = locks
        .acquire_worktree_path(&gd_target, None)
        .expect("acquire worktree.lock");

    let grove_bin = assert_cmd::cargo::cargo_bin("grove");
    let mut child = std::process::Command::new(&grove_bin)
        .current_dir(&wt_target)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn grove run while worktree.lock is held");

    // `grove run` must wait on `worktree.lock` and must NOT overwrite `slots.json` while held.
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        child
            .try_wait()
            .expect("poll grove run child status")
            .is_none(),
        "grove run must block while worktree.lock is held"
    );
    let slots_while_locked: SlotsState =
        read_json(&home.slots_path()).expect("read slots.json while locked");
    assert_eq!(
        slots_while_locked.entries[gd_target.to_str().unwrap()].slot,
        2,
        "slots.json must remain on slot 2 while worktree.lock is held"
    );

    // Releasing `worktree.lock` allows `grove run` to finish allocating slot 1.
    drop(wt_guard);

    let out = child
        .wait_with_output()
        .expect("wait for grove run after lock release");
    assert!(
        out.status.success(),
        "grove run must succeed after worktree.lock release:\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| l == "GROVE_SLOT=1"),
        "expected GROVE_SLOT=1 after reallocation, got:\n{stdout}"
    );
    assert!(
        stdout.lines().any(|l| l == "PORT=65535"),
        "expected PORT=65535 after reallocation, got:\n{stdout}"
    );
    let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots.json after");
    assert_eq!(slots_after.entries[gd_target.to_str().unwrap()].slot, 1);
}
