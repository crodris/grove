mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    write_json_atomic, QuarantineMode, QuarantinePhase, QuarantineRecord, SavedManifest,
    UserConfig, STATE_SCHEMA_VERSION,
};
use grove::SCRUBBED_GIT_ENV_VARS;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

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

fn write_executable(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, script).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 755");
}

fn enrolled_repo_id(grove_home: &Path, common_dir: &Path) -> String {
    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config.toml");
    let canon_common = canonical(common_dir);
    cfg.repos
        .iter()
        .find(|(_, e)| canonical(&e.canonical_common_dir) == canon_common)
        .map(|(id, _)| id.clone())
        .expect("enrolled repo id")
}

fn create_saved_snapshot(
    grove_home: &Path,
    repo_id: &str,
    branch: &str,
    snapshot_id: &str,
    created_at: &str,
    payload_bytes: usize,
) -> PathBuf {
    let branch_slug = branch.replace('/', "-");
    let snap_dir = grove_home
        .join("saved")
        .join(repo_id)
        .join(branch_slug)
        .join(snapshot_id);
    fs::create_dir_all(&snap_dir).expect("create snapshot dir");
    let manifest = SavedManifest {
        version: STATE_SCHEMA_VERSION,
        snapshot_id: snapshot_id.to_string(),
        repo_id: repo_id.to_string(),
        baseline_remote_url_normalized: None,
        branch: Some(branch.to_string()),
        head_sha: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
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
        rescued_files: vec!["notes.txt".to_string()],
        rescued_symlinks: Vec::new(),
        rescued_nested_repos: Vec::new(),
        untrusted_pr: false,
    };
    write_json_atomic(&snap_dir.join("manifest.json"), &manifest, 0o600)
        .expect("write SavedManifest");
    if payload_bytes > 0 {
        let files_dir = snap_dir.join("files");
        fs::create_dir_all(&files_dir).expect("create files dir");
        fs::write(files_dir.join("notes.txt"), vec![b'x'; payload_bytes]).expect("write payload");
    }
    snap_dir
}

#[test]
fn grove_ls_works_readonly_and_offline_across_harnesses_and_prunable_worktrees() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Enroll repository.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // 1. Grove-origin worktree (via `grove new`, which writes `<gitdir>/grove-origin` and allocates a slot).
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/grove-wt"])
        .output()
        .expect("run grove new");
    assert!(
        new_out.status.success(),
        "grove new failed: {}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    let grove_wt = canonical(Path::new(String::from_utf8_lossy(&new_out.stdout).trim()));

    // 2. Claude-origin worktree (`/.claude/worktrees/`).
    let claude_wt_raw = repo.root.join(".claude/worktrees/claude-wt");
    fs::create_dir_all(claude_wt_raw.parent().unwrap()).expect("mkdir claude parent");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/claude-wt",
        claude_wt_raw.to_str().unwrap(),
    ]);
    let claude_wt = canonical(&claude_wt_raw);

    // 3. Manual-origin worktree (make it dirty so we verify dirty detection too).
    let manual_wt = repo.add_worktree("manual-wt", "feat/manual-wt");
    fs::write(manual_wt.join("untracked.txt"), "dirty\n").expect("write dirty file");

    // 4. Prunable worktree (directory deleted out from under Git).
    let prunable_wt = repo.add_worktree("prunable-wt", "feat/prunable-wt");
    fs::remove_dir_all(&prunable_wt).expect("delete prunable worktree dir");

    // 5. Saved snapshot in `$GROVE_HOME/saved/` so footer is non-zero.
    create_saved_snapshot(
        &grove_home,
        &repo_id,
        "feat/old-save",
        "20261208T120000Z-100-abcdef",
        "2026-12-08T12:00:00Z",
        2048,
    );

    // Install a trap `gh` binary in PATH: must NOT be invoked when `--pr` is omitted.
    let trap_bin = home_dir.join("trap-bin");
    let gh_sentinel = home_dir.join("gh-was-invoked");
    write_executable(
        &trap_bin.join("gh"),
        &format!("#!/bin/sh\ntouch '{}'\nexit 99\n", gh_sentinel.display()),
    );
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let trap_path = format!("{}:{orig_path}", trap_bin.display());

    // Record `.git/index` mtime before locking read-only.
    let index_path = repo.common_dir().join("index");
    let index_mtime_before = fs::metadata(&index_path)
        .expect("stat .git/index")
        .modified()
        .expect("index mtime");

    // Lock BOTH `$GROVE_HOME` and `.git` strictly read-only (`chmod -R a-w`).
    let _ro_grove = ReadOnlyGuard::make_readonly_recursive(&grove_home);
    let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    // Run `grove ls` (human table).
    let ls_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &trap_path)
        .arg("ls")
        .output()
        .expect("run grove ls");
    assert!(
        ls_out.status.success(),
        "grove ls must succeed read-only; stderr: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        ls_stdout.contains("feat/grove-wt") && ls_stdout.contains("grove"),
        "expected grove worktree in table:\n{ls_stdout}"
    );
    assert!(
        ls_stdout.contains("feat/claude-wt") && ls_stdout.contains("claude"),
        "expected claude worktree in table:\n{ls_stdout}"
    );
    assert!(
        ls_stdout.contains("feat/manual-wt") && ls_stdout.contains("manual"),
        "expected manual worktree in table:\n{ls_stdout}"
    );
    assert!(
        ls_stdout.contains("feat/prunable-wt") && ls_stdout.contains("prunable"),
        "expected prunable worktree reported cleanly without ENOENT:\n{ls_stdout}"
    );
    assert!(
        ls_stdout.to_ascii_lowercase().contains("saved"),
        "expected $GROVE_HOME/saved/ footer when non-zero:\n{ls_stdout}"
    );

    // Run `grove ls --json`.
    let json_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &trap_path)
        .args(["ls", "--json"])
        .output()
        .expect("run grove ls --json");
    assert!(
        json_out.status.success(),
        "grove ls --json must succeed read-only; stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );

    // Verify zero network/gh invocation and unchanged `.git/index` mtime.
    assert!(
        !gh_sentinel.exists(),
        "grove ls without --pr must NEVER invoke gh"
    );
    let index_mtime_after = fs::metadata(&index_path)
        .expect("stat .git/index after")
        .modified()
        .expect("index mtime after");
    assert_eq!(
        index_mtime_before, index_mtime_after,
        ".git/index mtime must remain unchanged after grove ls"
    );

    let payload: Value =
        serde_json::from_slice(&json_out.stdout).expect("parse grove ls --json output");
    let worktrees = payload["worktrees"]
        .as_array()
        .expect("worktrees array in JSON");

    let find_wt = |branch: &str| -> &Value {
        worktrees
            .iter()
            .find(|w| w["branch"].as_str() == Some(branch))
            .unwrap_or_else(|| panic!("missing branch `{branch}` in JSON: {payload}"))
    };

    let main_entry = find_wt("main");
    assert_eq!(main_entry["origin"], "manual");
    assert_eq!(main_entry["is_primary"], true);
    assert_eq!(main_entry["slot"], 0);
    assert_eq!(main_entry["status"], "clean");
    assert!(main_entry["size_bytes"].is_null());

    let grove_entry = find_wt("feat/grove-wt");
    assert_eq!(grove_entry["origin"], "grove");
    assert_eq!(grove_entry["path"], grove_wt.to_string_lossy().as_ref());
    assert_eq!(grove_entry["status"], "clean");
    assert!(grove_entry["slot"].as_u64().is_some_and(|s| s >= 1));
    assert!(grove_entry["size_bytes"].is_null());

    let claude_entry = find_wt("feat/claude-wt");
    assert_eq!(claude_entry["origin"], "claude");
    assert_eq!(claude_entry["path"], claude_wt.to_string_lossy().as_ref());
    assert_eq!(claude_entry["status"], "clean");

    let manual_entry = find_wt("feat/manual-wt");
    assert_eq!(manual_entry["origin"], "manual");
    assert_eq!(manual_entry["dirty"], true);
    assert_eq!(manual_entry["status"], "dirty");

    let prunable_entry = find_wt("feat/prunable-wt");
    assert_eq!(prunable_entry["prunable"], true);
    assert_eq!(prunable_entry["status"], "prunable");
    assert!(prunable_entry["size_bytes"].is_null());

    assert_eq!(payload["saved"]["count"], 1);
    assert!(
        payload["saved"]["total_bytes"]
            .as_u64()
            .is_some_and(|b| b >= 2048),
        "expected saved.total_bytes >= 2048, got: {}",
        payload["saved"]
    );
}

#[test]
fn grove_ls_all_lists_multiple_enrolled_repos_and_size_flag_reports_disk_bytes() {
    let repo_a = TestRepo::new_with_origin("main");
    let repo_b = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    grove_cmd(&home_dir, &grove_home, &repo_b.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let repo_a_id = enrolled_repo_id(&grove_home, &repo_a.common_dir());
    let repo_b_id = enrolled_repo_id(&grove_home, &repo_b.common_dir());
    assert_ne!(repo_a_id, repo_b_id);

    let wt_a = repo_a.add_worktree("wt-a", "feat/repo-a-branch");
    let _wt_b = repo_b.add_worktree("wt-b", "feat/repo-b-branch");

    // Write a 64 KiB payload in `wt_a` to verify `--size` reports real disk bytes.
    let payload_size = 64 * 1024;
    fs::write(wt_a.join("payload.bin"), vec![b'A'; payload_size]).expect("write payload.bin");

    // Run `grove ls --all --json` from a neutral non-repo directory (`home_dir`).
    let all_out = grove_cmd(&home_dir, &grove_home, &home_dir)
        .args(["ls", "--all", "--json"])
        .output()
        .expect("run grove ls --all --json");
    assert!(
        all_out.status.success(),
        "grove ls --all --json failed: {}",
        String::from_utf8_lossy(&all_out.stderr)
    );
    let all_json: Value = serde_json::from_slice(&all_out.stdout).expect("parse --all JSON");
    assert_eq!(all_json["all"], true);
    let all_wts = all_json["worktrees"].as_array().expect("worktrees array");

    assert!(
        all_wts
            .iter()
            .any(|w| w["repo_id"] == repo_a_id && w["branch"] == "feat/repo-a-branch"),
        "expected repo A worktree in --all output: {all_json}"
    );
    assert!(
        all_wts
            .iter()
            .any(|w| w["repo_id"] == repo_b_id && w["branch"] == "feat/repo-b-branch"),
        "expected repo B worktree in --all output: {all_json}"
    );
    // Without `--size`, every entry must have `size_bytes == null`.
    assert!(
        all_wts.iter().all(|w| w["size_bytes"].is_null()),
        "size_bytes must be null unless --size is passed: {all_json}"
    );

    // Run `grove ls --size --json` in repo A: `size_bytes` must be populated.
    let size_json_out = grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["ls", "--size", "--json"])
        .output()
        .expect("run grove ls --size --json");
    assert!(
        size_json_out.status.success(),
        "grove ls --size --json failed: {}",
        String::from_utf8_lossy(&size_json_out.stderr)
    );
    let size_json: Value = serde_json::from_slice(&size_json_out.stdout).expect("parse size JSON");
    let wt_a_entry = size_json["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["branch"] == "feat/repo-a-branch")
        .expect("find wt_a entry");
    let reported_bytes = wt_a_entry["size_bytes"]
        .as_u64()
        .expect("size_bytes must be integer when --size is passed");
    assert!(
        reported_bytes >= payload_size as u64,
        "expected wt_a size_bytes >= {payload_size}, got {reported_bytes}"
    );

    // Run `grove ls --size` (human table): verify SIZE column appears.
    let size_table_out = grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["ls", "--size"])
        .output()
        .expect("run grove ls --size");
    assert!(size_table_out.status.success());
    let size_table = String::from_utf8_lossy(&size_table_out.stdout);
    assert!(
        size_table.contains("SIZE") && size_table.contains("KiB"),
        "expected SIZE column and KiB display in `grove ls --size`:\n{size_table}"
    );

    // Verify optional `--pr` invokes batched `gh pr list` and maps PR status onto branches.
    let mock_bin = home_dir.join("mock-bin");
    let gh_count_file = home_dir.join("gh-call-count");
    write_executable(
        &mock_bin.join("gh"),
        &format!(
            r#"#!/bin/sh
echo "call" >> '{}'
cat <<'EOF'
[{{"headRefName":"feat/repo-a-branch","number":42,"state":"OPEN","url":"https://github.com/org/repo/pull/42"}}]
EOF
"#,
            gh_count_file.display()
        ),
    );
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let mock_path = format!("{}:{orig_path}", mock_bin.display());

    let pr_out = grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .env("PATH", &mock_path)
        .args(["ls", "--pr", "--json"])
        .output()
        .expect("run grove ls --pr --json");
    assert!(
        pr_out.status.success(),
        "grove ls --pr --json failed: {}",
        String::from_utf8_lossy(&pr_out.stderr)
    );
    let pr_json: Value = serde_json::from_slice(&pr_out.stdout).expect("parse --pr JSON");
    let wt_a_pr = pr_json["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["branch"] == "feat/repo-a-branch")
        .expect("find wt_a entry with PR");
    assert_eq!(wt_a_pr["pr"]["number"], 42);
    assert_eq!(wt_a_pr["pr"]["state"], "OPEN");
    assert_eq!(wt_a_pr["pr"]["url"], "https://github.com/org/repo/pull/42");

    // Must be batched (single `gh pr list` call for the repository, not per-worktree).
    let calls = fs::read_to_string(&gh_count_file)
        .expect("read gh call count")
        .lines()
        .count();
    assert_eq!(calls, 1, "expected 1 batched gh pr list call, got {calls}");
}

#[test]
fn grove_doctor_reports_dead_quarantine_saved_retention_and_harness_sprawl() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Create worktrees across all 6 harness origins: grove, t3, claude, codex, fathom, manual (+ main = manual).
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/grove-sprawl"])
        .output()
        .expect("grove new");
    assert!(new_out.status.success());

    let t3_root = home_dir.join("custom-t3-worktrees");
    let t3_wt = t3_root.join("t3-wt");
    fs::create_dir_all(&t3_root).expect("mkdir t3 root");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            "-b",
            "feat/t3-wt",
            t3_wt.to_str().unwrap(),
        ],
    );

    let claude_wt = repo.root.join(".claude/worktrees/claude-wt");
    fs::create_dir_all(claude_wt.parent().unwrap()).expect("mkdir claude parent");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            "-b",
            "feat/claude-wt",
            claude_wt.to_str().unwrap(),
        ],
    );

    let codex_wt = home_dir.join(".codex/worktrees/codex-wt");
    fs::create_dir_all(codex_wt.parent().unwrap()).expect("mkdir codex parent");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            "-b",
            "feat/codex-wt",
            codex_wt.to_str().unwrap(),
        ],
    );

    let fathom_wt = repo.root.join(".fathom/fathom-wt");
    fs::create_dir_all(fathom_wt.parent().unwrap()).expect("mkdir fathom parent");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            "-b",
            "feat/fathom-wt",
            fathom_wt.to_str().unwrap(),
        ],
    );

    // Dead-PID quarantine record in `quarantined` phase (`--rollback|--finish` available).
    let q_repo_dir = grove_home.join("quarantine").join(&repo_id);
    fs::create_dir_all(&q_repo_dir).expect("mkdir quarantine repo dir");
    let q_id_quar = "deadbeef01234567";
    let q_rec_quar = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: repo.root.join("gone-wt").to_string_lossy().into_owned(),
        quarantine_path: repo
            .root
            .join(".grove-quarantine-999999-aabbcc")
            .to_string_lossy()
            .into_owned(),
        gitdir: repo
            .common_dir()
            .join("worktrees/gone-wt")
            .to_string_lossy()
            .into_owned(),
        admin_backup_dir: q_repo_dir
            .join(format!("{q_id_quar}-admin"))
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Quarantined,
        snapshot_id: None,
        pid: 999_999,
        started_at_os: "0:0".to_string(),
    };
    write_json_atomic(
        &q_repo_dir.join(format!("{q_id_quar}.json")),
        &q_rec_quar,
        0o600,
    )
    .expect("write quarantined record");

    // Dead-PID quarantine record in `deleting` phase (`--rollback` unavailable; `--finish` only).
    let q_id_del = "cafebabe89abcdef";
    let q_rec_del = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: repo.root.join("deleting-wt").to_string_lossy().into_owned(),
        quarantine_path: repo
            .root
            .join(".grove-quarantine-999998-ddeeff")
            .to_string_lossy()
            .into_owned(),
        gitdir: repo
            .common_dir()
            .join("worktrees/deleting-wt")
            .to_string_lossy()
            .into_owned(),
        admin_backup_dir: q_repo_dir
            .join(format!("{q_id_del}-admin"))
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Sync,
        phase: QuarantinePhase::Deleting,
        snapshot_id: Some("20260101T000000Z-999998-112233".to_string()),
        pid: 999_998,
        started_at_os: "0:0".to_string(),
    };
    write_json_atomic(
        &q_repo_dir.join(format!("{q_id_del}.json")),
        &q_rec_del,
        0o600,
    )
    .expect("write deleting record");

    // Create a >30-day-old saved snapshot in `$GROVE_HOME/saved/`.
    create_saved_snapshot(
        &grove_home,
        &repo_id,
        "feat/ancient-work",
        "20260101T000000Z-100-112233",
        "2026-01-01T00:00:00Z",
        4096,
    );

    let index_path = repo.common_dir().join("index");
    let index_mtime_before = fs::metadata(&index_path)
        .expect("stat .git/index")
        .modified()
        .expect("index mtime");

    // Lock BOTH `$GROVE_HOME` and `.git` strictly read-only (`chmod -R a-w`).
    let _ro_grove = ReadOnlyGuard::make_readonly_recursive(&grove_home);
    let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    // Run `grove doctor --scan` read-only.
    let doc_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("T3_WORKTREES_DIR", &t3_root)
        .args(["doctor", "--scan"])
        .output()
        .expect("run grove doctor --scan");
    assert!(
        doc_out.status.success(),
        "grove doctor --scan must succeed read-only; stderr: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&doc_out.stdout);

    // Verify unchanged `.git/index` mtime.
    let index_mtime_after = fs::metadata(&index_path)
        .expect("stat .git/index after")
        .modified()
        .expect("index mtime after");
    assert_eq!(index_mtime_before, index_mtime_after);

    // 1. Quarantine recovery hints (both dead-PID records + deleting-phase rollback note).
    assert!(
        stdout.contains(q_id_quar)
            && stdout.contains("DEAD PID")
            && stdout.contains(&format!(
                "grove restore --recover-quarantine {q_id_quar} --rollback|--finish"
            )),
        "expected exact quarantine recovery hint for `{q_id_quar}`:\n{stdout}"
    );
    assert!(
        stdout.contains(q_id_del)
            && stdout.contains(&format!(
                "grove restore --recover-quarantine {q_id_del} --finish"
            ))
            && stdout.contains("--rollback is unavailable in deleting phase"),
        "expected deleting-phase finish-only hint for `{q_id_del}`:\n{stdout}"
    );

    // 2. Saved retention notice (> 30 days) with `grove restore --prune-older-than` hint.
    assert!(
        stdout.contains("grove restore --prune-older-than") && stdout.contains("30"),
        "expected saved retention notice hinting `grove restore --prune-older-than`:\n{stdout}"
    );

    // 3. Cross-harness worktree sprawl counts across all 6 origins.
    for expected in [
        "t3=1", "claude=1", "codex=1", "fathom=1", "grove=1", "manual=1",
    ] {
        assert!(
            stdout.contains(expected),
            "expected harness sprawl count `{expected}` in doctor --scan output:\n{stdout}"
        );
    }

    // 4. Plain `grove doctor` (without `--scan`) also emits saved retention notice & quarantine hints.
    let plain_doc = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("T3_WORKTREES_DIR", &t3_root)
        .arg("doctor")
        .output()
        .expect("run grove doctor");
    assert!(plain_doc.status.success());
    let plain_stdout = String::from_utf8_lossy(&plain_doc.stdout);
    assert!(
        plain_stdout.contains("grove restore --prune-older-than"),
        "plain `grove doctor` must also emit saved retention notice:\n{plain_stdout}"
    );
    assert!(
        plain_stdout.contains(q_id_quar),
        "plain `grove doctor` must report quarantine record `{q_id_quar}`:\n{plain_stdout}"
    );

    // 5. `grove ls` also emits retention notice on the >30-day saved snapshot.
    let ls_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("T3_WORKTREES_DIR", &t3_root)
        .arg("ls")
        .output()
        .expect("run grove ls");
    assert!(ls_out.status.success());
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        ls_stdout.contains("grove restore --prune-older-than"),
        "`grove ls` must emit saved retention notice when > 30 days:\n{ls_stdout}"
    );
}

#[test]
fn grove_ls_pr_passes_sanitized_path_and_optional_locks_zero_to_gh() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let _wt = repo.add_worktree("pr-wt", "feat/pr-env-check");

    // Place poisoned `gh` binaries inside the repo checkout and inside `.git/bin`.
    let repo_bin = repo.path.join("bin");
    let common_bin = repo.common_dir().join("bin");
    let poisoned_sentinel = home_dir.join("poisoned-gh-invoked");
    for trap_dir in [&repo_bin, &common_bin] {
        write_executable(
            &trap_dir.join("gh"),
            &format!(
                "#!/bin/sh\ntouch '{}'\nexit 88\n",
                poisoned_sentinel.display()
            ),
        );
    }

    // Place trusted mock `gh` outside the repository that records its inherited env.
    let trusted_bin = home_dir.join("trusted-bin");
    let env_capture = home_dir.join("gh-env-capture.txt");
    write_executable(
        &trusted_bin.join("gh"),
        &format!(
            r#"#!/bin/sh
printf 'PATH=%s\nGIT_OPTIONAL_LOCKS=%s\nGH_PROMPT_DISABLED=%s\n' "$PATH" "$GIT_OPTIONAL_LOCKS" "$GH_PROMPT_DISABLED" > '{}'
cat <<'EOF'
[{{"headRefName":"feat/pr-env-check","number":77,"state":"OPEN","url":"https://github.com/org/repo/pull/77"}}]
EOF
"#,
            env_capture.display()
        ),
    );

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let dirty_path = format!(
        ".:./bin:{}:{}:{}:{orig_path}",
        repo_bin.display(),
        common_bin.display(),
        trusted_bin.display()
    );

    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &dirty_path)
        .args(["ls", "--pr", "--json"])
        .output()
        .expect("run grove ls --pr --json");
    assert!(
        out.status.success(),
        "grove ls --pr --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !poisoned_sentinel.exists(),
        "grove ls --pr must NEVER execute repo-local or common_dir gh binaries"
    );

    let payload: Value = serde_json::from_slice(&out.stdout).expect("parse --pr JSON");
    let pr_wt = payload["worktrees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["branch"] == "feat/pr-env-check")
        .expect("find pr-env-check worktree");
    assert_eq!(pr_wt["pr"]["number"], 77);

    let captured = fs::read_to_string(&env_capture).expect("read captured gh env");
    let mut captured_path: Option<&str> = None;
    let mut captured_opt_locks: Option<&str> = None;
    let mut captured_gh_prompt_disabled: Option<&str> = None;
    for line in captured.lines() {
        if let Some(val) = line.strip_prefix("PATH=") {
            captured_path = Some(val);
        } else if let Some(val) = line.strip_prefix("GIT_OPTIONAL_LOCKS=") {
            captured_opt_locks = Some(val);
        } else if let Some(val) = line.strip_prefix("GH_PROMPT_DISABLED=") {
            captured_gh_prompt_disabled = Some(val);
        }
    }

    assert_eq!(
        captured_opt_locks,
        Some("0"),
        "gh must inherit GIT_OPTIONAL_LOCKS=0; captured:\n{captured}"
    );
    assert_eq!(
        captured_gh_prompt_disabled,
        Some("1"),
        "gh must inherit GH_PROMPT_DISABLED=1; captured:\n{captured}"
    );

    let gh_path = captured_path.expect("PATH line in gh env capture");
    let entries: Vec<PathBuf> = std::env::split_paths(gh_path).collect();
    assert!(
        entries
            .iter()
            .any(|p| canonical(p) == canonical(&trusted_bin)),
        "sanitized PATH passed to gh must include trusted bin; got: {gh_path}"
    );
    for entry in &entries {
        assert!(
            entry.is_absolute(),
            "sanitized PATH passed to gh must not contain relative entry `{}` (full PATH: {gh_path})",
            entry.display()
        );
        let canon_entry = canonical(entry);
        assert!(
            !canon_entry.starts_with(&repo.path),
            "sanitized PATH passed to gh must exclude repo-local entry `{}` (full PATH: {gh_path})",
            entry.display()
        );
        assert!(
            !canon_entry.starts_with(repo.common_dir()),
            "sanitized PATH passed to gh must exclude common_dir entry `{}` (full PATH: {gh_path})",
            entry.display()
        );
    }
}

fn snapshot_dir_files(root: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    fn walk(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, u64, std::time::SystemTime)>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("stat objects entry");
            if meta.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path.strip_prefix(base).expect("strip prefix").to_path_buf();
                let mtime = meta.modified().expect("entry mtime");
                out.push((rel, meta.len(), mtime));
            }
        }
    }
    let mut files = Vec::new();
    walk(root, root, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

#[test]
fn grove_ls_partial_clone_never_fetches_promisor_or_writes_objects() {
    let tmp = TempDir::new().expect("tempdir");
    let root = canonical(tmp.path());
    let origin = root.join("origin.git");
    let seed = root.join("seed");
    let clone = root.join("partial-repo");
    let home_dir = root.join("home");
    let grove_home = home_dir.join(".grove");

    fs::create_dir_all(&origin).expect("mkdir origin");
    fs::create_dir_all(&seed).expect("mkdir seed");
    fs::create_dir_all(&home_dir).expect("mkdir home");

    git_ok(&origin, &["init", "--bare", "-b", "main"]);
    git_ok(&origin, &["config", "uploadpack.allowfilter", "true"]);
    git_ok(
        &origin,
        &["config", "uploadpack.allowanysha1inwant", "true"],
    );

    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "Grove Test"]);
    git_ok(&seed, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&seed, &["config", "commit.gpgsign", "false"]);
    fs::write(seed.join("README.md"), "# partial clone repo\n").expect("write README");
    git_ok(&seed, &["add", "README.md"]);
    git_ok(&seed, &["commit", "-m", "initial commit"]);
    git_ok(
        &seed,
        &[
            "push",
            origin.to_str().expect("utf-8 origin"),
            "HEAD:refs/heads/main",
        ],
    );

    let origin_url = format!("file://{}", origin.display());
    git_ok(
        &root,
        &[
            "clone",
            "--filter=blob:none",
            &origin_url,
            clone.to_str().expect("utf-8 clone"),
        ],
    );
    git_ok(&clone, &["config", "user.name", "Grove Test"]);
    git_ok(&clone, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&clone, &["config", "commit.gpgsign", "false"]);

    // Enroll repository via `grove init --yes`.
    grove_cmd(&home_dir, &grove_home, &clone)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Push a new commit adding `.grove.toml` on `origin/main`, then fetch into the partial clone.
    // Because `remote.origin.partialclonefilter = blob:none`, `origin/main`'s `.grove.toml` blob
    // is NOT downloaded locally during `git fetch origin`.
    fs::write(
        seed.join(".grove.toml"),
        "version = 1\n\n[ports.vars]\nPORT = 4321\nAPI_PORT = 5432\n",
    )
    .expect("write .grove.toml");
    git_ok(&seed, &["add", ".grove.toml"]);
    git_ok(&seed, &["commit", "-m", "add .grove.toml on main"]);
    git_ok(
        &seed,
        &[
            "push",
            origin.to_str().expect("utf-8 origin"),
            "HEAD:refs/heads/main",
        ],
    );
    git_ok(&clone, &["fetch", "origin"]);

    // Confirm `origin/main`'s `.grove.toml` blob OID is genuinely missing locally before `grove ls`.
    let ls_tree = git_ok(
        &clone,
        &["ls-tree", "refs/remotes/origin/main", "--", ".grove.toml"],
    );
    let toml_blob_oid = ls_tree
        .split_whitespace()
        .nth(2)
        .expect("blob oid in ls-tree")
        .to_string();
    let missing_before = git_ok(
        &clone,
        &[
            "rev-list",
            "--objects",
            "--missing=print",
            "refs/remotes/origin/main",
        ],
    );
    assert!(
        missing_before
            .lines()
            .any(|line| line.trim() == format!("?{toml_blob_oid}")),
        "expected .grove.toml blob {toml_blob_oid} to be missing locally before grove ls:\n{missing_before}"
    );

    // Install an upload-pack trap on `origin` that records any promisor fetch attempt.
    let upload_pack_sentinel = root.join("upload-pack-invoked");
    let upload_pack_wrapper = root.join("trap-upload-pack.sh");
    write_executable(
        &upload_pack_wrapper,
        &format!(
            "#!/bin/sh\ntouch '{}'\nexec git-upload-pack \"$@\"\n",
            upload_pack_sentinel.display()
        ),
    );
    git_ok(
        &clone,
        &[
            "config",
            "remote.origin.uploadpack",
            upload_pack_wrapper.to_str().expect("utf-8 wrapper"),
        ],
    );

    let objects_dir = canonical(&clone.join(".git/objects"));
    let objects_before = snapshot_dir_files(&objects_dir);

    // Default `grove ls` (human table) must succeed without fetching or writing objects.
    let ls_table = grove_cmd(&home_dir, &grove_home, &clone)
        .arg("ls")
        .output()
        .expect("run grove ls on partial clone");
    assert!(
        ls_table.status.success(),
        "grove ls must succeed on partial clone; stderr: {}",
        String::from_utf8_lossy(&ls_table.stderr)
    );

    // Default `grove ls --json` must succeed, report default ports, and perform zero fetches/writes.
    let ls_json = grove_cmd(&home_dir, &grove_home, &clone)
        .args(["ls", "--json"])
        .output()
        .expect("run grove ls --json on partial clone");
    assert!(
        ls_json.status.success(),
        "grove ls --json must succeed on partial clone; stderr: {}",
        String::from_utf8_lossy(&ls_json.stderr)
    );

    assert!(
        !upload_pack_sentinel.exists(),
        "default grove ls must NEVER contact the promisor remote"
    );
    let objects_after = snapshot_dir_files(&objects_dir);
    assert_eq!(
        objects_before, objects_after,
        "default grove ls must write ZERO objects/packs into .git/objects"
    );

    let missing_after = git_ok(
        &clone,
        &[
            "rev-list",
            "--objects",
            "--missing=print",
            "refs/remotes/origin/main",
        ],
    );
    assert!(
        missing_after
            .lines()
            .any(|line| line.trim() == format!("?{toml_blob_oid}")),
        ".grove.toml blob {toml_blob_oid} must remain missing locally after grove ls:\n{missing_after}"
    );

    let payload: Value =
        serde_json::from_slice(&ls_json.stdout).expect("parse partial clone ls --json");
    let main_entry = payload["worktrees"]
        .as_array()
        .expect("worktrees array")
        .iter()
        .find(|w| w["branch"].as_str() == Some("main"))
        .expect("main worktree row");
    assert_eq!(
        main_entry["ports"]["PORT"], 3000,
        "missing local .grove.toml blob must fall back to default ports: {main_entry}"
    );
    assert!(
        main_entry["ports"].get("API_PORT").is_none(),
        "missing local .grove.toml blob must not populate tracked-only ports: {main_entry}"
    );

    // Now materialize `.grove.toml` locally via explicit checkout (expected to invoke upload-pack once).
    git_ok(
        &clone,
        &["checkout", "refs/remotes/origin/main", "--", ".grove.toml"],
    );
    assert!(
        upload_pack_sentinel.exists(),
        "sanity check: upload-pack trap must fire when Git actually fetches a missing blob"
    );
    fs::remove_file(&upload_pack_sentinel).expect("reset upload-pack sentinel");

    let objects_present_before = snapshot_dir_files(&objects_dir);
    let ls_present_json = grove_cmd(&home_dir, &grove_home, &clone)
        .args(["ls", "--json"])
        .output()
        .expect("run grove ls --json when .grove.toml is local");
    assert!(
        ls_present_json.status.success(),
        "grove ls --json must succeed when .grove.toml is local; stderr: {}",
        String::from_utf8_lossy(&ls_present_json.stderr)
    );
    assert!(
        !upload_pack_sentinel.exists(),
        "grove ls must not contact the promisor remote when .grove.toml is already local"
    );
    let objects_present_after = snapshot_dir_files(&objects_dir);
    assert_eq!(
        objects_present_before, objects_present_after,
        "grove ls must not write objects when .grove.toml is already local"
    );

    let present_payload: Value =
        serde_json::from_slice(&ls_present_json.stdout).expect("parse present ls --json");
    let present_main = present_payload["worktrees"]
        .as_array()
        .expect("worktrees array")
        .iter()
        .find(|w| w["branch"].as_str() == Some("main"))
        .expect("main worktree row");
    assert_eq!(
        present_main["ports"]["PORT"], 4321,
        "locally present .grove.toml in partial clone must be read by grove ls: {present_main}"
    );
    assert_eq!(
        present_main["ports"]["API_PORT"], 5432,
        "locally present .grove.toml in partial clone must populate API_PORT: {present_main}"
    );
}

#[test]
fn grove_doctor_scan_detects_cursor_origin_and_warns_on_unignored_nested_worktrees() {
    let temp = TempDir::new().expect("tempdir");
    let root = canonical(temp.path());
    let home_dir = root.join("home");
    let grove_home = root.join("grove-home");
    fs::create_dir_all(&home_dir).expect("home_dir");

    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("repo");
    git_ok(&repo, &["init", "-q", "-b", "main"]);
    git_ok(&repo, &["config", "user.name", "Test"]);
    git_ok(&repo, &["config", "user.email", "test@example.com"]);
    fs::write(repo.join("README.md"), "# repo\n").expect("readme");
    git_ok(&repo, &["add", "."]);
    git_ok(&repo, &["commit", "-q", "-m", "init"]);

    grove_cmd(&home_dir, &grove_home, &repo)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Add a nested Claude worktree without gitignoring `.claude/worktrees/` AND a Cursor worktree.
    let claude_wt = repo.join(".claude/worktrees/agent-a");
    let cursor_wt = home_dir.join(".cursor/worktrees/repo/agent-b");
    fs::create_dir_all(claude_wt.parent().unwrap()).expect("claude parent");
    fs::create_dir_all(cursor_wt.parent().unwrap()).expect("cursor parent");
    git_ok(
        &repo,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/claude-nested",
            claude_wt.to_str().unwrap(),
            "main",
        ],
    );
    git_ok(
        &repo,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/cursor-home",
            cursor_wt.to_str().unwrap(),
            "main",
        ],
    );

    let scan_before = grove_cmd(&home_dir, &grove_home, &repo)
        .args(["doctor", "--scan"])
        .output()
        .expect("run grove doctor --scan before gitignore");
    assert!(scan_before.status.success());
    let out_before = String::from_utf8_lossy(&scan_before.stdout);
    assert!(
        out_before.contains("cursor=1") && out_before.contains("claude=1"),
        "doctor --scan must count both cursor and claude origins:\n{out_before}"
    );
    assert!(
        out_before.contains("nested worktree directory `.claude/worktrees/` inside the main checkout is not gitignored"),
        "doctor --scan must warn when nested .claude/worktrees/ is not gitignored:\n{out_before}"
    );

    // Add `.claude/worktrees/` to `.gitignore` and verify the warning disappears.
    fs::write(repo.join(".gitignore"), ".claude/worktrees/\n").expect("write .gitignore");
    let scan_after = grove_cmd(&home_dir, &grove_home, &repo)
        .args(["doctor", "--scan"])
        .output()
        .expect("run grove doctor --scan after gitignore");
    assert!(scan_after.status.success());
    let out_after = String::from_utf8_lossy(&scan_after.stdout);
    assert!(
        !out_after.contains("is not gitignored"),
        "doctor --scan must clear nested worktree warning once gitignored:\n{out_after}"
    );
}
