mod support;

use grove::config::{read_json, EnvConfig, GroveHome, PortsConfig, SlotsState};
use grove::git::GitRunner;
use grove::hooks::{
    has_claude_session_start, install_claude_session_start, install_post_checkout_hook,
    remove_claude_session_start, HookInstallOutcome, GROVE_HOOK_SENTINEL,
};
use grove::locks::LockManager;
use grove::ports::{
    allocate_or_get_slot, clear_pending_slot_reservation, patch_worktree_env_files,
    reallocate_slot, SlotRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use support::{canonical, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

fn setup_grove_home() -> (TempDir, GroveHome) {
    let temp = TempDir::new().expect("create grove home tempdir");
    let root = canonical(temp.path()).join("grove-home");
    let home = GroveHome::ensure_initialized_at(root).expect("init grove home");
    (temp, home)
}

fn worktree_gitdir(wt_path: &Path) -> PathBuf {
    let raw = git_ok(
        wt_path,
        &["rev-parse", "--path-format=absolute", "--git-dir"],
    );
    canonical(Path::new(&raw))
}

#[test]
fn install_post_checkout_hook_backs_up_symlink_and_refuses_existing_orig() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();

    let hook_target = hooks_dir.join("my-custom-hook");
    fs::write(&hook_target, "#!/bin/sh\necho custom\n").unwrap();
    let hook_path = hooks_dir.join("post-checkout");
    symlink("my-custom-hook", &hook_path).unwrap();

    let outcome = install_post_checkout_hook(&repo.common_dir(), &home).unwrap();
    let orig_path = hooks_dir.join("post-checkout.grove-orig");
    assert_eq!(
        outcome,
        HookInstallOutcome::InstalledWithBackup {
            orig_path: orig_path.clone()
        }
    );
    assert!(
        fs::symlink_metadata(&orig_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "relative symlink must be preserved at post-checkout.grove-orig"
    );
    assert!(fs::read_to_string(&hook_path)
        .unwrap()
        .contains(GROVE_HOOK_SENTINEL));

    // If another tool replaces `post-checkout` while `.grove-orig` already exists, refuse.
    fs::write(&hook_path, "#!/bin/sh\necho third-party\n").unwrap();
    let refused = install_post_checkout_hook(&repo.common_dir(), &home).unwrap();
    assert_eq!(
        refused,
        HookInstallOutcome::RefusedOrigExists {
            hook_path: hook_path.clone(),
            orig_path: orig_path.clone(),
        }
    );
    assert_eq!(
        fs::read_to_string(&hook_path).unwrap(),
        "#!/bin/sh\necho third-party\n"
    );
    assert!(fs::symlink_metadata(&orig_path)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn claude_session_start_serializes_concurrent_writers_without_stray_lockfiles() {
    let (_home_tmp, home) = setup_grove_home();
    let temp = TempDir::new().unwrap();
    let real_dir = temp.path().join("dotfiles");
    let claude_dir = temp.path().join("claude");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&claude_dir).unwrap();

    let real_settings = real_dir.join("settings.json");
    let link_settings = claude_dir.join("settings.json");
    fs::write(
        &real_settings,
        r#"{
  "theme": "dark",
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          { "type": "command", "command": "echo user-hook" }
        ]
      }
    ]
  }
}
"#,
    )
    .unwrap();
    symlink(&real_settings, &link_settings).unwrap();

    let settings_arc = Arc::new(link_settings.clone());
    let home_arc = Arc::new(home.clone());
    let mut handles = Vec::new();
    for i in 0..6 {
        let s = Arc::clone(&settings_arc);
        let h = Arc::clone(&home_arc);
        handles.push(thread::spawn(move || {
            for _ in 0..4 {
                if i % 2 == 0 {
                    install_claude_session_start(&s, &h).unwrap();
                } else {
                    let _ = remove_claude_session_start(&s).unwrap();
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    // Final install leaves a clean, valid settings.json preserving the user hook & symlink.
    install_claude_session_start(&link_settings, &home).unwrap();
    assert!(has_claude_session_start(&link_settings));
    assert!(fs::symlink_metadata(&link_settings)
        .unwrap()
        .file_type()
        .is_symlink());

    let parsed: Value = serde_json::from_str(&fs::read_to_string(&real_settings).unwrap()).unwrap();
    assert_eq!(parsed["theme"], "dark");
    let session_arr = parsed["hooks"]["SessionStart"].as_array().unwrap();
    assert!(
        session_arr.iter().any(|entry| {
            entry["hooks"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|h| h["command"] == "echo user-hook"))
        }),
        "user hook must survive concurrent installs/removals: {parsed}"
    );

    // Ensure zero stray lock or temp files exist in either directory.
    let real_entries: Vec<String> = fs::read_dir(&real_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(real_entries, vec!["settings.json".to_string()]);
    let claude_entries: Vec<String> = fs::read_dir(&claude_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(claude_entries, vec!["settings.json".to_string()]);
}

#[test]
fn reallocate_slot_releases_idle_old_slot_after_successful_patch() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n**/.env*\n", "ignore dotenv");

    let wt1 = repo.add_worktree("wt1", "feat/realloc-ok-1");
    let wt2 = repo.add_worktree("wt2", "feat/realloc-ok-2");
    let gd1 = worktree_gitdir(&wt1);
    let gd2 = worktree_gitdir(&wt2);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();
    let env_cfg = EnvConfig::default();

    let ports_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 32400)]),
        files: BTreeMap::new(),
    };

    let req1 = SlotRequest {
        repo_id: "repo-release-old".to_string(),
        gitdir: gd1.clone(),
        worktree_path: wt1.clone(),
        ports_config: ports_cfg.clone(),
        is_primary: false,
        lock_deadline: None,
    };
    let a1 = allocate_or_get_slot(&home, &locks, &req1).unwrap();
    assert_eq!(a1.slot, 1);
    patch_worktree_env_files(&git, &wt1, &gd1, &a1, &env_cfg).unwrap();

    let reallocated = reallocate_slot(&home, &locks, &git, &req1, &env_cfg).unwrap();
    assert_eq!(reallocated.slot, 2);
    assert!(
        !home.root.join("slots-pending.json").exists(),
        "pending reservation file must be removed after commit"
    );

    // Because slot 1's port is idle and reallocation committed, wt2 can immediately claim slot 1.
    let a2 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "repo-release-old".to_string(),
            gitdir: gd2,
            worktree_path: wt2,
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .unwrap();
    assert_eq!(
        a2.slot, 1,
        "idle old slot 1 must become available after successful reallocation"
    );
}

#[test]
fn reallocate_slot_rolls_back_first_target_when_second_target_parent_is_readonly() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n**/.env*\n", "ignore dotenv");

    let wt = repo.add_worktree("wt1", "feat/partial-dotenv-fail");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();
    let env_cfg = EnvConfig::default();

    let dir_a = wt.join("a");
    let dir_b = wt.join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(dir_a.join(".env.local"), "PORT=32500\nCUSTOM_A=keep\n").unwrap();
    fs::write(dir_b.join(".env.local"), "PORT=32500\nCUSTOM_B=keep\n").unwrap();

    let ports_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 32500)]),
        files: BTreeMap::from([
            (
                "a/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
            (
                "b/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
        ]),
    };

    let req = SlotRequest {
        repo_id: "repo-partial-fail".to_string(),
        gitdir: gd.clone(),
        worktree_path: wt.clone(),
        ports_config: ports_cfg.clone(),
        is_primary: false,
        lock_deadline: None,
    };

    let a1 = allocate_or_get_slot(&home, &locks, &req).unwrap();
    assert_eq!(a1.slot, 1);
    patch_worktree_env_files(&git, &wt, &gd, &a1, &env_cfg).unwrap();

    let pre_a = fs::read_to_string(dir_a.join(".env.local")).unwrap();
    let pre_b = fs::read_to_string(dir_b.join(".env.local")).unwrap();
    assert!(pre_a.contains("PORT=32501"));
    assert!(pre_b.contains("PORT=32501"));

    // Make `b/` readable (so preflight passes) but non-writable (so second replacement fails).
    let _ro_b = ReadOnlyGuard::make_readonly_recursive(&dir_b);

    let err = reallocate_slot(&home, &locks, &git, &req, &env_cfg)
        .expect_err("reallocation must fail when second target parent dir is read-only");
    assert!(!err.to_string().is_empty());

    // Target 1 (`a/.env.local`) MUST be rolled back to slot 1 (matching `b/.env.local` and `slots.json`).
    assert_eq!(
        fs::read_to_string(dir_a.join(".env.local")).unwrap(),
        pre_a,
        "first target must be rolled back to exact pre-reallocation content"
    );
    assert_eq!(fs::read_to_string(dir_b.join(".env.local")).unwrap(), pre_b);

    let persisted: SlotsState = read_json(&home.slots_path()).unwrap();
    assert_eq!(
        persisted.entries[gd.to_str().unwrap()].slot,
        1,
        "slots.json must be restored to slot 1 after clean dotenv rollback"
    );
    assert!(!home.root.join("slots-pending.json").exists());
    assert!(!gd.join("grove-port-patch-recovery.json").exists());

    // Also verify newly synthesized target 1 is unlinked on rollback when target 2 fails.
    fs::remove_file(dir_a.join(".env.local")).unwrap();
    let _err2 = reallocate_slot(&home, &locks, &git, &req, &env_cfg)
        .expect_err("reallocation must fail again with read-only b/");
    assert!(
        !dir_a.join(".env.local").exists(),
        "newly synthesized first target must be removed when rolling back partial reallocation"
    );
    let persisted2: SlotsState = read_json(&home.slots_path()).unwrap();
    assert_eq!(persisted2.entries[gd.to_str().unwrap()].slot, 1);
}

#[test]
fn clear_pending_slot_reservation_avoids_slots_lock_when_only_sibling_is_pending() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    let wt1 = repo.add_worktree("wt1", "feat/pending-fast-1");
    let wt2 = repo.add_worktree("wt2", "feat/pending-fast-2");
    let gd1 = worktree_gitdir(&wt1);
    let gd2 = worktree_gitdir(&wt2);
    let locks = LockManager::from_home(&home);

    let pending_json = json!({
        "version": 1,
        "entries": {
            gd2.to_str().unwrap(): {
                "repo_id": "repo-fastpath",
                "worktree_path": wt2.to_str().unwrap(),
                "slot": 2,
                "ports": [34102]
            }
        }
    });
    fs::write(
        home.root.join("slots-pending.json"),
        serde_json::to_vec_pretty(&pending_json).unwrap(),
    )
    .unwrap();

    let _held_slots = locks.acquire_slots(None).unwrap();
    let expired = Instant::now().checked_sub(Duration::from_secs(1));

    // `wt1` has no entry in `slots-pending.json` and must return Ok(()) without waiting on `slots.lock`.
    clear_pending_slot_reservation(&home, &locks, &gd1, expired).unwrap();
}

#[test]
fn hydrate_retry_reconciles_leftover_recovery_journal_target_removed_from_config() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n**/.env*\n", "ignore dotenv");

    let wt = repo.add_worktree("wt1", "feat/journal-reconcile-hydrate");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();
    let env_cfg = EnvConfig::default();

    let dir_a = wt.join("a");
    let dir_b = wt.join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

    let cfg_b_only = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::new(),
        files: BTreeMap::from([(
            "b/.env.local".to_string(),
            BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
        )]),
    };
    let req = SlotRequest {
        repo_id: "repo-hydrate-reconcile".to_string(),
        gitdir: gd.clone(),
        worktree_path: wt.clone(),
        ports_config: cfg_b_only,
        is_primary: false,
        lock_deadline: None,
    };
    let assigned = allocate_or_get_slot(&home, &locks, &req).unwrap();
    assert_eq!(assigned.slot, 1);

    // Simulate a leftover Grove-created `a/.env.local` from a prior failed reallocation that
    // is recorded ONLY in `grove-port-patch-recovery.json` (not in `grove-port-targets.json`).
    let leftover_body =
        "# >>> grove managed ports >>>\nDB_SCHEMA=schema_2\n# <<< grove managed ports <<<\n";
    let a_file = dir_a.join(".env.local");
    fs::write(&a_file, leftover_body).unwrap();
    let leftover_hex: String = leftover_body
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let recovery_path = gd.join("grove-port-patch-recovery.json");
    let recovery_json = json!({
        "version": 1,
        "target_slot": 2,
        "entries": [
            {
                "rel_key": "a/.env.local",
                "existed": false,
                "secret_mode": 384,
                "original_bytes_hex": null,
                "new_bytes_hex": leftover_hex
            }
        ]
    });
    fs::write(
        &recovery_path,
        serde_json::to_vec_pretty(&recovery_json).unwrap(),
    )
    .unwrap();

    // If `a/.env.local` is externally modified without a managed block, patching MUST fail
    // and retain the recovery journal.
    fs::write(&a_file, "DB_SCHEMA=schema_2\nMANUAL=1\n").unwrap();
    let err = patch_worktree_env_files(&git, &wt, &gd, &assigned, &env_cfg)
        .expect_err("must retain recovery journal when leftover target was externally modified");
    assert!(err.to_string().contains("cannot safely reconcile"));
    assert!(recovery_path.exists());

    // Once `a/.env.local` matches the Grove-created file, patching reconciles and removes it
    // cleanly along with the recovery journal.
    fs::write(&a_file, leftover_body).unwrap();
    patch_worktree_env_files(&git, &wt, &gd, &assigned, &env_cfg).unwrap();
    assert!(!a_file.exists());
    assert!(!recovery_path.exists());
    assert!(fs::read_to_string(dir_b.join(".env.local"))
        .unwrap()
        .contains("DB_SCHEMA=schema_1"));
}

#[test]
fn hydrate_retry_accepts_completed_cleanup_and_reconciles_managed_targets_from_journal() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n**/.env*\n", "ignore dotenv");

    let wt = repo.add_worktree("wt1", "feat/journal-cleanup-and-managed-targets");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();
    let env_cfg = EnvConfig::default();

    let dir_a = wt.join("a");
    let dir_b = wt.join("b");
    let dir_c = wt.join("c");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();
    fs::write(dir_b.join(".env.local"), "DB_SCHEMA=schema_0\n").unwrap();

    let cfg_b_only = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::new(),
        files: BTreeMap::from([(
            "b/.env.local".to_string(),
            BTreeMap::from([("DB_SCHEMA".to_string(), "schema_{{GROVE_SLOT}}".to_string())]),
        )]),
    };
    let req = SlotRequest {
        repo_id: "repo-hydrate-cleanup-managed".to_string(),
        gitdir: gd.clone(),
        worktree_path: wt.clone(),
        ports_config: cfg_b_only,
        is_primary: false,
        lock_deadline: None,
    };
    let assigned = allocate_or_get_slot(&home, &locks, &req).unwrap();
    assert_eq!(assigned.slot, 1);

    // `a/.env.local` represents a completed cleanup write (`cleanup: true`) whose journal
    // was not yet removed before interruption. `c/.env.local` represents an unchanged active
    // target recorded ONLY in `managed_targets` (not in `entries` or `grove-port-targets.json`).
    let a_file = dir_a.join(".env.local");
    let c_file = dir_c.join(".env.local");
    let a_orig_with_block = "# >>> grove managed ports >>>\nDB_SCHEMA=schema_2\n# <<< grove managed ports <<<\n\nUSER_A=keep\n";
    let a_cleaned = "USER_A=keep\n";
    fs::write(&a_file, a_cleaned).unwrap();
    fs::write(
        &c_file,
        "# >>> grove managed ports >>>\nDB_SCHEMA=schema_2\n# <<< grove managed ports <<<\n",
    )
    .unwrap();

    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let recovery_path = gd.join("grove-port-patch-recovery.json");
    let recovery_json = json!({
        "version": 1,
        "target_slot": 2,
        "entries": [
            {
                "rel_key": "a/.env.local",
                "existed": true,
                "secret_mode": 384,
                "original_bytes_hex": hex(a_orig_with_block.as_bytes()),
                "new_bytes_hex": hex(a_cleaned.as_bytes()),
                "cleanup": true
            }
        ],
        "managed_targets": ["a/.env.local", "b/.env.local", "c/.env.local"],
        "synthesized_managed_targets": ["c/.env.local"]
    });
    fs::write(
        &recovery_path,
        serde_json::to_vec_pretty(&recovery_json).unwrap(),
    )
    .unwrap();

    // Retry recognizes `a/.env.local` as already cleaned up, reconciles and removes
    // `c/.env.local` via `managed_targets`, patches `b/.env.local`, and clears the journal.
    patch_worktree_env_files(&git, &wt, &gd, &assigned, &env_cfg).unwrap();
    assert_eq!(fs::read_to_string(&a_file).unwrap(), a_cleaned);
    assert!(
        !c_file.exists(),
        "stale target listed only in journal managed_targets must be removed on retry"
    );
    assert!(fs::read_to_string(dir_b.join(".env.local"))
        .unwrap()
        .contains("DB_SCHEMA=schema_1"));
    assert!(!recovery_path.exists());
}
