mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    write_json_atomic, GroveHome, QuarantineMode, QuarantinePhase, QuarantineRecord, SavedManifest,
    StartMarker, UserConfig, STATE_SCHEMA_VERSION,
};
use grove::git::GitRunner;
use grove::hooks::{self, HookInstallOutcome, GROVE_HOOK_SENTINEL, MAX_ADDITIONAL_CONTEXT_BYTES};
use grove::hydrate::HydrateOutcome;
use grove::locks::LockManager;
use grove::quarantine::enter_quarantine;
use grove::restore::list_snapshots;
use grove::trust::TrustState;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

fn grove_cmd(home_dir: &Path, grove_home: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::cargo_bin("grove").expect("grove bin");
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&src_path, &dst_path);
        } else if ty.is_symlink() {
            let target = fs::read_link(&src_path).expect("read link");
            symlink(&target, &dst_path).expect("recreate symlink");
        } else {
            fs::copy(&src_path, &dst_path).expect("copy file");
            let perms = fs::metadata(&src_path).expect("meta").permissions();
            fs::set_permissions(&dst_path, perms).expect("set perms");
        }
    }
}

#[test]
fn init_enrolls_repo_wires_hooks_and_cp_r_gets_fresh_uuid() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove-custom");

    // Pre-create a symlinked ~/.claude/settings.json pointing to a dotfiles target with an existing hook.
    let dotfiles_dir = home_dir.join("dotfiles");
    fs::create_dir_all(&dotfiles_dir).expect("dotfiles dir");
    let real_settings = dotfiles_dir.join("claude-settings.json");
    fs::write(
        &real_settings,
        r#"{
  "theme": "dark",
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          { "type": "command", "command": "/usr/bin/true" }
        ]
      }
    ]
  }
}
"#,
    )
    .expect("write real settings");
    let claude_dir = home_dir.join(".claude");
    fs::create_dir_all(&claude_dir).expect("claude dir");
    let settings_link = claude_dir.join("settings.json");
    symlink(&real_settings, &settings_link).expect("symlink settings.json");

    // Run `grove init --yes` in original repo.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Verify <common-dir>/grove/id, launcher, post-checkout wrapper, skill, and symlinked settings.json.
    let id_path = repo.common_dir().join("grove").join("id");
    assert!(id_path.is_file(), "expected <common-dir>/grove/id");
    let orig_id = fs::read_to_string(&id_path)
        .expect("read grove/id")
        .trim()
        .to_string();
    assert!(!orig_id.is_empty());

    let launcher = grove_home.join("bin").join("grove");
    assert!(launcher.is_file(), "expected $GROVE_HOME/bin/grove");
    let launcher_mode = fs::metadata(&launcher).unwrap().permissions().mode() & 0o777;
    assert_eq!(launcher_mode, 0o700, "launcher must be mode 0700");

    let hook_path = repo.common_dir().join("hooks").join("post-checkout");
    let hook_body = fs::read_to_string(&hook_path).expect("read post-checkout");
    assert!(hook_body.contains(GROVE_HOOK_SENTINEL));
    assert!(hook_body.contains("--grove-v2"));
    assert!(hook_body.contains("${GROVE_HOME:-$HOME/.grove}/bin/grove"));
    let hook_mode = fs::metadata(&hook_path).unwrap().permissions().mode() & 0o111;
    assert_ne!(hook_mode, 0, "post-checkout must be executable");

    // Verify symlink preserved at ~/.claude/settings.json and SessionStart hook wired cleanly.
    assert!(
        fs::symlink_metadata(&settings_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "~/.claude/settings.json symlink must be preserved"
    );
    assert_eq!(
        fs::read_link(&settings_link).unwrap(),
        real_settings,
        "symlink target must remain intact"
    );
    let settings_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&real_settings).unwrap()).unwrap();
    assert_eq!(settings_val["theme"], "dark");
    let session_hooks = settings_val["hooks"]["SessionStart"]
        .as_array()
        .expect("SessionStart array");
    assert_eq!(
        session_hooks.len(),
        2,
        "must preserve existing SessionStart hook and add Grove hook"
    );
    let grove_entry = session_hooks
        .iter()
        .find(|entry| {
            entry["hooks"].as_array().is_some_and(|arr| {
                arr.iter().any(|h| {
                    h["command"]
                        .as_str()
                        .is_some_and(|c| c.contains("--grove-v2") && c.contains("--session-start"))
                })
            })
        })
        .expect("grove SessionStart entry");
    assert_eq!(grove_entry["matcher"], "startup|resume|clear|compact");
    let grove_hook_cmd = grove_entry["hooks"][0]["command"].as_str().unwrap();
    assert!(
        grove_hook_cmd.contains("${GROVE_HOME:-$HOME/.grove}/bin/grove"),
        "SessionStart command must probe GROVE_HOME launcher first"
    );
    assert_eq!(grove_entry["hooks"][0]["timeout"], 300);

    // Skill installed.
    let skill_path = home_dir.join(".claude/skills/grove/SKILL.md");
    assert!(skill_path.is_file(), "expected installed SKILL.md");

    // Repeated `grove init --yes` is idempotent (still 2 SessionStart entries, same UUID).
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let settings_after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&real_settings).unwrap()).unwrap();
    assert_eq!(
        settings_after["hooks"]["SessionStart"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "repeated grove init must not duplicate SessionStart entries"
    );
    assert_eq!(
        fs::read_to_string(&id_path).unwrap().trim(),
        orig_id,
        "repeated grove init in same repo must preserve UUID"
    );

    // Simulate `cp -R repo repo_copy` and run `grove init --yes` in repo_copy.
    let repo_copy = repo.root.join("repo_copy");
    copy_dir_recursive(&repo.path, &repo_copy);
    grove_cmd(&home_dir, &grove_home, &repo_copy)
        .args(["init", "--yes"])
        .assert()
        .success();

    let copy_id = fs::read_to_string(repo_copy.join(".git/grove/id"))
        .expect("read copy grove/id")
        .trim()
        .to_string();
    assert_ne!(
        copy_id, orig_id,
        "cp -R copy must get a fresh UUID instead of stealing original enrollment"
    );

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config.toml");
    assert_eq!(
        cfg.repos.len(),
        2,
        "both original and cp -R copy must remain enrolled separately"
    );
    let orig_enrollment = cfg
        .repos
        .values()
        .find(|e| e.id == orig_id)
        .expect("original enrollment must still exist");
    assert_eq!(orig_enrollment.canonical_common_dir, repo.common_dir());
}

#[test]
fn post_checkout_chaining_runs_orig_on_full_trust_and_passthrough_but_blocks_untrusted_pr() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let marker = repo.root.join("orig-hook-marker.log");

    // Install pre-existing post-checkout hook before `grove init`.
    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let hook_path = hooks_dir.join("post-checkout");
    let orig_script = format!("#!/bin/sh\necho \"$1 $2 $3\" >> '{}'\n", marker.display());
    fs::write(&hook_path, &orig_script).expect("write prior post-checkout");
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).expect("chmod hook");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let orig_backup = hooks_dir.join("post-checkout.grove-orig");
    assert!(
        orig_backup.is_file(),
        "prior post-checkout must be moved to post-checkout.grove-orig"
    );
    assert_eq!(fs::read_to_string(&orig_backup).unwrap(), orig_script);

    // Refuses to clobber .grove-orig if a third-party tool overwrites post-checkout.
    let gh = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let saved_wrapper = fs::read_to_string(&hook_path).unwrap();
    fs::write(&hook_path, "#!/bin/sh\necho third-party\n").unwrap();
    let outcome = hooks::install_post_checkout_hook(&repo.common_dir(), &gh).unwrap();
    assert!(
        matches!(outcome, HookInstallOutcome::RefusedOrigExists { .. }),
        "must refuse to clobber existing post-checkout.grove-orig; got {outcome:?}"
    );
    assert_eq!(
        fs::read_to_string(&orig_backup).unwrap(),
        orig_script,
        "post-checkout.grove-orig must remain untouched"
    );
    // Restore grove wrapper for the chaining checks.
    fs::write(&hook_path, &saved_wrapper).unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Full-Trust linked worktree branch checkout (flag=1) -> orig runs!
    let wt_trusted = repo.add_worktree("wt-trusted", "feat/trusted");
    let head = repo.head_oid();
    let zeros = "0000000000000000000000000000000000000000";
    grove_cmd(&home_dir, &grove_home, &wt_trusted)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            zeros,
            &head,
            "1",
        ])
        .assert()
        .success();
    let marker_after_full = fs::read_to_string(&marker).expect("marker written on FullTrust");
    assert!(marker_after_full.contains(&format!("{zeros} {head} 1")));

    // 2. Pass-through file checkout (flag=0) -> orig runs!
    fs::remove_file(&marker).unwrap();
    grove_cmd(&home_dir, &grove_home, &wt_trusted)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            &head,
            &head,
            "0",
        ])
        .assert()
        .success();
    let marker_after_flag0 = fs::read_to_string(&marker).expect("marker written on flag=0");
    assert!(marker_after_flag0.contains(&format!("{head} {head} 0")));

    // 3. Untrusted PR checkout -> orig MUST NOT run by default!
    // Create an untrusted PR commit on origin at refs/remotes/origin/pr/42 (not ancestor of main).
    let pr_wt = repo.add_worktree("wt-pr", "pr-42-local");
    fs::write(pr_wt.join("pr.txt"), "fork pr change\n").unwrap();
    git_ok(&pr_wt, &["add", "pr.txt"]);
    git_ok(&pr_wt, &["commit", "-m", "fork pr commit"]);
    let pr_oid = git_ok(&pr_wt, &["rev-parse", "HEAD"]);
    // Mark as PR ref and wipe local reflog so it's strictly an untrusted PR commit.
    repo.git(&["update-ref", "refs/remotes/origin/pr/42", &pr_oid]);
    let wt_pr_review = repo.add_worktree_detached("wt-pr-review", &pr_oid);

    fs::remove_file(&marker).unwrap();
    grove_cmd(&home_dir, &grove_home, &wt_pr_review)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            zeros,
            &pr_oid,
            "1",
        ])
        .assert()
        .success();
    assert!(
        !marker.exists(),
        "post-checkout.grove-orig MUST NOT run on UntrustedPr when chain_untrusted_orig = false"
    );

    // 3b. File checkout (flag=0) and in-progress Git ops on the untrusted PR worktree are
    // pass-through skips for hydration, but must NOT chain the saved hook either.
    grove_cmd(&home_dir, &grove_home, &wt_pr_review)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            &pr_oid,
            &pr_oid,
            "0",
        ])
        .assert()
        .success();
    assert!(
        !marker.exists(),
        "post-checkout.grove-orig MUST NOT run on a flag=0 file checkout in an untrusted PR worktree"
    );
    let pr_gitdir = PathBuf::from(git_ok(
        &wt_pr_review,
        &["rev-parse", "--path-format=absolute", "--git-dir"],
    ));
    fs::write(pr_gitdir.join("MERGE_HEAD"), format!("{pr_oid}\n")).unwrap();
    grove_cmd(&home_dir, &grove_home, &wt_pr_review)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            zeros,
            &pr_oid,
            "1",
        ])
        .assert()
        .success();
    fs::remove_file(pr_gitdir.join("MERGE_HEAD")).unwrap();
    assert!(
        !marker.exists(),
        "post-checkout.grove-orig MUST NOT run during an in-progress Git op in an untrusted PR worktree"
    );

    // 4. Enable `hooks.chain_untrusted_orig = true` -> orig runs on UntrustedPr.
    let mut cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    for entry in cfg.repos.values_mut() {
        entry.hooks.chain_untrusted_orig = Some(true);
    }
    cfg.save_atomic(&grove_home.join("config.toml")).unwrap();

    grove_cmd(&home_dir, &grove_home, &wt_pr_review)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            zeros,
            &pr_oid,
            "1",
        ])
        .assert()
        .success();
    assert!(
        marker.exists(),
        "post-checkout.grove-orig must run when hooks.chain_untrusted_orig = true"
    );
}

#[test]
fn grove_new_on_untrusted_pr_disables_hooks_and_filters_and_exits_zero() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Set up gitignored `.env.local` in main with a secret.
    repo.commit_file(".gitignore", ".env*\n", "ignore env files");
    fs::write(
        repo.path.join(".env.local"),
        "API_SECRET=super-secret-value\n",
    )
    .unwrap();
    repo.git(&["push", "origin", "main"]);

    // Enroll repo first.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create a fork PR commit in an external clone (so it has no local reflog lineage in `repo`)
    // and push it to `origin` under `refs/pull/99/head`, then fetch into `refs/remotes/origin/pr/99`.
    let fork_dir = repo.root.join("fork");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_dir.to_str().unwrap(),
        ],
    );
    git_ok(&fork_dir, &["config", "user.name", "Fork Author"]);
    git_ok(&fork_dir, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_dir, &["config", "commit.gpgsign", "false"]);
    fs::write(fork_dir.join(".gitattributes"), "*.filtered filter=evil\n").unwrap();
    fs::write(fork_dir.join("payload.filtered"), "raw-payload-bytes\n").unwrap();
    git_ok(&fork_dir, &["add", ".gitattributes", "payload.filtered"]);
    git_ok(&fork_dir, &["commit", "-m", "untrusted fork PR"]);
    git_ok(&fork_dir, &["push", "origin", "HEAD:refs/pull/99/head"]);

    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/99/head:refs/remotes/origin/pr/99",
    ]);

    // Configure BOTH a relative `core.hooksPath` hook AND a custom smudge filter in `repo`
    // that write marker files if executed!
    let hook_marker = repo.root.join("evil-hook-ran");
    let filter_marker = repo.root.join("evil-filter-ran");

    let githooks_dir = repo.path.join(".githooks");
    fs::create_dir_all(&githooks_dir).unwrap();
    let evil_hook = githooks_dir.join("post-checkout");
    fs::write(
        &evil_hook,
        format!("#!/bin/sh\ntouch '{}'\n", hook_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&evil_hook, fs::Permissions::from_mode(0o755)).unwrap();
    repo.git(&["config", "core.hooksPath", ".githooks"]);

    let evil_filter = repo.root.join("evil-smudge.sh");
    fs::write(
        &evil_filter,
        format!("#!/bin/sh\ntouch '{}'\ncat\n", filter_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&evil_filter, fs::Permissions::from_mode(0o755)).unwrap();
    repo.git(&[
        "config",
        "filter.evil.smudge",
        evil_filter.to_str().unwrap(),
    ]);
    repo.git(&["config", "filter.evil.clean", "cat"]);

    // Run `grove new pr-review origin/pr/99`.
    let output = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "pr-review", "origin/pr/99"])
        .output()
        .expect("run grove new");

    assert!(
        output.status.success(),
        "grove new on untrusted PR must exit 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must contain ONLY the checkout path; got: {stdout_str:?}"
    );
    let wt_path = PathBuf::from(lines[0]);
    assert!(wt_path.is_dir(), "created worktree must exist on disk");
    assert!(
        wt_path.join("payload.filtered").is_file(),
        "worktree files must be checked out"
    );

    // Neither hook nor custom smudge filter may have executed!
    assert!(
        !hook_marker.exists(),
        "relative core.hooksPath hook MUST NOT execute during grove new"
    );
    assert!(
        !filter_marker.exists(),
        "custom smudge filter MUST NOT execute during untrusted PR grove new"
    );

    // Main's `.env.local` secret MUST NOT be copied!
    let env_in_wt = wt_path.join(".env.local");
    if env_in_wt.exists() {
        let env_contents = fs::read_to_string(&env_in_wt).unwrap();
        assert!(
            !env_contents.contains("API_SECRET"),
            "main .env.local secrets must NOT be copied into untrusted PR worktree"
        );
    }

    // Verify grove-origin and grove-start.json written under wt gitdir.
    let dot_git = fs::read_to_string(wt_path.join(".git")).unwrap();
    let wt_gitdir = PathBuf::from(dot_git.trim().strip_prefix("gitdir:").unwrap().trim());
    assert_eq!(
        fs::read_to_string(wt_gitdir.join("grove-origin"))
            .unwrap()
            .trim(),
        "grove"
    );
    let start: StartMarker = grove::config::read_json(&wt_gitdir.join("grove-start.json")).unwrap();
    assert!(!start.start_trusted);

    // Also verify Full-Trust `grove new feat-trusted` copies secrets and prints ONLY path on stdout.
    repo.git(&["config", "--unset", "core.hooksPath"]);
    let ok_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat-trusted"])
        .output()
        .expect("run grove new feat-trusted");
    assert!(
        ok_out.status.success(),
        "grove new feat-trusted failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_stdout = String::from_utf8(ok_out.stdout).unwrap();
    let ok_lines: Vec<&str> = ok_stdout.lines().collect();
    assert_eq!(ok_lines.len(), 1);
    let trusted_wt = PathBuf::from(ok_lines[0]);
    let trusted_env = fs::read_to_string(trusted_wt.join(".env.local")).unwrap();
    assert!(
        trusted_env.contains("API_SECRET=super-secret-value"),
        "FullTrust grove new must copy main .env.local secrets"
    );
}

#[test]
fn session_start_writes_claude_env_file_and_valid_json_without_trust_hints() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. FullTrust linked worktree.
    let wt_trusted = repo.add_worktree("wt-ss-trusted", "feat/ss-trusted");
    let env_file = home_dir.join("claude.env");

    let out = grove_cmd(&home_dir, &grove_home, &wt_trusted)
        .env("CLAUDE_ENV_FILE", &env_file)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .output()
        .expect("run session-start");
    assert!(
        out.status.success(),
        "session-start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let env_body = fs::read_to_string(&env_file).expect("CLAUDE_ENV_FILE written");
    assert!(env_body.contains("export GROVE_WORKTREE="));
    assert!(env_body.contains("export GROVE_EXPORTED_KEYS="));
    assert!(env_body.contains("export GROVE_SLOT="));
    assert!(env_body.contains("export PORT="));

    let stdout_text = String::from_utf8(out.stdout).unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(stdout_text.trim()).expect("stdout must be valid JSON");
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext string");
    assert!(ctx.len() <= MAX_ADDITIONAL_CONTEXT_BYTES);
    assert!(ctx.contains("GROVE_SLOT="));
    assert!(ctx.contains("PORT="));
    assert!(!ctx.contains("--trust"));

    // 2. UntrustedPr worktree: stdout JSON MUST NOT contain "--trust".
    let fork_dir = repo.root.join("fork-ss");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_dir.to_str().unwrap(),
        ],
    );
    git_ok(&fork_dir, &["config", "user.name", "Fork Author"]);
    git_ok(&fork_dir, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_dir, &["config", "commit.gpgsign", "false"]);
    fs::write(fork_dir.join("fork.txt"), "hello\n").unwrap();
    git_ok(&fork_dir, &["add", "fork.txt"]);
    git_ok(&fork_dir, &["commit", "-m", "fork commit"]);
    git_ok(&fork_dir, &["push", "origin", "HEAD:refs/pull/77/head"]);
    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/77/head:refs/remotes/origin/pr/77",
    ]);

    let wt_pr = repo.add_worktree_detached("wt-ss-pr", "refs/remotes/origin/pr/77");
    let pr_env_file = home_dir.join("claude-pr.env");
    let pr_out = grove_cmd(&home_dir, &grove_home, &wt_pr)
        .env("CLAUDE_ENV_FILE", &pr_env_file)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .output()
        .expect("run session-start on PR");
    assert!(pr_out.status.success());

    let pr_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&pr_out.stdout).trim())
            .expect("PR stdout valid JSON");
    assert_eq!(
        pr_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let pr_ctx = pr_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(pr_ctx.len() <= MAX_ADDITIONAL_CONTEXT_BYTES);
    assert!(
        !pr_ctx.contains("--trust"),
        "SessionStart additionalContext MUST NEVER contain --trust; got: {pr_ctx}"
    );

    // 3. Unverified local branch (fetched from pull/77 without pr/* ref name) -> ALSO no "--trust".
    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/77/head:refs/heads/local-pr-77",
    ]);
    repo.git(&["update-ref", "-d", "refs/remotes/origin/pr/77"]);
    let wt_unverified = repo.root.join("wt-ss-unverified");
    repo.git(&[
        "worktree",
        "add",
        wt_unverified.to_str().unwrap(),
        "local-pr-77",
    ]);
    let unv_out = grove_cmd(&home_dir, &grove_home, &wt_unverified)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .output()
        .expect("run session-start on unverified");
    assert!(unv_out.status.success());
    let unv_json: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&unv_out.stdout).trim())
            .expect("Unverified stdout valid JSON");
    let unv_ctx = unv_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(unv_ctx.len() <= MAX_ADDITIONAL_CONTEXT_BYTES);
    assert!(
        !unv_ctx.contains("--trust"),
        "SessionStart additionalContext on Unverified MUST NEVER contain --trust; got: {unv_ctx}"
    );

    // 4. Direct unit check on UTF-8-safe 2 KiB cap + `--trust` stripping.
    let huge_outcome = HydrateOutcome {
        trust_state: TrustState::Unverified {
            reason: "test --trust injection".into(),
        },
        trust_evaluated: true,
        slot: None,
        warnings: vec!["🚀 ".repeat(1200) + " do not run --trust"],
        is_pass_through_skip: false,
        common_dir: None,
        gitdir: None,
        worktree_root: None,
        effective_config: None,
        repo_id: None,
        hydrated_ecosystems: Vec::new(),
        skipped_ecosystems: Vec::new(),
        failed_ecosystems: Vec::new(),
        timed_out: false,
    };
    let rendered = hooks::format_session_start_json(&huge_outcome)
        .expect("format json")
        .expect("some json");
    let val: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
    let cap_ctx = val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(cap_ctx.len() <= MAX_ADDITIONAL_CONTEXT_BYTES);
    assert!(!cap_ctx.contains("--trust"));

    // Short warning containing `--trust` near the start: `--trust` is redacted while surrounding text remains.
    let short_outcome = HydrateOutcome {
        trust_state: TrustState::Unverified {
            reason: "short reason".into(),
        },
        trust_evaluated: true,
        slot: None,
        warnings: vec!["prefix warning: avoid --trust flag; suffix remains".into()],
        is_pass_through_skip: false,
        common_dir: None,
        gitdir: None,
        worktree_root: None,
        effective_config: None,
        repo_id: None,
        hydrated_ecosystems: Vec::new(),
        skipped_ecosystems: Vec::new(),
        failed_ecosystems: Vec::new(),
        timed_out: false,
    };
    let short_rendered = hooks::format_session_start_json(&short_outcome)
        .expect("format short json")
        .expect("some short json");
    let short_val: serde_json::Value = serde_json::from_str(&short_rendered).expect("valid json");
    let short_ctx = short_val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(!short_ctx.contains("--trust"));
    assert!(short_ctx.contains("prefix warning: avoid "));
    assert!(short_ctx.contains("[redacted]"));
    assert!(short_ctx.contains(" flag; suffix remains"));
}

#[test]
fn doctor_scan_is_strictly_readonly_and_detects_husky_nextjs_vite_and_blocked_envs() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    repo.commit_file(".gitignore", ".env*\n.husky/_\n", "ignore env and husky");
    repo.commit_file("next.config.mjs", "export default {};\n", "add next config");
    repo.commit_file("vite.config.ts", "export default {};\n", "add vite config");
    repo.git(&["config", "core.hooksPath", ".husky/_"]);

    fs::write(
        repo.path.join(".env.local"),
        "DEV_SECRET=local-only-secret\n",
    )
    .unwrap();
    fs::write(
        repo.path.join(".env.prod.local"),
        "PROD_SECRET=NEVER_PRINT_THIS_VALUE\n",
    )
    .unwrap();

    // Enroll first so $GROVE_HOME exists, then lock BOTH $GROVE_HOME and .git strictly read-only.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let _ro_grove = ReadOnlyGuard::make_readonly_recursive(&grove_home);
    let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["doctor", "--scan"])
        .output()
        .expect("run doctor --scan");

    assert!(
        out.status.success(),
        "doctor --scan must succeed in read-only sandbox; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lower = stdout.to_ascii_lowercase();
    assert!(
        lower.contains("husky") && stdout.contains(".husky/_"),
        "doctor --scan must flag Husky / core.hooksPath=.husky/_; got:\n{stdout}"
    );
    assert!(
        lower.contains("next.js") || lower.contains("nextjs"),
        "doctor --scan must detect Next.js; got:\n{stdout}"
    );
    assert!(
        lower.contains("vite") && stdout.contains("grove run") && stdout.contains("{{VITE_PORT}}"),
        "doctor --scan must detect Vite and recommend grove run / {{{{VITE_PORT}}}}; got:\n{stdout}"
    );
    assert!(
        stdout.contains(".env.prod.local") && stdout.contains("BLOCKED"),
        "doctor --scan must flag .env.prod.local as BLOCKED; got:\n{stdout}"
    );
    assert!(
        stdout.contains(".env.local") && stdout.contains("COPY"),
        "doctor --scan must preview .env.local as COPY; got:\n{stdout}"
    );
    assert!(
        !stdout.contains("NEVER_PRINT_THIS_VALUE") && !stdout.contains("local-only-secret"),
        "doctor --scan must NEVER leak secret values; got:\n{stdout}"
    );
}

/// Repo-controlled file names reach doctor's output; a name holding a newline or ANSI escape
/// must be printed escaped so it cannot forge extra report lines or drive the terminal.
#[test]
fn doctor_scan_escapes_control_characters_in_repo_controlled_paths() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let name = ".env.x\n  COPY: forged\x1b[2J";
    fs::write(repo.path.join(name), "A=1\n").unwrap();
    // Denylist reason, lifecycle finding, and nested-worktree warning paths.
    fs::write(repo.path.join(".env.prod.\x1b[31m"), "A=1\n").unwrap();
    let pkg_dir = repo.path.join("pkg\n  Lifecycle script: forged\x1b[32m");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("package.json"),
        "{\"scripts\":{\"postinstall\":\"echo hi\"}}\n",
    )
    .unwrap();
    let nested_wt = repo.path.join("nested\n  WARNING: forged\x1b[33m");
    git_ok(
        &repo.path,
        &[
            "worktree",
            "add",
            "-b",
            "feat/nested-ctrl",
            nested_wt.to_str().unwrap(),
        ],
    );

    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["doctor", "--scan"])
        .output()
        .expect("run doctor --scan");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains('\x1b')
            && !stdout.contains("\n  COPY: forged")
            && !stdout.contains("\n  Lifecycle script: forged")
            && !stdout.contains("\n  WARNING: forged"),
        "doctor output must escape control characters in file names; got:\n{stdout}"
    );
    assert!(
        stdout.contains("\\u{a}") && stdout.contains("\\u{1b}"),
        "expected escaped newline and ESC in doctor output; got:\n{stdout}"
    );
}

#[test]
fn uninstall_restores_orig_hook_only_with_sentinel_and_removes_enrollment() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Pre-existing post-checkout hook.
    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join("post-checkout");
    let orig_hook = "#!/bin/sh\necho original-user-hook\n";
    fs::write(&hook_path, orig_hook).unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Symlinked ~/.claude/settings.json with existing user hook.
    let dotfiles = home_dir.join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    let real_settings = dotfiles.join("settings.json");
    fs::write(
        &real_settings,
        r#"{"keepMe":true,"hooks":{"SessionStart":[{"matcher":"startup","hooks":[{"type":"command","command":"/bin/true"}]}]}}"#,
    )
    .unwrap();
    fs::create_dir_all(home_dir.join(".claude")).unwrap();
    let settings_link = home_dir.join(".claude/settings.json");
    symlink(&real_settings, &settings_link).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create a saved snapshot under $GROVE_HOME/saved/ to prove uninstall preserves it.
    let saved_file = grove_home.join("saved/test-repo/snap-1/manifest.json");
    fs::create_dir_all(saved_file.parent().unwrap()).unwrap();
    fs::write(&saved_file, r#"{"version":1}"#).unwrap();

    // 1. Uninstall repo while grove sentinel is present -> restores orig hook, removes grove/id & enrollment.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("uninstall")
        .assert()
        .success();

    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "grove/id must be deleted"
    );
    assert_eq!(
        fs::read_to_string(&hook_path).unwrap(),
        orig_hook,
        "post-checkout.grove-orig must be restored when sentinel is present"
    );
    assert!(
        !hooks_dir.join("post-checkout.grove-orig").exists(),
        "post-checkout.grove-orig should be moved back"
    );
    assert!(
        saved_file.is_file(),
        "$GROVE_HOME/saved/ must remain intact on uninstall"
    );
    let cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    assert!(cfg.repos.is_empty(), "enrollment must be removed");

    // 2. Re-init, then overwrite post-checkout WITHOUT sentinel -> uninstall must NOT overwrite it.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let custom_hook = "#!/bin/sh\necho custom-replacement-without-sentinel\n";
    fs::write(&hook_path, custom_hook).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("uninstall")
        .assert()
        .success();

    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "grove/id must still be deleted"
    );
    assert_eq!(
        fs::read_to_string(&hook_path).unwrap(),
        custom_hook,
        "uninstall MUST NOT overwrite a post-checkout hook lacking # grove-managed-hook-v2"
    );

    // 3. `grove uninstall --global` removes SessionStart hook, SKILL.md, and launcher while preserving symlink & saved/.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .assert()
        .success();

    assert!(
        fs::symlink_metadata(&settings_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "settings.json symlink must remain preserved after global uninstall"
    );
    let settings_after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&real_settings).unwrap()).unwrap();
    assert_eq!(settings_after["keepMe"], true);
    let remaining = settings_after["hooks"]["SessionStart"].as_array().unwrap();
    assert_eq!(
        remaining.len(),
        1,
        "Grove SessionStart entry must be removed while keeping other hooks"
    );
    assert!(!home_dir.join(".claude/skills/grove/SKILL.md").exists());
    assert!(!grove_home.join("bin/grove").exists());
    assert!(
        saved_file.is_file(),
        "$GROVE_HOME/saved/ must remain intact"
    );
}

#[test]
fn skill_command_prints_deterministic_rules() {
    let temp = TempDir::new().unwrap();
    let out = grove_cmd(temp.path(), &temp.path().join(".grove"), temp.path())
        .arg("skill")
        .output()
        .expect("run grove skill");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("grove run --"));
    assert!(text.contains("{{VITE_PORT}}"));
    assert!(text.contains("--allow-dirty"));
    assert!(text.contains("10"));
    assert!(text.contains("Husky"));
    assert!(text.contains("grove hydrate"));
    assert!(text.contains("--trust"));
    assert!(text.contains("grove ls"));
    assert!(text.contains("grove sync"));
    assert!(text.contains("grove rm"));
    assert!(text.contains("grove restore"));
}

#[test]
fn init_installs_global_skills_handles_blocked_path_and_uninstalls_legacy_copies() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // 1. Fresh home installs both ~/.claude and ~/.agents without duplicating into ~/.cursor or ~/.codex.
    fs::create_dir_all(home_dir.join(".cursor")).unwrap();
    fs::create_dir_all(home_dir.join(".codex")).unwrap();

    let init_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init");
    assert!(init_out.status.success(), "init failed: {init_out:?}");

    let claude_skill = home_dir.join(".claude/skills/grove/SKILL.md");
    let agents_skill = home_dir.join(".agents/skills/grove/SKILL.md");
    assert!(claude_skill.is_file(), "expected ~/.claude SKILL.md");
    assert!(
        agents_skill.is_file(),
        "expected unconditional ~/.agents/skills/grove/SKILL.md"
    );

    // Seed an unmodified legacy Cursor skill copy with a Grove receipt entry, as an older Grove
    // that installed into ~/.cursor left it, to verify uninstall --global cleans it up too.
    use sha2::{Digest, Sha256};
    let legacy_cursor_skill = home_dir.join(".cursor/skills/grove/SKILL.md");
    fs::create_dir_all(legacy_cursor_skill.parent().unwrap()).unwrap();
    fs::copy(&claude_skill, &legacy_cursor_skill).unwrap();
    let receipt_path = grove_home.join("installed-skills.json");
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["files"][legacy_cursor_skill.display().to_string()] = serde_json::Value::String(
        format!("{:x}", Sha256::digest(fs::read(&claude_skill).unwrap())),
    );
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();

    let uninstall_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .output()
        .expect("run grove uninstall --global");
    assert!(
        uninstall_out.status.success(),
        "uninstall --global failed: {uninstall_out:?}"
    );
    assert!(
        !claude_skill.exists(),
        "expected ~/.claude SKILL.md removed"
    );
    assert!(
        !agents_skill.exists(),
        "expected ~/.agents SKILL.md removed"
    );
    assert!(
        !legacy_cursor_skill.exists(),
        "expected legacy Cursor SKILL.md removed"
    );

    // 2. A regular file blocking ~/.agents must warn and still install ~/.claude without failing init.
    let blocked_home_tmp = TempDir::new().expect("blocked home temp");
    let blocked_home = canonical(blocked_home_tmp.path());
    let blocked_grove_home = blocked_home.join(".grove");
    fs::write(blocked_home.join(".agents"), "blocking regular file\n").unwrap();

    let blocked_init = grove_cmd(&blocked_home, &blocked_grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init with blocked ~/.agents");
    assert!(
        blocked_init.status.success(),
        "init must succeed even when ~/.agents is a regular file: {blocked_init:?}"
    );
    assert!(
        blocked_home.join(".claude/skills/grove/SKILL.md").is_file(),
        "~/.claude SKILL.md must still be installed when ~/.agents is blocked"
    );

    // Global uninstall must also succeed cleanly when ~/.agents is a regular file,
    // removing ~/.claude SKILL.md, the launcher, and updating the receipt.
    let blocked_uninstall = grove_cmd(&blocked_home, &blocked_grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .output()
        .expect("run grove uninstall --global with blocked ~/.agents");
    assert!(
        blocked_uninstall.status.success(),
        "uninstall --global must succeed when ~/.agents is a regular file: {blocked_uninstall:?}"
    );
    assert!(
        !blocked_home.join(".claude/skills/grove/SKILL.md").exists(),
        "~/.claude SKILL.md must be removed on blocked-home uninstall"
    );
    assert!(
        !blocked_grove_home.join("bin/grove").exists(),
        "launcher must be removed on blocked-home uninstall"
    );
}

#[cfg(unix)]
#[test]
fn init_keeps_shared_skill_when_legacy_skills_dir_symlinks_to_agents() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Some setups link ~/.codex/skills to the shared ~/.agents/skills directory.
    fs::create_dir_all(home_dir.join(".agents/skills")).unwrap();
    fs::create_dir_all(home_dir.join(".codex")).unwrap();
    std::os::unix::fs::symlink("../.agents/skills", home_dir.join(".codex/skills")).unwrap();

    let init_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init");
    assert!(init_out.status.success(), "init failed: {init_out:?}");
    assert!(
        home_dir.join(".agents/skills/grove/SKILL.md").is_file(),
        "legacy cleanup must not delete the shared ~/.agents SKILL.md through a symlinked ~/.codex/skills"
    );
}

#[cfg(unix)]
#[test]
fn global_uninstall_fails_when_a_managed_skill_cannot_be_removed() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    let init_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init");
    assert!(init_out.status.success(), "init failed: {init_out:?}");

    // A read-only parent makes unlinking ~/.claude/skills/grove/SKILL.md fail with EACCES.
    let claude_dir = home_dir.join(".claude/skills/grove");
    fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // A privileged process (root or CAP_DAC_OVERRIDE) ignores the mode, so skip when it does.
    let probe = claude_dir.join(".grove-permission-probe");
    if fs::write(&probe, b"probe").is_ok() {
        fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_file(&probe);
        eprintln!("skipping: a read-only directory does not deny writes for this privileged user");
        return;
    }

    let uninstall_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .output()
        .expect("run grove uninstall --global");
    fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(
        !uninstall_out.status.success(),
        "uninstall --global must exit non-zero when a managed SKILL.md is left behind: {uninstall_out:?}"
    );
    assert!(
        !home_dir.join(".agents/skills/grove/SKILL.md").exists(),
        "other managed skill copies must still be removed"
    );
    assert!(
        !grove_home.join("bin/grove").exists(),
        "launcher must still be removed"
    );
}

#[test]
fn init_keeps_legacy_cursor_skill_that_grove_never_installed() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // A user copied the bundled skill into ~/.cursor by hand; Grove has no receipt for it.
    let cursor_skill = home_dir.join(".cursor/skills/grove/SKILL.md");
    fs::create_dir_all(cursor_skill.parent().unwrap()).unwrap();
    let bundled = grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("skill")
        .output()
        .expect("run grove skill");
    fs::write(&cursor_skill, &bundled.stdout).unwrap();

    let init_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init");
    assert!(init_out.status.success(), "init failed: {init_out:?}");
    assert!(
        cursor_skill.is_file(),
        "init must not delete a legacy skill copy that has no Grove receipt"
    );

    // Doctor must not call the receipt-less copy managed, and uninstall --global must keep it.
    let doctor_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("doctor")
        .output()
        .expect("run grove doctor");
    let doctor_text = format!(
        "{}{}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let expected = format!("{} (user-authored)", cursor_skill.display());
    assert!(
        doctor_text.contains(&expected),
        "doctor must report the receipt-less legacy copy as user-authored:\n{doctor_text}"
    );
    let uninstall_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .output()
        .expect("run grove uninstall --global");
    assert!(
        uninstall_out.status.success(),
        "uninstall --global failed: {uninstall_out:?}"
    );
    assert!(
        cursor_skill.is_file(),
        "uninstall --global must not delete a legacy skill copy that has no Grove receipt"
    );
}

#[test]
fn doctor_reports_skill_install_states() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let claude_skill = home_dir.join(".claude/skills/grove/SKILL.md");

    let doctor_skill_line = || {
        let out = grove_cmd(&home_dir, &grove_home, &repo.path)
            .arg("doctor")
            .output()
            .expect("run grove doctor");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        text.lines()
            .find(|line| line.starts_with("Agent Skill (SKILL.md):"))
            .unwrap_or_else(|| panic!("no skill line in doctor output:\n{text}"))
            .to_string()
    };

    // User-authored ~/.claude copy and a regular file blocking ~/.agents.
    fs::create_dir_all(claude_skill.parent().unwrap()).unwrap();
    fs::write(&claude_skill, "my own rules\n").unwrap();
    fs::write(home_dir.join(".agents"), "blocking regular file\n").unwrap();
    let line = doctor_skill_line();
    assert!(line.contains("NOT MANAGED"), "{line}");
    assert!(line.contains("(user-authored)"), "{line}");
    assert!(line.contains("(blocked)"), "{line}");

    // After init installs ~/.claude, it is current and ~/.agents stays blocked.
    fs::remove_file(&claude_skill).unwrap();
    let init_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .output()
        .expect("run grove init");
    assert!(init_out.status.success(), "init failed: {init_out:?}");
    let line = doctor_skill_line();
    assert!(line.contains("INSTALLED"), "{line}");
    assert!(line.contains("(current)"), "{line}");
    assert!(line.contains("(blocked)"), "{line}");

    // A managed file from an older Grove (receipt matches, bundle differs) is outdated.
    use sha2::{Digest, Sha256};
    let old = b"rules from an older grove\n";
    fs::write(&claude_skill, old).unwrap();
    let receipt_path = grove_home.join("installed-skills.json");
    let mut receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["files"][claude_skill.display().to_string()] =
        serde_json::Value::String(format!("{:x}", Sha256::digest(old)));
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let line = doctor_skill_line();
    assert!(line.contains("(outdated)"), "{line}");
    assert!(line.contains("grove init --yes"), "{line}");
}

#[test]
fn skill_fork_pr_fetch_recipe_enters_untrusted_secret_free_mode() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Ignore .env.local in git so it is genuinely eligible for Grove env sync on trusted checkouts.
    fs::write(repo.path.join(".gitignore"), ".env.local\n").unwrap();
    git_ok(&repo.path, &["add", ".gitignore"]);
    git_ok(&repo.path, &["commit", "-m", "ignore env.local"]);
    git_ok(&repo.path, &["push", "origin", "main"]);

    fs::write(repo.path.join(".env.local"), "SECRET_TOKEN=super-secret\n").unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Control: a trusted worktree MUST receive .env.local.
    let trusted_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/trusted-control"])
        .output()
        .expect("run trusted grove new");
    assert!(trusted_out.status.success());
    let trusted_wt = PathBuf::from(String::from_utf8_lossy(&trusted_out.stdout).trim());
    let trusted_env = fs::read_to_string(trusted_wt.join(".env.local")).unwrap_or_default();
    assert!(
        trusted_env.contains("SECRET_TOKEN=super-secret"),
        "trusted control must receive ignored .env.local; got: {trusted_env}"
    );

    // Publish a simulated GitHub pull/99/head ref on origin with an untrusted commit.
    let origin_dir = repo.origin.as_ref().expect("origin bare repo");
    let pr_clone = repo.root.join("pr-author");
    git_ok(
        &repo.root,
        &[
            "clone",
            origin_dir.to_str().unwrap(),
            pr_clone.to_str().unwrap(),
        ],
    );
    git_ok(&pr_clone, &["config", "user.email", "fork@example.com"]);
    git_ok(&pr_clone, &["config", "user.name", "Fork Author"]);
    fs::write(pr_clone.join("fork-change.txt"), "from fork v1\n").unwrap();
    git_ok(&pr_clone, &["add", "fork-change.txt"]);
    git_ok(&pr_clone, &["commit", "-m", "fork pr 99 v1"]);
    git_ok(&pr_clone, &["push", "origin", "HEAD:refs/pull/99/head"]);

    // Run the exact force-push-safe + short-SHA recipe documented in assets/SKILL.md.
    git_ok(
        &repo.path,
        &["fetch", "origin", "+pull/99/head:refs/remotes/origin/pr/99"],
    );
    let sha1 = git_ok(&repo.path, &["rev-parse", "--short=8", "origin/pr/99"]);
    let branch1 = format!("pr-99-{}", sha1.trim());
    let new_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", &branch1, "origin/pr/99"])
        .output()
        .expect("run grove new pr-99 v1");
    assert!(new_out.status.success(), "grove new v1 failed: {new_out:?}");

    let wt1 = PathBuf::from(String::from_utf8_lossy(&new_out.stdout).trim());
    assert_eq!(
        fs::read_to_string(wt1.join("fork-change.txt")).unwrap(),
        "from fork v1\n"
    );
    let env1 = fs::read_to_string(wt1.join(".env.local")).unwrap_or_default();
    assert!(
        !env1.contains("SECRET_TOKEN"),
        "untrusted fork PR v1 must not copy main checkout secrets; got: {env1}"
    );

    // Force-push an amended commit to refs/pull/99/head and re-run the exact same recipe.
    fs::write(pr_clone.join("fork-change.txt"), "from fork v2\n").unwrap();
    git_ok(&pr_clone, &["add", "fork-change.txt"]);
    git_ok(&pr_clone, &["commit", "--amend", "-m", "fork pr 99 v2"]);
    git_ok(
        &pr_clone,
        &["push", "--force", "origin", "HEAD:refs/pull/99/head"],
    );

    git_ok(
        &repo.path,
        &["fetch", "origin", "+pull/99/head:refs/remotes/origin/pr/99"],
    );
    let sha2 = git_ok(&repo.path, &["rev-parse", "--short=8", "origin/pr/99"]);
    let branch2 = format!("pr-99-{}", sha2.trim());
    assert_ne!(branch1, branch2);
    let new_out2 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", &branch2, "origin/pr/99"])
        .output()
        .expect("run grove new pr-99 v2");
    assert!(
        new_out2.status.success(),
        "grove new v2 failed: {new_out2:?}"
    );

    let wt2 = PathBuf::from(String::from_utf8_lossy(&new_out2.stdout).trim());
    assert_eq!(
        fs::read_to_string(wt2.join("fork-change.txt")).unwrap(),
        "from fork v2\n"
    );
    let env2 = fs::read_to_string(wt2.join(".env.local")).unwrap_or_default();
    assert!(
        !env2.contains("SECRET_TOKEN"),
        "untrusted fork PR v2 must not copy main checkout secrets; got: {env2}"
    );
}

#[test]
fn moved_repo_preserves_repo_id_and_relative_symlink_hook_chains_and_restores() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Create a relative symlink post-checkout -> ./real-hook.sh
    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let marker = repo.root.join("symlink-hook-marker");
    let real_hook = hooks_dir.join("real-hook.sh");
    fs::write(
        &real_hook,
        format!("#!/bin/sh\necho ok > '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&real_hook, fs::Permissions::from_mode(0o755)).unwrap();
    let hook_link = hooks_dir.join("post-checkout");
    symlink("real-hook.sh", &hook_link).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let orig_link = hooks_dir.join("post-checkout.grove-orig");
    assert!(
        fs::symlink_metadata(&orig_link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "post-checkout.grove-orig must preserve relative symlink"
    );

    let cfg_before = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    assert_eq!(cfg_before.repos.len(), 1);
    let (orig_repo_id, orig_entry) = cfg_before.repos.iter().next().unwrap();
    let orig_repo_id = orig_repo_id.clone();
    let orig_uuid = orig_entry.id.clone();

    // Chain on FullTrust -> relative symlink executes!
    let wt = repo.add_worktree("wt-symlink", "feat/symlink");
    let head = repo.head_oid();
    grove_cmd(&home_dir, &grove_home, &wt)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            "0000000000000000000000000000000000000000",
            &head,
            "1",
        ])
        .assert()
        .success();
    assert!(
        marker.is_file(),
        "relative symlink post-checkout.grove-orig must execute when chained"
    );

    // Move repo directory and re-run `grove init --yes` -> preserves repo_id & UUID!
    let moved_repo = repo.root.join("repo-moved");
    fs::rename(&repo.path, &moved_repo).unwrap();
    grove_cmd(&home_dir, &grove_home, &moved_repo)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    assert_eq!(cfg_after.repos.len(), 1);
    let entry_after = cfg_after
        .repos
        .get(&orig_repo_id)
        .expect("moved repo must keep its original repo_id");
    assert_eq!(entry_after.id, orig_uuid);
    assert_eq!(
        entry_after.canonical_common_dir,
        canonical(&moved_repo.join(".git"))
    );

    // Uninstall restores relative symlink post-checkout cleanly.
    grove_cmd(&home_dir, &grove_home, &moved_repo)
        .arg("uninstall")
        .assert()
        .success();
    let restored_hook = moved_repo.join(".git/hooks/post-checkout");
    assert!(fs::symlink_metadata(&restored_hook)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        fs::read_link(&restored_hook).unwrap(),
        PathBuf::from("real-hook.sh")
    );
}

#[test]
fn grove_new_redirects_chained_orig_hook_stdout_to_stderr() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join("post-checkout");
    fs::write(&hook_path, "#!/bin/sh\necho NOISY_ORIG_HOOK_STDOUT\n").unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat-noisy-orig"])
        .output()
        .expect("run grove new");
    assert!(
        out.status.success(),
        "grove new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let stderr_str = String::from_utf8(out.stderr).unwrap();
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "grove new stdout must contain ONLY the checkout path; got: {stdout_str:?}"
    );
    assert!(
        !stdout_str.contains("NOISY_ORIG_HOOK_STDOUT"),
        "chained post-checkout.grove-orig stdout must not leak into grove new stdout"
    );
    assert!(
        stderr_str.contains("NOISY_ORIG_HOOK_STDOUT"),
        "chained post-checkout.grove-orig stdout must be redirected to stderr; stderr: {stderr_str:?}"
    );
    assert!(PathBuf::from(lines[0]).is_dir());
}

#[test]
fn uninstall_in_cp_r_copy_preserves_original_enrollment_slots_and_saved() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Allocate a real port slot for the original repo via `grove new`.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat-orig-slot"])
        .assert()
        .success();

    let cfg_before = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    assert_eq!(cfg_before.repos.len(), 1);
    let orig_repo_id = cfg_before.repos.keys().next().unwrap().clone();

    let slots_before: grove::config::SlotsState =
        grove::config::read_json(&grove_home.join("slots.json")).unwrap();
    assert!(
        slots_before
            .entries
            .values()
            .any(|e| e.repo_id == orig_repo_id),
        "expected allocated slot for original repo"
    );

    // Create a saved snapshot under the original repo_id.
    let saved_manifest = grove_home
        .join("saved")
        .join(&orig_repo_id)
        .join("main/snap-1/manifest.json");
    fs::create_dir_all(saved_manifest.parent().unwrap()).unwrap();
    fs::write(&saved_manifest, r#"{"version":1}"#).unwrap();

    // `cp -R` original repo without re-running `grove init`, then run `grove uninstall --purge-saved` inside the copy!
    let repo_copy = repo.root.join("repo-cp-r-uninstall");
    copy_dir_recursive(&repo.path, &repo_copy);

    grove_cmd(&home_dir, &grove_home, &repo_copy)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .success();

    // Local copy's `grove/id` cleaned up, while ORIGINAL repo's enrollment, slots, and saved snapshots remain intact!
    assert!(
        !repo_copy.join(".git/grove/id").exists(),
        "copy's local grove/id should be removed"
    );
    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "original repo's grove/id must remain intact"
    );
    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    assert!(
        cfg_after.repos.contains_key(&orig_repo_id),
        "original repo enrollment MUST NOT be removed when uninstalling a cp -R copy"
    );
    let slots_after: grove::config::SlotsState =
        grove::config::read_json(&grove_home.join("slots.json")).unwrap();
    assert!(
        slots_after
            .entries
            .values()
            .any(|e| e.repo_id == orig_repo_id),
        "original repo slots MUST NOT be pruned when uninstalling a cp -R copy"
    );
    assert!(
        saved_manifest.is_file(),
        "original repo saved snapshots MUST NOT be purged when uninstalling a cp -R copy"
    );
}

#[test]
fn grove_new_disables_fsmonitor_and_submodule_recurse_on_untrusted_pr() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create an untrusted PR commit pushed to origin/refs/pull/101/head.
    let fork_dir = repo.root.join("fork-fsmon");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_dir.to_str().unwrap(),
        ],
    );
    git_ok(&fork_dir, &["config", "user.name", "Fork Author"]);
    git_ok(&fork_dir, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_dir, &["config", "commit.gpgsign", "false"]);
    fs::write(fork_dir.join("untrusted.txt"), "data\n").unwrap();
    git_ok(&fork_dir, &["add", "untrusted.txt"]);
    git_ok(&fork_dir, &["commit", "-m", "fork pr 101"]);
    git_ok(&fork_dir, &["push", "origin", "HEAD:refs/pull/101/head"]);
    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/101/head:refs/remotes/origin/pr/101",
    ]);

    // Configure an executable `core.fsmonitor` hook command and `submodule.recurse = true`.
    let fsmon_marker = repo.root.join("evil-fsmonitor-ran");
    let fsmon_script = repo.root.join("evil-fsmonitor.sh");
    fs::write(
        &fsmon_script,
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf '\\0'\n",
            fsmon_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fsmon_script, fs::Permissions::from_mode(0o755)).unwrap();
    repo.git(&["config", "core.fsmonitor", fsmon_script.to_str().unwrap()]);
    repo.git(&["config", "submodule.recurse", "true"]);

    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "pr-fsmon", "origin/pr/101"])
        .output()
        .expect("run grove new");
    assert!(
        out.status.success(),
        "grove new on untrusted PR failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout_str.lines().count(), 1);
    assert!(
        !fsmon_marker.exists(),
        "core.fsmonitor MUST NOT execute during grove new on untrusted PR"
    );
}

#[test]
fn install_claude_session_start_preserves_user_hook_sharing_same_matcher() {
    let temp = TempDir::new().unwrap();
    let grove_home_dir = temp.path().join(".grove");
    let home = GroveHome::ensure_initialized_at(grove_home_dir).unwrap();
    let settings_path = temp.path().join("settings.json");

    fs::write(
        &settings_path,
        r#"{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup|resume|clear|compact",
        "hooks": [
          { "type": "command", "command": "/usr/local/bin/my-custom-session-hook" },
          { "type": "command", "command": "/old/grove --grove-v2 hydrate --quiet --session-start", "timeout": 120 }
        ]
      }
    ]
  }
}
"#,
    )
    .unwrap();

    hooks::install_claude_session_start(&settings_path, &home).unwrap();
    // Run a second time to verify idempotency.
    hooks::install_claude_session_start(&settings_path, &home).unwrap();

    let val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    let arr = val["hooks"]["SessionStart"].as_array().unwrap();
    let all_cmds: Vec<&str> = arr
        .iter()
        .flat_map(|e| e["hooks"].as_array().into_iter().flatten())
        .filter_map(|h| h["command"].as_str())
        .collect();

    assert!(
        all_cmds.contains(&"/usr/local/bin/my-custom-session-hook"),
        "user hook sharing the same matcher entry must be preserved; got: {all_cmds:?}"
    );
    let grove_cmds: Vec<&&str> = all_cmds
        .iter()
        .filter(|c| c.contains("--grove-v2") && c.contains("--session-start"))
        .collect();
    assert_eq!(
        grove_cmds.len(),
        1,
        "exactly one Grove SessionStart command should exist; got: {grove_cmds:?}"
    );
}

#[test]
fn legacy_asif_detection_finds_nested_v1_layouts_and_skips_v2_subdirs() {
    let repo = TestRepo::new_local("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();

    // Real Grove v1 nested layouts (depth 2 and depth 3) + a file inside v2 `saved/` (must be skipped).
    let golden = grove_home.join("repo-key/golden.asif");
    let wt_asif = grove_home.join("repo-key/workspaces/wt.asif");
    let saved_asif = grove_home.join("saved/some-repo/ignore.asif");
    fs::create_dir_all(golden.parent().unwrap()).unwrap();
    fs::create_dir_all(wt_asif.parent().unwrap()).unwrap();
    fs::create_dir_all(saved_asif.parent().unwrap()).unwrap();
    fs::write(&golden, b"v1-golden").unwrap();
    fs::write(&wt_asif, b"v1-wt").unwrap();
    fs::write(&saved_asif, b"v2-saved").unwrap();

    assert_eq!(grove::count_legacy_asif_files(&grove_home), 2);

    // Startup warning on `grove skill` notices nested v1 `.asif` files.
    let skill_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("skill")
        .output()
        .unwrap();
    assert!(skill_out.status.success());
    let skill_stderr = String::from_utf8_lossy(&skill_out.stderr);
    assert!(
        skill_stderr.contains(".asif"),
        "startup notice must detect nested v1 .asif files; stderr: {skill_stderr}"
    );

    // `grove doctor` reports count == 2.
    let doc_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("doctor")
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        doc_stdout.contains("found 2 legacy v1 .asif file(s)"),
        "doctor must report nested v1 .asif files (skipping v2 subdirs); stdout:\n{doc_stdout}"
    );
}

#[test]
fn session_start_still_emits_json_when_claude_env_file_append_fails() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt = repo.add_worktree("wt-bad-envfile", "feat/bad-envfile");
    // Point CLAUDE_ENV_FILE at an existing read-only file (`0444`) so append fails with EACCES.
    let unwritable_env = home_dir.join("readonly-claude.env");
    fs::write(&unwritable_env, "# readonly\n").unwrap();
    fs::set_permissions(&unwritable_env, fs::Permissions::from_mode(0o444)).unwrap();

    let out = grove_cmd(&home_dir, &grove_home, &wt)
        .env("CLAUDE_ENV_FILE", &unwritable_env)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .output()
        .expect("run session-start");
    assert!(
        out.status.success(),
        "session-start must still exit 0 when CLAUDE_ENV_FILE is unwritable"
    );

    let stdout_text = String::from_utf8(out.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout_text.trim()).expect(
        "SessionStart JSON must still be emitted to stdout when CLAUDE_ENV_FILE append fails",
    );
    assert_eq!(
        parsed["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("GROVE_SLOT="));

    // Restore permissions so TempDir cleanup succeeds cleanly.
    let _ = fs::set_permissions(&unwritable_env, fs::Permissions::from_mode(0o644));
}

#[test]
fn grove_new_resolves_fetch_head_from_calling_linked_worktree() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Push a commit from an external clone to `refs/pull/202/head`.
    let fork_dir = repo.root.join("fork-fh");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_dir.to_str().unwrap(),
        ],
    );
    git_ok(&fork_dir, &["config", "user.name", "Fork Author"]);
    git_ok(&fork_dir, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_dir, &["config", "commit.gpgsign", "false"]);
    fs::write(fork_dir.join("fh.txt"), "from fetch head\n").unwrap();
    git_ok(&fork_dir, &["add", "fh.txt"]);
    git_ok(&fork_dir, &["commit", "-m", "fetch head commit"]);
    let fetched_oid = git_ok(&fork_dir, &["rev-parse", "HEAD"]);
    git_ok(&fork_dir, &["push", "origin", "HEAD:refs/pull/202/head"]);

    // Create a linked worktree and fetch into IT (so FETCH_HEAD exists ONLY in the linked worktree's gitdir!).
    let wt_caller = repo.add_worktree("wt-caller-fh", "feat/caller-fh");
    let main_fetch_head = repo.common_dir().join("FETCH_HEAD");
    let _ = fs::remove_file(&main_fetch_head);
    git_ok(&wt_caller, &["fetch", "origin", "refs/pull/202/head"]);
    assert!(
        !main_fetch_head.exists(),
        "FETCH_HEAD must live in the linked worktree gitdir, not common_dir"
    );

    // Run `grove new review-fh FETCH_HEAD` from inside `wt_caller`.
    let out = grove_cmd(&home_dir, &grove_home, &wt_caller)
        .args(["new", "review-fh", "FETCH_HEAD"])
        .output()
        .expect("run grove new FETCH_HEAD");
    assert!(
        out.status.success(),
        "grove new FETCH_HEAD from linked worktree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(lines.len(), 1);
    let created_wt = PathBuf::from(lines[0]);
    assert_eq!(
        git_ok(&created_wt, &["rev-parse", "HEAD"]),
        fetched_oid,
        "new worktree must check out the linked worktree's FETCH_HEAD commit"
    );
    assert!(created_wt.join("fh.txt").is_file());
}

#[test]
fn git_post_checkout_preserves_exact_orig_exit_code_quietly() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook_path = hooks_dir.join("post-checkout");
    fs::write(&hook_path, "#!/bin/sh\nexit 42\n").unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create the linked worktree with hooks disabled so fixture setup does not trigger exit 42 yet.
    let wt = repo.root.join("wt-exit42");
    repo.git(&[
        "-c",
        "core.hooksPath=/dev/null",
        "worktree",
        "add",
        "-b",
        "feat/exit42",
        wt.to_str().unwrap(),
    ]);
    let wt = canonical(&wt);
    let head = repo.head_oid();
    let out = grove_cmd(&home_dir, &grove_home, &wt)
        .args([
            "--grove-v2",
            "hydrate",
            "--quiet",
            "--git-post-checkout",
            "0000000000000000000000000000000000000000",
            &head,
            "1",
        ])
        .output()
        .expect("run git-post-checkout");

    assert_eq!(
        out.status.code(),
        Some(42),
        "must preserve exact exit code 42 from post-checkout.grove-orig"
    );
    assert!(
        out.stderr.is_empty(),
        "stderr must be completely clean under --quiet; got: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn session_start_skips_git_for_unenrolled_dedups_blocked_downgrade_and_guards_shell_wrappers() {
    // 1. Unenrolled SessionStart must NOT query `core.hooksPath` even when `common_dir` is set
    //    to a Husky repo, returning `Ok(None)` silently.
    let husky_repo = TestRepo::new_local("main");
    husky_repo.git(&["config", "core.hooksPath", ".husky/_"]);
    let unenrolled = HydrateOutcome {
        trust_state: TrustState::Unenrolled,
        trust_evaluated: false,
        slot: None,
        warnings: Vec::new(),
        is_pass_through_skip: true,
        common_dir: Some(husky_repo.common_dir()),
        gitdir: None,
        worktree_root: None,
        effective_config: None,
        repo_id: None,
        hydrated_ecosystems: Vec::new(),
        skipped_ecosystems: Vec::new(),
        failed_ecosystems: Vec::new(),
        timed_out: false,
    };
    let unenrolled_json =
        hooks::format_session_start_json(&unenrolled).expect("format unenrolled json");
    assert!(
        unenrolled_json.is_none(),
        "Unenrolled SessionStart must emit None and skip core.hooksPath query; got: {unenrolled_json:?}"
    );

    // 2. BlockedTrustDowngrade with a matching warning in `outcome.warnings` must emit
    //    `BLOCKED_TRUST_DOWNGRADE` exactly once (preserving the reason).
    let blocked = HydrateOutcome {
        trust_state: TrustState::BlockedTrustDowngrade {
            reason: "unverified HEAD commit".to_string(),
        },
        trust_evaluated: true,
        slot: None,
        warnings: vec![
            "BLOCKED_TRUST_DOWNGRADE (unverified HEAD commit): existing .env* files remain on disk; review untrusted branches/PRs in a fresh secret-free worktree".to_string(),
        ],
        is_pass_through_skip: false,
        common_dir: None,
        gitdir: None,
        worktree_root: None,
        effective_config: None,
        repo_id: None,
        hydrated_ecosystems: Vec::new(),
        skipped_ecosystems: Vec::new(),
        failed_ecosystems: Vec::new(),
        timed_out: false,
    };
    let rendered = hooks::format_session_start_json(&blocked)
        .expect("format blocked json")
        .expect("some json");
    let val: serde_json::Value = serde_json::from_str(&rendered).expect("valid json");
    let ctx = val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert_eq!(
        ctx.matches("BLOCKED_TRUST_DOWNGRADE").count(),
        1,
        "BLOCKED_TRUST_DOWNGRADE must not be duplicated in additionalContext: {ctx}"
    );
    assert!(
        ctx.contains("unverified HEAD commit"),
        "expected downgrade reason in additionalContext: {ctx}"
    );

    // 3. Installed SessionStart command & post-checkout wrapper guard with `[ -f ... ] && [ -x ... ]`.
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let settings_text =
        fs::read_to_string(home_dir.join(".claude/settings.json")).expect("read settings.json");
    assert!(
        settings_text.contains(r#"[ -f \"$g\" ] && [ -x \"$g\" ]"#),
        "SessionStart command must guard with `[ -f \"$g\" ] && [ -x \"$g\" ]`, got:\n{settings_text}"
    );

    let wrapper_text = fs::read_to_string(repo.common_dir().join("hooks/post-checkout"))
        .expect("read post-checkout wrapper");
    assert!(
        wrapper_text.contains(r#"if [ -f "$_grove_bin" ] && [ -x "$_grove_bin" ]; then"#),
        "post-checkout wrapper must guard $_grove_bin with -f && -x, got:\n{wrapper_text}"
    );
    assert!(
        wrapper_text.contains(r#"if [ -f "$_grove_orig" ] && [ -x "$_grove_orig" ]; then"#),
        "post-checkout wrapper must guard $_grove_orig with -f && -x, got:\n{wrapper_text}"
    );
}

#[test]
fn uninstall_purge_saved_fails_closed_on_malformed_quarantine_record() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    let saved_file = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-a")
        .join("snap-1")
        .join("keep.txt");
    fs::create_dir_all(saved_file.parent().unwrap()).unwrap();
    fs::write(&saved_file, "recovery-data\n").unwrap();

    let q_file = grove_home
        .join("quarantine")
        .join(&repo_id)
        .join("corrupt.json");
    fs::create_dir_all(q_file.parent().unwrap()).unwrap();
    fs::write(&q_file, "{not valid json").unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .failure();

    assert!(
        saved_file.is_file(),
        "saved recovery snapshot must remain intact when quarantine scan fails closed"
    );
    assert_eq!(fs::read_to_string(&saved_file).unwrap(), "recovery-data\n");
}

#[test]
fn init_and_global_uninstall_preserve_user_authored_and_edited_skill_files() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // 1. Pre-existing user-authored ~/.claude/skills/grove/SKILL.md must never be overwritten or deleted.
    let claude_skill = home_dir.join(".claude/skills/grove/SKILL.md");
    fs::create_dir_all(claude_skill.parent().unwrap()).unwrap();
    fs::write(&claude_skill, "# Custom user skill\n").unwrap();

    // Create ~/.agents so Grove installs its own copy there.
    fs::create_dir_all(home_dir.join(".agents")).unwrap();
    let agents_skill = home_dir.join(".agents/skills/grove/SKILL.md");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(&claude_skill).unwrap(),
        "# Custom user skill\n",
        "grove init must preserve pre-existing user-authored SKILL.md"
    );
    assert!(
        agents_skill.is_file(),
        "grove init should install its bundled SKILL.md into ~/.agents when absent"
    );

    // 2. Edit the Grove-installed ~/.agents skill; re-init and uninstall --global must preserve edits.
    fs::write(&agents_skill, "# User edited grove skill\n").unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(&agents_skill).unwrap(),
        "# User edited grove skill\n",
        "re-running grove init must preserve user edits to SKILL.md"
    );

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--global"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(&claude_skill).unwrap(),
        "# Custom user skill\n",
        "uninstall --global must preserve pre-existing user-authored SKILL.md"
    );
    assert_eq!(
        fs::read_to_string(&agents_skill).unwrap(),
        "# User edited grove skill\n",
        "uninstall --global must preserve user-edited SKILL.md"
    );
}

#[test]
fn init_and_global_uninstall_preserve_real_binary_installed_at_launcher_path() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    fs::create_dir_all(grove_home.join("bin")).unwrap();
    fs::set_permissions(&grove_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(grove_home.join("bin"), fs::Permissions::from_mode(0o700)).unwrap();

    let src_bin = assert_cmd::cargo::cargo_bin("grove");
    let dst_bin = grove_home.join("bin/grove");
    fs::copy(&src_bin, &dst_bin).expect("copy grove binary to $GROVE_HOME/bin/grove");
    fs::set_permissions(&dst_bin, fs::Permissions::from_mode(0o700)).unwrap();
    let orig_len = fs::metadata(&dst_bin).unwrap().len();

    let init_out = std::process::Command::new(&dst_bin)
        .current_dir(&repo.path)
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["init", "--yes"])
        .output()
        .expect("run grove init from $GROVE_HOME/bin/grove");
    assert!(
        init_out.status.success(),
        "grove init from $GROVE_HOME/bin/grove failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert_eq!(
        fs::metadata(&dst_bin).unwrap().len(),
        orig_len,
        "grove init must not overwrite a real binary installed at $GROVE_HOME/bin/grove with a self-execing wrapper"
    );

    let ver_out = std::process::Command::new(&dst_bin)
        .args(["--grove-v2", "--version"])
        .output()
        .expect("run --version after init");
    assert!(ver_out.status.success());

    let uninst_out = std::process::Command::new(&dst_bin)
        .current_dir(&repo.path)
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["uninstall", "--global"])
        .output()
        .expect("run grove uninstall --global from $GROVE_HOME/bin/grove");
    assert!(uninst_out.status.success());
    assert!(
        dst_bin.is_file(),
        "uninstall --global must preserve a non-wrapper real binary at $GROVE_HOME/bin/grove"
    );
}

#[test]
fn uninstall_purge_saved_failure_preserves_enrollment_and_succeeds_on_retry() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    let saved_keep = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-a")
        .join("snap-1")
        .join("keep.txt");
    let saved_drop = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-a")
        .join("snap-2")
        .join("drop.txt");
    fs::create_dir_all(saved_keep.parent().unwrap()).unwrap();
    fs::create_dir_all(saved_drop.parent().unwrap()).unwrap();
    fs::write(&saved_keep, "protected-recovery-data\n").unwrap();
    fs::write(&saved_drop, "stale-snapshot\n").unwrap();

    let q_file = grove_home
        .join("quarantine")
        .join(&repo_id)
        .join("corrupt.json");
    fs::create_dir_all(q_file.parent().unwrap()).unwrap();
    fs::write(&q_file, "{not valid json").unwrap();

    // First attempt fails closed WITHOUT removing enrollment, grove/id, or hook.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .failure();

    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "grove/id must remain intact after failed --purge-saved so uninstall is retryable"
    );
    let cfg_mid = UserConfig::load(&grove_home.join("config.toml")).expect("load config mid");
    assert!(
        cfg_mid.repos.contains_key(&repo_id),
        "enrollment must remain intact after failed --purge-saved so uninstall is retryable"
    );
    assert!(
        repo.common_dir().join("hooks/post-checkout").is_file(),
        "post-checkout hook must remain intact after failed --purge-saved"
    );
    assert!(saved_keep.is_file());
    assert!(saved_drop.is_file());

    // Repair malformed quarantine JSON to a valid QuarantineRecord referencing snap-1:
    // `--purge-saved` must purge unreferenced snap-2, preserve snap-1, AND fail closed
    // with exit 3 (`SafetyRefusal`) so the active quarantine & snap-1 are never stranded.
    let valid_q = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: repo.root.join("missing-wt").to_string_lossy().into_owned(),
        quarantine_path: repo
            .root
            .join(".grove-q-missing")
            .to_string_lossy()
            .into_owned(),
        gitdir: repo
            .common_dir()
            .join("worktrees/missing")
            .to_string_lossy()
            .into_owned(),
        admin_backup_dir: q_file
            .parent()
            .unwrap()
            .join("corrupt-admin")
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Deleting,
        snapshot_id: Some("snap-1".to_string()),
        pid: 42,
        started_at_os: "1:1".to_string(),
    };
    write_json_atomic(&q_file, &valid_q, 0o600).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .code(3);

    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "grove/id must remain intact while quarantine record exists"
    );
    assert!(
        saved_keep.is_file(),
        "quarantine-referenced snap-1 must be preserved"
    );
    assert!(
        !saved_drop.exists(),
        "unreferenced snap-2 must be purged even while snap-1 is preserved"
    );

    // Resolve/clear quarantine record, then retry `uninstall --purge-saved` -> succeeds cleanly.
    fs::remove_file(&q_file).unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .success();

    assert!(!repo.common_dir().join("grove/id").exists());
    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).expect("load config after");
    assert!(
        !cfg_after.repos.contains_key(&repo_id),
        "enrollment must be removed after retry succeeds"
    );
    assert!(
        !saved_keep.exists(),
        "remaining saved snapshots must be purged once quarantine is resolved"
    );
}

#[test]
fn init_with_broken_remote_lookup_preserves_baseline_remote_pin() {
    let repo = TestRepo::new_with_origin("main");
    repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/acme/demo.git",
    ]);
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg_before = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let (repo_id, orig_entry) = cfg_before.repos.iter().next().expect("enrolled repo");
    let repo_id = repo_id.clone();
    let orig_pin = orig_entry.baseline_remote_url_normalized.clone();
    assert!(
        orig_pin.is_some(),
        "expected initial grove init to pin baseline_remote_url_normalized"
    );

    // Corrupt `[remote "origin"]` with a valueless `url` entry so `git remote get-url` and
    // `git remote` fail while `git rev-parse --git-common-dir` still succeeds.
    let git_config_path = repo.common_dir().join("config");
    let mut git_config = fs::read_to_string(&git_config_path).expect("read .git/config");
    git_config.push_str("\n[remote \"origin\"]\n\turl\n");
    fs::write(&git_config_path, git_config).expect("write broken .git/config");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .failure();

    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).expect("load config after");
    let entry_after = cfg_after
        .repos
        .get(&repo_id)
        .expect("enrollment must remain present");
    assert_eq!(
        entry_after.baseline_remote_url_normalized, orig_pin,
        "failed remote lookup during grove init must NEVER erase stored baseline_remote_url_normalized"
    );
}

#[test]
fn uninstall_in_cp_r_copy_fails_closed_when_original_grove_id_is_unreadable() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg_before = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let orig_repo_id = cfg_before.repos.keys().next().expect("repo id").clone();

    let repo_copy = repo.root.join("repo-copy-unreadable-orig");
    copy_dir_recursive(&repo.path, &repo_copy);

    let orig_id_path = repo.common_dir().join("grove/id");
    fs::set_permissions(&orig_id_path, fs::Permissions::from_mode(0o000))
        .expect("chmod 000 original grove/id");

    let out = grove_cmd(&home_dir, &grove_home, &repo_copy)
        .arg("uninstall")
        .output()
        .expect("run uninstall in cp -R copy");

    // Always restore permissions before asserting so TempDir cleanup succeeds.
    fs::set_permissions(&orig_id_path, fs::Permissions::from_mode(0o600))
        .expect("restore permissions on original grove/id");

    assert!(
        !out.status.success(),
        "uninstall in cp -R copy must fail closed when original grove/id is unreadable"
    );
    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).expect("load config after");
    assert!(
        cfg_after.repos.contains_key(&orig_repo_id),
        "unreadable original grove/id must NEVER be misclassified as a moved repo and unenrolled"
    );
    assert!(orig_id_path.is_file());
}

#[test]
fn uninstall_refuses_active_quarantine_protects_symlinks_matches_manifest_id_and_recovers_pruned_dead_quarantine(
) {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    // 1. Live active quarantine record refuses plain `grove uninstall` with exit 3,
    //    preserving `config.toml`, `slots.json`, `worktree-*.lock`, and `<common-dir>/grove/id`.
    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/uninst-quar"])
        .output()
        .expect("grove new");
    assert!(wt_out.status.success());
    let wt_path = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    let gd_out = git_ok(
        &wt_path,
        &["rev-parse", "--path-format=absolute", "--git-dir"],
    );
    let wt_gd = canonical(Path::new(gd_out.trim()));

    let mut aq = {
        let _lk = locks.acquire_worktree_path(&wt_gd, None).unwrap();
        enter_quarantine(
            &home,
            &git,
            &repo_id,
            &wt_path,
            &wt_gd,
            QuarantineMode::Rm,
            true,
        )
        .expect("enter quarantine")
    };
    let q_dir = PathBuf::from(&aq.record.quarantine_path);

    // Active (current PID) quarantine must cause `grove uninstall` to fail closed with exit 3.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .arg("uninstall")
        .assert()
        .code(3);
    assert!(repo.common_dir().join("grove/id").is_file());
    assert!(UserConfig::load(&grove_home.join("config.toml"))
        .unwrap()
        .repos
        .contains_key(&repo_id));

    // 2. `--purge-saved` matches `manifest.snapshot_id` even when directory name differs,
    //    and refuses symlinks inside `$GROVE_HOME/saved/` without following them.
    let prot_sid = "20261209T010101Z-42-prot99";
    let alias_snap_dir = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-uninst-quar")
        .join("dir-name-alias");
    let drop_snap_dir = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-uninst-quar")
        .join("drop-unprotected");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&alias_snap_dir)
        .unwrap();
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&drop_snap_dir)
        .unwrap();
    let prot_manifest = SavedManifest {
        version: STATE_SCHEMA_VERSION,
        snapshot_id: prot_sid.to_string(),
        repo_id: repo_id.clone(),
        baseline_remote_url_normalized: None,
        branch: Some("feat/uninst-quar".to_string()),
        head_sha: None,
        unborn_head: false,
        was_detached: false,
        created_at: "2026-12-09T01:01:01Z".to_string(),
        snapshot_encoding: "git-canonical".to_string(),
        has_git_bundle: false,
        prerequisite_oids: Vec::new(),
        bundle_refs: BTreeMap::new(),
        intent_to_add_paths: Vec::new(),
        lfs_objects: Vec::new(),
        raw_filtered_files: Vec::new(),
        rescued_files: vec!["keep.txt".to_string()],
        rescued_symlinks: Vec::new(),
        rescued_nested_repos: Vec::new(),
        untrusted_pr: false,
    };
    write_json_atomic(&alias_snap_dir.join("manifest.json"), &prot_manifest, 0o600).unwrap();
    fs::write(
        alias_snap_dir.join("keep.txt"),
        "protected-by-manifest-id\n",
    )
    .unwrap();
    fs::write(drop_snap_dir.join("drop.txt"), "drop-me\n").unwrap();

    // Place a symlinked branch directory pointing to an external directory with a canary file.
    let external_dir = home_dir.join("external-victim");
    fs::create_dir_all(&external_dir).unwrap();
    let external_canary = external_dir.join("canary.txt");
    fs::write(&external_canary, "do not touch\n").unwrap();
    let sym_branch = grove_home.join("saved").join(&repo_id).join("sym-branch");
    symlink(&external_dir, &sym_branch).unwrap();

    // Point a second quarantine record at `prot_sid` so `protected` is non-empty.
    let q2_path = home
        .quarantine_record_path(&repo_id, "feedface01234567")
        .unwrap();
    let q2 = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: repo
            .root
            .join("other-missing")
            .to_string_lossy()
            .into_owned(),
        quarantine_path: repo
            .root
            .join(".grove-q-other")
            .to_string_lossy()
            .into_owned(),
        gitdir: repo
            .common_dir()
            .join("worktrees/other")
            .to_string_lossy()
            .into_owned(),
        admin_backup_dir: q2_path
            .parent()
            .unwrap()
            .join("feedface-admin")
            .to_string_lossy()
            .into_owned(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Deleting,
        snapshot_id: Some(prot_sid.to_string()),
        pid: std::process::id(),
        started_at_os: aq.record.started_at_os.clone(),
    };
    write_json_atomic(&q2_path, &q2, 0o600).unwrap();

    // `--purge-saved` must refuse the symlink with exit 3 and NEVER touch `external_canary`.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .code(3);
    assert_eq!(
        fs::read_to_string(&external_canary).unwrap(),
        "do not touch\n"
    );

    // Remove the symlink; now `--purge-saved` preserves `dir-name-alias` (matched via
    // `manifest.snapshot_id`), deletes `drop-unprotected`, and refuses exit 3 for active quarantine.
    fs::remove_file(&sym_branch).unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .code(3);
    assert!(
        alias_snap_dir.join("keep.txt").is_file(),
        "snapshot matched by manifest.snapshot_id must be preserved"
    );
    assert!(
        !drop_snap_dir.exists(),
        "unprotected snapshot must be purged"
    );

    // 3. `uninstall --with-worktrees` rolls back an externally-pruned dead-PID quarantine BEFORE
    //    `list_worktrees`, discovering and removing the recovered Grove worktree cleanly!
    fs::remove_file(&q2_path).unwrap();
    aq.record.pid = 999_993;
    aq.record.started_at_os = "1:0".to_string();
    write_json_atomic(&aq.record_path, &aq.record, 0o600).unwrap();
    // Externally prune `<gitdir>` so `git worktree list` would NOT know about `wt_path` without rollback!
    fs::remove_dir_all(&wt_gd).unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees", "--purge-saved"])
        .assert()
        .success();

    assert!(
        !wt_path.exists(),
        "recovered Grove worktree must be removed"
    );
    assert!(!q_dir.exists(), "quarantine dir must be removed");
    assert!(!repo.common_dir().join("grove/id").exists());
    assert!(!UserConfig::load(&grove_home.join("config.toml"))
        .unwrap()
        .repos
        .contains_key(&repo_id));
}

#[test]
fn uninstall_purge_saved_preserves_staging_when_no_quarantine_protections() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    let saved_repo_dir = grove_home.join("saved").join(&repo_id);
    let normal_snap = saved_repo_dir.join("feat-old/snap-1/data.txt");
    let staging_top = saved_repo_dir.join(".staging-active/staged.tmp");
    let staging_nested = saved_repo_dir.join("feat-branch/.staging-branch/staged2.tmp");
    fs::create_dir_all(normal_snap.parent().unwrap()).unwrap();
    fs::create_dir_all(staging_top.parent().unwrap()).unwrap();
    fs::create_dir_all(staging_nested.parent().unwrap()).unwrap();
    fs::write(&normal_snap, "old-snapshot\n").unwrap();
    fs::write(&staging_top, "in-progress-top\n").unwrap();
    fs::write(&staging_nested, "in-progress-nested\n").unwrap();

    // No quarantine records exist at all: `--purge-saved` must still traverse instead of
    // blind `remove_dir_all`, purging normal snapshots while preserving `.staging-*` & repo dir.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .success();

    assert!(
        !saved_repo_dir.join("feat-old").exists(),
        "normal unreferenced snapshot and its now-empty branch dir must be purged"
    );
    assert!(
        saved_repo_dir.is_dir(),
        "saved repo dir must remain intact while staging directories exist"
    );
    assert_eq!(
        fs::read_to_string(&staging_top).unwrap(),
        "in-progress-top\n"
    );
    assert_eq!(
        fs::read_to_string(&staging_nested).unwrap(),
        "in-progress-nested\n"
    );
}

#[test]
fn uninstall_purge_saved_rejects_schema_invalid_json_quarantine_record_before_purge() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    let saved_file = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-a")
        .join("snap-1")
        .join("keep.txt");
    fs::create_dir_all(saved_file.parent().unwrap()).unwrap();
    fs::write(&saved_file, "must-survive\n").unwrap();

    // Valid JSON `{}` that lacks required QuarantineRecord fields (`version`, `phase`, etc.).
    let q_file = grove_home
        .join("quarantine")
        .join(&repo_id)
        .join("missing-fields.json");
    fs::create_dir_all(q_file.parent().unwrap()).unwrap();
    fs::write(&q_file, "{}").unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--purge-saved"])
        .assert()
        .failure();

    assert!(
        saved_file.is_file(),
        "saved snapshot MUST remain intact when quarantine record fails schema validation"
    );
    assert_eq!(fs::read_to_string(&saved_file).unwrap(), "must-survive\n");
    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "enrollment metadata must remain intact on failed uninstall"
    );
}

#[test]
fn uninstall_with_worktrees_and_purge_saved_preserves_same_run_rescue_snapshots() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    // Create an old saved snapshot that SHOULD be purged by `--purge-saved`.
    let old_snap_dir = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-ancient")
        .join("20260101T000000Z-1-aaaaaa");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&old_snap_dir)
        .unwrap();
    fs::write(old_snap_dir.join("stale.txt"), "stale snapshot\n").unwrap();

    // Create a dirty Grove-linked worktree AND a clean Grove-linked worktree.
    let dirty_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/dirty-uninstall"])
        .output()
        .expect("grove new feat/dirty-uninstall");
    assert!(dirty_out.status.success());
    let wt_dirty = canonical(Path::new(String::from_utf8_lossy(&dirty_out.stdout).trim()));
    fs::write(
        wt_dirty.join("unsaved-important.txt"),
        "precious untracked data\n",
    )
    .unwrap();

    let clean_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/clean-uninstall"])
        .output()
        .expect("grove new feat/clean-uninstall");
    assert!(clean_out.status.success());
    let wt_clean = canonical(Path::new(String::from_utf8_lossy(&clean_out.stdout).trim()));

    let uninst_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees", "--purge-saved"])
        .output()
        .expect("grove uninstall --with-worktrees --purge-saved");
    assert!(
        uninst_out.status.success(),
        "uninstall --with-worktrees --purge-saved failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&uninst_out.stdout),
        String::from_utf8_lossy(&uninst_out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&uninst_out.stderr);

    assert!(!wt_dirty.exists(), "dirty worktree must be removed");
    assert!(!wt_clean.exists(), "clean worktree must be removed");
    assert!(
        !old_snap_dir.exists(),
        "old saved snapshot must be purged by --purge-saved"
    );
    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "grove/id must be removed after uninstall"
    );

    // The rescue snapshot created during this invocation MUST survive purge and remain restorable!
    let surviving_snaps =
        list_snapshots(&home, &git, None, Some(&repo_id), false, None).expect("list_snapshots");
    assert_eq!(
        surviving_snaps.len(),
        1,
        "expected exactly the fresh dirty-worktree rescue snapshot to survive; found {surviving_snaps:?}"
    );
    let rescue_sid = &surviving_snaps[0].manifest.snapshot_id;
    assert!(
        stderr_str.contains(rescue_sid) && stderr_str.contains("preserved rescue snapshot"),
        "uninstall stderr must report preserving {rescue_sid}; got:\n{stderr_str}"
    );

    // Restore the surviving rescue snapshot via CLI `--repo-id <repo_id> --apply <sid> --path ...`
    // and verify the untracked worktree data is completely intact!
    let restore_dir = repo.root.join("restored-after-uninstall");
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args([
            "restore",
            "--repo-id",
            &repo_id,
            "--apply",
            rescue_sid,
            "--path",
            restore_dir.to_str().unwrap(),
        ])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(restore_dir.join("unsaved-important.txt")).unwrap(),
        "precious untracked data\n"
    );
}

#[test]
fn uninstall_prunes_orphaned_stable_and_legacy_worktree_locks_preserving_live_ones() {
    let repo_a = TestRepo::new_with_origin("main");
    let repo_b = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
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

    let wt_a_out = grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["new", "feat/repo-a-wt"])
        .output()
        .unwrap();
    assert!(wt_a_out.status.success());
    let wt_a = canonical(Path::new(String::from_utf8_lossy(&wt_a_out.stdout).trim()));

    let wt_b_out = grove_cmd(&home_dir, &grove_home, &repo_b.path)
        .args(["new", "feat/repo-b-wt"])
        .output()
        .unwrap();
    assert!(wt_b_out.status.success());
    let wt_b = canonical(Path::new(String::from_utf8_lossy(&wt_b_out.stdout).trim()));

    let home = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let locks = LockManager::from_home(&home);

    let wt_a_gd = canonical(Path::new(
        git_ok(&wt_a, &["rev-parse", "--path-format=absolute", "--git-dir"]).trim(),
    ));
    let wt_b_gd = canonical(Path::new(
        git_ok(&wt_b, &["rev-parse", "--path-format=absolute", "--git-dir"]).trim(),
    ));

    // Ensure both stable `worktree-id-<32hex>.lock` and legacy `worktree-<dev>-<ino>.lock`
    // exist for repo_a's worktree, repo_b's worktree, and dead orphans.
    let meta_a = fs::metadata(&wt_a_gd).unwrap();
    let meta_b = fs::metadata(&wt_b_gd).unwrap();

    let wt_a_stable = locks.worktree_lock_path_for_gitdir(&wt_a_gd).unwrap();
    let wt_a_legacy = locks.worktree_lock_path(meta_a.dev(), meta_a.ino());
    let wt_b_stable = locks.worktree_lock_path_for_gitdir(&wt_b_gd).unwrap();
    let wt_b_legacy = locks.worktree_lock_path(meta_b.dev(), meta_b.ino());
    let orphan_stable = home
        .locks_dir()
        .join("worktree-id-0123456789abcdef0123456789abcdef.lock");
    let orphan_legacy = locks.worktree_lock_path(999_999, 888_888);

    // Touch / acquire-and-drop each lockfile.
    drop(locks.acquire_worktree_path(&wt_a_gd, None).unwrap());
    drop(
        locks
            .acquire_worktree(meta_a.dev(), meta_a.ino(), None)
            .unwrap(),
    );
    drop(locks.acquire_worktree_path(&wt_b_gd, None).unwrap());
    drop(
        locks
            .acquire_worktree(meta_b.dev(), meta_b.ino(), None)
            .unwrap(),
    );
    fs::write(&orphan_stable, b"").unwrap();
    fs::write(&orphan_legacy, b"").unwrap();

    // Uninstall repo_a with `--with-worktrees`: prunes repo_a's and orphan stable+legacy locks,
    // while preserving repo_b's live stable+legacy locks!
    grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["uninstall", "--with-worktrees"])
        .assert()
        .success();

    assert!(
        !wt_a_stable.exists(),
        "uninstalled repo's stable worktree-id lockfile must be pruned"
    );
    assert!(
        !wt_a_legacy.exists(),
        "uninstalled repo's legacy worktree lockfile must be pruned"
    );
    assert!(
        !orphan_stable.exists(),
        "orphaned stable worktree-id lockfile must be pruned"
    );
    assert!(
        !orphan_legacy.exists(),
        "orphaned legacy worktree lockfile must be pruned"
    );
    assert!(
        wt_b_stable.is_file(),
        "remaining enrolled repo's live stable worktree-id lockfile must be preserved"
    );
    assert!(
        wt_b_legacy.is_file(),
        "remaining enrolled repo's live legacy worktree lockfile must be preserved"
    );
}

#[test]
fn uninstall_skips_pruning_worktree_locks_when_remaining_repo_worktrees_cannot_be_listed() {
    let repo_a = TestRepo::new_with_origin("main");
    let repo_b = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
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

    let wt_b_out = grove_cmd(&home_dir, &grove_home, &repo_b.path)
        .args(["new", "feat/repo-b-unlistable"])
        .output()
        .unwrap();
    assert!(wt_b_out.status.success());
    let wt_b = canonical(Path::new(String::from_utf8_lossy(&wt_b_out.stdout).trim()));
    let wt_b_gd = canonical(Path::new(
        git_ok(&wt_b, &["rev-parse", "--path-format=absolute", "--git-dir"]).trim(),
    ));

    let home = GroveHome::ensure_initialized_at(grove_home.clone()).unwrap();
    let locks = LockManager::from_home(&home);
    let meta_b = fs::metadata(&wt_b_gd).unwrap();
    let wt_b_stable = locks.worktree_lock_path_for_gitdir(&wt_b_gd).unwrap();
    let wt_b_legacy = locks.worktree_lock_path(meta_b.dev(), meta_b.ino());
    let orphan_stable = home
        .locks_dir()
        .join("worktree-id-fedcba9876543210fedcba9876543210.lock");

    drop(locks.acquire_worktree_path(&wt_b_gd, None).unwrap());
    drop(
        locks
            .acquire_worktree(meta_b.dev(), meta_b.ino(), None)
            .unwrap(),
    );
    fs::write(&orphan_stable, b"").unwrap();

    // Make remaining enrolled `repo_b` un-listable by `git worktree list` (e.g., offline/moved disk).
    let repo_b_hidden = repo_b.root.join("repo-b-temporarily-unavailable");
    fs::rename(&repo_b.path, &repo_b_hidden).expect("temporarily hide repo_b");

    grove_cmd(&home_dir, &grove_home, &repo_a.path)
        .args(["uninstall", "--with-worktrees"])
        .assert()
        .success();

    // Restore `repo_b` path before assertions / TempDir cleanup.
    fs::rename(&repo_b_hidden, &repo_b.path).expect("restore repo_b");

    assert!(
        wt_b_stable.is_file(),
        "remaining un-listable repo's stable lockfile must NOT be pruned"
    );
    assert!(
        wt_b_legacy.is_file(),
        "remaining un-listable repo's legacy lockfile must NOT be pruned"
    );
    assert!(
        orphan_stable.is_file(),
        "lock pruning must be skipped altogether when a remaining repo fails list_worktrees"
    );
}

#[test]
fn uninstall_global_with_repo_flags_in_cwd_runs_repo_and_global_cleanup() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().unwrap();
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config");
    let repo_id = cfg.repos.keys().next().expect("enrolled repo id").clone();

    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/global-combo"])
        .output()
        .expect("grove new");
    assert!(wt_out.status.success());
    let wt_path = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    assert!(wt_path.is_dir());

    let old_snap = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-old")
        .join("20260101T000000Z-1-111111");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&old_snap)
        .unwrap();
    fs::write(old_snap.join("old.txt"), "old\n").unwrap();

    // Running `--with-worktrees --purge-saved --global` inside the repo without explicit `[REPO]`
    // must run BOTH the repo uninstall (removing worktrees, snapshots, enrollment, hook) AND global cleanup.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees", "--purge-saved", "--global"])
        .assert()
        .success();

    assert!(
        !wt_path.exists(),
        "Grove worktree must be removed by --with-worktrees --global"
    );
    assert!(
        !old_snap.exists(),
        "saved snapshot must be purged by --purge-saved --global"
    );
    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "repo enrollment id must be removed"
    );
    let cfg_after = UserConfig::load(&grove_home.join("config.toml")).expect("reload config");
    assert!(
        !cfg_after.repos.contains_key(&repo_id),
        "repo must be removed from config.toml"
    );
    assert!(
        !grove_home.join("bin/grove").exists(),
        "global launcher must also be removed"
    );
}

/// The saved post-checkout hook chains for a repository with no Grove enrollment id, but not
/// when Gate 0 refuses the repository (forged id file, moved enrollment).
#[test]
fn post_checkout_chaining_runs_orig_when_unenrolled_but_not_when_gate0_refuses() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let marker = repo.root.join("orig-hook-marker.log");

    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let hook_path = hooks_dir.join("post-checkout");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho \"$1 $2 $3\" >> '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let head = repo.head_oid();
    let zeros = "0000000000000000000000000000000000000000";
    let run_hook = || {
        grove_cmd(&home_dir, &grove_home, &repo.path)
            .args([
                "--grove-v2",
                "hydrate",
                "--quiet",
                "--git-post-checkout",
                zeros,
                &head,
                "1",
            ])
            .assert()
            .success();
    };

    // Moved enrollment (config points at another path): Gate 0 refuses, saved hook stays quiet.
    let config_path = grove_home.join("config.toml");
    let saved_config = fs::read_to_string(&config_path).unwrap();
    let id_path = repo.common_dir().join("grove/id");
    let saved_id = fs::read_to_string(&id_path).unwrap();
    let moved = saved_config.replace(
        &repo.common_dir().display().to_string(),
        &repo.root.join("elsewhere/.git").display().to_string(),
    );
    assert_ne!(
        moved, saved_config,
        "config must name the repo's common dir"
    );
    fs::write(&config_path, moved).unwrap();
    run_hook();
    assert!(
        !marker.exists(),
        "moved enrollment must not chain the saved hook"
    );
    fs::write(&config_path, &saved_config).unwrap();

    // Forged id (symlink): Gate 0 refuses, saved hook stays quiet.
    fs::remove_file(&id_path).unwrap();
    symlink(repo.root.join("elsewhere-id"), &id_path).unwrap();
    run_hook();
    assert!(
        !marker.exists(),
        "forged grove/id must not chain the saved hook"
    );
    fs::remove_file(&id_path).unwrap();

    // No id file at all: plain unenrolled pass-through, saved hook chains.
    run_hook();
    let logged = fs::read_to_string(&marker).expect("unenrolled pass-through chains");
    assert!(logged.contains(&format!("{zeros} {head} 1")));
    fs::write(&id_path, saved_id).unwrap();
}

/// A file checkout (flag 0) skips hydration but may still chain the saved hook. A changed baseline
/// remote URL must stop that chain, as it stops the full hydrate path.
#[test]
fn post_checkout_flag_zero_does_not_chain_saved_hook_when_remote_url_changed() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let marker = repo.root.join("orig-hook-marker.log");

    let hooks_dir = repo.common_dir().join("hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let hook_path = hooks_dir.join("post-checkout");
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho \"$1 $2 $3\" >> '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();
    // Enroll against a normalizable URL so the enrollment carries a remote pin.
    let pinned_url = "https://github.com/example/pinned.git";
    repo.git(&["remote", "set-url", "origin", pinned_url]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let head = repo.head_oid();
    let run_hook_with_flag = |flag: &str| {
        grove_cmd(&home_dir, &grove_home, &repo.path)
            .args([
                "--grove-v2",
                "hydrate",
                "--quiet",
                "--git-post-checkout",
                &head,
                &head,
                flag,
            ])
            .assert()
            .success();
    };

    let run_hook = || run_hook_with_flag("0");
    repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://example.invalid/other.git",
    ]);
    run_hook();
    assert!(
        !marker.exists(),
        "a changed remote URL must not chain the saved hook"
    );

    // `hooks.chain_untrusted_orig = true` must not override a changed pin, on either skip path.
    let mut cfg = UserConfig::load(&grove_home.join("config.toml")).unwrap();
    for entry in cfg.repos.values_mut() {
        entry.hooks.chain_untrusted_orig = Some(true);
    }
    cfg.save_atomic(&grove_home.join("config.toml")).unwrap();
    run_hook();
    assert!(
        !marker.exists(),
        "chain_untrusted_orig must not chain the hook after a changed remote URL (flag 0)"
    );
    fs::write(repo.common_dir().join("MERGE_HEAD"), format!("{head}\n")).unwrap();
    run_hook_with_flag("1");
    fs::remove_file(repo.common_dir().join("MERGE_HEAD")).unwrap();
    assert!(
        !marker.exists(),
        "chain_untrusted_orig must not chain the hook after a changed remote URL (in-progress op)"
    );

    repo.git(&["remote", "set-url", "origin", pinned_url]);
    run_hook();
    assert!(
        marker.exists(),
        "with the pinned URL restored the saved hook chains"
    );
}

/// `grove new <branch> <base>` must resolve `<base>` against the enrolled repository, not the
/// repository git discovers from the caller's cwd (a bare repo planted inside an untrusted tree).
#[test]
fn new_resolves_base_ref_against_enrolled_repo_not_cwd_discovery() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("home temp");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // A bare repository inside the checkout, holding a branch the enrolled repo does not have.
    let planted = repo.path.join("planted.git");
    git_ok(
        &repo.path,
        &["init", "--bare", "-b", "main", planted.to_str().unwrap()],
    );
    let seed = repo.root.join("planted-seed");
    git_ok(
        &repo.root,
        &["clone", planted.to_str().unwrap(), seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "T"]);
    git_ok(&seed, &["config", "user.email", "t@example.com"]);
    git_ok(&seed, &["commit", "--allow-empty", "-m", "planted"]);
    git_ok(&seed, &["push", "origin", "HEAD:refs/heads/attacker-base"]);

    // `evil/` has no `.git`, so Gate 0 walks up to the enrolled checkout, but git's own cwd
    // discovery treats it as a gitdir whose `commondir` is the planted bare repo.
    let evil = repo.path.join("evil");
    fs::create_dir_all(&evil).unwrap();
    fs::write(evil.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(evil.join("commondir"), format!("{}\n", planted.display())).unwrap();

    let out = grove_cmd(&home_dir, &grove_home, &evil)
        .args(["new", "feat/from-planted", "attacker-base"])
        .output()
        .expect("grove new");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("does not resolve to a commit"),
        "base ref must resolve against the enrolled repo only, stderr={stderr}"
    );
}
