mod support;

use assert_cmd::Command as AssertCommand;
use grove::classifier::detect_flagged_edits_with_trust_for_dry_run;
use grove::config::{
    read_json, write_json_atomic, GroveHome, QuarantineMode, QuarantinePhase, QuarantineRecord,
    SlotsState, StartMarker, SyncThrottleState, UserConfig, STATE_SCHEMA_VERSION,
};
use grove::exit::GroveError;
use grove::git::{list_worktrees, GitRunner};
use grove::locks::LockManager;
use grove::quarantine::enter_quarantine;
use grove::restore::{list_snapshots, RestoreApplyOptions};
use grove::sync::{run_sync, run_sync_with_hook, spawn_background_sync_if_due, SyncOptions};
use grove::SCRUBBED_GIT_ENV_VARS;
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use support::{canonical, git_cmd, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

fn grove_cmd(home_dir: &Path, grove_home: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("GROVE_DISABLE_BG_SYNC", "1")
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

fn set_mtime_secs_ago(path: &Path, secs_ago: u64) {
    let target_time = SystemTime::now()
        .checked_sub(Duration::from_secs(secs_ago))
        .unwrap_or(UNIX_EPOCH);
    let dur = target_time
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let ts = libc::timespec {
        tv_sec: dur.as_secs() as libc::time_t,
        tv_nsec: dur.subsec_nanos() as libc::c_long,
    };
    let times = [ts, ts];
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("cstr path");
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(
        rc,
        0,
        "utimensat failed on {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

fn backdate_tree_secs_ago(root: &Path, secs_ago: u64) {
    fn walk(dir: &Path, secs_ago: u64) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    walk(&p, secs_ago);
                }
                set_mtime_secs_ago(&p, secs_ago);
            }
        }
        set_mtime_secs_ago(dir, secs_ago);
    }
    walk(root, secs_ago);
}

fn backdate_worktree_secs_ago(wt: &Path, gitdir: &Path, secs_ago: u64) {
    backdate_tree_secs_ago(wt, secs_ago);
    backdate_tree_secs_ago(gitdir, secs_ago);
}

fn collect_relative_files(root: &Path) -> BTreeSet<PathBuf> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let rel = p.strip_prefix(base).expect("strip prefix").to_path_buf();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    walk(base, &p, out);
                } else {
                    out.insert(rel);
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
}

fn install_mock_gh(bin_dir: &Path, script_body: &str) {
    fs::create_dir_all(bin_dir).expect("create mock bin_dir");
    let gh_path = bin_dir.join("gh");
    fs::write(&gh_path, script_body).expect("write mock gh");
    fs::set_permissions(&gh_path, fs::Permissions::from_mode(0o755)).expect("chmod mock gh");
}

#[test]
fn sync_dry_run_performs_zero_writes_no_lockfiles_and_rejects_dry_run_fetch() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create a worktree via `grove new`, make a commit, and squash-merge into `main` (pushed to origin).
    let out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/squash-ro"])
        .output()
        .expect("grove new feat/squash-ro");
    assert!(
        out.status.success(),
        "grove new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wt_path = canonical(Path::new(String::from_utf8_lossy(&out.stdout).trim()));
    fs::write(wt_path.join("feature.txt"), "squash payload\n").expect("write feature");
    git_cmd(&wt_path, &["add", "feature.txt"]);
    let commit_out = git_cmd(&wt_path, &["commit", "-m", "feat: squash payload"]);
    assert!(commit_out.status.success());

    repo.git(&["merge", "--squash", "feat/squash-ro"]);
    repo.git(&["commit", "-m", "squash feat/squash-ro"]);
    repo.git(&["push", "origin", "main"]);

    let git = GitRunner::new();
    let wt_gitdir = find_worktree_gitdir(&git, &repo.common_dir(), &wt_path);
    backdate_worktree_secs_ago(&wt_path, &wt_gitdir, 10 * 60);

    // Record index mtimes, objects, and lockfiles BEFORE making trees strictly read-only.
    let main_index_mtime_before = fs::metadata(repo.common_dir().join("index"))
        .expect("main index stat")
        .modified()
        .expect("main index mtime");
    let wt_index_mtime_before = fs::metadata(wt_gitdir.join("index"))
        .expect("wt index stat")
        .modified()
        .expect("wt index mtime");
    let objects_before = collect_relative_files(&repo.common_dir().join("objects"));
    let locks_before = collect_relative_files(&grove_home.join("locks"));

    let _ro_grove = ReadOnlyGuard::make_readonly_recursive(&grove_home);
    let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    // 1. `--dry-run --fetch` MUST exit 2 via CLI and return GroveError::Usage via library.
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["sync", "--dry-run", "--fetch"])
        .assert()
        .code(2);

    let lib_err = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            dry_run: true,
            fetch: Some(true),
            ..SyncOptions::default()
        },
    )
    .expect_err("dry_run && fetch=Some(true) must return Usage");
    assert!(matches!(lib_err, GroveError::Usage(_)));

    // 2. `grove sync --dry-run` MUST succeed with zero writes, zero lockfiles, unchanged index mtime,
    //    and zero new objects in `.git/objects`, while still detecting the squash merge via temp objdir.
    let dry_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["sync", "--dry-run"])
        .output()
        .expect("grove sync --dry-run");
    assert!(
        dry_out.status.success(),
        "grove sync --dry-run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(
        stdout.contains("would remove") && stdout.contains(&wt_path.display().to_string()),
        "expected `would remove` for {} in stdout, got:\n{stdout}",
        wt_path.display()
    );
    assert!(wt_path.is_dir(), "--dry-run must NOT delete the worktree");

    let main_index_mtime_after = fs::metadata(repo.common_dir().join("index"))
        .expect("main index stat after")
        .modified()
        .expect("main index mtime after");
    let wt_index_mtime_after = fs::metadata(wt_gitdir.join("index"))
        .expect("wt index stat after")
        .modified()
        .expect("wt index mtime after");
    assert_eq!(
        main_index_mtime_after, main_index_mtime_before,
        "main .git/index mtime must not change"
    );
    assert_eq!(
        wt_index_mtime_after, wt_index_mtime_before,
        "worktree index mtime must not change"
    );
    assert_eq!(
        collect_relative_files(&repo.common_dir().join("objects")),
        objects_before,
        "zero new objects may be written to .git/objects during dry-run merge-tree"
    );
    assert_eq!(
        collect_relative_files(&grove_home.join("locks")),
        locks_before,
        "zero new lockfiles may be created during --dry-run"
    );
}

#[test]
fn sync_evaluates_all_finished_evidence_tiers_and_respects_idle_floors() {
    let (tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    // Point origin at a GitHub remote URL so `gh pr list` tier activates.
    repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/acme/demo.git",
    ]);
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Tier 1a: PR-confirmed merge (unmerged in git locally, but GH says MERGED + no OPEN PR at tip).
    let wt_pr_merged = repo.add_worktree("wt-pr-merged", "feat/pr-merged");
    fs::write(wt_pr_merged.join("pr1.txt"), "pr1\n").unwrap();
    git_ok(&wt_pr_merged, &["add", "pr1.txt"]);
    git_ok(&wt_pr_merged, &["commit", "-m", "pr1"]);
    let tip_pr_merged = git_ok(&wt_pr_merged, &["rev-parse", "HEAD"]);

    // Tier 1b: PR matched in merged list, BUT also has an OPEN PR at the same tip -> MUST KEEP!
    let wt_pr_reopened = repo.add_worktree("wt-pr-open", "feat/pr-open");
    fs::write(wt_pr_reopened.join("pr_open.txt"), "open\n").unwrap();
    git_ok(&wt_pr_reopened, &["add", "pr_open.txt"]);
    git_ok(&wt_pr_reopened, &["commit", "-m", "pr open"]);
    let tip_pr_open = git_ok(&wt_pr_reopened, &["rev-parse", "HEAD"]);

    // Tier 1c: Fallback targeted `--head <branch>` merged PR (omitted from initial batched `--limit 100`).
    let wt_pr_fallback = repo.add_worktree("wt-pr-fallback", "feat/pr-fallback");
    fs::write(wt_pr_fallback.join("pr_fb.txt"), "fb\n").unwrap();
    git_ok(&wt_pr_fallback, &["add", "pr_fb.txt"]);
    git_ok(&wt_pr_fallback, &["commit", "-m", "pr fallback"]);
    let tip_pr_fallback = git_ok(&wt_pr_fallback, &["rev-parse", "HEAD"]);

    // Tier 5: Closed unmerged PR -> MUST KEEP with `grove rm <branch>` hint!
    let wt_pr_closed = repo.add_worktree("wt-pr-closed", "feat/pr-closed");
    fs::write(wt_pr_closed.join("pr_closed.txt"), "closed\n").unwrap();
    git_ok(&wt_pr_closed, &["add", "pr_closed.txt"]);
    git_ok(&wt_pr_closed, &["commit", "-m", "pr closed"]);
    let tip_pr_closed = git_ok(&wt_pr_closed, &["rev-parse", "HEAD"]);

    // Tier 3a: Fast-forward merge via `last_unmerged_sha` in `grove-start.json` (run before main diverges)
    let wt_ff_marker = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/ff-marker"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_ff_marker.join("ff1.txt"), "ff1\n").unwrap();
    git_ok(&wt_ff_marker, &["add", "ff1.txt"]);
    git_ok(&wt_ff_marker, &["commit", "-m", "ff1 commit"]);
    // Run `grove hydrate` so `last_unmerged_sha` is recorded while unmerged!
    grove_cmd(&home_dir, &grove_home, &wt_ff_marker)
        .arg("hydrate")
        .assert()
        .success();
    let ff_marker_gitdir = find_worktree_gitdir(&git, &repo.common_dir(), &wt_ff_marker);
    let start_after_hydrate: StartMarker =
        read_json(&ff_marker_gitdir.join("grove-start.json")).expect("read grove-start.json");
    assert!(
        start_after_hydrate.last_unmerged_sha.is_some(),
        "hydrate must update last_unmerged_sha when HEAD is not on baseline"
    );
    repo.git(&["merge", "--ff-only", "feat/ff-marker"]);
    let head1 = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &head1]);

    // Tier 3b: Fast-forward merge via reflog fallback (`last_unmerged_sha == null`, `tip != start_sha`)
    let wt_ff_reflog = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/ff-reflog"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_ff_reflog.join("ff2.txt"), "ff2\n").unwrap();
    git_ok(&wt_ff_reflog, &["add", "ff2.txt"]);
    git_ok(&wt_ff_reflog, &["commit", "-m", "ff2 commit"]);
    repo.git(&["merge", "--ff-only", "feat/ff-reflog"]);
    let head2 = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &head2]);

    // Tier 2: True merge (`--no-ff`)
    let wt_noff = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/noff"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_noff.join("noff.txt"), "noff\n").unwrap();
    git_ok(&wt_noff, &["add", "noff.txt"]);
    git_ok(&wt_noff, &["commit", "-m", "noff commit"]);
    repo.git(&["merge", "--no-ff", "-m", "merge feat/noff", "feat/noff"]);
    let head3 = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &head3]);

    // Tier 4a: Squash/rebase merge via isolated temp-objdir merge-tree
    let wt_squash = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/squash"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_squash.join("sq.txt"), "sq\n").unwrap();
    git_ok(&wt_squash, &["add", "sq.txt"]);
    git_ok(&wt_squash, &["commit", "-m", "squash commit"]);
    repo.git(&["merge", "--squash", "feat/squash"]);
    repo.git(&["commit", "-m", "squash feat/squash"]);

    // Tier 4b: Squash merge skipped when `.gitattributes` defines a custom `merge=` driver!
    repo.commit_file(
        ".gitattributes",
        "*.drv merge=customdrv\n",
        "add custom merge driver",
    );
    let wt_attr = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/attr-drv"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_attr.join("data.drv"), "custom-merged\n").unwrap();
    git_ok(&wt_attr, &["add", "data.drv"]);
    git_ok(&wt_attr, &["commit", "-m", "commit custom driver file"]);
    repo.git(&["merge", "--squash", "feat/attr-drv"]);
    repo.git(&["commit", "-m", "squash feat/attr-drv"]);

    // Tier 6: Never-committed / empty branch (`start_sha == tip`, on baseline) & detached orphan
    let wt_empty = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &repo.path)
                .args(["new", "feat/empty-branch"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    let wt_orphan = repo.add_worktree_detached("wt-orphan", "main");

    // Advance `refs/remotes/origin/main` to match local `main`.
    let main_oid = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &main_oid]);

    // Mark PR worktrees as `grove` or `claude` harness origins so default sync evaluates them.
    let claude_wt_base = home_dir.join(".claude/worktrees");
    fs::create_dir_all(&claude_wt_base).unwrap();
    for p in [
        &wt_pr_merged,
        &wt_pr_reopened,
        &wt_pr_fallback,
        &wt_pr_closed,
    ] {
        let gd = find_worktree_gitdir(&git, &repo.common_dir(), p);
        fs::write(gd.join("grove-origin"), "grove\n").unwrap();
    }

    // Also add a `claude`-origin merged worktree for background harness idle floor checks.
    let wt_claude = claude_wt_base.join("feat-claude-merged");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/claude-merged",
        wt_claude.to_str().unwrap(),
        "main",
    ]);
    let wt_claude = canonical(&wt_claude);
    fs::write(wt_claude.join("claude.txt"), "claude\n").unwrap();
    git_ok(&wt_claude, &["add", "claude.txt"]);
    git_ok(&wt_claude, &["commit", "-m", "claude commit"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge claude",
        "feat/claude-merged",
    ]);
    let new_main = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &new_main]);

    // Install mock `gh` binary in `tmp.path()/mock-bin`.
    let mock_bin = tmp.path().join("mock-bin");
    let gh_script = format!(
        r#"#!/bin/sh
args="$*"
case "$args" in
  *"--state merged"*)
    printf '[{{"baseRefName":"main","headRefName":"feat/pr-merged","headRefOid":"{tip_pr_merged}"}},{{"baseRefName":"main","headRefName":"feat/pr-open","headRefOid":"{tip_pr_open}"}}]\n'
    ;;
  *"--state open"*"--head feat/pr-open"*)
    printf '[{{"baseRefName":"main","headRefName":"feat/pr-open","headRefOid":"{tip_pr_open}"}}]\n'
    ;;
  *"--state open"*)
    printf '[]\n'
    ;;
  *"--head feat/pr-fallback"*)
    printf '[{{"baseRefName":"main","headRefName":"feat/pr-fallback","headRefOid":"{tip_pr_fallback}","state":"MERGED"}}]\n'
    ;;
  *"--head feat/pr-closed"*)
    printf '[{{"baseRefName":"main","headRefName":"feat/pr-closed","headRefOid":"{tip_pr_closed}","state":"CLOSED"}}]\n'
    ;;
  *)
    printf '[]\n'
    ;;
esac
"#
    );
    install_mock_gh(&mock_bin, &gh_script);

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![mock_bin.clone()];
    path_entries.extend(std::env::split_paths(&orig_path));
    let test_path = std::env::join_paths(path_entries).unwrap();

    // Check manual 5m idle floor: right now all worktrees are ~0s old -> manual `sync` (without `--now`) MUST keep them!
    let early_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &test_path)
        .args(["sync", "--no-fetch"])
        .output()
        .expect("manual sync without --now");
    assert!(early_out.status.success());
    assert!(
        wt_squash.is_dir(),
        "manual 5m idle floor must keep fresh merged worktree without --now"
    );

    // Check background idle floors (`30m` grove, `24h` harness):
    // Backdate `wt_squash` by 10m and `wt_claude` by 2h -> BOTH must be kept in `--background`!
    let wt_squash_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_squash);
    let wt_claude_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_claude);
    backdate_worktree_secs_ago(&wt_squash, &wt_squash_gd, 10 * 60);
    backdate_worktree_secs_ago(&wt_claude, &wt_claude_gd, 2 * 3600);

    let bg1 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &test_path)
        .args(["sync", "--no-fetch", "--background"])
        .output()
        .expect("bg sync 1");
    assert!(bg1.status.success());
    assert!(
        wt_squash.is_dir(),
        "background 30m floor must keep 10m-old grove worktree"
    );
    assert!(
        wt_claude.is_dir(),
        "background 24h floor must keep 2h-old claude worktree"
    );

    // Backdate `wt_squash` to 40m (> 30m) and keep `wt_claude` at 2h (< 24h) -> `wt_squash` removed, `wt_claude` kept!
    backdate_worktree_secs_ago(&wt_squash, &wt_squash_gd, 40 * 60);
    let bg2 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &test_path)
        .args(["sync", "--no-fetch", "--background"])
        .output()
        .expect("bg sync 2");
    assert!(bg2.status.success());
    assert!(
        !wt_squash.exists(),
        "background sync must remove 40m-old merged grove worktree"
    );
    assert!(
        wt_claude.is_dir(),
        "background sync must still keep 2h-old claude worktree"
    );

    // Backdate `wt_claude` to 25h (> 24h) -> background sync removes `wt_claude`!
    backdate_worktree_secs_ago(&wt_claude, &wt_claude_gd, 25 * 3600);
    let bg3 = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &test_path)
        .args(["sync", "--no-fetch", "--background"])
        .output()
        .expect("bg sync 3");
    assert!(bg3.status.success());
    assert!(
        !wt_claude.exists(),
        "background sync must remove 25h-old merged claude worktree"
    );

    // Now test `--now` (`0m`) for Tiers 1, 2, 3a, 3b while keeping Tier 1b (open PR), Tier 4b (custom merge= driver),
    // Tier 5 (closed PR with `grove rm` hint), Tier 6 (< 72h empty / < 24h orphan).
    // NOTE: restore PATH in current process only via child Command? Wait: `run_sync` uses std::env::var_os("PATH"),
    // so run via CLI with `PATH=&test_path`!
    let now_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .env("PATH", &test_path)
        .args(["sync", "--no-fetch", "--now"])
        .output()
        .expect("grove sync --no-fetch --now");
    assert!(
        now_out.status.success(),
        "sync --now failed: {}",
        String::from_utf8_lossy(&now_out.stderr)
    );
    let now_stdout = String::from_utf8_lossy(&now_out.stdout);

    assert!(
        !wt_pr_merged.exists(),
        "Tier 1a PR-confirmed merge must be removed; stdout:\n{now_stdout}"
    );
    assert!(
        !wt_pr_fallback.exists(),
        "Tier 1c fallback PR-confirmed merge must be removed; stdout:\n{now_stdout}"
    );
    assert!(
        !wt_noff.exists(),
        "Tier 2 true --no-ff merge must be removed; stdout:\n{now_stdout}"
    );
    assert!(
        !wt_ff_marker.exists(),
        "Tier 3a FF merge (last_unmerged_sha) must be removed; stdout:\n{now_stdout}"
    );
    assert!(
        !wt_ff_reflog.exists(),
        "Tier 3b FF merge (reflog fallback) must be removed; stdout:\n{now_stdout}"
    );

    assert!(
        wt_pr_reopened.is_dir(),
        "Tier 1b PR with OPEN PR at tip must be KEPT"
    );
    assert!(
        wt_attr.is_dir(),
        "Tier 4b custom merge= driver in .gitattributes must be KEPT"
    );
    assert!(
        wt_pr_closed.is_dir(),
        "Tier 5 closed unmerged PR must be KEPT"
    );
    assert!(
        now_stdout.contains("grove rm feat/pr-closed"),
        "Tier 5 closed unmerged PR must report `grove rm <branch>` hint; stdout:\n{now_stdout}"
    );
    assert!(
        wt_empty.is_dir(),
        "Tier 6 empty branch < 72h must be KEPT even with --now"
    );
    assert!(
        wt_orphan.is_dir(),
        "Tier 6 detached orphan < 24h must be KEPT even with --now"
    );

    // Backdate `wt_orphan` (marked grove-origin) to 25h and test `--no-orphans` vs default:
    let wt_orphan_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_orphan);
    fs::write(wt_orphan_gd.join("grove-origin"), "grove\n").unwrap();
    backdate_worktree_secs_ago(&wt_orphan, &wt_orphan_gd, 25 * 3600);
    let no_orphans_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["sync", "--no-fetch", "--now", "--no-orphans"])
        .output()
        .expect("sync --no-orphans");
    assert!(no_orphans_out.status.success());
    assert!(
        wt_orphan.is_dir(),
        "--no-orphans must keep detached orphan >= 24h"
    );

    // Manual worktree (no grove-origin, outside harness dirs): kept by default, removed with `--include-manual`!
    let wt_manual = repo.add_worktree("wt-manual-merged", "feat/manual-merged");
    fs::write(wt_manual.join("manual.txt"), "manual\n").unwrap();
    git_ok(&wt_manual, &["add", "manual.txt"]);
    git_ok(&wt_manual, &["commit", "-m", "manual commit"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge manual",
        "feat/manual-merged",
    ]);
    let cur_main = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &cur_main]);

    // Backdate `wt_empty` to 73h (> 72h) and run without `--no-orphans`: both `wt_empty` and `wt_orphan` removed, `wt_manual` kept!
    let wt_empty_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_empty);
    backdate_worktree_secs_ago(&wt_empty, &wt_empty_gd, 73 * 3600);
    let stale_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["sync", "--no-fetch", "--now"])
        .output()
        .expect("sync stale empty & orphan");
    assert!(stale_out.status.success());
    assert!(
        !wt_empty.exists(),
        "Tier 6 empty branch >= 72h must be removed"
    );
    assert!(
        !wt_orphan.exists(),
        "Tier 6 detached orphan >= 24h must be removed"
    );
    assert!(
        wt_manual.is_dir(),
        "manual worktree must be kept without --include-manual"
    );
    assert!(
        String::from_utf8_lossy(&stale_out.stdout).contains(&wt_manual.display().to_string()),
        "manual worktree must still be reported in sync output"
    );

    // Passing `--include-manual` removes `wt_manual`.
    let manual_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["sync", "--no-fetch", "--now", "--include-manual"])
        .output()
        .expect("sync --include-manual");
    assert!(manual_out.status.success());
    assert!(
        !wt_manual.exists(),
        "--include-manual must remove clean merged manual worktree"
    );
    let _ = (home, locks, repo_id);
}

#[test]
fn sync_keep_guards_and_late_writer_atomic_quarantine_rollback() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    // Seed `.env.local` in main so Bucket 2 vs Bucket 3 can be tested cleanly.
    fs::write(
        repo.path.join(".gitignore"),
        ".env*\nprisma/\n.claude/\nnested-sub/\n",
    )
    .unwrap();
    repo.commit_file(
        ".gitignore",
        ".env*\nprisma/\n.claude/\nnested-sub/\n",
        "ignore patterns",
    );
    fs::write(repo.path.join(".env.local"), "MAIN_SECRET=1\n").unwrap();
    fs::create_dir_all(repo.path.join(".claude")).unwrap();
    fs::write(
        repo.path.join(".claude/settings.local.json"),
        "{\"main\":true}\n",
    )
    .unwrap();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Helper closure to create a merged `grove new` worktree.
    let make_merged_wt = |branch: &str, file: &str| -> PathBuf {
        let out = grove_cmd(&home_dir, &grove_home, &repo.path)
            .args(["new", branch])
            .output()
            .expect("grove new");
        assert!(out.status.success());
        let wt = canonical(Path::new(String::from_utf8_lossy(&out.stdout).trim()));
        fs::write(wt.join(file), format!("content {branch}\n")).unwrap();
        git_ok(&wt, &["add", file]);
        git_ok(&wt, &["commit", "-m", branch]);
        repo.git(&["merge", "--no-ff", "-m", branch, branch]);
        wt
    };

    // Guard 1: In-progress Git op (`MERGE_HEAD`)
    let wt_g1 = make_merged_wt("feat/guard1", "g1.txt");
    let wt_g1_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_g1);
    fs::write(
        wt_g1_gd.join("MERGE_HEAD"),
        format!("{}\n", repo.head_oid()),
    )
    .unwrap();

    // Guard 2: Dirty / untracked file
    let wt_g2 = make_merged_wt("feat/guard2", "g2.txt");
    fs::write(wt_g2.join("untracked.txt"), "dirty\n").unwrap();

    // Guard 3a: Bucket-4 ignored file (`prisma/dev.db`) -> MUST KEEP
    let wt_g3_keep = make_merged_wt("feat/guard3-keep", "g3k.txt");
    fs::create_dir_all(wt_g3_keep.join("prisma")).unwrap();
    fs::write(wt_g3_keep.join("prisma/dev.db"), "sqlite data\n").unwrap();

    // Guard 3b: Bucket-3 `.claude/settings.local.json` differing from `env_source` -> ARCHIVED & REMOVED
    let wt_g3_archive = make_merged_wt("feat/guard3-archive", "g3a.txt");
    fs::create_dir_all(wt_g3_archive.join(".claude")).unwrap();
    fs::write(
        wt_g3_archive.join(".claude/settings.local.json"),
        "{\"worktree\":\"edited\"}\n",
    )
    .unwrap();

    // Guard 4: `flagged_edits()` (`assume-unchanged` modified tracked file)
    let wt_g4 = make_merged_wt("feat/guard4", "g4.txt");
    git_ok(&wt_g4, &["update-index", "--assume-unchanged", "g4.txt"]);
    fs::write(wt_g4.join("g4.txt"), "secret local edit\n").unwrap();

    // Guard 5a: Unreachable detached HEAD -> MUST KEEP with `grove rm` hint
    let wt_g5_keep = repo.add_worktree_detached("wt-g5-detached", "main");
    fs::write(wt_g5_keep.join("detached.txt"), "unreachable commit\n").unwrap();
    git_ok(&wt_g5_keep, &["add", "detached.txt"]);
    git_ok(&wt_g5_keep, &["commit", "-m", "unreachable detached"]);
    let wt_g5_keep_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_g5_keep);
    fs::write(wt_g5_keep_gd.join("grove-origin"), "grove\n").unwrap();
    backdate_worktree_secs_ago(&wt_g5_keep, &wt_g5_keep_gd, 30 * 3600);

    // Guard 5b: Worktree-only detached reflog commit on a named merged branch -> ARCHIVED & REMOVED
    let wt_g5_archive = make_merged_wt("feat/guard5-reflog", "g5a.txt");
    let branch_oid = git_ok(&wt_g5_archive, &["rev-parse", "HEAD"]);
    git_ok(&wt_g5_archive, &["checkout", "--detach"]);
    fs::write(wt_g5_archive.join("lost_experiment.txt"), "experiment\n").unwrap();
    git_ok(&wt_g5_archive, &["add", "lost_experiment.txt"]);
    git_ok(
        &wt_g5_archive,
        &["commit", "-m", "worktree-only detached reflog commit"],
    );
    let lost_reflog_oid = git_ok(&wt_g5_archive, &["rev-parse", "HEAD"]);
    git_ok(&wt_g5_archive, &["checkout", "feat/guard5-reflog"]);
    assert_eq!(git_ok(&wt_g5_archive, &["rev-parse", "HEAD"]), branch_oid);

    // Guard 6: Nested `.git` repo & `git worktree lock`
    let wt_g6_nested = make_merged_wt("feat/guard6-nested", "g6n.txt");
    let nested_dir = wt_g6_nested.join("nested-sub");
    fs::create_dir_all(&nested_dir).unwrap();
    git_ok(&nested_dir, &["init"]);
    fs::write(nested_dir.join("n.txt"), "nested\n").unwrap();
    git_ok(&nested_dir, &["add", "n.txt"]);
    git_ok(&nested_dir, &["commit", "-m", "nested init"]);

    let wt_g6_locked = make_merged_wt("feat/guard6-locked", "g6l.txt");
    repo.git(&[
        "worktree",
        "lock",
        "--reason",
        "pinned by user",
        wt_g6_locked.to_str().unwrap(),
    ]);

    // Late-writer test candidate: clean merged worktree where concurrent writer injects a file
    // right between initial check / quarantine rename and post-quarantine re-verify!
    let wt_race = make_merged_wt("feat/late-writer", "race.txt");

    let mut race_triggered = false;
    let outcome = run_sync_with_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
        |quarantine_dir| {
            // Only inject once when `wt_race` enters quarantine (detect by `race.txt` presence).
            if quarantine_dir.join("race.txt").is_file() && !race_triggered {
                race_triggered = true;
                fs::write(quarantine_dir.join("late-write.txt"), "concurrent edit\n")
                    .expect("inject concurrent file in quarantine_dir");
            }
        },
    )
    .expect("run_sync_with_hook");

    assert!(race_triggered, "hook must fire for wt_race");
    assert!(wt_g1.is_dir(), "Guard 1 MERGE_HEAD must keep worktree");
    assert!(wt_g2.is_dir(), "Guard 2 dirty/untracked must keep worktree");
    assert!(
        wt_g3_keep.is_dir(),
        "Guard 3 Bucket-4 prisma/dev.db must keep worktree"
    );
    assert!(
        !wt_g3_archive.exists(),
        "Bucket-3 .claude/settings.local.json must archive and remove worktree"
    );
    assert!(
        wt_g4.is_dir(),
        "Guard 4 assume-unchanged modified must keep worktree"
    );
    assert!(
        wt_g5_keep.is_dir(),
        "Guard 5 unreachable detached HEAD must keep worktree"
    );
    assert!(
        !wt_g5_archive.exists(),
        "Named merged branch with worktree-only reflog must archive and remove worktree"
    );
    assert!(
        wt_g6_nested.is_dir(),
        "Guard 6 nested .git repo must keep worktree"
    );
    assert!(
        wt_g6_locked.is_dir(),
        "Guard 6 locked worktree must keep worktree"
    );

    // Verify atomic rollback of `wt_race` and `"kept: modified concurrently"`:
    assert!(
        wt_race.is_dir(),
        "late-writer race must atomically roll back worktree to original_path"
    );
    assert_eq!(
        fs::read_to_string(wt_race.join("late-write.txt")).unwrap(),
        "concurrent edit\n"
    );
    let wt_race_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_race);
    assert!(
        !wt_race_gd.join("locked").exists(),
        "rolled-back worktree must be unlocked"
    );
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be cleaned up after atomic rollback"
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt_race && r.contains("kept: modified concurrently")),
        "expected `kept: modified concurrently` for {}, got: {:?}",
        wt_race.display(),
        outcome.kept
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt_g3_keep && r.contains("prisma/dev.db")),
        "expected Bucket-4 exact path `prisma/dev.db` in kept reason: {:?}",
        outcome.kept
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt_g5_keep && r.contains("grove rm")),
        "expected Guard 5 `grove rm` hint in kept reason: {:?}",
        outcome.kept
    );

    // Verify archived snapshots exist for BOTH Bucket-3 and worktree-only reflog commits!
    let snaps =
        list_snapshots(&home, &git, Some(&repo.path), None, false, None).expect("list_snapshots");
    assert!(
        snaps.iter().any(|s| s
            .manifest
            .rescued_files
            .contains(&".claude/settings.local.json".to_string())),
        "expected Bucket-3 .claude/settings.local.json snapshot in saved/"
    );
    assert!(
        snaps.iter().any(|s| s
            .manifest
            .bundle_refs
            .values()
            .any(|oid| oid == &lost_reflog_oid)),
        "expected worktree-only reflog commit {lost_reflog_oid} archived in saved/"
    );
}

#[test]
fn sync_handles_single_entry_prunable_with_mount_root_and_staged_index_rescue() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Expired prunable worktree with detached unreachable commit AND staged-only index change.
    let wt_prunable = repo.add_worktree_detached("wt-prunable", "main");
    fs::write(wt_prunable.join("unreach.txt"), "unreachable commit\n").unwrap();
    git_ok(&wt_prunable, &["add", "unreach.txt"]);
    git_ok(&wt_prunable, &["commit", "-m", "prunable detached commit"]);
    let unreach_oid = git_ok(&wt_prunable, &["rev-parse", "HEAD"]);
    fs::write(
        wt_prunable.join("staged_only.txt"),
        "staged before rm -rf\n",
    )
    .unwrap();
    git_ok(&wt_prunable, &["add", "staged_only.txt"]);
    let gd_prunable = find_worktree_gitdir(&git, &repo.common_dir(), &wt_prunable);
    fs::remove_dir_all(&wt_prunable).unwrap();

    // 2. Young prunable worktree (< 14d): must be skipped!
    let wt_young = repo.add_worktree_detached("wt-young", "main");
    let gd_young = find_worktree_gitdir(&git, &repo.common_dir(), &wt_young);
    fs::remove_dir_all(&wt_young).unwrap();

    // 3. Locked expired prunable worktree: must be skipped!
    let wt_locked = repo.add_worktree_detached("wt-locked", "main");
    let gd_locked = find_worktree_gitdir(&git, &repo.common_dir(), &wt_locked);
    repo.git(&[
        "worktree",
        "lock",
        "--reason",
        "keep",
        wt_locked.to_str().unwrap(),
    ]);
    fs::remove_dir_all(&wt_locked).unwrap();

    // 4. Expired prunable worktree under missing external mount root `/Volumes/...`: must be skipped!
    let wt_mount = repo.add_worktree_detached("wt-mount", "main");
    let gd_mount = find_worktree_gitdir(&git, &repo.common_dir(), &wt_mount);
    fs::remove_dir_all(&wt_mount).unwrap();
    fs::write(
        gd_mount.join("gitdir"),
        "/Volumes/GroveMissingExternalDrive999/wt-mount/.git\n",
    )
    .unwrap();

    // Background sync MUST NEVER prune any prunable registrations (even expired ones).
    backdate_tree_secs_ago(&gd_prunable, 15 * 86_400);
    backdate_tree_secs_ago(&gd_locked, 15 * 86_400);
    backdate_tree_secs_ago(&gd_mount, 15 * 86_400);

    let bg_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            background: true,
            ..SyncOptions::default()
        },
    )
    .expect("bg sync");
    assert!(
        bg_outcome.pruned.is_empty(),
        "background sync must never prune prunable entries"
    );
    assert!(
        gd_prunable.is_dir(),
        "gd_prunable must remain after background sync"
    );

    // Manual `sync` evaluates `prunable` one at a time:
    // - rescues `wt_prunable` (detached commit + staged index) and deletes `gd_prunable` + frees slot!
    // - keeps `wt_young`, `wt_locked`, `wt_mount`!
    let manual_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("manual sync");

    assert_eq!(manual_outcome.pruned, vec![wt_prunable.clone()]);
    assert!(
        !gd_prunable.exists(),
        "expired unlocked prunable gitdir must be deleted"
    );
    assert!(
        gd_young.is_dir(),
        "prunable younger than prune_expire_days (14d) must be kept"
    );
    assert!(gd_locked.is_dir(), "locked prunable must be kept");
    assert!(
        gd_mount.is_dir(),
        "prunable with absent mount root must be kept"
    );

    // Verify rescue snapshot saved BOTH the detached commit AND the staged-only index change,
    // and that the pruned worktree's port slot was freed.
    let slots_after: SlotsState = read_json(&grove_home.join("slots.json")).unwrap_or_default();
    assert!(
        !slots_after
            .entries
            .contains_key(&gd_prunable.to_string_lossy().into_owned()),
        "pruned worktree slot must be freed"
    );
    let snaps =
        list_snapshots(&home, &git, Some(&repo.path), None, false, None).expect("list_snapshots");
    assert!(
        !snaps.is_empty(),
        "expected rescued snapshot for prunable worktree"
    );
    let snap = &snaps[0];
    assert!(snap.manifest.has_git_bundle);

    let apply_dir = repo.root.join("restored-prunable");
    let applied = grove::restore::apply_snapshot(
        &home,
        &locks,
        &git,
        &repo.path,
        &RestoreApplyOptions {
            snapshot_id: snap.manifest.snapshot_id.clone(),
            repo_id: None,
            path: Some(apply_dir.clone()),
            branch: None,
            in_place: false,
            force: false,
            overwrite: false,
            with_nested: false,
        },
    )
    .expect("restore rescued prunable snapshot");
    assert_eq!(
        git_ok(&applied.worktree_path, &["rev-parse", "HEAD"]),
        unreach_oid,
        "restored prunable HEAD must match unreachable detached commit"
    );
    assert_eq!(
        fs::read_to_string(applied.worktree_path.join("staged_only.txt")).unwrap(),
        "staged before rm -rf\n",
        "staged-only index change must be rescued and restored"
    );
}

#[test]
fn hydrate_auto_rolls_back_dead_quarantine_and_uninstall_with_worktrees_removes_linked_worktrees() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // 1. Dead-PID `quarantined` record auto-rollback via `grove hydrate`.
    let wt_q_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/dead-quarantine"])
        .output()
        .unwrap();
    assert!(wt_q_out.status.success());
    let wt_q = canonical(Path::new(String::from_utf8_lossy(&wt_q_out.stdout).trim()));
    let wt_q_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_q);

    // Enter quarantine cleanly, then rewrite PID/started_at_os to a dead PID to simulate crash!
    let mut aq = {
        let _lk = locks.acquire_worktree_path(&wt_q_gd, None).unwrap();
        enter_quarantine(
            &home,
            &git,
            &repo_id,
            &wt_q,
            &wt_q_gd,
            QuarantineMode::Sync,
            true,
        )
        .expect("enter_quarantine")
    };
    let q_dir = PathBuf::from(&aq.record.quarantine_path);
    assert!(!wt_q.exists());
    assert!(q_dir.is_dir());
    aq.record.pid = 999_998;
    aq.record.started_at_os = "1:1".to_string();
    write_json_atomic(&aq.record_path, &aq.record, 0o600).unwrap();

    // Running `grove hydrate <wt_q>` must roll back under `worktree.lock`!
    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["hydrate", wt_q.to_str().unwrap()])
        .assert()
        .success();
    assert!(
        wt_q.is_dir(),
        "dead-PID quarantined worktree must be rolled back by hydrate"
    );
    assert!(!q_dir.exists(), "quarantine directory must be moved back");
    assert!(
        !wt_q_gd.join("locked").exists(),
        "gitdir must be unlocked after rollback"
    );
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be deleted after hydrate auto-rollback"
    );

    // 2. `grove uninstall --with-worktrees`:
    // Create a second Grove linked worktree and inject an active `MERGE_HEAD` on `wt_q` so `rm` fails on first failure.
    let wt_dirty_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/uninstall-dirty"])
        .output()
        .unwrap();
    assert!(wt_dirty_out.status.success());
    let wt_dirty = canonical(Path::new(
        String::from_utf8_lossy(&wt_dirty_out.stdout).trim(),
    ));
    fs::write(wt_dirty.join("unsaved.txt"), "important rescue data\n").unwrap();

    fs::write(wt_q_gd.join("MERGE_HEAD"), format!("{}\n", repo.head_oid())).unwrap();

    let fail_uninst = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees"])
        .output()
        .expect("uninstall --with-worktrees failure case");
    assert!(
        !fail_uninst.status.success(),
        "uninstall --with-worktrees must stop on rm failure"
    );
    let fail_stderr = String::from_utf8_lossy(&fail_uninst.stderr);
    assert!(
        fail_stderr.contains(&wt_q.display().to_string())
            || fail_stderr.contains(&wt_dirty.display().to_string()),
        "failure output must report remaining worktrees, got:\n{fail_stderr}"
    );
    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "config/enrollment must remain intact when --with-worktrees fails BEFORE config.lock"
    );

    // Clear the blocker and add a quarantine-referenced snapshot to test `--purge-saved` protection.
    fs::remove_file(wt_q_gd.join("MERGE_HEAD")).unwrap();

    let saved_root = grove_home.join("saved");
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&saved_root)
        .unwrap();
    let snaps_dir = saved_root.join(&repo_id).join("feat-prot");
    let prot_snap_id = "20261208T010101Z-42-aaaaaa";
    let drop_snap_id = "20261208T010102Z-42-bbbbbb";
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(snaps_dir.join(prot_snap_id))
        .unwrap();
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(snaps_dir.join(drop_snap_id))
        .unwrap();
    fs::write(snaps_dir.join(prot_snap_id).join("keep.txt"), "protected\n").unwrap();
    fs::write(snaps_dir.join(drop_snap_id).join("drop.txt"), "purgeable\n").unwrap();

    let prot_q_rec = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: repo_id.clone(),
        original_path: "/tmp/nonexistent-orig".to_string(),
        quarantine_path: "/tmp/nonexistent-quar".to_string(),
        gitdir: "/tmp/nonexistent-gd".to_string(),
        admin_backup_dir: "/tmp/nonexistent-admin".to_string(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Deleting,
        snapshot_id: Some(prot_snap_id.to_string()),
        pid: 42,
        started_at_os: "1:1".to_string(),
    };
    let q_rec_path = home
        .quarantine_record_path(&repo_id, "deadbeef01234567")
        .unwrap();
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(q_rec_path.parent().unwrap())
        .unwrap();
    write_json_atomic(&q_rec_path, &prot_q_rec, 0o600).unwrap();

    let fail_prot = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees", "--purge-saved"])
        .output()
        .expect("uninstall --with-worktrees --purge-saved with remaining quarantine");
    assert_eq!(
        fail_prot.status.code(),
        Some(3),
        "uninstall must refuse with exit 3 while quarantine record remains:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fail_prot.stdout),
        String::from_utf8_lossy(&fail_prot.stderr)
    );
    let prot_stderr = String::from_utf8_lossy(&fail_prot.stderr);
    assert!(!wt_q.exists(), "wt_q must be removed by --with-worktrees");
    assert!(
        !wt_dirty.exists(),
        "wt_dirty must be removed by --with-worktrees"
    );
    assert!(
        repo.common_dir().join("grove/id").is_file(),
        "grove/id must remain intact while quarantine record exists"
    );
    assert!(
        snaps_dir.join(prot_snap_id).join("keep.txt").is_file(),
        "quarantine-referenced snapshot must be preserved during --purge-saved"
    );
    assert!(
        !snaps_dir.join(drop_snap_id).exists(),
        "unreferenced snapshot must be purged during --purge-saved"
    );
    assert!(
        prot_stderr.contains(prot_snap_id),
        "skipped protected snapshot must be reported cleanly; stderr:\n{prot_stderr}"
    );

    // Resolve the `Deleting` quarantine record, then retry `uninstall --with-worktrees --purge-saved` -> succeeds!
    fs::remove_file(&q_rec_path).unwrap();
    let ok_uninst = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["uninstall", "--with-worktrees", "--purge-saved"])
        .output()
        .expect("uninstall --with-worktrees --purge-saved retry");
    assert!(
        ok_uninst.status.success(),
        "uninstall --with-worktrees --purge-saved failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok_uninst.stdout),
        String::from_utf8_lossy(&ok_uninst.stderr)
    );
    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "grove/id must be removed"
    );
    // Verify slots were freed for removed worktrees!
    let slots_after_uninst: SlotsState =
        read_json(&grove_home.join("slots.json")).unwrap_or_default();
    assert!(
        !slots_after_uninst
            .entries
            .values()
            .any(|e| e.repo_id == repo_id),
        "all repo slots must be freed after uninstall --with-worktrees"
    );
}

#[test]
fn background_sync_trigger_respects_throttle_and_opt_outs() {
    let (_tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_local("main");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let throttle_path = home.sync_throttle_path(&repo_id).unwrap();

    // 1. With GROVE_DISABLE_BG_SYNC=1, `grove new` skips creating throttle or spawning background sync.
    let mut cmd_disabled = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    cmd_disabled
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env("GROVE_DISABLE_BG_SYNC", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&repo.path)
        .args(["new", "feat/bg-disabled"])
        .assert()
        .success();
    assert!(
        !throttle_path.exists(),
        "GROVE_DISABLE_BG_SYNC=1 must skip background sync"
    );

    // 2. Normal `grove new` (without GROVE_DISABLE_BG_SYNC) spawns detached background sync and records throttle!
    let mut cmd_enabled = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    let out = cmd_enabled
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env_remove("GROVE_DISABLE_BG_SYNC")
        .env_remove("GROVE_AUTO_SYNC")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&repo.path)
        .args(["new", "feat/bg-enabled"])
        .output()
        .expect("grove new with bg sync enabled");
    assert!(
        out.status.success(),
        "grove new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first_throttle: SyncThrottleState =
        read_json(&throttle_path).expect("sync-throttle-<repo-id>.json must be created");
    assert!(first_throttle.last_run_epoch_secs > 0);

    // 3. Re-calling `spawn_background_sync_if_due` within interval does not advance timestamp.
    std::thread::sleep(Duration::from_millis(20));
    spawn_background_sync_if_due(&home, &repo_id, &repo.common_dir(), 15);
    let second_throttle: SyncThrottleState =
        read_json(&throttle_path).expect("sync-throttle-<repo-id>.json must remain");
    assert_eq!(
        second_throttle.last_run_epoch_secs,
        first_throttle.last_run_epoch_secs
    );

    // 4. `GROVE_AUTO_SYNC=0` opt-out also suppresses `--session-start` background sync trigger.
    fs::remove_file(&throttle_path).unwrap();
    let mut cmd_session_optout = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    cmd_session_optout
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env("GROVE_AUTO_SYNC", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&repo.path)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .assert()
        .success();
    assert!(
        !throttle_path.exists(),
        "GROVE_AUTO_SYNC=0 must suppress --session-start background sync"
    );

    // 5. `--session-start` without opt-out triggers background sync and creates throttle file.
    let mut cmd_session_on = AssertCommand::new(env!("CARGO_BIN_EXE_grove"));
    cmd_session_on
        .env("HOME", &home_dir)
        .env("GROVE_HOME", &grove_home)
        .env_remove("GROVE_DISABLE_BG_SYNC")
        .env_remove("GROVE_AUTO_SYNC")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(&repo.path)
        .args(["--grove-v2", "hydrate", "--quiet", "--session-start"])
        .assert()
        .success();
    assert!(
        throttle_path.is_file(),
        "--session-start on enrolled repo must trigger background sync"
    );
}

#[test]
fn hydrate_rolls_back_dead_quarantine_via_symlinked_parent_and_dotdot_path() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/sym-quarantine"])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt_q = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    let wt_q_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_q);
    let wt_parent = wt_q.parent().expect("worktree parent");
    let wt_name = wt_q.file_name().expect("worktree dir name");

    // Helper closure: enter Sync quarantine cleanly, then mark PID dead.
    let enter_dead_quarantine = || {
        let mut aq = {
            let _lk = locks.acquire_worktree_path(&wt_q_gd, None).unwrap();
            enter_quarantine(
                &home,
                &git,
                &repo_id,
                &wt_q,
                &wt_q_gd,
                QuarantineMode::Sync,
                true,
            )
            .expect("enter_quarantine")
        };
        let q_dir = PathBuf::from(&aq.record.quarantine_path);
        assert!(!wt_q.exists());
        assert!(q_dir.is_dir());
        aq.record.pid = 999_998;
        aq.record.started_at_os = "1:1".to_string();
        write_json_atomic(&aq.record_path, &aq.record, 0o600).unwrap();
        q_dir
    };

    // 1. Invoke `grove hydrate` through a symlinked parent directory while `<wt_q>` is missing.
    let sym_parent = repo.root.join("sym-worktrees-parent");
    std::os::unix::fs::symlink(wt_parent, &sym_parent).expect("create symlinked parent");
    let sym_target = sym_parent.join(wt_name);
    let q_dir_1 = enter_dead_quarantine();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["hydrate", sym_target.to_str().unwrap()])
        .assert()
        .success();
    assert!(
        wt_q.is_dir(),
        "dead-PID quarantine must roll back when hydrate is invoked via symlinked parent"
    );
    assert!(!q_dir_1.exists(), "quarantine dir must be moved back");
    assert!(!wt_q_gd.join("locked").exists(), "gitdir lock must clear");
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be removed after symlinked-parent rollback"
    );

    // 2. Invoke `grove hydrate ../<wt_name>` from a sibling directory (relative `..` path).
    let sibling_dir = sym_parent.join("sibling-cwd");
    fs::create_dir_all(&sibling_dir).unwrap();
    let q_dir_2 = enter_dead_quarantine();
    let rel_arg = format!("../{}", wt_name.to_string_lossy());

    grove_cmd(&home_dir, &grove_home, &sibling_dir)
        .args(["hydrate", &rel_arg])
        .assert()
        .success();
    assert!(
        wt_q.is_dir(),
        "dead-PID quarantine must roll back when hydrate is invoked with relative `../wt` path"
    );
    assert!(!q_dir_2.exists(), "quarantine dir must be moved back");
    assert!(!wt_q_gd.join("locked").exists(), "gitdir lock must clear");
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be removed after relative `..` rollback"
    );
}

#[test]
fn sync_post_quarantine_rolls_back_on_protected_branch_switch_and_error() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    repo.commit_file(
        ".grove.toml",
        "[sync]\nprotected_branches = [\"main\", \"master\", \"release/*\"]\n",
        "configure protected release branches",
    );

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Case A: Post-quarantine hook switches gitdir HEAD symbolically onto protected `release/v1` at the SAME OID.
    let wt_switch_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/switch-protected"])
        .output()
        .unwrap();
    assert!(wt_switch_out.status.success());
    let wt_switch = canonical(Path::new(
        String::from_utf8_lossy(&wt_switch_out.stdout).trim(),
    ));
    let wt_switch_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_switch);
    fs::write(wt_switch.join("switch_marker.txt"), "switch\n").unwrap();
    git_ok(&wt_switch, &["add", "switch_marker.txt"]);
    git_ok(&wt_switch, &["commit", "-m", "feat switch"]);
    let switch_oid = git_ok(&wt_switch, &["rev-parse", "HEAD"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/switch-protected",
        "feat/switch-protected",
    ]);

    let mut switch_hook_fired = false;
    let switch_outcome = run_sync_with_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
        |quarantine_dir| {
            if quarantine_dir.join("switch_marker.txt").is_file() && !switch_hook_fired {
                switch_hook_fired = true;
                // Point HEAD in `<wt_switch_gd>` to protected `release/v1` at the SAME OID!
                repo.git(&["branch", "-f", "release/v1", &switch_oid]);
                git_ok(
                    &wt_switch_gd,
                    &[
                        "--git-dir",
                        wt_switch_gd.to_str().unwrap(),
                        "symbolic-ref",
                        "HEAD",
                        "refs/heads/release/v1",
                    ],
                );
            }
        },
    )
    .expect("run_sync_with_hook for protected-branch switch");

    assert!(switch_hook_fired, "hook must fire for wt_switch");
    assert!(
        wt_switch.is_dir(),
        "concurrent protected-branch switch after quarantine must atomically roll back worktree"
    );
    assert_eq!(
        git_ok(&wt_switch, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "release/v1"
    );
    assert!(
        !wt_switch_gd.join("locked").exists(),
        "rolled-back worktree must be unlocked"
    );
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be deleted on protected-branch switch rollback"
    );
    assert!(
        switch_outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt_switch && r.contains("kept: modified concurrently")),
        "expected `kept: modified concurrently`, got: {:?}",
        switch_outcome.kept
    );

    // Case B: Unexpected `Err` during post-quarantine re-verification (e.g., corrupt index in `check_keep_guards`)
    // MUST atomically roll back quarantine instead of stranding `<quarantine_dir>` / `Quarantined` record!
    let wt_err_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/post-q-err"])
        .output()
        .unwrap();
    assert!(wt_err_out.status.success());
    let wt_err = canonical(Path::new(
        String::from_utf8_lossy(&wt_err_out.stdout).trim(),
    ));
    let wt_err_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_err);
    fs::write(wt_err.join("err_marker.txt"), "err\n").unwrap();
    git_ok(&wt_err, &["add", "err_marker.txt"]);
    git_ok(&wt_err, &["commit", "-m", "feat post-q-err"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/post-q-err",
        "feat/post-q-err",
    ]);

    let mut err_hook_fired = false;
    let err_res = run_sync_with_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
        |quarantine_dir| {
            if quarantine_dir.join("err_marker.txt").is_file() && !err_hook_fired {
                err_hook_fired = true;
                // Corrupt `<gitdir>/index` so `git ls-files -u` fails inside `reverify_and_rescue_quarantined`.
                fs::write(wt_err_gd.join("index"), b"CORRUPT_INDEX").expect("corrupt git index");
            }
        },
    );

    assert!(err_hook_fired, "hook must fire for wt_err");
    assert!(
        err_res.is_err(),
        "unexpected post-quarantine error must surface Err, got: {err_res:?}"
    );
    assert!(
        wt_err.is_dir(),
        "unexpected post-quarantine Err must still roll back quarantine directory to original_path"
    );
    assert!(
        !wt_err_gd.join("locked").exists(),
        "rolled-back worktree must not retain stale locked file after Err rollback"
    );
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be cleaned up after post-quarantine Err rollback"
    );
}

#[test]
fn sync_idle_skips_disposable_files_and_continues_past_corrupt_prunable_worktree() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();
    repo.commit_file(".gitignore", "next-env.d.ts\n", "ignore disposable file");
    repo.git(&["push", "origin", "main"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // 1. Live merged worktree with an old gitdir/worktree mtime but a freshly written
    //    disposable FILE (`next-env.d.ts`): must NOT reset idle duration!
    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/disp-file"])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt_disp = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    let wt_disp_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_disp);
    fs::write(wt_disp.join("work.txt"), "done\n").unwrap();
    git_ok(&wt_disp, &["add", "work.txt"]);
    git_ok(&wt_disp, &["commit", "-m", "work done"]);
    repo.git(&["merge", "--no-ff", "-m", "merge disp", "feat/disp-file"]);
    repo.git(&["push", "origin", "main"]);

    // Write `next-env.d.ts` before backdating `wt_disp`, then bump `next-env.d.ts`'s own mtime
    // to now (`secs_ago = 0`) so only the disposable file is fresh while `wt_disp` remains 2h old.
    fs::write(wt_disp.join("next-env.d.ts"), "// initial\n").unwrap();
    backdate_worktree_secs_ago(&wt_disp, &wt_disp_gd, 7200);
    set_mtime_secs_ago(&wt_disp.join("next-env.d.ts"), 0);

    // 2. Two expired prunable worktrees: one with a corrupt index (so `check_index_utf8_and_unmerged`
    //    errors), and a second valid one after it. `sync` must record the corrupt one in `kept`
    //    and STILL prune the valid one and remove `wt_disp`!
    let wt_bad_p = repo.add_worktree("prunable-a-bad", "feat/prunable-bad");
    let wt_bad_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_bad_p);
    let wt_good_p = repo.add_worktree("prunable-b-good", "feat/prunable-good");
    let wt_good_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_good_p);
    fs::remove_dir_all(&wt_bad_p).unwrap();
    fs::remove_dir_all(&wt_good_p).unwrap();
    fs::write(wt_bad_gd.join("index"), b"CORRUPT").unwrap();

    backdate_tree_secs_ago(&wt_bad_gd, 30 * 86_400);
    backdate_tree_secs_ago(&wt_good_gd, 30 * 86_400);

    let outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            // Enforce default 30m idle floor (NOT --now!) so `next-env.d.ts` would block if counted!
            now: false,
            ..SyncOptions::default()
        },
    )
    .expect("run_sync must continue past corrupt prunable worktree");

    assert!(
        outcome.removed.contains(&wt_disp),
        "disposable file next-env.d.ts must not block idle floor; outcome={outcome:?}"
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|(p, reason)| p == &wt_bad_p
                && reason.contains("prunable worktree index check failed")),
        "corrupt prunable worktree must be recorded in kept; outcome={outcome:?}"
    );
    assert!(
        outcome.pruned.contains(&wt_good_p),
        "remaining valid prunable worktree must still be pruned; outcome={outcome:?}"
    );
}

#[test]
fn sync_dry_run_partial_clone_never_fetches_promisor_or_writes_objects() {
    let tmp = TempDir::new().expect("tempdir");
    let root = canonical(tmp.path());
    let origin = root.join("origin.git");
    let seed = root.join("seed");
    let clone = root.join("partial-clone");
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
    fs::write(seed.join("README.md"), "# partial clone\n").unwrap();
    fs::write(seed.join("shared.txt"), "base line\n").unwrap();
    git_ok(&seed, &["add", "README.md", "shared.txt"]);
    git_ok(&seed, &["commit", "-m", "initial commit"]);
    git_ok(
        &seed,
        &["push", origin.to_str().unwrap(), "HEAD:refs/heads/main"],
    );

    let origin_url = format!("file://{}", origin.display());
    git_ok(
        &root,
        &[
            "clone",
            "--filter=blob:none",
            &origin_url,
            clone.to_str().unwrap(),
        ],
    );
    git_ok(&clone, &["config", "user.name", "Grove Test"]);
    git_ok(&clone, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&clone, &["config", "commit.gpgsign", "false"]);

    grove_cmd(&home_dir, &grove_home, &clone)
        .args(["init", "--yes"])
        .assert()
        .success();

    let git = GitRunner::new();
    let clone_common = canonical(&clone.join(".git"));

    // Create three worktrees before origin/main advances:
    // 1. Divergent branch that will hit Tier 4 when baseline has a missing `.gitattributes` blob.
    let wt_div_attr = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &clone)
                .args(["new", "feat/div-attr"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_div_attr.join("README.md"), "# diverged branch\n").unwrap();
    git_ok(&wt_div_attr, &["add", "README.md"]);
    git_ok(&wt_div_attr, &["commit", "-m", "div attr"]);
    let wt_div_attr_gd = find_worktree_gitdir(&git, &clone_common, &wt_div_attr);
    backdate_worktree_secs_ago(&wt_div_attr, &wt_div_attr_gd, 60 * 60);

    // 2. Branch modifying `shared.txt` (whose baseline blob will be missing locally in Case 2).
    let wt_div_shared = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &clone)
                .args(["new", "feat/div-shared"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(wt_div_shared.join("shared.txt"), "base line\nbranch edit\n").unwrap();
    git_ok(&wt_div_shared, &["add", "shared.txt"]);
    git_ok(&wt_div_shared, &["commit", "-m", "div shared"]);
    let wt_div_shared_gd = find_worktree_gitdir(&git, &clone_common, &wt_div_shared);
    backdate_worktree_secs_ago(&wt_div_shared, &wt_div_shared_gd, 60 * 60);

    // 3. Branch adding `local_only.txt` whose blob IS locally present and matches the squash on main.
    let wt_local_squash = canonical(Path::new(
        String::from_utf8_lossy(
            &grove_cmd(&home_dir, &grove_home, &clone)
                .args(["new", "feat/local-squash"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim(),
    ));
    fs::write(
        wt_local_squash.join("local_only.txt"),
        "local squash payload\n",
    )
    .unwrap();
    git_ok(&wt_local_squash, &["add", "local_only.txt"]);
    git_ok(&wt_local_squash, &["commit", "-m", "local squash"]);
    let wt_local_squash_gd = find_worktree_gitdir(&git, &clone_common, &wt_local_squash);
    backdate_worktree_secs_ago(&wt_local_squash, &wt_local_squash_gd, 60 * 60);

    // Case 1: Push a baseline-only `.gitattributes` to origin/main and fetch into the partial clone.
    // Because `--filter=blob:none`, the `.gitattributes` blob is NOT downloaded locally.
    fs::write(seed.join(".gitattributes"), "*.drv merge=custom\n").unwrap();
    git_ok(&seed, &["add", ".gitattributes"]);
    git_ok(&seed, &["commit", "-m", "add baseline .gitattributes"]);
    git_ok(
        &seed,
        &["push", origin.to_str().unwrap(), "HEAD:refs/heads/main"],
    );
    git_ok(&clone, &["fetch", "origin"]);

    let attr_ls_tree = git_ok(
        &clone,
        &[
            "ls-tree",
            "refs/remotes/origin/main",
            "--",
            ".gitattributes",
        ],
    );
    let attr_blob_oid = attr_ls_tree
        .split_whitespace()
        .nth(2)
        .expect(".gitattributes blob oid")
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
            .any(|l| l.trim() == format!("?{attr_blob_oid}")),
        "expected .gitattributes blob {attr_blob_oid} missing locally before dry-run:\n{missing_before}"
    );

    // Install upload-pack trap recording any promisor fetch attempt.
    let upload_pack_sentinel = root.join("upload-pack-invoked");
    let upload_pack_wrapper = root.join("trap-upload-pack.sh");
    fs::write(
        &upload_pack_wrapper,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec git-upload-pack \"$@\"\n",
            upload_pack_sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&upload_pack_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    git_ok(
        &clone,
        &[
            "config",
            "remote.origin.uploadpack",
            upload_pack_wrapper.to_str().unwrap(),
        ],
    );

    let objects_dir = clone_common.join("objects");
    let locks_dir = grove_home.join("locks");
    let objects_before = collect_relative_files(&objects_dir);
    let locks_before = collect_relative_files(&locks_dir);

    let dry1 = grove_cmd(&home_dir, &grove_home, &clone)
        .args(["sync", "--dry-run"])
        .output()
        .expect("grove sync --dry-run case 1");
    assert!(
        dry1.status.success(),
        "grove sync --dry-run must succeed on partial clone with missing .gitattributes blob;\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry1.stdout),
        String::from_utf8_lossy(&dry1.stderr)
    );
    let dry1_stdout = String::from_utf8_lossy(&dry1.stdout);
    assert!(
        dry1_stdout.contains(&wt_div_attr.display().to_string())
            && dry1_stdout.contains("missing local objects"),
        "expected kept missing-local-objects reason for {}, got:\n{dry1_stdout}",
        wt_div_attr.display()
    );
    assert!(
        !upload_pack_sentinel.exists(),
        "sync --dry-run MUST NOT trigger any promisor fetch when .gitattributes blob is missing"
    );
    assert_eq!(
        collect_relative_files(&objects_dir),
        objects_before,
        "sync --dry-run MUST NOT write any objects/packs to .git/objects"
    );
    assert_eq!(
        collect_relative_files(&locks_dir),
        locks_before,
        "sync --dry-run MUST NOT create any lockfiles"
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
            .any(|l| l.trim() == format!("?{attr_blob_oid}")),
        ".gitattributes blob {attr_blob_oid} must remain missing locally after dry-run"
    );

    // Case 2: Remove `.gitattributes` on seed, push a baseline commit modifying `shared.txt`
    // (missing blob in clone) AND squash-merging `local_only.txt` (locally present blob in clone).
    git_ok(&seed, &["rm", ".gitattributes"]);
    fs::write(seed.join("shared.txt"), "base line\norigin main edit\n").unwrap();
    fs::write(seed.join("local_only.txt"), "local squash payload\n").unwrap();
    git_ok(&seed, &["add", "shared.txt", "local_only.txt"]);
    git_ok(
        &seed,
        &[
            "commit",
            "-m",
            "modify shared.txt and squash local_only.txt",
        ],
    );
    git_ok(
        &seed,
        &["push", origin.to_str().unwrap(), "HEAD:refs/heads/main"],
    );

    // Temporarily bypass trap only for explicit `git fetch origin`, then re-arm trap.
    git_ok(&clone, &["config", "--unset", "remote.origin.uploadpack"]);
    git_ok(&clone, &["fetch", "origin"]);
    assert!(
        !upload_pack_sentinel.exists(),
        "sanity check: sentinel starts clean before Case 2"
    );
    git_ok(
        &clone,
        &[
            "config",
            "remote.origin.uploadpack",
            upload_pack_wrapper.to_str().unwrap(),
        ],
    );

    let shared_ls_tree = git_ok(
        &clone,
        &["ls-tree", "refs/remotes/origin/main", "--", "shared.txt"],
    );
    let shared_blob_oid = shared_ls_tree
        .split_whitespace()
        .nth(2)
        .expect("shared.txt blob oid")
        .to_string();
    let missing_case2_before = git_ok(
        &clone,
        &[
            "rev-list",
            "--objects",
            "--missing=print",
            "refs/remotes/origin/main",
        ],
    );
    assert!(
        missing_case2_before
            .lines()
            .any(|l| l.trim() == format!("?{shared_blob_oid}")),
        "expected shared.txt blob {shared_blob_oid} missing locally before Case 2"
    );

    let objects_case2_before = collect_relative_files(&objects_dir);
    let dry2 = grove_cmd(&home_dir, &grove_home, &clone)
        .args(["sync", "--dry-run"])
        .output()
        .expect("grove sync --dry-run case 2");
    assert!(
        dry2.status.success(),
        "grove sync --dry-run Case 2 failed;\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&dry2.stdout),
        String::from_utf8_lossy(&dry2.stderr)
    );
    let dry2_stdout = String::from_utf8_lossy(&dry2.stdout);
    assert!(
        dry2_stdout.contains(&format!("would remove: {}", wt_local_squash.display())),
        "locally-present squash candidate must still be detected by dry-run; got:\n{dry2_stdout}"
    );
    assert!(
        dry2_stdout.contains(&wt_div_shared.display().to_string())
            && dry2_stdout.contains("missing local objects"),
        "candidate requiring missing merge-tree blob must report missing local objects; got:\n{dry2_stdout}"
    );
    assert!(
        !upload_pack_sentinel.exists(),
        "sync --dry-run Case 2 MUST NOT trigger any promisor fetch"
    );
    assert_eq!(
        collect_relative_files(&objects_dir),
        objects_case2_before,
        "sync --dry-run Case 2 MUST NOT write any objects/packs to .git/objects"
    );
    assert_eq!(
        collect_relative_files(&locks_dir),
        locks_before,
        "sync --dry-run Case 2 MUST NOT create any lockfiles"
    );
}

#[test]
fn sync_tier4_honors_quoted_patterns_in_baseline_gitattributes() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_with_origin("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Branch off BEFORE baseline introduces `.gitattributes`.
    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/quoted-attr"])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt_path = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    fs::create_dir_all(wt_path.join("docs")).unwrap();
    fs::write(wt_path.join("docs/release notes.txt"), "release notes\n").unwrap();
    git_ok(&wt_path, &["add", "docs/release notes.txt"]);
    git_ok(&wt_path, &["commit", "-m", "add release notes"]);
    let wt_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_path);
    backdate_worktree_secs_ago(&wt_path, &wt_gd, 60 * 60);

    // On baseline ONLY (not on candidate!), add a C-style quoted pattern in `.gitattributes`
    // AND squash-merge the branch so `merge-tree` WOULD equal baseline if not skipped!
    repo.commit_file(
        ".gitattributes",
        "\"docs/release notes.txt\" merge=custom\n",
        "add quoted merge driver rule on baseline",
    );
    repo.git(&["merge", "--squash", "feat/quoted-attr"]);
    repo.git(&["commit", "-m", "squash feat/quoted-attr"]);
    let main_oid = repo.head_oid();
    repo.git(&["update-ref", "refs/remotes/origin/main", &main_oid]);

    assert!(
        !wt_path.join(".gitattributes").exists(),
        "candidate worktree must not have .gitattributes"
    );

    let dry_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            dry_run: true,
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("dry-run sync");
    assert!(dry_outcome.removed.is_empty());
    assert!(
        dry_outcome.kept.iter().any(|(p, r)| {
            p == &wt_path && r.contains("custom merge= driver in .gitattributes")
        }),
        "Tier 4 must skip squash probe for quoted baseline .gitattributes pattern; kept={:?}",
        dry_outcome.kept
    );

    let real_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("real sync");
    assert!(
        wt_path.is_dir(),
        "worktree must be kept when baseline .gitattributes uses quoted merge=custom pattern"
    );
    assert!(
        real_outcome.kept.iter().any(|(p, r)| {
            p == &wt_path && r.contains("custom merge= driver in .gitattributes")
        }),
        "expected custom merge= driver keep reason, got {:?}",
        real_outcome.kept
    );
}

#[test]
fn sync_post_quarantine_guard5_keeps_detached_when_sole_ref_deleted() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    // Create a detached checkout on a commit NOT reachable from `main`, kept reachable ONLY
    // by a tag `keep-detached`.
    let wt_detached = repo.add_worktree_detached("wt-detached-race", "main");
    fs::write(wt_detached.join("detached_only.txt"), "important\n").unwrap();
    git_ok(&wt_detached, &["add", "detached_only.txt"]);
    git_ok(&wt_detached, &["commit", "-m", "detached work"]);
    let detached_oid = git_ok(&wt_detached, &["rev-parse", "HEAD"]);
    repo.git(&["tag", "keep-detached", &detached_oid]);

    let wt_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt_detached);
    fs::write(wt_gd.join("grove-origin"), "grove\n").unwrap();
    backdate_worktree_secs_ago(&wt_detached, &wt_gd, 30 * 3600);

    // Pre-loop `surviving_refs` sees `refs/tags/keep-detached`, so the detached checkout passes
    // pre-quarantine Guard 5 and enters quarantine. Inside the hook (AFTER quarantine and BEFORE
    // post-quarantine re-verification), delete the sole tag!
    let mut deleted_tag_in_hook = false;
    let outcome = run_sync_with_hook(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
        |quarantine_dir| {
            if quarantine_dir.join("detached_only.txt").is_file() && !deleted_tag_in_hook {
                deleted_tag_in_hook = true;
                repo.git(&["tag", "-d", "keep-detached"]);
            }
        },
    )
    .expect("run_sync_with_hook");

    assert!(deleted_tag_in_hook, "hook must fire for wt_detached");
    assert!(
        outcome.removed.is_empty(),
        "detached worktree whose sole ref disappeared before post-quarantine reverify must NOT be removed; removed={:?}",
        outcome.removed
    );
    assert!(
        wt_detached.is_dir(),
        "quarantine rollback must restore wt_detached to its original path"
    );
    assert_eq!(
        fs::read_to_string(wt_detached.join("detached_only.txt")).unwrap(),
        "important\n"
    );
    assert!(
        !wt_gd.join("locked").exists(),
        "rolled-back worktree must be unlocked"
    );
    assert!(
        grove::quarantine::list_quarantine_records(&home, Some(&repo_id))
            .unwrap()
            .is_empty(),
        "quarantine record must be cleaned up on rollback"
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt_detached && r.contains("kept: modified concurrently")),
        "expected kept rollback notice for wt_detached, got {:?}",
        outcome.kept
    );
}

#[test]
fn background_sync_failed_spawn_does_not_throttle_next_attempt() {
    let (tmp, home_dir, grove_home, home, _locks) = init_env();
    let repo = TestRepo::new_local("main");

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();
    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let throttle_path = home.sync_throttle_path(&repo_id).unwrap();
    let launcher_path = home.bin_dir().join("grove");

    // 1. Replace `$GROVE_HOME/bin/grove` with an executable referencing a nonexistent interpreter
    //    so `Command::spawn()` fails with ENOENT.
    fs::write(&launcher_path, "#!/nonexistent/grove-missing-interpreter\n").unwrap();
    fs::set_permissions(&launcher_path, fs::Permissions::from_mode(0o700)).unwrap();

    // No throttle file exists initially -> failed spawn must NOT write a throttle entry!
    spawn_background_sync_if_due(&home, &repo_id, &repo.common_dir(), 15);
    assert!(
        !throttle_path.exists(),
        "failed background sync spawn must NOT create throttle state"
    );

    // 2. With an already-expired throttle state (`last_run_epoch_secs = 1`), failed spawn must NOT
    //    bump `last_run_epoch_secs`.
    let expired = SyncThrottleState {
        version: STATE_SCHEMA_VERSION,
        last_run_epoch_secs: 1,
    };
    write_json_atomic(&throttle_path, &expired, 0o600).unwrap();
    spawn_background_sync_if_due(&home, &repo_id, &repo.common_dir(), 15);
    let after_fail: SyncThrottleState = read_json(&throttle_path).unwrap();
    assert_eq!(
        after_fail.last_run_epoch_secs, 1,
        "failed background sync spawn must NOT advance throttle timestamp"
    );

    // 3. Fix `$GROVE_HOME/bin/grove` -> next call immediately spawns (not suppressed!) and updates throttle.
    let spawned_marker = tmp.path().join("bg-spawn-ran");
    fs::write(
        &launcher_path,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", spawned_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&launcher_path, fs::Permissions::from_mode(0o700)).unwrap();

    spawn_background_sync_if_due(&home, &repo_id, &repo.common_dir(), 15);
    let after_ok: SyncThrottleState = read_json(&throttle_path).unwrap();
    assert!(
        after_ok.last_run_epoch_secs > 1,
        "successful spawn must update throttle timestamp"
    );

    for _ in 0..40 {
        if spawned_marker.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        spawned_marker.exists(),
        "subsequent background sync attempt after failed spawn must execute without throttling"
    );
}

#[test]
fn sync_dry_run_probes_stable_worktree_lock_without_creating_lockfile() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/lock-probe"])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let wt = canonical(Path::new(String::from_utf8_lossy(&wt_out.stdout).trim()));
    let wt_gd = find_worktree_gitdir(&git, &repo.common_dir(), &wt);
    fs::write(wt.join("done.txt"), "done\n").unwrap();
    git_ok(&wt, &["add", "done.txt"]);
    git_ok(&wt, &["commit", "-m", "done"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge lock-probe",
        "feat/lock-probe",
    ]);

    // Acquire the stable `worktree-id-<32hex>.lock` on a peer LockManager while running `--dry-run`.
    let peer_locks = LockManager::from_home(&home);
    let held_wt_lock = peer_locks.acquire_worktree_path(&wt_gd, None).unwrap();

    let dry_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            dry_run: true,
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("dry-run under contended stable worktree lock");

    assert!(
        dry_outcome
            .kept
            .iter()
            .any(|(p, r)| p == &wt && r == "kept: worktree lock busy"),
        "dry-run must detect contention on stable worktree-id lock; kept={:?}",
        dry_outcome.kept
    );
    drop(held_wt_lock);

    // Once released, real sync removes the worktree and frees its slot cleanly.
    let real_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("real sync after lock released");
    assert!(real_outcome.removed.contains(&wt));
    let slots_after: SlotsState = read_json(&grove_home.join("slots.json")).unwrap_or_default();
    assert!(!slots_after
        .entries
        .contains_key(&wt_gd.to_string_lossy().into_owned()));
}

#[test]
fn sync_dry_run_matches_real_run_guard4_with_repo_relative_and_side_effect_filter() {
    let (_tmp, home_dir, grove_home, home, locks) = init_env();
    let repo = TestRepo::new_local("main");
    let git = GitRunner::new();

    fs::create_dir_all(repo.path.join("scripts")).unwrap();
    fs::write(
        repo.path.join("scripts/normalize"),
        "#!/bin/sh\ntouch ./filter-side-effect.txt\ngrep -v '^LOCAL:' | tr 'a-z' 'A-Z'\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.path.join("scripts/normalize"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        repo.path.join("scripts/normalize-disposable-log"),
        "#!/bin/sh\nmkdir -p ./log\ntouch ./log/filter-side-effect.log\ngrep -v '^LOCAL:' | tr 'a-z' 'A-Z'\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.path.join("scripts/normalize-disposable-log"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    fs::write(repo.path.join(".gitignore"), "log/\n").unwrap();
    fs::write(
        repo.path.join(".gitattributes"),
        "*.flt filter=norm\n*.cleanflt filter=normlog\n*.absflt filter=abswrite\n",
    )
    .unwrap();
    repo.git(&[
        "add",
        ".gitignore",
        "scripts/normalize",
        "scripts/normalize-disposable-log",
        ".gitattributes",
    ]);
    repo.git(&["commit", "-m", "add repo-relative filter scripts"]);

    grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    // Create all 4 worktrees from `main` BEFORE merging branch-specific fixtures so each
    // worktree contains only its own test file.
    let wt_keep_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/guard4-keep"])
        .output()
        .unwrap();
    assert!(wt_keep_out.status.success());
    let wt_keep = canonical(Path::new(
        String::from_utf8_lossy(&wt_keep_out.stdout).trim(),
    ));

    let wt_remove_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/guard4-remove"])
        .output()
        .unwrap();
    assert!(wt_remove_out.status.success());
    let wt_remove = canonical(Path::new(
        String::from_utf8_lossy(&wt_remove_out.stdout).trim(),
    ));

    let wt_abs_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/guard4-abswrite"])
        .output()
        .unwrap();
    assert!(wt_abs_out.status.success());
    let wt_abs = canonical(Path::new(
        String::from_utf8_lossy(&wt_abs_out.stdout).trim(),
    ));

    let wt_unfiltered_out = grove_cmd(&home_dir, &grove_home, &repo.path)
        .args(["new", "feat/guard4-unfiltered"])
        .output()
        .unwrap();
    assert!(wt_unfiltered_out.status.success());
    let wt_unfiltered = canonical(Path::new(
        String::from_utf8_lossy(&wt_unfiltered_out.stdout).trim(),
    ));

    // Worktree 1: MUST BE KEPT by Guard 4 (`assume-unchanged` modified + lossy clean filter + cwd write).
    fs::write(wt_keep.join("flagged.flt"), "WORLD\n").unwrap();
    git_ok(&wt_keep, &["add", "flagged.flt"]);
    git_ok(&wt_keep, &["commit", "-m", "add flagged.flt"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/guard4-keep",
        "feat/guard4-keep",
    ]);

    git_ok(
        &wt_keep,
        &["update-index", "--assume-unchanged", "flagged.flt"],
    );
    // Writing `world\nLOCAL:secret=1\n` keeps cleaned OID identical to HEAD (`WORLD\n`)
    // while disk content differs from smudged output (`world\n`), exercising lossy clean + smudge.
    fs::write(wt_keep.join("flagged.flt"), "world\nLOCAL:secret=1\n").unwrap();

    // Worktree 2: MUST BE KEPT in dry-run (active clean filter cannot run without write boundary)
    // and REMOVED in real run (clean `assume-unchanged` file under repo-relative filter + cwd log write).
    fs::write(wt_remove.join("clean.cleanflt"), "HELLO\n").unwrap();
    git_ok(&wt_remove, &["add", "clean.cleanflt"]);
    git_ok(&wt_remove, &["commit", "-m", "add clean.cleanflt"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/guard4-remove",
        "feat/guard4-remove",
    ]);

    git_ok(
        &wt_remove,
        &["update-index", "--assume-unchanged", "clean.cleanflt"],
    );
    // Ensure smudged content (`hello\n`) matches what clean->smudge produces cleanly.
    fs::write(wt_remove.join("clean.cleanflt"), "hello\n").unwrap();

    // Worktree 3: Clean filter with an ABSOLUTE-PATH write into `wt_abs`.
    // Dry-run MUST keep with indeterminate notice and write ZERO files (neither relative nor absolute!).
    fs::write(wt_abs.join("abs.absflt"), "ABS\n").unwrap();
    git_ok(&wt_abs, &["add", "abs.absflt"]);
    git_ok(&wt_abs, &["commit", "-m", "add abs.absflt"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/guard4-abswrite",
        "feat/guard4-abswrite",
    ]);
    git_ok(
        &wt_abs,
        &["update-index", "--assume-unchanged", "abs.absflt"],
    );
    fs::write(wt_abs.join("abs.absflt"), "abs\nLOCAL:secret=9\n").unwrap();

    // Worktree 4: Unfiltered clean `assume-unchanged` worktree -> removed in BOTH dry-run and real run!
    fs::write(wt_unfiltered.join("plain.txt"), "plain\n").unwrap();
    git_ok(&wt_unfiltered, &["add", "plain.txt"]);
    git_ok(&wt_unfiltered, &["commit", "-m", "add plain.txt"]);
    repo.git(&[
        "merge",
        "--no-ff",
        "-m",
        "merge feat/guard4-unfiltered",
        "feat/guard4-unfiltered",
    ]);
    git_ok(
        &wt_unfiltered,
        &["update-index", "--assume-unchanged", "plain.txt"],
    );

    // Configure repo-relative and absolute-write clean/smudge filters AFTER setup so `add`/`worktree add` do not run them prematurely.
    repo.git(&["config", "filter.norm.clean", "./scripts/normalize"]);
    repo.git(&["config", "filter.norm.smudge", "tr 'A-Z' 'a-z'"]);
    repo.git(&["config", "filter.norm.required", "true"]);
    repo.git(&[
        "config",
        "filter.normlog.clean",
        "./scripts/normalize-disposable-log",
    ]);
    repo.git(&["config", "filter.normlog.smudge", "tr 'A-Z' 'a-z'"]);
    repo.git(&["config", "filter.normlog.required", "true"]);
    let abs_side_effect = wt_abs.join("abs-side-effect.txt");
    repo.git(&[
        "config",
        "filter.abswrite.clean",
        &format!(
            "sh -c 'touch \"{}\" && grep -v \"^LOCAL:\" | tr \"a-z\" \"A-Z\"'",
            abs_side_effect.display()
        ),
    ]);
    repo.git(&["config", "filter.abswrite.smudge", "tr 'A-Z' 'a-z'"]);
    repo.git(&["config", "filter.abswrite.required", "true"]);

    let wt_keep_files_before = collect_relative_files(&wt_keep);
    let wt_remove_files_before = collect_relative_files(&wt_remove);
    let wt_abs_files_before = collect_relative_files(&wt_abs);
    let objects_before = collect_relative_files(&repo.common_dir().join("objects"));

    let dry_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            dry_run: true,
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("dry-run sync with repo-relative and absolute-write clean filters");

    assert_eq!(
        dry_outcome.removed,
        vec![wt_unfiltered.clone()],
        "dry-run must predict removal for clean unfiltered assume-unchanged worktree only; outcome={dry_outcome:?}"
    );
    for (wt, expected_file) in [
        (&wt_keep, "flagged.flt"),
        (&wt_remove, "clean.cleanflt"),
        (&wt_abs, "abs.absflt"),
    ] {
        let dry_reason = dry_outcome
            .kept
            .iter()
            .find(|(p, _)| p == wt)
            .map(|(_, r)| r.clone())
            .unwrap_or_else(|| panic!("{} must be kept in dry-run", wt.display()));
        assert!(
            dry_reason.contains("cannot evaluate configured clean filter")
                && dry_reason.contains(expected_file),
            "expected Guard 4 indeterminate filter notice for {} in dry-run, got: {dry_reason}",
            wt.display()
        );
    }

    // Zero writes to ANY real worktree (neither relative nor absolute!) or `.git/objects` during `--dry-run`.
    assert!(wt_keep.is_dir() && wt_remove.is_dir() && wt_abs.is_dir() && wt_unfiltered.is_dir());
    assert!(
        !wt_keep.join("filter-side-effect.txt").exists(),
        "dry-run MUST NOT write side-effect file into kept real worktree"
    );
    assert!(
        !wt_remove.join("log/filter-side-effect.log").exists(),
        "dry-run MUST NOT write side-effect file into removable real worktree"
    );
    assert!(
        !abs_side_effect.exists(),
        "dry-run MUST NOT execute absolute-path writes into real worktree"
    );
    assert_eq!(collect_relative_files(&wt_keep), wt_keep_files_before);
    assert_eq!(collect_relative_files(&wt_remove), wt_remove_files_before);
    assert_eq!(collect_relative_files(&wt_abs), wt_abs_files_before);
    assert_eq!(
        collect_relative_files(&repo.common_dir().join("objects")),
        objects_before
    );

    // Real run evaluates filters in real worktrees: `wt_remove` & `wt_unfiltered` removed;
    // `wt_keep` & `wt_abs` kept with flagged working-tree edits.
    let real_outcome = run_sync(
        &home,
        &locks,
        &git,
        &repo.path,
        &SyncOptions {
            fetch: Some(false),
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("real sync with repo-relative side-effect clean filter");

    assert_eq!(
        real_outcome.removed,
        vec![wt_remove.clone(), wt_unfiltered.clone()]
    );
    assert!(!wt_remove.exists() && !wt_unfiltered.exists());
    let real_keep_reason = real_outcome
        .kept
        .iter()
        .find(|(p, _)| p == &wt_keep)
        .map(|(_, r)| r.clone())
        .expect("wt_keep must be kept in real run");
    assert!(
        real_keep_reason.contains("flagged working-tree edits")
            && real_keep_reason.contains("flagged.flt"),
        "expected Guard 4 flagged edit keep reason in real run, got: {real_keep_reason}"
    );
    let real_abs_reason = real_outcome
        .kept
        .iter()
        .find(|(p, _)| p == &wt_abs)
        .map(|(_, r)| r.clone())
        .expect("wt_abs must be kept in real run");
    assert!(
        real_abs_reason.contains("flagged working-tree edits")
            && real_abs_reason.contains("abs.absflt"),
        "expected Guard 4 flagged edit keep reason for wt_abs in real run, got: {real_abs_reason}"
    );
    assert!(
        wt_keep.join("filter-side-effect.txt").exists(),
        "sanity check: real run ran clean filter in wt_keep cwd"
    );
    assert!(
        abs_side_effect.exists(),
        "sanity check: real run ran absolute-write clean filter in wt_abs"
    );
}

#[test]
fn sync_dry_run_partial_clone_with_clean_filter_keeps_candidate_without_promisor_fetch() {
    let tmp = TempDir::new().expect("tempdir");
    let root = canonical(tmp.path());
    let home_dir = root.join("home");
    let grove_home = home_dir.join(".grove");
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).expect("init GroveHome");
    let locks = LockManager::from_home(&home);

    let origin = root.join("origin.git");
    let seed = root.join("seed");
    let clone = root.join("partial-clone");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&seed).unwrap();

    git_ok(&origin, &["init", "--bare", "-b", "main"]);
    git_ok(&origin, &["config", "uploadpack.allowFilter", "true"]);
    git_ok(
        &origin,
        &["config", "uploadpack.allowanysha1inwant", "true"],
    );

    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "Grove Test"]);
    git_ok(&seed, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&seed, &["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(seed.join("dir1")).unwrap();
    fs::create_dir_all(seed.join("dir2")).unwrap();
    fs::write(seed.join(".gitattributes"), "*.flt filter=norm\n").unwrap();
    fs::write(seed.join("dir1/app.flt"), "HELLO\n").unwrap();
    fs::write(seed.join("dir2/unfetched.txt"), "promisor payload\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init"]);
    let missing_oid = git_ok(&seed, &["rev-parse", "HEAD:dir2/unfetched.txt"]);
    git_ok(
        &seed,
        &["push", origin.to_str().unwrap(), "HEAD:refs/heads/main"],
    );

    let origin_url = format!("file://{}", origin.display());
    git_ok(
        &root,
        &[
            "clone",
            "--filter=blob:none",
            "--sparse",
            &origin_url,
            clone.to_str().unwrap(),
        ],
    );
    git_ok(&clone, &["config", "user.name", "Grove Test"]);
    git_ok(&clone, &["config", "user.email", "grove-test@example.com"]);
    git_ok(&clone, &["config", "commit.gpgsign", "false"]);
    git_ok(&clone, &["sparse-checkout", "set", "dir1"]);

    grove_cmd(&home_dir, &grove_home, &clone)
        .args(["init", "--yes"])
        .assert()
        .success();

    let wt_pc = root.join("wt-partial-flt");
    git_ok(
        &clone,
        &[
            "worktree",
            "add",
            "--no-checkout",
            "-b",
            "feat/pc-flt",
            wt_pc.to_str().unwrap(),
        ],
    );
    git_ok(&wt_pc, &["config", "extensions.worktreeConfig", "true"]);
    git_ok(&wt_pc, &["sparse-checkout", "set", "dir1"]);
    git_ok(&wt_pc, &["checkout"]);

    let git = GitRunner::new();
    let clone_common = canonical(&clone.join(".git"));
    let wt_pc_gd = find_worktree_gitdir(&git, &clone_common, &wt_pc);
    fs::write(wt_pc_gd.join("grove-origin"), "grove\n").unwrap();

    // Commit in `dir1/` and merge `--no-ff` into `main` so `wt_pc` is merged & FullTrust.
    fs::write(wt_pc.join("dir1/work.txt"), "done\n").unwrap();
    git_ok(&wt_pc, &["add", "dir1/work.txt"]);
    git_ok(&wt_pc, &["commit", "-m", "work in dir1"]);
    git_ok(
        &clone,
        &["merge", "--no-ff", "-m", "merge pc-flt", "feat/pc-flt"],
    );
    let main_oid = git_ok(&clone, &["rev-parse", "HEAD"]);
    git_ok(
        &clone,
        &["update-ref", "refs/remotes/origin/main", &main_oid],
    );

    git_ok(
        &wt_pc,
        &["update-index", "--assume-unchanged", "dir1/app.flt"],
    );
    fs::write(wt_pc.join("dir1/app.flt"), "hello\n").unwrap();
    git_ok(&clone, &["config", "filter.norm.clean", "tr 'a-z' 'A-Z'"]);
    git_ok(&clone, &["config", "filter.norm.smudge", "tr 'A-Z' 'a-z'"]);

    let missing_out = git_ok(
        &wt_pc,
        &["rev-list", "--objects", "--missing=print", "HEAD"],
    );
    assert!(
        missing_out
            .lines()
            .any(|l| l.trim() == format!("?{missing_oid}")),
        "dir2/unfetched.txt blob {missing_oid} must remain unfetched locally:\n{missing_out}"
    );

    // Arm upload-pack trap so any implicit promisor fetch fails the test immediately.
    let upload_pack_sentinel = root.join("pc-flt-upload-pack-ran");
    let upload_pack_wrapper = root.join("trap-upload-pack-flt.sh");
    fs::write(
        &upload_pack_wrapper,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec git-upload-pack \"$@\"\n",
            upload_pack_sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&upload_pack_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    git_ok(
        &clone,
        &[
            "config",
            "remote.origin.uploadpack",
            upload_pack_wrapper.to_str().unwrap(),
        ],
    );

    // Direct dry-run classifier call marks `dir1/app.flt` indeterminate without executing filters or fetching.
    let dry_rep = detect_flagged_edits_with_trust_for_dry_run(&git, &wt_pc_gd, &wt_pc, true)
        .expect("dry-run on partial clone must return indeterminate_filtered without fetching");
    assert!(!dry_rep.is_empty());
    assert_eq!(
        dry_rep.indeterminate_filtered,
        vec![PathBuf::from("dir1/app.flt")]
    );
    assert!(!upload_pack_sentinel.exists());

    // `sync --dry-run` keeps the candidate cleanly without fetching or writing objects.
    let objects_before = collect_relative_files(&clone_common.join("objects"));
    let dry_outcome = run_sync(
        &home,
        &locks,
        &git,
        &clone,
        &SyncOptions {
            dry_run: true,
            now: true,
            ..SyncOptions::default()
        },
    )
    .expect("dry-run sync on partial clone with clean filter");
    assert!(dry_outcome.removed.is_empty());
    assert!(
        dry_outcome.kept.iter().any(|(p, r)| {
            p == &wt_pc
                && r.contains("cannot evaluate configured clean filter")
                && r.contains("dir1/app.flt")
        }),
        "expected kept reason for partial clone dry-run indeterminate filter, got: {:?}",
        dry_outcome.kept
    );
    assert!(!upload_pack_sentinel.exists());
    assert_eq!(
        collect_relative_files(&clone_common.join("objects")),
        objects_before
    );
}
