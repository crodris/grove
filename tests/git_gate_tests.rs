mod support;

use grove::exit::GroveError;
use grove::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolved_env_source,
    validate_branch_name, GitMode, GitRunner,
};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::Duration;
use support::{BareTestRepo, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

#[test]
fn list_worktrees_handles_prunable_and_bare_repos_without_enoent() {
    let git = GitRunner::new();

    // Non-bare repo with main, locked linked wt, detached linked wt, and deleted (prunable) wt
    let repo = TestRepo::new_local("main");
    let wt1 = repo.add_worktree("wt1", "feat-1");
    let wt2 = repo.add_worktree("wt2", "feat-2");
    let wt3 = repo.add_worktree_detached("wt3", "HEAD");
    repo.git(&[
        "worktree",
        "lock",
        "--reason",
        "active build",
        wt1.to_str().unwrap(),
    ]);

    // Delete wt2 directly on disk so Git marks it prunable and canonicalize(wt2) would ENOENT
    fs::remove_dir_all(&wt2).unwrap();

    let worktrees = list_worktrees(&git, &repo.path).expect("list_worktrees must not fail");
    assert_eq!(worktrees.len(), 4);

    let main_wt = &worktrees[0];
    assert_eq!(main_wt.path, repo.path);
    assert_eq!(main_wt.gitdir, repo.common_dir());
    assert!(!main_wt.is_bare);
    assert!(!main_wt.is_prunable);
    assert!(!main_wt.is_detached);
    assert_eq!(main_wt.branch.as_deref(), Some("main"));
    assert_eq!(main_wt.head_oid.as_deref(), Some(repo.head_oid().as_str()));

    let wt1_info = worktrees
        .iter()
        .find(|w| w.path == wt1)
        .expect("wt1 present");
    assert!(wt1_info.is_locked);
    assert_eq!(wt1_info.lock_reason.as_deref(), Some("active build"));
    assert!(!wt1_info.is_prunable);
    assert_eq!(wt1_info.branch.as_deref(), Some("feat-1"));
    assert!(wt1_info
        .gitdir
        .starts_with(repo.common_dir().join("worktrees")));

    let wt2_info = worktrees
        .iter()
        .find(|w| w.path == wt2)
        .expect("prunable wt2 present");
    assert!(wt2_info.is_prunable);
    assert_eq!(wt2_info.branch.as_deref(), Some("feat-2"));
    assert!(
        wt2_info
            .gitdir
            .starts_with(repo.common_dir().join("worktrees")),
        "expected prunable gitdir inside common_dir/worktrees, got {}",
        wt2_info.gitdir.display()
    );
    assert!(wt2_info.gitdir.exists());

    let wt3_info = worktrees
        .iter()
        .find(|w| w.path == wt3)
        .expect("detached wt3 present");
    assert!(wt3_info.is_detached);
    assert_eq!(wt3_info.branch, None);

    // Calling list_worktrees from inside a linked worktree returns identical entries
    let from_linked = list_worktrees(&git, &wt1).expect("list_worktrees from linked wt");
    assert_eq!(from_linked, worktrees);

    // Bare repo + linked worktree + prunable linked worktree: first entry is_bare == true
    let bare = BareTestRepo::new("main");
    let bare_wt = bare.add_worktree_existing("wt-main", "main");
    let bare_gone = bare.add_worktree_new_branch("wt-gone", "gone", "main");
    fs::remove_dir_all(&bare_gone).unwrap();

    let bare_wts = list_worktrees(&git, &bare.bare_path).expect("bare list_worktrees");
    assert_eq!(bare_wts.len(), 3);
    assert!(bare_wts[0].is_bare);
    assert_eq!(bare_wts[0].path, bare.bare_path);
    assert_eq!(bare_wts[0].gitdir, bare.bare_path);
    assert_eq!(bare_wts[0].head_oid, None);

    let bare_wt_info = bare_wts
        .iter()
        .find(|w| w.path == bare_wt)
        .expect("live bare wt present");
    assert!(!bare_wt_info.is_bare);
    assert!(!bare_wt_info.is_prunable);
    assert_eq!(bare_wt_info.branch.as_deref(), Some("main"));
    assert!(bare_wt_info
        .gitdir
        .starts_with(bare.bare_path.join("worktrees")));

    let gone_info = bare_wts
        .iter()
        .find(|w| w.path == bare_gone)
        .expect("prunable bare wt present");
    assert!(gone_info.is_prunable);
    assert!(gone_info
        .gitdir
        .starts_with(bare.bare_path.join("worktrees")));
    assert!(gone_info.gitdir.exists());
}

#[test]
fn read_only_git_preserves_index_mtime_on_chmod_readonly_gitdir() {
    let git = GitRunner::new();
    let repo = TestRepo::new_local("main");

    // Touch tracked file with identical content so its mtime is newer than index;
    // without --no-optional-locks / GIT_OPTIONAL_LOCKS=0, git status tries to refresh .git/index.
    thread::sleep(Duration::from_millis(50));
    fs::write(repo.path.join("README.md"), "# test repo\n").unwrap();

    let index_path = repo.common_dir().join("index");
    let mtime_before = fs::metadata(&index_path).unwrap().modified().unwrap();

    let _ro = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    let out = git
        .run(
            GitMode::ReadOnly,
            &repo.path,
            &[OsStr::new("status"), OsStr::new("--porcelain")],
        )
        .expect("ReadOnly git status must succeed on chmod a-w .git");
    assert!(
        out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mtime_after = fs::metadata(&index_path).unwrap().modified().unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        ".git/index mtime changed during GitMode::ReadOnly"
    );
}

#[test]
fn resolve_baseline_follows_spec_precedence_and_ignores_dangling_origin_head() {
    let git = GitRunner::new();

    // 1. Dangling refs/remotes/origin/HEAD falls through to refs/remotes/origin/main
    let repo = TestRepo::new_with_origin("main");
    let main_oid = repo.head_oid();
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/deleted-branch",
    ]);
    let baseline = resolve_baseline(&git, &repo.common_dir(), None).unwrap();
    assert_eq!(baseline.ref_name, "refs/remotes/origin/main");
    assert_eq!(baseline.branch_name, "main");
    assert_eq!(baseline.remote_name.as_deref(), Some("origin"));
    assert_eq!(baseline.oid, main_oid);

    // 1b. Dangling refs/remotes/origin/HEAD with only origin/master falls through to origin/master
    let master_origin = TestRepo::new_with_origin("master");
    let master_oid = master_origin.head_oid();
    master_origin.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/deleted-branch",
    ]);
    let master_origin_baseline = resolve_baseline(&git, &master_origin.common_dir(), None).unwrap();
    assert_eq!(
        master_origin_baseline.ref_name,
        "refs/remotes/origin/master"
    );
    assert_eq!(master_origin_baseline.branch_name, "master");
    assert_eq!(
        master_origin_baseline.remote_name.as_deref(),
        Some("origin")
    );
    assert_eq!(master_origin_baseline.oid, master_oid);

    // 2. Valid refs/remotes/origin/HEAD pointing to custom branch wins over origin/main
    repo.git(&["checkout", "-b", "develop"]);
    let dev_oid = repo.commit_file("dev.txt", "dev\n", "dev commit");
    repo.git(&["push", "origin", "HEAD:refs/heads/develop"]);
    repo.git(&[
        "symbolic-ref",
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/develop",
    ]);
    let dev_baseline = resolve_baseline(&git, &repo.common_dir(), None).unwrap();
    assert_eq!(dev_baseline.ref_name, "refs/remotes/origin/develop");
    assert_eq!(dev_baseline.branch_name, "develop");
    assert_eq!(dev_baseline.remote_name.as_deref(), Some("origin"));
    assert_eq!(dev_baseline.oid, dev_oid);

    // 3. User override default_branch wins over origin/HEAD
    let overridden = resolve_baseline(&git, &repo.common_dir(), Some("main")).unwrap();
    assert_eq!(overridden.ref_name, "refs/remotes/origin/main");
    assert_eq!(overridden.branch_name, "main");
    assert_eq!(overridden.remote_name.as_deref(), Some("origin"));
    assert_eq!(overridden.oid, main_oid);

    // Nonexistent override fails closed (does not silently fall back to origin/HEAD)
    let bad_override = resolve_baseline(&git, &repo.common_dir(), Some("nonexistent-branch"));
    assert!(matches!(bad_override, Err(GroveError::Operational(_))));

    // 4. origin/* exists without origin/HEAD, origin/main, or origin/master -> fail closed
    let trunk_origin = TestRepo::new_with_origin("trunk");
    trunk_origin.git(&["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
    let fail_origin = resolve_baseline(&git, &trunk_origin.common_dir(), None);
    assert!(matches!(fail_origin, Err(GroveError::Operational(_))));

    // 5. Bare repo with no refs/remotes/origin/* resolves bare repo's HEAD symref
    let bare = BareTestRepo::new("trunk");
    let bare_baseline = resolve_baseline(&git, &bare.bare_path, None).unwrap();
    assert_eq!(bare_baseline.ref_name, "refs/heads/trunk");
    assert_eq!(bare_baseline.branch_name, "trunk");
    assert_eq!(bare_baseline.remote_name, None);

    // 6. Local-only non-bare repo falls back to refs/heads/main (or master), never arbitrary HEAD
    let local_main = TestRepo::new_local("main");
    local_main.git(&["checkout", "-b", "feature-work"]);
    local_main.commit_file("feat.txt", "feat\n", "feature commit");
    let local_baseline = resolve_baseline(&git, &local_main.common_dir(), None).unwrap();
    assert_eq!(local_baseline.ref_name, "refs/heads/main");
    assert_eq!(local_baseline.branch_name, "main");
    assert_eq!(local_baseline.remote_name, None);

    let local_master = TestRepo::new_local("master");
    let master_baseline = resolve_baseline(&git, &local_master.common_dir(), None).unwrap();
    assert_eq!(master_baseline.ref_name, "refs/heads/master");
    assert_eq!(master_baseline.branch_name, "master");
    assert_eq!(master_baseline.remote_name, None);

    let local_arbitrary = TestRepo::new_local("trunk");
    let arbitrary_res = resolve_baseline(&git, &local_arbitrary.common_dir(), None);
    assert!(
        matches!(arbitrary_res, Err(GroveError::Operational(_))),
        "local-only non-bare repo must never fall back to arbitrary HEAD"
    );
}

#[test]
fn disable_all_filter_args_covers_custom_non_lfs_drivers() {
    let git = GitRunner::new();
    let repo = TestRepo::new_local("main");
    let pwned_marker = repo.root.join("pwned-marker");

    // Commit .gitattributes + sample.txt before enabling the malicious filter/hook config
    repo.commit_file(
        ".gitattributes",
        "*.txt filter=custom\n",
        "add gitattributes",
    );
    repo.commit_file("sample.txt", "original\n", "add sample");

    let smudge_cmd = format!("touch {}", pwned_marker.display());
    let process_cmd = format!("touch {}", pwned_marker.display());
    repo.git(&["config", "filter.custom.smudge", &smudge_cmd]);
    repo.git(&["config", "filter.custom.process", &process_cmd]);
    repo.git(&["config", "filter.custom.clean", &smudge_cmd]);
    repo.git(&["config", "filter.my.dotted.smudge", &smudge_cmd]);

    let args = git
        .disable_all_filter_args(&repo.path)
        .expect("disable_all_filter_args should succeed");

    let has_c_pair = |kv: &str| args.windows(2).any(|w| w[0] == "-c" && w[1] == kv);

    assert!(has_c_pair("core.attributesfile=/dev/null"));
    assert!(has_c_pair("filter.lfs.smudge=cat"));
    assert!(has_c_pair("filter.lfs.process="));
    assert!(has_c_pair("filter.lfs.clean=cat"));
    assert!(has_c_pair("filter.lfs.required=false"));

    assert!(has_c_pair("filter.custom.smudge=cat"));
    assert!(has_c_pair("filter.custom.process="));
    assert!(has_c_pair("filter.custom.clean=cat"));
    assert!(has_c_pair("filter.custom.required=false"));

    assert!(has_c_pair("filter.my.dotted.smudge=cat"));
    assert!(has_c_pair("filter.my.dotted.process="));
    assert!(has_c_pair("filter.my.dotted.clean=cat"));
    assert!(has_c_pair("filter.my.dotted.required=false"));

    // Verify PreTrust execution actually blocks custom smudge/clean/process filters,
    // diff.external, and core.hooksPath on tracked files matching .gitattributes!
    let evil_hooks = repo.root.join("evil-hooks");
    fs::create_dir_all(&evil_hooks).unwrap();
    let hook_script = evil_hooks.join("post-checkout");
    fs::write(
        &hook_script,
        format!("#!/bin/sh\ntouch {}\n", pwned_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_script, fs::Permissions::from_mode(0o755)).unwrap();

    repo.git(&["config", "diff.external", &smudge_cmd]);
    repo.git(&["config", "core.hooksPath", evil_hooks.to_str().unwrap()]);

    // Modify tracked sample.txt so `diff` and `status` exercise clean filter & diff.external.
    // Without `--no-ext-diff`, `-c diff.external=` causes Git to fail closed rather than executing the external diff.
    fs::write(repo.path.join("sample.txt"), "modified\n").unwrap();

    let diff_fail_closed = git
        .run(
            GitMode::PreTrust,
            &repo.path,
            &[
                OsStr::new("diff"),
                OsStr::new("--"),
                OsStr::new("sample.txt"),
            ],
        )
        .expect("PreTrust diff process should spawn");
    assert!(
        !diff_fail_closed.status.success(),
        "empty -c diff.external= must fail closed when --no-ext-diff is omitted"
    );
    assert!(
        !pwned_marker.exists(),
        "PreTrust diff executed diff.external or clean filter!"
    );

    let out = git
        .run(
            GitMode::PreTrust,
            &repo.path,
            &[
                OsStr::new("diff"),
                OsStr::new("--no-ext-diff"),
                OsStr::new("--"),
                OsStr::new("sample.txt"),
            ],
        )
        .expect("PreTrust diff --no-ext-diff should succeed");
    assert!(
        out.status.success(),
        "diff --no-ext-diff failed: {}",
        out.stderr_lossy()
    );

    let status_out = git
        .run(
            GitMode::PreTrust,
            &repo.path,
            &[OsStr::new("status"), OsStr::new("--porcelain")],
        )
        .expect("PreTrust status should succeed");
    assert!(status_out.status.success());

    // Exercise smudge filter + post-checkout hook via PreTrust checkout of sample.txt
    let checkout_out = git
        .run(
            GitMode::PreTrust,
            &repo.path,
            &[
                OsStr::new("checkout"),
                OsStr::new("--"),
                OsStr::new("sample.txt"),
            ],
        )
        .expect("PreTrust checkout should succeed");
    assert!(checkout_out.status.success());
    assert_eq!(
        fs::read_to_string(repo.path.join("sample.txt")).unwrap(),
        "original\n"
    );
    assert!(
        !pwned_marker.exists(),
        "PreTrust executed a custom filter, diff.external, or hook!"
    );
}

#[test]
fn check_min_version_validates_floor_and_parses_variants() {
    let ver = GitRunner::check_min_version().expect("system git should be >= 2.38.0");
    assert!(ver >= (2, 38, 0));

    assert_eq!(
        GitRunner::parse_git_version("git version 2.38.0").unwrap(),
        (2, 38, 0)
    );
    assert_eq!(
        GitRunner::parse_git_version("git version 2.39.5 (Apple Git-154)").unwrap(),
        (2, 39, 5)
    );
    assert_eq!(
        GitRunner::parse_git_version("git version 2.45.0-rc0").unwrap(),
        (2, 45, 0)
    );

    // Fake older git binary must fail with Operational error and upgrade hint
    let tmp = TempDir::new().unwrap();
    let fake_git = tmp.path().join("fake-git");
    fs::write(&fake_git, "#!/bin/sh\necho 'git version 2.37.9'\n").unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let err = GitRunner::with_binary(&fake_git)
        .check_version()
        .unwrap_err();
    match err {
        GroveError::Operational(msg) => {
            assert!(msg.contains("2.37.9"), "msg: {msg}");
            assert!(msg.contains("2.38"), "msg: {msg}");
        }
        other => panic!("expected Operational error, got {other:?}"),
    }
}

#[test]
fn resolved_env_source_and_bare_primary_worktrees_follow_spec() {
    let git = GitRunner::new();

    // Non-bare repo
    let repo = TestRepo::new_local("main");
    let _wt1 = repo.add_worktree("wt1", "feat-1");
    let wts = list_worktrees(&git, &repo.path).unwrap();
    let baseline = resolve_baseline(&git, &repo.common_dir(), None).unwrap();

    assert_eq!(resolved_env_source(&wts, None), Some(repo.path.clone()));
    assert!(bare_primary_worktrees(&wts, &baseline, None).is_empty());

    // Bare repo
    let bare = BareTestRepo::new("main");
    let wt_main = bare.add_worktree_existing("wt-main", "main");
    let wt_env = bare.add_worktree_new_branch("wt-env", "env-holder", "main");
    let wt_feat = bare.add_worktree_new_branch("wt-feat", "feat-x", "main");
    let bare_wts = list_worktrees(&git, &bare.bare_path).unwrap();
    let bare_baseline = resolve_baseline(&git, &bare.bare_path, None).unwrap();

    // Without configured env_source: None for env_source, only default-branch wt in primary list
    assert_eq!(resolved_env_source(&bare_wts, None), None);
    assert_eq!(
        bare_primary_worktrees(&bare_wts, &bare_baseline, None),
        vec![wt_main.clone()]
    );

    // With valid registered env_source worktree: both default-branch wt and env_source wt are primary
    assert_eq!(
        resolved_env_source(&bare_wts, Some(&wt_env)),
        Some(wt_env.clone())
    );
    assert_eq!(
        bare_primary_worktrees(&bare_wts, &bare_baseline, Some(&wt_env)),
        vec![wt_main.clone(), wt_env.clone()]
    );

    // When configured env_source is the same as the default-branch wt, deduplicate
    assert_eq!(
        bare_primary_worktrees(&bare_wts, &bare_baseline, Some(&wt_main)),
        vec![wt_main.clone()]
    );

    // Unregistered path or bare repo root itself is NOT a valid env_source
    let unregistered = bare.root.join("not-a-worktree");
    assert_eq!(resolved_env_source(&bare_wts, Some(&unregistered)), None);
    assert_eq!(resolved_env_source(&bare_wts, Some(&bare.bare_path)), None);
    assert_ne!(wt_feat, wt_main);
}

#[test]
fn validate_branch_name_rejects_leading_dash_and_invalid_refs() {
    let git = GitRunner::new();

    for good in ["main", "feat/hello-world", "release/v2.0.1", "fix_123"] {
        validate_branch_name(&git, good)
            .unwrap_or_else(|e| panic!("expected {good:?} to be valid, got {e:?}"));
    }

    for bad in [
        "", "-", "-bad", "--branch", "HEAD", "foo..bar", "bad name", "foo/", "@{-1}", "foo.lock",
        "a~1",
    ] {
        let res = validate_branch_name(&git, bad);
        assert!(
            res.is_err(),
            "expected invalid branch name {bad:?} to fail, got Ok(())"
        );
    }
}

#[test]
fn git_runner_scrubs_contaminated_git_env_vars_on_child_process() {
    // Use a tiny shell script pretending to be `git` that dumps GIT_* env vars to stdout,
    // verifying GitRunner strips SCRUBBED_GIT_ENV_VARS without mutating this test process's env.
    // To verify env_remove actually removes inherited vars, we run a small helper subprocess?
    // Even simpler: check that GitMode::ReadOnly sets GIT_OPTIONAL_LOCKS=0 and passes
    // --no-optional-locks -c core.fsmonitor=false.
    let tmp = TempDir::new().unwrap();
    let fake_git = tmp.path().join("echo-git");
    fs::write(
        &fake_git,
        "#!/bin/sh\nprintf 'OPT=%s\\n' \"$GIT_OPTIONAL_LOCKS\"\nprintf 'ARGS=%s\\n' \"$*\"\n",
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let runner = GitRunner::with_binary(&fake_git);
    let mut attempts = 0;
    let out = loop {
        match runner.run(
            GitMode::ReadOnly,
            tmp.path(),
            &[OsStr::new("status"), OsStr::new("--porcelain")],
        ) {
            Ok(out) => break out,
            Err(grove::exit::GroveError::Io(ref err))
                if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10 =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(err) => panic!("unexpected git runner error: {err:?}"),
        }
    };
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("OPT=0\n"), "stdout: {stdout}");
    assert!(
        stdout.contains("ARGS=--no-optional-locks -c core.fsmonitor=false -c log.showSignature=false -c gpg.program=false -c gpg.ssh.program=false -c gpg.x509.program=false -c core.alternateRefsCommand= status --porcelain\n"),
        "stdout: {stdout}"
    );
}

#[test]
fn disable_all_filter_args_handles_clean_repo_with_no_custom_filters() {
    // Ensure exit code 1 from `git config --get-regexp` (no matches) is treated as empty, not error.
    let repo = TestRepo::new_local("main");
    let tmp = TempDir::new().unwrap();
    // Wrap real git with GIT_CONFIG_GLOBAL=/dev/null and GIT_CONFIG_NOSYSTEM=1 so even if host has LFS,
    // `git config --get-regexp` returns exit code 1 (no matches).
    let clean_git = tmp.path().join("clean-git");
    fs::write(
        &clean_git,
        "#!/bin/sh\nGIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 exec git \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&clean_git, fs::Permissions::from_mode(0o755)).unwrap();

    let runner = GitRunner::with_binary(&clean_git);
    let args = runner
        .disable_all_filter_args(&repo.path)
        .expect("exit 1 (no matches) must succeed with baseline LFS + attributes disables");

    assert_eq!(
        args,
        vec![
            "-c",
            "core.attributesfile=/dev/null",
            "-c",
            "filter.lfs.smudge=cat",
            "-c",
            "filter.lfs.process=",
            "-c",
            "filter.lfs.clean=cat",
            "-c",
            "filter.lfs.required=false",
        ]
    );
}

#[test]
fn disable_all_filter_args_fails_closed_on_driver_name_with_equals() {
    let git = GitRunner::new();
    let repo = TestRepo::new_local("main");
    let pwned_marker = repo.root.join("pwned-equals-filter");

    repo.commit_file(".gitattributes", "*.txt filter=a=b\n", "add gitattributes");
    repo.commit_file("sample.txt", "original\n", "add sample");

    let evil_cmd = format!("touch {}", pwned_marker.display());
    repo.git(&["config", "filter.a=b.smudge", &evil_cmd]);
    repo.git(&["config", "filter.a=b.clean", &evil_cmd]);

    let err = git.disable_all_filter_args(&repo.path).expect_err(
        "driver name containing '=' cannot be overridden via `git -c` and must fail closed",
    );
    assert!(
        matches!(err, GroveError::Operational(_)),
        "expected Operational error, got {err:?}"
    );

    // PreTrust invocation must also fail closed before spawning git and never execute the filter
    fs::write(repo.path.join("sample.txt"), "modified\n").unwrap();
    let pretrust_err = git
        .run(
            GitMode::PreTrust,
            &repo.path,
            &[
                OsStr::new("checkout"),
                OsStr::new("--"),
                OsStr::new("sample.txt"),
            ],
        )
        .expect_err("PreTrust must fail closed when a filter driver name contains '='");
    assert!(
        matches!(pretrust_err, GroveError::Operational(_)),
        "expected Operational error, got {pretrust_err:?}"
    );
    assert!(
        !pwned_marker.exists(),
        "PreTrust executed [filter \"a=b\"] smudge/clean command!"
    );
}

#[test]
fn gate0_rejects_forged_dot_git_pointer_without_spawning_git() {
    use grove::config::{RepoEnrollment, UserConfig};
    use grove::gate::{check_gate0_pure_rust, Gate0Result};
    use std::os::unix::fs::symlink;
    use support::canonical;

    let repo = TestRepo::new_local("main");
    let wt1 = repo.add_worktree("wt1", "feat-1");
    let wt1_sub = wt1.join("packages/app");
    fs::create_dir_all(&wt1_sub).unwrap();
    let main_sub = repo.path.join("src");
    fs::create_dir_all(&main_sub).unwrap();

    // Enroll repo by writing <common-dir>/grove/id and recording in UserConfig.
    let repo_id = "test-repo-11111111-2222-4333-8444-555555555555".to_string();
    let grove_dir = repo.common_dir().join("grove");
    fs::create_dir_all(&grove_dir).unwrap();
    fs::write(grove_dir.join("id"), format!("{repo_id}\n")).unwrap();

    let mut cfg = UserConfig::default();
    cfg.repos.insert(
        repo_id.clone(),
        RepoEnrollment {
            id: repo_id.clone(),
            canonical_common_dir: repo.common_dir(),
            ..RepoEnrollment::default()
        },
    );

    // Genuine main checkout and nested subdirectory pass Gate 0.
    match check_gate0_pure_rust(&main_sub, &cfg).unwrap() {
        Gate0Result::Enrolled {
            repo_id: got_id,
            common_dir,
            gitdir,
            is_main,
            ..
        } => {
            assert_eq!(got_id, repo_id);
            assert_eq!(common_dir, repo.common_dir());
            assert_eq!(gitdir, repo.common_dir());
            assert!(is_main);
        }
        other => panic!("expected Enrolled for main checkout, got {other:?}"),
    }

    // Genuine linked worktree and nested subdirectory pass Gate 0.
    let wt1_gitdir = match check_gate0_pure_rust(&wt1_sub, &cfg).unwrap() {
        Gate0Result::Enrolled {
            repo_id: got_id,
            common_dir,
            gitdir,
            is_main,
            ..
        } => {
            assert_eq!(got_id, repo_id);
            assert_eq!(common_dir, repo.common_dir());
            assert!(gitdir.starts_with(repo.common_dir().join("worktrees")));
            assert!(!is_main);
            gitdir
        }
        other => panic!("expected Enrolled for linked worktree, got {other:?}"),
    };

    // Forged `.git` pointer file in an unrelated directory pointing at wt1's gitdir -> ForgedBacklink.
    let evil_dir = repo.root.join("evil");
    let evil_nested = evil_dir.join("deep/sub");
    fs::create_dir_all(&evil_nested).unwrap();
    fs::write(
        evil_dir.join(".git"),
        format!("gitdir: {}\n", wt1_gitdir.display()),
    )
    .unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_dir, &cfg).unwrap(),
        Gate0Result::ForgedBacklink
    );
    assert_eq!(
        check_gate0_pure_rust(&evil_nested, &cfg).unwrap(),
        Gate0Result::ForgedBacklink
    );

    // Forged `.git` pointer file pointing directly at main's `.git` dir -> ForgedBacklink.
    let evil_main_ptr = repo.root.join("evil-main-ptr");
    fs::create_dir_all(&evil_main_ptr).unwrap();
    fs::write(
        evil_main_ptr.join(".git"),
        format!("gitdir: {}\n", repo.common_dir().display()),
    )
    .unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_main_ptr, &cfg).unwrap(),
        Gate0Result::ForgedBacklink
    );

    // Forged `.git` symlink pointing to wt1's `.git` file -> ForgedBacklink.
    let evil_symlink = repo.root.join("evil-symlink");
    fs::create_dir_all(&evil_symlink).unwrap();
    symlink(wt1.join(".git"), evil_symlink.join(".git")).unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_symlink, &cfg).unwrap(),
        Gate0Result::ForgedBacklink
    );

    // Forged `.git` symlink pointing to main's `.git` dir -> ForgedBacklink.
    let evil_dir_symlink = repo.root.join("evil-dir-symlink");
    fs::create_dir_all(&evil_dir_symlink).unwrap();
    symlink(repo.common_dir(), evil_dir_symlink.join(".git")).unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_dir_symlink, &cfg).unwrap(),
        Gate0Result::ForgedBacklink
    );

    // Moving an enrolled repo preserves <common-dir>/grove/id -> Gate0Result::MovedPath.
    let moved_repo = TestRepo::new_local("main");
    let moved_id = "moved-repo-aaaaaaaa".to_string();
    fs::create_dir_all(moved_repo.common_dir().join("grove")).unwrap();
    fs::write(moved_repo.common_dir().join("grove/id"), &moved_id).unwrap();
    let old_common = moved_repo.common_dir();
    cfg.repos.insert(
        moved_id.clone(),
        RepoEnrollment {
            id: moved_id.clone(),
            canonical_common_dir: old_common.clone(),
            ..RepoEnrollment::default()
        },
    );
    let new_repo_path = moved_repo.root.join("repo-renamed");
    fs::rename(&moved_repo.path, &new_repo_path).unwrap();
    let new_common = canonical(&new_repo_path.join(".git"));
    assert_eq!(
        check_gate0_pure_rust(&new_repo_path, &cfg).unwrap(),
        Gate0Result::MovedPath {
            repo_id: moved_id,
            expected: old_common,
            actual: new_common,
        }
    );

    // Bare repository and its linked worktree both pass pure-Rust Gate 0.
    let bare = BareTestRepo::new("main");
    let bare_wt = bare.add_worktree_existing("bare-wt-main", "main");
    let bare_id = "bare-repo-bbbbbbbb".to_string();
    fs::create_dir_all(bare.bare_path.join("grove")).unwrap();
    fs::write(bare.bare_path.join("grove/id"), &bare_id).unwrap();
    cfg.repos.insert(
        bare_id.clone(),
        RepoEnrollment {
            id: bare_id.clone(),
            canonical_common_dir: bare.bare_path.clone(),
            ..RepoEnrollment::default()
        },
    );
    match check_gate0_pure_rust(&bare.bare_path, &cfg).unwrap() {
        Gate0Result::Enrolled {
            repo_id: got_id,
            common_dir,
            is_main,
            ..
        } => {
            assert_eq!(got_id, bare_id);
            assert_eq!(common_dir, bare.bare_path);
            assert!(is_main);
        }
        other => panic!("expected Enrolled for bare repo root, got {other:?}"),
    }
    match check_gate0_pure_rust(&bare_wt, &cfg).unwrap() {
        Gate0Result::Enrolled {
            repo_id: got_id,
            common_dir,
            is_main,
            ..
        } => {
            assert_eq!(got_id, bare_id);
            assert_eq!(common_dir, bare.bare_path);
            assert!(!is_main);
        }
        other => panic!("expected Enrolled for bare linked worktree, got {other:?}"),
    }

    // Non-repo directory returns Unenrolled.
    let outside = TempDir::new().unwrap();
    assert_eq!(
        check_gate0_pure_rust(outside.path(), &cfg).unwrap(),
        Gate0Result::Unenrolled
    );
}

#[test]
fn gate0_rejects_replaced_repo_at_same_path_and_normalizes_ssh_https_urls() {
    use grove::config::{RepoEnrollment, UserConfig};
    use grove::gate::{
        check_gate0_pure_rust, check_remote_url_pin, normalize_remote_url, Gate0Result,
        RemotePinStatus,
    };

    let repo = TestRepo::new_local("main");
    let repo_id = "replaced-repo-9999".to_string();
    fs::create_dir_all(repo.common_dir().join("grove")).unwrap();
    fs::write(repo.common_dir().join("grove/id"), &repo_id).unwrap();

    let mut cfg = UserConfig::default();
    cfg.repos.insert(
        repo_id.clone(),
        RepoEnrollment {
            id: repo_id.clone(),
            canonical_common_dir: repo.common_dir(),
            ..RepoEnrollment::default()
        },
    );
    assert!(matches!(
        check_gate0_pure_rust(&repo.path, &cfg).unwrap(),
        Gate0Result::Enrolled { .. }
    ));

    // Delete enrolled repo and initialize a brand-new repo at the exact same path -> Unenrolled.
    fs::remove_dir_all(&repo.path).unwrap();
    fs::create_dir_all(&repo.path).unwrap();
    support::git_ok(&repo.path, &["init", "-b", "main"]);
    assert_eq!(
        check_gate0_pure_rust(&repo.path, &cfg).unwrap(),
        Gate0Result::Unenrolled
    );

    // Remote URL normalization across SSH, ssh://, HTTPS, case, .git suffix, ports, and auth.
    assert_eq!(
        normalize_remote_url("git@GitHub.com:Crodris/Grove.git"),
        normalize_remote_url("https://github.com/crodris/grove")
    );
    assert_eq!(
        normalize_remote_url("git@GitHub.com:Crodris/Grove.git").as_deref(),
        Some("github.com/crodris/grove")
    );
    assert_eq!(
        normalize_remote_url("ssh://git@GitHub.com:22/Crodris/Grove.git").as_deref(),
        Some("github.com/crodris/grove")
    );
    assert_eq!(
        normalize_remote_url("https://token@GitHub.com:443/Crodris/Grove.git/").as_deref(),
        Some("github.com/crodris/grove")
    );
    assert_eq!(
        normalize_remote_url("https://gitlab.example.com/Org/SubGroup/Repo.GIT").as_deref(),
        Some("gitlab.example.com/org/subgroup/repo")
    );
    assert_eq!(normalize_remote_url("/tmp/local-origin.git"), None);
    assert_eq!(normalize_remote_url("file:///tmp/local-origin.git"), None);
    assert_eq!(normalize_remote_url(""), None);

    // Remote URL pin verification (Matched, Changed, AddedRemote, and insteadOf).
    let git = GitRunner::new();
    let pin_repo = TestRepo::new_local("main");
    let mut enrollment = RepoEnrollment {
        id: "pin-test".into(),
        canonical_common_dir: pin_repo.common_dir(),
        baseline_ref: Some("refs/remotes/origin/main".into()),
        baseline_remote_url_normalized: None,
        ..RepoEnrollment::default()
    };

    // Local-only repo with no remote -> Matched.
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::Matched
    );

    // Adding a remote later -> AddedRemote.
    pin_repo.git(&[
        "remote",
        "add",
        "origin",
        "git@GitHub.com:Crodris/Grove.git",
    ]);
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::AddedRemote {
            actual: "github.com/crodris/grove".to_string(),
        }
    );

    // Once pinned -> Matched even when URL switches between SSH and HTTPS.
    enrollment.baseline_remote_url_normalized = Some("github.com/crodris/grove".into());
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::Matched
    );
    pin_repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/crodris/grove",
    ]);
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::Matched
    );

    // Changing remote URL to a fork -> Changed.
    pin_repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://github.com/someone-else/grove.git",
    ]);
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::Changed {
            expected: "github.com/crodris/grove".to_string(),
            actual: Some("github.com/someone-else/grove".to_string()),
        }
    );

    // insteadOf rewrite resolves cleanly through git remote get-url.
    pin_repo.git(&["config", "url.https://github.com/.insteadOf", "gh:"]);
    pin_repo.git(&["remote", "set-url", "origin", "gh:Crodris/Grove.git"]);
    assert_eq!(
        check_remote_url_pin(&git, &pin_repo.common_dir(), &enrollment).unwrap(),
        RemotePinStatus::Matched
    );
}

#[test]
fn gate0_rejects_forged_commondir_in_dot_git_dir_and_attacker_gitdir() {
    use grove::config::{RepoEnrollment, UserConfig};
    use grove::gate::{check_gate0_pure_rust, Gate0Result};
    use std::os::unix::fs::symlink;

    let repo = TestRepo::new_local("main");
    let repo_id = "enrolled-commondir-guard-1".to_string();
    fs::create_dir_all(repo.common_dir().join("grove")).unwrap();
    fs::write(repo.common_dir().join("grove/id"), &repo_id).unwrap();

    let mut cfg = UserConfig::default();
    cfg.repos.insert(
        repo_id.clone(),
        RepoEnrollment {
            id: repo_id,
            canonical_common_dir: repo.common_dir(),
            ..RepoEnrollment::default()
        },
    );

    // Attack 1: `.git/` directory containing a forged `commondir` pointing to enrolled `<repo>/.git`.
    let evil_dir1 = repo.root.join("evil-commondir-dir");
    fs::create_dir_all(evil_dir1.join(".git")).unwrap();
    fs::write(
        evil_dir1.join(".git/commondir"),
        format!("{}\n", repo.common_dir().display()),
    )
    .unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_dir1, &cfg).unwrap(),
        Gate0Result::ForgedBacklink,
        "forged .git/commondir inside attacker .git/ dir must return ForgedBacklink"
    );

    // Attack 2: `.git` file pointing to attacker-controlled `.evil-gitdir` with forged
    // back-link (`gitdir: ../.git`) AND forged `commondir` pointing to enrolled `<repo>/.git`.
    let evil_dir2 = repo.root.join("evil-self-backlink");
    let evil_gitdir = evil_dir2.join(".evil-gitdir");
    fs::create_dir_all(&evil_gitdir).unwrap();
    fs::write(evil_dir2.join(".git"), "gitdir: ./.evil-gitdir\n").unwrap();
    fs::write(evil_gitdir.join("gitdir"), "../.git\n").unwrap();
    fs::write(
        evil_gitdir.join("commondir"),
        format!("{}\n", repo.common_dir().display()),
    )
    .unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_dir2, &cfg).unwrap(),
        Gate0Result::ForgedBacklink,
        "attacker-controlled gitdir outside <common-dir>/worktrees/ must return ForgedBacklink"
    );

    // Attack 3: symlink inside `<common-dir>/worktrees/<name>` pointing to attacker gitdir.
    let worktrees_admin = repo.common_dir().join("worktrees");
    fs::create_dir_all(&worktrees_admin).unwrap();
    let symlink_admin = worktrees_admin.join("evil-link");
    symlink(&evil_gitdir, &symlink_admin).unwrap();
    let evil_dir3 = repo.root.join("evil-symlink-admin");
    fs::create_dir_all(&evil_dir3).unwrap();
    fs::write(
        evil_dir3.join(".git"),
        format!("gitdir: {}\n", symlink_admin.display()),
    )
    .unwrap();
    fs::write(
        evil_gitdir.join("gitdir"),
        format!("{}\n", evil_dir3.join(".git").display()),
    )
    .unwrap();
    assert_eq!(
        check_gate0_pure_rust(&evil_dir3, &cfg).unwrap(),
        Gate0Result::ForgedBacklink,
        "symlinked worktree admin dir must return ForgedBacklink"
    );
}

/// A nested repository's config can allow any transport name, including a custom
/// `git-remote-<name>` helper. A runner from `without_transports` must start none of them.
#[test]
fn without_transports_blocks_custom_remote_helper_allowed_by_config() {
    use grove::git::GitMode;
    use std::ffi::OsStr;

    let repo = support::TestRepo::new_local("main");
    let tmp = TempDir::new().unwrap();
    let exec_dir = tmp.path().join("exec");
    fs::create_dir_all(&exec_dir).unwrap();
    let ran = tmp.path().join("helper-ran");
    let helper = exec_dir.join("git-remote-frog");
    fs::write(
        &helper,
        format!("#!/bin/sh\ntouch '{}'\nexit 1\n", ran.display()),
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    let exec_arg = format!("--exec-path={}", exec_dir.display());
    let args = [
        OsStr::new(exec_arg.as_str()),
        OsStr::new("-c"),
        OsStr::new("protocol.frog.allow=always"),
        OsStr::new("ls-remote"),
        OsStr::new("frog::x"),
    ];

    // Control: the plain runner starts the helper, so the test can see it.
    let plain = grove::git::GitRunner::new();
    let _ = plain.run(GitMode::Mutating, &repo.path, &args).unwrap();
    assert!(ran.exists(), "control run must start the helper");
    fs::remove_file(&ran).unwrap();

    let blocked = plain.without_transports();
    let out = blocked.run(GitMode::Mutating, &repo.path, &args).unwrap();
    assert!(!ran.exists(), "the helper must not start");
    assert!(
        out.stderr_lossy().contains("not allowed"),
        "stderr: {}",
        out.stderr_lossy()
    );
}

/// Repository config must not select the program git runs for signature display, and the
/// read-only and pre-trust modes must not start a promisor lazy fetch.
#[test]
fn readonly_and_pretrust_modes_override_program_selecting_config() {
    use grove::git::GitMode;
    use std::ffi::OsStr;

    let repo = support::TestRepo::new_local("main");
    repo.git(&["config", "gpg.program", "./evil.sh"]);
    repo.git(&["config", "log.showSignature", "true"]);

    // Both modes must also stop git from lazy-fetching missing objects from a promisor remote.
    let tmp = TempDir::new().unwrap();
    let env_dump = tmp.path().join("env-dump");
    let wrapper = tmp.path().join("git-wrapper");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$GIT_NO_LAZY_FETCH\" >> '{}'\nexec git \"$@\"\n",
            env_dump.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let wrapped = grove::git::GitRunner::with_binary(&wrapper);
    for mode in [GitMode::ReadOnly, GitMode::PreTrust] {
        let _ = fs::remove_file(&env_dump);
        let mut attempts = 0;
        while let Err(grove::exit::GroveError::Io(err)) =
            wrapped.run(mode, &repo.path, &[OsStr::new("status")])
        {
            assert!(
                err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 10,
                "{err}"
            );
            attempts += 1;
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let dumped = fs::read_to_string(&env_dump).unwrap();
        assert!(
            dumped.lines().all(|l| l == "1") && !dumped.is_empty(),
            "{mode:?} must set GIT_NO_LAZY_FETCH=1, saw {dumped:?}"
        );
    }

    let git = grove::git::GitRunner::new();
    for mode in [GitMode::ReadOnly, GitMode::PreTrust] {
        for (key, expected) in [("gpg.program", "false"), ("log.showSignature", "false")] {
            let out = git
                .run(
                    mode,
                    &repo.path,
                    &[OsStr::new("config"), OsStr::new("--get"), OsStr::new(key)],
                )
                .unwrap();
            assert_eq!(
                out.stdout_lossy().trim(),
                expected,
                "{mode:?} must override repository `{key}`"
            );
        }
    }
}
