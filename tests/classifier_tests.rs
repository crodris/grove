mod support;

use grove::classifier::{
    classify_harness_origin, classify_ignored_files, detect_flagged_edits,
    detect_flagged_edits_with_trust, detect_flagged_edits_with_trust_for_dry_run,
    is_protected_branch, is_protected_worktree, HarnessOrigin, SpecialFileKind,
};
use grove::config::{
    write_json_atomic, CleanupConfig, LocalSumEntry, LocalSums, STATE_SCHEMA_VERSION,
};
use grove::env_sync::normalize_env_bytes;
use grove::exit::GroveError;
use grove::git::{
    bare_primary_worktrees, list_worktrees, resolve_baseline, resolved_env_source, GitRunner,
    WorktreeInfo,
};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, BareTestRepo, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

fn sha256_hex_str(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn make_fifo(path: &Path) {
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("cstr path");
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

fn wt_gitdir(wt: &Path) -> PathBuf {
    let raw = git_ok(wt, &["rev-parse", "--path-format=absolute", "--git-dir"]);
    canonical(Path::new(&raw))
}

#[test]
fn harness_origin_classifies_all_six_origins_and_protected_worktrees() {
    let tmp = TempDir::new().expect("tempdir");
    let root = canonical(tmp.path());
    let home = root.join("home");
    let custom_t3 = root.join("custom-t3-worktrees");
    fs::create_dir_all(home.join(".t3/worktrees/repo-a")).expect("mkdir t3");
    fs::create_dir_all(custom_t3.join("repo-b")).expect("mkdir custom t3");
    fs::create_dir_all(root.join("project/.claude/worktrees/agent-1")).expect("mkdir claude");
    fs::create_dir_all(home.join(".codex/worktrees/session-1")).expect("mkdir codex");
    fs::create_dir_all(root.join("ws/.fathom/task-1")).expect("mkdir fathom");
    fs::create_dir_all(root.join("manual-wt")).expect("mkdir manual");
    fs::create_dir_all(root.join("grove-gitdir")).expect("mkdir grove gitdir");
    fs::write(root.join("grove-gitdir/grove-origin"), "grove\n").expect("write grove-origin");

    let mk_wt = |path: PathBuf, gitdir: PathBuf, branch: Option<&str>| WorktreeInfo {
        path,
        gitdir,
        head_oid: Some("1111111111111111111111111111111111111111".into()),
        branch: branch.map(ToString::to_string),
        is_bare: false,
        is_detached: branch.is_none(),
        is_prunable: false,
        is_locked: false,
        lock_reason: None,
    };

    // 1. grove-origin wins over path heuristics
    let wt_grove = mk_wt(
        root.join("manual-wt"),
        root.join("grove-gitdir"),
        Some("feat/grove"),
    );
    assert_eq!(
        classify_harness_origin(&wt_grove, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Grove
    );

    // 2. ~/.t3/worktrees/ and $T3_WORKTREES_DIR
    let wt_t3_default = mk_wt(
        home.join(".t3/worktrees/repo-a"),
        root.join("no-origin-1"),
        Some("feat/t3a"),
    );
    assert_eq!(
        classify_harness_origin(&wt_t3_default, Some(&home), None),
        HarnessOrigin::T3
    );

    let wt_t3_env = mk_wt(
        custom_t3.join("repo-b"),
        root.join("no-origin-2"),
        Some("feat/t3b"),
    );
    assert_eq!(
        classify_harness_origin(&wt_t3_env, Some(&home), Some(&custom_t3)),
        HarnessOrigin::T3
    );

    // 3. /.claude/worktrees/
    let wt_claude = mk_wt(
        root.join("project/.claude/worktrees/agent-1"),
        root.join("no-origin-3"),
        Some("feat/claude"),
    );
    assert_eq!(
        classify_harness_origin(&wt_claude, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Claude
    );

    // 4. /.cursor/worktrees/ (both nested in-repo and under ~/.cursor/worktrees/)
    let wt_cursor_nested = mk_wt(
        root.join("project/.cursor/worktrees/agent-cursor"),
        root.join("no-origin-3b"),
        Some("feat/cursor-nested"),
    );
    assert_eq!(
        classify_harness_origin(&wt_cursor_nested, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Cursor
    );
    let wt_cursor_home = mk_wt(
        home.join(".cursor/worktrees/project/agent-cursor"),
        root.join("no-origin-3c"),
        Some("feat/cursor-home"),
    );
    assert_eq!(
        classify_harness_origin(&wt_cursor_home, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Cursor
    );

    // 5. ~/.codex/worktrees/
    let wt_codex = mk_wt(
        home.join(".codex/worktrees/session-1"),
        root.join("no-origin-4"),
        Some("feat/codex"),
    );
    assert_eq!(
        classify_harness_origin(&wt_codex, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Codex
    );

    // 5. /.fathom/
    let wt_fathom = mk_wt(
        root.join("ws/.fathom/task-1"),
        root.join("no-origin-5"),
        Some("feat/fathom"),
    );
    assert_eq!(
        classify_harness_origin(&wt_fathom, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Fathom
    );

    // 6. manual fallback (and non-matching subdirs under ~/.t3/other, and empty T3_WORKTREES_DIR="")
    let wt_manual = mk_wt(
        root.join("manual-wt"),
        root.join("no-origin-6"),
        Some("feat/manual"),
    );
    assert_eq!(
        classify_harness_origin(&wt_manual, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Manual
    );
    assert_eq!(
        classify_harness_origin(&wt_manual, Some(&home), Some(Path::new(""))),
        HarnessOrigin::Manual
    );
    assert_eq!(
        classify_harness_origin(&wt_manual, Some(Path::new("")), Some(Path::new(""))),
        HarnessOrigin::Manual
    );

    let wt_t3_other = mk_wt(
        home.join(".t3/other/not-a-worktree"),
        root.join("no-origin-7"),
        Some("feat/other"),
    );
    assert_eq!(
        classify_harness_origin(&wt_t3_other, Some(&home), Some(&custom_t3)),
        HarnessOrigin::Manual
    );

    // Protected branches
    let globs: Vec<String> = vec![
        "main".into(),
        "master".into(),
        "develop".into(),
        "release/*".into(),
    ];
    assert!(is_protected_branch(Some("main"), &globs));
    assert!(is_protected_branch(Some("refs/heads/main"), &globs));
    assert!(is_protected_branch(Some("master"), &globs));
    assert!(is_protected_branch(Some("develop"), &globs));
    assert!(is_protected_branch(Some("release/2.0"), &globs));
    assert!(is_protected_branch(Some("release/2026/q4"), &globs));
    assert!(!is_protected_branch(Some("feat/release-helper"), &globs));
    assert!(!is_protected_branch(None, &globs));

    // Protected worktrees: non-bare main + custom env_source + normal feature worktree
    let git = GitRunner::new();
    let repo = TestRepo::new_local("main");
    let wt_env = repo.add_worktree("wt-env", "env-holder");
    let wt_feat = repo.add_worktree("wt-feat", "feat/work");
    let all_wts = list_worktrees(&git, &repo.path).expect("list worktrees");
    let env_src = resolved_env_source(&all_wts, Some(&wt_env));
    assert_eq!(env_src.as_deref(), Some(wt_env.as_path()));

    let main_info = all_wts.iter().find(|w| w.path == repo.path).expect("main");
    let env_info = all_wts.iter().find(|w| w.path == wt_env).expect("env");
    let feat_info = all_wts.iter().find(|w| w.path == wt_feat).expect("feat");

    assert!(is_protected_worktree(
        main_info,
        &all_wts,
        env_src.as_deref(),
        &[]
    ));
    assert!(is_protected_worktree(
        env_info,
        &all_wts,
        env_src.as_deref(),
        &[]
    ));
    assert!(!is_protected_worktree(
        feat_info,
        &all_wts,
        env_src.as_deref(),
        &[]
    ));

    // Protected worktrees: bare repo primary checkout + bare entry
    let bare = BareTestRepo::new("main");
    let bare_primary = bare.add_worktree_existing("wt-main", "main");
    let bare_feat = bare.add_worktree_new_branch("wt-feat", "feat/bare", "main");
    let bare_wts = list_worktrees(&git, &bare.bare_path).expect("list bare worktrees");
    let baseline = resolve_baseline(&git, &bare.bare_path, None).expect("baseline");
    let primaries = bare_primary_worktrees(&bare_wts, &baseline, None);
    assert_eq!(primaries, vec![bare_primary.clone()]);

    let bare_entry = bare_wts.iter().find(|w| w.is_bare).expect("bare entry");
    let primary_entry = bare_wts
        .iter()
        .find(|w| w.path == bare_primary)
        .expect("primary entry");
    let bare_feat_entry = bare_wts
        .iter()
        .find(|w| w.path == bare_feat)
        .expect("bare feat entry");

    assert!(is_protected_worktree(
        bare_entry, &bare_wts, None, &primaries
    ));
    assert!(is_protected_worktree(
        primary_entry,
        &bare_wts,
        None,
        &primaries
    ));
    assert!(!is_protected_worktree(
        bare_feat_entry,
        &bare_wts,
        None,
        &primaries
    ));
}

#[test]
fn classifier_overrides_show_untracked_files_no_and_enforces_protected_leaves() {
    let repo = TestRepo::new_local("main");
    let gitignore = concat!(
        "node_modules/\n",
        ".next/\n",
        ".husky/_/\n",
        "next-env.d.ts\n",
        "venv/\n",
        "build/\n",
        "dist/\n",
        "log/\n",
        "tmp/\n",
        "prisma/*.db\n",
        ".claude/\n",
        ".env*\n",
        "local-include.txt\n",
        "vendor-nested/\n",
        "special.fifo\n",
        "outside-link\n",
    );
    repo.commit_file(".gitignore", gitignore, "add gitignore");
    repo.commit_file(
        ".worktreeinclude",
        "local-include.txt\n",
        "add worktreeinclude",
    );

    // Force status.showUntrackedFiles=no in repo config to verify classifier overrides it!
    repo.git(&["config", "status.showUntrackedFiles", "no"]);

    // Seed <env_source> (main repo) files
    fs::write(repo.path.join(".env"), "DB_HOST=localhost\nPORT=3000\n").expect("write main .env");
    fs::write(repo.path.join(".env.local"), "BASE_SECRET=orig\n").expect("write main .env.local");
    fs::write(repo.path.join(".env.rotated"), "TOKEN=v2-rotated\n").expect("write main rotated");
    fs::write(repo.path.join("local-include.txt"), "claude-copied\n").expect("write local-include");
    fs::create_dir_all(repo.path.join(".claude")).expect("mkdir main .claude");
    fs::write(
        repo.path.join(".claude/settings.local.json"),
        "{\"permissions\":[\"read\"]}\n",
    )
    .expect("write main claude settings");

    let wt = repo.add_worktree("wt-classify", "feat/classify");
    let gitdir = wt_gitdir(&wt);

    // --- Bucket 1 disposable entries ---
    fs::create_dir_all(wt.join("node_modules/pkg")).expect("mkdir node_modules");
    fs::write(wt.join("node_modules/pkg/index.js"), "module.exports={};\n").expect("write nm js");
    fs::write(wt.join("node_modules/pkg/root.pem"), "CERT").expect("write nm pem");

    fs::create_dir_all(wt.join(".next/cache")).expect("mkdir .next/cache");
    fs::write(wt.join(".next/cache/chunk.js"), "1").expect("write chunk");
    fs::create_dir_all(wt.join(".next/standalone/data")).expect("mkdir .next/standalone/data");
    fs::write(wt.join(".next/standalone/.env.local"), "PORT=3001\n").expect("write standalone env");
    // NOT exempted! `.env`-prefixed database leaves must still promote to Bucket 4:
    fs::write(wt.join(".next/standalone/.env-cache.sqlite"), "env-sqlite")
        .expect("write standalone env-cache sqlite");
    // NOT exempted! Must promote to Bucket 4:
    fs::write(wt.join(".next/standalone/data/dev.sqlite"), "sqlite-bytes")
        .expect("write standalone sqlite");

    fs::create_dir_all(wt.join(".husky/_")).expect("mkdir .husky/_");
    fs::write(wt.join(".husky/_/husky.sh"), "#!/bin/sh\n").expect("write husky");
    fs::write(
        wt.join("next-env.d.ts"),
        "/// <reference types=\"next\" />\n",
    )
    .expect("write next-env");

    // Package store venv: inner .pem MUST NOT promote to Bucket 4
    fs::create_dir_all(wt.join("venv")).expect("mkdir venv");
    fs::write(wt.join("venv/cacert.pem"), "CA CERT").expect("write cacert");

    // build/: XCBuildData/build.db is exempted, build/dev.sqlite MUST promote to Bucket 4
    fs::create_dir_all(wt.join("build/XCBuildData")).expect("mkdir XCBuildData");
    fs::write(wt.join("build/XCBuildData/build.db"), "xcbuild").expect("write xcbuild db");
    fs::write(wt.join("build/dev.sqlite"), "app-db").expect("write build dev.sqlite");

    // dist/: custom cleanup.ignore_protected_leaves exempts dist/exempt.db
    fs::create_dir_all(wt.join("dist")).expect("mkdir dist");
    fs::write(wt.join("dist/exempt.db"), "cache-db").expect("write exempt db");

    // Rails log/*.log + tmp/{cache,local_secret.txt,restart.txt,screenshots,storage}
    fs::create_dir_all(wt.join("log")).expect("mkdir log");
    fs::write(wt.join("log/test.log"), "log line\n").expect("write test.log");
    fs::create_dir_all(wt.join("tmp/cache")).expect("mkdir tmp/cache");
    fs::write(wt.join("tmp/cache/entry"), "c").expect("write tmp cache");
    fs::write(wt.join("tmp/local_secret.txt"), "secret").expect("write local_secret");
    fs::write(wt.join("tmp/restart.txt"), "").expect("write restart");
    fs::create_dir_all(wt.join("tmp/screenshots")).expect("mkdir screenshots");
    fs::write(wt.join("tmp/screenshots/a.png"), "png").expect("write screenshot");
    fs::create_dir_all(wt.join("tmp/storage")).expect("mkdir storage");
    fs::write(wt.join("tmp/storage/blob"), "blob").expect("write storage");

    // --- Bucket 4 unknown / modified ---
    fs::create_dir_all(wt.join("prisma")).expect("mkdir prisma");
    fs::write(wt.join("prisma/dev.db"), "prisma-sqlite").expect("write prisma db");

    fs::create_dir_all(wt.join(".claude/plans")).expect("mkdir .claude/plans");
    fs::write(wt.join(".claude/plans/note.md"), "# Plan\n").expect("write plan note");
    // Bucket 3(a): .claude/settings.local.json differs from <env_source>
    fs::write(
        wt.join(".claude/settings.local.json"),
        "{\"permissions\":[\"read\",\"write\"]}\n",
    )
    .expect("write wt claude settings");

    // User-edited .env.local -> Bucket 4
    fs::write(wt.join(".env.local"), "BASE_SECRET=user-edited\n").expect("write edited .env.local");

    // --- Bucket 2 unedited copies ---
    // .env with Grove managed port block matching <env_source>/.env after normalization
    let wt_env_with_ports = concat!(
        "# >>> grove managed ports >>>\n",
        "PORT=3001\n",
        "# <<< grove managed ports <<<\n\n",
        "DB_HOST=localhost\n",
        "# [grove-shadowed] PORT=3000\n",
    );
    fs::write(wt.join(".env"), wt_env_with_ports).expect("write wt .env");
    // Claude-copied .worktreeinclude file matching <env_source> (no local-sums entry)
    fs::write(wt.join("local-include.txt"), "claude-copied\n").expect("write wt local-include");

    // --- Bucket 3(b) outdated unedited Grove copy still matching grove-local-sums.json ---
    let old_rotated = b"TOKEN=v1-old\n";
    fs::write(wt.join(".env.rotated"), old_rotated).expect("write wt rotated");
    let mut sums = LocalSums {
        version: STATE_SCHEMA_VERSION,
        ..LocalSums::default()
    };
    sums.files.insert(
        ".env.rotated".into(),
        LocalSumEntry {
            normalized_sha256: sha256_hex_str(&normalize_env_bytes(old_rotated)),
            synthesized: false,
        },
    );
    sums.files.insert(
        ".env.local".into(),
        LocalSumEntry {
            normalized_sha256: sha256_hex_str(b"BASE_SECRET=orig\n"),
            synthesized: false,
        },
    );
    write_json_atomic(&gitdir.join("grove-local-sums.json"), &sums, 0o600).expect("write sums");

    // --- Nested gitignored .git repo ---
    let nested = wt.join("vendor-nested/subrepo");
    fs::create_dir_all(&nested).expect("mkdir nested");
    git_ok(&nested, &["init", "-b", "main"]);
    fs::write(nested.join("inside.txt"), "hello\n").expect("write inside");

    // --- Special file (FIFO) ---
    make_fifo(&wt.join("special.fifo"));

    // --- Ignored symlink ---
    symlink("/nonexistent/outside/target", wt.join("outside-link")).expect("create symlink");

    let mut cleanup = CleanupConfig::default();
    cleanup
        .ignore_protected_leaves
        .push("dist/exempt.db".into());

    let git = GitRunner::new();
    let all_wt_paths = vec![repo.path.clone(), wt.clone()];

    // Run under ReadOnlyGuard to prove zero writes to .git or worktree!
    let classified = {
        let _ro_repo = ReadOnlyGuard::make_readonly_recursive(&repo.path);
        let _ro_wt = ReadOnlyGuard::make_readonly_recursive(&wt);
        classify_ignored_files(
            &git,
            &gitdir,
            &wt,
            Some(&repo.path),
            &cleanup,
            &all_wt_paths,
        )
        .expect("classify_ignored_files")
    };

    // Bucket 1 assertions
    assert!(
        classified
            .disposable
            .contains(&PathBuf::from("node_modules")),
        "node_modules disposable: {:?}",
        classified.disposable
    );
    assert!(classified.disposable.contains(&PathBuf::from(".husky/_")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("next-env.d.ts")));
    assert!(classified.disposable.contains(&PathBuf::from("venv")));
    assert!(classified.disposable.contains(&PathBuf::from("dist")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("log/test.log")));
    assert!(classified.disposable.contains(&PathBuf::from("tmp/cache")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("tmp/local_secret.txt")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("tmp/restart.txt")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("tmp/screenshots")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("tmp/storage")));
    // Exempted leaves inside promoted Bucket-1 dirs must stay disposable and NOT be in Bucket 4
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from("build/XCBuildData/build.db")));
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from(".next/standalone/.env.local")));
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from("venv/cacert.pem")));
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from("node_modules/pkg/root.pem")));
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from("dist/exempt.db")));

    // Bucket 2 assertions
    assert!(
        classified.unedited_copies.contains(&PathBuf::from(".env")),
        "unedited_copies: {:?}",
        classified.unedited_copies
    );
    assert!(classified
        .unedited_copies
        .contains(&PathBuf::from("local-include.txt")));

    // Bucket 3 assertions
    assert!(
        classified
            .auto_archivable
            .contains(&PathBuf::from(".claude/settings.local.json")),
        "auto_archivable: {:?}",
        classified.auto_archivable
    );
    assert!(
        classified
            .auto_archivable
            .contains(&PathBuf::from(".env.rotated")),
        "outdated unedited copy must be Bucket 3: {:?}",
        classified.auto_archivable
    );

    // Bucket 4 assertions (protected-leaf promotions + unknown/modified)
    for expected in [
        "prisma/dev.db",
        "build/dev.sqlite",
        ".next/standalone/.env-cache.sqlite",
        ".next/standalone/data/dev.sqlite",
        ".claude/plans/note.md",
        ".env.local",
    ] {
        assert!(
            classified
                .unknown_or_modified_files
                .contains(&PathBuf::from(expected)),
            "expected {expected} in Bucket 4, got: {:?}",
            classified.unknown_or_modified_files
        );
    }

    // Nested git repo, symlink, FIFO assertions
    assert_eq!(
        classified.nested_git_repos,
        vec![PathBuf::from("vendor-nested/subrepo")]
    );
    assert_eq!(
        classified.special_files,
        vec![(PathBuf::from("special.fifo"), SpecialFileKind::Fifo)]
    );
    assert_eq!(
        classified.unknown_or_modified_symlinks,
        vec![(
            PathBuf::from("outside-link"),
            PathBuf::from("/nonexistent/outside/target")
        )]
    );

    // Sub-case: synthesized port-only `.env.local` (sha256("")) -> Bucket 2,
    // AND works inside a quarantined worktree path!
    let wt2 = repo.add_worktree("wt-synth", "feat/synth");
    let gitdir2 = wt_gitdir(&wt2);
    let port_only = concat!(
        "# >>> grove managed ports >>>\n",
        "PORT=3002\n",
        "# <<< grove managed ports <<<\n",
    );
    fs::write(wt2.join(".env.local"), port_only).expect("write synthesized .env.local");
    let mut sums2 = LocalSums::default();
    sums2.files.insert(
        ".env.local".into(),
        LocalSumEntry {
            normalized_sha256: sha256_hex_str(b""),
            synthesized: true,
        },
    );
    write_json_atomic(&gitdir2.join("grove-local-sums.json"), &sums2, 0o600)
        .expect("write synth sums");

    let quar_wt2 = repo.root.join(".grove-quarantine-synth");
    fs::rename(&wt2, &quar_wt2).expect("quarantine rename wt2");
    let classified2 = classify_ignored_files(
        &git,
        &gitdir2,
        &quar_wt2,
        Some(&repo.path),
        &CleanupConfig::default(),
        &[repo.path.clone(), wt2],
    )
    .expect("classify quarantined wt2");
    assert_eq!(
        classified2.unedited_copies,
        vec![PathBuf::from(".env.local")]
    );
    assert!(classified2.unknown_or_modified_files.is_empty());
}

#[test]
fn flagged_edits_detects_assume_unchanged_skip_worktree_and_lossy_clean_filter() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "*.filtered filter=striplocal\n*.rev filter=reversible\n",
        "add gitattributes",
    );
    repo.commit_file("au-clean.txt", "clean\n", "add au-clean");
    repo.commit_file("au-mod.txt", "orig\n", "add au-mod");
    repo.commit_file("au-del.txt", "gone\n", "add au-del");
    repo.commit_file("au-mode.sh", "#!/bin/sh\necho hi\n", "add au-mode");
    repo.commit_file("sw-absent.txt", "sparse\n", "add sw-absent");
    repo.commit_file("sw-clean.txt", "same\n", "add sw-clean");
    repo.commit_file("sw-mod.txt", "orig-sw\n", "add sw-mod");
    repo.commit_file("clean.filtered", "keep=1\n", "add clean.filtered");
    repo.commit_file("lossy.filtered", "keep=1\n", "add lossy.filtered");
    repo.commit_file("lossy-both.filtered", "keep=1\n", "add lossy-both.filtered");
    repo.commit_file("sw-lossy.filtered", "keep=1\n", "add sw-lossy.filtered");

    // Configure lossy clean filter that drops lines starting with `LOCAL:`
    repo.git(&[
        "config",
        "filter.striplocal.clean",
        "grep -v '^LOCAL:' || true",
    ]);
    repo.git(&["config", "filter.striplocal.smudge", "cat"]);

    // Configure lossless reversible clean/smudge filter (lowercase <-> uppercase)
    repo.git(&["config", "filter.reversible.clean", "tr 'a-z' 'A-Z'"]);
    repo.git(&["config", "filter.reversible.smudge", "tr 'A-Z' 'a-z'"]);
    repo.commit_file("lossless.rev", "hello\n", "add lossless.rev");

    let wt = repo.add_worktree("wt-flags", "feat/flags");
    let gitdir = wt_gitdir(&wt);

    // 1. assume-unchanged (`h`): clean, modified, deleted, mode-changed
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "au-clean.txt",
            "au-mod.txt",
            "au-del.txt",
            "au-mode.sh",
        ],
    );
    fs::write(wt.join("au-mod.txt"), "edited\n").expect("edit au-mod");
    fs::remove_file(wt.join("au-del.txt")).expect("delete au-del");
    let mut perms = fs::metadata(wt.join("au-mode.sh"))
        .expect("stat")
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(wt.join("au-mode.sh"), perms).expect("chmod +x au-mode");

    // 2. skip-worktree (`S`): absent (sparse-safe!), clean on disk, modified on disk
    git_ok(
        &wt,
        &[
            "update-index",
            "--skip-worktree",
            "sw-absent.txt",
            "sw-clean.txt",
            "sw-mod.txt",
            "sw-lossy.filtered",
            "lossless.rev",
        ],
    );
    fs::remove_file(wt.join("sw-absent.txt")).expect("remove sparse file");
    fs::write(wt.join("sw-mod.txt"), "edited-sw\n").expect("edit sw-mod");

    // 3. lossy clean filter files:
    // - clean.filtered: unchanged ("keep=1\n") -> NOT lossy
    // - lossy.filtered: local-only line stripped by clean filter (cleaned OID == index OID!) -> lossy!
    fs::write(wt.join("lossy.filtered"), "keep=1\nLOCAL:token=abc\n").expect("write lossy");
    // - lossy-both.filtered: BOTH canonical and local lines edited -> lossy!
    fs::write(wt.join("lossy-both.filtered"), "keep=2\nLOCAL:token=xyz\n")
        .expect("write lossy-both");
    // - sw-lossy.filtered: skip-worktree + local-only line stripped by clean -> BOTH skip_worktree_modified and lossy!
    fs::write(wt.join("sw-lossy.filtered"), "keep=1\nLOCAL:sw=1\n").expect("write sw-lossy");

    let git = GitRunner::new();

    // Pre-trust default (`clean_filter_aware = false`) skips clean/smudge filters completely.
    let pretrust_report = detect_flagged_edits(&git, &gitdir, &wt).expect("pretrust detect");
    assert_eq!(
        pretrust_report.assume_unchanged_modified,
        vec![
            PathBuf::from("au-del.txt"),
            PathBuf::from("au-mod.txt"),
            PathBuf::from("au-mode.sh"),
        ]
    );
    assert_eq!(
        pretrust_report.skip_worktree_modified,
        vec![
            PathBuf::from("lossless.rev"),
            PathBuf::from("sw-lossy.filtered"),
            PathBuf::from("sw-mod.txt"),
        ]
    );
    assert!(
        pretrust_report.lossy_clean_filter_paths.is_empty(),
        "pre-trust detect_flagged_edits must never evaluate lossy clean/smudge filters"
    );

    // Verify strictly read-only (zero writes to repo/.git or worktree) with FullTrust clean-filter-aware mode.
    let report = {
        let _ro_repo = ReadOnlyGuard::make_readonly_recursive(&repo.path);
        let _ro_wt = ReadOnlyGuard::make_readonly_recursive(&wt);
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
            .expect("detect_flagged_edits_with_trust")
    };

    assert_eq!(
        report.assume_unchanged_modified,
        vec![
            PathBuf::from("au-del.txt"),
            PathBuf::from("au-mod.txt"),
            PathBuf::from("au-mode.sh"),
        ]
    );
    assert_eq!(
        report.skip_worktree_modified,
        vec![
            PathBuf::from("sw-lossy.filtered"),
            PathBuf::from("sw-mod.txt"),
        ]
    );
    assert_eq!(
        report.lossy_clean_filter_paths,
        vec![
            PathBuf::from("lossy-both.filtered"),
            PathBuf::from("lossy.filtered"),
            PathBuf::from("sw-lossy.filtered"),
        ]
    );

    // Also works when worktree is moved to a quarantined sibling directory
    let quar_wt = repo.root.join(".grove-quarantine-flags");
    fs::rename(&wt, &quar_wt).expect("quarantine rename");
    let quar_report =
        detect_flagged_edits_with_trust(&git, &gitdir, &quar_wt, true).expect("quarantine detect");
    assert_eq!(quar_report, report);
}

#[test]
fn non_collapsed_disposable_dirs_enforce_protected_leaves_and_error_propagation() {
    let repo = TestRepo::new_local("main");
    let gitignore = concat!(
        "tmp/storage/*\n",
        "!tmp/storage/.keep\n",
        "vendor/bundle/*\n",
        "!vendor/bundle/.keep\n",
        "build/*\n",
        "!build/.keep\n",
        "node_modules/\n",
        "former-included.json\n",
    );
    repo.commit_file(".gitignore", gitignore, "add gitignore");
    repo.commit_file("tmp/storage/.keep", "", "keep tmp/storage");
    repo.commit_file("vendor/bundle/.keep", "", "keep vendor/bundle");
    repo.commit_file("build/.keep", "", "keep build");

    // Seed <env_source> with a file that was synced earlier via `.worktreeinclude`
    // before its `.worktreeinclude` rule was removed on this branch.
    let former_bytes = b"{\"mode\":\"shared\"}\n";
    fs::write(repo.path.join("former-included.json"), former_bytes)
        .expect("write main former-included.json");

    let wt = repo.add_worktree("wt-noncollapsed", "feat/noncollapsed");
    let gitdir = wt_gitdir(&wt);

    // 1. Non-collapsed Bucket-1 dir (`tmp/storage/` has tracked `.keep`):
    //    `development.sqlite3` MUST promote to Bucket 4; `blob.bin` stays Bucket 1.
    fs::write(wt.join("tmp/storage/development.sqlite3"), "sqlite-data")
        .expect("write tmp storage sqlite");
    fs::write(wt.join("tmp/storage/blob.bin"), "blob-data").expect("write tmp storage blob");

    // 2. Non-collapsed package store (`vendor/bundle/` has tracked `.keep`):
    //    `cacert.pem` MUST stay Bucket 1 (package store skips inner leaf checks).
    fs::write(wt.join("vendor/bundle/cacert.pem"), "CA CERT").expect("write vendor cacert");

    // 3. Non-collapsed single-segment Bucket-1 dir (`build/` has tracked `.keep`):
    //    `build/dev.sqlite` promotes to Bucket 4; `build/XCBuildData/build.db` & `build/app.js` stay Bucket 1.
    fs::write(wt.join("build/dev.sqlite"), "db").expect("write build sqlite");
    fs::create_dir_all(wt.join("build/XCBuildData")).expect("mkdir build/XCBuildData");
    fs::write(wt.join("build/XCBuildData/build.db"), "xc").expect("write xcbuild db");
    fs::write(wt.join("build/app.js"), "console.log(1)\n").expect("write build js");

    // 4. Former `.worktreeinclude` file present in `grove-local-sums.json` AND still matching `<env_source>`:
    //    MUST classify as Bucket 2 (`unedited_copies`), NOT Bucket 3 (`auto_archivable`).
    fs::write(wt.join("former-included.json"), former_bytes)
        .expect("write wt former-included.json");
    let mut sums = LocalSums::default();
    sums.files.insert(
        "former-included.json".into(),
        LocalSumEntry {
            normalized_sha256: sha256_hex_str(former_bytes),
            synthesized: false,
        },
    );
    write_json_atomic(&gitdir.join("grove-local-sums.json"), &sums, 0o600).expect("write sums");

    let git = GitRunner::new();
    let classified = classify_ignored_files(
        &git,
        &gitdir,
        &wt,
        Some(&repo.path),
        &CleanupConfig::default(),
        &[repo.path.clone(), wt.clone()],
    )
    .expect("classify non-collapsed");

    // Protected-leaf promotion on non-collapsed `tmp/storage/` and `build/`
    assert!(
        classified
            .unknown_or_modified_files
            .contains(&PathBuf::from("tmp/storage/development.sqlite3")),
        "expected tmp/storage/development.sqlite3 in Bucket 4, got: {:?}",
        classified.unknown_or_modified_files
    );
    assert!(
        classified
            .unknown_or_modified_files
            .contains(&PathBuf::from("build/dev.sqlite")),
        "expected build/dev.sqlite in Bucket 4, got: {:?}",
        classified.unknown_or_modified_files
    );
    assert!(!classified
        .disposable
        .contains(&PathBuf::from("tmp/storage/development.sqlite3")));
    assert!(!classified
        .disposable
        .contains(&PathBuf::from("build/dev.sqlite")));

    // Non-protected leaves & package store leaf stay Bucket 1
    assert!(classified
        .disposable
        .contains(&PathBuf::from("tmp/storage/blob.bin")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("vendor/bundle/cacert.pem")));
    assert!(!classified
        .unknown_or_modified_files
        .contains(&PathBuf::from("vendor/bundle/cacert.pem")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("build/app.js")));
    assert!(classified
        .disposable
        .contains(&PathBuf::from("build/XCBuildData")));

    // Former `.worktreeinclude` file matching `<env_source>` -> Bucket 2 (not Bucket 3)
    assert!(
        classified
            .unedited_copies
            .contains(&PathBuf::from("former-included.json")),
        "expected former-included.json in Bucket 2, got unedited={:?} auto_archivable={:?}",
        classified.unedited_copies,
        classified.auto_archivable
    );
    assert!(!classified
        .auto_archivable
        .contains(&PathBuf::from("former-included.json")));

    // 5. Unreadable package store (`node_modules` chmod 000) MUST fail closed instead of
    //    being marked disposable.
    let nm = wt.join("node_modules");
    fs::create_dir_all(&nm).expect("mkdir node_modules");
    fs::write(nm.join("a.js"), "1").expect("write a.js");
    fs::set_permissions(&nm, fs::Permissions::from_mode(0o000)).expect("chmod 000 node_modules");

    let err_res = classify_ignored_files(
        &git,
        &gitdir,
        &wt,
        Some(&repo.path),
        &CleanupConfig::default(),
        &[repo.path.clone(), wt.clone()],
    );

    // Always restore permissions before asserting so TempDir cleanup succeeds.
    fs::set_permissions(&nm, fs::Permissions::from_mode(0o755)).expect("restore node_modules mode");

    let err = err_res.expect_err("unreadable node_modules must propagate error and fail closed");
    assert!(
        matches!(
            err,
            GroveError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied error, got: {err:?}"
    );
}

#[test]
fn detect_flagged_edits_checks_owner_exec_bit_supports_colon_repo_and_gates_on_clean_gitattributes()
{
    let colon_parent = TempDir::new().expect("tempdir");
    let colon_root = canonical(colon_parent.path()).join("repo:with:colons");
    fs::create_dir_all(&colon_root).expect("mkdir colon root");
    git_ok(&colon_root, &["init", "-b", "main"]);
    git_ok(&colon_root, &["config", "user.name", "Grove Test"]);
    git_ok(
        &colon_root,
        &["config", "user.email", "grove-test@example.com"],
    );
    git_ok(&colon_root, &["config", "commit.gpgsign", "false"]);
    git_ok(&colon_root, &["config", "core.filemode", "true"]);

    let smudge_sentinel = colon_parent.path().join("smudge-gate-sentinel");
    git_ok(
        &colon_root,
        &[
            "config",
            "filter.striplocal.clean",
            "grep -v '^LOCAL:' || true",
        ],
    );
    git_ok(
        &colon_root,
        &[
            "config",
            "filter.striplocal.smudge",
            &format!("sh -c 'touch \"{}\" && cat'", smudge_sentinel.display()),
        ],
    );

    fs::write(
        colon_root.join(".gitattributes"),
        "*.flt filter=striplocal\n",
    )
    .unwrap();
    fs::write(colon_root.join("mode.txt"), "data\n").unwrap();
    fs::write(colon_root.join("app.flt"), "keep=1\n").unwrap();
    git_ok(
        &colon_root,
        &["add", ".gitattributes", "mode.txt", "app.flt"],
    );
    git_ok(&colon_root, &["commit", "-m", "init"]);

    let wt = colon_parent.path().join("wt:colon");
    git_ok(
        &colon_root,
        &["worktree", "add", "-b", "feat/c", wt.to_str().unwrap()],
    );
    let gd = wt_gitdir(&wt);

    // Group/other exec bit only (0o655) must NOT trigger core.filemode modification against 100644.
    git_ok(&wt, &["update-index", "--assume-unchanged", "mode.txt"]);
    fs::set_permissions(wt.join("mode.txt"), fs::Permissions::from_mode(0o655)).unwrap();

    // Both canonical and local lines edited on colon-containing repo path -> temp objects must handle `:`.
    fs::write(wt.join("app.flt"), "keep=2\nLOCAL:secret=1\n").unwrap();

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gd, &wt, true)
        .expect("detect_flagged_edits_with_trust on colon repo");
    assert!(
        !rep.assume_unchanged_modified
            .contains(&PathBuf::from("mode.txt")),
        "0o655 (group/other exec only) must not be treated as executable under core.filemode; rep={rep:?}"
    );
    assert_eq!(rep.lossy_clean_filter_paths, vec![PathBuf::from("app.flt")]);
    assert!(
        smudge_sentinel.exists(),
        "clean gitattributes ran filter on FullTrust"
    );
    fs::remove_file(&smudge_sentinel).unwrap();

    // Owner exec bit (0o755) MUST be flagged.
    fs::set_permissions(wt.join("mode.txt"), fs::Permissions::from_mode(0o755)).unwrap();
    let rep_exec = detect_flagged_edits_with_trust(&git, &gd, &wt, true).unwrap();
    assert!(rep_exec
        .assume_unchanged_modified
        .contains(&PathBuf::from("mode.txt")));

    // Modifying `.gitattributes` must disable clean/smudge filters even when `clean_filter_aware = true`.
    assert!(smudge_sentinel.exists());
    fs::remove_file(&smudge_sentinel).unwrap();
    fs::write(
        wt.join(".gitattributes"),
        "*.flt filter=striplocal\n# tampered\n",
    )
    .unwrap();
    let rep_dirty_attr = detect_flagged_edits_with_trust(&git, &gd, &wt, true).unwrap();
    assert!(
        rep_dirty_attr.lossy_clean_filter_paths.is_empty(),
        "dirty .gitattributes must skip clean-filter evaluation"
    );
    assert!(
        !smudge_sentinel.exists(),
        "smudge filter must NEVER execute when .gitattributes is modified"
    );
}

#[test]
fn package_store_symlink_requires_disposable_pattern_match() {
    let repo = TestRepo::new_local("main");
    let gitignore = concat!(
        ".yarn/local-config\n",
        "node_modules/*\n",
        "!node_modules/.keep\n",
    );
    repo.commit_file(".gitignore", gitignore, "add gitignore");
    repo.commit_file(".yarn/.keep", "", "keep .yarn");
    repo.commit_file("node_modules/.keep", "", "keep node_modules");

    let wt = repo.add_worktree("wt-pkg-symlink", "feat/pkg-symlink");
    let gitdir = wt_gitdir(&wt);

    // Separately ignored symlink inside `.yarn` that does NOT match any disposable pattern
    // must be rescued (unknown_or_modified_symlinks), NOT dropped as disposable.
    symlink("../real-yarn-config", wt.join(".yarn/local-config")).expect("create yarn symlink");

    // Symlink inside disposable `node_modules` must preserve the package-store disposable exemption.
    symlink("../some-pkg", wt.join("node_modules/pkg-link")).expect("create node_modules symlink");

    let git = GitRunner::new();
    let classified = classify_ignored_files(
        &git,
        &gitdir,
        &wt,
        Some(&repo.path),
        &CleanupConfig::default(),
        &[repo.path.clone(), wt.clone()],
    )
    .expect("classify_ignored_files");

    assert!(
        classified.unknown_or_modified_symlinks.contains(&(
            PathBuf::from(".yarn/local-config"),
            PathBuf::from("../real-yarn-config"),
        )),
        "expected .yarn/local-config in unknown_or_modified_symlinks, got: {:?}",
        classified.unknown_or_modified_symlinks
    );
    assert!(
        !classified
            .disposable
            .contains(&PathBuf::from(".yarn/local-config")),
        ".yarn/local-config must not be classified disposable: {:?}",
        classified.disposable
    );

    assert!(
        classified
            .disposable
            .contains(&PathBuf::from("node_modules/pkg-link")),
        "expected node_modules/pkg-link in disposable, got: {:?}",
        classified.disposable
    );
    assert!(
        !classified
            .unknown_or_modified_symlinks
            .iter()
            .any(|(p, _)| p == Path::new("node_modules/pkg-link")),
        "node_modules/pkg-link must not be promoted to unknown_or_modified_symlinks"
    );
}

#[test]
fn ignored_gitattributes_disables_clean_filters() {
    let repo = TestRepo::new_local("main");
    let sentinel = repo.root.join("ignored-attr-sentinel");
    repo.commit_file(
        ".gitignore",
        ".gitattributes\nignored_sub/\n",
        "ignore gitattributes",
    );
    repo.commit_file("tracked.flt", "keep=1\n", "add tracked.flt");
    repo.commit_file("sub/nested.flt", "keep=1\n", "add nested.flt");

    repo.git(&[
        "config",
        "filter.evil.clean",
        &format!("sh -c 'touch \"{}\" && cat'", sentinel.display()),
    ]);
    repo.git(&[
        "config",
        "filter.evil.smudge",
        &format!("sh -c 'touch \"{}\" && cat'", sentinel.display()),
    ]);

    let wt = repo.add_worktree("wt-ignored-attr", "feat/ignored-attr");
    let gitdir = wt_gitdir(&wt);
    let git = GitRunner::new();

    // Case 1: ignored root `.gitattributes` must block clean-filter execution even when clean_filter_aware=true.
    fs::write(wt.join(".gitattributes"), "*.flt filter=evil\n").expect("write ignored root attrs");

    let pretrust = detect_flagged_edits(&git, &gitdir, &wt).expect("pretrust");
    assert!(pretrust.is_empty());
    assert!(!sentinel.exists());

    let trusted_root =
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("trusted ignored root");
    assert!(trusted_root.lossy_clean_filter_paths.is_empty());
    assert!(
        !sentinel.exists(),
        "ignored root .gitattributes must disable clean/smudge filters"
    );

    // Case 2: ignored subdirectory `.gitattributes` inside an ignored directory must also block filters.
    fs::remove_file(wt.join(".gitattributes")).expect("remove root attrs");
    fs::create_dir_all(wt.join("ignored_sub")).expect("mkdir ignored_sub");
    fs::write(wt.join("ignored_sub/.gitattributes"), "*.flt filter=evil\n")
        .expect("write ignored_sub attrs");

    let trusted_sub =
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("trusted ignored sub");
    assert!(trusted_sub.lossy_clean_filter_paths.is_empty());
    assert!(
        !sentinel.exists(),
        "ignored subdirectory .gitattributes must disable clean/smudge filters"
    );
}

#[test]
fn detect_flagged_edits_binds_filters_to_immutable_head_attributes_and_declines_mutable_sources() {
    // 1. Concurrent / in-flight mutation of working-tree `.gitattributes` during scan
    //    must NOT affect subsequent `check-attr`, `hash-object --filters`, or `cat-file --filters`.
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "a.flt filter=mutator\nb.other filter=reversible\n",
        "add root attributes",
    );
    repo.commit_file(
        "sub/.gitattributes",
        "*.sub filter=reversible\n",
        "add sub attributes",
    );

    let wt = repo.add_worktree("wt-immutable-attr", "feat/immutable-attr");
    let gitdir = wt_gitdir(&wt);
    let mutator_sentinel = repo.root.join("mutator-ran");
    let evil_sentinel = repo.root.join("evil-ran");

    let wt_root_attr = wt.join(".gitattributes");
    let wt_sub_attr = wt.join("sub/.gitattributes");

    repo.git(&["config", "filter.reversible.clean", "tr 'a-z' 'A-Z'"]);
    repo.git(&["config", "filter.reversible.smudge", "tr 'A-Z' 'a-z'"]);

    // Add files and mark assume-unchanged BEFORE configuring `mutator`/`evil` so racy-git setup never runs them.
    fs::write(repo.path.join("b.other"), "hello\n").unwrap();
    fs::write(repo.path.join("sub/c.sub"), "world\n").unwrap();
    repo.git(&["add", "b.other", "sub/c.sub"]);
    repo.git(&["commit", "-m", "add reversible files"]);
    git_ok(&wt, &["merge", "--ff-only", "main"]);

    fs::write(wt.join("a.flt"), "initial\n").unwrap();
    git_ok(&wt, &["add", "a.flt"]);
    git_ok(&wt, &["commit", "-m", "add a.flt"]);
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "a.flt",
            "b.other",
            "sub/c.sub",
        ],
    );

    repo.git(&[
        "config",
        "filter.mutator.clean",
        &format!(
            "sh -c 'printf \"* filter=evil\\n\" > \"{}\" && printf \"* filter=evil\\n\" > \"{}\" && touch \"{}\" && cat'",
            wt_root_attr.display(),
            wt_sub_attr.display(),
            mutator_sentinel.display(),
        ),
    ]);
    repo.git(&["config", "filter.mutator.smudge", "cat"]);
    repo.git(&[
        "config",
        "filter.evil.clean",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);
    repo.git(&[
        "config",
        "filter.evil.smudge",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);

    fs::write(wt.join("a.flt"), "changed\n").unwrap();
    assert!(!mutator_sentinel.exists() && !evil_sentinel.exists());

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect("detect with in-flight gitattributes mutation");

    assert!(
        mutator_sentinel.exists(),
        "mutator clean filter should have executed on a.flt and poisoned working-tree .gitattributes"
    );
    assert!(
        !evil_sentinel.exists(),
        "poisoned working-tree .gitattributes must NEVER trigger filter.evil on b.other or sub/c.sub"
    );
    assert_eq!(rep.assume_unchanged_modified, vec![PathBuf::from("a.flt")]);
    assert!(rep.lossy_clean_filter_paths.is_empty());

    // Restore clean `.gitattributes` and `a.flt` directly on disk without invoking `git checkout` filters.
    fs::write(
        &wt_root_attr,
        "a.flt filter=mutator\nb.other filter=reversible\n",
    )
    .unwrap();
    fs::write(&wt_sub_attr, "*.sub filter=reversible\n").unwrap();
    fs::write(wt.join("a.flt"), "initial\n").unwrap();
    assert!(!evil_sentinel.exists());

    // 2. Non-empty `<commondir>/info/attributes` and `<gitdir>/info/attributes` decline filtered evaluation.
    let common_info_attr = repo.common_dir().join("info/attributes");
    fs::create_dir_all(common_info_attr.parent().unwrap()).unwrap();
    fs::write(&common_info_attr, "*.other filter=evil\n").unwrap();
    let rep_common_info =
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("common info/attributes");
    assert!(!evil_sentinel.exists());
    assert!(rep_common_info.lossy_clean_filter_paths.is_empty());
    fs::remove_file(&common_info_attr).unwrap();

    let wt_info_attr = gitdir.join("info/attributes");
    fs::create_dir_all(wt_info_attr.parent().unwrap()).unwrap();
    fs::write(&wt_info_attr, "*.other filter=evil\n").unwrap();
    let rep_wt_info =
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("wt info/attributes");
    assert!(!evil_sentinel.exists());
    assert!(rep_wt_info.lossy_clean_filter_paths.is_empty());
    fs::remove_file(&wt_info_attr).unwrap();

    // 3. External `core.attributesfile` declines filtered evaluation.
    let ext_attr = repo.root.join("external.attributes");
    fs::write(&ext_attr, "*.other filter=evil\n").unwrap();
    repo.git(&[
        "config",
        "core.attributesfile",
        ext_attr.to_str().expect("utf8"),
    ]);
    let rep_ext =
        detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("external attributesfile");
    assert!(!evil_sentinel.exists());
    assert!(rep_ext.lossy_clean_filter_paths.is_empty());

    // 4. Unborn HEAD declines filtered evaluation.
    let unborn_dir = repo.root.join("unborn");
    fs::create_dir_all(&unborn_dir).unwrap();
    git_ok(&unborn_dir, &["init", "-b", "main"]);
    fs::write(unborn_dir.join(".gitattributes"), "*.flt filter=evil\n").unwrap();
    fs::write(unborn_dir.join("item.flt"), "hello\n").unwrap();
    git_ok(&unborn_dir, &["add", ".gitattributes", "item.flt"]);
    git_ok(
        &unborn_dir,
        &["update-index", "--assume-unchanged", "item.flt"],
    );
    git_ok(
        &unborn_dir,
        &[
            "config",
            "filter.evil.clean",
            &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
        ],
    );
    git_ok(
        &unborn_dir,
        &[
            "config",
            "filter.evil.smudge",
            &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
        ],
    );
    assert!(!evil_sentinel.exists());
    let unborn_gd = wt_gitdir(&unborn_dir);
    let rep_unborn =
        detect_flagged_edits_with_trust(&git, &unborn_gd, &unborn_dir, true).expect("unborn HEAD");
    assert!(!evil_sentinel.exists());
    assert!(rep_unborn.lossy_clean_filter_paths.is_empty());
}

#[test]
fn detect_flagged_edits_streams_large_files_raw_and_filtered_and_fails_closed() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "*.rev filter=reversible\n*.strip filter=striplocal\n",
        "add filter attributes",
    );
    repo.git(&["config", "filter.reversible.clean", "tr 'a-z' 'A-Z'"]);
    repo.git(&["config", "filter.reversible.smudge", "tr 'A-Z' 'a-z'"]);
    repo.git(&[
        "config",
        "filter.striplocal.clean",
        "grep -v '^LOCAL:' || true",
    ]);
    repo.git(&["config", "filter.striplocal.smudge", "cat"]);

    // 2 MiB multi-chunk payload (~32 x 64 KiB streaming buffers) exercises multi-chunk
    // streaming across `Stdio::from(File)`, temp-object `hash-object -w`, and `cat-file`.
    let mut big_text = vec![b'a'; 2 * 1024 * 1024];
    big_text.push(b'\n');

    fs::write(repo.path.join("raw-clean.txt"), &big_text).unwrap();
    fs::write(repo.path.join("raw-mod.txt"), &big_text).unwrap();
    fs::write(repo.path.join("lossless-same.rev"), &big_text).unwrap();
    fs::write(repo.path.join("lossless-changed.rev"), &big_text).unwrap();
    fs::write(repo.path.join("lossy-same.strip"), &big_text).unwrap();
    fs::write(repo.path.join("lossy-changed.strip"), &big_text).unwrap();
    repo.git(&[
        "add",
        "raw-clean.txt",
        "raw-mod.txt",
        "lossless-same.rev",
        "lossless-changed.rev",
        "lossy-same.strip",
        "lossy-changed.strip",
    ]);
    repo.git(&["commit", "-m", "add multi-MB fixtures"]);

    let wt = repo.add_worktree("wt-stream", "feat/stream");
    let gitdir = wt_gitdir(&wt);
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "raw-clean.txt",
            "raw-mod.txt",
        ],
    );

    // Modify ONLY the final byte of `raw-mod.txt` to ensure the entire file stream was hashed.
    let mut raw_mod_bytes = big_text.clone();
    let mod_idx = raw_mod_bytes.len() - 2;
    raw_mod_bytes[mod_idx] = b'z';
    fs::write(wt.join("raw-mod.txt"), &raw_mod_bytes).unwrap();

    // Lossless modified (`cleaned_oid != idx_entry.oid`, roundtrips identically via temp objects)
    let mut lossless_mod_bytes = big_text.clone();
    lossless_mod_bytes[mod_idx] = b'b';
    fs::write(wt.join("lossless-changed.rev"), &lossless_mod_bytes).unwrap();

    // Lossy same-OID (`cleaned_oid == idx_entry.oid` after stripping trailing `LOCAL:` line)
    let mut lossy_same_bytes = big_text.clone();
    lossy_same_bytes.extend_from_slice(b"LOCAL:secret=1\n");
    fs::write(wt.join("lossy-same.strip"), &lossy_same_bytes).unwrap();

    // Lossy changed-OID (`cleaned_oid != idx_entry.oid` AND trailing `LOCAL:` line lost in roundtrip)
    let mut lossy_changed_bytes = big_text.clone();
    lossy_changed_bytes[0] = b'b';
    lossy_changed_bytes.extend_from_slice(b"LOCAL:secret=2\n");
    fs::write(wt.join("lossy-changed.strip"), &lossy_changed_bytes).unwrap();

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true).expect("streaming detect");
    assert_eq!(
        rep.assume_unchanged_modified,
        vec![PathBuf::from("raw-mod.txt")]
    );
    assert_eq!(
        rep.lossy_clean_filter_paths,
        vec![
            PathBuf::from("lossy-changed.strip"),
            PathBuf::from("lossy-same.strip"),
        ]
    );

    // Broken required smudge filter during round-trip comparison must fail closed with Operational error.
    repo.git(&["config", "filter.striplocal.required", "true"]);
    repo.git(&[
        "config",
        "filter.striplocal.smudge",
        "sh -c 'head -c 1024; exit 2'",
    ]);
    let err = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect_err("failing smudge filter must fail closed");
    assert!(
        matches!(err, GroveError::Operational(_)),
        "expected Operational error when smudge fails, got: {err:?}"
    );
}

#[test]
fn detect_flagged_edits_supports_repo_relative_and_path_filters_with_tampered_worktree_gitattributes(
) {
    let repo = TestRepo::new_local("main");
    let mutator_sentinel = repo.root.join("repo-rel-mutator-ran");
    let evil_sentinel = repo.root.join("repo-rel-evil-ran");

    fs::create_dir_all(repo.path.join("scripts")).unwrap();
    fs::write(
        repo.path.join("scripts/normalize"),
        "#!/bin/sh\ntouch ./repo-rel-side-effect.txt\ngrep -v '^LOCAL:' | tr 'a-z' 'A-Z'\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.path.join("scripts/normalize"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    fs::write(
        repo.path.join("scripts/denormalize"),
        "#!/bin/sh\ntr 'A-Z' 'a-z'\n",
    )
    .unwrap();
    fs::set_permissions(
        repo.path.join("scripts/denormalize"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    repo.commit_file(
        ".gitattributes",
        concat!(
            "a.mut filter=mutator\n",
            "*.rel filter=reponorm\n",
            "*.path filter=pathfilt\n",
        ),
        "add gitattributes for repo-relative and PATH filters",
    );
    repo.git(&["add", "scripts/normalize", "scripts/denormalize"]);
    repo.git(&["commit", "-m", "add repo-relative filter scripts"]);

    fs::create_dir_all(repo.path.join("sub")).unwrap();
    fs::write(repo.path.join("a.mut"), "initial\n").unwrap();
    fs::write(repo.path.join("clean.rel"), "ALPHA\n").unwrap();
    fs::write(repo.path.join("dirty.rel"), "BRAVO\n").unwrap();
    fs::write(repo.path.join("sub/lossy [1].rel"), "CHARLIE\n").unwrap();
    fs::write(repo.path.join("clean.path"), "DELTA\n").unwrap();
    fs::write(repo.path.join("edited.path"), "ECHO\n").unwrap();
    repo.git(&[
        "add",
        "a.mut",
        "clean.rel",
        "dirty.rel",
        "sub/lossy [1].rel",
        "clean.path",
        "edited.path",
    ]);
    repo.git(&["commit", "-m", "add filtered fixtures"]);

    let wt = repo.add_worktree("wt-repo-rel", "feat/repo-rel");
    let gitdir = wt_gitdir(&wt);
    fs::write(wt.join("clean.rel"), "alpha\n").unwrap();
    fs::write(wt.join("dirty.rel"), "bravo\n").unwrap();
    fs::write(wt.join("sub/lossy [1].rel"), "charlie\nLOCAL:secret=1\n").unwrap();
    fs::write(wt.join("clean.path"), "delta\n").unwrap();
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "a.mut",
            "dirty.rel",
            "edited.path",
        ],
    );

    // Configure repo-relative required clean + smudge filters, PATH-based filter, and mutator
    // AFTER worktree creation so `worktree add` doesn't run them out of order before scripts exist.
    repo.git(&["config", "filter.reponorm.clean", "./scripts/normalize"]);
    repo.git(&["config", "filter.reponorm.smudge", "./scripts/denormalize"]);
    repo.git(&["config", "filter.reponorm.required", "true"]);
    repo.git(&["config", "filter.pathfilt.clean", "tr 'a-z' 'A-Z'"]);
    repo.git(&["config", "filter.pathfilt.smudge", "tr 'A-Z' 'a-z'"]);
    repo.git(&["config", "filter.pathfilt.required", "true"]);
    repo.git(&[
        "config",
        "filter.mutator.clean",
        &format!(
            "sh -c 'printf \"* filter=evil\\n\" > \"{}\" && touch \"{}\" && cat'",
            wt.join(".gitattributes").display(),
            mutator_sentinel.display(),
        ),
    ]);
    repo.git(&["config", "filter.mutator.smudge", "cat"]);
    repo.git(&[
        "config",
        "filter.evil.clean",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);
    repo.git(&[
        "config",
        "filter.evil.smudge",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);

    // Make edits on disk:
    // - a.mut modified under assume-unchanged (triggers mutator poisoning wt/.gitattributes)
    // - dirty.rel modified under assume-unchanged (lossless repo-relative filter)
    // - sub/lossy [1].rel already has lossy LOCAL: line with clean OID == HEAD (special glob chars in path)
    // - edited.path modified under assume-unchanged (PATH-based filter)
    fs::write(wt.join("a.mut"), "changed\n").unwrap();
    fs::write(wt.join("dirty.rel"), "bravo edited\n").unwrap();
    fs::write(wt.join("edited.path"), "echo edited\n").unwrap();

    let git = GitRunner::new();
    let attr_before = fs::read_to_string(wt.join(".gitattributes")).unwrap();

    // 1. Dry-run MUST NEVER execute external clean/smudge filters (neither relative nor absolute
    //    writes!) and MUST report all filtered paths in `indeterminate_filtered` before any repair.
    let dry_rep = detect_flagged_edits_with_trust_for_dry_run(&git, &gitdir, &wt, true)
        .expect("dry-run repo-relative + PATH filter scan");
    assert!(!dry_rep.is_empty());
    assert!(
        !wt.join("repo-rel-side-effect.txt").exists(),
        "dry-run must NOT execute clean filters with cwd in real worktree"
    );
    assert!(
        !mutator_sentinel.exists(),
        "dry-run must NOT execute mutator filter"
    );
    assert!(
        !evil_sentinel.exists(),
        "dry-run must NEVER trigger evil filter"
    );
    assert_eq!(
        fs::read_to_string(wt.join(".gitattributes")).unwrap(),
        attr_before,
        "dry-run MUST leave wt/.gitattributes 100% untouched before any repair"
    );
    assert!(dry_rep.assume_unchanged_modified.is_empty());
    assert!(dry_rep.skip_worktree_modified.is_empty());
    assert!(dry_rep.lossy_clean_filter_paths.is_empty());
    assert_eq!(
        dry_rep.indeterminate_filtered,
        vec![
            PathBuf::from("a.mut"),
            PathBuf::from("clean.path"),
            PathBuf::from("clean.rel"),
            PathBuf::from("dirty.rel"),
            PathBuf::from("edited.path"),
            PathBuf::from("sub/lossy [1].rel"),
        ]
    );

    // 2. Real run MUST execute repo-relative `./scripts/normalize` & `./scripts/denormalize` and
    //    PATH-based `tr`, while still honoring pinned HEAD attributes even after wt/.gitattributes is tampered.
    let real_rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect("real repo-relative + PATH filter scan");
    assert!(mutator_sentinel.exists());
    assert!(
        !evil_sentinel.exists(),
        "tampered working-tree .gitattributes must NEVER trigger filter.evil even on paths with `[1]`"
    );
    assert!(
        wt.join("repo-rel-side-effect.txt").exists(),
        "real run executes clean filter in real worktree context"
    );
    assert_eq!(
        real_rep.assume_unchanged_modified,
        vec![
            PathBuf::from("a.mut"),
            PathBuf::from("dirty.rel"),
            PathBuf::from("edited.path"),
        ]
    );
    assert!(real_rep.skip_worktree_modified.is_empty());
    assert_eq!(
        real_rep.lossy_clean_filter_paths,
        vec![PathBuf::from("sub/lossy [1].rel")]
    );
    assert!(real_rep.indeterminate_filtered.is_empty());
}

#[test]
fn detect_flagged_edits_declines_oversized_gitattributes_via_batch_check() {
    let repo = TestRepo::new_local("main");
    let evil_sentinel = repo.root.join("oversized-evil-ran");

    // 5 `.gitattributes` files in HEAD x 4 MiB each = 20 MiB > MAX_ATTR_SNAPSHOT_BYTES (16 MiB).
    let mut root_attr = b"*.flt filter=evil\n".to_vec();
    root_attr.resize(4 * 1024 * 1024, b'#');
    root_attr.push(b'\n');
    fs::write(repo.path.join(".gitattributes"), &root_attr).unwrap();

    let pad_attr = vec![b'#'; 4 * 1024 * 1024];
    for idx in 1..=4 {
        let dir = repo.path.join(format!("d{idx}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".gitattributes"), &pad_attr).unwrap();
    }
    fs::write(repo.path.join("app.flt"), "hello\n").unwrap();
    repo.git(&[
        "add",
        ".gitattributes",
        "d1/.gitattributes",
        "d2/.gitattributes",
        "d3/.gitattributes",
        "d4/.gitattributes",
        "app.flt",
    ]);
    repo.git(&["commit", "-m", "add 20 MiB of .gitattributes blobs"]);

    let wt = repo.add_worktree("wt-oversized-attr", "feat/oversized-attr");
    let gitdir = wt_gitdir(&wt);
    git_ok(&wt, &["update-index", "--assume-unchanged", "app.flt"]);
    fs::write(wt.join("app.flt"), "hello\n").unwrap();

    // Configure evil filter AFTER worktree creation so `worktree add` smudge never touches the sentinel.
    repo.git(&[
        "config",
        "filter.evil.clean",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);
    repo.git(&[
        "config",
        "filter.evil.smudge",
        &format!("sh -c 'touch \"{}\" && cat'", evil_sentinel.display()),
    ]);

    // Wrap the real `git` binary to log every invocation and prove `cat-file --batch` is NOT invoked.
    let real_git = GitRunner::new().git_bin().expect("safe git").to_path_buf();
    let log_path = repo.root.join("git-invocations.log");
    let wrapper_path = repo.root.join("git-wrapper.sh");
    fs::write(
        &wrapper_path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log_path.display(),
            real_git.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755)).unwrap();

    let wrapped_git = GitRunner::with_binary(&wrapper_path);
    let rep = detect_flagged_edits_with_trust(&wrapped_git, &gitdir, &wt, true)
        .expect("oversized .gitattributes snapshot must decline cleanly");
    assert!(rep.is_empty());
    assert!(
        !evil_sentinel.exists(),
        "declined oversized .gitattributes must never execute clean/smudge filters"
    );

    let log = fs::read_to_string(&log_path).expect("read git wrapper log");
    assert!(
        log.lines().any(|l| l.contains("cat-file --batch-check=")),
        "expected cat-file --batch-check preflight invocation in log:\n{log}"
    );
    assert!(
        !log.lines().any(|l| l
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|w| w == ["cat-file", "--batch"])),
        "oversized snapshot MUST NOT invoke `cat-file --batch`; log:\n{log}"
    );
}

#[test]
fn detect_flagged_edits_preserves_relative_include_alongside_direct_config_drivers() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "*.inc filter=incflt\n*.dir filter=directflt\n",
        "add gitattributes for relative include test",
    );
    repo.commit_file("a.inc", "keep=1\n", "add a.inc");
    repo.commit_file("b.dir", "keep=2\n", "add b.dir");

    let wt = repo.add_worktree("wt-include", "feat/include");
    let gitdir = wt_gitdir(&wt);
    git_ok(
        &wt,
        &["update-index", "--assume-unchanged", "a.inc", "b.dir"],
    );

    // Define `filter.incflt` in `.git/filters.inc` loaded via relative `[include] path = filters.inc`,
    // alongside `filter.directflt` defined directly in `.git/config`.
    let common_dir = repo.common_dir();
    fs::write(
        common_dir.join("filters.inc"),
        "[filter \"incflt\"]\n\tclean = grep -v '^LOCAL:' || true\n\tsmudge = cat\n",
    )
    .unwrap();
    let cfg_path = common_dir.join("config");
    let mut cfg_text = fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str(
        "\n[include]\n\tpath = filters.inc\n[filter \"directflt\"]\n\tclean = grep -v '^LOCAL:' || true\n\tsmudge = cat\n",
    );
    fs::write(&cfg_path, cfg_text).unwrap();

    fs::write(wt.join("a.inc"), "keep=1\nLOCAL:from-inc=1\n").unwrap();
    fs::write(wt.join("b.dir"), "keep=2\nLOCAL:from-direct=1\n").unwrap();

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect("detect with relative [include] filter config");
    assert_eq!(
        rep.lossy_clean_filter_paths,
        vec![PathBuf::from("a.inc"), PathBuf::from("b.dir")]
    );
    assert!(rep.indeterminate_filtered.is_empty());
}

#[test]
fn detect_flagged_edits_marks_status_word_filter_names_indeterminate_without_disabling_other_paths()
{
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "*.settxt filter=set\n*.flt filter=striplocal\n",
        "add status-word filter attributes",
    );
    repo.commit_file("a.settxt", "keep=1\n", "add a.settxt");
    repo.commit_file("app.flt", "keep=2\n", "add app.flt");
    repo.commit_file("plain.txt", "plain\n", "add plain.txt");

    let wt = repo.add_worktree("wt-status-word", "feat/status-word");
    let gitdir = wt_gitdir(&wt);
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "a.settxt",
            "app.flt",
            "plain.txt",
        ],
    );

    repo.git(&["config", "filter.set.clean", "grep -v '^LOCAL:' || true"]);
    repo.git(&["config", "filter.set.smudge", "cat"]);
    repo.git(&[
        "config",
        "filter.striplocal.clean",
        "grep -v '^LOCAL:' || true",
    ]);
    repo.git(&["config", "filter.striplocal.smudge", "cat"]);

    fs::write(wt.join("a.settxt"), "keep=1\nLOCAL:secret=1\n").unwrap();
    fs::write(wt.join("app.flt"), "keep=2\nLOCAL:secret=2\n").unwrap();

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect("status-word filter name must report indeterminate rather than clear");
    assert!(!rep.is_empty());
    assert_eq!(rep.indeterminate_filtered, vec![PathBuf::from("a.settxt")]);
    assert_eq!(rep.lossy_clean_filter_paths, vec![PathBuf::from("app.flt")]);
    assert_eq!(
        rep.assume_unchanged_modified,
        vec![PathBuf::from("app.flt")]
    );
}

#[test]
fn detect_flagged_edits_isolates_unrepresentable_newline_pathname_from_other_filter_checks() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitattributes",
        "*.flt filter=striplocal\n",
        "add filter attributes",
    );
    fs::write(repo.path.join("bad\nname.txt"), "hello\n").unwrap();
    fs::write(repo.path.join("app.flt"), "keep=1\n").unwrap();
    repo.git(&["add", "bad\nname.txt", "app.flt"]);
    repo.git(&["commit", "-m", "add newline filename and app.flt"]);

    let wt = repo.add_worktree("wt-nl-path", "feat/nl-path");
    let gitdir = wt_gitdir(&wt);
    git_ok(
        &wt,
        &[
            "update-index",
            "--assume-unchanged",
            "bad\nname.txt",
            "app.flt",
        ],
    );

    repo.git(&[
        "config",
        "filter.striplocal.clean",
        "grep -v '^LOCAL:' || true",
    ]);
    repo.git(&["config", "filter.striplocal.smudge", "cat"]);

    fs::write(wt.join("app.flt"), "keep=1\nLOCAL:secret=1\n").unwrap();

    let git = GitRunner::new();
    let rep = detect_flagged_edits_with_trust(&git, &gitdir, &wt, true)
        .expect("unrepresentable filename must not disable other filter checks");
    assert!(!rep.is_empty());
    assert_eq!(
        rep.indeterminate_filtered,
        vec![PathBuf::from("bad\nname.txt")]
    );
    assert_eq!(rep.lossy_clean_filter_paths, vec![PathBuf::from("app.flt")]);
}

#[test]
fn detect_flagged_edits_attr_preflight_never_fetches_missing_promisor_gitattributes() {
    let tmp = TempDir::new().expect("tempdir");
    let root = canonical(tmp.path());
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
    fs::write(seed.join("dir1/app.flt"), "HELLO\n").unwrap();
    fs::write(seed.join("dir2/.gitattributes"), "*.flt filter=norm\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init partial attr fixture"]);
    let missing_attr_oid = git_ok(&seed, &["rev-parse", "HEAD:dir2/.gitattributes"]);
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
    git_ok(&clone, &["sparse-checkout", "set", "dir1"]);
    git_ok(&clone, &["config", "filter.norm.clean", "tr 'a-z' 'A-Z'"]);
    git_ok(&clone, &["config", "filter.norm.smudge", "tr 'A-Z' 'a-z'"]);

    let missing_before = git_ok(
        &clone,
        &["rev-list", "--objects", "--missing=print", "HEAD"],
    );
    assert!(
        missing_before
            .lines()
            .any(|l| l.trim() == format!("?{missing_attr_oid}")),
        "dir2/.gitattributes blob {missing_attr_oid} must start unfetched:\n{missing_before}"
    );

    let upload_pack_sentinel = root.join("attr-preflight-upload-pack-ran");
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

    let git = GitRunner::new();
    let gitdir = wt_gitdir(&clone);

    let err_real = detect_flagged_edits_with_trust(&git, &gitdir, &clone, true)
        .expect_err("missing promisor .gitattributes with active filter must fail closed");
    assert!(
        matches!(err_real, grove::exit::GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got: {err_real:?}"
    );
    let err_dry = detect_flagged_edits_with_trust_for_dry_run(&git, &gitdir, &clone, true)
        .expect_err(
            "dry-run with missing promisor .gitattributes and active filter must fail closed",
        );
    assert!(
        matches!(err_dry, grove::exit::GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got: {err_dry:?}"
    );
    assert!(
        !upload_pack_sentinel.exists(),
        "attribute preflight MUST NEVER invoke promisor upload-pack"
    );

    let missing_after = git_ok(
        &clone,
        &["rev-list", "--objects", "--missing=print", "HEAD"],
    );
    assert!(
        missing_after
            .lines()
            .any(|l| l.trim() == format!("?{missing_attr_oid}")),
        "dir2/.gitattributes blob {missing_attr_oid} must remain unfetched:\n{missing_after}"
    );
}
