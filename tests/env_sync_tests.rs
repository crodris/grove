mod support;

use grove::config::{
    read_json, write_json_atomic, EnvConfig, LocalSumEntry, LocalSums, STATE_SCHEMA_VERSION,
};
use grove::env_sync::{
    check_denylist, normalize_env_bytes, sync_local_files, DenylistVerdict, EnvSyncParams,
};
use grove::exit::GroveError;
use grove::git::{list_worktrees, GitRunner};
use grove::trust::{FullTrustSource, TrustState};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use support::{git_ok, TestRepo};
use tempfile::TempDir;

fn full_trust() -> TrustState {
    TrustState::FullTrust {
        source: FullTrustSource::BaselineAncestor,
    }
}

fn worktree_gitdir(repo: &TestRepo, wt_path: &Path) -> PathBuf {
    let git = GitRunner::new();
    let wts = list_worktrees(&git, &repo.path).expect("list worktrees");
    wts.into_iter()
        .find(|wt| wt.path == wt_path)
        .expect("find worktree")
        .gitdir
}

#[test]
fn denylist_tokenization_and_immutable_overrides() {
    let default_cfg = EnvConfig::default();

    // Immutable basenames and sensitive basename tokens (other than `live`)
    let immutable_cases = [
        ".env.production",
        ".env.prod.local",
        ".env.prod2",
        ".env.proddb",
        ".env.prodlocal",
        ".env.prod-eu",
        ".env.me",
        ".envrc",
        ".envrc.local",
        ".env.sentry-build-plugin",
        ".env.bak",
        ".env.bak.1",
        ".env.backup",
        ".env.backup.2026",
        ".env.orig",
        "config/production.pem",
        "apps/web/.ENV.PRODUCTION",
    ];

    let permissive_allow_cfg = EnvConfig {
        allow: immutable_cases.iter().map(|s| (*s).to_string()).collect(),
        ..EnvConfig::default()
    };

    for path in immutable_cases {
        assert!(
            matches!(
                check_denylist(Path::new(path), &default_cfg),
                DenylistVerdict::BlockedImmutable(_)
            ),
            "expected BlockedImmutable for {path} under default config"
        );
        assert!(
            matches!(
                check_denylist(Path::new(path), &permissive_allow_cfg),
                DenylistVerdict::BlockedImmutable(_)
            ),
            "expected BlockedImmutable for {path} even when explicitly listed in allow"
        );
    }

    // Overridable: directory-name sensitive tokens & `live` token
    assert!(matches!(
        check_denylist(Path::new("apps/live-chat/.env"), &default_cfg),
        DenylistVerdict::BlockedOverridable(_)
    ));
    assert!(matches!(
        check_denylist(Path::new("deploy/prod/server.pem"), &default_cfg),
        DenylistVerdict::BlockedOverridable(_)
    ));

    let allowed_cfg = EnvConfig {
        allow: vec![
            "apps/live-chat/.env".to_string(),
            "deploy/prod/server.pem".to_string(),
        ],
        ..EnvConfig::default()
    };
    assert_eq!(
        check_denylist(Path::new("apps/live-chat/.env"), &allowed_cfg),
        DenylistVerdict::Allowed
    );
    assert_eq!(
        check_denylist(Path::new("deploy/prod/server.pem"), &allowed_cfg),
        DenylistVerdict::Allowed
    );

    // No false positives on `product` or `reproduce`
    assert_eq!(
        check_denylist(Path::new("packages/product/.env.local"), &default_cfg),
        DenylistVerdict::Allowed
    );
    assert_eq!(
        check_denylist(Path::new("apps/reproduce/.env.development"), &default_cfg),
        DenylistVerdict::Allowed
    );

    // Unicode NFD vs NFC normalization: NFD "cafe\u{0301}" matches NFC "caf\u{00e9}" in allow
    let nfc_allow_cfg = EnvConfig {
        allow: vec!["apps/live-caf\u{00e9}/.env".to_string()],
        ..EnvConfig::default()
    };
    assert_eq!(
        check_denylist(Path::new("apps/live-cafe\u{0301}/.env"), &nfc_allow_cfg),
        DenylistVerdict::Allowed
    );

    // User-local deny_extra takes precedence even if in allow
    let deny_extra_cfg = EnvConfig {
        allow: vec!["apps/custom/.env.local".to_string()],
        deny_extra: vec!["apps/custom/.env.*".to_string()],
        ..EnvConfig::default()
    };
    assert!(matches!(
        check_denylist(Path::new("apps/custom/.env.local"), &deny_extra_cfg),
        DenylistVerdict::BlockedImmutable(_)
    ));
}

#[test]
fn normalize_env_bytes_strips_managed_port_block_and_restores_shadowed_lines() {
    let original = b"API_KEY=secret\nPORT=3000\nexport VITE_PORT=5173\n";
    let patched = b"# >>> grove managed ports >>>\nPORT=3001\nVITE_PORT=5174\n# <<< grove managed ports <<<\n\nAPI_KEY=secret\n# [grove-shadowed] PORT=3000\n# [grove-shadowed] export VITE_PORT=5173\n";
    assert_eq!(normalize_env_bytes(patched), original);

    let synthesized_port_only =
        b"# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n";
    assert_eq!(normalize_env_bytes(synthesized_port_only), b"");

    let synthesized_with_blank_lines =
        b"# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n\n\n";
    assert_eq!(normalize_env_bytes(synthesized_with_blank_lines), b"");
}

#[test]
fn refuses_non_full_trust_states() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    fs::write(repo.path.join(".env.local"), "FOO=bar\n").expect("write env");
    let wt = repo.add_worktree("wt-untrusted", "feat/untrusted");
    let gitdir = worktree_gitdir(&repo, &wt);

    let non_full_states = [
        TrustState::Unenrolled,
        TrustState::UntrustedPr {
            reason: "pr ref".into(),
        },
        TrustState::BlockedTrustDowngrade {
            reason: "downgrade".into(),
        },
        TrustState::Unverified {
            reason: "unverified".into(),
        },
    ];

    for state in non_full_states {
        let params = EnvSyncParams {
            git: GitRunner::new(),
            trust_state: state,
            env_source: Some(repo.path.clone()),
            worktree_path: wt.clone(),
            gitdir: gitdir.clone(),
            env_config: EnvConfig::default(),
        };
        let err = sync_local_files(&params).expect_err("must refuse non-FullTrust");
        assert!(
            matches!(err, GroveError::TrustRefusal(_)),
            "expected TrustRefusal, got {err:?}"
        );
    }
    assert!(!wt.join(".env.local").exists());
}

#[test]
fn copies_missing_gitignored_files_pruning_nested_worktrees_and_dot_grove_dirs() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        ".env*\n!.env.example\ncertificates/*.pem\n.claude/settings.local.json\n.npmrc\nscripts/local-helper.sh\n.claude/worktrees/\nvendor/subrepo/\n",
        "add gitignore",
    );
    repo.commit_file(".env.example", "FOO=example\n", "track .env.example");
    repo.commit_file(
        ".worktreeinclude",
        ".npmrc\nscripts/local-helper.sh\n",
        "add worktreeinclude",
    );

    // Create target worktree and unignore `.env.target-only` in target's `.gitignore`
    let wt = repo.add_worktree("wt-copy", "feat/copy");
    let gitdir = worktree_gitdir(&repo, &wt);
    fs::write(
        wt.join(".gitignore"),
        ".env*\n!.env.example\n!.env.target-unignored\ncertificates/*.pem\n.claude/settings.local.json\n.npmrc\nscripts/local-helper.sh\n",
    )
    .expect("update target gitignore");

    // Populate source files in main (<env_source>)
    fs::write(repo.path.join(".env.local"), "API_KEY=dev-123\n").expect("write .env.local");
    fs::write(repo.path.join(".env.target-unignored"), "SKIP=me\n")
        .expect("write .env.target-unignored");
    fs::write(repo.path.join(".env.prod.local"), "SECRET=prod\n").expect("write .env.prod.local");

    fs::create_dir_all(repo.path.join("apps/web")).expect("mkdir apps/web");
    fs::write(
        repo.path.join("apps/web/.env.development"),
        "NEXT_PUBLIC=1\n",
    )
    .expect("write apps/web/.env.development");

    fs::create_dir_all(repo.path.join("certificates")).expect("mkdir certificates");
    fs::write(
        repo.path.join("certificates/dev.pem"),
        "-----BEGIN CERT-----\n",
    )
    .expect("write dev.pem");

    fs::create_dir_all(repo.path.join(".claude")).expect("mkdir .claude");
    fs::write(
        repo.path.join(".claude/settings.local.json"),
        "{\"permissions\":{}}\n",
    )
    .expect("write settings.local.json");

    fs::write(
        repo.path.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=dev\n",
    )
    .expect("write .npmrc");
    fs::create_dir_all(repo.path.join("scripts")).expect("mkdir scripts");
    let helper_src = repo.path.join("scripts/local-helper.sh");
    fs::write(&helper_src, "#!/bin/sh\necho hi\n").expect("write helper");
    fs::set_permissions(&helper_src, fs::Permissions::from_mode(0o755)).expect("chmod helper");

    // Nested registered worktree inside main/.claude/worktrees/other
    let nested_wt = repo.path.join(".claude/worktrees/other");
    fs::create_dir_all(nested_wt.parent().unwrap()).expect("mkdir nested wt parent");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat/nested-other",
        nested_wt.to_str().unwrap(),
    ]);
    fs::write(nested_wt.join(".env.local"), "NESTED_WT=1\n").expect("write nested wt env");

    // Sibling .grove-quarantine-1 dir inside main/.claude/worktrees/
    let quarantine_dir = repo.path.join(".claude/worktrees/.grove-quarantine-1");
    fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine dir");
    fs::write(quarantine_dir.join(".env.local"), "QUARANTINE=1\n").expect("write quarantine env");

    // Nested standalone .git repo inside main/vendor/subrepo
    let nested_repo = repo.path.join("vendor/subrepo");
    fs::create_dir_all(&nested_repo).expect("mkdir nested repo");
    git_ok(&nested_repo, &["init", "-b", "main"]);
    fs::write(nested_repo.join(".env.local"), "NESTED_GIT=1\n").expect("write nested git env");

    // Pre-seed a synthesized: true entry in grove-local-sums.json to verify it is preserved
    let mut initial_sums = LocalSums {
        version: STATE_SCHEMA_VERSION,
        files: BTreeMap::new(),
    };
    initial_sums.files.insert(
        "apps/synth/.env.local".to_string(),
        LocalSumEntry {
            normalized_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            synthesized: true,
        },
    );
    write_json_atomic(&gitdir.join("grove-local-sums.json"), &initial_sums, 0o600)
        .expect("write initial sums");

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    };

    let report = sync_local_files(&params).expect("sync_local_files");

    // Expected copies exist with matching contents
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "API_KEY=dev-123\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("apps/web/.env.development")).unwrap(),
        "NEXT_PUBLIC=1\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("certificates/dev.pem")).unwrap(),
        "-----BEGIN CERT-----\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join(".claude/settings.local.json")).unwrap(),
        "{\"permissions\":{}}\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join(".npmrc")).unwrap(),
        "//registry.npmjs.org/:_authToken=dev\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("scripts/local-helper.sh")).unwrap(),
        "#!/bin/sh\necho hi\n"
    );

    // Secret files written with mode 0o600
    for secret_rel in [
        ".env.local",
        "apps/web/.env.development",
        "certificates/dev.pem",
        ".claude/settings.local.json",
    ] {
        let mode = fs::metadata(wt.join(secret_rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600 for secret {secret_rel}");
    }

    // Non-secret executable .worktreeinclude preserves exec bit (& 0o755)
    let helper_mode = fs::metadata(wt.join("scripts/local-helper.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        helper_mode & 0o100,
        0o100,
        "expected owner exec bit preserved"
    );

    // Skipped / pruned / blocked files were NOT copied
    assert!(!wt.join(".env.target-unignored").exists());
    assert!(!wt.join(".env.prod.local").exists());
    assert!(!wt.join(".claude/worktrees/other/.env.local").exists());
    assert!(!wt
        .join(".claude/worktrees/.grove-quarantine-1/.env.local")
        .exists());
    assert!(!wt.join("vendor/subrepo/.env.local").exists());
    assert!(
        report
            .blocked
            .iter()
            .any(|(p, v)| p == Path::new(".env.prod.local")
                && matches!(v, DenylistVerdict::BlockedImmutable(_))),
        "expected .env.prod.local in report.blocked: {:?}",
        report.blocked
    );

    // Tracked .env.example was not recorded in copied or sums
    assert!(!report.copied.contains(&PathBuf::from(".env.example")));

    // grove-local-sums.json records copied files with synthesized: false and preserves synthesized: true
    let sums: LocalSums =
        read_json(&gitdir.join("grove-local-sums.json")).expect("read grove-local-sums.json");
    assert_eq!(
        sums.files.get(".env.local").map(|e| e.synthesized),
        Some(false)
    );
    assert_eq!(sums.files.get(".npmrc").map(|e| e.synthesized), Some(false));
    assert_eq!(
        sums.files
            .get("apps/synth/.env.local")
            .map(|e| e.synthesized),
        Some(true)
    );
}

#[test]
fn drift_refresh_updates_unedited_copy_and_preserves_user_edits() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    fs::write(repo.path.join(".env.local"), "API_KEY=v1\nPORT=3000\n").expect("write v1");

    let wt = repo.add_worktree("wt-drift", "feat/drift");
    let gitdir = worktree_gitdir(&repo, &wt);

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    };

    // 1. Initial sync copies v1
    let r1 = sync_local_files(&params).expect("sync 1");
    assert_eq!(r1.copied, vec![PathBuf::from(".env.local")]);
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "API_KEY=v1\nPORT=3000\n"
    );

    // Simulate Engine 3 patching a managed port block into wt/.env.local (still unedited!)
    fs::write(
        wt.join(".env.local"),
        "# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n\nAPI_KEY=v1\n# [grove-shadowed] PORT=3000\n",
    )
    .expect("patch ports");

    // 2. Modify main/.env.local to v2 -> second sync refreshes unedited wt/.env.local
    fs::write(repo.path.join(".env.local"), "API_KEY=v2\nPORT=3000\n").expect("write v2");
    let r2 = sync_local_files(&params).expect("sync 2");
    assert_eq!(r2.refreshed, vec![PathBuf::from(".env.local")]);
    assert!(r2.kept_edited.is_empty());
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "API_KEY=v2\nPORT=3000\n"
    );

    // 3. User edits wt/.env.local -> modify main/.env.local to v3 -> wt/.env.local kept untouched
    fs::write(
        wt.join(".env.local"),
        "API_KEY=my-custom-override\nPORT=3000\n",
    )
    .expect("user edit");
    fs::write(repo.path.join(".env.local"), "API_KEY=v3\nPORT=3000\n").expect("write v3");

    let r3 = sync_local_files(&params).expect("sync 3");
    assert!(r3.refreshed.is_empty());
    assert_eq!(r3.kept_edited, vec![PathBuf::from(".env.local")]);
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "API_KEY=my-custom-override\nPORT=3000\n"
    );
}

#[test]
fn adopts_claude_copied_worktreeinclude_npmrc_matching_env_source() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".npmrc\n", "ignore npmrc");
    repo.commit_file(".worktreeinclude", ".npmrc\n", "include npmrc");
    let npmrc_body = "//npm.pkg.github.com/:_authToken=ghp_dev\n";
    fs::write(repo.path.join(".npmrc"), npmrc_body).expect("write main .npmrc");

    let wt = repo.add_worktree("wt-adopt", "feat/adopt");
    let gitdir = worktree_gitdir(&repo, &wt);

    // Simulate Claude Code pre-copying .npmrc into the worktree before Grove runs
    fs::write(wt.join(".npmrc"), npmrc_body).expect("pre-copy wt .npmrc");

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    };

    let report = sync_local_files(&params).expect("sync adopt");
    assert_eq!(report.adopted, vec![PathBuf::from(".npmrc")]);
    assert!(report.copied.is_empty());

    let sums: LocalSums =
        read_json(&gitdir.join("grove-local-sums.json")).expect("read grove-local-sums.json");
    let entry = sums.files.get(".npmrc").expect(".npmrc recorded in sums");
    assert!(!entry.synthesized);
}

#[test]
fn external_source_symlinks_require_allowlisted_root_and_apply_denylist() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");

    let ext_dir = TempDir::new().expect("ext dir");
    let allowed_target = ext_dir.path().join("dev.env");
    let blocked_target = ext_dir.path().join("production.env");
    fs::write(&allowed_target, "EXT_DEV=1\n").expect("write allowed ext target");
    fs::write(&blocked_target, "EXT_PROD=1\n").expect("write blocked ext target");

    symlink(&allowed_target, repo.path.join(".env.local")).expect("symlink allowed");
    symlink(&blocked_target, repo.path.join(".env.development")).expect("symlink blocked");

    let wt = repo.add_worktree("wt-symlink", "feat/symlink");
    let gitdir = worktree_gitdir(&repo, &wt);

    // 1. Rejected by default when allow_external_symlink_roots is empty
    let params_default = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    };
    let r1 = sync_local_files(&params_default).expect("sync default symlinks");
    assert!(r1.copied.is_empty());
    assert!(r1.skipped_symlinks.contains(&PathBuf::from(".env.local")));
    assert!(!wt.join(".env.local").exists());

    // 2. Allowed when under allow_external_symlink_roots, but target denylist still blocks production.env
    let params_allowed = EnvSyncParams {
        env_config: EnvConfig {
            allow_external_symlink_roots: vec![ext_dir.path().to_path_buf()],
            ..EnvConfig::default()
        },
        ..params_default
    };
    let r2 = sync_local_files(&params_allowed).expect("sync allowed symlinks");
    assert_eq!(r2.copied, vec![PathBuf::from(".env.local")]);
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "EXT_DEV=1\n"
    );
    assert!(!wt.join(".env.development").exists());
    assert!(r2
        .blocked
        .iter()
        .any(|(p, v)| p == Path::new(".env.development")
            && matches!(v, DenylistVerdict::BlockedImmutable(_))));

    // 3. Target symlink in worktree is refused fail-closed with SafetyRefusal
    let wt_target_link = repo.add_worktree("wt-target-link", "feat/target-link");
    let gitdir_link = worktree_gitdir(&repo, &wt_target_link);
    symlink(&allowed_target, wt_target_link.join(".env.local")).expect("target symlink");
    let params_target_link = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt_target_link,
        gitdir: gitdir_link,
        env_config: EnvConfig {
            allow_external_symlink_roots: vec![ext_dir.path().to_path_buf()],
            ..EnvConfig::default()
        },
    };
    let err = sync_local_files(&params_target_link).expect_err("must refuse target symlink");
    assert!(matches!(err, GroveError::SafetyRefusal(_)));
}

#[test]
fn secret_mode_0640_untracked_worktreeinclude_and_none_env_source() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        ".env*\n.worktreeinclude\nlocal.conf\n",
        "ignore env and local.conf",
    );
    fs::write(repo.path.join(".worktreeinclude"), "local.conf\n")
        .expect("write untracked .worktreeinclude");
    fs::write(repo.path.join(".env.local"), "SECRET=1\n").expect("write .env.local");
    fs::write(repo.path.join("local.conf"), "mode=dev\n").expect("write local.conf");

    let wt = repo.add_worktree("wt-modes", "feat/modes");
    let gitdir = worktree_gitdir(&repo, &wt);

    // None env_source is a clean no-op
    let none_report = sync_local_files(&EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: None,
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    })
    .expect("none env_source");
    assert_eq!(none_report, Default::default());

    // World-readable secret_mode fails closed
    let bad_mode_err = sync_local_files(&EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig {
            secret_mode: "0644".to_string(),
            ..EnvConfig::default()
        },
    })
    .expect_err("world-readable secret_mode must fail");
    assert!(matches!(bad_mode_err, GroveError::SafetyRefusal(_)));

    // secret_mode 0640 applies to secrets while untracked .worktreeinclude copies local.conf
    let report = sync_local_files(&EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig {
            secret_mode: "0640".to_string(),
            ..EnvConfig::default()
        },
    })
    .expect("sync 0640");

    assert!(report.copied.contains(&PathBuf::from(".env.local")));
    assert!(report.copied.contains(&PathBuf::from("local.conf")));
    let env_mode = fs::metadata(wt.join(".env.local"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(env_mode, 0o640);
}

/// A private (`0700`) source directory must not be recreated `0755` in the worktree when a
/// non-secret file under it is copied.
#[test]
fn copied_parent_directories_carry_the_source_directory_mode() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        ".worktreeinclude\nprivate/\nreadonly/\nouter/\n",
        "ignore private dirs",
    );
    fs::write(
        repo.path.join(".worktreeinclude"),
        "private/notes.conf\nreadonly/notes.conf\nouter/inner/notes.conf\n",
    )
    .expect("write .worktreeinclude");
    // An ancestor that is private while its child is open: the private mode must not be lost.
    let inner = repo.path.join("outer/inner");
    fs::create_dir_all(&inner).expect("mkdir outer/inner");
    fs::write(inner.join("notes.conf"), "mode=dev\n").expect("write outer notes.conf");
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o755)).expect("chmod inner");
    fs::set_permissions(repo.path.join("outer"), fs::Permissions::from_mode(0o700))
        .expect("chmod outer");
    let readonly = repo.path.join("readonly");
    fs::create_dir_all(&readonly).expect("mkdir readonly");
    fs::write(readonly.join("notes.conf"), "mode=dev\n").expect("write readonly notes.conf");
    fs::set_permissions(&readonly, fs::Permissions::from_mode(0o500)).expect("chmod readonly");
    let private = repo.path.join("private");
    fs::create_dir_all(&private).expect("mkdir private");
    fs::write(private.join("notes.conf"), "mode=dev\n").expect("write notes.conf");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).expect("chmod private");

    let wt = repo.add_worktree("wt-dirmode", "feat/dirmode");
    let gitdir = worktree_gitdir(&repo, &wt);
    let report = sync_local_files(&EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig::default(),
    });
    // Restore write access first so the temp dir cleans up even when the sync failed.
    fs::set_permissions(&readonly, fs::Permissions::from_mode(0o700)).expect("restore readonly");
    let report = report.expect("sync");

    // A source directory without owner write still yields a usable target directory.
    assert!(report
        .copied
        .contains(&PathBuf::from("readonly/notes.conf")));
    assert!(report.copied.contains(&PathBuf::from("private/notes.conf")));
    let dir_mode = fs::metadata(wt.join("private"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        dir_mode & 0o077,
        0,
        "created parent dir mode was {dir_mode:o}"
    );
    // Every ancestor keeps its own source mode, not only the immediate parent.
    assert!(report
        .copied
        .contains(&PathBuf::from("outer/inner/notes.conf")));
    let outer_mode = fs::metadata(wt.join("outer"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        outer_mode & 0o077,
        0,
        "outer ancestor mode was {outer_mode:o}"
    );
}

#[test]
fn synthesized_port_only_env_upgrades_when_unedited_and_keeps_user_edits() {
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");

    let wt = repo.add_worktree("wt-synth-upgrade", "feat/synth-upgrade");
    let gitdir = worktree_gitdir(&repo, &wt);

    // Pre-seed two synthesized port-only files in the worktree (simulating UNVERIFIED/UNTRUSTED_PR)
    fs::create_dir_all(wt.join("apps/edited")).expect("mkdir apps/edited");
    fs::write(
        wt.join(".env.local"),
        "# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n",
    )
    .expect("write unedited synth .env.local");
    fs::write(
        wt.join("apps/edited/.env.local"),
        "# >>> grove managed ports >>>\nPORT=3002\n# <<< grove managed ports <<<\n\nUSER_ADDED=yes\n",
    )
    .expect("write edited synth .env.local");

    let mut initial_sums = LocalSums {
        version: STATE_SCHEMA_VERSION,
        files: BTreeMap::new(),
    };
    initial_sums.files.insert(
        ".env.local".to_string(),
        LocalSumEntry {
            normalized_sha256: EMPTY_SHA256.to_string(),
            synthesized: true,
        },
    );
    initial_sums.files.insert(
        "apps/edited/.env.local".to_string(),
        LocalSumEntry {
            normalized_sha256: EMPTY_SHA256.to_string(),
            synthesized: true,
        },
    );
    write_json_atomic(&gitdir.join("grove-local-sums.json"), &initial_sums, 0o600)
        .expect("write initial sums");

    // Real source files exist in <env_source>
    fs::write(repo.path.join(".env.local"), "REAL_KEY=from-source\n")
        .expect("write src .env.local");
    fs::create_dir_all(repo.path.join("apps/edited")).expect("mkdir src apps/edited");
    fs::write(
        repo.path.join("apps/edited/.env.local"),
        "REAL_EDITED_KEY=from-source\n",
    )
    .expect("write src apps/edited/.env.local");

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gitdir.clone(),
        env_config: EnvConfig::default(),
    };

    let report = sync_local_files(&params).expect("sync synthesized upgrade");

    assert_eq!(report.refreshed, vec![PathBuf::from(".env.local")]);
    assert_eq!(
        report.kept_edited,
        vec![PathBuf::from("apps/edited/.env.local")]
    );
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        "REAL_KEY=from-source\n"
    );
    assert_eq!(
        fs::read_to_string(wt.join("apps/edited/.env.local")).unwrap(),
        "# >>> grove managed ports >>>\nPORT=3002\n# <<< grove managed ports <<<\n\nUSER_ADDED=yes\n"
    );

    let sums: LocalSums =
        read_json(&gitdir.join("grove-local-sums.json")).expect("read updated sums");
    let upgraded = sums.files.get(".env.local").expect(".env.local sum");
    assert!(!upgraded.synthesized);
    assert_ne!(upgraded.normalized_sha256, EMPTY_SHA256);

    let kept = sums
        .files
        .get("apps/edited/.env.local")
        .expect("apps/edited/.env.local sum");
    assert!(kept.synthesized);
}

#[test]
fn tracked_file_under_dynamic_route_bracket_path_is_not_copied() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");

    // Force-track a `.env.local` under a Next.js/SvelteKit dynamic route `apps/[id]/.env.local`
    let dynamic_rel = "apps/[id]/.env.local";
    let dynamic_abs = repo.path.join(dynamic_rel);
    fs::create_dir_all(dynamic_abs.parent().unwrap()).expect("mkdir apps/[id]");
    fs::write(&dynamic_abs, "TRACKED_DYNAMIC=v1\n").expect("write tracked dynamic env");
    repo.git(&["add", "-f", dynamic_rel]);
    repo.git(&["commit", "-m", "track dynamic route env"]);

    let wt = repo.add_worktree("wt-dynamic", "feat/dynamic");
    let gitdir = worktree_gitdir(&repo, &wt);

    // Modify the tracked file in <env_source> and also add an untracked sibling to ensure sync runs
    fs::write(&dynamic_abs, "MODIFIED_IN_SOURCE=v2\n").expect("modify source dynamic env");
    fs::write(repo.path.join(".env.local"), "UNTRACKED=1\n").expect("write untracked .env.local");

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig::default(),
    };

    let report = sync_local_files(&params).expect("sync with dynamic route");
    assert_eq!(report.copied, vec![PathBuf::from(".env.local")]);
    assert!(report.refreshed.is_empty());
    assert!(report.adopted.is_empty());
    assert!(report.kept_edited.is_empty());
    assert_eq!(
        fs::read_to_string(wt.join(dynamic_rel)).unwrap(),
        "TRACKED_DYNAMIC=v1\n"
    );
}

#[test]
fn allow_single_star_glob_does_not_cross_path_separators() {
    let cfg = EnvConfig {
        allow: vec!["apps/live-chat/*".to_string()],
        ..EnvConfig::default()
    };

    assert_eq!(
        check_denylist(Path::new("apps/live-chat/.env"), &cfg),
        DenylistVerdict::Allowed
    );
    assert!(matches!(
        check_denylist(Path::new("apps/live-chat/.env.production"), &cfg),
        DenylistVerdict::BlockedImmutable(_)
    ));
    assert!(matches!(
        check_denylist(Path::new("apps/live-chat/deploy/prod/.env"), &cfg),
        DenylistVerdict::BlockedOverridable(_)
    ));
}

#[test]
fn pruning_preserves_regular_file_named_build_and_prunes_nested_monorepo_vendor_bundle() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".gitignore",
        ".env*\nbuild\napps/api/vendor/bundle/\n",
        "ignore env, build file, and nested vendor/bundle",
    );
    repo.commit_file(".worktreeinclude", "build\n", "include build file");

    fs::write(repo.path.join("build"), "BUILD_FILE_CONTENT=1\n").expect("write build file");
    fs::create_dir_all(repo.path.join("apps/api/vendor/bundle")).expect("mkdir vendor/bundle");
    fs::write(
        repo.path.join("apps/api/vendor/bundle/.env.local"),
        "PRUNED=1\n",
    )
    .expect("write pruned nested env");

    let wt = repo.add_worktree("wt-prune-kind", "feat/prune-kind");
    let gitdir = worktree_gitdir(&repo, &wt);

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig::default(),
    };

    let report = sync_local_files(&params).expect("sync with build file and nested vendor/bundle");
    assert_eq!(report.copied, vec![PathBuf::from("build")]);
    assert_eq!(
        fs::read_to_string(wt.join("build")).unwrap(),
        "BUILD_FILE_CONTENT=1\n"
    );
    assert!(!wt.join("apps/api/vendor/bundle/.env.local").exists());
}

#[test]
fn external_symlink_with_non_secret_name_pointing_to_secret_uses_secret_mode() {
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "local.conf\n", "ignore local.conf");
    repo.commit_file(".worktreeinclude", "local.conf\n", "include local.conf");

    let ext_dir = TempDir::new().expect("ext dir");
    let ext_secret = ext_dir.path().join(".env.local");
    fs::write(&ext_secret, "EXT_SECRET=1\n").expect("write ext .env.local");
    fs::set_permissions(&ext_secret, fs::Permissions::from_mode(0o644)).expect("chmod ext");

    symlink(&ext_secret, repo.path.join("local.conf")).expect("symlink local.conf");

    let wt = repo.add_worktree("wt-ext-secret", "feat/ext-secret");
    let gitdir = worktree_gitdir(&repo, &wt);

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig {
            allow_external_symlink_roots: vec![ext_dir.path().to_path_buf()],
            ..EnvConfig::default()
        },
    };

    let report = sync_local_files(&params).expect("sync external secret symlink");
    assert_eq!(report.copied, vec![PathBuf::from("local.conf")]);
    assert_eq!(
        fs::read_to_string(wt.join("local.conf")).unwrap(),
        "EXT_SECRET=1\n"
    );
    let mode = fs::metadata(wt.join("local.conf"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected secret_mode 0o600 for secret target");
}

#[test]
fn normalize_env_bytes_preserves_trailing_lines_on_unclosed_port_block_and_crlf() {
    let unclosed_lf = b"# >>> grove managed ports >>>\nPORT=3001\nUSER_VAR=keep-me\n";
    assert_eq!(normalize_env_bytes(unclosed_lf), unclosed_lf);

    let unclosed_crlf = b"# >>> grove managed ports >>>\r\nPORT=3001\r\nUSER_VAR=keep-me\r\n";
    assert_eq!(normalize_env_bytes(unclosed_crlf), unclosed_crlf);

    let closed_crlf = b"# >>> grove managed ports >>>\r\nPORT=3001\r\n# <<< grove managed ports <<<\r\n\r\nAPI_KEY=secret\r\n# [grove-shadowed] PORT=3000\r\n";
    assert_eq!(
        normalize_env_bytes(closed_crlf),
        b"API_KEY=secret\r\nPORT=3000\r\n"
    );
}

#[test]
fn sync_local_files_hashes_non_dotenv_files_verbatim_even_with_port_block_markers() {
    use sha2::{Digest, Sha256};

    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "local-notes.txt\n", "ignore local-notes.txt");
    repo.commit_file(
        ".worktreeinclude",
        "local-notes.txt\n",
        "include local-notes.txt",
    );

    let raw_bytes =
        b"# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\nbody=keep\n";
    fs::write(repo.path.join("local-notes.txt"), raw_bytes).expect("write local-notes.txt");

    let wt = repo.add_worktree("wt-verbatim-hash", "feat/verbatim-hash");
    let gd = worktree_gitdir(&repo, &wt);

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gd.clone(),
        env_config: EnvConfig::default(),
    };
    let report = sync_local_files(&params).expect("initial sync");
    assert_eq!(report.copied, vec![PathBuf::from("local-notes.txt")]);

    let digest = Sha256::digest(raw_bytes);
    let mut expected_hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut expected_hex, "{b:02x}");
    }
    let normalized_digest = Sha256::digest(normalize_env_bytes(raw_bytes));
    let mut normalized_hex = String::with_capacity(normalized_digest.len() * 2);
    for b in normalized_digest {
        use std::fmt::Write as _;
        let _ = write!(&mut normalized_hex, "{b:02x}");
    }
    assert_ne!(
        expected_hex, normalized_hex,
        "test fixture must distinguish raw vs normalized hash"
    );

    let sums: LocalSums =
        read_json(&gd.join("grove-local-sums.json")).expect("read grove-local-sums.json");
    assert_eq!(
        sums.files
            .get("local-notes.txt")
            .map(|e| e.normalized_sha256.as_str()),
        Some(expected_hex.as_str()),
        "non-.env* file must be hashed verbatim without normalize_env_bytes"
    );

    // Editing inside the marker lines in the target must be detected as user-edited (`kept_edited`),
    // NOT silently overwritten when source changes.
    let edited_target =
        b"# >>> grove managed ports >>>\nPORT=9999\n# <<< grove managed ports <<<\nbody=keep\n";
    fs::write(wt.join("local-notes.txt"), edited_target).expect("edit target local-notes.txt");
    let updated_source =
        b"# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\nbody=changed\n";
    fs::write(repo.path.join("local-notes.txt"), updated_source)
        .expect("update source local-notes.txt");

    let report2 = sync_local_files(&params).expect("second sync");
    assert_eq!(report2.kept_edited, vec![PathBuf::from("local-notes.txt")]);
    assert_eq!(fs::read(wt.join("local-notes.txt")).unwrap(), edited_target);
}

#[test]
fn partial_env_sync_refresh_persists_completed_candidate_checksum_before_later_failure() {
    use sha2::{Digest, Sha256};

    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    fs::write(repo.path.join(".env.a"), "A=v1\n").expect("write .env.a v1");
    fs::write(repo.path.join(".env.z"), "Z=v1\n").expect("write .env.z v1");

    let wt = repo.add_worktree("wt-partial-sync", "feat/partial-sync");
    let gd = worktree_gitdir(&repo, &wt);

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gd.clone(),
        env_config: EnvConfig::default(),
    };

    // 1. Initial sync copies both .env.a and .env.z.
    let r1 = sync_local_files(&params).expect("initial sync");
    assert_eq!(
        r1.copied,
        vec![PathBuf::from(".env.a"), PathBuf::from(".env.z")]
    );

    // 2. Update both source files to v2, and poison wt/.env.z with a symlink so candidate 2 fails
    //    AFTER candidate 1 (.env.a) has been refreshed.
    fs::write(repo.path.join(".env.a"), "A=v2\n").expect("write .env.a v2");
    fs::write(repo.path.join(".env.z"), "Z=v2\n").expect("write .env.z v2");

    let ext_tmp = TempDir::new().expect("ext tmp");
    let ext_file = ext_tmp.path().join("target.env");
    fs::write(&ext_file, "EXT=1\n").expect("write ext file");
    fs::remove_file(wt.join(".env.z")).expect("remove wt .env.z");
    symlink(&ext_file, wt.join(".env.z")).expect("poison wt .env.z with symlink");

    let err = sync_local_files(&params).expect_err("second candidate symlink must fail");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for symlinked .env.z, got {err:?}"
    );

    // Candidate 1 was refreshed AND its v2 checksum was already persisted on disk!
    assert_eq!(fs::read_to_string(wt.join(".env.a")).unwrap(), "A=v2\n");
    let digest = Sha256::digest(b"A=v2\n");
    let mut expected_a_v2_hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut expected_a_v2_hex, "{b:02x}");
    }
    let sums_after_partial: LocalSums =
        read_json(&gd.join("grove-local-sums.json")).expect("read sums after partial refresh");
    assert_eq!(
        sums_after_partial
            .files
            .get(".env.a")
            .map(|e| e.normalized_sha256.as_str()),
        Some(expected_a_v2_hex.as_str()),
        "candidate 1's checksum must be persisted before candidate 2 fails"
    );

    // 3. Fix candidate 2 and advance .env.a to v3: retry must refresh .env.a (not misclassify as edited).
    fs::remove_file(wt.join(".env.z")).expect("remove symlink");
    fs::write(wt.join(".env.z"), "Z=v1\n").expect("restore wt .env.z v1");
    fs::write(repo.path.join(".env.a"), "A=v3\n").expect("write .env.a v3");

    let r3 = sync_local_files(&params).expect("retry sync");
    assert!(
        r3.kept_edited.is_empty(),
        "candidate 1 must not be misclassified as user-edited: {:?}",
        r3.kept_edited
    );
    assert_eq!(
        r3.refreshed,
        vec![PathBuf::from(".env.a"), PathBuf::from(".env.z")]
    );
    assert_eq!(fs::read_to_string(wt.join(".env.a")).unwrap(), "A=v3\n");
    assert_eq!(fs::read_to_string(wt.join(".env.z")).unwrap(), "Z=v2\n");
}

#[test]
fn normalize_env_bytes_respects_multiline_quoted_dotenv_values() {
    let original = concat!(
        "CERT=\"-----BEGIN CERT-----\n",
        "# [grove-shadowed] PORT=3000\n",
        "PORT=3000\n",
        "-----END CERT-----\"\n",
        "RAW='line1\n",
        "# [grove-shadowed] PORT=3000\n",
        "path\\'\n",
        "PORT=3000\n",
    );
    let patched = concat!(
        "# >>> grove managed ports >>>\n",
        "PORT=3001\n",
        "# <<< grove managed ports <<<\n\n",
        "CERT=\"-----BEGIN CERT-----\n",
        "# [grove-shadowed] PORT=3000\n",
        "PORT=3000\n",
        "-----END CERT-----\"\n",
        "RAW='line1\n",
        "# [grove-shadowed] PORT=3000\n",
        "path\\'\n",
        "# [grove-shadowed] PORT=3000\n",
    );
    assert_eq!(normalize_env_bytes(patched.as_bytes()), original.as_bytes());

    // Unquoted apostrophe before a shadowed assignment must still restore the shadowed line.
    let unquoted_orig = "A=Bob's\nPORT=3000\nB=Al's\n";
    let unquoted_patched = concat!(
        "# >>> grove managed ports >>>\n",
        "PORT=3001\n",
        "# <<< grove managed ports <<<\n\n",
        "A=Bob's\n",
        "# [grove-shadowed] PORT=3000\n",
        "B=Al's\n",
    );
    assert_eq!(
        normalize_env_bytes(unquoted_patched.as_bytes()),
        unquoted_orig.as_bytes()
    );
}

#[test]
fn normalize_env_bytes_and_sync_preserve_grove_markers_inside_quoted_values() {
    let original = concat!(
        "CERT=\"-----BEGIN CERT-----\n",
        "# >>> grove managed ports >>>\n",
        "INSIDE_DOUBLE=original\n",
        "# <<< grove managed ports <<<\n",
        "-----END CERT-----\"\n",
        "RAW='line1\n",
        "# >>> grove managed ports >>>\n",
        "INSIDE_SINGLE=original\n",
        "# <<< grove managed ports <<<\n",
        "line2'\n",
        "TMPL=`start\n",
        "# >>> grove managed ports >>>\n",
        "INSIDE_BACKTICK=original\n",
        "# <<< grove managed ports <<<\n",
        "end`\n",
        "PORT=3000\n",
    );
    let patched = format!(
        "# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n\n{}",
        original.replace("PORT=3000\n", "# [grove-shadowed] PORT=3000\n")
    );
    assert_eq!(normalize_env_bytes(patched.as_bytes()), original.as_bytes());

    // Editing between markers inside a quoted value must be detected as a user edit by sync_local_files.
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    fs::write(repo.path.join(".env.local"), original).expect("write source .env.local");

    let wt = repo.add_worktree("wt-quoted-markers", "feat/quoted-markers");
    let gitdir = worktree_gitdir(&repo, &wt);
    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir,
        env_config: EnvConfig::default(),
    };

    let r1 = sync_local_files(&params).expect("initial sync");
    assert_eq!(r1.copied, vec![PathBuf::from(".env.local")]);

    // Edit text between markers inside the double-quoted value in the target worktree.
    let user_edited = original.replace("INSIDE_DOUBLE=original", "INSIDE_DOUBLE=user-edit");
    fs::write(wt.join(".env.local"), &user_edited).expect("write user-edited target");
    // Advance source so sync attempts a refresh.
    let updated_src = original.replace("PORT=3000", "PORT=3000\nEXTRA=1");
    fs::write(repo.path.join(".env.local"), &updated_src).expect("write updated source");

    let r2 = sync_local_files(&params).expect("second sync");
    assert!(r2.refreshed.is_empty());
    assert_eq!(r2.kept_edited, vec![PathBuf::from(".env.local")]);
    assert_eq!(
        fs::read_to_string(wt.join(".env.local")).unwrap(),
        user_edited
    );
}

#[test]
fn pending_refresh_reconciles_interrupted_ledger_or_dir_sync_and_preserves_user_edits() {
    use sha2::{Digest, Sha256};

    let sha_hex = |bytes: &[u8]| -> String {
        let digest = Sha256::digest(normalize_env_bytes(bytes));
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    };

    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env");
    let v1 = b"API_KEY=v1\n";
    let v2 = b"API_KEY=v2\n";
    let v3 = b"API_KEY=v3\n";
    let v1_sha = sha_hex(v1);
    let v2_sha = sha_hex(v2);
    let v3_sha = sha_hex(v3);
    fs::write(repo.path.join(".env.local"), v1).expect("write v1");

    let wt = repo.add_worktree("wt-pending-recover", "feat/pending-recover");
    let gd = worktree_gitdir(&repo, &wt);
    let sums_path = gd.join("grove-local-sums.json");
    let pending_path = gd.join("grove-local-sums-pending.json");

    let params = EnvSyncParams {
        git: GitRunner::new(),
        trust_state: full_trust(),
        env_source: Some(repo.path.clone()),
        worktree_path: wt.clone(),
        gitdir: gd.clone(),
        env_config: EnvConfig::default(),
    };

    // Initial copy of v1 leaves no pending journal.
    let r1 = sync_local_files(&params).expect("initial sync");
    assert_eq!(r1.copied, vec![PathBuf::from(".env.local")]);
    assert!(!pending_path.exists());

    // Case 1: File published (v2), ledger NOT committed (still v1), pending records {old: v1, target: v2}.
    fs::write(repo.path.join(".env.local"), v2).expect("write source v2");
    fs::write(wt.join(".env.local"), v2).expect("simulate published target v2");
    let pending_v1_v2 = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "files": {
            ".env.local": {
                "old_normalized_sha256": v1_sha,
                "target_normalized_sha256": v2_sha,
            }
        }
    });
    fs::write(
        &pending_path,
        serde_json::to_string_pretty(&pending_v1_v2).unwrap(),
    )
    .expect("write pending v1->v2");

    let r2 = sync_local_files(&params).expect("retry after ledger-commit failure");
    assert_eq!(r2.refreshed, vec![PathBuf::from(".env.local")]);
    assert!(r2.kept_edited.is_empty());
    assert!(!pending_path.exists());
    let sums2: LocalSums = read_json(&sums_path).expect("read sums after case 1");
    assert_eq!(sums2.files[".env.local"].normalized_sha256, v2_sha);

    // Case 2: Ledger persisted (v3), directory sync failed so disk still has v2, pending records {old: v2, target: v3}.
    fs::write(repo.path.join(".env.local"), v3).expect("write source v3");
    fs::write(wt.join(".env.local"), v2).expect("simulate disk reverted to v2");
    let mut sums_v3 = sums2.clone();
    sums_v3.files.insert(
        ".env.local".to_string(),
        LocalSumEntry {
            normalized_sha256: v3_sha.clone(),
            synthesized: false,
        },
    );
    write_json_atomic(&sums_path, &sums_v3, 0o600).expect("persist v3 ledger");
    let pending_v2_v3 = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "files": {
            ".env.local": {
                "old_normalized_sha256": v2_sha,
                "target_normalized_sha256": v3_sha,
            }
        }
    });
    fs::write(
        &pending_path,
        serde_json::to_string_pretty(&pending_v2_v3).unwrap(),
    )
    .expect("write pending v2->v3");

    let r3 = sync_local_files(&params).expect("retry after dir-sync failure");
    assert_eq!(r3.refreshed, vec![PathBuf::from(".env.local")]);
    assert!(r3.kept_edited.is_empty());
    assert_eq!(fs::read(wt.join(".env.local")).unwrap(), v3);
    assert!(!pending_path.exists());
    let sums3: LocalSums = read_json(&sums_path).expect("read sums after case 2");
    assert_eq!(sums3.files[".env.local"].normalized_sha256, v3_sha);

    // Case 3: Pending record exists, but target has unrelated user edit -> must preserve as kept_edited!
    let v4 = b"API_KEY=v4\n";
    let v4_sha = sha_hex(v4);
    let user_edit = b"API_KEY=custom-user-value\n";
    fs::write(repo.path.join(".env.local"), v4).expect("write source v4");
    fs::write(wt.join(".env.local"), user_edit).expect("write user edit");
    let pending_v3_v4 = serde_json::json!({
        "version": STATE_SCHEMA_VERSION,
        "files": {
            ".env.local": {
                "old_normalized_sha256": v3_sha,
                "target_normalized_sha256": v4_sha,
            }
        }
    });
    fs::write(
        &pending_path,
        serde_json::to_string_pretty(&pending_v3_v4).unwrap(),
    )
    .expect("write pending v3->v4");

    let r4 = sync_local_files(&params).expect("retry with user edit");
    assert!(r4.refreshed.is_empty());
    assert_eq!(r4.kept_edited, vec![PathBuf::from(".env.local")]);
    assert_eq!(fs::read(wt.join(".env.local")).unwrap(), user_edit);
    assert!(!pending_path.exists());
}
