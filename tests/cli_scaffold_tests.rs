use assert_cmd::Command;
use grove::cli::{Cli, Command as GroveCommand};
use grove::exit::{ExitCode, GroveError};
use grove::git::{GitMode, GitRunner};
use grove::{run, scrub_git_command_env, SCRUBBED_GIT_ENV_VARS};
use predicates::prelude::*;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use tempfile::TempDir;

#[test]
fn both_binaries_accept_grove_v2_and_report_version() {
    for bin in ["grove", "git-grove"] {
        Command::cargo_bin(bin)
            .unwrap()
            .args(["--grove-v2", "--version"])
            .assert()
            .success()
            .stdout(predicate::str::contains("2.0.0"));
    }
}

#[test]
fn exit_codes_match_spec_contract() {
    Command::cargo_bin("grove")
        .unwrap()
        .arg("--definitely-unknown-flag")
        .assert()
        .code(2);

    Command::cargo_bin("grove")
        .unwrap()
        .args([
            "--repo",
            "/nonexistent/grove-exit-code-test",
            "doctor",
            "--scan",
        ])
        .assert()
        .code(1);

    assert_eq!(ExitCode::Success as i32, 0);
    assert_eq!(ExitCode::Operational as i32, 1);
    assert_eq!(ExitCode::Usage as i32, 2);
    assert_eq!(ExitCode::SafetyRefusal as i32, 3);
    assert_eq!(ExitCode::TrustRefusal as i32, 10);

    assert_eq!(
        GroveError::Operational("op".into()).exit_code(),
        ExitCode::Operational
    );
    assert_eq!(GroveError::Usage("bad".into()).exit_code(), ExitCode::Usage);
    assert_eq!(
        GroveError::SafetyRefusal("unsafe".into()).exit_code(),
        ExitCode::SafetyRefusal
    );
    assert_eq!(
        GroveError::TrustRefusal("untrusted".into()).exit_code(),
        ExitCode::TrustRefusal
    );
}

#[test]
fn startup_scrubs_static_git_env_vars_and_warns_on_legacy_asif() {
    let temp = TempDir::new().unwrap();
    let legacy_asif = temp.path().join("legacy.asif");
    fs::write(&legacy_asif, b"dummy v1 image").unwrap();

    Command::cargo_bin("grove")
        .unwrap()
        .env("GROVE_HOME", temp.path())
        .env("GIT_DIR", "/nonexistent/git-dir")
        .env("GIT_WORK_TREE", "/nonexistent/work-tree")
        .env("GIT_QUARANTINE_PATH", "/nonexistent/quarantine")
        .env("GIT_REPLACE_REF_BASE", "refs/fake/")
        .arg("skill")
        .assert()
        .success()
        .stderr(predicate::str::contains(".asif"));

    assert!(
        legacy_asif.exists(),
        "legacy .asif file must not be deleted by startup notice"
    );
}

#[test]
fn scrub_list_has_all_18_vars_and_child_commands_scrub_them() {
    let expected = [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
        "GIT_SUPER_PREFIX",
        "GIT_GRAFT_FILE",
        "GIT_SHALLOW_FILE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_REPLACE_REF_BASE",
        "GIT_QUARANTINE_PATH",
    ];
    assert_eq!(SCRUBBED_GIT_ENV_VARS.len(), 18);
    for var in expected {
        assert!(
            SCRUBBED_GIT_ENV_VARS.contains(&var),
            "missing scrubbed env var {var}"
        );
    }

    // `scrub_git_command_env` removes all 18 vars from a child `Command` without
    // mutating the current process environment.
    let mut cmd = std::process::Command::new("/bin/sh");
    for var in expected {
        cmd.env(var, "contaminated");
    }
    scrub_git_command_env(&mut cmd);
    let envs: HashMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
    for var in expected {
        assert_eq!(
            envs.get(OsStr::new(var)),
            Some(&None),
            "scrub_git_command_env must clear {var} on child Command"
        );
    }
    let out = cmd.args(["-c", "env"]).output().expect("run sh -c env");
    assert!(out.status.success());
    let env_stdout = String::from_utf8_lossy(&out.stdout);
    for var in expected {
        let prefix = format!("{var}=");
        assert!(
            !env_stdout.lines().any(|l| l.starts_with(&prefix)),
            "child environment leaked scrubbed var {var}"
        );
    }

    // Both CLI binaries scrub all 18 Git env vars at single-threaded startup before
    // executing subcommands.
    let temp = TempDir::new().unwrap();
    for bin in ["grove", "git-grove"] {
        let mut bin_cmd = Command::cargo_bin(bin).unwrap();
        bin_cmd.env("GROVE_HOME", temp.path());
        for var in expected {
            bin_cmd.env(var, "/nonexistent/contaminated");
        }
        bin_cmd.arg("skill").assert().success();
    }

    // Library entrypoint `grove::run` works without exposing process-wide mutation.
    let code = run(["grove", "--version"]);
    assert_eq!(code, ExitCode::Success);

    // `GitRunner` runs cleanly on a real repository with its own scrubbed child Command.
    let repo_dir = temp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let git = GitRunner::new();
    let init = git
        .run_strs(GitMode::Mutating, &repo_dir, &["init", "-b", "main"])
        .expect("git init");
    assert!(init.status.success());
    let top = git
        .run_strs(
            GitMode::ReadOnly,
            &repo_dir,
            &["rev-parse", "--show-toplevel"],
        )
        .expect("git rev-parse");
    assert!(top.status.success());
    assert_eq!(
        fs::canonicalize(top.stdout_lossy().trim()).unwrap(),
        fs::canonicalize(&repo_dir).unwrap()
    );
}

#[test]
fn cli_parses_all_slice_1_subcommands() {
    use clap::CommandFactory;
    use clap::Parser;

    Cli::command().debug_assert();

    let parsed = Cli::try_parse_from(["grove", "--grove-v2", "--repo", "/tmp/r", "init", "--yes"])
        .expect("init should parse");
    assert!(parsed.grove_v2);
    assert_eq!(parsed.repo.as_deref(), Some(std::path::Path::new("/tmp/r")));
    assert!(matches!(parsed.command, GroveCommand::Init { yes: true }));

    let parsed = Cli::try_parse_from([
        "grove",
        "hydrate",
        "/tmp/wt",
        "--quiet",
        "--git-post-checkout",
        "aaa",
        "bbb",
        "1",
        "--session-start",
        "--trust",
        "--allow-dirty",
    ])
    .expect("hydrate should parse");
    assert!(matches!(parsed.command, GroveCommand::Hydrate { .. }));

    let parsed = Cli::try_parse_from(["grove", "new", "feat/x", "main", "--trust"])
        .expect("new should parse");
    assert!(matches!(parsed.command, GroveCommand::New { .. }));

    let parsed = Cli::try_parse_from([
        "grove",
        "run",
        "--path",
        "/tmp/wt",
        "--env-file",
        ".env.local",
        "--reallocate",
        "--",
        "pnpm",
        "dev",
        "--port",
        "{{PORT}}",
    ])
    .expect("run should parse");
    match parsed.command {
        GroveCommand::Run {
            path,
            env_file,
            reallocate,
            cmd,
        } => {
            assert_eq!(path.as_deref(), Some(std::path::Path::new("/tmp/wt")));
            assert_eq!(
                env_file.as_deref(),
                Some(std::path::Path::new(".env.local"))
            );
            assert!(reallocate);
            assert_eq!(cmd, vec!["pnpm", "dev", "--port", "{{PORT}}"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // Command after `--` can start with `-` flags
    let parsed = Cli::try_parse_from(["grove", "run", "--", "echo", "-n", "--flag"])
        .expect("run with hyphenated cmd args should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Run { ref cmd, .. } if cmd == &vec!["echo", "-n", "--flag"]
    ));

    let parsed = Cli::try_parse_from(["grove", "ports", "/tmp/wt", "--json", "--reallocate"])
        .expect("ports should parse");
    assert!(matches!(parsed.command, GroveCommand::Ports { .. }));

    // --json and --shell conflict
    assert!(Cli::try_parse_from(["grove", "ports", "--json", "--shell"]).is_err());

    let parsed = Cli::try_parse_from(["grove", "doctor", "--scan"]).expect("doctor should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Doctor { scan: true }
    ));

    let parsed = Cli::try_parse_from([
        "grove",
        "uninstall",
        "/tmp/repo",
        "--with-worktrees",
        "--purge-saved",
        "--global",
    ])
    .expect("uninstall should parse");
    assert!(matches!(parsed.command, GroveCommand::Uninstall { .. }));
}

#[test]
fn cli_parses_all_slice_2_subcommands() {
    use clap::CommandFactory;
    use clap::Parser;

    Cli::command().debug_assert();

    // grove ls --all --json --pr --size
    let parsed = Cli::try_parse_from(["grove", "ls", "--all", "--json", "--pr", "--size"])
        .expect("ls should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Ls {
            all: true,
            json: true,
            pr: true,
            size: true,
        }
    ));

    // grove sync with all non-conflicting flags
    let parsed = Cli::try_parse_from([
        "grove",
        "sync",
        "--dry-run",
        "--no-fetch",
        "--background",
        "--now",
        "--no-orphans",
        "--include-manual",
        "--stale-empty-hours",
        "48",
        "--orphan-idle-hours",
        "12",
    ])
    .expect("sync with --dry-run --no-fetch should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Sync {
            dry_run: true,
            fetch: false,
            no_fetch: true,
            background: true,
            now: true,
            no_orphans: true,
            include_manual: true,
            stale_empty_hours: Some(48),
            orphan_idle_hours: Some(12),
        }
    ));

    // grove sync --fetch
    let parsed = Cli::try_parse_from(["grove", "sync", "--fetch"]).expect("sync --fetch");
    assert!(matches!(
        parsed.command,
        GroveCommand::Sync {
            dry_run: false,
            fetch: true,
            no_fetch: false,
            ..
        }
    ));

    // --fetch conflicts with --no-fetch and --dry-run (§5.2, §6.2)
    assert!(Cli::try_parse_from(["grove", "sync", "--fetch", "--no-fetch"]).is_err());
    assert!(Cli::try_parse_from(["grove", "sync", "--dry-run", "--fetch"]).is_err());
    Command::cargo_bin("grove")
        .unwrap()
        .args(["sync", "--dry-run", "--fetch"])
        .assert()
        .code(2);

    // grove rm feat/x --force --allow-large-rescue --skip-special-files
    let parsed = Cli::try_parse_from([
        "grove",
        "rm",
        "feat/x",
        "--force",
        "--allow-large-rescue",
        "--skip-special-files",
    ])
    .expect("rm should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Rm {
            ref target,
            force: true,
            allow_large_rescue: true,
            skip_special_files: true,
        } if target == "feat/x"
    ));

    // grove restore listing with branch filter and --repo-id / --all-repos
    let parsed = Cli::try_parse_from(["grove", "restore", "feat/x", "--repo-id", "r1"])
        .expect("restore list should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            ref branch_filter,
            ref repo_id,
            all_repos: false,
            ..
        } if branch_filter.as_deref() == Some("feat/x") && repo_id.as_deref() == Some("r1")
    ));

    let parsed =
        Cli::try_parse_from(["grove", "restore", "--all-repos"]).expect("restore --all-repos");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            all_repos: true,
            ..
        }
    ));

    // grove restore --apply with all apply flags
    let parsed = Cli::try_parse_from([
        "grove",
        "restore",
        "--repo-id",
        "r1",
        "--apply",
        "snap1",
        "--path",
        "/tmp/r",
        "--branch",
        "rec",
        "--in-place",
        "--force",
        "--overwrite",
        "--with-nested",
    ])
    .expect("restore --apply should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            ref repo_id,
            ref apply,
            ref path,
            ref target_branch,
            in_place: true,
            force: true,
            overwrite: true,
            with_nested: true,
            ..
        } if repo_id.as_deref() == Some("r1")
            && apply.as_deref() == Some("snap1")
            && path.as_deref() == Some(std::path::Path::new("/tmp/r"))
            && target_branch.as_deref() == Some("rec")
    ));

    // grove restore --recover-quarantine with explicit id and --rollback
    let parsed = Cli::try_parse_from([
        "grove",
        "restore",
        "--recover-quarantine",
        "abc",
        "--rollback",
    ])
    .expect("restore --recover-quarantine abc --rollback should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            recover_quarantine: Some(Some(ref id)),
            rollback: true,
            finish: false,
            ..
        } if id == "abc"
    ));

    // grove restore --recover-quarantine without id and --finish
    let parsed = Cli::try_parse_from(["grove", "restore", "--recover-quarantine", "--finish"])
        .expect("restore --recover-quarantine --finish should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            recover_quarantine: Some(None),
            rollback: false,
            finish: true,
            ..
        }
    ));

    // grove restore --prune-older-than 14d
    let parsed = Cli::try_parse_from(["grove", "restore", "--prune-older-than", "14d"])
        .expect("restore --prune-older-than should parse");
    assert!(matches!(
        parsed.command,
        GroveCommand::Restore {
            prune_older_than: Some(ref dur),
            ..
        } if dur == "14d"
    ));

    // Conflicting restore flags
    assert!(Cli::try_parse_from([
        "grove",
        "restore",
        "--recover-quarantine",
        "abc",
        "--rollback",
        "--finish",
    ])
    .is_err());
    assert!(Cli::try_parse_from(["grove", "restore", "--repo-id", "r1", "--all-repos"]).is_err());
}
