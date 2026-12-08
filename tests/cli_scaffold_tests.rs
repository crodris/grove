use assert_cmd::Command;
use grove::cli::{Cli, Command as GroveCommand};
use grove::exit::{ExitCode, GroveError};
use grove::{run, SCRUBBED_GIT_ENV_VARS};
use predicates::prelude::*;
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
fn scrub_list_has_all_18_vars_and_run_scrubs_them() {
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
        std::env::set_var(var, "contaminated");
    }

    let prev_grove_home = std::env::var_os("GROVE_HOME");
    let temp = TempDir::new().unwrap();
    std::env::set_var("GROVE_HOME", temp.path());
    let code = run(["grove", "skill"]);
    match prev_grove_home {
        Some(v) => std::env::set_var("GROVE_HOME", v),
        None => std::env::remove_var("GROVE_HOME"),
    }
    assert_eq!(code, ExitCode::Success);

    // Library entrypoint `grove::run` must preserve the host environment; binary startup
    // calls `grove::scrub_git_env()` explicitly.
    for var in expected {
        assert_eq!(
            std::env::var_os(var).as_deref(),
            Some(std::ffi::OsStr::new("contaminated")),
            "library entrypoint grove::run must not mutate host env var {var}"
        );
    }

    grove::scrub_git_env();
    for var in expected {
        assert!(
            std::env::var_os(var).is_none(),
            "env var {var} was not scrubbed by grove::scrub_git_env"
        );
    }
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
