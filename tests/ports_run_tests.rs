mod support;

use assert_cmd::Command;
use grove::config::{
    read_json, write_json_atomic, EnvConfig, GroveHome, LocalSumEntry, LocalSums, PortsConfig,
    QuarantineMode, QuarantinePhase, QuarantineRecord, RepoEnrollment, SlotsState, UserConfig,
    STATE_SCHEMA_VERSION,
};
use grove::env_sync::normalize_env_bytes;
use grove::exit::GroveError;
use grove::git::GitRunner;
use grove::locks::LockManager;
use grove::ports::{
    allocate_or_get_slot, append_claude_env_file, format_shell_exports, patch_managed_env_file,
    patch_worktree_env_files, reallocate_slot, substitute_argv_placeholders, validate_ports_config,
    validate_ports_files_against_env_config, ConflictsReport, SlotRequest, RESTRICTED_PORTS,
};
use grove::safe_fs::SafeRoot;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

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
fn validator_enforces_key_allowlist_url_schemes_and_restricted_ports() {
    // 1. Key allowlist & exclusion list rejections
    let rejected_keys = [
        "NODE_ENV",
        "RAILS_ENV",
        "NODE_OPTIONS",
        "PATH",
        "GROVE_AUTO_SYNC",
        "GROVE_PORT",
        "GIT_URL",
        "NPM_CONFIG_URL",
        "PNPM_PORT",
        "BUN_PORT",
        "YARN_PORT",
        "COREPACK_URL",
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "DOCKER_HOST",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "SSL_CA_BUNDLE",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_S3",
        "OPENAI_BASE_URL",
        "ANTHROPIC_BASE_URL",
        "LD_HOST",
        "DYLD_PORT",
        "ARBITRARY_CUSTOM_KEY",
    ];
    for key in rejected_keys {
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([(key.to_string(), 3000)]),
            files: BTreeMap::new(),
        };
        assert!(
            validate_ports_config(&cfg).is_err(),
            "expected key `{key}` in [ports.vars] to be rejected"
        );

        let cfg_file = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 3000)]),
            files: BTreeMap::from([(
                ".env.local".to_string(),
                BTreeMap::from([(key.to_string(), "{{PORT}}".to_string())]),
            )]),
        };
        assert!(
            validate_ports_config(&cfg_file).is_err(),
            "expected key `{key}` in [ports.files] to be rejected"
        );
    }

    // 2. Bad stride & port bounds
    let bad_stride = PortsConfig {
        base_stride: 0,
        vars: BTreeMap::from([("PORT".to_string(), 3000)]),
        files: BTreeMap::new(),
    };
    assert!(validate_ports_config(&bad_stride).is_err());

    let low_base = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 80)]),
        files: BTreeMap::new(),
    };
    assert!(validate_ports_config(&low_base).is_err());

    let overflow_derived = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 65535)]),
        files: BTreeMap::new(),
    };
    assert!(validate_ports_config(&overflow_derived).is_err());

    // 3. Disallowed URL schemes, host spoofing, missing placeholder, shell metachars
    let rejected_templates = [
        ("APP_URL", "file://localhost/etc/passwd"),
        ("APP_URL", "file://localhost/etc/passwd_{{GROVE_SLOT}}"),
        ("APP_URL", "http://localhost@evil.com:{{PORT}}"),
        ("APP_URL", "http://evil.com:{{PORT}}"),
        ("APP_URL", "http://127.0.0.2:{{PORT}}"),
        ("APP_URL", "http://0.0.0.0:{{PORT}}"),
        ("APP_URL", "http://user:pass@localhost:{{PORT}}"),
        ("APP_URL", "ftp://localhost:{{PORT}}"),
        ("APP_URL", "http://localhost:3000"), // missing {{VAR}}
        ("APP_URL", "http://localhost:{{UNKNOWN_VAR}}"),
        ("APP_URL", "http://localhost:{{PORT}}/$(whoami)"),
        ("APP_URL", "http://localhost:{{PORT}};id"),
        ("APP_URL", "http://localhost:{{PORT}} 'quoted'"),
        ("APP_URL", "http://localhost:{{PORT}}\nFOO=bar"),
    ];
    for (key, tmpl) in rejected_templates {
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 3000)]),
            files: BTreeMap::from([(
                ".env.local".to_string(),
                BTreeMap::from([(key.to_string(), tmpl.to_string())]),
            )]),
        };
        assert!(
            validate_ports_config(&cfg).is_err(),
            "expected template `{key}={tmpl}` to be rejected"
        );
    }

    // 4. Valid config: PGPORT, VITE_PORT, loopback URLs, static Postgres :5432 with {{GROVE_SLOT}}
    let valid_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([
            ("PORT".to_string(), 3000),
            ("VITE_PORT".to_string(), 5173),
            ("PGPORT".to_string(), 5500),
        ]),
        files: BTreeMap::from([(
            ".env.local".to_string(),
            BTreeMap::from([
                (
                    "NEXT_PUBLIC_APP_URL".to_string(),
                    "http://localhost:{{PORT}}".to_string(),
                ),
                (
                    "DATABASE_URL".to_string(),
                    "postgres://u:p@127.0.0.1:5432/app_{{GROVE_SLOT}}".to_string(),
                ),
                (
                    "WS_URL".to_string(),
                    "ws://[::1]:{{VITE_PORT}}/ws".to_string(),
                ),
                (
                    "REDIS_URI".to_string(),
                    "redis://user:pass@127.0.0.1:6379/{{GROVE_SLOT}}".to_string(),
                ),
                ("BIND_ADDR".to_string(), "127.0.0.1:{{PORT}}".to_string()),
                ("DB_SCHEMA".to_string(), "grove_{{GROVE_SLOT}}".to_string()),
            ]),
        )]),
    };
    validate_ports_config(&valid_cfg).expect("valid ports config must pass");

    // 5. Complete 19 WHATWG/Chromium restricted ports >= 1024 skipped independently of socket probes
    assert_eq!(RESTRICTED_PORTS.len(), 19);
    let expected_restricted: [u16; 19] = [
        1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
        6669, 6679, 6697, 10080,
    ];
    assert_eq!(RESTRICTED_PORTS, &expected_restricted);

    for &rp in RESTRICTED_PORTS {
        let (_home_tmp, home) = setup_grove_home();
        let repo = TestRepo::new_local("main");
        enroll_repo(&home, &repo, "restricted-test");
        let wt = repo.add_worktree("wt1", "feat/rp");
        let gitdir = worktree_gitdir(&wt);
        let locks = LockManager::from_home(&home);

        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), rp - 1)]),
            files: BTreeMap::new(),
        };
        let assignment = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "restricted-test".to_string(),
                gitdir,
                worktree_path: wt,
                ports_config: cfg,
                is_primary: false,
                lock_deadline: None,
            },
        )
        .expect("allocate slot skipping restricted port");

        assert!(
            !RESTRICTED_PORTS.contains(&assignment.vars["PORT"]),
            "allocator assigned restricted port {}",
            assignment.vars["PORT"]
        );
        assert_ne!(
            assignment.vars["PORT"], rp,
            "allocator failed to skip restricted port {rp}"
        );
        assert!(
            assignment.slot >= 2,
            "slot 1 would hit restricted port {rp}, expected slot >= 2, got {}",
            assignment.slot
        );
    }

    // 6. Static :5432 in DATABASE_URL is NOT claimed in slots.json and two worktrees don't collide
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    enroll_repo(&home, &repo, "static-pg-repo");
    let wt1 = repo.add_worktree("wt1", "feat/pg1");
    let wt2 = repo.add_worktree("wt2", "feat/pg2");
    let gd1 = worktree_gitdir(&wt1);
    let gd2 = worktree_gitdir(&wt2);
    let locks = LockManager::from_home(&home);

    let shared_pg_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 31000)]),
        files: BTreeMap::from([(
            ".env.local".to_string(),
            BTreeMap::from([(
                "DATABASE_URL".to_string(),
                "postgres://u:p@127.0.0.1:5432/app_{{GROVE_SLOT}}".to_string(),
            )]),
        )]),
    };

    let a1 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "static-pg-repo".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1,
            ports_config: shared_pg_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt1");

    let a2 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "static-pg-repo".to_string(),
            gitdir: gd2.clone(),
            worktree_path: wt2,
            ports_config: shared_pg_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt2");

    assert_ne!(a1.slot, a2.slot);
    assert!(!a1.ports.contains(&5432));
    assert!(!a2.ports.contains(&5432));
    assert_eq!(
        a1.rendered_files[".env.local"]["DATABASE_URL"],
        format!("postgres://u:p@127.0.0.1:5432/app_{}", a1.slot)
    );
    assert_eq!(
        a2.rendered_files[".env.local"]["DATABASE_URL"],
        format!("postgres://u:p@127.0.0.1:5432/app_{}", a2.slot)
    );

    let persisted: SlotsState = read_json(&home.slots_path()).expect("read slots.json");
    for entry in persisted.entries.values() {
        assert!(
            !entry.ports.contains(&5432),
            "static port 5432 must never be claimed in slots.json"
        );
    }
}

#[test]
fn patch_env_file_top_inserts_shadows_exports_uncomments_and_normalizes_empty() {
    let temp = TempDir::new().expect("tempdir");
    let root_path = canonical(temp.path());
    let root = SafeRoot::open(&root_path).expect("open SafeRoot");

    // 1. Existing file with `export PORT=3000` and `NEXTAUTH_URL`
    let initial = b"export PORT=3000\nNEXTAUTH_URL=http://localhost:${PORT}\nAPI_PORT=4000\n";
    let initial_sha = sha256_hex(initial);
    fs::write(root_path.join(".env.local"), initial).expect("write initial .env.local");

    let vars_1 = BTreeMap::from([("PORT".to_string(), "3001".to_string())]);
    let out1 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_1, 0o600)
        .expect("patch existing .env.local");
    assert!(!out1.created_new);
    assert!(out1.changed);
    assert_eq!(out1.normalized_sha256, initial_sha);

    let patched_1 = fs::read_to_string(root_path.join(".env.local")).expect("read patched");
    assert!(
        patched_1.starts_with(
            "# >>> grove managed ports >>>\nPORT=3001\n# <<< grove managed ports <<<\n"
        ),
        "expected top-inserted managed block, got:\n{patched_1}"
    );
    assert!(
        patched_1.contains("# [grove-shadowed] export PORT=3000\n"),
        "expected export PORT=3000 to be shadowed, got:\n{patched_1}"
    );
    assert!(patched_1.contains("NEXTAUTH_URL=http://localhost:${PORT}\n"));
    assert!(patched_1.contains("API_PORT=4000\n"));
    assert_eq!(normalize_env_bytes(patched_1.as_bytes()), initial);

    // 2. Removing PORT from managed set and managing API_PORT restores `export PORT=3000` and shadows `API_PORT=4000`
    let vars_2 = BTreeMap::from([("API_PORT".to_string(), "4001".to_string())]);
    let out2 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_2, 0o600)
        .expect("re-patch with different key");
    assert!(out2.changed);
    assert_eq!(out2.normalized_sha256, initial_sha);

    let patched_2 = fs::read_to_string(root_path.join(".env.local")).expect("read re-patched");
    assert!(
        patched_2.contains("\nexport PORT=3000\n"),
        "expected export PORT=3000 to be uncommented, got:\n{patched_2}"
    );
    assert!(
        !patched_2.contains("# [grove-shadowed] export PORT=3000"),
        "PORT must no longer be shadowed"
    );
    assert!(
        patched_2.contains("# [grove-shadowed] API_PORT=4000\n"),
        "expected API_PORT=4000 to be shadowed, got:\n{patched_2}"
    );
    assert_eq!(normalize_env_bytes(patched_2.as_bytes()), initial);

    // 3. Patching a missing file produces synthesized port-only file normalizing to sha256("")
    let synth_vars = BTreeMap::from([("PORT".to_string(), "3005".to_string())]);
    let synth_out = patch_managed_env_file(&root, Path::new(".env.synth"), &synth_vars, 0o600)
        .expect("patch missing file");
    assert!(synth_out.created_new);
    assert!(synth_out.changed);
    assert_eq!(synth_out.normalized_sha256, EMPTY_SHA256);

    let synth_bytes = fs::read(root_path.join(".env.synth")).expect("read synth");
    assert!(normalize_env_bytes(&synth_bytes).is_empty());
    let synth_mode = fs::metadata(root_path.join(".env.synth"))
        .expect("stat synth")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(synth_mode, 0o600);
}

#[test]
fn grove_run_clears_stale_claude_env_keys_preserves_path_and_substitutes_argv() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "**/.env.local\n", "ignore .env.local");
    repo.commit_file(
        ".grove.toml",
        r#"
version = 1

[ports]
base_stride = 1

[ports.vars]
PORT = 32000
API_PORT = 33000

[ports.files."apps/api/.env.local"]
PORT = "{{API_PORT}}"
API_URL = "http://localhost:{{API_PORT}}"
"#,
        "add .grove.toml",
    );
    enroll_repo(&home, &repo, "run-test-repo");

    let wt_a = repo.add_worktree("wt-a", "feat/a");
    let wt_b = repo.add_worktree("wt-b", "feat/b");
    fs::create_dir_all(wt_b.join("apps/api/src")).expect("create subdir");

    let locks = LockManager::from_home(&home);
    let wt_b_gd = worktree_gitdir(&wt_b);
    let wt_b_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 32000), ("API_PORT".to_string(), 33000)]),
        files: BTreeMap::from([(
            "apps/api/.env.local".to_string(),
            BTreeMap::from([
                ("PORT".to_string(), "{{API_PORT}}".to_string()),
                (
                    "API_URL".to_string(),
                    "http://localhost:{{API_PORT}}".to_string(),
                ),
            ]),
        )]),
    };
    let assigned_b = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "run-test-repo".to_string(),
            gitdir: wt_b_gd,
            worktree_path: wt_b.clone(),
            ports_config: wt_b_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate wtB slot");

    let wt_b_port = assigned_b.vars["PORT"].to_string();
    let wt_b_api_port = assigned_b.vars["API_PORT"].to_string();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let custom_path = format!("/repo/bin:{orig_path}");

    // 1. Stale CLAUDE_ENV_FILE keys from wtA cleared, PATH preserved, root PORT not overridden by subdir
    let out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_b)
        .env("GROVE_HOME", &home.root)
        .env("GROVE_WORKTREE", &wt_a)
        .env("GROVE_EXPORTED_KEYS", "PORT,VITE_PORT")
        .env("PORT", "3001")
        .env("VITE_PORT", "5174")
        .env("PATH", &custom_path)
        .args(["run", "--", "env"])
        .output()
        .expect("run grove run -- env");

    assert!(
        out.status.success(),
        "grove run -- env failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let env_map: BTreeMap<String, String> = stdout
        .lines()
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();

    assert!(
        !env_map.contains_key("VITE_PORT"),
        "stale VITE_PORT from wtA must be unset in wtB, env={env_map:?}"
    );
    assert_eq!(
        env_map.get("PORT").map(String::as_str),
        Some(wt_b_port.as_str()),
        "root PORT must be wtB's root PORT (not subdir-scoped API_PORT)"
    );
    assert_eq!(
        env_map.get("GROVE_WORKTREE").map(String::as_str),
        Some(wt_b.to_str().unwrap())
    );
    assert_eq!(
        env_map.get("GROVE_SLOT").map(String::as_str),
        Some(assigned_b.slot.to_string().as_str())
    );
    assert!(
        env_map
            .get("PATH")
            .is_some_and(|p| p.starts_with("/repo/bin:")),
        "caller PATH must preserve /repo/bin"
    );

    // 2. Running from subdir `apps/api/src` auto-matches `apps/api/.env.local`
    let sub_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(wt_b.join("apps/api/src"))
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run from subdir");
    assert!(sub_out.status.success());
    let sub_stdout = String::from_utf8_lossy(&sub_out.stdout);
    assert!(
        sub_stdout.contains(&format!("PORT={wt_b_api_port}\n")),
        "expected subdir PORT={wt_b_api_port}, got:\n{sub_stdout}"
    );
    assert!(
        sub_stdout.contains(&format!("API_URL=http://localhost:{wt_b_api_port}\n")),
        "expected subdir API_URL, got:\n{sub_stdout}"
    );

    // 3. Running from repo root WITH `--env-file apps/api/.env.local` applies that file's overrides
    let ef_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_b)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--env-file", "apps/api/.env.local", "--", "env"])
        .output()
        .expect("run with --env-file");
    assert!(ef_out.status.success());
    let ef_stdout = String::from_utf8_lossy(&ef_out.stdout);
    assert!(ef_stdout.contains(&format!("PORT={wt_b_api_port}\n")));

    // 4. Argv placeholder substitution (`{{PORT}}`, escaped `{{{PORT}}}`, unknown `{{FOO}}`)
    let echo_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_b)
        .env("GROVE_HOME", &home.root)
        .args([
            "run",
            "--",
            "echo",
            "--port",
            "{{PORT}}",
            "{{{PORT}}}",
            "{{UNKNOWN_KEY}}",
        ])
        .output()
        .expect("run echo with placeholders");
    assert!(echo_out.status.success());
    let echo_stdout = String::from_utf8_lossy(&echo_out.stdout);
    assert_eq!(
        echo_stdout.trim(),
        format!("--port {wt_b_port} {{{{PORT}}}} {{{{UNKNOWN_KEY}}}}")
    );
}

#[test]
fn grove_ports_is_strictly_readonly_in_chmod_500_sandbox() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "**/.env.local\n", "ignore .env.local");
    repo.commit_file(
        ".grove.toml",
        r#"
version = 1

[ports]
base_stride = 1

[ports.vars]
PORT = 34000
VITE_PORT = 35000
"#,
        "add .grove.toml",
    );
    enroll_repo(&home, &repo, "ro-sandbox-repo");
    let wt = repo.add_worktree("wt-ro", "feat/ro");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);

    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([
            ("PORT".to_string(), 34000),
            ("VITE_PORT".to_string(), 35000),
        ]),
        files: BTreeMap::new(),
    };
    let assigned = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "ro-sandbox-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate slot before locking down sandbox");

    let index_path = gd.join("index");
    let index_mtime_before = fs::metadata(&index_path)
        .expect("stat index")
        .modified()
        .unwrap();

    // Lock down both $GROVE_HOME and .git (common dir containing worktrees/<name>) to chmod -R a-w (0500/0400)
    let _ro_home = ReadOnlyGuard::make_readonly_recursive(&home.root);
    let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

    // 1. `grove ports --json` succeeds with zero writes
    let json_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json");
    assert!(
        json_out.status.success(),
        "grove ports --json failed in chmod a-w sandbox: stderr={}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid JSON output");
    assert_eq!(parsed["slot"].as_u64(), Some(u64::from(assigned.slot)));
    assert_eq!(
        parsed["vars"]["PORT"].as_u64(),
        Some(u64::from(assigned.vars["PORT"]))
    );
    assert_eq!(
        parsed["vars"]["VITE_PORT"].as_u64(),
        Some(u64::from(assigned.vars["VITE_PORT"]))
    );

    // 2. `grove ports --shell` succeeds and outputs strictly POSIX single-quoted exports
    let shell_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .output()
        .expect("run grove ports --shell");
    assert!(
        shell_out.status.success(),
        "grove ports --shell failed in chmod a-w sandbox: stderr={}",
        String::from_utf8_lossy(&shell_out.stderr)
    );
    let shell_str = String::from_utf8_lossy(&shell_out.stdout);
    assert!(shell_str.contains(&format!("export GROVE_WORKTREE='{}'\n", wt.display())));
    assert!(shell_str.contains("export GROVE_EXPORTED_KEYS='PORT,VITE_PORT'\n"));
    assert!(shell_str.contains(&format!("export GROVE_SLOT='{}'\n", assigned.slot)));
    assert!(shell_str.contains(&format!("export PORT='{}'\n", assigned.vars["PORT"])));
    assert!(shell_str.contains(&format!(
        "export VITE_PORT='{}'\n",
        assigned.vars["VITE_PORT"]
    )));

    let index_mtime_after = fs::metadata(&index_path)
        .expect("stat index after")
        .modified()
        .unwrap();
    assert_eq!(
        index_mtime_before, index_mtime_after,
        "read-only grove ports must not refresh git index"
    );
}

#[test]
fn reallocate_preserves_live_previous_ports_and_repatches_env_files() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "**/.env.local\n", "ignore .env.local");
    repo.commit_file(".gitignore", ".env.local\n", "ignore .env.local");
    enroll_repo(&home, &repo, "realloc-repo");

    let wt1 = repo.add_worktree("wt1", "feat/r1");
    let wt2 = repo.add_worktree("wt2", "feat/r2");
    let gd1 = worktree_gitdir(&wt1);
    let gd2 = worktree_gitdir(&wt2);
    let locks = LockManager::from_home(&home);

    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 36000)]),
        files: BTreeMap::new(),
    };

    let a1 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "realloc-repo".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt1");
    let old_port = a1.vars["PORT"];

    // Hold the old port with a live loopback listener
    let listener = TcpListener::bind(("127.0.0.1", old_port)).expect("bind live port");

    // Re-calling allocate_or_get_slot for wt1 skips probing its own owned port -> keeps same slot
    let same = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "realloc-repo".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("re-get own slot while bound");
    assert_eq!(same.slot, a1.slot);

    // Reallocate wt1 while listener is still active
    let git = GitRunner::new();
    let reallocated = reallocate_slot(
        &home,
        &locks,
        &git,
        &SlotRequest {
            repo_id: "realloc-repo".to_string(),
            gitdir: gd1.clone(),
            worktree_path: wt1.clone(),
            ports_config: cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
        &EnvConfig::default(),
    )
    .expect("reallocate wt1");

    assert_ne!(reallocated.slot, a1.slot);
    assert!(
        reallocated.previous_ports.contains(&old_port),
        "live old port {old_port} must move to previous_ports: {:?}",
        reallocated.previous_ports
    );

    // .env.local must be re-patched with the new port and recorded in grove-local-sums.json
    let env_content = fs::read_to_string(wt1.join(".env.local")).expect("read patched .env.local");
    assert!(env_content.contains(&format!("PORT={}\n", reallocated.vars["PORT"])));
    let sums: LocalSums = read_json(&gd1.join("grove-local-sums.json")).expect("read local sums");
    let sum_entry = sums.files.get(".env.local").expect(".env.local recorded");
    assert!(sum_entry.synthesized);
    assert_eq!(sum_entry.normalized_sha256, EMPTY_SHA256);

    // Allocating wt2 must skip both wt1's new port AND wt1's live previous_ports
    let a2 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "realloc-repo".to_string(),
            gitdir: gd2,
            worktree_path: wt2,
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt2");
    assert_ne!(a2.vars["PORT"], old_port);
    assert_ne!(a2.vars["PORT"], reallocated.vars["PORT"]);

    drop(listener);
}

#[test]
fn shell_exports_and_argv_placeholder_edge_cases() {
    // POSIX single-quoting of path containing single quote and shell metachars
    let tricky_wt = Path::new("/tmp/it's a $(whoami) `dir`");
    let vars = BTreeMap::from([
        ("GROVE_SLOT".to_string(), "3".to_string()),
        ("PORT".to_string(), "3003".to_string()),
        (
            "NEXT_PUBLIC_APP_URL".to_string(),
            "http://localhost:3003".to_string(),
        ),
    ]);
    let exported = format_shell_exports(tricky_wt, &vars).expect("format exports");
    assert!(exported.contains("export GROVE_WORKTREE='/tmp/it'\\''s a $(whoami) `dir`'\n"));
    assert!(exported.contains("export GROVE_EXPORTED_KEYS='NEXT_PUBLIC_APP_URL,PORT'\n"));
    assert!(exported.contains("export GROVE_SLOT='3'\n"));
    assert!(exported.contains("export NEXT_PUBLIC_APP_URL='http://localhost:3003'\n"));
    assert!(exported.contains("export PORT='3003'\n"));

    // Rejects unsafe key and newline in value
    let bad_key = BTreeMap::from([("NODE_ENV".to_string(), "production".to_string())]);
    assert!(format_shell_exports(Path::new("/tmp/wt"), &bad_key).is_err());

    let bad_val = BTreeMap::from([("PORT".to_string(), "3001\nrm -rf /".to_string())]);
    assert!(format_shell_exports(Path::new("/tmp/wt"), &bad_val).is_err());

    // Argv substitution: known keys, escaped triple braces, unknown keys, no double substitution
    let subst_vars = BTreeMap::from([
        ("PORT".to_string(), "3007".to_string()),
        ("A".to_string(), "{{PORT}}".to_string()),
    ]);
    let args: Vec<OsString> = [
        "--port",
        "{{PORT}}",
        "{{{PORT}}}",
        "{{UNKNOWN}}",
        "http://localhost:{{PORT}}/{{{PORT}}}",
        "{{A}}",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let rendered = substitute_argv_placeholders(&args, &subst_vars);
    let rendered_strs: Vec<String> = rendered
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        rendered_strs,
        vec![
            "--port",
            "3007",
            "{{PORT}}",
            "{{UNKNOWN}}",
            "http://localhost:3007/{{PORT}}",
            "{{PORT}}", // single pass: {{A}} -> {{PORT}}, NOT 3007
        ]
    );
}

#[test]
fn slot_pruning_preserves_locked_and_quarantined_entries_while_reclaiming_dead_ones() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    enroll_repo(&home, &repo, "prune-repo");

    let wt_alive = repo.add_worktree("wt-alive", "feat/alive");
    let wt_dead = repo.add_worktree("wt-dead", "feat/dead");
    let wt_locked = repo.add_worktree("wt-locked", "feat/locked");
    let wt_quar = repo.add_worktree("wt-quar", "feat/quar");
    let wt_new = repo.add_worktree("wt-new", "feat/new");

    let gd_alive = worktree_gitdir(&wt_alive);
    let gd_dead = worktree_gitdir(&wt_dead);
    let gd_locked = worktree_gitdir(&wt_locked);
    let gd_quar = worktree_gitdir(&wt_quar);
    let gd_new = worktree_gitdir(&wt_new);

    let locks = LockManager::from_home(&home);
    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 37000)]),
        files: BTreeMap::new(),
    };

    for (gd, wt) in [
        (&gd_alive, &wt_alive),
        (&gd_dead, &wt_dead),
        (&gd_locked, &wt_locked),
        (&gd_quar, &wt_quar),
    ] {
        allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "prune-repo".to_string(),
                gitdir: gd.clone(),
                worktree_path: wt.clone(),
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
        )
        .expect("initial slot alloc");
    }

    // Remove directories for dead, locked, and quarantined worktrees
    fs::remove_dir_all(&wt_dead).expect("rm wt_dead");
    fs::remove_dir_all(&wt_locked).expect("rm wt_locked");
    fs::remove_dir_all(&wt_quar).expect("rm wt_quar");

    // Mark wt_locked with `<gitdir>/locked`
    fs::write(gd_locked.join("locked"), "in-use\n").expect("write locked");

    // Mark wt_quar with `$GROVE_HOME/quarantine/prune-repo/<wt-hash>.json`
    let quar_hash = &sha256_hex(gd_quar.to_str().unwrap().as_bytes())[..16];
    let quar_dir = home.quarantine_repo_dir("prune-repo").expect("q dir");
    fs::create_dir_all(&quar_dir).expect("mkdir quarantine");
    let quar_record = QuarantineRecord {
        version: STATE_SCHEMA_VERSION,
        repo_id: "prune-repo".to_string(),
        original_path: wt_quar.to_str().unwrap().to_string(),
        quarantine_path: wt_quar
            .parent()
            .unwrap()
            .join(".grove-quarantine-100-abcdef")
            .to_str()
            .unwrap()
            .to_string(),
        gitdir: gd_quar.to_str().unwrap().to_string(),
        admin_backup_dir: home
            .quarantine_admin_backup_dir("prune-repo", quar_hash)
            .expect("admin backup dir")
            .to_str()
            .unwrap()
            .to_string(),
        was_already_locked: false,
        mode: QuarantineMode::Rm,
        phase: QuarantinePhase::Quarantined,
        snapshot_id: None,
        pid: 100,
        started_at_os: "1733600000:0".to_string(),
    };
    write_json_atomic(
        &home
            .quarantine_record_path("prune-repo", quar_hash)
            .expect("q path"),
        &quar_record,
        0o600,
    )
    .expect("write quarantine record");

    // Allocating wt_new should prune ONLY wt_dead (slot 2) and preserve wt_alive, wt_locked, wt_quar
    let a_new = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "prune-repo".to_string(),
            gitdir: gd_new,
            worktree_path: wt_new,
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt_new");

    assert_eq!(a_new.slot, 2, "dead slot 2 should be reclaimed");
    let persisted: SlotsState = read_json(&home.slots_path()).expect("read slots.json");
    assert!(persisted.entries.contains_key(gd_alive.to_str().unwrap()));
    assert!(!persisted.entries.contains_key(gd_dead.to_str().unwrap()));
    assert!(persisted.entries.contains_key(gd_locked.to_str().unwrap()));
    assert!(persisted.entries.contains_key(gd_quar.to_str().unwrap()));
}

#[test]
fn primary_checkout_slot0_base_collision_conflicts_untrusted_pr_and_exit_code() {
    // 1. ConflictsReport::UnavailableSandbox serializes per §6.5
    assert_eq!(
        ConflictsReport::UnavailableSandbox.to_json_value(),
        serde_json::json!("unavailable (sandbox)")
    );

    // 2. Slot-0 base port collision avoidance (PORT=38000, API_PORT=38001, stride=1 -> slot 1 skipped)
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "**/.env.local\n", "ignore .env.local");
    repo.commit_file(".gitignore", ".env.local\n", "ignore .env.local");
    repo.commit_file(
        ".grove.toml",
        r#"
version = 1

[ports]
base_stride = 1

[ports.vars]
PORT = 38000
API_PORT = 38001
"#,
        "add .grove.toml",
    );
    enroll_repo(&home, &repo, "edge-cases-repo");

    // Primary checkout gets slot 0 without creating slots.json
    let main_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json on main");
    assert!(main_out.status.success());
    let main_json: serde_json::Value =
        serde_json::from_slice(&main_out.stdout).expect("parse main json");
    assert_eq!(main_json["slot"].as_u64(), Some(0));
    assert_eq!(main_json["vars"]["PORT"].as_u64(), Some(38000));
    assert_eq!(main_json["vars"]["API_PORT"].as_u64(), Some(38001));
    assert!(
        !home.slots_path().exists(),
        "primary checkout must not write slots.json"
    );

    // Linked worktree skips slot 1 (PORT=38001 collides with slot-0 API_PORT=38001) and gets slot 2
    let wt = repo.add_worktree("wt-edge", "feat/edge");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 38000), ("API_PORT".to_string(), 38001)]),
        files: BTreeMap::new(),
    };
    let a = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "edge-cases-repo".to_string(),
            gitdir: gd,
            worktree_path: wt.clone(),
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate avoiding slot-0 base overlap");
    assert_eq!(a.slot, 2);
    assert_eq!(a.vars["PORT"], 38002);
    assert_eq!(a.vars["API_PORT"], 38003);

    // 3. External conflict reported by `grove ports --json` and resolved by `grove ports --reallocate --json`
    let listener = TcpListener::bind(("127.0.0.1", a.vars["PORT"])).expect("bind conflict");
    let conflict_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json with conflict");
    assert!(conflict_out.status.success());
    let conflict_json: serde_json::Value =
        serde_json::from_slice(&conflict_out.stdout).expect("parse conflict json");
    let conflicts_arr = conflict_json["conflicts"]
        .as_array()
        .expect("conflicts should be array");
    assert!(
        conflicts_arr
            .iter()
            .any(|c| c["var"] == "PORT" && c["port"] == a.vars["PORT"]),
        "expected external conflict on PORT={}, got {conflict_json}",
        a.vars["PORT"]
    );

    let realloc_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--reallocate", "--json"])
        .output()
        .expect("run grove ports --reallocate --json");
    assert!(realloc_out.status.success());
    let realloc_json: serde_json::Value =
        serde_json::from_slice(&realloc_out.stdout).expect("parse realloc json");
    assert_ne!(realloc_json["slot"].as_u64(), Some(u64::from(a.slot)));
    assert!(realloc_json["previous_ports"]
        .as_array()
        .expect("previous_ports array")
        .iter()
        .any(|p| p.as_u64() == Some(u64::from(a.vars["PORT"]))));
    drop(listener);

    // 4. Direct exec exit code propagation in `grove run`
    let exit_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "/bin/sh", "-c", "exit 42"])
        .output()
        .expect("run child with exit 42");
    assert_eq!(exit_out.status.code(), Some(42));

    // 5. Untrusted PR's `.grove.toml` is ignored in favor of `<baseline>:.grove.toml`
    let wt_pr = repo.add_worktree("wt-pr", "pr-99");
    repo.git(&["config", "branch.pr-99.github-pr-owner-number", "fork#99"]);
    fs::write(
        wt_pr.join(".grove.toml"),
        "version = 1\n[ports.vars]\nPORT = 49000\n",
    )
    .expect("write PR .grove.toml");
    git_ok(&wt_pr, &["add", ".grove.toml"]);
    git_ok(&wt_pr, &["commit", "-m", "untrusted PR port override"]);

    let pr_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt_pr)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run grove run on untrusted PR");
    assert!(
        pr_out.status.success(),
        "grove run on untrusted PR failed: {}",
        String::from_utf8_lossy(&pr_out.stderr)
    );
    let pr_stdout = String::from_utf8_lossy(&pr_out.stdout);
    let pr_port: u16 = pr_stdout
        .lines()
        .find_map(|l| l.strip_prefix("PORT="))
        .expect("PORT present")
        .parse()
        .expect("PORT numeric");
    assert!(
        (38000..39000).contains(&pr_port),
        "untrusted PR must use baseline .grove.toml (38000+slot), not PR's 49000; got {pr_port}"
    );
}

#[test]
fn patch_managed_env_file_is_idempotent_and_never_double_shadows() {
    let temp = TempDir::new().expect("tempdir");
    let root_path = canonical(temp.path());
    let root = SafeRoot::open(&root_path).expect("open SafeRoot");

    let initial = b"export PORT=3000\nOTHER=1\n";
    fs::write(root_path.join(".env.local"), initial).expect("write initial");

    let vars_1 = BTreeMap::from([("PORT".to_string(), "3001".to_string())]);
    let o1 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_1, 0o600).unwrap();
    assert!(o1.changed);

    // Second identical call is a no-op
    let o2 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_1, 0o600).unwrap();
    assert!(!o2.changed);

    // Updating port value keeps single `# [grove-shadowed] ` prefix
    let vars_2 = BTreeMap::from([("PORT".to_string(), "3002".to_string())]);
    let o3 = patch_managed_env_file(&root, Path::new(".env.local"), &vars_2, 0o600).unwrap();
    assert!(o3.changed);
    let text = fs::read_to_string(root_path.join(".env.local")).unwrap();
    assert!(text.contains("# [grove-shadowed] export PORT=3000\n"));
    assert!(!text.contains("# [grove-shadowed] # [grove-shadowed]"));
    assert_eq!(normalize_env_bytes(text.as_bytes()), initial);
}

#[test]
fn ports_files_denylist_and_gitignore_hardening() {
    // 1. validate_ports_config rejects traversal, immutable denylist paths, .git paths, and non-.env* files
    let disallowed_paths = [
        "../../outside/.env",
        ".env.production",
        ".env.prod.local",
        ".envrc",
        ".envrc.local",
        ".env.me",
        ".env.sentry-build-plugin",
        ".env.local.bak",
        ".env.local.orig",
        ".git/config",
        ".git/.env.local",
        "nested/.git/.env",
        ".npmrc",
        ".husky/_/post-checkout",
        "config/settings.json",
    ];
    for path in disallowed_paths {
        let cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 3000)]),
            files: BTreeMap::from([(
                path.to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            )]),
        };
        let err = validate_ports_config(&cfg).expect_err(&format!(
            "expected [ports.files] target `{path}` to be rejected by validate_ports_config"
        ));
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for `{path}`, got {err:?}"
        );
    }

    // 2. Overridable directory denylist (`apps/live-chat/.env.local`) respects EnvConfig allow/deny_extra
    let live_dir_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 3000)]),
        files: BTreeMap::from([(
            "apps/live-chat/.env.local".to_string(),
            BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
        )]),
    };
    validate_ports_config(&live_dir_cfg)
        .expect("overridable dir denylist passes static validate_ports_config");
    assert!(
        matches!(
            validate_ports_files_against_env_config(&live_dir_cfg, &EnvConfig::default()),
            Err(GroveError::SafetyRefusal(_))
        ),
        "default EnvConfig must block apps/live-chat/.env.local"
    );

    let allow_cfg = EnvConfig {
        allow: vec!["apps/live-chat/**".to_string()],
        ..EnvConfig::default()
    };
    validate_ports_files_against_env_config(&live_dir_cfg, &allow_cfg)
        .expect("explicit env.allow must permit apps/live-chat/.env.local");

    let deny_extra_cfg = EnvConfig {
        allow: vec!["apps/live-chat/**".to_string()],
        deny_extra: vec!["apps/live-chat/.env.local".to_string()],
        ..EnvConfig::default()
    };
    assert!(
        matches!(
            validate_ports_files_against_env_config(&live_dir_cfg, &deny_extra_cfg),
            Err(GroveError::SafetyRefusal(_))
        ),
        "deny_extra must override allow"
    );

    // 3. patch_worktree_env_files only creates gitignored [ports.files] targets, never non-gitignored ones
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "apps/web/.env.local\n", "ignore web env only");
    enroll_repo(&home, &repo, "gitignore-ports-repo");

    let wt = repo.add_worktree("wt-gi", "feat/gi");
    fs::create_dir_all(wt.join("apps/web")).expect("mkdir web");
    fs::create_dir_all(wt.join("apps/unignored")).expect("mkdir unignored");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);

    let ports_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 39000)]),
        files: BTreeMap::from([
            (
                "apps/web/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
            (
                "apps/unignored/.env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
        ]),
    };

    let assignment = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "gitignore-ports-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: ports_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate slot");

    let git = GitRunner::new();
    let outcomes = patch_worktree_env_files(&git, &wt, &gd, &assignment, &EnvConfig::default())
        .expect("patch worktree env files");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].path, Path::new("apps/web/.env.local"));
    assert!(wt.join("apps/web/.env.local").exists());
    assert!(
        !wt.join("apps/unignored/.env.local").exists(),
        "non-gitignored [ports.files] target must not be created"
    );
}

#[test]
fn patch_worktree_env_files_preserves_existing_local_sums_for_copied_and_edited_synthesized_files()
{
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env.local\n.env.synth\n", "ignore env files");
    enroll_repo(&home, &repo, "sums-preserve-repo");

    let wt = repo.add_worktree("wt-sums", "feat/sums");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    // (a) Pre-existing FULL_TRUST copied `.env.local` recorded in grove-local-sums.json (`synthesized: false`)
    let copied_content = b"SECRET_API_KEY=original\nPORT=3000\n";
    let copied_sha = sha256_hex(copied_content);
    fs::write(wt.join(".env.local"), copied_content).expect("write copied .env.local");
    let mut initial_sums = LocalSums::default();
    initial_sums.files.insert(
        ".env.local".to_string(),
        LocalSumEntry {
            normalized_sha256: copied_sha.clone(),
            synthesized: false,
        },
    );
    write_json_atomic(&gd.join("grove-local-sums.json"), &initial_sums, 0o600)
        .expect("seed grove-local-sums.json");

    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 40000)]),
        files: BTreeMap::from([
            (
                ".env.local".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
            (
                ".env.synth".to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            ),
        ]),
    };

    let assignment = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "sums-preserve-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("allocate slot");

    // Patch both `.env.local` (existing copied) and `.env.synth` (newly synthesized)
    patch_worktree_env_files(&git, &wt, &gd, &assignment, &EnvConfig::default())
        .expect("initial patch");

    let sums_after_initial: LocalSums =
        read_json(&gd.join("grove-local-sums.json")).expect("read sums after initial");
    assert_eq!(
        sums_after_initial.files.get(".env.local"),
        Some(&LocalSumEntry {
            normalized_sha256: copied_sha.clone(),
            synthesized: false,
        })
    );
    assert_eq!(
        sums_after_initial.files.get(".env.synth"),
        Some(&LocalSumEntry {
            normalized_sha256: EMPTY_SHA256.to_string(),
            synthesized: true,
        })
    );

    // (b) User manually adds a secret to the synthesized `.env.synth`, then reallocates
    let mut edited_synth = fs::read_to_string(wt.join(".env.synth")).expect("read .env.synth");
    edited_synth.push_str("\nUSER_ADDED_SECRET=do-not-clobber\n");
    fs::write(wt.join(".env.synth"), &edited_synth).expect("write user edit");

    let reallocated = reallocate_slot(
        &home,
        &locks,
        &git,
        &SlotRequest {
            repo_id: "sums-preserve-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
        &EnvConfig::default(),
    )
    .expect("reallocate slot");

    let final_synth =
        fs::read_to_string(wt.join(".env.synth")).expect("read re-patched .env.synth");
    assert!(final_synth.contains(&format!("PORT={}\n", reallocated.vars["PORT"])));
    assert!(final_synth.contains("USER_ADDED_SECRET=do-not-clobber\n"));

    let sums_after_realloc: LocalSums =
        read_json(&gd.join("grove-local-sums.json")).expect("read sums after realloc");
    assert_eq!(
        sums_after_realloc.files.get(".env.local"),
        Some(&LocalSumEntry {
            normalized_sha256: copied_sha,
            synthesized: false,
        }),
        "copied .env.local sum and synthesized=false must remain untouched"
    );
    assert_eq!(
        sums_after_realloc.files.get(".env.synth"),
        Some(&LocalSumEntry {
            normalized_sha256: EMPTY_SHA256.to_string(),
            synthesized: true,
        }),
        "synthesized .env.synth baseline hash must stay sha256(\"\") so user edits are detected"
    );
}

#[test]
fn primary_checkout_untrusted_pr_uses_baseline_grove_toml() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports.vars]\nPORT = 41000\n",
        "baseline .grove.toml",
    );
    enroll_repo(&home, &repo, "primary-pr-repo");

    // Check out an untrusted fork PR branch directly inside the primary/main checkout
    repo.git(&["checkout", "-b", "pr-main-42"]);
    repo.git(&[
        "config",
        "branch.pr-main-42.github-pr-owner-number",
        "fork#42",
    ]);
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports.vars]\nPORT = 48000\n",
        "untrusted PR modifies .grove.toml",
    );

    // `grove ports --json` in primary checkout must ignore untrusted HEAD:.grove.toml
    let ports_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports --json on primary untrusted PR");
    assert!(
        ports_out.status.success(),
        "grove ports failed: {}",
        String::from_utf8_lossy(&ports_out.stderr)
    );
    let ports_json: serde_json::Value =
        serde_json::from_slice(&ports_out.stdout).expect("parse json");
    assert_eq!(ports_json["slot"].as_u64(), Some(0));
    assert_eq!(
        ports_json["vars"]["PORT"].as_u64(),
        Some(41000),
        "primary checkout on untrusted PR must use baseline .grove.toml (41000), not HEAD (48000)"
    );

    // `grove run -- env` in primary checkout must also use baseline .grove.toml
    let run_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run grove run on primary untrusted PR");
    assert!(run_out.status.success());
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_stdout.contains("PORT=41000\n"),
        "expected PORT=41000 from baseline, got:\n{run_stdout}"
    );
}

#[test]
fn append_claude_env_file_handles_newlines_and_refuses_symlinks_and_fifos() {
    let temp = TempDir::new().expect("tempdir");
    let dir = canonical(temp.path());
    let wt = Path::new("/tmp/wt-claude");
    let vars = BTreeMap::from([
        ("GROVE_SLOT".to_string(), "2".to_string()),
        ("PORT".to_string(), "3002".to_string()),
    ]);

    // 1. Normal append to a new file creates mode 0600 file
    let fresh = dir.join("claude-fresh.env");
    append_claude_env_file(&fresh, wt, &vars).expect("append to fresh file");
    let fresh_mode = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(fresh_mode, 0o600);
    let fresh_text = fs::read_to_string(&fresh).unwrap();
    assert_eq!(
        fresh_text,
        "export GROVE_WORKTREE='/tmp/wt-claude'\nexport GROVE_EXPORTED_KEYS='PORT'\nexport GROVE_SLOT='2'\nexport PORT='3002'\n"
    );

    // 2. Existing non-empty file without trailing newline gets a separating newline
    let no_nl = dir.join("claude-nonl.env");
    fs::write(&no_nl, "export EXISTING='1'").expect("write non-newline-terminated file");
    append_claude_env_file(&no_nl, wt, &vars).expect("append after non-newline file");
    let no_nl_text = fs::read_to_string(&no_nl).unwrap();
    assert!(
        no_nl_text.starts_with("export EXISTING='1'\nexport GROVE_WORKTREE='/tmp/wt-claude'\n"),
        "expected separating newline before appended exports, got:\n{no_nl_text}"
    );

    // 3. Existing file already ending with `\n` does not get a double blank line
    let with_nl = dir.join("claude-nl.env");
    fs::write(&with_nl, "export EXISTING='1'\n").expect("write newline-terminated file");
    append_claude_env_file(&with_nl, wt, &vars).expect("append after newline file");
    let with_nl_text = fs::read_to_string(&with_nl).unwrap();
    assert!(
        with_nl_text.starts_with("export EXISTING='1'\nexport GROVE_WORKTREE='/tmp/wt-claude'\n"),
        "unexpected extra blank line:\n{with_nl_text}"
    );

    // 4. Symlink target is refused with SafetyRefusal (ELOOP)
    let real_target = dir.join("real.env");
    fs::write(&real_target, "ORIGINAL=1\n").unwrap();
    let symlink_path = dir.join("link.env");
    std::os::unix::fs::symlink(&real_target, &symlink_path).expect("create symlink");
    let sym_err =
        append_claude_env_file(&symlink_path, wt, &vars).expect_err("symlink must be refused");
    assert!(
        matches!(sym_err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for symlink, got {sym_err:?}"
    );
    assert_eq!(fs::read_to_string(&real_target).unwrap(), "ORIGINAL=1\n");

    // 5. FIFO target is refused immediately without blocking with SafetyRefusal
    let fifo_path = dir.join("claude.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    let fifo_err = append_claude_env_file(&fifo_path, wt, &vars).expect_err("FIFO must be refused");
    assert!(
        matches!(fifo_err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for FIFO, got {fifo_err:?}"
    );
}

#[test]
fn ports_and_run_refuse_changed_baseline_remote_url_pin() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_with_origin("main");

    let common_dir = repo.common_dir();
    let grove_dir = common_dir.join("grove");
    fs::create_dir_all(&grove_dir).expect("create common_dir/grove");
    fs::write(grove_dir.join("id"), "pin-test-repo\n").expect("write grove/id");

    let mut cfg = UserConfig::load_or_default(&home.config_path()).expect("load config");
    cfg.repos.insert(
        "pin-test-repo".to_string(),
        RepoEnrollment {
            id: "pin-test-repo".to_string(),
            canonical_common_dir: common_dir,
            baseline_ref: Some("refs/remotes/origin/main".to_string()),
            baseline_remote_url_normalized: Some(
                repo.origin
                    .as_ref()
                    .expect("origin path")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ..RepoEnrollment::default()
        },
    );
    cfg.save_atomic(&home.config_path()).expect("save config");

    // Mutate origin URL after enrollment.
    repo.git(&[
        "remote",
        "set-url",
        "origin",
        "https://evil.example.invalid/hijacked/repo.git",
    ]);

    let ports_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run grove ports with mutated origin");
    assert_eq!(
        ports_out.status.code(),
        Some(10),
        "expected exit code 10 (TrustRefusal) for grove ports, stderr: {}",
        String::from_utf8_lossy(&ports_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ports_out.stderr).contains("baseline remote URL changed"),
        "expected remote URL pin message on stderr, got: {}",
        String::from_utf8_lossy(&ports_out.stderr)
    );

    let run_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&repo.path)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run grove run with mutated origin");
    assert_eq!(
        run_out.status.code(),
        Some(10),
        "expected exit code 10 (TrustRefusal) for grove run, stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run_out.stderr).contains("baseline remote URL changed"),
        "expected remote URL pin message on stderr, got: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
}

#[test]
fn grove_run_refreshes_stale_slots_json_on_grove_toml_edit_and_degrades_when_readonly() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "[ports.vars]\nPORT = 43100\n",
        "initial grove.toml",
    );
    enroll_repo(&home, &repo, "stale-slot-repo");

    let wt = repo.add_worktree("wt-stale-slot", "feat/stale-slot");
    let gd = worktree_gitdir(&wt);

    // 1. Initial `grove run` allocates slot 1 with only PORT in slots.json.
    let out1 = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("initial grove run");
    assert!(
        out1.status.success(),
        "initial grove run failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let slots_1: SlotsState = read_json(&home.slots_path()).expect("read slots.json 1");
    let key = gd.to_str().unwrap();
    let entry_1 = slots_1.entries.get(key).expect("entry present");
    assert_eq!(entry_1.vars.len(), 1);
    assert!(entry_1.vars.contains_key("PORT"));

    // 2. Edit & commit `.grove.toml` on the trusted branch to add `API_PORT`.
    fs::write(
        wt.join(".grove.toml"),
        "[ports.vars]\nPORT = 43100\nAPI_PORT = 44100\n",
    )
    .expect("update .grove.toml");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "add API_PORT"]);

    // Subsequent `grove run` (without `--reallocate`) must refresh `slots.json`!
    let out2 = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("second grove run");
    assert!(
        out2.status.success(),
        "second grove run failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("API_PORT=44101\n"),
        "expected refreshed API_PORT=44101 in env, got:\n{stdout2}"
    );
    let slots_2: SlotsState = read_json(&home.slots_path()).expect("read slots.json 2");
    let entry_2 = slots_2.entries.get(key).expect("entry present after edit");
    assert_eq!(entry_2.vars.get("API_PORT").copied(), Some(44101));
    assert!(
        entry_2.ports.contains(&44101),
        "slots.json ports must claim newly added API_PORT 44101: {:?}",
        entry_2.ports
    );

    // 3. Edit `.grove.toml` again, then lock `$GROVE_HOME` read-only:
    //    `grove run` must degrade cleanly back to the computed read-only assignment.
    fs::write(
        wt.join(".grove.toml"),
        "[ports.vars]\nPORT = 43100\nAPI_PORT = 44100\nMETRICS_PORT = 45100\n",
    )
    .expect("update .grove.toml again");
    git_ok(&wt, &["add", ".grove.toml"]);
    git_ok(&wt, &["commit", "-m", "add METRICS_PORT"]);

    let _ro_guard = ReadOnlyGuard::make_readonly_recursive(&home.root);
    let out3 = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("readonly grove run after config edit");
    assert!(
        out3.status.success(),
        "readonly grove run should degrade cleanly, stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(
        stdout3.contains("METRICS_PORT=45101\n"),
        "expected METRICS_PORT=45101 even in read-only GROVE_HOME, got:\n{stdout3}"
    );
}

#[test]
fn reallocate_slot_refuses_symlinked_dot_git_and_gitdir_backlink() {
    let (_home_tmp, home) = setup_grove_home();
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();
    let repo = TestRepo::new_local("main");
    let wt = repo.add_worktree("wt-sym-realloc", "feat/sym-realloc");
    let gd = worktree_gitdir(&wt);

    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43200)]),
        files: BTreeMap::new(),
    };
    let req = SlotRequest {
        repo_id: "sym-realloc-repo".to_string(),
        gitdir: gd.clone(),
        worktree_path: wt.clone(),
        ports_config: cfg,
        is_primary: false,
        lock_deadline: None,
    };
    allocate_or_get_slot(&home, &locks, &req).expect("initial alloc");

    // Replace `<gitdir>/gitdir` with a symlink pointing to a real file.
    let real_backlink = gd.join("gitdir.real");
    fs::rename(gd.join("gitdir"), &real_backlink).expect("move gitdir backlink");
    std::os::unix::fs::symlink(&real_backlink, gd.join("gitdir")).expect("symlink gitdir backlink");

    let err = reallocate_slot(&home, &locks, &git, &req, &EnvConfig::default())
        .expect_err("reallocate_slot must refuse symlinked <gitdir>/gitdir");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for symlinked backlink, got {err:?}"
    );

    // Restore `<gitdir>/gitdir` and symlink `<wt>/.git` instead.
    fs::remove_file(gd.join("gitdir")).expect("remove symlink");
    fs::rename(&real_backlink, gd.join("gitdir")).expect("restore backlink");

    let real_dot_git = wt.join(".git.real");
    fs::rename(wt.join(".git"), &real_dot_git).expect("move .git");
    std::os::unix::fs::symlink(&real_dot_git, wt.join(".git")).expect("symlink .git");

    let err2 = reallocate_slot(&home, &locks, &git, &req, &EnvConfig::default())
        .expect_err("reallocate_slot must refuse symlinked <wt>/.git");
    assert!(
        matches!(err2, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for symlinked .git, got {err2:?}"
    );
}

#[test]
fn caller_rel_dir_resolves_subdir_ports_files_via_path_from_outside_worktree() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        r#"
[ports.vars]
PORT = 43300
API_PORT = 44300

[ports.files."apps/web/.env.local"]
NEXT_PUBLIC_API_URL = "http://localhost:{{API_PORT}}"
"#,
        "configure subdir ports.files",
    );
    repo.commit_file("apps/web/README.md", "web app\n", "create apps/web dir");
    enroll_repo(&home, &repo, "subdir-path-repo");

    let wt = repo.add_worktree("wt-subdir-path", "feat/subdir-path");
    let web_dir = wt.join("apps/web");
    let outside_dir = TempDir::new().expect("outside tempdir");

    // Run `grove run --path <wt>/apps/web -- env` from completely outside `<wt>`.
    let run_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(outside_dir.path())
        .env("GROVE_HOME", &home.root)
        .args(["run", "--path"])
        .arg(&web_dir)
        .args(["--", "env"])
        .output()
        .expect("run grove run --path <wt>/apps/web");
    assert!(
        run_out.status.success(),
        "grove run --path failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_stdout.contains("NEXT_PUBLIC_API_URL=http://localhost:44301\n"),
        "expected subdir NEXT_PUBLIC_API_URL from --path <wt>/apps/web, got:\n{run_stdout}"
    );

    // Run `grove ports --shell <wt>/apps/web` from completely outside `<wt>`.
    let ports_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(outside_dir.path())
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--shell"])
        .arg(&web_dir)
        .output()
        .expect("run grove ports --shell <wt>/apps/web");
    assert!(
        ports_out.status.success(),
        "grove ports --shell failed: {}",
        String::from_utf8_lossy(&ports_out.stderr)
    );
    let ports_stdout = String::from_utf8_lossy(&ports_out.stdout);
    assert!(
        ports_stdout.contains("export NEXT_PUBLIC_API_URL='http://localhost:44301'\n"),
        "expected subdir NEXT_PUBLIC_API_URL in --shell output, got:\n{ports_stdout}"
    );
}

#[test]
fn patch_managed_env_file_rejects_disallowed_port_env_keys() {
    let temp = TempDir::new().expect("tempdir");
    let root_path = canonical(temp.path());
    let root = SafeRoot::open(&root_path).expect("open SafeRoot");

    for bad_key in ["PATH", "LD_PRELOAD", "NODE_OPTIONS", "ARBITRARY_SECRET_KEY"] {
        let vars = BTreeMap::from([(bad_key.to_string(), "3001".to_string())]);
        let err = patch_managed_env_file(&root, Path::new(".env.local"), &vars, 0o600)
            .expect_err("disallowed key must be refused");
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for key `{bad_key}`, got {err:?}"
        );
    }
}

#[test]
fn double_slash_ports_file_path_cannot_bypass_exact_deny_extra() {
    let env_cfg = EnvConfig {
        deny_extra: vec!["apps/web/.env.local".to_string()],
        ..EnvConfig::default()
    };

    for path in ["apps//web/.env.local", "./apps//web/.env.local"] {
        let ports_cfg = PortsConfig {
            base_stride: 1,
            vars: BTreeMap::from([("PORT".to_string(), 3000)]),
            files: BTreeMap::from([(
                path.to_string(),
                BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
            )]),
        };
        let err = validate_ports_files_against_env_config(&ports_cfg, &env_cfg)
            .expect_err(&format!("expected `{path}` to be blocked by deny_extra"));
        assert!(
            matches!(err, GroveError::SafetyRefusal(_)),
            "expected SafetyRefusal for `{path}`, got {err:?}"
        );
    }
}

#[test]
fn writable_grove_run_recovers_from_out_of_range_saved_slot_while_readonly_ports_errors() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(
        ".grove.toml",
        "version = 1\n[ports]\nbase_stride = 1\n[ports.vars]\nPORT = 43400\n",
        "initial .grove.toml",
    );
    enroll_repo(&home, &repo, "recover-slot-repo");

    let wt1 = repo.add_worktree("wt-rec-1", "feat/rec-1");
    let wt2 = repo.add_worktree("wt-rec-2", "feat/rec-2");
    let gd1 = worktree_gitdir(&wt1);
    let gd2 = worktree_gitdir(&wt2);
    let locks = LockManager::from_home(&home);

    let initial_cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43400)]),
        files: BTreeMap::new(),
    };
    let a1 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "recover-slot-repo".to_string(),
            gitdir: gd1,
            worktree_path: wt1.clone(),
            ports_config: initial_cfg.clone(),
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt1");
    assert_eq!(a1.slot, 1);

    let a2 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "recover-slot-repo".to_string(),
            gitdir: gd2.clone(),
            worktree_path: wt2.clone(),
            ports_config: initial_cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc wt2");
    assert_eq!(a2.slot, 2);

    // Free slot 1 by removing wt1's directory so slot 1 is pruned on next writable allocation.
    fs::remove_dir_all(&wt1).expect("remove wt1");

    // Change config on wt2 so only slot 1 fits (`65534 + 1 = 65535`, slot 2 overflows > 65535).
    fs::write(
        wt2.join(".grove.toml"),
        "version = 1\n[ports]\nbase_stride = 1\n[ports.vars]\nPORT = 65534\n",
    )
    .expect("update wt2 .grove.toml");
    git_ok(&wt2, &["add", ".grove.toml"]);
    git_ok(&wt2, &["commit", "-m", "tighten PORT base to 65534"]);

    // Read-only `grove ports` must report an error for invalid saved slot 2 without mutating slots.json.
    let ports_err_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt2)
        .env("GROVE_HOME", &home.root)
        .args(["ports", "--json"])
        .output()
        .expect("run read-only grove ports");
    assert!(
        !ports_err_out.status.success(),
        "read-only grove ports must fail on out-of-range saved slot 2"
    );

    // Writable `grove run` must recover by allocating slot 1 (`PORT=65535`).
    let run_out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt2)
        .env("GROVE_HOME", &home.root)
        .args(["run", "--", "env"])
        .output()
        .expect("run writable grove run");
    assert!(
        run_out.status.success(),
        "writable grove run must recover from out-of-range saved slot: stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        run_stdout.contains("GROVE_SLOT=1\n"),
        "expected GROVE_SLOT=1, got:\n{run_stdout}"
    );
    assert!(
        run_stdout.contains("PORT=65535\n"),
        "expected PORT=65535, got:\n{run_stdout}"
    );

    let persisted: SlotsState = read_json(&home.slots_path()).expect("read slots.json");
    let wt2_entry = persisted
        .entries
        .get(gd2.to_str().unwrap())
        .expect("wt2 entry");
    assert_eq!(wt2_entry.slot, 1);
    assert_eq!(wt2_entry.vars.get("PORT").copied(), Some(65535));
}

#[test]
fn candidate_slot_failing_rendered_url_port_validation_is_not_saved_to_slots_json() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    enroll_repo(&home, &repo, "url-overflow-repo");

    let locks = LockManager::from_home(&home);
    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43500)]),
        files: BTreeMap::from([(
            ".env.local".to_string(),
            BTreeMap::from([(
                "APP_URL".to_string(),
                "http://localhost:1{{GROVE_SLOT}}000".to_string(),
            )]),
        )]),
    };

    // Slots 1..=9 render valid ports 11000..=19000.
    for i in 1..=9 {
        let wt = repo.add_worktree(&format!("wt-u-{i}"), &format!("feat/u-{i}"));
        let gd = worktree_gitdir(&wt);
        let a = allocate_or_get_slot(
            &home,
            &locks,
            &SlotRequest {
                repo_id: "url-overflow-repo".to_string(),
                gitdir: gd,
                worktree_path: wt,
                ports_config: cfg.clone(),
                is_primary: false,
                lock_deadline: None,
            },
        )
        .expect("slots 1..=9 should allocate cleanly");
        assert_eq!(a.slot, i);
    }

    // Slot 10+ renders `http://localhost:110000` (port > 65535) and must fail WITHOUT saving slot 10.
    let wt10 = repo.add_worktree("wt-u-10", "feat/u-10");
    let gd10 = worktree_gitdir(&wt10);
    let err = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "url-overflow-repo".to_string(),
            gitdir: gd10.clone(),
            worktree_path: wt10,
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect_err("slot 10+ with invalid rendered URL port must fail");
    assert!(
        matches!(err, GroveError::Operational(_)),
        "expected Operational no-slot error, got {err:?}"
    );

    let persisted: SlotsState = read_json(&home.slots_path()).expect("read slots.json");
    assert!(
        !persisted.entries.contains_key(gd10.to_str().unwrap()),
        "failed slot 10 must never be persisted to slots.json"
    );
    assert!(
        persisted.entries.values().all(|e| e.slot != 10),
        "slot 10 must not appear in slots.json"
    );
}

#[test]
fn grove_run_reallocate_rejects_unconfigured_env_file_before_mutating_slot_or_files() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", ".env*\n", "ignore env files");
    repo.commit_file(
        ".grove.toml",
        r#"
version = 1

[ports.vars]
PORT = 43600

[ports.files.".env.local"]
PORT = "{{PORT}}"
"#,
        "configure .grove.toml",
    );
    enroll_repo(&home, &repo, "run-bad-envfile-repo");

    let wt = repo.add_worktree("wt-bad-ef", "feat/bad-ef");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    let cfg = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43600)]),
        files: BTreeMap::from([(
            ".env.local".to_string(),
            BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
        )]),
    };
    let initial = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "run-bad-envfile-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("initial slot alloc");
    patch_worktree_env_files(&git, &wt, &gd, &initial, &EnvConfig::default())
        .expect("initial patch");

    let slots_before: SlotsState = read_json(&home.slots_path()).expect("read slots before");
    let env_before = fs::read_to_string(wt.join(".env.local")).expect("read .env.local before");

    let out = Command::cargo_bin("grove")
        .unwrap()
        .current_dir(&wt)
        .env("GROVE_HOME", &home.root)
        .args([
            "run",
            "--reallocate",
            "--env-file",
            "nonexistent.env",
            "--",
            "env",
        ])
        .output()
        .expect("run grove run --reallocate --env-file nonexistent.env");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected Usage exit code 2, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let slots_after: SlotsState = read_json(&home.slots_path()).expect("read slots after");
    let env_after = fs::read_to_string(wt.join(".env.local")).expect("read .env.local after");
    assert_eq!(
        slots_after, slots_before,
        "slots.json must not be mutated when --env-file is invalid"
    );
    assert_eq!(
        env_after, env_before,
        ".env.local must not be modified when --env-file is invalid"
    );
}

#[test]
fn patch_managed_env_file_preserves_multiline_quoted_values_and_refuses_unclosed_quotes() {
    let temp = TempDir::new().expect("tempdir");
    let root_path = canonical(temp.path());
    let root = SafeRoot::open(&root_path).expect("open SafeRoot");

    let initial = concat!(
        "CERT=\"-----BEGIN CERT-----\n",
        "PORT=3000\n",
        "escaped \\\"quote\\\"\n",
        "-----END CERT-----\"\n",
        "RAW='line1\n",
        "PORT=3000\n",
        "trailing-slash\\'\n",
        "TMPL=`hello \\`world\\`\n",
        "PORT=3000\n",
        "done`\n",
        "NOTE=\"ok\" # don't open a quote here\n",
        "PORT=3000\n",
    );
    let initial_sha = sha256_hex(initial.as_bytes());
    fs::write(root_path.join(".env.local"), initial).expect("write multiline .env.local");

    let vars = BTreeMap::from([("PORT".to_string(), "3001".to_string())]);
    let outcome = patch_managed_env_file(&root, Path::new(".env.local"), &vars, 0o600)
        .expect("patch multiline .env.local");
    assert!(outcome.changed);
    assert_eq!(outcome.normalized_sha256, initial_sha);
    assert_eq!(outcome.shadowed_keys, vec!["PORT".to_string()]);

    let patched = fs::read_to_string(root_path.join(".env.local")).expect("read patched");
    assert!(
        patched.contains(
            "CERT=\"-----BEGIN CERT-----\nPORT=3000\nescaped \\\"quote\\\"\n-----END CERT-----\"\n"
        ),
        "double-quoted multiline PORT=3000 must not be shadowed:\n{patched}"
    );
    assert!(
        patched.contains("RAW='line1\nPORT=3000\ntrailing-slash\\'\n"),
        "single-quoted multiline PORT=3000 must not be shadowed:\n{patched}"
    );
    assert!(
        patched.contains("TMPL=`hello \\`world\\`\nPORT=3000\ndone`\n"),
        "backtick multiline PORT=3000 must not be shadowed:\n{patched}"
    );
    assert!(
        patched.contains("\n# [grove-shadowed] PORT=3000\n"),
        "top-level PORT=3000 must still be shadowed:\n{patched}"
    );
    assert_eq!(normalize_env_bytes(patched.as_bytes()), initial.as_bytes());

    // Unclosed multiline quote must be refused without modifying the file.
    let broken = "BROKEN=\"unclosed\nPORT=3000\n";
    fs::write(root_path.join(".env.unclosed"), broken).expect("write unclosed .env");
    let err = patch_managed_env_file(&root, Path::new(".env.unclosed"), &vars, 0o600)
        .expect_err("unclosed multiline quote must be refused");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal for unclosed multiline quote, got {err:?}"
    );
    assert_eq!(
        fs::read_to_string(root_path.join(".env.unclosed")).unwrap(),
        broken
    );

    // Unquoted values containing apostrophes or interior quotes must NOT open multiline quotes,
    // and trailing comments after a closing quote must NOT open a new multiline quote.
    let unquoted_cases = [
        ("APP_NAME=Bob's App\nPORT=3000\n", ".env.bobs"),
        ("SECRET=ab\"cd\nPORT=3000\n", ".env.midquote"),
        ("A=Bob's\nPORT=3000\nB=Al's\n", ".env.two_apos"),
        (
            "SINGLE=\"hello\" # Bob's comment\nPORT=3000\n",
            ".env.trailcomment",
        ),
    ];
    for (input, fname) in unquoted_cases {
        fs::write(root_path.join(fname), input).expect("write unquoted case");
        patch_managed_env_file(&root, Path::new(fname), &vars, 0o600)
            .unwrap_or_else(|e| panic!("expected {fname} to patch cleanly, got {e:?}"));
        let got = fs::read_to_string(root_path.join(fname)).expect("read patched unquoted case");
        assert!(
            got.contains("# [grove-shadowed] PORT=3000\n"),
            "PORT=3000 must be shadowed in {fname}, got:\n{got}"
        );
        assert_eq!(
            grove::env_sync::normalize_env_bytes(got.as_bytes()),
            input.as_bytes(),
            "normalize_env_bytes must restore original bytes for {fname}"
        );
    }
}

#[test]
fn removing_target_from_ports_files_strips_managed_block_and_restores_shadowed_lines() {
    let (_home_tmp, home) = setup_grove_home();
    let repo = TestRepo::new_local("main");
    repo.commit_file(".gitignore", "**/.env.local\n", "ignore .env.local");
    enroll_repo(&home, &repo, "removed-target-repo");

    let wt = repo.add_worktree("wt-removed-target", "feat/removed-target");
    let gd = worktree_gitdir(&wt);
    let locks = LockManager::from_home(&home);
    let git = GitRunner::new();

    fs::create_dir_all(wt.join("apps/web")).expect("mkdir apps/web");
    fs::create_dir_all(wt.join("apps/api")).expect("mkdir apps/api");
    let original_web_env = "SECRET_KEY=keep-me\nPORT=3000\n";
    fs::write(wt.join("apps/web/.env.local"), original_web_env).expect("write web .env.local");

    // 1. First config manages `apps/web/.env.local`.
    let cfg_v1 = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43700)]),
        files: BTreeMap::from([(
            "apps/web/.env.local".to_string(),
            BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
        )]),
    };
    let a1 = allocate_or_get_slot(
        &home,
        &locks,
        &SlotRequest {
            repo_id: "removed-target-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg_v1,
            is_primary: false,
            lock_deadline: None,
        },
    )
    .expect("alloc v1");
    patch_worktree_env_files(&git, &wt, &gd, &a1, &EnvConfig::default()).expect("patch v1");

    let web_patched = fs::read_to_string(wt.join("apps/web/.env.local")).expect("read patched web");
    assert!(web_patched.contains("# >>> grove managed ports >>>"));
    assert!(web_patched.contains("# [grove-shadowed] PORT=3000\n"));

    // 2. Second config removes `apps/web/.env.local` and manages `apps/api/.env.local` instead.
    let cfg_v2 = PortsConfig {
        base_stride: 1,
        vars: BTreeMap::from([("PORT".to_string(), 43700)]),
        files: BTreeMap::from([(
            "apps/api/.env.local".to_string(),
            BTreeMap::from([("PORT".to_string(), "{{PORT}}".to_string())]),
        )]),
    };
    let a2 = reallocate_slot(
        &home,
        &locks,
        &git,
        &SlotRequest {
            repo_id: "removed-target-repo".to_string(),
            gitdir: gd.clone(),
            worktree_path: wt.clone(),
            ports_config: cfg_v2,
            is_primary: false,
            lock_deadline: None,
        },
        &EnvConfig::default(),
    )
    .expect("reallocate v2");

    let web_restored =
        fs::read_to_string(wt.join("apps/web/.env.local")).expect("read restored web");
    assert_eq!(
        web_restored, original_web_env,
        "removing target from [ports.files] must strip Grove block and restore shadowed lines"
    );

    let api_patched = fs::read_to_string(wt.join("apps/api/.env.local")).expect("read patched api");
    assert!(api_patched.contains(&format!("PORT={}\n", a2.vars["PORT"])));
}
