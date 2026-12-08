use grove::config::{
    read_json, write_json_atomic, ActiveInstall, CachesConfigPatch, CleanupConfigPatch,
    CliOverrides, EffectiveConfig, EnvConfig, GroveHome, HydrateConfigPatch, HydratedMarker,
    LocalSumEntry, LocalSums, NpmBackupEntry, NpmBackupJournal, NpmBackupPhase, PortsConfigPatch,
    RepoGroveToml, SlotEntry, SlotsState, StartMarker, SyncConfigPatch, TrustedReceipt, UserConfig,
    BUILTIN_DISPOSABLE_PATHS, CONFIG_SCHEMA_VERSION, STATE_SCHEMA_VERSION,
};
use grove::exit::GroveError;
use grove::locks::{LockManager, LockRank};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[test]
fn grove_home_rejects_world_or_group_writable_dir() {
    let tmp = TempDir::new().expect("tempdir");

    // Non-existent GROVE_HOME succeeds in readonly mode without creating it.
    let missing_home = tmp.path().join("nonexistent-grove");
    let resolved = GroveHome::resolve_readonly_at(missing_home.clone())
        .expect("readonly resolve on missing dir should succeed");
    assert_eq!(resolved.root, missing_home);
    assert!(
        !missing_home.exists(),
        "resolve_readonly must NOT create GROVE_HOME"
    );

    // 0755 (world + group readable/executable) must fail with SafetyRefusal.
    let bad_world = tmp.path().join("world-readable");
    std::fs::create_dir(&bad_world).expect("mkdir");
    std::fs::set_permissions(&bad_world, std::fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
    let err =
        GroveHome::resolve_readonly_at(bad_world.clone()).expect_err("0755 dir must be rejected");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err:?}"
    );

    // ensure_initialized must also refuse an existing 0755 directory instead of silently chmodding.
    let err = GroveHome::ensure_initialized_at(bad_world)
        .expect_err("ensure_initialized must reject existing 0755 dir");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err:?}"
    );

    // 0770 (group accessible) must also fail with SafetyRefusal.
    let bad_group = tmp.path().join("group-accessible");
    std::fs::create_dir(&bad_group).expect("mkdir");
    std::fs::set_permissions(&bad_group, std::fs::Permissions::from_mode(0o770))
        .expect("chmod 0770");
    let err = GroveHome::resolve_readonly_at(bad_group).expect_err("0770 dir must be rejected");
    assert!(
        matches!(err, GroveError::SafetyRefusal(_)),
        "expected SafetyRefusal, got {err:?}"
    );

    // ensure_initialized creates GROVE_HOME, locks/, bin/ with mode 0700.
    let fresh_home = tmp.path().join("fresh-grove");
    let home =
        GroveHome::ensure_initialized_at(fresh_home.clone()).expect("ensure_initialized fresh");
    assert_eq!(home.root, fresh_home);
    for dir in [&home.root, &home.locks_dir(), &home.bin_dir()] {
        assert!(dir.is_dir(), "{} should exist as dir", dir.display());
        let mode = std::fs::metadata(dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{} should have mode 0700", dir.display());
    }

    // resolve_readonly succeeds on 0700 dir.
    let ro = GroveHome::resolve_readonly_at(fresh_home).expect("readonly resolve on 0700 dir");
    assert_eq!(ro.root, home.root);
}

#[test]
fn config_precedence_and_tracked_grove_toml_disallowed_key_rejection() {
    let tracked_toml = r#"
version = 1

[trust]
remote_branches = false
trusted_remotes = ["evil"]

[sync]
orphan_idle_hours = 0
cross_harness = false

[cleanup]
max_rescue_mib = 1

[pool]
enabled = true
pool_size = 8

[repos.hijack]
id = "fake"

[env]
secret_mode = "0644"

[hooks]
chain_untrusted_orig = true

[hydrate]
dirs = ["apps/tracked"]
on_switch = true
offline_only = true
post_checkout_timeout_secs = 5
session_start_timeout_secs = 5
manual_timeout_secs = 5

[ports]
base_stride = 10

[ports.vars]
PORT = 4000
API_PORT = 4001

[ports.files."apps/tracked/.env.local"]
API_URL = "http://localhost:{{API_PORT}}"

[caches]
enabled = true
cow = [".turbo", ".next/cache"]
"#;

    let tracked = RepoGroveToml::parse(tracked_toml).expect("parse tracked .grove.toml");
    assert_eq!(tracked.version, CONFIG_SCHEMA_VERSION);
    assert_eq!(tracked.hydrate_dirs, Some(vec!["apps/tracked".to_string()]));
    assert_eq!(tracked.ports.base_stride, Some(10));
    assert_eq!(
        tracked.suggested_cow_caches,
        vec![".turbo".to_string(), ".next/cache".to_string()]
    );

    // Every disallowed key must be recorded in warnings.
    for expected in [
        "trust.remote_branches",
        "trust.trusted_remotes",
        "sync.orphan_idle_hours",
        "sync.cross_harness",
        "cleanup.max_rescue_mib",
        "pool.enabled",
        "pool.pool_size",
        "repos.hijack.id",
        "env.secret_mode",
        "hooks.chain_untrusted_orig",
        "hydrate.on_switch",
        "hydrate.offline_only",
        "hydrate.post_checkout_timeout_secs",
        "hydrate.session_start_timeout_secs",
        "hydrate.manual_timeout_secs",
        "caches.enabled",
    ] {
        assert!(
            tracked.warnings.iter().any(|w| w.contains(expected)),
            "expected warning mentioning `{expected}`, got {:?}",
            tracked.warnings
        );
    }

    // 1. Built-in defaults verbatim (§5.1) when no config is provided.
    let empty_user = UserConfig::default();
    let defaults = EffectiveConfig::merge(&empty_user, None, None, &CliOverrides::default());
    assert_eq!(defaults.ports.base_stride, 1);
    assert_eq!(defaults.ports.vars.get("PORT"), Some(&3000));
    assert_eq!(defaults.hydrate.dirs, vec![".".to_string()]);
    assert!(!defaults.hydrate.on_switch);
    assert!(!defaults.hydrate.offline_only);
    assert_eq!(defaults.hydrate.post_checkout_timeout_secs, 60);
    assert_eq!(defaults.hydrate.session_start_timeout_secs, 240);
    assert_eq!(defaults.hydrate.manual_timeout_secs, 300);
    assert!(defaults.sync.cross_harness);
    assert!(!defaults.sync.include_manual);
    assert_eq!(
        defaults.sync.protected_branches,
        vec!["main", "master", "develop", "release/*"]
    );
    assert!(!defaults.sync.background_fetch);
    assert_eq!(defaults.sync.manual_idle_minutes, 5);
    assert_eq!(defaults.sync.background_idle_minutes, 30);
    assert_eq!(defaults.sync.harness_idle_hours, 24);
    assert_eq!(defaults.sync.orphan_idle_hours, 24);
    assert_eq!(defaults.sync.stale_empty_hours, 72);
    assert_eq!(defaults.sync.prune_expire_days, 14);
    assert_eq!(defaults.sync.auto_sync_interval_minutes, 15);
    assert_eq!(defaults.cleanup.max_rescue_mib, 500);
    assert_eq!(
        defaults.cleanup.archive_on_sync,
        vec![".claude/settings.local.json".to_string()]
    );
    assert_eq!(
        defaults.cleanup.disposable_paths.len(),
        BUILTIN_DISPOSABLE_PATHS.len()
    );
    assert_eq!(defaults.env.secret_mode, "0600");
    assert!(!defaults.hooks.chain_untrusted_orig);
    assert!(defaults.trust.remote_branches);
    assert_eq!(defaults.trust.trusted_remotes, vec!["origin".to_string()]);
    assert!(!defaults.pool.enabled);
    assert_eq!(defaults.pool.pool_size, 1);
    assert!(!defaults.caches.enabled);
    assert!(defaults.caches.cow.is_empty());

    // 2. Tracked .grove.toml applies ONLY allowed keys (disallowed keys do NOT affect defaults).
    let with_tracked =
        EffectiveConfig::merge(&empty_user, None, Some(&tracked), &CliOverrides::default());
    assert_eq!(with_tracked.hydrate.dirs, vec!["apps/tracked".to_string()]);
    assert_eq!(with_tracked.ports.base_stride, 10);
    assert_eq!(with_tracked.ports.vars.get("PORT"), Some(&4000));
    assert_eq!(with_tracked.ports.vars.get("API_PORT"), Some(&4001));
    assert_eq!(
        with_tracked.suggested_cow_caches,
        vec![".turbo".to_string(), ".next/cache".to_string()]
    );
    // Disallowed keys in tracked .grove.toml remained at safe defaults:
    assert!(with_tracked.trust.remote_branches);
    assert_eq!(with_tracked.sync.orphan_idle_hours, 24);
    assert_eq!(with_tracked.cleanup.max_rescue_mib, 500);
    assert!(!with_tracked.hydrate.on_switch);
    assert!(!with_tracked.hydrate.offline_only);
    assert_eq!(with_tracked.hydrate.manual_timeout_secs, 300);
    assert!(!with_tracked.pool.enabled);
    assert!(!with_tracked.caches.enabled);
    assert!(with_tracked.caches.cow.is_empty());
    assert!(!with_tracked.hooks.chain_untrusted_orig);
    assert_eq!(with_tracked.env.secret_mode, "0600");

    // 3. Full precedence: CLI > [repos.<id>.<sec>] > global [<sec>] > trusted .grove.toml > defaults
    let user_toml = r#"
version = 1

[hydrate]
dirs = ["apps/global"]
manual_timeout_secs = 400

[sync]
orphan_idle_hours = 48

[ports]
base_stride = 2

[repos."my-app-1234"]
id = "uuid-1234"
canonical_common_dir = "/tmp/my-app/.git"

[repos."my-app-1234".hydrate]
dirs = ["apps/repo"]
offline_only = true

[repos."my-app-1234".trust]
remote_branches = false

[repos."my-app-1234".ports]
base_stride = 4

[repos."my-app-1234".ports.vars]
PORT = 5000
"#;
    let user = UserConfig::parse(user_toml).expect("parse user config");

    // Global overrides tracked .grove.toml when repo_id has no entry.
    let global_eff = EffectiveConfig::merge(
        &user,
        Some("other-repo"),
        Some(&tracked),
        &CliOverrides::default(),
    );
    assert_eq!(global_eff.hydrate.dirs, vec!["apps/global".to_string()]);
    assert_eq!(global_eff.hydrate.manual_timeout_secs, 400);
    assert_eq!(global_eff.sync.orphan_idle_hours, 48);
    assert_eq!(global_eff.ports.base_stride, 2);

    // Per-repo overrides global while inheriting unset fields from global & tracked.
    let repo_eff = EffectiveConfig::merge(
        &user,
        Some("my-app-1234"),
        Some(&tracked),
        &CliOverrides::default(),
    );
    assert_eq!(repo_eff.hydrate.dirs, vec!["apps/repo".to_string()]);
    assert!(repo_eff.hydrate.offline_only);
    assert_eq!(repo_eff.hydrate.manual_timeout_secs, 400); // inherited from global
    assert!(!repo_eff.trust.remote_branches); // per-repo trust
    assert_eq!(repo_eff.ports.base_stride, 4); // per-repo ports
    assert_eq!(repo_eff.ports.vars.get("PORT"), Some(&5000)); // per-repo override
    assert_eq!(repo_eff.ports.vars.get("API_PORT"), Some(&4001)); // inherited from tracked

    // CLI overrides per-repo.
    let cli = CliOverrides {
        hydrate: HydrateConfigPatch {
            dirs: Some(vec!["apps/cli".to_string()]),
            manual_timeout_secs: Some(999),
            ..Default::default()
        },
        sync: SyncConfigPatch {
            orphan_idle_hours: Some(12),
            ..Default::default()
        },
        cleanup: CleanupConfigPatch {
            max_rescue_mib: Some(1024),
            ..Default::default()
        },
        ports: PortsConfigPatch {
            base_stride: Some(7),
            ..Default::default()
        },
        caches: CachesConfigPatch {
            enabled: Some(true),
            ..Default::default()
        },
        ..Default::default()
    };
    let cli_eff = EffectiveConfig::merge(&user, Some("my-app-1234"), Some(&tracked), &cli);
    assert_eq!(cli_eff.hydrate.dirs, vec!["apps/cli".to_string()]);
    assert_eq!(cli_eff.hydrate.manual_timeout_secs, 999);
    assert!(cli_eff.hydrate.offline_only); // still inherited from repo
    assert_eq!(cli_eff.sync.orphan_idle_hours, 12);
    assert_eq!(cli_eff.cleanup.max_rescue_mib, 1024);
    assert_eq!(cli_eff.ports.base_stride, 7);
    assert!(cli_eff.caches.enabled);
}

#[test]
fn lock_manager_enforces_canonical_rank_order_and_respects_deadline() {
    let tmp = TempDir::new().expect("tempdir");
    let home =
        GroveHome::ensure_initialized_at(tmp.path().join("grove-home")).expect("init grove home");
    let mgr = LockManager::from_home(&home);

    // 1. Acquiring Slots (6) then Worktree (2) must return Err(Operational("lock order violation...")).
    let slots_lock = mgr.acquire_slots(None).expect("acquire slots");
    assert_eq!(slots_lock.rank(), LockRank::Slots);
    let err = mgr
        .acquire_worktree(1, 100, None)
        .expect_err("Worktree after Slots must fail");
    match err {
        GroveError::Operational(msg) => {
            assert!(
                msg.contains("lock order violation"),
                "expected 'lock order violation' in message, got: {msg}"
            );
        }
        other => panic!("expected Operational error, got {other:?}"),
    }
    drop(slots_lock);

    // 2. Multiple Worktree locks must be acquired in strictly ascending (st_dev, st_ino) order.
    let wt_high = mgr.acquire_worktree(1, 200, None).expect("acquire wt high");
    let err = mgr
        .acquire_worktree(1, 100, None)
        .expect_err("descending worktree (dev, ino) must fail");
    assert!(
        matches!(&err, GroveError::Operational(m) if m.contains("lock order violation")),
        "expected lock order violation, got {err:?}"
    );
    let err_same = mgr
        .acquire_worktree(1, 200, None)
        .expect_err("duplicate worktree (dev, ino) must fail");
    assert!(
        matches!(&err_same, GroveError::Operational(m) if m.contains("lock order violation")),
        "expected lock order violation, got {err_same:?}"
    );
    drop(wt_high);

    // 3. Strictly ascending canonical chain Config (1) -> Worktree (1,100) -> Worktree (1,200) -> Saved (5) -> Slots (6) succeeds.
    {
        let _cfg = mgr.acquire_config(None).expect("acquire config");
        let _wt1 = mgr.acquire_worktree(1, 100, None).expect("acquire wt1");
        let _wt2 = mgr.acquire_worktree(1, 200, None).expect("acquire wt2");
        let _saved = mgr.acquire_saved("repo-abc", None).expect("acquire saved");
        let _slots = mgr.acquire_slots(None).expect("acquire slots");
    }

    // 4. Contended lock times out cleanly within 150ms deadline.
    let holder_mgr = LockManager::from_home(&home);
    let held = holder_mgr
        .acquire_slots(None)
        .expect("holder acquires slots");

    let contender_mgr = LockManager::from_home(&home);
    let start = Instant::now();
    let deadline = start + Duration::from_millis(150);
    let timeout_err = contender_mgr
        .acquire_slots(Some(deadline))
        .expect_err("contended lock must time out");
    let elapsed = start.elapsed();
    assert!(
        matches!(timeout_err, GroveError::Operational(_)),
        "expected Operational timeout error, got {timeout_err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(130) && elapsed < Duration::from_millis(600),
        "expected timeout near 150ms, elapsed={elapsed:?}"
    );

    // 5. Contended lock succeeds once released before deadline.
    let release_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(45));
        drop(held);
    });
    let acquired = contender_mgr
        .acquire_slots(Some(Instant::now() + Duration::from_millis(600)))
        .expect("should acquire once holder drops");
    drop(acquired);
    release_thread.join().expect("join");
}

#[test]
fn atomic_json_write_reports_exact_denied_path_in_readonly_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let ro_dir = tmp.path().join("readonly");
    std::fs::create_dir(&ro_dir).expect("mkdir");
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).expect("chmod 0500");

    let target = ro_dir.join("slots.json");
    let state = SlotsState::default();
    let res = write_json_atomic(&target, &state, 0o600);

    // Restore permissions before assertions so TempDir cleanup always succeeds.
    let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700));

    let err = res.expect_err("write to 0500 dir must fail");
    let target_str = target.display().to_string();
    match err {
        GroveError::Operational(msg) => {
            assert!(
                msg.contains(&target_str),
                "error message must contain exact target path `{target_str}`, got: {msg}"
            );
        }
        other => panic!("expected Operational error naming denied path, got {other:?}"),
    }
}

#[test]
fn versioned_state_json_roundtrip_and_version_rejection() {
    let tmp = TempDir::new().expect("tempdir");

    let mut slots = SlotsState::default();
    slots.entries.insert(
        "/repo/.git/worktrees/wt1".into(),
        SlotEntry {
            repo_id: "repo-1".into(),
            worktree_path: "/repo-wt1".into(),
            slot: 3,
            vars: BTreeMap::from([("PORT".into(), 3003), ("VITE_PORT".into(), 5176)]),
            ports: vec![3003, 5176],
            previous_ports: vec![],
        },
    );
    let slots_path = tmp.path().join("slots.json");
    write_json_atomic(&slots_path, &slots, 0o600).expect("write slots");
    assert_eq!(
        read_json::<SlotsState>(&slots_path).expect("read slots"),
        slots
    );

    let start = StartMarker {
        version: STATE_SCHEMA_VERSION,
        branch: Some("feat/x".into()),
        start_sha: "abc123".into(),
        start_trusted: true,
        last_unmerged_sha: None,
    };
    let start_path = tmp.path().join("grove-start.json");
    write_json_atomic(&start_path, &start, 0o600).expect("write start");
    assert_eq!(
        read_json::<StartMarker>(&start_path).expect("read start"),
        start
    );

    let hydrated = HydratedMarker {
        version: STATE_SCHEMA_VERSION,
        ecosystem_hashes: BTreeMap::from([(".:js".into(), "deadbeef".into())]),
        ports_config_hash: "cafe".into(),
        installed_paths: BTreeMap::from([(".:js".into(), vec!["node_modules".into()])]),
    };
    let hydrated_path = tmp.path().join("grove-hydrated.json");
    write_json_atomic(&hydrated_path, &hydrated, 0o600).expect("write hydrated");
    assert_eq!(
        read_json::<HydratedMarker>(&hydrated_path).expect("read hydrated"),
        hydrated
    );

    let receipt = TrustedReceipt {
        version: STATE_SCHEMA_VERSION,
        head_sha: "deadbeef".into(),
        manifest_hash: "1234".into(),
        pr_confirmed: false,
        grove_toml_hash: Some("5678".into()),
        worktreeinclude_hash: None,
    };
    let receipt_path = tmp.path().join("grove-trusted.json");
    write_json_atomic(&receipt_path, &receipt, 0o600).expect("write receipt");
    assert_eq!(
        read_json::<TrustedReceipt>(&receipt_path).expect("read receipt"),
        receipt
    );

    let sums = LocalSums {
        version: STATE_SCHEMA_VERSION,
        files: BTreeMap::from([(
            ".env.local".into(),
            LocalSumEntry {
                normalized_sha256: "e3b0c442".into(),
                synthesized: false,
            },
        )]),
    };
    let sums_path = tmp.path().join("grove-local-sums.json");
    write_json_atomic(&sums_path, &sums, 0o600).expect("write sums");
    assert_eq!(read_json::<LocalSums>(&sums_path).expect("read sums"), sums);

    let active = ActiveInstall {
        version: STATE_SCHEMA_VERSION,
        pgid: 12345,
        started_at_os: "1700000000:123456".into(),
    };
    let active_path = tmp.path().join("grove-active-install.json");
    write_json_atomic(&active_path, &active, 0o600).expect("write active");
    assert_eq!(
        read_json::<ActiveInstall>(&active_path).expect("read active"),
        active
    );

    for (phase, expected_wire) in [
        (NpmBackupPhase::BackingUp, "\"backing_up\""),
        (NpmBackupPhase::Installing, "\"installing\""),
        (NpmBackupPhase::Committing, "\"committing\""),
    ] {
        let journal = NpmBackupJournal {
            version: STATE_SCHEMA_VERSION,
            phase,
            backup_dir: "/tmp/.grove-npm-backup-1-abcdef".into(),
            entries: vec![NpmBackupEntry {
                rel_path: "node_modules".into(),
                backup_name: "0".into(),
            }],
        };
        let j_path = tmp.path().join("grove-npm-backup.json");
        write_json_atomic(&j_path, &journal, 0o600).expect("write journal");
        let raw = std::fs::read_to_string(&j_path).expect("read raw");
        assert!(
            raw.contains(expected_wire),
            "expected wire phase {expected_wire}, got {raw}"
        );
        assert_eq!(
            read_json::<NpmBackupJournal>(&j_path).expect("read journal"),
            journal
        );
    }

    // Unsupported version (2) is rejected cleanly.
    let bad_ver_path = tmp.path().join("bad-ver.json");
    std::fs::write(&bad_ver_path, r#"{"version": 2, "entries": {}}"#).expect("write bad ver");
    let err = read_json::<SlotsState>(&bad_ver_path).expect_err("version 2 must fail");
    assert!(
        matches!(&err, GroveError::Operational(m) if m.contains("unsupported")),
        "expected unsupported version error, got {err:?}"
    );

    // Missing version field is also rejected cleanly.
    let no_ver_path = tmp.path().join("no-ver.json");
    std::fs::write(&no_ver_path, r#"{"entries": {}}"#).expect("write no ver");
    let err = read_json::<SlotsState>(&no_ver_path).expect_err("missing version must fail");
    assert!(
        matches!(err, GroveError::Operational(_)),
        "expected Operational error for missing version, got {err:?}"
    );
}

#[test]
fn env_secret_mode_rejects_world_permissions() {
    let ok_default = EnvConfig::default();
    assert_eq!(ok_default.parsed_secret_mode().expect("0600"), 0o600);

    let ok_group = EnvConfig {
        secret_mode: "0640".into(),
        ..Default::default()
    };
    assert_eq!(ok_group.parsed_secret_mode().expect("0640"), 0o640);

    let bad_world = EnvConfig {
        secret_mode: "0644".into(),
        ..Default::default()
    };
    assert!(matches!(
        bad_world.parsed_secret_mode(),
        Err(GroveError::SafetyRefusal(_))
    ));
}

#[test]
fn user_config_save_load_and_version_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_path = tmp.path().join("config.toml");

    // Missing file returns default cleanly via load_or_default.
    let loaded = UserConfig::load_or_default(&cfg_path).expect("load_or_default");
    assert_eq!(loaded, UserConfig::default());

    // Roundtrip save_atomic -> load preserves fields and applies mode 0600.
    let mut cfg = UserConfig::default();
    cfg.hydrate.offline_only = Some(true);
    cfg.sync.orphan_idle_hours = Some(48);
    cfg.save_atomic(&cfg_path).expect("save_atomic");
    let mode = std::fs::metadata(&cfg_path)
        .expect("stat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(UserConfig::load(&cfg_path).expect("load"), cfg);

    // Unsupported version rejected for both UserConfig and RepoGroveToml.
    assert!(matches!(
        UserConfig::parse("version = 2\n"),
        Err(GroveError::Operational(_))
    ));
    assert!(matches!(
        RepoGroveToml::parse("version = 2\n"),
        Err(GroveError::Operational(_))
    ));
}

#[test]
fn lock_manager_dry_run_out_of_order_drop_and_security_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let home =
        GroveHome::ensure_initialized_at(tmp.path().join("grove-home")).expect("init grove home");
    let mgr = LockManager::from_home(&home);

    // try_acquire_existing must NOT create a missing lockfile.
    let slots_path = mgr.slots_lock_path();
    assert!(!slots_path.exists());
    let none = mgr
        .try_acquire_existing(LockRank::Slots, &slots_path, None)
        .expect("try_acquire_existing missing");
    assert!(none.is_none());
    assert!(
        !slots_path.exists(),
        "dry-run lock probe must never create lockfile"
    );

    // Out-of-order drop: acquire Config (1) then Slots (6), drop Config (1),
    // Slots (6) is still held so Worktree (2) must STILL fail.
    let cfg_lock = mgr.acquire_config(None).expect("acquire config");
    let slots_lock = mgr.acquire_slots(None).expect("acquire slots");
    drop(cfg_lock);
    let err = mgr
        .acquire_worktree(1, 10, None)
        .expect_err("Worktree must still fail while Slots is held");
    assert!(matches!(
        err,
        GroveError::Operational(ref msg) if msg.contains("lock order violation")
    ));

    // Another manager sees the existing contended lock as None in try_acquire_existing.
    let other_mgr = LockManager::from_home(&home);
    assert!(other_mgr
        .try_acquire_existing(LockRank::Slots, &slots_path, None)
        .expect("contended dry-run returns None")
        .is_none());
    drop(slots_lock);

    // Now that slots.lock exists and is uncontended, try_acquire_existing acquires it.
    let acquired = other_mgr
        .try_acquire_existing(LockRank::Slots, &slots_path, None)
        .expect("uncontended existing lock")
        .expect("should acquire");
    drop(acquired);

    // Path traversal in saved lock repo_id is refused.
    assert!(matches!(
        mgr.acquire_saved("../escape", None),
        Err(GroveError::SafetyRefusal(_))
    ));

    // Symlinked lockfile is refused with SafetyRefusal.
    let real_file = tmp.path().join("outside");
    std::fs::write(&real_file, b"").expect("write outside");
    let sym_lock = home.locks_dir().join("sym.lock");
    std::os::unix::fs::symlink(&real_file, &sym_lock).expect("symlink");
    assert!(matches!(
        mgr.acquire_with_deadline(LockRank::Config, &sym_lock, None, None),
        Err(GroveError::SafetyRefusal(_))
    ));
}

#[test]
fn read_json_reports_unsupported_schema_version_on_breaking_future_shape() {
    let tmp = TempDir::new().expect("tempdir");
    let future_path = tmp.path().join("future-state.json");
    std::fs::write(&future_path, r#"{"version": 99, "new_field": true}"#)
        .expect("write future json");

    let err_start = read_json::<StartMarker>(&future_path).expect_err("future StartMarker");
    assert!(
        matches!(
            err_start,
            GroveError::Operational(ref msg)
                if msg.contains("unsupported grove-start.json schema version 99")
        ),
        "expected unsupported schema version error, got {err_start:?}"
    );

    let err_receipt = read_json::<TrustedReceipt>(&future_path).expect_err("future TrustedReceipt");
    assert!(
        matches!(
            err_receipt,
            GroveError::Operational(ref msg)
                if msg.contains("unsupported grove-trusted.json schema version 99")
        ),
        "expected unsupported schema version error, got {err_receipt:?}"
    );

    let err_install = read_json::<ActiveInstall>(&future_path).expect_err("future ActiveInstall");
    assert!(
        matches!(
            err_install,
            GroveError::Operational(ref msg)
                if msg.contains("unsupported grove-active-install.json schema version 99")
        ),
        "expected unsupported schema version error, got {err_install:?}"
    );
}
