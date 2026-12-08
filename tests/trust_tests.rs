mod support;

use grove::config::{
    write_json_atomic, HydratedMarker, LocalSumEntry, LocalSums, TrustConfig, TrustedReceipt,
    STATE_SCHEMA_VERSION,
};
use grove::exit::GroveError;
use grove::git::{list_worktrees, resolve_baseline, GitRunner};
use grove::trust::{evaluate_trust, prompt_tty_trust, FullTrustSource, TrustContext, TrustState};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use support::{canonical, git_ok, TestRepo};

fn commit_in(wt: &Path, rel: &str, content: &str, msg: &str) -> String {
    let full = wt.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, content).unwrap();
    git_ok(wt, &["add", "--", rel]);
    git_ok(wt, &["commit", "-m", msg]);
    git_ok(wt, &["rev-parse", "HEAD"])
}

fn worktree_gitdir(git: &GitRunner, repo: &TestRepo, wt_path: &Path) -> PathBuf {
    let wts = list_worktrees(git, &repo.path).unwrap();
    let canon = canonical(wt_path);
    wts.into_iter()
        .find(|w| w.path == canon)
        .unwrap_or_else(|| panic!("worktree {} not found", canon.display()))
        .gitdir
}

fn make_ctx(
    git: &GitRunner,
    repo: &TestRepo,
    wt_path: &Path,
    trust_config: TrustConfig,
) -> TrustContext {
    let baseline = resolve_baseline(git, &repo.common_dir(), None).unwrap();
    let gitdir = worktree_gitdir(git, repo, wt_path);
    TrustContext {
        git: git.clone(),
        enrolled: true,
        common_dir: repo.common_dir(),
        worktree_path: canonical(wt_path),
        gitdir,
        trust_config,
        baseline,
        target_head_oid: None,
        current_manifest_hash: None,
        current_grove_toml_hash: None,
        current_worktreeinclude_hash: None,
    }
}

/// Pushes a commit directly to `origin` on `branch` via a temporary clone and fetches into `repo`.
fn push_to_origin_and_fetch(
    repo: &TestRepo,
    branch: &str,
    rel: &str,
    content: &str,
    msg: &str,
) -> String {
    let origin = repo.origin.as_ref().expect("origin required");
    let pusher = repo
        .root
        .join(format!("pusher-{}", branch.replace('/', "-")));
    if pusher.exists() {
        fs::remove_dir_all(&pusher).unwrap();
    }
    git_ok(
        &repo.root,
        &["clone", origin.to_str().unwrap(), pusher.to_str().unwrap()],
    );
    git_ok(&pusher, &["config", "user.name", "Collab"]);
    git_ok(&pusher, &["config", "user.email", "collab@example.com"]);
    git_ok(&pusher, &["config", "commit.gpgsign", "false"]);
    let current = git_ok(&pusher, &["symbolic-ref", "--short", "HEAD"]);
    if current != branch {
        git_ok(&pusher, &["checkout", "-b", branch]);
    }
    let oid = commit_in(&pusher, rel, content, msg);
    git_ok(
        &pusher,
        &["push", "origin", &format!("HEAD:refs/heads/{branch}")],
    );
    fs::remove_dir_all(&pusher).unwrap();
    repo.git(&["fetch", "origin"]);
    oid
}

#[test]
fn inductive_lineage_covers_local_commits_merge_rebase_stacked_and_reattached_branches() {
    let git = GitRunner::new();
    let repo = TestRepo::new_with_origin("main");

    // 1. Grove-style branch + 3 local commits + local amend -> FullTrust (VerifiedLocalLineage)
    let wt1 = repo.add_worktree("wt1", "feat-a");
    commit_in(&wt1, "a1.txt", "1\n", "commit 1");
    commit_in(&wt1, "a2.txt", "2\n", "commit 2");
    commit_in(&wt1, "a3.txt", "3\n", "commit 3");
    fs::write(wt1.join("a3.txt"), "3-amended\n").unwrap();
    git_ok(&wt1, &["add", "a3.txt"]);
    git_ok(&wt1, &["commit", "--amend", "--no-edit"]);

    let state1 = evaluate_trust(&make_ctx(&git, &repo, &wt1, TrustConfig::default())).unwrap();
    assert_eq!(
        state1,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 2. Advance origin/main and `git merge origin/main` in wt1 -> FullTrust
    push_to_origin_and_fetch(&repo, "main", "upstream1.txt", "u1\n", "upstream commit 1");
    git_ok(&wt1, &["merge", "--no-edit", "origin/main"]);

    let state2 = evaluate_trust(&make_ctx(&git, &repo, &wt1, TrustConfig::default())).unwrap();
    assert_eq!(
        state2,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 3. `git pull --rebase` and `git rebase origin/main` -> FullTrust
    let wt_rebase = repo.add_worktree("wt-rebase", "feat-rebase");
    commit_in(&wt_rebase, "r1.txt", "r1\n", "rebase commit 1");
    commit_in(&wt_rebase, "r2.txt", "r2\n", "rebase commit 2");
    push_to_origin_and_fetch(&repo, "main", "upstream2.txt", "u2\n", "upstream commit 2");
    git_ok(&wt_rebase, &["pull", "--rebase", "origin", "main"]);

    let state3a =
        evaluate_trust(&make_ctx(&git, &repo, &wt_rebase, TrustConfig::default())).unwrap();
    assert_eq!(
        state3a,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    push_to_origin_and_fetch(&repo, "main", "upstream3.txt", "u3\n", "upstream commit 3");
    git_ok(&wt_rebase, &["rebase", "origin/main"]);
    let state3b =
        evaluate_trust(&make_ctx(&git, &repo, &wt_rebase, TrustConfig::default())).unwrap();
    assert_eq!(
        state3b,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 4. Stacked branch created from feat-a in fresh worktree -> FullTrust (via refs/heads/feat-a reflog)
    let wt_stacked = repo.root.join("wt-stacked");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "feat-b",
        wt_stacked.to_str().unwrap(),
        "feat-a",
    ]);
    let wt_stacked = canonical(&wt_stacked);
    let state4 =
        evaluate_trust(&make_ctx(&git, &repo, &wt_stacked, TrustConfig::default())).unwrap();
    assert_eq!(
        state4,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 5. Remove wt1 and wt-rebase, then create new worktrees on feat-a and feat-rebase -> FullTrust
    repo.git(&["worktree", "remove", wt1.to_str().unwrap()]);
    repo.git(&["worktree", "remove", wt_rebase.to_str().unwrap()]);

    let wt1_reattached = repo.root.join("wt1-reattached");
    repo.git(&[
        "worktree",
        "add",
        wt1_reattached.to_str().unwrap(),
        "feat-a",
    ]);
    let wt1_reattached = canonical(&wt1_reattached);
    let state5a = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt1_reattached,
        TrustConfig::default(),
    ))
    .unwrap();
    assert_eq!(
        state5a,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    let wt_rebase_reattached = repo.root.join("wt-rebase-reattached");
    repo.git(&[
        "worktree",
        "add",
        wt_rebase_reattached.to_str().unwrap(),
        "feat-rebase",
    ]);
    let wt_rebase_reattached = canonical(&wt_rebase_reattached);
    let state5b = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_rebase_reattached,
        TrustConfig::default(),
    ))
    .unwrap();
    assert_eq!(
        state5b,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 6. Codex detached HEAD commits -> FullTrust (NOT UntrustedPr)
    let wt_codex = repo.add_worktree_detached("wt-codex", "origin/main");
    commit_in(&wt_codex, "codex1.txt", "c1\n", "codex step 1");
    commit_in(&wt_codex, "codex2.txt", "c2\n", "codex step 2");
    let state6 = evaluate_trust(&make_ctx(&git, &repo, &wt_codex, TrustConfig::default())).unwrap();
    assert_eq!(
        state6,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );

    // 7. Revert of a trusted local commit -> FullTrust
    git_ok(&wt_codex, &["revert", "--no-edit", "HEAD"]);
    let state7 = evaluate_trust(&make_ctx(&git, &repo, &wt_codex, TrustConfig::default())).unwrap();
    assert_eq!(
        state7,
        TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage
        }
    );
}

#[test]
fn lineage_blocks_fetch_head_amend_and_remote_branches_false() {
    let git = GitRunner::new();
    let repo = TestRepo::new_with_origin("main");

    // Create an untrusted external fork with a commit branched directly off origin/main.
    let fork_path = repo.root.join("fork-repo");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_path.to_str().unwrap(),
        ],
    );
    git_ok(&fork_path, &["config", "user.name", "Fork Attacker"]);
    git_ok(&fork_path, &["config", "user.email", "attacker@fork.test"]);
    git_ok(&fork_path, &["config", "commit.gpgsign", "false"]);
    git_ok(&fork_path, &["checkout", "-b", "evil-pr"]);
    commit_in(&fork_path, "evil.txt", "pwn\n", "fork PR commit");

    // Fetch fork commit into repo as FETCH_HEAD (detached, parent IS origin/main).
    let wt_amend = repo.add_worktree_detached("wt-amend", "origin/main");
    git_ok(
        &wt_amend,
        &["fetch", fork_path.to_str().unwrap(), "evil-pr"],
    );
    git_ok(&wt_amend, &["checkout", "FETCH_HEAD"]);

    let before_amend =
        evaluate_trust(&make_ctx(&git, &repo, &wt_amend, TrustConfig::default())).unwrap();
    assert!(
        matches!(before_amend, TrustState::UntrustedPr { .. }),
        "detached FETCH_HEAD fork commit must be UntrustedPr, got {before_amend:?}"
    );

    // Amending FETCH_HEAD creates a commit whose parent is origin/main, but reflog old_oid is untrusted FETCH_HEAD!
    git_ok(&wt_amend, &["commit", "--amend", "--no-edit"]);
    let after_amend =
        evaluate_trust(&make_ctx(&git, &repo, &wt_amend, TrustConfig::default())).unwrap();
    assert!(
        !matches!(after_amend, TrustState::FullTrust { .. }),
        "git checkout FETCH_HEAD && git commit --amend MUST NOT become FullTrust, got {after_amend:?}"
    );
    assert!(
        matches!(after_amend, TrustState::UntrustedPr { .. }),
        "detached amended FETCH_HEAD should remain UntrustedPr, got {after_amend:?}"
    );

    // Even on a named branch without PR metadata, checkout -b from FETCH_HEAD + amend must NOT be FullTrust.
    let wt_named_amend = repo.add_worktree_detached("wt-named-amend", "origin/main");
    git_ok(
        &wt_named_amend,
        &["fetch", fork_path.to_str().unwrap(), "evil-pr"],
    );
    git_ok(
        &wt_named_amend,
        &["checkout", "-b", "sneaky-local", "FETCH_HEAD"],
    );
    git_ok(&wt_named_amend, &["commit", "--amend", "--no-edit"]);
    let named_amend_state = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_named_amend,
        TrustConfig::default(),
    ))
    .unwrap();
    assert!(
        matches!(named_amend_state, TrustState::Unverified { .. }),
        "named branch amended from FETCH_HEAD must be Unverified (not FullTrust), got {named_amend_state:?}"
    );

    // Collaborator branch pushed to origin (`origin/collab-pr`):
    let collab_oid = push_to_origin_and_fetch(
        &repo,
        "collab-pr",
        "collab.txt",
        "hello\n",
        "collaborator commit",
    );
    let wt_collab = repo.root.join("wt-collab");
    repo.git(&[
        "worktree",
        "add",
        "--track",
        "-b",
        "collab-pr",
        wt_collab.to_str().unwrap(),
        "origin/collab-pr",
    ]);
    let wt_collab = canonical(&wt_collab);

    // With trust.remote_branches = true -> FullTrust (TrustedRemoteBranch).
    let with_remote_true =
        evaluate_trust(&make_ctx(&git, &repo, &wt_collab, TrustConfig::default())).unwrap();
    assert_eq!(
        with_remote_true,
        TrustState::FullTrust {
            source: FullTrustSource::TrustedRemoteBranch {
                upstream: "refs/remotes/origin/collab-pr".to_string(),
            }
        }
    );

    // With trust.remote_branches = false -> fails Conditions (b) and (c) -> Unverified!
    let remote_false_cfg = TrustConfig {
        trusted_remotes: vec!["origin".to_string()],
        remote_branches: false,
    };
    let with_remote_false =
        evaluate_trust(&make_ctx(&git, &repo, &wt_collab, remote_false_cfg.clone())).unwrap();
    assert!(
        matches!(with_remote_false, TrustState::Unverified { .. }),
        "with remote_branches=false, origin/collab-pr must fail (b) & (c), got {with_remote_false:?}"
    );

    // Add a PR ref (`refs/pull/42/head`) pointing at collab_oid:
    // - remote_branches = true: UNTRUSTED_PR exemption applies -> FullTrust
    // - remote_branches = false: UNTRUSTED_PR exemption does NOT apply -> UntrustedPr!
    repo.git(&["update-ref", "refs/pull/42/head", &collab_oid]);
    let pr_ref_with_true =
        evaluate_trust(&make_ctx(&git, &repo, &wt_collab, TrustConfig::default())).unwrap();
    assert!(
        matches!(pr_ref_with_true, TrustState::FullTrust { .. }),
        "with remote_branches=true, trusted remote branch exempts UNTRUSTED_PR, got {pr_ref_with_true:?}"
    );
    let pr_ref_with_false =
        evaluate_trust(&make_ctx(&git, &repo, &wt_collab, remote_false_cfg)).unwrap();
    assert!(
        matches!(pr_ref_with_false, TrustState::UntrustedPr { .. }),
        "with remote_branches=false, UNTRUSTED_PR exemption must NOT apply, got {pr_ref_with_false:?}"
    );

    // Remote PR ref (`refs/remotes/origin/pr/77`) must NEVER be trusted even with remote_branches = true!
    let fork_oid = git_ok(&fork_path, &["rev-parse", "HEAD"]);
    repo.git(&["fetch", fork_path.to_str().unwrap(), "evil-pr"]);
    repo.git(&["update-ref", "refs/remotes/origin/pr/77", &fork_oid]);
    let wt_remote_pr = repo.root.join("wt-remote-pr");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "pr-77",
        wt_remote_pr.to_str().unwrap(),
        "refs/remotes/origin/pr/77",
    ]);
    let wt_remote_pr = canonical(&wt_remote_pr);
    let remote_pr_state = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_remote_pr,
        TrustConfig::default(),
    ))
    .unwrap();
    assert!(
        matches!(remote_pr_state, TrustState::UntrustedPr { .. }),
        "refs/remotes/origin/pr/* must be UntrustedPr even when remote_branches=true, got {remote_pr_state:?}"
    );
}

#[test]
fn blocked_trust_downgrade_ignores_synthesized_ports_but_fires_on_real_secrets() {
    let git = GitRunner::new();
    let repo = TestRepo::new_with_origin("main");

    // Create a fork commit and check it out as a PR ref.
    let fork_path = repo.root.join("fork-pr");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_path.to_str().unwrap(),
        ],
    );
    git_ok(&fork_path, &["config", "user.name", "Fork"]);
    git_ok(&fork_path, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_path, &["config", "commit.gpgsign", "false"]);
    git_ok(&fork_path, &["checkout", "-b", "pr-branch"]);
    let fork_oid = commit_in(&fork_path, "pr.txt", "hello pr\n", "fork pr commit");

    repo.git(&["fetch", fork_path.to_str().unwrap(), "pr-branch"]);
    repo.git(&["update-ref", "refs/pull/101/head", &fork_oid]);

    let wt_pr = repo.root.join("wt-pr");
    repo.git(&[
        "worktree",
        "add",
        "-b",
        "review-pr-101",
        wt_pr.to_str().unwrap(),
        "refs/pull/101/head",
    ]);
    let wt_pr = canonical(&wt_pr);
    let wt_pr_gitdir = worktree_gitdir(&git, &repo, &wt_pr);

    // Write grove-local-sums.json containing ONLY a synthesized:true port-only .env.local entry.
    let synth_only = LocalSums {
        version: STATE_SCHEMA_VERSION,
        files: BTreeMap::from([(
            ".env.local".to_string(),
            LocalSumEntry {
                normalized_sha256:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                synthesized: true,
            },
        )]),
    };
    write_json_atomic(
        &wt_pr_gitdir.join("grove-local-sums.json"),
        &synth_only,
        0o600,
    )
    .unwrap();

    // Must remain UntrustedPr (NEVER BlockedTrustDowngrade!).
    let state_synth =
        evaluate_trust(&make_ctx(&git, &repo, &wt_pr, TrustConfig::default())).unwrap();
    assert!(
        matches!(state_synth, TrustState::UntrustedPr { .. }),
        "synthesized-only .env.local must NOT trigger BlockedTrustDowngrade, got {state_synth:?}"
    );

    // Adding a real copied secret (synthesized: false) MUST trigger BlockedTrustDowngrade!
    let mut with_real_secret = synth_only.clone();
    with_real_secret.files.insert(
        ".env".to_string(),
        LocalSumEntry {
            normalized_sha256: "deadbeef".to_string(),
            synthesized: false,
        },
    );
    write_json_atomic(
        &wt_pr_gitdir.join("grove-local-sums.json"),
        &with_real_secret,
        0o600,
    )
    .unwrap();

    let state_secret =
        evaluate_trust(&make_ctx(&git, &repo, &wt_pr, TrustConfig::default())).unwrap();
    assert!(
        matches!(state_secret, TrustState::BlockedTrustDowngrade { .. }),
        "real secret (synthesized:false) must trigger BlockedTrustDowngrade, got {state_secret:?}"
    );

    // Exact pr_confirmed:true receipt matching head_sha + manifest_hash + config hashes upgrades to FullTrust!
    let receipt = TrustedReceipt {
        version: STATE_SCHEMA_VERSION,
        head_sha: fork_oid.clone(),
        manifest_hash: "manifest-abc".to_string(),
        pr_confirmed: true,
        grove_toml_hash: Some("toml-123".to_string()),
        worktreeinclude_hash: None,
    };
    write_json_atomic(&wt_pr_gitdir.join("grove-trusted.json"), &receipt, 0o600).unwrap();

    let mut ctx_with_receipt = make_ctx(&git, &repo, &wt_pr, TrustConfig::default());
    ctx_with_receipt.current_manifest_hash = Some("manifest-abc".to_string());
    ctx_with_receipt.current_grove_toml_hash = Some("toml-123".to_string());
    assert_eq!(
        evaluate_trust(&ctx_with_receipt).unwrap(),
        TrustState::FullTrust {
            source: FullTrustSource::TrustedReceipt { pr_confirmed: true }
        }
    );

    // Mismatched manifest_hash invalidates the receipt -> BlockedTrustDowngrade again!
    ctx_with_receipt.current_manifest_hash = Some("manifest-changed".to_string());
    assert!(matches!(
        evaluate_trust(&ctx_with_receipt).unwrap(),
        TrustState::BlockedTrustDowngrade { .. }
    ));

    // Previously Full-Trust worktree (grove-hydrated.json exists) switched to UNVERIFIED -> BlockedTrustDowngrade!
    let wt_unverified = repo.add_worktree("wt-unverified", "unverified-branch");
    let wt_unverified_gitdir = worktree_gitdir(&git, &repo, &wt_unverified);
    write_json_atomic(
        &wt_unverified_gitdir.join("grove-hydrated.json"),
        &HydratedMarker::default(),
        0o600,
    )
    .unwrap();
    // Create a second commit not under refs/pull/* and force-point unverified-branch to it (no local lineage).
    git_ok(
        &fork_path,
        &["checkout", "-b", "unverified-src", "origin/main"],
    );
    let unv_oid = commit_in(&fork_path, "u.txt", "u\n", "external commit");
    repo.git(&["fetch", fork_path.to_str().unwrap(), "unverified-src"]);
    git_ok(&wt_unverified, &["reset", "--hard", &unv_oid]);

    let state_unv_downgrade = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_unverified,
        TrustConfig::default(),
    ))
    .unwrap();
    assert!(
        matches!(state_unv_downgrade, TrustState::BlockedTrustDowngrade { .. }),
        "prior grove-hydrated.json switched to UNVERIFIED must trigger BlockedTrustDowngrade, got {state_unv_downgrade:?}"
    );
}

#[test]
fn non_tty_trust_refused_in_all_states_and_pr_tty_requires_typing_trust() {
    let pr_state = TrustState::UntrustedPr {
        reason: "refs/pull/42/head".into(),
    };
    let unverified_state = TrustState::Unverified {
        reason: "no verified local lineage".into(),
    };
    let downgrade_state = TrustState::BlockedTrustDowngrade {
        reason: "prior secrets on disk".into(),
    };
    let unenrolled_state = TrustState::Unenrolled;
    let full_trust_state = TrustState::FullTrust {
        source: FullTrustSource::BaselineAncestor,
    };

    // Non-TTY MUST fail with TrustRefusal in ALL states!
    for state in [
        &pr_state,
        &unverified_state,
        &downgrade_state,
        &unenrolled_state,
        &full_trust_state,
    ] {
        let mut input = Cursor::new(b"trust\n".to_vec());
        let mut output = Vec::new();
        let err = prompt_tty_trust(state, false, &mut input, &mut output)
            .expect_err("non-TTY trust must be refused in all states");
        assert!(
            matches!(err, GroveError::TrustRefusal(_)),
            "expected TrustRefusal for {state:?}, got {err:?}"
        );
    }

    // UntrustedPr on interactive TTY requires exact "trust" (NOT "yes", "y", or "TRUST").
    for rejected in ["yes\n", "y\n", "TRUST\n", "trust please\n", "\n"] {
        let mut input = Cursor::new(rejected.as_bytes().to_vec());
        let mut output = Vec::new();
        let accepted = prompt_tty_trust(&pr_state, true, &mut input, &mut output).unwrap();
        assert!(!accepted, "UntrustedPr must reject {rejected:?} on TTY");
    }

    let mut input = Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    assert!(prompt_tty_trust(&pr_state, true, &mut input, &mut output).unwrap());

    // BlockedTrustDowngrade on TTY also requires exact "trust".
    let mut input = Cursor::new(b"yes\n".to_vec());
    let mut output = Vec::new();
    assert!(!prompt_tty_trust(&downgrade_state, true, &mut input, &mut output).unwrap());

    let mut input = Cursor::new(b"trust\n".to_vec());
    let mut output = Vec::new();
    assert!(prompt_tty_trust(&downgrade_state, true, &mut input, &mut output).unwrap());

    // Unverified on TTY accepts "yes" / "y" and rejects "no" / empty.
    let mut input = Cursor::new(b"yes\n".to_vec());
    let mut output = Vec::new();
    assert!(prompt_tty_trust(&unverified_state, true, &mut input, &mut output).unwrap());

    let mut input = Cursor::new(b"no\n".to_vec());
    let mut output = Vec::new();
    assert!(!prompt_tty_trust(&unverified_state, true, &mut input, &mut output).unwrap());
}

#[test]
fn trust_blocks_git_replace_untrusted_rebase_merge_and_branch_pr_config() {
    let git = GitRunner::new();
    let repo = TestRepo::new_with_origin("main");

    // Unenrolled context immediately returns TrustState::Unenrolled.
    let wt_check = repo.add_worktree("wt-check", "check-branch");
    let mut unenrolled_ctx = make_ctx(&git, &repo, &wt_check, TrustConfig::default());
    unenrolled_ctx.enrolled = false;
    assert_eq!(
        evaluate_trust(&unenrolled_ctx).unwrap(),
        TrustState::Unenrolled
    );

    // Create an untrusted external fork commit.
    let fork_path = repo.root.join("fork-sec");
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_path.to_str().unwrap(),
        ],
    );
    git_ok(&fork_path, &["config", "user.name", "Fork"]);
    git_ok(&fork_path, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_path, &["config", "commit.gpgsign", "false"]);
    git_ok(&fork_path, &["checkout", "-b", "fork-feat"]);
    let fork_oid = commit_in(&fork_path, "fork.txt", "untrusted\n", "fork commit");

    // 1. `git replace` pointing an untrusted commit to origin/main MUST NOT bypass `--no-replace-objects`.
    let wt_replace = repo.add_worktree_detached("wt-replace", "origin/main");
    git_ok(
        &wt_replace,
        &["fetch", fork_path.to_str().unwrap(), "fork-feat"],
    );
    git_ok(&wt_replace, &["checkout", &fork_oid]);
    let main_oid = repo.head_oid();
    repo.git(&["replace", &fork_oid, &main_oid]);
    let replace_state =
        evaluate_trust(&make_ctx(&git, &repo, &wt_replace, TrustConfig::default())).unwrap();
    assert!(
        matches!(replace_state, TrustState::UntrustedPr { .. }),
        "git replace must not fool --no-replace-objects trust check, got {replace_state:?}"
    );
    repo.git(&["replace", "-d", &fork_oid]);

    // 2. Merging untrusted FETCH_HEAD into a trusted branch MUST NOT stay FullTrust.
    let wt_bad_merge = repo.add_worktree("wt-bad-merge", "bad-merge");
    commit_in(
        &wt_bad_merge,
        "local.txt",
        "local\n",
        "trusted local commit",
    );
    git_ok(
        &wt_bad_merge,
        &["fetch", fork_path.to_str().unwrap(), "fork-feat"],
    );
    git_ok(&wt_bad_merge, &["merge", "--no-edit", "FETCH_HEAD"]);
    let bad_merge_state = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_bad_merge,
        TrustConfig::default(),
    ))
    .unwrap();
    assert!(
        matches!(bad_merge_state, TrustState::Unverified { .. }),
        "merging untrusted FETCH_HEAD must fail trust, got {bad_merge_state:?}"
    );

    // 3. Rebasing untrusted FETCH_HEAD onto trusted origin/main MUST NOT become FullTrust.
    push_to_origin_and_fetch(&repo, "main", "up.txt", "up\n", "advance origin/main");
    let wt_bad_rebase = repo.add_worktree_detached("wt-bad-rebase", "origin/main");
    git_ok(
        &wt_bad_rebase,
        &["fetch", fork_path.to_str().unwrap(), "fork-feat"],
    );
    git_ok(
        &wt_bad_rebase,
        &["checkout", "-b", "bad-rebase", "FETCH_HEAD"],
    );
    git_ok(&wt_bad_rebase, &["rebase", "origin/main"]);
    let bad_rebase_state = evaluate_trust(&make_ctx(
        &git,
        &repo,
        &wt_bad_rebase,
        TrustConfig::default(),
    ))
    .unwrap();
    assert!(
        matches!(bad_rebase_state, TrustState::Unverified { .. }),
        "rebasing untrusted FETCH_HEAD onto origin/main must fail trust, got {bad_rebase_state:?}"
    );

    // 4. Branch PR config signals: github-pr-owner-number, untrusted remote, and non-refs/heads/* merge.
    let wt_cfg_pr = repo.add_worktree("wt-cfg-pr", "pr-cfg-branch");
    commit_in(&wt_cfg_pr, "p.txt", "p\n", "local commit on pr-cfg-branch");
    assert!(matches!(
        evaluate_trust(&make_ctx(&git, &repo, &wt_cfg_pr, TrustConfig::default())).unwrap(),
        TrustState::FullTrust { .. }
    ));

    repo.git(&[
        "config",
        "branch.pr-cfg-branch.github-pr-owner-number",
        "forkuser#42",
    ]);
    assert!(matches!(
        evaluate_trust(&make_ctx(&git, &repo, &wt_cfg_pr, TrustConfig::default())).unwrap(),
        TrustState::UntrustedPr { .. }
    ));
    repo.git(&[
        "config",
        "--unset",
        "branch.pr-cfg-branch.github-pr-owner-number",
    ]);

    repo.git(&[
        "config",
        "branch.pr-cfg-branch.remote",
        "https://github.com/forkuser/repo.git",
    ]);
    assert!(matches!(
        evaluate_trust(&make_ctx(&git, &repo, &wt_cfg_pr, TrustConfig::default())).unwrap(),
        TrustState::UntrustedPr { .. }
    ));
    repo.git(&["config", "--unset", "branch.pr-cfg-branch.remote"]);

    repo.git(&["config", "branch.pr-cfg-branch.merge", "refs/pull/42/head"]);
    assert!(matches!(
        evaluate_trust(&make_ctx(&git, &repo, &wt_cfg_pr, TrustConfig::default())).unwrap(),
        TrustState::UntrustedPr { .. }
    ));
}
