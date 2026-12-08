use crate::config::{read_json, LocalSums, StartMarker, TrustConfig, TrustedReceipt};
use crate::exit::GroveError;
use crate::git::{GitMode, GitOutput, GitRunner, ResolvedBaseline};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

/// Maximum recursion / lineage depth for the inductive `is_trusted(C)` predicate (§6.4).
pub const MAX_TRUST_DEPTH: usize = 500;

/// Maximum anchor OIDs passed in one `git rev-list --not` batch.
const ANCESTOR_BATCH_SIZE: usize = 256;

/// Reason a checkout attained [`TrustState::FullTrust`] (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FullTrustSource {
    /// Condition (a): `HEAD` is an ancestor of `baseline`.
    BaselineAncestor,
    /// Condition (b): `trust.remote_branches == true` and named branch's `@{upstream}`
    /// is a trusted remote `refs/heads/*` ref containing `HEAD`.
    TrustedRemoteBranch { upstream: String },
    /// Condition (c): inductive `is_trusted(HEAD)` holds over enrolled worktrees' `HEAD`
    /// and shared `refs/heads/*` reflogs.
    VerifiedLocalLineage,
    /// Condition (d): exact matching `<gitdir>/grove-trusted.json` receipt.
    TrustedReceipt { pr_confirmed: bool },
}

/// 5-state workspace-trust state machine (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustState {
    Unenrolled,
    UntrustedPr { reason: String },
    BlockedTrustDowngrade { reason: String },
    FullTrust { source: FullTrustSource },
    Unverified { reason: String },
}

/// Input context for [`evaluate_trust`].
#[derive(Debug, Clone)]
pub struct TrustContext {
    pub git: GitRunner,
    pub enrolled: bool,
    pub common_dir: PathBuf,
    pub worktree_path: PathBuf,
    pub gitdir: PathBuf,
    pub trust_config: TrustConfig,
    pub baseline: ResolvedBaseline,
    /// Optional explicit commit OID to evaluate instead of `<gitdir>/HEAD`.
    pub target_head_oid: Option<String>,
    /// Current `manifest_hash` for validating `<gitdir>/grove-trusted.json` receipts.
    pub current_manifest_hash: Option<String>,
    /// Current `.grove.toml` hash for validating `<gitdir>/grove-trusted.json` receipts.
    pub current_grove_toml_hash: Option<String>,
    /// Current `.worktreeinclude` hash for validating `<gitdir>/grove-trusted.json` receipts.
    pub current_worktreeinclude_hash: Option<String>,
}

/// Evaluates the 5-state workspace-trust machine (§6.4) using `GitMode::PreTrust` and
/// `--no-replace-objects` for all Git ancestry, reflog, and rev-parse queries.
pub fn evaluate_trust(ctx: &TrustContext) -> Result<TrustState, GroveError> {
    if !ctx.enrolled {
        return Ok(TrustState::Unenrolled);
    }

    let Some(head_oid) = resolve_head_oid(ctx)? else {
        let prior = has_prior_full_trust_hydration(&ctx.gitdir)?;
        if prior {
            return Ok(TrustState::BlockedTrustDowngrade {
                reason: "prior Full-Trust hydrated worktree has unborn HEAD".into(),
            });
        }
        return Ok(TrustState::Unverified {
            reason: "unborn HEAD".into(),
        });
    };

    let current_branch = resolve_current_branch(ctx)?;
    let is_detached = current_branch.is_none();
    let prior_full_trust = has_prior_full_trust_hydration(&ctx.gitdir)?;

    let raw_receipt = load_optional_json::<TrustedReceipt>(&ctx.gitdir.join("grove-trusted.json"))?;
    let matching_receipt = raw_receipt.as_ref().and_then(|r| {
        if receipt_matches(r, &head_oid, ctx) {
            Some(r.clone())
        } else {
            None
        }
    });

    let trusted_remotes = effective_trusted_remotes(ctx);
    let trusted_remote_refs = if ctx.trust_config.remote_branches {
        collect_trusted_remote_branch_refs(&ctx.git, &ctx.common_dir, &trusted_remotes)?
    } else {
        BTreeMap::new()
    };
    let trusted_remote_oids: Vec<String> = trusted_remote_refs
        .values()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let is_ancestor_of_baseline = is_ancestor_of_any(
        &ctx.git,
        &ctx.common_dir,
        &head_oid,
        std::slice::from_ref(&ctx.baseline.oid),
    )?;
    let is_ancestor_of_trusted_remote =
        if ctx.trust_config.remote_branches && !trusted_remote_oids.is_empty() {
            is_ancestor_of_any(&ctx.git, &ctx.common_dir, &head_oid, &trusted_remote_oids)?
        } else {
            false
        };

    let mut evaluator = LazyLineageEvaluator::new(
        ctx,
        &head_oid,
        &trusted_remote_oids,
        raw_receipt.as_ref(),
        matching_receipt.as_ref(),
    );

    // -----------------------------------------------------------------------
    // 1. UNTRUSTED_PR (wins unless exact `pr_confirmed` receipt)
    // -----------------------------------------------------------------------
    let exempt_from_untrusted_pr = is_ancestor_of_baseline
        || (ctx.trust_config.remote_branches && is_ancestor_of_trusted_remote);

    if !exempt_from_untrusted_pr {
        if let Some(pr_reason) = detect_untrusted_pr(
            ctx,
            &head_oid,
            current_branch.as_deref(),
            is_detached,
            &trusted_remotes,
            &trusted_remote_oids,
            &mut evaluator,
        )? {
            if let Some(ref receipt) = matching_receipt {
                if receipt.pr_confirmed {
                    return Ok(TrustState::FullTrust {
                        source: FullTrustSource::TrustedReceipt { pr_confirmed: true },
                    });
                }
            }
            if prior_full_trust {
                return Ok(TrustState::BlockedTrustDowngrade {
                    reason: format!(
                        "prior Full-Trust hydrated worktree switched to untrusted PR ({pr_reason})"
                    ),
                });
            }
            return Ok(TrustState::UntrustedPr { reason: pr_reason });
        }
    }

    // -----------------------------------------------------------------------
    // 2. FULL_TRUST Conditions (a)–(d)
    // -----------------------------------------------------------------------
    // (a) HEAD is ancestor of baseline
    if is_ancestor_of_baseline {
        return Ok(TrustState::FullTrust {
            source: FullTrustSource::BaselineAncestor,
        });
    }

    // (b) trust.remote_branches == true AND named branch whose @{upstream} is a
    //     trusted remote refs/heads/* ref and HEAD is ancestor of it
    if ctx.trust_config.remote_branches && current_branch.is_some() {
        if let Some(upstream_ref) = resolve_upstream_full_ref(ctx)? {
            if let Some(upstream_oid) = trusted_remote_refs.get(&upstream_ref) {
                if is_ancestor_of_any(
                    &ctx.git,
                    &ctx.common_dir,
                    &head_oid,
                    std::slice::from_ref(upstream_oid),
                )? {
                    return Ok(TrustState::FullTrust {
                        source: FullTrustSource::TrustedRemoteBranch {
                            upstream: upstream_ref,
                        },
                    });
                }
            }
        }
    }

    // (c) Inductive verified local lineage `is_trusted(HEAD)`
    if evaluator.is_trusted(&head_oid)? {
        return Ok(TrustState::FullTrust {
            source: FullTrustSource::VerifiedLocalLineage,
        });
    }

    // (d) Matching `<gitdir>/grove-trusted.json` receipt
    if let Some(receipt) = matching_receipt {
        return Ok(TrustState::FullTrust {
            source: FullTrustSource::TrustedReceipt {
                pr_confirmed: receipt.pr_confirmed,
            },
        });
    }

    // -----------------------------------------------------------------------
    // 3. BLOCKED_TRUST_DOWNGRADE vs UNVERIFIED
    // -----------------------------------------------------------------------
    if prior_full_trust {
        return Ok(TrustState::BlockedTrustDowngrade {
            reason: "prior Full-Trust hydrated worktree switched to unverified commit".into(),
        });
    }

    Ok(TrustState::Unverified {
        reason: "HEAD is not reachable from baseline, trusted remote branches, or verified local lineage".into(),
    })
}

/// Interactive TTY confirmation prompt for `--trust` (§6.4).
///
/// Refuses non-TTY invocations in ALL states with [`GroveError::TrustRefusal`].
/// Requires typing exact `"trust"` on [`TrustState::UntrustedPr`] and
/// [`TrustState::BlockedTrustDowngrade`].
pub fn prompt_tty_trust(
    state: &TrustState,
    is_tty: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<bool, GroveError> {
    if !is_tty {
        return Err(GroveError::TrustRefusal(
            "refusing --trust without an interactive TTY".into(),
        ));
    }

    match state {
        TrustState::Unenrolled => Err(GroveError::TrustRefusal(
            "repository is not enrolled; run `grove init` first".into(),
        )),
        TrustState::FullTrust { .. } => Ok(true),
        TrustState::UntrustedPr { reason } => {
            writeln!(
                output,
                "WARNING: Untrusted PR checkout ({reason}). Secrets and automatic installs are blocked."
            )?;
            write!(
                output,
                "Type 'trust' to confirm granting trust to this commit: "
            )?;
            output.flush()?;
            let mut line = String::new();
            input.read_line(&mut line)?;
            let answer = line.trim_end_matches(['\r', '\n']);
            Ok(answer == "trust")
        }
        TrustState::BlockedTrustDowngrade { reason } => {
            writeln!(
                output,
                "WARNING: Trust downgrade blocked ({reason}). Existing secrets remain on disk; review untrusted branches/PRs in a fresh secret-free worktree."
            )?;
            write!(
                output,
                "Type 'trust' to override and confirm trust for this commit: "
            )?;
            output.flush()?;
            let mut line = String::new();
            input.read_line(&mut line)?;
            let answer = line.trim_end_matches(['\r', '\n']);
            Ok(answer == "trust")
        }
        TrustState::Unverified { reason } => {
            writeln!(
                output,
                "Unverified checkout ({reason}). Grant trust to this commit?"
            )?;
            write!(output, "Confirm trust [y/N]: ")?;
            output.flush()?;
            let mut line = String::new();
            input.read_line(&mut line)?;
            let answer = line.trim().to_ascii_lowercase();
            Ok(matches!(answer.as_str(), "y" | "yes" | "trust"))
        }
    }
}

// ---------------------------------------------------------------------------
// Prior Full-Trust Hydration & Receipt Helpers
// ---------------------------------------------------------------------------

/// Returns `true` ONLY when the worktree had a prior Full-Trust hydration:
/// `<gitdir>/grove-hydrated.json` exists OR any entry in `<gitdir>/grove-local-sums.json`
/// has `synthesized == false` (§6.4).
fn has_prior_full_trust_hydration(gitdir: &Path) -> Result<bool, GroveError> {
    if fs::symlink_metadata(gitdir.join("grove-hydrated.json")).is_ok() {
        return Ok(true);
    }
    if let Some(sums) = load_optional_json::<LocalSums>(&gitdir.join("grove-local-sums.json"))? {
        if sums.files.values().any(|entry| !entry.synthesized) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn load_optional_json<T: crate::config::VersionedState>(
    path: &Path,
) -> Result<Option<T>, GroveError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_json::<T>(path).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn receipt_matches(receipt: &TrustedReceipt, head_oid: &str, ctx: &TrustContext) -> bool {
    receipt.head_sha == head_oid
        && ctx.current_manifest_hash.as_deref() == Some(receipt.manifest_hash.as_str())
        && receipt.grove_toml_hash == ctx.current_grove_toml_hash
        && receipt.worktreeinclude_hash == ctx.current_worktreeinclude_hash
}

// ---------------------------------------------------------------------------
// Pre-Trust Git Helpers (ALWAYS GitMode::PreTrust + --no-replace-objects)
// ---------------------------------------------------------------------------

fn git_pretrust_dir(
    git: &GitRunner,
    git_dir: &Path,
    extra_args: &[&str],
) -> Result<GitOutput, GroveError> {
    let mut args: Vec<&OsStr> = Vec::with_capacity(extra_args.len() + 3);
    args.push(OsStr::new("--no-replace-objects"));
    args.push(OsStr::new("--git-dir"));
    args.push(git_dir.as_os_str());
    for arg in extra_args {
        args.push(OsStr::new(arg));
    }
    git.run(GitMode::PreTrust, git_dir, &args)
}

fn resolve_head_oid(ctx: &TrustContext) -> Result<Option<String>, GroveError> {
    if let Some(oid) = &ctx.target_head_oid {
        let out = git_pretrust_dir(
            &ctx.git,
            &ctx.common_dir,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{oid}^{{commit}}"),
            ],
        )?;
        if !out.status.success() {
            return Ok(None);
        }
        let resolved = out.stdout_lossy().trim().to_string();
        return Ok((!resolved.is_empty()).then_some(resolved));
    }

    let out = git_pretrust_dir(
        &ctx.git,
        &ctx.gitdir,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let resolved = out.stdout_lossy().trim().to_string();
    Ok((!resolved.is_empty()).then_some(resolved))
}

fn resolve_current_branch(ctx: &TrustContext) -> Result<Option<String>, GroveError> {
    let out = git_pretrust_dir(&ctx.git, &ctx.gitdir, &["symbolic-ref", "--quiet", "HEAD"])?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = out.stdout_lossy().trim().to_string();
    Ok(raw.strip_prefix("refs/heads/").map(ToString::to_string))
}

fn resolve_upstream_full_ref(ctx: &TrustContext) -> Result<Option<String>, GroveError> {
    let out = git_pretrust_dir(
        &ctx.git,
        &ctx.gitdir,
        &[
            "rev-parse",
            "--symbolic-full-name",
            "--quiet",
            "@{upstream}",
        ],
    )?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = out.stdout_lossy().trim().to_string();
    Ok((!raw.is_empty()).then_some(raw))
}

fn git_config_get(
    git: &GitRunner,
    common_dir: &Path,
    key: &str,
) -> Result<Option<String>, GroveError> {
    let out = git_pretrust_dir(git, common_dir, &["config", "--get", "--", key])?;
    if !out.status.success() {
        return Ok(None);
    }
    let val = out.stdout_lossy().trim().to_string();
    Ok((!val.is_empty()).then_some(val))
}

fn git_config_get_all(
    git: &GitRunner,
    common_dir: &Path,
    key: &str,
) -> Result<Vec<String>, GroveError> {
    let out = git_pretrust_dir(git, common_dir, &["config", "--get-all", "--", key])?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(out
        .stdout_lossy()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect())
}

/// Returns `true` iff `candidate_oid` is an ancestor of at least one commit in `anchor_oids`
/// (checked strictly with `GitMode::PreTrust` and `--no-replace-objects`).
fn is_ancestor_of_any(
    git: &GitRunner,
    common_dir: &Path,
    candidate_oid: &str,
    anchor_oids: &[String],
) -> Result<bool, GroveError> {
    if anchor_oids.is_empty() {
        return Ok(false);
    }
    if anchor_oids.iter().any(|a| a == candidate_oid) {
        return Ok(true);
    }

    for chunk in anchor_oids.chunks(ANCESTOR_BATCH_SIZE) {
        let mut args: Vec<&OsStr> = Vec::with_capacity(chunk.len() + 7);
        args.push(OsStr::new("--no-replace-objects"));
        args.push(OsStr::new("--git-dir"));
        args.push(common_dir.as_os_str());
        args.push(OsStr::new("rev-list"));
        args.push(OsStr::new("--max-count=1"));
        args.push(OsStr::new(candidate_oid));
        args.push(OsStr::new("--not"));
        for anchor in chunk {
            args.push(OsStr::new(anchor.as_str()));
        }

        let out = git.run(GitMode::PreTrust, common_dir, &args)?;
        if !out.status.success() {
            // Invalid commit or missing object -> fail closed for this batch.
            continue;
        }
        if out.stdout.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(true);
        }
    }

    Ok(false)
}

// ---------------------------------------------------------------------------
// Trusted Remote Branch Refs & UNTRUSTED_PR Detection (§6.4)
// ---------------------------------------------------------------------------

fn effective_trusted_remotes(ctx: &TrustContext) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = ctx.trust_config.trusted_remotes.iter().cloned().collect();
    if let Some(ref baseline_remote) = ctx.baseline.remote_name {
        if !baseline_remote.is_empty() {
            set.insert(baseline_remote.clone());
        }
    }
    set
}

fn collect_trusted_remote_branch_refs(
    git: &GitRunner,
    common_dir: &Path,
    trusted_remotes: &BTreeSet<String>,
) -> Result<BTreeMap<String, String>, GroveError> {
    let mut trusted = BTreeMap::new();

    for remote in trusted_remotes {
        let refspecs = git_config_get_all(git, common_dir, &format!("remote.{remote}.fetch"))?;
        if refspecs.is_empty() {
            continue;
        }

        let prefix = format!("refs/remotes/{remote}");
        let out = git_pretrust_dir(
            git,
            common_dir,
            &[
                "for-each-ref",
                "--format=%(refname)%00%(symref)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)",
                &prefix,
            ],
        )?;
        if !out.status.success() {
            continue;
        }

        for line in out.stdout_lossy().lines() {
            let parts: Vec<&str> = line.split('\0').collect();
            if parts.len() < 6 {
                continue;
            }
            let refname = parts[0];
            let symref = parts[1];
            let obj_type = parts[2];
            let obj_oid = parts[3];
            let peeled_type = parts[4];
            let peeled_oid = parts[5];

            if !symref.is_empty() {
                continue;
            }
            if is_excluded_pr_ref(refname) {
                continue;
            }
            if !ref_mapped_from_heads_only(refname, &refspecs) {
                continue;
            }

            let commit_oid = if obj_type == "commit" && !obj_oid.is_empty() {
                obj_oid
            } else if peeled_type == "commit" && !peeled_oid.is_empty() {
                peeled_oid
            } else {
                continue;
            };

            trusted.insert(refname.to_string(), commit_oid.to_string());
        }
    }

    Ok(trusted)
}

fn is_excluded_pr_ref(refname: &str) -> bool {
    if refname.starts_with("refs/pull/") || refname.starts_with("refs/merge-requests/") {
        return true;
    }
    if let Some(rest) = refname.strip_prefix("refs/remotes/") {
        if let Some((_, tail)) = rest.split_once('/') {
            if tail == "pr" || tail.starts_with("pr/") {
                return true;
            }
        }
    }
    false
}

fn ref_mapped_from_heads_only(refname: &str, refspecs: &[String]) -> bool {
    let mut matched_heads = false;

    for raw in refspecs {
        let spec = raw.trim();
        if spec.is_empty() || spec.starts_with('^') {
            continue;
        }
        let spec = spec.strip_prefix('+').unwrap_or(spec);
        let Some((src, dst)) = spec.split_once(':') else {
            continue;
        };
        if dst.is_empty() || !refspec_matches(dst, refname) {
            continue;
        }
        if src.starts_with("refs/heads/") {
            matched_heads = true;
        } else {
            // Mapped from a non-branch namespace (e.g. refs/pull/* or refs/merge-requests/*).
            return false;
        }
    }

    matched_heads
}

fn refspec_matches(pattern: &str, refname: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        refname.len() >= prefix.len() + suffix.len()
            && refname.starts_with(prefix)
            && refname.ends_with(suffix)
    } else {
        refname == pattern
    }
}

fn detect_untrusted_pr(
    ctx: &TrustContext,
    head_oid: &str,
    current_branch: Option<&str>,
    is_detached: bool,
    trusted_remotes: &BTreeSet<String>,
    trusted_remote_oids: &[String],
    evaluator: &mut LazyLineageEvaluator<'_>,
) -> Result<Option<String>, GroveError> {
    if let Some(branch) = current_branch {
        // 1. branch.<name>.github-pr-owner-number set
        if let Some(val) = git_config_get(
            &ctx.git,
            &ctx.common_dir,
            &format!("branch.{branch}.github-pr-owner-number"),
        )? {
            return Ok(Some(format!(
                "branch.{branch}.github-pr-owner-number is set ({val})"
            )));
        }

        // 2. branch.<name>.remote set (!= ".") and not in trusted_remotes
        if let Some(remote) = git_config_get(
            &ctx.git,
            &ctx.common_dir,
            &format!("branch.{branch}.remote"),
        )? {
            if remote != "." && !trusted_remotes.contains(&remote) {
                return Ok(Some(format!(
                    "branch.{branch}.remote ({remote}) is not in trusted_remotes"
                )));
            }
        }

        // 3. branch.<name>.merge set and not refs/heads/*
        if let Some(merge_ref) =
            git_config_get(&ctx.git, &ctx.common_dir, &format!("branch.{branch}.merge"))?
        {
            if !merge_ref.starts_with("refs/heads/") {
                return Ok(Some(format!(
                    "branch.{branch}.merge ({merge_ref}) is outside refs/heads/*"
                )));
            }
        }
    }

    // 4. HEAD reachable from refs/pull/*, refs/merge-requests/*, or refs/remotes/*/pr/*
    let pr_oids = collect_pr_ref_oids(&ctx.git, &ctx.common_dir)?;
    if !pr_oids.is_empty() && is_ancestor_of_any(&ctx.git, &ctx.common_dir, head_oid, &pr_oids)? {
        return Ok(Some(
            "HEAD is reachable from a PR/MR ref (refs/pull/*, refs/merge-requests/*, or refs/remotes/*/pr/*)".into(),
        ));
    }

    // 5. Detached HEAD without is_trusted(HEAD) unreachable from baseline, local branches,
    //    and (when enabled) trusted remote refs/heads/* refs
    if is_detached && !evaluator.is_trusted(head_oid)? {
        let mut reachable_anchors = collect_local_branch_oids(&ctx.git, &ctx.common_dir)?;
        reachable_anchors.push(ctx.baseline.oid.clone());
        if ctx.trust_config.remote_branches {
            reachable_anchors.extend(trusted_remote_oids.iter().cloned());
        }
        if !is_ancestor_of_any(&ctx.git, &ctx.common_dir, head_oid, &reachable_anchors)? {
            return Ok(Some(
                "detached HEAD without verified local lineage unreachable from baseline, local branches, and trusted remotes".into(),
            ));
        }
    }

    Ok(None)
}

fn collect_pr_ref_oids(git: &GitRunner, common_dir: &Path) -> Result<Vec<String>, GroveError> {
    let out = git_pretrust_dir(
        git,
        common_dir,
        &[
            "for-each-ref",
            "--format=%(refname)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)",
            "refs/pull",
            "refs/merge-requests",
            "refs/remotes",
        ],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }

    let mut oids = BTreeSet::new();
    for line in out.stdout_lossy().lines() {
        let parts: Vec<&str> = line.split('\0').collect();
        if parts.len() < 5 {
            continue;
        }
        let refname = parts[0];
        if !is_excluded_pr_ref(refname) {
            continue;
        }
        if parts[1] == "commit" && !parts[2].is_empty() {
            oids.insert(parts[2].to_string());
        } else if parts[3] == "commit" && !parts[4].is_empty() {
            oids.insert(parts[4].to_string());
        }
    }

    Ok(oids.into_iter().collect())
}

fn collect_local_branch_oids(
    git: &GitRunner,
    common_dir: &Path,
) -> Result<Vec<String>, GroveError> {
    let out = git_pretrust_dir(
        git,
        common_dir,
        &[
            "for-each-ref",
            "--format=%(objecttype)%00%(objectname)",
            "refs/heads",
        ],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }

    let mut oids = BTreeSet::new();
    for line in out.stdout_lossy().lines() {
        let Some((obj_type, oid)) = line.split_once('\0') else {
            continue;
        };
        if obj_type == "commit" && !oid.is_empty() {
            oids.insert(oid.to_string());
        }
    }
    Ok(oids.into_iter().collect())
}

// ---------------------------------------------------------------------------
// Inductive `is_trusted(C)` Evaluator (§6.4 Rules 1–5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ReflogTransition {
    old_oid: Option<String>,
    msg: String,
}

#[derive(Debug, Clone)]
struct RebaseSegmentAnchor {
    pre_rebase_tip: String,
    onto_oid: String,
}

#[derive(Debug, Clone)]
struct BranchRebaseFinish {
    pre_rebase_tip: String,
    onto_oid: String,
    post_rebase_tip: String,
}

struct LineageIndex {
    transitions_by_new: HashMap<String, Vec<ReflogTransition>>,
    head_rebase_segments_by_oid: HashMap<String, Vec<RebaseSegmentAnchor>>,
    branch_rebase_finishes: Vec<BranchRebaseFinish>,
    direct_anchors: HashSet<String>,
    reachable_anchors: Vec<String>,
}

struct LazyLineageEvaluator<'a> {
    ctx: &'a TrustContext,
    current_head_oid: &'a str,
    trusted_remote_oids: &'a [String],
    raw_receipt: Option<&'a TrustedReceipt>,
    matching_receipt: Option<&'a TrustedReceipt>,
    index: Option<LineageIndex>,
    memo: HashMap<String, bool>,
    parents_cache: HashMap<String, Vec<String>>,
    reverted_cache: HashMap<String, Option<String>>,
}

#[derive(Debug, Clone, Copy)]
struct EvalOutcome {
    trusted: bool,
    hit_limit_or_cycle: bool,
}

impl<'a> LazyLineageEvaluator<'a> {
    fn new(
        ctx: &'a TrustContext,
        current_head_oid: &'a str,
        trusted_remote_oids: &'a [String],
        raw_receipt: Option<&'a TrustedReceipt>,
        matching_receipt: Option<&'a TrustedReceipt>,
    ) -> Self {
        Self {
            ctx,
            current_head_oid,
            trusted_remote_oids,
            raw_receipt,
            matching_receipt,
            index: None,
            memo: HashMap::new(),
            parents_cache: HashMap::new(),
            reverted_cache: HashMap::new(),
        }
    }

    fn ensure_index(&mut self) -> Result<(), GroveError> {
        if self.index.is_some() {
            return Ok(());
        }
        let idx = build_lineage_index(
            self.ctx,
            self.current_head_oid,
            self.trusted_remote_oids,
            self.raw_receipt,
            self.matching_receipt,
        )?;
        self.index = Some(idx);
        Ok(())
    }

    fn is_trusted(&mut self, oid: &str) -> Result<bool, GroveError> {
        self.ensure_index()?;
        let mut visiting = HashSet::new();
        Ok(self.eval_recursive(oid, 0, &mut visiting)?.trusted)
    }

    fn eval_recursive(
        &mut self,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        if let Some(&cached) = self.memo.get(oid) {
            return Ok(EvalOutcome {
                trusted: cached,
                hit_limit_or_cycle: false,
            });
        }
        if depth >= MAX_TRUST_DEPTH || visiting.contains(oid) {
            return Ok(EvalOutcome {
                trusted: false,
                hit_limit_or_cycle: true,
            });
        }

        visiting.insert(oid.to_string());
        let outcome = self.eval_inner(oid, depth, visiting);
        visiting.remove(oid);

        match outcome {
            Ok(res) => {
                if res.trusted || !res.hit_limit_or_cycle {
                    self.memo.insert(oid.to_string(), res.trusted);
                }
                Ok(res)
            }
            Err(err) => Err(err),
        }
    }

    /// Evaluates rules 1–5 for `oid`, tracking whether any branch hit a cycle or depth cap.
    fn eval_inner(
        &mut self,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let (is_direct, reachable_anchors) = {
            let idx = self.index.as_ref().expect("lineage index initialized");
            (
                idx.direct_anchors.contains(oid),
                idx.reachable_anchors.clone(),
            )
        };

        // Rule 1: Base anchor
        if is_direct
            || is_ancestor_of_any(&self.ctx.git, &self.ctx.common_dir, oid, &reachable_anchors)?
        {
            return Ok(EvalOutcome {
                trusted: true,
                hit_limit_or_cycle: false,
            });
        }

        let mut hit_limit_or_cycle = false;

        let transitions = self
            .index
            .as_ref()
            .expect("lineage index initialized")
            .transitions_by_new
            .get(oid)
            .cloned()
            .unwrap_or_default();

        let parents = if !transitions.is_empty() {
            self.commit_parents(oid)?
        } else {
            Vec::new()
        };

        // Rules 2, 3, 4, and 5b (revert) from direct transitions targeting `oid`.
        for tr in &transitions {
            // Rule 2: Local commit `(old_oid -> C, "commit: ...")` where old_oid == C^1
            // and all parents of C satisfy is_trusted.
            if tr.msg.starts_with("commit: ")
                && !parents.is_empty()
                && tr.old_oid.as_deref() == Some(parents[0].as_str())
            {
                let res = self.all_trusted(&parents, depth + 1, visiting)?;
                if res.trusted {
                    return Ok(EvalOutcome {
                        trusted: true,
                        hit_limit_or_cycle: false,
                    });
                }
                hit_limit_or_cycle |= res.hit_limit_or_cycle;
            }

            // Rule 3: Local amend `(old_oid -> C, "commit (amend): ...")` where BOTH
            // old_oid (the amended commit) AND all parents of C satisfy is_trusted.
            if tr.msg.starts_with("commit (amend): ") {
                if let Some(ref amended_oid) = tr.old_oid {
                    let old_res = self.eval_recursive(amended_oid, depth + 1, visiting)?;
                    hit_limit_or_cycle |= old_res.hit_limit_or_cycle;
                    if old_res.trusted {
                        let par_res = self.all_trusted(&parents, depth + 1, visiting)?;
                        if par_res.trusted {
                            return Ok(EvalOutcome {
                                trusted: true,
                                hit_limit_or_cycle: false,
                            });
                        }
                        hit_limit_or_cycle |= par_res.hit_limit_or_cycle;
                    }
                }
            }

            // Rule 4: Trusted merge / pull (`>= 2` parents, merge/pull/commit (merge), all parents trusted).
            if parents.len() >= 2
                && is_merge_or_pull_msg(&tr.msg)
                && tr
                    .old_oid
                    .as_deref()
                    .is_none_or(|old| old == parents[0].as_str())
            {
                let res = self.all_trusted(&parents, depth + 1, visiting)?;
                if res.trusted {
                    return Ok(EvalOutcome {
                        trusted: true,
                        hit_limit_or_cycle: false,
                    });
                }
                hit_limit_or_cycle |= res.hit_limit_or_cycle;
            }

            // Rule 5b: Trusted revert (`revert:` whose parent and reverted commit both satisfy is_trusted).
            if tr.msg.starts_with("revert: ")
                && !parents.is_empty()
                && tr.old_oid.as_deref() == Some(parents[0].as_str())
            {
                let par_res = self.all_trusted(&parents, depth + 1, visiting)?;
                hit_limit_or_cycle |= par_res.hit_limit_or_cycle;
                if par_res.trusted {
                    if let Some(reverted_oid) = self.reverted_commit_oid(oid)? {
                        let rev_res = self.eval_recursive(&reverted_oid, depth + 1, visiting)?;
                        if rev_res.trusted {
                            return Ok(EvalOutcome {
                                trusted: true,
                                hit_limit_or_cycle: false,
                            });
                        }
                        hit_limit_or_cycle |= rev_res.hit_limit_or_cycle;
                    }
                }
            }
        }

        // Rule 5a (i): Contiguous HEAD reflog rebase segment `(start)`..`(finish)` containing `oid`
        // whose pre-rebase tip AND `--onto` base both satisfy is_trusted.
        let head_segments = self
            .index
            .as_ref()
            .expect("lineage index initialized")
            .head_rebase_segments_by_oid
            .get(oid)
            .cloned()
            .unwrap_or_default();

        for seg in &head_segments {
            let pre_res = self.eval_recursive(&seg.pre_rebase_tip, depth + 1, visiting)?;
            hit_limit_or_cycle |= pre_res.hit_limit_or_cycle;
            if pre_res.trusted {
                let onto_res = self.eval_recursive(&seg.onto_oid, depth + 1, visiting)?;
                if onto_res.trusted {
                    return Ok(EvalOutcome {
                        trusted: true,
                        hit_limit_or_cycle: false,
                    });
                }
                hit_limit_or_cycle |= onto_res.hit_limit_or_cycle;
            }
        }

        // Rule 5a (ii): Shared branch reflog `(finish): refs/heads/... onto <onto_oid>` transitions.
        let branch_finishes = self
            .index
            .as_ref()
            .expect("lineage index initialized")
            .branch_rebase_finishes
            .clone();

        for fin in &branch_finishes {
            let matches_finish = if oid == fin.post_rebase_tip {
                true
            } else {
                oid != fin.onto_oid
                    && is_ancestor_of_any(
                        &self.ctx.git,
                        &self.ctx.common_dir,
                        &fin.onto_oid,
                        &[oid.to_string()],
                    )?
                    && is_ancestor_of_any(
                        &self.ctx.git,
                        &self.ctx.common_dir,
                        oid,
                        std::slice::from_ref(&fin.post_rebase_tip),
                    )?
            };

            if matches_finish {
                let pre_res = self.eval_recursive(&fin.pre_rebase_tip, depth + 1, visiting)?;
                hit_limit_or_cycle |= pre_res.hit_limit_or_cycle;
                if pre_res.trusted {
                    let onto_res = self.eval_recursive(&fin.onto_oid, depth + 1, visiting)?;
                    if onto_res.trusted {
                        return Ok(EvalOutcome {
                            trusted: true,
                            hit_limit_or_cycle: false,
                        });
                    }
                    hit_limit_or_cycle |= onto_res.hit_limit_or_cycle;
                }
            }
        }

        Ok(EvalOutcome {
            trusted: false,
            hit_limit_or_cycle,
        })
    }

    fn all_trusted(
        &mut self,
        oids: &[String],
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let mut hit_limit_or_cycle = false;
        for o in oids {
            let res = self.eval_recursive(o, depth, visiting)?;
            hit_limit_or_cycle |= res.hit_limit_or_cycle;
            if !res.trusted {
                return Ok(EvalOutcome {
                    trusted: false,
                    hit_limit_or_cycle,
                });
            }
        }
        Ok(EvalOutcome {
            trusted: true,
            hit_limit_or_cycle: false,
        })
    }

    fn commit_parents(&mut self, oid: &str) -> Result<Vec<String>, GroveError> {
        if let Some(cached) = self.parents_cache.get(oid) {
            return Ok(cached.clone());
        }
        let out = git_pretrust_dir(
            &self.ctx.git,
            &self.ctx.common_dir,
            &["rev-list", "--parents", "-n", "1", oid, "--"],
        )?;
        let parents = if out.status.success() {
            out.stdout_lossy()
                .lines()
                .next()
                .map(|line| {
                    line.split_whitespace()
                        .skip(1)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.parents_cache.insert(oid.to_string(), parents.clone());
        Ok(parents)
    }

    fn reverted_commit_oid(&mut self, oid: &str) -> Result<Option<String>, GroveError> {
        if let Some(cached) = self.reverted_cache.get(oid) {
            return Ok(cached.clone());
        }
        let out = git_pretrust_dir(
            &self.ctx.git,
            &self.ctx.common_dir,
            &["show", "-s", "--format=%B", oid, "--"],
        )?;
        let found = if out.status.success() {
            extract_reverted_oid(&out.stdout_lossy())
        } else {
            None
        };
        self.reverted_cache.insert(oid.to_string(), found.clone());
        Ok(found)
    }
}

fn build_lineage_index(
    ctx: &TrustContext,
    current_head_oid: &str,
    trusted_remote_oids: &[String],
    raw_receipt: Option<&TrustedReceipt>,
    matching_receipt: Option<&TrustedReceipt>,
) -> Result<LineageIndex, GroveError> {
    let mut transitions_by_new: HashMap<String, Vec<ReflogTransition>> = HashMap::new();
    let mut head_rebase_segments_by_oid: HashMap<String, Vec<RebaseSegmentAnchor>> = HashMap::new();
    let mut branch_rebase_finishes: Vec<BranchRebaseFinish> = Vec::new();
    let mut direct_anchors: HashSet<String> = HashSet::new();

    direct_anchors.insert(ctx.baseline.oid.clone());

    // TTY-confirmed receipt serves as base anchor (Rule 1). For the current HEAD commit itself,
    // require a hash-matching receipt so mismatched manifest/config hashes cannot bypass Condition (d).
    if let Some(receipt) = matching_receipt {
        direct_anchors.insert(receipt.head_sha.clone());
    } else if let Some(receipt) = raw_receipt {
        if !receipt.pr_confirmed && receipt.head_sha != current_head_oid {
            direct_anchors.insert(receipt.head_sha.clone());
        }
    }

    // Collect worktree gitdirs (main common_dir + all <common_dir>/worktrees/* + ctx.gitdir).
    let worktree_gitdirs = collect_worktree_gitdirs(&ctx.common_dir, &ctx.gitdir);
    for wt_gitdir in &worktree_gitdirs {
        // Load TTY-confirmed start_sha base anchor from grove-start.json (Rule 1).
        if let Ok(Some(marker)) =
            load_optional_json::<StartMarker>(&wt_gitdir.join("grove-start.json"))
        {
            if marker.start_trusted && !marker.start_sha.is_empty() {
                direct_anchors.insert(marker.start_sha);
            }
        }

        let entries = read_reflog_chronological(&ctx.git, wt_gitdir, "HEAD")?;
        record_transitions(&entries, &mut transitions_by_new);
        record_head_rebase_segments(&entries, &mut head_rebase_segments_by_oid);
    }

    // Collect shared branch reflogs across all `refs/heads/*`.
    let branch_refs = list_local_branch_refs(&ctx.git, &ctx.common_dir)?;
    for branch_ref in branch_refs {
        let entries = read_reflog_chronological(&ctx.git, &ctx.common_dir, &branch_ref)?;
        record_transitions(&entries, &mut transitions_by_new);
        record_branch_rebase_finishes(&entries, &mut branch_rebase_finishes);
    }

    let mut reachable_anchors = vec![ctx.baseline.oid.clone()];
    if ctx.trust_config.remote_branches {
        reachable_anchors.extend(trusted_remote_oids.iter().cloned());
    }

    Ok(LineageIndex {
        transitions_by_new,
        head_rebase_segments_by_oid,
        branch_rebase_finishes,
        direct_anchors,
        reachable_anchors,
    })
}

fn collect_worktree_gitdirs(common_dir: &Path, target_gitdir: &Path) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let canon_common = fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
    let canon_target =
        fs::canonicalize(target_gitdir).unwrap_or_else(|_| target_gitdir.to_path_buf());
    seen.insert(canon_common.clone());
    seen.insert(canon_target);

    let wt_admin_root = canon_common.join("worktrees");
    if let Ok(entries) = fs::read_dir(&wt_admin_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let canon = fs::canonicalize(&path).unwrap_or(path);
                seen.insert(canon);
            }
        }
    }

    seen.into_iter().collect()
}

fn list_local_branch_refs(git: &GitRunner, common_dir: &Path) -> Result<Vec<String>, GroveError> {
    let out = git_pretrust_dir(
        git,
        common_dir,
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(out
        .stdout_lossy()
        .lines()
        .map(str::trim)
        .filter(|s| s.starts_with("refs/heads/"))
        .map(ToString::to_string)
        .collect())
}

/// Reads `git --no-optional-locks --no-replace-objects reflog show --format=%H%x00%gs <ref> --`
/// and returns `(oid, reflog_msg)` in chronological order (oldest → newest).
fn read_reflog_chronological(
    git: &GitRunner,
    git_dir: &Path,
    ref_name: &str,
) -> Result<Vec<(String, String)>, GroveError> {
    let out = git_pretrust_dir(
        git,
        git_dir,
        &["reflog", "show", "--format=%H%x00%gs", ref_name, "--"],
    )?;
    if !out.status.success() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    for line in out.stdout_lossy().lines() {
        if line.is_empty() {
            continue;
        }
        let Some((oid, msg)) = line.split_once('\0') else {
            continue;
        };
        if is_valid_hex_oid(oid) {
            entries.push((oid.to_string(), msg.to_string()));
        }
    }

    entries.reverse();
    Ok(entries)
}

fn record_transitions(
    chronological: &[(String, String)],
    map: &mut HashMap<String, Vec<ReflogTransition>>,
) {
    for (idx, (new_oid, msg)) in chronological.iter().enumerate() {
        let old_oid = if idx > 0 {
            Some(chronological[idx - 1].0.clone())
        } else {
            None
        };
        map.entry(new_oid.clone())
            .or_default()
            .push(ReflogTransition {
                old_oid,
                msg: msg.clone(),
            });
    }
}

/// Extracts contiguous `rebase (start)`…`(finish)` (and `pull ... (start)`…`(finish)`)
/// segments from a worktree's chronological `HEAD` reflog.
fn record_head_rebase_segments(
    chronological: &[(String, String)],
    segments_by_oid: &mut HashMap<String, Vec<RebaseSegmentAnchor>>,
) {
    struct OpenSegment {
        pre_rebase_tip: String,
        onto_oid: String,
        oids: Vec<String>,
    }

    let mut open: Option<OpenSegment> = None;

    for (idx, (oid, msg)) in chronological.iter().enumerate() {
        if is_rebase_start_msg(msg) {
            if idx > 0 {
                open = Some(OpenSegment {
                    pre_rebase_tip: chronological[idx - 1].0.clone(),
                    onto_oid: oid.clone(),
                    oids: Vec::new(),
                });
            } else {
                open = None;
            }
            continue;
        }

        if let Some(ref mut seg) = open {
            if is_rebase_finish_msg(msg) {
                seg.oids.push(oid.clone());
                let anchor = RebaseSegmentAnchor {
                    pre_rebase_tip: seg.pre_rebase_tip.clone(),
                    onto_oid: seg.onto_oid.clone(),
                };
                for produced in &seg.oids {
                    segments_by_oid
                        .entry(produced.clone())
                        .or_default()
                        .push(anchor.clone());
                }
                open = None;
            } else if is_rebase_step_msg(msg) {
                seg.oids.push(oid.clone());
            } else {
                // Non-rebase operation (e.g., abort, checkout FETCH_HEAD, reset) breaks contiguity.
                open = None;
            }
        }
    }
}

/// Extracts `<rebase|pull> (finish): refs/heads/... onto <onto_oid>` transitions from
/// shared `refs/heads/*` reflogs so rebased branches stay trusted after worktree removal.
fn record_branch_rebase_finishes(
    chronological: &[(String, String)],
    finishes: &mut Vec<BranchRebaseFinish>,
) {
    for (idx, (new_oid, msg)) in chronological.iter().enumerate() {
        if idx == 0 || !is_rebase_finish_msg(msg) {
            continue;
        }
        let Some(onto_oid) = parse_rebase_finish_onto(msg) else {
            continue;
        };
        finishes.push(BranchRebaseFinish {
            pre_rebase_tip: chronological[idx - 1].0.clone(),
            onto_oid,
            post_rebase_tip: new_oid.clone(),
        });
    }
}

fn is_rebase_action_prefix(prefix: &str) -> bool {
    prefix == "rebase"
        || prefix.starts_with("rebase ")
        || prefix == "pull"
        || prefix.starts_with("pull ")
}

fn is_rebase_start_msg(msg: &str) -> bool {
    let Some((prefix, _)) = msg.split_once(" (start):") else {
        return false;
    };
    is_rebase_action_prefix(prefix)
}

fn is_rebase_finish_msg(msg: &str) -> bool {
    let Some((prefix, _)) = msg.split_once(" (finish):") else {
        return false;
    };
    is_rebase_action_prefix(prefix)
}

fn is_rebase_step_msg(msg: &str) -> bool {
    if msg.starts_with("commit: ") || msg.starts_with("commit (amend): ") {
        return true;
    }
    for step in [
        " (pick):",
        " (reword):",
        " (edit):",
        " (squash):",
        " (fixup):",
        " (continue):",
        " (merge):",
        " (fast-forward):",
        " (skip):",
    ] {
        if let Some((prefix, _)) = msg.split_once(step) {
            if is_rebase_action_prefix(prefix) {
                return true;
            }
        }
    }
    false
}

fn parse_rebase_finish_onto(msg: &str) -> Option<String> {
    let (_, rest) = msg.split_once(" (finish):")?;
    let (_, onto_part) = rest.rsplit_once(" onto ")?;
    let candidate = onto_part.split_whitespace().next()?;
    if is_valid_hex_oid(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn is_merge_or_pull_msg(msg: &str) -> bool {
    if msg.starts_with("merge ") || msg.starts_with("merge:") || msg.starts_with("commit (merge): ")
    {
        return true;
    }
    if (msg.starts_with("pull ") || msg.starts_with("pull:"))
        && !msg.contains(" (start):")
        && !msg.contains(" (abort):")
    {
        return true;
    }
    false
}

fn extract_reverted_oid(commit_body: &str) -> Option<String> {
    for line in commit_body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("This reverts commit ") {
            let token = rest.trim_end_matches('.');
            if is_valid_hex_oid(token) {
                return Some(token.to_string());
            }
        }
    }
    None
}

fn is_valid_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
