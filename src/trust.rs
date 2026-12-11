use crate::canonicalize_best_effort;
use crate::config::{read_json_optional, LocalSums, StartMarker, TrustConfig, TrustedReceipt};
use crate::exit::GroveError;
use crate::git::{GitMode, GitOutput, GitRunner, ResolvedBaseline};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

/// Maximum recursion / lineage depth for the inductive `is_trusted(C)` predicate (§6.4).
pub const MAX_TRUST_DEPTH: usize = 500;

/// Maximum anchor OIDs passed in one `git rev-list --not` batch.
const ANCESTOR_BATCH_SIZE: usize = 256;

/// Maximum commits pre-indexed per shared branch `rebase (finish)` entry before falling back
/// to on-demand ancestry range verification in `eval_inner`.
const BRANCH_REBASE_PREFETCH_LIMIT: usize = MAX_TRUST_DEPTH + 5;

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

    let (head_oid, head_matches_gitdir_head) = match resolve_target_head_oid(ctx)? {
        Some(res) => res,
        None => {
            let prior = has_prior_full_trust_hydration(&ctx.gitdir)?;
            if prior {
                return Ok(TrustState::BlockedTrustDowngrade {
                    reason: "prior Full-Trust hydrated worktree has unborn HEAD".into(),
                });
            }
            return Ok(TrustState::Unverified {
                reason: "unborn HEAD".into(),
            });
        }
    };

    // Only inherit `<gitdir>/HEAD`'s attached branch and `@{upstream}` when evaluating
    // `<gitdir>/HEAD` itself (never apply a checked-out branch's metadata to a different target OID).
    let current_branch = if head_matches_gitdir_head {
        resolve_current_branch(ctx)?
    } else {
        None
    };
    let is_detached = current_branch.is_none();
    let prior_full_trust = has_prior_full_trust_hydration(&ctx.gitdir)?;

    let raw_receipt = read_json_optional::<TrustedReceipt>(&ctx.gitdir.join("grove-trusted.json"))?;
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

    let mut evaluator =
        LazyLineageEvaluator::new(ctx, &head_oid, &trusted_remote_oids, raw_receipt.as_ref());

    // -----------------------------------------------------------------------
    // 1. UNTRUSTED_PR (wins unless HEAD is a baseline ancestor or an exact `pr_confirmed` receipt)
    // -----------------------------------------------------------------------
    // A worktree that first evaluated as an untrusted PR stays one: pushing the fork commit to a
    // trusted remote must not grant trust. Two things override the sticky flag: HEAD being an
    // ancestor of the baseline, and a matching `pr_confirmed` receipt. Ancestry of a trusted
    // remote branch does not.
    let sticky_untrusted_pr =
        read_json_optional::<StartMarker>(&ctx.gitdir.join("grove-start.json"))?
            .is_some_and(|marker| marker.untrusted_pr);
    let exempt_from_untrusted_pr = is_ancestor_of_baseline
        || (!sticky_untrusted_pr
            && ctx.trust_config.remote_branches
            && is_ancestor_of_trusted_remote);

    if !exempt_from_untrusted_pr {
        let pr_signal = detect_untrusted_pr(
            ctx,
            &head_oid,
            current_branch.as_deref(),
            is_detached,
            &trusted_remotes,
            &trusted_remote_oids,
            &mut evaluator,
        )?;
        if let Some(pr_reason) = pr_signal.or_else(|| {
            sticky_untrusted_pr
                .then(|| "worktree was first checked out as an untrusted PR".to_string())
        }) {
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
    if ctx.trust_config.remote_branches && head_matches_gitdir_head && current_branch.is_some() {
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
    if let Some(sums) = read_json_optional::<LocalSums>(&gitdir.join("grove-local-sums.json"))? {
        if sums.files.values().any(|entry| !entry.synthesized) {
            return Ok(true);
        }
    }
    Ok(false)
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

fn resolve_gitdir_head_oid(ctx: &TrustContext) -> Result<Option<String>, GroveError> {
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

/// Resolves the target commit OID to evaluate and whether it matches `<gitdir>/HEAD`.
fn resolve_target_head_oid(ctx: &TrustContext) -> Result<Option<(String, bool)>, GroveError> {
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
        if resolved.is_empty() {
            return Ok(None);
        }
        let gitdir_head = resolve_gitdir_head_oid(ctx)?;
        let matches_gitdir_head = gitdir_head.as_deref() == Some(resolved.as_str());
        return Ok(Some((resolved, matches_gitdir_head)));
    }

    Ok(resolve_gitdir_head_oid(ctx)?.map(|oid| (oid, true)))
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
    let negative_patterns: Vec<&str> = refspecs
        .iter()
        .filter_map(|raw| {
            let spec = raw.trim();
            let neg = spec.strip_prefix('^')?;
            let neg = neg.split_once(':').map_or(neg, |(lhs, _)| lhs);
            (!neg.is_empty()).then_some(neg)
        })
        .collect();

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
        if dst.is_empty() {
            continue;
        }
        let Some(mapped_src) = map_refspec_source(src, dst, refname) else {
            continue;
        };
        if negative_patterns
            .iter()
            .any(|neg| refspec_matches(neg, &mapped_src))
        {
            continue;
        }
        if mapped_src.starts_with("refs/heads/") {
            matched_heads = true;
        } else {
            // Mapped from a non-branch namespace (e.g. refs/pull/* or refs/merge-requests/*).
            return false;
        }
    }

    matched_heads
}

fn map_refspec_source(src: &str, dst: &str, refname: &str) -> Option<String> {
    if let Some((dst_prefix, dst_suffix)) = dst.split_once('*') {
        if dst_suffix.contains('*')
            || refname.len() < dst_prefix.len() + dst_suffix.len()
            || !refname.starts_with(dst_prefix)
            || !refname.ends_with(dst_suffix)
        {
            return None;
        }
        let (src_prefix, src_suffix) = src.split_once('*')?;
        if src_suffix.contains('*') {
            return None;
        }
        let captured = &refname[dst_prefix.len()..refname.len() - dst_suffix.len()];
        Some(format!("{src_prefix}{captured}{src_suffix}"))
    } else if refname == dst && !src.contains('*') {
        Some(src.to_string())
    } else {
        None
    }
}

fn refspec_matches(pattern: &str, refname: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        !suffix.contains('*')
            && refname.len() >= prefix.len() + suffix.len()
            && refname.starts_with(prefix)
            && refname.ends_with(suffix)
    } else {
        refname == pattern
    }
}

/// Escapes text a repository author controls (branch names, branch config values, file names)
/// before it reaches a prompt, a terminal, or agent context: control, whitespace, and
/// bidi/format characters become `\u{..}` escapes, and the result is capped at `max_chars`.
pub fn escape_untrusted_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i == max_chars {
            out.push_str("...");
            break;
        }
        let is_format = matches!(
            ch,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        );
        if ch.is_control() || is_format || (ch.is_whitespace() && ch != ' ') {
            out.extend(ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Cap for repository-controlled names embedded in trust reasons.
const REASON_NAME_MAX_CHARS: usize = 64;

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
            let branch = escape_untrusted_text(branch, REASON_NAME_MAX_CHARS);
            let val = escape_untrusted_text(&val, REASON_NAME_MAX_CHARS);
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
                let branch = escape_untrusted_text(branch, REASON_NAME_MAX_CHARS);
                let remote = escape_untrusted_text(&remote, REASON_NAME_MAX_CHARS);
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
                let branch = escape_untrusted_text(branch, REASON_NAME_MAX_CHARS);
                let merge_ref = escape_untrusted_text(&merge_ref, REASON_NAME_MAX_CHARS);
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
    /// `refs/heads/<name>` from `(finish): returning to refs/heads/<name>`; `None` when the
    /// rebase returned to a detached HEAD, which cannot be tied to a branch reflog.
    returned_to: Option<String>,
    /// OID of the HEAD `rebase (finish)` entry that closed the segment.
    finish_oid: String,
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
    branch_rebase_by_oid: HashMap<String, Vec<usize>>,
    /// Indices into `branch_rebase_finishes` whose `--ancestry-path` exceeded
    /// `BRANCH_REBASE_PREFETCH_LIMIT` and require on-demand ancestry fallback.
    overflowed_branch_rebase_finishes: Vec<usize>,
    direct_anchors: HashSet<String>,
    reachable_anchors: Vec<String>,
    known_unanchored: HashSet<String>,
}

#[derive(Default)]
struct EvalCaches {
    /// Minimum known inductive proof height for a trusted `oid` (0 for direct base anchors),
    /// ensuring cached results never bypass `MAX_TRUST_DEPTH` when reused at deeper recursion depths.
    trusted_height: HashMap<String, u16>,
    /// `oid`s proven untrusted without hitting `MAX_TRUST_DEPTH` or a reflog cycle.
    untrusted_memo: HashSet<String>,
    /// Minimum recursion depth at which `oid` failed solely due to `MAX_TRUST_DEPTH` (no cycle),
    /// preventing exponential re-exploration on deep merge diamonds.
    failed_depth: HashMap<String, usize>,
    reachable_cache: HashMap<String, bool>,
    parents_cache: HashMap<String, Vec<String>>,
    reverted_cache: HashMap<String, Option<String>>,
}

struct LazyLineageEvaluator<'a> {
    ctx: &'a TrustContext,
    current_head_oid: &'a str,
    trusted_remote_oids: &'a [String],
    raw_receipt: Option<&'a TrustedReceipt>,
    index: Option<LineageIndex>,
    caches: EvalCaches,
}

#[derive(Debug, Clone, Copy)]
struct EvalOutcome {
    trusted: bool,
    proof_height: u16,
    hit_depth_limit: bool,
    hit_cycle: bool,
}

impl EvalOutcome {
    const UNTRUSTED: Self = Self {
        trusted: false,
        proof_height: 0,
        hit_depth_limit: false,
        hit_cycle: false,
    };

    const fn trusted(proof_height: u16) -> Self {
        Self {
            trusted: true,
            proof_height,
            hit_depth_limit: false,
            hit_cycle: false,
        }
    }

    fn merge_flags(&mut self, other: Self) {
        self.hit_depth_limit |= other.hit_depth_limit;
        self.hit_cycle |= other.hit_cycle;
    }
}

impl<'a> LazyLineageEvaluator<'a> {
    fn new(
        ctx: &'a TrustContext,
        current_head_oid: &'a str,
        trusted_remote_oids: &'a [String],
        raw_receipt: Option<&'a TrustedReceipt>,
    ) -> Self {
        Self {
            ctx,
            current_head_oid,
            trusted_remote_oids,
            raw_receipt,
            index: None,
            caches: EvalCaches::default(),
        }
    }

    fn ensure_index(&mut self) -> Result<(), GroveError> {
        if self.index.is_some() {
            return Ok(());
        }
        let (idx, prefetched_parents) = build_lineage_index(
            self.ctx,
            self.current_head_oid,
            self.trusted_remote_oids,
            self.raw_receipt,
        )?;
        self.caches.parents_cache.extend(prefetched_parents);
        self.index = Some(idx);
        Ok(())
    }

    fn is_trusted(&mut self, oid: &str) -> Result<bool, GroveError> {
        self.ensure_index()?;
        let idx = self.index.as_ref().expect("lineage index initialized");
        let mut visiting = HashSet::new();
        Ok(self
            .caches
            .eval_recursive(self.ctx, idx, oid, 0, &mut visiting)?
            .trusted)
    }
}

impl EvalCaches {
    fn eval_recursive(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        if self.untrusted_memo.contains(oid) {
            return Ok(EvalOutcome::UNTRUSTED);
        }
        if let Some(&h) = self.trusted_height.get(oid) {
            if depth.saturating_add(usize::from(h)) <= MAX_TRUST_DEPTH {
                return Ok(EvalOutcome::trusted(h));
            }
        }
        if visiting.contains(oid) {
            return Ok(EvalOutcome {
                hit_cycle: true,
                ..EvalOutcome::UNTRUSTED
            });
        }
        if depth > MAX_TRUST_DEPTH
            || self
                .failed_depth
                .get(oid)
                .is_some_and(|&min_d| depth >= min_d)
        {
            return Ok(EvalOutcome {
                hit_depth_limit: true,
                ..EvalOutcome::UNTRUSTED
            });
        }

        // Rule 1: Base anchor
        if self.is_base_anchor(ctx, idx, oid)? {
            self.trusted_height.insert(oid.to_string(), 0);
            return Ok(EvalOutcome::trusted(0));
        }

        // At the depth ceiling itself, only Rule 1 (base anchor) may match; any further
        // inductive step would exceed MAX_TRUST_DEPTH.
        if depth == MAX_TRUST_DEPTH {
            self.failed_depth
                .entry(oid.to_string())
                .and_modify(|d| *d = (*d).min(depth))
                .or_insert(depth);
            return Ok(EvalOutcome {
                hit_depth_limit: true,
                ..EvalOutcome::UNTRUSTED
            });
        }

        visiting.insert(oid.to_string());
        let outcome = (|| -> Result<EvalOutcome, GroveError> {
            let mut acc = EvalOutcome::UNTRUSTED;
            let res = self.eval_direct_transitions(ctx, idx, oid, depth, visiting)?;
            if res.trusted {
                return Ok(res);
            }
            acc.merge_flags(res);

            if idx.head_rebase_segments_by_oid.contains_key(oid) {
                let res = self.eval_head_rebase_segments(ctx, idx, oid, depth, visiting)?;
                if res.trusted {
                    return Ok(res);
                }
                acc.merge_flags(res);
            }

            if idx.branch_rebase_by_oid.contains_key(oid)
                || !idx.overflowed_branch_rebase_finishes.is_empty()
            {
                let res = self.eval_branch_rebase_finishes(ctx, idx, oid, depth, visiting)?;
                if res.trusted {
                    return Ok(res);
                }
                acc.merge_flags(res);
            }

            Ok(acc)
        })();
        visiting.remove(oid);

        let res = outcome?;
        if res.trusted {
            self.trusted_height
                .entry(oid.to_string())
                .and_modify(|h| *h = (*h).min(res.proof_height))
                .or_insert(res.proof_height);
        } else if !res.hit_depth_limit && !res.hit_cycle {
            self.untrusted_memo.insert(oid.to_string());
        } else if res.hit_depth_limit && !res.hit_cycle {
            self.failed_depth
                .entry(oid.to_string())
                .and_modify(|d| *d = (*d).min(depth))
                .or_insert(depth);
        }
        Ok(res)
    }

    fn is_base_anchor(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oid: &str,
    ) -> Result<bool, GroveError> {
        if idx.direct_anchors.contains(oid) {
            return Ok(true);
        }
        if idx.known_unanchored.contains(oid) {
            return Ok(false);
        }
        if let Some(&cached) = self.reachable_cache.get(oid) {
            return Ok(cached);
        }
        let reachable = is_ancestor_of_any(&ctx.git, &ctx.common_dir, oid, &idx.reachable_anchors)?;
        self.reachable_cache.insert(oid.to_string(), reachable);
        Ok(reachable)
    }

    #[inline(never)]
    fn eval_direct_transitions(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let Some(transitions) = idx.transitions_by_new.get(oid) else {
            return Ok(EvalOutcome::UNTRUSTED);
        };
        if transitions.is_empty() {
            return Ok(EvalOutcome::UNTRUSTED);
        }

        let parents = self.commit_parents(ctx, oid)?;
        let mut acc = EvalOutcome::UNTRUSTED;

        // Rules 2, 3, 4, and 5b (revert) from direct transitions targeting `oid`.
        for tr in transitions {
            // Rule 2: Local commit `(old_oid -> C, "commit: ...")` where old_oid == C^1
            // and all parents of C satisfy is_trusted.
            if tr.msg.starts_with("commit: ")
                && !parents.is_empty()
                && tr.old_oid.as_deref() == Some(parents[0].as_str())
            {
                let res = if parents.len() == 1 {
                    self.eval_recursive(ctx, idx, &parents[0], depth + 1, visiting)?
                } else {
                    self.all_trusted(ctx, idx, &parents, depth + 1, visiting)?
                };
                if res.trusted {
                    return Ok(EvalOutcome::trusted(res.proof_height.saturating_add(1)));
                }
                acc.merge_flags(res);
            }

            // Rule 3: Local amend `(old_oid -> C, "commit (amend): ...")` where BOTH
            // old_oid (the amended commit) AND all parents of C satisfy is_trusted.
            if tr.msg.starts_with("commit (amend): ") {
                if let Some(ref amended_oid) = tr.old_oid {
                    let old_res =
                        self.eval_recursive(ctx, idx, amended_oid, depth + 1, visiting)?;
                    acc.merge_flags(old_res);
                    if old_res.trusted {
                        let par_res = self.all_trusted(ctx, idx, &parents, depth + 1, visiting)?;
                        if par_res.trusted {
                            return Ok(EvalOutcome::trusted(
                                old_res
                                    .proof_height
                                    .max(par_res.proof_height)
                                    .saturating_add(1),
                            ));
                        }
                        acc.merge_flags(par_res);
                    }
                }
            }

            // Rule 4: Trusted merge / pull (`>= 2` parents, genuine local merge-commit
            // creation — never `: Fast-forward` — and all parents trusted).
            if parents.len() >= 2
                && is_merge_or_pull_msg(&tr.msg)
                && tr
                    .old_oid
                    .as_deref()
                    .is_none_or(|old| old == parents[0].as_str())
            {
                let res = self.all_trusted(ctx, idx, &parents, depth + 1, visiting)?;
                if res.trusted {
                    return Ok(EvalOutcome::trusted(res.proof_height.saturating_add(1)));
                }
                acc.merge_flags(res);
            }

            // Rule 5b: Trusted revert (`revert:` whose parent and reverted commit both satisfy is_trusted).
            if tr.msg.starts_with("revert: ")
                && !parents.is_empty()
                && tr.old_oid.as_deref() == Some(parents[0].as_str())
            {
                let par_res = self.all_trusted(ctx, idx, &parents, depth + 1, visiting)?;
                acc.merge_flags(par_res);
                if par_res.trusted {
                    if let Some(reverted_oid) = self.reverted_commit_oid(ctx, oid)? {
                        let rev_res =
                            self.eval_recursive(ctx, idx, &reverted_oid, depth + 1, visiting)?;
                        if rev_res.trusted {
                            return Ok(EvalOutcome::trusted(
                                par_res
                                    .proof_height
                                    .max(rev_res.proof_height)
                                    .saturating_add(1),
                            ));
                        }
                        acc.merge_flags(rev_res);
                    }
                }
            }
        }

        Ok(acc)
    }

    #[inline(never)]
    fn eval_head_rebase_segments(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let Some(head_segments) = idx.head_rebase_segments_by_oid.get(oid) else {
            return Ok(EvalOutcome::UNTRUSTED);
        };

        let mut acc = EvalOutcome::UNTRUSTED;
        for seg in head_segments {
            let res = self.eval_pair_trusted(
                ctx,
                idx,
                &seg.pre_rebase_tip,
                &seg.onto_oid,
                depth + 1,
                visiting,
            )?;
            if res.trusted {
                return Ok(EvalOutcome::trusted(res.proof_height.saturating_add(1)));
            }
            acc.merge_flags(res);
        }
        Ok(acc)
    }

    #[inline(never)]
    fn eval_branch_rebase_finishes(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oid: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let matching_indices = idx
            .branch_rebase_by_oid
            .get(oid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut acc = EvalOutcome::UNTRUSTED;

        for &fin_idx in matching_indices {
            let fin = &idx.branch_rebase_finishes[fin_idx];
            let res = self.eval_pair_trusted(
                ctx,
                idx,
                &fin.pre_rebase_tip,
                &fin.onto_oid,
                depth + 1,
                visiting,
            )?;
            if res.trusted {
                return Ok(EvalOutcome::trusted(res.proof_height.saturating_add(1)));
            }
            acc.merge_flags(res);
        }

        for &fin_idx in &idx.overflowed_branch_rebase_finishes {
            if matching_indices.contains(&fin_idx) {
                continue;
            }
            let fin = &idx.branch_rebase_finishes[fin_idx];
            let in_range = oid == fin.post_rebase_tip
                || (oid != fin.onto_oid
                    && is_ancestor_of_any(
                        &ctx.git,
                        &ctx.common_dir,
                        &fin.onto_oid,
                        &[oid.to_string()],
                    )?
                    && is_ancestor_of_any(
                        &ctx.git,
                        &ctx.common_dir,
                        oid,
                        std::slice::from_ref(&fin.post_rebase_tip),
                    )?);
            if !in_range {
                continue;
            }
            let res = self.eval_pair_trusted(
                ctx,
                idx,
                &fin.pre_rebase_tip,
                &fin.onto_oid,
                depth + 1,
                visiting,
            )?;
            if res.trusted {
                return Ok(EvalOutcome::trusted(res.proof_height.saturating_add(1)));
            }
            acc.merge_flags(res);
        }

        Ok(acc)
    }

    fn eval_pair_trusted(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        first: &str,
        second: &str,
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let mut acc = EvalOutcome::UNTRUSTED;
        let first_res = self.eval_recursive(ctx, idx, first, depth, visiting)?;
        acc.merge_flags(first_res);
        if first_res.trusted {
            let second_res = self.eval_recursive(ctx, idx, second, depth, visiting)?;
            if second_res.trusted {
                return Ok(EvalOutcome::trusted(
                    first_res.proof_height.max(second_res.proof_height),
                ));
            }
            acc.merge_flags(second_res);
        }
        Ok(acc)
    }

    fn all_trusted(
        &mut self,
        ctx: &TrustContext,
        idx: &LineageIndex,
        oids: &[String],
        depth: usize,
        visiting: &mut HashSet<String>,
    ) -> Result<EvalOutcome, GroveError> {
        let mut acc = EvalOutcome::UNTRUSTED;
        let mut max_height = 0u16;
        for o in oids {
            let res = self.eval_recursive(ctx, idx, o, depth, visiting)?;
            acc.merge_flags(res);
            if !res.trusted {
                return Ok(acc);
            }
            max_height = max_height.max(res.proof_height);
        }
        Ok(EvalOutcome::trusted(max_height))
    }

    fn commit_parents(&mut self, ctx: &TrustContext, oid: &str) -> Result<Vec<String>, GroveError> {
        if let Some(cached) = self.parents_cache.get(oid) {
            return Ok(cached.clone());
        }
        let out = git_pretrust_dir(
            &ctx.git,
            &ctx.common_dir,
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

    fn reverted_commit_oid(
        &mut self,
        ctx: &TrustContext,
        oid: &str,
    ) -> Result<Option<String>, GroveError> {
        if let Some(cached) = self.reverted_cache.get(oid) {
            return Ok(cached.clone());
        }
        let out = git_pretrust_dir(
            &ctx.git,
            &ctx.common_dir,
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
) -> Result<(LineageIndex, HashMap<String, Vec<String>>), GroveError> {
    let mut transitions_by_new: HashMap<String, Vec<ReflogTransition>> = HashMap::new();
    let mut head_rebase_segments_by_oid: HashMap<String, Vec<RebaseSegmentAnchor>> = HashMap::new();
    let mut broken_head_rebase_tips: HashSet<String> = HashSet::new();
    let mut branch_rebase_finishes: Vec<BranchRebaseFinish> = Vec::new();
    // (branch ref, rebase finish OID) -> tips the branch pointed at before that finish.
    let mut branch_pre_finish_tips: HashMap<(String, String), HashSet<String>> = HashMap::new();
    let mut direct_anchors: HashSet<String> = HashSet::new();

    direct_anchors.insert(ctx.baseline.oid.clone());

    // Never insert `current_head_oid` into `direct_anchors` from `grove-trusted.json`:
    // `UNTRUSTED_PR` (`pr_confirmed`) and Condition (d) handle `current_head_oid` directly.
    // Only historical non-PR receipts anchor descendant commits built on top of them.
    let receipt_governs_current_head = raw_receipt.is_some_and(|r| r.head_sha == current_head_oid);
    if let Some(receipt) = raw_receipt {
        if !receipt.pr_confirmed && receipt.head_sha != current_head_oid {
            direct_anchors.insert(receipt.head_sha.clone());
        }
    }

    // Collect worktree gitdirs (main common_dir + all <common_dir>/worktrees/* + ctx.gitdir).
    let worktree_gitdirs = collect_worktree_gitdirs(&ctx.common_dir, &ctx.gitdir);
    for wt_gitdir in &worktree_gitdirs {
        // Load TTY-confirmed start_sha base anchor from grove-start.json (Rule 1),
        // without overriding a governing `grove-trusted.json` receipt for `current_head_oid`.
        if let Ok(Some(marker)) =
            read_json_optional::<StartMarker>(&wt_gitdir.join("grove-start.json"))
        {
            if marker.start_trusted
                && !marker.start_sha.is_empty()
                && !(receipt_governs_current_head && marker.start_sha == current_head_oid)
            {
                direct_anchors.insert(marker.start_sha);
            }
        }

        let entries = read_reflog_chronological(&ctx.git, wt_gitdir, "HEAD")?;
        record_transitions(&entries, &mut transitions_by_new);
        record_head_rebase_segments(
            &entries,
            &mut head_rebase_segments_by_oid,
            &mut broken_head_rebase_tips,
        );
    }

    // Collect shared branch reflogs across all `refs/heads/*`.
    let branch_refs = list_local_branch_refs(&ctx.git, &ctx.common_dir)?;
    for branch_ref in branch_refs {
        let entries = read_reflog_chronological(&ctx.git, &ctx.common_dir, &branch_ref)?;
        record_transitions(&entries, &mut transitions_by_new);
        record_branch_rebase_finishes(
            &entries,
            &broken_head_rebase_tips,
            &mut branch_rebase_finishes,
        );
        for (idx, (new_oid, msg)) in entries.iter().enumerate() {
            if idx > 0 && is_rebase_finish_msg(msg) {
                branch_pre_finish_tips
                    .entry((branch_ref.clone(), new_oid.clone()))
                    .or_default()
                    .insert(entries[idx - 1].0.clone());
            }
        }
    }

    // `git rebase <upstream> <branch>` run from a trusted HEAD leaves the trusted HEAD tip right
    // before `rebase (start)` in the HEAD reflog, not the tip of the rebased branch. Keep a HEAD
    // segment only when the rebased branch's own reflog names the same pre-rebase tip.
    head_rebase_segments_by_oid.retain(|_, anchors| {
        anchors.retain(|a| {
            a.returned_to.as_ref().is_some_and(|branch_ref| {
                branch_pre_finish_tips
                    .get(&(branch_ref.clone(), a.finish_oid.clone()))
                    .is_some_and(|tips| tips.len() == 1 && tips.contains(&a.pre_rebase_tip))
            })
        });
        !anchors.is_empty()
    });

    // Pre-index shared branch rebase finishes by OID via `--ancestry-path` once per finish
    // so Rule 5a (ii) performs O(1) lookups without per-commit subprocess fanout, tracking
    // overflowed finishes (> BRANCH_REBASE_PREFETCH_LIMIT commits) for exact ancestry fallback.
    let indexed_branch_rebases = index_branch_rebase_finishes_with_limit(
        &ctx.git,
        &ctx.common_dir,
        &branch_rebase_finishes,
        BRANCH_REBASE_PREFETCH_LIMIT,
    )?;

    let mut reachable_anchors = vec![ctx.baseline.oid.clone()];
    if ctx.trust_config.remote_branches {
        reachable_anchors.extend(trusted_remote_oids.iter().cloned());
    }

    // Batch-prefetch commits ahead of `reachable_anchors` and their parent lists in one
    // Git call so long local branches avoid per-commit `rev-list` subprocess fanout.
    let prefetched = prefetch_unanchored_and_parents(
        &ctx.git,
        &ctx.common_dir,
        current_head_oid,
        &reachable_anchors,
    )?;

    Ok((
        LineageIndex {
            transitions_by_new,
            head_rebase_segments_by_oid,
            branch_rebase_finishes,
            branch_rebase_by_oid: indexed_branch_rebases.by_oid,
            overflowed_branch_rebase_finishes: indexed_branch_rebases.overflowed,
            direct_anchors,
            reachable_anchors,
            known_unanchored: prefetched.known_unanchored,
        },
        prefetched.parents,
    ))
}

struct PrefetchedAncestry {
    known_unanchored: HashSet<String>,
    parents: HashMap<String, Vec<String>>,
}

fn prefetch_unanchored_and_parents(
    git: &GitRunner,
    common_dir: &Path,
    head_oid: &str,
    reachable_anchors: &[String],
) -> Result<PrefetchedAncestry, GroveError> {
    let mut known_unanchored = HashSet::new();
    let mut parents = HashMap::new();
    if reachable_anchors.is_empty() || reachable_anchors.len() > ANCESTOR_BATCH_SIZE {
        return Ok(PrefetchedAncestry {
            known_unanchored,
            parents,
        });
    }

    let max_count = format!("--max-count={}", MAX_TRUST_DEPTH + 5);
    let mut args: Vec<&OsStr> = Vec::with_capacity(reachable_anchors.len() + 8);
    args.push(OsStr::new("--no-replace-objects"));
    args.push(OsStr::new("--git-dir"));
    args.push(common_dir.as_os_str());
    args.push(OsStr::new("rev-list"));
    args.push(OsStr::new("--parents"));
    args.push(OsStr::new(&max_count));
    args.push(OsStr::new(head_oid));
    args.push(OsStr::new("--not"));
    for anchor in reachable_anchors {
        args.push(OsStr::new(anchor.as_str()));
    }

    let out = git.run(GitMode::PreTrust, common_dir, &args)?;
    if !out.status.success() {
        return Ok(PrefetchedAncestry {
            known_unanchored,
            parents,
        });
    }

    for line in out.stdout_lossy().lines() {
        let mut parts = line.split_whitespace();
        let Some(oid) = parts.next() else {
            continue;
        };
        if !is_valid_hex_oid(oid) {
            continue;
        }
        known_unanchored.insert(oid.to_string());
        parents.insert(oid.to_string(), parts.map(ToString::to_string).collect());
    }

    Ok(PrefetchedAncestry {
        known_unanchored,
        parents,
    })
}

struct IndexedBranchRebases {
    by_oid: HashMap<String, Vec<usize>>,
    overflowed: Vec<usize>,
}

fn index_branch_rebase_finishes_with_limit(
    git: &GitRunner,
    common_dir: &Path,
    finishes: &[BranchRebaseFinish],
    limit: usize,
) -> Result<IndexedBranchRebases, GroveError> {
    let mut by_oid: HashMap<String, Vec<usize>> = HashMap::new();
    let mut overflowed: Vec<usize> = Vec::new();
    let max_count = format!("--max-count={limit}");

    for (idx, fin) in finishes.iter().enumerate() {
        by_oid
            .entry(fin.post_rebase_tip.clone())
            .or_default()
            .push(idx);
        if fin.post_rebase_tip == fin.onto_oid {
            continue;
        }
        let range = format!("{}..{}", fin.onto_oid, fin.post_rebase_tip);
        let out = git_pretrust_dir(
            git,
            common_dir,
            &["rev-list", "--ancestry-path", &max_count, &range, "--"],
        )?;
        if !out.status.success() {
            overflowed.push(idx);
            continue;
        }
        let mut seen_count = 0usize;
        for line in out.stdout_lossy().lines() {
            let oid = line.trim();
            if is_valid_hex_oid(oid) {
                seen_count += 1;
                if oid != fin.post_rebase_tip {
                    by_oid.entry(oid.to_string()).or_default().push(idx);
                }
            }
        }
        if seen_count >= limit {
            overflowed.push(idx);
        }
    }

    Ok(IndexedBranchRebases { by_oid, overflowed })
}

fn collect_worktree_gitdirs(common_dir: &Path, target_gitdir: &Path) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let canon_common = canonicalize_best_effort(common_dir);
    seen.insert(canon_common.clone());
    seen.insert(canonicalize_best_effort(target_gitdir));

    let wt_admin_root = canon_common.join("worktrees");
    if let Ok(entries) = fs::read_dir(&wt_admin_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
            {
                seen.insert(canonicalize_best_effort(&path));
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
/// segments from a worktree's chronological `HEAD` reflog, recording any `rebase (finish)`
/// tips whose segment was broken mid-rebase (e.g., via `cherry-pick` or `reset --hard`).
fn record_head_rebase_segments(
    chronological: &[(String, String)],
    segments_by_oid: &mut HashMap<String, Vec<RebaseSegmentAnchor>>,
    broken_head_rebase_tips: &mut HashSet<String>,
) {
    struct OpenSegment {
        pre_rebase_tip: String,
        onto_oid: String,
        oids: Vec<String>,
    }

    enum RebaseState {
        Idle,
        Active(OpenSegment),
        Broken,
    }

    let mut state = RebaseState::Idle;

    for (idx, (oid, msg)) in chronological.iter().enumerate() {
        if is_rebase_start_msg(msg) {
            state = if idx > 0 {
                RebaseState::Active(OpenSegment {
                    pre_rebase_tip: chronological[idx - 1].0.clone(),
                    onto_oid: oid.clone(),
                    oids: Vec::new(),
                })
            } else {
                RebaseState::Idle
            };
            continue;
        }

        match state {
            RebaseState::Idle => {}
            RebaseState::Active(ref mut seg) => {
                if is_rebase_finish_msg(msg) {
                    seg.oids.push(oid.clone());
                    let anchor = RebaseSegmentAnchor {
                        pre_rebase_tip: seg.pre_rebase_tip.clone(),
                        onto_oid: seg.onto_oid.clone(),
                        returned_to: parse_finish_returning_ref(msg),
                        finish_oid: oid.clone(),
                    };
                    for produced in &seg.oids {
                        segments_by_oid
                            .entry(produced.clone())
                            .or_default()
                            .push(anchor.clone());
                    }
                    state = RebaseState::Idle;
                } else if is_rebase_abort_msg(msg) {
                    state = RebaseState::Idle;
                } else if is_rebase_step_msg(msg) {
                    seg.oids.push(oid.clone());
                } else {
                    // Non-rebase operation (e.g., cherry-pick, checkout FETCH_HEAD, reset)
                    // breaks contiguity so any subsequent finish must not be trusted.
                    state = RebaseState::Broken;
                }
            }
            RebaseState::Broken => {
                if is_rebase_finish_msg(msg) {
                    broken_head_rebase_tips.insert(oid.clone());
                    state = RebaseState::Idle;
                } else if is_rebase_abort_msg(msg) {
                    state = RebaseState::Idle;
                }
            }
        }
    }
}

/// Extracts `<rebase|pull> (finish): refs/heads/... onto <onto_oid>` transitions from
/// shared `refs/heads/*` reflogs so rebased branches stay trusted after worktree removal,
/// skipping any tip observed as a broken `HEAD` rebase segment.
fn record_branch_rebase_finishes(
    chronological: &[(String, String)],
    broken_head_rebase_tips: &HashSet<String>,
    finishes: &mut Vec<BranchRebaseFinish>,
) {
    for (idx, (new_oid, msg)) in chronological.iter().enumerate() {
        if idx == 0 || !is_rebase_finish_msg(msg) || broken_head_rebase_tips.contains(new_oid) {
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

fn has_rebase_marker(msg: &str, marker: &str) -> bool {
    msg.split_once(marker)
        .is_some_and(|(prefix, _)| is_rebase_action_prefix(prefix))
}

fn is_rebase_start_msg(msg: &str) -> bool {
    has_rebase_marker(msg, " (start):")
}

fn is_rebase_finish_msg(msg: &str) -> bool {
    has_rebase_marker(msg, " (finish):")
}

fn is_rebase_abort_msg(msg: &str) -> bool {
    has_rebase_marker(msg, " (abort):")
}

fn is_rebase_step_msg(msg: &str) -> bool {
    if msg.starts_with("commit: ") || msg.starts_with("commit (amend): ") {
        return true;
    }
    [
        " (pick):",
        " (reword):",
        " (edit):",
        " (squash):",
        " (fixup):",
        " (continue):",
        " (merge):",
        " (fast-forward):",
        " (skip):",
    ]
    .iter()
    .any(|step| has_rebase_marker(msg, step))
}

/// Parses the branch from a HEAD reflog `<rebase|pull> (finish): returning to refs/heads/<name>`.
fn parse_finish_returning_ref(msg: &str) -> Option<String> {
    let (_, rest) = msg.split_once(" (finish): returning to ")?;
    let name = rest.trim();
    name.starts_with("refs/heads/").then(|| name.to_string())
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

/// Matches genuine local merge-commit creation reflog messages ONLY.
/// Explicitly excludes `: Fast-forward` so fast-forwarding to an attacker-crafted
/// merge commit whose parents happen to be trusted never passes Rule 4.
fn is_merge_or_pull_msg(msg: &str) -> bool {
    if msg.starts_with("commit (merge): ") {
        return true;
    }
    let is_merge_or_pull_prefix = msg.starts_with("merge ")
        || msg.starts_with("merge:")
        || msg.starts_with("pull ")
        || msg.starts_with("pull:");
    if !is_merge_or_pull_prefix || msg.contains(": Fast-forward") {
        return false;
    }
    msg.contains(": Merge made by ") || msg.contains(": In-index merge")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{scrub_git_command_env, SCRUBBED_GIT_ENV_VARS};
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::process::Command;
    use tempfile::TempDir;

    fn git_command(cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        scrub_git_command_env(&mut cmd);
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Grove Test")
            .env("GIT_AUTHOR_EMAIL", "grove-test@example.com")
            .env("GIT_COMMITTER_NAME", "Grove Test")
            .env("GIT_COMMITTER_EMAIL", "grove-test@example.com")
            .current_dir(cwd)
            .args(args);
        cmd
    }

    fn git_ok(cwd: &Path, args: &[&str]) -> String {
        let out = git_command(cwd, args).output().expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn trust_git_subprocess_scrubs_inherited_git_env_vars() {
        let tmp = TempDir::new().unwrap();
        let cmd = git_command(tmp.path(), &["status"]);
        let envs: HashMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
        for var in SCRUBBED_GIT_ENV_VARS {
            assert_eq!(
                envs.get(OsStr::new(var)),
                Some(&None),
                "trust test git Command must remove inherited {var}"
            );
        }
    }

    #[test]
    fn branch_rebase_prefetch_limit_marks_overflow_for_exact_fallback() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git_ok(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("f.txt"), "base\n").unwrap();
        git_ok(&repo, &["add", "f.txt"]);
        git_ok(&repo, &["commit", "-m", "base"]);
        let onto_oid = git_ok(&repo, &["rev-parse", "HEAD"]);
        let tree_oid = git_ok(&repo, &["rev-parse", "HEAD^{tree}"]);

        // Build 4 linear rebased commits onto `onto_oid`: c1 -> c2 -> c3 -> c4.
        let mut cur = onto_oid.clone();
        let mut chain = Vec::new();
        for i in 1..=4 {
            cur = git_ok(
                &repo,
                &["commit-tree", &tree_oid, "-p", &cur, "-m", &format!("r{i}")],
            );
            chain.push(cur.clone());
        }

        let finishes = vec![BranchRebaseFinish {
            pre_rebase_tip: onto_oid.clone(),
            onto_oid,
            post_rebase_tip: chain[3].clone(),
        }];

        let git = GitRunner::new();
        let common_dir = fs::canonicalize(repo.join(".git")).unwrap();

        // Limit = 2 truncates the 4-commit range: c1 and c2 are omitted from `by_oid`,
        // and finish index 0 is recorded in `overflowed` for on-demand ancestry fallback.
        let indexed =
            index_branch_rebase_finishes_with_limit(&git, &common_dir, &finishes, 2).unwrap();
        assert_eq!(indexed.overflowed, vec![0]);
        assert!(indexed.by_oid.contains_key(&chain[3]));
        assert!(indexed.by_oid.contains_key(&chain[2]));
        assert!(!indexed.by_oid.contains_key(&chain[0]));

        // Limit = 10 indexes all 4 commits with zero overflow.
        let full =
            index_branch_rebase_finishes_with_limit(&git, &common_dir, &finishes, 10).unwrap();
        assert!(full.overflowed.is_empty());
        for oid in &chain {
            assert!(full.by_oid.contains_key(oid));
        }
    }
}
