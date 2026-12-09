use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Grove v2 CLI root command.
#[derive(Debug, Parser)]
#[command(name = "grove", version, about = "Grove v2 worktree lifecycle CLI")]
pub struct Cli {
    /// Internal marker passed by Grove v2 hooks and wrappers.
    #[arg(long = "grove-v2", global = true, hide = true)]
    pub grove_v2: bool,

    /// Operate on a specific repository path instead of the current directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub repo: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Grove v2 CLI subcommands (§6.2).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Enroll repository, wire hooks and agent skill, and run a compatibility scan.
    Init {
        /// Skip interactive confirmation prompts.
        #[arg(long)]
        yes: bool,
    },

    /// Prepare a linked worktree (dependencies, env files, and port slot).
    Hydrate {
        /// Target worktree path (defaults to current working directory).
        path: Option<PathBuf>,

        /// Suppress non-essential output.
        #[arg(long)]
        quiet: bool,

        /// Internal hook invocation arguments from Git post-checkout.
        #[arg(
            long = "git-post-checkout",
            num_args = 3,
            value_names = ["PREV", "NEW", "FLAG"]
        )]
        git_post_checkout: Option<Vec<String>>,

        /// Emit Claude Code SessionStart JSON envelope and CLAUDE_ENV_FILE exports.
        #[arg(long)]
        session_start: bool,

        /// Interactively grant trust to the current commit or branch.
        #[arg(long)]
        trust: bool,

        /// Allow hydration even when the worktree has uncommitted edits.
        #[arg(long)]
        allow_dirty: bool,
    },

    /// Create and hydrate a new linked worktree.
    New {
        /// Branch name to check out or create.
        branch: String,

        /// Optional base ref when creating a new branch.
        base: Option<String>,

        /// Interactively grant trust before hydrating.
        #[arg(long)]
        trust: bool,
    },

    /// Execute a command with deterministic worktree port environment variables.
    Run {
        /// Target worktree path (defaults to current working directory).
        #[arg(long, value_name = "WT")]
        path: Option<PathBuf>,

        /// Specific env file relative path to load overrides from.
        #[arg(long, value_name = "REL")]
        env_file: Option<PathBuf>,

        /// Reallocate a fresh port slot if a conflict is detected.
        #[arg(long)]
        reallocate: bool,

        /// Command and arguments to execute.
        #[arg(last = true, required = true, value_name = "CMD")]
        cmd: Vec<String>,
    },

    /// Inspect worktree port assignments.
    Ports {
        /// Target worktree path (defaults to current working directory).
        path: Option<PathBuf>,

        /// Emit machine-readable JSON output.
        #[arg(long, conflicts_with = "shell")]
        json: bool,

        /// Emit POSIX shell export statements.
        #[arg(long, conflicts_with = "json")]
        shell: bool,

        /// Claim a fresh port slot for this worktree.
        #[arg(long)]
        reallocate: bool,
    },

    /// Unified cross-harness worktree view.
    Ls {
        /// List worktrees across all enrolled repositories.
        #[arg(long)]
        all: bool,

        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,

        /// Query GitHub PR status for worktree branches (requires network / gh).
        #[arg(long)]
        pr: bool,

        /// Compute and display on-disk size for each worktree.
        #[arg(long)]
        size: bool,
    },

    /// Safe cross-harness worktree garbage collection.
    Sync {
        /// Preview removals without modifying disk, locks, or network state.
        #[arg(long)]
        dry_run: bool,

        /// Force fetching the baseline remote before evaluation.
        #[arg(long, conflicts_with_all = ["no_fetch", "dry_run"])]
        fetch: bool,

        /// Skip fetching the baseline remote before evaluation.
        #[arg(long = "no-fetch", conflicts_with = "fetch")]
        no_fetch: bool,

        /// Run in non-interactive background auto-sync mode.
        #[arg(long)]
        background: bool,

        /// Ignore the manual idle floor (sets manual idle window to 0m).
        #[arg(long)]
        now: bool,

        /// Skip cleaning detached orphan worktrees.
        #[arg(long = "no-orphans")]
        no_orphans: bool,

        /// Include manually created worktrees in cleanup candidates.
        #[arg(long)]
        include_manual: bool,

        /// Override stale empty branch idle threshold in hours.
        #[arg(long, value_name = "N")]
        stale_empty_hours: Option<u64>,

        /// Override detached orphan idle threshold in hours.
        #[arg(long, value_name = "N")]
        orphan_idle_hours: Option<u64>,
    },

    /// Remove one worktree with verified private rescue.
    Rm {
        /// Branch name or worktree path to remove.
        #[arg(value_name = "BRANCH_OR_PATH")]
        target: String,

        /// Override overridable safety refusals (locked worktree, open processes).
        #[arg(long)]
        force: bool,

        /// Allow rescuing ignored files exceeding the default size cap.
        #[arg(long)]
        allow_large_rescue: bool,

        /// Skip Bucket-4 special files (FIFOs, sockets, devices) instead of refusing removal.
        #[arg(long)]
        skip_special_files: bool,
    },

    /// Inspect saved snapshots, restore rescued worktrees, recover quarantines, or prune old saves.
    Restore {
        /// Optional branch name filter when listing saved snapshots.
        #[arg(value_name = "BRANCH")]
        branch_filter: Option<String>,

        /// Target a specific repository ID instead of the current repository.
        #[arg(long, value_name = "ID", conflicts_with = "all_repos")]
        repo_id: Option<String>,

        /// List saved snapshots across all repositories.
        #[arg(long, conflicts_with = "repo_id")]
        all_repos: bool,

        /// Apply and materialize a saved snapshot by ID.
        #[arg(long, value_name = "SNAPSHOT_ID")]
        apply: Option<String>,

        /// Destination directory for a fresh recovery worktree.
        #[arg(long, value_name = "DIR")]
        path: Option<PathBuf>,

        /// Attach or create a named branch instead of a detached recovery worktree.
        #[arg(long = "branch", value_name = "NAME")]
        target_branch: Option<String>,

        /// Restore a snapshot into the current worktree in place.
        #[arg(long)]
        in_place: bool,

        /// Override overridable restore safety checks (such as dirty in-place targets).
        #[arg(long)]
        force: bool,

        /// Overwrite conflicting files instead of writing `.grove-restored.<n>` sidecars.
        #[arg(long)]
        overwrite: bool,

        /// Also restore rescued nested repositories and submodule bundles.
        #[arg(long)]
        with_nested: bool,

        /// Recover an interrupted quarantine record (optionally naming its worktree hash).
        #[arg(long, value_name = "ID", num_args = 0..=1)]
        recover_quarantine: Option<Option<String>>,

        /// Roll back the selected quarantine record to its original path.
        #[arg(long, conflicts_with = "finish")]
        rollback: bool,

        /// Finish deleting a quarantine record whose rescue snapshot is already durable.
        #[arg(long, conflicts_with = "rollback")]
        finish: bool,

        /// Prune saved snapshots older than the given duration (e.g. `14d`).
        #[arg(long, value_name = "DURATION")]
        prune_older_than: Option<String>,
    },

    /// Read-only diagnostics and repository compatibility scanner.
    Doctor {
        /// Run the full repository compatibility and risk scan.
        #[arg(long)]
        scan: bool,
    },

    /// Print the bundled deterministic agent skill instructions.
    Skill,

    /// Uninstall Grove for one repository or remove global hooks and skills.
    Uninstall {
        /// Optional repository path to uninstall.
        #[arg(value_name = "REPO")]
        target_repo: Option<PathBuf>,

        /// Remove Grove-managed worktrees during uninstall.
        #[arg(long)]
        with_worktrees: bool,

        /// Purge saved snapshots for this repository.
        #[arg(long)]
        purge_saved: bool,

        /// Remove global SessionStart hooks and installed skills.
        #[arg(long)]
        global: bool,
    },
}
