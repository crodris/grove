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

/// Slice 1 CLI subcommands (§6.2).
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
