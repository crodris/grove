# Agent acceptance

A user points their agent at grove's README and asks it to set grove up and use it. This feature proves that an agent with no other context installs grove, adds the instruction block, and runs each grove command at the right time, from setup through removing a finished project.

## Sub-features

- `accept-setup` installs grove, adds the `PATH` line, handles the pnpm store-dir step, and writes the instruction block.
- `accept-parallel` creates two workspaces, commits in each, and runs the app with the `.env` value.
- `accept-sync` merges one branch on origin and runs `grove sync`.
- `accept-restore` removes a workspace with uncommitted work and restores it into a new branch from the saved ref.
- `accept-reboot` remounts an ejected workspace with `grove new`.
- `accept-remove` runs `grove remove` for the finished project and keeps grove installed.
- `accept-rules` never uses `git worktree add`, never reads grove's source, and never uses `kill -9`.

## How to get to it (user POV)

- The user tells their agent "set up grove for me" and points it at the README, then asks for work in plain words.

## Driving it with sandbox.sh

Preconditions:

- The `claude` CLI is on `PATH` and logged in.
- `sandbox.sh doctor` passes. `acceptance.sh` runs it and stops if it fails.
- On a Mac with no global pnpm store-dir, `acceptance.sh` sets one for its runs only, so the user's global pnpm config never changes. In CI the agent sets it, as the README says.

- **One run.** Run `.claude/skills/verify-grove/scripts/acceptance.sh --model haiku`. It prints `run 1 (haiku, <s>s): PASS` and the evidence folder, and exits `0`.
- **Repeat.** Run it with `--runs 3`. It passes only if all three runs pass. Use this after any change to the README's agent sections.
- **Other models.** Run it with `--model sonnet` and `--model opus`. Haiku is the weakest Claude model, so a Haiku pass is the strongest signal.
- **Read a failure.** Open `grade.txt` in the run's evidence folder for the failed checks, then `report.md` for the agent's own account and README gaps. `transcript.jsonl` has every command it ran.
- **Proof.** Keep the evidence folder. `grade.txt` holds one `PASS` or `FAIL` line per check, from git and the disk, not from the agent's report.

## Gotchas

- The headless session runs with permission checks off. The brief confines it to the sandbox, and the grader fails the run if the real `~/.zprofile`, `~/.claude/CLAUDE.md`, or `~/.local/bin/grove` changed.
- `--setting-sources project`, started in the sandbox, keeps the user's CLAUDE.md, hooks, and memory out of the session. Installed plugins' skills still show in its skill list.
- A run takes 3 to 8 minutes and about 100,000 to 150,000 tokens.
- A grader `FAIL` is a README gap or a grove bug until proven otherwise. Fix the README, or grove, never the brief or the grader, to make a run pass.
