# grove verification map

This directory is the maintained source for verifying grove's user-facing behavior.
Read this index before driving grove, then use the matching feature file as the recipe.
Together the files cover every grove command and the full flow from setup to removal.

## Baseline preconditions

- Build a sandbox with `S=$(.claude/skills/verify-grove/scripts/sandbox.sh create)`.
- Load its env with `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`. It sets `S`, `G` (the grove under test), `R` (the sandbox repo), `GROVE_HOME`, and `GROVE_AUTO_SYNC=0`.
- Run `sandbox.sh doctor "$S"` and require every line to say `OK`.
- Never drive grove against the user's `~/.grove` or a real repo.

## Driving conventions

- Run grove as `"$G" <command> "$R" ...`.
- `grove new` prints only the workspace path on stdout, and everything else on stderr. Capture the path with `w=$("$G" new "$R" <branch> 2>/dev/null)`.
- Workspace paths contain `%2F` for each `/` in the branch name. Always quote them.
- Commit inside a workspace with `git -C "$w" ...`. The sandbox repo has a committer identity set.
- Start each recipe from a fresh sandbox unless it says otherwise, and clean it with `sandbox.sh clean "$S"` afterward.

## Proof and skip reporting

- Capture each command, its stdout, stderr, and exit code.
- Prove each side effect with a second, read-only view: `git -C "$R" for-each-ref refs/grove/`, `git -C "$R" worktree list`, `"$G" ls`, `mount`, `ls -A "$GROVE_HOME"`.
- Save evidence outside the sandbox, under `${TMPDIR:-/tmp}/verify-grove-evidence/`.
- Report a recipe you could not run with the command you tried and the precondition that was missing.
- Do not report a path as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior.
It then uses exactly four H2 sections in this order: `Sub-features`, `How to get to it (user POV)`, `Driving it with sandbox.sh`, and `Gotchas`.

## Features

- [Workspaces](./workspaces.md) covers `grove golden`, `grove new` (create and reopen), `.env` copying, and `grove ls`.
- [Removing a workspace and getting work back](./rm-and-restore.md) covers `grove rm`, saved refs, saved `.env` files, and restoring into a new branch.
- [Cleaning up finished workspaces](./sync.md) covers `grove sync` by hand and the background sync that `grove new` starts.
- [Removing a repo](./remove.md) covers `grove remove` for a repo, and for a deleted repo by folder name.
- [Agent acceptance](./agent-acceptance.md) covers a fresh agent setting grove up and running the whole flow from the README alone.
