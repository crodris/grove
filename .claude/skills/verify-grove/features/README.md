# Grove v2 verification map

This directory is the maintained source for verifying Grove v2's user-facing CLI behavior on macOS and Linux.
Read this index before driving Grove, then follow the matching feature recipe.

## Baseline preconditions

- Build a fresh sandbox with `S=$(.claude/skills/verify-grove/scripts/sandbox.sh setup)`.
- Load its isolated environment with `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`. This sets `S`, `G` (`$S/bin/grove`), `GG` (`$S/bin/git-grove`), `R` (`$S/code/acme-app`), `HOME` (`$S/home`), `GROVE_HOME` (`$S/grove-home`), and `PATH`.
- Run `.claude/skills/verify-grove/scripts/sandbox.sh doctor "$S"` (or `sandbox.sh doctor` with no args for a self-contained smoke check) and require every line to say `OK`.
- Never run Grove against the user's real `~/.grove`, `~/.claude/settings.json`, or real repositories.

## Driving conventions

- Run Grove as `"$G" <command>` (or `"$GG" <command>` for `git-grove`) from inside `"$R"` or a linked worktree.
- `grove new` prints only the created worktree path on stdout, and diagnostics on stderr. Capture the path with `w=$("$G" new feat-a 2>/dev/null)`.
- Start each recipe from a fresh sandbox unless it says otherwise, and clean it up afterward with `.claude/skills/verify-grove/scripts/sandbox.sh cleanup "$S"`.

## Proof and skip reporting

- Capture each command, its stdout, stderr, and exit code.
- Prove each side effect with a second, read-only check: `git -C "$R" worktree list`, `"$GG" ports --json`, `ls -la "$w"`, file permissions on `.env.local`, and HTTP responses from dev servers launched via `grove run`.
- Save evidence outside the sandbox under `${TMPDIR:-/tmp}/verify-grove-evidence/`.
- Report any skipped recipe with the command tried and the missing precondition.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior, followed by four H2 sections in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with sandbox.sh`, and `Gotchas`.

## Features

### Slice 1 (active)

- [Workspaces & Slice 1 Lifecycle](./workspaces.md) covers `grove init --yes`, `grove doctor --scan`, `grove new` (trusted branches and untrusted fork PR refs), `grove hydrate`, `grove run`, `grove ports` / `git-grove ports`, and `grove uninstall`.

### Slice 2 (pending)

- `grove ls` — pending Slice 2
- `grove sync` — pending Slice 2
- `grove rm` — pending Slice 2
- `grove restore` — pending Slice 2
