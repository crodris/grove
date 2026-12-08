---
name: verify-grove
description: Verify Grove v2 (Rust plain-directory worktree CLI: `grove` and `git-grove`) on macOS and Linux by driving its real Slice 1 commands (`init`, `doctor --scan`, `new`, `hydrate`, `run`, `ports`, `uninstall`) in a disposable sandbox with fake `HOME` and `GROVE_HOME`. Use before reporting any change to Grove v2 as done, or when asked to verify, e2e test, or prove Grove behavior.
---

# Verify Grove v2 (Slice 1)

Grove v2 is a cross-platform Rust CLI (`grove` and `git-grove`) that turns git worktrees into hydrated, port-isolated, plain-directory workspaces on macOS and Linux.

The Rust test suite (`cargo test`, including `tests/slice1_acceptance_tests.rs`) is the automated regression and acceptance suite.
This skill is the interactive user-path verification harness on top of it.

## Safety first

- Never run Grove against the user's real `~/.grove`, `~/.claude/settings.json`, or real repositories.
- Always load the sandbox environment (`eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`) so `HOME`, `GROVE_HOME`, and `PATH` point inside the disposable sandbox directory.
- Always clean up the sandbox with `sandbox.sh cleanup "$S"` (even after failed runs) so no temporary directories or dev server processes are left behind.

## Launch

Build a fresh sandbox:

```sh
V=.claude/skills/verify-grove/scripts
S=$($V/sandbox.sh setup)          # builds grove & git-grove and prints the sandbox path
eval "$($V/sandbox.sh env "$S")"  # sets S, G, GG, R, HOME, GROVE_HOME, PATH
```

The sandbox contains:
- `bin/grove` and `bin/git-grove` compiled from this checkout
- `home/` (fake `HOME`) and `grove-home/` (isolated `GROVE_HOME`)
- `origin.git` (local bare remote) and `code/acme-app` (pnpm monorepo fixture with Next.js & Vite configs, `.grove.toml`, `.env.local`, `.env.prod.local`, `apps/web/.env.local`, Husky v9 `core.hooksPath=.husky/_`, and an untrusted fork PR ref `origin/pr/99`).

## Doctor

Run a self-contained end-to-end health check (creates a disposable sandbox, verifies toolchain & Slice 1 doctor/init/uninstall flow, and removes the temporary sandbox automatically):

```sh
$V/sandbox.sh doctor
```

Or run read-only diagnostics against an existing sandbox:

```sh
$V/sandbox.sh doctor "$S"
```

Every `OK` line must pass. It checks `git >= 2.38`, `cargo`/`rustc`, `python3`, compiled `grove` and `git-grove` binaries (`--grove-v2 --version`), and clean sandbox isolation.

## Drive

Run Grove as `"$G" <command>` (or `"$GG" <command>` for `git-grove`) from inside `"$R"` or a created worktree, always with the sandbox env loaded.
See [`features/README.md`](features/README.md) and [`features/workspaces.md`](features/workspaces.md) for the full Slice 1 recipes:

- `grove init --yes`
- `grove doctor --scan`
- `grove new <branch> [ref]` (trusted branches and untrusted `origin/pr/99`)
- `grove hydrate`
- `grove run -- <cmd>` (Next.js `PORT` and Vite `--port {{VITE_PORT}} --strictPort`)
- `grove ports --json` / `git-grove ports --json`
- `grove uninstall`

> **Pending Slice 2:** `grove ls`, `grove sync`, `grove rm`, and `grove restore` are not part of Slice 1 and will be added to this skill in Slice 2.

## Evidence

- Capture each command, its stdout, stderr, and exit code, plus read-back verification (`git -C "$R" worktree list`, `grove ports --json`, `ls -la`, `stat` permissions on `.env.local`).
- Save evidence outside the sandbox under `${TMPDIR:-/tmp}/verify-grove-evidence/<date>/` so sandbox cleanup preserves it.
- Proof means the real compiled `grove` and `git-grove` binaries, never internal test helpers.

## Cleanup

```sh
$V/sandbox.sh cleanup "$S"
```

Removes the temporary sandbox directory cleanly with zero leftover files.

## Helpers

- `scripts/sandbox.sh setup [dir]` (alias `create`): builds `grove` and `git-grove`, creates a disposable pnpm monorepo sandbox, and prints its path.
- `scripts/sandbox.sh env <dir>`: prints `export` lines for `S`, `G`, `GG`, `R`, `HOME`, `GROVE_HOME`, and `PATH`.
- `scripts/sandbox.sh doctor [dir]`: checks toolchain and binaries; with no `<dir>`, runs a self-contained smoke check in a temporary sandbox and cleans it up.
- `scripts/sandbox.sh cleanup <dir>` (alias `clean`): deletes the sandbox directory.
