---
name: verify-grove
description: Verify Grove v2 (Rust plain-directory worktree CLI: `grove` and `git-grove`) on macOS and Linux by driving its real Slice 1 and Slice 2 commands (`init`, `doctor --scan`, `new`, `hydrate`, `ports`, `run`, `ls`, `sync`, `rm`, `restore`, `skill`, `uninstall --with-worktrees`) in a disposable sandbox and saving durable evidence outside the sandbox. Use before every PR, via `/full-send` `drive`, or whenever proving Grove CLI behavior.
---

# Verify Grove v2 (Slice 1 + Slice 2)

Grove v2 is a cross-platform Rust CLI (`grove` and `git-grove`) that turns git worktrees into hydrated, port-isolated, plain-directory workspaces with safe cross-harness cleanup and private snapshot recovery on macOS and Linux.
Every verification run builds the real binaries from this checkout, drives them inside a fully isolated disposable sandbox, and writes durable proof outside the sandbox so cleanup never erases the evidence.

## Safety and Isolation

- Never run Grove against the user's real `~/.grove`, `~/.claude/settings.json`, or real repositories.
- Multiple verification runs can execute concurrently: each sandbox gets its own `mktemp -d` folder, fake `HOME`, fake `GROVE_HOME` (`0700`), `GIT_CONFIG_GLOBAL=/dev/null`, unset `T3_WORKTREES_DIR`, and offline `pnpm` stub.
- Never kill processes by name (`pkill`/`killall`); track and terminate only PIDs started by the verification run.

## Launch

Build the real `grove` and `git-grove` binaries and create a ready-to-drive disposable sandbox:

```sh
V=.claude/skills/verify-grove/scripts
S=$($V/sandbox.sh setup)
eval "$($V/sandbox.sh env "$S")"
```

`sandbox.sh setup` compiles `target/debug/grove` and `target/debug/git-grove` and populates `$S` with:
- `$S/bin/grove`, `$S/bin/git-grove`, and an offline `$S/bin/pnpm` stub (logging every call to `$S/pnpm-invocations.log`).
- `$S/home` (`HOME`, `0700`) and `$S/grove-home` (`GROVE_HOME`, `0700`).
- `$S/origin.git` and `$S/code/acme-app` (`$R`): a pnpm monorepo with `next.config.mjs`, `vite.config.ts`, `scripts/dev-server.py`, `apps/web/index.ts`, `.grove.toml` (`PORT=43000`, `VITE_PORT=44000`), `.env.example`, `.env.local`, `.env.prod.local`, `apps/web/.env.local`, `.claude/settings.local.json`, Husky v9 (`core.hooksPath = .husky/_`), and both untrusted fork PR variants (`origin/pr/99` remote ref and `pr-100-plain` plain local branch fetched from `refs/pull/100/head`, each with `PORT=49000`/`VITE_PORT=50000` and a `postinstall` script).
- Simulated cross-harness worktrees on branches merged into `main`:
  - `t3`: `$S/home/.t3/worktrees/acme-t3` (`feat/t3-merged`)
  - `claude`: `$S/code/.claude/worktrees/acme-claude` (`feat/claude-merged`, with modified `.claude/settings.local.json`)
  - `codex`: `$S/home/.codex/worktrees/acme-codex` (`feat/codex-merged`)
  - `fathom`: `$S/code/.fathom/acme-fathom` (`feat/fathom-merged`) and `$S/code/.fathom/acme-prisma` (`feat/prisma-merged`, containing ignored `prisma/dev.db`)
  - `manual`: `$S/code/acme-manual` (`feat/manual-merged`)

The sandbox is ready when `sandbox.sh setup` exits `0` and prints `$S`.

## Doctor

Run read-only diagnostics against an existing sandbox:

```sh
$V/sandbox.sh doctor "$S"
```

Or run a self-contained health check (creates a temporary sandbox, verifies toolchain and `init`/`doctor --scan`/`ls --json`/`uninstall`, and deletes the temporary sandbox automatically):

```sh
$V/sandbox.sh doctor
```

Every line must print `OK`.
It checks `git >= 2.38`, `cargo`, `rustc`, `python3`, compiled `grove --grove-v2 --version`, and `git-grove --grove-v2 --version`.

## Drive

### Automated full Slice 1 + Slice 2 drive (used by `/full-send` and CI)

Run all Slice 1 and Slice 2 feature journeys end to end in one command:

```sh
.claude/skills/verify-grove/scripts/sandbox.sh drive
```

You may pass an explicit output folder as a second argument (`sandbox.sh drive /path/to/evidence`).
`sandbox.sh drive` builds the binaries, creates a disposable sandbox, runs `doctor`, drives all five mapped feature journeys (enrollment/doctor, worktrees/hydration, parallel Next.js & Vite HTTP servers via `grove run`, both untrusted fork PR variants, and Slice 2 `ls`/`sync`/`rm`/`restore`/`uninstall --with-worktrees`), stops only the server PIDs it started, deletes the disposable sandbox, verifies the evidence survived cleanup, and prints:

```text
PASS verify-grove drive (evidence: <path>/report.md)
```

### Interactive feature-by-feature drive

For targeted verification of one area, read [`features/README.md`](features/README.md) and follow the matching recipe:

- [Enrollment and Doctor](features/enrollment-and-doctor.md) (`init`, `doctor --scan`, `skill`, `uninstall`)
- [Worktrees and Hydration](features/worktrees-and-hydration.md) (`new`, `hydrate`, `.env*` denylist, drift refresh)
- [Ports and Run](features/ports-and-run.md) (`ports`, `git-grove ports`, `run`, `CLAUDE_ENV_FILE`)
- [Untrusted PR Isolation](features/untrusted-pr-isolation.md) (`new <branch> origin/pr/99`, `new pr-100-plain`, baseline `.grove.toml`, exit `10`)
- [Cleanup, Rescue & Recovery](features/slice2-cleanup-rescue.md) (`ls`, `sync --dry-run`, `sync --now`, `rm`, `restore --apply`, `restore --recover-quarantine`, `restore --prune-older-than`, `uninstall --with-worktrees`)

## Evidence

- Durable evidence lives outside the sandbox under `${TMPDIR:-/tmp}/verify-grove-evidence.<random>/` (a private `mktemp -d` directory) (or the path passed to `sandbox.sh drive`).
- Every run records `report.md`, `transcript.log` (commands, exit codes, stdout, stderr), `00-doctor-sandbox.txt`, `02-doctor-scan.stdout`, `03-ls-json.stdout`, `06-worktree-list.txt`, `08-ports-wt-a.stdout`, `09-ports-wt-b.stdout`, `12-http-next-wt-a.json`, `13-http-vite-wt-b.json`, `15-ports-pr-99.stdout`, `18-ports-pr-100-plain.stdout`, `21-sync-dry-run.stdout`, `22-sync-now.stdout`, `24-rm-wt-b.stdout`, `25-restore-list.stdout`, `26-restore-apply.stdout`, `27-restore-prune.stdout`, and `28-uninstall-with-worktrees.stderr`.
- Proof standards: exercise the compiled `grove` and `git-grove` binaries on real user paths, verify side effects with independent read-only checks (`git worktree list`, `git for-each-ref`, `stat` permissions/mtimes, HTTP responses, `ls`), never mock internal Grove modules, and confirm evidence files remain present after sandbox cleanup.

## Cleanup

For manual `sandbox.sh setup` runs, stop any dev server PIDs you started, then delete the sandbox:

```sh
$V/sandbox.sh cleanup "$S"
```

`sandbox.sh drive` and no-arg `sandbox.sh doctor` run cleanup automatically via an `EXIT` trap (even on failure) while preserving the evidence directory outside `$S`.

## Helpers

All helper subcommands live in executable `.claude/skills/verify-grove/scripts/sandbox.sh`:

- `sandbox.sh setup [dir]` (alias `create`): builds `grove` and `git-grove`, creates a disposable sandbox with Slice 1 + Slice 2 fixtures, and prints its path.
- `sandbox.sh env <dir>`: prints shell `export` lines for `S`, `G`, `GG`, `R`, `HOME`, `GROVE_HOME`, and `PATH`.
- `sandbox.sh doctor [dir]`: checks toolchain and binaries; with no `<dir>`, runs a self-contained smoke check and cleans up.
- `sandbox.sh drive [evidence-dir]`: runs all Slice 1 + Slice 2 journeys end to end, writes durable proof outside the sandbox, cleans up the sandbox, and prints the `report.md` path.
- `sandbox.sh cleanup <dir>` (aliases `clean`, `teardown`): removes a sandbox directory.
