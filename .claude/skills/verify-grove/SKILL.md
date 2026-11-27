---
name: verify-grove
description: Verify grove, the macOS CLI that gives each git branch its own cloned disk-image workspace, by driving its real commands (golden, new, rm, sync, ls, remove) in a disposable sandbox, and by proving that a fresh agent can set grove up and use it from the README alone. Use before reporting any change to grove, grove-test.sh, or README.md as done, or when asked to verify, e2e test, or prove grove behavior.
---

# Verify grove

grove is a bash CLI (`./grove` at the repo root) for macOS 26 or later.
It turns each branch into a mounted APFS disk image cloned from one golden image per repo.
A user, or the user's agent, touches only the CLI and the README.
So verification has two surfaces:

- **The CLI.** Drive each command in a sandbox and check git and the disk afterward.
- **The README.** Give a fresh agent only the README and check that it sets grove up and runs every command at the right time.

`grove-test.sh` is the regression suite.
This skill is the user-path proof on top of it.
Run both for a change to grove's behavior.

## Safety first

Deleting, moving, or overwriting an image file while macOS has it attached hangs the macOS disk image service until a reboot.

- Never `rm` anything under a sandbox's `grove-home` by hand. Use `grove rm`, `grove remove`, or `sandbox.sh clean`, which eject first and delete only once macOS no longer lists the image.
- Never run grove against the user's real `~/.grove` or real repos. Always `eval` the sandbox's env first, which sets `GROVE_HOME` inside the sandbox.
- Never kill grove's own session. Stopping the command you started is safe: grove runs on in its own session, and the next command waits for it.
- Leave the user's other disk images alone, such as the iOS Simulator runtimes. Eject only mounts under the sandbox path.

## Launch

There is no server.
Launch means building a sandbox:

```sh
V=.claude/skills/verify-grove/scripts
S=$($V/sandbox.sh create)      # prints the sandbox path under $TMPDIR
eval "$($V/sandbox.sh env "$S")" # sets S, G (grove under test), R (the sandbox repo), GROVE_HOME
```

The sandbox holds `code/hello-app`, a small pnpm app with a gitignored `.env`, its bare origin `origin.git`, a fake home folder `home/`, a copy of grove's files in `grove-src/`, and `grove-home/`.
It is ready when `create` prints its path.

## Doctor

```sh
$V/sandbox.sh doctor "$S"
```

It is read-only.
Every line must say `OK`.
It checks macOS 26 or later, git 2.38 or later, node and pnpm, and that `hdiutil info` answers within 30 seconds.
It also prints the grove commit under test and how many volumes are mounted under the sandbox.
If `hdiutil` does not answer, stop: the disk image service is stuck, and only a reboot fixes it.

## Drive

Run grove as `"$G" <command>`, always with the sandbox env loaded.
Each command's recipe is in the feature map in `features/`.
Start with [`features/README.md`](features/README.md).

To prove the README itself, run the agent acceptance test:

```sh
$V/acceptance.sh --model haiku            # one run, about 3 to 5 minutes
$V/acceptance.sh --model haiku --runs 3   # passes only if all 3 runs pass
```

It starts a headless `claude -p` session in a fresh sandbox, with no CLAUDE.md, hooks, memory, or MCP servers, and gives it only [`acceptance/brief.md`](acceptance/brief.md).
It then grades the end state with `sandbox.sh grade`.
See [`features/agent-acceptance.md`](features/agent-acceptance.md).

## Evidence

- For a CLI recipe, save each command, its stdout, stderr, and exit code, plus the read-back that proves the side effect (`git for-each-ref`, `"$G" ls`, `ls -A "$GROVE_HOME"`, `mount`).
- Save it under `$E=${TMPDIR:-/tmp}/verify-grove-evidence/<date>/`, which is outside the sandbox, so cleanup keeps it.
- `acceptance.sh` writes `brief.md`, `transcript.jsonl`, `report.md` (the agent's own report), `grade.txt`, and `doctor.txt` per run into the evidence folder it prints last.
- Proof means the real user path: grove's CLI and git, never grove's internal functions or test-only variables.
- `GROVE_AUTO_SYNC=0` is set by `sandbox.sh env` so a background sync never races a recipe. The sync recipe turns it back on for its background step.

## Cleanup

```sh
$V/sandbox.sh clean "$S"
```

It ejects every volume mounted under the sandbox, waits until `hdiutil info` lists none of its images, refuses if an attach from this boot is still pending, then unlocks and deletes the sandbox.
If it refuses, reboot and run it again.
It never touches the evidence folder.
Run it after every failed attempt too, so no mounts are left behind.

## Helpers

- `scripts/sandbox.sh create | doctor | env | grade | clean`: the sandbox. `grade <dir> [transcript.jsonl]` checks the end state the acceptance brief asks for and prints one `PASS` or `FAIL` line per check.
- `scripts/acceptance.sh [--model haiku|sonnet|opus] [--runs N] [--evidence DIR] [--keep]`: the fresh-agent test. It exits 0 only if every run passes.
- `$S/bin/write-notes <workspace path>`: writes a random line to `notes.txt`, so the grader can tell restored work from retyped work.
