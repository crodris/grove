# Agent-ready worktree benchmark

Question: when several agents each get their own worktree of one repo, does grove leave each worktree ready to run, compared with plain `git worktree add`?

Raw creation speed is not the claim.
Grove runs a normal package install and does not copy dependencies with copy-on-write, so it is expected to take longer than `git worktree add`.
The claims under test are about what is in the worktree and which server answers where:

- dependencies and the gitignored `.env.local` are present without extra steps
- each worktree gets its own `PORT`, so a URL reaches the worktree it names
- removing a dirty worktree does not lose edits

Failed points stay in the results.
Nothing is retried to improve a number.

## Run it

```sh
cargo build --release --locked                  # the harness runs target/release/grove
bun bench/run.ts                                # full run: 3 rounds, writes bench/results/<date>-<macos|linux>.json
bun bench/summarize.ts bench/results/<date>-<macos|linux>.json   # writes the .md table next to the JSON
```

Flags for `run.ts`: `--rounds N`, `--fixtures a,b`, `--scenarios plain,manual,grove,grove-port-flag`, `--timeout SECONDS`, `--work DIR` (default `target/bench-work`), `--out FILE`, `--keep` (keep run directories).
Use `--out` and `--work` outside `bench/results` for trial runs.

Needs macOS or Linux, Bun, Node, pnpm, git, `lsof`, and network access for two things only: one sparse `git fetch` of each pinned upstream repo, and the first `pnpm install` of each fixture (which fills the shared pnpm store).
Ports 3000-3010 and 5173-5183 must be free.
The harness refuses to start otherwise and never kills processes it did not start.

## Fixtures

Each fixture is an upstream example at a pinned commit, exported into a local one-commit git repo with a committed `pnpm-lock.yaml`.
The upstream examples ship without a lockfile, so the lockfile was generated once with `pnpm install --lockfile-only` and is checked in under `bench/fixtures/`.
Its SHA-256 is recorded in the results.

| Fixture | Upstream | Commit | Path |
| --- | --- | --- | --- |
| `next-hello` (Next.js, pnpm) | vercel/next.js | `f6b192c6d8e41056edd08f45dafee18eb9c72c76` | `examples/hello-world` |
| `vite-react-ts` (Vite, pnpm) | vitejs/vite | `38cc8c97838c2744e3052dbf999025d40243f13b` | `packages/create-vite/template-react-ts` |

The `next-hello` upstream package.json says `"next": "latest"`, so the lockfile is what pins it (next 16.5.1 at generation time).

Each round clones the local fixture repo into a fresh "main checkout" and writes an untracked, gitignored `.env.local` containing `GROVE_BENCH_MARKER=<fixture>`.
Neither app needs it to boot.

## Scenarios

Per fixture, 3 worktrees are created and started at the same moment (three agents working in parallel), for 3 rounds.
Every round starts from a new clone, a new sandbox home, and new worktrees.
Scenario order is rotated each round.

| # | Scenario | Create | Setup | Dev command |
| --- | --- | --- | --- | --- |
| 1 | plain | `git worktree add -b` | none | `pnpm dev` |
| 2 | plain + manual setup | `git worktree add -b` | `pnpm install --frozen-lockfile`, copy `.env.local` (2 manual steps) | `pnpm dev` |
| 3 | grove | `grove new <branch>` | none (`grove init --yes` once per repo, timed separately) | `grove run -- pnpm dev` |
| 3b | grove, Vite only | `grove new <branch>` | same as 3 | `grove run -- pnpm dev --port {{PORT}} --strictPort` |

Scenario 3b exists because Vite ignores `PORT`, which the grove README documents.
Scenario 3 runs the command exactly as an agent would without knowing that, and 3b runs the documented invocation.
Both are reported.

## Metrics per worktree

Raw values are in the JSON `points` array.

- **ready**: the worktree's own marker (`public/grove-bench-marker.txt`, content = a unique id) returned HTTP 200 from a dev server, at the expected URL or at any localhost port the dev command printed.
  `readySeconds` runs from the start of worktree creation to the first such response.
  Timeout 180 s, measured from creation start.
  In grove scenarios the `grove ports --json` call runs inside that window, so it counts against grove.
- **expectedServes**: after all three worktrees in a round finish, what answers at the URL the worktree expects.
  Expected port is the `PORT` grove assigned (read from `grove ports --json`), else the framework default (3000 for Next, 5173 for Vite).
  Values: `own`, `nothing`, or `other:<id>`.
- **wrongTarget**: `expectedServes` is `other:<id>`, meaning an agent using that URL would be talking to a different worktree.
- **defaultPortServes**: the same check on the framework default port, whatever `PORT` says.
  This shows what an agent that ignores `PORT` would reach.
- **envPresent**: `.env.local` exists in the worktree and holds the marker line.
- **depsPresentBeforeDev**: `node_modules` existed before the dev command started.
  **depsPresentAfterDev** is the same check after the round, so `false` then `true` means the dev command installed dependencies itself.
- **failureReason** and `logTail`: why a worktree was not ready, with the last 1500 characters of the dev log.
- **manualSteps**: steps a human or agent ran beyond create + dev.

Median and max seconds are computed over the ready points only, and the table shows how many that is.

Cleanup scenario, once per fixture: create a worktree, add an untracked file and an uncommitted edit to a tracked file, then remove it.
Plain: `git worktree remove --force`, then check whether the untracked file's blob exists anywhere in git.
Grove: `grove rm`, then `grove restore --apply <id>`, then compare the restored files byte for byte.

## Isolation and safety

- Every child process gets a minimal environment with `HOME` and `GROVE_HOME` set to a fresh directory under the work dir.
  `sandboxEnv()` throws if `HOME` is not inside the work dir.
  `grove init` therefore writes its hooks and skills into the sandbox, never `~/.claude` or `~/.agents`.
- A preflight check runs `sh -c 'echo $HOME $GROVE_HOME'` through the same env builder before any grove call.
  The results record a fingerprint of the real home before and after (`~/.grove`, grove skill dirs, count of "grove" in `~/.claude/settings.json`) as `safety.realHomeUnchanged`.
- Dev servers run in their own process group.
  The harness kills each group, confirms it is gone, and checks the watched ports are free after every round and at the end.
- All fixtures, clones, and worktrees live under the work dir.
- The sandbox pnpm config (`Library/Preferences/pnpm/config.yaml`) points every scenario at one shared pnpm store, which is filled once before measuring.
  Installs in every scenario therefore read a warm store and no scenario pays for downloads.
  pnpm 11 and later ignore `store-dir` in `.npmrc`, which is why the file is the yaml config.

## Caveats

- **pnpm 12 installs by itself.**
  With pnpm 12.11.2, `pnpm dev` in a worktree without `node_modules` installs dependencies first (the dev log shows it).
  Scenario 1 therefore does not fail on missing dependencies on this machine.
  The result reflects pnpm 12 defaults in a clean sandbox home, and an older pnpm would behave differently.
- Next and Vite both move to another port when the default is busy, so in scenarios 1 and 2 a worktree is usually reachable at a printed URL but not at the default one.
  That is what `wrongTarget` and `defaultPortServes` measure.
- Three simultaneous installs and servers compete for the same CPU, as they would for three agents.
- Each platform is one machine and one filesystem (APFS on macOS, ext4 on Linux), 3 rounds.
  Nine points per cell do not support tail claims.
- `time to ready` counts worktree creation, setup, and server start.
  It does not count the one-time `grove init --yes`.
- A trial run with one round was used to find harness bugs before the measured run and was discarded.
  The measured run was started once.

## Linux

The harness first assumed macOS in three places, now handled by `process.platform`:

- `machine()` read `sysctl`, `sw_vers`, and `diskutil`. On Linux it reads `/proc/cpuinfo`, `/proc/meminfo`, `/etc/os-release`, `uname -sr`, and `findmnt` (filesystem type and device).
- The sandbox pnpm config is written to `.config/pnpm/config.yaml` (the XDG default) instead of `Library/Preferences/pnpm/config.yaml`.
- The default output file is `<date>-linux.json` instead of `<date>-macos.json`.

The method, fixtures, scenarios, and metrics are unchanged.
On WSL2, run from the WSL ext4 filesystem, not `/mnt/c`.

## Reference run

`results/2026-12-10-macos.json` (raw, rerun 2026-12-11 under the original file name) and `results/2026-12-10-macos.md` (generated summary): MacBook Air Mac16,13 (Apple M4, 10 cores, 32 GiB), macOS 27.2.1, APFS, Bun 1.2.20, Node v26.3.0, pnpm 12.11.2, git 2.50.0, grove source commit `347cc19` (the squash merge of PR 14), the same commit as the Linux run.
This run replaces the first macOS run, which used grove `3a02d75`, so both platforms measure one grove build.
The fixtures, pins, and harness are unchanged, and the pass and fail counts matched the first run.
Only the timings moved: grove medians to ready went from 6.1 s to 5.2 s (Next.js) and from 2.9 s to 2.8 s (Vite, port flag).

`results/2026-12-10-linux.json` and `.md`: Chris-PC WSL, AMD Ryzen 7 7800X3D (16 logical cores, 15.6 GiB), Ubuntu 24.04.1, WSL2 kernel 5.15.167.4, ext4 on `/dev/sdc`, Bun 1.2.20, Node v26.14.0, pnpm 12.11.2, git 2.43.0, grove source commit `347cc19` (the squash merge of PR 14).
The file keeps the name of the first Linux run, which used grove `3a02d75`.
That run could not measure cleanup, because `grove rm` refused every removal on WSL2: the kernel hides `/proc/<pid>/task/<tid>/exe` of some same-UID processes (here the user `systemd`, pid 778), and grove treated that as unverifiable.
PR 14 fixed that, and this run replaces the first one.
In its cleanup table `grove rm` exits 0 for both fixtures and `grove restore --apply` brings back the untracked file and the uncommitted edit.
The gitignored `.env.local` is not restored, which the harness records as `gitignoredEnvLocalRestored: false`.

In both result files the home directory name is replaced with `user` and the local network address with `<lan-ip>`, so the dev-server log tails carry no personal paths.
No measured value was changed.

## Layout

```text
bench/
  run.ts            orchestration, scenarios, cleanup check
  lib.ts            process groups, HTTP probe, port checks
  summarize.ts      JSON -> markdown table
  fixtures.json     pinned upstream commits
  fixtures/         committed pnpm lockfiles
  results/          <date>-macos.json (raw) and <date>-macos.md (generated)
```
