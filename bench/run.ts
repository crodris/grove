// Agent-ready worktree benchmark: grove vs plain `git worktree add`. See bench/README.md.
//
//   bun bench/run.ts [--rounds 3] [--fixtures a,b] [--scenarios plain,manual,grove,grove-port-flag]
//                    [--timeout 180] [--work DIR] [--out FILE] [--keep]
import { createHash } from "node:crypto";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import {
  type DevServer,
  type Env,
  listeners,
  portRange,
  printedPorts,
  probe,
  run,
  sh,
  startDev,
  tail,
  toolVersion,
} from "./lib.ts";

type Scenario = "plain" | "manual" | "grove" | "grove-port-flag";
const ALL_SCENARIOS: Scenario[] = ["plain", "manual", "grove", "grove-port-flag"];
const WORKTREES = 3;
const MARKER_FILE = "grove-bench-marker.txt";
const WATCHED_PORTS = [...portRange(3000, 3010), ...portRange(5173, 5183)];

interface Fixture {
  name: string;
  framework: "next" | "vite";
  upstream: string;
  sha: string;
  subdir: string;
  gitignoreFile: string;
  defaultPort: number;
}

interface Step {
  name: string;
  ms: number;
  ok: boolean;
  note?: string;
}

interface Point {
  fixture: string;
  scenario: Scenario;
  round: number;
  index: number;
  id: string;
  branch: string;
  path: string;
  steps: Step[];
  manualSteps: number;
  envPresent: boolean;
  depsPresentBeforeDev: boolean;
  /** node_modules exists once the round is over: true here with false above means the dev command installed it. */
  depsPresentAfterDev: boolean;
  devCommand: string;
  portEnv: number | null;
  expectedPort: number;
  printedPorts: number[];
  ready: boolean;
  readySeconds: number | null;
  readyPort: number | null;
  expectedServes: "own" | "nothing" | `other:${string}`;
  wrongTarget: boolean;
  defaultPortServes: "own" | "nothing" | `other:${string}`;
  failureReason: string | null;
  devExit: { code: number | null; signal: string | null } | null;
  logTail: string;
}

// ---------------------------------------------------------------- arguments

function parseArgs(argv: string[]) {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!a.startsWith("--")) throw new Error(`unexpected argument ${a}`);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) flags.set(a.slice(2), "true");
    else {
      flags.set(a.slice(2), next);
      i++;
    }
  }
  return flags;
}

const benchDir = import.meta.dir;
const repoRoot = resolve(benchDir, "..");
const flags = parseArgs(process.argv.slice(2));
const rounds = Number(flags.get("rounds") ?? 3);
const timeoutMs = Number(flags.get("timeout") ?? 180) * 1000;
const workDir = resolve(flags.get("work") ?? join(repoRoot, "target", "bench-work"));
const keep = flags.has("keep");
const groveBin = join(repoRoot, "target", "release", "grove");
const fixtures: Fixture[] = (JSON.parse(readFileSync(join(benchDir, "fixtures.json"), "utf8")) as Fixture[]).filter(
  (f) => !flags.has("fixtures") || flags.get("fixtures")!.split(",").includes(f.name),
);
const wantedScenarios = (flags.get("scenarios")?.split(",") ?? ALL_SCENARIOS) as Scenario[];
const realHome = homedir();
const localDate = (() => {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
})();
const platformName = process.platform === "darwin" ? "macos" : process.platform;
const outPath = resolve(flags.get("out") ?? join(benchDir, "results", `${localDate}-${platformName}.json`));

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const sha256 = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

// ---------------------------------------------------------------- sandbox

const BASE_ENV: Env = {
  PATH: process.env.PATH ?? "/usr/bin:/bin",
  LANG: process.env.LANG ?? "en_US.UTF-8",
  TMPDIR: process.env.TMPDIR ?? "/tmp",
  NEXT_TELEMETRY_DISABLED: "1",
};
const STORE_DIR = join(workDir, "pnpm-store");

/** Fresh sandbox HOME whose pnpm store is the shared, pre-warmed one. */
function makeHome(dir: string): string {
  // pnpm 11+ ignores store-dir in ~/.npmrc; its global config is this yaml file (macOS path, else XDG default).
  const config = process.platform === "darwin" ? join(dir, "Library", "Preferences", "pnpm") : join(dir, ".config", "pnpm");
  mkdirSync(config, { recursive: true });
  writeFileSync(join(config, "config.yaml"), `storeDir: ${STORE_DIR}\nupdateNotifier: false\n`);
  return dir;
}

/** Environment for every child process. Refuses anything that could reach the real home. */
function sandboxEnv(home: string): Env {
  const real = resolve(realHome);
  if (resolve(home) === real || !resolve(home).startsWith(workDir + "/")) {
    throw new Error(`refusing to run: sandbox HOME ${home} is not inside ${workDir}`);
  }
  return { ...BASE_ENV, HOME: home, GROVE_HOME: join(home, ".grove-home") };
}

/** What a real-home install by grove would change: its dirs and its mention in Claude settings. */
function realHomeFingerprint() {
  const mtime = (p: string) => (existsSync(p) ? statSync(p).mtimeMs : null);
  const settings = join(realHome, ".claude", "settings.json");
  return {
    groveDirMtime: mtime(join(realHome, ".grove")),
    claudeSkillMtime: mtime(join(realHome, ".claude", "skills", "grove")),
    agentsSkillMtime: mtime(join(realHome, ".agents", "skills", "grove")),
    settingsGroveMentions: existsSync(settings) ? (readFileSync(settings, "utf8").match(/grove/gi) ?? []).length : null,
  };
}

// ---------------------------------------------------------------- fixtures

const GIT_IDENT: Env = {
  GIT_AUTHOR_NAME: "bench",
  GIT_AUTHOR_EMAIL: "bench@example.invalid",
  GIT_COMMITTER_NAME: "bench",
  GIT_COMMITTER_EMAIL: "bench@example.invalid",
  GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
  GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
};

/** Export the pinned upstream subdirectory plus the committed lockfile into one local git repo. */
function prepareOrigin(fx: Fixture, env: Env): { origin: string; lockfileSha256: string; upstreamHead: string } {
  const cache = join(workDir, "upstream", fx.name);
  const head = () => sh(["git", "rev-parse", "HEAD"], { cwd: cache, env }).trim();
  if (!existsSync(cache) || (() => { try { return head() !== fx.sha; } catch { return true; } })()) {
    rmSync(cache, { recursive: true, force: true });
    mkdirSync(cache, { recursive: true });
    sh(["git", "init", "-q"], { cwd: cache, env });
    sh(["git", "remote", "add", "origin", `https://github.com/${fx.upstream}.git`], { cwd: cache, env });
    sh(["git", "sparse-checkout", "set", fx.subdir], { cwd: cache, env });
    sh(["git", "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", fx.sha], { cwd: cache, env });
    sh(["git", "checkout", "-q", "FETCH_HEAD"], { cwd: cache, env });
  }
  const upstreamHead = head();
  if (upstreamHead !== fx.sha) throw new Error(`${fx.name}: upstream HEAD ${upstreamHead} != pinned ${fx.sha}`);

  const origin = join(workDir, "origin", fx.name);
  rmSync(origin, { recursive: true, force: true });
  mkdirSync(dirname(origin), { recursive: true });
  cpSync(join(cache, fx.subdir), origin, { recursive: true });
  if (fx.gitignoreFile !== ".gitignore") renameSync(join(origin, fx.gitignoreFile), join(origin, ".gitignore"));
  const lock = join(benchDir, "fixtures", `${fx.name}.pnpm-lock.yaml`);
  copyFileSync(lock, join(origin, "pnpm-lock.yaml"));
  const gitEnv = { ...env, ...GIT_IDENT };
  sh(["git", "init", "-q", "-b", "main"], { cwd: origin, env: gitEnv });
  sh(["git", "add", "-A"], { cwd: origin, env: gitEnv });
  sh(["git", "commit", "-q", "-m", `fixture ${fx.name} from ${fx.upstream}@${fx.sha}`], { cwd: origin, env: gitEnv });
  return { origin, lockfileSha256: sha256(lock), upstreamHead };
}

/** Fill the shared pnpm store once so every scenario installs from a warm store (no network). */
async function warmStore(fx: Fixture, origin: string, env: Env) {
  const dir = join(workDir, "warm", fx.name);
  rmSync(dir, { recursive: true, force: true });
  sh(["git", "clone", "-q", origin, dir], { cwd: workDir, env });
  const r = await run(["pnpm", "install", "--frozen-lockfile"], { cwd: dir, env, timeoutMs: 600_000 });
  if (r.code !== 0) throw new Error(`warm install failed for ${fx.name}\n${r.stdout}${r.stderr}`);
  rmSync(dir, { recursive: true, force: true });
}

// ---------------------------------------------------------------- one round

interface RoundCtx {
  fx: Fixture;
  scenario: Scenario;
  round: number;
  main: string;
  env: Env;
  logsDir: string;
}

const isGrove = (s: Scenario) => s === "grove" || s === "grove-port-flag";

function failureReason(log: string, exit: Point["devExit"], timedOut: boolean): string {
  const tags: string[] = [];
  if (/EADDRINUSE|already in use|is in use/i.test(log)) tags.push("port in use");
  if (/command not found|not found|ERR_PNPM_NO_IMPORTER|Cannot find module/i.test(log)) tags.push("missing dependencies");
  const head = exit ? `dev command exited (code ${exit.code}, signal ${exit.signal})` : timedOut ? "timeout, server never served own marker" : "unknown";
  return tags.length ? `${head}: ${tags.join(", ")}` : head;
}

// Servers still running, so Ctrl-C or a thrown error can stop their process groups before the process exits.
const liveServers = new Set<DevServer>();
const stopLiveServers = () => Promise.all([...liveServers].map((d) => d.stop()));

async function runWorktree(ctx: RoundCtx, index: number, devs: DevServer[]): Promise<Point> {
  const { fx, scenario, round, main, env } = ctx;
  const id = `${fx.name}-${scenario}-r${round}-wt${index}`;
  const branch = `bench-${scenario}-r${round}-wt${index}`;
  const t0 = performance.now();
  const elapsed = () => performance.now() - t0;
  const left = () => Math.max(1000, timeoutMs - elapsed());
  const steps: Step[] = [];
  const point: Point = {
    fixture: fx.name, scenario, round, index, id, branch, path: "",
    steps, manualSteps: scenario === "manual" ? 2 : 0,
    envPresent: false, depsPresentBeforeDev: false, depsPresentAfterDev: false, devCommand: "",
    portEnv: null, expectedPort: fx.defaultPort, printedPorts: [],
    ready: false, readySeconds: null, readyPort: null,
    expectedServes: "nothing", wrongTarget: false, defaultPortServes: "nothing",
    failureReason: null, devExit: null, logTail: "",
  };
  const fail = (reason: string) => {
    point.failureReason = reason;
    return point;
  };
  const step = (name: string, ms: number, ok: boolean, note?: string) => steps.push({ name, ms, ok, note });

  // 1. create the worktree
  if (isGrove(scenario)) {
    const r = await run([groveBin, "new", branch], { cwd: main, env, timeoutMs: left() });
    point.path = r.stdout.trim().split("\n").pop() ?? "";
    step("grove new", r.ms, r.code === 0, r.code === 0 ? undefined : tail(r.stderr, 400));
    if (r.code !== 0 || !point.path) return fail(`grove new failed (code ${r.code}): ${tail(r.stderr, 300)}`);
  } else {
    point.path = join(dirname(main), `${basename(main)}-worktrees`, branch);
    const r = await run(["git", "worktree", "add", "-q", "-b", branch, point.path], { cwd: main, env, timeoutMs: left() });
    step("git worktree add", r.ms, r.code === 0, r.code === 0 ? undefined : tail(r.stderr, 400));
    if (r.code !== 0) return fail(`git worktree add failed (code ${r.code}): ${tail(r.stderr, 300)}`);
  }
  const wt = point.path;

  // 2. manual setup (scenario "manual" only): the two steps a human or agent would have to remember
  if (scenario === "manual") {
    const r = await run(["pnpm", "install", "--frozen-lockfile"], { cwd: wt, env, timeoutMs: left() });
    step("pnpm install --frozen-lockfile", r.ms, r.code === 0, r.code === 0 ? undefined : tail(r.stderr || r.stdout, 400));
    if (r.code !== 0) return fail(`pnpm install failed (code ${r.code}, timedOut ${r.timedOut}): ${tail(r.stderr || r.stdout, 300)}`);
    const t = performance.now();
    copyFileSync(join(main, ".env.local"), join(wt, ".env.local"));
    step("cp .env.local", performance.now() - t, true);
  }

  // 3. record state the dev command will see, then plant this worktree's identity marker
  const envFile = join(wt, ".env.local");
  point.envPresent = existsSync(envFile) && readFileSync(envFile, "utf8").includes(`GROVE_BENCH_MARKER=${fx.name}`);
  point.depsPresentBeforeDev = existsSync(join(wt, "node_modules"));
  mkdirSync(join(wt, "public"), { recursive: true });
  writeFileSync(join(wt, "public", MARKER_FILE), id);

  // 4. the port this worktree expects
  if (isGrove(scenario)) {
    const r = await run([groveBin, "ports", wt, "--json"], { cwd: main, env, timeoutMs: 30_000 });
    try {
      const port = (JSON.parse(r.stdout) as { vars?: { PORT?: number } }).vars?.PORT;
      if (typeof port === "number") {
        point.portEnv = port;
        point.expectedPort = port;
      }
    } catch {
      step("grove ports --json", r.ms, false, tail(r.stdout + r.stderr, 300));
    }
  }

  // 5. start the dev command the agent would run
  const dev = isGrove(scenario)
    ? scenario === "grove-port-flag"
      ? [groveBin, "run", "--", "pnpm", "dev", "--port", "{{PORT}}", "--strictPort"]
      : [groveBin, "run", "--", "pnpm", "dev"]
    : ["pnpm", "dev"];
  point.devCommand = dev.map((a) => (a === groveBin ? "grove" : a)).join(" ");
  const server = startDev(dev, wt, env, join(ctx.logsDir, `${id}.log`));
  devs.push(server);
  liveServers.add(server);

  // 6. poll until this worktree's own marker answers, the dev command exits, or the budget is spent
  while (true) {
    const ports = [point.expectedPort, ...printedPorts(server.log())];
    point.printedPorts = printedPorts(server.log());
    for (const port of ports) {
      const r = await probe(port, `/${MARKER_FILE}`);
      if (r && r.status === 200 && r.body === id) {
        const at = elapsed();
        // A probe that started in budget can return after it, and the documented timeout counts from creation start.
        if (at > timeoutMs) return fail(failureReason(server.log(), null, true));
        point.ready = true;
        point.readySeconds = at / 1000;
        point.readyPort = port;
        return point;
      }
    }
    if (server.exit) {
      point.devExit = server.exit;
      return fail(failureReason(server.log(), server.exit, false));
    }
    if (elapsed() > timeoutMs) return fail(failureReason(server.log(), null, true));
    await sleep(250);
  }
}

/** Who answers at a port: this worktree, another worktree's marker, or nothing we recognize. */
function markerOwner(r: { status: number; body: string } | null, id: string): Point["expectedServes"] {
  if (!r || r.status !== 200) return "nothing";
  if (r.body === id) return "own";
  return /-r\d+-wt\d+$/.test(r.body) ? `other:${r.body}` : "nothing";
}

async function runRound(ctx: RoundCtx, origin: string, oneTime: unknown[]): Promise<Point[]> {
  const { fx, scenario, main, env } = ctx;
  mkdirSync(ctx.logsDir, { recursive: true });
  sh(["git", "clone", "-q", origin, main], { cwd: dirname(main), env });
  writeFileSync(join(main, ".env.local"), `GROVE_BENCH_MARKER=${fx.name}\n`);
  if (isGrove(scenario)) {
    const r = await run([groveBin, "init", "--yes"], { cwd: main, env, timeoutMs: 60_000 });
    oneTime.push({ fixture: fx.name, scenario, round: ctx.round, step: "grove init --yes", ms: r.ms, code: r.code, stderrTail: tail(r.stderr, 300) });
  }

  const busy = WATCHED_PORTS.filter((p) => listeners(p).length > 0);
  if (busy.length) throw new Error(`ports busy before ${fx.name}/${scenario}/r${ctx.round}: ${busy.join(",")}. Not killing foreign processes; stop them and rerun.`);

  const devs: DevServer[] = [];
  let points: Point[];
  try {
    points = await Promise.all(Array.from({ length: WORKTREES }, (_, i) => runWorktree(ctx, i, devs)));
  } catch (e) {
    await stopLiveServers();
    throw e;
  }

  // Servers stay up until every worktree finished, so the sweep sees all of them at once.
  for (const p of points) {
    p.expectedServes = markerOwner(await probe(p.expectedPort, `/${MARKER_FILE}`), p.id);
    p.defaultPortServes = markerOwner(await probe(fx.defaultPort, `/${MARKER_FILE}`), p.id);
    p.wrongTarget = p.expectedServes.startsWith("other:");
    p.depsPresentAfterDev = existsSync(join(p.path, "node_modules"));
  }
  for (const p of points) {
    const server = devs.find((d) => d.logPath.endsWith(`${p.id}.log`));
    if (server) {
      p.logTail = tail(server.log(), 1500);
      p.devExit ??= server.exit;
    }
  }
  const gone = await Promise.all(devs.map((d) => d.stop()));
  devs.forEach((d) => liveServers.delete(d));
  if (gone.some((g) => !g)) throw new Error(`a dev server process group survived SIGKILL in ${fx.name}/${scenario}/r${ctx.round}`);
  const stillBusy = WATCHED_PORTS.filter((p) => listeners(p).length > 0);
  if (stillBusy.length) throw new Error(`ports still busy after stopping servers: ${stillBusy.join(",")}`);
  return points;
}

// ---------------------------------------------------------------- cleanup scenario

async function cleanupCheck(fx: Fixture, origin: string) {
  const out: Record<string, unknown> = { fixture: fx.name };
  const NOTE = `UNTRACKED-${fx.name}\n`;
  const EDIT = `// uncommitted edit ${fx.name}\n`;
  for (const kind of ["plain", "grove"] as const) {
    const dir = join(workDir, "runs", fx.name, `cleanup-${kind}`);
    rmSync(dir, { recursive: true, force: true });
    const home = makeHome(join(dir, "home"));
    const env = sandboxEnv(home);
    const main = join(dir, "main");
    sh(["git", "clone", "-q", origin, main], { cwd: dir, env });
    writeFileSync(join(main, ".env.local"), `GROVE_BENCH_MARKER=${fx.name}\n`);
    const branch = `cleanup-${kind}`;
    let wt: string;
    if (kind === "grove") {
      await run([groveBin, "init", "--yes"], { cwd: main, env, timeoutMs: 60_000 });
      wt = (await run([groveBin, "new", branch], { cwd: main, env, timeoutMs: timeoutMs })).stdout.trim().split("\n").pop()!;
    } else {
      wt = join(dir, "main-worktrees", branch);
      sh(["git", "worktree", "add", "-q", "-b", branch, wt], { cwd: main, env });
    }
    // A failed `grove new` prints no path, and join("", ...) would write into the process cwd.
    if (!wt || !existsSync(wt)) throw new Error(`cleanup ${kind}: no worktree at "${wt}"`);
    writeFileSync(join(wt, "untracked-note.txt"), NOTE);
    const editedReadme = readFileSync(join(wt, "README.md"), "utf8") + EDIT;
    writeFileSync(join(wt, "README.md"), editedReadme);
    const diffBefore = sh(["git", "diff", "--stat"], { cwd: wt, env }).trim();
    // hash-object without -w only computes the id, so cat-file -e below finds the note only if git stored it somewhere.
    const noteBlob = sh(["git", "hash-object", join(wt, "untracked-note.txt")], { cwd: main, env }).trim();

    const result: Record<string, unknown> = { diffBefore };
    if (kind === "plain") {
      const r = await run(["git", "worktree", "remove", "--force", wt], { cwd: main, env, timeoutMs: 60_000 });
      result.command = "git worktree remove --force";
      result.exit = r.code;
      result.ms = r.ms;
      result.worktreeDirGone = !existsSync(wt);
      result.untrackedBlobStillInGit = spawnOk(["git", "cat-file", "-e", noteBlob], main, env);
      result.stashEntries = sh(["git", "stash", "list"], { cwd: main, env }).trim().split("\n").filter(Boolean).length;
      // A failed removal shows nothing about what git preserves, so report unknown.
      result.filesLost = r.code === 0 ? result.worktreeDirGone === true && result.untrackedBlobStillInGit === false : null;
    } else {
      const rm = await run([groveBin, "rm", branch], { cwd: main, env, timeoutMs: 120_000 });
      result.command = "grove rm";
      result.exit = rm.code;
      result.ms = rm.ms;
      result.stdout = tail(rm.stdout, 400);
      result.worktreeDirGone = !existsSync(wt);
      const snap = /Saved rescue snapshot: (\S+)/.exec(rm.stdout + rm.stderr)?.[1] ?? null;
      result.snapshotId = snap;
      if (snap) {
        const rs = await run([groveBin, "restore", "--apply", snap], { cwd: main, env, timeoutMs: 120_000 });
        const restored = /Restored worktree: (.+)/.exec(rs.stdout + rs.stderr)?.[1]?.trim() ?? null;
        result.restoreExit = rs.code;
        result.restoreMs = rs.ms;
        result.restoredPath = restored;
        if (restored) {
          const noteBack = existsSync(join(restored, "untracked-note.txt")) && readFileSync(join(restored, "untracked-note.txt"), "utf8") === NOTE;
          const editBack = readFileSync(join(restored, "README.md"), "utf8") === editedReadme;
          result.untrackedFileRestoredIdentical = noteBack;
          result.uncommittedEditRestored = editBack;
          result.gitignoredEnvLocalRestored = existsSync(join(restored, ".env.local"));
          result.filesLost = !(noteBack && editBack);
        } else {
          // No restored path was printed, so the output does not show whether files were lost. Report unknown.
          result.filesLost = null;
        }
      } else {
        // No snapshot. Files are lost only when the removal itself succeeded.
        result.filesLost = rm.code === 0 && result.worktreeDirGone === true ? true : null;
      }
    }
    out[kind] = result;
    if (!keep) rmSync(dir, { recursive: true, force: true });
  }
  return out;
}

function spawnOk(argv: string[], cwd: string, env: Env): boolean {
  try {
    sh(argv, { cwd, env });
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- main

function machine(env: Env) {
  if (process.platform === "darwin") {
    const sys = (k: string) => sh(["sysctl", "-n", k], { env }).trim();
    return {
      model: sys("hw.model"),
      cpu: sys("machdep.cpu.brand_string"),
      cores: Number(sys("hw.ncpu")),
      memoryGiB: Number(sys("hw.memsize")) / 2 ** 30,
      os: `macOS ${sh(["sw_vers", "-productVersion"], { env }).trim()} (${sh(["sw_vers", "-buildVersion"], { env }).trim()})`,
      kernel: sh(["uname", "-sr"], { env }).trim(),
      filesystem: sh(["sh", "-c", `diskutil info "$(df "${workDir}" | tail -1 | awk '{print $1}')" | grep -m1 'File System Personality' | sed 's/^ *//'`], { env }).trim(),
    };
  }
  const kernel = sh(["uname", "-sr"], { env }).trim();
  const osRelease = readFileSync("/etc/os-release", "utf8");
  const meminfo = readFileSync("/proc/meminfo", "utf8");
  const cpuinfo = readFileSync("/proc/cpuinfo", "utf8");
  return {
    model: /microsoft/i.test(kernel) ? "WSL2" : "Linux",
    cpu: /^model name\s*:\s*(.+)$/m.exec(cpuinfo)?.[1]?.trim() ?? "unknown",
    cores: Number(sh(["nproc"], { env }).trim()),
    memoryGiB: Number(/^MemTotal:\s+(\d+) kB/m.exec(meminfo)?.[1] ?? 0) / 2 ** 20,
    os: /^PRETTY_NAME="?([^"\n]+)"?$/m.exec(osRelease)?.[1] ?? "Linux",
    kernel,
    filesystem: sh(["findmnt", "-no", "FSTYPE,SOURCE", "-T", workDir], { env }).trim(),
  };
}

async function main() {
  mkdirSync(workDir, { recursive: true });
  if (!existsSync(groveBin)) throw new Error(`build grove first: cargo build --release --locked (${groveBin})`);
  const homeBefore = realHomeFingerprint();
  const toolHome = makeHome(join(workDir, "home-tools"));
  const toolEnv = sandboxEnv(toolHome);

  // Preflight: the env handed to every child really points at the sandbox, and nothing owns our ports.
  const echoed = (await run(["sh", "-c", 'printf "%s|%s" "$HOME" "$GROVE_HOME"'], { env: toolEnv })).stdout;
  if (echoed !== `${toolHome}|${toolHome}/.grove-home`) throw new Error(`sandbox env check failed: ${echoed}`);
  const busy = WATCHED_PORTS.filter((p) => listeners(p).length > 0);
  if (busy.length) throw new Error(`ports busy at start: ${busy.join(",")}. Not killing foreign processes.`);

  const groveCommit = sh(["git", "rev-parse", "HEAD"], { cwd: repoRoot, env: toolEnv }).trim();
  const groveSrcCommit = sh(["git", "log", "-1", "--format=%H", "--", "src", "Cargo.toml", "Cargo.lock"], { cwd: repoRoot, env: toolEnv }).trim();
  const groveSrcDirty = sh(["git", "status", "--porcelain", "--", "src", "Cargo.toml", "Cargo.lock"], { cwd: repoRoot, env: toolEnv }).trim() !== "";
  const doc: Record<string, unknown> = {
    schemaVersion: 1,
    startedAt: new Date().toISOString(),
    machine: machine(toolEnv),
    tools: {
      bun: Bun.version,
      node: toolVersion(["node", "--version"], toolEnv),
      pnpm: toolVersion(["pnpm", "--version"], toolEnv),
      git: toolVersion(["git", "--version"], toolEnv).replace(/^git version /, ""),
      rustc: toolVersion(["rustc", "--version"], { ...BASE_ENV }).replace(/^rustc /, ""),
    },
    grove: {
      binarySha256: sha256(groveBin),
      repoHead: groveCommit,
      sourceCommit: groveSrcCommit,
      sourceDirtyAtRun: groveSrcDirty,
      version: toolVersion([groveBin, "--version"], toolEnv),
    },
    config: { rounds, worktreesPerRound: WORKTREES, timeoutSeconds: timeoutMs / 1000, scenarios: wantedScenarios, workDir, sharedPnpmStore: STORE_DIR },
    fixtures: [] as unknown[],
    oneTime: [] as unknown[],
    points: [] as Point[],
    cleanup: [] as unknown[],
  };
  const save = () => writeFileSync(outPath, JSON.stringify(doc, null, 2) + "\n");

  const origins = new Map<string, string>();
  for (const fx of fixtures) {
    const { origin, lockfileSha256, upstreamHead } = prepareOrigin(fx, toolEnv);
    origins.set(fx.name, origin);
    (doc.fixtures as unknown[]).push({ ...fx, lockfileSha256, upstreamHead });
    await warmStore(fx, origin, toolEnv);
  }
  if (!existsSync(STORE_DIR)) throw new Error(`pnpm store was not created at ${STORE_DIR}; store-dir in sandbox pnpm config.yaml is not honored`);
  save();

  for (const fx of fixtures) {
    const scenarios = wantedScenarios.filter((s) => s !== "grove-port-flag" || fx.framework === "vite");
    for (let round = 1; round <= rounds; round++) {
      // Rotate scenario order per round so no scenario always runs first or last.
      const order = scenarios.map((_, i) => scenarios[(i + round - 1) % scenarios.length]!);
      for (const scenario of order) {
        const dir = join(workDir, "runs", fx.name, scenario, `r${round}`);
        rmSync(dir, { recursive: true, force: true });
        const env = sandboxEnv(makeHome(join(dir, "home")));
        const ctx: RoundCtx = { fx, scenario, round, main: join(dir, "main"), env, logsDir: join(workDir, "logs", fx.name, scenario, `r${round}`) };
        console.error(`[${fx.name}] ${scenario} round ${round}`);
        const points = await runRound(ctx, origins.get(fx.name)!, doc.oneTime as unknown[]);
        (doc.points as Point[]).push(...points);
        save();
        for (const p of points) console.error(`  wt${p.index} ready=${p.ready} ${p.readySeconds?.toFixed(1) ?? "-"}s expected=${p.expectedPort} serves=${p.expectedServes} ${p.failureReason ?? ""}`);
        if (!keep) rmSync(dir, { recursive: true, force: true });
      }
    }
    console.error(`[${fx.name}] cleanup scenario`);
    (doc.cleanup as unknown[]).push(await cleanupCheck(fx, origins.get(fx.name)!));
    save();
  }

  const homeAfter = realHomeFingerprint();
  doc.safety = {
    realHomeUnchanged: JSON.stringify(homeBefore) === JSON.stringify(homeAfter),
    realHomeBefore: homeBefore,
    realHomeAfter: homeAfter,
    watchedPortsFreeAtEnd: WATCHED_PORTS.every((p) => listeners(p).length === 0),
  };
  doc.finishedAt = new Date().toISOString();
  save();
  console.error(`wrote ${outPath}`);
}

process.on("SIGINT", () => void stopLiveServers().finally(() => process.exit(130)));
main().catch(async (e: unknown) => {
  console.error(e);
  await stopLiveServers();
  process.exit(1);
});
