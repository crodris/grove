// Process, HTTP, and machine helpers for the agent-ready benchmark.
import { spawn, spawnSync } from "node:child_process";
import { closeSync, openSync, readFileSync } from "node:fs";

export type Env = Record<string, string>;

export interface CmdResult {
  code: number | null;
  signal: string | null;
  ms: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

const ANSI = /\x1b\[[0-9;]*[A-Za-z]/g;
export const stripAnsi = (s: string): string => s.replace(ANSI, "");
export const tail = (s: string, n: number): string => stripAnsi(s).slice(-n);

/** True once nothing is left in the process group (kill -0 reports ESRCH). */
function groupGone(pgid: number): boolean {
  try {
    process.kill(-pgid, 0);
    return false;
  } catch {
    return true;
  }
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** SIGTERM the whole process group, escalate to SIGKILL, and report whether it is gone. */
export async function killGroup(pgid: number): Promise<boolean> {
  for (const [sig, waitMs] of [
    ["SIGTERM", 3000],
    ["SIGKILL", 3000],
  ] as const) {
    try {
      process.kill(-pgid, sig);
    } catch {
      return true;
    }
    const until = performance.now() + waitMs;
    while (performance.now() < until) {
      if (groupGone(pgid)) return true;
      await sleep(50);
    }
  }
  return groupGone(pgid);
}

/** Run a command to completion in its own process group, killing the group on timeout. */
export function run(
  argv: string[],
  opts: { cwd?: string; env: Env; timeoutMs?: number },
): Promise<CmdResult> {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const child = spawn(argv[0]!, argv.slice(1), {
      cwd: opts.cwd,
      env: opts.env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.on("data", (b: Buffer) => {
      stdout = (stdout + b.toString()).slice(-200_000);
    });
    child.stderr.on("data", (b: Buffer) => {
      stderr = (stderr + b.toString()).slice(-200_000);
    });
    const timer = opts.timeoutMs
      ? setTimeout(() => {
          timedOut = true;
          if (child.pid) void killGroup(child.pid);
        }, opts.timeoutMs)
      : undefined;
    child.on("error", (e) => {
      if (timer) clearTimeout(timer);
      resolve({ code: null, signal: null, ms: performance.now() - t0, stdout, stderr: String(e), timedOut });
    });
    child.on("close", (code, signal) => {
      if (timer) clearTimeout(timer);
      if (child.pid) void killGroup(child.pid); // reap stragglers the command left behind
      resolve({ code, signal, ms: performance.now() - t0, stdout, stderr, timedOut });
    });
  });
}

/** Synchronous run for cheap setup commands (git, cp, sysctl). Throws on non-zero exit. */
export function sh(argv: string[], opts: { cwd?: string; env: Env }): string {
  const r = spawnSync(argv[0]!, argv.slice(1), {
    cwd: opts.cwd,
    env: opts.env,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) {
    throw new Error(`${argv.join(" ")} (cwd ${opts.cwd ?? "."}) exited ${r.status}\n${r.stdout}${r.stderr}`);
  }
  return r.stdout;
}

export interface DevServer {
  pid: number;
  logPath: string;
  exit: { code: number | null; signal: string | null } | null;
  log(): string;
  stop(): Promise<boolean>;
}

/** Start a long-running dev server in its own process group, logging to a file. */
export function startDev(argv: string[], cwd: string, env: Env, logPath: string): DevServer {
  const fd = openSync(logPath, "w");
  const child = spawn(argv[0]!, argv.slice(1), {
    cwd,
    env,
    detached: true,
    stdio: ["ignore", fd, fd],
  });
  closeSync(fd);
  const server: DevServer = {
    pid: child.pid ?? -1,
    logPath,
    exit: null,
    log: () => stripAnsi(readFileSync(logPath, "utf8")),
    stop: () => (server.pid > 0 ? killGroup(server.pid) : Promise.resolve(true)),
  };
  child.on("exit", (code, signal) => {
    server.exit = { code, signal };
  });
  child.on("error", (e) => {
    server.exit = { code: null, signal: String(e) };
  });
  return server;
}

const HOSTS = ["localhost", "127.0.0.1", "[::1]"];

/** GET a path on a local port, trying each loopback spelling. Returns null if nothing answers. */
export async function probe(port: number, path: string): Promise<{ status: number; body: string } | null> {
  for (const host of HOSTS) {
    try {
      const res = await fetch(`http://${host}:${port}${path}`, {
        signal: AbortSignal.timeout(2000),
        redirect: "manual",
      });
      return { status: res.status, body: (await res.text()).trim().slice(0, 300) };
    } catch {
      // try the next loopback spelling
    }
  }
  return null;
}

/** PIDs listening on a TCP port (lsof). */
export function listeners(port: number): string[] {
  const r = spawnSync("lsof", ["-nP", `-iTCP:${port}`, "-sTCP:LISTEN", "-t"], { encoding: "utf8" });
  return r.stdout.split("\n").filter(Boolean);
}

export const portRange = (from: number, to: number): number[] =>
  Array.from({ length: to - from + 1 }, (_, i) => from + i);

/** localhost ports a dev server printed, in order of first appearance. */
export function printedPorts(log: string): number[] {
  const ports: number[] = [];
  for (const m of log.matchAll(/https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0):(\d+)/g)) {
    const p = Number(m[1]);
    if (!ports.includes(p)) ports.push(p);
  }
  return ports;
}

export function toolVersion(argv: string[], env: Env): string {
  const r = spawnSync(argv[0]!, argv.slice(1), { env, encoding: "utf8" });
  return (r.stdout || r.stderr).split("\n").find((l) => /\d+\.\d+/.test(l))?.trim() ?? "unknown";
}
