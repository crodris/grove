// Turn a raw results JSON into a markdown summary: bun bench/summarize.ts bench/results/<date>-macos.json
import { readFileSync, writeFileSync } from "node:fs";

interface Point {
  fixture: string;
  scenario: string;
  manualSteps: number;
  envPresent: boolean;
  depsPresentBeforeDev: boolean;
  depsPresentAfterDev: boolean;
  ready: boolean;
  readySeconds: number | null;
  expectedServes: string;
  wrongTarget: boolean;
  defaultPortServes: string;
  failureReason: string | null;
  devCommand: string;
}

interface Doc {
  machine: Record<string, string | number>;
  tools: Record<string, string>;
  grove: Record<string, string | boolean>;
  config: { rounds: number; worktreesPerRound: number; timeoutSeconds: number };
  fixtures: { name: string; upstream: string; sha: string; subdir: string; lockfileSha256: string }[];
  oneTime: { fixture: string; scenario: string; ms: number; code: number | null }[];
  points: Point[];
  cleanup: Record<string, Record<string, unknown> | string>[];
  safety?: { realHomeUnchanged: boolean; watchedPortsFreeAtEnd: boolean };
  startedAt: string;
  finishedAt?: string;
}

const path = process.argv[2];
if (!path) throw new Error("usage: bun bench/summarize.ts <results.json>");
const doc = JSON.parse(readFileSync(path, "utf8")) as Doc;

const median = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  if (s.length === 0) return null;
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2;
};
const sec = (n: number | null | undefined) => (n == null ? "-" : n.toFixed(1));
const count = (ps: Point[], f: (p: Point) => boolean) => `${ps.filter(f).length}/${ps.length}`;
const mean = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);

const lines: string[] = [];
const out = (s = "") => lines.push(s);

out(`# Agent-ready worktree benchmark: results`);
out();
out(`Raw data: \`${path.split("/").slice(-2).join("/")}\`. Started ${doc.startedAt}, finished ${doc.finishedAt ?? "(incomplete)"}.`);
out(`Machine: ${doc.machine.model}, ${doc.machine.cpu}, ${doc.machine.cores} cores, ${doc.machine.memoryGiB} GiB, ${doc.machine.os}, ${String(doc.machine.filesystem).replace(/^File System Personality:\s*/, "")}.`);
out(`Tools: ${Object.entries(doc.tools).map(([k, v]) => `${k} ${v}`).join("; ")}.`);
out(`Grove: source commit ${String(doc.grove.sourceCommit).slice(0, 7)} (dirty at run: ${doc.grove.sourceDirtyAtRun}), binary sha256 ${String(doc.grove.binarySha256).slice(0, 12)}.`);
out(`Design: ${doc.config.worktreesPerRound} parallel worktrees x ${doc.config.rounds} rounds per scenario, ${doc.config.timeoutSeconds} s timeout.`);
if (doc.safety) out(`Safety: real home unchanged = ${doc.safety.realHomeUnchanged}; watched ports free at end = ${doc.safety.watchedPortsFreeAtEnd}.`);
out();

const SCENARIO_LABEL: Record<string, string> = {
  plain: "1 plain (`git worktree add`, `pnpm dev`)",
  manual: "2 plain + manual setup (install, copy env)",
  grove: "3 grove (`grove new`, `grove run -- pnpm dev`)",
  "grove-port-flag": "3b grove, Vite port flag (`grove run -- pnpm dev --port {{PORT}} --strictPort`)",
};

for (const fx of doc.fixtures) {
  out(`## ${fx.name}`);
  out();
  out(`Upstream ${fx.upstream}@${fx.sha.slice(0, 12)}, \`${fx.subdir}\`, lockfile sha256 ${fx.lockfileSha256.slice(0, 12)}.`);
  out();
  out(`| Scenario | Ready (n) | Median s to ready | Max s to ready | Own marker at expected URL | Wrong-target (expected URL) | Default port serves other | .env.local present | node_modules before dev | node_modules after round | Manual steps |`);
  out(`| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |`);
  for (const scenario of Object.keys(SCENARIO_LABEL)) {
    const ps = doc.points.filter((p) => p.fixture === fx.name && p.scenario === scenario);
    if (ps.length === 0) continue;
    const times = ps.filter((p) => p.ready).map((p) => p.readySeconds!);
    out(
      `| ${SCENARIO_LABEL[scenario]} | ${count(ps, (p) => p.ready)} | ${sec(median(times))} | ${sec(times.length ? Math.max(...times) : null)} | ${count(ps, (p) => p.expectedServes === "own")} | ${count(ps, (p) => p.wrongTarget)} | ${count(ps, (p) => p.defaultPortServes.startsWith("other:"))} | ${count(ps, (p) => p.envPresent)} | ${count(ps, (p) => p.depsPresentBeforeDev)} | ${count(ps, (p) => p.depsPresentAfterDev)} | ${ps[0]!.manualSteps} |`,
    );
  }
  out();
  const inits = doc.oneTime.filter((o) => o.fixture === fx.name);
  if (inits.length) {
    out(`One-time \`grove init --yes\` per repo: mean ${sec(mean(inits.map((o) => o.ms / 1000)))} s over ${inits.length} runs (not included in time to ready).`);
    out();
  }
  const failures = new Map<string, number>();
  for (const p of doc.points.filter((p) => p.fixture === fx.name && !p.ready)) {
    const key = `${p.scenario}: ${p.failureReason}`;
    failures.set(key, (failures.get(key) ?? 0) + 1);
  }
  if (failures.size) {
    out(`Not ready:`);
    for (const [k, n] of failures) out(`- ${n} x ${k}`);
    out();
  }
}

out(`## Cleanup of a dirty worktree`);
out();
out(`| Fixture | Command | Exit | Worktree dir gone | Snapshot saved | Untracked file restored | Uncommitted edit restored | Files lost |`);
out(`| --- | --- | --- | --- | --- | --- | --- | --- |`);
for (const c of doc.cleanup) {
  for (const kind of ["plain", "grove"] as const) {
    const r = c[kind] as Record<string, unknown>;
    out(
      `| ${String(c.fixture)} | \`${r.command}\` | ${r.exit} | ${r.worktreeDirGone} | ${kind === "grove" ? Boolean(r.snapshotId) : "n/a"} | ${kind === "grove" ? (r.untrackedFileRestoredIdentical ?? "unknown") : "no (blob not in git: " + String(!r.untrackedBlobStillInGit) + ")"} | ${kind === "grove" ? (r.uncommittedEditRestored ?? "unknown") : "no (never in git)"} | ${r.filesLost ?? "unknown"} |`,
    );
  }
}
out();

// Refuse other extensions, since replace() would return the input path and overwrite the raw results.
if (!path.endsWith(".json")) throw new Error(`expected a .json results file, got ${path}`);
writeFileSync(path.replace(/\.json$/, ".md"), lines.join("\n") + "\n");
console.log(lines.join("\n"));
