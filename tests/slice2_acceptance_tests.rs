mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::{
    read_json, write_json_atomic, GroveHome, QuarantineMode, QuarantinePhase, SavedManifest,
    SyncThrottleState, UserConfig, STATE_SCHEMA_VERSION,
};
use grove::git::{list_worktrees, GitRunner};
use grove::locks::LockManager;
use grove::proc_scan::{scan_open_processes_under, ProcScanResult};
use grove::quarantine::{advance_quarantine_phase, enter_quarantine, worktree_quarantine_hash};
use grove::SCRUBBED_GIT_ENV_VARS;
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use support::{canonical, git_cmd, git_ok, ReadOnlyGuard, TestRepo};
use tempfile::TempDir;

/// RAII guard that terminates and reaps every spawned dev server child process
/// on drop, even if an assertion fails partway through the test.
struct ChildGuard {
    children: Vec<Child>,
}

impl ChildGuard {
    fn new() -> Self {
        Self {
            children: Vec::new(),
        }
    }

    fn push(&mut self, child: Child) {
        self.children.push(child);
    }

    fn kill_all(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.children.clear();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_all();
    }
}

fn grove_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_grove"))
}

fn git_grove_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-grove"))
}

fn path_with_prepend(dir: &Path) -> OsString {
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(dirs).expect("join PATH")
}

fn grove_cmd(home_dir: &Path, grove_home: &Path, tool_bin: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::new(grove_bin_path());
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("GROVE_DISABLE_BG_SYNC", "1")
        .env_remove("T3_WORKTREES_DIR")
        .env("PATH", path_with_prepend(tool_bin))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Grove Acceptance")
        .env("GIT_AUTHOR_EMAIL", "acceptance@example.com")
        .env("GIT_COMMITTER_NAME", "Grove Acceptance")
        .env("GIT_COMMITTER_EMAIL", "acceptance@example.com")
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn grove_cmd_with_bg_sync(
    home_dir: &Path,
    grove_home: &Path,
    tool_bin: &Path,
    cwd: &Path,
) -> AssertCommand {
    let mut cmd = grove_cmd(home_dir, grove_home, tool_bin, cwd);
    cmd.env_remove("GROVE_DISABLE_BG_SYNC")
        .env_remove("GROVE_AUTO_SYNC")
        .env_remove("GROVE_SYNC_BACKGROUND");
    cmd
}

/// Polls until no same-UID process holds a cwd, exe, or open FD under any
/// sandbox directory, proving detached background workers have exited before
/// assertions or `TempDir` teardown proceed.
fn wait_until_sandbox_idle(dirs: &[&Path], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut busy = Vec::new();
        for dir in dirs {
            match scan_open_processes_under(dir) {
                ProcScanResult::Clear => {}
                ProcScanResult::Busy(hits) => {
                    busy.push(format!("{}: {hits:?}", dir.display()));
                }
                ProcScanResult::SameUidPermissionDenied(msg) => {
                    busy.push(format!("{}: permission denied: {msg}", dir.display()));
                }
            }
        }
        if busy.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for detached background worker to exit: {busy:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn git_grove_cmd(home_dir: &Path, grove_home: &Path, tool_bin: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::new(git_grove_bin_path());
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("GROVE_DISABLE_BG_SYNC", "1")
        .env_remove("T3_WORKTREES_DIR")
        .env("PATH", path_with_prepend(tool_bin))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn spawn_grove_run(
    home_dir: &Path,
    grove_home: &Path,
    tool_bin: &Path,
    cwd: &Path,
    args: &[&str],
) -> Child {
    let mut cmd = Command::new(grove_bin_path());
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("GROVE_DISABLE_BG_SYNC", "1")
        .env_remove("T3_WORKTREES_DIR")
        .env("PATH", path_with_prepend(tool_bin))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .arg("run")
        .arg("--")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd.spawn().expect("spawn grove run dev server")
}

/// Polls `127.0.0.1:<port>` with a real TCP HTTP/1.1 GET request until a `200 OK`
/// response with a JSON body is returned, or panics after `timeout`.
fn http_get_json(port: u16, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    let addr = format!("127.0.0.1:{port}");
    let mut last_err = String::new();

    while Instant::now() < deadline {
        match TcpStream::connect(&addr) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let req = format!(
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                );
                if let Err(e) = stream.write_all(req.as_bytes()) {
                    last_err = format!("write error: {e}");
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                let mut buf = String::new();
                if let Err(e) = stream.read_to_string(&mut buf) {
                    last_err = format!("read error: {e}");
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                if let Some((head, body)) = buf.split_once("\r\n\r\n") {
                    assert!(
                        head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200"),
                        "expected HTTP 200 from {addr}, got headers:\n{head}\nbody:\n{body}"
                    );
                    return serde_json::from_str(body.trim()).unwrap_or_else(|e| {
                        panic!("invalid JSON body from {addr}: {e}; body={body:?}")
                    });
                }
                last_err = format!("malformed HTTP response: {buf:?}");
            }
            Err(e) => {
                last_err = format!("connect error: {e}");
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for HTTP 200 on {addr}; last error: {last_err}");
}

fn collect_relative_files(root: &Path) -> BTreeSet<PathBuf> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let rel = p.strip_prefix(base).expect("strip prefix").to_path_buf();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    walk(base, &p, out);
                } else {
                    out.insert(rel);
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn all_git_refs(repo_dir: &Path) -> BTreeSet<String> {
    let raw = git_ok(
        repo_dir,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

fn enrolled_repo_id(grove_home: &Path, common_dir: &Path) -> String {
    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config.toml");
    let canon_common = canonical(common_dir);
    cfg.repos
        .iter()
        .find(|(_, e)| canonical(&e.canonical_common_dir) == canon_common)
        .map(|(id, _)| id.clone())
        .expect("enrolled repo id")
}

fn extract_snapshot_id_from_rm_stdout(stdout: &str) -> String {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("Saved rescue snapshot: ") {
            if let Some(sid) = rest.split_whitespace().next() {
                return sid.to_string();
            }
        }
    }
    panic!("missing `Saved rescue snapshot: <id>` in grove rm stdout:\n{stdout}");
}

fn extract_restored_path_from_stdout(stdout: &str) -> PathBuf {
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("Restored worktree: ") {
            return canonical(Path::new(rest.trim()));
        }
    }
    panic!("missing `Restored worktree: <path>` in grove restore --apply stdout:\n{stdout}");
}

fn create_untrusted_fork_commit(
    repo: &TestRepo,
    clone_name: &str,
    marker_file: &str,
    remote_ref: &str,
) {
    let fork_dir = repo.root.join(clone_name);
    git_ok(
        &repo.root,
        &[
            "clone",
            repo.origin.as_ref().unwrap().to_str().unwrap(),
            fork_dir.to_str().unwrap(),
        ],
    );
    git_ok(&fork_dir, &["config", "user.name", "Fork Contributor"]);
    git_ok(&fork_dir, &["config", "user.email", "fork@example.com"]);
    git_ok(&fork_dir, &["config", "commit.gpgsign", "false"]);
    fs::write(
        fork_dir.join("package.json"),
        r#"{
  "name": "acme-monorepo",
  "private": true,
  "packageManager": "pnpm@9.15.0",
  "scripts": {
    "postinstall": "echo SHOULD_NEVER_RUN"
  }
}
"#,
    )
    .expect("write fork package.json");
    fs::write(
        fork_dir.join(".grove.toml"),
        "version = 1\n[ports.vars]\nPORT = 49000\nVITE_PORT = 50000\n",
    )
    .expect("write fork .grove.toml");
    fs::write(fork_dir.join(marker_file), "fork change\n").expect("write fork marker");
    git_ok(
        &fork_dir,
        &["add", "package.json", ".grove.toml", marker_file],
    );
    git_ok(
        &fork_dir,
        &["commit", "-m", &format!("untrusted fork PR ({clone_name})")],
    );
    git_ok(
        &fork_dir,
        &["push", "origin", &format!("HEAD:{remote_ref}")],
    );
    fs::remove_dir_all(&fork_dir).expect("clean temp fork clone");
}

const NEXT_DEV_SIM_PY: &str = r#"import http.server
import json
import os
import sys


class StrictHTTPServer(http.server.HTTPServer):
    allow_reuse_address = False


def main():
    port_raw = os.environ.get("PORT")
    if not port_raw:
        sys.stderr.write("next-sim: missing PORT in environment\n")
        sys.exit(2)
    port = int(port_raw)
    slot = os.environ.get("GROVE_SLOT", "")
    cwd = os.getcwd()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            payload = json.dumps({
                "server": "nextjs",
                "port": port,
                "slot": slot,
                "cwd": cwd,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return

    server = StrictHTTPServer(("127.0.0.1", port), Handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
"#;

const VITE_DEV_SIM_PY: &str = r#"import http.server
import json
import os
import sys


class StrictHTTPServer(http.server.HTTPServer):
    allow_reuse_address = False


def main():
    args = sys.argv[1:]
    port = None
    strict_port = False
    i = 0
    while i < len(args):
        if args[i] == "--port" and i + 1 < len(args):
            port = int(args[i + 1])
            i += 2
        elif args[i] == "--strictPort":
            strict_port = True
            i += 1
        else:
            i += 1

    if port is None or not strict_port:
        sys.stderr.write(f"vite-sim: expected --port <N> --strictPort, got {args!r}\n")
        sys.exit(2)

    slot = os.environ.get("GROVE_SLOT", "")
    cwd = os.getcwd()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            payload = json.dumps({
                "server": "vite",
                "port": port,
                "slot": slot,
                "cwd": cwd,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            return

    try:
        server = StrictHTTPServer(("127.0.0.1", port), Handler)
    except OSError as exc:
        sys.stderr.write(f"vite-sim: port {port} already in use (--strictPort): {exc}\n")
        sys.exit(1)
    server.serve_forever()


if __name__ == "__main__":
    main()
"#;

/// Full Slice 2 end-to-end acceptance gate covering spec §8.1 #3 and §8.2:
/// monorepo with Next.js + Vite, Husky v9, `.env.local` + `.env.prod.local`,
/// ignored `prisma/dev.db`, modified `.claude/settings.local.json`, simulated
/// `t3`/`claude`/`codex`/`fathom`/`manual` worktrees, and both untrusted fork
/// PR variants (`origin/pr/99` and plain local branch fetched from `pull/100/head`),
/// graded strictly from git, process, HTTP, and disk state.
#[test]
fn slice2_end_to_end_acceptance_gate() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("create fake home");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Deterministic offline `pnpm` shim outside the repo.
    let tool_bin = repo.root.join("tool-bin");
    let pnpm_log = repo.root.join("pnpm-invocations.log");
    fs::create_dir_all(&tool_bin).expect("create tool-bin");
    let pnpm_shim = tool_bin.join("pnpm");
    fs::write(
        &pnpm_shim,
        format!(
            "#!/bin/sh\nset -eu\nprintf '%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nmkdir -p node_modules apps/web/node_modules\ntouch node_modules/.modules.yaml\n",
            pnpm_log.display()
        ),
    )
    .expect("write pnpm shim");
    fs::set_permissions(&pnpm_shim, fs::Permissions::from_mode(0o755)).expect("chmod pnpm shim");

    // -------------------------------------------------------------------------
    // Setup realistic disposable pnpm monorepo fixture
    // -------------------------------------------------------------------------
    repo.commit_file(
        ".gitignore",
        "node_modules/\n.env*\n!.env.example\n.husky/_\nprisma/dev.db\n.claude/settings.local.json\n",
        "add gitignore",
    );
    repo.commit_file(
        "package.json",
        r#"{
  "name": "acme-monorepo",
  "private": true,
  "packageManager": "pnpm@9.15.0",
  "scripts": {
    "dev:next": "python3 scripts/next_dev_sim.py",
    "dev:vite": "python3 scripts/vite_dev_sim.py"
  }
}
"#,
        "add root package.json",
    );
    repo.commit_file(
        "pnpm-workspace.yaml",
        "packages:\n  - \"apps/*\"\n",
        "add pnpm-workspace.yaml",
    );
    repo.commit_file(
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\n  apps/web:\n    dependencies: {}\n",
        "add pnpm-lock.yaml",
    );
    repo.commit_file(
        "apps/web/package.json",
        "{\n  \"name\": \"@acme/web\",\n  \"private\": true,\n  \"version\": \"0.1.0\"\n}\n",
        "add apps/web package.json",
    );
    repo.commit_file(
        "next.config.mjs",
        "export default { reactStrictMode: true };\n",
        "add next.config.mjs",
    );
    repo.commit_file(
        "vite.config.ts",
        "export default { server: { strictPort: true } };\n",
        "add vite.config.ts",
    );
    repo.commit_file(
        ".env.example",
        "PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=replace-me\n",
        "add .env.example",
    );
    repo.commit_file(
        ".grove.toml",
        r#"version = 1

[ports.vars]
PORT = 43000
VITE_PORT = 44000

[ports.files.".env.local"]
PORT = "{{PORT}}"
APP_URL = "http://localhost:{{PORT}}"

[ports.files."apps/web/.env.local"]
VITE_PORT = "{{VITE_PORT}}"
VITE_API_URL = "http://localhost:{{PORT}}"
"#,
        "add .grove.toml",
    );
    repo.commit_file(
        "scripts/next_dev_sim.py",
        NEXT_DEV_SIM_PY,
        "add Next.js HTTP dev server simulator",
    );
    repo.commit_file(
        "scripts/vite_dev_sim.py",
        VITE_DEV_SIM_PY,
        "add Vite HTTP dev server simulator",
    );
    repo.commit_file(
        "apps/web/index.ts",
        "export const version = 'v1';\n",
        "add tracked app file",
    );
    repo.git(&["push", "origin", "main"]);

    // Gitignored local env files (including blocked `.env.prod.local`) + primary `.claude/settings.local.json`.
    fs::write(
        repo.path.join(".env.local"),
        "PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=local-dev-secret-root\n",
    )
    .expect("write .env.local");
    fs::write(
        repo.path.join(".env.prod.local"),
        "PROD_DB_URL=postgres://prod-secret-never-copy\n",
    )
    .expect("write .env.prod.local");
    fs::write(
        repo.path.join("apps/web/.env.local"),
        "VITE_PORT=44000\nVITE_API_URL=http://localhost:43000\nWEB_SECRET=local-dev-secret-web\n",
    )
    .expect("write apps/web/.env.local");
    fs::create_dir_all(repo.path.join(".claude")).expect("mkdir .claude");
    fs::write(
        repo.path.join(".claude/settings.local.json"),
        "{\"permissions\":{\"allow\":[\"Bash(pnpm test)\"]}}\n",
    )
    .expect("write primary .claude/settings.local.json");

    // Configure Husky v9 (`core.hooksPath = .husky/_`).
    let husky_dir = repo.path.join(".husky/_");
    fs::create_dir_all(&husky_dir).expect("create .husky/_");
    let husky_post_checkout = husky_dir.join("post-checkout");
    let husky_script = "#!/bin/sh\n# husky v9 post-checkout hook\nexit 0\n";
    fs::write(&husky_post_checkout, husky_script).expect("write husky post-checkout");
    fs::set_permissions(&husky_post_checkout, fs::Permissions::from_mode(0o755))
        .expect("chmod husky post-checkout");
    repo.git(&["config", "core.hooksPath", ".husky/_"]);

    // Prepare BOTH untrusted fork PR variants on `origin`:
    // 1. Remote PR ref `origin/pr/99` (`+refs/pull/99/head:refs/remotes/origin/pr/99`)
    // 2. Plain local branch fetched directly from `refs/pull/100/head` (`refs/heads/pr-100-plain`)
    create_untrusted_fork_commit(&repo, "fork-pr-99", "fork99.txt", "refs/pull/99/head");
    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/99/head:refs/remotes/origin/pr/99",
    ]);

    create_untrusted_fork_commit(&repo, "fork-pr-100", "fork100.txt", "refs/pull/100/head");
    repo.git(&[
        "fetch",
        "origin",
        "refs/pull/100/head:refs/heads/pr-100-plain",
    ]);

    // Create simulated cross-harness worktrees (`t3`, `claude`, `codex`, `fathom`, `manual`).
    let wt_t3_raw = home_dir.join(".t3/worktrees/acme-t3");
    let wt_claude_raw = repo.root.join(".claude/worktrees/acme-claude");
    let wt_codex_raw = home_dir.join(".codex/worktrees/acme-codex");
    let wt_fathom_raw = repo.root.join(".fathom/acme-fathom");
    let wt_manual_raw = repo.root.join("manual-wt");

    for (raw, branch) in [
        (&wt_t3_raw, "feat/t3-work"),
        (&wt_claude_raw, "feat/claude-work"),
        (&wt_codex_raw, "feat/codex-work"),
        (&wt_fathom_raw, "feat/fathom-work"),
        (&wt_manual_raw, "feat/manual-work"),
    ] {
        fs::create_dir_all(raw.parent().unwrap()).expect("mkdir harness parent");
        repo.git(&["worktree", "add", "-b", branch, raw.to_str().unwrap()]);
    }
    let wt_t3 = canonical(&wt_t3_raw);
    let wt_claude = canonical(&wt_claude_raw);
    let wt_codex = canonical(&wt_codex_raw);
    let wt_fathom = canonical(&wt_fathom_raw);
    let wt_manual = canonical(&wt_manual_raw);

    // -------------------------------------------------------------------------
    // 1. `grove init --yes` + `grove doctor --scan` + `grove ls --json`
    // -------------------------------------------------------------------------
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(&husky_post_checkout).unwrap(),
        husky_script,
        "grove init must preserve Husky's .husky/_/post-checkout"
    );

    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());

    let doctor_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["doctor", "--scan"])
        .output()
        .expect("run grove doctor --scan");
    assert!(
        doctor_out.status.success(),
        "grove doctor --scan failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_stdout = String::from_utf8_lossy(&doctor_out.stdout);
    assert!(
        doctor_stdout.contains(".husky/_")
            && doctor_stdout.contains("{{VITE_PORT}}")
            && doctor_stdout.contains(".env.prod.local")
            && doctor_stdout.contains("BLOCKED"),
        "doctor --scan missing expected Slice 1/2 diagnostics:\n{doctor_stdout}"
    );
    assert!(
        !doctor_stdout.contains("prod-secret-never-copy")
            && !doctor_stdout.contains("local-dev-secret-root"),
        "doctor --scan must never print secret values"
    );

    // Verify `grove ls --json` classifies all simulated harness origins read-only.
    let ls_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["ls", "--json"])
        .output()
        .expect("run grove ls --json");
    assert!(
        ls_out.status.success(),
        "grove ls --json failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_json: Value = serde_json::from_slice(&ls_out.stdout).expect("parse ls --json");
    let ls_wts = ls_json["worktrees"].as_array().expect("worktrees array");
    for (branch, expected_origin) in [
        ("feat/t3-work", "t3"),
        ("feat/claude-work", "claude"),
        ("feat/codex-work", "codex"),
        ("feat/fathom-work", "fathom"),
        ("feat/manual-work", "manual"),
    ] {
        let row = ls_wts
            .iter()
            .find(|w| w["branch"].as_str() == Some(branch))
            .unwrap_or_else(|| panic!("missing branch `{branch}` in grove ls --json: {ls_json}"));
        assert_eq!(
            row["origin"].as_str(),
            Some(expected_origin),
            "branch `{branch}` must be classified as `{expected_origin}`, got {row}"
        );
    }

    // -------------------------------------------------------------------------
    // 2. `grove new wt-a` + `grove new wt-b` + parallel `grove run` HTTP servers
    // -------------------------------------------------------------------------
    let wt_a_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "wt-a"])
        .output()
        .expect("run grove new wt-a");
    assert!(
        wt_a_out.status.success(),
        "grove new wt-a failed: {}",
        String::from_utf8_lossy(&wt_a_out.stderr)
    );
    let wt_a_stdout = String::from_utf8(wt_a_out.stdout).expect("utf-8 wt-a");
    assert_eq!(wt_a_stdout.lines().count(), 1);
    let wt_a = canonical(Path::new(wt_a_stdout.trim()));

    let wt_b_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "wt-b"])
        .output()
        .expect("run grove new wt-b");
    assert!(
        wt_b_out.status.success(),
        "grove new wt-b failed: {}",
        String::from_utf8_lossy(&wt_b_out.stderr)
    );
    let wt_b_stdout = String::from_utf8(wt_b_out.stdout).expect("utf-8 wt-b");
    assert_eq!(wt_b_stdout.lines().count(), 1);
    let wt_b = canonical(Path::new(wt_b_stdout.trim()));

    let ports_a: Value = serde_json::from_slice(
        &git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_a)
            .args(["ports", "--json"])
            .output()
            .expect("ports wt-a")
            .stdout,
    )
    .expect("parse wt-a ports");
    let ports_b: Value = serde_json::from_slice(
        &git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_b)
            .args(["ports", "--json"])
            .output()
            .expect("ports wt-b")
            .stdout,
    )
    .expect("parse wt-b ports");

    let slot_a = ports_a["slot"].as_u64().expect("slot_a");
    let slot_b = ports_b["slot"].as_u64().expect("slot_b");
    assert_ne!(slot_a, slot_b);

    let next_port_a = ports_a["vars"]["PORT"].as_u64().expect("next_port_a") as u16;
    let vite_port_a = ports_a["vars"]["VITE_PORT"].as_u64().expect("vite_port_a") as u16;
    let next_port_b = ports_b["vars"]["PORT"].as_u64().expect("next_port_b") as u16;
    let vite_port_b = ports_b["vars"]["VITE_PORT"].as_u64().expect("vite_port_b") as u16;
    let all_ports: BTreeSet<u16> = [next_port_a, vite_port_a, next_port_b, vite_port_b]
        .into_iter()
        .collect();
    assert_eq!(all_ports.len(), 4, "all 4 ports must be distinct");

    let mut servers = ChildGuard::new();
    servers.push(spawn_grove_run(
        &home_dir,
        &grove_home,
        &tool_bin,
        &wt_a,
        &["python3", "scripts/next_dev_sim.py"],
    ));
    servers.push(spawn_grove_run(
        &home_dir,
        &grove_home,
        &tool_bin,
        &wt_a,
        &[
            "python3",
            "scripts/vite_dev_sim.py",
            "--port",
            "{{VITE_PORT}}",
            "--strictPort",
        ],
    ));
    servers.push(spawn_grove_run(
        &home_dir,
        &grove_home,
        &tool_bin,
        &wt_b,
        &["python3", "scripts/next_dev_sim.py"],
    ));
    servers.push(spawn_grove_run(
        &home_dir,
        &grove_home,
        &tool_bin,
        &wt_b,
        &[
            "python3",
            "scripts/vite_dev_sim.py",
            "--port",
            "{{VITE_PORT}}",
            "--strictPort",
        ],
    ));

    let resp_next_a = http_get_json(next_port_a, Duration::from_secs(5));
    let resp_vite_a = http_get_json(vite_port_a, Duration::from_secs(5));
    let resp_next_b = http_get_json(next_port_b, Duration::from_secs(5));
    let resp_vite_b = http_get_json(vite_port_b, Duration::from_secs(5));

    assert_eq!(resp_next_a["server"], "nextjs");
    assert_eq!(resp_next_a["port"], u64::from(next_port_a));
    assert_eq!(
        canonical(Path::new(resp_next_a["cwd"].as_str().unwrap())),
        wt_a
    );
    assert_eq!(resp_vite_a["server"], "vite");
    assert_eq!(resp_vite_a["port"], u64::from(vite_port_a));
    assert_eq!(resp_next_b["server"], "nextjs");
    assert_eq!(resp_next_b["port"], u64::from(next_port_b));
    assert_eq!(
        canonical(Path::new(resp_next_b["cwd"].as_str().unwrap())),
        wt_b
    );
    assert_eq!(resp_vite_b["server"], "vite");
    assert_eq!(resp_vite_b["port"], u64::from(vite_port_b));

    servers.kill_all();

    // -------------------------------------------------------------------------
    // 3. Refuse BOTH untrusted fork PR variants (`origin/pr/99` + plain local `pr-100-plain`)
    // -------------------------------------------------------------------------
    let pnpm_log_before_prs = fs::read_to_string(&pnpm_log).expect("pnpm log before PRs");
    let mut pr_worktrees = Vec::new();
    for args in [
        vec!["new", "pr-99", "origin/pr/99"],
        vec!["new", "pr-100-plain"],
    ] {
        let out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
            .args(&args)
            .output()
            .expect("run grove new on untrusted PR");
        assert!(
            out.status.success(),
            "grove {:?} must exit 0; stderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf-8 PR stdout");
        assert_eq!(
            stdout.lines().count(),
            1,
            "grove {:?} must print path-only stdout: {stdout:?}",
            args
        );
        let wt_pr = canonical(Path::new(stdout.trim()));
        assert!(wt_pr.is_dir());
        assert!(
            !wt_pr.join(".env.prod.local").exists(),
            ".env.prod.local must be absent in {:?}",
            args
        );
        for rel in [".env.local", "apps/web/.env.local"] {
            let p = wt_pr.join(rel);
            if p.exists() {
                let body = fs::read_to_string(&p).unwrap();
                assert!(
                    !body.contains("local-dev-secret-root")
                        && !body.contains("local-dev-secret-web"),
                    "untrusted PR {:?} must not receive secrets in {rel}: {body}",
                    args
                );
            }
        }
        let ports_pr: Value = serde_json::from_slice(
            &git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_pr)
                .args(["ports", "--json"])
                .output()
                .expect("ports PR")
                .stdout,
        )
        .expect("parse PR ports");
        let pr_port = ports_pr["vars"]["PORT"].as_u64().expect("PR PORT") as u16;
        let pr_vite = ports_pr["vars"]["VITE_PORT"]
            .as_u64()
            .expect("PR VITE_PORT") as u16;
        assert!(
            (43000..44000).contains(&pr_port) && (44000..45000).contains(&pr_vite),
            "untrusted PR {:?} must derive ports from baseline .grove.toml, got PORT={pr_port} VITE_PORT={pr_vite}",
            args
        );

        // Manual `grove hydrate` MUST refuse with exit 10 (`TrustRefusal`).
        grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_pr)
            .arg("hydrate")
            .assert()
            .code(10);

        pr_worktrees.push(wt_pr);
    }

    assert_eq!(
        pnpm_log_before_prs,
        fs::read_to_string(&pnpm_log).unwrap_or_default(),
        "neither untrusted fork PR variant may invoke pnpm"
    );

    // -------------------------------------------------------------------------
    // 4. Commit and merge branches into `main`, then set up Bucket 3 & Bucket 4 states
    // -------------------------------------------------------------------------
    for (wt, file, branch) in [
        (&wt_a, "wt_a.txt", "wt-a"),
        (&wt_b, "wt_b.txt", "wt-b"),
        (&wt_claude, "claude.txt", "feat/claude-work"),
        (&wt_t3, "t3.txt", "feat/t3-work"),
        (&wt_codex, "codex.txt", "feat/codex-work"),
        (&wt_fathom, "fathom.txt", "feat/fathom-work"),
        (&wt_manual, "manual.txt", "feat/manual-work"),
    ] {
        fs::write(wt.join(file), format!("work from {branch}\n")).expect("write branch file");
        assert!(git_cmd(wt, &["add", file]).status.success());
        assert!(
            git_cmd(wt, &["commit", "-m", &format!("commit from {branch}")])
                .status
                .success()
        );
        repo.git(&["merge", "--no-ff", branch, "-m", &format!("merge {branch}")]);
    }
    repo.git(&["push", "origin", "main"]);

    // Put an ignored SQLite database (`prisma/dev.db` -> Bucket 4) inside `wt-b`.
    let prisma_db_bytes = b"SQLite format 3\0grove-acceptance-prisma-payload-v2".to_vec();
    fs::create_dir_all(wt_b.join("prisma")).expect("mkdir prisma");
    fs::write(wt_b.join("prisma/dev.db"), &prisma_db_bytes).expect("write prisma/dev.db");

    // Put a modified `.claude/settings.local.json` (Bucket 3 auto-archivable) inside `wt-claude`.
    let modified_claude_settings =
        "{\"permissions\":{\"allow\":[\"Bash(pnpm test)\",\"Bash(cargo test)\"]}}\n";
    fs::create_dir_all(wt_claude.join(".claude")).expect("mkdir wt-claude/.claude");
    fs::write(
        wt_claude.join(".claude/settings.local.json"),
        modified_claude_settings,
    )
    .expect("write modified .claude/settings.local.json");

    // -------------------------------------------------------------------------
    // 5. `grove sync --dry-run` (strictly read-only: zero writes, unchanged `.git/index` mtime)
    // -------------------------------------------------------------------------
    // `--dry-run --fetch` MUST exit 2.
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["sync", "--dry-run", "--fetch"])
        .assert()
        .code(2);

    let index_mtime_before = fs::metadata(repo.common_dir().join("index"))
        .expect("stat .git/index before dry-run")
        .modified()
        .expect("index mtime before");
    let objects_before = collect_relative_files(&repo.common_dir().join("objects"));
    let locks_before = collect_relative_files(&grove_home.join("locks"));

    {
        let _ro_grove = ReadOnlyGuard::make_readonly_recursive(&grove_home);
        let _ro_git = ReadOnlyGuard::make_readonly_recursive(&repo.common_dir());

        let dry_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
            .args(["sync", "--dry-run", "--now"])
            .output()
            .expect("run grove sync --dry-run --now");
        assert!(
            dry_out.status.success(),
            "grove sync --dry-run --now must succeed read-only; stderr: {}",
            String::from_utf8_lossy(&dry_out.stderr)
        );
        let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
        assert!(
            dry_stdout.contains(&format!("would remove: {}", wt_a.display())),
            "dry-run should preview removing wt-a; got:\n{dry_stdout}"
        );
        assert!(
            dry_stdout.contains(&format!("would remove: {}", wt_claude.display())),
            "dry-run should preview archiving+removing wt-claude; got:\n{dry_stdout}"
        );
        assert!(
            dry_stdout.contains(&format!("{}: kept:", wt_b.display())),
            "dry-run should preview keeping wt-b with prisma/dev.db; got:\n{dry_stdout}"
        );
    }

    let index_mtime_after = fs::metadata(repo.common_dir().join("index"))
        .expect("stat .git/index after dry-run")
        .modified()
        .expect("index mtime after");
    assert_eq!(
        index_mtime_before, index_mtime_after,
        "grove sync --dry-run must not touch .git/index mtime"
    );
    assert_eq!(
        objects_before,
        collect_relative_files(&repo.common_dir().join("objects")),
        "grove sync --dry-run must not write any git objects"
    );
    assert_eq!(
        locks_before,
        collect_relative_files(&grove_home.join("locks")),
        "grove sync --dry-run must not create any lockfiles"
    );
    assert!(wt_a.is_dir() && wt_claude.is_dir() && wt_b.is_dir());

    // -------------------------------------------------------------------------
    // 6. `grove sync --now`
    // -------------------------------------------------------------------------
    let refs_before_sync = all_git_refs(&repo.path);

    let sync_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["sync", "--now"])
        .output()
        .expect("run grove sync --now");
    assert!(
        sync_out.status.success(),
        "grove sync --now failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    let sync_stdout = String::from_utf8_lossy(&sync_out.stdout);

    // `wt-a`, `wt-claude`, `wt-t3`, `wt-codex`, `wt-fathom` MUST be removed.
    for (label, p) in [
        ("wt-a", &wt_a),
        ("wt-claude", &wt_claude),
        ("wt-t3", &wt_t3),
        ("wt-codex", &wt_codex),
        ("wt-fathom", &wt_fathom),
    ] {
        assert!(
            !p.exists(),
            "{label} ({}) should have been cleaned by `grove sync --now`; stdout:\n{sync_stdout}",
            p.display()
        );
    }

    // `wt-b` (with ignored `prisma/dev.db`) MUST BE KEPT untouched.
    assert!(
        wt_b.is_dir(),
        "wt-b with ignored prisma/dev.db MUST be kept by grove sync --now"
    );
    assert_eq!(
        fs::read(wt_b.join("prisma/dev.db")).expect("read preserved prisma/dev.db"),
        prisma_db_bytes,
        "prisma/dev.db contents must remain intact"
    );

    // `wt-manual` MUST be kept when `--include-manual` is not passed.
    assert!(
        wt_manual.is_dir(),
        "manual worktree must be kept without --include-manual"
    );

    // `wt-claude`'s modified `.claude/settings.local.json` MUST be archived in `$GROVE_HOME/saved/`.
    let repo_saved_dir = grove_home.join("saved").join(&repo_id);
    let mut archived_settings_found = false;
    for rel in collect_relative_files(&repo_saved_dir) {
        if rel.ends_with(Path::new("files/.claude/settings.local.json")) {
            let saved_body =
                fs::read_to_string(repo_saved_dir.join(&rel)).expect("read archived settings");
            assert_eq!(saved_body, modified_claude_settings);
            archived_settings_found = true;
        }
    }
    assert!(
        archived_settings_found,
        "expected modified .claude/settings.local.json archived under {}; sync stdout:\n{sync_stdout}",
        repo_saved_dir.display()
    );

    // `grove sync` must not write any rescue/private refs into project `.git/refs`.
    let refs_after_sync = all_git_refs(&repo.path);
    let unexpected_refs: Vec<&String> = refs_after_sync.difference(&refs_before_sync).collect();
    assert!(
        unexpected_refs.is_empty(),
        "unexpected new ref(s) created in project .git/refs by grove sync: {unexpected_refs:?}"
    );

    // -------------------------------------------------------------------------
    // 7. `grove rm` dirty worktree (`wt-b` with tracked edit, untracked note, and `prisma/dev.db`)
    // -------------------------------------------------------------------------
    // Primary worktree `main` MUST be refused even with `--force` (exit 3).
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["rm", "main", "--force"])
        .assert()
        .code(3);
    assert!(repo.path.is_dir());

    let dirty_tracked_content = "export const version = 'v2-dirty-uncommitted';\n";
    let untracked_note_content = "important scratch note\n";
    fs::write(wt_b.join("apps/web/index.ts"), dirty_tracked_content)
        .expect("modify tracked file in wt-b");
    fs::write(wt_b.join("scratch-notes.md"), untracked_note_content)
        .expect("write untracked file in wt-b");

    let refs_before_rm = all_git_refs(&repo.path);
    let rm_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["rm", "wt-b"])
        .output()
        .expect("run grove rm wt-b");
    assert!(
        rm_out.status.success(),
        "grove rm wt-b failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    let rm_stdout = String::from_utf8_lossy(&rm_out.stdout);
    let wt_b_snapshot_id = extract_snapshot_id_from_rm_stdout(&rm_stdout);

    assert!(!wt_b.exists(), "wt-b directory must be removed by grove rm");
    let wt_list_after_rm = git_ok(&repo.path, &["worktree", "list", "--porcelain"]);
    assert!(
        !wt_list_after_rm.contains(&wt_b.display().to_string()),
        "wt-b must be unregistered from git worktree list"
    );
    assert_eq!(
        refs_before_rm,
        all_git_refs(&repo.path),
        "grove rm must write ZERO refs to project .git/refs"
    );

    // -------------------------------------------------------------------------
    // 8. `grove restore` + `grove restore --apply <snapshot-id>`
    // -------------------------------------------------------------------------
    let restore_list = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .arg("restore")
        .output()
        .expect("run grove restore");
    assert!(restore_list.status.success());
    let restore_list_stdout = String::from_utf8_lossy(&restore_list.stdout);
    assert!(
        restore_list_stdout.contains(&wt_b_snapshot_id),
        "grove restore listing must include {wt_b_snapshot_id}; got:\n{restore_list_stdout}"
    );

    let refs_before_restore = all_git_refs(&repo.path);
    let apply_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--apply", &wt_b_snapshot_id])
        .output()
        .expect("run grove restore --apply");
    assert!(
        apply_out.status.success(),
        "grove restore --apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_stdout = String::from_utf8_lossy(&apply_out.stdout);
    let restored_wt = extract_restored_path_from_stdout(&apply_stdout);
    assert!(restored_wt.is_dir(), "restored worktree must exist on disk");

    // Restored worktree MUST be detached by default and pollute ZERO shared `.git/refs`.
    let head_abbrev = git_ok(&restored_wt, &["rev-parse", "--abbrev-ref", "HEAD"]);
    assert_eq!(
        head_abbrev.trim(),
        "HEAD",
        "grove restore --apply must create a detached checkout by default"
    );
    assert_eq!(
        refs_before_restore,
        all_git_refs(&repo.path),
        "grove restore --apply must create ZERO shared .git/refs"
    );

    // Verify dirty tracked edits, untracked file, AND ignored `prisma/dev.db` were restored byte-for-byte.
    assert_eq!(
        fs::read_to_string(restored_wt.join("apps/web/index.ts")).expect("read restored tracked"),
        dirty_tracked_content
    );
    assert_eq!(
        fs::read_to_string(restored_wt.join("scratch-notes.md")).expect("read restored untracked"),
        untracked_note_content
    );
    assert_eq!(
        fs::read(restored_wt.join("prisma/dev.db")).expect("read restored prisma/dev.db"),
        prisma_db_bytes
    );

    // -------------------------------------------------------------------------
    // 9. `grove restore --prune-older-than 0d`
    // -------------------------------------------------------------------------
    let prune_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--prune-older-than", "0d"])
        .output()
        .expect("run grove restore --prune-older-than 0d");
    assert!(
        prune_out.status.success(),
        "grove restore --prune-older-than 0d failed: {}",
        String::from_utf8_lossy(&prune_out.stderr)
    );

    let list_after_prune = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .arg("restore")
        .output()
        .expect("run grove restore after prune");
    assert!(list_after_prune.status.success());
    assert!(
        String::from_utf8_lossy(&list_after_prune.stdout).contains("No saved snapshots found"),
        "expected empty saved snapshots after --prune-older-than 0d; got:\n{}",
        String::from_utf8_lossy(&list_after_prune.stdout)
    );

    // -------------------------------------------------------------------------
    // 10. `grove uninstall --with-worktrees`
    // -------------------------------------------------------------------------
    // Create one more Grove worktree to verify `--with-worktrees` removes Grove-managed
    // linked worktrees (including `pr-99`, `pr-100-plain`, and `wt-final`) while preserving
    // non-Grove worktrees (`wt-manual`, `restored_wt`) and Husky's `.husky/_/post-checkout`.
    let wt_final_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "wt-final"])
        .output()
        .expect("run grove new wt-final");
    assert!(wt_final_out.status.success());
    let wt_final = canonical(Path::new(
        String::from_utf8_lossy(&wt_final_out.stdout).trim(),
    ));
    assert!(wt_final.is_dir());

    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["uninstall", "--with-worktrees"])
        .assert()
        .success();

    assert!(
        !wt_final.exists(),
        "uninstall --with-worktrees must remove Grove-managed wt-final"
    );
    for wt_pr in &pr_worktrees {
        assert!(
            !wt_pr.exists(),
            "uninstall --with-worktrees must remove Grove-managed PR worktree {}",
            wt_pr.display()
        );
    }
    assert!(
        wt_manual.is_dir(),
        "uninstall --with-worktrees must preserve non-Grove manual worktree"
    );
    assert!(
        restored_wt.is_dir(),
        "uninstall --with-worktrees must preserve restored detached worktree"
    );
    assert!(
        !repo.common_dir().join("grove/id").exists(),
        "<common-dir>/grove/id must be removed by grove uninstall"
    );
    let cfg = UserConfig::load(&grove_home.join("config.toml")).expect("load config.toml");
    assert!(
        cfg.repos.is_empty(),
        "repo enrollment must be removed by grove uninstall"
    );
    assert_eq!(
        fs::read_to_string(&husky_post_checkout).unwrap(),
        husky_script,
        "grove uninstall --with-worktrees must preserve Husky's .husky/_/post-checkout"
    );
}

/// Verifies throttled background sync spawning (without `GROVE_DISABLE_BG_SYNC`)
/// and end-to-end CLI quarantine recovery (`--rollback`, `--finish`, and
/// `--prune-older-than` protection of quarantine-referenced snapshots).
#[test]
fn slice2_background_sync_throttle_and_quarantine_recovery_cli() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("create fake home");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");
    let tool_bin = repo.root.join("tool-bin");
    fs::create_dir_all(&tool_bin).expect("create tool-bin");

    // Enroll repository.
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    let repo_id = enrolled_repo_id(&grove_home, &repo.common_dir());
    let home = GroveHome::ensure_initialized_at(grove_home.clone()).expect("open grove home");
    let throttle_path = home
        .sync_throttle_path(&repo_id)
        .expect("sync throttle path");

    // 1. Run `grove new` WITH background sync enabled (through `grove_cmd_with_bg_sync`,
    //    preserving full env scrubbing including `T3_WORKTREES_DIR` and `PATH`)
    //    and verify the throttle timestamp is persisted and does not block the command.
    let bg_out = grove_cmd_with_bg_sync(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "feat/bg-trigger"])
        .output()
        .expect("run grove new with bg sync");
    assert!(
        bg_out.status.success(),
        "grove new with background sync failed: {}",
        String::from_utf8_lossy(&bg_out.stderr)
    );
    let wt_bg = canonical(Path::new(String::from_utf8_lossy(&bg_out.stdout).trim()));
    assert!(wt_bg.is_dir());

    let throttle_state: SyncThrottleState = read_json(&throttle_path)
        .expect("background sync trigger must write sync throttle timestamp");
    let first_epoch = throttle_state.last_run_epoch_secs;
    assert!(first_epoch > 0);

    // Wait until the detached `grove --repo <common-dir> sync --background` worker
    // has genuinely exited (zero open FDs/cwd under both `repo.root` and `home_dir`,
    // and worktree lock is acquirable) so it cannot race later steps or `TempDir` drop.
    wait_until_sandbox_idle(&[&repo.root, &home_dir], Duration::from_secs(10));
    let git = GitRunner::new();
    let wt_bg_gitdir = list_worktrees(&git, &repo.path)
        .expect("list worktrees after bg sync")
        .into_iter()
        .find(|w| w.path == wt_bg)
        .expect("find wt_bg")
        .gitdir;
    let locks = LockManager::from_home(&home);
    let _wt_bg_lock = locks
        .acquire_worktree_path(&wt_bg_gitdir, Some(Instant::now() + Duration::from_secs(5)))
        .expect("wt_bg worktree lock must be free after background sync exits");
    drop(_wt_bg_lock);

    // Verify throttle suppression: pinning `last_run_epoch_secs` to the current window
    // prevents a second `grove new` from updating the timestamp or re-spawning.
    let pinned_epoch = first_epoch.saturating_add(60);
    write_json_atomic(
        &throttle_path,
        &SyncThrottleState {
            version: STATE_SCHEMA_VERSION,
            last_run_epoch_secs: pinned_epoch,
        },
        0o600,
    )
    .expect("pin throttle state");
    let bg_out2 = grove_cmd_with_bg_sync(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "feat/bg-throttled"])
        .output()
        .expect("second grove new");
    assert!(
        bg_out2.status.success(),
        "second grove new failed: {}",
        String::from_utf8_lossy(&bg_out2.stderr)
    );
    wait_until_sandbox_idle(&[&repo.root, &home_dir], Duration::from_secs(10));
    let throttle_after_second: SyncThrottleState =
        read_json(&throttle_path).expect("read throttle after second grove new");
    assert_eq!(
        throttle_after_second.last_run_epoch_secs, pinned_epoch,
        "throttled grove new must not re-spawn background sync within interval"
    );

    // 2. Simulate an interrupted quarantine record in `quarantined` phase referencing
    //    a durable saved snapshot; verify `--prune-older-than 0d` protects that snapshot
    //    and `--recover-quarantine <hash> --rollback` restores the worktree cleanly.
    let wt_q = repo.add_worktree("wt-quarantined", "feat/quarantined");
    let wt_q_gitdir = list_worktrees(&git, &repo.path)
        .expect("list worktrees")
        .into_iter()
        .find(|w| w.path == wt_q)
        .expect("find wt_q")
        .gitdir;
    let wt_hash = worktree_quarantine_hash(&wt_q_gitdir);

    let protected_sid = "20261208T120000Z-999-protected";
    let snap_dir = grove_home
        .join("saved")
        .join(&repo_id)
        .join("feat-quarantined")
        .join(protected_sid);
    fs::create_dir_all(snap_dir.join("files")).expect("create protected snapshot dir");
    fs::write(snap_dir.join("files/keep.txt"), "protected\n").expect("write protected file");
    let manifest = SavedManifest {
        version: STATE_SCHEMA_VERSION,
        snapshot_id: protected_sid.to_string(),
        repo_id: repo_id.clone(),
        baseline_remote_url_normalized: None,
        branch: Some("feat/quarantined".to_string()),
        head_sha: Some(repo.head_oid()),
        unborn_head: false,
        was_detached: false,
        created_at: "2026-12-08T12:00:00Z".to_string(),
        snapshot_encoding: "git-canonical".to_string(),
        has_git_bundle: false,
        prerequisite_oids: Vec::new(),
        bundle_refs: Default::default(),
        intent_to_add_paths: Vec::new(),
        lfs_objects: Vec::new(),
        raw_filtered_files: Vec::new(),
        rescued_files: vec!["keep.txt".to_string()],
        rescued_symlinks: Vec::new(),
        rescued_nested_repos: Vec::new(),
        untrusted_pr: false,
    };
    write_json_atomic(&snap_dir.join("manifest.json"), &manifest, 0o600).expect("write manifest");

    let mut aq = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_q,
        &wt_q_gitdir,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter quarantine");
    advance_quarantine_phase(
        &mut aq,
        QuarantinePhase::Rescued,
        Some(protected_sid.to_string()),
    )
    .expect("advance to rescued");
    // Simulate a SIGKILLed owner PID so CLI recovery recognizes the quarantine as dead.
    aq.record.pid = 999_999;
    aq.record.started_at_os = "dead-pid-start-time".to_string();
    write_json_atomic(&aq.record_path, &aq.record, 0o600).expect("persist dead-pid record");
    let quarantine_dir = PathBuf::from(&aq.record.quarantine_path);
    let record_path = aq.record_path.clone();

    // `grove restore --prune-older-than 0d` MUST NOT delete the quarantine-referenced snapshot.
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--prune-older-than", "0d"])
        .assert()
        .success();
    assert!(
        snap_dir.is_dir(),
        "prune-older-than 0d must preserve quarantine-referenced snapshot"
    );

    // `grove restore --recover-quarantine <hash> --rollback` restores `wt_q` cleanly.
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--recover-quarantine", &wt_hash, "--rollback"])
        .assert()
        .success();
    assert!(
        wt_q.is_dir(),
        "quarantine --rollback must restore original worktree path"
    );
    assert!(
        !quarantine_dir.exists() && !record_path.exists(),
        "quarantine dir and record must be cleaned after --rollback"
    );

    // 3. In `deleting` phase, `--rollback` MUST exit 3 while `--finish` completes cleanup.
    let mut aq2 = enter_quarantine(
        &home,
        &git,
        &repo_id,
        &wt_q,
        &wt_q_gitdir,
        QuarantineMode::Rm,
        false,
    )
    .expect("enter second quarantine");
    advance_quarantine_phase(
        &mut aq2,
        QuarantinePhase::Deleting,
        Some(protected_sid.to_string()),
    )
    .expect("advance to deleting");
    aq2.record.pid = 999_999;
    aq2.record.started_at_os = "dead-pid-start-time".to_string();
    write_json_atomic(&aq2.record_path, &aq2.record, 0o600).expect("persist deleting record");
    let quarantine_dir2 = PathBuf::from(&aq2.record.quarantine_path);

    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--recover-quarantine", &wt_hash, "--rollback"])
        .assert()
        .code(3);

    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--recover-quarantine", &wt_hash, "--finish"])
        .assert()
        .success();
    assert!(
        !quarantine_dir2.exists() && !wt_q.exists() && !aq2.record_path.exists(),
        "quarantine --finish must remove quarantine dir, gitdir, and record"
    );

    // Now that the quarantine record is gone, `--prune-older-than 0d` can reclaim the snapshot.
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["restore", "--prune-older-than", "0d"])
        .assert()
        .success();
    assert!(
        !snap_dir.exists(),
        "snapshot should be pruned once no longer referenced by quarantine"
    );
}
