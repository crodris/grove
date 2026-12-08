mod support;

use assert_cmd::Command as AssertCommand;
use grove::config::UserConfig;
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
use support::{canonical, git_ok, TestRepo};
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
    assert_cmd::cargo::cargo_bin("grove")
}

fn git_grove_bin_path() -> PathBuf {
    assert_cmd::cargo::cargo_bin("git-grove")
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
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("PATH", path_with_prepend(tool_bin))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

fn git_grove_cmd(home_dir: &Path, grove_home: &Path, tool_bin: &Path, cwd: &Path) -> AssertCommand {
    let mut cmd = AssertCommand::new(git_grove_bin_path());
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
        .env("PATH", path_with_prepend(tool_bin))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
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
    cmd.current_dir(cwd)
        .env("HOME", home_dir)
        .env("GROVE_HOME", grove_home)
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
fn http_get_json(port: u16, timeout: Duration) -> serde_json::Value {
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

const NEXT_DEV_SIM_PY: &str = r#"import http.server
import json
import os
import sys


class StrictHTTPServer(http.server.HTTPServer):
    allow_reuse_address = False


def main():
    # Simulate Next.js dev server: intentionally ignores `.env.local` PORT
    # and binds strictly to process environment PORT supplied by `grove run`.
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
    # Simulate Vite dev server: requires `--port <N>` and `--strictPort`
    # passed via `grove run -- ... --port {{VITE_PORT}} --strictPort`.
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

#[test]
fn parallel_real_dev_servers_bind_distinct_ports_and_husky_repo_hydrates_cleanly() {
    let repo = TestRepo::new_with_origin("main");
    let home_tmp = TempDir::new().expect("create fake home");
    let home_dir = canonical(home_tmp.path());
    let grove_home = home_dir.join(".grove");

    // Provide a deterministic offline `pnpm` shim outside the repo so pnpm
    // hydration works identically on macOS and Linux CI without network access.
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

    // Build disposable pnpm monorepo fixture with Next.js + Vite configs,
    // real HTTP dev server scripts, `.grove.toml`, and Husky v9 hooks.
    repo.commit_file(
        ".gitignore",
        "node_modules/\n.env*\n!.env.example\n.husky/_\n",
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
        r#"{
  "name": "@acme/web",
  "private": true,
  "version": "0.1.0"
}
"#,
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
        "add tracked .env.example",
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
        "add .grove.toml with PORT and VITE_PORT",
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
    repo.git(&["push", "origin", "main"]);

    // Gitignored local env files in primary checkout (including a blocked `.env.prod.local`).
    fs::write(
        repo.path.join(".env.local"),
        "PORT=43000\nAPP_URL=http://localhost:43000\nAPI_TOKEN=local-dev-secret-root\n",
    )
    .expect("write root .env.local");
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

    // Configure Husky v9 (`core.hooksPath = .husky/_`) with an existing `.husky/_/post-checkout`.
    let husky_dir = repo.path.join(".husky/_");
    fs::create_dir_all(&husky_dir).expect("create .husky/_");
    let husky_post_checkout = husky_dir.join("post-checkout");
    let husky_script = "#!/bin/sh\n# husky v9 post-checkout hook\nexit 0\n";
    fs::write(&husky_post_checkout, husky_script).expect("write husky post-checkout");
    fs::set_permissions(&husky_post_checkout, fs::Permissions::from_mode(0o755))
        .expect("chmod husky post-checkout");
    repo.git(&["config", "core.hooksPath", ".husky/_"]);

    // Prepare an untrusted fork PR ref (`origin/pr/99`) whose commit modifies
    // `package.json` and `.grove.toml` (trying to hijack PORT to 49000).
    let fork_dir = repo.root.join("fork-pr-99");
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
    git_ok(&fork_dir, &["add", "package.json", ".grove.toml"]);
    git_ok(
        &fork_dir,
        &[
            "commit",
            "-m",
            "fork PR modifying package.json and .grove.toml",
        ],
    );
    git_ok(&fork_dir, &["push", "origin", "HEAD:refs/pull/99/head"]);
    repo.git(&[
        "fetch",
        "origin",
        "+refs/pull/99/head:refs/remotes/origin/pr/99",
    ]);

    // -------------------------------------------------------------------------
    // 1. `grove init --yes` + `grove doctor --scan`
    // -------------------------------------------------------------------------
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["init", "--yes"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(&husky_post_checkout).unwrap(),
        husky_script,
        "grove init must not clobber Husky's .husky/_/post-checkout"
    );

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
    let doctor_lower = doctor_stdout.to_ascii_lowercase();
    assert!(
        doctor_lower.contains("husky") && doctor_stdout.contains(".husky/_"),
        "doctor --scan must warn about Husky core.hooksPath=.husky/_; got:\n{doctor_stdout}"
    );
    assert!(
        doctor_lower.contains("next.js") || doctor_lower.contains("nextjs"),
        "doctor --scan must include Next.js guidance; got:\n{doctor_stdout}"
    );
    assert!(
        doctor_lower.contains("vite")
            && doctor_stdout.contains("grove run")
            && doctor_stdout.contains("{{VITE_PORT}}"),
        "doctor --scan must include Vite grove run / {{{{VITE_PORT}}}} guidance; got:\n{doctor_stdout}"
    );
    assert!(
        doctor_stdout.contains(".env.prod.local") && doctor_stdout.contains("BLOCKED"),
        "doctor --scan must flag .env.prod.local as BLOCKED; got:\n{doctor_stdout}"
    );
    assert!(
        !doctor_stdout.contains("prod-secret-never-copy")
            && !doctor_stdout.contains("local-dev-secret-root"),
        "doctor --scan must never print secret values; got:\n{doctor_stdout}"
    );

    // -------------------------------------------------------------------------
    // 2. `grove new wt-a` and `grove new wt-b` + concurrent Next.js & Vite servers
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
    let wt_a_stdout = String::from_utf8(wt_a_out.stdout).expect("utf-8 wt-a stdout");
    let wt_a_lines: Vec<&str> = wt_a_stdout.lines().collect();
    assert_eq!(wt_a_lines.len(), 1, "grove new wt-a must print only path");
    let wt_a = canonical(Path::new(wt_a_lines[0]));

    let wt_b_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "wt-b"])
        .output()
        .expect("run grove new wt-b");
    assert!(
        wt_b_out.status.success(),
        "grove new wt-b failed: {}",
        String::from_utf8_lossy(&wt_b_out.stderr)
    );
    let wt_b_stdout = String::from_utf8(wt_b_out.stdout).expect("utf-8 wt-b stdout");
    let wt_b_lines: Vec<&str> = wt_b_stdout.lines().collect();
    assert_eq!(wt_b_lines.len(), 1, "grove new wt-b must print only path");
    let wt_b = canonical(Path::new(wt_b_lines[0]));

    // Exercise `git-grove` binary via `git-grove ports --json` in both worktrees.
    let ports_a_out = git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_a)
        .args(["ports", "--json"])
        .output()
        .expect("run git-grove ports --json in wt-a");
    assert!(
        ports_a_out.status.success(),
        "git-grove ports --json in wt-a failed: {}",
        String::from_utf8_lossy(&ports_a_out.stderr)
    );
    let ports_a: serde_json::Value =
        serde_json::from_slice(&ports_a_out.stdout).expect("parse wt-a ports json");

    let ports_b_out = git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_b)
        .args(["ports", "--json"])
        .output()
        .expect("run git-grove ports --json in wt-b");
    assert!(
        ports_b_out.status.success(),
        "git-grove ports --json in wt-b failed: {}",
        String::from_utf8_lossy(&ports_b_out.stderr)
    );
    let ports_b: serde_json::Value =
        serde_json::from_slice(&ports_b_out.stdout).expect("parse wt-b ports json");

    let slot_a = ports_a["slot"].as_u64().expect("wt-a slot");
    let slot_b = ports_b["slot"].as_u64().expect("wt-b slot");
    assert_ne!(slot_a, slot_b, "wt-a and wt-b must have distinct slots");

    let next_port_a = ports_a["vars"]["PORT"].as_u64().expect("wt-a PORT") as u16;
    let vite_port_a = ports_a["vars"]["VITE_PORT"]
        .as_u64()
        .expect("wt-a VITE_PORT") as u16;
    let next_port_b = ports_b["vars"]["PORT"].as_u64().expect("wt-b PORT") as u16;
    let vite_port_b = ports_b["vars"]["VITE_PORT"]
        .as_u64()
        .expect("wt-b VITE_PORT") as u16;

    let all_ports: BTreeSet<u16> = [next_port_a, vite_port_a, next_port_b, vite_port_b]
        .into_iter()
        .collect();
    assert_eq!(
        all_ports.len(),
        4,
        "all 4 assigned ports across wt-a and wt-b must be distinct: {all_ports:?}"
    );

    // Verify `.env.local` and `apps/web/.env.local` copied with 0600 permissions and patched,
    // and `.env.prod.local` is strictly ABSENT in both worktrees.
    for (label, wt, expected_port, expected_vite) in [
        ("wt-a", &wt_a, next_port_a, vite_port_a),
        ("wt-b", &wt_b, next_port_b, vite_port_b),
    ] {
        assert!(
            !wt.join(".env.prod.local").exists(),
            ".env.prod.local MUST NOT be copied into {label}"
        );

        let root_env = wt.join(".env.local");
        let root_mode = fs::metadata(&root_env).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            root_mode, 0o600,
            "{label} .env.local must be mode 0600, got {root_mode:o}"
        );
        let root_env_body = fs::read_to_string(&root_env).unwrap();
        assert!(
            root_env_body.contains("API_TOKEN=local-dev-secret-root"),
            "{label} .env.local must preserve secret"
        );
        assert!(
            root_env_body.contains(&format!("PORT={expected_port}")),
            "{label} .env.local must have patched PORT={expected_port}; got:\n{root_env_body}"
        );
        assert!(
            root_env_body.contains(&format!("APP_URL=http://localhost:{expected_port}")),
            "{label} .env.local must have patched APP_URL; got:\n{root_env_body}"
        );

        let web_env = wt.join("apps/web/.env.local");
        let web_mode = fs::metadata(&web_env).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            web_mode, 0o600,
            "{label} apps/web/.env.local must be mode 0600, got {web_mode:o}"
        );
        let web_env_body = fs::read_to_string(&web_env).unwrap();
        assert!(
            web_env_body.contains("WEB_SECRET=local-dev-secret-web"),
            "{label} apps/web/.env.local must preserve secret"
        );
        assert!(
            web_env_body.contains(&format!("VITE_PORT={expected_vite}")),
            "{label} apps/web/.env.local must have patched VITE_PORT={expected_vite}; got:\n{web_env_body}"
        );
        assert!(
            web_env_body.contains(&format!("VITE_API_URL=http://localhost:{expected_port}")),
            "{label} apps/web/.env.local must have patched VITE_API_URL; got:\n{web_env_body}"
        );
    }

    // Start all 4 real HTTP servers concurrently via `grove run` (Next.js + Vite in both wt-a & wt-b).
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
    assert_eq!(resp_next_a["slot"], slot_a.to_string());
    assert_eq!(
        canonical(Path::new(resp_next_a["cwd"].as_str().unwrap())),
        wt_a
    );

    assert_eq!(resp_vite_a["server"], "vite");
    assert_eq!(resp_vite_a["port"], u64::from(vite_port_a));
    assert_eq!(resp_vite_a["slot"], slot_a.to_string());
    assert_eq!(
        canonical(Path::new(resp_vite_a["cwd"].as_str().unwrap())),
        wt_a
    );

    assert_eq!(resp_next_b["server"], "nextjs");
    assert_eq!(resp_next_b["port"], u64::from(next_port_b));
    assert_eq!(resp_next_b["slot"], slot_b.to_string());
    assert_eq!(
        canonical(Path::new(resp_next_b["cwd"].as_str().unwrap())),
        wt_b
    );

    assert_eq!(resp_vite_b["server"], "vite");
    assert_eq!(resp_vite_b["port"], u64::from(vite_port_b));
    assert_eq!(resp_vite_b["slot"], slot_b.to_string());
    assert_eq!(
        canonical(Path::new(resp_vite_b["cwd"].as_str().unwrap())),
        wt_b
    );

    // Verify Vite `--strictPort` fails when attempting to bind an already-bound port.
    let strict_collision = grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_a)
        .args([
            "run",
            "--",
            "python3",
            "scripts/vite_dev_sim.py",
            "--port",
            "{{VITE_PORT}}",
            "--strictPort",
        ])
        .output()
        .expect("run colliding vite-sim");
    assert!(
        !strict_collision.status.success(),
        "second Vite server on already-bound port with --strictPort must fail"
    );

    // Cleanly terminate all 4 servers before proceeding.
    servers.kill_all();

    // -------------------------------------------------------------------------
    // 3. `grove new pr-99 origin/pr/99` (untrusted fork PR)
    // -------------------------------------------------------------------------
    let pnpm_log_before_pr = fs::read_to_string(&pnpm_log).expect("pnpm shim log after wt-a/wt-b");
    assert!(
        pnpm_log_before_pr.contains("--frozen-lockfile")
            && pnpm_log_before_pr.contains(&wt_a.display().to_string())
            && pnpm_log_before_pr.contains(&wt_b.display().to_string()),
        "expected pnpm hydration with --frozen-lockfile in both wt-a and wt-b; got:\n{pnpm_log_before_pr}"
    );

    let pr_out = grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .args(["new", "pr-99", "origin/pr/99"])
        .output()
        .expect("run grove new pr-99 origin/pr/99");
    assert!(
        pr_out.status.success(),
        "grove new pr-99 origin/pr/99 must exit 0; stderr: {}",
        String::from_utf8_lossy(&pr_out.stderr)
    );
    let pr_stdout = String::from_utf8(pr_out.stdout).expect("utf-8 pr-99 stdout");
    let pr_lines: Vec<&str> = pr_stdout.lines().collect();
    assert_eq!(
        pr_lines.len(),
        1,
        "grove new pr-99 must print ONLY checkout path on stdout; got: {pr_stdout:?}"
    );
    let wt_pr = canonical(Path::new(pr_lines[0]));
    assert!(wt_pr.is_dir(), "pr-99 worktree must exist");

    // Zero secrets copied, `.env.prod.local` absent, pnpm shim NOT invoked for untrusted PR.
    assert!(
        !wt_pr.join(".env.prod.local").exists(),
        ".env.prod.local must be absent in untrusted pr-99"
    );
    for rel in [".env.local", "apps/web/.env.local"] {
        let p = wt_pr.join(rel);
        if p.exists() {
            let body = fs::read_to_string(&p).unwrap();
            assert!(
                !body.contains("local-dev-secret-root") && !body.contains("local-dev-secret-web"),
                "untrusted pr-99 {rel} must never receive secrets; got:\n{body}"
            );
        }
    }
    let pnpm_log_after_pr = fs::read_to_string(&pnpm_log).unwrap_or_default();
    assert_eq!(
        pnpm_log_before_pr, pnpm_log_after_pr,
        "untrusted pr-99 must not run pnpm installer"
    );

    // Ports for `pr-99` must come from `<baseline>:.grove.toml` (43000/44000 base),
    // NOT from `origin/pr/99`'s modified `.grove.toml` (49000/50000).
    let ports_pr_out = git_grove_cmd(&home_dir, &grove_home, &tool_bin, &wt_pr)
        .args(["ports", "--json"])
        .output()
        .expect("run git-grove ports --json in pr-99");
    assert!(
        ports_pr_out.status.success(),
        "git-grove ports --json in pr-99 failed: {}",
        String::from_utf8_lossy(&ports_pr_out.stderr)
    );
    let ports_pr: serde_json::Value =
        serde_json::from_slice(&ports_pr_out.stdout).expect("parse pr-99 ports json");
    let pr_port = ports_pr["vars"]["PORT"].as_u64().expect("pr-99 PORT") as u16;
    let pr_vite_port = ports_pr["vars"]["VITE_PORT"]
        .as_u64()
        .expect("pr-99 VITE_PORT") as u16;
    assert!(
        (43000..44000).contains(&pr_port),
        "pr-99 PORT must use baseline .grove.toml (43000+), not fork's 49000; got {pr_port}"
    );
    assert!(
        (44000..45000).contains(&pr_vite_port),
        "pr-99 VITE_PORT must use baseline .grove.toml (44000+), not fork's 50000; got {pr_vite_port}"
    );
    assert!(
        !all_ports.contains(&pr_port) && !all_ports.contains(&pr_vite_port),
        "pr-99 ports ({pr_port}, {pr_vite_port}) must be isolated from wt-a/wt-b ({all_ports:?})"
    );

    // -------------------------------------------------------------------------
    // 4. `grove uninstall`: clean teardown without clobbering Husky hook
    // -------------------------------------------------------------------------
    grove_cmd(&home_dir, &grove_home, &tool_bin, &repo.path)
        .arg("uninstall")
        .assert()
        .success();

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
        "grove uninstall must not clobber Husky's .husky/_/post-checkout"
    );
}
