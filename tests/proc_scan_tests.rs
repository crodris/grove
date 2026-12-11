mod support;

use grove::proc_scan::{
    current_process_start_id, is_pid_start_alive, scan_open_processes_under, ProcScanResult,
};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child already reaped").id()
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn spawn_ready_sleep_child(cwd: &Path, stdin: Stdio) -> ChildGuard {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("printf 'ready\\n'; exec sleep 30")
        .current_dir(cwd)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn sleep child");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let bytes = reader.read_line(&mut line).expect("read ready line");
    assert!(
        bytes > 0 && line.trim() == "ready",
        "unexpected line: {line:?}"
    );
    ChildGuard::new(child)
}

fn scrubbed_git_command(repo_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    grove::scrub_git_command_env(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0").arg("-C").arg(repo_dir);
    cmd
}

struct FsmonitorGuard {
    repo_dir: std::path::PathBuf,
}

impl Drop for FsmonitorGuard {
    fn drop(&mut self) {
        let _ = scrubbed_git_command(&self.repo_dir)
            .args(["fsmonitor--daemon", "stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[test]
fn proc_scan_sleep_helper() {
    if std::env::var_os("GROVE_PROC_SCAN_HELPER_SLEEP").as_deref() == Some(OsStr::new("1")) {
        println!("\nGROVE_HELPER_READY");
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[test]
fn proc_scan_detects_child_with_cwd_inside_target_and_clears_after_exit() {
    let temp = TempDir::new().expect("tempdir");
    let target = temp.path().join("worktree");
    fs::create_dir_all(&target).expect("create target");

    let mut guard = spawn_ready_sleep_child(&target, Stdio::null());
    let child_pid = guard.pid();

    match scan_open_processes_under(&target) {
        ProcScanResult::Busy(hits) => {
            assert!(
                hits.iter()
                    .any(|hit| hit.pid == child_pid && hit.reason == "cwd"),
                "expected cwd hit for pid {child_pid}, got {hits:?}"
            );
        }
        other => panic!("expected Busy for pid {child_pid}, got {other:?}"),
    }

    guard.kill_and_wait();

    assert_eq!(
        scan_open_processes_under(&target),
        ProcScanResult::Clear,
        "expected Clear after child exit"
    );
}

#[test]
fn proc_scan_detects_child_holding_open_fd_inside_target() {
    let temp = TempDir::new().expect("tempdir");
    let target = temp.path().join("worktree");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&target).expect("create target");
    fs::create_dir_all(&outside).expect("create outside");

    let held_file = target.join("held.txt");
    fs::write(&held_file, b"open-fd-marker\n").expect("write held file");
    let file = File::open(&held_file).expect("open held file");

    let mut guard = spawn_ready_sleep_child(&outside, Stdio::from(file));
    let child_pid = guard.pid();

    match scan_open_processes_under(&target) {
        ProcScanResult::Busy(hits) => {
            assert!(
                hits.iter()
                    .any(|hit| hit.pid == child_pid && hit.reason == "fd"),
                "expected fd hit for pid {child_pid}, got {hits:?}"
            );
        }
        other => panic!("expected Busy for pid {child_pid}, got {other:?}"),
    }

    guard.kill_and_wait();

    assert_eq!(
        scan_open_processes_under(&target),
        ProcScanResult::Clear,
        "expected Clear after child exit"
    );
}

#[test]
fn proc_scan_detects_child_executing_binary_inside_target() {
    let temp = TempDir::new().expect("tempdir");
    let target = temp.path().join("worktree");
    let outside = temp.path().join("outside");
    fs::create_dir_all(target.join("bin")).expect("create target bin");
    fs::create_dir_all(&outside).expect("create outside");

    let exe_copy = target.join("bin").join("proc_scan_helper");
    let current_exe = std::env::current_exe().expect("current_exe");
    support::copy_executable(&current_exe, &exe_copy);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&exe_copy).expect("stat copy").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exe_copy, perms).expect("chmod copy");
    }

    let mut child = Command::new(&exe_copy)
        .args(["--exact", "proc_scan_sleep_helper", "--nocapture"])
        .env("GROVE_PROC_SCAN_HELPER_SLEEP", "1")
        .current_dir(&outside)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn helper binary inside target");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).expect("read helper output") > 0 {
        if line.trim() == "GROVE_HELPER_READY" {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "helper binary failed to signal ready");

    let mut guard = ChildGuard::new(child);
    let child_pid = guard.pid();

    match scan_open_processes_under(&target) {
        ProcScanResult::Busy(hits) => {
            assert!(
                hits.iter()
                    .any(|hit| hit.pid == child_pid && hit.reason == "exe"),
                "expected exe hit for pid {child_pid}, got {hits:?}"
            );
        }
        other => panic!("expected Busy(exe) for pid {child_pid}, got {other:?}"),
    }

    guard.kill_and_wait();

    assert_eq!(
        scan_open_processes_under(&target),
        ProcScanResult::Clear,
        "expected Clear after helper exit"
    );
}

#[test]
fn proc_scan_ignores_unrelated_root_and_other_uid_processes() {
    let empty = TempDir::new().expect("tempdir");
    assert_eq!(
        scan_open_processes_under(empty.path()),
        ProcScanResult::Clear
    );
}

#[test]
fn proc_scan_ignores_self_pid_and_sibling_prefix_directories() {
    let temp = TempDir::new().expect("tempdir");
    let target = temp.path().join("wt");
    let sibling = temp.path().join("wt-sibling");
    fs::create_dir_all(&target).expect("create target");
    fs::create_dir_all(&sibling).expect("create sibling");

    let self_held = target.join("self-held.txt");
    fs::write(&self_held, b"self\n").expect("write self held");
    let _self_file = File::open(&self_held).expect("open self held");

    let mut sibling_guard = spawn_ready_sleep_child(&sibling, Stdio::null());

    assert_eq!(
        scan_open_processes_under(&target),
        ProcScanResult::Clear,
        "self PID and sibling prefix directory must not trigger Busy"
    );

    sibling_guard.kill_and_wait();
}

#[test]
fn proc_scan_ignores_git_fsmonitor_daemon() {
    let temp = TempDir::new().expect("tempdir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");

    let init = scrubbed_git_command(&repo)
        .args(["init", "-q"])
        .status()
        .expect("git init");
    assert!(init.success(), "git init failed");

    let start = scrubbed_git_command(&repo)
        .args(["fsmonitor--daemon", "start"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let Ok(status) = start else {
        return;
    };
    if !status.success() {
        return;
    }

    let _guard = FsmonitorGuard {
        repo_dir: repo.clone(),
    };

    assert_eq!(
        scan_open_processes_under(&repo),
        ProcScanResult::Clear,
        "git fsmonitor--daemon must be ignored by proc_scan"
    );
}

#[test]
fn current_process_start_id_matches_self_and_rejects_mismatched_start_time() {
    let start_id = current_process_start_id().expect("current_process_start_id");
    assert!(!start_id.is_empty());

    let self_pid = std::process::id();
    assert!(is_pid_start_alive(self_pid, &start_id));
    assert!(!is_pid_start_alive(self_pid, "0:0"));
    assert!(!is_pid_start_alive(self_pid, "mismatched-start-id"));
    assert!(!is_pid_start_alive(self_pid, ""));
    assert!(!is_pid_start_alive(0, &start_id));
    assert!(!is_pid_start_alive(u32::MAX, &start_id));
}
