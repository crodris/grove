#![allow(dead_code)]

use grove::SCRUBBED_GIT_ENV_VARS;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

/// Writes `body` to `path` as an executable script without this process ever holding the file open
/// for writing.
///
/// Tests run on parallel threads of one process. A thread that writes a script and then executes it
/// fails with `ETXTBSY` ("Text file busy") if another thread forked while the write fd was open,
/// because the forked child keeps a copy of that fd until it execs. Closing, `fsync`, or renaming
/// the file does not help: the copy lives in the child and refers to the same inode. A short-lived
/// `sh` does the write instead, so the only writable fd exists in a process that exits before the
/// caller can exec the script.
pub fn write_executable_script(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create script parent dir");
    }
    let mut writer = Command::new("sh")
        .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn script writer");
    writer
        .stdin
        .take()
        .expect("script writer stdin")
        .write_all(body.as_bytes())
        .expect("send script body");
    assert!(
        writer.wait().expect("wait for script writer").success(),
        "script writer failed for {}",
        path.display()
    );
}

/// Copies the executable `src` to `dst` with `cp`, so this process never holds a writable fd on
/// `dst`. See [`write_executable_script`] for why that matters before running the copy.
pub fn copy_executable(src: &Path, dst: &Path) {
    let status = Command::new("cp")
        .arg(src)
        .arg(dst)
        .status()
        .expect("spawn cp");
    assert!(
        status.success(),
        "cp {} {} failed",
        src.display(),
        dst.display()
    );
}

/// Runs `git` in `cwd` with scrubbed local-git env vars and deterministic
/// author/committer identity (bypassing global/system config so user GPG
/// signing or custom hooks never break tests).
pub fn git_cmd(cwd: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new("git");
    for var in SCRUBBED_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Grove Test")
        .env("GIT_AUTHOR_EMAIL", "grove-test@example.com")
        .env("GIT_COMMITTER_NAME", "Grove Test")
        .env("GIT_COMMITTER_EMAIL", "grove-test@example.com")
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("failed to execute git")
}

/// Runs `git` in `cwd`, panicking on non-zero exit, and returns trimmed stdout.
pub fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = git_cmd(cwd, args);
    assert!(
        out.status.success(),
        "git {:?} in {} failed (status={}):\nstdout: {}\nstderr: {}",
        args,
        cwd.display(),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Canonicalizes `path` if it exists (resolving macOS `/var` -> `/private/var`).
pub fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Reusable non-bare Git repository fixture with optional bare `origin` remote.
pub struct TestRepo {
    pub temp: TempDir,
    pub root: PathBuf,
    pub path: PathBuf,
    pub origin: Option<PathBuf>,
}

impl TestRepo {
    /// Creates a local-only Git repository with one initial commit on `default_branch`.
    pub fn new_local(default_branch: &str) -> Self {
        let temp = TempDir::new().expect("create tempdir");
        let root = canonical(temp.path());
        let path = root.join("repo");
        fs::create_dir_all(&path).expect("create repo dir");

        git_ok(&path, &["init", "-b", default_branch]);
        git_ok(&path, &["config", "user.name", "Grove Test"]);
        git_ok(&path, &["config", "user.email", "grove-test@example.com"]);
        git_ok(&path, &["config", "commit.gpgsign", "false"]);

        let repo = Self {
            temp,
            root,
            path,
            origin: None,
        };
        repo.commit_file("README.md", "# test repo\n", "initial commit");
        repo
    }

    /// Creates a bare `origin.git` remote and a cloned working repository on `default_branch`
    /// with `refs/remotes/origin/<default_branch>` and `refs/remotes/origin/HEAD` populated.
    pub fn new_with_origin(default_branch: &str) -> Self {
        let temp = TempDir::new().expect("create tempdir");
        let root = canonical(temp.path());
        let origin = root.join("origin.git");
        let seed = root.join("seed");
        let path = root.join("repo");

        fs::create_dir_all(&origin).expect("create origin dir");
        fs::create_dir_all(&seed).expect("create seed dir");

        git_ok(&origin, &["init", "--bare", "-b", default_branch]);

        git_ok(&seed, &["init", "-b", default_branch]);
        git_ok(&seed, &["config", "user.name", "Grove Test"]);
        git_ok(&seed, &["config", "user.email", "grove-test@example.com"]);
        git_ok(&seed, &["config", "commit.gpgsign", "false"]);
        fs::write(seed.join("README.md"), "# test repo\n").expect("write README");
        git_ok(&seed, &["add", "README.md"]);
        git_ok(&seed, &["commit", "-m", "initial commit"]);
        git_ok(
            &seed,
            &[
                "push",
                origin.to_str().expect("utf-8 origin"),
                &format!("HEAD:refs/heads/{default_branch}"),
            ],
        );
        fs::remove_dir_all(&seed).expect("remove seed dir");

        git_ok(
            &root,
            &[
                "clone",
                origin.to_str().expect("utf-8 origin"),
                path.to_str().expect("utf-8 repo"),
            ],
        );
        git_ok(&path, &["config", "user.name", "Grove Test"]);
        git_ok(&path, &["config", "user.email", "grove-test@example.com"]);
        git_ok(&path, &["config", "commit.gpgsign", "false"]);

        Self {
            temp,
            root,
            path,
            origin: Some(origin),
        }
    }

    pub fn git(&self, args: &[&str]) -> String {
        git_ok(&self.path, args)
    }

    pub fn common_dir(&self) -> PathBuf {
        canonical(&self.path.join(".git"))
    }

    pub fn head_oid(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }

    pub fn commit_file(&self, rel: &str, content: &str, msg: &str) -> String {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write file");
        self.git(&["add", "--", rel]);
        self.git(&["commit", "-m", msg]);
        self.head_oid()
    }

    pub fn add_worktree(&self, name: &str, branch: &str) -> PathBuf {
        let wt_path = self.root.join(name);
        self.git(&[
            "worktree",
            "add",
            "-b",
            branch,
            wt_path.to_str().expect("utf-8 wt path"),
        ]);
        canonical(&wt_path)
    }

    pub fn add_worktree_detached(&self, name: &str, rev: &str) -> PathBuf {
        let wt_path = self.root.join(name);
        self.git(&[
            "worktree",
            "add",
            "--detach",
            wt_path.to_str().expect("utf-8 wt path"),
            rev,
        ]);
        canonical(&wt_path)
    }
}

/// Reusable bare Git repository fixture with an initial commit on `default_branch`.
pub struct BareTestRepo {
    pub temp: TempDir,
    pub root: PathBuf,
    pub bare_path: PathBuf,
}

impl BareTestRepo {
    pub fn new(default_branch: &str) -> Self {
        let temp = TempDir::new().expect("create tempdir");
        let root = canonical(temp.path());
        let bare_path = root.join("bare.git");
        let seed = root.join("seed");

        fs::create_dir_all(&bare_path).expect("create bare dir");
        fs::create_dir_all(&seed).expect("create seed dir");

        git_ok(&bare_path, &["init", "--bare", "-b", default_branch]);

        git_ok(&seed, &["init", "-b", default_branch]);
        git_ok(&seed, &["config", "user.name", "Grove Test"]);
        git_ok(&seed, &["config", "user.email", "grove-test@example.com"]);
        git_ok(&seed, &["config", "commit.gpgsign", "false"]);
        fs::write(seed.join("README.md"), "# bare repo\n").expect("write README");
        git_ok(&seed, &["add", "README.md"]);
        git_ok(&seed, &["commit", "-m", "initial commit"]);
        git_ok(
            &seed,
            &[
                "push",
                bare_path.to_str().expect("utf-8 bare path"),
                &format!("HEAD:refs/heads/{default_branch}"),
            ],
        );
        fs::remove_dir_all(&seed).expect("remove seed dir");

        Self {
            temp,
            root,
            bare_path,
        }
    }

    pub fn git(&self, args: &[&str]) -> String {
        git_ok(&self.bare_path, args)
    }

    pub fn add_worktree_existing(&self, name: &str, branch: &str) -> PathBuf {
        let wt_path = self.root.join(name);
        self.git(&[
            "worktree",
            "add",
            wt_path.to_str().expect("utf-8 wt path"),
            branch,
        ]);
        canonical(&wt_path)
    }

    pub fn add_worktree_new_branch(&self, name: &str, branch: &str, base: &str) -> PathBuf {
        let wt_path = self.root.join(name);
        self.git(&[
            "worktree",
            "add",
            "-b",
            branch,
            wt_path.to_str().expect("utf-8 wt path"),
            base,
        ]);
        canonical(&wt_path)
    }
}

/// RAII guard that recursively strips write permissions (`chmod -R a-w`) on a directory tree
/// and restores owner write bits on `Drop` so `TempDir` cleanup succeeds even on panic.
pub struct ReadOnlyGuard {
    root: PathBuf,
}

impl ReadOnlyGuard {
    pub fn make_readonly_recursive(root: &Path) -> Self {
        chmod_tree_readonly(root);
        Self {
            root: root.to_path_buf(),
        }
    }
}

impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        chmod_tree_writable(&self.root);
    }
}

fn chmod_tree_readonly(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                chmod_tree_readonly(&p);
            } else {
                let mode = meta.permissions().mode() & !0o222;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        let mode = meta.permissions().mode() & !0o222;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
    }
}

fn chmod_tree_writable(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if !meta.file_type().is_symlink() {
            let mode = meta.permissions().mode() | 0o300;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                chmod_tree_writable(&p);
            } else {
                let mode = meta.permissions().mode() | 0o200;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
            }
        }
    }
}
