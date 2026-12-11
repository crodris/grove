//! Helpers shared by unit tests in this crate.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// Writes `body` to `path` as an executable script without this process ever holding the file
/// open for writing.
///
/// Unit tests run on parallel threads of one process. A thread that writes a script and then runs
/// it fails with `ETXTBSY` ("Text file busy") when another thread forked while the write fd was
/// open, because the forked child keeps a copy of that fd until it execs. Closing, `fsync`, or
/// renaming the file does not help: the copy lives in the child and refers to the same inode. A
/// short-lived `sh` does the write instead. Mirrors `write_executable_script` in
/// `tests/support/mod.rs`, which `src` unit tests cannot import.
pub(crate) fn write_executable_script(path: &Path, body: &str) {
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
