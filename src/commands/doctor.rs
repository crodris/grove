use crate::commands::canonicalize_best_effort;
use crate::config::{CliOverrides, EffectiveConfig, GroveHome, RepoGroveToml, UserConfig};
use crate::env_sync::{check_denylist, DenylistVerdict};
use crate::exit::GroveError;
use crate::gate::{check_gate0_pure_rust, check_remote_url_pin, Gate0Result, RemotePinStatus};
use crate::git::{list_worktrees, GitMode, GitRunner, WorktreeInfo};
use crate::hooks::{
    detect_legacy_worktree_setup, has_claude_session_start, query_core_hooks_path,
    GROVE_HOOK_SENTINEL,
};
use crate::hydrate::SanitizedToolEnv;
use crate::safe_fs::SafeRoot;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Strict per-file read cap during `grove doctor --scan` (2 MiB, §6.7).
const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Heavy build/package-store directories pruned during read-only worktree scans.
const SCAN_PRUNED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".cache",
    "dist",
    "build",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    ".yarn",
];

const PIN_FILES: &[&str] = &[
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".ruby-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
];

/// Read-only filesystem Copy-on-Write capability detected strictly via `statfs(2)` (§6.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowSupport {
    pub fs_type: String,
    pub supported: bool,
}

/// Checks filesystem Copy-on-Write capability strictly via `libc::statfs` with ZERO file allocations (§6.7).
pub fn detect_filesystem_cow_readonly(path: &Path) -> Result<CowSupport, GroveError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        GroveError::SafetyRefusal(format!("path contains NUL byte: {}", path.display()))
    })?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    #[cfg(target_os = "macos")]
    {
        let raw_name = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) };
        let fs_type = raw_name.to_string_lossy().into_owned();
        let supported = fs_type.eq_ignore_ascii_case("apfs");
        Ok(CowSupport { fs_type, supported })
    }

    #[cfg(target_os = "linux")]
    {
        let magic = stat.f_type as u64;
        const BTRFS_MAGIC: u64 = 0x9123_683e;
        const XFS_MAGIC: u64 = 0x5846_5342;
        const BCACHEFS_MAGIC: u64 = 0xca45_1a4e;
        const OCFS2_MAGIC: u64 = 0x7461_636f;
        const EXT4_MAGIC: u64 = 0xef53;
        const TMPFS_MAGIC: u64 = 0x0102_1994;

        let (fs_type, supported) = match magic {
            BTRFS_MAGIC => ("btrfs".to_string(), true),
            XFS_MAGIC => ("xfs".to_string(), true),
            BCACHEFS_MAGIC => ("bcachefs".to_string(), true),
            OCFS2_MAGIC => ("ocfs2".to_string(), true),
            EXT4_MAGIC => ("ext4".to_string(), false),
            TMPFS_MAGIC => ("tmpfs".to_string(), false),
            other => (format!("0x{other:x}"), false),
        };
        Ok(CowSupport { fs_type, supported })
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Ok(CowSupport {
            fs_type: "unknown".to_string(),
            supported: false,
        })
    }
}

/// Executes `grove doctor [--scan]` (§6.2, §6.7) strictly read-only.
pub fn exec(global_repo: Option<&Path>, scan: bool) -> Result<(), GroveError> {
    let mut stdout = std::io::stdout().lock();
    run_doctor_to_writer(global_repo, scan, &mut stdout)
}

/// Runs `grove doctor [--scan]` writing its report to `out` (strictly read-only).
pub fn run_doctor_to_writer(
    global_repo: Option<&Path>,
    scan: bool,
    out: &mut dyn Write,
) -> Result<(), GroveError> {
    let caller_cwd = std::env::current_dir()?;
    let target_dir = match global_repo {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => caller_cwd.join(p),
        None => caller_cwd,
    };

    if !target_dir.exists() {
        return Err(GroveError::Operational(format!(
            "target path does not exist: {}",
            target_dir.display()
        )));
    }

    let home_ro = GroveHome::resolve_readonly()?;
    let user_config = UserConfig::load_or_default(&home_ro.config_path())?;
    let git = GitRunner::new();

    writeln!(out, "=== Grove v2 Doctor ===")?;

    // 1. Git version floor
    match git.check_version() {
        Ok((maj, min, pat)) => writeln!(out, "Git: OK ({maj}.{min}.{pat}, requires >= 2.38.0)")?,
        Err(err) => writeln!(out, "Git: WARNING ({err})")?,
    }

    // 2. Launcher, Claude SessionStart, Skill, Legacy .asif
    let launcher = home_ro.bin_dir().join("grove");
    let launcher_ok =
        fs::metadata(&launcher).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0);
    if launcher_ok {
        writeln!(out, "Launcher: OK ({})", launcher.display())?;
    } else {
        writeln!(
            out,
            "Launcher: MISSING ({}; run `grove init`)",
            launcher.display()
        )?;
    }

    if let Some(home_dir) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        let settings_path = home_dir.join(".claude/settings.json");
        if has_claude_session_start(&settings_path) {
            writeln!(
                out,
                "Claude SessionStart hook: OK ({})",
                settings_path.display()
            )?;
        } else {
            writeln!(
                out,
                "Claude SessionStart hook: NOT INSTALLED ({})",
                settings_path.display()
            )?;
        }
        if detect_legacy_worktree_setup(&settings_path) {
            writeln!(
                out,
                "WARNING: legacy `worktree-setup/setup.sh` detected in {}; consider replacing it with Grove v2",
                settings_path.display()
            )?;
        }

        let claude_skill = home_dir.join(".claude/skills/grove/SKILL.md");
        let agents_skill = home_dir.join(".agents/skills/grove/SKILL.md");
        if claude_skill.is_file() || agents_skill.is_file() {
            writeln!(out, "Agent Skill (SKILL.md): INSTALLED")?;
        } else {
            writeln!(out, "Agent Skill (SKILL.md): NOT INSTALLED")?;
        }
    }

    // Legacy .asif detection
    if let Ok(entries) = fs::read_dir(&home_ro.root) {
        let asif_count = entries
            .flatten()
            .filter(|e| {
                e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x == "asif")
            })
            .count();
        if asif_count > 0 {
            writeln!(
                out,
                "Notice: found {asif_count} legacy v1 .asif file(s) in {} (v2 ignores them)",
                home_ro.root.display()
            )?;
        }
    }

    // Discover repo (read-only / pre-trust)
    let repo_info = discover_repo_readonly(&git, &target_dir)?;
    let Some((common_dir, worktree_root)) = repo_info else {
        if scan {
            return Err(GroveError::Operational(format!(
                "not inside a Git repository: {}",
                target_dir.display()
            )));
        }
        writeln!(out, "Repository: none detected at {}", target_dir.display())?;
        return Ok(());
    };

    // Gate 0 enrollment status
    let gate0 = check_gate0_pure_rust(&target_dir, &user_config)?;
    let (enrolled_repo_id, fallback_bins) = match &gate0 {
        Gate0Result::Enrolled {
            repo_id,
            enrollment,
            ..
        } => {
            writeln!(out, "Enrollment: ENROLLED (repo_id={repo_id})")?;
            match check_remote_url_pin(&git, &common_dir, enrollment) {
                Ok(RemotePinStatus::Matched) => {}
                Ok(RemotePinStatus::AddedRemote { actual }) => {
                    writeln!(
                        out,
                        "Notice: repository added baseline remote `{actual}`; re-run `grove init` to pin it"
                    )?;
                }
                Ok(RemotePinStatus::Changed { expected, actual }) => {
                    writeln!(
                        out,
                        "WARNING: baseline remote URL changed from `{expected}` to `{}`; re-run `grove init`",
                        actual.as_deref().unwrap_or("<none>")
                    )?;
                }
                Err(err) => {
                    writeln!(out, "WARNING: could not verify remote URL pin: {err}")?;
                }
            }
            (Some(repo_id.clone()), enrollment.fallback_bin_dirs.clone())
        }
        Gate0Result::Unenrolled => {
            writeln!(out, "Enrollment: UNENROLLED (run `grove init` to enroll)")?;
            (None, Vec::new())
        }
        Gate0Result::MovedPath {
            repo_id,
            expected,
            actual,
        } => {
            writeln!(
                out,
                "Enrollment: MOVED (repo_id={repo_id}; expected {}, actual {}; re-run `grove init`)",
                expected.display(),
                actual.display()
            )?;
            (Some(repo_id.clone()), Vec::new())
        }
        Gate0Result::ForgedBacklink => {
            writeln!(
                out,
                "WARNING: forged or symlinked .git metadata detected at {}",
                target_dir.display()
            )?;
            (None, Vec::new())
        }
    };

    // Tooling availability via sanitized PATH (neutral cwd)
    let worktrees = list_worktrees(&git, &common_dir).unwrap_or_default();
    let mut repo_roots: Vec<PathBuf> = worktrees.iter().map(|w| w.path.clone()).collect();
    repo_roots.push(worktree_root.clone());
    let tool_env = SanitizedToolEnv::build(
        std::env::var_os("PATH").as_deref(),
        &repo_roots,
        &fallback_bins,
    );
    let mut found_tools = Vec::new();
    for tool in ["pnpm", "bun", "npm", "yarn", "uv", "bundle", "gh"] {
        if let Some(p) = tool_env.resolve(tool) {
            found_tools.push(format!("{tool} ({})", p.display()));
        }
    }
    if found_tools.is_empty() {
        writeln!(
            out,
            "Tools: none of pnpm/bun/npm/yarn/uv/bundle/gh found in sanitized PATH"
        )?;
    } else {
        writeln!(out, "Tools: {}", found_tools.join(", "))?;
    }

    // Hooks & core.hooksPath (Husky v9 detection)
    match query_core_hooks_path(&git, &common_dir)? {
        Some(hooks_path) => {
            let lower = hooks_path.to_ascii_lowercase();
            if lower.contains("husky") {
                writeln!(
                    out,
                    "WARNING: Husky detected (`core.hooksPath = {hooks_path}`). Git skips `.git/hooks/post-checkout`, and `.husky/_` is gitignored/absent in fresh linked worktrees. Claude Code `SessionStart` + `grove skill` handle hydration automatically; for external harnesses (T3 Code / Fathom), rely on `grove skill` or add `grove hydrate --quiet` to `.husky/post-checkout`."
                )?;
            } else {
                writeln!(
                    out,
                    "WARNING: Custom `core.hooksPath = {hooks_path}` configured. Grove did not install `.git/hooks/post-checkout`. Claude Code `SessionStart` + `grove skill` handle hydration (for T3 Code / Fathom, invoke `grove hydrate --quiet`)."
                )?;
            }
        }
        None => {
            let hook_path = common_dir.join("hooks").join("post-checkout");
            let has_sentinel = fs::read_to_string(&hook_path)
                .map(|b| b.contains(GROVE_HOOK_SENTINEL))
                .unwrap_or(false);
            if has_sentinel {
                writeln!(out, "Git post-checkout hook: OK (grove-managed-hook-v2)")?;
            } else if hook_path.exists() {
                writeln!(
                    out,
                    "Git post-checkout hook: CUSTOM (non-Grove hook present at {})",
                    hook_path.display()
                )?;
            } else {
                writeln!(out, "Git post-checkout hook: NOT INSTALLED")?;
            }
        }
    }

    // Tracked .grove.toml validation & warnings
    let tracked_toml = load_head_grove_toml_readonly(&git, &common_dir)?;
    if let Some(ref toml_cfg) = tracked_toml {
        for warn in &toml_cfg.warnings {
            writeln!(out, "WARNING (.grove.toml): {warn}")?;
        }
    }

    let effective_cfg = EffectiveConfig::merge(
        &user_config,
        enrolled_repo_id.as_deref(),
        tracked_toml.as_ref(),
        &CliOverrides::default(),
    );

    // Runtime pins & mise hint
    let wt_root = SafeRoot::open(&worktree_root)?;
    let mut detected_pins = Vec::new();
    let mut has_mise = false;
    for pin in PIN_FILES {
        if let Ok(Some(meta)) = wt_root.lstat(Path::new(pin)) {
            if !meta.is_dir && !meta.is_symlink {
                detected_pins.push(*pin);
                if pin.contains("mise") {
                    has_mise = true;
                }
            }
        }
    }
    if !detected_pins.is_empty() {
        writeln!(out, "Runtime pins: {}", detected_pins.join(", "))?;
    }
    if has_mise {
        writeln!(
            out,
            "Hint (mise): configure `trusted_config_paths` in `~/.config/mise/config.toml` (or run `mise trust`) so linked worktrees resolve pinned tool versions cleanly."
        )?;
    }

    // Quarantine & crash-recovery journals (strictly read-only)
    report_recovery_health(&home_ro, &worktrees, out)?;

    // Filesystem CoW check strictly via statfs (zero allocations!)
    match detect_filesystem_cow_readonly(&worktree_root) {
        Ok(cow) => {
            writeln!(
                out,
                "Filesystem CoW (statfs): {} ({})",
                if cow.supported {
                    "SUPPORTED"
                } else {
                    "NOT SUPPORTED"
                },
                cow.fs_type
            )?;
        }
        Err(err) => {
            writeln!(out, "Filesystem CoW (statfs): unavailable ({err})")?;
        }
    }

    if !scan {
        return Ok(());
    }

    writeln!(out, "\n--- Repository Compatibility & Risk Scan ---")?;

    // Build set of linked worktree roots to prune during walk.
    let mut linked_wt_prefixes: Vec<PathBuf> = Vec::new();
    for wt in &worktrees {
        let canon = canonicalize_best_effort(&wt.path);
        if canon != worktree_root {
            if let Ok(rel) = canon.strip_prefix(&worktree_root) {
                if !rel.as_os_str().is_empty() {
                    linked_wt_prefixes.push(rel.to_path_buf());
                }
            }
        }
    }

    let entries = wt_root.walk_files_with_kind(&|rel, is_dir| {
        if let Some(name) = rel.file_name().and_then(|n| n.to_str()) {
            if name.starts_with(".grove-") {
                return true;
            }
            if is_dir && SCAN_PRUNED_DIRS.contains(&name) {
                return true;
            }
        }
        is_dir && linked_wt_prefixes.iter().any(|p| rel == p.as_path())
    })?;

    let tracked_files = collect_tracked_files_pretrust(&git, &worktree_root)?;

    // 1. .env / certs / settings.local.json preview (NEVER print values!)
    writeln!(out, "\n[.env & Local File Preview]")?;
    let mut env_found = false;
    let mut has_nextjs = false;
    let mut has_vite = false;
    let mut shared_services = Vec::new();
    let mut lifecycle_findings = Vec::new();

    for entry in &entries {
        if entry.is_dir {
            continue;
        }
        let rel = &entry.rel_path;
        let file_name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let lower_name = file_name.to_ascii_lowercase();

        // Framework config detection
        if lower_name.starts_with("next.config.") {
            has_nextjs = true;
        }
        if lower_name.starts_with("vite.config.") {
            has_vite = true;
        }

        // Shared local service files
        let rel_str = rel.to_string_lossy();
        if rel_str == "supabase/config.toml"
            || lower_name == "docker-compose.yml"
            || lower_name == "docker-compose.yaml"
            || lower_name == "compose.yml"
            || lower_name == "compose.yaml"
        {
            shared_services.push(rel_str.to_string());
        }

        // package.json lifecycle / framework inspection (capped <= 2 MiB, SafeRoot)
        if lower_name == "package.json" && !entry.is_symlink {
            if let Ok(bytes) = wt_root.read_capped(rel, MAX_SCAN_FILE_BYTES) {
                if let Ok(pkg) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if pkg_has_dep(&pkg, "next") {
                        has_nextjs = true;
                    }
                    if pkg_has_dep(&pkg, "vite") {
                        has_vite = true;
                    }
                    if let Some(scripts) = pkg.get("scripts").and_then(|s| s.as_object()) {
                        for hook_name in ["preinstall", "install", "postinstall", "prepare"] {
                            if let Some(val) = scripts.get(hook_name).and_then(|v| v.as_str()) {
                                let mut tags = Vec::new();
                                let low = val.to_ascii_lowercase();
                                if low.contains("prisma") {
                                    tags.push("prisma");
                                }
                                if low.contains("node-gyp") {
                                    tags.push("node-gyp");
                                }
                                if low.contains("patch-package") {
                                    tags.push("patch-package");
                                }
                                let suffix = if tags.is_empty() {
                                    String::new()
                                } else {
                                    format!(" [{}]", tags.join(", "))
                                };
                                lifecycle_findings.push(format!(
                                    "{}: scripts.{hook_name}{suffix}",
                                    rel.display()
                                ));
                            }
                        }
                    }
                }
            }
        }

        // .env* / certificates/*.pem / .claude/settings.local.json classification
        let is_env_candidate = lower_name.starts_with(".env")
            || is_certificate_pem(rel)
            || rel_str == ".claude/settings.local.json";
        if is_env_candidate {
            env_found = true;
            let verdict = check_denylist(rel, &effective_cfg.env);
            let is_tracked = tracked_files.contains(rel);
            match verdict {
                DenylistVerdict::BlockedImmutable(reason) => {
                    writeln!(
                        out,
                        "  BLOCKED (denylist, immutable): {} — {reason}",
                        rel.display()
                    )?;
                }
                DenylistVerdict::BlockedOverridable(reason) => {
                    writeln!(
                        out,
                        "  BLOCKED (denylist, overridable): {} — {reason}",
                        rel.display()
                    )?;
                }
                DenylistVerdict::Allowed => {
                    if is_tracked {
                        writeln!(out, "  TRACKED (skipped): {}", rel.display())?;
                    } else if is_gitignored_pretrust(&git, &worktree_root, rel) {
                        writeln!(out, "  COPY: {}", rel.display())?;
                    } else {
                        writeln!(
                            out,
                            "  NOT IGNORED (skipped — add to .gitignore to copy): {}",
                            rel.display()
                        )?;
                    }
                }
            }
        }
    }
    if !env_found {
        writeln!(out, "  (no .env* or local certificate files detected)")?;
    }

    // 2. Framework & Port Guidance
    writeln!(out, "\n[Frameworks & Port Isolation]")?;
    if has_nextjs {
        writeln!(
            out,
            "  Next.js detected: Next.js ignores PORT in .env files. Always start via `grove run -- pnpm dev` (or `grove run -- next dev`)."
        )?;
    }
    if has_vite {
        writeln!(
            out,
            "  Vite detected: Vite ignores PORT in .env files. Configure `server: {{ port: Number(process.env.VITE_PORT) || 5173, strictPort: true }}` in vite.config or launch with `grove run -- npx vite --port {{{{VITE_PORT}}}} --strictPort`."
        )?;
    }
    if !has_nextjs && !has_vite {
        writeln!(
            out,
            "  Use `grove run -- <cmd>` to inject deterministic worktree ports (inspect via `grove ports`)."
        )?;
    }
    if !shared_services.is_empty() {
        writeln!(
            out,
            "  Shared local services detected ({}): keep shared DB/Docker ports static and isolate database names/schemas with `{{{{GROVE_SLOT}}}}`.",
            shared_services.join(", ")
        )?;
    }

    // 3. v2.1 Accelerator Preview (Informational)
    writeln!(out, "\n[Lifecycle Scripts & v2.1 Accelerator Preview]")?;
    if lifecycle_findings.is_empty() {
        writeln!(
            out,
            "  No package.json install/prepare lifecycle scripts detected."
        )?;
    } else {
        for finding in &lifecycle_findings {
            writeln!(out, "  Lifecycle script: {finding}")?;
        }
    }

    // 4. Worktree Sprawl & Recovery Store Summary
    writeln!(out, "\n[Worktree Sprawl & Recovery Disk Usage]")?;
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for wt in &worktrees {
        let origin = classify_harness_origin(wt);
        *counts.entry(origin).or_insert(0) += 1;
    }
    if counts.is_empty() {
        writeln!(out, "  Worktrees: 0")?;
    } else {
        let summary: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={v}")).collect();
        writeln!(
            out,
            "  Worktrees ({} total): {}",
            worktrees.len(),
            summary.join(", ")
        )?;
    }

    let saved_bytes = dir_size_readonly(&home_ro.saved_dir());
    writeln!(
        out,
        "  Saved snapshots ({}): {} bytes",
        home_ro.saved_dir().display(),
        saved_bytes
    )?;

    Ok(())
}

fn discover_repo_readonly(
    git: &GitRunner,
    target_dir: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, GroveError> {
    let common_out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--git-common-dir"),
        ],
    )?;
    if !common_out.status.success() {
        return Ok(None);
    }
    let common_raw = common_out.stdout_lossy();
    let common_trimmed = common_raw.trim_end_matches(['\r', '\n']);
    if common_trimmed.is_empty() {
        return Ok(None);
    }
    let common_dir = canonicalize_best_effort(Path::new(common_trimmed));

    let top_out = git.run(
        GitMode::PreTrust,
        target_dir,
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--path-format=absolute"),
            OsStr::new("--show-toplevel"),
        ],
    )?;
    let wt_root = if top_out.status.success() {
        let s = top_out.stdout_lossy();
        let t = s.trim_end_matches(['\r', '\n']);
        if !t.is_empty() {
            canonicalize_best_effort(Path::new(t))
        } else {
            canonicalize_best_effort(target_dir)
        }
    } else {
        canonicalize_best_effort(target_dir)
    };

    Ok(Some((common_dir, wt_root)))
}

fn load_head_grove_toml_readonly(
    git: &GitRunner,
    common_dir: &Path,
) -> Result<Option<RepoGroveToml>, GroveError> {
    let out = git.run(
        GitMode::PreTrust,
        common_dir,
        &[
            OsStr::new("--no-replace-objects"),
            OsStr::new("--git-dir"),
            common_dir.as_os_str(),
            OsStr::new("show"),
            OsStr::new("HEAD:.grove.toml"),
        ],
    )?;
    if !out.status.success() || out.stdout.len() as u64 > MAX_SCAN_FILE_BYTES {
        return Ok(None);
    }
    let Ok(text) = std::str::from_utf8(&out.stdout) else {
        return Ok(None);
    };
    Ok(RepoGroveToml::parse(text).ok())
}

fn collect_tracked_files_pretrust(
    git: &GitRunner,
    wt: &Path,
) -> Result<HashSet<PathBuf>, GroveError> {
    let out = git.run_strs(GitMode::PreTrust, wt, &["ls-files", "-z"])?;
    let mut tracked = HashSet::new();
    if out.status.success() {
        for raw in out.stdout.split(|&b| b == 0) {
            if !raw.is_empty() {
                tracked.insert(PathBuf::from(OsStr::from_bytes(raw)));
            }
        }
    }
    Ok(tracked)
}

fn is_gitignored_pretrust(git: &GitRunner, wt: &Path, rel: &Path) -> bool {
    git.run(
        GitMode::PreTrust,
        wt,
        &[
            OsStr::new("check-ignore"),
            OsStr::new("-q"),
            OsStr::new("--"),
            rel.as_os_str(),
        ],
    )
    .is_ok_and(|out| out.status.success())
}

fn is_certificate_pem(rel: &Path) -> bool {
    let ext_pem = rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("pem"));
    let parent_certs = rel
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("certificates"));
    ext_pem && parent_certs
}

fn pkg_has_dep(pkg: &serde_json::Value, name: &str) -> bool {
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if pkg
            .get(section)
            .and_then(|v| v.as_object())
            .is_some_and(|map| map.contains_key(name))
        {
            return true;
        }
    }
    false
}

fn report_recovery_health(
    home_ro: &GroveHome,
    worktrees: &[WorktreeInfo],
    out: &mut dyn Write,
) -> Result<(), GroveError> {
    let mut quarantine_records = 0usize;
    if let Ok(repo_dirs) = fs::read_dir(home_ro.quarantine_dir()) {
        for repo_dir in repo_dirs.flatten() {
            if let Ok(entries) = fs::read_dir(repo_dir.path()) {
                for entry in entries.flatten() {
                    if entry.path().extension().and_then(|e| e.to_str()) == Some("json") {
                        quarantine_records += 1;
                    }
                }
            }
        }
    }
    if quarantine_records > 0 {
        writeln!(
            out,
            "WARNING: found {quarantine_records} active/dead quarantine record(s) in {}; inspect via `grove restore --recover-quarantine`",
            home_ro.quarantine_dir().display()
        )?;
    }

    for wt in worktrees {
        let backup_journal = wt.gitdir.join("grove-npm-backup.json");
        if fs::symlink_metadata(&backup_journal).is_ok() {
            writeln!(
                out,
                "WARNING: interrupted npm ci backup journal found at {}; run `grove hydrate` to recover",
                backup_journal.display()
            )?;
        }
    }

    Ok(())
}

fn classify_harness_origin(wt: &WorktreeInfo) -> &'static str {
    if let Ok(origin) = fs::read_to_string(wt.gitdir.join("grove-origin")) {
        if origin.trim() == "grove" {
            return "grove";
        }
    }
    let path_str = wt.path.to_string_lossy();
    if let Some(t3_dir) = std::env::var_os("T3_WORKTREES_DIR").filter(|v| !v.is_empty()) {
        if wt.path.starts_with(Path::new(&t3_dir)) {
            return "t3";
        }
    }
    if path_str.contains("/.t3/worktrees/") {
        return "t3";
    }
    if path_str.contains("/.claude/worktrees/") {
        return "claude";
    }
    if path_str.contains("/.codex/worktrees/") {
        return "codex";
    }
    if path_str.contains("/.fathom/") {
        return "fathom";
    }
    "manual"
}

fn dir_size_readonly(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            total = total.saturating_add(dir_size_readonly(&p));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}
