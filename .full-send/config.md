# full-send pipeline profile
verify: cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
base: main
drive: .claude/skills/verify-grove/scripts/sandbox.sh drive
security-paths: src/safe_fs.rs, src/git.rs, src/gate.rs, src/trust.rs, src/env_sync.rs, src/ports.rs, src/hydrate.rs, src/hooks.rs, src/commands/new.rs, src/commands/init.rs, src/commands/uninstall.rs
light-paths: docs/**, *.md
merge-method: squash   # asked
release: none
post-merge: none
