# Enrollment and Doctor

A user enrolls a repository once with `grove init`, inspects hooks, frameworks, filesystem CoW, and `.env` denylist classifications read-only with `grove doctor --scan`, reads the bundled operating guide with `grove skill`, and removes enrollment cleanly with `grove uninstall`.

## Sub-features

- `init-enroll` writes `<common-dir>/grove/id` (`0600`), updates `$GROVE_HOME/bin/grove` (`0700`), wires Claude Code `SessionStart` in `$HOME/.claude/settings.json`, installs `SKILL.md`, and preserves Husky v9 (`core.hooksPath = .husky/_`).
- `doctor-scan-readonly` inspects the repo with zero writes and flags Husky, Next.js (`grove run`), Vite (`{{VITE_PORT}}`), and `BLOCKED` `.env.prod.local` without printing secret values.
- `skill-print` prints the bundled agent operating rules (`grove skill`) to stdout.
- `uninstall-clean` deletes `<common-dir>/grove/id` and removes repo enrollment from `$GROVE_HOME/config.toml` while leaving `.husky/_/post-checkout` untouched.

## How to get to it (user POV)

- Enroll a repo: `grove init --yes`
- Run read-only diagnostics: `grove doctor --scan`
- Print agent skill rules: `grove skill`
- Unenroll a repo: `grove uninstall`
- Remove global hooks and launcher: `grove uninstall --global`

## Driving it with sandbox.sh

Preconditions:

- Fresh sandbox launched (`S=$(.claude/skills/verify-grove/scripts/sandbox.sh setup)` and `eval "$(.claude/skills/verify-grove/scripts/sandbox.sh env "$S")"`).
- `sandbox.sh doctor "$S"` passes with all `OK` lines.

- **Enroll repo (`init-enroll`).** Run `(cd "$R" && "$G" init --yes)`. Exit code `0`. Verify `$R/.git/grove/id` exists with mode `0600`, `$GROVE_HOME/bin/grove` is executable, `$HOME/.claude/settings.json` contains the `SessionStart` hook, and `$R/.husky/_/post-checkout` is unchanged.
- **Read-only risk scan (`doctor-scan-readonly`).** Run `(cd "$R" && "$G" doctor --scan)`. Exit code `0`. Verify stdout mentions `.husky/_`, Next.js, Vite (`{{VITE_PORT}}`), and `BLOCKED` on `.env.prod.local`, and does not contain `sandbox-prod-secret` or `sandbox-dev-secret`.
- **Print skill (`skill-print`).** Run `"$G" skill | head -n 5`. Exit code `0` and prints the Grove operating rules header.
- **Clean uninstall (`uninstall-clean`).** Run `(cd "$R" && "$G" uninstall)`. Exit code `0`. Verify `test ! -e "$R/.git/grove/id"` and `test -x "$R/.husky/_/post-checkout"`.

## Gotchas

- `grove doctor --scan` must stay strictly read-only even when `$GROVE_HOME` and `.git` are `chmod -R a-w`.
- When Husky sets `core.hooksPath = .husky/_`, `grove init` intentionally refuses to edit tracked `.husky/` files and prints a warning instead.
- If a repo was copied via `cp -R`, `grove init` assigns a fresh UUID and `grove uninstall` in the copy never unenrolls the original repo.
