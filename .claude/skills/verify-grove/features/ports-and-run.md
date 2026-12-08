# Ports and Run

A user inspects each worktree's isolated port slot with `grove ports` or `git-grove ports` and launches framework dev servers (such as Next.js reading `PORT` and Vite reading `--port {{VITE_PORT}} --strictPort`) via `grove run` without port collisions across parallel worktrees.

## Sub-features

- `ports-json-both-bins` returns each worktree's `slot` and resolved port variables read-only via both `grove ports --json` and `git-grove ports --json`.
- `run-next-and-vite` injects `PORT` in the child environment and substitutes `{{VITE_PORT}}` in argv so parallel Next.js and Vite dev servers bind distinct loopback ports simultaneously.
- `run-argv-escape` leaves unknown placeholders untouched and unescapes `{{{PORT}}}` to literal `{{PORT}}`.

## How to get to it (user POV)

- Inspect ports as JSON: `grove ports --json` or `git-grove ports --json`
- Emit shell exports: `eval "$(grove ports --shell)"`
- Reallocate colliding ports: `grove ports --reallocate`
- Run Next.js with injected `PORT`: `grove run -- pnpm dev`
- Run Vite with substituted port flag: `grove run -- npx vite --port {{VITE_PORT}} --strictPort`

## Driving it with sandbox.sh

Preconditions:

- Enrolled sandbox with two hydrated worktrees `$wt_a` and `$wt_b` (see [Worktrees and Hydration](./worktrees-and-hydration.md)).

- **Inspect distinct slots (`ports-json-both-bins`).** Run `(cd "$wt_a" && "$GG" ports --json)` and `(cd "$wt_b" && "$GG" ports --json)`. Exit code `0` for both. Verify `slot`, `vars.PORT`, and `vars.VITE_PORT` are distinct between `$wt_a` and `$wt_b`.
- **Launch concurrent real HTTP servers (`run-next-and-vite`).** Start `(cd "$wt_a" && exec "$G" run -- python3 scripts/dev-server.py next) & pid_a=$!` and `(cd "$wt_b" && exec "$G" run -- python3 scripts/dev-server.py vite --port '{{VITE_PORT}}' --strictPort) & pid_b=$!`. Fetch `http://127.0.0.1:<port_a>/` and `http://127.0.0.1:<vite_b>/` and verify HTTP `200` JSON responses reporting `"server": "next"` on `<port_a>` and `"server": "vite"` on `<vite_b>` with their matching `GROVE_SLOT`. Stop only `$pid_a` and `$pid_b` (`kill "$pid_a" "$pid_b"`).
- **Check argv escaping (`run-argv-escape`).** Run `(cd "$wt_a" && "$G" run -- printf '%s %s\n' '{{PORT}}' '{{{PORT}}}')`. Verify stdout prints `<port_a> {{PORT}}`.

## Gotchas

- Always single-quote `'{{PORT}}'` and `'{{VITE_PORT}}'` in shell examples so the shell passes braces literally to `grove run`.
- Use `exec "$G" run -- ... &` when backgrounding a test server so `$!` is the server PID itself (since `grove run` execs the child directly) and cleanup kills only that PID.
- `grove ports` without `--reallocate` is strictly read-only and must work inside a `chmod -R a-w` `$GROVE_HOME` and `.git`.
