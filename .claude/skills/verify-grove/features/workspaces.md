# Workspaces

A user creates a workspace for a branch with `grove new`, works in the path it prints, and reopens it with the same command after a reboot. The first `grove new` in a repo builds the golden image, and `grove ls` shows each repo's golden image and its workspaces.

## Sub-features

- `golden-build` builds a repo's golden image with `grove golden`, or on the first `grove new`.
- `new-create` creates a workspace, mounts it, and prints only its path on stdout.
- `new-env` copies the main checkout's gitignored `.env` files into the workspace.
- `new-reopen` remounts an ejected workspace with the same command and keeps its files.
- `new-refuse` refuses a branch already checked out elsewhere, and a non-ASCII name.
- `ls` lists each repo folder with the golden image's size and the repo's path, then each workspace with its state and path.

## How to get to it (user POV)

- Run `grove new <repo> <branch>`, usually as `cd "$(grove new ~/code/app feat/login)"`.
- Run `grove golden <repo> [ref]` to build or refresh the golden image by hand.
- Run `grove ls`.

## Driving it with sandbox.sh

Preconditions:

- A fresh sandbox with its env loaded, and `sandbox.sh doctor "$S"` all `OK`.

- **Golden build on first use.** Run `w=$("$G" new "$R" feat/a 2>/dev/null); echo $?`. Exit code `0`. `$w` ends in `/mnt/feat%2Fa/hello-app` under `$GROVE_HOME`, and `ls "$GROVE_HOME"/hello-app-*/golden.asif` lists one file.
- **Path only on stdout.** Run `"$G" new "$R" feat/a 2>/dev/null | wc -l`. The output is `1`. pnpm's install output went to stderr.
- **Env file copied.** Run `cat "$w/.env"` and `(cd "$w" && node index.js)`. The file holds `GREETING_NAME=Chris`, and the app prints `hello, Chris`.
- **Commits land in the main repo.** Run `echo x >"$w/x.txt"; git -C "$w" add x.txt; git -C "$w" commit -qm x`, then `git -C "$R" log -1 --format=%s feat/a`. It prints `x`.
- **ls.** Run `"$G" ls`. The first line is `hello-app-<8 hex>`, a tab, `golden <size>`, a tab, and `$R`. The next line starts with two spaces and `feat/a`, then `mounted`, `active`, and the path `$w`.
- **Reopen after a reboot.** Run `diskutil eject "$(dirname "$w")"`, then `"$G" ls`. The workspace shows `ejected`. Run `"$G" new "$R" feat/a`. Exit code `0`, the same path, and `cat "$w/x.txt"` prints `x`.
- **Refusals.** Run `"$G" new "$R" main`. It exits `1` with `branch main is checked out in another worktree`. Run `"$G" new "$R" feat/café`. It exits `1` with `branch names must be ASCII`.
- **Golden by hand.** Run `"$G" golden "$R"`. Exit code `0`, and stderr ends with `grove: golden image for hello-app at <12 hex>`.
- **Proof.** Save the `"$G" ls` output before and after the eject, and the reopen's exit code and path.

## Gotchas

- Use `diskutil eject` on the mount folder, which is the parent of the printed path, to stand in for a reboot. Never eject anything outside the sandbox.
- A workspace path is missing while it is ejected. Do not create files there before `grove new` remounts it: grove refuses to mount over a folder that is not empty.
- The sandbox's origin has a default branch, so `grove new` also fetches it and may rebuild the golden image when main moved.
