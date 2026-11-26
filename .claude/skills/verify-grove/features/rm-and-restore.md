# Removing a workspace and getting work back

A user removes a workspace with `grove rm`. grove saves uncommitted work to a ref under `refs/grove/` and changed `.env` files to `saved/`, deletes the image, and keeps the branch. The user restores the saved work into any workspace with `git stash apply --index`.

## Sub-features

- `rm-save-ref` saves uncommitted and untracked work to `refs/grove/<id>/<time>` and prints the ref.
- `rm-save-env` copies changed `.env` files to `saved/<id>/<time>/` in the repo's folder under `GROVE_HOME`.
- `rm-keep-branch` keeps the branch and its commits.
- `rm-ejected` removes an ejected workspace by mounting it to check it first.
- `rm-refuse` refuses when a nested repository in the workspace has uncommitted changes.
- `restore-new-branch` applies a saved ref inside a new workspace for another branch.

## How to get to it (user POV)

- Run `grove rm <repo> <branch>` from the main checkout.
- Run `git -C <repo> for-each-ref refs/grove/`, then `git stash apply --index '<ref>'` inside the workspace that should get the work.

## Driving it with sandbox.sh

Preconditions:

- A fresh sandbox with its env loaded, and `sandbox.sh doctor "$S"` all `OK`.
- `w=$("$G" new "$R" feat/a 2>/dev/null)` exited `0`.

- **Save work.** Run `echo wip >"$w/wip.txt"; echo GREETING_NAME=Kim >"$w/.env"; "$G" rm "$R" feat/a`. Exit code `0`. Stderr has `grove: saved work to refs/grove/feat%2Fa/<time>.<pid>` and ends with `grove: removed feat/a; branch kept`.
- **Ref and branch kept.** Run `git -C "$R" for-each-ref refs/grove/` and `git -C "$R" show-ref --verify refs/heads/feat/a`. Both print one line.
- **Env file saved.** Run `grep -r Kim "$GROVE_HOME"/hello-app-*/saved/feat%2Fa/`. It prints the saved `.env`.
- **Workspace gone.** Run `"$G" ls` and `git -C "$R" worktree list`. No `feat/a` line, and only the main checkout.
- **Restore into a new branch.** Run `ref=$(git -C "$R" for-each-ref --format='%(refname)' refs/grove/)`, `w2=$("$G" new "$R" feat/b 2>/dev/null)`, and `git -C "$w2" stash apply --index "$ref"`. Exit code `0`, and `git -C "$w2" status --short` prints `A  wip.txt`.
- **Ejected workspace.** Run `diskutil eject "$(dirname "$w2")"`, then `"$G" rm "$R" feat/b`. Exit code `0` and `removed feat/b`.
- **Refusal.** Run `w3=$("$G" new "$R" feat/c 2>/dev/null); git init -q "$w3/inner"; echo x >"$w3/inner/f"; "$G" rm "$R" feat/c`. It exits `1` with `inner has uncommitted changes`, and `"$G" ls` still lists `feat/c`. Run `rm -rf "$w3/inner"`, inside the mounted workspace only, then `"$G" rm "$R" feat/c`, which exits `0`.
- **Proof.** Save the `grove rm` stderr, the `for-each-ref` output, and the restored `status --short`.

## Gotchas

- Quote the ref: it contains `%2F`.
- Files that were untracked come back staged (`A`), not untracked.
- A restore into a new branch needs `grove new` for that branch first.
- Delete a ref with `git update-ref -d <ref>` only after the restored work is committed.
