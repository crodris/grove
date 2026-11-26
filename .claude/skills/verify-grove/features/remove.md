# Removing a repo

When a project is done, a user runs `grove remove <repo>`. grove removes each workspace the way `grove rm` does, then deletes the golden image and the repo's folder under `GROVE_HOME`, keeping `saved/` if it exists. For a repo already deleted, `grove ls` marks it `(repo missing)`, and `grove remove` takes the folder name instead.

## Sub-features

- `remove-repo` removes every workspace, the golden image, and the folder, with no reboot.
- `remove-keep-saved` keeps `saved/` and prints its path.
- `remove-refuse` stops at a workspace `grove rm` refuses, and keeps the golden image.
- `remove-missing` deletes a deleted repo's golden image by folder name.
- `remove-missing-refuse` refuses when a deleted repo left workspaces behind.

## How to get to it (user POV)

- Run `grove remove <repo>` from outside its workspaces.
- Run `grove ls`, then `grove remove <folder name>` for a line marked `(repo missing)`.

## Driving it with sandbox.sh

Preconditions:

- A fresh sandbox with its env loaded, and `sandbox.sh doctor "$S"` all `OK`.

- **Refusal first.** Run `w=$("$G" new "$R" feat/a 2>/dev/null); git init -q "$w/inner"; echo x >"$w/inner/f"; "$G" remove "$R"`. It exits `1` with `inner has uncommitted changes`, and `ls "$GROVE_HOME"/hello-app-*/golden.asif` still lists the golden image. Run `rm -rf "$w/inner"`, inside the mounted workspace only.
- **Remove the repo.** Run `echo GREETING_NAME=Kim >"$w/.env"; "$G" remove "$R"`. Exit code `0`. Stderr has `removed feat/a; branch kept`, `removed 1 workspaces and the golden image (<size>) for hello-app`, and `kept <path>/saved`.
- **Only saved work left.** Run `ls -A "$GROVE_HOME"/hello-app-*`. It prints only `saved`. `git -C "$R" worktree list` shows only the main checkout, and `mount` shows nothing under `$S`.
- **ls after removal.** Run `"$G" ls`. The repo's line says `no golden image`.
- **Deleted repo with a workspace.** In a fresh sandbox, run `"$G" new "$R" feat/z >/dev/null 2>&1; k=$(basename "$GROVE_HOME"/hello-app-*); cd "$S"; rm -rf "$R"`. `"$G" ls` marks the `$k` line `(repo missing)`. Run `"$G" remove "$k"`. It exits `1` with `cannot save their uncommitted work`, and prints the command that deletes the folder after a reboot. `sandbox.sh clean "$S"` then ejects `feat/z` and deletes the sandbox.
- **Deleted repo, no workspaces.** In a fresh sandbox, run `"$G" golden "$R" 2>/dev/null; k=$(basename "$GROVE_HOME"/hello-app-*); cd "$S"; rm -rf "$R"`, then `"$G" remove "$k"`. Exit code `0`, and `ls "$GROVE_HOME"` no longer lists `$k`.
- **Proof.** Save the remove stderr, `ls -A` of the folder, and `"$G" ls` before and after.

## Gotchas

- Deleting the sandbox repo while a workspace is mounted leaves that workspace mounted. `sandbox.sh clean` ejects it; never delete its image by hand.
- `grove remove` with a folder name refuses while the repo still exists, and names the repo path to use instead.
- Saved refs stay in the repo after `grove remove`. It prints how many.
