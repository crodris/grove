# Cleaning up finished workspaces

A user runs `grove sync` after a branch merges into main. grove rebuilds the golden image at origin's main, removes workspaces whose branch merging would no longer change, and skips unfinished ones without a message. `grove new` also starts a sync in the background, which skips workspaces used in the last 30 minutes.

## Sub-features

- `sync-merged` removes the workspace of a branch merged into origin's main, and keeps the branch.
- `sync-unfinished` leaves a workspace whose branch is not merged, and prints nothing about it.
- `sync-no-commits` keeps a workspace whose branch has no commits since grove created it.
- `sync-golden` rebuilds the golden image when origin's main moved.
- `sync-background` runs from `grove new` and writes `sync.log`, skipping workspaces used in the last 30 minutes.

## How to get to it (user POV)

- Run `grove sync <repo>` from the main checkout after a merge.
- Run `grove new`, which starts the background sync unless `GROVE_AUTO_SYNC=0` is set.

## Driving it with sandbox.sh

Preconditions:

- A fresh sandbox with its env loaded, and `sandbox.sh doctor "$S"` all `OK`.

- **Merged workspace removed.** Run `m=$("$G" new "$R" feat/m 2>/dev/null); echo m >"$m/m.txt"; git -C "$m" add m.txt; git -C "$m" commit -qm m`, then `git -C "$R" merge -q --ff-only feat/m; git -C "$R" push -q origin main`, then `"$G" sync "$R"`. Exit code `0`. Stderr has `grove: golden image for hello-app at <12 hex>` and `grove: removed feat/m; branch kept`.
- **Unfinished workspace skipped.** Before the sync, also run `u=$("$G" new "$R" feat/u 2>/dev/null); echo u >"$u/u.txt"; git -C "$u" add u.txt; git -C "$u" commit -qm u`. After the sync, `"$G" ls` still lists `feat/u`, and the sync's stderr has no `feat/u` line.
- **No commits kept.** Run `"$G" new "$R" feat/n >/dev/null 2>&1; "$G" sync "$R"`. `"$G" ls` still lists `feat/n`.
- **Background sync.** Merge `feat/u` the same way, then run `GROVE_AUTO_SYNC=1 "$G" new "$R" feat/x >/dev/null 2>&1`. Wait up to 60 seconds for `sync.log` to change, then run `cat "$GROVE_HOME"/hello-app-*/sync.log`. It has `kept feat/u (merged): it was used in the last 30 minutes`.
- **Proof.** Save the sync stderr, `"$G" ls` before and after, and `sync.log`.

## Gotchas

- Run sync from outside every workspace. A shell whose current folder is inside a workspace keeps it in use, so it cannot be ejected.
- Only a background sync applies the 30-minute idle window. A sync run by hand removes a merged workspace at once.
- A manual sync writes to stderr, not to `sync.log`.
- Without `gh`, only merges that git can see count. The sandbox has no GitHub remote.
