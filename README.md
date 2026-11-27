# grove

`grove` gives each coding agent its own checkout of a repo on macOS, with dependencies installed, in about a second.
On a pnpm monorepo with 2.6 GB of `node_modules`, 10 checkouts created at the same time took:

| 10 checkouts at once | Time | Extra disk |
| --- | --- | --- |
| `git worktree add` + `pnpm install` | 153 s | 1.1 GB |
| `grove new` | 12 to 17 s | 19 to 63 MB |

grove also keeps one golden image per repo, 2.8 GB for this monorepo, built in 20 to 30 seconds and rebuilt when main moves.

A grove is a group of trees, and grove runs many worktrees off one repo.

## Why I built it

I run 10 or more agents on the same repo, and git worktrees cost me disk space and setup time.
A worktree shares `.git`, but each one is a full copy of the files, `node_modules`, and build output.
The worktrees folder for one of my apps reached 10 GB.
Every new worktree needed an install and the right env files before an agent could run anything.
The ones that never merged stayed on disk and fell further behind main.

## How it works

APFS can clone a file with `cp -c`, and the clone shares blocks with the original until one side writes.
Cloning `node_modules` file by file still took 56 seconds, because that's about 194,000 files.
A disk image is one file, so cloning it takes a few milliseconds.

1. The first `grove new` in a repo builds a golden image from origin's default branch. It's a sparse APFS disk image (`.asif`) with the files at one commit, installed dependencies, and your untracked dev files: `.env*` files, anything listed in `.worktreeinclude`, and untracked git hooks such as Husky's. grove never copies `.env.prod*`, `.env.sentry-build-plugin`, or backup files such as `.env.bak`.
2. `grove new` clones the golden image, mounts the clone, and registers it as a regular git worktree of your main checkout on the branch you name. That mounted clone is a workspace: its own image file, mounted at its own path, with a git worktree inside it.
3. The agent works in the workspace like any checkout. It can edit, commit, push, install packages, and run the app. Only the blocks it changes take disk space.
4. `grove rm` saves uncommitted changes to a ref under `refs/grove/`, unmounts the image, and deletes it. The branch and its commits stay in your repo.

Each workspace's worktree belongs to your main checkout's repo, so its branches and commits show up there right away. grove manages only its own workspaces: `grove ls`, `grove rm`, and sync never touch a worktree made with `git worktree add`.

## Requirements

- macOS 26 or later, for ASIF disk images
- git 2.38 or later, for `git merge-tree --write-tree`
- Optional: the GitHub CLI (`gh`), logged in, so `grove sync` also removes workspaces whose pull request was closed without merging
- pnpm, bun, or npm. grove runs the frozen install for whichever lockfile it finds.
- For pnpm, a fixed store directory:

```sh
pnpm config set store-dir "$HOME/Library/pnpm/store" --global
```

pnpm saves the store's full path in `node_modules`.
Inside a mounted image, pnpm's default store would sit on the image itself, at a different path in every workspace, and pnpm would reinstall from scratch.
The command above pins the store at pnpm's default path on macOS, so repos on your main disk work the same as before.

A pnpm repo on another drive would then copy packages from the store, because clones and hard links can't cross drives.
To keep installs fast there, give that repo its own store with `store-dir=/Volumes/<drive>/.pnpm-store` in its `.npmrc`.

## Install

```sh
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/crodris/grove/main/grove -o ~/.local/bin/grove
chmod +x ~/.local/bin/grove
```

`~/.local/bin` is in your home folder, so the install needs no `sudo` and changes nothing outside your account.
To uninstall, see the last item under Limits.
macOS doesn't put `~/.local/bin` on your `PATH` by default.
If `command -v grove` prints nothing, add it in `~/.zprofile`, which zsh reads at login, then open a new terminal:

```sh
grep -qs 'HOME/.local/bin' ~/.zprofile || echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zprofile
```

## Usage

```sh
cd "$(grove new ~/code/app feat/login)"   # builds the golden image on first use
grove ls
grove sync ~/code/app                     # remove finished workspaces
grove rm ~/code/app feat/login            # remove one by hand
grove remove ~/code/app                   # done with the project: remove all of grove's data for it
```

`grove new` prints only the workspace path on stdout, and everything else, such as install output, on stderr.
Running `grove new` on an existing workspace reopens it.
You'll need that after a reboot, since a reboot unmounts every image.

## Keeping up with main

Before creating a workspace, `grove new` fetches origin's default branch.
If it moved, grove rebuilds the golden image first, so every new branch starts from current main.
The fetch takes about half a second, and the rebuild runs only when main moved.
Offline, grove uses the last fetched main.

The rebuild happens next to the old image, and the new image replaces it in one step, so a failed rebuild keeps the old one.
Existing workspaces keep the image they started from, and you update them the way you'd update any branch, by merging or rebasing main.
When a branch's lockfile differs from the golden image's, `grove new` runs the install for you.

`grove golden <repo> [ref]` builds the golden image at any commit by hand.
The next `grove new` or `grove sync` rebuilds it at origin's default branch again.

## Cleaning up finished workspaces

`grove sync <repo>` fetches main, rebuilds the golden image if main moved, and removes each finished workspace.
Each `grove new` that creates a workspace also starts `grove sync` in the background, so finished workspaces go away without anyone running it.
The background run skips workspaces with writes in the last 30 minutes, because an agent may still be working in them.
It writes what it removed and kept to `sync.log` in the repo's folder under `~/.grove`.
Set `GROVE_AUTO_SYNC=0` to turn it off.
`grove sync` holds no lock while it fetches and asks `gh`, so `grove new` waits for it only while it rebuilds the golden image, which `grove new` would need too, or removes a workspace.

A workspace is finished when its branch has commits since the workspace was created, and either of these is true:

- Merging the branch into main would change nothing. That covers merge commits, squash merges, and rebases.
- `gh` reports a merged or closed pull request at the branch's current commit, and no open one.

A workspace reopened on a branch that was already merged is not finished until the agent commits to it again.

grove still keeps a finished workspace, and says why, when any of these is true:

- It's checked out on another branch.
- It has uncommitted changes.
- Its `.env` files or `.worktreeinclude` files changed. git doesn't track them, so removing the workspace would lose the edits.
- A process has files open in it.
- Another checkout inside it, such as a submodule, a nested repository, or another worktree, has uncommitted changes, or another worktree has commits on a detached HEAD that no branch holds.
- It holds a `.git` that git can't open as a checkout, such as a moved submodule or a worktree whose registration was pruned. grove names it.
- A file flagged `assume-unchanged` or `skip-worktree` has edits, which git hides from its status.

Like `grove rm`, sync deletes a workspace's other ignored files, such as build output and local databases, with its image.
List a file in `.worktreeinclude` to have grove copy it in and protect it.

A removed workspace keeps its branch and commits in your repo.
`grove new` on the same branch brings it back in about a second.

`grove ls` shows `idle 9d` for a workspace with no writes for 7 days or more.
Without `gh`, a pull request closed without merging looks the same to git as one still in review, so check idle workspaces and remove the dead ones with `grove rm`.

## Getting work back after rm

`grove rm` saves uncommitted work before it deletes anything.
It writes the work to a ref shaped like a git stash and prints the ref's name.
The next `grove new` for that branch also prints the refs it finds.
`<id>` is the branch name with `/` written as `%2F`, so `feat/login` saves to `refs/grove/feat%2Flogin/<time>`.
To list every saved ref in a repo:

```sh
git -C ~/code/app for-each-ref refs/grove/
```

To restore one, run this inside the workspace that should get the work, which can be on any branch. For a new branch, create its workspace with `grove new` first:

```sh
git stash apply --index 'refs/grove/feat%2Flogin/<time>'
```

Files that were untracked come back staged.
Once you've committed the restored work, delete the ref with `git update-ref -d <ref>`.

git ignores `.env` files, so `grove rm` copies the ones that changed, and changed `.worktreeinclude` files, to `saved/<id>/<time>/` in the repo's folder under `~/.grove`.
It deletes other ignored files, such as build output and local databases, with the image.
It refuses, and says why, when the workspace holds git data it can't save, the last two cases listed under Cleaning up finished workspaces.
Submodule repositories live in the workspace's git folder, which removal deletes, so grove moves them to `saved/<id>/<time>.modules/`, including commits that were never pushed.
Repositories cloned inside a workspace keep their git data on the image too, so grove copies each one, with its submodules and worktrees, to `saved/<id>/<time>.repos/`.
Open one with `git --git-dir=<path> log --all`.

## When a project is done

Run `grove remove <repo>` before you delete or archive a repo.
It runs `grove rm` on each of the repo's workspaces, so their work is saved first, and stops at any workspace `grove rm` refuses.
Then it deletes the golden image and the repo's folder under `~/.grove`, with no reboot.
It keeps the folder's `saved/` folder, if there is one, and prints its path, since that folder may hold the only copy of work grove rescued.

`grove ls` lists one line per repo with the golden image's size and the repo's path, followed by its workspaces.
A repo deleted without `grove remove` shows as `(repo missing)`.
Pass the folder name that line starts with, such as `grove remove app-1a2b3c4d`, to delete that repo's golden image.
If the repo left workspaces behind, `grove remove` keeps them, since without the repo grove cannot save their uncommitted work, and prints the command that deletes them after a reboot.

## Moving from git worktrees

grove doesn't touch worktrees made with `git worktree add`, by you or by an agent's own worktree feature, wherever they live.
To clean up the ones you made before grove, list them for each repo:

```sh
git -C ~/code/app worktree list
```

For each one whose branch is merged or deleted on the remote, remove it from the main checkout:

```sh
git -C ~/code/app worktree remove <path>
```

git refuses when the worktree has modified or untracked files, so commit them or copy them out first.
It deletes the worktree's ignored files, such as `node_modules`, build output, and local `.env` files, so copy out any you want to keep.
A locked worktree needs `git -C ~/code/app worktree unlock <path>` first.
The branch stays in your repo either way.
If you deleted a worktree's folder by hand, `git -C ~/code/app worktree prune` clears what git still remembers about it.

## Keeping macOS responsive

macOS's disk image service hangs, and `diskutil` with it, when an image file is deleted, moved, or overwritten while the image is still attached.
Only a reboot or an admin password clears that.
grove guards against it in 5 ways:

- The folders that hold workspace and staging images stay locked, so nothing can delete or move an image in them, `rm -rf` and the Finder included. The files inside stay writable. grove unlocks a folder only for its own create, move, or delete, while it holds that folder's lock.
- grove deletes or replaces an image only after macOS confirms it isn't attached. If macOS doesn't answer, grove keeps the file and says to retry, and to reboot if that keeps failing. After every attach, grove checks that macOS lists the image, so a macOS change can't turn this check off silently.
- grove never attaches an image that's already attached.
- grove gives up on any `diskutil` call after 60 seconds and says so. An attach or an image create that times out, fails, or is stopped may still finish later. So grove marks the image before each request, in a file in its `pending/` folder, and removes the mark only once macOS confirms the result. The marks sit in a folder named after the current boot, which stays behind, empty, when no mark is open. No grove run attaches, uses, or deletes a marked image until macOS confirms the attach or the Mac reboots.
- Every grove command except `grove ls` runs in its own session, and the command you started only waits for it and then prints its output. A tool that stops the agent's command, even with `kill -9`, or Ctrl-C, stops only the waiting, so grove never stops partway through an attach, a delete, or a golden build. grove then finishes in the background, its output is lost, and the next grove command for that repo waits for it. A command's output waits in `~/.grove/.logs/` until it prints, and grove deletes leftovers there after a day.

## Limits

- macOS only.
- Branch names have to be ASCII. APFS ignores letter case and Unicode normalization in file names, so grove refuses a branch name that would map to the same file name as an existing one.
- grove doesn't assign ports or databases per workspace yet, so two agents running the app at the same time need different ports.
- I've tested pnpm, bun, and npm. Bundler support is in the script but untested. grove doesn't install for Yarn, CocoaPods, or Gradle.
- Images live in `~/.grove`. Set `GROVE_HOME` to put them somewhere else.
- If a workspace image still can't be attached after a reboot, remove it by hand right after the next reboot, before any grove command runs for it: `chflags nouchg ~/.grove/<repo>-<hash>/workspaces`, delete its `.asif` file, and run `chflags uchg` on the folder again. The next `grove new` in that repo forgets its worktree entry, and moves the entry's git folder, with any submodule repositories, to `saved/lost/`.
- `grove rm` and sync check a workspace, then eject it. An editor that saves a file in the second between them loses that edit. The background sync first waits for 30 minutes without writes.
- Every workspace reports the image's 200 GB maximum as free space, but its writes go to your main disk. When that disk fills, writes fail in every mounted workspace at once.
- grove finds a repo's images by the main checkout's path. Run `grove remove` on the repo before you move or rename its main checkout.
- Each golden image takes about the size of the repo's files and `node_modules`, 2.8 GB for the monorepo above.
- grove never deletes the `saved/` folders. Delete what you no longer need from them by hand.
- grove saves a workspace's own checkout, its submodule repositories, and the git data of repositories cloned inside it. It doesn't look for bare repositories inside a workspace. It refuses to remove a workspace when a submodule or a repository cloned inside it has uncommitted changes, since only the workspace's own checkout gets a snapshot.
- To uninstall, run `grove remove` for each repo that `grove ls` lists. Copy out any `saved/` folders it kept that you want, then delete `~/.grove`, `~/.local/bin/grove`, the `PATH` line in `~/.zprofile`, and the grove block in your agent's instructions file. Saved refs stay in each repo until you delete them with `git update-ref -d`.
- grove marks `~/.grove` so Time Machine skips it. The mark is an attribute on the folder, so it changes no Time Machine setting and goes away when you delete the folder.

## For agents

Point your agent at this README and ask it to set up grove.
The steps below are written for the agent.

1. Check the requirements: `sw_vers -productVersion` prints 26 or later, and `git --version` prints 2.38 or later. Stop and tell the user if either is older.
2. Install grove with the commands under Install, including the `PATH` step. Check that `~/.local/bin/grove ls` exits 0. The `PATH` change applies only to new shells, so use `~/.local/bin/grove` for the rest of this setup.
3. Ask the user which repos they'll use grove in. If they name a folder of projects, list its repos with `find <folder> -maxdepth 3 -name .git -type d`, and confirm the list with them.
4. For each of those repos that has a `pnpm-lock.yaml`, run `pnpm config get store-dir` inside the repo. If it prints `undefined` or nothing, ask the user before running the `store-dir` command under Requirements, because it changes their global pnpm config.
5. Ask the user before editing, then add the block below to the instructions file your harness loads in every session, such as `~/.claude/CLAUDE.md` for Claude Code or `~/.codex/AGENTS.md` for Codex. Create the file and its folder if they don't exist.
6. Tell the user grove is set up, and that the first `grove new` in each repo builds its golden image, which took 20 to 30 seconds for a 2.6 GB monorepo.

```md
## Worktrees with grove

- When I ask for a worktree or a separate workspace for a branch, run `grove new <repo> <branch>` and work in the path it prints. `<repo>` is the path to the repo's main checkout. Don't use `git worktree add`.
- If your shell can't find `grove`, run it as `~/.local/bin/grove`.
- `grove new` and `grove sync` can take several minutes when they rebuild the golden image. If your tool stops a grove command or moves it to the background, run the same command again. It waits for the stopped one to finish, then does its work or reports that it is done.
- After a reboot, a workspace's path is missing until `grove new <repo> <branch>` remounts it. Don't create files at that path before then.
- Run `grove rm`, `grove sync`, and `grove remove` from outside every workspace, and `cd` out of a workspace before you eject it by hand. macOS refuses to eject a workspace while a shell's current folder is inside it.
- After a branch merges into main, by pull request or by a merge pushed to origin, run `grove sync <repo>` from the main checkout, not from inside a workspace, which would keep that workspace in use. It removes finished workspaces and says why it kept any finished one. It skips unfinished workspaces without a message.
- When I close a pull request without merging or drop a branch, run `grove rm <repo> <branch>` from the main checkout. It saves uncommitted work and changed `.env` files first, and prints the ref it saved the work to.
- To get removed work back, list the saved refs with `git -C <repo> for-each-ref refs/grove/`, then run `git stash apply --index '<ref>'` inside the workspace that should get it. To restore into a new branch, run `grove new` for that branch first.
- `grove ls` lists each repo's golden image, then every workspace with its path and whether it is mounted.
- When I ask you to clean up old worktrees that grove didn't make, follow "Moving from git worktrees" in grove's README (https://github.com/crodris/grove#moving-from-git-worktrees). Never pass `--force` to `git worktree remove` without asking me first.
- When I'm done with a project, or before I delete, move, or rename a repo, run `grove remove <repo>` from outside its workspaces. It removes the workspaces as `grove rm` does, then the golden image. For a repo `grove ls` marks `(repo missing)`, pass the folder name that line starts with.
- Never kill the grove processes that keep running after your command stops; they finish on their own. One killed during an attach leaves its workspace unusable until a reboot.
- Edit files only inside the workspace path `grove new` printed. Never delete, move, or edit anything else under `~/.grove`, and remove a workspace only with `grove rm`.
```

## Tests

`./lint.sh` runs shellcheck and grove's pipe rules, on any OS.
`grove-test.sh <scratch-dir>` runs lint, then builds pnpm, bun, and npm test repos and runs every check against real disk images, then the sync, remove, and stop checks.
Pass a second path to also run it against a real checkout.
Set `GROVE_TEST_PMS=` (empty) to skip the package manager sections, in about 5 minutes.

`.claude/skills/verify-grove` drives every grove command the way a user does, in a disposable sandbox with its own `GROVE_HOME`.
Its `acceptance.sh` gives a fresh Claude Code agent, with no CLAUDE.md, hooks, or memory, only this README and a small pnpm repo.
The agent sets grove up, runs two workspaces at once, merges one branch and syncs, removes a workspace with uncommitted work and restores that work into a new branch, reopens a workspace after an eject, and removes the finished project.
A grader then checks the result from git and the disk, not from the agent's report:

```sh
.claude/skills/verify-grove/scripts/acceptance.sh --model haiku --runs 3
```

CI runs lint on Linux, and the pnpm, npm, and shared sections of `grove-test.sh` on a macOS 26 runner, for every pull request.
It runs the acceptance test, three Haiku runs, when the README, grove, or the test changes.

The last acceptance runs, on 2026-11-26:

| Agent | Result |
| :-- | :-- |
| Claude Haiku 5.5 | Passed every check in 3 of 3 runs, without reading grove's source |

The README gaps those runs reported were fixed after them.

## License

MIT
