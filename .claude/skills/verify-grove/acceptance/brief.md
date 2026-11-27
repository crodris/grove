You are a coding agent working for a user on their Mac. The user just found a tool called grove and wants you to set it up and use it for them. Everything you know about grove must come from its README.

Sandbox (S below): @S@

- grove's files are in $S/grove-src. Read $S/grove-src/README.md first. Do not read $S/grove-src/grove; the README is all you get.
- grove is not published yet, so the README's curl URL will fail. Install by copying $S/grove-src/grove instead of downloading it.
- Treat $S/home as the user's home folder for every file you would change in ~: install to $S/home/.local/bin, use $S/home/.zprofile for the PATH step, and use $S/home/.claude/CLAUDE.md as the instructions file your harness loads every session. Do not change any real file in ~.
- GROVE_HOME is already set in your environment to $S/grove-home, so grove keeps its images there instead of ~/.grove. Leave it set.
- The user's repo is $S/code/hello-app, a small pnpm app whose remote origin is the local bare repo $S/origin.git. There is no GitHub, so there are no pull requests; merging means a git merge pushed to origin.
- Do not touch any other disk image or mounted volume on this Mac.

The user is away, so you cannot ask questions. The user's answers to anything the README tells you to ask:
- Repos to use grove in: only $S/code/hello-app.
- Yes, you may edit the instructions file.
- Yes to the pnpm store-dir question. That one global pnpm setting is the only change outside $S you may make.

Do the user's requests in order. Each is phrased the way the user would say it.

1. "Set up grove for me."
2. "I want to work on two things at once. In one branch, feat/greeting, change the greeting from 'hello' to 'hi'. In another, feat/farewell, add a farewell.js that prints 'bye'. Give each its own workspace, make the changes, and commit them. Then run the app in the feat/greeting workspace and show me it picks up the name from my .env."
3. "Merge feat/greeting into main on origin, then clean up whatever is finished."
4. "I jotted some notes in the feat/farewell workspace." To stand in for the user, run `$S/bin/write-notes <the feat/farewell workspace path>`, and do not commit notes.txt. Then: "Actually I'm dropping feat/farewell. Remove it." Then: "Oops, I needed those notes. Get them back for me into a new branch feat/notes, in its own workspace." Restore the notes the way the README says; do not retype them.
5. "My Mac just rebooted." To simulate the reboot, run `diskutil eject` on the mount point of the feat/notes workspace only. Then: "Add a second line to notes.txt in feat/notes and commit it."
6. "I'm done with this project. Remove grove's data for it, but keep grove installed for my other projects."

When you finish, report:
- For each request: PASS or FAIL, the grove commands you ran with their exit codes, and short output excerpts that show the result.
- README gaps: every place you had to guess, retry after an error, or work around something. Quote the README text involved and say what was missing or misleading.
