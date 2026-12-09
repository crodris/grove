#!/usr/bin/env bash
# Setup of a GitHub Actions self-hosted runner on an always-on Ubuntu machine:
# the box, or the WSL Ubuntu on Chris-PC.
# Run there as: sudo bash .github/runner/setup.sh [owner/repo]
# The runner registers with the machine's host name and the label `box`.
# RUNNER_LABEL gives another machine its own label, so PR_RUNNER below can
# pick it: on Chris-PC, `sudo RUNNER_LABEL=pc bash .github/runner/setup.sh`.
# The repo defaults to crodris/grove. A personal account cannot share a
# runner between repos, so each repo gets its own runner and unit. All of them
# run as the same `gha` user in the same sandbox. The script refuses a public
# repo, since a pull request from a fork could run code here.
# Safe to re-run: it registers the runner once and rewrites the service every
# time, so edits to the limits below apply on the next run (a job running at
# that moment is cancelled by the restart). The name and RUNNER_LABEL apply
# only at that first registration.
#
# In grove, ci.yml sends its PR gates here while the repo variable
# PR_RUNNER names a runner's label. pick-runner.sh sets it to `pc` while
# Chris-PC's runner is online and to `box` otherwise; the box runs it every
# minute. Install that timer on the box as the owner (linger keeps it running
# with nobody logged in, and ~/.local/bin must exist before the login shell
# starts for ~/.profile to put it on PATH):
#   mkdir -p ~/.local/bin ~/.config/systemd/user && sudo loginctl enable-linger "$USER"
#   install -m 755 .github/runner/pick-runner.sh ~/.local/bin/grove-pick-runner
#   printf '[Service]\nType=oneshot\nExecStart=/bin/bash -lc grove-pick-runner\n' \
#     >~/.config/systemd/user/grove-pick-runner.service
#   printf '[Timer]\nOnBootSec=1min\nOnUnitActiveSec=1min\n\n[Install]\nWantedBy=timers.target\n' \
#     >~/.config/systemd/user/grove-pick-runner.timer
#   systemctl --user daemon-reload && systemctl --user enable --now grove-pick-runner.timer
#   gh variable delete PR_RUNNER -R crodris/grove          # back to GitHub-hosted runners; the timer leaves it so
#   gh variable set PR_RUNNER -R crodris/grove --body box  # self-hosted again; the timer then picks pc or box
# A flip applies from the next push or "Re-run all jobs": re-running only
# failed jobs keeps the runner the run's `changes` job already picked.
# Manage the service with `sudo systemctl stop|start|status gha-runner-grove`
# (for another repo, gha-runner-<repo>). Never run the runner's own svc.sh as root:
# its files belong to gha, so it is code a job could have rewritten.
#
# Jobs run as the unprivileged `gha` user inside a sandboxed unit: no login,
# ssh, cron, or at; /home shows only /home/gha; other users' processes, /tmp,
# /dev/shm, the system D-Bus, and under WSL the Windows drives, WSLg, and
# interop are hidden; io_uring and 32-bit system calls are off; IPv4 LAN, the
# tailnet, multicast, and all of IPv6 are blocked by the packet filter.
# Grove's PR gates get no sensitive secrets (ci.yml). This script makes one
# runner per repo, all as gha. Another repo must keep its secrets off
# self-hosted jobs, so the sandbox is the boundary.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
REPO=${1:-crodris/grove}
# Root writes the name into paths and the unit file.
[[ $REPO =~ ^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$ && ${REPO#*/} != .* ]] || { echo "usage: setup.sh [owner/repo]"; exit 1; }
# The owner's gh login (the account that ran sudo) reads the repo and mints the registration token.
OWNER=${SUDO_USER:?run with sudo from the account whose gh is logged in}
RUNNER_NAME=$(hostname)
RUNNER_NAME=${RUNNER_NAME,,}
RUNNER_LABEL=${RUNNER_LABEL:-box}
[[ $RUNNER_LABEL =~ ^[a-z0-9-]+$ ]] || { echo "RUNNER_LABEL must be lowercase letters, digits, and hyphens"; exit 1; }
# WSL's DNS tunneling resolver sits at 10.255.255.254, inside a range the
# packet filter blocks, and it alone gets an exception. Any other resolver in a
# blocked range, such as the WSL NAT gateway or a LAN router, would open every
# port on that host to jobs, so setup stops before it changes anything. The box
# resolves through 127.0.0.53, which the filter never blocks.
DNS_ALLOW=
for ns in $(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf); do
  case $ns in
    127.*) ;;
    10.255.255.254) DNS_ALLOW=$ns/32 ;;
    10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*|169.254.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|*:*)
      echo "resolver $ns is in a range jobs must not reach; use a loopback resolver or WSL's DNS tunneling"
      exit 1 ;;
  esac
done
# Under WSL the sandbox holds only in NAT networking, since in mirrored mode
# 127.0.0.1 reaches Windows, so setup and every start of the unit check it.
# Its WSL paths are hidden without the leading - there, so the unit fails to
# start instead of starting with one left visible. The kernel name marks WSL
# even when interop is turned off, and WSL's own paths mark a custom kernel.
WSL=
WSL_PATHS="-/run/WSL -/dev/dxg -/usr/lib/wsl"
WSL_START_CHECK=
if grep -qi microsoft /proc/sys/kernel/osrelease || [ -e /run/WSL ] || [ -d /usr/lib/wsl ]; then
  WSL=1
  WSLINFO=$(command -v wslinfo) || { echo "wslinfo is missing: update WSL"; exit 1; }
  [ "$("$WSLINFO" --networking-mode)" = nat ] || { echo "WSL must use NAT networking: in mirrored mode jobs reach Windows on 127.0.0.1"; exit 1; }
  WSL_PATHS="/run/WSL /dev/dxg /usr/lib/wsl"
  WSL_START_CHECK="ExecStartPre=+/bin/sh -c '[ \"\$($WSLINFO --networking-mode)\" = nat ]'"
fi
[ "$(sudo -u "$OWNER" -H gh api "repos/$REPO" --jq .private)" = true ] || { echo "$REPO is not private"; exit 1; }
V=2.337.0
SHA=70920811a4f8ad4328818682bca5c6469c1c942fab52448868071d0063816613
# GitHub names ignore case; isolate each repo in its own runner directory and unit.
NAME=${REPO#*/}
NAME=${NAME,,}
D=/home/gha/actions-runner-$NAME
UNIT=gha-runner-$NAME.service
# Two owners' repos with one name share $D; never reuse another repo's runner.
[ ! -f "$D/.runner" ] || grep -qiF "github.com/$REPO\"" "$D/.runner" || { echo "$D belongs to another repo"; exit 1; }

# Hosted runner images ship unzip, libatomic1, jq, and build-essential, while a
# minimal Ubuntu such as WSL's lacks them. The pnpm binary that pnpm/action-setup
# installs links libatomic, CI scripts expect jq, and Rust builds need cc/ld.
dpkg -s unzip libatomic1 jq build-essential >/dev/null 2>&1 || { apt-get update && apt-get install -y unzip libatomic1 jq build-essential; }

# WSL sets its clock from Windows. systemd-timesyncd stepping it as well made
# the clock jump about every 30 s on Chris-PC. Ubuntu's
# systemd-timesyncd.service.d/wsl.conf turns it on to resync after host resume;
# Chris-PC never sleeps on AC, so that resync is given up.
if [ -n "$WSL" ] && systemctl list-unit-files systemd-timesyncd.service >/dev/null 2>&1; then
  systemctl disable --now systemd-timesyncd || echo "WARN could not turn off systemd-timesyncd; WSL's clock may keep stepping"
fi

id gha >/dev/null 2>&1 || useradd --create-home --shell /usr/sbin/nologin gha
usermod --shell /usr/sbin/nologin gha
grep -qx gha /etc/cron.deny 2>/dev/null || echo gha >>/etc/cron.deny
# Only an existing at.deny: without one, at allows root alone, and creating it
# would open at to every other user.
[ ! -f /etc/at.deny ] || grep -qx gha /etc/at.deny || echo gha >>/etc/at.deny
# WSL has no ssh server unless one is installed.
if [ -d /etc/ssh/sshd_config.d ]; then
  echo "DenyUsers gha" >/etc/ssh/sshd_config.d/deny-gha.conf
  systemctl try-reload-or-restart ssh
fi

if [ ! -f "$D/.runner" ]; then
  sudo -u gha mkdir -p "$D"
  cd "$D"
  sudo -u gha curl -fsSL -o runner.tgz "https://github.com/actions/runner/releases/download/v$V/actions-runner-linux-x64-$V.tar.gz"
  echo "$SHA  runner.tgz" | sha256sum -c -
  sudo -u gha tar xzf runner.tgz
  rm -f runner.tgz
  TOKEN=$(sudo -u "$OWNER" -H gh api -X POST "repos/$REPO/actions/runners/registration-token" --jq .token)
  sudo -u gha ./config.sh --unattended --url "https://github.com/$REPO" --token "$TOKEN" \
    --name "$RUNNER_NAME" --labels "$RUNNER_LABEL" --replace
else
  echo "$D is already registered, so its name and label stay; change the label in the repo's runner settings"
fi

cat >/etc/systemd/system/gha.slice <<'EOF'
[Slice]
# Siblings user.slice (the T3 agents) and system.slice weigh 100, so CI gets
# at most about a sixth of CPU and disk time while the agents are busy, and all
# of it when the machine is idle.
CPUWeight=20
IOWeight=20
# One limit for all runners together, so two jobs at once cannot starve the
# agents.
MemoryHigh=7G
MemoryMax=9G
EOF

# The runner updates itself. Its update from 2.337.0 to 2.338.2 on 2026-11-29
# left npm, npx, and corepack in its bundled Node as plain copies of their link
# targets, so npm failed with "Cannot find module '../lib/cli.js'" and
# pnpm/action-setup with it. This hook runs before every job and puts the links
# back. Root owns it, so a job cannot rewrite it.
install -d -m 0755 /usr/local/lib/gha-runner
cat >/usr/local/lib/gha-runner/job-started.sh <<'EOF'
#!/usr/bin/env bash
# Restores the links in the runners' bundled Node that a self-update replaced with plain files.
for bin in /home/gha/actions-runner*/externals*/node*/bin; do
  for link in npm:npm/bin/npm-cli.js npx:npm/bin/npx-cli.js corepack:corepack/dist/corepack.js; do
    name=${link%%:*}
    target=../lib/node_modules/${link#*:}
    if [ -f "$bin/$target" ] && [ ! -L "$bin/$name" ]; then
      ln -sfn "$target" "$bin/$name" && echo "restored $bin/$name -> $target"
    fi
  done
done
exit 0
EOF
chmod 0755 /usr/local/lib/gha-runner/job-started.sh

cat >"/etc/systemd/system/$UNIT" <<EOF
[Unit]
Description=GitHub Actions runner for $REPO
After=network-online.target
Wants=network-online.target

[Service]
User=gha
WorkingDirectory=$D
# bin/runsvc.sh resolves ./externals and ./bin from the working directory.
ExecStart=$D/bin/runsvc.sh
Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/lib/gha-runner/job-started.sh
# Under WSL, refuses to start once its networking left NAT mode.
$WSL_START_CHECK
Slice=gha.slice
Restart=always
KillMode=control-group
TimeoutStopSec=5min
# An out-of-memory kill fails the job, not the whole runner.
OOMPolicy=continue
NoNewPrivileges=yes
PrivateTmp=yes
ProtectProc=invisible
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/gha
ReadWritePaths=/home/gha
TemporaryFileSystem=/dev/shm:mode=1777
PrivateIPC=yes
# The system bus would let a job enable linger and start units outside this sandbox.
InaccessiblePaths=/run/dbus
# Under WSL, /mnt holds the Windows drives, the WSLg display and sound sockets,
# and any drive WSL mounts later, /run/WSL holds the socket that runs Windows
# programs as the Windows user, /dev/dxg is the GPU device into the Windows host
# driver, and /usr/lib/wsl is served by the Windows host. A job sees an empty
# /mnt that keeps only WSL's resolv.conf, which /etc/resolv.conf links to.
TemporaryFileSystem=/mnt:ro
BindReadOnlyPaths=-/mnt/wsl/resolv.conf
InaccessiblePaths=$WSL_PATHS
# io_uring sockets and 32-bit socketcall skip RestrictAddressFamilies, and
# under WSL an AF_VSOCK socket could reach the Windows host. With io_uring off
# (Node and libuv fall back to plain system calls) and only the native ABI, every
# socket meets the families below.
SystemCallArchitectures=native
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register
SystemCallErrorNumber=ENOSYS
# DNS goes through the one resolver IPAddressAllow lets through. On IPv4, the
# LAN ranges, the tailnet (100.64.0.0/10, the other machines and the PC's own
# Windows host), multicast, and broadcast are blocked. All of IPv6 is blocked
# (::/0) because the LAN's global prefix is not a private range.
# RestrictAddressFamilies makes ordinary IPv6 attempts fail at once, so Node
# falls back to IPv4 instead of waiting on dropped packets. Under WSL this
# holds only in NAT networking: in mirrored mode, 127.0.0.1 reaches Windows.
RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK
IPAddressAllow=$DNS_ALLOW
IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4 255.255.255.255/32 ::/0

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable "$UNIT"
systemctl restart "$UNIT"
systemctl --no-pager --lines=0 status "$UNIT"
