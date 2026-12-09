const SCENES = {
  new: {
    caption: "slot 1 active  :3001 / :5174",
    activeNode: 0,
    lines: [
      { cls: "t-cmd", prompt: true, text: 'cd "$(grove new feat/login)"' },
      { cls: "t-dim", text: "grove: pre-trust checkout clean (hooks isolated)" },
      { cls: "t-ok", text: "grove: env sync  .env.local (0600); blocked .env.prod" },
      { cls: "t-ok", text: "grove: ports     slot 1 -> PORT=3001 VITE_PORT=5174" },
      { cls: "t-ok", text: "grove: hydrate   pnpm install --offline (1.4s)" },
      { cls: "t-path", text: "~/code/my-app-worktrees/feat-login" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove run -- pnpm dev" },
      { cls: "t-ok", text: "  VITE ready in 210 ms -> http://localhost:5174/" },
    ],
  },
  ls: {
    caption: "3 active worktrees across 3 harnesses",
    activeNode: 1,
    lines: [
      { cls: "t-cmd", prompt: true, text: "grove ls --size --pr" },
      { cls: "t-dim", text: "BRANCH         ORIGIN  STATE  PORTS      PR     SIZE" },
      { cls: "t-ok", text: "main           main    clean  3000/5173  -      412M" },
      { cls: "t-path", text: "feat/login     claude  dirty  3001/5174  #42    184M" },
      { cls: "t-path", text: "fix/oauth      cursor  clean  3002/5175  merged 179M" },
      { cls: "t-path", text: "feat/billing   t3      clean  3003/5176  #45    191M" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove sync --dry-run" },
      { cls: "t-ok", text: "would prune: fix/oauth (merged, idle 4h, 0 procs)" },
    ],
  },
  rm: {
    caption: "rescue verified before deletion",
    activeNode: 2,
    lines: [
      { cls: "t-cmd", prompt: true, text: "grove rm feat/login" },
      { cls: "t-dim", text: "grove: proc scan   0 open processes inside worktree" },
      { cls: "t-ok", text: "grove: rescue      saved 2026-12-09_feat-login_9f3a" },
      { cls: "t-dim", text: "grove: quarantine  staged atomically, removed tree" },
      { cls: "t-ok", text: "grove: ports       released slot 1 (:3001 / :5174)" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove restore --apply 2026-12-09_feat-login_9f3a" },
      { cls: "t-path", text: "restored -> ~/code/my-app-worktrees/feat-login-rec" },
    ],
  },
  pr: {
    caption: "untrusted fork PR  secret-free slot",
    activeNode: 1,
    lines: [
      { cls: "t-cmd", prompt: true, text: 'cd "$(grove new pr-99 origin/pr/99)"' },
      { cls: "t-warn", text: "grove: untrusted  disabled hooks, fsmonitor, filters" },
      { cls: "t-warn", text: "grove: env sync   skipped all secret files" },
      { cls: "t-warn", text: "grove: hydrate    skipped auto-install pre-trust" },
      { cls: "t-ok", text: "grove: ports      slot 4 -> PORT=3004 VITE_PORT=5177" },
      { cls: "t-path", text: "~/code/my-app-worktrees/pr-99" },
      { cls: "t-dim", text: "" },
      { cls: "t-dim", text: "# non-TTY --trust is always refused" },
    ],
  },
};

function renderScene(key) {
  const scene = SCENES[key];
  if (!scene) return;

  const terminal = document.getElementById("terminal-output");
  const caption = document.getElementById("bus-caption");
  if (!terminal || !caption) return;

  caption.textContent = scene.caption;
  terminal.replaceChildren();

  for (const line of scene.lines) {
    const span = document.createElement("span");
    span.className = `term-line ${line.cls}`;
    if (line.prompt) {
      const p = document.createElement("span");
      p.className = "t-prompt";
      p.textContent = "$";
      span.appendChild(p);
      span.appendChild(document.createTextNode(line.text));
    } else {
      span.textContent = line.text || " ";
    }
    terminal.appendChild(span);
  }

  document.querySelectorAll(".bus-tree").forEach((el, idx) => {
    const active = idx === scene.activeNode || key === "ls";
    el.setAttribute("opacity", active ? "1" : "0.35");
  });
  document.querySelectorAll(".bus-node").forEach((el, idx) => {
    const active = idx === scene.activeNode || key === "ls";
    el.setAttribute("fill", active ? "#32b67a" : "#f4f2ea");
  });
}

function initTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  if (!tabs.length) return;

  function selectTab(tab) {
    tabs.forEach((t) => {
      const isSelected = t === tab;
      t.setAttribute("aria-selected", String(isSelected));
      t.tabIndex = isSelected ? 0 : -1;
    });
    renderScene(tab.dataset.scene);
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (event) => {
      if (event.key === "ArrowRight") {
        event.preventDefault();
        const next = tabs[(index + 1) % tabs.length];
        next.focus();
        selectTab(next);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        const prev = tabs[(index - 1 + tabs.length) % tabs.length];
        prev.focus();
        selectTab(prev);
      }
    });
  });

  renderScene("new");
}

function initCopy() {
  const btn = document.getElementById("copy-install");
  const label = document.getElementById("copy-label");
  const cmd = "cargo install --git https://github.com/crodris/grove --locked";
  if (!btn || !label) return;

  let timer;
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      btn.dataset.copied = "true";
      label.textContent = "Copied";
      clearTimeout(timer);
      timer = setTimeout(() => {
        btn.dataset.copied = "false";
        label.textContent = "Copy";
      }, 1800);
    } catch {
      label.textContent = "Select command";
    }
  });
}

const THEME_KEY = "grove-theme";

function applyTheme(theme, persist) {
  document.documentElement.dataset.theme = theme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.content = theme === "dark" ? "#0b1611" : "#f5f7f5";
  }

  const btn = document.getElementById("theme-toggle");
  if (btn) {
    const nextLabel = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
    btn.setAttribute("aria-label", nextLabel);
    btn.setAttribute("aria-pressed", String(theme === "dark"));
  }

  if (persist) {
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {}
  }
}

function initTheme() {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  let saved = null;
  try {
    const v = localStorage.getItem(THEME_KEY);
    if (v === "dark" || v === "light") saved = v;
  } catch {}

  applyTheme(saved || (media.matches ? "dark" : "light"), false);

  const btn = document.getElementById("theme-toggle");
  if (btn) {
    btn.addEventListener("click", () => {
      const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
      applyTheme(current === "dark" ? "light" : "dark", true);
    });
  }

  media.addEventListener("change", (event) => {
    try {
      const stored = localStorage.getItem(THEME_KEY);
      if (stored === "dark" || stored === "light") return;
    } catch {}
    applyTheme(event.matches ? "dark" : "light", false);
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initTabs();
  initCopy();
});
