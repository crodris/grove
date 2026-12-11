const SCENES = {
  new: {
    caption: "example output · slot 1 (PORT=3001)",
    activeNode: 0,
    lines: [
      { cls: "t-cmd", prompt: true, text: 'wt="$(grove new feat/login)" && cd "$wt"' },
      { cls: "t-dim", text: "# quiet on success: prints only the worktree path" },
      { cls: "t-cmd", prompt: true, text: "grove ports" },
      { cls: "t-ok", text: "GROVE_SLOT=1" },
      { cls: "t-ok", text: "PORT=3001" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove run -- pnpm dev" },
      { cls: "t-path", text: "Ready on http://localhost:3001" },
    ],
  },
  ls: {
    caption: "example output · 3 linked worktrees",
    activeNode: 1,
    lines: [
      { cls: "t-cmd", prompt: true, text: "grove ls" },
      { cls: "t-dim", text: "BRANCH     ORIGIN STATUS SLOT PORTS     PATH" },
      { cls: "t-ok", text: "main       manual clean  0    PORT=3000 ~/my-app" },
      { cls: "t-path", text: "feat/login grove  dirty  1    PORT=3001 ~/my-app-worktrees/feat-login" },
      { cls: "t-path", text: "fix/oauth  cursor clean  2    PORT=3002 ~/.cursor/worktrees/fix-oauth" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove sync --dry-run" },
      { cls: "t-ok", text: "would remove: ~/.cursor/worktrees/fix-oauth (PR-confirmed merge)" },
    ],
  },
  rm: {
    caption: "example output · rescue saved before removal",
    activeNode: 2,
    lines: [
      { cls: "t-cmd", prompt: true, text: "grove rm feat/login" },
      { cls: "t-ok", text: "Removed worktree ~/my-app-worktrees/feat-login" },
      { cls: "t-ok", text: "Saved rescue snapshot: 20261209T224601Z-2476-a0783e" },
      { cls: "t-dim", text: "" },
      { cls: "t-cmd", prompt: true, text: "grove restore --apply 20261209T224601Z-2476-a0783e" },
      { cls: "t-path", text: "Restored worktree: ~/my-app-worktrees/feat-login-restored-a0783e" },
      { cls: "t-dim", text: "grove: hint: run `grove hydrate` inside the restored worktree" },
    ],
  },
  pr: {
    caption: "example output · untrusted fork PR (no secrets)",
    activeNode: 1,
    lines: [
      { cls: "t-cmd", prompt: true, text: "git fetch origin +pull/99/head:refs/remotes/origin/pr/99 && \\" },
      { cls: "t-cmd", text: '  wt="$(grove new "pr-99-$(git rev-parse --short=8 origin/pr/99)" origin/pr/99)" && cd "$wt"' },
      { cls: "t-warn", text: "# source review only: hooks disabled, secrets & auto-install skipped" },
      { cls: "t-cmd", prompt: true, text: "grove ports" },
      { cls: "t-ok", text: "GROVE_SLOT=2" },
      { cls: "t-ok", text: "PORT=3002" },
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

  scene.lines.forEach((line, i) => {
    const span = document.createElement("span");
    span.className = `term-line ${line.cls}`;
    span.style.setProperty("--i", String(i));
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
  });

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
  const panel = document.getElementById("terminal-output");
  if (!tabs.length || !panel) return;

  function selectTab(tab) {
    tabs.forEach((t) => {
      const isSelected = t === tab;
      t.setAttribute("aria-selected", String(isSelected));
      t.tabIndex = isSelected ? 0 : -1;
    });
    panel.setAttribute("aria-labelledby", tab.id);
    // The longer first-load delay applies only to the scene printed with the hero entrance.
    delete panel.dataset.intro;
    renderScene(tab.dataset.scene);
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (event) => {
      let nextIndex = null;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = tabs.length - 1;

      if (nextIndex !== null) {
        event.preventDefault();
        tabs[nextIndex].focus();
        selectTab(tabs[nextIndex]);
      }
    });
  });

  renderScene("new");
}

function initCopy() {
  const btn = document.getElementById("copy-install");
  const label = document.getElementById("copy-label");
  const status = document.getElementById("copy-status");
  const codeEl = document.querySelector("#install-code code");
  const cmd = "cargo install --git https://github.com/crodris/grove --locked";
  if (!btn || !label) return;

  let timer;
  function resetLabel() {
    clearTimeout(timer);
    timer = setTimeout(() => {
      btn.dataset.copied = "false";
      label.textContent = "Copy";
    }, 1800);
  }

  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      btn.dataset.copied = "true";
      label.textContent = "Copied";
      if (status) status.textContent = "Install command copied to clipboard.";
      resetLabel();
    } catch {
      if (codeEl && window.getSelection) {
        const range = document.createRange();
        range.selectNodeContents(codeEl);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      label.textContent = "Selected";
      if (status) status.textContent = "Command selected. Use Ctrl+C or Cmd+C to copy.";
      resetLabel();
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
    btn.setAttribute(
      "aria-label",
      theme === "dark" ? "Switch to light mode" : "Switch to dark mode"
    );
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

  // Holds the visitor's explicit choice even when localStorage is blocked,
  // so an OS theme change does not override a toggle made this visit.
  let chosen = saved;
  applyTheme(chosen || (media.matches ? "dark" : "light"), false);

  const btn = document.getElementById("theme-toggle");
  if (btn) {
    btn.addEventListener("click", () => {
      const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
      chosen = current === "dark" ? "light" : "dark";
      applyTheme(chosen, true);
    });
  }

  media.addEventListener("change", (event) => {
    if (chosen) return;
    applyTheme(event.matches ? "dark" : "light", false);
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initTabs();
  initCopy();
});
