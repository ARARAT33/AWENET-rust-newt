(() => {
  "use strict";
  const apps = [
    { id: "developer", label: "Developer", sub: "IDE · publish · manage sites", view: "diagnostics", icon: "</>" },
    { id: "nodes", label: "NODE Dashboard", sub: "Nodes · groups · data centres", view: "federation", icon: "N" },
    { id: "messenger", label: "Messenger", sub: "Direct and group messages", view: "messenger", icon: "M" },
    { id: "awenetwork", label: "AWENETwork", sub: "Tasks · contributions · submissions", view: "awenetwork", icon: "⚒" },
    { id: "marketplace", label: "Marketplace", sub: "Products · services · escrow orders", view: "storefront", icon: "◍" },
    { id: "awework", label: "AWEWORK", sub: "Workspace suite · module shell", view: "awework", icon: "W" },
    { id: "onebank", label: "ONEBANK / ONECOIN", sub: "Network economy and ledger", view: "onecoin", icon: "1" },
    { id: "nodesmap", label: "NODESMAP", sub: "Public node and link topology", view: "network", icon: "◎" },
    { id: "browser", label: "Browser", sub: "Web and AWE sites", view: "browser", icon: "◉" },
    { id: "files", label: "Files", sub: "Local and distributed storage", view: "storage", icon: "▣" },
    { id: "communities", label: "Communities", sub: "Groups and channels", view: "communities", icon: "♧" },
    { id: "store", label: "AWEStore", sub: "Apps and packages", view: "store", icon: "◇" },
    { id: "security", label: "Security", sub: "Identity and access", view: "security", icon: "⬡" },
    { id: "admin", label: "ADMIN", sub: "Founder-only administration", view: "founder", icon: "★", admin: true }
  ];

  function init() {
    const actions = document.querySelector(".top-actions");
    if (!actions || document.getElementById("aweAppLauncher")) return;
    const btn = document.createElement("button");
    btn.id = "aweAppLauncher";
    btn.className = "icon-btn awe-launcher-trigger";
    btn.type = "button";
    btn.title = "Open apps";
    btn.setAttribute("aria-label", "Open apps");
    btn.setAttribute("aria-expanded", "false");
    btn.innerHTML = '<span class="awe-launcher-glyph" aria-hidden="true">▦</span>';
    actions.prepend(btn);

    const panel = document.createElement("section");
    panel.id = "aweAppLauncherPanel";
    panel.className = "awe-launcher-panel";
    panel.hidden = true;
    panel.setAttribute("aria-label", "AWENET applications");
    panel.innerHTML = '<div class="awe-launcher-head"><div><b>AWENET Apps</b><small>One network · connected services</small></div><span class="awe-launcher-mark">A</span></div><div class="awe-launcher-grid"></div><div class="awe-launcher-foot">Unavailable integrations are shown honestly and will not simulate actions.</div>';
    document.body.appendChild(panel);

    const grid = panel.querySelector(".awe-launcher-grid");
    for (const app of apps) {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "awe-launcher-app";
      item.dataset.app = app.id;
      item.innerHTML = '<span class="awe-app-icon"></span><span class="awe-app-copy"><b></b><small></small></span><span class="awe-app-arrow" aria-hidden="true">↗</span>';
      item.querySelector(".awe-app-icon").textContent = app.icon;
      item.querySelector(".awe-app-copy b").textContent = app.label;
      item.querySelector(".awe-app-copy small").textContent = app.sub;
      if (app.admin && document.getElementById("navFounder")?.hidden !== false) {
        item.classList.add("is-locked");
        item.querySelector(".awe-app-copy small").textContent = "Locked · sign in with founder access";
      }
      item.addEventListener("click", () => {
        if (app.admin && document.getElementById("navFounder")?.hidden !== false) {
          announce("ADMIN is locked until the Node confirms founder access.");
          return;
        }
        if (!app.view) {
          announce(app.label + " is not connected to a complete backend module yet.");
          return;
        }
        const target = document.querySelector('.sidebar .nav[data-view="' + app.view + '"]');
        if (!target || target.hidden) {
          announce(app.label + " is not available in this build.");
          return;
        }
        target.click();
        close();
      });
      grid.appendChild(item);
    }

    function announce(message) {
      if (typeof window.toast === "function") window.toast(message);
      else {
        const note = document.createElement("div");
        note.className = "awe-launcher-note";
        note.textContent = message;
        document.body.appendChild(note);
        setTimeout(() => note.remove(), 2800);
      }
    }
    function close() {
      panel.hidden = true;
      btn.setAttribute("aria-expanded", "false");
    }
    function toggle() {
      const open = panel.hidden;
      panel.hidden = !open;
      btn.setAttribute("aria-expanded", String(open));
    }
    btn.addEventListener("click", event => { event.stopPropagation(); toggle(); });
    panel.addEventListener("click", event => event.stopPropagation());
    document.addEventListener("click", close);
    document.addEventListener("keydown", event => {
      if (event.key === "Escape") close();
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "j") {
        event.preventDefault();
        toggle();
      }
    });
    window.AWEAppLauncher = { open: toggle, close, apps: apps.map(({id,label,view}) => ({id,label,view})) };
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
})();