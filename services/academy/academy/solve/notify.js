/* Solve notification, shared by every lab. Copy this file unchanged; templates/solve-notification.md says how.

   Load it as a plain same-origin script:
     target app (added by the gateway):  <script src="/__solve/notify.js" data-surface="app" defer></script>
     academy (every page, in <head>):     <script src="/__solve/notify.js" data-surface="academy" [data-lab="<id>"] defer></script>

   It listens to /__solve/events and shows a toast and a banner when a lab is solved. In the app it also shows the
   "Solve messages On | Off" pill; in the academy it drives every [data-solve-switch] and [data-solve-desktop]
   control already on the page, changes the tab title while a solve is unseen, and raises a desktop
   notification when the learner allowed it. Everything it draws lives in one shadow root; it never opens a
   dialog and sets every lab title as text. */
(function () {
  "use strict";

  var me = document.currentScript;
  var SURFACE = me && me.getAttribute("data-surface") === "academy" ? "academy" : "app";
  var PAGE_LAB = (me && me.getAttribute("data-lab")) || "";
  var KEY_SEEN = "solve-notify:seen";
  var KEY_CLOSED = "solve-notify:closed";
  var TOAST_MS = 10000;
  var MAX_TOASTS = 4;
  var TITLE_PREFIX = "✓ Solved – ";

  var inApp = true;
  var bannerSolve = null;
  var ui = {};
  var memory = {};

  /* ------------------------------------------------------------------ remembered solves */

  function readList(key) {
    var list = (memory[key] || []).slice();
    try {
      var stored = JSON.parse(window.localStorage.getItem(key) || "[]");
      if (Array.isArray(stored)) {
        stored.forEach(function (id) { if (list.indexOf(id) === -1) list.push(id); });
      }
    } catch (e) { /* storage blocked: keep what this page remembers */ }
    return list;
  }

  function remember(key, id) {
    var list = readList(key);
    if (list.indexOf(id) !== -1) return;
    list.push(id);
    list = list.slice(-200);
    memory[key] = list;
    try { window.localStorage.setItem(key, JSON.stringify(list)); } catch (e) { /* in memory only */ }
  }

  function has(key, id) { return readList(key).indexOf(id) !== -1; }

  function solveId(solve) { return solve.lab + ":" + solve.generation; }

  /* ------------------------------------------------------------------ drawing */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text) node.textContent = text;
    return node;
  }

  function safeUrl(url) {
    return typeof url === "string" && /^https?:\/\//i.test(url) ? url : "";
  }

  function build() {
    var host = el("div");
    host.id = "solve-notify-root";
    host.hidden = true;                                   // until the stylesheet is in
    var root = host.attachShadow({ mode: "open" });
    var css = el("link");
    css.rel = "stylesheet";
    css.href = "/__solve/notify.css";
    css.addEventListener("load", function () { host.hidden = false; });
    root.appendChild(css);

    ui.banner = el("div", "banner");
    ui.banner.setAttribute("role", "status");
    ui.banner.hidden = true;
    ui.banner.appendChild(el("span", "tick", "✓"));
    ui.banner.appendChild(el("strong", "headline", "Congratulations, you solved the lab!"));
    ui.bannerTitle = ui.banner.appendChild(el("span", "lab"));
    ui.bannerLink = ui.banner.appendChild(el("a", "academy", "Academy ↗"));
    ui.bannerLink.target = "_blank";
    ui.bannerLink.rel = "noopener";
    var close = ui.banner.appendChild(el("button", "close", "✕"));
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", function () {
      if (bannerSolve) remember(KEY_CLOSED, solveId(bannerSolve));
      ui.banner.hidden = true;
    });
    root.appendChild(ui.banner);

    ui.toasts = el("div", "toasts");
    ui.toasts.setAttribute("aria-live", "polite");
    root.appendChild(ui.toasts);

    if (SURFACE === "app") {
      ui.pill = el("div", "pill");
      ui.pill.setAttribute("role", "group");
      ui.pill.setAttribute("aria-label", "Solve messages");
      ui.pill.appendChild(el("span", "pill-label", "✓ Solve messages"));
      ui.pillButtons = [true, false].map(function (value) {
        var b = ui.pill.appendChild(el("button", "pill-btn", value ? "On" : "Off"));
        b.type = "button";
        b.addEventListener("click", function () { choose(value); });
        b.solveValue = value;
        return b;
      });
      root.appendChild(ui.pill);
    }
    // The banner sits in the page flow at the very top, pushing the page down while it shows (as PortSwigger's
    // lab header does), so it never covers the app's own top bar. A body laid out as a flex or grid row would
    // turn it into a column, so there it floats over the top instead.
    var bodyStyle = window.getComputedStyle(document.body);
    var flowsDown = (bodyStyle.display.indexOf("flex") === -1 && bodyStyle.display.indexOf("grid") === -1) ||
      bodyStyle.flexDirection.indexOf("column") === 0;
    if (!flowsDown) ui.banner.classList.add("floating");
    document.body.insertBefore(host, document.body.firstChild);
  }

  function showToast(solve) {
    var toast = el("div", "toast");
    toast.setAttribute("role", "status");
    toast.appendChild(el("span", "tick", "✓"));
    toast.appendChild(el("span", "", "Lab solved: "));
    toast.appendChild(el("strong", "", solve.title));
    ui.toasts.appendChild(toast);
    while (ui.toasts.childNodes.length > MAX_TOASTS) ui.toasts.removeChild(ui.toasts.firstChild);
    window.setTimeout(function () { if (toast.parentNode) toast.parentNode.removeChild(toast); }, TOAST_MS);
  }

  function showBanner(solve) {
    // The banner only ever shows the latest solve; one it replaces counts as closed, so a reload never brings
    // an older one back after the learner closed the newer.
    if (bannerSolve && solveId(bannerSolve) !== solveId(solve)) remember(KEY_CLOSED, solveId(bannerSolve));
    bannerSolve = solve;
    ui.bannerTitle.textContent = solve.title;
    var url = safeUrl(solve.academy_url);
    ui.bannerLink.hidden = !url || SURFACE === "academy";
    if (url) ui.bannerLink.href = url;
    ui.banner.hidden = false;
  }

  function clearToasts() {
    while (ui.toasts.firstChild) ui.toasts.removeChild(ui.toasts.firstChild);
  }

  /* ------------------------------------------------------------------ the switch */

  function reflect() {
    (ui.pillButtons || []).forEach(function (b) { b.setAttribute("aria-pressed", String(b.solveValue === inApp)); });
    document.querySelectorAll("[data-solve-switch] [data-solve-value]").forEach(function (b) {
      b.setAttribute("aria-pressed", String((b.getAttribute("data-solve-value") === "on") === inApp));
    });
    if (SURFACE === "app" && !inApp) {
      if (bannerSolve && !ui.banner.hidden) remember(KEY_CLOSED, solveId(bannerSolve));   // Off dismisses it
      ui.banner.hidden = true;
      clearToasts();
    }
  }

  function applySetting(value) {
    inApp = value;
    reflect();
  }

  function choose(value) {
    applySetting(value);
    fetch("/__solve/settings", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ in_app: value })
    }).then(function (r) {
      if (!r.ok) throw new Error("settings " + r.status);
    }).catch(function () {
      fetch("/__solve/settings", { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (s) { if (typeof s.in_app === "boolean") applySetting(s.in_app); })
        .catch(function () { /* the stream's next settings event corrects it */ });
    });
  }

  function wireAcademyControls() {
    document.querySelectorAll("[data-solve-switch] [data-solve-value]").forEach(function (b) {
      b.addEventListener("click", function () { choose(b.getAttribute("data-solve-value") === "on"); });
    });
    document.querySelectorAll("[data-solve-desktop]").forEach(function (b) {
      function label() {
        if (!window.isSecureContext) { b.textContent = "Desktop alerts need 127.0.0.1"; b.disabled = true; return; }
        if (!("Notification" in window)) { b.textContent = "Desktop alerts not supported"; b.disabled = true; return; }
        if (Notification.permission === "granted") { b.textContent = "Desktop alerts on"; b.disabled = true; return; }
        if (Notification.permission === "denied") { b.textContent = "Desktop alerts blocked"; b.disabled = true; return; }
        b.textContent = "Desktop alerts";
      }
      label();
      b.addEventListener("click", function () {
        if (window.isSecureContext && "Notification" in window) {
          Promise.resolve(Notification.requestPermission()).then(label, label);
        }
      });
    });
  }

  /* ------------------------------------------------------------------ the academy tab */

  var baseTitle = document.title;

  function markTabUnseen() {
    if (document.hidden && document.title.indexOf(TITLE_PREFIX) !== 0) {
      baseTitle = document.title;
      document.title = TITLE_PREFIX + baseTitle;
    }
  }

  function desktopNotice(solve) {
    if (!document.hidden || !window.isSecureContext || !("Notification" in window)) return;
    if (Notification.permission !== "granted") return;
    try {
      var n = new Notification("Lab solved", { body: solve.title, tag: solveId(solve) });
      n.onclick = function () { window.focus(); n.close(); };
    } catch (e) { /* some browsers only allow notifications from a service worker */ }
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && document.title.indexOf(TITLE_PREFIX) === 0) document.title = baseTitle;
  });

  /* ------------------------------------------------------------------ solves */

  function onSolved(solve) {
    if (!solve || typeof solve.lab !== "string" || typeof solve.title !== "string") return;
    var id = solveId(solve);
    var fresh = !has(KEY_SEEN, id);
    remember(KEY_SEEN, id);

    if (SURFACE === "app") {
      if (!inApp) { remember(KEY_CLOSED, id); return; }   // dealt with while Off: never pops up later
      if (fresh) showToast(solve);
      if (!has(KEY_CLOSED, id)) showBanner(solve);
      return;
    }
    if (fresh) {
      showToast(solve);
      markTabUnseen();
      desktopNotice(solve);
    }
    if (PAGE_LAB && solve.lab === PAGE_LAB && !has(KEY_CLOSED, id)) showBanner(solve);
  }

  function listen() {
    if (!("EventSource" in window)) return;
    var source = new EventSource("/__solve/events");
    source.addEventListener("settings", function (e) {
      try { var s = JSON.parse(e.data); if (typeof s.in_app === "boolean") applySetting(s.in_app); } catch (err) { /* ignore */ }
    });
    source.addEventListener("solved", function (e) {
      try { onSolved(JSON.parse(e.data)); } catch (err) { /* ignore a malformed event */ }
    });
  }

  function start() {
    build();
    if (SURFACE === "academy") wireAcademyControls();
    reflect();
    listen();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
