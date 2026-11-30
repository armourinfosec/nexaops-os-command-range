/* OpsRange Academy — progressive enhancements (no inline scripts; CSP script-src 'self'). */
(function () {
  "use strict";

  // Progress bars: width comes from data-pct (inline styles are blocked by the CSP).
  document.querySelectorAll("[data-pct]").forEach(function (el) {
    var pct = parseFloat(el.getAttribute("data-pct")) || 0;
    el.style.width = Math.max(0, Math.min(100, pct)) + "%";
  });

  // Confirmation prompts on destructive buttons.
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("click", function (ev) {
      if (!window.confirm(el.getAttribute("data-confirm"))) { ev.preventDefault(); }
    });
  });

  // ---------------------------------------------------------------- Labs page: filter without reloading.
  var form = document.getElementById("lab-filters");
  var grid = document.getElementById("lab-grid");
  if (form && grid) {
    var cards = Array.prototype.slice.call(grid.querySelectorAll(".lab-card"));
    var chips = Array.prototype.slice.call(form.querySelectorAll(".chip"));
    var difficulty = document.getElementById("f-difficulty");
    var status = document.getElementById("f-status");
    var search = document.getElementById("f-search");
    var empty = document.getElementById("lab-empty");
    var category = (chips.filter(function (c) { return c.classList.contains("on"); })[0] || {}).value || "";

    // The server rendered only the matching labs for a filtered GET; reload the full list once
    // so client-side filtering can widen the selection again.
    var params = new URLSearchParams(window.location.search);
    var serverFiltered = ["category", "difficulty", "status", "q"].some(function (k) { return params.get(k); });

    function apply() {
      var q = (search.value || "").trim().toLowerCase();
      var shown = 0;
      cards.forEach(function (card) {
        var ok = (!category || card.getAttribute("data-category") === category) &&
          (!difficulty.value || card.getAttribute("data-difficulty") === difficulty.value) &&
          (!status.value || card.getAttribute("data-status") === status.value) &&
          (!q || (card.getAttribute("data-search") || "").indexOf(q) !== -1);
        card.classList.toggle("hidden", !ok);
        if (ok) { shown += 1; }
      });
      if (empty) { empty.classList.toggle("hidden", shown !== 0); }
      var next = new URLSearchParams();
      if (category) { next.set("category", category); }
      if (difficulty.value) { next.set("difficulty", difficulty.value); }
      if (status.value) { next.set("status", status.value); }
      if (q) { next.set("q", q); }
      var qs = next.toString();
      window.history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : ""));
    }

    chips.forEach(function (chip) {
      chip.addEventListener("click", function (ev) {
        if (serverFiltered) { return; }  // let the GET fallback load the full list with this filter
        ev.preventDefault();
        category = chip.value || "";
        chips.forEach(function (c) { c.classList.toggle("on", c === chip); });
        apply();
      });
    });
    [difficulty, status].forEach(function (el) {
      el.addEventListener("change", function () { serverFiltered ? form.submit() : apply(); });
    });
    search.addEventListener("input", function () { if (!serverFiltered) { apply(); } });
    form.addEventListener("submit", function (ev) { if (!serverFiltered) { ev.preventDefault(); apply(); } });
  }

  // ---------------------------------------------------------------- Lab page: live completion status.
  var panel = document.getElementById("status");
  if (!panel || !panel.getAttribute("data-status-url")) { return; }
  var url = panel.getAttribute("data-status-url");
  var labels = { not_started: "Not started", in_progress: "In progress", solved: "Solved", unavailable: "Unavailable" };

  function byId(id) { return document.getElementById(id); }
  function text(id, value) { var el = byId(id); if (el) { el.textContent = value; } }
  function when(value) { return value ? String(value).replace("T", " ").replace("+00:00", " UTC") : "—"; }
  function cap(value) { return value ? value.charAt(0).toUpperCase() + value.slice(1) : "—"; }
  function result(kind, title, body) {
    var el = byId("check-result");
    if (!el) { return; }
    el.className = "result " + kind;
    el.textContent = "";
    var t = document.createElement("span"); t.className = "result-title"; t.textContent = title;
    el.appendChild(t); el.appendChild(document.createTextNode(body));
  }

  function render(data) {
    if (!data.deployed) { return; }  // the Windows lab: nothing changes until a probe is deployed
    var badge = byId("progress-badge");
    var st = data.progress_status;
    if (badge && labels[st]) { badge.className = "badge b-" + st; badge.textContent = labels[st]; }
    if (data.solved_at) {
      var solvedAt = byId("solved-at");
      if (solvedAt) { solvedAt.textContent = "Solved " + when(data.solved_at); solvedAt.classList.remove("hidden"); }
    }
    var env = byId("env-state");
    if (env) {
      env.textContent = data.agent_online
        ? "Worker online, running the " + (data.mode || "unknown") + " implementation."
        : "Agent offline: " + (data.error || "the worker did not answer") + ". Is the range running?";
    }
    if (!data.agent_online) {
      result("err", "Agent offline", data.error || "The worker did not answer.");
    } else if (st === "solved") {
      result("ok", "Lab solved", "Now switch to the patched build and replay your payload: it should fail while the feature keeps working.");
    } else if (data.mode === "secure") {
      result("info", "Patched build running", "Completion is not recorded against the secure implementation.");
    } else {
      result("info", "Waiting", "No completion evidence yet. Make the worker do what the objective asks.");
    }
    var log = byId("check-log");
    if (log) {
      var lines = (data.evidence || []).slice(-4).map(function (e) {
        return when(e.at) + "  " + (e.summary || "Evidence") + (e.detail ? " — " + e.detail : "");
      });
      log.textContent = lines.join("\n");
      log.classList.toggle("hidden", lines.length === 0);
    }
    text("agent-mode", cap(data.mode));
    text("agent-ops", (data.operations === null || data.operations === undefined ? "—" : String(data.operations)) + " since reset");
    text("agent-reset", when(data.last_reset_at));
  }

  function poll() {
    if (document.hidden) { return; }
    fetch(url, { headers: { "Accept": "application/json" }, cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (data) { if (data) { render(data); } })
      .catch(function () { /* transient; the next tick retries */ });
  }
  setInterval(poll, 3000);
  document.addEventListener("visibilitychange", poll);
})();
