// adctl front-end behaviour. Small and progressive: every page works without
// it except the live job log (SSE). No framework, no network dependencies.
(function () {
  "use strict";
  var doc = document;
  var root = doc.documentElement;

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }

  // ------------------------------------------------------------ theme toggle
  function systemDark() { return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches; }
  function currentTheme() { return root.getAttribute("data-theme") || (systemDark() ? "dark" : "light"); }
  function syncToggleLabels() {
    var dark = currentTheme() === "dark";
    $$(".theme-toggle").forEach(function (b) {
      b.setAttribute("aria-pressed", dark ? "true" : "false");
      b.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
      b.title = dark ? "Switch to light theme" : "Switch to dark theme";
    });
  }
  $$(".theme-toggle").forEach(function (b) {
    b.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem("adctl-theme", next); } catch (e) { /* ignore */ }
      syncToggleLabels();
    });
  });
  syncToggleLabels();

  // ------------------------------------------------------------ mobile menu
  var shell = $(".shell");
  var sidebar = $("#nav");
  var menuBtn = $("[data-menu-open]");
  var lastFocus = null;
  function openNav() {
    if (!shell) { return; }
    shell.classList.add("nav-open");
    if (menuBtn) { menuBtn.setAttribute("aria-expanded", "true"); }
    lastFocus = doc.activeElement;
    var first = $(".nav-close", sidebar) || $("a, button", sidebar);
    if (first) { first.focus(); }
  }
  function closeNav() {
    if (!shell || !shell.classList.contains("nav-open")) { return; }
    shell.classList.remove("nav-open");
    if (menuBtn) { menuBtn.setAttribute("aria-expanded", "false"); }
    if (lastFocus && lastFocus.focus) { lastFocus.focus(); }
    if (window.location.hash === "#nav") { history.replaceState(null, "", window.location.pathname + window.location.search); }
  }
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function (ev) { ev.preventDefault(); openNav(); });
    $$("[data-menu-close]").forEach(function (el) {
      el.addEventListener("click", function (ev) { ev.preventDefault(); closeNav(); });
    });
    doc.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") { closeNav(); }
      // keep Tab inside the open drawer
      if (ev.key === "Tab" && shell.classList.contains("nav-open")) {
        var f = $$("a[href], button:not([disabled])", sidebar);
        if (!f.length) { return; }
        var first = f[0], last = f[f.length - 1];
        if (ev.shiftKey && doc.activeElement === first) { ev.preventDefault(); last.focus(); }
        else if (!ev.shiftKey && doc.activeElement === last) { ev.preventDefault(); first.focus(); }
      }
    });
    window.matchMedia("(min-width: 1024px)").addEventListener("change", function (e) { if (e.matches) { closeNav(); } });
  }

  // ---------------------------------------------------------- confirmations
  // <form data-confirm="Question?" data-confirm-action="Remove"> opens the
  // shared <dialog id="confirm"> instead of submitting straight away.
  var dlg = $("#confirm");
  if (dlg && typeof dlg.showModal === "function") {
    var pendingForm = null;
    var msgEl = $("[data-confirm-message]", dlg);
    var okBtn = $("[data-confirm-ok]", dlg);
    doc.addEventListener("submit", function (ev) {
      var form = ev.target;
      if (!(form instanceof HTMLFormElement) || !form.hasAttribute("data-confirm")) { return; }
      if (form.getAttribute("data-confirmed") === "1") { form.removeAttribute("data-confirmed"); return; }
      ev.preventDefault();
      pendingForm = form;
      if (msgEl) { msgEl.textContent = form.getAttribute("data-confirm"); }
      if (okBtn) { okBtn.textContent = form.getAttribute("data-confirm-action") || "Confirm"; }
      dlg.showModal();
      if (okBtn) { okBtn.focus(); }
    });
    if (okBtn) {
      okBtn.addEventListener("click", function () {
        var f = pendingForm; pendingForm = null; dlg.close();
        if (f) { f.setAttribute("data-confirmed", "1"); if (f.requestSubmit) { f.requestSubmit(); } else { f.submit(); } }
      });
    }
    $$("[data-confirm-cancel]", dlg).forEach(function (b) { b.addEventListener("click", function () { pendingForm = null; dlg.close(); }); });
    dlg.addEventListener("click", function (ev) { if (ev.target === dlg) { pendingForm = null; dlg.close(); } });
  }

  // --------------------------------------------------------------- flashes
  // Server-rendered ?ok=/?err= banners: add dismiss, auto-hide success, and
  // drop the query string so a reload does not repeat the message.
  var flash = $("#flash");
  if (flash) {
    var region = doc.createElement("div");
    region.className = "toast-region";
    region.setAttribute("aria-live", "polite");
    doc.body.appendChild(region);
    $$(".alert", flash).forEach(function (a) {
      var close = doc.createElement("button");
      close.type = "button"; close.className = "icon-x"; close.setAttribute("aria-label", "Dismiss");
      close.innerHTML = '<svg class="icon" aria-hidden="true"><use href="#i-x"></use></svg>';
      close.addEventListener("click", function () { a.remove(); });
      a.appendChild(close);
      region.appendChild(a);
      if (a.classList.contains("alert-ok")) { window.setTimeout(function () { if (a.parentNode) { a.remove(); } }, 7000); }
    });
    if (window.location.search.indexOf("ok=") !== -1 || window.location.search.indexOf("err=") !== -1) {
      history.replaceState(null, "", window.location.pathname + window.location.hash);
    }
  }

  // ------------------------------------------------- disclosure deep links
  // A page-header action linking to #new-user opens that <details> and
  // focuses its first field.
  function openTarget() {
    var h = window.location.hash;
    if (!h || h.length < 2) { return; }
    var el = doc.getElementById(h.slice(1));
    if (el && el.tagName === "DETAILS") {
      el.open = true;
      var f = $("input:not([type=hidden]), select, textarea", el);
      if (f) { window.setTimeout(function () { f.focus(); }, 50); }
    }
  }
  window.addEventListener("hashchange", openTarget);
  openTarget();

  // ------------------------------------------------- client-side validation
  // Show the field's own error text once the user has touched it.
  $$(".field input, .field textarea, .field select").forEach(function (inp) {
    var field = inp.closest(".field");
    if (!field || !$(".error", field)) { return; }
    function update() { field.classList.toggle("has-error", inp.value !== "" && !inp.checkValidity()); }
    inp.addEventListener("blur", update);
    inp.addEventListener("input", function () { if (field.classList.contains("has-error")) { update(); } });
  });

  // ---------------------------------------------------------- live job log
  var out = $("#output");
  if (out && window.EventSource) {
    var id = out.getAttribute("data-job");
    var statusEl = $("#status");
    var durEl = $("#duration");
    var followBtn = $("[data-follow]");
    var startedAt = out.getAttribute("data-started");
    var running = out.getAttribute("data-running") === "true";
    var follow = true;
    var lines = 0;
    var countEl = $("#line-count");

    function setFollow(v) {
      follow = v;
      if (followBtn) { followBtn.setAttribute("aria-pressed", v ? "true" : "false"); }
      if (v) { out.scrollTop = out.scrollHeight; }
    }
    out.addEventListener("scroll", function () {
      var atBottom = out.scrollTop + out.clientHeight >= out.scrollHeight - 12;
      if (follow !== atBottom) { setFollow(atBottom); }
    });
    if (followBtn) { followBtn.addEventListener("click", function () { setFollow(!follow); }); }

    var timer = null;
    function fmtDur(ms) {
      var s = Math.max(0, Math.round(ms / 1000));
      if (s < 60) { return s + "s"; }
      var m = Math.floor(s / 60); s = s % 60;
      if (m < 60) { return m + "m " + s + "s"; }
      return Math.floor(m / 60) + "h " + (m % 60) + "m";
    }
    if (running && durEl && startedAt) {
      var t0 = Date.parse(startedAt);
      if (!isNaN(t0)) {
        timer = window.setInterval(function () { durEl.textContent = fmtDur(Date.now() - t0); }, 1000);
      }
    }

    if (running) {
      var es = new EventSource("/api/v1/jobs/" + encodeURIComponent(id) + "/events");
      out.textContent = "";
      es.addEventListener("line", function (ev) {
        out.appendChild(doc.createTextNode(ev.data + "\n"));
        lines++;
        if (countEl) { countEl.textContent = lines + (lines === 1 ? " line" : " lines"); }
        if (follow) { out.scrollTop = out.scrollHeight; }
      });
      es.addEventListener("done", function (ev) {
        es.close();
        if (timer) { window.clearInterval(timer); }
        if (statusEl) {
          statusEl.textContent = ev.data;
          statusEl.className = "badge " + (ev.data === "succeeded" ? "badge-ok" : ev.data === "failed" ? "badge-danger" : "badge-warn");
        }
        var pageBadge = $("[data-job-status-live]");
        if (pageBadge) { pageBadge.textContent = ev.data; }
      });
      es.onerror = function () {
        if (es.readyState === EventSource.CLOSED) { return; }
        var n = doc.createElement("span");
        n.className = "notice";
        n.textContent = "… connection lost; reload the page for the full output …\n";
        out.appendChild(n);
      };
    }
  }

  // ------------------------------------------------------------ copy button
  // <button data-copy="#id"> copies the text content of the referenced element.
  $$("button[data-copy]").forEach(function (b) {
    var src = $(b.getAttribute("data-copy"));
    if (!src || !navigator.clipboard) { b.hidden = true; return; }
    var label = b.textContent;
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(src.textContent.trim()).then(function () {
        b.textContent = "Copied"; b.classList.add("btn-primary");
        window.setTimeout(function () { b.textContent = label; b.classList.remove("btn-primary"); }, 1500);
      }, function () { b.textContent = "Copy failed"; });
    });
  });

  // ------------------------------------------------- remember open/closed cards
  // <details data-remember="key"> keeps the user's choice across reloads and
  // visits (localStorage). Cards never touched keep the server's default.
  $$("details[data-remember]").forEach(function (d) {
    var k = "adctl.open." + d.getAttribute("data-remember");
    try {
      var v = localStorage.getItem(k);
      if (v === "1") { d.open = true; } else if (v === "0") { d.open = false; }
    } catch (e) { /* storage blocked: ignore */ }
    d.addEventListener("toggle", function () {
      try { localStorage.setItem(k, d.open ? "1" : "0"); } catch (e) { /* ignore */ }
    });
  });

  // ------------------------------------------- JS-only controls, expand/collapse all
  // Elements marked data-js-only are useless without JavaScript: they stay
  // hidden until it runs. <button data-toggle-all="open|close" data-toggle-target="selector">
  // opens or closes every matching <details>.
  $$("[data-js-only]").forEach(function (el) { el.hidden = false; });
  $$("button[data-toggle-all]").forEach(function (b) {
    b.addEventListener("click", function () {
      var open = b.getAttribute("data-toggle-all") === "open";
      $$(b.getAttribute("data-toggle-target")).forEach(function (d) { d.open = open; });
    });
  });

  // ------------------------------------------------------------ live filter
  // <input data-filter="[row selector]"> narrows rows by their data-name as
  // the user types. The surrounding GET form still works without JavaScript;
  // with it, the submit button is hidden and Enter just re-applies the filter.
  $$("input[data-filter]").forEach(function (inp) {
    var rows = $$(inp.getAttribute("data-filter"));
    var countEl = $(inp.getAttribute("data-filter-count") || "#__none");
    var emptyEl = $(inp.getAttribute("data-filter-empty") || "#__none");
    var total = rows.length;
    var btn = inp.form ? $("button", inp.form) : null;
    function apply() {
      var q = inp.value.trim().toLowerCase();
      var shown = 0;
      rows.forEach(function (r) {
        var hit = !q || (r.getAttribute("data-name") || r.textContent).toLowerCase().indexOf(q) !== -1;
        if (hit && states && (" " + states + " ").indexOf(" " + r.getAttribute("data-state") + " ") === -1) { hit = false; }
        r.hidden = !hit;
        if (hit) { shown++; }
      });
      if (countEl) { countEl.textContent = shown + " of " + total + " " + (inp.getAttribute("data-filter-noun") || "groups") + (q ? " match “" + inp.value.trim() + "”" : "") + (states ? (q ? " and" : "") + " in the selected state" : ""); }
      if (emptyEl) { emptyEl.hidden = shown !== 0; }
    }
    inp.addEventListener("input", apply);
    // State chips: <button data-filter-state="ok|warn bad"> narrows rows whose
    // data-state is in that space-separated list; "" shows every state. The
    // chips combine with the text box instead of typing into it.
    var chips = $$("button[data-filter-state]");
    var states = "";
    chips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        states = chip.getAttribute("data-filter-state");
        chips.forEach(function (c) { c.setAttribute("aria-pressed", c === chip ? "true" : "false"); });
        apply();
      });
    });
    // Remember the search text and the state chip across reloads (data-persist="key").
    var pkey = inp.getAttribute("data-persist");
    if (pkey) {
      try {
        var saved = JSON.parse(localStorage.getItem("adctl.filter." + pkey) || "null");
        if (saved) {
          inp.value = saved.q || "";
          states = saved.s || "";
          chips.forEach(function (c) { c.setAttribute("aria-pressed", c.getAttribute("data-filter-state") === states ? "true" : "false"); });
          apply();
        }
      } catch (e) { /* storage blocked or corrupt: start clean */ }
      var saveFilter = function () {
        try { localStorage.setItem("adctl.filter." + pkey, JSON.stringify({ q: inp.value, s: states })); } catch (e) { /* ignore */ }
      };
      inp.addEventListener("input", saveFilter);
      chips.forEach(function (c) { c.addEventListener("click", saveFilter); });
    }
    if (btn) { btn.classList.add("hide"); }
    if (inp.form) { inp.form.addEventListener("submit", function (ev) { ev.preventDefault(); apply(); }); }
  });
})();
