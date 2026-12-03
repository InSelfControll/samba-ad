// adctl: apply the saved theme before first paint (loaded synchronously in <head>).
// Values: "light" | "dark" | nothing (follow prefers-color-scheme).
(function () {
  "use strict";
  var root = document.documentElement;
  root.classList.remove("no-js");
  try {
    var t = window.localStorage.getItem("adctl-theme");
    if (t === "light" || t === "dark") { root.setAttribute("data-theme", t); }
  } catch (e) { /* storage unavailable: follow the system */ }
})();
