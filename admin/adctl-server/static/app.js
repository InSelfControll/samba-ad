// adctl: live job output over Server-Sent Events. No framework, no network
// dependencies; the server renders everything else.
(function () {
  "use strict";
  var out = document.getElementById("output");
  if (!out || !window.EventSource) { return; }
  var id = out.getAttribute("data-job");
  var statusEl = document.getElementById("status");
  var es = new EventSource("/api/v1/jobs/" + encodeURIComponent(id) + "/events");
  var follow = true;
  out.addEventListener("scroll", function () {
    follow = out.scrollTop + out.clientHeight >= out.scrollHeight - 8;
  });
  out.textContent = "";
  es.addEventListener("line", function (ev) {
    out.appendChild(document.createTextNode(ev.data + "\n"));
    if (follow) { out.scrollTop = out.scrollHeight; }
  });
  es.addEventListener("done", function (ev) {
    es.close();
    if (statusEl) {
      statusEl.textContent = ev.data;
      statusEl.className = "badge " + (ev.data === "succeeded" ? "ok" : ev.data === "failed" ? "err" : "warn");
    }
  });
  es.onerror = function () {
    if (es.readyState === EventSource.CLOSED) { return; }
    out.appendChild(document.createTextNode("... connection lost; reload the page for the full output ...\n"));
  };
})();
