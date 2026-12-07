(function () {
  "use strict";
  if (window.__omeTvBridge) return;
  window.__omeTvBridge = true;
  var API = "http://127.0.0.1:8799";
  window.addEventListener("__ometv_tracker__", function (ev) {
    var msg;
    try { msg = JSON.parse(ev.detail); } catch (e) { return; }
    if (!msg || !msg.path) return;
    try {
      fetch(API + msg.path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(msg.body || {}),
        keepalive: true
      }).catch(function () {});
    } catch (e) {}
  }, true);
})();
