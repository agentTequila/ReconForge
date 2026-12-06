(function () {
  "use strict";
  var frag = new URLSearchParams(location.hash.slice(1));
  var token = frag.get("t") || sessionStorage.getItem("rf-token") || "";
  if (token) sessionStorage.setItem("rf-token", token);
  var themeSel = document.getElementById("theme");
  var saved = localStorage.getItem("rf-theme");
  if (saved) { document.documentElement.setAttribute("data-theme", saved); themeSel.value = saved; }
  themeSel.addEventListener("change", function () {
    document.documentElement.setAttribute("data-theme", themeSel.value);
    localStorage.setItem("rf-theme", themeSel.value);
  });

  function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({}, opts.headers, { "X-ReconForge-Token": token });
    return fetch(path, opts);
  }
  function log(msg) {
    var el = document.getElementById("log");
    el.textContent += msg + "\n";
    el.scrollTop = el.scrollHeight;
  }

  api("/api/doctor").then(function (r) { return r.json(); }).then(function (d) {
    var missing = d.missing || [];
    document.getElementById("health").textContent =
      "tools " + (Object.keys(d.tools).length - missing.length) + "/" +
      Object.keys(d.tools).length + " · python " + d.python +
      (missing.length ? " · missing: " + missing.join(", ") : "");
  }).catch(function () {
    document.getElementById("health").textContent = "server unreachable";
  });

  api("/api/presets").then(function (r) { return r.json(); }).then(function (d) {
    var sel = document.getElementById("preset");
    sel.innerHTML = "";
    (d.presets || []).forEach(function (p) {
      var o = document.createElement("option");
      o.value = p.name; o.textContent = p.name;
      sel.appendChild(o);
    });
  });

  var currentJobs = [];
  document.getElementById("launch").addEventListener("click", function () {
    var targets = document.getElementById("targets").value.split("\n")
      .map(function (s) { return s.trim(); }).filter(Boolean);
    if (!targets.length) { log("! no targets"); return; }
    var body = {
      targets: targets,
      presets: [document.getElementById("preset").value],
      scope_yaml: document.getElementById("scope").value || null,
      confirm_active: document.getElementById("confirm-active").checked,
      ai: document.getElementById("ai").checked,
      provider: "auto"
    };
    api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(body) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d.detail) { log("! " + d.detail); return; }
        currentJobs = d.jobs || [];
        document.getElementById("cancel").disabled = !currentJobs.length;
        document.getElementById("job-status").textContent = "jobs: " + currentJobs.join(", ");
        currentJobs.forEach(streamJob);
      });
  });

  document.getElementById("cancel").addEventListener("click", function () {
    currentJobs.forEach(function (id) {
      api("/api/scans/" + id + "/cancel", { method: "POST" });
    });
  });

  function streamJob(jobId) {
    api("/api/scans/" + jobId + "/events").then(function (resp) {
      var reader = resp.body.getReader();
      var decoder = new TextDecoder();
      var buf = "";
      function pump() {
        reader.read().then(function (res) {
          if (res.done) return;
          buf += decoder.decode(res.value, { stream: true });
          var lines = buf.split("\n");
          buf = lines.pop();
          lines.forEach(function (line) {
            if (line.indexOf("data:") !== 0) return;
            var ev = JSON.parse(line.slice(5));
            if (ev.type === "finding") log("[>] " + ev.message);
            else if (ev.type === "log") log("    " + ev.message);
            else if (ev.type === "module_finished")
              log(ev.module_id + " [" + ev.status + "] " + (ev.duration_s || 0) + "s");
            else if (ev.type === "recon_event")
              log("  " + ev.event.type + " " + ev.event.data);
            else if (ev.type === "job_finished") {
              log("== job " + jobId + " " + ev.status + " (scan " + ev.scan_id + ")");
              document.getElementById("cancel").disabled = true;
            } else if (ev.type === "job_error") log("! " + ev.error);
          });
          pump();
        });
      }
      pump();
    });
  }
})();
