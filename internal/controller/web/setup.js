(function () {
  var err = document.getElementById("setup-err");
  var ok = document.getElementById("setup-ok");
  var prevBtn = document.getElementById("setup-prev");
  var nextBtn = document.getElementById("setup-next");
  var skipBtn = document.getElementById("setup-skip");
  var nav = document.getElementById("setup-nav");

  // Optional embedder token; the standalone daemon uses first-claim.
  var setupToken = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("token") || "";
  if (setupToken) window.history.replaceState(null, "", window.location.pathname + window.location.search);
  var step = 1;
  var accountDone = false;
  var adopted = false;
  var arrivalHost = window.location.hostname;
  var arrivalPort = window.location.port || (window.location.protocol === "https:" ? "443" : "80");
  // A direct LAN IP is a valid permanent bind and keeps the dashboard off
  // other interfaces. A proxy hostname/443 is not: bind the backend's own
  // default host/port instead.
  var isIPLiteral = /^\d{1,3}(\.\d{1,3}){3}$/.test(arrivalHost) || arrivalHost.indexOf(":") >= 0;
  var isLoopbackHost = arrivalHost === "localhost" || arrivalHost === "127.0.0.1" || arrivalHost === "::1" || arrivalHost === "[::1]";
  var initialBind = {
    host: isLoopbackHost ? "127.0.0.1" : (isIPLiteral ? arrivalHost : "0.0.0.0"),
    // A proxy hostname/port is the frontend, not the backend blipc binds.
    // Never prefill 80/443: blipc runs unprivileged and cannot bind them.
    port: (!isLoopbackHost && !isIPLiteral)
      ? "8500"
      : ((arrivalPort === "443" || arrivalPort === "80") ? "8500" : arrivalPort)
  };

  function $(id) { return document.getElementById(id); }
  function fail(msg) { err.textContent = msg; err.classList.add("show"); }
  function clear() { err.classList.remove("show"); ok.classList.remove("show"); }
  function note(msg) { ok.textContent = msg; ok.classList.add("show"); }
  function api(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(function (r) {
      if (r.ok) return r.json().catch(function () { return {}; });
      return r.text().then(function (text) { throw new Error(text || "Request failed."); });
    });
  }

  function go(n) {
    step = n;
    clear();
    [1, 2, 3, 4].forEach(function (i) { $("step-" + i).classList.toggle("hidden", i !== n); });
    var dots = document.querySelectorAll("#setup-steps .st");
    dots.forEach(function (d) {
      var s = parseInt(d.getAttribute("data-step"), 10);
      d.classList.toggle("on", s === Math.min(n, 3));
      d.classList.toggle("done", s < Math.min(n, 3) || (n === 4 && s === 3 && adopted) || (n === 4 && s <= 3 && accountDone));
    });
    // Bottom nav per step.
    prevBtn.style.display = (n === 2 || n === 3) ? "" : "none";
    nextBtn.style.display = (n === 2) ? "" : "none";
    skipBtn.style.display = (n === 3 && !adopted) ? "" : "none";
    nav.style.display = (n === 1 || n === 4) ? "none" : "";
    if (n === 2) {
      if ($("bind-host").value === "") $("bind-host").value = initialBind.host;
      if ($("bind-port").value === "") $("bind-port").value = initialBind.port;
    }
  }

  // Step 1: account creation (also signs us in for the later steps).
  $("step-1").addEventListener("submit", function (e) {
    e.preventDefault();
    if (accountDone) { go(2); return; }
    clear();
    var password = $("setup-pass").value;
    var confirm = $("setup-confirm").value;
    if (password !== confirm) { fail("Passwords do not match."); return; }
    var btn = $("setup-btn");
    btn.disabled = true;
    $("setup-label").textContent = "Creating account…";
    api("/api/setup", {
      token: setupToken,
      username: $("setup-user").value.trim(),
      password: password,
      confirm: confirm,
    }).then(function () {
      accountDone = true;
      go(2);
    }).catch(function (e2) {
      fail(e2.message || "Setup failed.");
      btn.disabled = false;
      $("setup-label").textContent = "Create account & continue";
    });
  });

  function joinHostPort(host, port) {
    if (host.indexOf(":") >= 0 && host.charAt(0) !== "[") return "[" + host + "]:" + port;
    return host + ":" + port;
  }

  // Step 2: bind address. Always persist the chosen address: accepting the
  // prefilled arrival host must not leave the shipped 0.0.0.0 wildcard on disk.
  var bindSaved = "";
  function saveBind() {
    bindSaved = "";
    var host = $("bind-host").value.trim();
    var port = $("bind-port").value.trim();
    if (!host) { fail("Interface/host is required."); return Promise.resolve(false); }
    if (!/^\d+$/.test(port) || +port < 1 || +port > 65535) { fail("Port must be 1-65535."); return Promise.resolve(false); }
    nextBtn.disabled = true;
    return api("/api/setup/listen", { listen: joinHostPort(host, port) }).then(function (res) {
      nextBtn.disabled = false;
      bindSaved = res.listen || joinHostPort(host, port);
      return true;
    }).catch(function (e) {
      nextBtn.disabled = false;
      fail(e.message || "Could not save bind address.");
      return false;
    });
  }

  prevBtn.addEventListener("click", function () { if (step > 1) go(step - 1); });
  nextBtn.addEventListener("click", function () {
    if (step !== 2) return;
    clear();
    saveBind().then(function (saved) {
      if (!saved) return;
      go(3);
      if (bindSaved) note("Bind address saved (" + bindSaved + "). Restart the controller to apply it.");
    });
  });
  skipBtn.addEventListener("click", function () { go(4); });

  // Step 3: name + pasted adopt bundle (+ optional Advanced host:port).
  // The server unpacks the bundle into id/URL/code, so this page never
  // decodes anything.
  $("adopt-btn").addEventListener("click", function () {
    clear();
    var id = $("adopt-id").value.trim();
    var claim = $("adopt-claim").value.trim();
    var host = $("adopt-host").value.trim();
    var port = $("adopt-port").value.trim();
    if (!claim) { fail("Paste the adopt code from the blipd host."); return; }
    if (!id) { fail("Give the instance a name to continue."); return; }
    var url = "";
    if (host || port) {
      if (!host || !/^\d+$/.test(port) || +port < 1 || +port > 65535) { fail("Advanced override needs a host and a port 1-65535."); return; }
      url = host + ":" + port; // scheme-less: inherits the bundle scheme server-side
    }
    var btn = $("adopt-btn");
    btn.disabled = true;
    $("adopt-btn-label").textContent = "Adopting…";
    api("/api/instances", {
      id: id,
      url: url,
      claim: claim,
    }).then(function (res) {
      if (!res.adopted) throw new Error("Added, but adoption failed — retry the code or Skip for now.");
      adopted = true;
      btn.disabled = false;
      $("adopt-btn-label").textContent = "Adopt instance";
      note("Adopted " + (res.id || id) + ".");
      go(4);
    }).catch(function (e) {
      btn.disabled = false;
      $("adopt-btn-label").textContent = "Adopt instance";
      fail(e.message || "Adopt failed.");
    });
  });

  // If already configured and authenticated, /setup is the bind editor:
  // skip account creation and load the persisted listen address.
  fetch("/api/setup/listen", { headers: { "Accept": "application/json" } })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (st) {
      if (!st || !st.configured) return;
      accountDone = true;
      if (st.listen) {
        var i = st.listen.lastIndexOf(":");
        if (i > 0) {
          var h = st.listen.slice(0, i);
          var p = st.listen.slice(i + 1);
          if (h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") h = h.slice(1, -1);
          initialBind.host = h;
          initialBind.port = p;
          $("bind-host").value = h;
          $("bind-port").value = p;
        }
      }
      go(2);
    })
    .catch(function () {});

  go(1);
})();
