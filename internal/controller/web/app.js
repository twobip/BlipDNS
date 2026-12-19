/* ============================================================
   BlipDNS Controller — SPA front-end
   Wired to the blipc control-plane API.
   ============================================================ */

/* ---------- API client (session-cookie auth) ---------- */
// Static assets are public; all /api/* calls carry the HttpOnly session cookie
// automatically (same-origin). A 401 means the session expired/lost — bounce to
// the login page.
const API = (path, opts = {}) =>
  fetch(path, opts).then((r) => {
    if (r.status === 401 && !location.pathname.startsWith("/login")) {
      location.href = "/login";
      throw new Error("session expired");
    }
    if (!r.ok) return r.text().then((t) => { throw new Error((t || r.statusText) || (r.status + " " + r.statusText)); });
    return r;
  });

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const fmt = (n) => (n ?? 0).toLocaleString();
const validDate = (t) => t && new Date(t).getFullYear() > 2000;
// fmtQPS formats an average query rate with a sensible number of decimals so
// small fleets show a real number (0.05 qps) instead of rounding to 0.
const fmtQPS = (v) => {
  if (!(v > 0)) return "0";
  if (v >= 100) return v.toFixed(0);
  if (v >= 1) return v.toFixed(1);
  return v.toFixed(2);
};
const timeAgo = (t) => {
  if (!t) return "—";
  const s = (Date.now() - new Date(t).getTime()) / 1000;
  if (s < 0) {
    const f = -s;
    if (f < 60) return "in " + Math.round(f) + "s";
    if (f < 3600) return "in " + Math.round(f / 60) + "m";
    if (f < 86400) return "in " + Math.round(f / 3600) + "h";
    return "in " + Math.round(f / 86400) + "d";
  }
  if (s < 60) return Math.max(0, Math.round(s)) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 86400) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
};
const relTime = (t) => (t ? new Date(t).toLocaleString() : "—");
// fmtLat formats a microsecond duration into a human-friendly latency string.
// Sub-millisecond values show as µs; millisecond and second values get a decimal.
const fmtLat = (us) => {
  if (!(us > 0)) return "—";
  if (us < 1000) return Math.round(us) + "µs";
  if (us < 1000000) return (us / 1000).toFixed(1) + "ms";
  return (us / 1000000).toFixed(1) + "s";
};
// fmtPing formats a millisecond ping via fmtLat so sub-millisecond
// LAN pings show as µs instead of rounding to "0ms".
const fmtPing = (ms) => fmtLat((ms ?? 0) * 1000);

/* ---------- relative-time ticking ---------- */
// Recomputes every live relative-time label (.t[data-t]) on a 1s tick so the
// "…s/min/h ago" text and the absolute date/time hover tooltip stay fresh
// without needing to Refresh, as long as those rows are rendered.
let clockTimer = null;
function tickRelativeTimes() {
  if (document.hidden) return;
  document.querySelectorAll(".t[data-t]").forEach((t) => {
    const ts = t.dataset.t;
    if (!ts) return;
    const label = timeAgo(ts);
    // Only write when the label actually changed: "12m ago" stays valid for
    // minutes, and every write invalidates the whole table's layout.
    if (t.textContent !== label) t.textContent = label;
  });
}
function startClock() {
  if (clockTimer) return;
  tickRelativeTimes();
  clockTimer = setInterval(tickRelativeTimes, 10000); // ponytail: was 1s —
// rewriting every timestamp in the DOM each second kept the renderer busy
// during scroll; 10s keeps labels roughly fresh for ~0 cost.
}

/* ---------- icons ---------- */
const IC = {
  dash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  inst: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>',
  query: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>',
  block: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z"/><path d="m4.9 4.9 14.2 14.2"/></svg>',
  set: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3"/><path d="M1 14h6M9 8h6M17 16h6"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
  warn: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.8 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.8a2 2 0 0 0-3.4 0z"/><path d="M12 9v4m0 4h.01"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4m0-4h.01"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14m-6-6 6 6-6 6"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.7 3.8 9S14.5 18.4 12 21c-2.5-2.6-3.8-5.7-3.8-9S9.5 5.6 12 3z"/></svg>',
  device: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
  users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18M6 6l12 12"/></svg>',
  power: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18.4 6.6a9 9 0 1 1-12.8 0"/><path d="M12 2v10"/></svg>',
  cache: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/></svg>',
  book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>',
};

/* ---------- routing ---------- */
const NAV = [
  { id: "dashboard", label: "Dashboard", icon: IC.dash, group: "Overview" },
  { id: "queries", label: "Query Log", icon: IC.query, group: "Overview" },
  { id: "cache-stats", label: "Cache Stats", icon: IC.cache, group: "Overview" },
  { id: "clients", label: "Clients", icon: IC.device, group: "Overview" },
  { id: "instances", label: "Instances", icon: IC.inst, group: "DNS" },
  { id: "blocklist", label: "Blocklists", icon: IC.block, group: "DNS" },
  { id: "filters", label: "DNS Filters", icon: IC.shield, group: "DNS" },
  { id: "upstream", label: "Upstream", icon: IC.globe, group: "DNS" },
  { id: "records", label: "Local Records", icon: IC.book, group: "DNS" },
  { id: "groups", label: "Client Groups", icon: IC.users, group: "DNS" },
  { id: "settings", label: "Settings", icon: IC.set, group: "System" },
  { id: "ha", label: "High Availability", icon: IC.shield, group: "System" },
];
let current = "dashboard";
let detailId = null; // instance id shown on the detail page ("instance")

function renderNav() {
  const nav = $("nav");
  nav.innerHTML = "";
  let lastGrp = "";
  for (const item of NAV) {
    if (item.group !== lastGrp) {
      lastGrp = item.group;
      nav.insertAdjacentHTML("beforeend", `<div class="nav-group">${item.group}</div>`);
    }
    const a = document.createElement("a");
    a.className = "nav-item" + (item.id === current ? " active" : "");
    a.dataset.nav = item.id;
    a.href = "/" + item.id;
    a.innerHTML = `<span class="nav-icon">${item.icon}</span><span>${item.label}</span>`;
    a.addEventListener("click", (e) => { e.preventDefault(); go(item.id); });
    nav.appendChild(a);
  }
}

function go(page, push = true) {
  if (current === "upstream" && page !== "upstream" && upstreamDirty) {
    if (!confirm("Discard unsaved upstream changes?")) return;
    clearDirty();
  }
  current = page;
  document.body.dataset.page = page;
  document.querySelectorAll(".nav-item").forEach((a) => a.classList.toggle("active", a.dataset.nav === page));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("hidden", v.id !== "view-" + page));
  if (push) {
    history.pushState({ page }, "", "/" + page);
  }
  if (page !== "blocklist" && blStatusTimer) { clearInterval(blStatusTimer); blStatusTimer = null; }
  refresh();
  if (page === "instances") renderEvents();
  if (page === "instance") renderInstanceDetail();
  if (page === "settings" || page === "upstream") refreshSettings();
  if (page === "ha") loadHighAvailability();
  if (page === "blocklist" || page === "filters") loadBlocklist();
  if (page === "records") loadRecords();
  if (page === "groups") { if (groupsDirty) renderGroups(); else loadGroups(); }
  if (page === "filters") renderPolicies();
}

/* ---------- toast ---------- */
function toast(msg, kind = "ok") {
  const box = $("toasts");
  const el = document.createElement("div");
  el.className = "toast " + kind;
  const ic = kind === "err" ? IC.warn : kind === "info" ? IC.shield : IC.check;
  el.innerHTML = `${ic}<span>${esc(msg)}</span>`;
  box.appendChild(el);
  setTimeout(() => { el.classList.add("hide"); setTimeout(() => el.remove(), 200); }, 3200);
}

/* ---------- state ---------- */
let instances = [];
let errSummary = { upstream: 0, refused: 0 }; // Errors stat: range upstream failures + live rate-limited total
let blDomains = [];
let blAllowed = [];
let blSourceStats = [];
let blAutoHours = 0;
let blNextUpdate = null;
let chart = null;
let chartRange = "1d";
let sse = null, evLive = false;
let pollTimer = null;
// Poll timer for the controller self-update badge (Settings → About).
// Declared with the other top-level state: refreshSettings() (invoked by the
// initial go() route below) reaches it via loadControllerUpdate(), so it must
// be initialized before that call — `let` is in the temporal dead zone until
// its declaration executes.
let ctrlUpdateTimer = null;
let updatePollTimer = null;
let fleetUpdateJob = { running: false, current: "" };

/* ---------- data refresh ---------- */
async function refresh() {
  try {
    const res = await API("/api/instances");
    instances = await res.json();
    updateConn();  if (current === "dashboard") renderDashboard();
    	else if (current === "instances") renderInstances();

     	else if (current === "queries") refreshQueryTop();
     	else if (current === "records") renderRecords();
     	else if (current === "cache-stats") renderCacheStats();
    else if (current === "errors") renderErrors();
    else if (current === "clients") renderClients();
    else if (current === "filters") renderPolicies();
    else if (current === "instance") renderInstanceDetail();
  } catch (e) {
    const c = $("conn");
    if (c) { c.textContent = "offline"; c.className = "badge err"; }
  }
}

function updateConn() {
  const on = instances.filter((i) => i.online).length;
  const c = $("conn");
  if (c) {
    c.textContent = on + "/" + instances.length + " online";
    c.className = "badge " + (on === instances.length && instances.length ? "on" : on > 0 ? "warn" : "off");
  }
  const dot = $("fleet-dot"), st = $("fleet-status");
  if (dot) dot.className = "dot " + (instances.length && on === instances.length ? "on" : on > 0 ? "warn" : instances.length ? "err" : "off");
  if (st) st.textContent = on + "/" + instances.length + " online";
}

/* ---------- dashboard ---------- */
// d-range maps a dropdown value to a backend `since` window and chart bucket.
const STAT_RANGES = {
  "1h":  { since: "1h",   bucket: "10m", label: "1 hour",  dates: false },
  "1d":  { since: "24h",  bucket: "1h",  label: "1 day",   dates: false },
  "1w":  { since: "168h", bucket: "24h", label: "1 week",  dates: true },
  "1mo": { since: "720h", bucket: "24h", label: "1 month", dates: true },
};

// Dashboard totals come from blipc's persisted stats samples (SQLite), so they
// survive blipd/blipc restarts. renderDashboard only updates live status;
// fetchStats loads the range-scoped numbers, per-instance breakdown and chart.
async function renderDashboard() {
  // Fleet health lives in the sidebar footer and the Instances panel below.
  // Fleet-wide refused count = sum of each instance's cumulative rate_limited
  // counter (cumulative since its last restart; tracked separately from the
  // resolved query totals so the limiter no longer pollutes QPS/cache stats).
  let refused = 0;
  for (const i of instances) {
    if (!i.online || !i.stats) continue;
    refused += Number(i.stats.rate_limited) || 0;
  }
  errSummary.refused = refused;
  paintErrorsStat();
  fetchStats();
}

// paintErrorsStat renders the combined dashboard Errors stat: upstream
// failures within the selected range plus live rate-limited queries. The two
// have different scopes, so the breakdown spells out both numbers.
function paintErrorsStat() {
  $("d-errors").textContent = fmt(errSummary.upstream + errSummary.refused);
  $("d-errors-break").textContent =
    `${fmt(errSummary.upstream)} upstream · ${fmt(errSummary.refused)} refused`;
}

function renderDashInstances(perInstance) {
  const el = $("d-instances");
  const list = instances.slice().sort((a, b) => (a.id || "").localeCompare(b.id || ""));
  if (!list.length) {
    el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.inst}</div><h4>No instances yet</h4><p>Add your first blipd resolver to start filtering traffic.</p><button class="btn btn-primary" id="d-empty-add">+ Add Instance</button></div>`;
    $("d-empty-add").onclick = () => openInstanceModal();
    return;
  }
  el.innerHTML = list.map((i) => {
    const pi = (perInstance && perInstance[i.id]) || {};
    const rate = pi.queries ? (pi.blocked / pi.queries * 100).toFixed(0) : 0;
    return `<div class="row" style="padding:12px 20px; border-bottom:1px solid var(--hairline)">
      <span class="dot ${i.online ? "on" : "off"}"></span>
      <div class="grow" style="min-width:0">
        <div style="font-weight:550">${esc(i.label || i.id)}</div>
        <div class="cell-sub mono" style="overflow:hidden;text-overflow:ellipsis">${esc(i.url || "")}</div>
      </div>
      <div class="num" style="text-align:right">
        <div style="font-variant-numeric:tabular-nums;font-weight:600">${fmt(pi.queries ?? 0)}</div>
        <div class="cell-sub"><span class="meter"><i style="width:${Math.min(100, rate)}%"></i></span> ${rate}% blocked</div>
      </div>
    </div>`;
  }).join("");
}

function renderTopClients(rows, totalQueries) {
  const el = $("d-topclients");
  const list = Array.isArray(rows) ? rows.slice(0, 10) : [];
  if (!list.length) {
    el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.device}</div><h4>No clients yet</h4><p>Nothing queried in this window.</p></div>`;
    return;
  }
  const total = Number(totalQueries) || 0;
  const peak = Math.max(...list.map((r) => Number(r.queries) || 0), 0);
  el.innerHTML = list.map((r, i) => {
    const pct = total > 0 ? (Number(r.queries) || 0) / total * 100 : 0;
    const pctText = pct >= 1 ? pct.toFixed(1) : pct.toFixed(2);
    return `<li>
      <span class="mono" style="flex:none;width:22px;color:var(--faint);font-size:12px">${i + 1}</span>
      <div class="grow q-client" style="min-width:0">${clientCellHtml(r)}</div>
      <div class="num" style="text-align:right;flex:none">
        <div style="font-variant-numeric:tabular-nums;font-weight:600">${fmt(r.queries)}</div>
        <div class="cell-sub" title="${pctText}% of total · ${fmt(r.queries)} of ${fmt(total)} queries"><span class="meter"><i style="width:${peak ? (Number(r.queries) || 0) / peak * 100 : 0}%"></i></span><span class="pct">${pctText}%</span></div>
      </div>
    </li>`;
  }).join("");
}

function renderTopBlocked(domains, totalQueries) {
  const el = $("d-topblocked");
  const list = (Array.isArray(domains) ? domains : []).filter((d) => d.blocked > 0);
  if (!list.length) {
    el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.shield}</div><h4>Nothing blocked</h4><p>No blocked queries in this window.</p></div>`;
    return;
  }
  const total = Number(totalQueries) || 0;
  const peak = Math.max(...list.map((d) => Number(d.blocked) || 0), 0);
  el.innerHTML = list.map((d, i) => {
    const pct = total > 0 ? (Number(d.blocked) || 0) / total * 100 : 0;
    const pctText = pct >= 1 ? pct.toFixed(1) : pct.toFixed(2);
    return `<li>
      <span class="mono" style="flex:none;width:22px;color:var(--faint);font-size:12px">${i + 1}</span>
      <div class="grow q-dom" style="min-width:0" title="${esc(d.domain)}">${esc(d.domain)}</div>
      <div class="num" style="text-align:right;flex:none">
        <div style="font-variant-numeric:tabular-nums;font-weight:600">${fmt(d.blocked)}</div>
        <div class="cell-sub" title="${pctText}% of total · ${fmt(d.blocked)} of ${fmt(total)} queries"><span class="meter red"><i style="width:${peak ? (Number(d.blocked) || 0) / peak * 100 : 0}%"></i></span><span class="pct">${pctText}%</span></div>
      </div>
    </li>`;
  }).join("");
}

function renderTopDomains(domains, totalQueries) {
  const el = $("d-topdomains");
  const list = Array.isArray(domains) ? domains : [];
  if (!list.length) {
    el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.globe}</div><h4>No queries yet</h4><p>Nothing resolved in this window.</p></div>`;
    return;
  }
  const total = Number(totalQueries) || 0;
  const peak = Math.max(...list.map((d) => Number(d.queries) || 0), 0);
  el.innerHTML = list.map((d, i) => {
    const pct = total > 0 ? (Number(d.queries) || 0) / total * 100 : 0;
    const pctText = pct >= 1 ? pct.toFixed(1) : pct.toFixed(2);
    return `<li>
      <span class="mono" style="flex:none;width:22px;color:var(--faint);font-size:12px">${i + 1}</span>
      <div class="grow q-dom" style="min-width:0" title="${esc(d.domain)}">${esc(d.domain)}</div>
      <div class="num" style="text-align:right;flex:none">
        <div style="font-variant-numeric:tabular-nums;font-weight:600">${fmt(d.queries)}</div>
        <div class="cell-sub" title="${pctText}% of total · ${fmt(d.queries)} of ${fmt(total)} queries"><span class="meter"><i style="width:${peak ? (Number(d.queries) || 0) / peak * 100 : 0}%"></i></span><span class="pct">${pctText}%</span></div>
      </div>
    </li>`;
  }).join("");
}

/* ---------- chart ---------- */
// clockHourSeries snaps the 1-hour chart to the current clock hour and
// zero-fills the rest of the hour, so the x-axis always runs e.g. 10:00–11:00
// even when it is only 10:30. Backend buckets are 10 minutes; the final point
// is the hour boundary and only exists to anchor the right edge at 11:00.
const HOUR_BUCKET_MS = 10 * 60 * 1000;
function clockHourSeries(points) {
  const start = new Date();
  start.setMinutes(0, 0, 0);
  const startMs = start.getTime();
  const out = [];
  for (let i = 0; i <= 6; i++) {
    const lo = startMs + i * HOUR_BUCKET_MS;
    let total = 0, blocked = 0;
    if (i < 6) {
      for (const p of points) {
        const ts = new Date(p.timestamp).getTime();
        if (ts >= lo && ts < lo + HOUR_BUCKET_MS) {
          total += Number(p.total_queries) || 0;
          blocked += Number(p.blocked_queries) || 0;
        }
      }
    }
    out.push({
      timestamp: new Date(lo).toISOString(),
      total_queries: total,
      blocked_queries: blocked,
    });
  }
  return out;
}

async function fetchStats() {
  const ctx = $("chart-queries");
  const rng = STAT_RANGES[chartRange] || STAT_RANGES["1d"];
  try {
    const res = await API(`/api/stats?bucket=${rng.bucket}&since=${rng.since}`);
    const d = await res.json();
    if (!d || !d.series) return;
    $("d-queries").textContent = fmt(d.total_queries ?? 0);
    $("d-blocked").textContent = fmt(d.blocked_queries ?? 0);
    errSummary.upstream = Number(d.upstream_errors) || 0;
    paintErrorsStat();
    $("d-blockrate").textContent = d.total_queries ? (d.blocked_queries / d.total_queries * 100).toFixed(1) + "%" : "0%";
    $("d-qps").textContent = fmtQPS(d.avg_qps);
    $("d-qps-range-hint").textContent = rng.label;
    $("d-avg").textContent = fmtLat(d.avg_us || 0);
    $("d-avg-range-hint").textContent = rng.label;
    $("d-range-hint").textContent = rng.label;
    renderDashInstances(d.per_instance);
    API(`/api/top-domains?since=${rng.since}&limit=10&action=PASS`)
      .then((r) => r.json())
      .then((t) => renderTopDomains(t.domains, d.total_queries))
      .catch(() => { /* best-effort */ });
    API(`/api/top-domains?since=${rng.since}&limit=10&action=BLOCK`)
      .then((r) => r.json())
      .then((t) => renderTopBlocked(t.domains, d.total_queries))
      .catch(() => { /* best-effort */ });
    API(`/api/clients?since=${rng.since}&limit=10`)
      .then((r) => r.json())
      .then((t) => renderTopClients(t, d.total_queries))
      .catch(() => { /* best-effort */ });
    if (!ctx) return;
    const gl = ctx.getContext("2d");
    const stats = chartRange === "1h" ? clockHourSeries(d.series) : d.series;
    const labels = stats.map((s) => fmtChartTick(new Date(s.timestamp), rng.dates));
    const tq = stats.map((s) => s.total_queries);
    const bq = stats.map((s) => s.blocked_queries);
    if (!chart) {
      Chart.defaults.color = "#7a8291";
      Chart.defaults.borderColor = "rgba(255,255,255,.06)";
      chart = new Chart(gl, {
        type: "line",
        data: {
          labels,
          datasets: [
            { label: "Total", data: tq, borderColor: "#4f8cff", backgroundColor: cgrad(gl, "79,140,255"), fill: true, tension: .35, pointRadius: 0, borderWidth: 2 },
            { label: "Blocked", data: bq, borderColor: "#f76b6b", backgroundColor: cgrad(gl, "247,107,107"), fill: true, tension: .35, pointRadius: 0, borderWidth: 2 },
          ],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          interaction: { mode: "index", intersect: false },
          animation: { duration: 300 },
          plugins: { legend: { labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true, padding: 18 } }, tooltip: { backgroundColor: "#181b22", borderColor: "rgba(255,255,255,.1)", borderWidth: 1, titleColor: "#e7eaf0", bodyColor: "#a6adbb", padding: 12 } },
          scales: {
            x: { grid: { color: "rgba(255,255,255,.04)" }, ticks: { maxTicksLimit: 8, maxRotation: 0 } },
            y: { beginAtZero: true, grid: { color: "rgba(255,255,255,.04)" }, ticks: { precision: 0 } },
          },
        },
      });
    } else {
      chart.data.labels = labels;
      chart.data.datasets[0].data = tq;
      chart.data.datasets[1].data = bq;
      chart.update("none");
    }
  } catch (e) { /* chart is best-effort */ }
}
function cgrad(ctx, rgb) {
  const g = ctx.createLinearGradient(0, 0, 0, 300);
  g.addColorStop(0, `rgba(${rgb},.18)`);
  g.addColorStop(1, `rgba(${rgb},0)`);
  return g;
}
// X-axis tick labels: time-of-day for short ranges, dates for week/month.
function fmtChartTick(d, dates) {
  if (!dates) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  return d.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" });
}

/* ---------- live events (SSE) ---------- */
let eventsRenderTimer = null;
function connectSSE() {
  if (sse) return;
  try {
    const src = new EventSource("/api/events");
    sse = src;
    src.onopen = () => { $("ev-live").textContent = "live"; $("ev-live").className = "badge on"; };
    src.onmessage = (m) => {
      let e; try { e = JSON.parse(m.data); } catch { return; }
      pushEvent(e);
    };
    src.onerror = () => { $("ev-live").textContent = "reconnecting"; $("ev-live").className = "badge warn"; };
  } catch { /* ignore */ }
}

let eventBuffer = [];
function pushEvent(e) {
  // Drop the bulky fields the event list never renders — the full
  // StatsResponse (with PerClient) and HealthResponse can each be
  // hundreds of KB on a busy resolver and would otherwise accumulate
  // in eventBuffer for the lifetime of the tab.
  e.stats = null;
  e.health = null;
  eventBuffer.unshift(e);
  eventBuffer = eventBuffer.slice(0, 60);
  // Throttle renders to at most once per 2 seconds: the SSE stream can
  // deliver many events per second (health polls + live queries), and
  // rebuilding innerHTML on every event causes GC pressure and retains
  // large DOM node graphs between renders.
  if (current !== "instances") return;
  if (eventsRenderTimer) clearTimeout(eventsRenderTimer);
  eventsRenderTimer = setTimeout(() => { renderEvents(); }, 2000);
}
function eventRow(e) {
  // Same words and colours as the Query Log: blocked is the alarm, allowed
  // is the positive default.
  const kind = e.type === "block" ? { b: "badge err", label: "Blocked" }
    : e.type === "pass" ? { b: "badge on", label: "Allowed" }
    : e.type === "error" ? { b: "badge warn", label: "Error" }
    : { b: "badge accent", label: e.type };
  const resp = e.type === "pass" ? respSummary(e) : "";
  return `<li><span class="t">${new Date(e.at).toLocaleTimeString()}</span>
      <span class="${kind.b}">${esc(kind.label)}</span>
      <div class="grow" style="min-width:0">
        <div style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--mono)">${esc(e.domain || e.msg || e.type)}</div>
        ${resp ? `<div class="cell-sub">${resp}</div>` : `<div class="cell-sub">${esc(e.instance || e.instance_id || "")}${e.client ? " · " + esc(e.client) : ""}</div>`}
      </div></li>`;
}
function renderEvents() {
  const el = $("d-events");
  if (!eventBuffer.length) {
    el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.dash}</div><h4>Waiting for traffic</h4><p>Block / pass events will stream here live.</p></div>`;
    return;
  }
  el.innerHTML = eventBuffer.map(eventRow).join("");
}

// respSummary renders a short answer/cache summary for a pass event, reusing the
// same truncated chips as the query-log table so TXT/CNAME/MX/SRV are visible.
function respSummary(e) {
    const parts = [];
    if (e.cached) parts.push('cache');
    const ans = (e.answers && e.answers.length) ? e.answers : [];
    if (ans.length) {
        parts.push(ans.map((a) => a.type + ": " + a.data).join(", "));
    } else if (e.ips && e.ips.length) {
        parts.push(e.ips.slice(0, 2).join(", "));
    }
    const instance = e.instance || e.instance_id || "";
    return esc(parts.join(" · ") || (e.upstream || "")) + `${instance ? " · " + esc(instance) : ""}${e.client ? " · " + esc(e.client) : ""}`;
}

/* ---------- instances ---------- */
function renderInstances() {
  const tb = $("inst-tbody");
  const f = ($("inst-filter")?.value || "").toLowerCase();
  const list = instances.filter((i) => !f || (i.id + " " + (i.label || "") + " " + (i.url || "")).toLowerCase().includes(f)).sort((a, b) => (a.id || "").localeCompare(b.id || ""));
  $("inst-count").textContent = list.length + " of " + instances.length;
  if (!list.length) {
    tb.innerHTML = instances.length
      ? `<tr class="empty-row"><td colspan="9"><div class="empty"><div class="empty-ic">${IC.query}</div><h4>No matching instances</h4><p>Try a different filter.</p></div></td></tr>`
      : `<tr class="empty-row"><td colspan="9"><div class="empty"><div class="empty-ic">${IC.inst}</div><h4>No instances yet</h4><p>Add your first blipd resolver to get started.</p><button class="btn btn-primary" id="inst-empty-add">+ Add Instance</button></div></td></tr>`;
    const b = $("inst-empty-add"); if (b) b.onclick = openInstanceModal;
    return;
  }
  tb.innerHTML = list.map((i) => {
    const s = i.stats || {};
    const ping = fmtPing(i.ping_avg_24h ?? i.ping_avg_ms);
    return `<tr>
      <td>
        <div class="cell-main"><span class="dot ${i.online ? "on" : "off"}"></span><a href="#" data-act="detail" data-id="${esc(i.id)}" style="color:inherit;cursor:pointer">${esc(i.label || i.id)}</a>${i.mgmt_insecure ? ' <span class="badge warn" title="Management API uses cleartext HTTP — bearer tokens cross the network unencrypted. Enable TLS on blipd (-admin-tls-cert/-key) or co-locate via Unix socket.">http</span>' : ""}</div>
        ${i.label && i.label !== i.id ? `<div class="cell-sub mono">${esc(i.id)}</div>` : ""}
      </td>
      <td>
        <span class="status-pill ${i.online ? "on" : "off"}">${i.online ? "online" : "offline"}</span>
        ${fleetUpdateJob.running && i.id === fleetUpdateJob.current ? '<span class="badge accent" title="This node is being updated by the serialized update job">updating…</span>' : (i.update_available ? '<span class="badge warn" title="Running ' + esc(i.health.version || 'unknown') + ' → ' + esc(i.latest_version || 'newer build') + ' available">update available</span>' : (i.online && i.health ? '<span class="badge on" title="Running ' + esc(i.health.version || 'unknown version') + '">up to date</span>' : ''))}
      </td>
      <td class="num">${fmt(s.queries_total ?? 0)}</td>
      <td class="num">${fmt(s.blocked_total ?? 0)}</td>
      <td class="num">${fmt(s.cached ?? 0)}</td>
      <td class="num mono">${ping}</td>
      <td><span class="badge ${i.adopted ? "on" : "off"}" title="${i.adopted ? "Claimed: the controller holds this instance's admin token" : esc(i.error || "Not yet adopted — click Adopt and enter the claim code from the blipd host")}">${i.adopted ? "adopted" : "pending"}</span></td>
      <td>${i.config_synced ? '<span class="badge on">synced</span>' : (i.online ? '<span class="badge warn">pending</span>' : '<span class="badge off">—</span>')}</td>
      <td>
        <div class="row-actions">
          ${i.adopted ? "" : `<button class="icon-btn" data-act="adopt" data-id="${esc(i.id)}" title="Adopt with claim code">${IC.key}</button>`}
          <button class="icon-btn" data-act="restart" data-id="${esc(i.id)}" title="Restart blipd">${IC.refresh}</button>
          <button class="icon-btn" data-act="policies" data-id="${esc(i.id)}" title="Policies">${IC.shield}</button>
          <button class="icon-btn" data-act="edit" data-id="${esc(i.id)}" title="Edit label">${IC.edit}</button>
          <button class="icon-btn" data-act="remove" data-id="${esc(i.id)}" title="Remove">${IC.trash}</button>
        </div>
      </td>
    </tr>`;
  }).join("");
}

function openInstanceModal() { $("inst-modal-title").textContent = "Add Instance"; $("i-save").textContent = "Add Instance"; $("i-save").dataset.mode = "add"; ["i-id","i-label","i-url","i-token","i-claim","i-name","i-code","i-host","i-port"].forEach((x) => $(x).value = ""); $("i-insecure").checked = false; $("i-insecure-auto").checked = false; setInstanceMode(false); show("modal-instance"); }

function setInstanceMode(manual) {
  $("inst-auto").classList.toggle("hidden", manual);
  $("inst-manual").classList.toggle("hidden", !manual);
  $("i-mode").textContent = manual ? "Bundle" : "Manual";
}

async function saveInstance() {
  // Bundle view (default): name + pasted code + optional Advanced host:port.
  // The server unpacks the bundle, so this page never decodes anything.
  if ($("inst-manual").classList.contains("hidden")) {
    const id = $("i-name").value.trim();
    const claim = $("i-code").value.trim();
    const host = $("i-host").value.trim();
    const port = $("i-port").value.trim();
    if (!claim) return toast("paste the adopt code from the blipd host", "err");
    if (!id) return toast("give the instance a name", "err");
    let url = "";
    if (host || port) {
      if (!host || !/^\d+$/.test(port) || +port < 1 || +port > 65535) return toast("Advanced override needs a host and a port 1-65535", "err");
      url = host + ":" + port; // scheme-less: inherits the bundle scheme server-side
    }
    try {
      const res = await API("/api/instances", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id, url, claim, allow_insecure: $("i-insecure-auto").checked }) }).then((r) => r.json().catch(() => ({})));
      hide("modal-instance");
      if (!res.adopted) toast("added " + id + ", but adoption failed — click Adopt on its row and retry the code", "err");
      else toast("added and adopted " + (res.id || id));
      refresh();
    } catch (e) { toast("add failed: " + e.message, "err"); }
    return;
  }
  const body = { id: $("i-id").value.trim(), label: $("i-label").value.trim(), url: $("i-url").value.trim(), token: $("i-token").value, claim: $("i-claim").value.trim(), allow_insecure: $("i-insecure").checked };
  if ((!body.id || !body.url) && !body.claim) return toast("id and url, or a pasted adopt code, are required", "err");
  try {
    // Single call: the server adopts server-side when a claim is present and
    // reports the outcome, so no second adopt POST is needed.
    const res = await API("/api/instances", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((r) => r.json().catch(() => ({})));
    hide("modal-instance");
    if (body.claim && !res.adopted) toast("added " + body.id + ", but adoption failed — click Adopt on its row and retry the code", "err");
    else toast(body.claim ? "added and adopted " + body.id : "instance added");
    refresh();
  } catch (e) { toast("add failed: " + e.message, "err"); }
}

async function adoptInstance(id) {
  const code = prompt("Claim code for " + id + " (on the blipd host: sudo cat /var/lib/blipd/adopt-code):");
  if (code == null || !code.trim()) return;
  try {
    await API("/api/instances/" + encodeURIComponent(id) + "/adopt", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: code.trim() }) });
    toast("adopted " + id); refresh();
  } catch (e) {
    let m = e.message || "adoption failed";
    if (/too many|429/i.test(m)) m += " — blipd rate-limits code guesses, wait ~5 min";
    toast("adoption failed: " + m, "err");
  }
}

async function editLabel(id) {
  const i = instances.find((x) => x.id === id); if (!i) return;
  const label = prompt("Label for " + id + ":", i.label || i.id);
  if (label == null || !label.trim()) return;
  try {
    await API("/api/instances/" + encodeURIComponent(id) + "/label", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ label: label.trim() }) });
    toast("label updated"); refresh();
  } catch (e) { toast("failed: " + e.message, "err"); }
}

function confirmRemove(id) {
  confirmDialog(`Remove instance ${id}?`, "This removes it from the fleet. Its blipd process is not stopped.", async () => {
    try { await API("/api/instances/" + encodeURIComponent(id), { method: "DELETE" }); toast("removed " + id); refresh(); }
    catch (e) { toast("remove failed: " + e.message, "err"); }
  });
}

/* ---------- instance detail ---------- */
function openInstanceDetail(id) {
  detailId = id;
  go("instance");
  history.replaceState({ page: "instance", id }, "", "/instance/" + encodeURIComponent(id));
}

function renderInstanceDetail() {
  if (!instances.length) return; // first poll hasn't landed; refresh() re-renders
  const i = instances.find((x) => x.id === detailId);
  if (!i) { go("instances"); return; }
  const s = i.stats || {};
  const ver = (i.health && i.health.version) || "unknown";
  $("di-url").textContent = i.url || "";
  $("di-queries").textContent = fmt(s.queries_total ?? 0);
  $("di-blocked").textContent = fmt(s.blocked_total ?? 0);
  $("di-status").textContent = i.online ? "online" : "offline";
  $("di-version").textContent = "blipd " + ver;
  $("di-ping").textContent = fmtPing(i.ping_avg_24h ?? i.ping_avg_ms);
  const ub = $("di-update"), note = $("di-update-note"), rb = $("di-restart");
  rb.disabled = !i.online;
  if (fleetUpdateJob.running) {
    ub.disabled = true;
    ub.textContent = fleetUpdateJob.current ? `Updating ${fleetUpdateJob.current}…` : "Updating…";
    note.textContent = fleetUpdateJob.total > 1
      ? "Serialized fleet update in progress — instances update one at a time."
      : "Updating this instance…";
  } else if (!i.online) {
    ub.disabled = true; ub.textContent = "Update";
    note.textContent = "Instance is offline.";
  } else {
    ub.disabled = false;
    ub.textContent = i.update_available ? "Update available" : "Update";
    note.textContent = i.update_available
      ? `Running ${ver} → ${i.latest_version || "newer build"} available. Updates only this instance.`
      : `Running ${ver} — up to date.`;
  }
  renderDetailFeed();
}

// renderDetailFeed tails the instance's process logs (blipd's own stdout,
// newest at the bottom like tail -f), refreshed on every detail render.
async function renderDetailFeed() {
  const el = $("di-feed"); if (!el || !detailId) return;
  try {
    const r = await API("/api/instances/" + encodeURIComponent(detailId) + "/logs?limit=200");
    const d = await r.json();
    const lines = d.lines || [];
    if (!lines.length) {
      el.innerHTML = `<div class="empty"><div class="empty-ic">${IC.dash}</div><h4>No process logs</h4><p>blipd keeps the last 500 lines since it started.</p></div>`;
      return;
    }
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 60;
    el.innerHTML = lines.map((l) => `<li><div class="grow" style="font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-word">${esc(l)}</div></li>`).join("");
    if (nearBottom) el.scrollTop = el.scrollHeight;
  } catch { /* keep previous content when the instance is unreachable */ }
}

/* ---------- queries ---------- */
let qState = { action: "", filter: "", inst: "", cached: "", proto: "", since: "24h", range: "1 day" };
// Paginated query-log state. The log is fetched QL_PAGE rows at a time, newest
// first, and appended on scroll. Filtering (text + action + instance) is done
// server-side so the total and the pages are consistent.
let qPage = { offset: 0, total: 0, ended: false, loading: false, rows: [] };
// Windowing state. Every loaded entry stays in qPage.rows, but only the rows
// around the viewport are in the DOM. Two spacer <tr>s stand in for the rows
// above and below the window, so the scrollbar still maps 1:1 to the data and
// memory/DOM cost stays flat when the log is scrolled to the end. The window is
// moved by swapping its edge rows (slideQueryWindow) instead of being rebuilt,
// so a scroll frame parses only the one or two rows that entered it. That is the
// floor: a fresh row costs ~2ms to parse, style and lay out, and scrolling past
// a row has to render exactly one, so spreading it over frames beats freezing
// for half a second every few hundred rows.
let qWin = { start: 0, end: 0, n: 0, rowH: 0, viewH: 0 };
const QL_PAGE = 200;   // entries fetched per request (the API caps limit at 500)
const QL_PAD = 8;      // rows kept rendered beyond the viewport on each side
const QL_SLIDE = 32;   // max edge rows to swap before a full rebuild is cheaper
const QL_PREFETCH = 80; // rows from the loaded end at which the next page loads
let qScrollRaf = 0;
let qGen = 0;          // bumped per render, so a stale in-flight page cannot land in a newer range

function queryRowHtml(r, i) {
  const action = (r.action || "").toUpperCase();
  const isBlock = action === "BLOCK";
  const isLocal = !isBlock && r.upstream === "local";
  const verified = r.dnssec === true;
  const inst = instances.find((x) => (x.label || x.id) === r.instance);
  const actionLabel = isBlock ? "Blocked" : isLocal ? "Local" : action === "PASS" ? "Allowed" : esc(action || "—");
  const actionBadge = isBlock ? "err" : isLocal ? "accent" : action === "PASS" ? "on" : "";
  // info icon tooltip: request type (qtype) above the upstream/block source.
  const protoLabel = r.proto === "doh" ? "DoH" : r.proto === "dns" ? "DNS" : "";
  const tipLabel = (r.q_type || "") + (r.q_type ? " · " : "") + (protoLabel ? protoLabel + " · " : "") + (verified ? "DNSSEC · " : "") + (isBlock ? "Blocked by" : isLocal ? "Local record" : r.cached ? "Cache" : "Upstream");
  const tipValue = isBlock
    ? (r.blocklist || "blocklist")
    : isLocal ? "Static DNS record" : r.cached ? "Served from cache" : (r.upstream || "unknown");
  return `<tr class="q-row${i % 2 ? " q-alt" : ""}${isBlock ? " q-row-block" : ""}">
    <td class="q-time"><span class="t" data-t="${esc(r.timestamp)}" title="${esc(relTime(r.timestamp))}">${timeAgo(r.timestamp)}</span></td>
    <td class="q-domain">
      ${verified ? `<span class="q-dnssec" title="DNSSEC verified">${IC.lock}</span>` : ""}
      <span class="q-domain-line">
        <span class="q-globe">${IC.globe}</span>
        <span class="q-dom" title="${esc(r.domain)}">${esc(r.domain)}</span>
        <button class="icon-btn q-copy" data-copy="${esc(r.domain)}" title="Copy domain">${IC.copy}</button>
        <span class="q-info" data-tipl="${esc(tipLabel)}" data-tipv="${esc(tipValue)}">${IC.info}</span>
      </span></td>
    <td><span class="badge badge-action ${actionBadge}">${isLocal ? IC.book : isBlock ? IC.block : action === "PASS" ? IC.arrow : ""}${actionLabel}</span></td>
    <td class="q-client">${clientCellHtml(r)}</td>
    <td class="q-ips">${resolvedHtml(r)}</td>
    <td class="q-lat">${latencyHtml(r)}</td>
    <td class="q-inst"><span class="dot ${inst && inst.online ? "on" : "off"}"></span>${esc(inst ? (inst.label || inst.id) : r.instance)}</td>
  </tr>`;
}

async function renderQueries() {
  const tb = $("q-tbody");
  const sc = $("q-scroller");
  qTip.hide();
  qGen++;
  qState.since = $("q-range").value;
  qState.range = rangeLabel("q-range");
  qPage = { offset: 0, total: 0, ended: false, loading: false, rows: [] };
  qWin.start = 0; qWin.end = 0; qWin.n = 0;
  tb.innerHTML = ""; // drop stale rows from the prior filter
  if (sc) sc.scrollTop = 0;
  propsInstanceOptions();
  $("q-count").textContent = "0 entries · last " + qState.range;
  await fetchQueryPage();
}

async function fetchQueryPage() {
  if (qPage.loading || qPage.ended) return;
  const gen = qGen;
  qPage.loading = true;
  const base = "/api/queries?instance=" + encodeURIComponent(qState.inst)
    + "&action=" + encodeURIComponent(qState.action)
    + "&cached=" + encodeURIComponent(qState.cached)
    + "&proto=" + encodeURIComponent(qState.proto)
    + "&filter=" + encodeURIComponent(qState.filter)
    + "&since=" + encodeURIComponent(qState.since)
    + "&offset=" + qPage.offset + "&limit=" + QL_PAGE;
  let fetched = 0;
  try {
    const res = await API(base);
    const d = await res.json();
    if (gen !== qGen) return;
    const page = Array.isArray(d.entries) ? d.entries : [];
    qPage.total = Number(d.total) || 0;
    qPage.offset += page.length;
    for (const r of page) qPage.rows.push(r);
    qPage.ended = page.length < QL_PAGE || (qPage.total > 0 && qPage.rows.length >= qPage.total);
    fetched = page.length;
    paintQueryWindow(false);
  } catch (e) {
    if (gen !== qGen) return;
    $("q-tbody").innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>Query log unavailable</h4><p>${esc(e.message)}</p></div></td></tr>`;
    $("q-count").textContent = "0 entries · last " + qState.range;
    qPage.ended = true;
  } finally {
    if (gen === qGen) qPage.loading = false;
  }
  // Keep filling the viewport if the fetched page left the window short (e.g. a
  // short first page on a tall screen); paintQueryWindow's own prefetch runs
  // while loading, so it cannot chain the next request itself.
  if (fetched > 0 && !qPage.ended && qWin.end >= qPage.rows.length - 5) fetchQueryPage();
}

// paintQueryWindow renders the slice of qPage.rows around the viewport, with
// spacer rows standing in for everything above and below it. Called on scroll
// (rAF-throttled) and after each page load.
function paintQueryWindow(force) {
  const tb = $("q-tbody");
  const n = qPage.rows.length;
  if (!n) {
    // Render the empty state once; a paint after an error message leaves it be.
    if (!tb.firstElementChild || !tb.firstElementChild.classList.contains("empty-row")) {
      tb.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty"><div class="empty-ic">${IC.query}</div><h4>No queries</h4><p>Nothing matched in the selected range.</p></div></td></tr>`;
      $("q-count").textContent = "0 entries · last " + qState.range;
    }
    qWin.start = 0; qWin.end = 0; qWin.n = 0;
    return;
  }
  const sc = $("q-scroller");
  const scrollTop = sc ? sc.scrollTop : 0;
  // Remember the tallest viewport seen: right after a filter reset the tbody is
  // empty, so clientHeight collapses to the header until rows come back.
  if (sc && sc.clientHeight) qWin.viewH = Math.max(qWin.viewH || 0, sc.clientHeight);
  const viewH = qWin.viewH || 700;
  const h = qWin.rowH || 48; // until a row is measured, assume ~48px
  const perView = Math.ceil(viewH / h) + 1;
  const first = Math.max(0, Math.floor(scrollTop / h));
  const start = Math.max(0, first - QL_PAD);
  const end = Math.min(n, first + perView + QL_PAD);
  // Nothing to do while the window already covers this row range and page append.
  if (!force && start === qWin.start && end === qWin.end && n === qWin.n) return;
  const count = qPage.total > 0 ? qPage.total : n;
  $("q-count").textContent = n + " of " + count + " entries loaded · last " + qState.range;
  // A window move is normally one or two rows (slide); a jump that skips past
  // the rendered rows is cheaper to rebuild in one parse than to splice.
  const paged = tb.firstElementChild && tb.firstElementChild.classList.contains("q-pad")
    && tb.lastElementChild.classList.contains("q-pad");
  // The slide path removes exactly the rows that left the old window, so the new
  // window must overlap it; without overlap it would run past the spacer rows.
  if (!force && paged && qWin.rowH && qWin.end > qWin.start
    && start < qWin.end && end > qWin.start
    && Math.abs(start - qWin.start) <= QL_SLIDE) {
    slideQueryWindow(tb, start, end, n, qWin.rowH);
  } else {
    let html = queryPadRowHtml(qWin.rowH ? Math.round(start * h) : 0);
    for (let i = start; i < end; i++) html += queryRowHtml(qPage.rows[i], i);
    html += queryPadRowHtml(qWin.rowH ? Math.round((n - end) * h) : 0);
    tb.innerHTML = html;
    qWin.start = start;
    qWin.end = end;
    qWin.n = n;
    if (!qWin.rowH) {
      measureQueryRowHeight(tb);
      // Re-render once with the real row height so the spacers (and therefore
      // the scrollbar) cover the whole result set before the first scroll.
      if (qWin.rowH) return paintQueryWindow(true);
    }
  }
  // Keep a page in hand: fetched well before the viewport reaches the loaded
  // end, so a fast scroll runs into more rows rather than into the spacer.
  if (!qPage.ended && !qPage.loading && first + perView >= n - QL_PREFETCH) fetchQueryPage();
}

// slideQueryWindow moves the rendered window to [start,end) by removing the rows
// that fell out of it and inserting the ones that came in, then resizing the two
// spacer rows.
function slideQueryWindow(tb, start, end, n, h) {
  const padTop = tb.firstElementChild;
  const padBottom = tb.lastElementChild;
  // Move the top edge to `start`, then the bottom edge to `end`. Handling the
  // two edges separately keeps the rendered rows exactly [start,end) when the
  // band is clamped at either end of the log (where it also grows and shrinks).
  const dTop = start - qWin.start;
  if (dTop > 0) {
    for (let i = 0; i < dTop; i++) padTop.nextElementSibling.remove();
  } else if (dTop < 0) {
    tb.insertBefore(queryRowsFragment(start, qWin.start), padTop.nextElementSibling);
  }
  if (end > qWin.end) tb.insertBefore(queryRowsFragment(qWin.end, end), padBottom);
  else if (end < qWin.end) {
    for (let i = 0; i < qWin.end - end; i++) padBottom.previousElementSibling.remove();
  }
  padTop.firstElementChild.style.height = Math.round(start * h) + "px";
  padBottom.firstElementChild.style.height = Math.round((n - end) * h) + "px";
  qWin.start = start;
  qWin.end = end;
  qWin.n = n;
}

const qRowTpl = document.createElement("template");
function queryRowsFragment(from, to) {
  let html = "";
  for (let i = from; i < to; i++) html += queryRowHtml(qPage.rows[i], i);
  qRowTpl.innerHTML = html;
  return qRowTpl.content;
}

// queryPadRowHtml is the height-only stand-in for the rows outside the window.
function queryPadRowHtml(px) {
  return `<tr class="q-pad" aria-hidden="true"><td colspan="7" style="height:${px}px"></td></tr>`;
}

// measureQueryRowHeight derives the uniform row height from the rendered rows
// (one rect read each; only the first read forces layout).
function measureQueryRowHeight(tb) {
  const trs = tb.querySelectorAll("tr.q-row");
  if (!trs.length) return;
  const firstRect = trs[0].getBoundingClientRect();
  const h = trs.length > 1
    ? (trs[trs.length - 1].getBoundingClientRect().bottom - firstRect.top) / trs.length
    : firstRect.height;
  if (h > 8) qWin.rowH = h;
}

// Refresh the newest page of the query log only when the user hasn't scrolled
// into history; otherwise leave them where they are (manual Refresh resets).
function refreshQueryTop() {
  const sc = $("q-scroller");
  if (qWin.start > QL_PAD || (sc && sc.scrollTop > 300)) return;
  renderQueries();
}

// debounce: delay a call until `ms` has elapsed since the last invocation.
function debounce(fn, ms) {
  let t = null;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// rangeLabel returns the selected option's text for a range selector, e.g. "1 day".
function rangeLabel(id) {
  const sel = $(id);
  return sel && sel.selectedOptions.length ? sel.selectedOptions[0].textContent : "";
}

// latencyHtml renders the answer latency and a cache badge for a query row.
function latencyHtml(r) {
  const dur = (r.duration_us == null) ? null : Number(r.duration_us);
  const lat = dur == null ? "—" : dur < 1000 ? dur + "µs" : (dur / 1000).toFixed(1) + "ms";
  const badge = r.cached ? `<span class="q-cache" title="Served from cache">${IC.cache}</span>` : "";
  return `<span class="q-lat">${badge}<span class="muted mono" title="${dur == null ? "no timing data" : dur + " µs"}">${lat}</span></span>`;
}
function propsInstanceOptions() {
  const sel = $("q-instance");
  const cur = sel.value;
  const labels = [...new Set(instances.map((i) => i.label || i.id || ""))].filter(Boolean);
  sel.innerHTML = `<option value="">All instances</option>` + labels.map((l) => `<option value="${esc(l)}" ${l === cur ? "selected" : ""}>${esc(l)}</option>`).join("");
}

// trunc keeps a string under a max length, appending "…" when it is longer.
const trunc = (s, n) => { const str = String(s); return str.length > n ? str.slice(0, n - 1) + "…" : str; };
// RESOLVED_MAX caps how many characters each chip in the resolved/answer cell
// may show, so long TXT/AAAA/etc. values don't blow out the row width.
const RESOLVED_MAX = 75;

// resolvedHtml renders the "Resolved IP" cell. Prefers the full answers list
// (so TXT/CNAME/MX/SRV etc. are visible, not just A/AAAA), but falls back to
// the legacy ips field for older persisted rows. TTL (seconds) is shown when
// present (omitted for 0/unknown, and never on blocked answers). Only the first
// answer is shown as a chip; remaining answers are collapsed into a single
// "+N" badge whose hover tooltip lists all of them.
function resolvedHtml(r) {
  const ans = r.answers && r.answers.length ? r.answers : [];
  const ips = r.ips || [];
  const isBlock = (r.action || "").toUpperCase() === "BLOCK";
  const parts = ans.length
    ? ans.map((a) => {
        const label = a.type + ": " + a.data + (!isBlock && a.ttl ? " (" + a.ttl + "s)" : "");
        return { label, type: a.type || "", data: a.data ?? "", ttl: !isBlock && a.ttl ? a.ttl + "s" : "", value: a.data };
      })
    : ips.map((ip) => ({ label: ip, type: "", data: ip, ttl: "", value: ip }));
  if (!parts.length) return `<span class="q-ips-empty">—</span>`;
  const shown = parts.slice(0, 1);
  const rest = parts.slice(1);
  // Keep type and TTL visible while the value itself ellipsizes so the +N
  // badge never gets clipped when an answer is too wide for the column.
  const shownHtml = shown.map((p) => `<span class="q-chip" data-copy="${esc(p.value)}" title="Copy ${esc(p.value)}">`
    + (p.type ? `<span class="q-ans-type">${esc(p.type)}:</span>` : "")
    + `<span class="q-ans-data">${esc(trunc(p.data, RESOLVED_MAX))}</span>`
    + (p.ttl ? `<span class="q-ans-ttl">(${esc(p.ttl)})</span>` : "")
    + `</span>`).join("");
  const moreHtml = !rest.length
    ? ""
    : `<span class="q-chip-more" title="${esc(rest.map((p) => p.label).join(" · "))}">+${rest.length}</span>`;
  return `<span class="q-ips-line">${shownHtml}${moreHtml}</span>`;
}

async function copyText(s, el) {
  try {
    if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(s); }
    else {
      const ta = document.createElement("textarea");
      ta.value = s; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    if (el && el.classList.contains("q-chip")) {
      el.classList.add("copied");
      clearTimeout(el._copiedTimer);
      el._copiedTimer = setTimeout(() => el.classList.remove("copied"), 900);
    } else {
      toast("copied " + s);
    }
  } catch { toast("copy failed", "err"); }
}

/* ---------- errors: upstream failures + rate-limited queries ---------- */
let errState = { inst: "", since: "24h", sort: null }; // sort: null = server order, else {k, dir}
let upstreamErrorRows = [];
function paintUpstreamErrorRows() {
  const tb = $("ue-tbody");
  document.querySelectorAll('#view-errors th[data-k]').forEach((h) => {
    h.removeAttribute("data-dir");
    if (errState.sort && h.dataset.k === errState.sort.k) h.dataset.dir = errState.sort.dir > 0 ? "asc" : "desc";
  });
  const rows = upstreamErrorRows.slice();
  if (errState.sort) {
    const { k, dir } = errState.sort;
    rows.sort((a, b) => k === "count"
      ? ((a.count || 0) - (b.count || 0)) * dir
      : String(a[k] || "").localeCompare(String(b[k] || "")) * dir);
  }
  tb.innerHTML = rows.map((r) => {
    const inst = instances.find((i) => (i.label || i.id) === r.instance);
    return `<tr>
      <td class="q-domain"><span class="mono q-dom" title="${esc(r.message)}">${esc(r.message)}</span></td>
      <td><span class="mono">${esc(r.domain)}</span></td>
      <td class="num">${fmt(r.count)}</td>
      <td class="q-time"><span class="t" data-t="${esc(r.first_seen)}" title="${esc(relTime(r.first_seen))}">…</span></td>
      <td class="q-time"><span class="t" data-t="${esc(r.last_seen)}" title="${esc(relTime(r.last_seen))}">…</span></td>
      <td class="q-inst"><span class="dot ${inst && inst.online ? "on" : "off"}"></span>${esc(inst ? (inst.label || inst.id) : r.instance)}</td>
    </tr>`;
  }).join("");
  tb.querySelectorAll(".t").forEach((t) => { t.textContent = timeAgo(t.dataset.t); });
}
document.querySelectorAll('#view-errors th[data-k]').forEach((h) => h.onclick = () => {
  const k = h.dataset.k;
  errState.sort = !errState.sort || errState.sort.k !== k
    ? { k, dir: k === "count" ? -1 : 1 } // counts: biggest first; text/dates: A→Z
    : { k, dir: -errState.sort.dir };
  paintUpstreamErrorRows();
});
function populateErrorInstanceOptions() {
  const sel = $("err-instance");
  const cur = sel.value;
  const labels = [...new Set(instances.map((i) => i.label || i.id || ""))].filter(Boolean);
  sel.innerHTML = `<option value="">All instances</option>` + labels.map((l) => `<option value="${esc(l)}" ${l === cur ? "selected" : ""}>${esc(l)}</option>`).join("");
  errState.inst = sel.value; // drop a stale filter when its instance was removed
}
// renderRateLimited fills the rate-limit table from the live per-instance
// counters and returns the fleet-wide refused total for the page summary.
function renderRateLimited() {
  const tb = $("err-refused-tbody");
  const rows = [];
  let total = 0;
  for (const i of instances) {
    if (!i.online || !i.stats) continue;
    const name = i.label || i.id || "";
    if (errState.inst && name !== errState.inst) continue;
    total += Number(i.stats.rate_limited) || 0;
    for (const r of i.stats.refused_clients || []) {
      rows.push({ client: r.client, refused: Number(r.refused) || 0, instance: name });
    }
  }
  rows.sort((a, b) => b.refused - a.refused || a.client.localeCompare(b.client));
  $("err-refused-count").textContent = fmt(total) + " refused";
  if (!rows.length) {
    tb.innerHTML = total > 0
      ? `<tr class="empty-row"><td colspan="3"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>No per-client details</h4><p>${fmt(total)} refused ${total === 1 ? "query was" : "queries were"} counted, but the client counters have since been reset.</p></div></td></tr>`
      : `<tr class="empty-row"><td colspan="3"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>No refused queries</h4><p>Nothing has been rate-limited since the limit was last applied.</p></div></td></tr>`;
    return total;
  }
  tb.innerHTML = rows.map((r) =>
    `<tr><td class="mono">${esc(r.client)}</td><td class="num">${fmt(r.refused)}</td><td class="q-inst">${esc(r.instance)}</td></tr>`).join("");
  return total;
}
async function renderErrors() {
  const tb = $("ue-tbody");
  populateErrorInstanceOptions();
  const refusedTotal = renderRateLimited();
  $("err-count").textContent = fmt(refusedTotal) + " errors";
  try {
    const res = await API(`/api/upstream-errors?instance=${encodeURIComponent(errState.inst)}&since=${errState.since}&limit=200`);
    const d = await res.json();
    upstreamErrorRows = d.errors || [];
    const upstreamTotal = Number(d.total) || 0;
    $("ue-count").textContent = fmt(upstreamTotal) + (upstreamTotal === 1 ? " error" : " errors");
    $("err-count").textContent = fmt(upstreamTotal + refusedTotal) + " errors";
    if (!upstreamErrorRows.length) {
      tb.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>No upstream errors</h4><p>Nothing failed in the selected range.</p></div></td></tr>`;
      return;
    }
    paintUpstreamErrorRows();
  } catch (e) {
    upstreamErrorRows = [];
    tb.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>Upstream errors unavailable</h4><p>${esc(e.message)}</p></div></td></tr>`;
  }
}

/* ---------- local records ---------- */
let savedRecords = [];     // fleet-wide local DNS records
let rEditIndex = -1;       // -1 = adding, >=0 = editing an existing record
let rGroupIndex = -1;      // -1 = fleet-wide records, >=0 = a draft client group

function recordTypeLabel(t) { return esc(t || "A"); }
function recordValuePlaceholder(t) {
  return t === "A" ? "192.168.1.100" :
         t === "AAAA" ? "2001:db8::1" :
         t === "CNAME" ? "target.example.com" : "value";
}

function renderRecords() {
  const tb = $("r-tbody");
  $("r-count").textContent = savedRecords.length + (savedRecords.length === 1 ? " record" : " records");
  if (!savedRecords.length) {
    tb.innerHTML = `<tr class="empty-row"><td colspan="5"><div class="empty"><div class="empty-ic">${IC.book}</div><h4>No local records</h4><p>Click "Add Record" to create a static DNS entry answered locally before forwarding.</p></div></td></tr>`;
    return;
  }
  tb.innerHTML = savedRecords.map((r, i) => {
    const t = recordTypeLabel(r.type);
    return `<tr>
      <td><span class="mono">${esc(r.domain)}</span></td>
      <td>${t}</td>
      <td><span class="mono">${esc(r.value)}</span></td>
      <td class="num mono">${r.ttl > 0 ? esc(r.ttl) : "—"}</td>
      <td>
        <div class="row-actions">
          <button class="icon-btn" data-r-act="edit" data-r-i="${i}" title="Edit">${IC.edit}</button>
          <button class="icon-btn" data-r-act="del" data-r-i="${i}" title="Delete">${IC.trash}</button>
        </div>
      </td>
    </tr>`;
  }).join("");
}

async function saveRecords() {
  const st = $("r-save-status");
  st.textContent = "saving…";
  try {
    const r = await API("/api/records", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ records: savedRecords }) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    st.textContent = ids.length ? `saved on blipc · pushed to ${ok}/${ids.length} instance${ids.length > 1 ? "s" : ""}` + (failed.length ? ` · errors: ${failed.map((k) => k + ": " + applied[k]).join(", ")}` : "") : "saved on blipc · no instance to push to yet";
    toast("records saved" + (ids.length ? ` (${ok}/${ids.length})` : ""));
    st.textContent = "";
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
}

function openRecordModal(idx) {
  const modal = $("modal-record");
  const inputs = { domain: $("r-domain"), type: $("r-type"), value: $("r-value"), ttl: $("r-ttl") };
  rGroupIndex = -1;
  if (idx >= 0) {
    rEditIndex = idx;
    $("r-modal-title").textContent = "Edit Record";
    const r = savedRecords[idx];
    inputs.domain.value = r.domain;
    inputs.type.value = r.type || "A";
    inputs.value.value = r.value;
    inputs.ttl.value = r.ttl > 0 ? r.ttl : "";
  } else {
    rEditIndex = -1;
    $("r-modal-title").textContent = "Add Record";
    inputs.domain.value = "";
    inputs.type.value = "A";
    inputs.value.value = "";
    inputs.ttl.value = "";
  }
  show("modal-record");
}

// Group records reuse the same modal: rGroupIndex selects the draft group and
// rEditIndex the record inside it.
function openGroupRecordModal(gi, ri) {
  const g = groupDraft[gi];
  if (!g) return;
  rGroupIndex = gi;
  rEditIndex = ri;
  $("r-modal-title").textContent = ri >= 0 ? "Edit Group Record" : "Add Group Record";
  if (ri >= 0) {
    const r = (g.records || [])[ri] || {};
    $("r-domain").value = r.domain || "";
    $("r-type").value = r.type || "A";
    $("r-value").value = r.value || "";
    $("r-ttl").value = r.ttl > 0 ? r.ttl : "";
  } else {
    $("r-domain").value = "";
    $("r-type").value = "A";
    $("r-value").value = "";
    $("r-ttl").value = "";
  }
  show("modal-record");
}

function saveRecord() {
  const domain = ($("r-domain").value || "").trim();
  const typ = $("r-type").value;
  const value = ($("r-value").value || "").trim();
  const ttlStr = $("r-ttl").value.trim();
  if (!domain || !value) {
    toast("domain and value are required", "err");
    return;
  }
  const ttl = ttlStr === "" ? 0 : Math.max(0, parseInt(ttlStr, 10));
  const rec = { domain, type: typ, value, ttl };
  if (rGroupIndex >= 0) {
    const g = groupDraft[rGroupIndex];
    if (!g) { hide("modal-record"); return; }
    const recs = [...(g.records || [])];
    if (rEditIndex >= 0) recs[rEditIndex] = rec;
    else recs.push(rec);
    g.records = recs;
    hide("modal-record");
    renderGroups();
    markGroupsDirty();
    return;
  }
  if (rEditIndex >= 0) {
    savedRecords[rEditIndex] = rec;
  } else {
    savedRecords = [...savedRecords, rec];
  }
  hide("modal-record");
  renderRecords();
  saveRecords();
}

$("r-type").addEventListener("change", () => {
  // Reset the value placeholder to guide the user for the selected type.
  const v = $("r-value");
  if (!v.value) v.placeholder = recordValuePlaceholder($("r-type").value);
});

$("r-add-btn").onclick = () => openRecordModal(-1);
$("r-save").onclick = saveRecord;
async function loadRecords() {
  try {
    const res = await API("/api/records");
    const d = await res.json();
    savedRecords = (d.records || []).map((r) => ({ ...r }));
    renderRecords();
  } catch (e) { toast("failed to load records: " + e.message, "err"); }
}
$("r-refresh").onclick = loadRecords;
$("r-tbody").addEventListener("click", (e) => {
  const b = e.target.closest("[data-r-act]");
  if (!b) return;
  const i = parseInt(b.dataset.rI, 10);
  if (b.dataset.rAct === "edit") openRecordModal(i);
  else if (b.dataset.rAct === "del") {
    confirmDialog("Delete record?", `Remove ${savedRecords[i].domain} (${savedRecords[i].type})?`, () => {
      savedRecords = savedRecords.filter((_, k) => k !== i);
      renderRecords();
      saveRecords();
    });
  }
});

/* ---------- client groups (split-horizon records) ---------- */
let groupDraft = [];       // working copy of the fleet-wide client groups
let groupsDirty = false;

function newGroupID() {
  return "g" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

// Accept newline, comma or space separated CIDRs / client IDs.
function parseGroupList(v) {
  return String(v || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

function markGroupsDirty() {
  groupsDirty = true;
  $("g-dirty").classList.remove("hidden");
}

function isPublicDoh(g) {
  // Any catch-all network includes every DoH client that can reach the
  // listener, whether the group selects all DoH or leaves the IDs blank.
  return (g.networks || []).some((n) => {
    const v = String(n).trim();
    if (v.startsWith("!")) return false; // exclusions do not widen the view
    // Any /0 parses to the catch-all mask, including "0.0.0.1/0".
    return v === "*" || v.endsWith("/0");
  });
}

function renderGroups() {
  const list = $("g-list");
  $("g-count").textContent = groupDraft.length + (groupDraft.length === 1 ? " group" : " groups");
  if (!groupDraft.length) {
    list.innerHTML = `<div class="panel g-empty"><div class="empty"><div class="empty-ic">${IC.users}</div><h4>No client groups</h4><p>Click "Add Group" to give a set of clients their own local DNS records.</p></div></div>`;
    return;
  }
  list.innerHTML = groupDraft.map((g, i) => {
    const recs = g.records || [];
    const publicDoh = isPublicDoh(g);
    const rows = recs.length ? recs.map((r, ri) => `<tr>
        <td><span class="mono">${esc(r.domain)}</span></td>
        <td>${esc(r.type || "A")}</td>
        <td><span class="mono">${esc(r.value)}</span></td>
        <td class="num mono">${r.ttl > 0 ? esc(r.ttl) : "—"}</td>
        <td><div class="row-actions">
          <button class="icon-btn" data-g-act="edit-rec" data-gi="${i}" data-ri="${ri}" title="Edit">${IC.edit}</button>
          <button class="icon-btn" data-g-act="del-rec" data-gi="${i}" data-ri="${ri}" title="Delete">${IC.trash}</button>
        </div></td>
      </tr>`).join("") : `<tr class="empty-row"><td colspan="5" style="color:var(--faint); padding:12px">No records in this group yet — its members fall through to the fleet-wide records.</td></tr>`;
    return `<div class="panel g-card">
      <div class="panel-head">
        <input class="input g-name" data-gi="${i}" data-g-field="name" value="${esc(g.name || "")}" maxlength="80" placeholder="Group name (e.g. Kids devices)"/>
        <span class="spacer"></span>
        <span class="badge warn${publicDoh ? "" : " hidden"}" data-public-badge title="Matches every DoH client that can reach this listener. Client IDs are self-asserted; restrict with allowed_networks.">public DoH</span>
        <span class="badge accent">${recs.length} record${recs.length === 1 ? "" : "s"}</span>
        <button class="icon-btn" data-g-act="del-group" data-gi="${i}" title="Delete group">${IC.trash}</button>
      </div>
      <div class="panel-body">
        <div class="form-grid">
          <div class="field">
            <label>Client networks <span class="faint">CIDR or * · ! excludes · one per line</span></label>
            <textarea class="input g-networks" data-gi="${i}" data-g-field="networks" rows="2" placeholder="192.168.1.0/24   ·   * = all clients">${esc((g.networks || []).join("\n"))}</textarea>
          </div>
          <div class="field">
            <label>DoH client IDs <span class="faint">optional · * = all DoH (DoH-only) · blank = plain + DoH · ! excludes</span></label>
            <input class="input g-clients" data-gi="${i}" data-g-field="clients" value="${esc((g.clients || []).join(", "))}" placeholder="kids-tablet   ·   * = all DoH"/>
            <span class="hint">Only breaks ties between equally specific networks; IDs are self-asserted.</span>
          </div>
        </div>
        <div class="row">
          <label class="faint" style="font-size:12px">Records for this group</label>
          <span class="right"></span>
          <button class="btn btn-sm" data-g-act="add-rec" data-gi="${i}">+ Add record</button>
        </div>
        <div class="table-wrap">
          <table class="tbl">
            <thead><tr><th>Domain</th><th>Type</th><th>Value</th><th>TTL</th><th style="width:100px"></th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </div>
    </div>`;
  }).join("");
}

async function loadGroups() {
  try {
    const res = await API("/api/client-groups");
    const d = await res.json();
    groupDraft = (d.groups || []).map((g) => ({
      id: g.id,
      name: g.name || "",
      networks: [...(g.networks || [])],
      clients: [...(g.clients || [])],
      records: (g.records || []).map((r) => ({ ...r })),
    }));
    groupsDirty = false;
    $("g-dirty").classList.add("hidden");
    $("g-save-status").textContent = "";
    renderGroups();
  } catch (e) { toast("failed to load client groups: " + e.message, "err"); }
}

// The wire shape of the current draft. Used by saveGroups and by the
// post-save comparison, so an edit made while the PUT was in flight is not
// silently dropped when the response lands.
function draftGroups() {
  return groupDraft.map((g) => ({
    id: g.id,
    name: (g.name || "").trim(),
    networks: (g.networks || []).map((s) => s.trim()).filter(Boolean),
    clients: (g.clients || []).map((s) => s.trim()).filter(Boolean),
    records: (g.records || []).map((r) => ({ domain: r.domain, type: r.type, value: r.value, ttl: r.ttl || 0 })),
  }));
}

async function saveGroups() {
  const btn = $("g-save");
  if (btn.disabled) return;
  const groups = draftGroups();
  const sentJSON = JSON.stringify(groups);
  const st = $("g-save-status");
  st.textContent = "saving…";
  btn.disabled = true;
  try {
    const r = await API("/api/client-groups", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ groups }) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    // Keep the live draft: the operator can edit while the PUT is in flight.
    const stillDirty = JSON.stringify(draftGroups()) !== sentJSON;
    groupsDirty = stillDirty;
    $("g-dirty").classList.toggle("hidden", !stillDirty);
    if (!stillDirty) renderGroups();
    st.textContent = (ids.length ? `saved on blipc · pushed to ${ok}/${ids.length} instance${ids.length > 1 ? "s" : ""}` + (failed.length ? ` · errors: ${failed.map((k) => k + ": " + applied[k]).join(", ")}` : "") : "saved on blipc · no instance to push to yet") + (stillDirty ? " · newer edits unsaved" : "");
    toast("client groups saved" + (ids.length ? ` (${ok}/${ids.length})` : ""), failed.length ? "err" : "ok");
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
  finally { btn.disabled = false; }
}

// A browser reload/close is the one navigation the in-app confirm cannot
// catch; keep the native prompt while the draft has unsaved edits.
window.addEventListener("beforeunload", (e) => {
  if (groupsDirty) { e.preventDefault(); e.returnValue = ""; }
});

$("g-add-btn").onclick = () => {
  let id;
  do { id = newGroupID(); } while (groupDraft.some((g) => g.id === id));
  groupDraft = [...groupDraft, { id, name: "", networks: [], clients: [], records: [] }];
  renderGroups();
  markGroupsDirty();
  const inputs = document.querySelectorAll("#g-list .g-name");
  if (inputs.length) inputs[inputs.length - 1].focus();
};
$("g-refresh").onclick = () => {
  if (groupsDirty) {
    confirmDialog("Discard unsaved changes?", "Reload the client groups from blipc and lose your edits?", loadGroups);
    return;
  }
  loadGroups();
};
$("g-save").onclick = saveGroups;

// Live-edit the draft without re-rendering (a re-render would steal focus).
$("g-list").addEventListener("input", (e) => {
  const el = e.target.closest("[data-g-field]");
  if (!el) return;
  const gi = parseInt(el.dataset.gi, 10);
  const g = groupDraft[gi];
  if (!g) return;
  const field = el.dataset.gField;
  if (field === "name") g.name = el.value;
  else if (field === "networks") g.networks = parseGroupList(el.value);
  else if (field === "clients") g.clients = parseGroupList(el.value);
  // Keep the public-DoH warning live: inputs are edited without a re-render
  // (to preserve focus), so recompute just the badge.
  const card = el.closest(".g-card");
  const badge = card && card.querySelector("[data-public-badge]");
  if (badge) badge.classList.toggle("hidden", !isPublicDoh(g));
  markGroupsDirty();
});

$("g-list").addEventListener("click", (e) => {
  const b = e.target.closest("[data-g-act]");
  if (!b) return;
  const gi = parseInt(b.dataset.gi, 10);
  const g = groupDraft[gi];
  if (!g) return;
  const act = b.dataset.gAct;
  if (act === "add-rec") {
    openGroupRecordModal(gi, -1);
  } else if (act === "edit-rec") {
    openGroupRecordModal(gi, parseInt(b.dataset.ri, 10));
  } else if (act === "del-rec") {
    const ri = parseInt(b.dataset.ri, 10);
    const rec = (g.records || [])[ri];
    confirmDialog("Delete record?", `Remove ${rec ? rec.domain : "this record"} from this group?`, () => {
      g.records = (g.records || []).filter((_, k) => k !== ri);
      renderGroups();
      markGroupsDirty();
    });
  } else if (act === "del-group") {
    confirmDialog("Delete client group?", `Delete ${g.name || g.id}? Its members will use the fleet-wide records again.`, () => {
      groupDraft = groupDraft.filter((_, k) => k !== gi);
      renderGroups();
      markGroupsDirty();
    });
  }
});

/* ---------- cache stats ---------- */
let csState = { since: "24h", page: 0 };
const CS_PAGE = 25;
async function renderCacheStats() {
  try {
    const res = await API(`/api/cache-stats?since=${csState.since}&limit=${CS_PAGE}&offset=${csState.page * CS_PAGE}`);
    const d = await res.json();
    const total = d.total || { queries: 0, cached_queries: 0, percent_cached: 0, avg_cached_us: 0, avg_fetched_us: 0 };
    const hint = "resolved (non-blocked) queries · last " + csState.since;
    $("cs-hint").textContent = hint;
    $("cs-pct").textContent = total.queries ? total.percent_cached.toFixed(1) + "%" : "—";
    $("cs-cached").textContent = total.queries ? fmt(total.cached_queries) + " / " + fmt(total.queries) : "—";
    const cachedMs = total.avg_cached_us ? fmtLat(total.avg_cached_us) : null;
    const fetchedMs = total.avg_fetched_us ? fmtLat(total.avg_fetched_us) : null;
    $("cs-latency").textContent = cachedMs || fetchedMs ? (cachedMs || "—") + " / " + (fetchedMs || "—") : "—";
    $("cs-latency-sub").textContent = "cached / fresh";
    let live = 0, limit = 0;
    for (const i of instances) {
      live += Number(i.stats && i.stats.cached) || 0;
      limit += Number(i.stats && i.stats.cache_size) || 0;
    }
    $("cs-live").textContent = fmt(live);
    $("cs-limit").textContent = limit ? fmt(limit) : "unlimited";
    const tb = $("cs-tbody");
    const per = d.per_instance || {};
    const keys = Object.keys(per);
    if (!keys.length) {
      tb.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty"><div class="empty-ic">${IC.cache}</div><h4>No data yet</h4><p>No resolved queries in this window.</p></div></td></tr>`;
    } else {
    let rows = "";
    for (const id of keys) {
      const c = per[id];
      const is = instances.find((x) => x.id === id || (x.label || "") === id);
      const label = (is && is.label) || id;
      const liveN = Number(is && is.stats && is.stats.cached) || 0;
      const limitN = Number(is && is.stats && is.stats.cache_size) || 0;
      const pct = c.queries ? c.percent_cached.toFixed(1) + "%" : "—";
      const cMs = c.avg_cached_us ? fmtLat(c.avg_cached_us) : "—";
      const fMs = c.avg_fetched_us ? fmtLat(c.avg_fetched_us) : "—";
      rows += `<tr>
        <td>${esc(label)}</td>
        <td class="num">${fmt(liveN)}${limitN ? " / " + fmt(limitN) : ""}</td>
        <td class="num">${fmt(c.cached_queries)}</td>
        <td class="num">${fmt(c.queries)}</td>
        <td class="num">${pct}</td>
        <td class="num mono">${cMs}</td>
        <td class="num mono">${fMs}</td>
      </tr>`;
    }
    tb.innerHTML = rows;
    }
    renderTopCachedDomains(d.top_cached || [], d.top_cached_total || 0);
  } catch (e) {
    $("cs-tbody").innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>Cache stats unavailable</h4><p>${esc(e.message)}</p></div></td></tr>`;
  }
}

/* ---------- cache stats: top cached domains ---------- */
function renderTopCachedDomains(list, total) {
  const tb = $("cs-top-cached-tbody");
  if (!list.length) {
    tb.innerHTML = `<tr class="empty-row"><td colspan="5"><div class="empty"><div class="empty-ic">${IC.cache}</div><h4>No data yet</h4><p>No resolved queries in this window.</p></div></td></tr>`;
  } else {
    let rows = "";
    for (const d of list) {
      const rate = d.hit_rate.toFixed(0) + "%";
      const ms = d.avg_cached_us ? fmtLat(d.avg_cached_us) : "—";
      rows += `<tr>
        <td>${esc(d.domain)}</td>
        <td class="num">${fmt(d.cache_hits)}</td>
        <td class="num">${fmt(d.cache_misses)}</td>
        <td class="num">${rate}</td>
        <td class="num mono">${ms}</td>
      </tr>`;
    }
    tb.innerHTML = rows;
  }
  const totalPages = total > 0 ? Math.ceil(total / CS_PAGE) : 1;
  const page = csState.page;
  const info = total > 0 ? `Showing ${page * CS_PAGE + 1}–${Math.min((page + 1) * CS_PAGE, total)} of ${fmt(total)}` : "No domains";
  $("cs-pages").textContent = info;
  $("cs-prev").disabled = page === 0;
  $("cs-next").disabled = page >= totalPages - 1;
}

let cState = { inst: "", since: "24h" };
let cGen = 0; // bumped per render, so a stale in-flight response cannot overwrite a newer range
let cRenderedRange = "";
let rnState = { client: "", kind: "" };
function clientCellHtml(r) {
  const name = r.name ? esc(r.name) : "";
  const ip = esc(r.client);
  return `<span class="q-cicon">${IC.device}</span>` + (name
    // Named clients show only the name; the address stays available as a
    // hover tooltip so the query log does not wrap onto a second line.
    ? `<span class="q-cname" title="${ip}">${name}</span>`
    : `<span class="mono" title="${ip}">${ip}</span>`);
}
function clientRowHtml(r) {
  const rate = r.queries > 0 ? Math.round(100 * r.blocked / r.queries) : 0;
  return `<tr>
    <td class="q-client">${clientCellHtml(r)}</td>
    <td class="num q-count">${fmt(r.queries)}</td>
    <td class="num q-count">${fmt(r.blocked)}</td>
    <td class="num q-count">${rate}%</td>
    <td class="q-time"><span class="t" data-t="${esc(r.last_seen)}" title="${esc(relTime(r.last_seen))}">…</span></td>
    <td><div class="row-actions"><button class="icon-btn" data-rename="${esc(r.client)}" data-kind="${esc(r.kind)}" title="Rename client">${IC.edit}</button></div></td>
  </tr>`;
}
async function renderClients() {
  const gen = ++cGen;
  cState.since = $("c-range").value;
  const range = rangeLabel("c-range");
  if (range !== cRenderedRange) {
    $("c-ip-count").textContent = "— · last " + range;
    $("c-client-count").textContent = "— · last " + range;
    cRenderedRange = range;
  }
  try {
    const res = await API("/api/clients?instance=" + encodeURIComponent(cState.inst) + "&since=" + encodeURIComponent(cState.since) + "&limit=250");
    if (gen !== cGen) return;
    const rows = await res.json();
    if (gen !== cGen) return;
    propsCInstanceOptions();
    const ips = rows.filter((r) => r.kind === "ip");
    const clients = rows.filter((r) => r.kind !== "ip");
    $("c-ip-count").textContent = ips.length + " · last " + range;
    $("c-client-count").textContent = clients.length + " · last " + range;
    renderClientRows($("c-ip-tbody"), ips, 6, "No origin IPs", "Nothing queried this resolver in the selected range.");
    renderClientRows($("c-client-tbody"), clients, 6, "No DoH clients", "No request included a /dns-query/{client-id} path in the selected range.");
  } catch (e) {
    if (gen !== cGen) return;
    renderClientErr($("c-ip-tbody"), e.message);
    renderClientErr($("c-client-tbody"), e.message);
  }
}
function renderClientRows(tb, rows, cols, title, msg) {
  if (!rows.length) {
    tb.innerHTML = `<tr class="empty-row"><td colspan="${cols}"><div class="empty"><div class="empty-ic">${IC.device}</div><h4>${title}</h4><p>${msg}</p></div></td></tr>`;
    return;
  }
  tb.innerHTML = rows.map(clientRowHtml).join("");
  tb.querySelectorAll(".t").forEach((t) => { t.textContent = timeAgo(t.dataset.t); });
}
function renderClientErr(tb, msg) {
  tb.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty"><div class="empty-ic">${IC.warn}</div><h4>Clients unavailable</h4><p>${esc(msg)}</p></div></td></tr>`;
}
function propsCInstanceOptions() {
  const sel = $("c-instance");
  const cur = sel.value;
  const labels = [...new Set(instances.map((i) => i.label || i.id || ""))].filter(Boolean);
  sel.innerHTML = `<option value="">All instances</option>` + labels.map((l) => `<option value="${esc(l)}" ${l === cur ? "selected" : ""}>${esc(l)}</option>`).join("");
}
function openRename(client, kind) {
  rnState.client = client;
  rnState.kind = kind;
  $("rn-title").textContent = kind === "ip" ? "Rename Origin IP" : "Rename Client";
  $("rn-raw").innerHTML = `<span class="badge ${kind === "ip" ? "" : "accent"}">${kind === "ip" ? "IP" : "client"}</span> <span class="mono">${esc(client)}</span>`;
  $("rn-input").value = "";
  show("modal-rename");
  $("rn-input").focus();
}
async function saveRename() {
  const name = $("rn-input").value.trim();
  try {
    await API("/api/client-names", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client: rnState.client, name }),
    });
    hide("modal-rename");
    toast(name ? `renamed ${rnState.client} → ${name}` : `cleared name for ${rnState.client}`);
    renderClients();
  } catch (e) { toast("rename failed: " + e.message, "err"); }
}

/* ---------- blocklist ---------- */
let polCache = {};
let blSources = [];
let blDisabled = new Set();
let blScope = { mode: "all_devices", groups: [] };
let blScopeInvalid = false;
let blGroups = [];
let blGroupsLoaded = false;
let blScopeDraft = { mode: "all_devices", groups: [] };
let blStatus = { running: false, domains: 0 };
let blStatusTimer = null;
const BL_PAGE_SIZE = 100;
let blPage = 0;
let blAllowPage = 0;
function normalizeBlScope(raw) {
  const mode = raw && raw.mode ? raw.mode : "all_devices";
  if (mode === "all_devices" || mode === "all_groups") return { mode, groups: [] };
  if (mode === "groups") {
    const groups = Array.isArray(raw && raw.groups) ? [...new Set(raw.groups.filter(Boolean))] : [];
    return { mode: "groups", groups };
  }
  return { mode: "all_devices", groups: [] };
}
function renderBlScope() {
  const title = $("bl-scope-title");
  const sub = $("bl-scope-sub");
  if (!title || !sub) return;
  if (blScopeInvalid) {
    title.textContent = "Invalid scope in config";
    sub.textContent = "Not pushed to instances until saved — choose a scope and Save";
    return;
  }
  if (blScope.mode === "all_devices") {
    title.textContent = "All devices";
    sub.textContent = "Every client is filtered by the blocklist";
    return;
  }
  if (blScope.mode === "all_groups") {
    title.textContent = "All client groups";
    sub.textContent = "Only clients in a client group are filtered; ungrouped clients bypass";
    return;
  }
  const ids = blScope.groups || [];
  const names = new Map(blGroups.map((g) => [g.id, g.name || g.id]));
  title.textContent = ids.length ? `${ids.length} client group${ids.length === 1 ? "" : "s"}` : "No groups selected";
  sub.textContent = ids.length
    ? ids.map((id) => names.get(id) || (blGroupsLoaded ? `${id} (deleted)` : id)).join(", ")
    : "No groups selected — every client bypasses";
}
function syncBlockScopeWarn() {
  const warn = $("bl-scope-empty-warn");
  if (!warn) return;
  const groupsNone = blScopeDraft.mode === "groups" && blScopeDraft.groups.length === 0;
  const allGroupsNone = blScopeDraft.mode === "all_groups" && blGroupsLoaded && blGroups.length === 0;
  warn.textContent = allGroupsNone
    ? "No client groups defined — every client will bypass the blocklist."
    : "No client groups selected — every client will bypass the blocklist.";
  warn.classList.toggle("hidden", !(groupsNone || allGroupsNone));
}
function renderBlockScopeModal() {
  $("bl-scope-all-devices").checked = blScopeDraft.mode === "all_devices";
  $("bl-scope-all-groups").checked = blScopeDraft.mode === "all_groups";
  const wrap = $("bl-scope-groups");
  const live = new Set(blGroups.map((g) => g.id));
  const stale = blGroupsLoaded && blScopeDraft.mode === "groups"
    ? blScopeDraft.groups.filter((id) => !live.has(id))
    : [];
  const liveRows = blGroups.map((g) => {
    const on = blScopeDraft.mode === "groups" && blScopeDraft.groups.includes(g.id);
    return `<label class="resolver-row">
      <input type="checkbox" class="resolver-check" data-bl-scope-group="${esc(g.id)}" ${on ? "checked" : ""}/>
      <span class="resolver-text">
        <span class="resolver-name">${esc(g.name || g.id)}</span>
        <span class="resolver-addr">${esc(g.id)}</span>
      </span>
    </label>`;
  }).join("");
  const staleRows = stale.map((id) => `<label class="resolver-row">
      <input type="checkbox" class="resolver-check" data-bl-scope-group="${esc(id)}" checked/>
      <span class="resolver-text">
        <span class="resolver-name">${esc(id)} (deleted group)</span>
        <span class="resolver-addr">Matches no clients — uncheck to remove</span>
      </span>
    </label>`).join("");
  wrap.innerHTML = liveRows + staleRows;
  wrap.querySelectorAll("[data-bl-scope-group]").forEach((cb) => cb.onchange = () => {
    const id = cb.dataset.blScopeGroup;
    if (cb.checked) {
      if (blScopeDraft.mode !== "groups") blScopeDraft = { mode: "groups", groups: [] };
      if (!blScopeDraft.groups.includes(id)) blScopeDraft.groups.push(id);
    } else if (blScopeDraft.mode === "groups") {
      blScopeDraft.groups = blScopeDraft.groups.filter((g) => g !== id);
    }
    $("bl-scope-all-devices").checked = false;
    $("bl-scope-all-groups").checked = false;
    syncBlockScopeWarn();
  });
  const empty = $("bl-scope-empty");
  if (empty) {
    empty.textContent = blGroupsLoaded
      ? "No client groups defined yet. Add them on the Client Groups page."
      : "Could not load client groups. Refresh the page to try again.";
    empty.classList.toggle("hidden", blGroupsLoaded && blGroups.length > 0);
  }
  syncBlockScopeWarn();
}
async function openBlockScopeModal() {
  blScopeDraft = { mode: blScope.mode, groups: [...(blScope.groups || [])] };
  renderBlockScopeModal();
  show("modal-block-scope");
  setTimeout(() => $("bl-scope-all-devices").focus(), 30);
  try {
    const r = await API("/api/client-groups");
    const d = await r.json();
    blGroups = (d.groups || []).map((g) => ({ id: g.id, name: g.name || g.id }));
    blGroupsLoaded = true;
    renderBlockScopeModal();
  } catch (e) {}
}
$("bl-scope-all-devices").onchange = (e) => {
  if (e.target.checked) blScopeDraft = { mode: "all_devices", groups: [] };
  else if (blScopeDraft.mode === "all_devices") blScopeDraft = { mode: "groups", groups: [] };
  renderBlockScopeModal();
};
$("bl-scope-all-groups").onchange = (e) => {
  if (e.target.checked) blScopeDraft = { mode: "all_groups", groups: [] };
  else if (blScopeDraft.mode === "all_groups") blScopeDraft = { mode: "groups", groups: [] };
  renderBlockScopeModal();
};
async function saveBlockScope() {
  const btn = $("bl-scope-save");
  if (btn.disabled) return;
  const scope = blScopeDraft.mode === "groups"
    ? { mode: "groups", groups: [...new Set(blScopeDraft.groups)] }
    : { mode: blScopeDraft.mode, groups: [] };
  btn.disabled = true;
  try {
    const r = await API("/api/blocklist/scope", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ scope }) });
    const d = await r.json();
    blScope = scope;
    blScopeInvalid = false;
    renderBlScope();
    hide("modal-block-scope");
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    toast(ids.length
      ? `blocklist scope saved · pushed to ${ok}/${ids.length} instance${ids.length > 1 ? "s" : ""}` + (failed.length ? ` · errors: ${failed.map((k) => k + ": " + applied[k]).join(", ")}` : "")
      : "blocklist scope saved · no instance to push to yet", failed.length ? "err" : "ok");
  } catch (e) {
    toast("save scope failed: " + e.message, "err");
  } finally {
    btn.disabled = false;
  }
}
$("bl-scope-select").onclick = openBlockScopeModal;
$("bl-scope-save").onclick = saveBlockScope;
$("modal-block-scope").addEventListener("keydown", (e) => {
  if (e.key === "Escape") { hide("modal-block-scope"); $("bl-scope-select").focus(); }
});
$("modal-block-scope").addEventListener("click", (e) => {
  if (e.target.closest("[data-close]")) setTimeout(() => $("bl-scope-select").focus(), 0);
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("modal-block-scope").classList.contains("hidden")) {
    hide("modal-block-scope");
    $("bl-scope-select").focus();
  }
});
async function loadBlocklist() {
  try {
    const [r, gr] = await Promise.all([
      API("/api/blocklist?limit=2000"),
      API("/api/client-groups").catch(() => null),
    ]);
    const d = await r.json();
    let groupsLoaded = false;
    if (gr && gr.ok) {
      try {
        const gd = await gr.json();
        blGroups = (gd.groups || []).map((g) => ({ id: g.id, name: g.name || g.id }));
        blGroupsLoaded = true;
        groupsLoaded = true;
      } catch (e) {}
    }
    if (!groupsLoaded) toast("failed to load client groups", "err");
    blDomains = d.domains || [];
    blAllowed = d.allowed || [];
    if (Array.isArray(d.sources)) blSources = d.sources.slice();
    if (d.status) blStatus = d.status;
    blScope = normalizeBlScope(d.scope);
    blScopeInvalid = !!d.scope_invalid;
    blDisabled = new Set((d.status && d.status.disabled) || []);
    blSourceStats = (d.status && d.status.source_stats) || [];
    blAutoHours = (d.status && d.status.auto_update_hours) || 0;
    blNextUpdate = (d.status && d.status.next_update) || null;
    renderBlocklist();
    renderAllowList();
    renderSources();
    renderBlStatus();
    renderBlScope();
    if (blStatus.running) startBlStatusPoll();
  } catch (e) {}
}
function renderBlocklist() {
  const f = ($("bl-filter")?.value || "").toLowerCase();
  const list = blDomains.filter((d) => !f || d.includes(f));
  $("bl-count").textContent = fmt(blDomains.length);
  const ul = $("bl-list");
  if (!list.length) {
    ul.innerHTML = `<div class="empty"><div class="empty-ic">${IC.block}</div><h4>No custom blocked domains</h4><p>Domains added as Block are stored separately from the list sources and are never overwritten.</p></div>`;
    renderPager("bl-pager", list, 0, blPage, (p) => { blPage = p; renderBlocklist(); });
    return;
  }
  const pages = Math.ceil(list.length / BL_PAGE_SIZE);
  if (blPage >= pages) blPage = pages - 1;
  const start = blPage * BL_PAGE_SIZE;
  ul.innerHTML = list.slice(start, start + BL_PAGE_SIZE).map((d) => `<li><span class="mono grow">${esc(d)}</span><button class="icon-btn" data-rm="${esc(d)}" title="Remove">${IC.trash}</button></li>`).join("");
  ul.querySelectorAll("[data-rm]").forEach((b) => b.onclick = async () => {
    try { await API("/api/blocklist", { method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: b.dataset.rm }) }); toast("removed " + b.dataset.rm); loadBlocklist(); }
    catch (e) { toast("remove failed", "err"); }
  });
  renderPager("bl-pager", list, pages, blPage, (p) => { blPage = p; renderBlocklist(); });
}
function renderAllowList() {
  const ul = $("bl-list-allow");
  const cnt = $("bl-count-allow");
  if (!ul) return;
  const f = ($("bl-filter-allow")?.value || "").toLowerCase();
  const list = blAllowed.filter((d) => !f || d.includes(f));
  if (cnt) cnt.textContent = fmt(blAllowed.length);
  if (!list.length) {
    ul.innerHTML = `<div class="empty"><div class="empty-ic">${IC.shield}</div><h4>No custom allowed domains</h4><p>Domains added as Allow are never blocked, even if a list source contains them.</p></div>`;
    renderPager("bl-pager-allow", list, 0, blAllowPage, (p) => { blAllowPage = p; renderAllowList(); });
    return;
  }
  const pages = Math.ceil(list.length / BL_PAGE_SIZE);
  if (blAllowPage >= pages) blAllowPage = pages - 1;
  const start = blAllowPage * BL_PAGE_SIZE;
  ul.innerHTML = list.slice(start, start + BL_PAGE_SIZE).map((d) => `<li><span class="mono grow">${esc(d)}</span><button class="icon-btn" data-rm-allow="${esc(d)}" title="Remove">${IC.trash}</button></li>`).join("");
  ul.querySelectorAll("[data-rm-allow]").forEach((b) => b.onclick = async () => {
    try { await API("/api/blocklist", { method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: b.dataset.rmAllow, allow: true }) }); toast("removed " + b.dataset.rmAllow); loadBlocklist(); }
    catch (e) { toast("remove failed", "err"); }
  });
  renderPager("bl-pager-allow", list, pages, blAllowPage, (p) => { blAllowPage = p; renderAllowList(); });
}
function renderPager(elId, list, pages, cur, goto) {
  const el = $(elId);
  if (!el) return;
  if (pages <= 1) { el.style.display = "none"; el.innerHTML = ""; return; }
  el.style.display = "flex";
  el.innerHTML = `<span class="pager-info">${fmt(list.length)} domain${list.length === 1 ? "" : "s"} · page ${cur + 1} of ${pages}</span><span class="pager-btns"><button data-pg="prev" ${cur === 0 ? "disabled" : ""}>← Prev</button><button data-pg="next" ${cur >= pages - 1 ? "disabled" : ""}>Next →</button></span>`;
  el.querySelector("[data-pg='prev']").onclick = () => { if (cur > 0) goto(cur - 1); };
  el.querySelector("[data-pg='next']").onclick = () => { if (cur < pages - 1) goto(cur + 1); };
}
function renderSources() {
  const tb = $("bl-src-tbody");
  if (tb) {
    if (!blSources.length) {
      tb.innerHTML = `<tr class="empty-row"><td colspan="5"><div class="empty"><div class="empty-ic">${IC.block}</div><h4>No sources</h4><p>Add a list URL (AdBlock Plus or hosts format) above and hit Update now.</p></div></td></tr>`;
    } else {
      const byUrl = {};
      blSourceStats.forEach((s) => byUrl[s.url] = s);
      tb.innerHTML = blSources.map((u) => {
        const s = byUrl[u] || {};
        const n = s.domains || 0;
        const err = s.error || "";
        const upd = s.last_update ? relTime(s.last_update) : "—";
        const off = blDisabled.has(u);
        const status = off ? `<span class="badge">disabled</span>`
          : err ? `<span class="badge err" title="${esc(err)}">error</span>`
          : n ? `<span class="badge on"><span class="dot on"></span>active</span>`
          : `<span class="badge">new</span>`;
        return `<tr${off ? ` class="bl-src-off"` : ""}>
          <td>
            <div class="bl-src-name">
              <span class="bl-src-fav">${IC.globe}</span>
              <span class="mono" title="${esc(u)}">${esc(u)}</span>
            </div>
            ${err ? `<div class="cell-sub bl-src-err">${esc(err)}</div>` : ""}
          </td>
          <td class="num"><span class="bl-src-domains">${n ? fmt(n) : "—"}</span></td>
          <td class="cell-sub">${upd}</td>
          <td>${status}</td>
          <td style="text-align:right">
            <label class="switch" title="${off ? "Enable source" : "Disable source"}">
              <input type="checkbox" data-tgl-src="${esc(u)}" ${off ? "" : "checked"}/><i></i>
            </label>
            <button class="icon-btn" data-rm-src="${esc(u)}" title="Remove source" style="width:28px;height:28px">${IC.x}</button>
          </td>
        </tr>`;
      }).join("");
    }
    tb.querySelectorAll("[data-tgl-src]").forEach((b) => b.onchange = () => toggleSource(b.dataset.tglSrc));
    tb.querySelectorAll("[data-rm-src]").forEach((b) => b.onclick = () => removeSource(b.dataset.rmSrc));
  }
  const sel = $("s-bl-sources");
  if (sel) {
    sel.innerHTML = blSources.length
      ? blSources.map((u) => `<div class="row" style="gap:8px"><span class="mono grow" title="${esc(u)}">${esc(u)}</span></div>`).join("")
      : `<span class="hint">No sources. Add them on the Blocklists page.</span>`;
  }
  const cnt = $("bl-src-count");
  if (cnt) cnt.textContent = blSources.length ? `${blSources.length} source${blSources.length > 1 ? "s" : ""}` : "0";
  const ah = $("bl-auto-hours");
  if (ah) ah.value = blAutoHours || 0;
}
function renderBlStatus() {
  const st = $("bl-import-status");
  const badge = $("s-blsync");
  const enabled = blSources.length - blDisabled.size;

  const sd = $("bl-stat-domains");
  if (sd) sd.textContent = fmt(blStatus.domains || 0);
  const ss = $("bl-stat-sources");
  if (ss) ss.textContent = blSources.length;
  const sss = $("bl-stat-sources-sub");
  if (sss) sss.textContent = `${enabled} enabled${blDisabled.size ? ` · ${blDisabled.size} disabled` : ""}`;
  const su = $("bl-stat-updated");
  if (su) su.textContent = validDate(blStatus.last_update) ? relTime(blStatus.last_update) : "—";
  const sus = $("bl-stat-updated-sub");
  if (sus) sus.textContent = validDate(blStatus.last_update) ? new Date(blStatus.last_update).toLocaleString() : "no updates yet";
  const sn = $("bl-stat-next");
  if (sn) sn.textContent = validDate(blNextUpdate) ? relTime(blNextUpdate) : "—";
  const sns = $("bl-stat-next-sub");
  if (sns) sns.textContent = blAutoHours ? `every ${blAutoHours}h` : "auto-update off";

  const bar = $("bl-import-bar-fill");
  const bwrap = $("bl-import-progress");
  const btxt = $("bl-import-bar-text");
  if (blStatus.running) {
    if (bwrap) bwrap.style.display = "flex";
    const n = blStatus.source_total || blSources.length || 1;
    const done = blStatus.source_done || 0;
    if (bar) bar.style.width = Math.min(100, Math.round((done / n) * 100)) + "%";
    if (btxt) btxt.textContent = `${done}/${n} sources${blStatus.current_url ? " · " + esc(blStatus.current_url) : ""}`;
  } else if (bwrap) {
    bwrap.style.display = "none";
  }

  if (st) {
    if (blStatus.running) {
      st.innerHTML = `<b>Syncing…</b> ${blStatus.source_done || 0}/${blStatus.source_total || blSources.length || 1} ${esc(blStatus.current_url || "")} · <b>${fmt(blStatus.domains)}</b> domains`;
    } else if (validDate(blStatus.last_update)) {
      const errs = (blStatus.errors || []).filter(Boolean).length;
      let txt = `${fmt(blStatus.domains)} domains · updated ${esc(new Date(blStatus.last_update).toLocaleTimeString())}`;
      if (validDate(blNextUpdate)) txt += ` · auto next ${esc(new Date(blNextUpdate).toLocaleString())}`;
      st.innerHTML = txt + (errs ? ` · <span style="color:var(--red)">${errs} error${errs > 1 ? "s" : ""}</span>` : "");
    } else {
      st.innerHTML = "No sources yet. Add list URLs (AdBlock Plus or hosts format) and hit Update now.";
    }
  }
  if (badge) {
    if (blStatus.running) { badge.textContent = "syncing…"; badge.classList.add("accent"); }
    else if (blSources.length) { badge.textContent = `${blSources.length} src · ${fmt(blStatus.domains)}${blAutoHours ? " · " + blAutoHours + "h" : ""}`; badge.classList.remove("accent"); }
    else { badge.textContent = "off"; badge.classList.remove("accent"); }
  }
  renderBlLog();
}
function renderBlLog() {
  const el = $("bl-log");
  if (!el) return;
  const lines = blStatus.log || [];
  if (!lines.length) {
    el.innerHTML = blStatus.running
      ? `<div class="term-empty">starting…</div>`
      : `<div class="term-empty">Press "Update now" to watch a live import.</div>`;
    return;
  }
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  el.innerHTML = lines.map((l) => {
    const cls = /failed|error/i.test(l) ? "t-err" : /ok:|merged|persisted|distributed|finished/.test(l) ? "t-ok" : "";
    return `<div class="${cls}">${esc(l)}</div>`;
  }).join("");
  if (atBottom) el.scrollTop = el.scrollHeight;
}
function removeSource(u) {
  blSources = blSources.filter((s) => s !== u);
  blDisabled.delete(u);
  renderSources();
}
async function toggleSource(u) {
  const enable = blDisabled.has(u);
  try {
    await API("/api/blocklist/source", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: u, enabled: enable }) });
    if (enable) blDisabled.delete(u); else blDisabled.add(u);
    toast(enable ? "source enabled — re-importing" : "source disabled — re-importing");
    renderSources();
    startBlStatusPoll();
  } catch (e) { toast("failed to toggle source: " + e.message, "err"); }
}
function startBlStatusPoll() {
  if (blStatusTimer) return;
  blStatusTimer = setInterval(async () => {
    if (current !== "blocklist") return;
    try {
      const r = await API("/api/blocklist/status");
      const d = await r.json();
      blStatus = d;
      renderBlStatus();
      if (!d.running) { clearInterval(blStatusTimer); blStatusTimer = null; loadBlocklist(); }
    } catch (e) {}
  }, 1000);
}
async function updateBlocklist() {
  const urls = blSources.filter((u) => u.trim());
  if (!urls.length) return toast("add at least one source URL", "err");
  const st = $("bl-import-status");
  st.innerHTML = "<b>Syncing…</b>";
  try {
    await API("/api/blocklist/sources", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls }) });
    toast("fetching blocklist sources");
    startBlStatusPoll();
  } catch (e) { st.textContent = "failed: " + e.message; toast("update failed: " + e.message, "err"); }
}

async function renderPolicies() {
  const tb = $("pol-tbody");
  if (!instances.length) {
    tb.innerHTML = `<tr class="empty-row"><td colspan="3"><div class="empty"><div class="empty-ic">${IC.block}</div><h4>No instances to scope policies</h4><p>Policies filter DNS per-network on a blipd instance.</p></div></td></tr>`;
    return;
  }
  tb.innerHTML = instances.map((i) => `<tr>
    <td><span class="dot ${i.online?"on":"off"}"></span> ${esc(i.label || i.id)}</td>
    <td class="cell-sub" id="pol-sum-${esc(i.id)}">—</td>
    <td style="text-align:right"><button class="btn btn-sm btn-ghost" data-policies="${esc(i.id)}">${IC.shield} Manage</button></td>
  </tr>`).join("");
  tb.querySelectorAll("[data-policies]").forEach((b) => b.onclick = () => openPolicyModal(b.dataset.policies));
  // fetch summaries async
  for (const i of instances) {
    try {
      const r = await API("/api/instances/" + encodeURIComponent(i.id) + "/policies");
      const d = await r.json();
      polCache[i.id] = d;
      const el = $("pol-sum-" + i.id);
      if (el) {
        const ids = [ ...(d.default && d.default.id ? [`<span class="tag">${esc(d.default.id)}*</span>`] : []), ...(d.policies||[]).map((p) => `<span class="tag">${esc(p.id)}</span>`) ];
        el.innerHTML = ids.length ? `<span class="pill-list">${ids.join("")}</span>` : "default only";
      }
    } catch {}
  }
}

let polInstance = null, polEditing = null;
async function openPolicyModal(id) {
  polInstance = id; polEditing = null;
  $("pol-inst").textContent = id;
  $("pol-list").classList.remove("hidden");
  $("pol-edit").classList.add("hidden");
  $("p-save").classList.add("hidden");
  $("pol-back").style.display = "none";
  $("pol-new").style.display = "";
  const tb = $("pol-list-tbody");
  let d = polCache[id];
  if (!d) { try { const r = await API("/api/instances/" + encodeURIComponent(id) + "/policies"); d = await r.json(); polCache[id] = d; } catch (e) {} }
  d = d || { default: {}, policies: [] };
  const rows = [...(d.default && d.default.id ? [d.default] : []), ...(d.policies || [])];
  tb.innerHTML = rows.length ? rows.map((p) => `<tr>
    <td style="font-weight:600">${esc(p.id)}${d.default && p.id === d.default.id ? ' <span class="badge accent">default</span>' : ""}</td>
    <td class="mono" style="font-size:12px">${esc((p.networks||[]).join(", ") || "all")}</td>
    <td class="mono" style="font-size:12px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc((p.block||[]).slice(0,3).join(", "))}${(p.block||[]).length>3?"…":""}</td>
    <td><span class="badge">${esc(p.block_action||"-")}</span></td>
    <td><button class="icon-btn" data-pedit="${esc(p.id)}" data-pdef="${d.default && p.id===d.default.id?1:0}" title="Edit">${IC.edit}</button></td>
  </tr>`).join("") : `<tr class="empty-row"><td colspan="5"><div class="empty"><div class="empty-ic">${IC.set}</div><h4>No policies</h4><p>Queries fall through to the instance default.</p></div></td></tr>`;
  tb.querySelectorAll("[data-pedit]").forEach((b) => b.onclick = () => editPolicy(id, b.dataset.pedit, b.dataset.pdef === "1"));
  show("modal-policy");
}

function newPolicy() {
  if (!polInstance) return;
  polEditing = null;
  $("pol-list").classList.add("hidden");
  $("pol-edit").classList.remove("hidden");
  $("p-save").classList.remove("hidden");
  $("pol-back").style.display = "";
  $("pol-new").style.display = "none";
  $("p-id").value = ""; $("p-networks").value = ""; $("p-block").value = ""; $("p-allow").value = ""; $("p-action").value = "nxdomain"; $("p-upstream").value = ""; $("p-log").checked = true;
  polEditClients = [];
}
function editPolicy(inst, pid, isDefault) {
  const d = polCache[inst]; if (!d) return;
  const p = isDefault ? d.default : (d.policies||[]).find((x) => x.id === pid);
  if (!p) return;
  newPolicy();
  if (isDefault) { $("p-id").value = ""; $("p-id").disabled = true; } else { $("p-id").value = p.id; $("p-id").disabled = false; }
  $("p-networks").value = (p.networks||[]).join(" ");
  $("p-block").value = (p.block||[]).join("\n");
  $("p-allow").value = (p.allow||[]).join("\n");
  $("p-action").value = p.block_action || "nxdomain";
  $("p-upstream").value = p.upstream || "";
  $("p-log").checked = p.log !== false;
  polEditing = pid;
  $("pol-back").onclick = () => { openPolicyModal(polInstance); };
  polEditDefault = !!isDefault;
  // The editor has no field for DoH client IDs yet, but save PUTs the whole
  // policy: carry the loaded value through so saving does not silently drop
  // the client bindings.
  polEditClients = p.clients || [];
}
let polEditDefault = false, polEditClients = [];
async function savePolicy() {
  if (!polInstance) return;
  const p = {
    id: polEditDefault ? (polCache[polInstance]?.default?.id || "default") : $("p-id").value.trim(),
    networks: ($("p-networks").value.match(/\S+/g) || []),
    block: $("p-block").value.split("\n").map((s) => s.trim()).filter(Boolean),
    allow: $("p-allow").value.split("\n").map((s) => s.trim()).filter(Boolean),
    block_action: $("p-action").value,
    log: $("p-log").checked,
    upstream: $("p-upstream").value.trim(),
    clients: polEditClients,
  };
  if (!p.id) return toast("policy id required", "err");
  try {
    await API("/api/instances/" + encodeURIComponent(polInstance) + "/policy", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(p) });
    toast("policy saved"); delete polCache[polInstance]; openPolicyModal(polInstance); refresh();
  } catch (e) { toast("save failed: " + e.message, "err"); }
}

/* ---------- settings ---------- */
/* ---------- upstream editor (named servers + conditional forwarding) ---------- */
// A server is {name, address, priority, trust_ad}. priority 0 = route-only
// (never part of the automatic rotation); 1+ = auto-failover order (lower
// first). trust_ad = may this server's DNSSEC AD bit be served; undefined
// means the transport default (DoT/DoH yes, plain UDP/TCP no).
function trustDefault(address) {
  const a = String(address || "").trim().toLowerCase();
  return a.startsWith("tls://") || a.startsWith("https://") || a.startsWith("doh://");
}
function effectiveTrust(u) {
  return typeof u.trust_ad === "boolean" ? u.trust_ad : trustDefault(u.address);
}
function serverRow(u, maxPrio) {
  const row = document.createElement("div");
  row.className = "up-row";
  const top = Math.max(5, Number(maxPrio) || 0, Number(u.priority) || 0);
  let prio = "";
  for (let p = 0; p <= top; p++) {
    prio += `<option value="${p}" ${(Number(u.priority) || 0) === p ? "selected" : ""}>${p === 0 ? "0 · route-only" : p + " · failover"}</option>`;
  }
  row.dataset.trust = effectiveTrust(u) ? "1" : "0";
  row.dataset.trustTouched = typeof u.trust_ad === "boolean" ? "1" : "0";
  row.innerHTML = `
    <input class="input up-name" placeholder="name (e.g. quad9)" value="${esc(u.name || "")}"/>
    <input class="input up-addr" placeholder="tls://1.1.1.1 (DoT:853), 9.9.9.9 (udp:53) or https://1.1.1.1/dns-query" title="${esc(u.address || "")}" value="${esc(u.address || "")}"/>
    <select class="select up-prio" title="Priority — 1+ joins the failover rotation (lower first); 0 = route-only">${prio}</select>
    <input class="input up-timeout" type="number" min="1" title="Seconds to wait before failing over to the next server (default 5)" placeholder="5" value="${esc(u.timeout_sec ?? "")}"/>
    <button class="icon-btn up-del" title="Remove" aria-label="Remove server">${IC.trash}</button>`;
  const addrIn = row.querySelector(".up-addr");
  // Until the operator picks resolvers explicitly, follow the transport
  // default while the address is typed (DoT/DoH trusted, plain UDP/TCP not).
  addrIn.oninput = () => {
    addrIn.title = addrIn.value;
    if (row.dataset.trustTouched === "1") return;
    row.dataset.trust = trustDefault(addrIn.value) ? "1" : "0";
    syncDNSSECUI();
  };
  row.querySelector(".up-del").onclick = () => {
    row.remove();
    markDirty("servers");
    refreshRouteServerOptions();
    syncDNSSECUI();
  };
  return row;
}
function renderServerList(list, effective) {
  const wrap = $("s-upstream-list");
  wrap.innerHTML = "";
  const eff = effective || list;
  // Instance scope without its own override: show the inherited servers as
  // rows so their trust_ad values can be picked in the DNSSEC modal (saving
  // materializes the list).
  const rows = list.length ? list : eff;
  const maxPrio = Math.max(0, ...eff.map((u) => Number(u.priority) || 0), eff.length + 1);
  for (const u of rows) wrap.appendChild(serverRow(u, maxPrio));
  if (!list.length) {
    wrap.insertAdjacentHTML("afterbegin", eff.length
      ? `<div class="hint" style="padding:2px 0 6px">No instance override — these are the inherited fleet-wide servers. Saving an edited list here replaces them for this instance.</div>`
      : `<div class="hint" style="padding:2px 0 6px">No named resolvers — the automatic rotation is disabled.</div>`);
  }
  const auto = eff.filter((u) => (u.priority || 0) > 0).length;
  if (auto === 1) {
    wrap.insertAdjacentHTML("beforeend", `<div class="hint" style="padding:0 0 6px;color:var(--amber)">Only one server in the automatic rotation (priority 1+) — no failover partner: while it is unreachable, every query that does not match a route fails. Add a second server from a different provider.</div>`);
  } else if (auto === 0 && eff.length) {
    wrap.insertAdjacentHTML("beforeend", `<div class="hint" style="padding:0 0 6px;color:var(--amber)">No server has priority 1+ — the automatic rotation is off, so queries without a matching route have no upstream. Give the public servers a priority (1, 2, …).</div>`);
  }
}
function collectServers() {
  return [...document.querySelectorAll("#s-upstream-list .up-row")].map((row) => ({
    name: row.querySelector(".up-name").value.trim(),
    address: row.querySelector(".up-addr").value.trim(),
    priority: parseInt(row.querySelector(".up-prio").value, 10) || 0,
    timeout_sec: parseInt(row.querySelector(".up-timeout").value, 10) || 0,
    trust_ad: row.dataset.trust === "1",
  })).filter((s) => s.address !== "");
}

// Resolvers eligible for the DNSSEC trust picker: rows with a non-empty
// address (a half-typed new row does not count).
function dnssecRows() {
  return [...document.querySelectorAll("#s-upstream-list .up-row")]
    .filter((row) => row.querySelector(".up-addr").value.trim() !== "");
}

// DNSSEC editor: the master toggle plus a resolver picker. "All trusted" is
// just the picker's full state, so there is no separate all-servers checkbox.
function syncDNSSECUI() {
  const on = $("s-dnssec").checked;
  $("s-dnssec-opts").classList.toggle("hidden", !on);
  if (!on) {
    $("s-dnssec-warn").textContent = "";
    return;
  }
  const rows = dnssecRows();
  const trusted = rows.filter((row) => row.dataset.trust === "1");
  const pick = $("s-dnssec-select");
  pick.disabled = rows.length === 0;
  const n = rows.length;
  $("s-dnssec-selected-title").textContent = !n
    ? "Add an upstream server first"
    : trusted.length === n
      ? `All ${n} resolver${n === 1 ? "" : "s"} trusted`
      : `${trusted.length} of ${n} resolver${n === 1 ? "" : "s"} trusted`;
  $("s-dnssec-selected-sub").textContent = trusted.map((row) =>
    row.querySelector(".up-name").value.trim() || row.querySelector(".up-addr").value.trim()
  ).join(", ");
  $("s-dnssec-warn").textContent = n && !trusted.length
    ? "No upstream is trusted — AD will always be discarded."
    : "";
}

function loadDNSSECEditor() {
  const instance = scopeState !== "default";
  const o = instance ? (savedOverrides[scopeState] || {}) : {};
  const hasOverride = typeof o.dnssec === "boolean";
  $("s-dnssec-inherit-wrap").classList.toggle("hidden", !instance);
  $("s-dnssec-inherit").checked = instance && !hasOverride;
  if (instance) {
    $("s-dnssec").checked = hasOverride ? o.dnssec : savedDNSSEC;
    $("s-dnssec").disabled = !hasOverride;
  } else {
    $("s-dnssec").checked = savedDNSSEC;
    $("s-dnssec").disabled = false;
  }
  syncDNSSECUI();
}

$("s-dnssec").addEventListener("change", syncDNSSECUI);
$("s-dnssec-inherit").addEventListener("change", (e) => {
  $("s-dnssec").disabled = e.target.checked;
  if (e.target.checked) $("s-dnssec").checked = savedDNSSEC;
  syncDNSSECUI();
});

/* ---------- resolver picker (UniFi-style modal) ---------- */
let resolverModal = []; // working copy: {row, name, address, plaintext, checked, initial}
function resolverIcon(address) {
  const a = String(address || "").toLowerCase();
  if (a.startsWith("https://") || a.startsWith("doh://")) return `<span class="resolver-ic doh">DoH</span>`;
  if (a.startsWith("tls://")) return `<span class="resolver-ic dot">DoT</span>`;
  return `<span class="resolver-ic udp">UDP</span>`;
}
function visibleResolverModal() {
  const q = $("resolver-search").value.trim().toLowerCase();
  return resolverModal.filter((e) => !q || e.name.toLowerCase().includes(q) || e.address.toLowerCase().includes(q));
}
function syncResolverAll() {
  const visible = visibleResolverModal();
  const selected = visible.filter((e) => e.checked).length;
  const all = $("resolver-all");
  all.checked = visible.length > 0 && selected === visible.length;
  all.indeterminate = selected > 0 && selected < visible.length;
  all.disabled = visible.length === 0;
}
function renderResolverList() {
  const visible = visibleResolverModal();
  const list = $("resolver-list");
  list.innerHTML = visible.map((e) => `
    <label class="resolver-row" data-idx="${resolverModal.indexOf(e)}">
      <input type="checkbox" class="resolver-check" ${e.checked ? "checked" : ""}/>
      ${resolverIcon(e.address)}
      <span class="grow resolver-text">
        <span class="resolver-name">${esc(e.name)}</span>
        <span class="resolver-addr">${esc(e.address)}</span>
      </span>
      ${e.plaintext ? `<span class="resolver-warn" title="Plaintext upstream — only tick on a trusted path (loopback/LAN)">${IC.warn}</span>` : ""}
    </label>`).join("");
  list.querySelectorAll(".resolver-row").forEach((el) => {
    const entry = resolverModal[Number(el.dataset.idx)];
    el.querySelector(".resolver-check").onchange = (ev) => {
      entry.checked = ev.target.checked;
      syncResolverAll();
    };
  });
  $("resolver-empty").classList.toggle("hidden", visible.length > 0);
  syncResolverAll();
}
function openResolverModal() {
  const rows = dnssecRows();
  if (!rows.length) return;
  resolverModal = rows.map((row) => {
    const address = row.querySelector(".up-addr").value.trim();
    const name = row.querySelector(".up-name").value.trim() || address;
    const checked = row.dataset.trust === "1";
    return { row, name, address, plaintext: !trustDefault(address), checked, initial: checked };
  });
  $("resolver-search").value = "";
  renderResolverList();
  show("modal-resolvers");
  setTimeout(() => $("resolver-search").focus(), 30);
}
$("s-dnssec-select").onclick = openResolverModal;
$("resolver-search").oninput = renderResolverList;
$("resolver-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape") { hide("modal-resolvers"); $("s-dnssec-select").focus(); }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("modal-resolvers").classList.contains("hidden")) {
    hide("modal-resolvers");
    $("s-dnssec-select").focus();
  }
});
$("modal-resolvers").addEventListener("click", (e) => {
  if (e.target.closest("[data-close]")) setTimeout(() => $("s-dnssec-select").focus(), 0);
});
$("resolver-all").onchange = (e) => {
  const on = e.target.checked;
  for (const entry of visibleResolverModal()) entry.checked = on;
  renderResolverList();
};
$("resolver-save").onclick = () => {
  let changed = false;
  for (const entry of resolverModal) {
    if (entry.checked === entry.initial) continue;
    entry.row.dataset.trust = entry.checked ? "1" : "0";
    entry.row.dataset.trustTouched = "1";
    changed = true;
  }
  if (changed) markDirty("servers");
  hide("modal-resolvers");
  syncDNSSECUI();
  $("s-dnssec-select").focus();
};

// Any edit in the server list marks it dirty, so an instance-scope save does
// not materialize an inherited list just to save the DNSSEC toggle.
// A route is {name, qname_suffix, server, client_cidr, disabled}. server
// references a named server by name; matching queries are forwarded to it.
// The leading checkbox is the enable/disable switch (a disabled route is kept
// but never matches queries).
function routeRow(r, serverOpts) {
  const row = document.createElement("div");
  row.className = "cf-row" + (r.disabled ? " cf-off" : "");
  const opts = serverOpts.map((s) => `<option value="${esc(s.name)}" ${s.name === r.server ? "selected" : ""}>${esc(s.name || "server#" + s.address)}</option>`).join("");
  const extra = r.server && !serverOpts.some((s) => s.name === r.server) ? `<option value="${esc(r.server)}" selected>${esc(r.server)}</option>` : "";
  const placeholder = `<option value="" ${r.server ? "" : "selected"}>Choose server</option>`;
  const fallback = opts ? "" : `<option value="">(add a server first)</option>`;
  const on = !r.disabled ? "checked" : "";
  row.innerHTML = `
    <input class="cf-on" type="checkbox" aria-label="Route enabled" title="Enabled — off keeps the rule but it never matches" ${on}/>
    <input class="input cf-name" placeholder="label" value="${esc(r.name || "")}"/>
    <input class="input cf-suffix" placeholder=".corp." title="Query name suffix to match (trailing dot optional)" value="${esc(r.qname_suffix || "")}"/>
    <select class="select cf-server" title="Named upstream server for matching queries">${placeholder}${extra}${opts}${fallback}</select>
    <input class="input cf-cidr" placeholder="all clients" title="Client source CIDR (blank = all clients)" value="${esc(r.client_cidr === "0.0.0.0/0" ? "" : (r.client_cidr || ""))}"/>
    <button class="icon-btn cf-del" title="Remove" aria-label="Remove route">${IC.trash}</button>`;
  row.querySelector(".cf-on").onchange = (e) => row.classList.toggle("cf-off", !e.target.checked);
  row.querySelector(".cf-del").onclick = () => { row.remove(); markDirty("routes"); };
  return row;
}
// defaultLocalPTRRoute is the built-in "local PTR forwarding" rule: reverse-DNS
// lookups forwarded to a local resolver (the operator picks it from the server
// dropdown). Seeded as a default rule, disabled, in the fleet-wide editor.
function defaultLocalPTRRoute() {
  return { name: "local-ptr", qname_suffix: ".in-addr.arpa.", server: "", client_cidr: "", disabled: true };
}
function renderRouteList(routes, serverOpts) {
  const wrap = $("s-cf-list");
  wrap.innerHTML = "";
  for (const r of routes) wrap.appendChild(routeRow(r, serverOpts));
  if (!routes.length) {
    wrap.innerHTML = `<div class="hint" style="padding:2px 0 6px">No routes — queries use the rotation above. <button type="button" class="btn btn-sm" id="s-cf-template">Add local-PTR template</button></div>`;
    $("s-cf-template").onclick = () => {
      wrap.innerHTML = "";
      wrap.appendChild(routeRow(defaultLocalPTRRoute(), serverOpts));
      markDirty("routes");
    };
  }
}
function collectRoutes() {
  return [...document.querySelectorAll("#s-cf-list .cf-row")].map((row) => ({
    name: row.querySelector(".cf-name").value.trim(),
    qname_suffix: row.querySelector(".cf-suffix").value.trim(),
    server: row.querySelector(".cf-server").value,
    client_cidr: row.querySelector(".cf-cidr").value.trim(),
    disabled: !row.querySelector(".cf-on").checked,
  })).filter((r) => r.qname_suffix !== "" || r.server !== "");
}
// refreshRouteServerOptions re-populates every conditional-forwarding server
// dropdown with the servers currently in the editor (after adding/removing a
// server row) so a newly added resolver shows up without a page refresh. Each
// route keeps its current selection; a referenced-but-deleted server is kept so
// the rule doesn't silently change.
function refreshRouteServerOptions() {
  const servers = collectServers();
  const options = servers.map((s) => `<option value="${esc(s.name)}">${esc(s.name || "server#" + s.address)}</option>`).join("");
  const fallback = options ? "" : `<option value="">(add a server first)</option>`;
  document.querySelectorAll("#s-cf-list .cf-row .cf-server").forEach((sel) => {
    const cur = sel.value;
    const extra = cur && !servers.some((s) => s.name === cur) ? `<option value="${esc(cur)}" selected>${esc(cur)}</option>` : "";
    sel.innerHTML = `<option value="">Choose server</option>` + extra + options + fallback;
    sel.value = cur;
  });
}
let savedOverrides = {};       // sparse per-instance overrides keyed by instance id
let scopeState = "default";    // "default" or an instance id
let savedUpServers = [];       // fleet-wide default named servers
let savedUpRoutes = [];        // fleet-wide default conditional-forwarding routes
let savedUpBootstrap = [];     // fleet-wide default bootstrap DNS resolvers
let savedDNSSEC = false;       // fleet-wide delegated-DNSSEC switch
let serversDirty = false;      // server list edited in this scope
let routesDirty = false;       // conditional-forwarding routes edited
let bootDirty = false;         // bootstrap resolvers edited
let dnssecDirty = false;       // DNSSEC toggle or trust picker edited
let upstreamDirty = false;     // any unsaved edit on the Upstream page
let savingUpstream = false;    // a save request is in flight
let editSeq = 0;               // bumps on every edit, so in-flight saves do not clear them
function setUpstreamDirty(on) {
  upstreamDirty = on;
  const b = $("s-up-dirty");
  if (b) b.classList.toggle("hidden", !on);
  const save = $("s-save-upstream");
  if (save) save.disabled = !on;
}
// Per-section flags let an instance-scope save send only what was edited, so
// saving the DNSSEC toggle cannot materialize an inherited route list.
function markDirty(section) {
  editSeq++;
  if (section === "servers") serversDirty = true;
  if (section === "routes") routesDirty = true;
  if (section === "bootstrap") bootDirty = true;
  if (section === "dnssec") dnssecDirty = true;
  setUpstreamDirty(true);
}
function clearDirty() {
  serversDirty = routesDirty = bootDirty = dnssecDirty = false;
  setUpstreamDirty(false);
}

// visibleUpServers/visibleUpRoutes/visibleUpBootstrap return what the editor
// should show for a scope: the fleet default at "default", otherwise only the
// instance's own override (blank = inherits the fleet default).
function visibleUpServers(scope) {
  if (scope === "default") return savedUpServers;
  const o = savedOverrides[scope];
  return Array.isArray(o && o.upstream_servers) ? o.upstream_servers : [];
}
function visibleUpRoutes(scope) {
  if (scope === "default") return savedUpRoutes;
  const o = savedOverrides[scope];
  return Array.isArray(o && o.upstream_routes) ? o.upstream_routes : [];
}
function visibleUpBootstrap(scope) {
  if (scope === "default") return savedUpBootstrap;
  const o = savedOverrides[scope];
  return Array.isArray(o && o.upstream_bootstrap) ? o.upstream_bootstrap : [];
}
// effectiveUpServers is the full pool an instance would run (override or fleet
// default) — used to populate the route-server dropdown.
function effectiveUpServers(scope) {
  if (scope === "default") return savedUpServers;
  const o = savedOverrides[scope];
  return Array.isArray(o && o.upstream_servers) ? o.upstream_servers : savedUpServers;
}
// upsertOverrideField updates one field of the local override mirror; an empty
// value clears the field (and the whole override when nothing is left).
function upsertOverrideField(id, field, value) {
  const o = { ...(savedOverrides[id] || {}) };
  if (value.length) o[field] = value;
  else delete o[field];
  if (Object.keys(o).length) savedOverrides[id] = o;
  else delete savedOverrides[id];
}

// ---- Bootstrap DNS editor ----
// A bootstrap resolver is just an address string: "1.1.1.1" (UDP) or
// "https://1.1.1.1/dns-query" (DoH). Used to resolve the hostname of a DoH
// upstream server before dialing it.
function bootstrapRow(b) {
  const row = document.createElement("div");
  row.className = "boot-row";
  row.innerHTML = `
    <input class="input boot-addr" placeholder="1.1.1.1 (udp:53) or https://1.1.1.1/dns-query" value="${esc(b.address || "")}"/>
    <button class="icon-btn boot-del" title="Remove" aria-label="Remove bootstrap resolver">${IC.trash}</button>`;
  row.querySelector(".boot-del").onclick = () => {
    row.remove();
    if (!document.querySelector("#s-boot-list .boot-row")) renderBootstrapList([]);
    markDirty("bootstrap");
  };
  return row;
}
function renderBootstrapList(list) {
  const wrap = $("s-boot-list");
  wrap.innerHTML = "";
  for (const b of list) wrap.appendChild(bootstrapRow(b));
  $("s-boot-head").classList.toggle("hidden", list.length === 0);
  if (!list.length) wrap.innerHTML = `<div class="hint" style="padding:2px 0 6px">No bootstrap resolvers — a DoH server hostname is resolved via the system resolver.</div>`;
}
function collectBootstrap() {
  return [...document.querySelectorAll("#s-boot-list .boot-row")].map((row) => ({
    address: row.querySelector(".boot-addr").value.trim(),
  })).filter((b) => b.address !== "");
}


// DoH plain-HTTP editor state
let savedFleetDoH = "";        // fleet-wide plain-HTTP DoH address ("" = off)
let dohScopeState = "default"; // "default" or an instance id

// Rate-limit editor state
let savedRLQPS = 0;             // fleet-wide per-client QPS (0 = off)
let rlScopeState = "default";   // "default" or an instance id
function renderRlScopeSelect() {
  const sel = $("s-rl-scope");
  sel.innerHTML = "";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v; o.textContent = label; sel.appendChild(o);
  };
  opt("default", "Fleet-wide default");
  for (const i of instances) {
    const has = savedOverrides[i.id] && savedOverrides[i.id].rate_limit_qps != null;
    opt(i.id, "instance: " + (i.label || i.id) + (has ? " (custom)" : ""));
  }
  if (!instances.some((i) => i.id === rlScopeState)) rlScopeState = "default";
  sel.value = rlScopeState;
}
function loadRlEditor() {
  renderRlScopeSelect();
  const qpsIn = $("s-rl-qps");
  const cur = $("s-rl-cur");
  const badge = $("s-rl-badge");
  const hint = $("s-rl-scope-hint");
  const hasOverride = (id) => savedOverrides[id] && savedOverrides[id].rate_limit_qps != null;
  if (rlScopeState === "default") {
    badge.textContent = "fleet-wide";
    badge.className = "badge accent";
    qpsIn.value = savedRLQPS > 0 ? savedRLQPS : "";
    cur.textContent = savedRLQPS === 0 ? "off" : (savedRLQPS + " qps");
    hint.textContent = "Applies to every instance that doesn't have its own override.";
  } else {
    badge.textContent = "instance";
    badge.className = "badge purple";
    const o = savedOverrides[rlScopeState];
    const set = hasOverride(rlScopeState);
    const q = set ? o.rate_limit_qps : null;
    qpsIn.value = q != null && q > 0 ? q : "";
    cur.textContent = set ? (q === 0 ? "off" : (q + " qps")) : "inherits fleet default";
    hint.textContent = "Blank = inherit the fleet-wide default.";
  }
}

// Recursion-ACL editor state
let savedACL = [];               // fleet-wide allowed networks (empty = no fleet opinion)
let savedOpenAck = false;        // fleet-wide open-resolver ack
let aclScopeState = "default";   // "default" or an instance id
function renderAclScopeSelect() {
  const sel = $("s-acl-scope");
  sel.innerHTML = "";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v; o.textContent = label; sel.appendChild(o);
  };
  opt("default", "Fleet-wide default");
  for (const i of instances) {
    const has = savedOverrides[i.id] && savedOverrides[i.id].allowed_networks != null;
    opt(i.id, "instance: " + (i.label || i.id) + (has ? " (custom)" : ""));
  }
  if (!instances.some((i) => i.id === aclScopeState)) aclScopeState = "default";
  sel.value = aclScopeState;
}
function aclNetsForScope() {
  if (aclScopeState === "default") return savedACL;
  const o = savedOverrides[aclScopeState];
  return (o && o.allowed_networks != null) ? o.allowed_networks : null; // null = inherits
}
function loadACLEditor() {
  renderAclScopeSelect();
  const ta = $("s-acl-nets");
  const badge = $("s-acl-badge");
  const hint = $("s-acl-scope-hint");
  const nets = aclNetsForScope();
  if (aclScopeState === "default") {
    badge.textContent = "fleet-wide";
    badge.className = "badge accent";
    ta.value = (nets || []).join("\n");
    hint.textContent = "Applies to every instance that doesn't have its own override. Empty = answer everyone (needs the ack below).";
  } else {
    badge.textContent = "instance";
    badge.className = "badge purple";
    ta.value = nets == null ? "" : nets.join("\n");
    ta.placeholder = nets == null ? savedACL.join("\n") : "";
    hint.textContent = "Blank = inherit the fleet-wide default.";
  }
  loadAclTable();
}
// Default closed resolver list restored when the open toggle is switched
// off. Mirrors the shipped defaults in deploy/blipd.yaml.
const ACL_CLOSED_DEFAULT = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
function loadAclTable() {
  const cb = $("s-acl-open");
  const badge = $("s-acl-badge");
  const tb = $("s-acl-tbody");
  const open = savedACL.length === 0 && savedOpenAck;
  cb.checked = open;
  cb.disabled = aclScopeState !== "default";
  cb.title = aclScopeState !== "default" ? "Switch scope to fleet-wide default to open or close the fleet" : "";
  if (aclScopeState === "default" && open) {
    badge.textContent = "OPEN";
    badge.className = "badge err";
  }
  if (!instances.length) {
    tb.innerHTML = `<tr class="empty-row"><td colspan="3"><div class="empty"><h4>No instances</h4></div></td></tr>`;
    return;
  }
  tb.innerHTML = instances.map((i) => {
    const st = i.stats || {};
    const rep = st.allowed_networks || [];
    const o = (savedOverrides[i.id] || {}).allowed_networks;
    const eff = o != null ? o : savedACL;
    const effTxt = eff.length === 0 ? "<b>OPEN</b>" : esc(eff.join(", "));
    const repTxt = rep.length === 0 ? "<b>OPEN</b>" : esc(rep.join(", "));
    const boot = st.open_recursion ? `<span class="badge err">open_recursion</span>` : `<span class="badge on">ACL</span>`;
    const drift = rep.join("\n") !== eff.join("\n") ? ` <span class="muted">(want: ${effTxt})</span>` : "";
    return `<tr><td>${esc(i.label || i.id)}</td><td>${repTxt}${drift}</td><td>${boot}</td></tr>`;
  }).join("");
}

// Response-cache editor state
let savedCacheSize = 0;          // fleet-wide max cached responses (0 = unlimited)
let savedQLRetention = 720;      // how long query log entries are kept (hours)
let savedReleaseChannel = "stable";
let savedTrustedProxies = [];  // reverse-proxy CIDRs/IPs trusted for X-Forwarded-*
let cacheScopeState = "default"; // "default" or an instance id
function renderCacheScopeSelect() {
  const sel = $("s-cache-scope");
  sel.innerHTML = "";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v; o.textContent = label; sel.appendChild(o);
  };
  opt("default", "Fleet-wide default");
  for (const i of instances) {
    const o = savedOverrides[i.id] || {};
    const has = o.cache_size != null;
    opt(i.id, "instance: " + (i.label || i.id) + (has ? " (custom)" : ""));
  }
  if (!instances.some((i) => i.id === cacheScopeState)) cacheScopeState = "default";
  sel.value = cacheScopeState;
}
function cacheLiveTotal() {
  let t = 0;
  for (const i of instances) t += Number(i.stats && i.stats.cached) || 0;
  return t;
}
function loadCacheEditor() {
  renderCacheScopeSelect();
  const sizeIn = $("s-cache-size");
  const cur = $("s-cache-cur");
  const badge = $("s-cache-badge");
  const hint = $("s-cache-scope-hint");
  const hasOverride = (id) => { const o = savedOverrides[id] || {}; return o.cache_size != null; };
  if (cacheScopeState === "default") {
    badge.textContent = "fleet-wide";
    badge.className = "badge accent";
    sizeIn.value = savedCacheSize > 0 ? savedCacheSize : "";
    cur.textContent = cacheLiveTotal() ? cacheLiveTotal() + " entries cached now" : "nothing cached yet";
    hint.textContent = "Applies to every instance that doesn't have its own override.";
  } else {
    badge.textContent = "instance";
    badge.className = "badge purple";
    const o = savedOverrides[cacheScopeState] || {};
    const set = hasOverride(cacheScopeState);
    sizeIn.value = set && o.cache_size > 0 ? o.cache_size : "";
    cur.textContent = "Blank = inherit the fleet-wide default.";
    hint.textContent = "Only for this instance. Blank fields inherit the fleet-wide default.";
  }
}

function renderDoHScopeSelect() {  const sel = $("s-doh-scope");
  sel.innerHTML = "";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v; o.textContent = label; sel.appendChild(o);
  };
  opt("default", "Fleet-wide default");
  for (const i of instances) {
    const has = savedOverrides[i.id] && savedOverrides[i.id].doh_http_addr;
    opt(i.id, "instance: " + (i.label || i.id) + (has ? " (custom)" : ""));
  }
  if (!instances.some((i) => i.id === dohScopeState)) dohScopeState = "default";
  sel.value = dohScopeState;
}

function loadDoHEditor() {
  renderDoHScopeSelect();
  const badge = $("s-doh-badge");
  const plainCb = $("s-doh-plain");
  const addrIn = $("s-doh-addr");
  const hint = $("s-doh-scope-hint");
  if (dohScopeState === "default") {
    badge.textContent = "fleet-wide";
    badge.className = "badge accent";
    const on = savedFleetDoH !== "";
    plainCb.checked = on;
    addrIn.disabled = !on;
    addrIn.value = on ? savedFleetDoH : "";
    hint.textContent = "Enables a plain-HTTP DoH listener in addition to DoH over HTTPS.";
  } else {
    badge.textContent = "instance";
    badge.className = "badge purple";
    const o = savedOverrides[dohScopeState];
    const addr = o && o.doh_http_addr;
    const has = addr !== undefined && addr !== null;
    plainCb.checked = !!has;
    addrIn.disabled = !has;
    addrIn.value = has ? (addr || "") : "";
    hint.textContent = "Unchecked = inherit the fleet-wide default.";
  }
}

function renderScopeSelect() {
  const sel = $("s-scope");
  sel.innerHTML = "";
  const opt = (v, label) => {
    const o = document.createElement("option");
    o.value = v; o.textContent = label; sel.appendChild(o);
  };
  opt("default", "Fleet-wide default");
  for (const i of instances) {
    opt(i.id, "instance: " + (i.label || i.id) + (savedOverrides[i.id] ? " (custom)" : ""));
  }
  if (!instances.some((i) => i.id === scopeState)) scopeState = "default";
  sel.value = scopeState;
}

function loadScopeEditor() {
  renderScopeSelect();
  const hint = $("s-scope-hint");
  const cfHint = $("s-cf-hint");
  const bootHint = $("s-boot-hint");
  if (scopeState === "default") {
    hint.textContent = "Applies to every instance that doesn't have its own override.";
    cfHint.textContent = "Matching queries go to the named server; everything else uses the rotation above.";
    bootHint.textContent = "UDP (\"1.1.1.1\") or DoH (\"https://1.1.1.1/dns-query\").";
    renderServerList(savedUpServers);
    renderRouteList(savedUpRoutes, savedUpServers);
    renderBootstrapList(savedUpBootstrap);
  } else {
    hint.textContent = "Only for this instance; blank inherits the fleet default.";
    cfHint.textContent = "Only for this instance; blank inherits the fleet default.";
    bootHint.textContent = "Only for this instance; blank inherits the fleet default.";
    const o = savedOverrides[scopeState] || {};
    const own = Array.isArray(o.upstream_servers) ? o.upstream_servers : [];
    renderServerList(own, own.length ? own : savedUpServers);
    const routes = Array.isArray(o.upstream_routes) ? o.upstream_routes : [];
    renderRouteList(routes, effectiveUpServers(scopeState));
    renderBootstrapList(Array.isArray(o.upstream_bootstrap) ? o.upstream_bootstrap : []);
  }
  clearDirty();
  loadDNSSECEditor();
}

async function refreshSettings() {
  loadControllerUpdate();
  $("s-inst-count").textContent = instances.length + (instances.some((i) => i.online) ? " (" + instances.filter((i) => i.online).length + " online)" : "");
  // The fleet config lives on blipc (default policy + sparse per-instance
  // overrides) and is distributed to the instances.
  try {
    const r = await API("/api/settings");
    const d = await r.json();
    savedOverrides = d.instance_overrides || {};
    // fleet-wide plain-HTTP DoH address ("" = off)
    savedFleetDoH = (d.doh_http_addr != null && d.doh_http_addr !== undefined) ? (d.doh_http_addr || "") : "";
    savedRLQPS = (d.rate_limit_qps != null && d.rate_limit_qps !== undefined) ? Number(d.rate_limit_qps || 0) : 0;
    savedDNSSEC = d.dnssec === true;
    savedACL = Array.isArray(d.allowed_networks) ? d.allowed_networks : [];
    savedOpenAck = d.open_recursion_ack === true;
    savedCacheSize = (d.cache_size != null && d.cache_size !== undefined) ? Number(d.cache_size || 0) : 0;
    savedQLRetention = (d.query_log_retention_hours != null && d.query_log_retention_hours !== undefined) ? Number(d.query_log_retention_hours || 720) : 720;
    savedReleaseChannel = d.release_channel === "dev" ? "dev" : "stable";
    loadReleaseEditor();
    // reverse-proxy trust (controller-local)
    savedTrustedProxies = Array.isArray(d.trusted_proxies) ? d.trusted_proxies : [];
    if ($("s-trusted-proxies")) $("s-trusted-proxies").value = savedTrustedProxies.join(", ");
    // fleet-wide local DNS records
    savedRecords = (d.records || []).map((r) => ({ ...r }));
    // fleet-wide default upstream pool + conditional-forwarding routes + bootstrap
    savedUpServers = Array.isArray(d.upstream_servers) ? d.upstream_servers : [];
    savedUpRoutes = Array.isArray(d.upstream_routes) ? d.upstream_routes : [];
    savedUpBootstrap = Array.isArray(d.upstream_bootstrap) ? d.upstream_bootstrap : [];
    // carry over any per-instance doh_http_addr not already surfaced
    loadScopeEditor();
    loadDoHEditor();
    loadRlEditor();
    loadACLEditor();
    loadCacheEditor();
    loadQLEditor();
    loadKeys();
    $("s-up-status").textContent = "";
  } catch {}
}

/* ---------- API keys (Settings → API Keys) ---------- */
async function loadKeys() {
  const tb = $("k-list");
  try {
    const r = await API("/api/keys");
    const d = await r.json();
    const keys = Array.isArray(d.keys) ? d.keys : [];
    tb.innerHTML = keys.length ? keys.map((k) =>
      `<tr><td>${esc(k.label)}</td><td>${esc(k.scope || "admin")}</td><td><span class="t" data-t="${esc(k.expires_at)}">${esc(timeAgo(k.expires_at))}</span></td>` +
      `<td style="text-align:right"><button class="btn btn-sm" data-key-revoke="${esc(k.id)}">Revoke</button></td></tr>`
    ).join("") : `<tr><td colspan="4" class="muted">No keys — create one above.</td></tr>`;
    tb.querySelectorAll("[data-key-revoke]").forEach((b) => b.onclick = () => revokeKey(b.dataset.keyRevoke));
  } catch { tb.innerHTML = `<tr><td colspan="4" class="muted">Could not load keys.</td></tr>`; }
}
async function revokeKey(id) {
  try {
    await API("/api/keys?id=" + encodeURIComponent(id), { method: "DELETE" });
    toast("key revoked");
    loadKeys();
  } catch (e) { toast("revoke failed: " + e.message, "err"); }
}
$("k-create").onclick = async () => {
  const label = $("k-label").value.trim();
  const ttl_hours = Number($("k-ttl").value);
  const scopeEl = $("k-scope");
  const scope = scopeEl ? scopeEl.value : "admin";
  if (!label) return toast("label is required", "err");
  try {
    const r = await API("/api/keys", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ label, ttl_hours, scope }) });
    const d = await r.json();
    $("k-secret").textContent = d.key;
    $("k-once").classList.remove("hidden");
    $("k-label").value = "";
    toast("key created — copy it now, it won't be shown again");
    loadKeys();
  } catch (e) { toast("create failed: " + e.message, "err"); }
};
$("k-copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("k-secret").textContent); toast("copied"); }
  catch { toast("copy failed — select and copy manually", "err"); }
};

/* ---------- confirm dialog ---------- */
let _cfOk = null;
function confirmDialog(title, msg, onOk) {
  $("cf-title").textContent = title;
  $("cf-msg").textContent = msg;
  _cfOk = onOk;
  show("modal-confirm");
}
$("cf-ok").onclick = () => { hide("modal-confirm"); if (_cfOk) _cfOk(); };

/* ---------- modal helpers ---------- */
function show(id) { $(id).classList.remove("hidden"); }
function hide(id) { $(id).classList.add("hidden"); }
document.querySelectorAll("[data-close]").forEach((b) => b.onclick = () => hide(b.dataset.close));

/* ---------- wiring ---------- */
/* nav + global clicks */
renderNav();
renderEvents();

/* sidebar toggle */
$("sidebar-toggle").onclick = () => document.body.classList.toggle("sidebar-collapsed");

/* logout */
$("logout-btn").onclick = async () => {
  try { await fetch("/api/logout", { method: "POST" }); } catch (e) {}
  location.href = "/login";
};

/* initial route */
const validPage = (id) => NAV.some((n) => n.id === id) || id === "errors";
const routeFor = (p) => {
  const m = p.match(/^instance\/(.+)$/);
  if (m) { try { detailId = decodeURIComponent(m[1]); } catch { detailId = m[1]; } return "instance"; }
  if (p === "upstream-errors") return "errors"; // old bookmarks/link alias
  return validPage(p) ? p : "dashboard";
};
const initial = (location.pathname.replace(/\/+$/, "") || "/").replace(/^\//, "");
go(routeFor(initial), false);

/* popstate */
window.addEventListener("popstate", () => {
  const p = (location.pathname.replace(/\/+$/, "") || "/").replace(/^\//, "");
  go(routeFor(p), false);
});

/* add instance */
$("add-instance-btn").onclick = openInstanceModal;
function startFleetUpdate(btn, idleLabel) {
  confirmDialog("Update all instances?", "Instances will update one at a time. Each node must return online before the next node is touched; the job stops on failure.", async () => {
    btn.disabled = true;
    btn.textContent = "Updating…";
    try {
      const r = await API("/api/instances/update", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ channel: savedReleaseChannel }) });
      const d = await r.json();
      fleetUpdateJob = d;
      toast(`serialized update started (${d.channel || savedReleaseChannel})`, "ok");
      if (current === "instances") renderInstances();
      else if (current === "instance") renderInstanceDetail();
      pollUpdateJob();
    } catch (e) { toast("update failed: " + e.message, "err"); }
    finally { btn.disabled = false; btn.textContent = idleLabel; }
  });
}
$("update-instances-btn").onclick = (e) => startFleetUpdate(e.currentTarget, "Update all");

function startSingleUpdate(id, btn) {
  const i = instances.find((x) => x.id === id); if (!i) return;
  confirmDialog(`Update ${i.label || i.id}?`, "Only this instance updates. Its blipd restarts; DNS served by it drops for a few seconds. Use HA for zero-downtime.", async () => {
    btn.disabled = true;
    btn.textContent = "Updating…";
    try {
      const r = await API("/api/instances/update", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id, channel: savedReleaseChannel }) });
      const d = await r.json();
      fleetUpdateJob = d;
      toast(`update started for ${i.label || i.id} (${d.channel || savedReleaseChannel})`, "ok");
      if (current === "instance") renderInstanceDetail();
      pollUpdateJob();
    } catch (e) { toast("update failed: " + e.message, "err"); }
    finally { btn.disabled = false; btn.textContent = "Update"; if (current === "instance") renderInstanceDetail(); }
  });
}

async function pollUpdateJob() {
  if (updatePollTimer) clearTimeout(updatePollTimer);
  try {
    const r = await API("/api/instances/update");
    const d = await r.json();
    fleetUpdateJob = d;
    const b = $("update-instances-btn");
    if (d.running) {
      b.disabled = true;
      b.textContent = d.current ? `Updating ${d.current}…` : "Updating…";
      if (current === "instances") renderInstances();
      else if (current === "instance") renderInstanceDetail();
      updatePollTimer = setTimeout(pollUpdateJob, 3000);
      return;
    }
    if (d.error) toast("serialized update stopped: " + d.error, "err");
    else if (d.finished_at) toast(`serialized update complete (${d.completed}/${d.total})`, "ok");
    b.disabled = false;
    b.textContent = "Update all";
    refresh();
  } catch (e) {
    updatePollTimer = setTimeout(pollUpdateJob, 5000);
  }
}
$("i-save").onclick = saveInstance;
$("i-mode").onclick = () => setInstanceMode($("inst-manual").classList.contains("hidden"));
// The modal form carries the management bearer token: never let the browser
// natively submit it (would serialize the secret into the URL/history).
// The inline onsubmit guard is inert under script-src 'self', so guard here.
document.querySelector("#modal-instance form")?.addEventListener("submit", (e) => e.preventDefault());
$("inst-filter").addEventListener("input", debounce(renderInstances, 150));

/* instance row actions (event delegation) */
$("inst-tbody").addEventListener("click", (e) => {
  const b = e.target.closest("[data-act]"); if (!b) return;
  const id = b.dataset.id;
  const act = b.dataset.act;
  if (act === "detail") { e.preventDefault(); openInstanceDetail(id); }
  else if (act === "policies") openPolicyModal(id);
  else if (act === "edit") editLabel(id);
  else if (act === "adopt") adoptInstance(id);
  else if (act === "restart") restartInstance(id);
  else if (act === "remove") confirmRemove(id);
});

/* instance detail buttons */
$("di-back").onclick = () => go("instances");
$("di-restart").onclick = () => { if (detailId) restartInstance(detailId); };
$("di-update").onclick = (e) => { if (detailId) startSingleUpdate(detailId, e.currentTarget); };
$("di-repin").onclick = () => { if (detailId) repinInstance(detailId); };

// repinInstance re-trusts the certificate the node serves now. The button
// stays enabled when the instance shows offline: a stale pin is exactly the
// case that reports offline, and this is the fix for it.
async function repinInstance(id) {
  const i = instances.find((x) => x.id === id); if (!i) return;
  const why = i.error ? `\n\nCurrent error: ${i.error}` : "";
  confirmDialog(
    `Trust the certificate ${i.label || i.id} serves now?`,
    "Only after a legitimate certificate change (an update, a rebuilt node, a new cert policy). " +
    "This replaces the pinned fingerprint. If you did not expect the change, check the node first." + why,
    async () => {
      try {
        const r = await (await API("/api/instances/repin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) })).json();
        const same = r.old_fingerprint === r.new_fingerprint;
        toast(same
          ? `certificate unchanged — pin re-confirmed for ${i.label || i.id}`
          : `re-pinned ${i.label || i.id} to ${String(r.new_fingerprint || "").slice(0, 16)}…`);
        setTimeout(refresh, 800);
      } catch (e) { toast("re-pin failed: " + e.message, "err"); }
    });
}

async function restartInstance(id) {
  const i = instances.find((x) => x.id === id); if (!i) return;
  confirmDialog(`Restart ${i.label || i.id}?`, "blipd on this node will restart; DNS served by it drops for a few seconds. Use HA for zero-downtime.", async () => {
    try {
      await API("/api/instances/restart", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }) });
      toast("restarting " + (i.label || i.id) + "…");
      setTimeout(refresh, 1500);
    } catch (e) { toast("restart failed: " + e.message, "err"); }
  });
}

/* queries */
$("q-filter").addEventListener("input", debounce((e) => { qState.filter = e.target.value; renderQueries(); }, 300));
$("q-instance").addEventListener("change", (e) => { qState.inst = e.target.value; renderQueries(); });
$("q-range").addEventListener("change", (e) => { qState.since = e.target.value; renderQueries(); });
$("q-refresh").onclick = renderQueries;
// Windowed rendering: one rAF-throttled repaint per scroll burst, not per event.
$("q-scroller").addEventListener("scroll", () => {
  if (qScrollRaf) return;
  qScrollRaf = requestAnimationFrame(() => { qScrollRaf = 0; paintQueryWindow(false); });
}, { passive: true });
// A resize can change how many rows fill the viewport; repaint so the window
// still covers it (the visible rows themselves are unaffected).
window.addEventListener("resize", debounce(() => {
  if (current === "queries") paintQueryWindow(false);
}, 150));

/* errors */
$("err-instance").addEventListener("change", (e) => { errState.inst = e.target.value; renderErrors(); });
$("err-range").addEventListener("change", (e) => { errState.since = e.target.value; renderErrors(); });
$("err-refresh").onclick = renderErrors;
$("err-clear").onclick = () => {
  const scope = errState.inst ? ` for "${errState.inst}"` : "";
  confirmDialog("Clear upstream errors?", `Removes the recorded upstream failures${scope}. Rate-limit counters are not affected. This cannot be undone.`, async () => {
    try {
      await API("/api/maintenance", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "clear_upstream_errors", instance: errState.inst }) });
      toast("upstream errors cleared");
      renderErrors();
    } catch (e) { toast("clear failed: " + e.message, "err"); }
  });
};

/* cache stats */
$("cs-range").addEventListener("change", (e) => { csState.since = e.target.value; csState.page = 0; renderCacheStats(); });
$("cs-prev").addEventListener("click", () => { if (csState.page > 0) { csState.page--; renderCacheStats(); } });
$("cs-next").addEventListener("click", () => { csState.page++; renderCacheStats(); });
$("q-tbody").addEventListener("click", (e) => {
  const c = e.target.closest("[data-copy]"); if (!c) return;
  copyText(c.dataset.copy, c);
});
// Query-log info tooltip: a floating panel (appended to <body> so it is not
// clipped by the table's scroll container) that shows which upstream answered
// a query or which list blocked it when hovering the info icon on a row.
const qTip = (() => {
  const el = document.createElement("div");
  el.className = "q-tip";
  el.style.display = "none";
  document.body.appendChild(el);
  const hide = () => { el.style.display = "none"; };
  const show = (trigger) => {
    const label = trigger.dataset.tipl || "";
    const value = trigger.dataset.tipv || "";
    if (!label && !value) return hide();
    el.innerHTML = `${label ? `<div class="q-tip-l">${esc(label)}</div>` : ""}<div class="q-tip-v">${esc(value)}</div>`;
    const r = trigger.getBoundingClientRect();
    el.style.display = "block";
    const w = el.offsetWidth, h = el.offsetHeight;
    let x = r.left + r.width / 2 - w / 2;
    x = Math.max(8, Math.min(x, window.innerWidth - w - 8));
    let y = r.bottom + 8;
    if (y + h > window.innerHeight - 8) y = r.top - h - 8;
    el.style.left = x + "px";
    el.style.top = y + "px";
  };
  $("q-tbody").addEventListener("mouseover", (e) => {
    const t = e.target.closest(".q-info");
    if (t) { show(t); return; }
    hide();
  });
  $("q-tbody").addEventListener("mouseout", (e) => {
    if (!e.target.closest(".q-info")) hide();
  });
  return { hide };
})();
// setQueryAction updates the query-log action filter ("" = all, "PASS",
// "BLOCK") and the highlighted segment button, then re-renders. Used by the
// segment buttons and by dashboard links that deep-link into a filtered view.
function setQueryAction(action) {
  qState.action = action;
  document.querySelectorAll("#q-action-seg button").forEach((x) => x.classList.toggle("active", x.dataset.a === action));
  renderQueries();
}
document.querySelectorAll("#q-action-seg button").forEach((b) => b.onclick = () => setQueryAction(b.dataset.a));
$("q-cached").addEventListener("change", (e) => { qState.cached = e.target.value; renderQueries(); });
$("q-proto").addEventListener("change", (e) => { qState.proto = e.target.value; renderQueries(); });

/* clients */
$("c-instance").addEventListener("change", (e) => { cState.inst = e.target.value; renderClients(); });
$("c-range").addEventListener("change", (e) => { cState.since = e.target.value; renderClients(); });
$("c-refresh").onclick = renderClients;
["c-ip-tbody", "c-client-tbody"].forEach((id) => $(id).addEventListener("click", (e) => {
  const b = e.target.closest("[data-rename]"); if (!b) return;
  openRename(b.dataset.rename, b.dataset.kind);
}));
$("rn-save").onclick = saveRename;
$("rn-input").addEventListener("keydown", (e) => { if (e.key === "Enter") saveRename(); });

/* chart range */
$("d-range").addEventListener("change", (e) => {
  chartRange = e.target.value;
  fetchStats();
});

/* blocklist */
let blMode = "block";
document.querySelectorAll("#bl-mode-seg button").forEach((b) => b.onclick = () => {
  document.querySelectorAll("#bl-mode-seg button").forEach((x) => x.classList.remove("active"));
  b.classList.add("active");
  blMode = b.dataset.mode;
  $("bl-add-input").placeholder = blMode === "allow" ? "whitelist domains… (space-separated)" : "domain.example.com (space-separated for several)";
});
$("bl-add").onclick = async () => {
  const d = ($("bl-add-input").value || "").trim();
  if (!d) return toast("enter a domain", "err");
  try { await API("/api/blocklist", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: d, allow: blMode === "allow" }) }); toast(blMode === "allow" ? "allowed " + d : "added " + d); $("bl-add-input").value = ""; loadBlocklist(); }
  catch (e) { toast("add failed: " + e.message, "err"); }
};
$("bl-add-input").addEventListener("keydown", (e) => { if (e.key === "Enter") $("bl-add").click(); });
$("bl-url-input").addEventListener("keydown", (e) => { if (e.key === "Enter") $("bl-url-add").click(); });
$("bl-url-add").onclick = () => {
  // ponytail: split on whitespace so a pasted list of URLs is added in one go.
  const parts = ($("bl-url-input").value || "").split(/\s+/).map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return toast("enter a source URL", "err");
  let added = 0;
  for (const u of parts) {
    if (!/^https?:\/\//i.test(u)) { toast("skipped (not a URL): " + u.slice(0, 60), "err"); continue; }
    if (blSources.includes(u)) continue;
    blSources.push(u); added++;
  }
  $("bl-url-input").value = "";
  renderSources();
  toast(added ? `added ${added} source${added > 1 ? "s" : ""} — hit Update now` : "nothing new to add");
};
$("bl-update").onclick = updateBlocklist;
$("bl-log-clear").onclick = async () => {
  try { await API("/api/blocklist/clear-log", { method: "POST" }); blStatus.log = []; renderBlLog(); }
  catch (e) { toast("clear failed", "err"); }
};
$("bl-auto-save").onclick = async () => {
  const h = parseInt(($("bl-auto-hours") || {}).value ?? "0", 10);
  if (isNaN(h) || h < 0) return toast("enter hours (0 = off)", "err");
  try {
    await API("/api/blocklist/sources", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls: blSources.filter((u) => u.trim()), auto_update_hours: h }) });
    blAutoHours = h;
    toast(h ? `auto-update every ${h}h` : "auto-update off");
    loadBlocklist();
  } catch (e) { toast("save failed: " + e.message, "err"); }
};
$("bl-filter").addEventListener("input", debounce(() => { blPage = 0; renderBlocklist(); }, 150));
$("bl-filter-allow").addEventListener("input", debounce(() => { blAllowPage = 0; renderAllowList(); }, 150));
$("bl-export").onclick = () => window.open("/api/blocklist/export", "_blank");
$("bl-clear").onclick = () => {
  confirmDialog("Clear entire blocklist?", "This removes every blocked domain, drops all sources, and deletes custom domains. This cannot be undone.", async () => {
    try {
      await API("/api/blocklist/sources", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls: [], clear: true, clear_manual: true }) });
      blSources = [];
      toast("cleared blocklist"); loadBlocklist();
    } catch (e) { toast("clear failed", "err"); }
  });
};

function loadReleaseEditor() {
  const sel = $("s-release-channel");
  const badge = $("s-release-badge");
  if (!sel) return;
  sel.value = savedReleaseChannel;
  if (badge) badge.textContent = savedReleaseChannel === "dev" ? "dev" : "stable";
  loadControllerUpdate();
}

/* ---------- settings tabs (Query Log / DNS / About) ---------- */
(function () {
  const paneOf = {
    "Query Log": "ql", "Reset & destroy": "ql",
    "DoH (DNS over HTTPS)": "dns", "Rate Limit": "dns", "Cache": "dns",
    "Recursion ACL": "sec",
    "API Keys": "keys",
    "Release Channel": "about", "Controller Update": "about", "About": "about",
    "Reverse Proxy": "sec",
  };
  const tabs = Array.from(document.querySelectorAll("#settings-tabs .settings-tab"));
  const panels = Array.from(document.querySelectorAll("#view-settings .panel"));
  panels.forEach((p) => {
    const h = p.querySelector("h3");
    if (h) p.dataset.pane = paneOf[h.textContent.trim()] || "dns";
  });
  function apply() {
    const active = document.querySelector("#settings-tabs .settings-tab.active");
    const cur = (active && active.dataset.settingsTab) || "ql";
    panels.forEach((p) => { p.style.display = p.dataset.pane === cur ? "" : "none"; });
  }
  tabs.forEach((b) => b.addEventListener("click", () => {
    tabs.forEach((x) => x.classList.toggle("active", x === b));
    apply();
  }));
  apply();
})();

async function loadControllerUpdate() {
  if (ctrlUpdateTimer) clearTimeout(ctrlUpdateTimer);
  const badge = $("s-ctrl-up-badge");
  const status = $("s-ctrl-up-status");
  const btn = $("s-update-ctrl");
  try {
    const r = await API("/api/update");
    const d = await r.json();
    const st = d.status || {};
    const v = (d.version || "");
    if (st.running) {
      badge.textContent = "updating";
      badge.className = "badge warn";
      btn.disabled = true;
      status.textContent = st.message || "building…";
      ctrlUpdateTimer = setTimeout(loadControllerUpdate, 3000);
      return;
    }
    if (st.last_error) {
      badge.textContent = "update failed";
      badge.className = "badge err";
      status.textContent = st.last_error;
    } else {
      const sha = (v.match(/\+([0-9a-f]{7,})/) || [])[1];
      badge.textContent = sha ? "up to date" : "unknown build";
      badge.className = "badge on";
      status.textContent = "";
      $("s-ctrl-ver").textContent = sha ? v : "blipc";
    }
    btn.disabled = false;
  } catch (e) {
    ctrlUpdateTimer = setTimeout(loadControllerUpdate, 5000);
  }
}

$("s-update-ctrl").onclick = async () => {
  const btn = $("s-update-ctrl");
  const status = $("s-ctrl-up-status");
  btn.disabled = true;
  status.textContent = "starting…";
  try {
    await API("/api/update?channel=" + encodeURIComponent(savedReleaseChannel), { method: "POST" });
    status.textContent = "";
    loadControllerUpdate();
  } catch (e) {
    status.textContent = e.message;
    btn.disabled = false;
  }
};


$("s-save-proxies").onclick = async () => {
  const raw = ($("s-trusted-proxies").value || "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  if (!raw.length && savedTrustedProxies.length) {
    // Empty input with proxies still saved: deliberate clear or a
    // stale/unloaded field. Confirm so a misclick or stale tab cannot
    // silently wipe proxy trust (real client IPs, Secure cookies,
    // public-scheme CSRF all go with it).
    confirmDialog("Clear all trusted proxies?", "Currently trusting: " + savedTrustedProxies.join(", ") + ". Afterwards forwarded headers are ignored.", () => putTrustedProxies([]));
    return;
  }
  putTrustedProxies(raw);
};
async function putTrustedProxies(raw) {
  const st = $("s-proxies-status");
  st.textContent = "saving…";
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ trusted_proxies: raw }) });
    const d = await r.json();
    savedTrustedProxies = Array.isArray(d.trusted_proxies) ? d.trusted_proxies : raw;
    if ($("s-trusted-proxies")) $("s-trusted-proxies").value = savedTrustedProxies.join(", ");
    st.textContent = "saved" + (savedTrustedProxies.length ? "" : " (trust none — direct access)");
    toast("trusted proxies saved");
  } catch (e) { st.textContent = ""; toast("trusted proxies save failed: " + e.message, "err"); }
};
$("s-save-release").onclick = async () => {
  const channel = $("s-release-channel").value;
  const st = $("s-release-status");
  st.textContent = "saving…";
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ release_channel: channel }) });
    const d = await r.json();
    savedReleaseChannel = d.release_channel === "dev" ? "dev" : "stable";
    loadReleaseEditor();
    // reverse-proxy trust (controller-local)
    savedTrustedProxies = Array.isArray(d.trusted_proxies) ? d.trusted_proxies : [];
    if ($("s-trusted-proxies")) $("s-trusted-proxies").value = savedTrustedProxies.join(", ");
    st.textContent = "saved";
    toast("release channel set to " + savedReleaseChannel);
  } catch (e) { st.textContent = ""; toast("release channel save failed: " + e.message, "err"); }
};

/* policies modal */
$("pol-new").onclick = newPolicy;
$("p-save").onclick = savePolicy;

/* settings */
$("s-up-add").onclick = () => {
  const prios = collectServers().map((s) => s.priority).filter((p) => p > 0);
  const next = prios.length ? Math.max(...prios) + 1 : 1;
  $("s-upstream-list").appendChild(serverRow({ name: "", address: "", priority: next }, Math.max(next, ...prios)));
  markDirty("servers");
  // Keep the conditional-forwarding dropdowns in sync so the new server is
  // selectable immediately, without a page refresh.
  refreshRouteServerOptions();
  syncDNSSECUI();
};
// One save for the whole page: the settings API accepts the server pool,
// routes and bootstrap in a single request, so there is no way to save a
// route that points at an unsaved server or to commit half the page.
// A half-filled row would be dropped silently by the collectors, so reject it
// before anything is written.
function validateUpstreamPage() {
  for (const row of document.querySelectorAll("#s-upstream-list .up-row")) {
    const name = row.querySelector(".up-name").value.trim();
    const addr = row.querySelector(".up-addr").value.trim();
    if (name && !addr) return `server “${name}” has no address`;
  }
  for (const row of document.querySelectorAll("#s-cf-list .cf-row")) {
    // A disabled route is carried through config but never matches, so an
    // incomplete template is allowed until it is switched on.
    if (!row.querySelector(".cf-on").checked) continue;
    const suffix = row.querySelector(".cf-suffix").value.trim();
    const server = row.querySelector(".cf-server").value;
    if (suffix && !server) return "a route with a suffix has no server";
    if (!suffix && server) return "a route has a server but no suffix";
  }
  return "";
}

async function saveUpstreamPage() {
  if (savingUpstream) return;
  const st = $("s-up-status");
  const problem = validateUpstreamPage();
  if (problem) { st.textContent = ""; toast(problem, "err"); return; }
  const wantPool = serversDirty || routesDirty || bootDirty;
  const wantDNSSEC = dnssecDirty;
  if (!wantPool && !wantDNSSEC) return;
  const btn = $("s-save-upstream");
  const seqAtStart = editSeq;
  savingUpstream = true;
  btn.disabled = true;
  st.textContent = "saving…";
  try { return await saveUpstreamPageInner({ st, wantPool, wantDNSSEC, seqAtStart }); }
  finally {
    savingUpstream = false;
    if (upstreamDirty) btn.disabled = false;
  }
}
async function saveUpstreamPageInner({ st, wantPool, wantDNSSEC, seqAtStart }) {
  const isDefault = scopeState === "default";
  const servers = collectServers();
  const routes = collectRoutes();
  const bootstrap = collectBootstrap();
  const applied = {};
  if (wantPool) {
    // At instance scope only the edited sections are sent; an untouched list
    // stays inherited instead of being copied into an override.
    const body = isDefault
      ? { upstream_servers: servers, upstream_routes: routes, upstream_bootstrap: bootstrap }
      : { scope: "instance", instance: scopeState };
    if (!isDefault) {
      if (serversDirty) body.upstream_servers = servers;
      if (routesDirty) body.upstream_routes = routes;
      if (bootDirty) body.upstream_bootstrap = bootstrap;
    }
    try {
      const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const d = await r.json();
      Object.assign(applied, d.applied || {});
    } catch (e) {
      st.textContent = "";
      toast("save failed: " + e.message, "err");
      return;
    }
    if (isDefault) {
      savedUpServers = servers;
      savedUpRoutes = routes;
      savedUpBootstrap = bootstrap;
    } else {
      if (serversDirty) upsertOverrideField(scopeState, "upstream_servers", servers);
      if (routesDirty) upsertOverrideField(scopeState, "upstream_routes", routes);
      if (bootDirty) upsertOverrideField(scopeState, "upstream_bootstrap", bootstrap);
    }
  }
  if (wantDNSSEC) {
    // DNSSEC is pushed independently of the pool, so it is a second request.
    let dnBody;
    if (isDefault) {
      dnBody = { dnssec: $("s-dnssec").checked };
    } else if ($("s-dnssec-inherit").checked) {
      dnBody = { scope: "instance", instance: scopeState, dnssec_inherit: true };
    } else {
      dnBody = { scope: "instance", instance: scopeState, dnssec: $("s-dnssec").checked };
    }
    try {
      const r2 = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(dnBody) });
      const d2 = await r2.json();
      Object.assign(applied, d2.applied || {});
    } catch (e) {
      // The pool is already saved; say so instead of reporting a total failure.
      setUpstreamDirty(true);
      st.textContent = wantPool ? "upstream saved · DNSSEC failed" : "DNSSEC save failed";
      toast("DNSSEC save failed: " + e.message, "err");
      return;
    }
    if (isDefault) {
      savedDNSSEC = $("s-dnssec").checked;
    } else if ($("s-dnssec-inherit").checked) {
      const o = savedOverrides[scopeState] || {};
      delete o.dnssec;
      if (Object.keys(o).length) savedOverrides[scopeState] = o;
      else delete savedOverrides[scopeState];
    } else {
      savedOverrides[scopeState] = { ...(savedOverrides[scopeState] || {}), dnssec: $("s-dnssec").checked };
    }
  }
  // Edits typed while the request was in flight are still unsaved; keep the
  // flags armed (the next save re-sends them idempotently).
  if (editSeq === seqAtStart) clearDirty();
  else setUpstreamDirty(true);
  renderScopeSelect();
  syncDNSSECUI();
  const ids = Object.keys(applied);
  const ok = ids.filter((k) => applied[k] === "ok").length;
  const failed = ids.filter((k) => applied[k] !== "ok");
  st.textContent = ids.length ? `saved · pushed to ${ok}/${ids.length} instance${ids.length > 1 ? "s" : ""}` + (failed.length ? ` · errors: ${failed.map((k) => k + ": " + applied[k]).join(", ")}` : "") : "saved · no instance to push to yet";
  toast(isDefault ? "fleet upstream settings saved" : "instance upstream settings saved");
}
$("s-save-upstream").onclick = saveUpstreamPage;
$("s-cf-add").onclick = () => {
  const list = $("s-cf-list");
  const hint = list.querySelector(".hint");
  if (hint && !list.querySelector(".cf-row")) list.innerHTML = "";
  list.appendChild(routeRow({ name: "", qname_suffix: "", server: "", client_cidr: "" }, effectiveUpServers(scopeState)));
  markDirty("routes");
};
// testUpstream sends one query for the test domain to every server currently
// in the editor (saved or not) and renders per-server reachability inline.
$("s-test-upstream").onclick = async () => {
  const btn = $("s-test-upstream");
  const box = $("s-up-test-results");
  const servers = collectServers();
  const domain = ($("s-up-test-domain").value || "example.com").trim() || "example.com";
  if (!servers.length) { toast("add a server first", "err"); return; }
  btn.disabled = true;
  btn.textContent = "Testing…";
  box.innerHTML = `<div class="hint">querying ${esc(domain)} on ${servers.length} server${servers.length > 1 ? "s" : ""}…</div>`;
  try {
    const r = await API("/api/upstream/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ servers, domain }) });
    const d = await r.json();
    const rows = (d.results || []).map((t) => {
      const label = esc(t.name || t.address);
      const addr = esc(t.address);
      if (t.ok) {
        const ans = (t.answers || []).slice(0, 3).map(esc).join(", ") || "no answer section";
        const more = (t.answers || []).length > 3 ? ` (+${esc(t.answers.length - 3)} more)` : "";
        return `<li><span class="badge on">ok · ${esc(t.latency_ms)}ms · ${esc(t.rcode || "")}</span><span class="mono">${label}</span> <span class="faint mono">${addr}</span><div class="cell-sub mono">${ans}${more}</div></li>`;
      }
      return `<li><span class="badge err">fail</span><span class="mono">${label}</span> <span class="faint mono">${addr}</span><div class="cell-sub">${esc(t.error || "unknown error")}</div></li>`;
    }).join("");
    box.innerHTML = `<div class="faint" style="font-size:12px;margin-bottom:6px">A ${esc(d.domain || domain)} query from blipc:</div><ul class="list">${rows}</ul>`;
  } catch (e) { box.innerHTML = ""; toast("test failed: " + e.message, "err"); }
  finally { btn.disabled = false; btn.textContent = "Test"; }
};
$("s-scope").addEventListener("change", (e) => {
  if (upstreamDirty && !confirm("Discard unsaved changes on this scope?")) {
    e.target.value = scopeState;
    return;
  }
  scopeState = e.target.value;
  loadScopeEditor();
});
// Section-scoped dirty tracking; the scope select and Test domain are not config.
$("s-upstream-list").addEventListener("input", () => markDirty("servers"));
$("s-cf-list").addEventListener("input", () => markDirty("routes"));
$("s-cf-list").addEventListener("change", () => markDirty("routes"));
$("s-boot-list").addEventListener("input", () => markDirty("bootstrap"));
$("s-dnssec").addEventListener("change", () => markDirty("dnssec"));
$("s-dnssec-inherit").addEventListener("change", () => markDirty("dnssec"));

$("s-boot-add").onclick = () => {
  const list = $("s-boot-list");
  const hint = list.querySelector(".hint");
  if (hint && !list.querySelector(".boot-row")) list.innerHTML = "";
  list.appendChild(bootstrapRow({ address: "" }));
  markDirty("bootstrap");
};
/* DoH editor wiring */
$("s-doh-scope").addEventListener("change", (e) => { dohScopeState = e.target.value; loadDoHEditor(); });
$("s-doh-plain").addEventListener("change", (e) => {
  const plainCb = $("s-doh-plain");
  const addrIn = $("s-doh-addr");
  if (plainCb.checked && !addrIn.value) addrIn.value = "0.0.0.0:8445";
  addrIn.disabled = !plainCb.checked;
});
$("s-acl-scope").addEventListener("change", (e) => {
  aclScopeState = e.target.value;
  loadACLEditor();
});
$("s-save-acl").onclick = async () => {
  const st = $("s-acl-status");
  st.textContent = "saving…";
  const nets = $("s-acl-nets").value.split("\n").map((s) => s.trim()).filter((s) => s !== "");
  let body, msg;
  if (aclScopeState === "default") {
    body = { allowed_networks: nets };
    msg = nets.length === 0 ? "fleet ACL cleared (open resolver)" : "fleet recursion ACL saved";
  } else {
    body = { scope: "instance", instance: aclScopeState, allowed_networks: nets };
    msg = nets.length === 0 ? "instance ACL override cleared" : "instance ACL override saved";
  }
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    st.textContent = ids.length ? "saved on blipc · pushed to " + ok + "/" + ids.length + " instance" + (ids.length > 1 ? "s" : "") + (failed.length ? " · errors: " + failed.map((k) => k + ": " + applied[k]).join(", ") : "") : "saved on blipc · no instance to push to yet";
    toast(msg + (ids.length ? " (" + ok + "/" + ids.length + ")" : ""));
    if (aclScopeState === "default") {
      savedACL = nets;
    } else {
      const o = savedOverrides[aclScopeState];
      if (nets.length === 0) {
        if (o) delete o.allowed_networks;
        if (!o || Object.keys(o).length === 0) delete savedOverrides[aclScopeState];
      } else {
        if (!o) savedOverrides[aclScopeState] = { allowed_networks: nets };
        else o.allowed_networks = nets;
      }
    }
    loadACLEditor();
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
};
$("s-acl-open").addEventListener("change", async (e) => {
  const st = $("s-acl-status");
  const want = e.target.checked;
  st.textContent = "saving…";
  // One request: ack+clear opens, unack+closed-list closes. The server
  // applies the ack first, so the combined clear is accepted.
  const body = want
    ? { open_recursion_ack: true, allowed_networks: [] }
    : { open_recursion_ack: false, allowed_networks: ACL_CLOSED_DEFAULT };
  try {
    await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    savedOpenAck = want;
    savedACL = want ? [] : ACL_CLOSED_DEFAULT.slice();
    st.textContent = want ? "fleet is now OPEN — answering everyone" : "fleet closed";
    toast(want ? "open resolver enabled" : "open resolver disabled — default list restored", want ? "err" : "");
    loadACLEditor();
  } catch (err) { st.textContent = ""; e.target.checked = !want; toast("save failed: " + err.message, "err"); }
});
$("s-rl-scope").addEventListener("change", (e) => {
  rlScopeState = e.target.value;
  loadRlEditor();
});
function rlQpsForSave() {
  const v = $("s-rl-qps").value.trim();
  return v === "" ? 0 : Number(v);
}
$("s-save-rl").onclick = async () => {
  const st = $("s-rl-status");
  st.textContent = "saving…";
  const qps = rlQpsForSave();
  let body, msg;
  if (rlScopeState === "default") {
    body = { rate_limit_qps: qps };
    msg = qps === 0 ? "fleet rate limit disabled" : "fleet rate limit saved";
  } else {
    body = { scope: "instance", instance: rlScopeState, rate_limit_qps: qps };
    msg = qps === 0 ? "instance rate limit override cleared" : "instance rate limit override saved";
  }
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    st.textContent = ids.length ? "saved on blipc · pushed to " + ok + "/" + ids.length + " instance" + (ids.length > 1 ? "s" : "") + (failed.length ? " · errors: " + failed.map((k) => k + ": " + applied[k]).join(", ") : "") : "saved on blipc · no instance to push to yet";
    toast(msg + (ids.length ? " (" + ok + "/" + ids.length + ")" : ""));
    if (rlScopeState === "default") {
      savedRLQPS = qps;
    } else {
      const o = savedOverrides[rlScopeState];
      if (qps === 0) {
        if (o) delete o.rate_limit_qps;
        if (!o || Object.keys(o).length === 0) delete savedOverrides[rlScopeState];
      } else {
        if (!o) savedOverrides[rlScopeState] = { rate_limit_qps: qps };
        else o.rate_limit_qps = qps;
      }
    }
    loadRlEditor();
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
};
$("s-cache-scope").addEventListener("change", (e) => {
  cacheScopeState = e.target.value;
  loadCacheEditor();
});
function cacheValuesForSave() {
  const size = $("s-cache-size").value.trim();
  return { size: size === "" ? null : Math.max(0, Number(size)) };
}
$("s-save-cache").onclick = async () => {
  const st = $("s-cache-status");
  st.textContent = "saving…";
  const { size } = cacheValuesForSave();
  const isDefault = cacheScopeState === "default";
  const body = isDefault ? {} : { scope: "instance", instance: cacheScopeState };
  if (size != null) body.cache_size = size;
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    st.textContent = ids.length ? "saved on blipc · pushed to " + ok + "/" + ids.length + " instance" + (ids.length > 1 ? "s" : "") + (failed.length ? " · errors: " + failed.map((k) => k + ": " + applied[k]).join(", ") : "") : "saved on blipc · no instance to push to yet";
    toast("cache settings saved" + (ids.length ? " (" + ok + "/" + ids.length + ")" : ""));
    const o = savedOverrides[cacheScopeState] || {};
    if (isDefault) {
      savedCacheSize = size != null ? size : savedCacheSize;
    } else {
      if (size != null) { if (size > 0) o.cache_size = size; else delete o.cache_size; }
      if (Object.keys(o).length) savedOverrides[cacheScopeState] = o;
      else delete savedOverrides[cacheScopeState];
    }
    loadCacheEditor();
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
};
$("s-cache-purge").onclick = async () => {
  const t = cacheLiveTotal();
  confirmDialog("Purge cache?", "Drops every cached response on every instance in the fleet. The cache refills as clients query again." + (t ? " Currently " + t + " entries across the fleet." : ""), async () => {
    try {
      const r = await API("/api/cache/purge", { method: "POST" });
      const d = await r.json();
      const applied = d.applied || {};
      const ids = Object.keys(applied);
      const ok = ids.filter((k) => applied[k] === "ok").length;
      const failed = ids.filter((k) => applied[k] !== "ok");
      $("s-cache-status").textContent = "purged " + (d.purged || 0) + " entries across " + ok + "/" + ids.length + " instance" + (ids.length > 1 ? "s" : "") + (failed.length ? " · errors: " + failed.map((k) => k + ": " + applied[k]).join(", ") : "");
      toast("cache purged (" + (d.purged || 0) + " entries)");
      loadCacheEditor();
    } catch (e) { toast("purge failed: " + e.message, "err"); }
  });
};

function loadQLEditor() {
  const sel = $("s-ql-retention");
  if (![24, 168, 720, 4320, 8760].includes(savedQLRetention)) savedQLRetention = 720;
  sel.value = String(savedQLRetention);
}
$("s-save-ql").onclick = async () => {
  const st = $("s-ql-status");
  st.textContent = "saving…";
  const hours = Number($("s-ql-retention").value);
  try {
    await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ query_log_retention_hours: hours }) });
    savedQLRetention = hours;
    st.textContent = "saved";
    toast("query log retention saved");
    loadQLEditor();
    setTimeout(() => { st.textContent = ""; }, 3000);
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
};

function dohAddrForSave() {
  const plainCb = $("s-doh-plain");
  const addrIn = $("s-doh-addr");
  if (!plainCb.checked) return "";
  return (addrIn.value || "").trim();
}
$("s-save-doh").onclick = async () => {
  const st = $("s-doh-status");
  st.textContent = "saving…";
  let body, msg;
  const addr = dohAddrForSave();
  if (dohScopeState === "default") {
    body = { doh_http_addr: addr };
    msg = addr ? "fleet DoH saved" : "fleet DoH disabled";
  } else {
    body = { scope: "instance", instance: dohScopeState, doh_http_addr: addr };
    msg = addr ? "instance DoH override saved" : "instance DoH override cleared";
  }
  try {
    const r = await API("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json();
    const applied = d.applied || {};
    const ids = Object.keys(applied);
    const ok = ids.filter((k) => applied[k] === "ok").length;
    const failed = ids.filter((k) => applied[k] !== "ok");
    st.textContent = ids.length ? `saved on blipc · pushed to ${ok}/${ids.length} instance${ids.length > 1 ? "s" : ""}` + (failed.length ? ` · errors: ${failed.map((k) => k + ": " + applied[k]).join(", ")}` : "") : "saved on blipc · no instance to push to yet";
    toast(msg + (ids.length ? ` (${ok}/${ids.length})` : ""));
    if (dohScopeState === "default") {
      savedFleetDoH = addr;
    } else {
      const o = savedOverrides[dohScopeState];
      if (addr) {
        if (!o) savedOverrides[dohScopeState] = { doh_http_addr: addr };
        else o.doh_http_addr = addr;
      } else if (o) {
        delete o.doh_http_addr;
      }
    }
    loadDoHEditor();
  } catch (e) { st.textContent = ""; toast("save failed: " + e.message, "err"); }
};
/* Apple .mobileconfig download (DoH panel) */
$("s-mc-dl").onclick = () => {
  const host = $("s-mc-host").value.trim();
  const st = $("s-mc-status");
  if (!host) { st.textContent = "enter the DoH hostname first"; return; }
  const p = new URLSearchParams({ host });
  const port = $("s-mc-port").value.trim();
  const cid = $("s-mc-client").value.trim();
  if (port) p.set("port", port);
  if (cid) p.set("client_id", cid);
  st.textContent = "";
  window.open("/api/doh-mobileconfig?" + p.toString(), "_blank");
};
if ($("s-fetch")) $("s-fetch").onclick = async () => {
  const urls = blSources.filter((u) => u.trim());
  if (!urls.length) return toast("no blocklist sources configured", "err");
  try { await API("/api/blocklist/sources", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ urls }) }); toast("fetching blocklist sources"); startBlStatusPoll(); }
  catch (e) { toast("failed: " + e.message, "err"); }
};
$("s-reset-stats").onclick = () => {
  confirmDialog("Reset statistics?", "Clears all aggregated statistics and charts on the dashboard. Live per-instance counters are unaffected. This cannot be undone.", async () => {
    try {
      await API("/api/maintenance", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "reset_stats" }) });
      toast("statistics reset");
      if (current === "dashboard") fetchStats();
    } catch (e) { toast("reset failed: " + e.message, "err"); }
  });
};
$("s-clear-querylog").onclick = () => {
  confirmDialog("Clear query logs?", "Removes every entry from the query log. This cannot be undone.", async () => {
    try {
      await API("/api/maintenance", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "clear_query_log" }) });
      toast("query log cleared");
      if (current === "queries") refresh();
    } catch (e) { toast("clear failed: " + e.message, "err"); }
  });
};

/* settings link from dashboard/overview */
document.querySelectorAll("[data-goto]").forEach((a) => a.addEventListener("click", (e) => {
  e.preventDefault();
  if (a.dataset.gotoAction !== undefined) setQueryAction(a.dataset.gotoAction);
  go(a.dataset.goto);
}));
// Clickable stat cards are divs, so they need a keyboard path of their own.
document.querySelectorAll("[data-goto][tabindex]").forEach((a) => a.addEventListener("keydown", (e) => {
  if (e.key !== "Enter" && e.key !== " ") return;
  e.preventDefault();
  a.click();
}));

/* ---------- live polling ---------- */
initHA();
loadBlocklist();
connectSSE();
refresh();
startClock();
refreshSettings();
pollTimer = setInterval(() => { if (current === "dashboard" || current === "instances" || current === "instance" || current === "cache-stats" || current === "errors") refresh(); }, 5000);
// ponytail: no separate fetchStats timer — the 5s refresh() above already runs
// fetchStats on the dashboard, so a second timer was pure duplicate requests.

/* ---------- cleanup on unload ---------- */
// Close the SSE stream and clear timers when the page is unloaded or the
// user navigates away — otherwise the EventSource can outlive the page
// in some browsers (especially bfcache) and retain references to large
// event objects and closures.
window.addEventListener("beforeunload", (e) => {
  if (upstreamDirty) { e.preventDefault(); e.returnValue = ""; }
  if (pollTimer) clearInterval(pollTimer);
  if (clockTimer) clearInterval(clockTimer);
  if (eventsRenderTimer) clearTimeout(eventsRenderTimer);
  if (updatePollTimer) clearTimeout(updatePollTimer);
  if (ctrlUpdateTimer) clearTimeout(ctrlUpdateTimer);
  if (blStatusTimer) clearInterval(blStatusTimer);
  if (sse) sse.close();
});
