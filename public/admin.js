"use strict";

const $ = selector => document.querySelector(selector);
const api = async (url, options = {}) => {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
    headers: { Accept: "application/json", ...(options.headers || {}) }
  });
  let data = {};
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
};

let refreshTimer = null;
let refreshing = false;
let loginBusy = false;

function setText(selector, value) {
  const node = $(selector);
  if (node) node.textContent = String(value ?? "—");
}
function formatDate(value) {
  if (!value) return "Unknown";
  let date;
  if (typeof value === "number" || /^\d+$/.test(String(value))) {
    const numeric = Number(value);
    date = new Date(numeric < 100000000000 ? numeric * 1000 : numeric);
  } else date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
function formatBytes(value) {
  let bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes.toFixed(0)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let index = -1;
  do { bytes /= 1024; index++; } while (bytes >= 1024 && index < units.length - 1);
  return `${bytes.toFixed(2)} ${units[index]}`;
}
function addLine(parent, label, value, code = false) {
  const p = document.createElement("p");
  p.append(document.createTextNode(`${label}: `));
  if (code) {
    const el = document.createElement("code");
    el.textContent = String(value ?? "Unavailable");
    p.append(el);
  } else p.append(document.createTextNode(String(value ?? "—")));
  parent.append(p);
}
function eventLabel(type) {
  const labels = {
    SUSPICIOUS_REQUEST_SPIKE: "Suspicious request spike",
    REPEATED_UNKNOWN_API_ROUTE: "Repeated unknown API route",
    FAILED_ADMIN_LOGIN: "Failed administrator login",
    FAILED_USER_LOGIN: "Failed user login",
    suspicious_traffic: "Suspicious traffic pattern",
    rate_limit: "Recorded rate-limit event",
    failed_login: "Failed login attempt",
    unknown_route: "Unknown route request"
  };
  return labels[type] || String(type || "Security event");
}
function renderEvents(events) {
  const root = $("#securityEventsList");
  if (!root) return;
  root.replaceChildren();
  if (!Array.isArray(events) || !events.length) {
    const p = document.createElement("p"); p.className = "hint";
    p.textContent = "No security events have been recorded."; root.append(p); return;
  }
  for (const event of events) {
    const card = document.createElement("article"); card.className = "admin-book";
    const body = document.createElement("div");
    const title = document.createElement("b"); title.textContent = eventLabel(event.event_type); body.append(title);
    addLine(body, "Requests", event.request_count ?? 0);
    addLine(body, "Route", event.route || "Not specified");
    addLine(body, "Method", event.method || "—");
    addLine(body, "Source hash", event.ip_hash || "Unavailable", true);
    addLine(body, "Details", event.details || "—");
    const time = document.createElement("p"); time.className = "hint";
    time.textContent = `Detected: ${formatDate(event.detected_at)}`; body.append(time);
    card.append(body); root.append(card);
  }
}
function renderSources(sources) {
  const root = $("#securitySourcesList");
  if (!root) return;
  root.replaceChildren();
  if (!Array.isArray(sources) || !sources.length) {
    const p = document.createElement("p"); p.className = "hint";
    p.textContent = "No active traffic sources in the current observation window."; root.append(p); return;
  }
  for (const source of sources) {
    const card = document.createElement("article"); card.className = "admin-book";
    const body = document.createElement("div");
    const title = document.createElement("b");
    title.textContent = source.suspicious ? "Flagged traffic pattern" : "Tracked traffic source";
    body.append(title);
    addLine(body, "Identifier", source.identifier || "Unavailable", true);
    addLine(body, "Requests in observation window", source.requests ?? 0);
    addLine(body, "Review status", source.suspicious ? "Flagged for review" : "No unusual pattern flagged");
    card.append(body); root.append(card);
  }
}
function renderChecks(results) {
  const root = $("#securityChecks");
  if (!root) return;
  root.replaceChildren();
  for (const [name, ok, detail] of results) {
    const row = document.createElement("div"); row.className = "security-check-row";
    const status = document.createElement("b"); status.textContent = ok ? "AVAILABLE" : "UNAVAILABLE";
    status.className = ok ? "check-ok" : "check-warning";
    const label = document.createElement("span"); label.textContent = name;
    const note = document.createElement("small"); note.textContent = detail;
    row.append(label, status, note); root.append(row);
  }
}
function stopRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = null;
}
function showLogin(message = "") {
  stopRefresh();
  $("#dashboard")?.classList.add("hidden");
  $("#loginPanel")?.classList.remove("hidden");
  setText("#loginMessage", message);
}
async function updateSecurity() {
  if (refreshing) return;
  refreshing = true;
  try {
    const [security, health] = await Promise.all([
      api("/api/admin/security"),
      api("/api/admin/dashboard")
    ]);
    setText("#suspiciousRequests", security.suspiciousRequests ?? 0);
    setText("#blockedRequests", security.blockedRequests ?? 0);
    setText("#securityEvents", security.totalEvents ?? 0);
    setText("#trackedSources", security.trackedSources ?? 0);
    setText("#lastAttackAt", security.lastAttackAt ? formatDate(security.lastAttackAt) : "No security events recorded.");
    setText("#serverStatus", health.serverStatus || "Unknown");
    setText("#databaseStatus", health.databaseStatus || "Unknown");
    setText("#requestRate", health.requestRate ?? 0);
    setText("#averageResponseTime", health.averageResponseTime ?? "—");
    setText("#uptime", health.uptime || "—");
    setText("#memoryUsage", health.memoryUsage ? formatBytes(health.memoryUsage.heapUsed) : "—");
    setText("#totalMemory", health.memoryUsage ? formatBytes(health.memoryUsage.heapTotal) : "—");
    renderEvents(security.events);
    renderSources(security.activeSources);
    renderChecks([
      ["Administrator session", true, "Authenticated security API request succeeded."],
      ["Security event API", true, `${Number(security.totalEvents || 0)} recorded event(s) reported.`],
      ["Server health API", true, `Server: ${health.serverStatus || "reported"}.`],
      ["Database query", String(health.databaseStatus).toLowerCase() === "connected", `Database status: ${health.databaseStatus || "not reported"}.`]
    ]);
    setText("#securityUpdated", `Updated ${new Date().toLocaleTimeString()}`);
  } catch (error) {
    console.error("Security refresh failed:", error);
    renderChecks([["Security dashboard endpoints", false, error.message || "Request failed."]]);
    const msg = String(error.message || "").toLowerCase();
    if (msg.includes("admin login required") || msg.includes("unauthorized")) showLogin("Your administrator session has expired. Please sign in again.");
    else setText("#securityUpdated", `Refresh failed: ${error.message}`);
  } finally { refreshing = false; }
}
async function showDashboard() {
  $("#loginPanel")?.classList.add("hidden");
  $("#dashboard")?.classList.remove("hidden");
  await updateSecurity();
  stopRefresh();
  refreshTimer = setInterval(updateSecurity, 10000);
}

$("#loginForm")?.addEventListener("submit", async event => {
  event.preventDefault();
  if (loginBusy) return;
  const form = event.currentTarget;
  const button = form.querySelector('button[type="submit"]');
  if (!button) return;
  const oldText = button.textContent;
  loginBusy = true; button.disabled = true; button.textContent = "Checking...";
  setText("#loginMessage", "");
  try {
    await api("/api/admin/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pin: new FormData(form).get("pin") })
    });
    form.reset();
    await showDashboard();
  } catch (error) {
    setText("#loginMessage", `Login failed: ${error.message}`);
  } finally { loginBusy = false; button.disabled = false; button.textContent = oldText; }
});

$("#refreshSecurity")?.addEventListener("click", async event => {
  const button = event.currentTarget; const old = button.textContent;
  button.disabled = true; button.textContent = "Refreshing...";
  try { await updateSecurity(); } finally { button.disabled = false; button.textContent = old; }
});

$("#exportSecurity")?.addEventListener("click", async event => {
  const button = event.currentTarget; const old = button.textContent;
  button.disabled = true; button.textContent = "Preparing CSV...";
  try {
    const response = await fetch("/api/admin/security/export.csv", { credentials: "same-origin", cache: "no-store" });
    if (!response.ok) {
      let data = {}; try { data = await response.json(); } catch {}
      throw new Error(data.error || `Export failed (${response.status})`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a"); link.href = url;
    link.download = "iceman-security-events.csv";
    document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  } catch (error) { alert(`Could not export security events: ${error.message}`); }
  finally { button.disabled = false; button.textContent = old; }
});

$("#logout")?.addEventListener("click", async () => {
  if (!confirm("Are you sure you want to log out?")) return;
  stopRefresh();
  try {
    await api("/api/admin/logout", { method: "POST" });
    location.reload();
  } catch (error) { alert(`Logout failed: ${error.message}`); }
});

api("/api/admin/session").then(data => {
  if (data.loggedIn) showDashboard();
  else showLogin();
}).catch(error => {
  console.error("Admin session check failed:", error);
  showLogin("Unable to verify the administrator session. Refresh the page or check the server.");
});
window.addEventListener("pagehide", stopRefresh);
