
"use strict";

const $ = selector => document.querySelector(selector);

const api = async (url, options = {}) => {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      Accept: "application/json",
      ...(options.headers || {})
    },
    ...options
  });

  let data = {};

  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }

  return data;
};

let dashboardTimer = null;
let securityRefreshing = false;
let loginBusy = false;

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = String(value ?? "");
}

function formatDate(value) {
  if (!value) return "Unknown";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function formatEventType(type) {
  const labels = {
    suspicious_traffic: "Suspicious traffic pattern",
    rate_limit: "Recorded rate-limit event",
    failed_login: "Failed login attempt",
    unknown_route: "Unknown route request"
  };

  return labels[type] || String(type || "Security event");
}

function addLine(parent, label, value, code = false) {
  const paragraph = document.createElement("p");

  paragraph.append(
    document.createTextNode(`${label}: `)
  );

  if (code) {
    const codeElement = document.createElement("code");
    codeElement.textContent = String(value ?? "Unavailable");
    paragraph.append(codeElement);
  } else {
    paragraph.append(
      document.createTextNode(String(value ?? "—"))
    );
  }

  parent.append(paragraph);
}

// SECURITY EVENT LIST

function renderSecurityEvents(events) {
  const container = $("#securityEventsList");

  if (!container) return;

  container.replaceChildren();

  if (!Array.isArray(events) || events.length === 0) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = "No security events have been recorded.";
    container.append(empty);
    return;
  }

  events.forEach(event => {
    const card = document.createElement("div");
    card.className = "admin-book";

    const details = document.createElement("div");

    const heading = document.createElement("b");
    heading.textContent = formatEventType(event.event_type);

    details.append(heading);

    addLine(details, "Requests recorded", event.request_count ?? 0);
    addLine(details, "Route", event.route || "Not specified");

    addLine(
      details,
      "Source identifier",
      event.ip_hash || "Unavailable",
      true
    );

    const detected = document.createElement("p");
    detected.className = "hint";
    detected.textContent = `Detected: ${formatDate(event.detected_at)}`;

    details.append(detected);
    card.append(details);
    container.append(card);
  });
}

// TRAFFIC SOURCE LIST

function renderSecuritySources(sources) {
  const container = $("#securitySourcesList");

  if (!container) return;

  container.replaceChildren();

  if (!Array.isArray(sources) || sources.length === 0) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = "No traffic sources are currently being tracked.";
    container.append(empty);
    return;
  }

  sources.forEach(source => {
    const card = document.createElement("div");
    card.className = "admin-book";

    const details = document.createElement("div");

    const heading = document.createElement("b");

    heading.textContent = source.suspicious
      ? "Suspicious traffic pattern"
      : "Tracked traffic source";

    details.append(heading);

    addLine(
      details,
      "Identifier",
      source.identifier || "Unavailable",
      true
    );

    addLine(details, "Recorded requests", source.requests ?? 0);

    addLine(
      details,
      "Status",
      source.suspicious
        ? "Flagged for unusual activity"
        : "No unusual activity flagged"
    );

    card.append(details);
    container.append(card);
  });
}

// SECURITY MONITORING

async function updateSecurity() {
  if (securityRefreshing) return;

  securityRefreshing = true;

  try {
    const data = await api("/api/admin/security");

    setText("#suspiciousRequests", data.suspiciousRequests ?? 0);
    setText("#blockedRequests", data.blockedRequests ?? 0);
    setText("#securityEvents", data.totalEvents ?? 0);
    setText("#trackedSources", data.trackedSources ?? 0);

    setText(
      "#lastAttackAt",
      data.lastAttackAt
        ? formatDate(data.lastAttackAt)
        : "No suspicious activity recorded."
    );

    renderSecurityEvents(data.events);
    renderSecuritySources(data.activeSources);

    setText(
      "#securityUpdated",
      `Updated ${new Date().toLocaleTimeString()}`
    );

  } catch (error) {
    console.error("Security monitoring error:", error);

    const events = $("#securityEventsList");

    if (events) {
      events.textContent =
        `Unable to load security events: ${error.message}`;
    }

    const sources = $("#securitySourcesList");

    if (sources) {
      sources.textContent = "Traffic source information unavailable.";
    }

    if (error.message.toLowerCase().includes("unauthorized")) {
      stopAutoRefresh();

      $("#dashboard")?.classList.add("hidden");
      $("#loginPanel")?.classList.remove("hidden");
    }

  } finally {
    securityRefreshing = false;
  }
}

// AUTOMATIC REFRESH

function stopAutoRefresh() {
  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
}

// SHOW SECURITY DASHBOARD

async function showDash() {
  $("#loginPanel")?.classList.add("hidden");
  $("#dashboard")?.classList.remove("hidden");

  await updateSecurity();

  stopAutoRefresh();

  dashboardTimer = setInterval(() => {
    updateSecurity().catch(error => {
      console.error("Automatic security refresh failed:", error);
    });
  }, 10000);
}

// ADMIN LOGIN

$("#loginForm")?.addEventListener("submit", async event => {
  event.preventDefault();

  if (loginBusy) return;

  const form = event.currentTarget;

  const button = form.querySelector('button[type="submit"]');

  if (!button) return;

  const oldText = button.textContent;

  loginBusy = true;
  button.disabled = true;
  button.textContent = "Checking...";

  try {
    await api("/api/admin/login", {
      method: "POST",

      headers: {
        "Content-Type": "application/json"
      },

      body: JSON.stringify({
        pin: new FormData(form).get("pin")
      })
    });

    form.reset();

    await showDash();

  } catch (error) {
    alert("Login failed: " + error.message);

  } finally {
    loginBusy = false;
    button.disabled = false;
    button.textContent = oldText;
  }
});

// MANUAL SECURITY REFRESH

$("#refreshSecurity")?.addEventListener("click", async event => {
  const button = event.currentTarget;

  const oldText = button.textContent;

  button.disabled = true;
  button.textContent = "Refreshing...";

  try {
    await updateSecurity();

  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

// ADMIN LOGOUT

$("#logout")?.addEventListener("click", async () => {
  if (!confirm("Are you sure you want to log out?")) return;

  stopAutoRefresh();

  try {
    await api("/api/admin/logout", {
      method: "POST"
    });

    location.reload();

  } catch (error) {
    alert("Logout failed: " + error.message);
  }
});

// CHECK EXISTING ADMIN SESSION

api("/api/admin/session")
  .then(data => {
    if (data.loggedIn) {
      showDash();
    } else {
      stopAutoRefresh();

      $("#dashboard")?.classList.add("hidden");
      $("#loginPanel")?.classList.remove("hidden");
    }
  })
  .catch(error => {
    console.error("Session check failed:", error);
  });

// CLEAN UP WHEN LEAVING PAGE

window.addEventListener("pagehide", stopAutoRefresh);
