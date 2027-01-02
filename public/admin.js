"use strict";

const $ = selector => document.querySelector(selector);

const safe = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);

const api = async (url, options = {}) => {
  const response = await fetch(url, {
    credentials: "same-origin",
    cache: "no-store",
    ...options
  });

  let data = {};

  try {
    data = await response.json();
  } catch {
    data = {};
  }

  if (!response.ok) {
    throw new Error(
      data.error || `Request failed (${response.status})`
    );
  }

  return data;
};

let dashboardTimer = null;
let refreshing = false;
let securityRefreshing = false;
let loginBusy = false;
let uploadBusy = false;

// GENERAL HELPERS

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = String(value ?? "");
}

function setHTML(selector, value) {
  const element = $(selector);
  if (element) element.innerHTML = value;
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;

  if (value < 1024) return `${value} B`;
  if (value < 1024 ** 2) {
    return `${(value / 1024).toFixed(2)} KB`;
  }
  if (value < 1024 ** 3) {
    return `${(value / 1024 ** 2).toFixed(2)} MB`;
  }

  return `${(value / 1024 ** 3).toFixed(2)} GB`;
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

function showMessage(selector, message) {
  setText(selector, message);
}

// DASHBOARD STATISTICS

async function updateDashboard() {
  const data = await api("/api/admin/dashboard");

  const stats = {
    onlineVisitors: data.onlineVisitors ?? 0,
    offlineVisitors: data.offlineVisitors ?? 0,
    totalVisitors: data.totalVisitors ?? 0,
    todayVisitors: data.todayVisitors ?? 0,
    monthlyVisitors: data.monthlyVisitors ?? 0,
    pageViews: data.pageViews ?? 0,
    totalBooks: data.totalBooks ?? 0,
    totalRequests: data.totalRequests ?? 0,
    pendingRequests: data.pendingRequests ?? 0,
    approvedRequests: data.approvedRequests ?? 0,
    rejectedRequests: data.rejectedRequests ?? 0,
    requestRate: data.requestRate ?? 0,
    totalRequestsHandled: data.totalRequestsHandled ?? 0,
    incomingBytes: data.incomingBytes ?? 0,
    outgoingBytes: data.outgoingBytes ?? 0,
    averageResponseTime: data.averageResponseTime ?? 0
  };

  const selectors = {
    onlineVisitors: "#onlineVisitors",
    offlineVisitors: "#offlineVisitors",
    totalVisitors: "#totalVisitors",
    todayVisitors: "#todayVisitors",
    monthlyVisitors: "#monthlyVisitors",
    pageViews: "#pageViews",
    totalBooks: "#totalBooks",
    totalRequests: "#totalRequests",
    pendingRequests: "#pendingRequests",
    approvedRequests: "#approvedRequests",
    rejectedRequests: "#rejectedRequests",
    requestRate: "#requestRate",
    totalRequestsHandled: "#totalRequestsHandled",
    averageResponseTime: "#averageResponseTime"
  };

  Object.entries(selectors).forEach(([key, selector]) => {
    setText(selector, stats[key]);
  });

  setText("#incomingBytes", formatBytes(stats.incomingBytes));
  setText("#outgoingBytes", formatBytes(stats.outgoingBytes));

  setText("#uptime", data.uptime || "Unavailable");
  setText("#databaseStatus", data.databaseStatus || "Unknown");
  setText("#serverStatus", data.serverStatus || "Unknown");

  const memory = data.memoryUsage || {};

  setText("#memoryUsage", formatBytes(memory.heapUsed));
  setText("#totalMemory", formatBytes(memory.heapTotal));

  setText(
    "#dashboardUpdated",
    new Date().toLocaleTimeString()
  );

  setText("#onlineCount", stats.onlineVisitors);
  setText("#offlineCount", stats.offlineVisitors);
  setText("#visitorCount", stats.totalVisitors);

  return data;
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

  } catch (error) {
    console.error("Security monitoring error:", error);

    setHTML(
      "#securityEventsList",
      `<p class="hint">Unable to load security events: ${safe(error.message)}</p>`
    );

    setHTML(
      "#securitySourcesList",
      '<p class="hint">Traffic source information unavailable.</p>'
    );

  } finally {
    securityRefreshing = false;
  }
}

// SECURITY EVENT LIST

function renderSecurityEvents(events) {
  if (!Array.isArray(events) || events.length === 0) {
    setHTML(
      "#securityEventsList",
      '<p class="hint">No security events have been recorded.</p>'
    );

    return;
  }

  setHTML(
    "#securityEventsList",
    events.map(event => `
      <div class="admin-book">
        <div>
          <b>${safe(formatEventType(event.event_type))}</b>

          <p>
            Requests recorded:
            ${safe(event.request_count ?? 0)}
          </p>

          <p>
            Route:
            ${safe(event.route || "Not specified")}
          </p>

          <p>
            Source identifier:
            <code>${safe(event.ip_hash || "Unavailable")}</code>
          </p>

          <p class="hint">
            Detected: ${safe(formatDate(event.detected_at))}
          </p>
        </div>
      </div>
    `).join("")
  );
}

// TRAFFIC SOURCE LIST

function renderSecuritySources(sources) {
  if (!Array.isArray(sources) || sources.length === 0) {
    setHTML(
      "#securitySourcesList",
      '<p class="hint">No traffic sources are currently being tracked.</p>'
    );

    return;
  }

  setHTML(
    "#securitySourcesList",
    sources.map(source => `
      <div class="admin-book">
        <div>
          <b>
            ${source.suspicious
              ? "Suspicious traffic pattern"
              : "Tracked traffic source"}
          </b>

          <p>
            Identifier:
            <code>${safe(source.identifier || "Unavailable")}</code>
          </p>

          <p>
            Recorded requests:
            ${safe(source.requests ?? 0)}
          </p>

          <p>
            Status:
            ${source.suspicious
              ? "Flagged for unusual activity"
              : "No unusual activity flagged"}
          </p>
        </div>
      </div>
    `).join("")
  );
}

// LOAD BOOKS AND PURCHASE REQUESTS

async function refresh() {
  if (refreshing) return;

  refreshing = true;

  try {
    const [requestData, bookData] = await Promise.all([
      api("/api/admin/requests"),
      api("/api/admin/books")
    ]);

    const requests = Array.isArray(requestData)
      ? requestData
      : [];

    const books = Array.isArray(bookData)
      ? bookData
      : [];

    setHTML(
      "#requests",
      requests.length
        ? requests.map(item => `
          <div class="request">
            <div>
              <b>${safe(item.book_title)}</b>

              <p>
                ${safe(item.buyer_name)}
                · ${safe(item.phone)}
                · ${safe(item.price)} GHS
              </p>

              <span class="status">${safe(item.status)}</span>
            </div>

            ${item.status === "pending" ? `
              <div class="actions">
                <button
                  class="approve"
                  type="button"
                  data-action="approve"
                  data-id="${Number(item.id)}"
                >
                  Already paid ✓
                </button>

                <button
                  class="reject"
                  type="button"
                  data-action="reject"
                  data-id="${Number(item.id)}"
                >
                  Reject
                </button>
              </div>
            ` : ""}
          </div>
        `).join("")
        : '<p class="hint">No purchase requests yet.</p>'
    );

    setHTML(
      "#adminBooks",
      books.length
        ? books.map(book => `
          <div class="admin-book">
            <div>
              <b>${safe(book.title)}</b>

              <p>
                ${Number(book.price) > 0
                  ? safe(book.price) + " GHS"
                  : "Free"}
                · ${safe(String(book.description || "").slice(0, 100))}
              </p>
            </div>

            <button
              class="reject"
              type="button"
              data-action="delete-book"
              data-id="${Number(book.id)}"
            >
              Delete
            </button>
          </div>
        `).join("")
        : '<p class="hint">No published notebooks.</p>'
    );

  } finally {
    refreshing = false;
  }
}

// FULL DASHBOARD REFRESH

async function fullRefresh() {
  const results = await Promise.allSettled([
    updateDashboard(),
    refresh(),
    updateSecurity()
  ]);

  results.forEach((result, index) => {
    if (result.status === "rejected") {
      const names = [
        "Dashboard statistics",
        "Books and purchase requests",
        "Security monitoring"
      ];

      console.error(`${names[index]} refresh failed:`, result.reason);
    }
  });
}

// SHOW DASHBOARD

async function showDash() {
  $("#loginPanel")?.classList.add("hidden");
  $("#dashboard")?.classList.remove("hidden");

  await fullRefresh();

  if (dashboardTimer) {
    clearInterval(dashboardTimer);
  }

  dashboardTimer = setInterval(() => {
    fullRefresh().catch(error => {
      console.error("Automatic refresh failed:", error);
    });
  }, 10000);
}

// PURCHASE APPROVAL

async function approve(id) {
  try {
    const data = await api(
      `/api/admin/requests/${Number(id)}/approve`,
      { method: "POST" }
    );

    alert("Request approved successfully.");

    await fullRefresh();

    if (data.whatsappUrl) {
      window.open(
        data.whatsappUrl,
        "_blank",
        "noopener,noreferrer"
      );
    }

  } catch (error) {
    alert("Approval failed: " + error.message);
  }
}

// PURCHASE REJECTION

async function rejectReq(id) {
  if (!confirm("Reject this purchase request?")) return;

  try {
    await api(
      `/api/admin/requests/${Number(id)}/reject`,
      { method: "POST" }
    );

    await fullRefresh();

  } catch (error) {
    alert("Rejection failed: " + error.message);
  }
}

// DELETE BOOK

async function removeBook(id) {
  if (!confirm("Delete this notebook permanently?")) return;

  try {
    await api(
      `/api/admin/books/${Number(id)}`,
      { method: "DELETE" }
    );

    await fullRefresh();
    alert("Notebook deleted successfully.");

  } catch (error) {
    alert("Delete failed: " + error.message);
  }
}

// DASHBOARD BUTTON EVENT HANDLING

$("#requests")?.addEventListener("click", event => {
  const target = event.target;

  if (!(target instanceof Element)) return;

  const button = target.closest("[data-action]");

  if (!button) return;

  const id = Number(button.dataset.id);

  if (!Number.isSafeInteger(id) || id <= 0) return;

  if (button.dataset.action === "approve") {
    approve(id);
  } else if (button.dataset.action === "reject") {
    rejectReq(id);
  }
});

$("#adminBooks")?.addEventListener("click", event => {
  const target = event.target;

  if (!(target instanceof Element)) return;

  const button = target.closest('[data-action="delete-book"]');

  if (!button) return;

  const id = Number(button.dataset.id);

  if (!Number.isSafeInteger(id) || id <= 0) return;

  removeBook(id);
});

// LOGIN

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

    await showDash();

  } catch (error) {
    alert("Login failed: " + error.message);

  } finally {
    loginBusy = false;
    button.disabled = false;
    button.textContent = oldText;
  }
});

// UPLOAD NOTEBOOK

$("#uploadForm")?.addEventListener("submit", async event => {
  event.preventDefault();

  if (uploadBusy) return;

  const form = event.currentTarget;
  const button = form.querySelector('button[type="submit"]');
  const message = $("#uploadMsg");

  if (!button || !message) return;

  const oldText = button.textContent;

  const bookFile = form.querySelector('[name="book"]')?.files[0];
  const coverFile = form.querySelector('[name="cover"]')?.files[0];

  const title = form.querySelector('[name="title"]').value.trim();

  const description = form.querySelector(
    '[name="description"]'
  ).value.trim();

  const price = Number(
    form.querySelector('[name="price"]').value || 0
  );

  message.textContent = "";

  if (!title || !description || !bookFile) {
    message.textContent =
      "Please enter the notebook details and select a PDF.";
    return;
  }

  if (
    !bookFile.name.toLowerCase().endsWith(".pdf") ||
    (
      bookFile.type &&
      bookFile.type !== "application/pdf"
    )
  ) {
    message.textContent = "The notebook file must be a PDF.";
    return;
  }

  if (bookFile.size > 25 * 1024 * 1024) {
    message.textContent = "The PDF is too large. Maximum size is 25 MB.";
    return;
  }

  if (coverFile) {
    const allowedTypes = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ];

    if (!allowedTypes.includes(coverFile.type)) {
      message.textContent = "Cover must be JPG, PNG or WEBP.";
      return;
    }

    if (coverFile.size > 25 * 1024 * 1024) {
      message.textContent = "The cover image is too large.";
      return;
    }
  }

  if (!Number.isFinite(price) || price < 0) {
    message.textContent = "Please enter a valid price.";
    return;
  }

  uploadBusy = true;
  button.disabled = true;
  button.textContent = "Publishing...";

  message.textContent = "Uploading your notebook. Please wait...";

  try {
    const result = await api("/api/admin/books", {
      method: "POST",
      body: new FormData(form)
    });

    message.textContent =
      `Published successfully! Book ID: ${result.id}`;

    form.reset();

    await fullRefresh();

  } catch (error) {
    message.textContent = "Publishing failed: " + error.message;

  } finally {
    uploadBusy = false;
    button.disabled = false;
    button.textContent = oldText;
  }
});

// MANUAL REFRESH BUTTONS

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

$("#refreshDashboard")?.addEventListener("click", async event => {
  const button = event.currentTarget;
  const oldText = button.textContent;

  button.disabled = true;
  button.textContent = "Refreshing...";

  try {
    await fullRefresh();
  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

// LOGOUT

$("#logout")?.addEventListener("click", async () => {
  if (!confirm("Are you sure you want to log out?")) return;

  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }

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
    }
  })
  .catch(error => {
    console.error("Session check failed:", error);
  });

// CLEAN UP AUTOMATIC REFRESH

window.addEventListener("pagehide", () => {
  if (dashboardTimer) {
    clearInterval(dashboardTimer);
    dashboardTimer = null;
  }
});
