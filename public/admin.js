
const $ = selector => document.querySelector(selector);

const safe = value =>
  String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  }[char]));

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

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = value;
}

function setHTML(selector, value) {
  const element = $(selector);
  if (element) element.innerHTML = value;
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;

  if (value < 1024) return `${value} B`;

  if (value < 1024 * 1024) {
    return `${(value / 1024).toFixed(2)} KB`;
  }

  if (value < 1024 * 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(2)} MB`;
  }

  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDate(value) {
  if (!value) return "Unknown";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString();
}

function formatEventType(type) {
  const labels = {
    suspicious_traffic: "Suspicious traffic spike",
    rate_limit: "Rate-limit event"
  };

  return labels[type] || String(type || "Security event");
}

// UPDATE DASHBOARD STATISTICS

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

  setText(
    "#memoryUsage",
    formatBytes(memory.heapUsed || 0)
  );

  setText(
    "#totalMemory",
    formatBytes(memory.heapTotal || 0)
  );

  setText(
    "#dashboardUpdated",
    "Last updated: " + new Date().toLocaleTimeString()
  );

  // Support alternative dashboard IDs.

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

    setText(
      "#suspiciousRequests",
      data.suspiciousRequests ?? 0
    );

    setText(
      "#blockedRequests",
      data.blockedRequests ?? 0
    );

    setText(
      "#securityEvents",
      data.totalEvents ?? 0
    );

    setText(
      "#trackedSources",
      data.trackedSources ?? 0
    );

    setText(
      "#lastAttackAt",
      data.lastAttackAt
        ? formatDate(data.lastAttackAt)
        : "No suspicious activity recorded."
    );

    renderSecurityEvents(data.events || []);
    renderSecuritySources(data.activeSources || []);

  } catch (error) {
    console.error("Security monitoring error:", error);

    setHTML(
      "#securityEventsList",
      `<p class="hint">Unable to load security events: ${safe(error.message)}</p>`
    );

    setHTML(
      "#securitySourcesList",
      '<p class="hint">Traffic source information is currently unavailable.</p>'
    );

  } finally {
    securityRefreshing = false;
  }
}

// DISPLAY SECURITY EVENTS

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
    events.map(event => {
      const eventType = formatEventType(event.event_type);

      return `
        <div class="admin-book">
          <div>
            <b>${safe(eventType)}</b>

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
      `;
    }).join("")
  );
}

// DISPLAY TRACKED TRAFFIC SOURCES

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
    const [requests, books] = await Promise.all([
      api("/api/admin/requests"),
      api("/api/admin/books")
    ]);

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
                  onclick="approve(${Number(item.id)})"
                >
                  Already paid ✓
                </button>

                <button
                  class="reject"
                  onclick="rejectReq(${Number(item.id)})"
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
                ·
                ${safe(String(book.description || "").slice(0, 100))}
              </p>
            </div>

            <button
              class="reject"
              onclick="removeBook(${Number(book.id)})"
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

// COMPLETE DASHBOARD REFRESH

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

      console.error(
        `${names[index]} refresh failed:`,
        result.reason
      );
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
      console.error("Automatic dashboard refresh failed:", error);
    });
  }, 10000);
}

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

// MANUAL DASHBOARD REFRESH

$("#refreshDashboard")?.addEventListener("click", async () => {
  try {
    await fullRefresh();
  } catch (error) {
    console.error("Manual refresh failed:", error);
  }
});

// APPROVE PURCHASE

async function approve(id) {
  try {
    const data = await api(`/api/admin/requests/${id}/approve`, {
      method: "POST"
    });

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

// REJECT PURCHASE

async function rejectReq(id) {
  if (!confirm("Reject this purchase request?")) return;

  try {
    await api(`/api/admin/requests/${id}/reject`, {
      method: "POST"
    });

    await fullRefresh();

  } catch (error) {
    alert("Rejection failed: " + error.message);
  }
}

// DELETE BOOK

async function removeBook(id) {
  if (!confirm("Delete this notebook permanently?")) return;

  try {
    await api(`/api/admin/books/${id}`, {
      method: "DELETE"
    });

    await fullRefresh();

    alert("Notebook deleted successfully.");

  } catch (error) {
    alert("Delete failed: " + error.message);
  }
}

// ADMIN LOGIN

$("#loginForm")?.addEventListener("submit", async event => {
  event.preventDefault();

  const button = event.target.querySelector(
    'button[type="submit"], button'
  );

  const oldText = button.textContent;

  button.disabled = true;
  button.textContent = "Checking...";

  try {
    await api("/api/admin/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        pin: new FormData(event.target).get("pin")
      })
    });

    await showDash();

  } catch (error) {
    alert("Login failed: " + error.message);

  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

// UPLOAD NOTEBOOK

$("#uploadForm")?.addEventListener("submit", async event => {
  event.preventDefault();

  const form = event.target;
  const button = form.querySelector("button");
  const message = $("#uploadMsg");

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
    message.textContent =
      "The PDF is too large. Maximum size is 25 MB.";

    return;
  }

  if (coverFile) {
    const allowedTypes = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ];

    if (!allowedTypes.includes(coverFile.type)) {
      message.textContent =
        "Cover must be JPG, PNG or WEBP.";

      return;
    }

    if (coverFile.size > 25 * 1024 * 1024) {
      message.textContent =
        "The cover image is too large.";

      return;
    }
  }

  if (!Number.isFinite(price) || price < 0) {
    message.textContent = "Please enter a valid price.";
    return;
  }

  button.disabled = true;
  button.textContent = "Publishing...";

  message.textContent =
    "Uploading your notebook. Please wait...";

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
    message.textContent =
      "Publishing failed: " + error.message;

  } finally {
    button.disabled = false;
    button.textContent = oldText;
  }
});

// LOGOUT

$("#logout")?.addEventListener("click", async () => {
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

// CHECK ADMIN SESSION

api("/api/admin/session")
  .then(data => {
    if (data.loggedIn) {
      showDash();
    }
  })
  .catch(error => {
    console.error("Session check failed:", error);
  });

// MAKE FUNCTIONS AVAILABLE TO HTML BUTTONS

window.approve = approve;
window.rejectReq = rejectReq;
window.removeBook = removeBook;
