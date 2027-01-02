
(() => {
  "use strict";

  const $ = id => document.getElementById(id);

  const API = {
    security: "/api/admin/security",
    dashboard: "/api/admin/dashboard",
    export: "/api/admin/security/export.csv"
  };

  const REFRESH_INTERVAL = 30000;

  let events = [];
  let latestSecurityData = null;
  let latestDashboardData = null;
  let loading = false;
  let scanning = false;

  const status = $("status");

  function value(input, fallback = "—") {
    if (input === null || input === undefined || input === "") {
      return fallback;
    }

    return String(input);
  }

  function setText(id, content, fallback = "—") {
    const element = $(id);
    if (element) element.textContent = value(content, fallback);
  }

  function addCell(row, content) {
    const cell = document.createElement("td");
    cell.textContent = value(content);
    row.appendChild(cell);
    return cell;
  }

  function addTerminal(message, type = "info") {
    const output = $("terminalOutput");
    if (!output) return;

    const line = document.createElement("p");
    line.className = "terminal-line";

    const prefix = document.createElement("span");
    prefix.className = "terminal-prefix";

    const labels = {
      info: "[ INFO ] ",
      success: "[ OK ] ",
      warning: "[ WARNING ] ",
      error: "[ ERROR ] "
    };

    prefix.textContent = labels[type] || labels.info;

    line.appendChild(prefix);
    line.appendChild(document.createTextNode(value(message)));

    if (type === "error") line.classList.add("error");
    if (type === "warning") line.classList.add("warning");

    output.appendChild(line);

    while (output.children.length > 60) {
      output.removeChild(output.firstElementChild);
    }

    output.scrollTop = output.scrollHeight;
  }

  function formatTime(input) {
    if (input === null || input === undefined || input === "") {
      return "—";
    }

    let date;

    if (typeof input === "number" || /^\d+$/.test(String(input))) {
      let timestamp = Number(input);

      // Convert Unix seconds to milliseconds.
      if (timestamp < 100000000000) {
        timestamp *= 1000;
      }

      date = new Date(timestamp);
    } else {
      date = new Date(input);
    }

    if (Number.isNaN(date.getTime())) {
      return "—";
    }

    return date.toISOString().replace("T", " ").replace(".000Z", " UTC");
  }

  function formatDuration(seconds) {
    const total = Number(seconds);

    if (!Number.isFinite(total) || total < 0) {
      return "—";
    }

    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);

    if (days) return `${days}d ${hours}h`;
    if (hours) return `${hours}h ${minutes}m`;

    return `${minutes}m`;
  }

  function formatBytes(bytes) {
    const amount = Number(bytes);

    if (!Number.isFinite(amount) || amount < 0) {
      return "—";
    }

    if (amount < 1024) return `${amount} B`;

    const units = ["KB", "MB", "GB", "TB"];
    let result = amount / 1024;
    let index = 0;

    while (result >= 1024 && index < units.length - 1) {
      result /= 1024;
      index++;
    }

    return `${result.toFixed(1)} ${units[index]}`;
  }

  function firstValue(objects, keys) {
    for (const object of objects) {
      if (!object || typeof object !== "object") continue;

      for (const key of keys) {
        const result = object[key];

        if (result !== undefined && result !== null && result !== "") {
          return result;
        }
      }
    }

    return null;
  }

  async function requestJSON(url) {
    const response = await fetch(url, {
      method: "GET",
      credentials: "same-origin",
      headers: {
        Accept: "application/json"
      },
      cache: "no-store"
    });

    if (response.status === 401) {
      const error = new Error("Administrator login required.");
      error.code = 401;
      throw error;
    }

    if (!response.ok) {
      throw new Error(`Server returned HTTP ${response.status}`);
    }

    return response.json();
  }

  function renderMetrics(data) {
    setText("totalEvents", data.totalEvents, "0");
    setText("suspiciousRequests", data.suspiciousRequests, "0");
    setText("trackedSources", data.trackedSources, "0");

    // The current backend does not implement request blocking.
    setText("blockedRequests", "0");
  }

  function getEventSeverity(event) {
    const type = String(event.event_type || "").toUpperCase();

    if (type.includes("FAILED_")) return "warning";

    if (type.includes("SUSPICIOUS")) return "warning";

    if (type.includes("UNKNOWN_API_ROUTE")) return "warning";

    return "info";
  }

  function renderEvents() {
    const body = $("eventsBody");
    if (!body) return;

    body.replaceChildren();

    const search = $("eventSearch");
    const filter = $("eventFilter");

    const query = search ? search.value.trim().toLowerCase() : "";
    const selectedType = filter ? filter.value : "all";

    const filtered = events.filter(event => {
      const type = String(event.event_type || "");

      if (selectedType !== "all" && type !== selectedType) {
        return false;
      }

      const searchable = [
        event.event_type,
        event.ip_hash,
        event.source_ip,
        event.method,
        event.route,
        event.details,
        event.status_code,
        event.request_count
      ].map(item => String(item ?? "")).join(" ").toLowerCase();

      return searchable.includes(query);
    });

    if (!filtered.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");

      cell.colSpan = 7;
      cell.className = "empty";
      cell.textContent = events.length
        ? "No events match your search."
        : "No recorded incidents yet.";

      row.appendChild(cell);
      body.appendChild(row);
      return;
    }

    for (const event of filtered) {
      const row = document.createElement("tr");

      addCell(row, formatTime(event.detected_at));

      const typeCell = document.createElement("td");
      const tag = document.createElement("span");

      tag.className = "event-tag";
      tag.textContent = value(event.event_type, "UNKNOWN EVENT");
      typeCell.appendChild(tag);
      row.appendChild(typeCell);

      // The backend provides a privacy-preserving fingerprint,
      // not necessarily a real source IP address.
      addCell(row, event.ip_hash || event.source_ip || "Unavailable");

      addCell(
        row,
        [event.method, event.route].filter(Boolean).join(" ") || "—"
      );

      addCell(row, event.request_count);
      addCell(row, event.status_code);
      addCell(row, event.details);

      row.dataset.severity = getEventSeverity(event);

      body.appendChild(row);
    }
  }

  function renderSources(data) {
    const body = $("sourcesBody");
    if (!body) return;

    body.replaceChildren();

    const sources = Array.isArray(data.activeSources)
      ? data.activeSources
      : [];

    if (!sources.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");

      cell.colSpan = 3;
      cell.className = "empty";
      cell.textContent = "No active sources in the current observation window.";

      row.appendChild(cell);
      body.appendChild(row);
      return;
    }

    for (const source of sources) {
      const row = document.createElement("tr");

      addCell(row, source.identifier);
      addCell(row, source.requests);
      addCell(row, source.suspicious ? "YES" : "No");

      body.appendChild(row);
    }
  }

  function renderHealth(data) {
    if (!data) return;

    const memory = data.memory || data.memoryUsage || {};
    const database = data.database || data.db || {};

    const serverStatus = firstValue(
      [data, data.health],
      ["serverStatus", "serverHealth", "status", "server"]
    );

    const databaseStatus = firstValue(
      [data, database, data.health],
      ["databaseStatus", "dbStatus", "database", "db"]
    );

    const requestRate = firstValue(
      [data, data.stats],
      ["requestsPerMinute", "requestRate", "requestsPerMin"]
    );

    const responseTime = firstValue(
      [data, data.stats],
      ["averageResponseTime", "avgResponseTime", "responseTime"]
    );

    const uptime = firstValue(
      [data, data.stats],
      ["uptime", "uptimeSeconds"]
    );

    const heapUsed = firstValue(
      [memory, data],
      ["heapUsed", "memoryUsed"]
    );

    const heapTotal = firstValue(
      [memory, data],
      ["heapTotal", "memoryTotal"]
    );

    setText(
      "serverHealth",
      serverStatus === null ? "AVAILABLE" : serverStatus
    );

    setText(
      "databaseHealth",
      databaseStatus === null ? "NOT REPORTED" : databaseStatus
    );

    setText(
      "requestRate",
      requestRate === null ? "NOT REPORTED" : requestRate
    );

    setText(
      "responseHealth",
      responseTime === null
        ? "NOT REPORTED"
        : `${Number(responseTime).toFixed(1)} ms`
    );

    setText(
      "uptimeHealth",
      uptime === null ? "NOT REPORTED" : formatDuration(uptime)
    );

    let memoryDisplay = "NOT REPORTED";

    if (heapUsed !== null && heapTotal !== null) {
      memoryDisplay = `${formatBytes(heapUsed)} / ${formatBytes(heapTotal)}`;
    } else if (heapUsed !== null) {
      memoryDisplay = formatBytes(heapUsed);
    }

    setText("memoryHealth", memoryDisplay);
  }

  async function loadSecurity() {
    const data = await requestJSON(API.security);

    if (!data || typeof data !== "object") {
      throw new Error("Invalid security response.");
    }

    latestSecurityData = data;
    events = Array.isArray(data.events) ? data.events : [];

    renderMetrics(data);
    renderEvents();
    renderSources(data);

    return data;
  }

  async function loadDashboard() {
    const data = await requestJSON(API.dashboard);

    if (!data || typeof data !== "object") {
      throw new Error("Invalid dashboard response.");
    }

    latestDashboardData = data;
    renderHealth(data);

    return data;
  }

  async function load(options = {}) {
    if (loading) return;

    loading = true;

    if (status) {
      status.textContent = "Loading security telemetry…";
    }

    try {
      const securityData = await loadSecurity();

      try {
        await loadDashboard();
      } catch (dashboardError) {
        addTerminal(
          "Dashboard health unavailable: " + dashboardError.message,
          "warning"
        );
      }

      setText("lastSeen", "Updated " + new Date().toLocaleTimeString());

      if (status) {
        status.textContent =
          "Security telemetry loaded. Monitoring is observational only.";
      }

      if (!options.silent) {
        addTerminal(
          `Security feed updated. ${events.length} recent events received.`,
          "success"
        );
      }

      return securityData;
    } catch (error) {
      if (status) {
        status.textContent = error.code === 401
          ? "Administrator login required. Sign in through the site's admin login, then reload this page."
          : "Could not load security data: " + error.message;
      }

      addTerminal(error.message, "error");
    } finally {
      loading = false;
    }
  }

  async function runChecks() {
    if (scanning) return;

    const button = $("runScanBtn");

    scanning = true;

    if (button) button.disabled = true;

    setText("scanStatus", "Running read-only application checks…");

    addTerminal("Starting read-only application checks.");

    const results = [
      ["apiScanResult", "NOT CHECKED"],
      ["sessionScanResult", "NOT CHECKED"],
      ["telemetryScanResult", "NOT CHECKED"],
      ["dashboardScanResult", "NOT CHECKED"]
    ];

    for (const [id, initial] of results) {
      setText(id, initial);
    }

    try {
      // Check the security endpoint and dashboard endpoint.
      const securityResult = await requestJSON(API.security);

      setText("apiScanResult", "AVAILABLE");
      setText("sessionScanResult", "ADMIN SESSION AVAILABLE");
      setText("telemetryScanResult", "DATA RECEIVED");

      addTerminal("Security endpoint responded successfully.", "success");

      try {
        const dashboardResult = await requestJSON(API.dashboard);

        latestDashboardData = dashboardResult;
        renderHealth(dashboardResult);

        setText("dashboardScanResult", "AVAILABLE");

        addTerminal("Dashboard endpoint responded successfully.", "success");
      } catch (error) {
        setText(
          "dashboardScanResult",
          error.code === 401 ? "AUTH REQUIRED" : "UNAVAILABLE"
        );

        addTerminal(
          "Dashboard check failed: " + error.message,
          "warning"
        );
      }

      latestSecurityData = securityResult;
      events = Array.isArray(securityResult.events)
        ? securityResult.events
        : [];

      renderMetrics(securityResult);
      renderEvents();
      renderSources(securityResult);

      setText(
        "scanStatus",
        "Checks completed. Review the results above."
      );

      addTerminal("Application inspection completed.", "success");
    } catch (error) {
      setText("apiScanResult", "FAILED");

      setText(
        "sessionScanResult",
        error.code === 401 ? "LOGIN REQUIRED" : "NOT VERIFIED"
      );

      setText("telemetryScanResult", "NOT AVAILABLE");
      setText("dashboardScanResult", "NOT CHECKED");

      setText("scanStatus", error.message);

      addTerminal("Inspection failed: " + error.message, "error");

      if (error.code === 401 && status) {
        status.textContent =
          "Administrator login required. Sign in through the site's admin login.";
      }
    } finally {
      scanning = false;

      if (button) button.disabled = false;
    }
  }

  async function exportCSV() {
    const button = $("exportBtn");

    if (button) button.disabled = true;

    try {
      const response = await fetch(API.export, {
        method: "GET",
        credentials: "same-origin",
        headers: {
          Accept: "text/csv"
        },
        cache: "no-store"
      });

      if (response.status === 401) {
        throw new Error("Administrator login required.");
      }

      if (!response.ok) {
        throw new Error(`Export failed (HTTP ${response.status}).`);
      }

      const blob = await response.blob();

      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");

      link.href = url;
      link.download = "iceman-security-events.csv";

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.setTimeout(() => URL.revokeObjectURL(url), 1000);

      addTerminal("Security event CSV export requested.", "success");
    } catch (error) {
      if (status) status.textContent = error.message;

      addTerminal(error.message, "error");
    } finally {
      if (button) button.disabled = false;
    }
  }

  // EVENT HANDLERS

  if ($("refreshBtn")) {
    $("refreshBtn").addEventListener("click", () => {
      load();
    });
  }

  if ($("exportBtn")) {
    $("exportBtn").addEventListener("click", exportCSV);
  }

  if ($("runScanBtn")) {
    $("runScanBtn").addEventListener("click", runChecks);
  }

  if ($("eventSearch")) {
    $("eventSearch").addEventListener("input", renderEvents);
  }

  if ($("eventFilter")) {
    $("eventFilter").addEventListener("change", renderEvents);
  }

  // INITIAL LOAD

  addTerminal("ICEMAN security interface initialized.");
  addTerminal("Connecting to existing monitoring endpoints.");

  load();

  // Automatic refresh every 30 seconds.
  window.setInterval(() => {
    load({ silent: true });
  }, REFRESH_INTERVAL);

})();
