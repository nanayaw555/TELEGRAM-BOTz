(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const text = (value, fallback = "—") => value === null || value === undefined || value === "" ? fallback : String(value);
  const safe = value => {
    const node = document.createElement("span");
    node.textContent = text(value);
    return node;
  };
  const status = $("status");

  function addCell(row, value) {
    const cell = document.createElement("td");
    cell.textContent = text(value);
    row.appendChild(cell);
  }
  function formatTime(seconds) {
    const date = new Date(Number(seconds) * 1000);
    return Number.isNaN(date.getTime()) ? "—" : date.toISOString().replace("T", " ").replace(".000Z", " UTC");
  }
  async function load() {
    status.textContent = "Loading security events…";
    try {
      const response = await fetch("/api/admin/security", {
        credentials: "same-origin",
        headers: { "Accept": "application/json" },
        cache: "no-store"
      });
      if (response.status === 401) {
        status.textContent = "Administrator login required. Sign in through the site's admin login, then reload this page.";
        return;
      }
      if (!response.ok) throw new Error("Server returned HTTP " + response.status);
      const data = await response.json();

      $("totalEvents").textContent = text(data.totalEvents, "0");
      $("suspiciousRequests").textContent = text(data.suspiciousRequests, "0");
      $("trackedSources").textContent = text(data.trackedSources, "0");
      $("blockedRequests").textContent = "0";

      const eventsBody = $("eventsBody");
      eventsBody.replaceChildren();
      if (!Array.isArray(data.events) || !data.events.length) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 7; cell.className = "empty"; cell.textContent = "No recorded incidents yet.";
        row.appendChild(cell); eventsBody.appendChild(row);
      } else {
        for (const event of data.events) {
          const row = document.createElement("tr");
          addCell(row, formatTime(event.detected_at));
          const type = document.createElement("td");
          const tag = document.createElement("span");
          tag.className = "event-tag";
          tag.textContent = text(event.event_type);
          type.appendChild(tag); row.appendChild(type);
          addCell(row, event.source_ip || event.ip_hash);
          addCell(row, [event.method, event.route].filter(Boolean).join(" "));
          addCell(row, event.request_count);
          addCell(row, event.status_code || "—");
          addCell(row, event.details);
          eventsBody.appendChild(row);
        }
      }

      const sourcesBody = $("sourcesBody");
      sourcesBody.replaceChildren();
      if (!Array.isArray(data.activeSources) || !data.activeSources.length) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 3; cell.className = "empty"; cell.textContent = "No active sources in the current observation window.";
        row.appendChild(cell); sourcesBody.appendChild(row);
      } else {
        for (const source of data.activeSources) {
          const row = document.createElement("tr");
          addCell(row, source.identifier);
          addCell(row, source.requests);
          addCell(row, source.suspicious ? "YES" : "No");
          sourcesBody.appendChild(row);
        }
      }
      $("lastSeen").textContent = "Updated " + new Date().toLocaleTimeString();
      status.textContent = "Security telemetry loaded. Monitoring is observational only.";
    } catch (error) {
      status.textContent = "Could not load security data: " + error.message;
    }
  }

  $("refreshBtn").addEventListener("click", load);
  $("exportBtn").addEventListener("click", async () => {
    try {
      const response = await fetch("/api/admin/security/export.csv", {
        credentials: "same-origin", cache: "no-store"
      });
      if (response.status === 401) throw new Error("Administrator login required.");
      if (!response.ok) throw new Error("Export failed (HTTP " + response.status + ").");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "iceman-security-events.csv";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (error) {
      status.textContent = error.message;
    }
  });

  load();
  window.setInterval(load, 30000);
})();
