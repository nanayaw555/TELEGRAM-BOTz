(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const state = { events: [], sources: [], lastAttackAt: 0 };
  const notice = $("notice");

  function setNotice(message, kind = "") {
    notice.textContent = message;
    notice.className = `notice ${kind}`.trim();
  }

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[c]);
  }

  function dateText(value) {
    if (!value) return "—";
    const date = new Date(Number(value) * 1000);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  }

  function severity(event) {
    const type = String(event.event_type || event.type || "").toUpperCase();
    if (/ADMIN_LOGIN_FAILURE|AUTH_LOGIN_FAILURE|SUSPICIOUS|PROBE|UPLOAD_ERROR|SERVER_ERROR/.test(type)) return "high";
    if (/NOT_FOUND|INVALID|LOGIN/.test(type)) return "medium";
    return "low";
  }

  function normaliseEvent(event) {
    return {
      ...event,
      event_type: event.event_type || event.type || "SECURITY_EVENT",
      source_ip: event.source_ip || event.ip || event.address || "Not recorded",
      method: event.method || "",
      route: event.route || event.path || "/",
      status_code: event.status_code ?? event.status ?? "—",
      user_agent: event.user_agent || "",
      detected_at: event.detected_at || event.timestamp || 0
    };
  }

  function fillTypeFilter(events) {
    const select = $("typeFilter");
    const current = select.value;
    const types = [...new Set(events.map(e => e.event_type))].sort();
    select.innerHTML = '<option value="">All event types</option>' +
      types.map(type => `<option value="${esc(type)}">${esc(type)}</option>`).join("");
    select.value = types.includes(current) ? current : "";
  }

  function renderEvents() {
    const query = $("searchInput").value.trim().toLowerCase();
    const type = $("typeFilter").value;
    const level = $("severityFilter").value;
    const filtered = state.events.filter(event => {
      const haystack = [event.event_type, event.source_ip, event.route, event.method, event.user_agent, event.status_code].join(" ").toLowerCase();
      return (!query || haystack.includes(query)) &&
        (!type || event.event_type === type) &&
        (!level || severity(event) === level);
    });

    $("eventCount").textContent = `${filtered.length} EVENTS`;
    if (!filtered.length) {
      $("eventsBody").innerHTML = '<tr><td colspan="6" class="empty">No matching incidents found.</td></tr>';
      return;
    }
    $("eventsBody").innerHTML = filtered.map((event, index) => {
      const levelName = severity(event);
      return `<tr data-event-index="${state.events.indexOf(event)}" tabindex="0" role="button" aria-label="View ${esc(event.event_type)} details">
        <td class="date-cell">${esc(dateText(event.detected_at))}</td>
        <td><span class="severity ${levelName}">${levelName.toUpperCase()}</span></td>
        <td class="event-name">${esc(event.event_type)}</td>
        <td class="mono">${esc(event.source_ip)}</td>
        <td><span class="method">${esc(event.method || "—")}</span> <span class="route">${esc(event.route)}</span></td>
        <td class="status-code">${esc(event.status_code)}</td>
      </tr>`;
    }).join("");

    $("eventsBody").querySelectorAll("tr[data-event-index]").forEach(row => {
      const open = () => showDetails(state.events[Number(row.dataset.eventIndex)]);
      row.addEventListener("click", open);
      row.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    });
  }

  function showDetails(event) {
    if (!event) return;
    $("dialogTitle").textContent = event.event_type;
    const fields = [
      ["Detection time", dateText(event.detected_at)],
      ["Severity", severity(event).toUpperCase()],
      ["Source IP", event.source_ip],
      ["HTTP method", event.method || "Not recorded"],
      ["Requested route", event.route],
      ["Response status", event.status_code],
      ["Request count", event.request_count ?? "Not recorded"],
      ["User agent", event.user_agent || "Not recorded"],
      ["Referrer", event.referrer || "Not recorded"],
      ["Event ID", event.id ?? "Not recorded"]
    ];
    $("eventDetails").innerHTML = fields.map(([label, value]) =>
      `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join("");
    $("eventDialog").showModal();
  }

  function renderSources() {
    const sources = state.sources;
    $("activeSources").textContent = sources.length;
    if (!sources.length) {
      $("sourcesList").innerHTML = '<p class="empty">No active source data available.</p>';
      return;
    }
    $("sourcesList").innerHTML = sources.map(source => `
      <div class="source-row">
        <div><strong class="mono">${esc(source.source_ip || source.identifier || "Unknown source")}</strong><small>${source.suspicious ? "Flagged for unusual activity" : "Observed activity"}</small></div>
        <span class="source-count">${esc(source.requests ?? 0)} requests</span>
      </div>`).join("");
  }

  async function loadData() {
    $("refreshBtn").disabled = true;
    try {
      const response = await fetch("/api/admin/security", {
        credentials: "same-origin",
        headers: { "Accept": "application/json" },
        cache: "no-store"
      });
      if (response.status === 401 || response.status === 403) {
        setNotice("Administrator login required. Sign in through the admin panel first.", "error");
        $("eventsBody").innerHTML = '<tr><td colspan="6" class="empty">Access denied. Admin login required.</td></tr>';
        return;
      }
      if (!response.ok) throw new Error(`Security service returned HTTP ${response.status}.`);
      const data = await response.json();
      state.events = (Array.isArray(data.events) ? data.events : []).map(normaliseEvent);
      state.sources = Array.isArray(data.activeSources) ? data.activeSources : [];
      state.lastAttackAt = data.lastAttackAt || 0;

      $("totalEvents").textContent = Number(data.totalEvents ?? state.events.length).toLocaleString();
      $("suspiciousRequests").textContent = Number(data.suspiciousRequests || 0).toLocaleString();
      $("lastDetection").textContent = state.lastAttackAt ? dateText(state.lastAttackAt) : "None";
      fillTypeFilter(state.events);
      renderEvents();
      renderSources();
      $("updatedAt").textContent = `Updated ${new Date().toLocaleTimeString()}`;
      setNotice("Security telemetry loaded successfully.", "success");
    } catch (error) {
      setNotice(`${error.message} Check that the updated server.js is deployed.`, "error");
    } finally {
      $("refreshBtn").disabled = false;
    }
  }

  async function exportReport() {
    try {
      const response = await fetch("/api/admin/security/export.csv", {
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401 || response.status === 403) throw new Error("Administrator login required.");
      if (!response.ok) throw new Error("Report export is not available yet. Deploy the matching server.js update.");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `iceman-security-report-${new Date().toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setNotice("Incident report downloaded.", "success");
    } catch (error) {
      setNotice(error.message, "error");
    }
  }

  $("refreshBtn").addEventListener("click", loadData);
  $("exportBtn").addEventListener("click", exportReport);
  $("searchInput").addEventListener("input", renderEvents);
  $("typeFilter").addEventListener("change", renderEvents);
  $("severityFilter").addEventListener("change", renderEvents);
  $("closeDialog").addEventListener("click", () => $("eventDialog").close());
  $("eventDialog").addEventListener("click", event => {
    if (event.target === $("eventDialog")) $("eventDialog").close();
  });

  loadData();
  window.setInterval(loadData, 30000);
})();