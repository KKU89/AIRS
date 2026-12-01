(function () {
  const { request, showToast, severityBadge, statusBadge, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  async function loadIncidents() {
    const params = new URLSearchParams({
      search: document.getElementById("inc-search").value.trim(),
      severity: document.getElementById("inc-severity").value,
      status: document.getElementById("inc-status").value,
    });
    try {
      const data = await request(`/api/incidents?${params.toString()}`);
      const tbody = document.getElementById("incidents-tbody");
      if (!data.incidents.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-secondary py-4">No incidents found. High and Critical alerts automatically create incidents.</td></tr>';
        return;
      }
      tbody.innerHTML = data.incidents
        .map(
          (i) => `
          <tr>
            <td><a href="./incident-details.html?id=${i.id}" class="fw-semibold">${escapeHtml(i.incident_uid)}</a></td>
            <td>${escapeHtml(i.title)}</td>
            <td><code>${escapeHtml(i.source_ip)}</code></td>
            <td>${severityBadge(i.severity)}</td>
            <td>${statusBadge(i.status)}</td>
            <td>${escapeHtml(i.assigned_analyst || "Unassigned")}</td>
            <td class="small text-secondary">${formatDateTime(i.timestamp)}</td>
            <td><a href="./incident-details.html?id=${i.id}" class="btn btn-sm btn-outline-info">Manage</a></td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("incidents", "Incident Management");
    if (!user) return;
    await loadIncidents();
    document.getElementById("btn-inc-filter").addEventListener("click", loadIncidents);
  });
})();
