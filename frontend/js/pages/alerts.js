(function () {
  const { request, showToast, severityBadge, statusBadge, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let currentPage = 1;
  let totalPages = 1;

  async function loadAlerts() {
    const params = new URLSearchParams({
      page: currentPage,
      per_page: 15,
      search: document.getElementById("filter-search").value.trim(),
      severity: document.getElementById("filter-severity").value,
      status: document.getElementById("filter-status").value,
    });
    try {
      const data = await request(`/api/alerts?${params.toString()}`);
      const tbody = document.getElementById("alerts-tbody");
      totalPages = Math.max(1, data.pagination.pages || 1);
      document.getElementById("alerts-pagination-info").textContent =
        `Page ${data.pagination.page} of ${totalPages} (${data.pagination.total} alerts)`;
      document.getElementById("btn-prev").disabled = !data.pagination.has_prev;
      document.getElementById("btn-next").disabled = !data.pagination.has_next;

      if (!data.alerts.length) {
        tbody.innerHTML = '<tr><td colspan="10" class="text-center text-secondary py-4">No matching alerts found.</td></tr>';
        return;
      }

      tbody.innerHTML = data.alerts
        .map(
          (a) => `
          <tr>
            <td><a href="./alert-details.html?id=${a.id}" class="fw-semibold">${escapeHtml(a.alert_uid)}</a></td>
            <td>${escapeHtml(a.alert_type_label || a.alert_type)}</td>
            <td><code>${escapeHtml(a.source_ip)}</code></td>
            <td><code>${escapeHtml(a.destination_ip || "—")}</code></td>
            <td>${a.attempt_count}</td>
            <td><span class="badge ${a.is_demo ? "badge-mode-demo" : "bg-secondary"}">${escapeHtml(a.source)}</span></td>
            <td>${severityBadge(a.severity)}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="small text-secondary">${formatDateTime(a.timestamp)}</td>
            <td>
              <a href="./alert-details.html?id=${a.id}" class="btn btn-sm btn-outline-info">Inspect</a>
            </td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("alerts", "Alert Management");
    if (!user) return;
    await loadAlerts();

    document.getElementById("btn-apply-filters").addEventListener("click", () => {
      currentPage = 1;
      loadAlerts();
    });
    document.getElementById("btn-prev").addEventListener("click", () => {
      if (currentPage > 1) {
        currentPage -= 1;
        loadAlerts();
      }
    });
    document.getElementById("btn-next").addEventListener("click", () => {
      if (currentPage < totalPages) {
        currentPage += 1;
        loadAlerts();
      }
    });

    document.getElementById("btn-demo-alert").addEventListener("click", async () => {
      try {
        const res = await request("/api/alerts/demo", { method: "POST", body: JSON.stringify({}) });
        showToast(`Demo alert ${res.alert.alert_uid} classified as ${res.alert.severity}.`, "success");
        currentPage = 1;
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("manual-alert-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const payload = {
          alert_type: document.getElementById("alert-type").value,
          attempt_count: parseInt(document.getElementById("alert-attempts").value, 10),
          source_ip: document.getElementById("alert-src-ip").value.trim(),
          destination_ip: document.getElementById("alert-dest-ip").value.trim() || null,
          host_identifier: document.getElementById("alert-host").value.trim() || null,
          description: document.getElementById("alert-desc").value.trim(),
        };
        const res = await request("/api/alerts", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        bootstrap.Modal.getInstance(document.getElementById("newAlertModal")).hide();
        e.target.reset();
        showToast(`Alert ${res.alert.alert_uid} ingested (${res.alert.severity}).`, "success");
        currentPage = 1;
        await loadAlerts();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
