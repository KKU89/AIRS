(function () {
  const { request, showToast, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let page = 1;
  let totalPages = 1;

  async function loadAuditLogs() {
    const params = new URLSearchParams({
      page,
      per_page: 25,
      search: document.getElementById("aud-search").value.trim(),
      event_type: document.getElementById("aud-event").value,
      status: document.getElementById("aud-status").value,
    });
    try {
      const data = await request(`/api/audit-logs?${params.toString()}`);
      totalPages = Math.max(1, data.pagination.pages || 1);
      document.getElementById("aud-pagination-info").textContent =
        `Page ${data.pagination.page} of ${totalPages} (${data.pagination.total} immutable records)`;
      document.getElementById("aud-prev").disabled = !data.pagination.has_prev;
      document.getElementById("aud-next").disabled = !data.pagination.has_next;

      const tbody = document.getElementById("audit-tbody");
      if (!data.audit_logs.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center text-secondary py-4">No audit records found.</td></tr>';
        return;
      }
      tbody.innerHTML = data.audit_logs
        .map(
          (l) => `
          <tr>
            <td class="small text-secondary text-nowrap">${formatDateTime(l.created_at)}</td>
            <td><code>${escapeHtml(l.event_type)}</code></td>
            <td>${escapeHtml(l.actor_username || "System")}</td>
            <td><span class="badge bg-secondary">${escapeHtml(l.actor_role || "system")}</span></td>
            <td class="small">${escapeHtml(l.action)}</td>
            <td><span class="badge ${l.status === "success" ? "bg-success" : l.status === "warning" ? "bg-warning text-dark" : "bg-danger"}">${escapeHtml(l.status)}</span></td>
            <td class="small"><code>${escapeHtml(l.ip_address || "—")}</code></td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("audit", "Append-Only Audit Logs");
    if (!user) return;
    await loadAuditLogs();
    document.getElementById("btn-aud-filter").addEventListener("click", () => {
      page = 1;
      loadAuditLogs();
    });
    document.getElementById("aud-prev").addEventListener("click", () => {
      if (page > 1) {
        page -= 1;
        loadAuditLogs();
      }
    });
    document.getElementById("aud-next").addEventListener("click", () => {
      if (page < totalPages) {
        page += 1;
        loadAuditLogs();
      }
    });
  });
})();
