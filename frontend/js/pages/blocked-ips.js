(function () {
  const { request, showToast, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let currentUser = null;

  async function loadBlocked() {
    const params = new URLSearchParams({
      search: document.getElementById("blk-search").value.trim(),
      active_only: document.getElementById("blk-active-only").checked ? "true" : "false",
    });
    try {
      const data = await request(`/api/blocked-ips?${params.toString()}`);
      const tbody = document.getElementById("blocked-tbody");
      if (!data.blocked_ips.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-center text-secondary py-4">No blocked IP records found.</td></tr>';
        return;
      }
      tbody.innerHTML = data.blocked_ips
        .map(
          (b) => `
          <tr>
            <td><code>${escapeHtml(b.ip_address)}</code></td>
            <td><span class="badge ${b.is_simulated ? "badge-mode-sim" : "bg-danger"}">${escapeHtml(b.mode.toUpperCase())}</span></td>
            <td>${b.is_active ? '<span class="badge bg-danger">Active Block</span>' : '<span class="badge bg-secondary">Unblocked</span>'}</td>
            <td class="small">${escapeHtml(b.reason)}</td>
            <td class="small">${escapeHtml(b.blocked_by || "System")}</td>
            <td class="small text-secondary">${formatDateTime(b.blocked_at)}</td>
            <td>
              ${
                b.is_active && currentUser.role === "admin"
                  ? `<button class="btn btn-sm btn-outline-warning btn-unblock" data-id="${b.id}">Unblock</button>`
                  : '<span class="text-secondary small">—</span>'
              }
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".btn-unblock").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const res = await request(`/api/blocked-ips/${btn.dataset.id}/unblock`, {
              method: "POST",
              body: JSON.stringify({}),
            });
            showToast(res.message, "success");
            await loadBlocked();
          } catch (err) {
            showToast(err.message, "danger");
          }
        });
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    currentUser = await initLayout("blocked", "Blocked IPs Registry");
    if (!currentUser) return;
    await loadBlocked();
    document.getElementById("btn-blk-refresh").addEventListener("click", loadBlocked);
    document.getElementById("blk-active-only").addEventListener("change", loadBlocked);
  });
})();
