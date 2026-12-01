(function () {
  const { request, showToast, severityBadge, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  async function loadNotifications() {
    const unreadOnly = document.getElementById("ntf-unread-only").checked ? "true" : "false";
    try {
      const data = await request(`/api/notifications?unread_only=${unreadOnly}&per_page=30`);
      const box = document.getElementById("notifications-list");
      if (!data.notifications.length) {
        box.innerHTML = '<div class="text-center text-secondary py-4">No notifications found.</div>';
        return;
      }
      box.innerHTML = data.notifications
        .map(
          (n) => `
          <div class="p-3 mb-2 rounded border ${n.is_read ? "border-secondary opacity-75" : "border-primary"}">
            <div class="d-flex justify-content-between align-items-start">
              <div>
                <div class="d-flex align-items-center gap-2 mb-1">
                  ${severityBadge(n.severity)}
                  <strong class="text-white">${escapeHtml(n.title)}</strong>
                  <span class="badge ${n.telegram_sent ? "badge-mode-live" : "bg-secondary"}">
                    Telegram: ${escapeHtml(n.telegram_status)}
                  </span>
                </div>
                <p class="small text-light mb-1">${escapeHtml(n.message)}</p>
                <small class="text-secondary">${formatDateTime(n.created_at)}</small>
              </div>
              ${
                !n.is_read
                  ? `<button class="btn btn-sm btn-outline-light btn-mark-read" data-id="${n.id}">Mark Read</button>`
                  : '<span class="small text-secondary">Read</span>'
              }
            </div>
          </div>`
        )
        .join("");

      box.querySelectorAll(".btn-mark-read").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await request(`/api/notifications/${btn.dataset.id}/read`, { method: "PATCH" });
            await loadNotifications();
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
    const user = await initLayout("notifications", "Notifications & Telegram Feed");
    if (!user) return;
    if (user.role === "admin") {
      document.getElementById("btn-test-telegram").classList.remove("d-none");
    }
    await loadNotifications();

    document.getElementById("ntf-unread-only").addEventListener("change", loadNotifications);
    document.getElementById("btn-read-all").addEventListener("click", async () => {
      try {
        await request("/api/notifications/read-all", { method: "POST" });
        showToast("All notifications marked as read.", "success");
        await loadNotifications();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-test-telegram").addEventListener("click", async () => {
      try {
        const res = await request("/api/notifications/test-telegram", { method: "POST" });
        showToast(res.message, res.notification.telegram_sent ? "success" : "warning");
        await loadNotifications();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
