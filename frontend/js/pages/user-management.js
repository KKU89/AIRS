(function () {
  const { request, showToast, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let currentUser = null;

  async function loadUsers() {
    try {
      const data = await request("/api/users?per_page=50");
      const tbody = document.getElementById("users-tbody");
      tbody.innerHTML = data.users
        .map(
          (u) => `
          <tr>
            <td class="fw-semibold text-white">${escapeHtml(u.username)}</td>
            <td>${escapeHtml(u.email)}</td>
            <td>${escapeHtml(u.full_name)}</td>
            <td><span class="badge ${u.role === "admin" ? "bg-primary" : "bg-info text-dark"} text-uppercase">${escapeHtml(u.role)}</span></td>
            <td><span class="badge ${u.is_active ? "bg-success" : "bg-danger"}">${u.is_active ? "Active" : "Inactive"}</span></td>
            <td class="small text-secondary">${formatDateTime(u.last_login_at)}</td>
            <td>
              ${
                u.id !== currentUser.id
                  ? `<button class="btn btn-sm btn-outline-warning btn-toggle-active" data-id="${u.id}" data-active="${u.is_active}">
                      ${u.is_active ? "Deactivate" : "Activate"}
                    </button>`
                  : '<span class="small text-secondary">Current Session</span>'
              }
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".btn-toggle-active").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await request(`/api/users/${btn.dataset.id}`, {
              method: "PATCH",
              body: JSON.stringify({ is_active: btn.dataset.active !== "true" }),
            });
            showToast("User status updated.", "success");
            await loadUsers();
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
    currentUser = await initLayout("users", "User Management");
    if (!currentUser) return;
    if (currentUser.role !== "admin") {
      document.querySelector(".airs-content").innerHTML =
        '<div class="alert alert-danger">Access Denied: Administrator privileges required.</div>';
      return;
    }
    await loadUsers();

    document.getElementById("new-user-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/users", {
          method: "POST",
          body: JSON.stringify({
            username: document.getElementById("usr-username").value.trim(),
            email: document.getElementById("usr-email").value.trim(),
            full_name: document.getElementById("usr-fullname").value.trim(),
            role: document.getElementById("usr-role").value,
            password: document.getElementById("usr-password").value,
          }),
        });
        bootstrap.Modal.getInstance(document.getElementById("newUserModal")).hide();
        e.target.reset();
        showToast("User created successfully.", "success");
        await loadUsers();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
