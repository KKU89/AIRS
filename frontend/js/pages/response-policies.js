(function () {
  const { request, showToast, severityBadge, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let currentUser = null;

  async function loadPoliciesAndHosts() {
    try {
      const [polData, hostData] = await Promise.all([
        request("/api/policies"),
        request("/api/hosts"),
      ]);
      const pBody = document.getElementById("policies-tbody");
      pBody.innerHTML = polData.policies
        .map(
          (p) => `
          <tr>
            <td>
              <div class="fw-semibold text-white">${escapeHtml(p.name)}</div>
              <small class="text-secondary">${escapeHtml(p.description)}</small>
            </td>
            <td><code>${escapeHtml(p.alert_type || "any")}</code></td>
            <td>${severityBadge(p.min_severity)}</td>
            <td><code>${escapeHtml(p.action_type)}</code></td>
            <td>${p.require_admin_approval ? '<span class="badge bg-info text-dark">Required</span>' : "Auto"}</td>
            <td>${p.cooldown_minutes}m</td>
            <td>
              ${
                currentUser.role === "admin"
                  ? `<button class="btn btn-sm ${p.is_enabled ? "btn-success" : "btn-outline-secondary"} btn-toggle-pol" data-id="${p.id}" data-enabled="${p.is_enabled}">
                      ${p.is_enabled ? "Enabled" : "Disabled"}
                    </button>`
                  : `<span class="badge ${p.is_enabled ? "bg-success" : "bg-secondary"}">${p.is_enabled ? "Enabled" : "Disabled"}</span>`
              }
            </td>
          </tr>`
        )
        .join("");

      pBody.querySelectorAll(".btn-toggle-pol").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const nextState = btn.dataset.enabled !== "true";
            await request(`/api/policies/${btn.dataset.id}`, {
              method: "PATCH",
              body: JSON.stringify({ is_enabled: nextState }),
            });
            showToast("Policy state updated.", "success");
            await loadPoliciesAndHosts();
          } catch (err) {
            showToast(err.message, "danger");
          }
        });
      });

      document.getElementById("hosts-tbody").innerHTML = hostData.hosts
        .map(
          (h) => `
          <tr>
            <td><code>${escapeHtml(h.host_identifier)}</code></td>
            <td>${escapeHtml(h.hostname)}</td>
            <td><code>${escapeHtml(h.ip_address || "—")}</code></td>
            <td>${escapeHtml(h.os_type || "—")}</td>
            <td>${escapeHtml(h.department || "—")}</td>
            <td><span class="badge ${h.isolation_status === "isolated" ? "bg-danger" : "bg-success"}">${escapeHtml(h.isolation_status)}</span></td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    currentUser = await initLayout("policies", "Response Policies & Hosts");
    if (!currentUser) return;
    if (currentUser.role === "admin") {
      document.getElementById("btn-new-policy").classList.remove("d-none");
    }
    await loadPoliciesAndHosts();

    document.getElementById("policy-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/policies", {
          method: "POST",
          body: JSON.stringify({
            name: document.getElementById("pol-name").value.trim(),
            alert_type: document.getElementById("pol-alert-type").value || null,
            min_severity: document.getElementById("pol-severity").value,
            action_type: document.getElementById("pol-action").value,
            cooldown_minutes: parseInt(document.getElementById("pol-cooldown").value, 10),
            description: document.getElementById("pol-desc").value.trim(),
          }),
        });
        bootstrap.Modal.getInstance(document.getElementById("newPolicyModal")).hide();
        e.target.reset();
        showToast("Response policy created.", "success");
        await loadPoliciesAndHosts();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
