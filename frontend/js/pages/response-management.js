(function () {
  const { request, showToast, statusBadge, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  let currentUser = null;

  async function runAction(id, op) {
    try {
      const res = await request(`/api/responses/${id}/${op}`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      showToast(res.message || `Action ${op} completed.`, "success");
      await loadResponses();
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  function buildControls(r) {
    if (currentUser.role !== "admin") {
      return '<span class="text-secondary small">Admin approval required</span>';
    }
    const btns = [];
    if (r.status === "Pending") {
      btns.push(`<button class="btn btn-sm btn-success me-1" data-op="approve" data-id="${r.id}">Approve</button>`);
      btns.push(`<button class="btn btn-sm btn-outline-danger" data-op="reject" data-id="${r.id}">Reject</button>`);
    } else if (r.status === "Approved") {
      btns.push(`<button class="btn btn-sm btn-primary" data-op="execute" data-id="${r.id}">Execute</button>`);
    } else if (r.status === "Successful") {
      btns.push(`<button class="btn btn-sm btn-outline-warning" data-op="rollback" data-id="${r.id}">Rollback</button>`);
    } else {
      btns.push('<span class="text-secondary small">—</span>');
    }
    return btns.join("");
  }

  async function loadResponses() {
    const params = new URLSearchParams({
      search: document.getElementById("rsp-search").value.trim(),
      status: document.getElementById("rsp-status").value,
    });
    try {
      const data = await request(`/api/responses?${params.toString()}`);
      const tbody = document.getElementById("responses-tbody");
      if (!data.responses.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center text-secondary py-4">No response actions recorded.</td></tr>';
        return;
      }
      tbody.innerHTML = data.responses
        .map(
          (r) => `
          <tr>
            <td class="fw-semibold">${escapeHtml(r.action_uid)}</td>
            <td>${escapeHtml(r.action_type)}</td>
            <td><code>${escapeHtml(r.target)}</code></td>
            <td><span class="badge ${r.is_simulated ? "badge-mode-sim" : "bg-danger"}">${r.is_simulated ? "SIMULATION" : "REAL"}</span></td>
            <td>${statusBadge(r.status)}</td>
            <td class="small">
              <div>${escapeHtml(r.reason)}</div>
              ${r.verification_result ? `<div class="text-info mt-1">${escapeHtml(r.verification_result)}</div>` : ""}
            </td>
            <td class="small">${escapeHtml(r.requested_by || "Policy Engine")}</td>
            <td class="text-nowrap">${buildControls(r)}</td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("button[data-op]").forEach((btn) => {
        btn.addEventListener("click", () => runAction(btn.dataset.id, btn.dataset.op));
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    currentUser = await initLayout("responses", "Automated Response Management");
    if (!currentUser) return;
    await loadResponses();

    document.getElementById("btn-rsp-filter").addEventListener("click", loadResponses);
    document.getElementById("new-response-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await request("/api/responses", {
          method: "POST",
          body: JSON.stringify({
            action_type: document.getElementById("rsp-action-type").value,
            target: document.getElementById("rsp-target").value.trim(),
            reason: document.getElementById("rsp-reason").value.trim(),
          }),
        });
        bootstrap.Modal.getInstance(document.getElementById("newResponseModal")).hide();
        e.target.reset();
        showToast("Response request queued for administrator approval.", "success");
        await loadResponses();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });
  });
})();
