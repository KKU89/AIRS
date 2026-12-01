(function () {
  const { request, showToast, severityBadge, statusBadge, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  async function loadIncident() {
    const id = new URLSearchParams(window.location.search).get("id");
    const container = document.getElementById("incident-detail-container");
    if (!id) {
      container.innerHTML = '<div class="alert alert-warning">Missing incident ID.</div>';
      return;
    }

    try {
      const data = await request(`/api/incidents/${id}`);
      const inc = data.incident;
      const analysts = data.assignable_users || [];

      container.innerHTML = `
        <div class="row g-3">
          <div class="col-lg-8">
            <div class="soc-card mb-3">
              <div class="d-flex justify-content-between align-items-start mb-3">
                <div>
                  <h5 class="text-white mb-1">${escapeHtml(inc.incident_uid)} — ${escapeHtml(inc.title)}</h5>
                  <small class="text-secondary">Opened ${formatDateTime(inc.timestamp)}</small>
                </div>
                <div class="d-flex gap-2">
                  ${severityBadge(inc.severity)}
                  ${statusBadge(inc.status)}
                </div>
              </div>
              <p class="text-light" style="white-space:pre-line;">${escapeHtml(inc.description)}</p>
              <div class="row g-2 small mt-2">
                <div class="col-md-4"><span class="text-secondary">Source IP:</span> <code>${escapeHtml(inc.source_ip)}</code></div>
                <div class="col-md-4"><span class="text-secondary">Host:</span> <code>${escapeHtml(inc.host_identifier || "—")}</code></div>
                <div class="col-md-4"><span class="text-secondary">Related Alert:</span> <a href="./alert-details.html?id=${inc.related_alert_id}">${escapeHtml(inc.related_alert_uid || inc.related_alert_id)}</a></div>
              </div>
            </div>

            <div class="soc-card">
              <h6 class="text-white mb-3">Associated Response Actions</h6>
              <div class="table-responsive">
                <table class="table table-soc table-sm mb-0">
                  <thead><tr><th>Action UID</th><th>Type</th><th>Target</th><th>Mode</th><th>Status</th></tr></thead>
                  <tbody>
                    ${
                      data.response_actions.length
                        ? data.response_actions
                            .map(
                              (r) => `<tr>
                                <td>${escapeHtml(r.action_uid)}</td>
                                <td>${escapeHtml(r.action_type)}</td>
                                <td><code>${escapeHtml(r.target)}</code></td>
                                <td><span class="badge ${r.is_simulated ? "badge-mode-sim" : "bg-danger"}">${escapeHtml(r.execution_mode)}</span></td>
                                <td>${statusBadge(r.status)}</td>
                              </tr>`
                            )
                            .join("")
                        : '<tr><td colspan="5" class="text-secondary text-center py-3">No response actions queued yet.</td></tr>'
                    }
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div class="col-lg-4">
            <div class="soc-card mb-3">
              <h6 class="text-white mb-3">Incident Triage &amp; Resolution</h6>
              <form id="inc-update-form">
                <div class="mb-2">
                  <label class="form-label small text-secondary">Status</label>
                  <select id="inc-upd-status" class="form-select form-select-sm">
                    ${["Open", "Investigating", "Pending Approval", "Responding", "Resolved", "Closed"]
                      .map((s) => `<option value="${s}" ${inc.status === s ? "selected" : ""}>${s}</option>`)
                      .join("")}
                  </select>
                </div>
                <div class="mb-2">
                  <label class="form-label small text-secondary">Assigned Analyst</label>
                  <select id="inc-upd-analyst" class="form-select form-select-sm">
                    <option value="">Unassigned</option>
                    ${analysts
                      .map(
                        (u) => `<option value="${u.id}" ${inc.assigned_analyst_id === u.id ? "selected" : ""}>${escapeHtml(u.username)} (${escapeHtml(u.role)})</option>`
                      )
                      .join("")}
                  </select>
                </div>
                <div class="mb-3">
                  <label class="form-label small text-secondary">Resolution Notes</label>
                  <textarea id="inc-upd-notes" rows="4" class="form-control form-control-sm">${escapeHtml(inc.resolution_notes || "")}</textarea>
                </div>
                <button type="submit" class="btn btn-primary btn-sm w-100">Save Incident Changes</button>
              </form>
            </div>

            <div class="soc-card">
              <h6 class="text-white mb-2">Submit Containment Request</h6>
              <button id="btn-inc-block-ip" class="btn btn-outline-warning btn-sm w-100 mb-2">
                Request Block IP (${escapeHtml(inc.source_ip)})
              </button>
              ${
                inc.host_identifier
                  ? `<button id="btn-inc-isolate-host" class="btn btn-outline-danger btn-sm w-100">
                      Request Isolate Host (${escapeHtml(inc.host_identifier)})
                    </button>`
                  : ""
              }
            </div>
          </div>
        </div>`;

      document.getElementById("inc-update-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const analystVal = document.getElementById("inc-upd-analyst").value;
          await request(`/api/incidents/${inc.id}`, {
            method: "PATCH",
            body: JSON.stringify({
              status: document.getElementById("inc-upd-status").value,
              assigned_analyst_id: analystVal ? parseInt(analystVal, 10) : null,
              resolution_notes: document.getElementById("inc-upd-notes").value,
            }),
          });
          showToast("Incident updated.", "success");
          await loadIncident();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      document.getElementById("btn-inc-block-ip").addEventListener("click", async () => {
        try {
          await request("/api/responses", {
            method: "POST",
            body: JSON.stringify({
              action_type: "block_ip",
              target: inc.source_ip,
              incident_id: inc.id,
              reason: `Containment for incident ${inc.incident_uid}`,
            }),
          });
          showToast("IP block action queued for admin approval.", "success");
          await loadIncident();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      const isoBtn = document.getElementById("btn-inc-isolate-host");
      if (isoBtn) {
        isoBtn.addEventListener("click", async () => {
          try {
            await request("/api/responses", {
              method: "POST",
              body: JSON.stringify({
                action_type: "isolate_host",
                target: inc.host_identifier,
                incident_id: inc.id,
                reason: `Host isolation requested for incident ${inc.incident_uid}`,
              }),
            });
            showToast("Host isolation action queued for admin approval.", "success");
            await loadIncident();
          } catch (err) {
            showToast(err.message, "danger");
          }
        });
      }
    } catch (err) {
      container.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("incidents", "Incident Investigation");
    if (user) await loadIncident();
  });
})();
