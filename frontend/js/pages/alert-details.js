(function () {
  const { request, showToast, severityBadge, statusBadge, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  async function loadDetail() {
    const id = new URLSearchParams(window.location.search).get("id");
    const container = document.getElementById("alert-detail-container");
    if (!id) {
      container.innerHTML = '<div class="alert alert-warning">Missing alert ID.</div>';
      return;
    }

    try {
      const data = await request(`/api/alerts/${id}`);
      const a = data.alert;
      container.innerHTML = `
        <div class="row g-3">
          <div class="col-lg-8">
            <div class="soc-card mb-3">
              <div class="d-flex justify-content-between align-items-start mb-3">
                <div>
                  <h5 class="text-white mb-1">${escapeHtml(a.alert_uid)} — ${escapeHtml(a.alert_type_label)}</h5>
                  <small class="text-secondary">Ingested ${formatDateTime(a.timestamp)} via <strong>${escapeHtml(a.source)}</strong></small>
                </div>
                <div class="d-flex gap-2">
                  ${severityBadge(a.severity)}
                  ${statusBadge(a.status)}
                </div>
              </div>
              <p class="text-light">${escapeHtml(a.description)}</p>
              <div class="alert alert-info py-2 small mb-3">
                <strong>Rule Engine Classification Reason:</strong> ${escapeHtml(a.classification_reason)}
              </div>
              <div class="row g-2 small">
                <div class="col-md-4"><span class="text-secondary">Source IP:</span> <code>${escapeHtml(a.source_ip)}</code></div>
                <div class="col-md-4"><span class="text-secondary">Destination IP:</span> <code>${escapeHtml(a.destination_ip || "—")}</code></div>
                <div class="col-md-4"><span class="text-secondary">Host:</span> <code>${escapeHtml(a.host_identifier || "—")}</code></div>
                <div class="col-md-4"><span class="text-secondary">Attempt Count:</span> ${a.attempt_count}</div>
                <div class="col-md-4"><span class="text-secondary">Submitted By:</span> ${escapeHtml(a.submitted_by || "API / System")}</div>
              </div>
            </div>

            <div class="soc-card">
              <h6 class="text-white mb-3">Linked Incidents &amp; Response Actions</h6>
              ${
                data.incidents.length
                  ? data.incidents
                      .map(
                        (i) => `<div class="p-2 border border-secondary rounded mb-2 d-flex justify-content-between align-items-center">
                          <div>
                            <a href="./incident-details.html?id=${i.id}" class="fw-semibold">${escapeHtml(i.incident_uid)}</a>
                            <div class="small text-secondary">${escapeHtml(i.title)}</div>
                          </div>
                          ${statusBadge(i.status)}
                        </div>`
                      )
                      .join("")
                  : '<p class="text-secondary small mb-2">No linked incidents (Low/Medium alerts do not auto-create incidents).</p>'
              }
            </div>
          </div>

          <div class="col-lg-4">
            <div class="soc-card mb-3">
              <h6 class="text-white mb-3">Update Alert Status</h6>
              <div class="input-group input-group-sm mb-3">
                <select id="update-alert-status" class="form-select">
                  ${["New", "Validated", "Investigating", "Resolved", "Dismissed"]
                    .map((s) => `<option value="${s}" ${a.status === s ? "selected" : ""}>${s}</option>`)
                    .join("")}
                </select>
                <button id="btn-save-alert-status" class="btn btn-primary">Update</button>
              </div>
              <button id="btn-check-ip" class="btn btn-outline-info btn-sm w-100 mb-2">
                <i class="bi bi-globe2 me-1"></i> Check ${escapeHtml(a.source_ip)} on AbuseIPDB
              </button>
              <button id="btn-request-block" class="btn btn-outline-warning btn-sm w-100">
                <i class="bi bi-slash-circle me-1"></i> Request IP Block (Pending Admin)
              </button>
            </div>

            <div class="soc-card">
              <h6 class="text-white mb-2">Recent Threat Intel for ${escapeHtml(a.source_ip)}</h6>
              <div id="ti-mini-box" class="small text-secondary">
                ${
                  data.threat_intelligence.length
                    ? data.threat_intelligence
                        .map(
                          (t) => `<div class="border-bottom border-secondary py-2">
                            <div>Score: <strong>${t.abuse_confidence_score ?? "N/A"}%</strong> (${escapeHtml(t.source_mode)})</div>
                            <div>Country: ${escapeHtml(t.country_name || "—")} | ISP: ${escapeHtml(t.isp || "—")}</div>
                          </div>`
                        )
                        .join("")
                    : "No cached AbuseIPDB checks for this IP yet."
                }
              </div>
            </div>
          </div>
        </div>`;

      document.getElementById("btn-save-alert-status").addEventListener("click", async () => {
        try {
          const status = document.getElementById("update-alert-status").value;
          await request(`/api/alerts/${a.id}`, { method: "PATCH", body: JSON.stringify({ status }) });
          showToast("Alert status updated.", "success");
          await loadDetail();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      document.getElementById("btn-check-ip").addEventListener("click", async () => {
        try {
          const res = await request("/api/threat/check", {
            method: "POST",
            body: JSON.stringify({ ip_address: a.source_ip, allow_demo_fallback: true }),
          });
          showToast(`AbuseIPDB score for ${a.source_ip}: ${res.result.abuse_confidence_score}% (${res.result.source_mode})`, "info");
          await loadDetail();
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      document.getElementById("btn-request-block").addEventListener("click", async () => {
        try {
          await request("/api/responses", {
            method: "POST",
            body: JSON.stringify({
              action_type: "block_ip",
              target: a.source_ip,
              alert_id: a.id,
              reason: `Analyst requested block from alert ${a.alert_uid}`,
            }),
          });
          showToast("IP block request submitted for administrator approval.", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    } catch (err) {
      container.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("alerts", "Alert Inspection");
    if (user) await loadDetail();
  });
})();
