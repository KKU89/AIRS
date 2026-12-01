(function () {
  const { request, showToast, formatDateTime, escapeHtml } = window.AIRS_API;
  const { initLayout } = window.AIRS_LAYOUT;

  function sourceBadge(mode, isDemo) {
    if (mode === "live_api" && !isDemo) {
      return '<span class="badge badge-mode-live">AbuseIPDB Live</span>';
    }
    if (mode === "demo" || isDemo) {
      return '<span class="badge badge-mode-demo">DEMO Data</span>';
    }
    return '<span class="badge bg-danger">API Error</span>';
  }

  function renderResultCard(r) {
    const box = document.getElementById("ti-latest-result");
    box.classList.remove("d-none");
    const score = r.abuse_confidence_score ?? "N/A";
    box.innerHTML = `
      <div class="d-flex justify-content-between align-items-center mb-2">
        <h6 class="text-white mb-0">Result for <code>${escapeHtml(r.ip_address)}</code> (IPv${r.ip_version})</h6>
        ${sourceBadge(r.source_mode, r.is_demo)}
      </div>
      <div class="row g-2 small">
        <div class="col-md-3"><span class="text-secondary">Abuse Confidence:</span> <strong class="text-info">${score}%</strong></div>
        <div class="col-md-3"><span class="text-secondary">Country:</span> ${escapeHtml(r.country_name || r.country_code || "—")}</div>
        <div class="col-md-3"><span class="text-secondary">ISP:</span> ${escapeHtml(r.isp || "—")}</div>
        <div class="col-md-3"><span class="text-secondary">Usage:</span> ${escapeHtml(r.usage_type || "—")}</div>
        <div class="col-md-3"><span class="text-secondary">Total Reports:</span> ${r.total_reports}</div>
        <div class="col-md-3"><span class="text-secondary">Distinct Reporters:</span> ${r.num_distinct_users}</div>
        <div class="col-md-3"><span class="text-secondary">Tor Exit Node:</span> ${r.is_tor ? "Yes" : "No"}</div>
        <div class="col-md-3"><span class="text-secondary">Last Reported:</span> ${formatDateTime(r.last_reported_at)}</div>
      </div>`;
  }

  async function loadHistory() {
    const ip = document.getElementById("ti-history-search").value.trim();
    const qs = ip ? `?ip_address=${encodeURIComponent(ip)}` : "";
    try {
      const data = await request(`/api/threat/history${qs}`);
      const tbody = document.getElementById("ti-history-tbody");
      if (!data.history.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="text-center text-secondary py-4">No threat intelligence lookups yet.</td></tr>';
        return;
      }
      tbody.innerHTML = data.history
        .map(
          (r) => `
          <tr>
            <td><code>${escapeHtml(r.ip_address)}</code></td>
            <td>${sourceBadge(r.source_mode, r.is_demo)}</td>
            <td><strong>${r.abuse_confidence_score ?? "—"}%</strong></td>
            <td>${escapeHtml(r.country_name || r.country_code || "—")}</td>
            <td>${escapeHtml(r.isp || "—")}</td>
            <td class="small">${escapeHtml(r.usage_type || "—")}</td>
            <td>${r.total_reports}</td>
            <td>${escapeHtml(r.checked_by || "—")}</td>
            <td class="small text-secondary">${formatDateTime(r.checked_at)}</td>
          </tr>`
        )
        .join("");
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const user = await initLayout("threat", "Threat Intelligence (AbuseIPDB)");
    if (!user) return;
    await loadHistory();

    document.getElementById("ti-history-search").addEventListener("input", loadHistory);

    document.getElementById("ti-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("ti-submit-btn");
      btn.disabled = true;
      try {
        const res = await request("/api/threat/check", {
          method: "POST",
          body: JSON.stringify({
            ip_address: document.getElementById("ti-ip-input").value.trim(),
            allow_demo_fallback: document.getElementById("ti-demo-fallback").checked,
          }),
        });
        renderResultCard(res.result);
        showToast("IP reputation lookup completed.", "success");
        await loadHistory();
      } catch (err) {
        showToast(err.message, "danger");
        await loadHistory();
      } finally {
        btn.disabled = false;
      }
    });
  });
})();
